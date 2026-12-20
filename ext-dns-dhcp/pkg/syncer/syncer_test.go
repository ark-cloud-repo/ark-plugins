package syncer

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

func sampleSyncRequest() SyncRequest {
	return SyncRequest{
		Zone:       "prod.ark.internal",
		Serial:     2026120301,
		Nameserver: "ns1.prod.ark.internal",
		AdminEmail: "ops@ark.internal",
		DefaultTTL: 120,
		Leases: []LeaseRecord{
			{
				Hostname:   "db-01",
				IP:         "10.20.1.25",
				MAC:        "52:54:00:AA:BB:02",
				SubnetCIDR: "10.20.1.0/24",
				Gateway:    "10.20.1.1",
				SubnetID:   10,
			},
			{
				Hostname:   "web-01",
				IP:         "10.20.1.10",
				MAC:        "52:54:00:AA:BB:01",
				SubnetCIDR: "10.20.1.0/24",
				Gateway:    "10.20.1.1",
				SubnetID:   10,
			},
		},
	}
}

func TestBuildKeaDHCP4(t *testing.T) {
	cfg, err := BuildKeaDHCP4(sampleSyncRequest())
	if err != nil {
		t.Fatalf("BuildKeaDHCP4 error: %v", err)
	}
	if len(cfg.Dhcp4.Subnet4) != 1 {
		t.Fatalf("expected 1 subnet, got %d", len(cfg.Dhcp4.Subnet4))
	}
	sub := cfg.Dhcp4.Subnet4[0]
	if sub.ID != 10 || sub.Subnet != "10.20.1.0/24" {
		t.Fatalf("unexpected subnet header: %+v", sub)
	}
	if len(sub.Reservations) != 2 {
		t.Fatalf("expected 2 reservations, got %d", len(sub.Reservations))
	}
	if sub.Reservations[0].IPAddress != "10.20.1.10" || sub.Reservations[0].HWAddress != "52:54:00:aa:bb:01" {
		t.Fatalf("unexpected first reservation: %+v", sub.Reservations[0])
	}
	if sub.Reservations[1].IPAddress != "10.20.1.25" || sub.Reservations[1].Hostname != "db-01" {
		t.Fatalf("unexpected second reservation: %+v", sub.Reservations[1])
	}
}

func TestBuildCoreDNSZone(t *testing.T) {
	zone, err := BuildCoreDNSZone(sampleSyncRequest())
	if err != nil {
		t.Fatalf("BuildCoreDNSZone error: %v", err)
	}
	for _, expected := range []string{
		"$ORIGIN prod.ark.internal.",
		"$TTL 120",
		"@ IN SOA ns1.prod.ark.internal. ops.ark.internal. (",
		"2026120301 ; serial",
		"@ IN NS ns1.prod.ark.internal.",
		"db-01 120 IN A 10.20.1.25",
		"web-01 120 IN A 10.20.1.10",
	} {
		if !strings.Contains(zone, expected) {
			t.Fatalf("zonefile missing %q:\n%s", expected, zone)
		}
	}
}

func TestBuildPowerDNSRRsets(t *testing.T) {
	update, err := BuildPowerDNSRRsets(sampleSyncRequest())
	if err != nil {
		t.Fatalf("BuildPowerDNSRRsets error: %v", err)
	}
	if len(update.RRsets) != 2 {
		t.Fatalf("expected 2 rrsets, got %d", len(update.RRsets))
	}
	if update.RRsets[0].Name != "db-01.prod.ark.internal." || update.RRsets[0].Changetype != "REPLACE" {
		t.Fatalf("unexpected first rrset: %+v", update.RRsets[0])
	}
	if update.RRsets[1].Name != "web-01.prod.ark.internal." || update.RRsets[1].Records[0].Content != "10.20.1.10" {
		t.Fatalf("unexpected second rrset: %+v", update.RRsets[1])
	}
}

func TestValidateSyncRequestRejectsOutOfSubnetIP(t *testing.T) {
	req := sampleSyncRequest()
	req.Leases[0].IP = "192.168.1.5"
	if err := ValidateSyncRequest(req); err == nil {
		t.Fatal("expected error for IP outside subnet CIDR")
	}
}

func TestSyncAllHTTPTargets(t *testing.T) {
	var mu sync.Mutex
	var keaCommand string
	var pdnsMethod, pdnsPath, pdnsAPIKey string
	var pdnsPayload PowerDNSZoneUpdate
	var techPaths []string

	keaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Command   string    `json:"command"`
			Arguments KeaConfig `json:"arguments"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode kea body: %v", err)
		}
		mu.Lock()
		keaCommand = body.Command
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[{"result":0,"text":"Configuration successful."}]`))
	}))
	defer keaSrv.Close()

	pdnsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var payload PowerDNSZoneUpdate
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatalf("decode pdns body: %v", err)
		}
		mu.Lock()
		pdnsMethod = r.Method
		pdnsPath = r.URL.Path
		pdnsAPIKey = r.Header.Get("X-API-Key")
		pdnsPayload = payload
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer pdnsSrv.Close()

	techSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		techPaths = append(techPaths, r.URL.Path+"?"+r.URL.RawQuery)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer techSrv.Close()

	s := NewSyncer(TargetsConfig{
		KeaURL:                    keaSrv.URL,
		PowerDNSURL:               pdnsSrv.URL,
		PowerDNSAPIKey:            "secret-key",
		PowerDNSServerID:          "localhost",
		TechnitiumURL:             techSrv.URL,
		TechnitiumToken:           "tech-token",
		AllowUnsafeTargetsForTest: true,
	}, nil)

	handler := NewHandler(s)

	hzReq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	hzRec := httptest.NewRecorder()
	handler.ServeHTTP(hzRec, hzReq)
	if hzRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got %d", hzRec.Code)
	}

	reqBytes, _ := json.Marshal(sampleSyncRequest())
	syncReq := httptest.NewRequest(http.MethodPost, "/sync", bytes.NewReader(reqBytes))
	syncRec := httptest.NewRecorder()
	handler.ServeHTTP(syncRec, syncReq)
	if syncRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /sync, got %d: %s", syncRec.Code, syncRec.Body.String())
	}

	var report SyncReport
	if err := json.Unmarshal(syncRec.Body.Bytes(), &report); err != nil {
		t.Fatalf("decode sync report: %v", err)
	}
	if len(report.Targets) != 4 {
		t.Fatalf("expected 4 target statuses, got %d", len(report.Targets))
	}
	if keaCommand != "config-set" {
		t.Fatalf("expected kea command config-set, got %q", keaCommand)
	}
	if pdnsMethod != http.MethodPatch || pdnsPath != "/api/v1/servers/localhost/zones/prod.ark.internal." || pdnsAPIKey != "secret-key" {
		t.Fatalf("unexpected pdns request: method=%s path=%s key=%s", pdnsMethod, pdnsPath, pdnsAPIKey)
	}
	if len(pdnsPayload.RRsets) != 2 {
		t.Fatalf("expected 2 pdns rrsets, got %d", len(pdnsPayload.RRsets))
	}
	if len(techPaths) != 4 {
		t.Fatalf("expected 4 technitium calls (2 DNS + 2 DHCP), got %d", len(techPaths))
	}
}

func TestSyncAllTechnitiumAPIError(t *testing.T) {
	techSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"error","errorMessage":"invalid token"}`))
	}))
	defer techSrv.Close()

	s := NewSyncer(TargetsConfig{
		TechnitiumURL:             techSrv.URL,
		TechnitiumToken:           "bad",
		AllowUnsafeTargetsForTest: true,
	}, nil)

	_, err := s.SyncAll(context.Background(), sampleSyncRequest())
	if err == nil || !strings.Contains(err.Error(), "technitium api error (error)") {
		t.Fatalf("expected sanitized technitium api error, got %v", err)
	}
	if strings.Contains(err.Error(), "invalid token") {
		t.Fatalf("expected remote error body stripped, got %v", err)
	}
}

func TestTechnitiumRedactsURLEncodedTokenOnTransportAndHTTPError(t *testing.T) {
	secret := "tok+with/special=chars&x=1"
	encoded := url.QueryEscape(secret)

	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("echoed " + secret + " " + encoded))
	}))
	s := NewSyncer(TargetsConfig{
		TechnitiumURL:             errSrv.URL,
		TechnitiumToken:           secret,
		AllowUnsafeTargetsForTest: true,
	}, nil)
	_, err := s.SyncAll(context.Background(), sampleSyncRequest())
	errSrv.Close()
	if err == nil || !strings.Contains(err.Error(), "status 500") {
		t.Fatalf("expected status 500 error, got %v", err)
	}
	for _, needle := range []string{secret, encoded} {
		if strings.Contains(err.Error(), needle) || strings.Contains(s.Status().LastError, needle) {
			t.Fatalf("secret leaked in HTTP error: %v / %s", err, s.Status().LastError)
		}
	}

	_, err = s.SyncAll(context.Background(), sampleSyncRequest())
	if err == nil || !strings.Contains(err.Error(), "upstream transport error") {
		t.Fatalf("expected sanitized transport error, got %v", err)
	}
	for _, needle := range []string{secret, encoded} {
		if strings.Contains(err.Error(), needle) || strings.Contains(s.Status().LastError, needle) {
			t.Fatalf("secret leaked in transport error: %v / %s", err, s.Status().LastError)
		}
	}
}
