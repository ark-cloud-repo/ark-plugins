package syncer

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHandlerAuthPreviewStatusAndSerial(t *testing.T) {
	svc := NewSyncer(TargetsConfig{
		PowerDNSAPIKey:  "super-secret-pdns-key",
		TechnitiumToken: "super-secret-tech-token",
	}, nil)
	h := NewHandlerWithConfig(svc, HandlerConfig{
		AuthToken:   "dns-secret-token",
		RequireAuth: true,
	})

	healthReq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	healthRec := httptest.NewRecorder()
	h.ServeHTTP(healthRec, healthReq)
	if healthRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got %d", healthRec.Code)
	}

	unauthReq := httptest.NewRequest(http.MethodGet, "/status", nil)
	unauthRec := httptest.NewRecorder()
	h.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", unauthRec.Code)
	}

	statusReq := httptest.NewRequest(http.MethodGet, "/status", nil)
	statusReq.Header.Set("Authorization", "Bearer dns-secret-token")
	statusRec := httptest.NewRecorder()
	h.ServeHTTP(statusRec, statusReq)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /status, got %d", statusRec.Code)
	}
	rawStatus := statusRec.Body.String()
	if bytes.Contains([]byte(rawStatus), []byte("super-secret")) {
		t.Fatalf("status leaked secret value: %s", rawStatus)
	}

	syncPayload, _ := json.Marshal(SyncRequest{
		Zone: "prod.ark.internal",
		Leases: []LeaseRecord{
			{
				Hostname:   "web-01",
				IP:         "10.20.4.10",
				MAC:        "bc:24:11:02:8d:10",
				SubnetID:   4,
				SubnetCIDR: "10.20.4.0/24",
				Gateway:    "10.20.4.1",
				TTL:        300,
			},
		},
	})

	prevReq := httptest.NewRequest(http.MethodPost, "/preview", bytes.NewReader(syncPayload))
	prevReq.Header.Set("Authorization", "Bearer dns-secret-token")
	prevRec := httptest.NewRecorder()
	h.ServeHTTP(prevRec, prevReq)
	if prevRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /preview, got %d: %s", prevRec.Code, prevRec.Body.String())
	}
	var prevReport SyncReport
	if err := json.Unmarshal(prevRec.Body.Bytes(), &prevReport); err != nil {
		t.Fatalf("unmarshal preview: %v", err)
	}
	if prevReport.Serial != 1 || prevReport.LeaseCount != 1 {
		t.Fatalf("unexpected preview report: %+v", prevReport)
	}

	syncReq1 := httptest.NewRequest(http.MethodPost, "/sync", bytes.NewReader(syncPayload))
	syncReq1.Header.Set("Authorization", "Bearer dns-secret-token")
	syncRec1 := httptest.NewRecorder()
	h.ServeHTTP(syncRec1, syncReq1)
	if syncRec1.Code != http.StatusOK {
		t.Fatalf("expected 200 on /sync, got %d", syncRec1.Code)
	}
	var r1 SyncReport
	_ = json.Unmarshal(syncRec1.Body.Bytes(), &r1)
	if r1.Serial != 1 {
		t.Fatalf("expected serial 1, got %d", r1.Serial)
	}

	syncReq2 := httptest.NewRequest(http.MethodPost, "/sync", bytes.NewReader(syncPayload))
	syncReq2.Header.Set("Authorization", "Bearer dns-secret-token")
	syncRec2 := httptest.NewRecorder()
	h.ServeHTTP(syncRec2, syncReq2)
	var r2 SyncReport
	_ = json.Unmarshal(syncRec2.Body.Bytes(), &r2)
	if r2.Serial != 2 {
		t.Fatalf("expected monotonic serial 2, got %d", r2.Serial)
	}

	unconfiguredHandler := NewHandlerWithConfig(svc, HandlerConfig{RequireAuth: true})
	uReq := httptest.NewRequest(http.MethodGet, "/status", nil)
	uRec := httptest.NewRecorder()
	unconfiguredHandler.ServeHTTP(uRec, uReq)
	if uRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when auth token missing, got %d", uRec.Code)
	}
}

func TestValidateTargetIPBlocksInternalRanges(t *testing.T) {
	for _, raw := range []string{"127.0.0.1", "::1", "169.254.169.254", "10.244.0.5", "10.96.0.1", "100.64.0.1"} {
		ip := net.ParseIP(raw)
		if err := validateTargetIP(ip); err == nil {
			t.Fatalf("expected %s to be blocked", raw)
		}
	}
	if err := validateTargetIP(net.ParseIP("192.168.100.20")); err != nil {
		t.Fatalf("expected LAN target ip allowed, got %v", err)
	}
}
