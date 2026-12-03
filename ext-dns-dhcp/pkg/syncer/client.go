package syncer

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type Syncer struct {
	httpClient *http.Client
	targets    TargetsConfig
}

func NewSyncer(targets TargetsConfig, httpClient *http.Client) *Syncer {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	if strings.TrimSpace(targets.PowerDNSServerID) == "" {
		targets.PowerDNSServerID = "localhost"
	}
	return &Syncer{
		httpClient: httpClient,
		targets:    targets,
	}
}

func (s *Syncer) SyncAll(ctx context.Context, req SyncRequest) (SyncReport, error) {
	keaCfg, err := BuildKeaDHCP4(req)
	if err != nil {
		return SyncReport{}, err
	}
	zoneText, err := BuildCoreDNSZone(req)
	if err != nil {
		return SyncReport{}, err
	}
	pdnsBody, err := BuildPowerDNSRRsets(req)
	if err != nil {
		return SyncReport{}, err
	}

	report := SyncReport{
		Zone:         ensureFQDN(req.Zone),
		LeaseCount:   len(req.Leases),
		KeaConfig:    keaCfg,
		CoreDNSZone:  zoneText,
		PowerDNSBody: pdnsBody,
		Targets:      []TargetStatus{{Target: "coredns", Synced: true, Code: http.StatusOK, Message: "zonefile generated"}},
	}

	if strings.TrimSpace(s.targets.KeaURL) != "" {
		status, err := s.pushKea(ctx, keaCfg)
		report.Targets = append(report.Targets, status)
		if err != nil {
			return report, err
		}
	}

	if strings.TrimSpace(s.targets.PowerDNSURL) != "" {
		status, err := s.pushPowerDNS(ctx, req.Zone, pdnsBody)
		report.Targets = append(report.Targets, status)
		if err != nil {
			return report, err
		}
	}

	if strings.TrimSpace(s.targets.TechnitiumURL) != "" {
		status, err := s.pushTechnitium(ctx, req)
		report.Targets = append(report.Targets, status)
		if err != nil {
			return report, err
		}
	}

	return report, nil
}

func (s *Syncer) pushKea(ctx context.Context, keaCfg KeaConfig) (TargetStatus, error) {
	payload := struct {
		Command   string    `json:"command"`
		Service   []string  `json:"service"`
		Arguments KeaConfig `json:"arguments"`
	}{
		Command:   "config-set",
		Service:   []string{"dhcp4"},
		Arguments: keaCfg,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return TargetStatus{Target: "kea"}, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(s.targets.KeaURL, "/"), bytes.NewReader(raw))
	if err != nil {
		return TargetStatus{Target: "kea"}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := s.httpClient.Do(httpReq)
	if err != nil {
		return TargetStatus{Target: "kea", Message: err.Error()}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		err := fmt.Errorf("kea returned status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		return TargetStatus{Target: "kea", Code: resp.StatusCode, Message: err.Error()}, err
	}
	return TargetStatus{Target: "kea", Synced: true, Code: resp.StatusCode, Message: "config-set applied"}, nil
}

func (s *Syncer) pushPowerDNS(ctx context.Context, zone string, update PowerDNSZoneUpdate) (TargetStatus, error) {
	raw, err := json.Marshal(update)
	if err != nil {
		return TargetStatus{Target: "powerdns"}, err
	}
	endpoint := fmt.Sprintf(
		"%s/api/v1/servers/%s/zones/%s",
		strings.TrimRight(s.targets.PowerDNSURL, "/"),
		url.PathEscape(s.targets.PowerDNSServerID),
		url.PathEscape(ensureFQDN(zone)),
	)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPatch, endpoint, bytes.NewReader(raw))
	if err != nil {
		return TargetStatus{Target: "powerdns"}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if s.targets.PowerDNSAPIKey != "" {
		httpReq.Header.Set("X-API-Key", s.targets.PowerDNSAPIKey)
	}
	resp, err := s.httpClient.Do(httpReq)
	if err != nil {
		return TargetStatus{Target: "powerdns", Message: err.Error()}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		err := fmt.Errorf("powerdns returned status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		return TargetStatus{Target: "powerdns", Code: resp.StatusCode, Message: err.Error()}, err
	}
	return TargetStatus{Target: "powerdns", Synced: true, Code: resp.StatusCode, Message: "rrsets patched"}, nil
}

func (s *Syncer) pushTechnitium(ctx context.Context, req SyncRequest) (TargetStatus, error) {
	baseURL := strings.TrimRight(s.targets.TechnitiumURL, "/")
	zoneName := strings.TrimSuffix(ensureFQDN(req.Zone), ".")
	defaultTTL := req.DefaultTTL
	if defaultTTL == 0 {
		defaultTTL = 300
	}

	for _, lease := range req.Leases {
		ttl := lease.TTL
		if ttl == 0 {
			ttl = defaultTTL
		}
		fqdnNoDot := strings.TrimSuffix(recordFQDN(lease.Hostname, ensureFQDN(req.Zone)), ".")
		dnsParams := url.Values{}
		dnsParams.Set("token", s.targets.TechnitiumToken)
		dnsParams.Set("domain", fqdnNoDot)
		dnsParams.Set("zone", zoneName)
		dnsParams.Set("type", "A")
		dnsParams.Set("ipAddress", strings.TrimSpace(lease.IP))
		dnsParams.Set("ttl", strconv.FormatUint(uint64(ttl), 10))
		dnsParams.Set("overwrite", "true")

		if code, err := s.callTechnitium(ctx, baseURL+"/api/zones/records/add?"+dnsParams.Encode()); err != nil {
			return TargetStatus{Target: "technitium", Code: code, Message: err.Error()}, err
		}

		dhcpParams := url.Values{}
		dhcpParams.Set("token", s.targets.TechnitiumToken)
		dhcpParams.Set("name", lease.SubnetCIDR)
		dhcpParams.Set("hardwareAddress", strings.TrimSpace(lease.MAC))
		dhcpParams.Set("ipAddress", strings.TrimSpace(lease.IP))
		dhcpParams.Set("hostName", strings.TrimSpace(lease.Hostname))

		if code, err := s.callTechnitium(ctx, baseURL+"/api/dhcp/scopes/addReservedLease?"+dhcpParams.Encode()); err != nil {
			return TargetStatus{Target: "technitium", Code: code, Message: err.Error()}, err
		}
	}

	return TargetStatus{
		Target:  "technitium",
		Synced:  true,
		Code:    http.StatusOK,
		Message: fmt.Sprintf("%d lease(s) synced", len(req.Leases)),
	}, nil
}

func (s *Syncer) callTechnitium(ctx context.Context, endpoint string) (int, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
	if err != nil {
		return 0, err
	}
	resp, err := s.httpClient.Do(httpReq)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("technitium returned status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var parsed struct {
		Status       string `json:"status"`
		ErrorMessage string `json:"errorMessage"`
	}
	if len(bytes.TrimSpace(body)) > 0 && json.Unmarshal(body, &parsed) == nil {
		if parsed.Status != "" && !strings.EqualFold(parsed.Status, "ok") {
			return resp.StatusCode, fmt.Errorf("technitium api error (%s): %s", parsed.Status, parsed.ErrorMessage)
		}
	}
	return resp.StatusCode, nil
}
