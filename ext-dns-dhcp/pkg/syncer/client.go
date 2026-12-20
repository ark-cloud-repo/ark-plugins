package syncer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

var blockedSyncPrefixes = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("10.244.0.0/16"),
	netip.MustParsePrefix("10.96.0.0/12"),
	netip.MustParsePrefix("100.64.0.0/16"),
}

type Syncer struct {
	httpClient     *http.Client
	targets        TargetsConfig
	mu             sync.RWMutex
	lastZone       string
	lastLeaseCount int
	lastSerial     uint32
	lastTargets    []TargetStatus
	lastSyncedAt   *time.Time
	lastError      string
}

func validateTargetIP(ip net.IP) error {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return fmt.Errorf("invalid target ip %v", ip)
	}
	addr = addr.Unmap()
	for _, p := range blockedSyncPrefixes {
		if p.Contains(addr) {
			return fmt.Errorf("target ip %s blocked by ssrf guard (%s)", addr, p)
		}
	}
	return nil
}

func hardenedHTTPClient() *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("target host %s resolved to zero addresses", host)
			}
			for _, ip := range ips {
				if err := validateTargetIP(ip.IP); err != nil {
					return nil, err
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		},
	}
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func NewSyncer(targets TargetsConfig, httpClient *http.Client) *Syncer {
	if httpClient == nil {
		if targets.AllowUnsafeTargetsForTest {
			httpClient = &http.Client{Timeout: 10 * time.Second}
		} else {
			httpClient = hardenedHTTPClient()
		}
	}
	if strings.TrimSpace(targets.PowerDNSServerID) == "" {
		targets.PowerDNSServerID = "localhost"
	}
	return &Syncer{
		httpClient: httpClient,
		targets:    targets,
	}
}

func (s *Syncer) Preview(req SyncRequest) (SyncReport, error) {
	if err := ValidateSyncRequest(req); err != nil {
		return SyncReport{}, err
	}
	s.mu.RLock()
	nextSerial := s.lastSerial + 1
	s.mu.RUnlock()
	if req.Serial == 0 || req.Serial < nextSerial {
		req.Serial = nextSerial
	}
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
	return SyncReport{
		Zone:         ensureFQDN(req.Zone),
		Serial:       req.Serial,
		LeaseCount:   len(req.Leases),
		KeaConfig:    keaCfg,
		CoreDNSZone:  zoneText,
		PowerDNSBody: pdnsBody,
		Targets:      s.defaultTargetStatuses(),
	}, nil
}

func (s *Syncer) defaultTargetStatuses() []TargetStatus {
	return []TargetStatus{
		{Target: "coredns", Configured: true, Synced: false, Message: "zonefile generator ready"},
		{Target: "kea", Configured: strings.TrimSpace(s.targets.KeaURL) != ""},
		{Target: "powerdns", Configured: strings.TrimSpace(s.targets.PowerDNSURL) != ""},
		{Target: "technitium", Configured: strings.TrimSpace(s.targets.TechnitiumURL) != ""},
	}
}

func (s *Syncer) Status() SyncStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	targets := s.lastTargets
	if len(targets) == 0 {
		targets = s.defaultTargetStatuses()
	} else {
		copied := make([]TargetStatus, len(targets))
		copy(copied, targets)
		targets = copied
	}
	var ts *time.Time
	if s.lastSyncedAt != nil {
		v := *s.lastSyncedAt
		ts = &v
	}
	return SyncStatus{
		Zone:         s.lastZone,
		LeaseCount:   s.lastLeaseCount,
		LastSerial:   s.lastSerial,
		Targets:      targets,
		LastSyncedAt: ts,
		LastError:    s.lastError,
	}
}

func (s *Syncer) SyncAll(ctx context.Context, req SyncRequest) (SyncReport, error) {
	s.mu.RLock()
	minSerial := s.lastSerial
	s.mu.RUnlock()
	if req.Serial <= minSerial {
		req.Serial = minSerial + 1
	}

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
		Serial:       req.Serial,
		LeaseCount:   len(req.Leases),
		KeaConfig:    keaCfg,
		CoreDNSZone:  zoneText,
		PowerDNSBody: pdnsBody,
		Targets:      []TargetStatus{{Target: "coredns", Configured: true, Synced: true, Code: http.StatusOK, Message: "zonefile generated"}},
	}

	var syncErr error
	if strings.TrimSpace(s.targets.KeaURL) != "" {
		status, err := s.pushKea(ctx, keaCfg)
		status.Configured = true
		report.Targets = append(report.Targets, status)
		if err != nil {
			syncErr = err
		}
	} else {
		report.Targets = append(report.Targets, TargetStatus{Target: "kea", Configured: false})
	}

	if syncErr == nil && strings.TrimSpace(s.targets.PowerDNSURL) != "" {
		status, err := s.pushPowerDNS(ctx, req.Zone, pdnsBody)
		status.Configured = true
		report.Targets = append(report.Targets, status)
		if err != nil {
			syncErr = err
		}
	} else if strings.TrimSpace(s.targets.PowerDNSURL) == "" {
		report.Targets = append(report.Targets, TargetStatus{Target: "powerdns", Configured: false})
	}

	if syncErr == nil && strings.TrimSpace(s.targets.TechnitiumURL) != "" {
		status, err := s.pushTechnitium(ctx, req)
		status.Configured = true
		report.Targets = append(report.Targets, status)
		if err != nil {
			syncErr = err
		}
	} else if strings.TrimSpace(s.targets.TechnitiumURL) == "" {
		report.Targets = append(report.Targets, TargetStatus{Target: "technitium", Configured: false})
	}

	now := time.Now().UTC()
	s.mu.Lock()
	s.lastZone = report.Zone
	s.lastLeaseCount = report.LeaseCount
	if report.Serial > s.lastSerial {
		s.lastSerial = report.Serial
	}
	copied := make([]TargetStatus, len(report.Targets))
	copy(copied, report.Targets)
	s.lastTargets = copied
	s.lastSyncedAt = &now
	if syncErr != nil {
		s.lastError = syncErr.Error()
	} else {
		s.lastError = ""
	}
	s.mu.Unlock()

	return report, syncErr
}

func classifyTransportError(target string, err error) error {
	if err == nil {
		return nil
	}
	var urlErr *url.Error
	inner := err
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		inner = urlErr.Err
	}
	var netErr net.Error
	if errors.Is(inner, context.DeadlineExceeded) || (errors.As(inner, &netErr) && netErr.Timeout()) {
		return fmt.Errorf("%s request timed out", target)
	}
	if strings.Contains(strings.ToLower(inner.Error()), "blocked by ssrf guard") {
		return fmt.Errorf("%s blocked by ssrf guard", target)
	}
	return fmt.Errorf("%s upstream transport error", target)
}

func sanitizeStatusToken(raw string) string {
	trimmed := strings.TrimSpace(strings.ToLower(raw))
	if trimmed == "" || len(trimmed) > 32 {
		return "error"
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return "error"
		}
	}
	return trimmed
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
		safeErr := fmt.Errorf("kea invalid request configuration")
		return TargetStatus{Target: "kea", Message: safeErr.Error()}, safeErr
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := s.httpClient.Do(httpReq)
	if err != nil {
		safeErr := classifyTransportError("kea", err)
		return TargetStatus{Target: "kea", Message: safeErr.Error()}, safeErr
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		err := fmt.Errorf("kea returned status %d (upstream error)", resp.StatusCode)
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
		safeErr := fmt.Errorf("powerdns invalid request configuration")
		return TargetStatus{Target: "powerdns", Message: safeErr.Error()}, safeErr
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if s.targets.PowerDNSAPIKey != "" {
		httpReq.Header.Set("X-API-Key", s.targets.PowerDNSAPIKey)
	}
	resp, err := s.httpClient.Do(httpReq)
	if err != nil {
		safeErr := classifyTransportError("powerdns", err)
		return TargetStatus{Target: "powerdns", Message: safeErr.Error()}, safeErr
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		err := fmt.Errorf("powerdns returned status %d (upstream error)", resp.StatusCode)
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
		return 0, fmt.Errorf("technitium invalid request configuration")
	}
	resp, err := s.httpClient.Do(httpReq)
	if err != nil {
		return 0, classifyTransportError("technitium", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("technitium returned status %d (upstream error)", resp.StatusCode)
	}
	var parsed struct {
		Status string `json:"status"`
	}
	if len(bytes.TrimSpace(body)) > 0 && json.Unmarshal(body, &parsed) == nil {
		if parsed.Status != "" && !strings.EqualFold(parsed.Status, "ok") {
			return resp.StatusCode, fmt.Errorf("technitium api error (%s)", sanitizeStatusToken(parsed.Status))
		}
	}
	return resp.StatusCode, nil
}
