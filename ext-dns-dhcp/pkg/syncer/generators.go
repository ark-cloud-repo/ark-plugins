package syncer

import (
	"fmt"
	"net"
	"sort"
	"strings"
)

func ValidateSyncRequest(req SyncRequest) error {
	zone := strings.TrimSpace(req.Zone)
	if zone == "" {
		return fmt.Errorf("zone is required")
	}
	for i, lease := range req.Leases {
		if strings.TrimSpace(lease.Hostname) == "" {
			return fmt.Errorf("lease[%d]: hostname is required", i)
		}
		ip := net.ParseIP(strings.TrimSpace(lease.IP))
		if ip == nil || ip.To4() == nil {
			return fmt.Errorf("lease[%d]: invalid IPv4 address %q", i, lease.IP)
		}
		if _, err := net.ParseMAC(strings.TrimSpace(lease.MAC)); err != nil {
			return fmt.Errorf("lease[%d]: invalid MAC address %q: %w", i, lease.MAC, err)
		}
		_, ipNet, err := net.ParseCIDR(strings.TrimSpace(lease.SubnetCIDR))
		if err != nil {
			return fmt.Errorf("lease[%d]: invalid subnetCidr %q: %w", i, lease.SubnetCIDR, err)
		}
		if !ipNet.Contains(ip) {
			return fmt.Errorf("lease[%d]: ip %s not inside subnet %s", i, lease.IP, lease.SubnetCIDR)
		}
		if strings.TrimSpace(lease.Gateway) != "" {
			gw := net.ParseIP(strings.TrimSpace(lease.Gateway))
			if gw == nil || gw.To4() == nil {
				return fmt.Errorf("lease[%d]: invalid gateway %q", i, lease.Gateway)
			}
		}
	}
	return nil
}

func BuildKeaDHCP4(req SyncRequest) (KeaConfig, error) {
	if err := ValidateSyncRequest(req); err != nil {
		return KeaConfig{}, err
	}
	type subnetBucket struct {
		id      int
		cidr    string
		gateway string
		leases  []KeaReservation
	}
	buckets := make(map[string]*subnetBucket)
	for _, lease := range req.Leases {
		cidr := strings.TrimSpace(lease.SubnetCIDR)
		b, exists := buckets[cidr]
		if !exists {
			b = &subnetBucket{
				id:      lease.SubnetID,
				cidr:    cidr,
				gateway: strings.TrimSpace(lease.Gateway),
			}
			buckets[cidr] = b
		}
		if b.id == 0 && lease.SubnetID != 0 {
			b.id = lease.SubnetID
		}
		if b.gateway == "" && strings.TrimSpace(lease.Gateway) != "" {
			b.gateway = strings.TrimSpace(lease.Gateway)
		}
		mac, _ := net.ParseMAC(strings.TrimSpace(lease.MAC))
		b.leases = append(b.leases, KeaReservation{
			HWAddress: strings.ToLower(mac.String()),
			IPAddress: strings.TrimSpace(lease.IP),
			Hostname:  strings.TrimSpace(lease.Hostname),
		})
	}

	cidrs := make([]string, 0, len(buckets))
	for cidr := range buckets {
		cidrs = append(cidrs, cidr)
	}
	sort.Slice(cidrs, func(i, j int) bool {
		bi := buckets[cidrs[i]]
		bj := buckets[cidrs[j]]
		if bi.id != bj.id {
			return bi.id < bj.id
		}
		return bi.cidr < bj.cidr
	})

	subnets := make([]KeaSubnet4, 0, len(cidrs))
	for idx, cidr := range cidrs {
		b := buckets[cidr]
		sort.Slice(b.leases, func(i, j int) bool {
			if b.leases[i].IPAddress != b.leases[j].IPAddress {
				return b.leases[i].IPAddress < b.leases[j].IPAddress
			}
			return b.leases[i].Hostname < b.leases[j].Hostname
		})
		id := b.id
		if id == 0 {
			id = idx + 1
		}
		subnet := KeaSubnet4{
			ID:           id,
			Subnet:       b.cidr,
			Reservations: b.leases,
		}
		if b.gateway != "" {
			subnet.OptionData = []KeaOptionData{
				{Name: "routers", Data: b.gateway},
			}
		}
		subnets = append(subnets, subnet)
	}

	return KeaConfig{
		Dhcp4: KeaDhcp4{
			Subnet4: subnets,
		},
	}, nil
}

func BuildCoreDNSZone(req SyncRequest) (string, error) {
	if err := ValidateSyncRequest(req); err != nil {
		return "", err
	}
	zoneFQDN := ensureFQDN(req.Zone)
	ttl := req.DefaultTTL
	if ttl == 0 {
		ttl = 300
	}
	serial := req.Serial
	if serial == 0 {
		serial = 1
	}
	ns := strings.TrimSpace(req.Nameserver)
	if ns == "" {
		ns = "ns1." + zoneFQDN
	} else {
		ns = ensureFQDN(ns)
	}
	admin := strings.TrimSpace(req.AdminEmail)
	if admin == "" {
		admin = "hostmaster." + zoneFQDN
	} else {
		admin = ensureFQDN(strings.ReplaceAll(admin, "@", "."))
	}

	var b strings.Builder
	fmt.Fprintf(&b, "$ORIGIN %s\n", zoneFQDN)
	fmt.Fprintf(&b, "$TTL %d\n", ttl)
	fmt.Fprintf(&b, "@ IN SOA %s %s (\n", ns, admin)
	fmt.Fprintf(&b, "    %d ; serial\n", serial)
	fmt.Fprintf(&b, "    3600 ; refresh\n")
	fmt.Fprintf(&b, "    600 ; retry\n")
	fmt.Fprintf(&b, "    86400 ; expire\n")
	fmt.Fprintf(&b, "    %d ; minimum\n", ttl)
	fmt.Fprintf(&b, ")\n")
	fmt.Fprintf(&b, "@ IN NS %s\n", ns)

	sorted := append([]LeaseRecord(nil), req.Leases...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Hostname != sorted[j].Hostname {
			return sorted[i].Hostname < sorted[j].Hostname
		}
		return sorted[i].IP < sorted[j].IP
	})

	for _, lease := range sorted {
		recordTTL := lease.TTL
		if recordTTL == 0 {
			recordTTL = ttl
		}
		hostLabel := relativeHostLabel(lease.Hostname, zoneFQDN)
		fmt.Fprintf(&b, "%s %d IN A %s\n", hostLabel, recordTTL, strings.TrimSpace(lease.IP))
	}
	return b.String(), nil
}

func BuildPowerDNSRRsets(req SyncRequest) (PowerDNSZoneUpdate, error) {
	if err := ValidateSyncRequest(req); err != nil {
		return PowerDNSZoneUpdate{}, err
	}
	zoneFQDN := ensureFQDN(req.Zone)
	defaultTTL := req.DefaultTTL
	if defaultTTL == 0 {
		defaultTTL = 300
	}

	grouped := make(map[string]PowerDNSRRset)
	for _, lease := range req.Leases {
		fqdn := recordFQDN(lease.Hostname, zoneFQDN)
		ttl := lease.TTL
		if ttl == 0 {
			ttl = defaultTTL
		}
		rrset, ok := grouped[fqdn]
		if !ok {
			rrset = PowerDNSRRset{
				Name:       fqdn,
				Type:       "A",
				TTL:        ttl,
				Changetype: "REPLACE",
			}
		}
		rrset.Records = append(rrset.Records, PowerDNSRecord{
			Content:  strings.TrimSpace(lease.IP),
			Disabled: false,
		})
		grouped[fqdn] = rrset
	}

	names := make([]string, 0, len(grouped))
	for name := range grouped {
		names = append(names, name)
	}
	sort.Strings(names)

	out := PowerDNSZoneUpdate{
		RRsets: make([]PowerDNSRRset, 0, len(names)),
	}
	for _, name := range names {
		rrset := grouped[name]
		sort.Slice(rrset.Records, func(i, j int) bool {
			return rrset.Records[i].Content < rrset.Records[j].Content
		})
		out.RRsets = append(out.RRsets, rrset)
	}
	return out, nil
}

func ensureFQDN(name string) string {
	trimmed := strings.ToLower(strings.TrimSpace(name))
	if trimmed == "" {
		return "."
	}
	if strings.HasSuffix(trimmed, ".") {
		return trimmed
	}
	return trimmed + "."
}

func recordFQDN(hostname, zoneFQDN string) string {
	h := strings.ToLower(strings.TrimSpace(hostname))
	if strings.HasSuffix(h, ".") {
		return h
	}
	zoneNoDot := strings.TrimSuffix(zoneFQDN, ".")
	if h == zoneNoDot || strings.HasSuffix(h, "."+zoneNoDot) {
		return h + "."
	}
	return h + "." + zoneFQDN
}

func relativeHostLabel(hostname, zoneFQDN string) string {
	fqdn := recordFQDN(hostname, zoneFQDN)
	if fqdn == zoneFQDN {
		return "@"
	}
	suffix := "." + zoneFQDN
	if strings.HasSuffix(fqdn, suffix) {
		return strings.TrimSuffix(fqdn, suffix)
	}
	return fqdn
}
