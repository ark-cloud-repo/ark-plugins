package syncer

import "time"

type LeaseRecord struct {
	Hostname   string `json:"hostname"`
	IP         string `json:"ip"`
	MAC        string `json:"mac"`
	SubnetCIDR string `json:"subnetCidr"`
	Gateway    string `json:"gateway,omitempty"`
	SubnetID   int    `json:"subnetId,omitempty"`
	TTL        uint32 `json:"ttl,omitempty"`
}

type SyncRequest struct {
	Zone       string        `json:"zone"`
	Serial     uint32        `json:"serial,omitempty"`
	Nameserver string        `json:"nameserver,omitempty"`
	AdminEmail string        `json:"adminEmail,omitempty"`
	DefaultTTL uint32        `json:"defaultTtl,omitempty"`
	Leases     []LeaseRecord `json:"leases"`
}

type KeaReservation struct {
	HWAddress string `json:"hw-address"`
	IPAddress string `json:"ip-address"`
	Hostname  string `json:"hostname"`
}

type KeaOptionData struct {
	Name string `json:"name"`
	Data string `json:"data"`
}

type KeaSubnet4 struct {
	ID           int              `json:"id"`
	Subnet       string           `json:"subnet"`
	OptionData   []KeaOptionData  `json:"option-data,omitempty"`
	Reservations []KeaReservation `json:"reservations"`
}

type KeaDhcp4 struct {
	Subnet4 []KeaSubnet4 `json:"subnet4"`
}

type KeaConfig struct {
	Dhcp4 KeaDhcp4 `json:"Dhcp4"`
}

type PowerDNSRecord struct {
	Content  string `json:"content"`
	Disabled bool   `json:"disabled"`
}

type PowerDNSRRset struct {
	Name       string           `json:"name"`
	Type       string           `json:"type"`
	TTL        uint32           `json:"ttl"`
	Changetype string           `json:"changetype"`
	Records    []PowerDNSRecord `json:"records"`
}

type PowerDNSZoneUpdate struct {
	RRsets []PowerDNSRRset `json:"rrsets"`
}

type TargetsConfig struct {
	KeaURL                    string
	PowerDNSURL               string
	PowerDNSAPIKey            string
	PowerDNSServerID          string
	TechnitiumURL             string
	TechnitiumToken           string
	AllowUnsafeTargetsForTest bool
}

type TargetStatus struct {
	Target     string `json:"target"`
	Configured bool   `json:"configured,omitempty"`
	Synced     bool   `json:"synced"`
	Code       int    `json:"code,omitempty"`
	Message    string `json:"message,omitempty"`
}

type SyncStatus struct {
	Zone         string         `json:"zone"`
	LeaseCount   int            `json:"leaseCount"`
	LastSerial   uint32         `json:"lastSerial"`
	Targets      []TargetStatus `json:"targets"`
	LastSyncedAt *time.Time     `json:"lastSyncedAt,omitempty"`
	LastError    string         `json:"lastError,omitempty"`
}

type SyncReport struct {
	Zone         string             `json:"zone"`
	Serial       uint32             `json:"serial,omitempty"`
	LeaseCount   int                `json:"leaseCount"`
	KeaConfig    KeaConfig          `json:"keaConfig"`
	CoreDNSZone  string             `json:"coreDnsZone"`
	PowerDNSBody PowerDNSZoneUpdate `json:"powerDnsBody"`
	Targets      []TargetStatus     `json:"targets"`
}
