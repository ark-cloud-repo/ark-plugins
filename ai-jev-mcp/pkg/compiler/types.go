package compiler

import (
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	TransactionModeStaged = "TRANSACTION_MODE_STAGED"

	ActionCreate = "OPERATION_ACTION_CREATE"
	ActionUpdate = "OPERATION_ACTION_UPDATE"
	ActionDelete = "OPERATION_ACTION_DELETE"

	KindVirtualMachine = "RESOURCE_KIND_VIRTUAL_MACHINE"
	KindPod            = "RESOURCE_KIND_POD"
	KindVPC            = "RESOURCE_KIND_VPC"
	KindSubnet         = "RESOURCE_KIND_SUBNET"
	KindFloatingIP     = "RESOURCE_KIND_FLOATING_IP"
	KindVolume         = "RESOURCE_KIND_VOLUME"

	EngineSourceGemini                = "DECISION_ENGINE_SOURCE_GEMINI"
	EngineSourceDeterministicFallback = "DECISION_ENGINE_SOURCE_DETERMINISTIC_FALLBACK"

	DefaultGeminiModel       = "gemini-3.5-flash-lite"
	DefaultGeminiBaseURL     = "https://generativelanguage.googleapis.com"
	DefaultGeminiTimeoutMs   = 8000
	DefaultMaxBodyBytes      = 65536
	DefaultMaxConcurrent     = 4
	DefaultBodyReadTimeoutMs = 5000
)

type VPCContext struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	CIDRBlock string `json:"cidr_block"`
}

type SubnetContext struct {
	ID         string `json:"id"`
	VPCID      string `json:"vpc_id"`
	Name       string `json:"name"`
	CIDRBlock  string `json:"cidr_block"`
	GatewayIP  string `json:"gateway_ip,omitempty"`
	VLANID     uint32 `json:"vlan_id,omitempty"`
	NextFreeIP string `json:"next_free_ip,omitempty"`
}

type NICContext struct {
	NICName    string `json:"nic_name"`
	SubnetID   string `json:"subnet_id"`
	IPAddress  string `json:"ip_address,omitempty"`
	MACAddress string `json:"mac_address,omitempty"`
	VLANID     uint32 `json:"vlan_id,omitempty"`
	FloatingIP string `json:"floating_ip,omitempty"`
}

type VolumeContext struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	PoolName   string `json:"pool_name,omitempty"`
	SizeGiB    int    `json:"size_gib,omitempty"`
	MountPath  string `json:"mount_path,omitempty"`
	Bootable   bool   `json:"bootable,omitempty"`
	AccessMode string `json:"access_mode,omitempty"`
}

type WorkloadContext struct {
	ID         string          `json:"id"`
	Name       string          `json:"name"`
	Kind       string          `json:"kind"`
	VCPU       int             `json:"vcpu,omitempty"`
	MemoryMiB  int             `json:"memory_mib,omitempty"`
	ImageRef   string          `json:"image_ref,omitempty"`
	GPUProfile string          `json:"gpu_profile,omitempty"`
	NodeName   string          `json:"node_name,omitempty"`
	SubnetID   string          `json:"subnet_id,omitempty"`
	IPAddress  string          `json:"ip_address,omitempty"`
	NICs       []NICContext    `json:"nics,omitempty"`
	Volumes    []VolumeContext `json:"volumes,omitempty"`
	Status     string          `json:"status,omitempty"`
}

type StoragePoolContext struct {
	Name      string `json:"name"`
	CSIDriver string `json:"csi_driver,omitempty"`
}

type TenantContext struct {
	TenantID     string               `json:"tenant_id"`
	VPCs         []VPCContext         `json:"vpcs,omitempty"`
	Subnets      []SubnetContext      `json:"subnets,omitempty"`
	Workloads    []WorkloadContext    `json:"workloads,omitempty"`
	Volumes      []VolumeContext      `json:"volumes,omitempty"`
	StoragePools []StoragePoolContext `json:"storage_pools,omitempty"`
	AllocatedIPs []string             `json:"allocated_ips,omitempty"`
}

type Config struct {
	APIKey                 string
	AuthToken              string
	Model                  string
	BaseURL                string
	AllowedHosts           []string
	AllowLocalTestEndpoint bool
	Timeout                time.Duration
	BodyReadTimeout        time.Duration
	MaxBodyBytes           int64
	MaxConcurrent          int
	HTTPClient             *http.Client
}

func ConfigFromEnv() Config {
	model := strings.TrimSpace(os.Getenv("GEMINI_MODEL"))
	if model == "" {
		model = DefaultGeminiModel
	}
	baseURL := strings.TrimSpace(os.Getenv("GEMINI_BASE_URL"))
	if baseURL == "" {
		baseURL = DefaultGeminiBaseURL
	}
	timeoutMs := DefaultGeminiTimeoutMs
	if raw := strings.TrimSpace(os.Getenv("GEMINI_TIMEOUT_MS")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			timeoutMs = parsed
		}
	}
	allowedHosts := []string{"generativelanguage.googleapis.com"}
	if rawHosts := strings.TrimSpace(os.Getenv("GEMINI_ALLOWED_HOSTS")); rawHosts != "" {
		var parsed []string
		for _, h := range strings.Split(rawHosts, ",") {
			if trimmed := strings.ToLower(strings.TrimSpace(h)); trimmed != "" {
				parsed = append(parsed, trimmed)
			}
		}
		if len(parsed) > 0 {
			allowedHosts = parsed
		}
	}
	maxBody := int64(DefaultMaxBodyBytes)
	if raw := strings.TrimSpace(os.Getenv("MCP_MAX_BODY_BYTES")); raw != "" {
		if parsed, err := strconv.ParseInt(raw, 10, 64); err == nil && parsed > 0 {
			maxBody = parsed
		}
	}
	maxConc := DefaultMaxConcurrent
	if raw := strings.TrimSpace(os.Getenv("MCP_MAX_CONCURRENT")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			maxConc = parsed
		}
	}
	bodyReadMs := DefaultBodyReadTimeoutMs
	if raw := strings.TrimSpace(os.Getenv("MCP_BODY_READ_TIMEOUT_MS")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			bodyReadMs = parsed
		}
	}
	return Config{
		APIKey:          strings.TrimSpace(os.Getenv("GEMINI_API_KEY")),
		AuthToken:       strings.TrimSpace(os.Getenv("JEV_MCP_AUTH_TOKEN")),
		Model:           model,
		BaseURL:         strings.TrimRight(baseURL, "/"),
		AllowedHosts:    allowedHosts,
		Timeout:         time.Duration(timeoutMs) * time.Millisecond,
		BodyReadTimeout: time.Duration(bodyReadMs) * time.Millisecond,
		MaxBodyBytes:    maxBody,
		MaxConcurrent:   maxConc,
	}
}

type CompileInput struct {
	Prompt        string         `json:"prompt"`
	TenantID      string         `json:"tenant_id,omitempty"`
	TenantContext *TenantContext `json:"tenant_context,omitempty"`
}

type TransactionOperation struct {
	OperationID      string         `json:"operation_id"`
	Action           string         `json:"action"`
	Kind             string         `json:"kind"`
	TenantID         string         `json:"tenant_id"`
	TargetName       string         `json:"target_name"`
	Spec             map[string]any `json:"spec"`
	PartialNicRewire bool           `json:"partial_nic_rewire,omitempty"`
	PatchUpdate      bool           `json:"patch_update,omitempty"`
}

type GhostResourceDiff struct {
	OperationID string `json:"operation_id"`
	Action      string `json:"action"`
	Kind        string `json:"kind"`
	TargetName  string `json:"target_name"`
	PreviewNote string `json:"preview_note"`
}

type GhostPreview struct {
	StagedOnly           bool                `json:"staged_only"`
	AutoCommit           bool                `json:"auto_commit"`
	RequiresConfirmation bool                `json:"requires_confirmation"`
	DryRunBadge          string              `json:"dry_run_badge"`
	DecisionSummary      string              `json:"decision_summary,omitempty"`
	ReasoningTags        []string            `json:"reasoning_tags,omitempty"`
	ResourceDiffs        []GhostResourceDiff `json:"resource_diffs"`
}

type TransactionRequest struct {
	Mode           string                 `json:"mode"`
	Comment        string                 `json:"comment"`
	AutoCommit     bool                   `json:"auto_commit"`
	Operations     []TransactionOperation `json:"operations"`
	GhostState     GhostPreview           `json:"ghost_state"`
	EngineSource   string                 `json:"engine_source"`
	ModelID        string                 `json:"model_id,omitempty"`
	FallbackReason string                 `json:"fallback_reason,omitempty"`
}
