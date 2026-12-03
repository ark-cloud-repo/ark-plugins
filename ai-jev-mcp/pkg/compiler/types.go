package compiler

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
)

type CompileInput struct {
	Prompt   string `json:"prompt"`
	TenantID string `json:"tenant_id,omitempty"`
}

type TransactionOperation struct {
	OperationID string         `json:"operation_id"`
	Action      string         `json:"action"`
	Kind        string         `json:"kind"`
	TenantID    string         `json:"tenant_id"`
	TargetName  string         `json:"target_name"`
	Spec        map[string]any `json:"spec"`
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
	ResourceDiffs        []GhostResourceDiff `json:"resource_diffs"`
}

type TransactionRequest struct {
	Mode       string                 `json:"mode"`
	Comment    string                 `json:"comment"`
	AutoCommit bool                   `json:"auto_commit"`
	Operations []TransactionOperation `json:"operations"`
	GhostState GhostPreview           `json:"ghost_state"`
}
