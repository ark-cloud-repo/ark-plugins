package compiler

import (
	"fmt"
	"strings"
)

func validateDecisionOperation(
	index int,
	op TransactionOperation,
	tenant string,
	tctx *TenantContext,
	prompt string,
	batchNetworks []string,
	seenOpIDs map[string]bool,
) (TransactionOperation, error) {
	action, err := normalizeAction(op.Action)
	if err != nil {
		return TransactionOperation{}, fmt.Errorf("operation[%d]: %w", index, err)
	}
	kind, err := validateAllowedKind(op.Kind)
	if err != nil {
		return TransactionOperation{}, fmt.Errorf("operation[%d]: %w", index, err)
	}
	target := strings.ToLower(strings.TrimSpace(op.TargetName))
	if !reDNS1123Name.MatchString(target) {
		return TransactionOperation{}, fmt.Errorf("operation[%d]: invalid DNS-1123 target_name %q", index, op.TargetName)
	}
	spec, partialNIC, err := sanitizeSpec(kind, action, target, op.Spec, tctx, prompt, batchNetworks)
	if err != nil {
		return TransactionOperation{}, fmt.Errorf("operation[%d]: %w", index, err)
	}

	opID := strings.TrimSpace(op.OperationID)
	if opID == "" {
		opID = fmt.Sprintf("jev-op-%02d", index+1)
	}
	if seenOpIDs[opID] {
		return TransactionOperation{}, fmt.Errorf("operation[%d]: duplicate operation_id %q", index, opID)
	}
	seenOpIDs[opID] = true

	return TransactionOperation{
		OperationID:      opID,
		Action:           action,
		Kind:             kind,
		TenantID:         tenant,
		TargetName:       target,
		Spec:             spec,
		PartialNicRewire: partialNIC,
		PatchUpdate:      action == ActionUpdate,
	}, nil
}
