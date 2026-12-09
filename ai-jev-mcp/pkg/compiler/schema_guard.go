package compiler

import (
	"fmt"
	"strings"
)

func ValidateDecisionOutput(input CompileInput, ops []TransactionOperation) ([]TransactionOperation, error) {
	if len(ops) == 0 {
		return nil, fmt.Errorf("decision must contain at least one operation")
	}
	if len(ops) > maxOperationsPerBlueprint {
		return nil, fmt.Errorf("decision exceeds max %d operations", maxOperationsPerBlueprint)
	}
	if strings.TrimSpace(input.Prompt) != "" && hasAmbiguousPromptDisjunction(input.Prompt, input.TenantContext) {
		return nil, fmt.Errorf("prompt contains ambiguous disjunctive choices; specify exact target operations")
	}
	if strings.TrimSpace(input.Prompt) != "" {
		if _, err := splitBoundClausesWithContext(input.Prompt, input.TenantContext); err != nil {
			return nil, err
		}
	}

	var batchNetworks []string
	for _, op := range ops {
		action, aErr := normalizeAction(op.Action)
		kind, kErr := validateAllowedKind(op.Kind)
		if aErr == nil && kErr == nil && action == ActionCreate && (kind == KindSubnet || kind == KindVPC) {
			if tgt := strings.ToLower(strings.TrimSpace(op.TargetName)); tgt != "" {
				batchNetworks = append(batchNetworks, tgt)
			}
		}
	}

	tenant := normalizeTenant(input.TenantID)
	validated := make([]TransactionOperation, 0, len(ops))
	seenOpIDs := make(map[string]bool, len(ops))

	for i, op := range ops {
		action, err := normalizeAction(op.Action)
		if err != nil {
			return nil, fmt.Errorf("operation[%d]: %w", i, err)
		}
		kind, err := validateAllowedKind(op.Kind)
		if err != nil {
			return nil, fmt.Errorf("operation[%d]: %w", i, err)
		}
		target := strings.ToLower(strings.TrimSpace(op.TargetName))
		if !reDNS1123Name.MatchString(target) {
			return nil, fmt.Errorf("operation[%d]: invalid DNS-1123 target_name %q", i, op.TargetName)
		}
		spec, partialNIC, err := sanitizeSpec(kind, action, target, op.Spec, input.TenantContext, input.Prompt, batchNetworks)
		if err != nil {
			return nil, fmt.Errorf("operation[%d]: %w", i, err)
		}

		opID := strings.TrimSpace(op.OperationID)
		if opID == "" {
			opID = fmt.Sprintf("jev-op-%02d", i+1)
		}
		if seenOpIDs[opID] {
			return nil, fmt.Errorf("operation[%d]: duplicate operation_id %q", i, opID)
		}
		seenOpIDs[opID] = true

		validated = append(validated, TransactionOperation{
			OperationID:      opID,
			Action:           action,
			Kind:             kind,
			TenantID:         tenant,
			TargetName:       target,
			Spec:             spec,
			PartialNicRewire: partialNIC,
			PatchUpdate:      action == ActionUpdate,
		})
	}

	if strings.TrimSpace(input.Prompt) != "" {
		required := collectRequiredExplicitCreateTargets(input.Prompt, input.TenantContext, batchNetworks)
		for _, req := range required {
			matched := false
			for _, op := range validated {
				if op.Action != ActionCreate || op.Kind != req.kind {
					continue
				}
				matchers := collectCreateTargetMatchers(op.Kind, op.TargetName, op.Spec)
				if matchesAnyTargetName([]string{req.target}, matchers) {
					matched = true
					break
				}
			}
			if !matched {
				return nil, fmt.Errorf("decision omitted explicitly requested create %s %q from prompt", req.kind, req.target)
			}
		}
	}

	return validated, nil
}
