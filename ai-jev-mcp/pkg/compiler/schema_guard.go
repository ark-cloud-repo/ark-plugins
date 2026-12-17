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
	var clauses []string
	if strings.TrimSpace(input.Prompt) != "" {
		if hasProgressiveActionAmbiguity(input.Prompt, input.TenantContext) {
			return nil, fmt.Errorf("ambiguous progressive reference scope in create clause")
		}
		var err error
		clauses, _, err = splitBoundClausesMaskedWithContext(input.Prompt, input.TenantContext)
		if err != nil {
			return nil, err
		}
		for _, c := range clauses {
			if hasProgressiveActionAmbiguity(c, input.TenantContext) {
				return nil, fmt.Errorf("ambiguous progressive reference scope in create clause")
			}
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

	hasDeleteClause := false
	for _, c := range clauses {
		if detectActionWithContext(c, input.TenantContext) == ActionDelete {
			hasDeleteClause = true
			if hasUnresolvedCreateInDeleteClause(c, input.TenantContext, batchNetworks) {
				return nil, fmt.Errorf("ambiguous unsplit create and delete actions in clause; separate each operation clearly")
			}
		}
	}
	if hasDeleteClause {
		for _, c := range clauses {
			if hasUnresolvedCreateConditionClause(c, input.TenantContext, batchNetworks) {
				return nil, fmt.Errorf("ambiguous unresolved create condition before delete action; separate or resolve the creation step first")
			}
		}
	}

	tenant := normalizeTenant(input.TenantID)
	validated := make([]TransactionOperation, 0, len(ops))
	seenOpIDs := make(map[string]bool, len(ops))

	for i, op := range ops {
		validatedOp, err := validateDecisionOperation(i, op, tenant, input.TenantContext, input.Prompt, batchNetworks, seenOpIDs)
		if err != nil {
			return nil, err
		}
		validated = append(validated, validatedOp)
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
