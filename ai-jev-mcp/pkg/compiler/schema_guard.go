package compiler

import (
	"fmt"
	"net/netip"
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

func normalizeAction(raw string) (string, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case ActionCreate, "CREATE":
		return ActionCreate, nil
	case ActionUpdate, "UPDATE":
		return ActionUpdate, nil
	case ActionDelete, "DELETE":
		return ActionDelete, nil
	default:
		return "", fmt.Errorf("unsupported action %q", raw)
	}
}

func validateAllowedKind(raw string) (string, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case KindVirtualMachine, "VIRTUAL_MACHINE":
		return KindVirtualMachine, nil
	case KindPod, "POD":
		return KindPod, nil
	case KindVPC, "VPC":
		return KindVPC, nil
	case KindSubnet, "SUBNET":
		return KindSubnet, nil
	case KindFloatingIP, "FLOATING_IP":
		return KindFloatingIP, nil
	case KindVolume, "VOLUME":
		return KindVolume, nil
	default:
		return "", fmt.Errorf("resource kind %q is not allowed", raw)
	}
}

func sanitizeSpec(
	kind string,
	action string,
	target string,
	raw map[string]any,
	tctx *TenantContext,
	prompt string,
	extraSubnets []string,
) (map[string]any, bool, error) {
	out := map[string]any{}
	if raw == nil {
		raw = map[string]any{}
	}
	if action == ActionDelete {
		if err := validateDeleteCandidate(kind, target, raw, tctx, prompt, extraSubnets); err != nil {
			return nil, false, err
		}
		return out, false, nil
	}
	if action == ActionUpdate {
		return sanitizeUpdatePatch(kind, target, raw, tctx, prompt, extraSubnets)
	}
	if err := validateCreateCandidate(kind, target, raw, tctx, prompt, extraSubnets); err != nil {
		return nil, false, err
	}

	switch kind {
	case KindVirtualMachine, KindPod:
		spec, err := sanitizeWorkloadCreateSpec(kind, raw, tctx)
		return spec, false, err
	case KindVPC:
		cidr := readString(raw["cidr_block"])
		if cidr == "" {
			cidr = "10.100.0.0/16"
		}
		if _, err := netip.ParsePrefix(cidr); err != nil {
			return nil, false, fmt.Errorf("invalid vpc cidr_block %q: %w", cidr, err)
		}
		mtu, ok := readPositiveInt(raw["mtu"])
		if !ok {
			if _, exists := raw["mtu"]; exists {
				return nil, false, fmt.Errorf("mtu must be a positive integer")
			}
			mtu = 1400
		}
		out["cidr_block"] = cidr
		out["mtu"] = mtu
	case KindSubnet:
		spec, err := sanitizeSubnetCreateSpec(raw, tctx)
		return spec, false, err
	case KindVolume:
		sizeGiB, ok := readPositiveInt(raw["size_gib"])
		if !ok {
			if _, exists := raw["size_gib"]; exists {
				return nil, false, fmt.Errorf("size_gib must be a positive integer")
			}
			sizeGiB = 20
		}
		poolName := readString(raw["pool_name"])
		if poolName == "" {
			poolName = readString(raw["storage_pool"])
		}
		if poolName == "" {
			poolName = defaultPoolName(tctx)
		}
		out["size_gib"] = sizeGiB
		out["pool_name"] = poolName
		if mode := readString(raw["access_mode"]); mode != "" {
			out["access_mode"] = mode
		}
	case KindFloatingIP:
		nicName := readString(raw["nic_name"])
		if nicName == "" {
			nicName = "eth0"
		}
		out["nic_name"] = nicName
		workloadID := readString(raw["workload_id"])
		if workloadID == "" {
			workloadID = target
		}
		out["workload_id"] = workloadID
		if fip := readString(raw["floating_ip"]); fip != "" {
			if _, err := netip.ParseAddr(fip); err != nil {
				return nil, false, fmt.Errorf("invalid floating_ip %q: %w", fip, err)
			}
			out["floating_ip"] = fip
		}
	}

	return out, false, nil
}

func validateDeleteCandidate(
	kind string,
	target string,
	raw map[string]any,
	tctx *TenantContext,
	prompt string,
	extraSubnets []string,
) error {
	if strings.TrimSpace(prompt) != "" {
		if !isDeleteTargetConfirmedInPrompt(prompt, kind, target, raw, tctx, extraSubnets...) {
			return fmt.Errorf("delete %s %q is not confirmed as a delete target in prompt", kind, target)
		}
	}
	if tctx == nil {
		return nil
	}
	switch kind {
	case KindVirtualMachine, KindPod:
		wl := findWorkloadContext(tctx, target)
		if (len(tctx.Workloads) > 0 || len(matchingResourceKinds(tctx, target)) > 0) && wl == nil {
			return fmt.Errorf("delete workload %q not found in tenant_context", target)
		}
		if wl != nil && workloadContextKind(wl) != kind {
			return fmt.Errorf("delete %s %q conflicts with workload kind %s in tenant_context", kind, target, workloadContextKind(wl))
		}
	case KindSubnet:
		if (len(tctx.Subnets) > 0 || len(matchingResourceKinds(tctx, target)) > 0) && findSubnetContext(tctx, target) == nil {
			return fmt.Errorf("delete subnet %q not found in tenant_context", target)
		}
	case KindVPC:
		if (len(tctx.VPCs) > 0 || len(matchingResourceKinds(tctx, target)) > 0) && findVPCContext(tctx, target) == nil {
			return fmt.Errorf("delete vpc %q not found in tenant_context", target)
		}
	case KindVolume:
		if (len(tctx.Volumes) > 0 || len(matchingResourceKinds(tctx, target)) > 0) && findVolumeContext(tctx, target) == nil {
			return fmt.Errorf("delete volume %q not found in tenant_context", target)
		}
	}
	return nil
}
