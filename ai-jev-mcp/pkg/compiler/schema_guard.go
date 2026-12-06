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

func validateCreateCandidate(
	kind string,
	target string,
	raw map[string]any,
	tctx *TenantContext,
	prompt string,
	extraSubnets []string,
) error {
	if strings.TrimSpace(prompt) == "" {
		return nil
	}
	clauses := splitClausesWithContext(prompt, tctx)
	if len(clauses) == 0 {
		return fmt.Errorf("create %s %q is not confirmed by any affirmative create intent in prompt", kind, target)
	}
	matchers := collectCreateTargetMatchers(kind, target, raw)
	prohibited := isTargetProhibitedInPrompt(prompt, matchers, tctx)

	hasMatchingClause := false
	targetExplicitlyAffirmed := false
	for _, c := range clauses {
		if detectActionWithContext(c, tctx) != ActionCreate {
			continue
		}
		core := stripDestinationSubnetPhrases(stripReferenceWorkloadPhrases(c), tctx, extraSubnets)
		if core == "" {
			core = c
		}
		if !hasPositiveCreateIntent(core, c, tctx) {
			continue
		}
		if !clauseSupportsCreateKind(core, kind, tctx) {
			continue
		}
		hasMatchingClause = true
		if clauseMentionsAnyMatcher(c, matchers) {
			targetExplicitlyAffirmed = true
		}
	}
	if !hasMatchingClause {
		return fmt.Errorf("create %s %q is not confirmed by any affirmative create intent in prompt", kind, target)
	}
	if prohibited && !targetExplicitlyAffirmed {
		return fmt.Errorf("create %s %q is prohibited in prompt", kind, target)
	}
	return nil
}

func collectCreateTargetMatchers(kind, target string, raw map[string]any) []string {
	var matchers []string
	seen := make(map[string]bool)
	add := func(v string) {
		low := strings.ToLower(strings.TrimSpace(v))
		if low != "" && !seen[low] {
			seen[low] = true
			matchers = append(matchers, low)
		}
	}
	add(target)
	if kind == KindFloatingIP {
		add(readString(raw["floating_ip"]))
		add(readString(raw["workload_id"]))
	}
	return matchers
}

func clauseMentionsAnyMatcher(segment string, matchers []string) bool {
	for _, m := range matchers {
		if containsWholeIdentifier(segment, m) {
			return true
		}
	}
	return false
}

func hasPositiveCreateIntent(core, full string, tctx *TenantContext) bool {
	if hasCreateAction(core, tctx) || hasCreateAction(full, tctx) {
		return true
	}
	scan := actionScanText(core, tctx)
	return containsAnyWholeWord(scan, "spin", "boot", "allocate", "request", "issue", "new") ||
		containsAny(scan, "구축", "설치", "신규", "할당", "발급")
}

func clauseSupportsCreateKind(core, kind string, tctx *TenantContext) bool {
	scan := actionScanText(core, tctx)
	switch kind {
	case KindFloatingIP:
		return containsAnyWholeWord(scan, "fip", "floating-ip") || strings.Contains(scan, "floating ip") || containsAny(scan, "공인ip", "플로팅")
	case KindSubnet:
		return containsAnyWholeWord(scan, "subnet") || containsAny(scan, "서브넷")
	case KindVPC:
		return containsAnyWholeWord(scan, "vpc")
	case KindVolume:
		return containsAnyWholeWord(scan, "volume", "disk", "pvc", "storage") || containsAny(scan, "볼륨", "디스크")
	case KindPod:
		return containsAnyWholeWord(scan, "pod", "container", "function") || containsAny(scan, "파드", "컨테이너")
	case KindVirtualMachine:
		if containsAnyWholeWord(scan, "vm", "instance", "workload") || strings.Contains(scan, "virtual machine") || containsAny(scan, "가상머신", "인스턴스", "워크로드") {
			return true
		}
		_, hasExplicit, _ := detectExplicitKind(core, tctx)
		return !hasExplicit
	default:
		return false
	}
}

func isSegmentProhibited(seg string, tctx *TenantContext) bool {
	return isClauseNegatedOrProtective(seg, tctx) ||
		hasOpenEnglishNegationScope(seg, tctx) ||
		hasTrailingClauseFinalProhibition(seg, tctx)
}

func isTargetProhibitedInPrompt(prompt string, matchers []string, tctx *TenantContext) bool {
	if len(matchers) == 0 {
		return false
	}
	normalized := normalizePromptText(prompt)
	for _, span := range reParenSpan.FindAllString(normalized, -1) {
		inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(span, "("), ")"))
		if inner != "" && isSegmentProhibited(inner, tctx) && clauseMentionsAnyMatcher(inner, matchers) {
			return true
		}
	}
	for _, block := range joinListAndScopedLines(normalized, tctx) {
		for _, hard := range splitHardClauses(block, tctx) {
			if isSegmentProhibited(hard, tctx) && clauseMentionsAnyMatcher(hard, matchers) {
				return true
			}
			for _, sub := range splitCommaIfActionClausesWithContext(hard, tctx) {
				if isSegmentProhibited(sub, tctx) && clauseMentionsAnyMatcher(sub, matchers) {
					return true
				}
			}
		}
	}
	return false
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

func sanitizeUpdatePatch(
	kind string,
	target string,
	raw map[string]any,
	tctx *TenantContext,
	prompt string,
	extraSubnets []string,
) (map[string]any, bool, error) {
	out := map[string]any{}
	partialNIC := false

	switch kind {
	case KindVirtualMachine, KindPod:
		existing := findWorkloadContext(tctx, target)
		if existing == nil {
			return nil, false, fmt.Errorf("update workload %q requires existing resource in tenant_context", target)
		}
		if strings.TrimSpace(prompt) != "" {
			if _, confirmed := scopeConfirmedUpdateClausesForWorkload(prompt, existing.Name, existing, tctx, extraSubnets...); !confirmed {
				return nil, false, fmt.Errorf("update workload %q is not confirmed as an update target in prompt", existing.Name)
			}
			if !isUpdateTargetConfirmedInPrompt(prompt, kind, target, raw, tctx, extraSubnets...) {
				return nil, false, fmt.Errorf("update %s %q is not confirmed as an update target in prompt", kind, existing.Name)
			}
		}
		if _, exists := raw["vcpu"]; exists {
			vcpu, ok := readPositiveInt(raw["vcpu"])
			if !ok {
				return nil, false, fmt.Errorf("vcpu must be a positive integer")
			}
			out["vcpu"] = vcpu
		}
		if _, exists := raw["memory_mib"]; exists {
			mem, ok := readPositiveInt(raw["memory_mib"])
			if !ok {
				return nil, false, fmt.Errorf("memory_mib must be a positive integer")
			}
			out["memory_mib"] = mem
		}
		if _, exists := raw["image_ref"]; exists {
			img := readString(raw["image_ref"])
			if img == "" {
				return nil, false, fmt.Errorf("image_ref must be non-empty when supplied in update patch")
			}
			out["image_ref"] = img
		}
		if _, exists := raw["node_name"]; exists {
			nodeName := readString(raw["node_name"])
			if nodeName == "" {
				return nil, false, fmt.Errorf("node_name must be non-empty when supplied in update patch")
			}
			out["node_name"] = nodeName
		}
		if rawGPU, exists := raw["gpu_profile"]; exists {
			gpuStr, ok := rawGPU.(string)
			if !ok {
				return nil, false, fmt.Errorf("gpu_profile must be a string")
			}
			out["gpu_profile"] = strings.TrimSpace(gpuStr)
		}
		if rawNICs, exists := raw["nics"]; exists && rawNICs != nil {
			nics, err := sanitizeUpdateNICs(rawNICs, existing, prompt, tctx, extraSubnets)
			if err != nil {
				return nil, false, err
			}
			out["nics"] = nics
			partialNIC = true
		}
	case KindVPC:
		if findVPCContext(tctx, target) == nil {
			return nil, false, fmt.Errorf("update vpc %q requires existing vpc in tenant_context", target)
		}
		if strings.TrimSpace(prompt) != "" && !isUpdateTargetConfirmedInPrompt(prompt, kind, target, raw, tctx, extraSubnets...) {
			return nil, false, fmt.Errorf("update vpc %q is not confirmed as an update target in prompt", target)
		}
		if _, exists := raw["cidr_block"]; exists {
			cidr := readString(raw["cidr_block"])
			if _, err := netip.ParsePrefix(cidr); err != nil {
				return nil, false, fmt.Errorf("invalid vpc cidr_block %q: %w", cidr, err)
			}
			out["cidr_block"] = cidr
		}
		if _, exists := raw["mtu"]; exists {
			mtu, ok := readPositiveInt(raw["mtu"])
			if !ok {
				return nil, false, fmt.Errorf("mtu must be a positive integer")
			}
			out["mtu"] = mtu
		}
	case KindSubnet:
		existing := findSubnetContext(tctx, target)
		if existing == nil || existing.CIDRBlock == "" {
			return nil, false, fmt.Errorf("update subnet %q requires existing subnet in tenant_context", target)
		}
		if strings.TrimSpace(prompt) != "" && !isUpdateTargetConfirmedInPrompt(prompt, kind, target, raw, tctx, extraSubnets...) {
			return nil, false, fmt.Errorf("update subnet %q is not confirmed as an update target in prompt", target)
		}
		effectiveCIDR := existing.CIDRBlock
		if _, exists := raw["cidr_block"]; exists {
			cidr := readString(raw["cidr_block"])
			if _, err := netip.ParsePrefix(cidr); err != nil {
				return nil, false, fmt.Errorf("invalid subnet cidr_block %q: %w", cidr, err)
			}
			out["cidr_block"] = cidr
			effectiveCIDR = cidr
		}
		if _, exists := raw["vpc_id"]; exists {
			vpcID := readString(raw["vpc_id"])
			if vpcID == "" {
				return nil, false, fmt.Errorf("vpc_id must be non-empty when supplied in update patch")
			}
			out["vpc_id"] = vpcID
		}
		if _, exists := raw["gateway_ip"]; exists {
			gw := readString(raw["gateway_ip"])
			prefix, err := netip.ParsePrefix(effectiveCIDR)
			if err != nil {
				return nil, false, fmt.Errorf("invalid effective subnet cidr_block %q: %w", effectiveCIDR, err)
			}
			addr, err := netip.ParseAddr(gw)
			if err != nil || !prefix.Contains(addr) {
				return nil, false, fmt.Errorf("gateway_ip %q must belong to %s", gw, effectiveCIDR)
			}
			out["gateway_ip"] = gw
		}
		if _, exists := raw["vlan_id"]; exists {
			vlan, ok := readPositiveInt(raw["vlan_id"])
			if !ok || vlan > 4094 {
				return nil, false, fmt.Errorf("vlan_id must be between 1 and 4094")
			}
			out["vlan_id"] = vlan
		}
		if rawNat, exists := raw["nat_outgoing"]; exists {
			nat, ok := rawNat.(bool)
			if !ok {
				return nil, false, fmt.Errorf("nat_outgoing must be a boolean")
			}
			out["nat_outgoing"] = nat
		}
	case KindVolume:
		if findVolumeContext(tctx, target) == nil {
			return nil, false, fmt.Errorf("update volume %q requires existing volume in tenant_context", target)
		}
		if strings.TrimSpace(prompt) != "" && !isUpdateTargetConfirmedInPrompt(prompt, kind, target, raw, tctx, extraSubnets...) {
			return nil, false, fmt.Errorf("update volume %q is not confirmed as an update target in prompt", target)
		}
		if _, exists := raw["size_gib"]; exists {
			sizeGiB, ok := readPositiveInt(raw["size_gib"])
			if !ok {
				return nil, false, fmt.Errorf("size_gib must be a positive integer")
			}
			out["size_gib"] = sizeGiB
		}
		if _, exists := raw["pool_name"]; exists {
			pool := readString(raw["pool_name"])
			if pool == "" {
				return nil, false, fmt.Errorf("pool_name must be non-empty when supplied in update patch")
			}
			out["pool_name"] = pool
		} else if _, exists := raw["storage_pool"]; exists {
			pool := readString(raw["storage_pool"])
			if pool == "" {
				return nil, false, fmt.Errorf("storage_pool must be non-empty when supplied in update patch")
			}
			out["pool_name"] = pool
		}
		if _, exists := raw["access_mode"]; exists {
			mode := readString(raw["access_mode"])
			if mode == "" {
				return nil, false, fmt.Errorf("access_mode must be non-empty when supplied in update patch")
			}
			out["access_mode"] = mode
		}
	case KindFloatingIP:
		wlTarget := readString(raw["workload_id"])
		if wlTarget == "" {
			wlTarget = target
		}
		if !floatingIPTargetExists(tctx, target, wlTarget) {
			return nil, false, fmt.Errorf("update floating_ip %q requires existing workload or floating IP in tenant_context", target)
		}
		if strings.TrimSpace(prompt) != "" && !isUpdateTargetConfirmedInPrompt(prompt, kind, target, raw, tctx, extraSubnets...) {
			return nil, false, fmt.Errorf("update floating_ip %q is not confirmed as an update target in prompt", target)
		}
		if _, exists := raw["nic_name"]; exists {
			nicName := readString(raw["nic_name"])
			if nicName == "" {
				return nil, false, fmt.Errorf("nic_name must be non-empty")
			}
			out["nic_name"] = nicName
		}
		if _, exists := raw["workload_id"]; exists {
			out["workload_id"] = wlTarget
		}
		if _, exists := raw["floating_ip"]; exists {
			fip := readString(raw["floating_ip"])
			if _, err := netip.ParseAddr(fip); err != nil {
				return nil, false, fmt.Errorf("invalid floating_ip %q: %w", fip, err)
			}
			out["floating_ip"] = fip
		}
	}

	if len(out) == 0 {
		return nil, false, fmt.Errorf("update %s %q must explicitly change at least one field", kind, target)
	}
	return out, partialNIC, nil
}

func sanitizeWorkloadCreateSpec(
	kind string,
	raw map[string]any,
	tctx *TenantContext,
) (map[string]any, error) {
	out := map[string]any{}
	vcpuDefault := 2
	memDefault := 4096
	imgDefault := "ubuntu-24.04-cloudimg"

	if kind == KindPod {
		vcpuDefault = 1
		memDefault = 1024
		imgDefault = "ghcr.io/ark-cloud-os/workload:latest"
	}

	vcpu, ok := readPositiveInt(raw["vcpu"])
	if !ok {
		if _, exists := raw["vcpu"]; exists {
			return nil, fmt.Errorf("vcpu must be a positive integer")
		}
		vcpu = vcpuDefault
	}
	mem, ok := readPositiveInt(raw["memory_mib"])
	if !ok {
		if _, exists := raw["memory_mib"]; exists {
			return nil, fmt.Errorf("memory_mib must be a positive integer")
		}
		mem = memDefault
	}
	img := readString(raw["image_ref"])
	if img == "" {
		img = imgDefault
	}
	nodeName := readString(raw["node_name"])

	out["vcpu"] = vcpu
	out["memory_mib"] = mem
	out["image_ref"] = img
	if nodeName != "" {
		out["node_name"] = nodeName
	}

	if _, hasRawNICs := raw["nics"]; hasRawNICs {
		nics, err := sanitizeNICs(raw["nics"], tctx)
		if err != nil {
			return nil, err
		}
		if len(nics) > 0 {
			out["nics"] = nics
		}
	} else if nics, err := sanitizeNICs(nil, tctx); err != nil {
		return nil, err
	} else if len(nics) > 0 {
		out["nics"] = nics
	}
	return out, nil
}

func sanitizeSubnetCreateSpec(raw map[string]any, tctx *TenantContext) (map[string]any, error) {
	out := map[string]any{}
	cidr := readString(raw["cidr_block"])
	if cidr == "" {
		cidr = "10.100.1.0/24"
	}
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil, fmt.Errorf("invalid subnet cidr_block %q: %w", cidr, err)
	}
	vpcID := readString(raw["vpc_id"])
	if vpcID == "" {
		vpcID = defaultVPCID(tctx)
	}
	out["vpc_id"] = vpcID
	out["cidr_block"] = cidr

	if gw := readString(raw["gateway_ip"]); gw != "" {
		addr, err := netip.ParseAddr(gw)
		if err != nil || !prefix.Contains(addr) {
			return nil, fmt.Errorf("gateway_ip %q must belong to %s", gw, cidr)
		}
		out["gateway_ip"] = gw
	}

	if vlan, ok := readPositiveInt(raw["vlan_id"]); ok {
		if vlan > 4094 {
			return nil, fmt.Errorf("vlan_id %d exceeds 4094", vlan)
		}
		out["vlan_id"] = vlan
	} else if _, exists := raw["vlan_id"]; exists {
		return nil, fmt.Errorf("vlan_id must be between 1 and 4094")
	}

	if rawNat, exists := raw["nat_outgoing"]; exists {
		nat, ok := rawNat.(bool)
		if !ok {
			return nil, fmt.Errorf("nat_outgoing must be a boolean")
		}
		out["nat_outgoing"] = nat
	} else {
		out["nat_outgoing"] = true
	}
	return out, nil
}

func sanitizeUpdateNICs(raw any, existing *WorkloadContext, prompt string, tctx *TenantContext, extraSubnets []string) ([]map[string]any, error) {
	items, ok := raw.([]any)
	if !ok {
		if typed, okTyped := raw.([]map[string]any); okTyped {
			items = make([]any, len(typed))
			for i, m := range typed {
				items[i] = m
			}
		} else {
			return nil, fmt.Errorf("nics must be an array")
		}
	}
	if len(items) == 0 {
		return nil, fmt.Errorf("nics patch must contain at least one nic")
	}
	allExtraSubnets := append([]string(nil), extraSubnets...)
	for _, item := range items {
		if m, ok := item.(map[string]any); ok {
			if sid := readString(m["subnet_id"]); sid != "" {
				allExtraSubnets = append(allExtraSubnets, sid)
			}
		}
	}
	promptNICs, knownNICs, _, confirmed, err := extractExplicitPromptNICs(prompt, existing.Name, existing, tctx, allExtraSubnets...)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(prompt) != "" && !confirmed {
		return nil, fmt.Errorf("update workload %q is not confirmed as an update target in prompt", existing.Name)
	}
	var allowedPromptNICs map[string]struct{}
	if len(knownNICs) > 1 {
		if len(promptNICs) == 0 {
			return nil, fmt.Errorf("ambiguous subnet rewire for multi-nic workload %q: user prompt must specify an explicit nic_name", existing.Name)
		}
		allowedPromptNICs = make(map[string]struct{}, len(promptNICs))
		for _, n := range promptNICs {
			allowedPromptNICs[n] = struct{}{}
		}
	} else if len(promptNICs) > 0 {
		allowedPromptNICs = make(map[string]struct{}, len(promptNICs))
		for _, n := range promptNICs {
			allowedPromptNICs[n] = struct{}{}
		}
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]map[string]any, 0, len(items))
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("nic entry must be an object")
		}
		nicName := readString(m["nic_name"])
		if nicName == "" {
			return nil, fmt.Errorf("update nic entry requires explicit nic_name")
		}
		canonical, exists := knownNICs[strings.ToLower(nicName)]
		if !exists {
			return nil, fmt.Errorf("update nic %q not found on existing workload %q", nicName, existing.Name)
		}
		if allowedPromptNICs != nil {
			if _, ok := allowedPromptNICs[canonical]; !ok {
				return nil, fmt.Errorf("update nic %q does not match user-specified nic(s) on %q", nicName, existing.Name)
			}
		}
		nicName = canonical
		if _, dup := seen[nicName]; dup {
			return nil, fmt.Errorf("duplicate update nic_name %q", nicName)
		}
		seen[nicName] = struct{}{}
		subnetID := readString(m["subnet_id"])
		if subnetID == "" {
			return nil, fmt.Errorf("nic %s requires subnet_id", nicName)
		}
		entry := map[string]any{
			"nic_name":  nicName,
			"subnet_id": subnetID,
		}
		if ip := readString(m["ip_address"]); ip != "" {
			if _, err := netip.ParseAddr(ip); err != nil {
				return nil, fmt.Errorf("invalid nic ip_address %q: %w", ip, err)
			}
			entry["ip_address"] = ip
		}
		if _, exists := m["vlan_id"]; exists {
			vlan, ok := readPositiveInt(m["vlan_id"])
			if !ok || vlan > 4094 {
				return nil, fmt.Errorf("nic %s vlan_id must be between 1 and 4094", nicName)
			}
			entry["vlan_id"] = vlan
		}
		if mac := readString(m["mac_address"]); mac != "" {
			entry["mac_address"] = mac
		}
		out = append(out, entry)
	}
	return out, nil
}

func sanitizeNICs(raw any, tctx *TenantContext) ([]map[string]any, error) {
	if raw == nil {
		if tctx != nil && len(tctx.Subnets) > 0 {
			nic := map[string]any{
				"nic_name":  "eth0",
				"subnet_id": tctx.Subnets[0].ID,
			}
			if tctx.Subnets[0].NextFreeIP != "" {
				nic["ip_address"] = tctx.Subnets[0].NextFreeIP
			}
			return []map[string]any{nic}, nil
		}
		return nil, nil
	}
	items, ok := raw.([]any)
	if !ok {
		if typed, okTyped := raw.([]map[string]any); okTyped {
			items = make([]any, len(typed))
			for i, m := range typed {
				items[i] = m
			}
		} else {
			return nil, fmt.Errorf("nics must be an array")
		}
	}
	out := make([]map[string]any, 0, len(items))
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("nic entry must be an object")
		}
		nicName := readString(m["nic_name"])
		if nicName == "" {
			nicName = fmt.Sprintf("eth%d", len(out))
		}
		subnetID := readString(m["subnet_id"])
		if subnetID == "" {
			return nil, fmt.Errorf("nic %s requires subnet_id", nicName)
		}
		entry := map[string]any{
			"nic_name":  nicName,
			"subnet_id": subnetID,
		}
		if ip := readString(m["ip_address"]); ip != "" {
			if _, err := netip.ParseAddr(ip); err != nil {
				return nil, fmt.Errorf("invalid nic ip_address %q: %w", ip, err)
			}
			entry["ip_address"] = ip
		}
		if _, exists := m["vlan_id"]; exists {
			vlan, ok := readPositiveInt(m["vlan_id"])
			if !ok || vlan > 4094 {
				return nil, fmt.Errorf("nic %s vlan_id must be between 1 and 4094", nicName)
			}
			entry["vlan_id"] = vlan
		}
		if mac := readString(m["mac_address"]); mac != "" {
			entry["mac_address"] = mac
		}
		out = append(out, entry)
	}
	return out, nil
}
