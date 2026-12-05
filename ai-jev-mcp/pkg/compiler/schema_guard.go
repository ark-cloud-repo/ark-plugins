package compiler

import (
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"strings"
)

const maxOperationsPerBlueprint = 16

var reDNS1123Name = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func ValidateDecisionOutput(input CompileInput, ops []TransactionOperation) ([]TransactionOperation, error) {
	if len(ops) == 0 {
		return nil, fmt.Errorf("decision must contain at least one operation")
	}
	if len(ops) > maxOperationsPerBlueprint {
		return nil, fmt.Errorf("decision exceeds max %d operations", maxOperationsPerBlueprint)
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
		spec, err := sanitizeSpec(kind, action, target, op.Spec, input.TenantContext)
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
			OperationID: opID,
			Action:      action,
			Kind:        kind,
			TenantID:    tenant,
			TargetName:  target,
			Spec:        spec,
		})
	}

	return validated, nil
}

func BuildStagedTransaction(
	prompt string,
	ops []TransactionOperation,
	decisionSummary string,
	reasoningTags []string,
	engineSource string,
	modelID string,
	fallbackReason string,
) TransactionRequest {
	diffs := make([]GhostResourceDiff, 0, len(ops))
	for _, op := range ops {
		diffs = append(diffs, GhostResourceDiff{
			OperationID: op.OperationID,
			Action:      op.Action,
			Kind:        op.Kind,
			TargetName:  op.TargetName,
			PreviewNote: fmt.Sprintf("Ghost preview: %s %s %q (staged, not committed)", op.Action, op.Kind, op.TargetName),
		})
	}

	summary := strings.TrimSpace(decisionSummary)
	if summary == "" {
		summary = fmt.Sprintf("Staged %d infrastructure operation(s) from intent", len(ops))
	}

	return TransactionRequest{
		Mode:       TransactionModeStaged,
		Comment:    fmt.Sprintf("Jev staged ghost blueprint: %s", prompt),
		AutoCommit: false,
		Operations: ops,
		GhostState: GhostPreview{
			StagedOnly:           true,
			AutoCommit:           false,
			RequiresConfirmation: true,
			DryRunBadge:          "STAGED_GHOST_PREVIEW",
			DecisionSummary:      summary,
			ReasoningTags:        sanitizeTags(reasoningTags),
			ResourceDiffs:        diffs,
		},
		EngineSource:   engineSource,
		ModelID:        modelID,
		FallbackReason: fallbackReason,
	}
}

func normalizeTenant(tenant string) string {
	t := strings.TrimSpace(tenant)
	if t == "" {
		return "default"
	}
	return t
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
) (map[string]any, error) {
	out := map[string]any{}
	if action == ActionDelete {
		return out, nil
	}
	if raw == nil {
		raw = map[string]any{}
	}

	switch kind {
	case KindVirtualMachine, KindPod:
		return sanitizeWorkloadSpec(kind, action, target, raw, tctx)
	case KindVPC:
		cidr := readString(raw["cidr_block"])
		if cidr == "" {
			cidr = "10.100.0.0/16"
		}
		if _, err := netip.ParsePrefix(cidr); err != nil {
			return nil, fmt.Errorf("invalid vpc cidr_block %q: %w", cidr, err)
		}
		mtu, ok := readPositiveInt(raw["mtu"])
		if !ok {
			if _, exists := raw["mtu"]; exists {
				return nil, fmt.Errorf("mtu must be a positive integer")
			}
			mtu = 1400
		}
		out["cidr_block"] = cidr
		out["mtu"] = mtu
	case KindSubnet:
		return sanitizeSubnetSpec(action, target, raw, tctx)
	case KindVolume:
		sizeGiB, ok := readPositiveInt(raw["size_gib"])
		if !ok {
			if _, exists := raw["size_gib"]; exists {
				return nil, fmt.Errorf("size_gib must be a positive integer")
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
				return nil, fmt.Errorf("invalid floating_ip %q: %w", fip, err)
			}
			out["floating_ip"] = fip
		}
	}

	return out, nil
}

func sanitizeWorkloadSpec(
	kind string,
	action string,
	target string,
	raw map[string]any,
	tctx *TenantContext,
) (map[string]any, error) {
	out := map[string]any{}
	vcpuDefault := 2
	memDefault := 4096
	imgDefault := "ubuntu-24.04-cloudimg"
	nodeDefault := ""
	var existingNICs []map[string]any

	if kind == KindPod {
		vcpuDefault = 1
		memDefault = 1024
		imgDefault = "ghcr.io/ark-cloud-os/workload:latest"
	}

	if action == ActionUpdate {
		existing := findWorkloadContext(tctx, target)
		if existing == nil || existing.VCPU <= 0 || existing.MemoryMiB <= 0 || strings.TrimSpace(existing.ImageRef) == "" {
			return nil, fmt.Errorf("update workload %q requires complete existing spec in tenant_context", target)
		}
		vcpuDefault = existing.VCPU
		memDefault = existing.MemoryMiB
		imgDefault = existing.ImageRef
		nodeDefault = existing.NodeName
		for _, n := range existing.NICs {
			entry := map[string]any{
				"nic_name":  n.NICName,
				"subnet_id": n.SubnetID,
			}
			if n.IPAddress != "" {
				entry["ip_address"] = n.IPAddress
			}
			if n.VLANID > 0 {
				entry["vlan_id"] = int(n.VLANID)
			}
			if n.FloatingIP != "" {
				entry["floating_ip"] = n.FloatingIP
			}
			existingNICs = append(existingNICs, entry)
		}
		if len(existingNICs) == 0 && existing.SubnetID != "" {
			nic := map[string]any{"nic_name": "eth0", "subnet_id": existing.SubnetID}
			if existing.IPAddress != "" {
				nic["ip_address"] = existing.IPAddress
			}
			existingNICs = []map[string]any{nic}
		}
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
	if nodeName == "" {
		nodeName = nodeDefault
	}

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
	} else if action == ActionUpdate {
		if len(existingNICs) > 0 {
			out["nics"] = existingNICs
		}
	} else if nics, err := sanitizeNICs(nil, tctx); err != nil {
		return nil, err
	} else if len(nics) > 0 {
		out["nics"] = nics
	}
	return out, nil
}

func sanitizeSubnetSpec(action, target string, raw map[string]any, tctx *TenantContext) (map[string]any, error) {
	out := map[string]any{}
	var existing *SubnetContext
	if action == ActionUpdate {
		existing = findSubnetContext(tctx, target)
		if existing == nil || existing.CIDRBlock == "" {
			return nil, fmt.Errorf("update subnet %q requires existing subnet in tenant_context", target)
		}
	}

	cidr := readString(raw["cidr_block"])
	if cidr == "" {
		if existing != nil {
			cidr = existing.CIDRBlock
		} else {
			cidr = "10.100.1.0/24"
		}
	}
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil, fmt.Errorf("invalid subnet cidr_block %q: %w", cidr, err)
	}
	vpcID := readString(raw["vpc_id"])
	if vpcID == "" {
		if existing != nil && existing.VPCID != "" {
			vpcID = existing.VPCID
		} else {
			vpcID = defaultVPCID(tctx)
		}
	}
	out["vpc_id"] = vpcID
	out["cidr_block"] = cidr

	gw := readString(raw["gateway_ip"])
	if gw == "" && existing != nil {
		gw = existing.GatewayIP
	}
	if gw != "" {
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
	} else if existing != nil && existing.VLANID > 0 {
		out["vlan_id"] = int(existing.VLANID)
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
		out = append(out, entry)
	}
	return out, nil
}

func sanitizeTags(tags []string) []string {
	if len(tags) == 0 {
		return nil
	}
	out := make([]string, 0, len(tags))
	for _, t := range tags {
		trimmed := strings.TrimSpace(t)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func defaultVPCID(tctx *TenantContext) string {
	if tctx != nil && len(tctx.VPCs) > 0 && strings.TrimSpace(tctx.VPCs[0].ID) != "" {
		return strings.TrimSpace(tctx.VPCs[0].ID)
	}
	return "vpc-default"
}

func defaultPoolName(tctx *TenantContext) string {
	if tctx != nil && len(tctx.StoragePools) > 0 && strings.TrimSpace(tctx.StoragePools[0].Name) != "" {
		return strings.TrimSpace(tctx.StoragePools[0].Name)
	}
	return "local-path"
}

func readString(v any) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

func readPositiveInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, n > 0
	case int64:
		if n <= 0 || n > math.MaxInt {
			return 0, false
		}
		return int(n), true
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n <= 0 || n != math.Trunc(n) || n > float64(math.MaxInt) {
			return 0, false
		}
		return int(n), true
	default:
		return 0, false
	}
}
