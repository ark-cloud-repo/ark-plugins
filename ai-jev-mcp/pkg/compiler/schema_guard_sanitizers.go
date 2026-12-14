package compiler

import (
	"fmt"
	"net/netip"
	"strings"
)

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
	maskedPrompt := prompt
	if strings.TrimSpace(prompt) != "" {
		maskedPrompt, _ = maskExplicitWorkloadImagePlaceholders(prompt)
	}

	switch kind {
	case KindVirtualMachine, KindPod:
		existing := findWorkloadContext(tctx, target)
		if existing == nil {
			return nil, false, fmt.Errorf("update workload %q requires existing resource in tenant_context", target)
		}
		if strings.TrimSpace(maskedPrompt) != "" {
			if _, confirmed := scopeConfirmedUpdateClausesForWorkload(maskedPrompt, existing.Name, existing, tctx, extraSubnets...); !confirmed {
				return nil, false, fmt.Errorf("update workload %q is not confirmed as an update target in prompt", existing.Name)
			}
			if !isUpdateTargetConfirmedInPrompt(maskedPrompt, kind, target, raw, tctx, extraSubnets...) {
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
			if !isValidWorkloadImageRef(img) {
				return nil, false, fmt.Errorf("invalid image_ref %q in update patch", img)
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
			nics, err := sanitizeUpdateNICs(rawNICs, existing, maskedPrompt, tctx, extraSubnets)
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
		if strings.TrimSpace(maskedPrompt) != "" && !isUpdateTargetConfirmedInPrompt(maskedPrompt, kind, target, raw, tctx, extraSubnets...) {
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
		if strings.TrimSpace(maskedPrompt) != "" && !isUpdateTargetConfirmedInPrompt(maskedPrompt, kind, target, raw, tctx, extraSubnets...) {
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
		if strings.TrimSpace(maskedPrompt) != "" && !isUpdateTargetConfirmedInPrompt(maskedPrompt, kind, target, raw, tctx, extraSubnets...) {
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
		if strings.TrimSpace(maskedPrompt) != "" && !isUpdateTargetConfirmedInPrompt(maskedPrompt, kind, target, raw, tctx, extraSubnets...) {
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
	} else if !isValidWorkloadImageRef(img) {
		return nil, fmt.Errorf("invalid image_ref %q", img)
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
