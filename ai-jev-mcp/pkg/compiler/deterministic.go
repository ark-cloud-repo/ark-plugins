package compiler

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

var (
	reNamed     = regexp.MustCompile(`(?i)\b(?:named|called|name)\s+([a-z0-9][a-z0-9-]{0,62})`)
	reTarget    = regexp.MustCompile(`(?i)\b(?:vm|virtual\s*machine|pod|vpc|subnet|volume|disk|floating\s*ip|fip)\s+([a-z0-9][a-z0-9-]{0,62})`)
	reKorTarget = regexp.MustCompile(`([a-z0-9][a-z0-9-]{1,62})`)
	reCIDR      = regexp.MustCompile(`\b(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})\b`)
	reIP        = regexp.MustCompile(`\b(\d{1,3}(?:\.\d{1,3}){3})\b`)
	reVCPU      = regexp.MustCompile(`(?i)\b(\d+)\s*(?:vcpu|cpu|cores?)\b`)
	reMemGiB    = regexp.MustCompile(`(?i)\b(\d+)\s*(?:gb|gib|g)\s*(?:ram|mem|memory)?\b`)
	reSizeGiB   = regexp.MustCompile(`(?i)\b(\d+)\s*(?:gb|gib)\b`)
	reVLAN      = regexp.MustCompile(`(?i)\bvlan\s*(\d{1,4})\b`)
	reSplitConj = regexp.MustCompile(`(?i)\s*(?:;|&&|\bthen\b|\band\b|,|\s+그리고\s+|\s+하고\s+)\s*`)
)

func CompileDeterministicWithContext(input CompileInput, fallbackReason string) (TransactionRequest, error) {
	prompt := strings.TrimSpace(input.Prompt)
	if prompt == "" {
		return TransactionRequest{}, ErrEmptyPrompt
	}
	tenant := normalizeTenant(input.TenantID)
	clauses := splitClauses(prompt)

	batchVPC := ""
	batchSubnet := ""
	batchSubnetCIDR := ""
	usedIPs := make(map[string]bool)
	if input.TenantContext != nil {
		for _, ip := range input.TenantContext.AllocatedIPs {
			usedIPs[strings.TrimSpace(ip)] = true
		}
		for _, sub := range input.TenantContext.Subnets {
			if sub.GatewayIP != "" {
				usedIPs[strings.TrimSpace(sub.GatewayIP)] = true
			}
		}
		for _, wl := range input.TenantContext.Workloads {
			if wl.IPAddress != "" {
				usedIPs[strings.TrimSpace(wl.IPAddress)] = true
			}
		}
	}

	rawOps := make([]TransactionOperation, 0, len(clauses))
	for idx, clause := range clauses {
		op := compileClauseWithContext(
			idx+1,
			clause,
			tenant,
			input.TenantContext,
			&batchVPC,
			&batchSubnet,
			&batchSubnetCIDR,
			usedIPs,
		)
		rawOps = append(rawOps, op)
	}

	ops, err := ValidateDecisionOutput(input, rawOps)
	if err != nil {
		return TransactionRequest{}, err
	}

	tags := []string{"deterministic-fallback", "staged-only"}
	if input.TenantContext != nil {
		tags = append(tags, "context-bound")
	}
	summary := fmt.Sprintf("Compiled %d staged operation(s) via deterministic planner", len(ops))

	return BuildStagedTransaction(
		prompt,
		ops,
		summary,
		tags,
		EngineSourceDeterministicFallback,
		"",
		fallbackReason,
	), nil
}

func splitClauses(prompt string) []string {
	parts := reSplitConj.Split(prompt, -1)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return []string{prompt}
	}
	return out
}

func compileClauseWithContext(
	index int,
	clause string,
	tenant string,
	tctx *TenantContext,
	batchVPC *string,
	batchSubnet *string,
	batchSubnetCIDR *string,
	usedIPs map[string]bool,
) TransactionOperation {
	lower := strings.ToLower(clause)
	action := detectAction(lower)
	kind := detectKind(lower)
	target := detectTargetName(clause, kind, index)
	spec := buildContextSpec(clause, lower, kind, action, target, tctx, batchVPC, batchSubnet, batchSubnetCIDR, usedIPs)

	if kind == KindVPC && action == ActionCreate {
		*batchVPC = target
	}
	if kind == KindSubnet && action == ActionCreate {
		*batchSubnet = target
		if cidr, ok := spec["cidr_block"].(string); ok {
			*batchSubnetCIDR = cidr
		}
	}

	return TransactionOperation{
		OperationID: fmt.Sprintf("jev-op-%02d", index),
		Action:      action,
		Kind:        kind,
		TenantID:    tenant,
		TargetName:  target,
		Spec:        spec,
	}
}

func detectAction(lower string) string {
	switch {
	case containsAny(lower, "delete", "remove", "destroy", "drop", "release", "삭제", "제거"):
		return ActionDelete
	case containsAny(lower, "update", "resize", "scale", "patch", "modify", "attach", "수정", "변경", "확장"):
		return ActionUpdate
	default:
		return ActionCreate
	}
}

func detectKind(lower string) string {
	switch {
	case containsAny(lower, "floating ip", "floating-ip", "fip", "공인ip", "플로팅"):
		return KindFloatingIP
	case containsAny(lower, "subnet", "서브넷"):
		return KindSubnet
	case containsAny(lower, "vpc"):
		return KindVPC
	case containsAny(lower, "volume", "disk", "pvc", "storage", "볼륨", "디스크"):
		return KindVolume
	case containsAny(lower, "pod", "container", "function", "파드", "컨테이너"):
		return KindPod
	default:
		return KindVirtualMachine
	}
}

func detectTargetName(clause, kind string, index int) string {
	if m := reNamed.FindStringSubmatch(clause); len(m) == 2 {
		return strings.ToLower(m[1])
	}
	if m := reTarget.FindStringSubmatch(clause); len(m) == 2 {
		candidate := strings.ToLower(m[1])
		if !isStopToken(candidate) && reDNS1123Name.MatchString(candidate) {
			return candidate
		}
	}
	for _, match := range reKorTarget.FindAllString(strings.ToLower(clause), -1) {
		if isStopToken(match) || isSpecToken(match) {
			continue
		}
		if reDNS1123Name.MatchString(match) {
			return match
		}
	}
	prefix := "vm"
	switch kind {
	case KindPod:
		prefix = "pod"
	case KindVPC:
		prefix = "vpc"
	case KindSubnet:
		prefix = "subnet"
	case KindVolume:
		prefix = "vol"
	case KindFloatingIP:
		prefix = "fip"
	}
	return fmt.Sprintf("ghost-%s-%02d", prefix, index)
}

func buildContextSpec(
	clause string,
	lower string,
	kind string,
	action string,
	target string,
	tctx *TenantContext,
	batchVPC *string,
	batchSubnet *string,
	batchSubnetCIDR *string,
	usedIPs map[string]bool,
) map[string]any {
	spec := map[string]any{}
	if action == ActionDelete {
		return spec
	}

	switch kind {
	case KindVirtualMachine, KindPod:
		vcpu := 2
		memMiB := 4096
		img := "ubuntu-24.04-cloudimg"
		if kind == KindPod {
			vcpu = 1
			memMiB = 1024
			img = "ghcr.io/ark-cloud-os/workload:latest"
		}
		if m := reVCPU.FindStringSubmatch(clause); len(m) == 2 {
			if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
				vcpu = n
			}
		}
		if m := reMemGiB.FindStringSubmatch(clause); len(m) == 2 {
			if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
				memMiB = n * 1024
			}
		}
		spec["vcpu"] = vcpu
		spec["memory_mib"] = memMiB
		spec["image_ref"] = img

		subnetID, subnetCIDR := resolveSubnetTarget(tctx, *batchSubnet, *batchSubnetCIDR)
		if subnetID != "" {
			nic := map[string]any{
				"nic_name":  "eth0",
				"subnet_id": subnetID,
			}
			if ip := pickClauseIP(clause); ip != "" {
				nic["ip_address"] = ip
				usedIPs[ip] = true
			} else if ip := allocateFreeIP(subnetCIDR, usedIPs); ip != "" {
				nic["ip_address"] = ip
				usedIPs[ip] = true
			}
			spec["nics"] = []map[string]any{nic}
		}
	case KindVPC:
		cidr := "10.100.0.0/16"
		if m := reCIDR.FindStringSubmatch(clause); len(m) == 2 {
			cidr = m[1]
		}
		spec["cidr_block"] = cidr
		spec["mtu"] = 1400
	case KindSubnet:
		cidr := "10.100.1.0/24"
		if m := reCIDR.FindStringSubmatch(clause); len(m) == 2 {
			cidr = m[1]
		}
		vpcID := *batchVPC
		if vpcID == "" {
			vpcID = defaultVPCID(tctx)
		}
		spec["vpc_id"] = vpcID
		spec["cidr_block"] = cidr
		if prefix, err := netip.ParsePrefix(cidr); err == nil {
			gw := nextHostIP(prefix, prefix.Masked().Addr())
			if gw.IsValid() {
				spec["gateway_ip"] = gw.String()
				usedIPs[gw.String()] = true
			}
		}
		if m := reVLAN.FindStringSubmatch(clause); len(m) == 2 {
			if vlan, err := strconv.Atoi(m[1]); err == nil && vlan > 0 && vlan <= 4094 {
				spec["vlan_id"] = vlan
			}
		}
		spec["nat_outgoing"] = !strings.Contains(lower, "private")
	case KindVolume:
		sizeGiB := 20
		if m := reSizeGiB.FindStringSubmatch(clause); len(m) == 2 {
			if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
				sizeGiB = n
			}
		}
		spec["size_gib"] = sizeGiB
		spec["pool_name"] = defaultPoolName(tctx)
	case KindFloatingIP:
		spec["nic_name"] = "eth0"
		spec["workload_id"] = target
		if ip := pickClauseIP(clause); ip != "" {
			spec["floating_ip"] = ip
		} else {
			spec["floating_ip"] = "203.0.113.50"
		}
	}

	return spec
}

func resolveSubnetTarget(tctx *TenantContext, batchSubnet, batchSubnetCIDR string) (string, string) {
	if batchSubnet != "" {
		return batchSubnet, batchSubnetCIDR
	}
	if tctx != nil && len(tctx.Subnets) > 0 {
		return tctx.Subnets[0].ID, tctx.Subnets[0].CIDRBlock
	}
	return "", ""
}

func pickClauseIP(clause string) string {
	withoutCIDR := reCIDR.ReplaceAllString(clause, "")
	if m := reIP.FindStringSubmatch(withoutCIDR); len(m) == 2 {
		if _, err := netip.ParseAddr(m[1]); err == nil {
			return m[1]
		}
	}
	return ""
}

func allocateFreeIP(cidr string, used map[string]bool) string {
	if cidr == "" {
		return ""
	}
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return ""
	}
	netAddr := prefix.Masked().Addr()
	gateway := nextHostIP(prefix, netAddr)
	if !gateway.IsValid() {
		return ""
	}
	cur := nextHostIP(prefix, gateway)
	for i := 0; i < 250 && cur.IsValid() && prefix.Contains(cur); i++ {
		if !used[cur.String()] {
			return cur.String()
		}
		cur = cur.Next()
	}
	return ""
}

func nextHostIP(prefix netip.Prefix, after netip.Addr) netip.Addr {
	if !after.IsValid() {
		return netip.Addr{}
	}
	cand := after.Next()
	if !prefix.Contains(cand) {
		return netip.Addr{}
	}
	return cand
}

func isStopToken(tok string) bool {
	switch tok {
	case "with", "in", "on", "for", "and", "then", "create", "deploy", "add", "update", "resize", "delete", "remove",
		"vm", "pod", "vpc", "subnet", "volume", "disk", "pvc", "floating", "ip", "fip", "named", "called", "name":
		return true
	default:
		return false
	}
}

func isSpecToken(tok string) bool {
	if _, err := strconv.Atoi(tok); err == nil {
		return true
	}
	if strings.HasSuffix(tok, "vcpu") || strings.HasSuffix(tok, "gb") || strings.HasSuffix(tok, "gib") || strings.HasSuffix(tok, "mb") {
		return true
	}
	return false
}

func containsAny(s string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}
