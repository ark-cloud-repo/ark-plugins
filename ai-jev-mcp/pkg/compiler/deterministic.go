package compiler

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

var (
	reNamed   = regexp.MustCompile(`(?i)(?:\b(?:named|called)(?: as)? |\bname(?:[:=] ?| (?:is|as) | ))(` + quotedTokenPattern + `|[a-z0-9][a-z0-9._-]*)`)
	reTarget  = regexp.MustCompile(`(?i)\b(?:vm|virtual\s*machine|pod|vpc|subnet|volume|disk|floating\s*ip|fip)\s*(?:[:=]\s*)?(` + quotedTokenPattern + `|[a-z0-9][a-z0-9._-]*)`)
	reCIDR    = regexp.MustCompile(`\b(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})\b`)
	reVCPU    = regexp.MustCompile(`(?i)\b(\d+)\s*(?:vcpu|cpu|cores?)\b`)
	reMemGiB  = regexp.MustCompile(`(?i)\b(\d+)\s*(?:gb|gib|g)\s*(?:ram|mem|memory)?\b`)
	reSizeGiB = regexp.MustCompile(`(?i)\b(\d+)\s*(?:gb|gib)\b`)
)

type batchRefs struct {
	vpcs        []VPCContext
	subnets     []SubnetContext
	lastVPC     string
	lastSubnet  string
	lastSubCIDR string
}

func CompileDeterministicWithContext(input CompileInput, fallbackReason string) (TransactionRequest, error) {
	prompt := strings.TrimSpace(input.Prompt)
	if prompt == "" {
		return TransactionRequest{}, ErrEmptyPrompt
	}
	if hasAmbiguousPromptDisjunction(prompt, input.TenantContext) {
		return TransactionRequest{}, fmt.Errorf("prompt contains ambiguous disjunctive choices; specify exact target operations")
	}
	tenant := normalizeTenant(input.TenantID)
	clauses := splitClausesWithContext(prompt, input.TenantContext)
	if len(clauses) == 0 {
		return TransactionRequest{}, fmt.Errorf("prompt contains no affirmative infrastructure operation")
	}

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
			for _, nic := range wl.NICs {
				if nic.IPAddress != "" {
					usedIPs[strings.TrimSpace(nic.IPAddress)] = true
				}
			}
		}
	}

	refs := &batchRefs{}
	rawOps := make([]TransactionOperation, 0, len(clauses))
	nextOpIndex := 1
	for _, clause := range clauses {
		clauseOps, err := compileClauseOpsWithContext(
			nextOpIndex,
			clause,
			tenant,
			input.TenantContext,
			refs,
			usedIPs,
		)
		if err != nil {
			return TransactionRequest{}, err
		}
		rawOps = append(rawOps, clauseOps...)
		nextOpIndex += len(clauseOps)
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

func compileClauseOpsWithContext(
	startIndex int,
	clause string,
	tenant string,
	tctx *TenantContext,
	refs *batchRefs,
	usedIPs map[string]bool,
) ([]TransactionOperation, error) {
	if detectActionWithContext(clause, tctx) == ActionCreate {
		if segs := expandCreateClauseSegments(clause, tctx); len(segs) > 1 {
			ops := make([]TransactionOperation, 0, len(segs))
			nextIdx := startIndex
			for _, seg := range segs {
				segOps, err := compileClauseOpsWithContext(nextIdx, seg, tenant, tctx, refs, usedIPs)
				if err != nil {
					return nil, err
				}
				ops = append(ops, segOps...)
				nextIdx += len(segOps)
			}
			return ops, nil
		}
	}
	stripped, vpcRef, subnetRef := extractExplicitRefs(clause)
	if subnetRef == "" {
		stripped, subnetRef = extractImplicitSubnetRef(stripped, tctx, refs)
	}
	cleanedClause := stripped
	action := detectActionWithContext(stripped, tctx)
	var extraClauseSubnets []string
	if subnetRef != "" {
		extraClauseSubnets = append(extraClauseSubnets, subnetRef)
	}
	if vpcRef != "" {
		extraClauseSubnets = append(extraClauseSubnets, vpcRef)
	}
	if refs != nil {
		for _, s := range refs.subnets {
			extraClauseSubnets = append(extraClauseSubnets, s.ID, s.Name)
		}
	}
	if action == ActionUpdate {
		cleanedClause = stripNegatedAndKeepPhrases(stripReferenceWorkloadPhrases(stripped))
	} else if action == ActionDelete {
		cleanedClause = stripNegatedAndKeepPhrases(stripDestinationSubnetPhrases(stripReferenceWorkloadPhrases(stripped), tctx, extraClauseSubnets))
	} else if action == ActionCreate {
		base := stripNegatedAndKeepPhrases(stripReferenceWorkloadPhrases(stripped))
		bound := clauseBoundCreateKinds(base, tctx)
		candKind := ""
		if len(bound) == 1 {
			for k := range bound {
				candKind = k
			}
		} else {
			detKind, _, _ := detectExplicitKind(base, tctx)
			if detKind == KindFloatingIP {
				candKind = KindFloatingIP
			}
		}
		if sc := stripCreateReferenceAndModifierPhrases(stripped, candKind, tctx, extraClauseSubnets, nil); sc != "" {
			cleanedClause = sc
		}
	}
	kind, _, _ := detectExplicitKind(cleanedClause, tctx)
	if action == ActionCreate {
		if bound := clauseBoundCreateKinds(cleanedClause, tctx); len(bound) == 1 {
			for k := range bound {
				kind = k
			}
		}
	}
	if action == ActionUpdate {
		if bKind, bExp, bWorkload := extractBoundUpdateKind(cleanedClause, tctx); bExp || bWorkload {
			kind = bKind
		} else if bound := extractBoundUpdateTargets(clause, tctx, extraClauseSubnets); len(bound) == 1 && !bound[0].ExplicitKind && !bound[0].ExplicitWorkload && tctx != nil {
			kinds := matchingResourceKinds(tctx, bound[0].Target)
			if len(kinds) == 1 {
				kind = kinds[0]
			} else if len(kinds) > 1 {
				inferred, ok := inferExclusiveUpdateKindFromClause(cleanedClause, kinds, bound[0].Target, tctx)
				if !ok {
					return nil, fmt.Errorf("ambiguous update target %q matches multiple resource kinds (%s); specify resource kind", bound[0].Target, strings.Join(kinds, ", "))
				}
				kind = inferred
			}
		}
	}

	type plannedTarget struct {
		kind   string
		target string
	}
	var planned []plannedTarget
	if action == ActionCreate {
		boundKinds := orderedClauseBoundCreateKinds(cleanedClause, tctx)
		if len(boundKinds) == 0 {
			boundKinds = []string{kind}
		}
		if len(boundKinds) == 1 {
			k := boundKinds[0]
			explicitNames, ambiguousName := extractCreateDirectTargetNames(cleanedClause, k, tctx, extraClauseSubnets)
			if ambiguousName {
				return nil, fmt.Errorf("ambiguous create target name in prompt")
			}
			if len(explicitNames) > 0 {
				for _, n := range explicitNames {
					planned = append(planned, plannedTarget{kind: k, target: n})
				}
			} else {
				sanitizedTargetClause := sanitizeCreateNameScan(cleanedClause, k, tctx, extraClauseSubnets)
				planned = append(planned, plannedTarget{kind: k, target: detectTargetName(sanitizedTargetClause, k, startIndex)})
			}
		} else {
			if hasMixedKindSpecConflict(cleanedClause) {
				return nil, fmt.Errorf("ambiguous spec scope across multiple resource kinds in create clause")
			}
			hasExplicitAny := false
			hasMissingAny := false
			perKind := make([][]plannedTarget, len(boundKinds))
			for idx, k := range boundKinds {
				kindClause := cleanedClause
				if sc := stripCreateReferenceAndModifierPhrases(stripped, k, tctx, extraClauseSubnets, nil); sc != "" {
					kindClause = sc
				}
				explicitNames, ambiguousName := extractCreateDirectTargetNames(kindClause, k, tctx, extraClauseSubnets)
				if ambiguousName {
					return nil, fmt.Errorf("ambiguous create target name in prompt")
				}
				if len(explicitNames) > 0 {
					hasExplicitAny = true
					for _, n := range explicitNames {
						perKind[idx] = append(perKind[idx], plannedTarget{kind: k, target: n})
					}
				} else {
					hasMissingAny = true
				}
			}
			if hasExplicitAny && hasMissingAny {
				return nil, fmt.Errorf("ambiguous target binding across multiple resource kinds in create clause")
			}
			for idx, k := range boundKinds {
				if len(perKind[idx]) > 0 {
					planned = append(planned, perKind[idx]...)
				} else {
					planned = append(planned, plannedTarget{kind: k, target: ghostTargetName(k, startIndex+len(planned))})
				}
			}
		}
	} else {
		target := detectTargetName(cleanedClause, kind, startIndex)
		if action == ActionUpdate && (kind == KindSubnet || kind == KindVPC) && tctx != nil {
			if wl := findWorkloadContext(tctx, target); wl != nil {
				if (kind == KindSubnet && findSubnetContext(tctx, target) == nil) ||
					(kind == KindVPC && findVPCContext(tctx, target) == nil) {
					kind = workloadContextKind(wl)
				}
			}
		}
		if action == ActionUpdate && (kind == KindVirtualMachine || kind == KindPod) && tctx != nil {
			confirmed := confirmedUpdateTargetsInClause(clause, tctx, extraClauseSubnets)
			if len(confirmed) > 1 {
				return nil, fmt.Errorf("ambiguous update target workloads in clause: %s", strings.Join(confirmed, ", "))
			}
			if len(confirmed) == 1 {
				target = confirmed[0]
				if wl := findWorkloadContext(tctx, target); wl != nil {
					kind = workloadContextKind(wl)
				}
			} else if len(tctx.Workloads) > 0 {
				return nil, fmt.Errorf("cannot determine confirmed update target workload from prompt")
			}
		}
		if action == ActionDelete {
			bound := extractBoundDeleteTargets(clause, tctx, extraClauseSubnets)
			if len(bound) > 1 {
				names := make([]string, len(bound))
				for i := range bound {
					names[i] = bound[i].Target
				}
				return nil, fmt.Errorf("ambiguous delete targets in clause: %s", strings.Join(names, ", "))
			}
			if len(bound) == 0 {
				return nil, fmt.Errorf("cannot determine confirmed delete target from prompt")
			}
			resolvedKind, rErr := resolveBoundDeleteObject(bound[0], tctx)
			if rErr != nil {
				return nil, rErr
			}
			kind = resolvedKind
			target = resolveDeleteTargetName(bound[0], kind, tctx)
		}
		planned = []plannedTarget{{kind: kind, target: target}}
	}

	specClause := stripped
	if action == ActionUpdate || action == ActionDelete {
		specClause = cleanedClause
	}
	if action == ActionCreate {
		ipTargetKinds := 0
		for _, item := range planned {
			if item.kind == KindVirtualMachine || item.kind == KindPod || item.kind == KindFloatingIP {
				ipTargetKinds++
			}
		}
		if ipTargetKinds > 1 {
			if explicitIP := pickClauseIP(specClause); explicitIP != "" {
				return nil, fmt.Errorf("cannot assign single explicit IP %q to multiple targets", explicitIP)
			}
		}
	}

	ops := make([]TransactionOperation, 0, len(planned))
	for i, item := range planned {
		spec, err := buildContextSpec(
			specClause,
			strings.ToLower(clause),
			item.kind,
			action,
			item.target,
			vpcRef,
			subnetRef,
			tctx,
			refs,
			usedIPs,
		)
		if err != nil {
			return nil, err
		}

		if item.kind == KindVPC && action == ActionCreate {
			cidr, _ := spec["cidr_block"].(string)
			refs.vpcs = append(refs.vpcs, VPCContext{ID: item.target, Name: item.target, CIDRBlock: cidr})
			refs.lastVPC = item.target
		}
		if item.kind == KindSubnet && action == ActionCreate {
			cidr, _ := spec["cidr_block"].(string)
			vpcID, _ := spec["vpc_id"].(string)
			refs.subnets = append(refs.subnets, SubnetContext{ID: item.target, Name: item.target, VPCID: vpcID, CIDRBlock: cidr})
			refs.lastSubnet = item.target
			refs.lastSubCIDR = cidr
		}

		_, hasNICsPatch := spec["nics"]
		ops = append(ops, TransactionOperation{
			OperationID:      fmt.Sprintf("jev-op-%02d", startIndex+i),
			Action:           action,
			Kind:             item.kind,
			TenantID:         tenant,
			TargetName:       item.target,
			Spec:             spec,
			PartialNicRewire: action == ActionUpdate && hasNICsPatch,
			PatchUpdate:      action == ActionUpdate,
		})
	}
	return ops, nil
}

func detectTargetName(clause, kind string, index int) string {
	for _, loc := range reCreateNamed.FindAllStringSubmatchIndex(clause, -1) {
		if len(loc) < 4 {
			continue
		}
		if strings.HasSuffix(strings.TrimSpace(strings.ToLower(clause[:loc[0]])), "same") {
			continue
		}
		candidate, _ := unquoteCreateToken(clause[loc[2]:loc[3]])
		if reDNS1123Name.MatchString(candidate) {
			return candidate
		}
	}
	if m := reTarget.FindStringSubmatch(clause); len(m) == 2 {
		candidate, quoted := unquoteCreateToken(m[1])
		if (quoted || !isStopToken(candidate)) && reDNS1123Name.MatchString(candidate) {
			return candidate
		}
	}
	for _, match := range reKorTarget.FindAllString(strings.ToLower(clause), -1) {
		if isStopToken(match) || isSpecToken(match) || isDisallowedCreateTargetToken(match) || isGenericPreKindModifier(match) {
			continue
		}
		if _, kExp, kWl := parseKindNoun(match); kExp || kWl {
			continue
		}
		if reDNS1123Name.MatchString(match) {
			return match
		}
	}
	return ghostTargetName(kind, index)
}

func ghostTargetName(kind string, index int) string {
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

func extractWorkloadMemoryGiB(clause string) (int, bool) {
	for _, loc := range reMemGiB.FindAllStringSubmatchIndex(clause, -1) {
		if len(loc) < 4 || loc[2] < 0 || loc[3] <= loc[2] {
			continue
		}
		matchedLow := strings.ToLower(clause[loc[0]:loc[1]])
		if !strings.Contains(matchedLow, "ram") && !strings.Contains(matchedLow, "mem") {
			after := strings.TrimSpace(clause[loc[1]:])
			if fields := strings.Fields(after); len(fields) > 0 {
				nextWord := trimCreateTokenSuffix(fields[0])
				if parsed, exp, _ := parseKindNoun(nextWord); exp && parsed == KindVolume {
					continue
				}
			}
		}
		if n, err := strconv.Atoi(clause[loc[2]:loc[3]]); err == nil && n > 0 {
			return n, true
		}
	}
	return 0, false
}

func buildContextSpec(
	clause string,
	fullLower string,
	kind string,
	action string,
	target string,
	vpcRef string,
	subnetRef string,
	tctx *TenantContext,
	refs *batchRefs,
	usedIPs map[string]bool,
) (map[string]any, error) {
	spec := map[string]any{}
	if action == ActionDelete {
		return spec, nil
	}
	if action == ActionUpdate {
		return buildUpdateSpec(clause, fullLower, kind, target, subnetRef, tctx, refs, usedIPs)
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
		if memGiB, ok := extractWorkloadMemoryGiB(clause); ok {
			memMiB = memGiB * 1024
		}
		spec["vcpu"] = vcpu
		spec["memory_mib"] = memMiB
		spec["image_ref"] = img

		subnetID, subnetCIDR, err := resolveSubnetRefOrDefault(tctx, refs, subnetRef)
		if err != nil {
			return nil, err
		}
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
		vpcID, err := resolveVPCRefOrDefault(tctx, refs, vpcRef)
		if err != nil {
			return nil, err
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
		spec["nat_outgoing"] = !strings.Contains(fullLower, "private")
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

	return spec, nil
}

func buildUpdateSpec(
	clause string,
	fullLower string,
	kind string,
	target string,
	subnetRef string,
	tctx *TenantContext,
	refs *batchRefs,
	usedIPs map[string]bool,
) (map[string]any, error) {
	spec := map[string]any{}
	switch kind {
	case KindVirtualMachine, KindPod:
		wl := findWorkloadContext(tctx, target)
		if wl == nil {
			return nil, fmt.Errorf("cannot update %s %q: workload not found in tenant_context", kind, target)
		}
		if m := reVCPU.FindStringSubmatch(clause); len(m) == 2 {
			if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
				spec["vcpu"] = n
			}
		}
		if m := reMemGiB.FindStringSubmatch(clause); len(m) == 2 {
			if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
				spec["memory_mib"] = n * 1024
			}
		}
		if subnetRef != "" {
			subID, subCIDR, err := resolveSubnetRefOrDefault(tctx, refs, subnetRef)
			if err != nil {
				return nil, err
			}
			extraSubnets := []string{subnetRef, subID}
			if refs != nil {
				for _, s := range refs.subnets {
					extraSubnets = append(extraSubnets, s.ID, s.Name)
				}
			}
			nicName, err := resolveUpdateNICName(clause, target, wl, tctx, extraSubnets...)
			if err != nil {
				return nil, err
			}
			nic := map[string]any{"nic_name": nicName, "subnet_id": subID}
			if ip := pickClauseIP(clause); ip != "" {
				nic["ip_address"] = ip
				usedIPs[ip] = true
			} else if ip := allocateFreeIP(subCIDR, usedIPs); ip != "" {
				nic["ip_address"] = ip
				usedIPs[ip] = true
			}
			spec["nics"] = []map[string]any{nic}
		}
	case KindVPC:
		if findVPCContext(tctx, target) == nil {
			return nil, fmt.Errorf("cannot update vpc %q: not found in tenant_context", target)
		}
		if m := reCIDR.FindStringSubmatch(clause); len(m) == 2 {
			spec["cidr_block"] = m[1]
		}
		if m := reMTU.FindStringSubmatch(clause); len(m) == 2 {
			if mtu, err := strconv.Atoi(m[1]); err == nil && mtu > 0 {
				spec["mtu"] = mtu
			}
		}
	case KindSubnet:
		sub := findSubnetContext(tctx, target)
		if sub == nil {
			return nil, fmt.Errorf("cannot update subnet %q: not found in tenant_context", target)
		}
		if m := reCIDR.FindStringSubmatch(clause); len(m) == 2 {
			spec["cidr_block"] = m[1]
		}
		if m := reVLAN.FindStringSubmatch(clause); len(m) == 2 {
			if vlan, err := strconv.Atoi(m[1]); err == nil && vlan > 0 && vlan <= 4094 {
				spec["vlan_id"] = vlan
			}
		}
		if strings.Contains(fullLower, "private") {
			spec["nat_outgoing"] = false
		}
	case KindVolume:
		if findVolumeContext(tctx, target) == nil {
			return nil, fmt.Errorf("cannot update volume %q: not found in tenant_context", target)
		}
		if m := reSizeGiB.FindStringSubmatch(clause); len(m) == 2 {
			if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
				spec["size_gib"] = n
			}
		}
	case KindFloatingIP:
		if !floatingIPTargetExists(tctx, target, target) {
			return nil, fmt.Errorf("cannot update floating_ip %q: not found in tenant_context", target)
		}
		if ip := pickClauseIP(clause); ip != "" {
			spec["floating_ip"] = ip
		}
	}
	if len(spec) == 0 {
		return nil, fmt.Errorf("cannot update %s %q: no patch fields parsed", kind, target)
	}
	return spec, nil
}

func extractImplicitSubnetRef(clause string, tctx *TenantContext, refs *batchRefs) (string, string) {
	known := make(map[string]string)
	if refs != nil {
		for _, s := range refs.subnets {
			if s.Name != "" {
				known[strings.ToLower(s.Name)] = s.ID
			}
			if s.ID != "" {
				known[strings.ToLower(s.ID)] = s.ID
			}
		}
	}
	if tctx != nil {
		for _, s := range tctx.Subnets {
			if s.Name != "" {
				known[strings.ToLower(s.Name)] = s.ID
			}
			if s.ID != "" {
				known[strings.ToLower(s.ID)] = s.ID
			}
		}
	}
	if len(known) == 0 {
		return clause, ""
	}
	rePrep := regexp.MustCompile(`(?i)\b(?:to|into|in|on|under)\s+(?:the\s+)?([a-z0-9][a-z0-9_-]*)\b`)
	for _, m := range rePrep.FindAllStringSubmatch(clause, -1) {
		if len(m) == 2 {
			if id, ok := known[strings.ToLower(m[1])]; ok {
				cleaned := strings.TrimSpace(strings.Replace(clause, m[0], " ", 1))
				return cleaned, id
			}
		}
	}
	reKOPrep := regexp.MustCompile(`(?i)([a-z0-9](?:[a-z0-9_.-]*[a-z0-9])?)(?:으로|로)(?:\s|$|[.,;])`)
	for _, m := range reKOPrep.FindAllStringSubmatch(clause, -1) {
		if len(m) == 2 {
			if id, ok := known[strings.ToLower(m[1])]; ok {
				cleaned := strings.TrimSpace(strings.Replace(clause, m[0], " ", 1))
				return cleaned, id
			}
		}
	}
	if m := reSameSubWLEN.FindStringSubmatch(clause); len(m) >= 2 {
		wlName := m[1]
		if wlName == "" && len(m) >= 3 {
			wlName = m[2]
		}
		if wl := findWorkloadContext(tctx, wlName); wl != nil {
			if sid := workloadPrimarySubnetID(wl); sid != "" {
				return clause, sid
			}
		}
	}
	if m := reSameSubWLKO.FindStringSubmatch(clause); len(m) >= 2 {
		wlName := ""
		for _, cand := range m[1:] {
			if cand != "" {
				wlName = cand
				break
			}
		}
		if wl := findWorkloadContext(tctx, wlName); wl != nil {
			if sid := workloadPrimarySubnetID(wl); sid != "" {
				return clause, sid
			}
		}
	}
	return clause, ""
}

func workloadPrimarySubnetID(wl *WorkloadContext) string {
	if wl == nil {
		return ""
	}
	if strings.TrimSpace(wl.SubnetID) != "" {
		return strings.TrimSpace(wl.SubnetID)
	}
	for _, n := range wl.NICs {
		if strings.TrimSpace(n.SubnetID) != "" {
			return strings.TrimSpace(n.SubnetID)
		}
	}
	return ""
}

func maskOtherWorkloadNICSpans(cleaned string, others []string) string {
	cur := cleaned
	for _, other := range others {
		quoted := regexp.QuoteMeta(other)
		rePoss := regexp.MustCompile(`(?i)\b` + quoted + `(?:'s|의)?\s+(?:(?:nic|interface|인터페이스)\s+)?[a-z0-9][a-z0-9._-]*\b`)
		cur = rePoss.ReplaceAllString(cur, " ")
		reOf := regexp.MustCompile(`(?i)\b(?:nic|interface|eth\d+|net\d+|ens\d+)(?:\s+[a-z0-9][a-z0-9._-]*)?\s+(?:of|on|for)\s+(?:(?:vm|pod|workload)\s+)?` + quoted + `\b`)
		cur = reOf.ReplaceAllString(cur, " ")
	}
	return strings.TrimSpace(cur)
}

func matchesWorkloadIdent(ident string, matchers map[string]bool) bool {
	return matchers[strings.ToLower(strings.TrimSpace(ident))]
}

func scopeConfirmedUpdateClausesForWorkload(prompt, target string, wl *WorkloadContext, tctx *TenantContext, extraSubnets ...string) (string, bool) {
	clauses := splitClausesWithContext(prompt, tctx)
	matcherSet := make(map[string]bool)
	addMatcher := func(raw string) {
		low := strings.ToLower(strings.TrimSpace(raw))
		if low != "" {
			matcherSet[low] = true
		}
	}
	addMatcher(target)
	if wl != nil {
		addMatcher(wl.Name)
		addMatcher(wl.ID)
	}
	if len(matcherSet) == 0 {
		return "", false
	}
	var matched []string
	for _, c := range clauses {
		confirmed := confirmedUpdateTargetsInClause(c, tctx, extraSubnets)
		if len(confirmed) == 0 {
			continue
		}
		selfConfirmed := false
		var otherConfirmed []string
		for _, ct := range confirmed {
			if matcherSet[ct] {
				selfConfirmed = true
			} else {
				otherConfirmed = append(otherConfirmed, ct)
			}
		}
		if !selfConfirmed {
			continue
		}
		cleaned := stripDestinationSubnetPhrases(stripReferenceWorkloadPhrases(c), tctx, extraSubnets)
		if len(otherConfirmed) == 0 {
			matched = append(matched, cleaned)
		} else {
			matched = append(matched, maskOtherWorkloadNICSpans(cleaned, otherConfirmed))
		}
	}
	if len(matched) > 0 {
		return strings.Join(matched, " "), true
	}
	return "", false
}

func extractExplicitPromptNICs(clause, target string, wl *WorkloadContext, tctx *TenantContext, extraSubnets ...string) ([]string, map[string]string, string, bool, error) {
	if wl == nil || len(wl.NICs) == 0 {
		return nil, nil, "", false, fmt.Errorf("cannot rewire subnet for %q: existing nics missing from tenant_context", target)
	}
	knownNICs := make(map[string]string, len(wl.NICs))
	var onlyNIC string
	for _, n := range wl.NICs {
		trimmed := strings.TrimSpace(n.NICName)
		if trimmed == "" {
			continue
		}
		low := strings.ToLower(trimmed)
		if _, exists := knownNICs[low]; !exists {
			knownNICs[low] = trimmed
			onlyNIC = trimmed
		}
	}
	if len(knownNICs) == 0 {
		return nil, nil, "", false, fmt.Errorf("cannot rewire subnet for %q: existing nics missing from tenant_context", wl.Name)
	}

	scoped, confirmed := scopeConfirmedUpdateClausesForWorkload(clause, target, wl, tctx, extraSubnets...)
	if !confirmed {
		return nil, knownNICs, onlyNIC, false, nil
	}
	scoped = stripDestinationSubnetPhrases(scoped, tctx, extraSubnets)
	targetLow := strings.ToLower(strings.TrimSpace(target))
	wlNameLow := strings.ToLower(strings.TrimSpace(wl.Name))
	wlIDLow := strings.ToLower(strings.TrimSpace(wl.ID))
	seenReq := make(map[string]bool)
	var requested []string
	addRequested := func(raw string) {
		low := strings.ToLower(strings.TrimSpace(raw))
		if low == "" || seenReq[low] {
			return
		}
		seenReq[low] = true
		requested = append(requested, low)
	}

	for _, m := range reNICKeyword.FindAllStringSubmatch(scoped, -1) {
		if len(m) == 2 && !isStopToken(strings.ToLower(m[1])) {
			addRequested(m[1])
		}
	}
	for _, m := range reNICName.FindAllStringSubmatch(scoped, -1) {
		if len(m) == 2 {
			low := strings.ToLower(m[1])
			if low != targetLow && low != wlNameLow && low != wlIDLow {
				addRequested(low)
			}
		}
	}
	tokens := strings.FieldsFunc(strings.ToLower(scoped), func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-')
	})
	for _, tok := range tokens {
		if tok == targetLow || tok == wlNameLow || tok == wlIDLow {
			continue
		}
		if _, ok := knownNICs[tok]; ok {
			addRequested(tok)
		}
	}

	canonicalRequested := make([]string, 0, len(requested))
	for _, req := range requested {
		canonical, ok := knownNICs[req]
		if !ok {
			return nil, knownNICs, onlyNIC, true, fmt.Errorf("update nic %q not found on existing workload %q", req, wl.Name)
		}
		canonicalRequested = append(canonicalRequested, canonical)
	}
	return canonicalRequested, knownNICs, onlyNIC, true, nil
}

func resolveUpdateNICName(clause, target string, wl *WorkloadContext, tctx *TenantContext, extraSubnets ...string) (string, error) {
	explicit, knownNICs, onlyNIC, confirmed, err := extractExplicitPromptNICs(clause, target, wl, tctx, extraSubnets...)
	if err != nil {
		return "", err
	}
	if !confirmed {
		return "", fmt.Errorf("workload %q is not confirmed as an update target in prompt", wl.Name)
	}
	if len(explicit) > 1 {
		return "", fmt.Errorf("ambiguous nic target for %q: %s", wl.Name, strings.Join(explicit, ", "))
	}
	if len(explicit) == 1 {
		return explicit[0], nil
	}
	if len(knownNICs) > 1 {
		return "", fmt.Errorf("ambiguous subnet rewire for multi-nic workload %q: specify an explicit nic_name", wl.Name)
	}
	return onlyNIC, nil
}

func resolveSubnetRefOrDefault(tctx *TenantContext, refs *batchRefs, subnetRef string) (string, string, error) {
	if subnetRef != "" {
		if refs != nil {
			for _, s := range refs.subnets {
				if strings.EqualFold(s.ID, subnetRef) || strings.EqualFold(s.Name, subnetRef) {
					return s.ID, s.CIDRBlock, nil
				}
			}
		}
		if tctx != nil {
			for _, s := range tctx.Subnets {
				if strings.EqualFold(s.ID, subnetRef) || strings.EqualFold(s.Name, subnetRef) {
					return s.ID, s.CIDRBlock, nil
				}
			}
		}
		return "", "", fmt.Errorf("referenced subnet %q not found in tenant_context", subnetRef)
	}
	if refs != nil && refs.lastSubnet != "" {
		return refs.lastSubnet, refs.lastSubCIDR, nil
	}
	if tctx != nil && len(tctx.Subnets) > 0 {
		return tctx.Subnets[0].ID, tctx.Subnets[0].CIDRBlock, nil
	}
	return "", "", nil
}

func resolveVPCRefOrDefault(tctx *TenantContext, refs *batchRefs, vpcRef string) (string, error) {
	if vpcRef != "" {
		if refs != nil {
			for _, v := range refs.vpcs {
				if strings.EqualFold(v.ID, vpcRef) || strings.EqualFold(v.Name, vpcRef) {
					return v.ID, nil
				}
			}
		}
		if tctx != nil {
			for _, v := range tctx.VPCs {
				if strings.EqualFold(v.ID, vpcRef) || strings.EqualFold(v.Name, vpcRef) {
					return v.ID, nil
				}
			}
		}
		return "", fmt.Errorf("referenced vpc %q not found in tenant_context", vpcRef)
	}
	if refs != nil && refs.lastVPC != "" {
		return refs.lastVPC, nil
	}
	return defaultVPCID(tctx), nil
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
