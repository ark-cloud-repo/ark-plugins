package compiler

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

var (
	reDetTarget               = regexp.MustCompile(`(?i)\b(?:vm|virtual\s*machine|pod|vpc|subnet|volume|disk|floating\s*ip|fip)\s*(?:[:=]\s*)?(` + quotedTokenPattern + `|[a-z0-9][a-z0-9._-]*)`)
	reDetProgressiveRefClause = regexp.MustCompile(`(?i)[a-z0-9][a-z0-9_-]*(?:\([^)]*\))?(?:\s*(?:공인\s*ip|플로팅\s*ip|플로팅|가상머신|인스턴스|파드|컨테이너|워크로드|서브넷|볼륨|디스크|vpc|vm|pod|subnet|volume))?(?:\([^)]*\))?(?:은|는|이|가|을|를)?\s*(?:만들|생성하|추가하|배포하|구축하|설치하|할당하|발급하|수정하|변경하|삭제하|제거하|설정하|쓰|사용하)고\s+있(?:는|던|었던)\s+\S+`)
)

func compileClauseOpsWithImageTable(
	startIndex int,
	clause string,
	imgTable []maskedWorkloadImage,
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
				segOps, err := compileClauseOpsWithImageTable(nextIdx, seg, imgTable, tenant, tctx, refs, usedIPs)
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
		if reDetProgressiveRefClause.MatchString(clause) {
			return nil, fmt.Errorf("ambiguous progressive reference scope in create clause")
		}
		boundKinds := orderedClauseBoundCreateKinds(cleanedClause, tctx)
		if len(boundKinds) == 0 {
			boundKinds = []string{kind}
		}
		if len(boundKinds) == 1 {
			k := boundKinds[0]
			explicitNames, ambiguousName := extractCreateDirectTargetNamesGuarded(cleanedClause, k, tctx, extraClauseSubnets)
			if ambiguousName {
				return nil, fmt.Errorf("ambiguous create target name in prompt")
			}
			if len(explicitNames) > 0 {
				for _, n := range explicitNames {
					planned = append(planned, plannedTarget{kind: k, target: n})
				}
			} else {
				sanitizedTargetClause := sanitizeCreateNameScanGuarded(cleanedClause, k, tctx, extraClauseSubnets)
				planned = append(planned, plannedTarget{kind: k, target: detectClauseTargetName(sanitizedTargetClause, k, startIndex)})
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
				explicitNames, ambiguousName := extractCreateDirectTargetNamesGuarded(kindClause, k, tctx, extraClauseSubnets)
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
		target := detectClauseTargetName(cleanedClause, kind, startIndex)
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
		spec, err := buildContextSpecWithImageTable(
			specClause,
			imgTable,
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

func detectClauseTargetName(clause, kind string, index int) string {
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
	if m := reDetTarget.FindStringSubmatch(clause); len(m) == 2 {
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

func buildContextSpecWithImageTable(
	clause string,
	imgTable []maskedWorkloadImage,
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
		return buildUpdateSpecWithImageTable(clause, imgTable, fullLower, kind, target, subnetRef, tctx, refs, usedIPs)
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
		explicitImg, hasExplicitImg, err := extractWorkloadImageRef(restoreExplicitWorkloadImagePlaceholders(clause, imgTable), tctx)
		if err != nil {
			return nil, err
		}
		if hasExplicitImg {
			img = explicitImg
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

func buildUpdateSpecWithImageTable(
	clause string,
	imgTable []maskedWorkloadImage,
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
		explicitImg, hasExplicitImg, err := extractWorkloadImageRef(restoreExplicitWorkloadImagePlaceholders(clause, imgTable), tctx)
		if err != nil {
			return nil, err
		}
		if hasExplicitImg {
			spec["image_ref"] = explicitImg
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
