package compiler

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

var (
	reNamed   = regexp.MustCompile(`(?i)(?:\b(?:named|called)(?: as)? |\bname(?:[:=] ?| (?:is|as) | ))(` + quotedTokenPattern + `|[a-z0-9][a-z0-9._-]*)`)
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
	if hasProgressiveActionAmbiguity(prompt, input.TenantContext) {
		return TransactionRequest{}, fmt.Errorf("ambiguous progressive reference scope in create clause")
	}
	tenant := normalizeTenant(input.TenantID)
	clauses, imgTable, err := splitBoundClausesMaskedWithContext(prompt, input.TenantContext)
	if err != nil {
		return TransactionRequest{}, err
	}
	if len(clauses) == 0 {
		return TransactionRequest{}, fmt.Errorf("prompt contains no affirmative infrastructure operation")
	}
	hasDeleteClause := false
	for _, c := range clauses {
		if hasProgressiveActionAmbiguity(c, input.TenantContext) {
			return TransactionRequest{}, fmt.Errorf("ambiguous progressive reference scope in create clause")
		}
		if detectActionWithContext(c, input.TenantContext) == ActionDelete {
			hasDeleteClause = true
		}
	}
	if hasDeleteClause {
		for _, c := range clauses {
			if hasUnresolvedCreateConditionClause(c, input.TenantContext, nil) {
				return TransactionRequest{}, fmt.Errorf("ambiguous unresolved create condition before delete action; separate or resolve the creation step first")
			}
		}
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
		if reKOActionMetaNP.MatchString(clause) &&
			!hasExplicitActionKeywordWithContext(clause, input.TenantContext) &&
			!hasPositiveCreateIntent(clause, clause, input.TenantContext) {
			continue
		}
		clauseOps, err := compileClauseOpsWithImageTable(
			nextOpIndex,
			clause,
			imgTable,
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
	if len(rawOps) == 0 {
		return TransactionRequest{}, fmt.Errorf("prompt contains no affirmative infrastructure operation")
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
