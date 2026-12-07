package compiler

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

var (
	reCreateExplicitRefEN = regexp.MustCompile(`(?i)\b(?:cloned\s+from|copied\s+from|derived\s+from|modeled\s+(?:on|after)|based\s+on|referencing|referring\s+to|with\s+reference\s+to|using\s+(?:the\s+)?(?:reference|template|baseline|sample))\s+(?:the\s+)?(?:(?:existing|reference|template|source|sample)\s+)?(?:(?:vm|virtual\s*machine|pod|workload|instance|vpc|subnet|volume|disk)\s+)?[a-z0-9][a-z0-9_-]*(?:'s)?(?:\s+(?:vm|virtual\s*machine|pod|workload|instance|config|spec|template|baseline))?\b`)
	reCreateFromRefEN     = regexp.MustCompile(`(?i)\b(?:from|after)\s+(?:the\s+)?(?:(?:existing|reference|template|source|sample)\s+)?(?:(vm|virtual\s*machine|pod|workload|instance|vpc|subnet|volume|disk)\s+)?([a-z0-9][a-z0-9_-]*)(?::[^\s,;]+)?(?:\s+(?:template|baseline|spec|config))?`)
	reCreatePurposeEN     = regexp.MustCompile(`(?i)\b(?:for|to\s+host|to\s+serve|hosting|serving|supporting|used\s+(?:by|for)|intended\s+for|dedicated\s+to|attached\s+to|assigned\s+to)\s+(?:the\s+)?(?:(?:existing|reference|template|source|sample|target|new)\s+)?(?:(vm|virtual\s*machine|pod|workload|instance|vpc|subnet|volume|disk)\s+)?([a-z0-9][a-z0-9_-]*)(?:'s)?(?:\s+(?:vm|virtual\s*machine|pod|workload|instance))?\b`)
	reCreateRefKO         = regexp.MustCompile(`(?i)(?:참고(?:할|용)?|기존)\s+(?:(?:vm|가상머신|파드|워크로드|인스턴스|vpc|서브넷|볼륨|디스크)\s+)?([a-z0-9][a-z0-9_-]*)`)
	reCreateModKO         = regexp.MustCompile(`(?i)(?:(?:기존|참고|템플릿|샘플)\s+)?(?:(vm|가상머신|파드|워크로드|인스턴스|vpc|서브넷|볼륨|디스크)\s+)?([a-z0-9][a-z0-9_-]*)(?:\s*(?:vm|가상머신|파드|워크로드|인스턴스))?(?:\s*(?:을|를))?\s*(위한|전용|용|참고(?:해|해서|하여|한|용)?|기반(?:으로)?|따라|복제(?:해|해서|하여)?|모방(?:해|해서|하여)?|대신|말고|제외(?:하고)?)(?:\s|$|[.,;])`)
	reCreateStandModKO    = regexp.MustCompile(`(?i)(?:^|\s)(?:vm|가상머신|파드|워크로드|인스턴스|서브넷|볼륨|디스크)(?:\s*(?:을|를))?\s*(?:위한|전용|용)(?:\s|$|[.,;])`)
	reCreateVerbClauseEN  = regexp.MustCompile(`(?i)\b(?:create|provision|launch|deploy|add|make|spin\s+up|boot|allocate|request|issue|new)\b([^.;]*)`)
	reCreateKindNoun      = regexp.MustCompile(`(?i)\b(floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|workload|pod|container|function|subnet|vpc|volume|disk|pvc|storage)\b|(공인\s*ip|플로팅(?:\s*ip)?|가상머신|인스턴스|워크로드|파드|컨테이너|서브넷|볼륨|디스크)`)
	rePrepBoundaryEN      = regexp.MustCompile(`(?i)\b(?:in|on|at|to|from|for|with|using|under|before|after|like|referencing|referring|based|modeled|cloned|copied|hosting|serving|supporting|intended|dedicated|attached|assigned|except|without)\b`)
	rePrepBoundaryKO      = regexp.MustCompile(`(?:참고|기반|복제|모방|제외|대신|말고|위한|전용|(?:\s|[a-z0-9_-])용(?:\s|$|[.,;]))`)
	reProhibObjKind       = regexp.MustCompile(`(?i)\b(?:vpc|subnet|volume|disk|pvc|storage|floating[\s-]+ip|fip|pod|container|function|vm|virtual[\s-]+machine|instance|workload)\s+((?:"[^"\n]*"|'[^'\n]*'|` + "`[^`\n]*`" + `|“[^”\n]*”|‘[^’\n]*’|[a-z0-9][a-z0-9._-]*))|(?:vpc|서브넷|볼륨|디스크|공인\s*ip|플로팅|파드|컨테이너|vm|가상머신|인스턴스|워크로드)\s+((?:"[^"\n]*"|'[^'\n]*'|` + "`[^`\n]*`" + `|“[^”\n]*”|‘[^’\n]*’|[a-z0-9][a-z0-9._-]*))|((?:"[^"\n]*"|'[^'\n]*'|` + "`[^`\n]*`" + `|“[^”\n]*”|‘[^’\n]*’|[a-z0-9][a-z0-9_-]*))\s*(?:은|는|을|를|도)\s*(?:생성|만들|추가|배포|삭제|제거|건드리|변경|수정)`)
	reNamedKO             = regexp.MustCompile(`이름(?:이|은|을|를)?\s*(?:[:=]\s*)?((?:"[^"\n]*"|'[^'\n]*'|` + "`[^`\n]*`" + `|“[^”\n]*”|‘[^’\n]*’|[^\s,;]+))`)
	reNamedKORa           = regexp.MustCompile(`(?i)((?:"[^"\n]*"|'[^'\n]*'|` + "`[^`\n]*`" + `|“[^”\n]*”|‘[^’\n]*’|[a-z0-9][a-z0-9._-]*))\s*(?:이)?(?:라는|이란)(?:\s+이름(?:의)?)?`)
	reQuotedBeforeKind    = regexp.MustCompile(`(?i)(?:^|[\s,(])((?:"[^"\n]*"|'[^'\n]*'|` + "`[^`\n]*`" + `|“[^”\n]*”|‘[^’\n]*’))(?:의|인|(?:이)?(?:라는|이란))?\s+(floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|pod|container|function|workload|subnet|vpc|volume|disk|pvc|storage|공인\s*ip|플로팅(?:\s*ip)?|가상머신|인스턴스|워크로드|파드|컨테이너|서브넷|볼륨|디스크)(?:[\s.,;)'"]|으로|에서|은|는|을|를|이|가|와|과|랑|만|도|로|에|하나|$)`)
	reIDBeforeKind        = regexp.MustCompile(`(?i)(?:^|[\s,(])([a-z0-9][a-z0-9._-]*)(?:의|인|라는|이란)?\s+(floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|pod|container|function|workload|subnet|vpc|volume|disk|pvc|storage|공인\s*ip|플로팅(?:\s*ip)?|가상머신|인스턴스|워크로드|파드|컨테이너|서브넷|볼륨|디스크)(?:[\s.,;)'"]|으로|에서|은|는|을|를|이|가|와|과|랑|만|도|로|에|하나|$)`)
	reCreateVerbDirectEN  = regexp.MustCompile(`(?i)\b(?:create|provision|launch|deploy|add|make|spin\s+up|boot|allocate|request|issue|new)\s+(?:(?:new|single|another)\s+)?((?:"[^"\n]*"|'[^'\n]*'|` + "`[^`\n]*`" + `|“[^”\n]*”|‘[^’\n]*’|[a-z0-9][a-z0-9._-]*))(?:\s|$|[.,;])`)
	reCreateVerbDirectKO  = regexp.MustCompile(`(?i)(?:^|\s)((?:"[^"\n]*"|'[^'\n]*'|` + "`[^`\n]*`" + `|“[^”\n]*”|‘[^’\n]*’|[a-z0-9][a-z0-9._-]*))(?:을|를|은|는|이|가)?\s+(?:하나\s+)?(?:생성|만들|추가|배포|구축|설치|할당|발급)`)
	reCreateQualifierKV   = regexp.MustCompile(`(?i)\b(?:image|image_ref|node|node_name|pool|storage_pool|gpu|gpu_profile|cidr|cidr_block|gateway|gateway_ip|vlan|vlan_id|mtu|access_mode|subnet_id|vpc_id|ip|ip_address)\s*(?:=|:|\s)\s*(?:"[^"\n]*"|'[^'\n]*'|` + "`[^`\n]*`" + `|[a-z0-9][a-z0-9._:/-]*)`)
	reCreateSpecUnitToken = regexp.MustCompile(`(?i)^\d+(?:v?cpu|cores?|gb|gib|mb|mib|tb|tib|g|m|ghz|mhz)?$`)
	reQuotedNetRefEN      = regexp.MustCompile(`(?i)\b(?:in|on|into|under|to)\s+(?:the\s+)?(?:subnet|vpc)\s+(?:"[^"\n]*"|'[^'\n]*'|` + "`[^`\n]*`" + `|“[^”\n]*”|‘[^’\n]*’)`)
	reQuotedNetRefKO      = regexp.MustCompile(`(?i)(?:(?:서브넷|vpc|subnet)\s+(?:"[^"\n]*"|'[^'\n]*'|` + "`[^`\n]*`" + `|“[^”\n]*”|‘[^’\n]*’)|(?:"[^"\n]*"|'[^'\n]*'|` + "`[^`\n]*`" + `|“[^”\n]*”|‘[^’\n]*’)\s*(?:서브넷|vpc|subnet))(?:에서|으로|안에|안|에|로)`)
	reQuotedSpan          = regexp.MustCompile(`"[^"\n]*"|'[^'\n]*'|` + "`[^`\n]*`" + `|“[^”\n]*”|‘[^’\n]*’`)
	reExplicitNameCueEN   = regexp.MustCompile(`(?i)\b(?:named|called)\b|\bname\s*(?:[:=]|(?:is|as)\b)`)
	reExplicitNameCueKO   = regexp.MustCompile(`이름(?:이|은|을|를)?|이라는|라는|이란`)
	reUnquotedImageOrPath = regexp.MustCompile(`(?i)^(?:[a-z0-9][a-z0-9._/-]*:[a-z0-9._-]+|[a-z0-9][a-z0-9._-]*/[a-z0-9._/-]+)$`)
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
	if isCreateTargetExplicitlyProhibited(prompt, kind, matchers, tctx) {
		return fmt.Errorf("create %s %q is prohibited in prompt", kind, target)
	}
	if isKindGloballyProhibitedForCreate(prompt, kind, tctx) {
		return fmt.Errorf("create %s %q is prohibited in prompt", kind, target)
	}
	prohibited := isTargetProhibitedInPrompt(prompt, kind, matchers, tctx)
	extraProhibited := collectPromptProhibitedMatchers(prompt, matchers, tctx)

	hasMatchingClause := false
	targetExplicitlyAffirmed := false
	mentionedOnlyInStrippedRef := false
	for _, c := range clauses {
		aff, ok := sanitizeAffirmativeClause(c, tctx)
		if !ok {
			continue
		}
		if detectActionWithContext(aff, tctx) != ActionCreate {
			continue
		}
		core := stripCreateReferenceAndModifierPhrases(aff, kind, tctx, extraSubnets, extraProhibited)
		if strings.TrimSpace(core) == "" {
			continue
		}
		if !hasPositiveCreateIntent(core, aff, tctx) {
			continue
		}
		if !clauseSupportsCreateKindBound(core, kind, tctx) {
			continue
		}
		explicitNames, ambiguousName := extractCreateDirectTargetNames(core, kind, tctx, extraSubnets)
		if ambiguousName {
			continue
		}
		if len(explicitNames) > 0 {
			matched := matchesAnyTargetName(explicitNames, matchers)
			if !matched && kind == KindFloatingIP {
				matched = clauseMentionsAnyMatcher(core, matchers)
			}
			if matched {
				hasMatchingClause = true
				targetExplicitlyAffirmed = true
			} else if kind != KindFloatingIP && clauseMentionsAnyMatcher(aff, matchers) {
				mentionedOnlyInStrippedRef = true
			}
			continue
		}
		if kind != KindFloatingIP && clauseMentionsAnyMatcher(aff, matchers) && !clauseMentionsAnyMatcher(core, matchers) {
			mentionedOnlyInStrippedRef = true
			continue
		}
		hasMatchingClause = true
		if clauseMentionsAnyMatcher(core, matchers) {
			targetExplicitlyAffirmed = true
		}
	}
	if !hasMatchingClause {
		return fmt.Errorf("create %s %q is not confirmed by any affirmative create intent in prompt", kind, target)
	}
	if prohibited && !targetExplicitlyAffirmed {
		return fmt.Errorf("create %s %q is prohibited in prompt", kind, target)
	}
	if mentionedOnlyInStrippedRef && !targetExplicitlyAffirmed {
		return fmt.Errorf("create %s %q is only mentioned as a reference in prompt", kind, target)
	}
	return nil
}

func forEachProhibitedPromptSegment(prompt string, tctx *TenantContext, fn func(seg string) bool) bool {
	normalized := normalizePromptText(prompt)
	for _, span := range reParenSpan.FindAllString(normalized, -1) {
		inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(span, "("), ")"))
		if inner != "" && isSegmentProhibited(inner, tctx) && fn(inner) {
			return true
		}
	}
	for _, block := range joinListAndScopedLines(normalized, tctx) {
		for _, hard := range splitHardClauses(block, tctx) {
			subs := splitCommaIfActionClausesWithContext(hard, tctx)
			if len(subs) <= 1 {
				if isSegmentProhibited(hard, tctx) && fn(hard) {
					return true
				}
				continue
			}
			for _, sub := range subs {
				if isSegmentProhibited(sub, tctx) && fn(sub) {
					return true
				}
			}
		}
	}
	return false
}

func segmentProhibitsCreate(seg string, tctx *TenantContext) bool {
	if hasCreateAction(seg, tctx) {
		return true
	}
	return !hasDeleteAction(seg, tctx) && !hasUpdateAction(seg, tctx)
}

func isCreateTargetExplicitlyProhibited(prompt, kind string, matchers []string, tctx *TenantContext) bool {
	if len(matchers) == 0 {
		return false
	}
	return forEachProhibitedPromptSegment(prompt, tctx, func(seg string) bool {
		return segmentProhibitsCreate(seg, tctx) && prohibitedSegmentAppliesToCreateCandidate(seg, kind, matchers, tctx)
	})
}

func segmentMentionsExplicitResourceID(seg string, tctx *TenantContext) bool {
	if reResourceNounID.MatchString(seg) || reNamed.MatchString(seg) || reNamedKO.MatchString(seg) {
		return true
	}
	for _, m := range reIDBeforeKind.FindAllStringSubmatch(seg, -1) {
		if len(m) >= 2 && hasExplicitIdentifierMarker(m[1]) && !isDisallowedCreateTargetToken(m[1]) {
			return true
		}
	}
	if tctx != nil {
		for _, w := range tctx.Workloads {
			if containsWholeIdentifier(seg, strings.ToLower(w.Name)) || containsWholeIdentifier(seg, strings.ToLower(w.ID)) {
				return true
			}
		}
		for _, v := range tctx.VPCs {
			if containsWholeIdentifier(seg, strings.ToLower(v.Name)) || containsWholeIdentifier(seg, strings.ToLower(v.ID)) {
				return true
			}
		}
		for _, s := range tctx.Subnets {
			if containsWholeIdentifier(seg, strings.ToLower(s.Name)) || containsWholeIdentifier(seg, strings.ToLower(s.ID)) {
				return true
			}
		}
		for _, vol := range tctx.Volumes {
			if containsWholeIdentifier(seg, strings.ToLower(vol.Name)) || containsWholeIdentifier(seg, strings.ToLower(vol.ID)) {
				return true
			}
		}
	}
	return false
}

func isKindGloballyProhibitedForCreate(prompt, kind string, tctx *TenantContext) bool {
	if kind == "" {
		return false
	}
	return forEachProhibitedPromptSegment(prompt, tctx, func(seg string) bool {
		if !segmentProhibitsCreate(seg, tctx) || segmentMentionsExplicitResourceID(seg, tctx) {
			return false
		}
		explicitKind, hasExp, _ := detectExplicitKind(seg, tctx)
		return hasExp && explicitKind == kind
	})
}

func collectPromptProhibitedMatchers(prompt string, candidateMatchers []string, tctx *TenantContext) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(raw string) {
		low := strings.ToLower(strings.TrimSpace(raw))
		if low == "" || isStopToken(low) || isSpecToken(low) || seen[low] {
			return
		}
		seen[low] = true
		out = append(out, low)
	}
	for _, m := range candidateMatchers {
		add(m)
	}
	forEachProhibitedPromptSegment(prompt, tctx, func(seg string) bool {
		if !segmentProhibitsCreate(seg, tctx) {
			return false
		}
		for _, m := range reProhibObjKind.FindAllStringSubmatch(seg, -1) {
			for i := 1; i < len(m); i++ {
				if m[i] != "" {
					add(m[i])
				}
			}
		}
		return false
	})
	return out
}

func isKnownContextOrProhibitedID(tok string, tctx *TenantContext, prohibitedMatchers []string) bool {
	low := strings.ToLower(strings.TrimSpace(tok))
	if low == "" {
		return false
	}
	for _, m := range prohibitedMatchers {
		if low == strings.ToLower(strings.TrimSpace(m)) {
			return true
		}
	}
	return len(matchingResourceKinds(tctx, low)) > 0
}

func stripCreateReferenceAndModifierPhrases(aff, candidateKind string, tctx *TenantContext, extraSubnets, prohibitedMatchers []string) string {
	cur := stripNegatedAndKeepPhrases(stripDestinationSubnetPhrases(stripReferenceWorkloadPhrases(aff), tctx, extraSubnets))
	cur = reCreateExplicitRefEN.ReplaceAllString(cur, " ")
	cur = replaceAllStringSubmatchFunc(reCreateFromRefEN, cur, func(full string, subs []string) string {
		if strings.Contains(full, ":") {
			return full
		}
		kindRaw := subs[1]
		tok := strings.ToLower(strings.TrimSpace(subs[2]))
		if kindRaw != "" || isKnownContextOrProhibitedID(tok, tctx, prohibitedMatchers) {
			return " "
		}
		return full
	})
	if candidateKind != KindFloatingIP {
		cur = replaceAllRegexIndexFunc(reCreatePurposeEN, cur, func(start int, full string, subs []string) string {
			kindRaw := subs[1]
			tok := strings.ToLower(strings.TrimSpace(subs[2]))
			prefixHasExplicitRes := reResourceNounID.MatchString(cur[:start]) || reNamed.MatchString(cur[:start])
			if kindRaw != "" || isKnownContextOrProhibitedID(tok, tctx, prohibitedMatchers) || (prefixHasExplicitRes && !isStopToken(tok) && !isSpecToken(tok)) {
				return " "
			}
			return full
		})
	}
	cur = reCreateRefKO.ReplaceAllString(cur, " ")
	cur = replaceAllStringSubmatchFunc(reCreateModKO, cur, func(full string, subs []string) string {
		kindRaw := subs[1]
		tok := strings.ToLower(strings.TrimSpace(subs[2]))
		mod := subs[3]
		isPurePurpose := mod == "위한" || mod == "전용" || mod == "용"
		if isPurePurpose && candidateKind == KindFloatingIP {
			return full
		}
		if !isPurePurpose || kindRaw != "" || isKnownContextOrProhibitedID(tok, tctx, prohibitedMatchers) || reResourceNounID.MatchString(cur) {
			return " "
		}
		return full
	})
	if candidateKind != KindFloatingIP && reResourceNounID.MatchString(cur) {
		cur = reCreateStandModKO.ReplaceAllString(cur, " ")
	}
	return strings.Join(strings.Fields(cur), " ")
}

func replaceAllStringSubmatchFunc(re *regexp.Regexp, s string, fn func(full string, subs []string) string) string {
	return replaceAllRegexIndexFunc(re, s, func(_ int, full string, subs []string) string {
		return fn(full, subs)
	})
}

func replaceAllRegexIndexFunc(re *regexp.Regexp, s string, fn func(start int, full string, subs []string) string) string {
	locs := re.FindAllStringSubmatchIndex(s, -1)
	if len(locs) == 0 {
		return s
	}
	var b strings.Builder
	last := 0
	for _, loc := range locs {
		b.WriteString(s[last:loc[0]])
		subs := make([]string, len(loc)/2)
		for i := 0; i < len(loc); i += 2 {
			if loc[i] >= 0 && loc[i+1] >= 0 {
				subs[i/2] = s[loc[i]:loc[i+1]]
			}
		}
		b.WriteString(fn(loc[0], s[loc[0]:loc[1]], subs))
		last = loc[1]
	}
	b.WriteString(s[last:])
	return b.String()
}

func clauseBoundCreateKinds(core string, tctx *TenantContext) map[string]bool {
	bound := make(map[string]bool)
	scan := strings.ToLower(maskNamedAndContextResourceNouns(core, tctx))
	for _, m := range reCreateVerbClauseEN.FindAllStringSubmatch(scan, -1) {
		if len(m) < 2 {
			continue
		}
		obj := m[1]
		if loc := rePrepBoundaryEN.FindStringIndex(obj); loc != nil {
			obj = obj[:loc[0]]
		}
		if loc := rePrepBoundaryKO.FindStringIndex(obj); loc != nil {
			obj = obj[:loc[0]]
		}
		for _, km := range reCreateKindNoun.FindAllString(obj, -1) {
			if parsed, exp, wl := parseKindNoun(km); exp || wl {
				bound[parsed] = true
			}
		}
	}
	if len(bound) > 0 {
		return bound
	}
	headObj := scan
	if loc := rePrepBoundaryEN.FindStringIndex(headObj); loc != nil {
		headObj = headObj[:loc[0]]
	}
	if loc := rePrepBoundaryKO.FindStringIndex(headObj); loc != nil {
		headObj = headObj[:loc[0]]
	}
	for _, km := range reCreateKindNoun.FindAllString(headObj, -1) {
		if parsed, exp, wl := parseKindNoun(km); exp || wl {
			bound[parsed] = true
		}
	}
	return bound
}

func clauseSupportsCreateKindBound(core, kind string, tctx *TenantContext) bool {
	bound := clauseBoundCreateKinds(core, tctx)
	if len(bound) > 0 {
		return bound[kind]
	}
	return clauseSupportsCreateKind(core, kind, tctx)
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

func isTargetProhibitedInPrompt(prompt, kind string, matchers []string, tctx *TenantContext) bool {
	if len(matchers) == 0 {
		return false
	}
	return forEachProhibitedPromptSegment(prompt, tctx, func(seg string) bool {
		return prohibitedSegmentAppliesToCreateCandidate(seg, kind, matchers, tctx)
	})
}

func stripCreateProhibitionModifiers(seg, candidateKind string, tctx *TenantContext) string {
	cur := reCreateExplicitRefEN.ReplaceAllString(seg, " ")
	cur = replaceAllStringSubmatchFunc(reCreateFromRefEN, cur, func(full string, subs []string) string {
		if strings.Contains(full, ":") {
			return full
		}
		tok := strings.ToLower(strings.TrimSpace(subs[2]))
		if subs[1] != "" || (tctx != nil && len(matchingResourceKinds(tctx, tok)) > 0) {
			return " "
		}
		return full
	})
	if candidateKind != KindFloatingIP {
		cur = replaceAllRegexIndexFunc(reCreatePurposeEN, cur, func(start int, full string, subs []string) string {
			tok := strings.ToLower(strings.TrimSpace(subs[2]))
			prefixHasExplicitRes := reResourceNounID.MatchString(cur[:start]) || reNamed.MatchString(cur[:start])
			if subs[1] != "" || (tctx != nil && len(matchingResourceKinds(tctx, tok)) > 0) || (prefixHasExplicitRes && !isStopToken(tok) && !isSpecToken(tok)) {
				return " "
			}
			return full
		})
	}
	cur = reCreateRefKO.ReplaceAllString(cur, " ")
	cur = replaceAllStringSubmatchFunc(reCreateModKO, cur, func(full string, subs []string) string {
		tok := strings.ToLower(strings.TrimSpace(subs[2]))
		mod := subs[3]
		isPurePurpose := mod == "위한" || mod == "전용" || mod == "용"
		if isPurePurpose && candidateKind == KindFloatingIP {
			return full
		}
		if !isPurePurpose || subs[1] != "" || (tctx != nil && len(matchingResourceKinds(tctx, tok)) > 0) || reResourceNounID.MatchString(cur) {
			return " "
		}
		return full
	})
	return strings.Join(strings.Fields(cur), " ")
}

func isIdentJoinerByte(b byte) bool {
	return b == '-' || b == '_' || b == '.'
}

func isStandaloneKindMatch(s string, start, end int) bool {
	if start > 0 && isIdentJoinerByte(s[start-1]) {
		return false
	}
	if end < len(s) && isIdentJoinerByte(s[end]) {
		return false
	}
	return true
}

func extractExplicitKindsInSegment(seg string, tctx *TenantContext) map[string]bool {
	kinds := make(map[string]bool)
	scan := strings.ToLower(maskNamedAndContextResourceNouns(seg, tctx))
	for _, loc := range reCreateKindNoun.FindAllStringIndex(scan, -1) {
		if !isStandaloneKindMatch(scan, loc[0], loc[1]) {
			continue
		}
		if parsed, exp, wl := parseKindNoun(scan[loc[0]:loc[1]]); exp || wl {
			kinds[parsed] = true
		}
	}
	return kinds
}

func prohibitedSegmentAppliesToCreateCandidate(seg, kind string, matchers []string, tctx *TenantContext) bool {
	segCore := stripCreateProhibitionModifiers(seg, kind, tctx)
	if !clauseMentionsAnyMatcher(segCore, matchers) {
		return false
	}
	segKinds := extractExplicitKindsInSegment(segCore, tctx)
	if len(segKinds) == 0 {
		return true
	}
	if !segKinds[kind] {
		return false
	}
	if len(segKinds) == 1 {
		return true
	}
	kindTargets, _ := extractCreateDirectTargetNames(segCore, kind, tctx, nil)
	if matchesAnyTargetName(kindTargets, matchers) {
		return true
	}
	if len(kindTargets) > 0 {
		for otherKind := range segKinds {
			if otherKind == kind {
				continue
			}
			otherTargets, _ := extractCreateDirectTargetNames(segCore, otherKind, tctx, nil)
			if matchesAnyTargetName(otherTargets, matchers) {
				return false
			}
		}
	}
	return true
}

func hasExplicitIdentifierMarker(tok string) bool {
	return strings.ContainsAny(tok, "-_0123456789")
}

func isDisallowedCreateTargetToken(tok string) bool {
	low := strings.ToLower(strings.TrimSpace(tok))
	if low == "" || isDisallowedDeleteTargetToken(low) || reCreateSpecUnitToken.MatchString(low) {
		return true
	}
	switch low {
	case "new", "one", "single", "another", "extra", "more", "some", "same", "only",
		"like", "based", "referencing", "clone", "copy", "example", "template",
		"하나", "신규", "새", "새로", "같은", "기본", "생성", "만들", "만들어", "해줘", "주세요":
		return true
	default:
		return false
	}
}

func trimCreateTokenSuffix(raw string) string {
	tok := strings.TrimSpace(strings.Trim(raw, `"'`+"`“”‘’"+`.,;:()[]{}`))
	low := strings.ToLower(tok)
	for _, suf := range []string{"'s", "이라는", "이란", "라는", "으로", "에서", "을", "를", "은", "는", "이", "가", "와", "과", "랑", "만", "도", "의", "로", "에", "인"} {
		if strings.HasSuffix(low, suf) && len(low) > len(suf) {
			return low[:len(low)-len(suf)]
		}
	}
	return low
}

func hasHangul(s string) bool {
	for _, r := range s {
		if (r >= 0xAC00 && r <= 0xD7A3) || (r >= 0x1100 && r <= 0x11FF) || (r >= 0x3130 && r <= 0x318F) {
			return true
		}
	}
	return false
}

func hasASCIIAlphaNum(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			return true
		}
	}
	return false
}

func isASCIIOnly(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > 127 {
			return false
		}
	}
	return true
}

func isGenericPreKindModifier(tok string) bool {
	switch strings.ToLower(strings.TrimSpace(tok)) {
	case "linux", "ubuntu", "debian", "alpine", "rocky", "centos", "fedora", "windows",
		"small", "medium", "large", "tiny", "micro", "basic", "standard", "default",
		"private", "public", "isolated", "internal", "external", "bootable", "empty",
		"blank", "simple", "minimal", "single", "another", "extra", "gpu", "cpu",
		"ram", "mem", "memory", "vcpu", "core", "cores", "ssd", "nvme":
		return true
	default:
		return false
	}
}

func normalizeCreateNameCandidate(raw string, explicitSlot bool) (string, bool, bool) {
	inner, quoted := unquoteCreateToken(raw)
	if quoted {
		if inner == "" || !reDNS1123Name.MatchString(inner) || isDisallowedCreateTargetToken(inner) {
			return "", false, true
		}
		if _, exp, wl := parseKindNoun(inner); exp || wl {
			return "", false, true
		}
		return inner, true, false
	}
	tok := trimCreateTokenSuffix(raw)
	if tok == "" {
		return "", false, explicitSlot
	}
	if _, exp, wl := parseKindNoun(tok); exp || wl {
		return "", false, false
	}
	if isDisallowedCreateTargetToken(tok) {
		return "", false, false
	}
	if !reDNS1123Name.MatchString(tok) {
		if explicitSlot || (hasASCIIAlphaNum(tok) && isASCIIOnly(tok)) {
			return "", false, true
		}
		return "", false, false
	}
	return tok, true, false
}

func consumeQuotedPrefix(s string) (raw string, rest string, matched bool, unterminated bool) {
	if s == "" {
		return "", "", false, false
	}
	var closeTok string
	switch {
	case strings.HasPrefix(s, `"`):
		closeTok = `"`
	case strings.HasPrefix(s, `'`):
		closeTok = `'`
	case strings.HasPrefix(s, "`"):
		closeTok = "`"
	case strings.HasPrefix(s, "“"):
		closeTok = "”"
	case strings.HasPrefix(s, "‘"):
		closeTok = "’"
	default:
		return "", "", false, false
	}
	var openLen int
	switch {
	case strings.HasPrefix(s, "“"), strings.HasPrefix(s, "‘"):
		openLen = len("“")
	default:
		openLen = 1
	}
	end := strings.Index(s[openLen:], closeTok)
	if end < 0 {
		return s, "", true, true
	}
	closeEnd := openLen + end + len(closeTok)
	return s[:closeEnd], s[closeEnd:], true, false
}

func nextCreateAfterKindToken(after string) (raw string, quoted bool, rest string, unterminated bool) {
	trimmed := strings.TrimLeft(after, " \t:=")
	if trimmed == "" {
		return "", false, "", false
	}
	if qRaw, qRest, ok, unterm := consumeQuotedPrefix(trimmed); ok {
		return qRaw, true, qRest, unterm
	}
	wordEnd := strings.IndexAny(trimmed, " \t,;.")
	if wordEnd < 0 {
		return trimmed, false, "", false
	}
	return trimmed[:wordEnd], false, trimmed[wordEnd:], false
}

func hasAmbiguousAlternationAfter(after string) bool {
	trimmed := strings.TrimSpace(after)
	var candidateAfter string
	switch {
	case strings.HasPrefix(strings.ToLower(trimmed), "or "):
		candidateAfter = strings.TrimSpace(trimmed[3:])
	case strings.HasPrefix(trimmed, "또는 "):
		candidateAfter = strings.TrimSpace(trimmed[len("또는 "):])
	case strings.HasPrefix(trimmed, "/"):
		candidateAfter = strings.TrimSpace(trimmed[1:])
	default:
		return false
	}
	if candidateAfter == "" {
		return false
	}
	if qRaw, _, ok, _ := consumeQuotedPrefix(candidateAfter); ok {
		return qRaw != ""
	}
	fields := strings.Fields(candidateAfter)
	if len(fields) == 0 {
		return false
	}
	tok, ok, invalid := normalizeCreateNameCandidate(fields[0], false)
	if invalid {
		return true
	}
	return ok && tok != "" && !isActionWordToken(tok) && !isStopToken(tok) && !isSpecToken(tok)
}

func sanitizeCreateNameScan(core, kind string, tctx *TenantContext, extraSubnets []string) string {
	scan := reCreateQualifierKV.ReplaceAllString(core, " ")
	scan = reCIDR.ReplaceAllString(scan, " ")
	scan = reIP.ReplaceAllString(scan, " ")
	if kind != KindSubnet && kind != KindVPC {
		scan = reQuotedNetRefEN.ReplaceAllString(scan, " ")
		scan = reQuotedNetRefKO.ReplaceAllString(scan, " ")
		scan = stripDestinationSubnetPhrases(scan, tctx, extraSubnets)
	}
	if !strings.ContainsAny(scan, `"'`+"`“”‘’") {
		fields := strings.Fields(scan)
		for i, f := range fields {
			if reUnquotedImageOrPath.MatchString(strings.Trim(f, `.,;:()[]{}`)) {
				fields[i] = " "
			}
		}
		scan = strings.Join(fields, " ")
	} else {
		var rebuilt strings.Builder
		i := 0
		for i < len(scan) {
			if qRaw, _, ok, _ := consumeQuotedPrefix(scan[i:]); ok {
				rebuilt.WriteString(qRaw)
				i += len(qRaw)
				continue
			}
			j := i
			for j < len(scan) && scan[j] != ' ' && scan[j] != '\t' && scan[j] != '"' && scan[j] != '\'' && scan[j] != '`' {
				if strings.HasPrefix(scan[j:], "“") || strings.HasPrefix(scan[j:], "‘") {
					break
				}
				j++
			}
			if j == i {
				rebuilt.WriteByte(scan[i])
				i++
				continue
			}
			word := scan[i:j]
			if reUnquotedImageOrPath.MatchString(strings.Trim(word, `.,;:()[]{}`)) {
				rebuilt.WriteByte(' ')
			} else {
				rebuilt.WriteString(word)
			}
			i = j
		}
		scan = rebuilt.String()
	}
	return strings.Join(strings.Fields(scan), " ")
}

func closestPrecedingKindInPrefix(prefix string, tctx *TenantContext) string {
	low := strings.ToLower(maskNamedAndContextResourceNouns(prefix, tctx))
	matches := reCreateKindNoun.FindAllStringIndex(low, -1)
	for i := len(matches) - 1; i >= 0; i-- {
		loc := matches[i]
		if !isStandaloneKindMatch(low, loc[0], loc[1]) {
			continue
		}
		if parsed, exp, wl := parseKindNoun(low[loc[0]:loc[1]]); exp || wl {
			return parsed
		}
	}
	return ""
}

func adjacentKindForKORa(scan string, start, end int, tctx *TenantContext) string {
	after := strings.ToLower(strings.TrimSpace(scan[end:]))
	if after != "" {
		if loc := reCreateKindNoun.FindStringIndex(after); loc != nil && loc[0] == 0 && isStandaloneKindMatch(after, loc[0], loc[1]) {
			if parsed, exp, wl := parseKindNoun(after[loc[0]:loc[1]]); exp || wl {
				return parsed
			}
		}
	}
	return closestPrecedingKindInPrefix(scan[:start], tctx)
}

func extractCreateDirectTargetNames(core, kind string, tctx *TenantContext, extraSubnets []string) ([]string, bool) {
	scan := sanitizeCreateNameScan(core, kind, tctx, extraSubnets)
	segKinds := extractExplicitKindsInSegment(scan, tctx)
	var out []string
	seen := make(map[string]bool)
	ambiguous := false
	addName := func(raw string, explicitSlot bool) {
		tok, ok, invalid := normalizeCreateNameCandidate(raw, explicitSlot)
		if invalid {
			ambiguous = true
			return
		}
		if !ok {
			return
		}
		if !seen[tok] {
			seen[tok] = true
			out = append(out, tok)
		}
	}

	for _, loc := range reNamed.FindAllStringSubmatchIndex(scan, -1) {
		if len(loc) < 4 {
			continue
		}
		if strings.HasSuffix(strings.TrimSpace(strings.ToLower(scan[:loc[0]])), "same") {
			continue
		}
		precKind := closestPrecedingKindInPrefix(scan[:loc[0]], tctx)
		if precKind == kind || (precKind == "" && len(segKinds) <= 1) {
			addName(scan[loc[2]:loc[3]], true)
			if hasAmbiguousAlternationAfter(scan[loc[1]:]) {
				ambiguous = true
			}
		}
	}
	for _, loc := range reNamedKO.FindAllStringSubmatchIndex(scan, -1) {
		if len(loc) < 4 {
			continue
		}
		precKind := closestPrecedingKindInPrefix(scan[:loc[0]], tctx)
		if precKind == kind || (precKind == "" && len(segKinds) <= 1) {
			addName(scan[loc[2]:loc[3]], true)
			if hasAmbiguousAlternationAfter(scan[loc[1]:]) {
				ambiguous = true
			}
		}
	}
	for _, loc := range reNamedKORa.FindAllStringSubmatchIndex(scan, -1) {
		if len(loc) < 4 {
			continue
		}
		adjKind := adjacentKindForKORa(scan, loc[0], loc[1], tctx)
		if adjKind == kind || (adjKind == "" && len(segKinds) <= 1) {
			addName(scan[loc[2]:loc[3]], true)
		}
	}

	otherKindClaims := make(map[string]bool)
	for _, loc := range reCreateKindNoun.FindAllStringIndex(scan, -1) {
		if !isStandaloneKindMatch(scan, loc[0], loc[1]) {
			continue
		}
		nounKind, exp, wl := parseKindNoun(scan[loc[0]:loc[1]])
		if !exp && !wl {
			continue
		}
		after := strings.TrimLeft(scan[loc[1]:], " \t:=")
		tokIdx := 0
		for len(after) > 0 {
			if tokIdx > 0 {
				if hasAmbiguousAlternationAfter(after) && nounKind == kind {
					ambiguous = true
				}
				trimmed := strings.TrimSpace(after)
				switch {
				case strings.HasPrefix(trimmed, ","):
					after = strings.TrimSpace(trimmed[1:])
				case strings.HasPrefix(strings.ToLower(trimmed), "and "):
					after = strings.TrimSpace(trimmed[4:])
				case strings.HasPrefix(trimmed, "및 "):
					after = strings.TrimSpace(trimmed[len("및 "):])
				default:
					after = ""
				}
				if after == "" {
					break
				}
			}
			word, quoted, nextAfter, unterm := nextCreateAfterKindToken(after)
			after = nextAfter
			if unterm {
				if nounKind == kind {
					ambiguous = true
				}
				break
			}
			if word == "" {
				break
			}
			tok, ok, invalid := normalizeCreateNameCandidate(word, quoted)
			if invalid {
				if nounKind == kind {
					ambiguous = true
				}
				break
			}
			if !ok {
				break
			}
			if nounKind == kind {
				addName(word, quoted)
			} else {
				otherKindClaims[tok] = true
			}
			tokIdx++
		}
	}

	for _, m := range reQuotedBeforeKind.FindAllStringSubmatch(scan, -1) {
		if len(m) < 3 {
			continue
		}
		nounKind, exp, wl := parseKindNoun(m[2])
		if !exp && !wl {
			continue
		}
		tok, ok, invalid := normalizeCreateNameCandidate(m[1], true)
		if invalid {
			if nounKind == kind {
				ambiguous = true
			}
			continue
		}
		if !ok {
			continue
		}
		if nounKind == kind {
			addName(m[1], true)
		} else {
			otherKindClaims[tok] = true
		}
	}

	koreanOrder := hasHangul(scan)
	for _, m := range reIDBeforeKind.FindAllStringSubmatch(scan, -1) {
		if len(m) < 3 {
			continue
		}
		nounKind, exp, wl := parseKindNoun(m[2])
		if !exp && !wl {
			continue
		}
		tok, ok, invalid := normalizeCreateNameCandidate(m[1], false)
		if invalid {
			if nounKind == kind {
				ambiguous = true
			}
			continue
		}
		if !ok {
			continue
		}
		if !hasExplicitIdentifierMarker(tok) && !(koreanOrder && !isGenericPreKindModifier(tok)) {
			continue
		}
		if nounKind == kind {
			addName(tok, false)
		} else {
			otherKindClaims[tok] = true
		}
	}

	if len(out) == 0 && !ambiguous {
		for _, loc := range reCreateVerbDirectEN.FindAllStringSubmatchIndex(scan, -1) {
			if len(loc) < 4 {
				continue
			}
			raw := scan[loc[2]:loc[3]]
			_, isQuoted := unquoteCreateToken(raw)
			tok, ok, invalid := normalizeCreateNameCandidate(raw, isQuoted)
			if invalid {
				ambiguous = true
				continue
			}
			if !ok {
				continue
			}
			rest := strings.TrimSpace(scan[loc[3]:])
			if rest != "" && !isQuoted {
				if firstRest := strings.Fields(rest); len(firstRest) > 0 {
					if _, kExp, kWl := parseKindNoun(trimCreateTokenSuffix(firstRest[0])); kExp || kWl {
						continue
					}
				}
			}
			if hasAmbiguousAlternationAfter(scan[loc[1]:]) {
				ambiguous = true
			}
			if !otherKindClaims[tok] {
				addName(raw, isQuoted)
			}
		}
		for _, loc := range reCreateVerbDirectKO.FindAllStringSubmatchIndex(scan, -1) {
			if len(loc) < 4 {
				continue
			}
			raw := scan[loc[2]:loc[3]]
			_, isQuoted := unquoteCreateToken(raw)
			tok, ok, invalid := normalizeCreateNameCandidate(raw, isQuoted)
			if invalid {
				ambiguous = true
				continue
			}
			if !ok {
				continue
			}
			if !otherKindClaims[tok] {
				addName(raw, isQuoted)
			}
		}
	}

	for _, q := range reQuotedSpan.FindAllString(scan, -1) {
		tok, ok, invalid := normalizeCreateNameCandidate(q, true)
		if invalid {
			ambiguous = true
			continue
		}
		if !ok || seen[tok] || otherKindClaims[tok] || isKnownContextOrProhibitedID(tok, tctx, nil) {
			continue
		}
		ambiguous = true
	}
	if len(out) == 0 && !ambiguous && (len(segKinds) == 0 || (len(segKinds) == 1 && segKinds[kind])) {
		if reExplicitNameCueEN.MatchString(scan) && !strings.Contains(strings.ToLower(scan), "same name") {
			ambiguous = true
		}
		if reExplicitNameCueKO.MatchString(scan) {
			ambiguous = true
		}
	}
	if len(out) > 1 {
		ambiguous = true
	}

	return out, ambiguous
}

func matchesAnyTargetName(names, matchers []string) bool {
	for _, n := range names {
		for _, m := range matchers {
			if strings.EqualFold(strings.TrimSpace(n), strings.TrimSpace(m)) {
				return true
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
