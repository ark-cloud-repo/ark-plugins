package compiler

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

const quotedTokenPattern = `(?:"[^"\n]*"|'[^'\n]*'|` + "`[^`\n]*`" + `|“[^”\n]*”|‘[^’\n]*’)`

var (
	reCreateExplicitRefEN  = regexp.MustCompile(`(?i)\b(?:cloned\s+from|copied\s+from|derived\s+from|modeled\s+(?:on|after)|based\s+on|referencing|referring\s+to|with\s+reference\s+to|using\s+(?:the\s+)?(?:reference|template|baseline|sample))\s+(?:the\s+)?(?:(?:existing|reference|template|source|sample)\s+)?(?:(?:vm|virtual\s*machine|pod|workload|instance|vpc|subnet|volume|disk)\s+)?[a-z0-9][a-z0-9_-]*(?:'s)?(?:\s+(?:vm|virtual\s*machine|pod|workload|instance|config|spec|template|baseline))?\b`)
	reCreateFromRefEN      = regexp.MustCompile(`(?i)\b(?:from|after)\s+(?:the\s+)?(?:(?:existing|reference|template|source|sample)\s+)?(?:(vm|virtual\s*machine|pod|workload|instance|vpc|subnet|volume|disk)\s+)?([a-z0-9][a-z0-9_-]*)(?::[^\s,;]+)?(?:\s+(?:template|baseline|spec|config))?`)
	reCreatePurposeEN      = regexp.MustCompile(`(?i)\b(?:for|to\s+host|to\s+serve|hosting|serving|supporting|used\s+(?:by|for)|intended\s+for|dedicated\s+to|attached\s+to|assigned\s+to)\s+(?:the\s+)?(?:(?:existing|reference|template|source|sample|target|new)\s+)?(?:(vm|virtual\s*machine|pod|workload|instance|vpc|subnet|volume|disk)\s+)?([a-z0-9][a-z0-9_-]*)(?:'s)?(?:\s+(?:vm|virtual\s*machine|pod|workload|instance))?\b`)
	reCreateRefKO          = regexp.MustCompile(`(?i)(?:참고(?:할|용)?|기존)\s+(?:(?:vm|가상머신|파드|워크로드|인스턴스|vpc|서브넷|볼륨|디스크)\s+)?([a-z0-9][a-z0-9_-]*)`)
	reCreateModKO          = regexp.MustCompile(`(?i)(?:(?:기존|참고|템플릿|샘플)\s+)?(?:(vm|가상머신|파드|워크로드|인스턴스|vpc|서브넷|볼륨|디스크)\s+)?([a-z0-9][a-z0-9_-]*)(?:\s*(?:vm|가상머신|파드|워크로드|인스턴스))?(?:\s*(?:을|를))?\s*(위한|전용|용|참고(?:해|해서|하여|한|용)?|기반(?:으로)?|따라|복제(?:해|해서|하여)?|모방(?:해|해서|하여)?|대신|말고|제외(?:하고)?)(?:\s|$|[.,;])`)
	reCreateStandModKO     = regexp.MustCompile(`(?i)(?:^|\s)(?:vm|가상머신|파드|워크로드|인스턴스|서브넷|볼륨|디스크)(?:\s*(?:을|를))?\s*(?:위한|전용|용)(?:\s|$|[.,;])`)
	reCreateVerbClauseEN   = regexp.MustCompile(`(?i)\b(?:create|provision|launch|deploy|add|make|spin\s+up|boot|allocate|request|issue|new)\b([^.;]*)`)
	reCreateKindNoun       = regexp.MustCompile(`(?i)\b(floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|workload|pod|container|function|subnet|vpc|volume|disk|pvc|storage)\b|(공인\s*ip|플로팅(?:\s*ip)?|가상머신|인스턴스|워크로드|파드|컨테이너|서브넷|볼륨|디스크)`)
	rePrepBoundaryEN       = regexp.MustCompile(`(?i)\b(?:in|on|at|to|from|for|with|using|under|before|after|like|referencing|referring|based|modeled|cloned|copied|hosting|serving|supporting|intended|dedicated|attached|assigned|except|without)\b`)
	rePrepBoundaryKO       = regexp.MustCompile(`(?:참고|기반|복제|모방|제외|대신|말고|위한|전용|(?:\s|[a-z0-9_-])용(?:\s|$|[.,;]))`)
	reCreateNamed          = regexp.MustCompile(`(?i)(?:\b(?:named|called)\s*(?:as\s+)?|\bname\s*(?:[:=]\s*|(?:is|as)\s+|\s+))(` + quotedTokenPattern + `|[a-z0-9][a-z0-9._-]*)`)
	reProhibObjKind        = regexp.MustCompile(`(?i)\b(?:vpc|subnet|volume|disk|pvc|storage|floating[\s-]+ip|fip|pod|container|function|vm|virtual[\s-]+machine|instance|workload)\s+(` + quotedTokenPattern + `|[a-z0-9][a-z0-9._-]*)|(?:vpc|서브넷|볼륨|디스크|공인\s*ip|플로팅|파드|컨테이너|vm|가상머신|인스턴스|워크로드)\s+(` + quotedTokenPattern + `|[a-z0-9][a-z0-9._-]*)|(` + quotedTokenPattern + `|[a-z0-9][a-z0-9_-]*)\s*(?:은|는|을|를|도)\s*(?:생성|만들|추가|배포|삭제|제거|건드리|변경|수정)`)
	reNamedKO              = regexp.MustCompile(`이름(?:이|은|을|를)?\s*(?:[:=]\s*)?(` + quotedTokenPattern + `|[^\s,;]+)`)
	reNamedKORa            = regexp.MustCompile(`(?i)(` + quotedTokenPattern + `|[a-z0-9][a-z0-9._-]*)\s*(?:이)?(?:라는|이란)(?:\s+이름(?:의)?)?`)
	reQuotedBeforeKind     = regexp.MustCompile(`(?i)(?:^|[\s,(])(` + quotedTokenPattern + `)(?:의|인|(?:이)?(?:라는|이란))?\s+(floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|pod|container|function|workload|subnet|vpc|volume|disk|pvc|storage|공인\s*ip|플로팅(?:\s*ip)?|가상머신|인스턴스|워크로드|파드|컨테이너|서브넷|볼륨|디스크)(?:[\s.,;)'"]|으로|에서|은|는|을|를|이|가|와|과|랑|만|도|로|에|하나|$)`)
	reIDBeforeKind         = regexp.MustCompile(`(?i)(?:^|[\s,(])([a-z0-9][a-z0-9._-]*)(?:의|인|라는|이란)?\s+(floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|pod|container|function|workload|subnet|vpc|volume|disk|pvc|storage|공인\s*ip|플로팅(?:\s*ip)?|가상머신|인스턴스|워크로드|파드|컨테이너|서브넷|볼륨|디스크)(?:[\s.,;)'"]|으로|에서|은|는|을|를|이|가|와|과|랑|만|도|로|에|하나|$)`)
	reCreateVerbDirectEN   = regexp.MustCompile(`(?i)\b(?:create|provision|launch|deploy|add|make|spin\s+up|boot|allocate|request|issue|new)\s+(?:(?:new|single|another)\s+)?(` + quotedTokenPattern + `|[a-z0-9][a-z0-9._-]*)(?:\s|$|[.,;])`)
	reCreateVerbDirectKO   = regexp.MustCompile(`(?i)(?:^|\s)(` + quotedTokenPattern + `|[a-z0-9][a-z0-9._-]*)(?:을|를|은|는|이|가)?\s+(?:하나\s+)?(?:생성|만들|추가|배포|구축|설치|할당|발급)`)
	reCreateQualifierKV    = regexp.MustCompile(`(?i)(?:\b(?:image|image_ref|node|node_name|pool|storage_pool|gpu|gpu_profile|cidr|cidr_block|gateway|gateway_ip|vlan|vlan_id|mtu|access_mode|subnet_id|vpc_id|ip|ip_address)|(?:이미지|노드))\s*(?:=|:|\s)\s*(?:` + quotedTokenPattern + `|[a-z0-9][a-z0-9._:/-]*)`)
	reCreateSpecUnitToken  = regexp.MustCompile(`(?i)^\d+(?:v?cpu|cores?|gb|gib|mb|mib|tb|tib|g|m|ghz|mhz)?$`)
	reQuotedNetRefEN       = regexp.MustCompile(`(?i)\b(?:in|on|into|under|to)\s+(?:the\s+)?(?:subnet|vpc)\s+` + quotedTokenPattern)
	reQuotedNetRefKO       = regexp.MustCompile(`(?i)(?:(?:서브넷|vpc|subnet)\s+` + quotedTokenPattern + `|` + quotedTokenPattern + `\s*(?:서브넷|vpc|subnet))(?:에서|으로|안에|안|에|로)`)
	reQuotedSpan           = regexp.MustCompile(quotedTokenPattern)
	reExplicitNameCueEN    = regexp.MustCompile(`(?i)\b(?:named|called)\b|\bname\s*(?:[:=]|(?:is|as)\b)`)
	reExplicitNameCueKO    = regexp.MustCompile(`이름(?:이|은|을|를)?|이라는|라는|이란`)
	reUnquotedImageOrPath  = regexp.MustCompile(`(?i)^(?:[a-z0-9][a-z0-9._/-]*:[a-z0-9._-]+|[a-z0-9][a-z0-9._-]*/[a-z0-9._/-]+)$`)
	reDisjunctiveBetween   = regexp.MustCompile(`(?i)(?:^|\s)(?:or|또는|혹은|아니면)(?:\s|$)|(?:^|\s)/(?:\s|$)`)
	reNumericSpecAlt       = regexp.MustCompile(`(?i)\b\d+(?:\.\d+)?\s*(?:or|/)\s*\d+(?:\s*(?:v?cpu|cores?|gb|gib|mb|mib|tb|tib|g|m|ghz|mhz))?\b`)
	reLeadingCreateVerbEN  = regexp.MustCompile(`(?i)^\s*(create|provision|launch|deploy|add|make|spin\s+up|boot|allocate|request|issue)\b`)
	reTrailingCreateVerbKO = regexp.MustCompile(`(?:생성|만들|추가|배포|구축|설치|할당|발급)[^,;]*$`)
	reCreateSplitCoord     = regexp.MustCompile(`(?i)(?:,\s*and\s+|\s+and\s+|\s+및\s+|\s+하고\s+|,\s+|(?:와|과|랑)\s+)`)
	reCreateSpecConflict   = regexp.MustCompile(`(?i)\b\d+\s*(?:v?cpu|cores?|gb|gib|mb|mib|g)\b|\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b`)
)

type createTargetSpan struct {
	kind  string
	name  string
	start int
	end   int
}

func unquoteCreateToken(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	switch {
	case len(s) >= 2 && strings.HasPrefix(s, `"`) && strings.HasSuffix(s, `"`):
		return strings.ToLower(strings.TrimSpace(s[1 : len(s)-1])), true
	case len(s) >= 2 && strings.HasPrefix(s, `'`) && strings.HasSuffix(s, `'`):
		return strings.ToLower(strings.TrimSpace(s[1 : len(s)-1])), true
	case len(s) >= 2 && strings.HasPrefix(s, "`") && strings.HasSuffix(s, "`"):
		return strings.ToLower(strings.TrimSpace(s[1 : len(s)-1])), true
	case strings.HasPrefix(s, "“") && strings.HasSuffix(s, "”") && len(s) > len("“”"):
		return strings.ToLower(strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(s, "“"), "”"))), true
	case strings.HasPrefix(s, "‘") && strings.HasSuffix(s, "’") && len(s) > len("‘’"):
		return strings.ToLower(strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(s, "‘"), "’"))), true
	}
	return strings.ToLower(s), false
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
		for _, seg := range expandCreateClauseSegments(aff, tctx) {
			core := stripCreateReferenceAndModifierPhrases(seg, kind, tctx, extraSubnets, extraProhibited)
			if strings.TrimSpace(core) == "" {
				continue
			}
			if !hasPositiveCreateIntent(core, seg, tctx) {
				continue
			}
			if !clauseSupportsCreateKindBound(core, kind, tctx) {
				continue
			}
			if len(orderedClauseBoundCreateKinds(core, tctx)) > 1 && hasMixedKindSpecConflict(core) {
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
				} else if kind != KindFloatingIP && clauseMentionsAnyMatcher(seg, matchers) {
					mentionedOnlyInStrippedRef = true
				}
				continue
			}
			if kind != KindFloatingIP && clauseMentionsAnyMatcher(seg, matchers) && !clauseMentionsAnyMatcher(core, matchers) {
				mentionedOnlyInStrippedRef = true
				continue
			}
			hasMatchingClause = true
			if clauseMentionsAnyMatcher(core, matchers) {
				targetExplicitlyAffirmed = true
			}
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
	if reResourceNounID.MatchString(seg) || reCreateNamed.MatchString(seg) || reNamedKO.MatchString(seg) {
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
			prefixHasExplicitRes := reResourceNounID.MatchString(cur[:start]) || reCreateNamed.MatchString(cur[:start])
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

func maskQuotedSpans(s string) string {
	return reQuotedSpan.ReplaceAllStringFunc(s, func(m string) string {
		return strings.Repeat(" ", len(m))
	})
}

func isInsideQuotedRange(ranges [][]int, start, end int) bool {
	for _, r := range ranges {
		if len(r) == 2 && start >= r[0] && end <= r[1] {
			return true
		}
	}
	return false
}

type createRequiredTarget struct {
	kind   string
	target string
}

func maskCreateKindScanWithFill(text string, tctx *TenantContext, fill byte) string {
	fillStr := func(n int) string {
		return strings.Repeat(string(fill), n)
	}
	cur := replaceAllRegexIndexFunc(reCreateNamed, text, func(start int, full string, _ []string) string {
		if strings.HasSuffix(strings.TrimSpace(strings.ToLower(text[:start])), "same") {
			return full
		}
		return fillStr(len(full))
	})
	cur = reNamedKO.ReplaceAllStringFunc(cur, func(m string) string {
		return fillStr(len(m))
	})
	cur = reNamedKORa.ReplaceAllStringFunc(cur, func(m string) string {
		return fillStr(len(m))
	})
	cur = reQuotedSpan.ReplaceAllStringFunc(cur, func(m string) string {
		return fillStr(len(m))
	})
	if tctx == nil {
		return cur
	}
	seen := make(map[string]bool)
	maskIdent := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		low := strings.ToLower(trimmed)
		if low == "" || seen[low] || !isCompoundIdentifier(trimmed) {
			return
		}
		seen[low] = true
		reTok := regexp.MustCompile(`(?i)` + regexp.QuoteMeta(trimmed))
		cur = replaceAllRegexIndexFunc(reTok, cur, func(start int, full string, _ []string) string {
			end := start + len(full)
			if (start > 0 && isIdentCharByte(cur[start-1])) || (end < len(cur) && isIdentCharByte(cur[end])) {
				return full
			}
			return fillStr(len(full))
		})
	}
	for _, w := range tctx.Workloads {
		maskIdent(w.Name)
		maskIdent(w.ID)
	}
	for _, s := range tctx.Subnets {
		maskIdent(s.Name)
		maskIdent(s.ID)
	}
	for _, v := range tctx.VPCs {
		maskIdent(v.Name)
		maskIdent(v.ID)
	}
	for _, vol := range tctx.Volumes {
		maskIdent(vol.Name)
		maskIdent(vol.ID)
	}
	return cur
}

func maskCreateKindScan(text string, tctx *TenantContext) string {
	return maskCreateKindScanWithFill(text, tctx, ' ')
}

func isIdentCharByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || isIdentJoinerByte(b)
}

func hasMixedKindSpecConflict(core string) bool {
	return reCreateSpecConflict.MatchString(maskCreateKindScan(core, nil))
}

func parenDepthBefore(s string, idx int) int {
	depth := 0
	for i := 0; i < idx && i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		}
	}
	return depth
}

func expandCreateClauseSegments(aff string, tctx *TenantContext) []string {
	trimmedAff := strings.TrimSpace(aff)
	if trimmedAff == "" || detectActionWithContext(trimmedAff, tctx) != ActionCreate {
		return []string{aff}
	}
	masked := maskCreateKindScanWithFill(aff, tctx, '#')
	rawMatches := reCreateSplitCoord.FindAllStringIndex(masked, -1)
	var splitLocs [][]int
	for _, loc := range rawMatches {
		if len(loc) == 2 && parenDepthBefore(masked, loc[0]) == 0 {
			splitLocs = append(splitLocs, loc)
		}
	}
	if len(splitLocs) == 0 {
		return []string{aff}
	}

	enVerb := ""
	if m := reLeadingCreateVerbEN.FindStringSubmatch(aff); len(m) >= 2 {
		enVerb = strings.TrimSpace(m[1])
	}
	koVerb := ""
	if enVerb == "" {
		koVerb = strings.TrimSpace(reTrailingCreateVerbKO.FindString(aff))
	}
	withVerb := func(raw string) string {
		s := strings.TrimSpace(raw)
		if s == "" || hasCreateAction(s, tctx) {
			return s
		}
		if enVerb != "" {
			return enVerb + " " + s
		}
		if koVerb != "" {
			return s + " " + koVerb
		}
		return s
	}

	pieces := make([]string, 0, len(splitLocs)+1)
	seps := make([]string, 0, len(splitLocs))
	last := 0
	for _, loc := range splitLocs {
		pieces = append(pieces, aff[last:loc[0]])
		seps = append(seps, aff[loc[0]:loc[1]])
		last = loc[1]
	}
	pieces = append(pieces, aff[last:])

	out := make([]string, 0, len(pieces))
	cur := pieces[0]
	for i := 1; i < len(pieces); i++ {
		p := strings.TrimSpace(pieces[i])
		canSplit := false
		if p != "" && !isSegmentProhibited(p, tctx) && !hasDeleteAction(p, tctx) && !hasUpdateAction(p, tctx) {
			curCand := withVerb(cur)
			pieceCand := withVerb(p)
			curKinds := orderedClauseBoundCreateKinds(curCand, tctx)
			pieceKinds := orderedClauseBoundCreateKinds(pieceCand, tctx)
			if len(curKinds) >= 1 && len(pieceKinds) >= 1 {
				canSplit = true
			}
		}
		if canSplit {
			if finalized := withVerb(cur); finalized != "" {
				out = append(out, finalized)
			}
			cur = pieces[i]
		} else {
			cur = cur + seps[i-1] + pieces[i]
		}
	}
	if finalized := withVerb(cur); finalized != "" {
		out = append(out, finalized)
	}
	if len(out) <= 1 {
		return []string{aff}
	}
	return out
}

func collectRequiredExplicitCreateTargets(prompt string, tctx *TenantContext, extraSubnets []string) []createRequiredTarget {
	if strings.TrimSpace(prompt) == "" {
		return nil
	}
	clauses := splitClausesWithContext(prompt, tctx)
	if len(clauses) == 0 {
		return nil
	}
	extraProhibited := collectPromptProhibitedMatchers(prompt, nil, tctx)
	seen := make(map[string]bool)
	var out []createRequiredTarget
	for _, c := range clauses {
		aff, ok := sanitizeAffirmativeClause(c, tctx)
		if !ok || detectActionWithContext(aff, tctx) != ActionCreate {
			continue
		}
		for _, seg := range expandCreateClauseSegments(aff, tctx) {
			base := stripCreateReferenceAndModifierPhrases(seg, "", tctx, extraSubnets, extraProhibited)
			if strings.TrimSpace(base) == "" {
				continue
			}
			kinds := orderedClauseBoundCreateKinds(base, tctx)
			if len(kinds) == 0 {
				detKind, _, _ := detectExplicitKind(base, tctx)
				if detKind != "" {
					kinds = []string{detKind}
				}
			}
			for _, kind := range kinds {
				if isKindGloballyProhibitedForCreate(prompt, kind, tctx) {
					continue
				}
				core := stripCreateReferenceAndModifierPhrases(seg, kind, tctx, extraSubnets, extraProhibited)
				if strings.TrimSpace(core) == "" {
					continue
				}
				if !hasPositiveCreateIntent(core, seg, tctx) || !clauseSupportsCreateKindBound(core, kind, tctx) {
					continue
				}
				explicitNames, ambiguous := extractCreateDirectTargetNames(core, kind, tctx, extraSubnets)
				if ambiguous || len(explicitNames) == 0 {
					continue
				}
				for _, name := range explicitNames {
					if isCreateTargetExplicitlyProhibited(prompt, kind, []string{name}, tctx) {
						continue
					}
					key := kind + "|" + name
					if !seen[key] {
						seen[key] = true
						out = append(out, createRequiredTarget{kind: kind, target: name})
					}
				}
			}
		}
	}
	return out
}

func orderedClauseBoundCreateKinds(core string, tctx *TenantContext) []string {
	seen := make(map[string]bool)
	var ordered []string
	addKind := func(k string) {
		if k != "" && !seen[k] {
			seen[k] = true
			ordered = append(ordered, k)
		}
	}
	scan := strings.ToLower(maskCreateKindScan(core, tctx))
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
		for _, loc := range reCreateKindNoun.FindAllStringIndex(obj, -1) {
			if !isStandaloneKindMatch(obj, loc[0], loc[1]) {
				continue
			}
			if parsed, exp, wl := parseKindNoun(obj[loc[0]:loc[1]]); exp || wl {
				addKind(parsed)
			}
		}
	}
	if len(ordered) > 0 {
		return ordered
	}
	headObj := scan
	if loc := rePrepBoundaryEN.FindStringIndex(headObj); loc != nil {
		headObj = headObj[:loc[0]]
	}
	if loc := rePrepBoundaryKO.FindStringIndex(headObj); loc != nil {
		headObj = headObj[:loc[0]]
	}
	for _, loc := range reCreateKindNoun.FindAllStringIndex(headObj, -1) {
		if !isStandaloneKindMatch(headObj, loc[0], loc[1]) {
			continue
		}
		if parsed, exp, wl := parseKindNoun(headObj[loc[0]:loc[1]]); exp || wl {
			addKind(parsed)
		}
	}
	return ordered
}

func clauseBoundCreateKinds(core string, tctx *TenantContext) map[string]bool {
	ordered := orderedClauseBoundCreateKinds(core, tctx)
	bound := make(map[string]bool, len(ordered))
	for _, k := range ordered {
		bound[k] = true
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
			prefixHasExplicitRes := reResourceNounID.MatchString(cur[:start]) || reCreateNamed.MatchString(cur[:start])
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
	scan := strings.ToLower(maskCreateKindScan(seg, tctx))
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
		"or", "and", "either", "neither", "nor",
		"하나", "신규", "새", "새로", "같은", "기본", "생성", "만들", "만들어", "해줘", "주세요",
		"또는", "혹은", "아니면":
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
		if inner == "" || !reDNS1123Name.MatchString(inner) {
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

func stripDisjunctivePrefix(s string) (string, bool) {
	trimmed := strings.TrimSpace(s)
	low := strings.ToLower(trimmed)
	switch {
	case strings.HasPrefix(low, "or ") || strings.HasPrefix(low, "or\t"):
		return strings.TrimSpace(trimmed[2:]), true
	case strings.HasPrefix(trimmed, "또는") && (len(trimmed) == len("또는") || trimmed[len("또는")] == ' ' || trimmed[len("또는")] == '\t' || strings.HasPrefix(trimmed[len("또는"):], `"`) || strings.HasPrefix(trimmed[len("또는"):], `'`) || strings.HasPrefix(trimmed[len("또는"):], "“") || strings.HasPrefix(trimmed[len("또는"):], "‘")):
		return strings.TrimSpace(trimmed[len("또는"):]), true
	case strings.HasPrefix(trimmed, "혹은") && (len(trimmed) == len("혹은") || trimmed[len("혹은")] == ' ' || trimmed[len("혹은")] == '\t'):
		return strings.TrimSpace(trimmed[len("혹은"):]), true
	case strings.HasPrefix(trimmed, "아니면") && (len(trimmed) == len("아니면") || trimmed[len("아니면")] == ' ' || trimmed[len("아니면")] == '\t'):
		return strings.TrimSpace(trimmed[len("아니면"):]), true
	case strings.HasPrefix(trimmed, "/"):
		return strings.TrimSpace(trimmed[1:]), true
	default:
		return "", false
	}
}

func hasAmbiguousAlternationAfter(after string) bool {
	candidateAfter, matched := stripDisjunctivePrefix(after)
	if !matched || candidateAfter == "" {
		return false
	}
	sawKind := false
	for step := 0; step < 6 && candidateAfter != ""; step++ {
		low := strings.ToLower(candidateAfter)
		stripped := false
		for _, prefix := range []string{
			"create ", "provision ", "launch ", "deploy ", "add ", "make ", "spin up ", "boot ", "allocate ", "request ", "issue ",
			"a ", "an ", "the ", "new ", "another ", "single ", "one ", "새 ", "신규 ", "하나의 ",
			"named as ", "named ", "called as ", "called ", "name is ", "name as ", "name: ", "name= ", "name ",
			"이름이 ", "이름은 ", "이름 ",
		} {
			if strings.HasPrefix(low, prefix) {
				candidateAfter = strings.TrimLeft(candidateAfter[len(prefix):], " \t:=")
				stripped = true
				break
			}
		}
		if stripped {
			continue
		}
		if loc := reCreateKindNoun.FindStringIndex(candidateAfter); loc != nil && loc[0] == 0 && isStandaloneKindMatch(candidateAfter, loc[0], loc[1]) {
			if _, exp, wl := parseKindNoun(candidateAfter[loc[0]:loc[1]]); exp || wl {
				sawKind = true
				candidateAfter = strings.TrimLeft(candidateAfter[loc[1]:], " \t:=")
				continue
			}
		}
		break
	}
	if candidateAfter == "" {
		return sawKind
	}
	if qRaw, _, ok, _ := consumeQuotedPrefix(candidateAfter); ok {
		return qRaw != ""
	}
	fields := strings.Fields(candidateAfter)
	if len(fields) == 0 {
		return sawKind
	}
	tok, ok, invalid := normalizeCreateNameCandidate(fields[0], false)
	if invalid {
		return true
	}
	if ok && tok != "" && !isActionWordToken(tok) && !isStopToken(tok) && !isSpecToken(tok) {
		return true
	}
	return sawKind
}

func hasAmbiguousAlternationBefore(before string) bool {
	cur := strings.TrimRight(before, " \t:=")
	if cur == "" {
		return false
	}
	for step := 0; step < 6 && cur != ""; step++ {
		low := strings.ToLower(cur)
		stripped := false
		for _, suffix := range []string{
			" named", " called", " name", " as", " is",
			" a", " an", " the", " new", " another", " single", " one",
			" create", " provision", " launch", " deploy", " add", " make", " boot", " allocate", " request", " issue",
		} {
			if strings.HasSuffix(low, suffix) {
				cur = strings.TrimRight(cur[:len(cur)-len(suffix)], " \t:=")
				stripped = true
				break
			}
		}
		if stripped {
			continue
		}
		matches := reCreateKindNoun.FindAllStringIndex(low, -1)
		if len(matches) > 0 {
			lastLoc := matches[len(matches)-1]
			if lastLoc[1] == len(low) && isStandaloneKindMatch(low, lastLoc[0], lastLoc[1]) {
				cur = strings.TrimRight(cur[:lastLoc[0]], " \t:=")
				continue
			}
		}
		break
	}
	if cur == "" {
		return false
	}
	left := ""
	switch {
	case strings.EqualFold(cur, "or"):
		return false
	case len(cur) > 3 && strings.EqualFold(cur[len(cur)-2:], "or") && (cur[len(cur)-3] == ' ' || cur[len(cur)-3] == '\t'):
		left = strings.TrimSpace(cur[:len(cur)-2])
	case strings.HasSuffix(cur, "또는"):
		base := strings.TrimSpace(strings.TrimSuffix(cur, "또는"))
		if base != "" {
			left = base
		}
	case strings.HasSuffix(cur, "혹은"):
		base := strings.TrimSpace(strings.TrimSuffix(cur, "혹은"))
		if base != "" {
			left = base
		}
	case strings.HasSuffix(cur, "아니면"):
		base := strings.TrimSpace(strings.TrimSuffix(cur, "아니면"))
		if base != "" {
			left = base
		}
	case strings.HasSuffix(cur, "/"):
		left = strings.TrimSpace(strings.TrimSuffix(cur, "/"))
	default:
		return false
	}
	if left == "" {
		return false
	}
	for _, q := range []string{`"`, `'`, "`", "”", "’"} {
		if strings.HasSuffix(left, q) {
			return true
		}
	}
	fields := strings.Fields(left)
	if len(fields) == 0 {
		return false
	}
	lastTok := fields[len(fields)-1]
	trimmed := trimCreateTokenSuffix(lastTok)
	if isSpecToken(trimmed) || isActionWordToken(trimmed) || isStopToken(trimmed) {
		return false
	}
	if _, exp, wl := parseKindNoun(trimmed); exp || wl {
		return true
	}
	tok, ok, invalid := normalizeCreateNameCandidate(lastTok, false)
	if invalid {
		return true
	}
	return ok && tok != "" && !isGenericPreKindModifier(tok)
}

func hasDisjunctiveBetweenSpans(scan string, spans []createTargetSpan) bool {
	if len(spans) < 2 {
		return false
	}
	ordered := append([]createTargetSpan(nil), spans...)
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].start != ordered[j].start {
			return ordered[i].start < ordered[j].start
		}
		return ordered[i].end < ordered[j].end
	})
	for i := 1; i < len(ordered); i++ {
		prev := ordered[i-1]
		curr := ordered[i]
		if curr.start < prev.end || prev.name == curr.name {
			continue
		}
		between := scan[prev.end:curr.start]
		cleaned := reNumericSpecAlt.ReplaceAllString(between, " ")
		if reDisjunctiveBetween.MatchString(cleaned) || strings.Contains(cleaned, "/") {
			return true
		}
	}
	return false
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
	low := strings.ToLower(maskCreateKindScan(prefix, tctx))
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
	qRanges := reQuotedSpan.FindAllStringIndex(scan, -1)
	segKinds := extractExplicitKindsInSegment(scan, tctx)
	var out []string
	var allSpans []createTargetSpan
	seen := make(map[string]bool)
	ambiguous := false
	addSpan := func(targetKind, tok string, start, end int) {
		allSpans = append(allSpans, createTargetSpan{
			kind:  targetKind,
			name:  tok,
			start: start,
			end:   end,
		})
	}
	addName := func(raw string, explicitSlot bool, start, end int) {
		tok, ok, invalid := normalizeCreateNameCandidate(raw, explicitSlot)
		if invalid {
			ambiguous = true
			return
		}
		if !ok {
			return
		}
		addSpan(kind, tok, start, end)
		if !seen[tok] {
			seen[tok] = true
			out = append(out, tok)
		}
	}

	otherKindClaims := make(map[string]bool)
	for _, loc := range reCreateNamed.FindAllStringSubmatchIndex(scan, -1) {
		if len(loc) < 4 || isInsideQuotedRange(qRanges, loc[0], loc[0]+1) {
			continue
		}
		if strings.HasSuffix(strings.TrimSpace(strings.ToLower(scan[:loc[0]])), "same") {
			continue
		}
		precKind := closestPrecedingKindInPrefix(scan[:loc[0]], tctx)
		if precKind == kind || (precKind == "" && len(segKinds) <= 1) {
			addName(scan[loc[2]:loc[3]], true, loc[2], loc[3])
			if hasAmbiguousAlternationAfter(scan[loc[1]:]) || hasAmbiguousAlternationBefore(scan[:loc[0]]) {
				ambiguous = true
			}
		} else if precKind != "" {
			if tok, ok, _ := normalizeCreateNameCandidate(scan[loc[2]:loc[3]], true); ok {
				addSpan(precKind, tok, loc[2], loc[3])
				otherKindClaims[tok] = true
			}
			if hasAmbiguousAlternationAfter(scan[loc[1]:]) {
				ambiguous = true
			}
		}
	}
	for _, loc := range reNamedKO.FindAllStringSubmatchIndex(scan, -1) {
		if len(loc) < 4 || isInsideQuotedRange(qRanges, loc[0], loc[0]+1) {
			continue
		}
		adjKind := adjacentKindForKORa(scan, loc[0], loc[1], tctx)
		if adjKind == kind || (adjKind == "" && len(segKinds) <= 1) {
			addName(scan[loc[2]:loc[3]], true, loc[2], loc[3])
			if hasAmbiguousAlternationAfter(scan[loc[1]:]) || hasAmbiguousAlternationBefore(scan[:loc[0]]) {
				ambiguous = true
			}
		} else if adjKind != "" {
			if tok, ok, _ := normalizeCreateNameCandidate(scan[loc[2]:loc[3]], true); ok {
				addSpan(adjKind, tok, loc[2], loc[3])
				otherKindClaims[tok] = true
			}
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
			addName(scan[loc[2]:loc[3]], true, loc[2], loc[3])
			if hasAmbiguousAlternationAfter(scan[loc[1]:]) || hasAmbiguousAlternationBefore(scan[:loc[0]]) {
				ambiguous = true
			}
		} else if adjKind != "" {
			if tok, ok, _ := normalizeCreateNameCandidate(scan[loc[2]:loc[3]], true); ok {
				addSpan(adjKind, tok, loc[2], loc[3])
				otherKindClaims[tok] = true
			}
			if hasAmbiguousAlternationAfter(scan[loc[1]:]) {
				ambiguous = true
			}
		}
	}

	for _, loc := range reCreateKindNoun.FindAllStringIndex(scan, -1) {
		if isInsideQuotedRange(qRanges, loc[0], loc[1]) || !isStandaloneKindMatch(scan, loc[0], loc[1]) {
			continue
		}
		nounKind, exp, wl := parseKindNoun(scan[loc[0]:loc[1]])
		if !exp && !wl {
			continue
		}
		if hasAmbiguousAlternationBefore(scan[:loc[0]]) {
			ambiguous = true
		}
		cursor := loc[1]
		tokIdx := 0
		for cursor < len(scan) {
			if tokIdx > 0 {
				if hasAmbiguousAlternationAfter(scan[cursor:]) {
					ambiguous = true
				}
				rem := scan[cursor:]
				trimmed := strings.TrimSpace(rem)
				leadTrim := len(rem) - len(strings.TrimLeft(rem, " \t"))
				switch {
				case strings.HasPrefix(trimmed, ","):
					idx := strings.Index(rem, ",")
					cursor += idx + 1
				case strings.HasPrefix(strings.ToLower(trimmed), "and "):
					cursor += leadTrim + 4
				case strings.HasPrefix(trimmed, "및 "):
					cursor += leadTrim + len("및 ")
				default:
					cursor = len(scan)
				}
				if cursor >= len(scan) {
					break
				}
			}
			rem := scan[cursor:]
			wsLead := len(rem) - len(strings.TrimLeft(rem, " \t:="))
			wordStart := cursor + wsLead
			word, quoted, _, unterm := nextCreateAfterKindToken(rem)
			if unterm {
				if nounKind == kind {
					ambiguous = true
				}
				break
			}
			if word == "" {
				break
			}
			wordEnd := wordStart + len(word)
			cursor = wordEnd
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
			if hasAmbiguousAlternationAfter(scan[cursor:]) {
				ambiguous = true
			}
			if nounKind == kind {
				addName(word, quoted, wordStart, wordEnd)
			} else {
				addSpan(nounKind, tok, wordStart, wordEnd)
				otherKindClaims[tok] = true
			}
			tokIdx++
		}
	}

	for _, loc := range reQuotedBeforeKind.FindAllStringSubmatchIndex(scan, -1) {
		if len(loc) < 6 || isInsideQuotedRange(qRanges, loc[4], loc[5]) {
			continue
		}
		nounKind, exp, wl := parseKindNoun(scan[loc[4]:loc[5]])
		if !exp && !wl {
			continue
		}
		rawTok := scan[loc[2]:loc[3]]
		tok, ok, invalid := normalizeCreateNameCandidate(rawTok, true)
		if invalid {
			if nounKind == kind {
				ambiguous = true
			}
			continue
		}
		if !ok {
			continue
		}
		if hasAmbiguousAlternationAfter(scan[loc[1]:]) || hasAmbiguousAlternationBefore(scan[:loc[2]]) {
			ambiguous = true
		}
		if nounKind == kind {
			addName(rawTok, true, loc[2], loc[3])
		} else {
			addSpan(nounKind, tok, loc[2], loc[3])
			otherKindClaims[tok] = true
		}
	}

	koreanOrder := hasHangul(scan)
	for _, loc := range reIDBeforeKind.FindAllStringSubmatchIndex(scan, -1) {
		if len(loc) < 6 || isInsideQuotedRange(qRanges, loc[2], loc[3]) || isInsideQuotedRange(qRanges, loc[4], loc[5]) {
			continue
		}
		nounKind, exp, wl := parseKindNoun(scan[loc[4]:loc[5]])
		if !exp && !wl {
			continue
		}
		rawTok := scan[loc[2]:loc[3]]
		tok, ok, invalid := normalizeCreateNameCandidate(rawTok, false)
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
		if hasAmbiguousAlternationAfter(scan[loc[1]:]) || hasAmbiguousAlternationBefore(scan[:loc[2]]) {
			ambiguous = true
		}
		if nounKind == kind {
			addName(tok, false, loc[2], loc[3])
		} else {
			addSpan(nounKind, tok, loc[2], loc[3])
			otherKindClaims[tok] = true
		}
	}

	if len(out) == 0 && !ambiguous {
		for _, loc := range reCreateVerbDirectEN.FindAllStringSubmatchIndex(scan, -1) {
			if len(loc) < 4 || isInsideQuotedRange(qRanges, loc[0], loc[0]+1) {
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
				addName(raw, isQuoted, loc[2], loc[3])
			}
		}
		for _, loc := range reCreateVerbDirectKO.FindAllStringSubmatchIndex(scan, -1) {
			if len(loc) < 4 || isInsideQuotedRange(qRanges, loc[0], loc[0]+1) {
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
				addName(raw, isQuoted, loc[2], loc[3])
			}
		}
	}

	for _, loc := range reQuotedSpan.FindAllStringIndex(scan, -1) {
		q := scan[loc[0]:loc[1]]
		if hasAmbiguousAlternationAfter(scan[loc[1]:]) || hasAmbiguousAlternationBefore(scan[:loc[0]]) {
			ambiguous = true
		}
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
	if !ambiguous && hasDisjunctiveBetweenSpans(scan, allSpans) {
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
