package compiler

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	reCreateExplicitRefEN  = regexp.MustCompile(`(?i)\b(?:cloned\s+from|copied\s+from|derived\s+from|modeled\s+(?:on|after)|based\s+on|referencing|referring\s+to|with\s+reference\s+to|using\s+(?:the\s+)?(?:reference|template|baseline|sample))\s+(?:the\s+)?(?:(?:existing|reference|template|source|sample)\s+)?(?:(?:vm|virtual\s*machine|pod|workload|instance|vpc|subnet|volume|disk)\s+)?[a-z0-9][a-z0-9_-]*(?:'s)?(?:\s+(?:vm|virtual\s*machine|pod|workload|instance|config|spec|template|baseline))?\b`)
	reCreateFromRefEN      = regexp.MustCompile(`(?i)\b(?:from|after)\s+(?:the\s+)?(?:(?:existing|reference|template|source|sample)\s+)?(?:(vm|virtual\s*machine|pod|workload|instance|vpc|subnet|volume|disk)\s+)?([a-z0-9][a-z0-9_-]*)(?::[^\s,;]+)?(?:\s+(?:template|baseline|spec|config))?`)
	reCreatePurposeEN      = regexp.MustCompile(`(?i)\b(?:for|to\s+host|to\s+serve|hosting|serving|supporting|used\s+(?:by|for)|intended\s+for|dedicated\s+to|attached\s+to|assigned\s+to)\s+(?:the\s+)?(?:(?:existing|reference|template|source|sample|target|new)\s+)?(?:(vm|virtual\s*machine|pod|workload|instance|vpc|subnet|volume|disk)\s+)?([a-z0-9][a-z0-9_-]*)(?:'s)?(?:\s+(?:vm|virtual\s*machine|pod|workload|instance))?\b`)
	reCreateRefKO          = regexp.MustCompile(`(?i)(?:참고(?:할|용)?|기존)\s+(?:(?:vm|가상머신|파드|워크로드|인스턴스|vpc|서브넷|볼륨|디스크)\s+)?([a-z0-9][a-z0-9_-]*)`)
	reCreateModKO          = regexp.MustCompile(`(?i)(?:(?:기존|참고|템플릿|샘플)\s+)?(?:(vm|가상머신|파드|워크로드|인스턴스|vpc|서브넷|볼륨|디스크)\s+)?([a-z0-9][a-z0-9_-]*)(?:\s*(?:vm|가상머신|파드|워크로드|인스턴스))?(?:\s*(?:을|를))?\s*(위한|전용|용|참고(?:해|해서|하여|한|용)?|기반(?:으로)?|따라|복제(?:해|해서|하여)?|모방(?:해|해서|하여)?|대신|말고|제외(?:하고)?)(?:\s|$|[.,;])`)
	reCreateStandModKO     = regexp.MustCompile(`(?i)(?:^|\s)(?:vm|가상머신|파드|워크로드|인스턴스|서브넷|볼륨|디스크)(?:\s*(?:을|를))?\s*(?:위한|전용|용)(?:\s|$|[.,;])`)
	reProhibObjKind        = regexp.MustCompile(`(?i)\b(?:vpc|subnet|volume|disk|pvc|storage|floating[\s-]+ip|fip|pod|container|function|vm|virtual[\s-]+machine|instance|workload)\s+(` + quotedTokenPattern + `|[a-z0-9][a-z0-9._-]*)|(?:vpc|서브넷|볼륨|디스크|공인\s*ip|플로팅|파드|컨테이너|vm|가상머신|인스턴스|워크로드)\s+(` + quotedTokenPattern + `|[a-z0-9][a-z0-9._-]*)|(` + quotedTokenPattern + `|[a-z0-9][a-z0-9_-]*)\s*(?:은|는|을|를|도)\s*(?:생성|만들|추가|배포|삭제|제거|건드리|변경|수정)`)
	reLeadingCreateVerbEN  = regexp.MustCompile(`(?i)^\s*(create|provision|launch|deploy|add|make|spin\s+up|boot|allocate|request|issue)\b`)
	reTrailingCreateVerbKO = regexp.MustCompile(`(?:생성|만들|추가|배포|구축|설치|할당|발급)[^,;]*$`)
	reCreateSplitCoord     = regexp.MustCompile(`(?i)(?:,\s*and\s+|\s+and\s+|\s+및\s+|\s+하고\s+|,\s+|(?:와|과|랑)\s+)`)
	rePromptAltDisjunction = regexp.MustCompile(`(?i)(?:^|[\s,;:\(\[（])(?:or|nor|alternatively|otherwise|또는|혹은|아니면)(?:[\s,;.:!?\)\]）]|$)|(?:^|[\s\(\[（])/(?:[\s\)\]）]|$)|(?:하거나|이거나)(?:[\s,;.:!?\)\]）]|$)`)
	reNumericSpecAltPrompt = regexp.MustCompile(`(?i)\b\d+(?:\.\d+)?\s*(?:or|/|또는|혹은)\s*\d+(?:\.\d+)?(?:\s*(?:(?:v?cpu|cores?|gb|gib|mb|mib|tb|tib|g|m|ghz|mhz)\b|(?:코어|기가|메가)))?`)
	reUnitSpecAlt          = regexp.MustCompile(`(?i)\b\d+(?:\.\d+)?\s*(?:(?:v?cpu|cores?|gb|gib|mb|mib|tb|tib|g|m|ghz|mhz)\b|(?:코어|기가|메가))(?:\s+(?:ram|mem|memory|disk|storage|메모리|디스크)\b)?(?:\s*(?:or|/|또는|혹은)\s*\d+(?:\.\d+)?\s*(?:(?:v?cpu|cores?|gb|gib|mb|mib|tb|tib|g|m|ghz|mhz)\b|(?:코어|기가|메가))(?:\s+(?:ram|mem|memory|disk|storage|메모리|디스크)\b)?)+`)
	reDelimitedGroup       = regexp.MustCompile(`\([^()\n]*\)|\[[^\[\]\n]*\]|（[^（）\n]*）`)
	reLeadingDisjGroup     = regexp.MustCompile(`(?i)^\s*(?:or|nor|alternatively|otherwise|또는|혹은|아니면)(?:[\s,;.:!?]|$)`)
	reLeadingNegatedGroup  = regexp.MustCompile(`(?i)^\s*(?:not|never|neither|no|without|except|excluding|instead\s+of|rather\s+than|do\s+not|don't|dont|keep|preserve|retain|leave)\b`)
)

func stripDelimitedOuter(span string) string {
	switch {
	case strings.HasPrefix(span, "(") && strings.HasSuffix(span, ")"):
		return span[1 : len(span)-1]
	case strings.HasPrefix(span, "[") && strings.HasSuffix(span, "]"):
		return span[1 : len(span)-1]
	case strings.HasPrefix(span, "（") && strings.HasSuffix(span, "）"):
		return strings.TrimSuffix(strings.TrimPrefix(span, "（"), "）")
	default:
		return span
	}
}

func extractAffirmativeGroupText(inner string, tctx *TenantContext) string {
	trimmed := strings.TrimSpace(inner)
	if trimmed == "" {
		return ""
	}
	var kept []string
	protected := splitKoreanProtectiveOutsideDelimiters(trimmed)
	for _, rl := range strings.Split(protected, "\n") {
		line := strings.TrimSpace(rl)
		if line == "" {
			continue
		}
		for _, p := range splitByHardSeparatorsWithScope(line, tctx) {
			for _, sub := range splitCommaIfActionClausesWithContext(p, tctx) {
				piece := strings.TrimSpace(sub)
				if piece == "" {
					continue
				}
				if reLeadingDisjGroup.MatchString(piece) {
					kept = append(kept, piece)
					continue
				}
				if reLeadingNegatedGroup.MatchString(piece) {
					continue
				}
				aff, ok := sanitizeAffirmativeClause(piece, tctx)
				if !ok || strings.TrimSpace(aff) == "" {
					continue
				}
				if reLeadingNegatedGroup.MatchString(aff) {
					continue
				}
				kept = append(kept, aff)
			}
		}
	}
	return strings.Join(kept, " ")
}

func stripPurelyProhibitedDelimitedGroups(text string, tctx *TenantContext) string {
	cur := text
	for i := 0; i < 8; i++ {
		if !reDelimitedGroup.MatchString(cur) {
			break
		}
		changed := false
		next := reDelimitedGroup.ReplaceAllStringFunc(cur, func(span string) string {
			inner := stripDelimitedOuter(span)
			if strings.Count(inner, "\"")%2 != 0 || strings.Count(inner, "'")%2 != 0 {
				return span
			}
			if strings.TrimSpace(extractAffirmativeGroupText(inner, tctx)) == "" {
				changed = true
				return " "
			}
			return span
		})
		if !changed || next == cur {
			break
		}
		cur = next
	}
	return strings.TrimSpace(cur)
}

func unwrapAffirmativeDelimitedGroups(masked string, tctx *TenantContext) string {
	cur := masked
	for i := 0; i < 8; i++ {
		if !reDelimitedGroup.MatchString(cur) {
			break
		}
		next := reDelimitedGroup.ReplaceAllStringFunc(cur, func(span string) string {
			inner := stripDelimitedOuter(span)
			affInner := extractAffirmativeGroupText(inner, tctx)
			if strings.TrimSpace(affInner) == "" {
				return " "
			}
			return " " + affInner + " "
		})
		if next == cur {
			break
		}
		cur = next
	}
	return cur
}

func sanitizeClauseForDisjunction(clause string, tctx *TenantContext) (string, bool) {
	cur := stripPurelyProhibitedDelimitedGroups(clause, tctx)
	cur = stripTrailingSubordinateNegatedOrKeep(cur, tctx)
	if strings.TrimSpace(cur) == "" || isClauseNegatedOrProtective(cur, tctx) {
		return "", false
	}
	if stripped := stripNegatedAndKeepPhrases(cur); stripped == "" {
		return "", false
	}
	return strings.TrimSpace(cur), true
}

func hasAmbiguousPromptDisjunction(prompt string, tctx *TenantContext) bool {
	if strings.TrimSpace(prompt) == "" {
		return false
	}
	normalized := normalizePromptText(prompt)
	src := stripPurelyProhibitedDelimitedGroups(normalized, tctx)
	for _, block := range joinListAndScopedLines(src, tctx) {
		protected := splitKoreanProtectiveOutsideDelimiters(block)
		for _, rl := range strings.Split(protected, "\n") {
			trimmedLine := strings.TrimSpace(rl)
			if trimmedLine == "" {
				continue
			}
			for _, p := range splitByHardSeparatorsWithScope(trimmedLine, tctx) {
				for _, sub := range splitCommaIfActionClausesWithContext(p, tctx) {
					trimmed, _ := stripLeadingListMarker(sub)
					trimmed = strings.TrimSpace(trimmed)
					if trimmed == "" {
						continue
					}
					aff, ok := sanitizeClauseForDisjunction(trimmed, tctx)
					if !ok {
						continue
					}
					if hasAffirmativeUnitDisjunction(aff, tctx) {
						return true
					}
				}
			}
		}
	}
	return false
}

func hasAffirmativeUnitDisjunction(aff string, tctx *TenantContext) bool {
	if hasCreateClauseDisjunction(aff, tctx) {
		return true
	}
	cleaned := stripNegatedAndKeepPhrases(aff)
	masked := maskCreateKindScanWithFill(cleaned, tctx, '#')
	masked = unwrapAffirmativeDelimitedGroups(masked, tctx)
	masked = stripNegatedAndKeepPhrases(masked)
	masked = reUnitSpecAlt.ReplaceAllString(masked, " ")
	masked = reNumericSpecAltPrompt.ReplaceAllString(masked, " ")
	return rePromptAltDisjunction.MatchString(masked)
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
	if hasAmbiguousPromptDisjunction(prompt, tctx) {
		return fmt.Errorf("create %s %q is ambiguous due to disjunctive prompt choices", kind, target)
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
	curGroups := normalized
	for i := 0; i < 8; i++ {
		if !reDelimitedGroup.MatchString(curGroups) {
			break
		}
		var stop bool
		curGroups = reDelimitedGroup.ReplaceAllStringFunc(curGroups, func(span string) string {
			if stop {
				return " "
			}
			inner := strings.TrimSpace(stripDelimitedOuter(span))
			if inner != "" {
				protected := splitKoreanProtectiveOutsideDelimiters(inner)
				for _, rl := range strings.Split(protected, "\n") {
					line := strings.TrimSpace(rl)
					if line == "" {
						continue
					}
					for _, p := range splitByHardSeparatorsWithScope(line, tctx) {
						for _, sub := range splitCommaIfActionClausesWithContext(p, tctx) {
							piece := strings.TrimSpace(sub)
							if piece == "" || reLeadingDisjGroup.MatchString(piece) {
								continue
							}
							if (isSegmentProhibited(piece, tctx) || reLeadingNegatedGroup.MatchString(piece)) && fn(piece) {
								stop = true
								return " "
							}
						}
					}
				}
			}
			return " "
		})
		if stop {
			return true
		}
	}
	for _, block := range joinListAndScopedLines(stripPurelyProhibitedDelimitedGroups(normalized, tctx), tctx) {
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
	for _, m := range reProhibObjKind.FindAllStringSubmatch(seg, -1) {
		for i := 1; i < len(m); i++ {
			if m[i] == "" {
				continue
			}
			inner, quoted := unquoteCreateToken(m[i])
			if quoted && inner != "" {
				return true
			}
			low := trimCreateTokenSuffix(m[i])
			if low != "" && !isDisallowedCreateTargetToken(low) && hasExplicitIdentifierMarker(low) {
				return true
			}
		}
	}
	for _, m := range reQuotedBeforeKind.FindAllStringSubmatch(seg, -1) {
		if len(m) >= 2 {
			if inner, quoted := unquoteCreateToken(m[1]); quoted && inner != "" {
				return true
			}
		}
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

func stripCreateReferenceAndModifierPhrases(aff, candidateKind string, tctx *TenantContext, extraSubnets, prohibitedMatchers []string) string {
	cur := stripNegatedAndKeepPhrases(stripDestinationSubnetPhrases(stripReferenceWorkloadPhrases(stripPurelyProhibitedDelimitedGroups(aff, tctx)), tctx, extraSubnets))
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

type createRequiredTarget struct {
	kind   string
	target string
}

func expandCreateClauseSegments(aff string, tctx *TenantContext) []string {
	trimmedAff := strings.TrimSpace(aff)
	if trimmedAff == "" || detectActionWithContext(trimmedAff, tctx) != ActionCreate {
		return []string{aff}
	}
	if hasCreateClauseDisjunction(aff, tctx) {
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
		_, isDisj := stripDisjunctivePrefix(p)
		if p != "" && !isDisj && !isSegmentProhibited(p, tctx) && !hasDeleteAction(p, tctx) && !hasUpdateAction(p, tctx) {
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
	if hasAmbiguousPromptDisjunction(prompt, tctx) {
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
