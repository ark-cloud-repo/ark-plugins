package compiler

import (
	"regexp"
	"strings"
)

var (
	reCreateExplicitRefEN   = regexp.MustCompile(`(?i)\b(?:cloned\s+from|copied\s+from|derived\s+from|modeled\s+(?:on|after)|based\s+on|referencing|referring\s+to|with\s+reference\s+to|using\s+(?:the\s+)?(?:reference|template|baseline|sample))\s+(?:the\s+)?(?:(?:existing|reference|template|source|sample)\s+)?(?:(?:vm|virtual\s*machine|pod|workload|instance|vpc|subnet|volume|disk)\s+)?[a-z0-9][a-z0-9_-]*(?:'s)?(?:\s+(?:vm|virtual\s*machine|pod|workload|instance|config|spec|template|baseline))?\b`)
	reCreateFromRefEN       = regexp.MustCompile(`(?i)\b(?:from|after)\s+(?:the\s+)?(?:(?:existing|reference|template|source|sample)\s+)?(?:(vm|virtual\s*machine|pod|workload|instance|vpc|subnet|volume|disk)\s+)?([a-z0-9][a-z0-9_-]*)(?::[^\s,;]+)?(?:\s+(?:template|baseline|spec|config))?`)
	reCreatePurposeEN       = regexp.MustCompile(`(?i)\b(?:for|to\s+host|to\s+serve|hosting|serving|supporting|used\s+(?:by|for)|intended\s+for|dedicated\s+to|attached\s+to|assigned\s+to)\s+(?:the\s+)?(?:(?:existing|reference|template|source|sample|target|new)\s+)?(?:(vm|virtual\s*machine|pod|workload|instance|vpc|subnet|volume|disk)\s+)?([a-z0-9][a-z0-9_-]*)(?:'s)?(?:\s+(?:vm|virtual\s*machine|pod|workload|instance))?\b`)
	reCreateRefKO           = regexp.MustCompile(`(?i)(?:참고(?:할|용)?|기존)\s+(?:(?:vm|가상머신|파드|워크로드|인스턴스|vpc|서브넷|볼륨|디스크)\s+)?([a-z0-9][a-z0-9_-]*)`)
	reKOProgressiveRefVerb  = regexp.MustCompile(`(?i)(?:만들|생성하|추가하|배포하|구축하|설정하|쓰|사용하)고(?:는|도|만)?\s*(?:(?:지금|현재|계속|아직|이미|열심히|직접|따로|함께)\s+)*(?:있\p{Hangul}*|계(?:시\p{Hangul}+|신\p{Hangul}*|실\p{Hangul}*|셨\p{Hangul}*|십\p{Hangul}*|셔\p{Hangul}*|세\p{Hangul}*))\s+(?:예시|예제|샘플|템플릿|구성|설정|초안|버전|기존|안|것|문서|자료|가이드|코드|명세|스펙)(?:을|를)?\s*(?:참고|참조|비교|기준|따라|복제|모방|활용|기반)`)
	reCreateModKO           = regexp.MustCompile(`(?i)(?:(?:기존|참고|템플릿|샘플)\s+)?(?:(vm|가상머신|파드|워크로드|인스턴스|vpc|서브넷|볼륨|디스크)\s+)?([a-z0-9][a-z0-9_-]*)(?:\s*(?:vm|가상머신|파드|워크로드|인스턴스))?(?:\s*(?:을|를))?\s*(위한|전용|용|참고(?:해|해서|하여|한|용)?|기반(?:으로)?|따라|복제(?:해|해서|하여)?|모방(?:해|해서|하여)?|대신|말고|제외(?:하고)?)(?:\s|$|[.,;])`)
	reCreateStandModKO      = regexp.MustCompile(`(?i)(?:^|\s)(?:vm|가상머신|파드|워크로드|인스턴스|서브넷|볼륨|디스크)(?:\s*(?:을|를))?\s*(?:위한|전용|용)(?:\s|$|[.,;])`)
	reProhibObjKind         = regexp.MustCompile(`(?i)\b(?:vpc|subnet|volume|disk|pvc|storage|floating[\s-]+ip|fip|pod|container|function|vm|virtual[\s-]+machine|instance|workload)\s+(` + quotedTokenPattern + `|[a-z0-9][a-z0-9._-]*)|(?:vpc|서브넷|볼륨|디스크|공인\s*ip|플로팅|파드|컨테이너|vm|가상머신|인스턴스|워크로드)\s+(` + quotedTokenPattern + `|[a-z0-9][a-z0-9._-]*)|(` + quotedTokenPattern + `|[a-z0-9][a-z0-9_-]*)\s*(?:은|는|을|를|도)\s*(?:생성|만들|추가|배포|삭제|제거|건드리|변경|수정)`)
	reDeleteNonProtAttachEN = regexp.MustCompile(`(?i)\b(?:attached|mounted|connected|bound|linked)\s+to\s+(?:the\s+)?(?:(?:vm|virtual\s*machine|pod|workload|instance)\s+)?[a-z0-9][a-z0-9_-]*\b`)
	reDeleteNonProtAttachKO = regexp.MustCompile(`(?i)(?:(?:vm|가상머신|파드|워크로드|인스턴스)\s+)?[a-z0-9][a-z0-9_-]*(?:\s*(?:vm|가상머신|파드|워크로드|인스턴스))?\s*에\s*(?:붙은|연결된|마운트된|첨부된|달린)`)
)

func forEachProhibitedPromptSegment(prompt string, tctx *TenantContext, fn func(seg string) bool) bool {
	maskedPrompt, _ := maskExplicitWorkloadImagePlaceholders(prompt)
	normalized := normalizePromptText(maskedPrompt)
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
				protected := splitKoreanProtectiveOutsideDelimitersWithContext(inner, tctx)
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
	meta := summarizeKOActionMeta(seg, tctx)
	if hasCreateAction(seg, tctx) || meta.ExCreate || meta.ExGeneric {
		return true
	}
	if meta.RetCreate || meta.RetUpdate || meta.RetDelete || meta.RetGeneric || meta.ExDelete || meta.ExUpdate {
		return false
	}
	return !hasDeleteAction(seg, tctx) && !hasUpdateAction(seg, tctx)
}

func isCreateTargetExplicitlyProhibited(prompt, kind string, matchers []string, tctx *TenantContext) bool {
	if len(matchers) == 0 {
		return false
	}
	return forEachProhibitedPromptSegment(prompt, tctx, func(seg string) bool {
		portion := extractProhibitedPortionOfSegment(seg, tctx)
		return segmentProhibitsCreate(portion, tctx) && prohibitedSegmentAppliesToCreateCandidate(portion, kind, matchers, tctx)
	})
}

func segmentProhibitsDelete(seg string, tctx *TenantContext) bool {
	meta := summarizeKOActionMeta(seg, tctx)
	if hasDeleteAction(seg, tctx) || meta.ExDelete || meta.ExGeneric {
		return true
	}
	if meta.RetCreate || meta.RetUpdate || meta.RetDelete || meta.RetGeneric || meta.ExCreate || meta.ExUpdate {
		return false
	}
	return !hasCreateAction(seg, tctx) && !hasUpdateAction(seg, tctx)
}

func extractProhibitedPortionOfSegment(seg string, tctx *TenantContext) string {
	trimmed := strings.TrimSpace(seg)
	if trimmed == "" {
		return ""
	}
	if aff, ok := sanitizeAffirmativeClause(trimmed, tctx); ok && aff != "" && aff != trimmed {
		if strings.HasPrefix(trimmed, aff) {
			tail := strings.TrimSpace(strings.TrimPrefix(trimmed, aff))
			if tail != "" {
				return tail
			}
		}
	}
	return trimmed
}

func stripDeleteProhibitionNonProtectiveRefs(seg string) string {
	cur := seg
	for _, re := range []*regexp.Regexp{
		reRefWorkEN2, reRefWorkEN3,
		reRefWorkKO1, reRefWorkKO3, reRefWorkKO4, reRefWorkKO5,
		reDeleteNonProtAttachEN, reDeleteNonProtAttachKO,
	} {
		cur = re.ReplaceAllString(cur, " ")
	}
	return strings.Join(strings.Fields(cur), " ")
}

func prohibitedSegmentAppliesToDeleteCandidate(seg, kind string, matchers []string, tctx *TenantContext) bool {
	core := stripDeleteProhibitionNonProtectiveRefs(seg)
	if !clauseMentionsAnyMatcher(core, matchers) {
		return false
	}
	segKinds := extractExplicitKindsInSegment(core, tctx)
	if len(segKinds) > 0 && !segKinds[kind] {
		return false
	}
	return true
}

func isDeleteTargetExplicitlyProhibited(prompt, kind string, matchers []string, tctx *TenantContext) bool {
	if len(matchers) == 0 {
		return false
	}
	return forEachProhibitedPromptSegment(prompt, tctx, func(seg string) bool {
		portion := extractProhibitedPortionOfSegment(seg, tctx)
		return segmentProhibitsDelete(portion, tctx) && prohibitedSegmentAppliesToDeleteCandidate(portion, kind, matchers, tctx)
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
