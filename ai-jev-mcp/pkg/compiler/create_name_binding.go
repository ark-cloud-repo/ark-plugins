package compiler

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	reLeadingCreateVerbEN  = regexp.MustCompile(`(?i)^\s*(create|provision|launch|deploy|add|make|spin\s+up|boot|allocate|request|issue)\b`)
	reTrailingCreateVerbKO = regexp.MustCompile(`(?:생성|만들|추가|배포|구축|설치|할당|발급)[^,;]*$`)
	reCreateSplitCoord     = regexp.MustCompile(`(?i)(?:,\s*and\s+|\s+and\s+|\s+및\s+|\s+하고\s+|,\s+|(?:와|과|랑)\s+)`)
)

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
	if hasAffirmativeUnitDisjunction(aff, tctx) {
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
