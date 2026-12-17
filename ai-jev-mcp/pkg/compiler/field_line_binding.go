package compiler

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

var (
	reLeadingCreateVerbEN    = regexp.MustCompile(`(?i)^\s*(create|provision|launch|deploy|add|make|spin\s+up|boot|allocate|request|issue)\b`)
	reTrailingCreateVerbKO   = regexp.MustCompile(`(?:생성|만들|추가|배포|구축|설치|할당|발급)[^,;]*$`)
	reCreateSplitCoord       = regexp.MustCompile(`(?i)(?:,\s*and\s+|\s+and\s+|\s+및\s+|\s+하고\s+|,\s+|(?:와|과|랑)\s+)`)
	reCreateQualifierKeyWord = regexp.MustCompile(`(?i)\b(?:image|image_ref|node|node_name|pool|storage_pool|gpu|gpu_profile|cidr|cidr_block|gateway|gateway_ip|vlan|vlan_id|mtu|access_mode|subnet_id|vpc_id|ip|ip_address)\b`)
	reStandaloneSpecKVField  = regexp.MustCompile(`(?i)^(?:v?cpu|cpu|cores?|ram|mem|memory|memory_mib|size|size_gib|cidr|cidr_block|gateway|gateway_ip|vlan|vlan_id|mtu|ip|ip_address|subnet_id|vpc_id|pool_name|storage_pool|access_mode|node_name|gpu_profile|nic_name|코어|메모리|디스크)\s*(?:=|:)\s*\S`)
)

func stripValidExplicitImageSpans(s string) string {
	rawMatches := scanExplicitWorkloadImageMatches(s)
	if len(rawMatches) == 0 {
		return s
	}
	var valid []explicitWorkloadImageMatch
	for _, m := range rawMatches {
		if m.err == nil && m.start >= 0 && m.end > m.start && m.end <= len(s) {
			valid = append(valid, m)
		}
	}
	if len(valid) == 0 {
		return s
	}
	sort.Slice(valid, func(i, j int) bool {
		if valid[i].start != valid[j].start {
			return valid[i].start < valid[j].start
		}
		return valid[i].end < valid[j].end
	})
	var b strings.Builder
	last := 0
	for _, m := range valid {
		if m.start < last {
			continue
		}
		b.WriteString(s[last:m.start])
		b.WriteByte(' ')
		last = m.end
	}
	b.WriteString(s[last:])
	return b.String()
}

func stripExplicitImageMatchSpansOrErrors(s string, rawMatches []explicitWorkloadImageMatch) string {
	type span struct{ start, end int }
	var spans []span
	for _, m := range rawMatches {
		start := m.start
		end := m.end
		if start < 0 || start >= len(s) {
			continue
		}
		if m.err != nil {
			pos := end
			if pos < start {
				pos = start
			}
			for pos < len(s) && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '=' || s[pos] == ':') {
				pos++
			}
			for pos < len(s) && s[pos] != ',' && s[pos] != ';' && s[pos] != '\n' && s[pos] != '\r' {
				pos++
			}
			end = pos
		}
		if end > start && end <= len(s) {
			spans = append(spans, span{start: start, end: end})
		}
	}
	if len(spans) == 0 {
		return s
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end < spans[j].end
	})
	var b strings.Builder
	last := 0
	for _, sp := range spans {
		if sp.start < last {
			continue
		}
		b.WriteString(s[last:sp.start])
		b.WriteByte(' ')
		last = sp.end
	}
	b.WriteString(s[last:])
	return b.String()
}

func isQualifierKeyInResourceNameSlot(s string, start, end int) bool {
	trimmedAfter := strings.TrimLeft(s[end:], " \t")
	if strings.HasPrefix(trimmedAfter, "=") || strings.HasPrefix(trimmedAfter, ":") {
		return false
	}
	if start > 0 && (isIdentCharByte(s[start-1]) || s[start-1] == '/' || s[start-1] == ':' || s[start-1] == '@' || s[start-1] == '.') {
		return false
	}
	if end < len(s) && (isIdentCharByte(s[end]) || s[end] == '/' || s[end] == '@') {
		return false
	}
	before := s[:start]
	after := s[end:]
	tok := strings.ToLower(s[start:end])
	return endsWithKindOrTargetCue(before) ||
		endsWithActionVerb(before) ||
		(startsWithPreKindSpecTarget(after) && !isGenericPreKindModifier(tok))
}

func protectCreateResourceNameSlots(core string) string {
	cur := stripValidExplicitImageSpans(core)
	qRanges := reQuotedSpan.FindAllStringIndex(cur, -1)
	locs := reCreateQualifierKeyWord.FindAllStringIndex(cur, -1)
	if len(locs) == 0 {
		return cur
	}
	var b strings.Builder
	last := 0
	for _, loc := range locs {
		start, end := loc[0], loc[1]
		if start < last || isInsideQuotedRange(qRanges, start, end) {
			continue
		}
		if !isQualifierKeyInResourceNameSlot(cur, start, end) {
			continue
		}
		b.WriteString(cur[last:start])
		b.WriteByte('"')
		b.WriteString(cur[start:end])
		b.WriteByte('"')
		last = end
	}
	if last == 0 {
		return cur
	}
	b.WriteString(cur[last:])
	return b.String()
}

func sanitizeCreateNameScanGuarded(core, kind string, tctx *TenantContext, extraSubnets []string) string {
	return sanitizeCreateNameScan(protectCreateResourceNameSlots(core), kind, tctx, extraSubnets)
}

func extractCreateDirectTargetNamesGuarded(core, kind string, tctx *TenantContext, extraSubnets []string) ([]string, bool) {
	return extractCreateDirectTargetNames(protectCreateResourceNameSlots(core), kind, tctx, extraSubnets)
}

func isStandaloneSpecFieldClause(raw string, tctx *TenantContext) (bool, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false, false
	}
	imgMatches := scanExplicitWorkloadImageMatches(s)
	scanText := maskExplicitImageValueSpansForScan(s, imgMatches)
	if hasCreateAction(scanText, tctx) || hasUpdateAction(scanText, tctx) || hasDeleteAction(scanText, tctx) ||
		isClauseNegatedOrProtective(scanText, tctx) || isOpenNegationLead(scanText, tctx) ||
		hasOpenEnglishNegationScope(scanText, tctx) || hasTrailingClauseFinalProhibition(scanText, tctx) {
		return false, false
	}
	if len(imgMatches) > 0 {
		rem := stripExplicitImageMatchSpansOrErrors(s, imgMatches)
		if len(extractExplicitKindsInSegment(rem, tctx)) == 0 {
			return true, true
		}
		return false, false
	}
	if reStandaloneSpecKVField.MatchString(s) && len(extractExplicitKindsInSegment(s, tctx)) == 0 {
		low := strings.ToLower(s)
		reqWL := strings.HasPrefix(low, "vcpu") ||
			strings.HasPrefix(low, "cpu") ||
			strings.HasPrefix(low, "core") ||
			strings.HasPrefix(low, "ram") ||
			strings.HasPrefix(low, "mem") ||
			strings.HasPrefix(low, "gpu") ||
			strings.HasPrefix(s, "코어") ||
			strings.HasPrefix(s, "메모리")
		return true, reqWL
	}
	return false, false
}

func canBindFieldLineToCreateClause(prevClause string, requiresWorkload bool, tctx *TenantContext) bool {
	ml := parseMarkdownLine(prevClause)
	aff, ok := sanitizeAffirmativeClause(ml.bare, tctx)
	if !ok || detectActionWithContext(aff, tctx) != ActionCreate {
		return false
	}
	if !hasPositiveCreateIntent(aff, aff, tctx) {
		return false
	}
	segs := expandCreateClauseSegments(aff, tctx)
	if len(segs) != 1 {
		return false
	}
	kinds := orderedClauseBoundCreateKinds(aff, tctx)
	if len(kinds) > 1 {
		return false
	}
	prevKind := ""
	if len(kinds) == 1 {
		prevKind = kinds[0]
	} else {
		detKind, _, _ := detectExplicitKind(aff, tctx)
		prevKind = detKind
	}
	if requiresWorkload && prevKind != "" && prevKind != KindVirtualMachine && prevKind != KindPod {
		return false
	}
	core := stripCreateReferenceAndModifierPhrases(aff, prevKind, tctx, nil, nil)
	names, ambig := extractCreateDirectTargetNamesGuarded(core, prevKind, tctx, nil)
	if ambig || len(names) > 1 {
		return false
	}
	return true
}

func bindFieldContinuationLines(prompt string, tctx *TenantContext) (string, error) {
	normalized := normalizePromptText(prompt)
	lines := strings.Split(normalized, "\n")
	outLines := make([]string, 0, len(lines))
	lastBindIdx := -1
	lastQuoteDepth := 0
	inProhibList := false
	openDelim := 0

	for _, raw := range lines {
		ml := parseMarkdownLine(raw)
		if ml.text == "" {
			lastBindIdx = -1
			if ml.quoteDepth < lastQuoteDepth {
				inProhibList = false
			}
			outLines = append(outLines, raw)
			continue
		}
		if openDelim > 0 {
			outLines = append(outLines, raw)
			openDelim = unclosedDelimiterDepth(strings.Join(outLines, "\n"))
			continue
		}
		if ml.quoteDepth < lastQuoteDepth {
			lastBindIdx = -1
			inProhibList = false
		}
		isField, reqWL := isStandaloneSpecFieldClause(ml.bare, tctx)
		if isField {
			if lastBindIdx < 0 || !canBindFieldLineToCreateClause(outLines[lastBindIdx], reqWL, tctx) {
				return "", fmt.Errorf("standalone field line %q cannot be bound to a single preceding create target", ml.bare)
			}
			for _, m := range scanExplicitWorkloadImageMatches(ml.bare) {
				if m.err != nil {
					return "", m.err
				}
			}
			outLines[lastBindIdx] = strings.TrimRight(outLines[lastBindIdx], " \t,:") + ", " + ml.bare
			continue
		}
		outLines = append(outLines, raw)
		openDelim = unclosedDelimiterDepth(strings.Join(outLines, "\n"))
		if isProhibitionListHeader(ml.bare, tctx) {
			inProhibList = true
			lastBindIdx = -1
		} else if inProhibList && ml.isListItem && ml.quoteDepth >= lastQuoteDepth {
			lastBindIdx = -1
		} else {
			inProhibList = false
			if !endsWithHardSentenceTerminator(ml.text) && canBindFieldLineToCreateClause(ml.bare, false, tctx) {
				lastBindIdx = len(outLines) - 1
				lastQuoteDepth = ml.quoteDepth
			} else {
				lastBindIdx = -1
			}
		}
	}
	return strings.Join(outLines, "\n"), nil
}

func splitBoundClausesMaskedWithContext(prompt string, tctx *TenantContext) ([]string, []maskedWorkloadImage, error) {
	maskedPrompt, imgTable := maskExplicitWorkloadImagePlaceholders(prompt)
	joined, err := bindFieldContinuationLines(maskedPrompt, tctx)
	if err != nil {
		return nil, nil, fmt.Errorf("%s", restoreExplicitWorkloadImagePlaceholders(err.Error(), imgTable))
	}
	if hasAmbiguousKOActionMetaClause(joined, tctx) {
		return nil, nil, fmt.Errorf("ambiguous action-list operation in prompt; specify exact resource target action")
	}
	clauses := splitClausesWithContext(joined, tctx)
	for _, c := range clauses {
		if hasAmbiguousKOActionMetaClause(c, tctx) {
			return nil, nil, fmt.Errorf("ambiguous action-list operation in prompt; specify exact resource target action")
		}
		if isField, _ := isStandaloneSpecFieldClause(c, tctx); isField {
			return nil, nil, fmt.Errorf("standalone field clause %q is not bound to a create target", restoreExplicitWorkloadImagePlaceholders(c, imgTable))
		}
	}
	return clauses, imgTable, nil
}

func splitBoundClausesWithContext(prompt string, tctx *TenantContext) ([]string, error) {
	maskedClauses, imgTable, err := splitBoundClausesMaskedWithContext(prompt, tctx)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(maskedClauses))
	for i, c := range maskedClauses {
		out[i] = restoreExplicitWorkloadImagePlaceholders(c, imgTable)
	}
	return out, nil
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
	cur = reKOProgressiveRefVerb.ReplaceAllString(cur, " ")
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
