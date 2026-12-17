package compiler

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

type enFIPOwnerClaim struct {
	ID               string
	Kind             string
	ExplicitKind     bool
	ExplicitWorkload bool
}

type enFIPProofState struct {
	FIPAddrs   []string
	Owners     []enFIPOwnerClaim
	OwnerKinds []enFIPOwnerClaim
}

var (
	reKOIndepLeadingMod  = regexp.MustCompile(`^(?:신규|새|새로운|기존|추가|연결된|첨부된)\s+`)
	reKOIndepCreatePred  = regexp.MustCompile(`^(?:(?:생성|만들기|추가|배포|구축)\s*(?:(?:절대|절대로|결코)\s*)?(?:금지|불가)|(?:생성|추가|배포|구축)\s*하지\s*(?:말고|마시고|않고|마세요|말아줘|말아|말며|마)|만들지\s*(?:말고|마시고|않고|마세요|말아줘|말아|말며|마))$`)
	reKOIndepProtectPred = regexp.MustCompile(`^(?:(?:삭제|제거|폐기|건드리)\s*(?:(?:절대|절대로|결코)\s*)?(?:금지|불가)|(?:삭제|제거|폐기)\s*하지\s*(?:말고|마시고|않고|마세요|말아줘|말아|말며|마)|건드리지\s*(?:말고|마시고|않고|마세요|말아줘|말아|말며|마)|(?:그대로\s*)?(?:유지|보존|보호|남기|남겨|놔두)(?:하(?:고|며|면서|세요|지|라)?|해(?:줘|주세요|라)?|줘|주세요|고|며|두고|둔\s*채)?)$`)
)

func isENFIPForbiddenPrep(tok string) bool {
	switch tok {
	case "on", "of", "in", "at", "from", "to", "into", "onto", "for", "with", "without",
		"by", "under", "over", "within", "inside", "outside", "across", "through", "via", "per",
		"after", "before", "during", "since", "until", "till", "despite", "except", "excluding",
		"besides", "beside", "alongside", "near", "above", "below", "behind", "beyond", "around",
		"against", "between", "among", "about", "regarding", "concerning",
		"off", "toward", "towards", "upon", "atop", "amid", "amidst", "throughout", "versus", "vs":
		return true
	default:
		return false
	}
}

func isENCoreFIPForbiddenWord(w string) bool {
	switch w {
	case "not", "no", "never", "neither", "nor", "none", "non",
		"without", "lack", "lacks", "lacking",
		"except", "excluding", "exclude", "instead", "rather",
		"other", "another", "different", "wrong", "unlike", "besides",
		"unassigned", "unattached", "unallocated", "detached",
		"orphaned", "free", "former", "formerly", "previous", "previously", "ex",
		"cannot", "cant", "dont", "wont", "longer":
		return true
	default:
		return false
	}
}

func isENIndepDetOrAdj(tok string) (bool, bool) {
	switch tok {
	case "a", "an", "any", "new", "extra", "additional":
		return true, true
	case "the", "this", "that", "these", "those", "my", "our", "your",
		"attached", "existing", "old", "unused", "orphaned", "current", "target", "specified",
		"newly", "recently", "previously", "already", "just",
		"created", "deployed", "provisioned", "added", "allocated", "launched", "booted", "made":
		return true, false
	default:
		return isENHyphenatedPreTargetModifier(tok), false
	}
}

func isENIndepBaseActionVerb(tok string) (ok bool, isPureCreate bool, requireKindFirst bool) {
	switch tok {
	case "create", "add", "deploy", "launch", "provision", "make", "boot":
		return true, true, false
	case "allocate", "issue":
		return true, true, true
	case "release":
		return true, false, true
	case "delete", "remove", "destroy", "drop", "terminate", "purge",
		"update", "modify", "change", "resize", "scale", "touch", "restart", "reboot":
		return true, false, false
	default:
		return false, false, false
	}
}

func isENIndepGerundActionVerb(tok string) (ok bool, isPureCreate bool, requireKindFirst bool) {
	switch tok {
	case "creating", "adding", "deploying", "launching", "provisioning", "making", "booting":
		return true, true, false
	case "allocating", "issuing":
		return true, true, true
	case "releasing":
		return true, false, true
	case "deleting", "removing", "destroying", "dropping", "terminating", "purging",
		"updating", "modifying", "changing", "resizing", "scaling", "touching", "restarting", "rebooting":
		return true, false, false
	default:
		return false, false, false
	}
}

func consumeENIndepNegOrKeepLead(seg string) (nextPos int, isKeep bool, isKeepLeave bool, isPureCreate bool, requireKindFirst bool, ok bool) {
	norm := strings.ReplaceAll(seg, "’", "'")
	_, w1, w1Start, w1End, ok1 := consumeENWordOrIdent(norm, 0)
	if !ok1 || hasImmediatePossessiveMark(norm, w1Start, w1End) {
		return 0, false, false, false, false, false
	}
	if w1 == "please" {
		_, w1, w1Start, w1End, ok1 = consumeENWordOrIdent(norm, w1End)
		if !ok1 || hasImmediatePossessiveMark(norm, w1Start, w1End) {
			return 0, false, false, false, false, false
		}
	}
	switch w1 {
	case "keep", "keeping", "leave", "leaving":
		return w1End, true, true, false, false, true
	case "preserve", "preserving", "retain", "retaining", "protect", "protecting":
		return w1End, true, false, false, false, true
	case "hands":
		_, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(norm, w1End)
		if ok2 && w2 == "off" && !hasImmediatePossessiveMark(norm, w2Start, w2End) {
			return w2End, true, false, false, false, true
		}
		return 0, false, false, false, false, false
	}
	checkBaseVerb := func(pos int) (int, bool, bool, bool) {
		_, vLow, vStart, vEnd, okV := consumeENWordOrIdent(norm, pos)
		if !okV || hasImmediatePossessiveMark(norm, vStart, vEnd) {
			return 0, false, false, false
		}
		if vLow == "spin" {
			_, upLow, upStart, upEnd, okUp := consumeENWordOrIdent(norm, vEnd)
			if okUp && upLow == "up" && !hasImmediatePossessiveMark(norm, upStart, upEnd) {
				return upEnd, true, false, true
			}
			return 0, false, false, false
		}
		vOK, pc, rkf := isENIndepBaseActionVerb(vLow)
		if !vOK {
			return 0, false, false, false
		}
		return vEnd, pc, rkf, true
	}
	checkGerundVerb := func(pos int) (int, bool, bool, bool) {
		_, vLow, vStart, vEnd, okV := consumeENWordOrIdent(norm, pos)
		if !okV || hasImmediatePossessiveMark(norm, vStart, vEnd) {
			return 0, false, false, false
		}
		if vLow == "spinning" {
			_, upLow, upStart, upEnd, okUp := consumeENWordOrIdent(norm, vEnd)
			if okUp && upLow == "up" && !hasImmediatePossessiveMark(norm, upStart, upEnd) {
				return upEnd, true, false, true
			}
			return 0, false, false, false
		}
		vOK, pc, rkf := isENIndepGerundActionVerb(vLow)
		if !vOK {
			return 0, false, false, false
		}
		return vEnd, pc, rkf, true
	}
	if w1End < len(norm) && norm[w1End] == '\'' && w1End+1 < len(norm) && (norm[w1End+1] == 't' || norm[w1End+1] == 'T') &&
		(w1End+2 >= len(norm) || !isASCIIWordByte(norm[w1End+2])) {
		switch w1 {
		case "don", "mustn", "shouldn", "can", "won":
			if endV, pc, rkf, okV := checkBaseVerb(w1End + 2); okV {
				return endV, false, false, pc, rkf, true
			}
		}
		return 0, false, false, false, false, false
	}
	switch w1 {
	case "do", "must", "should", "will":
		_, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(norm, w1End)
		if !ok2 || w2 != "not" || hasImmediatePossessiveMark(norm, w2Start, w2End) {
			return 0, false, false, false, false, false
		}
		if endV, pc, rkf, okV := checkBaseVerb(w2End); okV {
			return endV, false, false, pc, rkf, true
		}
		return 0, false, false, false, false, false
	case "dont", "never", "cannot", "cant", "wont":
		if endV, pc, rkf, okV := checkBaseVerb(w1End); okV {
			return endV, false, false, pc, rkf, true
		}
		return 0, false, false, false, false, false
	case "without", "avoid", "skip":
		if endV, pc, rkf, okV := checkGerundVerb(w1End); okV {
			return endV, false, false, pc, rkf, true
		}
		return 0, false, false, false, false, false
	case "refrain":
		_, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(norm, w1End)
		if !ok2 || w2 != "from" || hasImmediatePossessiveMark(norm, w2Start, w2End) {
			return 0, false, false, false, false, false
		}
		if endV, pc, rkf, okV := checkGerundVerb(w2End); okV {
			return endV, false, false, pc, rkf, true
		}
		return 0, false, false, false, false, false
	}
	return 0, false, false, false, false, false
}

func workloadOwnsAnyFloatingIP(wl *WorkloadContext) bool {
	if wl == nil {
		return false
	}
	for _, nic := range wl.NICs {
		if strings.TrimSpace(nic.FloatingIP) != "" {
			return true
		}
	}
	return false
}

func isResolvedNonFIPResourceWithKind(id, kind string, expKind, expWork bool, tctx *TenantContext) bool {
	if tctx == nil || id == "" || kind == KindFloatingIP {
		return false
	}
	if expWork {
		return findWorkloadContext(tctx, id) != nil
	}
	if !expKind {
		return false
	}
	switch kind {
	case KindVirtualMachine, KindPod:
		wl := findWorkloadContext(tctx, id)
		return wl != nil && workloadContextKind(wl) == kind
	case KindVolume:
		return findVolumeContext(tctx, id) != nil
	case KindSubnet:
		return findSubnetContext(tctx, id) != nil
	case KindVPC:
		return findVPCContext(tctx, id) != nil
	default:
		return false
	}
}

func isResolvedBareNonFIPTargetWithoutFIP(id string, tctx *TenantContext) bool {
	if tctx == nil || id == "" {
		return false
	}
	kinds := matchingResourceKinds(tctx, id)
	if len(kinds) != 1 {
		return false
	}
	switch kinds[0] {
	case KindVolume, KindSubnet, KindVPC:
		return true
	case KindVirtualMachine, KindPod:
		wl := findWorkloadContext(tctx, id)
		return wl != nil && !workloadOwnsAnyFloatingIP(wl)
	default:
		return false
	}
}

func isCompleteENIndependentNonFIPSubclause(seg string, tctx *TenantContext) bool {
	trimmed := strings.TrimSpace(strings.TrimRight(strings.TrimSpace(seg), ".!?"))
	if trimmed == "" || clauseMentionsFloatingIPOrLiteralIP(trimmed) || strings.ContainsAny(trimmed, ":=()[]{}（）「」『』") {
		return false
	}
	norm := strings.ReplaceAll(trimmed, "’", "'")
	pos, _, isKeepLeave, isPureCreate, requireKindFirst, okLead := consumeENIndepNegOrKeepLead(norm)
	if !okLead {
		return false
	}
	hasIndefDet := false
	for {
		_, wLow, wStart, wEnd, okW := consumeENWordOrIdent(norm, pos)
		if !okW || hasImmediatePossessiveMark(norm, wStart, wEnd) {
			break
		}
		isMod, isIndef := isENIndepDetOrAdj(wLow)
		if !isMod {
			break
		}
		if isIndef {
			hasIndefDet = true
		}
		pos = wEnd
	}
	pos = skipHorizWS(norm, pos)
	if pos >= len(norm) {
		return false
	}
	if _, peekLow, _, _, okPeek := consumeENWordOrIdent(norm, pos); okPeek && isENFIPForbiddenPrep(peekLow) {
		return false
	}

	objEnd := -1
	if k, ek, ew, _, kEnd, kPoss, _, kOK := consumeENKindNoun(norm, pos, nil); kOK && (ek || ew) {
		if kPoss || k == KindFloatingIP {
			return false
		}
		afterKind, hadNaming := consumeENNamingPrefix(norm, kEnd, false, nil)
		id, idStart, idEnd, idQuoted, hardFail, okID := consumeENTargetIdentifier(norm, afterKind)
		if hardFail {
			return false
		}
		if okID {
			if isENFIPForbiddenPrep(id) || isStandaloneIPOrPrefix(id) {
				return false
			}
			if _, hasPoss := consumeENPossessiveSuffix(norm, idStart, idEnd, idQuoted, nil); hasPoss {
				return false
			}
			if hasLeadingPossessiveSuffix(norm, skipHorizWS(norm, idEnd), false) {
				return false
			}
			objEnd = idEnd
		} else {
			if hadNaming || !isPureCreate || !hasIndefDet {
				return false
			}
			objEnd = kEnd
		}
	} else {
		if requireKindFirst {
			return false
		}
		id, idStart, idEnd, idQuoted, hardFail, okID := consumeENTargetIdentifier(norm, pos)
		if hardFail || !okID || isENFIPForbiddenPrep(id) || isStandaloneIPOrPrefix(id) {
			return false
		}
		if _, hasPoss := consumeENPossessiveSuffix(norm, idStart, idEnd, idQuoted, nil); hasPoss {
			return false
		}
		if hasLeadingPossessiveSuffix(norm, skipHorizWS(norm, idEnd), false) {
			return false
		}
		if k, ek, ew, _, kEnd, kPoss, _, kOK := consumeENKindNoun(norm, idEnd, nil); kOK && (ek || ew) {
			if kPoss || k == KindFloatingIP {
				return false
			}
			if hasLeadingPossessiveSuffix(norm, skipHorizWS(norm, kEnd), false) {
				return false
			}
			if !idQuoted && !isResolvedNonFIPResourceWithKind(id, k, ek, ew, tctx) {
				return false
			}
			objEnd = kEnd
		} else {
			if isPureCreate {
				if !idQuoted && !isCompoundIdentifier(id) {
					return false
				}
			} else {
				if !isResolvedBareNonFIPTargetWithoutFIP(id, tctx) {
					return false
				}
			}
			objEnd = idEnd
		}
	}

	if objEnd < 0 {
		return false
	}
	cur := skipHorizWS(norm, objEnd)
	if isKeepLeave && cur < len(norm) {
		_, tailW, tStart, tEnd, okT := consumeENWordOrIdent(norm, cur)
		if okT && !hasImmediatePossessiveMark(norm, tStart, tEnd) && (tailW == "untouched" || tailW == "intact" || tailW == "alone") {
			cur = skipHorizWS(norm, tEnd)
		}
	}
	return cur == len(norm)
}

func consumeKONonFIPKindNounPrefix(s string) (kind string, rest string, ok bool) {
	candidates := []struct {
		prefix string
		kind   string
	}{
		{"virtual machine", KindVirtualMachine},
		{"virtual-machine", KindVirtualMachine},
		{"가상머신", KindVirtualMachine},
		{"인스턴스", KindVirtualMachine},
		{"워크로드", KindVirtualMachine},
		{"컨테이너", KindPod},
		{"서브넷", KindSubnet},
		{"디스크", KindVolume},
		{"볼륨", KindVolume},
		{"파드", KindPod},
		{"instance", KindVirtualMachine},
		{"workload", KindVirtualMachine},
		{"container", KindPod},
		{"function", KindPod},
		{"storage", KindVolume},
		{"subnet", KindSubnet},
		{"volume", KindVolume},
		{"disk", KindVolume},
		{"pvc", KindVolume},
		{"vpc", KindVPC},
		{"pod", KindPod},
		{"vm", KindVirtualMachine},
	}
	low := strings.ToLower(s)
	for _, c := range candidates {
		if strings.HasPrefix(low, c.prefix) {
			after := s[len(c.prefix):]
			if after == "" {
				return c.kind, "", true
			}
			r, _ := utf8.DecodeRuneInString(after)
			if isASCIIWordByte(byte(r)) && r < utf8.RuneSelf {
				continue
			}
			if r == '-' || r == '_' {
				continue
			}
			return c.kind, after, true
		}
	}
	return "", s, false
}

func consumeKODirectParticleAndWS(s string) (string, bool) {
	if s == "" {
		return "", false
	}
	if isASCIIWhitespace(s[0]) {
		return strings.TrimSpace(s), true
	}
	for _, p := range []string{"을", "를", "은", "는", "만", "도"} {
		if strings.HasPrefix(s, p) {
			after := s[len(p):]
			if after != "" && isASCIIWhitespace(after[0]) {
				return strings.TrimSpace(after), true
			}
			return "", false
		}
	}
	return "", false
}

func isCompleteKOIndependentNonFIPSubclause(seg string, tctx *TenantContext) bool {
	trimmed := strings.TrimSpace(strings.TrimRight(strings.TrimSpace(seg), ".!?"))
	if trimmed == "" ||
		clauseMentionsFloatingIPOrLiteralIP(trimmed) ||
		hasKODeicticOrPronounProtectiveRef(trimmed) ||
		strings.ContainsAny(trimmed, ":=()[]{}（）「」『』") {
		return false
	}
	cur := trimmed
	if loc := reKOIndepLeadingMod.FindStringIndex(cur); len(loc) == 2 {
		cur = strings.TrimSpace(cur[loc[1]:])
	}
	if cur == "" {
		return false
	}

	var pred string
	hasIdent := false
	if _, afterKind, okK := consumeKONonFIPKindNounPrefix(cur); okK {
		if nextPred, okP := consumeKODirectParticleAndWS(afterKind); okP && reKOIndepCreatePred.MatchString(nextPred) {
			return true
		}
		if len(afterKind) == 0 || !isASCIIWhitespace(afterKind[0]) {
			return false
		}
		afterWS := strings.TrimSpace(afterKind)
		id, _, idEnd, _, hardFail, okID := consumeENTargetIdentifier(afterWS, 0)
		if hardFail || !okID || isStandaloneIPOrPrefix(id) {
			return false
		}
		hasIdent = true
		rest := afterWS[idEnd:]
		nextPred, okP := consumeKODirectParticleAndWS(rest)
		if !okP {
			return false
		}
		pred = nextPred
	} else {
		id, _, idEnd, idQuoted, hardFail, okID := consumeENTargetIdentifier(cur, 0)
		if hardFail || !okID || isStandaloneIPOrPrefix(id) {
			return false
		}
		hasIdent = true
		afterID := cur[idEnd:]
		if len(afterID) == 0 {
			return false
		}
		if isASCIIWhitespace(afterID[0]) {
			afterWS := strings.TrimSpace(afterID)
			if k, afterKind, okK := consumeKONonFIPKindNounPrefix(afterWS); okK {
				if !idQuoted && !isCompoundIdentifier(id) && !isResolvedNonFIPResourceWithKind(id, k, true, false, tctx) {
					return false
				}
				nextPred, okP := consumeKODirectParticleAndWS(afterKind)
				if !okP {
					return false
				}
				pred = nextPred
			} else {
				if !isResolvedBareNonFIPTargetWithoutFIP(id, tctx) {
					return false
				}
				pred = afterWS
			}
		} else {
			if !isResolvedBareNonFIPTargetWithoutFIP(id, tctx) {
				return false
			}
			nextPred, okP := consumeKODirectParticleAndWS(afterID)
			if !okP {
				return false
			}
			pred = nextPred
		}
	}
	if !hasIdent || pred == "" {
		return false
	}
	return reKOIndepCreatePred.MatchString(pred) || reKOIndepProtectPred.MatchString(pred)
}

func isCompleteIndependentNonFIPInstruction(spanInner string, tctx *TenantContext) bool {
	trimmed := strings.TrimSpace(spanInner)
	if trimmed == "" || clauseMentionsFloatingIPOrLiteralIP(trimmed) {
		return false
	}
	parts := strings.FieldsFunc(trimmed, func(r rune) bool {
		return r == ',' || r == ';'
	})
	if len(parts) == 0 {
		return false
	}
	for _, part := range parts {
		sub := strings.TrimSpace(part)
		if sub == "" {
			return false
		}
		hasHangul := false
		for _, r := range sub {
			if r >= 0xAC00 && r <= 0xD7A3 {
				hasHangul = true
				break
			}
		}
		if hasHangul {
			if !isCompleteKOIndependentNonFIPSubclause(sub, tctx) {
				return false
			}
		} else {
			if !isCompleteENIndependentNonFIPSubclause(sub, tctx) {
				return false
			}
		}
	}
	return true
}

func maskVerifiedIndependentProtectiveSpansForFIP(rawClause string, tctx *TenantContext) string {
	if !strings.ContainsAny(rawClause, "()（）") {
		return rawClause
	}
	spans := extractMaximalBalancedBracketSpans(rawClause)
	if len(spans) == 0 {
		return rawClause
	}
	var b strings.Builder
	changed := false
	last := 0
	for _, sp := range spans {
		if !sp.isParen {
			continue
		}
		inner := strings.TrimSpace(rawClause[sp.start+sp.openW : sp.end-sp.closeW])
		if inner == "" || !isCompleteIndependentNonFIPInstruction(inner, tctx) {
			continue
		}
		if hasLeadingPossessiveSuffix(rawClause, sp.end, false) || hasLeadingPossessiveSuffix(rawClause, skipHorizWS(rawClause, sp.end), false) {
			continue
		}
		if !changed {
			b.Grow(len(rawClause))
			changed = true
		}
		b.WriteString(rawClause[last:sp.start])
		b.WriteByte(' ')
		last = sp.end
	}
	if !changed {
		return rawClause
	}
	b.WriteString(rawClause[last:])
	return strings.TrimSpace(b.String())
}

func mergeENOwnerKind(curKind string, curExp, curWork bool, nextKind string, nextExp, nextWork bool) (string, bool, bool, bool) {
	if !nextExp && !nextWork {
		return curKind, curExp, curWork, true
	}
	if nextExp && nextKind != KindVirtualMachine && nextKind != KindPod {
		return "", false, false, false
	}
	if !curExp && !curWork {
		return nextKind, nextExp, nextWork, true
	}
	if curExp && nextExp {
		if curKind == nextKind {
			return curKind, true, false, true
		}
		return "", false, false, false
	}
	if curWork && nextExp {
		return nextKind, true, false, true
	}
	if curExp && nextWork {
		return curKind, true, false, true
	}
	return KindVirtualMachine, false, true, true
}

func extractOuterBracketInner(span string) string {
	trimmed := strings.TrimSpace(span)
	if trimmed == "" {
		return ""
	}
	firstR, firstW := utf8.DecodeRuneInString(trimmed)
	var closeR rune
	switch firstR {
	case '(':
		closeR = ')'
	case '[':
		closeR = ']'
	case '{':
		closeR = '}'
	case '（':
		closeR = '）'
	case '「':
		closeR = '」'
	case '『':
		closeR = '』'
	}
	if closeR == 0 {
		return trimmed
	}
	lastR, lastW := utf8.DecodeLastRuneInString(trimmed)
	if lastR != closeR || firstW+lastW > len(trimmed) {
		return trimmed
	}
	return strings.TrimSpace(trimmed[firstW : len(trimmed)-lastW])
}

func isSafeCoreENOwnerDescriptiveParen(inner string, tctx *TenantContext) bool {
	trimmed := strings.TrimSpace(inner)
	if trimmed == "" || strings.ContainsAny(trimmed, ":=!/\\|@#?&") || isClauseNegatedOrProtective(trimmed, tctx) || hasExplicitActionKeywordWithContext(trimmed, tctx) {
		return false
	}
	lowFull := strings.ToLower(strings.ReplaceAll(trimmed, "’", "'"))
	if clauseMentionsFloatingIPOrLiteralIP(lowFull) {
		return false
	}
	if hasENScannerExplicitKindToken(lowFull, KindVirtualMachine) || hasENScannerExplicitKindToken(lowFull, KindFloatingIP) {
		return false
	}
	if hasAnyENFIPNegationOrExclusionToken(lowFull, 0, len(lowFull)) {
		return false
	}
	fields := strings.FieldsFunc(lowFull, func(r rune) bool {
		switch r {
		case ' ', '\t', '\n', '\r', ',', ';', '(', ')', '[', ']', '{', '}', '（', '）', '「', '」', '『', '』':
			return true
		default:
			return false
		}
	})
	if len(fields) == 0 {
		return false
	}
	for _, rawTok := range fields {
		tok := strings.Trim(rawTok, "'\"`“”‘’.")
		if tok == "" {
			continue
		}
		if strings.ContainsAny(tok, ":=!") || strings.HasSuffix(tok, "n't") {
			return false
		}
		stem := tok
		if strings.HasSuffix(stem, "'s") {
			stem = strings.TrimSuffix(stem, "'s")
		} else if strings.HasSuffix(stem, "s'") && len(stem) > 2 {
			stem = strings.TrimSuffix(stem, "'")
		}
		for _, cand := range []string{tok, stem} {
			if cand == "" {
				continue
			}
			if isENCoreFIPForbiddenWord(cand) || cand == "owner" || cand == "ip" || cand == "ips" || cand == "ipv4" || cand == "ipv6" || cand == "cidr" || cand == "addr" || cand == "address" {
				return false
			}
			if isStandaloneIPOrPrefix(cand) {
				return false
			}
			if _, ek, ew := parseKindNoun(cand); ek || ew {
				return false
			}
			if tctx != nil && isContextKnownResourceName(cand, tctx) {
				return false
			}
		}
	}
	return true
}

func hasAnyENFIPNegationOrExclusionToken(s string, start, end int) bool {
	if start < 0 {
		start = 0
	}
	if end > len(s) {
		end = len(s)
	}
	if start >= end {
		return false
	}
	sub := strings.ToLower(strings.ReplaceAll(s[start:end], "’", "'"))
	if strings.Contains(sub, "!=") {
		return true
	}
	for i := 0; i < len(sub); i++ {
		if sub[i] == '!' {
			after := skipHorizWS(sub, i+1)
			if after < len(sub) && sub[after] != '.' && sub[after] != '!' && sub[after] != '?' && sub[after] != ';' {
				return true
			}
		}
	}
	for pos := 0; pos < len(sub); {
		if !isASCIIWordByte(sub[pos]) {
			pos++
			continue
		}
		tokEnd := pos + 1
		for tokEnd < len(sub) && (isASCIIWordByte(sub[tokEnd]) || sub[tokEnd] == '\'') {
			tokEnd++
		}
		tok := strings.Trim(sub[pos:tokEnd], "'")
		if tok != "" {
			if strings.HasSuffix(tok, "n't") || isENCoreFIPForbiddenWord(tok) {
				return true
			}
			if strings.Contains(tok, "'") {
				base := strings.SplitN(tok, "'", 2)[0]
				if isENCoreFIPForbiddenWord(base) {
					return true
				}
			}
		}
		pos = tokEnd
	}
	return false
}

func consumeENFIPBenignAdjunct(st *enClauseScanState, pos, endPos int, tctx *TenantContext) (int, bool) {
	s := st.s
	if nextP, okPol := consumeENPoliteEndAdverbUnit(st, pos, endPos, false); okPol {
		return nextP, true
	}
	_, w1, w1Start, w1End, ok1 := consumeENWordOrIdent(s, pos)
	if !ok1 || w1End > endPos || hasImmediatePossessiveMark(s, w1Start, w1End) {
		return 0, false
	}
	partEnd := 0
	switch w1 {
	case "created", "allocated", "added", "provisioned":
		partEnd = w1End
	case "spun":
		_, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(s, w1End)
		if ok2 && w2End <= endPos && w2 == "up" && !hasImmediatePossessiveMark(s, w2Start, w2End) {
			partEnd = w2End
		}
	}
	if partEnd > 0 {
		if advEnd, okAdv := consumeENTimeAdverbialTail(s, partEnd); okAdv && advEnd <= endPos {
			return advEnd, true
		}
		return 0, false
	}
	if w1 == "on" || w1 == "at" || w1 == "per" {
		cur := w1End
		_, nextLow, nextStart, nextEnd, nextOK := consumeENWordOrIdent(s, cur)
		if !nextOK || nextEnd > endPos {
			return 0, false
		}
		if (nextLow == "the" || nextLow == "an" || nextLow == "a") && !hasImmediatePossessiveMark(s, nextStart, nextEnd) {
			cur = nextEnd
			_, nextLow, nextStart, nextEnd, nextOK = consumeENWordOrIdent(s, cur)
			if !nextOK || nextEnd > endPos {
				return 0, false
			}
		}
		if nextLow == "request" && !hasImmediatePossessiveMark(s, nextStart, nextEnd) {
			return nextEnd, true
		}
		if possEnd, hasPoss := consumeENPossessiveSuffix(s, nextStart, nextEnd, false, st.unclosedQuote); hasPoss && possEnd <= endPos {
			if _, ek, ew := parseKindNoun(nextLow); !ek && !ew &&
				nextLow != "owner" &&
				!isENCoreFIPForbiddenWord(nextLow) &&
				!isCompoundIdentifier(nextLow) &&
				(tctx == nil || !isContextKnownResourceName(nextLow, tctx)) {
				_, reqLow, reqStart, reqEnd, reqOK := consumeENWordOrIdent(s, possEnd)
				if reqOK && reqEnd <= endPos && reqLow == "request" && !hasImmediatePossessiveMark(s, reqStart, reqEnd) {
					return reqEnd, true
				}
			}
		}
	}
	return 0, false
}

func isConfirmedCoreENFIPBoundaryChain(st *enClauseScanState, pos int, tctx *TenantContext) bool {
	endPos := advanceToClauseEnd(st.s, pos, st.depths)
	if hasAnyENFIPNegationOrExclusionToken(st.s, pos, endPos) {
		return false
	}
	s := st.s
	cur := pos
	requireAdj := false
	for {
		p := skipHorizWS(s, cur)
		if p >= endPos {
			return !requireAdj && st.isBalancedFrom(p)
		}
		if !st.isBalancedFrom(p) {
			return false
		}
		if !requireAdj {
			switch s[p] {
			case '.', '!', '?', ';':
				q := p
				for q < endPos {
					q = skipHorizWS(s, q)
					if q >= endPos {
						break
					}
					if s[q] == '.' || s[q] == '!' || s[q] == '?' || s[q] == ';' {
						q++
						continue
					}
					return false
				}
				return st.isBalancedFrom(endPos)
			case ',':
				afterComma := skipHorizWS(s, p+1)
				if afterComma >= endPos {
					return st.isBalancedFrom(endPos)
				}
				if s[afterComma] == '.' || s[afterComma] == '!' || s[afterComma] == '?' || s[afterComma] == ';' {
					cur = afterComma
					continue
				}
				cur = afterComma
				requireAdj = true
				continue
			}
		}
		next, ok := consumeENFIPBenignAdjunct(st, p, endPos, tctx)
		if !ok || next <= p {
			return false
		}
		cur = next
		requireAdj = false
	}
}

func validateCore1HopENFIPCandidate(rawClause string, cand enBoundDeleteMatch, ownerParens [][2]int, tctx *TenantContext) bool {
	if cand.Kind != KindFloatingIP || cand.Target == "" || isStandaloneIPOrPrefix(cand.Target) {
		return false
	}
	masked := maskVerifiedIndependentProtectiveSpansForFIP(rawClause, tctx)
	st := newENClauseScanState(masked, tctx)
	for _, span := range ownerParens {
		if span[0] < 0 || span[1] > len(st.s) || span[1] <= span[0]+2 {
			return false
		}
		if !isSafeCoreENOwnerDescriptiveParen(extractOuterBracketInner(st.s[span[0]:span[1]]), tctx) {
			return false
		}
	}
	if !isConfirmedCoreENFIPBoundaryChain(st, cand.SpanEnd, tctx) {
		return false
	}
	if tctx != nil && len(tctx.Workloads) > 0 {
		wl := findWorkloadContext(tctx, cand.Target)
		if wl == nil {
			return false
		}
		if cand.OwnerExplicitKind && workloadContextKind(wl) != cand.OwnerKind {
			return false
		}
	}
	return true
}

func parseENPositiveOwnerSpec(st *enClauseScanState, pos int, requireExplicitOrKnown bool, tctx *TenantContext) (enFIPOwnerClaim, int, bool) {
	s := st.s
	cur := consumeENPreTargetModifiers(s, pos, false, st.unclosedQuote)
	if k, ek, ew, _, kEnd, kPoss, _, kOK := consumeENKindNoun(s, cur, st.unclosedQuote); kOK && (ek || ew) {
		if kPoss || !isENWorkloadCompatibleKind(k) {
			return enFIPOwnerClaim{}, 0, false
		}
		afterKind, _ := consumeENNamingPrefix(s, kEnd, true, st.unclosedQuote)
		id, idStart, idEnd, idQuoted, hardFail, okID := consumeENTargetIdentifier(s, afterKind)
		if hardFail || !okID || isStandaloneIPOrPrefix(id) || isENCoreFIPForbiddenWord(id) {
			return enFIPOwnerClaim{}, 0, false
		}
		if _, hasPoss := consumeENPossessiveSuffix(s, idStart, idEnd, idQuoted, st.unclosedQuote); hasPoss {
			return enFIPOwnerClaim{}, 0, false
		}
		if hasLeadingPossessiveSuffix(s, skipHorizWS(s, idEnd), false) {
			return enFIPOwnerClaim{}, 0, false
		}
		ownerKind, ownerExp, ownerWork := k, ek, ew
		endPos := idEnd
		if ek2, ek2Exp, ek2Work, _, echoEnd, echoPoss, _, echoOK := consumeENKindNoun(s, idEnd, st.unclosedQuote); echoOK && (ek2Exp || ek2Work) {
			if echoPoss {
				return enFIPOwnerClaim{}, 0, false
			}
			mk, mek, mew, okMerge := mergeENOwnerKind(ownerKind, ownerExp, ownerWork, ek2, ek2Exp, ek2Work)
			if !okMerge {
				return enFIPOwnerClaim{}, 0, false
			}
			ownerKind, ownerExp, ownerWork = mk, mek, mew
			endPos = echoEnd
		}
		return enFIPOwnerClaim{
			ID:               id,
			Kind:             ownerKind,
			ExplicitKind:     ownerExp,
			ExplicitWorkload: ownerWork,
		}, endPos, true
	}
	afterName, hadNaming := consumeENNamingPrefix(s, cur, false, st.unclosedQuote)
	id, idStart, idEnd, idQuoted, hardFail, okID := consumeENTargetIdentifier(s, afterName)
	if hardFail || !okID || isStandaloneIPOrPrefix(id) || isENCoreFIPForbiddenWord(id) || isENFIPForbiddenPrep(id) {
		return enFIPOwnerClaim{}, 0, false
	}
	if _, hasPoss := consumeENPossessiveSuffix(s, idStart, idEnd, idQuoted, st.unclosedQuote); hasPoss {
		return enFIPOwnerClaim{}, 0, false
	}
	if hasLeadingPossessiveSuffix(s, skipHorizWS(s, idEnd), false) {
		return enFIPOwnerClaim{}, 0, false
	}
	if k, ek, ew, _, kEnd, kPoss, _, kOK := consumeENKindNoun(s, idEnd, st.unclosedQuote); kOK && (ek || ew) {
		if kPoss || !isENWorkloadCompatibleKind(k) {
			return enFIPOwnerClaim{}, 0, false
		}
		return enFIPOwnerClaim{
			ID:               id,
			Kind:             k,
			ExplicitKind:     ek,
			ExplicitWorkload: ew,
		}, kEnd, true
	}
	if requireExplicitOrKnown && !hadNaming && !idQuoted {
		known := tctx != nil && findWorkloadContext(tctx, id) != nil
		if !known && !isCompoundIdentifier(id) {
			return enFIPOwnerClaim{}, 0, false
		}
	}
	return enFIPOwnerClaim{ID: id}, idEnd, true
}

func skipOptionalFIPSep(s string, pos, limit int) int {
	cur := skipHorizWS(s, pos)
	if cur < limit && (s[cur] == ':' || s[cur] == '=') {
		return skipHorizWS(s, cur+1)
	}
	return cur
}

func isENFIPPresentAdv(w string) bool {
	switch w {
	case "currently", "presently", "actively", "directly":
		return true
	default:
		return false
	}
}

func consumeENPositiveBracketRelPrep(s string, pos, limit int) (int, bool) {
	_, w1, w1Start, w1End, ok1 := consumeENWordOrIdent(s, pos)
	if !ok1 || w1End > limit || hasImmediatePossessiveMark(s, w1Start, w1End) {
		return 0, false
	}
	switch w1 {
	case "on", "of", "for", "from":
		return w1End, true
	case "owned", "used", "held":
		_, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(s, w1End)
		if ok2 && w2End <= limit && w2 == "by" && !hasImmediatePossessiveMark(s, w2Start, w2End) {
			return w2End, true
		}
	case "belonging", "attached", "assigned", "allocated", "bound", "linked", "connected", "dedicated":
		_, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(s, w1End)
		if ok2 && w2End <= limit && w2 == "to" && !hasImmediatePossessiveMark(s, w2Start, w2End) {
			return w2End, true
		}
	}
	return 0, false
}

func parseENPositiveFIPBracketItem(item string, allowDescriptiveOwnerTag bool, proof *enFIPProofState, tctx *TenantContext) bool {
	trimmed := strings.TrimSpace(item)
	if trimmed == "" || hasAnyENFIPNegationOrExclusionToken(trimmed, 0, len(trimmed)) {
		return false
	}
	itemSt := newENClauseScanState(trimmed, tctx)
	limit := len(trimmed)
	if ipAddr, _, ipEnd, okIP := consumeENStandaloneIP(trimmed, 0); okIP && skipHorizWS(trimmed, ipEnd) == limit {
		proof.FIPAddrs = append(proof.FIPAddrs, ipAddr)
		return true
	}
	_, w1, w1Start, w1End, ok1 := consumeENWordOrIdent(trimmed, 0)
	if ok1 && !hasImmediatePossessiveMark(trimmed, w1Start, w1End) {
		afterSep := skipOptionalFIPSep(trimmed, w1End, limit)
		hasExplicitSep := afterSep != skipHorizWS(trimmed, w1End)
		switch w1 {
		case "owner", "workload", "workload_id":
			if hasExplicitSep || w1 == "owner" || w1 == "workload_id" {
				claim, endPos, okOwner := parseENPositiveOwnerSpec(itemSt, afterSep, false, tctx)
				if okOwner && skipHorizWS(trimmed, endPos) == limit {
					if w1 == "workload" || w1 == "workload_id" {
						mk, mek, mew, okM := mergeENOwnerKind(claim.Kind, claim.ExplicitKind, claim.ExplicitWorkload, KindVirtualMachine, false, true)
						if !okM {
							return false
						}
						claim.Kind, claim.ExplicitKind, claim.ExplicitWorkload = mk, mek, mew
					}
					proof.Owners = append(proof.Owners, claim)
					return true
				}
			}
		case "vm", "vm_id":
			if hasExplicitSep || w1 == "vm_id" {
				id, idStart, idEnd, idQuoted, hardFail, okID := consumeENTargetIdentifier(trimmed, afterSep)
				if !hardFail && okID && !isStandaloneIPOrPrefix(id) && !isENCoreFIPForbiddenWord(id) && skipHorizWS(trimmed, idEnd) == limit {
					if _, hasPoss := consumeENPossessiveSuffix(trimmed, idStart, idEnd, idQuoted, itemSt.unclosedQuote); !hasPoss {
						proof.Owners = append(proof.Owners, enFIPOwnerClaim{ID: id, Kind: KindVirtualMachine, ExplicitKind: true})
						return true
					}
				}
			}
		case "pod", "pod_id":
			if hasExplicitSep || w1 == "pod_id" {
				id, idStart, idEnd, idQuoted, hardFail, okID := consumeENTargetIdentifier(trimmed, afterSep)
				if !hardFail && okID && !isStandaloneIPOrPrefix(id) && !isENCoreFIPForbiddenWord(id) && skipHorizWS(trimmed, idEnd) == limit {
					if _, hasPoss := consumeENPossessiveSuffix(trimmed, idStart, idEnd, idQuoted, itemSt.unclosedQuote); !hasPoss {
						proof.Owners = append(proof.Owners, enFIPOwnerClaim{ID: id, Kind: KindPod, ExplicitKind: true})
						return true
					}
				}
			}
		case "owner_kind", "kind", "type":
			if hasExplicitSep {
				if k, ek, ew, _, kEnd, kPoss, _, kOK := consumeENKindNoun(trimmed, afterSep, itemSt.unclosedQuote); kOK && !kPoss && (ek || ew) && isENWorkloadCompatibleKind(k) && skipHorizWS(trimmed, kEnd) == limit {
					proof.OwnerKinds = append(proof.OwnerKinds, enFIPOwnerClaim{Kind: k, ExplicitKind: ek, ExplicitWorkload: ew})
					return true
				}
			}
		case "ip", "fip", "floating_ip", "address", "addr":
			if hasExplicitSep {
				if ipAddr, _, ipEnd, okIP := consumeENStandaloneIP(trimmed, afterSep); okIP && skipHorizWS(trimmed, ipEnd) == limit {
					proof.FIPAddrs = append(proof.FIPAddrs, ipAddr)
					return true
				}
			}
		}
	}
	if k, ek, ew, _, kEnd, kPoss, _, kOK := consumeENKindNoun(trimmed, 0, itemSt.unclosedQuote); kOK && !kPoss && (ek || ew) && isENWorkloadCompatibleKind(k) && skipHorizWS(trimmed, kEnd) == limit {
		proof.OwnerKinds = append(proof.OwnerKinds, enFIPOwnerClaim{Kind: k, ExplicitKind: ek, ExplicitWorkload: ew})
		return true
	}
	if prepEnd, okPrep := consumeENPositiveBracketRelPrep(trimmed, 0, limit); okPrep {
		claim, endPos, okOwner := parseENPositiveOwnerSpec(itemSt, prepEnd, false, tctx)
		if okOwner && skipHorizWS(trimmed, endPos) == limit {
			proof.Owners = append(proof.Owners, claim)
			return true
		}
		return false
	}
	if claim, endPos, okOwner := parseENPositiveOwnerSpec(itemSt, 0, true, tctx); okOwner && skipHorizWS(trimmed, endPos) == limit && (claim.ExplicitKind || claim.ExplicitWorkload) {
		proof.Owners = append(proof.Owners, claim)
		return true
	}
	if allowDescriptiveOwnerTag && isSafeCoreENOwnerDescriptiveParen(trimmed, tctx) {
		return true
	}
	return false
}

func parseENPositiveFIPBracketSpan(st *enClauseScanState, openPos, closeEnd int, allowDescriptiveOwnerTag bool, proof *enFIPProofState, tctx *TenantContext) bool {
	if openPos < 0 || closeEnd > len(st.s) || closeEnd <= openPos+2 {
		return false
	}
	if st.s[openPos] != '(' || st.s[closeEnd-1] != ')' {
		return false
	}
	inner := strings.TrimSpace(st.s[openPos+1 : closeEnd-1])
	if inner == "" || hasAnyENFIPNegationOrExclusionToken(inner, 0, len(inner)) {
		return false
	}
	if strings.ContainsAny(inner, "()[]{}（）「」『』") {
		return false
	}
	items := strings.FieldsFunc(inner, func(r rune) bool {
		return r == ',' || r == ';'
	})
	if len(items) == 0 {
		return false
	}
	for _, it := range items {
		if !parseENPositiveFIPBracketItem(it, allowDescriptiveOwnerTag, proof, tctx) {
			return false
		}
	}
	return true
}

func consumeENPositiveFIPTrailingUnit(st *enClauseScanState, pos, clauseEnd int, proof *enFIPProofState, tctx *TenantContext) (int, bool) {
	s := st.s
	if next, ok := consumeENFIPBenignAdjunct(st, pos, clauseEnd, tctx); ok && next > pos {
		return next, true
	}
	if prepEnd, okPrep := consumeENPositiveBracketRelPrep(s, pos, clauseEnd); okPrep {
		claim, endPos, okOwner := parseENPositiveOwnerSpec(st, prepEnd, false, tctx)
		if okOwner && endPos <= clauseEnd {
			proof.Owners = append(proof.Owners, claim)
			return endPos, true
		}
		return 0, false
	}
	_, w1, w1Start, w1End, ok1 := consumeENWordOrIdent(s, pos)
	if !ok1 || w1End > clauseEnd || hasImmediatePossessiveMark(s, w1Start, w1End) {
		return 0, false
	}
	if w1 == "whose" {
		_, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(s, w1End)
		if !ok2 || w2End > clauseEnd || w2 != "owner" || hasImmediatePossessiveMark(s, w2Start, w2End) {
			return 0, false
		}
		_, w3, w3Start, w3End, ok3 := consumeENWordOrIdent(s, w2End)
		if !ok3 || w3End > clauseEnd || w3 != "is" || hasImmediatePossessiveMark(s, w3Start, w3End) {
			return 0, false
		}
		claim, endPos, okOwner := parseENPositiveOwnerSpec(st, w3End, false, tctx)
		if okOwner && endPos <= clauseEnd {
			proof.Owners = append(proof.Owners, claim)
			return endPos, true
		}
		return 0, false
	}
	if w1 == "which" || w1 == "that" {
		cur := w1End
		_, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(s, cur)
		if !ok2 || w2End > clauseEnd || hasImmediatePossessiveMark(s, w2Start, w2End) {
			return 0, false
		}
		if w2 == "is" {
			cur = w2End
			_, w3, w3Start, w3End, ok3 := consumeENWordOrIdent(s, cur)
			if !ok3 || w3End > clauseEnd || hasImmediatePossessiveMark(s, w3Start, w3End) {
				return 0, false
			}
			if isENFIPPresentAdv(w3) {
				cur = w3End
				_, w3, w3Start, w3End, ok3 = consumeENWordOrIdent(s, cur)
				if !ok3 || w3End > clauseEnd || hasImmediatePossessiveMark(s, w3Start, w3End) {
					return 0, false
				}
			}
			switch w3 {
			case "owned", "used", "held":
				_, w4, w4Start, w4End, ok4 := consumeENWordOrIdent(s, w3End)
				if ok4 && w4End <= clauseEnd && w4 == "by" && !hasImmediatePossessiveMark(s, w4Start, w4End) {
					claim, endPos, okOwner := parseENPositiveOwnerSpec(st, w4End, false, tctx)
					if okOwner && endPos <= clauseEnd {
						proof.Owners = append(proof.Owners, claim)
						return endPos, true
					}
				}
			case "attached", "assigned", "allocated", "bound", "linked", "connected", "dedicated":
				_, w4, w4Start, w4End, ok4 := consumeENWordOrIdent(s, w3End)
				if ok4 && w4End <= clauseEnd && w4 == "to" && !hasImmediatePossessiveMark(s, w4Start, w4End) {
					claim, endPos, okOwner := parseENPositiveOwnerSpec(st, w4End, false, tctx)
					if okOwner && endPos <= clauseEnd {
						proof.Owners = append(proof.Owners, claim)
						return endPos, true
					}
				}
			}
			return 0, false
		}
		belongPos := cur
		if isENFIPPresentAdv(w2) {
			belongPos = w2End
		}
		_, bW, bStart, bEnd, okB := consumeENWordOrIdent(s, belongPos)
		if okB && bEnd <= clauseEnd && bW == "belongs" && !hasImmediatePossessiveMark(s, bStart, bEnd) {
			_, toW, toStart, toEnd, okTo := consumeENWordOrIdent(s, bEnd)
			if okTo && toEnd <= clauseEnd && toW == "to" && !hasImmediatePossessiveMark(s, toStart, toEnd) {
				claim, endPos, okOwner := parseENPositiveOwnerSpec(st, toEnd, false, tctx)
				if okOwner && endPos <= clauseEnd {
					proof.Owners = append(proof.Owners, claim)
					return endPos, true
				}
			}
			return 0, false
		}
		claim, ownerEnd, okOwner := parseENPositiveOwnerSpec(st, cur, false, tctx)
		if okOwner && ownerEnd <= clauseEnd {
			vPos := ownerEnd
			_, vW, vStart, vEnd, okV := consumeENWordOrIdent(s, vPos)
			if okV && vEnd <= clauseEnd && !hasImmediatePossessiveMark(s, vStart, vEnd) && isENFIPPresentAdv(vW) {
				vPos = vEnd
				_, vW, vStart, vEnd, okV = consumeENWordOrIdent(s, vPos)
			}
			if okV && vEnd <= clauseEnd && !hasImmediatePossessiveMark(s, vStart, vEnd) && (vW == "owns" || vW == "has" || vW == "holds") {
				proof.Owners = append(proof.Owners, claim)
				return vEnd, true
			}
		}
	}
	return 0, false
}

func parseENPositiveFIPTrailingChain(st *enClauseScanState, pos, clauseEnd int, proof *enFIPProofState, tctx *TenantContext) bool {
	if hasAnyENFIPNegationOrExclusionToken(st.s, pos, clauseEnd) {
		return false
	}
	s := st.s
	cur := pos
	for {
		p := skipHorizWS(s, cur)
		if p >= clauseEnd {
			return st.isBalancedFrom(p)
		}
		if !st.isBalancedFrom(p) {
			return false
		}
		if bPos, isBracket := isBracketOpenRuneAt(s, p); isBracket {
			closeEnd, ok := scanBalancedBracketSpan(s, bPos, st.lastSingleClose)
			if !ok || closeEnd > clauseEnd {
				return false
			}
			if _, hasPoss := consumeENPossessiveSuffix(s, bPos, closeEnd, false, st.unclosedQuote); hasPoss {
				return false
			}
			if hasLeadingPossessiveSuffix(s, skipHorizWS(s, closeEnd), false) {
				return false
			}
			if !parseENPositiveFIPBracketSpan(st, bPos, closeEnd, false, proof, tctx) {
				return false
			}
			cur = closeEnd
			continue
		}
		switch s[p] {
		case '.', '!', '?', ';':
			q := p
			for q < clauseEnd {
				q = skipHorizWS(s, q)
				if q >= clauseEnd {
					break
				}
				if s[q] == '.' || s[q] == '!' || s[q] == '?' || s[q] == ';' {
					q++
					continue
				}
				return false
			}
			return st.isBalancedFrom(clauseEnd)
		case ',':
			afterComma := skipHorizWS(s, p+1)
			if afterComma >= clauseEnd {
				return st.isBalancedFrom(clauseEnd)
			}
			if s[afterComma] == '.' || s[afterComma] == '!' || s[afterComma] == '?' || s[afterComma] == ';' {
				cur = afterComma
				continue
			}
			if next, ok := consumeENFIPBenignAdjunct(st, afterComma, clauseEnd, tctx); ok && next > afterComma {
				cur = next
				continue
			}
			return false
		}
		next, ok := consumeENPositiveFIPTrailingUnit(st, p, clauseEnd, proof, tctx)
		if !ok || next <= p {
			return false
		}
		cur = next
	}
}

func findWorkloadsByFloatingIP(tctx *TenantContext, ip string) []*WorkloadContext {
	if tctx == nil || ip == "" {
		return nil
	}
	var matched []*WorkloadContext
	for i := range tctx.Workloads {
		wl := &tctx.Workloads[i]
		for _, nic := range wl.NICs {
			if strings.EqualFold(strings.TrimSpace(nic.FloatingIP), ip) {
				matched = append(matched, wl)
				break
			}
		}
	}
	return matched
}

func proveConsistentENFIPBinding(proof enFIPProofState, tctx *TenantContext) (string, string, bool, bool, bool) {
	uniqIP := ""
	for _, ip := range proof.FIPAddrs {
		if ip == "" {
			return "", "", false, false, false
		}
		if uniqIP == "" {
			uniqIP = ip
		} else if !strings.EqualFold(uniqIP, ip) {
			return "", "", false, false, false
		}
	}
	effKind, effExp, effWork := "", false, false
	for _, o := range proof.Owners {
		mk, mek, mew, ok := mergeENOwnerKind(effKind, effExp, effWork, o.Kind, o.ExplicitKind, o.ExplicitWorkload)
		if !ok {
			return "", "", false, false, false
		}
		effKind, effExp, effWork = mk, mek, mew
	}
	for _, k := range proof.OwnerKinds {
		mk, mek, mew, ok := mergeENOwnerKind(effKind, effExp, effWork, k.Kind, k.ExplicitKind, k.ExplicitWorkload)
		if !ok {
			return "", "", false, false, false
		}
		effKind, effExp, effWork = mk, mek, mew
	}
	if uniqIP == "" && len(proof.Owners) == 0 {
		return "", "", false, false, false
	}

	if uniqIP != "" {
		if tctx == nil {
			return "", "", false, false, false
		}
		ipOwners := findWorkloadsByFloatingIP(tctx, uniqIP)
		if len(ipOwners) != 1 {
			return "", "", false, false, false
		}
		wlIP := ipOwners[0]
		for _, o := range proof.Owners {
			wlO := findWorkloadContext(tctx, o.ID)
			if wlO == nil || !strings.EqualFold(wlO.ID, wlIP.ID) || !strings.EqualFold(wlO.Name, wlIP.Name) {
				return "", "", false, false, false
			}
		}
		if effExp && workloadContextKind(wlIP) != effKind {
			return "", "", false, false, false
		}
		return uniqIP, effKind, effExp, effWork, true
	}

	if tctx != nil && len(tctx.Workloads) > 0 {
		var resolved *WorkloadContext
		for _, o := range proof.Owners {
			wl := findWorkloadContext(tctx, o.ID)
			if wl == nil {
				return "", "", false, false, false
			}
			if resolved == nil {
				resolved = wl
			} else if !strings.EqualFold(resolved.ID, wl.ID) || !strings.EqualFold(resolved.Name, wl.Name) {
				return "", "", false, false, false
			}
		}
		if resolved == nil {
			return "", "", false, false, false
		}
		if effExp && workloadContextKind(resolved) != effKind {
			return "", "", false, false, false
		}
		target := strings.ToLower(strings.TrimSpace(resolved.Name))
		if target == "" {
			target = strings.ToLower(strings.TrimSpace(proof.Owners[0].ID))
		}
		return target, effKind, effExp, effWork, true
	}

	seenID := ""
	for _, o := range proof.Owners {
		lowID := strings.ToLower(strings.TrimSpace(o.ID))
		if lowID == "" {
			return "", "", false, false, false
		}
		if seenID == "" {
			seenID = lowID
		} else if seenID != lowID {
			return "", "", false, false, false
		}
	}
	return seenID, effKind, effExp, effWork, true
}

func validateAndResolveENFIPCandidate(
	rawClause string,
	cand enBoundDeleteMatch,
	ownerParens [][2]int,
	fipParens [][2]int,
	tctx *TenantContext,
) (enBoundDeleteMatch, bool) {
	if cand.Kind != KindFloatingIP {
		return enBoundDeleteMatch{}, false
	}
	masked := maskVerifiedIndependentProtectiveSpansForFIP(rawClause, tctx)
	st := newENClauseScanState(masked, tctx)
	endPos := advanceToClauseEnd(st.s, cand.SpanEnd, st.depths)
	var proof enFIPProofState
	if ipAddr, okIP := isStandaloneIPString(cand.Target); okIP {
		proof.FIPAddrs = append(proof.FIPAddrs, ipAddr)
	} else if cand.Target != "" {
		proof.Owners = append(proof.Owners, enFIPOwnerClaim{
			ID:               cand.Target,
			Kind:             cand.OwnerKind,
			ExplicitKind:     cand.OwnerExplicitKind,
			ExplicitWorkload: cand.OwnerExplicitWorkload,
		})
	}
	for _, span := range ownerParens {
		if span[0] < 0 || span[1] > len(st.s) || span[1] <= span[0]+2 {
			return enBoundDeleteMatch{}, false
		}
		if !isSafeCoreENOwnerDescriptiveParen(extractOuterBracketInner(st.s[span[0]:span[1]]), tctx) {
			return enBoundDeleteMatch{}, false
		}
	}
	for _, span := range fipParens {
		if !parseENPositiveFIPBracketSpan(st, span[0], span[1], false, &proof, tctx) {
			return enBoundDeleteMatch{}, false
		}
	}
	if !parseENPositiveFIPTrailingChain(st, cand.SpanEnd, endPos, &proof, tctx) {
		return enBoundDeleteMatch{}, false
	}
	target, ownerKind, ownerExp, ownerWork, ok := proveConsistentENFIPBinding(proof, tctx)
	if !ok {
		return enBoundDeleteMatch{}, false
	}
	if len(fipParens) == 0 && len(proof.FIPAddrs) == 0 && len(proof.Owners) == 1 && len(proof.OwnerKinds) == 0 {
		if !validateCore1HopENFIPCandidate(rawClause, cand, ownerParens, tctx) {
			return enBoundDeleteMatch{}, false
		}
	}
	cand.Target = target
	cand.OwnerKind = ownerKind
	cand.OwnerExplicitKind = ownerExp
	cand.OwnerExplicitWorkload = ownerWork
	return cand, true
}

func collectConsecutiveFIPBrackets(st *enClauseScanState, pos, endPos int) ([][2]int, int, bool) {
	s := st.s
	var parens [][2]int
	cur := pos
	for {
		wsPos := skipHorizWS(s, cur)
		if wsPos >= endPos {
			break
		}
		bPos, isBracket := isBracketOpenRuneAt(s, wsPos)
		if !isBracket {
			break
		}
		closeEnd, ok := scanBalancedBracketSpan(s, bPos, st.lastSingleClose)
		if !ok || closeEnd > endPos {
			return nil, 0, false
		}
		if _, hasPoss := consumeENPossessiveSuffix(s, bPos, closeEnd, false, st.unclosedQuote); hasPoss {
			return nil, 0, false
		}
		if hasLeadingPossessiveSuffix(s, skipHorizWS(s, closeEnd), false) {
			return nil, 0, false
		}
		parens = append(parens, [2]int{bPos, closeEnd})
		cur = closeEnd
	}
	return parens, cur, true
}

func resolveENPossessiveFIPCandidate(
	st *enClauseScanState,
	spanStart int,
	targetPhraseStart int,
	possEnd int,
	endPos int,
	ownerID string,
	ownerKind string,
	ownerExp bool,
	ownerWork bool,
	ownerParens [][2]int,
) (enBoundDeleteMatch, bool) {
	s := st.s
	afterMods := consumeENPreTargetModifiers(s, possEnd, true, st.unclosedQuote)
	fipKind, _, _, fipStart, fipEnd, fipHasPoss, _, ok := consumeENKindNoun(s, afterMods, st.unclosedQuote)
	if !ok || fipKind != KindFloatingIP || fipHasPoss || fipEnd > endPos {
		return enBoundDeleteMatch{}, false
	}
	if _, hasPoss := consumeENPossessiveSuffix(s, fipStart, fipEnd, false, st.unclosedQuote); hasPoss {
		return enBoundDeleteMatch{}, false
	}
	if hasLeadingPossessiveSuffix(s, skipHorizWS(s, fipEnd), false) {
		return enBoundDeleteMatch{}, false
	}
	fipParens, afterParens, okParens := collectConsecutiveFIPBrackets(st, fipEnd, endPos)
	if !okParens {
		return enBoundDeleteMatch{}, false
	}
	cand := enBoundDeleteMatch{
		SpanStart:             spanStart,
		SpanEnd:               afterParens,
		TargetPhraseStart:     targetPhraseStart,
		TargetPhraseEnd:       fipEnd,
		Target:                ownerID,
		Kind:                  KindFloatingIP,
		ExplicitKind:          true,
		ExplicitWorkload:      false,
		OwnerKind:             ownerKind,
		OwnerExplicitKind:     ownerExp,
		OwnerExplicitWorkload: ownerWork,
	}
	return validateAndResolveENFIPCandidate(st.s, cand, ownerParens, fipParens, st.tctx)
}

func parseENFloatingIPHeadAfterKind(
	st *enClauseScanState,
	spanStart int,
	targetPhraseStart int,
	fipEnd int,
	endPos int,
) (enBoundDeleteMatch, int, bool) {
	s := st.s
	fipParens, pos, okParens := collectConsecutiveFIPBrackets(st, fipEnd, endPos)
	if !okParens {
		return enBoundDeleteMatch{}, 0, false
	}
	if _, prep, prepStart, prepEnd, okPrep := consumeENWordOrIdent(s, pos); okPrep && prepEnd <= endPos &&
		(prep == "on" || prep == "of" || prep == "for" || prep == "from") &&
		!hasImmediatePossessiveMark(s, prepStart, prepEnd) {
		claim, ownerEnd, okOwner := parseENPositiveOwnerSpec(st, prepEnd, false, st.tctx)
		if !okOwner || ownerEnd > endPos {
			return enBoundDeleteMatch{}, 0, false
		}
		tailParens, afterTailParens, okTP := collectConsecutiveFIPBrackets(st, ownerEnd, endPos)
		if !okTP {
			return enBoundDeleteMatch{}, 0, false
		}
		allFIPParens := make([][2]int, 0, len(fipParens)+len(tailParens))
		allFIPParens = append(allFIPParens, fipParens...)
		allFIPParens = append(allFIPParens, tailParens...)
		cand := enBoundDeleteMatch{
			SpanStart:             spanStart,
			SpanEnd:               afterTailParens,
			TargetPhraseStart:     targetPhraseStart,
			TargetPhraseEnd:       ownerEnd,
			Target:                claim.ID,
			Kind:                  KindFloatingIP,
			ExplicitKind:          true,
			ExplicitWorkload:      false,
			OwnerKind:             claim.Kind,
			OwnerExplicitKind:     claim.ExplicitKind,
			OwnerExplicitWorkload: claim.ExplicitWorkload,
		}
		resolved, ok := validateAndResolveENFIPCandidate(st.s, cand, nil, allFIPParens, st.tctx)
		if !ok {
			return enBoundDeleteMatch{}, 0, false
		}
		return resolved, resolved.SpanEnd, true
	}

	afterName, _ := consumeENNamingPrefix(s, pos, true, st.unclosedQuote)
	ipAddr, ipStart, ipEnd, okIP := consumeENStandaloneIP(s, afterName)
	if !okIP || ipEnd > endPos {
		return enBoundDeleteMatch{}, 0, false
	}
	if _, hasPoss := consumeENPossessiveSuffix(s, ipStart, ipEnd, false, st.unclosedQuote); hasPoss {
		return enBoundDeleteMatch{}, 0, false
	}
	if hasLeadingPossessiveSuffix(s, skipHorizWS(s, ipEnd), false) {
		return enBoundDeleteMatch{}, 0, false
	}
	postParens, afterPostParens, okPP := collectConsecutiveFIPBrackets(st, ipEnd, endPos)
	if !okPP {
		return enBoundDeleteMatch{}, 0, false
	}
	allFIPParens := make([][2]int, 0, len(fipParens)+len(postParens))
	allFIPParens = append(allFIPParens, fipParens...)
	allFIPParens = append(allFIPParens, postParens...)
	cand := enBoundDeleteMatch{
		SpanStart:         spanStart,
		SpanEnd:           afterPostParens,
		TargetPhraseStart: targetPhraseStart,
		TargetPhraseEnd:   ipEnd,
		Target:            ipAddr,
		Kind:              KindFloatingIP,
		ExplicitKind:      true,
		ExplicitWorkload:  false,
	}
	resolved, ok := validateAndResolveENFIPCandidate(st.s, cand, nil, allFIPParens, st.tctx)
	if !ok {
		return enBoundDeleteMatch{}, 0, false
	}
	return resolved, resolved.SpanEnd, true
}

func parseENLiteralIPFIPHeadAfterIPAndKind(
	st *enClauseScanState,
	spanStart int,
	targetPhraseStart int,
	ipAddr string,
	kEnd int,
	endPos int,
) (enBoundDeleteMatch, int, bool) {
	fipParens, afterParens, okParens := collectConsecutiveFIPBrackets(st, kEnd, endPos)
	if !okParens {
		return enBoundDeleteMatch{}, 0, false
	}
	cand := enBoundDeleteMatch{
		SpanStart:         spanStart,
		SpanEnd:           afterParens,
		TargetPhraseStart: targetPhraseStart,
		TargetPhraseEnd:   kEnd,
		Target:            ipAddr,
		Kind:              KindFloatingIP,
		ExplicitKind:      true,
		ExplicitWorkload:  false,
	}
	resolved, ok := validateAndResolveENFIPCandidate(st.s, cand, nil, fipParens, st.tctx)
	if !ok {
		return enBoundDeleteMatch{}, 0, false
	}
	return resolved, resolved.SpanEnd, true
}
