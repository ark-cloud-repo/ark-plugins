package compiler

import (
	"net/netip"
	"strings"
	"unicode/utf8"
)

type enTailStatus uint8

const (
	enTailConfirmedEnd enTailStatus = iota
	enTailPossessive
	enTailAmbiguousFailClosed
)

type enBoundDeleteMatch struct {
	SpanStart             int
	SpanEnd               int
	TargetPhraseStart     int
	TargetPhraseEnd       int
	Target                string
	Kind                  string
	ExplicitKind          bool
	ExplicitWorkload      bool
	OwnerKind             string
	OwnerExplicitKind     bool
	OwnerExplicitWorkload bool
}

type enClauseScanState struct {
	s                 string
	low               string
	tctx              *TenantContext
	hasFIPOrLiteralIP bool
	depths            []int
	unclosedQuote     []bool
	topLevel          []bool
	lastBalErr        int
	lastSingleClose   int
}

func isTokenStartBoundary(s string, pos int) bool {
	if pos <= 0 {
		return true
	}
	prev := s[pos-1]
	if isASCIIWhitespace(prev) {
		return true
	}
	switch prev {
	case '(', '[', '{', ',', ';', '!', '?', '"', '\'', '`':
		return true
	}
	if prev >= 0x80 {
		r, _ := utf8.DecodeLastRuneInString(s[:pos])
		if isHorizWSRune(r) {
			return true
		}
		switch r {
		case '（', '「', '『', '“', '‘', '”', '’':
			return true
		}
	}
	return false
}

func isENVerbEndBoundary(s string, end int) bool {
	if end >= len(s) {
		return true
	}
	b := s[end]
	if isASCIIWhitespace(b) {
		return true
	}
	if b >= 0x80 {
		r, _ := utf8.DecodeRuneInString(s[end:])
		if isHorizWSRune(r) {
			return true
		}
	}
	switch b {
	case '.', ',', ';', '!', '?', ')', ']', '}':
		return true
	}
	return false
}

func isENDeleteVerb(word string) bool {
	switch word {
	case "delete", "remove", "destroy", "drop", "release", "terminate", "purge":
		return true
	default:
		return false
	}
}

func isENDeleteVerbNounUse(low string, start, end int) bool {
	if start < 0 || end <= start || end > len(low) {
		return false
	}
	word := low[start:end]
	if !isENActionNounHomonym(word) {
		return false
	}
	lastDelimPos := -1
	for i := start - 1; i >= 0; i-- {
		if isENActionLocalDelim(low[i]) {
			lastDelimPos = i
			break
		}
	}
	segStart := lastDelimPos + 1
	var toks [5]string
	nTok := 0
	inTok := false
	tokStart := segStart
	pushTok := func(tok string) {
		if tok == "" {
			return
		}
		if nTok < 5 {
			toks[nTok] = tok
			nTok++
			return
		}
		toks[0] = toks[1]
		toks[1] = toks[2]
		toks[2] = toks[3]
		toks[3] = toks[4]
		toks[4] = tok
	}
	for i := segStart; i < start; i++ {
		b := low[i]
		if isASCIIWhitespace(b) {
			if inTok {
				pushTok(low[tokStart:i])
				inTok = false
			}
			continue
		}
		if !inTok {
			inTok = true
			tokStart = i
		}
	}
	if inTok {
		pushTok(low[tokStart:start])
	}
	localPendingNeg := hasUnresolvedEnglishNegation(low[segStart:start])
	clausePendingNeg := false
	if lastDelimPos >= 0 && low[lastDelimPos] == ',' {
		clausePendingNeg = hasUnconsumedNegationBeforePos(low, start)
	}
	return isENActionVerbNounUseSinglePass(low, start, end, lastDelimPos, &toks, nTok, localPendingNeg, clausePendingNeg)
}

func isENSinglePreTargetModifier(tok string) bool {
	if isENHyphenatedPreTargetModifier(tok) {
		return true
	}
	switch tok {
	case "the", "a", "an", "this", "that", "these", "those", "my", "our", "your",
		"attached", "existing", "old", "unused", "orphaned", "current", "target", "specified",
		"newly", "recently", "previously", "already", "just",
		"created", "deployed", "provisioned", "added", "allocated", "launched", "booted", "made":
		return true
	default:
		return false
	}
}

func isENOwnedFIPAdjective(tok string) bool {
	switch tok {
	case "associated", "assigned", "allocated", "attached", "bound", "public", "external", "elastic", "primary", "secondary":
		return true
	default:
		return false
	}
}

func isENRelationalParticiple(tok string) bool {
	switch tok {
	case "attached", "mounted", "connected", "bound", "linked", "assigned",
		"dedicated", "belonging", "associated", "located", "hosted", "running":
		return true
	default:
		return false
	}
}

func isENLifecycleParticiple(tok string) bool {
	switch tok {
	case "created", "made", "added", "deployed", "launched", "provisioned", "allocated", "booted":
		return true
	default:
		return false
	}
}

func isENSimpleTimeAdverb(tok string) bool {
	switch tok {
	case "yesterday", "today", "earlier", "recently", "previously", "already":
		return true
	default:
		return false
	}
}

func isENTimeUnitNoun(tok string) bool {
	switch tok {
	case "second", "seconds", "minute", "minutes", "hour", "hours",
		"day", "days", "week", "weeks", "month", "months", "year", "years":
		return true
	default:
		return false
	}
}

func isAllDigitsASCII(tok string) bool {
	if tok == "" {
		return false
	}
	for i := 0; i < len(tok); i++ {
		if tok[i] < '0' || tok[i] > '9' {
			return false
		}
	}
	return true
}

func isENPoliteOrTimeEndAdverb(tok string) bool {
	switch tok {
	case "please", "now", "immediately", "asap", "first", "thanks":
		return true
	default:
		return false
	}
}

func isENWorkloadCompatibleKind(kind string) bool {
	return kind == "" || kind == KindVirtualMachine || kind == KindPod
}

func skipImmediateTrailingPossessiveFast(s string, pos int, lastSingleClose int) int {
	if pos >= len(s) {
		return pos
	}
	rest := s[pos:]
	if len(rest) >= 2 && rest[0] == '\'' && (rest[1] == 's' || rest[1] == 'S') && isENPossessiveFollowByteOK(s, pos+2) {
		return pos + 2
	}
	if (strings.HasPrefix(rest, "’s") || strings.HasPrefix(rest, "’S")) && isENPossessiveFollowByteOK(s, pos+len("’s")) {
		return pos + len("’s")
	}
	if rest[0] == '\'' && isENPossessiveFollowByteOK(s, pos+1) && lastSingleClose < pos+1 {
		return pos + 1
	}
	if strings.HasPrefix(rest, "’") && isENPossessiveFollowByteOK(s, pos+len("’")) {
		return pos + len("’")
	}
	return pos
}

func newENClauseScanState(s string, tctx *TenantContext) *enClauseScanState {
	lastDbl, lastTick, lastCurlyDbl, lastCurlySgl, lastSingleClose := -1, -1, -1, -1, -1
	for i := 0; i < len(s); {
		r, w := utf8.DecodeRuneInString(s[i:])
		if w < 1 {
			w = 1
		}
		switch r {
		case '"':
			lastDbl = i
		case '`':
			lastTick = i
		case '”':
			lastCurlyDbl = i
		case '’':
			lastCurlySgl = i
		case '\'':
			if i+w >= len(s) || !isASCIIWordByte(s[i+w]) {
				lastSingleClose = i
			}
		}
		i += w
	}

	mask := make([]bool, len(s))
	var activeMaskQuote rune
	for i := 0; i < len(s); {
		r, w := utf8.DecodeRuneInString(s[i:])
		if w < 1 {
			w = 1
		}
		if activeMaskQuote != 0 {
			isClose := false
			if activeMaskQuote == '\'' && r == '\'' {
				nextIdx := i + w
				if nextIdx >= len(s) || !isASCIIWordByte(s[nextIdx]) {
					isClose = true
				}
			} else if (activeMaskQuote == '"' && r == '"') ||
				(activeMaskQuote == '`' && r == '`') ||
				(activeMaskQuote == '“' && r == '”') ||
				(activeMaskQuote == '‘' && r == '’') {
				isClose = true
			}
			i += w
			if isClose {
				activeMaskQuote = 0
				i = skipImmediateTrailingPossessiveFast(s, i, lastSingleClose)
			}
			continue
		}
		switch r {
		case '"':
			if lastDbl >= i+w {
				activeMaskQuote = r
			}
		case '`':
			if lastTick >= i+w {
				activeMaskQuote = r
			}
		case '“':
			if lastCurlyDbl >= i+w {
				activeMaskQuote = r
			}
		case '‘':
			if lastCurlySgl >= i+w {
				activeMaskQuote = r
			}
		case '\'':
			if i == 0 || !isASCIIWordByte(s[i-1]) {
				if lastSingleClose >= i+w {
					activeMaskQuote = '\''
				} else {
					for j := i; j < len(s); j++ {
						mask[j] = true
					}
					goto doneUnclosedMask
				}
			}
		}
		i += w
	}

doneUnclosedMask:
	topLevel := make([]bool, len(s)+1)
	lastBalErr := -1
	var stack []rune
	var activeQuote rune
	for i := 0; i < len(s); {
		r, w := utf8.DecodeRuneInString(s[i:])
		if w < 1 {
			w = 1
		}
		if activeQuote != 0 {
			isClose := false
			if activeQuote == '\'' && r == '\'' {
				nextIdx := i + w
				if nextIdx >= len(s) || !isASCIIWordByte(s[nextIdx]) {
					isClose = true
				}
			} else if (activeQuote == '"' && r == '"') ||
				(activeQuote == '`' && r == '`') ||
				(activeQuote == '“' && r == '”') ||
				(activeQuote == '‘' && r == '’') {
				isClose = true
			}
			i += w
			if isClose {
				activeQuote = 0
				after := skipImmediateTrailingPossessiveFast(s, i, lastSingleClose)
				if len(stack) == 0 {
					for k := i; k < after && k < len(s); k++ {
						topLevel[k] = true
					}
				}
				i = after
			}
			continue
		}
		isTopBefore := len(stack) == 0
		switch r {
		case '(', '[', '{', '（', '「', '『':
			if isTopBefore {
				for k := i; k < i+w && k < len(s); k++ {
					topLevel[k] = true
				}
			}
			stack = append(stack, r)
			i += w
		case ')', ']', '}', '）', '」', '』':
			if len(stack) == 0 {
				lastBalErr = i
				i += w
				continue
			}
			top := stack[len(stack)-1]
			if (top == '(' && r != ')') ||
				(top == '[' && r != ']') ||
				(top == '{' && r != '}') ||
				(top == '（' && r != '）') ||
				(top == '「' && r != '」') ||
				(top == '『' && r != '』') {
				lastBalErr = i
				stack = stack[:0]
				i += w
				continue
			}
			stack = stack[:len(stack)-1]
			after := skipImmediateTrailingPossessiveFast(s, i+w, lastSingleClose)
			if len(stack) == 0 {
				for k := i + w; k < after && k < len(s); k++ {
					topLevel[k] = true
				}
			}
			i = after
		case '"':
			if lastDbl >= i+w {
				if isTopBefore {
					for k := i; k < i+w && k < len(s); k++ {
						topLevel[k] = true
					}
				}
				activeQuote = '"'
			} else {
				lastBalErr = i
				stack = stack[:0]
			}
			i += w
		case '`':
			if lastTick >= i+w {
				if isTopBefore {
					for k := i; k < i+w && k < len(s); k++ {
						topLevel[k] = true
					}
				}
				activeQuote = '`'
			} else {
				lastBalErr = i
				stack = stack[:0]
			}
			i += w
		case '“':
			if lastCurlyDbl >= i+w {
				if isTopBefore {
					for k := i; k < i+w && k < len(s); k++ {
						topLevel[k] = true
					}
				}
				activeQuote = '“'
			} else {
				lastBalErr = i
				stack = stack[:0]
			}
			i += w
		case '‘':
			if lastCurlySgl >= i+w {
				if isTopBefore {
					for k := i; k < i+w && k < len(s); k++ {
						topLevel[k] = true
					}
				}
				activeQuote = '‘'
			} else {
				lastBalErr = i
				stack = stack[:0]
			}
			i += w
		case '”':
			lastBalErr = i
			stack = stack[:0]
			i += w
		case '’':
			if i == 0 || !isASCIIWordByte(s[i-1]) {
				lastBalErr = i
				stack = stack[:0]
			} else if isTopBefore {
				for k := i; k < i+w && k < len(s); k++ {
					topLevel[k] = true
				}
			}
			i += w
		case '\'':
			if i == 0 || !isASCIIWordByte(s[i-1]) {
				if lastSingleClose >= i+w {
					if isTopBefore {
						topLevel[i] = true
					}
					activeQuote = '\''
				} else {
					lastBalErr = i
					stack = stack[:0]
				}
			} else if isTopBefore {
				topLevel[i] = true
			}
			i += w
		default:
			if isTopBefore {
				for k := i; k < i+w && k < len(s); k++ {
					topLevel[k] = true
				}
			}
			i += w
		}
	}
	if len(stack) == 0 && activeQuote == 0 {
		topLevel[len(s)] = true
	} else {
		lastBalErr = len(s)
	}

	return &enClauseScanState{
		s:                 s,
		low:               strings.ToLower(s),
		tctx:              tctx,
		hasFIPOrLiteralIP: clauseMentionsFloatingIPOrLiteralIP(s),
		depths:            computeDelimiterDepths(s),
		unclosedQuote:     mask,
		topLevel:          topLevel,
		lastBalErr:        lastBalErr,
		lastSingleClose:   lastSingleClose,
	}
}

func (st *enClauseScanState) isBalancedFrom(pos int) bool {
	if pos >= len(st.s) {
		return true
	}
	if pos < 0 || pos >= len(st.topLevel) {
		return false
	}
	if strings.HasPrefix(st.s[pos:], "’") {
		return false
	}
	return st.topLevel[pos] && pos > st.lastBalErr
}

func scanBalancedBracketSpan(s string, openPos int, lastSingleClose int) (int, bool) {
	if openPos >= len(s) {
		return 0, false
	}
	var stack []rune
	var activeQuote rune
	for i := openPos; i < len(s); {
		r, w := utf8.DecodeRuneInString(s[i:])
		if w < 1 {
			w = 1
		}
		if activeQuote != 0 {
			isClose := false
			if activeQuote == '\'' && r == '\'' {
				nextIdx := i + w
				if nextIdx >= len(s) || !isASCIIWordByte(s[nextIdx]) {
					isClose = true
				}
			} else if (activeQuote == '"' && r == '"') ||
				(activeQuote == '`' && r == '`') ||
				(activeQuote == '“' && r == '”') ||
				(activeQuote == '‘' && r == '’') {
				isClose = true
			}
			i += w
			if isClose {
				activeQuote = 0
				i = skipImmediateTrailingPossessiveFast(s, i, lastSingleClose)
			}
			continue
		}
		switch r {
		case '(', '[', '{', '（', '「', '『':
			stack = append(stack, r)
		case ')', ']', '}', '）', '」', '』':
			if len(stack) == 0 {
				return 0, false
			}
			top := stack[len(stack)-1]
			if (top == '(' && r != ')') ||
				(top == '[' && r != ']') ||
				(top == '{' && r != '}') ||
				(top == '（' && r != '）') ||
				(top == '「' && r != '」') ||
				(top == '『' && r != '』') {
				return 0, false
			}
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				return i + w, true
			}
			i = skipImmediateTrailingPossessiveFast(s, i+w, lastSingleClose)
			continue
		case '"', '`', '“', '‘':
			activeQuote = r
		case '”':
			return 0, false
		case '’':
			if i == openPos || !isASCIIWordByte(s[i-1]) {
				return 0, false
			}
		case '\'':
			if i == openPos || !isASCIIWordByte(s[i-1]) {
				activeQuote = '\''
			}
		}
		i += w
	}
	return 0, false
}

func isBracketOpenByte(b byte) bool {
	return b == '(' || b == '[' || b == '{'
}

func isBracketOpenRuneAt(s string, pos int) (int, bool) {
	if pos >= len(s) {
		return 0, false
	}
	if isBracketOpenByte(s[pos]) {
		return pos, true
	}
	if s[pos] >= 0x80 {
		r, _ := utf8.DecodeRuneInString(s[pos:])
		if r == '（' || r == '「' || r == '『' {
			return pos, true
		}
	}
	return 0, false
}

func consumeENPreTargetModifiers(s string, pos int, allowFIPAdj bool, unclosedQuote []bool) int {
	cur := pos
	for {
		_, wLow, wStart, wEnd, ok := consumeENWordOrIdent(s, cur)
		if !ok {
			return cur
		}
		if hasImmediatePossessiveMark(s, wStart, wEnd) {
			return cur
		}
		if wLow == "spun" {
			_, w2Low, w2Start, w2End, ok2 := consumeENWordOrIdent(s, wEnd)
			if ok2 && w2Low == "up" && !hasImmediatePossessiveMark(s, w2Start, w2End) {
				cur = w2End
				continue
			}
			return cur
		}
		if isENSinglePreTargetModifier(wLow) || (allowFIPAdj && isENOwnedFIPAdjective(wLow)) {
			cur = wEnd
			continue
		}
		return cur
	}
}

func mergeENExplicitKindEcho(curKind string, curExp, curWork bool, nextKind string, nextExp, nextWork bool) (string, bool, bool, bool) {
	if curExp && nextExp {
		if curKind == nextKind {
			return curKind, true, false, true
		}
		return "", false, false, false
	}
	if curWork && nextExp {
		if nextKind == KindVirtualMachine || nextKind == KindPod {
			return nextKind, true, false, true
		}
		return "", false, false, false
	}
	if curExp && nextWork {
		if curKind == KindVirtualMachine || curKind == KindPod {
			return curKind, true, false, true
		}
		return "", false, false, false
	}
	if curWork && nextWork {
		return KindVirtualMachine, false, true, true
	}
	return "", false, false, false
}

func isStandaloneIPString(raw string) (string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return "", false
	}
	return addr.String(), true
}

func consumeENStandaloneIP(s string, pos int) (string, int, int, bool) {
	start := skipHorizWS(s, pos)
	if start >= len(s) {
		return "", 0, 0, false
	}
	end := start
	for end < len(s) {
		b := s[end]
		if (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F') || b == '.' || b == ':' {
			end++
			continue
		}
		break
	}
	if end <= start {
		return "", 0, 0, false
	}
	raw := s[start:end]
	trimmed := strings.TrimRight(raw, ".:")
	if trimmed == "" {
		return "", 0, 0, false
	}
	trimEnd := start + len(trimmed)
	if trimEnd < len(s) && (isASCIIWordByte(s[trimEnd]) || s[trimEnd] == '/' || s[trimEnd] == '-' || s[trimEnd] == '_') {
		return "", 0, 0, false
	}
	if trimEnd < len(s) && s[trimEnd] == ':' && trimEnd+1 < len(s) && !isASCIIWhitespace(s[trimEnd+1]) && s[trimEnd+1] != ')' && s[trimEnd+1] != ']' && s[trimEnd+1] != ',' && s[trimEnd+1] != ';' {
		return "", 0, 0, false
	}
	norm, ok := isStandaloneIPString(trimmed)
	if !ok {
		return "", 0, 0, false
	}
	return norm, start, trimEnd, true
}

func consumeENTimeAdverbialTail(s string, pos int) (int, bool) {
	_, w1, w1Start, w1End, ok1 := consumeENWordOrIdent(s, pos)
	if !ok1 {
		return 0, false
	}
	if isENSimpleTimeAdverb(w1) {
		if hasImmediatePossessiveMark(s, w1Start, w1End) {
			return 0, false
		}
		return w1End, true
	}
	if w1 == "last" || w1 == "this" || w1 == "past" {
		if hasImmediatePossessiveMark(s, w1Start, w1End) {
			return 0, false
		}
		_, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(s, w1End)
		if ok2 && isENTimeUnitNoun(w2) && !hasImmediatePossessiveMark(s, w2Start, w2End) {
			return w2End, true
		}
		return 0, false
	}
	if isAllDigitsASCII(w1) && !hasImmediatePossessiveMark(s, w1Start, w1End) {
		_, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(s, w1End)
		if ok2 && isENTimeUnitNoun(w2) && !hasImmediatePossessiveMark(s, w2Start, w2End) {
			_, w3, w3Start, w3End, ok3 := consumeENWordOrIdent(s, w2End)
			if ok3 && (w3 == "ago" || w3 == "earlier" || w3 == "back") && !hasImmediatePossessiveMark(s, w3Start, w3End) {
				return w3End, true
			}
		}
	}
	return 0, false
}

func isAllowedENDescriptiveRoleMod(w string) bool {
	switch w {
	case "primary", "secondary", "standby", "backup", "replica", "legacy", "old", "deprecated", "unused", "stale",
		"temp", "temporary", "test", "testing", "staging", "dev", "development", "prod", "production", "qa", "sandbox",
		"internal", "external", "public", "private", "frontend", "backend", "edge", "core", "main", "master",
		"worker", "compute", "database", "db", "web", "app", "application", "api", "cache", "queue", "batch",
		"analytics", "monitoring", "logging", "ingress", "egress", "bastion", "jump", "build", "ci",
		"high", "availability", "ha", "active", "passive":
		return true
	default:
		return false
	}
}

func isAllowedENDescriptiveRoleNoun(w string) bool {
	switch w {
	case "server", "servers", "node", "nodes", "host", "hosts", "machine", "machines", "box",
		"db", "database", "cache", "proxy", "gateway", "router", "worker", "workers",
		"service", "services", "app", "application", "api", "frontend", "backend",
		"replica", "standby", "primary", "secondary", "bastion", "jumpbox", "endpoint", "tier", "role", "unit":
		return true
	default:
		return false
	}
}

func isAllowedENDescriptiveEnvWord(w string) bool {
	switch w {
	case "prod", "production", "staging", "stage", "dev", "development", "test", "testing", "qa", "sandbox", "canary", "dr":
		return true
	default:
		return false
	}
}

func isAllowedENDescriptiveZoneOrRegionID(tok string, tctx *TenantContext) bool {
	if tok == "" || len(tok) > 24 || (tctx != nil && isContextKnownResourceName(tok, tctx)) {
		return false
	}
	if isAllDigitsASCII(tok) && len(tok) <= 4 {
		return true
	}
	if len(tok) == 1 && tok[0] >= 'a' && tok[0] <= 'z' {
		return true
	}
	if !strings.ContainsRune(tok, '-') {
		return false
	}
	parts := strings.Split(tok, "-")
	if len(parts) < 2 || len(parts) > 3 {
		return false
	}
	switch parts[0] {
	case "az", "zone", "rack", "dc", "us", "eu", "ap", "ca", "sa", "me", "af", "kr", "jp":
	default:
		return false
	}
	for _, p := range parts[1:] {
		if p == "" {
			return false
		}
		for i := 0; i < len(p); i++ {
			b := p[i]
			if !((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')) {
				return false
			}
		}
	}
	return true
}

func consumeENDescriptiveLocationPhrase(tokens []string, pos int, tctx *TenantContext) (int, bool) {
	if pos+1 >= len(tokens) {
		return pos, false
	}
	if tokens[pos] == "availability" && pos+2 < len(tokens) && tokens[pos+1] == "zone" && isAllowedENDescriptiveZoneOrRegionID(tokens[pos+2], tctx) {
		return pos + 3, true
	}
	switch tokens[pos] {
	case "az", "zone", "rack", "cluster", "datacenter", "dc", "tier", "region":
		if isAllowedENDescriptiveZoneOrRegionID(tokens[pos+1], tctx) {
			return pos + 2, true
		}
	case "env":
		if isAllowedENDescriptiveEnvWord(tokens[pos+1]) {
			return pos + 2, true
		}
	}
	if isAllowedENDescriptiveEnvWord(tokens[pos]) {
		switch tokens[pos+1] {
		case "environment", "env", "tier", "cluster", "zone":
			return pos + 2, true
		}
	}
	return pos, false
}

func consumeENDescriptiveLocationTailsToEnd(tokens []string, pos int, tctx *TenantContext) bool {
	cur := pos
	for cur < len(tokens) {
		switch tokens[cur] {
		case "in", "at", "on":
		default:
			return false
		}
		next, ok := consumeENDescriptiveLocationPhrase(tokens, cur+1, tctx)
		if !ok {
			return false
		}
		cur = next
	}
	return cur == len(tokens)
}

func unwrapNestedSafeParenCore(span string) (string, bool) {
	cur := strings.TrimSpace(span)
	if len(cur) < 2 {
		return "", false
	}
	if cur[0] == '(' && cur[len(cur)-1] == ')' {
		inner := strings.TrimSpace(cur[1 : len(cur)-1])
		if inner == "" {
			return "", false
		}
		if strings.HasPrefix(inner, "(") && strings.HasSuffix(inner, ")") {
			return strings.TrimSpace(inner[1 : len(inner)-1]), true
		}
		if strings.HasPrefix(inner, "（") && strings.HasSuffix(inner, "）") {
			return strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(inner, "（"), "）")), true
		}
		return inner, true
	}
	if cur[0] == '[' && cur[len(cur)-1] == ']' {
		inner := strings.TrimSpace(cur[1 : len(cur)-1])
		if strings.HasPrefix(inner, "(") && strings.HasSuffix(inner, ")") {
			return strings.TrimSpace(inner[1 : len(inner)-1]), true
		}
		return "", false
	}
	return "", false
}

func isSafeENDescriptiveParenthetical(st *enClauseScanState, openPos, closeEnd int) bool {
	if openPos < 0 || closeEnd > len(st.s) || closeEnd <= openPos+2 {
		return false
	}
	inner, okUnwrap := unwrapNestedSafeParenCore(st.s[openPos:closeEnd])
	if !okUnwrap || inner == "" {
		return false
	}
	if clauseMentionsFloatingIPOrLiteralIP(inner) ||
		isClauseNegatedOrProtective(inner, st.tctx) ||
		hasExplicitActionKeywordWithContext(inner, st.tctx) {
		return false
	}
	for i := 0; i < len(inner); i++ {
		b := inner[i]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == ' ' || b == '-') {
			return false
		}
	}
	tokens := strings.Fields(strings.ToLower(inner))
	if len(tokens) == 0 {
		return false
	}
	if st.tctx != nil {
		for _, tok := range tokens {
			if isContextKnownResourceName(tok, st.tctx) {
				return false
			}
		}
	}
	if locNext, okLoc := consumeENDescriptiveLocationPhrase(tokens, 0, st.tctx); okLoc {
		if consumeENDescriptiveLocationTailsToEnd(tokens, locNext, st.tctx) {
			return true
		}
	}
	for k := 0; k < len(tokens); k++ {
		if isAllowedENDescriptiveRoleNoun(tokens[k]) && consumeENDescriptiveLocationTailsToEnd(tokens, k+1, st.tctx) {
			return true
		}
		if !isAllowedENDescriptiveRoleMod(tokens[k]) {
			break
		}
	}
	return false
}

func areLeadingENBracketsSafe(st *enClauseScanState, clauseStart, matchStart int) bool {
	if clauseStart < 0 {
		clauseStart = 0
	}
	if matchStart > len(st.s) {
		matchStart = len(st.s)
	}
	for pos := clauseStart; pos < matchStart; {
		if pos < len(st.depths) && st.depths[pos] == 0 {
			if bPos, ok := isBracketOpenRuneAt(st.s, pos); ok {
				closeEnd, balanced := scanBalancedBracketSpan(st.s, bPos, st.lastSingleClose)
				if !balanced || !isSafeENDescriptiveParenthetical(st, bPos, closeEnd) {
					return false
				}
				pos = closeEnd
				continue
			}
		}
		_, rw := utf8.DecodeRuneInString(st.s[pos:])
		if rw < 1 {
			rw = 1
		}
		pos += rw
	}
	return true
}

func isKnownCtxNetworkOrTenantIdent(tok string, tctx *TenantContext) bool {
	if tctx == nil || tok == "" {
		return false
	}
	if strings.EqualFold(tctx.TenantID, tok) {
		return true
	}
	if findSubnetContext(tctx, tok) != nil || findVPCContext(tctx, tok) != nil {
		return true
	}
	return false
}

func consumeENLocationTailUnit(st *enClauseScanState, pos, endPos int) (int, bool) {
	s := st.s
	_, prep, prepStart, prepEnd, okPrep := consumeENWordOrIdent(s, pos)
	if !okPrep || prepEnd > endPos || hasImmediatePossessiveMark(s, prepStart, prepEnd) {
		return 0, false
	}
	switch prep {
	case "in", "on", "at", "within", "under", "from":
	default:
		return 0, false
	}
	cur := prepEnd
	_, w1, w1Start, w1End, ok1 := consumeENWordOrIdent(s, cur)
	if !ok1 || w1End > endPos || hasImmediatePossessiveMark(s, w1Start, w1End) {
		return 0, false
	}
	hasDet := false
	if w1 == "the" || w1 == "this" {
		hasDet = true
		cur = w1End
		_, w1, w1Start, w1End, ok1 = consumeENWordOrIdent(s, cur)
		if !ok1 || w1End > endPos || hasImmediatePossessiveMark(s, w1Start, w1End) {
			return 0, false
		}
	}
	if w1 == "subnet" || w1 == "vpc" {
		afterKind, _ := consumeENNamingPrefix(s, w1End, true, st.unclosedQuote)
		id, idStart, idEnd, idQuoted, hardFail, okID := consumeENTargetIdentifier(s, afterKind)
		if hardFail || !okID || idEnd > endPos || isStandaloneIPOrPrefix(id) {
			return 0, false
		}
		if _, hasPoss := consumeENPossessiveSuffix(s, idStart, idEnd, idQuoted, st.unclosedQuote); hasPoss {
			return 0, false
		}
		return idEnd, true
	}
	if w1 == "availability" {
		_, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(s, w1End)
		if ok2 && w2End <= endPos && w2 == "zone" && !hasImmediatePossessiveMark(s, w2Start, w2End) {
			_, w3, w3Start, w3End, ok3 := consumeENWordOrIdent(s, w2End)
			if ok3 && w3End <= endPos && isAllowedENDescriptiveZoneOrRegionID(w3, st.tctx) && !hasImmediatePossessiveMark(s, w3Start, w3End) {
				return w3End, true
			}
		}
	}
	switch w1 {
	case "az", "zone", "rack", "cluster", "datacenter", "dc", "tier", "region":
		_, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(s, w1End)
		if ok2 && w2End <= endPos && isAllowedENDescriptiveZoneOrRegionID(w2, st.tctx) && !hasImmediatePossessiveMark(s, w2Start, w2End) {
			return w2End, true
		}
	case "env":
		_, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(s, w1End)
		if ok2 && w2End <= endPos && isAllowedENDescriptiveEnvWord(w2) && !hasImmediatePossessiveMark(s, w2Start, w2End) {
			return w2End, true
		}
	}
	if isAllowedENDescriptiveEnvWord(w1) {
		_, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(s, w1End)
		if ok2 && w2End <= endPos && !hasImmediatePossessiveMark(s, w2Start, w2End) {
			switch w2 {
			case "environment", "env", "tier", "cluster", "zone":
				return w2End, true
			}
		}
		return w1End, true
	}
	if !hasDet && isKnownCtxNetworkOrTenantIdent(w1, st.tctx) {
		return w1End, true
	}
	return 0, false
}

func consumeENLifecycleOrTimeTailUnit(st *enClauseScanState, pos, endPos int) (int, bool) {
	s := st.s
	_, w1, w1Start, w1End, ok1 := consumeENWordOrIdent(s, pos)
	if !ok1 || w1End > endPos || hasImmediatePossessiveMark(s, w1Start, w1End) {
		return 0, false
	}
	partEnd := 0
	if isENLifecycleParticiple(w1) {
		partEnd = w1End
	} else if w1 == "spun" {
		_, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(s, w1End)
		if ok2 && w2End <= endPos && w2 == "up" && !hasImmediatePossessiveMark(s, w2Start, w2End) {
			partEnd = w2End
		}
	}
	if partEnd > 0 {
		if advEnd, okAdv := consumeENTimeAdverbialTail(s, partEnd); okAdv && advEnd <= endPos {
			return advEnd, true
		}
		return partEnd, true
	}
	if advEnd, okAdv := consumeENTimeAdverbialTail(s, pos); okAdv && advEnd <= endPos {
		return advEnd, true
	}
	return 0, false
}

func consumeENPoliteEndAdverbUnit(st *enClauseScanState, pos, endPos int, afterComma bool) (int, bool) {
	_ = afterComma
	s := st.s
	_, w1, w1Start, w1End, ok1 := consumeENWordOrIdent(s, pos)
	if !ok1 || w1End > endPos || hasImmediatePossessiveMark(s, w1Start, w1End) {
		return 0, false
	}
	if isENPoliteOrTimeEndAdverb(w1) {
		return w1End, true
	}
	if w1 == "right" || w1 == "thank" {
		_, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(s, w1End)
		if ok2 && w2End <= endPos && !hasImmediatePossessiveMark(s, w2Start, w2End) &&
			((w1 == "right" && w2 == "away") || (w1 == "thank" && w2 == "you")) {
			return w2End, true
		}
	}
	return 0, false
}

func consumeENAttachmentTailUnit(st *enClauseScanState, pos, endPos int) (int, bool) {
	s := st.s
	_, w1, w1Start, w1End, ok1 := consumeENWordOrIdent(s, pos)
	if !ok1 || w1End > endPos || hasImmediatePossessiveMark(s, w1Start, w1End) {
		return 0, false
	}
	cur := 0
	allowRelPart := false
	if w1 == "with" {
		cur = w1End
		allowRelPart = true
		_, dLow, dStart, dEnd, okD := consumeENWordOrIdent(s, cur)
		if okD && dEnd <= endPos && (dLow == "the" || dLow == "an" || dLow == "a") && !hasImmediatePossessiveMark(s, dStart, dEnd) {
			cur = dEnd
		}
	} else if w1 == "that" || w1 == "which" {
		_, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(s, w1End)
		if !ok2 || w2End > endPos || (w2 != "has" && w2 != "have" && w2 != "had") || hasImmediatePossessiveMark(s, w2Start, w2End) {
			return 0, false
		}
		cur = w2End
		allowRelPart = true
		_, dLow, dStart, dEnd, okD := consumeENWordOrIdent(s, cur)
		if okD && dEnd <= endPos && (dLow == "the" || dLow == "an" || dLow == "a") && !hasImmediatePossessiveMark(s, dStart, dEnd) {
			cur = dEnd
		}
	} else if isENRelationalParticiple(w1) {
		_, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(s, w1End)
		if !ok2 || w2End > endPos || hasImmediatePossessiveMark(s, w2Start, w2End) {
			return 0, false
		}
		switch w2 {
		case "to", "on", "in", "at", "with":
		default:
			return 0, false
		}
		cur = w2End
		_, dLow, dStart, dEnd, okD := consumeENWordOrIdent(s, cur)
		if okD && dEnd <= endPos && (dLow == "the" || dLow == "this") && !hasImmediatePossessiveMark(s, dStart, dEnd) {
			cur = dEnd
		}
	} else {
		return 0, false
	}
	if allowRelPart {
		_, pLow, pStart, pEnd, okP := consumeENWordOrIdent(s, cur)
		if okP && pEnd <= endPos && isENRelationalParticiple(pLow) && !hasImmediatePossessiveMark(s, pStart, pEnd) {
			cur = pEnd
		}
	}
	k, ek, ew, _, kEnd, kPoss, _, kOK := consumeENKindNoun(s, cur, st.unclosedQuote)
	if !kOK || (!ek && !ew) || kPoss || k == KindFloatingIP || kEnd > endPos {
		return 0, false
	}
	afterKind, _ := consumeENNamingPrefix(s, kEnd, true, st.unclosedQuote)
	id, idStart, idEnd, idQuoted, hardFail, okID := consumeENTargetIdentifier(s, afterKind)
	if hardFail || !okID || idEnd > endPos || isStandaloneIPOrPrefix(id) {
		return 0, false
	}
	if _, hasPoss := consumeENPossessiveSuffix(s, idStart, idEnd, idQuoted, st.unclosedQuote); hasPoss {
		return 0, false
	}
	return idEnd, true
}

func consumeENReasonOrSymptomTailUnit(st *enClauseScanState, pos, endPos int) (int, bool) {
	s := st.s
	_, w1, w1Start, w1End, ok1 := consumeENWordOrIdent(s, pos)
	if !ok1 || w1End > endPos || hasImmediatePossessiveMark(s, w1Start, w1End) {
		return 0, false
	}
	switch w1 {
	case "on", "per", "at", "by":
		cur := w1End
		_, nextLow, nextStart, nextEnd, okN := consumeENWordOrIdent(s, cur)
		if !okN || nextEnd > endPos {
			return 0, false
		}
		if (nextLow == "the" || nextLow == "an" || nextLow == "a") && !hasImmediatePossessiveMark(s, nextStart, nextEnd) {
			cur = nextEnd
			_, nextLow, nextStart, nextEnd, okN = consumeENWordOrIdent(s, cur)
			if !okN || nextEnd > endPos {
				return 0, false
			}
		}
		if nextLow == "request" && !hasImmediatePossessiveMark(s, nextStart, nextEnd) {
			return nextEnd, true
		}
		if possEnd, hasPoss := consumeENPossessiveSuffix(s, nextStart, nextEnd, false, st.unclosedQuote); hasPoss && possEnd <= endPos {
			if _, ek, ew := parseKindNoun(nextLow); !ek && !ew &&
				nextLow != "owner" &&
				!isCompoundIdentifier(nextLow) &&
				(st.tctx == nil || !isContextKnownResourceName(nextLow, st.tctx)) {
				_, reqLow, reqStart, reqEnd, okReq := consumeENWordOrIdent(s, possEnd)
				if okReq && reqEnd <= endPos && reqLow == "request" && !hasImmediatePossessiveMark(s, reqStart, reqEnd) {
					return reqEnd, true
				}
			}
		}
		return 0, false
	case "for":
		_, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(s, w1End)
		if !ok2 || w2End > endPos || (w2 != "the" && w2 != "this") || hasImmediatePossessiveMark(s, w2Start, w2End) {
			return 0, false
		}
		_, w3, w3Start, w3End, ok3 := consumeENWordOrIdent(s, w2End)
		if !ok3 || w3End > endPos || hasImmediatePossessiveMark(s, w3Start, w3End) {
			return 0, false
		}
		switch w3 {
		case "release", "issue", "incident", "outage", "maintenance", "migration", "cleanup":
			return w3End, true
		}
		return 0, false
	case "after", "before", "during", "following", "due", "because":
		cur := w1End
		if w1 == "due" {
			_, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(s, cur)
			if !ok2 || w2End > endPos || w2 != "to" || hasImmediatePossessiveMark(s, w2Start, w2End) {
				return 0, false
			}
			cur = w2End
		} else if w1 == "because" {
			_, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(s, cur)
			if !ok2 || w2End > endPos || w2 != "of" || hasImmediatePossessiveMark(s, w2Start, w2End) {
				return 0, false
			}
			cur = w2End
		}
		_, tok, tokStart, tokEnd, okT := consumeENWordOrIdent(s, cur)
		if !okT || tokEnd > endPos || hasImmediatePossessiveMark(s, tokStart, tokEnd) {
			return 0, false
		}
		if tok == "a" || tok == "an" || tok == "the" || tok == "this" {
			cur = tokEnd
			_, tok, tokStart, tokEnd, okT = consumeENWordOrIdent(s, cur)
			if !okT || tokEnd > endPos || hasImmediatePossessiveMark(s, tokStart, tokEnd) {
				return 0, false
			}
		}
		switch tok {
		case "network", "boot", "system", "service", "node":
			cur = tokEnd
			_, tok, tokStart, tokEnd, okT = consumeENWordOrIdent(s, cur)
			if !okT || tokEnd > endPos || hasImmediatePossessiveMark(s, tokStart, tokEnd) {
				return 0, false
			}
		}
		switch tok {
		case "issue", "failure", "outage", "incident", "crash":
			return tokEnd, true
		}
		return 0, false
	case "with":
		_, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(s, w1End)
		if !ok2 || w2End > endPos || w2 != "no" || hasImmediatePossessiveMark(s, w2Start, w2End) {
			return 0, false
		}
		_, w3, w3Start, w3End, ok3 := consumeENWordOrIdent(s, w2End)
		if !ok3 || w3End > endPos || (w3 != "issue" && w3 != "issues") || hasImmediatePossessiveMark(s, w3Start, w3End) {
			return 0, false
		}
		return w3End, true
	case "that", "which":
		cur := w1End
		_, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(s, cur)
		if !ok2 || w2End > endPos || hasImmediatePossessiveMark(s, w2Start, w2End) {
			return 0, false
		}
		if w2 == "can" || w2 == "may" || w2 == "might" {
			cur = w2End
			_, w2, w2Start, w2End, ok2 = consumeENWordOrIdent(s, cur)
			if !ok2 || w2End > endPos || hasImmediatePossessiveMark(s, w2Start, w2End) {
				return 0, false
			}
		}
		switch w2 {
		case "drop", "drops", "dropped", "dropping":
			_, w3, w3Start, w3End, ok3 := consumeENWordOrIdent(s, w2End)
			if ok3 && w3End <= endPos && w3 == "packets" && !hasImmediatePossessiveMark(s, w3Start, w3End) {
				return w3End, true
			}
		}
		return 0, false
	default:
		return 0, false
	}
}

func consumeENPostParenDescriptiveKindOrTag(
	st *enClauseScanState,
	pos, endPos int,
	curKind string,
	curExp, curWork bool,
) (int, string, bool, bool, bool) {
	s := st.s
	cur := skipHorizWS(s, pos)
	if cur >= endPos {
		return pos, curKind, curExp, curWork, false
	}
	if s[cur] == '"' {
		closeIdx := strings.IndexByte(s[cur+1:endPos], '"')
		if closeIdx > 0 {
			closeEnd := cur + 1 + closeIdx + 1
			inner := strings.TrimSpace(s[cur+1 : cur+1+closeIdx])
			lowInner := strings.ToLower(inner)
			if isValidENTargetInnerIdent(lowInner) &&
				!isDisallowedDeleteTargetToken(lowInner) &&
				!clauseMentionsFloatingIPOrLiteralIP(inner) &&
				!isClauseNegatedOrProtective(inner, st.tctx) &&
				!hasExplicitActionKeywordWithContext(inner, st.tctx) &&
				(st.tctx == nil || !isContextKnownResourceName(lowInner, st.tctx)) {
				if _, hasPoss := consumeENPossessiveSuffix(s, cur, closeEnd, true, st.unclosedQuote); hasPoss {
					return pos, curKind, curExp, curWork, false
				}
				if hasLeadingPossessiveSuffix(s, skipHorizWS(s, closeEnd), false) {
					return pos, curKind, curExp, curWork, false
				}
				return closeEnd, curKind, curExp, curWork, true
			}
		}
		return pos, curKind, curExp, curWork, false
	}
	scan := cur
	for {
		if k, ek, ew, _, kEnd, kPoss, _, kOK := consumeENKindNoun(s, scan, st.unclosedQuote); kOK && kEnd <= endPos {
			if kPoss || k == KindFloatingIP {
				return pos, curKind, curExp, curWork, false
			}
			if hasLeadingPossessiveSuffix(s, skipHorizWS(s, kEnd), kEnd > 0 && (s[kEnd-1] == 's' || s[kEnd-1] == 'S')) {
				return pos, curKind, curExp, curWork, false
			}
			if curExp || curWork {
				mk, mek, mew, okMerge := mergeENExplicitKindEcho(curKind, curExp, curWork, k, ek, ew)
				if !okMerge {
					return pos, curKind, curExp, curWork, false
				}
				return kEnd, mk, mek, mew, true
			}
			return kEnd, k, ek, ew, true
		}
		_, wLow, wStart, wEnd, okW := consumeENWordOrIdent(s, scan)
		if !okW || wEnd > endPos || hasImmediatePossessiveMark(s, wStart, wEnd) {
			return pos, curKind, curExp, curWork, false
		}
		if isAllowedENDescriptiveRoleMod(wLow) {
			scan = wEnd
			continue
		}
		return pos, curKind, curExp, curWork, false
	}
}

func isSafeENIndependentProtectiveBracket(st *enClauseScanState, openPos, closeEnd int) bool {
	if st.hasFIPOrLiteralIP || openPos < 0 || closeEnd > len(st.s) || closeEnd <= openPos+2 {
		return false
	}
	if st.s[openPos] != '[' || st.s[closeEnd-1] != ']' {
		return false
	}
	inner := strings.TrimSpace(st.s[openPos+1 : closeEnd-1])
	if inner == "" || !isClauseNegatedOrProtective(inner, st.tctx) {
		return false
	}
	outer := st.s[:openPos] + " " + st.s[closeEnd:]
	return isIndependentResolvedProtectiveSegment(inner, summarizeOuterClauseRefs(outer, st.tctx), st.tctx)
}

func consumeENConfirmedPostTargetTailToClauseEnd(
	st *enClauseScanState,
	lastTokStart int,
	headEnd int,
	lastQuoted bool,
	endPos int,
	curKind string,
	curExp, curWork bool,
) (enTailStatus, int, int, [][2]int, string, bool, bool, bool) {
	s := st.s
	if possEnd, ok := consumeENPossessiveSuffix(s, lastTokStart, headEnd, lastQuoted, st.unclosedQuote); ok {
		return enTailPossessive, possEnd, headEnd, nil, curKind, curExp, curWork, false
	}
	wsAfterHead := skipHorizWS(s, headEnd)
	if wsAfterHead > headEnd && wsAfterHead < endPos {
		endsWithS := headEnd > lastTokStart && (s[headEnd-1] == 's' || s[headEnd-1] == 'S')
		if hasLeadingPossessiveSuffix(s, wsAfterHead, endsWithS) {
			return enTailAmbiguousFailClosed, 0, headEnd, nil, curKind, curExp, curWork, false
		}
	}
	pos := headEnd
	phraseEnd := headEnd
	var leadingParens [][2]int
	for {
		wsPos := skipHorizWS(s, pos)
		if wsPos >= endPos {
			return enTailConfirmedEnd, 0, phraseEnd, leadingParens, curKind, curExp, curWork, st.isBalancedFrom(wsPos)
		}
		bPos, isBracket := isBracketOpenRuneAt(s, wsPos)
		if !isBracket {
			break
		}
		closeEnd, ok := scanBalancedBracketSpan(s, bPos, st.lastSingleClose)
		if !ok || closeEnd > endPos {
			return enTailAmbiguousFailClosed, 0, phraseEnd, leadingParens, curKind, curExp, curWork, false
		}
		leadingParens = append(leadingParens, [2]int{bPos, closeEnd})
		if possEnd, hasPoss := consumeENPossessiveSuffix(s, bPos, closeEnd, false, st.unclosedQuote); hasPoss {
			return enTailPossessive, possEnd, closeEnd, leadingParens, curKind, curExp, curWork, false
		}
		wsAfterClose := skipHorizWS(s, closeEnd)
		if wsAfterClose > closeEnd && wsAfterClose < endPos && hasLeadingPossessiveSuffix(s, wsAfterClose, false) {
			return enTailAmbiguousFailClosed, 0, phraseEnd, leadingParens, curKind, curExp, curWork, false
		}
		if !isSafeENDescriptiveParenthetical(st, bPos, closeEnd) {
			if isSafeENIndependentProtectiveBracket(st, bPos, closeEnd) {
				leadingParens = leadingParens[:len(leadingParens)-1]
				break
			}
			return enTailAmbiguousFailClosed, 0, phraseEnd, leadingParens, curKind, curExp, curWork, false
		}
		phraseEnd = closeEnd
		pos = closeEnd
	}

	if len(leadingParens) > 0 {
		if nextPos, nk, nek, newWork, okEcho := consumeENPostParenDescriptiveKindOrTag(st, pos, endPos, curKind, curExp, curWork); okEcho {
			curKind, curExp, curWork = nk, nek, newWork
			pos = nextPos
		}
	}

	for {
		cur := skipHorizWS(s, pos)
		if cur >= endPos {
			return enTailConfirmedEnd, 0, phraseEnd, leadingParens, curKind, curExp, curWork, st.isBalancedFrom(cur)
		}
		if !st.isBalancedFrom(cur) {
			return enTailAmbiguousFailClosed, 0, phraseEnd, leadingParens, curKind, curExp, curWork, false
		}
		if bPos, isBracket := isBracketOpenRuneAt(s, cur); isBracket {
			closeEnd, ok := scanBalancedBracketSpan(s, bPos, st.lastSingleClose)
			if !ok || closeEnd > endPos {
				return enTailAmbiguousFailClosed, 0, phraseEnd, leadingParens, curKind, curExp, curWork, false
			}
			if _, hasPoss := consumeENPossessiveSuffix(s, bPos, closeEnd, false, st.unclosedQuote); hasPoss {
				return enTailPossessive, 0, phraseEnd, leadingParens, curKind, curExp, curWork, false
			}
			if !isSafeENDescriptiveParenthetical(st, bPos, closeEnd) && !isSafeENIndependentProtectiveBracket(st, bPos, closeEnd) {
				return enTailAmbiguousFailClosed, 0, phraseEnd, leadingParens, curKind, curExp, curWork, false
			}
			pos = closeEnd
			continue
		}
		switch s[cur] {
		case '.', '!', '?', ';':
			p := cur
			for p < endPos {
				p = skipHorizWS(s, p)
				if p >= endPos {
					break
				}
				if s[p] == '.' || s[p] == '!' || s[p] == '?' || s[p] == ';' {
					p++
					continue
				}
				return enTailAmbiguousFailClosed, 0, phraseEnd, leadingParens, curKind, curExp, curWork, false
			}
			return enTailConfirmedEnd, 0, phraseEnd, leadingParens, curKind, curExp, curWork, st.isBalancedFrom(endPos)
		case ',':
			afterComma := skipHorizWS(s, cur+1)
			if afterComma >= endPos {
				return enTailConfirmedEnd, 0, phraseEnd, leadingParens, curKind, curExp, curWork, st.isBalancedFrom(endPos)
			}
			if nextP, okPol := consumeENPoliteEndAdverbUnit(st, afterComma, endPos, true); okPol {
				pos = nextP
				continue
			}
			if nextR, okReas := consumeENReasonOrSymptomTailUnit(st, afterComma, endPos); okReas {
				pos = nextR
				continue
			}
			if s[afterComma] == '.' || s[afterComma] == '!' || s[afterComma] == '?' || s[afterComma] == ';' {
				pos = afterComma
				continue
			}
			return enTailAmbiguousFailClosed, 0, phraseEnd, leadingParens, curKind, curExp, curWork, false
		}
		if next, ok := consumeENLocationTailUnit(st, cur, endPos); ok && next > cur {
			pos = next
			continue
		}
		if next, ok := consumeENLifecycleOrTimeTailUnit(st, cur, endPos); ok && next > cur {
			pos = next
			continue
		}
		if next, ok := consumeENAttachmentTailUnit(st, cur, endPos); ok && next > cur {
			pos = next
			continue
		}
		if next, ok := consumeENReasonOrSymptomTailUnit(st, cur, endPos); ok && next > cur {
			pos = next
			continue
		}
		if next, ok := consumeENPoliteEndAdverbUnit(st, cur, endPos, false); ok && next > cur {
			pos = next
			continue
		}
		return enTailAmbiguousFailClosed, 0, phraseEnd, leadingParens, curKind, curExp, curWork, false
	}
}

func resolveENTargetAndTail(
	st *enClauseScanState,
	clauseStart int,
	spanStart int,
	targetPhraseStart int,
	id string,
	idStart int,
	idEnd int,
	idQuoted bool,
	kind string,
	expKind bool,
	expWork bool,
) (enBoundDeleteMatch, int, bool) {
	if !areLeadingENBracketsSafe(st, clauseStart, spanStart) {
		return enBoundDeleteMatch{}, 0, true
	}
	endPos := advanceToClauseEnd(st.s, idEnd, st.depths)
	status, possEnd, phraseEnd, leadingParens, effKind, effExp, effWork, balOK := consumeENConfirmedPostTargetTailToClauseEnd(
		st,
		idStart,
		idEnd,
		idQuoted,
		endPos,
		kind,
		expKind,
		expWork,
	)
	switch status {
	case enTailConfirmedEnd:
		if !balOK || st.hasFIPOrLiteralIP || effKind == KindFloatingIP || isStandaloneIPOrPrefix(id) {
			return enBoundDeleteMatch{}, 0, true
		}
		if hasENPossessiveOnOrRightAfterMatch(st.s, idStart, idEnd, idEnd) {
			return enBoundDeleteMatch{}, 0, true
		}
		return enBoundDeleteMatch{
			SpanStart:         spanStart,
			SpanEnd:           phraseEnd,
			TargetPhraseStart: targetPhraseStart,
			TargetPhraseEnd:   phraseEnd,
			Target:            id,
			Kind:              effKind,
			ExplicitKind:      effExp,
			ExplicitWorkload:  effWork,
		}, phraseEnd, false
	case enTailPossessive:
		if possEnd > 0 && isENWorkloadCompatibleKind(kind) && !isStandaloneIPOrPrefix(id) {
			if match, ok := resolveENPossessiveFIPCandidate(st, spanStart, targetPhraseStart, possEnd, endPos, id, kind, expKind, expWork, leadingParens); ok {
				return match, match.SpanEnd, false
			}
		}
		return enBoundDeleteMatch{}, 0, true
	default:
		return enBoundDeleteMatch{}, 0, true
	}
}

func parseENPostVerbTarget(
	st *enClauseScanState,
	clauseStart int,
	spanStart int,
	verbEnd int,
	presetKind string,
	presetExpKind bool,
	presetExpWork bool,
	hasPresetKind bool,
) (enBoundDeleteMatch, int, bool) {
	if hasPresetKind && presetKind == KindFloatingIP {
		return enBoundDeleteMatch{}, 0, true
	}
	s := st.s
	targetPhraseStart := verbEnd
	if hasPresetKind {
		targetPhraseStart = spanStart
	}
	cur := consumeENPreTargetModifiers(s, verbEnd, false, st.unclosedQuote)
	if hasPresetKind {
		cur, _ = consumeENNamingPrefix(s, cur, false, st.unclosedQuote)
		id, idStart, idEnd, idQuoted, hardFail, okID := consumeENTargetIdentifier(s, cur)
		if hardFail || !okID {
			return enBoundDeleteMatch{}, 0, true
		}
		lastStart, headEnd, lastQuoted := idStart, idEnd, idQuoted
		if _, hasPoss := consumeENPossessiveSuffix(s, idStart, idEnd, idQuoted, st.unclosedQuote); !hasPoss {
			if ek, ekExp, ekWork, echoStart, echoEnd, _, _, echoOK := consumeENKindNoun(s, headEnd, st.unclosedQuote); echoOK {
				mk, mek, mew, okMerge := mergeENExplicitKindEcho(presetKind, presetExpKind, presetExpWork, ek, ekExp, ekWork)
				if !okMerge {
					return enBoundDeleteMatch{}, 0, true
				}
				presetKind, presetExpKind, presetExpWork = mk, mek, mew
				lastStart, headEnd, lastQuoted = echoStart, echoEnd, false
			}
		}
		return resolveENTargetAndTail(st, clauseStart, spanStart, targetPhraseStart, id, lastStart, headEnd, lastQuoted, presetKind, presetExpKind, presetExpWork)
	}
	if k, ek, ew, _, kEnd, kPoss, _, kOK := consumeENKindNoun(s, cur, st.unclosedQuote); kOK {
		if kPoss {
			return enBoundDeleteMatch{}, 0, true
		}
		if k == KindFloatingIP {
			if !areLeadingENBracketsSafe(st, clauseStart, spanStart) {
				return enBoundDeleteMatch{}, 0, true
			}
			endPos := advanceToClauseEnd(st.s, kEnd, st.depths)
			match, nextPos, okFIP := parseENFloatingIPHeadAfterKind(st, spanStart, targetPhraseStart, kEnd, endPos)
			if !okFIP {
				return enBoundDeleteMatch{}, 0, true
			}
			return match, nextPos, false
		}
		afterKind, _ := consumeENNamingPrefix(s, kEnd, true, st.unclosedQuote)
		id, idStart, idEnd, idQuoted, hardFail, okID := consumeENTargetIdentifier(s, afterKind)
		if hardFail || !okID {
			return enBoundDeleteMatch{}, 0, true
		}
		lastStart, headEnd, lastQuoted := idStart, idEnd, idQuoted
		if _, hasPoss := consumeENPossessiveSuffix(s, idStart, idEnd, idQuoted, st.unclosedQuote); !hasPoss {
			if ek2, ek2Exp, ek2Work, echoStart, echoEnd, _, _, echoOK := consumeENKindNoun(s, headEnd, st.unclosedQuote); echoOK {
				mk, mek, mew, okMerge := mergeENExplicitKindEcho(k, ek, ew, ek2, ek2Exp, ek2Work)
				if !okMerge {
					return enBoundDeleteMatch{}, 0, true
				}
				k, ek, ew = mk, mek, mew
				lastStart, headEnd, lastQuoted = echoStart, echoEnd, false
			}
		}
		return resolveENTargetAndTail(st, clauseStart, spanStart, targetPhraseStart, id, lastStart, headEnd, lastQuoted, k, ek, ew)
	}
	if ipAddr, _, ipEnd, okIP := consumeENStandaloneIP(s, cur); okIP {
		if !areLeadingENBracketsSafe(st, clauseStart, spanStart) {
			return enBoundDeleteMatch{}, 0, true
		}
		k, _, _, _, kEnd, kPoss, _, kOK := consumeENKindNoun(s, ipEnd, st.unclosedQuote)
		if !kOK || k != KindFloatingIP || kPoss {
			return enBoundDeleteMatch{}, 0, true
		}
		endPos := advanceToClauseEnd(st.s, kEnd, st.depths)
		match, nextPos, okFIP := parseENLiteralIPFIPHeadAfterIPAndKind(st, spanStart, targetPhraseStart, ipAddr, kEnd, endPos)
		if !okFIP {
			return enBoundDeleteMatch{}, 0, true
		}
		return match, nextPos, false
	}
	cur, _ = consumeENNamingPrefix(s, cur, false, st.unclosedQuote)
	id, idStart, idEnd, idQuoted, hardFail, okID := consumeENTargetIdentifier(s, cur)
	if hardFail || !okID {
		return enBoundDeleteMatch{}, 0, true
	}
	kind := ""
	expKind := false
	expWork := false
	lastStart, headEnd, lastQuoted := idStart, idEnd, idQuoted
	if _, hasPoss := consumeENPossessiveSuffix(s, idStart, idEnd, idQuoted, st.unclosedQuote); !hasPoss {
		if pk, pek, pew, pkStart, pkEnd, _, _, pkOK := consumeENKindNoun(s, idEnd, st.unclosedQuote); pkOK {
			kind = pk
			expKind = pek
			expWork = pew
			lastStart, headEnd, lastQuoted = pkStart, pkEnd, false
		}
	}
	return resolveENTargetAndTail(st, clauseStart, spanStart, targetPhraseStart, id, lastStart, headEnd, lastQuoted, kind, expKind, expWork)
}

func advanceToClauseEnd(s string, pos int, depths []int) int {
	for i := pos; i < len(s); i++ {
		if i < len(depths) && depths[i] > 0 {
			continue
		}
		if s[i] == ';' || s[i] == '\n' {
			return i
		}
		if s[i] == '.' && (i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t') {
			return i
		}
	}
	return len(s)
}

func scanENOuterWrappedDeleteClause(st *enClauseScanState, openPos, endPos int) ([]enBoundDeleteMatch, bool, bool) {
	s := st.s
	if openPos >= endPos {
		return nil, false, false
	}
	openB := s[openPos]
	closeEnd := 0
	switch openB {
	case '(':
		ce, ok := scanBalancedBracketSpan(s, openPos, st.lastSingleClose)
		if !ok || ce > endPos {
			return nil, true, true
		}
		closeEnd = ce
	case '"':
		if st.lastBalErr >= openPos {
			return nil, true, true
		}
		idx := strings.IndexByte(s[openPos+1:endPos], '"')
		if idx < 0 {
			return nil, true, true
		}
		closeEnd = openPos + 1 + idx + 1
	default:
		return nil, false, false
	}
	inner := strings.TrimSpace(s[openPos+1 : closeEnd-1])
	if inner == "" || !hasActionableDeleteVerb(inner, st.tctx) {
		return nil, false, false
	}
	if hasENPossessiveOnOrRightAfterMatch(s, openPos, closeEnd, closeEnd) {
		return nil, true, true
	}
	status, _, _, _, _, _, _, balOK := consumeENConfirmedPostTargetTailToClauseEnd(st, openPos, closeEnd, openB == '"', endPos, "", false, false)
	if status != enTailConfirmedEnd || !balOK {
		afterClose := skipHorizWS(s, closeEnd)
		okThenFollow := false
		if openB == '(' && afterClose < endPos && s[afterClose] == ',' {
			afterComma := skipHorizWS(s, afterClose+1)
			if _, wLow, wStart, wEnd, okW := consumeENWordOrIdent(s, afterComma); okW && wLow == "then" && !hasImmediatePossessiveMark(s, wStart, wEnd) {
				rest := strings.TrimSpace(s[wEnd:endPos])
				if rest != "" &&
					st.isBalancedFrom(afterClose) &&
					!clauseMentionsFloatingIPOrLiteralIP(rest) &&
					!isClauseNegatedOrProtective(rest, st.tctx) &&
					!hasExclusiveRestrictionCue(rest) &&
					!hasRedirectOrContrastiveCue(rest) &&
					!hasExplicitActionKeywordWithContext(rest, st.tctx) {
					okThenFollow = true
				}
			}
		}
		if !okThenFollow {
			return nil, true, true
		}
	}
	innerMatches, innerBlocked := scanENBoundDeleteTargetsCore(inner, st.tctx)
	if innerBlocked || len(innerMatches) == 0 {
		return nil, true, true
	}
	offset := openPos + 1
	for i := range innerMatches {
		innerMatches[i].SpanStart += offset
		innerMatches[i].SpanEnd += offset
		innerMatches[i].TargetPhraseStart += offset
		innerMatches[i].TargetPhraseEnd += offset
	}
	return innerMatches, false, true
}

func scanENBoundDeleteTargetsCore(cleaned string, tctx *TenantContext) ([]enBoundDeleteMatch, bool) {
	if hasDisjunctiveActionList(cleaned, tctx) {
		return nil, true
	}
	st := newENClauseScanState(cleaned, tctx)
	var matches []enBoundDeleteMatch
	clauseStart := 0
	for pos := 0; pos < len(cleaned); {
		if st.depths[pos] == 0 {
			if cleaned[pos] == ';' || cleaned[pos] == '\n' ||
				(cleaned[pos] == '.' && (pos+1 == len(cleaned) || cleaned[pos+1] == ' ' || cleaned[pos+1] == '\t')) {
				clauseStart = pos + 1
				pos++
				continue
			}
		}
		if pos == skipHorizWS(cleaned, clauseStart) && pos < len(cleaned) && (cleaned[pos] == '(' || cleaned[pos] == '"') {
			endPos := advanceToClauseEnd(cleaned, pos, st.depths)
			if wrappedMatches, wrappedBlocked, handled := scanENOuterWrappedDeleteClause(st, pos, endPos); handled {
				if wrappedBlocked {
					return nil, true
				}
				matches = append(matches, wrappedMatches...)
				pos = endPos
				continue
			}
		}
		if !isTokenStartBoundary(cleaned, pos) || st.depths[pos] > 0 || st.unclosedQuote[pos] {
			_, w := utf8.DecodeRuneInString(cleaned[pos:])
			if w < 1 {
				w = 1
			}
			pos += w
			continue
		}
		if k, ek, ew, kStart, _, kPoss, kAfter, kOK := consumeENKindNoun(cleaned, pos, st.unclosedQuote); kOK && !kPoss {
			wsAfter := skipHorizWS(cleaned, kAfter)
			if wsAfter > kAfter {
				if _, vLow, vStart, vEnd, vOK := consumeENWordOrIdent(cleaned, wsAfter); vOK &&
					isENDeleteVerb(vLow) &&
					vEnd < len(cleaned) &&
					isASCIIHorizWS(cleaned[vEnd]) &&
					!isENDeleteVerbNounUse(st.low, vStart, vEnd) {
					match, nextPos, blocked := parseENPostVerbTarget(st, clauseStart, kStart, vEnd, k, ek, ew, true)
					if blocked {
						return nil, true
					}
					matches = append(matches, match)
					pos = advanceToClauseEnd(cleaned, nextPos, st.depths)
					continue
				}
			}
		}
		_, wLow, wStart, wEnd, wOK := consumeENWordOrIdent(cleaned, pos)
		if wOK && isENDeleteVerb(wLow) && isENVerbEndBoundary(cleaned, wEnd) && !isENDeleteVerbNounUse(st.low, wStart, wEnd) {
			match, nextPos, blocked := parseENPostVerbTarget(st, clauseStart, wStart, wEnd, "", false, false, false)
			if blocked {
				return nil, true
			}
			matches = append(matches, match)
			pos = advanceToClauseEnd(cleaned, nextPos, st.depths)
			continue
		}
		if wOK {
			pos = wEnd
		} else {
			_, w := utf8.DecodeRuneInString(cleaned[pos:])
			if w < 1 {
				w = 1
			}
			pos += w
		}
	}
	return matches, false
}

func scanENBoundDeleteTargets(cleaned string, tctx *TenantContext) ([]enBoundDeleteMatch, bool) {
	return scanENBoundDeleteTargetsCore(cleaned, tctx)
}

func scanENBoundDeleteTargetsWithRaw(cleaned, rawClause string, tctx *TenantContext) ([]enBoundDeleteMatch, bool) {
	matches, blocked := scanENBoundDeleteTargetsCore(cleaned, tctx)
	if blocked {
		return nil, true
	}
	hasFIP := false
	for _, m := range matches {
		if m.Kind == KindFloatingIP {
			hasFIP = true
			break
		}
	}
	if !hasFIP {
		if clauseMentionsFloatingIPOrLiteralIP(rawClause) && len(matches) > 0 {
			return nil, true
		}
		return matches, false
	}
	maskedRaw := strings.TrimSpace(maskVerifiedIndependentProtectiveSpansForFIP(rawClause, tctx))
	trimClean := strings.TrimSpace(cleaned)
	if maskedRaw != "" && maskedRaw != trimClean {
		rawMatches, rawBlocked := scanENBoundDeleteTargetsCore(maskedRaw, tctx)
		if rawBlocked || len(rawMatches) != len(matches) {
			return nil, true
		}
		for i := range matches {
			a, b := matches[i], rawMatches[i]
			if a.Target != b.Target ||
				a.Kind != b.Kind ||
				a.OwnerKind != b.OwnerKind ||
				a.OwnerExplicitKind != b.OwnerExplicitKind ||
				a.OwnerExplicitWorkload != b.OwnerExplicitWorkload {
				return nil, true
			}
		}
	}
	return matches, false
}
