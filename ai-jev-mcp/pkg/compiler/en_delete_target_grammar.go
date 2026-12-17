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

func isASCIIHorizWS(b byte) bool {
	return b == ' ' || b == '\t'
}

func isASCIIWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

func skipHorizWS(s string, pos int) int {
	for pos < len(s) && isASCIIHorizWS(s[pos]) {
		pos++
	}
	return pos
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

func isENHyphenatedPreTargetModifier(tok string) bool {
	if tok == "pre-existing" {
		return true
	}
	idx := strings.IndexByte(tok, '-')
	if idx <= 0 || idx+1 >= len(tok) {
		return false
	}
	prefix := tok[:idx]
	suffix := tok[idx+1:]
	switch prefix {
	case "newly", "recently", "previously", "already":
	default:
		return false
	}
	switch suffix {
	case "created", "deployed", "provisioned", "added", "allocated", "launched", "booted", "made":
		return true
	default:
		return false
	}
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

func isENSingleWordPrep(tok string, allowOf bool) bool {
	if tok == "of" {
		return allowOf
	}
	switch tok {
	case "on", "in", "at", "from", "to", "into", "onto", "for", "with", "without",
		"by", "under", "over", "within", "inside", "outside", "across", "through", "via", "per",
		"after", "before", "during", "since", "until", "till", "despite", "except", "excluding",
		"besides", "beside", "alongside", "near", "above", "below", "behind", "beyond", "around",
		"against", "between", "among", "about", "regarding", "concerning":
		return true
	default:
		return false
	}
}

func isENMultiWordPrep(w1, w2 string) bool {
	switch w1 {
	case "due", "prior", "according", "related", "next", "close":
		return w2 == "to"
	case "because":
		return w2 == "of"
	case "rather", "instead":
		return w2 == "than" || w2 == "of"
	default:
		return false
	}
}

func isENRelativeOrSubordinateIntroducer(tok string) bool {
	switch tok {
	case "that", "which", "who", "whom", "whose", "where", "when", "whenever",
		"while", "whilst", "if", "unless", "because", "although", "though", "once", "as":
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
	case "please", "now", "immediately", "asap", "first", "only", "thanks":
		return true
	default:
		return false
	}
}

func isValidENTargetInnerIdent(id string) bool {
	if id == "" || !isASCIIWordByte(id[0]) || !isASCIIWordByte(id[len(id)-1]) {
		return false
	}
	for i := 0; i < len(id); i++ {
		b := id[i]
		if isASCIIWordByte(b) || b == '-' || b == '_' {
			continue
		}
		if b == '.' {
			if i+1 >= len(id) || !isASCIIWordByte(id[i+1]) {
				return false
			}
			continue
		}
		return false
	}
	return true
}

func isENPossessiveFollowByteOK(s string, after int) bool {
	if after >= len(s) {
		return true
	}
	b := s[after]
	return !isASCIIWordByte(b) && b != '-' && b != '_'
}

func consumeENPossessiveSuffix(s string, wordStart, wordEnd int, wordQuoted bool, unclosedQuote []bool) (int, bool) {
	if wordEnd > len(s) || wordEnd <= wordStart {
		return 0, false
	}
	rest := s[wordEnd:]
	if len(rest) >= 2 && rest[0] == '\'' && (rest[1] == 's' || rest[1] == 'S') {
		if isENPossessiveFollowByteOK(s, wordEnd+2) {
			return wordEnd + 2, true
		}
		return 0, false
	}
	if strings.HasPrefix(rest, "’s") || strings.HasPrefix(rest, "’S") {
		after := wordEnd + len("’s")
		if isENPossessiveFollowByteOK(s, after) {
			return after, true
		}
		return 0, false
	}
	endsWithS := s[wordEnd-1] == 's' || s[wordEnd-1] == 'S'
	if wordQuoted {
		if len(rest) >= 1 && rest[0] == '\'' && isENPossessiveFollowByteOK(s, wordEnd+1) {
			return wordEnd + 1, true
		}
		if strings.HasPrefix(rest, "’") {
			after := wordEnd + len("’")
			if isENPossessiveFollowByteOK(s, after) {
				return after, true
			}
		}
		return 0, false
	}
	if endsWithS && (wordStart >= len(unclosedQuote) || !unclosedQuote[wordStart]) {
		if len(rest) >= 1 && rest[0] == '\'' && isENPossessiveFollowByteOK(s, wordEnd+1) {
			return wordEnd + 1, true
		}
		if strings.HasPrefix(rest, "’") {
			after := wordEnd + len("’")
			if isENPossessiveFollowByteOK(s, after) {
				return after, true
			}
		}
	}
	return 0, false
}

func hasImmediatePossessiveMark(s string, wordStart, wordEnd int) bool {
	if wordEnd > len(s) || wordEnd <= wordStart {
		return false
	}
	rest := s[wordEnd:]
	if len(rest) >= 2 && rest[0] == '\'' && (rest[1] == 's' || rest[1] == 'S') && isENPossessiveFollowByteOK(s, wordEnd+2) {
		return true
	}
	if (strings.HasPrefix(rest, "’s") || strings.HasPrefix(rest, "’S")) && isENPossessiveFollowByteOK(s, wordEnd+len("’s")) {
		return true
	}
	if s[wordEnd-1] == 's' || s[wordEnd-1] == 'S' {
		if len(rest) >= 1 && rest[0] == '\'' && isENPossessiveFollowByteOK(s, wordEnd+1) {
			return true
		}
		if strings.HasPrefix(rest, "’") && isENPossessiveFollowByteOK(s, wordEnd+len("’")) {
			return true
		}
	}
	return false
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

func consumeENWordOrIdent(s string, pos int) (string, string, int, int, bool) {
	start := skipHorizWS(s, pos)
	if start >= len(s) || !isASCIIWordByte(s[start]) {
		return "", "", 0, 0, false
	}
	end := start + 1
	for end < len(s) {
		b := s[end]
		if isASCIIWordByte(b) || b == '-' || b == '_' {
			end++
			continue
		}
		if b == '.' && end+1 < len(s) && isASCIIWordByte(s[end+1]) {
			end++
			continue
		}
		break
	}
	raw := s[start:end]
	return raw, strings.ToLower(raw), start, end, true
}

func consumeENTargetIdentifier(s string, pos int) (string, int, int, bool, bool, bool) {
	start := skipHorizWS(s, pos)
	if start >= len(s) {
		return "", 0, 0, false, false, false
	}
	openR, openW := utf8.DecodeRuneInString(s[start:])
	var closeR rune
	switch openR {
	case '"':
		closeR = '"'
	case '`':
		closeR = '`'
	case '\'':
		closeR = '\''
	case '“':
		closeR = '”'
	case '‘':
		closeR = '’'
	}
	if closeR != 0 {
		innerStart := start + openW
		for i := innerStart; i < len(s); {
			r, w := utf8.DecodeRuneInString(s[i:])
			if w < 1 {
				w = 1
			}
			if r == closeR {
				if closeR == '\'' && i+w < len(s) && isASCIIWordByte(s[i+w]) {
					i += w
					continue
				}
				inner := strings.ToLower(strings.TrimSpace(s[innerStart:i]))
				if !isValidENTargetInnerIdent(inner) || isDisallowedDeleteTargetToken(inner) {
					return "", 0, 0, true, true, false
				}
				return inner, start, i + w, true, false, true
			}
			i += w
		}
		return "", 0, 0, true, true, false
	}
	_, low, wStart, wEnd, ok := consumeENWordOrIdent(s, start)
	if !ok {
		return "", 0, 0, false, false, false
	}
	if isDisallowedDeleteTargetToken(low) || !isValidENTargetInnerIdent(low) {
		return "", 0, 0, false, false, false
	}
	return low, wStart, wEnd, false, false, true
}

func consumeENPreTargetModifiers(s string, pos int, unclosedQuote []bool) int {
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
		if isENSinglePreTargetModifier(wLow) {
			cur = wEnd
			continue
		}
		return cur
	}
}

func consumeENKindNoun(s string, pos int, unclosedQuote []bool) (string, bool, bool, int, int, bool, int, bool) {
	_, w1, w1Start, w1End, ok1 := consumeENWordOrIdent(s, pos)
	if !ok1 {
		return "", false, false, 0, 0, false, pos, false
	}
	if (w1 == "floating" || w1 == "virtual") && !hasImmediatePossessiveMark(s, w1Start, w1End) {
		_, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(s, w1End)
		if ok2 && ((w1 == "floating" && w2 == "ip") || (w1 == "virtual" && w2 == "machine")) {
			kind, expKind, expWork := parseKindNoun(w1 + " " + w2)
			if possEnd, hasPoss := consumeENPossessiveSuffix(s, w2Start, w2End, false, unclosedQuote); hasPoss {
				return kind, expKind, expWork, w1Start, w2End, true, possEnd, true
			}
			return kind, expKind, expWork, w1Start, w2End, false, w2End, true
		}
	}
	kind, expKind, expWork := parseKindNoun(w1)
	if !expKind && !expWork {
		return "", false, false, 0, 0, false, pos, false
	}
	switch w1 {
	case "fip", "floating-ip", "vm", "virtual-machine", "instance", "pod", "container",
		"function", "workload", "subnet", "vpc", "volume", "disk", "pvc", "storage":
	default:
		return "", false, false, 0, 0, false, pos, false
	}
	if possEnd, hasPoss := consumeENPossessiveSuffix(s, w1Start, w1End, false, unclosedQuote); hasPoss {
		return kind, expKind, expWork, w1Start, w1End, true, possEnd, true
	}
	return kind, expKind, expWork, w1Start, w1End, false, w1End, true
}

func hasENScannerExplicitKindToken(s, targetKind string) bool {
	for pos := 0; pos < len(s); {
		pos = skipHorizWS(s, pos)
		if pos >= len(s) {
			break
		}
		if isASCIIWordByte(s[pos]) {
			boundary := pos == 0 || (!isASCIIWordByte(s[pos-1]) && s[pos-1] != '-' && s[pos-1] != '_' && !(s[pos-1] == '.' && pos >= 2 && isASCIIWordByte(s[pos-2])))
			if boundary {
				if k, ek, _, _, _, _, _, ok := consumeENKindNoun(s, pos, nil); ok && ek && k == targetKind {
					return true
				}
			}
			_, _, _, wEnd, ok := consumeENWordOrIdent(s, pos)
			if ok && wEnd > pos {
				pos = wEnd
				continue
			}
		}
		_, w := utf8.DecodeRuneInString(s[pos:])
		if w < 1 {
			w = 1
		}
		pos += w
	}
	return false
}

func consumeENNamingPrefix(s string, pos int, allowLeadingColon bool, unclosedQuote []bool) (int, bool) {
	cur := skipHorizWS(s, pos)
	consumed := false
	if allowLeadingColon && cur < len(s) && s[cur] == ':' {
		cur = skipHorizWS(s, cur+1)
		consumed = true
	}
	_, wLow, wStart, wEnd, ok := consumeENWordOrIdent(s, cur)
	if !ok {
		return cur, consumed
	}
	if hasImmediatePossessiveMark(s, wStart, wEnd) {
		return cur, consumed
	}
	if wLow == "named" || wLow == "called" {
		next := wEnd
		_, asLow, asStart, asEnd, asOK := consumeENWordOrIdent(s, next)
		if asOK && asLow == "as" && !hasImmediatePossessiveMark(s, asStart, asEnd) {
			next = asEnd
		}
		return next, true
	}
	if wLow == "name" {
		afterName := skipHorizWS(s, wEnd)
		if afterName < len(s) && (s[afterName] == ':' || s[afterName] == '=') {
			return afterName + 1, true
		}
		_, n2Low, n2Start, n2End, n2OK := consumeENWordOrIdent(s, wEnd)
		if n2OK && (n2Low == "is" || n2Low == "as") && !hasImmediatePossessiveMark(s, n2Start, n2End) {
			return n2End, true
		}
		return wEnd, true
	}
	return cur, consumed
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

func isConfirmedENBoundaryChain(st *enClauseScanState, pos int, allowOf bool, requireAdjunctFirst bool) bool {
	s := st.s
	cur := pos
	requireAdj := requireAdjunctFirst
	for {
		p := skipHorizWS(s, cur)
		if p >= len(s) {
			return !requireAdj
		}
		if !st.isBalancedFrom(p) {
			return false
		}
		if !requireAdj {
			switch s[p] {
			case '.', '!', '?', ';':
				return st.isBalancedFrom(p + 1)
			case ',':
				afterComma := skipHorizWS(s, p+1)
				if afterComma >= len(s) {
					return true
				}
				switch s[afterComma] {
				case '.', '!', '?', ';':
					return st.isBalancedFrom(afterComma + 1)
				}
				cur = afterComma
				requireAdj = true
				continue
			}
		}
		_, w1, w1Start, w1End, ok1 := consumeENWordOrIdent(s, p)
		if !ok1 || hasImmediatePossessiveMark(s, w1Start, w1End) {
			return false
		}
		if isENSingleWordPrep(w1, allowOf) {
			afterW1 := skipHorizWS(s, w1End)
			return afterW1 > w1End && afterW1 < len(s)
		}
		if _, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(s, w1End); ok2 {
			if isENMultiWordPrep(w1, w2) && !hasImmediatePossessiveMark(s, w2Start, w2End) {
				afterW2 := skipHorizWS(s, w2End)
				return afterW2 > w2End && afterW2 < len(s)
			}
		}
		if isENRelativeOrSubordinateIntroducer(w1) {
			afterW1 := skipHorizWS(s, w1End)
			return afterW1 > w1End && afterW1 < len(s)
		}
		if isENRelationalParticiple(w1) {
			_, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(s, w1End)
			if ok2 && isENSingleWordPrep(w2, allowOf) && !hasImmediatePossessiveMark(s, w2Start, w2End) {
				afterW2 := skipHorizWS(s, w2End)
				return afterW2 > w2End && afterW2 < len(s)
			}
		}
		partEnd := 0
		if isENLifecycleParticiple(w1) {
			partEnd = w1End
		} else if w1 == "spun" {
			_, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(s, w1End)
			if ok2 && w2 == "up" && !hasImmediatePossessiveMark(s, w2Start, w2End) {
				partEnd = w2End
			}
		}
		if partEnd > 0 {
			afterPart := skipHorizWS(s, partEnd)
			if afterPart >= len(s) {
				return true
			}
			switch s[afterPart] {
			case '.', '!', '?', ';', ',':
				cur = afterPart
				requireAdj = false
				continue
			}
			_, pw1, pw1Start, pw1End, okPW := consumeENWordOrIdent(s, afterPart)
			if okPW && !hasImmediatePossessiveMark(s, pw1Start, pw1End) {
				if isENSingleWordPrep(pw1, allowOf) || isENRelativeOrSubordinateIntroducer(pw1) || isENPoliteOrTimeEndAdverb(pw1) {
					cur = afterPart
					requireAdj = true
					continue
				}
				if pw1 == "right" || pw1 == "thank" {
					_, pw2, pw2Start, pw2End, okPW2 := consumeENWordOrIdent(s, pw1End)
					if okPW2 && !hasImmediatePossessiveMark(s, pw2Start, pw2End) &&
						((pw1 == "right" && pw2 == "away") || (pw1 == "thank" && pw2 == "you") || isENMultiWordPrep(pw1, pw2)) {
						cur = afterPart
						requireAdj = true
						continue
					}
				} else if _, pw2, pw2Start, pw2End, okPW2 := consumeENWordOrIdent(s, pw1End); okPW2 && !hasImmediatePossessiveMark(s, pw2Start, pw2End) {
					if isENMultiWordPrep(pw1, pw2) {
						cur = afterPart
						requireAdj = true
						continue
					}
				}
			}
			if advEnd, okAdv := consumeENTimeAdverbialTail(s, afterPart); okAdv {
				cur = advEnd
				requireAdj = false
				continue
			}
			return false
		}
		advEnd := 0
		if isENPoliteOrTimeEndAdverb(w1) {
			advEnd = w1End
		} else if w1 == "right" || w1 == "thank" {
			_, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(s, w1End)
			if ok2 && !hasImmediatePossessiveMark(s, w2Start, w2End) &&
				((w1 == "right" && w2 == "away") || (w1 == "thank" && w2 == "you")) {
				advEnd = w2End
			}
		}
		if advEnd > 0 {
			cur = advEnd
			requireAdj = false
			continue
		}
		return false
	}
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

func classifyENPostTargetTail(
	st *enClauseScanState,
	lastTokStart int,
	headEnd int,
	lastQuoted bool,
	allowOf bool,
) (enTailStatus, int, int, bool, [][2]int) {
	s := st.s
	if possEnd, ok := consumeENPossessiveSuffix(s, lastTokStart, headEnd, lastQuoted, st.unclosedQuote); ok {
		return enTailPossessive, possEnd, headEnd, false, nil
	}
	pos := headEnd
	phraseEnd := headEnd
	sawDescriptor := false
	var leadingParens [][2]int
	for {
		wsPos := skipHorizWS(s, pos)
		if wsPos >= len(s) {
			if sawDescriptor {
				return enTailAmbiguousFailClosed, 0, phraseEnd, true, leadingParens
			}
			return enTailConfirmedEnd, 0, phraseEnd, false, leadingParens
		}
		if bPos, isBracket := isBracketOpenRuneAt(s, wsPos); isBracket {
			closeEnd, ok := scanBalancedBracketSpan(s, bPos, st.lastSingleClose)
			if !ok {
				return enTailAmbiguousFailClosed, 0, phraseEnd, sawDescriptor, leadingParens
			}
			if !sawDescriptor {
				phraseEnd = closeEnd
				leadingParens = append(leadingParens, [2]int{bPos, closeEnd})
			}
			if possEnd, ok := consumeENPossessiveSuffix(s, bPos, closeEnd, false, st.unclosedQuote); ok {
				return enTailPossessive, possEnd, phraseEnd, sawDescriptor, leadingParens
			}
			pos = closeEnd
			continue
		}
		pos = wsPos
		switch s[pos] {
		case '.', '!', '?', ';':
			if sawDescriptor || !st.isBalancedFrom(pos+1) {
				return enTailAmbiguousFailClosed, 0, phraseEnd, sawDescriptor, leadingParens
			}
			return enTailConfirmedEnd, 0, phraseEnd, false, leadingParens
		case ',':
			if sawDescriptor {
				return enTailAmbiguousFailClosed, 0, phraseEnd, true, leadingParens
			}
			if isConfirmedENBoundaryChain(st, pos, allowOf, false) {
				return enTailConfirmedEnd, 0, phraseEnd, false, leadingParens
			}
			return enTailAmbiguousFailClosed, 0, phraseEnd, false, leadingParens
		}
		if !sawDescriptor && isConfirmedENBoundaryChain(st, pos, allowOf, true) {
			return enTailConfirmedEnd, 0, phraseEnd, false, leadingParens
		}
		r, _ := utf8.DecodeRuneInString(s[pos:])
		if r == '"' || r == '`' || r == '\'' || r == '“' || r == '‘' {
			_, qStart, qEnd, qQuoted, qHardFail, qOK := consumeENTargetIdentifier(s, pos)
			if qHardFail || !qOK {
				return enTailAmbiguousFailClosed, 0, phraseEnd, sawDescriptor, leadingParens
			}
			sawDescriptor = true
			if possEnd, ok := consumeENPossessiveSuffix(s, qStart, qEnd, qQuoted, st.unclosedQuote); ok {
				return enTailPossessive, possEnd, phraseEnd, true, leadingParens
			}
			pos = qEnd
			continue
		}
		_, _, wStart, wEnd, wOK := consumeENWordOrIdent(s, pos)
		if !wOK {
			return enTailAmbiguousFailClosed, 0, phraseEnd, sawDescriptor, leadingParens
		}
		sawDescriptor = true
		if possEnd, ok := consumeENPossessiveSuffix(s, wStart, wEnd, false, st.unclosedQuote); ok {
			return enTailPossessive, possEnd, phraseEnd, true, leadingParens
		}
		pos = wEnd
	}
}

func isStandaloneIPString(raw string) (string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return "", false
	}
	return addr.String(), true
}

func isStandaloneIPOrPrefix(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	if _, err := netip.ParsePrefix(s); err == nil {
		return true
	}
	return false
}

func isAllowedENDescriptiveRoleMod(w string) bool {
	switch w {
	case "primary", "secondary", "standby", "backup", "replica", "legacy", "old", "deprecated", "unused", "stale",
		"temp", "temporary", "test", "testing", "staging", "dev", "development", "prod", "production", "qa", "sandbox",
		"internal", "external", "public", "private", "frontend", "backend", "edge", "core", "main", "master",
		"worker", "compute", "database", "db", "web", "app", "application", "api", "cache", "queue", "batch",
		"analytics", "monitoring", "logging", "ingress", "egress", "bastion", "jump", "build", "ci":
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
	case "az", "zone", "rack", "cluster", "datacenter", "dc", "tier":
		if isAllowedENDescriptiveZoneOrRegionID(tokens[pos+1], tctx) {
			return pos + 2, true
		}
	case "region":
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

func isSafeENDescriptiveParenthetical(st *enClauseScanState, openPos, closeEnd int) bool {
	if openPos < 0 || closeEnd > len(st.s) || closeEnd <= openPos+2 {
		return false
	}
	if st.s[openPos] != '(' || st.s[closeEnd-1] != ')' {
		return false
	}
	inner := strings.TrimSpace(st.s[openPos+1 : closeEnd-1])
	if inner == "" ||
		clauseMentionsFloatingIPOrLiteralIP(inner) ||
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

func isENProtectiveOrRestrictionAtom(wLow string) bool {
	switch wLow {
	case "keep", "keeping", "kept", "preserve", "preserving", "preserved",
		"retain", "retaining", "retained", "protect", "protecting", "protected",
		"untouched", "intact", "remain", "remaining", "stay", "staying",
		"leave", "leaving", "spare", "sparing", "spared", "skip", "skipping",
		"avoid", "avoiding", "exclude", "excluding", "excluded", "except", "exempt",
		"unless", "instead", "rather", "without",
		"save", "saving", "saved", "safeguard", "safeguarding", "safeguarded", "guarded",
		"immutable", "readonly", "cancel", "abort", "halt",
		"prohibit", "prohibiting", "prohibited",
		"forbid", "forbidding", "forbidden",
		"disallow", "disallowing", "disallowed",
		"refrain", "refraining",
		"never", "not",
		"dont", "don't", "doesn't", "didn't", "cannot", "can't", "cant",
		"mustn't", "shouldn't", "won't", "wont", "wouldn't", "couldn't", "isn't", "aren't",
		"solely", "merely", "exclusively":
		return true
	default:
		return false
	}
}

func isENUnbracketedProtectiveTailWord(s string, wLow string, wEnd, endPos int) bool {
	if isENProtectiveOrRestrictionAtom(wLow) {
		return true
	}
	if wEnd < endPos {
		var afterAp int
		if s[wEnd] == '\'' {
			afterAp = wEnd + 1
		} else if strings.HasPrefix(s[wEnd:], "’") {
			afterAp = wEnd + len("’")
		}
		if afterAp > 0 && afterAp < endPos && (s[afterAp] == 't' || s[afterAp] == 'T') &&
			(afterAp+1 >= endPos || !isASCIIWordByte(s[afterAp+1])) {
			if isENProtectiveOrRestrictionAtom(wLow + "'t") {
				return true
			}
		}
	}
	if wLow == "only" || wLow == "just" {
		next := skipHorizWS(s, wEnd)
		if next < endPos {
			return isASCIIWordByte(s[next]) || s[next] == '(' || s[next] == '[' || s[next] == '"' || s[next] == '\''
		}
		return false
	}
	if wLow == "hands" {
		_, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(s, wEnd)
		if ok2 && !hasImmediatePossessiveMark(s, w2Start, w2End) && w2 == "off" {
			return true
		}
	}
	if strings.ContainsAny(wLow, "-_") {
		segStart := 0
		for i := 0; i <= len(wLow); i++ {
			if i == len(wLow) || wLow[i] == '-' || wLow[i] == '_' {
				part := wLow[segStart:i]
				if isENProtectiveOrRestrictionAtom(part) || part == "only" || part == "just" || part == "do" {
					return true
				}
				segStart = i + 1
			}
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

func isENTrailingClauseTailSafe(st *enClauseScanState, startPos int) bool {
	endPos := advanceToClauseEnd(st.s, startPos, st.depths)
	if startPos < endPos && containsAny(st.s[startPos:endPos], "유지", "보존", "남기", "남겨", "놔두", "그대로", "보호", "제외", "배제", "건드리", "금지", "불가", "말고", "마세요", "대신") {
		return false
	}
	for pos := startPos; pos < endPos; {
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
		if isASCIIWordByte(st.s[pos]) && (pos == startPos || !isASCIIWordByte(st.s[pos-1])) {
			_, wLow, wStart, wEnd, ok := consumeENWordOrIdent(st.s, pos)
			if ok && !hasImmediatePossessiveMark(st.s, wStart, wEnd) {
				if isENUnbracketedProtectiveTailWord(st.s, wLow, wEnd, endPos) {
					return false
				}
				pos = wEnd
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
	if st.hasFIPOrLiteralIP {
		return enBoundDeleteMatch{}, 0, true
	}
	if !areLeadingENBracketsSafe(st, clauseStart, spanStart) {
		return enBoundDeleteMatch{}, 0, true
	}
	allowOf := expKind || expWork || isCompoundIdentifier(id)
	status, _, phraseEnd, _, leadingParens := classifyENPostTargetTail(st, idStart, idEnd, idQuoted, allowOf)
	if status != enTailConfirmedEnd {
		return enBoundDeleteMatch{}, 0, true
	}
	if kind == KindFloatingIP || isStandaloneIPOrPrefix(id) {
		return enBoundDeleteMatch{}, 0, true
	}
	for _, span := range leadingParens {
		if !isSafeENDescriptiveParenthetical(st, span[0], span[1]) {
			return enBoundDeleteMatch{}, 0, true
		}
	}
	if !isENTrailingClauseTailSafe(st, phraseEnd) {
		return enBoundDeleteMatch{}, 0, true
	}
	return enBoundDeleteMatch{
		SpanStart:         spanStart,
		SpanEnd:           phraseEnd,
		TargetPhraseStart: targetPhraseStart,
		TargetPhraseEnd:   phraseEnd,
		Target:            id,
		Kind:              kind,
		ExplicitKind:      expKind,
		ExplicitWorkload:  expWork,
	}, phraseEnd, false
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
	cur := consumeENPreTargetModifiers(s, verbEnd, st.unclosedQuote)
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
		if kPoss || k == KindFloatingIP {
			return enBoundDeleteMatch{}, 0, true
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

func scanENBoundDeleteTargets(cleaned string, tctx *TenantContext) ([]enBoundDeleteMatch, bool) {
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
					!isENActionVerbNounUse(st.low, vStart, vEnd) {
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
		if wOK && isENDeleteVerb(wLow) && isENVerbEndBoundary(cleaned, wEnd) && !isENActionVerbNounUse(st.low, wStart, wEnd) {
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
