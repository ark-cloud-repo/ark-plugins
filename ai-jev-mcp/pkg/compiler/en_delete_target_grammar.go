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

func isENOwnedFIPAdjective(tok string) bool {
	switch tok {
	case "primary", "secondary", "public", "external", "assigned", "associated":
		return true
	default:
		return false
	}
}

func isENWorkloadCompatibleKind(kind string) bool {
	return kind == "" || kind == KindVirtualMachine || kind == KindPod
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
		"dedicated", "belonging", "associated", "located", "hosted", "running",
		"owned", "used", "held", "claimed", "mapped", "pinned", "routed", "served":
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
	s               string
	low             string
	depths          []int
	unclosedQuote   []bool
	topLevel        []bool
	lastBalErr      int
	lastSingleClose int
}

func newENClauseScanState(s string) *enClauseScanState {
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
		s:               s,
		low:             strings.ToLower(s),
		depths:          computeDelimiterDepths(s),
		unclosedQuote:   mask,
		topLevel:        topLevel,
		lastBalErr:      lastBalErr,
		lastSingleClose: lastSingleClose,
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

func mergeENOwnerKind(curKind string, curExp, curWork bool, nextKind string, nextExp, nextWork bool) (string, bool, bool, bool) {
	if !isENWorkloadCompatibleKind(nextKind) {
		return "", false, false, false
	}
	if curExp && nextExp && curKind != nextKind {
		return "", false, false, false
	}
	if nextExp {
		return nextKind, true, false, true
	}
	if curExp {
		return curKind, true, false, true
	}
	if curWork || nextWork {
		return KindVirtualMachine, false, true, true
	}
	return "", false, false, true
}

func mergeENExplicitKindEcho(curKind string, curExp, curWork bool, nextKind string, nextExp, nextWork bool) (string, bool, bool, bool) {
	if curExp && nextExp {
		if curKind == nextKind {
			return curKind, true, false, true
		}
		return "", false, false, false
	}
	if curWork || nextWork {
		return mergeENOwnerKind(curKind, curExp, curWork, nextKind, nextExp, nextWork)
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

type enFIPOwnerConstraint struct {
	ID               string
	Kind             string
	ExplicitKind     bool
	ExplicitWorkload bool
}

type enFIPKindConstraint struct {
	Kind             string
	ExplicitKind     bool
	ExplicitWorkload bool
}

type enFIPConstraints struct {
	Owners     []enFIPOwnerConstraint
	OwnerKinds []enFIPKindConstraint
	FIPAddrs   []string
	OwnerAddrs []string
	Conflict   bool
}

func isStandaloneIPString(raw string) (string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return "", false
	}
	return addr.String(), true
}

func isStandaloneIPAddr(s string, start, end int) (string, bool) {
	if start < 0 || end > len(s) || start >= end {
		return "", false
	}
	if start > 0 && s[start-1] == '/' {
		return "", false
	}
	if end < len(s) && s[end] == '/' {
		return "", false
	}
	return isStandaloneIPString(s[start:end])
}

func consumeENIPv6At(s string, pos int) (string, int, bool) {
	if pos >= len(s) {
		return "", 0, false
	}
	end := pos
	hasColon := false
	for end < len(s) {
		b := s[end]
		if (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F') || b == ':' || b == '.' {
			if b == ':' {
				hasColon = true
			}
			end++
			continue
		}
		break
	}
	if !hasColon || end == pos {
		return "", 0, false
	}
	for end > pos && (s[end-1] == ':' && (end-1 == pos || s[end-2] != ':')) {
		end--
	}
	if end <= pos {
		return "", 0, false
	}
	ip, ok := isStandaloneIPAddr(s, pos, end)
	if !ok {
		return "", 0, false
	}
	return ip, end, true
}

func isENFIPSubordinateStopWord(w string) bool {
	switch w {
	case "without", "except", "excluding", "but", "however", "whereas", "while",
		"leaving", "keeping", "preserving", "retaining":
		return true
	default:
		return false
	}
}

func isENMultiWordNonOwnerPrep(w1, w2 string) bool {
	switch w1 {
	case "because":
		return w2 == "of"
	case "due", "prior", "according", "related", "next", "close":
		return w2 == "to"
	case "instead", "rather":
		return w2 == "of" || w2 == "than"
	default:
		return false
	}
}

func workloadOwnsAnyIP(wl *WorkloadContext, ip string) bool {
	if wl == nil || ip == "" {
		return false
	}
	if canon, ok := isStandaloneIPString(wl.IPAddress); ok && canon == ip {
		return true
	}
	for _, nic := range wl.NICs {
		if canon, ok := isStandaloneIPString(nic.IPAddress); ok && canon == ip {
			return true
		}
		if canon, ok := isStandaloneIPString(nic.FloatingIP); ok && canon == ip {
			return true
		}
	}
	return false
}

func findWorkloadsByFloatingIP(tctx *TenantContext, ip string) []*WorkloadContext {
	if tctx == nil || ip == "" {
		return nil
	}
	var out []*WorkloadContext
	seen := make(map[*WorkloadContext]bool)
	for i := range tctx.Workloads {
		wl := &tctx.Workloads[i]
		for _, nic := range wl.NICs {
			if canon, ok := isStandaloneIPString(nic.FloatingIP); ok && canon == ip {
				if !seen[wl] {
					seen[wl] = true
					out = append(out, wl)
				}
			}
		}
	}
	return out
}

func isKnownFloatingIPInTenant(tctx *TenantContext, ip string) bool {
	return len(findWorkloadsByFloatingIP(tctx, ip)) > 0
}

type enPrepOwnerMode uint8

const (
	enPrepOwnerLoose enPrepOwnerMode = iota
	enPrepOwnerRelational
	enPrepOwnerStrict
)

func isENConstraintTokenStart(s string, pos int) bool {
	if isTokenStartBoundary(s, pos) {
		return true
	}
	if pos > 0 {
		switch s[pos-1] {
		case ':', '=', '/', '|':
			return true
		}
	}
	return false
}

func isENBracketItemEnd(s string, pos int) bool {
	p := skipHorizWS(s, pos)
	if p >= len(s) {
		return true
	}
	switch s[p] {
	case ')', ']', '}', ',', ';', '/', '|':
		return true
	}
	if s[p] >= 0x80 {
		r, _ := utf8.DecodeRuneInString(s[p:])
		switch r {
		case '）', '」', '』', '，', '；':
			return true
		}
	}
	return false
}

func isENClauseOrConjEnd(s string, pos int) bool {
	p := skipHorizWS(s, pos)
	if p >= len(s) {
		return true
	}
	switch s[p] {
	case '.', ',', ';', '!', '?', ')', ']', '}', '\n', '\r':
		return true
	}
	_, w, ws, we, ok := consumeENWordOrIdent(s, p)
	if !ok || hasImmediatePossessiveMark(s, ws, we) {
		return false
	}
	switch w {
	case "and", "or", "but", "while", "whereas", "without", "except", "excluding",
		"instead", "rather", "other", "which", "that", "who", "whom", "whose", "where":
		return true
	default:
		return false
	}
}

func isENStrictOwnershipWord(w string) bool {
	switch w {
	case "owned", "belong", "belongs", "belonged", "belonging":
		return true
	default:
		return false
	}
}

func isENByStrictOwnershipWord(w string) bool {
	switch w {
	case "used", "held", "claimed", "served":
		return true
	default:
		return false
	}
}

func isENAttachmentRelationalWord(w string) bool {
	switch w {
	case "attached", "mounted", "connected", "bound", "linked", "assigned",
		"allocated", "provisioned", "dedicated", "associated", "located", "hosted", "running",
		"configured", "mapped", "pinned", "routed", "pointing", "points", "forwarding", "forwards",
		"resides", "residing", "sits", "sitting", "lives", "living":
		return true
	default:
		return false
	}
}

func isENStrictActiveVerb(w string) bool {
	switch w {
	case "owns", "own", "holds", "hold", "claims", "claim":
		return true
	default:
		return false
	}
}

func isENActiveOwnershipVerb(w string) bool {
	if isENStrictActiveVerb(w) {
		return true
	}
	switch w {
	case "uses", "use", "using", "carries", "carry":
		return true
	default:
		return false
	}
}

func isENOwnershipVerbWord(w string) bool {
	return isENStrictOwnershipWord(w) || isENByStrictOwnershipWord(w) || isENActiveOwnershipVerb(w) || w == "has" || w == "have" || w == "had"
}

func isENMannerAdverb(w string) bool {
	switch w {
	case "currently", "exclusively", "directly", "solely", "only", "explicitly", "actually", "presently":
		return true
	default:
		return false
	}
}

func isENIndefiniteConflictDet(w string) bool {
	switch w {
	case "another", "different", "wrong", "other":
		return true
	default:
		return false
	}
}

func isENInvalidOwnerPlaceholder(id string, tctx *TenantContext) bool {
	if tctx != nil && findWorkloadContext(tctx, id) != nil {
		return false
	}
	switch id {
	case "unknown", "none", "null", "nil", "n/a", "na", "tbd", "empty", "unset",
		"someone", "somebody", "anyone", "anybody", "nobody", "noone", "everyone", "everybody",
		"another", "other", "different", "wrong", "same", "self", "else",
		"owns", "own", "owned", "belong", "belongs", "belonged", "belonging",
		"holds", "hold", "held", "uses", "use", "used", "claims", "claim", "claimed",
		"carries", "carry", "has", "have", "had", "served",
		"is", "am", "are", "was", "were", "be", "been", "being", "do", "does", "did",
		"will", "would", "can", "could", "should", "may", "might", "must":
		return true
	default:
		return false
	}
}

func consumeENNtContraction(s, wLow string, wEnd int) (int, bool) {
	switch wLow {
	case "isn", "aren", "wasn", "weren", "doesn", "don", "didn", "hasn", "haven", "hadn", "won", "can":
	default:
		return 0, false
	}
	if wEnd >= len(s) {
		return 0, false
	}
	rest := s[wEnd:]
	after := 0
	if len(rest) >= 2 && rest[0] == '\'' && (rest[1] == 't' || rest[1] == 'T') {
		after = wEnd + 2
	} else if strings.HasPrefix(rest, "’t") || strings.HasPrefix(rest, "’T") {
		after = wEnd + len("’t")
	} else {
		return 0, false
	}
	if after >= len(s) || (!isASCIIWordByte(s[after]) && s[after] != '-' && s[after] != '_') {
		return after, true
	}
	return 0, false
}

func skipOptionalColonOrEquals(s string, pos int) int {
	cur := skipHorizWS(s, pos)
	if cur < len(s) && (s[cur] == ':' || s[cur] == '=') {
		return skipHorizWS(s, cur+1)
	}
	return cur
}

func parseENConstraintLabel(s string, pos int, inBracket bool, unclosedQuote []bool) (string, string, bool, bool, int, bool) {
	_, w1, w1Start, w1End, ok1 := consumeENWordOrIdent(s, pos)
	if !ok1 || hasImmediatePossessiveMark(s, w1Start, w1End) {
		return "", "", false, false, 0, false
	}
	matchSep := func(keyEnd int, allowIs bool, requireIPAfterIs bool) (int, bool) {
		cur := skipHorizWS(s, keyEnd)
		if cur < len(s) && (s[cur] == ':' || s[cur] == '=') {
			return skipHorizWS(s, cur+1), true
		}
		if !allowIs {
			return 0, false
		}
		_, w, ws, we, ok := consumeENWordOrIdent(s, cur)
		if !ok || (w != "is" && w != "was") || hasImmediatePossessiveMark(s, ws, we) {
			return 0, false
		}
		afterIs := skipHorizWS(s, we)
		if requireIPAfterIs {
			if _, _, ok6 := consumeENIPv6At(s, afterIs); ok6 {
				return afterIs, true
			}
			_, _, ts, te, tokOK := consumeENWordOrIdent(s, afterIs)
			if tokOK {
				if _, ok4 := isStandaloneIPAddr(s, ts, te); ok4 {
					return afterIs, true
				}
			}
			return 0, false
		}
		return afterIs, true
	}

	if _, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(s, w1End); ok2 && !hasImmediatePossessiveMark(s, w2Start, w2End) {
		switch {
		case w1 == "owner" && (w2 == "id" || w2 == "name"):
			if vp, ok := matchSep(w2End, true, false); ok {
				return "owner", "", false, false, vp, true
			}
		case w1 == "owner" && (w2 == "kind" || w2 == "type"):
			if vp, ok := matchSep(w2End, true, false); ok {
				return "kind", "", false, false, vp, true
			}
		case w1 == "workload" && (w2 == "id" || w2 == "name"):
			if vp, ok := matchSep(w2End, true, false); ok {
				return "owner", KindVirtualMachine, false, true, vp, true
			}
		case w1 == "workload" && (w2 == "kind" || w2 == "type"):
			if vp, ok := matchSep(w2End, true, false); ok {
				return "kind", "", false, false, vp, true
			}
		case w1 == "resource" && (w2 == "id" || w2 == "name"):
			if vp, ok := matchSep(w2End, true, false); ok {
				return "owner", "", false, false, vp, true
			}
		case w1 == "resource" && (w2 == "kind" || w2 == "type"):
			if vp, ok := matchSep(w2End, true, false); ok {
				return "kind", "", false, false, vp, true
			}
		case (w1 == "vm" || w1 == "instance") && (w2 == "id" || w2 == "name"):
			if vp, ok := matchSep(w2End, true, false); ok {
				return "owner", KindVirtualMachine, true, false, vp, true
			}
		case w1 == "virtual" && w2 == "machine":
			if vp, ok := matchSep(w2End, false, false); ok {
				return "owner", KindVirtualMachine, true, false, vp, true
			}
		case (w1 == "pod" || w1 == "container" || w1 == "function") && (w2 == "id" || w2 == "name"):
			if vp, ok := matchSep(w2End, true, false); ok {
				return "owner", KindPod, true, false, vp, true
			}
		case (w1 == "host" || w1 == "server" || w1 == "target") && (w2 == "id" || w2 == "name"):
			if vp, ok := matchSep(w2End, inBracket, false); ok {
				return "owner", "", false, false, vp, true
			}
		case w1 == "floating" && w2 == "ip":
			if vp, ok := matchSep(w2End, false, false); ok {
				return "ip", "", false, false, vp, true
			}
		case w1 == "ip" && w2 == "address":
			if vp, ok := matchSep(w2End, true, true); ok {
				return "ip", "", false, false, vp, true
			}
		case (w1 == "owned" && w2 == "by") || ((w1 == "attached" || w1 == "bound" || w1 == "assigned" || w1 == "belongs") && w2 == "to"):
			if vp, ok := matchSep(w2End, false, false); ok {
				return "owner", "", false, false, vp, true
			}
		}
	}

	switch w1 {
	case "owner", "owner_id", "owner-id", "ownerid", "owner_name", "owner-name":
		if vp, ok := matchSep(w1End, true, false); ok {
			return "owner", "", false, false, vp, true
		}
		if w1 == "owner" || w1 == "owner_id" || w1 == "owner-id" {
			cur := skipHorizWS(s, w1End)
			if cur > w1End {
				if k, _, _, _, _, kPoss, _, kOK := consumeENKindNoun(s, cur, unclosedQuote); kOK && !kPoss && isENWorkloadCompatibleKind(k) {
					return "owner", "", false, false, cur, true
				}
				if id, _, _, idQuoted, _, okID := consumeENTargetIdentifier(s, cur); okID && (idQuoted || !isENInvalidOwnerPlaceholder(id, nil)) {
					return "owner", "", false, false, cur, true
				}
			}
		}
	case "workload_id", "workload-id", "workloadid", "workload_name", "workload-name":
		if vp, ok := matchSep(w1End, true, false); ok {
			return "owner", KindVirtualMachine, false, true, vp, true
		}
		if w1 == "workload_id" || w1 == "workload-id" {
			cur := skipHorizWS(s, w1End)
			if cur > w1End {
				if k, _, _, _, _, kPoss, _, kOK := consumeENKindNoun(s, cur, unclosedQuote); kOK && !kPoss && isENWorkloadCompatibleKind(k) {
					return "owner", KindVirtualMachine, false, true, cur, true
				}
				if id, _, _, idQuoted, _, okID := consumeENTargetIdentifier(s, cur); okID && (idQuoted || !isENInvalidOwnerPlaceholder(id, nil)) {
					return "owner", KindVirtualMachine, false, true, cur, true
				}
			}
		}
	case "vm_id", "vm-id", "vmid", "vm_name", "vm-name", "instance_id", "instance-id", "instance_name", "instance-name":
		if vp, ok := matchSep(w1End, true, false); ok {
			return "owner", KindVirtualMachine, true, false, vp, true
		}
	case "pod_id", "pod-id", "podid", "pod_name", "pod-name", "container_id", "container-id", "container_name", "container-name", "function_id", "function-id":
		if vp, ok := matchSep(w1End, true, false); ok {
			return "owner", KindPod, true, false, vp, true
		}
	case "host", "server", "target", "resource":
		if vp, ok := matchSep(w1End, false, false); ok {
			return "owner", "", false, false, vp, true
		}
	case "host_id", "host-id", "hostname", "host_name", "host-name",
		"server_id", "server-id", "server_name", "server-name",
		"target_id", "target-id", "target_name", "target-name",
		"resource_id", "resource-id", "resource_name", "resource-name",
		"attached_to", "attached-to", "bound_to", "bound-to", "assigned_to", "assigned-to", "owned_by", "owned-by", "belongs_to", "belongs-to":
		if vp, ok := matchSep(w1End, inBracket, false); ok {
			return "owner", "", false, false, vp, true
		}
	case "vm", "virtual-machine", "instance":
		if vp, ok := matchSep(w1End, false, false); ok {
			return "owner", KindVirtualMachine, true, false, vp, true
		}
	case "pod", "container", "function":
		if vp, ok := matchSep(w1End, false, false); ok {
			return "owner", KindPod, true, false, vp, true
		}
	case "workload":
		if vp, ok := matchSep(w1End, false, false); ok {
			return "owner", KindVirtualMachine, false, true, vp, true
		}
	case "owner_kind", "owner-kind", "owner_type", "owner-type", "workload_kind", "workload-kind", "resource_kind", "resource-kind":
		if vp, ok := matchSep(w1End, true, false); ok {
			return "kind", "", false, false, vp, true
		}
	case "kind", "type":
		if vp, ok := matchSep(w1End, inBracket, false); ok {
			return "kind", "", false, false, vp, true
		}
	case "ip", "fip", "floating_ip", "floating-ip", "ip_address", "ip-address", "address", "addr":
		if vp, ok := matchSep(w1End, true, true); ok {
			return "ip", "", false, false, vp, true
		}
	}
	return "", "", false, false, 0, false
}

func parseENStrictOwnerExpr(
	s string,
	pos int,
	initialKind string,
	initialExp bool,
	initialWork bool,
	unclosedQuote []bool,
	tctx *TenantContext,
) (enFIPOwnerConstraint, int, bool) {
	cur := consumeENPreTargetModifiers(s, skipHorizWS(s, pos), false, unclosedQuote)
	if cur >= len(s) {
		return enFIPOwnerConstraint{}, pos, false
	}
	if _, _, ok6 := consumeENIPv6At(s, cur); ok6 {
		return enFIPOwnerConstraint{}, pos, false
	}
	if _, _, ts, te, tokOK := consumeENWordOrIdent(s, cur); tokOK {
		if _, isIP := isStandaloneIPAddr(s, ts, te); isIP {
			return enFIPOwnerConstraint{}, pos, false
		}
	}

	ownerKind, ownerExp, ownerWork := initialKind, initialExp, initialWork
	if k, ek, ew, _, _, kPoss, kAfter, kOK := consumeENKindNoun(s, cur, unclosedQuote); kOK {
		if kPoss {
			return enFIPOwnerConstraint{}, pos, false
		}
		mk, mek, mew, okMerge := mergeENOwnerKind(ownerKind, ownerExp, ownerWork, k, ek, ew)
		if !okMerge {
			return enFIPOwnerConstraint{}, pos, false
		}
		ownerKind, ownerExp, ownerWork = mk, mek, mew
		afterSep := skipOptionalColonOrEquals(s, kAfter)
		cur, _ = consumeENNamingPrefix(s, afterSep, true, unclosedQuote)
	} else {
		cur, _ = consumeENNamingPrefix(s, cur, false, unclosedQuote)
	}

	id, idStart, idEnd, idQuoted, hardFail, okID := consumeENTargetIdentifier(s, cur)
	if hardFail || !okID || (!idQuoted && isENInvalidOwnerPlaceholder(id, tctx)) {
		return enFIPOwnerConstraint{}, pos, false
	}
	if _, hasPoss := consumeENPossessiveSuffix(s, idStart, idEnd, idQuoted, unclosedQuote); hasPoss {
		return enFIPOwnerConstraint{}, pos, false
	}

	finalEnd := idEnd
	for echoCount := 0; echoCount < 2; echoCount++ {
		ek2, ek2Exp, ek2Work, _, echoEnd, echoPoss, _, echoOK := consumeENKindNoun(s, finalEnd, unclosedQuote)
		if !echoOK {
			break
		}
		if echoPoss {
			return enFIPOwnerConstraint{}, pos, false
		}
		mk, mek, mew, okMerge := mergeENOwnerKind(ownerKind, ownerExp, ownerWork, ek2, ek2Exp, ek2Work)
		if !okMerge {
			return enFIPOwnerConstraint{}, pos, false
		}
		ownerKind, ownerExp, ownerWork = mk, mek, mew
		finalEnd = echoEnd
	}

	return enFIPOwnerConstraint{
		ID:               id,
		Kind:             ownerKind,
		ExplicitKind:     ownerExp,
		ExplicitWorkload: ownerWork,
	}, finalEnd, true
}

func parseENOwnerAfterPrep(
	s string,
	prepEnd int,
	prep string,
	mode enPrepOwnerMode,
	unclosedQuote []bool,
	tctx *TenantContext,
) (enFIPOwnerConstraint, int, bool, bool) {
	cur := consumeENPreTargetModifiers(s, prepEnd, false, unclosedQuote)
	if _, detLow, detStart, detEnd, detOK := consumeENWordOrIdent(s, cur); detOK &&
		!hasImmediatePossessiveMark(s, detStart, detEnd) &&
		isENIndefiniteConflictDet(detLow) {
		if mode != enPrepOwnerLoose {
			return enFIPOwnerConstraint{}, prepEnd, false, true
		}
		if k, _, _, _, _, _, _, kOK := consumeENKindNoun(s, detEnd, unclosedQuote); kOK && isENWorkloadCompatibleKind(k) {
			return enFIPOwnerConstraint{}, prepEnd, false, true
		}
		if _, nw, nws, nwe, nok := consumeENWordOrIdent(s, detEnd); nok && !hasImmediatePossessiveMark(s, nws, nwe) {
			switch nw {
			case "owner", "host", "server", "workload", "instance":
				return enFIPOwnerConstraint{}, prepEnd, false, true
			}
		}
	}

	if lblKind, impK, impExp, impWork, valPos, lblOK := parseENConstraintLabel(s, cur, false, unclosedQuote); lblOK {
		if lblKind == "owner" {
			owner, endPos, ok := parseENStrictOwnerExpr(s, valPos, impK, impExp, impWork, unclosedQuote, tctx)
			if !ok {
				return enFIPOwnerConstraint{}, prepEnd, false, true
			}
			return owner, endPos, true, false
		}
	}

	if k, ek, ew, _, _, kPoss, kAfter, kOK := consumeENKindNoun(s, cur, unclosedQuote); kOK {
		if kPoss {
			return enFIPOwnerConstraint{}, prepEnd, false, true
		}
		if k == KindSubnet || k == KindVPC {
			if mode == enPrepOwnerStrict {
				return enFIPOwnerConstraint{}, prepEnd, false, true
			}
			afterName, _ := consumeENNamingPrefix(s, kAfter, true, unclosedQuote)
			_, _, idEnd, _, hardFail, okID := consumeENTargetIdentifier(s, afterName)
			if hardFail || !okID {
				return enFIPOwnerConstraint{}, kAfter, false, false
			}
			return enFIPOwnerConstraint{}, idEnd, false, false
		}
		if !isENWorkloadCompatibleKind(k) {
			return enFIPOwnerConstraint{}, prepEnd, false, true
		}
		afterSep := skipOptionalColonOrEquals(s, kAfter)
		afterName, _ := consumeENNamingPrefix(s, afterSep, true, unclosedQuote)
		id, idStart, idEnd, idQuoted, hardFail, okID := consumeENTargetIdentifier(s, afterName)
		if hardFail || !okID || (!idQuoted && isENInvalidOwnerPlaceholder(id, tctx)) {
			return enFIPOwnerConstraint{}, prepEnd, false, true
		}
		if _, hasPoss := consumeENPossessiveSuffix(s, idStart, idEnd, idQuoted, unclosedQuote); hasPoss {
			return enFIPOwnerConstraint{}, prepEnd, false, true
		}
		finalEnd := idEnd
		ownerKind, ownerExp, ownerWork := k, ek, ew
		for echoCount := 0; echoCount < 2; echoCount++ {
			ek2, ek2Exp, ek2Work, _, echoEnd, echoPoss, _, echoOK := consumeENKindNoun(s, finalEnd, unclosedQuote)
			if !echoOK {
				break
			}
			if echoPoss {
				return enFIPOwnerConstraint{}, prepEnd, false, true
			}
			mk, mek, mew, okMerge := mergeENOwnerKind(ownerKind, ownerExp, ownerWork, ek2, ek2Exp, ek2Work)
			if !okMerge {
				return enFIPOwnerConstraint{}, prepEnd, false, true
			}
			ownerKind, ownerExp, ownerWork = mk, mek, mew
			finalEnd = echoEnd
		}
		return enFIPOwnerConstraint{
			ID:               id,
			Kind:             ownerKind,
			ExplicitKind:     ownerExp,
			ExplicitWorkload: ownerWork,
		}, finalEnd, true, false
	}

	afterName, usedNaming := consumeENNamingPrefix(s, cur, false, unclosedQuote)
	if usedNaming {
		id, idStart, idEnd, idQuoted, hardFail, okID := consumeENTargetIdentifier(s, afterName)
		if hardFail || !okID || (!idQuoted && isENInvalidOwnerPlaceholder(id, tctx)) {
			return enFIPOwnerConstraint{}, prepEnd, false, true
		}
		if _, hasPoss := consumeENPossessiveSuffix(s, idStart, idEnd, idQuoted, unclosedQuote); hasPoss {
			return enFIPOwnerConstraint{}, prepEnd, false, true
		}
		finalEnd := idEnd
		ownerKind, ownerExp, ownerWork := "", false, false
		for echoCount := 0; echoCount < 2; echoCount++ {
			ek2, ek2Exp, ek2Work, _, echoEnd, echoPoss, _, echoOK := consumeENKindNoun(s, finalEnd, unclosedQuote)
			if !echoOK {
				break
			}
			if echoPoss {
				return enFIPOwnerConstraint{}, prepEnd, false, true
			}
			mk, mek, mew, okMerge := mergeENOwnerKind(ownerKind, ownerExp, ownerWork, ek2, ek2Exp, ek2Work)
			if !okMerge {
				return enFIPOwnerConstraint{}, prepEnd, false, true
			}
			ownerKind, ownerExp, ownerWork = mk, mek, mew
			finalEnd = echoEnd
		}
		return enFIPOwnerConstraint{
			ID:               id,
			Kind:             ownerKind,
			ExplicitKind:     ownerExp,
			ExplicitWorkload: ownerWork,
		}, finalEnd, true, false
	}

	ipStart := skipHorizWS(s, cur)
	if _, _, ok6 := consumeENIPv6At(s, ipStart); ok6 {
		if mode == enPrepOwnerStrict {
			return enFIPOwnerConstraint{}, prepEnd, false, true
		}
		return enFIPOwnerConstraint{}, prepEnd, false, false
	}
	_, tokLow, tokStart, tokEnd, tokOK := consumeENWordOrIdent(s, cur)
	if tokOK {
		if _, isIP := isStandaloneIPAddr(s, tokStart, tokEnd); isIP {
			if mode == enPrepOwnerStrict {
				return enFIPOwnerConstraint{}, prepEnd, false, true
			}
			return enFIPOwnerConstraint{}, prepEnd, false, false
		}
	}

	id, idStart, idEnd, idQuoted, hardFail, okID := consumeENTargetIdentifier(s, cur)
	if hardFail {
		return enFIPOwnerConstraint{}, prepEnd, false, true
	}
	if !okID {
		if mode == enPrepOwnerStrict {
			return enFIPOwnerConstraint{}, prepEnd, false, true
		}
		if mode == enPrepOwnerRelational {
			if tokOK && (tokLow == "nic" || tokLow == "interface") {
				_, nwLow, _, nwEnd, nwOK := consumeENWordOrIdent(s, tokEnd)
				if nwOK && isNICLikeToken(nwLow, tctx) && matchingKindIsOnlyNIC(nwLow, tctx) {
					return enFIPOwnerConstraint{}, nwEnd, false, false
				}
			}
			return enFIPOwnerConstraint{}, prepEnd, false, true
		}
		return enFIPOwnerConstraint{}, prepEnd, false, false
	}
	if possEnd, hasPoss := consumeENPossessiveSuffix(s, idStart, idEnd, idQuoted, unclosedQuote); hasPoss {
		if tctx != nil && findWorkloadContext(tctx, id) != nil {
			return enFIPOwnerConstraint{}, prepEnd, false, true
		}
		if mode != enPrepOwnerLoose {
			return enFIPOwnerConstraint{}, prepEnd, false, true
		}
		return enFIPOwnerConstraint{}, possEnd, false, false
	}
	if ek2, ek2Exp, ek2Work, _, echoEnd, echoPoss, _, echoOK := consumeENKindNoun(s, idEnd, unclosedQuote); echoOK {
		if ek2 == KindSubnet || ek2 == KindVPC {
			if mode == enPrepOwnerStrict {
				return enFIPOwnerConstraint{}, prepEnd, false, true
			}
			return enFIPOwnerConstraint{}, echoEnd, false, false
		}
		if echoPoss || !isENWorkloadCompatibleKind(ek2) {
			return enFIPOwnerConstraint{}, prepEnd, false, true
		}
		finalEnd := echoEnd
		ownerKind, ownerExp, ownerWork := ek2, ek2Exp, ek2Work
		if ek3, ek3Exp, ek3Work, _, echoEnd2, echoPoss2, _, echoOK2 := consumeENKindNoun(s, finalEnd, unclosedQuote); echoOK2 {
			if echoPoss2 {
				return enFIPOwnerConstraint{}, prepEnd, false, true
			}
			mk, mek, mew, okMerge := mergeENOwnerKind(ownerKind, ownerExp, ownerWork, ek3, ek3Exp, ek3Work)
			if !okMerge {
				return enFIPOwnerConstraint{}, prepEnd, false, true
			}
			ownerKind, ownerExp, ownerWork = mk, mek, mew
			finalEnd = echoEnd2
		}
		return enFIPOwnerConstraint{
			ID:               id,
			Kind:             ownerKind,
			ExplicitKind:     ownerExp,
			ExplicitWorkload: ownerWork,
		}, finalEnd, true, false
	}
	if tctx != nil && findWorkloadContext(tctx, id) != nil {
		return enFIPOwnerConstraint{ID: id}, idEnd, true, false
	}
	if tctx != nil && (findSubnetContext(tctx, id) != nil || findVPCContext(tctx, id) != nil || strings.EqualFold(tctx.TenantID, id)) {
		if mode == enPrepOwnerStrict {
			return enFIPOwnerConstraint{}, prepEnd, false, true
		}
		return enFIPOwnerConstraint{}, idEnd, false, false
	}
	if advEnd, okAdv := consumeENTimeAdverbialTail(s, idStart); okAdv {
		if mode == enPrepOwnerStrict {
			return enFIPOwnerConstraint{}, prepEnd, false, true
		}
		return enFIPOwnerConstraint{}, advEnd, false, false
	}
	if isAllDigitsASCII(id) {
		if _, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(s, idEnd); ok2 && isENTimeUnitNoun(w2) && !hasImmediatePossessiveMark(s, w2Start, w2End) {
			if mode == enPrepOwnerStrict {
				return enFIPOwnerConstraint{}, prepEnd, false, true
			}
			return enFIPOwnerConstraint{}, w2End, false, false
		}
	}
	if isNICLikeToken(id, tctx) && matchingKindIsOnlyNIC(id, tctx) {
		if mode == enPrepOwnerStrict {
			return enFIPOwnerConstraint{}, prepEnd, false, true
		}
		return enFIPOwnerConstraint{}, idEnd, false, false
	}
	if !idQuoted && isENInvalidOwnerPlaceholder(id, tctx) {
		if mode != enPrepOwnerLoose {
			return enFIPOwnerConstraint{}, prepEnd, false, true
		}
		return enFIPOwnerConstraint{}, idEnd, false, false
	}
	if mode == enPrepOwnerStrict {
		return enFIPOwnerConstraint{ID: id}, idEnd, true, false
	}
	if mode == enPrepOwnerRelational && (prep == "to" || prep == "on" || prep == "onto") {
		return enFIPOwnerConstraint{ID: id}, idEnd, true, false
	}
	if (prep != "for" || mode != enPrepOwnerLoose) && (isCompoundIdentifier(id) || idQuoted) {
		return enFIPOwnerConstraint{ID: id}, idEnd, true, false
	}
	return enFIPOwnerConstraint{}, idEnd, false, false
}

func scanENFIPConstraintSpan(
	st *enClauseScanState,
	start int,
	end int,
	addrIsOwnerScoped bool,
	inBracket bool,
	out *enFIPConstraints,
	tctx *TenantContext,
) {
	s := st.s
	if start < 0 {
		start = 0
	}
	if end > len(s) {
		end = len(s)
	}
	if inBracket {
		if start >= end {
			return
		}
		_, openW := utf8.DecodeRuneInString(s[start:])
		_, closeW := utf8.DecodeLastRuneInString(s[:end])
		start += openW
		end -= closeW
	}
	if start >= end {
		return
	}
	slice := s[:end]
	bracketDepth := 0
	ownersBeforeRel := len(out.Owners)
	inRelativeClause := false
	relSawNegation := false
	relSawUnresolvedKind := false

	recordIP := func(ip string) {
		if addrIsOwnerScoped {
			out.OwnerAddrs = append(out.OwnerAddrs, ip)
		} else {
			out.FIPAddrs = append(out.FIPAddrs, ip)
		}
	}

	for pos := start; pos < end; {
		r, w := utf8.DecodeRuneInString(slice[pos:])
		if w < 1 {
			w = 1
		}
		if r == ' ' || r == '\t' || r == '\r' || r == ',' {
			pos += w
			continue
		}
		if !inBracket && bracketDepth == 0 {
			if r == ';' || r == '\n' {
				return
			}
			if r == '.' && (pos+1 >= end || slice[pos+1] == ' ' || slice[pos+1] == '\t') {
				return
			}
		}
		switch r {
		case '(', '[', '{', '（', '「', '『':
			bracketDepth++
			pos += w
			continue
		case ')', ']', '}', '）', '」', '』':
			if bracketDepth > 0 {
				bracketDepth--
			}
			pos += w
			continue
		case '”':
			pos += w
			continue
		case '’':
			if pos > start && isASCIIWordByte(slice[pos-1]) {
				pos += w
				continue
			}
		}

		if ip6, ip6End, ok6 := consumeENIPv6At(slice, pos); ok6 {
			recordIP(ip6)
			pos = ip6End
			continue
		}

		_, wLow, wStart, wEnd, wOK := consumeENWordOrIdent(slice, pos)
		if wOK && !inBracket && bracketDepth == 0 {
			if isENFIPSubordinateStopWord(wLow) && !hasImmediatePossessiveMark(slice, wStart, wEnd) {
				return
			}
			if (wLow == "instead" || wLow == "rather" || wLow == "other") && !hasImmediatePossessiveMark(slice, wStart, wEnd) {
				_, w2Low, w2Start, w2End, ok2 := consumeENWordOrIdent(slice, wEnd)
				if ok2 && !hasImmediatePossessiveMark(slice, w2Start, w2End) &&
					(((wLow == "instead" || wLow == "rather") && (w2Low == "of" || w2Low == "than")) ||
						(wLow == "other" && w2Low == "than")) {
					return
				}
			}
		}

		if wOK {
			if ip, isIP := isStandaloneIPAddr(slice, wStart, wEnd); isIP {
				recordIP(ip)
				pos = wEnd
				continue
			}
		}

		inAnyBracket := inBracket || bracketDepth > 0
		if isENConstraintTokenStart(slice, pos) {
			if lblKind, impK, impExp, impWork, valPos, lblOK := parseENConstraintLabel(slice, pos, inAnyBracket, st.unclosedQuote); lblOK {
				switch lblKind {
				case "owner":
					owner, endPos, ok := parseENStrictOwnerExpr(slice, valPos, impK, impExp, impWork, st.unclosedQuote, tctx)
					if !ok {
						out.Conflict = true
						return
					}
					out.Owners = append(out.Owners, owner)
					pos = endPos
					continue
				case "kind":
					cur := consumeENPreTargetModifiers(slice, valPos, false, st.unclosedQuote)
					k, ek, ew, _, kEnd, kPoss, kAfter, kOK := consumeENKindNoun(slice, cur, st.unclosedQuote)
					if !kOK || kPoss || !isENWorkloadCompatibleKind(k) {
						out.Conflict = true
						return
					}
					out.OwnerKinds = append(out.OwnerKinds, enFIPKindConstraint{
						Kind:             k,
						ExplicitKind:     ek,
						ExplicitWorkload: ew,
					})
					if kAfter > kEnd {
						pos = kAfter
					} else {
						pos = kEnd
					}
					continue
				case "ip":
					cur := skipHorizWS(slice, valPos)
					if ip6, ip6End, ok6 := consumeENIPv6At(slice, cur); ok6 {
						recordIP(ip6)
						pos = ip6End
						continue
					}
					_, _, ts, te, tokOK := consumeENWordOrIdent(slice, cur)
					if tokOK {
						if ip4, ok4 := isStandaloneIPAddr(slice, ts, te); ok4 {
							recordIP(ip4)
							pos = te
							continue
						}
					}
					out.Conflict = true
					return
				}
			}
		}

		if wOK && !hasImmediatePossessiveMark(slice, wStart, wEnd) {
			if wLow == "whose" {
				inRelativeClause = true
				ownersBeforeRel = len(out.Owners)
				relSawNegation = false
				relSawUnresolvedKind = false
				_, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(slice, wEnd)
				if !ok2 || hasImmediatePossessiveMark(slice, w2Start, w2End) {
					out.Conflict = true
					return
				}
				switch w2 {
				case "owner", "workload", "vm", "pod", "instance", "container", "host", "server":
					impK, impExp, impWork := "", false, false
					switch w2 {
					case "vm", "instance":
						impK, impExp = KindVirtualMachine, true
					case "pod", "container":
						impK, impExp = KindPod, true
					case "workload":
						impK, impWork = KindVirtualMachine, true
					}
					cur := skipHorizWS(slice, w2End)
					_, cw, cws, cwe, cok := consumeENWordOrIdent(slice, cur)
					if cok && !hasImmediatePossessiveMark(slice, cws, cwe) {
						if ntEnd, isNt := consumeENNtContraction(slice, cw, cwe); isNt {
							_ = ntEnd
							out.Conflict = true
							return
						}
						if cw == "is" || cw == "was" || cw == "remains" || cw == "equals" {
							afterCop := skipHorizWS(slice, cwe)
							_, nw, nws, nwe, nok := consumeENWordOrIdent(slice, afterCop)
							if nok && !hasImmediatePossessiveMark(slice, nws, nwe) && (nw == "not" || nw == "never" || nw == "no") {
								out.Conflict = true
								return
							}
							owner, endPos, ok := parseENStrictOwnerExpr(slice, afterCop, impK, impExp, impWork, st.unclosedQuote, tctx)
							if !ok {
								out.Conflict = true
								return
							}
							out.Owners = append(out.Owners, owner)
							pos = endPos
							continue
						}
					}
					if cur < len(slice) && (slice[cur] == ':' || slice[cur] == '=') {
						owner, endPos, ok := parseENStrictOwnerExpr(slice, cur+1, impK, impExp, impWork, st.unclosedQuote, tctx)
						if !ok {
							out.Conflict = true
							return
						}
						out.Owners = append(out.Owners, owner)
						pos = endPos
						continue
					}
					out.Conflict = true
					return
				case "ip", "fip", "address":
					cur := w2End
					if w2 == "ip" {
						if _, w3, w3s, w3e, ok3 := consumeENWordOrIdent(slice, w2End); ok3 && w3 == "address" && !hasImmediatePossessiveMark(slice, w3s, w3e) {
							cur = w3e
						}
					}
					cur = skipHorizWS(slice, cur)
					if cur < len(slice) && (slice[cur] == ':' || slice[cur] == '=') {
						cur = skipHorizWS(slice, cur+1)
					} else {
						_, cw, cws, cwe, cok := consumeENWordOrIdent(slice, cur)
						if !cok || hasImmediatePossessiveMark(slice, cws, cwe) {
							out.Conflict = true
							return
						}
						if _, isNt := consumeENNtContraction(slice, cw, cwe); isNt {
							out.Conflict = true
							return
						}
						if cw != "is" && cw != "was" && cw != "equals" {
							out.Conflict = true
							return
						}
						cur = skipHorizWS(slice, cwe)
					}
					if ip6, ip6End, ok6 := consumeENIPv6At(slice, cur); ok6 {
						recordIP(ip6)
						pos = ip6End
						continue
					}
					_, _, ts, te, tokOK := consumeENWordOrIdent(slice, cur)
					if tokOK {
						if ip4, ok4 := isStandaloneIPAddr(slice, ts, te); ok4 {
							recordIP(ip4)
							pos = te
							continue
						}
					}
					out.Conflict = true
					return
				}
				pos = wEnd
				continue
			}
			if wLow == "that" || wLow == "which" || wLow == "who" || wLow == "whom" || wLow == "where" {
				inRelativeClause = true
				ownersBeforeRel = len(out.Owners)
				relSawNegation = false
				relSawUnresolvedKind = false
				pos = wEnd
				continue
			}

			if ntEnd, isNt := consumeENNtContraction(slice, wLow, wEnd); isNt {
				relSawNegation = true
				pos = ntEnd
				continue
			}
			if wLow == "not" || wLow == "never" || wLow == "neither" || wLow == "nor" || wLow == "cannot" {
				relSawNegation = true
				pos = wEnd
				continue
			}
			if wLow == "no" {
				if _, w2, w2s, w2e, ok2 := consumeENWordOrIdent(slice, wEnd); ok2 && !hasImmediatePossessiveMark(slice, w2s, w2e) {
					if w2 == "owner" || w2 == "workload" || w2 == "vm" || w2 == "pod" {
						out.Conflict = true
						return
					}
				}
			}

			if isENIndefiniteConflictDet(wLow) {
				if k, _, _, _, _, _, _, kOK := consumeENKindNoun(slice, wEnd, st.unclosedQuote); kOK && isENWorkloadCompatibleKind(k) {
					out.Conflict = true
					return
				}
				if _, w2, w2s, w2e, ok2 := consumeENWordOrIdent(slice, wEnd); ok2 && !hasImmediatePossessiveMark(slice, w2s, w2e) {
					switch w2 {
					case "owner", "host", "server", "workload", "instance":
						out.Conflict = true
						return
					}
				}
			}

			isStrictPart := isENStrictOwnershipWord(wLow)
			isByStrictPart := isENByStrictOwnershipWord(wLow)
			isRelAttach := isENAttachmentRelationalWord(wLow)
			if isStrictPart || isByStrictPart || isRelAttach {
				prepScan := wEnd
				if _, mw, mws, mwe, mok := consumeENWordOrIdent(slice, prepScan); mok && !hasImmediatePossessiveMark(slice, mws, mwe) && isENMannerAdverb(mw) {
					prepScan = mwe
				}
				_, w2Low, w2Start, w2End, ok2 := consumeENWordOrIdent(slice, prepScan)
				if ok2 && !hasImmediatePossessiveMark(slice, w2Start, w2End) {
					if isByStrictPart {
						if w2Low == "by" {
							if relSawNegation {
								out.Conflict = true
								return
							}
							owner, nextPos, hasOwner, conflict := parseENOwnerAfterPrep(slice, w2End, w2Low, enPrepOwnerStrict, st.unclosedQuote, tctx)
							if conflict {
								out.Conflict = true
								return
							}
							if hasOwner {
								out.Owners = append(out.Owners, owner)
							}
							if nextPos > pos {
								pos = nextPos
							} else {
								pos = w2End
							}
							continue
						}
					} else if isStrictPart {
						isStrictPrep := false
						if strings.HasPrefix(wLow, "belong") {
							isStrictPrep = w2Low == "to"
						} else {
							isStrictPrep = w2Low == "by" || w2Low == "on" || w2Low == "for" || w2Low == "to" || w2Low == "of" || w2Low == "from"
						}
						if isStrictPrep {
							if relSawNegation {
								out.Conflict = true
								return
							}
							owner, nextPos, hasOwner, conflict := parseENOwnerAfterPrep(slice, w2End, w2Low, enPrepOwnerStrict, st.unclosedQuote, tctx)
							if conflict {
								out.Conflict = true
								return
							}
							if hasOwner {
								out.Owners = append(out.Owners, owner)
							}
							if nextPos > pos {
								pos = nextPos
							} else {
								pos = w2End
							}
							continue
						}
					} else if isRelAttach {
						isAttachPrep := false
						if wLow == "allocated" || wLow == "provisioned" {
							isAttachPrep = w2Low == "to" || w2Low == "for" || w2Low == "on" || w2Low == "onto" || w2Low == "with"
						} else {
							isAttachPrep = w2Low == "to" || w2Low == "on" || w2Low == "onto" || w2Low == "with" || w2Low == "for" || w2Low == "of" || w2Low == "from" || w2Low == "at" || w2Low == "in"
						}
						if isAttachPrep {
							if relSawNegation {
								out.Conflict = true
								return
							}
							owner, nextPos, hasOwner, conflict := parseENOwnerAfterPrep(slice, w2End, w2Low, enPrepOwnerRelational, st.unclosedQuote, tctx)
							if conflict {
								out.Conflict = true
								return
							}
							if hasOwner {
								out.Owners = append(out.Owners, owner)
							}
							if nextPos > pos {
								pos = nextPos
							} else {
								pos = w2End
							}
							continue
						}
					}
				}
				if isStrictPart && !strings.HasPrefix(wLow, "belong") {
					if relSawNegation || len(out.Owners) <= ownersBeforeRel {
						out.Conflict = true
						return
					}
					pos = wEnd
					continue
				}
			}

			if isENActiveOwnershipVerb(wLow) || ((wLow == "has" || wLow == "have" || wLow == "had") && isENClauseOrConjEnd(slice, wEnd)) {
				if isENStrictActiveVerb(wLow) || wLow == "has" || wLow == "have" || wLow == "had" {
					if relSawNegation || len(out.Owners) <= ownersBeforeRel {
						out.Conflict = true
						return
					}
				} else if relSawNegation || relSawUnresolvedKind {
					out.Conflict = true
					return
				}
				pos = wEnd
				continue
			}

			if _, w2Low, w2Start, w2End, ok2 := consumeENWordOrIdent(slice, wEnd); ok2 && !hasImmediatePossessiveMark(slice, w2Start, w2End) {
				if isENMultiWordNonOwnerPrep(wLow, w2Low) {
					pos = w2End
					continue
				}
			}

			if wLow == "on" || wLow == "of" || wLow == "for" || wLow == "from" {
				owner, nextPos, hasOwner, conflict := parseENOwnerAfterPrep(slice, wEnd, wLow, enPrepOwnerLoose, st.unclosedQuote, tctx)
				if conflict {
					out.Conflict = true
					return
				}
				if hasOwner {
					if relSawNegation && inRelativeClause {
						out.Conflict = true
						return
					}
					out.Owners = append(out.Owners, owner)
				}
				if nextPos > pos {
					pos = nextPos
				} else {
					pos = wEnd
				}
				continue
			}
		}

		if isENConstraintTokenStart(slice, pos) {
			if k, ek, ew, _, _, kPoss, kAfter, kOK := consumeENKindNoun(slice, pos, st.unclosedQuote); kOK {
				if kPoss {
					out.Conflict = true
					return
				}
				if k == KindSubnet || k == KindVPC {
					afterName, _ := consumeENNamingPrefix(slice, kAfter, true, st.unclosedQuote)
					if _, _, idEnd, _, hardFail, okID := consumeENTargetIdentifier(slice, afterName); okID && !hardFail {
						pos = idEnd
					} else {
						pos = kAfter
					}
					continue
				}
				if isENWorkloadCompatibleKind(k) {
					afterSep := skipOptionalColonOrEquals(slice, kAfter)
					afterName, usedNaming := consumeENNamingPrefix(slice, afterSep, true, st.unclosedQuote)
					id, idStart, idEnd, idQuoted, hardFail, okID := consumeENTargetIdentifier(slice, afterName)
					if okID && !idQuoted && (isENOwnershipVerbWord(id) || isENInvalidOwnerPlaceholder(id, tctx)) {
						okID = false
					}
					if hardFail {
						if usedNaming {
							out.Conflict = true
							return
						}
						pos = kAfter
						continue
					}
					if okID && (usedNaming || idQuoted || isCompoundIdentifier(id) ||
						(tctx != nil && findWorkloadContext(tctx, id) != nil) ||
						(inAnyBracket && isENBracketItemEnd(slice, idEnd))) {
						if _, hasPoss := consumeENPossessiveSuffix(slice, idStart, idEnd, idQuoted, st.unclosedQuote); hasPoss {
							out.Conflict = true
							return
						}
						ownerKind, ownerExp, ownerWork := k, ek, ew
						finalEnd := idEnd
						for echoCount := 0; echoCount < 2; echoCount++ {
							ek2, ek2Exp, ek2Work, _, echoEnd, echoPoss, _, echoOK := consumeENKindNoun(slice, finalEnd, st.unclosedQuote)
							if !echoOK {
								break
							}
							if echoPoss {
								out.Conflict = true
								return
							}
							mk, mek, mew, okMerge := mergeENOwnerKind(ownerKind, ownerExp, ownerWork, ek2, ek2Exp, ek2Work)
							if !okMerge {
								out.Conflict = true
								return
							}
							ownerKind, ownerExp, ownerWork = mk, mek, mew
							finalEnd = echoEnd
						}
						out.Owners = append(out.Owners, enFIPOwnerConstraint{
							ID:               id,
							Kind:             ownerKind,
							ExplicitKind:     ownerExp,
							ExplicitWorkload: ownerWork,
						})
						pos = finalEnd
						continue
					}
					if usedNaming {
						out.Conflict = true
						return
					}
					if inAnyBracket && isENBracketItemEnd(slice, kAfter) {
						out.OwnerKinds = append(out.OwnerKinds, enFIPKindConstraint{
							Kind:             k,
							ExplicitKind:     ek,
							ExplicitWorkload: ew,
						})
						pos = kAfter
						continue
					}
					if inRelativeClause {
						relSawUnresolvedKind = true
					}
					pos = kAfter
					continue
				}
			}

			id, idStart, idEnd, idQuoted, _, okID := consumeENTargetIdentifier(slice, pos)
			if okID {
				if possEnd, hasPoss := consumeENPossessiveSuffix(slice, idStart, idEnd, idQuoted, st.unclosedQuote); hasPoss {
					if tctx != nil && findWorkloadContext(tctx, id) != nil {
						out.Conflict = true
						return
					}
					if inRelativeClause && isENInvalidOwnerPlaceholder(id, tctx) {
						out.Conflict = true
						return
					}
					pos = possEnd
					continue
				}
				if ek2, ek2Exp, ek2Work, _, echoEnd, echoPoss, _, echoOK := consumeENKindNoun(slice, idEnd, st.unclosedQuote); echoOK {
					if ek2 == KindSubnet || ek2 == KindVPC {
						pos = echoEnd
						continue
					}
					if isENWorkloadCompatibleKind(ek2) {
						if !idQuoted && isENInvalidOwnerPlaceholder(id, tctx) {
							out.Conflict = true
							return
						}
						if idQuoted || isCompoundIdentifier(id) || (tctx != nil && findWorkloadContext(tctx, id) != nil) {
							if echoPoss {
								out.Conflict = true
								return
							}
							ownerKind, ownerExp, ownerWork := ek2, ek2Exp, ek2Work
							finalEnd := echoEnd
							if ek3, ek3Exp, ek3Work, _, echoEnd2, echoPoss2, _, echoOK2 := consumeENKindNoun(slice, finalEnd, st.unclosedQuote); echoOK2 {
								if echoPoss2 {
									out.Conflict = true
									return
								}
								mk, mek, mew, okMerge := mergeENOwnerKind(ownerKind, ownerExp, ownerWork, ek3, ek3Exp, ek3Work)
								if !okMerge {
									out.Conflict = true
									return
								}
								ownerKind, ownerExp, ownerWork = mk, mek, mew
								finalEnd = echoEnd2
							}
							out.Owners = append(out.Owners, enFIPOwnerConstraint{
								ID:               id,
								Kind:             ownerKind,
								ExplicitKind:     ownerExp,
								ExplicitWorkload: ownerWork,
							})
							pos = finalEnd
							continue
						}
					} else if ek2 == KindVolume && (idQuoted || isCompoundIdentifier(id) || (tctx != nil && findWorkloadContext(tctx, id) != nil)) {
						out.Conflict = true
						return
					} else if ek2 == KindFloatingIP && tctx != nil && findWorkloadContext(tctx, id) != nil {
						out.Owners = append(out.Owners, enFIPOwnerConstraint{ID: id})
						pos = echoEnd
						continue
					}
				}
				if tctx != nil && findWorkloadContext(tctx, id) != nil {
					out.Owners = append(out.Owners, enFIPOwnerConstraint{ID: id})
					pos = idEnd
					continue
				}
				if idQuoted && idEnd > pos {
					pos = idEnd
					continue
				}
			}
		}

		if wOK && wEnd > pos {
			pos = wEnd
		} else {
			pos += w
		}
	}
}

func validateENFIPConstraints(c enFIPConstraints, tctx *TenantContext) (string, bool, bool, bool) {
	if c.Conflict {
		return "", false, false, false
	}
	var uniqFIP string
	for _, ip := range c.FIPAddrs {
		if uniqFIP == "" {
			uniqFIP = ip
		} else if uniqFIP != ip {
			return "", false, false, false
		}
	}
	effKind, effExp, effWork := "", false, false
	for _, o := range c.Owners {
		if o.Kind != "" || o.ExplicitKind || o.ExplicitWorkload {
			mk, mek, mew, ok := mergeENOwnerKind(effKind, effExp, effWork, o.Kind, o.ExplicitKind, o.ExplicitWorkload)
			if !ok {
				return "", false, false, false
			}
			effKind, effExp, effWork = mk, mek, mew
		}
	}
	for _, k := range c.OwnerKinds {
		mk, mek, mew, ok := mergeENOwnerKind(effKind, effExp, effWork, k.Kind, k.ExplicitKind, k.ExplicitWorkload)
		if !ok {
			return "", false, false, false
		}
		effKind, effExp, effWork = mk, mek, mew
	}
	if tctx == nil {
		var seenID string
		for _, o := range c.Owners {
			lowID := strings.ToLower(strings.TrimSpace(o.ID))
			if seenID == "" {
				seenID = lowID
			} else if seenID != lowID {
				return "", false, false, false
			}
		}
		return effKind, effExp, effWork, true
	}

	hasWorkloads := len(tctx.Workloads) > 0
	var resolvedOwner *WorkloadContext
	var unresolvedOwnerID string
	for _, o := range c.Owners {
		lowID := strings.ToLower(strings.TrimSpace(o.ID))
		wl := findWorkloadContext(tctx, lowID)
		if wl == nil {
			if hasWorkloads || len(matchingResourceKinds(tctx, lowID)) > 0 {
				return "", false, false, false
			}
			if unresolvedOwnerID == "" {
				unresolvedOwnerID = lowID
			} else if unresolvedOwnerID != lowID {
				return "", false, false, false
			}
			continue
		}
		if o.ExplicitKind && workloadContextKind(wl) != o.Kind {
			return "", false, false, false
		}
		if resolvedOwner == nil {
			resolvedOwner = wl
		} else if resolvedOwner != wl {
			return "", false, false, false
		}
	}
	if effExp && resolvedOwner != nil && workloadContextKind(resolvedOwner) != effKind {
		return "", false, false, false
	}
	if uniqFIP != "" && hasWorkloads {
		ipOwners := findWorkloadsByFloatingIP(tctx, uniqFIP)
		if len(ipOwners) != 1 {
			return "", false, false, false
		}
		ipOwner := ipOwners[0]
		if effExp && workloadContextKind(ipOwner) != effKind {
			return "", false, false, false
		}
		if resolvedOwner == nil {
			resolvedOwner = ipOwner
		} else if resolvedOwner != ipOwner {
			return "", false, false, false
		}
	}
	if hasWorkloads {
		for _, oip := range c.OwnerAddrs {
			if resolvedOwner == nil || !workloadOwnsAnyIP(resolvedOwner, oip) {
				return "", false, false, false
			}
			if uniqFIP != "" && oip != uniqFIP && isKnownFloatingIPInTenant(tctx, oip) {
				return "", false, false, false
			}
		}
	}
	return effKind, effExp, effWork, true
}

func resolveENOwnedFloatingIPAfterPossessive(
	st *enClauseScanState,
	spanStart int,
	targetPhraseStart int,
	possEnd int,
	ownerID string,
	ownerKind string,
	ownerExp bool,
	ownerWork bool,
	ownerParens [][2]int,
	tctx *TenantContext,
) (enBoundDeleteMatch, bool) {
	s := st.s
	afterMods := consumeENPreTargetModifiers(s, possEnd, true, st.unclosedQuote)
	fipKind, _, _, fipStart, fipEnd, fipHasPoss, _, ok := consumeENKindNoun(s, afterMods, st.unclosedQuote)
	if !ok || fipKind != KindFloatingIP || fipHasPoss {
		return enBoundDeleteMatch{}, false
	}
	status, _, fipPhraseEnd, _, fipParens := classifyENPostTargetTail(st, fipStart, fipEnd, false, true)
	if status != enTailConfirmedEnd {
		return enBoundDeleteMatch{}, false
	}
	constraints := enFIPConstraints{
		Owners: []enFIPOwnerConstraint{
			{
				ID:               ownerID,
				Kind:             ownerKind,
				ExplicitKind:     ownerExp,
				ExplicitWorkload: ownerWork,
			},
		},
	}
	for _, span := range ownerParens {
		scanENFIPConstraintSpan(st, span[0], span[1], true, true, &constraints, tctx)
	}
	for _, span := range fipParens {
		scanENFIPConstraintSpan(st, span[0], span[1], false, true, &constraints, tctx)
	}
	clauseEnd := advanceToClauseEnd(s, fipPhraseEnd, st.depths)
	scanENFIPConstraintSpan(st, fipPhraseEnd, clauseEnd, false, false, &constraints, tctx)
	effKind, effExp, effWork, valid := validateENFIPConstraints(constraints, tctx)
	if !valid {
		return enBoundDeleteMatch{}, false
	}
	return enBoundDeleteMatch{
		SpanStart:             spanStart,
		SpanEnd:               fipPhraseEnd,
		TargetPhraseStart:     targetPhraseStart,
		TargetPhraseEnd:       fipPhraseEnd,
		Target:                ownerID,
		Kind:                  KindFloatingIP,
		ExplicitKind:          true,
		ExplicitWorkload:      false,
		OwnerKind:             effKind,
		OwnerExplicitKind:     effExp,
		OwnerExplicitWorkload: effWork,
	}, true
}

func resolveENTargetAndTail(
	st *enClauseScanState,
	spanStart int,
	targetPhraseStart int,
	id string,
	idStart int,
	idEnd int,
	idQuoted bool,
	kind string,
	expKind bool,
	expWork bool,
	tctx *TenantContext,
) (enBoundDeleteMatch, int, bool) {
	allowOf := expKind || expWork || isCompoundIdentifier(id)
	status, possEnd, phraseEnd, hadNonParenDesc, parens := classifyENPostTargetTail(st, idStart, idEnd, idQuoted, allowOf)
	switch status {
	case enTailConfirmedEnd:
		var ownerKind string
		var ownerExp, ownerWork bool
		if canonIP, isIP := isStandaloneIPString(id); kind == KindFloatingIP || isIP {
			var constraints enFIPConstraints
			if isIP {
				constraints.FIPAddrs = append(constraints.FIPAddrs, canonIP)
			} else {
				constraints.Owners = append(constraints.Owners, enFIPOwnerConstraint{ID: id})
			}
			for _, span := range parens {
				scanENFIPConstraintSpan(st, span[0], span[1], false, true, &constraints, tctx)
			}
			clauseEnd := advanceToClauseEnd(st.s, phraseEnd, st.depths)
			scanENFIPConstraintSpan(st, phraseEnd, clauseEnd, false, false, &constraints, tctx)
			effKind, effExp, effWork, valid := validateENFIPConstraints(constraints, tctx)
			if !valid {
				return enBoundDeleteMatch{}, 0, true
			}
			ownerKind, ownerExp, ownerWork = effKind, effExp, effWork
		}
		return enBoundDeleteMatch{
			SpanStart:             spanStart,
			SpanEnd:               phraseEnd,
			TargetPhraseStart:     targetPhraseStart,
			TargetPhraseEnd:       phraseEnd,
			Target:                id,
			Kind:                  kind,
			ExplicitKind:          expKind,
			ExplicitWorkload:      expWork,
			OwnerKind:             ownerKind,
			OwnerExplicitKind:     ownerExp,
			OwnerExplicitWorkload: ownerWork,
		}, phraseEnd, false
	case enTailPossessive:
		if !hadNonParenDesc && isENWorkloadCompatibleKind(kind) {
			if match, ok := resolveENOwnedFloatingIPAfterPossessive(st, spanStart, targetPhraseStart, possEnd, id, kind, expKind, expWork, parens, tctx); ok {
				return match, match.SpanEnd, false
			}
		}
		return enBoundDeleteMatch{}, 0, true
	default:
		return enBoundDeleteMatch{}, 0, true
	}
}

func parseENFIPPrepPhrase(
	st *enClauseScanState,
	spanStart int,
	targetPhraseStart int,
	fipEnd int,
	tctx *TenantContext,
) (enBoundDeleteMatch, int, bool, bool) {
	s := st.s
	pos := fipEnd
	var fipParens [][2]int
	for {
		wsPos := skipHorizWS(s, pos)
		bPos, isBracket := isBracketOpenRuneAt(s, wsPos)
		if !isBracket {
			break
		}
		closeEnd, ok := scanBalancedBracketSpan(s, bPos, st.lastSingleClose)
		if !ok {
			return enBoundDeleteMatch{}, 0, true, true
		}
		if _, hasPoss := consumeENPossessiveSuffix(s, bPos, closeEnd, false, st.unclosedQuote); hasPoss {
			return enBoundDeleteMatch{}, 0, true, true
		}
		fipParens = append(fipParens, [2]int{bPos, closeEnd})
		pos = closeEnd
	}
	_, prep, prepStart, prepEnd, prepOK := consumeENWordOrIdent(s, pos)
	if !prepOK || (prep != "on" && prep != "of" && prep != "for" && prep != "from") || hasImmediatePossessiveMark(s, prepStart, prepEnd) {
		return enBoundDeleteMatch{}, 0, false, false
	}
	cur := consumeENPreTargetModifiers(s, prepEnd, false, st.unclosedQuote)
	ownerKind := ""
	ownerExp := false
	ownerWork := false
	hasOwnerKind := false
	if k, ek, ew, _, _, kPoss, kAfter, kOK := consumeENKindNoun(s, cur, st.unclosedQuote); kOK {
		if kPoss || !isENWorkloadCompatibleKind(k) {
			return enBoundDeleteMatch{}, 0, true, true
		}
		ownerKind = k
		ownerExp = ek
		ownerWork = ew
		hasOwnerKind = true
		cur = kAfter
	}
	cur, _ = consumeENNamingPrefix(s, cur, hasOwnerKind, st.unclosedQuote)
	id, idStart, idEnd, idQuoted, hardFail, okID := consumeENTargetIdentifier(s, cur)
	if hardFail || !okID {
		return enBoundDeleteMatch{}, 0, true, true
	}
	lastStart, headEnd, lastQuoted := idStart, idEnd, idQuoted
	if _, hasPoss := consumeENPossessiveSuffix(s, idStart, idEnd, idQuoted, st.unclosedQuote); hasPoss {
		return enBoundDeleteMatch{}, 0, true, true
	}
	if ek, ekExp, ekWork, echoStart, echoEnd, echoPoss, _, echoOK := consumeENKindNoun(s, headEnd, st.unclosedQuote); echoOK {
		if echoPoss {
			return enBoundDeleteMatch{}, 0, true, true
		}
		mk, mek, mew, okMerge := mergeENOwnerKind(ownerKind, ownerExp, ownerWork, ek, ekExp, ekWork)
		if !okMerge {
			return enBoundDeleteMatch{}, 0, true, true
		}
		ownerKind, ownerExp, ownerWork = mk, mek, mew
		lastStart, headEnd, lastQuoted = echoStart, echoEnd, false
	}
	status, _, phraseEnd, _, ownerParens := classifyENPostTargetTail(st, lastStart, headEnd, lastQuoted, true)
	if status != enTailConfirmedEnd {
		return enBoundDeleteMatch{}, 0, true, true
	}
	constraints := enFIPConstraints{
		Owners: []enFIPOwnerConstraint{
			{
				ID:               id,
				Kind:             ownerKind,
				ExplicitKind:     ownerExp,
				ExplicitWorkload: ownerWork,
			},
		},
	}
	for _, span := range fipParens {
		scanENFIPConstraintSpan(st, span[0], span[1], false, true, &constraints, tctx)
	}
	for _, span := range ownerParens {
		scanENFIPConstraintSpan(st, span[0], span[1], true, true, &constraints, tctx)
	}
	clauseEnd := advanceToClauseEnd(s, phraseEnd, st.depths)
	scanENFIPConstraintSpan(st, phraseEnd, clauseEnd, false, false, &constraints, tctx)
	effKind, effExp, effWork, valid := validateENFIPConstraints(constraints, tctx)
	if !valid {
		return enBoundDeleteMatch{}, 0, true, true
	}
	return enBoundDeleteMatch{
		SpanStart:             spanStart,
		SpanEnd:               phraseEnd,
		TargetPhraseStart:     targetPhraseStart,
		TargetPhraseEnd:       phraseEnd,
		Target:                id,
		Kind:                  KindFloatingIP,
		ExplicitKind:          true,
		ExplicitWorkload:      false,
		OwnerKind:             effKind,
		OwnerExplicitKind:     effExp,
		OwnerExplicitWorkload: effWork,
	}, phraseEnd, false, true
}

func parseENPostVerbTarget(
	st *enClauseScanState,
	spanStart int,
	verbEnd int,
	presetKind string,
	presetExpKind bool,
	presetExpWork bool,
	hasPresetKind bool,
	tctx *TenantContext,
) (enBoundDeleteMatch, int, bool) {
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
		return resolveENTargetAndTail(st, spanStart, targetPhraseStart, id, lastStart, headEnd, lastQuoted, presetKind, presetExpKind, presetExpWork, tctx)
	}
	if k, ek, ew, _, kEnd, kPoss, _, kOK := consumeENKindNoun(s, cur, st.unclosedQuote); kOK {
		if kPoss {
			return enBoundDeleteMatch{}, 0, true
		}
		if k == KindFloatingIP {
			if match, nextPos, blocked, matchedPrep := parseENFIPPrepPhrase(st, spanStart, targetPhraseStart, kEnd, tctx); matchedPrep {
				return match, nextPos, blocked
			}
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
		return resolveENTargetAndTail(st, spanStart, targetPhraseStart, id, lastStart, headEnd, lastQuoted, k, ek, ew, tctx)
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
	return resolveENTargetAndTail(st, spanStart, targetPhraseStart, id, lastStart, headEnd, lastQuoted, kind, expKind, expWork, tctx)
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
	st := newENClauseScanState(cleaned)
	var matches []enBoundDeleteMatch
	for pos := 0; pos < len(cleaned); {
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
					match, nextPos, blocked := parseENPostVerbTarget(st, kStart, vEnd, k, ek, ew, true, tctx)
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
			match, nextPos, blocked := parseENPostVerbTarget(st, wStart, wEnd, "", false, false, false, tctx)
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
