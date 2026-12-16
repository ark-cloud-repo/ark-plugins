package compiler

import (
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
	SpanStart         int
	SpanEnd           int
	TargetPhraseStart int
	TargetPhraseEnd   int
	Target            string
	Kind              string
	ExplicitKind      bool
	ExplicitWorkload  bool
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

func skipImmediateTrailingPossessive(s string, pos int) int {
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
	if rest[0] == '\'' && isENPossessiveFollowByteOK(s, pos+1) && !hasClosingQuoteAhead(s, pos+1, '\'') {
		return pos + 1
	}
	if strings.HasPrefix(rest, "’") && isENPossessiveFollowByteOK(s, pos+len("’")) {
		return pos + len("’")
	}
	return pos
}

func computeUnclosedSingleQuoteMask(s string) []bool {
	mask := make([]bool, len(s))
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
				i = skipImmediateTrailingPossessive(s, i)
			}
			continue
		}
		switch r {
		case '"', '`':
			if hasClosingQuoteAhead(s, i+w, r) {
				activeQuote = r
			}
		case '“':
			if hasClosingQuoteAhead(s, i+w, '”') {
				activeQuote = r
			}
		case '‘':
			if hasClosingQuoteAhead(s, i+w, '’') {
				activeQuote = r
			}
		case '\'':
			if i == 0 || !isASCIIWordByte(s[i-1]) {
				if hasClosingQuoteAhead(s, i+w, '\'') {
					activeQuote = '\''
				} else {
					for j := i; j < len(s); j++ {
						mask[j] = true
					}
					return mask
				}
			}
		}
		i += w
	}
	return mask
}

func scanBalancedBracketSpan(s string, openPos int) (int, bool) {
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
				i = skipImmediateTrailingPossessive(s, i)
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
			i = skipImmediateTrailingPossessive(s, i+w)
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

func hasBalancedTailDelimiters(s string) bool {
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
				i = skipImmediateTrailingPossessive(s, i)
			}
			continue
		}
		switch r {
		case '(', '[', '{', '（', '「', '『':
			stack = append(stack, r)
		case ')', ']', '}', '）', '」', '』':
			if len(stack) == 0 {
				return false
			}
			top := stack[len(stack)-1]
			if (top == '(' && r != ')') ||
				(top == '[' && r != ']') ||
				(top == '{' && r != '}') ||
				(top == '（' && r != '）') ||
				(top == '「' && r != '」') ||
				(top == '『' && r != '』') {
				return false
			}
			stack = stack[:len(stack)-1]
			i = skipImmediateTrailingPossessive(s, i+w)
			continue
		case '"', '`', '“', '‘':
			activeQuote = r
		case '”':
			return false
		case '’':
			if i == 0 || !isASCIIWordByte(s[i-1]) {
				return false
			}
		case '\'':
			if i == 0 || !isASCIIWordByte(s[i-1]) {
				if hasClosingQuoteAhead(s, i+w, '\'') {
					activeQuote = '\''
				} else {
					return false
				}
			}
		}
		i += w
	}
	return len(stack) == 0 && activeQuote == 0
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

func isENConfirmedBoundaryAfter(s string, pos int, allowOf bool, unclosedQuote []bool) bool {
	p := skipHorizWS(s, pos)
	if p >= len(s) {
		return true
	}
	switch s[p] {
	case '.', '!', '?', ';':
		return hasBalancedTailDelimiters(s[p+1:])
	case ',':
		afterComma := skipHorizWS(s, p+1)
		if afterComma >= len(s) {
			return true
		}
		switch s[afterComma] {
		case '.', '!', '?', ';':
			return hasBalancedTailDelimiters(s[afterComma+1:])
		}
		return isConfirmedENPostTargetAdjunct(s, afterComma, allowOf, unclosedQuote)
	}
	return isConfirmedENPostTargetAdjunct(s, p, allowOf, unclosedQuote)
}

func consumeENTimeAdverbialTail(s string, pos int, unclosedQuote []bool) (int, bool) {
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

func isConfirmedENPostTargetAdjunct(s string, pos int, allowOf bool, unclosedQuote []bool) bool {
	p := skipHorizWS(s, pos)
	if p >= len(s) || !hasBalancedTailDelimiters(s[p:]) {
		return false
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
			return isENConfirmedBoundaryAfter(s, afterPart, allowOf, unclosedQuote)
		}
		_, pw1, pw1Start, pw1End, okPW := consumeENWordOrIdent(s, afterPart)
		if okPW && !hasImmediatePossessiveMark(s, pw1Start, pw1End) {
			if isENSingleWordPrep(pw1, allowOf) || isENRelativeOrSubordinateIntroducer(pw1) || isENPoliteOrTimeEndAdverb(pw1) {
				return isENConfirmedBoundaryAfter(s, afterPart, allowOf, unclosedQuote)
			}
			if _, pw2, pw2Start, pw2End, okPW2 := consumeENWordOrIdent(s, pw1End); okPW2 && !hasImmediatePossessiveMark(s, pw2Start, pw2End) {
				if isENMultiWordPrep(pw1, pw2) {
					return isENConfirmedBoundaryAfter(s, afterPart, allowOf, unclosedQuote)
				}
			}
		}
		if advEnd, okAdv := consumeENTimeAdverbialTail(s, afterPart, unclosedQuote); okAdv {
			return isENConfirmedBoundaryAfter(s, advEnd, allowOf, unclosedQuote)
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
		return isENConfirmedBoundaryAfter(s, advEnd, allowOf, unclosedQuote)
	}
	return false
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
	s string,
	lastTokStart int,
	headEnd int,
	lastQuoted bool,
	allowOf bool,
	unclosedQuote []bool,
) (enTailStatus, int, int, bool) {
	if possEnd, ok := consumeENPossessiveSuffix(s, lastTokStart, headEnd, lastQuoted, unclosedQuote); ok {
		return enTailPossessive, possEnd, headEnd, false
	}
	pos := headEnd
	phraseEnd := headEnd
	sawDescriptor := false
	for {
		wsPos := skipHorizWS(s, pos)
		if wsPos >= len(s) {
			if sawDescriptor {
				return enTailAmbiguousFailClosed, 0, phraseEnd, true
			}
			return enTailConfirmedEnd, 0, phraseEnd, false
		}
		if bPos, isBracket := isBracketOpenRuneAt(s, wsPos); isBracket {
			closeEnd, ok := scanBalancedBracketSpan(s, bPos)
			if !ok {
				return enTailAmbiguousFailClosed, 0, phraseEnd, sawDescriptor
			}
			if !sawDescriptor {
				phraseEnd = closeEnd
			}
			if possEnd, ok := consumeENPossessiveSuffix(s, bPos, closeEnd, false, unclosedQuote); ok {
				return enTailPossessive, possEnd, phraseEnd, sawDescriptor
			}
			pos = closeEnd
			continue
		}
		pos = wsPos
		switch s[pos] {
		case '.', '!', '?', ';':
			if sawDescriptor || !hasBalancedTailDelimiters(s[pos+1:]) {
				return enTailAmbiguousFailClosed, 0, phraseEnd, sawDescriptor
			}
			return enTailConfirmedEnd, 0, phraseEnd, false
		case ',':
			if sawDescriptor {
				return enTailAmbiguousFailClosed, 0, phraseEnd, true
			}
			afterComma := skipHorizWS(s, pos+1)
			if afterComma >= len(s) {
				return enTailConfirmedEnd, 0, phraseEnd, false
			}
			switch s[afterComma] {
			case '.', '!', '?', ';':
				if !hasBalancedTailDelimiters(s[afterComma+1:]) {
					return enTailAmbiguousFailClosed, 0, phraseEnd, false
				}
				return enTailConfirmedEnd, 0, phraseEnd, false
			}
			if isConfirmedENPostTargetAdjunct(s, afterComma, allowOf, unclosedQuote) {
				return enTailConfirmedEnd, 0, phraseEnd, false
			}
			return enTailAmbiguousFailClosed, 0, phraseEnd, false
		}
		if !sawDescriptor && isConfirmedENPostTargetAdjunct(s, pos, allowOf, unclosedQuote) {
			return enTailConfirmedEnd, 0, phraseEnd, false
		}
		r, _ := utf8.DecodeRuneInString(s[pos:])
		if r == '"' || r == '`' || r == '\'' || r == '“' || r == '‘' {
			_, qStart, qEnd, qQuoted, qHardFail, qOK := consumeENTargetIdentifier(s, pos)
			if qHardFail || !qOK {
				return enTailAmbiguousFailClosed, 0, phraseEnd, sawDescriptor
			}
			sawDescriptor = true
			if possEnd, ok := consumeENPossessiveSuffix(s, qStart, qEnd, qQuoted, unclosedQuote); ok {
				return enTailPossessive, possEnd, phraseEnd, true
			}
			pos = qEnd
			continue
		}
		_, _, wStart, wEnd, wOK := consumeENWordOrIdent(s, pos)
		if !wOK {
			return enTailAmbiguousFailClosed, 0, phraseEnd, sawDescriptor
		}
		sawDescriptor = true
		if possEnd, ok := consumeENPossessiveSuffix(s, wStart, wEnd, false, unclosedQuote); ok {
			return enTailPossessive, possEnd, phraseEnd, true
		}
		pos = wEnd
	}
}

func resolveENOwnedFloatingIPAfterPossessive(
	s string,
	spanStart int,
	targetPhraseStart int,
	possEnd int,
	ownerID string,
	unclosedQuote []bool,
) (enBoundDeleteMatch, bool) {
	afterMods := consumeENPreTargetModifiers(s, possEnd, true, unclosedQuote)
	fipKind, _, _, fipStart, fipEnd, fipHasPoss, nextPos, ok := consumeENKindNoun(s, afterMods, unclosedQuote)
	if !ok || fipKind != KindFloatingIP || fipHasPoss {
		return enBoundDeleteMatch{}, false
	}
	status, _, fipPhraseEnd, _ := classifyENPostTargetTail(s, fipStart, fipEnd, false, true, unclosedQuote)
	if status != enTailConfirmedEnd {
		return enBoundDeleteMatch{}, false
	}
	_ = nextPos
	return enBoundDeleteMatch{
		SpanStart:         spanStart,
		SpanEnd:           fipPhraseEnd,
		TargetPhraseStart: targetPhraseStart,
		TargetPhraseEnd:   fipPhraseEnd,
		Target:            ownerID,
		Kind:              KindFloatingIP,
		ExplicitKind:      true,
		ExplicitWorkload:  false,
	}, true
}

func resolveENTargetAndTail(
	s string,
	spanStart int,
	targetPhraseStart int,
	id string,
	idStart int,
	idEnd int,
	idQuoted bool,
	kind string,
	expKind bool,
	expWork bool,
	unclosedQuote []bool,
) (enBoundDeleteMatch, int, bool) {
	allowOf := expKind || expWork || isCompoundIdentifier(id)
	status, possEnd, phraseEnd, hadNonParenDesc := classifyENPostTargetTail(s, idStart, idEnd, idQuoted, allowOf, unclosedQuote)
	switch status {
	case enTailConfirmedEnd:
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
	case enTailPossessive:
		if !hadNonParenDesc && isENWorkloadCompatibleKind(kind) {
			if match, ok := resolveENOwnedFloatingIPAfterPossessive(s, spanStart, targetPhraseStart, possEnd, id, unclosedQuote); ok {
				return match, match.SpanEnd, false
			}
		}
		return enBoundDeleteMatch{}, 0, true
	default:
		return enBoundDeleteMatch{}, 0, true
	}
}

func parseENFIPPrepPhrase(
	s string,
	spanStart int,
	targetPhraseStart int,
	fipEnd int,
	unclosedQuote []bool,
) (enBoundDeleteMatch, int, bool, bool) {
	pos := fipEnd
	for {
		wsPos := skipHorizWS(s, pos)
		bPos, isBracket := isBracketOpenRuneAt(s, wsPos)
		if !isBracket {
			break
		}
		closeEnd, ok := scanBalancedBracketSpan(s, bPos)
		if !ok {
			return enBoundDeleteMatch{}, 0, true, true
		}
		if _, hasPoss := consumeENPossessiveSuffix(s, bPos, closeEnd, false, unclosedQuote); hasPoss {
			return enBoundDeleteMatch{}, 0, true, true
		}
		pos = closeEnd
	}
	_, prep, prepStart, prepEnd, prepOK := consumeENWordOrIdent(s, pos)
	if !prepOK || (prep != "on" && prep != "of" && prep != "for" && prep != "from") || hasImmediatePossessiveMark(s, prepStart, prepEnd) {
		return enBoundDeleteMatch{}, 0, false, false
	}
	cur := consumeENPreTargetModifiers(s, prepEnd, false, unclosedQuote)
	ownerKind := ""
	hasOwnerKind := false
	if k, _, _, _, _, kPoss, kAfter, kOK := consumeENKindNoun(s, cur, unclosedQuote); kOK {
		if kPoss || !isENWorkloadCompatibleKind(k) {
			return enBoundDeleteMatch{}, 0, true, true
		}
		ownerKind = k
		hasOwnerKind = true
		cur = kAfter
	}
	_ = ownerKind
	cur, _ = consumeENNamingPrefix(s, cur, hasOwnerKind, unclosedQuote)
	id, idStart, idEnd, idQuoted, hardFail, okID := consumeENTargetIdentifier(s, cur)
	if hardFail || !okID {
		return enBoundDeleteMatch{}, 0, true, true
	}
	lastStart, headEnd, lastQuoted := idStart, idEnd, idQuoted
	if _, hasPoss := consumeENPossessiveSuffix(s, idStart, idEnd, idQuoted, unclosedQuote); hasPoss {
		return enBoundDeleteMatch{}, 0, true, true
	}
	if ek, _, _, echoStart, echoEnd, echoPoss, _, echoOK := consumeENKindNoun(s, headEnd, unclosedQuote); echoOK {
		if echoPoss || !isENWorkloadCompatibleKind(ek) {
			return enBoundDeleteMatch{}, 0, true, true
		}
		lastStart, headEnd, lastQuoted = echoStart, echoEnd, false
	}
	status, _, phraseEnd, _ := classifyENPostTargetTail(s, lastStart, headEnd, lastQuoted, true, unclosedQuote)
	if status != enTailConfirmedEnd {
		return enBoundDeleteMatch{}, 0, true, true
	}
	return enBoundDeleteMatch{
		SpanStart:         spanStart,
		SpanEnd:           phraseEnd,
		TargetPhraseStart: targetPhraseStart,
		TargetPhraseEnd:   phraseEnd,
		Target:            id,
		Kind:              KindFloatingIP,
		ExplicitKind:      true,
		ExplicitWorkload:  false,
	}, phraseEnd, false, true
}

func parseENPostVerbTarget(
	s string,
	spanStart int,
	verbEnd int,
	presetKind string,
	presetExpKind bool,
	presetExpWork bool,
	hasPresetKind bool,
	unclosedQuote []bool,
) (enBoundDeleteMatch, int, bool) {
	targetPhraseStart := verbEnd
	if hasPresetKind {
		targetPhraseStart = spanStart
	}
	cur := consumeENPreTargetModifiers(s, verbEnd, false, unclosedQuote)
	if hasPresetKind {
		cur, _ = consumeENNamingPrefix(s, cur, false, unclosedQuote)
		id, idStart, idEnd, idQuoted, hardFail, okID := consumeENTargetIdentifier(s, cur)
		if hardFail || !okID {
			return enBoundDeleteMatch{}, 0, true
		}
		lastStart, headEnd, lastQuoted := idStart, idEnd, idQuoted
		if _, hasPoss := consumeENPossessiveSuffix(s, idStart, idEnd, idQuoted, unclosedQuote); !hasPoss {
			if ek, _, _, echoStart, echoEnd, _, _, echoOK := consumeENKindNoun(s, headEnd, unclosedQuote); echoOK && ek == presetKind {
				lastStart, headEnd, lastQuoted = echoStart, echoEnd, false
			}
		}
		return resolveENTargetAndTail(s, spanStart, targetPhraseStart, id, lastStart, headEnd, lastQuoted, presetKind, presetExpKind, presetExpWork, unclosedQuote)
	}
	if k, ek, ew, _, kEnd, kPoss, _, kOK := consumeENKindNoun(s, cur, unclosedQuote); kOK {
		if kPoss {
			return enBoundDeleteMatch{}, 0, true
		}
		if k == KindFloatingIP {
			if match, nextPos, blocked, matchedPrep := parseENFIPPrepPhrase(s, spanStart, targetPhraseStart, kEnd, unclosedQuote); matchedPrep {
				return match, nextPos, blocked
			}
		}
		afterKind, _ := consumeENNamingPrefix(s, kEnd, true, unclosedQuote)
		id, idStart, idEnd, idQuoted, hardFail, okID := consumeENTargetIdentifier(s, afterKind)
		if hardFail || !okID {
			return enBoundDeleteMatch{}, 0, true
		}
		lastStart, headEnd, lastQuoted := idStart, idEnd, idQuoted
		if _, hasPoss := consumeENPossessiveSuffix(s, idStart, idEnd, idQuoted, unclosedQuote); !hasPoss {
			if ek2, _, _, echoStart, echoEnd, _, _, echoOK := consumeENKindNoun(s, headEnd, unclosedQuote); echoOK && ek2 == k {
				lastStart, headEnd, lastQuoted = echoStart, echoEnd, false
			}
		}
		return resolveENTargetAndTail(s, spanStart, targetPhraseStart, id, lastStart, headEnd, lastQuoted, k, ek, ew, unclosedQuote)
	}
	cur, _ = consumeENNamingPrefix(s, cur, false, unclosedQuote)
	id, idStart, idEnd, idQuoted, hardFail, okID := consumeENTargetIdentifier(s, cur)
	if hardFail || !okID {
		return enBoundDeleteMatch{}, 0, true
	}
	kind := ""
	expKind := false
	expWork := false
	lastStart, headEnd, lastQuoted := idStart, idEnd, idQuoted
	if _, hasPoss := consumeENPossessiveSuffix(s, idStart, idEnd, idQuoted, unclosedQuote); !hasPoss {
		if pk, pek, pew, pkStart, pkEnd, _, _, pkOK := consumeENKindNoun(s, idEnd, unclosedQuote); pkOK {
			kind = pk
			expKind = pek
			expWork = pew
			lastStart, headEnd, lastQuoted = pkStart, pkEnd, false
		}
	}
	return resolveENTargetAndTail(s, spanStart, targetPhraseStart, id, lastStart, headEnd, lastQuoted, kind, expKind, expWork, unclosedQuote)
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
	depths := computeDelimiterDepths(cleaned)
	unclosedQuote := computeUnclosedSingleQuoteMask(cleaned)
	lowCleaned := strings.ToLower(cleaned)
	var matches []enBoundDeleteMatch
	for pos := 0; pos < len(cleaned); {
		if !isTokenStartBoundary(cleaned, pos) || depths[pos] > 0 || unclosedQuote[pos] {
			_, w := utf8.DecodeRuneInString(cleaned[pos:])
			if w < 1 {
				w = 1
			}
			pos += w
			continue
		}
		if k, ek, ew, kStart, _, kPoss, kAfter, kOK := consumeENKindNoun(cleaned, pos, unclosedQuote); kOK && !kPoss {
			wsAfter := skipHorizWS(cleaned, kAfter)
			if wsAfter > kAfter {
				if _, vLow, vStart, vEnd, vOK := consumeENWordOrIdent(cleaned, wsAfter); vOK &&
					isENDeleteVerb(vLow) &&
					vEnd < len(cleaned) &&
					isASCIIHorizWS(cleaned[vEnd]) &&
					!isENActionVerbNounUse(lowCleaned, vStart, vEnd) {
					match, nextPos, blocked := parseENPostVerbTarget(cleaned, kStart, vEnd, k, ek, ew, true, unclosedQuote)
					if blocked {
						return nil, true
					}
					matches = append(matches, match)
					pos = advanceToClauseEnd(cleaned, nextPos, depths)
					continue
				}
			}
		}
		_, wLow, wStart, wEnd, wOK := consumeENWordOrIdent(cleaned, pos)
		if wOK && isENDeleteVerb(wLow) && isENVerbEndBoundary(cleaned, wEnd) && !isENActionVerbNounUse(lowCleaned, wStart, wEnd) {
			match, nextPos, blocked := parseENPostVerbTarget(cleaned, wStart, wEnd, "", false, false, false, unclosedQuote)
			if blocked {
				return nil, true
			}
			matches = append(matches, match)
			pos = advanceToClauseEnd(cleaned, nextPos, depths)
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
