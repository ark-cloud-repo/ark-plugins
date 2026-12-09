package compiler

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	reNumericSpecAltPrompt   = regexp.MustCompile(`(?i)\b\d+(?:\.\d+)?(?:\s*(?:or|/|또는|혹은)\s*\d+(?:\.\d+)?)+(?:\s*(?:(?:v?cpu|cores?|gb|gib|mb|mib|tb|tib|ghz|mhz)\b|(?:코어|기가|메가))|[gm]\b)`)
	rePrefixedNumericSpecAlt = regexp.MustCompile(`(?i)(?:\b(?:v?cpu|cpu|cores?|ram|mem|memory|disk|storage|mtu|vlan(?:_id)?)|(?:코어|메모리|디스크))(?:\s*(?:=|:)\s*|\s+)\d+(?:\.\d+)?(?:\s*(?:or|/|또는|혹은)\s*\d+(?:\.\d+)?)+(?:\s*(?:(?:v?cpu|cores?|gb|gib|mb|mib|tb|tib|ghz|mhz)\b|(?:코어|기가|메가))|[gm]\b)?`)
	reUnitSpecAlt            = regexp.MustCompile(`(?i)\b(?:\d+(?:\.\d+)?\s*(?:or|/|또는|혹은)\s*)*\d+(?:\.\d+)?\s*(?:(?:v?cpu|cores?|gb|gib|mb|mib|tb|tib|g|m|ghz|mhz)\b|(?:코어|기가|메가))(?:\s+(?:ram|mem|memory|disk|storage|메모리|디스크)\b)?(?:\s*(?:or|/|또는|혹은)\s*(?:\d+(?:\.\d+)?\s*(?:or|/|또는|혹은)\s*)*\d+(?:\.\d+)?\s*(?:(?:v?cpu|cores?|gb|gib|mb|mib|tb|tib|g|m|ghz|mhz)\b|(?:코어|기가|메가))(?:\s+(?:ram|mem|memory|disk|storage|메모리|디스크)\b)?)+`)
	reURLToken               = regexp.MustCompile(`(?i)\b(?:https?|oci|docker|s3)://[^\s'"()\[\]{}<>,;]+`)
	reCIDRToken              = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}\b`)
	reExplicitImageKeyEN     = regexp.MustCompile(`(?i)\b(image_ref|image-ref|image)\b`)
	reExplicitImageKeyKO     = regexp.MustCompile(`이미지(?:는|은|를|을|가|이|으로|로)?`)
	reImageDigestSHA256      = regexp.MustCompile(`^sha256:[a-fA-F0-9]{16,64}$`)
	reImageTagPart           = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}$`)
	reImageSegmentHostPort   = regexp.MustCompile(`(?i)^(?:(?:localhost|(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}|[a-z0-9](?:[a-z0-9-]*[a-z0-9])?:\d{4,5})$`)
	reImageSegmentName       = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9._-]*[a-zA-Z0-9])?$`)
	reUnixMultiSegPath       = regexp.MustCompile(`(?i)(^|[\s=(\[{<,])(/(?:[a-z0-9._-]+/)+[a-z0-9._-]+/?)([\s,;.)\]}>]|$)`)
)

type explicitWorkloadImageMatch struct {
	start    int
	end      int
	valStart int
	valEnd   int
	val      string
	err      error
}

func hasASCIIAlpha(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			return true
		}
	}
	return false
}

func unquoteImageTokenPreservingCase(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	switch {
	case len(s) >= 2 && strings.HasPrefix(s, `"`) && strings.HasSuffix(s, `"`):
		return strings.TrimSpace(s[1 : len(s)-1]), true
	case len(s) >= 2 && strings.HasPrefix(s, `'`) && strings.HasSuffix(s, `'`):
		return strings.TrimSpace(s[1 : len(s)-1]), true
	case len(s) >= 2 && strings.HasPrefix(s, "`") && strings.HasSuffix(s, "`"):
		return strings.TrimSpace(s[1 : len(s)-1]), true
	case strings.HasPrefix(s, "“") && strings.HasSuffix(s, "”") && len(s) > len("“”"):
		return strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(s, "“"), "”")), true
	case strings.HasPrefix(s, "‘") && strings.HasSuffix(s, "’") && len(s) > len("‘’"):
		return strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(s, "‘"), "’")), true
	}
	return s, false
}

func isValidWorkloadImageRef(ref string) bool {
	if ref == "" || len(ref) > 255 {
		return false
	}
	for i := 0; i < len(ref); i++ {
		b := ref[i]
		if b <= 0x20 || b >= 0x7f {
			return false
		}
	}
	if strings.Contains(ref, "..") {
		return false
	}
	low := strings.ToLower(ref)
	for _, scheme := range []string{"https://", "http://", "oci://", "docker://", "s3://"} {
		if strings.HasPrefix(low, scheme) {
			rest := ref[len(scheme):]
			if rest == "" || strings.HasPrefix(rest, "/") || strings.HasSuffix(rest, "/") || strings.Contains(rest, "//") || !hasASCIIAlpha(rest) {
				return false
			}
			for i := 0; i < len(rest); i++ {
				switch rest[i] {
				case '"', '\'', '`', '(', ')', '[', ']', '{', '}', '<', '>', ',', ';':
					return false
				}
			}
			return true
		}
	}
	if strings.Contains(ref, "://") {
		return false
	}
	switch low {
	case "in", "on", "at", "to", "for", "with", "using", "from", "into", "under", "and", "or", "nor",
		"as", "is", "was", "be", "are", "the", "a", "an",
		"vm", "pod", "vpc", "subnet", "volume", "disk", "pvc", "fip", "instance", "workload", "container",
		"named", "called", "name", "image", "image_ref", "image-ref", "none", "null":
		return false
	}
	if strings.Contains(ref, "//") || strings.Contains(ref, "/:") || strings.Contains(ref, ":/") ||
		strings.Contains(ref, "/@") || strings.Contains(ref, "@/") || strings.Contains(ref, "::") || strings.Contains(ref, "@@") {
		return false
	}
	namePart := ref
	if strings.Contains(ref, "@") {
		left, digest, _ := strings.Cut(ref, "@")
		if left == "" || !reImageDigestSHA256.MatchString(digest) {
			return false
		}
		namePart = left
	}
	if !hasASCIIAlpha(namePart) {
		return false
	}
	repoPart := namePart
	lastSlash := strings.LastIndexByte(namePart, '/')
	lastColon := strings.LastIndexByte(namePart, ':')
	if lastColon > lastSlash {
		tagPart := namePart[lastColon+1:]
		if !reImageTagPart.MatchString(tagPart) {
			return false
		}
		repoPart = namePart[:lastColon]
	}
	if repoPart == "" {
		return false
	}
	segs := strings.Split(repoPart, "/")
	for i, seg := range segs {
		if seg == "" {
			return false
		}
		if i == 0 && strings.Contains(seg, ":") {
			if !reImageSegmentHostPort.MatchString(seg) {
				return false
			}
			_, portStr, ok := strings.Cut(seg, ":")
			port, err := strconv.Atoi(portStr)
			if !ok || err != nil || port < 1 || port > 65535 {
				return false
			}
			continue
		}
		if !reImageSegmentName.MatchString(seg) {
			return false
		}
	}
	return true
}

func trimUnquotedImageSuffix(tok string) string {
	cur := strings.TrimRight(strings.TrimSpace(tok), ",.;)]}>")
	for _, suf := range []string{"으로", "로", "를", "을"} {
		if strings.HasSuffix(cur, suf) && len(cur) > len(suf) {
			cur = strings.TrimRight(cur[:len(cur)-len(suf)], ",.;)]}>")
			break
		}
	}
	return cur
}

func isInsideRanges(ranges [][]int, start, end int) bool {
	for _, r := range ranges {
		if len(r) == 2 && start < r[1] && end > r[0] {
			return true
		}
	}
	return false
}

func endsWithActionVerb(before string) bool {
	trimmed := strings.TrimRight(before, " \t,")
	if trimmed == "" {
		return false
	}
	low := strings.ToLower(trimmed)
	for _, verb := range []string{
		"create", "provision", "launch", "deploy", "add", "make", "boot", "allocate", "request", "issue",
		"update", "resize", "scale", "patch", "modify", "delete", "remove", "destroy",
		"생성", "수정", "변경", "삭제",
	} {
		if strings.HasSuffix(low, verb) {
			start := len(low) - len(verb)
			if start == 0 || !isIdentCharByte(low[start-1]) {
				return true
			}
		}
	}
	return false
}

func isImageKeyInResourceNameSlot(cleaned string, start, end int) bool {
	trimmedAfter := strings.TrimLeft(cleaned[end:], " \t")
	if strings.HasPrefix(trimmedAfter, "=") || strings.HasPrefix(trimmedAfter, ":") {
		return false
	}
	before := cleaned[:start]
	return endsWithKindOrTargetCue(before) || startsWithPreKindSpecTarget(cleaned[end:]) || endsWithActionVerb(before)
}

func parseImageValueAfterCue(rest string) (string, int, int, int, bool, error) {
	trimmed := strings.TrimLeft(rest, " \t")
	if trimmed == "" {
		return "", 0, 0, 0, false, fmt.Errorf("explicit image value is missing")
	}
	if strings.HasPrefix(trimmed, "=") || strings.HasPrefix(trimmed, ":") {
		trimmed = strings.TrimLeft(trimmed[1:], " \t")
	} else {
		low := strings.ToLower(trimmed)
		for _, linkWord := range []string{"is ", "is\t", "as ", "as\t"} {
			if strings.HasPrefix(low, linkWord) {
				trimmed = strings.TrimLeft(trimmed[len(linkWord):], " \t")
				break
			}
		}
	}
	if trimmed == "" {
		return "", 0, 0, 0, false, fmt.Errorf("explicit image value is missing")
	}
	offset := len(rest) - len(trimmed)
	if qRaw, _, ok, unterm := consumeQuotedPrefix(trimmed); ok {
		if unterm {
			return "", 0, 0, 0, true, fmt.Errorf("unterminated quoted image_ref")
		}
		inner, _ := unquoteImageTokenPreservingCase(qRaw)
		if !isValidWorkloadImageRef(inner) {
			return "", 0, 0, 0, true, fmt.Errorf("invalid or unsupported explicit image_ref %q", inner)
		}
		return inner, offset, offset + len(qRaw), offset + len(qRaw), true, nil
	}
	end := len(trimmed)
	for i := 0; i < len(trimmed); i++ {
		switch trimmed[i] {
		case ' ', '\t', '\n', '\r', ',', ';', ')', ']', '}':
			end = i
			goto extracted
		}
	}
extracted:
	rawTok := trimUnquotedImageSuffix(trimmed[:end])
	if rawTok == "" {
		return "", 0, 0, 0, false, fmt.Errorf("explicit image value is missing")
	}
	if !isValidWorkloadImageRef(rawTok) {
		return "", 0, 0, 0, true, fmt.Errorf("invalid or unsupported explicit image_ref %q", rawTok)
	}
	return rawTok, offset, offset + len(rawTok), offset + end, true, nil
}

func parseKOImageSuffixBeforeCue(before string) (string, int, int, bool, error) {
	cur := strings.TrimRight(before, " \t")
	if strings.HasSuffix(cur, ",") || strings.HasSuffix(cur, ";") {
		return "", 0, 0, false, nil
	}
	for _, linkSuf := range []string{"으로", "로"} {
		if strings.HasSuffix(cur, linkSuf) {
			cand := strings.TrimRight(cur[:len(cur)-len(linkSuf)], " \t")
			if cand != "" {
				cur = cand
			}
			break
		}
	}
	if cur == "" {
		return "", 0, 0, false, nil
	}
	for _, openQ := range []struct {
		closeTok string
		openTok  string
	}{
		{`"`, `"`},
		{`'`, `'`},
		{"`", "`"},
		{"”", "“"},
		{"’", "‘"},
	} {
		if strings.HasSuffix(cur, openQ.closeTok) && len(cur) > len(openQ.closeTok) {
			prefix := cur[:len(cur)-len(openQ.closeTok)]
			openIdx := strings.LastIndex(prefix, openQ.openTok)
			if openIdx >= 0 {
				inner := strings.TrimSpace(prefix[openIdx+len(openQ.openTok):])
				if !isValidWorkloadImageRef(inner) {
					return "", 0, 0, true, fmt.Errorf("invalid or unsupported explicit image_ref %q", inner)
				}
				return inner, openIdx, len(cur), true, nil
			}
		}
	}
	fields := strings.Fields(cur)
	if len(fields) == 0 {
		return "", 0, 0, false, nil
	}
	lastRaw := fields[len(fields)-1]
	lastTok := trimUnquotedImageSuffix(lastRaw)
	switch lastTok {
	case "", "기본", "기본값", "새", "신규", "기존", "동일", "같은", "해당":
		return "", 0, 0, false, nil
	}
	if isActionWordToken(lastTok) || isStopToken(lastTok) || isDisallowedCreateTargetToken(lastTok) {
		return "", 0, 0, false, nil
	}
	if !isValidWorkloadImageRef(lastTok) {
		return "", 0, 0, true, fmt.Errorf("invalid or unsupported explicit image_ref %q", lastTok)
	}
	valStart := strings.LastIndex(cur, lastRaw)
	if valStart < 0 {
		valStart = 0
	}
	return lastTok, valStart, valStart + len(lastTok), true, nil
}

func scanExplicitWorkloadImageMatches(cleaned string) []explicitWorkloadImageMatch {
	if strings.TrimSpace(cleaned) == "" {
		return nil
	}
	var matches []explicitWorkloadImageMatch
	quotedRanges := reQuotedSpan.FindAllStringIndex(cleaned, -1)
	var consumedRanges [][]int

	for _, loc := range reExplicitImageKeyEN.FindAllStringIndex(cleaned, -1) {
		start, end := loc[0], loc[1]
		if isInsideQuotedRange(quotedRanges, start, end) || isInsideRanges(consumedRanges, start, end) {
			continue
		}
		if start > 0 && (isIdentCharByte(cleaned[start-1]) || cleaned[start-1] == '/' || cleaned[start-1] == ':' || cleaned[start-1] == '@' || cleaned[start-1] == '.') {
			continue
		}
		if end < len(cleaned) {
			nextB := cleaned[end]
			if nextB == '-' || nextB == '_' || nextB == '.' || nextB == '/' || nextB == '@' {
				continue
			}
		}
		if isImageKeyInResourceNameSlot(cleaned, start, end) {
			continue
		}
		val, vStart, vEnd, consumedEnd, _, err := parseImageValueAfterCue(cleaned[end:])
		if err != nil {
			matches = append(matches, explicitWorkloadImageMatch{start: start, end: end, err: err})
			continue
		}
		consumedRanges = append(consumedRanges, []int{start, end + consumedEnd})
		matches = append(matches, explicitWorkloadImageMatch{
			start:    start,
			end:      end + consumedEnd,
			valStart: end + vStart,
			valEnd:   end + vEnd,
			val:      val,
		})
	}

	for _, loc := range reExplicitImageKeyKO.FindAllStringIndex(cleaned, -1) {
		start, end := loc[0], loc[1]
		if isInsideQuotedRange(quotedRanges, start, end) || isInsideRanges(consumedRanges, start, end) {
			continue
		}
		if start > 0 && isIdentCharByte(cleaned[start-1]) {
			continue
		}
		if end < len(cleaned) && isIdentCharByte(cleaned[end]) {
			continue
		}
		matchedTok := cleaned[start:end]
		if matchedTok == "이미지로" || matchedTok == "이미지으로" {
			val, valStart, valEnd, found, err := parseKOImageSuffixBeforeCue(cleaned[:start])
			if err != nil {
				matches = append(matches, explicitWorkloadImageMatch{start: start, end: end, err: err})
				continue
			}
			if !found {
				matches = append(matches, explicitWorkloadImageMatch{start: start, end: end, err: fmt.Errorf("explicit image value is missing before %q", matchedTok)})
				continue
			}
			consumedRanges = append(consumedRanges, []int{valStart, end})
			matches = append(matches, explicitWorkloadImageMatch{
				start:    valStart,
				end:      end,
				valStart: valStart,
				valEnd:   valEnd,
				val:      val,
			})
			continue
		}
		afterCueTrimmed := strings.TrimLeft(cleaned[end:], " \t")
		if strings.HasPrefix(afterCueTrimmed, ":") || strings.HasPrefix(afterCueTrimmed, "=") {
			val, vStart, vEnd, consumedEnd, _, err := parseImageValueAfterCue(cleaned[end:])
			if err != nil {
				matches = append(matches, explicitWorkloadImageMatch{start: start, end: end, err: err})
				continue
			}
			consumedRanges = append(consumedRanges, []int{start, end + consumedEnd})
			matches = append(matches, explicitWorkloadImageMatch{
				start:    start,
				end:      end + consumedEnd,
				valStart: end + vStart,
				valEnd:   end + vEnd,
				val:      val,
			})
			continue
		}
		suffixVal, valStart, valEnd, suffixFound, suffixErr := parseKOImageSuffixBeforeCue(cleaned[:start])
		if suffixErr != nil {
			matches = append(matches, explicitWorkloadImageMatch{start: start, end: end, err: suffixErr})
			continue
		}
		if suffixFound {
			consumedRanges = append(consumedRanges, []int{valStart, end})
			matches = append(matches, explicitWorkloadImageMatch{
				start:    valStart,
				end:      end,
				valStart: valStart,
				valEnd:   valEnd,
				val:      suffixVal,
			})
			continue
		}
		val, vStart, vEnd, consumedEnd, _, err := parseImageValueAfterCue(cleaned[end:])
		if err != nil {
			matches = append(matches, explicitWorkloadImageMatch{start: start, end: end, err: err})
			continue
		}
		consumedRanges = append(consumedRanges, []int{start, end + consumedEnd})
		matches = append(matches, explicitWorkloadImageMatch{
			start:    start,
			end:      end + consumedEnd,
			valStart: end + vStart,
			valEnd:   end + vEnd,
			val:      val,
		})
	}

	return matches
}

func maskExplicitWorkloadImages(text string) string {
	rawMatches := scanExplicitWorkloadImageMatches(text)
	if len(rawMatches) == 0 {
		return text
	}
	var valid []explicitWorkloadImageMatch
	for _, m := range rawMatches {
		if m.err == nil && m.valStart >= 0 && m.valEnd > m.valStart && m.valEnd <= len(text) {
			valid = append(valid, m)
		}
	}
	if len(valid) == 0 {
		return text
	}
	sort.Slice(valid, func(i, j int) bool {
		if valid[i].valStart != valid[j].valStart {
			return valid[i].valStart < valid[j].valStart
		}
		return valid[i].valEnd < valid[j].valEnd
	})
	var b strings.Builder
	last := 0
	for _, m := range valid {
		if m.valStart < last {
			continue
		}
		b.WriteString(text[last:m.valStart])
		b.WriteString("#IMG#")
		last = m.valEnd
	}
	b.WriteString(text[last:])
	return b.String()
}

func maskProtectedSlashTokens(text string) string {
	cur := reURLToken.ReplaceAllString(text, " #URL# ")
	cur = reCIDRToken.ReplaceAllString(cur, " #CIDR# ")
	cur = maskExplicitWorkloadImages(cur)
	for i := 0; i < 4; i++ {
		next := replaceAllRegexIndexFunc(reUnixMultiSegPath, cur, func(start int, full string, subs []string) string {
			if len(subs) < 4 {
				return full
			}
			if endsWithKindOrTargetCue(cur[:start+len(subs[1])]) {
				return full
			}
			return subs[1] + "#PATH#" + subs[3]
		})
		if next == cur {
			break
		}
		cur = next
	}
	return cur
}

func isNumericSpecBoundaryClear(s string, start, end int) bool {
	if start > 0 && (isIdentCharByte(s[start-1]) || s[start-1] == '#') {
		return false
	}
	if end < len(s) && (isIdentCharByte(s[end]) || s[end] == '#') {
		return false
	}
	return true
}

func endsWithKindOrTargetCue(before string) bool {
	trimmed := strings.TrimRight(before, " \t:=,")
	if trimmed == "" {
		return false
	}
	low := strings.ToLower(trimmed)
	for _, cue := range []string{
		"named as", "called as", "name is", "name as",
		"named", "called", "name",
		"이름이", "이름은", "이름을", "이름를", "이름",
	} {
		if strings.HasSuffix(low, cue) {
			start := len(low) - len(cue)
			if start == 0 || !isIdentCharByte(low[start-1]) {
				return true
			}
		}
	}
	matches := reCreateKindNoun.FindAllStringIndex(low, -1)
	if len(matches) == 0 {
		return false
	}
	last := matches[len(matches)-1]
	return last[1] == len(low) && isStandaloneKindMatch(low, last[0], last[1])
}

func startsWithPreKindSpecTarget(after string) bool {
	rest := strings.TrimSpace(after)
	for step := 0; step < 3 && rest != ""; step++ {
		if loc := reCreateKindNoun.FindStringIndex(rest); loc != nil && loc[0] == 0 && isStandaloneKindMatch(rest, loc[0], loc[1]) {
			return true
		}
		fields := strings.Fields(rest)
		if len(fields) < 2 {
			return false
		}
		first := strings.ToLower(strings.Trim(fields[0], ",.;:()[]{}"))
		if !isGenericPreKindModifier(first) {
			return false
		}
		idx := strings.Index(rest, fields[0])
		if idx < 0 {
			return false
		}
		rest = strings.TrimSpace(rest[idx+len(fields[0]):])
	}
	return false
}

func isNumericSpecPrefixKey(tok string) bool {
	switch tok {
	case "vcpu", "cpu", "core", "cores", "ram", "mem", "memory", "disk", "storage", "mtu", "vlan", "vlan_id",
		"코어", "메모리", "디스크":
		return true
	default:
		return false
	}
}

func isNonTargetSpecFiller(tok string) bool {
	switch tok {
	case "a", "an", "the", "as", "is", "was", "be", "are", "of",
		"named", "called", "name", "and", "or", "nor",
		"및", "그리고", "또는", "혹은", "아니면",
		"이름", "이름이", "이름은", "이름을", "이름를":
		return true
	default:
		return false
	}
}

func hasExplicitSpecOrTargetContextBefore(s string, start int) bool {
	rawBefore := strings.TrimRight(s[:start], " \t")
	if rawBefore == "" {
		return false
	}
	if endsWithKindOrTargetCue(rawBefore) {
		return false
	}
	if strings.HasSuffix(rawBefore, ":") || strings.HasSuffix(rawBefore, "=") {
		keyPart := strings.TrimRight(rawBefore, " \t:=")
		fields := strings.Fields(keyPart)
		if len(fields) == 0 {
			return false
		}
		key := strings.ToLower(strings.Trim(fields[len(fields)-1], ",.;()[]{}"))
		return isNumericSpecPrefixKey(key)
	}
	before := strings.TrimRight(rawBefore, ", \t")
	if before == "" {
		return false
	}
	if endsWithKindOrTargetCue(before) {
		return false
	}
	if strings.HasSuffix(before, "#") {
		return true
	}
	fields := strings.Fields(before)
	if len(fields) == 0 {
		return false
	}
	last := strings.ToLower(strings.Trim(fields[len(fields)-1], ",.;()[]{}"))
	switch last {
	case "with", "using", "having", "at", "to", "#spec#", "#img#":
		return true
	case "and", "및":
		if len(fields) < 2 {
			return false
		}
		prev := strings.ToLower(strings.Trim(fields[len(fields)-2], ",.;()[]{}"))
		return prev == "#spec#" || prev == "#img#" || isSpecToken(prev) || isNumericSpecPrefixKey(prev) || reCreateSpecUnitToken.MatchString(prev)
	}
	if isNumericSpecPrefixKey(last) {
		return true
	}
	if last == "" || isNonTargetSpecFiller(last) || isActionWordToken(last) || isStopToken(last) || isDisallowedCreateTargetToken(last) || isGenericPreKindModifier(last) {
		return false
	}
	trimmed := trimCreateTokenSuffix(last)
	if trimmed == "" || isNonTargetSpecFiller(trimmed) || isActionWordToken(trimmed) || isStopToken(trimmed) || isDisallowedCreateTargetToken(trimmed) || isGenericPreKindModifier(trimmed) {
		return false
	}
	if _, exp, wl := parseKindNoun(trimmed); exp || wl {
		return false
	}
	return reDNS1123Name.MatchString(trimmed)
}

func maskNumericSpecRegex(s string, re *regexp.Regexp, isPrefixed bool) string {
	cur := s
	for pass := 0; pass < 6; pass++ {
		locs := re.FindAllStringIndex(cur, -1)
		if len(locs) == 0 {
			break
		}
		var b strings.Builder
		last := 0
		changed := false
		for _, loc := range locs {
			start, end := loc[0], loc[1]
			b.WriteString(cur[last:start])
			allow := isNumericSpecBoundaryClear(cur, start, end) &&
				(isPrefixed ||
					hasExplicitSpecOrTargetContextBefore(cur, start) ||
					(!endsWithKindOrTargetCue(strings.TrimSpace(cur[:start])) && startsWithPreKindSpecTarget(cur[end:])))
			if allow {
				b.WriteString(" #SPEC# ")
				changed = true
			} else {
				b.WriteString(cur[start:end])
			}
			last = end
		}
		b.WriteString(cur[last:])
		next := b.String()
		if !changed || next == cur {
			break
		}
		cur = next
	}
	return cur
}

func maskNumericSpecAlternations(s string) string {
	cur := maskNumericSpecRegex(s, reUnitSpecAlt, false)
	cur = maskNumericSpecRegex(cur, rePrefixedNumericSpecAlt, true)
	cur = maskNumericSpecRegex(cur, reNumericSpecAltPrompt, false)
	return cur
}
