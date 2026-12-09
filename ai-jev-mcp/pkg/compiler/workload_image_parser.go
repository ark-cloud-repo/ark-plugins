package compiler

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	reExplicitImageKeyEN   = regexp.MustCompile(`(?i)\b(image_ref|image-ref|image)\b`)
	reExplicitImageKeyKO   = regexp.MustCompile(`이미지(?:는|은|를|을|가|이|으로|로)?`)
	reImageDigestSHA256    = regexp.MustCompile(`^sha256:[a-fA-F0-9]{16,64}$`)
	reImageTagPart         = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}$`)
	reImageDomainComponent = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?$`)
	reImageSegmentName     = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9._-]*[a-zA-Z0-9])?$`)
)

type explicitWorkloadImageMatch struct {
	start    int
	end      int
	valStart int
	valEnd   int
	val      string
	err      error
}

type maskedWorkloadImage struct {
	placeholder string
	raw         string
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

func isValidRegistryPortStr(portStr string) bool {
	if portStr == "" || len(portStr) > 5 {
		return false
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return false
		}
	}
	port, err := strconv.Atoi(portStr)
	return err == nil && port >= 1 && port <= 65535
}

func isValidImageRegistryDomainPort(seg string) bool {
	if strings.HasPrefix(seg, "[") {
		closeIdx := strings.IndexByte(seg, ']')
		if closeIdx <= 1 {
			return false
		}
		addr, err := netip.ParseAddr(seg[1:closeIdx])
		if err != nil || !addr.Is6() {
			return false
		}
		rest := seg[closeIdx+1:]
		if rest == "" {
			return true
		}
		if !strings.HasPrefix(rest, ":") {
			return false
		}
		return isValidRegistryPortStr(rest[1:])
	}
	colon := strings.LastIndexByte(seg, ':')
	if colon <= 0 || colon == len(seg)-1 {
		return false
	}
	host := seg[:colon]
	portStr := seg[colon+1:]
	if strings.ContainsAny(host, ":[]") || !isValidRegistryPortStr(portStr) {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil && addr.Is4() {
		return true
	}
	for _, lbl := range strings.Split(host, ".") {
		if lbl == "" || !reImageDomainComponent.MatchString(lbl) {
			return false
		}
	}
	return true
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
		strings.Contains(ref, "/@") || strings.Contains(ref, "@/") || strings.Contains(ref, "@@") {
		return false
	}
	afterPrefix := ref
	if strings.HasPrefix(ref, "[") {
		if closeIdx := strings.IndexByte(ref, ']'); closeIdx > 1 {
			afterPrefix = ref[closeIdx+1:]
		}
	}
	if strings.Contains(afterPrefix, "::") {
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
		if i == 0 && (strings.HasPrefix(seg, "[") || strings.Contains(seg, ":")) {
			if !isValidImageRegistryDomainPort(seg) {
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
	inIPv6Bracket := strings.HasPrefix(trimmed, "[")
	for i := 0; i < len(trimmed); i++ {
		if inIPv6Bracket && trimmed[i] == ']' {
			inIPv6Bracket = false
			continue
		}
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

func nextCollisionFreeImagePlaceholderPrefix(text, base string) string {
	low := strings.ToLower(text)
	prefix := base
	for strings.Contains(low, prefix) {
		prefix += "x"
	}
	return prefix
}

func hasQuotedImageBoundary(raw string) bool {
	return strings.HasPrefix(raw, `"`) ||
		strings.HasPrefix(raw, `'`) ||
		strings.HasPrefix(raw, "`") ||
		strings.HasPrefix(raw, "“") ||
		strings.HasPrefix(raw, "‘")
}

func maskExplicitWorkloadImagePlaceholders(text string) (string, []maskedWorkloadImage) {
	rawMatches := scanExplicitWorkloadImageMatches(text)
	if len(rawMatches) == 0 {
		return text, nil
	}
	var valid []explicitWorkloadImageMatch
	for _, m := range rawMatches {
		if m.err == nil && m.valStart >= 0 && m.valEnd > m.valStart && m.valEnd <= len(text) {
			valid = append(valid, m)
		}
	}
	if len(valid) == 0 {
		return text, nil
	}
	sort.Slice(valid, func(i, j int) bool {
		if valid[i].valStart != valid[j].valStart {
			return valid[i].valStart < valid[j].valStart
		}
		return valid[i].valEnd < valid[j].valEnd
	})
	prefix := nextCollisionFreeImagePlaceholderPrefix(text, "arkimgtok")
	table := make([]maskedWorkloadImage, 0, len(valid))
	var b strings.Builder
	last := 0
	for _, m := range valid {
		if m.valStart < last {
			continue
		}
		rawVal := text[m.valStart:m.valEnd]
		ph := fmt.Sprintf("%s%d", prefix, len(table))
		if hasQuotedImageBoundary(rawVal) {
			ph = `"` + ph + `"`
		}
		table = append(table, maskedWorkloadImage{
			placeholder: ph,
			raw:         rawVal,
		})
		b.WriteString(text[last:m.valStart])
		b.WriteString(ph)
		last = m.valEnd
	}
	b.WriteString(text[last:])
	return b.String(), table
}

func restoreExplicitWorkloadImagePlaceholders(text string, table []maskedWorkloadImage) string {
	if len(table) == 0 || text == "" {
		return text
	}
	out := text
	for i := len(table) - 1; i >= 0; i-- {
		out = strings.ReplaceAll(out, table[i].placeholder, table[i].raw)
	}
	return out
}

func maskExplicitImageValueSpansForScan(s string, rawMatches []explicitWorkloadImageMatch) string {
	type span struct {
		start int
		end   int
	}
	var spans []span
	for _, m := range rawMatches {
		if m.err == nil && m.valStart >= 0 && m.valEnd > m.valStart && m.valEnd <= len(s) {
			spans = append(spans, span{start: m.valStart, end: m.valEnd})
			continue
		}
		if m.err != nil && m.end >= 0 && m.end <= len(s) {
			pos := m.end
			for pos < len(s) && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '=' || s[pos] == ':') {
				pos++
			}
			end := pos
			for end < len(s) && s[end] != ',' && s[end] != ';' && s[end] != '\n' && s[end] != '\r' {
				end++
			}
			if end > pos {
				spans = append(spans, span{start: pos, end: end})
			}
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
	prefix := nextCollisionFreeImagePlaceholderPrefix(s, "arkimgscan")
	var b strings.Builder
	last := 0
	idx := 0
	for _, sp := range spans {
		if sp.start < last {
			continue
		}
		ph := fmt.Sprintf("%s%d", prefix, idx)
		idx++
		b.WriteString(s[last:sp.start])
		b.WriteString(ph)
		last = sp.end
	}
	b.WriteString(s[last:])
	return b.String()
}
