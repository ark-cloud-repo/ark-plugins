package compiler

import (
	"regexp"
	"strings"
)

var (
	reNumericSpecAltPrompt   = regexp.MustCompile(`(?i)\b\d+(?:\.\d+)?(?:\s*(?:or|/|또는|혹은)\s*\d+(?:\.\d+)?)+(?:\s*(?:(?:v?cpu|cores?|gb|gib|mb|mib|tb|tib|ghz|mhz)\b|(?:코어|기가|메가))|[gm]\b)`)
	rePrefixedNumericSpecAlt = regexp.MustCompile(`(?i)(?:\b(?:v?cpu|cpu|cores?|ram|mem|memory|disk|storage|mtu|vlan(?:_id)?)|(?:코어|메모리|디스크))(?:\s*(?:=|:)\s*|\s+)\d+(?:\.\d+)?(?:\s*(?:or|/|또는|혹은)\s*\d+(?:\.\d+)?)+(?:\s*(?:(?:v?cpu|cores?|gb|gib|mb|mib|tb|tib|ghz|mhz)\b|(?:코어|기가|메가))|[gm]\b)?`)
	reUnitSpecAlt            = regexp.MustCompile(`(?i)\b(?:\d+(?:\.\d+)?\s*(?:or|/|또는|혹은)\s*)*\d+(?:\.\d+)?\s*(?:(?:v?cpu|cores?|gb|gib|mb|mib|tb|tib|g|m|ghz|mhz)\b|(?:코어|기가|메가))(?:\s+(?:ram|mem|memory|disk|storage|메모리|디스크)\b)?(?:\s*(?:or|/|또는|혹은)\s*(?:\d+(?:\.\d+)?\s*(?:or|/|또는|혹은)\s*)*\d+(?:\.\d+)?\s*(?:(?:v?cpu|cores?|gb|gib|mb|mib|tb|tib|g|m|ghz|mhz)\b|(?:코어|기가|메가))(?:\s+(?:ram|mem|memory|disk|storage|메모리|디스크)\b)?)+`)
	reURLToken               = regexp.MustCompile(`(?i)\b(?:https?|oci|docker|s3)://[^\s'"()\[\]{}<>,;]+`)
	reCIDRToken              = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}\b`)
	reImageFieldPrefixRef    = regexp.MustCompile(`(?i)((?:\b(?:image|image_ref|image-ref)(?:\s*(?:=|:)\s*|\s+(?:is|as)\s+|\s+))|(?:이미지(?:는|은|를|을|가|이)?(?:\s*(?:=|:)\s*|\s+)))((?:(?:(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}(?::\d{2,5})?|localhost(?::\d{2,5})?|[a-z0-9](?:[a-z0-9-]*[a-z0-9])?:\d{4,5})(?:/[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?)+|[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?(?:/[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?)+)(?::[a-z0-9_](?:[a-z0-9._-]*[a-z0-9_])?|@sha256:[a-f0-9]{16,64})?)`)
	reImageFieldSuffixKO     = regexp.MustCompile(`(?i)(^|[\s=(\[{<,])((?:(?:(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}(?::\d{2,5})?|localhost(?::\d{2,5})?|[a-z0-9](?:[a-z0-9-]*[a-z0-9])?:\d{4,5})(?:/[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?)+|[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?(?:/[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?)+)(?::[a-z0-9_](?:[a-z0-9._-]*[a-z0-9_])?|@sha256:[a-f0-9]{16,64})?)(\s*(?:으로|로)?\s*이미지(?:으로|로|를|을)?)`)
	reRegistryImageRef       = regexp.MustCompile(`(?i)(^|[\s=(\[{<,])((?:(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}(?::\d{2,5})?|localhost(?::\d{2,5})?|[a-z0-9](?:[a-z0-9-]*[a-z0-9])?:\d{4,5})(?:/[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?)+(?::[a-z0-9_](?:[a-z0-9._-]*[a-z0-9_])?|@sha256:[a-f0-9]{16,64})?)`)
	reTaggedImageRef         = regexp.MustCompile(`(?i)(^|[\s=(\[{<,])([a-z0-9](?:[a-z0-9._-]*[a-z0-9])?(?:/[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?)+(?::[a-z0-9_](?:[a-z0-9._-]*[a-z0-9_])?|@sha256:[a-f0-9]{16,64}))`)
	reUnixMultiSegPath       = regexp.MustCompile(`(?i)(^|[\s=(\[{<,])(/(?:[a-z0-9._-]+/)+[a-z0-9._-]+/?)([\s,;.)\]}>]|$)`)
)

func isImageRefBoundaryByte(b byte) bool {
	return b != '/' && b != ':' && b != '@' && b != '|'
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

func maskImageRefRegex(text string, re *regexp.Regexp, hasSuffix bool, requireAlpha bool) string {
	return replaceAllRegexIndexFunc(re, text, func(start int, full string, subs []string) string {
		end := start + len(full)
		if !hasSuffix && end < len(text) && !isImageRefBoundaryByte(text[end]) {
			return full
		}
		if requireAlpha && len(subs) >= 3 && !hasASCIIAlpha(subs[2]) {
			return full
		}
		if hasSuffix && len(subs) >= 4 {
			return subs[1] + "#IMG#" + subs[3]
		}
		if len(subs) >= 2 {
			return subs[1] + "#IMG#"
		}
		return "#IMG#"
	})
}

func maskProtectedSlashTokens(text string) string {
	cur := reURLToken.ReplaceAllString(text, " #URL# ")
	cur = reCIDRToken.ReplaceAllString(cur, " #CIDR# ")
	cur = maskImageRefRegex(cur, reImageFieldPrefixRef, false, true)
	cur = maskImageRefRegex(cur, reImageFieldSuffixKO, true, true)
	cur = maskImageRefRegex(cur, reRegistryImageRef, false, false)
	cur = maskImageRefRegex(cur, reTaggedImageRef, false, false)
	for i := 0; i < 4; i++ {
		next := reUnixMultiSegPath.ReplaceAllString(cur, "${1}#PATH#${3}")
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
		return prev == "#spec#" || isSpecToken(prev) || isNumericSpecPrefixKey(prev) || reCreateSpecUnitToken.MatchString(prev)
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
