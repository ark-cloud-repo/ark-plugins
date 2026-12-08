package compiler

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	reExplicitImageKeyEN   = regexp.MustCompile(`(?i)\b(image_ref|image-ref|image)\b`)
	reExplicitImageKeyKO   = regexp.MustCompile(`이미지(?:는|은|를|을|가|이|으로|로)?`)
	reImageDigestSHA256    = regexp.MustCompile(`^sha256:[a-fA-F0-9]{16,64}$`)
	reImageTagPart         = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}$`)
	reImageSegmentHostPort = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9._-]*[a-zA-Z0-9])?(?::\d{1,5})?$`)
	reImageSegmentName     = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9._-]*[a-zA-Z0-9])?$`)
)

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

func parseImageValueAfterCue(rest string) (string, bool, error) {
	trimmed := strings.TrimLeft(rest, " \t")
	if trimmed == "" {
		return "", false, fmt.Errorf("explicit image value is missing")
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
		return "", false, fmt.Errorf("explicit image value is missing")
	}
	if qRaw, _, ok, unterm := consumeQuotedPrefix(trimmed); ok {
		if unterm {
			return "", true, fmt.Errorf("unterminated quoted image_ref")
		}
		inner, _ := unquoteImageTokenPreservingCase(qRaw)
		if !isValidWorkloadImageRef(inner) {
			return "", true, fmt.Errorf("invalid or unsupported explicit image_ref %q", inner)
		}
		return inner, true, nil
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
		return "", false, fmt.Errorf("explicit image value is missing")
	}
	if !isValidWorkloadImageRef(rawTok) {
		return "", true, fmt.Errorf("invalid or unsupported explicit image_ref %q", rawTok)
	}
	return rawTok, true, nil
}

func parseKOImageSuffixBeforeCue(before string) (string, bool, error) {
	cur := strings.TrimRight(before, " \t")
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
		return "", false, nil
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
					return "", true, fmt.Errorf("invalid or unsupported explicit image_ref %q", inner)
				}
				return inner, true, nil
			}
		}
	}
	fields := strings.Fields(cur)
	if len(fields) == 0 {
		return "", false, nil
	}
	lastTok := trimUnquotedImageSuffix(fields[len(fields)-1])
	switch lastTok {
	case "", "기본", "기본값", "새", "신규", "기존", "동일", "같은", "해당":
		return "", false, nil
	}
	if isActionWordToken(lastTok) || isStopToken(lastTok) || isDisallowedCreateTargetToken(lastTok) {
		return "", false, nil
	}
	if !isValidWorkloadImageRef(lastTok) {
		return "", true, fmt.Errorf("invalid or unsupported explicit image_ref %q", lastTok)
	}
	return lastTok, true, nil
}

func extractWorkloadImageRef(clause string, tctx *TenantContext) (string, bool, error) {
	cleaned := strings.TrimSpace(stripNegatedAndKeepPhrases(stripPurelyProhibitedDelimitedGroups(clause, tctx)))
	if cleaned == "" {
		return "", false, nil
	}
	var refs []string
	quotedRanges := reQuotedSpan.FindAllStringIndex(cleaned, -1)

	for _, loc := range reExplicitImageKeyEN.FindAllStringIndex(cleaned, -1) {
		start, end := loc[0], loc[1]
		if isInsideQuotedRange(quotedRanges, start, end) {
			continue
		}
		if start > 0 && isIdentCharByte(cleaned[start-1]) {
			continue
		}
		if end < len(cleaned) {
			nextB := cleaned[end]
			if nextB == '-' || nextB == '_' || nextB == '.' || nextB == '/' || nextB == '@' {
				continue
			}
		}
		val, _, err := parseImageValueAfterCue(cleaned[end:])
		if err != nil {
			return "", true, err
		}
		refs = append(refs, val)
	}

	for _, loc := range reExplicitImageKeyKO.FindAllStringIndex(cleaned, -1) {
		start, end := loc[0], loc[1]
		if isInsideQuotedRange(quotedRanges, start, end) {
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
			val, found, err := parseKOImageSuffixBeforeCue(cleaned[:start])
			if err != nil {
				return "", true, err
			}
			if !found {
				return "", true, fmt.Errorf("explicit image value is missing before %q", matchedTok)
			}
			refs = append(refs, val)
			continue
		}
		suffixVal, suffixFound, suffixErr := parseKOImageSuffixBeforeCue(cleaned[:start])
		if suffixErr != nil {
			return "", true, suffixErr
		}
		if suffixFound {
			refs = append(refs, suffixVal)
			continue
		}
		val, _, err := parseImageValueAfterCue(cleaned[end:])
		if err != nil {
			return "", true, err
		}
		refs = append(refs, val)
	}

	if len(refs) == 0 {
		return "", false, nil
	}
	first := refs[0]
	for _, r := range refs[1:] {
		if r != first {
			return "", true, fmt.Errorf("conflicting explicit image_ref values %q and %q in clause", first, r)
		}
	}
	return first, true, nil
}
