package compiler

import (
	"regexp"
	"strings"
)

var (
	reNumericSpecAltPrompt = regexp.MustCompile(`(?i)\b\d+(?:\.\d+)?\s*(?:or|/|또는|혹은)\s*\d+(?:\.\d+)?(?:\s*(?:(?:v?cpu|cores?|gb|gib|mb|mib|tb|tib|g|m|ghz|mhz)\b|(?:코어|기가|메가)))?`)
	reUnitSpecAlt          = regexp.MustCompile(`(?i)\b\d+(?:\.\d+)?\s*(?:(?:v?cpu|cores?|gb|gib|mb|mib|tb|tib|g|m|ghz|mhz)\b|(?:코어|기가|메가))(?:\s+(?:ram|mem|memory|disk|storage|메모리|디스크)\b)?(?:\s*(?:or|/|또는|혹은)\s*\d+(?:\.\d+)?\s*(?:(?:v?cpu|cores?|gb|gib|mb|mib|tb|tib|g|m|ghz|mhz)\b|(?:코어|기가|메가))(?:\s+(?:ram|mem|memory|disk|storage|메모리|디스크)\b)?)+`)
	reURLToken             = regexp.MustCompile(`(?i)\b(?:https?|oci|docker|s3)://[^\s'"()\[\]{}<>,;]+`)
	reCIDRToken            = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}\b`)
	reRegistryImageRef     = regexp.MustCompile(`(?i)(^|[\s=:(\[{<,])((?:(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}(?::\d{2,5})?|localhost(?::\d{2,5})?|[a-z0-9](?:[a-z0-9-]*[a-z0-9])?:\d{4,5})(?:/[a-z0-9._-]+)+(?::[a-z0-9._-]+|@sha256:[a-f0-9]{16,64})?)`)
	reTaggedImageRef       = regexp.MustCompile(`(?i)(^|[\s=:(\[{<,])([a-z0-9][a-z0-9._-]*(?:/[a-z0-9._-]+)+(?::[a-z0-9._-]+|@sha256:[a-f0-9]{16,64}))`)
	reUnixMultiSegPath     = regexp.MustCompile(`(?i)(^|[\s=:(\[{<,])(/(?:[a-z0-9._-]+/)+[a-z0-9._-]+/?)([\s,;.)\]}>]|$)`)
	reDelimitedGroup       = regexp.MustCompile(`\([^()\n]*\)|\[[^\[\]\n]*\]|\{[^{}\n]*\}|（[^（）\n]*）|［[^［］\n]*］|｛[^｛｝\n]*｝|【[^【】\n]*】|〈[^〈〉\n]*〉|《[^《》\n]*》`)
	reLeadingDisjGroup     = regexp.MustCompile(`(?i)^[\s,;.:!?—–\-/|+•·※]*(?:or|nor|alternatively|otherwise|또는|혹은|아니면)(?:[\s,;.:!?—–\-/|+•·※)\]}）］｝】〉》]|$)`)
	reLeadingNegatedGroup  = regexp.MustCompile(`(?i)^\s*(?:not|never|neither|no|without|except|excluding|instead\s+of|rather\s+than|do\s+not|don't|dont|keep|preserve|retain|leave)\b`)
)

func maskProtectedSlashTokens(text string) string {
	cur := reURLToken.ReplaceAllString(text, " #URL# ")
	cur = reCIDRToken.ReplaceAllString(cur, " #CIDR# ")
	cur = reRegistryImageRef.ReplaceAllString(cur, "${1}#IMG#")
	cur = reTaggedImageRef.ReplaceAllString(cur, "${1}#IMG#")
	for i := 0; i < 4; i++ {
		next := reUnixMultiSegPath.ReplaceAllString(cur, "${1}#PATH#${3}")
		if next == cur {
			break
		}
		cur = next
	}
	return cur
}

func stripDelimitedOuter(span string) string {
	for _, pair := range [][2]string{
		{"(", ")"},
		{"[", "]"},
		{"{", "}"},
		{"（", "）"},
		{"［", "］"},
		{"｛", "｝"},
		{"【", "】"},
		{"〈", "〉"},
		{"《", "》"},
	} {
		if strings.HasPrefix(span, pair[0]) && strings.HasSuffix(span, pair[1]) {
			return strings.TrimSuffix(strings.TrimPrefix(span, pair[0]), pair[1])
		}
	}
	return span
}

func isASCIIAlphaNum(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
}

func isHangulSyllable(r rune) bool {
	return r >= 0xac00 && r <= 0xd7a3
}

func isENWordLeftBound(runes []rune, start int) bool {
	if start <= 0 {
		return true
	}
	prev := runes[start-1]
	if isASCIIAlphaNum(prev) || prev == '_' {
		return false
	}
	if prev == '-' && start >= 2 && isASCIIAlphaNum(runes[start-2]) {
		return false
	}
	return true
}

func isENWordRightBound(runes []rune, end int) bool {
	if end >= len(runes) {
		return true
	}
	next := runes[end]
	if isASCIIAlphaNum(next) || next == '_' {
		return false
	}
	if next == '-' && end+1 < len(runes) && isASCIIAlphaNum(runes[end+1]) {
		return false
	}
	return true
}

func hasRuneSlicePrefix(runes []rune, pos int, word []rune) bool {
	if pos+len(word) > len(runes) {
		return false
	}
	for j, w := range word {
		if runes[pos+j] != w {
			return false
		}
	}
	return true
}

func hasStandaloneDisjunction(masked string) bool {
	runes := []rune(strings.ToLower(masked))
	n := len(runes)
	enWords := [][]rune{
		[]rune("alternatively"),
		[]rune("otherwise"),
		[]rune("nor"),
		[]rune("or"),
	}
	koWords := [][]rune{
		[]rune("아니면"),
		[]rune("또는"),
		[]rune("혹은"),
	}
	koSuffixes := [][]rune{
		[]rune("하거나"),
		[]rune("이거나"),
	}
	for i := 0; i < n; i++ {
		r := runes[i]
		if r == '|' || r == '/' {
			return true
		}
		for _, w := range enWords {
			if hasRuneSlicePrefix(runes, i, w) && isENWordLeftBound(runes, i) && isENWordRightBound(runes, i+len(w)) {
				return true
			}
		}
		for _, w := range koWords {
			if hasRuneSlicePrefix(runes, i, w) && isENWordLeftBound(runes, i) && isENWordRightBound(runes, i+len(w)) {
				return true
			}
		}
		for _, w := range koSuffixes {
			end := i + len(w)
			if hasRuneSlicePrefix(runes, i, w) {
				if end >= n || (!isHangulSyllable(runes[end]) && !isASCIIAlphaNum(runes[end]) && runes[end] != '_') {
					return true
				}
			}
		}
	}
	return false
}

func extractAffirmativeGroupText(inner string, tctx *TenantContext) string {
	trimmed := strings.TrimSpace(inner)
	if trimmed == "" {
		return ""
	}
	var kept []string
	protected := splitKoreanProtectiveOutsideDelimiters(trimmed)
	for _, rl := range strings.Split(protected, "\n") {
		line := strings.TrimSpace(rl)
		if line == "" {
			continue
		}
		for _, p := range splitByHardSeparatorsWithScope(line, tctx) {
			for _, sub := range splitCommaIfActionClausesWithContext(p, tctx) {
				piece := strings.TrimSpace(sub)
				if piece == "" {
					continue
				}
				if reLeadingDisjGroup.MatchString(piece) {
					kept = append(kept, piece)
					continue
				}
				if reLeadingNegatedGroup.MatchString(piece) {
					continue
				}
				aff, ok := sanitizeAffirmativeClause(piece, tctx)
				if !ok || strings.TrimSpace(aff) == "" {
					continue
				}
				if reLeadingNegatedGroup.MatchString(aff) {
					continue
				}
				kept = append(kept, aff)
			}
		}
	}
	return strings.Join(kept, " ")
}

func stripPurelyProhibitedDelimitedGroups(text string, tctx *TenantContext) string {
	cur := text
	for i := 0; i < 8; i++ {
		if !reDelimitedGroup.MatchString(cur) {
			break
		}
		changed := false
		next := reDelimitedGroup.ReplaceAllStringFunc(cur, func(span string) string {
			inner := stripDelimitedOuter(span)
			if strings.Count(inner, "\"")%2 != 0 || strings.Count(inner, "'")%2 != 0 {
				return span
			}
			if strings.TrimSpace(extractAffirmativeGroupText(inner, tctx)) == "" {
				changed = true
				return " "
			}
			return span
		})
		if !changed || next == cur {
			break
		}
		cur = next
	}
	return strings.TrimSpace(cur)
}

func unwrapAffirmativeDelimitedGroups(masked string, tctx *TenantContext) string {
	cur := masked
	for i := 0; i < 8; i++ {
		if !reDelimitedGroup.MatchString(cur) {
			break
		}
		next := reDelimitedGroup.ReplaceAllStringFunc(cur, func(span string) string {
			inner := stripDelimitedOuter(span)
			affInner := extractAffirmativeGroupText(inner, tctx)
			if strings.TrimSpace(affInner) == "" {
				return " "
			}
			return " " + affInner + " "
		})
		if next == cur {
			break
		}
		cur = next
	}
	return cur
}

func sanitizeClauseForDisjunction(clause string, tctx *TenantContext) (string, bool) {
	cur := stripPurelyProhibitedDelimitedGroups(clause, tctx)
	cur = stripTrailingSubordinateNegatedOrKeep(cur, tctx)
	if strings.TrimSpace(cur) == "" || isClauseNegatedOrProtective(cur, tctx) {
		return "", false
	}
	if stripped := stripNegatedAndKeepPhrases(cur); stripped == "" {
		return "", false
	}
	return strings.TrimSpace(cur), true
}

func hasAmbiguousPromptDisjunction(prompt string, tctx *TenantContext) bool {
	if strings.TrimSpace(prompt) == "" {
		return false
	}
	normalized := normalizePromptText(prompt)
	src := stripPurelyProhibitedDelimitedGroups(normalized, tctx)
	for _, block := range joinListAndScopedLines(src, tctx) {
		protected := splitKoreanProtectiveOutsideDelimiters(block)
		for _, rl := range strings.Split(protected, "\n") {
			trimmedLine := strings.TrimSpace(rl)
			if trimmedLine == "" {
				continue
			}
			for _, p := range splitByHardSeparatorsWithScope(trimmedLine, tctx) {
				for _, sub := range splitCommaIfActionClausesWithContext(p, tctx) {
					trimmed, _ := stripLeadingListMarker(sub)
					trimmed = strings.TrimSpace(trimmed)
					if trimmed == "" {
						continue
					}
					aff, ok := sanitizeClauseForDisjunction(trimmed, tctx)
					if !ok {
						continue
					}
					if hasAffirmativeUnitDisjunction(aff, tctx) {
						return true
					}
				}
			}
		}
	}
	return false
}

func hasAffirmativeUnitDisjunction(aff string, tctx *TenantContext) bool {
	if hasCreateClauseDisjunction(aff, tctx) {
		return true
	}
	cleaned := stripNegatedAndKeepPhrases(aff)
	masked := maskCreateKindScanWithFill(cleaned, tctx, '#')
	masked = unwrapAffirmativeDelimitedGroups(masked, tctx)
	masked = stripNegatedAndKeepPhrases(masked)
	masked = reUnitSpecAlt.ReplaceAllString(masked, " ")
	masked = reNumericSpecAltPrompt.ReplaceAllString(masked, " ")
	masked = maskProtectedSlashTokens(masked)
	return hasStandaloneDisjunction(masked) || hasCreateClauseDisjunction(masked, tctx)
}
