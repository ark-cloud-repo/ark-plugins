package compiler

import "strings"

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

func hasAmbiguousPromptDisjunction(prompt string, tctx *TenantContext) bool {
	if strings.TrimSpace(prompt) == "" {
		return false
	}
	maskedPrompt, _ := maskExplicitWorkloadImagePlaceholders(prompt)
	normalized := normalizePromptText(maskedPrompt)
	src := stripPurelyProhibitedDelimitedGroups(normalized, tctx)
	for _, block := range joinListAndScopedLines(src, tctx) {
		protected := splitKoreanProtectiveOutsideDelimitersWithContext(block, tctx)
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
	cleaned := stripNegatedAndKeepPhrases(aff)
	masked := maskProtectedSlashTokens(cleaned)
	masked = maskCreateKindScanWithFill(masked, tctx, '#')
	masked = unwrapAffirmativeDelimitedGroups(masked, tctx)
	masked = stripNegatedAndKeepPhrases(masked)
	masked = maskNumericSpecAlternations(masked)
	masked = maskProtectedSlashTokens(masked)
	return hasStandaloneDisjunction(masked)
}
