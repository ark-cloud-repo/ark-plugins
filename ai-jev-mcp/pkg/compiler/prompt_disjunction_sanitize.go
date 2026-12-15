package compiler

import (
	"regexp"
	"strings"
)

var (
	reDelimitedGroup      = regexp.MustCompile(`\([^()\n]*\)|\[[^\[\]\n]*\]|\{[^{}\n]*\}|（[^（）\n]*）|［[^［］\n]*］|｛[^｛｝\n]*｝|【[^【】\n]*】|〈[^〈〉\n]*〉|《[^《》\n]*》`)
	reLeadingDisjGroup    = regexp.MustCompile(`(?i)^[\s,;.:!?—–\-/|+•·※]*(?:or|nor|alternatively|otherwise|또는|혹은|아니면)(?:[\s,;.:!?—–\-/|+•·※)\]}）］｝】〉》]|$)`)
	reLeadingNegatedGroup = regexp.MustCompile(`(?i)^\s*(?:not|never|neither|no|without|except|excluding|instead\s+of|rather\s+than|do\s+not|don't|dont|keep|preserve|retain|leave)\b`)
)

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

func extractAffirmativeGroupText(inner string, tctx *TenantContext) string {
	trimmed := strings.TrimSpace(inner)
	if trimmed == "" {
		return ""
	}
	var kept []string
	protected := splitKoreanProtectiveOutsideDelimitersWithContext(trimmed, tctx)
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
