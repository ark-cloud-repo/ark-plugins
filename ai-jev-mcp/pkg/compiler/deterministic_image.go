package compiler

import (
	"fmt"
	"strings"
)

func extractWorkloadImageRef(clause string, tctx *TenantContext) (string, bool, error) {
	masked, imgTable := maskExplicitWorkloadImagePlaceholders(clause)
	cleaned := strings.TrimSpace(stripNegatedAndKeepPhrases(stripPurelyProhibitedDelimitedGroups(masked, tctx)))
	if cleaned == "" {
		return "", false, nil
	}
	cleaned = restoreExplicitWorkloadImagePlaceholders(cleaned, imgTable)
	matches := scanExplicitWorkloadImageMatches(cleaned)
	if len(matches) == 0 {
		return "", false, nil
	}
	var refs []string
	for _, m := range matches {
		if m.err != nil {
			return "", true, m.err
		}
		if m.val != "" {
			refs = append(refs, m.val)
		}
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

func extractRequiredCreateImageRef(
	kind string,
	target string,
	raw map[string]any,
	tctx *TenantContext,
	prompt string,
	extraSubnets []string,
) (string, bool, error) {
	if strings.TrimSpace(prompt) == "" {
		return "", false, nil
	}
	clauses, imgTable, err := splitBoundClausesMaskedWithContext(prompt, tctx)
	if err != nil {
		return "", true, err
	}
	if len(clauses) == 0 {
		return "", false, nil
	}
	matchers := collectCreateTargetMatchers(kind, target, raw)
	extraProhibited := collectPromptProhibitedMatchers(prompt, matchers, tctx)

	foundImg := ""
	hasFoundImg := false
	for _, c := range clauses {
		aff, ok := sanitizeAffirmativeClause(c, tctx)
		if !ok || detectActionWithContext(aff, tctx) != ActionCreate {
			continue
		}
		for _, seg := range expandCreateClauseSegments(aff, tctx) {
			core := stripCreateReferenceAndModifierPhrases(seg, kind, tctx, extraSubnets, extraProhibited)
			if strings.TrimSpace(core) == "" {
				continue
			}
			if !hasPositiveCreateIntent(core, seg, tctx) || !clauseSupportsCreateKindBound(core, kind, tctx) {
				continue
			}
			if len(orderedClauseBoundCreateKinds(core, tctx)) > 1 && hasMixedKindSpecConflict(core) {
				continue
			}
			explicitNames, ambiguousName := extractCreateDirectTargetNamesGuarded(core, kind, tctx, extraSubnets)
			if ambiguousName {
				continue
			}
			segMatches := false
			if len(explicitNames) > 0 {
				segMatches = matchesAnyTargetName(explicitNames, matchers)
			} else if !(kind != KindFloatingIP && clauseMentionsAnyMatcher(seg, matchers) && !clauseMentionsAnyMatcher(core, matchers)) {
				segMatches = true
			}
			if !segMatches {
				continue
			}
			img, hasImg, err := extractWorkloadImageRef(restoreExplicitWorkloadImagePlaceholders(seg, imgTable), tctx)
			if err != nil {
				return "", true, err
			}
			if hasImg {
				if hasFoundImg && img != foundImg {
					return "", true, fmt.Errorf("conflicting explicit image_ref values %q and %q for %s %q", foundImg, img, kind, target)
				}
				foundImg = img
				hasFoundImg = true
			}
		}
	}
	return foundImg, hasFoundImg, nil
}
