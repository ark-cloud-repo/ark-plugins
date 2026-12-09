package compiler

import (
	"fmt"
	"strings"
)

type createRequiredTarget struct {
	kind   string
	target string
}

func validateCreateCandidate(
	kind string,
	target string,
	raw map[string]any,
	tctx *TenantContext,
	prompt string,
	extraSubnets []string,
) error {
	if strings.TrimSpace(prompt) == "" {
		return nil
	}
	if hasAmbiguousPromptDisjunction(prompt, tctx) {
		return fmt.Errorf("create %s %q is ambiguous due to disjunctive prompt choices", kind, target)
	}
	clauses, _, err := splitBoundClausesMaskedWithContext(prompt, tctx)
	if err != nil {
		return err
	}
	if len(clauses) == 0 {
		return fmt.Errorf("create %s %q is not confirmed by any affirmative create intent in prompt", kind, target)
	}
	matchers := collectCreateTargetMatchers(kind, target, raw)
	if isCreateTargetExplicitlyProhibited(prompt, kind, matchers, tctx) {
		return fmt.Errorf("create %s %q is prohibited in prompt", kind, target)
	}
	if isKindGloballyProhibitedForCreate(prompt, kind, tctx) {
		return fmt.Errorf("create %s %q is prohibited in prompt", kind, target)
	}
	prohibited := isTargetProhibitedInPrompt(prompt, kind, matchers, tctx)
	extraProhibited := collectPromptProhibitedMatchers(prompt, matchers, tctx)

	hasMatchingClause := false
	targetExplicitlyAffirmed := false
	mentionedOnlyInStrippedRef := false
	for _, c := range clauses {
		aff, ok := sanitizeAffirmativeClause(c, tctx)
		if !ok {
			continue
		}
		if detectActionWithContext(aff, tctx) != ActionCreate {
			continue
		}
		for _, seg := range expandCreateClauseSegments(aff, tctx) {
			core := stripCreateReferenceAndModifierPhrases(seg, kind, tctx, extraSubnets, extraProhibited)
			if strings.TrimSpace(core) == "" {
				continue
			}
			if !hasPositiveCreateIntent(core, seg, tctx) {
				continue
			}
			if !clauseSupportsCreateKindBound(core, kind, tctx) {
				continue
			}
			if len(orderedClauseBoundCreateKinds(core, tctx)) > 1 && hasMixedKindSpecConflict(core) {
				continue
			}
			explicitNames, ambiguousName := extractCreateDirectTargetNamesGuarded(core, kind, tctx, extraSubnets)
			if ambiguousName {
				continue
			}
			if len(explicitNames) > 0 {
				matched := matchesAnyTargetName(explicitNames, matchers)
				if !matched && kind == KindFloatingIP {
					matched = clauseMentionsAnyMatcher(core, matchers)
				}
				if matched {
					hasMatchingClause = true
					targetExplicitlyAffirmed = true
				} else if kind != KindFloatingIP && clauseMentionsAnyMatcher(seg, matchers) {
					mentionedOnlyInStrippedRef = true
				}
				continue
			}
			if kind != KindFloatingIP && clauseMentionsAnyMatcher(seg, matchers) && !clauseMentionsAnyMatcher(core, matchers) {
				mentionedOnlyInStrippedRef = true
				continue
			}
			hasMatchingClause = true
			if clauseMentionsAnyMatcher(core, matchers) {
				targetExplicitlyAffirmed = true
			}
		}
	}
	if !hasMatchingClause {
		return fmt.Errorf("create %s %q is not confirmed by any affirmative create intent in prompt", kind, target)
	}
	if prohibited && !targetExplicitlyAffirmed {
		return fmt.Errorf("create %s %q is prohibited in prompt", kind, target)
	}
	if mentionedOnlyInStrippedRef && !targetExplicitlyAffirmed {
		return fmt.Errorf("create %s %q is only mentioned as a reference in prompt", kind, target)
	}
	return nil
}

func collectRequiredExplicitCreateTargets(prompt string, tctx *TenantContext, extraSubnets []string) []createRequiredTarget {
	if strings.TrimSpace(prompt) == "" {
		return nil
	}
	if hasAmbiguousPromptDisjunction(prompt, tctx) {
		return nil
	}
	clauses, _, err := splitBoundClausesMaskedWithContext(prompt, tctx)
	if err != nil {
		return nil
	}
	if len(clauses) == 0 {
		return nil
	}
	extraProhibited := collectPromptProhibitedMatchers(prompt, nil, tctx)
	seen := make(map[string]bool)
	var out []createRequiredTarget
	for _, c := range clauses {
		aff, ok := sanitizeAffirmativeClause(c, tctx)
		if !ok || detectActionWithContext(aff, tctx) != ActionCreate {
			continue
		}
		for _, seg := range expandCreateClauseSegments(aff, tctx) {
			base := stripCreateReferenceAndModifierPhrases(seg, "", tctx, extraSubnets, extraProhibited)
			if strings.TrimSpace(base) == "" {
				continue
			}
			kinds := orderedClauseBoundCreateKinds(base, tctx)
			if len(kinds) == 0 {
				detKind, _, _ := detectExplicitKind(base, tctx)
				if detKind != "" {
					kinds = []string{detKind}
				}
			}
			for _, kind := range kinds {
				if isKindGloballyProhibitedForCreate(prompt, kind, tctx) {
					continue
				}
				core := stripCreateReferenceAndModifierPhrases(seg, kind, tctx, extraSubnets, extraProhibited)
				if strings.TrimSpace(core) == "" {
					continue
				}
				if !hasPositiveCreateIntent(core, seg, tctx) || !clauseSupportsCreateKindBound(core, kind, tctx) {
					continue
				}
				explicitNames, ambiguous := extractCreateDirectTargetNamesGuarded(core, kind, tctx, extraSubnets)
				if ambiguous || len(explicitNames) == 0 {
					continue
				}
				for _, name := range explicitNames {
					if isCreateTargetExplicitlyProhibited(prompt, kind, []string{name}, tctx) {
						continue
					}
					key := kind + "|" + name
					if !seen[key] {
						seen[key] = true
						out = append(out, createRequiredTarget{kind: kind, target: name})
					}
				}
			}
		}
	}
	return out
}
