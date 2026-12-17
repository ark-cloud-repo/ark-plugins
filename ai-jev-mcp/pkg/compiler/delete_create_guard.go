package compiler

import (
	"regexp"
	"strings"
)

const (
	createGuardKindNounPattern = `(?:공인\s*ip|플로팅\s*ip|플로팅|가상머신|인스턴스|파드|컨테이너|워크로드|서브넷|볼륨|디스크|floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|pod|container|function|workload|subnet|vpc|volume|disk|pvc|storage)`
)

var (
	reKOLocativeNetPhrase = regexp.MustCompile(`(?i)(?:[a-z0-9][a-z0-9._-]*\s+)?(?:vpc|서브넷|subnet)\s*(?:안에|안에서|내부에|내부에서|내에|하위에)`)
	reInlineENNegCreate   = regexp.MustCompile(`(?i)(?:^|[\s,(])(?:without|instead\s+of|rather\s+than|avoid(?:ing)?|skip(?:ping)?|not|never|do\s+not|don'?t|does\s+not|doesn'?t|did\s+not|didn'?t|must\s+not|should\s+not|cannot|can'?t|will\s+not|won'?t)\s+(?:ever\s+)?(?:create|creating|make|making|add|adding|launch|launching|deploy|deploying|provision|provisioning|allocate|allocating|spin\s+up|spinning\s+up|boot(?:\s+up)?|booting(?:\s+up)?|request|requesting|issue|issuing)\b(?:\s+(?:a|an|one|another)\s+new\s+` + createGuardKindNounPattern + `)?`)
	reInlineKONegCreate   = regexp.MustCompile(
		koShortNegLeftBoundaryPattern + `(?:(?:절대|결코|따로|새로)\s+)?(?:안|못)\s*(?:생성|추가|배포|구축|설치|할당|발급|신설|만들|만드)\p{Hangul}*` +
			`|(?:생성|추가|배포|구축|설치|할당|발급|만들기?)\s*(?:은|는|을|를|도)?\s*(?:절대\s*|따로\s*)?(?:안|못)\s*(?:하|해|한|할|함)\p{Hangul}*` +
			`|(?:생성|추가|배포|구축|설치|할당|발급|만들|만드)\p{Hangul}*?지(?:는|도|만|야|가|를|조차|마저)?\s*(?:말|마|않)\p{Hangul}*(?:\s*채(?:로)?)?` +
			`|` + koNegatedDesireStemPattern + `\p{Hangul}*` +
			`|(?:생성|추가|배포|구축|설치|할당|발급|만들기?)\s*없이` +
			`|(?:(?:생성|추가|배포|구축|설치|할당|발급)하|만들|만드)(?:면|셔서는)\s*안\s*(?:돼|됨|되\p{Hangul}*)`,
	)
	reKONonCreateChuga             = regexp.MustCompile(`추가로(?:\s|$|[.,;])|추가적(?:인|으로)?`)
	reKOPurposeCreateMod           = regexp.MustCompile(`(?:생성|추가|배포|구축|설치|할당|발급)용(?:으로)?`)
	reKOAdnominalCreateMod         = regexp.MustCompile(`(?:(?:생성|추가|배포|구축|설치|할당|발급|신설)(?:되었던|됐던|된|하셨던|하신|했던|한|해\s*(?:두었던|두신|둔|놓았던|놓으신|놓은|주었던|주신|준|드린))|만들어졌던|만들어진|만들어\s*(?:두었던|두신|둔|놓았던|놓으신|놓은|주었던|주신|준|드린)|만드셨던|만들었던|만드신|만든)`)
	reENTemporalSubordLead         = regexp.MustCompile(`(?i)^(?:after|once|when|as\s+soon\s+as|upon|before|while|if|until|unless)\b`)
	reENPreNominalCreateMod        = regexp.MustCompile(`(?i)\b(?:(?:newly|recently|previously|already)\s+)?(created|deployed|provisioned|added|allocated|launched|booted|spun\s+up)\b`)
	reENOptionalNamingPrefix       = regexp.MustCompile(`(?i)^(?:(?:named|called)(?:\s+as)?\s+|name\s*(?:[:=]\s*|(?:is|as)\s+|\s+))`)
	reENFIPOwnerBridge             = regexp.MustCompile(`(?i)^(?:floating[\s-]+ip|fip)(?:\s*\([^()]*\))?\s+(?:on|of|for|from)\s+(?:(?:the|this|that|my|existing|current|newly|recently|previously|already)\s+)*`)
	reKOExistingTargetQualifiers   = regexp.MustCompile(`^(?:(?:기존|해당|현재|구|옛|오래된|문제의|불필요한|남은|임시|테스트)\s+)+`)
	reCreateGuardKindPrefix        = regexp.MustCompile(`(?i)^` + createGuardKindNounPattern + `(?:\s*:\s*|\s+)`)
	reKOAttachRelPrefix1           = regexp.MustCompile(`(?i)(?:볼륨|디스크|서브넷|volume|disk|subnet)\s+[a-z0-9][a-z0-9._-]*(?:을|를|이|가)?\s*(?:첨부한|연결된|붙은|마운트된|가진)`)
	reKOAttachRelPrefix2           = regexp.MustCompile(`(?i)[a-z0-9][a-z0-9._-]*\s*(?:볼륨|디스크|서브넷)(?:을|를|이|가)?\s*(?:첨부한|연결된|붙은|마운트된|가진)`)
	reUnnamedNewObjPrefix1         = regexp.MustCompile(`(?i)(?:새|신규|새로운|별도|다른)\s*` + createGuardKindNounPattern)
	reUnnamedNewObjPrefix2         = regexp.MustCompile(`(?i)(?:^|[\s,])` + createGuardKindNounPattern + `(?:\s*하나)?(?:을|를)(?:\s|$|[.,;])`)
	reCreateGuardIdentTok          = regexp.MustCompile(`(?i)[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?`)
	reKOResidualCreateStem         = regexp.MustCompile(`(?:생성|만들|만든|만듦|만듭|만드(?:시|셔|셨|신|실|십|세|는|니|나|오)|추가|배포|구축|설치|할당|발급|신설)`)
	reENResidualCreateVerb         = regexp.MustCompile(`(?i)\b(?:create|creates|creating|created|make|makes|making|made|add|adds|adding|added|launch|launches|launching|launched|deploy|deploys|deploying|deployed|provision|provisions|provisioning|provisioned|allocate|allocates|allocating|allocated|spin\s+up|spins\s+up|spinning\s+up|spun\s+up)\b`)
	reENSpinSplitUp                = regexp.MustCompile(`(?i)\b(spin|spins|spinning|spun)\b([^,.;\n]{1,80}?)\b(up)\b`)
	reENBootUp                     = regexp.MustCompile(`(?i)\b(boot|boots|booting|booted)\s+up\b`)
	reENContextCreateVerb          = regexp.MustCompile(`(?i)\b(boot|boots|booting|request|requests|requesting|issue|issues|issuing)\b`)
	reENContextPastVerb            = regexp.MustCompile(`(?i)\b(booted|requested|issued)\b`)
	reENPassiveCreateAuxParticiple = regexp.MustCompile(`(?i)\b(?:is|are|was|were|has\s+been|have\s+been|had\s+been|will\s+be|shall\s+be|can\s+be|could\s+be|should\s+be|would\s+be|may\s+be|might\s+be|must\s+be|gets?|got|gotten|being|be)\s+(?:(?:[a-z]+(?:-[a-z]+)?|and)\s+){0,5}(booted(?:\s+up)?|requested|issued|spun\s+up)\b`)
	reENNewWord                    = regexp.MustCompile(`(?i)\bnew\b`)
	reENIndefBeforeNew             = regexp.MustCompile(`(?i)(?:^|[\s,(])(?:a|an|one|another|extra|additional)\s+$`)
	reENVerbSubjectTrigger         = regexp.MustCompile(`(?i)(?:^|[\s,(])(?:you|we|i|they|he|she|it|to|please|will|shall|can|could|should|would|may|might|must|do|does|did|let|once|after|when|whenever|before|while|if|until|unless|then|first)\s*$`)
	reENBootNounFollow             = regexp.MustCompile(`(?i)^\s+(?:volume|disk|pvc|storage|image|drive|device|partition|order|loader|log|failure|error|loop)s?\b`)
	reENRequestNounLead            = regexp.MustCompile(`(?i)(?:^|[\s,(])(?:(?:per|by|on|upon|as\s+per|under|for|via|from)\s+(?:(?:the|a|an|this|that|my|your|our|their)\s+)?(?:(?:[a-z0-9_-]+'s|change|user|admin|customer|client|ops|team|support|ticket|service|maintenance|deletion|delete|removal|cleanup|decommission)\s+)?|(?:(?:a|an|the|this|that|my|your|our|their)\s+)?(?:change|support|ticket|service|maintenance|deletion|delete|removal|cleanup|decommission)\s+)$`)
	reENIssueNounLead              = regexp.MustCompile(`(?i)(?:^|[\s,(])(?:(?:due\s+to|because\s+of)\s+(?:[a-z]+\s+){0,3}|(?:experiencing|having|with|for|about|regarding|over|from)\s+(?:(?:a|an|the|this|that|some|any|known|ongoing|recurring|intermittent|critical|major|minor|severe)\s+)*(?:(?:network|connectivity|disk|memory|cpu|storage|hardware|software|dns|tls|ssl|cert|certificate|auth|login|config|routing|latency|performance|security|kernel|boot|cluster|node|service|pod|vm|volume|subnet|vpc)\s+)?|(?:(?:a|an|the|this|that|some|any|known|ongoing|recurring|intermittent|critical|major|minor|severe)\s+)?(?:network|connectivity|disk|memory|cpu|storage|hardware|software|dns|tls|ssl|cert|certificate|auth|login|config|routing|latency|performance|security|kernel|boot)\s+)$`)
	reENAsBeforePast               = regexp.MustCompile(`(?i)(?:^|[\s,(])as\s+$`)
	reENEmbeddedCondWord           = regexp.MustCompile(`(?i)\b(?:once|after|when|whenever|as\s+soon\s+as|as\s+long\s+as|upon|before|while|if|until|unless|provided|assuming|in\s+case)\b`)
	reLeadingENNegCreateVerb       = regexp.MustCompile(`(?i)^(?:(?:and|or|nor)\s+)?(?:without|instead\s+of|rather\s+than|avoid(?:ing)?|skip(?:ping)?|not|never|do\s+not|don'?t|does\s+not|doesn'?t|did\s+not|didn'?t|must\s+not|should\s+not|cannot|can'?t|will\s+not|won'?t)\s+(?:ever\s+)?(?:create|creating|make|making|add|adding|launch|launching|deploy|deploying|provision|provisioning|allocate|allocating|spin\s+up|spinning\s+up|boot(?:\s+up)?|booting(?:\s+up)?|request|requesting|issue|issuing)\b`)
	reInlineOrNorENCreateVerb      = regexp.MustCompile(`(?i)(?:\s)(?:or|nor)\s+(?:ever\s+)?(?:create|creating|make|making|add|adding|launch|launching|deploy|deploying|provision|provisioning|allocate|allocating|spin\s+up|spinning\s+up|boot(?:\s+up)?|booting(?:\s+up)?|request|requesting|issue|issuing)\b`)
	reLeadingENNegTailMarker       = regexp.MustCompile(`(?i)^(?:(?:and|or|nor)\s+)?(?:without|instead\s+of|rather\s+than|except|excluding|leaving|keeping|preserving|retaining)\b`)
	reLeadingENGerundCont          = regexp.MustCompile(`(?i)^(?:(?:or|nor)\s+)?(?:ever\s+)?([a-z]+ing(?:\s+up)?)\b`)
	reLeadingENImperativeNegLead   = regexp.MustCompile(`(?i)^(?:do\s+not|don'?t|does\s+not|doesn'?t|did\s+not|didn'?t|must\s+not|should\s+not|cannot|can'?t|will\s+not|won'?t|never|avoid|skip)\b`)
	reLeadingENBaseActionCont      = regexp.MustCompile(`(?i)^(?:(?:or|nor)\s+)?(?:ever\s+)?(delete|remove|destroy|drop|release|terminate|purge|erase|wipe|touch|update|resize|scale|patch|modify|change|move|rewire|create|make|add|launch|deploy|provision|allocate|spin\s+up|boot(?:\s+up)?|request|issue)\b`)
	reENCreateBaseOrGerund         = regexp.MustCompile(`(?i)^(?:create|creating|make|making|add|adding|launch|launching|deploy|deploying|provision|provisioning|allocate|allocating|spin\s+up|spinning\s+up|boot(?:\s+up)?|booting(?:\s+up)?|request|requesting|issue|issuing)$`)
	reENOrderingCue                = regexp.MustCompile(`(?i)\b(?:first|second|then|next|afterward|afterwards|subsequently|beforehand)\b`)
	reKOConditionalCreateFragment  = regexp.MustCompile(
		`(?:생성|추가|배포|구축|설치|할당|발급|신설|만들|만든|만듦|만드)\p{Hangul}*?(?:` +
			`(?:\s*(?:주\p{Hangul}*?|준|드\p{Hangul}*?|두\p{Hangul}*?|둔|놓\p{Hangul}*?|보\p{Hangul}*?|본|내\p{Hangul}*?|낸|버\p{Hangul}*?|완료\p{Hangul}*?|끝\p{Hangul}*?|되\p{Hangul}*?|된|됐\p{Hangul}*?|한|하신|하\p{Hangul}*?|난)){0,2}\s*(?:후|뒤|다음|직후|이후|때|시점|김에|마당에)\p{Hangul}*(?:\s|$|[.,;!?])` +
			`|(?:\s*(?:주|드리|두|놓|보|내|버리|되|하)\p{Hangul}*?)?고\s*(?:나서\p{Hangul}*|난\s*(?:후|뒤|다음|직후|이후)\p{Hangul}*)(?:\s|$|[.,;!?])` +
			`|(?:\s*(?:주|주시|주셨|드리|두|두시|놓|놓으시|보|내|버리|완료하|완료되|끝나|되)\p{Hangul}*?)?(?:면|라면|거든(?:요)?|자마자)(?:\s|$|[.,;!?])` +
			`|(?:\s*(?:주|주시|주어|줘|드리|두|놓|보|내|버리|완료하|완료되|끝나|되|돼|해|하)\p{Hangul}*?)?(?:어야|아야|여야|해야|돼야|줘야|야)(?:만|지(?:만)?|만\s*함)?(?:\s|$|[.,;!?])` +
			`)`,
	)
	reInlineKOProhibCreate         = regexp.MustCompile(`(?:(?:생성|추가|배포|구축|설치|할당|발급|신설)(?:하(?:는|기|시\p{Hangul}*)?)?|만들(?:기)?|만듦|만드는)[\s,"”'’\])]*?(?:(?:(?:것|일|행위)(?:은|는|도|만)?\s*)?(?:절대\s*|절대로\s*|결코\s*)?(?:금지|불가|제외))`)
	reLeadingENBareCreateContStrip = regexp.MustCompile(`(?i)^(?:(?:or|nor)\s+)?(?:ever\s+)?(?:create|creating|make|making|add|adding|launch|launching|deploy|deploying|provision|provisioning|allocate|allocating|spin\s+up|spinning\s+up|boot(?:\s+up)?|booting(?:\s+up)?|request|requesting|issue|issuing)\b`)
)

type commaSpan struct {
	start int
	end   int
	text  string
}

func splitTopLevelCommas(s string) []commaSpan {
	depths := computeDelimiterDepths(s)
	var out []commaSpan
	segStart := 0
	for i := 0; i < len(s); i++ {
		if depths[i] > 0 || s[i] != ',' {
			continue
		}
		out = append(out, commaSpan{
			start: segStart,
			end:   i,
			text:  strings.TrimSpace(s[segStart:i]),
		})
		segStart = i + 1
	}
	out = append(out, commaSpan{
		start: segStart,
		end:   len(s),
		text:  strings.TrimSpace(s[segStart:]),
	})
	return out
}

func hasLaterOrNorPiece(pieces []commaSpan, idx int) bool {
	for j := idx + 1; j < len(pieces); j++ {
		if reLeadingOrNor.MatchString(pieces[j].text) {
			return true
		}
	}
	return false
}

func stripSingleLeadingNegatedCreateVerb(item string, isFirst, allowBareListVerb bool) string {
	cur := item
	if isFirst {
		if loc := reLeadingENNegCreateVerb.FindStringIndex(cur); len(loc) == 2 {
			cur = cur[:loc[0]] + " " + cur[loc[1]:]
		}
		return reInlineOrNorENCreateVerb.ReplaceAllString(cur, " ")
	}
	if loc := reLeadingENNegCreateVerb.FindStringIndex(cur); len(loc) == 2 {
		cur = cur[:loc[0]] + " " + cur[loc[1]:]
	} else if allowBareListVerb {
		if loc := reLeadingENBareCreateContStrip.FindStringIndex(cur); len(loc) == 2 {
			cur = cur[:loc[0]] + " " + cur[loc[1]:]
		}
	}
	return reInlineOrNorENCreateVerb.ReplaceAllString(cur, " ")
}

func stripSafeNegatedAndKeepInCreateGuard(clause string) string {
	cur := maskKOActionMetaNounPhrases(stripNonExecutingKOActionMetaSpans(clause, nil))
	for _, re := range []*regexp.Regexp{reStripENNegDel, reStripENKeep, reStripKONegDel, reStripKOKeep} {
		cur = re.ReplaceAllStringFunc(cur, func(match string) string {
			if reENEmbeddedCondWord.MatchString(match) || hasResidualCreateStem(match, "") {
				return match
			}
			return " "
		})
	}
	return strings.TrimSpace(cur)
}

func isPureENSubordinateNegationItem(item string, isFirst, hasLaterOrNor, imperativeNegScope bool, tctx *TenantContext) bool {
	trimmed := strings.TrimSpace(item)
	if trimmed == "" || reENEmbeddedCondWord.MatchString(trimmed) {
		return false
	}
	allowBareListVerb := false
	if !isFirst {
		switch {
		case reLeadingENNegTailMarker.MatchString(trimmed) || reLeadingENImperativeNegLead.MatchString(trimmed):
		case reLeadingENGerundCont.MatchString(trimmed):
			m := reLeadingENGerundCont.FindStringSubmatch(trimmed)
			if len(m) == 2 && reENCreateBaseOrGerund.MatchString(m[1]) {
				if !reLeadingOrNor.MatchString(trimmed) && (!hasLaterOrNor || reENOrderingCue.MatchString(trimmed)) {
					return false
				}
				allowBareListVerb = true
			}
		case imperativeNegScope && reLeadingENBaseActionCont.MatchString(trimmed):
			m := reLeadingENBaseActionCont.FindStringSubmatch(trimmed)
			if len(m) == 2 && reENCreateBaseOrGerund.MatchString(m[1]) {
				if !reLeadingOrNor.MatchString(trimmed) && (!hasLaterOrNor || reENOrderingCue.MatchString(trimmed)) {
					return false
				}
				allowBareListVerb = true
			}
		case isClauseNegatedOrProtective(trimmed, tctx):
			return !hasResidualCreateStemWithContext(stripSafeNegatedAndKeepInCreateGuard(reInlineENNegCreate.ReplaceAllString(trimmed, " ")), "", tctx, nil)
		default:
			return false
		}
	}
	rem := stripSingleLeadingNegatedCreateVerb(trimmed, isFirst, allowBareListVerb)
	return !hasResidualCreateStemWithContext(rem, "", tctx, nil)
}

func extractUnnegatedCreateRemainder(segment string, tctx *TenantContext) (string, bool) {
	trimmed := strings.TrimSpace(segment)
	if trimmed == "" || !hasResidualCreateStemWithContext(trimmed, "", tctx, nil) {
		return "", false
	}
	pieces := splitTopLevelCommas(trimmed)
	impNeg := reLeadingENImperativeNegLead.MatchString(trimmed)
	for i := 0; i < len(pieces); i++ {
		piece := pieces[i].text
		if piece == "" {
			continue
		}
		if reInlineKONegCreate.MatchString(piece) || hasProtectiveKOActionMetaSpan(piece, tctx) || reKONegatedOrProhib.MatchString(strings.ToLower(maskNamedAndContextResourceNouns(piece, tctx))) {
			koRem := stripNonExecutingKOActionMetaSpans(piece, tctx)
			koRem = reInlineKONegCreate.ReplaceAllString(koRem, " ")
			koRem = reInlineKOProhibCreate.ReplaceAllString(koRem, " ")
			koRem = reKONonCreateChuga.ReplaceAllString(koRem, " ")
			koRem = reKOPurposeCreateMod.ReplaceAllString(koRem, " ")
			koRem = stripSafeNegatedAndKeepInCreateGuard(koRem)
			if !hasResidualCreateStemWithContext(koRem, "", tctx, nil) {
				continue
			}
			if loc := reInlineKONegCreate.FindStringIndex(piece); len(loc) == 2 {
				leftNeg := strings.TrimSpace(piece[:loc[1]])
				rightAfterNeg := strings.TrimSpace(piece[loc[1]:])
				if rightAfterNeg != "" && hasSubjectlessSameActionRefusalConflict(leftNeg, rightAfterNeg, tctx) && !hasUnresolvedCreateConditionClause(rightAfterNeg, tctx, nil) {
					return "", false
				}
			}
			rem := strings.TrimSpace(trimmed[pieces[i].start:])
			if i > 0 && hasSubjectlessSameActionRefusalConflict(strings.TrimSpace(trimmed[:pieces[i].start]), rem, tctx) && !hasUnresolvedCreateConditionClause(rem, tctx, nil) {
				return "", false
			}
			if hasResidualCreateStemWithContext(stripNegatedAndRefCreateSpansInDeleteClause(rem, "", tctx, nil), "", tctx, nil) {
				return rem, true
			}
			return "", false
		}
		if isPureENSubordinateNegationItem(piece, i == 0, hasLaterOrNorPiece(pieces, i), impNeg, tctx) {
			continue
		}
		if detectActionWithContext(piece, tctx) == ActionDelete && !hasUnresolvedCreateInDeleteClause(piece, tctx, nil) {
			continue
		}
		if !hasResidualCreateStemWithContext(piece, "", tctx, nil) {
			continue
		}
		rem := strings.TrimSpace(trimmed[pieces[i].start:])
		if i > 0 {
			prefix := strings.TrimSpace(strings.TrimRight(strings.TrimSpace(trimmed[:pieces[i].start]), ","))
			if hasOpenEnglishNegationScope(prefix, tctx) && !reENTemporalSubordLead.MatchString(rem) && !reENEmbeddedCondWord.MatchString(piece) {
				continue
			}
		}
		if i > 0 && hasSubjectlessSameActionRefusalConflict(strings.TrimSpace(trimmed[:pieces[i].start]), rem, tctx) && !hasUnresolvedCreateConditionClause(rem, tctx, nil) {
			return "", false
		}
		if hasResidualCreateStemWithContext(stripNegatedAndRefCreateSpansInDeleteClause(rem, "", tctx, nil), "", tctx, nil) {
			return rem, true
		}
	}
	return "", false
}

func collectBoundTargetAliases(obj boundCommandObject, tctx *TenantContext) []string {
	var out []string
	seen := make(map[string]bool)
	add := func(raw string) {
		low := strings.ToLower(strings.TrimSpace(raw))
		if low != "" && !seen[low] {
			seen[low] = true
			out = append(out, low)
		}
	}
	add(obj.Target)
	if obj.Kind == KindFloatingIP {
		add(resolveDeleteTargetName(obj, KindFloatingIP, tctx))
	}
	return out
}

func hasUnresolvedCreateInDeleteClauseWithRaw(rawClause, affClause string, tctx *TenantContext, extraSubnets []string) bool {
	bound := extractBoundDeleteTargetsWithRaw(rawClause, affClause, tctx, extraSubnets)
	var aliases []string
	if len(bound) == 1 {
		aliases = collectBoundTargetAliases(bound[0], tctx)
	}
	boundTarget := ""
	if len(aliases) > 0 {
		boundTarget = aliases[0]
	}
	cur := stripNegatedAndRefCreateSpansInDeleteClause(affClause, boundTarget, tctx, extraSubnets)
	for _, alias := range aliases {
		cur = stripBoundTargetAdnominalCreateModifiers(cur, alias, tctx)
	}
	for i := 1; i < len(aliases); i++ {
		cur = maskWholeIdentifier(cur, aliases[i])
	}
	return hasResidualCreateStemWithContext(cur, boundTarget, tctx, extraSubnets)
}

func hasUnresolvedCreateInDeleteClause(clause string, tctx *TenantContext, extraSubnets []string) bool {
	return hasUnresolvedCreateInDeleteClauseWithRaw(clause, clause, tctx, extraSubnets)
}

func stripNegatedAndRefCreateSpansInDeleteClause(clause, boundTarget string, tctx *TenantContext, extraSubnets []string) string {
	_ = boundTarget
	cur := normalizePromptText(clause)
	cur = stripNegatedParentheticals(cur, tctx)
	cur = stripTrailingSubordinateNegatedOrKeep(cur, tctx)
	cur = stripReferenceWorkloadPhrases(cur)
	cur = stripDestinationSubnetPhrases(cur, tctx, extraSubnets)
	cur = reKOLocativeNetPhrase.ReplaceAllString(cur, " ")
	cur = maskKOActionMetaNounPhrases(stripNonExecutingKOActionMetaSpans(cur, tctx))
	cur = stripSafeNegatedAndKeepInCreateGuard(cur)
	cur = reInlineENNegCreate.ReplaceAllString(cur, " ")
	cur = reInlineKONegCreate.ReplaceAllString(cur, " ")
	cur = reInlineKOProhibCreate.ReplaceAllString(cur, " ")
	cur = maskNonActionKOAdverbs(reKONonCreateChuga.ReplaceAllString(cur, " "))
	return strings.TrimSpace(cur)
}

func stripBoundTargetAdnominalCreateModifiers(cur, boundTarget string, tctx *TenantContext) string {
	if boundTarget == "" {
		return cur
	}
	cur = reKOPurposeCreateMod.ReplaceAllString(cur, " ")
	locs := reKOAdnominalCreateMod.FindAllStringIndex(cur, -1)
	for i := len(locs) - 1; i >= 0; i-- {
		vStart, vEnd := locs[i][0], locs[i][1]
		if suffixStartsWithBoundDeleteTarget(cur[vEnd:], boundTarget) && !prefixHasSeparateCreateObject(cur[:vStart], boundTarget, tctx) {
			cur = cur[:vStart] + " " + cur[vEnd:]
		}
	}
	return stripEnglishBoundTargetPassiveCreateMod(cur, boundTarget, tctx)
}

func stripEnglishBoundTargetPassiveCreateMod(cur, boundTarget string, tctx *TenantContext) string {
	if boundTarget == "" || reENTemporalSubordLead.MatchString(strings.TrimSpace(cur)) {
		return cur
	}
	rePost := regexp.MustCompile(`(?i)` + regexp.QuoteMeta(boundTarget) + `(?:\s+` + createGuardKindNounPattern + `)?\s+(?:(?:that|which)\s+(?:was|were|has\s+been|had\s+been)\s+)?(created|made|added|deployed|launched|provisioned|allocated|booted|spun\s+up)\b`)
	postLocs := rePost.FindAllStringSubmatchIndex(cur, -1)
	for i := len(postLocs) - 1; i >= 0; i-- {
		m := postLocs[i]
		if len(m) < 4 || m[2] < 0 || m[3] <= m[2] {
			continue
		}
		if m[0] > 0 && isIdentifierChar(strings.ToLower(cur[m[0]-1 : m[0]])[0]) {
			continue
		}
		cur = cur[:m[2]] + " " + cur[m[3]:]
	}
	preLocs := reENPreNominalCreateMod.FindAllStringSubmatchIndex(cur, -1)
	for i := len(preLocs) - 1; i >= 0; i-- {
		m := preLocs[i]
		if len(m) < 4 || m[2] < 0 || m[3] <= m[2] {
			continue
		}
		if suffixStartsWithBoundDeleteTarget(cur[m[3]:], boundTarget) && !prefixHasSeparateCreateObject(cur[:m[0]], boundTarget, tctx) {
			cur = cur[:m[2]] + " " + cur[m[3]:]
		}
	}
	return cur
}

func matchesBoundTargetAtStart(rem, boundTarget string) bool {
	s := strings.TrimSpace(rem)
	if s == "" || boundTarget == "" {
		return false
	}
	var closeQuote string
	switch {
	case strings.HasPrefix(s, `"`):
		s = s[1:]
		closeQuote = `"`
	case strings.HasPrefix(s, `'`):
		s = s[1:]
		closeQuote = `'`
	case strings.HasPrefix(s, "`"):
		s = s[1:]
		closeQuote = "`"
	case strings.HasPrefix(s, "“"):
		s = strings.TrimPrefix(s, "“")
		closeQuote = "”"
	case strings.HasPrefix(s, "‘"):
		s = strings.TrimPrefix(s, "‘")
		closeQuote = "’"
	}
	low := strings.ToLower(s)
	if !strings.HasPrefix(low, boundTarget) {
		return false
	}
	after := s[len(boundTarget):]
	if closeQuote != "" {
		after = strings.TrimPrefix(after, closeQuote)
	}
	if after == "" {
		return true
	}
	lowAfter := strings.ToLower(after[:1])
	return !isIdentifierChar(lowAfter[0])
}

func suffixStartsWithBoundDeleteTarget(suffix, boundTarget string) bool {
	if boundTarget == "" {
		return false
	}
	s := strings.TrimSpace(suffix)
	s = reKOExistingTargetQualifiers.ReplaceAllString(s, "")
	if matchesBoundTargetAtStart(s, boundTarget) {
		return true
	}
	if loc := reENOptionalNamingPrefix.FindStringIndex(s); len(loc) == 2 {
		if matchesBoundTargetAtStart(s[loc[1]:], boundTarget) {
			return true
		}
	}
	if floc := reENFIPOwnerBridge.FindStringIndex(s); len(floc) == 2 {
		rest := strings.TrimSpace(s[floc[1]:])
		if matchesBoundTargetAtStart(rest, boundTarget) {
			return true
		}
		if nloc := reENOptionalNamingPrefix.FindStringIndex(rest); len(nloc) == 2 {
			if matchesBoundTargetAtStart(rest[nloc[1]:], boundTarget) {
				return true
			}
		}
		if kloc := reCreateGuardKindPrefix.FindStringIndex(rest); len(kloc) == 2 {
			krest := strings.TrimSpace(rest[kloc[1]:])
			if matchesBoundTargetAtStart(krest, boundTarget) {
				return true
			}
			if nloc := reENOptionalNamingPrefix.FindStringIndex(krest); len(nloc) == 2 {
				if matchesBoundTargetAtStart(krest[nloc[1]:], boundTarget) {
					return true
				}
			}
		}
	}
	if loc := reCreateGuardKindPrefix.FindStringIndex(s); len(loc) == 2 {
		rest := strings.TrimSpace(s[loc[1]:])
		if matchesBoundTargetAtStart(rest, boundTarget) {
			return true
		}
		if nloc := reENOptionalNamingPrefix.FindStringIndex(rest); len(nloc) == 2 {
			return matchesBoundTargetAtStart(rest[nloc[1]:], boundTarget)
		}
	}
	return false
}

func isCreateGuardSkipWord(tok string) bool {
	if isDisallowedDeleteTargetToken(tok) {
		return true
	}
	switch tok {
	case "yesterday", "today", "earlier", "before", "previously", "recently", "already",
		"newly", "just", "ago", "last", "was", "were", "has", "had", "been", "be",
		"is", "are", "by", "at", "i", "we", "you", "they", "it", "please",
		"destroy", "drop", "release", "terminate", "purge":
		return true
	default:
		return false
	}
}

func prefixHasSeparateCreateObject(prefix, boundTarget string, tctx *TenantContext) bool {
	_ = tctx
	p := strings.TrimSpace(prefix)
	if p == "" {
		return false
	}
	p = reKOAttachRelPrefix1.ReplaceAllString(p, " ")
	p = reKOAttachRelPrefix2.ReplaceAllString(p, " ")
	if reUnnamedNewObjPrefix1.MatchString(p) || reUnnamedNewObjPrefix2.MatchString(p) {
		return true
	}
	for _, tok := range reCreateGuardIdentTok.FindAllString(p, -1) {
		low := strings.ToLower(strings.TrimSpace(tok))
		if low == "" || low == boundTarget || isCreateGuardSkipWord(low) {
			continue
		}
		return true
	}
	return false
}

func isENIdentBodyByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' || b == '_'
}

func isStandaloneENWordMatch(s string, start, end int) bool {
	if start > 0 && isIdentCharByte(s[start-1]) {
		return false
	}
	if end < len(s) {
		if isENIdentBodyByte(s[end]) {
			return false
		}
		if s[end] == '.' && end+1 < len(s) && isENIdentBodyByte(s[end+1]) {
			return false
		}
	}
	return true
}

func endsWithENVerbSubjectOrTrigger(before string) bool {
	if strings.TrimSpace(before) == "" {
		return true
	}
	return reENVerbSubjectTrigger.MatchString(before)
}

func isHarmlessENNounControl(verb, before, after string) bool {
	if verb == "boot" && reENBootNounFollow.MatchString(after) {
		return true
	}
	if endsWithENVerbSubjectOrTrigger(before) {
		return false
	}
	switch verb {
	case "boot":
		return reENBootNounFollow.MatchString(after)
	case "request", "requests":
		return reENRequestNounLead.MatchString(before)
	case "issue", "issues":
		return reENIssueNounLead.MatchString(before)
	default:
		return false
	}
}

func extractPrerequisiteVerbTail(after string) string {
	trimmed := strings.TrimSpace(after)
	if trimmed == "" {
		return ""
	}
	depths := computeDelimiterDepths(trimmed)
	for i := 0; i < len(trimmed); i++ {
		if i < len(depths) && depths[i] != 0 {
			continue
		}
		switch trimmed[i] {
		case ',', ';', '\n', ')', ']', '!', '?':
			return strings.TrimSpace(trimmed[:i])
		case '.':
			if i+1 == len(trimmed) || trimmed[i+1] == ' ' || trimmed[i+1] == '\t' || trimmed[i+1] == '\n' {
				return strings.TrimSpace(trimmed[:i])
			}
		}
	}
	return strings.TrimSpace(trimmed)
}

func isInsideENConditionalSpan(text string, pos int) bool {
	if pos <= 0 || pos > len(text) {
		return false
	}
	depths := computeDelimiterDepths(text[:pos])
	segStart := 0
	for i := pos - 1; i >= 0; i-- {
		if i < len(depths) && depths[i] != 0 {
			continue
		}
		b := text[i]
		if b == ',' || b == ';' || b == '\n' || b == '(' || b == ')' || (b == '.' && (i+1 == pos || text[i+1] == ' ' || text[i+1] == '\t')) {
			segStart = i + 1
			break
		}
	}
	seg := text[segStart:pos]
	qRanges := reQuotedSpan.FindAllStringIndex(seg, -1)
	for _, loc := range reENEmbeddedCondWord.FindAllStringIndex(seg, -1) {
		if len(loc) == 2 && isStandaloneENWordMatch(seg, loc[0], loc[1]) && !isInsideQuotedRange(qRanges, loc[0], loc[1]) {
			return true
		}
	}
	return false
}

func enVerbHasCreateTargetOrKind(baseVerb, after string, tctx *TenantContext, extraSubnets []string) bool {
	tail := extractPrerequisiteVerbTail(after)
	if tail == "" {
		return false
	}
	cand := baseVerb + " " + tail
	if len(orderedClauseBoundCreateKinds(cand, tctx)) > 0 {
		return true
	}
	names, ambiguous := extractCreateDirectTargetNames(cand, KindVirtualMachine, tctx, extraSubnets)
	return len(names) > 0 || ambiguous
}

func normalizeENContextCreateBaseVerb(verb string) string {
	switch verb {
	case "boot", "boots", "booting", "booted":
		return "boot"
	case "request", "requests", "requesting", "requested":
		return "request"
	case "issue", "issues", "issuing", "issued":
		return "issue"
	default:
		return verb
	}
}

func hasUnmaskedENCreatePrerequisite(unmasked string, tctx *TenantContext, extraSubnets []string) bool {
	qRanges := reQuotedSpan.FindAllStringIndex(unmasked, -1)
	for _, loc := range reENBootUp.FindAllStringIndex(unmasked, -1) {
		if isStandaloneENWordMatch(unmasked, loc[0], loc[1]) && !isInsideQuotedRange(qRanges, loc[0], loc[1]) {
			return true
		}
	}
	for _, loc := range reENSpinSplitUp.FindAllStringSubmatchIndex(unmasked, -1) {
		if len(loc) >= 8 &&
			isStandaloneENWordMatch(unmasked, loc[2], loc[3]) &&
			isStandaloneENWordMatch(unmasked, loc[6], loc[7]) &&
			!isInsideQuotedRange(qRanges, loc[0], loc[1]) &&
			strings.TrimSpace(unmasked[loc[4]:loc[5]]) != "" {
			return true
		}
	}
	for _, loc := range reENPassiveCreateAuxParticiple.FindAllStringIndex(unmasked, -1) {
		if isStandaloneENWordMatch(unmasked, loc[0], loc[1]) && !isInsideQuotedRange(qRanges, loc[0], loc[1]) {
			return true
		}
	}
	for _, loc := range reENContextCreateVerb.FindAllStringIndex(unmasked, -1) {
		if !isStandaloneENWordMatch(unmasked, loc[0], loc[1]) || isInsideQuotedRange(qRanges, loc[0], loc[1]) {
			continue
		}
		verb := strings.ToLower(unmasked[loc[0]:loc[1]])
		before := unmasked[:loc[0]]
		after := unmasked[loc[1]:]
		if isHarmlessENNounControl(verb, before, after) {
			continue
		}
		if isInsideENConditionalSpan(unmasked, loc[0]) {
			return true
		}
		if enVerbHasCreateTargetOrKind(normalizeENContextCreateBaseVerb(verb), after, tctx, extraSubnets) {
			return true
		}
	}
	for _, loc := range reENContextPastVerb.FindAllStringIndex(unmasked, -1) {
		if !isStandaloneENWordMatch(unmasked, loc[0], loc[1]) || isInsideQuotedRange(qRanges, loc[0], loc[1]) {
			continue
		}
		verb := strings.ToLower(unmasked[loc[0]:loc[1]])
		before := unmasked[:loc[0]]
		after := unmasked[loc[1]:]
		if reENAsBeforePast.MatchString(before) {
			continue
		}
		if isInsideENConditionalSpan(unmasked, loc[0]) {
			return true
		}
		if endsWithENVerbSubjectOrTrigger(before) && enVerbHasCreateTargetOrKind(normalizeENContextCreateBaseVerb(verb), after, tctx, extraSubnets) {
			return true
		}
	}
	for _, loc := range reENNewWord.FindAllStringIndex(unmasked, -1) {
		if !isStandaloneENWordMatch(unmasked, loc[0], loc[1]) || isInsideQuotedRange(qRanges, loc[0], loc[1]) {
			continue
		}
		before := unmasked[:loc[0]]
		after := unmasked[loc[1]:]
		tail := extractPrerequisiteVerbTail(after)
		if tail == "" {
			continue
		}
		cand := "new " + tail
		inCond := isInsideENConditionalSpan(unmasked, loc[0])
		if (inCond || reENIndefBeforeNew.MatchString(before)) && len(orderedClauseBoundCreateKinds(cand, tctx)) > 0 {
			return true
		}
		if names, ambiguous := extractCreateDirectTargetNames(cand, KindVirtualMachine, tctx, extraSubnets); len(names) > 0 || ambiguous {
			return true
		}
	}
	return false
}

func hasResidualCreateStem(residual, boundTarget string) bool {
	return hasResidualCreateStemWithContext(residual, boundTarget, nil, nil)
}

func hasResidualCreateStemWithContext(residual, boundTarget string, tctx *TenantContext, extraSubnets []string) bool {
	unmasked := maskExplicitWorkloadImages(residual)
	if boundTarget != "" {
		unmasked = maskWholeIdentifier(unmasked, boundTarget)
	}
	if hasUnmaskedENCreatePrerequisite(unmasked, tctx, extraSubnets) {
		return true
	}
	masked := reCreateGuardIdentTok.ReplaceAllStringFunc(unmasked, func(tok string) string {
		if isCompoundIdentifier(tok) {
			return " "
		}
		return tok
	})
	return reKOResidualCreateStem.MatchString(masked) || reENResidualCreateVerb.MatchString(masked)
}

func hasUnresolvedCreateConditionClause(clause string, tctx *TenantContext, extraSubnets []string) bool {
	trimmed := strings.TrimSpace(clause)
	if trimmed == "" || detectActionWithContext(trimmed, tctx) != ActionCreate {
		return false
	}
	cur := stripNegatedAndRefCreateSpansInDeleteClause(trimmed, "", tctx, extraSubnets)
	if !hasResidualCreateStemWithContext(cur, "", tctx, extraSubnets) {
		return false
	}
	if reENTemporalSubordLead.MatchString(trimmed) {
		return true
	}
	if condLoc := reENEmbeddedCondWord.FindStringIndex(cur); len(condLoc) == 2 {
		if verbLoc := reENResidualCreateVerb.FindStringIndex(cur); len(verbLoc) == 2 && condLoc[0] < verbLoc[0] {
			return true
		}
		if hasUnmaskedENCreatePrerequisite(cur[condLoc[0]:], tctx, extraSubnets) {
			return true
		}
	}
	if reKOConditionalCreateFragment.MatchString(cur) && !reKOSentenceEnding.MatchString(trimmed) {
		return true
	}
	return !hasPositiveCreateIntent(cur, cur, tctx)
}
