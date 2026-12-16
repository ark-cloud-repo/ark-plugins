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
	reInlineENNegCreate   = regexp.MustCompile(`(?i)(?:^|[\s,(])(?:without|instead\s+of|rather\s+than|avoid(?:ing)?|skip(?:ping)?|not|never|do\s+not|don'?t|does\s+not|doesn'?t|did\s+not|didn'?t|must\s+not|should\s+not|cannot|can'?t|will\s+not|won'?t)\s+(?:ever\s+)?(?:create|creating|make|making|add|adding|launch|launching|deploy|deploying|provision|provisioning|allocate|allocating)\b`)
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
	reENPreNominalCreateMod        = regexp.MustCompile(`(?i)\b(?:(?:newly|recently|previously|already)\s+)?(created|deployed|provisioned|added|allocated)\b`)
	reKOExistingTargetQualifiers   = regexp.MustCompile(`^(?:(?:기존|해당|현재|구|옛|오래된|문제의|불필요한|남은|임시|테스트)\s+)+`)
	reCreateGuardKindPrefix        = regexp.MustCompile(`(?i)^` + createGuardKindNounPattern + `(?:\s*:\s*|\s+)`)
	reKOAttachRelPrefix1           = regexp.MustCompile(`(?i)(?:볼륨|디스크|서브넷|volume|disk|subnet)\s+[a-z0-9][a-z0-9._-]*(?:을|를|이|가)?\s*(?:첨부한|연결된|붙은|마운트된|가진)`)
	reKOAttachRelPrefix2           = regexp.MustCompile(`(?i)[a-z0-9][a-z0-9._-]*\s*(?:볼륨|디스크|서브넷)(?:을|를|이|가)?\s*(?:첨부한|연결된|붙은|마운트된|가진)`)
	reUnnamedNewObjPrefix1         = regexp.MustCompile(`(?i)(?:새|신규|새로운|별도|다른)\s*` + createGuardKindNounPattern)
	reUnnamedNewObjPrefix2         = regexp.MustCompile(`(?i)(?:^|[\s,])` + createGuardKindNounPattern + `(?:\s*하나)?(?:을|를)(?:\s|$|[.,;])`)
	reCreateGuardIdentTok          = regexp.MustCompile(`(?i)[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?`)
	reKOResidualCreateStem         = regexp.MustCompile(`(?:생성|만들|만든|만듦|만듭|만드(?:시|셔|셨|신|실|십|세|는|니|나|오)|추가|배포|구축|설치|할당|발급|신설)`)
	reENResidualCreateVerb         = regexp.MustCompile(`(?i)\b(?:create|creates|creating|created|make|makes|making|made|add|adds|adding|added|launch|launches|launching|launched|deploy|deploys|deploying|deployed|provision|provisions|provisioning|provisioned|allocate|allocates|allocating|allocated)\b`)
	reENEmbeddedCondWord           = regexp.MustCompile(`(?i)\b(?:once|after|when|whenever|as\s+soon\s+as|as\s+long\s+as|upon|before|while|if|until|unless|provided|assuming|in\s+case)\b`)
	reLeadingENNegCreateVerb       = regexp.MustCompile(`(?i)^(?:(?:and|or|nor)\s+)?(?:without|instead\s+of|rather\s+than|avoid(?:ing)?|skip(?:ping)?|not|never|do\s+not|don'?t|does\s+not|doesn'?t|did\s+not|didn'?t|must\s+not|should\s+not|cannot|can'?t|will\s+not|won'?t)\s+(?:ever\s+)?(?:create|creating|make|making|add|adding|launch|launching|deploy|deploying|provision|provisioning|allocate|allocating)\b`)
	reInlineOrNorENCreateVerb      = regexp.MustCompile(`(?i)(?:\s)(?:or|nor)\s+(?:ever\s+)?(?:create|creating|make|making|add|adding|launch|launching|deploy|deploying|provision|provisioning|allocate|allocating)\b`)
	reLeadingENNegTailMarker       = regexp.MustCompile(`(?i)^(?:(?:and|or|nor)\s+)?(?:without|instead\s+of|rather\s+than|except|excluding|leaving|keeping|preserving|retaining)\b`)
	reLeadingENGerundCont          = regexp.MustCompile(`(?i)^(?:(?:or|nor)\s+)?(?:ever\s+)?([a-z]+ing)\b`)
	reLeadingENImperativeNegLead   = regexp.MustCompile(`(?i)^(?:do\s+not|don'?t|does\s+not|doesn'?t|did\s+not|didn'?t|must\s+not|should\s+not|cannot|can'?t|will\s+not|won'?t|never|avoid|skip)\b`)
	reLeadingENBaseActionCont      = regexp.MustCompile(`(?i)^(?:(?:or|nor)\s+)?(?:ever\s+)?(delete|remove|destroy|drop|release|terminate|purge|erase|wipe|touch|update|resize|scale|patch|modify|change|move|rewire|create|make|add|launch|deploy|provision|allocate)\b`)
	reENCreateBaseOrGerund         = regexp.MustCompile(`(?i)^(?:create|creating|make|making|add|adding|launch|launching|deploy|deploying|provision|provisioning|allocate|allocating)$`)
	reENOrderingCue                = regexp.MustCompile(`(?i)\b(?:first|second|then|next|afterward|afterwards|subsequently|beforehand)\b`)
	reKOConditionalCreateFragment  = regexp.MustCompile(`(?:생성|추가|배포|구축|설치|할당|발급|신설|만들|만든|만듦)\p{Hangul}*(?:\s+(?:후|뒤|다음|직후|이후|때|시점)\p{Hangul}*|(?:면|라면|거든|자마자)(?:\s|$|[.,;]))`)
	reInlineKOProhibCreate         = regexp.MustCompile(`(?:(?:생성|추가|배포|구축|설치|할당|발급|신설)(?:하(?:는|기|시\p{Hangul}*)?)?|만들(?:기)?|만듦|만드는)[\s,"”'’\])]*?(?:(?:(?:것|일|행위)(?:은|는|도|만)?\s*)?(?:절대\s*|절대로\s*|결코\s*)?(?:금지|불가|제외))`)
	reLeadingENBareCreateContStrip = regexp.MustCompile(`(?i)^(?:(?:or|nor)\s+)?(?:ever\s+)?(?:create|creating|make|making|add|adding|launch|launching|deploy|deploying|provision|provisioning|allocate|allocating)\b`)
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
			return !hasResidualCreateStem(stripSafeNegatedAndKeepInCreateGuard(reInlineENNegCreate.ReplaceAllString(trimmed, " ")), "")
		default:
			return false
		}
	}
	rem := stripSingleLeadingNegatedCreateVerb(trimmed, isFirst, allowBareListVerb)
	return !hasResidualCreateStem(rem, "")
}

func stripConfirmedTrailingENSubordinate(cur string, tctx *TenantContext) string {
	depths := computeDelimiterDepths(cur)
	locs := reSubordinateENMarker.FindAllStringIndex(cur, -1)
	for _, loc := range locs {
		if loc[0] < len(depths) && depths[loc[0]] > 0 {
			continue
		}
		head := strings.TrimSpace(cur[:loc[0]])
		tail := strings.TrimSpace(cur[loc[0]:])
		if !hasExplicitActionKeywordWithContext(head, tctx) || isClauseNegatedOrProtective(head, tctx) || !hasActionOrProtectiveCue(tail, tctx) {
			continue
		}
		pieces := splitTopLevelCommas(tail)
		k := 0
		for k < len(pieces) && isPureENSubordinateNegationItem(pieces[k].text, k == 0, hasLaterOrNorPiece(pieces, k), false, tctx) {
			k++
		}
		if k == len(pieces) {
			return head
		}
		if k == 0 {
			return cur
		}
		rem := strings.TrimSpace(tail[pieces[k].start:])
		if rem == "" {
			return head
		}
		return strings.TrimSpace(head + ", " + rem)
	}
	return cur
}

func extractUnnegatedCreateRemainder(segment string, tctx *TenantContext) (string, bool) {
	trimmed := strings.TrimSpace(segment)
	if trimmed == "" || !hasResidualCreateStem(trimmed, "") {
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
			if !hasResidualCreateStem(koRem, "") {
				continue
			}
			rem := strings.TrimSpace(trimmed[pieces[i].start:])
			if i > 0 && hasSubjectlessSameActionRefusalConflict(strings.TrimSpace(trimmed[:pieces[i].start]), rem, tctx) && !hasUnresolvedCreateConditionClause(rem, tctx, nil) {
				return "", false
			}
			if hasResidualCreateStem(stripNegatedAndRefCreateSpansInDeleteClause(rem, "", tctx, nil), "") {
				return rem, true
			}
			return "", false
		}
		if isPureENSubordinateNegationItem(piece, i == 0, hasLaterOrNorPiece(pieces, i), impNeg, tctx) {
			continue
		}
		if !hasResidualCreateStem(piece, "") {
			continue
		}
		rem := strings.TrimSpace(trimmed[pieces[i].start:])
		if i > 0 && hasSubjectlessSameActionRefusalConflict(strings.TrimSpace(trimmed[:pieces[i].start]), rem, tctx) && !hasUnresolvedCreateConditionClause(rem, tctx, nil) {
			return "", false
		}
		if hasResidualCreateStem(stripNegatedAndRefCreateSpansInDeleteClause(rem, "", tctx, nil), "") {
			return rem, true
		}
	}
	return "", false
}

func hasUnresolvedCreateInDeleteClause(clause string, tctx *TenantContext, extraSubnets []string) bool {
	bound := extractBoundDeleteTargets(clause, tctx, extraSubnets)
	boundTarget := ""
	if len(bound) == 1 {
		boundTarget = strings.ToLower(strings.TrimSpace(bound[0].Target))
	}
	cur := stripNegatedAndRefCreateSpansInDeleteClause(clause, boundTarget, tctx, extraSubnets)
	cur = stripBoundTargetAdnominalCreateModifiers(cur, boundTarget, tctx)
	return hasResidualCreateStem(cur, boundTarget)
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
	rePost := regexp.MustCompile(`(?i)` + regexp.QuoteMeta(boundTarget) + `(?:\s+` + createGuardKindNounPattern + `)?\s+(?:(?:that|which)\s+(?:was|were|has\s+been|had\s+been)\s+)?(created|made|added|deployed|launched|provisioned|allocated)\b`)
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
	if loc := reCreateGuardKindPrefix.FindStringIndex(s); len(loc) == 2 {
		return matchesBoundTargetAtStart(s[loc[1]:], boundTarget)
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
		"is", "are", "by", "at", "i", "we", "you", "they", "it", "please":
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

func hasResidualCreateStem(residual, boundTarget string) bool {
	cur := maskExplicitWorkloadImages(residual)
	if boundTarget != "" {
		cur = maskWholeIdentifier(cur, boundTarget)
	}
	cur = reCreateGuardIdentTok.ReplaceAllStringFunc(cur, func(tok string) string {
		if isCompoundIdentifier(tok) {
			return " "
		}
		return tok
	})
	return reKOResidualCreateStem.MatchString(cur) || reENResidualCreateVerb.MatchString(cur)
}

func hasUnresolvedCreateConditionClause(clause string, tctx *TenantContext, extraSubnets []string) bool {
	trimmed := strings.TrimSpace(clause)
	if trimmed == "" || detectActionWithContext(trimmed, tctx) != ActionCreate {
		return false
	}
	cur := stripNegatedAndRefCreateSpansInDeleteClause(trimmed, "", tctx, extraSubnets)
	if !hasResidualCreateStem(cur, "") {
		return false
	}
	if reENTemporalSubordLead.MatchString(trimmed) {
		return true
	}
	if condLoc := reENEmbeddedCondWord.FindStringIndex(cur); len(condLoc) == 2 {
		if verbLoc := reENResidualCreateVerb.FindStringIndex(cur); len(verbLoc) == 2 && condLoc[0] < verbLoc[0] {
			return true
		}
	}
	if reKOConditionalCreateFragment.MatchString(cur) && !reKOSentenceEnding.MatchString(trimmed) && !reKoreanVerbHago.MatchString(trimmed) {
		return true
	}
	return !hasPositiveCreateIntent(cur, cur, tctx)
}
