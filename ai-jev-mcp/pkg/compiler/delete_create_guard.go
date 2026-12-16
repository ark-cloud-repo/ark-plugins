package compiler

import (
	"regexp"
	"strings"
)

const (
	createGuardKindNounPattern        = `(?:공인\s*ip|플로팅\s*ip|플로팅|가상머신|인스턴스|파드|컨테이너|워크로드|서브넷|볼륨|디스크|floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|pod|container|function|workload|subnet|vpc|volume|disk|pvc|storage)`
	createGuardMaskedIdentPlaceholder = `arkident`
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
	reKONonCreateChuga           = regexp.MustCompile(`추가로(?:\s|$|[.,;])|추가적(?:인|으로)?`)
	reKOPurposeCreateMod         = regexp.MustCompile(`(?:생성|추가|배포|구축|설치|할당|발급)용(?:으로)?`)
	reKOAdnominalCreateMod       = regexp.MustCompile(`(?:(?:생성|추가|배포|구축|설치|할당|발급|신설)(?:되었던|됐던|된|하셨던|하신|했던|한|해\s*(?:두었던|두신|둔|놓았던|놓으신|놓은|주었던|주신|준|드린))|만들어졌던|만들어진|만들어\s*(?:두었던|두신|둔|놓았던|놓으신|놓은|주었던|주신|준|드린)|만드셨던|만들었던|만드신|만든)`)
	reENTemporalSubordLead       = regexp.MustCompile(`(?i)^(?:after|once|when|as\s+soon\s+as|upon|before|while|if|until|unless)\b`)
	reENPreNominalCreateMod      = regexp.MustCompile(`(?i)\b(?:(?:newly|recently|previously|already)\s+)?(created|deployed|provisioned|added|allocated|launched|booted|spun\s+up)\b`)
	reENOptionalNamingPrefix     = regexp.MustCompile(`(?i)^(?:(?:named|called)(?:\s+as)?\s+|name\s*(?:[:=]\s*|(?:is|as)\s+|\s+))`)
	reKOExistingTargetQualifiers = regexp.MustCompile(`^(?:(?:기존|해당|현재|구|옛|오래된|문제의|불필요한|남은|임시|테스트)\s+)+`)
	reCreateGuardKindPrefix      = regexp.MustCompile(`(?i)^` + createGuardKindNounPattern + `(?:\s*:\s*|\s+)`)
	reKOAttachRelPrefix1         = regexp.MustCompile(`(?i)(?:볼륨|디스크|서브넷|volume|disk|subnet)\s+[a-z0-9][a-z0-9._-]*(?:을|를|이|가)?\s*(?:첨부한|연결된|붙은|마운트된|가진)`)
	reKOAttachRelPrefix2         = regexp.MustCompile(`(?i)[a-z0-9][a-z0-9._-]*\s*(?:볼륨|디스크|서브넷)(?:을|를|이|가)?\s*(?:첨부한|연결된|붙은|마운트된|가진)`)
	reUnnamedNewObjPrefix1       = regexp.MustCompile(`(?i)(?:새|신규|새로운|별도|다른)\s*` + createGuardKindNounPattern)
	reUnnamedNewObjPrefix2       = regexp.MustCompile(`(?i)(?:^|[\s,])` + createGuardKindNounPattern + `(?:\s*하나)?(?:을|를)(?:\s|$|[.,;])`)
	reCreateGuardIdentTok        = regexp.MustCompile(`(?i)[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?`)
	reKOResidualCreateStem       = regexp.MustCompile(`(?:생성|만들|만든|만듦|만듭|만드(?:시|셔|셨|신|실|십|세|는|니|나|오)|추가|배포|구축|설치|할당|발급|신설)`)
	reENResidualCreateVerb       = regexp.MustCompile(`(?i)\b(?:create|creates|creating|created|make|makes|making|made|add|adds|adding|added|launch|launches|launching|launched|deploy|deploys|deploying|deployed|provision|provisions|provisioning|provisioned|allocate|allocates|allocating|allocated|spin\s+up|spins\s+up|spinning\s+up|spun\s+up)\b`)
	reENContextSpinSplitUp       = regexp.MustCompile(`(?i)\b(?:spin|spins|spinning|spun)\s+(?:(?:a|an|the|one|another)\s+)?(?:new\s+)?(?:` + createGuardKindNounPattern + `(?:\s+(?:named|called))?\s+)?(?:` + createGuardMaskedIdentPlaceholder + `|` + quotedTokenPattern + `|[a-z0-9][a-z0-9._-]*)\s+up\b`)
	reENContextBootUp            = regexp.MustCompile(`(?i)\b(?:boot|boots|booting|booted)\s+up\b`)
	reENContextBootNonVolKind    = regexp.MustCompile(`(?i)\b(?:boot|boots|booting)\s+(?:(?:a|an|one|another|extra|additional|replacement|standby|backup)\s+)?(?:new\s+)?(?:floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|pod|container|function|workload|subnet|vpc)\b`)
	reENContextBootVolDetKind    = regexp.MustCompile(`(?i)\b(?:boot|boots|booting)\s+(?:a|an|one|another|new)\s+(?:volume|disk|pvc|storage)\b`)
	reENContextBootTarget        = regexp.MustCompile(`(?i)\b(?:boot|boots|booting)\s+(?:` + createGuardMaskedIdentPlaceholder + `\b|` + quotedTokenPattern + `|(?:named|called)\s+\S+)`)
	reENContextReqIssue          = regexp.MustCompile(`(?i)\b(?:request|requests|requesting|issue|issues|issuing)\s+(?:(?:a|an|the|one|another|extra|additional|replacement|standby|backup)\s+)?(?:new\s+)?(?:` + createGuardKindNounPattern + `\b|` + createGuardMaskedIdentPlaceholder + `\b|` + quotedTokenPattern + `|(?:named|called)\s+\S+)`)
	reENContextPassiveCreate     = regexp.MustCompile(`(?i)\b(?:` + createGuardMaskedIdentPlaceholder + `|(?:a|an|one|another)\s+new\s+` + createGuardKindNounPattern + `|` + createGuardKindNounPattern + `(?:\s+(?:named|called))?\s+` + createGuardMaskedIdentPlaceholder + `)\s+(?:is|are|was|were|has\s+been|had\s+been|gets?|got|will\s+be|be)\s+(?:booted|requested|issued)\b`)
	reENContextIndefNewKind      = regexp.MustCompile(`(?i)\b(?:a|an|one|another)\s+new\s+` + createGuardKindNounPattern + `\b`)
	reENContextNewKindTarget     = regexp.MustCompile(`(?i)\bnew\s+` + createGuardKindNounPattern + `(?:\s*:\s*|\s+)(?:(?:named|called|name)\s+)?(?:` + createGuardMaskedIdentPlaceholder + `\b|` + quotedTokenPattern + `)`)
	reENEmbeddedCondWord         = regexp.MustCompile(`(?i)\b(?:once|after|when|whenever|as\s+soon\s+as|as\s+long\s+as|upon|before|while|if|until|unless|provided|assuming|in\s+case)\b`)
)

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

func hasENContextualCreatePhrase(cur string) bool {
	return reENContextSpinSplitUp.MatchString(cur) ||
		reENContextBootUp.MatchString(cur) ||
		reENContextBootNonVolKind.MatchString(cur) ||
		reENContextBootVolDetKind.MatchString(cur) ||
		reENContextBootTarget.MatchString(cur) ||
		reENContextReqIssue.MatchString(cur) ||
		reENContextPassiveCreate.MatchString(cur) ||
		reENContextIndefNewKind.MatchString(cur) ||
		reENContextNewKindTarget.MatchString(cur)
}

func hasResidualCreateStem(residual, boundTarget string) bool {
	cur := maskExplicitWorkloadImages(residual)
	if boundTarget != "" {
		cur = maskWholeIdentifier(cur, boundTarget)
	}
	cur = reCreateGuardIdentTok.ReplaceAllStringFunc(cur, func(tok string) string {
		if isCompoundIdentifier(tok) {
			return " " + createGuardMaskedIdentPlaceholder + " "
		}
		return tok
	})
	return reKOResidualCreateStem.MatchString(cur) || reENResidualCreateVerb.MatchString(cur) || hasENContextualCreatePhrase(cur)
}
