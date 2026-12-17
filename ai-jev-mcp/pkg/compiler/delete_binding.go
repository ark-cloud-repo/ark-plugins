package compiler

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

type boundCommandObject struct {
	Target                string
	Kind                  string
	ExplicitKind          bool
	ExplicitWorkload      bool
	OwnerKind             string
	OwnerExplicitKind     bool
	OwnerExplicitWorkload bool
}

const (
	koNegatedDesireStemPattern         = `\p{Hangul}+고\s*싶(?:지(?:는|도|만|야|가|를|조차|마저)?|진|질)\s*않`
	koShortNegLeftBoundaryPattern      = `(?:^|[\s,;(\[{"“'‘` + "`" + `])`
	koNegatedDesireClauseEndingPattern = `(?:` +
		`고(?:요)?` +
		`|아(?:서(?:요)?|요|도)?` +
		`|으(?:니(?:까|깐)?|므로|며|면서|면` +
		`|시(?:고(?:요)?|니(?:까|깐)?|며|면서|면|므로|지만|는데(?:요)?|은데(?:요)?|기(?:\s*때문에|에)|거든(?:요)?|죠|지요|어요|어(?:서(?:요)?|요|도)?))` +
		`|으셨(?:으니(?:까|깐)?|고(?:요)?|지만|는데(?:요)?|어(?:서(?:요)?|요|도)?|습니다|죠|지요)` +
		`|세(?:요)?` +
		`|셔(?:서(?:요)?|요|도)?` +
		`|지(?:만|요)` +
		`|죠` +
		`|습니다` +
		`|거든(?:요)?` +
		`|네(?:요)?` +
		`|니(?:까|깐)?` +
		`|기(?:\s*때문에|에)` +
		`|(?:은|는)(?:지라|데(?:요)?|\s*채(?:로)?)` +
		`|을\s*테니(?:까)?` +
		`|았(?:으니(?:까|깐)?|고(?:요)?|지만|는데(?:요)?|어(?:서(?:요)?|요|도)?|습니다|죠|지요)` +
		`|겠(?:으니(?:까|깐)?|고(?:요)?|지만|는데(?:요)?|어(?:서(?:요)?|요|도)?|습니다|죠|지요)` +
		`)`
)

var (
	reStripENNegDel = regexp.MustCompile(`(?i)(?:^|[\s(])(?:without|not|never|do\s+not|don'?t)\s+(?:delete|deleting|remove|removing|destroy|destroying|drop|dropping|release|releasing|terminate|terminating|purge|purging)\b[^,.;)]*\)?`)
	reStripENKeep   = regexp.MustCompile(`(?i)(?:^|[\s(])(?:keep|keeping|preserve|preserving|leave|leaving|retain|retaining)\b[^,.;)]*\)?`)
	reStripKONegDel = regexp.MustCompile(`(?i)(?:[a-z0-9._-]+\s*)?(?:공인\s*ip|플로팅\s*ip|플로팅|가상머신|인스턴스|파드|컨테이너|워크로드|서브넷|볼륨|디스크|vpc|vm|pod|subnet|volume)?\s*[a-z0-9._-]*(?:\s*(?:공인\s*ip|플로팅\s*ip|플로팅|가상머신|인스턴스|파드|컨테이너|워크로드|서브넷|볼륨|디스크|vpc|vm|pod|subnet|volume))?(?:은|는|이|가|을|를|도|만)?\s*(?:삭제|제거|해제|폐기)\s*하지\s*(?:말고|마시고|않고|마세요|말아줘|말아|말며|마)`)
	reStripKOKeep   = regexp.MustCompile(`(?i)(?:(?:공인\s*ip|플로팅\s*ip|플로팅|가상머신|인스턴스|파드|컨테이너|워크로드|서브넷|볼륨|디스크|vpc|vm|pod|subnet|volume)\s+)?[a-z0-9._-]*(?:\s*(?:공인\s*ip|플로팅\s*ip|플로팅|가상머신|인스턴스|파드|컨테이너|워크로드|서브넷|볼륨|디스크|vpc|vm|pod|subnet|volume))?(?:은|는|도|만|을|를)?\s*(?:유지|보존|남기|남겨|놔두|그대로|제외)(?:하(?:고|며|면서|세요|지|라)?|해(?:줘|주세요|라)?|줘|주세요|고|며|두고|둔\s*채)?`)

	reParenSpan                   = regexp.MustCompile(`\([^()]*\)`)
	reLeadingOrNor                = regexp.MustCompile(`(?i)^(?:or|nor)\b|^(?:또는|혹은)(?:\s|$)`)
	reSoftDisjAction              = regexp.MustCompile(`(?i)(?:,\s*|\s+)(?:or|nor)\s+|(?:,\s*|\s+)(?:또는|혹은)\s+`)
	reENActionOrTouchVerb         = regexp.MustCompile(`(?i)\b(?:delete|deleting|deleted|remove|removing|removed|destroy|destroying|destroyed|drop|dropping|dropped|release|releasing|released|terminate|terminating|terminated|purge|purging|purged|erase|erasing|erased|wipe|wiping|wiped|update|updating|updated|resize|resizing|resized|scale|scaling|scaled|patch|patching|patched|modify|modifying|modified|change|changing|changed|move|moving|moved|rewire|rewiring|rewired|migrate|migrating|migrated|create|creating|created|deploy|deploying|deployed|add|adding|added|launch|launching|launched|provision|provisioning|provisioned|make|making|made|allocate|allocating|allocated|spin\s+up|spins\s+up|spinning\s+up|spun\s+up|request|requests|requesting|requested|issue|issues|issuing|issued|boot|boots|booting|booted|touch|touching|touched)\b`)
	reKONegatedOrProhib           = regexp.MustCompile(`(?:(?:삭제|제거|해제|폐기|수정|변경|확장|이동|생성|만들기?|추가|배포|구축|설치|할당|발급|건드리)[\s,"”'’` + "`" + `\])]*?(?:하지\s*(?:말|마|않)|하(?:지|면)\s*안|(?:는|은|도|만)?\s*(?:절대\s*|절대로\s*|결코\s*)?(?:금지|불가|제외|안)|(?:하는\s*(?:것|일|행위)(?:은|는|도|만)?\s*)?(?:절대\s*|절대로\s*|결코\s*)?(?:금지|불가)|안\s*(?:해|함|하|됨|돼)|금지|불가)|(?:만들지|생성하지|추가하지|배포하지|구축하지|설치하지|지우지|없애지|건드리지)\s*(?:말|마|않)|` + koShortNegLeftBoundaryPattern + `(?:(?:절대|결코|따로|새로)\s+)?(?:안|못)\s*(?:만들|만드|생성|추가|배포|구축|설치|할당|발급|삭제|제거|해제|폐기|수정|변경|확장|이동|건드리)|만들면\s*안\s*(?:돼|됨)|` + koNegatedDesireStemPattern + `|(?:절대|절대로|결코)?\s*(?:금지|불가|하지\s*(?:마(?:세요)?|말아(?:줘)?|말고))\s*(?::|[(\[（"“'‘` + "`" + `]))`)
	reStandaloneProhibTail        = regexp.MustCompile(`(?i)^(?:is\s+prohibited|are\s+prohibited|is\s+forbidden|are\s+forbidden|is\s+disallowed|are\s+disallowed|not\s+allowed|not\s+permitted|hands\s+off|prohibited|forbidden|disallowed)(?:[.!?])?$|^(?:(?:절대|절대로|결코)\s*)?(?:금지|불가|하지\s*(?:마(?:세요)?|말아(?:줘)?)|하면\s*안\s*(?:돼|됨)|안\s*(?:됨|돼))(?:[.!?])?$`)
	reColonProhibitionIntro       = regexp.MustCompile(`(?i)(?:금지|불가|하지\s*(?:마(?:세요)?|말아(?:줘)?|말고)|never|avoid|do\s+not|don'?t|not\s+permitted|not\s+allowed|forbid\w*|prohibit\w*|disallow\w*)\s*(?::|[(\[（"“'‘` + "`" + `])`)
	reSubordinateENMarker         = regexp.MustCompile(`(?i)\s+(?:without|except|excluding|instead\s+of|rather\s+than|leaving|keeping|preserving|retaining)\b`)
	reSubordinateKOMarker         = regexp.MustCompile(`\s+(?:단,?\s*|대신(?:에)?\s+)?[a-z0-9._-].*(?:유지|보존|남기|남겨|놔두|그대로|제외|건드리지|삭제\s*(?:하지\s*(?:말|마|않)|금지))`)
	reKOSubordinateLead           = regexp.MustCompile(`\s+(?:단,?\s*|대신(?:에)?\s+|다만\s*|단독으로\s*)`)
	reKOSubordinateExclusionStart = regexp.MustCompile(`(?i)\s+(?:(?:공인\s*ip|플로팅\s*ip|플로팅|가상머신|인스턴스|파드|컨테이너|워크로드|서브넷|볼륨|디스크|vpc|vm|pod|subnet|volume)\s+[a-z0-9][a-z0-9._-]*|[a-z0-9][a-z0-9._-]*(?:\s*(?:공인\s*ip|플로팅\s*ip|플로팅|가상머신|인스턴스|파드|컨테이너|워크로드|서브넷|볼륨|디스크|vpc|vm|pod|subnet|volume))?)(?:\s*(?:은|는|이|가|을|를|도|만))?\s*$`)

	reFloatingIPMention = regexp.MustCompile(`(?i)\bfloating\s+ip\b|\bfloating_ip\b|공인\s*ip|플로팅`)
	reDelKOObjKind      = regexp.MustCompile(`(?i)([a-z0-9][a-z0-9._-]*)(?:의)?\s*(공인\s*ip|플로팅\s*ip|플로팅|가상머신|인스턴스|파드|컨테이너|워크로드|서브넷|볼륨|디스크|floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|pod|container|function|workload|subnet|vpc|volume|disk|pvc|storage)(?:을|를|이|가|만|은|는|도|의)?\s*(?:(?:지금|바로|즉시|완전히|영구|우선|먼저|다시)\s+)*(?:삭제|제거|해제|폐기)`)
	reDelKOKindObj      = regexp.MustCompile(`(?i)(?:^|[\s(])(공인\s*ip|플로팅\s*ip|플로팅|가상머신|인스턴스|파드|컨테이너|워크로드|서브넷|볼륨|디스크|floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|pod|container|function|workload|subnet|vpc|volume|disk|pvc|storage)(?:\s*:\s*|\s+)([a-z0-9][a-z0-9._-]*)(?:을|를|이|가|만|은|는|도|의)?\s*(?:(?:지금|바로|즉시|완전히|영구|우선|먼저|다시)\s+)*(?:삭제|제거|해제|폐기)`)
	reDelKOBare         = regexp.MustCompile(`(?i)([a-z0-9][a-z0-9._-]*)(?:을|를|이|가|만|의)?\s*(?:(?:지금|바로|즉시|완전히|영구|우선|먼저|다시)\s+)*(?:삭제|제거|해제|폐기)`)

	reKODelVerb           = regexp.MustCompile(`(?:삭제|제거|해제|폐기)`)
	reKOAccKindObj        = regexp.MustCompile(`(?i)(?:^|[\s(])(공인\s*ip|플로팅\s*ip|플로팅|가상머신|인스턴스|파드|컨테이너|워크로드|서브넷|볼륨|디스크|floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|pod|container|function|workload|subnet|vpc|volume|disk|pvc|storage)(?:\s*:\s*|\s+)([a-z0-9][a-z0-9._-]*)(?:을|를)(?:\s|$|[.,;])`)
	reKOAccObjKind        = regexp.MustCompile(`(?i)([a-z0-9][a-z0-9._-]*)(?:의)?\s*(공인\s*ip|플로팅\s*ip|플로팅|가상머신|인스턴스|파드|컨테이너|워크로드|서브넷|볼륨|디스크|floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|pod|container|function|workload|subnet|vpc|volume|disk|pvc|storage)(?:을|를)(?:\s|$|[.,;])`)
	reKOAccBare           = regexp.MustCompile(`(?i)([a-z0-9][a-z0-9._-]*)(?:을|를)(?:\s|$|[.,;])`)
	reRelVerbSuffix       = regexp.MustCompile(`^(?:이|가|을|를)?\s*(?:첨부|연결|마운트|가진|갖고|보유|포함|사용|쓰는|참조|참고|유지|남기|남겨|보존|제외|붙은|있는|달린)`)
	reUpdENFIPPrep        = regexp.MustCompile(`(?i)\b(?:update|patch|modify|change|move|rewire|reassign|switch|set)\s+(?:the\s+)?(?:floating[\s-]+ip|fip)\s+(?:on|of|for|from)\s+(?:the\s+)?(?:(?:vm|virtual[\s-]+machine|pod|workload|instance)\s+)?([a-z0-9][a-z0-9._-]*)\b`)
	reUpdENFIPPoss        = regexp.MustCompile(`(?i)\b(?:update|patch|modify|change|move|rewire|reassign|switch|set)\s+(?:the\s+)?(?:(?:vm|virtual[\s-]+machine|pod|workload|instance)\s+)?([a-z0-9][a-z0-9._-]*)'s\s+(?:floating[\s-]+ip|fip)\b`)
	reUpdENKindObj        = regexp.MustCompile(`(?i)\b(?:update|patch|modify|change|resize|scale(?:\s+(?:up|down))?|expand|extend|grow|shrink|edit|configure|move|rewire|migrate|switch|reconnect|rebind|assign|set|attach)\s+(?:(?:the|this|that|my|existing|current)\s+)*(floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|pod|container|function|workload|subnet|vpc|volume|disk|pvc|storage)(?:\s*:\s*|\s+)([a-z0-9][a-z0-9._-]*)\b`)
	reUpdENObjKind        = regexp.MustCompile(`(?i)\b(?:update|patch|modify|change|resize|scale(?:\s+(?:up|down))?|expand|extend|grow|shrink|edit|configure|move|rewire|migrate|switch|reconnect|rebind|assign|set|attach)\s+(?:(?:the|this|that|my|existing|current)\s+)*([a-z0-9][a-z0-9._-]*)\s+(floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|pod|container|function|workload|subnet|vpc|volume|disk|pvc|storage)(?:\s|$|[.,;)'"])`)
	reUpdKOKindObj        = regexp.MustCompile(`(?i)(?:^|[\s(])(공인\s*ip|플로팅\s*ip|플로팅|가상머신|인스턴스|파드|컨테이너|워크로드|서브넷|볼륨|디스크|floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|pod|container|function|workload|subnet|vpc|volume|disk|pvc|storage)(?:\s*:\s*|\s+)([a-z0-9][a-z0-9._-]*)(?:'s|의|을|를|만|은|는|도|\s|$)`)
	reUpdKOObjKind        = regexp.MustCompile(`(?i)([a-z0-9][a-z0-9._-]*)(?:의)?\s*(공인\s*ip|플로팅\s*ip|플로팅|가상머신|인스턴스|파드|컨테이너|워크로드|서브넷|볼륨|디스크|floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|pod|container|function|workload|subnet|vpc|volume|disk|pvc|storage)(?:을|를|의|이|가|만|은|는|도)(?:\s|$|[.,;])`)
	reProtectivePartSplit = regexp.MustCompile(`(?i)(?:\s*[,;]\s*|\s+(?:and|or|nor|but|또는|혹은)\s+)`)
	reENKindStrictTarget  = regexp.MustCompile(`(?i)^(?:(?:not|neither|nor|except|excluding|without)\s+)?(?:(?:the|a|an|any|new|existing|attached|old|unused|orphaned)\s+)*(?:` + enRefusedKindPattern + `)\s+(?:(?:named|called)\s+(?:as\s+)?|name\s*[:=]\s*|name\s+(?:is|as)\s+)?(["“'‘` + "`" + `])?([a-z0-9][a-z0-9._-]*)(?:["”'’` + "`" + `])?(?:(?:'s|’s)?(?:\s|$|[.,;:!?)\]}]))`)
	reKOKindStrictTarget  = regexp.MustCompile(`(?i)^(?:` + koMetaBridgeKindPattern + `)\s+(["“'‘` + "`" + `])?([a-z0-9][a-z0-9._-]*)(?:["”'’` + "`" + `])?(?:의|은|는|이|가|을|를|도|만)?(?:\s|$|[.,;:!?)\]}])`)
)

func parseKindNoun(raw string) (string, bool, bool) {
	trimmed := strings.TrimSpace(raw)
	norm := strings.ToLower(trimmed)
	if strings.ContainsAny(norm, " \t\n\r") {
		norm = strings.Join(strings.Fields(norm), " ")
	}
	switch norm {
	case "fip", "floating ip", "floating-ip", "공인ip", "공인 ip", "플로팅ip", "플로팅 ip", "플로팅":
		return KindFloatingIP, true, false
	case "subnet", "서브넷":
		return KindSubnet, true, false
	case "vpc":
		return KindVPC, true, false
	case "volume", "disk", "pvc", "storage", "볼륨", "디스크":
		return KindVolume, true, false
	case "pod", "container", "function", "파드", "컨테이너":
		return KindPod, true, false
	case "vm", "virtual machine", "virtual-machine", "instance", "가상머신", "인스턴스":
		return KindVirtualMachine, true, false
	case "workload", "워크로드":
		return KindVirtualMachine, false, true
	default:
		return "", false, false
	}
}

func isDisallowedDeleteTargetToken(tok string) bool {
	if tok == "" || isStopToken(tok) || isSpecToken(tok) || isENHyphenatedPreTargetModifier(tok) {
		return true
	}
	if _, ek, ew := parseKindNoun(tok); ek || ew {
		return true
	}
	switch tok {
	case "with", "that", "which", "having", "attached", "connected", "existing",
		"using", "from", "in", "on", "to", "for", "of", "and", "or", "the", "a", "an",
		"this", "these", "those", "my", "our", "your", "all", "any", "keep", "without", "not", "never", "nic", "interface",
		"mounted", "bound", "linked", "old", "unused", "orphaned", "current", "target", "specified",
		"newly", "recently", "previously", "already", "just",
		"created", "deployed", "provisioned", "added", "allocated", "launched", "booted", "made",
		"spun", "up", "as", "is",
		"via", "behind", "off", "under", "over", "across", "through", "near", "above", "below",
		"beyond", "around", "against", "between", "among", "about", "regarding", "concerning",
		"inside", "outside", "within", "into", "onto", "per", "beside", "besides", "alongside",
		"despite", "except", "excluding",
		"it", "its", "itself", "them", "their", "theirs", "themselves",
		"one", "ones", "same",
		"only", "solely", "merely", "exclusively", "specifically",
		"both", "either", "neither", "none", "each", "every",
		"other", "others", "another", "else", "instead", "rather", "but", "unless":
		return true
	default:
		return false
	}
}

func stripNegatedAndKeepPhrases(clause string) string {
	cur := maskKOActionMetaNounPhrases(stripNonExecutingKOActionMetaSpans(clause, nil))
	for _, re := range []*regexp.Regexp{reStripENNegDel, reStripENKeep, reStripKONegDel, reStripKOKeep} {
		cur = re.ReplaceAllString(cur, " ")
	}
	return strings.TrimSpace(cur)
}

func hasEnglishNegationPrefix(prefix string) bool {
	return containsAny(prefix, "do not", "does not", "did not", "must not", "should not", "will not", "would not", "could not", "may not", "might not", "refrain from", "hands off", "stop from", "prevent from", "instead of", "rather than", "under no circumstances", "on no account", "in no case") ||
		containsAnyWholeWord(prefix, "not", "never", "neither", "nor", "don't", "doesn't", "didn't", "dont", "cannot", "can't", "cant", "mustn't", "shouldn't", "won't", "wont", "wouldn't", "couldn't", "without", "avoid", "avoiding", "refrain", "forbid", "forbidding", "forbidden", "prohibit", "prohibiting", "prohibited", "disallow", "disallowed", "prevent", "preventing", "skip", "skipping", "exclude", "excluding", "except", "no", "stop", "cease")
}

func hasEnglishProhibitionTail(tail string) bool {
	return containsAny(tail, "not allowed", "not permitted", "hands off") ||
		containsAnyWholeWord(tail, "prohibited", "forbidden", "disallowed")
}

func hasUnresolvedEnglishNegation(scan string) bool {
	return containsAny(scan, "do not", "does not", "did not", "must not", "should not", "will not", "would not", "could not", "may not", "might not", "refrain from", "stop from", "prevent from", "under no circumstances", "on no account", "in no case") ||
		containsAnyWholeWord(scan, "don't", "doesn't", "didn't", "dont", "cannot", "can't", "cant", "mustn't", "shouldn't", "won't", "wont", "wouldn't", "couldn't", "never", "forbid", "forbidding", "prohibit", "prohibiting", "disallow", "refrain", "avoid", "avoiding", "prevent", "preventing")
}

func isENNonCommandNounHomonym(word string) bool {
	switch word {
	case "issue", "issues", "request", "requests", "boot", "boots":
		return true
	default:
		return false
	}
}

func isENNonCommandAuxVerb(word string) bool {
	switch word {
	case "issue", "issues", "issuing", "issued",
		"request", "requests", "requesting", "requested",
		"boot", "boots", "booting", "booted",
		"touch", "touching", "touched":
		return true
	default:
		return false
	}
}

func isENActionNounHomonym(word string) bool {
	switch word {
	case "issue", "issues", "request", "requests", "boot", "boots",
		"change", "update", "patch", "release", "drop", "scale", "move", "touch", "make":
		return true
	default:
		return false
	}
}

func isENNounIntroPrep(tok string) bool {
	switch tok {
	case "for", "per", "on", "at", "in", "of", "after", "before", "during",
		"about", "regarding", "concerning", "following", "under", "over",
		"through", "via", "by", "despite", "with":
		return true
	default:
		return false
	}
}

func isENVerbAuxOrBarrier(tok string) bool {
	switch tok {
	case "be", "been", "being", "is", "are", "was", "were",
		"have", "has", "had", "do", "does", "did",
		"not", "never", "don't", "doesn't", "didn't", "dont",
		"cannot", "can't", "cant", "mustn't", "shouldn't", "won't", "wont", "wouldn't", "couldn't",
		"must", "should", "will", "would", "could", "may", "might", "can",
		"avoid", "skip", "stop", "cease", "prevent", "forbid", "prohibit", "disallow",
		"without", "instead", "rather", "nor", "neither", "and", "or", "but", "then", "please":
		return true
	default:
		return false
	}
}

func isENDeterminer(tok string) bool {
	switch tok {
	case "a", "an", "the", "this", "that", "these", "those",
		"my", "our", "your", "his", "her", "its", "their",
		"any", "some", "each", "every", "another", "such", "same", "one":
		return true
	default:
		return false
	}
}

func isENActionVerbNounUse(scan string, start, end int) bool {
	word := strings.TrimSpace(scan[start:end])
	if word == "" || strings.HasSuffix(word, "ing") || strings.Contains(word, " ") {
		return false
	}
	nounHomonym := isENActionNounHomonym(word)
	if !nounHomonym && !strings.HasSuffix(word, "ed") {
		return false
	}
	cut := strings.LastIndexAny(scan[:start], ",;:([{\"`\n.!?")
	localBefore := scan[:start]
	if cut >= 0 {
		localBefore = scan[cut+1 : start]
	}
	localBefore = strings.TrimSpace(localBefore)
	if hasUnresolvedEnglishNegation(localBefore) {
		return false
	}
	fields := strings.Fields(localBefore)
	if len(fields) > 0 {
		last := strings.Trim(fields[len(fields)-1], "'\"")
		if isENVerbAuxOrBarrier(last) || last == "to" {
			return false
		}
	}
	if nounHomonym {
		after := strings.TrimLeft(scan[end:], " \t")
		if strings.HasPrefix(after, "#") {
			return true
		}
		if after == "" || strings.ContainsAny(after[:1], ",;:.)]}!?([{\"") {
			if len(fields) > 0 || isENNonCommandNounHomonym(word) {
				return true
			}
		}
	}
	if len(fields) == 0 {
		return false
	}
	limit := len(fields)
	if limit > 4 {
		limit = 4
	}
	for step := 1; step <= limit; step++ {
		idx := len(fields) - step
		rawTok := fields[idx]
		tok := strings.Trim(rawTok, "'\"")
		if isENVerbAuxOrBarrier(tok) {
			return false
		}
		if isENDeterminer(tok) || strings.HasSuffix(rawTok, "'s") || (len(rawTok) > 2 && strings.HasSuffix(rawTok, "s'")) {
			return true
		}
		if tok == "no" && nounHomonym && idx > 0 && isENNounIntroPrep(strings.Trim(fields[idx-1], "'\"")) {
			return true
		}
		if nounHomonym && step <= 3 && isENNounIntroPrep(tok) {
			return true
		}
		if nounHomonym && step <= 3 && tok == "to" && idx > 0 {
			prev := strings.Trim(fields[idx-1], "'\"")
			if prev == "due" || prev == "prior" || prev == "related" {
				return true
			}
		}
	}
	return false
}

func hasNegatedEnglishActionVerb(scan string) bool {
	depths := computeDelimiterDepths(scan)
	segStart := 0
	seenTopVerb := false
	for _, loc := range reENActionOrTouchVerb.FindAllStringIndex(scan, -1) {
		inDelim := loc[0] < len(depths) && depths[loc[0]] > 0
		if inDelim && seenTopVerb {
			continue
		}
		if isENActionVerbNounUse(scan, loc[0], loc[1]) {
			continue
		}
		if hasEnglishNegationPrefix(scan[segStart:loc[0]]) {
			return true
		}
		if !inDelim {
			if !isENNonCommandAuxVerb(strings.TrimSpace(scan[loc[0]:loc[1]])) {
				seenTopVerb = true
			}
			segStart = loc[1]
		}
	}
	return false
}

func hasAnyActionableENVerb(scan string) bool {
	for _, loc := range reENActionOrTouchVerb.FindAllStringIndex(scan, -1) {
		if !isENActionVerbNounUse(scan, loc[0], loc[1]) {
			return true
		}
	}
	return false
}

func hasEnglishActionProhibitionTail(scan string) bool {
	allLocs := reENActionOrTouchVerb.FindAllStringIndex(scan, -1)
	for i := len(allLocs) - 1; i >= 0; i-- {
		loc := allLocs[i]
		if isENActionVerbNounUse(scan, loc[0], loc[1]) {
			continue
		}
		return hasEnglishProhibitionTail(scan[loc[1]:])
	}
	return false
}

func hasOpenEnglishNegationScope(segment string, tctx *TenantContext) bool {
	normalized := strings.ReplaceAll(strings.TrimSpace(segment), "’", "'")
	if normalized == "" {
		return false
	}
	scan := strings.ToLower(maskNamedAndContextResourceNouns(normalized, tctx))
	if reColonProhibitionIntro.MatchString(scan) {
		return true
	}
	if hasNegatedEnglishActionVerb(scan) {
		return true
	}
	if containsAny(scan, "hands off") {
		return true
	}
	if locs := reSubordinateENMarker.FindAllStringIndex(normalized, -1); len(locs) > 0 {
		tail := strings.TrimSpace(normalized[locs[0][0]:])
		if hasActionOrProtectiveCue(tail, tctx) {
			return true
		}
	}
	return false
}

func hasTrailingClauseFinalProhibition(segment string, tctx *TenantContext) bool {
	normalized := strings.ReplaceAll(strings.TrimSpace(segment), "’", "'")
	if normalized == "" {
		return false
	}
	if reStandaloneProhibTail.MatchString(strings.ToLower(normalized)) {
		return true
	}
	if hasOpenEnglishNegationScope(normalized, tctx) {
		return false
	}
	scan := strings.ToLower(maskNamedAndContextResourceNouns(normalized, tctx))
	if reKONegatedOrProhib.MatchString(scan) {
		return true
	}
	if hasProtectiveKOActionMetaSpan(normalized, tctx) {
		return true
	}
	if hasEnglishActionProhibitionTail(scan) {
		return true
	}
	return false
}

func hasDisjunctiveActionList(segment string, tctx *TenantContext) bool {
	for _, m := range reSoftDisjAction.FindAllStringIndex(segment, -1) {
		left := strings.TrimSpace(segment[:m[0]])
		right := strings.TrimSpace(segment[m[1]:])
		if left != "" && right != "" && hasActionOrProtectiveCue(left, tctx) && hasActionOrProtectiveCue(right, tctx) {
			return true
		}
	}
	return false
}

func isClauseNegatedOrProtective(clause string, tctx *TenantContext) bool {
	normalized := strings.ReplaceAll(strings.TrimSpace(clause), "’", "'")
	if normalized == "" {
		return false
	}
	scan := strings.ToLower(maskNamedAndContextResourceNouns(normalized, tctx))
	if reKONegatedOrProhib.MatchString(scan) {
		return true
	}
	if hasProtectiveKOActionMetaSpan(normalized, tctx) {
		return true
	}
	if hasNegatedEnglishActionVerb(scan) || hasEnglishActionProhibitionTail(scan) {
		return true
	}
	if !hasExplicitActionKeywordWithContext(normalized, tctx) {
		if containsAny(scan, "hands off") ||
			containsAnyWholeWord(scan, "keep", "keeping", "preserve", "preserving", "retain", "retaining", "protect", "protecting", "leave", "leaving", "untouched", "touch", "hands") ||
			containsAny(scan, "유지", "보존", "남기", "남겨", "놔두", "그대로", "보호", "제외", "건드리지", "금지", "불가") {
			return true
		}
		if hasUnresolvedEnglishNegation(scan) || hasEnglishProhibitionTail(scan) || (!hasAnyActionableENVerb(scan) && containsAnyWholeWord(scan, "not", "neither", "nor")) {
			return true
		}
	}
	return false
}

func hasActionOrProtectiveCue(segment string, tctx *TenantContext) bool {
	return hasExplicitActionKeywordWithContext(segment, tctx) || isClauseNegatedOrProtective(segment, tctx)
}

func hasAffirmativeOuterAction(segment string, tctx *TenantContext) bool {
	trimmed := strings.TrimSpace(segment)
	if trimmed == "" {
		return false
	}
	koScan := actionScanText(trimmed, tctx)
	if containsAny(koScan, "삭제", "제거", "해제", "폐기", "수정", "변경", "확장", "이동", "연결", "재배치", "생성", "만들", "추가", "배포", "구축", "설치", "할당", "발급") {
		return true
	}
	scan := strings.ToLower(maskNamedAndContextResourceNouns(strings.ReplaceAll(trimmed, "’", "'"), tctx))
	if !hasExplicitActionKeywordWithContext(trimmed, tctx) {
		return containsAny(scan, "spin up", "spins up", "spinning up", "spun up") ||
			containsAnyWholeWord(scan, "allocate", "allocating", "allocated")
	}
	if reENActionOrTouchVerb.MatchString(scan) && !hasAnyActionableENVerb(scan) &&
		!containsAnyWholeWord(koScan, "attach", "switch", "reconnect", "rebind", "assign", "set", "expand", "extend", "grow", "shrink", "edit", "configure") {
		return false
	}
	return true
}

func isASCIIHexDigitByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func earliestFIPOrLiteralIPEnd(s string) int {
	hexColonRunEnd := 0
	hexColonRunTrimDotEnd := 0
	hexColonRunCIDREnd := 0
	for pos := 0; pos < len(s); {
		if strings.HasPrefix(s[pos:], "플로팅") {
			return pos + len("플로팅")
		}
		if strings.HasPrefix(s[pos:], "공인") {
			j := pos + len("공인")
			for j < len(s) && isASCIIWhitespace(s[j]) {
				j++
			}
			if j+1 < len(s) && (s[j] == 'i' || s[j] == 'I') && (s[j+1] == 'p' || s[j+1] == 'P') {
				end := j + 2
				if end == len(s) || (!isASCIIWordByte(s[end]) && s[end] != '-' && s[end] != '_') {
					return end
				}
			}
		}
		b := s[pos]
		leftBound := pos == 0 || (!isASCIIWordByte(s[pos-1]) && s[pos-1] != '-' && s[pos-1] != '_')
		if leftBound && (isASCIIHexDigitByte(b) || b == ':') {
			if pos >= hexColonRunEnd {
				addrEnd := pos
				for addrEnd < len(s) {
					c := s[addrEnd]
					if isASCIIHexDigitByte(c) || c == '.' || c == ':' {
						addrEnd++
						continue
					}
					break
				}
				candEnd := addrEnd
				for candEnd > pos && s[candEnd-1] == '.' {
					candEnd--
				}
				cidrEnd := addrEnd
				if addrEnd < len(s) && s[addrEnd] == '/' {
					cidrEnd = addrEnd + 1
					for cidrEnd < len(s) && s[cidrEnd] >= '0' && s[cidrEnd] <= '9' {
						cidrEnd++
					}
				}
				hexColonRunEnd = addrEnd
				hexColonRunTrimDotEnd = candEnd
				hexColonRunCIDREnd = cidrEnd
			}
			addrEnd := hexColonRunEnd
			if addrEnd < len(s) && s[addrEnd] == '/' && addrEnd-pos <= 46 {
				cidrEnd := hexColonRunCIDREnd
				if cidrEnd > addrEnd+1 && cidrEnd-(addrEnd+1) <= 3 && (cidrEnd == len(s) || (!isASCIIWordByte(s[cidrEnd]) && s[cidrEnd] != '-' && s[cidrEnd] != '_')) {
					cidrCand := s[pos:cidrEnd]
					if strings.ContainsAny(cidrCand, ".:") && isStandaloneIPOrPrefix(cidrCand) {
						return cidrEnd
					}
				}
			}
			if addrEnd > pos && (addrEnd == len(s) || s[addrEnd] == '/' || (!isASCIIWordByte(s[addrEnd]) && s[addrEnd] != '-' && s[addrEnd] != '_')) {
				candEnd := hexColonRunTrimDotEnd
				if candEnd > pos && candEnd-pos <= 46 {
					cand := s[pos:candEnd]
					if strings.ContainsAny(cand, ".:") && isStandaloneIPOrPrefix(cand) {
						return candEnd
					}
				}
			}
		}
		if isASCIIWordByte(b) {
			wordBoundary := pos == 0 || (!isASCIIWordByte(s[pos-1]) && s[pos-1] != '-' && s[pos-1] != '_' && !(s[pos-1] == '.' && pos >= 2 && isASCIIWordByte(s[pos-2])))
			if wordBoundary {
				_, wLow, wStart, wEnd, ok := consumeENWordOrIdent(s, pos)
				if ok {
					switch wLow {
					case "fip", "fips", "floating-ip", "floating-ips", "floating_ip", "floating_ips":
						return wEnd
					case "floating":
						if !hasImmediatePossessiveMark(s, wStart, wEnd) {
							wsEnd := wEnd
							for wsEnd < len(s) && isASCIIWhitespace(s[wsEnd]) {
								wsEnd++
							}
							if wsEnd > wEnd {
								_, w2Low, _, w2End, ok2 := consumeENWordOrIdent(s, wsEnd)
								if ok2 && (w2Low == "ip" || w2Low == "ips") {
									return w2End
								}
							}
						}
					}
					pos = wEnd
					continue
				}
			}
		}
		_, w := utf8.DecodeRuneInString(s[pos:])
		if w < 1 {
			w = 1
		}
		pos += w
	}
	return -1
}

func clauseMentionsFloatingIPOrLiteralIP(s string) bool {
	return earliestFIPOrLiteralIPEnd(s) >= 0
}

func hasENRelationalOrOwnershipCue(scan string) bool {
	if strings.ContainsAny(scan, ":=") {
		return true
	}
	return containsAnyWholeWord(
		scan,
		"owned", "own", "owns", "owner",
		"belong", "belongs", "belonged", "belonging",
		"have", "has", "had",
		"is", "are", "was", "were", "be", "been", "being",
		"do", "does", "did",
		"used", "held", "claimed", "served", "routed",
		"attached", "mounted", "connected", "bound", "linked",
		"assigned", "allocated", "dedicated", "associated",
		"located", "hosted", "running", "mapped", "pinned",
		"on", "of", "for", "from", "in", "at", "to", "with", "by",
		"longer", "currently", "presently",
		"workload_id", "vm_id", "pod_id", "owner_kind", "floating_ip",
	)
}

func isStrictProtectiveTargetToken(raw string, quoted bool, tctx *TenantContext) bool {
	low := strings.ToLower(strings.TrimSpace(raw))
	if low == "" || isStopToken(low) || isSpecToken(low) || isActionWordToken(low) ||
		isDisallowedDeleteTargetToken(low) || isDisallowedCreateTargetToken(low) {
		return false
	}
	if _, ek, ew := parseKindNoun(low); ek || ew {
		return false
	}
	if tctx != nil && strings.TrimSpace(tctx.TenantID) != "" &&
		strings.EqualFold(low, strings.TrimSpace(tctx.TenantID)) &&
		!isContextKnownResourceName(low, tctx) {
		return false
	}
	return quoted || isContextKnownResourceName(low, tctx) || isCompoundIdentifier(low)
}

func hasExplicitKOProtectiveTargetID(objSeg string, tctx *TenantContext) bool {
	for _, m := range reKORefusedTargetParticle.FindAllStringSubmatchIndex(objSeg, -1) {
		if len(m) < 14 || !isKOLocativeLeftBound(objSeg, m[0]) || !isKOLocativeRightBound(objSeg, m[1]) {
			continue
		}
		if m[12] >= 0 && isClauseNegatedOrProtective(objSeg[m[12]:m[13]], tctx) {
			continue
		}
		tok := objSeg[m[6]:m[7]]
		quoted := m[4] >= 0
		hasGenitive := m[8] >= 0
		if hasGenitive {
			if m[10] < 0 || !reKOOwnedResourceKind.MatchString(objSeg[m[10]:m[11]]) || isScopeContainerToken(strings.ToLower(strings.TrimSpace(tok)), tctx) {
				continue
			}
		}
		if isStrictProtectiveTargetToken(tok, quoted, tctx) &&
			hasKORefusedOrProtectivePredicate(objSeg, objSeg[m[1]:], tctx) {
			return true
		}
	}
	for _, m := range reKORefusedTargetBare.FindAllStringSubmatchIndex(objSeg, -1) {
		if len(m) < 14 || !isKOLocativeLeftBound(objSeg, m[0]) {
			continue
		}
		if m[12] >= 0 && isClauseNegatedOrProtective(objSeg[m[12]:m[13]], tctx) {
			continue
		}
		tok := objSeg[m[6]:m[7]]
		quoted := m[4] >= 0
		hasGenitive := m[8] >= 0
		if hasGenitive {
			if m[10] < 0 || !reKOOwnedResourceKind.MatchString(objSeg[m[10]:m[11]]) || isScopeContainerToken(strings.ToLower(strings.TrimSpace(tok)), tctx) {
				continue
			}
		}
		if isStrictProtectiveTargetToken(tok, quoted, tctx) {
			return true
		}
	}
	if tctx != nil {
		for _, m := range reKOWorkloadOwnedRefused.FindAllStringSubmatchIndex(objSeg, -1) {
			if len(m) < 6 || !isKOLocativeLeftBound(objSeg, m[0]) || !isKOLocativeRightBound(objSeg, m[1]) {
				continue
			}
			tok := strings.ToLower(strings.TrimSpace(objSeg[m[4]:m[5]]))
			if findWorkloadContext(tctx, tok) != nil &&
				reKOOwnedResourceKind.MatchString(objSeg[m[1]:]) &&
				hasKORefusedOrProtectivePredicate(objSeg, objSeg[m[1]:], tctx) &&
				isStrictProtectiveTargetToken(tok, false, tctx) {
				return true
			}
		}
	}
	return false
}

func hasExplicitStrictProtectiveTargetID(seg string, tctx *TenantContext) bool {
	norm := strings.ReplaceAll(strings.TrimSpace(seg), "’", "'")
	if norm == "" {
		return false
	}
	for _, m := range reENRefusedActionObj.FindAllStringSubmatchIndex(norm, -1) {
		if len(m) < 10 {
			continue
		}
		if isStrictProtectiveTargetToken(norm[m[8]:m[9]], m[6] >= 0, tctx) {
			return true
		}
	}
	for _, m := range reENKindStrictTarget.FindAllStringSubmatchIndex(norm, -1) {
		if len(m) < 6 {
			continue
		}
		if isStrictProtectiveTargetToken(norm[m[4]:m[5]], m[2] >= 0, tctx) {
			return true
		}
	}
	for _, m := range reKOKindStrictTarget.FindAllStringSubmatchIndex(norm, -1) {
		if len(m) < 6 {
			continue
		}
		if isStrictProtectiveTargetToken(norm[m[4]:m[5]], m[2] >= 0, tctx) {
			return true
		}
	}
	if hasCreateAction(norm, tctx) {
		for _, m := range reCreateNamed.FindAllStringSubmatchIndex(norm, -1) {
			if len(m) < 4 {
				continue
			}
			inner, quoted := unquoteCreateToken(norm[m[2]:m[3]])
			if isStrictProtectiveTargetToken(inner, quoted, tctx) {
				return true
			}
		}
		for _, m := range reNamedKO.FindAllStringSubmatchIndex(norm, -1) {
			if len(m) < 4 {
				continue
			}
			inner, quoted := unquoteCreateToken(norm[m[2]:m[3]])
			if isStrictProtectiveTargetToken(inner, quoted, tctx) {
				return true
			}
		}
	}
	objSeg := stripKoreanLocativeQualifiers(norm, tctx)
	if strings.Trim(objSeg, " \t\n,") != "" && hasExplicitKOProtectiveTargetID(objSeg, tctx) {
		return true
	}
	return false
}

func isPureKindScopedCreateProhibition(seg, scanInner string, tctx *TenantContext) bool {
	if clauseMentionsFloatingIPOrLiteralIP(seg) {
		return false
	}
	meta := summarizeKOActionMeta(seg, tctx)
	if (!hasCreateAction(seg, tctx) && !meta.ExCreate) ||
		hasDeleteAction(seg, tctx) || hasUpdateAction(seg, tctx) ||
		meta.ExDelete || meta.ExUpdate || meta.ExGeneric || meta.RetDelete || meta.RetUpdate || meta.RetGeneric {
		return false
	}
	if containsAny(scanInner, "hands off", "유지", "보존", "남기", "남겨", "놔두", "그대로", "보호", "제외", "건드리지", "배제", "삭제", "제거", "해제", "폐기", "수정", "변경") {
		return false
	}
	if containsAnyWholeWord(scanInner,
		"this", "that", "these", "those",
		"keep", "keeping", "preserve", "preserving", "retain", "retaining", "protect", "protecting", "leave", "leaving", "untouched",
		"delete", "deleting", "remove", "removing", "destroy", "destroying", "drop", "dropping", "release", "releasing", "terminate", "terminating", "purge", "purging",
		"update", "updating", "modify", "modifying", "change", "changing", "touch", "touching",
	) {
		return false
	}
	return len(extractExplicitKindsInSegment(seg, tctx)) > 0
}

func hasUnresolvedProtectiveObjectRef(normInner, scanInner string, tctx *TenantContext) bool {
	if containsAnyWholeWord(scanInner, "it", "its", "itself", "them", "their", "theirs", "themselves", "one", "ones", "same") {
		return true
	}
	if containsAny(scanInner, "이것", "그것", "이걸", "그걸", "해당", "이 대상", "그 대상") {
		return true
	}
	resolvedAny := false
	for _, part := range reProtectivePartSplit.Split(normInner, -1) {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		if hasExplicitStrictProtectiveTargetID(trimmed, tctx) {
			resolvedAny = true
			continue
		}
		partScan := strings.ToLower(maskNamedAndContextResourceNouns(trimmed, tctx))
		if isPureKindScopedCreateProhibition(trimmed, partScan, tctx) {
			resolvedAny = true
			continue
		}
		if hasActionOrProtectiveCue(trimmed, tctx) {
			return true
		}
		if !segmentMentionsExplicitResourceID(trimmed, tctx) {
			if reKOMetaKindNoun.MatchString(partScan) ||
				containsAnyWholeWord(partScan, "this", "that", "these", "those", "vm", "fip", "pod", "subnet", "vpc", "volume", "disk", "instance", "workload", "container", "function", "storage", "pvc") ||
				hasENScannerExplicitKindToken(trimmed, KindFloatingIP) ||
				hasENScannerExplicitKindToken(trimmed, KindVirtualMachine) {
				return true
			}
		}
	}
	return !resolvedAny
}

func isStrippableNonFIPProtectiveParenthetical(inner string, tctx *TenantContext) bool {
	if clauseMentionsFloatingIPOrLiteralIP(inner) {
		return false
	}
	normInner := strings.ReplaceAll(strings.TrimSpace(inner), "’", "'")
	if normInner == "" {
		return false
	}
	scanInner := strings.ToLower(maskNamedAndContextResourceNouns(normInner, tctx))
	if hasUnresolvedProtectiveObjectRef(normInner, scanInner, tctx) {
		return false
	}

	if reKONegatedOrProhib.MatchString(scanInner) ||
		hasProtectiveKOActionMetaSpan(normInner, tctx) ||
		containsAny(scanInner, "유지", "보존", "남기", "남겨", "놔두", "그대로", "보호", "제외", "건드리지", "금지", "불가") {
		return true
	}
	if containsAny(scanInner, "hands off") ||
		containsAnyWholeWord(scanInner, "keep", "keeping", "preserve", "preserving", "retain", "retaining", "protect", "protecting", "leave", "leaving", "untouched") {
		return true
	}
	hasImperativeOrGerundAction := hasExplicitActionKeywordWithContext(normInner, tctx) ||
		containsAnyWholeWord(
			scanInner,
			"allocate", "allocating", "issuing", "creating", "adding", "launching", "deploying", "provisioning", "making",
			"deleting", "removing", "destroying", "dropping", "releasing", "terminating", "purging",
			"updating", "modifying", "changing", "resizing", "scaling", "moving", "rewiring",
			"touch", "touching", "restart", "restarting", "reboot", "rebooting",
		)
	if hasImperativeOrGerundAction && (hasNegatedEnglishActionVerb(scanInner) || hasEnglishActionProhibitionTail(scanInner)) {
		return true
	}
	return !hasENRelationalOrOwnershipCue(scanInner)
}

func stripNegatedParentheticals(clause string, tctx *TenantContext) string {
	type parenRange struct{ start, end int }
	var negSpans []parenRange
	for _, m := range reParenSpan.FindAllStringIndex(clause, -1) {
		inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(clause[m[0]:m[1]], "("), ")"))
		if inner != "" && isClauseNegatedOrProtective(inner, tctx) {
			negSpans = append(negSpans, parenRange{start: m[0], end: m[1]})
		}
	}
	if len(negSpans) == 0 {
		return strings.TrimSpace(clause)
	}
	depths := computeDelimiterDepths(clause)
	stripMask := make([]bool, len(negSpans))
	nextMinStart := 0
	for gStart := 0; gStart < len(negSpans); {
		cStart := nextMinStart
		for i := negSpans[gStart].start - 1; i >= nextMinStart; i-- {
			if i < len(depths) && depths[i] > 0 {
				continue
			}
			if clause[i] == ';' || clause[i] == '\n' {
				cStart = i + 1
				break
			}
			if clause[i] == '.' && i+1 < len(clause) && (clause[i+1] == ' ' || clause[i+1] == '\t') {
				cStart = i + 2
				break
			}
		}
		cEnd := len(clause)
		nextAfterClause := len(clause)
		for i := negSpans[gStart].end; i < len(clause); i++ {
			if i < len(depths) && depths[i] > 0 {
				continue
			}
			if clause[i] == ';' || clause[i] == '\n' {
				cEnd = i
				nextAfterClause = i + 1
				break
			}
			if clause[i] == '.' && i+1 < len(clause) && (clause[i+1] == ' ' || clause[i+1] == '\t') {
				cEnd = i
				nextAfterClause = i + 2
				break
			}
		}
		gEnd := gStart + 1
		for gEnd < len(negSpans) && negSpans[gEnd].end <= cEnd {
			gEnd++
		}
		origClause := clause[cStart:cEnd]
		if !clauseMentionsFloatingIPOrLiteralIP(origClause) {
			var b strings.Builder
			pos := cStart
			for k := gStart; k < gEnd; k++ {
				other := negSpans[k]
				if other.start >= pos {
					b.WriteString(clause[pos:other.start])
					b.WriteByte(' ')
					pos = other.end
				}
			}
			b.WriteString(clause[pos:cEnd])
			outerStr := b.String()
			if hasAffirmativeOuterAction(outerStr, tctx) && !clauseMentionsFloatingIPOrLiteralIP(outerStr) {
				for k := gStart; k < gEnd; k++ {
					inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(clause[negSpans[k].start:negSpans[k].end], "("), ")"))
					if isStrippableNonFIPProtectiveParenthetical(inner, tctx) {
						stripMask[k] = true
					}
				}
			}
		}
		nextMinStart = nextAfterClause
		gStart = gEnd
	}
	var out strings.Builder
	pos := 0
	for idx, sp := range negSpans {
		if !stripMask[idx] {
			continue
		}
		out.WriteString(clause[pos:sp.start])
		out.WriteByte(' ')
		pos = sp.end
	}
	out.WriteString(clause[pos:])
	return strings.TrimSpace(out.String())
}

func segmentMayHaveExplicitActionKeyword(seg string) bool {
	low := strings.ToLower(seg)
	return hasRawDeleteAction(low) || hasRawUpdateAction(low) || hasRawCreateAction(low) || reENActionOrTouchVerb.MatchString(low)
}

func segmentMayHaveActionOrProtectiveCue(seg string, tctx *TenantContext) bool {
	return hasActionOrProtectiveCue(seg, tctx)
}

func hasPermanentPrefixNegation(head string, tctx *TenantContext) bool {
	normalized := strings.ReplaceAll(strings.TrimSpace(head), "’", "'")
	if normalized == "" {
		return false
	}
	scan := strings.ToLower(maskNamedAndContextResourceNouns(normalized, tctx))
	return reKONegatedOrProhib.MatchString(scan) || hasProtectiveKOActionMetaSpan(normalized, tctx) || hasNegatedEnglishActionVerb(scan)
}

func stripTrailingENSubordinateMarker(cur string, tctx *TenantContext) string {
	locs := reSubordinateENMarker.FindAllStringIndex(cur, -1)
	if len(locs) == 0 {
		return cur
	}
	if earliestFIPOrLiteralIPEnd(cur) >= 0 {
		return cur
	}
	depths := computeDelimiterDepths(cur)
	var topLocs []int
	for _, loc := range locs {
		if loc[0] < len(depths) && depths[loc[0]] > 0 {
			continue
		}
		topLocs = append(topLocs, loc[0])
	}
	if len(topLocs) == 0 {
		return cur
	}
	segBounds := make([]int, len(topLocs)+1)
	copy(segBounds, topLocs)
	segBounds[len(topLocs)] = len(cur)

	segHasAction := make([]bool, len(topLocs))
	suffixEligible := make([]bool, len(topLocs))
	runningCue := false
	for i := len(topLocs) - 1; i >= 0; i-- {
		seg := strings.TrimSpace(cur[segBounds[i]:segBounds[i+1]])
		segHasAction[i] = segmentMayHaveExplicitActionKeyword(seg)
		if !runningCue && (segHasAction[i] || segmentMayHaveActionOrProtectiveCue(seg, tctx)) {
			runningCue = true
		}
		suffixEligible[i] = runningCue
	}
	if !suffixEligible[0] {
		return cur
	}

	headEvaluated := false
	prevHeadHasAction := false
	prevHeadNegated := false
	tailFalseUntilAction := false
	prevEnd := 0
	for i, splitPos := range topLocs {
		if !suffixEligible[i] {
			break
		}
		incSeg := cur[prevEnd:splitPos]
		prevEnd = splitPos
		incHasAct := i == 0 || segmentMayHaveExplicitActionKeyword(incSeg)
		if tailFalseUntilAction {
			if i > 0 && !segHasAction[i-1] {
				continue
			}
			tailFalseUntilAction = false
		}
		if headEvaluated && !incHasAct && (!prevHeadHasAction || prevHeadNegated) {
			continue
		}
		head := strings.TrimSpace(cur[:splitPos])
		prevHeadHasAction = hasExplicitActionKeywordWithContext(head, tctx)
		if !prevHeadHasAction {
			headEvaluated = true
			continue
		}
		if hasPermanentPrefixNegation(head, tctx) {
			return cur
		}
		prevHeadNegated = isClauseNegatedOrProtective(head, tctx)
		headEvaluated = true
		if prevHeadNegated {
			continue
		}
		tail := strings.TrimSpace(cur[splitPos:])
		if hasActionOrProtectiveCue(tail, tctx) {
			normTail := strings.ReplaceAll(tail, "’", "'")
			scanTail := strings.ToLower(maskNamedAndContextResourceNouns(normTail, tctx))
			if hasUnresolvedProtectiveObjectRef(normTail, scanTail, tctx) {
				return cur
			}
			return head
		}
		tailFalseUntilAction = true
	}
	return cur
}

func stripTrailingKOSubordinateMarker(cur string, tctx *TenantContext) string {
	loc := reSubordinateKOMarker.FindStringIndex(cur)
	if len(loc) != 2 {
		return cur
	}
	depths := computeDelimiterDepths(cur)
	if loc[0] < len(depths) && depths[loc[0]] > 0 {
		return cur
	}
	if earliestFIPOrLiteralIPEnd(cur) >= 0 {
		return cur
	}
	head := strings.TrimSpace(cur[:loc[0]])
	tail := strings.TrimSpace(cur[loc[0]:])
	if !strings.ContainsAny(tail, "()[]{}（）「」『』") &&
		hasExplicitActionKeywordWithContext(head, tctx) && !isClauseNegatedOrProtective(head, tctx) {
		return head
	}
	return cur
}

func stripTrailingSubordinateNegatedOrKeep(clause string, tctx *TenantContext) string {
	cur := stripTrailingENSubordinateMarker(strings.TrimSpace(clause), tctx)
	if spans := findKOActionMetaSpans(cur, tctx); len(spans) > 0 {
		firstProtIdx := -1
		for _, sp := range spans {
			if (sp.Kind == koMetaSpanExclusion || sp.Kind == koMetaSpanRetention) && !sp.Adnominal {
				firstProtIdx = sp.Start
				break
			}
		}
		if firstProtIdx >= 0 {
			prefix := cur[:firstProtIdx]
			depths := computeDelimiterDepths(prefix)
			seen := make(map[int]bool)
			var splitIndices []int
			addIdx := func(idx int) {
				if idx > 0 && idx < len(cur) && !seen[idx] {
					seen[idx] = true
					splitIndices = append(splitIndices, idx)
				}
			}
			for i := 0; i < len(prefix); i++ {
				if prefix[i] == ',' && i < len(depths) && depths[i] == 0 {
					addIdx(i)
				}
			}
			for _, m := range reKOSubordinateExclusionStart.FindAllStringIndex(prefix, -1) {
				if m[0] < len(depths) && depths[m[0]] == 0 {
					addIdx(m[0])
				}
			}
			for _, m := range reKOSubordinateLead.FindAllStringIndex(prefix, -1) {
				if m[0] < len(depths) && depths[m[0]] == 0 {
					addIdx(m[0])
				}
			}
			spanIdx := firstProtIdx
			for spanIdx > 0 && (cur[spanIdx-1] == ' ' || cur[spanIdx-1] == '\t' || cur[spanIdx-1] == ',') {
				spanIdx--
			}
			if spanIdx < len(depths) && depths[spanIdx] == 0 {
				addIdx(spanIdx)
			}
			sort.Ints(splitIndices)
			if earliestFIPOrLiteralIPEnd(cur) >= 0 {
				splitIndices = nil
			}
			for _, idx := range splitIndices {
				head := strings.TrimSpace(cur[:idx])
				tail := strings.TrimSpace(strings.TrimLeft(cur[idx:], ", \t"))
				if head != "" && tail != "" &&
					hasExplicitActionKeywordWithContext(head, tctx) &&
					!isClauseNegatedOrProtective(head, tctx) &&
					isClauseNegatedOrProtective(tail, tctx) &&
					!hasSubjectlessSameActionMetaConflict(tail, head, tctx) &&
					!hasSubjectlessSameActionRefusalConflict(tail, head, tctx) {
					cur = head
					break
				}
			}
		}
	}
	cur = stripTrailingKOSubordinateMarker(cur, tctx)
	return strings.TrimSpace(cur)
}

func stripLeafTrailingSubordinate(clause string, tctx *TenantContext) string {
	cur := stripTrailingENSubordinateMarker(strings.TrimSpace(clause), tctx)
	cur = stripTrailingKOSubordinateMarker(cur, tctx)
	return strings.TrimSpace(cur)
}

func hasPreservedProtectiveParenthetical(clause string, tctx *TenantContext) bool {
	for _, m := range reParenSpan.FindAllStringIndex(clause, -1) {
		inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(clause[m[0]:m[1]], "("), ")"))
		if inner != "" && isClauseNegatedOrProtective(inner, tctx) {
			return true
		}
	}
	return false
}

func sanitizeNonRecursiveAffirmativeClause(clause string, tctx *TenantContext) (string, bool) {
	cur := stripNegatedParentheticals(clause, tctx)
	cur = stripLeafTrailingSubordinate(cur, tctx)
	if strings.TrimSpace(cur) == "" || isClauseNegatedOrProtective(cur, tctx) || hasPreservedProtectiveParenthetical(cur, tctx) {
		return "", false
	}
	if stripped := stripNegatedAndKeepPhrases(cur); stripped == "" {
		return "", false
	}
	return strings.TrimSpace(cur), true
}

func sanitizeAffirmativeClause(clause string, tctx *TenantContext) (string, bool) {
	cur := stripNegatedParentheticals(clause, tctx)
	cur = stripTrailingSubordinateNegatedOrKeep(cur, tctx)
	if strings.TrimSpace(cur) == "" || isClauseNegatedOrProtective(cur, tctx) || hasPreservedProtectiveParenthetical(cur, tctx) {
		return "", false
	}
	if stripped := stripNegatedAndKeepPhrases(cur); stripped == "" {
		return "", false
	}
	return strings.TrimSpace(cur), true
}

func stripResolvedNegatedAndKeepPhrases(clause string, tctx *TenantContext) string {
	cur := maskKOActionMetaNounPhrases(stripNonExecutingKOActionMetaSpans(clause, tctx))
	for _, re := range []*regexp.Regexp{reStripENNegDel, reStripENKeep, reStripKONegDel, reStripKOKeep} {
		locs := re.FindAllStringIndex(cur, -1)
		for i := len(locs) - 1; i >= 0; i-- {
			m := locs[i]
			seg := cur[m[0]:m[1]]
			if clauseMentionsFloatingIPOrLiteralIP(seg) {
				continue
			}
			normSeg := strings.ReplaceAll(strings.TrimSpace(seg), "’", "'")
			scanSeg := strings.ToLower(maskNamedAndContextResourceNouns(normSeg, tctx))
			if hasUnresolvedProtectiveObjectRef(normSeg, scanSeg, tctx) {
				continue
			}
			cur = cur[:m[0]] + " " + cur[m[1]:]
		}
	}
	return strings.TrimSpace(cur)
}

func extractBoundDeleteTargets(clause string, tctx *TenantContext, extraSubnets []string) []boundCommandObject {
	if hasAmbiguousKOActionMetaClause(clause, tctx) {
		return nil
	}
	aff, ok := sanitizeAffirmativeClause(clause, tctx)
	if !ok {
		return nil
	}
	nonExecStripped := stripNonExecutingKOActionMetaSpans(aff, tctx)
	scopeCleaned := maskKOActionMetaNounPhrases(stripKOScopeSelectHeads(nonExecStripped, tctx))
	cleaned := stripResolvedNegatedAndKeepPhrases(stripDestinationSubnetPhrases(stripReferenceWorkloadPhrases(scopeCleaned), tctx, extraSubnets), tctx)
	if detectActionWithContext(cleaned, tctx) != ActionDelete {
		return nil
	}

	var out []boundCommandObject
	type span struct{ start, end int }
	var usedSpans []span
	seen := make(map[string]bool)

	overlaps := func(s, e int) bool {
		for _, sp := range usedSpans {
			if s < sp.end && e > sp.start {
				return true
			}
		}
		return false
	}

	add := func(s, e int, targetRaw, kindRaw string, forceKind string, forceExpKind bool, forceExpWorkload bool, ownerKind string, ownerExpKind bool, ownerExpWorkload bool) {
		tok := strings.ToLower(strings.TrimSpace(targetRaw))
		if isDisallowedDeleteTargetToken(tok) {
			return
		}
		k := forceKind
		ek := forceExpKind
		ew := forceExpWorkload
		if kindRaw != "" {
			parsedKind, pExp, pWork := parseKindNoun(kindRaw)
			if !pExp && !pWork {
				return
			}
			k = parsedKind
			ek = pExp
			ew = pWork
		}
		if (k == KindVirtualMachine || k == KindPod || (!ek && !ew)) && isNICLikeToken(tok, tctx) && matchingKindIsOnlyNIC(tok, tctx) {
			return
		}
		key := fmt.Sprintf("%s|%s|%t|%t|%s|%t|%t", tok, k, ek, ew, ownerKind, ownerExpKind, ownerExpWorkload)
		if seen[key] {
			return
		}
		seen[key] = true
		usedSpans = append(usedSpans, span{start: s, end: e})
		out = append(out, boundCommandObject{
			Target:                tok,
			Kind:                  k,
			ExplicitKind:          ek,
			ExplicitWorkload:      ew,
			OwnerKind:             ownerKind,
			OwnerExplicitKind:     ownerExpKind,
			OwnerExplicitWorkload: ownerExpWorkload,
		})
	}

	enMatches, enBlocked := scanENBoundDeleteTargets(cleaned, tctx)
	if enBlocked {
		return nil
	}
	for _, em := range enMatches {
		add(em.SpanStart, em.SpanEnd, em.Target, "", em.Kind, em.ExplicitKind, em.ExplicitWorkload, em.OwnerKind, em.OwnerExplicitKind, em.OwnerExplicitWorkload)
	}

	for _, m := range reDelKOObjKind.FindAllStringSubmatchIndex(cleaned, -1) {
		add(m[0], m[1], cleaned[m[2]:m[3]], cleaned[m[4]:m[5]], "", false, false, "", false, false)
	}
	for _, m := range reDelKOKindObj.FindAllStringSubmatchIndex(cleaned, -1) {
		add(m[0], m[1], cleaned[m[4]:m[5]], cleaned[m[2]:m[3]], "", false, false, "", false, false)
	}
	for _, m := range reDelKOBare.FindAllStringSubmatchIndex(cleaned, -1) {
		if overlaps(m[0], m[1]) {
			continue
		}
		add(m[0], m[1], cleaned[m[2]:m[3]], "", "", false, false, "", false, false)
	}

	if len(out) == 0 {
		delLocs := reKODelVerb.FindAllStringIndex(cleaned, -1)
		if len(delLocs) > 0 {
			beforeDel := cleaned[:delLocs[len(delLocs)-1][0]]
			isRelTail := func(end int) bool {
				tail := strings.TrimSpace(beforeDel[end:])
				return reRelVerbSuffix.MatchString(tail)
			}
			for _, m := range reKOAccKindObj.FindAllStringSubmatchIndex(beforeDel, -1) {
				if isRelTail(m[1]) {
					continue
				}
				add(m[0], m[1], beforeDel[m[4]:m[5]], beforeDel[m[2]:m[3]], "", false, false, "", false, false)
			}
			for _, m := range reKOAccObjKind.FindAllStringSubmatchIndex(beforeDel, -1) {
				if isRelTail(m[1]) {
					continue
				}
				add(m[0], m[1], beforeDel[m[2]:m[3]], beforeDel[m[4]:m[5]], "", false, false, "", false, false)
			}
			for _, m := range reKOAccBare.FindAllStringSubmatchIndex(beforeDel, -1) {
				if overlaps(m[0], m[1]) || isRelTail(m[1]) {
					continue
				}
				add(m[0], m[1], beforeDel[m[2]:m[3]], "", "", false, false, "", false, false)
			}
		}
	}

	return out
}

func matchingKindIsOnlyNIC(tok string, tctx *TenantContext) bool {
	if isNICLikeToken(tok, tctx) {
		if tctx == nil || len(matchingResourceKinds(tctx, tok)) == 0 {
			return true
		}
	}
	return false
}

func resolveBoundDeleteObject(obj boundCommandObject, tctx *TenantContext) (string, error) {
	if obj.ExplicitKind {
		if tctx == nil {
			return obj.Kind, nil
		}
		switch obj.Kind {
		case KindVirtualMachine, KindPod:
			wl := findWorkloadContext(tctx, obj.Target)
			if (len(tctx.Workloads) > 0 || len(matchingResourceKinds(tctx, obj.Target)) > 0) &&
				(wl == nil || workloadContextKind(wl) != obj.Kind) {
				return "", fmt.Errorf("delete %s %q not found in tenant_context", obj.Kind, obj.Target)
			}
		case KindSubnet:
			if (len(tctx.Subnets) > 0 || len(matchingResourceKinds(tctx, obj.Target)) > 0) &&
				findSubnetContext(tctx, obj.Target) == nil {
				return "", fmt.Errorf("delete subnet %q not found in tenant_context", obj.Target)
			}
		case KindVPC:
			if (len(tctx.VPCs) > 0 || len(matchingResourceKinds(tctx, obj.Target)) > 0) &&
				findVPCContext(tctx, obj.Target) == nil {
				return "", fmt.Errorf("delete vpc %q not found in tenant_context", obj.Target)
			}
		case KindVolume:
			if (len(tctx.Volumes) > 0 || len(matchingResourceKinds(tctx, obj.Target)) > 0) &&
				findVolumeContext(tctx, obj.Target) == nil {
				return "", fmt.Errorf("delete volume %q not found in tenant_context", obj.Target)
			}
		case KindFloatingIP:
			if len(tctx.Workloads) > 0 && !floatingIPTargetExists(tctx, obj.Target, obj.Target) {
				return "", fmt.Errorf("delete floating_ip %q not found in tenant_context", obj.Target)
			}
			if !floatingIPOwnerMatches(obj, tctx) {
				return "", fmt.Errorf("delete floating_ip owner %s %q not found in tenant_context", obj.OwnerKind, obj.Target)
			}
		}
		return obj.Kind, nil
	}

	if obj.ExplicitWorkload {
		if tctx == nil {
			return KindVirtualMachine, nil
		}
		wl := findWorkloadContext(tctx, obj.Target)
		if wl != nil {
			return workloadContextKind(wl), nil
		}
		if len(tctx.Workloads) > 0 || len(matchingResourceKinds(tctx, obj.Target)) > 0 {
			return "", fmt.Errorf("delete workload %q not found in tenant_context", obj.Target)
		}
		return KindVirtualMachine, nil
	}

	if tctx == nil {
		return KindVirtualMachine, nil
	}
	kinds := matchingResourceKinds(tctx, obj.Target)
	if len(kinds) > 1 {
		return "", fmt.Errorf("ambiguous delete target %q matches multiple resource kinds (%s); specify resource kind", obj.Target, strings.Join(kinds, ", "))
	}
	if len(kinds) == 1 {
		return kinds[0], nil
	}
	if len(tctx.Workloads) > 0 || len(tctx.Subnets) > 0 || len(tctx.VPCs) > 0 || len(tctx.Volumes) > 0 {
		return "", fmt.Errorf("delete target %q not found in tenant_context", obj.Target)
	}
	return KindVirtualMachine, nil
}

func floatingIPOwnerMatches(obj boundCommandObject, tctx *TenantContext) bool {
	if !obj.OwnerExplicitKind || tctx == nil {
		return true
	}
	ownerTarget := resolveDeleteTargetName(obj, KindFloatingIP, tctx)
	if len(tctx.Workloads) == 0 && len(matchingResourceKinds(tctx, ownerTarget)) == 0 {
		return true
	}
	wl := findWorkloadContext(tctx, ownerTarget)
	return wl != nil && workloadContextKind(wl) == obj.OwnerKind
}

func boundDeleteMatchesCandidate(obj boundCommandObject, candidateKind string, tctx *TenantContext) bool {
	if obj.ExplicitKind {
		if obj.Kind != candidateKind {
			return false
		}
		if obj.Kind == KindFloatingIP && !floatingIPOwnerMatches(obj, tctx) {
			return false
		}
		return true
	}
	if obj.ExplicitWorkload {
		if candidateKind != KindVirtualMachine && candidateKind != KindPod {
			return false
		}
		if tctx != nil {
			if wl := findWorkloadContext(tctx, obj.Target); wl != nil {
				return workloadContextKind(wl) == candidateKind
			}
			if len(matchingResourceKinds(tctx, obj.Target)) > 0 {
				return false
			}
		}
		return true
	}
	if tctx == nil {
		return true
	}
	kinds := matchingResourceKinds(tctx, obj.Target)
	if len(kinds) > 1 {
		return false
	}
	if len(kinds) == 1 {
		return kinds[0] == candidateKind
	}
	return true
}

func resolveDeleteTargetName(obj boundCommandObject, kind string, tctx *TenantContext) string {
	if kind == KindFloatingIP && tctx != nil {
		if _, err := netip.ParseAddr(obj.Target); err == nil {
			for i := range tctx.Workloads {
				for _, nic := range tctx.Workloads[i].NICs {
					if strings.EqualFold(nic.FloatingIP, obj.Target) && strings.TrimSpace(tctx.Workloads[i].Name) != "" {
						return strings.ToLower(strings.TrimSpace(tctx.Workloads[i].Name))
					}
				}
			}
		}
	}
	return obj.Target
}

func extractBoundUpdateKind(clause string, tctx *TenantContext) (string, bool, bool) {
	bound := extractBoundUpdateTargets(clause, tctx, nil)
	if len(bound) == 1 {
		if bound[0].ExplicitKind || bound[0].ExplicitWorkload {
			return bound[0].Kind, bound[0].ExplicitKind, bound[0].ExplicitWorkload
		}
	}
	cleaned := stripNegatedAndKeepPhrases(clause)
	if m := reUpdENKindObj.FindStringSubmatch(cleaned); len(m) == 3 {
		if k, ek, ew := parseKindNoun(m[1]); ek || ew {
			tok := strings.ToLower(strings.TrimSpace(m[2]))
			if !isDisallowedDeleteTargetToken(tok) {
				if ew && tctx != nil {
					if wl := findWorkloadContext(tctx, tok); wl != nil {
						return workloadContextKind(wl), false, true
					}
				}
				return k, ek, ew
			}
		}
	}
	if m := reUpdKOKindObj.FindStringSubmatch(cleaned); len(m) == 3 {
		if k, ek, ew := parseKindNoun(m[1]); ek || ew {
			tok := strings.ToLower(strings.TrimSpace(m[2]))
			if !isDisallowedDeleteTargetToken(tok) {
				if ew && tctx != nil {
					if wl := findWorkloadContext(tctx, tok); wl != nil {
						return workloadContextKind(wl), false, true
					}
				}
				return k, ek, ew
			}
		}
	}
	if m := reUpdKOObjKind.FindStringSubmatch(cleaned); len(m) == 3 {
		if k, ek, ew := parseKindNoun(m[2]); ek || ew {
			tok := strings.ToLower(strings.TrimSpace(m[1]))
			if !isDisallowedDeleteTargetToken(tok) {
				if ew && tctx != nil {
					if wl := findWorkloadContext(tctx, tok); wl != nil {
						return workloadContextKind(wl), false, true
					}
				}
				return k, ek, ew
			}
		}
	}
	return "", false, false
}

func extractBoundUpdateTargets(clause string, tctx *TenantContext, extraSubnets []string) []boundCommandObject {
	if hasAmbiguousKOActionMetaClause(clause, tctx) {
		return nil
	}
	aff, ok := sanitizeAffirmativeClause(clause, tctx)
	if !ok {
		return nil
	}
	nonExecStripped := stripNonExecutingKOActionMetaSpans(aff, tctx)
	scopeCleaned := maskKOActionMetaNounPhrases(stripKOScopeSelectHeads(nonExecStripped, tctx))
	base := stripReferenceWorkloadPhrases(scopeCleaned)
	noDest := stripDestinationSubnetPhrases(base, tctx, extraSubnets)
	cleaned := stripNegatedAndKeepPhrases(noDest)
	if detectActionWithContext(cleaned, tctx) != ActionUpdate && detectActionWithContext(base, tctx) != ActionUpdate {
		return nil
	}
	knownNet := collectKnownNetworkRefs(tctx, extraSubnets)
	isDestinationOnly := func(s string, start int, tok string) bool {
		if len(knownNet) == 0 || !knownNet[tok] {
			return false
		}
		trimmedPrefix := strings.ToLower(strings.TrimSpace(s[:start]))
		for _, prep := range []string{"to", "into", "onto", "in", "on", "under", "toward", "towards", "to the", "into the", "in the"} {
			if strings.HasSuffix(trimmedPrefix, prep) {
				return true
			}
		}
		return false
	}

	var out []boundCommandObject
	type span struct{ start, end int }
	var usedSpans []span
	seen := make(map[string]bool)
	overlaps := func(s, e int) bool {
		for _, sp := range usedSpans {
			if s < sp.end && e > sp.start {
				return true
			}
		}
		return false
	}
	add := func(src string, s, e int, targetRaw, kindRaw, forceKind string, forceExpKind, forceExpWorkload bool) {
		tok := strings.ToLower(strings.TrimSpace(targetRaw))
		if isDisallowedDeleteTargetToken(tok) || isNICLikeToken(tok, tctx) && matchingKindIsOnlyNIC(tok, tctx) {
			return
		}
		if isDestinationOnly(src, s, tok) {
			return
		}
		k := forceKind
		ek := forceExpKind
		ew := forceExpWorkload
		if kindRaw != "" {
			parsedKind, pExp, pWork := parseKindNoun(kindRaw)
			if !pExp && !pWork {
				return
			}
			k = parsedKind
			ek = pExp
			ew = pWork
			if ew && tctx != nil {
				if wl := findWorkloadContext(tctx, tok); wl != nil {
					k = workloadContextKind(wl)
				}
			}
		}
		key := fmt.Sprintf("%s|%s|%t|%t", tok, k, ek, ew)
		if seen[key] {
			return
		}
		seen[key] = true
		usedSpans = append(usedSpans, span{start: s, end: e})
		out = append(out, boundCommandObject{
			Target:           tok,
			Kind:             k,
			ExplicitKind:     ek,
			ExplicitWorkload: ew,
		})
	}

	for _, m := range reUpdENFIPPrep.FindAllStringSubmatchIndex(cleaned, -1) {
		add(cleaned, m[0], m[1], cleaned[m[2]:m[3]], "", KindFloatingIP, true, false)
	}
	for _, m := range reUpdENFIPPoss.FindAllStringSubmatchIndex(cleaned, -1) {
		add(cleaned, m[0], m[1], cleaned[m[2]:m[3]], "", KindFloatingIP, true, false)
	}
	for _, m := range reUpdENKindObj.FindAllStringSubmatchIndex(cleaned, -1) {
		add(cleaned, m[0], m[1], cleaned[m[4]:m[5]], cleaned[m[2]:m[3]], "", false, false)
	}
	for _, m := range reUpdENObjKind.FindAllStringSubmatchIndex(cleaned, -1) {
		if overlaps(m[0], m[1]) {
			continue
		}
		add(cleaned, m[0], m[1], cleaned[m[2]:m[3]], cleaned[m[4]:m[5]], "", false, false)
	}
	if len(out) == 0 {
		for _, m := range reUpdKOKindObj.FindAllStringSubmatchIndex(cleaned, -1) {
			if overlaps(m[0], m[1]) {
				continue
			}
			tail := strings.TrimSpace(cleaned[m[5]:])
			if reRelVerbSuffix.MatchString(tail) {
				continue
			}
			prefix := strings.ToLower(strings.TrimSpace(cleaned[:m[0]]))
			incidental := false
			for _, prep := range []string{"with", "with attached", "with existing", "attached to", "connected to", "mounted on", "having", "including", "along with"} {
				if strings.HasSuffix(prefix, prep) {
					incidental = true
					break
				}
			}
			if incidental {
				continue
			}
			add(cleaned, m[0], m[1], cleaned[m[4]:m[5]], cleaned[m[2]:m[3]], "", false, false)
		}
		for _, m := range reUpdKOObjKind.FindAllStringSubmatchIndex(cleaned, -1) {
			if overlaps(m[0], m[1]) {
				continue
			}
			tail := strings.TrimSpace(cleaned[m[1]:])
			if reRelVerbSuffix.MatchString(tail) {
				continue
			}
			add(cleaned, m[0], m[1], cleaned[m[2]:m[3]], cleaned[m[4]:m[5]], "", false, false)
		}
	}
	if len(out) == 0 {
		for _, re := range []*regexp.Regexp{reMutENVerb, reMutENOf, reMutKONICObj, reMutKOSpec, reMutKOObj} {
			for _, m := range re.FindAllStringSubmatchIndex(cleaned, -1) {
				if len(m) >= 4 && !overlaps(m[0], m[1]) {
					add(cleaned, m[0], m[1], cleaned[m[2]:m[3]], "", "", false, false)
				}
			}
		}
	}
	if len(out) == 0 && tctx != nil {
		scanAll := strings.ToLower(cleaned)
		addCtx := func(name, id, kind string) {
			cand := strings.ToLower(strings.TrimSpace(name))
			if cand == "" {
				cand = strings.ToLower(strings.TrimSpace(id))
			}
			if cand != "" && (containsWholeIdentifier(scanAll, name) || containsWholeIdentifier(scanAll, id)) {
				if kind != "" && len(matchingResourceKinds(tctx, cand)) == 1 {
					key := fmt.Sprintf("%s|%s|%t|%t", cand, kind, false, false)
					if !seen[key] {
						seen[key] = true
						out = append(out, boundCommandObject{Target: cand, Kind: kind})
					}
				}
			}
		}
		for _, w := range tctx.Workloads {
			addCtx(w.Name, w.ID, workloadContextKind(&w))
		}
		for _, v := range tctx.Volumes {
			addCtx(v.Name, v.ID, KindVolume)
		}
		for _, s := range tctx.Subnets {
			addCtx(s.Name, s.ID, KindSubnet)
		}
		for _, v := range tctx.VPCs {
			addCtx(v.Name, v.ID, KindVPC)
		}
	}
	return out
}

func inferExclusiveUpdateKindFromClause(clause string, kinds []string, target string, tctx *TenantContext) (string, bool) {
	scan := actionScanText(clause, tctx)
	hasWorkloadCue := containsAnyWholeWord(scan, "vcpu", "cpu", "cores", "core", "ram", "memory", "nic", "interface", "gpu", "image", "node") ||
		containsAny(scan, "메모리", "스펙", "인터페이스") ||
		reVCPU.MatchString(clause) || reMemGiB.MatchString(clause) || reNICName.MatchString(clause)
	hasVolumeCue := containsAnyWholeWord(scan, "size_gib", "pool_name", "storage_pool", "access_mode") ||
		containsAny(scan, "용량", "스토리지풀")
	hasSubnetCue := containsAnyWholeWord(scan, "vlan", "vlan_id", "gateway", "gateway_ip", "nat", "nat_outgoing", "private") ||
		reVLAN.MatchString(clause)
	hasVPCCue := containsAnyWholeWord(scan, "mtu") || reMTU.MatchString(clause)
	hasFIPCue := containsAnyWholeWord(scan, "fip", "floating-ip") || hasENScannerExplicitKindToken(scan, KindFloatingIP) || reFloatingIPMention.MatchString(scan)

	inKinds := func(want string) bool {
		for _, k := range kinds {
			if k == want {
				return true
			}
		}
		return false
	}

	var matched []string
	if hasWorkloadCue {
		if inKinds(KindVirtualMachine) {
			matched = append(matched, KindVirtualMachine)
		}
		if inKinds(KindPod) {
			matched = append(matched, KindPod)
		}
	}
	if hasVolumeCue && inKinds(KindVolume) {
		matched = append(matched, KindVolume)
	}
	if hasSubnetCue && inKinds(KindSubnet) {
		matched = append(matched, KindSubnet)
	}
	if hasVPCCue && inKinds(KindVPC) {
		matched = append(matched, KindVPC)
	}
	if hasFIPCue && inKinds(KindFloatingIP) {
		matched = append(matched, KindFloatingIP)
	}
	if len(matched) == 1 {
		if wl := findWorkloadContext(tctx, target); wl != nil && (matched[0] == KindVirtualMachine || matched[0] == KindPod) {
			return workloadContextKind(wl), true
		}
		return matched[0], true
	}
	return "", false
}

func boundUpdateMatchesCandidate(obj boundCommandObject, candidateKind string, clause string, tctx *TenantContext) bool {
	if obj.ExplicitKind {
		return obj.Kind == candidateKind
	}
	if obj.ExplicitWorkload {
		if candidateKind != KindVirtualMachine && candidateKind != KindPod {
			return false
		}
		if tctx != nil {
			if wl := findWorkloadContext(tctx, obj.Target); wl != nil {
				return workloadContextKind(wl) == candidateKind
			}
			if len(matchingResourceKinds(tctx, obj.Target)) > 0 {
				return false
			}
		}
		return true
	}
	if tctx == nil {
		return true
	}
	kinds := matchingResourceKinds(tctx, obj.Target)
	if len(kinds) == 1 {
		return kinds[0] == candidateKind
	}
	if len(kinds) > 1 {
		inferred, ok := inferExclusiveUpdateKindFromClause(clause, kinds, obj.Target, tctx)
		return ok && inferred == candidateKind
	}
	return candidateKind == KindFloatingIP && floatingIPTargetExists(tctx, obj.Target, obj.Target)
}

func isUpdateTargetConfirmedInPrompt(prompt, kind, target string, raw map[string]any, tctx *TenantContext, extraSubnets ...string) bool {
	matcherSet := make(map[string]bool)
	addMatcher := func(v string) {
		low := strings.ToLower(strings.TrimSpace(v))
		if low != "" {
			matcherSet[low] = true
		}
	}
	addMatcher(target)
	if tctx != nil {
		switch kind {
		case KindVirtualMachine, KindPod:
			if wl := findWorkloadContext(tctx, target); wl != nil {
				addMatcher(wl.Name)
				addMatcher(wl.ID)
			}
		case KindSubnet:
			if sub := findSubnetContext(tctx, target); sub != nil {
				addMatcher(sub.Name)
				addMatcher(sub.ID)
			}
		case KindVPC:
			if vpc := findVPCContext(tctx, target); vpc != nil {
				addMatcher(vpc.Name)
				addMatcher(vpc.ID)
			}
		case KindVolume:
			if vol := findVolumeContext(tctx, target); vol != nil {
				addMatcher(vol.Name)
				addMatcher(vol.ID)
			}
		case KindFloatingIP:
			if wl := findWorkloadContext(tctx, readString(raw["workload_id"])); wl != nil {
				addMatcher(wl.Name)
				addMatcher(wl.ID)
			}
			addMatcher(readString(raw["floating_ip"]))
			addMatcher(readString(raw["workload_id"]))
		}
	} else if kind == KindFloatingIP {
		addMatcher(readString(raw["floating_ip"]))
		addMatcher(readString(raw["workload_id"]))
	}
	if len(matcherSet) == 0 {
		return false
	}
	for _, c := range splitClausesWithContext(prompt, tctx) {
		for _, obj := range extractBoundUpdateTargets(c, tctx, extraSubnets) {
			if matcherSet[obj.Target] && boundUpdateMatchesCandidate(obj, kind, c, tctx) {
				return true
			}
		}
	}
	return false
}
