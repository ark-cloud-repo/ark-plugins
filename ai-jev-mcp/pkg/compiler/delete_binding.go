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
	Target           string
	Kind             string
	ExplicitKind     bool
	ExplicitWorkload bool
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

	enPreTargetDeleteModifiers  = `(?:(?:the|this|that|my|attached|existing|old|unused|orphaned|current|target|specified|newly|recently|previously|already|created|deployed|provisioned|added|allocated|launched|booted|spun\s+up)\s+)*`
	enOptionalNamingPrefix      = `(?:(?:named|called)(?:\s+as)?\s+|name\s*(?:[:=]\s*|(?:is|as)\s+|\s+))?`
	reDelENFIPPrep              = regexp.MustCompile(`(?i)\b(?:delete|remove|destroy|drop|release|terminate|purge)\s+` + enPreTargetDeleteModifiers + `(?:floating[\s-]+ip|fip)\s+(?:on|of|for|from)\s+` + enPreTargetDeleteModifiers + `(?:(?:vm|virtual[\s-]+machine|pod|workload|instance)(?:\s*:\s*|\s+))?` + enOptionalNamingPrefix + `([a-z0-9][a-z0-9._-]*)\b`)
	reDelENFIPPoss              = regexp.MustCompile(`(?i)\b(?:delete|remove|destroy|drop|release|terminate|purge)\s+` + enPreTargetDeleteModifiers + `(?:(?:vm|virtual[\s-]+machine|pod|workload|instance)(?:\s*:\s*|\s+))?` + enOptionalNamingPrefix + `(?:([a-z0-9][a-z0-9._-]*)(?:\s+(?:vm|virtual[\s-]+machine|pod|workload|instance))?['’]s|([a-z0-9][a-z0-9._-]*s)['’])\s+` + enPreTargetDeleteModifiers + `(?:floating[\s-]+ip|fip)\b`)
	reDelENKindObj              = regexp.MustCompile(`(?i)\b(?:delete|remove|destroy|drop|release|terminate|purge)\s+` + enPreTargetDeleteModifiers + `(floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|pod|container|function|workload|subnet|vpc|volume|disk|pvc|storage)(?:\s*:\s*|\s+)` + enOptionalNamingPrefix + `([a-z0-9][a-z0-9._-]*)\b`)
	reDelENKindVrb              = regexp.MustCompile(`(?i)\b(floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|pod|container|function|workload|subnet|vpc|volume|disk|pvc|storage)\s+(?:delete|remove|destroy|drop|release|terminate|purge)\s+(?:the\s+)?` + enOptionalNamingPrefix + `([a-z0-9][a-z0-9._-]*)\b`)
	reDelENObjKind              = regexp.MustCompile(`(?i)\b(?:delete|remove|destroy|drop|release|terminate|purge)\s+` + enPreTargetDeleteModifiers + `([a-z0-9][a-z0-9._-]*)\s+(floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|pod|container|function|workload|subnet|vpc|volume|disk|pvc|storage)(?:\s|$|[.,;)'"’])`)
	reDelENBare                 = regexp.MustCompile(`(?i)\b(?:delete|remove|destroy|drop|release|terminate|purge)\s+` + enPreTargetDeleteModifiers + enOptionalNamingPrefix + `([a-z0-9][a-z0-9._-]*)\b`)
	rePossessiveTrailingSFollow = regexp.MustCompile(`^[ \t]+[a-zA-Z0-9]`)

	reDelKOObjKind = regexp.MustCompile(`(?i)([a-z0-9][a-z0-9._-]*)(?:의)?\s*(공인\s*ip|플로팅\s*ip|플로팅|가상머신|인스턴스|파드|컨테이너|워크로드|서브넷|볼륨|디스크|floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|pod|container|function|workload|subnet|vpc|volume|disk|pvc|storage)(?:을|를|이|가|만|은|는|도|의)?\s*(?:(?:지금|바로|즉시|완전히|영구|우선|먼저|다시)\s+)*(?:삭제|제거|해제|폐기)`)
	reDelKOKindObj = regexp.MustCompile(`(?i)(?:^|[\s(])(공인\s*ip|플로팅\s*ip|플로팅|가상머신|인스턴스|파드|컨테이너|워크로드|서브넷|볼륨|디스크|floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|pod|container|function|workload|subnet|vpc|volume|disk|pvc|storage)(?:\s*:\s*|\s+)([a-z0-9][a-z0-9._-]*)(?:을|를|이|가|만|은|는|도|의)?\s*(?:(?:지금|바로|즉시|완전히|영구|우선|먼저|다시)\s+)*(?:삭제|제거|해제|폐기)`)
	reDelKOBare    = regexp.MustCompile(`(?i)([a-z0-9][a-z0-9._-]*)(?:을|를|이|가|만|의)?\s*(?:(?:지금|바로|즉시|완전히|영구|우선|먼저|다시)\s+)*(?:삭제|제거|해제|폐기)`)

	reKODelVerb     = regexp.MustCompile(`(?:삭제|제거|해제|폐기)`)
	reKOAccKindObj  = regexp.MustCompile(`(?i)(?:^|[\s(])(공인\s*ip|플로팅\s*ip|플로팅|가상머신|인스턴스|파드|컨테이너|워크로드|서브넷|볼륨|디스크|floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|pod|container|function|workload|subnet|vpc|volume|disk|pvc|storage)(?:\s*:\s*|\s+)([a-z0-9][a-z0-9._-]*)(?:을|를)(?:\s|$|[.,;])`)
	reKOAccObjKind  = regexp.MustCompile(`(?i)([a-z0-9][a-z0-9._-]*)(?:의)?\s*(공인\s*ip|플로팅\s*ip|플로팅|가상머신|인스턴스|파드|컨테이너|워크로드|서브넷|볼륨|디스크|floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|pod|container|function|workload|subnet|vpc|volume|disk|pvc|storage)(?:을|를)(?:\s|$|[.,;])`)
	reKOAccBare     = regexp.MustCompile(`(?i)([a-z0-9][a-z0-9._-]*)(?:을|를)(?:\s|$|[.,;])`)
	reRelVerbSuffix = regexp.MustCompile(`^(?:이|가|을|를)?\s*(?:첨부|연결|마운트|가진|갖고|보유|포함|사용|쓰는|참조|참고|유지|남기|남겨|보존|제외|붙은|있는|달린)`)
	reUpdENFIPPrep  = regexp.MustCompile(`(?i)\b(?:update|patch|modify|change|move|rewire|reassign|switch|set)\s+(?:the\s+)?(?:floating[\s-]+ip|fip)\s+(?:on|of|for|from)\s+(?:the\s+)?(?:(?:vm|virtual[\s-]+machine|pod|workload|instance)\s+)?([a-z0-9][a-z0-9._-]*)\b`)
	reUpdENFIPPoss  = regexp.MustCompile(`(?i)\b(?:update|patch|modify|change|move|rewire|reassign|switch|set)\s+(?:the\s+)?(?:(?:vm|virtual[\s-]+machine|pod|workload|instance)\s+)?([a-z0-9][a-z0-9._-]*)'s\s+(?:floating[\s-]+ip|fip)\b`)
	reUpdENKindObj  = regexp.MustCompile(`(?i)\b(?:update|patch|modify|change|resize|scale(?:\s+(?:up|down))?|expand|extend|grow|shrink|edit|configure|move|rewire|migrate|switch|reconnect|rebind|assign|set|attach)\s+(?:(?:the|this|that|my|existing|current)\s+)*(floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|pod|container|function|workload|subnet|vpc|volume|disk|pvc|storage)(?:\s*:\s*|\s+)([a-z0-9][a-z0-9._-]*)\b`)
	reUpdENObjKind  = regexp.MustCompile(`(?i)\b(?:update|patch|modify|change|resize|scale(?:\s+(?:up|down))?|expand|extend|grow|shrink|edit|configure|move|rewire|migrate|switch|reconnect|rebind|assign|set|attach)\s+(?:(?:the|this|that|my|existing|current)\s+)*([a-z0-9][a-z0-9._-]*)\s+(floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|pod|container|function|workload|subnet|vpc|volume|disk|pvc|storage)(?:\s|$|[.,;)'"])`)
	reUpdKOKindObj  = regexp.MustCompile(`(?i)(?:^|[\s(])(공인\s*ip|플로팅\s*ip|플로팅|가상머신|인스턴스|파드|컨테이너|워크로드|서브넷|볼륨|디스크|floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|pod|container|function|workload|subnet|vpc|volume|disk|pvc|storage)(?:\s*:\s*|\s+)([a-z0-9][a-z0-9._-]*)(?:'s|의|을|를|만|은|는|도|\s|$)`)
	reUpdKOObjKind  = regexp.MustCompile(`(?i)([a-z0-9][a-z0-9._-]*)(?:의)?\s*(공인\s*ip|플로팅\s*ip|플로팅|가상머신|인스턴스|파드|컨테이너|워크로드|서브넷|볼륨|디스크|floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|pod|container|function|workload|subnet|vpc|volume|disk|pvc|storage)(?:을|를|의|이|가|만|은|는|도)(?:\s|$|[.,;])`)
)

func parseKindNoun(raw string) (string, bool, bool) {
	norm := strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(raw))), " ")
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
	if tok == "" || isStopToken(tok) || isSpecToken(tok) {
		return true
	}
	if _, ek, ew := parseKindNoun(tok); ek || ew {
		return true
	}
	switch tok {
	case "with", "that", "which", "having", "attached", "connected", "existing",
		"using", "from", "in", "on", "to", "for", "of", "and", "or", "the", "a", "an",
		"this", "my", "all", "any", "keep", "without", "not", "never", "nic", "interface",
		"mounted", "bound", "linked", "old", "unused", "orphaned", "current", "target", "specified",
		"newly", "recently", "previously", "already", "created", "deployed", "provisioned", "added", "allocated", "booted", "launched", "spun", "up", "as", "is":
		return true
	default:
		return false
	}
}

func hasUnclosedSingleQuoteBefore(s string, pos int) bool {
	if pos <= 0 {
		return false
	}
	if pos > len(s) {
		pos = len(s)
	}
	inASCIIQuote := false
	openCurly := 0
	for i := 0; i < pos; {
		r, w := utf8.DecodeRuneInString(s[i:])
		if w < 1 {
			w = 1
		}
		switch r {
		case '‘':
			if !inASCIIQuote {
				openCurly++
			}
		case '’':
			if !inASCIIQuote && openCurly > 0 {
				openCurly--
			}
		case '\'':
			if inASCIIQuote {
				nextIdx := i + w
				if nextIdx >= len(s) || !isASCIIWordByte(s[nextIdx]) || !hasClosingQuoteAhead(s, nextIdx, '\'') {
					inASCIIQuote = false
				}
			} else if (i == 0 || !isASCIIWordByte(s[i-1])) && hasClosingQuoteAhead(s, i+w, '\'') {
				inASCIIQuote = true
			}
		}
		i += w
	}
	return inASCIIQuote || openCurly > 0
}

func possessiveSuffixEnd(s string, wordStart, wordEnd int) (int, bool) {
	if wordEnd < 0 || wordEnd >= len(s) {
		return 0, false
	}
	rest := s[wordEnd:]
	var aposLen int
	switch {
	case strings.HasPrefix(rest, "'"):
		aposLen = 1
	case strings.HasPrefix(rest, "’"):
		aposLen = len("’")
	default:
		return 0, false
	}
	afterApos := rest[aposLen:]
	if len(afterApos) > 0 && (afterApos[0] == 's' || afterApos[0] == 'S') {
		if len(afterApos) == 1 || (!isASCIIWordByte(afterApos[1]) && afterApos[1] != '-' && afterApos[1] != '_') {
			return wordEnd + aposLen + 1, true
		}
	}
	if wordEnd > wordStart && wordStart >= 0 {
		last := s[wordEnd-1]
		if (last == 's' || last == 'S') && rePossessiveTrailingSFollow.MatchString(afterApos) && !hasUnclosedSingleQuoteBefore(s, wordStart) {
			return wordEnd + aposLen, true
		}
	}
	return 0, false
}

func isENPossessiveDescriptorBoundary(tok string) bool {
	switch tok {
	case "and", "or", "nor", "but", "yet",
		"in", "on", "at", "of", "to", "for", "from", "by", "with", "without",
		"into", "onto", "over", "under", "near", "about", "as", "than", "like",
		"via", "through", "across", "between", "among", "around", "against",
		"during", "despite", "except", "excluding", "including", "regarding", "per",
		"if", "when", "whenever", "while", "whilst", "once", "after", "before",
		"until", "till", "since", "because", "although", "though", "unless",
		"whereas", "whether", "that", "which", "who", "whom", "whose", "where",
		"then", "so", "else", "otherwise", "instead", "rather",
		"is", "are", "was", "were", "be", "been", "being",
		"has", "have", "had", "do", "does", "did",
		"will", "would", "shall", "should", "can", "could", "may", "might", "must",
		"not", "never", "no", "dont", "don't", "doesn't", "didn't", "won't", "wouldn't", "can't", "cannot", "shouldn't", "mustn't",
		"the", "a", "an", "this", "these", "those", "my", "your", "his", "her", "its", "our", "their",
		"it", "there", "here", "let", "what", "how", "why", "he", "she", "we", "you", "they", "i",
		"all", "any", "some", "each", "every", "both", "either", "neither", "only", "just", "also", "now", "immediately", "first", "please", "asap",
		"keep", "keeping", "preserve", "preserving", "retain", "retaining", "leave", "leaving", "protect", "protecting",
		"delete", "remove", "destroy", "drop", "release", "terminate", "purge",
		"create", "deploy", "add", "launch", "provision", "boot", "allocate", "request", "issue",
		"update", "patch", "modify", "resize", "scale", "move", "rewire", "migrate", "attach", "detach", "connect", "disconnect", "touch":
		return true
	default:
		return false
	}
}

func lastWordStartInSpan(s string, start, end int) int {
	if end <= start || start < 0 || end > len(s) {
		return start
	}
	i := end
	for i > start && s[i-1] != ' ' && s[i-1] != '\t' {
		i--
	}
	return i
}

func trailingPossessiveOwnerEnd(s string, lastWordStart, phraseEnd int) (int, bool) {
	if end, ok := possessiveSuffixEnd(s, lastWordStart, phraseEnd); ok {
		return end, true
	}
	pos := phraseEnd
	for step := 0; step < 4 && pos < len(s); step++ {
		wsStart := pos
		for pos < len(s) && (s[pos] == ' ' || s[pos] == '\t') {
			pos++
		}
		if pos == wsStart || pos >= len(s) {
			break
		}
		if s[pos] == '(' {
			closeRel := strings.IndexByte(s[pos+1:], ')')
			if closeRel < 0 || closeRel > 40 {
				break
			}
			parenEnd := pos + 1 + closeRel + 1
			if end, ok := possessiveSuffixEnd(s, pos, parenEnd); ok {
				return end, true
			}
			pos = parenEnd
			continue
		}
		tokStart := pos
		if !isASCIIWordByte(s[pos]) {
			break
		}
		for pos < len(s) && (isASCIIWordByte(s[pos]) || s[pos] == '-' || s[pos] == '_' || s[pos] == '.') {
			pos++
		}
		for pos > tokStart && (s[pos-1] == '.' || s[pos-1] == '-' || s[pos-1] == '_') {
			pos--
		}
		if pos == tokStart {
			break
		}
		tok := strings.ToLower(s[tokStart:pos])
		if isENPossessiveDescriptorBoundary(tok) {
			break
		}
		if end, ok := possessiveSuffixEnd(s, tokStart, pos); ok {
			return end, true
		}
	}
	return 0, false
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

func hasOpenEnglishNegationScope(segment string, tctx *TenantContext) bool {
	normalized := strings.ReplaceAll(strings.TrimSpace(segment), "’", "'")
	if normalized == "" {
		return false
	}
	scan := strings.ToLower(maskNamedAndContextResourceNouns(normalized, tctx))
	if reColonProhibitionIntro.MatchString(scan) {
		return true
	}
	if loc := reENActionOrTouchVerb.FindStringIndex(scan); len(loc) == 2 {
		if hasEnglishNegationPrefix(scan[:loc[0]]) {
			return true
		}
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
	allLocs := reENActionOrTouchVerb.FindAllStringIndex(scan, -1)
	if len(allLocs) > 0 && hasEnglishProhibitionTail(scan[allLocs[len(allLocs)-1][1]:]) {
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
	if allLocs := reENActionOrTouchVerb.FindAllStringIndex(scan, -1); len(allLocs) > 0 {
		if hasEnglishNegationPrefix(scan[:allLocs[0][0]]) {
			return true
		}
		if hasEnglishProhibitionTail(scan[allLocs[len(allLocs)-1][1]:]) {
			return true
		}
	}
	if !hasExplicitActionKeywordWithContext(normalized, tctx) {
		if containsAny(scan, "hands off") ||
			containsAnyWholeWord(scan, "keep", "keeping", "preserve", "preserving", "retain", "retaining", "protect", "protecting", "leave", "leaving", "untouched", "touch", "hands") ||
			containsAny(scan, "유지", "보존", "남기", "남겨", "놔두", "그대로", "보호", "제외", "건드리지", "금지", "불가") {
			return true
		}
	}
	return false
}

func hasActionOrProtectiveCue(segment string, tctx *TenantContext) bool {
	return hasExplicitActionKeywordWithContext(segment, tctx) || isClauseNegatedOrProtective(segment, tctx)
}

func stripNegatedParentheticals(clause string, tctx *TenantContext) string {
	return strings.TrimSpace(reParenSpan.ReplaceAllStringFunc(clause, func(span string) string {
		inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(span, "("), ")"))
		if inner != "" && isClauseNegatedOrProtective(inner, tctx) {
			return " "
		}
		return span
	}))
}

func stripTrailingSubordinateNegatedOrKeep(clause string, tctx *TenantContext) string {
	cur := strings.TrimSpace(clause)
	if locs := reSubordinateENMarker.FindAllStringIndex(cur, -1); len(locs) > 0 {
		for _, loc := range locs {
			head := strings.TrimSpace(cur[:loc[0]])
			tail := strings.TrimSpace(cur[loc[0]:])
			if hasExplicitActionKeywordWithContext(head, tctx) && !isClauseNegatedOrProtective(head, tctx) && hasActionOrProtectiveCue(tail, tctx) {
				cur = head
				break
			}
		}
	}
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
	if loc := reSubordinateKOMarker.FindStringIndex(cur); len(loc) == 2 {
		head := strings.TrimSpace(cur[:loc[0]])
		if hasExplicitActionKeywordWithContext(head, tctx) && !isClauseNegatedOrProtective(head, tctx) {
			cur = head
		}
	}
	return strings.TrimSpace(cur)
}

func stripLeafTrailingSubordinate(clause string, tctx *TenantContext) string {
	cur := strings.TrimSpace(clause)
	if locs := reSubordinateENMarker.FindAllStringIndex(cur, -1); len(locs) > 0 {
		for _, loc := range locs {
			head := strings.TrimSpace(cur[:loc[0]])
			tail := strings.TrimSpace(cur[loc[0]:])
			if hasExplicitActionKeywordWithContext(head, tctx) && !isClauseNegatedOrProtective(head, tctx) && hasActionOrProtectiveCue(tail, tctx) {
				cur = head
				break
			}
		}
	}
	if loc := reSubordinateKOMarker.FindStringIndex(cur); len(loc) == 2 {
		head := strings.TrimSpace(cur[:loc[0]])
		if hasExplicitActionKeywordWithContext(head, tctx) && !isClauseNegatedOrProtective(head, tctx) {
			cur = head
		}
	}
	return strings.TrimSpace(cur)
}

func sanitizeNonRecursiveAffirmativeClause(clause string, tctx *TenantContext) (string, bool) {
	cur := stripNegatedParentheticals(clause, tctx)
	cur = stripLeafTrailingSubordinate(cur, tctx)
	if strings.TrimSpace(cur) == "" || isClauseNegatedOrProtective(cur, tctx) {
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
	if strings.TrimSpace(cur) == "" || isClauseNegatedOrProtective(cur, tctx) {
		return "", false
	}
	if stripped := stripNegatedAndKeepPhrases(cur); stripped == "" {
		return "", false
	}
	return strings.TrimSpace(cur), true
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
	cleaned := stripNegatedAndKeepPhrases(stripDestinationSubnetPhrases(stripReferenceWorkloadPhrases(scopeCleaned), tctx, extraSubnets))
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

	add := func(s, e int, targetRaw, kindRaw string, forceKind string, forceExpKind bool, forceExpWorkload bool) {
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

	for _, m := range reDelENFIPPrep.FindAllStringSubmatchIndex(cleaned, -1) {
		if possEnd, ok := trailingPossessiveOwnerEnd(cleaned, m[2], m[3]); ok {
			usedSpans = append(usedSpans, span{start: m[0], end: possEnd})
			continue
		}
		add(m[0], m[1], cleaned[m[2]:m[3]], "", KindFloatingIP, true, false)
	}
	for _, m := range reDelENFIPPoss.FindAllStringSubmatchIndex(cleaned, -1) {
		if overlaps(m[0], m[1]) {
			continue
		}
		targetStart, targetEnd := m[2], m[3]
		fromGroup2 := false
		if targetStart < 0 || targetEnd <= targetStart {
			targetStart, targetEnd = m[4], m[5]
			fromGroup2 = true
		}
		if targetStart < 0 || targetEnd <= targetStart {
			continue
		}
		if fromGroup2 && hasUnclosedSingleQuoteBefore(cleaned, targetStart) {
			continue
		}
		if possEnd, ok := trailingPossessiveOwnerEnd(cleaned, lastWordStartInSpan(cleaned, m[0], m[1]), m[1]); ok {
			usedSpans = append(usedSpans, span{start: m[0], end: possEnd})
			continue
		}
		add(m[0], m[1], cleaned[targetStart:targetEnd], "", KindFloatingIP, true, false)
	}
	for _, m := range reDelENKindObj.FindAllStringSubmatchIndex(cleaned, -1) {
		if overlaps(m[0], m[1]) {
			continue
		}
		if possEnd, ok := trailingPossessiveOwnerEnd(cleaned, m[4], m[5]); ok {
			usedSpans = append(usedSpans, span{start: m[0], end: possEnd})
			continue
		}
		add(m[0], m[1], cleaned[m[4]:m[5]], cleaned[m[2]:m[3]], "", false, false)
	}
	for _, m := range reDelENKindVrb.FindAllStringSubmatchIndex(cleaned, -1) {
		if overlaps(m[0], m[1]) {
			continue
		}
		if possEnd, ok := trailingPossessiveOwnerEnd(cleaned, m[4], m[5]); ok {
			usedSpans = append(usedSpans, span{start: m[0], end: possEnd})
			continue
		}
		add(m[0], m[1], cleaned[m[4]:m[5]], cleaned[m[2]:m[3]], "", false, false)
	}
	for _, m := range reDelENObjKind.FindAllStringSubmatchIndex(cleaned, -1) {
		if overlaps(m[0], m[1]) {
			continue
		}
		if possEnd, ok := trailingPossessiveOwnerEnd(cleaned, lastWordStartInSpan(cleaned, m[4], m[5]), m[5]); ok {
			usedSpans = append(usedSpans, span{start: m[0], end: possEnd})
			continue
		}
		add(m[0], m[1], cleaned[m[2]:m[3]], cleaned[m[4]:m[5]], "", false, false)
	}
	for _, m := range reDelENBare.FindAllStringSubmatchIndex(cleaned, -1) {
		if overlaps(m[0], m[1]) {
			continue
		}
		if possEnd, ok := trailingPossessiveOwnerEnd(cleaned, m[2], m[3]); ok {
			usedSpans = append(usedSpans, span{start: m[0], end: possEnd})
			continue
		}
		add(m[0], m[1], cleaned[m[2]:m[3]], "", "", false, false)
	}

	for _, m := range reDelKOObjKind.FindAllStringSubmatchIndex(cleaned, -1) {
		add(m[0], m[1], cleaned[m[2]:m[3]], cleaned[m[4]:m[5]], "", false, false)
	}
	for _, m := range reDelKOKindObj.FindAllStringSubmatchIndex(cleaned, -1) {
		add(m[0], m[1], cleaned[m[4]:m[5]], cleaned[m[2]:m[3]], "", false, false)
	}
	for _, m := range reDelKOBare.FindAllStringSubmatchIndex(cleaned, -1) {
		if overlaps(m[0], m[1]) {
			continue
		}
		add(m[0], m[1], cleaned[m[2]:m[3]], "", "", false, false)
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
				add(m[0], m[1], beforeDel[m[4]:m[5]], beforeDel[m[2]:m[3]], "", false, false)
			}
			for _, m := range reKOAccObjKind.FindAllStringSubmatchIndex(beforeDel, -1) {
				if isRelTail(m[1]) {
					continue
				}
				add(m[0], m[1], beforeDel[m[2]:m[3]], beforeDel[m[4]:m[5]], "", false, false)
			}
			for _, m := range reKOAccBare.FindAllStringSubmatchIndex(beforeDel, -1) {
				if overlaps(m[0], m[1]) || isRelTail(m[1]) {
					continue
				}
				add(m[0], m[1], beforeDel[m[2]:m[3]], "", "", false, false)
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

func boundDeleteMatchesCandidate(obj boundCommandObject, candidateKind string, tctx *TenantContext) bool {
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
	hasFIPCue := containsAnyWholeWord(scan, "fip", "floating-ip") || strings.Contains(scan, "floating ip") || containsAny(scan, "공인ip", "플로팅")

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
