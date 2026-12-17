package compiler

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

type boundCommandObject struct {
	Target           string
	Kind             string
	ExplicitKind     bool
	ExplicitWorkload bool
}

type protectiveTargetRef struct {
	Name         string
	Kind         string
	ExplicitKind bool
	Quoted       bool
	KindFirst    bool
	IsCreateOnly bool
}

type outerClauseRefSummary struct {
	tokens        map[string]bool
	explicitKinds map[string]bool
}

type balancedBracketSpan struct {
	start   int
	end     int
	openW   int
	closeW  int
	isParen bool
}

type clauseSepKind uint8

const (
	sepKindNone clauseSepKind = iota
	sepKindRestrictPunct
	sepKindComma
	sepKindSoftCoord
	sepKindKOHago
	sepKindInstead
	sepKindKODaesin
	sepKindHardCoord
	sepKindHardContrast
	sepKindSemicolon
	sepKindPeriod
	sepKindNewline
)

type clauseAtomClass uint8

const (
	atomClassNonCommand clauseAtomClass = iota
	atomClassIndepAction
	atomClassProtective
	atomClassVeto
)

type clauseSepSpan struct {
	start        int
	end          int
	hardStart    int
	hardEnd      int
	softStart    int
	softEnd      int
	insteadStart int
	insteadEnd   int
	kind         clauseSepKind
	hasHard      bool
	isContrast   bool
	hasSoft      bool
	isKOHago     bool
	hasInstead   bool
	hasKODaesin  bool
}

type clauseAtomInfo struct {
	start          int
	end            int
	text           string
	class          clauseAtomClass
	isNegOrProt    bool
	isOpenNeg      bool
	hasDelVerb     bool
	hasExplicitAct bool
	hasCue         bool
	leadsOrNor     bool
}

type clauseAtomStream struct {
	src            string
	atoms          []clauseAtomInfo
	seps           []clauseSepSpan
	leadingSep     clauseSepSpan
	nextSigIdx     []int
	suffixHasCue   []bool
	firstSigIsVeto bool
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

	reFloatingIPMention  = regexp.MustCompile(`(?i)\bfloating[\s\p{Zs}]+ip\b|\bfloating_ip\b|공인[\s\p{Zs}]*ip|플로팅`)
	reENActionBanNoNoun  = regexp.MustCompile(`(?i)\bno\s+(?:(?:(?:live|actual|real|prod|production|staging|direct|destructive|permanent|forced?|automatic|auto|manual|immediate|further|additional|accidental|unintended|unexpected|bulk|mass|batch|external|infra|infrastructure|cluster|node|network|server|host|database|db|resource|resources|floating[\s-]+ips?|fips?|virtual[\s-]+machines?|vms?|instances?|pods?|containers?|functions?|workloads?|subnets?|vpcs?|volumes?|disks?|pvcs?|storage)|(?:floating[\s-]+ips?|fips?|virtual[\s-]+machines?|vms?|instances?|pods?|containers?|functions?|workloads?|subnets?|vpcs?|volumes?|disks?|pvcs?|storage)\s+[a-z0-9][a-z0-9._-]*|[a-z0-9]+[-_][a-z0-9._-]*)\s+){0,3}(?:deletions?|removals?|destruction|termination|purg(?:e|es|ing)|erasure|wiping|changes?|modifications?|updates?|creations?|mutations?|writes?|destructive\s+(?:actions?|ops|operations?)|(?:delete|remove|destroy|terminate|drop|release|purge)\s+(?:allowed|permitted|authorized))\b`)
	reENActionBanPred    = regexp.MustCompile(`(?i)\b(?:deletions?|removals?|destruction|termination|purg(?:e|es|ing)|changes?|modifications?|updates?|creations?|mutations?)(?:\s+of\s+(?:(?:the|this|that|any|all|live|prod|production|staging)\s+){0,2}(?:[a-z0-9][a-z0-9._-]*\s+)?(?:floating[\s-]+ips?|fips?|virtual[\s-]+machines?|vms?|instances?|pods?|containers?|functions?|workloads?|subnets?|vpcs?|volumes?|disks?|pvcs?|storage|resources?|[a-z0-9][a-z0-9._-]*))?\s+(?:(?:is|are)\s+)?(?:(?:strictly|explicitly|currently|completely|absolutely|totally|now|here)\s+)?(?:not\s+(?:allowed|permitted|authorized)|prohibited|forbidden|disallowed)\b`)
	reENDryRunOrReadOnly = regexp.MustCompile(`(?i)\b(?:dry[\s-]+run(?:\s+only)?|simulation\s+mode|read[\s-]+only(?:\s+mode)?|preview\s+only|plan\s+only|what[\s-]+if\s+only)\b`)
	reDelENKindObj       = regexp.MustCompile(`(?i)\b(?:delete|remove|destroy|drop|release|terminate|purge)\s+(?:(?:the|this|that|my|attached|existing|old|unused|orphaned|current|target|specified)\s+)*(floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|pod|container|function|workload|subnet|vpc|volume|disk|pvc|storage)(?:\s*:\s*|\s+)(?:(?:named|called|name)\s+)?([a-z0-9][a-z0-9._-]*)\b`)
	reDelENKindVrb       = regexp.MustCompile(`(?i)\b(floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|pod|container|function|workload|subnet|vpc|volume|disk|pvc|storage)\s+(?:delete|remove|destroy|drop|release|terminate|purge)\s+(?:the\s+)?(?:(?:named|called|name)\s+)?([a-z0-9][a-z0-9._-]*)\b`)
	reDelENObjKind       = regexp.MustCompile(`(?i)\b(?:delete|remove|destroy|drop|release|terminate|purge)\s+(?:(?:the|this|that|my)\s+)?([a-z0-9][a-z0-9._-]*)\s+(floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|pod|container|function|workload|subnet|vpc|volume|disk|pvc|storage)(?:\s|$|[.,;)'"’])`)
	reDelENBare          = regexp.MustCompile(`(?i)\b(?:delete|remove|destroy|drop|release|terminate|purge)\s+(?:(?:the|this|that|my|attached|existing|old|unused|orphaned|current|target|specified)\s+)*(?:(?:named|called|name)\s+)?([a-z0-9][a-z0-9._-]*)\b`)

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

func isASCIIHorizWS(b byte) bool {
	return b == ' ' || b == '\t'
}

func isASCIIWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

func isHorizWSRune(r rune) bool {
	if r < utf8.RuneSelf {
		return r == ' ' || r == '\t'
	}
	return r != '\u0085' && r != '\u2028' && r != '\u2029' && unicode.IsSpace(r)
}

func skipHorizWS(s string, pos int) int {
	for pos < len(s) {
		b := s[pos]
		if b < utf8.RuneSelf {
			if isASCIIHorizWS(b) {
				pos++
				continue
			}
			break
		}
		r, w := utf8.DecodeRuneInString(s[pos:])
		if w < 1 || !isHorizWSRune(r) {
			break
		}
		pos += w
	}
	return pos
}

func skipUnicodeWS(s string, pos int) int {
	for pos < len(s) {
		b := s[pos]
		if b < utf8.RuneSelf {
			if unicode.IsSpace(rune(b)) {
				pos++
				continue
			}
			break
		}
		r, w := utf8.DecodeRuneInString(s[pos:])
		if w < 1 || !unicode.IsSpace(r) {
			break
		}
		pos += w
	}
	return pos
}

func isENHyphenatedPreTargetModifier(tok string) bool {
	if tok == "pre-existing" {
		return true
	}
	idx := strings.IndexByte(tok, '-')
	if idx <= 0 || idx+1 >= len(tok) {
		return false
	}
	prefix := tok[:idx]
	suffix := tok[idx+1:]
	switch prefix {
	case "newly", "recently", "previously", "already":
	default:
		return false
	}
	switch suffix {
	case "created", "deployed", "provisioned", "added", "allocated", "launched", "booted", "made":
		return true
	default:
		return false
	}
}

func isValidENTargetInnerIdent(id string) bool {
	if id == "" || !isASCIIWordByte(id[0]) || !isASCIIWordByte(id[len(id)-1]) {
		return false
	}
	for i := 0; i < len(id); i++ {
		b := id[i]
		if isASCIIWordByte(b) || b == '-' || b == '_' {
			continue
		}
		if b == '.' {
			if i+1 >= len(id) || !isASCIIWordByte(id[i+1]) {
				return false
			}
			continue
		}
		return false
	}
	return true
}

func isENPossessiveFollowByteOK(s string, after int) bool {
	if after >= len(s) {
		return true
	}
	b := s[after]
	return !isASCIIWordByte(b) && b != '-' && b != '_'
}

func consumeENPossessiveSuffix(s string, wordStart, wordEnd int, wordQuoted bool, unclosedQuote []bool) (int, bool) {
	if wordEnd > len(s) || wordEnd <= wordStart {
		return 0, false
	}
	rest := s[wordEnd:]
	if len(rest) >= 2 && rest[0] == '\'' && (rest[1] == 's' || rest[1] == 'S') {
		if isENPossessiveFollowByteOK(s, wordEnd+2) {
			return wordEnd + 2, true
		}
		return 0, false
	}
	if strings.HasPrefix(rest, "’s") || strings.HasPrefix(rest, "’S") {
		after := wordEnd + len("’s")
		if isENPossessiveFollowByteOK(s, after) {
			return after, true
		}
		return 0, false
	}
	endsWithS := s[wordEnd-1] == 's' || s[wordEnd-1] == 'S'
	if wordQuoted {
		if len(rest) >= 1 && rest[0] == '\'' && isENPossessiveFollowByteOK(s, wordEnd+1) {
			return wordEnd + 1, true
		}
		if strings.HasPrefix(rest, "’") {
			after := wordEnd + len("’")
			if isENPossessiveFollowByteOK(s, after) {
				return after, true
			}
		}
		return 0, false
	}
	if endsWithS && (wordStart >= len(unclosedQuote) || !unclosedQuote[wordStart]) {
		if len(rest) >= 1 && rest[0] == '\'' && isENPossessiveFollowByteOK(s, wordEnd+1) {
			return wordEnd + 1, true
		}
		if strings.HasPrefix(rest, "’") {
			after := wordEnd + len("’")
			if isENPossessiveFollowByteOK(s, after) {
				return after, true
			}
		}
	}
	return 0, false
}

func hasLeadingPossessiveSuffix(s string, pos int, allowBareS bool) bool {
	if pos < 0 || pos >= len(s) {
		return false
	}
	rest := s[pos:]
	if len(rest) >= 2 && rest[0] == '\'' && (rest[1] == 's' || rest[1] == 'S') && isENPossessiveFollowByteOK(s, pos+2) {
		return true
	}
	if (strings.HasPrefix(rest, "’s") || strings.HasPrefix(rest, "’S")) && isENPossessiveFollowByteOK(s, pos+len("’s")) {
		return true
	}
	if allowBareS {
		if rest[0] == '\'' && isENPossessiveFollowByteOK(s, pos+1) {
			return true
		}
		if strings.HasPrefix(rest, "’") && isENPossessiveFollowByteOK(s, pos+len("’")) {
			return true
		}
	}
	return false
}

func hasImmediatePossessiveMark(s string, wordStart, wordEnd int) bool {
	if wordEnd > len(s) || wordEnd <= wordStart {
		return false
	}
	return hasLeadingPossessiveSuffix(s, wordEnd, s[wordEnd-1] == 's' || s[wordEnd-1] == 'S')
}

func skipBalancedBracketSpan(s string, pos int) (int, bool, bool) {
	if pos < 0 || pos >= len(s) {
		return 0, false, false
	}
	openR, openW := utf8.DecodeRuneInString(s[pos:])
	var firstClose rune
	switch openR {
	case '(':
		firstClose = ')'
	case '[':
		firstClose = ']'
	case '{':
		firstClose = '}'
	case '（':
		firstClose = '）'
	default:
		return 0, false, false
	}
	var stackBuf [16]rune
	stack := stackBuf[:0]
	stack = append(stack, firstClose)
	var lastNonWSByte byte
	for i := pos + openW; i < len(s); {
		r, w := utf8.DecodeRuneInString(s[i:])
		if w < 1 {
			w = 1
		}
		switch r {
		case '(':
			stack = append(stack, ')')
			lastNonWSByte = 0
		case '[':
			stack = append(stack, ']')
			lastNonWSByte = 0
		case '{':
			stack = append(stack, '}')
			lastNonWSByte = 0
		case '（':
			stack = append(stack, '）')
			lastNonWSByte = 0
		case ')', ']', '}', '）':
			if len(stack) == 0 || stack[len(stack)-1] != r {
				return 0, false, false
			}
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				return i + w, lastNonWSByte == 's' || lastNonWSByte == 'S', true
			}
			if lastNonWSByte != 's' && lastNonWSByte != 'S' {
				lastNonWSByte = 0
			}
		default:
			if w == 1 {
				if !isASCIIWhitespace(s[i]) {
					lastNonWSByte = s[i]
				}
			} else if !unicode.IsSpace(r) {
				lastNonWSByte = 0
			}
		}
		i += w
	}
	return 0, false, false
}

type balancedSpanEntry struct {
	closeEnd   int
	innerLastS bool
	closePoss  bool
}

type balancedSpanIndex struct {
	brackets     []balancedSpanEntry
	quotes       []balancedSpanEntry
	bracketDepth []int
	quoteDepth   []int
	safeMaxOpen  []int
}

type enPossessiveCursor struct {
	root   int
	scoped map[uint64]int
}

func (c *enPossessiveCursor) get(key uint64) int {
	if key == 0 {
		return c.root
	}
	if c.scoped == nil {
		return 0
	}
	return c.scoped[key]
}

func (c *enPossessiveCursor) advance(key uint64, pos int) {
	if key == 0 {
		if pos > c.root {
			c.root = pos
		}
		return
	}
	if c.scoped == nil {
		c.scoped = make(map[uint64]int)
	}
	if pos > c.scoped[key] {
		c.scoped[key] = pos
	}
}

func (idx *balancedSpanIndex) lookupBracket(pos int) (int, bool, bool) {
	if idx == nil || pos < 0 || pos >= len(idx.brackets) {
		return 0, false, false
	}
	ent := idx.brackets[pos]
	if ent.closeEnd <= 0 {
		return 0, false, false
	}
	return ent.closeEnd, ent.innerLastS, true
}

func (idx *balancedSpanIndex) lookupQuote(pos int) (int, bool, bool) {
	if idx == nil || pos < 0 || pos >= len(idx.quotes) {
		return 0, false, false
	}
	ent := idx.quotes[pos]
	if ent.closeEnd <= 0 {
		return 0, false, false
	}
	return ent.closeEnd, ent.innerLastS, true
}

func (idx *balancedSpanIndex) isClosingBracket(pos int) bool {
	return idx != nil && pos >= 0 && pos < len(idx.brackets) && idx.brackets[pos].closeEnd < 0
}

func (idx *balancedSpanIndex) isClosingBracketForScope(pos, matchEnd int) bool {
	if idx == nil || pos < 0 || pos >= len(idx.brackets) {
		return false
	}
	c := idx.brackets[pos].closeEnd
	if c >= 0 {
		return false
	}
	openPos := -c - 1
	return openPos < matchEnd && (idx.quoteDepth == nil || idx.quoteDepth[openPos] == idx.quoteDepth[pos])
}

func (idx *balancedSpanIndex) isClosingQuote(pos int) bool {
	return idx != nil && pos >= 0 && pos < len(idx.quotes) && idx.quotes[pos].closeEnd < 0
}

func (idx *balancedSpanIndex) isClosingQuoteForScope(pos, matchEnd int) bool {
	if idx == nil || pos < 0 || pos >= len(idx.quotes) {
		return false
	}
	c := idx.quotes[pos].closeEnd
	if c >= 0 {
		return false
	}
	openPos := -c - 1
	return openPos < matchEnd &&
		(idx.bracketDepth == nil || idx.bracketDepth[openPos] == idx.bracketDepth[pos]) &&
		(idx.quoteDepth == nil || idx.quoteDepth[pos] == idx.quoteDepth[openPos]+1)
}

func (idx *balancedSpanIndex) hasCloserPoss(pos int) bool {
	if idx == nil || pos < 0 {
		return false
	}
	if pos < len(idx.brackets) {
		ent := idx.brackets[pos]
		if ent.closeEnd < 0 && ent.closePoss {
			return true
		}
	}
	if pos < len(idx.quotes) {
		ent := idx.quotes[pos]
		if ent.closeEnd < 0 && ent.closePoss {
			return true
		}
	}
	return false
}

func (idx *balancedSpanIndex) closerOpenPos(pos int) int {
	if idx == nil || pos < 0 {
		return -1
	}
	if pos < len(idx.brackets) && idx.brackets[pos].closeEnd < 0 {
		return -idx.brackets[pos].closeEnd - 1
	}
	if pos < len(idx.quotes) && idx.quotes[pos].closeEnd < 0 {
		return -idx.quotes[pos].closeEnd - 1
	}
	return -1
}

func (idx *balancedSpanIndex) scopeKey(pos int) uint64 {
	if idx == nil || pos < 0 {
		return 0
	}
	bd := 0
	if pos < len(idx.bracketDepth) {
		bd = idx.bracketDepth[pos]
	}
	qd := 0
	if pos < len(idx.quoteDepth) {
		qd = idx.quoteDepth[pos]
	}
	return (uint64(bd) << 32) | uint64(uint32(qd))
}

func buildBalancedSpanIndex(s string) *balancedSpanIndex {
	n := len(s)
	if n == 0 {
		return nil
	}
	type bracketFrame struct {
		openPos       int
		expectedClose rune
		lastNonWSByte byte
	}
	type quoteFrame struct {
		openPos       int
		lastNonWSByte byte
	}
	var bStack []bracketFrame
	openDouble := -1
	var lastDouble byte
	openBacktick := -1
	var lastBacktick byte
	openSingle := -1
	var lastSingle byte
	var curlyDouble []quoteFrame
	var curlySingle []quoteFrame

	hasApostrophe := false
	var idx *balancedSpanIndex
	ensureIdx := func() {
		if idx == nil {
			idx = &balancedSpanIndex{}
		}
	}
	ensureBrackets := func() {
		ensureIdx()
		if idx.brackets == nil {
			idx.brackets = make([]balancedSpanEntry, n)
		}
	}
	ensureQuotes := func() {
		ensureIdx()
		if idx.quotes == nil {
			idx.quotes = make([]balancedSpanEntry, n)
		}
	}

	updateOpenQuotes := func(w int, r rune, b byte, skipDouble, skipBacktick, skipSingle, skipCurlyD, skipCurlyS bool) {
		isWS := unicode.IsSpace(r)
		if isWS {
			return
		}
		updateByte := func(prev *byte) {
			if w == 1 {
				*prev = b
			} else {
				*prev = 0
			}
		}
		if openDouble >= 0 && !skipDouble {
			updateByte(&lastDouble)
		}
		if openBacktick >= 0 && !skipBacktick {
			updateByte(&lastBacktick)
		}
		if openSingle >= 0 && !skipSingle {
			updateByte(&lastSingle)
		}
		if len(curlyDouble) > 0 && !skipCurlyD {
			updateByte(&curlyDouble[len(curlyDouble)-1].lastNonWSByte)
		}
		if len(curlySingle) > 0 && !skipCurlyS {
			updateByte(&curlySingle[len(curlySingle)-1].lastNonWSByte)
		}
	}

	resetQuotes := func() {
		openDouble = -1
		lastDouble = 0
		openBacktick = -1
		lastBacktick = 0
		openSingle = -1
		lastSingle = 0
		curlyDouble = curlyDouble[:0]
		curlySingle = curlySingle[:0]
	}

	for i := 0; i < n; {
		r, w := utf8.DecodeRuneInString(s[i:])
		if w < 1 {
			w = 1
		}
		var b byte
		if w == 1 {
			b = s[i]
		}
		if r == '\'' || r == '’' {
			hasApostrophe = true
		}
		if r == '\n' || r == '\r' || r == '\u0085' || r == '\u2028' || r == '\u2029' {
			resetQuotes()
			if len(bStack) > 0 && w == 1 && !isASCIIWhitespace(b) {
				bStack[len(bStack)-1].lastNonWSByte = b
			}
			i += w
			continue
		}

		isBracket := false
		switch r {
		case '(', '[', '{', '（':
			isBracket = true
			if len(bStack) > 0 {
				bStack[len(bStack)-1].lastNonWSByte = 0
			}
			var expected rune
			switch r {
			case '(':
				expected = ')'
			case '[':
				expected = ']'
			case '{':
				expected = '}'
			case '（':
				expected = '）'
			}
			bStack = append(bStack, bracketFrame{openPos: i, expectedClose: expected})
		case ')', ']', '}', '）':
			isBracket = true
			if len(bStack) > 0 && bStack[len(bStack)-1].expectedClose == r {
				top := bStack[len(bStack)-1]
				bStack = bStack[:len(bStack)-1]
				ensureBrackets()
				innerLastS := top.lastNonWSByte == 's' || top.lastNonWSByte == 'S'
				idx.brackets[top.openPos] = balancedSpanEntry{closeEnd: i + w, innerLastS: innerLastS}
				idx.brackets[i] = balancedSpanEntry{closeEnd: -(top.openPos + 1), innerLastS: innerLastS}
				if len(bStack) > 0 {
					if innerLastS {
						bStack[len(bStack)-1].lastNonWSByte = 's'
					} else {
						bStack[len(bStack)-1].lastNonWSByte = 0
					}
				}
			} else {
				bStack = bStack[:0]
			}
		default:
			if len(bStack) > 0 {
				if w == 1 {
					if !isASCIIWhitespace(b) {
						bStack[len(bStack)-1].lastNonWSByte = b
					}
				} else if !unicode.IsSpace(r) {
					bStack[len(bStack)-1].lastNonWSByte = 0
				}
			}
		}

		skipDouble, skipBacktick, skipSingle, skipCurlyD, skipCurlyS := false, false, false, false, false
		switch r {
		case '"':
			if openDouble < 0 {
				openDouble = i
				lastDouble = 0
				skipDouble = true
			} else {
				ensureQuotes()
				innerLastS := lastDouble == 's' || lastDouble == 'S'
				idx.quotes[openDouble] = balancedSpanEntry{closeEnd: i + 1, innerLastS: innerLastS}
				idx.quotes[i] = balancedSpanEntry{closeEnd: -(openDouble + 1), innerLastS: innerLastS}
				openDouble = -1
				lastDouble = 0
				skipDouble = true
			}
		case '`':
			if openBacktick < 0 {
				openBacktick = i
				lastBacktick = 0
				skipBacktick = true
			} else {
				ensureQuotes()
				innerLastS := lastBacktick == 's' || lastBacktick == 'S'
				idx.quotes[openBacktick] = balancedSpanEntry{closeEnd: i + 1, innerLastS: innerLastS}
				idx.quotes[i] = balancedSpanEntry{closeEnd: -(openBacktick + 1), innerLastS: innerLastS}
				openBacktick = -1
				lastBacktick = 0
				skipBacktick = true
			}
		case '\'':
			internal := i > 0 && isASCIIWordByte(s[i-1]) && i+1 < n && isASCIIWordByte(s[i+1])
			if !internal {
				if openSingle < 0 {
					pluralPoss := i > 0 && (s[i-1] == 's' || s[i-1] == 'S') && (i+1 >= n || !isASCIIWordByte(s[i+1]))
					if !pluralPoss && !hasLeadingPossessiveSuffix(s, i, false) {
						openSingle = i
						lastSingle = 0
						skipSingle = true
					}
				} else if !(i+1 < n && isASCIIWordByte(s[i+1])) {
					ensureQuotes()
					innerLastS := lastSingle == 's' || lastSingle == 'S'
					idx.quotes[openSingle] = balancedSpanEntry{closeEnd: i + 1, innerLastS: innerLastS}
					idx.quotes[i] = balancedSpanEntry{closeEnd: -(openSingle + 1), innerLastS: innerLastS}
					openSingle = -1
					lastSingle = 0
					skipSingle = true
				}
			}
		case '“':
			if len(curlyDouble) > 0 {
				curlyDouble[len(curlyDouble)-1].lastNonWSByte = 0
			}
			curlyDouble = append(curlyDouble, quoteFrame{openPos: i})
			skipCurlyD = true
		case '”':
			if len(curlyDouble) > 0 {
				top := curlyDouble[len(curlyDouble)-1]
				curlyDouble = curlyDouble[:len(curlyDouble)-1]
				ensureQuotes()
				innerLastS := top.lastNonWSByte == 's' || top.lastNonWSByte == 'S'
				idx.quotes[top.openPos] = balancedSpanEntry{closeEnd: i + w, innerLastS: innerLastS}
				idx.quotes[i] = balancedSpanEntry{closeEnd: -(top.openPos + 1), innerLastS: innerLastS}
				if len(curlyDouble) > 0 {
					curlyDouble[len(curlyDouble)-1].lastNonWSByte = 0
				}
				skipCurlyD = true
			}
		case '‘':
			if len(curlySingle) > 0 {
				curlySingle[len(curlySingle)-1].lastNonWSByte = 0
			}
			curlySingle = append(curlySingle, quoteFrame{openPos: i})
			skipCurlyS = true
		case '’':
			if !(i+w < n && isASCIIWordByte(s[i+w])) && len(curlySingle) > 0 {
				top := curlySingle[len(curlySingle)-1]
				curlySingle = curlySingle[:len(curlySingle)-1]
				ensureQuotes()
				innerLastS := top.lastNonWSByte == 's' || top.lastNonWSByte == 'S'
				idx.quotes[top.openPos] = balancedSpanEntry{closeEnd: i + w, innerLastS: innerLastS}
				idx.quotes[i] = balancedSpanEntry{closeEnd: -(top.openPos + 1), innerLastS: innerLastS}
				if len(curlySingle) > 0 {
					curlySingle[len(curlySingle)-1].lastNonWSByte = 0
				}
				skipCurlyS = true
			}
		}

		if !isBracket {
			updateOpenQuotes(w, r, b, skipDouble, skipBacktick, skipSingle, skipCurlyD, skipCurlyS)
		} else {
			updateOpenQuotes(w, r, b, false, false, false, false, false)
		}
		i += w
	}

	if idx == nil {
		return nil
	}
	if hasApostrophe {
		outerCloserPoss := func(p, innerOpenPos int) bool {
			if idx.brackets != nil && p < len(idx.brackets) {
				ent := idx.brackets[p]
				if ent.closeEnd < 0 && ent.closePoss && (-ent.closeEnd-1) < innerOpenPos {
					return true
				}
			}
			if idx.quotes != nil && p < len(idx.quotes) {
				ent := idx.quotes[p]
				if ent.closeEnd < 0 && ent.closePoss && (-ent.closeEnd-1) < innerOpenPos {
					return true
				}
			}
			return false
		}
		for i := n - 1; i >= 0; i-- {
			bClose := idx.brackets != nil && idx.brackets[i].closeEnd < 0
			qClose := idx.quotes != nil && idx.quotes[i].closeEnd < 0
			if !bClose && !qClose {
				continue
			}
			_, closeW := utf8.DecodeRuneInString(s[i:])
			if closeW < 1 {
				closeW = 1
			}
			after := i + closeW
			afterWS := skipHorizWS(s, after)
			hasDirect := func(allowBare bool) bool {
				return hasLeadingPossessiveSuffix(s, after, allowBare) || (afterWS > after && hasLeadingPossessiveSuffix(s, afterWS, allowBare))
			}
			if bClose {
				openPos := -idx.brackets[i].closeEnd - 1
				if hasDirect(idx.brackets[i].innerLastS) || (afterWS < n && outerCloserPoss(afterWS, openPos)) {
					idx.brackets[i].closePoss = true
				}
			}
			if qClose {
				openPos := -idx.quotes[i].closeEnd - 1
				if hasDirect(idx.quotes[i].innerLastS) || (afterWS < n && outerCloserPoss(afterWS, openPos)) {
					idx.quotes[i].closePoss = true
				}
			}
		}
	}
	if idx.brackets != nil {
		bDiff := make([]int, n+1)
		for openPos, ent := range idx.brackets {
			if ent.closeEnd > 0 {
				bDiff[openPos+1]++
				bDiff[ent.closeEnd]--
			}
		}
		acc := 0
		for i := 0; i < n+1; i++ {
			acc += bDiff[i]
			bDiff[i] = acc
		}
		idx.bracketDepth = bDiff
	}
	if idx.quotes != nil {
		qDiff := make([]int, n+1)
		for openPos, ent := range idx.quotes {
			if ent.closeEnd > 0 {
				qDiff[openPos+1]++
				qDiff[ent.closeEnd]--
			}
		}
		acc := 0
		for i := 0; i < n+1; i++ {
			acc += qDiff[i]
			qDiff[i] = acc
		}
		idx.quoteDepth = qDiff
	}
	return idx
}

func consumeENWordOrIdent(s string, pos int) (string, string, int, int, bool) {
	start := skipHorizWS(s, pos)
	if start >= len(s) || !isASCIIWordByte(s[start]) {
		return "", "", 0, 0, false
	}
	end := start + 1
	for end < len(s) {
		b := s[end]
		if isASCIIWordByte(b) || b == '-' || b == '_' {
			end++
			continue
		}
		if b == '.' && end+1 < len(s) && isASCIIWordByte(s[end+1]) {
			end++
			continue
		}
		break
	}
	raw := s[start:end]
	return raw, strings.ToLower(raw), start, end, true
}

func consumeENTargetIdentifier(s string, pos int) (string, int, int, bool, bool, bool) {
	start := skipHorizWS(s, pos)
	if start >= len(s) {
		return "", 0, 0, false, false, false
	}
	openR, openW := utf8.DecodeRuneInString(s[start:])
	var closeR rune
	switch openR {
	case '"':
		closeR = '"'
	case '`':
		closeR = '`'
	case '\'':
		closeR = '\''
	case '“':
		closeR = '”'
	case '‘':
		closeR = '’'
	}
	if closeR != 0 {
		innerStart := start + openW
		for i := innerStart; i < len(s); {
			r, w := utf8.DecodeRuneInString(s[i:])
			if w < 1 {
				w = 1
			}
			if r == closeR {
				if closeR == '\'' && i+w < len(s) && isASCIIWordByte(s[i+w]) {
					i += w
					continue
				}
				inner := strings.ToLower(strings.TrimSpace(s[innerStart:i]))
				if !isValidENTargetInnerIdent(inner) || isDisallowedDeleteTargetToken(inner) {
					return "", 0, 0, true, true, false
				}
				return inner, start, i + w, true, false, true
			}
			i += w
		}
		return "", 0, 0, true, true, false
	}
	_, low, wStart, wEnd, ok := consumeENWordOrIdent(s, start)
	if !ok {
		return "", 0, 0, false, false, false
	}
	if isDisallowedDeleteTargetToken(low) || !isValidENTargetInnerIdent(low) {
		return "", 0, 0, false, false, false
	}
	return low, wStart, wEnd, false, false, true
}

func consumeENKindNoun(s string, pos int, unclosedQuote []bool) (string, bool, bool, int, int, bool, int, bool) {
	_, w1, w1Start, w1End, ok1 := consumeENWordOrIdent(s, pos)
	if !ok1 {
		return "", false, false, 0, 0, false, pos, false
	}
	if (w1 == "floating" || w1 == "virtual") && !hasImmediatePossessiveMark(s, w1Start, w1End) {
		_, w2, w2Start, w2End, ok2 := consumeENWordOrIdent(s, w1End)
		if ok2 && ((w1 == "floating" && w2 == "ip") || (w1 == "virtual" && w2 == "machine")) {
			kind, expKind, expWork := parseKindNoun(w1 + " " + w2)
			if possEnd, hasPoss := consumeENPossessiveSuffix(s, w2Start, w2End, false, unclosedQuote); hasPoss {
				return kind, expKind, expWork, w1Start, w2End, true, possEnd, true
			}
			return kind, expKind, expWork, w1Start, w2End, false, w2End, true
		}
	}
	kind, expKind, expWork := parseKindNoun(w1)
	if !expKind && !expWork {
		return "", false, false, 0, 0, false, pos, false
	}
	switch w1 {
	case "fip", "floating-ip", "vm", "virtual-machine", "instance", "pod", "container",
		"function", "workload", "subnet", "vpc", "volume", "disk", "pvc", "storage":
	default:
		return "", false, false, 0, 0, false, pos, false
	}
	if possEnd, hasPoss := consumeENPossessiveSuffix(s, w1Start, w1End, false, unclosedQuote); hasPoss {
		return kind, expKind, expWork, w1Start, w1End, true, possEnd, true
	}
	return kind, expKind, expWork, w1Start, w1End, false, w1End, true
}

func hasENScannerExplicitKindToken(s, targetKind string) bool {
	for pos := 0; pos < len(s); {
		pos = skipHorizWS(s, pos)
		if pos >= len(s) {
			break
		}
		if isASCIIWordByte(s[pos]) {
			boundary := pos == 0 || (!isASCIIWordByte(s[pos-1]) && s[pos-1] != '-' && s[pos-1] != '_' && !(s[pos-1] == '.' && pos >= 2 && isASCIIWordByte(s[pos-2])))
			if boundary {
				if k, ek, _, _, _, _, _, ok := consumeENKindNoun(s, pos, nil); ok && ek && k == targetKind {
					return true
				}
			}
			_, _, _, wEnd, ok := consumeENWordOrIdent(s, pos)
			if ok && wEnd > pos {
				pos = wEnd
				continue
			}
		}
		_, w := utf8.DecodeRuneInString(s[pos:])
		if w < 1 {
			w = 1
		}
		pos += w
	}
	return false
}

func consumeENNamingPrefix(s string, pos int, allowLeadingColon bool, unclosedQuote []bool) (int, bool) {
	cur := skipHorizWS(s, pos)
	consumed := false
	if allowLeadingColon && cur < len(s) && s[cur] == ':' {
		cur = skipHorizWS(s, cur+1)
		consumed = true
	}
	_, wLow, wStart, wEnd, ok := consumeENWordOrIdent(s, cur)
	if !ok {
		return cur, consumed
	}
	if hasImmediatePossessiveMark(s, wStart, wEnd) {
		return cur, consumed
	}
	if wLow == "named" || wLow == "called" {
		next := wEnd
		_, asLow, asStart, asEnd, asOK := consumeENWordOrIdent(s, next)
		if asOK && asLow == "as" && !hasImmediatePossessiveMark(s, asStart, asEnd) {
			next = asEnd
		}
		return next, true
	}
	if wLow == "name" {
		afterName := skipHorizWS(s, wEnd)
		if afterName < len(s) && (s[afterName] == ':' || s[afterName] == '=') {
			return afterName + 1, true
		}
		_, n2Low, n2Start, n2End, n2OK := consumeENWordOrIdent(s, wEnd)
		if n2OK && (n2Low == "is" || n2Low == "as") && !hasImmediatePossessiveMark(s, n2Start, n2End) {
			return n2End, true
		}
		return wEnd, true
	}
	return cur, consumed
}

func isStandaloneIPOrPrefix(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	if _, err := netip.ParsePrefix(s); err == nil {
		return true
	}
	return false
}

func parseKindNoun(raw string) (string, bool, bool) {
	trimmed := strings.TrimSpace(raw)
	norm := strings.ToLower(trimmed)
	if strings.IndexFunc(norm, unicode.IsSpace) >= 0 {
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
	return containsAny(prefix, "do not", "does not", "did not", "must not", "should not", "will not", "would not", "could not", "may not", "might not", "refrain from", "hands off", "stop from", "prevent from", "instead of", "rather than", "under no circumstances", "on no account", "in no case", "by no means", "at no time") ||
		containsAnyWholeWord(prefix, "not", "never", "neither", "nor", "don't", "doesn't", "didn't", "dont", "cannot", "can't", "cant", "mustn't", "shouldn't", "won't", "wont", "wouldn't", "couldn't", "without", "avoid", "avoiding", "refrain", "refraining", "forbid", "forbidding", "forbidden", "prohibit", "prohibiting", "prohibited", "disallow", "disallowing", "disallowed", "prevent", "preventing", "skip", "skipping", "exclude", "excluding", "except", "no", "stop", "cease")
}

func hasEnglishProhibitionTail(tail string) bool {
	return containsAny(tail, "not allowed", "not permitted", "hands off") ||
		containsAnyWholeWord(tail, "prohibited", "forbidden", "disallowed")
}

func hasUnresolvedEnglishNegation(scan string) bool {
	return containsAny(scan, "do not", "does not", "did not", "must not", "should not", "will not", "would not", "could not", "may not", "might not", "refrain from", "stop from", "prevent from", "under no circumstances", "on no account", "in no case", "by no means", "at no time") ||
		containsAnyWholeWord(scan, "don't", "doesn't", "didn't", "dont", "cannot", "can't", "cant", "mustn't", "shouldn't", "won't", "wont", "wouldn't", "couldn't", "never", "forbid", "forbidding", "prohibit", "prohibiting", "disallow", "disallowing", "refrain", "refraining", "avoid", "avoiding", "prevent", "preventing")
}

func hasExplicitENActionBanOrDryRunCue(scan string) bool {
	return reENActionBanNoNoun.MatchString(scan) ||
		reENActionBanPred.MatchString(scan) ||
		reENDryRunOrReadOnly.MatchString(scan)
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

type enActionVerbAnalysis struct {
	hasNegatedActionVerb  bool
	hasAnyActionableVerb  bool
	lastActionableVerbEnd int
	lastTopActionableEnd  int
	unconsumedNegAtEnd    bool
}

func isENActionLocalDelim(b byte) bool {
	switch b {
	case ',', ';', ':', '(', '[', '{', '"', '`', '\n', '.', '!', '?':
		return true
	default:
		return false
	}
}

func advanceENNegFlag(scan string, segStart, scannedTo, target int, curFlag bool, check func(string) bool) (int, bool) {
	if target <= scannedTo {
		return scannedTo, curFlag
	}
	if curFlag {
		return target, true
	}
	chunkStart := scannedTo - 40
	if chunkStart < segStart {
		chunkStart = segStart
	}
	for chunkStart > segStart && chunkStart < scannedTo &&
		(isIdentifierChar(scan[chunkStart-1]) || (scan[chunkStart-1] == '.' && chunkStart >= 2 && isIdentifierChar(scan[chunkStart-2]))) {
		chunkStart++
	}
	return target, check(scan[chunkStart:target])
}

func isENActionVerbNounUseSinglePass(scan string, start, end, lastDelimPos int, fields *[5]string, nFields int, localPendingNeg, clausePendingNeg bool) bool {
	word := strings.TrimSpace(scan[start:end])
	if word == "" || strings.HasSuffix(word, "ing") || strings.Contains(word, " ") {
		return false
	}
	nounHomonym := isENActionNounHomonym(word)
	if !nounHomonym && !strings.HasSuffix(word, "ed") {
		return false
	}
	if localPendingNeg {
		return false
	}
	if lastDelimPos >= 0 && scan[lastDelimPos] == ',' && clausePendingNeg {
		return false
	}
	if nFields > 0 {
		last := strings.Trim(fields[nFields-1], "'\"")
		if isENVerbAuxOrBarrier(last) || last == "to" {
			return false
		}
	}
	if nounHomonym {
		afterPos := skipHorizWS(scan, end)
		if afterPos < len(scan) && scan[afterPos] == '#' {
			return true
		}
		if afterPos == len(scan) || strings.IndexByte(",;:.)]}!?([{\"", scan[afterPos]) >= 0 {
			if nFields > 0 || isENNonCommandNounHomonym(word) {
				return true
			}
		}
	}
	if nFields == 0 {
		return false
	}
	limit := nFields
	if limit > 4 {
		limit = 4
	}
	for step := 1; step <= limit; step++ {
		idx := nFields - step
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

func analyzeENActionVerbs(scan string) enActionVerbAnalysis {
	var res enActionVerbAnalysis
	locs := reENActionOrTouchVerb.FindAllStringIndex(scan, -1)
	depths := computeDelimiterDepths(scan)

	cursor := 0
	lastDelimPos := -1
	clauseNegSegStart := 0
	clauseNegScannedTo := 0
	pendingClauseNeg := false
	localNegSegStart := 0
	localNegScannedTo := 0
	pendingLocalUnresolvedNeg := false
	verbNegSegStart := 0
	verbNegScannedTo := 0
	pendingVerbNeg := false
	seenTopVerb := false

	var toks [5][2]int
	tokCount := 0
	inTok := false
	tokStart := 0

	pushTok := func(s, e int) {
		if e <= s {
			return
		}
		if tokCount < 5 {
			toks[tokCount] = [2]int{s, e}
			tokCount++
			return
		}
		toks[0] = toks[1]
		toks[1] = toks[2]
		toks[2] = toks[3]
		toks[3] = toks[4]
		toks[4] = [2]int{s, e}
	}

	advanceCursor := func(to int) {
		for cursor < to {
			b := scan[cursor]
			if b < utf8.RuneSelf {
				if isENActionLocalDelim(b) {
					lastDelimPos = cursor
					localNegSegStart = cursor + 1
					localNegScannedTo = cursor + 1
					pendingLocalUnresolvedNeg = false
					inTok = false
					tokCount = 0
					if cursor < len(depths) && depths[cursor] == 0 &&
						(b == ';' || b == '\n' || ((b == '.' || b == '!' || b == '?') && (cursor+1 >= len(scan) || scan[cursor+1] == ' ' || scan[cursor+1] == '\t'))) {
						clauseNegSegStart = cursor + 1
						clauseNegScannedTo = cursor + 1
						pendingClauseNeg = false
					}
				} else if b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\v' || b == '\f' {
					if inTok {
						pushTok(tokStart, cursor)
						inTok = false
					}
				} else if !inTok {
					inTok = true
					tokStart = cursor
				}
				cursor++
				continue
			}
			r, w := utf8.DecodeRuneInString(scan[cursor:])
			if w < 1 {
				w = 1
			}
			if unicode.IsSpace(r) {
				if inTok {
					pushTok(tokStart, cursor)
					inTok = false
				}
			} else if !inTok {
				inTok = true
				tokStart = cursor
			}
			cursor += w
		}
	}

	for _, loc := range locs {
		advanceCursor(loc[0])
		localNegScannedTo, pendingLocalUnresolvedNeg = advanceENNegFlag(scan, localNegSegStart, localNegScannedTo, loc[0], pendingLocalUnresolvedNeg, hasUnresolvedEnglishNegation)
		if lastDelimPos >= 0 && scan[lastDelimPos] == ',' {
			clauseNegScannedTo, pendingClauseNeg = advanceENNegFlag(scan, clauseNegSegStart, clauseNegScannedTo, loc[0], pendingClauseNeg, hasEnglishNegationPrefix)
		}

		var fields [5]string
		nFields := 0
		if inTok && tokStart < loc[0] {
			if tokCount == 5 {
				for i := 0; i < 4; i++ {
					fields[i] = scan[toks[i+1][0]:toks[i+1][1]]
				}
				fields[4] = scan[tokStart:loc[0]]
				nFields = 5
			} else {
				for i := 0; i < tokCount; i++ {
					fields[i] = scan[toks[i][0]:toks[i][1]]
				}
				fields[tokCount] = scan[tokStart:loc[0]]
				nFields = tokCount + 1
			}
		} else {
			for i := 0; i < tokCount; i++ {
				fields[i] = scan[toks[i][0]:toks[i][1]]
			}
			nFields = tokCount
		}

		nounUse := isENActionVerbNounUseSinglePass(scan, loc[0], loc[1], lastDelimPos, &fields, nFields, pendingLocalUnresolvedNeg, pendingClauseNeg)
		if !nounUse {
			res.hasAnyActionableVerb = true
			res.lastActionableVerbEnd = loc[1]
			inDelim := loc[0] < len(depths) && depths[loc[0]] > 0
			if !(inDelim && seenTopVerb) && !res.hasNegatedActionVerb {
				verbNegScannedTo, pendingVerbNeg = advanceENNegFlag(scan, verbNegSegStart, verbNegScannedTo, loc[0], pendingVerbNeg, hasEnglishNegationPrefix)
				if pendingVerbNeg {
					res.hasNegatedActionVerb = true
				}
			}
			if !inDelim {
				if !isENNonCommandAuxVerb(strings.TrimSpace(scan[loc[0]:loc[1]])) {
					seenTopVerb = true
				}
				res.lastTopActionableEnd = loc[1]
				verbNegSegStart = loc[1]
				verbNegScannedTo = loc[1]
				pendingVerbNeg = false
				clauseNegSegStart = loc[1]
				clauseNegScannedTo = loc[1]
				pendingClauseNeg = false
			}
		}
		advanceCursor(loc[1])
	}

	advanceCursor(len(scan))
	_, res.unconsumedNegAtEnd = advanceENNegFlag(scan, clauseNegSegStart, clauseNegScannedTo, len(scan), pendingClauseNeg, hasEnglishNegationPrefix)
	return res
}

func hasNegatedEnglishActionVerb(scan string) bool {
	return analyzeENActionVerbs(scan).hasNegatedActionVerb
}

func hasAnyActionableENVerb(scan string) bool {
	return analyzeENActionVerbs(scan).hasAnyActionableVerb
}

func hasEnglishActionProhibitionTail(scan string) bool {
	a := analyzeENActionVerbs(scan)
	return a.hasAnyActionableVerb && hasEnglishProhibitionTail(scan[a.lastActionableVerbEnd:])
}

func hasActionableDeleteVerb(seg string, tctx *TenantContext) bool {
	scan := actionScanText(seg, tctx)
	if containsAny(scan, "삭제", "제거", "해제", "폐기") ||
		containsAnyWholeWord(scan, "delete", "remove", "destroy", "terminate", "purge") {
		return true
	}
	if containsAnyWholeWord(scan, "release", "drop") {
		norm := strings.ToLower(maskNamedAndContextResourceNouns(strings.ReplaceAll(strings.TrimSpace(seg), "’", "'"), tctx))
		return hasAnyActionableENVerb(norm)
	}
	return false
}

func hasOpenEnglishNegationLeadWithoutVerb(scan string) bool {
	if hasAnyActionableENVerb(scan) || hasExplicitENActionBanOrDryRunCue(scan) || hasEnglishProhibitionTail(scan) {
		return false
	}
	if containsAny(scan,
		"do not", "does not", "did not", "must not", "should not",
		"will not", "would not", "could not", "may not", "might not",
		"refrain from", "stop from", "prevent from",
		"under no circumstances", "on no account", "in no case", "by no means", "at no time",
	) {
		return true
	}
	return containsAnyWholeWord(scan,
		"don't", "doesn't", "didn't", "dont",
		"cannot", "can't", "cant", "mustn't", "shouldn't", "won't", "wont", "wouldn't", "couldn't",
		"never", "neither", "nor", "not",
		"forbid", "forbidding", "prohibit", "prohibiting", "disallow", "disallowing",
		"refrain", "refraining", "avoid", "avoiding", "prevent", "preventing", "without",
	)
}

func hasUnconsumedNegationBeforePos(scan string, verbStart int) bool {
	if verbStart <= 0 || verbStart > len(scan) {
		return false
	}
	return analyzeENActionVerbs(scan[:verbStart]).unconsumedNegAtEnd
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
	if hasOpenEnglishNegationLeadWithoutVerb(scan) {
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
	scan := strings.ToLower(maskNamedAndContextResourceNouns(normalized, tctx))
	if hasExplicitENActionBanOrDryRunCue(scan) {
		return true
	}
	if hasOpenEnglishNegationScope(normalized, tctx) {
		return false
	}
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
	if hasExplicitENActionBanOrDryRunCue(scan) {
		return true
	}
	enAnalysis := analyzeENActionVerbs(scan)
	if enAnalysis.hasNegatedActionVerb || (enAnalysis.hasAnyActionableVerb && hasEnglishProhibitionTail(scan[enAnalysis.lastActionableVerbEnd:])) {
		return true
	}
	if !hasExplicitActionKeywordWithContext(normalized, tctx) {
		if containsAny(scan, "hands off") ||
			containsAnyWholeWord(scan, "keep", "keeping", "preserve", "preserving", "preserved", "retain", "retaining", "retained", "protect", "protecting", "protected", "kept", "intact", "spared", "spare", "exempt", "excluded", "unchanged", "remain", "remaining", "leave", "leaving", "untouched", "touch", "hands") ||
			containsAny(scan, "유지", "보존", "남기", "남겨", "놔두", "그대로", "보호", "제외", "건드리지", "금지", "불가") {
			return true
		}
		if hasUnresolvedEnglishNegation(scan) || hasEnglishProhibitionTail(scan) || (!enAnalysis.hasAnyActionableVerb && containsAnyWholeWord(scan, "not", "neither", "nor")) {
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

func collectOuterTokensInto(outer string, tokens map[string]bool) (map[string]bool, bool) {
	hasAlpha := false
	for i := 0; i < len(outer); {
		b := outer[i]
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') {
			hasAlpha = true
			start := i
			i++
			for i < len(outer) {
				c := outer[i]
				if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
					i++
					continue
				}
				break
			}
			tok := strings.TrimRight(strings.ToLower(outer[start:i]), "._-")
			if tok != "" {
				if tokens == nil {
					tokens = make(map[string]bool)
				}
				tokens[tok] = true
			}
			continue
		}
		if b >= 0x80 {
			hasAlpha = true
		}
		_, w := utf8.DecodeRuneInString(outer[i:])
		if w < 1 {
			w = 1
		}
		i += w
	}
	return tokens, hasAlpha
}

func summarizeOuterClauseRefs(outer string, tctx *TenantContext) outerClauseRefSummary {
	tokens, hasAlpha := collectOuterTokensInto(outer, nil)
	if !hasAlpha {
		return outerClauseRefSummary{}
	}
	return outerClauseRefSummary{
		tokens:        tokens,
		explicitKinds: extractExplicitKindsInSegment(outer, tctx),
	}
}

func summarizeOuterGapsRefs(cur string, locs [][]int, tctx *TenantContext) outerClauseRefSummary {
	var b strings.Builder
	b.Grow(len(cur))
	gapStart := 0
	for _, m := range locs {
		if m[0] > gapStart {
			b.WriteString(cur[gapStart:m[0]])
			b.WriteByte(' ')
		}
		if m[1] > gapStart {
			gapStart = m[1]
		}
	}
	if gapStart < len(cur) {
		b.WriteString(cur[gapStart:])
	}
	return summarizeOuterClauseRefs(b.String(), tctx)
}

func hasDigitCompoundIdentifier(raw string) bool {
	if !strings.ContainsAny(raw, "-_.") {
		return false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] >= '0' && raw[i] <= '9' {
			return true
		}
	}
	return false
}

func isENHyphenatedNonIDAdjective(low string) bool {
	if !strings.ContainsAny(low, "-_") {
		return false
	}
	segStart := 0
	for i := 0; i <= len(low); i++ {
		if i == len(low) || low[i] == '-' || low[i] == '_' {
			part := low[segStart:i]
			switch part {
			case "above", "below", "just", "newly", "recently", "already", "previously",
				"well", "self", "non", "pre", "post", "auto", "read", "write", "high", "low",
				"brand", "so", "same", "long", "short", "full", "half", "multi", "single", "dual",
				"do", "not", "only", "mentioned", "created", "named", "called", "running", "used",
				"known", "managed", "generated", "facing", "critical", "priority", "existing",
				"attached", "connected", "mounted", "bound", "linked", "deployed", "provisioned",
				"allocated", "launched", "booted", "made", "deleted", "removed", "protected",
				"preserved", "retained", "untouched", "aforementioned":
				return true
			}
			segStart = i + 1
		}
	}
	return false
}

func hasAnyCtxResources(tctx *TenantContext) bool {
	if tctx == nil {
		return false
	}
	return len(tctx.Workloads) > 0 || len(tctx.Volumes) > 0 || len(tctx.Subnets) > 0 || len(tctx.VPCs) > 0
}

func resourceMatchesProtectiveKind(low, kind string, tctx *TenantContext) bool {
	if tctx == nil {
		return false
	}
	switch kind {
	case KindVolume:
		return findVolumeContext(tctx, low) != nil
	case KindSubnet:
		return findSubnetContext(tctx, low) != nil
	case KindVPC:
		return findVPCContext(tctx, low) != nil
	case KindVirtualMachine, KindPod:
		wl := findWorkloadContext(tctx, low)
		return wl != nil && workloadContextKind(wl) == kind
	default:
		return isContextKnownResourceName(low, tctx)
	}
}

func isAllowedProtectiveTargetID(raw string, quoted, kindFirst, isCreateOnly bool, kind string, expKind bool, tctx *TenantContext) bool {
	low := strings.ToLower(strings.TrimSpace(raw))
	if low == "" || isStopToken(low) || isSpecToken(low) || isActionWordToken(low) ||
		isDisallowedDeleteTargetToken(low) || isDisallowedCreateTargetToken(low) || isStandaloneIPOrPrefix(low) ||
		isENUnresolvedPronounWord(low) {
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
	if isCreateOnly {
		if kindFirst || expKind {
			return quoted || isContextKnownResourceName(low, tctx) || hasDigitCompoundIdentifier(low) ||
				(isCompoundIdentifier(low) && !isENHyphenatedNonIDAdjective(low))
		}
		return quoted || isContextKnownResourceName(low, tctx) || hasDigitCompoundIdentifier(low)
	}
	if hasAnyCtxResources(tctx) {
		if !kindFirst {
			if quoted {
				if expKind && kind != "" && len(matchingResourceKinds(tctx, low)) > 0 {
					return resourceMatchesProtectiveKind(low, kind, tctx)
				}
				return true
			}
			if !isContextKnownResourceName(low, tctx) {
				return false
			}
			if expKind && kind != "" {
				return resourceMatchesProtectiveKind(low, kind, tctx)
			}
			return true
		}
		return quoted || isContextKnownResourceName(low, tctx) || (hasDigitCompoundIdentifier(low) && !isENHyphenatedNonIDAdjective(low))
	}
	return quoted || (hasDigitCompoundIdentifier(low) && !isENHyphenatedNonIDAdjective(low))
}

func isENUnresolvedPronounWord(wLow string) bool {
	switch wLow {
	case "it", "its", "itself", "them", "their", "theirs", "themselves",
		"this", "that", "these", "those", "one", "ones", "same", "such",
		"above", "aforementioned", "former", "latter", "here", "there",
		"current", "target", "specified", "selected", "requested", "original":
		return true
	default:
		return false
	}
}

func hasENUnresolvedPronounWordInText(s string) bool {
	for pos := 0; pos < len(s); {
		if !isASCIIWordByte(s[pos]) {
			_, w := utf8.DecodeRuneInString(s[pos:])
			if w < 1 {
				w = 1
			}
			pos += w
			continue
		}
		_, wLow, _, wEnd, ok := consumeENWordOrIdent(s, pos)
		if !ok {
			pos++
			continue
		}
		if isENUnresolvedPronounWord(wLow) {
			return true
		}
		pos = wEnd
	}
	return false
}

func skipAnyWS(s string, pos int) int {
	return skipUnicodeWS(s, pos)
}

func consumeENExactWord(s string, pos int, want ...string) (string, int, bool) {
	_, wLow, wStart, wEnd, ok := consumeENWordOrIdent(s, skipAnyWS(s, pos))
	if !ok || hasImmediatePossessiveMark(s, wStart, wEnd) {
		return "", pos, false
	}
	for _, w := range want {
		if wLow == w {
			return wLow, wEnd, true
		}
	}
	return "", pos, false
}

func isENProtCreateActionVerb(wLow string) bool {
	switch wLow {
	case "create", "creating", "add", "adding", "deploy", "deploying",
		"launch", "launching", "provision", "provisioning", "make", "making",
		"allocate", "allocating", "request", "requesting", "issue", "issuing",
		"boot", "booting":
		return true
	default:
		return false
	}
}

func isENProtNonCreateActionVerb(wLow string) bool {
	switch wLow {
	case "delete", "deleting", "remove", "removing", "destroy", "destroying",
		"drop", "dropping", "release", "releasing", "terminate", "terminating",
		"purge", "purging", "erase", "erasing", "wipe", "wiping",
		"touch", "touching", "update", "updating", "modify", "modifying",
		"change", "changing", "resize", "resizing", "scale", "scaling",
		"move", "moving", "rewire", "rewiring", "restart", "restarting",
		"reboot", "rebooting":
		return true
	default:
		return false
	}
}

func isENProtVerbLead(wLow string) bool {
	switch wLow {
	case "keep", "keeping", "preserve", "preserving", "retain", "retaining",
		"protect", "protecting", "leave", "leaving", "exclude", "excluding",
		"except", "skip", "skipping":
		return true
	default:
		return false
	}
}

func consumeENProtActionVerb(s string, pos int) (bool, int, bool) {
	cur := skipAnyWS(s, pos)
	_, w1, w1Start, w1End, ok1 := consumeENWordOrIdent(s, cur)
	if !ok1 || hasImmediatePossessiveMark(s, w1Start, w1End) {
		return false, pos, false
	}
	if w1 == "spin" || w1 == "spinning" {
		if _, upEnd, okUp := consumeENExactWord(s, w1End, "up"); okUp {
			return true, upEnd, true
		}
		return false, pos, false
	}
	if isENProtCreateActionVerb(w1) {
		return true, w1End, true
	}
	if isENProtNonCreateActionVerb(w1) {
		return false, w1End, true
	}
	return false, pos, false
}

func consumeENProtectiveKindNoun(s string, pos int, allowPlural bool) (string, bool, bool, int, bool) {
	cur := skipAnyWS(s, pos)
	if k, ek, ew, _, _, kPoss, kAfter, kOK := consumeENKindNoun(s, cur, nil); kOK {
		if kPoss || k == KindFloatingIP {
			return "", false, false, pos, false
		}
		return k, ek, ew, kAfter, true
	}
	if !allowPlural {
		return "", false, false, pos, false
	}
	_, w1, w1Start, w1End, ok1 := consumeENWordOrIdent(s, cur)
	if !ok1 || hasImmediatePossessiveMark(s, w1Start, w1End) {
		return "", false, false, pos, false
	}
	if w1 == "virtual" {
		if _, w2End, ok2 := consumeENExactWord(s, w1End, "machines"); ok2 {
			return KindVirtualMachine, true, false, w2End, true
		}
		return "", false, false, pos, false
	}
	switch w1 {
	case "vms", "instances":
		return KindVirtualMachine, true, false, w1End, true
	case "pods", "containers", "functions":
		return KindPod, true, false, w1End, true
	case "subnets":
		return KindSubnet, true, false, w1End, true
	case "vpcs":
		return KindVPC, true, false, w1End, true
	case "volumes", "disks", "pvcs":
		return KindVolume, true, false, w1End, true
	case "workloads":
		return KindVirtualMachine, false, true, w1End, true
	default:
		return "", false, false, pos, false
	}
}

func consumeENNegAdvPhrase(s string, pos int) (int, bool) {
	if _, advEnd, okAdv := consumeENExactWord(s, pos, "ever", "also", "accidentally", "please", "again", "now"); okAdv {
		return advEnd, true
	}
	w1, w1End, ok1 := consumeENExactWord(s, pos, "for", "right", "at", "under", "on", "in", "by")
	if !ok1 {
		return pos, false
	}
	switch w1 {
	case "for":
		if _, end2, ok2 := consumeENExactWord(s, w1End, "now"); ok2 {
			return end2, true
		}
		if _, mEnd, okM := consumeENExactWord(s, w1End, "any", "no"); okM {
			if _, rEnd, okR := consumeENExactWord(s, mEnd, "reason"); okR {
				return rEnd, true
			}
		}
	case "right":
		if _, end2, ok2 := consumeENExactWord(s, w1End, "now"); ok2 {
			return end2, true
		}
	case "at":
		if _, end2, ok2 := consumeENExactWord(s, w1End, "all"); ok2 {
			return end2, true
		}
		if _, nEnd, okN := consumeENExactWord(s, w1End, "no"); okN {
			if _, tEnd, okT := consumeENExactWord(s, nEnd, "time"); okT {
				return tEnd, true
			}
		}
	case "under":
		if _, aEnd, okA := consumeENExactWord(s, w1End, "any", "no"); okA {
			if _, cEnd, okC := consumeENExactWord(s, aEnd, "circumstances"); okC {
				return cEnd, true
			}
		}
	case "on":
		if _, nEnd, okN := consumeENExactWord(s, w1End, "no"); okN {
			if _, aEnd, okA := consumeENExactWord(s, nEnd, "account"); okA {
				return aEnd, true
			}
		}
	case "in":
		if _, nEnd, okN := consumeENExactWord(s, w1End, "no", "any"); okN {
			if _, cEnd, okC := consumeENExactWord(s, nEnd, "case", "env", "environment"); okC {
				return cEnd, true
			}
		}
		if _, envEnd, okEnv := consumeENExactWord(s, w1End, "prod", "production", "staging", "stage", "dev", "development", "qa", "test", "testing", "sandbox", "canary", "dr"); okEnv {
			return envEnd, true
		}
	case "by":
		if _, nEnd, okN := consumeENExactWord(s, w1End, "no"); okN {
			if _, mEnd, okM := consumeENExactWord(s, nEnd, "means"); okM {
				return mEnd, true
			}
		}
	}
	return pos, false
}

func consumeENNegPrefix(s string, pos int) (bool, bool, int, bool) {
	cur := skipAnyWS(s, pos)
	if _, pEnd, okPlease := consumeENExactWord(s, cur, "please"); okPlease {
		cur = skipAnyWS(s, pEnd)
		if cur < len(s) && s[cur] == ',' {
			cur = skipAnyWS(s, cur+1)
		}
	}
	_, w1, w1Start, w1End, ok1 := consumeENWordOrIdent(s, cur)
	if !ok1 || hasImmediatePossessiveMark(s, w1Start, w1End) {
		return false, false, pos, false
	}
	requireVerb := true
	allowBareNot := false
	allowDirectComma := false
	next := w1End
	switch w1 {
	case "do", "does", "did", "must", "should", "will", "would", "could", "may", "might":
		if _, notEnd, okNot := consumeENExactWord(s, w1End, "not"); okNot {
			next = notEnd
		} else {
			return false, false, pos, false
		}
	case "don", "doesn", "didn", "can", "couldn", "mustn", "shouldn", "won", "wouldn":
		if w1End+2 <= len(s) && s[w1End] == '\'' && (s[w1End+1] == 't' || s[w1End+1] == 'T') && (w1End+2 == len(s) || !isASCIIWordByte(s[w1End+2])) {
			next = w1End + 2
		} else {
			return false, false, pos, false
		}
	case "don't", "doesn't", "didn't", "dont", "cannot", "can't", "cant", "mustn't", "shouldn't", "won't", "wont", "wouldn't", "couldn't",
		"never", "avoid", "avoiding", "without":
	case "neither", "nor":
		allowBareNot = true
	case "not":
		requireVerb = false
		allowBareNot = true
	case "instead", "rather":
		want := "of"
		if w1 == "rather" {
			want = "than"
		}
		if _, pEnd, okP := consumeENExactWord(s, w1End, want); okP {
			next = pEnd
		} else {
			return false, false, pos, false
		}
	case "refrain", "refraining":
		if _, fEnd, okF := consumeENExactWord(s, w1End, "from"); okF {
			next = fEnd
		} else {
			return false, false, pos, false
		}
	case "under", "on", "in", "by", "at":
		want3 := map[string]string{
			"under": "circumstances",
			"on":    "account",
			"in":    "case",
			"by":    "means",
			"at":    "time",
		}[w1]
		if _, nEnd, okN := consumeENExactWord(s, w1End, "no"); okN {
			if _, tEnd, okT := consumeENExactWord(s, nEnd, want3); okT {
				next = tEnd
				allowDirectComma = true
			} else {
				return false, false, pos, false
			}
		} else {
			return false, false, pos, false
		}
	default:
		return false, false, pos, false
	}
	if allowDirectComma {
		ws := skipAnyWS(s, next)
		if ws < len(s) && s[ws] == ',' {
			next = ws + 1
		}
	}
	for {
		cand := skipAnyWS(s, next)
		if cand < len(s) && s[cand] == ',' {
			cand = skipAnyWS(s, cand+1)
		}
		if advEnd, okAdv := consumeENNegAdvPhrase(s, cand); okAdv && advEnd > cand {
			ws := skipAnyWS(s, advEnd)
			if ws < len(s) && s[ws] == ',' {
				next = ws + 1
			} else {
				next = advEnd
			}
			continue
		}
		break
	}
	return requireVerb, allowBareNot, next, true
}

func isENSubordinateStartAt(s string, pos int) bool {
	cur := skipAnyWS(s, pos)
	_, w1, w1Start, w1End, ok1 := consumeENWordOrIdent(s, cur)
	if !ok1 || hasImmediatePossessiveMark(s, w1Start, w1End) {
		return false
	}
	switch w1 {
	case "without", "except", "excluding", "leaving", "keeping", "preserving", "retaining":
		return true
	case "instead":
		_, _, ok2 := consumeENExactWord(s, w1End, "of")
		return ok2
	case "rather":
		_, _, ok2 := consumeENExactWord(s, w1End, "than")
		return ok2
	default:
		return false
	}
}

func consumeENProhibitionTailAt(s string, pos int) (int, bool) {
	cur := skipAnyWS(s, pos)
	_, copEnd, okCop := consumeENExactWord(s, cur, "is", "are")
	if !okCop {
		return pos, false
	}
	if _, notEnd, okNot := consumeENExactWord(s, copEnd, "not"); okNot {
		if _, permEnd, okPerm := consumeENExactWord(s, notEnd, "allowed", "permitted"); okPerm {
			return permEnd, true
		}
		return pos, false
	}
	if _, pEnd, okP := consumeENExactWord(s, copEnd, "prohibited", "forbidden", "disallowed"); okP {
		return pEnd, true
	}
	return pos, false
}

func consumeENProtectiveStateTail(s string, pos int) int {
	cur := skipAnyWS(s, pos)
	if _, wEnd, ok := consumeENExactWord(s, cur, "untouched", "alone", "intact", "online", "running", "unchanged"); ok {
		return wEnd
	}
	if _, aEnd, okA := consumeENExactWord(s, cur, "as"); okA {
		if _, iEnd, okI := consumeENExactWord(s, aEnd, "is"); okI {
			return iEnd
		}
	}
	if _, iEnd, okI := consumeENExactWord(s, cur, "in"); okI {
		if _, pEnd, okP := consumeENExactWord(s, iEnd, "place"); okP {
			return pEnd
		}
	}
	return pos
}

func consumeENProtectiveItemSep(s string, pos int) (int, bool, bool) {
	cur := skipHorizWS(s, pos)
	if cur >= len(s) {
		return cur, false, false
	}
	if s[cur] == ',' || s[cur] == ';' || s[cur] == '\n' {
		breaks := s[cur] == ';' || s[cur] == '\n'
		hadNL := s[cur] == '\n'
		cur++
		for cur < len(s) {
			if s[cur] == '\n' {
				hadNL = true
				cur++
				continue
			}
			nextWS := skipAnyWS(s, cur)
			if nextWS == cur {
				break
			}
			for j := cur; j < nextWS; j++ {
				if s[j] == '\n' {
					hadNL = true
				}
			}
			cur = nextWS
		}
		if hadNL && cur+1 < len(s) && (s[cur] == '-' || s[cur] == '*') && isASCIIHorizWS(s[cur+1]) {
			cur += 2
		}
		if conj, cEnd, okC := consumeENExactWord(s, cur, "and", "or", "nor", "but"); okC {
			if conj == "but" {
				breaks = true
			}
			cur = cEnd
		}
		return cur, true, breaks
	}
	if _, cEnd, okC := consumeENExactWord(s, cur, "and", "or", "nor"); okC {
		return cEnd, true, false
	}
	if isENSubordinateStartAt(s, cur) {
		return cur, true, false
	}
	return pos, false, false
}

func isAtENProtItemBoundary(s string, pos int) bool {
	cur := skipAnyWS(s, pos)
	if cur >= len(s) {
		return true
	}
	if s[cur] == ',' || s[cur] == ';' {
		return true
	}
	if _, _, ok := consumeENExactWord(s, cur, "and", "or", "nor", "but"); ok {
		return true
	}
	if _, ok := consumeENProhibitionTailAt(s, cur); ok {
		return true
	}
	return isENSubordinateStartAt(s, cur)
}

func scanENForPronounsOrFIP(s string) bool {
	if clauseMentionsFloatingIPOrLiteralIP(s) || strings.ContainsAny(s, "()[]{}（）「」『』") {
		return true
	}
	for pos := 0; pos < len(s); {
		if !isASCIIWordByte(s[pos]) {
			_, w := utf8.DecodeRuneInString(s[pos:])
			if w < 1 {
				w = 1
			}
			pos += w
			continue
		}
		_, wLow, _, wEnd, ok := consumeENWordOrIdent(s, pos)
		if !ok {
			pos++
			continue
		}
		if isENUnresolvedPronounWord(wLow) {
			return true
		}
		pos = wEnd
	}
	return false
}

func parseResolvedENProtectiveSegment(seg string, tctx *TenantContext) ([]protectiveTargetRef, bool) {
	trimmed := strings.TrimSpace(seg)
	if trimmed == "" || scanENForPronounsOrFIP(trimmed) {
		return nil, false
	}
	s := strings.ReplaceAll(trimmed, "’", "'")
	s = strings.TrimSpace(strings.TrimRight(s, ".!?"))
	if s == "" {
		return nil, false
	}
	pos := 0
	if _, leadEnd, okLead := consumeENExactWord(s, 0, "and", "but", "while", "yet"); okLead {
		if nextWS := skipAnyWS(s, leadEnd); nextWS > leadEnd && nextWS < len(s) {
			pos = nextWS
		} else {
			return nil, false
		}
	}

	const (
		enModeNone uint8 = iota
		enModeProtect
		enModeCreate
	)
	activeMode := enModeNone
	hasNegOrProtLead := false
	inNegScope := false
	needTrailingProhib := false
	sawTrailingProhib := false
	var refs []protectiveTargetRef

	for pos < len(s) {
		if len(refs) > 0 {
			if tEnd, okTail := consumeENProhibitionTailAt(s, pos); okTail {
				pos = skipAnyWS(s, tEnd)
				sawTrailingProhib = true
				break
			}
			sepEnd, okSep, breaksNegScope := consumeENProtectiveItemSep(s, pos)
			if !okSep {
				return nil, false
			}
			if breaksNegScope {
				inNegScope = false
			}
			pos = skipAnyWS(s, sepEnd)
			if pos >= len(s) {
				return nil, false
			}
		}

		itemMode := enModeNone
		matchedLead := false
		if reqVerb, allowBareNot, afterNeg, okNeg := consumeENNegPrefix(s, pos); okNeg {
			if isCre, afterVerb, okVerb := consumeENProtActionVerb(s, afterNeg); okVerb {
				if isCre {
					itemMode = enModeCreate
				} else {
					itemMode = enModeProtect
				}
				pos = afterVerb
				matchedLead = true
				hasNegOrProtLead = true
				inNegScope = true
			} else if _, pEnd, okP := consumeENExactWord(s, afterNeg, "keep", "keeping", "preserve", "preserving", "retain", "retaining", "protect", "protecting", "leave", "leaving", "exclude", "excluding", "except", "skip", "skipping"); okP {
				itemMode = enModeProtect
				pos = pEnd
				matchedLead = true
				hasNegOrProtLead = true
				inNegScope = true
			} else if !reqVerb || (allowBareNot && hasNegOrProtLead) {
				if activeMode != enModeNone {
					itemMode = activeMode
				} else {
					itemMode = enModeProtect
				}
				pos = afterNeg
				matchedLead = true
				hasNegOrProtLead = true
				inNegScope = true
			} else {
				return nil, false
			}
		} else if _, pEnd, okProt := consumeENExactWord(s, pos, "keep", "keeping", "preserve", "preserving", "retain", "retaining", "protect", "protecting", "leave", "leaving", "exclude", "excluding", "except", "skip", "skipping"); okProt {
			itemMode = enModeProtect
			pos = pEnd
			matchedLead = true
			hasNegOrProtLead = true
			inNegScope = false
		} else if _, hEnd, okHands := consumeENExactWord(s, pos, "hands"); okHands {
			if _, offEnd, okOff := consumeENExactWord(s, hEnd, "off"); okOff {
				itemMode = enModeProtect
				pos = offEnd
				matchedLead = true
				hasNegOrProtLead = true
				inNegScope = false
			}
		}

		if !matchedLead {
			if isCre, afterVerb, okVerb := consumeENProtActionVerb(s, pos); okVerb {
				_, wLow, _, _, _ := consumeENWordOrIdent(s, skipAnyWS(s, pos))
				isGerund := strings.HasSuffix(wLow, "ing")
				if inNegScope {
					if isCre {
						itemMode = enModeCreate
					} else {
						itemMode = enModeProtect
					}
					pos = afterVerb
					matchedLead = true
				} else if isGerund {
					needTrailingProhib = true
					if isCre {
						itemMode = enModeCreate
					} else {
						itemMode = enModeProtect
					}
					pos = afterVerb
					matchedLead = true
					hasNegOrProtLead = true
				}
			}
		}

		if !matchedLead {
			if !hasNegOrProtLead || activeMode == enModeNone {
				return nil, false
			}
			itemMode = activeMode
		}
		activeMode = itemMode
		itemCreateOnly := itemMode == enModeCreate

		cur := skipAnyWS(s, pos)
		modStart := cur
		for {
			_, wMod, mStart, mEnd, okWord := consumeENWordOrIdent(s, skipAnyWS(s, cur))
			if !okWord || hasImmediatePossessiveMark(s, mStart, mEnd) {
				break
			}
			if itemCreateOnly {
				switch wMod {
				case "a", "an", "the", "any", "new", "additional", "extra":
					cur = mEnd
					continue
				}
				break
			}
			if wMod == "spun" {
				if _, upEnd, okUp := consumeENExactWord(s, mEnd, "up"); okUp {
					cur = upEnd
					continue
				}
				break
			}
			if isENHyphenatedPreTargetModifier(wMod) {
				cur = mEnd
				continue
			}
			switch wMod {
			case "the", "attached", "existing", "old", "unused", "orphaned", "new", "current",
				"newly", "recently", "previously", "already", "just",
				"created", "deployed", "provisioned", "added", "allocated", "launched", "booted", "made":
				cur = mEnd
				continue
			}
			break
		}
		consumedMod := cur != modStart

		if k, ek, _, kAfter, okK := consumeENProtectiveKindNoun(s, cur, itemCreateOnly); okK {
			if itemCreateOnly && isAtENProtItemBoundary(s, kAfter) {
				refs = append(refs, protectiveTargetRef{
					Kind:         k,
					ExplicitKind: ek,
					IsCreateOnly: true,
				})
				pos = skipAnyWS(s, kAfter)
				continue
			}
			afterPre, _ := consumeENNamingPrefix(s, kAfter, true, nil)
			id, _, idEnd, idQuoted, hardFail, okID := consumeENTargetIdentifier(s, afterPre)
			if hardFail || !okID || !isAllowedProtectiveTargetID(id, idQuoted, true, itemCreateOnly, k, ek, tctx) {
				return nil, false
			}
			nextPos := idEnd
			if !itemCreateOnly {
				nextPos = consumeENProtectiveStateTail(s, idEnd)
			}
			refs = append(refs, protectiveTargetRef{
				Name:         id,
				Kind:         k,
				ExplicitKind: ek,
				Quoted:       idQuoted,
				KindFirst:    true,
				IsCreateOnly: itemCreateOnly,
			})
			pos = skipAnyWS(s, nextPos)
			continue
		}

		if consumedMod {
			return nil, false
		}
		id, _, idEnd, idQuoted, hardFail, okID := consumeENTargetIdentifier(s, cur)
		if hardFail || !okID {
			return nil, false
		}
		var trailKind string
		var trailExpKind bool
		nextPos := idEnd
		if !hasImmediatePossessiveMark(s, cur, idEnd) {
			if tk, tek, _, tkEnd, okTK := consumeENProtectiveKindNoun(s, idEnd, false); okTK {
				trailKind = tk
				trailExpKind = tek
				nextPos = tkEnd
			}
		}
		if !isAllowedProtectiveTargetID(id, idQuoted, false, itemCreateOnly, trailKind, trailExpKind, tctx) {
			return nil, false
		}
		if !itemCreateOnly {
			nextPos = consumeENProtectiveStateTail(s, nextPos)
		}
		refs = append(refs, protectiveTargetRef{
			Name:         id,
			Kind:         trailKind,
			ExplicitKind: trailExpKind,
			Quoted:       idQuoted,
			KindFirst:    false,
			IsCreateOnly: itemCreateOnly,
		})
		pos = skipAnyWS(s, nextPos)
	}

	if pos < len(s) {
		if tEnd, okTail := consumeENProhibitionTailAt(s, pos); okTail {
			pos = skipAnyWS(s, tEnd)
			sawTrailingProhib = true
		}
	}
	if pos != len(s) || len(refs) == 0 || (needTrailingProhib && !sawTrailingProhib) {
		return nil, false
	}
	return refs, true
}

func isKOProtLeftBoundary(s string, idx int) bool {
	if idx <= 0 {
		return true
	}
	r, _ := utf8.DecodeLastRuneInString(s[:idx])
	if unicode.IsSpace(r) {
		return true
	}
	switch r {
	case '(', '[', '{', ',', ';', '"', '\'', '`', '“', '‘', '”', '’', '（', '「', '『':
		return true
	default:
		return false
	}
}

func hasKODeicticOrPronounProtectiveRef(seg string) bool {
	if containsAny(seg, "이것", "그것", "저것", "이걸", "그걸", "저걸", "이게", "그게", "저게", "이는", "그건", "이건", "해당", "위의", "위에서", "앞서", "방금", "언급한", "지정한", "선택한", "동일한 vm", "같은 vm", "본 vm", "이 대상", "그 대상", "기존 대상") {
		return true
	}
	for i := 0; i < len(seg); {
		r, w := utf8.DecodeRuneInString(seg[i:])
		if w < 1 {
			w = 1
		}
		if (r == '이' || r == '그' || r == '저' || r == '본') && isKOProtLeftBoundary(seg, i) {
			after := i + w
			if after < len(seg) && skipHorizWS(seg, after) > after {
				return true
			}
		}
		i += w
	}
	return false
}

func consumeKOPrefixToken(s string, pos int, tokens ...string) (int, bool) {
	cur := skipAnyWS(s, pos)
	for _, tok := range tokens {
		if strings.HasPrefix(s[cur:], tok) {
			return cur + len(tok), true
		}
	}
	return pos, false
}

func consumeKOProtectiveKindNoun(s string, pos int) (string, bool, bool, int, bool) {
	cur := skipAnyWS(s, pos)
	if k, ek, ew, _, _, kPoss, kAfter, kOK := consumeENKindNoun(s, cur, nil); kOK {
		if kPoss || k == KindFloatingIP {
			return "", false, false, pos, false
		}
		return k, ek, ew, kAfter, true
	}
	type koKindEntry struct {
		word string
		kind string
		exp  bool
		work bool
	}
	entries := []koKindEntry{
		{"가상머신", KindVirtualMachine, true, false},
		{"인스턴스", KindVirtualMachine, true, false},
		{"컨테이너", KindPod, true, false},
		{"워크로드", KindVirtualMachine, false, true},
		{"서브넷", KindSubnet, true, false},
		{"디스크", KindVolume, true, false},
		{"파드", KindPod, true, false},
		{"볼륨", KindVolume, true, false},
	}
	for _, e := range entries {
		if strings.HasPrefix(s[cur:], e.word) {
			return e.kind, e.exp, e.work, cur + len(e.word), true
		}
	}
	return "", false, false, pos, false
}

func consumeKOTargetIdent(s string, pos int) (string, int, bool, bool) {
	cur := skipAnyWS(s, pos)
	if cur >= len(s) {
		return "", pos, false, false
	}
	if s[cur] == '"' || s[cur] == '\'' || s[cur] == '`' || strings.HasPrefix(s[cur:], "“") || strings.HasPrefix(s[cur:], "‘") {
		id, _, endPos, quoted, hardFail, ok := consumeENTargetIdentifier(s, cur)
		if hardFail || !ok {
			return "", pos, false, false
		}
		return id, endPos, quoted, true
	}
	if !isASCIIWordByte(s[cur]) {
		return "", pos, false, false
	}
	end := cur + 1
	for end < len(s) {
		b := s[end]
		if isASCIIWordByte(b) || b == '-' || b == '_' {
			end++
			continue
		}
		if b == '.' && end+1 < len(s) && isASCIIWordByte(s[end+1]) {
			end++
			continue
		}
		break
	}
	raw := strings.TrimRight(strings.ToLower(s[cur:end]), "._-")
	if raw == "" || !isValidENTargetInnerIdent(raw) || isDisallowedDeleteTargetToken(raw) {
		return "", pos, false, false
	}
	return raw, end, false, true
}

func consumeKOCaseParticle(s string, pos int) (int, bool) {
	for _, p := range []string{"은", "는", "이", "가", "을", "를", "도", "만"} {
		if strings.HasPrefix(s[pos:], p) {
			return pos + len(p), true
		}
	}
	return pos, false
}

func consumeKOComitativeSep(s string, pos int) (int, bool) {
	for _, p := range []string{"이랑", "하고", "랑", "과", "와"} {
		if strings.HasPrefix(s[pos:], p) {
			after := pos + len(p)
			if after < len(s) && skipAnyWS(s, after) > after {
				return after, true
			}
		}
	}
	cur := skipAnyWS(s, pos)
	if cur > pos {
		for _, w := range []string{"및", "또는", "혹은"} {
			if strings.HasPrefix(s[cur:], w) {
				after := cur + len(w)
				if after < len(s) && skipAnyWS(s, after) > after {
					return after, true
				}
			}
		}
	}
	return pos, false
}

func matchKOStemEndings(tail string, stems []string, endings []string) bool {
	for _, st := range stems {
		if strings.HasPrefix(tail, st) {
			rest := tail[len(st):]
			for _, end := range endings {
				if rest == end {
					return true
				}
			}
		}
	}
	return false
}

func consumeKOClosedTrailingPredicate(s string, pos int) (isCreate bool, isProtPred bool, isActionNounOnly bool, ok bool) {
	cur := skipAnyWS(s, pos)
	hadDelListCtx := false
	for cur < len(s) {
		if next, matched := consumeKOPrefixToken(s, cur,
			"삭제 대상 중에선", "삭제 대상에서", "삭제 목록에서",
			"생성 목록에서", "목록에서", "대상에서",
			"절대로", "절대", "결코", "그대로", "이번에는", "일단", "먼저", "우선", "따로", "새로", "모두", "좀", "다", "함께",
		); matched {
			if next == len(s) || skipAnyWS(s, next) > next {
				prefix := s[cur:next]
				if prefix == "삭제 대상 중에선" || prefix == "삭제 대상에서" || prefix == "삭제 목록에서" {
					hadDelListCtx = true
				}
				cur = skipAnyWS(s, next)
				continue
			}
		}
		break
	}
	if cur >= len(s) {
		return false, false, false, false
	}
	tail := s[cur:]
	negJiEndings := []string{" 말고", " 마시고", " 않고", " 마세요", " 말아줘", " 말아", " 말며", " 않으며", " 않은 채로", " 않은 채", " 마"}
	if tail == "안 만들고" || tail == "못 만들고" || tail == "안 만드고" || tail == "만들면 안 돼" || tail == "만들면 안 됨" ||
		matchKOStemEndings(tail, []string{"만들지", "생성하지", "추가하지", "배포하지", "발급하지", "할당하지"}, negJiEndings) ||
		matchKOStemEndings(tail, []string{"생성", "추가", "배포", "발급", "할당"}, []string{"은 안 하고", " 안 하고", " 안 함", "은 금지", "은 불가", " 금지", " 불가", " 제외"}) {
		return true, true, false, true
	}
	if matchKOStemEndings(tail, []string{"유지", "보존", "보호", "제외", "배제"}, []string{"하고", "하며", "하면서", "하세요", "해줘", "해주세요", "해라", "하라", "두고", "해두고", "한 채로", "한 채", "시켜", "해", ""}) ||
		matchKOStemEndings(tail, []string{"남기", "남겨", "놔두", "놔둬", "빼"}, []string{"고", "며", "고서", "두고", "줘", "주세요", "세요", "라", ""}) ||
		matchKOStemEndings(tail, []string{"건드리지", "삭제하지", "제거하지", "해제하지", "폐기하지", "수정하지", "변경하지"}, negJiEndings) ||
		matchKOStemEndings(tail, []string{"안 삭제", "안 제거", "안 해제", "안 폐기", "안 건드리"}, []string{"하고", "고"}) ||
		matchKOStemEndings(tail, []string{"삭제", "제거", "해제", "폐기", "수정", "변경"}, []string{" 안 하고", " 안 하시고", "은 안 하고", "는 안 하고", " 금지", " 불가", "하면 안 돼", "하면 안 됨"}) ||
		tail == "두고" || tail == "금지" || tail == "불가" {
		return false, true, false, true
	}
	if hadDelListCtx {
		if matchKOStemEndings(tail, []string{"지워", "지우", "제거"}, []string{"줘", "고", "며", " 주고", "주고", "주세요", "세요", "라", "하고", "해줘", "해주세요", "해", ""}) {
			return false, true, false, true
		}
	}
	for _, an := range []string{"삭제", "제거", "해제", "폐기"} {
		if tail == an {
			return false, false, true, true
		}
	}
	return false, false, false, false
}

func parseResolvedKOProtectiveSegment(seg string, tctx *TenantContext) ([]protectiveTargetRef, bool) {
	trimmed := strings.TrimSpace(seg)
	if trimmed == "" || clauseMentionsFloatingIPOrLiteralIP(trimmed) || strings.ContainsAny(trimmed, "()[]{}（）「」『』") {
		return nil, false
	}
	s := strings.ReplaceAll(trimmed, "’", "'")
	s = strings.TrimSpace(strings.TrimRight(s, ".!?"))
	if s == "" || hasKODeicticOrPronounProtectiveRef(s) {
		return nil, false
	}
	for _, lead := range []string{"단,", "단", "다만", "대신에", "대신"} {
		if strings.HasPrefix(s, lead) {
			rest := s[len(lead):]
			if len(rest) > 0 && skipAnyWS(rest, 0) > 0 {
				s = strings.TrimSpace(rest)
				break
			}
		}
	}
	if s == "" {
		return nil, false
	}
	rawParts := strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n'
	})
	if len(rawParts) == 0 {
		return nil, false
	}
	type parsedPart struct {
		refs             []protectiveTargetRef
		isCreateOnly     bool
		hasProtPred      bool
		isActionNounOnly bool
	}
	var parsed []parsedPart
	for _, rp := range rawParts {
		part := strings.TrimSpace(rp)
		if part == "" {
			return nil, false
		}
		if len(part) >= 2 && (part[0] == '-' || part[0] == '*') && isASCIIHorizWS(part[1]) {
			part = strings.TrimSpace(part[2:])
		}
		if part == "" {
			return nil, false
		}
		cur := 0
		for {
			if next, okAdv := consumeKOPrefixToken(part, cur, "절대로", "절대", "결코", "따로", "새로", "추가로", "우선", "먼저", "일단"); okAdv {
				if next < len(part) && skipAnyWS(part, next) > next {
					cur = skipAnyWS(part, next)
					continue
				}
			}
			break
		}
		if nextPre, okPre := consumeKOPrefixToken(part, cur, "새", "추가", "별도", "신규"); okPre && nextPre < len(part) && skipAnyWS(part, nextPre) > nextPre {
			if k, ek, _, kAfter, okK := consumeKOProtectiveKindNoun(part, nextPre); okK {
				afterP, _ := consumeKOCaseParticle(part, kAfter)
				if afterP < len(part) && skipAnyWS(part, afterP) > afterP {
					isCre, hasPred, _, okPred := consumeKOClosedTrailingPredicate(part, afterP)
					if okPred && hasPred && isCre {
						parsed = append(parsed, parsedPart{
							refs:         []protectiveTargetRef{{Kind: k, ExplicitKind: ek, IsCreateOnly: true}},
							isCreateOnly: true,
							hasProtPred:  true,
						})
						continue
					}
				}
			}
		}
		if k, ek, _, kAfter, okK := consumeKOProtectiveKindNoun(part, cur); okK {
			afterP, _ := consumeKOCaseParticle(part, kAfter)
			if afterP < len(part) && skipAnyWS(part, afterP) > afterP {
				isCre, hasPred, _, okPred := consumeKOClosedTrailingPredicate(part, afterP)
				if okPred && hasPred && isCre {
					parsed = append(parsed, parsedPart{
						refs:         []protectiveTargetRef{{Kind: k, ExplicitKind: ek, IsCreateOnly: true}},
						isCreateOnly: true,
						hasProtPred:  true,
					})
					continue
				}
			}
		}

		var partRefs []protectiveTargetRef
		objCur := cur
		for {
			modCur := objCur
			if nextMod, okMod := consumeKOPrefixToken(part, modCur, "새", "기존", "첨부된", "연결된"); okMod && nextMod < len(part) && skipAnyWS(part, nextMod) > nextMod {
				modCur = skipAnyWS(part, nextMod)
			}
			var ref protectiveTargetRef
			if k, ek, _, kAfter, okK := consumeKOProtectiveKindNoun(part, modCur); okK && kAfter < len(part) && skipAnyWS(part, kAfter) > kAfter {
				id, idEnd, quoted, okID := consumeKOTargetIdent(part, kAfter)
				if !okID {
					return nil, false
				}
				ref = protectiveTargetRef{Name: id, Kind: k, ExplicitKind: ek, Quoted: quoted, KindFirst: true}
				objCur = idEnd
			} else {
				if modCur != objCur {
					return nil, false
				}
				id, idEnd, quoted, okID := consumeKOTargetIdent(part, modCur)
				if !okID {
					return nil, false
				}
				ref = protectiveTargetRef{Name: id, Quoted: quoted, KindFirst: false}
				objCur = idEnd
				wsAfter := skipAnyWS(part, objCur)
				if k, ek, _, kAfter, okK := consumeKOProtectiveKindNoun(part, wsAfter); okK {
					ref.Kind = k
					ref.ExplicitKind = ek
					objCur = kAfter
				}
			}
			partRefs = append(partRefs, ref)
			if sepEnd, okSep := consumeKOComitativeSep(part, objCur); okSep {
				objCur = skipAnyWS(part, sepEnd)
				if objCur >= len(part) {
					return nil, false
				}
				continue
			}
			afterP, _ := consumeKOCaseParticle(part, objCur)
			objCur = afterP
			if sepEnd, okSep := consumeKOComitativeSep(part, objCur); okSep {
				objCur = skipAnyWS(part, sepEnd)
				if objCur >= len(part) {
					return nil, false
				}
				continue
			}
			break
		}
		if objCur >= len(part) || skipAnyWS(part, objCur) == objCur {
			return nil, false
		}
		isCre, hasPred, isNounOnly, okPred := consumeKOClosedTrailingPredicate(part, objCur)
		if !okPred {
			return nil, false
		}
		parsed = append(parsed, parsedPart{
			refs:             partRefs,
			isCreateOnly:     isCre,
			hasProtPred:      hasPred,
			isActionNounOnly: isNounOnly,
		})
	}
	if len(parsed) == 0 || !parsed[len(parsed)-1].hasProtPred {
		return nil, false
	}
	lastIsCreate := parsed[len(parsed)-1].isCreateOnly
	var out []protectiveTargetRef
	for _, pp := range parsed {
		createOnly := pp.isCreateOnly
		if pp.isActionNounOnly {
			createOnly = lastIsCreate
		}
		for _, r := range pp.refs {
			if r.Name == "" {
				if !createOnly {
					return nil, false
				}
			} else if !isAllowedProtectiveTargetID(r.Name, r.Quoted, r.KindFirst, createOnly, r.Kind, r.ExplicitKind, tctx) {
				return nil, false
			}
			r.IsCreateOnly = createOnly
			out = append(out, r)
		}
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}

func protectiveTargetMatchesOuter(ref protectiveTargetRef, outer outerClauseRefSummary, tctx *TenantContext) bool {
	if ref.Name == "" {
		return ref.IsCreateOnly
	}
	if len(outer.tokens) == 0 {
		return false
	}
	matchedOuter := outer.tokens[ref.Name]
	if !matchedOuter && tctx != nil {
		switch {
		case ref.ExplicitKind && ref.Kind == KindVolume:
			if vol := findVolumeContext(tctx, ref.Name); vol != nil {
				matchedOuter = outer.tokens[strings.ToLower(strings.TrimSpace(vol.ID))] || outer.tokens[strings.ToLower(strings.TrimSpace(vol.Name))]
			}
		case ref.ExplicitKind && ref.Kind == KindSubnet:
			if sub := findSubnetContext(tctx, ref.Name); sub != nil {
				matchedOuter = outer.tokens[strings.ToLower(strings.TrimSpace(sub.ID))] || outer.tokens[strings.ToLower(strings.TrimSpace(sub.Name))]
			}
		case ref.ExplicitKind && ref.Kind == KindVPC:
			if vpc := findVPCContext(tctx, ref.Name); vpc != nil {
				matchedOuter = outer.tokens[strings.ToLower(strings.TrimSpace(vpc.ID))] || outer.tokens[strings.ToLower(strings.TrimSpace(vpc.Name))]
			}
		case ref.ExplicitKind && (ref.Kind == KindVirtualMachine || ref.Kind == KindPod):
			if wl := findWorkloadContext(tctx, ref.Name); wl != nil {
				matchedOuter = outer.tokens[strings.ToLower(strings.TrimSpace(wl.ID))] || outer.tokens[strings.ToLower(strings.TrimSpace(wl.Name))]
			}
		default:
			if wl := findWorkloadContext(tctx, ref.Name); wl != nil {
				matchedOuter = matchedOuter || outer.tokens[strings.ToLower(strings.TrimSpace(wl.ID))] || outer.tokens[strings.ToLower(strings.TrimSpace(wl.Name))]
			}
			if vol := findVolumeContext(tctx, ref.Name); vol != nil {
				matchedOuter = matchedOuter || outer.tokens[strings.ToLower(strings.TrimSpace(vol.ID))] || outer.tokens[strings.ToLower(strings.TrimSpace(vol.Name))]
			}
			if sub := findSubnetContext(tctx, ref.Name); sub != nil {
				matchedOuter = matchedOuter || outer.tokens[strings.ToLower(strings.TrimSpace(sub.ID))] || outer.tokens[strings.ToLower(strings.TrimSpace(sub.Name))]
			}
			if vpc := findVPCContext(tctx, ref.Name); vpc != nil {
				matchedOuter = matchedOuter || outer.tokens[strings.ToLower(strings.TrimSpace(vpc.ID))] || outer.tokens[strings.ToLower(strings.TrimSpace(vpc.Name))]
			}
		}
	}
	if !matchedOuter {
		return false
	}
	if ref.ExplicitKind && len(outer.explicitKinds) > 0 && !outer.explicitKinds[ref.Kind] {
		return false
	}
	return true
}

func isProtectiveTargetsIndependent(refs []protectiveTargetRef, outer outerClauseRefSummary, tctx *TenantContext) bool {
	if len(refs) == 0 {
		return false
	}
	for _, ref := range refs {
		if ref.Name == "" {
			if !ref.IsCreateOnly {
				return false
			}
			continue
		}
		if protectiveTargetMatchesOuter(ref, outer, tctx) {
			return false
		}
	}
	return true
}

func isIndependentResolvedProtectiveSegment(seg string, outer outerClauseRefSummary, tctx *TenantContext) bool {
	if refs, ok := parseResolvedENProtectiveSegment(seg, tctx); ok {
		return isProtectiveTargetsIndependent(refs, outer, tctx)
	}
	if refs, ok := parseResolvedKOProtectiveSegment(seg, tctx); ok {
		return isProtectiveTargetsIndependent(refs, outer, tctx)
	}
	return false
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
				outerSummary := summarizeOuterClauseRefs(outerStr, tctx)
				for k := gStart; k < gEnd; k++ {
					inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(clause[negSpans[k].start:negSpans[k].end], "("), ")"))
					if isIndependentResolvedProtectiveSegment(inner, outerSummary, tctx) {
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
			if !isIndependentResolvedProtectiveSegment(tail, summarizeOuterClauseRefs(head, tctx), tctx) {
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
		hasExplicitActionKeywordWithContext(head, tctx) && !isClauseNegatedOrProtective(head, tctx) &&
		isIndependentResolvedProtectiveSegment(tail, summarizeOuterClauseRefs(head, tctx), tctx) {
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
					!hasSubjectlessSameActionRefusalConflict(tail, head, tctx) &&
					isIndependentResolvedProtectiveSegment(tail, summarizeOuterClauseRefs(head, tctx), tctx) {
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

func isKOExclusiveRightBoundary(s string, pos int) bool {
	if pos >= len(s) {
		return true
	}
	r, _ := utf8.DecodeRuneInString(s[pos:])
	if unicode.IsSpace(r) {
		return true
	}
	switch r {
	case '.', ',', ';', '!', '?', ')', ']', '}', '）', '」', '』', '\'', '"', '`', '”', '’', ':', '/', '-':
		return true
	default:
		return false
	}
}

func isKOExclusiveHostChar(r rune) bool {
	if r < utf8.RuneSelf {
		b := byte(r)
		return isASCIIWordByte(b) || b == '.' || b == '-' || b == '_' || b == '"' || b == '\'' || b == '`'
	}
	if r >= 0xAC00 && r <= 0xD7A3 {
		return true
	}
	return r == '”' || r == '’'
}

func isKOVerbContrastiveJiman(s string, manPos int, suffix string) bool {
	if suffix != "" && suffix != "요" {
		return false
	}
	prevR, prevW := utf8.DecodeLastRuneInString(s[:manPos])
	if prevR != '지' {
		return false
	}
	stemPos := manPos - prevW
	if stemPos <= 0 {
		return false
	}
	stemR, _ := utf8.DecodeLastRuneInString(s[:stemPos])
	switch stemR {
	case '하', '않', '니', '있', '없', '렇', '되', '말':
		return true
	default:
		return false
	}
}

func isKORestrictionVerbalContinuation(s string, pos int) bool {
	if isKOExclusiveRightBoundary(s, pos) {
		return true
	}
	for _, lead := range []string{"하", "해", "한", "되", "된", "시", "지"} {
		if strings.HasPrefix(s[pos:], lead) {
			return true
		}
	}
	return false
}

func hasKOExclusiveRestriction(s string) bool {
	manSuffixes := []string{
		"을요", "을", "이요", "이", "은요", "은",
		"으로써", "으로도", "으로는", "으로요", "으로",
		"이라도요", "이라도", "이나요", "이나",
		"에도", "에는", "에요", "에", "의", "도요", "도", "요",
		"이에요", "예요", "입니다", "이다", "이야", "이지요", "이죠", "이지",
		"이니까", "이라서", "이라", "이면", "이고", "인데도", "인데요", "인데", "인", "일", "임", "",
	}
	ppunSuffixes := []string{
		"요", "임", "이다", "이야", "이에요", "입니다",
		"이죠", "이지요", "이지", "이니까", "이라서", "이라", "이면", "이고",
		"인데도", "인데요", "인데", "인", "일", "",
	}
	for i := 0; i < len(s); {
		r, w := utf8.DecodeRuneInString(s[i:])
		if w < 1 {
			w = 1
		}
		if r == '만' && i > 0 {
			prevR, prevW := utf8.DecodeLastRuneInString(s[:i])
			isDaman := prevR == '다' && isKOProtLeftBoundary(s, i-prevW)
			if isKOExclusiveHostChar(prevR) && !isDaman {
				rest := s[i+w:]
				for _, suf := range manSuffixes {
					if strings.HasPrefix(rest, suf) && isKOExclusiveRightBoundary(s, i+w+len(suf)) {
						if !isKOVerbContrastiveJiman(s, i, suf) {
							return true
						}
					}
				}
			}
		} else if r == '뿐' && i > 0 {
			prevR, _ := utf8.DecodeLastRuneInString(s[:i])
			rest := s[i+w:]
			if (isKOExclusiveHostChar(prevR) || unicode.IsSpace(prevR)) &&
				!strings.HasPrefix(rest, "만 아니라") && !strings.HasPrefix(rest, "만아니라") {
				for _, suf := range ppunSuffixes {
					if strings.HasPrefix(rest, suf) && isKOExclusiveRightBoundary(s, i+w+len(suf)) {
						return true
					}
				}
			}
		} else if isKOProtLeftBoundary(s, i) {
			for _, tok := range []string{"단독으로", "단독", "오직", "오로지", "단지"} {
				if strings.HasPrefix(s[i:], tok) && isKOExclusiveRightBoundary(s, i+len(tok)) {
					return true
				}
			}
			for _, tok := range []string{"한정", "국한"} {
				if strings.HasPrefix(s[i:], tok) && isKORestrictionVerbalContinuation(s, i+len(tok)) {
					return true
				}
			}
		} else if r == '에' && i > 0 {
			prevR, _ := utf8.DecodeLastRuneInString(s[:i])
			if isKOExclusiveHostChar(prevR) {
				for _, tok := range []string{"에 한해서", "에 한하여", "에 한하는", "에 한하고", "에 한하면", "에 한해"} {
					if strings.HasPrefix(s[i:], tok) && isKOExclusiveRightBoundary(s, i+len(tok)) {
						return true
					}
				}
			}
		}
		i += w
	}
	return false
}

func hasENExclusiveJust(low string) bool {
	for pos := 0; pos < len(low); {
		if !isASCIIWordByte(low[pos]) {
			pos++
			continue
		}
		_, wLow, _, wEnd, ok := consumeENWordOrIdent(low, pos)
		if !ok {
			pos++
			continue
		}
		if wLow == "just" {
			if wEnd >= len(low) || (low[wEnd] != '-' && low[wEnd] != '_') {
				_, nextLow, _, _, nextOK := consumeENWordOrIdent(low, wEnd)
				if !nextOK {
					return true
				}
				switch nextLow {
				case "created", "deployed", "provisioned", "added", "allocated", "launched", "booted", "made", "spun":
				default:
					return true
				}
			}
		}
		pos = wEnd
	}
	return false
}

func hasExclusiveRestrictionCue(s string) bool {
	low := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(s, "’", "'")))
	if low == "" {
		return false
	}
	return containsAnyWholeWord(low, "only", "solely", "merely", "exclusively") ||
		hasENExclusiveJust(low) ||
		hasKOExclusiveRestriction(s)
}

func hasRedirectOrContrastiveCue(s string) bool {
	low := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(s, "’", "'")))
	if low == "" {
		return false
	}
	if containsAnyWholeWord(low, "instead", "rather", "except", "excluding") ||
		containsAny(low, "instead of", "rather than", "other than") {
		return true
	}
	return containsAny(s, "대신", "말고", "빼고", "제외", "아니라", "아닌")
}

func hasKOContrastiveActionRedirect(inner string, tctx *TenantContext) bool {
	return hasExplicitActionKeywordWithContext(inner, tctx) &&
		containsAny(inner, "대신", "말고", "빼고", "제외", "아니라", "아닌")
}

func isBracketSpecKeyValue(inner string) bool {
	trimmed := strings.TrimSpace(inner)
	if trimmed == "" {
		return false
	}
	isSingleSpecVal := func(val string) bool {
		val = strings.TrimSpace(val)
		if val == "" {
			return false
		}
		if len(val) >= 2 {
			first := val[0]
			last := val[len(val)-1]
			if (first == '"' && last == '"') || (first == '\'' && last == '\'') || (first == '`' && last == '`') {
				return !strings.ContainsAny(val[1:len(val)-1], "\n\r")
			}
			if (strings.HasPrefix(val, "“") && strings.HasSuffix(val, "”")) ||
				(strings.HasPrefix(val, "‘") && strings.HasSuffix(val, "’")) {
				return !strings.ContainsAny(val, "\n\r")
			}
		}
		for i := 0; i < len(val); {
			r, w := utf8.DecodeRuneInString(val[i:])
			if w < 1 {
				w = 1
			}
			if unicode.IsSpace(r) {
				return false
			}
			i += w
		}
		return true
	}
	low := strings.ToLower(trimmed)
	for _, lead := range []string{"named ", "called ", "named\t", "called\t"} {
		if strings.HasPrefix(low, lead) {
			return isSingleSpecVal(trimmed[len(lead):])
		}
	}
	sepIdx := strings.IndexAny(trimmed, "=:")
	if sepIdx <= 0 || sepIdx+1 >= len(trimmed) {
		return false
	}
	key := strings.ToLower(strings.TrimSpace(trimmed[:sepIdx]))
	if !isColonKeyOrNamingWord(key) {
		return false
	}
	return isSingleSpecVal(trimmed[sepIdx+1:])
}

func hasBracketedRestrictionOrHyphenatedProhibition(inner string, tctx *TenantContext) bool {
	if hasExclusiveRestrictionCue(inner) {
		return true
	}
	low := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(inner, "’", "'")))
	if low == "" || isBracketSpecKeyValue(low) {
		return false
	}
	if containsAnyWholeWord(low, "except", "excluding", "instead", "rather") ||
		containsAny(low, "instead of", "rather than", "other than") {
		return true
	}
	if strings.ContainsAny(low, "-_") {
		dehyphen := strings.NewReplacer("-", " ", "_", " ").Replace(low)
		if hasExclusiveRestrictionCue(dehyphen) ||
			hasExplicitENActionBanOrDryRunCue(dehyphen) ||
			isClauseNegatedOrProtective(dehyphen, tctx) {
			return true
		}
	}
	return false
}

func hasBracketedActionableCommand(inner string, outerIsDelete bool, tctx *TenantContext) bool {
	if hasActionableDeleteVerb(inner, tctx) {
		return true
	}
	low := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(inner, "’", "'")))
	if containsAnyWholeWord(low, "deleting", "removing", "destroying", "terminating", "purging", "erase", "erasing", "wipe", "wiping") ||
		containsAny(inner, "지우", "지워", "없애", "날리") {
		return true
	}
	return outerIsDelete && hasAffirmativeOuterAction(inner, tctx)
}

func hasENDependentPossessiveOrPronoun(s string) bool {
	for pos := 0; pos < len(s); {
		if !isASCIIWordByte(s[pos]) {
			_, w := utf8.DecodeRuneInString(s[pos:])
			if w < 1 {
				w = 1
			}
			pos += w
			continue
		}
		_, wLow, _, wEnd, ok := consumeENWordOrIdent(s, pos)
		if !ok {
			pos++
			continue
		}
		switch wLow {
		case "it", "its", "itself", "them", "their", "theirs", "themselves":
			return true
		}
		pos = wEnd
	}
	return false
}

func extractMaximalBalancedBracketSpans(clause string) []balancedBracketSpan {
	type stackEntry struct {
		start   int
		openW   int
		closeR  rune
		kindIdx int
		isParen bool
	}
	var stack []stackEntry
	var openCounts [4]int
	var out []balancedBracketSpan
	for i := 0; i < len(clause); {
		r, w := utf8.DecodeRuneInString(clause[i:])
		if w < 1 {
			w = 1
		}
		switch r {
		case '(':
			openCounts[0]++
			stack = append(stack, stackEntry{start: i, openW: w, closeR: ')', kindIdx: 0, isParen: true})
		case '（':
			openCounts[1]++
			stack = append(stack, stackEntry{start: i, openW: w, closeR: '）', kindIdx: 1, isParen: true})
		case '[':
			openCounts[2]++
			stack = append(stack, stackEntry{start: i, openW: w, closeR: ']', kindIdx: 2, isParen: false})
		case '{':
			openCounts[3]++
			stack = append(stack, stackEntry{start: i, openW: w, closeR: '}', kindIdx: 3, isParen: false})
		case ')', '）', ']', '}':
			closeIdx := 0
			switch r {
			case '）':
				closeIdx = 1
			case ']':
				closeIdx = 2
			case '}':
				closeIdx = 3
			}
			if openCounts[closeIdx] == 0 {
				i += w
				continue
			}
			for len(stack) > 0 {
				top := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				openCounts[top.kindIdx]--
				if top.closeR == r {
					for len(out) > 0 && out[len(out)-1].start >= top.start {
						out = out[:len(out)-1]
					}
					out = append(out, balancedBracketSpan{
						start:   top.start,
						end:     i + w,
						openW:   top.openW,
						closeW:  w,
						isParen: top.isParen,
					})
					break
				}
			}
		}
		i += w
	}
	return out
}

func isSameTargetBracketedCommandEcho(inner string, outer outerClauseRefSummary) bool {
	if len(outer.tokens) == 0 || inner == "" {
		return false
	}
	sawToken := false
	for i := 0; i < len(inner); {
		b := inner[i]
		if b >= utf8.RuneSelf {
			return false
		}
		if isASCIIWhitespace(b) || b == '(' || b == ')' {
			i++
			continue
		}
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') {
			start := i
			i++
			for i < len(inner) {
				c := inner[i]
				if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
					i++
					continue
				}
				break
			}
			tok := strings.TrimRight(strings.ToLower(inner[start:i]), "._-")
			if tok == "" || !outer.tokens[tok] {
				return false
			}
			sawToken = true
			continue
		}
		return false
	}
	return sawToken
}

func hasPreservedProtectiveParenthetical(clause string, tctx *TenantContext) bool {
	cur := strings.TrimSpace(clause)
	for cur != "" {
		if !strings.ContainsAny(cur, "()[]{}（）") {
			return false
		}
		spans := extractMaximalBalancedBracketSpans(cur)
		if len(spans) == 0 {
			return false
		}
		var outerB strings.Builder
		outerB.Grow(len(cur))
		last := 0
		for _, sp := range spans {
			if sp.start > last {
				outerB.WriteString(cur[last:sp.start])
				outerB.WriteByte(' ')
			}
			last = sp.end
		}
		if last < len(cur) {
			outerB.WriteString(cur[last:])
		}
		outerStr := outerB.String()
		outerIsDelete := hasActionableDeleteVerb(outerStr, tctx)
		outerHasAff := hasAffirmativeOuterAction(outerStr, tctx)
		if !outerHasAff && len(spans) == 1 && spans[0].isParen && strings.TrimSpace(outerStr) == "" {
			inner := strings.TrimSpace(cur[spans[0].start+spans[0].openW : spans[0].end-spans[0].closeW])
			if inner == "" || isStandaloneIPOrPrefix(inner) {
				return false
			}
			if hasExclusiveRestrictionCue(inner) || isClauseNegatedOrProtective(inner, tctx) || hasRedirectOrContrastiveCue(inner) {
				return true
			}
			cur = inner
			continue
		}
		clauseHasFIP := clauseMentionsFloatingIPOrLiteralIP(cur)
		var outerSummary outerClauseRefSummary
		summaryBuilt := false
		getOuterSummary := func() outerClauseRefSummary {
			if !summaryBuilt {
				outerSummary = summarizeOuterClauseRefs(outerStr, tctx)
				summaryBuilt = true
			}
			return outerSummary
		}

		for _, sp := range spans {
			rawInner := strings.TrimSpace(cur[sp.start+sp.openW : sp.end-sp.closeW])
			if rawInner == "" || isStandaloneIPOrPrefix(rawInner) {
				continue
			}
			maskedInner := strings.TrimSpace(maskExplicitWorkloadImages(rawInner))
			if maskedInner == "" || isBracketSpecKeyValue(maskedInner) {
				continue
			}
			if hasExclusiveRestrictionCue(maskedInner) {
				return true
			}
			isNegOrProt := isClauseNegatedOrProtective(maskedInner, tctx)
			if !sp.isParen && isNegOrProt {
				if !clauseHasFIP && outerHasAff && isIndependentResolvedProtectiveSegment(maskedInner, getOuterSummary(), tctx) {
					continue
				}
				return true
			}
			if isNegOrProt ||
				hasBracketedRestrictionOrHyphenatedProhibition(maskedInner, tctx) ||
				hasRedirectOrContrastiveCue(maskedInner) {
				return true
			}
			if outerHasAff && hasBracketedActionableCommand(maskedInner, outerIsDelete, tctx) {
				if !(outerIsDelete && sp.isParen && isSameTargetBracketedCommandEcho(maskedInner, getOuterSummary())) {
					return true
				}
			}
			if !outerHasAff && sp.isParen && strings.ContainsAny(rawInner, "()[]{}（）") && hasPreservedProtectiveParenthetical(rawInner, tctx) {
				return true
			}
			if outerIsDelete && (hasENDependentPossessiveOrPronoun(maskedInner) || hasKODeicticOrPronounProtectiveRef(maskedInner)) {
				return true
			}
		}
		return false
	}
	return false
}

func stripAllBalancedBrackets(s string) string {
	if !strings.ContainsAny(s, "()[]{}（）") {
		return s
	}
	spans := extractMaximalBalancedBracketSpans(s)
	if len(spans) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	last := 0
	for _, sp := range spans {
		if sp.start > last {
			b.WriteString(s[last:sp.start])
		}
		b.WriteByte(' ')
		last = sp.end
	}
	if last < len(s) {
		b.WriteString(s[last:])
	}
	return strings.TrimSpace(b.String())
}

func isENCommonAdverbToken(tok string) bool {
	switch tok {
	case "please", "now", "immediately", "permanently", "completely", "fully",
		"also", "too", "first", "next", "again", "quickly", "safely", "cleanly",
		"properly", "directly", "only", "just", "solely", "merely", "exclusively",
		"actually", "really", "basically", "simply", "instead", "rather":
		return true
	default:
		return false
	}
}

func hasExplicitDeleteTargetIdent(seg string, tctx *TenantContext) bool {
	for pos := 0; pos < len(seg); {
		b := seg[pos]
		if b == '"' || b == '\'' || b == '`' || strings.HasPrefix(seg[pos:], "“") || strings.HasPrefix(seg[pos:], "‘") {
			id, _, endPos, _, hardFail, ok := consumeENTargetIdentifier(seg, pos)
			if ok && !hardFail && !isDisallowedDeleteTargetToken(id) {
				return true
			}
			if endPos > pos {
				pos = endPos
				continue
			}
			_, w := utf8.DecodeRuneInString(seg[pos:])
			if w < 1 {
				w = 1
			}
			pos += w
			continue
		}
		if isASCIIWordByte(b) {
			_, wLow, _, wEnd, ok := consumeENWordOrIdent(seg, pos)
			if ok {
				if !isDisallowedDeleteTargetToken(wLow) &&
					!isActionWordToken(wLow) &&
					!isENVerbAuxOrBarrier(wLow) &&
					!isENUnresolvedPronounWord(wLow) &&
					!isENPossessiveNPBarrier(wLow) &&
					!isENCommonAdverbToken(wLow) {
					if isCompoundIdentifier(wLow) {
						return true
					}
					if tctx == nil || isContextKnownResourceName(wLow, tctx) ||
						(len(tctx.Workloads) == 0 && len(tctx.Volumes) == 0 && len(tctx.Subnets) == 0 && len(tctx.VPCs) == 0) {
						return true
					}
				}
				pos = wEnd
				continue
			}
		}
		_, w := utf8.DecodeRuneInString(seg[pos:])
		if w < 1 {
			w = 1
		}
		pos += w
	}
	return false
}

func isColonKeyOrNamingWord(low string) bool {
	switch low {
	case "name", "named", "called", "image", "image_ref", "vcpu", "cpu", "core", "cores",
		"ram", "mem", "memory", "disk", "storage", "mtu", "vlan", "vlan_id",
		"subnet", "subnet_id", "vpc", "vpc_id", "cidr", "cidr_block",
		"pool", "pool_name", "size", "size_gib", "node", "kind", "target", "action",
		"이름", "이미지", "코어", "메모리", "디스크", "서브넷", "볼륨":
		return true
	default:
		return false
	}
}

func isTopLevelRestrictionColon(s string, depths []int, pos int) bool {
	if pos <= 0 || pos+1 >= len(s) || (pos < len(depths) && depths[pos] > 0) {
		return false
	}
	if !isASCIIWhitespace(s[pos+1]) && skipHorizWS(s, pos+1) == pos+1 {
		return false
	}
	end := pos
	for end > 0 {
		r, w := utf8.DecodeLastRuneInString(s[:end])
		if w < 1 || !isHorizWSRune(r) {
			break
		}
		end -= w
	}
	if end == 0 {
		return false
	}
	start := end
	for start > 0 {
		r, w := utf8.DecodeLastRuneInString(s[:start])
		if w < 1 {
			break
		}
		if (r < utf8.RuneSelf && (isASCIIWordByte(byte(r)) || r == '_' || r == '-')) || (r >= 0xAC00 && r <= 0xD7A3) {
			start -= w
			continue
		}
		break
	}
	if start < end && isColonKeyOrNamingWord(strings.ToLower(s[start:end])) {
		return false
	}
	winStart := pos - 64
	if winStart < 0 {
		winStart = 0
	}
	return !reColonProhibitionIntro.MatchString(s[winStart : pos+1])
}

func containsASCIIFold(s, needleLower string) bool {
	n := len(needleLower)
	if n == 0 || len(s) < n {
		return false
	}
	first := needleLower[0]
	firstUp := first
	if first >= 'a' && first <= 'z' {
		firstUp = first - ('a' - 'A')
	}
	for i := 0; i <= len(s)-n; i++ {
		b := s[i]
		if b != first && b != firstUp {
			continue
		}
		match := true
		for j := 1; j < n; j++ {
			c := s[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != needleLower[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func mayHaveHardSeparator(s string) bool {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ';', '\n':
			return true
		case '.':
			if i+1 < len(s) && (s[i+1] == ' ' || s[i+1] == '\t') {
				return true
			}
		case '&':
			if i+1 < len(s) && s[i+1] == '&' {
				return true
			}
		}
	}
	if containsAny(s, "그리고", "하지만", "그러나") {
		return true
	}
	for _, kw := range []string{"then", "but", "however", "whereas", "while"} {
		if containsASCIIFold(s, kw) {
			return true
		}
	}
	return false
}

func mayHaveSoftSeparator(s string) bool {
	if strings.IndexByte(s, ',') >= 0 {
		return true
	}
	if containsAny(s, "및", "하고") {
		return true
	}
	return containsASCIIFold(s, "and")
}

func mayHaveInsteadSeparator(s string) bool {
	return containsASCIIFold(s, "instead")
}

func mergeSepInto(dst *clauseSepSpan, src clauseSepSpan) {
	if src.start < dst.start {
		dst.start = src.start
	}
	if src.end > dst.end {
		dst.end = src.end
	}
	if src.hasHard && (!dst.hasHard || src.kind > dst.kind) {
		dst.hasHard = true
		dst.hardStart = src.hardStart
		dst.hardEnd = src.hardEnd
		dst.isContrast = src.isContrast
	}
	if src.hasSoft && (!dst.hasSoft || src.kind > dst.kind) {
		dst.hasSoft = true
		dst.softStart = src.softStart
		dst.softEnd = src.softEnd
		dst.isKOHago = src.isKOHago
	}
	if src.hasInstead && !dst.hasInstead {
		dst.hasInstead = true
		dst.insteadStart = src.insteadStart
		dst.insteadEnd = src.insteadEnd
	}
	if src.hasKODaesin {
		dst.hasKODaesin = true
	}
	if src.kind > dst.kind {
		dst.kind = src.kind
	}
}

func tokenizeTopLevelClauseAtoms(s string) ([]clauseAtomInfo, []clauseSepSpan, clauseSepSpan) {
	if s == "" {
		return nil, nil, clauseSepSpan{}
	}
	depths := computeDelimiterDepths(s)
	var streams [7][]clauseSepSpan

	for i := 0; i < len(s); {
		if i < len(depths) && depths[i] > 0 {
			_, w := utf8.DecodeRuneInString(s[i:])
			if w < 1 {
				w = 1
			}
			i += w
			continue
		}
		b := s[i]
		if b < utf8.RuneSelf {
			switch b {
			case ',':
				streams[0] = append(streams[0], clauseSepSpan{
					start: i, end: i + 1, softStart: i, softEnd: i + 1,
					kind: sepKindComma, hasSoft: true,
				})
				i++
				continue
			case ';':
				streams[0] = append(streams[0], clauseSepSpan{
					start: i, end: i + 1, hardStart: i, hardEnd: i + 1,
					kind: sepKindSemicolon, hasHard: true,
				})
				i++
				continue
			case '\n':
				streams[0] = append(streams[0], clauseSepSpan{
					start: i, end: i + 1, hardStart: i, hardEnd: i + 1,
					kind: sepKindNewline, hasHard: true,
				})
				i++
				continue
			case '.':
				if i+1 < len(s) && (s[i+1] == ' ' || s[i+1] == '\t') {
					streams[0] = append(streams[0], clauseSepSpan{
						start: i, end: i + 2, hardStart: i, hardEnd: i + 2,
						kind: sepKindPeriod, hasHard: true,
					})
					i += 2
					continue
				}
			case ':':
				if isTopLevelRestrictionColon(s, depths, i) {
					streams[0] = append(streams[0], clauseSepSpan{
						start: i, end: i + 1, kind: sepKindRestrictPunct,
					})
					i++
					continue
				}
			case '-':
				if i+1 < len(s) && s[i+1] == '-' {
					end := i + 2
					for end < len(s) && s[end] == '-' {
						end++
					}
					if (i > 0 && isASCIIWhitespace(s[i-1])) || (end < len(s) && isASCIIWhitespace(s[end])) {
						streams[0] = append(streams[0], clauseSepSpan{
							start: i, end: end, kind: sepKindRestrictPunct,
						})
					}
					i = end
					continue
				}
				if i > 0 && isASCIIHorizWS(s[i-1]) && i+1 < len(s) && isASCIIHorizWS(s[i+1]) {
					streams[0] = append(streams[0], clauseSepSpan{
						start: i, end: i + 1, kind: sepKindRestrictPunct,
					})
					i++
					continue
				}
			}
			i++
			continue
		}
		r, w := utf8.DecodeRuneInString(s[i:])
		if w < 1 {
			w = 1
		}
		if r == '—' || r == '–' {
			streams[0] = append(streams[0], clauseSepSpan{
				start: i, end: i + w, kind: sepKindRestrictPunct,
			})
		}
		i += w
	}

	if mayHaveHardSeparator(s) {
		for _, m := range reHardClauseSplit.FindAllStringIndex(s, -1) {
			if m[0] < len(depths) && depths[m[0]] > 0 {
				continue
			}
			core := strings.ToLower(strings.TrimSpace(s[m[0]:m[1]]))
			if core == ";" || core == "." {
				continue
			}
			isContrast := core != "then" && core != "while" && core != "&&" && core != "그리고"
			kind := sepKindHardCoord
			if isContrast {
				kind = sepKindHardContrast
			}
			streams[1] = append(streams[1], clauseSepSpan{
				start: m[0], end: m[1], hardStart: m[0], hardEnd: m[1],
				kind: kind, hasHard: true, isContrast: isContrast,
			})
		}
		for _, m := range reAndOrThenWhile.FindAllStringIndex(s, -1) {
			if m[0] < len(depths) && depths[m[0]] > 0 {
				continue
			}
			streams[2] = append(streams[2], clauseSepSpan{
				start: m[0], end: m[1], hardStart: m[0], hardEnd: m[1],
				kind: sepKindHardCoord, hasHard: true, isContrast: false,
			})
		}
	}

	if mayHaveSoftSeparator(s) {
		for _, m := range reSoftCoord.FindAllStringIndex(s, -1) {
			if m[0] < len(depths) && depths[m[0]] > 0 {
				continue
			}
			if s[m[0]] == ',' {
				continue
			}
			streams[3] = append(streams[3], clauseSepSpan{
				start: m[0], end: m[1], softStart: m[0], softEnd: m[1],
				kind: sepKindSoftCoord, hasSoft: true,
			})
		}
		if strings.Contains(s, "하고") {
			for _, m := range reKoreanVerbHago.FindAllStringSubmatchIndex(s, -1) {
				if len(m) < 4 || (m[0] < len(depths) && depths[m[0]] > 0) {
					continue
				}
				if reKoreanNegatedDesireAuxFollow.MatchString(strings.TrimSpace(s[m[1]:])) {
					continue
				}
				streams[4] = append(streams[4], clauseSepSpan{
					start: m[3], end: m[1], softStart: m[3], softEnd: m[1],
					kind: sepKindKOHago, hasSoft: true, isKOHago: true,
				})
			}
		}
	}

	if strings.Contains(s, "대신") {
		for _, m := range reKoreanDaesin.FindAllStringIndex(s, -1) {
			if m[0] < len(depths) && depths[m[0]] > 0 {
				continue
			}
			streams[5] = append(streams[5], clauseSepSpan{
				start: m[0], end: m[1], kind: sepKindKODaesin, hasKODaesin: true,
			})
		}
	}

	if mayHaveInsteadSeparator(s) {
		for _, m := range reStandaloneInstead.FindAllStringIndex(s, -1) {
			if m[0] < len(depths) && depths[m[0]] > 0 {
				continue
			}
			if reOfPrefix.MatchString(s[m[1]:]) {
				continue
			}
			after := skipHorizWS(s, m[1])
			if after >= len(s) || s[after] == ';' || s[after] == '.' || s[after] == '!' || s[after] == '?' || s[after] == '\n' {
				continue
			}
			streams[6] = append(streams[6], clauseSepSpan{
				start: m[0], end: m[1], insteadStart: m[0], insteadEnd: m[1],
				kind: sepKindInstead, hasInstead: true,
			})
		}
	}

	var idx [7]int
	var merged []clauseSepSpan
	for {
		bestK := -1
		var best clauseSepSpan
		for k := 0; k < 7; k++ {
			if idx[k] >= len(streams[k]) {
				continue
			}
			cand := streams[k][idx[k]]
			if bestK < 0 || cand.start < best.start || (cand.start == best.start && cand.end > best.end) {
				bestK = k
				best = cand
			}
		}
		if bestK < 0 {
			break
		}
		idx[bestK]++
		if len(merged) == 0 {
			merged = append(merged, best)
			continue
		}
		prev := &merged[len(merged)-1]
		if best.start <= prev.end || strings.TrimSpace(s[prev.end:best.start]) == "" {
			mergeSepInto(prev, best)
			continue
		}
		merged = append(merged, best)
	}

	if len(merged) == 0 {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			return nil, nil, clauseSepSpan{}
		}
		return []clauseAtomInfo{{start: 0, end: len(s), text: trimmed}}, nil, clauseSepSpan{}
	}

	var atoms []clauseAtomInfo
	var seps []clauseSepSpan
	var leadingSep clauseSepSpan
	hasPendingSep := false
	var pendingSep clauseSepSpan
	pos := 0

	emitAtom := func(start, end int) {
		if end <= start {
			return
		}
		txt := strings.TrimSpace(s[start:end])
		if txt == "" {
			return
		}
		if len(atoms) > 0 && hasPendingSep {
			seps = append(seps, pendingSep)
			hasPendingSep = false
		}
		atoms = append(atoms, clauseAtomInfo{
			start: start,
			end:   end,
			text:  txt,
		})
	}

	for _, sp := range merged {
		if sp.start > pos {
			emitAtom(pos, sp.start)
		}
		if len(atoms) == 0 {
			if leadingSep.kind == sepKindNone {
				leadingSep = sp
			} else {
				mergeSepInto(&leadingSep, sp)
			}
		} else if !hasPendingSep {
			pendingSep = sp
			hasPendingSep = true
		} else {
			mergeSepInto(&pendingSep, sp)
		}
		if sp.end > pos {
			pos = sp.end
		}
	}
	if pos < len(s) {
		emitAtom(pos, len(s))
	}
	return atoms, seps, leadingSep
}

func isRestrictiveOrDependentAtom(seg string, sepBefore clauseSepSpan, isNegOrProt, hasDelVerb, hasExplicitAct bool, tctx *TenantContext) bool {
	if seg == "" || isNegOrProt {
		return false
	}
	top := stripAllBalancedBrackets(seg)
	if hasPreservedProtectiveParenthetical(seg, tctx) && !hasAffirmativeOuterAction(top, tctx) {
		return true
	}
	if hasExclusiveRestrictionCue(top) && (hasDelVerb || !hasExplicitAct) {
		return true
	}
	lowTop := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(top, "’", "'")))
	if sepBefore.hasInstead || containsAnyWholeWord(lowTop, "instead", "rather") || hasKOContrastiveActionRedirect(top, tctx) {
		return true
	}
	if hasDelVerb {
		if hasENDependentPossessiveOrPronoun(top) || hasKODeicticOrPronounProtectiveRef(top) {
			return true
		}
		if !hasExplicitDeleteTargetIdent(top, tctx) {
			return true
		}
	}
	if !hasExplicitAct && sepBefore.kind == sepKindRestrictPunct &&
		(hasENDependentPossessiveOrPronoun(top) || hasKODeicticOrPronounProtectiveRef(top)) {
		return true
	}
	return false
}

func buildClauseAtomStreamMode(s string, classifySingle bool, tctx *TenantContext) clauseAtomStream {
	trimmed := strings.TrimSpace(s)
	atoms, seps, leadingSep := tokenizeTopLevelClauseAtoms(trimmed)
	st := clauseAtomStream{
		src:          trimmed,
		atoms:        atoms,
		seps:         seps,
		leadingSep:   leadingSep,
		nextSigIdx:   make([]int, len(atoms)),
		suffixHasCue: make([]bool, len(atoms)+1),
	}
	if len(atoms) == 0 || (len(atoms) == 1 && !classifySingle) {
		return st
	}
	for i := range st.atoms {
		txt := st.atoms[i].text
		isNeg := isClauseNegatedOrProtective(txt, tctx)
		isOpen := isOpenNegationLead(txt, tctx) || hasOpenEnglishNegationScope(txt, tctx)
		hasDel := hasActionableDeleteVerb(txt, tctx)
		hasExp := hasDel || hasUpdateAction(txt, tctx) || hasCreateAction(txt, tctx)
		var sepBefore clauseSepSpan
		if i == 0 {
			sepBefore = st.leadingSep
		} else if i-1 < len(st.seps) {
			sepBefore = st.seps[i-1]
		}
		isVeto := isRestrictiveOrDependentAtom(txt, sepBefore, isNeg, hasDel, hasExp, tctx)
		cls := atomClassNonCommand
		switch {
		case isVeto:
			cls = atomClassVeto
		case isNeg || isOpen:
			cls = atomClassProtective
		case hasAffirmativeOuterAction(txt, tctx):
			cls = atomClassIndepAction
		}
		st.atoms[i].class = cls
		st.atoms[i].isNegOrProt = isNeg
		st.atoms[i].isOpenNeg = isOpen
		st.atoms[i].hasDelVerb = hasDel
		st.atoms[i].hasExplicitAct = hasExp
		st.atoms[i].hasCue = hasExp || isNeg
		st.atoms[i].leadsOrNor = reLeadingOrNor.MatchString(txt)
	}
	nextSig := -1
	for i := len(st.atoms) - 1; i >= 0; i-- {
		if st.atoms[i].class != atomClassNonCommand {
			nextSig = i
		}
		st.nextSigIdx[i] = nextSig
		st.suffixHasCue[i] = st.atoms[i].hasCue || st.suffixHasCue[i+1]
	}
	if len(st.atoms) > 0 && st.nextSigIdx[0] >= 0 && st.atoms[st.nextSigIdx[0]].class == atomClassVeto {
		st.firstSigIsVeto = true
	}
	return st
}

func buildClauseAtomStream(s string, tctx *TenantContext) clauseAtomStream {
	return buildClauseAtomStreamMode(s, false, tctx)
}

func buildClauseAtomStreamFull(s string, tctx *TenantContext) clauseAtomStream {
	return buildClauseAtomStreamMode(s, true, tctx)
}

func hasPendingDeleteOwnerAtEnd(s string, tctx *TenantContext) bool {
	if !hasActionableDeleteVerb(s, tctx) {
		return false
	}
	st := buildClauseAtomStreamFull(s, tctx)
	pendingDeleteOwner := false
	for _, a := range st.atoms {
		switch a.class {
		case atomClassProtective:
			pendingDeleteOwner = false
		case atomClassIndepAction:
			pendingDeleteOwner = a.hasDelVerb
		}
	}
	return pendingDeleteOwner
}

func isRestrictiveOrDependentRightSegment(seg string, tctx *TenantContext) bool {
	trimmed := strings.TrimSpace(seg)
	if trimmed == "" {
		return false
	}
	return buildClauseAtomStreamFull(trimmed, tctx).firstSigIsVeto
}

func splitTopLevelDeleteSegments(clause string) []string {
	atoms, _, _ := tokenizeTopLevelClauseAtoms(strings.TrimSpace(clause))
	if len(atoms) == 0 {
		return nil
	}
	out := make([]string, len(atoms))
	for i, a := range atoms {
		out[i] = a.text
	}
	return out
}

func hasIntactRestrictiveOrDependentDeleteTail(clause string, tctx *TenantContext) bool {
	if !hasActionableDeleteVerb(clause, tctx) {
		return false
	}
	topWhole := stripAllBalancedBrackets(clause)
	if !isClauseNegatedOrProtective(clause, tctx) && hasENDependentPossessiveOrPronoun(topWhole) {
		return true
	}
	st := buildClauseAtomStream(clause, tctx)
	if len(st.atoms) < 2 {
		return false
	}
	pendingDeleteOwner := false
	for _, a := range st.atoms {
		if pendingDeleteOwner && a.class == atomClassVeto {
			return true
		}
		switch a.class {
		case atomClassProtective:
			pendingDeleteOwner = false
		case atomClassIndepAction:
			pendingDeleteOwner = a.hasDelVerb
		}
	}
	return false
}

func sanitizeNonRecursiveAffirmativeClause(clause string, tctx *TenantContext) (string, bool) {
	cur := stripNegatedParentheticals(clause, tctx)
	cur = stripLeafTrailingSubordinate(cur, tctx)
	if strings.TrimSpace(cur) == "" || isClauseNegatedOrProtective(cur, tctx) || hasPreservedProtectiveParenthetical(cur, tctx) || hasIntactRestrictiveOrDependentDeleteTail(cur, tctx) {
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
	if strings.TrimSpace(cur) == "" || isClauseNegatedOrProtective(cur, tctx) || hasPreservedProtectiveParenthetical(cur, tctx) || hasIntactRestrictiveOrDependentDeleteTail(cur, tctx) {
		return "", false
	}
	if stripped := stripNegatedAndKeepPhrases(cur); stripped == "" {
		return "", false
	}
	return strings.TrimSpace(cur), true
}

func enclosingParenSpanForMatch(s string, depths []int, mStart, mEnd int) (int, int, bool) {
	if len(depths) != len(s) || mStart < 0 || mStart >= len(s) {
		return 0, 0, false
	}
	inParen := depths[mStart] > 0 || s[mStart] == '('
	if !inParen {
		return 0, 0, false
	}
	openPos := mStart
	if s[openPos] != '(' {
		for openPos > 0 {
			openPos--
			if s[openPos] == '(' && depths[openPos] == 0 {
				break
			}
		}
	}
	if s[openPos] != '(' {
		return 0, 0, false
	}
	closePos := openPos + 1
	for closePos < len(s) {
		if s[closePos] == ')' && depths[closePos] == 1 {
			return openPos, closePos + 1, true
		}
		closePos++
	}
	return openPos, len(s), false
}

func koProtectiveExpandedStart(cur string, minStart, mStart int) int {
	for i := mStart - 1; i >= minStart; i-- {
		switch cur[i] {
		case ',', ';', '\n', '(', '[', '{':
			return i + 1
		}
	}
	return minStart
}

func stripResolvedNegatedAndKeepPhrasesWithStatus(clause string, tctx *TenantContext) (string, bool) {
	cur := maskKOActionMetaNounPhrases(stripNonExecutingKOActionMetaSpans(clause, tctx))
	if earliestFIPOrLiteralIPEnd(cur) >= 0 {
		return strings.TrimSpace(cur), false
	}
	hadUnresolved := false
	for idxRe, re := range []*regexp.Regexp{reStripENNegDel, reStripENKeep, reStripKONegDel, reStripKOKeep} {
		locs := re.FindAllStringIndex(cur, -1)
		if len(locs) == 0 {
			continue
		}
		isKO := idxRe >= 2
		hasDelims := strings.ContainsAny(cur, "()[]{}（）「」『』")
		var depths []int
		if hasDelims {
			depths = computeDelimiterDepths(cur)
		}
		outerSummary := summarizeOuterGapsRefs(cur, locs, tctx)
		var b strings.Builder
		changed := false
		last := 0
		for _, m := range locs {
			if m[0] < last {
				continue
			}
			if hasDelims && (depths[m[0]] > 0 || cur[m[0]] == '(' || cur[m[0]] == '[' || cur[m[0]] == '{') {
				if openPos, closeEnd, okParen := enclosingParenSpanForMatch(cur, depths, m[0], m[1]); okParen && closeEnd <= len(cur) {
					inner := strings.TrimSpace(cur[openPos+1 : closeEnd-1])
					if !isIndependentResolvedProtectiveSegment(inner, outerSummary, tctx) {
						hadUnresolved = true
					}
				} else {
					hadUnresolved = true
				}
				continue
			}
			stripStart := m[0]
			seg := strings.TrimSpace(cur[m[0]:m[1]])
			if isKO {
				boundPos := koProtectiveExpandedStart(cur, last, m[0])
				if boundPos < m[0] {
					prefixGap := strings.TrimSpace(cur[boundPos:m[0]])
					if prefixGap != "" && !hasAffirmativeOuterAction(prefixGap, tctx) {
						stripStart = boundPos
						seg = strings.TrimSpace(cur[boundPos:m[1]])
					}
				}
			}
			if strings.HasPrefix(seg, "(") && strings.HasSuffix(seg, ")") {
				seg = strings.TrimSpace(seg[1 : len(seg)-1])
			}
			if isIndependentResolvedProtectiveSegment(seg, outerSummary, tctx) {
				if !changed {
					b.Grow(len(cur))
					changed = true
				}
				b.WriteString(cur[last:stripStart])
				b.WriteByte(' ')
				last = m[1]
			} else {
				hadUnresolved = true
			}
		}
		if changed {
			b.WriteString(cur[last:])
			cur = b.String()
		}
	}
	return strings.TrimSpace(cur), hadUnresolved
}

func stripResolvedNegatedAndKeepPhrases(clause string, tctx *TenantContext) string {
	cleaned, _ := stripResolvedNegatedAndKeepPhrasesWithStatus(clause, tctx)
	return cleaned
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
			j := skipUnicodeWS(s, pos+len("공인"))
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
			if b >= '0' && b <= '9' && (pos == 0 || s[pos-1] != '.') {
				ipv4End := pos
				dots := 0
				for ipv4End < addrEnd && ipv4End-pos <= 15 {
					c := s[ipv4End]
					if c >= '0' && c <= '9' {
						ipv4End++
						continue
					}
					if c == '.' {
						dots++
						if dots > 3 {
							break
						}
						ipv4End++
						continue
					}
					break
				}
				if dots == 3 && ipv4End-pos >= 7 && ipv4End-pos <= 15 && ipv4End < addrEnd && s[ipv4End] == ':' {
					if addr, err := netip.ParseAddr(s[pos:ipv4End]); err == nil && addr.Is4() {
						return ipv4End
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
							wsEnd := skipUnicodeWS(s, wEnd)
							if wsEnd > wEnd {
								_, w2Low, _, w2End, ok2 := consumeENWordOrIdent(s, wsEnd)
								if ok2 && (w2Low == "ip" || w2Low == "ips") {
									return w2End
								}
							}
						}
					default:
						if containsEmbeddedFloatingIPSegment(wLow) {
							return wEnd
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

func containsEmbeddedFloatingIPSegment(wLow string) bool {
	if len(wLow) < len("floating-ip") {
		return false
	}
	prevFloating := false
	segStart := 0
	for i := 0; i <= len(wLow); i++ {
		if i == len(wLow) || wLow[i] == '-' || wLow[i] == '_' {
			seg := wLow[segStart:i]
			if prevFloating && (seg == "ip" || seg == "ips") {
				return true
			}
			prevFloating = seg == "floating"
			segStart = i + 1
		}
	}
	return false
}

func clauseMentionsFloatingIPOrLiteralIP(s string) bool {
	return earliestFIPOrLiteralIPEnd(s) >= 0
}

func isENPossessiveNPBarrier(wLow string) bool {
	if isENNounIntroPrep(wLow) || isENVerbAuxOrBarrier(wLow) || (!isENActionNounHomonym(wLow) && isActionWordToken(wLow)) {
		return true
	}
	switch wLow {
	case "from", "to", "into", "onto", "as", "than", "near",
		"inside", "outside", "within", "without", "between", "among",
		"around", "behind", "above", "below", "beyond", "beside",
		"besides", "alongside", "against", "across", "toward", "towards",
		"off", "except", "excluding", "unlike", "since", "until", "using",
		"while", "when", "where", "whereas", "if", "unless",
		"because", "although", "though", "that", "which", "who",
		"whom", "whose", "then":
		return true
	default:
		return false
	}
}

func isENPossessiveGenuineBoundary(s string, pos, matchEnd int, idx *balancedSpanIndex) (bool, int, bool) {
	if pos >= len(s) {
		return true, pos, false
	}
	b := s[pos]
	if b < utf8.RuneSelf {
		switch b {
		case ',', ';', '.', '!', '?', '\n', '\r':
			return true, pos, false
		case ')', ']', '}':
			if idx.isClosingBracketForScope(pos, matchEnd) {
				return true, pos + 1, true
			}
			return false, pos, false
		case '"', '`', '\'':
			if idx.isClosingQuoteForScope(pos, matchEnd) {
				return true, pos + 1, true
			}
			return false, pos, false
		default:
			return false, pos, false
		}
	}
	r, w := utf8.DecodeRuneInString(s[pos:])
	if w < 1 {
		return false, pos, false
	}
	switch r {
	case '\u0085', '\u2028', '\u2029':
		return true, pos, false
	case '）':
		if idx.isClosingBracketForScope(pos, matchEnd) {
			return true, pos + w, true
		}
		return false, pos, false
	case '”', '’':
		if idx.isClosingQuoteForScope(pos, matchEnd) {
			return true, pos + w, true
		}
		return false, pos, false
	default:
		return false, pos, false
	}
}

func scanENPossessiveAfterMatchWithIndex(s string, idx *balancedSpanIndex, targetStart, targetEnd, matchEnd, noPossBefore int) (bool, int) {
	if hasImmediatePossessiveMark(s, targetStart, targetEnd) {
		return true, targetEnd
	}
	if matchEnd > targetEnd && matchEnd <= len(s) && hasImmediatePossessiveMark(s, targetStart, matchEnd) {
		return true, matchEnd
	}
	if matchEnd < noPossBefore {
		return false, noPossBefore
	}
	type trailStep struct {
		state   int
		openPos int
	}
	var trailBuf [16]trailStep
	trail := trailBuf[:0]
	pos := matchEnd
	lastS := matchEnd > 0 && matchEnd <= len(s) && (s[matchEnd-1] == 's' || s[matchEnd-1] == 'S')
	scopeEnd := -1
	tailMaxOpen := -1
	for pos < len(s) {
		pos = skipHorizWS(s, pos)
		if pos >= len(s) {
			break
		}
		st := pos << 1
		if lastS {
			st |= 1
		}
		if idx != nil && idx.safeMaxOpen != nil && st < len(idx.safeMaxOpen) {
			if v := idx.safeMaxOpen[st]; v > 0 {
				if v-2 < matchEnd {
					tailMaxOpen = v - 2
					break
				}
				return true, pos
			}
		}
		if hasLeadingPossessiveSuffix(s, pos, lastS) {
			return true, pos
		}
		if closeEnd, innerLastS, ok := idx.lookupBracket(pos); ok {
			if idx != nil {
				trail = append(trail, trailStep{state: st, openPos: -1})
			}
			pos = closeEnd
			lastS = innerLastS
			continue
		}
		if closeEnd, innerLastS, ok := idx.lookupQuote(pos); ok {
			if idx != nil {
				trail = append(trail, trailStep{state: st, openPos: -1})
			}
			pos = closeEnd
			lastS = innerLastS
			continue
		}
		if _, _, _, _, kEnd, kPoss, _, kOK := consumeENKindNoun(s, pos, nil); kOK {
			if kPoss {
				return true, kEnd
			}
			if idx != nil {
				trail = append(trail, trailStep{state: st, openPos: -1})
			}
			lastS = kEnd > 0 && kEnd <= len(s) && (s[kEnd-1] == 's' || s[kEnd-1] == 'S')
			pos = kEnd
			continue
		}
		if s[pos] == '/' && pos+1 < len(s) && isASCIIWordByte(s[pos+1]) {
			if idx != nil {
				trail = append(trail, trailStep{state: st, openPos: -1})
			}
			pos++
			lastS = false
			continue
		}
		_, wLow, wStart, wEnd, ok := consumeENWordOrIdent(s, pos)
		if !ok {
			isBoundary, closeAfter, isEnclosureClose := isENPossessiveGenuineBoundary(s, pos, matchEnd, idx)
			if !isBoundary {
				return true, pos
			}
			if isEnclosureClose {
				if idx.hasCloserPoss(pos) || hasLeadingPossessiveSuffix(s, closeAfter, lastS) || hasLeadingPossessiveSuffix(s, skipHorizWS(s, closeAfter), lastS) {
					return true, closeAfter
				}
				if scopeEnd < 0 {
					scopeEnd = pos
				}
				if idx != nil {
					trail = append(trail, trailStep{state: st, openPos: idx.closerOpenPos(pos)})
				}
				pos = closeAfter
				continue
			}
			break
		}
		if isENPossessiveNPBarrier(wLow) {
			break
		}
		if hasImmediatePossessiveMark(s, wStart, wEnd) {
			return true, wEnd
		}
		if idx != nil {
			trail = append(trail, trailStep{state: st, openPos: -1})
		}
		lastS = s[wEnd-1] == 's' || s[wEnd-1] == 'S'
		pos = wEnd
	}
	if idx != nil && len(trail) > 0 {
		if idx.safeMaxOpen == nil {
			idx.safeMaxOpen = make([]int, len(s)*2)
		}
		maxOpen := tailMaxOpen
		for i := len(trail) - 1; i >= 0; i-- {
			step := trail[i]
			if step.openPos > maxOpen {
				maxOpen = step.openPos
			}
			if step.state < len(idx.safeMaxOpen) {
				idx.safeMaxOpen[step.state] = maxOpen + 2
			}
		}
	}
	retPos := pos
	if scopeEnd >= 0 {
		retPos = scopeEnd
	}
	if retPos < noPossBefore {
		retPos = noPossBefore
	}
	return false, retPos
}

func scanENPossessiveAfterMatch(s string, targetStart, targetEnd, matchEnd, noPossBefore int) (bool, int) {
	return scanENPossessiveAfterMatchWithIndex(s, buildBalancedSpanIndex(s), targetStart, targetEnd, matchEnd, noPossBefore)
}

func hasENPossessiveOnOrRightAfterMatch(s string, targetStart, targetEnd, matchEnd int) bool {
	found, _ := scanENPossessiveAfterMatch(s, targetStart, targetEnd, matchEnd, 0)
	return found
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
	cleaned, hasUnresolvedProt := stripResolvedNegatedAndKeepPhrasesWithStatus(stripDestinationSubnetPhrases(stripReferenceWorkloadPhrases(scopeCleaned), tctx, extraSubnets), tctx)
	if hasUnresolvedProt || detectActionWithContext(cleaned, tctx) != ActionDelete {
		return nil
	}
	hasFIPOrLiteralIP := clauseMentionsFloatingIPOrLiteralIP(clause) || clauseMentionsFloatingIPOrLiteralIP(cleaned)
	depths := computeDelimiterDepths(cleaned)
	var topKODelLocs [][]int
	for _, loc := range reKODelVerb.FindAllStringIndex(cleaned, -1) {
		if loc[0] < len(depths) && depths[loc[0]] == 0 {
			topKODelLocs = append(topKODelLocs, loc)
		}
	}
	if hasFIPOrLiteralIP && len(topKODelLocs) == 0 {
		return nil
	}

	var out []boundCommandObject
	type span struct{ start, end int }
	var usedSpans []span
	seen := make(map[string]bool)
	blocked := false

	overlaps := func(s, e int) bool {
		for _, sp := range usedSpans {
			if s < sp.end && e > sp.start {
				return true
			}
		}
		return false
	}

	add := func(s, e int, targetRaw, kindRaw string, forceKind string, forceExpKind bool, forceExpWorkload bool, fromKO bool) {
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
		if !fromKO && (k == KindFloatingIP || isStandaloneIPOrPrefix(tok)) {
			blocked = true
			return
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

	if !hasFIPOrLiteralIP {
		spanIdx := buildBalancedSpanIndex(cleaned)
		checkPossessive := func(cursor *enPossessiveCursor, targetStart, targetEnd, matchEnd int) bool {
			key := spanIdx.scopeKey(matchEnd)
			found, nextNoPoss := scanENPossessiveAfterMatchWithIndex(cleaned, spanIdx, targetStart, targetEnd, matchEnd, cursor.get(key))
			if found {
				return true
			}
			cursor.advance(key, nextNoPoss)
			return false
		}
		var noPossKindObj, noPossKindVrb, noPossObjKind, noPossBare enPossessiveCursor
		for _, m := range reDelENKindObj.FindAllStringSubmatchIndex(cleaned, -1) {
			if checkPossessive(&noPossKindObj, m[4], m[5], m[1]) {
				return nil
			}
			add(m[0], m[1], cleaned[m[4]:m[5]], cleaned[m[2]:m[3]], "", false, false, false)
		}
		for _, m := range reDelENKindVrb.FindAllStringSubmatchIndex(cleaned, -1) {
			if checkPossessive(&noPossKindVrb, m[4], m[5], m[1]) {
				return nil
			}
			add(m[0], m[1], cleaned[m[4]:m[5]], cleaned[m[2]:m[3]], "", false, false, false)
		}
		for _, m := range reDelENObjKind.FindAllStringSubmatchIndex(cleaned, -1) {
			if checkPossessive(&noPossObjKind, m[2], m[3], m[5]) {
				return nil
			}
			add(m[0], m[1], cleaned[m[2]:m[3]], cleaned[m[4]:m[5]], "", false, false, false)
		}
		for _, m := range reDelENBare.FindAllStringSubmatchIndex(cleaned, -1) {
			if overlaps(m[0], m[1]) {
				continue
			}
			if checkPossessive(&noPossBare, m[2], m[3], m[1]) {
				return nil
			}
			add(m[0], m[1], cleaned[m[2]:m[3]], "", "", false, false, false)
		}
		if blocked {
			return nil
		}
	}

	isTopLevelKOMatch := func(start, end int) bool {
		return start >= 0 && end > start && end <= len(depths) && depths[start] == 0 && depths[end-1] == 0
	}

	if len(topKODelLocs) > 0 {
		for _, m := range reDelKOObjKind.FindAllStringSubmatchIndex(cleaned, -1) {
			if !isTopLevelKOMatch(m[2], m[1]) {
				continue
			}
			add(m[0], m[1], cleaned[m[2]:m[3]], cleaned[m[4]:m[5]], "", false, false, true)
		}
		for _, m := range reDelKOKindObj.FindAllStringSubmatchIndex(cleaned, -1) {
			if !isTopLevelKOMatch(m[2], m[1]) {
				continue
			}
			add(m[0], m[1], cleaned[m[4]:m[5]], cleaned[m[2]:m[3]], "", false, false, true)
		}
		for _, m := range reDelKOBare.FindAllStringSubmatchIndex(cleaned, -1) {
			if !isTopLevelKOMatch(m[2], m[1]) || overlaps(m[0], m[1]) {
				continue
			}
			add(m[0], m[1], cleaned[m[2]:m[3]], "", "", false, false, true)
		}

		if len(out) == 0 {
			beforeDel := cleaned[:topKODelLocs[len(topKODelLocs)-1][0]]
			isRelTail := func(end int) bool {
				tail := strings.TrimSpace(beforeDel[end:])
				return reRelVerbSuffix.MatchString(tail)
			}
			for _, m := range reKOAccKindObj.FindAllStringSubmatchIndex(beforeDel, -1) {
				if !isTopLevelKOMatch(m[2], m[1]) || isRelTail(m[1]) {
					continue
				}
				add(m[0], m[1], beforeDel[m[4]:m[5]], beforeDel[m[2]:m[3]], "", false, false, true)
			}
			for _, m := range reKOAccObjKind.FindAllStringSubmatchIndex(beforeDel, -1) {
				if !isTopLevelKOMatch(m[2], m[1]) || isRelTail(m[1]) {
					continue
				}
				add(m[0], m[1], beforeDel[m[2]:m[3]], beforeDel[m[4]:m[5]], "", false, false, true)
			}
			for _, m := range reKOAccBare.FindAllStringSubmatchIndex(beforeDel, -1) {
				if !isTopLevelKOMatch(m[2], m[1]) || overlaps(m[0], m[1]) || isRelTail(m[1]) {
					continue
				}
				add(m[0], m[1], beforeDel[m[2]:m[3]], "", "", false, false, true)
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
