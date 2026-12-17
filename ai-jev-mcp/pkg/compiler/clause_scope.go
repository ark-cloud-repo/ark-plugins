package compiler

import (
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	koScopeKindNounPattern    = `(?:테넌트|환경|네임스페이스|클러스터|리전|존|네트워크|서브넷|vpc|subnet|tenant|namespace|cluster|region|zone|network)`
	koScopeLocMarkerPattern   = `(?:안쪽|내부|내|안|쪽|영역|범위|구간|상)`
	koScopeLocParticlePattern = `(?:에서는|에서도|에서만|에서|에선)`
	koScopeEParticlePattern   = `(?:에는|에도|에만|엔|에)`
	koTargetKindNounPattern   = `(?:공인\s*ip|플로팅\s*ip|플로팅|가상머신|인스턴스|파드|컨테이너|워크로드|서브넷|볼륨|디스크|floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|pod|container|function|workload|subnet|vpc|volume|disk|pvc|storage|nic|인터페이스|interface)`
	enRefusedKindPattern      = `floating[\s-]+ip|fip|virtual[\s-]+machine|vm|instance|pod|container|function|workload|subnet|vpc|volume|disk|pvc|storage`
)

var (
	reIP                         = regexp.MustCompile(`\b(\d{1,3}(?:\.\d{1,3}){3})\b`)
	reVLAN                       = regexp.MustCompile(`(?i)\bvlan\s*(\d{1,4})\b`)
	reMTU                        = regexp.MustCompile(`(?i)\bmtu\s*(\d{3,5})\b`)
	reNICName                    = regexp.MustCompile(`(?i)\b(eth\d+|net\d+|ens\d+)\b`)
	reNICKeyword                 = regexp.MustCompile(`(?i)\b(?:nic|interface)\s+([a-z0-9][a-z0-9._-]*)\b`)
	reKorTarget                  = regexp.MustCompile(`([a-z0-9][a-z0-9-]{1,62})`)
	reSubnetRefEN                = regexp.MustCompile(`(?i)\b(?:in|on|under|into|to|within|using)\s+(?:the\s+)?subnet\s+([a-z0-9][a-z0-9-]{0,62})\b`)
	reSubnetRefKO                = regexp.MustCompile(`(?i)서브넷\s+([a-z0-9][a-z0-9-]{0,62})\s*(?:에|에서|으로|로)|([a-z0-9][a-z0-9-]{0,62})\s*서브넷\s*(?:에|에서|으로|로)`)
	reVPCRefEN                   = regexp.MustCompile(`(?i)\b(?:in|on|under|into|to|within)\s+(?:the\s+)?vpc\s+([a-z0-9][a-z0-9-]{0,62})\b`)
	reVPCRefKO                   = regexp.MustCompile(`(?i)vpc\s+([a-z0-9][a-z0-9-]{0,62})\s*(?:에|에서|으로|로)|([a-z0-9][a-z0-9-]{0,62})\s*vpc\s*(?:에|에서|으로|로)`)
	reSubnetKV                   = regexp.MustCompile(`(?i)\b(?:subnet|vpc)\s*=\s*([a-z0-9](?:[a-z0-9_.-]*[a-z0-9])?)\b`)
	reDestEN                     = regexp.MustCompile(`(?i)\b(?:from|to|into|onto|in|on|under|within|using|toward|towards)\s+(?:the\s+)?(?:(?:subnet|vpc)\s+)?([a-z0-9](?:[a-z0-9_.-]*[a-z0-9])?)\b`)
	reDestKO                     = regexp.MustCompile(`(?i)([a-z0-9](?:[a-z0-9_.-]*[a-z0-9])?)(?:으로|로|에|에서)(?:\s|$|[.,;])`)
	reRefWorkEN1                 = regexp.MustCompile(`(?i)\b(?:(?:the\s+)?same\s+(?:subnet|vpc|network)\s+)?(?:as(?:\s+(?:in|with|for))?|like|matching|match|similar\s+to|referencing|referring\s+to|referenced(?:\s+to)?|based\s+on|following|beside|alongside|next\s+to|compared?\s+(?:to|with)|comparing|copying|mirroring|unlike|other\s+than|instead\s+of|not)\s+(?:the\s+)?(?:(?:vm|virtual\s*machine|pod|workload|instance)\s+)?[a-z0-9][a-z0-9_-]*(?:'s)?(?:\s+(?:subnet|vpc|network))?\b`)
	reRefWorkEN2                 = regexp.MustCompile(`(?i)\b(?:to|into|onto|in|on|from|using|with|matching|like|per|for)\s+(?:the\s+)?(?:same\s+)?(?:(?:vm|virtual\s*machine|pod|workload|instance)\s+)?[a-z0-9][a-z0-9_-]*'s\s+(?:subnet|vpc|network|nic|interface)\b`)
	reRefWorkEN3                 = regexp.MustCompile(`(?i)\b(?:using|with)\s+(?:the\s+)?(?:(?:vm|virtual\s*machine|pod|workload|instance)\s+)?[a-z0-9][a-z0-9_-]*\s+as\s+(?:a\s+)?(?:reference|baseline|template|example)\b`)
	reRefWorkKO1                 = regexp.MustCompile(`(?i)[a-z0-9][a-z0-9_-]*(?:과|와|랑|이랑)\s*(?:같은|동일한|같이|함께)`)
	reRefWorkKO2                 = regexp.MustCompile(`(?i)[a-z0-9][a-z0-9_-]*(?:처럼|기준으로|기준|참고(?:해|해서|하여|용)?|비교(?:해|해서|하여)?|대신|말고|제외(?:하고)?)`)
	reRefWorkKO3                 = regexp.MustCompile(`(?i)[a-z0-9][a-z0-9_-]*(?:이|가)\s*(?:있는|속한|사용하는|쓰는|연결된)\s*(?:서브넷|네트워크|vpc)`)
	reRefWorkKO4                 = regexp.MustCompile(`(?i)(?:[a-z0-9][a-z0-9._-]*(?:의)?\s*(?:서브넷|네트워크|vpc)|(?:서브넷|네트워크|vpc)\s+[a-z0-9][a-z0-9._-]*)(?:\s*(?:안쪽|내부|내|안|쪽|영역|범위|구간|상))?(?:으로|로|에서는|에서도|에서만|에서|에선|에는|에도|에만|엔|에|과|와)`)
	reRefWorkKO5                 = regexp.MustCompile(`(?i)[a-z0-9][a-z0-9_-]*(?:을|를)\s*(?:참고|기준|비교|따라|복제|미러링)\S*`)
	reRefWorkKO6                 = regexp.MustCompile(`(?i)[a-z0-9][a-z0-9_-]*(?:\([^)]*\))?(?:\s*(?:공인\s*ip|플로팅\s*ip|플로팅|가상머신|인스턴스|파드|컨테이너|워크로드|서브넷|볼륨|디스크|vpc|vm|pod|subnet|volume))?(?:\([^)]*\))?(?:은|는|이|가|을|를|만|도)?\s*(?:(?:지금|현재|이미|새로|먼저|계속|따로|함께|직접)\s+)*(?:만들|생성하|추가하|배포하|구축하|설정하|쓰|사용하)고(?:는|도|만)?\s*(?:(?:지금|현재|계속|아직|이미|열심히)\s+)*(?:있\p{Hangul}*|계(?:시\p{Hangul}+|신\p{Hangul}*|실\p{Hangul}*|셨\p{Hangul}*|십\p{Hangul}*|셔\p{Hangul}*|세\p{Hangul}*))\s+(?:예시|예제|샘플|템플릿|구성|설정|초안|버전|기존|안|것|문서|자료|가이드|코드|명세|스펙)(?:을|를)?\s*(?:참고|참조|비교|기준|따라|복제|모방|활용|기반)\S*`)
	reKOProgressiveVerbAux       = regexp.MustCompile(`((?:만들|만드시|쓰|쓰시|띄우|띄우시|올리|올리시|돌리|돌리시|(?:생성|추가|배포|구축|설치|할당|발급|신설|수정|변경|확장|이동|연결|재배치|삭제|제거|해제|폐기|설정|사용|운영|가동|진행|작업|준비|구성)하시?)고)(는|도|만)?(\s*(?:\p{Hangul}+\s+){0,2}|\s*(?:이미|지금|현재|계속|아직|직접|벌써|먼저|열심히|따로|함께|한창|방금|막))(있\p{Hangul}*|계(?:시\p{Hangul}+|신\p{Hangul}*|실\p{Hangul}*|셨\p{Hangul}*|십\p{Hangul}*|셔\p{Hangul}*|세\p{Hangul}*))(?:\s|[.,;!?]|$)`)
	reKOExistingModifierGap      = regexp.MustCompile(`^(?:이미|기존|원래|현재|내부|안|안쪽|하위|아래|외부)$|(?:에|에서)$|\p{Hangul}+(?:이|가)$`)
	reKOProgressiveGapStop       = regexp.MustCompile(`(?:중|도중|과정|상태|상황)에?$`)
	reKONegatedProgressiveFollow = regexp.MustCompile(`^(?:는|도|만)?\s*(?:않|말|마)`)
	reKOLeftProgressiveAdverb    = regexp.MustCompile(`(?:^|[\s,(])(?:이미|벌써|아직|계속|한창)\s+`)
	reKOAdnominalTargetLead      = regexp.MustCompile(`(?i)^(?:(?:(` + quotedTokenPattern + `|[a-z0-9][a-z0-9._-]*)(?:\([^)]*\))?\s*(?:공인\s*ip|플로팅\s*ip|플로팅|가상머신|인스턴스|파드|컨테이너|워크로드|서브넷|볼륨|디스크|vpc|vm|pod|subnet|volume|disk|pvc|storage|fip|floating[\s-]+ip)(?:\([^)]*\))?|(?:공인\s*ip|플로팅\s*ip|플로팅|가상머신|인스턴스|파드|컨테이너|워크로드|서브넷|볼륨|디스크|vpc|vm|pod|subnet|volume|disk|pvc|storage|fip|floating[\s-]+ip)\s+(` + quotedTokenPattern + `|[a-z0-9][a-z0-9._-]*)(?:\([^)]*\))?)(을|를|에|에서|으로|로|의|이|가|은|는|도|만)?|(` + quotedTokenPattern + `|[a-z0-9][a-z0-9_-]*-[a-z0-9._-]*)(?:\([^)]*\))?(을|를|에|에서|으로|로))(?:\s|$|[.,;!?])`)
	reKOAdnominalBareTarget      = regexp.MustCompile(`(?i)^([a-z0-9][a-z0-9._-]*)(?:\([^)]*\))?(을|를|에|에서|으로|로)(?:\s|$|[.,;!?])`)
	reKOAfterTargetRef           = regexp.MustCompile(`(?i)^(?:참고|참조|비교|기준|따라|복제|모방|미러링|활용|기반|처럼|대신|말고|제외)`)
	reKOLeftTargetID             = regexp.MustCompile(`(?i)(?:(` + quotedTokenPattern + `|[a-z0-9][a-z0-9._-]*)(?:\([^)]*\))?\s*(?:공인\s*ip|플로팅\s*ip|플로팅|가상머신|인스턴스|파드|컨테이너|워크로드|서브넷|볼륨|디스크|vpc|vm|pod|subnet|volume|disk|pvc|storage|fip|floating[\s-]+ip)|(?:공인\s*ip|플로팅\s*ip|플로팅|가상머신|인스턴스|파드|컨테이너|워크로드|서브넷|볼륨|디스크|vpc|vm|pod|subnet|volume|disk|pvc|storage|fip|floating[\s-]+ip)\s+(` + quotedTokenPattern + `|[a-z0-9][a-z0-9._-]*)|(` + quotedTokenPattern + `|[a-z0-9][a-z0-9._-]*)(?:\([^)]*\))?(?:을|를))`)
	reSameSubWLEN                = regexp.MustCompile(`(?i)(?:same\s+(?:subnet|network)\s+(?:as|like)\s+(?:the\s+)?(?:(?:vm|virtual\s*machine|pod|workload|instance)\s+)?([a-z0-9][a-z0-9_-]*)|(?:using|to|into)\s+(?:the\s+)?(?:(?:vm|virtual\s*machine|pod|workload|instance)\s+)?([a-z0-9][a-z0-9_-]*)'s\s+(?:subnet|network))\b`)
	reSameSubWLKO                = regexp.MustCompile(`(?i)([a-z0-9][a-z0-9_-]*)(?:과|와|랑|이랑)\s*(?:같은|동일한)\s*(?:서브넷|네트워크)|([a-z0-9][a-z0-9_-]*)(?:이|가)\s*(?:있는|속한|사용하는|쓰는|연결된)\s*(?:서브넷|네트워크)|([a-z0-9][a-z0-9_-]*)(?:의)?\s*(?:서브넷|네트워크)`)
	reMutENVerb                  = regexp.MustCompile(`(?i)\b(?:move|rewire|update|patch|modify|change|attach|migrate|switch|reconnect|rebind|assign|set|resize|scale(?:\s+(?:up|down))?|expand|extend|grow|shrink|edit|configure)\s+(?:(?:the|this|that|my|existing|current)\s+)?(?:(?:vm|virtual\s*machine|pod|workload|instance)\s+)?([a-z0-9][a-z0-9_-]*)(?:'s)?\b`)
	reMutENOf                    = regexp.MustCompile(`(?i)\b(?:nic|interface|eth\d+|net\d+|ens\d+)\s+(?:[a-z0-9][a-z0-9._-]*\s+)?(?:of|on|for)\s+(?:(?:the\s+)?(?:vm|virtual\s*machine|pod|workload|instance)\s+)?([a-z0-9][a-z0-9_-]*)\b`)
	reMutKONICObj                = regexp.MustCompile(`(?i)([a-z0-9][a-z0-9_-]*)(?:의\s*(?:(?:nic|interface|인터페이스|vcpu|cpu|ram|memory|메모리)\s+)?[a-z0-9][a-z0-9._-]*|[ \t]+(?:(?:nic|interface|인터페이스|vcpu|cpu|ram|memory|메모리)\s+)?[a-z0-9][a-z0-9._-]*)\s*(?:을|를)(?:\s|$|[.,;])`)
	reMutKOSpec                  = regexp.MustCompile(`(?i)([a-z0-9][a-z0-9_-]*)(?:의|[ \t]+)\s*(?:vcpu|cpu|ram|memory|메모리|스펙|nic|인터페이스|eth\d+|net\d+|ens\d+)\b`)
	reMutKOObj                   = regexp.MustCompile(`(?i)([a-z0-9][a-z0-9_-]*)(?:을|를)(?:\s|$|[.,;])`)
	reResourceNounID             = regexp.MustCompile(`(?i)\b(?:vm|virtual\s*machine|pod|container|function|workload|instance|vpc|subnet|volume|disk|pvc|storage|floating[\s-]+ip|fip)\s+([a-z0-9][a-z0-9._-]*)\b`)
	reHardClauseSplit            = regexp.MustCompile(`(?i)\s*(?:;|&&|\bthen\b|\bbut\b|\bhowever\b|\bwhereas\b|\bwhile\b|\.\s+|\s+그리고\s+|\s+하지만\s+|\s+그러나\s+)\s*`)
	reKoreanProtectiveConj       = regexp.MustCompile(`(\p{Hangul}+지\s*(?:말고|마시고|않고|말며|않으며|않으면서|않은\s*채(?:로)?)|(?:유지|보존|남기|남겨|놔두)(?:하고|하며|하면서|해두고|두고)|(?:제외|배제)(?:하고|하며|하면서|해\s*(?:두고|놓고|주고|주시고)|한\s*채(?:로)?|해서|하시고|시키고)|그대로\s+두고|` + koShortNegLeftBoundaryPattern + `(?:(?:절대|결코|따로|새로)\s+)?(?:안|못)\s*(?:만들|만드|생성하|추가하|배포하|구축하|설치하|할당하|발급하|삭제하|제거하|해제하|폐기하|수정하|변경하|건드리)(?:고|시(?:고|며|면서)|며|면서)|(?:생성|추가|배포|구축|설치|할당|발급|삭제|제거|해제|폐기|수정|변경)(?:은|는|도|만)?\s*안\s*하(?:고|시(?:고|며|면서)|며|면서)|` + koNegatedDesireStemPattern + koNegatedDesireClauseEndingPattern + `)\s+`)
	reLeadingENSubordNeg         = regexp.MustCompile(`(?i)^(?:without|instead\s+of|rather\s+than)\s+(?:ever\s+)?[a-z]+ing\b`)
	reLeadingENImperativeVerb    = regexp.MustCompile(`(?i)^(?:please\s+)?(?:delete|remove|destroy|drop|release|terminate|purge|create|add|launch|deploy|provision|make|update|resize|scale|patch|modify|move|rewire)\b`)
	reKoreanAdnomOrQuoteFollow   = regexp.MustCompile(`^(?:한|하는|하던|하신|했던|하셨던|된|되는|되었던|됐던|말한|말하는|말하던|알려진|둔|두신|놓은|놓으신|보이\p{Hangul}*|채(?:로)?)(?:\s|$|[.,;])`)
	reKoreanAuxFollow            = regexp.MustCompile(`^(?:싶(?:지(?:는|도|만|야|가|를|조차|마저)?|진|질)\s*않\p{Hangul}*|있\p{Hangul}*|계(?:시\p{Hangul}+|신\p{Hangul}*|실\p{Hangul}*|셨\p{Hangul}*|십\p{Hangul}*|셔\p{Hangul}*|세\p{Hangul}*)|않\p{Hangul}*|말(?:았|겠)\p{Hangul}*|나(?:서\p{Hangul}*|면)|난\s*(?:후|뒤|다음|직후|이후)\p{Hangul}*)(?:\s|$|[.,;!?])`)
	reKORefusedDeleteVerb        = regexp.MustCompile(`(?:지우|지워\s*버리|없애|없애\s*버리|날리|날려\s*버리)(?:고\s*싶|지\s*(?:말|마|않)|면\s*안)`)
	reENRefusedDeleteVerb        = regexp.MustCompile(`(?i)\b(?:deleting|removing|destroying|dropping|releasing|terminating|purging)\b`)
	reENRefusedUpdateVerb        = regexp.MustCompile(`(?i)\b(?:updating|resizing|scaling|patching|modifying|changing|moving|rewiring)\b`)
	reSoftCoord                  = regexp.MustCompile(`(?i)(?:,\s*|\s+\band\b\s+|\s+및\s+|\s+하고\s+)`)
	reKoreanVerbHago             = regexp.MustCompile(`(?i)(\p{Hangul}+하고)\s+`)
	reStandaloneInstead          = regexp.MustCompile(`(?i)\binstead\b(?:\s*,)?`)
	reOfPrefix                   = regexp.MustCompile(`(?i)^\s+of\b`)
	reKoreanDaesin               = regexp.MustCompile(`\s+대신(?:에)?(?:\s+|$)`)
	reListBulletPrefix           = regexp.MustCompile(`^(?:[-*+•·])\s+`)
	reListNumberPrefix           = regexp.MustCompile(`^\d+[.)]\s+`)
	reHardContrastStart          = regexp.MustCompile(`(?i)^(?:but|however|whereas)\b|^instead\b(?:\s*,|\s+[^o]|\s+o[^f]|\s*$)|^(?:하지만|그러나)(?:\s|$)`)
	reTrailingCoordWord          = regexp.MustCompile(`(?i)(?:^|[\s,])(?:and|or|nor|instead\s+of|rather\s+than|without|except|excluding|및|그리고|또는|혹은|이거나|거나|대신(?:에)?)$`)
	reStartCoordOrSubord         = regexp.MustCompile(`(?i)^(?:,|and\b|or\b|nor\b|instead\s+of\b|rather\s+than\b|without\b|except\b|excluding\b|leaving\b|keeping\b|preserving\b|retaining\b|및\b|또는\b|혹은\b)|^(?:및|또는|혹은|대신)\s+`)
	reKOSentenceEnding           = regexp.MustCompile(`(?:해\s*줘|해줘|해\s*주세요|해주세요|하세요|하십시오|해라|하라|줘|주세요)[.!?]?$`)
	reKOClosedProtEnding         = regexp.MustCompile(`(?:금지|불가|말고|마시고|않고|마세요|말아줘|말아|하지\s*마|안\s*돼|안\s*됨|안됨|유지|보존|제외)[.!?]?$`)
	reKOContrastiveTopic         = regexp.MustCompile(`(?i)^(?:(?:공인\s*ip|플로팅\s*ip|플로팅|가상머신|인스턴스|파드|컨테이너|워크로드|서브넷|볼륨|디스크|vpc|vm|pod|subnet|volume)\s+)?[a-z0-9][a-z0-9._-]*(?:\s+(?:공인\s*ip|플로팅\s*ip|플로팅|가상머신|인스턴스|파드|컨테이너|워크로드|서브넷|볼륨|디스크|vpc|vm|pod|subnet|volume))?(?:은|는)\s+`)
	reKOHanunDaesin              = regexp.MustCompile(`하는$`)
	reKOConnectiveGo             = regexp.MustCompile(`\p{Hangul}+고$`)
	reAndOrThenWhile             = regexp.MustCompile(`(?i)\s+(?:then|while)\s+|\s+&&\s+|\s+그리고\s+`)
	reKOLocativeScopeCore        = regexp.MustCompile(`(?i)(?:(` + koScopeKindNounPattern + `)\s+)?["“'‘` + "`" + `]?([a-z0-9][a-z0-9._-]*)["”'’` + "`" + `]?(?:\s*(` + koScopeKindNounPattern + `))?(?:\s*(?:의\s*)?(` + koScopeLocMarkerPattern + `))?(?:(` + koScopeLocParticlePattern + `)|(` + koScopeEParticlePattern + `))`)
	reKOOwnedResourceKind        = regexp.MustCompile(`(?i)(?:공인\s*ip|플로팅\s*ip|플로팅|floating[\s-]+ip|fip|볼륨|디스크|volume|disk|pvc|storage|nic|인터페이스|interface)`)
	reKORefusedTargetParticle    = regexp.MustCompile(`(?i)(?:(` + koTargetKindNounPattern + `)\s+)?(["“'‘` + "`" + `])?([a-z0-9][a-z0-9._-]*)(?:["”'’` + "`" + `])?(?:\s*(?:(의)|(?:이)?라는|인)?\s*(` + koTargetKindNounPattern + `))?(?:\s*\(([^()\n]*)\))?(?:을|를|은|는|만|도)`)
	reKORefusedTargetBare        = regexp.MustCompile(`(?i)(?:(` + koTargetKindNounPattern + `)\s+)?(["“'‘` + "`" + `])?([a-z0-9][a-z0-9._-]*)(?:["”'’` + "`" + `])?(?:\s*(?:(의)|(?:이)?라는|인)?\s*(` + koTargetKindNounPattern + `))?(?:\s*\(([^()\n]*)\))?\s+(?:(?:지금|바로|즉시|완전히|영구|우선|먼저|다시|절대|절대로|결코|따로|새로|아직|당분간|일단|좀)\s+)*(?:(?:안|못)\s*(?:만들|만드|생성|추가|배포|구축|설치|할당|발급|삭제|제거|해제|폐기|지우|지워|없애|날리|수정|변경|확장|이동|연결|재배치|건드리)|(?:만들|만드|생성|추가|배포|구축|설치|할당|발급|삭제|제거|해제|폐기|지우|지워|없애|날리|수정|변경|확장|이동|연결|재배치|건드리)(?:하지\s*(?:말|마|않)|지\s*(?:말|마|않)|고\s*싶|면\s*안|(?:은|는|도|만)?\s*안\s*하|\s*(?:금지|불가|제외|배제|대신))|(?:유지|보존|남기|남겨|놔두|그대로|제외|배제)|(?:삭제|제거|생성|추가|배포|수정|변경)\s*(?:목록|대상|후보|리스트))`)
	reKOWorkloadOwnedRefused     = regexp.MustCompile(`(?i)(["“'‘` + "`" + `])?([a-z0-9][a-z0-9._-]*)(?:["”'’` + "`" + `])?(?:에서는|에서도|에서만|에서|에선)`)
	reENRefusedActionObj         = regexp.MustCompile(`(?i)\b(?:delete|deleting|remove|removing|destroy|destroying|drop|dropping|release|releasing|terminate|terminating|purge|purging|create|creating|deploy|deploying|add|adding|launch|launching|provision|provisioning|make|making|allocate|allocating|spin\s+up|spinning\s+up|request|requesting|issue|issuing|boot|booting|update|updating|modify|modifying|change|changing|resize|resizing|scale|scaling|move|moving|touch|touching|keep|keeping|preserve|preserving|retain|retaining|leave|leaving|exclude|excluding|skip|skipping|avoid|avoiding)\s+(?:(?:the|this|that|my|a|an|new|newly|recently|previously|already|just|created|deployed|provisioned|added|allocated|launched|booted|made|existing|attached|old|unused|orphaned|current|target|specified)\s+)*(?:((?:floating[\s-]+ip|fip|volume|disk|nic|interface))\s+(?:on|of|for|from)\s+(?:the\s+)?(?:(?:vm|virtual[\s-]+machine|pod|workload|instance)\s+)?|(` + enRefusedKindPattern + `)\s+)?(?:(?:named|called|name)\s+)?(["“'‘` + "`" + `])?([a-z0-9][a-z0-9._-]*)(?:["”'’` + "`" + `])?(?:'s\s+(?:floating[\s-]+ip|fip|volume|disk|nic|interface))?\b`)
)

func normalizePromptText(prompt string) string {
	s := strings.ReplaceAll(prompt, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	var b strings.Builder
	b.Grow(len(s))
	openSingleSmart := 0
	for i := 0; i < len(s); {
		r, w := utf8.DecodeRuneInString(s[i:])
		switch r {
		case '‘':
			openSingleSmart++
			b.WriteRune(r)
		case '’':
			if openSingleSmart > 0 {
				openSingleSmart--
				b.WriteRune(r)
			} else {
				b.WriteByte('\'')
			}
		default:
			b.WriteRune(r)
		}
		i += w
	}
	return b.String()
}

type markdownLine struct {
	quoteDepth int
	indent     int
	text       string
	bare       string
	isListItem bool
}

func parseMarkdownLine(raw string) markdownLine {
	i := 0
	leadIndent := 0
	for i < len(raw) {
		if raw[i] == ' ' {
			leadIndent++
			i++
			continue
		}
		if raw[i] == '\t' {
			leadIndent += 4
			i++
			continue
		}
		break
	}
	quoteDepth := 0
	indent := leadIndent
	if i < len(raw) && raw[i] == '>' {
		indent = 0
		for i < len(raw) && raw[i] == '>' {
			quoteDepth++
			i++
			j := i
			for j < len(raw) && (raw[j] == ' ' || raw[j] == '\t') {
				j++
			}
			if j < len(raw) && raw[j] == '>' {
				i = j
				continue
			}
			if i < len(raw) && raw[i] == ' ' {
				i++
			}
			break
		}
		for i < len(raw) {
			if raw[i] == ' ' {
				indent++
				i++
				continue
			}
			if raw[i] == '\t' {
				indent += 4
				i++
				continue
			}
			break
		}
	}
	text := strings.TrimSpace(raw[i:])
	if text == "" {
		return markdownLine{quoteDepth: quoteDepth}
	}
	bare, isItem := stripLeadingListMarker(text)
	return markdownLine{
		quoteDepth: quoteDepth,
		indent:     indent,
		text:       text,
		bare:       bare,
		isListItem: isItem,
	}
}

func nextNonBlankLineAtQuoteDepth(lines []string, startIdx, quoteDepth int) (markdownLine, bool) {
	for j := startIdx; j < len(lines); j++ {
		ml := parseMarkdownLine(lines[j])
		if ml.text == "" {
			if ml.quoteDepth < quoteDepth {
				return markdownLine{}, false
			}
			continue
		}
		if ml.quoteDepth < quoteDepth {
			return markdownLine{}, false
		}
		return ml, true
	}
	return markdownLine{}, false
}

func stripLeadingListMarker(line string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	if reListBulletPrefix.MatchString(trimmed) {
		return strings.TrimSpace(reListBulletPrefix.ReplaceAllString(trimmed, "")), true
	}
	if reListNumberPrefix.MatchString(trimmed) {
		return strings.TrimSpace(reListNumberPrefix.ReplaceAllString(trimmed, "")), true
	}
	return trimmed, false
}

func endsWithContinuationConnector(cur string) bool {
	trimmed := strings.TrimSpace(cur)
	if trimmed == "" {
		return false
	}
	if strings.HasSuffix(trimmed, ",") || strings.HasSuffix(trimmed, ":") || strings.HasSuffix(trimmed, "/") {
		return true
	}
	low := strings.ToLower(trimmed)
	if reTrailingCoordWord.MatchString(low) {
		return true
	}
	if strings.HasSuffix(trimmed, "하고") && !hasClosedKoreanProtectiveEnding(trimmed) {
		return true
	}
	return false
}

func endsWithHardSentenceTerminator(cur string) bool {
	trimmed := strings.TrimSpace(cur)
	if trimmed == "" {
		return false
	}
	last := trimmed[len(trimmed)-1]
	if last == ';' || last == '.' || last == '!' || last == '?' {
		return true
	}
	return reKOSentenceEnding.MatchString(trimmed)
}

func hasClosedKoreanProtectiveEnding(cur string) bool {
	trimmed := strings.TrimSpace(cur)
	if trimmed == "" {
		return false
	}
	if reKOClosedProtEnding.MatchString(trimmed) {
		return true
	}
	return reKoreanProtectiveConj.MatchString(trimmed + " ")
}

func startsWithHardContrastive(line string) bool {
	return reHardContrastStart.MatchString(strings.TrimSpace(line))
}

func startsWithContinuationOrSubordinate(line string) bool {
	return reStartCoordOrSubord.MatchString(strings.TrimSpace(line))
}

func isASCIIWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func hasClosingQuoteAhead(s string, start int, quote rune) bool {
	if start >= len(s) {
		return false
	}
	if quote == '\'' {
		for i := start; i < len(s); {
			r, w := utf8.DecodeRuneInString(s[i:])
			if r == '\'' {
				nextIdx := i + w
				if nextIdx >= len(s) || !isASCIIWordByte(s[nextIdx]) {
					return true
				}
			}
			i += w
		}
		return false
	}
	return strings.IndexRune(s[start:], quote) >= 0
}

func computeDelimiterDepths(s string) []int {
	depths := make([]int, len(s))
	depth := 0
	var activeQuote rune
	for i := 0; i < len(s); {
		r, w := utf8.DecodeRuneInString(s[i:])
		if w < 1 {
			w = 1
		}
		if activeQuote != 0 {
			isClose := false
			if r == activeQuote {
				if activeQuote == '\'' {
					nextIdx := i + w
					if nextIdx >= len(s) || !isASCIIWordByte(s[nextIdx]) || !hasClosingQuoteAhead(s, nextIdx, '\'') {
						isClose = true
					}
				} else {
					isClose = true
				}
			}
			if isClose {
				activeQuote = 0
				for b := 0; b < w && i+b < len(s); b++ {
					depths[i+b] = depth
				}
			} else {
				for b := 0; b < w && i+b < len(s); b++ {
					depths[i+b] = depth + 1
				}
			}
			i += w
			continue
		}
		if r == ')' || r == ']' || r == '}' || r == '）' || r == '」' || r == '』' || r == '”' || r == '’' {
			if depth > 0 {
				depth--
			}
		}
		for b := 0; b < w && i+b < len(s); b++ {
			depths[i+b] = depth
		}
		switch r {
		case '(', '[', '{', '（', '「', '『', '“', '‘':
			depth++
		case '"', '`':
			if hasClosingQuoteAhead(s, i+w, r) {
				activeQuote = r
			}
		case '\'':
			if (i == 0 || !isASCIIWordByte(s[i-1])) && hasClosingQuoteAhead(s, i+w, '\'') {
				activeQuote = '\''
			}
		}
		i += w
	}
	return depths
}

func unclosedDelimiterDepth(s string) int {
	depth := 0
	dblCount := 0
	tickCount := 0
	for _, r := range s {
		switch r {
		case '(', '[', '{', '（', '「', '『', '“', '‘':
			depth++
		case ')', ']', '}', '）', '」', '』', '”', '’':
			if depth > 0 {
				depth--
			}
		case '"':
			dblCount++
		case '`':
			tickCount++
		}
	}
	if dblCount%2 == 1 {
		depth++
	}
	if tickCount%2 == 1 {
		depth++
	}
	return depth
}

func stripTrailingListTerminators(item string) string {
	return strings.TrimSpace(strings.TrimRight(strings.TrimSpace(item), ".;!?"))
}

func neutralizeProhibitedItemSeparators(item string) string {
	cur := stripTrailingListTerminators(item)
	if cur == "" {
		return ""
	}
	for {
		depths := computeDelimiterDepths(cur)
		replaced := false
		for i := 0; i < len(cur); i++ {
			if depths[i] > 0 {
				continue
			}
			if cur[i] == ';' {
				rest := strings.TrimLeft(cur[i+1:], " \t")
				if rest != "" && startsWithHardContrastive(rest) {
					continue
				}
				cur = strings.TrimSpace(cur[:i]) + ", " + rest
				replaced = true
				break
			}
			if (cur[i] == '.' || cur[i] == '!' || cur[i] == '?') && i+1 < len(cur) && (cur[i+1] == ' ' || cur[i+1] == '\t') {
				rest := strings.TrimLeft(cur[i+1:], " \t")
				if rest != "" && startsWithHardContrastive(rest) {
					continue
				}
				cur = strings.TrimSpace(cur[:i]) + ", " + rest
				replaced = true
				break
			}
		}
		if !replaced {
			break
		}
	}
	return strings.TrimSpace(cur)
}

func isProhibitionListHeader(cur string, tctx *TenantContext) bool {
	return hasOpenEnglishNegationScope(cur, tctx) || isClauseNegatedOrProtective(cur, tctx) || isOpenNegationLead(cur, tctx)
}

func isListIntroCue(cur string) bool {
	trimmed := strings.TrimSpace(cur)
	if strings.HasSuffix(trimmed, ":") {
		return true
	}
	low := strings.ToLower(trimmed)
	return containsAnyWholeWord(low, "following", "below", "listed", "these") ||
		containsAny(trimmed, "다음", "아래", "목록")
}

func isListProhibitionIntro(cur string, tctx *TenantContext) bool {
	return isProhibitionListHeader(cur, tctx) || strings.HasSuffix(strings.TrimSpace(cur), ":")
}

func paragraphRequiresJoinAhead(lines []string, startIdx int, cur string, inList bool, prevEndedHard bool, curQuoteDepth int, listBaseIndent int, hasListBaseIndent bool, tctx *TenantContext) bool {
	if !inList && (endsWithHardSentenceTerminator(cur) || hasClosedKoreanProtectiveEnding(cur)) {
		return false
	}
	if inList && prevEndedHard {
		if startIdx >= len(lines) {
			return false
		}
		firstML := parseMarkdownLine(lines[startIdx])
		firstIsIndented := !firstML.isListItem && firstML.quoteDepth >= curQuoteDepth && hasListBaseIndent && firstML.indent > listBaseIndent
		if !firstML.isListItem && !firstIsIndented {
			return false
		}
	}
	for j := startIdx; j < len(lines); j++ {
		ml := parseMarkdownLine(lines[j])
		if ml.text == "" || ml.quoteDepth < curQuoteDepth {
			break
		}
		if startsWithHardContrastive(ml.text) {
			break
		}
		if reLeadingOrNor.MatchString(ml.bare) {
			return true
		}
		if (hasTrailingClauseFinalProhibition(ml.bare, tctx) || reStandaloneProhibTail.MatchString(strings.ToLower(ml.bare))) &&
			!reKOContrastiveTopic.MatchString(ml.bare) {
			return true
		}
		if ml.isListItem || (hasListBaseIndent && ml.indent > listBaseIndent) {
			continue
		}
		if endsWithHardSentenceTerminator(ml.text) || hasClosedKoreanProtectiveEnding(ml.text) {
			break
		}
	}
	return false
}

func isOpenNegationLead(cur string, tctx *TenantContext) bool {
	trimmed := strings.TrimSpace(cur)
	if trimmed == "" || hasExplicitActionKeywordWithContext(trimmed, tctx) {
		return false
	}
	low := strings.ToLower(trimmed)
	return hasEnglishNegationPrefix(low) || containsAny(trimmed, "절대", "절대로", "결코")
}

func appendJoinedLine(cur, next string, tctx *TenantContext) string {
	trimmedCur := strings.TrimSpace(cur)
	trimmedNext := strings.TrimSpace(next)
	if trimmedCur == "" {
		return trimmedNext
	}
	if strings.HasSuffix(trimmedCur, ":") || strings.HasSuffix(trimmedCur, ",") {
		return trimmedCur + " " + trimmedNext
	}
	if endsWithContinuationConnector(trimmedCur) || isOpenNegationLead(trimmedCur, tctx) || startsWithContinuationOrSubordinate(trimmedNext) || reStandaloneProhibTail.MatchString(strings.ToLower(trimmedNext)) {
		if strings.HasPrefix(trimmedNext, ",") {
			return trimmedCur + trimmedNext
		}
		return trimmedCur + " " + trimmedNext
	}
	return trimmedCur + ", " + trimmedNext
}

func joinListAndScopedLines(src string, tctx *TenantContext) []string {
	lines := strings.Split(src, "\n")
	var blocks []string
	cur := ""
	sawBlank := false
	curListProhibited := false
	curColonHeader := false
	inListItems := false
	prevItemEndedHard := false
	negScopeActive := false
	curQuoteDepth := 0
	listBaseIndent := 0
	hasListBaseIndent := false
	vetoCheckedUntil := -1
	vetoCached := false

	startNewBlock := func(ml markdownLine) {
		cur = ml.bare
		sawBlank = false
		inListItems = ml.isListItem
		curQuoteDepth = ml.quoteDepth
		hasListBaseIndent = ml.isListItem
		if ml.isListItem {
			listBaseIndent = ml.indent
		} else {
			listBaseIndent = 0
		}
		prevItemEndedHard = endsWithHardSentenceTerminator(ml.text)
		curListProhibited = isProhibitionListHeader(cur, tctx)
		curColonHeader = strings.HasSuffix(strings.TrimSpace(cur), ":")
		negScopeActive = hasOpenEnglishNegationScope(cur, tctx) || isOpenNegationLead(cur, tctx) || (curColonHeader && isClauseNegatedOrProtective(cur, tctx))
		vetoCheckedUntil = -1
		vetoCached = false
	}

	flush := func() {
		if strings.TrimSpace(cur) != "" {
			blocks = append(blocks, strings.TrimSpace(cur))
		}
		cur = ""
		sawBlank = false
		curListProhibited = false
		curColonHeader = false
		inListItems = false
		prevItemEndedHard = false
		negScopeActive = false
		curQuoteDepth = 0
		listBaseIndent = 0
		hasListBaseIndent = false
		vetoCheckedUntil = -1
		vetoCached = false
	}

	hasPendingDeleteVetoAhead := func(startIdx int) bool {
		if startIdx <= vetoCheckedUntil {
			return vetoCached
		}
		vetoCheckedUntil = startIdx
		vetoCached = false
		for k := startIdx; k < len(lines); k++ {
			nextML := parseMarkdownLine(lines[k])
			if nextML.text == "" || nextML.isListItem || nextML.quoteDepth != curQuoteDepth {
				vetoCheckedUntil = k
				vetoCached = false
				return false
			}
			st := buildClauseAtomStreamFull(nextML.bare, tctx)
			if len(st.atoms) == 0 || st.nextSigIdx[0] < 0 {
				vetoCheckedUntil = k
				continue
			}
			vetoCheckedUntil = k
			vetoCached = st.atoms[st.nextSigIdx[0]].class == atomClassVeto
			return vetoCached
		}
		return false
	}

	for i, raw := range lines {
		ml := parseMarkdownLine(raw)
		if ml.text == "" {
			if cur != "" {
				sawBlank = true
			}
			continue
		}
		if cur == "" {
			startNewBlock(ml)
			continue
		}

		if unclosedDelimiterDepth(cur) > 0 {
			cur = cur + " " + ml.text
			sawBlank = false
			prevItemEndedHard = endsWithHardSentenceTerminator(ml.text)
			if hasOpenEnglishNegationScope(ml.bare, tctx) || isOpenNegationLead(ml.bare, tctx) {
				negScopeActive = true
			}
			if isProhibitionListHeader(cur, tctx) {
				curListProhibited = true
			}
			continue
		}

		if ml.quoteDepth < curQuoteDepth {
			flush()
			startNewBlock(ml)
			continue
		}

		connectorEnd := endsWithContinuationConnector(cur) || isOpenNegationLead(cur, tctx)
		subordStart := startsWithContinuationOrSubordinate(ml.bare)
		lowBare := strings.ToLower(ml.bare)
		isProhibTail := (hasTrailingClauseFinalProhibition(ml.bare, tctx) || reStandaloneProhibTail.MatchString(lowBare)) &&
			!hasClosedKoreanProtectiveEnding(cur) && !reKOContrastiveTopic.MatchString(ml.bare)

		if !sawBlank && !ml.isListItem && ml.quoteDepth == curQuoteDepth && hasPendingDeleteOwnerAtEnd(cur, tctx) && hasPendingDeleteVetoAhead(i) {
			cur = strings.TrimSpace(cur) + "; " + strings.TrimSpace(ml.text)
			prevItemEndedHard = endsWithHardSentenceTerminator(ml.text)
			continue
		}

		if startsWithHardContrastive(ml.bare) && !connectorEnd {
			flush()
			startNewBlock(ml)
			continue
		}

		lookahead := !sawBlank && paragraphRequiresJoinAhead(lines, i, cur, inListItems, prevItemEndedHard, curQuoteDepth, listBaseIndent, hasListBaseIndent, tctx)
		isIndentedProhibCont := (curListProhibited || lookahead) && inListItems && !ml.isListItem &&
			ml.quoteDepth >= curQuoteDepth && hasListBaseIndent && ml.indent > listBaseIndent
		isBetweenProhibItems := false
		if (curListProhibited || lookahead) && inListItems && !ml.isListItem && !sawBlank &&
			ml.quoteDepth >= curQuoteDepth && !hasExplicitActionKeywordWithContext(ml.bare, tctx) {
			if nextML, ok := nextNonBlankLineAtQuoteDepth(lines, i+1, curQuoteDepth); ok && nextML.isListItem {
				isBetweenProhibItems = true
			}
		}
		if isIndentedProhibCont || isBetweenProhibItems {
			cur = neutralizeProhibitedItemSeparators(cur)
			itemText := neutralizeProhibitedItemSeparators(ml.bare)
			if itemText != "" {
				cur = appendJoinedLine(cur, itemText, tctx)
			}
			sawBlank = false
			prevItemEndedHard = endsWithHardSentenceTerminator(ml.text)
			continue
		}

		continueProhibList := ml.isListItem && curListProhibited && ml.quoteDepth >= curQuoteDepth && (inListItems || !prevItemEndedHard || isListIntroCue(cur))
		continueColonList := ml.isListItem && curColonHeader && !sawBlank && ml.quoteDepth >= curQuoteDepth && (inListItems || !prevItemEndedHard)
		if continueProhibList || continueColonList {
			if !inListItems && endsWithHardSentenceTerminator(cur) {
				cur = strings.TrimSpace(strings.TrimRight(strings.TrimSpace(cur), ".;!?")) + ":"
			}
			var itemText string
			if curListProhibited {
				itemText = neutralizeProhibitedItemSeparators(ml.bare)
			} else {
				itemText = stripTrailingListTerminators(ml.bare)
			}
			if itemText != "" {
				cur = appendJoinedLine(cur, itemText, tctx)
			}
			sawBlank = false
			inListItems = true
			if !hasListBaseIndent {
				hasListBaseIndent = true
				listBaseIndent = ml.indent
			}
			prevItemEndedHard = endsWithHardSentenceTerminator(ml.text)
			if hasOpenEnglishNegationScope(ml.bare, tctx) || isOpenNegationLead(ml.bare, tctx) {
				negScopeActive = true
			}
			if isProhibitionListHeader(cur, tctx) {
				curListProhibited = true
			}
			continue
		}

		if inListItems && !ml.isListItem && !connectorEnd && !subordStart && !reLeadingOrNor.MatchString(ml.bare) && !isProhibTail && !lookahead {
			if sawBlank || prevItemEndedHard || hasExplicitActionKeywordWithContext(ml.bare, tctx) {
				flush()
				startNewBlock(ml)
				continue
			}
		}

		if (endsWithHardSentenceTerminator(cur) || (inListItems && prevItemEndedHard)) &&
			!(negScopeActive && reLeadingOrNor.MatchString(ml.bare)) &&
			!lookahead &&
			!(inListItems && !sawBlank && reStandaloneProhibTail.MatchString(lowBare)) {
			flush()
			startNewBlock(ml)
			continue
		}

		ruleA := connectorEnd
		ruleB := !sawBlank && subordStart && !hasClosedKoreanProtectiveEnding(cur)
		ruleC := ml.isListItem && curListProhibited && ml.quoteDepth >= curQuoteDepth
		ruleD := !sawBlank && negScopeActive && (hasDeleteAction(ml.bare, tctx) || !hasExplicitActionKeywordWithContext(ml.bare, tctx) || ml.isListItem || isClauseNegatedOrProtective(ml.bare, tctx))
		ruleE := !sawBlank && isProhibTail

		if ruleA || ruleB || ruleC || ruleD || ruleE || lookahead {
			if inListItems && (lookahead || ruleE) {
				cur = neutralizeProhibitedItemSeparators(cur)
			}
			if ruleC || ml.isListItem {
				nextItem := ml.bare
				if curListProhibited || lookahead {
					nextItem = neutralizeProhibitedItemSeparators(ml.bare)
				}
				cur = appendJoinedLine(cur, nextItem, tctx)
				inListItems = true
				if !hasListBaseIndent {
					hasListBaseIndent = true
					listBaseIndent = ml.indent
				}
			} else {
				cur = appendJoinedLine(cur, ml.text, tctx)
			}
			sawBlank = false
			prevItemEndedHard = endsWithHardSentenceTerminator(ml.text)
			if hasOpenEnglishNegationScope(ml.bare, tctx) || isOpenNegationLead(ml.bare, tctx) {
				negScopeActive = true
			}
			if isProhibitionListHeader(cur, tctx) {
				curListProhibited = true
			}
			continue
		}

		flush()
		startNewBlock(ml)
	}
	flush()
	return blocks
}

func splitByStandaloneInsteadWithScope(piece string, tctx *TenantContext) []string {
	trimmed := strings.TrimSpace(piece)
	if trimmed == "" {
		return nil
	}
	if !mayHaveInsteadSeparator(trimmed) {
		return []string{trimmed}
	}
	st := buildClauseAtomStream(trimmed, tctx)
	if len(st.atoms) == 0 {
		return nil
	}
	if len(st.atoms) == 1 {
		if st.leadingSep.hasInstead {
			if rest := strings.TrimSpace(st.src[st.leadingSep.insteadEnd:]); rest != "" {
				return []string{rest}
			}
		}
		return []string{st.src}
	}
	var out []string
	clauseStartByte := 0
	if st.leadingSep.hasInstead {
		clauseStartByte = st.leadingSep.insteadEnd
	}
	pendingDeleteOwner := false
	for j := 0; j < len(st.seps); j++ {
		a := st.atoms[j]
		switch a.class {
		case atomClassProtective:
			pendingDeleteOwner = false
		case atomClassIndepAction:
			pendingDeleteOwner = a.hasDelVerb
		}
		sep := st.seps[j]
		if !sep.hasInstead {
			continue
		}
		k := st.nextSigIdx[j+1]
		if pendingDeleteOwner && k >= 0 && st.atoms[k].class == atomClassVeto {
			continue
		}
		if left := strings.TrimSpace(st.src[clauseStartByte:sep.insteadStart]); left != "" {
			out = append(out, left)
		}
		clauseStartByte = sep.insteadEnd
		pendingDeleteOwner = false
	}
	if tail := strings.TrimSpace(st.src[clauseStartByte:]); tail != "" {
		out = append(out, tail)
	}
	return out
}

func splitByKoreanDaesinWithScope(segment string, tctx *TenantContext) []string {
	cur := strings.TrimSpace(segment)
	if cur == "" {
		return nil
	}
	var out []string
	for {
		depths := computeDelimiterDepths(cur)
		var loc []int
		for _, m := range reKoreanDaesin.FindAllStringIndex(cur, -1) {
			if m[0] < len(depths) && depths[m[0]] == 0 {
				loc = m
				break
			}
		}
		if len(loc) != 2 {
			out = append(out, cur)
			break
		}
		left := strings.TrimSpace(cur[:loc[0]])
		right := strings.TrimSpace(cur[loc[1]:])
		if isRestrictiveOrDependentRightDeletion(left, right, tctx) {
			out = append(out, cur)
			break
		}
		if left == "" {
			if right != "" {
				out = append(out, right)
			}
			break
		}
		if right == "" {
			out = append(out, left)
			break
		}
		leftClosed := isClauseNegatedOrProtective(left, tctx) ||
			endsWithHardSentenceTerminator(left) ||
			reKOConnectiveGo.MatchString(left)
		if !leftClosed && !reKOHanunDaesin.MatchString(left) && !hasActionOrProtectiveCue(right, tctx) {
			out = append(out, cur)
			break
		}
		if !leftClosed {
			cur = right
			continue
		}
		out = append(out, left)
		cur = right
	}
	return out
}

func leadingHardClauseSegment(right string, tctx *TenantContext) string {
	trimmed := strings.TrimSpace(right)
	if trimmed == "" {
		return ""
	}
	if idx := strings.IndexByte(trimmed, '\n'); idx >= 0 {
		trimmed = strings.TrimSpace(trimmed[:idx])
	}
	for _, sub := range splitByKoreanDaesinWithScope(trimmed, tctx) {
		for _, st := range splitByStandaloneInsteadWithScope(sub, tctx) {
			parts := splitByHardSeparatorsWithScope(st, tctx)
			if len(parts) > 0 && strings.TrimSpace(parts[0]) != "" {
				return strings.TrimSpace(parts[0])
			}
		}
	}
	return trimmed
}

func hasLeadingAffirmativeContinuation(right string, tctx *TenantContext) bool {
	firstSeg := leadingHardClauseSegment(right, tctx)
	if firstSeg == "" {
		return false
	}
	subs := splitCommaIfActionClausesWithContext(firstSeg, tctx)
	if len(subs) == 0 {
		return false
	}
	aff, ok := sanitizeAffirmativeClause(subs[0], tctx)
	return ok && hasExplicitActionKeywordWithContext(aff, tctx)
}

func hasCompoundLatinToken(s string) bool {
	for _, m := range reKorTarget.FindAllString(strings.ToLower(s), -1) {
		if isCompoundIdentifier(m) && !isStopToken(m) && !isSpecToken(m) {
			return true
		}
	}
	return false
}

func isKOLocativeLeftBound(s string, pos int) bool {
	if pos <= 0 {
		return true
	}
	r, _ := utf8.DecodeLastRuneInString(s[:pos])
	switch r {
	case ' ', '\t', '\n', ',', ';', '(', '[', '{', '"', '“', '\'', '‘', '`':
		return true
	default:
		return false
	}
}

func isKOLocativeRightBound(s string, end int) bool {
	if end >= len(s) {
		return true
	}
	r, _ := utf8.DecodeRuneInString(s[end:])
	switch r {
	case ' ', '\t', '\n', '.', ',', ';', ')', ']', '}', '"', '”', '\'', '’', '`':
		return true
	default:
		return false
	}
}

func isScopeContainerToken(tok string, tctx *TenantContext) bool {
	if tctx == nil || tok == "" {
		return false
	}
	if strings.TrimSpace(tctx.TenantID) != "" && strings.EqualFold(tok, strings.TrimSpace(tctx.TenantID)) {
		return true
	}
	return findVPCContext(tctx, tok) != nil || findSubnetContext(tctx, tok) != nil
}

func stripKoreanLocativeQualifiers(seg string, tctx *TenantContext) string {
	matches := reKOLocativeScopeCore.FindAllStringSubmatchIndex(seg, -1)
	if len(matches) == 0 {
		return seg
	}
	var b strings.Builder
	b.Grow(len(seg))
	last := 0
	for _, m := range matches {
		if len(m) < 14 || m[0] < last {
			continue
		}
		if !isKOLocativeLeftBound(seg, m[0]) || !isKOLocativeRightBound(seg, m[1]) {
			continue
		}
		tok := strings.ToLower(strings.TrimSpace(seg[m[4]:m[5]]))
		hasKindNoun := m[2] >= 0 || m[6] >= 0
		hasLocMarker := m[8] >= 0
		hasEseParticle := m[10] >= 0
		hasEParticle := m[12] >= 0
		if hasEParticle && !hasEseParticle && !hasKindNoun && !hasLocMarker && !isScopeContainerToken(tok, tctx) {
			continue
		}
		if !hasKindNoun && !hasLocMarker && tctx != nil && findWorkloadContext(tctx, tok) != nil && reKOOwnedResourceKind.MatchString(seg[m[1]:]) {
			continue
		}
		b.WriteString(seg[last:m[0]])
		b.WriteString(" , ")
		last = m[1]
	}
	b.WriteString(seg[last:])
	return strings.TrimSpace(b.String())
}

func isEligibleRefusedTargetToken(raw string, quoted, hasExplicitKind bool, tctx *TenantContext) bool {
	low := strings.ToLower(strings.TrimSpace(raw))
	if low == "" || isStopToken(low) || isSpecToken(low) || isActionWordToken(low) {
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
	if quoted || isContextKnownResourceName(low, tctx) || isCompoundIdentifier(low) {
		return true
	}
	return hasExplicitKind && !isDisallowedDeleteTargetToken(low) && !isDisallowedCreateTargetToken(low)
}

func hasKORefusedOrProtectivePredicate(fullSeg, tail string, tctx *TenantContext) bool {
	trimmedTail := strings.TrimSpace(tail)
	if trimmedTail == "" {
		return false
	}
	return reKONegatedOrProhib.MatchString(trimmedTail) ||
		reKORefusedDeleteVerb.MatchString(trimmedTail) ||
		hasProtectiveKOActionMetaSpan(fullSeg, tctx) ||
		len(findKOActionMetaSpans(trimmedTail, tctx)) > 0 ||
		containsAny(trimmedTail, "유지", "보존", "남기", "남겨", "놔두", "그대로", "보호", "제외", "배제", "건드리", "금지", "불가", "빼", "지우", "지워", "아닌", "아니")
}

func hasExplicitRefusedActionObject(objSeg string, tctx *TenantContext) bool {
	for _, m := range reKORefusedTargetParticle.FindAllStringSubmatchIndex(objSeg, -1) {
		if len(m) < 14 || !isKOLocativeLeftBound(objSeg, m[0]) || !isKOLocativeRightBound(objSeg, m[1]) {
			continue
		}
		if m[12] >= 0 && isClauseNegatedOrProtective(objSeg[m[12]:m[13]], tctx) {
			continue
		}
		tok := objSeg[m[6]:m[7]]
		quoted := m[4] >= 0
		hasExplicitKind := m[2] >= 0 || m[10] >= 0
		hasGenitive := m[8] >= 0
		if hasGenitive {
			if m[10] < 0 || !reKOOwnedResourceKind.MatchString(objSeg[m[10]:m[11]]) || isScopeContainerToken(strings.ToLower(strings.TrimSpace(tok)), tctx) {
				continue
			}
		}
		if isEligibleRefusedTargetToken(tok, quoted, hasExplicitKind, tctx) &&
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
		hasExplicitKind := m[2] >= 0 || m[10] >= 0
		hasGenitive := m[8] >= 0
		if hasGenitive {
			if m[10] < 0 || !reKOOwnedResourceKind.MatchString(objSeg[m[10]:m[11]]) || isScopeContainerToken(strings.ToLower(strings.TrimSpace(tok)), tctx) {
				continue
			}
		}
		if isEligibleRefusedTargetToken(tok, quoted, hasExplicitKind, tctx) {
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
				hasKORefusedOrProtectivePredicate(objSeg, objSeg[m[1]:], tctx) {
				return true
			}
		}
	}
	for _, m := range reENRefusedActionObj.FindAllStringSubmatchIndex(objSeg, -1) {
		if len(m) < 10 {
			continue
		}
		hasExplicitKind := m[2] >= 0 || m[4] >= 0
		quoted := m[6] >= 0
		tok := objSeg[m[8]:m[9]]
		if isEligibleRefusedTargetToken(tok, quoted, hasExplicitKind, tctx) {
			return true
		}
	}
	return false
}

func isSubjectlessSegment(seg string, tctx *TenantContext) bool {
	trimmed := strings.TrimSpace(seg)
	if trimmed == "" {
		return false
	}
	objSeg := stripKoreanLocativeQualifiers(trimmed, tctx)
	if strings.Trim(objSeg, " \t\n,") == "" {
		return true
	}
	return !hasExplicitRefusedActionObject(objSeg, tctx)
}

func firstNonRecursiveRightClause(right string, tctx *TenantContext) string {
	trimmed := strings.TrimSpace(right)
	if trimmed == "" {
		return ""
	}
	depths := computeDelimiterDepths(trimmed)
	cut := len(trimmed)
	for i := 0; i < len(trimmed); i++ {
		if depths[i] > 0 {
			continue
		}
		c := trimmed[i]
		if c == '\n' || c == ';' {
			cut = i
			break
		}
		if c == '.' && i+1 < len(trimmed) && (trimmed[i+1] == ' ' || trimmed[i+1] == '\t') {
			cut = i
			break
		}
		if c == ',' && hasActionOrProtectiveCue(strings.TrimSpace(trimmed[:i]), tctx) {
			cut = i
			break
		}
	}
	for _, re := range []*regexp.Regexp{reHardClauseSplit, reAndOrThenWhile, reKoreanDaesin, reStandaloneInstead} {
		for _, m := range re.FindAllStringIndex(trimmed[:cut], -1) {
			if m[0] < len(depths) && depths[m[0]] > 0 {
				continue
			}
			if re == reStandaloneInstead && reOfPrefix.MatchString(trimmed[m[1]:]) {
				continue
			}
			if m[0] < cut {
				cut = m[0]
			}
			break
		}
	}
	return strings.TrimSpace(trimmed[:cut])
}

func hasSubjectlessSameActionMetaConflictForAction(left, right, metaAction string, tctx *TenantContext) bool {
	if !isSubjectlessSegment(left, tctx) {
		return false
	}
	firstRight := firstNonRecursiveRightClause(right, tctx)
	if firstRight == "" {
		return false
	}
	aff, ok := sanitizeNonRecursiveAffirmativeClause(firstRight, tctx)
	if !ok {
		return false
	}
	return metaAction == "" || detectActionWithContext(aff, tctx) == metaAction
}

func hasSubjectlessSameActionMetaConflict(left, right string, tctx *TenantContext) bool {
	if !isSubjectlessSegment(left, tctx) || !isClauseNegatedOrProtective(left, tctx) {
		return false
	}
	for _, sp := range findKOActionMetaSpans(left, tctx) {
		if sp.Kind == koMetaSpanExclusion || sp.Kind == koMetaSpanRetention {
			if hasSubjectlessSameActionMetaConflictForAction(left, right, sp.Action, tctx) {
				return true
			}
		}
	}
	return false
}

func extractSubjectlessRefusedAction(left string, tctx *TenantContext) string {
	if !isSubjectlessSegment(left, tctx) || !isClauseNegatedOrProtective(left, tctx) {
		return ""
	}
	rawScan := rawActionScanText(maskKOActionMetaNounPhrases(left), tctx)
	hasDel := hasRawDeleteAction(rawScan) || reKORefusedDeleteVerb.MatchString(rawScan) || reENRefusedDeleteVerb.MatchString(rawScan)
	hasCre := hasRawCreateAction(rawScan) || reENResidualCreateVerb.MatchString(rawScan)
	hasUpd := hasRawUpdateAction(rawScan) || reENRefusedUpdateVerb.MatchString(rawScan)
	switch {
	case hasDel && !hasCre && !hasUpd:
		return ActionDelete
	case hasCre && !hasDel && !hasUpd:
		return ActionCreate
	case hasUpd && !hasDel && !hasCre:
		return ActionUpdate
	default:
		return ""
	}
}

func rightClauseHasRefusedMetaList(firstRight, refused string, tctx *TenantContext) bool {
	for _, sp := range findKOActionMetaSpans(firstRight, tctx) {
		if sp.Action == refused || sp.Action == "" {
			return true
		}
	}
	for _, m := range reKOActionMetaHead.FindAllStringSubmatch(firstRight, -1) {
		act := ""
		if len(m) > 1 && m[1] != "" {
			act = koMetaActionFromModifier(m[1])
		}
		if act == refused || act == "" {
			return true
		}
	}
	for _, m := range reKOActionMetaNP.FindAllStringSubmatch(firstRight, -1) {
		act := ""
		if len(m) > 1 && m[1] != "" {
			act = koMetaActionFromModifier(m[1])
		}
		if act == refused {
			return true
		}
	}
	return false
}

func hasSubjectlessSameActionRefusalConflict(left, right string, tctx *TenantContext) bool {
	refused := extractSubjectlessRefusedAction(left, tctx)
	if refused == "" {
		return false
	}
	firstRight := firstNonRecursiveRightClause(right, tctx)
	if firstRight == "" {
		return false
	}
	if rightClauseHasRefusedMetaList(firstRight, refused, tctx) {
		return true
	}
	if aff, ok := sanitizeNonRecursiveAffirmativeClause(firstRight, tctx); ok && detectActionWithContext(aff, tctx) == refused {
		return true
	}
	return false
}

func splitKoreanProtectiveOutsideDelimitersWithContext(cur string, tctx *TenantContext) string {
	depths := computeDelimiterDepths(cur)
	metaSpans := findKOActionMetaSpans(cur, tctx)
	matches := reKoreanProtectiveConj.FindAllStringSubmatchIndex(cur, -1)
	if len(matches) == 0 && len(metaSpans) == 0 {
		return cur
	}
	type splitCand struct {
		leftEnd    int
		rightStart int
		fromMeta   bool
		metaAction string
	}
	var cands []splitCand
	insideProtectiveMetaSpan := func(pos int) bool {
		for _, sp := range metaSpans {
			if (sp.Kind == koMetaSpanExclusion || sp.Kind == koMetaSpanRetention) && pos > sp.Start && pos <= sp.End {
				return true
			}
		}
		return false
	}
	for _, m := range matches {
		if len(m) < 4 || (m[0] < len(depths) && depths[m[0]] > 0) || (m[3] > 0 && m[3]-1 < len(depths) && depths[m[3]-1] > 0) {
			continue
		}
		if insideProtectiveMetaSpan(m[3]) {
			continue
		}
		matchedSpan := strings.TrimSpace(cur[m[2]:m[3]])
		if (strings.HasPrefix(matchedSpan, "제외") || strings.HasPrefix(matchedSpan, "배제")) &&
			reKOMetaShortNegPrefix.MatchString(cur[:m[2]]) {
			continue
		}
		cands = append(cands, splitCand{leftEnd: m[3], rightStart: m[1]})
	}
	for _, sp := range metaSpans {
		if (sp.Kind != koMetaSpanExclusion && sp.Kind != koMetaSpanRetention) || !sp.Connective {
			continue
		}
		if sp.Start < len(depths) && depths[sp.Start] > 0 {
			continue
		}
		rightStart := sp.End
		sawSep := false
		for rightStart < len(cur) && (cur[rightStart] == ' ' || cur[rightStart] == '\t') {
			sawSep = true
			rightStart++
		}
		if rightStart < len(cur) && cur[rightStart] == ',' {
			sawSep = true
			rightStart++
			for rightStart < len(cur) && (cur[rightStart] == ' ' || cur[rightStart] == '\t') {
				rightStart++
			}
		}
		if !sawSep || rightStart >= len(cur) {
			continue
		}
		cands = append(cands, splitCand{leftEnd: sp.End, rightStart: rightStart, fromMeta: true, metaAction: sp.Action})
	}
	if len(cands) == 0 {
		return cur
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].leftEnd != cands[j].leftEnd {
			return cands[i].leftEnd < cands[j].leftEnd
		}
		return cands[i].rightStart < cands[j].rightStart
	})
	var b strings.Builder
	last := 0
	for _, c := range cands {
		if c.leftEnd <= last || c.rightStart > len(cur) {
			continue
		}
		right := strings.TrimSpace(cur[c.rightStart:])
		if right == "" || !hasLeadingAffirmativeContinuation(right, tctx) {
			continue
		}
		if !c.fromMeta && reKoreanAdnomOrQuoteFollow.MatchString(right) {
			continue
		}
		if c.fromMeta && hasSubjectlessSameActionMetaConflictForAction(cur[last:c.leftEnd], right, c.metaAction, tctx) {
			continue
		}
		if hasSubjectlessSameActionRefusalConflict(cur[last:c.leftEnd], right, tctx) {
			continue
		}
		leftSeg := strings.TrimSpace(cur[last:c.leftEnd])
		if reFloatingIPMention.MatchString(leftSeg) ||
			(clauseMentionsFloatingIPOrLiteralIP(leftSeg) && hasDeleteAction(right, tctx)) ||
			clauseMentionsFloatingIPOrLiteralIP(right) ||
			!isCompleteIndependentProtectiveLeftClause(leftSeg, right, true, tctx) {
			continue
		}
		b.WriteString(cur[last:c.leftEnd])
		b.WriteByte('\n')
		last = c.rightStart
	}
	b.WriteString(cur[last:])
	return b.String()
}

func splitLeadingEnglishSubordinateNegation(segment string, tctx *TenantContext) []string {
	cur := strings.TrimSpace(segment)
	if cur == "" {
		return nil
	}
	if !reLeadingENSubordNeg.MatchString(cur) {
		return []string{cur}
	}
	depths := computeDelimiterDepths(cur)
	var commas []int
	for i := 0; i < len(cur); i++ {
		if depths[i] == 0 && cur[i] == ',' {
			commas = append(commas, i)
		}
	}
	if len(commas) == 0 {
		return []string{cur}
	}
	firstPart := strings.TrimSpace(cur[:commas[0]])
	if !isPureENSubordinateNegationItem(firstPart, true, len(commas) > 1, false, tctx) {
		return []string{cur}
	}
	for idx := 0; idx < len(commas); idx++ {
		left := strings.TrimSpace(cur[:commas[idx]])
		right := strings.TrimSpace(cur[commas[idx]+1:])
		if left == "" || right == "" {
			break
		}
		if reLeadingENImperativeVerb.MatchString(right) {
			if !isClauseNegatedOrProtective(right, tctx) &&
				!hasSubjectlessSameActionRefusalConflict(left, right, tctx) &&
				isCompleteIndependentProtectiveLeftClause(left, right, true, tctx) {
				return []string{left, right}
			}
			return []string{cur}
		}
		nextPiece := right
		if idx+1 < len(commas) {
			nextPiece = strings.TrimSpace(cur[commas[idx]+1 : commas[idx+1]])
		}
		hasLaterOrNor := false
		for j := idx + 1; j < len(commas); j++ {
			pieceEnd := len(cur)
			if j+1 < len(commas) {
				pieceEnd = commas[j+1]
			}
			if reLeadingOrNor.MatchString(strings.TrimSpace(cur[commas[j]+1 : pieceEnd])) {
				hasLaterOrNor = true
				break
			}
		}
		if isPureENSubordinateNegationItem(nextPiece, false, hasLaterOrNor, false, tctx) {
			continue
		}
		if hasResidualCreateStemWithContext(stripNegatedAndRefCreateSpansInDeleteClause(right, "", tctx, nil), "", tctx, nil) {
			return []string{left, right}
		}
		break
	}
	return []string{cur}
}

func splitHardClauses(block string, tctx *TenantContext) []string {
	cur := strings.TrimSpace(block)
	if cur == "" {
		return nil
	}
	cur = splitKoreanProtectiveOutsideDelimitersWithContext(cur, tctx)
	rawLines := strings.Split(cur, "\n")
	var stage1 []string
	for _, rl := range rawLines {
		trimmed := strings.TrimSpace(rl)
		if trimmed == "" {
			continue
		}
		for _, sub := range splitByKoreanDaesinWithScope(trimmed, tctx) {
			for _, st := range splitByStandaloneInsteadWithScope(sub, tctx) {
				for _, enPart := range splitLeadingEnglishSubordinateNegation(st, tctx) {
					if strings.TrimSpace(enPart) != "" {
						stage1 = append(stage1, strings.TrimSpace(enPart))
					}
				}
			}
		}
	}

	var out []string
	for _, piece := range stage1 {
		for _, sub := range splitByHardSeparatorsWithScope(piece, tctx) {
			out = append(out, splitLeadingEnglishSubordinateNegation(sub, tctx)...)
		}
	}
	return out
}

func isRestrictiveOrDependentRightDeletion(left, right string, tctx *TenantContext) bool {
	trimmedLeft := strings.TrimSpace(left)
	trimmedRight := strings.TrimSpace(right)
	if trimmedLeft == "" || trimmedRight == "" {
		return false
	}
	if !hasPendingDeleteOwnerAtEnd(trimmedLeft, tctx) {
		return false
	}
	return buildClauseAtomStreamFull(trimmedRight, tctx).firstSigIsVeto
}

func canAcceptHardConjSplit(left, right string, isContrastive bool, tctx *TenantContext) bool {
	if isContrastive {
		if isClauseNegatedOrProtective(right, tctx) &&
			(clauseMentionsFloatingIPOrLiteralIP(left) || clauseMentionsFloatingIPOrLiteralIP(right) || !isIndependentResolvedProtectiveSegment(right, summarizeOuterClauseRefs(left, tctx), tctx)) {
			isContrastive = false
		}
		if isContrastive && (isClauseNegatedOrProtective(left, tctx) || isOpenNegationLead(left, tctx)) &&
			!isCompleteIndependentProtectiveLeftClause(left, right, true, tctx) {
			isContrastive = false
		}
		if isContrastive && hasDanglingProtectiveTailSubsegment(left, true, tctx) {
			isContrastive = false
		}
		if isContrastive && !isClauseNegatedOrProtective(left, tctx) && !isClauseNegatedOrProtective(right, tctx) && !hasExplicitActionKeywordWithContext(right, tctx) {
			isContrastive = false
		}
	}
	return isContrastive || canSplitActionCoordinationAfterVeto(left, right, tctx)
}

func splitByHardSeparatorsWithScope(segment string, tctx *TenantContext) []string {
	trimmed := strings.TrimSpace(segment)
	if trimmed == "" {
		return nil
	}
	if !mayHaveHardSeparator(trimmed) {
		return []string{trimmed}
	}
	st := buildClauseAtomStream(trimmed, tctx)
	if len(st.atoms) == 0 {
		return nil
	}
	if len(st.atoms) == 1 {
		return []string{st.src}
	}
	var out []string
	clauseStartByte := 0
	pendingDeleteOwner := false
	prefixHasCue := false
	for j := 0; j < len(st.seps); j++ {
		a := st.atoms[j]
		if a.hasCue {
			prefixHasCue = true
		}
		switch a.class {
		case atomClassProtective:
			pendingDeleteOwner = false
		case atomClassIndepAction:
			pendingDeleteOwner = a.hasDelVerb
		}
		sep := st.seps[j]
		if !sep.hasHard {
			continue
		}
		k := st.nextSigIdx[j+1]
		if pendingDeleteOwner && k >= 0 && st.atoms[k].class == atomClassVeto {
			continue
		}
		if sep.kind == sepKindSemicolon || sep.kind == sepKindPeriod || sep.kind == sepKindNewline {
			if left := strings.TrimSpace(st.src[clauseStartByte:sep.hardStart]); left != "" {
				out = append(out, left)
			}
			clauseStartByte = sep.hardEnd
			pendingDeleteOwner = false
			prefixHasCue = false
			continue
		}
		if !st.suffixHasCue[j+1] {
			continue
		}
		if !sep.isContrast && (!prefixHasCue || st.atoms[j+1].leadsOrNor) {
			continue
		}
		left := strings.TrimSpace(st.src[clauseStartByte:sep.hardStart])
		right := strings.TrimSpace(st.src[sep.hardEnd:])
		if left == "" || right == "" {
			continue
		}
		if canAcceptHardConjSplit(left, right, sep.isContrast, tctx) {
			out = append(out, left)
			clauseStartByte = sep.hardEnd
			pendingDeleteOwner = false
			prefixHasCue = false
		}
	}
	if tail := strings.TrimSpace(st.src[clauseStartByte:]); tail != "" {
		out = append(out, tail)
	}
	return out
}

func hasKoreanRightTopicShift(right string) bool {
	return reKOContrastiveTopic.MatchString(strings.TrimSpace(right))
}

func isCompleteEnglishProtectiveLeftClause(left string, allowClosedENNegScope bool, tctx *TenantContext) bool {
	if !allowClosedENNegScope && hasOpenEnglishNegationScope(left, tctx) {
		return false
	}
	if _, ok := parseResolvedENProtectiveSegment(left, tctx); ok {
		return true
	}
	if isSubjectlessSegment(left, tctx) {
		return false
	}
	norm := strings.ReplaceAll(strings.TrimSpace(left), "’", "'")
	scan := strings.ToLower(maskNamedAndContextResourceNouns(norm, tctx))
	return !hasUnconsumedNegationBeforePos(scan, len(scan))
}

func isCompleteKoreanProtectiveLeftClause(left, right string, tctx *TenantContext) bool {
	if _, ok := parseResolvedKOProtectiveSegment(left, tctx); ok {
		return true
	}
	if !isSubjectlessSegment(left, tctx) {
		return true
	}
	refused := extractSubjectlessRefusedAction(left, tctx)
	if refused == "" {
		return false
	}
	return !hasSubjectlessSameActionRefusalConflict(left, right, tctx) &&
		!hasSubjectlessSameActionMetaConflict(left, right, tctx)
}

func isCompleteIndependentProtectiveLeftClause(left, right string, allowClosedENNegScope bool, tctx *TenantContext) bool {
	trimmed := strings.TrimSpace(strings.TrimRight(strings.TrimSpace(left), ","))
	if trimmed == "" {
		return false
	}
	if reFloatingIPMention.MatchString(trimmed) ||
		(clauseMentionsFloatingIPOrLiteralIP(trimmed) && hasDeleteAction(right, tctx)) ||
		clauseMentionsFloatingIPOrLiteralIP(right) ||
		hasKODeicticOrPronounProtectiveRef(trimmed) ||
		hasENUnresolvedPronounWordInText(trimmed) {
		return false
	}
	hasHangul := false
	for _, r := range trimmed {
		if r >= 0xAC00 && r <= 0xD7A3 {
			hasHangul = true
			break
		}
	}
	if hasHangul {
		return isCompleteKoreanProtectiveLeftClause(trimmed, right, tctx)
	}
	return isCompleteEnglishProtectiveLeftClause(trimmed, allowClosedENNegScope, tctx)
}

func hasDanglingStrongENNegLeadAfterLastVerb(left string, tctx *TenantContext) bool {
	norm := strings.ReplaceAll(strings.TrimSpace(left), "’", "'")
	if norm == "" {
		return false
	}
	scan := strings.ToLower(maskNamedAndContextResourceNouns(norm, tctx))
	depths := computeDelimiterDepths(scan)
	lastVerbEnd := analyzeENActionVerbs(scan).lastTopActionableEnd
	if lastVerbEnd == 0 || lastVerbEnd >= len(scan) {
		return false
	}
	tailAfterVerb := scan[lastVerbEnd:]
	hasTopComma := false
	for i := lastVerbEnd; i < len(scan); i++ {
		if i < len(depths) && depths[i] > 0 {
			continue
		}
		if scan[i] == ',' {
			hasTopComma = true
			break
		}
	}
	if !hasTopComma {
		return false
	}
	return containsAny(tailAfterVerb,
		"do not", "does not", "did not", "must not", "should not",
		"will not", "would not", "could not", "may not", "might not",
		"under no circumstances", "on no account", "in no case", "by no means", "at no time",
	) || containsAnyWholeWord(tailAfterVerb,
		"don't", "doesn't", "didn't", "dont",
		"cannot", "can't", "cant", "mustn't", "shouldn't", "won't", "wont", "wouldn't", "couldn't",
		"never", "forbid", "forbidding", "prohibit", "prohibiting", "disallow", "disallowing",
		"avoid", "avoiding", "refrain", "refraining", "prevent", "preventing",
	)
}

func hasDanglingProtectiveTailSubsegment(left string, allowClosedENNegScope bool, tctx *TenantContext) bool {
	if hasDanglingStrongENNegLeadAfterLastVerb(left, tctx) {
		return true
	}
	depths := computeDelimiterDepths(left)
	lastCut := -1
	for i := 0; i < len(left); i++ {
		if i < len(depths) && depths[i] > 0 {
			continue
		}
		if left[i] == ',' {
			lastCut = i + 1
		}
	}
	for _, m := range reSoftCoord.FindAllStringIndex(left, -1) {
		if m[0] < len(depths) && depths[m[0]] == 0 && m[1] > lastCut {
			lastCut = m[1]
		}
	}
	if lastCut <= 0 || lastCut >= len(left) {
		return false
	}
	tail := strings.TrimSpace(left[lastCut:])
	if tail == "" {
		return false
	}
	if isClauseNegatedOrProtective(tail, tctx) || isOpenNegationLead(tail, tctx) {
		return !isCompleteIndependentProtectiveLeftClause(tail, "", allowClosedENNegScope, tctx)
	}
	return false
}

func startsWithENRelativeClauseIntroducer(right string) bool {
	pos := skipHorizWS(right, 0)
	if pos >= len(right) {
		return false
	}
	_, wLow, wStart, wEnd, ok := consumeENWordOrIdent(right, pos)
	if !ok || hasImmediatePossessiveMark(right, wStart, wEnd) || wEnd >= len(right) || skipHorizWS(right, wEnd) == wEnd {
		return false
	}
	switch wLow {
	case "which", "that", "who", "whom", "whose", "where":
		return true
	default:
		return false
	}
}

func canSplitActionCoordinationAfterVeto(left, right string, tctx *TenantContext) bool {
	if left == "" || right == "" {
		return false
	}
	if startsWithENRelativeClauseIntroducer(right) {
		return false
	}
	if isClauseNegatedOrProtective(right, tctx) && (clauseMentionsFloatingIPOrLiteralIP(left) || clauseMentionsFloatingIPOrLiteralIP(right) || !isIndependentResolvedProtectiveSegment(right, summarizeOuterClauseRefs(left, tctx), tctx)) {
		return false
	}
	if (isClauseNegatedOrProtective(left, tctx) || isOpenNegationLead(left, tctx)) &&
		!isCompleteIndependentProtectiveLeftClause(left, right, false, tctx) {
		return false
	}
	if hasDanglingProtectiveTailSubsegment(left, false, tctx) {
		return false
	}
	if !hasActionOrProtectiveCue(left, tctx) || !hasActionOrProtectiveCue(right, tctx) {
		return false
	}
	if hasOpenEnglishNegationScope(left, tctx) {
		return false
	}
	if hasTrailingClauseFinalProhibition(right, tctx) && !hasKoreanRightTopicShift(right) {
		return false
	}
	if reLeadingOrNor.MatchString(right) {
		return false
	}
	if !hasOpenEnglishNegationScope(right, tctx) && hasDisjunctiveActionList(right, tctx) {
		return false
	}
	if hasSubjectlessSameActionMetaConflict(left, right, tctx) {
		return false
	}
	if hasSubjectlessSameActionRefusalConflict(left, right, tctx) {
		return false
	}
	return true
}

func canSplitActionCoordination(left, right string, tctx *TenantContext) bool {
	if left == "" || right == "" {
		return false
	}
	if isRestrictiveOrDependentRightDeletion(left, right, tctx) {
		return false
	}
	return canSplitActionCoordinationAfterVeto(left, right, tctx)
}

func firstUnnestedClauseSegment(s string) string {
	depths := computeDelimiterDepths(s)
	for i := 0; i < len(s); i++ {
		if i < len(depths) && depths[i] > 0 {
			continue
		}
		if s[i] == ',' || s[i] == ';' || s[i] == '\n' {
			return s[:i]
		}
		if s[i] == '.' && i+1 < len(s) && (s[i+1] == ' ' || s[i+1] == '\t') {
			return s[:i]
		}
	}
	return s
}

func lastClauseTail(s string) string {
	depths := computeDelimiterDepths(s)
	start := 0
	for i := len(s) - 1; i >= 0; i-- {
		if i < len(depths) && depths[i] > 0 {
			continue
		}
		if s[i] == ',' || s[i] == ';' || s[i] == '\n' {
			start = i + 1
			break
		}
		if s[i] == '.' && i+1 < len(s) && (s[i+1] == ' ' || s[i+1] == '\t') {
			start = i + 1
			break
		}
	}
	return strings.TrimSpace(s[start:])
}

func isNegatedProgressiveAux(aux, afterAux string) bool {
	if aux != "있지" && aux != "계시지" && aux != "있진" && aux != "있질" {
		return false
	}
	return reKONegatedProgressiveFollow.MatchString(strings.TrimSpace(afterAux))
}

func extractLeftExplicitTargetID(leftSeg string) string {
	matches := reKOLeftTargetID.FindAllStringSubmatch(leftSeg, -1)
	if len(matches) == 0 {
		return ""
	}
	last := matches[len(matches)-1]
	for i := 1; i < len(last); i++ {
		if last[i] != "" {
			id, _ := unquoteCreateToken(last[i])
			return strings.ToLower(strings.TrimSpace(id))
		}
	}
	return ""
}

func isAdnominalExistingTargetCoordination(
	leftBeforeVerb string,
	verbGo string,
	postGoParticle string,
	gap string,
	aux string,
	afterAux string,
	tctx *TenantContext,
) bool {
	if !strings.HasSuffix(verbGo, "하고") || strings.HasSuffix(verbGo, "시하고") || strings.Contains(verbGo, "시고") || postGoParticle != "" {
		return false
	}
	leftSeg := lastClauseTail(leftBeforeVerb)
	if reKOLeftProgressiveAdverb.MatchString(leftSeg) {
		return false
	}
	if aux != "있는" && aux != "있던" && aux != "있었던" {
		return false
	}
	g := strings.TrimSpace(gap)
	if g == "" || !reKOExistingModifierGap.MatchString(g) || reKOProgressiveGapStop.MatchString(g) {
		return false
	}
	seg := strings.TrimSpace(firstUnnestedClauseSegment(strings.TrimSpace(afterAux)))
	if seg == "" || isClauseNegatedOrProtective(seg, tctx) {
		return false
	}
	target2 := ""
	particle := ""
	matchEnd := -1
	if m := reKOAdnominalTargetLead.FindStringSubmatchIndex(seg); len(m) >= 12 {
		matchEnd = m[1]
		for _, grp := range []int{2, 4, 8} {
			if m[grp] >= 0 && m[grp+1] > m[grp] {
				id, _ := unquoteCreateToken(seg[m[grp]:m[grp+1]])
				target2 = strings.ToLower(strings.TrimSpace(id))
				break
			}
		}
		if m[6] >= 0 {
			particle = seg[m[6]:m[7]]
		} else if m[10] >= 0 {
			particle = seg[m[10]:m[11]]
		}
	} else if m := reKOAdnominalBareTarget.FindStringSubmatchIndex(seg); len(m) >= 6 {
		id := strings.TrimSpace(seg[m[2]:m[3]])
		if isContextKnownResourceName(id, tctx) {
			matchEnd = m[1]
			target2 = strings.ToLower(id)
			particle = seg[m[4]:m[5]]
		}
	}
	if matchEnd < 0 {
		return false
	}
	target1 := extractLeftExplicitTargetID(leftSeg)
	if target1 != "" && target2 != "" && strings.EqualFold(target1, target2) {
		return false
	}
	afterTarget := strings.TrimSpace(seg[matchEnd:])
	if afterTarget == "" || reKOAfterTargetRef.MatchString(afterTarget) {
		return false
	}
	if hasDeleteAction(afterTarget, tctx) || hasUpdateAction(afterTarget, tctx) {
		return true
	}
	if hasCreateAction(afterTarget, tctx) {
		return particle == "에" || particle == "에서" || particle == "으로" || particle == "로" || particle == "의"
	}
	return false
}

func hasProgressiveActionAmbiguity(text string, tctx *TenantContext) bool {
	if !strings.Contains(text, "고") {
		return false
	}
	masked, _ := maskExplicitWorkloadImagePlaceholders(text)
	norm := normalizePromptText(masked)
	for _, m := range reKOProgressiveVerbAux.FindAllStringSubmatchIndex(norm, -1) {
		if len(m) < 10 {
			return true
		}
		leftBeforeVerb := norm[:m[2]]
		verbGo := norm[m[2]:m[3]]
		postGoParticle := ""
		if m[4] >= 0 && m[5] > m[4] {
			postGoParticle = norm[m[4]:m[5]]
		}
		gap := norm[m[6]:m[7]]
		aux := norm[m[8]:m[9]]
		afterAux := norm[m[9]:]
		if isNegatedProgressiveAux(aux, afterAux) {
			continue
		}
		if !isAdnominalExistingTargetCoordination(leftBeforeVerb, verbGo, postGoParticle, gap, aux, afterAux, tctx) {
			return true
		}
	}
	return false
}

func hasProgressiveSpanAtHagoSplit(cur string, verbGoEnd int, tctx *TenantContext) bool {
	if !strings.Contains(cur, "고") {
		return false
	}
	for _, m := range reKOProgressiveVerbAux.FindAllStringSubmatchIndex(cur, -1) {
		if len(m) < 10 || m[3] != verbGoEnd {
			continue
		}
		leftBeforeVerb := cur[:m[2]]
		verbGo := cur[m[2]:m[3]]
		postGoParticle := ""
		if m[4] >= 0 && m[5] > m[4] {
			postGoParticle = cur[m[4]:m[5]]
		}
		gap := cur[m[6]:m[7]]
		aux := cur[m[8]:m[9]]
		afterAux := cur[m[9]:]
		if isNegatedProgressiveAux(aux, afterAux) {
			continue
		}
		if !isAdnominalExistingTargetCoordination(leftBeforeVerb, verbGo, postGoParticle, gap, aux, afterAux, tctx) {
			return true
		}
	}
	return false
}

func splitCommaIfActionClausesWithContext(segment string, tctx *TenantContext) []string {
	trimmed := strings.TrimSpace(segment)
	if trimmed == "" {
		return nil
	}
	if !mayHaveSoftSeparator(trimmed) {
		return []string{trimmed}
	}
	st := buildClauseAtomStream(trimmed, tctx)
	if len(st.atoms) == 0 {
		return nil
	}
	if len(st.atoms) == 1 {
		return []string{st.src}
	}
	var out []string
	clauseStartByte := 0
	pendingDeleteOwner := false
	prefixHasCue := false
	for j := 0; j < len(st.seps); j++ {
		a := st.atoms[j]
		if a.hasCue {
			prefixHasCue = true
		}
		switch a.class {
		case atomClassProtective:
			pendingDeleteOwner = false
		case atomClassIndepAction:
			pendingDeleteOwner = a.hasDelVerb
		}
		sep := st.seps[j]
		if !sep.hasSoft {
			continue
		}
		k := st.nextSigIdx[j+1]
		if pendingDeleteOwner && k >= 0 && st.atoms[k].class == atomClassVeto {
			continue
		}
		if !prefixHasCue || !st.suffixHasCue[j+1] || st.atoms[j+1].leadsOrNor {
			continue
		}
		left := strings.TrimSpace(st.src[clauseStartByte:sep.softStart])
		right := strings.TrimSpace(st.src[sep.softEnd:])
		if left == "" || right == "" {
			continue
		}
		if sep.isKOHago && reKoreanAuxFollow.MatchString(right) {
			continue
		}
		if hasProgressiveActionAmbiguity(left, tctx) {
			continue
		}
		if sep.isKOHago && hasProgressiveSpanAtHagoSplit(st.src, sep.softStart, tctx) {
			continue
		}
		if canSplitActionCoordinationAfterVeto(left, right, tctx) {
			out = append(out, left)
			clauseStartByte = sep.softEnd
			pendingDeleteOwner = false
			prefixHasCue = false
		}
	}
	if tail := strings.TrimSpace(st.src[clauseStartByte:]); tail != "" {
		out = append(out, tail)
	}
	return out
}

func splitCommaIfActionClauses(segment string) []string {
	return splitCommaIfActionClausesWithContext(segment, nil)
}

type clausePair struct {
	Raw         string
	Affirmative string
}

func splitClausePairsWithContext(prompt string, tctx *TenantContext) []clausePair {
	normalized := normalizePromptText(prompt)
	src := stripNegatedParentheticals(normalized, tctx)
	blocks := joinListAndScopedLines(src, tctx)
	var out []clausePair
	sawProtective := false
	for _, block := range blocks {
		for _, p := range splitHardClauses(block, tctx) {
			for _, sub := range splitCommaIfActionClausesWithContext(p, tctx) {
				trimmed, _ := stripLeadingListMarker(sub)
				trimmed = strings.TrimSpace(trimmed)
				if trimmed == "" {
					continue
				}
				aff, ok := sanitizeAffirmativeClause(trimmed, tctx)
				if !ok {
					if rem, hasUnneg := extractUnnegatedCreateRemainder(trimmed, tctx); hasUnneg {
						out = append(out, clausePair{Raw: trimmed, Affirmative: rem})
						continue
					}
					sawProtective = true
					continue
				}
				out = append(out, clausePair{Raw: trimmed, Affirmative: aff})
			}
		}
	}
	if len(out) == 0 && !sawProtective && strings.TrimSpace(prompt) != "" {
		t := strings.TrimSpace(normalized)
		return []clausePair{{Raw: t, Affirmative: t}}
	}
	return out
}

func splitClausesWithContext(prompt string, tctx *TenantContext) []string {
	pairs := splitClausePairsWithContext(prompt, tctx)
	out := make([]string, len(pairs))
	for i, p := range pairs {
		out[i] = p.Affirmative
	}
	return out
}

func splitClauses(prompt string) []string {
	return splitClausesWithContext(prompt, nil)
}

func maskWholeIdentifier(text, ident string) string {
	needle := strings.ToLower(strings.TrimSpace(ident))
	if needle == "" {
		return text
	}
	cur := text
	offset := 0
	for offset < len(cur) {
		haystack := strings.ToLower(cur)
		idx := strings.Index(haystack[offset:], needle)
		if idx < 0 {
			break
		}
		start := offset + idx
		end := start + len(needle)
		leftOK := start == 0 || (!isIdentifierChar(haystack[start-1]) && !(haystack[start-1] == '.' && start >= 2 && isIdentifierChar(haystack[start-2])))
		rightOK := end == len(haystack) || (!isIdentifierChar(haystack[end]) && !(haystack[end] == '.' && end+1 < len(haystack) && isIdentifierChar(haystack[end+1])))
		if leftOK && rightOK {
			cur = cur[:start] + " " + cur[end:]
			offset = start + 1
			continue
		}
		offset = start + 1
	}
	return cur
}

func maskCaptureGroup(text string, re *regexp.Regexp) string {
	cur := text
	for {
		locs := re.FindStringSubmatchIndex(cur)
		if len(locs) < 4 || locs[2] < 0 || locs[3] <= locs[2] {
			break
		}
		cur = cur[:locs[2]] + " " + cur[locs[3]:]
	}
	return cur
}

func isCompoundIdentifier(raw string) bool {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "._-")
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if c == '-' || c == '_' || c == '.' || (c >= '0' && c <= '9') {
			return true
		}
	}
	return false
}

func isActionWordToken(tok string) bool {
	switch strings.ToLower(strings.TrimSpace(tok)) {
	case "create", "add", "launch", "deploy", "provision", "make",
		"delete", "remove", "destroy", "drop", "release", "terminate", "purge", "erase", "wipe",
		"update", "resize", "scale", "patch", "modify", "attach", "move", "rewire",
		"change", "migrate", "switch", "reconnect", "rebind", "assign", "set",
		"expand", "extend", "grow", "shrink", "edit", "configure":
		return true
	default:
		return false
	}
}

func isActionNounToken(tok string) bool {
	switch strings.ToLower(strings.TrimSpace(tok)) {
	case "deletion", "deletions", "removal", "removals", "destruction", "termination",
		"purges", "purging", "erasure", "wiping", "changes",
		"modification", "modifications", "updates", "creation", "creations",
		"mutation", "mutations", "write", "writes":
		return true
	default:
		return false
	}
}

func isContextKnownResourceName(tok string, tctx *TenantContext) bool {
	if tctx == nil || strings.TrimSpace(tok) == "" {
		return false
	}
	return findWorkloadContext(tctx, tok) != nil ||
		findSubnetContext(tctx, tok) != nil ||
		findVPCContext(tctx, tok) != nil ||
		findVolumeContext(tctx, tok) != nil
}

func maskResourceNounTargets(text string, tctx *TenantContext) string {
	cur := text
	searchFrom := 0
	for searchFrom < len(cur) {
		locs := reResourceNounID.FindStringSubmatchIndex(cur[searchFrom:])
		if len(locs) < 4 || locs[2] < 0 || locs[3] <= locs[2] {
			break
		}
		capStart := searchFrom + locs[2]
		capEnd := searchFrom + locs[3]
		tok := cur[capStart:capEnd]
		if (!isActionWordToken(tok) && !isActionNounToken(tok)) || isCompoundIdentifier(tok) || isContextKnownResourceName(tok, tctx) {
			cur = cur[:capStart] + " " + cur[capEnd:]
			searchFrom = capStart + 1
			continue
		}
		searchFrom = capEnd
	}
	return cur
}

func maskNamedAndContextResourceNouns(text string, tctx *TenantContext) string {
	cur := maskCaptureGroup(text, reNamed)
	cur = maskResourceNounTargets(cur, tctx)
	if tctx == nil {
		return cur
	}
	seen := make(map[string]bool)
	maskIfEligible := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		low := strings.ToLower(trimmed)
		if low == "" || seen[low] {
			return
		}
		seen[low] = true
		if isCompoundIdentifier(trimmed) {
			cur = maskWholeIdentifier(cur, trimmed)
			return
		}
		reSuffix := regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(low) + `(?:'s|의|을|를|이|가|은|는|에|에서|으로|로)(?:\s|$|[.,;])`)
		for {
			locs := reSuffix.FindStringIndex(cur)
			if len(locs) != 2 {
				break
			}
			cur = cur[:locs[0]] + " " + cur[locs[0]+len(low):]
		}
	}
	for _, w := range tctx.Workloads {
		maskIfEligible(w.Name)
		maskIfEligible(w.ID)
	}
	for _, s := range tctx.Subnets {
		maskIfEligible(s.Name)
		maskIfEligible(s.ID)
	}
	for _, v := range tctx.VPCs {
		maskIfEligible(v.Name)
		maskIfEligible(v.ID)
	}
	for _, vol := range tctx.Volumes {
		maskIfEligible(vol.Name)
		maskIfEligible(vol.ID)
	}
	return cur
}

func rawActionScanText(segment string, tctx *TenantContext) string {
	cleaned := stripReferenceWorkloadPhrases(segment)
	masked := maskNamedAndContextResourceNouns(cleaned, tctx)
	return strings.ToLower(maskNonActionKOAdverbs(masked))
}

func actionScanText(segment string, tctx *TenantContext) string {
	stripped := stripNonExecutingKOActionMetaSpans(segment, tctx)
	return rawActionScanText(maskKOActionMetaNounPhrases(stripped), tctx)
}

func containsAnyWholeWord(lower string, words ...string) bool {
	for _, w := range words {
		if containsWholeIdentifier(lower, w) {
			return true
		}
	}
	return false
}

func hasRawDeleteAction(scan string) bool {
	return containsAnyWholeWord(scan, "delete", "remove", "destroy", "drop", "release", "terminate", "purge") ||
		containsAny(scan, "삭제", "제거", "해제", "폐기")
}

func hasRawUpdateAction(scan string) bool {
	return containsAnyWholeWord(scan, "update", "resize", "scale", "patch", "modify", "attach", "move", "rewire", "change", "migrate", "switch", "reconnect", "rebind", "assign", "set", "expand", "extend", "grow", "shrink", "edit", "configure") ||
		containsAny(scan, "수정", "변경", "확장", "이동", "연결", "재배치")
}

func hasRawCreateAction(scan string) bool {
	return containsAnyWholeWord(scan, "create", "add", "launch", "deploy", "provision", "make") ||
		containsAny(scan, "생성", "만들", "추가", "배포")
}

func hasDeleteAction(segment string, tctx *TenantContext) bool {
	return hasActionableDeleteVerb(segment, tctx)
}

func hasUpdateAction(segment string, tctx *TenantContext) bool {
	return hasRawUpdateAction(actionScanText(segment, tctx))
}

func hasCreateAction(segment string, tctx *TenantContext) bool {
	return hasRawCreateAction(actionScanText(segment, tctx))
}

func hasExplicitActionKeywordWithContext(segment string, tctx *TenantContext) bool {
	return hasDeleteAction(segment, tctx) || hasUpdateAction(segment, tctx) || hasCreateAction(segment, tctx)
}

func hasExplicitActionKeyword(segment string) bool {
	return hasExplicitActionKeywordWithContext(segment, nil)
}

func extractExplicitRefs(clause string) (string, string, string) {
	stripped := clause
	var subnetRef string
	var vpcRef string

	if m := reSubnetRefEN.FindStringSubmatch(stripped); len(m) == 2 {
		subnetRef = strings.ToLower(strings.TrimSpace(m[1]))
		stripped = strings.Replace(stripped, m[0], " ", 1)
	} else if m := reSubnetRefKO.FindStringSubmatch(stripped); len(m) == 3 {
		if m[1] != "" {
			subnetRef = strings.ToLower(strings.TrimSpace(m[1]))
		} else {
			subnetRef = strings.ToLower(strings.TrimSpace(m[2]))
		}
		stripped = strings.Replace(stripped, m[0], " ", 1)
	}

	if m := reVPCRefEN.FindStringSubmatch(stripped); len(m) == 2 {
		vpcRef = strings.ToLower(strings.TrimSpace(m[1]))
		stripped = strings.Replace(stripped, m[0], " ", 1)
	} else if m := reVPCRefKO.FindStringSubmatch(stripped); len(m) == 3 {
		if m[1] != "" {
			vpcRef = strings.ToLower(strings.TrimSpace(m[1]))
		} else {
			vpcRef = strings.ToLower(strings.TrimSpace(m[2]))
		}
		stripped = strings.Replace(stripped, m[0], " ", 1)
	}

	return strings.TrimSpace(stripped), vpcRef, subnetRef
}

func detectActionWithContext(segment string, tctx *TenantContext) string {
	switch {
	case hasDeleteAction(segment, tctx):
		return ActionDelete
	case hasUpdateAction(segment, tctx):
		return ActionUpdate
	default:
		return ActionCreate
	}
}

func detectAction(lower string) string {
	return detectActionWithContext(lower, nil)
}

func detectExplicitKind(clause string, tctx *TenantContext) (string, bool, bool) {
	scan := actionScanText(reNICKeyword.ReplaceAllString(clause, " nic "), tctx)
	switch {
	case containsAnyWholeWord(scan, "fip", "floating-ip") || hasENScannerExplicitKindToken(scan, KindFloatingIP) || reFloatingIPMention.MatchString(scan):
		return KindFloatingIP, true, false
	case containsAnyWholeWord(scan, "subnet") || containsAny(scan, "서브넷"):
		return KindSubnet, true, false
	case containsAnyWholeWord(scan, "vpc"):
		return KindVPC, true, false
	case containsAnyWholeWord(scan, "volume", "disk", "pvc", "storage") || containsAny(scan, "볼륨", "디스크"):
		return KindVolume, true, false
	case containsAnyWholeWord(scan, "pod", "container", "function") || containsAny(scan, "파드", "컨테이너"):
		return KindPod, true, false
	case containsAnyWholeWord(scan, "vm", "instance") || hasENScannerExplicitKindToken(scan, KindVirtualMachine) || containsAny(scan, "가상머신", "인스턴스"):
		return KindVirtualMachine, true, false
	case containsAnyWholeWord(scan, "workload") || containsAny(scan, "워크로드"):
		return KindVirtualMachine, false, true
	default:
		return KindVirtualMachine, false, false
	}
}

func workloadContextKind(wl *WorkloadContext) string {
	if wl != nil && strings.Contains(strings.ToUpper(wl.Kind), "POD") {
		return KindPod
	}
	return KindVirtualMachine
}

func matchingResourceKinds(tctx *TenantContext, target string) []string {
	if tctx == nil || strings.TrimSpace(target) == "" {
		return nil
	}
	var kinds []string
	if wl := findWorkloadContext(tctx, target); wl != nil {
		kinds = append(kinds, workloadContextKind(wl))
	}
	if findSubnetContext(tctx, target) != nil {
		kinds = append(kinds, KindSubnet)
	}
	if findVPCContext(tctx, target) != nil {
		kinds = append(kinds, KindVPC)
	}
	if findVolumeContext(tctx, target) != nil {
		kinds = append(kinds, KindVolume)
	}
	isFIP := false
	if _, err := netip.ParseAddr(strings.TrimSpace(target)); err == nil {
		isFIP = true
	} else {
		for _, w := range tctx.Workloads {
			for _, nic := range w.NICs {
				if nic.FloatingIP != "" && strings.EqualFold(nic.FloatingIP, strings.TrimSpace(target)) {
					isFIP = true
					break
				}
			}
			if isFIP {
				break
			}
		}
	}
	if isFIP {
		kinds = append(kinds, KindFloatingIP)
	}
	return kinds
}

func detectKind(lower string) string {
	kind, _, _ := detectExplicitKind(lower, nil)
	return kind
}

func collectKnownNetworkRefs(tctx *TenantContext, extraSubnets []string) map[string]bool {
	known := make(map[string]bool)
	add := func(raw string) {
		low := strings.ToLower(strings.TrimSpace(raw))
		if low != "" {
			known[low] = true
		}
	}
	for _, extra := range extraSubnets {
		add(extra)
	}
	if tctx != nil {
		for _, s := range tctx.Subnets {
			add(s.ID)
			add(s.Name)
		}
		for _, v := range tctx.VPCs {
			add(v.ID)
			add(v.Name)
		}
	}
	return known
}

func precededByNICKeyword(s string, idx int) bool {
	prefix := strings.ToLower(strings.TrimRight(s[:idx], " \t"))
	return strings.HasSuffix(prefix, "nic") || strings.HasSuffix(prefix, "interface")
}

func stripDestinationSubnetPhrases(clause string, tctx *TenantContext, extraSubnets []string) string {
	cur := clause
	for {
		next, vpcRef, subnetRef := extractExplicitRefs(cur)
		if vpcRef == "" && subnetRef == "" {
			break
		}
		cur = next
	}
	cur = reSubnetKV.ReplaceAllString(cur, " ")
	known := collectKnownNetworkRefs(tctx, extraSubnets)
	if len(known) > 0 {
		for {
			changed := false
			locs := reDestEN.FindAllStringSubmatchIndex(cur, -1)
			for i := len(locs) - 1; i >= 0; i-- {
				m := locs[i]
				if len(m) >= 4 && !precededByNICKeyword(cur, m[0]) && !hasImmediatePossessiveMark(cur, m[2], m[3]) {
					ref := strings.ToLower(strings.TrimSpace(cur[m[2]:m[3]]))
					if known[ref] {
						cur = cur[:m[0]] + " " + cur[m[1]:]
						changed = true
					}
				}
			}
			if !changed {
				break
			}
		}
		koLocs := reDestKO.FindAllStringSubmatchIndex(cur, -1)
		for i := len(koLocs) - 1; i >= 0; i-- {
			m := koLocs[i]
			if len(m) >= 4 && !precededByNICKeyword(cur, m[0]) {
				ref := strings.ToLower(strings.TrimSpace(cur[m[2]:m[3]]))
				if known[ref] {
					endIdx := m[1]
					tail := ""
					if endIdx > 0 {
						last := cur[endIdx-1]
						if last == ' ' || last == '\t' || last == '.' || last == ',' || last == ';' {
							tail = cur[endIdx-1 : endIdx]
						}
					}
					cur = cur[:m[0]] + " " + tail + cur[endIdx:]
				}
			}
		}
	}
	return strings.TrimSpace(cur)
}

func isIdentifierChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-' || b == '_'
}

func containsWholeIdentifier(text, ident string) bool {
	needle := strings.ToLower(strings.TrimSpace(ident))
	if needle == "" {
		return false
	}
	haystack := strings.ToLower(text)
	offset := 0
	for {
		idx := strings.Index(haystack[offset:], needle)
		if idx < 0 {
			return false
		}
		start := offset + idx
		end := start + len(needle)
		leftOK := start == 0 || (!isIdentifierChar(haystack[start-1]) && !(haystack[start-1] == '.' && start >= 2 && isIdentifierChar(haystack[start-2])))
		rightOK := end == len(haystack) || (!isIdentifierChar(haystack[end]) && !(haystack[end] == '.' && end+1 < len(haystack) && isIdentifierChar(haystack[end+1])))
		if leftOK && rightOK {
			return true
		}
		offset = start + 1
	}
}

func isNamingAsPrefixBefore(s string, idx int) bool {
	end := idx
	for end > 0 && (s[end-1] == ' ' || s[end-1] == '\t') {
		end--
	}
	start := end
	for start > 0 && isASCIIWordByte(s[start-1]) {
		start--
	}
	if start == end {
		return false
	}
	if start > 0 && (s[start-1] == '-' || s[start-1] == '_') {
		return false
	}
	switch strings.ToLower(s[start:end]) {
	case "named", "called", "name":
		return true
	default:
		return false
	}
}

func isENAuxOrCopulaBefore(s string, idx int) bool {
	end := idx
	for end > 0 && (s[end-1] == ' ' || s[end-1] == '\t') {
		end--
	}
	start := end
	for start > 0 && (isASCIIWordByte(s[start-1]) || s[start-1] == '\'') {
		start--
	}
	if start == end {
		return false
	}
	switch strings.ToLower(s[start:end]) {
	case "is", "are", "was", "were", "be", "been", "being", "am",
		"do", "does", "did", "have", "has", "had",
		"can", "could", "will", "would", "shall", "should", "may", "might", "must":
		return true
	default:
		return false
	}
}

func isContrastiveNotReferenceSpan(s string, start, end int) bool {
	if isENAuxOrCopulaBefore(s, start) {
		return false
	}
	seg := strings.TrimSpace(s[start:end])
	if len(seg) < 4 {
		return false
	}
	rest := strings.TrimSpace(seg[3:])
	fields := strings.Fields(strings.ToLower(rest))
	if len(fields) == 0 {
		return false
	}
	idx := 0
	if fields[idx] == "the" {
		idx++
		if idx >= len(fields) {
			return false
		}
	}
	if idx+1 < len(fields) && fields[idx] == "virtual" && fields[idx+1] == "machine" {
		idx += 2
		return idx < len(fields) && !isDisallowedDeleteTargetToken(strings.TrimSuffix(fields[idx], "'s"))
	}
	switch fields[idx] {
	case "vm", "pod", "workload", "instance":
		idx++
		return idx < len(fields) && !isDisallowedDeleteTargetToken(strings.TrimSuffix(fields[idx], "'s"))
	}
	head := strings.TrimSuffix(fields[idx], "'s")
	return isCompoundIdentifier(head) && !isDisallowedDeleteTargetToken(head)
}

func isValidENReferenceAsSpan(cur string, start, end int) bool {
	if isNamingAsPrefixBefore(cur, start) {
		return false
	}
	seg := strings.ToLower(strings.TrimSpace(cur[start:end]))
	if strings.HasPrefix(seg, "same ") || strings.HasPrefix(seg, "the ") {
		return true
	}
	rest := strings.TrimSpace(strings.TrimPrefix(seg, "as"))
	for _, prep := range []string{"in ", "in\t", "with ", "with\t", "for ", "for\t"} {
		if strings.HasPrefix(rest, prep) {
			rest = strings.TrimSpace(rest[len(prep):])
			break
		}
	}
	if rest == "the" || strings.HasPrefix(rest, "the ") || strings.HasPrefix(rest, "the\t") {
		rest = strings.TrimSpace(strings.TrimPrefix(rest, "the"))
	}
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return false
	}
	idx := 0
	if idx+1 < len(fields) && fields[idx] == "virtual" && fields[idx+1] == "machine" {
		idx += 2
		if idx >= len(fields) {
			return false
		}
		tok := strings.TrimSuffix(fields[idx], "'s")
		return !isDisallowedDeleteTargetToken(tok) && !isENUnresolvedPronounWord(tok)
	}
	switch fields[idx] {
	case "vm", "pod", "workload", "instance":
		idx++
		if idx >= len(fields) {
			return false
		}
		tok := strings.TrimSuffix(fields[idx], "'s")
		return !isDisallowedDeleteTargetToken(tok) && !isENUnresolvedPronounWord(tok)
	}
	head := strings.TrimSuffix(fields[idx], "'s")
	if head == "well" || head == "is" || head == "if" || isDisallowedDeleteTargetToken(head) || isENUnresolvedPronounWord(head) {
		return false
	}
	return isCompoundIdentifier(head)
}

func stripReferenceWorkloadPhrases(clause string) string {
	cur := clause
	for _, re := range []*regexp.Regexp{reRefWorkEN3, reRefWorkEN2, reRefWorkEN1, reRefWorkKO6, reRefWorkKO5, reRefWorkKO1, reRefWorkKO2, reRefWorkKO3, reRefWorkKO4} {
		if re == reRefWorkEN1 {
			locs := re.FindAllStringIndex(cur, -1)
			for i := len(locs) - 1; i >= 0; i-- {
				m := locs[i]
				seg := strings.ToLower(cur[m[0]:m[1]])
				if (strings.HasPrefix(seg, "as ") || strings.HasPrefix(seg, "as\t")) && !isValidENReferenceAsSpan(cur, m[0], m[1]) {
					continue
				}
				if (strings.HasPrefix(seg, "not ") || strings.HasPrefix(seg, "not\t")) && !isContrastiveNotReferenceSpan(cur, m[0], m[1]) {
					continue
				}
				cur = cur[:m[0]] + " " + cur[m[1]:]
			}
			continue
		}
		cur = re.ReplaceAllString(cur, " ")
	}
	return strings.TrimSpace(cur)
}

func isNICLikeToken(tok string, tctx *TenantContext) bool {
	if tok == "nic" || tok == "interface" || isStopToken(tok) || isSpecToken(tok) || reNICName.MatchString(tok) {
		return true
	}
	if tctx != nil && findWorkloadContext(tctx, tok) == nil {
		for _, w := range tctx.Workloads {
			for _, n := range w.NICs {
				if strings.EqualFold(strings.TrimSpace(n.NICName), tok) {
					return true
				}
			}
		}
		if findSubnetContext(tctx, tok) != nil || findVPCContext(tctx, tok) != nil {
			return true
		}
	}
	return false
}

func extractExplicitMutatedTargets(cleaned string, tctx *TenantContext) []string {
	var out []string
	seen := make(map[string]bool)
	add := func(raw string) {
		low := strings.ToLower(strings.TrimSpace(raw))
		if low == "" || seen[low] || isNICLikeToken(low, tctx) {
			return
		}
		seen[low] = true
		out = append(out, low)
	}
	for _, re := range []*regexp.Regexp{reMutENVerb, reMutENOf, reMutKONICObj, reMutKOSpec, reMutKOObj} {
		for _, m := range re.FindAllStringSubmatch(cleaned, -1) {
			if len(m) >= 2 {
				add(m[1])
			}
		}
	}
	return out
}

func confirmedUpdateTargetsInClause(clause string, tctx *TenantContext, extraSubnets []string) []string {
	aff, ok := sanitizeAffirmativeClause(clause, tctx)
	if !ok {
		return nil
	}
	cleaned := stripNegatedAndKeepPhrases(stripDestinationSubnetPhrases(stripReferenceWorkloadPhrases(aff), tctx, extraSubnets))
	if detectActionWithContext(cleaned, tctx) != ActionUpdate {
		return nil
	}
	mutTargets := extractExplicitMutatedTargets(cleaned, tctx)
	if len(mutTargets) > 0 {
		return mutTargets
	}
	if tctx == nil || len(tctx.Workloads) == 0 {
		return nil
	}
	var matched []string
	for i := range tctx.Workloads {
		w := &tctx.Workloads[i]
		name := strings.ToLower(strings.TrimSpace(w.Name))
		id := strings.ToLower(strings.TrimSpace(w.ID))
		if (name != "" && containsWholeIdentifier(cleaned, name)) || (id != "" && containsWholeIdentifier(cleaned, id)) {
			if name != "" {
				matched = append(matched, name)
			} else if id != "" {
				matched = append(matched, id)
			}
		}
	}
	if len(matched) == 1 {
		return matched
	}
	return nil
}

func confirmedDeleteTargetsInClauseWithRaw(rawClause, affClause, kind string, tctx *TenantContext, extraSubnets []string) []string {
	if hasUnresolvedCreateInDeleteClauseWithRaw(rawClause, affClause, tctx, extraSubnets) {
		return nil
	}
	bound := extractBoundDeleteTargetsWithRaw(rawClause, affClause, tctx, extraSubnets)
	if len(bound) != 1 {
		return nil
	}
	obj := bound[0]
	if kind != "" && !boundDeleteMatchesCandidate(obj, kind, tctx) {
		return nil
	}
	effectiveKind := kind
	if effectiveKind == "" {
		effectiveKind = obj.Kind
	}
	out := []string{obj.Target}
	if resolved := resolveDeleteTargetName(obj, effectiveKind, tctx); resolved != "" && resolved != obj.Target {
		out = append(out, resolved)
	}
	return out
}

func confirmedDeleteTargetsInClause(clause, kind string, tctx *TenantContext, extraSubnets []string) []string {
	return confirmedDeleteTargetsInClauseWithRaw(clause, clause, kind, tctx, extraSubnets)
}

func isDeleteTargetConfirmedInPrompt(prompt, kind, target string, raw map[string]any, tctx *TenantContext, extraSubnets ...string) bool {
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
			addWL := func(wl *WorkloadContext) {
				if wl == nil {
					return
				}
				addMatcher(wl.Name)
				addMatcher(wl.ID)
				for _, nic := range wl.NICs {
					addMatcher(nic.FloatingIP)
				}
			}
			addWL(findWorkloadContext(tctx, target))
			addWL(findWorkloadContext(tctx, readString(raw["workload_id"])))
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
	if hasAmbiguousKOActionMetaClause(prompt, tctx) {
		return false
	}
	matchers := make([]string, 0, len(matcherSet))
	for m := range matcherSet {
		matchers = append(matchers, m)
	}
	if isDeleteTargetExplicitlyProhibited(prompt, kind, matchers, tctx) {
		return false
	}
	if hasProgressiveActionAmbiguity(prompt, tctx) {
		return false
	}
	pairs := splitClausePairsWithContext(prompt, tctx)
	for _, pair := range pairs {
		if hasUnresolvedCreateConditionClause(pair.Affirmative, tctx, extraSubnets) {
			return false
		}
	}
	for _, pair := range pairs {
		for _, dt := range confirmedDeleteTargetsInClauseWithRaw(pair.Raw, pair.Affirmative, kind, tctx, extraSubnets) {
			if matcherSet[dt] {
				return true
			}
		}
	}
	return false
}

func findWorkloadContext(tctx *TenantContext, target string) *WorkloadContext {
	if tctx == nil {
		return nil
	}
	for i := range tctx.Workloads {
		w := &tctx.Workloads[i]
		if strings.EqualFold(w.ID, target) || strings.EqualFold(w.Name, target) {
			return w
		}
	}
	return nil
}

func findSubnetContext(tctx *TenantContext, target string) *SubnetContext {
	if tctx == nil {
		return nil
	}
	for i := range tctx.Subnets {
		s := &tctx.Subnets[i]
		if strings.EqualFold(s.ID, target) || strings.EqualFold(s.Name, target) {
			return s
		}
	}
	return nil
}

func findVPCContext(tctx *TenantContext, target string) *VPCContext {
	if tctx == nil {
		return nil
	}
	for i := range tctx.VPCs {
		v := &tctx.VPCs[i]
		if strings.EqualFold(v.ID, target) || strings.EqualFold(v.Name, target) {
			return v
		}
	}
	return nil
}

func findVolumeContext(tctx *TenantContext, target string) *VolumeContext {
	if tctx == nil {
		return nil
	}
	for i := range tctx.Volumes {
		v := &tctx.Volumes[i]
		if strings.EqualFold(v.ID, target) || strings.EqualFold(v.Name, target) {
			return v
		}
	}
	for i := range tctx.Workloads {
		for j := range tctx.Workloads[i].Volumes {
			v := &tctx.Workloads[i].Volumes[j]
			if strings.EqualFold(v.ID, target) || strings.EqualFold(v.Name, target) {
				return v
			}
		}
	}
	return nil
}

func floatingIPTargetExists(tctx *TenantContext, target, workloadTarget string) bool {
	if tctx == nil {
		return false
	}
	if findWorkloadContext(tctx, workloadTarget) != nil {
		return true
	}
	for _, w := range tctx.Workloads {
		for _, nic := range w.NICs {
			if strings.EqualFold(nic.FloatingIP, target) {
				return true
			}
		}
	}
	return false
}

func isStopToken(tok string) bool {
	switch tok {
	case "with", "in", "on", "for", "and", "then", "to", "from", "into", "under", "using",
		"create", "deploy", "add", "update", "resize", "scale", "patch", "modify", "attach",
		"move", "rewire", "delete", "remove", "nic", "interface", "vlan", "mtu",
		"vm", "pod", "vpc", "subnet", "volume", "disk", "pvc", "floating", "ip", "fip", "named", "called", "name":
		return true
	default:
		return false
	}
}

func isSpecToken(tok string) bool {
	if len(tok) == 0 {
		return false
	}
	allDigits := true
	for i := 0; i < len(tok); i++ {
		if tok[i] < '0' || tok[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return true
	}
	if strings.HasSuffix(tok, "vcpu") || strings.HasSuffix(tok, "gb") || strings.HasSuffix(tok, "gib") || strings.HasSuffix(tok, "mb") {
		return true
	}
	return false
}

func containsAny(s string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

func readString(v any) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}
