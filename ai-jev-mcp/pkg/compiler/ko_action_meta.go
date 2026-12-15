package compiler

import (
	"regexp"
	"strings"
)

type koMetaNounClass uint8

const (
	koMetaClassNone koMetaNounClass = iota
	koMetaClassList
	koMetaClassScope
)

type koMetaCaseKind uint8

const (
	koMetaCaseOther koMetaCaseKind = iota
	koMetaCaseAblative
	koMetaCaseDative
	koMetaCaseCopulaNeg
	koMetaCaseCopulaHead
)

type koActionMetaSpanKind uint8

const (
	koMetaSpanNone koActionMetaSpanKind = iota
	koMetaSpanExclusion
	koMetaSpanRetention
	koMetaSpanAmbiguous
	koMetaSpanScopeSelect
)

type koActionMetaSpan struct {
	Start      int
	HeadEnd    int
	End        int
	Action     string
	NounClass  koMetaNounClass
	CaseKind   koMetaCaseKind
	Kind       koActionMetaSpanKind
	Connective bool
	Adnominal  bool
}

type koActionMetaSummaryInfo struct {
	ExCreate     bool
	ExUpdate     bool
	ExDelete     bool
	ExGeneric    bool
	RetCreate    bool
	RetUpdate    bool
	RetDelete    bool
	RetGeneric   bool
	HasAmbiguous bool
}

type koMetaPredKind uint8

const (
	koMetaPredNone koMetaPredKind = iota
	koMetaPredExclude
	koMetaPredErase
	koMetaPredRetain
	koMetaPredSameAction
	koMetaPredInclude
)

const (
	koActionModCapture          = `((?:삭제|제거|해제|폐기|수정|변경|확장|이동|생성|만들|추가|배포|구축|설치|할당|발급|신설|신규)(?:할|될|하는|되는)?)`
	koMetaListNounPattern       = `(?:목록|리스트|명단|큐|배치|항목|계획|예정|일정|스케줄|작업|요청|안건)`
	koMetaScopeNounPattern      = `(?:대상군|후보군|대상|후보|범위)`
	koMetaAnyNounPattern        = `(?:` + koMetaListNounPattern + `|` + koMetaScopeNounPattern + `)`
	koMetaBridgeKindPattern     = `(?:리소스|자원|가상머신|인스턴스|파드|컨테이너|워크로드|서브넷|볼륨|디스크|공인\s*ip|플로팅\s*ip|플로팅|vm|pod|subnet|vpc|volume|disk|fip)`
	koMetaAblativeCasePattern   = `(?:(?:안|내|속)?(?:에서(?:는|도|만|부터|라도|나|야)?|에선)|중에서(?:는|도|만|부터|라도|나|야)?|중에선|중에(?:는|도|만|라도|나|야)?|중엔|중(?:\s|$|[.,;:!?)\]}]))`
	koMetaDativeCasePattern     = `(?:(?:안|내|속)?(?:에(?:다간|다가|단|는|도|만|다|라도|나|야|까지|조차|마저)?|엔))`
	koMetaCopulaNegCasePattern  = `(?:(?:이|가|은|는|도|만)?\s*(?:아니|아닌|아닐|아님|아닙|아녔|아냐|아뇨)\p{Hangul}*)`
	koMetaCopulaHeadCasePattern = `(?:(?:이|가|은|는|도|만)(?:\s|$|[.,;:!?()\[\]{}"'”’])|\s+)`
	koMetaBareListCopulaHead    = `(?:(?:이|가|은|는|도|만)(?:\s|$|[.,;:!?()\[\]{}"'”’]))`
	koMetaPredRightBound        = `(?:\s|$|[.,;:!?()\[\]{}"'”’]|(?:은|는|이|가|도|만|을|를)(?:\s|$|[.,;:!?()\[\]{}"'”’]))`
	koMetaRightBoundPattern     = `(?:` + koMetaAblativeCasePattern + `|` + koMetaDativeCasePattern + `|` + koMetaCopulaNegCasePattern + `|(?:으로|로)(?:는|도|만|부터)?|(?:으)?론|은|는|이|가|을|를|의|도|만|부터|부턴|까지|까진|조차|조찬|마저|마전|라도|나|이나|과|와|랑|이랑|인|이고|이며|이라(?:서|도)?|이니까|이니|이야|야|입니다|입니까|이지|지만|\s|$|[.,;:!?()\[\]{}"'”’])`
)

var (
	reKOActionMetaNP = regexp.MustCompile(
		`(?i)` + koActionModCapture +
			`(?:\s+` + koMetaBridgeKindPattern + `)?` +
			`(?:\s*` + koMetaAnyNounPattern + `){1,3}` +
			`(?:\s*` + koMetaBridgeKindPattern + `)?` +
			`(?:의\s*` + koMetaAnyNounPattern + `)?` +
			koMetaRightBoundPattern,
	)

	reKOActionMetaBarrierHead = regexp.MustCompile(
		`(?i)(?:` + koActionModCapture + `((?:\s+` + koMetaBridgeKindPattern + `)?(?:\s*` + koMetaAnyNounPattern + `){1,3}(?:\s*` + koMetaBridgeKindPattern + `)?(?:의\s*` + koMetaAnyNounPattern + `)?)` +
			`|(?:^|[\s,])(목록|리스트|명단))` +
			`\s*(` + koMetaAblativeCasePattern + `|` + koMetaDativeCasePattern + `|` + koMetaCopulaNegCasePattern + `)`,
	)

	reKOActionMetaHead = regexp.MustCompile(
		`(?i)(?:` + koActionModCapture + `((?:\s+` + koMetaBridgeKindPattern + `)?(?:\s*` + koMetaAnyNounPattern + `){1,3}(?:\s*` + koMetaBridgeKindPattern + `)?(?:의\s*` + koMetaAnyNounPattern + `)?)` +
			`\s*(` + koMetaAblativeCasePattern + `|` + koMetaDativeCasePattern + `|` + koMetaCopulaNegCasePattern + `|` + koMetaCopulaHeadCasePattern + `)` +
			`|(?:^|[\s,])(목록|리스트|명단)` +
			`\s*(` + koMetaAblativeCasePattern + `|` + koMetaDativeCasePattern + `|` + koMetaCopulaNegCasePattern + `|` + koMetaBareListCopulaHead + `))`,
	)

	reKOMetaCopulaNegCase  = regexp.MustCompile(`^` + koMetaCopulaNegCasePattern + `$`)
	reKOMetaAblativeCase   = regexp.MustCompile(`^` + koMetaAblativeCasePattern + `$`)
	reKOMetaDativeCase     = regexp.MustCompile(`^` + koMetaDativeCasePattern + `$`)
	reKOMetaCopulaHeadCase = regexp.MustCompile(`^(?:이|가|은|는|도|만)[.,;:!?()\[\]{}"'”’]?$`)
	reKOMetaCopulaNegWord  = regexp.MustCompile(`(?:아니기\s*때문에|(?:아니|아닌|아닐|아님|아닙|아녔|아냐|아뇨)\p{Hangul}*)`)
	reKOMetaCopulaNegPred  = regexp.MustCompile(`(?:^|[\s,])((?:아니기\s*때문에|(?:아니|아닌|아닐|아님|아닙|아녔|아냐|아뇨)\p{Hangul}*))(?:\s|$|[.,;:!?()\[\]{}"'”’])`)
	reKOMetaCopulaMidHard  = regexp.MustCompile(`[\n;:!?()\[\]{}"'”’]|\.\s+`)
	reKOMetaCopulaMidVerb  = regexp.MustCompile(`(?:^|[\s,])\p{Hangul}*(?:있|없|맞|틀리|되|돼|됐|하|해|했|보이|보여|남|빼|지우|지워|제외|배제|포함|넣|올리|유지|보존|확인|결정|확정|지정|선택|실행|적용|처리|진행|완료|발생|존재|해당|속하|속해|들어가|들어있|나오|나와)\p{Hangul}*(?:고(?:요)?|며|면서|서(?:요)?|(?:으)?니(?:까|깐)?|(?:으)?므로|지만|(?:은|는)데(?:요)?|거든(?:요)?|(?:으)?면|다|요|습니다|죠|지요|네(?:요)?|어(?:요)?|아(?:요)?|야|음|임)(?:\s|$|[.,;])|(?:^|[\s,])\p{Hangul}+(?:이고|이며|이라(?:서|도)?|인데(?:요)?|이지만|이어서|입니다|이야|예요|에요|을|를)(?:\s|$|[.,;])`)
	reKOMetaKindNoun       = regexp.MustCompile(`(?i)(?:^|[\s,(])` + koMetaBridgeKindPattern + `(?:\s|$|[.,;:!?()\[\]{}"'”’은는이가을를의도만])`)
	reKONonActionAdverb    = regexp.MustCompile(`(?:^|[\s,(（\[{"'“‘])(추가(?:로(?:는|도|만)?|적(?:으로(?:는|도|만)?|인)?)|신규로(?:는|도|만)?)(?:\s|$|[.,;:!?)\]）}"'”’])`)

	reKOListNounToken  = regexp.MustCompile(koMetaListNounPattern)
	reKOScopeNounToken = regexp.MustCompile(koMetaScopeNounPattern)

	reKOAblExclude = regexp.MustCompile(`(?:^|[\s,])((?:제외|배제|보류)(?:\s*(?:하|해|함|한|할|했|합|될|되|돼|됨|된|시키|시켜|시킴|시킨|시킬|시켰)\p{Hangul}*)?|걸러\p{Hangul}*|거르\p{Hangul}*|거른\p{Hangul}*|거를\p{Hangul}*|빼\p{Hangul}*|뺄\p{Hangul}*|뺀(?:다\p{Hangul}*|지\p{Hangul}*)?|뺐\p{Hangul}*|빠지\p{Hangul}*|빠져\p{Hangul}*|빠졌\p{Hangul}*|빠질\p{Hangul}*|빠진\p{Hangul}*)` + koMetaPredRightBound)
	reKOAblErase   = regexp.MustCompile(`(?:^|[\s,])(지우\p{Hangul}*|지워\p{Hangul}*|지웠\p{Hangul}*|지울\p{Hangul}*|지운\p{Hangul}*|지웁\p{Hangul}*|제거(?:\s*(?:하|해|함|한|할|했|합|될|되|돼|됨|된|시키|시켜|시킴|시킨|시킬|시켰)\p{Hangul}*)?|없애\p{Hangul}*|없앴\p{Hangul}*|없앨\p{Hangul}*|없앤\p{Hangul}*)` + koMetaPredRightBound)
	reKOAblRetain  = regexp.MustCompile(`(?:^|[\s,])(남겨\p{Hangul}*|남기\p{Hangul}*|남겼\p{Hangul}*|남길\p{Hangul}*|남긴\p{Hangul}*|놔두\p{Hangul}*|놔둬\p{Hangul}*|놔뒀\p{Hangul}*|놔둘\p{Hangul}*|놔둔\p{Hangul}*|내버려\s*(?:두|둬)\p{Hangul}*|그대로\s*(?:두|둬|뒀|둘|둔|놓|놔|유지)\p{Hangul}*|유지(?:\s*(?:하|해|함|한|할|했|합|될|되|돼|됨|된|시키|시켜)\p{Hangul}*)?|보존(?:\s*(?:하|해|함|한|할|했|합|될|되|돼|됨|된)\p{Hangul}*)?)` + koMetaPredRightBound)
	reKOAblSame    = regexp.MustCompile(`(?:^|[\s,])((?:삭제|해제|폐기|생성|추가|배포|구축|설치|할당|발급|신설|수정|변경|확장|이동|연결|재배치)(?:\s*(?:하|해|함|한|할|했|합|될|되|돼|됨|된|시키|시켜|시킴|시킨|시킬|시켰)\p{Hangul}*)?|만들\p{Hangul}*|만든\p{Hangul}*|만듭\p{Hangul}*)` + koMetaPredRightBound)

	reKODatInclude = regexp.MustCompile(`(?:^|[\s,])(넣\p{Hangul}*|집어넣\p{Hangul}*|포함(?:\s*(?:하|해|함|한|할|했|합|될|되|돼|됨|된|시키|시켜)\p{Hangul}*)?|올리\p{Hangul}*|올려\p{Hangul}*|올렸\p{Hangul}*|올릴\p{Hangul}*|올린\p{Hangul}*|추가(?:\s*(?:하|해|함|한|할|했|합|될|되|돼|됨|된)\p{Hangul}*)?|등록(?:\s*(?:하|해|함|한|할|했|합|될|되|돼|됨|된)\p{Hangul}*)?|담(?:아|고|지|으|을|은|기|았)\p{Hangul}*|기재(?:\s*(?:하|해|함|한|할|했|합|될|되|돼|됨|된)\p{Hangul}*)?|반영(?:\s*(?:하|해|함|한|할|했|합|될|되|돼|됨|된)\p{Hangul}*)?)` + koMetaPredRightBound)
	reKODatRetain  = regexp.MustCompile(`(?:^|[\s,])(남겨\p{Hangul}*|남기\p{Hangul}*|남겼\p{Hangul}*|남길\p{Hangul}*|남긴\p{Hangul}*|놔두\p{Hangul}*|놔둬\p{Hangul}*|놔뒀\p{Hangul}*|놔둘\p{Hangul}*|놔둔\p{Hangul}*|내버려\s*(?:두|둬)\p{Hangul}*|그대로\s*(?:두|둬|뒀|둘|둔|놓|놔|유지)\p{Hangul}*|유지(?:\s*(?:하|해|함|한|할|했|합|될|되|돼|됨|된|시키|시켜)\p{Hangul}*)?|보존(?:\s*(?:하|해|함|한|할|했|합|될|되|돼|됨|된)\p{Hangul}*)?|(?:두지|두면|놓지|놓으면)\p{Hangul}*)` + koMetaPredRightBound)

	reKOMetaBareNounEnd         = regexp.MustCompile(`(?:제외|배제|보류|제거|유지|보존|삭제|해제|폐기|생성|추가|배포|구축|설치|할당|발급|신설|신규|수정|변경|확장|이동|연결|재배치|포함|등록|기재|반영)$`)
	reKOMetaBareNounAux         = regexp.MustCompile(`^((?:(?:은|는|이|가|도|만|을|를)?\s+(?:절대\s*)?(?:안|못)\s*|(?:은|는|이|가|도|만|을|를)\s+)(?:하|해|한|할|함|했|합|돼|됨|되|된|될|시키|시켜|시킴|시킨|시킬|시켰)\p{Hangul}*)(?:\s|$|[.,;:!?()\[\]{}"'”’])`)
	reKOMetaJiEnd               = regexp.MustCompile(`(?:지(?:는|도|만|야|가|를|조차|마저)?|진|질)$`)
	reKOMetaNegAux              = regexp.MustCompile(`^(\s+(?:말(?:고(?:요)?|며|면서|아(?:요|라|야|서(?:요)?|줘\p{Hangul}*|주\p{Hangul}*)?|지(?:는|도|만|요)?|진|질|면|자|게(?:요)?|도록|았\p{Hangul}*|라(?:고)?)|마(?:세요|셔(?:서|요)?|시(?:고(?:요)?|며|면서|니(?:까|깐)?|므로|지만|는데(?:요)?|면|어(?:요)?|요|죠|지(?:요)?|길|기)|십시오|십쇼|라|요)?|맙시다|않(?:아(?:서(?:요)?|요|도|라)?|고(?:요)?|으며|으면서|으니(?:까|깐)?|으므로|지만|는데(?:요)?|거든(?:요)?|으시(?:고(?:요)?|며|면서|니(?:까|깐)?|므로|지만|는데(?:요)?|면|어(?:요)?|요|죠|지(?:요)?)|으세요|으셔(?:서|요)?|으셨\p{Hangul}*|으십시오|지(?:는|도|만|요)?|진|질|죠|습니다|으면|았\p{Hangul}*|겠\p{Hangul}*|은|을|던|는|네(?:요)?|다(?:고|면|는|니)?|도록)|못(?:\s*(?:하|해|한|할|함|했|합|하세|하시|하셔)\p{Hangul}*)))(?:\s|$|[.,;:!?()\[\]{}"'”’])`)
	reKOMetaGoNegDesireAux      = regexp.MustCompile(`^(\s+싶(?:지(?:는|도|만|야|가|를|조차|마저)?|진|질)\s*않\p{Hangul}*)(?:\s|$|[.,;:!?()\[\]{}"'”’])`)
	reKOMetaInfEnd              = regexp.MustCompile(`(?:해|시켜|빼|지워|없애|걸러(?:내)?|남겨|놔|놓아|내버려|넣어|올려|담아|말아|두어|빠져|돼|되어)$`)
	reKOMetaGeolleoNaeAux       = regexp.MustCompile(`^(\s+(?:내(?:요|라|서(?:요)?|고(?:요)?|며|면서|니(?:까|깐)?|므로|지만|는데(?:요)?|거든(?:요)?|세요|시(?:고(?:요)?|며|면서|니(?:까|깐)?|므로|지만|는데(?:요)?|면|어(?:요)?|요|죠|지(?:요)?)|십시오|지(?:는|도|만|요)?|진|질|면|겠\p{Hangul}*|네(?:요)?|어(?:요)?)?|냅니다|낼게(?:요)?|낼|낸|냈\p{Hangul}*))(?:\s|$|[.,;:!?()\[\]{}"'”’])`)
	reKOMetaInfAux              = regexp.MustCompile(`^(\s+(?:줘(?:요|라|서(?:요)?)?|주(?:고(?:요)?|며|면서|니(?:까|깐)?|므로|지만|는데(?:요)?|거든(?:요)?|세요|셔(?:서|요)?|시(?:고(?:요)?|며|면서|니(?:까|깐)?|므로|지만|는데(?:요)?|면|어(?:요)?|요|죠|지(?:요)?)|셨\p{Hangul}*|신|실|십시오|십쇼|지(?:는|도|만|요)?|진|질|면|겠\p{Hangul}*|어(?:요|서(?:요)?)?|네(?:요)?)|줍니다|줄게(?:요)?|줄래(?:요)?|줄|준|줬\p{Hangul}*|둬(?:요|라|서(?:요)?)?|두(?:고(?:요)?|며|면서|니(?:까|깐)?|므로|지만|는데(?:요)?|거든(?:요)?|세요|셔(?:서|요)?|시(?:고(?:요)?|며|면서|니(?:까|깐)?|므로|지만|는데(?:요)?|면|어(?:요)?|요|죠|지(?:요)?)|셨\p{Hangul}*|신|실|십시오|십쇼|지(?:는|도|만|요)?|진|질|면|겠\p{Hangul}*|어(?:요|서(?:요)?)?|네(?:요)?)|둡니다|둘게(?:요)?|둘래(?:요)?|둘|둔|뒀\p{Hangul}*|놔(?:요|라|서(?:요)?)?|놓(?:고(?:요)?|으며|으면서|으니(?:까|깐)?|으므로|지만|는데(?:요)?|거든(?:요)?|으세요|으셔(?:서|요)?|으시(?:고(?:요)?|며|면서|니(?:까|깐)?|므로|지만|는데(?:요)?|면|어(?:요)?|요|죠|지(?:요)?)|으셨\p{Hangul}*|으신|으실|으십시오|으십쇼|지(?:는|도|만|요)?|진|질|으면|겠\p{Hangul}*|아(?:요|서(?:요)?)?|네(?:요)?|습니다|을게(?:요)?|을|은)|놨\p{Hangul}*|버려(?:요|라|서(?:요)?)?|버리(?:고(?:요)?|며|면서|니(?:까|깐)?|므로|지만|는데(?:요)?|거든(?:요)?|세요|셔(?:서|요)?|시(?:고(?:요)?|며|면서|니(?:까|깐)?|므로|지만|는데(?:요)?|면|어(?:요)?|요|죠|지(?:요)?)|십시오|지(?:는|도|만|요)?|진|질|면|겠\p{Hangul}*|네(?:요)?)|버립니다|버릴게(?:요)?|버릴|버린|버렸\p{Hangul}*|드려(?:요|라|서(?:요)?)?|드리(?:고(?:요)?|며|면서|니(?:까|깐)?|므로|지만|는데(?:요)?|거든(?:요)?|지(?:는|도|만|요)?|진|질|면|겠\p{Hangul}*|네(?:요)?)|드립니다|드릴게(?:요)?|드릴|드린|드렸\p{Hangul}*))(?:\s|$|[.,;:!?()\[\]{}"'”’])`)
	reKOMetaMyeonAux            = regexp.MustCompile(`^(\s+(?:절대\s*)?안\s*(?:돼(?:요|라|서(?:요)?)?|됨|되(?:고(?:요)?|며|면서|니(?:까|깐)?|므로|지만|는데(?:요)?|거든(?:요)?|면|지(?:는|도|만|요)?|진|질|죠|네(?:요)?|어(?:요|서(?:요)?)?|겠\p{Hangul}*)|됩니다|된다(?:고|면|는|니)?|될|된|되었\p{Hangul}*|됐\p{Hangul}*))(?:\s|$|[.,;:!?()\[\]{}"'”’])`)
	reKOMetaAdnomBeforeStateEnd = regexp.MustCompile(`(?:은|는|한|된|뺀|둔|놓은|지운|남긴|빠진|걸른|없앤|넣은|올린|담은|시킨|드린|버린|준)$`)
	reKOMetaStateAux            = regexp.MustCompile(`^(\s+(?:채(?:로)?|상태(?:로|에서)?))(?:\s|$|[.,;:!?()\[\]{}"'”’])`)

	reKONonExclusionPpae        = regexp.MustCompile(`^(?:빼곡|빼어(?:나|난|났|남|날)|빼앗|빼빼|빼꼼|뺄셈)`)
	reKOMetaShortNegPrefix      = regexp.MustCompile(`(?:^|[\s,])(?:절대\s*)?(?:안|못)\s*$`)
	reKOMetaLongNegInPred       = regexp.MustCompile(`(?:지(?:는|도|만|야|가|를|조차|마저)?|진|질)\s*(?:말|마|않|못)|면\s*안\s*(?:돼|됨|되)|(?:은|는|도|만|을|를)?\s*(?:절대\s*)?(?:안|못)\s*(?:하|해|한|할|함|했|되|돼|됨|된|될|시키|시켜)|고\s*싶(?:지(?:는|도|만|야|가|를|조차|마저)?|진|질)\s*않`)
	reKOMetaMidBarrier          = regexp.MustCompile(`(?i)[\n;!?]|\.\s+|\b(?:but|however|whereas|then|or|nor)\b|(?:^|\s)(?:그리고|하지만|그러나|또는|혹은|아니면|대신(?:에)?|말고)(?:\s|$)`)
	reKOMetaClauseConnectiveEnd = regexp.MustCompile(`(?:고(?:요)?|며|면서|서(?:요)?|(?:으)?니(?:까|깐)?|(?:으)?므로|지만|(?:은|는)데(?:요)?|기(?:\s*때문에|에)|거든(?:요)?|채(?:로)?|상태(?:로|에서)?)$`)
	reKOMetaCopulaConnectiveEnd = regexp.MustCompile(`(?:아니(?:고(?:요)?|며|면서|라(?:서|도)?|니(?:까|깐)?|므로|지만|거든(?:요)?|기(?:\s*때문에|에)|어서(?:요)?|어도|었(?:으나|지만|는데(?:요)?|으니(?:까|깐)?|고(?:요)?|으므로|어서(?:요)?)|더라도)|아닌데(?:요|도)?|아님에도|아녔(?:으나|지만|는데(?:요)?|으니(?:까|깐)?|고(?:요)?|으므로|어서(?:요)?)|아닐(?:지라도|텐데(?:요)?))$`)
	reKOMetaAdnominalEnd        = regexp.MustCompile(`(?:(?:제외|배제|보류)(?:\s*(?:된|한|하는|되는|시킨|시키는))|빠진|뺀|지운|제거(?:\s*(?:된|한|하는|되는|시킨|시키는))|아닌|아니던|아녔던|아니었던|아닐|아니라는|아녔다는|아니었다는|아닐라는)$`)
)

func koMetaActionFromModifier(mod string) string {
	switch {
	case strings.HasPrefix(mod, "삭제"), strings.HasPrefix(mod, "제거"), strings.HasPrefix(mod, "해제"), strings.HasPrefix(mod, "폐기"):
		return ActionDelete
	case strings.HasPrefix(mod, "수정"), strings.HasPrefix(mod, "변경"), strings.HasPrefix(mod, "확장"), strings.HasPrefix(mod, "이동"), strings.HasPrefix(mod, "연결"), strings.HasPrefix(mod, "재배치"):
		return ActionUpdate
	case strings.HasPrefix(mod, "생성"), strings.HasPrefix(mod, "만들"), strings.HasPrefix(mod, "추가"), strings.HasPrefix(mod, "배포"), strings.HasPrefix(mod, "구축"), strings.HasPrefix(mod, "설치"), strings.HasPrefix(mod, "할당"), strings.HasPrefix(mod, "발급"), strings.HasPrefix(mod, "신설"), strings.HasPrefix(mod, "신규"):
		return ActionCreate
	default:
		return ""
	}
}

func classifyKOMetaNounPhrase(nounBody string) koMetaNounClass {
	lastList := -1
	for _, loc := range reKOListNounToken.FindAllStringIndex(nounBody, -1) {
		if loc[0] > lastList {
			lastList = loc[0]
		}
	}
	lastScope := -1
	for _, loc := range reKOScopeNounToken.FindAllStringIndex(nounBody, -1) {
		if loc[0] > lastScope {
			lastScope = loc[0]
		}
	}
	if lastList < 0 && lastScope < 0 {
		return koMetaClassNone
	}
	if lastList >= lastScope {
		return koMetaClassList
	}
	return koMetaClassScope
}

func classifyKOMetaCaseKind(caseText string) koMetaCaseKind {
	trimmed := strings.TrimSpace(caseText)
	if trimmed == "" {
		if caseText != "" {
			return koMetaCaseCopulaHead
		}
		return koMetaCaseOther
	}
	switch {
	case reKOMetaCopulaNegCase.MatchString(trimmed):
		return koMetaCaseCopulaNeg
	case reKOMetaAblativeCase.MatchString(trimmed):
		return koMetaCaseAblative
	case reKOMetaDativeCase.MatchString(trimmed):
		return koMetaCaseDative
	case reKOMetaCopulaHeadCase.MatchString(trimmed):
		return koMetaCaseCopulaHead
	default:
		return koMetaCaseOther
	}
}

func maskNonActionKOAdverbs(text string) string {
	cur := text
	offset := 0
	for offset < len(cur) {
		m := reKONonActionAdverb.FindStringSubmatchIndex(cur[offset:])
		if len(m) < 4 || m[2] < 0 || m[3] <= m[2] {
			break
		}
		start := offset + m[2]
		end := offset + m[3]
		cur = cur[:start] + " " + cur[end:]
		offset = start + 1
	}
	return cur
}

func maskKOActionMetaNounPhrases(text string) string {
	matches := reKOActionMetaNP.FindAllStringSubmatchIndex(text, -1)
	if len(matches) == 0 {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	last := 0
	for _, m := range matches {
		if len(m) < 4 || m[2] < 0 || m[3] <= m[2] || m[2] < last {
			continue
		}
		b.WriteString(text[last:m[2]])
		b.WriteByte(' ')
		last = m[3]
	}
	b.WriteString(text[last:])
	return b.String()
}

type koMetaPredCandidate struct {
	matchStart int
	predStart  int
	end        int
	kind       koMetaPredKind
}

func extendKOMetaPredEnd(tail string, predStart, predEnd int) int {
	curEnd := predEnd
	for step := 0; step < 4; step++ {
		if curEnd >= len(tail) {
			break
		}
		curPred := tail[predStart:curEnd]
		rest := tail[curEnd:]
		var m []int
		switch {
		case reKOMetaBareNounEnd.MatchString(curPred):
			m = reKOMetaBareNounAux.FindStringSubmatchIndex(rest)
		case reKOMetaJiEnd.MatchString(curPred):
			m = reKOMetaNegAux.FindStringSubmatchIndex(rest)
		case strings.HasSuffix(curPred, "고"):
			m = reKOMetaGoNegDesireAux.FindStringSubmatchIndex(rest)
		case reKOMetaInfEnd.MatchString(curPred):
			if strings.HasSuffix(curPred, "걸러") {
				m = reKOMetaGeolleoNaeAux.FindStringSubmatchIndex(rest)
			}
			if len(m) < 4 {
				m = reKOMetaInfAux.FindStringSubmatchIndex(rest)
			}
		case strings.HasSuffix(curPred, "면"):
			m = reKOMetaMyeonAux.FindStringSubmatchIndex(rest)
		case reKOMetaAdnomBeforeStateEnd.MatchString(curPred):
			m = reKOMetaStateAux.FindStringSubmatchIndex(rest)
		}
		if len(m) < 4 || m[2] < 0 || m[3] <= m[2] {
			break
		}
		curEnd += m[3]
	}
	return curEnd
}

func findEarliestKOMetaPred(tail string, searchFrom int, caseKind koMetaCaseKind) koMetaPredCandidate {
	if searchFrom < 0 {
		searchFrom = 0
	}
	if searchFrom >= len(tail) {
		return koMetaPredCandidate{}
	}
	sub := tail[searchFrom:]
	type predSpec struct {
		re   *regexp.Regexp
		kind koMetaPredKind
	}
	var specs []predSpec
	switch caseKind {
	case koMetaCaseAblative:
		specs = []predSpec{
			{re: reKOAblExclude, kind: koMetaPredExclude},
			{re: reKOAblErase, kind: koMetaPredErase},
			{re: reKOAblRetain, kind: koMetaPredRetain},
			{re: reKOAblSame, kind: koMetaPredSameAction},
		}
	case koMetaCaseDative:
		specs = []predSpec{
			{re: reKODatInclude, kind: koMetaPredInclude},
			{re: reKODatRetain, kind: koMetaPredRetain},
		}
	default:
		return koMetaPredCandidate{}
	}

	best := koMetaPredCandidate{matchStart: -1}
	for _, spec := range specs {
		m := spec.re.FindStringSubmatchIndex(sub)
		if len(m) < 4 || m[2] < 0 || m[3] <= m[2] {
			continue
		}
		cand := koMetaPredCandidate{
			matchStart: searchFrom + m[0],
			predStart:  searchFrom + m[2],
			end:        extendKOMetaPredEnd(tail, searchFrom+m[2], searchFrom+m[3]),
			kind:       spec.kind,
		}
		if best.matchStart < 0 ||
			cand.predStart < best.predStart ||
			(cand.predStart == best.predStart && cand.end > best.end) {
			best = cand
		}
	}
	return best
}

func classifyKOActionMetaSpanKind(
	headAction string,
	nounClass koMetaNounClass,
	caseKind koMetaCaseKind,
	predKind koMetaPredKind,
	predText string,
	isNeg bool,
) koActionMetaSpanKind {
	switch caseKind {
	case koMetaCaseAblative:
		switch predKind {
		case koMetaPredExclude:
			if isNeg {
				return koMetaSpanRetention
			}
			return koMetaSpanExclusion
		case koMetaPredErase:
			if isNeg {
				return koMetaSpanRetention
			}
			if nounClass == koMetaClassList {
				return koMetaSpanExclusion
			}
			if nounClass == koMetaClassScope {
				if strings.HasPrefix(predText, "제거") {
					return koMetaSpanAmbiguous
				}
				return koMetaSpanExclusion
			}
		case koMetaPredRetain:
			if isNeg {
				return koMetaSpanExclusion
			}
			return koMetaSpanRetention
		case koMetaPredSameAction:
			predAction := koMetaActionFromModifier(predText)
			if nounClass == koMetaClassList && predAction == ActionDelete {
				if isNeg {
					return koMetaSpanRetention
				}
				return koMetaSpanAmbiguous
			}
			if nounClass == koMetaClassScope && headAction != "" && headAction != ActionDelete && predAction == ActionDelete {
				if isNeg {
					return koMetaSpanRetention
				}
				return koMetaSpanAmbiguous
			}
			if headAction != "" && predAction != headAction {
				return koMetaSpanNone
			}
			if headAction == "" && predAction != ActionDelete {
				return koMetaSpanNone
			}
			if isNeg {
				if nounClass == koMetaClassList {
					return koMetaSpanRetention
				}
				if nounClass == koMetaClassScope {
					return koMetaSpanScopeSelect
				}
				return koMetaSpanNone
			}
			if nounClass == koMetaClassList {
				return koMetaSpanAmbiguous
			}
			if nounClass == koMetaClassScope {
				return koMetaSpanScopeSelect
			}
		}
	case koMetaCaseDative:
		switch predKind {
		case koMetaPredInclude:
			if isNeg {
				return koMetaSpanExclusion
			}
			return koMetaSpanRetention
		case koMetaPredRetain:
			if isNeg {
				return koMetaSpanExclusion
			}
			return koMetaSpanRetention
		}
	}
	return koMetaSpanNone
}

func buildCopulaNegMetaSpan(headStart, headEnd, end int, headAction string, nounClass koMetaNounClass, negWord string) (koActionMetaSpan, bool) {
	trimmed := strings.TrimSpace(negWord)
	if trimmed == "" || trimmed == "아니면" {
		return koActionMetaSpan{}, false
	}
	adnom := reKOMetaAdnominalEnd.MatchString(trimmed)
	conn := !adnom && reKOMetaCopulaConnectiveEnd.MatchString(trimmed)
	return koActionMetaSpan{
		Start:      headStart,
		HeadEnd:    headEnd,
		End:        end,
		Action:     headAction,
		NounClass:  nounClass,
		CaseKind:   koMetaCaseCopulaNeg,
		Kind:       koMetaSpanExclusion,
		Connective: conn,
		Adnominal:  adnom,
	}, true
}

func findCopulaNegMetaSpan(text string, headStart, headEnd int, headAction string, nounClass koMetaNounClass, tctx *TenantContext) (koActionMetaSpan, bool) {
	tail := text[headEnd:]
	m := reKOMetaCopulaNegPred.FindStringSubmatchIndex(tail)
	if len(m) < 4 || m[2] < 0 || m[3] <= m[2] {
		return koActionMetaSpan{}, false
	}
	mid := tail[:m[2]]
	if reKOMetaMidBarrier.MatchString(mid) || reKOMetaCopulaMidHard.MatchString(mid) || reKOActionMetaBarrierHead.MatchString(mid) {
		return koActionMetaSpan{}, false
	}
	if len(strings.Fields(mid)) > 6 {
		return koActionMetaSpan{}, false
	}
	if segmentMentionsExplicitResourceID(mid, tctx) || hasCompoundLatinToken(mid) || reKOMetaKindNoun.MatchString(mid) {
		return koActionMetaSpan{}, false
	}
	midScan := rawActionScanText(maskKOActionMetaNounPhrases(mid), tctx)
	if hasRawDeleteAction(midScan) || hasRawUpdateAction(midScan) || hasRawCreateAction(midScan) {
		return koActionMetaSpan{}, false
	}
	if reKOMetaCopulaMidVerb.MatchString(mid) {
		return koActionMetaSpan{}, false
	}
	return buildCopulaNegMetaSpan(headStart, headEnd, headEnd+m[3], headAction, nounClass, tail[m[2]:m[3]])
}

func findKOActionMetaSpans(text string, tctx *TenantContext) []koActionMetaSpan {
	var out []koActionMetaSpan
	cursor := 0
	for cursor < len(text) {
		hm := reKOActionMetaHead.FindStringSubmatchIndex(text[cursor:])
		if len(hm) < 12 {
			break
		}
		headStart := cursor + hm[0]
		for headStart < cursor+hm[1] && (text[headStart] == ' ' || text[headStart] == '\t' || text[headStart] == ',') {
			headStart++
		}
		headEnd := cursor + hm[1]
		headAction := ""
		nounBody := ""
		caseText := ""
		if hm[2] >= 0 && hm[3] > hm[2] {
			headAction = koMetaActionFromModifier(text[cursor+hm[2] : cursor+hm[3]])
			if hm[4] >= 0 && hm[5] > hm[4] {
				nounBody = text[cursor+hm[4] : cursor+hm[5]]
			}
			if hm[6] >= 0 && hm[7] > hm[6] {
				caseText = text[cursor+hm[6] : cursor+hm[7]]
			}
		} else if hm[8] >= 0 && hm[9] > hm[8] {
			nounBody = text[cursor+hm[8] : cursor+hm[9]]
			if hm[10] >= 0 && hm[11] > hm[10] {
				caseText = text[cursor+hm[10] : cursor+hm[11]]
			}
		}
		nounClass := classifyKOMetaNounPhrase(nounBody)
		caseKind := classifyKOMetaCaseKind(caseText)
		if nounClass == koMetaClassNone || caseKind == koMetaCaseOther {
			cursor = headEnd
			continue
		}
		if caseKind == koMetaCaseCopulaNeg {
			negWord := reKOMetaCopulaNegWord.FindString(strings.TrimSpace(caseText))
			if sp, ok := buildCopulaNegMetaSpan(headStart, headEnd, headEnd, headAction, nounClass, negWord); ok {
				out = append(out, sp)
			}
			cursor = headEnd
			continue
		}
		if caseKind == koMetaCaseCopulaHead {
			if sp, ok := findCopulaNegMetaSpan(text, headStart, headEnd, headAction, nounClass, tctx); ok {
				out = append(out, sp)
				cursor = sp.End
				continue
			}
			cursor = headEnd
			continue
		}

		tail := text[headEnd:]
		searchFrom := 0
		emitted := false
		for searchFrom < len(tail) {
			cand := findEarliestKOMetaPred(tail, searchFrom, caseKind)
			if cand.matchStart < 0 {
				break
			}
			mid := tail[:cand.predStart]
			if reKOMetaMidBarrier.MatchString(mid) || reKOActionMetaBarrierHead.MatchString(mid) {
				break
			}
			midScan := rawActionScanText(maskKOActionMetaNounPhrases(mid), tctx)
			if hasRawDeleteAction(midScan) || hasRawUpdateAction(midScan) || hasRawCreateAction(midScan) {
				break
			}
			predText := tail[cand.predStart:cand.end]
			if strings.TrimSpace(maskNonActionKOAdverbs(predText)) == "" ||
				(cand.kind == koMetaPredExclude && reKONonExclusionPpae.MatchString(predText)) {
				if cand.end <= searchFrom {
					break
				}
				searchFrom = cand.end
				continue
			}
			isNeg := reKOMetaLongNegInPred.MatchString(predText) || reKOMetaShortNegPrefix.MatchString(mid)
			spanKind := classifyKOActionMetaSpanKind(headAction, nounClass, caseKind, cand.kind, predText, isNeg)
			if spanKind == koMetaSpanNone {
				break
			}
			adnom := reKOMetaAdnominalEnd.MatchString(predText)
			conn := !adnom && reKOMetaClauseConnectiveEnd.MatchString(predText)
			out = append(out, koActionMetaSpan{
				Start:      headStart,
				HeadEnd:    headEnd,
				End:        headEnd + cand.end,
				Action:     headAction,
				NounClass:  nounClass,
				CaseKind:   caseKind,
				Kind:       spanKind,
				Connective: conn,
				Adnominal:  adnom,
			})
			cursor = headEnd + cand.end
			emitted = true
			break
		}
		if !emitted {
			if caseKind == koMetaCaseAblative || caseKind == koMetaCaseDative {
				seg := tail
				if loc := reKOMetaMidBarrier.FindStringIndex(seg); len(loc) == 2 {
					seg = seg[:loc[0]]
				}
				if loc := reKOActionMetaBarrierHead.FindStringIndex(seg); len(loc) == 2 {
					seg = seg[:loc[0]]
				}
				segScan := rawActionScanText(maskKOActionMetaNounPhrases(seg), tctx)
				if hasRawDeleteAction(segScan) || hasRawUpdateAction(segScan) || hasRawCreateAction(segScan) {
					out = append(out, koActionMetaSpan{
						Start:     headStart,
						HeadEnd:   headEnd,
						End:       headEnd + len(seg),
						Action:    headAction,
						NounClass: nounClass,
						CaseKind:  caseKind,
						Kind:      koMetaSpanAmbiguous,
					})
					cursor = headEnd + len(seg)
					continue
				}
			}
			cursor = headEnd
		}
	}
	return out
}

func summarizeKOActionMeta(text string, tctx *TenantContext) koActionMetaSummaryInfo {
	var info koActionMetaSummaryInfo
	for _, sp := range findKOActionMetaSpans(text, tctx) {
		switch sp.Kind {
		case koMetaSpanExclusion:
			switch sp.Action {
			case ActionCreate:
				info.ExCreate = true
			case ActionUpdate:
				info.ExUpdate = true
			case ActionDelete:
				info.ExDelete = true
			default:
				info.ExGeneric = true
			}
		case koMetaSpanRetention:
			switch sp.Action {
			case ActionCreate:
				info.RetCreate = true
			case ActionUpdate:
				info.RetUpdate = true
			case ActionDelete:
				info.RetDelete = true
			default:
				info.RetGeneric = true
			}
		case koMetaSpanAmbiguous:
			info.HasAmbiguous = true
		}
	}
	return info
}

func hasAmbiguousKOActionMetaClause(text string, tctx *TenantContext) bool {
	return summarizeKOActionMeta(text, tctx).HasAmbiguous
}

func stripNonExecutingKOActionMetaSpans(text string, tctx *TenantContext) string {
	spans := findKOActionMetaSpans(text, tctx)
	if len(spans) == 0 {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	last := 0
	for _, sp := range spans {
		if sp.Kind != koMetaSpanExclusion && sp.Kind != koMetaSpanRetention {
			continue
		}
		if sp.Start < last {
			continue
		}
		b.WriteString(text[last:sp.Start])
		b.WriteByte(' ')
		last = sp.End
	}
	b.WriteString(text[last:])
	return strings.TrimSpace(b.String())
}

func stripKOScopeSelectHeads(text string, tctx *TenantContext) string {
	spans := findKOActionMetaSpans(text, tctx)
	if len(spans) == 0 {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	last := 0
	for _, sp := range spans {
		if sp.Kind != koMetaSpanScopeSelect {
			continue
		}
		if sp.Start < last {
			continue
		}
		b.WriteString(text[last:sp.Start])
		b.WriteByte(' ')
		last = sp.HeadEnd
	}
	b.WriteString(text[last:])
	return strings.TrimSpace(b.String())
}

func hasProtectiveKOActionMetaSpan(text string, tctx *TenantContext) bool {
	spans := findKOActionMetaSpans(text, tctx)
	var prot []koActionMetaSpan
	hasNonAdnominal := false
	for _, sp := range spans {
		if sp.Kind == koMetaSpanExclusion || sp.Kind == koMetaSpanRetention {
			prot = append(prot, sp)
			if !sp.Adnominal {
				hasNonAdnominal = true
			}
		}
	}
	if len(prot) == 0 {
		return false
	}
	if hasNonAdnominal {
		return true
	}
	outsideScan := rawActionScanText(maskKOActionMetaNounPhrases(stripNonExecutingKOActionMetaSpans(text, tctx)), tctx)
	outDel := hasRawDeleteAction(outsideScan)
	outUpd := hasRawUpdateAction(outsideScan)
	outCre := hasRawCreateAction(outsideScan)
	if !outDel && !outUpd && !outCre {
		return true
	}
	for _, sp := range prot {
		switch sp.Action {
		case "":
			return true
		case ActionDelete:
			if outDel {
				return true
			}
		case ActionUpdate:
			if outUpd {
				return true
			}
		case ActionCreate:
			if outCre {
				return true
			}
		}
	}
	return false
}
