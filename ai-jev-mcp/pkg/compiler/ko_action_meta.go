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
	koActionModCapture      = `((?:삭제|제거|해제|폐기|수정|변경|확장|이동|생성|만들|추가|배포|구축|설치|할당|발급|신설|신규)(?:할|될|하는|되는)?)`
	koMetaListNounPattern   = `(?:목록|리스트|명단|큐|배치|항목|계획|예정|일정|스케줄|작업|요청|안건)`
	koMetaScopeNounPattern  = `(?:대상군|후보군|대상|후보|범위)`
	koMetaAnyNounPattern    = `(?:` + koMetaListNounPattern + `|` + koMetaScopeNounPattern + `)`
	koMetaBridgeKindPattern = `(?:리소스|자원|가상머신|인스턴스|파드|컨테이너|워크로드|서브넷|볼륨|디스크|공인\s*ip|플로팅\s*ip|플로팅|vm|pod|subnet|vpc|volume|disk|fip)`
	koMetaRightBoundPattern = `(?:에서(?:는|도|만|부터|라도|나|야)?|에선|중에서(?:는|도|만|라도|나)?|중에선|중에(?:는|도|만)?|중엔|\s+중(?:\s|$|[.,;!?)\]])|에(?:는|도|만|다가|다|라도|나)?|(?:으로|로)(?:는|도|만|부터)?|은|는|이|가|을|를|의|도|만|부터|까지|조차|마저|라도|나|이나|과|와|랑|이랑|인|이고|이며|이라(?:서|도)?|이니까|이니|이야|야|입니다|입니까|이지|지만|\s|$|[.,;:!?()\[\]{}"'”’])`
	koMetaSpacedTailPattern = `(?:\s+(?:(?:(?:은|는|도|만|을|를)?\s*(?:절대\s*)?)?(?:안|못)\s*(?:하|해|한|할|함|했|돼|됨|되|된|될|시키|시켜)\p{Hangul}*|(?:는|도|만)?\s*(?:말|마|않|못)\p{Hangul}*|싶(?:지(?:는|도|만|야|가|를|조차|마저)?|진|질)\s*않\p{Hangul}*|줘\p{Hangul}*|주\p{Hangul}*|두\p{Hangul}*|둬\p{Hangul}*|놓\p{Hangul}*|놔\p{Hangul}*|버리\p{Hangul}*|버려\p{Hangul}*|드리\p{Hangul}*|드려\p{Hangul}*|시\p{Hangul}*|세\p{Hangul}*|요|채(?:로)?|상태(?:로|에서)?)){0,4}`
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

	reKOActionMetaHead = regexp.MustCompile(
		`(?i)(?:` + koActionModCapture + `((?:\s+` + koMetaBridgeKindPattern + `)?(?:\s*` + koMetaAnyNounPattern + `){1,3}(?:\s*` + koMetaBridgeKindPattern + `)?(?:의\s*` + koMetaAnyNounPattern + `)?)` +
			`|(?:^|[\s,])(목록|리스트|명단))` +
			`\s*(에서(?:는|도|만|부터|라도|나|야)?|에선|중에서(?:는|도|만|라도|나)?|중에선|중에(?:는|도|만)?|중엔|중(?:\s|$|[.,;!?)\]])|에(?:는|도|만|다가|다)?|(?:이|가|은|는)?\s*아니\p{Hangul}*)`,
	)

	reKOListNounToken  = regexp.MustCompile(koMetaListNounPattern)
	reKOScopeNounToken = regexp.MustCompile(koMetaScopeNounPattern)

	reKOAblExclude = regexp.MustCompile(`(?:^|[\s,])((?:제외|배제|보류)(?:\s*(?:하|해|함|한|할|했|될|되|돼|된|시키|시켜|시킴|시킨|시킬|시켰)\p{Hangul}*)?|걸러\p{Hangul}*|거르\p{Hangul}*|거른\p{Hangul}*|거를\p{Hangul}*|빼\p{Hangul}*|뺄\p{Hangul}*|뺀(?:\s|$|[.,;!?]|다\p{Hangul}*|지\p{Hangul}*)|뺐\p{Hangul}*|빠지\p{Hangul}*|빠져\p{Hangul}*|빠졌\p{Hangul}*|빠질\p{Hangul}*|빠진\p{Hangul}*)` + koMetaSpacedTailPattern)
	reKOAblErase   = regexp.MustCompile(`(?:^|[\s,])(지우\p{Hangul}*|지워\p{Hangul}*|지웠\p{Hangul}*|지울\p{Hangul}*|지운\p{Hangul}*|지웁\p{Hangul}*|제거(?:\s*(?:하|해|함|한|할|했|될|되|돼|된|시키|시켜|시킴|시킨|시킬|시켰)\p{Hangul}*)?|없애\p{Hangul}*|없앴\p{Hangul}*|없앨\p{Hangul}*|없앤\p{Hangul}*)` + koMetaSpacedTailPattern)
	reKOAblRetain  = regexp.MustCompile(`(?:^|[\s,])(남겨(?:\s*(?:두|둬|놓|놔|주|줘|시|세)\p{Hangul}*)?\p{Hangul}*|남기\p{Hangul}*|남겼\p{Hangul}*|남길\p{Hangul}*|남긴\p{Hangul}*|놔두\p{Hangul}*|놔둬\p{Hangul}*|놔뒀\p{Hangul}*|놔둘\p{Hangul}*|놔둔\p{Hangul}*|내버려\s*(?:두|둬)\p{Hangul}*|그대로\s*(?:두|둬|뒀|둘|둔|놓|놔|유지)\p{Hangul}*|유지(?:\s*(?:하|해|함|한|할|했|될|되|돼|된|시키|시켜)\p{Hangul}*)?|보존(?:\s*(?:하|해|함|한|할|했|될|되|돼|된)\p{Hangul}*)?)` + koMetaSpacedTailPattern)
	reKOAblSame    = regexp.MustCompile(`(?:^|[\s,])((?:삭제|해제|폐기|생성|만들|추가|배포|구축|설치|할당|발급|신설|신규|수정|변경|확장|이동|연결|재배치)(?:\s*(?:하|해|함|한|할|했|될|되|돼|된|시키|시켜)\p{Hangul}*)?\p{Hangul}*)` + koMetaSpacedTailPattern)

	reKODatInclude = regexp.MustCompile(`(?:^|[\s,])(넣\p{Hangul}*|집어넣\p{Hangul}*|포함(?:\s*(?:하|해|함|한|할|했|될|되|돼|된|시키|시켜)\p{Hangul}*)?|올리\p{Hangul}*|올려\p{Hangul}*|올렸\p{Hangul}*|올릴\p{Hangul}*|올린\p{Hangul}*|추가(?:\s*(?:하|해|함|한|할|했|될|되|돼|된)\p{Hangul}*)?|등록(?:\s*(?:하|해|함|한|할|했|될|되|돼|된)\p{Hangul}*)?|담(?:아|고|지|으|을|은|기|았)\p{Hangul}*|기재(?:\s*(?:하|해|함|한|할|했|될|되|돼|된)\p{Hangul}*)?|반영(?:\s*(?:하|해|함|한|할|했|될|되|돼|된)\p{Hangul}*)?)` + koMetaSpacedTailPattern)
	reKODatRetain  = regexp.MustCompile(`(?:^|[\s,])(남겨(?:\s*(?:두|둬|놓|놔|주|줘|시|세)\p{Hangul}*)?\p{Hangul}*|남기\p{Hangul}*|남겼\p{Hangul}*|남길\p{Hangul}*|남긴\p{Hangul}*|놔두\p{Hangul}*|놔둬\p{Hangul}*|놔뒀\p{Hangul}*|놔둘\p{Hangul}*|놔둔\p{Hangul}*|내버려\s*(?:두|둬)\p{Hangul}*|그대로\s*(?:두|둬|뒀|둘|둔|놓|놔|유지)\p{Hangul}*|유지(?:\s*(?:하|해|함|한|할|했|될|되|돼|된|시키|시켜)\p{Hangul}*)?|보존(?:\s*(?:하|해|함|한|할|했|될|되|돼|된)\p{Hangul}*)?|(?:두지|두면|놓지|놓으면)\p{Hangul}*)` + koMetaSpacedTailPattern)

	reKONonExclusionPpae        = regexp.MustCompile(`^(?:빼곡|빼어(?:나|난|났|남|날)|빼앗|빼빼|빼꼼|뺄셈)`)
	reKOMetaShortNegPrefix      = regexp.MustCompile(`(?:^|[\s,])(?:절대\s*)?(?:안|못)\s*$`)
	reKOMetaLongNegInPred       = regexp.MustCompile(`(?:지(?:는|도|만|야|가|를|조차|마저)?|진|질)\s*(?:말|마|않|못)|면\s*안\s*(?:돼|됨|되)|(?:은|는|도|만|을|를)?\s*(?:절대\s*)?(?:안|못)\s*(?:하|해|한|할|함|했|되|돼|됨|된|될|시키|시켜)|고\s*싶(?:지(?:는|도|만|야|가|를|조차|마저)?|진|질)\s*않`)
	reKOMetaMidBarrier          = regexp.MustCompile(`(?i)[\n;!?]|\.\s+|\b(?:but|however|whereas|then|or|nor)\b|(?:^|\s)(?:그리고|하지만|그러나|또는|혹은|아니면|대신(?:에)?|말고)(?:\s|$)`)
	reKOMetaClauseConnectiveEnd = regexp.MustCompile(`(?:고(?:요)?|며|면서|서(?:요)?|(?:으)?니(?:까|깐)?|(?:으)?므로|지만|(?:은|는)데(?:요)?|기(?:\s*때문에|에)|거든(?:요)?|(?:은|는)\s*채(?:로)?|(?:은|는)\s*상태(?:로|에서)?)$`)
	reKOMetaCopulaConnectiveEnd = regexp.MustCompile(`(?:아니(?:고(?:요)?|며|면서|라(?:서|고)?|니(?:까|깐)?|므로|지만|거든(?:요)?|면)|아닌데(?:요)?)$`)
	reKOMetaAdnominalEnd        = regexp.MustCompile(`(?:(?:제외|배제|보류)(?:된|한|하는|되는|시킨|시키는)|빠진|뺀|지운|제거된|제거한|아닌|아니던)$`)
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
	switch {
	case strings.Contains(trimmed, "아니"):
		return koMetaCaseCopulaNeg
	case strings.HasPrefix(trimmed, "에서"), strings.HasPrefix(trimmed, "에선"), strings.HasPrefix(trimmed, "중"):
		return koMetaCaseAblative
	case strings.HasPrefix(trimmed, "에"):
		return koMetaCaseDative
	default:
		return koMetaCaseOther
	}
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
			end:        searchFrom + m[1],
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

func findKOActionMetaSpans(text string, tctx *TenantContext) []koActionMetaSpan {
	var out []koActionMetaSpan
	cursor := 0
	for cursor < len(text) {
		hm := reKOActionMetaHead.FindStringSubmatchIndex(text[cursor:])
		if len(hm) < 10 {
			break
		}
		headStart := cursor + hm[0]
		for headStart < cursor+hm[1] && (text[headStart] == ' ' || text[headStart] == '\t' || text[headStart] == ',') {
			headStart++
		}
		headEnd := cursor + hm[1]
		headAction := ""
		nounBody := ""
		if hm[2] >= 0 && hm[3] > hm[2] {
			headAction = koMetaActionFromModifier(text[cursor+hm[2] : cursor+hm[3]])
			if hm[4] >= 0 && hm[5] > hm[4] {
				nounBody = text[cursor+hm[4] : cursor+hm[5]]
			}
		} else if hm[6] >= 0 && hm[7] > hm[6] {
			nounBody = text[cursor+hm[6] : cursor+hm[7]]
		}
		nounClass := classifyKOMetaNounPhrase(nounBody)
		caseText := ""
		if hm[8] >= 0 && hm[9] > hm[8] {
			caseText = text[cursor+hm[8] : cursor+hm[9]]
		}
		caseKind := classifyKOMetaCaseKind(caseText)
		if nounClass == koMetaClassNone || caseKind == koMetaCaseOther {
			cursor = headEnd
			continue
		}
		if caseKind == koMetaCaseCopulaNeg {
			trimmedCase := strings.TrimSpace(caseText)
			adnom := reKOMetaAdnominalEnd.MatchString(trimmedCase)
			conn := !adnom && reKOMetaCopulaConnectiveEnd.MatchString(trimmedCase)
			out = append(out, koActionMetaSpan{
				Start:      headStart,
				HeadEnd:    headEnd,
				End:        headEnd,
				Action:     headAction,
				NounClass:  nounClass,
				CaseKind:   caseKind,
				Kind:       koMetaSpanExclusion,
				Connective: conn,
				Adnominal:  adnom,
			})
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
			if reKOMetaMidBarrier.MatchString(mid) || reKOActionMetaHead.MatchString(mid) {
				break
			}
			midScan := rawActionScanText(maskKOActionMetaNounPhrases(mid), tctx)
			if hasRawDeleteAction(midScan) || hasRawUpdateAction(midScan) || hasRawCreateAction(midScan) {
				break
			}
			predText := tail[cand.predStart:cand.end]
			if cand.kind == koMetaPredExclude && reKONonExclusionPpae.MatchString(predText) {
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
