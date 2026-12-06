package compiler

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

var (
	reNamed            = regexp.MustCompile(`(?i)\b(?:named|called|name)\s+([a-z0-9][a-z0-9-]{0,62})`)
	reTarget           = regexp.MustCompile(`(?i)\b(?:vm|virtual\s*machine|pod|vpc|subnet|volume|disk|floating\s*ip|fip)\s+([a-z0-9][a-z0-9-]{0,62})`)
	reKorTarget        = regexp.MustCompile(`([a-z0-9][a-z0-9-]{1,62})`)
	reCIDR             = regexp.MustCompile(`\b(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})\b`)
	reIP               = regexp.MustCompile(`\b(\d{1,3}(?:\.\d{1,3}){3})\b`)
	reVCPU             = regexp.MustCompile(`(?i)\b(\d+)\s*(?:vcpu|cpu|cores?)\b`)
	reMemGiB           = regexp.MustCompile(`(?i)\b(\d+)\s*(?:gb|gib|g)\s*(?:ram|mem|memory)?\b`)
	reSizeGiB          = regexp.MustCompile(`(?i)\b(\d+)\s*(?:gb|gib)\b`)
	reVLAN             = regexp.MustCompile(`(?i)\bvlan\s*(\d{1,4})\b`)
	reMTU              = regexp.MustCompile(`(?i)\bmtu\s*(\d{3,5})\b`)
	reNICName          = regexp.MustCompile(`(?i)\b(eth\d+|net\d+|ens\d+)\b`)
	reNICKeyword       = regexp.MustCompile(`(?i)\b(?:nic|interface)\s+([a-z0-9][a-z0-9._-]*)\b`)
	reSplitConjNoComma = regexp.MustCompile(`(?i)\s*(?:\r?\n+|;|&&|\bthen\b|\band\b|\.\s+|\s+그리고\s+|\s+하고\s+|\s+및\s+)\s*`)
	reKoreanClauseConj = regexp.MustCompile(`(\p{Hangul}+하고)\s+`)
	reSubnetRefEN      = regexp.MustCompile(`(?i)\b(?:in|on|under|into|to|within|using)\s+(?:the\s+)?subnet\s+([a-z0-9][a-z0-9-]{0,62})\b`)
	reSubnetRefKO      = regexp.MustCompile(`(?i)서브넷\s+([a-z0-9][a-z0-9-]{0,62})\s*(?:에|에서|으로|로)|([a-z0-9][a-z0-9-]{0,62})\s*서브넷\s*(?:에|에서|으로|로)`)
	reVPCRefEN         = regexp.MustCompile(`(?i)\b(?:in|on|under|into|to|within)\s+(?:the\s+)?vpc\s+([a-z0-9][a-z0-9-]{0,62})\b`)
	reVPCRefKO         = regexp.MustCompile(`(?i)vpc\s+([a-z0-9][a-z0-9-]{0,62})\s*(?:에|에서|으로|로)|([a-z0-9][a-z0-9-]{0,62})\s*vpc\s*(?:에|에서|으로|로)`)
	reSubnetKV         = regexp.MustCompile(`(?i)\b(?:subnet|vpc)\s*=\s*([a-z0-9](?:[a-z0-9_.-]*[a-z0-9])?)\b`)
	reDestEN           = regexp.MustCompile(`(?i)\b(?:from|to|into|onto|in|on|under|within|using|toward|towards)\s+(?:the\s+)?(?:(?:subnet|vpc)\s+)?([a-z0-9](?:[a-z0-9_.-]*[a-z0-9])?)\b`)
	reDestKO           = regexp.MustCompile(`(?i)([a-z0-9](?:[a-z0-9_.-]*[a-z0-9])?)(?:으로|로|에|에서)(?:\s|$|[.,;])`)
	reRefWorkEN1       = regexp.MustCompile(`(?i)\b(?:(?:the\s+)?same\s+(?:subnet|vpc|network)\s+)?(?:as(?:\s+(?:in|with|for))?|like|matching|match|similar\s+to|referencing|referring\s+to|referenced(?:\s+to)?|based\s+on|following|beside|alongside|next\s+to|compared?\s+(?:to|with)|comparing|copying|mirroring|unlike|other\s+than|instead\s+of|not)\s+(?:the\s+)?(?:(?:vm|virtual\s*machine|pod|workload|instance)\s+)?[a-z0-9][a-z0-9_-]*(?:'s)?(?:\s+(?:subnet|vpc|network))?\b`)
	reRefWorkEN2       = regexp.MustCompile(`(?i)\b(?:to|into|onto|in|on|from|using|with|matching|like|per|for)\s+(?:the\s+)?(?:same\s+)?(?:(?:vm|virtual\s*machine|pod|workload|instance)\s+)?[a-z0-9][a-z0-9_-]*'s\s+(?:subnet|vpc|network|nic|interface)\b`)
	reRefWorkEN3       = regexp.MustCompile(`(?i)\b(?:using|with)\s+(?:the\s+)?(?:(?:vm|virtual\s*machine|pod|workload|instance)\s+)?[a-z0-9][a-z0-9_-]*\s+as\s+(?:a\s+)?(?:reference|baseline|template|example)\b`)
	reRefWorkKO1       = regexp.MustCompile(`(?i)[a-z0-9][a-z0-9_-]*(?:과|와|랑|이랑)\s*(?:같은|동일한|같이|함께)`)
	reRefWorkKO2       = regexp.MustCompile(`(?i)[a-z0-9][a-z0-9_-]*(?:처럼|기준으로|기준|참고(?:해|해서|하여|용)?|비교(?:해|해서|하여)?|대신|말고|제외(?:하고)?)`)
	reRefWorkKO3       = regexp.MustCompile(`(?i)[a-z0-9][a-z0-9_-]*(?:이|가)\s*(?:있는|속한|사용하는|쓰는|연결된)\s*(?:서브넷|네트워크|vpc)`)
	reRefWorkKO4       = regexp.MustCompile(`(?i)[a-z0-9][a-z0-9_-]*(?:의)?\s*(?:서브넷|네트워크|vpc)(?:으로|로|에|에서|과|와)`)
	reRefWorkKO5       = regexp.MustCompile(`(?i)[a-z0-9][a-z0-9_-]*(?:을|를)\s*(?:참고|기준|비교|따라|복제|미러링)\S*`)
	reSameSubWLEN      = regexp.MustCompile(`(?i)(?:same\s+(?:subnet|network)\s+(?:as|like)\s+(?:the\s+)?(?:(?:vm|virtual\s*machine|pod|workload|instance)\s+)?([a-z0-9][a-z0-9_-]*)|(?:using|to|into)\s+(?:the\s+)?(?:(?:vm|virtual\s*machine|pod|workload|instance)\s+)?([a-z0-9][a-z0-9_-]*)'s\s+(?:subnet|network))\b`)
	reSameSubWLKO      = regexp.MustCompile(`(?i)([a-z0-9][a-z0-9_-]*)(?:과|와|랑|이랑)\s*(?:같은|동일한)\s*(?:서브넷|네트워크)|([a-z0-9][a-z0-9_-]*)(?:이|가)\s*(?:있는|속한|사용하는|쓰는|연결된)\s*(?:서브넷|네트워크)|([a-z0-9][a-z0-9_-]*)(?:의)?\s*(?:서브넷|네트워크)`)
	reMutENVerb        = regexp.MustCompile(`(?i)\b(?:move|rewire|update|patch|modify|change|attach|migrate|switch|reconnect|rebind|assign|set|resize|scale(?:\s+(?:up|down))?)\s+(?:(?:the\s+)?(?:vm|virtual\s*machine|pod|workload|instance)\s+)?([a-z0-9][a-z0-9_-]*)(?:'s)?\b`)
	reMutENOf          = regexp.MustCompile(`(?i)\b(?:nic|interface|eth\d+|net\d+|ens\d+)\s+(?:[a-z0-9][a-z0-9._-]*\s+)?(?:of|on|for)\s+(?:(?:the\s+)?(?:vm|virtual\s*machine|pod|workload|instance)\s+)?([a-z0-9][a-z0-9_-]*)\b`)
	reMutKONICObj      = regexp.MustCompile(`(?i)([a-z0-9][a-z0-9_-]*)(?:의\s*(?:(?:nic|interface|인터페이스|vcpu|cpu|ram|memory|메모리)\s+)?[a-z0-9][a-z0-9._-]*|[ \t]+(?:(?:nic|interface|인터페이스|vcpu|cpu|ram|memory|메모리)\s+)?[a-z0-9][a-z0-9._-]*)\s*(?:을|를)(?:\s|$|[.,;])`)
	reMutKOSpec        = regexp.MustCompile(`(?i)([a-z0-9][a-z0-9_-]*)(?:의|[ \t]+)\s*(?:vcpu|cpu|ram|memory|메모리|스펙|nic|인터페이스|eth\d+|net\d+|ens\d+)\b`)
	reMutKOObj         = regexp.MustCompile(`(?i)([a-z0-9][a-z0-9_-]*)(?:을|를)(?:\s|$|[.,;])`)
	reDelENVerb        = regexp.MustCompile(`(?i)\b(?:delete|remove|destroy|drop|release|terminate|purge)\s+(?:the\s+)?(?:(?:vm|virtual\s*machine|pod|container|function|workload|instance|vpc|subnet|volume|disk|pvc|storage|floating[\s-]+ip|fip)\s+)?(?:(?:named|called|name)\s+)?([a-z0-9][a-z0-9._-]*)\b`)
	reDelKOObj         = regexp.MustCompile(`(?i)([a-z0-9][a-z0-9._-]*)(?:을|를|이|가)?\s*(?:삭제|제거|해제|폐기)`)
	reDelKONounObj     = regexp.MustCompile(`(?i)([a-z0-9][a-z0-9._-]*)(?:의)?\s*(?:서브넷|vpc|볼륨|디스크|파드|컨테이너|가상머신|인스턴스|워크로드|vm|pod|subnet|volume|공인ip|플로팅\s*ip)(?:을|를|이|가)?\s*(?:삭제|제거|해제|폐기)`)
	reResourceNounID   = regexp.MustCompile(`(?i)\b(?:vm|virtual\s*machine|pod|container|function|workload|instance|vpc|subnet|volume|disk|pvc|storage|floating[\s-]+ip|fip)\s+([a-z0-9][a-z0-9._-]*)\b`)
)

type batchRefs struct {
	vpcs        []VPCContext
	subnets     []SubnetContext
	lastVPC     string
	lastSubnet  string
	lastSubCIDR string
}

func CompileDeterministicWithContext(input CompileInput, fallbackReason string) (TransactionRequest, error) {
	prompt := strings.TrimSpace(input.Prompt)
	if prompt == "" {
		return TransactionRequest{}, ErrEmptyPrompt
	}
	tenant := normalizeTenant(input.TenantID)
	clauses := splitClausesWithContext(prompt, input.TenantContext)

	usedIPs := make(map[string]bool)
	if input.TenantContext != nil {
		for _, ip := range input.TenantContext.AllocatedIPs {
			usedIPs[strings.TrimSpace(ip)] = true
		}
		for _, sub := range input.TenantContext.Subnets {
			if sub.GatewayIP != "" {
				usedIPs[strings.TrimSpace(sub.GatewayIP)] = true
			}
		}
		for _, wl := range input.TenantContext.Workloads {
			if wl.IPAddress != "" {
				usedIPs[strings.TrimSpace(wl.IPAddress)] = true
			}
			for _, nic := range wl.NICs {
				if nic.IPAddress != "" {
					usedIPs[strings.TrimSpace(nic.IPAddress)] = true
				}
			}
		}
	}

	refs := &batchRefs{}
	rawOps := make([]TransactionOperation, 0, len(clauses))
	for idx, clause := range clauses {
		op, err := compileClauseWithContext(
			idx+1,
			clause,
			tenant,
			input.TenantContext,
			refs,
			usedIPs,
		)
		if err != nil {
			return TransactionRequest{}, err
		}
		rawOps = append(rawOps, op)
	}

	ops, err := ValidateDecisionOutput(input, rawOps)
	if err != nil {
		return TransactionRequest{}, err
	}

	tags := []string{"deterministic-fallback", "staged-only"}
	if input.TenantContext != nil {
		tags = append(tags, "context-bound")
	}
	summary := fmt.Sprintf("Compiled %d staged operation(s) via deterministic planner", len(ops))

	return BuildStagedTransaction(
		prompt,
		ops,
		summary,
		tags,
		EngineSourceDeterministicFallback,
		"",
		fallbackReason,
	), nil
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
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '-' || c == '_' || c == '.' || (c >= '0' && c <= '9') {
			return true
		}
	}
	return false
}

func isActionWordToken(tok string) bool {
	switch strings.ToLower(strings.TrimSpace(tok)) {
	case "create", "add", "launch", "deploy", "provision", "make",
		"delete", "remove", "destroy", "drop", "release", "terminate", "purge",
		"update", "resize", "scale", "patch", "modify", "attach", "move", "rewire",
		"change", "migrate", "switch", "reconnect", "rebind", "assign", "set":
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
		if !isActionWordToken(tok) || isCompoundIdentifier(tok) || isContextKnownResourceName(tok, tctx) {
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

func actionScanText(segment string, tctx *TenantContext) string {
	cleaned := stripReferenceWorkloadPhrases(segment)
	masked := maskNamedAndContextResourceNouns(cleaned, tctx)
	return strings.ToLower(masked)
}

func containsAnyWholeWord(lower string, words ...string) bool {
	for _, w := range words {
		if containsWholeIdentifier(lower, w) {
			return true
		}
	}
	return false
}

func hasDeleteAction(segment string, tctx *TenantContext) bool {
	scan := actionScanText(segment, tctx)
	return containsAnyWholeWord(scan, "delete", "remove", "destroy", "drop", "release", "terminate", "purge") ||
		containsAny(scan, "삭제", "제거", "해제", "폐기")
}

func hasUpdateAction(segment string, tctx *TenantContext) bool {
	scan := actionScanText(segment, tctx)
	return containsAnyWholeWord(scan, "update", "resize", "scale", "patch", "modify", "attach", "move", "rewire", "change", "migrate", "switch", "reconnect", "rebind", "assign", "set") ||
		containsAny(scan, "수정", "변경", "확장", "이동", "연결", "재배치")
}

func hasCreateAction(segment string, tctx *TenantContext) bool {
	scan := actionScanText(segment, tctx)
	return containsAnyWholeWord(scan, "create", "add", "launch", "deploy", "provision", "make") ||
		containsAny(scan, "생성", "만들", "추가", "배포")
}

func hasExplicitActionKeywordWithContext(segment string, tctx *TenantContext) bool {
	return hasDeleteAction(segment, tctx) || hasUpdateAction(segment, tctx) || hasCreateAction(segment, tctx)
}

func hasExplicitActionKeyword(segment string) bool {
	return hasExplicitActionKeywordWithContext(segment, nil)
}

func splitCommaIfActionClausesWithContext(segment string, tctx *TenantContext) []string {
	cur := strings.TrimSpace(segment)
	if cur == "" {
		return nil
	}
	var out []string
	for {
		splitAt := -1
		for i := 0; i < len(cur); i++ {
			if cur[i] != ',' {
				continue
			}
			left := strings.TrimSpace(cur[:i])
			right := strings.TrimSpace(cur[i+1:])
			if left != "" && right != "" &&
				hasExplicitActionKeywordWithContext(left, tctx) &&
				hasExplicitActionKeywordWithContext(right, tctx) {
				splitAt = i
				break
			}
		}
		if splitAt < 0 {
			out = append(out, cur)
			break
		}
		out = append(out, strings.TrimSpace(cur[:splitAt]))
		cur = strings.TrimSpace(cur[splitAt+1:])
	}
	return out
}

func splitCommaIfActionClauses(segment string) []string {
	return splitCommaIfActionClausesWithContext(segment, nil)
}

func splitClausesWithContext(prompt string, tctx *TenantContext) []string {
	prepared := reKoreanClauseConj.ReplaceAllString(prompt, "$1\n")
	parts := reSplitConjNoComma.Split(prepared, -1)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		for _, sub := range splitCommaIfActionClausesWithContext(p, tctx) {
			trimmed := strings.TrimSpace(sub)
			if trimmed != "" {
				out = append(out, trimmed)
			}
		}
	}
	if len(out) == 0 {
		return []string{prompt}
	}
	return out
}

func splitClauses(prompt string) []string {
	return splitClausesWithContext(prompt, nil)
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

func compileClauseWithContext(
	index int,
	clause string,
	tenant string,
	tctx *TenantContext,
	refs *batchRefs,
	usedIPs map[string]bool,
) (TransactionOperation, error) {
	stripped, vpcRef, subnetRef := extractExplicitRefs(clause)
	if subnetRef == "" {
		stripped, subnetRef = extractImplicitSubnetRef(stripped, tctx, refs)
	}
	cleanedClause := stripped
	action := detectActionWithContext(stripped, tctx)
	var extraClauseSubnets []string
	if subnetRef != "" {
		extraClauseSubnets = append(extraClauseSubnets, subnetRef)
	}
	if vpcRef != "" {
		extraClauseSubnets = append(extraClauseSubnets, vpcRef)
	}
	if refs != nil {
		for _, s := range refs.subnets {
			extraClauseSubnets = append(extraClauseSubnets, s.ID, s.Name)
		}
	}
	if action == ActionUpdate {
		cleanedClause = stripReferenceWorkloadPhrases(stripped)
	} else if action == ActionDelete {
		cleanedClause = stripDestinationSubnetPhrases(stripReferenceWorkloadPhrases(stripped), tctx, extraClauseSubnets)
	}
	kind, explicitKind, explicitWorkload := detectExplicitKind(cleanedClause, tctx)
	target := detectTargetName(cleanedClause, kind, index)
	if action == ActionUpdate && (kind == KindSubnet || kind == KindVPC) && tctx != nil {
		if wl := findWorkloadContext(tctx, target); wl != nil {
			if (kind == KindSubnet && findSubnetContext(tctx, target) == nil) ||
				(kind == KindVPC && findVPCContext(tctx, target) == nil) {
				kind = workloadContextKind(wl)
			}
		}
	}
	if action == ActionUpdate && (kind == KindVirtualMachine || kind == KindPod) && tctx != nil {
		confirmed := confirmedUpdateTargetsInClause(clause, tctx, extraClauseSubnets)
		if len(confirmed) > 1 {
			return TransactionOperation{}, fmt.Errorf("ambiguous update target workloads in clause: %s", strings.Join(confirmed, ", "))
		}
		if len(confirmed) == 1 {
			target = confirmed[0]
			if wl := findWorkloadContext(tctx, target); wl != nil {
				kind = workloadContextKind(wl)
			}
		} else if len(tctx.Workloads) > 0 {
			return TransactionOperation{}, fmt.Errorf("cannot determine confirmed update target workload from prompt")
		}
	}
	if action == ActionDelete {
		queryKind := ""
		if explicitKind {
			queryKind = kind
		}
		confirmed := confirmedDeleteTargetsInClause(clause, queryKind, tctx, extraClauseSubnets)
		if len(confirmed) > 1 {
			return TransactionOperation{}, fmt.Errorf("ambiguous delete targets in clause: %s", strings.Join(confirmed, ", "))
		}
		if len(confirmed) == 1 {
			target = confirmed[0]
			if explicitWorkload && !explicitKind && tctx != nil {
				if wl := findWorkloadContext(tctx, target); wl != nil {
					kind = workloadContextKind(wl)
				}
			} else if !explicitKind && !explicitWorkload && tctx != nil {
				kinds := matchingResourceKinds(tctx, target)
				if len(kinds) == 1 {
					kind = kinds[0]
				} else if len(kinds) > 1 {
					return TransactionOperation{}, fmt.Errorf("ambiguous delete target %q matches multiple resource kinds (%s); specify resource kind", target, strings.Join(kinds, ", "))
				}
			}
		} else if tctx != nil && (len(tctx.Workloads) > 0 || len(tctx.Subnets) > 0 || len(tctx.VPCs) > 0 || len(tctx.Volumes) > 0) {
			return TransactionOperation{}, fmt.Errorf("cannot determine confirmed delete target from prompt")
		}
	}

	specClause := stripped
	if action == ActionUpdate || action == ActionDelete {
		specClause = cleanedClause
	}
	spec, err := buildContextSpec(
		specClause,
		strings.ToLower(clause),
		kind,
		action,
		target,
		vpcRef,
		subnetRef,
		tctx,
		refs,
		usedIPs,
	)
	if err != nil {
		return TransactionOperation{}, err
	}

	if kind == KindVPC && action == ActionCreate {
		cidr, _ := spec["cidr_block"].(string)
		refs.vpcs = append(refs.vpcs, VPCContext{ID: target, Name: target, CIDRBlock: cidr})
		refs.lastVPC = target
	}
	if kind == KindSubnet && action == ActionCreate {
		cidr, _ := spec["cidr_block"].(string)
		vpcID, _ := spec["vpc_id"].(string)
		refs.subnets = append(refs.subnets, SubnetContext{ID: target, Name: target, VPCID: vpcID, CIDRBlock: cidr})
		refs.lastSubnet = target
		refs.lastSubCIDR = cidr
	}

	_, hasNICsPatch := spec["nics"]
	return TransactionOperation{
		OperationID:      fmt.Sprintf("jev-op-%02d", index),
		Action:           action,
		Kind:             kind,
		TenantID:         tenant,
		TargetName:       target,
		Spec:             spec,
		PartialNicRewire: action == ActionUpdate && hasNICsPatch,
		PatchUpdate:      action == ActionUpdate,
	}, nil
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
	case containsAnyWholeWord(scan, "fip", "floating-ip") || strings.Contains(scan, "floating ip") || containsAny(scan, "공인ip", "플로팅"):
		return KindFloatingIP, true, false
	case containsAnyWholeWord(scan, "subnet") || containsAny(scan, "서브넷"):
		return KindSubnet, true, false
	case containsAnyWholeWord(scan, "vpc"):
		return KindVPC, true, false
	case containsAnyWholeWord(scan, "volume", "disk", "pvc", "storage") || containsAny(scan, "볼륨", "디스크"):
		return KindVolume, true, false
	case containsAnyWholeWord(scan, "pod", "container", "function") || containsAny(scan, "파드", "컨테이너"):
		return KindPod, true, false
	case containsAnyWholeWord(scan, "vm", "instance") || strings.Contains(scan, "virtual machine") || containsAny(scan, "가상머신", "인스턴스"):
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

func detectTargetName(clause, kind string, index int) string {
	if m := reNamed.FindStringSubmatch(clause); len(m) == 2 {
		return strings.ToLower(m[1])
	}
	if m := reTarget.FindStringSubmatch(clause); len(m) == 2 {
		candidate := strings.ToLower(m[1])
		if !isStopToken(candidate) && reDNS1123Name.MatchString(candidate) {
			return candidate
		}
	}
	for _, match := range reKorTarget.FindAllString(strings.ToLower(clause), -1) {
		if isStopToken(match) || isSpecToken(match) {
			continue
		}
		if reDNS1123Name.MatchString(match) {
			return match
		}
	}
	prefix := "vm"
	switch kind {
	case KindPod:
		prefix = "pod"
	case KindVPC:
		prefix = "vpc"
	case KindSubnet:
		prefix = "subnet"
	case KindVolume:
		prefix = "vol"
	case KindFloatingIP:
		prefix = "fip"
	}
	return fmt.Sprintf("ghost-%s-%02d", prefix, index)
}

func buildContextSpec(
	clause string,
	fullLower string,
	kind string,
	action string,
	target string,
	vpcRef string,
	subnetRef string,
	tctx *TenantContext,
	refs *batchRefs,
	usedIPs map[string]bool,
) (map[string]any, error) {
	spec := map[string]any{}
	if action == ActionDelete {
		return spec, nil
	}
	if action == ActionUpdate {
		return buildUpdateSpec(clause, fullLower, kind, target, subnetRef, tctx, refs, usedIPs)
	}

	switch kind {
	case KindVirtualMachine, KindPod:
		vcpu := 2
		memMiB := 4096
		img := "ubuntu-24.04-cloudimg"
		if kind == KindPod {
			vcpu = 1
			memMiB = 1024
			img = "ghcr.io/ark-cloud-os/workload:latest"
		}
		if m := reVCPU.FindStringSubmatch(clause); len(m) == 2 {
			if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
				vcpu = n
			}
		}
		if m := reMemGiB.FindStringSubmatch(clause); len(m) == 2 {
			if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
				memMiB = n * 1024
			}
		}
		spec["vcpu"] = vcpu
		spec["memory_mib"] = memMiB
		spec["image_ref"] = img

		subnetID, subnetCIDR, err := resolveSubnetRefOrDefault(tctx, refs, subnetRef)
		if err != nil {
			return nil, err
		}
		if subnetID != "" {
			nic := map[string]any{
				"nic_name":  "eth0",
				"subnet_id": subnetID,
			}
			if ip := pickClauseIP(clause); ip != "" {
				nic["ip_address"] = ip
				usedIPs[ip] = true
			} else if ip := allocateFreeIP(subnetCIDR, usedIPs); ip != "" {
				nic["ip_address"] = ip
				usedIPs[ip] = true
			}
			spec["nics"] = []map[string]any{nic}
		}
	case KindVPC:
		cidr := "10.100.0.0/16"
		if m := reCIDR.FindStringSubmatch(clause); len(m) == 2 {
			cidr = m[1]
		}
		spec["cidr_block"] = cidr
		spec["mtu"] = 1400
	case KindSubnet:
		cidr := "10.100.1.0/24"
		if m := reCIDR.FindStringSubmatch(clause); len(m) == 2 {
			cidr = m[1]
		}
		vpcID, err := resolveVPCRefOrDefault(tctx, refs, vpcRef)
		if err != nil {
			return nil, err
		}
		spec["vpc_id"] = vpcID
		spec["cidr_block"] = cidr
		if prefix, err := netip.ParsePrefix(cidr); err == nil {
			gw := nextHostIP(prefix, prefix.Masked().Addr())
			if gw.IsValid() {
				spec["gateway_ip"] = gw.String()
				usedIPs[gw.String()] = true
			}
		}
		if m := reVLAN.FindStringSubmatch(clause); len(m) == 2 {
			if vlan, err := strconv.Atoi(m[1]); err == nil && vlan > 0 && vlan <= 4094 {
				spec["vlan_id"] = vlan
			}
		}
		spec["nat_outgoing"] = !strings.Contains(fullLower, "private")
	case KindVolume:
		sizeGiB := 20
		if m := reSizeGiB.FindStringSubmatch(clause); len(m) == 2 {
			if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
				sizeGiB = n
			}
		}
		spec["size_gib"] = sizeGiB
		spec["pool_name"] = defaultPoolName(tctx)
	case KindFloatingIP:
		spec["nic_name"] = "eth0"
		spec["workload_id"] = target
		if ip := pickClauseIP(clause); ip != "" {
			spec["floating_ip"] = ip
		} else {
			spec["floating_ip"] = "203.0.113.50"
		}
	}

	return spec, nil
}

func buildUpdateSpec(
	clause string,
	fullLower string,
	kind string,
	target string,
	subnetRef string,
	tctx *TenantContext,
	refs *batchRefs,
	usedIPs map[string]bool,
) (map[string]any, error) {
	spec := map[string]any{}
	switch kind {
	case KindVirtualMachine, KindPod:
		wl := findWorkloadContext(tctx, target)
		if wl == nil {
			return nil, fmt.Errorf("cannot update %s %q: workload not found in tenant_context", kind, target)
		}
		if m := reVCPU.FindStringSubmatch(clause); len(m) == 2 {
			if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
				spec["vcpu"] = n
			}
		}
		if m := reMemGiB.FindStringSubmatch(clause); len(m) == 2 {
			if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
				spec["memory_mib"] = n * 1024
			}
		}
		if subnetRef != "" {
			subID, subCIDR, err := resolveSubnetRefOrDefault(tctx, refs, subnetRef)
			if err != nil {
				return nil, err
			}
			extraSubnets := []string{subnetRef, subID}
			if refs != nil {
				for _, s := range refs.subnets {
					extraSubnets = append(extraSubnets, s.ID, s.Name)
				}
			}
			nicName, err := resolveUpdateNICName(clause, target, wl, tctx, extraSubnets...)
			if err != nil {
				return nil, err
			}
			nic := map[string]any{"nic_name": nicName, "subnet_id": subID}
			if ip := pickClauseIP(clause); ip != "" {
				nic["ip_address"] = ip
				usedIPs[ip] = true
			} else if ip := allocateFreeIP(subCIDR, usedIPs); ip != "" {
				nic["ip_address"] = ip
				usedIPs[ip] = true
			}
			spec["nics"] = []map[string]any{nic}
		}
	case KindVPC:
		if findVPCContext(tctx, target) == nil {
			return nil, fmt.Errorf("cannot update vpc %q: not found in tenant_context", target)
		}
		if m := reCIDR.FindStringSubmatch(clause); len(m) == 2 {
			spec["cidr_block"] = m[1]
		}
		if m := reMTU.FindStringSubmatch(clause); len(m) == 2 {
			if mtu, err := strconv.Atoi(m[1]); err == nil && mtu > 0 {
				spec["mtu"] = mtu
			}
		}
	case KindSubnet:
		sub := findSubnetContext(tctx, target)
		if sub == nil {
			return nil, fmt.Errorf("cannot update subnet %q: not found in tenant_context", target)
		}
		if m := reCIDR.FindStringSubmatch(clause); len(m) == 2 {
			spec["cidr_block"] = m[1]
		}
		if m := reVLAN.FindStringSubmatch(clause); len(m) == 2 {
			if vlan, err := strconv.Atoi(m[1]); err == nil && vlan > 0 && vlan <= 4094 {
				spec["vlan_id"] = vlan
			}
		}
		if strings.Contains(fullLower, "private") {
			spec["nat_outgoing"] = false
		}
	case KindVolume:
		if findVolumeContext(tctx, target) == nil {
			return nil, fmt.Errorf("cannot update volume %q: not found in tenant_context", target)
		}
		if m := reSizeGiB.FindStringSubmatch(clause); len(m) == 2 {
			if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
				spec["size_gib"] = n
			}
		}
	case KindFloatingIP:
		if !floatingIPTargetExists(tctx, target, target) {
			return nil, fmt.Errorf("cannot update floating_ip %q: not found in tenant_context", target)
		}
		if ip := pickClauseIP(clause); ip != "" {
			spec["floating_ip"] = ip
		}
	}
	if len(spec) == 0 {
		return nil, fmt.Errorf("cannot update %s %q: no patch fields parsed", kind, target)
	}
	return spec, nil
}

func extractImplicitSubnetRef(clause string, tctx *TenantContext, refs *batchRefs) (string, string) {
	known := make(map[string]string)
	if refs != nil {
		for _, s := range refs.subnets {
			if s.Name != "" {
				known[strings.ToLower(s.Name)] = s.ID
			}
			if s.ID != "" {
				known[strings.ToLower(s.ID)] = s.ID
			}
		}
	}
	if tctx != nil {
		for _, s := range tctx.Subnets {
			if s.Name != "" {
				known[strings.ToLower(s.Name)] = s.ID
			}
			if s.ID != "" {
				known[strings.ToLower(s.ID)] = s.ID
			}
		}
	}
	if len(known) == 0 {
		return clause, ""
	}
	rePrep := regexp.MustCompile(`(?i)\b(?:to|into|in|on|under)\s+(?:the\s+)?([a-z0-9][a-z0-9_-]*)\b`)
	for _, m := range rePrep.FindAllStringSubmatch(clause, -1) {
		if len(m) == 2 {
			if id, ok := known[strings.ToLower(m[1])]; ok {
				cleaned := strings.TrimSpace(strings.Replace(clause, m[0], " ", 1))
				return cleaned, id
			}
		}
	}
	reKOPrep := regexp.MustCompile(`(?i)([a-z0-9](?:[a-z0-9_.-]*[a-z0-9])?)(?:으로|로)(?:\s|$|[.,;])`)
	for _, m := range reKOPrep.FindAllStringSubmatch(clause, -1) {
		if len(m) == 2 {
			if id, ok := known[strings.ToLower(m[1])]; ok {
				cleaned := strings.TrimSpace(strings.Replace(clause, m[0], " ", 1))
				return cleaned, id
			}
		}
	}
	if m := reSameSubWLEN.FindStringSubmatch(clause); len(m) >= 2 {
		wlName := m[1]
		if wlName == "" && len(m) >= 3 {
			wlName = m[2]
		}
		if wl := findWorkloadContext(tctx, wlName); wl != nil {
			if sid := workloadPrimarySubnetID(wl); sid != "" {
				return clause, sid
			}
		}
	}
	if m := reSameSubWLKO.FindStringSubmatch(clause); len(m) >= 2 {
		wlName := ""
		for _, cand := range m[1:] {
			if cand != "" {
				wlName = cand
				break
			}
		}
		if wl := findWorkloadContext(tctx, wlName); wl != nil {
			if sid := workloadPrimarySubnetID(wl); sid != "" {
				return clause, sid
			}
		}
	}
	return clause, ""
}

func workloadPrimarySubnetID(wl *WorkloadContext) string {
	if wl == nil {
		return ""
	}
	if strings.TrimSpace(wl.SubnetID) != "" {
		return strings.TrimSpace(wl.SubnetID)
	}
	for _, n := range wl.NICs {
		if strings.TrimSpace(n.SubnetID) != "" {
			return strings.TrimSpace(n.SubnetID)
		}
	}
	return ""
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
				if len(m) >= 4 && !precededByNICKeyword(cur, m[0]) {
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

func stripReferenceWorkloadPhrases(clause string) string {
	cur := clause
	for _, re := range []*regexp.Regexp{reRefWorkEN3, reRefWorkEN2, reRefWorkEN1, reRefWorkKO5, reRefWorkKO1, reRefWorkKO2, reRefWorkKO3, reRefWorkKO4} {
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
	cleaned := stripDestinationSubnetPhrases(stripReferenceWorkloadPhrases(clause), tctx, extraSubnets)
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

func matchContextDeleteCandidatesForKind(cleaned, kind string, tctx *TenantContext) []string {
	if tctx == nil {
		return nil
	}
	var matched []string
	seen := make(map[string]bool)
	checkMatch := func(nameRaw, idRaw string) {
		name := strings.ToLower(strings.TrimSpace(nameRaw))
		id := strings.ToLower(strings.TrimSpace(idRaw))
		if (name != "" && containsWholeIdentifier(cleaned, name)) || (id != "" && containsWholeIdentifier(cleaned, id)) {
			canonical := name
			if canonical == "" {
				canonical = id
			}
			if canonical != "" && !seen[canonical] {
				seen[canonical] = true
				matched = append(matched, canonical)
			}
		}
	}
	switch kind {
	case KindVirtualMachine, KindPod:
		for i := range tctx.Workloads {
			checkMatch(tctx.Workloads[i].Name, tctx.Workloads[i].ID)
		}
	case KindSubnet:
		for i := range tctx.Subnets {
			checkMatch(tctx.Subnets[i].Name, tctx.Subnets[i].ID)
		}
	case KindVPC:
		for i := range tctx.VPCs {
			checkMatch(tctx.VPCs[i].Name, tctx.VPCs[i].ID)
		}
	case KindVolume:
		for i := range tctx.Volumes {
			checkMatch(tctx.Volumes[i].Name, tctx.Volumes[i].ID)
		}
		for i := range tctx.Workloads {
			for j := range tctx.Workloads[i].Volumes {
				checkMatch(tctx.Workloads[i].Volumes[j].Name, tctx.Workloads[i].Volumes[j].ID)
			}
		}
	case KindFloatingIP:
		for i := range tctx.Workloads {
			checkMatch(tctx.Workloads[i].Name, tctx.Workloads[i].ID)
			for _, nic := range tctx.Workloads[i].NICs {
				checkMatch(nic.FloatingIP, nic.FloatingIP)
			}
		}
	default:
		for i := range tctx.Workloads {
			checkMatch(tctx.Workloads[i].Name, tctx.Workloads[i].ID)
		}
		for i := range tctx.Subnets {
			checkMatch(tctx.Subnets[i].Name, tctx.Subnets[i].ID)
		}
		for i := range tctx.VPCs {
			checkMatch(tctx.VPCs[i].Name, tctx.VPCs[i].ID)
		}
		for i := range tctx.Volumes {
			checkMatch(tctx.Volumes[i].Name, tctx.Volumes[i].ID)
		}
	}
	return matched
}

func confirmedDeleteTargetsInClause(clause, kind string, tctx *TenantContext, extraSubnets []string) []string {
	cleaned := stripDestinationSubnetPhrases(stripReferenceWorkloadPhrases(clause), tctx, extraSubnets)
	if detectActionWithContext(cleaned, tctx) != ActionDelete {
		return nil
	}
	clauseKind, explicitKind, explicitWorkload := detectExplicitKind(cleaned, tctx)
	if kind != "" {
		if explicitKind && clauseKind != kind {
			return nil
		}
		if !explicitKind && explicitWorkload && kind != KindVirtualMachine && kind != KindPod {
			return nil
		}
	}
	filterByKind := func(cands []string) []string {
		if tctx == nil || kind == "" {
			return cands
		}
		filtered := make([]string, 0, len(cands))
		for _, tok := range cands {
			if explicitKind {
				filtered = append(filtered, tok)
				continue
			}
			if explicitWorkload {
				wl := findWorkloadContext(tctx, tok)
				if wl != nil && workloadContextKind(wl) != kind {
					continue
				}
				if wl == nil && len(matchingResourceKinds(tctx, tok)) > 0 {
					continue
				}
				filtered = append(filtered, tok)
				continue
			}
			kinds := matchingResourceKinds(tctx, tok)
			if len(kinds) > 1 {
				continue
			}
			if len(kinds) == 1 && kinds[0] != kind {
				continue
			}
			filtered = append(filtered, tok)
		}
		return filtered
	}
	var out []string
	seen := make(map[string]bool)
	add := func(raw string) {
		low := strings.ToLower(strings.TrimSpace(raw))
		if low == "" || seen[low] || isStopToken(low) || isSpecToken(low) || low == "nic" || low == "interface" {
			return
		}
		if (kind == KindVirtualMachine || kind == KindPod) && isNICLikeToken(low, tctx) {
			return
		}
		seen[low] = true
		out = append(out, low)
	}
	for _, m := range reDelENVerb.FindAllStringSubmatch(cleaned, -1) {
		if len(m) >= 2 {
			add(m[1])
		}
	}
	for _, m := range reDelKONounObj.FindAllStringSubmatch(cleaned, -1) {
		if len(m) >= 2 {
			add(m[1])
		}
	}
	for _, m := range reDelKOObj.FindAllStringSubmatch(cleaned, -1) {
		if len(m) >= 2 {
			add(m[1])
		}
	}
	if len(out) == 0 && containsAny(strings.ToLower(cleaned), "삭제", "제거", "해제", "폐기") {
		for _, m := range reMutKOObj.FindAllStringSubmatch(cleaned, -1) {
			if len(m) >= 2 {
				add(m[1])
			}
		}
	}
	if len(out) > 0 {
		return filterByKind(out)
	}
	if tctx != nil {
		matched := filterByKind(matchContextDeleteCandidatesForKind(cleaned, kind, tctx))
		if len(matched) == 1 {
			return matched
		}
		return nil
	}
	if m := reNamed.FindStringSubmatch(cleaned); len(m) == 2 {
		tok := strings.ToLower(m[1])
		if !isStopToken(tok) && reDNS1123Name.MatchString(tok) {
			return []string{tok}
		}
	}
	if m := reTarget.FindStringSubmatch(cleaned); len(m) == 2 {
		tok := strings.ToLower(m[1])
		if !isStopToken(tok) && reDNS1123Name.MatchString(tok) {
			return []string{tok}
		}
	}
	for _, match := range reKorTarget.FindAllString(strings.ToLower(cleaned), -1) {
		if isStopToken(match) || isSpecToken(match) || isNICLikeToken(match, nil) {
			continue
		}
		if reDNS1123Name.MatchString(match) {
			return []string{match}
		}
	}
	return nil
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
		for _, dt := range confirmedDeleteTargetsInClause(c, kind, tctx, extraSubnets) {
			if matcherSet[dt] {
				return true
			}
		}
	}
	return false
}

func maskOtherWorkloadNICSpans(cleaned string, others []string) string {
	cur := cleaned
	for _, other := range others {
		quoted := regexp.QuoteMeta(other)
		rePoss := regexp.MustCompile(`(?i)\b` + quoted + `(?:'s|의)?\s+(?:(?:nic|interface|인터페이스)\s+)?[a-z0-9][a-z0-9._-]*\b`)
		cur = rePoss.ReplaceAllString(cur, " ")
		reOf := regexp.MustCompile(`(?i)\b(?:nic|interface|eth\d+|net\d+|ens\d+)(?:\s+[a-z0-9][a-z0-9._-]*)?\s+(?:of|on|for)\s+(?:(?:vm|pod|workload)\s+)?` + quoted + `\b`)
		cur = reOf.ReplaceAllString(cur, " ")
	}
	return strings.TrimSpace(cur)
}

func matchesWorkloadIdent(ident string, matchers map[string]bool) bool {
	return matchers[strings.ToLower(strings.TrimSpace(ident))]
}

func scopeConfirmedUpdateClausesForWorkload(prompt, target string, wl *WorkloadContext, tctx *TenantContext, extraSubnets ...string) (string, bool) {
	clauses := splitClausesWithContext(prompt, tctx)
	matcherSet := make(map[string]bool)
	addMatcher := func(raw string) {
		low := strings.ToLower(strings.TrimSpace(raw))
		if low != "" {
			matcherSet[low] = true
		}
	}
	addMatcher(target)
	if wl != nil {
		addMatcher(wl.Name)
		addMatcher(wl.ID)
	}
	if len(matcherSet) == 0 {
		return "", false
	}
	var matched []string
	for _, c := range clauses {
		confirmed := confirmedUpdateTargetsInClause(c, tctx, extraSubnets)
		if len(confirmed) == 0 {
			continue
		}
		selfConfirmed := false
		var otherConfirmed []string
		for _, ct := range confirmed {
			if matcherSet[ct] {
				selfConfirmed = true
			} else {
				otherConfirmed = append(otherConfirmed, ct)
			}
		}
		if !selfConfirmed {
			continue
		}
		cleaned := stripDestinationSubnetPhrases(stripReferenceWorkloadPhrases(c), tctx, extraSubnets)
		if len(otherConfirmed) == 0 {
			matched = append(matched, cleaned)
		} else {
			matched = append(matched, maskOtherWorkloadNICSpans(cleaned, otherConfirmed))
		}
	}
	if len(matched) > 0 {
		return strings.Join(matched, " "), true
	}
	return "", false
}

func extractExplicitPromptNICs(clause, target string, wl *WorkloadContext, tctx *TenantContext, extraSubnets ...string) ([]string, map[string]string, string, bool, error) {
	if wl == nil || len(wl.NICs) == 0 {
		return nil, nil, "", false, fmt.Errorf("cannot rewire subnet for %q: existing nics missing from tenant_context", target)
	}
	knownNICs := make(map[string]string, len(wl.NICs))
	var onlyNIC string
	for _, n := range wl.NICs {
		trimmed := strings.TrimSpace(n.NICName)
		if trimmed == "" {
			continue
		}
		low := strings.ToLower(trimmed)
		if _, exists := knownNICs[low]; !exists {
			knownNICs[low] = trimmed
			onlyNIC = trimmed
		}
	}
	if len(knownNICs) == 0 {
		return nil, nil, "", false, fmt.Errorf("cannot rewire subnet for %q: existing nics missing from tenant_context", wl.Name)
	}

	scoped, confirmed := scopeConfirmedUpdateClausesForWorkload(clause, target, wl, tctx, extraSubnets...)
	if !confirmed {
		return nil, knownNICs, onlyNIC, false, nil
	}
	scoped = stripDestinationSubnetPhrases(scoped, tctx, extraSubnets)
	targetLow := strings.ToLower(strings.TrimSpace(target))
	wlNameLow := strings.ToLower(strings.TrimSpace(wl.Name))
	wlIDLow := strings.ToLower(strings.TrimSpace(wl.ID))
	seenReq := make(map[string]bool)
	var requested []string
	addRequested := func(raw string) {
		low := strings.ToLower(strings.TrimSpace(raw))
		if low == "" || seenReq[low] {
			return
		}
		seenReq[low] = true
		requested = append(requested, low)
	}

	for _, m := range reNICKeyword.FindAllStringSubmatch(scoped, -1) {
		if len(m) == 2 && !isStopToken(strings.ToLower(m[1])) {
			addRequested(m[1])
		}
	}
	for _, m := range reNICName.FindAllStringSubmatch(scoped, -1) {
		if len(m) == 2 {
			low := strings.ToLower(m[1])
			if low != targetLow && low != wlNameLow && low != wlIDLow {
				addRequested(low)
			}
		}
	}
	tokens := strings.FieldsFunc(strings.ToLower(scoped), func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-')
	})
	for _, tok := range tokens {
		if tok == targetLow || tok == wlNameLow || tok == wlIDLow {
			continue
		}
		if _, ok := knownNICs[tok]; ok {
			addRequested(tok)
		}
	}

	canonicalRequested := make([]string, 0, len(requested))
	for _, req := range requested {
		canonical, ok := knownNICs[req]
		if !ok {
			return nil, knownNICs, onlyNIC, true, fmt.Errorf("update nic %q not found on existing workload %q", req, wl.Name)
		}
		canonicalRequested = append(canonicalRequested, canonical)
	}
	return canonicalRequested, knownNICs, onlyNIC, true, nil
}

func resolveUpdateNICName(clause, target string, wl *WorkloadContext, tctx *TenantContext, extraSubnets ...string) (string, error) {
	explicit, knownNICs, onlyNIC, confirmed, err := extractExplicitPromptNICs(clause, target, wl, tctx, extraSubnets...)
	if err != nil {
		return "", err
	}
	if !confirmed {
		return "", fmt.Errorf("workload %q is not confirmed as an update target in prompt", wl.Name)
	}
	if len(explicit) > 1 {
		return "", fmt.Errorf("ambiguous nic target for %q: %s", wl.Name, strings.Join(explicit, ", "))
	}
	if len(explicit) == 1 {
		return explicit[0], nil
	}
	if len(knownNICs) > 1 {
		return "", fmt.Errorf("ambiguous subnet rewire for multi-nic workload %q: specify an explicit nic_name", wl.Name)
	}
	return onlyNIC, nil
}

func resolveSubnetRefOrDefault(tctx *TenantContext, refs *batchRefs, subnetRef string) (string, string, error) {
	if subnetRef != "" {
		if refs != nil {
			for _, s := range refs.subnets {
				if strings.EqualFold(s.ID, subnetRef) || strings.EqualFold(s.Name, subnetRef) {
					return s.ID, s.CIDRBlock, nil
				}
			}
		}
		if tctx != nil {
			for _, s := range tctx.Subnets {
				if strings.EqualFold(s.ID, subnetRef) || strings.EqualFold(s.Name, subnetRef) {
					return s.ID, s.CIDRBlock, nil
				}
			}
		}
		return "", "", fmt.Errorf("referenced subnet %q not found in tenant_context", subnetRef)
	}
	if refs != nil && refs.lastSubnet != "" {
		return refs.lastSubnet, refs.lastSubCIDR, nil
	}
	if tctx != nil && len(tctx.Subnets) > 0 {
		return tctx.Subnets[0].ID, tctx.Subnets[0].CIDRBlock, nil
	}
	return "", "", nil
}

func resolveVPCRefOrDefault(tctx *TenantContext, refs *batchRefs, vpcRef string) (string, error) {
	if vpcRef != "" {
		if refs != nil {
			for _, v := range refs.vpcs {
				if strings.EqualFold(v.ID, vpcRef) || strings.EqualFold(v.Name, vpcRef) {
					return v.ID, nil
				}
			}
		}
		if tctx != nil {
			for _, v := range tctx.VPCs {
				if strings.EqualFold(v.ID, vpcRef) || strings.EqualFold(v.Name, vpcRef) {
					return v.ID, nil
				}
			}
		}
		return "", fmt.Errorf("referenced vpc %q not found in tenant_context", vpcRef)
	}
	if refs != nil && refs.lastVPC != "" {
		return refs.lastVPC, nil
	}
	return defaultVPCID(tctx), nil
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

func pickClauseIP(clause string) string {
	withoutCIDR := reCIDR.ReplaceAllString(clause, "")
	if m := reIP.FindStringSubmatch(withoutCIDR); len(m) == 2 {
		if _, err := netip.ParseAddr(m[1]); err == nil {
			return m[1]
		}
	}
	return ""
}

func allocateFreeIP(cidr string, used map[string]bool) string {
	if cidr == "" {
		return ""
	}
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return ""
	}
	netAddr := prefix.Masked().Addr()
	gateway := nextHostIP(prefix, netAddr)
	if !gateway.IsValid() {
		return ""
	}
	cur := nextHostIP(prefix, gateway)
	for i := 0; i < 250 && cur.IsValid() && prefix.Contains(cur); i++ {
		if !used[cur.String()] {
			return cur.String()
		}
		cur = cur.Next()
	}
	return ""
}

func nextHostIP(prefix netip.Prefix, after netip.Addr) netip.Addr {
	if !after.IsValid() {
		return netip.Addr{}
	}
	cand := after.Next()
	if !prefix.Contains(cand) {
		return netip.Addr{}
	}
	return cand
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
	if _, err := strconv.Atoi(tok); err == nil {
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
