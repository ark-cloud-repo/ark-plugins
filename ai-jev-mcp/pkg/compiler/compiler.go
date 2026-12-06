package compiler

import (
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
)

const maxOperationsPerBlueprint = 16

var (
	ErrEmptyPrompt = errors.New("intent prompt is required")
	reDNS1123Name  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

func Compile(input CompileInput) (TransactionRequest, error) {
	return CompileWithContext(context.Background(), input, Config{})
}

func CompileWithContext(ctx context.Context, input CompileInput, cfg Config) (TransactionRequest, error) {
	prompt := strings.TrimSpace(input.Prompt)
	if prompt == "" {
		return TransactionRequest{}, ErrEmptyPrompt
	}

	if strings.TrimSpace(cfg.APIKey) != "" {
		tx, err := compileWithGemini(ctx, input, cfg)
		if err == nil {
			return tx, nil
		}
		return CompileDeterministicWithContext(input, err.Error())
	}

	return CompileDeterministicWithContext(input, "GEMINI_API_KEY not configured")
}

func finalizeDeterministicOps(input CompileInput, ops []TransactionOperation) ([]TransactionOperation, error) {
	if len(ops) == 0 {
		return nil, fmt.Errorf("decision must contain at least one operation")
	}
	if len(ops) > maxOperationsPerBlueprint {
		return nil, fmt.Errorf("decision exceeds max %d operations", maxOperationsPerBlueprint)
	}
	tenant := normalizeTenant(input.TenantID)
	out := make([]TransactionOperation, 0, len(ops))
	for i, op := range ops {
		target := strings.ToLower(strings.TrimSpace(op.TargetName))
		if !reDNS1123Name.MatchString(target) {
			return nil, fmt.Errorf("operation[%d]: invalid DNS-1123 target_name %q", i, op.TargetName)
		}
		opID := strings.TrimSpace(op.OperationID)
		if opID == "" {
			opID = fmt.Sprintf("jev-op-%02d", i+1)
		}
		op.OperationID = opID
		op.TenantID = tenant
		op.TargetName = target
		out = append(out, op)
	}
	return out, nil
}

func BuildStagedTransaction(
	prompt string,
	ops []TransactionOperation,
	decisionSummary string,
	reasoningTags []string,
	engineSource string,
	modelID string,
	fallbackReason string,
) TransactionRequest {
	diffs := make([]GhostResourceDiff, 0, len(ops))
	for _, op := range ops {
		diffs = append(diffs, GhostResourceDiff{
			OperationID: op.OperationID,
			Action:      op.Action,
			Kind:        op.Kind,
			TargetName:  op.TargetName,
			PreviewNote: fmt.Sprintf("Ghost preview: %s %s %q (staged, not committed)", op.Action, op.Kind, op.TargetName),
		})
	}

	summary := strings.TrimSpace(decisionSummary)
	if summary == "" {
		summary = fmt.Sprintf("Staged %d infrastructure operation(s) from intent", len(ops))
	}

	return TransactionRequest{
		Mode:       TransactionModeStaged,
		Comment:    fmt.Sprintf("Jev staged ghost blueprint: %s", prompt),
		AutoCommit: false,
		Operations: ops,
		GhostState: GhostPreview{
			StagedOnly:           true,
			AutoCommit:           false,
			RequiresConfirmation: true,
			DryRunBadge:          "STAGED_GHOST_PREVIEW",
			DecisionSummary:      summary,
			ReasoningTags:        sanitizeTags(reasoningTags),
			ResourceDiffs:        diffs,
		},
		EngineSource:   engineSource,
		ModelID:        modelID,
		FallbackReason: fallbackReason,
	}
}

func normalizeTenant(tenant string) string {
	t := strings.TrimSpace(tenant)
	if t == "" {
		return "default"
	}
	return t
}

func sanitizeTags(tags []string) []string {
	if len(tags) == 0 {
		return nil
	}
	out := make([]string, 0, len(tags))
	for _, t := range tags {
		trimmed := strings.TrimSpace(t)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func defaultVPCID(tctx *TenantContext) string {
	if tctx != nil && len(tctx.VPCs) > 0 && strings.TrimSpace(tctx.VPCs[0].ID) != "" {
		return strings.TrimSpace(tctx.VPCs[0].ID)
	}
	return "vpc-default"
}

func defaultPoolName(tctx *TenantContext) string {
	if tctx != nil && len(tctx.StoragePools) > 0 && strings.TrimSpace(tctx.StoragePools[0].Name) != "" {
		return strings.TrimSpace(tctx.StoragePools[0].Name)
	}
	return "local-path"
}

func readString(v any) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

func readPositiveInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, n > 0
	case int64:
		if n <= 0 || n > math.MaxInt {
			return 0, false
		}
		return int(n), true
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n <= 0 || n != math.Trunc(n) || n > float64(math.MaxInt) {
			return 0, false
		}
		return int(n), true
	default:
		return 0, false
	}
}
