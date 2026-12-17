package compiler

import (
	"context"
	"fmt"
	"strings"
)

func compileWithGemini(ctx context.Context, input CompileInput, cfg Config) (TransactionRequest, error) {
	if strings.TrimSpace(input.Prompt) != "" && hasAmbiguousPromptDisjunction(input.Prompt, input.TenantContext) {
		return TransactionRequest{}, fmt.Errorf("prompt contains ambiguous disjunctive choices; specify exact target operations")
	}
	if strings.TrimSpace(input.Prompt) != "" && hasProgressiveActionAmbiguity(input.Prompt, input.TenantContext) {
		return TransactionRequest{}, fmt.Errorf("ambiguous progressive reference scope in create clause")
	}
	respBytes, model, err := executeGeminiRequest(ctx, input, cfg)
	if err != nil {
		return TransactionRequest{}, err
	}
	decision, recordedModel, err := decodeGeminiDecisionPayload(respBytes, model)
	if err != nil {
		return TransactionRequest{}, err
	}
	return buildGuardedGeminiTransaction(input, decision, recordedModel)
}
