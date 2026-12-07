package compiler

import (
	"context"
	"fmt"
)

func compileWithGemini(ctx context.Context, input CompileInput, cfg Config) (TransactionRequest, error) {
	respBytes, model, err := executeGeminiRequest(ctx, input, cfg)
	if err != nil {
		return TransactionRequest{}, err
	}
	decision, recordedModel, err := decodeGeminiDecisionPayload(respBytes, model)
	if err != nil {
		return TransactionRequest{}, err
	}
	ops, err := ValidateDecisionOutput(input, decision.Operations)
	if err != nil {
		return TransactionRequest{}, fmt.Errorf("schema guard rejected decision: %w", err)
	}
	return BuildStagedTransaction(
		input.Prompt,
		ops,
		decision.DecisionSummary,
		decision.ReasoningTags,
		EngineSourceGemini,
		recordedModel,
		"",
	), nil
}
