package compiler

import "fmt"

func buildGuardedGeminiTransaction(
	input CompileInput,
	decision geminiDecisionPayload,
	recordedModel string,
) (TransactionRequest, error) {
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
