package compiler

import (
	"context"
	"strings"
)

func compileWithFallback(ctx context.Context, input CompileInput, cfg Config) (TransactionRequest, error) {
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
