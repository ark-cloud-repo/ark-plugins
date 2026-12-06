package compiler

import (
	"context"
	"errors"
	"strings"
)

var ErrEmptyPrompt = errors.New("intent prompt is required")

func Compile(input CompileInput) (TransactionRequest, error) {
	return CompileWithContext(context.Background(), input, Config{})
}

func CompileWithContext(_ context.Context, input CompileInput, _ Config) (TransactionRequest, error) {
	prompt := strings.TrimSpace(input.Prompt)
	if prompt == "" {
		return TransactionRequest{}, ErrEmptyPrompt
	}
	return CompileDeterministicWithContext(input, "deterministic compiler")
}
