package compiler

import "context"

func compileIntentWithConfig(ctx context.Context, input CompileInput, cfg Config) (TransactionRequest, error) {
	return compileWithFallback(ctx, input, cfg)
}
