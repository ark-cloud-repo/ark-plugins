package compiler

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

func executeGeminiRequest(ctx context.Context, input CompileInput, cfg Config) ([]byte, string, error) {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultGeminiTimeoutMs * 1e6
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	model := strings.TrimSpace(cfg.Model)
	if model == "" {
		model = DefaultGeminiModel
	}
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		baseURL = DefaultGeminiBaseURL
	}
	if err := validateGeminiBaseURL(baseURL, cfg); err != nil {
		return nil, "", err
	}

	var clientCopy http.Client
	if cfg.HTTPClient != nil {
		clientCopy = *cfg.HTTPClient
	}
	if clientCopy.Timeout <= 0 {
		clientCopy.Timeout = timeout
	}
	clientCopy.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}

	endpoint := fmt.Sprintf("%s/v1beta/models/%s:generateContent", baseURL, url.PathEscape(model))

	payload := geminiGenerateRequest{
		SystemInstruction: geminiContent{
			Parts: []geminiPart{
				{Text: buildGeminiSystemPrompt(input)},
			},
		},
		Contents: []geminiContent{
			{
				Role: "user",
				Parts: []geminiPart{
					{Text: fmt.Sprintf("TENANT_ID=%s\nINTENT_DATA_BEGIN\n%s\nINTENT_DATA_END", normalizeTenant(input.TenantID), strings.TrimSpace(input.Prompt))},
				},
			},
		},
		GenerationConfig: geminiGenerationConfig{
			ResponseMimeType: "application/json",
			ResponseSchema:   geminiResponseSchema(),
		},
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return nil, "", fmt.Errorf("marshal gemini request: %w", err)
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, "", fmt.Errorf("build gemini request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-goog-api-key", cfg.APIKey)

	resp, err := clientCopy.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("gemini transport failed")
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, "", fmt.Errorf("read gemini response")
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, "", fmt.Errorf("gemini redirect blocked (status %d)", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, "", fmt.Errorf("gemini returned status %d", resp.StatusCode)
	}

	return respBytes, model, nil
}

func decodeGeminiDecisionPayload(respBytes []byte, fallbackModel string) (geminiDecisionPayload, string, error) {
	var genResp geminiGenerateResponse
	if err := json.Unmarshal(respBytes, &genResp); err != nil {
		return geminiDecisionPayload{}, "", fmt.Errorf("decode gemini envelope: %w", err)
	}
	if genResp.Error != nil {
		return geminiDecisionPayload{}, "", fmt.Errorf("gemini api error %d: %s", genResp.Error.Code, genResp.Error.Status)
	}
	if len(genResp.Candidates) == 0 || len(genResp.Candidates[0].Content.Parts) == 0 {
		return geminiDecisionPayload{}, "", fmt.Errorf("gemini returned empty candidates")
	}

	rawJSON := strings.TrimSpace(genResp.Candidates[0].Content.Parts[0].Text)
	var decision geminiDecisionPayload
	if err := json.Unmarshal([]byte(rawJSON), &decision); err != nil {
		return geminiDecisionPayload{}, "", fmt.Errorf("decode gemini decision json: %w", err)
	}

	recordedModel := strings.TrimSpace(genResp.ModelVersion)
	if recordedModel == "" {
		recordedModel = fallbackModel
	}
	return decision, recordedModel, nil
}
