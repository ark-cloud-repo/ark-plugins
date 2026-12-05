package compiler

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id"`
	Result  any       `json:"result,omitempty"`
	Error   *rpcError `json:"error,omitempty"`
}

type mcpTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type toolCallArgs struct {
	Prompt        string         `json:"prompt"`
	TenantID      string         `json:"tenant_id,omitempty"`
	TenantContext *TenantContext `json:"tenant_context,omitempty"`
}

func NewHandler(defaultTenant string) http.Handler {
	return NewHandlerWithConfig(defaultTenant, ConfigFromEnv())
}

func NewHandlerWithConfig(defaultTenant string, cfg Config) http.Handler {
	if defaultTenant == "" {
		defaultTenant = "default"
	}
	maxBody := cfg.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = DefaultMaxBodyBytes
	}
	maxConc := cfg.MaxConcurrent
	if maxConc <= 0 {
		maxConc = DefaultMaxConcurrent
	}
	bodyTimeout := cfg.BodyReadTimeout
	if bodyTimeout <= 0 {
		bodyTimeout = DefaultBodyReadTimeoutMs * time.Millisecond
	}
	sem := make(chan struct{}, maxConc)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{
			"status":  "ok",
			"service": "ai-jev-mcp",
		})
	})

	mux.HandleFunc("POST /mcp", func(w http.ResponseWriter, r *http.Request) {
		if !isAuthorizedMCPRequest(r, cfg) {
			writeJSON(w, http.StatusUnauthorized, rpcResponse{
				JSONRPC: "2.0",
				ID:      nil,
				Error:   &rpcError{Code: -32001, Message: "unauthorized caller"},
			})
			return
		}

		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
		default:
			writeJSON(w, http.StatusTooManyRequests, rpcResponse{
				JSONRPC: "2.0",
				ID:      nil,
				Error:   &rpcError{Code: -32002, Message: "too many concurrent compile requests"},
			})
			return
		}

		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Now().Add(bodyTimeout))
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		var req rpcRequest
		err := json.NewDecoder(r.Body).Decode(&req)
		_ = rc.SetReadDeadline(time.Time{})
		if err != nil {
			var maxErr *http.MaxBytesError
			var netErr net.Error
			if errors.As(err, &maxErr) {
				writeJSON(w, http.StatusRequestEntityTooLarge, rpcResponse{
					JSONRPC: "2.0",
					ID:      nil,
					Error:   &rpcError{Code: -32600, Message: "request body exceeds size limit"},
				})
				return
			}
			if (errors.As(err, &netErr) && netErr.Timeout()) || errors.Is(err, os.ErrDeadlineExceeded) {
				writeJSON(w, http.StatusRequestTimeout, rpcResponse{
					JSONRPC: "2.0",
					ID:      nil,
					Error:   &rpcError{Code: -32003, Message: "request body read timeout"},
				})
				return
			}
			writeJSON(w, http.StatusOK, rpcResponse{
				JSONRPC: "2.0",
				ID:      nil,
				Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
			})
			return
		}
		if req.JSONRPC != "" && req.JSONRPC != "2.0" {
			writeJSON(w, http.StatusOK, rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32600, Message: "invalid jsonrpc version"},
			})
			return
		}

		switch req.Method {
		case "initialize":
			writeJSON(w, http.StatusOK, rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"protocolVersion": "2024-11-05",
					"serverInfo": map[string]string{
						"name":    "ai-jev-mcp",
						"version": "0.6.0",
					},
					"capabilities": map[string]any{
						"tools": map[string]bool{"listChanged": false},
					},
				},
			})
		case "notifications/initialized":
			w.WriteHeader(http.StatusNoContent)
		case "tools/list":
			writeJSON(w, http.StatusOK, rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"tools": listTools(),
				},
			})
		case "tools/call":
			handleToolCall(r.Context(), w, req, defaultTenant, cfg)
		default:
			writeJSON(w, http.StatusOK, rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32601, Message: "method not found: " + req.Method},
			})
		}
	})

	return mux
}

func isAuthorizedMCPRequest(r *http.Request, cfg Config) bool {
	expected := strings.TrimSpace(cfg.AuthToken)
	if expected == "" {
		return strings.TrimSpace(cfg.APIKey) == ""
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authz) <= 7 || !strings.EqualFold(authz[:7], "Bearer ") {
		return false
	}
	provided := strings.TrimSpace(authz[7:])
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

func listTools() []mcpTool {
	schema := map[string]any{
		"type":     "object",
		"required": []string{"prompt"},
		"properties": map[string]any{
			"prompt": map[string]any{
				"type":        "string",
				"description": "Natural language infrastructure intent to stage as Ghost State operations.",
			},
			"tenant_id": map[string]any{
				"type":        "string",
				"description": "Target tenant ID for staged operations.",
			},
			"tenant_context": map[string]any{
				"type":        "object",
				"description": "Read-only tenant topology context injected by control plane.",
			},
		},
	}
	return []mcpTool{
		{
			Name:        "compile_intent_to_staged_tx",
			Description: "Compiles natural language intent into a staged TransactionRequest JSON with Ghost State previews without auto-committing.",
			InputSchema: schema,
		},
		{
			Name:        "preview_ghost_diff",
			Description: "Returns staged Ghost State resource diff previews for a natural language intent.",
			InputSchema: schema,
		},
	}
}

func handleToolCall(ctx context.Context, w http.ResponseWriter, req rpcRequest, defaultTenant string, cfg Config) {
	var params toolCallParams
	if err := json.Unmarshal(req.Params, &params); err != nil {
		writeJSON(w, http.StatusOK, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32602, Message: "invalid params: " + err.Error()},
		})
		return
	}

	if params.Name != "compile_intent_to_staged_tx" && params.Name != "preview_ghost_diff" {
		writeJSON(w, http.StatusOK, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32602, Message: "unknown tool: " + params.Name},
		})
		return
	}

	var args toolCallArgs
	if len(params.Arguments) > 0 {
		if err := json.Unmarshal(params.Arguments, &args); err != nil {
			writeJSON(w, http.StatusOK, rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "invalid arguments: " + err.Error()},
			})
			return
		}
	}

	tenant := args.TenantID
	if tenant == "" {
		tenant = defaultTenant
	}
	if args.TenantContext != nil && strings.TrimSpace(args.TenantContext.TenantID) != "" {
		if normalizeTenant(args.TenantContext.TenantID) != normalizeTenant(tenant) {
			writeJSON(w, http.StatusForbidden, rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "tenant_context.tenant_id does not match request tenant_id"},
			})
			return
		}
	}

	tx, err := CompileWithContext(ctx, CompileInput{
		Prompt:        args.Prompt,
		TenantID:      tenant,
		TenantContext: args.TenantContext,
	}, cfg)
	if err != nil {
		writeJSON(w, http.StatusOK, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"isError": true,
				"content": []map[string]string{
					{"type": "text", "text": err.Error()},
				},
			},
		})
		return
	}

	var payload any = tx
	if params.Name == "preview_ghost_diff" {
		payload = tx.GhostState
	}
	encoded, _ := json.Marshal(payload)

	writeJSON(w, http.StatusOK, rpcResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result: map[string]any{
			"isError":           false,
			"structuredContent": payload,
			"content": []map[string]string{
				{"type": "text", "text": string(encoded)},
			},
		},
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
