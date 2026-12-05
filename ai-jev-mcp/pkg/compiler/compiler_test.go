package compiler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCompileStagedGhostBlueprint(t *testing.T) {
	tx, err := Compile(CompileInput{
		Prompt:   "create vpc prod-vpc 10.50.0.0/16 and create subnet app-net 10.50.1.0/24 and create vm web-01 with 4 vcpu 8gb",
		TenantID: "acme",
	})
	if err != nil {
		t.Fatalf("Compile error: %v", err)
	}
	if tx.Mode != TransactionModeStaged {
		t.Fatalf("expected mode %s, got %s", TransactionModeStaged, tx.Mode)
	}
	if tx.AutoCommit || tx.GhostState.AutoCommit {
		t.Fatal("staged ghost compiler must never auto-commit")
	}
	if !tx.GhostState.StagedOnly || !tx.GhostState.RequiresConfirmation {
		t.Fatalf("expected staged confirmation flags, got %+v", tx.GhostState)
	}
	if tx.EngineSource != EngineSourceDeterministicFallback {
		t.Fatalf("expected fallback engine source without API key, got %s", tx.EngineSource)
	}
	if len(tx.Operations) != 3 {
		t.Fatalf("expected 3 operations, got %d", len(tx.Operations))
	}
	if tx.Operations[0].Kind != KindVPC || tx.Operations[0].TargetName != "prod-vpc" || tx.Operations[0].Spec["cidr_block"] != "10.50.0.0/16" {
		t.Fatalf("unexpected op[0]: %+v", tx.Operations[0])
	}
	if tx.Operations[1].Kind != KindSubnet || tx.Operations[1].TargetName != "app-net" || tx.Operations[1].Spec["cidr_block"] != "10.50.1.0/24" || tx.Operations[1].Spec["vpc_id"] != "prod-vpc" {
		t.Fatalf("unexpected op[1]: %+v", tx.Operations[1])
	}
	if tx.Operations[2].Kind != KindVirtualMachine || tx.Operations[2].TargetName != "web-01" || tx.Operations[2].Spec["vcpu"] != 4 || tx.Operations[2].Spec["memory_mib"] != 8192 {
		t.Fatalf("unexpected op[2]: %+v", tx.Operations[2])
	}
	if _, legacyKey := tx.Operations[2].Spec["ghostPreview"]; legacyKey {
		t.Fatal("non-standard ghostPreview key must not be emitted")
	}
	if len(tx.GhostState.ResourceDiffs) != 3 {
		t.Fatalf("expected 3 ghost diffs, got %d", len(tx.GhostState.ResourceDiffs))
	}
}

func TestCompileRejectsEmptyPrompt(t *testing.T) {
	_, err := Compile(CompileInput{Prompt: "   "})
	if !errors.Is(err, ErrEmptyPrompt) {
		t.Fatalf("expected ErrEmptyPrompt, got %v", err)
	}
}

func TestCompileWithGeminiDecisionEngine(t *testing.T) {
	const secretKey = "test-secret-gemini-key-do-not-leak"
	var capturedHeaderKey string
	var capturedQuery string
	var capturedPath string
	var capturedReq geminiGenerateRequest

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedHeaderKey = r.Header.Get("x-goog-api-key")
		capturedQuery = r.URL.RawQuery
		capturedPath = r.URL.Path
		if err := json.NewDecoder(r.Body).Decode(&capturedReq); err != nil {
			t.Fatalf("decode gemini request: %v", err)
		}
		decision := map[string]any{
			"decision_summary": "Deploy API VM on subnet-app with 4 vCPU",
			"reasoning_tags":   []string{"gemini-2.5-flash", "context-matched"},
			"operations": []map[string]any{
				{
					"action":      "OPERATION_ACTION_CREATE",
					"kind":        "RESOURCE_KIND_VIRTUAL_MACHINE",
					"tenant_id":   "other-tenant-should-be-overwritten",
					"target_name": "vm-api-02",
					"spec": map[string]any{
						"vcpu":       4,
						"memory_mib": 8192,
						"image_ref":  "ubuntu-24.04-cloudimg",
						"nics": []map[string]any{
							{
								"nic_name":   "eth0",
								"subnet_id":  "subnet-app",
								"ip_address": "10.20.1.25",
							},
						},
					},
				},
			},
		}
		decisionBytes, _ := json.Marshal(decision)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"candidates": []any{
				map[string]any{
					"content": map[string]any{
						"parts": []any{
							map[string]any{"text": string(decisionBytes)},
						},
					},
				},
			},
		})
	}))
	defer srv.Close()

	tx, err := CompileWithContext(context.Background(), CompileInput{
		Prompt:   "deploy api vm with 4 vcpu 8gb",
		TenantID: "prod-core",
		TenantContext: &TenantContext{
			TenantID: "prod-core",
			Subnets: []SubnetContext{
				{ID: "subnet-app", VPCID: "vpc-prod", Name: "subnet-app", CIDRBlock: "10.20.1.0/24", NextFreeIP: "10.20.1.25"},
			},
		},
	}, Config{
		APIKey:  secretKey,
		Model:   DefaultGeminiModel,
		BaseURL: srv.URL,
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("CompileWithContext error: %v", err)
	}
	if capturedHeaderKey != secretKey {
		t.Fatalf("expected x-goog-api-key header %q, got %q", secretKey, capturedHeaderKey)
	}
	if capturedQuery != "" {
		t.Fatalf("API key must never appear in query string, got %q", capturedQuery)
	}
	if capturedPath != "/v1beta/models/gemini-2.5-flash:generateContent" {
		t.Fatalf("unexpected gemini path: %s", capturedPath)
	}
	if capturedReq.GenerationConfig.ResponseMimeType != "application/json" || capturedReq.GenerationConfig.ResponseSchema == nil {
		t.Fatal("expected structured JSON responseSchema in Gemini request")
	}
	if tx.EngineSource != EngineSourceGemini || tx.ModelID != DefaultGeminiModel {
		t.Fatalf("expected Gemini engine metadata, got source=%s model=%s", tx.EngineSource, tx.ModelID)
	}
	if tx.Mode != TransactionModeStaged || tx.AutoCommit || !tx.GhostState.StagedOnly || tx.GhostState.AutoCommit || !tx.GhostState.RequiresConfirmation {
		t.Fatalf("expected forced staged safety envelope, got %+v", tx)
	}
	if len(tx.Operations) != 1 || tx.Operations[0].TenantID != "prod-core" {
		t.Fatalf("expected tenant overwrite to prod-core, got %+v", tx.Operations)
	}
	if tx.Operations[0].Spec["vcpu"] != 4 || tx.Operations[0].Spec["memory_mib"] != 8192 {
		t.Fatalf("unexpected normalized specs: %+v", tx.Operations[0].Spec)
	}
}

func TestGeminiGuardViolationsAndFailuresTriggerSafeFallback(t *testing.T) {
	const secretKey = "super-secret-never-in-fallback"
	cases := []struct {
		name    string
		handler http.HandlerFunc
	}{
		{
			name: "forbidden resource kind NODE_ROLES",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"candidates": []any{map[string]any{"content": map[string]any{"parts": []any{map[string]any{
						"text": `{"decision_summary":"bad","reasoning_tags":[],"operations":[{"action":"OPERATION_ACTION_CREATE","kind":"RESOURCE_KIND_NODE_ROLES","target_name":"node-01","spec":{}}]}`,
					}}}}},
				})
			},
		},
		{
			name: "invalid CIDR from model",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"candidates": []any{map[string]any{"content": map[string]any{"parts": []any{map[string]any{
						"text": `{"decision_summary":"bad","reasoning_tags":[],"operations":[{"action":"OPERATION_ACTION_CREATE","kind":"RESOURCE_KIND_VPC","target_name":"vpc-bad","spec":{"cidr_block":"not-a-cidr"}}]}`,
					}}}}},
				})
			},
		},
		{
			name: "upstream 500 error",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()

			tx, err := CompileWithContext(context.Background(), CompileInput{
				Prompt:   "create vm web-safe 2 vcpu 4gb",
				TenantID: "prod-core",
				TenantContext: &TenantContext{
					TenantID: "prod-core",
					Subnets:  []SubnetContext{{ID: "sub-app", CIDRBlock: "10.20.1.0/24"}},
				},
			}, Config{
				APIKey:  secretKey,
				Model:   DefaultGeminiModel,
				BaseURL: srv.URL,
				Timeout: time.Second,
			})
			if err != nil {
				t.Fatalf("expected deterministic fallback instead of error, got %v", err)
			}
			if tx.EngineSource != EngineSourceDeterministicFallback {
				t.Fatalf("expected fallback engine source, got %s", tx.EngineSource)
			}
			if tx.FallbackReason == "" || strings.Contains(tx.FallbackReason, secretKey) {
				t.Fatalf("invalid fallback reason: %q", tx.FallbackReason)
			}
			if tx.Mode != TransactionModeStaged || tx.AutoCommit {
				t.Fatal("fallback must enforce STAGED and auto_commit=false")
			}
			if len(tx.Operations) != 1 || tx.Operations[0].Kind != KindVirtualMachine || tx.Operations[0].TargetName != "web-safe" {
				t.Fatalf("unexpected fallback operation: %+v", tx.Operations)
			}
		})
	}
}

func TestValidateDecisionOutputEnforcesTenantAndLimits(t *testing.T) {
	if _, err := ValidateDecisionOutput(CompileInput{TenantID: "prod"}, []TransactionOperation{
		{Action: ActionCreate, Kind: KindVirtualMachine, TenantID: "evil", TargetName: "UPPER_BAD"},
	}); err == nil {
		t.Fatal("expected DNS-1123 error")
	}

	tooMany := make([]TransactionOperation, maxOperationsPerBlueprint+1)
	for i := range tooMany {
		tooMany[i] = TransactionOperation{Action: ActionCreate, Kind: KindPod, TargetName: "pod-a"}
	}
	if _, err := ValidateDecisionOutput(CompileInput{TenantID: "prod"}, tooMany); err == nil {
		t.Fatal("expected max operations error")
	}
}

func TestDeterministicContextBindingKoreanAndVolumePool(t *testing.T) {
	tx, err := CompileWithContext(context.Background(), CompileInput{
		Prompt:   "vm app-kr-01 4 vcpu 8gb 생성 그리고 volume data-kr 50gb 생성",
		TenantID: "prod-core",
		TenantContext: &TenantContext{
			TenantID:     "prod-core",
			VPCs:         []VPCContext{{ID: "vpc-prod", Name: "vpc-prod", CIDRBlock: "10.20.0.0/16"}},
			Subnets:      []SubnetContext{{ID: "sub-app", VPCID: "vpc-prod", Name: "sub-app", CIDRBlock: "10.20.1.0/24", GatewayIP: "10.20.1.1"}},
			AllocatedIPs: []string{"10.20.1.2"},
			StoragePools: []StoragePoolContext{{Name: "longhorn-nvme"}},
		},
	}, Config{})
	if err != nil {
		t.Fatalf("CompileWithContext error: %v", err)
	}
	if len(tx.Operations) != 2 {
		t.Fatalf("expected 2 operations, got %d", len(tx.Operations))
	}
	nics, ok := tx.Operations[0].Spec["nics"].([]map[string]any)
	if !ok || len(nics) != 1 || nics[0]["subnet_id"] != "sub-app" || nics[0]["ip_address"] != "10.20.1.3" {
		t.Fatalf("expected context-bound NIC with next free IP 10.20.1.3, got %+v", tx.Operations[0].Spec["nics"])
	}
	if tx.Operations[1].Kind != KindVolume || tx.Operations[1].Spec["pool_name"] != "longhorn-nvme" || tx.Operations[1].Spec["size_gib"] != 50 {
		t.Fatalf("unexpected volume op: %+v", tx.Operations[1])
	}
}

func TestMCPToolsListAndCallWithTenantContext(t *testing.T) {
	h := NewHandlerWithConfig("tenant-alpha", Config{})

	hzReq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	hzRec := httptest.NewRecorder()
	h.ServeHTTP(hzRec, hzReq)
	if hzRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got %d", hzRec.Code)
	}

	listReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)))
	listRec := httptest.NewRecorder()
	h.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on tools/list, got %d", listRec.Code)
	}

	var listResp struct {
		Result struct {
			Tools []mcpTool `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode tools/list: %v", err)
	}
	if len(listResp.Result.Tools) != 2 {
		t.Fatalf("expected 2 MCP tools, got %d", len(listResp.Result.Tools))
	}

	callBody := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"compile_intent_to_staged_tx","arguments":{"prompt":"create volume data-vol 50gb","tenant_context":{"tenant_id":"tenant-alpha","storage_pools":[{"name":"ceph-nvme"}]}}}}`
	callReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader([]byte(callBody)))
	callRec := httptest.NewRecorder()
	h.ServeHTTP(callRec, callReq)
	if callRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on tools/call, got %d", callRec.Code)
	}

	var callResp struct {
		Result struct {
			IsError           bool               `json:"isError"`
			StructuredContent TransactionRequest `json:"structuredContent"`
		} `json:"result"`
		Error *rpcError `json:"error"`
	}
	if err := json.Unmarshal(callRec.Body.Bytes(), &callResp); err != nil {
		t.Fatalf("decode tools/call: %v", err)
	}
	if callResp.Error != nil || callResp.Result.IsError {
		t.Fatalf("unexpected tool error: rpcErr=%+v isError=%v", callResp.Error, callResp.Result.IsError)
	}
	tx := callResp.Result.StructuredContent
	if tx.Mode != TransactionModeStaged || tx.AutoCommit {
		t.Fatalf("expected staged non-autocommit transaction, got mode=%s auto=%v", tx.Mode, tx.AutoCommit)
	}
	if len(tx.Operations) != 1 || tx.Operations[0].TenantID != "tenant-alpha" || tx.Operations[0].Kind != KindVolume || tx.Operations[0].Spec["pool_name"] != "ceph-nvme" {
		t.Fatalf("unexpected compiled operation: %+v", tx.Operations)
	}
}

func TestMCPUnknownMethod(t *testing.T) {
	h := NewHandlerWithConfig("default", Config{})
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":9,"method":"unknown/op"}`)))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	var resp rpcResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode rpc error: %v", err)
	}
	if resp.Error == nil || resp.Error.Code != -32601 {
		t.Fatalf("expected -32601 method not found, got %+v", resp.Error)
	}
}
