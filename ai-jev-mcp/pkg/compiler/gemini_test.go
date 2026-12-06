package compiler

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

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
			"reasoning_tags":   []string{"gemini-3.5-flash-lite", "context-matched"},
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
			"modelVersion": "gemini-3.5-flash-lite-001",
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
		APIKey:                 secretKey,
		Model:                  DefaultGeminiModel,
		BaseURL:                srv.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                2 * time.Second,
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
	if capturedPath != "/v1beta/models/gemini-3.5-flash-lite:generateContent" {
		t.Fatalf("unexpected gemini path: %s", capturedPath)
	}
	if capturedReq.GenerationConfig.ResponseMimeType != "application/json" || capturedReq.GenerationConfig.ResponseSchema == nil {
		t.Fatal("expected structured JSON responseSchema in Gemini request")
	}
	if tx.EngineSource != EngineSourceGemini || tx.ModelID != "gemini-3.5-flash-lite-001" {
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
				APIKey:                 secretKey,
				Model:                  DefaultGeminiModel,
				BaseURL:                srv.URL,
				AllowLocalTestEndpoint: true,
				Timeout:                time.Second,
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

func TestGeminiBlocksRedirectsAndUnallowlistedBaseURL(t *testing.T) {
	leakedToEvil := false
	evilTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-goog-api-key") != "" {
			leakedToEvil = true
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer evilTarget.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evilTarget.URL, http.StatusFound)
	}))
	defer redirector.Close()

	tx, err := CompileWithContext(context.Background(), CompileInput{
		Prompt:   "create vm safe-vm",
		TenantID: "prod-core",
	}, Config{
		APIKey:                 "secret-key",
		BaseURL:                redirector.URL,
		AllowLocalTestEndpoint: true,
		HTTPClient:             &http.Client{Timeout: time.Second},
	})
	if err != nil {
		t.Fatalf("expected fallback after blocked redirect, got %v", err)
	}
	if leakedToEvil {
		t.Fatal("x-goog-api-key leaked across HTTP redirect")
	}
	if tx.EngineSource != EngineSourceDeterministicFallback || !strings.Contains(tx.FallbackReason, "redirect blocked") {
		t.Fatalf("expected redirect blocked fallback, got source=%s reason=%q", tx.EngineSource, tx.FallbackReason)
	}

	txHTTP, err := CompileWithContext(context.Background(), CompileInput{
		Prompt:   "create vm safe-http",
		TenantID: "prod-core",
	}, Config{
		APIKey:  "secret-key",
		BaseURL: "http://evil.example.com",
	})
	if err != nil {
		t.Fatalf("expected fallback on unallowlisted non-HTTPS URL, got %v", err)
	}
	if txHTTP.EngineSource != EngineSourceDeterministicFallback || !strings.Contains(txHTTP.FallbackReason, "https") {
		t.Fatalf("expected https rejection fallback reason, got %+v", txHTTP)
	}
}

func TestMultiNICSubnetRewireParityGeminiAndDeterministic(t *testing.T) {
	tctx := &TenantContext{
		TenantID: "prod-core",
		VPCs:     []VPCContext{{ID: "vpc-prod", Name: "vpc-prod", CIDRBlock: "10.20.0.0/16"}},
		Subnets: []SubnetContext{
			{ID: "subnet-app", VPCID: "vpc-prod", Name: "subnet-app", CIDRBlock: "10.20.1.0/24", GatewayIP: "10.20.1.1"},
			{ID: "subnet-db", VPCID: "vpc-prod", Name: "subnet-db", CIDRBlock: "10.20.2.0/24", GatewayIP: "10.20.2.1"},
		},
		Workloads: []WorkloadContext{
			{
				ID:   "vm-multi",
				Name: "vm-multi",
				Kind: "WORKLOAD_KIND_VM",
				NICs: []NICContext{
					{NICName: "eth0", SubnetID: "subnet-app", IPAddress: "10.20.1.10"},
					{NICName: "eth1", SubnetID: "subnet-app", IPAddress: "10.20.1.11"},
				},
			},
			{
				ID:   "vm-custom-single",
				Name: "vm-custom-single",
				Kind: "WORKLOAD_KIND_VM",
				NICs: []NICContext{
					{NICName: "net0", SubnetID: "subnet-app", IPAddress: "10.20.1.20"},
				},
			},
		},
	}

	ambiguousPrompt := "move vm-multi to subnet-db"
	if tx, err := CompileWithContext(context.Background(), CompileInput{
		Prompt:        ambiguousPrompt,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, Config{}); err == nil || !strings.Contains(err.Error(), "ambiguous subnet rewire") {
		t.Fatalf("deterministic fallback must reject ambiguous multi-NIC move with explicit nic error, got tx=%+v err=%v", tx, err)
	}

	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{
			name:   "gemini_omits_nic_name",
			status: http.StatusOK,
			body:   `{"candidates":[{"content":{"parts":[{"text":"{\"decision_summary\":\"move\",\"reasoning_tags\":[],\"operations\":[{\"action\":\"OPERATION_ACTION_UPDATE\",\"kind\":\"RESOURCE_KIND_VIRTUAL_MACHINE\",\"target_name\":\"vm-multi\",\"partial_nic_rewire\":true,\"spec\":{\"nics\":[{\"subnet_id\":\"subnet-db\",\"ip_address\":\"10.20.2.15\"}]}}]}"}]}}]}`,
		},
		{
			name:   "gemini_guesses_valid_eth0_when_prompt_omits_nic",
			status: http.StatusOK,
			body:   `{"candidates":[{"content":{"parts":[{"text":"{\"decision_summary\":\"move\",\"reasoning_tags\":[],\"operations\":[{\"action\":\"OPERATION_ACTION_UPDATE\",\"kind\":\"RESOURCE_KIND_VIRTUAL_MACHINE\",\"target_name\":\"vm-multi\",\"partial_nic_rewire\":true,\"spec\":{\"nics\":[{\"nic_name\":\"eth0\",\"subnet_id\":\"subnet-db\",\"ip_address\":\"10.20.2.15\"}]}}]}"}]}}]}`,
		},
		{
			name:   "gemini_returns_unknown_nic",
			status: http.StatusOK,
			body:   `{"candidates":[{"content":{"parts":[{"text":"{\"decision_summary\":\"move\",\"reasoning_tags\":[],\"operations\":[{\"action\":\"OPERATION_ACTION_UPDATE\",\"kind\":\"RESOURCE_KIND_VIRTUAL_MACHINE\",\"target_name\":\"vm-multi\",\"partial_nic_rewire\":true,\"spec\":{\"nics\":[{\"nic_name\":\"eth9\",\"subnet_id\":\"subnet-db\",\"ip_address\":\"10.20.2.15\"}]}}]}"}]}}]}`,
		},
		{
			name:   "gemini_http_500",
			status: http.StatusInternalServerError,
		},
	} {
		t.Run("ambiguous_fallback_"+tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.status != http.StatusOK {
					w.WriteHeader(tc.status)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()

			if tx, err := CompileWithContext(context.Background(), CompileInput{
				Prompt:        ambiguousPrompt,
				TenantID:      "prod-core",
				TenantContext: tctx,
			}, Config{
				APIKey:                 "test-key",
				BaseURL:                srv.URL,
				AllowLocalTestEndpoint: true,
				Timeout:                time.Second,
			}); err == nil || !strings.Contains(err.Error(), "ambiguous subnet rewire") {
				t.Fatalf("expected ambiguous subnet rewire error on %s without eth0 synthesis, got tx=%+v err=%v", tc.name, tx, err)
			}
		})
	}

	explicitPrompt := "move vm-multi eth1 to subnet-db"
	detTx, err := CompileWithContext(context.Background(), CompileInput{
		Prompt:        explicitPrompt,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, Config{})
	if err != nil {
		t.Fatalf("deterministic explicit multi-NIC move failed: %v", err)
	}
	geminiExplicitSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"modelVersion":"gemini-3.5-flash-lite","candidates":[{"content":{"parts":[{"text":"{\"decision_summary\":\"move eth1\",\"reasoning_tags\":[\"rewire\"],\"operations\":[{\"action\":\"OPERATION_ACTION_UPDATE\",\"kind\":\"RESOURCE_KIND_VIRTUAL_MACHINE\",\"target_name\":\"vm-multi\",\"partial_nic_rewire\":true,\"patch_update\":true,\"spec\":{\"nics\":[{\"nic_name\":\"eth1\",\"subnet_id\":\"subnet-db\",\"ip_address\":\"10.20.2.2\"}]}}]}"}]}}]}`)
	}))
	defer geminiExplicitSrv.Close()

	gemTx, err := CompileWithContext(context.Background(), CompileInput{
		Prompt:        explicitPrompt,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, Config{
		APIKey:                 "test-key",
		BaseURL:                geminiExplicitSrv.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	})
	if err != nil {
		t.Fatalf("gemini explicit multi-NIC move failed: %v", err)
	}
	for label, tx := range map[string]TransactionRequest{"deterministic": detTx, "gemini": gemTx} {
		if len(tx.Operations) != 1 || !tx.Operations[0].PatchUpdate || !tx.Operations[0].PartialNicRewire {
			t.Fatalf("%s explicit multi-NIC move unexpected flags: %+v", label, tx.Operations)
		}
		nics, _ := tx.Operations[0].Spec["nics"].([]map[string]any)
		if len(nics) != 1 || nics[0]["nic_name"] != "eth1" || nics[0]["subnet_id"] != "subnet-db" {
			t.Fatalf("%s explicit multi-NIC move must target only eth1 -> subnet-db, got %+v", label, tx.Operations[0].Spec)
		}
	}

	geminiMismatchSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"modelVersion":"gemini-3.5-flash-lite","candidates":[{"content":{"parts":[{"text":"{\"decision_summary\":\"move wrong nic\",\"reasoning_tags\":[\"rewire\"],\"operations\":[{\"action\":\"OPERATION_ACTION_UPDATE\",\"kind\":\"RESOURCE_KIND_VIRTUAL_MACHINE\",\"target_name\":\"vm-multi\",\"partial_nic_rewire\":true,\"patch_update\":true,\"spec\":{\"nics\":[{\"nic_name\":\"eth0\",\"subnet_id\":\"subnet-db\",\"ip_address\":\"10.20.2.15\"}]}}]}"}]}}]}`)
	}))
	defer geminiMismatchSrv.Close()
	if _, err := compileWithGemini(context.Background(), CompileInput{
		Prompt:        explicitPrompt,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, Config{
		APIKey:                 "test-key",
		BaseURL:                geminiMismatchSrv.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	}); err == nil || !strings.Contains(err.Error(), "does not match user-specified") {
		t.Fatalf("compileWithGemini must reject mismatched valid nic eth0 when user requested eth1, got err=%v", err)
	}
	fallbackMismatchTx, err := CompileWithContext(context.Background(), CompileInput{
		Prompt:        explicitPrompt,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, Config{
		APIKey:                 "test-key",
		BaseURL:                geminiMismatchSrv.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	})
	if err != nil {
		t.Fatalf("CompileWithContext fallback after mismatched nic rejection failed: %v", err)
	}
	if fallbackMismatchTx.EngineSource != EngineSourceDeterministicFallback {
		t.Fatalf("expected deterministic fallback after schema guard rejected mismatched eth0, got %s", fallbackMismatchTx.EngineSource)
	}
	fallbackNICs, _ := fallbackMismatchTx.Operations[0].Spec["nics"].([]map[string]any)
	if len(fallbackNICs) != 1 || fallbackNICs[0]["nic_name"] != "eth1" {
		t.Fatalf("expected user-specified eth1 after rejecting gemini eth0, got %+v", fallbackNICs)
	}

	unmatchedPrompt := "move vm-multi eth9 to subnet-db"
	if _, err := CompileWithContext(context.Background(), CompileInput{
		Prompt:        unmatchedPrompt,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, Config{}); err == nil || !strings.Contains(err.Error(), "eth9") {
		t.Fatalf("deterministic fallback must reject unmatched eth9, got err=%v", err)
	}
	geminiUnknownSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"candidates":[{"content":{"parts":[{"text":"{\"decision_summary\":\"move eth9\",\"reasoning_tags\":[],\"operations\":[{\"action\":\"OPERATION_ACTION_UPDATE\",\"kind\":\"RESOURCE_KIND_VIRTUAL_MACHINE\",\"target_name\":\"vm-multi\",\"partial_nic_rewire\":true,\"spec\":{\"nics\":[{\"nic_name\":\"eth9\",\"subnet_id\":\"subnet-db\"}]}}]}"}]}}]}`)
	}))
	defer geminiUnknownSrv.Close()
	if _, err := CompileWithContext(context.Background(), CompileInput{
		Prompt:        unmatchedPrompt,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, Config{
		APIKey:                 "test-key",
		BaseURL:                geminiUnknownSrv.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	}); err == nil || !strings.Contains(err.Error(), "eth9") {
		t.Fatalf("gemini path must reject unmatched eth9 without eth0 fallback, got err=%v", err)
	}

	singleTx, err := CompileWithContext(context.Background(), CompileInput{
		Prompt:        "move vm-custom-single to subnet-db",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, Config{})
	if err != nil {
		t.Fatalf("single-NIC custom name move failed: %v", err)
	}
	singleNICs, _ := singleTx.Operations[0].Spec["nics"].([]map[string]any)
	if len(singleNICs) != 1 || singleNICs[0]["nic_name"] != "net0" || singleNICs[0]["subnet_id"] != "subnet-db" {
		t.Fatalf("expected single custom NIC net0 (not eth0), got %+v", singleNICs)
	}
	if _, err := CompileWithContext(context.Background(), CompileInput{
		Prompt:        "move vm-custom-single eth1 to subnet-db",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, Config{}); err == nil || !strings.Contains(err.Error(), "eth1") {
		t.Fatalf("expected unmatched eth1 on single-NIC net0 workload to fail, got err=%v", err)
	}
}

func TestGeminiAndDeterministicNICSameNameAsSubnetParity(t *testing.T) {
	tctx := &TenantContext{
		TenantID: "prod-core",
		VPCs:     []VPCContext{{ID: "vpc-prod", Name: "vpc-prod", CIDRBlock: "10.20.0.0/16"}},
		Subnets: []SubnetContext{
			{ID: "subnet-app", VPCID: "vpc-prod", Name: "subnet-app", CIDRBlock: "10.20.1.0/24", GatewayIP: "10.20.1.1"},
			{ID: "subnet-db", VPCID: "vpc-prod", Name: "subnet-db", CIDRBlock: "10.20.2.0/24", GatewayIP: "10.20.2.1"},
		},
		Workloads: []WorkloadContext{
			{
				ID:   "vm-multi",
				Name: "vm-multi",
				Kind: "WORKLOAD_KIND_VM",
				NICs: []NICContext{
					{NICName: "eth0", SubnetID: "subnet-app", IPAddress: "10.20.1.10"},
					{NICName: "subnet-db", SubnetID: "subnet-app", IPAddress: "10.20.1.11"},
				},
			},
		},
	}

	for _, ambiguousPrompt := range []string{
		"move vm-multi to subnet-db",
		"move vm-multi to subnet subnet-db",
		"vm-multi를 subnet-db로 이동",
	} {
		t.Run("gemini_ambiguous_"+ambiguousPrompt, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"candidates":[{"content":{"parts":[{"text":"{\"decision_summary\":\"move subnet-db\",\"reasoning_tags\":[],\"operations\":[{\"action\":\"OPERATION_ACTION_UPDATE\",\"kind\":\"RESOURCE_KIND_VIRTUAL_MACHINE\",\"target_name\":\"vm-multi\",\"partial_nic_rewire\":true,\"spec\":{\"nics\":[{\"nic_name\":\"subnet-db\",\"subnet_id\":\"subnet-db\",\"ip_address\":\"10.20.2.15\"}]}}]}"}]}}]}`)
			}))
			defer srv.Close()

			cfg := Config{
				APIKey:                 "test-key",
				BaseURL:                srv.URL,
				AllowLocalTestEndpoint: true,
				Timeout:                time.Second,
			}
			input := CompileInput{
				Prompt:        ambiguousPrompt,
				TenantID:      "prod-core",
				TenantContext: tctx,
			}
			if _, err := compileWithGemini(context.Background(), input, cfg); err == nil || !strings.Contains(err.Error(), "ambiguous subnet rewire") {
				t.Fatalf("compileWithGemini must reject destination subnet-db interpreted as nic on %q, got err=%v", ambiguousPrompt, err)
			}
			if tx, err := CompileWithContext(context.Background(), input, cfg); err == nil || !strings.Contains(err.Error(), "ambiguous subnet rewire") {
				t.Fatalf("CompileWithContext fallback must match gemini rejection on %q, got tx=%+v err=%v", ambiguousPrompt, tx, err)
			}
		})
	}

	for _, tc := range []struct {
		name       string
		prompt     string
		wantSubnet string
	}{
		{
			name:       "explicit_nic_keyword_same_as_subnet",
			prompt:     "move vm-multi nic subnet-db to subnet-db",
			wantSubnet: "subnet-db",
		},
		{
			name:       "explicit_nic_token_moving_to_other_subnet",
			prompt:     "move vm-multi subnet-db to subnet-app",
			wantSubnet: "subnet-app",
		},
	} {
		t.Run("gemini_explicit_"+tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"modelVersion":"gemini-3.5-flash-lite","candidates":[{"content":{"parts":[{"text":"{\"decision_summary\":\"move nic subnet-db\",\"reasoning_tags\":[\"rewire\"],\"operations\":[{\"action\":\"OPERATION_ACTION_UPDATE\",\"kind\":\"RESOURCE_KIND_VIRTUAL_MACHINE\",\"target_name\":\"vm-multi\",\"partial_nic_rewire\":true,\"patch_update\":true,\"spec\":{\"nics\":[{\"nic_name\":\"subnet-db\",\"subnet_id\":\"`+tc.wantSubnet+`\",\"ip_address\":\"10.20.2.18\"}]}}]}"}]}}]}`)
			}))
			defer srv.Close()

			input := CompileInput{
				Prompt:        tc.prompt,
				TenantID:      "prod-core",
				TenantContext: tctx,
			}
			gemTx, err := CompileWithContext(context.Background(), input, Config{
				APIKey:                 "test-key",
				BaseURL:                srv.URL,
				AllowLocalTestEndpoint: true,
				Timeout:                time.Second,
			})
			if err != nil {
				t.Fatalf("gemini explicit %q failed: %v", tc.prompt, err)
			}
			detTx, err := CompileWithContext(context.Background(), input, Config{})
			if err != nil {
				t.Fatalf("deterministic explicit %q failed: %v", tc.prompt, err)
			}
			for label, tx := range map[string]TransactionRequest{"gemini": gemTx, "deterministic": detTx} {
				nics, _ := tx.Operations[0].Spec["nics"].([]map[string]any)
				if len(nics) != 1 || nics[0]["nic_name"] != "subnet-db" || nics[0]["subnet_id"] != tc.wantSubnet {
					t.Fatalf("%s mismatch for %q: %+v", label, tc.prompt, tx.Operations[0].Spec)
				}
			}
		})
	}
}

func TestGeminiRejectsSharedPrefixWrongWorkloadNIC(t *testing.T) {
	tctx := &TenantContext{
		TenantID: "prod-core",
		VPCs: []VPCContext{
			{ID: "vpc-main", Name: "vpc-main", CIDRBlock: "10.20.0.0/16"},
		},
		Subnets: []SubnetContext{
			{ID: "subnet-app", Name: "subnet-app", VPCID: "vpc-main", CIDRBlock: "10.20.1.0/24", VLANID: 101},
			{ID: "subnet-db", Name: "subnet-db", VPCID: "vpc-main", CIDRBlock: "10.20.2.0/24", VLANID: 102},
		},
		Workloads: []WorkloadContext{
			{
				ID:       "vm-app",
				Name:     "vm-app",
				Kind:     KindVirtualMachine,
				SubnetID: "subnet-app",
				NICs: []NICContext{
					{NICName: "eth0", SubnetID: "subnet-app", IPAddress: "10.20.1.10"},
					{NICName: "eth1", SubnetID: "subnet-app", IPAddress: "10.20.1.11"},
				},
			},
			{
				ID:       "vm-app-canary",
				Name:     "vm-app-canary",
				Kind:     KindVirtualMachine,
				SubnetID: "subnet-app",
				NICs: []NICContext{
					{NICName: "eth0", SubnetID: "subnet-app", IPAddress: "10.20.1.20"},
					{NICName: "eth1", SubnetID: "subnet-app", IPAddress: "10.20.1.21"},
				},
			},
		},
	}

	newMockGemini := func(payloadJSON string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			env := map[string]any{
				"modelVersion": "gemini-2.5-flash",
				"candidates": []map[string]any{
					{
						"content": map[string]any{
							"parts": []map[string]any{{"text": payloadJSON}},
						},
					},
				},
			}
			_ = json.NewEncoder(w).Encode(env)
		}))
	}

	srvA := newMockGemini(`{"decision_summary":"wrong workload","reasoning_tags":["rewire"],"operations":[{"action":"OPERATION_ACTION_UPDATE","kind":"RESOURCE_KIND_VIRTUAL_MACHINE","target_name":"vm-app","partial_nic_rewire":true,"patch_update":true,"spec":{"nics":[{"nic_name":"eth1","subnet_id":"subnet-db"}]}}]}`)
	defer srvA.Close()
	inputA := CompileInput{
		Prompt:        "move vm-app-canary eth1 to subnet-db",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}
	cfgA := Config{
		APIKey:                 "test-key",
		BaseURL:                srvA.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	}
	if tx, err := compileWithGemini(context.Background(), inputA, cfgA); err == nil {
		t.Fatalf("expected compileWithGemini to reject wrong shared-prefix workload vm-app, got %+v", tx)
	}
	fallbackTxA, err := CompileWithContext(context.Background(), inputA, cfgA)
	if err != nil {
		t.Fatalf("expected deterministic fallback for case A, got %v", err)
	}
	if fallbackTxA.EngineSource != EngineSourceDeterministicFallback {
		t.Fatalf("expected deterministic fallback engine source, got %s", fallbackTxA.EngineSource)
	}
	if len(fallbackTxA.Operations) != 1 || fallbackTxA.Operations[0].TargetName != "vm-app-canary" {
		t.Fatalf("expected fallback operation targeting only vm-app-canary, got %+v", fallbackTxA.Operations)
	}
	nicsA, _ := fallbackTxA.Operations[0].Spec["nics"].([]map[string]any)
	if len(nicsA) != 1 || nicsA[0]["nic_name"] != "eth1" || nicsA[0]["subnet_id"] != "subnet-db" {
		t.Fatalf("unexpected fallback NICs for case A: %+v", fallbackTxA.Operations[0].Spec)
	}

	srvB := newMockGemini(`{"decision_summary":"leak eth1 onto vm-app","reasoning_tags":["rewire"],"operations":[{"action":"OPERATION_ACTION_UPDATE","kind":"RESOURCE_KIND_VIRTUAL_MACHINE","target_name":"vm-app","partial_nic_rewire":true,"patch_update":true,"spec":{"nics":[{"nic_name":"eth1","subnet_id":"subnet-db"}]}},{"action":"OPERATION_ACTION_UPDATE","kind":"RESOURCE_KIND_VIRTUAL_MACHINE","target_name":"vm-app-canary","partial_nic_rewire":true,"patch_update":true,"spec":{"nics":[{"nic_name":"eth1","subnet_id":"subnet-db"}]}}]}`)
	defer srvB.Close()
	inputB := CompileInput{
		Prompt:        "rewire vm-app to subnet-db and rewire vm-app-canary eth1 to subnet-db",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}
	cfgB := Config{
		APIKey:                 "test-key",
		BaseURL:                srvB.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	}
	if tx, err := compileWithGemini(context.Background(), inputB, cfgB); err == nil {
		t.Fatalf("expected compileWithGemini rejection when vm-app omitted nic, got %+v", tx)
	}
	if tx, err := CompileWithContext(context.Background(), inputB, cfgB); err == nil {
		t.Fatalf("expected CompileWithContext error when vm-app omitted nic instead of synthesizing eth1, got %+v", tx)
	}

	srvCSwapped := newMockGemini(`{"decision_summary":"swapped nics","reasoning_tags":["rewire"],"operations":[{"action":"OPERATION_ACTION_UPDATE","kind":"RESOURCE_KIND_VIRTUAL_MACHINE","target_name":"vm-app","partial_nic_rewire":true,"patch_update":true,"spec":{"nics":[{"nic_name":"eth1","subnet_id":"subnet-db"}]}},{"action":"OPERATION_ACTION_UPDATE","kind":"RESOURCE_KIND_VIRTUAL_MACHINE","target_name":"vm-app-canary","partial_nic_rewire":true,"patch_update":true,"spec":{"nics":[{"nic_name":"eth0","subnet_id":"subnet-db"}]}}]}`)
	defer srvCSwapped.Close()
	inputC := CompileInput{
		Prompt:        "rewire vm-app eth0 to subnet-db and rewire vm-app-canary eth1 to subnet-db",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}
	cfgCSwapped := Config{
		APIKey:                 "test-key",
		BaseURL:                srvCSwapped.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	}
	if tx, err := compileWithGemini(context.Background(), inputC, cfgCSwapped); err == nil {
		t.Fatalf("expected compileWithGemini rejection for swapped NICs across shared-prefix workloads, got %+v", tx)
	}

	srvCMatch := newMockGemini(`{"decision_summary":"matched nics","reasoning_tags":["rewire"],"operations":[{"action":"OPERATION_ACTION_UPDATE","kind":"RESOURCE_KIND_VIRTUAL_MACHINE","target_name":"vm-app","partial_nic_rewire":true,"patch_update":true,"spec":{"nics":[{"nic_name":"eth0","subnet_id":"subnet-db"}]}},{"action":"OPERATION_ACTION_UPDATE","kind":"RESOURCE_KIND_VIRTUAL_MACHINE","target_name":"vm-app-canary","partial_nic_rewire":true,"patch_update":true,"spec":{"nics":[{"nic_name":"eth1","subnet_id":"subnet-db"}]}}]}`)
	defer srvCMatch.Close()
	cfgCMatch := Config{
		APIKey:                 "test-key",
		BaseURL:                srvCMatch.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	}
	matchedTx, err := compileWithGemini(context.Background(), inputC, cfgCMatch)
	if err != nil {
		t.Fatalf("expected compileWithGemini acceptance for matching disjoint NICs, got %v", err)
	}
	if matchedTx.EngineSource != EngineSourceGemini || len(matchedTx.Operations) != 2 {
		t.Fatalf("unexpected gemini matched result: %+v", matchedTx)
	}
}

func TestGeminiRejectsReferenceMentionWrongWorkloadNIC(t *testing.T) {
	tctx := &TenantContext{
		TenantID: "prod-core",
		VPCs: []VPCContext{
			{ID: "vpc-main", Name: "vpc-main", CIDRBlock: "10.20.0.0/16"},
		},
		Subnets: []SubnetContext{
			{ID: "subnet-app", Name: "subnet-app", VPCID: "vpc-main", CIDRBlock: "10.20.1.0/24", VLANID: 101},
			{ID: "subnet-db", Name: "subnet-db", VPCID: "vpc-main", CIDRBlock: "10.20.2.0/24", VLANID: 102},
		},
		Workloads: []WorkloadContext{
			{
				ID:       "vm-app",
				Name:     "vm-app",
				Kind:     KindVirtualMachine,
				SubnetID: "subnet-app",
				NICs: []NICContext{
					{NICName: "eth0", SubnetID: "subnet-app", IPAddress: "10.20.1.10"},
					{NICName: "eth1", SubnetID: "subnet-app", IPAddress: "10.20.1.11"},
				},
			},
			{
				ID:       "vm-app-canary",
				Name:     "vm-app-canary",
				Kind:     KindVirtualMachine,
				SubnetID: "subnet-app",
				NICs: []NICContext{
					{NICName: "eth0", SubnetID: "subnet-app", IPAddress: "10.20.1.20"},
					{NICName: "eth1", SubnetID: "subnet-app", IPAddress: "10.20.1.21"},
				},
			},
		},
	}

	newMockGemini := func(payloadJSON string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			env := map[string]any{
				"modelVersion": "gemini-2.5-flash",
				"candidates": []map[string]any{
					{
						"content": map[string]any{
							"parts": []map[string]any{{"text": payloadJSON}},
						},
					},
				},
			}
			_ = json.NewEncoder(w).Encode(env)
		}))
	}

	prompts := []string{
		"Move vm-app to subnet-db. Move vm-app-canary eth1 to the same subnet as vm-app.",
		"vm-app을 subnet-db로 이동하고 vm-app-canary eth1을 vm-app과 같은 subnet-db로 이동",
	}
	payloads := []string{
		`{"decision_summary":"leak both eth1","reasoning_tags":["rewire"],"operations":[{"action":"OPERATION_ACTION_UPDATE","kind":"RESOURCE_KIND_VIRTUAL_MACHINE","target_name":"vm-app","partial_nic_rewire":true,"patch_update":true,"spec":{"nics":[{"nic_name":"eth1","subnet_id":"subnet-db"}]}},{"action":"OPERATION_ACTION_UPDATE","kind":"RESOURCE_KIND_VIRTUAL_MACHINE","target_name":"vm-app-canary","partial_nic_rewire":true,"patch_update":true,"spec":{"nics":[{"nic_name":"eth1","subnet_id":"subnet-db"}]}}]}`,
		`{"decision_summary":"leak vm-app eth1 only","reasoning_tags":["rewire"],"operations":[{"action":"OPERATION_ACTION_UPDATE","kind":"RESOURCE_KIND_VIRTUAL_MACHINE","target_name":"vm-app","partial_nic_rewire":true,"patch_update":true,"spec":{"nics":[{"nic_name":"eth1","subnet_id":"subnet-db"}]}}]}`,
	}

	for _, prompt := range prompts {
		for _, payload := range payloads {
			srv := newMockGemini(payload)
			cfg := Config{
				APIKey:                 "test-key",
				BaseURL:                srv.URL,
				AllowLocalTestEndpoint: true,
				Timeout:                time.Second,
			}
			if tx, err := compileWithGemini(context.Background(), CompileInput{
				Prompt:        prompt,
				TenantID:      "prod-core",
				TenantContext: tctx,
			}, cfg); err == nil {
				srv.Close()
				t.Fatalf("expected compileWithGemini rejection for %q with payload %s, got %+v", prompt, payload, tx)
			}
			srv.Close()
		}
	}
}

func TestGeminiRejectsSingleNICReferenceWorkloadUpdate(t *testing.T) {
	tctx := &TenantContext{
		TenantID: "prod-core",
		VPCs: []VPCContext{
			{ID: "vpc-main", Name: "vpc-main", CIDRBlock: "10.20.0.0/16"},
		},
		Subnets: []SubnetContext{
			{ID: "sub-src", Name: "sub-src", VPCID: "vpc-main", CIDRBlock: "10.20.1.0/24", VLANID: 101},
			{ID: "sub-dest", Name: "sub-dest", VPCID: "vpc-main", CIDRBlock: "10.20.2.0/24", VLANID: 102},
		},
		Workloads: []WorkloadContext{
			{
				ID:       "vm-ref",
				Name:     "vm-ref",
				Kind:     KindVirtualMachine,
				SubnetID: "sub-dest",
				NICs: []NICContext{
					{NICName: "eth0", SubnetID: "sub-dest", IPAddress: "10.20.2.10"},
				},
			},
			{
				ID:       "vm-app",
				Name:     "vm-app",
				Kind:     KindVirtualMachine,
				SubnetID: "sub-src",
				NICs: []NICContext{
					{NICName: "eth0", SubnetID: "sub-src", IPAddress: "10.20.1.20"},
					{NICName: "eth1", SubnetID: "sub-src", IPAddress: "10.20.1.21"},
				},
			},
		},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		env := map[string]any{
			"modelVersion": "gemini-2.5-flash",
			"candidates": []map[string]any{
				{
					"content": map[string]any{
						"parts": []map[string]any{
							{"text": `{"decision_summary":"wrong single-nic ref","reasoning_tags":["rewire"],"operations":[{"action":"OPERATION_ACTION_UPDATE","kind":"RESOURCE_KIND_VIRTUAL_MACHINE","target_name":"vm-ref","partial_nic_rewire":true,"patch_update":true,"spec":{"nics":[{"nic_name":"eth0","subnet_id":"sub-dest"}]}}]}`},
						},
					},
				},
			},
		}
		_ = json.NewEncoder(w).Encode(env)
	}))
	defer srv.Close()

	cfg := Config{
		APIKey:                 "test-key",
		BaseURL:                srv.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	}

	for _, prompt := range []string{
		"Move vm-app eth1 to the same subnet as vm-ref",
		"Like vm-ref, move vm-app eth1 to subnet sub-dest",
		"vm-ref를 참고해서 vm-app eth1을 sub-dest로 이동",
	} {
		input := CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}
		if tx, err := compileWithGemini(context.Background(), input, cfg); err == nil {
			t.Fatalf("expected compileWithGemini rejection of single-NIC reference vm-ref for %q, got %+v", prompt, tx)
		}
		fallbackTx, err := CompileWithContext(context.Background(), input, cfg)
		if err != nil {
			t.Fatalf("expected deterministic fallback success for %q, got %v", prompt, err)
		}
		if fallbackTx.EngineSource != EngineSourceDeterministicFallback {
			t.Fatalf("expected deterministic fallback source for %q, got %s", prompt, fallbackTx.EngineSource)
		}
		if len(fallbackTx.Operations) != 1 || fallbackTx.Operations[0].TargetName != "vm-app" {
			t.Fatalf("expected fallback target vm-app for %q, got %+v", prompt, fallbackTx.Operations)
		}
		nics, _ := fallbackTx.Operations[0].Spec["nics"].([]map[string]any)
		if len(nics) != 1 || nics[0]["nic_name"] != "eth1" || nics[0]["subnet_id"] != "sub-dest" {
			t.Fatalf("expected fallback eth1->sub-dest for %q, got %+v", prompt, nics)
		}
	}
}

func TestGeminiRejectsUnconfirmedReferenceVMDeleteCandidate(t *testing.T) {
	tctx := &TenantContext{
		TenantID: "prod-core",
		VPCs: []VPCContext{
			{ID: "vpc-main", Name: "vpc-main", CIDRBlock: "10.20.0.0/16"},
		},
		Subnets: []SubnetContext{
			{ID: "sub-src", Name: "sub-src", VPCID: "vpc-main", CIDRBlock: "10.20.1.0/24", VLANID: 101},
			{ID: "sub-dest", Name: "sub-dest", VPCID: "vpc-main", CIDRBlock: "10.20.2.0/24", VLANID: 102},
		},
		Workloads: []WorkloadContext{
			{
				ID:       "vm-release-ref",
				Name:     "vm-release-ref",
				Kind:     KindVirtualMachine,
				SubnetID: "sub-dest",
				NICs: []NICContext{
					{NICName: "eth0", SubnetID: "sub-dest", IPAddress: "10.20.2.10"},
				},
			},
			{
				ID:       "vm-ref",
				Name:     "vm-ref",
				Kind:     KindVirtualMachine,
				SubnetID: "sub-dest",
				NICs: []NICContext{
					{NICName: "eth0", SubnetID: "sub-dest", IPAddress: "10.20.2.11"},
				},
			},
			{
				ID:       "vm-app",
				Name:     "vm-app",
				Kind:     KindVirtualMachine,
				SubnetID: "sub-src",
				NICs: []NICContext{
					{NICName: "eth0", SubnetID: "sub-src", IPAddress: "10.20.1.20"},
					{NICName: "eth1", SubnetID: "sub-src", IPAddress: "10.20.1.21"},
				},
			},
		},
	}

	newMockDeleteServer := func(deleteTarget string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			env := map[string]any{
				"modelVersion": "gemini-2.5-flash",
				"candidates": []map[string]any{
					{
						"content": map[string]any{
							"parts": []map[string]any{
								{"text": `{"decision_summary":"wrong reference delete","reasoning_tags":["delete"],"operations":[{"action":"OPERATION_ACTION_DELETE","kind":"RESOURCE_KIND_VIRTUAL_MACHINE","target_name":"` + deleteTarget + `","spec":{}}]}`},
							},
						},
					},
				},
			}
			_ = json.NewEncoder(w).Encode(env)
		}))
	}

	for _, tc := range []struct {
		prompt       string
		deleteTarget string
	}{
		{
			prompt:       "Using vm-release-ref as reference, move vm-app eth1 to subnet sub-dest",
			deleteTarget: "vm-release-ref",
		},
		{
			prompt:       "Move vm-app eth1 to the same subnet as vm-ref",
			deleteTarget: "vm-ref",
		},
	} {
		srv := newMockDeleteServer(tc.deleteTarget)
		cfg := Config{
			APIKey:                 "test-key",
			BaseURL:                srv.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                time.Second,
		}
		input := CompileInput{
			Prompt:        tc.prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}
		if tx, err := compileWithGemini(context.Background(), input, cfg); err == nil {
			srv.Close()
			t.Fatalf("expected compileWithGemini rejection of unconfirmed DELETE %s for %q, got %+v", tc.deleteTarget, tc.prompt, tx)
		}
		tx, err := CompileWithContext(context.Background(), input, cfg)
		srv.Close()
		if err != nil {
			t.Fatalf("expected deterministic fallback success for %q, got %v", tc.prompt, err)
		}
		if tx.EngineSource != EngineSourceDeterministicFallback || strings.TrimSpace(tx.FallbackReason) == "" {
			t.Fatalf("expected deterministic fallback with reason for %q, got source=%q reason=%q", tc.prompt, tx.EngineSource, tx.FallbackReason)
		}
		if len(tx.Operations) != 1 || tx.Operations[0].Action != ActionUpdate || tx.Operations[0].TargetName != "vm-app" {
			t.Fatalf("expected single UPDATE on vm-app for %q, got %+v", tc.prompt, tx.Operations)
		}
		nics, _ := tx.Operations[0].Spec["nics"].([]map[string]any)
		if len(nics) != 1 || nics[0]["nic_name"] != "eth1" || nics[0]["subnet_id"] != "sub-dest" {
			t.Fatalf("expected fallback eth1->sub-dest for %q, got %+v", tc.prompt, nics)
		}
	}

	refOnlySrv := newMockDeleteServer("vm-release-ref")
	defer refOnlySrv.Close()
	if tx, err := CompileWithContext(context.Background(), CompileInput{
		Prompt:        "Update like vm-release-ref",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, Config{
		APIKey:                 "test-key",
		BaseURL:                refOnlySrv.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	}); err == nil {
		t.Fatalf("expected fail-closed error for reference-only prompt even with mock Gemini DELETE candidate, got %+v", tx)
	}
}

func TestGeminiRejectsWrongKindSameNameDeleteAndFallsBackSafely(t *testing.T) {
	tctx := &TenantContext{
		TenantID: "prod-core",
		VPCs: []VPCContext{
			{ID: "vpc-main", Name: "vpc-main", CIDRBlock: "10.20.0.0/16"},
		},
		Subnets: []SubnetContext{
			{ID: "edge-01", Name: "edge-01", VPCID: "vpc-main", CIDRBlock: "10.20.1.0/24", VLANID: 101},
		},
		Workloads: []WorkloadContext{
			{
				ID:       "edge-01",
				Name:     "edge-01",
				Kind:     KindVirtualMachine,
				SubnetID: "edge-01",
			},
		},
	}

	wrongVMSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		env := map[string]any{
			"modelVersion": "gemini-2.5-flash",
			"candidates": []map[string]any{
				{
					"content": map[string]any{
						"parts": []map[string]any{
							{"text": `{"decision_summary":"delete edge-01 vm","reasoning_tags":["delete"],"operations":[{"action":"OPERATION_ACTION_DELETE","kind":"RESOURCE_KIND_VIRTUAL_MACHINE","target_name":"edge-01","spec":{}}]}`},
						},
					},
				},
			},
		}
		_ = json.NewEncoder(w).Encode(env)
	}))
	defer wrongVMSrv.Close()

	cfg := Config{
		APIKey:                 "test-key",
		BaseURL:                wrongVMSrv.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	}

	for _, prompt := range []string{"Delete subnet edge-01", "edge-01 서브넷 삭제"} {
		input := CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}
		if tx, err := compileWithGemini(context.Background(), input, cfg); err == nil {
			t.Fatalf("%q: expected compileWithGemini to reject wrong-kind DELETE VM edge-01, got %+v", prompt, tx)
		}
		tx, err := CompileWithContext(context.Background(), input, cfg)
		if err != nil {
			t.Fatalf("%q: expected safe deterministic fallback after rejecting Gemini candidate, got %v", prompt, err)
		}
		if tx.EngineSource != EngineSourceDeterministicFallback || strings.TrimSpace(tx.FallbackReason) == "" {
			t.Fatalf("%q: expected deterministic fallback with reason, got source=%q reason=%q", prompt, tx.EngineSource, tx.FallbackReason)
		}
		if len(tx.Operations) != 1 || tx.Operations[0].Action != ActionDelete ||
			tx.Operations[0].Kind != KindSubnet || tx.Operations[0].TargetName != "edge-01" {
			t.Fatalf("%q: expected DELETE KindSubnet edge-01 fallback, got %+v", prompt, tx.Operations)
		}
	}

	if tx, err := CompileWithContext(context.Background(), CompileInput{
		Prompt:        "Delete edge-01",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, cfg); err == nil {
		t.Fatalf("expected ambiguous unqualified prompt to fail closed even with mock Gemini candidate, got %+v", tx)
	}
}
