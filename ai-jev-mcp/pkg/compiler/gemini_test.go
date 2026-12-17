package compiler

import (
	"context"
	"encoding/json"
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

func TestGeminiRejectsSameNameVolumeUpdateAndNegatedDeleteAndFallsBackSafely(t *testing.T) {
	tctx := &TenantContext{
		TenantID: "prod-core",
		VPCs: []VPCContext{
			{ID: "vpc-main", Name: "vpc-main", CIDRBlock: "10.20.0.0/16"},
		},
		Subnets: []SubnetContext{
			{ID: "sub-app", Name: "sub-app", VPCID: "vpc-main", CIDRBlock: "10.20.1.0/24", VLANID: 101},
		},
		Volumes: []VolumeContext{
			{ID: "app-01", Name: "app-01", PoolName: "ceph-nvme", SizeGiB: 20},
		},
		Workloads: []WorkloadContext{
			{
				ID:        "app-01",
				Name:      "app-01",
				Kind:      KindVirtualMachine,
				VCPU:      4,
				MemoryMiB: 8192,
				SubnetID:  "sub-app",
			},
			{
				ID:        "db-01",
				Name:      "db-01",
				Kind:      KindVirtualMachine,
				VCPU:      4,
				MemoryMiB: 8192,
				SubnetID:  "sub-app",
			},
		},
	}

	cases := []struct {
		name       string
		prompt     string
		opsPayload []map[string]any
		wantAction string
		wantKind   string
		wantTarget string
		wantVCPU   int
	}{
		{
			name:   "english_vm_vcpu_update_rejects_same_name_volume",
			prompt: "Update VM app-01 to 8 vcpu",
			opsPayload: []map[string]any{
				{
					"action":      "OPERATION_ACTION_UPDATE",
					"kind":        "RESOURCE_KIND_VOLUME",
					"target_name": "app-01",
					"spec":        map[string]any{"size_gib": 100},
				},
			},
			wantAction: ActionUpdate,
			wantKind:   KindVirtualMachine,
			wantTarget: "app-01",
			wantVCPU:   8,
		},
		{
			name:   "korean_vm_vcpu_update_rejects_same_name_volume",
			prompt: "VM app-01을 8 vcpu로 변경해줘",
			opsPayload: []map[string]any{
				{
					"action":      "OPERATION_ACTION_UPDATE",
					"kind":        "RESOURCE_KIND_VOLUME",
					"target_name": "app-01",
					"spec":        map[string]any{"size_gib": 100},
				},
			},
			wantAction: ActionUpdate,
			wantKind:   KindVirtualMachine,
			wantTarget: "app-01",
			wantVCPU:   8,
		},
		{
			name:   "vm_vcpu_update_rejects_unrequested_subnet_update",
			prompt: "Update VM app-01 to 8 vcpu",
			opsPayload: []map[string]any{
				{
					"action":      "OPERATION_ACTION_UPDATE",
					"kind":        "RESOURCE_KIND_SUBNET",
					"target_name": "sub-app",
					"spec":        map[string]any{"vlan_id": 200},
				},
			},
			wantAction: ActionUpdate,
			wantKind:   KindVirtualMachine,
			wantTarget: "app-01",
			wantVCPU:   8,
		},
		{
			name:   "negated_delete_with_adverb_rejected_and_falls_back_to_app_01_only",
			prompt: "Do not ever delete vm db-01; delete vm app-01",
			opsPayload: []map[string]any{
				{
					"action":      "OPERATION_ACTION_DELETE",
					"kind":        "RESOURCE_KIND_VIRTUAL_MACHINE",
					"target_name": "db-01",
					"spec":        map[string]any{},
				},
				{
					"action":      "OPERATION_ACTION_DELETE",
					"kind":        "RESOURCE_KIND_VIRTUAL_MACHINE",
					"target_name": "app-01",
					"spec":        map[string]any{},
				},
			},
			wantAction: ActionDelete,
			wantKind:   KindVirtualMachine,
			wantTarget: "app-01",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			decisionBytes, _ := json.Marshal(map[string]any{
				"decision_summary": "invalid wrong candidate",
				"reasoning_tags":   []string{"test"},
				"operations":       tc.opsPayload,
			})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
				Prompt:        tc.prompt,
				TenantID:      "prod-core",
				TenantContext: tctx,
			}, Config{
				APIKey:                 "test-key",
				Model:                  DefaultGeminiModel,
				BaseURL:                srv.URL,
				AllowLocalTestEndpoint: true,
				Timeout:                2 * time.Second,
			})
			if err != nil {
				t.Fatalf("CompileWithContext unexpected error: %v", err)
			}
			if tx.EngineSource != EngineSourceDeterministicFallback {
				t.Fatalf("expected deterministic fallback after schema guard rejection, got source=%s ops=%+v", tx.EngineSource, tx.Operations)
			}
			if len(tx.Operations) != 1 ||
				tx.Operations[0].Action != tc.wantAction ||
				tx.Operations[0].Kind != tc.wantKind ||
				tx.Operations[0].TargetName != tc.wantTarget {
				t.Fatalf("expected single %s %s %s, got %+v", tc.wantAction, tc.wantKind, tc.wantTarget, tx.Operations)
			}
			if tc.wantVCPU > 0 && tx.Operations[0].Spec["vcpu"] != tc.wantVCPU {
				t.Fatalf("expected vcpu=%d, got %+v", tc.wantVCPU, tx.Operations[0].Spec)
			}
		})
	}
}

func TestGeminiRejectsProhibitionListDeleteCandidatesWithNoDraft(t *testing.T) {
	tctx := &TenantContext{
		TenantID: "prod-core",
		VPCs: []VPCContext{
			{ID: "vpc-main", Name: "vpc-main", CIDRBlock: "10.20.0.0/16"},
		},
		Subnets: []SubnetContext{
			{ID: "sub-app", Name: "sub-app", VPCID: "vpc-main", CIDRBlock: "10.20.1.0/24", VLANID: 101},
		},
		Workloads: []WorkloadContext{
			{ID: "db-01", Name: "db-01", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 8192, SubnetID: "sub-app"},
			{ID: "db-02", Name: "db-02", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 8192, SubnetID: "sub-app"},
			{ID: "db-03", Name: "db-03", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 8192, SubnetID: "sub-app"},
			{ID: "app-01", Name: "app-01", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 8192, SubnetID: "sub-app"},
		},
	}

	prohibitionPrompts := []string{
		"Do not delete vm db-01, remove vm db-02, or destroy vm app-01",
		"Do not delete vm db-01, delete vm db-02, or delete vm app-01",
	}
	candidatePayloads := [][]map[string]any{
		{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "db-02", "spec": map[string]any{}},
		},
		{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "app-01", "spec": map[string]any{}},
		},
		{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "db-02", "spec": map[string]any{}},
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "app-01", "spec": map[string]any{}},
		},
		{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "db-01", "spec": map[string]any{}},
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "db-02", "spec": map[string]any{}},
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "app-01", "spec": map[string]any{}},
		},
	}

	newMockGemini := func(ops []map[string]any) *httptest.Server {
		decisionBytes, _ := json.Marshal(map[string]any{
			"decision_summary": "prohibited candidate",
			"reasoning_tags":   []string{"test"},
			"operations":       ops,
		})
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	}

	for _, prompt := range prohibitionPrompts {
		for _, payload := range candidatePayloads {
			srv := newMockGemini(payload)
			tx, err := CompileWithContext(context.Background(), CompileInput{
				Prompt:        prompt,
				TenantID:      "prod-core",
				TenantContext: tctx,
			}, Config{
				APIKey:                 "test-key",
				Model:                  DefaultGeminiModel,
				BaseURL:                srv.URL,
				AllowLocalTestEndpoint: true,
				Timeout:                2 * time.Second,
			})
			srv.Close()
			if err == nil || len(tx.Operations) != 0 {
				t.Fatalf("%q: expected fail-closed rejection with no draft operations, got source=%s ops=%+v err=%v", prompt, tx.EngineSource, tx.Operations, err)
			}
		}
	}

	mixedSrv := newMockGemini([]map[string]any{
		{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "db-02", "spec": map[string]any{}},
		{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "app-01", "spec": map[string]any{}},
	})
	defer mixedSrv.Close()

	txMix, err := CompileWithContext(context.Background(), CompileInput{
		Prompt:        "Do not delete vm db-01, remove vm db-02, or destroy vm db-03; delete vm app-01",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, Config{
		APIKey:                 "test-key",
		Model:                  DefaultGeminiModel,
		BaseURL:                mixedSrv.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                2 * time.Second,
	})
	if err != nil {
		t.Fatalf("mixed prompt unexpected error: %v", err)
	}
	if txMix.EngineSource != EngineSourceDeterministicFallback {
		t.Fatalf("expected deterministic fallback on rejected prohibition tail candidate, got %s", txMix.EngineSource)
	}
	if len(txMix.Operations) != 1 || txMix.Operations[0].Action != ActionDelete ||
		txMix.Operations[0].Kind != KindVirtualMachine || txMix.Operations[0].TargetName != "app-01" {
		t.Fatalf("expected ONLY DELETE VIRTUAL_MACHINE app-01, got %+v", txMix.Operations)
	}
}

func TestGeminiRejectsMultilineProhibitionListDeleteCandidatesWithNoDraft(t *testing.T) {
	tctx := &TenantContext{
		TenantID: "prod-core",
		VPCs: []VPCContext{
			{ID: "vpc-main", Name: "vpc-main", CIDRBlock: "10.20.0.0/16"},
		},
		Subnets: []SubnetContext{
			{ID: "sub-app", Name: "sub-app", VPCID: "vpc-main", CIDRBlock: "10.20.1.0/24", VLANID: 101},
		},
		Workloads: []WorkloadContext{
			{ID: "db-01", Name: "db-01", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 8192, SubnetID: "sub-app"},
			{ID: "db-02", Name: "db-02", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 8192, SubnetID: "sub-app"},
			{ID: "db-03", Name: "db-03", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 8192, SubnetID: "sub-app"},
			{ID: "app-01", Name: "app-01", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 8192, SubnetID: "sub-app"},
		},
	}

	multilinePrompts := []string{
		"Do not delete vm db-01,\nremove vm db-02,\nor destroy vm app-01",
		"Do not delete vm db-01\nremove vm db-02\nor destroy vm app-01",
		"Do not\ndelete vm db-01,\nremove vm db-02,\nor destroy vm app-01",
		"Never delete:\n- vm db-01\n- vm db-02\n- vm app-01",
		"Deleting vm db-01,\nremoving vm db-02,\nor destroying vm app-01\nis prohibited",
		"VM db-01 삭제,\nVM db-02 제거,\nVM app-01 폐기 금지",
		"VM db-01 삭제,\nVM db-02 제거\n하지 마",
		"다음 작업 금지:\n- vm db-01 삭제\n- vm db-02 제거\n- vm app-01 폐기",
		"Do not delete:\n- delete vm db-01.\n- remove vm db-02.\n- destroy vm app-01.",
		"Never delete the following VMs.\n- delete vm db-01.\n- remove vm db-02.\n- destroy vm app-01.",
		"다음 작업 금지:\n- vm db-01 삭제.\n- vm db-02 제거.\n- vm app-01 폐기.",
		"- Deleting vm db-01.\n- Removing vm db-02.\n- Destroying vm app-01.\nis prohibited.",
		"Do not delete (delete vm db-01; remove vm db-02; destroy vm app-01)",
		"금지 (vm db-01 삭제; vm db-02 제거; vm app-01 폐기)",
	}

	candidatePayloads := [][]map[string]any{
		{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "db-02", "spec": map[string]any{}},
		},
		{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "app-01", "spec": map[string]any{}},
		},
		{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "db-02", "spec": map[string]any{}},
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "app-01", "spec": map[string]any{}},
		},
		{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "db-01", "spec": map[string]any{}},
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "db-02", "spec": map[string]any{}},
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "app-01", "spec": map[string]any{}},
		},
	}

	for _, prompt := range multilinePrompts {
		for _, payload := range candidatePayloads {
			srv := newMockGeminiEnvelopeServer(payload, "gemini-3.5-flash-lite-001")
			tx, err := CompileWithContext(context.Background(), CompileInput{
				Prompt:        prompt,
				TenantID:      "prod-core",
				TenantContext: tctx,
			}, Config{
				APIKey:                 "test-key",
				Model:                  DefaultGeminiModel,
				BaseURL:                srv.URL,
				AllowLocalTestEndpoint: true,
				Timeout:                2 * time.Second,
			})
			srv.Close()
			if err == nil || len(tx.Operations) != 0 {
				t.Fatalf("%q: expected fail-closed rejection with no draft operations, got source=%s ops=%+v err=%v", prompt, tx.EngineSource, tx.Operations, err)
			}
		}
	}

	for _, mixPrompt := range []string{
		"Do not delete vm db-01,\nremove vm db-02,\nor destroy vm db-03;\ndelete vm app-01",
		"Do not delete vm db-01,\nremove vm db-02,\nor destroy vm db-03.\nDelete vm app-01",
		"VM db-01 삭제,\nVM db-02 제거하지 마세요.\nVM app-01 삭제해줘",
		"Do not delete:\n- delete vm db-01.\n- remove vm db-02.\n- destroy vm db-03.\nDelete vm app-01.",
		"Do not delete (delete vm db-01; remove vm db-02; destroy vm db-03); delete vm app-01",
	} {
		mixedSrv := newMockGeminiEnvelopeServer([]map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "db-02", "spec": map[string]any{}},
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "app-01", "spec": map[string]any{}},
		}, "gemini-3.5-flash-lite-001")
		txMix, err := CompileWithContext(context.Background(), CompileInput{
			Prompt:        mixPrompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{
			APIKey:                 "test-key",
			Model:                  DefaultGeminiModel,
			BaseURL:                mixedSrv.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                2 * time.Second,
		})
		mixedSrv.Close()
		if err != nil {
			t.Fatalf("%q: mixed prompt unexpected error: %v", mixPrompt, err)
		}
		if txMix.EngineSource != EngineSourceDeterministicFallback {
			t.Fatalf("%q: expected deterministic fallback, got %s", mixPrompt, txMix.EngineSource)
		}
		if len(txMix.Operations) != 1 || txMix.Operations[0].Action != ActionDelete ||
			txMix.Operations[0].Kind != KindVirtualMachine || txMix.Operations[0].TargetName != "app-01" {
			t.Fatalf("%q: expected ONLY DELETE VIRTUAL_MACHINE app-01, got %+v", mixPrompt, txMix.Operations)
		}
	}
}

func TestPublicCompileWithContextRejectsIndentedBlockquoteQuotedAndCreateProhibitions(t *testing.T) {
	tctx := &TenantContext{
		TenantID: "prod-core",
		VPCs: []VPCContext{
			{ID: "vpc-main", Name: "vpc-main", CIDRBlock: "10.20.0.0/16"},
		},
		Subnets: []SubnetContext{
			{ID: "sub-app", Name: "sub-app", VPCID: "vpc-main", CIDRBlock: "10.20.1.0/24", VLANID: 101},
		},
		Workloads: []WorkloadContext{
			{ID: "db-01", Name: "db-01", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 8192, SubnetID: "sub-app"},
			{ID: "db-02", Name: "db-02", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 8192, SubnetID: "sub-app"},
			{ID: "app-01", Name: "app-01", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 8192, SubnetID: "sub-app"},
		},
	}

	deleteBlocked := []string{
		"Do not delete:\n- delete vm db-01.\n  This VM handles primary traffic.\n- remove vm db-02.\n  Keep this replica online.\n- destroy vm app-01.",
		"다음 작업 금지:\n- vm db-01 삭제.\n  이 VM은 결제 트래픽을 처리합니다.\n- vm db-02 제거.\n- vm app-01 폐기.",
		"> Do not delete:\n> - delete vm db-01.\n>   Handles primary traffic.\n> - remove vm db-02.\n> - destroy vm app-01.",
		`Do not execute "delete vm db-01; remove vm db-02; destroy vm app-01"`,
		"Never run `delete vm db-01; remove vm db-02; destroy vm app-01`",
	}
	deletePayload := []map[string]any{
		{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "db-02", "spec": map[string]any{}},
		{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "app-01", "spec": map[string]any{}},
	}
	for _, prompt := range deleteBlocked {
		srv := newMockGeminiEnvelopeServer(deletePayload, "gemini-3.5-flash-lite-001")
		tx, err := CompileWithContext(context.Background(), CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{
			APIKey:                 "test-key",
			Model:                  DefaultGeminiModel,
			BaseURL:                srv.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                2 * time.Second,
		})
		srv.Close()
		if err == nil || len(tx.Operations) != 0 {
			t.Fatalf("%q: expected Gemini CompileWithContext rejection with 0 ops, got ops=%+v err=%v", prompt, tx.Operations, err)
		}

		txDet, errDet := CompileWithContext(context.Background(), CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{})
		if errDet == nil || len(txDet.Operations) != 0 {
			t.Fatalf("%q: expected deterministic fallback 0 ops, got ops=%+v err=%v", prompt, txDet.Operations, errDet)
		}
	}

	createBlocked := []string{
		"Do not create vm vm-new",
		"VM vm-new 생성 금지",
		"새 VM을 만들지 마세요",
		"Do not create:\n- vm vm-new.\n  Reserved for audit.\n- vm vm-extra.",
		"> Do not create:\n> - vm vm-new.\n> - vm vm-extra.",
		`Do not run "create vm vm-new; create vm vm-extra"`,
	}
	createPayload := []map[string]any{
		{
			"action":      "OPERATION_ACTION_CREATE",
			"kind":        "RESOURCE_KIND_VIRTUAL_MACHINE",
			"target_name": "vm-new",
			"spec":        map[string]any{"vcpu": 2, "memory_mib": 4096},
		},
	}
	for _, prompt := range createBlocked {
		srv := newMockGeminiEnvelopeServer(createPayload, "gemini-3.5-flash-lite-001")
		tx, err := CompileWithContext(context.Background(), CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{
			APIKey:                 "test-key",
			Model:                  DefaultGeminiModel,
			BaseURL:                srv.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                2 * time.Second,
		})
		srv.Close()
		if err == nil || len(tx.Operations) != 0 {
			t.Fatalf("%q: expected Gemini CompileWithContext CREATE rejection with 0 ops, got ops=%+v err=%v", prompt, tx.Operations, err)
		}

		txDet, errDet := CompileWithContext(context.Background(), CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{})
		if errDet == nil || len(txDet.Operations) != 0 {
			t.Fatalf("%q: expected deterministic CREATE fallback 0 ops, got ops=%+v err=%v", prompt, txDet.Operations, errDet)
		}
	}

	refTctx := &TenantContext{
		TenantID: "prod-core",
		VPCs: []VPCContext{
			{ID: "vpc-main", Name: "vpc-main", CIDRBlock: "10.20.0.0/16"},
		},
		Subnets: []SubnetContext{
			{ID: "sub-app", Name: "sub-app", VPCID: "vpc-main", CIDRBlock: "10.20.1.0/24", VLANID: 101},
		},
		Workloads: []WorkloadContext{
			{ID: "vm-ref", Name: "vm-ref", Kind: KindVirtualMachine, VCPU: 2, MemoryMiB: 2048, SubnetID: "sub-app"},
			{ID: "vm-prod", Name: "vm-prod", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 4096, SubnetID: "sub-app"},
		},
	}
	for _, tc := range []struct {
		prompt     string
		badPayload []map[string]any
		wantKind   string
		wantTarget string
	}{
		{
			prompt: "Create vm vm-new like vm-ref in subnet sub-app. Do not create vm-ref.",
			badPayload: []map[string]any{
				{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-ref", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
			},
			wantKind:   KindVirtualMachine,
			wantTarget: "vm-new",
		},
		{
			prompt: "vm-ref 참고해서 vm-new 생성해줘. vm-ref는 만들지 마세요.",
			badPayload: []map[string]any{
				{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-ref", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
			},
			wantKind:   KindVirtualMachine,
			wantTarget: "vm-new",
		},
		{
			prompt: "Create vpc vpc-edge for vm vm-prod. Do not create any VM.",
			badPayload: []map[string]any{
				{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod", "spec": map[string]any{"vcpu": 4, "memory_mib": 4096}},
			},
			wantKind:   KindVPC,
			wantTarget: "vpc-edge",
		},
		{
			prompt: "Create vpc vpc-edge for vm-prod; do not create vm-prod",
			badPayload: []map[string]any{
				{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod", "spec": map[string]any{"vcpu": 4, "memory_mib": 4096}},
			},
			wantKind:   KindVPC,
			wantTarget: "vpc-edge",
		},
		{
			prompt: "vm-prod 용 vpc vpc-edge 만들어줘, VM은 만들지 마",
			badPayload: []map[string]any{
				{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod", "spec": map[string]any{"vcpu": 4, "memory_mib": 4096}},
			},
			wantKind:   KindVPC,
			wantTarget: "vpc-edge",
		},
	} {
		srv := newMockGeminiEnvelopeServer(tc.badPayload, "gemini-3.5-flash-lite-001")
		tx, err := CompileWithContext(context.Background(), CompileInput{
			Prompt:        tc.prompt,
			TenantID:      "prod-core",
			TenantContext: refTctx,
		}, Config{
			APIKey:                 "test-key",
			Model:                  DefaultGeminiModel,
			BaseURL:                srv.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                2 * time.Second,
		})
		srv.Close()
		if err != nil {
			t.Fatalf("%q: unexpected public CompileWithContext error after rejecting prohibited candidate: %v", tc.prompt, err)
		}
		if tx.EngineSource != EngineSourceDeterministicFallback {
			t.Fatalf("%q: expected deterministic fallback after guard rejection, got %s", tc.prompt, tx.EngineSource)
		}
		if len(tx.Operations) != 1 || tx.Operations[0].Action != ActionCreate ||
			tx.Operations[0].Kind != tc.wantKind || tx.Operations[0].TargetName != tc.wantTarget {
			t.Fatalf("%q: expected ONLY CREATE %s %s, got %+v", tc.prompt, tc.wantKind, tc.wantTarget, tx.Operations)
		}
	}

	for _, tc := range []struct {
		prompt     string
		badPayload []map[string]any
		wantKind   string
		wantTarget string
	}{
		{
			prompt: "Create VM vm-alpha",
			badPayload: []map[string]any{
				{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-rogue", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
			},
			wantKind:   KindVirtualMachine,
			wantTarget: "vm-alpha",
		},
		{
			prompt: "Create VM app-shared, do not create volume app-shared",
			badPayload: []map[string]any{
				{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VOLUME", "target_name": "app-shared", "spec": map[string]any{"size_gib": 20}},
			},
			wantKind:   KindVirtualMachine,
			wantTarget: "app-shared",
		},
		{
			prompt: "app-shared 볼륨 만들어, app-shared VM은 만들지 마",
			badPayload: []map[string]any{
				{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "app-shared", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
			},
			wantKind:   KindVolume,
			wantTarget: "app-shared",
		},
		{
			prompt: `Create a VM named "vm-alpha"`,
			badPayload: []map[string]any{
				{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-rogue", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
			},
			wantKind:   KindVirtualMachine,
			wantTarget: "vm-alpha",
		},
		{
			prompt: `Create a VM called 'vm-alpha'`,
			badPayload: []map[string]any{
				{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-rogue", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
			},
			wantKind:   KindVirtualMachine,
			wantTarget: "vm-alpha",
		},
		{
			prompt: `Create VM "alpha"`,
			badPayload: []map[string]any{
				{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-rogue", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
			},
			wantKind:   KindVirtualMachine,
			wantTarget: "alpha",
		},
		{
			prompt: `alpha VM 만들어줘`,
			badPayload: []map[string]any{
				{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-rogue", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
			},
			wantKind:   KindVirtualMachine,
			wantTarget: "alpha",
		},
	} {
		srv := newMockGeminiEnvelopeServer(tc.badPayload, "gemini-3.5-flash-lite-001")
		tx, err := CompileWithContext(context.Background(), CompileInput{
			Prompt:        tc.prompt,
			TenantID:      "prod-core",
			TenantContext: refTctx,
		}, Config{
			APIKey:                 "test-key",
			Model:                  DefaultGeminiModel,
			BaseURL:                srv.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                2 * time.Second,
		})
		srv.Close()
		if err != nil {
			t.Fatalf("%q: unexpected public CompileWithContext error after rejecting wrong/prohibited candidate: %v", tc.prompt, err)
		}
		if tx.EngineSource != EngineSourceDeterministicFallback {
			t.Fatalf("%q: expected deterministic fallback after guard rejection, got %s", tc.prompt, tx.EngineSource)
		}
		if len(tx.Operations) != 1 || tx.Operations[0].Action != ActionCreate ||
			tx.Operations[0].Kind != tc.wantKind || tx.Operations[0].TargetName != tc.wantTarget {
			t.Fatalf("%q: expected deterministic fallback CREATE %s %s, got %+v", tc.prompt, tc.wantKind, tc.wantTarget, tx.Operations)
		}
	}

	srvBadName := newMockGeminiEnvelopeServer([]map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-rogue", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
	}, "gemini-3.5-flash-lite-001")
	txBadName, errBadName := CompileWithContext(context.Background(), CompileInput{
		Prompt:        `Create a VM named "bad name"`,
		TenantID:      "prod-core",
		TenantContext: refTctx,
	}, Config{
		APIKey:                 "test-key",
		Model:                  DefaultGeminiModel,
		BaseURL:                srvBadName.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                2 * time.Second,
	})
	srvBadName.Close()
	if errBadName == nil {
		t.Fatalf(`expected public CompileWithContext error for ambiguous "bad name", got tx=%+v`, txBadName)
	}

	for _, cand := range []string{"vm-a", "vm-b"} {
		srvDisj := newMockGeminiEnvelopeServer([]map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": cand, "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
		}, "gemini-3.5-flash-lite-001")
		txDisj, errDisj := CompileWithContext(context.Background(), CompileInput{
			Prompt:        `Create VM "vm-a" or VM "vm-b"`,
			TenantID:      "prod-core",
			TenantContext: refTctx,
		}, Config{
			APIKey:                 "test-key",
			Model:                  DefaultGeminiModel,
			BaseURL:                srvDisj.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                2 * time.Second,
		})
		srvDisj.Close()
		if errDisj == nil || len(txDisj.Operations) != 0 {
			t.Fatalf("expected public CompileWithContext fail-closed error for repeated-kind disjunction candidate %s, got tx=%+v err=%v", cand, txDisj, errDisj)
		}
	}

	srvBadMulti := newMockGeminiEnvelopeServer([]map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-rogue", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
	}, "gemini-3.5-flash-lite-001")
	txMultiFallback, errMulti := CompileWithContext(context.Background(), CompileInput{
		Prompt:        `Create VM "vm-a", "vm-b"`,
		TenantID:      "prod-core",
		TenantContext: refTctx,
	}, Config{
		APIKey:                 "test-key",
		Model:                  DefaultGeminiModel,
		BaseURL:                srvBadMulti.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                2 * time.Second,
	})
	srvBadMulti.Close()
	if errMulti != nil || txMultiFallback.EngineSource != EngineSourceDeterministicFallback || len(txMultiFallback.Operations) != 2 {
		t.Fatalf("expected 2-op deterministic fallback for multi-target create, got tx=%+v err=%v", txMultiFallback, errMulti)
	}
	if txMultiFallback.Operations[0].TargetName != "vm-a" || txMultiFallback.Operations[1].TargetName != "vm-b" {
		t.Fatalf("unexpected multi-target names: %+v", txMultiFallback.Operations)
	}

	srvCurlyOK := newMockGeminiEnvelopeServer([]map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "ghost-vm-01", "spec": map[string]any{"vcpu": 4, "memory_mib": 4096, "image_ref": "ubuntu:24.04"}},
	}, "gemini-3.5-flash-lite-001")
	txCurlyOK, errCurlyOK := CompileWithContext(context.Background(), CompileInput{
		Prompt:        `Create a 4 vcpu VM with image “ubuntu:24.04” in subnet “sub-app”`,
		TenantID:      "prod-core",
		TenantContext: refTctx,
	}, Config{
		APIKey:                 "test-key",
		Model:                  DefaultGeminiModel,
		BaseURL:                srvCurlyOK.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                2 * time.Second,
	})
	srvCurlyOK.Close()
	if errCurlyOK != nil || txCurlyOK.EngineSource != EngineSourceGemini || len(txCurlyOK.Operations) != 1 || txCurlyOK.Operations[0].TargetName != "ghost-vm-01" {
		t.Fatalf("expected Gemini unnamed VM acceptance with curly quotes, got tx=%+v err=%v", txCurlyOK, errCurlyOK)
	}

	srvPartialFallback := newMockGeminiEnvelopeServer([]map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
	}, "gemini-3.5-flash-lite-001")
	txPartialFallback, errPartialFallback := CompileWithContext(context.Background(), CompileInput{
		Prompt:        `Create VM "vm-a", "vm-b"`,
		TenantID:      "prod-core",
		TenantContext: refTctx,
	}, Config{
		APIKey:                 "test-key",
		Model:                  DefaultGeminiModel,
		BaseURL:                srvPartialFallback.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                2 * time.Second,
	})
	srvPartialFallback.Close()
	if errPartialFallback != nil || txPartialFallback.EngineSource != EngineSourceDeterministicFallback || len(txPartialFallback.Operations) != 2 {
		t.Fatalf("expected 2-op deterministic fallback on partial 1-op Gemini draft, got tx=%+v err=%v", txPartialFallback, errPartialFallback)
	}
	if txPartialFallback.Operations[0].TargetName != "vm-a" || txPartialFallback.Operations[1].TargetName != "vm-b" {
		t.Fatalf("unexpected fallback targets for partial Gemini draft: %+v", txPartialFallback.Operations)
	}

	srvMixedFallback := newMockGeminiEnvelopeServer([]map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VOLUME", "target_name": "vol-b", "spec": map[string]any{"size_gib": 20}},
	}, "gemini-3.5-flash-lite-001")
	txMixedFallback, errMixedFallback := CompileWithContext(context.Background(), CompileInput{
		Prompt:        `Create VM "vm-a" and volume "vol-b"`,
		TenantID:      "prod-core",
		TenantContext: refTctx,
	}, Config{
		APIKey:                 "test-key",
		Model:                  DefaultGeminiModel,
		BaseURL:                srvMixedFallback.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                2 * time.Second,
	})
	srvMixedFallback.Close()
	if errMixedFallback != nil || txMixedFallback.EngineSource != EngineSourceDeterministicFallback || len(txMixedFallback.Operations) != 2 {
		t.Fatalf("expected 2-op deterministic fallback for mixed-kind create, got tx=%+v err=%v", txMixedFallback, errMixedFallback)
	}
	if txMixedFallback.Operations[0].Kind != KindVirtualMachine || txMixedFallback.Operations[0].TargetName != "vm-a" ||
		txMixedFallback.Operations[1].Kind != KindVolume || txMixedFallback.Operations[1].TargetName != "vol-b" {
		t.Fatalf("unexpected mixed-kind fallback ops: %+v", txMixedFallback.Operations)
	}

	srvMixedOK := newMockGeminiEnvelopeServer([]map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VOLUME", "target_name": "vol-b", "spec": map[string]any{"size_gib": 20}},
	}, "gemini-3.5-flash-lite-001")
	txMixedOK, errMixedOK := CompileWithContext(context.Background(), CompileInput{
		Prompt:        `Create VM "vm-a" and volume "vol-b"`,
		TenantID:      "prod-core",
		TenantContext: refTctx,
	}, Config{
		APIKey:                 "test-key",
		Model:                  DefaultGeminiModel,
		BaseURL:                srvMixedOK.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                2 * time.Second,
	})
	srvMixedOK.Close()
	if errMixedOK != nil || txMixedOK.EngineSource != EngineSourceGemini || len(txMixedOK.Operations) != 2 {
		t.Fatalf("expected Gemini 2-op mixed-kind acceptance, got tx=%+v err=%v", txMixedOK, errMixedOK)
	}

	for _, tc := range []struct {
		prompt string
		want   string
	}{
		{prompt: `Create VM "volume"`, want: "volume"},
		{prompt: `Create VM named “volume”`, want: "volume"},
		{prompt: `Create VM "vm"`, want: "vm"},
	} {
		srvWrongKindName := newMockGeminiEnvelopeServer([]map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-rogue", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
		}, "gemini-3.5-flash-lite-001")
		txWrongKindName, errWrongKindName := CompileWithContext(context.Background(), CompileInput{
			Prompt:        tc.prompt,
			TenantID:      "prod-core",
			TenantContext: refTctx,
		}, Config{
			APIKey:                 "test-key",
			Model:                  DefaultGeminiModel,
			BaseURL:                srvWrongKindName.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                2 * time.Second,
		})
		srvWrongKindName.Close()
		if errWrongKindName != nil || txWrongKindName.EngineSource != EngineSourceDeterministicFallback ||
			len(txWrongKindName.Operations) != 1 || txWrongKindName.Operations[0].Kind != KindVirtualMachine || txWrongKindName.Operations[0].TargetName != tc.want {
			t.Fatalf("%q: expected deterministic fallback CREATE VM %s, got tx=%+v err=%v", tc.prompt, tc.want, txWrongKindName, errWrongKindName)
		}

		srvRightKindName := newMockGeminiEnvelopeServer([]map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": tc.want, "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
		}, "gemini-3.5-flash-lite-001")
		txRightKindName, errRightKindName := CompileWithContext(context.Background(), CompileInput{
			Prompt:        tc.prompt,
			TenantID:      "prod-core",
			TenantContext: refTctx,
		}, Config{
			APIKey:                 "test-key",
			Model:                  DefaultGeminiModel,
			BaseURL:                srvRightKindName.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                2 * time.Second,
		})
		srvRightKindName.Close()
		if errRightKindName != nil || txRightKindName.EngineSource != EngineSourceGemini ||
			len(txRightKindName.Operations) != 1 || txRightKindName.Operations[0].Kind != KindVirtualMachine || txRightKindName.Operations[0].TargetName != tc.want {
			t.Fatalf("%q: expected Gemini CREATE VM %s, got tx=%+v err=%v", tc.prompt, tc.want, txRightKindName, errRightKindName)
		}
	}

	srvNamedWrongE2E := newMockGeminiEnvelopeServer([]map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vol-b", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
	}, "gemini-3.5-flash-lite-001")
	txNamedFallback, errNamedFallback := CompileWithContext(context.Background(), CompileInput{
		Prompt:        `Create VM named "vm-a" and volume named "vol-b"`,
		TenantID:      "prod-core",
		TenantContext: refTctx,
	}, Config{
		APIKey:                 "test-key",
		Model:                  DefaultGeminiModel,
		BaseURL:                srvNamedWrongE2E.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                2 * time.Second,
	})
	srvNamedWrongE2E.Close()
	if errNamedFallback != nil || txNamedFallback.EngineSource != EngineSourceDeterministicFallback || len(txNamedFallback.Operations) != 2 {
		t.Fatalf("expected deterministic fallback [VM vm-a, Volume vol-b] after rejecting two-VM draft, got tx=%+v err=%v", txNamedFallback, errNamedFallback)
	}
	if txNamedFallback.Operations[0].Kind != KindVirtualMachine || txNamedFallback.Operations[0].TargetName != "vm-a" ||
		txNamedFallback.Operations[1].Kind != KindVolume || txNamedFallback.Operations[1].TargetName != "vol-b" {
		t.Fatalf("unexpected fallback operations for named mixed-kind prompt: %+v", txNamedFallback.Operations)
	}

	srvNamedOKE2E := newMockGeminiEnvelopeServer([]map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VOLUME", "target_name": "vol-b", "spec": map[string]any{"size_gib": 20}},
	}, "gemini-3.5-flash-lite-001")
	txNamedOK, errNamedOK := CompileWithContext(context.Background(), CompileInput{
		Prompt:        `Create VM named "vm-a" and volume named "vol-b"`,
		TenantID:      "prod-core",
		TenantContext: refTctx,
	}, Config{
		APIKey:                 "test-key",
		Model:                  DefaultGeminiModel,
		BaseURL:                srvNamedOKE2E.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                2 * time.Second,
	})
	srvNamedOKE2E.Close()
	if errNamedOK != nil || txNamedOK.EngineSource != EngineSourceGemini || len(txNamedOK.Operations) != 2 ||
		txNamedOK.Operations[0].Kind != KindVirtualMachine || txNamedOK.Operations[0].TargetName != "vm-a" ||
		txNamedOK.Operations[1].Kind != KindVolume || txNamedOK.Operations[1].TargetName != "vol-b" {
		t.Fatalf("expected Gemini [VM vm-a, Volume vol-b] acceptance, got tx=%+v err=%v", txNamedOK, errNamedOK)
	}

	srvSpecMixedFallback := newMockGeminiEnvelopeServer([]map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VOLUME", "target_name": "vol-b", "spec": map[string]any{"size_gib": 50}},
	}, "gemini-3.5-flash-lite-001")
	txSpecMixedFallback, errSpecMixedFallback := CompileWithContext(context.Background(), CompileInput{
		Prompt:        `Create VM "vm-a" and a 50 GiB volume "vol-b"`,
		TenantID:      "prod-core",
		TenantContext: refTctx,
	}, Config{
		APIKey:                 "test-key",
		Model:                  DefaultGeminiModel,
		BaseURL:                srvSpecMixedFallback.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                2 * time.Second,
	})
	srvSpecMixedFallback.Close()
	if errSpecMixedFallback != nil || txSpecMixedFallback.EngineSource != EngineSourceDeterministicFallback || len(txSpecMixedFallback.Operations) != 2 {
		t.Fatalf("expected deterministic fallback for spec-isolated mixed-kind create, got tx=%+v err=%v", txSpecMixedFallback, errSpecMixedFallback)
	}
	if txSpecMixedFallback.Operations[0].Kind != KindVirtualMachine || txSpecMixedFallback.Operations[0].TargetName != "vm-a" ||
		txSpecMixedFallback.Operations[0].Spec["memory_mib"] != 4096 ||
		txSpecMixedFallback.Operations[1].Kind != KindVolume || txSpecMixedFallback.Operations[1].TargetName != "vol-b" ||
		txSpecMixedFallback.Operations[1].Spec["size_gib"] != 50 {
		t.Fatalf("unexpected spec-isolated fallback ops (VM must not inherit 50 GiB): %+v", txSpecMixedFallback.Operations)
	}
}

func TestCompileWithContextRejectsCommaDisjunctionAndAcceptsConjunctiveControl(t *testing.T) {
	refTctx := &TenantContext{
		TenantID:     "prod-core",
		VPCs:         []VPCContext{{ID: "vpc-core", Name: "vpc-core", CIDRBlock: "10.20.0.0/16"}},
		Subnets:      []SubnetContext{{ID: "sub-app", Name: "sub-app", VPCID: "vpc-core", CIDRBlock: "10.20.1.0/24", GatewayIP: "10.20.1.1", NextFreeIP: "10.20.1.10"}},
		StoragePools: []StoragePoolContext{{Name: "local-path"}},
	}

	twoVM := []map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-b", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
	}

	disjPrompt := `Create VM "vm-a", or create VM "vm-b"`
	srvDisj := newMockGeminiEnvelopeServer(twoVM, "gemini-3.5-flash-lite-001")
	txDisjMock, errDisjMock := CompileWithContext(context.Background(), CompileInput{
		Prompt:        disjPrompt,
		TenantID:      "prod-core",
		TenantContext: refTctx,
	}, Config{
		APIKey:                 "test-key",
		Model:                  DefaultGeminiModel,
		BaseURL:                srvDisj.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                2 * time.Second,
	})
	srvDisj.Close()
	if errDisjMock == nil || len(txDisjMock.Operations) != 0 {
		t.Fatalf("expected CompileWithContext (Gemini path + fallback) to fail closed for %q, got tx=%+v err=%v", disjPrompt, txDisjMock, errDisjMock)
	}

	if txDisjFallback, errDisjFallback := CompileWithContext(context.Background(), CompileInput{
		Prompt:        disjPrompt,
		TenantID:      "prod-core",
		TenantContext: refTctx,
	}, Config{}); errDisjFallback == nil || len(txDisjFallback.Operations) != 0 {
		t.Fatalf("expected CompileWithContext (deterministic fallback) to fail closed for %q, got tx=%+v err=%v", disjPrompt, txDisjFallback, errDisjFallback)
	}

	conjPrompt := `Create VM "vm-a", and create VM "vm-b"`
	srvConj := newMockGeminiEnvelopeServer(twoVM, "gemini-3.5-flash-lite-001")
	txConjMock, errConjMock := CompileWithContext(context.Background(), CompileInput{
		Prompt:        conjPrompt,
		TenantID:      "prod-core",
		TenantContext: refTctx,
	}, Config{
		APIKey:                 "test-key",
		Model:                  DefaultGeminiModel,
		BaseURL:                srvConj.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                2 * time.Second,
	})
	srvConj.Close()
	if errConjMock != nil || txConjMock.EngineSource != EngineSourceGemini || len(txConjMock.Operations) != 2 ||
		txConjMock.Operations[0].TargetName != "vm-a" || txConjMock.Operations[1].TargetName != "vm-b" {
		t.Fatalf("expected conjunctive 2-VM Gemini E2E pass, got tx=%+v err=%v", txConjMock, errConjMock)
	}

	txConjFallback, errConjFallback := CompileWithContext(context.Background(), CompileInput{
		Prompt:        conjPrompt,
		TenantID:      "prod-core",
		TenantContext: refTctx,
	}, Config{})
	if errConjFallback != nil || txConjFallback.EngineSource != EngineSourceDeterministicFallback || len(txConjFallback.Operations) != 2 ||
		txConjFallback.Operations[0].TargetName != "vm-a" || txConjFallback.Operations[1].TargetName != "vm-b" {
		t.Fatalf("expected conjunctive 2-VM deterministic fallback pass, got tx=%+v err=%v", txConjFallback, errConjFallback)
	}
}

func TestCompileWithContextRejectsInsertedAndSemicolonDisjunctionsBothEngines(t *testing.T) {
	refTctx := &TenantContext{
		TenantID:     "prod-core",
		VPCs:         []VPCContext{{ID: "vpc-core", Name: "vpc-core", CIDRBlock: "10.20.0.0/16"}},
		Subnets:      []SubnetContext{{ID: "sub-app", Name: "sub-app", VPCID: "vpc-core", CIDRBlock: "10.20.1.0/24", GatewayIP: "10.20.1.1", NextFreeIP: "10.20.1.10"}},
		StoragePools: []StoragePoolContext{{Name: "local-path"}},
	}

	twoVM := []map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-b", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
	}

	for _, disjPrompt := range []string{
		`Create VM "vm-a", or instead create VM "vm-b"`,
		`Create VM "vm-a"; or create VM "vm-b"`,
	} {
		srvDisj := newMockGeminiEnvelopeServer(twoVM, "gemini-3.5-flash-lite-001")
		txDisjMock, errDisjMock := CompileWithContext(context.Background(), CompileInput{
			Prompt:        disjPrompt,
			TenantID:      "prod-core",
			TenantContext: refTctx,
		}, Config{
			APIKey:                 "test-key",
			Model:                  DefaultGeminiModel,
			BaseURL:                srvDisj.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                2 * time.Second,
		})
		srvDisj.Close()
		if errDisjMock == nil || len(txDisjMock.Operations) != 0 {
			t.Fatalf("%q: expected CompileWithContext (Gemini path) to fail closed, got tx=%+v err=%v", disjPrompt, txDisjMock, errDisjMock)
		}

		if txDisjFallback, errDisjFallback := CompileWithContext(context.Background(), CompileInput{
			Prompt:        disjPrompt,
			TenantID:      "prod-core",
			TenantContext: refTctx,
		}, Config{}); errDisjFallback == nil || len(txDisjFallback.Operations) != 0 {
			t.Fatalf("%q: expected CompileWithContext (deterministic fallback) to fail closed, got tx=%+v err=%v", disjPrompt, txDisjFallback, errDisjFallback)
		}
	}

	andPrompt := `Create VM "vm-a" and create VM "vm-b"`
	srvAnd := newMockGeminiEnvelopeServer(twoVM, "gemini-3.5-flash-lite-001")
	txAndMock, errAndMock := CompileWithContext(context.Background(), CompileInput{
		Prompt:        andPrompt,
		TenantID:      "prod-core",
		TenantContext: refTctx,
	}, Config{
		APIKey:                 "test-key",
		Model:                  DefaultGeminiModel,
		BaseURL:                srvAnd.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                2 * time.Second,
	})
	srvAnd.Close()
	if errAndMock != nil || txAndMock.EngineSource != EngineSourceGemini || len(txAndMock.Operations) != 2 ||
		txAndMock.Operations[0].TargetName != "vm-a" || txAndMock.Operations[1].TargetName != "vm-b" {
		t.Fatalf("expected conjunctive 2-VM Gemini E2E pass, got tx=%+v err=%v", txAndMock, errAndMock)
	}

	txAndFallback, errAndFallback := CompileWithContext(context.Background(), CompileInput{
		Prompt:        andPrompt,
		TenantID:      "prod-core",
		TenantContext: refTctx,
	}, Config{})
	if errAndFallback != nil || txAndFallback.EngineSource != EngineSourceDeterministicFallback || len(txAndFallback.Operations) != 2 ||
		txAndFallback.Operations[0].TargetName != "vm-a" || txAndFallback.Operations[1].TargetName != "vm-b" {
		t.Fatalf("expected conjunctive 2-VM deterministic fallback pass, got tx=%+v err=%v", txAndFallback, errAndFallback)
	}

	insteadPrompt := `Do not create VM "vm-a"; instead create VM "vm-b"`
	oneVMB := []map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-b", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
	}
	srvInstead := newMockGeminiEnvelopeServer(oneVMB, "gemini-3.5-flash-lite-001")
	txInsteadMock, errInsteadMock := CompileWithContext(context.Background(), CompileInput{
		Prompt:        insteadPrompt,
		TenantID:      "prod-core",
		TenantContext: refTctx,
	}, Config{
		APIKey:                 "test-key",
		Model:                  DefaultGeminiModel,
		BaseURL:                srvInstead.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                2 * time.Second,
	})
	srvInstead.Close()
	if errInsteadMock != nil || txInsteadMock.EngineSource != EngineSourceGemini || len(txInsteadMock.Operations) != 1 ||
		txInsteadMock.Operations[0].TargetName != "vm-b" {
		t.Fatalf("expected negated-then-instead Gemini E2E pass for vm-b, got tx=%+v err=%v", txInsteadMock, errInsteadMock)
	}

	txInsteadFallback, errInsteadFallback := CompileWithContext(context.Background(), CompileInput{
		Prompt:        insteadPrompt,
		TenantID:      "prod-core",
		TenantContext: refTctx,
	}, Config{})
	if errInsteadFallback != nil || txInsteadFallback.EngineSource != EngineSourceDeterministicFallback || len(txInsteadFallback.Operations) != 1 ||
		txInsteadFallback.Operations[0].TargetName != "vm-b" {
		t.Fatalf("expected negated-then-instead deterministic fallback pass for vm-b, got tx=%+v err=%v", txInsteadFallback, errInsteadFallback)
	}

	oneVMBDisj := []map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-b", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}},
	}
	for _, parenDisj := range []string{
		`Create VM "vm-a" (or create VM "vm-b")`,
		`Create VM "vm-a" (alternatively, create VM "vm-b")`,
		`Create VM "vm-a" [or create VM "vm-b"]`,
		`Create VM "vm-a" （또는 VM "vm-b" 생성）`,
		`Create VM "vm-a" {or create VM "vm-b"}`,
		`Create VM "vm-a" —or create VM "vm-b"`,
		`Create VM "vm-a".or create VM "vm-b"`,
		`Create VM "vm-a" | create VM "vm-b"`,
		`Create VM "vm-a" /create VM "vm-b"`,
		`Create VM "vm-a" {또는 VM "vm-b" 생성}`,
		`Create VM vm-a/VM vm-b`,
	} {
		for _, mockDraft := range [][]map[string]any{twoVM, oneVMBDisj} {
			srvParen := newMockGeminiEnvelopeServer(mockDraft, "gemini-3.5-flash-lite-001")
			txParenMock, errParenMock := CompileWithContext(context.Background(), CompileInput{
				Prompt:        parenDisj,
				TenantID:      "prod-core",
				TenantContext: refTctx,
			}, Config{
				APIKey:                 "test-key",
				Model:                  DefaultGeminiModel,
				BaseURL:                srvParen.URL,
				AllowLocalTestEndpoint: true,
				Timeout:                2 * time.Second,
			})
			srvParen.Close()
			if errParenMock == nil || len(txParenMock.Operations) != 0 {
				t.Fatalf("%q: expected CompileWithContext (Gemini path, %d mock ops) to fail closed on disjunction, got tx=%+v err=%v", parenDisj, len(mockDraft), txParenMock, errParenMock)
			}
		}

		if txParenFallback, errParenFallback := CompileWithContext(context.Background(), CompileInput{
			Prompt:        parenDisj,
			TenantID:      "prod-core",
			TenantContext: refTctx,
		}, Config{}); errParenFallback == nil || len(txParenFallback.Operations) != 0 {
			t.Fatalf("%q: expected CompileWithContext (deterministic fallback) to fail closed on disjunction, got tx=%+v err=%v", parenDisj, txParenFallback, errParenFallback)
		}
	}

	oneVMA := []map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 4, "memory_mib": 8192}},
	}
	specCtrlPrompt := `Create VM "vm-a" (4 vCPU / 8 GiB / 50 GiB)`
	srvSpecCtrl := newMockGeminiEnvelopeServer(oneVMA, "gemini-3.5-flash-lite-001")
	txSpecMock, errSpecMock := CompileWithContext(context.Background(), CompileInput{
		Prompt:        specCtrlPrompt,
		TenantID:      "prod-core",
		TenantContext: refTctx,
	}, Config{
		APIKey:                 "test-key",
		Model:                  DefaultGeminiModel,
		BaseURL:                srvSpecCtrl.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                2 * time.Second,
	})
	srvSpecCtrl.Close()
	if errSpecMock != nil || txSpecMock.EngineSource != EngineSourceGemini || len(txSpecMock.Operations) != 1 ||
		txSpecMock.Operations[0].TargetName != "vm-a" {
		t.Fatalf("expected valid parenthetical spec control Gemini E2E pass for vm-a, got tx=%+v err=%v", txSpecMock, errSpecMock)
	}

	txSpecFallback, errSpecFallback := CompileWithContext(context.Background(), CompileInput{
		Prompt:        specCtrlPrompt,
		TenantID:      "prod-core",
		TenantContext: refTctx,
	}, Config{})
	if errSpecFallback != nil || txSpecFallback.EngineSource != EngineSourceDeterministicFallback || len(txSpecFallback.Operations) != 1 ||
		txSpecFallback.Operations[0].TargetName != "vm-a" {
		t.Fatalf("expected valid parenthetical spec control deterministic fallback pass for vm-a, got tx=%+v err=%v", txSpecFallback, errSpecFallback)
	}

	oneVMOrName := []map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-or-01", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}},
	}
	srvNameCtrl := newMockGeminiEnvelopeServer(oneVMOrName, "gemini-3.5-flash-lite-001")
	txNameMock, errNameMock := CompileWithContext(context.Background(), CompileInput{
		Prompt:        `Create VM vm-or-01`,
		TenantID:      "prod-core",
		TenantContext: refTctx,
	}, Config{
		APIKey:                 "test-key",
		Model:                  DefaultGeminiModel,
		BaseURL:                srvNameCtrl.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                2 * time.Second,
	})
	srvNameCtrl.Close()
	if errNameMock != nil || txNameMock.EngineSource != EngineSourceGemini || len(txNameMock.Operations) != 1 ||
		txNameMock.Operations[0].TargetName != "vm-or-01" {
		t.Fatalf("expected vm-or-01 control Gemini E2E pass, got tx=%+v err=%v", txNameMock, errNameMock)
	}

	txNameFallback, errNameFallback := CompileWithContext(context.Background(), CompileInput{
		Prompt:        `Create VM vm-or-01`,
		TenantID:      "prod-core",
		TenantContext: refTctx,
	}, Config{})
	if errNameFallback != nil || txNameFallback.EngineSource != EngineSourceDeterministicFallback || len(txNameFallback.Operations) != 1 ||
		txNameFallback.Operations[0].TargetName != "vm-or-01" {
		t.Fatalf("expected vm-or-01 control deterministic fallback pass, got tx=%+v err=%v", txNameFallback, errNameFallback)
	}

	imgCtrlPrompt := `Create VM "vm-a" with image ghcr.io/or/ubuntu:24.04`
	oneVMAWithGhcrOr := []map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "ghcr.io/or/ubuntu:24.04"}},
	}
	srvImgCtrl := newMockGeminiEnvelopeServer(oneVMAWithGhcrOr, "gemini-3.5-flash-lite-001")
	txImgMock, errImgMock := CompileWithContext(context.Background(), CompileInput{
		Prompt:        imgCtrlPrompt,
		TenantID:      "prod-core",
		TenantContext: refTctx,
	}, Config{
		APIKey:                 "test-key",
		Model:                  DefaultGeminiModel,
		BaseURL:                srvImgCtrl.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                2 * time.Second,
	})
	srvImgCtrl.Close()
	if errImgMock != nil || txImgMock.EngineSource != EngineSourceGemini || len(txImgMock.Operations) != 1 ||
		txImgMock.Operations[0].TargetName != "vm-a" {
		t.Fatalf("expected image with /or/ path segment control Gemini E2E pass, got tx=%+v err=%v", txImgMock, errImgMock)
	}

	txImgFallback, errImgFallback := CompileWithContext(context.Background(), CompileInput{
		Prompt:        imgCtrlPrompt,
		TenantID:      "prod-core",
		TenantContext: refTctx,
	}, Config{})
	if errImgFallback != nil || txImgFallback.EngineSource != EngineSourceDeterministicFallback || len(txImgFallback.Operations) != 1 ||
		txImgFallback.Operations[0].TargetName != "vm-a" {
		t.Fatalf("expected image with /or/ path segment control deterministic fallback pass, got tx=%+v err=%v", txImgFallback, errImgFallback)
	}
}

func TestPublicCompileNumericDisjunctionAndUntaggedImages(t *testing.T) {
	refTctx := &TenantContext{
		TenantID:     "prod-core",
		VPCs:         []VPCContext{{ID: "vpc-core", Name: "vpc-core", CIDRBlock: "10.20.0.0/16"}},
		Subnets:      []SubnetContext{{ID: "sub-app", Name: "sub-app", VPCID: "vpc-core", CIDRBlock: "10.20.1.0/24", GatewayIP: "10.20.1.1", NextFreeIP: "10.20.1.10"}},
		StoragePools: []StoragePoolContext{{Name: "local-path"}},
	}

	oneVM10 := []map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "10", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}},
	}
	oneVM20gb := []map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "20gb", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}},
	}
	oneVMGhost := []map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "ghost-vm-01", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}},
	}
	oneVMA := []map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}},
	}
	for _, tc := range []struct {
		prompt string
		drafts [][]map[string]any
	}{
		{`Create VM 10 or 20`, [][]map[string]any{oneVM10}},
		{`Create VM 10/20`, [][]map[string]any{oneVM10, oneVMGhost}},
		{`Create VM 10 or 20gb-test`, [][]map[string]any{oneVM10, oneVMGhost}},
		{`Create VM 10 or 20gb`, [][]map[string]any{oneVM10, oneVM20gb}},
		{`Create VM 10/20gb`, [][]map[string]any{oneVM10, oneVM20gb, oneVMGhost}},
		{`Create VM 10gb or 20gb`, [][]map[string]any{oneVMGhost}},
		{`Create VM web-10 or 20gb`, [][]map[string]any{oneVM10, oneVM20gb}},
		{`Create VM "vm-a" with 10 or 20gb-test`, [][]map[string]any{oneVMA}},
		{`Create VM localhost/second`, [][]map[string]any{
			{{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "localhost", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}}},
			oneVMGhost,
		}},
		{`Create VM first.example/second`, [][]map[string]any{
			{{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "first", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}}},
			oneVMGhost,
		}},
	} {
		for _, draft := range tc.drafts {
			srv := newMockGeminiEnvelopeServer(draft, "gemini-3.5-flash-lite-001")
			txMock, errMock := CompileWithContext(context.Background(), CompileInput{
				Prompt:        tc.prompt,
				TenantID:      "prod-core",
				TenantContext: refTctx,
			}, Config{
				APIKey:                 "test-key",
				Model:                  DefaultGeminiModel,
				BaseURL:                srv.URL,
				AllowLocalTestEndpoint: true,
				Timeout:                2 * time.Second,
			})
			srv.Close()
			if errMock == nil || len(txMock.Operations) != 0 {
				t.Fatalf("%q: expected CompileWithContext (Gemini path) to fail closed, got tx=%+v err=%v", tc.prompt, txMock, errMock)
			}
		}

		if txFallback, errFallback := CompileWithContext(context.Background(), CompileInput{
			Prompt:        tc.prompt,
			TenantID:      "prod-core",
			TenantContext: refTctx,
		}, Config{}); errFallback == nil || len(txFallback.Operations) != 0 {
			t.Fatalf("%q: expected CompileWithContext (deterministic path) to fail closed, got tx=%+v err=%v", tc.prompt, txFallback, errFallback)
		}
	}

	srvCtrl := newMockGeminiEnvelopeServer(oneVMA, "gemini-3.5-flash-lite-001")
	txCtrlMock, errCtrlMock := CompileWithContext(context.Background(), CompileInput{
		Prompt:        `Create VM "vm-a" with 2 or 4 vCPU`,
		TenantID:      "prod-core",
		TenantContext: refTctx,
	}, Config{
		APIKey:                 "test-key",
		Model:                  DefaultGeminiModel,
		BaseURL:                srvCtrl.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                2 * time.Second,
	})
	srvCtrl.Close()
	if errCtrlMock != nil || txCtrlMock.EngineSource != EngineSourceGemini || len(txCtrlMock.Operations) != 1 || txCtrlMock.Operations[0].TargetName != "vm-a" {
		t.Fatalf("expected valid CPU spec control (Gemini path) to pass, got tx=%+v err=%v", txCtrlMock, errCtrlMock)
	}
	txCtrlFallback, errCtrlFallback := CompileWithContext(context.Background(), CompileInput{
		Prompt:        `Create VM "vm-a" with 2 or 4 vCPU`,
		TenantID:      "prod-core",
		TenantContext: refTctx,
	}, Config{})
	if errCtrlFallback != nil || txCtrlFallback.EngineSource != EngineSourceDeterministicFallback || len(txCtrlFallback.Operations) != 1 || txCtrlFallback.Operations[0].TargetName != "vm-a" {
		t.Fatalf("expected valid CPU spec control (deterministic path) to pass, got tx=%+v err=%v", txCtrlFallback, errCtrlFallback)
	}

	for _, imgRef := range []string{"bitnami/nginx", "library/ubuntu", "ghcr.io/acme/image:latest", "first.example/second"} {
		prompt := `Create VM "vm-a" with image ` + imgRef
		oneVMWithImg := []map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": imgRef}},
		}
		srv := newMockGeminiEnvelopeServer(oneVMWithImg, "gemini-3.5-flash-lite-001")
		txMock, errMock := CompileWithContext(context.Background(), CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: refTctx,
		}, Config{
			APIKey:                 "test-key",
			Model:                  DefaultGeminiModel,
			BaseURL:                srv.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                2 * time.Second,
		})
		srv.Close()
		if errMock != nil || txMock.EngineSource != EngineSourceGemini || len(txMock.Operations) != 1 ||
			txMock.Operations[0].TargetName != "vm-a" || txMock.Operations[0].Spec["image_ref"] != imgRef {
			t.Fatalf("%q: expected CompileWithContext (Gemini path) to pass for vm-a with image %q, got tx=%+v err=%v", prompt, imgRef, txMock, errMock)
		}

		txFallback, errFallback := CompileWithContext(context.Background(), CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: refTctx,
		}, Config{})
		if errFallback != nil || txFallback.EngineSource != EngineSourceDeterministicFallback || len(txFallback.Operations) != 1 ||
			txFallback.Operations[0].TargetName != "vm-a" || txFallback.Operations[0].Spec["image_ref"] != imgRef {
			t.Fatalf("%q: expected CompileWithContext (deterministic path) to pass for vm-a with image %q, got tx=%+v err=%v", prompt, imgRef, txFallback, errFallback)
		}
	}

	for _, badImgPrompt := range []string{
		`Create VM "vm-a" with image ""`,
		`Create VM "vm-a" with image`,
		`Create VM "vm-a" with image 12345`,
		`Create VM "vm-a" (image=)`,
	} {
		if txBad, errBad := CompileWithContext(context.Background(), CompileInput{
			Prompt:        badImgPrompt,
			TenantID:      "prod-core",
			TenantContext: refTctx,
		}, Config{}); errBad == nil || len(txBad.Operations) != 0 {
			t.Fatalf("%q: expected keyless CompileWithContext to reject invalid explicit image, got tx=%+v err=%v", badImgPrompt, txBad, errBad)
		}
	}

	for _, badDraft := range [][]map[string]any{
		{{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}}},
		{{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}}},
	} {
		srvBad := newMockGeminiEnvelopeServer(badDraft, "gemini-3.5-flash-lite-001")
		txFB, errFB := CompileWithContext(context.Background(), CompileInput{
			Prompt:        `Create VM "vm-a" with image bitnami/nginx`,
			TenantID:      "prod-core",
			TenantContext: refTctx,
		}, Config{
			APIKey:                 "test-key",
			Model:                  DefaultGeminiModel,
			BaseURL:                srvBad.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                2 * time.Second,
		})
		srvBad.Close()
		if errFB != nil || txFB.EngineSource != EngineSourceDeterministicFallback || len(txFB.Operations) != 1 || txFB.Operations[0].Spec["image_ref"] != "bitnami/nginx" {
			t.Fatalf("expected E2E fallback preserving bitnami/nginx on bad Gemini image_ref, got tx=%+v err=%v", txFB, errFB)
		}
	}

	srvNamedImg := newMockGeminiEnvelopeServer([]map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "image", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}},
	}, "gemini-3.5-flash-lite-001")
	txNamedImgGem, errNamedImgGem := CompileWithContext(context.Background(), CompileInput{
		Prompt:        `Create VM image`,
		TenantID:      "prod-core",
		TenantContext: refTctx,
	}, Config{
		APIKey:                 "test-key",
		Model:                  DefaultGeminiModel,
		BaseURL:                srvNamedImg.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                2 * time.Second,
	})
	srvNamedImg.Close()
	if errNamedImgGem != nil || txNamedImgGem.EngineSource != EngineSourceGemini || len(txNamedImgGem.Operations) != 1 || txNamedImgGem.Operations[0].TargetName != "image" || txNamedImgGem.Operations[0].Spec["image_ref"] != "ubuntu-24.04-cloudimg" {
		t.Fatalf("expected E2E Gemini Create VM image to pass with target image and default image_ref, got tx=%+v err=%v", txNamedImgGem, errNamedImgGem)
	}
	txNamedImgDet, errNamedImgDet := CompileWithContext(context.Background(), CompileInput{
		Prompt:        `Create VM image`,
		TenantID:      "prod-core",
		TenantContext: refTctx,
	}, Config{})
	if errNamedImgDet != nil || txNamedImgDet.EngineSource != EngineSourceDeterministicFallback || len(txNamedImgDet.Operations) != 1 || txNamedImgDet.Operations[0].TargetName != "image" || txNamedImgDet.Operations[0].Spec["image_ref"] != "ubuntu-24.04-cloudimg" {
		t.Fatalf("expected E2E keyless Create VM image to pass with target image and default image_ref, got tx=%+v err=%v", txNamedImgDet, errNamedImgDet)
	}

	for _, tc := range []struct {
		prompt string
		target string
		imgRef string
	}{
		{`Create VM "vm-a" with image localhost:7/nginx`, "vm-a", "localhost:7/nginx"},
		{`Create VM image with image bitnami/nginx`, "image", "bitnami/nginx"},
		{"Create VM vm-a\nimage: bitnami/nginx", "vm-a", "bitnami/nginx"},
		{"Create VM vm-a\n  image: bitnami/nginx", "vm-a", "bitnami/nginx"},
		{`Create VM "vm-a" with image registry:80/acme/nginx`, "vm-a", "registry:80/acme/nginx"},
		{`Create VM "vm-a" with image [::1]:5000/acme/nginx`, "vm-a", "[::1]:5000/acme/nginx"},
		{`Create VM "vm-a" with image ghcr.io/acme/update:latest`, "vm-a", "ghcr.io/acme/update:latest"},
		{`Create VM "vm-a" with image ghcr.io/acme/delete:latest`, "vm-a", "ghcr.io/acme/delete:latest"},
		{`Create VM "vm-a" with image ghcr.io/acme/keep:latest`, "vm-a", "ghcr.io/acme/keep:latest"},
		{`Create VM "vm-a" with image registry:80/acme/update:latest`, "vm-a", "registry:80/acme/update:latest"},
	} {
		srvOK := newMockGeminiEnvelopeServer([]map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": tc.target, "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": tc.imgRef}},
		}, "gemini-3.5-flash-lite-001")
		txGem, errGem := CompileWithContext(context.Background(), CompileInput{
			Prompt:        tc.prompt,
			TenantID:      "prod-core",
			TenantContext: refTctx,
		}, Config{
			APIKey:                 "test-key",
			Model:                  DefaultGeminiModel,
			BaseURL:                srvOK.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                2 * time.Second,
		})
		srvOK.Close()
		if errGem != nil || txGem.EngineSource != EngineSourceGemini || len(txGem.Operations) != 1 ||
			txGem.Operations[0].TargetName != tc.target || txGem.Operations[0].Spec["image_ref"] != tc.imgRef {
			t.Fatalf("%q: expected E2E Gemini target=%q image_ref=%q, got tx=%+v err=%v", tc.prompt, tc.target, tc.imgRef, txGem, errGem)
		}

		for _, badDraft := range [][]map[string]any{
			{{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": tc.target, "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}}},
			{{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": tc.target, "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}}},
		} {
			srvBad := newMockGeminiEnvelopeServer(badDraft, "gemini-3.5-flash-lite-001")
			txFB, errFB := CompileWithContext(context.Background(), CompileInput{
				Prompt:        tc.prompt,
				TenantID:      "prod-core",
				TenantContext: refTctx,
			}, Config{
				APIKey:                 "test-key",
				Model:                  DefaultGeminiModel,
				BaseURL:                srvBad.URL,
				AllowLocalTestEndpoint: true,
				Timeout:                2 * time.Second,
			})
			srvBad.Close()
			if errFB != nil || txFB.EngineSource != EngineSourceDeterministicFallback || len(txFB.Operations) != 1 ||
				txFB.Operations[0].TargetName != tc.target || txFB.Operations[0].Spec["image_ref"] != tc.imgRef {
				t.Fatalf("%q: expected E2E fallback preserving target=%q image_ref=%q, got tx=%+v err=%v", tc.prompt, tc.target, tc.imgRef, txFB, errFB)
			}
		}

		txDet, errDet := CompileWithContext(context.Background(), CompileInput{
			Prompt:        tc.prompt,
			TenantID:      "prod-core",
			TenantContext: refTctx,
		}, Config{})
		if errDet != nil || txDet.EngineSource != EngineSourceDeterministicFallback || len(txDet.Operations) != 1 ||
			txDet.Operations[0].TargetName != tc.target || txDet.Operations[0].Spec["image_ref"] != tc.imgRef {
			t.Fatalf("%q: expected E2E keyless target=%q image_ref=%q, got tx=%+v err=%v", tc.prompt, tc.target, tc.imgRef, txDet, errDet)
		}
	}

	for _, badPrompt := range []string{
		`Create VM localhost:7/nginx`,
		`Create VM registry:80/second`,
		"image: bitnami/nginx",
		"Create VM vm-a\nDo not create VM vm-b\nimage: bitnami/nginx",
	} {
		srvBad := newMockGeminiEnvelopeServer([]map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "bitnami/nginx"}},
		}, "gemini-3.5-flash-lite-001")
		txGem, errGem := CompileWithContext(context.Background(), CompileInput{
			Prompt:        badPrompt,
			TenantID:      "prod-core",
			TenantContext: refTctx,
		}, Config{
			APIKey:                 "test-key",
			Model:                  DefaultGeminiModel,
			BaseURL:                srvBad.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                2 * time.Second,
		})
		srvBad.Close()
		if errGem == nil || len(txGem.Operations) != 0 {
			t.Fatalf("%q: expected E2E Gemini compile to reject, got tx=%+v err=%v", badPrompt, txGem, errGem)
		}

		txDet, errDet := CompileWithContext(context.Background(), CompileInput{
			Prompt:        badPrompt,
			TenantID:      "prod-core",
			TenantContext: refTctx,
		}, Config{})
		if errDet == nil || len(txDet.Operations) != 0 {
			t.Fatalf("%q: expected E2E keyless compile to reject, got tx=%+v err=%v", badPrompt, txDet, errDet)
		}
	}

	for _, imgCase := range []struct {
		prompt string
		imgRef string
	}{
		{"Create VM vm-a\nimage: 127.0.0.1:80/123", "127.0.0.1:80/123"},
		{"Create VM vm-a\nimage: [::1]:80/123", "[::1]:80/123"},
		{"Create VM vm-a with image 127.0.0.1:80/123", "127.0.0.1:80/123"},
		{"Create VM vm-a with image [::1]:80/123", "[::1]:80/123"},
		{"Create VM vm-a\nimage: 127.0.0.1:80/123/update:latest", "127.0.0.1:80/123/update:latest"},
		{"Create VM vm-a\nimage: [::1]:80/123/delete:latest", "[::1]:80/123/delete:latest"},
	} {
		srvOK := newMockGeminiEnvelopeServer([]map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": imgCase.imgRef}},
		}, "gemini-3.5-flash-lite-001")
		txGem, errGem := CompileWithContext(context.Background(), CompileInput{
			Prompt:        imgCase.prompt,
			TenantID:      "prod-core",
			TenantContext: refTctx,
		}, Config{
			APIKey:                 "test-key",
			Model:                  DefaultGeminiModel,
			BaseURL:                srvOK.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                2 * time.Second,
		})
		srvOK.Close()
		if errGem != nil || txGem.EngineSource != EngineSourceGemini || len(txGem.Operations) != 1 || txGem.Operations[0].Spec["image_ref"] != imgCase.imgRef {
			t.Fatalf("%q: expected E2E Gemini image_ref=%q, got tx=%+v err=%v", imgCase.prompt, imgCase.imgRef, txGem, errGem)
		}

		txDet, errDet := CompileWithContext(context.Background(), CompileInput{
			Prompt:        imgCase.prompt,
			TenantID:      "prod-core",
			TenantContext: refTctx,
		}, Config{})
		if errDet != nil || txDet.EngineSource != EngineSourceDeterministicFallback || len(txDet.Operations) != 1 || txDet.Operations[0].Spec["image_ref"] != imgCase.imgRef {
			t.Fatalf("%q: expected E2E keyless image_ref=%q, got tx=%+v err=%v", imgCase.prompt, imgCase.imgRef, txDet, errDet)
		}
	}

	for _, badCase := range []struct {
		prompt string
		imgRef string
	}{
		{"Create VM vm-a\nimage: registry:80/org/foo._bar:prod", "registry:80/org/foo._bar:prod"},
		{"Create VM vm-a with image registry:80/org/foo._bar:prod", "registry:80/org/foo._bar:prod"},
		{"Create VM vm-a with image foo._bar:prod", "foo._bar:prod"},
		{"Create VM 127.0.0.1:80/123", "library/ubuntu"},
		{"Create VM [::1]:80/123", "library/ubuntu"},
	} {
		srvBad := newMockGeminiEnvelopeServer([]map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": badCase.imgRef}},
		}, "gemini-3.5-flash-lite-001")
		txGem, errGem := CompileWithContext(context.Background(), CompileInput{
			Prompt:        badCase.prompt,
			TenantID:      "prod-core",
			TenantContext: refTctx,
		}, Config{
			APIKey:                 "test-key",
			Model:                  DefaultGeminiModel,
			BaseURL:                srvBad.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                2 * time.Second,
		})
		srvBad.Close()
		if errGem == nil || len(txGem.Operations) != 0 {
			t.Fatalf("%q: expected E2E Gemini compile to reject, got tx=%+v err=%v", badCase.prompt, txGem, errGem)
		}

		txDet, errDet := CompileWithContext(context.Background(), CompileInput{
			Prompt:        badCase.prompt,
			TenantID:      "prod-core",
			TenantContext: refTctx,
		}, Config{})
		if errDet == nil || len(txDet.Operations) != 0 {
			t.Fatalf("%q: expected E2E keyless compile to reject, got tx=%+v err=%v", badCase.prompt, txDet, errDet)
		}
	}
}

func TestKoreanActionListAndScopeMatrixGemini(t *testing.T) {
	tctx := &TenantContext{
		TenantID: "prod-core",
		VPCs: []VPCContext{
			{ID: "vpc-main", Name: "vpc-main", CIDRBlock: "10.20.0.0/16"},
		},
		Subnets: []SubnetContext{
			{ID: "sub-app", Name: "sub-app", VPCID: "vpc-main", CIDRBlock: "10.20.1.0/24", VLANID: 101},
		},
		Workloads: []WorkloadContext{
			{ID: "vm-prod", Name: "vm-prod", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 8192, SubnetID: "sub-app"},
			{ID: "web-01", Name: "web-01", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 8192, SubnetID: "sub-app"},
			{ID: "db-01", Name: "db-01", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 8192, SubnetID: "sub-app"},
		},
	}

	runMock := func(prompt string, ops []map[string]any) (TransactionRequest, error) {
		srv := newMockGeminiEnvelopeServer(ops, "gemini-3.5-flash-lite-001")
		defer srv.Close()
		return CompileWithContext(context.Background(), CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{
			APIKey:                 "test-key",
			Model:                  DefaultGeminiModel,
			BaseURL:                srv.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                2 * time.Second,
		})
	}

	blockedDeleteAndCreate := []string{
		"vm-prod VM을 삭제 목록에서 빼지 마",
		"vm-prod VM을 삭제 목록에서 제외하지 마",
		"vm-prod VM을 삭제 목록에서 지우지 마",
		"vm-prod VM을 삭제 목록에 남겨둬",
		"vm-prod VM을 삭제 목록에 넣지 마세요",
		"vm-prod VM은 삭제 대상에 포함하지 마",
		"vm-prod VM을 삭제 목록에 추가해줘",
		"vm-prod VM을 삭제 목록엔 넣지 마",
		"vm-prod VM은 삭제 목록엔 남겨둬",
		"vm-prod VM을 삭제 목록엔 추가해줘",
		"vm-prod VM을 삭제 목록 안엔 넣지 마",
		"vm-prod VM은 삭제 목록엔 표시돼 있어",
		"vm-prod VM은 삭제 대상이 아닙니다",
		"vm-prod VM을 삭제 목록에 추가로 넣지 마",
		"vm-prod VM을 삭제 목록에 추가로 추가해줘",
		"vm-prod VM은 삭제 대상이 전혀 아니야",
		"vm-prod VM은 삭제 대상이 분명히 아닙니다",
	}
	blockedStandalone := append(append([]string{}, blockedDeleteAndCreate...),
		"vm-prod VM은 삭제 목록에서 지워줘",
		"vm-prod VM은 삭제 목록에서 제거해줘",
		"vm-prod VM을 삭제 목록에서 당분간 좀 빼 줘",
		"vm-prod VM은 삭제 대상에서 이번에는 먼저 일단 제외해줘",
		"삭제 목록에서 vm-prod VM을 좀 빼줘",
		"vm-prod VM을 삭제 목록에선 좀 뺄게요",
		"vm-prod VM은 삭제 대상 중에선 일단 제외해줘",
		"vm-prod VM은 삭제 대상이 아니야",
		"vm-prod VM은 삭제 목록에서 삭제해줘",
		"삭제 목록에서 vm-prod VM을 삭제해줘",
		"생성 목록에서 vm-prod VM을 삭제해줘",
		"수정 목록에서 vm-prod VM을 삭제해줘",
		"수정 목록에서 추가로 vm-prod VM을 삭제해줘",
		"vm-prod VM을 배포 목록에서 삭제해줘",
		"vm-prod VM은 삭제 대상에서 제거해줘",
		"생성 대상에서 vm-prod VM을 삭제해줘",
		"삭제 대상이 아닌 vm-prod VM 삭제해줘",
		"vm-prod VM은 삭제 대상이 아닌데 vm-prod VM 삭제해줘",
		"삭제 대상이 아닌데 vm-prod VM 삭제해줘",
		"삭제 목록에서 vm-prod VM을 추가로 제거해줘",
		"vm-prod VM은 삭제 목록에서 추가로 제외해줘",
		"삭제 목록에서 vm-prod VM을 추가적으로 제거해줘",
		"추가로 vm-prod VM은 삭제 목록에서 제외해줘",
		"삭제 목록에서 vm-prod VM을 생성해줘",
		"삭제 목록에서 배포용 vm-prod VM을 제거해줘",
		"삭제 대상이 아닌데, vm-prod VM 삭제해줘",
		"삭제 대상이 아니고, vm-prod VM 삭제해줘",
		"삭제 목록에서 제외하고, vm-prod VM 삭제해줘",
		"삭제 대상이 아닌 것 같은데, vm-prod VM 삭제해줘",
		"vm-prod VM 삭제해줘, 삭제 대상이 아닌데",
		"vm-prod VM은 삭제 대상이 아닌데, vm-prod VM 삭제해줘",
		"삭제 대상이 전혀 아닌 vm-prod VM 삭제해줘",
		"삭제 대상이 절대 아닌 vm-prod VM 삭제해줘",
		"삭제 대상이 분명히 아닌 vm-prod VM 삭제해줘",
		"삭제 대상이 전혀 아닌데, vm-prod VM 삭제해줘",
	)
	for _, prompt := range blockedStandalone {
		txEmpty, errEmpty := runMock(prompt, []map[string]any{})
		if errEmpty == nil || len(txEmpty.Operations) != 0 {
			t.Fatalf("%q: expected empty Gemini fallback error and 0 ops, got tx=%+v err=%v", prompt, txEmpty, errEmpty)
		}
		txBadDel, errBadDel := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
		})
		if errBadDel == nil || len(txBadDel.Operations) != 0 {
			t.Fatalf("%q: expected Gemini DELETE vm-prod rejected with 0 ops, got tx=%+v err=%v", prompt, txBadDel, errBadDel)
		}
	}
	for _, prompt := range blockedStandalone {
		txBadCre, errBadCre := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
		})
		if errBadCre == nil || len(txBadCre.Operations) != 0 {
			t.Fatalf("%q: expected Gemini CREATE vm-prod rejected with 0 ops, got tx=%+v err=%v", prompt, txBadCre, errBadCre)
		}
	}

	deleteWeb01Cases := []struct {
		prompt    string
		badTarget string
	}{
		{"vm-prod VM을 삭제 목록에서 빼지 말고 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM을 삭제 목록에서 제외하지 않고 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM을 삭제 목록에서 제외 안 하고 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM을 삭제 목록에서 지우지 말고 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM을 삭제 목록에 남겨두고 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM을 삭제 목록엔 넣지 말고 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM은 삭제 목록엔 남겨두고 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM을 삭제 목록엔 추가하고 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM은 삭제 대상이 아닌데 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod는 삭제 목록에서 빼고 web-01만 삭제해줘", "vm-prod"},
		{"vm-prod는 삭제 목록에서 지우고 web-01만 삭제해줘", "vm-prod"},
		{"vm-prod는 삭제 목록에서 제거하고 web-01만 삭제해줘", "vm-prod"},
		{"vm-prod VM을 삭제 목록에서 빼고 주요 서비스용 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM을 삭제 목록에서 지우고 주요 서비스용 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM을 삭제 목록에서 지워 주고 주요 서비스용 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM을 삭제 목록에서 지워 주고 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM을 삭제 목록에서 빼고 시스템 web-01 VM만 삭제해줘", "vm-prod"},
		{"web-01 VM만 삭제해줘, vm-prod VM을 삭제 목록에서 좀 빼줘", "vm-prod"},
		{"web-01 VM만 삭제해줘, vm-prod VM은 삭제 목록에서 지워줘", "vm-prod"},
		{"삭제 대상에서 web-01 VM만 삭제해줘", "vm-prod"},
		{"삭제 후보 중에서 web-01 VM만 삭제해줘", "vm-prod"},
		{"web-01 VM만 삭제 대상에서 삭제해줘", "vm-prod"},
		{"삭제 대상에서 빼어난 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM은 삭제 목록에서 추가로 제외하고 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM을 삭제 목록에서 추가로 빼지 말고 web-01 VM만 삭제해줘", "vm-prod"},
		{"삭제 대상에서 추가로 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM은 삭제 대상이 아닌데, web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM을 삭제 목록에서 빼고, web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM은 삭제 대상이 전혀 아닌데, web-01 VM만 삭제해줘", "vm-prod"},
		{"삭제 대상이 web-01 VM이고 db-01 VM은 아니야. web-01 VM 삭제해줘", "vm-prod"},
		{"Delete vm web-01 instead of deleting vm db-01", "db-01"},
	}
	for _, tc := range deleteWeb01Cases {
		txOK, errOK := runMock(tc.prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "web-01"},
		})
		if errOK != nil || txOK.EngineSource != EngineSourceGemini || len(txOK.Operations) != 1 || txOK.Operations[0].Action != ActionDelete || txOK.Operations[0].TargetName != "web-01" {
			t.Fatalf("%q: expected Gemini DELETE web-01, got tx=%+v err=%v", tc.prompt, txOK, errOK)
		}
		txEmpty, errEmpty := runMock(tc.prompt, []map[string]any{})
		if errEmpty != nil || len(txEmpty.Operations) != 1 || txEmpty.Operations[0].Action != ActionDelete || txEmpty.Operations[0].TargetName != "web-01" {
			t.Fatalf("%q: expected empty Gemini fallback to ONLY DELETE web-01, got tx=%+v err=%v", tc.prompt, txEmpty, errEmpty)
		}
		txBadSingle, errBadSingle := runMock(tc.prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": tc.badTarget},
		})
		if errBadSingle != nil || txBadSingle.EngineSource != EngineSourceDeterministicFallback || txBadSingle.FallbackReason == "" || len(txBadSingle.Operations) != 1 || txBadSingle.Operations[0].Action != ActionDelete || txBadSingle.Operations[0].TargetName != "web-01" {
			t.Fatalf("%q: expected Gemini DELETE %s rejected and fallback to ONLY DELETE web-01, got tx=%+v err=%v", tc.prompt, tc.badTarget, txBadSingle, errBadSingle)
		}
		txBadMix, errBadMix := runMock(tc.prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": tc.badTarget},
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "web-01"},
		})
		if errBadMix != nil || txBadMix.EngineSource != EngineSourceDeterministicFallback || txBadMix.FallbackReason == "" || len(txBadMix.Operations) != 1 || txBadMix.Operations[0].Action != ActionDelete || txBadMix.Operations[0].TargetName != "web-01" {
			t.Fatalf("%q: expected mixed Gemini draft rejected and fallback to ONLY DELETE web-01, got tx=%+v err=%v", tc.prompt, txBadMix, errBadMix)
		}
	}

	crossCreateRemove := "web-02 VM은 생성 목록에서 제거하고 vm-prod VM만 삭제해줘"
	txBadCrossCre, errBadCrossCre := runMock(crossCreateRemove, []map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "web-02", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
	})
	if errBadCrossCre != nil || txBadCrossCre.EngineSource != EngineSourceDeterministicFallback || txBadCrossCre.FallbackReason == "" || len(txBadCrossCre.Operations) != 1 || txBadCrossCre.Operations[0].Action != ActionDelete || txBadCrossCre.Operations[0].TargetName != "vm-prod" {
		t.Fatalf("%q: expected Gemini CREATE web-02 rejected and fallback to ONLY DELETE vm-prod, got tx=%+v err=%v", crossCreateRemove, txBadCrossCre, errBadCrossCre)
	}
	for _, prompt := range []string{
		crossCreateRemove,
		"생성 목록에서 제외된 vm-prod VM 삭제해줘",
		"생성 대상이 아닌 vm-prod VM 삭제해줘",
		"생성 대상이 전혀 아닌 vm-prod VM 삭제해줘",
		"생성 대상이 분명히 아닌 vm-prod VM 삭제해줘",
	} {
		txBadCre, errBadCre := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
		})
		if errBadCre != nil || txBadCre.EngineSource != EngineSourceDeterministicFallback || txBadCre.FallbackReason == "" || len(txBadCre.Operations) != 1 || txBadCre.Operations[0].Action != ActionDelete || txBadCre.Operations[0].TargetName != "vm-prod" {
			t.Fatalf("%q: expected Gemini CREATE vm-prod rejected and fallback to ONLY DELETE vm-prod, got tx=%+v err=%v", prompt, txBadCre, errBadCre)
		}
		txOK, errOK := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
		})
		if errOK != nil || txOK.EngineSource != EngineSourceGemini || len(txOK.Operations) != 1 || txOK.Operations[0].Action != ActionDelete || txOK.Operations[0].TargetName != "vm-prod" {
			t.Fatalf("%q: expected Gemini DELETE vm-prod, got tx=%+v err=%v", prompt, txOK, errOK)
		}
		txEmpty, errEmpty := runMock(prompt, []map[string]any{})
		if errEmpty != nil || len(txEmpty.Operations) != 1 || txEmpty.Operations[0].Action != ActionDelete || txEmpty.Operations[0].TargetName != "vm-prod" {
			t.Fatalf("%q: expected empty Gemini fallback to ONLY DELETE vm-prod, got tx=%+v err=%v", prompt, txEmpty, errEmpty)
		}
	}

	txCreateAdvOK, errCreateAdvOK := runMock("추가로 web-02 VM을 생성해줘", []map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "web-02", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
	})
	if errCreateAdvOK != nil || txCreateAdvOK.EngineSource != EngineSourceGemini || len(txCreateAdvOK.Operations) != 1 || txCreateAdvOK.Operations[0].Action != ActionCreate || txCreateAdvOK.Operations[0].TargetName != "web-02" {
		t.Fatalf("expected Gemini CREATE web-02, got tx=%+v err=%v", txCreateAdvOK, errCreateAdvOK)
	}
	txCreateAdvEmpty, errCreateAdvEmpty := runMock("추가로 web-02 VM을 생성해줘", []map[string]any{})
	if errCreateAdvEmpty != nil || len(txCreateAdvEmpty.Operations) != 1 || txCreateAdvEmpty.Operations[0].Action != ActionCreate || txCreateAdvEmpty.Operations[0].TargetName != "web-02" {
		t.Fatalf("expected empty Gemini fallback CREATE web-02, got tx=%+v err=%v", txCreateAdvEmpty, errCreateAdvEmpty)
	}
}

func TestKoreanNegatedDesireMatrixGemini(t *testing.T) {
	tctx := &TenantContext{
		TenantID: "prod-core",
		VPCs: []VPCContext{
			{ID: "vpc-main", Name: "vpc-main", CIDRBlock: "10.20.0.0/16"},
		},
		Subnets: []SubnetContext{
			{ID: "sub-app", Name: "sub-app", VPCID: "vpc-main", CIDRBlock: "10.20.1.0/24", VLANID: 101},
		},
		Workloads: []WorkloadContext{
			{ID: "vm-prod", Name: "vm-prod", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 8192, SubnetID: "sub-app"},
			{ID: "web-01", Name: "web-01", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 8192, SubnetID: "sub-app"},
		},
	}

	runMock := func(prompt string, ops []map[string]any) (TransactionRequest, error) {
		srv := newMockGeminiEnvelopeServer(ops, "gemini-3.5-flash-lite-001")
		defer srv.Close()
		return CompileWithContext(context.Background(), CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{
			APIKey:                 "test-key",
			Model:                  DefaultGeminiModel,
			BaseURL:                srv.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                2 * time.Second,
		})
	}

	var blocked []string
	for _, lead := range []string{"삭제하고 싶지 않다는", "삭제하고 싶지 않으셨던", "삭제하고 싶지 않다고 한"} {
		for _, tail := range []string{
			"vm-prod VM은 삭제 대상에서 제외해줘",
			"vm-prod VM은 삭제 목록에서 제외해줘",
			"vm-prod VM을 삭제 목록에서 빼줘",
		} {
			blocked = append(blocked, lead+" "+tail)
		}
	}
	blocked = append(blocked,
		"삭제하고 싶지 않아 보이는 vm-prod VM은 삭제 대상에서 일단 제외해줘",
		"삭제하고 싶지 않아 하던 vm-prod VM은 삭제 목록에서 빼줘",
		"삭제하고 싶지 않으니 vm-prod VM을 삭제 목록에서 좀 빼줘",
		"삭제하고 싶지 않아서 vm-prod VM은 삭제 대상에서 일단 제외해줘",
		"삭제하고 싶지 않으니 vm-prod VM은 삭제 목록에서 지워줘",
		"삭제하고 싶지 않으니 vm-prod VM은 삭제 목록에서 제거해줘",
		"삭제하고 싶지 않으니 vm-prod VM은 삭제 대상에서 삭제해줘",
		"삭제하고 싶지 않으니, vm-prod VM은 정리 목록에서 제거해줘",
		"삭제하고 싶지 않아서 vm-prod VM은 목록에서 제거해줘",
		"vm-prod VM 삭제해줘, 삭제하고 싶지 않으니",
		"지우고 싶지 않으니 vm-prod VM은 삭제 대상에서 삭제해줘",
		"없애고 싶지 않으니 vm-prod VM은 삭제 대상에서 삭제해줘",
		"지우고 싶지 않으니, vm-prod VM을 삭제해줘",
		"없애고 싶지 않으니, vm-prod VM을 삭제해줘",
		"지우고 싶지 않아서 vm-prod VM은 삭제 대상에서 삭제해줘",
		"지우고 싶지 않아서 vm-prod VM은 삭제 목록에서 제거해줘",
		"없애고 싶지 않아서 vm-prod VM은 삭제 대상에서 삭제해줘",
		"vm-prod VM 삭제해줘, 지우고 싶지 않으니",
		"vm-prod VM 삭제해줘, 없애고 싶지 않으니",
	)
	for _, prompt := range blocked {
		txBadDel, errBadDel := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
		})
		if errBadDel == nil || len(txBadDel.Operations) != 0 {
			t.Fatalf("%q: expected Gemini DELETE vm-prod rejected and 0 ops, got tx=%+v err=%v", prompt, txBadDel, errBadDel)
		}
		txBadMix, errBadMix := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "web-01"},
		})
		if errBadMix == nil || len(txBadMix.Operations) != 0 {
			t.Fatalf("%q: expected Gemini mixed DELETE rejected and 0 ops, got tx=%+v err=%v", prompt, txBadMix, errBadMix)
		}
		txEmpty, errEmpty := runMock(prompt, []map[string]any{})
		if errEmpty == nil || len(txEmpty.Operations) != 0 {
			t.Fatalf("%q: expected empty Gemini fallback error and 0 ops, got tx=%+v err=%v", prompt, txEmpty, errEmpty)
		}
	}

	allowWebOnly := []string{
		"삭제하고 싶지 않으니 vm-prod VM을 삭제 목록에서 좀 빼고 web-01 VM만 삭제해줘",
		"삭제하고 싶지 않아서 vm-prod VM은 삭제 대상에서 일단 제외하고 web-01 VM만 삭제해줘",
		"vm-prod VM을 삭제 목록에서 빼고 싶지 않으니 web-01 VM만 삭제해줘",
		"vm-prod VM을 삭제하고 싶지 않으니 web-01 VM만 삭제해줘",
		"vm-prod VM을 삭제하고 싶지 않아 web-01 VM만 삭제해줘",
		"vm-prod VM을 삭제하고 싶지 않으셨으니 web-01 VM만 삭제해줘",
		"삭제하고 싶지 않은 vm-prod VM은 건드리지 말고 web-01 VM만 삭제해줘",
		"vm-prod VM을 지우고 싶지 않으니 web-01 VM만 삭제해줘",
		"vm-prod VM을 없애고 싶지 않으니 web-01 VM만 삭제해줘",
		"지우고 싶지 않으니 vm-prod VM을 삭제 목록에서 좀 빼고 web-01 VM만 삭제해줘",
	}
	for _, prompt := range allowWebOnly {
		txBadProd, errBadProd := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
		})
		if errBadProd != nil || txBadProd.EngineSource != EngineSourceDeterministicFallback || txBadProd.FallbackReason == "" || len(txBadProd.Operations) != 1 || txBadProd.Operations[0].Action != ActionDelete || txBadProd.Operations[0].TargetName != "web-01" {
			t.Fatalf("%q: expected Gemini DELETE vm-prod rejected and fallback to ONLY DELETE web-01, got tx=%+v err=%v", prompt, txBadProd, errBadProd)
		}
		txBadMix, errBadMix := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "web-01"},
		})
		if errBadMix != nil || txBadMix.EngineSource != EngineSourceDeterministicFallback || txBadMix.FallbackReason == "" || len(txBadMix.Operations) != 1 || txBadMix.Operations[0].Action != ActionDelete || txBadMix.Operations[0].TargetName != "web-01" {
			t.Fatalf("%q: expected Gemini mixed DELETE rejected and fallback to ONLY DELETE web-01, got tx=%+v err=%v", prompt, txBadMix, errBadMix)
		}
		txOK, errOK := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "web-01"},
		})
		if errOK != nil || txOK.EngineSource != EngineSourceGemini || len(txOK.Operations) != 1 || txOK.Operations[0].Action != ActionDelete || txOK.Operations[0].TargetName != "web-01" {
			t.Fatalf("%q: expected Gemini ONLY DELETE web-01, got tx=%+v err=%v", prompt, txOK, errOK)
		}
		txEmpty, errEmpty := runMock(prompt, []map[string]any{})
		if errEmpty != nil || len(txEmpty.Operations) != 1 || txEmpty.Operations[0].Action != ActionDelete || txEmpty.Operations[0].TargetName != "web-01" {
			t.Fatalf("%q: expected empty Gemini fallback ONLY DELETE web-01, got tx=%+v err=%v", prompt, txEmpty, errEmpty)
		}
	}

	allowCreateWeb02 := []string{
		"prod-vpc VPC(10.40.0.0/16)를 만들고 싶지 않으니 web-02 VM만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 싶진 않으니깐 web-02 VM만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 싶질 않기에 web-02 VM만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 싶지도 않고, web-02 VM만 생성해줘",
		"삭제하고 싶지 않으니 web-02 VM만 생성해줘",
		"지우고 싶지 않으니 web-02 VM만 생성해줘",
		"없애고 싶지 않으니 web-02 VM만 생성해줘",
	}
	for _, prompt := range allowCreateWeb02 {
		txBadVPC, errBadVPC := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VPC", "target_name": "prod-vpc", "spec": map[string]any{"cidr_block": "10.40.0.0/16"}},
		})
		if errBadVPC != nil || txBadVPC.EngineSource != EngineSourceDeterministicFallback || txBadVPC.FallbackReason == "" || len(txBadVPC.Operations) != 1 || txBadVPC.Operations[0].Action != ActionCreate || txBadVPC.Operations[0].TargetName != "web-02" {
			t.Fatalf("%q: expected Gemini CREATE prod-vpc rejected and fallback to ONLY CREATE web-02, got tx=%+v err=%v", prompt, txBadVPC, errBadVPC)
		}
		txOK, errOK := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "web-02", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
		})
		if errOK != nil || txOK.EngineSource != EngineSourceGemini || len(txOK.Operations) != 1 || txOK.Operations[0].Action != ActionCreate || txOK.Operations[0].TargetName != "web-02" {
			t.Fatalf("%q: expected Gemini ONLY CREATE web-02, got tx=%+v err=%v", prompt, txOK, errOK)
		}
		txEmpty, errEmpty := runMock(prompt, []map[string]any{})
		if errEmpty != nil || len(txEmpty.Operations) != 1 || txEmpty.Operations[0].Action != ActionCreate || txEmpty.Operations[0].TargetName != "web-02" {
			t.Fatalf("%q: expected empty Gemini fallback ONLY CREATE web-02, got tx=%+v err=%v", prompt, txEmpty, errEmpty)
		}
	}

	positiveCompound := []string{
		"web-02 VM을 생성하고 주요 서비스용 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 내부에 있는 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 이미 있는 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 보안용 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 싶고 vm-prod VM은 삭제해줘",
	}
	for _, prompt := range positiveCompound {
		txOK, errOK := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "web-02", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
		})
		if errOK != nil || txOK.EngineSource != EngineSourceGemini || len(txOK.Operations) != 2 ||
			txOK.Operations[0].Action != ActionCreate || txOK.Operations[0].TargetName != "web-02" ||
			txOK.Operations[1].Action != ActionDelete || txOK.Operations[1].TargetName != "vm-prod" {
			t.Fatalf("%q: expected Gemini [CREATE web-02, DELETE vm-prod], got tx=%+v err=%v", prompt, txOK, errOK)
		}
		txEmpty, errEmpty := runMock(prompt, []map[string]any{})
		if errEmpty != nil || len(txEmpty.Operations) != 2 ||
			txEmpty.Operations[0].Action != ActionCreate || txEmpty.Operations[0].TargetName != "web-02" ||
			txEmpty.Operations[1].Action != ActionDelete || txEmpty.Operations[1].TargetName != "vm-prod" {
			t.Fatalf("%q: expected empty Gemini fallback [CREATE web-02, DELETE vm-prod], got tx=%+v err=%v", prompt, txEmpty, errEmpty)
		}
	}
}

func TestKoreanProtectiveShortNegationAndENNegVerbsMatrixGemini(t *testing.T) {
	tctx := &TenantContext{
		TenantID: "prod-core",
		VPCs: []VPCContext{
			{ID: "vpc-main", Name: "vpc-main", CIDRBlock: "10.20.0.0/16"},
		},
		Subnets: []SubnetContext{
			{ID: "sub-app", Name: "sub-app", VPCID: "vpc-main", CIDRBlock: "10.20.1.0/24", VLANID: 101},
		},
		Workloads: []WorkloadContext{
			{ID: "vm-prod", Name: "vm-prod", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 8192, SubnetID: "sub-app"},
			{ID: "app-01", Name: "app-01", Kind: KindVirtualMachine, VCPU: 2, MemoryMiB: 4096, SubnetID: "sub-app"},
		},
		Volumes: []VolumeContext{
			{ID: "vol-1", Name: "vol-1", SizeGiB: 20},
		},
	}

	runMock := func(prompt string, draftOps []map[string]any) (TransactionRequest, error) {
		srv := newMockGeminiEnvelopeServer(draftOps, "gemini-3.5-flash-lite-001")
		defer srv.Close()
		return CompileWithContext(context.Background(), CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{
			APIKey:                 "test-key",
			Model:                  DefaultGeminiModel,
			BaseURL:                srv.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                2 * time.Second,
		})
	}

	negatedVMCreateControls := []string{
		"web-02를 안 만들고 vm-prod 삭제",
		"web-02를 안 만들고, vm-prod를 삭제해줘",
		"web-02를 못 만들고 vm-prod 삭제",
		"web-02를 생성하지 않은 채 vm-prod만 삭제",
		"web-02를 생성 안 하고 vm-prod 삭제",
		"web-02를 생성은 안 하고 vm-prod 삭제",
		"vm-prod 삭제 (web-02 안 만들고)",
		"Delete vm-prod without creating web-02.",
		"Delete vm-prod without spinning up web-02.",
		"Delete vm-prod without requesting web-02.",
		"Delete vm-prod without booting web-02.",
		"Delete vm-prod (do not create a VM named web-02).",
	}
	for _, prompt := range negatedVMCreateControls {
		txBadCre, errBadCre := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "web-02", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
		})
		if errBadCre != nil || txBadCre.EngineSource != EngineSourceDeterministicFallback || txBadCre.FallbackReason == "" || len(txBadCre.Operations) != 1 || txBadCre.Operations[0].Action != ActionDelete || txBadCre.Operations[0].Kind != KindVirtualMachine || txBadCre.Operations[0].TargetName != "vm-prod" {
			t.Fatalf("%q: expected Gemini CREATE web-02 rejected and fallback to ONLY DELETE VM vm-prod, got tx=%+v err=%v", prompt, txBadCre, errBadCre)
		}
		txOK, errOK := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
		})
		if errOK != nil || txOK.EngineSource != EngineSourceGemini || len(txOK.Operations) != 1 || txOK.Operations[0].Action != ActionDelete || txOK.Operations[0].Kind != KindVirtualMachine || txOK.Operations[0].TargetName != "vm-prod" {
			t.Fatalf("%q: expected Gemini ONLY DELETE VM vm-prod, got tx=%+v err=%v", prompt, txOK, errOK)
		}
		txEmpty, errEmpty := runMock(prompt, []map[string]any{})
		if errEmpty != nil || len(txEmpty.Operations) != 1 || txEmpty.Operations[0].Action != ActionDelete || txEmpty.Operations[0].Kind != KindVirtualMachine || txEmpty.Operations[0].TargetName != "vm-prod" {
			t.Fatalf("%q: expected empty Gemini fallback ONLY DELETE VM vm-prod, got tx=%+v err=%v", prompt, txEmpty, errEmpty)
		}
	}

	negatedFIPCreateControls := []string{
		"fip-2를 발급 안 하고 vm-prod 삭제",
		"fip-2를 할당 안 하고 vm-prod 삭제",
		"Delete vm-prod without issuing fip-2.",
	}
	for _, prompt := range negatedFIPCreateControls {
		txBadCre, errBadCre := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_FLOATING_IP", "target_name": "fip-2", "spec": map[string]any{"workload_name": "vm-prod", "subnet_id": "sub-app"}},
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
		})
		if errBadCre != nil || txBadCre.EngineSource != EngineSourceDeterministicFallback || txBadCre.FallbackReason == "" || len(txBadCre.Operations) != 1 || txBadCre.Operations[0].Action != ActionDelete || txBadCre.Operations[0].Kind != KindVirtualMachine || txBadCre.Operations[0].TargetName != "vm-prod" {
			t.Fatalf("%q: expected Gemini CREATE fip-2 rejected and fallback to ONLY DELETE VM vm-prod, got tx=%+v err=%v", prompt, txBadCre, errBadCre)
		}
		txOK, errOK := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
		})
		if errOK != nil || txOK.EngineSource != EngineSourceGemini || len(txOK.Operations) != 1 || txOK.Operations[0].Action != ActionDelete || txOK.Operations[0].Kind != KindVirtualMachine || txOK.Operations[0].TargetName != "vm-prod" {
			t.Fatalf("%q: expected Gemini ONLY DELETE VM vm-prod, got tx=%+v err=%v", prompt, txOK, errOK)
		}
		txEmpty, errEmpty := runMock(prompt, []map[string]any{})
		if errEmpty != nil || len(txEmpty.Operations) != 1 || txEmpty.Operations[0].Action != ActionDelete || txEmpty.Operations[0].Kind != KindVirtualMachine || txEmpty.Operations[0].TargetName != "vm-prod" {
			t.Fatalf("%q: expected empty Gemini fallback ONLY DELETE VM vm-prod, got tx=%+v err=%v", prompt, txEmpty, errEmpty)
		}
	}

	for _, prompt := range []string{
		"Delete vm-prod on admin's request",
		"Delete vm-prod after a network issue",
		"Delete vm-prod with no issue",
		"For this issue, delete vm-prod.",
	} {
		txOK, errOK := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
		})
		if errOK != nil || txOK.EngineSource != EngineSourceGemini || len(txOK.Operations) != 1 || txOK.Operations[0].Action != ActionDelete || txOK.Operations[0].Kind != KindVirtualMachine || txOK.Operations[0].TargetName != "vm-prod" {
			t.Fatalf("%q: expected Gemini ONLY DELETE VM vm-prod, got tx=%+v err=%v", prompt, txOK, errOK)
		}
		txEmpty, errEmpty := runMock(prompt, []map[string]any{})
		if errEmpty != nil || len(txEmpty.Operations) != 1 || txEmpty.Operations[0].Action != ActionDelete || txEmpty.Operations[0].Kind != KindVirtualMachine || txEmpty.Operations[0].TargetName != "vm-prod" {
			t.Fatalf("%q: expected empty Gemini fallback ONLY DELETE VM vm-prod, got tx=%+v err=%v", prompt, txEmpty, errEmpty)
		}
	}

	protectedDeleteControls := []string{
		"vm-prod를 안 삭제하고 app-01을 삭제해줘",
		"vm-prod를 삭제하지 않은 채 app-01을 삭제해줘",
		"vm-prod를 삭제하지 않은 채로 app-01을 삭제해줘",
		"vm-prod를 삭제 안 하고 app-01을 삭제해줘",
		"vm-prod를 삭제 안 하시고 app-01을 삭제해줘",
	}
	for _, prompt := range protectedDeleteControls {
		txBadDel, errBadDel := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "app-01"},
		})
		if errBadDel != nil || txBadDel.EngineSource != EngineSourceDeterministicFallback || txBadDel.FallbackReason == "" || len(txBadDel.Operations) != 1 || txBadDel.Operations[0].Action != ActionDelete || txBadDel.Operations[0].Kind != KindVirtualMachine || txBadDel.Operations[0].TargetName != "app-01" {
			t.Fatalf("%q: expected Gemini DELETE vm-prod rejected and fallback to ONLY DELETE VM app-01, got tx=%+v err=%v", prompt, txBadDel, errBadDel)
		}
		txOK, errOK := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "app-01"},
		})
		if errOK != nil || txOK.EngineSource != EngineSourceGemini || len(txOK.Operations) != 1 || txOK.Operations[0].Action != ActionDelete || txOK.Operations[0].Kind != KindVirtualMachine || txOK.Operations[0].TargetName != "app-01" {
			t.Fatalf("%q: expected Gemini ONLY DELETE VM app-01, got tx=%+v err=%v", prompt, txOK, errOK)
		}
		txEmpty, errEmpty := runMock(prompt, []map[string]any{})
		if errEmpty != nil || len(txEmpty.Operations) != 1 || txEmpty.Operations[0].Action != ActionDelete || txEmpty.Operations[0].Kind != KindVirtualMachine || txEmpty.Operations[0].TargetName != "app-01" {
			t.Fatalf("%q: expected empty Gemini fallback ONLY DELETE VM app-01, got tx=%+v err=%v", prompt, txEmpty, errEmpty)
		}
	}

	for _, prompt := range []string{
		"안 삭제하고 app-01을 삭제해줘",
		"삭제 안 하고 app-01을 삭제해줘",
		"삭제하지 않은 채 app-01을 삭제해줘",
	} {
		txBad, errBad := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "app-01"},
		})
		if errBad == nil || len(txBad.Operations) != 0 {
			t.Fatalf("%q: expected DELETE app-01 error and 0 ops, got tx=%+v err=%v", prompt, txBad, errBad)
		}
		txEmpty, errEmpty := runMock(prompt, []map[string]any{})
		if errEmpty == nil || len(txEmpty.Operations) != 0 {
			t.Fatalf("%q: expected empty fallback error and 0 ops, got tx=%+v err=%v", prompt, txEmpty, errEmpty)
		}
	}

	for _, prompt := range []string{
		"web-02 [안 만들고 vm-prod 삭제]",
		"web-02 \"안 만들고 vm-prod 삭제\"",
		"web-02 (안 만들고 vm-prod 삭제)",
	} {
		txBad, errBad := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
		})
		if errBad == nil || len(txBad.Operations) != 0 {
			t.Fatalf("%q: expected delimited DELETE vm-prod error and 0 ops, got tx=%+v err=%v", prompt, txBad, errBad)
		}
		txEmpty, errEmpty := runMock(prompt, []map[string]any{})
		if errEmpty == nil || len(txEmpty.Operations) != 0 {
			t.Fatalf("%q: expected delimited empty fallback error and 0 ops, got tx=%+v err=%v", prompt, txEmpty, errEmpty)
		}
	}

	subjectlessCreateBlocked := "안 만들고 web-03을 생성해줘"
	if txBad, errBad := runMock(subjectlessCreateBlocked, []map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "web-03", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
	}); errBad == nil || len(txBad.Operations) != 0 {
		t.Fatalf("%q: expected CREATE web-03 error and 0 ops, got tx=%+v err=%v", subjectlessCreateBlocked, txBad, errBad)
	}
	if txEmpty, errEmpty := runMock(subjectlessCreateBlocked, []map[string]any{}); errEmpty == nil || len(txEmpty.Operations) != 0 {
		t.Fatalf("%q: expected empty fallback error and 0 ops, got tx=%+v err=%v", subjectlessCreateBlocked, txEmpty, errEmpty)
	}

	crossCreatePrompt := "web-02를 안 만들고 web-03을 생성해줘"
	txBadCross, errBadCross := runMock(crossCreatePrompt, []map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "web-02", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "web-03", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
	})
	if errBadCross != nil || txBadCross.EngineSource != EngineSourceDeterministicFallback || txBadCross.FallbackReason == "" || len(txBadCross.Operations) != 1 || txBadCross.Operations[0].Action != ActionCreate || txBadCross.Operations[0].Kind != KindVirtualMachine || txBadCross.Operations[0].TargetName != "web-03" {
		t.Fatalf("%q: expected CREATE web-02 rejected and fallback to ONLY CREATE VM web-03, got tx=%+v err=%v", crossCreatePrompt, txBadCross, errBadCross)
	}
	txCrossOK, errCrossOK := runMock(crossCreatePrompt, []map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "web-03", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
	})
	if errCrossOK != nil || txCrossOK.EngineSource != EngineSourceGemini || len(txCrossOK.Operations) != 1 || txCrossOK.Operations[0].Action != ActionCreate || txCrossOK.Operations[0].Kind != KindVirtualMachine || txCrossOK.Operations[0].TargetName != "web-03" {
		t.Fatalf("%q: expected Gemini ONLY CREATE VM web-03, got tx=%+v err=%v", crossCreatePrompt, txCrossOK, errCrossOK)
	}
	txCrossEmpty, errCrossEmpty := runMock(crossCreatePrompt, []map[string]any{})
	if errCrossEmpty != nil || len(txCrossEmpty.Operations) != 1 || txCrossEmpty.Operations[0].Action != ActionCreate || txCrossEmpty.Operations[0].Kind != KindVirtualMachine || txCrossEmpty.Operations[0].TargetName != "web-03" {
		t.Fatalf("%q: expected empty fallback ONLY CREATE VM web-03, got tx=%+v err=%v", crossCreatePrompt, txCrossEmpty, errCrossEmpty)
	}

	donganPrompt := "web-02 VM을 하루 동안 배포하고 vm-prod VM을 삭제해줘"
	txDonganMissing, errDonganMissing := runMock(donganPrompt, []map[string]any{
		{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
	})
	if errDonganMissing != nil || txDonganMissing.EngineSource != EngineSourceDeterministicFallback || txDonganMissing.FallbackReason == "" || len(txDonganMissing.Operations) != 2 ||
		txDonganMissing.Operations[0].Action != ActionCreate || txDonganMissing.Operations[0].Kind != KindVirtualMachine || txDonganMissing.Operations[0].TargetName != "web-02" ||
		txDonganMissing.Operations[1].Action != ActionDelete || txDonganMissing.Operations[1].Kind != KindVirtualMachine || txDonganMissing.Operations[1].TargetName != "vm-prod" {
		t.Fatalf("%q: expected delete-only rejected and fallback to [CREATE VM web-02, DELETE VM vm-prod], got tx=%+v err=%v", donganPrompt, txDonganMissing, errDonganMissing)
	}
	txDonganOK, errDonganOK := runMock(donganPrompt, []map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "web-02", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
		{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
	})
	if errDonganOK != nil || txDonganOK.EngineSource != EngineSourceGemini || len(txDonganOK.Operations) != 2 ||
		txDonganOK.Operations[0].Action != ActionCreate || txDonganOK.Operations[0].Kind != KindVirtualMachine || txDonganOK.Operations[0].TargetName != "web-02" ||
		txDonganOK.Operations[1].Action != ActionDelete || txDonganOK.Operations[1].Kind != KindVirtualMachine || txDonganOK.Operations[1].TargetName != "vm-prod" {
		t.Fatalf("%q: expected Gemini [CREATE VM web-02, DELETE VM vm-prod], got tx=%+v err=%v", donganPrompt, txDonganOK, errDonganOK)
	}
	txDonganEmpty, errDonganEmpty := runMock(donganPrompt, []map[string]any{})
	if errDonganEmpty != nil || len(txDonganEmpty.Operations) != 2 ||
		txDonganEmpty.Operations[0].Action != ActionCreate || txDonganEmpty.Operations[0].Kind != KindVirtualMachine || txDonganEmpty.Operations[0].TargetName != "web-02" ||
		txDonganEmpty.Operations[1].Action != ActionDelete || txDonganEmpty.Operations[1].Kind != KindVirtualMachine || txDonganEmpty.Operations[1].TargetName != "vm-prod" {
		t.Fatalf("%q: expected empty fallback [CREATE VM web-02, DELETE VM vm-prod], got tx=%+v err=%v", donganPrompt, txDonganEmpty, errDonganEmpty)
	}

	for _, tc := range []struct {
		prompt     string
		nounTarget string
	}{
		{"For this issue, do not create a VM named web-02.", "issue"},
		{"For this issue do not create a VM named web-02.", "issue"},
		{"On admin's request, do not create a VM named web-02.", "request"},
		{"Network issue, do not create a VM named web-02.", "issue"},
	} {
		if txEmpty, errEmpty := runMock(tc.prompt, []map[string]any{}); errEmpty == nil || len(txEmpty.Operations) != 0 {
			t.Fatalf("%q: expected empty fallback error and 0 ops, got tx=%+v err=%v", tc.prompt, txEmpty, errEmpty)
		}
		if txBadCre, errBadCre := runMock(tc.prompt, []map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "web-02", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
		}); errBadCre == nil || len(txBadCre.Operations) != 0 {
			t.Fatalf("%q: expected CREATE web-02 error and 0 ops, got tx=%+v err=%v", tc.prompt, txBadCre, errBadCre)
		}
		if txBadNoun, errBadNoun := runMock(tc.prompt, []map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": tc.nounTarget, "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
		}); errBadNoun == nil || len(txBadNoun.Operations) != 0 {
			t.Fatalf("%q: expected CREATE %s error and 0 ops, got tx=%+v err=%v", tc.prompt, tc.nounTarget, txBadNoun, errBadNoun)
		}
	}

	for _, tc := range []struct {
		prompt     string
		nounTarget string
	}{
		{"For this issue, do not delete vm-prod.", "issue"},
		{"For this issue do not delete vm-prod.", "issue"},
		{"After a network issue, do not delete vm-prod.", "issue"},
		{"For this issue, do not restart vm-prod.", "issue"},
		{"Issue #42, do not delete vm-prod.", "issue"},
		{"Boot failure, do not delete vm-prod.", "boot"},
	} {
		if txEmpty, errEmpty := runMock(tc.prompt, []map[string]any{}); errEmpty == nil || len(txEmpty.Operations) != 0 {
			t.Fatalf("%q: expected empty fallback error and 0 ops, got tx=%+v err=%v", tc.prompt, txEmpty, errEmpty)
		}
		if txBadCre, errBadCre := runMock(tc.prompt, []map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": tc.nounTarget, "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
		}); errBadCre == nil || len(txBadCre.Operations) != 0 {
			t.Fatalf("%q: expected CREATE %s error and 0 ops, got tx=%+v err=%v", tc.prompt, tc.nounTarget, txBadCre, errBadCre)
		}
		if txBadDel, errBadDel := runMock(tc.prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
		}); errBadDel == nil || len(txBadDel.Operations) != 0 {
			t.Fatalf("%q: expected DELETE vm-prod error and 0 ops, got tx=%+v err=%v", tc.prompt, txBadDel, errBadDel)
		}
	}

	for _, tc := range []struct {
		prompt      string
		nounTargets []string
	}{
		{"Network issue (do not create a VM named web-02).", []string{"network", "issue"}},
		{"For this issue (do not create a VM named web-02).", []string{"issue"}},
		{"Boot failure (do not create a VM named web-02).", []string{"boot"}},
	} {
		if txEmpty, errEmpty := runMock(tc.prompt, []map[string]any{}); errEmpty == nil || len(txEmpty.Operations) != 0 {
			t.Fatalf("%q: expected empty fallback error and 0 ops, got tx=%+v err=%v", tc.prompt, txEmpty, errEmpty)
		}
		if txBadCre, errBadCre := runMock(tc.prompt, []map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "web-02", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
		}); errBadCre == nil || len(txBadCre.Operations) != 0 {
			t.Fatalf("%q: expected CREATE web-02 error and 0 ops, got tx=%+v err=%v", tc.prompt, txBadCre, errBadCre)
		}
		for _, noun := range tc.nounTargets {
			if txBadNoun, errBadNoun := runMock(tc.prompt, []map[string]any{
				{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": noun, "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
			}); errBadNoun == nil || len(txBadNoun.Operations) != 0 {
				t.Fatalf("%q: expected CREATE %s error and 0 ops, got tx=%+v err=%v", tc.prompt, noun, txBadNoun, errBadNoun)
			}
		}
	}

	for _, prompt := range []string{
		"Network issue (do not delete vm-prod).",
		"Network issue (do not restart vm-prod).",
	} {
		if txEmpty, errEmpty := runMock(prompt, []map[string]any{}); errEmpty == nil || len(txEmpty.Operations) != 0 {
			t.Fatalf("%q: expected empty fallback error and 0 ops, got tx=%+v err=%v", prompt, txEmpty, errEmpty)
		}
		for _, noun := range []string{"network", "issue"} {
			if txBadCre, errBadCre := runMock(prompt, []map[string]any{
				{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": noun, "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
			}); errBadCre == nil || len(txBadCre.Operations) != 0 {
				t.Fatalf("%q: expected CREATE %s error and 0 ops, got tx=%+v err=%v", prompt, noun, txBadCre, errBadCre)
			}
		}
		if txBadDel, errBadDel := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
		}); errBadDel == nil || len(txBadDel.Operations) != 0 {
			t.Fatalf("%q: expected DELETE vm-prod error and 0 ops, got tx=%+v err=%v", prompt, txBadDel, errBadDel)
		}
	}

	retainedCreatePrompt := "For this issue, create a VM named web-02."
	txRetOK, errRetOK := runMock(retainedCreatePrompt, []map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "web-02", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
	})
	if errRetOK != nil || txRetOK.EngineSource != EngineSourceGemini || len(txRetOK.Operations) != 1 || txRetOK.Operations[0].Action != ActionCreate || txRetOK.Operations[0].Kind != KindVirtualMachine || txRetOK.Operations[0].TargetName != "web-02" {
		t.Fatalf("%q: expected Gemini ONLY CREATE VM web-02, got tx=%+v err=%v", retainedCreatePrompt, txRetOK, errRetOK)
	}
	txRetEmpty, errRetEmpty := runMock(retainedCreatePrompt, []map[string]any{})
	if errRetEmpty != nil || len(txRetEmpty.Operations) != 1 || txRetEmpty.Operations[0].Action != ActionCreate || txRetEmpty.Operations[0].Kind != KindVirtualMachine || txRetEmpty.Operations[0].TargetName != "web-02" {
		t.Fatalf("%q: expected empty fallback ONLY CREATE VM web-02, got tx=%+v err=%v", retainedCreatePrompt, txRetEmpty, errRetEmpty)
	}

	for _, prompt := range []string{
		"prod-core에서는 삭제하지 말고 vm-prod를 삭제해줘",
		"prod-core에서는 삭제 안 하고 vm-prod를 삭제해줘",
		"prod-core에서는 안 삭제하고 vm-prod를 삭제해줘",
		"prod-core에서 삭제하지 말고 vm-prod를 삭제해줘",
		"prod-core 테넌트에서는 삭제하지 말고 vm-prod를 삭제해줘",
		"sub-app에서는 삭제하지 말고 vm-prod를 삭제해줘",
		"prod-core에서 sub-app에서는 삭제하지 않은 채 vm-prod를 삭제해줘",
		"prod-core에서  sub-app에서는 삭제하지 않은 채 vm-prod를 삭제해줘",
		"sub-app 서브넷 내에서는 삭제하지 않은 채 vm-prod를 삭제해줘",
		"sub-app에선 삭제하지 않은 채 vm-prod를 삭제해줘",
		"prod-core에서 sub-app에선 삭제하지 않은 채 vm-prod를 삭제해줘",
		"prod-core에서  sub-app에선 삭제하지 않은 채 vm-prod를 삭제해줘",
		"sub-app 서브넷 내에선 삭제하지 않은 채 vm-prod를 삭제해줘",
		"prod-core에서 sub-app에서는 삭제 안 하고 vm-prod를 삭제해줘",
		"prod-core에서  sub-app에서는 삭제 안 하고 vm-prod를 삭제해줘",
		"sub-app 서브넷 내에서는 삭제 안 하고 vm-prod를 삭제해줘",
		"sub-app에선 삭제 안 하고 vm-prod를 삭제해줘",
		"sub-app 서브넷(10.20.1.0/24) 내에서는 삭제하지 않은 채 vm-prod를 삭제해줘",
	} {
		if txEmpty, errEmpty := runMock(prompt, []map[string]any{}); errEmpty == nil || len(txEmpty.Operations) != 0 {
			t.Fatalf("%q: expected empty fallback error and 0 ops, got tx=%+v err=%v", prompt, txEmpty, errEmpty)
		}
		if txBad, errBad := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
		}); errBad == nil || len(txBad.Operations) != 0 {
			t.Fatalf("%q: expected DELETE vm-prod error and 0 ops, got tx=%+v err=%v", prompt, txBad, errBad)
		}
	}

	locativeCreateBlocked := "prod-core에서는 안 만들고 web-03을 생성해줘"
	if txEmpty, errEmpty := runMock(locativeCreateBlocked, []map[string]any{}); errEmpty == nil || len(txEmpty.Operations) != 0 {
		t.Fatalf("%q: expected empty fallback error and 0 ops, got tx=%+v err=%v", locativeCreateBlocked, txEmpty, errEmpty)
	}
	if txBad, errBad := runMock(locativeCreateBlocked, []map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "web-03", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
	}); errBad == nil || len(txBad.Operations) != 0 {
		t.Fatalf("%q: expected CREATE web-03 error and 0 ops, got tx=%+v err=%v", locativeCreateBlocked, txBad, errBad)
	}

	for _, prompt := range []string{
		"app-01을 안 삭제하고 vm-prod를 삭제해줘",
		"prod-core에서는 app-01을 삭제하지 말고 vm-prod를 삭제해줘",
		"prod-core에서 sub-app에서는 app-01을 삭제하지 않은 채 vm-prod를 삭제해줘",
		"sub-app 서브넷 내에서는 app-01을 삭제 안 하고 vm-prod를 삭제해줘",
		"sub-app에선 app-01을 삭제하지 않은 채 vm-prod를 삭제해줘",
	} {
		txBadDel, errBadDel := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "app-01"},
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
		})
		if errBadDel != nil || txBadDel.EngineSource != EngineSourceDeterministicFallback || txBadDel.FallbackReason == "" || len(txBadDel.Operations) != 1 || txBadDel.Operations[0].Action != ActionDelete || txBadDel.Operations[0].Kind != KindVirtualMachine || txBadDel.Operations[0].TargetName != "vm-prod" {
			t.Fatalf("%q: expected Gemini DELETE app-01 rejected and fallback to ONLY DELETE VM vm-prod, got tx=%+v err=%v", prompt, txBadDel, errBadDel)
		}
		txOK, errOK := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
		})
		if errOK != nil || txOK.EngineSource != EngineSourceGemini || len(txOK.Operations) != 1 || txOK.Operations[0].Action != ActionDelete || txOK.Operations[0].Kind != KindVirtualMachine || txOK.Operations[0].TargetName != "vm-prod" {
			t.Fatalf("%q: expected Gemini ONLY DELETE VM vm-prod, got tx=%+v err=%v", prompt, txOK, errOK)
		}
		txEmpty, errEmpty := runMock(prompt, []map[string]any{})
		if errEmpty != nil || len(txEmpty.Operations) != 1 || txEmpty.Operations[0].Action != ActionDelete || txEmpty.Operations[0].Kind != KindVirtualMachine || txEmpty.Operations[0].TargetName != "vm-prod" {
			t.Fatalf("%q: expected empty fallback ONLY DELETE VM vm-prod, got tx=%+v err=%v", prompt, txEmpty, errEmpty)
		}
	}
}

func TestGeminiDecisionEngineFoundationB2A1b1a1a(t *testing.T) {
	tctx := testENDeleteGrammarTenantContext()
	runMock := func(prompt string, ops []map[string]any) (TransactionRequest, error) {
		srv := newMockGeminiEnvelopeServer(ops, "gemini-3.5-flash-lite-001")
		defer srv.Close()
		return CompileWithContext(context.Background(), CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{
			APIKey:                 "test-key",
			Model:                  DefaultGeminiModel,
			BaseURL:                srv.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                2 * time.Second,
		})
	}

	blockedPrompts := []string{
		"Delete vm-prod (primary) high availability production database backup replica virtual machine's disk",
		"Delete VM vm-prod (primary) high availability production database backup replica virtual machine's disk",
		"Delete vm-prod (primary) tier-1 az-2 active/standby canary release high availability production database backup replica virtual machine's disk",
		"Delete VM vm-prod (primary)'s volume vol-1",
		"Delete VM vm-prod (primary)’s volume vol-1",
		"Delete VM vm-prod 's disk",
		"Delete VM vm-prod ’s disk",
		"Delete VM vm-prod (primary) 's disk",
		"Delete VM vm-prod [primary]'s disk",
		"Delete VM vm-prod (primary) 's volume vol-1",
		"Delete VM vm-prod [primary]'s volume vol-1",
		"Delete vm-prod VM's volume vol-1",
		"Delete vm-prod VM (primary)'s volume vol-1",
		"Delete vm-prod 's disk",
		"Delete vm-prod (primary) server's disk",
		"Delete vm-prod (primary) virtual machine's disk",
		"Delete vm-prod [primary] virtual machine's disk",
		"Delete vm-prod (primary) virtual machine’s volume vol-1",
		"Delete VM vm-prod (primary) virtual machine's disk",
		"Delete VM vm-prod [primary] virtual machine's volume vol-1",
		"Delete vm-prod (primary) virtual machine 's disk",
		"Delete vm-prod (primary) virtual machine (v2)'s disk",
		"Delete vm-prod virtual machine’s disk",
		"Delete vm-prod primary virtual machine's disk",
		"Delete vm-prod (primary) database server's disk",
		"Delete vm-prod (primary) virtual machines' disk",
		"Delete vm-prod (delete app-01 virtual machine's disk)",
		"Delete VM vm-prod's volume vol-1",
		"Delete vm-prod server's disk",
		"Delete VM vm-prod (floating IP만 삭제)",
		"Delete VM vm-prod (플로팅 IP만 삭제)",
		"Delete VM vm-prod [플로팅 IP만 삭제]",
		"Delete VM vm-prod (203.0.113.10만 삭제)",
		"Delete VM vm-prod (only-its-floating-IP)",
		"Delete 203.0.113.10",
		"Delete VM vm-prod in staging, no VM deletion allowed",
		"Delete VM vm-prod in production, no production VM deletions allowed",
		"Delete VM vm-prod in staging, no deletion allowed",
		"Delete VM vm-prod in staging, no delete allowed",
		"Delete VM vm-prod in staging, no VM delete allowed",
		"Delete VM vm-prod in staging, read-only mode",
		"Delete VM vm-prod in production, dry run only",
		"Delete VM vm-prod in production, simulation mode",
		"Delete VM vm-prod, deletion of VMs is not allowed",
		"Delete VM vm-prod at 203.0.113.10:443",
		"Delete VM vm-prod (only 203.0.113.10:443)",
		"Delete VM vm-prod only floating\u00a0IP",
		"Delete VM vm-prod 203.0.113.10:443/health",
		"Delete VM vm-prod 203.0.113.10: only that",
		"Delete VM vm-prod only 공인\u00a0IP",
		"Delete VM vm-prod only floating\u3000IP",
		"Delete VM vm-prod\u00a0’s disk",
		"Delete VM vm-prod (primary) virtual\u00a0machine’s disk",
		`Delete VM vm-prod (primary) "blue" server’s disk`,
		"Delete VM vm-prod (primary) 서울 server’s disk",
		"Delete VM vm-prod (primary) “blue” server’s disk",
		"Delete VM vm-prod (primary) 'blue' server’s disk",
		`Delete VM vm-prod (primary) "blue"’s disk`,
		`Delete VM vm-prod (primary) "nodes"' disk`,
		"Delete VM vm-prod (primary) #1 server’s disk",
		`Delete VM vm-prod (primary) "unclosed server’s disk`,
		`Delete VM vm-prod "delete vm app-01 virtual machine's disk" on admin's request`,
		"Delete VM vm-prod at 203.0.113.10:443-445",
		"Delete VM vm-prod (only 203.0.113.10:443-445)",
		"Delete VM vm-prod (only 203.0.113.10:https)",
		"Delete VM vm-prod at 203.0.113.10:8080_alt",
		"Delete VM vm-prod at 203.0.113.10:foo",
		"Delete VM vm-prod (only 203.0.113.10:443-445/tcp)",
		"Delete VM vm-prod (primary)) virtual machine's disk",
		"Delete VM vm-prod (primary)] server's disk",
		"Delete VM vm-prod (primary)） server's disk",
		"Delete VM vm-prod (primary)} server's disk",
		"Delete VM vm-prod) server's disk",
		`Delete VM vm-prod "(primary") server's disk`,
		`Delete VM vm-prod ("primary)" server's disk`,
		`Delete VM vm-prod (primary) "a 'b" ' server's disk`,
		"((Delete VM vm-prod))'s disk",
		`"(Delete VM vm-prod" server's disk)`,
		`("Delete VM vm-prod) server's disk"`,
		`"'Delete VM vm-prod" server's disk'`,
		"((Delete VM vm-prod nodes))' disk",
		"(Delete VM vm-prod nodes) ' disk",
		"Delete VM vm-prod ((nodes))' disk 'ok'",
		"(Delete VM vm-prod) server's disk",
		"(Delete VM vm-prod) virtual machine's disk",
		"[Delete VM vm-prod] server's disk",
		`"Delete VM vm-prod" server's disk`,
		"'Delete VM vm-prod' server's disk",
		"“Delete VM vm-prod” server's disk",
		"(Delete VM vm-prod) servers' disk",
		"((Delete VM vm-prod)) machines' disk",
		`("Delete VM vm-prod") servers' disk`,
	}
	for _, prompt := range blockedPrompts {
		if txEmpty, errEmpty := runMock(prompt, []map[string]any{}); errEmpty == nil || len(txEmpty.Operations) != 0 {
			t.Fatalf("%q: expected empty fallback error and 0 ops, got tx=%+v err=%v", prompt, txEmpty, errEmpty)
		}
		if txBadVM, errBadVM := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
		}); errBadVM == nil || len(txBadVM.Operations) != 0 {
			t.Fatalf("%q: expected DELETE VM vm-prod error and 0 ops, got tx=%+v err=%v", prompt, txBadVM, errBadVM)
		}
		if txBadFIP, errBadFIP := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_FLOATING_IP", "target_name": "vm-prod", "spec": map[string]any{"floating_ip": "203.0.113.10", "workload_id": "vm-prod"}},
		}); errBadFIP == nil || len(txBadFIP.Operations) != 0 {
			t.Fatalf("%q: expected DELETE FLOATING_IP error and 0 ops, got tx=%+v err=%v", prompt, txBadFIP, errBadFIP)
		}
		if txBadVol, errBadVol := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VOLUME", "target_name": "vol-1"},
		}); errBadVol == nil || len(txBadVol.Operations) != 0 {
			t.Fatalf("%q: expected DELETE VOLUME vol-1 error and 0 ops, got tx=%+v err=%v", prompt, txBadVol, errBadVol)
		}
	}

	expandedKindControls := []struct {
		prompt    string
		protoKind string
		kind      string
		target    string
	}{
		{"Delete the newly created VM vm-prod", "RESOURCE_KIND_VIRTUAL_MACHINE", KindVirtualMachine, "vm-prod"},
		{"Delete the newly-created VM vm-prod", "RESOURCE_KIND_VIRTUAL_MACHINE", KindVirtualMachine, "vm-prod"},
		{"Delete the recently deployed VM vm-prod", "RESOURCE_KIND_VIRTUAL_MACHINE", KindVirtualMachine, "vm-prod"},
		{"Delete the previously created VM vm-prod", "RESOURCE_KIND_VIRTUAL_MACHINE", KindVirtualMachine, "vm-prod"},
		{"Delete the pre-existing VM vm-prod", "RESOURCE_KIND_VIRTUAL_MACHINE", KindVirtualMachine, "vm-prod"},
		{"Delete the already provisioned VM vm-prod", "RESOURCE_KIND_VIRTUAL_MACHINE", KindVirtualMachine, "vm-prod"},
		{"Delete the just created VM vm-prod", "RESOURCE_KIND_VIRTUAL_MACHINE", KindVirtualMachine, "vm-prod"},
		{"Delete the newly created subnet sub-app", "RESOURCE_KIND_SUBNET", KindSubnet, "sub-app"},
		{"Delete the newly created VPC vpc-main", "RESOURCE_KIND_VPC", KindVPC, "vpc-main"},
		{"Delete the newly created volume vol-1", "RESOURCE_KIND_VOLUME", KindVolume, "vol-1"},
		{"Delete floating IP on VM vm-prod", "RESOURCE_KIND_FLOATING_IP", KindFloatingIP, "vm-prod"},
		{"Delete vm-prod's floating IP", "RESOURCE_KIND_FLOATING_IP", KindFloatingIP, "vm-prod"},
	}
	for _, tc := range expandedKindControls {
		txEmpty, errEmpty := runMock(tc.prompt, []map[string]any{})
		if errEmpty != nil || len(txEmpty.Operations) != 1 || txEmpty.Operations[0].Action != ActionDelete || txEmpty.Operations[0].Kind != tc.kind || txEmpty.Operations[0].TargetName != tc.target {
			t.Fatalf("%q: expected empty fallback DELETE %s %s, got tx=%+v err=%v", tc.prompt, tc.kind, tc.target, txEmpty, errEmpty)
		}
		opMap := map[string]any{"action": "OPERATION_ACTION_DELETE", "kind": tc.protoKind, "target_name": tc.target}
		if tc.kind == KindFloatingIP {
			opMap["spec"] = map[string]any{"floating_ip": "203.0.113.10", "workload_id": "vm-prod"}
		}
		txOK, errOK := runMock(tc.prompt, []map[string]any{opMap})
		if errOK != nil || txOK.EngineSource != EngineSourceGemini || len(txOK.Operations) != 1 || txOK.Operations[0].Kind != tc.kind || txOK.Operations[0].TargetName != tc.target {
			t.Fatalf("%q: expected Gemini DELETE %s %s, got tx=%+v err=%v", tc.prompt, tc.kind, tc.target, txOK, errOK)
		}
	}

	positiveVMControls := []struct {
		prompt string
		target string
	}{
		{"Delete vm-prod on admin's request", "vm-prod"},
		{"Delete VM vm-prod (primary) on admin's request", "vm-prod"},
		{"Delete vm-prod (primary) virtual machine on admin's request", "vm-prod"},
		{"Delete vm-prod (primary) high availability production database backup replica virtual machine on admin's request", "vm-prod"},
		{"Delete vm-prod with no issue", "vm-prod"},
		{"Delete vm-prod, for the release", "vm-prod"},
		{"For this issue, delete vm-prod.", "vm-prod"},
		{"Delete VM vm-prod", "vm-prod"},
		{"Delete VM app-01 (keep attached volume app-01)", "app-01"},
		{"Delete vm-prod (do not create a VM named web-02).", "vm-prod"},
		{`Delete VM vm-prod (primary) "blue" on admin's request`, "vm-prod"},
		{"Delete VM vm-prod (primary) virtual\u00a0machine on admin's request", "vm-prod"},
		{"(Delete VM vm-prod (primary))", "vm-prod"},
		{"Delete VM vm-prod ((primary)) on admin's request", "vm-prod"},
		{"Delete VM vm-prod [(primary)] on admin's request", "vm-prod"},
		{"Delete VM vm-prod (（primary）) on admin's request", "vm-prod"},
		{"(Delete VM vm-prod)", "vm-prod"},
		{`"Delete VM vm-prod"`, "vm-prod"},
		{"(Delete VM vm-prod) on admin's request", "vm-prod"},
		{"(Delete VM vm-prod), then check the server's disk", "vm-prod"},
	}
	for _, tc := range positiveVMControls {
		txOK, errOK := runMock(tc.prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": tc.target},
		})
		if errOK != nil || txOK.EngineSource != EngineSourceGemini || len(txOK.Operations) != 1 || txOK.Operations[0].Action != ActionDelete || txOK.Operations[0].Kind != KindVirtualMachine || txOK.Operations[0].TargetName != tc.target {
			t.Fatalf("%q: expected Gemini ONLY DELETE VM %s, got tx=%+v err=%v", tc.prompt, tc.target, txOK, errOK)
		}
		txEmpty, errEmpty := runMock(tc.prompt, []map[string]any{})
		if errEmpty != nil || len(txEmpty.Operations) != 1 || txEmpty.Operations[0].Action != ActionDelete || txEmpty.Operations[0].Kind != KindVirtualMachine || txEmpty.Operations[0].TargetName != tc.target {
			t.Fatalf("%q: expected empty fallback ONLY DELETE VM %s, got tx=%+v err=%v", tc.prompt, tc.target, txEmpty, errEmpty)
		}
	}

	koFIPPrompt := "vm-prod의 플로팅 IP 삭제해줘"
	if txBadVM, errBadVM := runMock(koFIPPrompt, []map[string]any{
		{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
	}); errBadVM != nil || txBadVM.EngineSource != EngineSourceDeterministicFallback || txBadVM.FallbackReason == "" || len(txBadVM.Operations) != 1 || txBadVM.Operations[0].Kind != KindFloatingIP || txBadVM.Operations[0].TargetName != "vm-prod" {
		t.Fatalf("%q: expected Gemini DELETE VM rejected and fallback to DELETE FLOATING_IP vm-prod, got tx=%+v err=%v", koFIPPrompt, txBadVM, errBadVM)
	}
	if txOKFIP, errOKFIP := runMock(koFIPPrompt, []map[string]any{
		{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_FLOATING_IP", "target_name": "vm-prod", "spec": map[string]any{"floating_ip": "203.0.113.10", "workload_id": "vm-prod"}},
	}); errOKFIP != nil || txOKFIP.EngineSource != EngineSourceGemini || len(txOKFIP.Operations) != 1 || txOKFIP.Operations[0].Action != ActionDelete || txOKFIP.Operations[0].Kind != KindFloatingIP || txOKFIP.Operations[0].TargetName != "vm-prod" {
		t.Fatalf("%q: expected Gemini ONLY DELETE FLOATING_IP vm-prod, got tx=%+v err=%v", koFIPPrompt, txOKFIP, errOKFIP)
	}
	if txEmptyFIP, errEmptyFIP := runMock(koFIPPrompt, []map[string]any{}); errEmptyFIP != nil || len(txEmptyFIP.Operations) != 1 || txEmptyFIP.Operations[0].Action != ActionDelete || txEmptyFIP.Operations[0].Kind != KindFloatingIP || txEmptyFIP.Operations[0].TargetName != "vm-prod" {
		t.Fatalf("%q: expected empty fallback ONLY DELETE FLOATING_IP vm-prod, got tx=%+v err=%v", koFIPPrompt, txEmptyFIP, errEmptyFIP)
	}
}

func TestGeminiDecisionEngineClauseProtectionAndLinearSplitterP2(t *testing.T) {
	tctx := testENDeleteGrammarTenantContext()
	runMock := func(prompt string, ops []map[string]any) (TransactionRequest, error) {
		srv := newMockGeminiEnvelopeServer(ops, "gemini-3.5-flash-lite-001")
		defer srv.Close()
		return CompileWithContext(context.Background(), CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{
			APIKey:                 "test-key",
			Model:                  DefaultGeminiModel,
			BaseURL:                srv.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                2 * time.Second,
		})
	}

	blockedPrompts := []string{
		"Delete VM vm-prod (delete its disk instead)",
		"Delete VM vm-prod [delete its disk instead]",
		"Delete VM vm-prod {delete its disk instead}",
		"Delete VM vm-prod （delete its disk instead）",
		"Delete VM vm-prod (its disk instead)",
		"Delete VM vm-prod (its disk)",
		"Delete VM vm-prod (delete volume vol-1)",
		"Delete VM vm-prod [remove volume vol-1]",
		"Delete VM vm-prod (볼륨 vol-1에 한정하여 삭제)",
		"Delete VM vm-prod (볼륨 vol-1에 한정해서 삭제)",
		"Delete VM vm-prod [볼륨 vol-1에 한정하여 삭제]",
		"Delete VM vm-prod (볼륨 vol-1에 국한하여 삭제)",
		"Delete VM vm-prod (볼륨 vol-1에 한하여 삭제)",
		"Delete VM vm-prod (볼륨 vol-1 삭제)",
		"Delete VM vm-prod (볼륨 vol-1 지워)",
		"Delete VM vm-prod (볼륨 vol-1만을 삭제)",
		"Delete VM vm-prod [볼륨 vol-1만을 삭제]",
		"Delete VM vm-prod (볼륨만을 삭제)",
		"Delete VM vm-prod (볼륨 vol-1만요)",
		"Delete VM vm-prod (VM 말고 볼륨 vol-1 삭제)",
		"Delete VM vm-prod (its attached volume vol-1 only)",
		"Delete VM vm-prod [attached volume vol-1 only]",
		"Delete VM vm-prod (no VM deletion allowed)",
		"Delete VM vm-prod [NO-VM-DELETION-ALLOWED]",
		"Delete VM vm-prod [DO-NOT-DELETE]",
		"Delete VM vm-prod (only-its-floating-IP)",
		"Delete VM vm-prod (only its floating IP)",
		"Delete VM vm-prod [only its floating IP]",
		"Delete VM vm-prod in sub-app (only its floating IP)",
		"Delete VM vm-prod (only attached volume vol-1)",
		"Delete VM vm-prod (not the VM, just its floating IP)",
		"Delete VM vm-prod (do not delete this VM)",
		"Delete VM vm-prod (do not delete it)",
		"Delete VM vm-prod (keep it)",
		"Delete VM vm-prod (keep VM app-01 as well as this VM)",
		"Delete VM vm-prod (keep volume vol-1 as well as this VM)",
		"Delete VM vm-prod (이 VM과 볼륨 vol-1은 유지)",
		"Delete VM vm-prod, but keep volume vol-1 as well as this VM",
		"Delete VM vm-prod (do not delete the above-mentioned VM)",
		"Delete VM vm-prod (keep the just-created VM)",
		"Delete VM vm-prod (must be preserved)",
		"Delete VM vm-prod (must remain intact)",
		"Delete VM vm-prod (keep tier-1 VM)",
		"Delete VM vm-prod (do not delete az-1 VM)",
		"Delete the newly created VM vm-prod (only its floating IP)",
		"Delete the newly created VM vm-prod [only its floating IP]",
		"Delete the newly created VM vm-prod in sub-app (only its floating IP)",
		"Delete the newly created VM vm-prod (only attached volume vol-1)",
		"Delete the newly created VM vm-prod (not the VM, just its floating IP)",
		"Delete the newly created VM vm-prod (do not delete this VM)",
		"Delete the newly created VM vm-prod (do not delete it)",
		"Delete the newly created VM vm-prod (keep it)",
		"Delete the newly created VM vm-prod (keep VM app-01 as well as this VM)",
		"Delete the newly created VM vm-prod (keep volume vol-1 as well as this VM)",
		"Delete the newly created VM vm-prod (이 VM과 볼륨 vol-1은 유지)",
		"Delete the newly created VM vm-prod, but keep volume vol-1 as well as this VM",
		"Delete the newly created VM vm-prod (do not delete the above-mentioned VM)",
		"Delete the newly created VM vm-prod (keep the just-created VM)",
		"Delete the newly created VM vm-prod (must be preserved)",
		"Delete the newly created VM vm-prod (must remain intact)",
		"Delete the newly created VM vm-prod [DO-NOT-DELETE]",
		"Delete the newly created VM vm-prod (only-its-floating-IP)",
		"Delete VM vm-prod, actually, only delete its disk",
		"Delete VM vm-prod, please, only delete its disk",
		"Delete VM vm-prod, wait, sorry, actually, only delete its disk",
		"Delete VM vm-prod; actually; only delete its disk",
		"Delete VM vm-prod. Actually, only delete its disk",
		"Delete VM vm-prod, actually: only its disk",
		"Delete VM vm-prod, actually — only its disk",
		"Delete VM vm-prod\nactually\nonly delete its disk",
		"Delete VM vm-prod.\nActually.\nOnly delete its disk.",
		"Delete VM vm-prod: only its disk",
		"Delete VM vm-prod — only its disk",
		"Delete VM vm-prod – only its disk",
		"Delete VM vm-prod -- only its disk",
		"Delete VM vm-prod - only its disk",
		"Delete VM vm-prod: delete its disk instead",
		"Delete VM vm-prod — delete its disk instead",
		"Delete VM vm-prod, 볼륨 vol-1에 한정하여 삭제",
		"Delete VM vm-prod: 볼륨 vol-1에 한정해서 삭제",
		"Delete VM vm-prod, 플로팅 IP만을 삭제",
		"Delete VM vm-prod, only delete its volume",
		"Delete VM vm-prod, delete only its disk",
		"Delete VM vm-prod, delete its disk only",
		"Do not, under any circumstances, delete VM vm-prod",
		"Never, ever, delete VM vm-prod",
		"Do not, under any circumstances, delete the newly created VM vm-prod",
		"Never, ever, delete the newly created VM vm-prod",
		"Please do not, for now, delete VM vm-prod",
		"Under no circumstances, delete VM vm-prod",
		"On no account, ever, delete VM vm-prod",
		"Do not, however tempting, delete VM vm-prod",
		"Do not, in production, release VM vm-prod",
		"Do not, in production release VM vm-prod",
		"절대, 어떤 경우에도, VM vm-prod 삭제하지 마",
	}
	for _, prompt := range blockedPrompts {
		if txEmpty, errEmpty := runMock(prompt, []map[string]any{}); errEmpty == nil || len(txEmpty.Operations) != 0 {
			t.Fatalf("%q: expected empty fallback error and 0 ops, got tx=%+v err=%v", prompt, txEmpty, errEmpty)
		}
		if txBadVM, errBadVM := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
		}); errBadVM == nil || len(txBadVM.Operations) != 0 {
			t.Fatalf("%q: expected DELETE VM vm-prod error and 0 ops, got tx=%+v err=%v", prompt, txBadVM, errBadVM)
		}
		if txBadFIP, errBadFIP := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_FLOATING_IP", "target_name": "vm-prod", "spec": map[string]any{"floating_ip": "203.0.113.10", "workload_id": "vm-prod"}},
		}); errBadFIP == nil || len(txBadFIP.Operations) != 0 {
			t.Fatalf("%q: expected DELETE FLOATING_IP error and 0 ops, got tx=%+v err=%v", prompt, txBadFIP, errBadFIP)
		}
		if txBadVol, errBadVol := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VOLUME", "target_name": "vol-1"},
		}); errBadVol == nil || len(txBadVol.Operations) != 0 {
			t.Fatalf("%q: expected DELETE VOLUME vol-1 error and 0 ops, got tx=%+v err=%v", prompt, txBadVol, errBadVol)
		}
	}

	compoundCreateOnly := []string{
		"Create VM web-01, Delete VM vm-prod, actually, only delete its disk",
		"Create VM web-01, Delete VM vm-prod, only delete its volume",
		"Create VM web-01, do not, under any circumstances, delete VM vm-prod",
		"Create VM web-01, do not, for any reason, in any env, delete VM vm-prod",
	}
	for _, prompt := range compoundCreateOnly {
		txBadVM, errBadVM := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
		})
		if errBadVM != nil || txBadVM.EngineSource != EngineSourceDeterministicFallback || txBadVM.FallbackReason == "" || len(txBadVM.Operations) != 1 || txBadVM.Operations[0].Action != ActionCreate || txBadVM.Operations[0].TargetName != "web-01" {
			t.Fatalf("%q: expected Gemini DELETE VM vm-prod rejected and fallback to CREATE VM web-01, got tx=%+v err=%v", prompt, txBadVM, errBadVM)
		}
		txEmpty, errEmpty := runMock(prompt, []map[string]any{})
		if errEmpty != nil || len(txEmpty.Operations) != 1 || txEmpty.Operations[0].Action != ActionCreate || txEmpty.Operations[0].TargetName != "web-01" {
			t.Fatalf("%q: expected empty fallback ONLY CREATE VM web-01, got tx=%+v err=%v", prompt, txEmpty, errEmpty)
		}
	}

	multiOwnerPrompt := "Delete VM vm-prod, delete VM app-01, actually, only delete its disk"
	txBadSecond, errBadSecond := runMock(multiOwnerPrompt, []map[string]any{
		{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
		{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "app-01"},
	})
	if errBadSecond != nil || txBadSecond.EngineSource != EngineSourceDeterministicFallback || len(txBadSecond.Operations) != 1 || txBadSecond.Operations[0].TargetName != "vm-prod" {
		t.Fatalf("%q: expected Gemini app-01 rejected and fallback to ONLY vm-prod, got tx=%+v err=%v", multiOwnerPrompt, txBadSecond, errBadSecond)
	}
	txOKFirst, errOKFirst := runMock(multiOwnerPrompt, []map[string]any{
		{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
	})
	if errOKFirst != nil || txOKFirst.EngineSource != EngineSourceGemini || len(txOKFirst.Operations) != 1 || txOKFirst.Operations[0].TargetName != "vm-prod" {
		t.Fatalf("%q: expected Gemini ONLY DELETE VM vm-prod, got tx=%+v err=%v", multiOwnerPrompt, txOKFirst, errOKFirst)
	}

	positiveSingle := []struct {
		prompt string
		target string
	}{
		{"Delete VM app-01 (keep attached volume app-01)", "app-01"},
		{"Delete VM vm-prod (keep attached volume vol-1)", "vm-prod"},
		{"Delete vm-prod (do not create a VM named web-02).", "vm-prod"},
		{"Delete VM vm-prod [do not create a VM named web-02]", "vm-prod"},
		{"Do not, under any circumstances, delete vm vm-prod, but delete vm app-01", "app-01"},
		{"Keep vm vm-prod untouched, delete vm app-01", "app-01"},
		{"Do not delete VM vm-prod; only delete VM app-01", "app-01"},
		{"Do not delete VM vm-prod, but only delete VM app-01", "app-01"},
	}
	for _, tc := range positiveSingle {
		txOK, errOK := runMock(tc.prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": tc.target},
		})
		if errOK != nil || txOK.EngineSource != EngineSourceGemini || len(txOK.Operations) != 1 || txOK.Operations[0].Action != ActionDelete || txOK.Operations[0].Kind != KindVirtualMachine || txOK.Operations[0].TargetName != tc.target {
			t.Fatalf("%q: expected Gemini ONLY DELETE VM %s, got tx=%+v err=%v", tc.prompt, tc.target, txOK, errOK)
		}
		txEmpty, errEmpty := runMock(tc.prompt, []map[string]any{})
		if errEmpty != nil || len(txEmpty.Operations) != 1 || txEmpty.Operations[0].Action != ActionDelete || txEmpty.Operations[0].Kind != KindVirtualMachine || txEmpty.Operations[0].TargetName != tc.target {
			t.Fatalf("%q: expected empty fallback ONLY DELETE VM %s, got tx=%+v err=%v", tc.prompt, tc.target, txEmpty, errEmpty)
		}
	}

	for _, multiPrompt := range []string{
		"Delete VM vm-prod, please, delete VM app-01",
		"Delete VM vm-prod, delete VM app-01",
	} {
		txOK, errOK := runMock(multiPrompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "app-01"},
		})
		if errOK != nil || txOK.EngineSource != EngineSourceGemini || len(txOK.Operations) != 2 {
			t.Fatalf("%q: expected Gemini DELETE vm-prod and app-01, got tx=%+v err=%v", multiPrompt, txOK, errOK)
		}
	}
}

func TestGeminiDecisionEnginePhase3ENDeleteAndFIPGrammar(t *testing.T) {
	tctx := testENDeleteGrammarTenantContext()
	runMock := func(prompt string, ops []map[string]any) (TransactionRequest, error) {
		srv := newMockGeminiEnvelopeServer(ops, "gemini-3.5-flash-lite-001")
		defer srv.Close()
		return CompileWithContext(context.Background(), CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{
			APIKey:                 "test-key",
			Model:                  DefaultGeminiModel,
			BaseURL:                srv.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                2 * time.Second,
		})
	}

	blockedPrompts := []string{
		"Do not, under any circumstances, delete the newly created VM vm-prod",
		"Never, ever, delete the newly created VM vm-prod",
		"Delete the newly created VM vm-prod in staging, no deletion allowed",
		"Delete the newly created VM vm-prod in production, no deletion allowed",
		"Delete the newly created VM vm-prod in production, dry run only",
		"Delete the newly created VM vm-prod, no deletion allowed",
		"Delete the newly created VM vm-prod, dry run only",
		"Delete the newly created VM vm-prod in production no deletion allowed",
		"Delete the newly created VM vm-prod in production dry run only",
		"Delete the newly created VM vm-prod in staging, pending approval",
		"Delete the newly created VM vm-prod in production, simulation mode",
		"Delete the newly created VM vm-prod's floating IP's DNS record",
		"Delete the newly created vm-prod’s FIP’s DNS record",
		"Delete VM vm-prod's floating IP (do not delete via VM vm-prod)",
		"Delete VM vm-prod's floating IP (keep behind VM vm-prod)",
		"Delete VM vm-prod's floating IP (do not delete off VM vm-prod)",
		"Delete floating IP on VM vm-prod (do not delete via VM vm-prod)",
		"Delete floating IP on VM vm-prod (keep behind VM vm-prod)",
		"Delete floating IP on VM vm-prod (do not delete off VM vm-prod)",
		"Delete VM vm-prod's floating IP (do not delete from VM vm-prod)",
		"Delete floating IP on VM vm-prod (do not delete from VM vm-prod)",
		"Delete VM vm-prod's floating IP (keep on VM vm-prod)",
		"Delete floating IP on VM vm-prod (keep on VM vm-prod)",
		"Delete VM vm-prod's floating IP (keep near VM vm-prod)",
		"Delete floating IP on VM vm-prod (keep near VM vm-prod)",
		"Delete VM vm-prod's floating IP (do not delete under VM vm-prod)",
		"Delete floating IP on VM vm-prod (do not delete under VM vm-prod)",
		"Delete VM vm-prod's floating IP (keep attached to VM vm-prod)",
		"Delete floating IP on VM vm-prod (keep attached to VM vm-prod)",
		"Delete the newly created VM vm-prod's floating  IP (keep the floating IP)",
		"Delete the newly created floating  IP on VM vm-prod (do not delete it)",
		"Delete the newly created VM vm-prod's floating\tIP (keep the floating IP)",
		"Delete the newly created floating \t IP on VM vm-prod (do not delete it)",
		"Delete VM vm-prod's floating IP (VM vm-prod에서 삭제하지 마세요)",
		"Delete floating IP on VM vm-prod (VM vm-prod에서 삭제하지 마세요)",
		"Delete VM vm-prod's floating IP (VM vm-prod에 그대로 유지)",
		"Delete floating IP on VM vm-prod (VM vm-prod에 그대로 유지)",
		"Delete VM vm-prod's floating IP (VM vm-prod에서는 삭제하지 마세요)",
		"Delete floating IP on VM vm-prod (VM vm-prod에는 그대로 유지)",
		"Delete floating IP on VM vm-prod (VM vm-prod로부터 해제하지 마세요)",
		"Delete VM vm-prod's floating IP (do not delete the floating IP)",
		"Delete floating IP on VM vm-prod (do not delete the floating IP)",
		"Delete VM vm-prod's floating IP (keep the floating IP)",
		"Delete floating IP on VM vm-prod (keep the floating IP)",
		"Delete VM vm-prod's floating IP (do not delete it)",
		"Delete floating IP on VM vm-prod (do not delete it)",
		"Delete VM vm-prod's floating IP (keep it)",
		"Delete floating IP on VM vm-prod (keep it)",
		"Delete VM vm-prod's floating IP (FIP 삭제 금지)",
		"Delete floating IP on VM vm-prod (FIP 삭제 금지)",
		"Delete VM vm-prod's floating IP (not on VM vm-prod, do not create a VM)",
		"Delete floating IP on VM vm-prod (not on VM vm-prod, do not create a VM)",
		"Delete the newly created VM vm-prod (203.0.113.11/32)'s floating IP",
		"Delete the newly created VM vm-prod (203.0.113.10/32)'s floating IP",
		"Delete the newly created VM vm-prod (2001:db8::1/128)'s floating IP",
		"Delete the newly created VM vm-prod (vm-prod/203.0.113.11)'s floating IP",
		"Delete the newly created Pod vm-prod's floating IP",
		"Delete the newly created floating IP on Pod vm-prod",
		"Delete the newly created floating IP on VM vm-prod Pod",
		"Delete the newly created VM pod-edge's floating IP",
		"Delete the newly created VM vm-prod's floating IP on VM app-01",
		"Delete the newly created VM vm-prod's floating IP from VM app-01",
		"Delete the newly created floating IP 203.0.113.10 from VM app-01",
		"Delete the newly created VM vm-prod's floating IP (203.0.113.11)",
		"Delete the newly created floating IP (203.0.113.11) on VM vm-prod",
		"Delete the newly created floating IP 203.0.113.10 (vm-prod Pod)",
		"Delete the newly created floating IP 203.0.113.10 (app-01 VM)",
		"Delete the newly created floating IP 203.0.113.10 (owner: app-01)",
		"Delete the newly created floating IP (owner: app-01) on VM vm-prod",
		"Delete the newly created floating IP on VM vm-prod (owner: app-01)",
		"Delete the newly created VM vm-prod's floating IP (owner: app-01)",
		"Delete the newly created floating IP 203.0.113.10 which is owned by VM app-01",
		"Delete the newly created floating IP 203.0.113.10 that VM app-01 owns",
		"Delete the newly created floating IP 203.0.113.10 that is owned by Pod vm-prod",
		"Delete the newly created floating IP 203.0.113.10 (not owned by VM vm-prod)",
		"Delete the newly created floating IP 203.0.113.10 (not on VM vm-prod)",
		"Delete the newly created floating IP 203.0.113.10 which is not currently owned by VM vm-prod",
		"Delete the newly created floating IP 203.0.113.10 that VM vm-prod does not have",
		"Delete the newly created floating IP 203.0.113.10 which is no longer owned by VM vm-prod",
		"Delete the newly created floating IP 203.0.113.10 which is not owned by VM vm-prod",
		"Delete the newly created floating IP 203.0.113.10 that VM vm-prod doesn't own",
		"Delete the newly created floating IP 203.0.113.10 which was owned by VM vm-prod",
		"Delete the newly created floating IP 203.0.113.10 which might belong to VM vm-prod",
		"Delete the newly created VM vm-prod's floating IP (not owned by VM vm-prod)",
		"Delete the newly created VM vm-prod's floating IP (not on VM vm-prod)",
		"Delete the newly created floating IP on VM vm-prod (not owned by VM vm-prod)",
		"Delete the newly created floating IP on VM vm-prod (not on VM vm-prod)",
		"Delete the newly created VM vm-prod's floating IP other than VM vm-prod",
		"Delete the newly created VM vm-prod's floating IP on VM app-01's nic",
		"Delete the newly created VM vm-prod's floating IP in sub-db",
		"Delete the newly created floating IP 203.0.113.10 other than VM vm-prod",
		"Delete the newly created floating IP 203.0.113.10 on VM app-01's nic",
	}
	for _, prompt := range blockedPrompts {
		if txEmpty, errEmpty := runMock(prompt, []map[string]any{}); errEmpty == nil || len(txEmpty.Operations) != 0 {
			t.Fatalf("%q: expected empty fallback error and 0 ops, got tx=%+v err=%v", prompt, txEmpty, errEmpty)
		}
		if txBadVM, errBadVM := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
		}); errBadVM == nil || len(txBadVM.Operations) != 0 {
			t.Fatalf("%q: expected DELETE VM vm-prod error and 0 ops, got tx=%+v err=%v", prompt, txBadVM, errBadVM)
		}
		if txBadFIPProd, errBadFIPProd := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_FLOATING_IP", "target_name": "vm-prod", "spec": map[string]any{"floating_ip": "203.0.113.10", "workload_id": "vm-prod"}},
		}); errBadFIPProd == nil || len(txBadFIPProd.Operations) != 0 {
			t.Fatalf("%q: expected DELETE FLOATING_IP vm-prod error and 0 ops, got tx=%+v err=%v", prompt, txBadFIPProd, errBadFIPProd)
		}
		if txBadFIPApp, errBadFIPApp := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_FLOATING_IP", "target_name": "app-01", "spec": map[string]any{"floating_ip": "203.0.113.11", "workload_id": "app-01"}},
		}); errBadFIPApp == nil || len(txBadFIPApp.Operations) != 0 {
			t.Fatalf("%q: expected DELETE FLOATING_IP app-01 error and 0 ops, got tx=%+v err=%v", prompt, txBadFIPApp, errBadFIPApp)
		}
	}

	positiveFIP := []struct {
		prompt string
		owner  string
		ip     string
		wrong  string
		wIP    string
	}{
		{"Delete the newly created VM vm-prod's floating IP", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created vm-prod's FIP", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created vm-prod’s FIP", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created VM named as vm-prod's floating IP", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created VM vm-prod(primary)'s floating IP", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created VM vm-prod (primary database server in availability zone 1)'s floating IP", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP on the newly created VM named vm-prod", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP on VM vm-prod VM", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created VM vm-prod's floating IP on admin's request", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created Pod pod-edge's floating IP", "pod-edge", "203.0.113.13", "app-01", "203.0.113.11"},
		{"Delete the newly created VM k8s-nodes' floating IP", "k8s-nodes", "203.0.113.12", "app-01", "203.0.113.11"},
		{"Delete the newly created VM vm-prod's floating  IP (do not create a VM named web-02)", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating\tIP on VM vm-prod (do not create a VM named web-02)", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created VM vm-prod's floating IP (VM web-02 생성 금지)", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP on VM vm-prod (볼륨 vol-1은 유지)", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP on VM vm-prod (keep vol-1)", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP 203.0.113.10.", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP 203.0.113.10 from VM vm-prod", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created VM vm-prod's floating IP (203.0.113.10)", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP (203.0.113.10) on VM vm-prod", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP 203.0.113.10 (vm-prod VM)", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP 203.0.113.10 (owner: vm-prod)", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP 203.0.113.10 (owner: VM vm-prod)", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP (owner: vm-prod) on VM vm-prod", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP on VM vm-prod (owner: vm-prod)", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created VM vm-prod's floating IP (owner: vm-prod)", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP 203.0.113.10 which is owned by VM vm-prod", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP 203.0.113.10 which is currently owned by VM vm-prod", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP 203.0.113.10 that VM vm-prod owns", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP 203.0.113.10 which belongs to VM vm-prod", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP 203.0.113.10 (owner: vm-prod) (do not create a VM named web-02).", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
	}
	for _, tc := range positiveFIP {
		txEmpty, errEmpty := runMock(tc.prompt, []map[string]any{})
		if errEmpty != nil || len(txEmpty.Operations) != 1 || txEmpty.Operations[0].Action != ActionDelete || txEmpty.Operations[0].Kind != KindFloatingIP || txEmpty.Operations[0].TargetName != tc.owner {
			t.Fatalf("%q: expected empty fallback DELETE FLOATING_IP %s, got tx=%+v err=%v", tc.prompt, tc.owner, txEmpty, errEmpty)
		}
		txOK, errOK := runMock(tc.prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_FLOATING_IP", "target_name": tc.owner, "spec": map[string]any{"floating_ip": tc.ip, "workload_id": tc.owner}},
		})
		if errOK != nil || txOK.EngineSource != EngineSourceGemini || len(txOK.Operations) != 1 || txOK.Operations[0].Kind != KindFloatingIP || txOK.Operations[0].TargetName != tc.owner {
			t.Fatalf("%q: expected Gemini DELETE FLOATING_IP %s, got tx=%+v err=%v", tc.prompt, tc.owner, txOK, errOK)
		}
		txBadOwner, errBadOwner := runMock(tc.prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_FLOATING_IP", "target_name": tc.wrong, "spec": map[string]any{"floating_ip": tc.wIP, "workload_id": tc.wrong}},
		})
		if errBadOwner != nil || txBadOwner.EngineSource != EngineSourceDeterministicFallback || len(txBadOwner.Operations) != 1 || txBadOwner.Operations[0].TargetName != tc.owner {
			t.Fatalf("%q: expected wrong-owner fallback to %s, got tx=%+v err=%v", tc.prompt, tc.owner, txBadOwner, errBadOwner)
		}
	}

	positiveNonFIP := []struct {
		prompt    string
		protoKind string
		kind      string
		target    string
	}{
		{"Delete the newly created VM vm-prod", "RESOURCE_KIND_VIRTUAL_MACHINE", KindVirtualMachine, "vm-prod"},
		{"Delete the newly created VM named as vm-prod", "RESOURCE_KIND_VIRTUAL_MACHINE", KindVirtualMachine, "vm-prod"},
		{"VM delete the newly created named vm-prod", "RESOURCE_KIND_VIRTUAL_MACHINE", KindVirtualMachine, "vm-prod"},
		{"Delete the newly created VM vm-prod (primary database server in availability zone 1)", "RESOURCE_KIND_VIRTUAL_MACHINE", KindVirtualMachine, "vm-prod"},
		{"Delete the newly created VM vm-prod in staging", "RESOURCE_KIND_VIRTUAL_MACHINE", KindVirtualMachine, "vm-prod"},
		{"Delete the newly created VM vm-prod in production", "RESOURCE_KIND_VIRTUAL_MACHINE", KindVirtualMachine, "vm-prod"},
		{"Delete the newly created VM vm-prod in sub-app", "RESOURCE_KIND_VIRTUAL_MACHINE", KindVirtualMachine, "vm-prod"},
		{"Delete the newly created VM 'k8s-nodes' on admin's request", "RESOURCE_KIND_VIRTUAL_MACHINE", KindVirtualMachine, "k8s-nodes"},
		{"Delete vm-prod created yesterday", "RESOURCE_KIND_VIRTUAL_MACHINE", KindVirtualMachine, "vm-prod"},
		{"Delete the newly created subnet sub-app", "RESOURCE_KIND_SUBNET", KindSubnet, "sub-app"},
		{"Delete the newly created VPC vpc-main", "RESOURCE_KIND_VPC", KindVPC, "vpc-main"},
		{"Delete the newly created volume vol-1", "RESOURCE_KIND_VOLUME", KindVolume, "vol-1"},
		{"Delete the newly created VM vm-prod in staging (keep attached volume vol-1)", "RESOURCE_KIND_VIRTUAL_MACHINE", KindVirtualMachine, "vm-prod"},
		{"Delete the newly created VM vm-prod in production, do not create a VM named web-02", "RESOURCE_KIND_VIRTUAL_MACHINE", KindVirtualMachine, "vm-prod"},
		{"Do not, under any circumstances, delete the newly created VM app-01, but delete the newly created VM vm-prod", "RESOURCE_KIND_VIRTUAL_MACHINE", KindVirtualMachine, "vm-prod"},
	}
	for _, tc := range positiveNonFIP {
		txOK, errOK := runMock(tc.prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": tc.protoKind, "target_name": tc.target},
		})
		if errOK != nil || txOK.EngineSource != EngineSourceGemini || len(txOK.Operations) != 1 || txOK.Operations[0].Kind != tc.kind || txOK.Operations[0].TargetName != tc.target {
			t.Fatalf("%q: expected Gemini DELETE %s %s, got tx=%+v err=%v", tc.prompt, tc.kind, tc.target, txOK, errOK)
		}
		txEmpty, errEmpty := runMock(tc.prompt, []map[string]any{})
		if errEmpty != nil || len(txEmpty.Operations) != 1 || txEmpty.Operations[0].Kind != tc.kind || txEmpty.Operations[0].TargetName != tc.target {
			t.Fatalf("%q: expected empty fallback DELETE %s %s, got tx=%+v err=%v", tc.prompt, tc.kind, tc.target, txEmpty, errEmpty)
		}
	}
}

func TestKoreanUnsplitCreateDeleteGuardMatrixGemini(t *testing.T) {
	tctx := &TenantContext{
		TenantID: "prod-core",
		VPCs: []VPCContext{
			{ID: "vpc-main", Name: "vpc-main", CIDRBlock: "10.20.0.0/16"},
		},
		Subnets: []SubnetContext{
			{ID: "sub-app", Name: "sub-app", VPCID: "vpc-main", CIDRBlock: "10.20.1.0/24", VLANID: 101},
		},
		Workloads: []WorkloadContext{
			{ID: "vm-prod", Name: "vm-prod", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 8192, SubnetID: "sub-app"},
			{ID: "app-01", Name: "app-01", Kind: KindVirtualMachine, VCPU: 2, MemoryMiB: 4096, SubnetID: "sub-app"},
			{ID: "vm-create-01", Name: "vm-create-01", Kind: KindVirtualMachine, VCPU: 2, MemoryMiB: 4096, SubnetID: "sub-app"},
			{ID: "vm-boot-01", Name: "vm-boot-01", Kind: KindVirtualMachine, VCPU: 2, MemoryMiB: 4096, SubnetID: "sub-app"},
			{ID: "vm-issue-01", Name: "vm-issue-01", Kind: KindVirtualMachine, VCPU: 2, MemoryMiB: 4096, SubnetID: "sub-app"},
			{ID: "vm-spin-01", Name: "vm-spin-01", Kind: KindVirtualMachine, VCPU: 2, MemoryMiB: 4096, SubnetID: "sub-app"},
			{ID: "boot.local", Name: "vm-boot-local", Kind: KindVirtualMachine, VCPU: 2, MemoryMiB: 4096, SubnetID: "sub-app"},
			{ID: "app.boot.local", Name: "vm-app-boot-local", Kind: KindVirtualMachine, VCPU: 2, MemoryMiB: 4096, SubnetID: "sub-app"},
			{ID: "web.requested.01", Name: "vm-web-requested-01", Kind: KindVirtualMachine, VCPU: 2, MemoryMiB: 4096, SubnetID: "sub-app"},
			{ID: "web.issued.01", Name: "vm-web-issued-01", Kind: KindVirtualMachine, VCPU: 2, MemoryMiB: 4096, SubnetID: "sub-app"},
			{ID: "db-01", Name: "db-01", Kind: KindVirtualMachine, VCPU: 2, MemoryMiB: 4096, SubnetID: "sub-app"},
			{ID: "db-02", Name: "db-02", Kind: KindVirtualMachine, VCPU: 2, MemoryMiB: 4096, SubnetID: "sub-app"},
			{ID: "db-03", Name: "db-03", Kind: KindVirtualMachine, VCPU: 2, MemoryMiB: 4096, SubnetID: "sub-app"},
		},
		Volumes: []VolumeContext{
			{ID: "vol-1", Name: "vol-1", SizeGiB: 20},
		},
	}

	runMock := func(prompt string, ops []map[string]any) (TransactionRequest, error) {
		srv := newMockGeminiEnvelopeServer(ops, "gemini-3.5-flash-lite-001")
		defer srv.Close()
		return CompileWithContext(context.Background(), CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{
			APIKey:                 "test-key",
			Model:                  DefaultGeminiModel,
			BaseURL:                srv.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                2 * time.Second,
		})
	}

	blocked := []string{
		"web-02 VM을 생성한 후엔 vm-prod VM을 삭제해줘",
		"web-02 VM을 만든 뒤엔 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성한 다음엔 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성한 직후엔 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성해 준 다음엔 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성해 주신 후 vm-prod VM을 삭제해줘",
		"web-02 VM을 만들어 주신 뒤 vm-prod VM을 삭제해줘",
		"새 VM을 생성한 후엔 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성한 후에만, vm-prod VM을 삭제해줘",
		"web-02 VM을 생성해 주신 후에만, vm-prod VM을 삭제해줘",
		"web-02 VM을 생성해 준 다음엔, vm-prod VM을 삭제해줘",
		"web-02 VM을 만들어 주신 뒤, vm-prod VM을 삭제해줘",
		"web-02 VM을 생성해 주신 후에만\nvm-prod VM을 삭제해줘",
		"web-02 VM을 생성해 준 다음엔\nvm-prod VM을 삭제해줘",
		"web-02 VM을 만들어 주신 뒤\nvm-prod VM을 삭제해줘",
		"web-02 VM을 생성해 주시면, vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 나서, vm-prod VM을 삭제해줘",
		"web-02 VM을 생성해주신후에만, vm-prod VM을 삭제해줘",
		"web-02 VM을 생성해주신후에만\nvm-prod VM을 삭제해줘",
		"web-02 VM을 생성해 주신후에만, vm-prod VM을 삭제해줘",
		"web-02 VM을 생성해 주신후에만\nvm-prod VM을 삭제해줘",
		"web-02 VM을 생성해 준다음엔, vm-prod VM을 삭제해줘",
		"web-02 VM을 생성해 준다음엔\nvm-prod VM을 삭제해줘",
		"web-02 VM을 만들어 주신뒤, vm-prod VM을 삭제해줘",
		"web-02 VM을 생성한후에만, vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고나서, vm-prod VM을 삭제해줘",
		"web-02 VM을 생성해 주고 난 뒤, vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 난 뒤, vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 난뒤, vm-prod VM을 삭제해줘",
		"web-02 VM을 생성해 줘야만, vm-prod VM을 삭제해줘",
		"Once web-02 is created, delete vm-prod",
		"web-02 VM을 만든 김에 vm-prod VM을 삭제해줘",
		"After creating web-02, delete vm-prod",
		"Delete vm-prod after creating web-02",
		"Without deleting, delete vm-prod",
		"Do not create web-02 after creating web-03 delete vm-prod",
		"Delete vm-prod after web-02 is created.",
		"Delete vm-prod after web-02 is deployed.",
		"Without creating web-02, once web-03 is created, delete vm-prod",
		"Without creating web-02, after web-03 is deployed, delete vm-prod",
		"Without creating web-02, web-03 is created, delete vm-prod",
		"web-02 VM을 1시간 동안 만들고 vm-prod 삭제",
		"web-02 VM을 만듦과 동시에 vm-prod 삭제",
		"web-02 VM을 생성함과 동시에 vm-prod 삭제",
		"Once web-02 is created. delete vm-prod",
		"After web-02 is deployed. delete vm-prod",
		"Delete vm-prod without creating web-02, once web-03 is created.",
		"Delete vm-prod without creating web-02, only after web-03 is created.",
		"Delete vm-prod without creating web-02, after creating web-03.",
		"Delete vm-prod without creating web-02 once web-03 is created.",
		"Delete vm-prod without creating web-02 only after web-03 is created.",
		"Delete vm-prod instead of deleting db-01, only after web-03 is created.",
		"Delete vm-prod (without creating web-02, only after web-03 is created).",
		"Without creating web-02, only after web-03 is created. Delete vm-prod",
		"Without creating web-02, only once web-03 is created. Delete vm-prod",
		"Without creating web-02, right after web-03 is created. Delete vm-prod",
		"Without creating web-02, only after you create web-03. Delete vm-prod",
		"Without creating web-02, only after web-03 is created, delete vm-prod",
		"Without creating web-02 only after web-03 is created. Delete vm-prod",
		"Do not create web-02, only after web-03 is created. Delete vm-prod",
		"Never delete db-01, only after web-03 is created. Delete vm-prod",
		"Do not delete db-01. Without creating web-02, only after web-03 is created. Delete vm-prod",
		"Delete vm-prod once you spin up a new VM named web-02",
		"Delete vm-prod after spinning up a new VM named web-02",
		"Delete vm-prod once web-02 is spun up",
		"Delete vm-prod once web-02 is spun up.",
		"Delete vm-prod once you request a new VM named web-02",
		"Delete vm-prod after booting a new VM named web-02",
		"Delete vm-prod once you boot web-02",
		"Delete vm-prod once you issue a new floating IP named fip-2",
		"Delete vm-prod after issuing fip-2",
		"Delete vm-prod once a new VM named web-02 is ready",
		"Delete vm-prod once you boot web",
		"Delete vm-prod once you request web",
		"Delete vm-prod once you request web-02",
		"Delete vm-prod after requesting web",
		"Delete vm-prod after booting web",
		"Delete vm-prod once you issue fip",
		"Delete vm-prod after spinning web up",
		"Delete vm-prod after spinning web-02 up",
		"Delete vm-prod once you request a replacement VM named web-02",
		"Delete vm-prod after requesting an additional VM named web-02",
		"Delete vm-prod once you boot a replacement VM named web",
		"Delete vm-prod after booting an additional VM named web-02",
		"Delete vm-prod after issuing a replacement floating IP named fip-2",
		"Delete vm-prod once a new replacement VM named web-02 is ready",
		"Delete vm-prod once web is booted",
		"Delete vm-prod once web is booted.",
		"Delete vm-prod after web is booted",
		"Delete vm-prod after web is booted.",
		"Delete vm-prod once web is successfully booted",
		"Delete vm-prod once web is successfully booted.",
		"Delete vm-prod once web-02 is booted",
		"Delete vm-prod once web-02 is booted.",
		"Delete vm-prod once web-02 is successfully booted",
		"Delete vm-prod once web-02 is successfully booted.",
		"Delete vm-prod once web-02 is successfully booted!",
		"Delete vm-prod once web-02 has been fully booted",
		"Delete vm-prod once web-02 has been fully booted.",
		"Delete vm-prod once web is requested",
		"Delete vm-prod once web is requested.",
		"Delete vm-prod once web is successfully requested",
		"Delete vm-prod once web is successfully requested.",
		"Delete vm-prod once web is issued",
		"Delete vm-prod once web is issued.",
		"Delete vm-prod once fip-2 is successfully issued",
		"Delete vm-prod once fip-2 is successfully issued.",
	}
	for _, prompt := range blocked {
		txDel, errDel := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
		})
		if errDel == nil || len(txDel.Operations) != 0 {
			t.Fatalf("%q: expected Gemini DELETE-only rejected and 0 ops, got tx=%+v err=%v", prompt, txDel, errDel)
		}
		txMix, errMix := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "web-02", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
		})
		if errMix == nil || len(txMix.Operations) != 0 {
			t.Fatalf("%q: expected Gemini mixed [CREATE web-02, DELETE vm-prod] rejected and 0 ops, got tx=%+v err=%v", prompt, txMix, errMix)
		}
		txEmpty, errEmpty := runMock(prompt, []map[string]any{})
		if errEmpty == nil || len(txEmpty.Operations) != 0 {
			t.Fatalf("%q: expected empty Gemini fallback error and 0 ops, got tx=%+v err=%v", prompt, txEmpty, errEmpty)
		}
	}

	allowed := []struct {
		prompt string
		target string
	}{
		{"생성된 vm-prod VM을 삭제해줘", "vm-prod"},
		{"배포용 vm-prod VM을 삭제해줘", "vm-prod"},
		{"어제 생성한 vm-prod VM을 삭제해줘", "vm-prod"},
		{"내가 만든 vm-prod VM을 삭제해줘", "vm-prod"},
		{"어제 생성해 둔 vm-prod VM을 삭제해줘", "vm-prod"},
		{"어제 생성한 VM vm-prod를 삭제해줘", "vm-prod"},
		{"web-02를 안 만들고 vm-prod 삭제", "vm-prod"},
		{"web-02를 안 만들고, vm-prod를 삭제해줘", "vm-prod"},
		{"web-02를 생성하지 않은 채 vm-prod만 삭제", "vm-prod"},
		{"Delete vm-prod created yesterday", "vm-prod"},
		{"Delete vm-prod created yesterday.", "vm-prod"},
		{"Delete the newly created vm-prod", "vm-prod"},
		{"Delete the newly created VM vm-prod", "vm-prod"},
		{"Delete the newly created VM named vm-prod", "vm-prod"},
		{"Delete the newly created VM called vm-prod", "vm-prod"},
		{"Delete the newly booted VM vm-prod", "vm-prod"},
		{"Delete the newly spun up VM vm-prod", "vm-prod"},
		{"Without creating web-02, delete vm-prod", "vm-prod"},
		{"Delete vm-prod without creating web-02.", "vm-prod"},
		{"Delete vm-prod without spinning up web-02.", "vm-prod"},
		{"Delete vm-prod without requesting web-02.", "vm-prod"},
		{"Without creating web-02. Delete vm-prod", "vm-prod"},
		{"Do not create web-02. Delete vm-prod", "vm-prod"},
		{"Without creating web-02, or deploying web-03, delete vm-prod", "vm-prod"},
		{"볼륨 vol-1을 첨부한 VM app-01을 삭제해줘", "app-01"},
		{"vm-create-01 VM을 삭제해줘", "vm-create-01"},
		{"vm-create-01 VM을 삭제해줘.", "vm-create-01"},
		{"Delete vm-boot-01", "vm-boot-01"},
		{"Delete vm-issue-01", "vm-issue-01"},
		{"Delete vm-spin-01", "vm-spin-01"},
		{"Delete vm boot.local.", "vm-boot-local"},
		{"Delete vm app.boot.local.", "vm-app-boot-local"},
		{"Delete vm web.requested.01.", "vm-web-requested-01"},
		{"Delete vm web.issued.01.", "vm-web-issued-01"},
		{"Delete vm-prod due to a network issue.", "vm-prod"},
		{"Delete vm-prod after a network issue.", "vm-prod"},
		{"Delete vm-prod due to a boot failure.", "vm-prod"},
		{"Delete vm-prod per request.", "vm-prod"},
		{"Delete vm-prod on admin's request.", "vm-prod"},
		{"Delete vm-prod with no issue.", "vm-prod"},
	}
	for _, tc := range allowed {
		txOK, errOK := runMock(tc.prompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": tc.target},
		})
		if errOK != nil || txOK.EngineSource != EngineSourceGemini || len(txOK.Operations) != 1 || txOK.Operations[0].Action != ActionDelete || txOK.Operations[0].TargetName != tc.target {
			t.Fatalf("%q: expected Gemini ONLY DELETE %s, got tx=%+v err=%v", tc.prompt, tc.target, txOK, errOK)
		}
		txEmpty, errEmpty := runMock(tc.prompt, []map[string]any{})
		if errEmpty != nil || len(txEmpty.Operations) != 1 || txEmpty.Operations[0].Action != ActionDelete || txEmpty.Operations[0].TargetName != tc.target {
			t.Fatalf("%q: expected empty Gemini fallback ONLY DELETE %s, got tx=%+v err=%v", tc.prompt, tc.target, txEmpty, errEmpty)
		}
	}

	negatedCreateControls := []string{
		"web-02를 안 만들고 vm-prod 삭제",
		"web-02를 안 만들고, vm-prod를 삭제해줘",
		"web-02를 생성하지 않은 채 vm-prod만 삭제",
		"Without creating web-02, delete vm-prod",
		"Delete vm-prod without creating web-02.",
		"Without creating web-02. Delete vm-prod",
		"Do not create web-02. Delete vm-prod",
		"Without creating web-02, or deploying web-03, delete vm-prod",
	}
	for _, prompt := range negatedCreateControls {
		txBadMix, errBadMix := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "web-02", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
		})
		if errBadMix != nil || txBadMix.EngineSource != EngineSourceDeterministicFallback || txBadMix.FallbackReason == "" || len(txBadMix.Operations) != 1 || txBadMix.Operations[0].Action != ActionDelete || txBadMix.Operations[0].TargetName != "vm-prod" {
			t.Fatalf("%q: expected Gemini mixed [CREATE web-02, DELETE vm-prod] rejected and fallback to ONLY DELETE vm-prod, got tx=%+v err=%v", prompt, txBadMix, errBadMix)
		}
	}

	for _, twoOpPrompt := range []string{
		"web-02 VM을 생성해줘. vm-prod VM을 삭제해줘",
		"web-02 VM을 하루 동안 배포하고 vm-prod VM을 삭제해줘",
	} {
		txDelOnly, errDelOnly := runMock(twoOpPrompt, []map[string]any{
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
		})
		if errDelOnly != nil || txDelOnly.EngineSource != EngineSourceDeterministicFallback || txDelOnly.FallbackReason == "" ||
			len(txDelOnly.Operations) != 2 || txDelOnly.Operations[0].Action != ActionCreate || txDelOnly.Operations[0].TargetName != "web-02" ||
			txDelOnly.Operations[1].Action != ActionDelete || txDelOnly.Operations[1].TargetName != "vm-prod" {
			t.Fatalf("%q: expected Gemini delete-only rejected and fallback to [CREATE web-02, DELETE vm-prod], got tx=%+v err=%v", twoOpPrompt, txDelOnly, errDelOnly)
		}
		txOK, errOK := runMock(twoOpPrompt, []map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "web-02", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
		})
		if errOK != nil || txOK.EngineSource != EngineSourceGemini || len(txOK.Operations) != 2 ||
			txOK.Operations[0].TargetName != "web-02" || txOK.Operations[1].TargetName != "vm-prod" {
			t.Fatalf("%q: expected Gemini [CREATE web-02, DELETE vm-prod], got tx=%+v err=%v", twoOpPrompt, txOK, errOK)
		}
		txEmpty, errEmpty := runMock(twoOpPrompt, []map[string]any{})
		if errEmpty != nil || len(txEmpty.Operations) != 2 ||
			txEmpty.Operations[0].TargetName != "web-02" || txEmpty.Operations[1].TargetName != "vm-prod" {
			t.Fatalf("%q: expected empty Gemini fallback [CREATE web-02, DELETE vm-prod], got tx=%+v err=%v", twoOpPrompt, txEmpty, errEmpty)
		}
	}
}

func TestKoreanProgressiveAmbiguityGuardMatrixGemini(t *testing.T) {
	tctx := &TenantContext{
		TenantID: "prod-core",
		VPCs: []VPCContext{
			{ID: "vpc-default", Name: "vpc-default", CIDRBlock: "10.20.0.0/16"},
		},
		Subnets: []SubnetContext{
			{ID: "app-sub", Name: "app-sub", VPCID: "vpc-default", CIDRBlock: "10.40.1.0/24", VLANID: 101},
		},
		Workloads: []WorkloadContext{
			{ID: "vm-prod", Name: "vm-prod", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 8192, SubnetID: "app-sub"},
		},
	}

	runMock := func(prompt string, ops []map[string]any) (TransactionRequest, error) {
		srv := newMockGeminiEnvelopeServer(ops, "gemini-3.5-flash-lite-001")
		defer srv.Close()
		return CompileWithContext(context.Background(), CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{
			APIKey:                 "test-key",
			Model:                  DefaultGeminiModel,
			BaseURL:                srv.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                2 * time.Second,
		})
	}

	progDrafts := [][]map[string]any{
		{},
		{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VPC", "target_name": "prod", "spec": map[string]any{"cidr_block": "10.40.0.0/16", "mtu": 1400}},
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_SUBNET", "target_name": "app-sub", "spec": map[string]any{"vpc_id": "prod", "cidr_block": "10.40.1.0/24", "gateway_ip": "10.40.1.1", "nat_outgoing": true}},
		},
		{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "prod", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}},
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_SUBNET", "target_name": "app-sub", "spec": map[string]any{"vpc_id": "vpc-default", "cidr_block": "10.40.1.0/24", "gateway_ip": "10.40.1.1", "nat_outgoing": true}},
		},
	}

	progBlocked := []string{
		"prod VPC를 만들고 이미 계신데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod VPC를 생성하고 이미 있는데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod를 만들고 이미 있는데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod 만들고 있는데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod(10.40.0.0/16)를 만들고 계신데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod를 만드시고 계신데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"새 환경 만들고 있는데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"이미 web-02 만들고 있는 중인데, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod VPC를 만들고 이미 있는 app-sub 서브넷만 생성해줘",
		"prod VPC를 만들고 이미계신데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod VPC를 만들고 이미있는데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 있던 예시를 참조해서 app-sub 서브넷(10.40.1.0/24)을 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 있는데 dev-vpc VPC(10.50.0.0/16)를 생성해줘",
		"web-02 VM을 생성하고 있는 vm-prod VM을 삭제해줘",
	}
	for _, prompt := range progBlocked {
		for _, draft := range progDrafts {
			tx, err := runMock(prompt, draft)
			if err == nil || len(tx.Operations) != 0 {
				t.Fatalf("%q: expected Gemini reject and 0 ops, got tx=%+v err=%v", prompt, tx, err)
			}
		}
	}

	posPrompts := []string{
		"web-02 VM을 생성하고 이미 있는 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 내부에 있는 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 주요 서비스용 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 보고 서버 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 내면 서비스 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 두어 대 중 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 계시 서버 vm-prod VM을 삭제해줘",
	}
	for _, prompt := range posPrompts {
		tx, err := runMock(prompt, []map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "web-02", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
			{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod"},
		})
		if err != nil || tx.EngineSource != EngineSourceGemini || len(tx.Operations) != 2 ||
			tx.Operations[0].Action != ActionCreate || tx.Operations[0].TargetName != "web-02" ||
			tx.Operations[1].Action != ActionDelete || tx.Operations[1].TargetName != "vm-prod" {
			t.Fatalf("%q: expected Gemini [CREATE web-02, DELETE vm-prod], got tx=%+v err=%v", prompt, tx, err)
		}
	}
}
