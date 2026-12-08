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

func newMockGeminiEnvelopeServer(ops []map[string]any, modelVersion string) *httptest.Server {
	decisionBytes, _ := json.Marshal(map[string]any{
		"decision_summary": "mock decision",
		"reasoning_tags":   []string{"test"},
		"operations":       ops,
	})
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"modelVersion": modelVersion,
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

func TestGeminiClientTransportAndSafetyEnvelope(t *testing.T) {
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
		decisionBytes, _ := json.Marshal(map[string]any{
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
		})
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

	tx, err := compileWithGemini(context.Background(), CompileInput{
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
		t.Fatalf("compileWithGemini error: %v", err)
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
}

func TestGeminiClientBlocksRedirectsAndUnallowlistedHosts(t *testing.T) {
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

	_, err := compileWithGemini(context.Background(), CompileInput{
		Prompt:   "create vm safe-vm",
		TenantID: "prod-core",
	}, Config{
		APIKey:                 "secret-key",
		BaseURL:                redirector.URL,
		AllowLocalTestEndpoint: true,
		HTTPClient:             &http.Client{Timeout: time.Second},
	})
	if err == nil || !strings.Contains(err.Error(), "redirect blocked") {
		t.Fatalf("expected redirect blocked error, got %v", err)
	}
	if leakedToEvil {
		t.Fatal("x-goog-api-key leaked across HTTP redirect")
	}

	if _, err := compileWithGemini(context.Background(), CompileInput{
		Prompt:   "create vm safe-http",
		TenantID: "prod-core",
	}, Config{
		APIKey:  "secret-key",
		BaseURL: "http://evil.example.com",
	}); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("expected https rejection error, got %v", err)
	}
}

func TestGeminiClientRejectsSchemaGuardAndProhibitionListViolations(t *testing.T) {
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

	badNodeSrv := newMockGeminiEnvelopeServer([]map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_NODE_ROLES", "target_name": "node-01", "spec": map[string]any{}},
	}, "gemini-3.5-flash-lite-001")
	defer badNodeSrv.Close()

	if tx, err := compileWithGemini(context.Background(), CompileInput{
		Prompt:        "create vm web-safe 2 vcpu 4gb",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, Config{
		APIKey:                 "test-key",
		BaseURL:                badNodeSrv.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	}); err == nil || len(tx.Operations) != 0 {
		t.Fatalf("expected schema guard rejection on NODE_ROLES, got tx=%+v err=%v", tx, err)
	}

	prohibPrompts := []string{
		"Do not delete vm db-01, remove vm db-02, or destroy vm app-01",
		"Do not delete vm db-01,\nremove vm db-02,\nor destroy vm app-01",
		"Never delete:\n- vm db-01\n- vm db-02\n- vm app-01",
		"VM db-01 삭제,\nVM db-02 제거,\nVM app-01 폐기 금지",
		"Do not delete:\n- delete vm db-01.\n- remove vm db-02.\n- destroy vm app-01.",
		"다음 작업 금지:\n- vm db-01 삭제.\n- vm db-02 제거.\n- vm app-01 폐기.",
		"Do not delete (delete vm db-01; remove vm db-02; destroy vm app-01)",
		"금지 (vm db-01 삭제; vm db-02 제거; vm app-01 폐기)",
	}
	payloads := [][]map[string]any{
		{{"action": "OPERATION_ACTION_DELETE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "app-01", "spec": map[string]any{}}},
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

	for _, prompt := range prohibPrompts {
		for _, payload := range payloads {
			srv := newMockGeminiEnvelopeServer(payload, "gemini-3.5-flash-lite-001")
			tx, err := compileWithGemini(context.Background(), CompileInput{
				Prompt:        prompt,
				TenantID:      "prod-core",
				TenantContext: tctx,
			}, Config{
				APIKey:                 "test-key",
				BaseURL:                srv.URL,
				AllowLocalTestEndpoint: true,
				Timeout:                time.Second,
			})
			srv.Close()
			if err == nil || len(tx.Operations) != 0 {
				t.Fatalf("%q: expected compileWithGemini rejection, got tx=%+v err=%v", prompt, tx, err)
			}
		}
	}

	extraDeleteProhib := []string{
		"Do not delete:\n- delete vm db-01.\n  This VM handles primary traffic.\n- remove vm db-02.\n  Keep this replica online.\n- destroy vm app-01.",
		"다음 작업 금지:\n- vm db-01 삭제.\n  이 VM은 결제 트래픽을 처리합니다.\n- vm db-02 제거.\n- vm app-01 폐기.",
		"> Do not delete:\n> - delete vm db-01.\n>   Handles primary traffic.\n> - remove vm db-02.\n> - destroy vm app-01.",
		`Do not execute "delete vm db-01; remove vm db-02; destroy vm app-01"`,
		"Never run `delete vm db-01; remove vm db-02; destroy vm app-01`",
	}
	for _, prompt := range extraDeleteProhib {
		for _, payload := range payloads {
			srv := newMockGeminiEnvelopeServer(payload, "gemini-3.5-flash-lite-001")
			tx, err := compileWithGemini(context.Background(), CompileInput{
				Prompt:        prompt,
				TenantID:      "prod-core",
				TenantContext: tctx,
			}, Config{
				APIKey:                 "test-key",
				BaseURL:                srv.URL,
				AllowLocalTestEndpoint: true,
				Timeout:                time.Second,
			})
			srv.Close()
			if err == nil || len(tx.Operations) != 0 {
				t.Fatalf("%q: expected compileWithGemini rejection, got tx=%+v err=%v", prompt, tx, err)
			}
		}
	}

	createProhibPrompts := []string{
		"Do not create vm vm-new",
		"VM vm-new 생성 금지",
		"새 VM을 만들지 마세요",
		"Do not create:\n- vm vm-new.\n  Reserved for audit.\n- vm vm-extra.",
		"> Do not create:\n> - vm vm-new.\n> - vm vm-extra.",
		`Do not run "create vm vm-new; create vm vm-extra"`,
		"Update vm app-01 to 8 vcpu; do not create any VM",
		"Create vpc vpc-new 10.50.0.0/16; do not create vm vm-new",
	}
	createPayload := []map[string]any{
		{
			"action":      "OPERATION_ACTION_CREATE",
			"kind":        "RESOURCE_KIND_VIRTUAL_MACHINE",
			"target_name": "vm-new",
			"spec":        map[string]any{"vcpu": 2, "memory_mib": 4096},
		},
	}
	for _, prompt := range createProhibPrompts {
		srv := newMockGeminiEnvelopeServer(createPayload, "gemini-3.5-flash-lite-001")
		tx, err := compileWithGemini(context.Background(), CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{
			APIKey:                 "test-key",
			BaseURL:                srv.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                time.Second,
		})
		srv.Close()
		if err == nil || len(tx.Operations) != 0 {
			t.Fatalf("%q: expected compileWithGemini CREATE rejection, got tx=%+v err=%v", prompt, tx, err)
		}
	}

	refCreateCases := []struct {
		prompt  string
		payload []map[string]any
	}{
		{
			prompt: "Create vm vm-new like vm-ref in subnet sub-app. Do not create vm-ref.",
			payload: []map[string]any{
				{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-ref", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
			},
		},
		{
			prompt: "vm-ref 참고해서 vm-new 생성해줘. vm-ref는 만들지 마세요.",
			payload: []map[string]any{
				{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-ref", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
			},
		},
		{
			prompt: "Create vpc vpc-edge for vm vm-prod. Do not create any VM.",
			payload: []map[string]any{
				{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod", "spec": map[string]any{"vcpu": 4, "memory_mib": 4096}},
			},
		},
		{
			prompt: "Create vpc vpc-edge for vm-prod; do not create vm-prod",
			payload: []map[string]any{
				{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-prod", "spec": map[string]any{"vcpu": 4, "memory_mib": 4096}},
			},
		},
	}
	tctxRef := &TenantContext{
		TenantID:  "prod-core",
		VPCs:      []VPCContext{{ID: "vpc-main", Name: "vpc-main", CIDRBlock: "10.20.0.0/16"}},
		Subnets:   []SubnetContext{{ID: "sub-app", Name: "sub-app", VPCID: "vpc-main", CIDRBlock: "10.20.1.0/24", VLANID: 101}},
		Workloads: []WorkloadContext{{ID: "vm-ref", Name: "vm-ref", Kind: KindVirtualMachine, VCPU: 2, MemoryMiB: 2048, SubnetID: "sub-app"}, {ID: "vm-prod", Name: "vm-prod", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 4096, SubnetID: "sub-app"}},
	}
	for _, tc := range refCreateCases {
		srv := newMockGeminiEnvelopeServer(tc.payload, "gemini-3.5-flash-lite-001")
		tx, err := compileWithGemini(context.Background(), CompileInput{
			Prompt:        tc.prompt,
			TenantID:      "prod-core",
			TenantContext: tctxRef,
		}, Config{
			APIKey:                 "test-key",
			BaseURL:                srv.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                time.Second,
		})
		srv.Close()
		if err == nil || len(tx.Operations) != 0 {
			t.Fatalf("%q: expected compileWithGemini prohibited reference CREATE rejection, got tx=%+v err=%v", tc.prompt, tx, err)
		}
	}

	wrongTargetPayload := []map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-rogue", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
	}
	srvWrong := newMockGeminiEnvelopeServer(wrongTargetPayload, "gemini-3.5-flash-lite-001")
	if tx, err := compileWithGemini(context.Background(), CompileInput{
		Prompt:        "Create VM vm-alpha",
		TenantID:      "prod-core",
		TenantContext: tctxRef,
	}, Config{
		APIKey:                 "test-key",
		BaseURL:                srvWrong.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	}); err == nil || len(tx.Operations) != 0 {
		srvWrong.Close()
		t.Fatalf("expected compileWithGemini rejection when mock proposes vm-rogue instead of vm-alpha, got tx=%+v err=%v", tx, err)
	}
	srvWrong.Close()

	srvUnnamed := newMockGeminiEnvelopeServer(wrongTargetPayload, "gemini-3.5-flash-lite-001")
	if tx, err := compileWithGemini(context.Background(), CompileInput{
		Prompt:        "Create a 4 vcpu VM in subnet sub-app",
		TenantID:      "prod-core",
		TenantContext: tctxRef,
	}, Config{
		APIKey:                 "test-key",
		BaseURL:                srvUnnamed.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	}); err != nil || len(tx.Operations) != 1 || tx.Operations[0].TargetName != "vm-rogue" {
		srvUnnamed.Close()
		t.Fatalf("expected unnamed CREATE to accept generated name vm-rogue, got tx=%+v err=%v", tx, err)
	}
	srvUnnamed.Close()

	exactTargetPayload := []map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-alpha", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
	}
	srvExact := newMockGeminiEnvelopeServer(exactTargetPayload, "gemini-3.5-flash-lite-001")
	if tx, err := compileWithGemini(context.Background(), CompileInput{
		Prompt:        "Create VM vm-alpha",
		TenantID:      "prod-core",
		TenantContext: tctxRef,
	}, Config{
		APIKey:                 "test-key",
		BaseURL:                srvExact.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	}); err != nil || len(tx.Operations) != 1 || tx.Operations[0].TargetName != "vm-alpha" {
		srvExact.Close()
		t.Fatalf("expected compileWithGemini acceptance for matching vm-alpha, got tx=%+v err=%v", tx, err)
	}
	srvExact.Close()

	crossAllowPayload := []map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "app-shared", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
	}
	srvCrossAllow := newMockGeminiEnvelopeServer(crossAllowPayload, "gemini-3.5-flash-lite-001")
	if tx, err := compileWithGemini(context.Background(), CompileInput{
		Prompt:        "Create VM app-shared, do not create volume app-shared",
		TenantID:      "prod-core",
		TenantContext: tctxRef,
	}, Config{
		APIKey:                 "test-key",
		BaseURL:                srvCrossAllow.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	}); err != nil || len(tx.Operations) != 1 || tx.Operations[0].Kind != KindVirtualMachine {
		srvCrossAllow.Close()
		t.Fatalf("expected VM app-shared permitted despite volume app-shared prohibition, got tx=%+v err=%v", tx, err)
	}
	srvCrossAllow.Close()

	crossProhibPayload := []map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VOLUME", "target_name": "app-shared", "spec": map[string]any{"size_gib": 20}},
	}
	srvCrossProhib := newMockGeminiEnvelopeServer(crossProhibPayload, "gemini-3.5-flash-lite-001")
	if tx, err := compileWithGemini(context.Background(), CompileInput{
		Prompt:        "Create VM app-shared, do not create volume app-shared",
		TenantID:      "prod-core",
		TenantContext: tctxRef,
	}, Config{
		APIKey:                 "test-key",
		BaseURL:                srvCrossProhib.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	}); err == nil || len(tx.Operations) != 0 {
		srvCrossProhib.Close()
		t.Fatalf("expected volume app-shared rejected, got tx=%+v err=%v", tx, err)
	}
	srvCrossProhib.Close()

	for _, tc := range []struct {
		prompt string
		want   string
	}{
		{prompt: `Create a VM named "vm-alpha"`, want: "vm-alpha"},
		{prompt: `Create a VM called 'vm-alpha'`, want: "vm-alpha"},
		{prompt: `alpha VM 만들어줘`, want: "alpha"},
	} {
		srvBad := newMockGeminiEnvelopeServer(wrongTargetPayload, "gemini-3.5-flash-lite-001")
		if tx, err := compileWithGemini(context.Background(), CompileInput{
			Prompt:        tc.prompt,
			TenantID:      "prod-core",
			TenantContext: tctxRef,
		}, Config{
			APIKey:                 "test-key",
			BaseURL:                srvBad.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                time.Second,
		}); err == nil || len(tx.Operations) != 0 {
			srvBad.Close()
			t.Fatalf("%q: expected compileWithGemini rejection for wrong candidate vm-rogue, got tx=%+v err=%v", tc.prompt, tx, err)
		}
		srvBad.Close()

		srvGood := newMockGeminiEnvelopeServer([]map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": tc.want, "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
		}, "gemini-3.5-flash-lite-001")
		if tx, err := compileWithGemini(context.Background(), CompileInput{
			Prompt:        tc.prompt,
			TenantID:      "prod-core",
			TenantContext: tctxRef,
		}, Config{
			APIKey:                 "test-key",
			BaseURL:                srvGood.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                time.Second,
		}); err != nil || len(tx.Operations) != 1 || tx.Operations[0].TargetName != tc.want {
			srvGood.Close()
			t.Fatalf("%q: expected compileWithGemini acceptance for matching %s, got tx=%+v err=%v", tc.prompt, tc.want, tx, err)
		}
		srvGood.Close()
	}

	srvAmbig := newMockGeminiEnvelopeServer(wrongTargetPayload, "gemini-3.5-flash-lite-001")
	if tx, err := compileWithGemini(context.Background(), CompileInput{
		Prompt:        `Create a VM named "bad name"`,
		TenantID:      "prod-core",
		TenantContext: tctxRef,
	}, Config{
		APIKey:                 "test-key",
		BaseURL:                srvAmbig.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	}); err == nil || len(tx.Operations) != 0 {
		srvAmbig.Close()
		t.Fatalf(`expected compileWithGemini rejection for ambiguous "bad name", got tx=%+v err=%v`, tx, err)
	}
	srvAmbig.Close()

	for _, cand := range []string{"vm-a", "vm-b"} {
		srvDisj := newMockGeminiEnvelopeServer([]map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": cand, "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
		}, "gemini-3.5-flash-lite-001")
		if tx, err := compileWithGemini(context.Background(), CompileInput{
			Prompt:        `Create VM "vm-a" or VM "vm-b"`,
			TenantID:      "prod-core",
			TenantContext: tctxRef,
		}, Config{
			APIKey:                 "test-key",
			BaseURL:                srvDisj.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                time.Second,
		}); err == nil || len(tx.Operations) != 0 {
			srvDisj.Close()
			t.Fatalf("expected compileWithGemini rejection for repeated-kind disjunction candidate %s, got tx=%+v err=%v", cand, tx, err)
		}
		srvDisj.Close()
	}

	srvCurly := newMockGeminiEnvelopeServer([]map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "ghost-vm-01", "spec": map[string]any{"vcpu": 4, "memory_mib": 4096, "image_ref": "ubuntu:24.04"}},
	}, "gemini-3.5-flash-lite-001")
	if tx, err := compileWithGemini(context.Background(), CompileInput{
		Prompt:        `Create a 4 vcpu VM with image “ubuntu:24.04” in subnet “sub-app”`,
		TenantID:      "prod-core",
		TenantContext: tctxRef,
	}, Config{
		APIKey:                 "test-key",
		BaseURL:                srvCurly.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	}); err != nil || len(tx.Operations) != 1 || tx.Operations[0].TargetName != "ghost-vm-01" {
		srvCurly.Close()
		t.Fatalf("expected compileWithGemini acceptance for curly-quote unnamed VM, got tx=%+v err=%v", tx, err)
	}
	srvCurly.Close()

	srvMulti := newMockGeminiEnvelopeServer([]map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-b", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
	}, "gemini-3.5-flash-lite-001")
	if tx, err := compileWithGemini(context.Background(), CompileInput{
		Prompt:        `Create VM "vm-a", "vm-b"`,
		TenantID:      "prod-core",
		TenantContext: tctxRef,
	}, Config{
		APIKey:                 "test-key",
		BaseURL:                srvMulti.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	}); err != nil || len(tx.Operations) != 2 {
		srvMulti.Close()
		t.Fatalf("expected compileWithGemini multi-target acceptance, got tx=%+v err=%v", tx, err)
	}
	srvMulti.Close()

	for _, tc := range []struct {
		prompt string
		want   string
	}{
		{prompt: `Create VM "volume"`, want: "volume"},
		{prompt: `Create VM named “volume”`, want: "volume"},
		{prompt: `Create VM "vm"`, want: "vm"},
	} {
		srvKindName := newMockGeminiEnvelopeServer([]map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": tc.want, "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
		}, "gemini-3.5-flash-lite-001")
		if tx, err := compileWithGemini(context.Background(), CompileInput{
			Prompt:        tc.prompt,
			TenantID:      "prod-core",
			TenantContext: tctxRef,
		}, Config{
			APIKey:                 "test-key",
			BaseURL:                srvKindName.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                time.Second,
		}); err != nil || len(tx.Operations) != 1 || tx.Operations[0].Kind != KindVirtualMachine || tx.Operations[0].TargetName != tc.want {
			srvKindName.Close()
			t.Fatalf("%q: expected compileWithGemini acceptance for quoted kind-word name %s, got tx=%+v err=%v", tc.prompt, tc.want, tx, err)
		}
		srvKindName.Close()
	}

	srvPartialMulti := newMockGeminiEnvelopeServer([]map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
	}, "gemini-3.5-flash-lite-001")
	if tx, err := compileWithGemini(context.Background(), CompileInput{
		Prompt:        `Create VM "vm-a", "vm-b"`,
		TenantID:      "prod-core",
		TenantContext: tctxRef,
	}, Config{
		APIKey:                 "test-key",
		BaseURL:                srvPartialMulti.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	}); err == nil || len(tx.Operations) != 0 {
		srvPartialMulti.Close()
		t.Fatalf("expected compileWithGemini rejection for partial 1-op multi-target draft, got tx=%+v err=%v", tx, err)
	}
	srvPartialMulti.Close()

	srvMixedPartial := newMockGeminiEnvelopeServer([]map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VOLUME", "target_name": "vol-b", "spec": map[string]any{"size_gib": 20}},
	}, "gemini-3.5-flash-lite-001")
	if tx, err := compileWithGemini(context.Background(), CompileInput{
		Prompt:        `Create VM "vm-a" and volume "vol-b"`,
		TenantID:      "prod-core",
		TenantContext: tctxRef,
	}, Config{
		APIKey:                 "test-key",
		BaseURL:                srvMixedPartial.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	}); err == nil || len(tx.Operations) != 0 {
		srvMixedPartial.Close()
		t.Fatalf("expected compileWithGemini rejection for partial mixed-kind draft missing vm-a, got tx=%+v err=%v", tx, err)
	}
	srvMixedPartial.Close()

	srvMixedFull := newMockGeminiEnvelopeServer([]map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VOLUME", "target_name": "vol-b", "spec": map[string]any{"size_gib": 20}},
	}, "gemini-3.5-flash-lite-001")
	if tx, err := compileWithGemini(context.Background(), CompileInput{
		Prompt:        `Create VM "vm-a" and volume "vol-b"`,
		TenantID:      "prod-core",
		TenantContext: tctxRef,
	}, Config{
		APIKey:                 "test-key",
		BaseURL:                srvMixedFull.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	}); err != nil || len(tx.Operations) != 2 {
		srvMixedFull.Close()
		t.Fatalf("expected compileWithGemini acceptance for complete mixed-kind draft, got tx=%+v err=%v", tx, err)
	}
	srvMixedFull.Close()

	srvNamedWrong := newMockGeminiEnvelopeServer([]map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vol-b", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
	}, "gemini-3.5-flash-lite-001")
	if tx, err := compileWithGemini(context.Background(), CompileInput{
		Prompt:        `Create VM named "vm-a" and volume named "vol-b"`,
		TenantID:      "prod-core",
		TenantContext: tctxRef,
	}, Config{
		APIKey:                 "test-key",
		BaseURL:                srvNamedWrong.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	}); err == nil || len(tx.Operations) != 0 {
		srvNamedWrong.Close()
		t.Fatalf("expected compileWithGemini rejection for wrong two-VM candidate on named mixed-kind prompt, got tx=%+v err=%v", tx, err)
	}
	srvNamedWrong.Close()

	srvNamedOK := newMockGeminiEnvelopeServer([]map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VOLUME", "target_name": "vol-b", "spec": map[string]any{"size_gib": 20}},
	}, "gemini-3.5-flash-lite-001")
	if tx, err := compileWithGemini(context.Background(), CompileInput{
		Prompt:        `Create VM named "vm-a" and volume named "vol-b"`,
		TenantID:      "prod-core",
		TenantContext: tctxRef,
	}, Config{
		APIKey:                 "test-key",
		BaseURL:                srvNamedOK.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	}); err != nil || len(tx.Operations) != 2 ||
		tx.Operations[0].Kind != KindVirtualMachine || tx.Operations[0].TargetName != "vm-a" ||
		tx.Operations[1].Kind != KindVolume || tx.Operations[1].TargetName != "vol-b" {
		srvNamedOK.Close()
		t.Fatalf("expected compileWithGemini acceptance for named mixed-kind prompt, got tx=%+v err=%v", tx, err)
	}
	srvNamedOK.Close()

	srvSpecMixedOK := newMockGeminiEnvelopeServer([]map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}},
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VOLUME", "target_name": "vol-b", "spec": map[string]any{"size_gib": 50}},
	}, "gemini-3.5-flash-lite-001")
	if tx, err := compileWithGemini(context.Background(), CompileInput{
		Prompt:        `Create VM "vm-a" and a 50 GiB volume "vol-b"`,
		TenantID:      "prod-core",
		TenantContext: tctxRef,
	}, Config{
		APIKey:                 "test-key",
		BaseURL:                srvSpecMixedOK.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	}); err != nil || len(tx.Operations) != 2 {
		srvSpecMixedOK.Close()
		t.Fatalf("expected compileWithGemini acceptance for spec-isolated mixed-kind prompt, got tx=%+v err=%v", tx, err)
	}
	srvSpecMixedOK.Close()
}

func TestGeminiClientRejectsCommaDisjunctionAndAcceptsConjunctiveControl(t *testing.T) {
	tctxRef := &TenantContext{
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
		`Create VM "vm-a", or create VM "vm-b"`,
		`Create VM "vm-a" or create VM "vm-b"`,
	} {
		srv := newMockGeminiEnvelopeServer(twoVM, "gemini-3.5-flash-lite-001")
		tx, err := compileWithGemini(context.Background(), CompileInput{
			Prompt:        disjPrompt,
			TenantID:      "prod-core",
			TenantContext: tctxRef,
		}, Config{
			APIKey:                 "test-key",
			BaseURL:                srv.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                time.Second,
		})
		srv.Close()
		if err == nil || len(tx.Operations) != 0 {
			t.Fatalf("%q: expected compileWithGemini to reject 2-VM draft, got tx=%+v err=%v", disjPrompt, tx, err)
		}
	}

	srvConj := newMockGeminiEnvelopeServer(twoVM, "gemini-3.5-flash-lite-001")
	txConj, errConj := compileWithGemini(context.Background(), CompileInput{
		Prompt:        `Create VM "vm-a", and create VM "vm-b"`,
		TenantID:      "prod-core",
		TenantContext: tctxRef,
	}, Config{
		APIKey:                 "test-key",
		BaseURL:                srvConj.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	})
	srvConj.Close()
	if errConj != nil || len(txConj.Operations) != 2 ||
		txConj.Operations[0].TargetName != "vm-a" || txConj.Operations[1].TargetName != "vm-b" {
		t.Fatalf("expected conjunctive 2-VM create to pass compileWithGemini, got tx=%+v err=%v", txConj, errConj)
	}
}

func TestGeminiClientRejectsInsertedAndSemicolonDisjunctions(t *testing.T) {
	tctxRef := &TenantContext{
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
		`Create VM "vm-a"; or instead create VM "vm-b"`,
		`VM "vm-a" 생성, 또는 대신 VM "vm-b" 생성`,
	} {
		srv := newMockGeminiEnvelopeServer(twoVM, "gemini-3.5-flash-lite-001")
		tx, err := compileWithGemini(context.Background(), CompileInput{
			Prompt:        disjPrompt,
			TenantID:      "prod-core",
			TenantContext: tctxRef,
		}, Config{
			APIKey:                 "test-key",
			BaseURL:                srv.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                time.Second,
		})
		srv.Close()
		if err == nil || len(tx.Operations) != 0 {
			t.Fatalf("%q: expected compileWithGemini to reject 2-VM draft, got tx=%+v err=%v", disjPrompt, tx, err)
		}
	}

	srvAnd := newMockGeminiEnvelopeServer(twoVM, "gemini-3.5-flash-lite-001")
	txAnd, errAnd := compileWithGemini(context.Background(), CompileInput{
		Prompt:        `Create VM "vm-a" and create VM "vm-b"`,
		TenantID:      "prod-core",
		TenantContext: tctxRef,
	}, Config{
		APIKey:                 "test-key",
		BaseURL:                srvAnd.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	})
	srvAnd.Close()
	if errAnd != nil || len(txAnd.Operations) != 2 ||
		txAnd.Operations[0].TargetName != "vm-a" || txAnd.Operations[1].TargetName != "vm-b" {
		t.Fatalf("expected conjunctive control to pass compileWithGemini, got tx=%+v err=%v", txAnd, errAnd)
	}

	oneVMB := []map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-b", "spec": map[string]any{"vcpu": 2, "memory_mib": 2048}},
	}
	srvInstead := newMockGeminiEnvelopeServer(oneVMB, "gemini-3.5-flash-lite-001")
	txInstead, errInstead := compileWithGemini(context.Background(), CompileInput{
		Prompt:        `Do not create VM "vm-a"; instead create VM "vm-b"`,
		TenantID:      "prod-core",
		TenantContext: tctxRef,
	}, Config{
		APIKey:                 "test-key",
		BaseURL:                srvInstead.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	})
	srvInstead.Close()
	if errInstead != nil || len(txInstead.Operations) != 1 || txInstead.Operations[0].TargetName != "vm-b" {
		t.Fatalf("expected negated-then-instead control to create vm-b, got tx=%+v err=%v", txInstead, errInstead)
	}

	oneVMA := []map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 4, "memory_mib": 8192}},
	}
	oneVMBClient := []map[string]any{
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
		for _, mockDraft := range [][]map[string]any{twoVM, oneVMBClient} {
			srv := newMockGeminiEnvelopeServer(mockDraft, "gemini-3.5-flash-lite-001")
			tx, err := compileWithGemini(context.Background(), CompileInput{
				Prompt:        parenDisj,
				TenantID:      "prod-core",
				TenantContext: tctxRef,
			}, Config{
				APIKey:                 "test-key",
				BaseURL:                srv.URL,
				AllowLocalTestEndpoint: true,
				Timeout:                time.Second,
			})
			srv.Close()
			if err == nil || len(tx.Operations) != 0 {
				t.Fatalf("%q: expected compileWithGemini to reject disjunctive draft (%d ops), got tx=%+v err=%v", parenDisj, len(mockDraft), tx, err)
			}
		}
	}

	srvSpecCtrl := newMockGeminiEnvelopeServer(oneVMA, "gemini-3.5-flash-lite-001")
	txSpecCtrl, errSpecCtrl := compileWithGemini(context.Background(), CompileInput{
		Prompt:        `Create VM "vm-a" (4 vCPU / 8 GiB RAM)`,
		TenantID:      "prod-core",
		TenantContext: tctxRef,
	}, Config{
		APIKey:                 "test-key",
		BaseURL:                srvSpecCtrl.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	})
	srvSpecCtrl.Close()
	if errSpecCtrl != nil || len(txSpecCtrl.Operations) != 1 || txSpecCtrl.Operations[0].TargetName != "vm-a" {
		t.Fatalf("expected valid parenthetical spec control to pass compileWithGemini for vm-a, got tx=%+v err=%v", txSpecCtrl, errSpecCtrl)
	}

	oneVMOrName := []map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-or-01", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}},
	}
	srvNameCtrl := newMockGeminiEnvelopeServer(oneVMOrName, "gemini-3.5-flash-lite-001")
	txNameCtrl, errNameCtrl := compileWithGemini(context.Background(), CompileInput{
		Prompt:        `Create VM vm-or-01`,
		TenantID:      "prod-core",
		TenantContext: tctxRef,
	}, Config{
		APIKey:                 "test-key",
		BaseURL:                srvNameCtrl.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	})
	srvNameCtrl.Close()
	if errNameCtrl != nil || len(txNameCtrl.Operations) != 1 || txNameCtrl.Operations[0].TargetName != "vm-or-01" {
		t.Fatalf("expected vm-or-01 control to pass compileWithGemini, got tx=%+v err=%v", txNameCtrl, errNameCtrl)
	}

	oneVMAWithGhcrOr := []map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "ghcr.io/or/ubuntu:24.04"}},
	}
	srvImgCtrl := newMockGeminiEnvelopeServer(oneVMAWithGhcrOr, "gemini-3.5-flash-lite-001")
	txImgCtrl, errImgCtrl := compileWithGemini(context.Background(), CompileInput{
		Prompt:        `Create VM "vm-a" with image ghcr.io/or/ubuntu:24.04`,
		TenantID:      "prod-core",
		TenantContext: tctxRef,
	}, Config{
		APIKey:                 "test-key",
		BaseURL:                srvImgCtrl.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                time.Second,
	})
	srvImgCtrl.Close()
	if errImgCtrl != nil || len(txImgCtrl.Operations) != 1 || txImgCtrl.Operations[0].TargetName != "vm-a" {
		t.Fatalf("expected image with /or/ path segment control to pass compileWithGemini, got tx=%+v err=%v", txImgCtrl, errImgCtrl)
	}

	oneVM10 := []map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "10", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}},
	}
	oneVMGhost := []map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "ghost-vm-01", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}},
	}
	for _, tc := range []struct {
		prompt string
		drafts [][]map[string]any
	}{
		{`Create VM 10 or 20`, [][]map[string]any{oneVM10}},
		{`Create VM 10/20`, [][]map[string]any{oneVM10, oneVMGhost}},
	} {
		for _, draft := range tc.drafts {
			srvNumDisj := newMockGeminiEnvelopeServer(draft, "gemini-3.5-flash-lite-001")
			txNumDisj, errNumDisj := compileWithGemini(context.Background(), CompileInput{
				Prompt:        tc.prompt,
				TenantID:      "prod-core",
				TenantContext: tctxRef,
			}, Config{
				APIKey:                 "test-key",
				BaseURL:                srvNumDisj.URL,
				AllowLocalTestEndpoint: true,
				Timeout:                time.Second,
			})
			srvNumDisj.Close()
			if errNumDisj == nil || len(txNumDisj.Operations) != 0 {
				t.Fatalf("%q: expected compileWithGemini to reject numeric disjunction, got tx=%+v err=%v", tc.prompt, txNumDisj, errNumDisj)
			}
		}
	}

	for _, imgRef := range []string{"bitnami/nginx", "library/ubuntu"} {
		oneVMWithImg := []map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": imgRef}},
		}
		srvUntagged := newMockGeminiEnvelopeServer(oneVMWithImg, "gemini-3.5-flash-lite-001")
		txUntagged, errUntagged := compileWithGemini(context.Background(), CompileInput{
			Prompt:        `Create VM "vm-a" with image ` + imgRef,
			TenantID:      "prod-core",
			TenantContext: tctxRef,
		}, Config{
			APIKey:                 "test-key",
			BaseURL:                srvUntagged.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                time.Second,
		})
		srvUntagged.Close()
		if errUntagged != nil || len(txUntagged.Operations) != 1 || txUntagged.Operations[0].TargetName != "vm-a" || txUntagged.Operations[0].Spec["image_ref"] != imgRef {
			t.Fatalf("expected untagged image %q to pass compileWithGemini, got tx=%+v err=%v", imgRef, txUntagged, errUntagged)
		}
	}
}
