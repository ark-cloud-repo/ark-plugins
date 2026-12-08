package compiler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func newDisjMockGeminiServer(ops []map[string]any, modelVersion string) *httptest.Server {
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

func TestGeminiDisjunctionTargetBoundaryAndUntaggedImages(t *testing.T) {
	tctx := &TenantContext{
		TenantID: "prod-core",
		VPCs:     []VPCContext{{ID: "vpc-core", Name: "vpc-core", CIDRBlock: "10.20.0.0/16"}},
		Subnets:  []SubnetContext{{ID: "sub-app", Name: "sub-app", VPCID: "vpc-core", CIDRBlock: "10.20.1.0/24", GatewayIP: "10.20.1.1", NextFreeIP: "10.20.1.10"}},
	}

	singleTenDraft := []map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "10", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}},
	}
	singleVMADraft := []map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}},
	}

	for _, tc := range []struct {
		prompt string
		draft  []map[string]any
	}{
		{`Create VM 10 or 20gb-test`, singleTenDraft},
		{`Create VM 10 or 20gb`, singleTenDraft},
		{`Create VM 10/20gb`, singleTenDraft},
		{`Create VM 10gb or 20gb`, singleTenDraft},
		{`Create VM web-10 or 20gb`, singleTenDraft},
		{`Create VM "vm-a" with 10 or 20gb-test`, singleVMADraft},
	} {
		srv := newDisjMockGeminiServer(tc.draft, "gemini-3.5-flash-lite-001")
		tx, err := compileWithGemini(context.Background(), CompileInput{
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
		srv.Close()
		if err == nil || len(tx.Operations) != 0 {
			t.Fatalf("%q: expected compileWithGemini to reject ambiguous choice, got tx=%+v err=%v", tc.prompt, tx, err)
		}
	}

	srvCtrl := newDisjMockGeminiServer([]map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}},
	}, "gemini-3.5-flash-lite-001")
	txCtrl, errCtrl := compileWithGemini(context.Background(), CompileInput{
		Prompt:        `Create VM "vm-a" with 2 or 4 vCPU`,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, Config{
		APIKey:                 "test-key",
		Model:                  DefaultGeminiModel,
		BaseURL:                srvCtrl.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                2 * time.Second,
	})
	srvCtrl.Close()
	if errCtrl != nil || len(txCtrl.Operations) != 1 || txCtrl.Operations[0].TargetName != "vm-a" {
		t.Fatalf("expected valid CPU spec alternation control to pass compileWithGemini, got tx=%+v err=%v", txCtrl, errCtrl)
	}

	for _, imgRef := range []string{"bitnami/nginx", "library/ubuntu", "ghcr.io/acme/image:latest", "first.example/second"} {
		srvImg := newDisjMockGeminiServer([]map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": imgRef}},
		}, "gemini-3.5-flash-lite-001")
		txImg, errImg := compileWithGemini(context.Background(), CompileInput{
			Prompt:        `Create VM "vm-a" with image ` + imgRef,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{
			APIKey:                 "test-key",
			Model:                  DefaultGeminiModel,
			BaseURL:                srvImg.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                2 * time.Second,
		})
		srvImg.Close()
		if errImg != nil || len(txImg.Operations) != 1 || txImg.Operations[0].Spec["image_ref"] != imgRef {
			t.Fatalf("expected untagged image %q preserved in compileWithGemini, got tx=%+v err=%v", imgRef, txImg, errImg)
		}
	}

	for _, tc := range []struct {
		prompt string
		draft  []map[string]any
	}{
		{
			`Create VM localhost/second`,
			[]map[string]any{{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "localhost", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}}},
		},
		{
			`Create VM first.example/second`,
			[]map[string]any{{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "first", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}}},
		},
		{
			`Create VM "vm-a" with image bitnami/nginx`,
			[]map[string]any{{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}}},
		},
		{
			`Create VM "vm-a" with image bitnami/nginx`,
			[]map[string]any{{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}}},
		},
	} {
		srv := newDisjMockGeminiServer(tc.draft, "gemini-3.5-flash-lite-001")
		tx, err := compileWithGemini(context.Background(), CompileInput{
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
		srv.Close()
		if err == nil || len(tx.Operations) != 0 {
			t.Fatalf("%q: expected compileWithGemini to reject bad target/image draft, got tx=%+v err=%v", tc.prompt, tx, err)
		}
	}

	srvNameImg := newDisjMockGeminiServer([]map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "image", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}},
	}, "gemini-3.5-flash-lite-001")
	txNameImg, errNameImg := compileWithGemini(context.Background(), CompileInput{
		Prompt:        `Create VM image`,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, Config{
		APIKey:                 "test-key",
		Model:                  DefaultGeminiModel,
		BaseURL:                srvNameImg.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                2 * time.Second,
	})
	srvNameImg.Close()
	if errNameImg != nil || len(txNameImg.Operations) != 1 || txNameImg.Operations[0].TargetName != "image" || txNameImg.Operations[0].Spec["image_ref"] != "ubuntu-24.04-cloudimg" {
		t.Fatalf("expected Create VM image to pass compileWithGemini with default image_ref, got tx=%+v err=%v", txNameImg, errNameImg)
	}
}
