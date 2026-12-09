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

	srvPortImg := newDisjMockGeminiServer([]map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "localhost:7/nginx"}},
	}, "gemini-3.5-flash-lite-001")
	txPortImg, errPortImg := compileWithGemini(context.Background(), CompileInput{
		Prompt:        `Create VM "vm-a" with image localhost:7/nginx`,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, Config{
		APIKey:                 "test-key",
		Model:                  DefaultGeminiModel,
		BaseURL:                srvPortImg.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                2 * time.Second,
	})
	srvPortImg.Close()
	if errPortImg != nil || len(txPortImg.Operations) != 1 || txPortImg.Operations[0].Spec["image_ref"] != "localhost:7/nginx" {
		t.Fatalf("expected localhost:7/nginx preserved in compileWithGemini, got tx=%+v err=%v", txPortImg, errPortImg)
	}

	for _, tc := range []struct {
		prompt string
		draft  []map[string]any
	}{
		{
			`Create VM localhost:7/nginx`,
			[]map[string]any{{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "localhost", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}}},
		},
		{
			`Create VM image with image bitnami/nginx`,
			[]map[string]any{{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "ghost-vm-01", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "bitnami/nginx"}}},
		},
		{
			"image: bitnami/nginx",
			[]map[string]any{{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "bitnami/nginx"}}},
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
			t.Fatalf("%q: expected compileWithGemini to reject, got tx=%+v err=%v", tc.prompt, tx, err)
		}
	}

	srvNamedWithImg := newDisjMockGeminiServer([]map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "image", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "bitnami/nginx"}},
	}, "gemini-3.5-flash-lite-001")
	txNamedWithImg, errNamedWithImg := compileWithGemini(context.Background(), CompileInput{
		Prompt:        `Create VM image with image bitnami/nginx`,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, Config{
		APIKey:                 "test-key",
		Model:                  DefaultGeminiModel,
		BaseURL:                srvNamedWithImg.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                2 * time.Second,
	})
	srvNamedWithImg.Close()
	if errNamedWithImg != nil || len(txNamedWithImg.Operations) != 1 || txNamedWithImg.Operations[0].TargetName != "image" || txNamedWithImg.Operations[0].Spec["image_ref"] != "bitnami/nginx" {
		t.Fatalf("expected Create VM image with image bitnami/nginx preserved, got tx=%+v err=%v", txNamedWithImg, errNamedWithImg)
	}

	for _, mlPrompt := range []string{
		"Create VM vm-a\nimage: bitnami/nginx",
		"Create VM vm-a\n  image: bitnami/nginx",
	} {
		for _, badDraft := range [][]map[string]any{
			{{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}}},
			{{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}}},
		} {
			srvBad := newDisjMockGeminiServer(badDraft, "gemini-3.5-flash-lite-001")
			txBad, errBad := compileWithGemini(context.Background(), CompileInput{
				Prompt:        mlPrompt,
				TenantID:      "prod-core",
				TenantContext: tctx,
			}, Config{
				APIKey:                 "test-key",
				Model:                  DefaultGeminiModel,
				BaseURL:                srvBad.URL,
				AllowLocalTestEndpoint: true,
				Timeout:                2 * time.Second,
			})
			srvBad.Close()
			if errBad == nil || len(txBad.Operations) != 0 {
				t.Fatalf("%q: expected compileWithGemini to reject wrong/omitted image_ref, got tx=%+v err=%v", mlPrompt, txBad, errBad)
			}
		}

		srvOK := newDisjMockGeminiServer([]map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "bitnami/nginx"}},
		}, "gemini-3.5-flash-lite-001")
		txOK, errOK := compileWithGemini(context.Background(), CompileInput{
			Prompt:        mlPrompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{
			APIKey:                 "test-key",
			Model:                  DefaultGeminiModel,
			BaseURL:                srvOK.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                2 * time.Second,
		})
		srvOK.Close()
		if errOK != nil || len(txOK.Operations) != 1 || txOK.Operations[0].Spec["image_ref"] != "bitnami/nginx" {
			t.Fatalf("%q: expected compileWithGemini to accept matching bitnami/nginx, got tx=%+v err=%v", mlPrompt, txOK, errOK)
		}
	}

	for _, imgCase := range []struct {
		prompt string
		imgRef string
	}{
		{"Create VM vm-a with image registry:80/acme/nginx", "registry:80/acme/nginx"},
		{"Create VM vm-a\nimage: ghcr.io/acme/update:latest", "ghcr.io/acme/update:latest"},
		{"Create VM vm-a\nimage: ghcr.io/acme/delete:latest", "ghcr.io/acme/delete:latest"},
		{"Create VM vm-a\nimage: ghcr.io/acme/keep:latest", "ghcr.io/acme/keep:latest"},
		{"Create VM vm-a with image ghcr.io/acme/keep:latest", "ghcr.io/acme/keep:latest"},
		{"Create VM vm-a\nimage: registry:80/acme/update:latest", "registry:80/acme/update:latest"},
	} {
		for _, badDraft := range [][]map[string]any{
			{{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}}},
			{{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}}},
		} {
			srvBad := newDisjMockGeminiServer(badDraft, "gemini-3.5-flash-lite-001")
			txBad, errBad := compileWithGemini(context.Background(), CompileInput{
				Prompt:        imgCase.prompt,
				TenantID:      "prod-core",
				TenantContext: tctx,
			}, Config{
				APIKey:                 "test-key",
				Model:                  DefaultGeminiModel,
				BaseURL:                srvBad.URL,
				AllowLocalTestEndpoint: true,
				Timeout:                2 * time.Second,
			})
			srvBad.Close()
			if errBad == nil || len(txBad.Operations) != 0 {
				t.Fatalf("%q: expected compileWithGemini to reject wrong/omitted image_ref, got tx=%+v err=%v", imgCase.prompt, txBad, errBad)
			}
		}

		srvOK := newDisjMockGeminiServer([]map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": imgCase.imgRef}},
		}, "gemini-3.5-flash-lite-001")
		txOK, errOK := compileWithGemini(context.Background(), CompileInput{
			Prompt:        imgCase.prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{
			APIKey:                 "test-key",
			Model:                  DefaultGeminiModel,
			BaseURL:                srvOK.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                2 * time.Second,
		})
		srvOK.Close()
		if errOK != nil || len(txOK.Operations) != 1 || txOK.Operations[0].Spec["image_ref"] != imgCase.imgRef {
			t.Fatalf("%q: expected compileWithGemini to accept %q, got tx=%+v err=%v", imgCase.prompt, imgCase.imgRef, txOK, errOK)
		}
	}

	srvBadTarget := newDisjMockGeminiServer([]map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}},
	}, "gemini-3.5-flash-lite-001")
	txBadTarget, errBadTarget := compileWithGemini(context.Background(), CompileInput{
		Prompt:        "Create VM registry:80/second",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, Config{
		APIKey:                 "test-key",
		Model:                  DefaultGeminiModel,
		BaseURL:                srvBadTarget.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                2 * time.Second,
	})
	srvBadTarget.Close()
	if errBadTarget == nil || len(txBadTarget.Operations) != 0 {
		t.Fatalf("expected compileWithGemini to reject Create VM registry:80/second, got tx=%+v err=%v", txBadTarget, errBadTarget)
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
		srvOK := newDisjMockGeminiServer([]map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": imgCase.imgRef}},
		}, "gemini-3.5-flash-lite-001")
		txOK, errOK := compileWithGemini(context.Background(), CompileInput{
			Prompt:        imgCase.prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{
			APIKey:                 "test-key",
			Model:                  DefaultGeminiModel,
			BaseURL:                srvOK.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                2 * time.Second,
		})
		srvOK.Close()
		if errOK != nil || len(txOK.Operations) != 1 || txOK.Operations[0].Spec["image_ref"] != imgCase.imgRef {
			t.Fatalf("%q: expected compileWithGemini to accept %q, got tx=%+v err=%v", imgCase.prompt, imgCase.imgRef, txOK, errOK)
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
		srvBad := newDisjMockGeminiServer([]map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": badCase.imgRef}},
		}, "gemini-3.5-flash-lite-001")
		txBad, errBad := compileWithGemini(context.Background(), CompileInput{
			Prompt:        badCase.prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{
			APIKey:                 "test-key",
			Model:                  DefaultGeminiModel,
			BaseURL:                srvBad.URL,
			AllowLocalTestEndpoint: true,
			Timeout:                2 * time.Second,
		})
		srvBad.Close()
		if errBad == nil || len(txBad.Operations) != 0 {
			t.Fatalf("%q: expected compileWithGemini to reject, got tx=%+v err=%v", badCase.prompt, txBad, errBad)
		}
	}
}
