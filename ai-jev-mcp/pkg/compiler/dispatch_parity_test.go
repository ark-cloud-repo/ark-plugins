package compiler

import (
	"context"
	"testing"
	"time"
)

func TestDispatchParityDisjunctionAndImagePreservation(t *testing.T) {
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
		{`Create VM localhost/second`, []map[string]any{{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "localhost", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}}}},
		{`Create VM first.example/second`, []map[string]any{{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "first", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}}}},
	} {
		srv := newMockGeminiEnvelopeServer(tc.draft, "gemini-3.5-flash-lite-001")
		txGem, errGem := compileWithFallback(context.Background(), CompileInput{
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
		if errGem == nil || len(txGem.Operations) != 0 {
			t.Fatalf("%q: expected keyed compileWithFallback to reject, got tx=%+v err=%v", tc.prompt, txGem, errGem)
		}

		txDet, errDet := compileWithFallback(context.Background(), CompileInput{
			Prompt:        tc.prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{})
		if errDet == nil || len(txDet.Operations) != 0 {
			t.Fatalf("%q: expected keyless compileWithFallback to reject, got tx=%+v err=%v", tc.prompt, txDet, errDet)
		}
	}

	srvCtrl := newMockGeminiEnvelopeServer(singleVMADraft, "gemini-3.5-flash-lite-001")
	txCtrlGem, errCtrlGem := compileWithFallback(context.Background(), CompileInput{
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
	if errCtrlGem != nil || len(txCtrlGem.Operations) != 1 || txCtrlGem.Operations[0].TargetName != "vm-a" {
		t.Fatalf("expected keyed compileWithFallback control pass, got tx=%+v err=%v", txCtrlGem, errCtrlGem)
	}
	txCtrlDet, errCtrlDet := compileWithFallback(context.Background(), CompileInput{
		Prompt:        `Create VM "vm-a" with 2 or 4 vCPU`,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, Config{})
	if errCtrlDet != nil || len(txCtrlDet.Operations) != 1 || txCtrlDet.Operations[0].TargetName != "vm-a" {
		t.Fatalf("expected keyless compileWithFallback control pass, got tx=%+v err=%v", txCtrlDet, errCtrlDet)
	}

	for _, imgRef := range []string{"bitnami/nginx", "library/ubuntu", "ghcr.io/acme/image:latest", "first.example/second"} {
		prompt := `Create VM "vm-a" with image ` + imgRef
		srvImg := newMockGeminiEnvelopeServer([]map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": imgRef}},
		}, "gemini-3.5-flash-lite-001")
		txGem, errGem := compileWithFallback(context.Background(), CompileInput{
			Prompt:        prompt,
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
		if errGem != nil || len(txGem.Operations) != 1 || txGem.Operations[0].Spec["image_ref"] != imgRef {
			t.Fatalf("%q: expected keyed image_ref %q, got tx=%+v err=%v", prompt, imgRef, txGem, errGem)
		}

		txDet, errDet := compileWithFallback(context.Background(), CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{})
		if errDet != nil || len(txDet.Operations) != 1 || txDet.Operations[0].Spec["image_ref"] != imgRef {
			t.Fatalf("%q: expected keyless image_ref %q, got tx=%+v err=%v", prompt, imgRef, txDet, errDet)
		}
	}

	for _, badImgPrompt := range []string{
		`Create VM "vm-a" with image ""`,
		`Create VM "vm-a" with image`,
		`Create VM "vm-a" with image 12345`,
		`Create VM "vm-a" (image=)`,
	} {
		txBad, errBad := compileWithFallback(context.Background(), CompileInput{
			Prompt:        badImgPrompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{})
		if errBad == nil || len(txBad.Operations) != 0 {
			t.Fatalf("%q: expected keyless compileWithFallback to reject invalid explicit image, got tx=%+v err=%v", badImgPrompt, txBad, errBad)
		}
	}

	for _, badDraft := range [][]map[string]any{
		{{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}}},
		{{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}}},
	} {
		srvBad := newMockGeminiEnvelopeServer(badDraft, "gemini-3.5-flash-lite-001")
		txFB, errFB := compileWithFallback(context.Background(), CompileInput{
			Prompt:        `Create VM "vm-a" with image bitnami/nginx`,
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
		if errFB != nil || txFB.EngineSource != EngineSourceDeterministicFallback || len(txFB.Operations) != 1 || txFB.Operations[0].Spec["image_ref"] != "bitnami/nginx" {
			t.Fatalf("expected fallback to deterministic preserving bitnami/nginx on bad Gemini image_ref, got tx=%+v err=%v", txFB, errFB)
		}
	}

	srvNamedImg := newMockGeminiEnvelopeServer([]map[string]any{
		{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "image", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}},
	}, "gemini-3.5-flash-lite-001")
	txNamedImgGem, errNamedImgGem := compileWithFallback(context.Background(), CompileInput{
		Prompt:        `Create VM image`,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, Config{
		APIKey:                 "test-key",
		Model:                  DefaultGeminiModel,
		BaseURL:                srvNamedImg.URL,
		AllowLocalTestEndpoint: true,
		Timeout:                2 * time.Second,
	})
	srvNamedImg.Close()
	if errNamedImgGem != nil || txNamedImgGem.EngineSource != EngineSourceGemini || len(txNamedImgGem.Operations) != 1 || txNamedImgGem.Operations[0].TargetName != "image" || txNamedImgGem.Operations[0].Spec["image_ref"] != "ubuntu-24.04-cloudimg" {
		t.Fatalf("expected keyed Create VM image to pass with target image and default image_ref, got tx=%+v err=%v", txNamedImgGem, errNamedImgGem)
	}
	txNamedImgDet, errNamedImgDet := compileWithFallback(context.Background(), CompileInput{
		Prompt:        `Create VM image`,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, Config{})
	if errNamedImgDet != nil || txNamedImgDet.EngineSource != EngineSourceDeterministicFallback || len(txNamedImgDet.Operations) != 1 || txNamedImgDet.Operations[0].TargetName != "image" || txNamedImgDet.Operations[0].Spec["image_ref"] != "ubuntu-24.04-cloudimg" {
		t.Fatalf("expected keyless Create VM image to pass with target image and default image_ref, got tx=%+v err=%v", txNamedImgDet, errNamedImgDet)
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
	} {
		srvOK := newMockGeminiEnvelopeServer([]map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": tc.target, "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": tc.imgRef}},
		}, "gemini-3.5-flash-lite-001")
		txGem, errGem := compileWithFallback(context.Background(), CompileInput{
			Prompt:        tc.prompt,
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
		if errGem != nil || txGem.EngineSource != EngineSourceGemini || len(txGem.Operations) != 1 || txGem.Operations[0].TargetName != tc.target || txGem.Operations[0].Spec["image_ref"] != tc.imgRef {
			t.Fatalf("%q: expected keyed compileWithFallback target=%q image_ref=%q, got tx=%+v err=%v", tc.prompt, tc.target, tc.imgRef, txGem, errGem)
		}

		txDet, errDet := compileWithFallback(context.Background(), CompileInput{
			Prompt:        tc.prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{})
		if errDet != nil || txDet.EngineSource != EngineSourceDeterministicFallback || len(txDet.Operations) != 1 || txDet.Operations[0].TargetName != tc.target || txDet.Operations[0].Spec["image_ref"] != tc.imgRef {
			t.Fatalf("%q: expected keyless compileWithFallback target=%q image_ref=%q, got tx=%+v err=%v", tc.prompt, tc.target, tc.imgRef, txDet, errDet)
		}
	}

	for _, tc := range []struct {
		prompt string
		imgRef string
	}{
		{"Create VM vm-a\nimage: bitnami/nginx", "bitnami/nginx"},
		{"Create VM vm-a\n  image: bitnami/nginx", "bitnami/nginx"},
		{"Create VM vm-a with image registry:80/acme/nginx", "registry:80/acme/nginx"},
		{"Create VM vm-a with image [::1]:5000/acme/nginx", "[::1]:5000/acme/nginx"},
		{"Create VM vm-a\nimage: ghcr.io/acme/update:latest", "ghcr.io/acme/update:latest"},
		{"Create VM vm-a\nimage: ghcr.io/acme/delete:latest", "ghcr.io/acme/delete:latest"},
		{"Create VM vm-a\nimage: ghcr.io/acme/keep:latest", "ghcr.io/acme/keep:latest"},
		{"Create VM vm-a with image ghcr.io/acme/keep:latest", "ghcr.io/acme/keep:latest"},
		{"Create VM vm-a\nimage: registry:80/acme/update:latest", "registry:80/acme/update:latest"},
	} {
		srvOK := newMockGeminiEnvelopeServer([]map[string]any{
			{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": tc.imgRef}},
		}, "gemini-3.5-flash-lite-001")
		txGem, errGem := compileWithFallback(context.Background(), CompileInput{
			Prompt:        tc.prompt,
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
		if errGem != nil || txGem.EngineSource != EngineSourceGemini || len(txGem.Operations) != 1 || txGem.Operations[0].TargetName != "vm-a" || txGem.Operations[0].Spec["image_ref"] != tc.imgRef {
			t.Fatalf("%q: expected keyed compileWithFallback image_ref=%q, got tx=%+v err=%v", tc.prompt, tc.imgRef, txGem, errGem)
		}

		for _, badDraft := range [][]map[string]any{
			{{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}}},
			{{"action": "OPERATION_ACTION_CREATE", "kind": "RESOURCE_KIND_VIRTUAL_MACHINE", "target_name": "vm-a", "spec": map[string]any{"vcpu": 2, "memory_mib": 4096}}},
		} {
			srvBad := newMockGeminiEnvelopeServer(badDraft, "gemini-3.5-flash-lite-001")
			txFB, errFB := compileWithFallback(context.Background(), CompileInput{
				Prompt:        tc.prompt,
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
			if errFB != nil || txFB.EngineSource != EngineSourceDeterministicFallback || len(txFB.Operations) != 1 || txFB.Operations[0].TargetName != "vm-a" || txFB.Operations[0].Spec["image_ref"] != tc.imgRef {
				t.Fatalf("%q: expected fallback preserving %q on bad Gemini draft, got tx=%+v err=%v", tc.prompt, tc.imgRef, txFB, errFB)
			}
		}

		txDet, errDet := compileWithFallback(context.Background(), CompileInput{
			Prompt:        tc.prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{})
		if errDet != nil || txDet.EngineSource != EngineSourceDeterministicFallback || len(txDet.Operations) != 1 || txDet.Operations[0].TargetName != "vm-a" || txDet.Operations[0].Spec["image_ref"] != tc.imgRef {
			t.Fatalf("%q: expected keyless compileWithFallback image_ref=%q, got tx=%+v err=%v", tc.prompt, tc.imgRef, txDet, errDet)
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
		txGem, errGem := compileWithFallback(context.Background(), CompileInput{
			Prompt:        badPrompt,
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
		if errGem == nil || len(txGem.Operations) != 0 {
			t.Fatalf("%q: expected keyed compileWithFallback to reject, got tx=%+v err=%v", badPrompt, txGem, errGem)
		}

		txDet, errDet := compileWithFallback(context.Background(), CompileInput{
			Prompt:        badPrompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{})
		if errDet == nil || len(txDet.Operations) != 0 {
			t.Fatalf("%q: expected keyless compileWithFallback to reject, got tx=%+v err=%v", badPrompt, txDet, errDet)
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
		txGem, errGem := compileWithFallback(context.Background(), CompileInput{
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
		if errGem != nil || txGem.EngineSource != EngineSourceGemini || len(txGem.Operations) != 1 || txGem.Operations[0].Spec["image_ref"] != imgCase.imgRef {
			t.Fatalf("%q: expected Gemini image_ref=%q, got tx=%+v err=%v", imgCase.prompt, imgCase.imgRef, txGem, errGem)
		}

		txDet, errDet := compileWithFallback(context.Background(), CompileInput{
			Prompt:        imgCase.prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{})
		if errDet != nil || txDet.EngineSource != EngineSourceDeterministicFallback || len(txDet.Operations) != 1 || txDet.Operations[0].Spec["image_ref"] != imgCase.imgRef {
			t.Fatalf("%q: expected keyless image_ref=%q, got tx=%+v err=%v", imgCase.prompt, imgCase.imgRef, txDet, errDet)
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
		txGem, errGem := compileWithFallback(context.Background(), CompileInput{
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
		if errGem == nil || len(txGem.Operations) != 0 {
			t.Fatalf("%q: expected keyed compileWithFallback to reject, got tx=%+v err=%v", badCase.prompt, txGem, errGem)
		}

		txDet, errDet := compileWithFallback(context.Background(), CompileInput{
			Prompt:        badCase.prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{})
		if errDet == nil || len(txDet.Operations) != 0 {
			t.Fatalf("%q: expected keyless compileWithFallback to reject, got tx=%+v err=%v", badCase.prompt, txDet, errDet)
		}
	}
}
