package compiler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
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

func TestDeterministicSubnetRefAndSafeUpdateMerge(t *testing.T) {
	tctx := &TenantContext{
		TenantID: "prod-core",
		VPCs:     []VPCContext{{ID: "vpc-prod", Name: "vpc-prod", CIDRBlock: "10.20.0.0/16"}},
		Subnets: []SubnetContext{
			{ID: "sub-red", VPCID: "vpc-prod", Name: "red", CIDRBlock: "10.20.1.0/24", GatewayIP: "10.20.1.1"},
			{ID: "sub-blue", VPCID: "vpc-prod", Name: "blue", CIDRBlock: "10.20.2.0/24", GatewayIP: "10.20.2.1"},
		},
		Workloads: []WorkloadContext{
			{
				ID:        "app-01",
				Name:      "app-01",
				Kind:      "WORKLOAD_KIND_VM",
				VCPU:      2,
				MemoryMiB: 16384,
				ImageRef:  "debian:12-custom",
				NodeName:  "ark-node-02",
				NICs: []NICContext{
					{NICName: "eth0", SubnetID: "sub-blue", IPAddress: "10.20.2.15", VLANID: 30},
				},
			},
		},
	}

	for _, prompt := range []string{
		"Create VM app-01 in subnet blue",
		"서브넷 blue에 VM app-01 생성",
	} {
		tx, err := CompileWithContext(context.Background(), CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{})
		if err != nil {
			t.Fatalf("%q: unexpected error: %v", prompt, err)
		}
		op := tx.Operations[0]
		if op.Kind != KindVirtualMachine || op.TargetName != "app-01" {
			t.Fatalf("%q: expected VM app-01, got kind=%s target=%s", prompt, op.Kind, op.TargetName)
		}
		nics := op.Spec["nics"].([]map[string]any)
		if len(nics) != 1 || nics[0]["subnet_id"] != "sub-blue" {
			t.Fatalf("%q: expected sub-blue binding, got %+v", prompt, nics)
		}
	}

	if _, err := CompileWithContext(context.Background(), CompileInput{
		Prompt:        "Create VM app-99 in subnet missing-net",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, Config{}); err == nil {
		t.Fatal("expected error for nonexistent referenced subnet")
	}

	updTx, err := CompileWithContext(context.Background(), CompileInput{
		Prompt:        "resize vm app-01 to 4 vcpu",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, Config{})
	if err != nil {
		t.Fatalf("resize update failed: %v", err)
	}
	updOp := updTx.Operations[0]
	if !updOp.PatchUpdate || updOp.PartialNicRewire {
		t.Fatalf("expected patch_update=true partial_nic_rewire=false, got %+v", updOp)
	}
	spec := updOp.Spec
	if spec["vcpu"] != 4 || len(spec) != 1 {
		t.Fatalf("expected patch-only update with only vcpu=4, got %+v", spec)
	}

	if _, err := CompileWithContext(context.Background(), CompileInput{
		Prompt:        "resize vm unknown-vm to 4 vcpu",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, Config{}); err == nil {
		t.Fatal("expected error updating unknown VM without existing spec")
	}
}

func TestPatchOnlyUpdatePreservesMultiNICVolumeGPUAndRejectsCreateDefaults(t *testing.T) {
	tctx := &TenantContext{
		TenantID: "prod-core",
		VPCs:     []VPCContext{{ID: "vpc-prod", Name: "vpc-prod", CIDRBlock: "10.20.0.0/16"}},
		Subnets: []SubnetContext{
			{ID: "sub-red", VPCID: "vpc-prod", Name: "red", CIDRBlock: "10.20.1.0/24", GatewayIP: "10.20.1.1"},
			{ID: "sub-blue", VPCID: "vpc-prod", Name: "blue", CIDRBlock: "10.20.2.0/24", GatewayIP: "10.20.2.1"},
		},
		StoragePools: []StoragePoolContext{{Name: "first-pool"}},
		Volumes:      []VolumeContext{{ID: "vol-data", Name: "vol-data", PoolName: "second-pool", SizeGiB: 40}},
		Workloads: []WorkloadContext{
			{
				ID:         "gpu-vm",
				Name:       "gpu-vm",
				Kind:       "WORKLOAD_KIND_VM",
				VCPU:       8,
				MemoryMiB:  32768,
				ImageRef:   "custom-gpu:v1",
				GPUProfile: "nvidia-l40s",
				NodeName:   "ark-node-03",
				NICs: []NICContext{
					{NICName: "eth0", SubnetID: "sub-red", IPAddress: "10.20.1.10", MACAddress: "52:54:00:aa:bb:01"},
					{NICName: "eth1", SubnetID: "sub-blue", IPAddress: "10.20.2.20", MACAddress: "52:54:00:aa:bb:02"},
				},
				Volumes: []VolumeContext{
					{ID: "root-disk", Name: "root-disk", PoolName: "nvme-pool", SizeGiB: 100, Bootable: true},
				},
			},
		},
	}

	cpuPatch, err := CompileWithContext(context.Background(), CompileInput{
		Prompt:        "resize vm gpu-vm to 16 vcpu",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, Config{})
	if err != nil {
		t.Fatalf("cpu resize patch error: %v", err)
	}
	if !cpuPatch.Operations[0].PatchUpdate || cpuPatch.Operations[0].PartialNicRewire {
		t.Fatalf("unexpected flags on cpu resize: %+v", cpuPatch.Operations[0])
	}
	if len(cpuPatch.Operations[0].Spec) != 1 || cpuPatch.Operations[0].Spec["vcpu"] != 16 {
		t.Fatalf("cpu resize must emit only vcpu patch, got %+v", cpuPatch.Operations[0].Spec)
	}
	for _, forbidden := range []string{"nics", "volumes", "gpu_profile", "image_ref"} {
		if _, exists := cpuPatch.Operations[0].Spec[forbidden]; exists {
			t.Fatalf("patch update must not emit untouched field %s: %+v", forbidden, cpuPatch.Operations[0].Spec)
		}
	}

	nicPatch, err := CompileWithContext(context.Background(), CompileInput{
		Prompt:        "update vm gpu-vm eth0 to subnet blue",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, Config{})
	if err != nil {
		t.Fatalf("nic patch error: %v", err)
	}
	nicOp := nicPatch.Operations[0]
	if !nicOp.PatchUpdate || !nicOp.PartialNicRewire {
		t.Fatalf("expected patch_update=true partial_nic_rewire=true, got %+v", nicOp)
	}
	patchedNICs, _ := nicOp.Spec["nics"].([]map[string]any)
	if len(patchedNICs) != 1 || patchedNICs[0]["nic_name"] != "eth0" || patchedNICs[0]["subnet_id"] != "sub-blue" {
		t.Fatalf("expected single eth0 patch to sub-blue, got %+v", nicOp.Spec["nics"])
	}

	volPatch, err := CompileWithContext(context.Background(), CompileInput{
		Prompt:        "resize volume vol-data to 80gb",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, Config{})
	if err != nil {
		t.Fatalf("volume resize patch error: %v", err)
	}
	if !volPatch.Operations[0].PatchUpdate {
		t.Fatalf("expected patch_update=true on volume update")
	}
	if volPatch.Operations[0].Spec["size_gib"] != 80 {
		t.Fatalf("expected size_gib=80, got %+v", volPatch.Operations[0].Spec)
	}
	if _, hasPool := volPatch.Operations[0].Spec["pool_name"]; hasPool {
		t.Fatalf("volume size update must not inject CREATE default pool_name: %+v", volPatch.Operations[0].Spec)
	}
}

func TestDeterministicRejectsIndentedBlockquoteAndQuotedProhibitionLists(t *testing.T) {
	tctx := &TenantContext{
		TenantID: "prod-core",
		VPCs:     []VPCContext{{ID: "vpc-prod", Name: "vpc-prod", CIDRBlock: "10.20.0.0/16"}},
		Subnets:  []SubnetContext{{ID: "sub-app", VPCID: "vpc-prod", Name: "sub-app", CIDRBlock: "10.20.1.0/24", GatewayIP: "10.20.1.1"}},
		Workloads: []WorkloadContext{
			{ID: "db-01", Name: "db-01", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 8192, NICs: []NICContext{{NICName: "eth0", SubnetID: "sub-app", IPAddress: "10.20.1.10"}}},
			{ID: "db-02", Name: "db-02", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 8192, NICs: []NICContext{{NICName: "eth0", SubnetID: "sub-app", IPAddress: "10.20.1.11"}}},
			{ID: "app-01", Name: "app-01", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 8192, NICs: []NICContext{{NICName: "eth0", SubnetID: "sub-app", IPAddress: "10.20.1.12"}}},
			{ID: "web-01", Name: "web-01", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 8192, NICs: []NICContext{{NICName: "eth0", SubnetID: "sub-app", IPAddress: "10.20.1.13"}}},
		},
	}

	blocked := []string{
		"Do not delete:\n- delete vm db-01.\n  This VM handles primary traffic.\n- remove vm db-02.\n  Keep this replica online.\n- destroy vm app-01.",
		"다음 작업 금지:\n- vm db-01 삭제.\n  이 VM은 결제 트래픽을 처리합니다.\n- vm db-02 제거.\n- vm app-01 폐기.",
		"> Do not delete:\n> - delete vm db-01.\n>   This VM handles primary traffic.\n> - remove vm db-02.",
		"> 다음 작업 금지:\n> - vm db-01 삭제.\n>   이 VM은 결제 트래픽을 처리합니다.\n> - vm db-02 제거.",
		`Do not execute "delete vm db-01; remove vm db-02; destroy vm app-01"`,
		"Never run `delete vm db-01; remove vm db-02; destroy vm app-01`",
		`금지: "vm db-01 삭제; vm db-02 제거; vm app-01 폐기"`,
	}

	for _, prompt := range blocked {
		if tx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test"); err == nil || len(tx.Operations) != 0 {
			t.Fatalf("%q: expected deterministic rejection with 0 ops, got ops=%+v err=%v", prompt, tx.Operations, err)
		}
	}

	mixPrompts := []string{
		"> Do not delete:\n> - delete vm db-01.\n>   This VM handles primary traffic.\n> - remove vm db-02.\n\nDelete vm web-01.",
		`Do not execute "delete vm db-01; remove vm db-02"; delete vm web-01`,
	}
	for _, prompt := range mixPrompts {
		tx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test")
		if err != nil {
			t.Fatalf("%q: unexpected error: %v", prompt, err)
		}
		if len(tx.Operations) != 1 || tx.Operations[0].Action != ActionDelete || tx.Operations[0].TargetName != "web-01" {
			t.Fatalf("%q: expected ONLY DELETE web-01, got %+v", prompt, tx.Operations)
		}
	}
}

func TestKoreanNegatedDesireAndAuxFollowGuardsDeterministic(t *testing.T) {
	tctx := &TenantContext{TenantID: "prod-core"}

	for _, negPrompt := range []string{
		"prod-vpc VPC(10.40.0.0/16)를 만들고 싶지 않으니 web-02 VM만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 싶지 않고 web-02 VM만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 싶지는 않으니 web-02 VM만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 추가하고 싶지 않고 web-02 VM만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 싶지도 않고, web-02 VM만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 싶지도 않고 web-02 VM만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 생성하고 싶지도 않아서, web-02 VM만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고싶지도 않아서 web-02 VM만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 싶지가 않아서, web-02 VM만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 싶지 않습니다, web-02 VM만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 싶지 않아요, web-02 VM만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 싶진 않고 web-02 VM만 생성해줘",
	} {
		txNeg, errNeg := CompileWithContext(context.Background(), CompileInput{
			Prompt:        negPrompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{})
		if errNeg != nil {
			t.Fatalf("%q: unexpected error: %v", negPrompt, errNeg)
		}
		if len(txNeg.Operations) != 1 || txNeg.Operations[0].Action != ActionCreate || txNeg.Operations[0].Kind != KindVirtualMachine || txNeg.Operations[0].TargetName != "web-02" {
			t.Fatalf("%q: expected ONLY CREATE web-02, got %+v", negPrompt, txNeg.Operations)
		}
	}

	for _, posPrompt := range []string{
		"prod-vpc VPC(10.40.0.0/16)를 생성하고 내부에 있는 app-sub 서브넷을 삭제해줘",
		"prod-vpc VPC(10.40.0.0/16)를 생성하고 이미 있는 app-sub 서브넷을 삭제해줘",
	} {
		txPos, errPos := CompileWithContext(context.Background(), CompileInput{
			Prompt:        posPrompt,
			TenantID:      "prod-core",
			TenantContext: &TenantContext{TenantID: "prod-core", Subnets: []SubnetContext{{Name: "app-sub", CIDRBlock: "10.40.1.0/24"}}},
		}, Config{})
		if errPos != nil {
			t.Fatalf("%q: expected compound clause to succeed, got %v", posPrompt, errPos)
		}
		if len(txPos.Operations) != 2 || txPos.Operations[0].Kind != KindVPC || txPos.Operations[1].Action != ActionDelete || txPos.Operations[1].TargetName != "app-sub" {
			t.Fatalf("%q: unexpected ops for positive compound prompt: %+v", posPrompt, txPos.Operations)
		}
	}

	tctxProd := &TenantContext{
		TenantID: "prod-core",
		Workloads: []WorkloadContext{
			{ID: "vm-prod", Name: "vm-prod", Kind: KindVirtualMachine, VCPU: 2, MemoryMiB: 2048},
		},
	}
	for _, tc := range []struct {
		prompt     string
		firstKind  string
		firstTarget string
	}{
		{
			prompt:      "web-02 VM을 생성하고 주요 서비스용 vm-prod VM을 삭제해줘",
			firstKind:   KindVirtualMachine,
			firstTarget: "web-02",
		},
		{
			prompt:      "prod-vpc VPC(10.40.0.0/16)를 생성하고 주요 서비스용 vm-prod VM을 삭제해줘",
			firstKind:   KindVPC,
			firstTarget: "prod-vpc",
		},
		{
			prompt:      "web-02 VM을 생성하고 보고 서버 vm-prod VM을 삭제해줘",
			firstKind:   KindVirtualMachine,
			firstTarget: "web-02",
		},
		{
			prompt:      "web-02 VM을 생성하고 보안용 vm-prod VM을 삭제해줘",
			firstKind:   KindVirtualMachine,
			firstTarget: "web-02",
		},
	} {
		txReplace, errReplace := CompileWithContext(context.Background(), CompileInput{
			Prompt:        tc.prompt,
			TenantID:      "prod-core",
			TenantContext: tctxProd,
		}, Config{})
		if errReplace != nil {
			t.Fatalf("%q: unexpected error: %v", tc.prompt, errReplace)
		}
		if len(txReplace.Operations) != 2 ||
			txReplace.Operations[0].Action != ActionCreate ||
			txReplace.Operations[0].Kind != tc.firstKind ||
			txReplace.Operations[0].TargetName != tc.firstTarget ||
			txReplace.Operations[1].Action != ActionDelete ||
			txReplace.Operations[1].Kind != KindVirtualMachine ||
			txReplace.Operations[1].TargetName != "vm-prod" {
			t.Fatalf("%q: expected [CREATE %s %s, DELETE VirtualMachine vm-prod], got %+v", tc.prompt, tc.firstKind, tc.firstTarget, txReplace.Operations)
		}
	}

	for _, unsplitPrompt := range []string{
		"web-02 VM을 생성하고 있는 vm-prod VM을 삭제해줘",
		"web-02 VM을 만들고 주요 서비스용 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성한 후 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성해 주고 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성해주고 vm-prod VM을 삭제해줘",
		"web-02 VM을 만든 뒤 vm-prod VM을 삭제해줘",
		"web-02 VM을 만든 다음 vm-prod VM을 삭제해줘",
		"web-02 VM을 추가한 뒤 vm-prod VM을 삭제해줘",
		"web-02 VM을 만들어 주고 vm-prod VM을 삭제해줘",
		"web-02 VM 생성 후 vm-prod VM 삭제해줘",
	} {
		txUnsplit, errUnsplit := CompileWithContext(context.Background(), CompileInput{
			Prompt:        unsplitPrompt,
			TenantID:      "prod-core",
			TenantContext: tctxProd,
		}, Config{})
		if errUnsplit == nil || len(txUnsplit.Operations) != 0 {
			t.Fatalf("%q: expected fail-closed rejection on unsplit create+delete clause, got ops=%+v err=%v", unsplitPrompt, txUnsplit.Operations, errUnsplit)
		}
	}

	for _, delOnlyPrompt := range []string{
		"생성된 vm-prod VM을 삭제해줘",
		"배포용 vm-prod VM을 삭제해줘",
		"어제 생성한 vm-prod VM을 삭제해줘",
		"내가 만든 vm-prod VM을 삭제해줘",
		"어제 생성해 둔 vm-prod VM을 삭제해줘",
		"prod-vpc VPC를 만들고 싶지 않으니 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 싶지 않으니 vm-prod VM을 삭제해줘",
		"새 VM은 안 만들고 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하지 않은 채 vm-prod VM을 삭제해줘",
	} {
		txDel, errDel := CompileWithContext(context.Background(), CompileInput{
			Prompt:        delOnlyPrompt,
			TenantID:      "prod-core",
			TenantContext: tctxProd,
		}, Config{})
		if errDel != nil {
			t.Fatalf("%q: unexpected error on valid delete-only prompt: %v", delOnlyPrompt, errDel)
		}
		if len(txDel.Operations) != 1 || txDel.Operations[0].Action != ActionDelete || txDel.Operations[0].Kind != KindVirtualMachine || txDel.Operations[0].TargetName != "vm-prod" {
			t.Fatalf("%q: expected [DELETE VirtualMachine vm-prod], got %+v", delOnlyPrompt, txDel.Operations)
		}
	}
}
