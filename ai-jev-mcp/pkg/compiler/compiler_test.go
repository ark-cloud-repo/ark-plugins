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

func TestKoreanNegatedDesireGuardsDeterministic(t *testing.T) {
	tctx := &TenantContext{
		TenantID: "prod-core",
		VPCs:     []VPCContext{{ID: "vpc-main", Name: "vpc-main", CIDRBlock: "10.20.0.0/16"}},
		Subnets:  []SubnetContext{{ID: "sub-app", Name: "sub-app", VPCID: "vpc-main", CIDRBlock: "10.20.1.0/24", VLANID: 101}},
		Workloads: []WorkloadContext{
			{ID: "vm-prod", Name: "vm-prod", Kind: KindVirtualMachine, VCPU: 2, MemoryMiB: 2048, SubnetID: "sub-app"},
			{ID: "web-01", Name: "web-01", Kind: KindVirtualMachine, VCPU: 2, MemoryMiB: 2048, SubnetID: "sub-app"},
		},
	}

	for _, prompt := range []string{
		"prod-vpc VPC(10.40.0.0/16)를 만들고 싶지 않으니 web-02 VM만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 싶지도 않고, web-02 VM만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 싶지는 않아서요, web-02 VM만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 싶진 않으니깐 web-02 VM만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 싶질 않기에 web-02 VM만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 싶지 않습니다, web-02 VM만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 싶지 않은지라 web-02 VM만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 싶지 않은데 web-02 VM만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 싶지 않은 채로 web-02 VM만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 싶지 않으시니 web-02 VM만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고싶지도 않아서 web-02 VM만 생성해줘",
	} {
		tx, err := CompileDeterministicWithContext(CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}, "test")
		if err != nil {
			t.Fatalf("%q: unexpected error: %v", prompt, err)
		}
		if len(tx.Operations) != 1 || tx.Operations[0].Action != ActionCreate || tx.Operations[0].Kind != KindVirtualMachine || tx.Operations[0].TargetName != "web-02" {
			t.Fatalf("%q: expected ONLY CREATE VM web-02, got %+v", prompt, tx.Operations)
		}
	}

	txDel, err := CompileDeterministicWithContext(CompileInput{
		Prompt:        "web-02 VM은 만들고 싶지 않으니 vm-prod VM만 삭제해줘",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, "test")
	if err != nil || len(txDel.Operations) != 1 || txDel.Operations[0].Action != ActionDelete || txDel.Operations[0].TargetName != "vm-prod" {
		t.Fatalf("expected ONLY DELETE vm-prod, got ops=%+v err=%v", txDel.Operations, err)
	}

	txCreate, err := CompileDeterministicWithContext(CompileInput{
		Prompt:        "vm-prod VM은 삭제하고 싶지 않으니 web-02 VM만 생성해줘",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, "test")
	if err != nil || len(txCreate.Operations) != 1 || txCreate.Operations[0].Action != ActionCreate || txCreate.Operations[0].TargetName != "web-02" {
		t.Fatalf("expected ONLY CREATE web-02, got ops=%+v err=%v", txCreate.Operations, err)
	}

	for _, prompt := range []string{
		"삭제하고 싶지 않은 vm-prod VM은 건드리지 말고 web-01 VM만 삭제해줘",
		"삭제하고 싶지 않으신 vm-prod VM은 건드리지 말고 web-01 VM만 삭제해줘",
	} {
		txAdnom, err := CompileDeterministicWithContext(CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}, "test")
		if err != nil || len(txAdnom.Operations) != 1 || txAdnom.Operations[0].Action != ActionDelete || txAdnom.Operations[0].TargetName != "web-01" {
			t.Fatalf("%q: expected ONLY DELETE web-01, got ops=%+v err=%v", prompt, txAdnom.Operations, err)
		}
	}

	for _, prompt := range []string{
		"web-02 VM을 생성하고 주요 서비스용 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 내부에 있는 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 이미 있는 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 싶고 vm-prod VM은 삭제해줘",
	} {
		txPos, err := CompileDeterministicWithContext(CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}, "test")
		if err != nil {
			t.Fatalf("%q: unexpected error: %v", prompt, err)
		}
		if len(txPos.Operations) != 2 ||
			txPos.Operations[0].Action != ActionCreate || txPos.Operations[0].TargetName != "web-02" ||
			txPos.Operations[1].Action != ActionDelete || txPos.Operations[1].TargetName != "vm-prod" {
			t.Fatalf("%q: expected [CREATE web-02, DELETE vm-prod], got %+v", prompt, txPos.Operations)
		}
	}

	prefixes := []string{
		"삭제하고 싶지 않다는",
		"삭제하고 싶지 않으셨던",
		"삭제하고 싶지 않다고 한",
	}
	tails := []string{
		"vm-prod VM은 삭제 대상에서 제외해줘",
		"vm-prod VM은 삭제 목록에서 제외해줘",
		"vm-prod VM을 삭제 목록에서 빼줘",
	}
	for _, pfx := range prefixes {
		for _, tail := range tails {
			prompt := pfx + " " + tail
			txExcl, errExcl := CompileDeterministicWithContext(CompileInput{
				Prompt:        prompt,
				TenantID:      "prod-core",
				TenantContext: tctx,
			}, "test")
			if errExcl == nil || len(txExcl.Operations) != 0 {
				t.Fatalf("%q: expected error and 0 ops, got ops=%+v err=%v", prompt, txExcl.Operations, errExcl)
			}
		}
	}

	txPosDel, errPosDel := CompileDeterministicWithContext(CompileInput{
		Prompt:        "vm-prod VM을 삭제하고 싶지 않으니 web-01 VM만 삭제해줘",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, "test")
	if errPosDel != nil || len(txPosDel.Operations) != 1 || txPosDel.Operations[0].Action != ActionDelete || txPosDel.Operations[0].TargetName != "web-01" {
		t.Fatalf("expected ONLY DELETE web-01, got ops=%+v err=%v", txPosDel.Operations, errPosDel)
	}

	for _, prompt := range []string{
		"삭제하고 싶지 않으니 vm-prod VM을 삭제 목록에서 좀 빼줘",
		"삭제하고 싶지 않아서 vm-prod VM은 삭제 대상에서 일단 제외해줘",
		"삭제하고 싶지 않으니 vm-prod VM을 삭제 목록에서 빼줘",
		"삭제하고 싶지 않아서 vm-prod VM은 삭제 대상에서 제외해줘",
		"삭제하고 싶지 않으니 삭제 목록에서 vm-prod VM을 좀 빼줘",
		"삭제하고 싶지 않아 vm-prod VM은 삭제 대상에서 일단 제외해줘",
		"vm-prod VM은 삭제 대상에서 이번에는 먼저 일단 제외해줘",
		"vm-prod VM을 삭제 목록에서 당분간 좀 빼 줘",
		"삭제하고 싶지 않아 보이는 vm-prod VM은 삭제 대상에서 일단 제외해줘",
		"삭제하고 싶지 않으니 vm-prod VM을 삭제 목록에선 좀 뺄게요",
		"삭제하고 싶지 않아서 vm-prod VM은 삭제 대상 중에선 일단 제외해줘",
		"삭제하고 싶지 않으니 vm-prod VM을 삭제 목록에 넣지 마세요",
	} {
		txExcl, errExcl := CompileDeterministicWithContext(CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test")
		if errExcl == nil || len(txExcl.Operations) != 0 {
			t.Fatalf("%q: expected error and 0 ops, got ops=%+v err=%v", prompt, txExcl.Operations, errExcl)
		}
	}

	for _, prompt := range []string{
		"삭제하고 싶지 않으니 vm-prod VM을 삭제 목록에서 좀 빼고 web-01 VM만 삭제해줘",
		"삭제하고 싶지 않아서 vm-prod VM은 삭제 대상에서 일단 제외하고 web-01 VM만 삭제해줘",
		"web-01 VM만 삭제해줘, vm-prod VM을 삭제 목록에서 좀 빼줘",
		"vm-prod VM을 삭제하고 싶지 않아 web-01 VM만 삭제해줘",
		"web-01 VM만 삭제해줘, vm-prod VM을 삭제 대상에서 일단 제외해줘",
		"삭제하고 싶지 않으니 vm-prod VM을 삭제 목록에서 좀 빼 두고 web-01 VM만 삭제해줘",
		"삭제 대상에서 web-01 VM만 삭제해줘",
	} {
		txWeb, errWeb := CompileDeterministicWithContext(CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test")
		if errWeb != nil || len(txWeb.Operations) != 1 || txWeb.Operations[0].Action != ActionDelete || txWeb.Operations[0].TargetName != "web-01" {
			t.Fatalf("%q: expected ONLY DELETE web-01, got ops=%+v err=%v", prompt, txWeb.Operations, errWeb)
		}
	}
}
