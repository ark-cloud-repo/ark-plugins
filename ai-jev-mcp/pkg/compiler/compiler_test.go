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

func TestKoreanActionListAndScopeMatrixDeterministic(t *testing.T) {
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

	blockedStandalone := []string{
		"vm-prod VM을 삭제 목록에서 빼지 마",
		"vm-prod VM을 삭제 목록에서 제외하지 마",
		"vm-prod VM을 삭제 목록에서 지우지 마",
		"vm-prod VM을 삭제 목록에 남겨둬",
		"vm-prod VM은 삭제 목록에서 지워줘",
		"vm-prod VM은 삭제 목록에서 제거해줘",
		"vm-prod VM을 삭제 목록에서 당분간 좀 빼 줘",
		"vm-prod VM은 삭제 대상에서 이번에는 먼저 일단 제외해줘",
		"삭제 목록에서 vm-prod VM을 좀 빼줘",
		"vm-prod VM을 삭제 목록에선 좀 뺄게요",
		"vm-prod VM은 삭제 대상 중에선 일단 제외해줘",
		"vm-prod VM은 삭제 대상이 아니야",
		"vm-prod VM을 삭제 목록에 넣지 마세요",
		"vm-prod VM은 삭제 대상에 포함하지 마",
		"vm-prod VM을 삭제 목록에 추가해줘",
		"vm-prod VM을 삭제 목록엔 넣지 마",
		"vm-prod VM은 삭제 목록엔 남겨둬",
		"vm-prod VM을 삭제 목록엔 추가해줘",
		"vm-prod VM을 삭제 목록 안엔 넣지 마",
		"vm-prod VM은 삭제 목록엔 표시돼 있어",
		"vm-prod VM은 삭제 목록에서 삭제해줘",
		"삭제 목록에서 vm-prod VM을 삭제해줘",
		"생성 목록에서 vm-prod VM을 삭제해줘",
		"수정 목록에서 vm-prod VM을 삭제해줘",
		"vm-prod VM을 배포 목록에서 삭제해줘",
		"vm-prod VM은 삭제 대상에서 제거해줘",
		"생성 대상에서 vm-prod VM을 삭제해줘",
		"삭제 대상이 아닌 vm-prod VM 삭제해줘",
		"vm-prod VM은 삭제 대상이 아닌데 vm-prod VM 삭제해줘",
		"삭제 대상이 아닌데 vm-prod VM 삭제해줘",
		"vm-prod VM은 삭제 대상이 아닙니다",
		"삭제 목록에서 vm-prod VM을 추가로 제거해줘",
		"수정 목록에서 추가로 vm-prod VM을 삭제해줘",
		"vm-prod VM은 삭제 목록에서 추가로 제외해줘",
		"삭제 목록에서 vm-prod VM을 추가적으로 제거해줘",
		"vm-prod VM을 삭제 목록에 추가로 넣지 마",
		"vm-prod VM을 삭제 목록에 추가로 추가해줘",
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
		"vm-prod VM은 삭제 대상이 전혀 아니야",
		"vm-prod VM은 삭제 대상이 분명히 아닙니다",
	}
	for _, prompt := range blockedStandalone {
		tx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test")
		if err == nil || len(tx.Operations) != 0 {
			t.Fatalf("%q: expected error and 0 ops, got ops=%+v err=%v", prompt, tx.Operations, err)
		}
	}

	deleteWeb01Cases := []string{
		"vm-prod VM을 삭제 목록에서 빼지 말고 web-01 VM만 삭제해줘",
		"vm-prod VM을 삭제 목록에서 제외하지 않고 web-01 VM만 삭제해줘",
		"vm-prod VM을 삭제 목록에서 제외 안 하고 web-01 VM만 삭제해줘",
		"vm-prod VM을 삭제 목록에서 지우지 말고 web-01 VM만 삭제해줘",
		"vm-prod VM을 삭제 목록에 남겨두고 web-01 VM만 삭제해줘",
		"vm-prod VM을 삭제 목록엔 넣지 말고 web-01 VM만 삭제해줘",
		"vm-prod VM은 삭제 목록엔 남겨두고 web-01 VM만 삭제해줘",
		"vm-prod VM을 삭제 목록엔 추가하고 web-01 VM만 삭제해줘",
		"vm-prod VM은 삭제 대상이 아닌데 web-01 VM만 삭제해줘",
		"vm-prod는 삭제 목록에서 빼고 web-01만 삭제해줘",
		"vm-prod는 삭제 목록에서 지우고 web-01만 삭제해줘",
		"vm-prod는 삭제 목록에서 제거하고 web-01만 삭제해줘",
		"vm-prod VM을 삭제 목록에서 빼고 주요 서비스용 web-01 VM만 삭제해줘",
		"vm-prod VM을 삭제 목록에서 지우고 주요 서비스용 web-01 VM만 삭제해줘",
		"vm-prod VM을 삭제 목록에서 지워 주고 주요 서비스용 web-01 VM만 삭제해줘",
		"vm-prod VM을 삭제 목록에서 지워 주고 web-01 VM만 삭제해줘",
		"vm-prod VM을 삭제 목록에서 빼고 시스템 web-01 VM만 삭제해줘",
		"web-01 VM만 삭제해줘, vm-prod VM을 삭제 목록에서 좀 빼줘",
		"web-01 VM만 삭제해줘, vm-prod VM은 삭제 목록에서 지워줘",
		"삭제 대상에서 web-01 VM만 삭제해줘",
		"삭제 후보 중에서 web-01 VM만 삭제해줘",
		"web-01 VM만 삭제 대상에서 삭제해줘",
		"삭제 대상에서 빼어난 web-01 VM만 삭제해줘",
		"vm-prod VM은 삭제 목록에서 추가로 제외하고 web-01 VM만 삭제해줘",
		"vm-prod VM을 삭제 목록에서 추가로 빼지 말고 web-01 VM만 삭제해줘",
		"삭제 대상에서 추가로 web-01 VM만 삭제해줘",
		"vm-prod VM은 삭제 대상이 아닌데, web-01 VM만 삭제해줘",
		"vm-prod VM을 삭제 목록에서 빼고, web-01 VM만 삭제해줘",
		"vm-prod VM은 삭제 대상이 전혀 아닌데, web-01 VM만 삭제해줘",
		"삭제 대상이 web-01 VM이고 db-01 VM은 아니야. web-01 VM 삭제해줘",
		"Delete vm web-01 instead of deleting vm db-01",
	}
	for _, prompt := range deleteWeb01Cases {
		tx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test")
		if err != nil || len(tx.Operations) != 1 || tx.Operations[0].Action != ActionDelete || tx.Operations[0].TargetName != "web-01" {
			t.Fatalf("%q: expected ONLY DELETE web-01, got ops=%+v err=%v", prompt, tx.Operations, err)
		}
	}

	crossActionCases := []string{
		"web-02 VM은 생성 목록에서 제거하고 vm-prod VM만 삭제해줘",
		"생성 목록에서 제외된 vm-prod VM 삭제해줘",
		"생성 대상이 아닌 vm-prod VM 삭제해줘",
		"생성 대상이 전혀 아닌 vm-prod VM 삭제해줘",
		"생성 대상이 분명히 아닌 vm-prod VM 삭제해줘",
	}
	for _, prompt := range crossActionCases {
		tx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test")
		if err != nil || len(tx.Operations) != 1 || tx.Operations[0].Action != ActionDelete || tx.Operations[0].TargetName != "vm-prod" {
			t.Fatalf("%q: expected ONLY DELETE vm-prod, got ops=%+v err=%v", prompt, tx.Operations, err)
		}
	}

	txCreateAdv, errCreateAdv := CompileDeterministicWithContext(CompileInput{
		Prompt:        "추가로 web-02 VM을 생성해줘",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, "test")
	if errCreateAdv != nil || len(txCreateAdv.Operations) != 1 || txCreateAdv.Operations[0].Action != ActionCreate || txCreateAdv.Operations[0].TargetName != "web-02" {
		t.Fatalf("expected ONLY CREATE web-02, got ops=%+v err=%v", txCreateAdv.Operations, errCreateAdv)
	}
}

func TestKoreanNegatedDesireMatrixDeterministic(t *testing.T) {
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
		tx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test")
		if err == nil || len(tx.Operations) != 0 {
			t.Fatalf("%q: expected error and 0 ops, got ops=%+v err=%v", prompt, tx.Operations, err)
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
		tx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test")
		if err != nil || len(tx.Operations) != 1 || tx.Operations[0].Action != ActionDelete || tx.Operations[0].TargetName != "web-01" {
			t.Fatalf("%q: expected ONLY DELETE web-01, got ops=%+v err=%v", prompt, tx.Operations, err)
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
		tx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test")
		if err != nil || len(tx.Operations) != 1 || tx.Operations[0].Action != ActionCreate || tx.Operations[0].TargetName != "web-02" {
			t.Fatalf("%q: expected ONLY CREATE web-02, got ops=%+v err=%v", prompt, tx.Operations, err)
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
		tx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test")
		if err != nil || len(tx.Operations) != 2 ||
			tx.Operations[0].Action != ActionCreate || tx.Operations[0].TargetName != "web-02" ||
			tx.Operations[1].Action != ActionDelete || tx.Operations[1].TargetName != "vm-prod" {
			t.Fatalf("%q: expected [CREATE web-02, DELETE vm-prod], got ops=%+v err=%v", prompt, tx.Operations, err)
		}
	}
}

func TestKoreanProtectiveShortNegationAndENNegVerbsMatrixDeterministic(t *testing.T) {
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

	allowedDeleteOnly := []struct {
		prompt string
		target string
	}{
		{"web-02를 안 만들고 vm-prod 삭제", "vm-prod"},
		{"web-02를 안 만들고, vm-prod를 삭제해줘", "vm-prod"},
		{"web-02를 못 만들고 vm-prod 삭제", "vm-prod"},
		{"web-02를 생성하지 않은 채 vm-prod만 삭제", "vm-prod"},
		{"web-02를 생성 안 하고 vm-prod 삭제", "vm-prod"},
		{"web-02를 생성은 안 하고 vm-prod 삭제", "vm-prod"},
		{"fip-2를 발급 안 하고 vm-prod 삭제", "vm-prod"},
		{"fip-2를 할당 안 하고 vm-prod 삭제", "vm-prod"},
		{"vm-prod 삭제 (web-02 안 만들고)", "vm-prod"},
		{"vm-prod를 안 삭제하고 app-01을 삭제해줘", "app-01"},
		{"vm-prod를 삭제하지 않은 채 app-01을 삭제해줘", "app-01"},
		{"vm-prod를 삭제하지 않은 채로 app-01을 삭제해줘", "app-01"},
		{"vm-prod를 삭제 안 하고 app-01을 삭제해줘", "app-01"},
		{"vm-prod를 삭제 안 하시고 app-01을 삭제해줘", "app-01"},
		{"Delete vm-prod without creating web-02.", "vm-prod"},
		{"Delete vm-prod without spinning up web-02.", "vm-prod"},
		{"Delete vm-prod without requesting web-02.", "vm-prod"},
		{"Delete vm-prod without booting web-02.", "vm-prod"},
		{"Delete vm-prod without issuing fip-2.", "vm-prod"},
		{"Delete vm-prod on admin's request", "vm-prod"},
		{"Delete vm-prod after a network issue", "vm-prod"},
		{"Delete vm-prod with no issue", "vm-prod"},
		{"For this issue, delete vm-prod.", "vm-prod"},
		{"Delete vm-prod (do not create a VM named web-02).", "vm-prod"},
		{"app-01을 안 삭제하고 vm-prod를 삭제해줘", "vm-prod"},
		{"prod-core에서는 app-01을 삭제하지 말고 vm-prod를 삭제해줘", "vm-prod"},
		{"prod-core에서 sub-app에서는 app-01을 삭제하지 않은 채 vm-prod를 삭제해줘", "vm-prod"},
		{"sub-app 서브넷 내에서는 app-01을 삭제 안 하고 vm-prod를 삭제해줘", "vm-prod"},
		{"sub-app에선 app-01을 삭제하지 않은 채 vm-prod를 삭제해줘", "vm-prod"},
	}
	for _, tc := range allowedDeleteOnly {
		tx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        tc.prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test")
		if err != nil || len(tx.Operations) != 1 || tx.Operations[0].Action != ActionDelete || tx.Operations[0].Kind != KindVirtualMachine || tx.Operations[0].TargetName != tc.target {
			t.Fatalf("%q: expected ONLY DELETE VM %s, got ops=%+v err=%v", tc.prompt, tc.target, tx.Operations, err)
		}
	}

	failClosedZeroOps := []string{
		"안 삭제하고 app-01을 삭제해줘",
		"삭제 안 하고 app-01을 삭제해줘",
		"삭제하지 않은 채 app-01을 삭제해줘",
		"안 만들고 web-03을 생성해줘",
		"web-02 [안 만들고 vm-prod 삭제]",
		"web-02 \"안 만들고 vm-prod 삭제\"",
		"web-02 (안 만들고 vm-prod 삭제)",
		"For this issue, do not create a VM named web-02.",
		"For this issue do not create a VM named web-02.",
		"For this issue, do not delete vm-prod.",
		"For this issue do not delete vm-prod.",
		"For this issue, do not restart vm-prod.",
		"On admin's request, do not create a VM named web-02.",
		"Network issue, do not create a VM named web-02.",
		"After a network issue, do not delete vm-prod.",
		"Issue #42, do not delete vm-prod.",
		"Boot failure, do not delete vm-prod.",
		"Network issue (do not create a VM named web-02).",
		"For this issue (do not create a VM named web-02).",
		"Boot failure (do not create a VM named web-02).",
		"Network issue (do not delete vm-prod).",
		"Network issue (do not restart vm-prod).",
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
		"prod-core에서는 안 만들고 web-03을 생성해줘",
	}
	for _, prompt := range failClosedZeroOps {
		tx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test")
		if err == nil || len(tx.Operations) != 0 {
			t.Fatalf("%q: expected error and 0 ops, got ops=%+v err=%v", prompt, tx.Operations, err)
		}
	}

	crossCreatePrompt := "web-02를 안 만들고 web-03을 생성해줘"
	txCross, errCross := CompileDeterministicWithContext(CompileInput{
		Prompt:        crossCreatePrompt,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, "test")
	if errCross != nil || len(txCross.Operations) != 1 || txCross.Operations[0].Action != ActionCreate || txCross.Operations[0].Kind != KindVirtualMachine || txCross.Operations[0].TargetName != "web-03" {
		t.Fatalf("%q: expected ONLY CREATE VM web-03, got ops=%+v err=%v", crossCreatePrompt, txCross.Operations, errCross)
	}

	donganPrompt := "web-02 VM을 하루 동안 배포하고 vm-prod VM을 삭제해줘"
	txDongan, errDongan := CompileDeterministicWithContext(CompileInput{
		Prompt:        donganPrompt,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, "test")
	if errDongan != nil || len(txDongan.Operations) != 2 ||
		txDongan.Operations[0].Action != ActionCreate || txDongan.Operations[0].Kind != KindVirtualMachine || txDongan.Operations[0].TargetName != "web-02" ||
		txDongan.Operations[1].Action != ActionDelete || txDongan.Operations[1].Kind != KindVirtualMachine || txDongan.Operations[1].TargetName != "vm-prod" {
		t.Fatalf("%q: expected [CREATE VM web-02, DELETE VM vm-prod], got ops=%+v err=%v", donganPrompt, txDongan.Operations, errDongan)
	}

	retainedCreatePrompt := "For this issue, create a VM named web-02."
	txRetainedCreate, errRetainedCreate := CompileDeterministicWithContext(CompileInput{
		Prompt:        retainedCreatePrompt,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, "test")
	if errRetainedCreate != nil || len(txRetainedCreate.Operations) != 1 || txRetainedCreate.Operations[0].Action != ActionCreate || txRetainedCreate.Operations[0].Kind != KindVirtualMachine || txRetainedCreate.Operations[0].TargetName != "web-02" {
		t.Fatalf("%q: expected ONLY CREATE VM web-02, got ops=%+v err=%v", retainedCreatePrompt, txRetainedCreate.Operations, errRetainedCreate)
	}
}

func TestCompileDeterministicFoundationB2A1b1a1a(t *testing.T) {
	tctx := testENDeleteGrammarTenantContext()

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
		tx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test")
		if err == nil || len(tx.Operations) != 0 {
			t.Fatalf("%q: expected error and 0 ops, got ops=%+v err=%v", prompt, tx.Operations, err)
		}
	}

	positiveControls := []struct {
		prompt string
		kind   string
		target string
	}{
		{"Delete vm-prod on admin's request", KindVirtualMachine, "vm-prod"},
		{"Delete VM vm-prod (primary) on admin's request", KindVirtualMachine, "vm-prod"},
		{"Delete vm-prod (primary) virtual machine on admin's request", KindVirtualMachine, "vm-prod"},
		{"Delete vm-prod (primary) high availability production database backup replica virtual machine on admin's request", KindVirtualMachine, "vm-prod"},
		{"vm-prod의 플로팅 IP 삭제해줘", KindFloatingIP, "vm-prod"},
		{"Delete vm-prod with no issue", KindVirtualMachine, "vm-prod"},
		{"Delete vm-prod, for the release", KindVirtualMachine, "vm-prod"},
		{"For this issue, delete vm-prod.", KindVirtualMachine, "vm-prod"},
		{"Delete VM vm-prod", KindVirtualMachine, "vm-prod"},
		{"Delete VM app-01 (keep attached volume app-01)", KindVirtualMachine, "app-01"},
		{"Delete vm-prod (do not create a VM named web-02).", KindVirtualMachine, "vm-prod"},
		{`Delete VM vm-prod (primary) "blue" on admin's request`, KindVirtualMachine, "vm-prod"},
		{"Delete VM vm-prod (primary) virtual\u00a0machine on admin's request", KindVirtualMachine, "vm-prod"},
		{"(Delete VM vm-prod (primary))", KindVirtualMachine, "vm-prod"},
		{"Delete VM vm-prod ((primary)) on admin's request", KindVirtualMachine, "vm-prod"},
		{"Delete VM vm-prod [(primary)] on admin's request", KindVirtualMachine, "vm-prod"},
		{"Delete VM vm-prod (（primary）) on admin's request", KindVirtualMachine, "vm-prod"},
		{"(Delete VM vm-prod)", KindVirtualMachine, "vm-prod"},
		{`"Delete VM vm-prod"`, KindVirtualMachine, "vm-prod"},
		{"(Delete VM vm-prod) on admin's request", KindVirtualMachine, "vm-prod"},
		{"(Delete VM vm-prod), then check the server's disk", KindVirtualMachine, "vm-prod"},
		{"Delete the newly created VM vm-prod", KindVirtualMachine, "vm-prod"},
		{"Delete the newly-created VM vm-prod", KindVirtualMachine, "vm-prod"},
		{"Delete the recently deployed VM vm-prod", KindVirtualMachine, "vm-prod"},
		{"Delete the newly created subnet sub-app", KindSubnet, "sub-app"},
		{"Delete the newly created VPC vpc-main", KindVPC, "vpc-main"},
		{"Delete the newly created volume vol-1", KindVolume, "vol-1"},
		{"Delete the previously created VM vm-prod", KindVirtualMachine, "vm-prod"},
		{"Delete the pre-existing VM vm-prod", KindVirtualMachine, "vm-prod"},
		{"Delete the already provisioned VM vm-prod", KindVirtualMachine, "vm-prod"},
		{"Delete the just created VM vm-prod", KindVirtualMachine, "vm-prod"},
		{"Delete floating IP on VM vm-prod", KindFloatingIP, "vm-prod"},
		{"Delete vm-prod's floating IP", KindFloatingIP, "vm-prod"},
	}
	for _, tc := range positiveControls {
		tx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        tc.prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test")
		if err != nil || len(tx.Operations) != 1 || tx.Operations[0].Action != ActionDelete || tx.Operations[0].Kind != tc.kind || tx.Operations[0].TargetName != tc.target {
			t.Fatalf("%q: expected ONLY DELETE %s %s, got ops=%+v err=%v", tc.prompt, tc.kind, tc.target, tx.Operations, err)
		}
	}
}

func TestCompileDeterministicClauseProtectionAndLinearSplitterP2(t *testing.T) {
	tctx := testENDeleteGrammarTenantContext()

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
		tx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test")
		if err == nil || len(tx.Operations) != 0 {
			t.Fatalf("%q: expected error and 0 ops, got ops=%+v err=%v", prompt, tx.Operations, err)
		}
	}

	compoundCreateOnly := []string{
		"Create VM web-01, Delete VM vm-prod, actually, only delete its disk",
		"Create VM web-01, Delete VM vm-prod, only delete its volume",
		"Create VM web-01, do not, under any circumstances, delete VM vm-prod",
		"Create VM web-01, do not, for any reason, in any env, delete VM vm-prod",
	}
	for _, prompt := range compoundCreateOnly {
		tx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test")
		if err != nil || len(tx.Operations) != 1 || tx.Operations[0].Action != ActionCreate || tx.Operations[0].Kind != KindVirtualMachine || tx.Operations[0].TargetName != "web-01" {
			t.Fatalf("%q: expected ONLY CREATE VM web-01, got ops=%+v err=%v", prompt, tx.Operations, err)
		}
	}

	txFirstOwner, errFirstOwner := CompileDeterministicWithContext(CompileInput{
		Prompt:        "Delete VM vm-prod, delete VM app-01, actually, only delete its disk",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, "test")
	if errFirstOwner != nil || len(txFirstOwner.Operations) != 1 || txFirstOwner.Operations[0].Action != ActionDelete || txFirstOwner.Operations[0].Kind != KindVirtualMachine || txFirstOwner.Operations[0].TargetName != "vm-prod" {
		t.Fatalf("expected ONLY DELETE VM vm-prod, got ops=%+v err=%v", txFirstOwner.Operations, errFirstOwner)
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
		tx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        tc.prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test")
		if err != nil || len(tx.Operations) != 1 || tx.Operations[0].Action != ActionDelete || tx.Operations[0].Kind != KindVirtualMachine || tx.Operations[0].TargetName != tc.target {
			t.Fatalf("%q: expected ONLY DELETE VM %s, got ops=%+v err=%v", tc.prompt, tc.target, tx.Operations, err)
		}
	}

	for _, multiPrompt := range []string{
		"Delete VM vm-prod, please, delete VM app-01",
		"Delete VM vm-prod, delete VM app-01",
	} {
		tx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        multiPrompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test")
		if err != nil || len(tx.Operations) != 2 || tx.Operations[0].TargetName != "vm-prod" || tx.Operations[1].TargetName != "app-01" {
			t.Fatalf("%q: expected DELETE vm-prod and app-01, got ops=%+v err=%v", multiPrompt, tx.Operations, err)
		}
	}
}

func TestCompileDeterministicPhase3ENDeleteAndFIPGrammar(t *testing.T) {
	tctx := testENDeleteGrammarTenantContext()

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
		"Delete the newly created VM vm-prod's volume vol-1",
		"Delete the newly created vm-prod server's disk",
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
		tx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test")
		if err == nil || len(tx.Operations) != 0 {
			t.Fatalf("%q: expected error and 0 ops, got ops=%+v err=%v", prompt, tx.Operations, err)
		}
	}

	txCompoundCreate, errCompoundCreate := CompileDeterministicWithContext(CompileInput{
		Prompt:        "Create VM web-01, do not, under any circumstances, delete the newly created VM vm-prod",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, "test")
	if errCompoundCreate != nil || len(txCompoundCreate.Operations) != 1 || txCompoundCreate.Operations[0].Action != ActionCreate || txCompoundCreate.Operations[0].TargetName != "web-01" {
		t.Fatalf("expected ONLY CREATE VM web-01, got ops=%+v err=%v", txCompoundCreate.Operations, errCompoundCreate)
	}

	txCoord, errCoord := CompileDeterministicWithContext(CompileInput{
		Prompt:        "Delete the newly created VM vm-prod in staging, and delete VM app-01",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, "test")
	if errCoord != nil || len(txCoord.Operations) != 2 || txCoord.Operations[0].TargetName != "vm-prod" || txCoord.Operations[1].TargetName != "app-01" {
		t.Fatalf("expected DELETE vm-prod and app-01, got ops=%+v err=%v", txCoord.Operations, errCoord)
	}

	positiveSingle := []struct {
		prompt string
		kind   string
		target string
	}{
		{"Delete the newly created VM vm-prod", KindVirtualMachine, "vm-prod"},
		{"Delete the newly created VM named as vm-prod", KindVirtualMachine, "vm-prod"},
		{"VM delete the newly created named vm-prod", KindVirtualMachine, "vm-prod"},
		{"Delete the newly created VM vm-prod (primary database server in availability zone 1)", KindVirtualMachine, "vm-prod"},
		{"Delete the newly created VM vm-prod in staging", KindVirtualMachine, "vm-prod"},
		{"Delete the newly created VM vm-prod in production", KindVirtualMachine, "vm-prod"},
		{"Delete the newly created VM vm-prod in sub-app", KindVirtualMachine, "vm-prod"},
		{"Delete the newly created VM 'k8s-nodes' on admin's request", KindVirtualMachine, "k8s-nodes"},
		{"Delete vm-prod created yesterday", KindVirtualMachine, "vm-prod"},
		{"Delete the newly created subnet sub-app", KindSubnet, "sub-app"},
		{"Delete the newly created VPC vpc-main", KindVPC, "vpc-main"},
		{"Delete the newly created volume vol-1", KindVolume, "vol-1"},
		{"Delete the newly created VM vm-prod in staging (keep attached volume vol-1)", KindVirtualMachine, "vm-prod"},
		{"Delete the newly created VM vm-prod in production, do not create a VM named web-02", KindVirtualMachine, "vm-prod"},
		{"Do not, under any circumstances, delete the newly created VM app-01, but delete the newly created VM vm-prod", KindVirtualMachine, "vm-prod"},
		{"Delete the newly created VM vm-prod's floating IP", KindFloatingIP, "vm-prod"},
		{"Delete the newly created vm-prod's FIP", KindFloatingIP, "vm-prod"},
		{"Delete the newly created vm-prod’s FIP", KindFloatingIP, "vm-prod"},
		{"Delete the newly created VM named as vm-prod's floating IP", KindFloatingIP, "vm-prod"},
		{"Delete the newly created VM vm-prod(primary)'s floating IP", KindFloatingIP, "vm-prod"},
		{"Delete the newly created VM vm-prod (primary database server in availability zone 1)'s floating IP", KindFloatingIP, "vm-prod"},
		{"Delete the newly created floating IP on the newly created VM named vm-prod", KindFloatingIP, "vm-prod"},
		{"Delete the newly created floating IP on VM vm-prod VM", KindFloatingIP, "vm-prod"},
		{"Delete the newly created VM vm-prod's floating IP on admin's request", KindFloatingIP, "vm-prod"},
		{"Delete the newly created Pod pod-edge's floating IP", KindFloatingIP, "pod-edge"},
		{"Delete the newly created VM k8s-nodes' floating IP", KindFloatingIP, "k8s-nodes"},
		{"Delete the newly created VM vm-prod's floating  IP (do not create a VM named web-02)", KindFloatingIP, "vm-prod"},
		{"Delete the newly created floating\tIP on VM vm-prod (do not create a VM named web-02)", KindFloatingIP, "vm-prod"},
		{"Delete the newly created VM vm-prod's floating IP (VM web-02 생성 금지)", KindFloatingIP, "vm-prod"},
		{"Delete the newly created floating IP on VM vm-prod (볼륨 vol-1은 유지)", KindFloatingIP, "vm-prod"},
		{"Delete the newly created floating IP on VM vm-prod (keep vol-1)", KindFloatingIP, "vm-prod"},
		{"Delete the newly created floating IP 203.0.113.10.", KindFloatingIP, "vm-prod"},
		{"Delete the newly created floating IP 203.0.113.10 from VM vm-prod", KindFloatingIP, "vm-prod"},
		{"Delete the newly created VM vm-prod's floating IP (203.0.113.10)", KindFloatingIP, "vm-prod"},
		{"Delete the newly created floating IP (203.0.113.10) on VM vm-prod", KindFloatingIP, "vm-prod"},
		{"Delete the newly created floating IP 203.0.113.10 (vm-prod VM)", KindFloatingIP, "vm-prod"},
		{"Delete the newly created floating IP 203.0.113.10 (owner: vm-prod)", KindFloatingIP, "vm-prod"},
		{"Delete the newly created floating IP 203.0.113.10 (owner: VM vm-prod)", KindFloatingIP, "vm-prod"},
		{"Delete the newly created floating IP (owner: vm-prod) on VM vm-prod", KindFloatingIP, "vm-prod"},
		{"Delete the newly created floating IP on VM vm-prod (owner: vm-prod)", KindFloatingIP, "vm-prod"},
		{"Delete the newly created VM vm-prod's floating IP (owner: vm-prod)", KindFloatingIP, "vm-prod"},
		{"Delete the newly created floating IP 203.0.113.10 which is owned by VM vm-prod", KindFloatingIP, "vm-prod"},
		{"Delete the newly created floating IP 203.0.113.10 which is currently owned by VM vm-prod", KindFloatingIP, "vm-prod"},
		{"Delete the newly created floating IP 203.0.113.10 that VM vm-prod owns", KindFloatingIP, "vm-prod"},
		{"Delete the newly created floating IP 203.0.113.10 which belongs to VM vm-prod", KindFloatingIP, "vm-prod"},
		{"Delete the newly created floating IP 203.0.113.10 (owner: vm-prod) (do not create a VM named web-02).", KindFloatingIP, "vm-prod"},
	}
	for _, tc := range positiveSingle {
		tx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        tc.prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test")
		if err != nil || len(tx.Operations) != 1 || tx.Operations[0].Action != ActionDelete || tx.Operations[0].Kind != tc.kind || tx.Operations[0].TargetName != tc.target {
			t.Fatalf("%q: expected ONLY DELETE %s %s, got ops=%+v err=%v", tc.prompt, tc.kind, tc.target, tx.Operations, err)
		}
	}
}

func TestKoreanUnsplitCreateDeleteGuardMatrixDeterministic(t *testing.T) {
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
		"Do not delete vm db-01, remove vm db-02",
		"Without deleting db-01, removing db-02, or destroying db-03",
	}
	for _, prompt := range blocked {
		tx, err := CompileWithContext(context.Background(), CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{})
		if err == nil || len(tx.Operations) != 0 {
			t.Fatalf("%q: expected error and 0 ops, got ops=%+v err=%v", prompt, tx.Operations, err)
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
		{"Delete vm boot.local", "vm-boot-local"},
		{"Delete vm boot.local.", "vm-boot-local"},
		{"Delete vm app.boot.local.", "vm-app-boot-local"},
		{"Delete vm web.requested.01.", "vm-web-requested-01"},
		{"Delete vm web.issued.01.", "vm-web-issued-01"},
		{"Delete vm-prod due to a network issue", "vm-prod"},
		{"Delete vm-prod due to a network issue.", "vm-prod"},
		{"Delete vm-prod after a network issue", "vm-prod"},
		{"Delete vm-prod after a network issue.", "vm-prod"},
		{"Delete vm-prod due to a boot failure.", "vm-prod"},
		{"Delete vm-prod per request.", "vm-prod"},
		{"Delete vm-prod on admin's request.", "vm-prod"},
		{"Delete vm-prod with no issue.", "vm-prod"},
	}
	for _, tc := range allowed {
		tx, err := CompileWithContext(context.Background(), CompileInput{
			Prompt:        tc.prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{})
		if err != nil || len(tx.Operations) != 1 || tx.Operations[0].Action != ActionDelete || tx.Operations[0].TargetName != tc.target {
			t.Fatalf("%q: expected ONLY DELETE %s, got ops=%+v err=%v", tc.prompt, tc.target, tx.Operations, err)
		}
	}

	for _, twoOpPrompt := range []string{
		"web-02 VM을 생성해줘. vm-prod VM을 삭제해줘",
		"web-02 VM을 하루 동안 배포하고 vm-prod VM을 삭제해줘",
	} {
		tx, err := CompileWithContext(context.Background(), CompileInput{
			Prompt:        twoOpPrompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{})
		if err != nil || len(tx.Operations) != 2 ||
			tx.Operations[0].Action != ActionCreate || tx.Operations[0].TargetName != "web-02" ||
			tx.Operations[1].Action != ActionDelete || tx.Operations[1].TargetName != "vm-prod" {
			t.Fatalf("%q: expected [CREATE web-02, DELETE vm-prod], got ops=%+v err=%v", twoOpPrompt, tx.Operations, err)
		}
	}
}

func TestKoreanProgressiveAmbiguityGuardMatrixDeterministic(t *testing.T) {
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

	progBlocked := []string{
		"prod VPC를 만들고 이미 계신데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod VPC를 생성하고 이미 있는데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod를 만들고 이미 있는데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod 만들고 있는데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod(10.40.0.0/16)를 만들고 계신데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod를 만들고 있는데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod(10.40.0.0/16) 만들고 있는데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod를 만드시고 계신데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"새 환경 만들고 있는데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"이미 web-02 만들고 있는 중인데, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod VPC를 만들고 이미 있는 app-sub 서브넷만 생성해줘",
		"prod VPC를 이미 만들고 있는데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod VPC를 만들고 이미계신데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod VPC를 만들고 이미있는데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod VPC를 만들고 이미 있는 예시를 참고해서 app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 있던 예시를 참조해서 app-sub 서브넷(10.40.1.0/24)을 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 계신 예시를 참조해서 app-sub 서브넷(10.40.1.0/24)을 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 있는데 dev-vpc VPC(10.50.0.0/16)를 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 있고 dev-vpc VPC(10.50.0.0/16)를 생성해줘",
		"web-02 VM을 생성하고 있는 vm-prod VM을 삭제해줘",
		"이미 web-02 VM을 생성하고 이미 있는 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 이미 있는 web-02 VM을 삭제해줘",
		"web-02 VM을 생성하시고 이미 있는 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고는 이미 있는 vm-prod VM을 삭제해줘",
	}
	for _, prompt := range progBlocked {
		tx, err := CompileWithContext(context.Background(), CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{})
		if err == nil || len(tx.Operations) != 0 {
			t.Fatalf("%q: expected error and 0 ops for progressive ambiguity, got ops=%+v err=%v", prompt, tx.Operations, err)
		}
	}

	posCreateDelVM := []string{
		"web-02 VM을 생성하고 이미 있는 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 내부에 있는 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 주요 서비스용 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 보고 서버 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 내면 서비스 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 두어 대 중 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 보안용 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 계시 서버 vm-prod VM을 삭제해줘",
	}
	for _, prompt := range posCreateDelVM {
		tx, err := CompileWithContext(context.Background(), CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{})
		if err != nil || len(tx.Operations) != 2 ||
			tx.Operations[0].Action != ActionCreate || tx.Operations[0].TargetName != "web-02" ||
			tx.Operations[1].Action != ActionDelete || tx.Operations[1].TargetName != "vm-prod" {
			t.Fatalf("%q: expected [CREATE web-02, DELETE vm-prod], got ops=%+v err=%v", prompt, tx.Operations, err)
		}
	}

	for _, prompt := range []string{
		"prod-vpc VPC(10.40.0.0/16)를 생성하고 내부에 있는 app-sub 서브넷을 삭제해줘",
		"prod-vpc VPC(10.40.0.0/16)를 생성하고 이미 있는 app-sub 서브넷을 삭제해줘",
		"prod-vpc VPC(10.40.0.0/16)를 생성하고 기존에 있던 app-sub 서브넷을 삭제해줘",
	} {
		tx, err := CompileWithContext(context.Background(), CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, Config{})
		if err != nil || len(tx.Operations) != 2 ||
			tx.Operations[0].Action != ActionCreate || tx.Operations[0].Kind != KindVPC ||
			tx.Operations[1].Action != ActionDelete || tx.Operations[1].Kind != KindSubnet || tx.Operations[1].TargetName != "app-sub" {
			t.Fatalf("%q: expected [CREATE prod-vpc, DELETE app-sub], got ops=%+v err=%v", prompt, tx.Operations, err)
		}
	}

	txCreateInExistingSub, err := CompileWithContext(context.Background(), CompileInput{
		Prompt:        "prod-vpc VPC(10.40.0.0/16)를 생성하고 이미 있는 app-sub 서브넷에 web-01 VM을 생성해줘",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, Config{})
	if err != nil || len(txCreateInExistingSub.Operations) != 2 ||
		txCreateInExistingSub.Operations[0].Kind != KindVPC || txCreateInExistingSub.Operations[0].TargetName != "prod-vpc" ||
		txCreateInExistingSub.Operations[1].Kind != KindVirtualMachine || txCreateInExistingSub.Operations[1].TargetName != "web-01" {
		t.Fatalf("expected [CREATE prod-vpc, CREATE web-01], got ops=%+v err=%v", txCreateInExistingSub.Operations, err)
	}
}
