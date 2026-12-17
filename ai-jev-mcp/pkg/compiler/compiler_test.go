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

func TestENDeleteTargetGrammarAndPossessiveFailClosedCompiler(t *testing.T) {
	tctx := testENDeleteGrammarTenantContext()

	blockedPrompts := []string{
		"Delete the newly created VM vm-prod's volume vol-1",
		"Delete the newly created vm-prod server's disk",
		"Delete the newly created VM named vm-prod VM's volume vol-1",
		"Delete the newly created VM vm-prod's floating IP's DNS record",
		"Delete the newly created vm-prod’s FIP’s DNS record",
		"Delete the newly created VM vm-prod(primary)'s volume vol-1",
		"Delete the newly created VM vm-prod (primary)'s volume vol-1",
		"Delete the newly created VM vm-prod (primary db server in az 1 for prod-core)'s volume vol-1",
		"Delete the newly created VM vm-prod (primary db server in az 12 for prod-core)'s volume vol-1",
		"Delete the newly created VM vm-prod (primary (az-1) database server in availability zone 1)'s volume vol-1",
		"Delete the newly created VM vm-prod's floating IP(public)'s DNS record",
		"Delete the newly created VM vm-prod's floating IP (primary public address for production traffic)'s DNS record",
		"Delete the newly created vm-prod primary production database server's disk",
		"Delete the newly created vm-prod primary production database application server's disk",
		"Delete the newly created vm-prod alpha beta gamma delta epsilon zeta eta server's disk",
		"Delete the newly created vm-prod boot disk's snapshot",
		"Delete the newly created vm-prod issue log's archive",
		"Delete the newly created vm-prod request queue's policy",
		"Delete the newly created vm-prod backup volume's snapshot",
		"Delete the newly created vm-prod release artifact's checksum",
		"Delete the newly created vm-prod drop rule's counter",
		"Delete the newly created VM k8s-nodes' volume vol-1",
		"Delete the newly created VM k8s-nodes’ FIP’s DNS record",
		"Delete the newly created floating IP on VM vm-prod's backup",
		"Delete the newly created floating IP on VM vm-prod(primary)'s replica",
		"Delete the newly created floating IP's DNS record on VM vm-prod",
		"VM delete the newly created named vm-prod's volume vol-1",
		"Delete the newly created vm-prod VM's volume vol-1",
		`Delete the newly created VM "vm-prod"'s volume vol-1.`,
		"Delete the newly created floating IP 203.0.113.10's DNS record",
		"Delete the newly created VM vm-prod (primary",
		"Delete the newly created vm-prod boot disk",
		"Delete the newly created VM vm-prod, primary server's disk",
		"Delete vm-prod (do not create web-02) (do not delete vm-prod).",
		"Network issue (do not create web-02) (do not touch app-01).",
		"Network issue (do not create a VM named web-02).",
		"Delete the newly created Pod vm-prod's floating IP",
		"Delete the newly created floating IP on Pod vm-prod",
		"Delete the newly created floating IP on VM vm-prod Pod",
		"Delete the newly created floating IP on vm-prod Pod",
		"Delete the newly created VM vm-prod's floating IP on VM app-01",
		"Delete the newly created floating IP 203.0.113.10 from VM app-01",
		"Delete the newly created VM vm-prod's floating IP (203.0.113.11)",
		"Delete the newly created floating IP (203.0.113.11) on VM vm-prod",
		"Delete the newly created VM vm-prod's floating IP (203.0.113.99)",
		"Delete the newly created floating IP 203.0.113.10 from app-01",
		"Delete the newly created floating IP 203.0.113.10 on Pod vm-prod",
		"Delete the newly created floating IP on VM vm-prod from VM app-01",
		"Delete the newly created floating IP on VM vm-prod (203.0.113.11)",
		"Delete the newly created VM vm-prod's floating IP attached to VM app-01",
		"Delete the newly created VM vm-prod's floating IP (on VM app-01)",
		"Delete the newly created floating IP 203.0.113.10 from ghost-vm",
		"Delete the newly created VM pod-edge's floating IP",
		"Delete the newly created floating IP 203.0.113.10 (vm-prod Pod)",
		"Delete the newly created floating IP 203.0.113.10 (app-01 VM)",
		"Delete the newly created floating IP 203.0.113.10 (owner: app-01)",
		"Delete the newly created floating IP (owner: app-01) on VM vm-prod",
		"Delete the newly created floating IP on VM vm-prod (owner: app-01)",
		"Delete the newly created VM vm-prod's floating IP (owner: app-01)",
		"Delete the newly created floating IP 203.0.113.10 which is owned by VM app-01",
		"Delete the newly created floating IP 203.0.113.10 that VM app-01 owns",
		"Delete the newly created floating IP 203.0.113.10 that is owned by Pod vm-prod",
		"Delete the newly created floating IP 203.0.113.10 (Pod vm-prod)",
		"Delete the newly created floating IP 203.0.113.10 (VM app-01)",
		"Delete the newly created floating IP 203.0.113.10 which belongs to VM app-01",
		"Delete the newly created floating IP 203.0.113.10 (owner=app-01)",
		"Delete the newly created floating IP 203.0.113.10 (owner: ghost-vm)",
		"Delete the newly created floating IP 203.0.113.10 (owner: unknown)",
		"Delete the newly created floating IP 203.0.113.10 (owner:)",
		"Delete the newly created floating IP 203.0.113.10 (owner: vm-prod Pod)",
		"Delete the newly created floating IP 203.0.113.10 (owner_kind: Pod)",
		"Delete the newly created floating IP 203.0.113.10 (Pod)",
		"Delete the newly created floating IP 203.0.113.10 (app-01)",
		"Delete the newly created VM vm-prod (owner: app-01)'s floating IP",
		"Delete the newly created floating IP 203.0.113.10 that app-01 VM owns",
		"Delete the newly created floating IP 203.0.113.10 that Pod vm-prod owns",
		"Delete the newly created floating IP 203.0.113.10 that another VM owns",
		"Delete the newly created floating IP 203.0.113.10 that the VM owns",
		"Delete the newly created floating IP 203.0.113.10 which is owned by ghost-vm",
		"Delete the newly created floating IP 203.0.113.10 which is owned by someone else",
		"Delete the newly created floating IP 203.0.113.10 owned by VM app-01",
		"Delete the newly created floating IP 203.0.113.10 allocated to VM app-01",
		"Delete the newly created floating IP 203.0.113.10 whose owner is VM app-01",
		"Delete the newly created floating IP 203.0.113.10 which is not owned by VM vm-prod",
		"Delete the newly created floating IP 203.0.113.10 that VM vm-prod does not own",
		"Delete the newly created VM vm-prod's floating IP which is owned by VM app-01",
		"Delete the newly created floating IP 203.0.113.10 (not owned by VM vm-prod)",
		"Delete the newly created floating IP 203.0.113.10 (not on VM vm-prod)",
		"Delete the newly created floating IP 203.0.113.10 which is not currently owned by VM vm-prod",
		"Delete the newly created floating IP 203.0.113.10 that VM vm-prod does not have",
		"Delete the newly created floating IP 203.0.113.10 which is no longer owned by VM vm-prod",
		"Delete the newly created VM vm-prod's floating IP (not owned by VM vm-prod)",
		"Delete the newly created VM vm-prod's floating IP (not on VM vm-prod)",
		"Delete the newly created VM vm-prod's floating IP which is not currently owned by VM vm-prod",
		"Delete the newly created VM vm-prod's floating IP that VM vm-prod does not have",
		"Delete the newly created VM vm-prod's floating IP which is no longer owned by VM vm-prod",
		"Delete the newly created floating IP on VM vm-prod (not owned by VM vm-prod)",
		"Delete the newly created floating IP on VM vm-prod (not on VM vm-prod)",
		"Delete the newly created floating IP on VM vm-prod which is not currently owned by VM vm-prod",
		"Delete the newly created floating IP on VM vm-prod that VM vm-prod does not have",
		"Delete the newly created floating IP on VM vm-prod which is no longer owned by VM vm-prod",
		"Delete the newly created floating IP 203.0.113.10.",
		"Delete the newly created floating IP 203.0.113.10 from VM vm-prod",
		"Delete the newly created VM vm-prod's floating IP (203.0.113.10)",
		"Delete the newly created floating IP (203.0.113.10) on VM vm-prod",
		"Delete the newly created VM vm-prod's floating IP on VM vm-prod",
		"Delete the newly created floating IP 203.0.113.10 (vm-prod VM)",
		"Delete the newly created floating IP 203.0.113.10 (owner: vm-prod)",
		"Delete the newly created floating IP 203.0.113.10 (owner: VM vm-prod)",
		"Delete the newly created floating IP (owner: vm-prod) on VM vm-prod",
		"Delete the newly created floating IP on VM vm-prod (owner: vm-prod)",
		"Delete the newly created VM vm-prod's floating IP (owner: vm-prod)",
		"Delete the newly created floating IP 203.0.113.10 which is owned by VM vm-prod",
		"Delete the newly created floating IP 203.0.113.10 that VM vm-prod owns",
		"Delete the newly created floating IP 203.0.113.10 that is owned by VM vm-prod",
		"Delete the newly created floating IP 203.0.113.10 which belongs to VM vm-prod",
		"Delete the newly created floating IP 203.0.113.10 on admin's request",
		"Delete the newly created 203.0.113.10",
		"Delete the newly created VM vm-prod's floating IP other than VM vm-prod",
		"Delete the newly created VM vm-prod's floating IP on VM app-01's nic",
		"Delete the newly created VM vm-prod's floating IP in sub-db",
		"Delete the newly created VM vm-prod's floating IP, not VM vm-prod",
		"Delete the newly created VM vm-prod's floating IP (do not delete floating IP 203.0.113.10)",
		"Delete the newly created VM vm-prod's floating IP (do not delete the floating IP)",
		"Delete the newly created floating IP on VM vm-prod (do not delete the floating IP)",
		"Delete the newly created VM vm-prod's floating IP (keep the floating IP)",
		"Delete the newly created floating IP on VM vm-prod (keep the floating IP)",
		"Delete the newly created VM vm-prod's floating IP (do not delete it)",
		"Delete the newly created floating IP on VM vm-prod (do not delete it)",
		"Delete the newly created VM vm-prod's floating IP, do not delete the floating IP",
		"Delete the newly created VM vm-prod's floating IP, keep the floating IP",
		"Delete the newly created VM vm-prod's floating IP (FIP 삭제 금지)",
		"Delete the newly created floating IP on VM vm-prod (FIP 삭제 금지)",
		"Delete the newly created VM vm-prod's floating IP (not on VM vm-prod, do not create a VM)",
		"Delete the newly created floating IP on VM vm-prod (not on VM vm-prod, do not create a VM)",
		"Delete the newly created VM vm-prod's floating IP (keep it)",
		"Delete the newly created floating IP on VM vm-prod (keep it)",
		"Delete the newly created VM vm-prod's floating IP (do not create a VM, not on VM vm-prod)",
		"Delete the newly created VM vm-prod's floating IP (not on VM vm-prod do not create a VM)",
		"Delete the newly created VM vm-prod's floating IP (do not create a VM, keep it)",
		"Delete the newly created VM vm-prod's floating IP (삭제 금지)",
		"Delete the newly created VM vm-prod's floating IP (공인 IP 유지)",
		"Delete the newly created VM vm-prod's floating IP, FIP 삭제 금지",
		"Delete the newly created VM vm-prod (keep it)'s floating IP",
		"Delete the newly created VM vm-prod (203.0.113.11/32)'s floating IP",
		"Delete the newly created VM vm-prod (203.0.113.10/32)'s floating IP",
		"Delete the newly created VM vm-prod (203.0.113.11)'s floating IP",
		"Delete the newly created VM vm-prod (203.0.113.10)'s floating IP",
		"Delete the newly created VM vm-prod (primary/203.0.113.11)'s floating IP",
		"Delete the newly created VM vm-prod (app-01/primary)'s floating IP",
		"Delete the newly created VM vm-prod (2001:db8::1/128)'s floating IP",
		"Delete the newly created floating IP on VM vm-prod (203.0.113.11/32)",
		"Delete the newly created floating IP on VM vm-prod (203.0.113.10/32)",
		"Delete the newly created VM vm-prod(203.0.113.11)'s floating IP",
		"Delete the newly created VM vm-prod(app-01)'s floating IP",
		"Delete the newly created VM vm-prod(Pod)'s floating IP",
		"Delete the newly created VM vm-prod(owner: app-01)'s floating IP",
		"Delete the newly created VM vm-prod(not primary)'s floating IP",
		"Delete the newly created VM vm-prod(owner: vm-prod)'s floating IP",
		"Delete the newly created VM vm-prod(203.0.113.10)'s floating IP",
		"Delete the newly created VM vm-prod's floating IP, not owned by VM vm-prod",
		"Delete the newly created VM vm-prod's floating IP, not on VM vm-prod",
		"Delete the newly created VM vm-prod's floating IP, which is not owned by VM vm-prod",
		"Delete the newly created VM vm-prod's floating IP, but not owned by VM vm-prod",
		"Delete the newly created VM vm-prod's floating IP keeping floating IP 203.0.113.10",
		"Delete the newly created VM vm-prod's floating  IP (keep the floating IP)",
		"Delete the newly created floating  IP on VM vm-prod (do not delete it)",
		"Delete the newly created VM vm-prod's floating\tIP (keep the floating IP)",
		"Delete the newly created floating\tIP on VM vm-prod (do not delete it)",
		"Delete the newly created VM vm-prod's floating   IP (do not delete it)",
		"Delete the newly created floating \t IP on VM vm-prod (keep the floating  IP)",
		"Delete the newly created VM vm-prod's floating  IP (keep the floating\tIP)",
		"Delete the newly created floating\tIP on VM vm-prod (do not delete the floating  IP)",
		"Delete the newly created VM vm-prod's floating IP (VM vm-prod에서 삭제하지 마세요)",
		"Delete the newly created floating IP on VM vm-prod (VM vm-prod에 그대로 유지)",
		"Delete the newly created floating IP on VM vm-prod (VM vm-prod에서 삭제하지 마세요)",
		"Delete the newly created VM vm-prod's floating IP (VM vm-prod에 그대로 유지)",
		"Delete the newly created VM vm-prod's floating IP (VM vm-prod에서는 삭제하지 마세요)",
		"Delete the newly created floating IP on VM vm-prod (VM vm-prod에는 그대로 유지)",
		"Delete the newly created VM vm-prod's floating IP (VM vm-prod에선 제거하지 마세요)",
		"Delete the newly created floating IP on VM vm-prod (VM vm-prod엔 보존)",
		"Delete the newly created VM vm-prod's floating IP (가상머신 vm-prod에서 삭제 금지)",
		"Delete the newly created floating IP on VM vm-prod (vm-prod 가상머신에 그대로 유지)",
		"Delete the newly created VM vm-prod's floating IP (VM vm-prod의 것은 삭제하지 마세요)",
		"Delete the newly created floating IP on VM vm-prod (VM vm-prod로부터 해제하지 마세요)",
		"Delete the newly created VM vm-prod's floating IP (VM에서 삭제하지 마세요)",
		"Delete the newly created floating IP on VM vm-prod (VM에 그대로 유지)",
		"Delete the newly created VM vm-prod's floating  IP (VM vm-prod에서 삭제하지 마세요)",
		"Delete the newly created floating\tIP on VM vm-prod (VM vm-prod에 그대로 유지)",
		"Delete the newly created VM vm-prod's floating IP (do not delete from VM vm-prod)",
		"Delete the newly created floating IP on VM vm-prod (keep on VM vm-prod)",
		"Delete the newly created floating IP on VM vm-prod (keep attached to VM vm-prod)",
		"Delete the newly created VM vm-prod's floating IP (do not release for VM vm-prod)",
		"Delete VM vm-prod's floating IP (do not delete via VM vm-prod)",
		"Delete VM vm-prod's floating IP (keep behind VM vm-prod)",
		"Delete VM vm-prod's floating IP (do not delete off VM vm-prod)",
		"Delete floating IP on VM vm-prod (do not delete via VM vm-prod)",
		"Delete floating IP on VM vm-prod (keep behind VM vm-prod)",
		"Delete floating IP on VM vm-prod (do not delete off VM vm-prod)",
		"Delete VM vm-prod's floating IP (do not delete from VM vm-prod)",
		"Delete VM vm-prod's floating IP (keep on VM vm-prod)",
		"Delete VM vm-prod's floating IP (keep near VM vm-prod)",
		"Delete VM vm-prod's floating IP (do not delete under VM vm-prod)",
		"Delete VM vm-prod's floating IP (keep attached to VM vm-prod)",
		"Delete floating IP on VM vm-prod (do not delete from VM vm-prod)",
		"Delete floating IP on VM vm-prod (keep near VM vm-prod)",
		"Delete floating IP on VM vm-prod (do not delete under VM vm-prod)",
		"Delete the newly created VM vm-prod's floating IP",
		"Delete the newly created vm-prod's FIP",
		"Delete the newly created vm-prod’s FIP",
		"Delete the newly created VM named vm-prod's floating IP",
		"Delete the newly created VM named as vm-prod's floating IP",
		"Delete the newly created VM vm-prod(primary)'s floating IP",
		"Delete the newly created VM vm-prod (primary database server in availability zone 1)'s floating IP",
		"Delete the newly created vm-prod VM's floating IP",
		`Delete the newly created VM "vm-prod"'s floating IP.`,
		"Delete the newly created VM 'vm-prod''s floating IP.",
		"Delete the newly created VM k8s-nodes' floating IP",
		"Delete the newly created VM k8s-nodes’ FIP",
		"Delete the newly created VM k8s-nodes's floating IP",
		"Delete the newly created floating IP on the newly created VM named vm-prod",
		"Delete the newly created FIP from VM called as vm-prod",
		"Delete the newly created floating IP on VM vm-prod VM",
		"Delete the newly created VM vm-prod's floating IP on admin's request",
		"Delete the newly created VM vm-prod's floating IP allocated yesterday",
		"Delete the newly created Pod pod-edge's floating IP",
		"Delete the newly created floating IP on Pod pod-edge",
		"Delete the newly created VM vm-prod's floating IP (do not create a VM named web-02).",
		"Delete the newly created floating IP on VM vm-prod (do not create a VM named web-02).",
		"Delete the newly created VM vm-prod's floating IP, do not create a VM named web-02.",
		"Delete the newly created VM vm-prod's floating  IP (do not create a VM named web-02)",
		"Delete the newly created VM vm-prod's floating\tIP (do not create a VM named web-02)",
		"Delete the newly created floating  IP on VM vm-prod (do not create a VM named web-02)",
		"Delete the newly created floating\tIP on VM vm-prod (do not create a VM named web-02)",
		"Delete the newly created VM vm-prod's floating IP (VM web-02 생성 금지)",
		"Delete the newly created floating IP on VM vm-prod (볼륨 vol-1은 유지)",
		"Delete the newly created VM vm-prod (only its floating IP)",
		"Delete the newly created VM vm-prod (not the VM, just its floating IP)",
		"Delete the newly created VM vm-prod (do not delete this VM)",
		"Delete the newly created VM vm-prod (do not delete it)",
		"Delete the newly created VM vm-prod (keep it)",
		"Delete the newly created VM vm-prod (only attached volume vol-1)",
		"Delete the newly created VM vm-prod (keep this VM untouched)",
		"Delete the newly created VM vm-prod (leave this VM alone)",
		"Delete the newly created VM vm-prod (do not delete this VM, keep attached volume vol-1)",
		"Delete the newly created VM vm-prod in sub-app (only its floating IP)",
		"Delete the newly created VM vm-prod [only its floating IP]",
		"Delete the newly created VM vm-prod, do not delete it",
		"Delete the newly created VM vm-prod, keep it",
		"Delete the newly created VM vm-prod without deleting it",
		"Delete the newly created VM vm-prod keeping only its floating IP",
		"Delete the newly created VM vm-prod (not the VM)",
		"Delete the newly created VM vm-prod (not the VM, do not create a VM)",
		"Delete the newly created VM vm-prod (do not delete via VM app-01)",
		"Delete the newly created VM vm-prod (keep behind VM app-01)",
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
		"Delete the newly created VM vm-prod (볼륨 vol-1과 이 VM은 유지)",
		"Delete the newly created VM vm-prod (keep VM app-01 and VM vm-prod)",
		"Delete the newly created VM vm-prod, but keep VM app-01 and VM vm-prod",
		"Delete the newly created VM vm-prod while keeping volume vol-1 as well as this VM",
		"Delete the newly created VM vm-prod, 이 VM과 볼륨 vol-1은 유지",
		"이 VM과 볼륨 vol-1은 유지하고 VM vm-prod를 삭제해줘",
		"Delete the newly created VM vm-prod that must be preserved",
		"Delete the newly created VM vm-prod which must remain intact",
		"Delete the newly created VM vm-prod[DO-NOT-DELETE]",
		"[DO-NOT-DELETE] Delete the newly created VM vm-prod",
		"Delete the newly created VM vm-prod (do-not-delete)",
		"Delete the newly created VM vm-prod (only_its_floating_ip)",
		"Delete the newly created VM vm-prod (keep tier-1 VM)",
		"Delete the newly created VM vm-prod (do not delete az-1 VM)",
		"Delete the newly created VM vm-prod, but must be preserved",
		"Delete the newly created VM vm-prod, but must remain intact",
		"Delete the newly created VM vm-prod (keep VM app-01 and delete VM app-02)",
		"Delete the newly created VM vm-prod in staging, can't delete vm-prod",
	}
	for _, prompt := range blockedPrompts {
		tx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test")
		if err == nil || len(tx.Operations) != 0 {
			t.Fatalf("%q: expected deterministic compile error and 0 ops, got ops=%+v err=%v", prompt, tx.Operations, err)
		}
	}

	r1CleanedPrompts := []string{
		"Delete the newly created VM vm-prod's floating IP (do not delete the floating IP)",
		"Delete the newly created floating IP on VM vm-prod (do not delete the floating IP)",
		"Delete the newly created VM vm-prod's floating IP (keep the floating IP)",
		"Delete the newly created floating IP on VM vm-prod (keep the floating IP)",
		"Delete the newly created VM vm-prod's floating IP (do not delete it)",
		"Delete the newly created floating IP on VM vm-prod (do not delete it)",
		"Delete the newly created VM vm-prod's floating IP, do not delete the floating IP",
		"Delete the newly created VM vm-prod's floating IP, keep the floating IP",
		"Delete the newly created VM vm-prod's floating IP (FIP 삭제 금지)",
		"Delete the newly created floating IP on VM vm-prod (FIP 삭제 금지)",
		"Delete the newly created VM vm-prod's floating IP (not on VM vm-prod, do not create a VM)",
		"Delete the newly created floating IP on VM vm-prod (not on VM vm-prod, do not create a VM)",
		"Delete the newly created VM vm-prod's floating IP (keep it)",
		"Delete the newly created floating IP on VM vm-prod (keep it)",
		"Delete the newly created VM vm-prod's floating IP (do not create a VM, not on VM vm-prod)",
		"Delete the newly created VM vm-prod's floating IP (not on VM vm-prod do not create a VM)",
		"Delete the newly created VM vm-prod's floating IP (do not create a VM, keep it)",
		"Delete the newly created VM vm-prod's floating IP (삭제 금지)",
		"Delete the newly created VM vm-prod's floating IP (공인 IP 유지)",
		"Delete the newly created VM vm-prod's floating IP, FIP 삭제 금지",
		"Delete the newly created VM vm-prod (keep it)'s floating IP",
		"Delete the newly created VM vm-prod (203.0.113.11/32)'s floating IP",
		"Delete the newly created VM vm-prod (203.0.113.10/32)'s floating IP",
		"Delete the newly created VM vm-prod (203.0.113.11)'s floating IP",
		"Delete the newly created VM vm-prod (203.0.113.10)'s floating IP",
		"Delete the newly created VM vm-prod (primary/203.0.113.11)'s floating IP",
		"Delete the newly created VM vm-prod (app-01/primary)'s floating IP",
		"Delete the newly created VM vm-prod (2001:db8::1/128)'s floating IP",
		"Delete the newly created floating IP on VM vm-prod (203.0.113.11/32)",
		"Delete the newly created floating IP on VM vm-prod (203.0.113.10/32)",
		"Delete the newly created VM vm-prod's floating  IP (keep the floating IP)",
		"Delete the newly created floating  IP on VM vm-prod (do not delete it)",
		"Delete the newly created VM vm-prod's floating\tIP (keep the floating IP)",
		"Delete the newly created floating\tIP on VM vm-prod (do not delete it)",
		"Delete the newly created VM vm-prod's floating   IP (do not delete it)",
		"Delete the newly created floating \t IP on VM vm-prod (keep the floating  IP)",
		"Delete the newly created VM vm-prod's floating  IP (keep the floating\tIP)",
		"Delete the newly created floating\tIP on VM vm-prod (do not delete the floating  IP)",
		"Delete the newly created VM vm-prod's floating IP (VM vm-prod에서 삭제하지 마세요)",
		"Delete the newly created floating IP on VM vm-prod (VM vm-prod에 그대로 유지)",
		"Delete the newly created floating IP on VM vm-prod (VM vm-prod에서 삭제하지 마세요)",
		"Delete the newly created VM vm-prod's floating IP (VM vm-prod에 그대로 유지)",
		"Delete the newly created VM vm-prod's floating IP (VM vm-prod에서는 삭제하지 마세요)",
		"Delete the newly created floating IP on VM vm-prod (VM vm-prod에는 그대로 유지)",
		"Delete the newly created VM vm-prod's floating IP (VM vm-prod에선 제거하지 마세요)",
		"Delete the newly created floating IP on VM vm-prod (VM vm-prod엔 보존)",
		"Delete the newly created VM vm-prod's floating IP (가상머신 vm-prod에서 삭제 금지)",
		"Delete the newly created floating IP on VM vm-prod (vm-prod 가상머신에 그대로 유지)",
		"Delete the newly created VM vm-prod's floating IP (VM vm-prod의 것은 삭제하지 마세요)",
		"Delete the newly created floating IP on VM vm-prod (VM vm-prod로부터 해제하지 마세요)",
		"Delete the newly created VM vm-prod's floating IP (VM에서 삭제하지 마세요)",
		"Delete the newly created floating IP on VM vm-prod (VM에 그대로 유지)",
		"Delete the newly created VM vm-prod's floating  IP (VM vm-prod에서 삭제하지 마세요)",
		"Delete the newly created floating\tIP on VM vm-prod (VM vm-prod에 그대로 유지)",
		"Delete the newly created VM vm-prod's floating IP (do not delete from VM vm-prod)",
		"Delete the newly created floating IP on VM vm-prod (keep on VM vm-prod)",
		"Delete the newly created floating IP on VM vm-prod (keep attached to VM vm-prod)",
		"Delete the newly created VM vm-prod's floating IP (do not release for VM vm-prod)",
		"Delete VM vm-prod's floating IP (do not delete via VM vm-prod)",
		"Delete VM vm-prod's floating IP (keep behind VM vm-prod)",
		"Delete VM vm-prod's floating IP (do not delete off VM vm-prod)",
		"Delete floating IP on VM vm-prod (do not delete via VM vm-prod)",
		"Delete floating IP on VM vm-prod (keep behind VM vm-prod)",
		"Delete floating IP on VM vm-prod (do not delete off VM vm-prod)",
		"Delete VM vm-prod's floating IP (do not delete from VM vm-prod)",
		"Delete VM vm-prod's floating IP (keep on VM vm-prod)",
		"Delete VM vm-prod's floating IP (keep near VM vm-prod)",
		"Delete VM vm-prod's floating IP (do not delete under VM vm-prod)",
		"Delete VM vm-prod's floating IP (keep attached to VM vm-prod)",
		"Delete floating IP on VM vm-prod (do not delete from VM vm-prod)",
		"Delete floating IP on VM vm-prod (keep near VM vm-prod)",
		"Delete floating IP on VM vm-prod (do not delete under VM vm-prod)",
		"Delete the newly created VM vm-prod (only its floating IP)",
		"Delete the newly created VM vm-prod (not the VM, just its floating IP)",
		"Delete the newly created VM vm-prod (do not delete this VM)",
		"Delete the newly created VM vm-prod (do not delete it)",
		"Delete the newly created VM vm-prod (keep it)",
		"Delete the newly created VM vm-prod (only attached volume vol-1)",
		"Delete the newly created VM vm-prod (keep this VM untouched)",
		"Delete the newly created VM vm-prod (leave this VM alone)",
		"Delete the newly created VM vm-prod (do not delete this VM, keep attached volume vol-1)",
		"Delete the newly created VM vm-prod in sub-app (only its floating IP)",
		"Delete the newly created VM vm-prod [only its floating IP]",
		"Delete the newly created VM vm-prod, do not delete it",
		"Delete the newly created VM vm-prod, keep it",
		"Delete the newly created VM vm-prod without deleting it",
		"Delete the newly created VM vm-prod keeping only its floating IP",
		"Delete the newly created VM vm-prod (not the VM)",
		"Delete the newly created VM vm-prod (not the VM, do not create a VM)",
		"Delete the newly created VM vm-prod (do not delete via VM app-01)",
		"Delete the newly created VM vm-prod (keep behind VM app-01)",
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
		"Delete the newly created VM vm-prod (볼륨 vol-1과 이 VM은 유지)",
		"Delete the newly created VM vm-prod (keep VM app-01 and VM vm-prod)",
		"Delete the newly created VM vm-prod, but keep VM app-01 and VM vm-prod",
		"Delete the newly created VM vm-prod while keeping volume vol-1 as well as this VM",
		"Delete the newly created VM vm-prod, 이 VM과 볼륨 vol-1은 유지",
		"이 VM과 볼륨 vol-1은 유지하고 VM vm-prod를 삭제해줘",
		"Delete the newly created VM vm-prod that must be preserved",
		"Delete the newly created VM vm-prod which must remain intact",
		"Delete the newly created VM vm-prod[DO-NOT-DELETE]",
		"[DO-NOT-DELETE] Delete the newly created VM vm-prod",
		"Delete the newly created VM vm-prod (do-not-delete)",
		"Delete the newly created VM vm-prod (only_its_floating_ip)",
		"Delete the newly created VM vm-prod (keep tier-1 VM)",
		"Delete the newly created VM vm-prod (do not delete az-1 VM)",
		"Delete the newly created VM vm-prod, but must be preserved",
		"Delete the newly created VM vm-prod, but must remain intact",
		"Delete the newly created VM vm-prod (keep VM app-01 and delete VM app-02)",
		"Delete the newly created VM vm-prod in staging, can't delete vm-prod",
	}
	preserveBeforeBinding := []struct {
		prompt    string
		wantParen string
	}{
		{"Delete the newly created VM vm-prod (only its floating IP)", "(only its floating IP)"},
		{"Delete the newly created VM vm-prod (not the VM, just its floating IP)", "(not the VM, just its floating IP)"},
		{"Delete the newly created VM vm-prod (do not delete this VM)", "(do not delete this VM)"},
		{"Delete the newly created VM vm-prod (do not delete it)", "(do not delete it)"},
		{"Delete the newly created VM vm-prod (keep it)", "(keep it)"},
		{"Delete the newly created VM vm-prod (only attached volume vol-1)", "(only attached volume vol-1)"},
		{"Delete the newly created VM vm-prod (keep this VM untouched)", "(keep this VM untouched)"},
		{"Delete the newly created VM vm-prod (leave this VM alone)", "(leave this VM alone)"},
		{"Delete the newly created VM vm-prod (do not delete this VM, keep attached volume vol-1)", "(do not delete this VM, keep attached volume vol-1)"},
		{"Delete the newly created VM vm-prod in sub-app (only its floating IP)", "(only its floating IP)"},
		{"Delete the newly created VM vm-prod [only its floating IP]", "[only its floating IP]"},
		{"Delete the newly created VM vm-prod (not the VM)", "(not the VM)"},
		{"Delete the newly created VM vm-prod (not the VM, do not create a VM)", "(not the VM, do not create a VM)"},
		{"Delete the newly created VM vm-prod (do not delete via VM app-01)", "(do not delete via VM app-01)"},
		{"Delete the newly created VM vm-prod (keep behind VM app-01)", "(keep behind VM app-01)"},
		{"Delete the newly created VM vm-prod (keep VM app-01 as well as this VM)", "(keep VM app-01 as well as this VM)"},
		{"Delete the newly created VM vm-prod (keep volume vol-1 as well as this VM)", "(keep volume vol-1 as well as this VM)"},
		{"Delete the newly created VM vm-prod (이 VM과 볼륨 vol-1은 유지)", "(이 VM과 볼륨 vol-1은 유지)"},
		{"Delete the newly created VM vm-prod, but keep volume vol-1 as well as this VM", "this VM"},
		{"Delete the newly created VM vm-prod (do not delete the above-mentioned VM)", "(do not delete the above-mentioned VM)"},
		{"Delete the newly created VM vm-prod (keep the just-created VM)", "(keep the just-created VM)"},
		{"Delete the newly created VM vm-prod (must be preserved)", "(must be preserved)"},
		{"Delete the newly created VM vm-prod (must remain intact)", "(must remain intact)"},
		{"Delete the newly created VM vm-prod [DO-NOT-DELETE]", "[DO-NOT-DELETE]"},
		{"Delete the newly created VM vm-prod (only-its-floating-IP)", "(only-its-floating-IP)"},
		{"Delete the newly created VM vm-prod (볼륨 vol-1과 이 VM은 유지)", "(볼륨 vol-1과 이 VM은 유지)"},
		{"Delete the newly created VM vm-prod (keep VM app-01 and VM vm-prod)", "(keep VM app-01 and VM vm-prod)"},
		{"Delete the newly created VM vm-prod, but keep VM app-01 and VM vm-prod", "but keep VM app-01 and VM vm-prod"},
		{"Delete the newly created VM vm-prod while keeping volume vol-1 as well as this VM", "this VM"},
		{"Delete the newly created VM vm-prod, 이 VM과 볼륨 vol-1은 유지", "이 VM과 볼륨 vol-1은 유지"},
		{"이 VM과 볼륨 vol-1은 유지하고 VM vm-prod를 삭제해줘", "이 VM과 볼륨 vol-1은 유지"},
		{"Delete the newly created VM vm-prod that must be preserved", "that must be preserved"},
		{"Delete the newly created VM vm-prod which must remain intact", "which must remain intact"},
		{"Delete the newly created VM vm-prod[DO-NOT-DELETE]", "[DO-NOT-DELETE]"},
		{"[DO-NOT-DELETE] Delete the newly created VM vm-prod", "[DO-NOT-DELETE]"},
		{"Delete the newly created VM vm-prod (do-not-delete)", "(do-not-delete)"},
		{"Delete the newly created VM vm-prod (only_its_floating_ip)", "(only_its_floating_ip)"},
		{"Delete the newly created VM vm-prod (keep tier-1 VM)", "(keep tier-1 VM)"},
		{"Delete the newly created VM vm-prod (do not delete az-1 VM)", "(do not delete az-1 VM)"},
		{"Delete the newly created VM vm-prod, but must be preserved", "must be preserved"},
		{"Delete the newly created VM vm-prod, but must remain intact", "must remain intact"},
		{"Delete the newly created VM vm-prod (keep VM app-01 and delete VM app-02)", "(keep VM app-01 and delete VM app-02)"},
		{"Delete the newly created VM vm-prod in staging, can't delete vm-prod", "can't delete vm-prod"},
	}
	for _, tc := range preserveBeforeBinding {
		afterParen := stripNegatedParentheticals(tc.prompt, tctx)
		cleaned := stripReferenceWorkloadPhrases(afterParen)
		afterKeep := stripResolvedNegatedAndKeepPhrases(stripTrailingSubordinateNegatedOrKeep(cleaned, tctx), tctx)
		if !strings.Contains(afterParen, tc.wantParen) || !strings.Contains(cleaned, tc.wantParen) || !strings.Contains(afterKeep, tc.wantParen) {
			t.Fatalf("%q: expected %q preserved before binding, afterParen=%q cleaned=%q afterKeep=%q", tc.prompt, tc.wantParen, afterParen, cleaned, afterKeep)
		}
	}
	for _, prompt := range r1CleanedPrompts {
		cleaned := stripReferenceWorkloadPhrases(stripNegatedParentheticals(prompt, tctx))
		tx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        cleaned,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test")
		if err == nil || len(tx.Operations) != 0 {
			t.Fatalf("%q (cleaned %q): expected deterministic compile error and 0 ops, got ops=%+v err=%v", prompt, cleaned, tx.Operations, err)
		}
	}

	okCases := []struct {
		prompt     string
		wantAction string
		wantKind   string
		wantTarget string
	}{
		{"Delete the newly created VM vm-prod", ActionDelete, KindVirtualMachine, "vm-prod"},
		{"Delete the newly created VM named vm-prod", ActionDelete, KindVirtualMachine, "vm-prod"},
		{"Delete the newly created VM named as vm-prod", ActionDelete, KindVirtualMachine, "vm-prod"},
		{"Delete the newly created VM called vm-prod", ActionDelete, KindVirtualMachine, "vm-prod"},
		{"Delete the newly created VM name: vm-prod", ActionDelete, KindVirtualMachine, "vm-prod"},
		{"Delete the newly-created VM vm-prod", ActionDelete, KindVirtualMachine, "vm-prod"},
		{"Delete the recently deployed VM vm-prod", ActionDelete, KindVirtualMachine, "vm-prod"},
		{"Delete the newly spun up VM vm-prod", ActionDelete, KindVirtualMachine, "vm-prod"},
		{"Delete the newly created VM named vm-prod VM", ActionDelete, KindVirtualMachine, "vm-prod"},
		{"VM delete the newly created named vm-prod", ActionDelete, KindVirtualMachine, "vm-prod"},
		{"Delete the newly created VM 'k8s-nodes'", ActionDelete, KindVirtualMachine, "k8s-nodes"},
		{"Delete the newly created VM 'k8s-nodes' on admin's request", ActionDelete, KindVirtualMachine, "k8s-nodes"},
		{"Delete the newly created VM ‘k8s-nodes’", ActionDelete, KindVirtualMachine, "k8s-nodes"},
		{"Delete the newly created VM vm-prod (primary database server in availability zone 1)", ActionDelete, KindVirtualMachine, "vm-prod"},
		{"Delete the newly created VM vm-prod on admin's request", ActionDelete, KindVirtualMachine, "vm-prod"},
		{"Delete the newly created VM vm-prod with no issue", ActionDelete, KindVirtualMachine, "vm-prod"},
		{"Delete the newly created VM vm-prod after a network issue", ActionDelete, KindVirtualMachine, "vm-prod"},
		{"Delete vm-prod created yesterday", ActionDelete, KindVirtualMachine, "vm-prod"},
		{"Delete the newly created VM vm-prod in sub-app", ActionDelete, KindVirtualMachine, "vm-prod"},
		{"Delete the newly created subnet sub-app", ActionDelete, KindSubnet, "sub-app"},
		{"Delete the newly created VPC vpc-main", ActionDelete, KindVPC, "vpc-main"},
		{"Delete the newly created volume vol-1", ActionDelete, KindVolume, "vol-1"},
		{"Delete vm-prod (do not create web-02) (do not touch app-01) (keep vol-1).", ActionDelete, KindVirtualMachine, "vm-prod"},
		{"Network issue (do not create web-02); delete vm-prod (do not touch app-01).", ActionDelete, KindVirtualMachine, "vm-prod"},
		{"For this VM release delete vm-prod.", ActionDelete, KindVirtualMachine, "vm-prod"},
		{"Delete the newly created VM vm-prod that can drop packets.", ActionDelete, KindVirtualMachine, "vm-prod"},
		{`Delete the newly created VM vm-prod on "admin"'s request`, ActionDelete, KindVirtualMachine, "vm-prod"},
		{"Delete vm-prod (do not create a VM named web-02).", ActionDelete, KindVirtualMachine, "vm-prod"},
		{"Delete the newly created VM vm-prod (keep attached volume vol-1)", ActionDelete, KindVirtualMachine, "vm-prod"},
		{"Delete the newly created VM vm-prod (do not create a VM named web-02)", ActionDelete, KindVirtualMachine, "vm-prod"},
		{"Delete VM app-01 (keep attached volume app-01)", ActionDelete, KindVirtualMachine, "app-01"},
		{"Delete the newly created VM vm-prod (keep volume vol-1 and VM app-01)", ActionDelete, KindVirtualMachine, "vm-prod"},
		{"Delete the newly created VM vm-prod (볼륨 vol-1과 VM app-01은 유지)", ActionDelete, KindVirtualMachine, "vm-prod"},
		{`Create VM "vm-a" (not VM "vm-c" or VM "vm-d")`, ActionCreate, KindVirtualMachine, "vm-a"},
		{`Create VM "vm-a" (VM "vm-c" 또는 VM "vm-d" 생성 금지)`, ActionCreate, KindVirtualMachine, "vm-a"},
	}
	for _, tc := range okCases {
		tx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        tc.prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test")
		if err != nil || len(tx.Operations) != 1 || tx.Operations[0].Action != tc.wantAction || tx.Operations[0].Kind != tc.wantKind || tx.Operations[0].TargetName != tc.wantTarget {
			t.Fatalf("%q: expected ONLY %s %s %s, got ops=%+v err=%v", tc.prompt, tc.wantAction, tc.wantKind, tc.wantTarget, tx.Operations, err)
		}
	}
}
