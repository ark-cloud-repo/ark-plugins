package compiler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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

func TestValidateDecisionOutputEnforcesTenantAndLimits(t *testing.T) {
	if _, err := ValidateDecisionOutput(CompileInput{TenantID: "prod"}, []TransactionOperation{
		{Action: ActionCreate, Kind: KindVirtualMachine, TenantID: "evil", TargetName: "UPPER_BAD"},
	}); err == nil {
		t.Fatal("expected DNS-1123 error")
	}

	tooMany := make([]TransactionOperation, maxOperationsPerBlueprint+1)
	for i := range tooMany {
		tooMany[i] = TransactionOperation{Action: ActionCreate, Kind: KindPod, TargetName: "pod-a"}
	}
	if _, err := ValidateDecisionOutput(CompileInput{TenantID: "prod"}, tooMany); err == nil {
		t.Fatal("expected max operations error")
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

func TestMCPAuthTenantBindingBodyAndConcurrencyLimits(t *testing.T) {
	unauthWithKey := NewHandlerWithConfig("default", Config{APIKey: "gemini-key"})
	callReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)))
	unauthRec := httptest.NewRecorder()
	unauthWithKey.ServeHTTP(unauthRec, callReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when APIKey configured without AuthToken, got %d", unauthRec.Code)
	}

	h := NewHandlerWithConfig("default", Config{
		AuthToken:     "control-plane-token",
		MaxBodyBytes:  256,
		MaxConcurrent: 1,
	})

	noHdrRec := httptest.NewRecorder()
	h.ServeHTTP(noHdrRec, httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))))
	if noHdrRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", noHdrRec.Code)
	}

	mismatchReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader([]byte(
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"compile_intent_to_staged_tx","arguments":{"prompt":"create vpc v1","tenant_id":"tenant-a","tenant_context":{"tenant_id":"tenant-b"}}}}`,
	)))
	mismatchReq.Header.Set("Authorization", "Bearer control-plane-token")
	mismatchRec := httptest.NewRecorder()
	h.ServeHTTP(mismatchRec, mismatchReq)
	if mismatchRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on tenant_context mismatch, got %d", mismatchRec.Code)
	}

	oversized := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"compile_intent_to_staged_tx","arguments":{"prompt":"` + strings.Repeat("a", 300) + `"}}}`
	overReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader([]byte(oversized)))
	overReq.Header.Set("Authorization", "Bearer control-plane-token")
	overRec := httptest.NewRecorder()
	h.ServeHTTP(overRec, overReq)
	if overRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on oversized body, got %d", overRec.Code)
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

	if _, err := ValidateDecisionOutput(CompileInput{TenantID: "prod-core", TenantContext: tctx}, []TransactionOperation{
		{Action: ActionUpdate, Kind: KindVolume, TargetName: "unknown-vol", Spec: map[string]any{"size_gib": 50}},
	}); err == nil {
		t.Fatal("expected unknown volume update rejection")
	}

	vpcPatch, err := ValidateDecisionOutput(CompileInput{TenantID: "prod-core", TenantContext: tctx}, []TransactionOperation{
		{Action: ActionUpdate, Kind: KindVPC, TargetName: "vpc-prod", Spec: map[string]any{"mtu": 1500}},
	})
	if err != nil {
		t.Fatalf("vpc mtu patch failed: %v", err)
	}
	if _, hasCIDR := vpcPatch[0].Spec["cidr_block"]; hasCIDR {
		t.Fatalf("vpc mtu update must not inject default cidr_block: %+v", vpcPatch[0].Spec)
	}

	if _, err := ValidateDecisionOutput(CompileInput{TenantID: "prod-core", TenantContext: tctx}, []TransactionOperation{
		{Action: ActionUpdate, Kind: KindVPC, TargetName: "vpc-prod", Spec: map[string]any{}},
	}); err == nil {
		t.Fatal("expected empty vpc update patch rejection")
	}
}

func TestMCPBodyReadTimeoutAndConcurrencyBeforeBodyRead(t *testing.T) {
	h := NewHandlerWithConfig("default", Config{
		AuthToken:       "tok",
		BodyReadTimeout: 100 * time.Millisecond,
		MaxConcurrent:   1,
	})
	srv := httptest.NewServer(h)
	defer srv.Close()

	slowStart := time.Now()
	pr, pw := io.Pipe()

	slowReq, err := http.NewRequest(http.MethodPost, srv.URL+"/mcp", pr)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	slowReq.Header.Set("Authorization", "Bearer tok")
	slowReq.Header.Set("Content-Type", "application/json")
	slowReq.ContentLength = -1

	type respResult struct {
		status int
		err    error
	}
	slowDone := make(chan respResult, 1)
	go func() {
		resp, reqErr := srv.Client().Do(slowReq)
		if reqErr != nil {
			slowDone <- respResult{err: reqErr}
			return
		}
		_ = resp.Body.Close()
		slowDone <- respResult{status: resp.StatusCode}
	}()

	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0"`)
	time.Sleep(25 * time.Millisecond)

	secondReq, err := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
	if err != nil {
		t.Fatalf("NewRequest second: %v", err)
	}
	secondReq.Header.Set("Authorization", "Bearer tok")
	secondReq.Header.Set("Content-Type", "application/json")
	secondResp, err := srv.Client().Do(secondReq)
	if err != nil {
		t.Fatalf("second request failed: %v", err)
	}
	_ = secondResp.Body.Close()
	if secondResp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 before stalled body read while semaphore occupied, got %d", secondResp.StatusCode)
	}

	slowRes := <-slowDone
	_ = pw.Close()
	if slowRes.err != nil {
		t.Fatalf("slow request transport err: %v", slowRes.err)
	}
	if slowRes.status != http.StatusRequestTimeout {
		t.Fatalf("expected 408 on stalled request body, got %d", slowRes.status)
	}
	if elapsed := time.Since(slowStart); elapsed > 2*time.Second {
		t.Fatalf("body read timeout took too long: %s", elapsed)
	}
}

func TestSchemaGuardRejectsDuplicateIDsAndInvalidSubnetOrNICFields(t *testing.T) {
	if _, err := ValidateDecisionOutput(CompileInput{TenantID: "prod"}, []TransactionOperation{
		{OperationID: "dup", Action: ActionCreate, Kind: KindPod, TargetName: "pod-a"},
		{OperationID: "dup", Action: ActionCreate, Kind: KindPod, TargetName: "pod-b"},
	}); err == nil {
		t.Fatal("expected duplicate operation_id rejection")
	}

	if _, err := ValidateDecisionOutput(CompileInput{TenantID: "prod"}, []TransactionOperation{
		{Action: ActionCreate, Kind: KindSubnet, TargetName: "sub-a", Spec: map[string]any{
			"cidr_block":   "10.10.1.0/24",
			"nat_outgoing": "invalid-string",
		}},
	}); err == nil {
		t.Fatal("expected non-bool nat_outgoing rejection")
	}

	if _, err := ValidateDecisionOutput(CompileInput{TenantID: "prod"}, []TransactionOperation{
		{Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "vm-a", Spec: map[string]any{
			"nics": []map[string]any{{"nic_name": "eth0", "subnet_id": "sub-1", "vlan_id": 5000}},
		}},
	}); err == nil {
		t.Fatal("expected NIC vlan_id > 4094 rejection")
	}
}

func TestValidateDecisionOutputUpdateIgnoresNullNICsOnCPUPatch(t *testing.T) {
	tctx := &TenantContext{
		TenantID: "prod-core",
		VPCs:     []VPCContext{{ID: "vpc-prod", Name: "vpc-prod", CIDRBlock: "10.20.0.0/16"}},
		Subnets: []SubnetContext{
			{ID: "sub-red", VPCID: "vpc-prod", Name: "red", CIDRBlock: "10.20.1.0/24", GatewayIP: "10.20.1.1", NextFreeIP: "10.20.1.99"},
			{ID: "sub-blue", VPCID: "vpc-prod", Name: "blue", CIDRBlock: "10.20.2.0/24", GatewayIP: "10.20.2.1"},
		},
		Workloads: []WorkloadContext{
			{
				ID:        "gpu-vm",
				Name:      "gpu-vm",
				Kind:      "WORKLOAD_KIND_VM",
				VCPU:      4,
				MemoryMiB: 8192,
				NICs: []NICContext{
					{NICName: "eth0", SubnetID: "sub-blue", IPAddress: "10.20.2.10"},
					{NICName: "eth1", SubnetID: "sub-red", IPAddress: "10.20.1.20"},
				},
			},
		},
	}

	ops, err := ValidateDecisionOutput(CompileInput{TenantID: "prod-core", TenantContext: tctx}, []TransactionOperation{
		{
			Action:     ActionUpdate,
			Kind:       KindVirtualMachine,
			TargetName: "gpu-vm",
			Spec: map[string]any{
				"vcpu": 8,
				"nics": nil,
			},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error on cpu patch with nics:null: %v", err)
	}
	if len(ops) != 1 || !ops[0].PatchUpdate {
		t.Fatalf("expected single patch update op, got %+v", ops)
	}
	if ops[0].PartialNicRewire {
		t.Fatalf("cpu patch with nics:null must not set partial_nic_rewire: %+v", ops[0])
	}
	if _, hasNICs := ops[0].Spec["nics"]; hasNICs {
		t.Fatalf("cpu patch with nics:null must omit nics key, got %+v", ops[0].Spec)
	}
	if ops[0].Spec["vcpu"] != 8 {
		t.Fatalf("expected vcpu=8, got %+v", ops[0].Spec)
	}

	if _, err := ValidateDecisionOutput(CompileInput{TenantID: "prod-core", TenantContext: tctx}, []TransactionOperation{
		{
			Action:     ActionUpdate,
			Kind:       KindVirtualMachine,
			TargetName: "gpu-vm",
			Spec:       map[string]any{"nics": nil},
		},
	}); err == nil {
		t.Fatal("expected rejection when update patch has only nics:null")
	}
}

func TestValidateDecisionOutputUpdateRequiresExplicitExistingNICName(t *testing.T) {
	tctx := &TenantContext{
		TenantID: "prod-core",
		VPCs:     []VPCContext{{ID: "vpc-prod", Name: "vpc-prod", CIDRBlock: "10.20.0.0/16"}},
		Subnets: []SubnetContext{
			{ID: "sub-red", VPCID: "vpc-prod", Name: "red", CIDRBlock: "10.20.1.0/24", GatewayIP: "10.20.1.1"},
			{ID: "sub-blue", VPCID: "vpc-prod", Name: "blue", CIDRBlock: "10.20.2.0/24", GatewayIP: "10.20.2.1"},
		},
		Workloads: []WorkloadContext{
			{
				ID:   "gpu-vm",
				Name: "gpu-vm",
				Kind: "WORKLOAD_KIND_VM",
				NICs: []NICContext{
					{NICName: "eth0", SubnetID: "sub-red", IPAddress: "10.20.1.10"},
					{NICName: "eth1", SubnetID: "sub-blue", IPAddress: "10.20.2.20"},
				},
			},
		},
	}

	if _, err := ValidateDecisionOutput(CompileInput{TenantID: "prod-core", TenantContext: tctx}, []TransactionOperation{
		{
			Action:     ActionUpdate,
			Kind:       KindVirtualMachine,
			TargetName: "gpu-vm",
			Spec: map[string]any{
				"nics": []map[string]any{{"subnet_id": "sub-blue"}},
			},
		},
	}); err == nil {
		t.Fatal("expected rejection when update nic omits nic_name")
	}

	if _, err := ValidateDecisionOutput(CompileInput{TenantID: "prod-core", TenantContext: tctx}, []TransactionOperation{
		{
			Action:     ActionUpdate,
			Kind:       KindVirtualMachine,
			TargetName: "gpu-vm",
			Spec: map[string]any{
				"nics": []map[string]any{{"nic_name": "eth9", "subnet_id": "sub-blue"}},
			},
		},
	}); err == nil {
		t.Fatal("expected rejection when update nic_name does not exist on workload")
	}

	ops, err := ValidateDecisionOutput(CompileInput{
		Prompt:        "move gpu-vm eth1 to sub-blue",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, []TransactionOperation{
		{
			Action:     ActionUpdate,
			Kind:       KindVirtualMachine,
			TargetName: "gpu-vm",
			Spec: map[string]any{
				"nics": []map[string]any{
					{"nic_name": "eth1", "subnet_id": "sub-blue", "ip_address": "10.20.2.15"},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error for explicit existing nic update: %v", err)
	}
	if !ops[0].PatchUpdate || !ops[0].PartialNicRewire {
		t.Fatalf("expected patch_update=true partial_nic_rewire=true, got %+v", ops[0])
	}
	nics, _ := ops[0].Spec["nics"].([]map[string]any)
	if len(nics) != 1 || nics[0]["nic_name"] != "eth1" || nics[0]["ip_address"] != "10.20.2.15" {
		t.Fatalf("unexpected nic update patch: %+v", ops[0].Spec["nics"])
	}

	if _, err := ValidateDecisionOutput(CompileInput{
		Prompt:        "move gpu-vm to sub-blue",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, []TransactionOperation{
		{
			Action:     ActionUpdate,
			Kind:       KindVirtualMachine,
			TargetName: "gpu-vm",
			Spec: map[string]any{
				"nics": []map[string]any{
					{"nic_name": "eth0", "subnet_id": "sub-blue", "ip_address": "10.20.2.15"},
				},
			},
		},
	}); err == nil || !strings.Contains(err.Error(), "ambiguous subnet rewire") {
		t.Fatalf("expected rejection when prompt omits nic_name on multi-nic workload and model guesses eth0, got err=%v", err)
	}

	if _, err := ValidateDecisionOutput(CompileInput{
		Prompt:        "move gpu-vm eth1 to sub-blue",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, []TransactionOperation{
		{
			Action:     ActionUpdate,
			Kind:       KindVirtualMachine,
			TargetName: "gpu-vm",
			Spec: map[string]any{
				"nics": []map[string]any{
					{"nic_name": "eth0", "subnet_id": "sub-blue", "ip_address": "10.20.2.15"},
				},
			},
		},
	}); err == nil || !strings.Contains(err.Error(), "does not match user-specified") {
		t.Fatalf("expected rejection when model returns eth0 while prompt specified eth1, got err=%v", err)
	}
}

func TestDeterministicAndSchemaGuardNICSameNameAsSubnet(t *testing.T) {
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

	for _, ambiguousPrompt := range []string{
		"move vm-multi to subnet-db",
		"move vm-multi to subnet subnet-db",
		"vm-multi를 subnet-db로 이동",
	} {
		t.Run("ambiguous_"+ambiguousPrompt, func(t *testing.T) {
			if tx, err := CompileWithContext(context.Background(), CompileInput{
				Prompt:        ambiguousPrompt,
				TenantID:      "prod-core",
				TenantContext: tctx,
			}, Config{}); err == nil || !strings.Contains(err.Error(), "ambiguous subnet rewire") {
				t.Fatalf("deterministic compiler must reject %q, got tx=%+v err=%v", ambiguousPrompt, tx, err)
			}
			if _, err := ValidateDecisionOutput(CompileInput{
				Prompt:        ambiguousPrompt,
				TenantID:      "prod-core",
				TenantContext: tctx,
			}, []TransactionOperation{
				{
					Action:     ActionUpdate,
					Kind:       KindVirtualMachine,
					TargetName: "vm-multi",
					Spec: map[string]any{
						"nics": []map[string]any{
							{"nic_name": "subnet-db", "subnet_id": "subnet-db", "ip_address": "10.20.2.15"},
						},
					},
				},
			}); err == nil || !strings.Contains(err.Error(), "ambiguous subnet rewire") {
				t.Fatalf("schema guard must reject guessed nic subnet-db for destination-only prompt %q, got err=%v", ambiguousPrompt, err)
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
		{
			name:       "explicit_korean_nic_keyword_same_as_subnet",
			prompt:     "vm-multi의 nic subnet-db를 subnet-db로 이동",
			wantSubnet: "subnet-db",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			detTx, err := CompileWithContext(context.Background(), CompileInput{
				Prompt:        tc.prompt,
				TenantID:      "prod-core",
				TenantContext: tctx,
			}, Config{})
			if err != nil {
				t.Fatalf("deterministic explicit NIC %q failed: %v", tc.prompt, err)
			}
			guardOps, err := ValidateDecisionOutput(CompileInput{
				Prompt:        tc.prompt,
				TenantID:      "prod-core",
				TenantContext: tctx,
			}, []TransactionOperation{
				{
					Action:     ActionUpdate,
					Kind:       KindVirtualMachine,
					TargetName: "vm-multi",
					Spec: map[string]any{
						"nics": []map[string]any{
							{"nic_name": "subnet-db", "subnet_id": tc.wantSubnet, "ip_address": "10.20.2.22"},
						},
					},
				},
			})
			if err != nil {
				t.Fatalf("schema guard explicit NIC %q failed: %v", tc.prompt, err)
			}
			detNICs, _ := detTx.Operations[0].Spec["nics"].([]map[string]any)
			guardNICs, _ := guardOps[0].Spec["nics"].([]map[string]any)
			if len(detNICs) != 1 || detNICs[0]["nic_name"] != "subnet-db" || detNICs[0]["subnet_id"] != tc.wantSubnet {
				t.Fatalf("unexpected deterministic NIC result for %q: %+v", tc.prompt, detNICs)
			}
			if len(guardNICs) != 1 || guardNICs[0]["nic_name"] != "subnet-db" || guardNICs[0]["subnet_id"] != tc.wantSubnet {
				t.Fatalf("unexpected schema guard NIC result for %q: %+v", tc.prompt, guardNICs)
			}
		})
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
		t.Fatalf("expected single custom NIC net0, got %+v", singleNICs)
	}
}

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

func TestSchemaGuardAndDeterministicSharedPrefixWorkloadsIsolateNICSelection(t *testing.T) {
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

	multiPrompts := []string{
		"rewire vm-app to subnet-db and rewire vm-app-canary eth1 to subnet-db",
		"vm-app을 subnet-db로 이동하고 vm-app-canary의 eth1을 subnet-db로 이동",
	}
	for _, prompt := range multiPrompts {
		input := CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{
				Action:           ActionUpdate,
				Kind:             KindVirtualMachine,
				TargetName:       "vm-app",
				PartialNicRewire: true,
				PatchUpdate:      true,
				Spec: map[string]any{
					"nics": []map[string]any{{"nic_name": "eth1", "subnet_id": "subnet-db"}},
				},
			},
		}); err == nil {
			t.Fatalf("expected schema guard rejection for vm-app eth1 under prompt %q", prompt)
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{
				Action:           ActionUpdate,
				Kind:             KindVirtualMachine,
				TargetName:       "vm-app",
				PartialNicRewire: true,
				PatchUpdate:      true,
				Spec: map[string]any{
					"nics": []map[string]any{{"nic_name": "eth1", "subnet_id": "subnet-db"}},
				},
			},
			{
				Action:           ActionUpdate,
				Kind:             KindVirtualMachine,
				TargetName:       "vm-app-canary",
				PartialNicRewire: true,
				PatchUpdate:      true,
				Spec: map[string]any{
					"nics": []map[string]any{{"nic_name": "eth1", "subnet_id": "subnet-db"}},
				},
			},
		}); err == nil {
			t.Fatalf("expected schema guard rejection when both shared-prefix workloads rewire eth1 under prompt %q", prompt)
		}
		canaryOnlyOps, err := ValidateDecisionOutput(input, []TransactionOperation{
			{
				Action:           ActionUpdate,
				Kind:             KindVirtualMachine,
				TargetName:       "vm-app-canary",
				PartialNicRewire: true,
				PatchUpdate:      true,
				Spec: map[string]any{
					"nics": []map[string]any{{"nic_name": "eth1", "subnet_id": "subnet-db"}},
				},
			},
		})
		if err != nil {
			t.Fatalf("expected acceptance for explicit vm-app-canary eth1 under prompt %q, got %v", prompt, err)
		}
		canaryNICs, _ := canaryOnlyOps[0].Spec["nics"].([]map[string]any)
		if len(canaryNICs) != 1 || canaryNICs[0]["nic_name"] != "eth1" || canaryNICs[0]["subnet_id"] != "subnet-db" {
			t.Fatalf("unexpected canary NICs for %q: %+v", prompt, canaryOnlyOps)
		}
		if tx, err := CompileDeterministicWithContext(input, "test"); err == nil {
			t.Fatalf("expected deterministic planner rejection when vm-app omitted nic under %q, got tx=%+v", prompt, tx)
		}
	}

	singleCanaryInput := CompileInput{
		Prompt:        "move vm-app-canary eth1 to subnet-db",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}
	if _, err := ValidateDecisionOutput(singleCanaryInput, []TransactionOperation{
		{
			Action:           ActionUpdate,
			Kind:             KindVirtualMachine,
			TargetName:       "vm-app",
			PartialNicRewire: true,
			PatchUpdate:      true,
			Spec: map[string]any{
				"nics": []map[string]any{{"nic_name": "eth1", "subnet_id": "subnet-db"}},
			},
		},
	}); err == nil {
		t.Fatal("expected schema guard rejection for unrequested vm-app under single-clause vm-app-canary prompt")
	}

	bothExplicitInput := CompileInput{
		Prompt:        "move vm-app eth0 to subnet-db and move vm-app-canary eth1 to subnet-db",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}
	bothOps, err := ValidateDecisionOutput(bothExplicitInput, []TransactionOperation{
		{
			Action:           ActionUpdate,
			Kind:             KindVirtualMachine,
			TargetName:       "vm-app",
			PartialNicRewire: true,
			PatchUpdate:      true,
			Spec: map[string]any{
				"nics": []map[string]any{{"nic_name": "eth0", "subnet_id": "subnet-db"}},
			},
		},
		{
			Action:           ActionUpdate,
			Kind:             KindVirtualMachine,
			TargetName:       "vm-app-canary",
			PartialNicRewire: true,
			PatchUpdate:      true,
			Spec: map[string]any{
				"nics": []map[string]any{{"nic_name": "eth1", "subnet_id": "subnet-db"}},
			},
		},
	})
	if err != nil {
		t.Fatalf("expected acceptance for disjoint explicit NICs on shared-prefix workloads, got %v", err)
	}
	if len(bothOps) != 2 {
		t.Fatalf("expected 2 operations, got %d", len(bothOps))
	}
	if _, err := ValidateDecisionOutput(bothExplicitInput, []TransactionOperation{
		{
			Action:           ActionUpdate,
			Kind:             KindVirtualMachine,
			TargetName:       "vm-app",
			PartialNicRewire: true,
			PatchUpdate:      true,
			Spec: map[string]any{
				"nics": []map[string]any{{"nic_name": "eth1", "subnet_id": "subnet-db"}},
			},
		},
		{
			Action:           ActionUpdate,
			Kind:             KindVirtualMachine,
			TargetName:       "vm-app-canary",
			PartialNicRewire: true,
			PatchUpdate:      true,
			Spec: map[string]any{
				"nics": []map[string]any{{"nic_name": "eth0", "subnet_id": "subnet-db"}},
			},
		},
	}); err == nil {
		t.Fatal("expected schema guard rejection when NIC selections are swapped between shared-prefix workloads")
	}
}

func TestSchemaGuardAndDeterministicReferenceWorkloadMentionDoesNotLeakNIC(t *testing.T) {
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

	refPrompts := []string{
		"Move vm-app to subnet-db. Move vm-app-canary eth1 to the same subnet as vm-app.",
		"Move vm-app to subnet-db. Move vm-app-canary eth1 so it shares subnet-db with vm-app.",
		"vm-app을 subnet-db로 이동하고 vm-app-canary eth1을 vm-app과 같은 subnet-db로 이동",
		"vm-app을 subnet-db로 이동. vm-app과 같은 subnet-db로 vm-app-canary eth1을 이동",
		"vm-app을 subnet-db로 이동. vm-app 통신을 위해 vm-app-canary eth1을 subnet-db로 이동",
	}

	for _, prompt := range refPrompts {
		input := CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{
				Action:           ActionUpdate,
				Kind:             KindVirtualMachine,
				TargetName:       "vm-app",
				PartialNicRewire: true,
				PatchUpdate:      true,
				Spec: map[string]any{
					"nics": []map[string]any{{"nic_name": "eth1", "subnet_id": "subnet-db"}},
				},
			},
		}); err == nil {
			t.Fatalf("expected schema guard rejection for vm-app eth1 under reference prompt %q", prompt)
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{
				Action:           ActionUpdate,
				Kind:             KindVirtualMachine,
				TargetName:       "vm-app",
				PartialNicRewire: true,
				PatchUpdate:      true,
				Spec: map[string]any{
					"nics": []map[string]any{{"nic_name": "eth1", "subnet_id": "subnet-db"}},
				},
			},
			{
				Action:           ActionUpdate,
				Kind:             KindVirtualMachine,
				TargetName:       "vm-app-canary",
				PartialNicRewire: true,
				PatchUpdate:      true,
				Spec: map[string]any{
					"nics": []map[string]any{{"nic_name": "eth1", "subnet_id": "subnet-db"}},
				},
			},
		}); err == nil {
			t.Fatalf("expected schema guard rejection when both workloads claim eth1 under reference prompt %q", prompt)
		}
		canaryOps, err := ValidateDecisionOutput(input, []TransactionOperation{
			{
				Action:           ActionUpdate,
				Kind:             KindVirtualMachine,
				TargetName:       "vm-app-canary",
				PartialNicRewire: true,
				PatchUpdate:      true,
				Spec: map[string]any{
					"nics": []map[string]any{{"nic_name": "eth1", "subnet_id": "subnet-db"}},
				},
			},
		})
		if err != nil {
			t.Fatalf("expected acceptance for explicit vm-app-canary eth1 under reference prompt %q, got %v", prompt, err)
		}
		canaryNICs, _ := canaryOps[0].Spec["nics"].([]map[string]any)
		if len(canaryNICs) != 1 || canaryNICs[0]["nic_name"] != "eth1" || canaryNICs[0]["subnet_id"] != "subnet-db" {
			t.Fatalf("unexpected canary NICs for %q: %+v", prompt, canaryOps)
		}
		if tx, err := CompileDeterministicWithContext(input, "test"); err == nil {
			t.Fatalf("expected deterministic planner rejection for ambiguous vm-app under %q, got tx=%+v", prompt, tx)
		}
	}

	for _, singleCanaryPrompt := range []string{
		"Move vm-app-canary eth1 to the same subnet as vm-app",
		"vm-app과 같은 subnet-db로 vm-app-canary eth1을 이동",
	} {
		tx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        singleCanaryPrompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test")
		if err != nil {
			t.Fatalf("expected deterministic acceptance for single-clause canary move %q, got %v", singleCanaryPrompt, err)
		}
		if len(tx.Operations) != 1 || tx.Operations[0].TargetName != "vm-app-canary" {
			t.Fatalf("expected single target vm-app-canary for %q, got %+v", singleCanaryPrompt, tx.Operations)
		}
		nics, _ := tx.Operations[0].Spec["nics"].([]map[string]any)
		if len(nics) != 1 || nics[0]["nic_name"] != "eth1" {
			t.Fatalf("expected eth1 for %q, got %+v", singleCanaryPrompt, nics)
		}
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
