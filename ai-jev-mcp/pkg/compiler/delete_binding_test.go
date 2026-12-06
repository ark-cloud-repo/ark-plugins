package compiler

import "testing"

func TestDeterministicDeleteBindsKindAndTargetWithIncidentalMentions(t *testing.T) {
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
			{ID: "data-01", Name: "data-01", PoolName: "ceph-nvme", SizeGiB: 50},
			{ID: "vol-1", Name: "vol-1", PoolName: "ceph-nvme", SizeGiB: 10},
		},
		Workloads: []WorkloadContext{
			{
				ID:        "app-01",
				Name:      "app-01",
				Kind:      KindVirtualMachine,
				VCPU:      4,
				MemoryMiB: 8192,
				SubnetID:  "sub-app",
				Volumes:   []VolumeContext{{ID: "data-01", Name: "data-01", PoolName: "ceph-nvme", SizeGiB: 50}},
			},
		},
	}

	vmDeletePrompts := []string{
		"Delete VM app-01 with attached volume data-01",
		"Delete VM app-01 (keep attached volume app-01)",
		"Delete VM app-01 without deleting volume app-01",
		"Delete vm app-01 that has attached disk data-01",
		"Remove virtual machine app-01 attached to volume data-01",
		"첨부 볼륨이 있는 VM app-01을 삭제해줘",
		"볼륨 data-01이 붙은 가상머신 app-01 삭제",
		"볼륨이 연결된 app-01 VM을 삭제해줘",
		"볼륨 app-01은 유지하고 VM app-01을 삭제해줘",
		"볼륨 vol-1을 첨부한 VM app-01을 삭제해줘",
		"VM app-01을 삭제하고 볼륨 app-01은 유지해줘",
	}
	for _, prompt := range vmDeletePrompts {
		tx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test")
		if err != nil {
			t.Fatalf("%q: unexpected error: %v", prompt, err)
		}
		if len(tx.Operations) != 1 || tx.Operations[0].Action != ActionDelete ||
			tx.Operations[0].Kind != KindVirtualMachine || tx.Operations[0].TargetName != "app-01" {
			t.Fatalf("%q: expected DELETE VIRTUAL_MACHINE app-01, got %+v", prompt, tx.Operations)
		}
	}

	volDeletePrompts := []string{
		"Delete volume app-01 attached to vm app-01",
		"vm app-01에 붙은 볼륨 app-01을 삭제해줘",
	}
	for _, prompt := range volDeletePrompts {
		tx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test")
		if err != nil {
			t.Fatalf("%q: unexpected error: %v", prompt, err)
		}
		if len(tx.Operations) != 1 || tx.Operations[0].Action != ActionDelete ||
			tx.Operations[0].Kind != KindVolume || tx.Operations[0].TargetName != "app-01" {
			t.Fatalf("%q: expected DELETE VOLUME app-01, got %+v", prompt, tx.Operations)
		}
	}

	rejectPrompts := []string{
		"Delete app-01 with attached volume data-01",
		"첨부 볼륨이 있는 app-01을 삭제해줘",
		"Delete the VM with attached volume app-01",
	}
	for _, prompt := range rejectPrompts {
		if tx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test"); err == nil {
			t.Fatalf("%q: expected fail-closed error, got %+v", prompt, tx.Operations)
		}
	}

	updTx, err := CompileDeterministicWithContext(CompileInput{
		Prompt:        "Update VM app-01 vcpu to 4 (keep attached volume data-01)",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, "test")
	if err != nil {
		t.Fatalf("update with keep phrase failed: %v", err)
	}
	if len(updTx.Operations) != 1 || updTx.Operations[0].Action != ActionUpdate ||
		updTx.Operations[0].Kind != KindVirtualMachine || updTx.Operations[0].TargetName != "app-01" {
		t.Fatalf("expected UPDATE VIRTUAL_MACHINE app-01, got %+v", updTx.Operations)
	}
}

func TestNegatedAndProhibitiveClausesWithAdverbsNeverGenerateDeleteOps(t *testing.T) {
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
				ID:        "db-01",
				Name:      "db-01",
				Kind:      KindVirtualMachine,
				VCPU:      4,
				MemoryMiB: 8192,
				SubnetID:  "sub-app",
			},
			{
				ID:        "db-02",
				Name:      "db-02",
				Kind:      KindVirtualMachine,
				VCPU:      4,
				MemoryMiB: 8192,
				SubnetID:  "sub-app",
			},
			{
				ID:        "app-01",
				Name:      "app-01",
				Kind:      KindVirtualMachine,
				VCPU:      4,
				MemoryMiB: 8192,
				SubnetID:  "sub-app",
			},
		},
	}

	mixedPrompts := []string{
		"Do not ever delete vm db-01 and delete vm app-01",
		"Don't ever remove vm db-01, delete vm app-01",
		"Never accidentally delete vm db-01; delete vm app-01",
		"Do not under any circumstances delete vm db-01, but delete vm app-01",
		"Avoid ever deleting vm db-01 and delete vm app-01",
		"Refrain from deleting vm db-01; delete vm app-01",
		"Do not delete vm db-01 and vm db-02; delete vm app-01",
		"Keep vm db-01 untouched, delete vm app-01",
		"Delete vm app-01 without ever deleting vm db-01",
		"VM db-01은 절대 삭제하지 말고 VM app-01을 삭제해줘",
		"VM db-01은 건드리지 말고 VM app-01을 삭제해줘",
		"VM db-01은 절대 삭제 금지, VM app-01 삭제",
		"VM app-01을 삭제하고 VM db-01은 절대 삭제하지 마",
	}
	for _, prompt := range mixedPrompts {
		tx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test")
		if err != nil {
			t.Fatalf("%q: unexpected error: %v", prompt, err)
		}
		if len(tx.Operations) != 1 ||
			tx.Operations[0].Action != ActionDelete ||
			tx.Operations[0].Kind != KindVirtualMachine ||
			tx.Operations[0].TargetName != "app-01" {
			t.Fatalf("%q: expected ONLY DELETE VIRTUAL_MACHINE app-01, got %+v", prompt, tx.Operations)
		}
		if isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "db-01", nil, tctx) {
			t.Fatalf("%q: negated vm db-01 must not be confirmed as delete target", prompt)
		}
		if isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "db-02", nil, tctx) {
			t.Fatalf("%q: negated vm db-02 must not be confirmed as delete target", prompt)
		}
		if !isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "app-01", nil, tctx) {
			t.Fatalf("%q: expected vm app-01 confirmed as delete target", prompt)
		}
		if isDeleteTargetConfirmedInPrompt(prompt, KindVolume, "app-01", nil, tctx) {
			t.Fatalf("%q: incidental volume app-01 must not be confirmed as delete target", prompt)
		}
	}

	prohibitOnlyPrompts := []string{
		"Do not ever delete vm db-01",
		"Never delete vm db-01",
		"Never touch vm db-01",
		"VM db-01은 절대 삭제하지 마세요",
		"Keep vm db-01",
	}
	for _, prompt := range prohibitOnlyPrompts {
		if tx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test"); err == nil {
			t.Fatalf("%q: expected fail-closed error on prohibition-only prompt, got %+v", prompt, tx.Operations)
		}
		if isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "db-01", nil, tctx) {
			t.Fatalf("%q: prohibited target must not be confirmed for delete", prompt)
		}
	}

	for _, updPrompt := range []string{
		"Update VM app-01 to 8 vcpu",
		"VM app-01의 vcpu를 8로 변경해줘",
		"Update VM app-01 with attached volume app-01 to 8 vcpu",
		"볼륨 app-01이 붙은 VM app-01을 8 vcpu로 변경해줘",
	} {
		if !isUpdateTargetConfirmedInPrompt(updPrompt, KindVirtualMachine, "app-01", nil, tctx) {
			t.Fatalf("%q: expected VIRTUAL_MACHINE app-01 confirmed for update", updPrompt)
		}
		if isUpdateTargetConfirmedInPrompt(updPrompt, KindVolume, "app-01", nil, tctx) {
			t.Fatalf("%q: same-name VOLUME app-01 must not be confirmed for VM update", updPrompt)
		}
	}
}
