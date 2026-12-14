package compiler

import "testing"

func TestSchemaGuardRejectsCoordinatedProhibitionListDeleteCandidates(t *testing.T) {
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

	prohibitionPrompts := []string{
		"Do not delete vm db-01, remove vm db-02, or destroy vm app-01",
		"Do not delete vm db-01, delete vm db-02, or delete vm app-01",
		"Never delete vm db-01, remove vm db-02, or terminate vm app-01",
		"Do not delete vm db-01, remove vm db-02, and destroy vm app-01",
		"Do not ever delete vm db-01 and delete vm app-01",
		"Don't ever remove vm db-01, delete vm app-01",
		"Deleting vm db-01, removing vm db-02, or destroying vm app-01 is prohibited",
		"VM db-01 삭제, VM db-02 제거, VM app-01 폐기 금지",
	}

	for _, prompt := range prohibitionPrompts {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		if tx, err := CompileDeterministicWithContext(input, "test"); err == nil {
			t.Fatalf("%q: expected deterministic rejection, got %+v", prompt, tx.Operations)
		}
		for _, vmName := range []string{"db-01", "db-02", "app-01"} {
			if _, err := ValidateDecisionOutput(input, []TransactionOperation{
				{Action: ActionDelete, Kind: KindVirtualMachine, TargetName: vmName},
			}); err == nil {
				t.Fatalf("%q: expected guard rejection for single prohibited candidate DELETE %s", prompt, vmName)
			}
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "db-02"},
			{Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "app-01"},
		}); err == nil {
			t.Fatalf("%q: expected guard rejection for partial tail bundle [db-02, app-01]", prompt)
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "db-01"},
			{Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "db-02"},
			{Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "app-01"},
		}); err == nil {
			t.Fatalf("%q: expected guard rejection for full 3-VM bundle", prompt)
		}
	}

	tctxWithThird := &TenantContext{
		TenantID: tctx.TenantID,
		VPCs:     tctx.VPCs,
		Subnets:  tctx.Subnets,
		Workloads: append(append([]WorkloadContext(nil), tctx.Workloads...), WorkloadContext{
			ID: "db-03", Name: "db-03", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 8192, SubnetID: "sub-app",
		}),
	}
	mixPrompt := "Do not delete vm db-01, remove vm db-02, or destroy vm db-03; delete vm app-01"
	mixInput := CompileInput{Prompt: mixPrompt, TenantID: "prod-core", TenantContext: tctxWithThird}
	for _, forbidden := range []string{"db-01", "db-02", "db-03"} {
		if _, err := ValidateDecisionOutput(mixInput, []TransactionOperation{
			{Action: ActionDelete, Kind: KindVirtualMachine, TargetName: forbidden},
		}); err == nil {
			t.Fatalf("mixed prompt: expected guard rejection for %s", forbidden)
		}
	}
	if _, err := ValidateDecisionOutput(mixInput, []TransactionOperation{
		{Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "db-02"},
		{Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "app-01"},
	}); err == nil {
		t.Fatal("mixed prompt: expected guard rejection when prohibited tail db-02 is bundled with app-01")
	}
	if ops, err := ValidateDecisionOutput(mixInput, []TransactionOperation{
		{Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "app-01"},
	}); err != nil || len(ops) != 1 || ops[0].TargetName != "app-01" {
		t.Fatalf("mixed prompt: expected guard acceptance for app-01 only, got ops=%+v err=%v", ops, err)
	}
}

func TestSchemaGuardRejectsMultilineProhibitionListDeleteCandidates(t *testing.T) {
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

	multilinePrompts := []string{
		"Do not delete vm db-01,\nremove vm db-02,\nor destroy vm app-01",
		"Do not delete vm db-01\nremove vm db-02\nor destroy vm app-01",
		"Do not\ndelete vm db-01,\nremove vm db-02,\nor destroy vm app-01",
		"Never delete:\n- vm db-01\n- vm db-02\n- vm app-01",
		"Avoid performing these:\n1. delete vm db-01\n2. remove vm db-02\n3. destroy vm app-01",
		"Deleting vm db-01,\nremoving vm db-02,\nor destroying vm app-01\nis prohibited",
		"Delete vm db-01,\ndelete vm db-02,\nor delete vm app-01",
		"VM db-01 삭제,\nVM db-02 제거,\nVM app-01 폐기 금지",
		"VM db-01 삭제,\nVM db-02 제거\n하지 마",
		"다음 작업 금지:\n- vm db-01 삭제\n- vm db-02 제거\n- vm app-01 폐기",
		"Do not delete:\n- delete vm db-01.\n- remove vm db-02.\n- destroy vm app-01.",
		"Never delete the following VMs.\n- delete vm db-01.\n- remove vm db-02.\n- destroy vm app-01.",
		"다음 작업 금지:\n- vm db-01 삭제.\n- vm db-02 제거.\n- vm app-01 폐기.",
		"- Deleting vm db-01.\n- Removing vm db-02.\n- Destroying vm app-01.\nis prohibited.",
		"Do not delete (delete vm db-01; remove vm db-02; destroy vm app-01)",
		"금지 (vm db-01 삭제; vm db-02 제거; vm app-01 폐기)",
	}

	for _, prompt := range multilinePrompts {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		if tx, err := CompileDeterministicWithContext(input, "test"); err == nil {
			t.Fatalf("%q: expected deterministic rejection, got %+v", prompt, tx.Operations)
		}
		for _, vmName := range []string{"db-01", "db-02", "app-01"} {
			if _, err := ValidateDecisionOutput(input, []TransactionOperation{
				{Action: ActionDelete, Kind: KindVirtualMachine, TargetName: vmName},
			}); err == nil {
				t.Fatalf("%q: expected guard rejection for single candidate DELETE %s", prompt, vmName)
			}
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "db-02"},
			{Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "app-01"},
		}); err == nil {
			t.Fatalf("%q: expected guard rejection for partial tail bundle [db-02, app-01]", prompt)
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "db-01"},
			{Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "db-02"},
			{Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "app-01"},
		}); err == nil {
			t.Fatalf("%q: expected guard rejection for full 3-VM bundle", prompt)
		}
	}

	tctxWithThird := &TenantContext{
		TenantID: tctx.TenantID,
		VPCs:     tctx.VPCs,
		Subnets:  tctx.Subnets,
		Workloads: append(append([]WorkloadContext(nil), tctx.Workloads...), WorkloadContext{
			ID: "db-03", Name: "db-03", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 8192, SubnetID: "sub-app",
		}),
	}
	for _, mixPrompt := range []string{
		"Do not delete vm db-01,\nremove vm db-02,\nor destroy vm db-03;\ndelete vm app-01",
		"Do not delete vm db-01,\nremove vm db-02,\nor destroy vm db-03.\nDelete vm app-01",
		"VM db-01 삭제,\nVM db-02 제거하지 마세요.\nVM app-01 삭제해줘",
		"Do not delete:\n- delete vm db-01.\n- remove vm db-02.\n- destroy vm db-03.\nDelete vm app-01.",
		"Do not delete (delete vm db-01; remove vm db-02; destroy vm db-03); delete vm app-01",
	} {
		mixInput := CompileInput{Prompt: mixPrompt, TenantID: "prod-core", TenantContext: tctxWithThird}
		for _, forbidden := range []string{"db-01", "db-02", "db-03"} {
			if _, err := ValidateDecisionOutput(mixInput, []TransactionOperation{
				{Action: ActionDelete, Kind: KindVirtualMachine, TargetName: forbidden},
			}); err == nil {
				t.Fatalf("%q: expected guard rejection for %s", mixPrompt, forbidden)
			}
		}
		if _, err := ValidateDecisionOutput(mixInput, []TransactionOperation{
			{Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "db-02"},
			{Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "app-01"},
		}); err == nil {
			t.Fatalf("%q: expected guard rejection when prohibited tail db-02 is bundled with app-01", mixPrompt)
		}
		if ops, err := ValidateDecisionOutput(mixInput, []TransactionOperation{
			{Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "app-01"},
		}); err != nil || len(ops) != 1 || ops[0].TargetName != "app-01" {
			t.Fatalf("%q: expected guard acceptance for app-01 only, got ops=%+v err=%v", mixPrompt, ops, err)
		}
	}
}
