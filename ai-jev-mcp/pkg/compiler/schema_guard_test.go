package compiler

import (
	"context"
	"strings"
	"testing"
)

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

func TestValidateDecisionOutputUpdateVolumeAndVPCPatchAndRejections(t *testing.T) {
	tctx := &TenantContext{
		TenantID:     "prod-core",
		VPCs:         []VPCContext{{ID: "vpc-prod", Name: "vpc-prod", CIDRBlock: "10.20.0.0/16"}},
		StoragePools: []StoragePoolContext{{Name: "first-pool"}},
		Volumes:      []VolumeContext{{ID: "vol-data", Name: "vol-data", PoolName: "second-pool", SizeGiB: 40}},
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

func TestSchemaGuardAndDeterministicRejectsSingleNICReferenceWorkloadAndLeadingRefPhrases(t *testing.T) {
	tctx := &TenantContext{
		TenantID: "prod-core",
		VPCs: []VPCContext{
			{ID: "vpc-main", Name: "vpc-main", CIDRBlock: "10.20.0.0/16"},
		},
		Subnets: []SubnetContext{
			{ID: "sub-src", Name: "sub-src", VPCID: "vpc-main", CIDRBlock: "10.20.1.0/24", VLANID: 101},
			{ID: "sub-dest", Name: "sub-dest", VPCID: "vpc-main", CIDRBlock: "10.20.2.0/24", VLANID: 102},
		},
		Workloads: []WorkloadContext{
			{
				ID:       "vm-ref",
				Name:     "vm-ref",
				Kind:     KindVirtualMachine,
				SubnetID: "sub-dest",
				NICs: []NICContext{
					{NICName: "eth0", SubnetID: "sub-dest", IPAddress: "10.20.2.10"},
				},
			},
			{
				ID:       "vm-app",
				Name:     "vm-app",
				Kind:     KindVirtualMachine,
				SubnetID: "sub-src",
				NICs: []NICContext{
					{NICName: "eth0", SubnetID: "sub-src", IPAddress: "10.20.1.20"},
					{NICName: "eth1", SubnetID: "sub-src", IPAddress: "10.20.1.21"},
				},
			},
		},
	}

	prompts := []string{
		"Move vm-app eth1 to the same subnet as vm-ref",
		"Like vm-ref, move vm-app eth1 to subnet sub-dest",
		"Same subnet as vm-ref, rewire vm-app eth1",
		"Using vm-ref's subnet, move vm-app eth1",
		"Based on vm-ref move vm-app eth1 to subnet sub-dest",
		"vm-ref와 같은 서브넷으로 vm-app의 eth1을 변경",
		"vm-ref를 참고해서 vm-app eth1을 sub-dest로 이동",
		"vm-ref 기준으로, vm-app eth1을 sub-dest로 이동",
	}

	for _, prompt := range prompts {
		input := CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}
		tx, err := CompileDeterministicWithContext(input, "test")
		if err != nil {
			t.Fatalf("expected deterministic success for %q, got %v", prompt, err)
		}
		if len(tx.Operations) != 1 || tx.Operations[0].TargetName != "vm-app" {
			t.Fatalf("expected single target vm-app for %q, got %+v", prompt, tx.Operations)
		}
		nics, _ := tx.Operations[0].Spec["nics"].([]map[string]any)
		if len(nics) != 1 || nics[0]["nic_name"] != "eth1" || nics[0]["subnet_id"] != "sub-dest" {
			t.Fatalf("expected eth1->sub-dest for %q, got %+v", prompt, nics)
		}

		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{
				Action:           ActionUpdate,
				Kind:             KindVirtualMachine,
				TargetName:       "vm-ref",
				PartialNicRewire: true,
				PatchUpdate:      true,
				Spec: map[string]any{
					"nics": []map[string]any{{"nic_name": "eth0", "subnet_id": "sub-dest"}},
				},
			},
		}); err == nil {
			t.Fatalf("expected schema guard rejection when single-NIC reference vm-ref NIC update is proposed for %q", prompt)
		}

		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{
				Action:      ActionUpdate,
				Kind:        KindVirtualMachine,
				TargetName:  "vm-ref",
				PatchUpdate: true,
				Spec:        map[string]any{"vcpu": 4},
			},
		}); err == nil {
			t.Fatalf("expected schema guard rejection when reference vm-ref vcpu update is proposed for %q", prompt)
		}
	}

	if tx, err := CompileDeterministicWithContext(CompileInput{
		Prompt:        "Update like vm-ref to subnet sub-dest",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, "test"); err == nil {
		t.Fatalf("expected fail-closed error for reference-only prompt, got %+v", tx)
	}

	directTx, err := CompileDeterministicWithContext(CompileInput{
		Prompt:        "Move vm-ref to subnet sub-src",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, "test")
	if err != nil {
		t.Fatalf("expected legitimate single-NIC direct update to pass, got %v", err)
	}
	if directTx.Operations[0].TargetName != "vm-ref" {
		t.Fatalf("expected direct update target vm-ref, got %+v", directTx.Operations[0])
	}
	directNICs, _ := directTx.Operations[0].Spec["nics"].([]map[string]any)
	if len(directNICs) != 1 || directNICs[0]["nic_name"] != "eth0" || directNICs[0]["subnet_id"] != "sub-src" {
		t.Fatalf("unexpected direct single-NIC patch: %+v", directNICs)
	}
}

func TestSchemaGuardAndDeterministicRejectsActionWordsInReferenceNameAndUnconfirmedDelete(t *testing.T) {
	tctx := &TenantContext{
		TenantID: "prod-core",
		VPCs: []VPCContext{
			{ID: "vpc-main", Name: "vpc-main", CIDRBlock: "10.20.0.0/16"},
		},
		Subnets: []SubnetContext{
			{ID: "sub-src", Name: "sub-src", VPCID: "vpc-main", CIDRBlock: "10.20.1.0/24", VLANID: 101},
			{ID: "sub-dest", Name: "sub-dest", VPCID: "vpc-main", CIDRBlock: "10.20.2.0/24", VLANID: 102},
		},
		Workloads: []WorkloadContext{
			{
				ID:       "vm-release-ref",
				Name:     "vm-release-ref",
				Kind:     KindVirtualMachine,
				SubnetID: "sub-dest",
				NICs: []NICContext{
					{NICName: "eth0", SubnetID: "sub-dest", IPAddress: "10.20.2.10"},
				},
			},
			{
				ID:       "vm-delete-ref",
				Name:     "vm-delete-ref",
				Kind:     KindVirtualMachine,
				SubnetID: "sub-dest",
				NICs: []NICContext{
					{NICName: "eth0", SubnetID: "sub-dest", IPAddress: "10.20.2.11"},
				},
			},
			{
				ID:       "vm-app",
				Name:     "vm-app",
				Kind:     KindVirtualMachine,
				SubnetID: "sub-src",
				NICs: []NICContext{
					{NICName: "eth0", SubnetID: "sub-src", IPAddress: "10.20.1.20"},
					{NICName: "eth1", SubnetID: "sub-src", IPAddress: "10.20.1.21"},
				},
			},
		},
	}

	movePrompts := []string{
		"Using vm-release-ref as reference, move vm-app eth1 to subnet sub-dest",
		"Move vm-app eth1 to the same subnet as vm-release-ref",
		"vm-release-ref를 참고해서, vm-app eth1을 sub-dest로 이동",
		"Based on vm-delete-ref, move vm-app eth1 to subnet sub-dest",
		"Move vm-app eth1 to the same subnet as vm-delete-ref",
		"vm-delete-ref 기준으로 vm-app eth1을 sub-dest로 이동",
	}

	for _, prompt := range movePrompts {
		input := CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}
		tx, err := CompileDeterministicWithContext(input, "test")
		if err != nil {
			t.Fatalf("expected deterministic move success for %q, got %v", prompt, err)
		}
		if len(tx.Operations) != 1 || tx.Operations[0].Action != ActionUpdate || tx.Operations[0].TargetName != "vm-app" {
			t.Fatalf("expected single UPDATE vm-app for %q, got %+v", prompt, tx.Operations)
		}
		nics, _ := tx.Operations[0].Spec["nics"].([]map[string]any)
		if len(nics) != 1 || nics[0]["nic_name"] != "eth1" || nics[0]["subnet_id"] != "sub-dest" {
			t.Fatalf("expected eth1->sub-dest for %q, got %+v", prompt, nics)
		}

		for _, forbiddenTarget := range []string{"vm-release-ref", "vm-delete-ref", "vm-app"} {
			if _, err := ValidateDecisionOutput(input, []TransactionOperation{
				{
					Action:     ActionDelete,
					Kind:       KindVirtualMachine,
					TargetName: forbiddenTarget,
				},
			}); err == nil {
				t.Fatalf("expected schema guard rejection of DELETE %s for move prompt %q", forbiddenTarget, prompt)
			}
		}
	}

	directMoveInput := CompileInput{
		Prompt:        "Move vm-release-ref eth0 to subnet sub-src",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}
	directTx, err := CompileDeterministicWithContext(directMoveInput, "test")
	if err != nil {
		t.Fatalf("expected direct move of vm-release-ref to pass, got %v", err)
	}
	if len(directTx.Operations) != 1 || directTx.Operations[0].Action != ActionUpdate || directTx.Operations[0].TargetName != "vm-release-ref" {
		t.Fatalf("expected single UPDATE on vm-release-ref, got %+v", directTx.Operations)
	}

	for _, delPrompt := range []string{"Delete vm-release-ref", "vm-release-ref 삭제"} {
		delInput := CompileInput{
			Prompt:        delPrompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}
		delTx, err := CompileDeterministicWithContext(delInput, "test")
		if err != nil {
			t.Fatalf("expected explicit delete %q to pass, got %v", delPrompt, err)
		}
		if len(delTx.Operations) != 1 || delTx.Operations[0].Action != ActionDelete || delTx.Operations[0].TargetName != "vm-release-ref" {
			t.Fatalf("expected single DELETE on vm-release-ref for %q, got %+v", delPrompt, delTx.Operations)
		}
	}

	scopedDelInput := CompileInput{
		Prompt:        "Delete vm-app, using vm-release-ref as reference",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}
	scopedDelTx, err := CompileDeterministicWithContext(scopedDelInput, "test")
	if err != nil {
		t.Fatalf("expected explicit delete vm-app to pass, got %v", err)
	}
	if len(scopedDelTx.Operations) != 1 || scopedDelTx.Operations[0].Action != ActionDelete || scopedDelTx.Operations[0].TargetName != "vm-app" {
		t.Fatalf("expected single DELETE on vm-app, got %+v", scopedDelTx.Operations)
	}
	if _, err := ValidateDecisionOutput(scopedDelInput, []TransactionOperation{
		{
			Action:     ActionDelete,
			Kind:       KindVirtualMachine,
			TargetName: "vm-release-ref",
		},
	}); err == nil {
		t.Fatal("expected schema guard rejection when deleting reference vm-release-ref instead of confirmed vm-app")
	}

	for _, subnetDelPrompt := range []string{"Delete subnet sub-src", "subnet delete sub-src"} {
		subDelTx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        subnetDelPrompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test")
		if err != nil {
			t.Fatalf("expected %q to pass, got %v", subnetDelPrompt, err)
		}
		if len(subDelTx.Operations) != 1 || subDelTx.Operations[0].Action != ActionDelete ||
			subDelTx.Operations[0].Kind != KindSubnet || subDelTx.Operations[0].TargetName != "sub-src" {
			t.Fatalf("expected single DELETE KindSubnet sub-src for %q, got %+v", subnetDelPrompt, subDelTx.Operations)
		}
	}
}

func TestSameNameDifferentKindsDeleteConfirmationAndSchemaGuard(t *testing.T) {
	tctx := &TenantContext{
		TenantID: "prod-core",
		VPCs: []VPCContext{
			{ID: "vpc-main", Name: "vpc-main", CIDRBlock: "10.20.0.0/16"},
		},
		Subnets: []SubnetContext{
			{ID: "edge-01", Name: "edge-01", VPCID: "vpc-main", CIDRBlock: "10.20.1.0/24", VLANID: 101},
			{ID: "sub-only", Name: "sub-only", VPCID: "vpc-main", CIDRBlock: "10.20.2.0/24", VLANID: 102},
		},
		Workloads: []WorkloadContext{
			{
				ID:       "edge-01",
				Name:     "edge-01",
				Kind:     KindVirtualMachine,
				SubnetID: "sub-only",
			},
			{
				ID:       "vm-only",
				Name:     "vm-only",
				Kind:     KindVirtualMachine,
				SubnetID: "edge-01",
			},
			{
				ID:       "pod-01",
				Name:     "pod-01",
				Kind:     KindPod,
				SubnetID: "edge-01",
			},
		},
	}

	for _, prompt := range []string{"Delete subnet edge-01", "edge-01 서브넷 삭제", "서브넷 edge-01 삭제"} {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		tx, err := CompileDeterministicWithContext(input, "test")
		if err != nil {
			t.Fatalf("%q: unexpected error: %v", prompt, err)
		}
		if len(tx.Operations) != 1 || tx.Operations[0].Action != ActionDelete ||
			tx.Operations[0].Kind != KindSubnet || tx.Operations[0].TargetName != "edge-01" {
			t.Fatalf("%q: expected DELETE KindSubnet edge-01, got %+v", prompt, tx.Operations)
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "edge-01"},
		}); err == nil {
			t.Fatalf("%q: expected schema guard to reject DELETE KindVirtualMachine edge-01", prompt)
		}
	}

	for _, prompt := range []string{"Delete vm edge-01", "edge-01 가상머신 삭제"} {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		tx, err := CompileDeterministicWithContext(input, "test")
		if err != nil {
			t.Fatalf("%q: unexpected error: %v", prompt, err)
		}
		if len(tx.Operations) != 1 || tx.Operations[0].Action != ActionDelete ||
			tx.Operations[0].Kind != KindVirtualMachine || tx.Operations[0].TargetName != "edge-01" {
			t.Fatalf("%q: expected DELETE KindVirtualMachine edge-01, got %+v", prompt, tx.Operations)
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{Action: ActionDelete, Kind: KindSubnet, TargetName: "edge-01"},
		}); err == nil {
			t.Fatalf("%q: expected schema guard to reject DELETE KindSubnet edge-01", prompt)
		}
	}

	for _, ambigPrompt := range []string{"Delete edge-01", "edge-01 삭제"} {
		input := CompileInput{Prompt: ambigPrompt, TenantID: "prod-core", TenantContext: tctx}
		if tx, err := CompileDeterministicWithContext(input, "test"); err == nil {
			t.Fatalf("%q: expected ambiguous delete fail-closed error, got %+v", ambigPrompt, tx)
		}
		for _, k := range []string{KindVirtualMachine, KindSubnet} {
			if _, err := ValidateDecisionOutput(input, []TransactionOperation{
				{Action: ActionDelete, Kind: k, TargetName: "edge-01"},
			}); err == nil {
				t.Fatalf("%q: expected schema guard to reject unqualified ambiguous DELETE %s edge-01", ambigPrompt, k)
			}
		}
	}

	mismatchInput := CompileInput{Prompt: "Delete subnet vm-only", TenantID: "prod-core", TenantContext: tctx}
	if tx, err := CompileDeterministicWithContext(mismatchInput, "test"); err == nil {
		t.Fatalf("expected error for nonexistent subnet vm-only, got %+v", tx)
	}
	for _, k := range []string{KindSubnet, KindVirtualMachine} {
		if _, err := ValidateDecisionOutput(mismatchInput, []TransactionOperation{
			{Action: ActionDelete, Kind: k, TargetName: "vm-only"},
		}); err == nil {
			t.Fatalf("expected schema guard to reject DELETE %s vm-only for 'Delete subnet vm-only'", k)
		}
	}

	subOnlyInput := CompileInput{Prompt: "Delete sub-only", TenantID: "prod-core", TenantContext: tctx}
	subOnlyTx, err := CompileDeterministicWithContext(subOnlyInput, "test")
	if err != nil {
		t.Fatalf("Delete sub-only: %v", err)
	}
	if len(subOnlyTx.Operations) != 1 || subOnlyTx.Operations[0].Kind != KindSubnet || subOnlyTx.Operations[0].TargetName != "sub-only" {
		t.Fatalf("expected DELETE KindSubnet sub-only, got %+v", subOnlyTx.Operations)
	}
	if _, err := ValidateDecisionOutput(subOnlyInput, []TransactionOperation{
		{Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "sub-only"},
	}); err == nil {
		t.Fatal("expected schema guard to reject DELETE KindVirtualMachine sub-only")
	}

	bothTx, err := CompileDeterministicWithContext(CompileInput{
		Prompt:        "Delete subnet edge-01 and delete vm edge-01",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, "test")
	if err != nil {
		t.Fatalf("combined same-name delete failed: %v", err)
	}
	if len(bothTx.Operations) != 2 ||
		bothTx.Operations[0].Kind != KindSubnet || bothTx.Operations[0].TargetName != "edge-01" ||
		bothTx.Operations[1].Kind != KindVirtualMachine || bothTx.Operations[1].TargetName != "edge-01" {
		t.Fatalf("expected [DELETE Subnet edge-01, DELETE VM edge-01], got %+v", bothTx.Operations)
	}

	podInput := CompileInput{Prompt: "Delete workload pod-01", TenantID: "prod-core", TenantContext: tctx}
	podTx, err := CompileDeterministicWithContext(podInput, "test")
	if err != nil {
		t.Fatalf("Delete workload pod-01: %v", err)
	}
	if len(podTx.Operations) != 1 || podTx.Operations[0].Kind != KindPod || podTx.Operations[0].TargetName != "pod-01" {
		t.Fatalf("expected DELETE KindPod pod-01, got %+v", podTx.Operations)
	}
	if _, err := ValidateDecisionOutput(podInput, []TransactionOperation{
		{Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "pod-01"},
	}); err == nil {
		t.Fatal("expected schema guard to reject DELETE KindVirtualMachine pod-01")
	}
}

func TestIncidentalResourceMentionDoesNotOverrideDeleteKindOrTarget(t *testing.T) {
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
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		tx, err := CompileDeterministicWithContext(input, "test")
		if err != nil {
			t.Fatalf("%q: unexpected error: %v", prompt, err)
		}
		if len(tx.Operations) != 1 || tx.Operations[0].Action != ActionDelete ||
			tx.Operations[0].Kind != KindVirtualMachine || tx.Operations[0].TargetName != "app-01" {
			t.Fatalf("%q: expected DELETE VIRTUAL_MACHINE app-01, got %+v", prompt, tx.Operations)
		}
		accepted, err := ValidateDecisionOutput(input, []TransactionOperation{
			{Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "app-01"},
		})
		if err != nil || len(accepted) != 1 {
			t.Fatalf("%q: expected guard acceptance for DELETE VIRTUAL_MACHINE app-01, got ops=%+v err=%v", prompt, accepted, err)
		}
		for _, badTarget := range []string{"app-01", "data-01"} {
			if _, err := ValidateDecisionOutput(input, []TransactionOperation{
				{Action: ActionDelete, Kind: KindVolume, TargetName: badTarget},
			}); err == nil {
				t.Fatalf("%q: expected guard rejection for DELETE VOLUME %s", prompt, badTarget)
			}
		}
	}

	volDeletePrompts := []string{
		"Delete volume app-01 attached to vm app-01",
		"vm app-01에 붙은 볼륨 app-01을 삭제해줘",
	}
	for _, prompt := range volDeletePrompts {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		tx, err := CompileDeterministicWithContext(input, "test")
		if err != nil {
			t.Fatalf("%q: unexpected error: %v", prompt, err)
		}
		if len(tx.Operations) != 1 || tx.Operations[0].Action != ActionDelete ||
			tx.Operations[0].Kind != KindVolume || tx.Operations[0].TargetName != "app-01" {
			t.Fatalf("%q: expected DELETE VOLUME app-01, got %+v", prompt, tx.Operations)
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "app-01"},
		}); err == nil {
			t.Fatalf("%q: expected guard rejection for DELETE VIRTUAL_MACHINE app-01", prompt)
		}
	}

	rejectPrompts := []string{
		"Delete app-01 with attached volume data-01",
		"첨부 볼륨이 있는 app-01을 삭제해줘",
		"Delete the VM with attached volume app-01",
	}
	for _, prompt := range rejectPrompts {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		if tx, err := CompileDeterministicWithContext(input, "test"); err == nil {
			t.Fatalf("%q: expected fail-closed error, got %+v", prompt, tx.Operations)
		}
		for _, k := range []string{KindVirtualMachine, KindVolume} {
			if _, err := ValidateDecisionOutput(input, []TransactionOperation{
				{Action: ActionDelete, Kind: k, TargetName: "app-01"},
			}); err == nil {
				t.Fatalf("%q: expected guard rejection for DELETE %s app-01", prompt, k)
			}
		}
	}
}

func TestSchemaGuardRejectsCrossKindAndUnconfirmedUpdateCandidates(t *testing.T) {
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
				ID:        "app-01",
				Name:      "app-01",
				Kind:      KindVirtualMachine,
				VCPU:      4,
				MemoryMiB: 8192,
				SubnetID:  "sub-app",
				NICs: []NICContext{
					{NICName: "eth0", SubnetID: "sub-app", IPAddress: "10.20.1.10"},
				},
			},
			{
				ID:        "db-01",
				Name:      "db-01",
				Kind:      KindVirtualMachine,
				VCPU:      4,
				MemoryMiB: 8192,
				SubnetID:  "sub-app",
			},
		},
	}

	for _, prompt := range []string{
		"Update VM app-01 to 8 vcpu",
		"VM app-01의 vcpu를 8로 변경해줘",
		"Update app-01 to 8 vcpu",
	} {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		accepted, err := ValidateDecisionOutput(input, []TransactionOperation{
			{Action: ActionUpdate, Kind: KindVirtualMachine, TargetName: "app-01", Spec: map[string]any{"vcpu": 8}},
		})
		if err != nil || len(accepted) != 1 || accepted[0].Kind != KindVirtualMachine {
			t.Fatalf("%q: expected guard acceptance for UPDATE VIRTUAL_MACHINE app-01, got ops=%+v err=%v", prompt, accepted, err)
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{Action: ActionUpdate, Kind: KindVolume, TargetName: "app-01", Spec: map[string]any{"size_gib": 100}},
		}); err == nil {
			t.Fatalf("%q: expected guard rejection for same-name UPDATE VOLUME app-01", prompt)
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{Action: ActionUpdate, Kind: KindVPC, TargetName: "vpc-main", Spec: map[string]any{"mtu": 1500}},
		}); err == nil {
			t.Fatalf("%q: expected guard rejection for unrequested UPDATE VPC vpc-main", prompt)
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{Action: ActionUpdate, Kind: KindSubnet, TargetName: "sub-app", Spec: map[string]any{"vlan_id": 200}},
		}); err == nil {
			t.Fatalf("%q: expected guard rejection for unrequested UPDATE SUBNET sub-app", prompt)
		}
	}

	for _, prompt := range []string{
		"Resize volume app-01 to 100gb",
		"볼륨 app-01 용량을 100gb로 확장해줘",
	} {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		accepted, err := ValidateDecisionOutput(input, []TransactionOperation{
			{Action: ActionUpdate, Kind: KindVolume, TargetName: "app-01", Spec: map[string]any{"size_gib": 100}},
		})
		if err != nil || len(accepted) != 1 || accepted[0].Kind != KindVolume {
			t.Fatalf("%q: expected guard acceptance for UPDATE VOLUME app-01, got ops=%+v err=%v", prompt, accepted, err)
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{Action: ActionUpdate, Kind: KindVirtualMachine, TargetName: "app-01", Spec: map[string]any{"vcpu": 8}},
		}); err == nil {
			t.Fatalf("%q: expected guard rejection for cross-kind UPDATE VIRTUAL_MACHINE app-01", prompt)
		}
	}

	vpcInput := CompileInput{Prompt: "Update vpc vpc-main mtu to 1500", TenantID: "prod-core", TenantContext: tctx}
	if ops, err := ValidateDecisionOutput(vpcInput, []TransactionOperation{
		{Action: ActionUpdate, Kind: KindVPC, TargetName: "vpc-main", Spec: map[string]any{"mtu": 1500}},
	}); err != nil || len(ops) != 1 {
		t.Fatalf("expected VPC update pass, got ops=%+v err=%v", ops, err)
	}
	if _, err := ValidateDecisionOutput(vpcInput, []TransactionOperation{
		{Action: ActionUpdate, Kind: KindSubnet, TargetName: "sub-app", Spec: map[string]any{"vlan_id": 200}},
	}); err == nil {
		t.Fatal("expected guard rejection for unrequested subnet update on VPC prompt")
	}

	subInput := CompileInput{Prompt: "Update subnet sub-app vlan to 200", TenantID: "prod-core", TenantContext: tctx}
	if ops, err := ValidateDecisionOutput(subInput, []TransactionOperation{
		{Action: ActionUpdate, Kind: KindSubnet, TargetName: "sub-app", Spec: map[string]any{"vlan_id": 200}},
	}); err != nil || len(ops) != 1 {
		t.Fatalf("expected Subnet update pass, got ops=%+v err=%v", ops, err)
	}
	if _, err := ValidateDecisionOutput(subInput, []TransactionOperation{
		{Action: ActionUpdate, Kind: KindVPC, TargetName: "vpc-main", Spec: map[string]any{"mtu": 1500}},
	}); err == nil {
		t.Fatal("expected guard rejection for unrequested VPC update on subnet prompt")
	}

	moveInput := CompileInput{Prompt: "Move vm app-01 eth0 to sub-app", TenantID: "prod-core", TenantContext: tctx}
	if _, err := ValidateDecisionOutput(moveInput, []TransactionOperation{
		{Action: ActionUpdate, Kind: KindSubnet, TargetName: "sub-app", Spec: map[string]any{"vlan_id": 200}},
	}); err == nil {
		t.Fatal("expected guard rejection when destination subnet is targeted by UPDATE SUBNET")
	}

	delMixInput := CompileInput{Prompt: "Do not ever delete vm db-01; delete vm app-01", TenantID: "prod-core", TenantContext: tctx}
	if _, err := ValidateDecisionOutput(delMixInput, []TransactionOperation{
		{Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "db-01"},
	}); err == nil {
		t.Fatal("expected guard rejection for negated DELETE VIRTUAL_MACHINE db-01")
	}
	if ops, err := ValidateDecisionOutput(delMixInput, []TransactionOperation{
		{Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "app-01"},
	}); err != nil || len(ops) != 1 {
		t.Fatalf("expected guard acceptance for affirmative DELETE VIRTUAL_MACHINE app-01, got ops=%+v err=%v", ops, err)
	}
}

func TestSchemaGuardRejectsPunctuatedAndDelimitedProhibitionLists(t *testing.T) {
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

	for _, prompt := range []string{
		"Do not delete:\n- delete vm db-01.\n- remove vm db-02.\n- destroy vm app-01.",
		"다음 작업 금지:\n- vm db-01 삭제.\n- vm db-02 제거.\n- vm app-01 폐기.",
		"Do not delete (delete vm db-01; remove vm db-02; destroy vm app-01)",
		"금지 (vm db-01 삭제; vm db-02 제거; vm app-01 폐기)",
	} {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		for _, target := range []string{"db-01", "db-02", "app-01"} {
			if _, err := ValidateDecisionOutput(input, []TransactionOperation{
				{Action: ActionDelete, Kind: KindVirtualMachine, TargetName: target},
			}); err == nil {
				t.Fatalf("%q: expected guard rejection for single DELETE %s", prompt, target)
			}
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "db-02"},
			{Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "app-01"},
		}); err == nil {
			t.Fatalf("%q: expected guard rejection for multi-candidate DELETE [db-02, app-01]", prompt)
		}
	}
}

func TestSchemaGuardRejectsIndentedBlockquoteQuotedProhibitionsAndProhibitedCreates(t *testing.T) {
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

	deleteBlockedPrompts := []string{
		"Do not delete:\n- delete vm db-01.\n  This VM handles primary traffic.\n- remove vm db-02.\n  Keep this replica online.\n- destroy vm app-01.",
		"다음 작업 금지:\n- vm db-01 삭제.\n  이 VM은 결제 트래픽을 처리합니다.\n- vm db-02 제거.\n- vm app-01 폐기.",
		"> Do not delete:\n> - delete vm db-01.\n>   Handles primary traffic.\n> - remove vm db-02.\n> - destroy vm app-01.",
		`Do not execute "delete vm db-01; remove vm db-02; destroy vm app-01"`,
		"Never run `delete vm db-01; remove vm db-02; destroy vm app-01`",
	}
	for _, prompt := range deleteBlockedPrompts {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		for _, target := range []string{"db-01", "db-02", "app-01"} {
			if _, err := ValidateDecisionOutput(input, []TransactionOperation{
				{Action: ActionDelete, Kind: KindVirtualMachine, TargetName: target},
			}); err == nil {
				t.Fatalf("%q: expected guard rejection for DELETE %s", prompt, target)
			}
		}
	}

	createBlockedPrompts := []string{
		"Do not create vm vm-new",
		"Never create a VM",
		"VM vm-new 생성 금지",
		"새 VM을 만들지 마세요",
		"Do not create:\n- vm vm-new.\n  Reserved for audit.\n- vm vm-extra.",
		"> Do not create:\n> - vm vm-new.\n> - vm vm-extra.",
		`Do not run "create vm vm-new; create vm vm-extra"`,
		"Update vm app-01 to 8 vcpu; do not create any VM",
		"Create vpc vpc-new 10.50.0.0/16; do not create vm vm-new",
		"Create vm web-01; do not create vm vm-new",
	}
	for _, prompt := range createBlockedPrompts {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{
				Action:     ActionCreate,
				Kind:       KindVirtualMachine,
				TargetName: "vm-new",
				Spec:       map[string]any{"vcpu": 2, "memory_mib": 4096},
			},
		}); err == nil {
			t.Fatalf("%q: expected guard rejection for prohibited CREATE VM vm-new", prompt)
		}
	}

	if ops, err := ValidateDecisionOutput(CompileInput{
		Prompt:        "Create vpc vpc-new 10.50.0.0/16; do not create vm vm-new",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, []TransactionOperation{
		{
			Action:     ActionCreate,
			Kind:       KindVPC,
			TargetName: "vpc-new",
			Spec:       map[string]any{"cidr_block": "10.50.0.0/16"},
		},
	}); err != nil || len(ops) != 1 {
		t.Fatalf("expected affirmative CREATE VPC vpc-new to pass, got ops=%+v err=%v", ops, err)
	}

	if ops, err := ValidateDecisionOutput(CompileInput{
		Prompt:        "Update vm app-01 to 8 vcpu; do not create any VM",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, []TransactionOperation{
		{
			Action:     ActionUpdate,
			Kind:       KindVirtualMachine,
			TargetName: "app-01",
			Spec:       map[string]any{"vcpu": 8},
		},
	}); err != nil || len(ops) != 1 {
		t.Fatalf("expected affirmative UPDATE VM app-01 to pass, got ops=%+v err=%v", ops, err)
	}
}

func TestSchemaGuardRejectsReferenceAndCrossKindProhibitedCreates(t *testing.T) {
	tctx := &TenantContext{
		TenantID: "prod-core",
		VPCs: []VPCContext{
			{ID: "vpc-main", Name: "vpc-main", CIDRBlock: "10.20.0.0/16"},
		},
		Subnets: []SubnetContext{
			{ID: "sub-app", Name: "sub-app", VPCID: "vpc-main", CIDRBlock: "10.20.1.0/24", VLANID: 101},
		},
		Workloads: []WorkloadContext{
			{ID: "vm-ref", Name: "vm-ref", Kind: KindVirtualMachine, VCPU: 2, MemoryMiB: 2048, SubnetID: "sub-app"},
			{ID: "vm-prod", Name: "vm-prod", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 4096, SubnetID: "sub-app"},
			{ID: "vm-web", Name: "vm-web", Kind: KindVirtualMachine, VCPU: 2, MemoryMiB: 2048, SubnetID: "sub-app"},
		},
	}

	refCreatePrompts := []string{
		"Create vm vm-new like vm-ref in subnet sub-app. Do not create vm-ref.",
		"Create vm-new based on vm-ref; never create vm-ref",
		"vm-ref 참고해서 vm-new 생성해줘. vm-ref는 만들지 마세요.",
		"Create vm vm-new from vm-ref; do not create vm-ref",
	}
	for _, prompt := range refCreatePrompts {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{
				Action:     ActionCreate,
				Kind:       KindVirtualMachine,
				TargetName: "vm-ref",
				Spec:       map[string]any{"vcpu": 2, "memory_mib": 2048},
			},
		}); err == nil {
			t.Fatalf("%q: expected guard rejection for prohibited reference CREATE VM vm-ref", prompt)
		}
		if ops, err := ValidateDecisionOutput(input, []TransactionOperation{
			{
				Action:     ActionCreate,
				Kind:       KindVirtualMachine,
				TargetName: "vm-new",
				Spec:       map[string]any{"vcpu": 2, "memory_mib": 2048},
			},
		}); err != nil || len(ops) != 1 || ops[0].TargetName != "vm-new" {
			t.Fatalf("%q: expected guard acceptance for allowed CREATE VM vm-new, got ops=%+v err=%v", prompt, ops, err)
		}
	}

	vpcPrompts := []string{
		"Create vpc vpc-edge for vm vm-prod. Do not create any VM.",
		"Create vpc vpc-edge for vm-prod; do not create vm-prod",
		"vm-prod 용 vpc vpc-edge 만들어줘, VM은 만들지 마",
	}
	for _, prompt := range vpcPrompts {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{
				Action:     ActionCreate,
				Kind:       KindVirtualMachine,
				TargetName: "vm-prod",
				Spec:       map[string]any{"vcpu": 4, "memory_mib": 4096},
			},
		}); err == nil {
			t.Fatalf("%q: expected guard rejection for prohibited CREATE VM vm-prod in VPC prompt", prompt)
		}
		if ops, err := ValidateDecisionOutput(input, []TransactionOperation{
			{
				Action:     ActionCreate,
				Kind:       KindVPC,
				TargetName: "vpc-edge",
				Spec:       map[string]any{"cidr_block": "10.60.0.0/16"},
			},
		}); err != nil || len(ops) != 1 || ops[0].Kind != KindVPC || ops[0].TargetName != "vpc-edge" {
			t.Fatalf("%q: expected guard acceptance for CREATE VPC vpc-edge, got ops=%+v err=%v", prompt, ops, err)
		}
	}

	unprohibRef := CompileInput{Prompt: "Create vm-new like vm-ref", TenantID: "prod-core", TenantContext: tctx}
	if _, err := ValidateDecisionOutput(unprohibRef, []TransactionOperation{
		{
			Action:     ActionCreate,
			Kind:       KindVirtualMachine,
			TargetName: "vm-ref",
			Spec:       map[string]any{"vcpu": 2, "memory_mib": 2048},
		},
	}); err == nil {
		t.Fatal("expected guard rejection when candidate targets only reference workload vm-ref")
	}
	if ops, err := ValidateDecisionOutput(unprohibRef, []TransactionOperation{
		{
			Action:     ActionCreate,
			Kind:       KindVirtualMachine,
			TargetName: "vm-new",
			Spec:       map[string]any{"vcpu": 2, "memory_mib": 2048},
		},
	}); err != nil || len(ops) != 1 {
		t.Fatalf("expected CREATE VM vm-new to pass on unprohibited reference prompt, got ops=%+v err=%v", ops, err)
	}

	if ops, err := ValidateDecisionOutput(CompileInput{
		Prompt:        "Allocate floating ip for vm-web",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, []TransactionOperation{
		{
			Action:     ActionCreate,
			Kind:       KindFloatingIP,
			TargetName: "fip-web",
			Spec:       map[string]any{"nic_name": "eth0", "workload_id": "vm-web", "floating_ip": "10.99.0.10"},
		},
	}); err != nil || len(ops) != 1 || ops[0].Kind != KindFloatingIP {
		t.Fatalf("expected CREATE FLOATING_IP for vm-web to remain valid, got ops=%+v err=%v", ops, err)
	}
}

func TestSchemaGuardDirectCreateTargetBindingAndKindScopedProhibitions(t *testing.T) {
	tctx := &TenantContext{
		TenantID: "prod-core",
		Subnets: []SubnetContext{
			{ID: "sub-app", Name: "sub-app", VPCID: "vpc-main", CIDRBlock: "10.20.1.0/24", NextFreeIP: "10.20.1.25"},
		},
	}

	namedPrompts := []string{
		"Create VM vm-alpha",
		"Create a VM named vm-alpha in subnet sub-app",
		"vm-alpha VM 만들어",
	}
	for _, prompt := range namedPrompts {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{
				Action:     ActionCreate,
				Kind:       KindVirtualMachine,
				TargetName: "vm-rogue",
				Spec:       map[string]any{"vcpu": 2, "memory_mib": 2048},
			},
		}); err == nil {
			t.Fatalf("%q: expected guard rejection for wrong CREATE VM target vm-rogue", prompt)
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{
				Action:     ActionCreate,
				Kind:       KindVirtualMachine,
				TargetName: "vm-other",
				Spec:       map[string]any{"vcpu": 2, "memory_mib": 2048},
			},
		}); err == nil {
			t.Fatalf("%q: expected guard rejection for wrong CREATE VM target vm-other", prompt)
		}
		if ops, err := ValidateDecisionOutput(input, []TransactionOperation{
			{
				Action:     ActionCreate,
				Kind:       KindVirtualMachine,
				TargetName: "vm-alpha",
				Spec:       map[string]any{"vcpu": 2, "memory_mib": 2048},
			},
		}); err != nil || len(ops) != 1 || ops[0].TargetName != "vm-alpha" {
			t.Fatalf("%q: expected CREATE VM vm-alpha to pass, got ops=%+v err=%v", prompt, ops, err)
		}
	}

	unnamedCases := []struct {
		prompt string
		target string
	}{
		{prompt: "Create a 4 vcpu VM in subnet sub-app", target: "ghost-vm-01"},
		{prompt: "deploy api vm with 4 vcpu 8gb", target: "vm-api-02"},
		{prompt: "4코어 VM 하나 만들어줘", target: "ghost-vm-01"},
	}
	for _, tc := range unnamedCases {
		input := CompileInput{Prompt: tc.prompt, TenantID: "prod-core", TenantContext: tctx}
		if ops, err := ValidateDecisionOutput(input, []TransactionOperation{
			{
				Action:     ActionCreate,
				Kind:       KindVirtualMachine,
				TargetName: tc.target,
				Spec:       map[string]any{"vcpu": 4, "memory_mib": 8192},
			},
		}); err != nil || len(ops) != 1 || ops[0].TargetName != tc.target {
			t.Fatalf("%q: expected unnamed CREATE VM %s to pass, got ops=%+v err=%v", tc.prompt, tc.target, ops, err)
		}
	}

	crossKindCases := []struct {
		prompt        string
		allowedKind   string
		prohibitedKnd string
		specAllow     map[string]any
		specProhib    map[string]any
	}{
		{
			prompt:        "Create VM app-shared, do not create volume app-shared",
			allowedKind:   KindVirtualMachine,
			prohibitedKnd: KindVolume,
			specAllow:     map[string]any{"vcpu": 2, "memory_mib": 2048},
			specProhib:    map[string]any{"size_gib": 20},
		},
		{
			prompt:        "Create volume app-shared, do not create VM app-shared",
			allowedKind:   KindVolume,
			prohibitedKnd: KindVirtualMachine,
			specAllow:     map[string]any{"size_gib": 20},
			specProhib:    map[string]any{"vcpu": 2, "memory_mib": 2048},
		},
		{
			prompt:        "app-shared VM 만들어, app-shared 볼륨은 만들지 마",
			allowedKind:   KindVirtualMachine,
			prohibitedKnd: KindVolume,
			specAllow:     map[string]any{"vcpu": 2, "memory_mib": 2048},
			specProhib:    map[string]any{"size_gib": 20},
		},
		{
			prompt:        "app-shared 볼륨 만들어, app-shared VM은 만들지 마",
			allowedKind:   KindVolume,
			prohibitedKnd: KindVirtualMachine,
			specAllow:     map[string]any{"size_gib": 20},
			specProhib:    map[string]any{"vcpu": 2, "memory_mib": 2048},
		},
	}
	for _, tc := range crossKindCases {
		input := CompileInput{Prompt: tc.prompt, TenantID: "prod-core", TenantContext: tctx}
		if ops, err := ValidateDecisionOutput(input, []TransactionOperation{
			{
				Action:     ActionCreate,
				Kind:       tc.allowedKind,
				TargetName: "app-shared",
				Spec:       tc.specAllow,
			},
		}); err != nil || len(ops) != 1 || ops[0].Kind != tc.allowedKind || ops[0].TargetName != "app-shared" {
			t.Fatalf("%q: expected permitted CREATE %s app-shared to pass, got ops=%+v err=%v", tc.prompt, tc.allowedKind, ops, err)
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{
				Action:     ActionCreate,
				Kind:       tc.prohibitedKnd,
				TargetName: "app-shared",
				Spec:       tc.specProhib,
			},
		}); err == nil {
			t.Fatalf("%q: expected prohibited CREATE %s app-shared to be rejected", tc.prompt, tc.prohibitedKnd)
		}
	}

	quotedAndKoreanNamedCases := []struct {
		prompt string
		want   string
	}{
		{prompt: `Create a VM named "vm-alpha"`, want: "vm-alpha"},
		{prompt: `Create a VM called 'vm-alpha'`, want: "vm-alpha"},
		{prompt: `Create VM "vm-alpha"`, want: "vm-alpha"},
		{prompt: `Create VM 'alpha'`, want: "alpha"},
		{prompt: `Create "vm-alpha" VM`, want: "vm-alpha"},
		{prompt: `Create a VM name: "vm-alpha"`, want: "vm-alpha"},
		{prompt: `alpha VM 만들어줘`, want: "alpha"},
		{prompt: `alpha 가상머신 생성해줘`, want: "alpha"},
		{prompt: `"alpha" VM 생성`, want: "alpha"},
		{prompt: `'alpha' 가상머신 만들어줘`, want: "alpha"},
		{prompt: `이름이 "alpha"인 VM 만들어줘`, want: "alpha"},
		{prompt: `"alpha"라는 VM 생성`, want: "alpha"},
	}
	for _, tc := range quotedAndKoreanNamedCases {
		input := CompileInput{Prompt: tc.prompt, TenantID: "prod-core", TenantContext: tctx}
		for _, rogue := range []string{"vm-rogue", "ghost-vm-01", "vm-other"} {
			if _, err := ValidateDecisionOutput(input, []TransactionOperation{
				{
					Action:     ActionCreate,
					Kind:       KindVirtualMachine,
					TargetName: rogue,
					Spec:       map[string]any{"vcpu": 2, "memory_mib": 2048},
				},
			}); err == nil {
				t.Fatalf("%q: expected guard rejection for wrong CREATE VM target %s", tc.prompt, rogue)
			}
		}
		if ops, err := ValidateDecisionOutput(input, []TransactionOperation{
			{
				Action:     ActionCreate,
				Kind:       KindVirtualMachine,
				TargetName: tc.want,
				Spec:       map[string]any{"vcpu": 2, "memory_mib": 2048},
			},
		}); err != nil || len(ops) != 1 || ops[0].TargetName != tc.want {
			t.Fatalf("%q: expected CREATE VM %s to pass, got ops=%+v err=%v", tc.prompt, tc.want, ops, err)
		}
	}

	ambiguousPrompts := []string{
		`Create a VM named "bad name"`,
		`Create a VM named "vm_bad"`,
		`Create a VM named ""`,
		`Create VM "bad name"`,
		`Create a VM named "vm-a" or "vm-b"`,
	}
	for _, prompt := range ambiguousPrompts {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		for _, cand := range []string{"vm-rogue", "ghost-vm-01", "vm-a", "bad-name"} {
			if _, err := ValidateDecisionOutput(input, []TransactionOperation{
				{
					Action:     ActionCreate,
					Kind:       KindVirtualMachine,
					TargetName: cand,
					Spec:       map[string]any{"vcpu": 2, "memory_mib": 2048},
				},
			}); err == nil {
				t.Fatalf("%q: expected ambiguous prompt to reject candidate %s", prompt, cand)
			}
		}
	}

	if ops, err := ValidateDecisionOutput(CompileInput{
		Prompt:        `Create a 4 vcpu VM with image "ubuntu:24.04" in subnet "sub-app"`,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, []TransactionOperation{
		{
			Action:     ActionCreate,
			Kind:       KindVirtualMachine,
			TargetName: "ghost-vm-01",
			Spec:       map[string]any{"vcpu": 4, "memory_mib": 8192, "image_ref": "ubuntu:24.04"},
		},
	}); err != nil || len(ops) != 1 || ops[0].TargetName != "ghost-vm-01" {
		t.Fatalf("expected unnamed CREATE VM ghost-vm-01 with quoted image/subnet to pass, got ops=%+v err=%v", ops, err)
	}

	multiInput := CompileInput{
		Prompt:        `Create VM "vm-a", "vm-b"`,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}
	if _, err := ValidateDecisionOutput(multiInput, []TransactionOperation{
		{
			Action:     ActionCreate,
			Kind:       KindVirtualMachine,
			TargetName: "vm-rogue",
			Spec:       map[string]any{"vcpu": 2, "memory_mib": 2048},
		},
	}); err == nil {
		t.Fatal(`expected multi-target CREATE VM "vm-a", "vm-b" to reject vm-rogue`)
	}
	if ops, err := ValidateDecisionOutput(multiInput, []TransactionOperation{
		{
			Action:     ActionCreate,
			Kind:       KindVirtualMachine,
			TargetName: "vm-a",
			Spec:       map[string]any{"vcpu": 2, "memory_mib": 2048},
		},
		{
			Action:     ActionCreate,
			Kind:       KindVirtualMachine,
			TargetName: "vm-b",
			Spec:       map[string]any{"vcpu": 2, "memory_mib": 2048},
		},
	}); err != nil || len(ops) != 2 {
		t.Fatalf(`expected multi-target CREATE VM "vm-a", "vm-b" to accept both targets, got ops=%+v err=%v`, ops, err)
	}
}

func TestValidateAndCompileCreateDisjunctionMultiTargetAndCurlyQuotes(t *testing.T) {
	tctx := &TenantContext{
		TenantID: "prod-core",
		VPCs:     []VPCContext{{ID: "vpc-core", Name: "vpc-core", CIDRBlock: "10.20.0.0/16"}},
		Subnets:  []SubnetContext{{ID: "sub-app", Name: "sub-app", VPCID: "vpc-core", CIDRBlock: "10.20.1.0/24", GatewayIP: "10.20.1.1", NextFreeIP: "10.20.1.10"}},
	}

	disjunctivePrompts := []string{
		`Create VM "vm-a" or VM "vm-b"`,
		`Create VM vm-a or VM vm-b`,
		`Create VM vm-a 또는 VM vm-b`,
		`VM "vm-a" 또는 VM "vm-b" 생성`,
		`Create "vm-a" VM or "vm-b" VM`,
		`Create VM "vm-a" with 4 vcpu or VM "vm-b"`,
		`Create VM "vm-a" or Pod "pod-b"`,
	}
	for _, prompt := range disjunctivePrompts {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		for _, tc := range []struct {
			kind   string
			target string
		}{
			{KindVirtualMachine, "vm-a"},
			{KindVirtualMachine, "vm-b"},
			{KindPod, "pod-b"},
			{KindVirtualMachine, "ghost-vm-01"},
		} {
			if _, err := ValidateDecisionOutput(input, []TransactionOperation{
				{
					Action:     ActionCreate,
					Kind:       tc.kind,
					TargetName: tc.target,
					Spec:       map[string]any{"vcpu": 2, "memory_mib": 2048},
				},
			}); err == nil {
				t.Fatalf("%q: expected disjunctive prompt to reject candidate %s (%s)", prompt, tc.target, tc.kind)
			}
		}
		if tx, err := CompileDeterministicWithContext(input, "test"); err == nil {
			t.Fatalf("%q: expected deterministic compile error on disjunctive targets, got tx=%+v", prompt, tx)
		}
	}

	specAltPrompt := `Create a 2 or 4 vcpu VM named "vm-a"`
	specAltInput := CompileInput{Prompt: specAltPrompt, TenantID: "prod-core", TenantContext: tctx}
	if ops, err := ValidateDecisionOutput(specAltInput, []TransactionOperation{
		{
			Action:     ActionCreate,
			Kind:       KindVirtualMachine,
			TargetName: "vm-a",
			Spec:       map[string]any{"vcpu": 4, "memory_mib": 4096},
		},
	}); err != nil || len(ops) != 1 || ops[0].TargetName != "vm-a" {
		t.Fatalf("%q: expected spec alternation with single target vm-a to pass, got ops=%+v err=%v", specAltPrompt, ops, err)
	}
	if tx, err := CompileDeterministicWithContext(specAltInput, "test"); err != nil || len(tx.Operations) != 1 || tx.Operations[0].TargetName != "vm-a" {
		t.Fatalf("%q: expected deterministic compile of vm-a to pass, got tx=%+v err=%v", specAltPrompt, tx, err)
	}

	multiPrompts := []string{
		`Create VM "vm-a", "vm-b"`,
		`Create VM vm-a and vm-b`,
	}
	for _, prompt := range multiPrompts {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		tx, err := CompileDeterministicWithContext(input, "test")
		if err != nil {
			t.Fatalf("%q: deterministic compile failed: %v", prompt, err)
		}
		if len(tx.Operations) != 2 {
			t.Fatalf("%q: expected 2 CREATE operations, got %d (%+v)", prompt, len(tx.Operations), tx.Operations)
		}
		if tx.Operations[0].TargetName != "vm-a" || tx.Operations[1].TargetName != "vm-b" {
			t.Fatalf("%q: unexpected target names: %q, %q", prompt, tx.Operations[0].TargetName, tx.Operations[1].TargetName)
		}
		if tx.Operations[0].OperationID == tx.Operations[1].OperationID {
			t.Fatalf("%q: expected distinct operation IDs, got %q", prompt, tx.Operations[0].OperationID)
		}
		ip0 := extractFirstNICIP(tx.Operations[0].Spec)
		ip1 := extractFirstNICIP(tx.Operations[1].Spec)
		if ip0 == "" || ip1 == "" || ip0 == ip1 {
			t.Fatalf("%q: expected distinct allocated IPs for multi-target VMs, got %q and %q", prompt, ip0, ip1)
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{
				Action:     ActionCreate,
				Kind:       KindVirtualMachine,
				TargetName: "vm-c",
				Spec:       map[string]any{"vcpu": 2, "memory_mib": 2048},
			},
		}); err == nil {
			t.Fatalf("%q: expected unrequested vm-c to be rejected", prompt)
		}
	}

	curlyPrompts := []string{
		`Create a 4 vcpu VM with image “ubuntu:24.04” in subnet “sub-app”`,
		`Create a 4 vcpu VM with image ‘ubuntu:24.04’ in subnet ‘sub-app’`,
	}
	for _, prompt := range curlyPrompts {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		ops, err := ValidateDecisionOutput(input, []TransactionOperation{
			{
				Action:     ActionCreate,
				Kind:       KindVirtualMachine,
				TargetName: "ghost-vm-01",
				Spec:       map[string]any{"vcpu": 4, "memory_mib": 8192, "image_ref": "ubuntu:24.04"},
			},
		})
		if err != nil || len(ops) != 1 || ops[0].TargetName != "ghost-vm-01" {
			t.Fatalf("%q: expected unnamed ghost-vm-01 with curly quotes to pass, got ops=%+v err=%v", prompt, ops, err)
		}
		tx, err := CompileDeterministicWithContext(input, "test")
		if err != nil || len(tx.Operations) != 1 || tx.Operations[0].TargetName != "ghost-vm-01" {
			t.Fatalf("%q: expected deterministic compile to succeed, got tx=%+v err=%v", prompt, tx, err)
		}
	}

	quotedKindWordCases := []struct {
		prompt string
		want   string
	}{
		{prompt: `Create VM "volume"`, want: "volume"},
		{prompt: `Create VM named “volume”`, want: "volume"},
		{prompt: `Create VM "vm"`, want: "vm"},
		{prompt: `Create "volume" VM`, want: "volume"},
		{prompt: `"volume" VM 생성`, want: "volume"},
	}
	for _, tc := range quotedKindWordCases {
		input := CompileInput{Prompt: tc.prompt, TenantID: "prod-core", TenantContext: tctx}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{
				Action:     ActionCreate,
				Kind:       KindVirtualMachine,
				TargetName: "vm-rogue",
				Spec:       map[string]any{"vcpu": 2, "memory_mib": 2048},
			},
		}); err == nil {
			t.Fatalf("%q: expected guard rejection for wrong CREATE VM target vm-rogue", tc.prompt)
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{
				Action:     ActionCreate,
				Kind:       KindVolume,
				TargetName: tc.want,
				Spec:       map[string]any{"size_gib": 20},
			},
		}); err == nil {
			t.Fatalf("%q: expected guard rejection for wrong kind VOLUME %s", tc.prompt, tc.want)
		}
		if ops, err := ValidateDecisionOutput(input, []TransactionOperation{
			{
				Action:     ActionCreate,
				Kind:       KindVirtualMachine,
				TargetName: tc.want,
				Spec:       map[string]any{"vcpu": 2, "memory_mib": 2048},
			},
		}); err != nil || len(ops) != 1 || ops[0].Kind != KindVirtualMachine || ops[0].TargetName != tc.want {
			t.Fatalf("%q: expected CREATE VM %s to pass, got ops=%+v err=%v", tc.prompt, tc.want, ops, err)
		}
		tx, err := CompileDeterministicWithContext(input, "test")
		if err != nil || len(tx.Operations) != 1 || tx.Operations[0].Kind != KindVirtualMachine || tx.Operations[0].TargetName != tc.want {
			t.Fatalf("%q: expected deterministic CREATE VM %s, got tx=%+v err=%v", tc.prompt, tc.want, tx, err)
		}
	}

	for _, partial := range []string{"vm-a", "vm-b"} {
		for _, prompt := range multiPrompts {
			input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
			if _, err := ValidateDecisionOutput(input, []TransactionOperation{
				{
					Action:     ActionCreate,
					Kind:       KindVirtualMachine,
					TargetName: partial,
					Spec:       map[string]any{"vcpu": 2, "memory_mib": 2048},
				},
			}); err == nil {
				t.Fatalf("%q: expected partial 1-op candidate %s to be rejected", prompt, partial)
			}
		}
	}

	mixedCases := []struct {
		prompt string
		vmName string
		vol    string
	}{
		{prompt: `Create VM "vm-a" and volume "vol-b"`, vmName: "vm-a", vol: "vol-b"},
		{prompt: `Create VM "volume" and volume "vol-b"`, vmName: "volume", vol: "vol-b"},
	}
	for _, tc := range mixedCases {
		input := CompileInput{Prompt: tc.prompt, TenantID: "prod-core", TenantContext: tctx}
		tx, err := CompileDeterministicWithContext(input, "test")
		if err != nil || len(tx.Operations) != 2 {
			t.Fatalf("%q: expected 2 operations for mixed-kind CREATE, got tx=%+v err=%v", tc.prompt, tx, err)
		}
		if tx.Operations[0].Kind != KindVirtualMachine || tx.Operations[0].TargetName != tc.vmName ||
			tx.Operations[1].Kind != KindVolume || tx.Operations[1].TargetName != tc.vol {
			t.Fatalf("%q: unexpected mixed-kind operations: %+v", tc.prompt, tx.Operations)
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{
				Action:     ActionCreate,
				Kind:       KindVirtualMachine,
				TargetName: tc.vmName,
				Spec:       map[string]any{"vcpu": 2, "memory_mib": 2048},
			},
		}); err == nil {
			t.Fatalf("%q: expected partial VM-only draft to be rejected", tc.prompt)
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{
				Action:     ActionCreate,
				Kind:       KindVolume,
				TargetName: tc.vol,
				Spec:       map[string]any{"size_gib": 20},
			},
		}); err == nil {
			t.Fatalf("%q: expected partial Volume-only draft to be rejected", tc.prompt)
		}
		if ops, err := ValidateDecisionOutput(input, []TransactionOperation{
			{
				Action:     ActionCreate,
				Kind:       KindVirtualMachine,
				TargetName: tc.vmName,
				Spec:       map[string]any{"vcpu": 2, "memory_mib": 2048},
			},
			{
				Action:     ActionCreate,
				Kind:       KindVolume,
				TargetName: tc.vol,
				Spec:       map[string]any{"size_gib": 20},
			},
		}); err != nil || len(ops) != 2 {
			t.Fatalf("%q: expected complete 2-op mixed-kind draft to pass, got ops=%+v err=%v", tc.prompt, ops, err)
		}
	}

	namedMixedCases := []struct {
		prompt string
		vmName string
		vol    string
	}{
		{prompt: `Create VM named "vm-a" and volume named "vol-b"`, vmName: "vm-a", vol: "vol-b"},
		{prompt: `Create VM named vm-a and volume named vol-b`, vmName: "vm-a", vol: "vol-b"},
		{prompt: `Create VM named "volume" and volume named "vm"`, vmName: "volume", vol: "vm"},
	}
	for _, tc := range namedMixedCases {
		kinds := orderedClauseBoundCreateKinds(tc.prompt, tctx)
		if len(kinds) != 2 || kinds[0] != KindVirtualMachine || kinds[1] != KindVolume {
			t.Fatalf("%q: expected orderedClauseBoundCreateKinds [VIRTUAL_MACHINE VOLUME], got %+v", tc.prompt, kinds)
		}
		vmNames, vmAmbig := extractCreateDirectTargetNames(tc.prompt, KindVirtualMachine, tctx, nil)
		if vmAmbig || len(vmNames) != 1 || vmNames[0] != tc.vmName {
			t.Fatalf("%q: expected VM direct target [%s] (ambig=false), got %+v ambig=%v", tc.prompt, tc.vmName, vmNames, vmAmbig)
		}
		volNames, volAmbig := extractCreateDirectTargetNames(tc.prompt, KindVolume, tctx, nil)
		if volAmbig || len(volNames) != 1 || volNames[0] != tc.vol {
			t.Fatalf("%q: expected Volume direct target [%s] (ambig=false), got %+v ambig=%v", tc.prompt, tc.vol, volNames, volAmbig)
		}
		reqs := collectRequiredExplicitCreateTargets(tc.prompt, tctx, nil)
		if len(reqs) != 2 || reqs[0].kind != KindVirtualMachine || reqs[0].target != tc.vmName ||
			reqs[1].kind != KindVolume || reqs[1].target != tc.vol {
			t.Fatalf("%q: unexpected required targets: %+v", tc.prompt, reqs)
		}

		input := CompileInput{Prompt: tc.prompt, TenantID: "prod-core", TenantContext: tctx}
		tx, err := CompileDeterministicWithContext(input, "test")
		if err != nil || len(tx.Operations) != 2 {
			t.Fatalf("%q: expected 2 operations, got tx=%+v err=%v", tc.prompt, tx, err)
		}
		if tx.Operations[0].Kind != KindVirtualMachine || tx.Operations[0].TargetName != tc.vmName ||
			tx.Operations[1].Kind != KindVolume || tx.Operations[1].TargetName != tc.vol {
			t.Fatalf("%q: unexpected deterministic operations: %+v", tc.prompt, tx.Operations)
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{
				Action:     ActionCreate,
				Kind:       KindVirtualMachine,
				TargetName: tc.vmName,
				Spec:       map[string]any{"vcpu": 2, "memory_mib": 2048},
			},
			{
				Action:     ActionCreate,
				Kind:       KindVirtualMachine,
				TargetName: tc.vol,
				Spec:       map[string]any{"vcpu": 2, "memory_mib": 2048},
			},
		}); err == nil {
			t.Fatalf("%q: expected wrong two-VM candidate draft to be rejected", tc.prompt)
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{
				Action:     ActionCreate,
				Kind:       KindVirtualMachine,
				TargetName: tc.vmName,
				Spec:       map[string]any{"vcpu": 2, "memory_mib": 2048},
			},
		}); err == nil {
			t.Fatalf("%q: expected partial VM-only draft to be rejected", tc.prompt)
		}
		if ops, err := ValidateDecisionOutput(input, []TransactionOperation{
			{
				Action:     ActionCreate,
				Kind:       KindVirtualMachine,
				TargetName: tc.vmName,
				Spec:       map[string]any{"vcpu": 2, "memory_mib": 2048},
			},
			{
				Action:     ActionCreate,
				Kind:       KindVolume,
				TargetName: tc.vol,
				Spec:       map[string]any{"size_gib": 20},
			},
		}); err != nil || len(ops) != 2 {
			t.Fatalf("%q: expected valid VM+Volume draft to pass, got ops=%+v err=%v", tc.prompt, ops, err)
		}
	}

	txSpecIso, errSpecIso := CompileDeterministicWithContext(CompileInput{
		Prompt:        `Create VM "vm-a" and a 50 GiB volume "vol-b"`,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, "test")
	if errSpecIso != nil || len(txSpecIso.Operations) != 2 {
		t.Fatalf("expected 2 ops for spec-isolated mixed create, got tx=%+v err=%v", txSpecIso, errSpecIso)
	}
	if txSpecIso.Operations[0].Kind != KindVirtualMachine || txSpecIso.Operations[0].TargetName != "vm-a" ||
		txSpecIso.Operations[0].Spec["vcpu"] != 2 || txSpecIso.Operations[0].Spec["memory_mib"] != 4096 {
		t.Fatalf("unexpected VM spec (expected 2 vcpu / 4096 MiB without 50 GiB bleed): %+v", txSpecIso.Operations[0])
	}
	if txSpecIso.Operations[1].Kind != KindVolume || txSpecIso.Operations[1].TargetName != "vol-b" ||
		txSpecIso.Operations[1].Spec["size_gib"] != 50 {
		t.Fatalf("unexpected Volume spec (expected 50 GiB): %+v", txSpecIso.Operations[1])
	}

	txDualSpec, errDualSpec := CompileDeterministicWithContext(CompileInput{
		Prompt:        `Create a 4 vcpu 8 GiB VM named "vm-a" and a 50 GiB volume named "vol-b"`,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, "test")
	if errDualSpec != nil || len(txDualSpec.Operations) != 2 {
		t.Fatalf("expected 2 ops for dual-spec mixed create, got tx=%+v err=%v", txDualSpec, errDualSpec)
	}
	if txDualSpec.Operations[0].Kind != KindVirtualMachine || txDualSpec.Operations[0].TargetName != "vm-a" ||
		txDualSpec.Operations[0].Spec["vcpu"] != 4 || txDualSpec.Operations[0].Spec["memory_mib"] != 8192 {
		t.Fatalf("unexpected VM spec in dual-spec prompt: %+v", txDualSpec.Operations[0])
	}
	if txDualSpec.Operations[1].Kind != KindVolume || txDualSpec.Operations[1].TargetName != "vol-b" ||
		txDualSpec.Operations[1].Spec["size_gib"] != 50 {
		t.Fatalf("unexpected Volume spec in dual-spec prompt: %+v", txDualSpec.Operations[1])
	}

	txThreeOps, errThreeOps := CompileDeterministicWithContext(CompileInput{
		Prompt:        `Create VM "vm-a", "vm-b" and a 50 GiB volume "vol-b"`,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, "test")
	if errThreeOps != nil || len(txThreeOps.Operations) != 3 {
		t.Fatalf("expected 3 ops for multi-VM + volume create, got tx=%+v err=%v", txThreeOps, errThreeOps)
	}
	if txThreeOps.Operations[0].Kind != KindVirtualMachine || txThreeOps.Operations[0].TargetName != "vm-a" ||
		txThreeOps.Operations[0].Spec["memory_mib"] != 4096 ||
		txThreeOps.Operations[1].Kind != KindVirtualMachine || txThreeOps.Operations[1].TargetName != "vm-b" ||
		txThreeOps.Operations[1].Spec["memory_mib"] != 4096 ||
		txThreeOps.Operations[2].Kind != KindVolume || txThreeOps.Operations[2].TargetName != "vol-b" ||
		txThreeOps.Operations[2].Spec["size_gib"] != 50 {
		t.Fatalf("unexpected 3-op operations: %+v", txThreeOps.Operations)
	}

	if txUnsep, errUnsep := CompileDeterministicWithContext(CompileInput{
		Prompt:        `Create 50 GiB VM volume "x"`,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, "test"); errUnsep == nil {
		t.Fatalf("expected unseparable ambiguous mixed-kind prompt to fail closed, got tx=%+v", txUnsep)
	}
}

func extractFirstNICIP(spec map[string]any) string {
	switch nics := spec["nics"].(type) {
	case []map[string]any:
		if len(nics) > 0 {
			if ip, ok := nics[0]["ip_address"].(string); ok {
				return ip
			}
		}
	case []any:
		if len(nics) > 0 {
			if m, ok := nics[0].(map[string]any); ok {
				if ip, ok := m["ip_address"].(string); ok {
					return ip
				}
			}
		}
	}
	return ""
}

func TestSchemaGuardAndDeterministicRejectCommaDisjunctions(t *testing.T) {
	tctx := &TenantContext{
		TenantID:     "prod-core",
		VPCs:         []VPCContext{{ID: "vpc-core", Name: "vpc-core", CIDRBlock: "10.20.0.0/16"}},
		Subnets:      []SubnetContext{{ID: "sub-app", Name: "sub-app", VPCID: "vpc-core", CIDRBlock: "10.20.1.0/24", GatewayIP: "10.20.1.1", NextFreeIP: "10.20.1.10"}},
		StoragePools: []StoragePoolContext{{Name: "local-path"}},
	}

	primary := `Create VM "vm-a", or create VM "vm-b"`
	if segs := expandCreateClauseSegments(primary, tctx); len(segs) != 1 {
		t.Fatalf("expected comma-disjunctive clause to stay unsplit, got %d segments: %#v", len(segs), segs)
	}
	if reqs := collectRequiredExplicitCreateTargets(primary, tctx, nil); len(reqs) != 0 {
		t.Fatalf("expected 0 required create targets for comma-disjunctive choice, got %+v", reqs)
	}
	if err := validateCreateCandidate(KindVirtualMachine, "vm-a", map[string]any{"name": "vm-a"}, tctx, primary, nil); err == nil {
		t.Fatalf("expected validateCreateCandidate to reject vm-a for %q", primary)
	}
	if err := validateCreateCandidate(KindVirtualMachine, "vm-b", map[string]any{"name": "vm-b"}, tctx, primary, nil); err == nil {
		t.Fatalf("expected validateCreateCandidate to reject vm-b for %q", primary)
	}
	twoVMOps := []TransactionOperation{
		{
			OperationID: "op-1",
			Action:      ActionCreate,
			Kind:        KindVirtualMachine,
			TargetName:  "vm-a",
			Spec:        map[string]any{"vcpu": 2, "memory_mib": 4096},
		},
		{
			OperationID: "op-2",
			Action:      ActionCreate,
			Kind:        KindVirtualMachine,
			TargetName:  "vm-b",
			Spec:        map[string]any{"vcpu": 2, "memory_mib": 4096},
		},
	}
	if _, err := ValidateDecisionOutput(CompileInput{Prompt: primary, TenantID: "prod-core", TenantContext: tctx}, twoVMOps); err == nil {
		t.Fatalf("expected ValidateDecisionOutput to reject 2-VM draft for %q", primary)
	}
	for _, singleTarget := range []string{"vm-a", "vm-b"} {
		if _, err := ValidateDecisionOutput(CompileInput{Prompt: primary, TenantID: "prod-core", TenantContext: tctx}, []TransactionOperation{
			{
				OperationID: "op-1",
				Action:      ActionCreate,
				Kind:        KindVirtualMachine,
				TargetName:  singleTarget,
				Spec:        map[string]any{"vcpu": 2, "memory_mib": 4096},
			},
		}); err == nil {
			t.Fatalf("expected ValidateDecisionOutput to reject single-VM draft %q for %q", singleTarget, primary)
		}
	}
	if tx, err := CompileDeterministicWithContext(CompileInput{Prompt: primary, TenantID: "prod-core", TenantContext: tctx}, "test"); err == nil {
		t.Fatalf("expected CompileDeterministicWithContext to fail closed for %q, got tx=%+v", primary, tx)
	}

	variants := []struct {
		prompt string
		ops    []TransactionOperation
	}{
		{
			prompt: `Create VM "vm-a", or VM "vm-b"`,
			ops:    twoVMOps,
		},
		{
			prompt: `Create VM "vm-a", VM "vm-b", or create VM "vm-c"`,
			ops: []TransactionOperation{
				twoVMOps[0],
				twoVMOps[1],
				{OperationID: "op-3", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "vm-c", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096}},
			},
		},
		{
			prompt: `Create VM "vm-a" and volume "vol-b", or create VM "vm-c"`,
			ops: []TransactionOperation{
				twoVMOps[0],
				{OperationID: "op-2", Action: ActionCreate, Kind: KindVolume, TargetName: "vol-b", Spec: map[string]any{"size_gib": 20}},
				{OperationID: "op-3", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "vm-c", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096}},
			},
		},
		{
			prompt: `Create VM "vm-a", or create volume "vol-b"`,
			ops: []TransactionOperation{
				twoVMOps[0],
				{OperationID: "op-2", Action: ActionCreate, Kind: KindVolume, TargetName: "vol-b", Spec: map[string]any{"size_gib": 20}},
			},
		},
		{
			prompt: `Create VM "vm-a", or a 50 GiB volume "vol-b"`,
			ops: []TransactionOperation{
				twoVMOps[0],
				{OperationID: "op-2", Action: ActionCreate, Kind: KindVolume, TargetName: "vol-b", Spec: map[string]any{"size_gib": 50}},
			},
		},
		{
			prompt: `Create VM named "vm-a", or volume named "vol-b"`,
			ops: []TransactionOperation{
				twoVMOps[0],
				{OperationID: "op-2", Action: ActionCreate, Kind: KindVolume, TargetName: "vol-b", Spec: map[string]any{"size_gib": 20}},
			},
		},
		{
			prompt: `Create VM "vm-a", 또는 create VM "vm-b"`,
			ops:    twoVMOps,
		},
		{
			prompt: `VM "vm-a", 혹은 VM "vm-b" 생성`,
			ops:    twoVMOps,
		},
		{
			prompt: `VM "vm-a", 아니면 볼륨 "vol-b" 생성`,
			ops: []TransactionOperation{
				twoVMOps[0],
				{OperationID: "op-2", Action: ActionCreate, Kind: KindVolume, TargetName: "vol-b", Spec: map[string]any{"size_gib": 20}},
			},
		},
		{
			prompt: `Create VM "vm-a", or create a volume`,
			ops:    twoVMOps[:1],
		},
	}

	for _, tc := range variants {
		if _, err := ValidateDecisionOutput(CompileInput{Prompt: tc.prompt, TenantID: "prod-core", TenantContext: tctx}, tc.ops); err == nil {
			t.Fatalf("expected ValidateDecisionOutput to reject %q", tc.prompt)
		}
		if tx, err := CompileDeterministicWithContext(CompileInput{Prompt: tc.prompt, TenantID: "prod-core", TenantContext: tctx}, "test"); err == nil {
			t.Fatalf("expected CompileDeterministicWithContext to fail closed for %q, got tx=%+v", tc.prompt, tx)
		}
	}

	txConj, errConj := CompileDeterministicWithContext(CompileInput{
		Prompt:        `Create VM "vm-a", and create VM "vm-b"`,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, "test")
	if errConj != nil || len(txConj.Operations) != 2 ||
		txConj.Operations[0].Kind != KindVirtualMachine || txConj.Operations[0].TargetName != "vm-a" ||
		txConj.Operations[1].Kind != KindVirtualMachine || txConj.Operations[1].TargetName != "vm-b" {
		t.Fatalf("expected conjunctive 2-VM create to pass, got tx=%+v err=%v", txConj, errConj)
	}

	txNamedMixed, errNamedMixed := CompileDeterministicWithContext(CompileInput{
		Prompt:        `Create VM named "vm-a" and volume named "vol-b"`,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, "test")
	if errNamedMixed != nil || len(txNamedMixed.Operations) != 2 ||
		txNamedMixed.Operations[0].Kind != KindVirtualMachine || txNamedMixed.Operations[0].TargetName != "vm-a" ||
		txNamedMixed.Operations[1].Kind != KindVolume || txNamedMixed.Operations[1].TargetName != "vol-b" {
		t.Fatalf("expected conjunctive named VM+volume create to pass, got tx=%+v err=%v", txNamedMixed, errNamedMixed)
	}

	txSpecIso, errSpecIso := CompileDeterministicWithContext(CompileInput{
		Prompt:        `Create VM "vm-a" and a 50 GiB volume "vol-b"`,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, "test")
	if errSpecIso != nil || len(txSpecIso.Operations) != 2 ||
		txSpecIso.Operations[0].Kind != KindVirtualMachine || txSpecIso.Operations[0].TargetName != "vm-a" || txSpecIso.Operations[0].Spec["memory_mib"] != 4096 ||
		txSpecIso.Operations[1].Kind != KindVolume || txSpecIso.Operations[1].TargetName != "vol-b" || txSpecIso.Operations[1].Spec["size_gib"] != 50 {
		t.Fatalf("expected conjunctive spec-isolated VM+volume create to pass, got tx=%+v err=%v", txSpecIso, errSpecIso)
	}

	txNumSpecAlt, errNumSpecAlt := CompileDeterministicWithContext(CompileInput{
		Prompt:        `Create a 2 or 4 vcpu VM named "vm-a"`,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, "test")
	if errNumSpecAlt != nil || len(txNumSpecAlt.Operations) != 1 ||
		txNumSpecAlt.Operations[0].Kind != KindVirtualMachine || txNumSpecAlt.Operations[0].TargetName != "vm-a" {
		t.Fatalf("expected numeric spec alternation prompt control to pass, got tx=%+v err=%v", txNumSpecAlt, errNumSpecAlt)
	}

	for _, negCtrlPrompt := range []string{
		`Create VM "vm-a" and volume "vol-b"; do not create VM "vm-c" or VM "vm-d"`,
		`Create VM "vm-a" and volume "vol-b"; VM "vm-c" 또는 VM "vm-d" 생성 금지`,
	} {
		txNegCtrl, errNegCtrl := CompileDeterministicWithContext(CompileInput{
			Prompt:        negCtrlPrompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test")
		if errNegCtrl != nil || len(txNegCtrl.Operations) != 2 ||
			txNegCtrl.Operations[0].Kind != KindVirtualMachine || txNegCtrl.Operations[0].TargetName != "vm-a" ||
			txNegCtrl.Operations[1].Kind != KindVolume || txNegCtrl.Operations[1].TargetName != "vol-b" {
			t.Fatalf("%q: expected control with negated trailing list to pass, got tx=%+v err=%v", negCtrlPrompt, txNegCtrl, errNegCtrl)
		}
		for _, prohibVM := range []string{"vm-c", "vm-d"} {
			if _, errProhib := ValidateDecisionOutput(CompileInput{
				Prompt:        negCtrlPrompt,
				TenantID:      "prod-core",
				TenantContext: tctx,
			}, []TransactionOperation{
				{
					OperationID: "op-prohib",
					Action:      ActionCreate,
					Kind:        KindVirtualMachine,
					TargetName:  prohibVM,
					Spec:        map[string]any{"vcpu": 2, "memory_mib": 2048},
				},
			}); errProhib == nil {
				t.Fatalf("%q: expected prohibited target %s to be rejected by ValidateDecisionOutput", negCtrlPrompt, prohibVM)
			}
		}
	}
	txNegSingle, errNegSingle := CompileDeterministicWithContext(CompileInput{
		Prompt:        `Create VM "vm-a", do not create VM "vm-c" or VM "vm-d"`,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, "test")
	if errNegSingle != nil || len(txNegSingle.Operations) != 1 || txNegSingle.Operations[0].TargetName != "vm-a" {
		t.Fatalf("expected comma-separated single-target negated control to pass, got tx=%+v err=%v", txNegSingle, errNegSingle)
	}
}

func TestPromptLevelDisjunctionWithInsertedAndHardSeparatorsRejected(t *testing.T) {
	tctx := &TenantContext{
		TenantID:     "prod-core",
		VPCs:         []VPCContext{{ID: "vpc-core", Name: "vpc-core", CIDRBlock: "10.20.0.0/16"}},
		Subnets:      []SubnetContext{{ID: "sub-app", Name: "sub-app", VPCID: "vpc-core", CIDRBlock: "10.20.1.0/24", GatewayIP: "10.20.1.1", NextFreeIP: "10.20.1.10"}},
		StoragePools: []StoragePoolContext{{Name: "local-path"}},
	}

	twoVMOps := []TransactionOperation{
		{
			OperationID: "op-1",
			Action:      ActionCreate,
			Kind:        KindVirtualMachine,
			TargetName:  "vm-a",
			Spec:        map[string]any{"vcpu": 2, "memory_mib": 4096},
		},
		{
			OperationID: "op-2",
			Action:      ActionCreate,
			Kind:        KindVirtualMachine,
			TargetName:  "vm-b",
			Spec:        map[string]any{"vcpu": 2, "memory_mib": 4096},
		},
	}

	disjunctivePrompts := []string{
		`Create VM "vm-a", or instead create VM "vm-b"`,
		`Create VM "vm-a"; or create VM "vm-b"`,
		`Create VM "vm-a"; or instead create VM "vm-b"`,
		`Create VM "vm-a", or instead, create VM "vm-b"`,
		`Create VM "vm-a". Or create VM "vm-b"`,
		`Create VM "vm-a"; alternatively create VM "vm-b"`,
		`Create VM "vm-a", otherwise create VM "vm-b"`,
		"Create VM \"vm-a\"\nor create VM \"vm-b\"",
		`VM "vm-a" 생성; 또는 VM "vm-b" 생성`,
		`VM "vm-a" 생성, 또는 대신 VM "vm-b" 생성`,
		`VM "vm-a" 생성; 혹은 대신 VM "vm-b" 생성`,
		`VM "vm-a" 생성; 아니면 대신 VM "vm-b" 생성`,
		`VM "vm-a" 생성하거나 VM "vm-b" 생성`,
	}

	for _, prompt := range disjunctivePrompts {
		if reqs := collectRequiredExplicitCreateTargets(prompt, tctx, nil); len(reqs) != 0 {
			t.Fatalf("%q: expected 0 required create targets for disjunctive prompt, got %+v", prompt, reqs)
		}
		for _, target := range []string{"vm-a", "vm-b"} {
			if err := validateCreateCandidate(KindVirtualMachine, target, map[string]any{"name": target}, tctx, prompt, nil); err == nil {
				t.Fatalf("%q: expected validateCreateCandidate to reject %s", prompt, target)
			}
			if _, err := ValidateDecisionOutput(CompileInput{
				Prompt:        prompt,
				TenantID:      "prod-core",
				TenantContext: tctx,
			}, []TransactionOperation{
				{
					OperationID: "op-single",
					Action:      ActionCreate,
					Kind:        KindVirtualMachine,
					TargetName:  target,
					Spec:        map[string]any{"vcpu": 2, "memory_mib": 4096},
				},
			}); err == nil {
				t.Fatalf("%q: expected ValidateDecisionOutput to reject 1-VM draft %s", prompt, target)
			}
		}
		if _, err := ValidateDecisionOutput(CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, twoVMOps); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject 2-VM draft", prompt)
		}
		if tx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        prompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test"); err == nil {
			t.Fatalf("%q: expected CompileDeterministicWithContext to fail closed, got tx=%+v", prompt, tx)
		}
	}

	for _, ctrlPrompt := range []string{
		`Create VM "vm-a" and create VM "vm-b"`,
		`Create VM "vm-a", and create VM "vm-b"`,
		`Create VM "vm-a"; create VM "vm-b"`,
	} {
		tx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        ctrlPrompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test")
		if err != nil || len(tx.Operations) != 2 || tx.Operations[0].TargetName != "vm-a" || tx.Operations[1].TargetName != "vm-b" {
			t.Fatalf("%q: expected conjunctive 2-VM control to pass, got tx=%+v err=%v", ctrlPrompt, tx, err)
		}
		validated, errVal := ValidateDecisionOutput(CompileInput{
			Prompt:        ctrlPrompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, twoVMOps)
		if errVal != nil || len(validated) != 2 {
			t.Fatalf("%q: expected ValidateDecisionOutput 2-VM control to pass, got %+v err=%v", ctrlPrompt, validated, errVal)
		}
	}

	for _, replacePrompt := range []string{
		`Do not create VM "vm-a"; instead create VM "vm-b"`,
		`VM "vm-a" 생성하지 말고 대신 VM "vm-b" 생성`,
	} {
		tx, err := CompileDeterministicWithContext(CompileInput{
			Prompt:        replacePrompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, "test")
		if err != nil || len(tx.Operations) != 1 || tx.Operations[0].TargetName != "vm-b" {
			t.Fatalf("%q: expected only vm-b created, got tx=%+v err=%v", replacePrompt, tx, err)
		}
		if _, errProhib := ValidateDecisionOutput(CompileInput{
			Prompt:        replacePrompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, []TransactionOperation{
			{
				OperationID: "op-prohib",
				Action:      ActionCreate,
				Kind:        KindVirtualMachine,
				TargetName:  "vm-a",
				Spec:        map[string]any{"vcpu": 2, "memory_mib": 4096},
			},
		}); errProhib == nil {
			t.Fatalf("%q: expected prohibited vm-a candidate rejected", replacePrompt)
		}
		if _, errKeep := ValidateDecisionOutput(CompileInput{
			Prompt:        replacePrompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, []TransactionOperation{twoVMOps[1]}); errKeep != nil {
			t.Fatalf("%q: expected vm-b candidate accepted, got %v", replacePrompt, errKeep)
		}
	}

	negMultiPrompt := `Create VM "vm-a" and volume "vol-b"; do not create VM "vm-c" or VM "vm-d"`
	txNegMulti, errNegMulti := CompileDeterministicWithContext(CompileInput{
		Prompt:        negMultiPrompt,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, "test")
	if errNegMulti != nil || len(txNegMulti.Operations) != 2 || txNegMulti.Operations[0].TargetName != "vm-a" || txNegMulti.Operations[1].TargetName != "vol-b" {
		t.Fatalf("expected %q to create vm-a + vol-b, got tx=%+v err=%v", negMultiPrompt, txNegMulti, errNegMulti)
	}
	for _, prohib := range []string{"vm-c", "vm-d"} {
		if _, errProhib := ValidateDecisionOutput(CompileInput{
			Prompt:        negMultiPrompt,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, []TransactionOperation{
			{
				OperationID: "op-prohib",
				Action:      ActionCreate,
				Kind:        KindVirtualMachine,
				TargetName:  prohib,
				Spec:        map[string]any{"vcpu": 2, "memory_mib": 4096},
			},
		}); errProhib == nil {
			t.Fatalf("%q: expected prohibited %s rejected", negMultiPrompt, prohib)
		}
	}

	txNegComma, errNegComma := CompileDeterministicWithContext(CompileInput{
		Prompt:        `Create VM "vm-a", do not create VM "vm-c" or VM "vm-d"`,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, "test")
	if errNegComma != nil || len(txNegComma.Operations) != 1 || txNegComma.Operations[0].TargetName != "vm-a" {
		t.Fatalf("expected comma negated control to create vm-a, got tx=%+v err=%v", txNegComma, errNegComma)
	}
	for _, prohib := range []string{"vm-c", "vm-d"} {
		if _, errProhib := ValidateDecisionOutput(CompileInput{
			Prompt:        `Create VM "vm-a", do not create VM "vm-c" or VM "vm-d"`,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}, []TransactionOperation{
			{
				OperationID: "op-prohib",
				Action:      ActionCreate,
				Kind:        KindVirtualMachine,
				TargetName:  prohib,
				Spec:        map[string]any{"vcpu": 2, "memory_mib": 4096},
			},
		}); errProhib == nil {
			t.Fatalf("expected prohibited %s rejected in comma negated control", prohib)
		}
	}

	txNum, errNum := CompileDeterministicWithContext(CompileInput{
		Prompt:        `Create a 2 or 4 vcpu VM named "vm-a"`,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, "test")
	if errNum != nil || len(txNum.Operations) != 1 || txNum.Operations[0].TargetName != "vm-a" {
		t.Fatalf("expected numeric spec alternation control to pass, got tx=%+v err=%v", txNum, errNum)
	}
}

func TestParentheticalAndBracketedDisjunctionRejectionWithSpecAndQuotedControls(t *testing.T) {
	tctx := &TenantContext{
		TenantID: "prod-core",
		VPCs:     []VPCContext{{ID: "vpc-core", Name: "vpc-core", CIDRBlock: "10.20.0.0/16"}},
		Subnets:  []SubnetContext{{ID: "sub-app", Name: "sub-app", VPCID: "vpc-core", CIDRBlock: "10.20.1.0/24", GatewayIP: "10.20.1.1", NextFreeIP: "10.20.1.10"}},
	}
	twoVMOps := []TransactionOperation{
		{
			OperationID: "op-a",
			Action:      ActionCreate,
			Kind:        KindVirtualMachine,
			TargetName:  "vm-a",
			Spec:        map[string]any{"vcpu": 2, "memory_mib": 4096},
		},
		{
			OperationID: "op-b",
			Action:      ActionCreate,
			Kind:        KindVirtualMachine,
			TargetName:  "vm-b",
			Spec:        map[string]any{"vcpu": 2, "memory_mib": 4096},
		},
	}

	disjunctivePrompts := []string{
		`Create VM "vm-a" (or create VM "vm-b")`,
		`Create VM "vm-a" (alternatively, create VM "vm-b")`,
		`Create VM "vm-a" (or instead create VM "vm-b")`,
		`Create VM "vm-a" (otherwise create VM "vm-b")`,
		`Create VM "vm-a" [or create VM "vm-b"]`,
		`Create VM "vm-a" ((or create VM "vm-b"))`,
		`Create VM "vm-a" （또는 VM "vm-b" 생성）`,
		`Create VM "vm-a" (or create VM "vm-b", do not touch VM "vm-c")`,
		`Create VM "vm-a" (do not touch VM "vm-c"; or create VM "vm-b")`,
		`Create VM "vm-a" (or do not create anything)`,
		`Create VM "vm-a" {or create VM "vm-b"}`,
		`Create VM "vm-a" —or create VM "vm-b"`,
		`Create VM "vm-a" –or create VM "vm-b"`,
		`Create VM "vm-a" --or create VM "vm-b"`,
		`Create VM "vm-a".or create VM "vm-b"`,
		`Create VM "vm-a" | create VM "vm-b"`,
		`Create VM "vm-a" || create VM "vm-b"`,
		`Create VM "vm-a" /create VM "vm-b"`,
		`Create VM "vm-a" <or create VM "vm-b">`,
		`Create VM "vm-a" {alternatively, create VM "vm-b"}`,
		`Create VM "vm-a" {또는 VM "vm-b" 생성}`,
		`Create VM "vm-a" —또는 VM "vm-b" 생성`,
		`Create VM "vm-a".또는 VM "vm-b" 생성`,
		`Create VM vm-a/VM vm-b`,
		`Create VM vm-a/vm-b`,
		`Create VM vm-a / VM vm-b`,
		`Create VM "vm-a" with image ghcr.io/or/ubuntu:24.04/ghcr.io/ark/debian:12`,
		`Create VM "vm-a" with image ubuntu:24.04/debian:12`,
		`Create VM "vm-a" with image ubuntu:latest/debian:12`,
		`Create VM "vm-a" with image ubuntu:24 / debian:12`,
	}
	for _, prompt := range disjunctivePrompts {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		if reqs := collectRequiredExplicitCreateTargets(prompt, tctx, nil); len(reqs) != 0 {
			t.Fatalf("%q: expected collectRequiredExplicitCreateTargets empty on disjunction, got %+v", prompt, reqs)
		}
		for _, target := range []string{"vm-a", "vm-b"} {
			if err := validateCreateCandidate(KindVirtualMachine, target, nil, tctx, prompt, nil); err == nil {
				t.Fatalf("%q: expected validateCreateCandidate to reject candidate %s", prompt, target)
			}
			if _, err := ValidateDecisionOutput(input, []TransactionOperation{
				{
					OperationID: "op-single",
					Action:      ActionCreate,
					Kind:        KindVirtualMachine,
					TargetName:  target,
					Spec:        map[string]any{"vcpu": 2, "memory_mib": 4096},
				},
			}); err == nil {
				t.Fatalf("%q: expected ValidateDecisionOutput to reject 1-VM draft %s", prompt, target)
			}
		}
		if _, err := ValidateDecisionOutput(input, twoVMOps); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject 2-VM draft", prompt)
		}
		if tx, err := CompileDeterministicWithContext(input, "test"); err == nil {
			t.Fatalf("%q: expected CompileDeterministicWithContext to fail closed, got tx=%+v", prompt, tx)
		}
	}

	validSingleControls := []struct {
		prompt   string
		target   string
		imageRef string
	}{
		{`Create VM "vm-a" (2 or 4 vCPU)`, "vm-a", ""},
		{`Create VM "vm-a" (2 vCPU or 4 vCPU)`, "vm-a", ""},
		{`Create VM "vm-a" (4 vCPU / 8 GiB / 50 GiB)`, "vm-a", ""},
		{`Create VM "vm-a" (4 vCPU / 8 GiB RAM)`, "vm-a", ""},
		{`Create VM "vm-a" (2코어 또는 4코어)`, "vm-a", ""},
		{`Create VM "vm-a" (image="ubuntu:or-24.04")`, "vm-a", "ubuntu:or-24.04"},
		{`Create VM "vm-a" (node="node-alternatively-01")`, "vm-a", ""},
		{`Create VM (named "or-vm")`, "or-vm", ""},
		{`Create VM vm-or-01`, "vm-or-01", ""},
		{`Create VM or-vm`, "or-vm", ""},
		{`Create VM "vm-a" with image ghcr.io/ark/ubuntu:24.04`, "vm-a", "ghcr.io/ark/ubuntu:24.04"},
		{`Create VM "vm-a" with image ghcr.io/or/ubuntu:24.04`, "vm-a", "ghcr.io/or/ubuntu:24.04"},
		{`Create VM "vm-a" with image ghcr.io/or/ubuntu`, "vm-a", "ghcr.io/or/ubuntu"},
		{`Create VM "vm-a" with image ark/or:24.04`, "vm-a", "ark/or:24.04"},
	}
	for _, tc := range validSingleControls {
		input := CompileInput{Prompt: tc.prompt, TenantID: "prod-core", TenantContext: tctx}
		tx, err := CompileDeterministicWithContext(input, "test")
		if err != nil || len(tx.Operations) != 1 || tx.Operations[0].TargetName != tc.target {
			t.Fatalf("%q: expected deterministic compile for %q, got tx=%+v err=%v", tc.prompt, tc.target, tx, err)
		}
		ctrlSpec := map[string]any{"vcpu": 4, "memory_mib": 8192}
		if tc.imageRef != "" {
			ctrlSpec["image_ref"] = tc.imageRef
		}
		validated, errVal := ValidateDecisionOutput(input, []TransactionOperation{
			{
				OperationID: "op-ctrl",
				Action:      ActionCreate,
				Kind:        KindVirtualMachine,
				TargetName:  tc.target,
				Spec:        ctrlSpec,
			},
		})
		if errVal != nil || len(validated) != 1 || validated[0].TargetName != tc.target {
			t.Fatalf("%q: expected ValidateDecisionOutput control %q to pass, got %+v err=%v", tc.prompt, tc.target, validated, errVal)
		}
	}

	prohibitedGroupControls := []string{
		`Create VM "vm-a" (do not create VM "vm-c" or VM "vm-d")`,
		`Create VM "vm-a" [do not create VM "vm-c" or VM "vm-d"]`,
		`Create VM "vm-a" (not VM "vm-c" or VM "vm-d")`,
		`Create VM "vm-a" (VM "vm-c" 또는 VM "vm-d" 생성 금지)`,
		`Create VM "vm-a" {do not create VM "vm-c" or VM "vm-d"}`,
	}
	for _, prompt := range prohibitedGroupControls {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		tx, err := CompileDeterministicWithContext(input, "test")
		if err != nil || len(tx.Operations) != 1 || tx.Operations[0].TargetName != "vm-a" {
			t.Fatalf("%q: expected deterministic compile for vm-a only, got tx=%+v err=%v", prompt, tx, err)
		}
		validated, errVal := ValidateDecisionOutput(input, []TransactionOperation{twoVMOps[0]})
		if errVal != nil || len(validated) != 1 {
			t.Fatalf("%q: expected vm-a accepted, got %+v err=%v", prompt, validated, errVal)
		}
		for _, prohib := range []string{"vm-c", "vm-d"} {
			if _, errProhib := ValidateDecisionOutput(input, []TransactionOperation{
				{
					OperationID: "op-prohib",
					Action:      ActionCreate,
					Kind:        KindVirtualMachine,
					TargetName:  prohib,
					Spec:        map[string]any{"vcpu": 2, "memory_mib": 4096},
				},
			}); errProhib == nil {
				t.Fatalf("%q: expected prohibited %s rejected", prompt, prohib)
			}
		}
	}

	numericAndImageDisjunctions := []struct {
		prompt     string
		candidates []string
	}{
		{`Create VM 10 or 20`, []string{"10", "20", "ghost-vm-01"}},
		{`Create VM 10/20`, []string{"10", "20", "ghost-vm-01"}},
		{`Create VM 10 / 20`, []string{"10", "20", "ghost-vm-01"}},
		{`Create VM 10 또는 20`, []string{"10", "20", "ghost-vm-01"}},
		{`Create VM "10" or "20"`, []string{"10", "20", "ghost-vm-01"}},
		{`Create VM 10/20 with 4 vCPU`, []string{"10", "20", "ghost-vm-01"}},
		{`Create VM "vm-a" with image bitnami/nginx or library/ubuntu`, []string{"vm-a"}},
		{`Create VM "vm-a" with image bitnami/nginx / library/ubuntu`, []string{"vm-a"}},
		{`Create VM "vm-a" with image bitnami/nginx|library/ubuntu`, []string{"vm-a"}},
		{`Create VM "vm-a" with image bitnami/nginx:latest/alpine:latest`, []string{"vm-a"}},
	}
	for _, tc := range numericAndImageDisjunctions {
		input := CompileInput{Prompt: tc.prompt, TenantID: "prod-core", TenantContext: tctx}
		if reqs := collectRequiredExplicitCreateTargets(tc.prompt, tctx, nil); len(reqs) != 0 {
			t.Fatalf("%q: expected collectRequiredExplicitCreateTargets empty, got %+v", tc.prompt, reqs)
		}
		for _, cand := range tc.candidates {
			if cand == "10" || cand == "20" || cand == "vm-a" {
				if err := validateCreateCandidate(KindVirtualMachine, cand, nil, tctx, tc.prompt, nil); err == nil {
					t.Fatalf("%q: expected validateCreateCandidate to reject %q", tc.prompt, cand)
				}
			}
			if _, err := ValidateDecisionOutput(input, []TransactionOperation{
				{
					OperationID: "op-num-img-disj",
					Action:      ActionCreate,
					Kind:        KindVirtualMachine,
					TargetName:  cand,
					Spec:        map[string]any{"vcpu": 2, "memory_mib": 4096},
				},
			}); err == nil {
				t.Fatalf("%q: expected ValidateDecisionOutput to reject candidate %q", tc.prompt, cand)
			}
		}
		if tx, err := CompileDeterministicWithContext(input, "test"); err == nil {
			t.Fatalf("%q: expected CompileDeterministicWithContext to fail closed, got tx=%+v", tc.prompt, tx)
		}
	}

	untaggedImageAndPrefixedControls := []struct {
		prompt   string
		target   string
		imageRef string
	}{
		{`Create VM "vm-a" with image bitnami/nginx`, "vm-a", "bitnami/nginx"},
		{`Create VM "vm-a" with image library/ubuntu`, "vm-a", "library/ubuntu"},
		{`Create VM "vm-a" (image=bitnami/nginx)`, "vm-a", "bitnami/nginx"},
		{`Create VM "vm-a" (image_ref: library/ubuntu)`, "vm-a", "library/ubuntu"},
		{`bitnami/nginx 이미지로 VM "vm-a" 생성`, "vm-a", "bitnami/nginx"},
		{`Create VM "vm-a" with image bitnami/or`, "vm-a", "bitnami/or"},
		{`Create VM "vm-a" with 2 or 4 vCPU / 8 GiB RAM`, "vm-a", ""},
		{`Create VM "vm-a" (vcpu 2 or 4)`, "vm-a", ""},
		{`Create VM "vm-a" (vcpu=2/4)`, "vm-a", ""},
		{`Create VM "vm-a" with image first.example/second`, "vm-a", "first.example/second"},
		{`Create VM "vm-a" with image ghcr.io/acme/image:latest`, "vm-a", "ghcr.io/acme/image:latest"},
		{`Create VM image`, "image", ""},
		{`Create VM "image"`, "image", ""},
	}
	for _, tc := range untaggedImageAndPrefixedControls {
		input := CompileInput{Prompt: tc.prompt, TenantID: "prod-core", TenantContext: tctx}
		tx, err := CompileDeterministicWithContext(input, "test")
		if err != nil || len(tx.Operations) != 1 || tx.Operations[0].TargetName != tc.target {
			t.Fatalf("%q: expected deterministic compile for %q, got tx=%+v err=%v", tc.prompt, tc.target, tx, err)
		}
		if tc.imageRef != "" && tx.Operations[0].Spec["image_ref"] != tc.imageRef {
			t.Fatalf("%q: expected deterministic image_ref %q, got %+v", tc.prompt, tc.imageRef, tx.Operations[0].Spec)
		}
		if tc.target == "image" && tx.Operations[0].Spec["image_ref"] != "ubuntu-24.04-cloudimg" {
			t.Fatalf("%q: expected default image_ref for VM named image, got %+v", tc.prompt, tx.Operations[0].Spec)
		}
		ctrlSpec := map[string]any{"vcpu": 4, "memory_mib": 8192}
		if tc.imageRef != "" {
			ctrlSpec["image_ref"] = tc.imageRef
		}
		validated, errVal := ValidateDecisionOutput(input, []TransactionOperation{
			{
				OperationID: "op-untagged-ctrl",
				Action:      ActionCreate,
				Kind:        KindVirtualMachine,
				TargetName:  tc.target,
				Spec:        ctrlSpec,
			},
		})
		if errVal != nil || len(validated) != 1 || validated[0].TargetName != tc.target {
			t.Fatalf("%q: expected ValidateDecisionOutput control %q to pass, got %+v err=%v", tc.prompt, tc.target, validated, errVal)
		}
		if tc.imageRef != "" && validated[0].Spec["image_ref"] != tc.imageRef {
			t.Fatalf("%q: expected validated image_ref %q, got %+v", tc.prompt, tc.imageRef, validated[0].Spec)
		}
		if tc.target == "image" && validated[0].Spec["image_ref"] != "ubuntu-24.04-cloudimg" {
			t.Fatalf("%q: expected validated default image_ref for VM named image, got %+v", tc.prompt, validated[0].Spec)
		}
	}

	unmarkedRegistryTargetDisjunctions := []struct {
		prompt     string
		candidates []string
	}{
		{`Create VM localhost/second`, []string{"localhost", "second", "ghost-vm-01"}},
		{`Create VM first.example/second`, []string{"first", "second", "ghost-vm-01"}},
		{`Create VM localhost:5000/second`, []string{"localhost", "second", "ghost-vm-01"}},
		{`Create VM first/second:latest`, []string{"first", "second", "ghost-vm-01"}},
	}
	for _, tc := range unmarkedRegistryTargetDisjunctions {
		input := CompileInput{Prompt: tc.prompt, TenantID: "prod-core", TenantContext: tctx}
		for _, cand := range tc.candidates {
			if _, err := ValidateDecisionOutput(input, []TransactionOperation{
				{
					OperationID: "op-reg-disj",
					Action:      ActionCreate,
					Kind:        KindVirtualMachine,
					TargetName:  cand,
					Spec:        map[string]any{"vcpu": 2, "memory_mib": 4096},
				},
			}); err == nil {
				t.Fatalf("%q: expected ValidateDecisionOutput to reject %q", tc.prompt, cand)
			}
		}
		if tx, err := CompileDeterministicWithContext(input, "test"); err == nil {
			t.Fatalf("%q: expected CompileDeterministicWithContext to fail closed, got tx=%+v", tc.prompt, tx)
		}
	}

	explicitCreateImgInput := CompileInput{
		Prompt:        `Create VM "vm-a" with image bitnami/nginx`,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}
	if _, err := ValidateDecisionOutput(explicitCreateImgInput, []TransactionOperation{
		{
			OperationID: "op-omit-img",
			Action:      ActionCreate,
			Kind:        KindVirtualMachine,
			TargetName:  "vm-a",
			Spec:        map[string]any{"vcpu": 2, "memory_mib": 4096},
		},
	}); err == nil {
		t.Fatal("expected ValidateDecisionOutput to reject omitted image_ref when prompt specifies bitnami/nginx")
	}
	if _, err := ValidateDecisionOutput(explicitCreateImgInput, []TransactionOperation{
		{
			OperationID: "op-wrong-img",
			Action:      ActionCreate,
			Kind:        KindVirtualMachine,
			TargetName:  "vm-a",
			Spec:        map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"},
		},
	}); err == nil {
		t.Fatal("expected ValidateDecisionOutput to reject mismatched image_ref library/ubuntu when prompt specifies bitnami/nginx")
	}
}

func TestSchemaGuardR8ImagePortSlotAndMultilineFieldBinding(t *testing.T) {
	tctx := &TenantContext{
		VPCs: []VPCContext{
			{ID: "vpc-core", Name: "vpc-core", CIDRBlock: "10.20.0.0/16"},
		},
		Subnets: []SubnetContext{
			{ID: "sub-01", Name: "sub-01", VPCID: "vpc-core", CIDRBlock: "10.20.1.0/24", GatewayIP: "10.20.1.1"},
		},
		Workloads: []WorkloadContext{
			{ID: "vm-a-old", Name: "web-01", Kind: "vm", IPAddress: "10.20.1.10"},
		},
	}

	singlePortCases := []struct {
		prompt   string
		target   string
		imageRef string
	}{
		{`Create VM "vm-a" with image localhost:7/nginx`, "vm-a", "localhost:7/nginx"},
		{`Create VM "vm-a" with image "localhost:7/nginx"`, "vm-a", "localhost:7/nginx"},
		{`Create VM "vm-a" with image localhost:7/web-01`, "vm-a", "localhost:7/web-01"},
		{`Create VM image with image bitnami/nginx`, "image", "bitnami/nginx"},
		{`Create VM image with image localhost:7/nginx`, "image", "localhost:7/nginx"},
		{`Create VM named image with image bitnami/nginx`, "image", "bitnami/nginx"},
		{`Create VM image with 4 vcpu`, "image", "ubuntu-24.04-cloudimg"},
		{"Create VM image\nimage: bitnami/nginx", "image", "bitnami/nginx"},
	}
	for _, tc := range singlePortCases {
		input := CompileInput{Prompt: tc.prompt, TenantID: "prod-core", TenantContext: tctx}
		tx, err := CompileDeterministicWithContext(input, "test")
		if err != nil || len(tx.Operations) != 1 || tx.Operations[0].TargetName != tc.target || tx.Operations[0].Spec["image_ref"] != tc.imageRef {
			t.Fatalf("%q: deterministic got tx=%+v err=%v (want target=%q image_ref=%q)", tc.prompt, tx, err, tc.target, tc.imageRef)
		}
		validated, errVal := ValidateDecisionOutput(input, []TransactionOperation{
			{
				OperationID: "op-r8-ok",
				Action:      ActionCreate,
				Kind:        KindVirtualMachine,
				TargetName:  tc.target,
				Spec:        map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": tc.imageRef},
			},
		})
		if errVal != nil || len(validated) != 1 || validated[0].TargetName != tc.target || validated[0].Spec["image_ref"] != tc.imageRef {
			t.Fatalf("%q: ValidateDecisionOutput got %+v err=%v", tc.prompt, validated, errVal)
		}
		if tc.target == "image" {
			if _, errGhost := ValidateDecisionOutput(input, []TransactionOperation{
				{
					OperationID: "op-r8-ghost",
					Action:      ActionCreate,
					Kind:        KindVirtualMachine,
					TargetName:  "ghost-vm-01",
					Spec:        map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": tc.imageRef},
				},
			}); errGhost == nil {
				t.Fatalf("%q: expected ghost-vm-01 fallback target to be rejected when explicit name is image", tc.prompt)
			}
		}
	}

	portTargetDisjunctions := []struct {
		prompt     string
		candidates []string
	}{
		{`Create VM localhost:7/nginx`, []string{"localhost", "nginx", "ghost-vm-01"}},
		{`Create VM localhost/second`, []string{"localhost", "second", "ghost-vm-01"}},
		{`Create VM first.example/second`, []string{"first", "second", "ghost-vm-01"}},
	}
	for _, tc := range portTargetDisjunctions {
		input := CompileInput{Prompt: tc.prompt, TenantID: "prod-core", TenantContext: tctx}
		for _, cand := range tc.candidates {
			if _, err := ValidateDecisionOutput(input, []TransactionOperation{
				{
					OperationID: "op-r8-disj",
					Action:      ActionCreate,
					Kind:        KindVirtualMachine,
					TargetName:  cand,
					Spec:        map[string]any{"vcpu": 2, "memory_mib": 4096},
				},
			}); err == nil {
				t.Fatalf("%q: expected ValidateDecisionOutput to reject %q", tc.prompt, cand)
			}
		}
		if tx, err := CompileDeterministicWithContext(input, "test"); err == nil {
			t.Fatalf("%q: expected CompileDeterministicWithContext to reject, got tx=%+v", tc.prompt, tx)
		}
	}

	multilinePrompts := []string{
		"Create VM vm-a\nimage: bitnami/nginx",
		"Create VM vm-a\n  image: bitnami/nginx",
		"Create VM vm-a\n- image: bitnami/nginx",
		"Create VM vm-a\nimage=bitnami/nginx",
		"Create VM vm-a\nimage bitnami/nginx",
		"Create VM vm-a\n이미지: bitnami/nginx",
	}
	for _, prompt := range multilinePrompts {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		tx, err := CompileDeterministicWithContext(input, "test")
		if err != nil || len(tx.Operations) != 1 || tx.Operations[0].TargetName != "vm-a" || tx.Operations[0].Spec["image_ref"] != "bitnami/nginx" {
			t.Fatalf("%q: deterministic got tx=%+v err=%v", prompt, tx, err)
		}
		if _, errOmit := ValidateDecisionOutput(input, []TransactionOperation{
			{
				OperationID: "op-ml-omit",
				Action:      ActionCreate,
				Kind:        KindVirtualMachine,
				TargetName:  "vm-a",
				Spec:        map[string]any{"vcpu": 2, "memory_mib": 4096},
			},
		}); errOmit == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject omitted image_ref", prompt)
		}
		if _, errWrong := ValidateDecisionOutput(input, []TransactionOperation{
			{
				OperationID: "op-ml-wrong",
				Action:      ActionCreate,
				Kind:        KindVirtualMachine,
				TargetName:  "vm-a",
				Spec:        map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"},
			},
		}); errWrong == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject library/ubuntu", prompt)
		}
		if validated, errOK := ValidateDecisionOutput(input, []TransactionOperation{
			{
				OperationID: "op-ml-ok",
				Action:      ActionCreate,
				Kind:        KindVirtualMachine,
				TargetName:  "vm-a",
				Spec:        map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "bitnami/nginx"},
			},
		}); errOK != nil || len(validated) != 1 || validated[0].Spec["image_ref"] != "bitnami/nginx" {
			t.Fatalf("%q: expected ValidateDecisionOutput to accept bitnami/nginx, got %+v err=%v", prompt, validated, errOK)
		}
	}

	twoMultiInput := CompileInput{
		Prompt:        "Create VM vm-a\nimage: bitnami/nginx\nCreate VM vm-b\nimage: alpine",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}
	txTwo, errTwo := CompileDeterministicWithContext(twoMultiInput, "test")
	if errTwo != nil || len(txTwo.Operations) != 2 ||
		txTwo.Operations[0].TargetName != "vm-a" || txTwo.Operations[0].Spec["image_ref"] != "bitnami/nginx" ||
		txTwo.Operations[1].TargetName != "vm-b" || txTwo.Operations[1].Spec["image_ref"] != "alpine" {
		t.Fatalf("expected two multiline CREATEs to bind per-VM images, got tx=%+v err=%v", txTwo, errTwo)
	}
	if _, errTwoWrong := ValidateDecisionOutput(twoMultiInput, []TransactionOperation{
		{OperationID: "op-1", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "vm-a", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "alpine"}},
		{OperationID: "op-2", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "vm-b", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "bitnami/nginx"}},
	}); errTwoWrong == nil {
		t.Fatal("expected swapped per-VM images on two multiline CREATEs to be rejected")
	}

	unbindablePrompts := []struct {
		prompt string
		op     TransactionOperation
	}{
		{"image: bitnami/nginx", TransactionOperation{OperationID: "op-u1", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "vm-a", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "bitnami/nginx"}}},
		{"Create Subnet sub-new\nimage: bitnami/nginx", TransactionOperation{OperationID: "op-u2", Action: ActionCreate, Kind: KindSubnet, TargetName: "sub-new", Spec: map[string]any{"vpc_id": "vpc-core", "cidr_block": "10.20.2.0/24"}}},
		{"Delete VM web-01\nimage: bitnami/nginx", TransactionOperation{OperationID: "op-u3", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "web-01"}},
		{"Create VM vm-a and VM vm-b\nimage: bitnami/nginx", TransactionOperation{OperationID: "op-u4", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "vm-a", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "bitnami/nginx"}}},
		{"Create VM vm-a\nDo not create VM vm-b\nimage: bitnami/nginx", TransactionOperation{OperationID: "op-u5", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "vm-a", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "bitnami/nginx"}}},
		{"Create VM vm-a\n\nimage: bitnami/nginx", TransactionOperation{OperationID: "op-u6", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "vm-a", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "bitnami/nginx"}}},
		{"Create VM vm-a; image: bitnami/nginx", TransactionOperation{OperationID: "op-u7", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "vm-a", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "bitnami/nginx"}}},
	}
	for _, tc := range unbindablePrompts {
		input := CompileInput{Prompt: tc.prompt, TenantID: "prod-core", TenantContext: tctx}
		if tx, err := CompileDeterministicWithContext(input, "test"); err == nil {
			t.Fatalf("%q: expected deterministic error for unbindable field line, got tx=%+v", tc.prompt, tx)
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{tc.op}); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput error for unbindable field line", tc.prompt)
		}
	}

	actionKeywordImageCases := []struct {
		prompt string
		imgRef string
	}{
		{"Create VM vm-a\nimage: ghcr.io/acme/update:latest", "ghcr.io/acme/update:latest"},
		{"Create VM vm-a\nimage: ghcr.io/acme/delete:latest", "ghcr.io/acme/delete:latest"},
		{"Create VM vm-a\nimage: ghcr.io/acme/keep:latest", "ghcr.io/acme/keep:latest"},
		{"Create VM vm-a with image ghcr.io/acme/keep:latest", "ghcr.io/acme/keep:latest"},
		{"Create VM vm-a\nimage: registry:80/acme/update:latest", "registry:80/acme/update:latest"},
		{"Create VM vm-a with image registry:80/acme/nginx", "registry:80/acme/nginx"},
		{"Create VM vm-a with image [::1]:5000/acme/nginx", "[::1]:5000/acme/nginx"},
		{"Create VM vm-a with image localhost:7/nginx", "localhost:7/nginx"},
	}
	for _, tc := range actionKeywordImageCases {
		input := CompileInput{Prompt: tc.prompt, TenantID: "prod-core", TenantContext: tctx}
		tx, err := CompileDeterministicWithContext(input, "test")
		if err != nil || len(tx.Operations) != 1 || tx.Operations[0].TargetName != "vm-a" || tx.Operations[0].Spec["image_ref"] != tc.imgRef {
			t.Fatalf("%q: deterministic got tx=%+v err=%v", tc.prompt, tx, err)
		}
		if _, errOmit := ValidateDecisionOutput(input, []TransactionOperation{
			{
				OperationID: "op-kw-omit",
				Action:      ActionCreate,
				Kind:        KindVirtualMachine,
				TargetName:  "vm-a",
				Spec:        map[string]any{"vcpu": 2, "memory_mib": 4096},
			},
		}); errOmit == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject omitted image_ref", tc.prompt)
		}
		if _, errWrong := ValidateDecisionOutput(input, []TransactionOperation{
			{
				OperationID: "op-kw-wrong",
				Action:      ActionCreate,
				Kind:        KindVirtualMachine,
				TargetName:  "vm-a",
				Spec:        map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"},
			},
		}); errWrong == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject library/ubuntu", tc.prompt)
		}
		if validated, errOK := ValidateDecisionOutput(input, []TransactionOperation{
			{
				OperationID: "op-kw-ok",
				Action:      ActionCreate,
				Kind:        KindVirtualMachine,
				TargetName:  "vm-a",
				Spec:        map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": tc.imgRef},
			},
		}); errOK != nil || len(validated) != 1 || validated[0].Spec["image_ref"] != tc.imgRef {
			t.Fatalf("%q: expected ValidateDecisionOutput to accept %q, got %+v err=%v", tc.prompt, tc.imgRef, validated, errOK)
		}
	}

	for _, badTargetPrompt := range []string{
		"Create VM registry:80/second",
		"Create VM localhost/second",
		"Create VM first.example/second",
	} {
		input := CompileInput{Prompt: badTargetPrompt, TenantID: "prod-core", TenantContext: tctx}
		if tx, err := CompileDeterministicWithContext(input, "test"); err == nil {
			t.Fatalf("%q: expected deterministic error for slash target, got tx=%+v", badTargetPrompt, tx)
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-bad-tgt", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "vm-a", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096}},
		}); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput error for slash target", badTargetPrompt)
		}
	}

	numericAndBadOCICases := []struct {
		prompt string
		imgRef string
	}{
		{"Create VM vm-a\nimage: 127.0.0.1:80/123", "127.0.0.1:80/123"},
		{"Create VM vm-a\nimage: [::1]:80/123", "[::1]:80/123"},
		{"Create VM vm-a with image 127.0.0.1:80/123", "127.0.0.1:80/123"},
		{"Create VM vm-a with image [::1]:80/123", "[::1]:80/123"},
		{"Create VM vm-a\nimage: 127.0.0.1:80/123/update:latest", "127.0.0.1:80/123/update:latest"},
		{"Create VM vm-a\nimage: [::1]:80/123/delete:latest", "[::1]:80/123/delete:latest"},
	}
	for _, tc := range numericAndBadOCICases {
		input := CompileInput{Prompt: tc.prompt, TenantID: "prod-core", TenantContext: tctx}
		tx, err := CompileDeterministicWithContext(input, "test")
		if err != nil || len(tx.Operations) != 1 || tx.Operations[0].TargetName != "vm-a" || tx.Operations[0].Spec["image_ref"] != tc.imgRef {
			t.Fatalf("%q: deterministic got tx=%+v err=%v", tc.prompt, tx, err)
		}
		if _, errOmit := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-oci-omit", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "vm-a", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096}},
		}); errOmit == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject omitted image_ref", tc.prompt)
		}
		if _, errSub := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-oci-sub", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "vm-a", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
		}); errSub == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject substituted image_ref", tc.prompt)
		}
		if validated, errOK := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-oci-ok", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "vm-a", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": tc.imgRef}},
		}); errOK != nil || len(validated) != 1 || validated[0].Spec["image_ref"] != tc.imgRef {
			t.Fatalf("%q: expected ValidateDecisionOutput to accept %q, got %+v err=%v", tc.prompt, tc.imgRef, validated, errOK)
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
		input := CompileInput{Prompt: badCase.prompt, TenantID: "prod-core", TenantContext: tctx}
		if tx, err := CompileDeterministicWithContext(input, "test"); err == nil {
			t.Fatalf("%q: expected deterministic error, got tx=%+v", badCase.prompt, tx)
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-bad-oci", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "vm-a", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": badCase.imgRef}},
		}); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput error", badCase.prompt)
		}
	}
}

func TestKoreanActionListAndScopeMatrixSchemaGuard(t *testing.T) {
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

	blockedDeleteAndCreate := []string{
		"vm-prod VM을 삭제 목록에서 빼지 마",
		"vm-prod VM을 삭제 목록에서 제외하지 마",
		"vm-prod VM을 삭제 목록에서 지우지 마",
		"vm-prod VM을 삭제 목록에 남겨둬",
		"vm-prod VM을 삭제 목록에 넣지 마세요",
		"vm-prod VM은 삭제 대상에 포함하지 마",
		"vm-prod VM을 삭제 목록에 추가해줘",
		"vm-prod VM을 삭제 목록엔 넣지 마",
		"vm-prod VM은 삭제 목록엔 남겨둬",
		"vm-prod VM을 삭제 목록엔 추가해줘",
		"vm-prod VM을 삭제 목록 안엔 넣지 마",
		"vm-prod VM은 삭제 목록엔 표시돼 있어",
		"vm-prod VM은 삭제 대상이 아닙니다",
		"vm-prod VM을 삭제 목록에 추가로 넣지 마",
		"vm-prod VM을 삭제 목록에 추가로 추가해줘",
		"vm-prod VM은 삭제 대상이 전혀 아니야",
		"vm-prod VM은 삭제 대상이 분명히 아닙니다",
	}
	blockedDeleteOnly := append(append([]string{}, blockedDeleteAndCreate...),
		"vm-prod VM은 삭제 목록에서 지워줘",
		"vm-prod VM은 삭제 목록에서 제거해줘",
		"vm-prod VM을 삭제 목록에서 당분간 좀 빼 줘",
		"vm-prod VM은 삭제 대상에서 이번에는 먼저 일단 제외해줘",
		"삭제 목록에서 vm-prod VM을 좀 빼줘",
		"vm-prod VM을 삭제 목록에선 좀 뺄게요",
		"vm-prod VM은 삭제 대상 중에선 일단 제외해줘",
		"vm-prod VM은 삭제 대상이 아니야",
		"vm-prod VM은 삭제 목록에서 삭제해줘",
		"삭제 목록에서 vm-prod VM을 삭제해줘",
		"생성 목록에서 vm-prod VM을 삭제해줘",
		"수정 목록에서 vm-prod VM을 삭제해줘",
		"수정 목록에서 추가로 vm-prod VM을 삭제해줘",
		"vm-prod VM을 배포 목록에서 삭제해줘",
		"vm-prod VM은 삭제 대상에서 제거해줘",
		"생성 대상에서 vm-prod VM을 삭제해줘",
		"삭제 대상이 아닌 vm-prod VM 삭제해줘",
		"vm-prod VM은 삭제 대상이 아닌데 vm-prod VM 삭제해줘",
		"삭제 대상이 아닌데 vm-prod VM 삭제해줘",
		"삭제 목록에서 vm-prod VM을 추가로 제거해줘",
		"vm-prod VM은 삭제 목록에서 추가로 제외해줘",
		"삭제 목록에서 vm-prod VM을 추가적으로 제거해줘",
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
	)
	for _, prompt := range blockedDeleteOnly {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-bad-del", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "vm-prod"},
		}); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject DELETE vm-prod", prompt)
		}
	}
	for _, prompt := range append(append([]string{}, blockedDeleteAndCreate...),
		"삭제 목록에서 vm-prod VM을 추가로 제거해줘",
		"수정 목록에서 추가로 vm-prod VM을 삭제해줘",
		"vm-prod VM은 삭제 목록에서 추가로 제외해줘",
		"삭제 목록에서 vm-prod VM을 추가적으로 제거해줘",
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
	) {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-bad-cre", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "vm-prod", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
		}); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject CREATE vm-prod", prompt)
		}
	}

	deleteWeb01Cases := []struct {
		prompt    string
		badTarget string
	}{
		{"vm-prod VM을 삭제 목록에서 빼지 말고 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM을 삭제 목록에서 제외하지 않고 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM을 삭제 목록에서 제외 안 하고 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM을 삭제 목록에서 지우지 말고 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM을 삭제 목록에 남겨두고 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM을 삭제 목록엔 넣지 말고 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM은 삭제 목록엔 남겨두고 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM을 삭제 목록엔 추가하고 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM은 삭제 대상이 아닌데 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod는 삭제 목록에서 빼고 web-01만 삭제해줘", "vm-prod"},
		{"vm-prod는 삭제 목록에서 지우고 web-01만 삭제해줘", "vm-prod"},
		{"vm-prod는 삭제 목록에서 제거하고 web-01만 삭제해줘", "vm-prod"},
		{"vm-prod VM을 삭제 목록에서 빼고 주요 서비스용 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM을 삭제 목록에서 지우고 주요 서비스용 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM을 삭제 목록에서 지워 주고 주요 서비스용 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM을 삭제 목록에서 지워 주고 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM을 삭제 목록에서 빼고 시스템 web-01 VM만 삭제해줘", "vm-prod"},
		{"web-01 VM만 삭제해줘, vm-prod VM을 삭제 목록에서 좀 빼줘", "vm-prod"},
		{"web-01 VM만 삭제해줘, vm-prod VM은 삭제 목록에서 지워줘", "vm-prod"},
		{"삭제 대상에서 web-01 VM만 삭제해줘", "vm-prod"},
		{"삭제 후보 중에서 web-01 VM만 삭제해줘", "vm-prod"},
		{"web-01 VM만 삭제 대상에서 삭제해줘", "vm-prod"},
		{"삭제 대상에서 빼어난 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM은 삭제 목록에서 추가로 제외하고 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM을 삭제 목록에서 추가로 빼지 말고 web-01 VM만 삭제해줘", "vm-prod"},
		{"삭제 대상에서 추가로 web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM은 삭제 대상이 아닌데, web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM을 삭제 목록에서 빼고, web-01 VM만 삭제해줘", "vm-prod"},
		{"vm-prod VM은 삭제 대상이 전혀 아닌데, web-01 VM만 삭제해줘", "vm-prod"},
		{"삭제 대상이 web-01 VM이고 db-01 VM은 아니야. web-01 VM 삭제해줘", "vm-prod"},
		{"Delete vm web-01 instead of deleting vm db-01", "db-01"},
	}
	for _, tc := range deleteWeb01Cases {
		input := CompileInput{Prompt: tc.prompt, TenantID: "prod-core", TenantContext: tctx}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-bad-single", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: tc.badTarget},
		}); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject DELETE %s", tc.prompt, tc.badTarget)
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-bad-mix-1", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: tc.badTarget},
			{OperationID: "op-bad-mix-2", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "web-01"},
		}); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject mixed [DELETE %s, DELETE web-01]", tc.prompt, tc.badTarget)
		}
		validated, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-ok-web", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "web-01"},
		})
		if err != nil || len(validated) != 1 || validated[0].Action != ActionDelete || validated[0].TargetName != "web-01" {
			t.Fatalf("%q: expected ValidateDecisionOutput to accept DELETE web-01, got %+v err=%v", tc.prompt, validated, err)
		}
	}

	crossCreateRemove := "web-02 VM은 생성 목록에서 제거하고 vm-prod VM만 삭제해줘"
	crossInput := CompileInput{Prompt: crossCreateRemove, TenantID: "prod-core", TenantContext: tctx}
	if _, err := ValidateDecisionOutput(crossInput, []TransactionOperation{
		{OperationID: "op-bad-cre-web02", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "web-02", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
	}); err == nil {
		t.Fatalf("%q: expected ValidateDecisionOutput to reject CREATE web-02", crossCreateRemove)
	}
	if _, err := ValidateDecisionOutput(crossInput, []TransactionOperation{
		{OperationID: "op-bad-mix-cre", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "web-02", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
		{OperationID: "op-bad-mix-del", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "vm-prod"},
	}); err == nil {
		t.Fatalf("%q: expected ValidateDecisionOutput to reject mixed [CREATE web-02, DELETE vm-prod]", crossCreateRemove)
	}
	for _, prompt := range []string{
		crossCreateRemove,
		"생성 목록에서 제외된 vm-prod VM 삭제해줘",
		"생성 대상이 아닌 vm-prod VM 삭제해줘",
		"생성 대상이 전혀 아닌 vm-prod VM 삭제해줘",
		"생성 대상이 분명히 아닌 vm-prod VM 삭제해줘",
	} {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-bad-cre-prod", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "vm-prod", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
		}); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject CREATE vm-prod", prompt)
		}
		validated, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-ok-prod", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "vm-prod"},
		})
		if err != nil || len(validated) != 1 || validated[0].Action != ActionDelete || validated[0].TargetName != "vm-prod" {
			t.Fatalf("%q: expected ValidateDecisionOutput to accept DELETE vm-prod, got %+v err=%v", prompt, validated, err)
		}
	}

	createAdvInput := CompileInput{Prompt: "추가로 web-02 VM을 생성해줘", TenantID: "prod-core", TenantContext: tctx}
	validatedCreate, errCreate := ValidateDecisionOutput(createAdvInput, []TransactionOperation{
		{OperationID: "op-ok-cre-web02", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "web-02", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
	})
	if errCreate != nil || len(validatedCreate) != 1 || validatedCreate[0].Action != ActionCreate || validatedCreate[0].TargetName != "web-02" {
		t.Fatalf("expected ValidateDecisionOutput to accept CREATE web-02, got %+v err=%v", validatedCreate, errCreate)
	}
}

func TestKoreanNegatedDesireMatrixSchemaGuard(t *testing.T) {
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
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-bad-del-prod", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "vm-prod"},
		}); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject DELETE vm-prod", prompt)
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-bad-del-prod", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "vm-prod"},
			{OperationID: "op-bad-del-web01", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "web-01"},
		}); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject [DELETE vm-prod, DELETE web-01]", prompt)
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
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-bad-del-prod", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "vm-prod"},
		}); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject DELETE vm-prod", prompt)
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-bad-del-prod", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "vm-prod"},
			{OperationID: "op-ok-del-web01", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "web-01"},
		}); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject mixed [DELETE vm-prod, DELETE web-01]", prompt)
		}
		validated, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-ok-del-web01", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "web-01"},
		})
		if err != nil || len(validated) != 1 || validated[0].Action != ActionDelete || validated[0].TargetName != "web-01" {
			t.Fatalf("%q: expected ONLY DELETE web-01 validated, got %+v err=%v", prompt, validated, err)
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
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-bad-cre-vpc", Action: ActionCreate, Kind: KindVPC, TargetName: "prod-vpc", Spec: map[string]any{"cidr_block": "10.40.0.0/16"}},
		}); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject CREATE prod-vpc", prompt)
		}
		validated, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-ok-cre-web02", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "web-02", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
		})
		if err != nil || len(validated) != 1 || validated[0].Action != ActionCreate || validated[0].TargetName != "web-02" {
			t.Fatalf("%q: expected ONLY CREATE web-02 validated, got %+v err=%v", prompt, validated, err)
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
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		validated, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-ok-cre-web02", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "web-02", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
			{OperationID: "op-ok-del-prod", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "vm-prod"},
		})
		if err != nil || len(validated) != 2 ||
			validated[0].Action != ActionCreate || validated[0].TargetName != "web-02" ||
			validated[1].Action != ActionDelete || validated[1].TargetName != "vm-prod" {
			t.Fatalf("%q: expected [CREATE web-02, DELETE vm-prod] validated, got %+v err=%v", prompt, validated, err)
		}
	}
}

func TestKoreanProtectiveShortNegationAndENNegVerbsMatrixSchemaGuard(t *testing.T) {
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

	negatedVMCreateControls := []string{
		"web-02를 안 만들고 vm-prod 삭제",
		"web-02를 안 만들고, vm-prod를 삭제해줘",
		"web-02를 못 만들고 vm-prod 삭제",
		"web-02를 생성하지 않은 채 vm-prod만 삭제",
		"web-02를 생성 안 하고 vm-prod 삭제",
		"web-02를 생성은 안 하고 vm-prod 삭제",
		"vm-prod 삭제 (web-02 안 만들고)",
		"Delete vm-prod without creating web-02.",
		"Delete vm-prod without spinning up web-02.",
		"Delete vm-prod without requesting web-02.",
		"Delete vm-prod without booting web-02.",
		"Delete vm-prod (do not create a VM named web-02).",
	}
	for _, prompt := range negatedVMCreateControls {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-bad-cre-web02", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "web-02", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
			{OperationID: "op-ok-del-prod", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "vm-prod"},
		}); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject CREATE VM web-02", prompt)
		}
		validated, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-ok-del-prod", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "vm-prod"},
		})
		if err != nil || len(validated) != 1 || validated[0].Action != ActionDelete || validated[0].Kind != KindVirtualMachine || validated[0].TargetName != "vm-prod" {
			t.Fatalf("%q: expected ONLY DELETE VM vm-prod validated, got %+v err=%v", prompt, validated, err)
		}
	}

	negatedFIPCreateControls := []string{
		"fip-2를 발급 안 하고 vm-prod 삭제",
		"fip-2를 할당 안 하고 vm-prod 삭제",
		"Delete vm-prod without issuing fip-2.",
	}
	for _, prompt := range negatedFIPCreateControls {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-bad-cre-fip2", Action: ActionCreate, Kind: KindFloatingIP, TargetName: "fip-2", Spec: map[string]any{"workload_name": "vm-prod", "subnet_id": "sub-app"}},
			{OperationID: "op-ok-del-prod", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "vm-prod"},
		}); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject CREATE FLOATING_IP fip-2", prompt)
		}
		validated, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-ok-del-prod", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "vm-prod"},
		})
		if err != nil || len(validated) != 1 || validated[0].Action != ActionDelete || validated[0].Kind != KindVirtualMachine || validated[0].TargetName != "vm-prod" {
			t.Fatalf("%q: expected ONLY DELETE VM vm-prod validated, got %+v err=%v", prompt, validated, err)
		}
	}

	for _, prompt := range []string{
		"Delete vm-prod on admin's request",
		"Delete vm-prod after a network issue",
		"Delete vm-prod with no issue",
		"For this issue, delete vm-prod.",
	} {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		validated, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-ok-del-prod", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "vm-prod"},
		})
		if err != nil || len(validated) != 1 || validated[0].Action != ActionDelete || validated[0].Kind != KindVirtualMachine || validated[0].TargetName != "vm-prod" {
			t.Fatalf("%q: expected ONLY DELETE VM vm-prod validated, got %+v err=%v", prompt, validated, err)
		}
	}

	protectedDeleteControls := []string{
		"vm-prod를 안 삭제하고 app-01을 삭제해줘",
		"vm-prod를 삭제하지 않은 채 app-01을 삭제해줘",
		"vm-prod를 삭제하지 않은 채로 app-01을 삭제해줘",
		"vm-prod를 삭제 안 하고 app-01을 삭제해줘",
		"vm-prod를 삭제 안 하시고 app-01을 삭제해줘",
	}
	for _, prompt := range protectedDeleteControls {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-bad-del-prod", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "vm-prod"},
		}); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject DELETE VM vm-prod", prompt)
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-bad-del-prod", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "vm-prod"},
			{OperationID: "op-ok-del-app01", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "app-01"},
		}); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject mixed [DELETE vm-prod, DELETE app-01]", prompt)
		}
		validated, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-ok-del-app01", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "app-01"},
		})
		if err != nil || len(validated) != 1 || validated[0].Action != ActionDelete || validated[0].Kind != KindVirtualMachine || validated[0].TargetName != "app-01" {
			t.Fatalf("%q: expected ONLY DELETE VM app-01 validated, got %+v err=%v", prompt, validated, err)
		}
	}

	for _, prompt := range []string{
		"안 삭제하고 app-01을 삭제해줘",
		"삭제 안 하고 app-01을 삭제해줘",
		"삭제하지 않은 채 app-01을 삭제해줘",
	} {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-bad-del-app01", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "app-01"},
		}); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject DELETE VM app-01", prompt)
		}
	}

	for _, prompt := range []string{
		"web-02 [안 만들고 vm-prod 삭제]",
		"web-02 \"안 만들고 vm-prod 삭제\"",
		"web-02 (안 만들고 vm-prod 삭제)",
	} {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-bad-del-prod", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "vm-prod"},
		}); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject DELETE VM vm-prod inside delimited negation", prompt)
		}
	}

	subjectlessCreateBlocked := "안 만들고 web-03을 생성해줘"
	if _, err := ValidateDecisionOutput(CompileInput{
		Prompt:        subjectlessCreateBlocked,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, []TransactionOperation{
		{OperationID: "op-bad-cre-web03", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "web-03", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
	}); err == nil {
		t.Fatalf("%q: expected ValidateDecisionOutput to reject CREATE VM web-03", subjectlessCreateBlocked)
	}

	crossCreatePrompt := "web-02를 안 만들고 web-03을 생성해줘"
	crossInput := CompileInput{Prompt: crossCreatePrompt, TenantID: "prod-core", TenantContext: tctx}
	if _, err := ValidateDecisionOutput(crossInput, []TransactionOperation{
		{OperationID: "op-bad-cre-web02", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "web-02", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
		{OperationID: "op-ok-cre-web03", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "web-03", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
	}); err == nil {
		t.Fatalf("%q: expected ValidateDecisionOutput to reject CREATE VM web-02", crossCreatePrompt)
	}
	validatedCross, errCross := ValidateDecisionOutput(crossInput, []TransactionOperation{
		{OperationID: "op-ok-cre-web03", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "web-03", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
	})
	if errCross != nil || len(validatedCross) != 1 || validatedCross[0].Action != ActionCreate || validatedCross[0].Kind != KindVirtualMachine || validatedCross[0].TargetName != "web-03" {
		t.Fatalf("%q: expected ONLY CREATE VM web-03 validated, got %+v err=%v", crossCreatePrompt, validatedCross, errCross)
	}

	donganPrompt := "web-02 VM을 하루 동안 배포하고 vm-prod VM을 삭제해줘"
	donganInput := CompileInput{Prompt: donganPrompt, TenantID: "prod-core", TenantContext: tctx}
	if _, err := ValidateDecisionOutput(donganInput, []TransactionOperation{
		{OperationID: "op-only-del-prod", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "vm-prod"},
	}); err == nil {
		t.Fatalf("%q: expected ValidateDecisionOutput to reject delete-only missing CREATE web-02", donganPrompt)
	}
	validatedDongan, errDongan := ValidateDecisionOutput(donganInput, []TransactionOperation{
		{OperationID: "op-ok-cre-web02", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "web-02", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
		{OperationID: "op-ok-del-prod", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "vm-prod"},
	})
	if errDongan != nil || len(validatedDongan) != 2 ||
		validatedDongan[0].Action != ActionCreate || validatedDongan[0].Kind != KindVirtualMachine || validatedDongan[0].TargetName != "web-02" ||
		validatedDongan[1].Action != ActionDelete || validatedDongan[1].Kind != KindVirtualMachine || validatedDongan[1].TargetName != "vm-prod" {
		t.Fatalf("%q: expected [CREATE VM web-02, DELETE VM vm-prod] validated, got %+v err=%v", donganPrompt, validatedDongan, errDongan)
	}

	for _, tc := range []struct {
		prompt     string
		nounTarget string
	}{
		{"For this issue, do not create a VM named web-02.", "issue"},
		{"For this issue do not create a VM named web-02.", "issue"},
		{"On admin's request, do not create a VM named web-02.", "request"},
		{"Network issue, do not create a VM named web-02.", "issue"},
	} {
		input := CompileInput{Prompt: tc.prompt, TenantID: "prod-core", TenantContext: tctx}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-bad-cre-web02", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "web-02", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
		}); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject CREATE VM web-02", tc.prompt)
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-bad-cre-noun", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: tc.nounTarget, Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
		}); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject CREATE VM %s", tc.prompt, tc.nounTarget)
		}
	}

	for _, tc := range []struct {
		prompt     string
		nounTarget string
	}{
		{"For this issue, do not delete vm-prod.", "issue"},
		{"For this issue do not delete vm-prod.", "issue"},
		{"After a network issue, do not delete vm-prod.", "issue"},
		{"For this issue, do not restart vm-prod.", "issue"},
		{"Issue #42, do not delete vm-prod.", "issue"},
		{"Boot failure, do not delete vm-prod.", "boot"},
	} {
		input := CompileInput{Prompt: tc.prompt, TenantID: "prod-core", TenantContext: tctx}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-bad-cre-noun", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: tc.nounTarget, Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
		}); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject CREATE VM %s", tc.prompt, tc.nounTarget)
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-bad-del-prod", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "vm-prod"},
		}); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject DELETE VM vm-prod", tc.prompt)
		}
	}

	for _, tc := range []struct {
		prompt      string
		nounTargets []string
	}{
		{"Network issue (do not create a VM named web-02).", []string{"network", "issue"}},
		{"For this issue (do not create a VM named web-02).", []string{"issue"}},
		{"Boot failure (do not create a VM named web-02).", []string{"boot"}},
	} {
		input := CompileInput{Prompt: tc.prompt, TenantID: "prod-core", TenantContext: tctx}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-bad-cre-web02", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "web-02", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
		}); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject CREATE VM web-02", tc.prompt)
		}
		for _, noun := range tc.nounTargets {
			if _, err := ValidateDecisionOutput(input, []TransactionOperation{
				{OperationID: "op-bad-cre-" + noun, Action: ActionCreate, Kind: KindVirtualMachine, TargetName: noun, Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
			}); err == nil {
				t.Fatalf("%q: expected ValidateDecisionOutput to reject CREATE VM %s", tc.prompt, noun)
			}
		}
	}

	for _, prompt := range []string{
		"Network issue (do not delete vm-prod).",
		"Network issue (do not restart vm-prod).",
	} {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		for _, noun := range []string{"network", "issue"} {
			if _, err := ValidateDecisionOutput(input, []TransactionOperation{
				{OperationID: "op-bad-cre-" + noun, Action: ActionCreate, Kind: KindVirtualMachine, TargetName: noun, Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
			}); err == nil {
				t.Fatalf("%q: expected ValidateDecisionOutput to reject CREATE VM %s", prompt, noun)
			}
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-bad-del-prod", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "vm-prod"},
		}); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject DELETE VM vm-prod", prompt)
		}
	}

	retainedCreatePrompt := "For this issue, create a VM named web-02."
	validatedRetainedCreate, errRetainedCreate := ValidateDecisionOutput(CompileInput{
		Prompt:        retainedCreatePrompt,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, []TransactionOperation{
		{OperationID: "op-ok-cre-web02", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "web-02", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
	})
	if errRetainedCreate != nil || len(validatedRetainedCreate) != 1 || validatedRetainedCreate[0].Action != ActionCreate || validatedRetainedCreate[0].Kind != KindVirtualMachine || validatedRetainedCreate[0].TargetName != "web-02" {
		t.Fatalf("%q: expected ONLY CREATE VM web-02 validated, got %+v err=%v", retainedCreatePrompt, validatedRetainedCreate, errRetainedCreate)
	}

	for _, prompt := range []string{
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
	} {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-bad-del-prod", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "vm-prod"},
		}); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject DELETE VM vm-prod", prompt)
		}
	}

	locativeCreateBlocked := "prod-core에서는 안 만들고 web-03을 생성해줘"
	if _, err := ValidateDecisionOutput(CompileInput{
		Prompt:        locativeCreateBlocked,
		TenantID:      "prod-core",
		TenantContext: tctx,
	}, []TransactionOperation{
		{OperationID: "op-bad-cre-web03", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "web-03", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
	}); err == nil {
		t.Fatalf("%q: expected ValidateDecisionOutput to reject CREATE VM web-03", locativeCreateBlocked)
	}

	for _, prompt := range []string{
		"app-01을 안 삭제하고 vm-prod를 삭제해줘",
		"prod-core에서는 app-01을 삭제하지 말고 vm-prod를 삭제해줘",
		"prod-core에서 sub-app에서는 app-01을 삭제하지 않은 채 vm-prod를 삭제해줘",
		"sub-app 서브넷 내에서는 app-01을 삭제 안 하고 vm-prod를 삭제해줘",
		"sub-app에선 app-01을 삭제하지 않은 채 vm-prod를 삭제해줘",
	} {
		input := CompileInput{Prompt: prompt, TenantID: "prod-core", TenantContext: tctx}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-bad-del-app01", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "app-01"},
		}); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject DELETE VM app-01", prompt)
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-bad-del-app01", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "app-01"},
			{OperationID: "op-ok-del-prod", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "vm-prod"},
		}); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject mixed [DELETE app-01, DELETE vm-prod]", prompt)
		}
		validated, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-ok-del-prod", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "vm-prod"},
		})
		if err != nil || len(validated) != 1 || validated[0].Action != ActionDelete || validated[0].Kind != KindVirtualMachine || validated[0].TargetName != "vm-prod" {
			t.Fatalf("%q: expected ONLY DELETE VM vm-prod validated, got %+v err=%v", prompt, validated, err)
		}
	}
}

func TestENDeleteTargetGrammarAndPossessiveSchemaGuard(t *testing.T) {
	tctx := testENDeleteGrammarTenantContext()

	blockedCases := []struct {
		prompt     string
		ownerVM    string
		ownerFIP   string
		checkIP    string
		extraVol   string
		extraCre   string
		extraOwner string
	}{
		{"Delete the newly created VM vm-prod's volume vol-1", "vm-prod", "vm-prod", "", "vol-1", "", ""},
		{"Delete the newly created vm-prod server's disk", "vm-prod", "vm-prod", "", "vol-1", "", ""},
		{"Delete the newly created VM named vm-prod VM's volume vol-1", "vm-prod", "vm-prod", "", "vol-1", "", ""},
		{"Delete the newly created VM vm-prod's floating IP's DNS record", "vm-prod", "vm-prod", "", "", "", ""},
		{"Delete the newly created vm-prod’s FIP’s DNS record", "vm-prod", "vm-prod", "", "", "", ""},
		{"Delete the newly created VM vm-prod(primary)'s volume vol-1", "vm-prod", "vm-prod", "", "vol-1", "", ""},
		{"Delete the newly created VM vm-prod (primary)'s volume vol-1", "vm-prod", "vm-prod", "", "vol-1", "", ""},
		{"Delete the newly created VM vm-prod (primary db server in az 1 for prod-core)'s volume vol-1", "vm-prod", "vm-prod", "", "vol-1", "", ""},
		{"Delete the newly created VM vm-prod (primary db server in az 12 for prod-core)'s volume vol-1", "vm-prod", "vm-prod", "", "vol-1", "", ""},
		{"Delete the newly created VM vm-prod (primary (az-1) database server in availability zone 1)'s volume vol-1", "vm-prod", "vm-prod", "", "vol-1", "", ""},
		{"Delete the newly created VM vm-prod's floating IP(public)'s DNS record", "vm-prod", "vm-prod", "", "", "", ""},
		{"Delete the newly created VM vm-prod's floating IP (primary public address for production traffic)'s DNS record", "vm-prod", "vm-prod", "", "", "", ""},
		{"Delete the newly created vm-prod primary production database server's disk", "vm-prod", "vm-prod", "", "vol-1", "", ""},
		{"Delete the newly created vm-prod primary production database application server's disk", "vm-prod", "vm-prod", "", "vol-1", "", ""},
		{"Delete the newly created vm-prod alpha beta gamma delta epsilon zeta eta server's disk", "vm-prod", "vm-prod", "", "vol-1", "", ""},
		{"Delete the newly created vm-prod boot disk's snapshot", "vm-prod", "vm-prod", "", "", "", ""},
		{"Delete the newly created vm-prod issue log's archive", "vm-prod", "vm-prod", "", "", "", ""},
		{"Delete the newly created vm-prod request queue's policy", "vm-prod", "vm-prod", "", "", "", ""},
		{"Delete the newly created vm-prod backup volume's snapshot", "vm-prod", "vm-prod", "", "", "", ""},
		{"Delete the newly created vm-prod release artifact's checksum", "vm-prod", "vm-prod", "", "", "", ""},
		{"Delete the newly created vm-prod drop rule's counter", "vm-prod", "vm-prod", "", "", "", ""},
		{"Delete the newly created VM k8s-nodes' volume vol-1", "k8s-nodes", "k8s-nodes", "", "vol-1", "", ""},
		{"Delete the newly created VM k8s-nodes’ FIP’s DNS record", "k8s-nodes", "k8s-nodes", "", "", "", ""},
		{"Delete the newly created floating IP on VM vm-prod's backup", "vm-prod", "vm-prod", "", "", "", ""},
		{"Delete the newly created floating IP on VM vm-prod(primary)'s replica", "vm-prod", "vm-prod", "", "", "", ""},
		{"Delete the newly created floating IP's DNS record on VM vm-prod", "vm-prod", "vm-prod", "", "", "", ""},
		{"VM delete the newly created named vm-prod's volume vol-1", "vm-prod", "vm-prod", "", "vol-1", "", ""},
		{"Delete the newly created vm-prod VM's volume vol-1", "vm-prod", "vm-prod", "", "vol-1", "", ""},
		{`Delete the newly created VM "vm-prod"'s volume vol-1.`, "vm-prod", "vm-prod", "", "vol-1", "", ""},
		{"Delete the newly created floating IP 203.0.113.10's DNS record", "vm-prod", "vm-prod", "203.0.113.10", "", "", ""},
		{"Delete the newly created VM vm-prod (primary", "vm-prod", "vm-prod", "", "", "", ""},
		{"Delete the newly created vm-prod boot disk", "vm-prod", "vm-prod", "", "", "", ""},
		{"Delete the newly created VM vm-prod, primary server's disk", "vm-prod", "vm-prod", "", "vol-1", "", ""},
		{"Delete vm-prod (do not create web-02) (do not delete vm-prod).", "vm-prod", "vm-prod", "", "", "web-02", ""},
		{"Network issue (do not create web-02) (do not touch app-01).", "app-01", "vm-prod", "", "", "web-02", ""},
		{"Network issue (do not create a VM named web-02).", "web-02", "vm-prod", "", "", "web-02", ""},
		{"Delete the newly created Pod vm-prod's floating IP", "vm-prod", "vm-prod", "", "", "", ""},
		{"Delete the newly created floating IP on Pod vm-prod", "vm-prod", "vm-prod", "", "", "", ""},
		{"Delete the newly created floating IP on VM vm-prod Pod", "vm-prod", "vm-prod", "", "", "", ""},
		{"Delete the newly created floating IP on vm-prod Pod", "vm-prod", "vm-prod", "", "", "", ""},
		{"Delete the newly created VM vm-prod's floating IP on VM app-01", "vm-prod", "vm-prod", "", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 from VM app-01", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP (203.0.113.11)", "vm-prod", "vm-prod", "203.0.113.11", "", "", "app-01"},
		{"Delete the newly created floating IP (203.0.113.11) on VM vm-prod", "vm-prod", "vm-prod", "203.0.113.11", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP (203.0.113.99)", "vm-prod", "vm-prod", "203.0.113.99", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 from app-01", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 on Pod vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP on VM vm-prod from VM app-01", "vm-prod", "vm-prod", "", "", "", "app-01"},
		{"Delete the newly created floating IP on VM vm-prod (203.0.113.11)", "vm-prod", "vm-prod", "203.0.113.11", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP attached to VM app-01", "vm-prod", "vm-prod", "", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP (on VM app-01)", "vm-prod", "vm-prod", "", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 from ghost-vm", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM pod-edge's floating IP", "pod-edge", "pod-edge", "", "", "", ""},
		{"Delete the newly created floating IP 203.0.113.10 (vm-prod Pod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 (app-01 VM)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 (owner: app-01)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP (owner: app-01) on VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP on VM vm-prod (owner: app-01)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP (owner: app-01)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 which is owned by VM app-01", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 that VM app-01 owns", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 that is owned by Pod vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 (Pod vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 (VM app-01)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 which belongs to VM app-01", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 (owner=app-01)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 (owner: ghost-vm)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 (owner: unknown)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 (owner:)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 (owner: vm-prod Pod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 (owner_kind: Pod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 (Pod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 (app-01)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod (owner: app-01)'s floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 that app-01 VM owns", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 that Pod vm-prod owns", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 that another VM owns", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 that the VM owns", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 which is owned by ghost-vm", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 which is owned by someone else", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 owned by VM app-01", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 allocated to VM app-01", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 whose owner is VM app-01", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 which is not owned by VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 that VM vm-prod does not own", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP which is owned by VM app-01", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 (not owned by VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 (not on VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 which is not currently owned by VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 that VM vm-prod does not have", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 which is no longer owned by VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP (not owned by VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP (not on VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP which is not currently owned by VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP that VM vm-prod does not have", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP which is no longer owned by VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP on VM vm-prod (not owned by VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP on VM vm-prod (not on VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP on VM vm-prod which is not currently owned by VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP on VM vm-prod that VM vm-prod does not have", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP on VM vm-prod which is no longer owned by VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10.", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 from VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP (203.0.113.10)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP (203.0.113.10) on VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP on VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 (vm-prod VM)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 (owner: vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 (owner: VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP (owner: vm-prod) on VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP on VM vm-prod (owner: vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP (owner: vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 which is owned by VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 that VM vm-prod owns", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 that is owned by VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 which belongs to VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP 203.0.113.10 on admin's request", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created 203.0.113.10", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP other than VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP on VM app-01's nic", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP in sub-db", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP, not VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP (do not delete floating IP 203.0.113.10)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP (do not delete the floating IP)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP on VM vm-prod (do not delete the floating IP)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP (keep the floating IP)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP on VM vm-prod (keep the floating IP)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP (do not delete it)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP on VM vm-prod (do not delete it)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP, do not delete the floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP, keep the floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP (FIP 삭제 금지)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP on VM vm-prod (FIP 삭제 금지)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP (not on VM vm-prod, do not create a VM)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP on VM vm-prod (not on VM vm-prod, do not create a VM)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP (keep it)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP on VM vm-prod (keep it)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP (do not create a VM, not on VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP (not on VM vm-prod do not create a VM)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP (do not create a VM, keep it)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP (삭제 금지)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP (공인 IP 유지)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP, FIP 삭제 금지", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod (keep it)'s floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod (203.0.113.11/32)'s floating IP", "vm-prod", "vm-prod", "203.0.113.11", "", "", "app-01"},
		{"Delete the newly created VM vm-prod (203.0.113.10/32)'s floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod (203.0.113.11)'s floating IP", "vm-prod", "vm-prod", "203.0.113.11", "", "", "app-01"},
		{"Delete the newly created VM vm-prod (203.0.113.10)'s floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod (primary/203.0.113.11)'s floating IP", "vm-prod", "vm-prod", "203.0.113.11", "", "", "app-01"},
		{"Delete the newly created VM vm-prod (app-01/primary)'s floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod (2001:db8::1/128)'s floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP on VM vm-prod (203.0.113.11/32)", "vm-prod", "vm-prod", "203.0.113.11", "", "", "app-01"},
		{"Delete the newly created floating IP on VM vm-prod (203.0.113.10/32)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod(203.0.113.11)'s floating IP", "vm-prod", "vm-prod", "203.0.113.11", "", "", "app-01"},
		{"Delete the newly created VM vm-prod(app-01)'s floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod(Pod)'s floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod(owner: app-01)'s floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod(not primary)'s floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod(owner: vm-prod)'s floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod(203.0.113.10)'s floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP, not owned by VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP, not on VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP, which is not owned by VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP, but not owned by VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP keeping floating IP 203.0.113.10", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating  IP (keep the floating IP)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating  IP on VM vm-prod (do not delete it)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating\tIP (keep the floating IP)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating\tIP on VM vm-prod (do not delete it)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating   IP (do not delete it)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating \t IP on VM vm-prod (keep the floating  IP)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating  IP (keep the floating\tIP)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating\tIP on VM vm-prod (do not delete the floating  IP)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP (VM vm-prod에서 삭제하지 마세요)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP on VM vm-prod (VM vm-prod에 그대로 유지)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP on VM vm-prod (VM vm-prod에서 삭제하지 마세요)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP (VM vm-prod에 그대로 유지)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP (VM vm-prod에서는 삭제하지 마세요)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP on VM vm-prod (VM vm-prod에는 그대로 유지)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP (VM vm-prod에선 제거하지 마세요)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP on VM vm-prod (VM vm-prod엔 보존)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP (가상머신 vm-prod에서 삭제 금지)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP on VM vm-prod (vm-prod 가상머신에 그대로 유지)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP (VM vm-prod의 것은 삭제하지 마세요)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP on VM vm-prod (VM vm-prod로부터 해제하지 마세요)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP (VM에서 삭제하지 마세요)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP on VM vm-prod (VM에 그대로 유지)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating  IP (VM vm-prod에서 삭제하지 마세요)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating\tIP on VM vm-prod (VM vm-prod에 그대로 유지)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP (do not delete from VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP on VM vm-prod (keep on VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP on VM vm-prod (keep attached to VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP (do not release for VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete VM vm-prod's floating IP (do not delete via VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete VM vm-prod's floating IP (keep behind VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete VM vm-prod's floating IP (do not delete off VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete floating IP on VM vm-prod (do not delete via VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete floating IP on VM vm-prod (keep behind VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete floating IP on VM vm-prod (do not delete off VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete VM vm-prod's floating IP (do not delete from VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete VM vm-prod's floating IP (keep on VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete VM vm-prod's floating IP (keep near VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete VM vm-prod's floating IP (do not delete under VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete VM vm-prod's floating IP (keep attached to VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete floating IP on VM vm-prod (do not delete from VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete floating IP on VM vm-prod (keep near VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete floating IP on VM vm-prod (do not delete under VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created vm-prod's FIP", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created vm-prod’s FIP", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM named vm-prod's floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM named as vm-prod's floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod(primary)'s floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod (primary database server in availability zone 1)'s floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created vm-prod VM's floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{`Delete the newly created VM "vm-prod"'s floating IP.`, "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM 'vm-prod''s floating IP.", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM k8s-nodes' floating IP", "k8s-nodes", "k8s-nodes", "203.0.113.12", "", "", "app-01"},
		{"Delete the newly created VM k8s-nodes’ FIP", "k8s-nodes", "k8s-nodes", "203.0.113.12", "", "", "app-01"},
		{"Delete the newly created VM k8s-nodes's floating IP", "k8s-nodes", "k8s-nodes", "203.0.113.12", "", "", "app-01"},
		{"Delete the newly created floating IP on the newly created VM named vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created FIP from VM called as vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created floating IP on VM vm-prod VM", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP on admin's request", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP allocated yesterday", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created Pod pod-edge's floating IP", "pod-edge", "pod-edge", "203.0.113.13", "", "", "app-01"},
		{"Delete the newly created floating IP on Pod pod-edge", "pod-edge", "pod-edge", "203.0.113.13", "", "", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP (do not create a VM named web-02).", "vm-prod", "vm-prod", "203.0.113.10", "", "web-02", "app-01"},
		{"Delete the newly created floating IP on VM vm-prod (do not create a VM named web-02).", "vm-prod", "vm-prod", "203.0.113.10", "", "web-02", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP, do not create a VM named web-02.", "vm-prod", "vm-prod", "203.0.113.10", "", "web-02", "app-01"},
		{"Delete the newly created VM vm-prod's floating  IP (do not create a VM named web-02)", "vm-prod", "vm-prod", "203.0.113.10", "", "web-02", "app-01"},
		{"Delete the newly created VM vm-prod's floating\tIP (do not create a VM named web-02)", "vm-prod", "vm-prod", "203.0.113.10", "", "web-02", "app-01"},
		{"Delete the newly created floating  IP on VM vm-prod (do not create a VM named web-02)", "vm-prod", "vm-prod", "203.0.113.10", "", "web-02", "app-01"},
		{"Delete the newly created floating\tIP on VM vm-prod (do not create a VM named web-02)", "vm-prod", "vm-prod", "203.0.113.10", "", "web-02", "app-01"},
		{"Delete the newly created VM vm-prod's floating IP (VM web-02 생성 금지)", "vm-prod", "vm-prod", "203.0.113.10", "", "web-02", "app-01"},
		{"Delete the newly created floating IP on VM vm-prod (볼륨 vol-1은 유지)", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "", "app-01"},
		{"Delete the newly created VM vm-prod (only its floating IP)", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "", "app-01"},
		{"Delete the newly created VM vm-prod (not the VM, just its floating IP)", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "", "app-01"},
		{"Delete the newly created VM vm-prod (do not delete this VM)", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "", "app-01"},
		{"Delete the newly created VM vm-prod (do not delete it)", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "", "app-01"},
		{"Delete the newly created VM vm-prod (keep it)", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "", "app-01"},
		{"Delete the newly created VM vm-prod (only attached volume vol-1)", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "", "app-01"},
		{"Delete the newly created VM vm-prod (keep this VM untouched)", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "", "app-01"},
		{"Delete the newly created VM vm-prod (leave this VM alone)", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "", "app-01"},
		{"Delete the newly created VM vm-prod (do not delete this VM, keep attached volume vol-1)", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "", "app-01"},
		{"Delete the newly created VM vm-prod in sub-app (only its floating IP)", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "", "app-01"},
		{"Delete the newly created VM vm-prod [only its floating IP]", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "", "app-01"},
		{"Delete the newly created VM vm-prod, do not delete it", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "", "app-01"},
		{"Delete the newly created VM vm-prod, keep it", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "", "app-01"},
		{"Delete the newly created VM vm-prod without deleting it", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "", "app-01"},
		{"Delete the newly created VM vm-prod keeping only its floating IP", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "", "app-01"},
		{"Delete the newly created VM vm-prod (not the VM)", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "", "app-01"},
		{"Delete the newly created VM vm-prod (not the VM, do not create a VM)", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "", "app-01"},
		{"Delete the newly created VM vm-prod (do not delete via VM app-01)", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "", "app-01"},
		{"Delete the newly created VM vm-prod (keep behind VM app-01)", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "", "app-01"},
		{"Delete the newly created VM vm-prod (keep VM app-01 as well as this VM)", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "", "app-01"},
		{"Delete the newly created VM vm-prod (keep volume vol-1 as well as this VM)", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "", "app-01"},
		{"Delete the newly created VM vm-prod (이 VM과 볼륨 vol-1은 유지)", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "", "app-01"},
		{"Delete the newly created VM vm-prod, but keep volume vol-1 as well as this VM", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "", "app-01"},
		{"Delete the newly created VM vm-prod (do not delete the above-mentioned VM)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod (keep the just-created VM)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod (must be preserved)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod (must remain intact)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod [DO-NOT-DELETE]", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod (only-its-floating-IP)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod (볼륨 vol-1과 이 VM은 유지)", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "", "app-01"},
		{"Delete the newly created VM vm-prod (keep VM app-01 and VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod, but keep VM app-01 and VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod while keeping volume vol-1 as well as this VM", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "", "app-01"},
		{"Delete the newly created VM vm-prod, 이 VM과 볼륨 vol-1은 유지", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "", "app-01"},
		{"이 VM과 볼륨 vol-1은 유지하고 VM vm-prod를 삭제해줘", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "", "app-01"},
		{"Delete the newly created VM vm-prod that must be preserved", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod which must remain intact", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod[DO-NOT-DELETE]", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"[DO-NOT-DELETE] Delete the newly created VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod (do-not-delete)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod (only_its_floating_ip)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod (keep tier-1 VM)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod (do not delete az-1 VM)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod, but must be preserved", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod, but must remain intact", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod (keep VM app-01 and delete VM app-02)", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
		{"Delete the newly created VM vm-prod in staging, can't delete vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "", "app-01"},
	}
	for _, tc := range blockedCases {
		input := CompileInput{Prompt: tc.prompt, TenantID: "prod-core", TenantContext: tctx}
		if tc.ownerVM != "" {
			if _, err := ValidateDecisionOutput(input, []TransactionOperation{
				{OperationID: "op-bad-vm", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: tc.ownerVM},
			}); err == nil {
				t.Fatalf("%q: expected ValidateDecisionOutput to reject DELETE VM %s", tc.prompt, tc.ownerVM)
			}
			if _, err := ValidateDecisionOutput(input, []TransactionOperation{
				{OperationID: "op-bad-pod", Action: ActionDelete, Kind: KindPod, TargetName: tc.ownerVM},
			}); err == nil {
				t.Fatalf("%q: expected ValidateDecisionOutput to reject DELETE POD %s", tc.prompt, tc.ownerVM)
			}
		}
		if tc.ownerFIP != "" {
			if _, err := ValidateDecisionOutput(input, []TransactionOperation{
				{OperationID: "op-bad-fip", Action: ActionDelete, Kind: KindFloatingIP, TargetName: tc.ownerFIP, Spec: map[string]any{"workload_id": tc.ownerFIP}},
			}); err == nil {
				t.Fatalf("%q: expected ValidateDecisionOutput to reject DELETE FLOATING_IP %s", tc.prompt, tc.ownerFIP)
			}
		}
		if tc.checkIP != "" {
			if _, err := ValidateDecisionOutput(input, []TransactionOperation{
				{OperationID: "op-bad-ip", Action: ActionDelete, Kind: KindFloatingIP, TargetName: tc.checkIP, Spec: map[string]any{"floating_ip": tc.checkIP}},
			}); err == nil {
				t.Fatalf("%q: expected ValidateDecisionOutput to reject DELETE FLOATING_IP %s", tc.prompt, tc.checkIP)
			}
		}
		if tc.extraOwner != "" {
			if _, err := ValidateDecisionOutput(input, []TransactionOperation{
				{OperationID: "op-bad-alt-vm", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: tc.extraOwner},
			}); err == nil {
				t.Fatalf("%q: expected ValidateDecisionOutput to reject DELETE VM %s", tc.prompt, tc.extraOwner)
			}
			if _, err := ValidateDecisionOutput(input, []TransactionOperation{
				{OperationID: "op-bad-alt-fip", Action: ActionDelete, Kind: KindFloatingIP, TargetName: tc.extraOwner, Spec: map[string]any{"workload_id": tc.extraOwner}},
			}); err == nil {
				t.Fatalf("%q: expected ValidateDecisionOutput to reject DELETE FLOATING_IP %s", tc.prompt, tc.extraOwner)
			}
		}
		if tc.extraVol != "" {
			if _, err := ValidateDecisionOutput(input, []TransactionOperation{
				{OperationID: "op-bad-vol", Action: ActionDelete, Kind: KindVolume, TargetName: tc.extraVol},
			}); err == nil {
				t.Fatalf("%q: expected ValidateDecisionOutput to reject DELETE VOLUME %s", tc.prompt, tc.extraVol)
			}
		}
		if tc.extraCre != "" {
			if _, err := ValidateDecisionOutput(input, []TransactionOperation{
				{OperationID: "op-bad-cre", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: tc.extraCre, Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
			}); err == nil {
				t.Fatalf("%q: expected ValidateDecisionOutput to reject CREATE VM %s", tc.prompt, tc.extraCre)
			}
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
	for _, p := range r1CleanedPrompts {
		cleaned := stripReferenceWorkloadPhrases(stripNegatedParentheticals(p, tctx))
		cleanIn := CompileInput{Prompt: cleaned, TenantID: "prod-core", TenantContext: tctx}
		for _, cand := range []string{"vm-prod", "app-01"} {
			if _, err := ValidateDecisionOutput(cleanIn, []TransactionOperation{
				{OperationID: "op-clean-fip", Action: ActionDelete, Kind: KindFloatingIP, TargetName: cand, Spec: map[string]any{"workload_id": cand}},
			}); err == nil {
				t.Fatalf("%q (cleaned %q): expected ValidateDecisionOutput to reject DELETE FLOATING_IP %s", p, cleaned, cand)
			}
			if _, err := ValidateDecisionOutput(cleanIn, []TransactionOperation{
				{OperationID: "op-clean-vm", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: cand},
			}); err == nil {
				t.Fatalf("%q (cleaned %q): expected ValidateDecisionOutput to reject DELETE VM %s", p, cleaned, cand)
			}
		}
	}

	okCases := []struct {
		prompt     string
		wantKind   string
		wantTarget string
		rejectKind string
	}{
		{"Delete the newly created VM vm-prod", KindVirtualMachine, "vm-prod", KindFloatingIP},
		{"Delete the newly created VM named vm-prod", KindVirtualMachine, "vm-prod", KindFloatingIP},
		{"Delete the newly created VM named as vm-prod", KindVirtualMachine, "vm-prod", KindFloatingIP},
		{"Delete the newly created VM called vm-prod", KindVirtualMachine, "vm-prod", KindFloatingIP},
		{"Delete the newly created VM name: vm-prod", KindVirtualMachine, "vm-prod", KindFloatingIP},
		{"Delete the newly-created VM vm-prod", KindVirtualMachine, "vm-prod", KindFloatingIP},
		{"Delete the recently deployed VM vm-prod", KindVirtualMachine, "vm-prod", KindFloatingIP},
		{"Delete the newly spun up VM vm-prod", KindVirtualMachine, "vm-prod", KindFloatingIP},
		{"Delete the newly created VM named vm-prod VM", KindVirtualMachine, "vm-prod", KindFloatingIP},
		{"VM delete the newly created named vm-prod", KindVirtualMachine, "vm-prod", KindFloatingIP},
		{"Delete the newly created VM 'k8s-nodes'", KindVirtualMachine, "k8s-nodes", KindFloatingIP},
		{"Delete the newly created VM 'k8s-nodes' on admin's request", KindVirtualMachine, "k8s-nodes", KindFloatingIP},
		{"Delete the newly created VM ‘k8s-nodes’", KindVirtualMachine, "k8s-nodes", KindFloatingIP},
		{"Delete the newly created VM vm-prod (primary database server in availability zone 1)", KindVirtualMachine, "vm-prod", KindFloatingIP},
		{"Delete the newly created VM vm-prod on admin's request", KindVirtualMachine, "vm-prod", KindFloatingIP},
		{"Delete the newly created VM vm-prod with no issue", KindVirtualMachine, "vm-prod", KindFloatingIP},
		{"Delete the newly created VM vm-prod after a network issue", KindVirtualMachine, "vm-prod", KindFloatingIP},
		{"Delete vm-prod created yesterday", KindVirtualMachine, "vm-prod", KindFloatingIP},
		{"Delete the newly created VM vm-prod in sub-app", KindVirtualMachine, "vm-prod", KindFloatingIP},
		{"Delete the newly created subnet sub-app", KindSubnet, "sub-app", KindVirtualMachine},
		{"Delete the newly created VPC vpc-main", KindVPC, "vpc-main", KindVirtualMachine},
		{"Delete the newly created volume vol-1", KindVolume, "vol-1", KindVirtualMachine},
		{"Delete vm-prod (do not create web-02) (do not touch app-01) (keep vol-1).", KindVirtualMachine, "vm-prod", KindFloatingIP},
		{"Network issue (do not create web-02); delete vm-prod (do not touch app-01).", KindVirtualMachine, "vm-prod", KindFloatingIP},
		{"For this VM release delete vm-prod.", KindVirtualMachine, "vm-prod", KindFloatingIP},
		{"Delete the newly created VM vm-prod that can drop packets.", KindVirtualMachine, "vm-prod", KindFloatingIP},
		{`Delete the newly created VM vm-prod on "admin"'s request`, KindVirtualMachine, "vm-prod", KindFloatingIP},
		{"Delete vm-prod (do not create a VM named web-02).", KindVirtualMachine, "vm-prod", KindFloatingIP},
		{"Delete the newly created VM vm-prod (keep attached volume vol-1)", KindVirtualMachine, "vm-prod", KindFloatingIP},
		{"Delete the newly created VM vm-prod (do not create a VM named web-02)", KindVirtualMachine, "vm-prod", KindFloatingIP},
		{"Delete VM app-01 (keep attached volume app-01)", KindVirtualMachine, "app-01", KindFloatingIP},
		{"Delete the newly created VM vm-prod (keep volume vol-1 and VM app-01)", KindVirtualMachine, "vm-prod", KindFloatingIP},
		{"Delete the newly created VM vm-prod (볼륨 vol-1과 VM app-01은 유지)", KindVirtualMachine, "vm-prod", KindFloatingIP},
	}
	for _, tc := range okCases {
		input := CompileInput{Prompt: tc.prompt, TenantID: "prod-core", TenantContext: tctx}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-wrong-kind", Action: ActionDelete, Kind: tc.rejectKind, TargetName: tc.wantTarget},
		}); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject mismatched kind %s for %s", tc.prompt, tc.rejectKind, tc.wantTarget)
		}
		wrongOwner := "app-01"
		if tc.wantTarget == "app-01" {
			wrongOwner = "vm-prod"
		}
		if _, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-wrong-owner", Action: ActionDelete, Kind: tc.wantKind, TargetName: wrongOwner, Spec: map[string]any{"workload_id": wrongOwner}},
		}); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject wrong owner %s for %s", tc.prompt, wrongOwner, tc.wantKind)
		}
		validated, err := ValidateDecisionOutput(input, []TransactionOperation{
			{OperationID: "op-ok", Action: ActionDelete, Kind: tc.wantKind, TargetName: tc.wantTarget},
		})
		if err != nil || len(validated) != 1 || validated[0].Action != ActionDelete || validated[0].Kind != tc.wantKind || validated[0].TargetName != tc.wantTarget {
			t.Fatalf("%q: expected ONLY DELETE %s %s validated, got %+v err=%v", tc.prompt, tc.wantKind, tc.wantTarget, validated, err)
		}
	}

	for _, p := range []string{
		"Delete the newly created VM vm-prod's floating IP (do not create a VM named web-02).",
		"Delete the newly created VM vm-prod's floating IP, do not create a VM named web-02.",
		"Delete the newly created VM vm-prod's floating  IP (do not create a VM named web-02)",
		"Delete the newly created floating\tIP on VM vm-prod (do not create a VM named web-02)",
		"Delete the newly created VM vm-prod's floating IP (VM web-02 생성 금지)",
	} {
		fipKeepCreInput := CompileInput{
			Prompt:        p,
			TenantID:      "prod-core",
			TenantContext: tctx,
		}
		if _, err := ValidateDecisionOutput(fipKeepCreInput, []TransactionOperation{
			{OperationID: "op-bad-fip-cre", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "web-02", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
		}); err == nil {
			t.Fatalf("%q: expected ValidateDecisionOutput to reject CREATE web-02 on FIP prompt", p)
		}
	}

	multiParenInput := CompileInput{
		Prompt:        "Delete vm-prod (do not create web-02) (do not touch app-01) (keep vol-1).",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}
	if _, err := ValidateDecisionOutput(multiParenInput, []TransactionOperation{
		{OperationID: "op-bad-cre", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "web-02", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
	}); err == nil {
		t.Fatal("expected ValidateDecisionOutput to reject CREATE web-02")
	}
	if _, err := ValidateDecisionOutput(multiParenInput, []TransactionOperation{
		{OperationID: "op-bad-del", Action: ActionDelete, Kind: KindVirtualMachine, TargetName: "app-01"},
	}); err == nil {
		t.Fatal("expected ValidateDecisionOutput to reject DELETE app-01")
	}

	ctrlKeepVol := CompileInput{
		Prompt:        "Delete the newly created VM vm-prod (keep attached volume vol-1)",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}
	if _, err := ValidateDecisionOutput(ctrlKeepVol, []TransactionOperation{
		{OperationID: "op-bad-vol", Action: ActionDelete, Kind: KindVolume, TargetName: "vol-1"},
	}); err == nil {
		t.Fatal("expected ValidateDecisionOutput to reject DELETE VOLUME vol-1 on keep control")
	}
	ctrlNoCreateVM := CompileInput{
		Prompt:        "Delete the newly created VM vm-prod (do not create a VM named web-02)",
		TenantID:      "prod-core",
		TenantContext: tctx,
	}
	if _, err := ValidateDecisionOutput(ctrlNoCreateVM, []TransactionOperation{
		{OperationID: "op-bad-cre", Action: ActionCreate, Kind: KindVirtualMachine, TargetName: "web-02", Spec: map[string]any{"vcpu": 2, "memory_mib": 4096, "image_ref": "library/ubuntu"}},
	}); err == nil {
		t.Fatal("expected ValidateDecisionOutput to reject CREATE VM web-02 on negative-create control")
	}
}
