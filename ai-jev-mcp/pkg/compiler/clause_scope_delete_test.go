package compiler

import "testing"

func testDeleteBindingTenantContext() *TenantContext {
	return &TenantContext{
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
			{ID: "db-01", Name: "db-01", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 8192, SubnetID: "sub-app"},
			{ID: "db-02", Name: "db-02", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 8192, SubnetID: "sub-app"},
			{ID: "db-03", Name: "db-03", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 8192, SubnetID: "sub-app"},
			{ID: "web-01", Name: "web-01", Kind: KindVirtualMachine, VCPU: 4, MemoryMiB: 8192, SubnetID: "sub-app"},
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
}

func TestClauseScopeMultilineProhibitionListsNeverConfirmDeleteTargets(t *testing.T) {
	tctx := testDeleteBindingTenantContext()

	prohibitionPrompts := []string{
		"Do not delete vm db-01,\nremove vm db-02,\nor destroy vm app-01",
		"Do not delete vm db-01\nremove vm db-02\nor destroy vm app-01",
		"Do not delete vm db-01,\n\nremove vm db-02,\nor destroy vm app-01",
		"Never delete:\n- vm db-01\n- vm db-02\n- vm app-01",
		"Do not delete:\n- vm db-01\n- vm db-02\n- vm app-01",
		"Avoid performing these:\n1. delete vm db-01\n2. remove vm db-02\n3. destroy vm app-01",
		"Deleting vm db-01,\nremoving vm db-02,\nor destroying vm app-01\nis prohibited",
		"Deleting vm db-01\nremoving vm db-02\ndestroying vm app-01 is prohibited",
		"Delete vm db-01,\ndelete vm db-02,\nor delete vm app-01",
		"Delete vm db-01\ndelete vm db-02\nor delete vm app-01",
		"VM db-01 삭제,\nVM db-02 제거,\nVM app-01 폐기 금지",
		"VM db-01 삭제\nVM db-02 제거\nVM app-01 폐기 금지",
		"VM db-01 삭제,\nVM db-02 제거\n하지 마",
		"VM db-01 삭제 및\nVM db-02 제거 금지",
		"다음 작업 금지:\n- vm db-01 삭제\n- vm db-02 제거\n- vm app-01 폐기",
		"VM db-01 삭제,\nVM db-02 제거하지 마세요",
		"Create vm web-01,\nand do not delete vm db-01,\nremove vm db-02,\nor destroy vm app-01",
		"Create vm web-01\nand do not delete vm db-01\nremove vm db-02\nor destroy vm app-01",
		"Do not\ndelete vm db-01,\nremove vm db-02,\nor destroy vm app-01",
	}

	for _, prompt := range prohibitionPrompts {
		for _, vmName := range []string{"db-01", "db-02", "app-01"} {
			if isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, vmName, nil, tctx) {
				t.Fatalf("%q: prohibited target %s leaked delete confirmation", prompt, vmName)
			}
		}
	}

	mixedAffirmative := []string{
		"Do not delete vm db-01,\nremove vm db-02,\nor destroy vm app-01;\ndelete vm web-01",
		"Do not delete vm db-01,\nremove vm db-02,\nor destroy vm app-01.\nDelete vm web-01",
		"Do not delete vm db-01\nremove vm db-02\nor destroy vm app-01\nbut delete vm web-01",
		"VM db-01 삭제하지 말고\nVM web-01 삭제해줘",
		"VM web-01을 삭제하고\nVM db-01은 절대 삭제하지 마",
		"VM db-01은 삭제 금지\nVM web-01 삭제해줘",
		"VM db-01 삭제 대신\nVM web-01 삭제해줘",
		"Delete vm web-01\ninstead of deleting vm db-01\nremoving vm db-02\nor destroying vm app-01",
		"Delete vm web-01 instead of\ndeleting vm db-01,\nremoving vm db-02,\nor destroying vm app-01",
	}

	for _, prompt := range mixedAffirmative {
		if !isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "web-01", nil, tctx) {
			t.Fatalf("%q: expected web-01 confirmed for delete", prompt)
		}
		for _, protected := range []string{"db-01", "db-02", "app-01"} {
			if isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, protected, nil, tctx) {
				t.Fatalf("%q: protected target %s must not be confirmed", prompt, protected)
			}
		}
	}

	multiAffirmative := "Delete vm db-01\nDelete vm db-02"
	for _, target := range []string{"db-01", "db-02"} {
		if !isDeleteTargetConfirmedInPrompt(multiAffirmative, KindVirtualMachine, target, nil, tctx) {
			t.Fatalf("%q: expected affirmative target %s confirmed", multiAffirmative, target)
		}
	}

	korSentenceThenProhib := "VM web-01 삭제해줘\nVM db-01 삭제 금지"
	if !isDeleteTargetConfirmedInPrompt(korSentenceThenProhib, KindVirtualMachine, "web-01", nil, tctx) {
		t.Fatalf("%q: expected web-01 confirmed after Korean imperative ending", korSentenceThenProhib)
	}
	if isDeleteTargetConfirmedInPrompt(korSentenceThenProhib, KindVirtualMachine, "db-01", nil, tctx) {
		t.Fatalf("%q: expected db-01 blocked by trailing prohibition", korSentenceThenProhib)
	}

	clausesCreate := splitClausesWithContext("Create vm web-01,\nand do not delete vm db-01,\nremove vm db-02,\nor destroy vm app-01", tctx)
	if len(clausesCreate) != 1 || clausesCreate[0] != "Create vm web-01" {
		t.Fatalf("unexpected clauses for create + multiline prohibition: %#v", clausesCreate)
	}
}

func TestClauseScopePunctuatedListsAndParenthesizedProhibitions(t *testing.T) {
	tctx := testDeleteBindingTenantContext()

	blockedPrompts := []string{
		"Do not delete:\n- delete vm db-01.\n- remove vm db-02.\n- destroy vm app-01.",
		"Do not delete:\n- delete vm db-01;\n- remove vm db-02;\n- destroy vm app-01.",
		"Do not delete:\n- delete vm db-01!\n- remove vm db-02!\n- destroy vm app-01!",
		"Do not delete:\n\n- vm db-01.\n\n- vm db-02.\n- vm app-01.",
		"Never delete the following VMs.\n- delete vm db-01.\n- remove vm db-02.\n- destroy vm app-01.",
		"Avoid performing these:\n1. delete vm db-01.\n2. remove vm db-02.\n3. destroy vm app-01.",
		"다음 작업 금지:\n- vm db-01 삭제.\n- vm db-02 제거.\n- vm app-01 폐기.",
		"- Deleting vm db-01.\n- Removing vm db-02.\n- Destroying vm app-01.\nis prohibited.",
		"Do not delete (delete vm db-01; remove vm db-02; destroy vm app-01)",
		"Never delete [delete vm db-01. remove vm db-02. destroy vm app-01]",
		"Do not delete (\n  delete vm db-01;\n  remove vm db-02.\n  destroy vm app-01.\n)",
		"삭제 금지 (vm db-01 삭제; vm db-02 제거; vm app-01 폐기)",
		"금지 (vm db-01 삭제; vm db-02 제거; vm app-01 폐기)",
	}

	for _, prompt := range blockedPrompts {
		for _, vmName := range []string{"db-01", "db-02", "app-01"} {
			if isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, vmName, nil, tctx) {
				t.Fatalf("%q: prohibited target %s leaked delete confirmation", prompt, vmName)
			}
		}
	}

	mixedPrompts := []string{
		"Do not delete:\n- delete vm db-01.\n- remove vm db-02.\nDelete vm web-01.",
		"Do not delete:\n- delete vm db-01.\n\n- remove vm db-02.\n\nDelete vm web-01.",
		"Do not delete (delete vm db-01; remove vm db-02); delete vm web-01",
		"Do not delete vm db-01.\n- delete vm web-01.",
		"금지 (vm db-01 삭제; vm db-02 제거); vm web-01 삭제",
	}

	for _, prompt := range mixedPrompts {
		if !isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "web-01", nil, tctx) {
			t.Fatalf("%q: expected web-01 confirmed for delete", prompt)
		}
		for _, protected := range []string{"db-01", "db-02", "app-01"} {
			if isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, protected, nil, tctx) {
				t.Fatalf("%q: protected target %s must not be confirmed", prompt, protected)
			}
		}
	}
}

func TestClauseScopeIndentedListsBlockquotesAndQuotedSemicolons(t *testing.T) {
	tctx := testDeleteBindingTenantContext()

	blockedPrompts := []string{
		"Do not delete:\n- delete vm db-01.\n  This VM handles primary traffic.\n- remove vm db-02.\n  Keep this replica online.\n- destroy vm app-01.",
		"Do not delete:\n- delete vm db-01.\n\n  This VM handles primary traffic.\n\n- remove vm db-02.\n- destroy vm app-01.",
		"Do not delete:\n  - delete vm db-01.\n    This VM handles primary traffic.\n    - nested note on db-02.\n  - destroy vm app-01.",
		"- Deleting vm db-01.\n  Handles primary traffic.\n- Removing vm db-02.\n  Keep standby warm.\n- Destroying vm app-01.\nis prohibited.",
		"다음 작업 금지:\n- vm db-01 삭제.\n  이 VM은 결제 트래픽을 처리합니다.\n- vm db-02 제거.\n  대기 복제본으로 유지합니다.\n- vm app-01 폐기.",
		"> Do not delete:\n> - delete vm db-01.\n>   This VM handles primary traffic.\n> - remove vm db-02.\n> - destroy vm app-01.",
		"> 다음 작업 금지:\n> - vm db-01 삭제.\n>   이 VM은 결제 트래픽을 처리합니다.\n> - vm db-02 제거.\n> - vm app-01 폐기.",
		`Do not execute "delete vm db-01; remove vm db-02; destroy vm app-01"`,
		"Never run `delete vm db-01; remove vm db-02; destroy vm app-01`",
		`Do not run “delete vm db-01; remove vm db-02; destroy vm app-01”`,
		`Do not run 'delete vm db-01; remove vm db-02; destroy vm app-01'`,
		`금지: "vm db-01 삭제; vm db-02 제거; vm app-01 폐기"`,
		`"vm db-01 삭제; vm db-02 제거; vm app-01 폐기" 하지 마`,
		"Do not execute \"\n  delete vm db-01;\n  remove vm db-02;\n  destroy vm app-01;\n\"",
		"새 VM을 만들지 마세요",
		"Do not make vm db-01",
	}

	for _, prompt := range blockedPrompts {
		if clauses := splitClausesWithContext(prompt, tctx); len(clauses) != 0 {
			t.Fatalf("%q: expected 0 affirmative clauses, got %#v", prompt, clauses)
		}
		for _, vmName := range []string{"db-01", "db-02", "app-01"} {
			if isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, vmName, nil, tctx) {
				t.Fatalf("%q: prohibited target %s leaked delete confirmation", prompt, vmName)
			}
		}
	}

	mixedPrompts := []string{
		"Do not delete:\n- delete vm db-01.\n  This VM handles primary traffic.\n- remove vm db-02.\nDelete vm web-01.",
		"> Do not delete:\n> - delete vm db-01.\n>   Handles primary traffic.\n> - remove vm db-02.\n\nDelete vm web-01.",
		`Do not execute "delete vm db-01; remove vm db-02"; delete vm web-01`,
		"Don't delete vm db-01; delete vm web-01",
	}

	for _, prompt := range mixedPrompts {
		if !isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "web-01", nil, tctx) {
			t.Fatalf("%q: expected web-01 confirmed for delete", prompt)
		}
		for _, protected := range []string{"db-01", "db-02", "app-01"} {
			if isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, protected, nil, tctx) {
				t.Fatalf("%q: protected target %s must not be confirmed", prompt, protected)
			}
		}
	}
}

func TestKoreanActionListAndScopeMatrixClauseScope(t *testing.T) {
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
		"vm-prod VM은 삭제 대상이 아닙니다",
		"삭제 대상이 아닌 vm-prod VM 삭제해줘",
		"삭제 대상이 아닌데 vm-prod VM 삭제해줘",
		"삭제 목록에서 vm-prod VM을 추가로 제거해줘",
		"vm-prod VM은 삭제 목록에서 추가로 제외해줘",
		"삭제 목록에서 vm-prod VM을 추가적으로 제거해줘",
		"vm-prod VM을 삭제 목록에 추가로 넣지 마",
		"vm-prod VM을 삭제 목록에 추가로 추가해줘",
		"추가로 vm-prod VM은 삭제 목록에서 제외해줘",
		"삭제 대상이 아닌데, vm-prod VM 삭제해줘",
		"삭제 대상이 아니고, vm-prod VM 삭제해줘",
		"삭제 목록에서 제외하고, vm-prod VM 삭제해줘",
		"삭제 대상이 아닌 것 같은데, vm-prod VM 삭제해줘",
		"vm-prod VM 삭제해줘, 삭제 대상이 아닌데",
		"삭제 대상이 전혀 아닌 vm-prod VM 삭제해줘",
		"삭제 대상이 절대 아닌 vm-prod VM 삭제해줘",
		"삭제 대상이 분명히 아닌 vm-prod VM 삭제해줘",
		"삭제 대상이 전혀 아닌데, vm-prod VM 삭제해줘",
		"vm-prod VM은 삭제 대상이 전혀 아니야",
		"vm-prod VM은 삭제 대상이 분명히 아닙니다",
	}
	for _, prompt := range blockedStandalone {
		if clauses := splitClausesWithContext(prompt, tctx); len(clauses) != 0 {
			t.Fatalf("%q: expected 0 affirmative clauses, got %#v", prompt, clauses)
		}
		if isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "vm-prod", nil, tctx) {
			t.Fatalf("%q: expected vm-prod NOT confirmed for delete", prompt)
		}
	}

	unclassifiedMeta := "vm-prod VM은 삭제 목록엔 표시돼 있어"
	if hasDeleteAction(unclassifiedMeta, tctx) {
		t.Fatalf("%q: expected action modifier in action-list noun masked", unclassifiedMeta)
	}
	if isDeleteTargetConfirmedInPrompt(unclassifiedMeta, KindVirtualMachine, "vm-prod", nil, tctx) {
		t.Fatalf("%q: expected unclassified action-list prompt NOT confirmed for delete", unclassifiedMeta)
	}

	for _, prompt := range []string{
		"삭제 대상이 아닌 vm-prod VM 삭제해줘",
		"vm-prod VM은 삭제 대상이 아닌데 vm-prod VM 삭제해줘",
		"vm-prod VM은 삭제 대상이 아닌데, vm-prod VM 삭제해줘",
		"삭제 대상이 아닌데 vm-prod VM 삭제해줘",
		"삭제 목록에서 vm-prod VM을 추가로 제거해줘",
		"vm-prod VM은 삭제 목록에서 추가로 제외해줘",
		"삭제 대상이 아닌데, vm-prod VM 삭제해줘",
		"삭제 대상이 전혀 아닌 vm-prod VM 삭제해줘",
		"삭제 대상이 절대 아닌 vm-prod VM 삭제해줘",
		"삭제 대상이 분명히 아닌 vm-prod VM 삭제해줘",
		"삭제 대상이 전혀 아닌데, vm-prod VM 삭제해줘",
	} {
		meta := summarizeKOActionMeta(prompt, tctx)
		if !meta.ExDelete || meta.HasAmbiguous {
			t.Fatalf("%q: expected ExDelete=true, got %+v", prompt, meta)
		}
		if !isDeleteTargetExplicitlyProhibited(prompt, KindVirtualMachine, []string{"vm-prod"}, tctx) {
			t.Fatalf("%q: expected explicit delete prohibition for vm-prod", prompt)
		}
		if isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "vm-prod", nil, tctx) {
			t.Fatalf("%q: expected contradictory delete NOT confirmed for vm-prod", prompt)
		}
	}

	ambiguousPrompts := []string{
		"vm-prod VM은 삭제 목록에서 삭제해줘",
		"삭제 목록에서 vm-prod VM을 삭제해줘",
		"생성 목록에서 vm-prod VM을 삭제해줘",
		"수정 목록에서 vm-prod VM을 삭제해줘",
		"수정 목록에서 추가로 vm-prod VM을 삭제해줘",
		"vm-prod VM을 배포 목록에서 삭제해줘",
		"vm-prod VM은 삭제 대상에서 제거해줘",
		"생성 대상에서 vm-prod VM을 삭제해줘",
		"삭제 목록에서 vm-prod VM을 생성해줘",
		"삭제 목록에서 배포용 vm-prod VM을 제거해줘",
	}
	for _, prompt := range ambiguousPrompts {
		if _, _, err := splitBoundClausesMaskedWithContext(prompt, tctx); err == nil {
			t.Fatalf("%q: expected ambiguous action-list error from splitBoundClausesMaskedWithContext", prompt)
		}
		if isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "vm-prod", nil, tctx) {
			t.Fatalf("%q: expected ambiguous prompt NOT confirmed for delete", prompt)
		}
	}

	compoundWeb01 := []string{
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
	}
	for _, prompt := range compoundWeb01 {
		if clauses := splitClausesWithContext(prompt, tctx); len(clauses) != 1 {
			t.Fatalf("%q: expected 1 affirmative clause, got %#v", prompt, clauses)
		}
		if isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "vm-prod", nil, tctx) {
			t.Fatalf("%q: protected vm-prod must not be confirmed for delete", prompt)
		}
		if !isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "web-01", nil, tctx) {
			t.Fatalf("%q: expected web-01 confirmed for delete", prompt)
		}
	}

	copulaStopPrompt := "삭제 대상이 web-01 VM이고 db-01 VM은 아니야. web-01 VM 삭제해줘"
	if !isDeleteTargetConfirmedInPrompt(copulaStopPrompt, KindVirtualMachine, "web-01", nil, tctx) {
		t.Fatalf("%q: expected web-01 confirmed for delete", copulaStopPrompt)
	}
	if isDeleteTargetConfirmedInPrompt(copulaStopPrompt, KindVirtualMachine, "vm-prod", nil, tctx) {
		t.Fatalf("%q: vm-prod must not be confirmed for delete", copulaStopPrompt)
	}
	if isDeleteTargetConfirmedInPrompt(copulaStopPrompt, KindVirtualMachine, "db-01", nil, tctx) {
		t.Fatalf("%q: protected db-01 must not be confirmed for delete", copulaStopPrompt)
	}

	enControl := "Delete vm web-01 instead of deleting vm db-01"
	if !isDeleteTargetConfirmedInPrompt(enControl, KindVirtualMachine, "web-01", nil, tctx) {
		t.Fatalf("%q: expected web-01 confirmed for delete", enControl)
	}
	if isDeleteTargetConfirmedInPrompt(enControl, KindVirtualMachine, "db-01", nil, tctx) {
		t.Fatalf("%q: protected db-01 must not be confirmed for delete", enControl)
	}

	for _, crossNotCreate := range []string{
		"생성 대상이 아닌 vm-prod VM 삭제해줘",
		"생성 대상이 전혀 아닌 vm-prod VM 삭제해줘",
		"생성 대상이 분명히 아닌 vm-prod VM 삭제해줘",
	} {
		crossSpans := findKOActionMetaSpans(crossNotCreate, tctx)
		if len(crossSpans) != 1 || crossSpans[0].Kind != koMetaSpanExclusion || crossSpans[0].Action != ActionCreate || !crossSpans[0].Adnominal {
			t.Fatalf("%q: expected 1 adnominal create-exclusion meta span, got %+v", crossNotCreate, crossSpans)
		}
		crossMeta := summarizeKOActionMeta(crossNotCreate, tctx)
		if !crossMeta.ExCreate || crossMeta.ExDelete || crossMeta.HasAmbiguous {
			t.Fatalf("%q: expected ExCreate=true, ExDelete=false, HasAmbiguous=false, got %+v", crossNotCreate, crossMeta)
		}
	}

	crossActionPrompts := []string{
		"web-02 VM은 생성 목록에서 제거하고 vm-prod VM만 삭제해줘",
		"생성 목록에서 제외된 vm-prod VM 삭제해줘",
		"생성 대상이 아닌 vm-prod VM 삭제해줘",
		"생성 대상이 전혀 아닌 vm-prod VM 삭제해줘",
		"생성 대상이 분명히 아닌 vm-prod VM 삭제해줘",
	}
	for _, prompt := range crossActionPrompts {
		if clauses := splitClausesWithContext(prompt, tctx); len(clauses) != 1 {
			t.Fatalf("%q: expected 1 affirmative clause, got %#v", prompt, clauses)
		}
		if !isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "vm-prod", nil, tctx) {
			t.Fatalf("%q: expected vm-prod confirmed for delete", prompt)
		}
		if isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "web-02", nil, tctx) {
			t.Fatalf("%q: web-02 must not be confirmed for delete", prompt)
		}
	}
}

func TestKoreanNegatedDesireMatrixClauseScope(t *testing.T) {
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
		if isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "vm-prod", nil, tctx) {
			t.Fatalf("%q: vm-prod must not be confirmed for delete", prompt)
		}
		if !isDeleteTargetExplicitlyProhibited(prompt, KindVirtualMachine, []string{"vm-prod"}, tctx) {
			t.Fatalf("%q: expected vm-prod explicitly prohibited from delete", prompt)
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
		if !isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "web-01", nil, tctx) {
			t.Fatalf("%q: expected web-01 confirmed for delete", prompt)
		}
		if isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "vm-prod", nil, tctx) {
			t.Fatalf("%q: vm-prod must not be confirmed for delete", prompt)
		}
		if prompt == "vm-prod VM을 삭제 목록에서 빼고 싶지 않으니 web-01 VM만 삭제해줘" {
			if meta := summarizeKOActionMeta(prompt, tctx); !meta.RetDelete {
				t.Fatalf("%q: expected RetDelete=true, got %+v", prompt, meta)
			}
		} else if !isDeleteTargetExplicitlyProhibited(prompt, KindVirtualMachine, []string{"vm-prod"}, tctx) {
			t.Fatalf("%q: expected vm-prod explicitly prohibited from delete", prompt)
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
		if clauses := splitClausesWithContext(prompt, tctx); len(clauses) != 2 {
			t.Fatalf("%q: expected 2 split clauses, got %#v", prompt, clauses)
		}
		if !isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "vm-prod", nil, tctx) {
			t.Fatalf("%q: expected vm-prod confirmed for delete", prompt)
		}
	}

	if hasRawDeleteAction("vm-prod vm을 지워줘") {
		t.Fatal("hasRawDeleteAction must not widen affirmative delete vocabulary for 지워줘")
	}
	if hasRawDeleteAction("vm-prod vm을 없애줘") {
		t.Fatal("hasRawDeleteAction must not widen affirmative delete vocabulary for 없애줘")
	}
}

func TestKoreanProtectiveShortNegationAndENNegVerbsMatrixClauseScope(t *testing.T) {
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

	if isCompoundIdentifier("booted.") {
		t.Fatal("expected booted. not to be treated as a compound identifier")
	}
	if isCompoundIdentifier("web.") {
		t.Fatal("expected web. not to be treated as a compound identifier")
	}
	for _, id := range []string{"vm-prod.", "web.02", "web.02."} {
		if !isCompoundIdentifier(id) {
			t.Fatalf("expected %q to be treated as a compound identifier", id)
		}
	}
	if isSubjectlessSegment("web-02를 안 만들고", tctx) {
		t.Fatal("expected segment mentioning web-02 not to be subjectless")
	}
	if !isSubjectlessSegment("안 만들고", tctx) {
		t.Fatal("expected segment without explicit target to be subjectless")
	}
	for _, seg := range []string{
		"prod-core에서는 삭제하지 말고",
		"prod-core에서는 삭제 안 하고",
		"sub-app에서는 삭제하지 말고",
		"prod-core에서 sub-app에서는 삭제하지 않은 채",
		"prod-core에서  sub-app에서는 삭제하지 않은 채",
		"sub-app 서브넷 내에서는 삭제하지 않은 채",
		"sub-app에선 삭제하지 않은 채",
		"prod-core에서 sub-app에선 삭제하지 않은 채",
		"sub-app 서브넷 내에선 삭제하지 않은 채",
		"sub-app 서브넷(10.20.1.0/24) 내에서는 삭제하지 않은 채",
	} {
		if !isSubjectlessSegment(seg, tctx) {
			t.Fatalf("expected locative qualifier segment %q to remain subjectless", seg)
		}
	}
	for _, seg := range []string{
		"app-01을 안 삭제하고",
		"sub-app 서브넷을 삭제하지 말고",
		"prod-core에서 sub-app에서는 app-01을 삭제하지 않은 채",
	} {
		if isSubjectlessSegment(seg, tctx) {
			t.Fatalf("expected segment mentioning target %q not to be subjectless", seg)
		}
	}

	allowedDeleteVMProd := []string{
		"web-02를 안 만들고 vm-prod 삭제",
		"web-02를 안 만들고, vm-prod를 삭제해줘",
		"web-02를 못 만들고 vm-prod 삭제",
		"web-02를 생성하지 않은 채 vm-prod만 삭제",
		"web-02를 생성 안 하고 vm-prod 삭제",
		"web-02를 생성은 안 하고 vm-prod 삭제",
		"fip-2를 발급 안 하고 vm-prod 삭제",
		"fip-2를 할당 안 하고 vm-prod 삭제",
		"vm-prod 삭제 (web-02 안 만들고)",
		"Delete vm-prod without creating web-02.",
		"Delete vm-prod without spinning up web-02.",
		"Delete vm-prod without requesting web-02.",
		"Delete vm-prod without booting web-02.",
		"Delete vm-prod without issuing fip-2.",
		"Delete vm-prod on admin's request",
		"Delete vm-prod after a network issue",
		"Delete vm-prod with no issue",
		"For this issue, delete vm-prod.",
		"Delete vm-prod (do not create a VM named web-02).",
	}
	for _, prompt := range allowedDeleteVMProd {
		if !isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "vm-prod", nil, tctx) {
			t.Fatalf("%q: expected vm-prod confirmed for delete", prompt)
		}
		if isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "web-02", nil, tctx) {
			t.Fatalf("%q: must not confirm web-02 for delete", prompt)
		}
	}

	allowedDeleteApp01 := []string{
		"vm-prod를 안 삭제하고 app-01을 삭제해줘",
		"vm-prod를 삭제하지 않은 채 app-01을 삭제해줘",
		"vm-prod를 삭제하지 않은 채로 app-01을 삭제해줘",
		"vm-prod를 삭제 안 하고 app-01을 삭제해줘",
		"vm-prod를 삭제 안 하시고 app-01을 삭제해줘",
	}
	for _, prompt := range allowedDeleteApp01 {
		if !isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "app-01", nil, tctx) {
			t.Fatalf("%q: expected app-01 confirmed for delete", prompt)
		}
		if isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "vm-prod", nil, tctx) {
			t.Fatalf("%q: must not confirm protected vm-prod for delete", prompt)
		}
		if !isDeleteTargetExplicitlyProhibited(prompt, KindVirtualMachine, []string{"vm-prod"}, tctx) {
			t.Fatalf("%q: expected vm-prod delete explicitly prohibited", prompt)
		}
	}

	blockedDeleteApp01 := []string{
		"안 삭제하고 app-01을 삭제해줘",
		"삭제 안 하고 app-01을 삭제해줘",
		"삭제하지 않은 채 app-01을 삭제해줘",
	}
	for _, prompt := range blockedDeleteApp01 {
		if clauses := splitClausesWithContext(prompt, tctx); len(clauses) != 0 {
			t.Fatalf("%q: expected 0 affirmative clauses, got %#v", prompt, clauses)
		}
		if isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "app-01", nil, tctx) {
			t.Fatalf("%q: must not confirm app-01 for delete under subjectless refusal", prompt)
		}
	}

	delimitedBlocked := []struct {
		prompt            string
		expectZeroClauses bool
	}{
		{"web-02 [안 만들고 vm-prod 삭제]", true},
		{"web-02 \"안 만들고 vm-prod 삭제\"", true},
		{"web-02 (안 만들고 vm-prod 삭제)", true},
	}
	for _, tc := range delimitedBlocked {
		if hard := splitHardClauses(tc.prompt, tctx); len(hard) != 1 {
			t.Fatalf("%q: expected 1 unsplit hard clause inside delimited negation, got %#v", tc.prompt, hard)
		}
		if tc.expectZeroClauses {
			if clauses := splitClausesWithContext(tc.prompt, tctx); len(clauses) != 0 {
				t.Fatalf("%q: expected 0 affirmative clauses inside delimited negation, got %#v", tc.prompt, clauses)
			}
		}
		if bound := extractBoundDeleteTargets(tc.prompt, tctx, nil); len(bound) != 0 {
			t.Fatalf("%q: expected 0 bound delete targets inside delimited negation, got %+v", tc.prompt, bound)
		}
		if isDeleteTargetConfirmedInPrompt(tc.prompt, KindVirtualMachine, "vm-prod", nil, tctx) {
			t.Fatalf("%q: must not confirm vm-prod inside delimited negation", tc.prompt)
		}
	}

	for _, prompt := range []string{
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
	} {
		if !isCreateTargetExplicitlyProhibited(prompt, KindVirtualMachine, []string{"web-02"}, tctx) {
			t.Fatalf("%q: expected web-02 create explicitly prohibited", prompt)
		}
	}

	for _, prompt := range []string{
		"fip-2를 발급 안 하고 vm-prod 삭제",
		"fip-2를 할당 안 하고 vm-prod 삭제",
		"Delete vm-prod without issuing fip-2.",
	} {
		if !isCreateTargetExplicitlyProhibited(prompt, KindFloatingIP, []string{"fip-2"}, tctx) {
			t.Fatalf("%q: expected fip-2 create explicitly prohibited", prompt)
		}
	}

	crossCreatePrompt := "web-02를 안 만들고 web-03을 생성해줘"
	if !isCreateTargetExplicitlyProhibited(crossCreatePrompt, KindVirtualMachine, []string{"web-02"}, tctx) {
		t.Fatalf("%q: expected web-02 create explicitly prohibited", crossCreatePrompt)
	}
	if isCreateTargetExplicitlyProhibited(crossCreatePrompt, KindVirtualMachine, []string{"web-03"}, tctx) {
		t.Fatalf("%q: web-03 create must not be prohibited", crossCreatePrompt)
	}

	subjectlessCreateBlocked := "안 만들고 web-03을 생성해줘"
	if clauses := splitClausesWithContext(subjectlessCreateBlocked, tctx); len(clauses) != 0 {
		t.Fatalf("%q: expected 0 affirmative clauses, got %#v", subjectlessCreateBlocked, clauses)
	}

	donganPrompt := "web-02 VM을 하루 동안 배포하고 vm-prod VM을 삭제해줘"
	donganClauses := splitClausesWithContext(donganPrompt, tctx)
	if len(donganClauses) != 2 {
		t.Fatalf("%q: expected 2 affirmative clauses, got %q", donganPrompt, donganClauses)
	}
	if !isDeleteTargetConfirmedInPrompt(donganPrompt, KindVirtualMachine, "vm-prod", nil, tctx) {
		t.Fatalf("%q: expected vm-prod confirmed for delete alongside CREATE web-02", donganPrompt)
	}
	if reqs := collectRequiredExplicitCreateTargets(donganPrompt, tctx, nil); len(reqs) != 1 || reqs[0].target != "web-02" {
		t.Fatalf("%q: expected required explicit create web-02, got %+v", donganPrompt, reqs)
	}

	for _, prompt := range []string{
		"For this issue, do not create a VM named web-02.",
		"For this issue do not create a VM named web-02.",
		"On admin's request, do not create a VM named web-02.",
		"Network issue, do not create a VM named web-02.",
	} {
		if clauses := splitClausesWithContext(prompt, tctx); len(clauses) != 0 {
			t.Fatalf("%q: expected 0 affirmative clauses, got %#v", prompt, clauses)
		}
		if !isCreateTargetExplicitlyProhibited(prompt, KindVirtualMachine, []string{"web-02"}, tctx) {
			t.Fatalf("%q: expected web-02 create explicitly prohibited", prompt)
		}
	}

	for _, prompt := range []string{
		"For this issue, do not delete vm-prod.",
		"For this issue do not delete vm-prod.",
		"After a network issue, do not delete vm-prod.",
		"Issue #42, do not delete vm-prod.",
		"Boot failure, do not delete vm-prod.",
	} {
		if clauses := splitClausesWithContext(prompt, tctx); len(clauses) != 0 {
			t.Fatalf("%q: expected 0 affirmative clauses, got %#v", prompt, clauses)
		}
		if isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "vm-prod", nil, tctx) {
			t.Fatalf("%q: must not confirm vm-prod for delete", prompt)
		}
		if !isDeleteTargetExplicitlyProhibited(prompt, KindVirtualMachine, []string{"vm-prod"}, tctx) {
			t.Fatalf("%q: expected vm-prod delete explicitly prohibited", prompt)
		}
	}

	unresolvedNegPrompt := "For this issue, do not restart vm-prod."
	if clauses := splitClausesWithContext(unresolvedNegPrompt, tctx); len(clauses) != 0 {
		t.Fatalf("%q: expected 0 affirmative clauses, got %#v", unresolvedNegPrompt, clauses)
	}
	if isDeleteTargetConfirmedInPrompt(unresolvedNegPrompt, KindVirtualMachine, "vm-prod", nil, tctx) {
		t.Fatalf("%q: must not confirm vm-prod for delete", unresolvedNegPrompt)
	}

	for _, prompt := range []string{
		"Network issue (do not create a VM named web-02).",
		"For this issue (do not create a VM named web-02).",
		"Boot failure (do not create a VM named web-02).",
	} {
		if clauses := splitClausesWithContext(prompt, tctx); len(clauses) != 0 {
			t.Fatalf("%q: expected 0 affirmative clauses, got %#v", prompt, clauses)
		}
		if reqs := collectRequiredExplicitCreateTargets(prompt, tctx, nil); len(reqs) != 0 {
			t.Fatalf("%q: expected 0 required create targets, got %+v", prompt, reqs)
		}
		if !isCreateTargetExplicitlyProhibited(prompt, KindVirtualMachine, []string{"web-02"}, tctx) {
			t.Fatalf("%q: expected web-02 create explicitly prohibited", prompt)
		}
	}

	for _, prompt := range []string{
		"Network issue (do not delete vm-prod).",
		"Network issue (do not restart vm-prod).",
	} {
		if clauses := splitClausesWithContext(prompt, tctx); len(clauses) != 0 {
			t.Fatalf("%q: expected 0 affirmative clauses, got %#v", prompt, clauses)
		}
		if isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "vm-prod", nil, tctx) {
			t.Fatalf("%q: must not confirm vm-prod for delete", prompt)
		}
	}

	retainedCreatePrompt := "For this issue, create a VM named web-02."
	if clauses := splitClausesWithContext(retainedCreatePrompt, tctx); len(clauses) != 1 {
		t.Fatalf("%q: expected 1 affirmative clause, got %#v", retainedCreatePrompt, clauses)
	}
	if reqs := collectRequiredExplicitCreateTargets(retainedCreatePrompt, tctx, nil); len(reqs) != 1 || reqs[0].kind != KindVirtualMachine || reqs[0].target != "web-02" {
		t.Fatalf("%q: expected required explicit create VM web-02, got %+v", retainedCreatePrompt, reqs)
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
		if clauses := splitClausesWithContext(prompt, tctx); len(clauses) != 0 {
			t.Fatalf("%q: expected 0 affirmative clauses on tenant/locative subjectless refusal, got %#v", prompt, clauses)
		}
		if isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "vm-prod", nil, tctx) {
			t.Fatalf("%q: must not confirm vm-prod for delete", prompt)
		}
	}

	locativeCreateBlocked := "prod-core에서는 안 만들고 web-03을 생성해줘"
	if clauses := splitClausesWithContext(locativeCreateBlocked, tctx); len(clauses) != 0 {
		t.Fatalf("%q: expected 0 affirmative clauses on tenant subjectless create refusal, got %#v", locativeCreateBlocked, clauses)
	}

	for _, prompt := range []string{
		"app-01을 안 삭제하고 vm-prod를 삭제해줘",
		"prod-core에서는 app-01을 삭제하지 말고 vm-prod를 삭제해줘",
		"prod-core에서 sub-app에서는 app-01을 삭제하지 않은 채 vm-prod를 삭제해줘",
		"sub-app 서브넷 내에서는 app-01을 삭제 안 하고 vm-prod를 삭제해줘",
		"sub-app에선 app-01을 삭제하지 않은 채 vm-prod를 삭제해줘",
	} {
		if !isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "vm-prod", nil, tctx) {
			t.Fatalf("%q: expected vm-prod confirmed for delete", prompt)
		}
		if isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "app-01", nil, tctx) {
			t.Fatalf("%q: must not confirm protected app-01 for delete", prompt)
		}
		if !isDeleteTargetExplicitlyProhibited(prompt, KindVirtualMachine, []string{"app-01"}, tctx) {
			t.Fatalf("%q: expected app-01 delete explicitly prohibited", prompt)
		}
	}
}
