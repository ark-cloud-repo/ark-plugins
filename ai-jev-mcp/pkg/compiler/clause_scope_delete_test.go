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

func TestSplitClausesKoreanNegatedDesireAndProgressiveGuards(t *testing.T) {
	tctx := testDeleteBindingTenantContext()

	clausesRef := splitClausesWithContext("vm-ref 참고해서 vm-new 생성해줘", tctx)
	if len(clausesRef) != 1 {
		t.Fatalf("expected 1 clause for 참고해서, got %#v", clausesRef)
	}

	clausesProhib := splitClausesWithContext("새 VPC를 만들지 말고 app-sub 서브넷만 생성해줘", tctx)
	if len(clausesProhib) != 1 || clausesProhib[0] != "app-sub 서브넷만 생성해줘" {
		t.Fatalf("expected only affirmative subnet clause, got %#v", clausesProhib)
	}

	negatedDesirePrompts := []string{
		"prod-vpc VPC(10.40.0.0/16)를 만들고 싶지 않으니 web-02 VM만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 싶지 않고 web-02 VM만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 추가하고 싶지 않고 web-02 VM만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 싶지도 않고, web-02 VM만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 싶지도 않고 web-02 VM만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 생성하고 싶지도 않아서, web-02 VM만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고싶지도 않아서 web-02 VM만 생성해줘",
	}
	for _, prompt := range negatedDesirePrompts {
		clausesNeg := splitClausesWithContext(prompt, tctx)
		if len(clausesNeg) != 1 || clausesNeg[0] != "web-02 VM만 생성해줘" {
			t.Fatalf("%q: expected only web-02 affirmative clause, got %#v", prompt, clausesNeg)
		}
	}

	progRefPrompts := []string{
		"prod-vpc VPC(10.40.0.0/16)를 만들고 있던 예시를 참조해서 app-sub 서브넷(10.40.1.0/24)을 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 있는 예시를 비교해서 app-sub 서브넷(10.40.1.0/24)을 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 있던 예시를 참조해서 web-02 VM을 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 계신 예시를 참조해서 app-sub 서브넷(10.40.1.0/24)을 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 계신 문서를 참조해서 app-sub 서브넷(10.40.1.0/24)을 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 계신 예시를 비교해서 app-sub 서브넷(10.40.1.0/24)을 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 있는데, app-sub 서브넷(10.40.1.0/24)을 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 있는데요, app-sub 서브넷(10.40.1.0/24)을 생성해줘",
		"`prod-vpc`를 만들고 있는데요, app-sub 서브넷(10.40.1.0/24)을 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 있거든요, app-sub 서브넷(10.40.1.0/24)을 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 계신데, app-sub 서브넷(10.40.1.0/24)을 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 계신데요, app-sub 서브넷(10.40.1.0/24)을 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 계시는 중인데, app-sub 서브넷(10.40.1.0/24)을 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 계셨던 예시를 참조해서 app-sub 서브넷(10.40.1.0/24)을 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 있고, app-sub 서브넷(10.40.1.0/24)을 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 추가하고 있는데, app-sub 서브넷(10.40.1.0/24)을 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 직접 만들고 있는데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 지금 직접 만들고 계신데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고계신데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 직접 만들고있는데요 app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 지금 직접 만들고 계신데 app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod 만들고 있는데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod(10.40.0.0/16)를 만들고 계신데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod를 만들고 있는데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod(10.40.0.0/16) 만들고 있는데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod를 만드시고 계신데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"새 환경 만들고 있는데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
	}
	for _, prompt := range progRefPrompts {
		clausesProg := splitClausesWithContext(prompt, tctx)
		if len(clausesProg) != 1 {
			t.Fatalf("%q: expected single clause without splitting on progressive clause, got %#v", prompt, clausesProg)
		}
		if !hasProgressiveActionAmbiguity(prompt) {
			t.Fatalf("%q: expected hasProgressiveActionAmbiguity=true", prompt)
		}
	}

	for _, posPrompt := range []string{
		"prod-vpc VPC를 생성하고 내부에 있는 app-sub 서브넷을 삭제해줘",
		"prod-vpc VPC를 생성하고 이미 있는 app-sub 서브넷을 삭제해줘",
		"prod-vpc VPC를 생성하고 보안용 app-sub 서브넷을 생성해줘",
	} {
		if hasProgressiveActionAmbiguity(posPrompt) {
			t.Fatalf("%q: expected hasProgressiveActionAmbiguity=false", posPrompt)
		}
		clausesPos := splitClausesWithContext(posPrompt, tctx)
		if len(clausesPos) != 2 {
			t.Fatalf("%q: expected 2 affirmative clauses, got %#v", posPrompt, clausesPos)
		}
	}
}
