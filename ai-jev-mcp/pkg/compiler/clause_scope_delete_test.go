package compiler

import (
	"fmt"
	"strings"
	"testing"
)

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

func testENDeleteGrammarTenantContext() *TenantContext {
	return &TenantContext{
		TenantID: "prod-core",
		VPCs: []VPCContext{
			{ID: "vpc-main", Name: "vpc-main", CIDRBlock: "10.20.0.0/16"},
		},
		Subnets: []SubnetContext{
			{ID: "sub-app", Name: "sub-app", VPCID: "vpc-main", CIDRBlock: "10.20.1.0/24", VLANID: 101},
			{ID: "sub-db", Name: "sub-db", VPCID: "vpc-main", CIDRBlock: "10.20.2.0/24", VLANID: 102},
		},
		Volumes: []VolumeContext{
			{ID: "app-01", Name: "app-01", PoolName: "ceph-nvme", SizeGiB: 20},
			{ID: "vol-1", Name: "vol-1", PoolName: "ceph-nvme", SizeGiB: 20},
		},
		Workloads: []WorkloadContext{
			{
				ID:        "vm-prod",
				Name:      "vm-prod",
				Kind:      KindVirtualMachine,
				VCPU:      4,
				MemoryMiB: 8192,
				SubnetID:  "sub-app",
				IPAddress: "10.20.1.10",
				NICs: []NICContext{
					{NICName: "eth0", SubnetID: "sub-app", IPAddress: "10.20.1.10", FloatingIP: "203.0.113.10"},
				},
				Volumes: []VolumeContext{
					{ID: "vol-1", Name: "vol-1", PoolName: "ceph-nvme", SizeGiB: 20},
				},
			},
			{
				ID:        "app-01",
				Name:      "app-01",
				Kind:      KindVirtualMachine,
				VCPU:      2,
				MemoryMiB: 4096,
				SubnetID:  "sub-app",
				IPAddress: "10.20.1.11",
				NICs: []NICContext{
					{NICName: "eth0", SubnetID: "sub-app", IPAddress: "10.20.1.11", FloatingIP: "203.0.113.11"},
				},
			},
			{
				ID:        "k8s-nodes",
				Name:      "k8s-nodes",
				Kind:      KindVirtualMachine,
				VCPU:      4,
				MemoryMiB: 8192,
				SubnetID:  "sub-app",
				IPAddress: "10.20.1.12",
				NICs: []NICContext{
					{NICName: "eth0", SubnetID: "sub-app", IPAddress: "10.20.1.12", FloatingIP: "203.0.113.12"},
				},
			},
			{
				ID:        "pod-edge",
				Name:      "pod-edge",
				Kind:      KindPod,
				VCPU:      1,
				MemoryMiB: 1024,
				SubnetID:  "sub-app",
				IPAddress: "10.20.1.13",
				NICs: []NICContext{
					{NICName: "eth0", SubnetID: "sub-app", IPAddress: "10.20.1.13", FloatingIP: "203.0.113.13"},
				},
			},
		},
	}
}

func TestFoundationFIPPossessiveVerbsB2A1b1a1aClauseScope(t *testing.T) {
	tctx := testENDeleteGrammarTenantContext()

	possessiveBlocked := []struct {
		prompt   string
		checkVol string
	}{
		{"Delete vm-prod (primary) high availability production database backup replica virtual machine's disk", ""},
		{"Delete VM vm-prod (primary) high availability production database backup replica virtual machine's disk", ""},
		{"Delete vm-prod (primary) tier-1 az-2 active/standby canary release high availability production database backup replica virtual machine's disk", ""},
		{"Delete VM vm-prod (primary)'s volume vol-1", "vol-1"},
		{"Delete VM vm-prod (primary)’s volume vol-1", "vol-1"},
		{"Delete VM vm-prod 's disk", ""},
		{"Delete VM vm-prod ’s disk", ""},
		{"Delete VM vm-prod (primary) 's disk", ""},
		{"Delete VM vm-prod [primary]'s disk", ""},
		{"Delete VM vm-prod (primary) 's volume vol-1", "vol-1"},
		{"Delete VM vm-prod [primary]'s volume vol-1", "vol-1"},
		{"Delete vm-prod VM's volume vol-1", "vol-1"},
		{"Delete vm-prod VM (primary)'s volume vol-1", "vol-1"},
		{"Delete vm-prod 's disk", ""},
		{"Delete vm-prod (primary) server's disk", ""},
		{"Delete vm-prod (primary) virtual machine's disk", ""},
		{"Delete vm-prod [primary] virtual machine's disk", ""},
		{"Delete vm-prod (primary) virtual machine’s volume vol-1", "vol-1"},
		{"Delete VM vm-prod (primary) virtual machine's disk", ""},
		{"Delete VM vm-prod [primary] virtual machine's volume vol-1", "vol-1"},
		{"Delete vm-prod (primary) virtual machine 's disk", ""},
		{"Delete vm-prod (primary) virtual machine (v2)'s disk", ""},
		{"Delete vm-prod virtual machine’s disk", ""},
		{"Delete vm-prod primary virtual machine's disk", ""},
		{"Delete vm-prod (primary) database server's disk", ""},
		{"Delete vm-prod (primary) virtual machines' disk", ""},
		{"Delete vm-prod (delete app-01 virtual machine's disk)", ""},
		{"Delete VM vm-prod's volume vol-1", "vol-1"},
		{"Delete vm-prod server's disk", ""},
		{"Delete VM vm-prod\u00a0’s disk", ""},
		{"Delete VM vm-prod (primary) virtual\u00a0machine’s disk", ""},
		{`Delete VM vm-prod (primary) "blue" server’s disk`, ""},
		{"Delete VM vm-prod (primary) 서울 server’s disk", ""},
		{"Delete VM vm-prod (primary) “blue” server’s disk", ""},
		{"Delete VM vm-prod (primary) 'blue' server’s disk", ""},
		{`Delete VM vm-prod (primary) "blue"’s disk`, ""},
		{`Delete VM vm-prod (primary) "nodes"' disk`, ""},
		{"Delete VM vm-prod (primary) #1 server’s disk", ""},
		{`Delete VM vm-prod (primary) "unclosed server’s disk`, ""},
		{`Delete VM vm-prod "delete vm app-01 virtual machine's disk" on admin's request`, ""},
		{"Delete VM vm-prod (primary)) virtual machine's disk", ""},
		{"Delete VM vm-prod (primary)] server's disk", ""},
		{"Delete VM vm-prod (primary)） server's disk", ""},
		{"Delete VM vm-prod (primary)} server's disk", ""},
		{"Delete VM vm-prod) server's disk", ""},
		{`Delete VM vm-prod "(primary") server's disk`, ""},
		{`Delete VM vm-prod ("primary)" server's disk`, ""},
		{`Delete VM vm-prod (primary) "a 'b" ' server's disk`, ""},
		{"((Delete VM vm-prod))'s disk", ""},
		{`"(Delete VM vm-prod" server's disk)`, ""},
		{`("Delete VM vm-prod) server's disk"`, ""},
		{`"'Delete VM vm-prod" server's disk'`, ""},
		{"((Delete VM vm-prod nodes))' disk", ""},
		{"(Delete VM vm-prod nodes) ' disk", ""},
		{"Delete VM vm-prod ((nodes))' disk 'ok'", ""},
		{"(Delete VM vm-prod) server's disk", ""},
		{"(Delete VM vm-prod) virtual machine's disk", ""},
		{"[Delete VM vm-prod] server's disk", ""},
		{`"Delete VM vm-prod" server's disk`, ""},
		{"'Delete VM vm-prod' server's disk", ""},
		{"“Delete VM vm-prod” server's disk", ""},
		{"(Delete VM vm-prod) servers' disk", ""},
		{"((Delete VM vm-prod)) machines' disk", ""},
		{`("Delete VM vm-prod") servers' disk`, ""},
		{`("Delete VM vm-prod nodes") ' disk`, ""},
	}
	for _, tc := range possessiveBlocked {
		if bound := extractBoundDeleteTargets(tc.prompt, tctx, nil); len(bound) != 0 {
			t.Fatalf("%q: expected zero bound delete targets, got %+v", tc.prompt, bound)
		}
		if isDeleteTargetConfirmedInPrompt(tc.prompt, KindVirtualMachine, "vm-prod", nil, tctx) {
			t.Fatalf("%q: must not confirm DELETE VM vm-prod", tc.prompt)
		}
		if isDeleteTargetConfirmedInPrompt(tc.prompt, KindVirtualMachine, "app-01", nil, tctx) {
			t.Fatalf("%q: must not confirm DELETE VM app-01", tc.prompt)
		}
		if isDeleteTargetConfirmedInPrompt(tc.prompt, KindFloatingIP, "203.0.113.10", map[string]any{"floating_ip": "203.0.113.10", "workload_id": "vm-prod"}, tctx) {
			t.Fatalf("%q: must not confirm DELETE FLOATING_IP", tc.prompt)
		}
		if tc.checkVol != "" && isDeleteTargetConfirmedInPrompt(tc.prompt, KindVolume, tc.checkVol, nil, tctx) {
			t.Fatalf("%q: must not confirm DELETE VOLUME %s", tc.prompt, tc.checkVol)
		}
	}

	g0AndBanBlocked := []string{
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
		"Delete VM vm-prod at 203.0.113.10:443-445",
		"Delete VM vm-prod (only 203.0.113.10:443-445)",
		"Delete VM vm-prod (only 203.0.113.10:https)",
		"Delete VM vm-prod at 203.0.113.10:8080_alt",
		"Delete VM vm-prod at 203.0.113.10:foo",
		"Delete VM vm-prod (only 203.0.113.10:443-445/tcp)",
	}
	fipEndChecks := []struct {
		prompt string
		want   int
	}{
		{"Delete VM vm-prod at 203.0.113.10:443", len("Delete VM vm-prod at 203.0.113.10")},
		{"Delete VM vm-prod (only 203.0.113.10:443)", len("Delete VM vm-prod (only 203.0.113.10")},
		{"Delete VM vm-prod only floating\u00a0IP", len("Delete VM vm-prod only floating\u00a0IP")},
		{"Delete VM vm-prod 203.0.113.10:443/health", len("Delete VM vm-prod 203.0.113.10")},
		{"Delete VM vm-prod 203.0.113.10: only that", len("Delete VM vm-prod 203.0.113.10")},
		{"Delete VM vm-prod only 공인\u00a0IP", len("Delete VM vm-prod only 공인\u00a0IP")},
		{"Delete VM vm-prod only floating\u3000IP", len("Delete VM vm-prod only floating\u3000IP")},
		{"Delete VM vm-prod at 203.0.113.10:443-445", len("Delete VM vm-prod at 203.0.113.10")},
		{"Delete VM vm-prod (only 203.0.113.10:443-445)", len("Delete VM vm-prod (only 203.0.113.10")},
		{"Delete VM vm-prod (only 203.0.113.10:https)", len("Delete VM vm-prod (only 203.0.113.10")},
		{"Delete VM vm-prod at 203.0.113.10:8080_alt", len("Delete VM vm-prod at 203.0.113.10")},
		{"Delete VM vm-prod at 203.0.113.10:foo", len("Delete VM vm-prod at 203.0.113.10")},
		{"Delete VM vm-prod at 255.255.255.255:443-445", len("Delete VM vm-prod at 255.255.255.255")},
	}
	for _, tc := range fipEndChecks {
		if got := earliestFIPOrLiteralIPEnd(tc.prompt); got != tc.want {
			t.Fatalf("%q: expected earliestFIPOrLiteralIPEnd=%d, got %d", tc.prompt, tc.want, got)
		}
	}
	for _, prompt := range g0AndBanBlocked {
		if bound := extractBoundDeleteTargets(prompt, tctx, nil); len(bound) != 0 {
			t.Fatalf("%q: expected zero bound delete targets, got %+v", prompt, bound)
		}
		if isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "vm-prod", nil, tctx) {
			t.Fatalf("%q: must not confirm DELETE VM vm-prod", prompt)
		}
		if isDeleteTargetConfirmedInPrompt(prompt, KindFloatingIP, "203.0.113.10", map[string]any{"floating_ip": "203.0.113.10", "workload_id": "vm-prod"}, tctx) {
			t.Fatalf("%q: must not confirm DELETE FLOATING_IP", prompt)
		}
		if isDeleteTargetConfirmedInPrompt(prompt, KindVolume, "vol-1", nil, tctx) {
			t.Fatalf("%q: must not confirm DELETE VOLUME vol-1", prompt)
		}
	}

	expandedPositivePrompts := []struct {
		prompt string
		kind   string
		target string
	}{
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
	for _, tc := range expandedPositivePrompts {
		bound := extractBoundDeleteTargets(tc.prompt, tctx, nil)
		if len(bound) != 1 || bound[0].Kind != tc.kind || bound[0].Target != tc.target {
			t.Fatalf("%q: expected bound %s %s, got %+v", tc.prompt, tc.kind, tc.target, bound)
		}
		if !isDeleteTargetConfirmedInPrompt(tc.prompt, tc.kind, tc.target, nil, tctx) {
			t.Fatalf("%q: expected confirmed %s %s in Phase 3", tc.prompt, tc.kind, tc.target)
		}
	}

	positiveVMControls := []struct {
		prompt string
		target string
	}{
		{"Delete vm-prod on admin's request", "vm-prod"},
		{"Delete VM vm-prod (primary) on admin's request", "vm-prod"},
		{"Delete vm-prod (primary) virtual machine on admin's request", "vm-prod"},
		{"Delete vm-prod (primary) high availability production database backup replica virtual machine on admin's request", "vm-prod"},
		{"Delete vm-prod with no issue", "vm-prod"},
		{"Delete vm-prod, for the release", "vm-prod"},
		{"For this issue, delete vm-prod.", "vm-prod"},
		{"Delete VM vm-prod", "vm-prod"},
		{"Delete VM app-01 (keep attached volume app-01)", "app-01"},
		{"Delete vm-prod (do not create a VM named web-02).", "vm-prod"},
		{`Delete VM vm-prod (primary) "blue" on admin's request`, "vm-prod"},
		{"Delete VM vm-prod (primary) virtual\u00a0machine on admin's request", "vm-prod"},
		{"(Delete VM vm-prod (primary))", "vm-prod"},
		{"Delete VM vm-prod ((primary)) on admin's request", "vm-prod"},
		{"Delete VM vm-prod [(primary)] on admin's request", "vm-prod"},
		{"Delete VM vm-prod (（primary）) on admin's request", "vm-prod"},
		{"(Delete VM vm-prod)", "vm-prod"},
		{`"Delete VM vm-prod"`, "vm-prod"},
		{"(Delete VM vm-prod) on admin's request", "vm-prod"},
		{"(Delete VM vm-prod), then check the server's disk", "vm-prod"},
	}
	for _, tc := range positiveVMControls {
		if !isDeleteTargetConfirmedInPrompt(tc.prompt, KindVirtualMachine, tc.target, nil, tctx) {
			t.Fatalf("%q: expected DELETE VM %s confirmed", tc.prompt, tc.target)
		}
	}
	if clauses := splitClausesWithContext("Delete vm-prod, for the release", tctx); len(clauses) != 1 || clauses[0] != "Delete vm-prod, for the release" {
		t.Fatalf("expected unsplit noun-homonym clause, got %#v", clauses)
	}
	if gotKOFIP := extractBoundDeleteTargets("vm-prod의 플로팅 IP 삭제해줘", tctx, nil); len(gotKOFIP) != 1 || gotKOFIP[0].Kind != KindFloatingIP || gotKOFIP[0].Target != "vm-prod" {
		t.Fatalf("expected independently bound KO FIP delete target vm-prod, got %+v", gotKOFIP)
	}
	if !isDeleteTargetConfirmedInPrompt("vm-prod의 플로팅 IP 삭제해줘", KindFloatingIP, "vm-prod", map[string]any{"floating_ip": "203.0.113.10", "workload_id": "vm-prod"}, tctx) {
		t.Fatal("expected KO FIP prompt confirmed for vm-prod")
	}
}

func TestENPossessiveScanLinear(t *testing.T) {
	tctx := testENDeleteGrammarTenantContext()
	for _, n := range []int{200, 800} {
		rep := "delete vm-a " + strings.Repeat("canary release ", n) + "virtual machine's disk"
		if bound := extractBoundDeleteTargets(rep, nil, nil); len(bound) != 0 {
			t.Fatalf("n=%d: expected long modifier chain with possessive rejected, got %+v", n, bound)
		}
		repBare := strings.Repeat("delete vm-a release ", n)
		spanIdxBare := buildBalancedSpanIndex(repBare)
		var curBare enPossessiveCursor
		const bareSeg = "delete vm-a release "
		const bareMatchLen = len("delete vm-a")
		const bareTargetOff = len("delete ")
		for i := 0; i < n; i++ {
			base := i * len(bareSeg)
			key := spanIdxBare.scopeKey(base + bareMatchLen)
			found, nextNoPoss := scanENPossessiveAfterMatchWithIndex(repBare, spanIdxBare, base+bareTargetOff, base+bareMatchLen, base+bareMatchLen, curBare.get(key))
			if found {
				t.Fatalf("n=%d i=%d: unexpected possessive in repeated non-possessive match", n, i)
			}
			curBare.advance(key, nextNoPoss)
		}
	}
	longPrepControl := "Delete vm-prod (primary) high availability production database backup replica virtual machine on admin's request"
	if !isDeleteTargetConfirmedInPrompt(longPrepControl, KindVirtualMachine, "vm-prod", nil, tctx) {
		t.Fatalf("%q: expected preposition barrier to preserve vm-prod", longPrepControl)
	}
	for _, n := range []int{100, 200, 400, 800, 1600} {
		const nestSeg = "release vm-a ("
		const nestMatchLen = len("release vm-a")
		const nestTargetOff = len("release ")
		nested := strings.Repeat(nestSeg, n) + strings.Repeat(")", n)
		nestIdx := buildBalancedSpanIndex(nested)
		var nestCur enPossessiveCursor
		for i := 0; i < n; i++ {
			base := i * len(nestSeg)
			key := nestIdx.scopeKey(base + nestMatchLen)
			found, nextNoPoss := scanENPossessiveAfterMatchWithIndex(nested, nestIdx, base+nestTargetOff, base+nestMatchLen, base+nestMatchLen, nestCur.get(key))
			if found {
				t.Fatalf("nested n=%d i=%d: unexpected possessive", n, i)
			}
			nestCur.advance(key, nextNoPoss)
		}
		nestedPoss := nested + "'s disk"
		if bound := extractBoundDeleteTargets(nestedPoss, nil, nil); len(bound) != 0 {
			t.Fatalf("nestedPoss n=%d: expected zero bound targets, got %+v", n, bound)
		}
		nestedPossNP := nested + " server's disk"
		if bound := extractBoundDeleteTargets(nestedPossNP, nil, nil); len(bound) != 0 {
			t.Fatalf("nestedPossNP n=%d: expected zero bound targets, got %+v", n, bound)
		}
		nestedReq := nested + " on admin's request"
		nestReqIdx := buildBalancedSpanIndex(nestedReq)
		var nestReqCur enPossessiveCursor
		for i := 0; i < n; i++ {
			base := i * len(nestSeg)
			key := nestReqIdx.scopeKey(base + nestMatchLen)
			found, nextNoPoss := scanENPossessiveAfterMatchWithIndex(nestedReq, nestReqIdx, base+nestTargetOff, base+nestMatchLen, base+nestMatchLen, nestReqCur.get(key))
			if found {
				t.Fatalf("nestedReq n=%d i=%d: unexpected possessive", n, i)
			}
			nestReqCur.advance(key, nextNoPoss)
		}
		const sibSeg = "(release vm-a) "
		siblings := strings.Repeat(sibSeg, n)
		sibIdx := buildBalancedSpanIndex(siblings)
		var sibCur enPossessiveCursor
		for i := 0; i < n; i++ {
			base := i*len(sibSeg) + 1
			key := sibIdx.scopeKey(base + nestMatchLen)
			found, nextNoPoss := scanENPossessiveAfterMatchWithIndex(siblings, sibIdx, base+nestTargetOff, base+nestMatchLen, base+nestMatchLen, sibCur.get(key))
			if found {
				t.Fatalf("siblings n=%d i=%d: unexpected possessive", n, i)
			}
			sibCur.advance(key, nextNoPoss)
		}
		siblingsPoss := siblings + "server's disk"
		if bound := extractBoundDeleteTargets(siblingsPoss, nil, nil); len(bound) != 0 {
			t.Fatalf("siblingsPoss n=%d: expected zero bound targets, got %+v", n, bound)
		}
	}
	for _, crossScope := range []string{
		"(Delete VM vm-1) (Delete VM vm-2 server's disk)",
		"((Delete VM vm-1)) ((Delete VM vm-2 server's disk))",
		`("Delete VM vm-1" "Delete VM vm-2 server's disk")`,
	} {
		if bound := extractBoundDeleteTargets(crossScope, nil, nil); len(bound) != 0 {
			t.Fatalf("%q: expected zero bound targets (no cross-scope cursor bleed), got %+v", crossScope, bound)
		}
	}
	matchedStraySample := "(primary))]}）"
	matchedStrayIdx := buildBalancedSpanIndex(matchedStraySample)
	matchedClosePos := strings.IndexByte(matchedStraySample, ')')
	if !matchedStrayIdx.isClosingBracket(matchedClosePos) {
		t.Fatalf("%q: expected matched closer at pos=%d", matchedStraySample, matchedClosePos)
	}
	for pos := matchedClosePos + 1; pos < len(matchedStraySample); pos++ {
		if matchedStrayIdx.isClosingBracket(pos) {
			t.Fatalf("%q: expected stray closer false at pos=%d", matchedStraySample, pos)
		}
	}
	outerSample := "(Delete VM vm-prod (primary))"
	outerIdx := buildBalancedSpanIndex(outerSample)
	outerMatchEnd := len("(Delete VM vm-prod")
	innerClose := strings.IndexByte(outerSample, ')')
	outerClose := len(outerSample) - 1
	if outerIdx.isClosingBracketForScope(innerClose, outerMatchEnd) {
		t.Fatalf("%q: inner closer at %d must not close outer scope", outerSample, innerClose)
	}
	if !outerIdx.isClosingBracketForScope(outerClose, outerMatchEnd) {
		t.Fatalf("%q: outer closer at %d must close outer scope", outerSample, outerClose)
	}
	crossedParenSample := `Delete VM vm-prod "(primary")`
	crossedParenIdx := buildBalancedSpanIndex(crossedParenSample)
	crossedMatchEnd := len("Delete VM vm-prod")
	crossedParenClose := len(crossedParenSample) - 1
	if !crossedParenIdx.isClosingBracket(crossedParenClose) {
		t.Fatalf("%q: expected matched closing bracket at %d", crossedParenSample, crossedParenClose)
	}
	if crossedParenIdx.isClosingBracketForScope(crossedParenClose, crossedMatchEnd) {
		t.Fatalf("%q: inner closing bracket at %d must not close outer scope", crossedParenSample, crossedParenClose)
	}
	crossedQuoteBracketSample := `Delete VM vm-prod ("primary)"`
	crossedQBIdx := buildBalancedSpanIndex(crossedQuoteBracketSample)
	crossedQBMatchEnd := len("Delete VM vm-prod")
	crossedQBQuotePos := len(crossedQuoteBracketSample) - 1
	if !crossedQBIdx.isClosingQuote(crossedQBQuotePos) {
		t.Fatalf("%q: expected matched closing quote at %d", crossedQuoteBracketSample, crossedQBQuotePos)
	}
	if crossedQBIdx.isClosingQuoteForScope(crossedQBQuotePos, crossedQBMatchEnd) {
		t.Fatalf("%q: inner closing quote at %d must not close outer scope", crossedQuoteBracketSample, crossedQBQuotePos)
	}
	crossedOuterQuoteSample := `"(Delete VM vm-prod" server's disk)`
	crossedOuterQuoteIdx := buildBalancedSpanIndex(crossedOuterQuoteSample)
	crossedOuterQuoteMatchEnd := len(`"(Delete VM vm-prod`)
	crossedOuterQuotePos := len(`"(Delete VM vm-prod`)
	if crossedOuterQuoteIdx.isClosingQuoteForScope(crossedOuterQuotePos, crossedOuterQuoteMatchEnd) {
		t.Fatalf("%q: crossed quote closer at %d must not close outer bracket scope", crossedOuterQuoteSample, crossedOuterQuotePos)
	}
	crossedOuterBracketSample := `("Delete VM vm-prod) server's disk"`
	crossedOuterBracketIdx := buildBalancedSpanIndex(crossedOuterBracketSample)
	crossedOuterBracketMatchEnd := len(`("Delete VM vm-prod`)
	crossedOuterBracketPos := len(`("Delete VM vm-prod`)
	if crossedOuterBracketIdx.isClosingBracketForScope(crossedOuterBracketPos, crossedOuterBracketMatchEnd) {
		t.Fatalf("%q: crossed bracket closer at %d must not close outer quote scope", crossedOuterBracketSample, crossedOuterBracketPos)
	}
	crossedNestedQuoteSample := `"'Delete VM vm-prod" server's disk'`
	crossedNestedQuoteIdx := buildBalancedSpanIndex(crossedNestedQuoteSample)
	crossedNestedQuoteMatchEnd := len(`"'Delete VM vm-prod`)
	crossedNestedQuotePos := len(`"'Delete VM vm-prod`)
	if crossedNestedQuoteIdx.isClosingQuoteForScope(crossedNestedQuotePos, crossedNestedQuoteMatchEnd) {
		t.Fatalf("%q: crossed double quote closer at %d must not close outer single-quote scope", crossedNestedQuoteSample, crossedNestedQuotePos)
	}
	balancedBracketSample := "(Delete VM vm-prod)"
	balancedBracketIdx := buildBalancedSpanIndex(balancedBracketSample)
	if !balancedBracketIdx.isClosingBracketForScope(len(balancedBracketSample)-1, len("(Delete VM vm-prod")) {
		t.Fatalf("%q: expected balanced closing bracket for scope", balancedBracketSample)
	}
	balancedQuoteSample := `"Delete VM vm-prod"`
	balancedQuoteIdx := buildBalancedSpanIndex(balancedQuoteSample)
	if !balancedQuoteIdx.isClosingQuoteForScope(len(balancedQuoteSample)-1, len(`"Delete VM vm-prod`)) {
		t.Fatalf("%q: expected balanced closing quote for scope", balancedQuoteSample)
	}
	spanSamples := []string{
		"(a [b) c]",
		"([ (ok) )]",
		"((nodes))",
		"(a (b) c)",
		"(a (b [c) d)",
		"( [a] (ok) ",
		"((a [b]) (nodes))",
	}
	for _, sample := range spanSamples {
		spanIdx := buildBalancedSpanIndex(sample)
		for pos := 0; pos < len(sample); pos++ {
			wantEnd, wantLastS, wantOK := skipBalancedBracketSpan(sample, pos)
			gotEnd, gotLastS, gotOK := spanIdx.lookupBracket(pos)
			if gotEnd != wantEnd || gotLastS != wantLastS || gotOK != wantOK {
				t.Fatalf("%q pos=%d: spanIdx=(%d,%t,%t) != skipBalanced=(%d,%t,%t)", sample, pos, gotEnd, gotLastS, gotOK, wantEnd, wantLastS, wantOK)
			}
		}
	}
}

func BenchmarkENPossessiveScanNested(b *testing.B) {
	const seg = "release vm-a ("
	const matchLen = len("release vm-a")
	const targetOff = len("release ")
	for _, n := range []int{100, 200, 400, 800, 1600} {
		nested := strings.Repeat(seg, n) + strings.Repeat(")", n)
		matches := make([][4]int, n)
		for i := 0; i < n; i++ {
			base := i * len(seg)
			matches[i] = [4]int{base, base + matchLen, base + targetOff, base + matchLen}
		}
		b.Run(fmt.Sprintf("n_%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				spanIdx := buildBalancedSpanIndex(nested)
				var cursor enPossessiveCursor
				for _, m := range matches {
					key := spanIdx.scopeKey(m[1])
					found, nextNoPoss := scanENPossessiveAfterMatchWithIndex(nested, spanIdx, m[2], m[3], m[1], cursor.get(key))
					if found {
						b.Fatal("unexpected possessive")
					}
					cursor.advance(key, nextNoPoss)
				}
			}
		})
	}
}

func TestEarliestFIPOrLiteralIPEndMalformedScaling(t *testing.T) {
	validCases := []struct {
		input string
		want  int
	}{
		{"Delete 203.0.113.10", len("Delete 203.0.113.10")},
		{"Delete 2001:db8::1/128", len("Delete 2001:db8::1/128")},
		{strings.Repeat(":", 1000) + "203.0.113.10", 1000 + len("203.0.113.10")},
		{strings.Repeat(":", 1000) + "2001:db8::1", 1000 + len("2001:db8::1")},
		{strings.Repeat(":", 1000) + "203.0.113.10:443", 1000 + len("203.0.113.10")},
		{"[::1]:80/123", len("[::1")},
		{"Delete VM vm-prod at 203.0.113.10:443", len("Delete VM vm-prod at 203.0.113.10")},
		{"Delete VM vm-prod (only 203.0.113.10:443)", len("Delete VM vm-prod (only 203.0.113.10")},
		{"Delete VM vm-prod only floating\u00a0IP", len("Delete VM vm-prod only floating\u00a0IP")},
		{"Delete VM vm-prod only 공인\u00a0IP", len("Delete VM vm-prod only 공인\u00a0IP")},
		{strings.Repeat(":", 1000) + "203.0.113.10:443-445", 1000 + len("203.0.113.10")},
		{strings.Repeat(":", 1000) + "203.0.113.10:https", 1000 + len("203.0.113.10")},
		{"Delete VM vm-prod at 203.0.113.10:443-445", len("Delete VM vm-prod at 203.0.113.10")},
		{"Delete VM vm-prod (only 203.0.113.10:443-445)", len("Delete VM vm-prod (only 203.0.113.10")},
		{"Delete VM vm-prod (only 203.0.113.10:https)", len("Delete VM vm-prod (only 203.0.113.10")},
		{"Delete VM vm-prod at 203.0.113.10:8080_alt", len("Delete VM vm-prod at 203.0.113.10")},
		{"Delete VM vm-prod at 203.0.113.10:foo", len("Delete VM vm-prod at 203.0.113.10")},
		{"Delete VM vm-prod at 255.255.255.255:443-445", len("Delete VM vm-prod at 255.255.255.255")},
	}
	for _, tc := range validCases {
		if got := earliestFIPOrLiteralIPEnd(tc.input); got != tc.want {
			t.Fatalf("input len=%d: expected earliestFIPOrLiteralIPEnd=%d, got %d", len(tc.input), tc.want, got)
		}
	}
	for _, badIP := range []string{
		"1.2.3.4.5:443",
		"1.2.3.4.5:443-445",
		"1.2.3.4.5:https",
		"255.255.255.2550:443-445",
		"a.203.0.113.10:443-445",
	} {
		if got := earliestFIPOrLiteralIPEnd(badIP); got != -1 {
			t.Fatalf("%q: expected earliestFIPOrLiteralIPEnd=-1, got %d", badIP, got)
		}
	}
	for _, n := range []int{1000, 2000, 4000, 8000} {
		for _, mal := range []string{
			strings.Repeat(":", n) + "z",
			strings.Repeat("a:", n/2) + "z",
			strings.Repeat("1.", n/2) + "z",
			strings.Repeat("203.0.113.", n/10) + "/99999",
		} {
			if got := earliestFIPOrLiteralIPEnd(mal); got != -1 {
				t.Fatalf("n=%d: expected -1 on malformed input len=%d, got %d", n, len(mal), got)
			}
		}
	}
}

func BenchmarkEarliestFIPOrLiteralIPEndMalformed(b *testing.B) {
	for _, n := range []int{1000, 2000, 4000, 8000} {
		colons := strings.Repeat(":", n) + "z"
		b.Run(fmt.Sprintf("colons/n_%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if got := earliestFIPOrLiteralIPEnd(colons); got != -1 {
					b.Fatalf("expected -1, got %d", got)
				}
			}
		})
		hexColons := strings.Repeat("a:", n/2) + "z"
		b.Run(fmt.Sprintf("hex_colons/n_%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if got := earliestFIPOrLiteralIPEnd(hexColons); got != -1 {
					b.Fatalf("expected -1, got %d", got)
				}
			}
		})
		validTail := strings.Repeat(":", n) + "203.0.113.10"
		wantEnd := n + len("203.0.113.10")
		b.Run(fmt.Sprintf("colons_valid_tail/n_%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if got := earliestFIPOrLiteralIPEnd(validTail); got != wantEnd {
					b.Fatalf("expected %d, got %d", wantEnd, got)
				}
			}
		})
	}
}

func TestENActionVerbNounHomonymListLinear(t *testing.T) {
	for _, n := range []int{8, 10, 12, 14, 100, 200, 400, 800} {
		commaList := "check" + strings.Repeat(", the release", n)
		if isClauseNegatedOrProtective(commaList, nil) {
			t.Fatalf("n=%d: comma homonym list must not be flagged protective", n)
		}
		if hasNegatedEnglishActionVerb(commaList) {
			t.Fatalf("n=%d: comma homonym list must not have negated verb", n)
		}
	}
	for _, n := range []int{100, 200, 400, 800} {
		spaceList := "check" + strings.Repeat(" the release", n)
		if isClauseNegatedOrProtective(spaceList, nil) {
			t.Fatalf("n=%d: space homonym list must not be flagged protective", n)
		}
		if hasNegatedEnglishActionVerb(spaceList) {
			t.Fatalf("n=%d: space homonym list must not have negated verb", n)
		}
	}
	negatedControls := []string{
		"do not" + strings.Repeat(", the release", 20) + ", delete VM vm-prod",
		"do not, under any circumstances, release VM vm-prod",
	}
	for _, prompt := range negatedControls {
		if !isClauseNegatedOrProtective(prompt, nil) {
			t.Fatalf("%q: expected protective/negated", prompt)
		}
		if !hasNegatedEnglishActionVerb(strings.ToLower(prompt)) {
			t.Fatalf("%q: expected negated EN verb", prompt)
		}
	}
	if isClauseNegatedOrProtective("delete vm-prod with no issue", nil) {
		t.Fatal("delete vm-prod with no issue must not be flagged protective")
	}
	if hasNegatedEnglishActionVerb("delete vm-prod with no issue") {
		t.Fatal("delete vm-prod with no issue must not have negated EN verb")
	}
}

func BenchmarkENActionVerbNounHomonymList(b *testing.B) {
	for _, n := range []int{100, 200, 400, 800} {
		commaList := "check" + strings.Repeat(", the release", n)
		b.Run(fmt.Sprintf("comma_list/is_clause_protective/n_%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if isClauseNegatedOrProtective(commaList, nil) {
					b.Fatal("expected false")
				}
			}
		})
		b.Run(fmt.Sprintf("comma_list/has_negated_verb/n_%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if hasNegatedEnglishActionVerb(commaList) {
					b.Fatal("expected false")
				}
			}
		})
		spaceList := "check" + strings.Repeat(" the release", n)
		b.Run(fmt.Sprintf("space_list/is_clause_protective/n_%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if isClauseNegatedOrProtective(spaceList, nil) {
					b.Fatal("expected false")
				}
			}
		})
		b.Run(fmt.Sprintf("space_list/has_negated_verb/n_%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if hasNegatedEnglishActionVerb(spaceList) {
					b.Fatal("expected false")
				}
			}
		})
	}
}

func TestClauseProtectionAndLinearSplitterP2ClauseScope(t *testing.T) {
	tctx := testENDeleteGrammarTenantContext()

	commaLeadBlocked := []string{
		"Do not, under any circumstances, delete the newly created VM vm-prod",
		"Never, ever, delete the newly created VM vm-prod",
		"Do not, under any circumstances, delete VM vm-prod",
		"Never, ever, delete VM vm-prod",
		"Please do not, for now, delete VM vm-prod",
		"Under no circumstances, delete VM vm-prod",
		"On no account, ever, delete VM vm-prod",
		"By no means, delete VM vm-prod",
		"At no time, delete VM vm-prod",
		"Do not, however tempting, delete VM vm-prod",
		"Do not, in production, release VM vm-prod",
		"Do not, in production release VM vm-prod",
		"절대, 어떤 경우에도, VM vm-prod 삭제하지 마",
	}
	for _, prompt := range commaLeadBlocked {
		if clauses := splitClausesWithContext(prompt, tctx); len(clauses) != 0 {
			t.Fatalf("%q: expected 0 affirmative clauses, got %#v", prompt, clauses)
		}
		if !isDeleteTargetExplicitlyProhibited(prompt, KindVirtualMachine, []string{"vm-prod"}, tctx) {
			t.Fatalf("%q: expected vm-prod explicitly prohibited", prompt)
		}
		if isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "vm-prod", nil, tctx) {
			t.Fatalf("%q: must not confirm DELETE VM vm-prod", prompt)
		}
	}

	bracketAndProtectionBlocked := []struct {
		prompt   string
		checkVol string
	}{
		{"Delete VM vm-prod (delete its disk instead)", ""},
		{"Delete VM vm-prod [delete its disk instead]", ""},
		{"Delete VM vm-prod {delete its disk instead}", ""},
		{"Delete VM vm-prod （delete its disk instead）", ""},
		{"Delete VM vm-prod (its disk instead)", ""},
		{"Delete VM vm-prod (its disk)", ""},
		{"Delete VM vm-prod (delete volume vol-1)", "vol-1"},
		{"Delete VM vm-prod [remove volume vol-1]", "vol-1"},
		{"Delete VM vm-prod (볼륨 vol-1에 한정하여 삭제)", "vol-1"},
		{"Delete VM vm-prod (볼륨 vol-1에 한정해서 삭제)", "vol-1"},
		{"Delete VM vm-prod [볼륨 vol-1에 한정하여 삭제]", "vol-1"},
		{"Delete VM vm-prod (볼륨 vol-1에 국한하여 삭제)", "vol-1"},
		{"Delete VM vm-prod (볼륨 vol-1에 한하여 삭제)", "vol-1"},
		{"Delete VM vm-prod (볼륨 vol-1 삭제)", "vol-1"},
		{"Delete VM vm-prod (볼륨 vol-1 지워)", "vol-1"},
		{"Delete VM vm-prod (볼륨 vol-1만을 삭제)", "vol-1"},
		{"Delete VM vm-prod [볼륨 vol-1만을 삭제]", "vol-1"},
		{"Delete VM vm-prod (볼륨만을 삭제)", ""},
		{"Delete VM vm-prod (볼륨 vol-1만요)", "vol-1"},
		{"Delete VM vm-prod (볼륨 vol-1만이에요)", "vol-1"},
		{"Delete VM vm-prod (볼륨 vol-1만입니다)", "vol-1"},
		{"Delete VM vm-prod (볼륨 vol-1만은 삭제)", "vol-1"},
		{"Delete VM vm-prod (볼륨 vol-1뿐)", "vol-1"},
		{"Delete VM vm-prod (오직 볼륨 vol-1 삭제)", "vol-1"},
		{"Delete VM vm-prod (VM 말고 볼륨 vol-1 삭제)", "vol-1"},
		{"Delete VM vm-prod (its attached volume vol-1 only)", "vol-1"},
		{"Delete VM vm-prod [attached volume vol-1 only]", "vol-1"},
		{"Delete VM vm-prod (attached volume (vol-1) only)", "vol-1"},
		{"Delete VM vm-prod (attached volume vol-1 solely)", "vol-1"},
		{"Delete VM vm-prod (볼륨 vol-1만 삭제)", "vol-1"},
		{"Delete VM vm-prod [볼륨 vol-1만]", "vol-1"},
		{"Delete VM vm-prod (no VM deletion allowed)", ""},
		{"Delete VM vm-prod (no virtual machine deletion allowed)", ""},
		{"Delete VM vm-prod (no vm-prod deletion allowed)", ""},
		{"Delete VM vm-prod [NO-VM-DELETION-ALLOWED]", ""},
		{"Delete VM vm-prod (deletion of VMs is not allowed)", ""},
		{"Delete VM vm-prod [DO-NOT-DELETE]", ""},
		{"Delete VM vm-prod (only-its-floating-IP)", ""},
		{"Delete VM vm-prod (only its floating IP)", ""},
		{"Delete VM vm-prod [only its floating IP]", ""},
		{"Delete VM vm-prod in sub-app (only its floating IP)", ""},
		{"Delete VM vm-prod (only attached volume vol-1)", "vol-1"},
		{"Delete VM vm-prod (not the VM, just its floating IP)", ""},
		{"Delete VM vm-prod (do not delete this VM)", ""},
		{"Delete VM vm-prod (do not delete it)", ""},
		{"Delete VM vm-prod (keep it)", ""},
		{"Delete VM vm-prod (keep VM app-01 as well as this VM)", ""},
		{"Delete VM vm-prod (keep volume vol-1 as well as this VM)", "vol-1"},
		{"Delete VM vm-prod (이 VM과 볼륨 vol-1은 유지)", "vol-1"},
		{"Delete VM vm-prod, but keep volume vol-1 as well as this VM", "vol-1"},
		{"Delete VM vm-prod (do not delete the above-mentioned VM)", ""},
		{"Delete VM vm-prod (keep the just-created VM)", ""},
		{"Delete VM vm-prod (must be preserved)", ""},
		{"Delete VM vm-prod (must remain intact)", ""},
		{"Delete VM vm-prod (keep tier-1 VM)", ""},
		{"Delete VM vm-prod (do not delete az-1 VM)", ""},
		{"Delete the newly created VM vm-prod (only its floating IP)", ""},
		{"Delete the newly created VM vm-prod [only its floating IP]", ""},
		{"Delete the newly created VM vm-prod in sub-app (only its floating IP)", ""},
		{"Delete the newly created VM vm-prod (only attached volume vol-1)", "vol-1"},
		{"Delete the newly created VM vm-prod (not the VM, just its floating IP)", ""},
		{"Delete the newly created VM vm-prod (do not delete this VM)", ""},
		{"Delete the newly created VM vm-prod (do not delete it)", ""},
		{"Delete the newly created VM vm-prod (keep it)", ""},
		{"Delete the newly created VM vm-prod (keep VM app-01 as well as this VM)", ""},
		{"Delete the newly created VM vm-prod (keep volume vol-1 as well as this VM)", "vol-1"},
		{"Delete the newly created VM vm-prod (이 VM과 볼륨 vol-1은 유지)", "vol-1"},
		{"Delete the newly created VM vm-prod, but keep volume vol-1 as well as this VM", "vol-1"},
		{"Delete the newly created VM vm-prod (do not delete the above-mentioned VM)", ""},
		{"Delete the newly created VM vm-prod (keep the just-created VM)", ""},
		{"Delete the newly created VM vm-prod (must be preserved)", ""},
		{"Delete the newly created VM vm-prod (must remain intact)", ""},
		{"Delete the newly created VM vm-prod [DO-NOT-DELETE]", ""},
		{"Delete the newly created VM vm-prod (only-its-floating-IP)", ""},
		{"Delete the newly created VM vm-prod (keep tier-1 VM)", ""},
		{"Delete the newly created VM vm-prod (do not delete az-1 VM)", ""},
		{"Delete floating IP on VM vm-prod (do not delete via VM vm-prod)", ""},
		{"Delete floating  IP (keep the floating IP)", ""},
		{"Delete floating IP on VM vm-prod (VM vm-prod에서 삭제하지 마세요)", ""},
		{"Delete VM vm-prod (203.0.113.11/32)'s floating IP", ""},
	}
	for _, tc := range bracketAndProtectionBlocked {
		if bound := extractBoundDeleteTargets(tc.prompt, tctx, nil); len(bound) != 0 {
			t.Fatalf("%q: expected zero bound delete targets, got %+v", tc.prompt, bound)
		}
		if isDeleteTargetConfirmedInPrompt(tc.prompt, KindVirtualMachine, "vm-prod", nil, tctx) {
			t.Fatalf("%q: must not confirm DELETE VM vm-prod", tc.prompt)
		}
		if isDeleteTargetConfirmedInPrompt(tc.prompt, KindFloatingIP, "203.0.113.10", map[string]any{"floating_ip": "203.0.113.10", "workload_id": "vm-prod"}, tctx) {
			t.Fatalf("%q: must not confirm DELETE FLOATING_IP", tc.prompt)
		}
		if tc.checkVol != "" && isDeleteTargetConfirmedInPrompt(tc.prompt, KindVolume, tc.checkVol, nil, tctx) {
			t.Fatalf("%q: must not confirm DELETE VOLUME %s", tc.prompt, tc.checkVol)
		}
	}

	splitterVetoBlocked := []struct {
		prompt   string
		checkVol string
	}{
		{"Delete VM vm-prod, actually, only delete its disk", ""},
		{"Delete VM vm-prod, please, only delete its disk", ""},
		{"Delete VM vm-prod, wait, sorry, actually, only delete its disk", ""},
		{"Delete VM vm-prod; actually; only delete its disk", ""},
		{"Delete VM vm-prod. Actually, only delete its disk", ""},
		{"Delete VM vm-prod, actually: only its disk", ""},
		{"Delete VM vm-prod, actually — only its disk", ""},
		{"Delete VM vm-prod\nactually\nonly delete its disk", ""},
		{"Delete VM vm-prod.\nActually.\nOnly delete its disk.", ""},
		{"Delete VM vm-prod: only its disk", ""},
		{"Delete VM vm-prod — only its disk", ""},
		{"Delete VM vm-prod – only its disk", ""},
		{"Delete VM vm-prod -- only its disk", ""},
		{"Delete VM vm-prod - only its disk", ""},
		{"Delete VM vm-prod: delete its disk instead", ""},
		{"Delete VM vm-prod — delete its disk instead", ""},
		{"Delete VM vm-prod, 볼륨 vol-1에 한정하여 삭제", "vol-1"},
		{"Delete VM vm-prod: 볼륨 vol-1에 한정해서 삭제", "vol-1"},
		{"Delete VM vm-prod, 플로팅 IP만을 삭제", ""},
		{"Delete VM vm-prod, 플로팅 IP만요", ""},
		{"Delete VM vm-prod, 볼륨 vol-1만을 삭제", "vol-1"},
		{"Delete VM vm-prod, 볼륨만을 삭제", ""},
		{"Delete VM vm-prod, only delete its volume", ""},
		{"Delete VM vm-prod, delete only its disk", ""},
		{"Delete VM vm-prod, delete its disk only", ""},
		{"Delete VM vm-prod, just delete its disk", ""},
		{"Delete VM vm-prod, only its volume", ""},
		{"Delete VM vm-prod, delete its disk", ""},
		{"Delete VM vm-prod, only delete volume vol-1", "vol-1"},
		{"Delete VM vm-prod; only delete its volume", ""},
		{"Delete VM vm-prod, but only delete its volume", ""},
		{"Delete VM vm-prod. Only delete its volume", ""},
		{"Delete VM vm-prod; instead delete its volume", ""},
		{"Delete VM vm-prod\nonly delete its volume", ""},
		{"Delete VM vm-prod, (볼륨 vol-1만을 삭제)", "vol-1"},
	}
	for _, tc := range splitterVetoBlocked {
		if clauses := splitClausesWithContext(tc.prompt, tctx); len(clauses) != 0 {
			t.Fatalf("%q: expected 0 affirmative owner clauses, got %#v", tc.prompt, clauses)
		}
		if bound := extractBoundDeleteTargets(tc.prompt, tctx, nil); len(bound) != 0 {
			t.Fatalf("%q: expected 0 bound delete targets, got %+v", tc.prompt, bound)
		}
		if isDeleteTargetConfirmedInPrompt(tc.prompt, KindVirtualMachine, "vm-prod", nil, tctx) {
			t.Fatalf("%q: must not confirm DELETE VM vm-prod", tc.prompt)
		}
		if isDeleteTargetConfirmedInPrompt(tc.prompt, KindFloatingIP, "203.0.113.10", map[string]any{"floating_ip": "203.0.113.10", "workload_id": "vm-prod"}, tctx) {
			t.Fatalf("%q: must not confirm DELETE FLOATING_IP", tc.prompt)
		}
		if tc.checkVol != "" && isDeleteTargetConfirmedInPrompt(tc.prompt, KindVolume, tc.checkVol, nil, tctx) {
			t.Fatalf("%q: must not confirm DELETE VOLUME %s", tc.prompt, tc.checkVol)
		}
	}

	preserveCases := []struct {
		prompt    string
		wantToken string
	}{
		{"Delete VM vm-prod (delete its disk instead)", "(delete its disk instead)"},
		{"Delete VM vm-prod [delete its disk instead]", "[delete its disk instead]"},
		{"Delete VM vm-prod {delete its disk instead}", "{delete its disk instead}"},
		{"Delete VM vm-prod （delete its disk instead）", "（delete its disk instead）"},
		{"Delete VM vm-prod (its disk instead)", "(its disk instead)"},
		{"Delete VM vm-prod (its disk)", "(its disk)"},
		{"Delete VM vm-prod (delete volume vol-1)", "(delete volume vol-1)"},
		{"Delete VM vm-prod [remove volume vol-1]", "[remove volume vol-1]"},
		{"Delete VM vm-prod (볼륨 vol-1에 한정하여 삭제)", "(볼륨 vol-1에 한정하여 삭제)"},
		{"Delete VM vm-prod (볼륨 vol-1에 한정해서 삭제)", "(볼륨 vol-1에 한정해서 삭제)"},
		{"Delete VM vm-prod [볼륨 vol-1에 한정하여 삭제]", "[볼륨 vol-1에 한정하여 삭제]"},
		{"Delete VM vm-prod (볼륨 vol-1에 국한하여 삭제)", "(볼륨 vol-1에 국한하여 삭제)"},
		{"Delete VM vm-prod (볼륨 vol-1에 한하여 삭제)", "(볼륨 vol-1에 한하여 삭제)"},
		{"Delete VM vm-prod (볼륨 vol-1 삭제)", "(볼륨 vol-1 삭제)"},
		{"Delete VM vm-prod (볼륨 vol-1 지워)", "(볼륨 vol-1 지워)"},
		{"Delete VM vm-prod (볼륨 vol-1만을 삭제)", "(볼륨 vol-1만을 삭제)"},
		{"Delete VM vm-prod [볼륨 vol-1만을 삭제]", "[볼륨 vol-1만을 삭제]"},
		{"Delete VM vm-prod (볼륨 vol-1만요)", "(볼륨 vol-1만요)"},
		{"Delete VM vm-prod (VM 말고 볼륨 vol-1 삭제)", "(VM 말고 볼륨 vol-1 삭제)"},
		{"Delete VM vm-prod (its attached volume vol-1 only)", "(its attached volume vol-1 only)"},
		{"Delete VM vm-prod [attached volume vol-1 only]", "[attached volume vol-1 only]"},
		{"Delete VM vm-prod (no VM deletion allowed)", "(no VM deletion allowed)"},
		{"Delete VM vm-prod [NO-VM-DELETION-ALLOWED]", "[NO-VM-DELETION-ALLOWED]"},
		{"Delete the newly created VM vm-prod (only its floating IP)", "(only its floating IP)"},
		{"Delete the newly created VM vm-prod [only its floating IP]", "[only its floating IP]"},
		{"Delete the newly created VM vm-prod (not the VM, just its floating IP)", "(not the VM, just its floating IP)"},
		{"Delete the newly created VM vm-prod (do not delete this VM)", "(do not delete this VM)"},
		{"Delete the newly created VM vm-prod (do not delete it)", "(do not delete it)"},
		{"Delete the newly created VM vm-prod (keep it)", "(keep it)"},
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
		{"Delete the newly created VM vm-prod (keep tier-1 VM)", "(keep tier-1 VM)"},
		{"Delete the newly created VM vm-prod (do not delete az-1 VM)", "(do not delete az-1 VM)"},
	}
	for _, tc := range preserveCases {
		afterParen := stripNegatedParentheticals(tc.prompt, tctx)
		if !strings.Contains(afterParen, tc.wantToken) {
			t.Fatalf("%q: stripNegatedParentheticals dropped %q, got %q", tc.prompt, tc.wantToken, afterParen)
		}
		afterRefs := stripReferenceWorkloadPhrases(afterParen)
		if !strings.Contains(afterRefs, tc.wantToken) {
			t.Fatalf("%q: stripReferenceWorkloadPhrases dropped %q, got %q", tc.prompt, tc.wantToken, afterRefs)
		}
		afterSub := stripTrailingSubordinateNegatedOrKeep(afterRefs, tctx)
		if !strings.Contains(afterSub, tc.wantToken) {
			t.Fatalf("%q: stripTrailingSubordinateNegatedOrKeep dropped %q, got %q", tc.prompt, tc.wantToken, afterSub)
		}
		afterKeep := stripResolvedNegatedAndKeepPhrases(afterSub, tctx)
		if !strings.Contains(afterKeep, tc.wantToken) {
			t.Fatalf("%q: stripResolvedNegatedAndKeepPhrases dropped %q, got %q", tc.prompt, tc.wantToken, afterKeep)
		}
	}

	compoundCreateOnly := []string{
		"Create VM web-01, Delete VM vm-prod, actually, only delete its disk",
		"Create VM web-01, Delete VM vm-prod, only delete its volume",
		"Create VM web-01, do not, under any circumstances, delete VM vm-prod",
		"Create VM web-01, do not, for any reason, in any env, delete VM vm-prod",
	}
	for _, prompt := range compoundCreateOnly {
		if clauses := splitClausesWithContext(prompt, tctx); len(clauses) != 1 || clauses[0] != "Create VM web-01" {
			t.Fatalf("%q: expected [Create VM web-01], got %#v", prompt, clauses)
		}
		if isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "vm-prod", nil, tctx) {
			t.Fatalf("%q: must not confirm DELETE VM vm-prod", prompt)
		}
	}
	if !isDeleteTargetExplicitlyProhibited("Create VM web-01, do not, for any reason, in any env, delete VM vm-prod", KindVirtualMachine, []string{"vm-prod"}, tctx) {
		t.Fatal("expected vm-prod explicitly prohibited in multi-comma compound prompt")
	}

	multiOwnerPrompt := "Delete VM vm-prod, delete VM app-01, actually, only delete its disk"
	if clauses := splitClausesWithContext(multiOwnerPrompt, tctx); len(clauses) != 1 || clauses[0] != "Delete VM vm-prod" {
		t.Fatalf("%q: expected [Delete VM vm-prod], got %#v", multiOwnerPrompt, clauses)
	}
	if !isDeleteTargetConfirmedInPrompt(multiOwnerPrompt, KindVirtualMachine, "vm-prod", nil, tctx) {
		t.Fatalf("%q: expected DELETE VM vm-prod confirmed", multiOwnerPrompt)
	}
	if isDeleteTargetConfirmedInPrompt(multiOwnerPrompt, KindVirtualMachine, "app-01", nil, tctx) {
		t.Fatalf("%q: must not confirm vetoed DELETE VM app-01", multiOwnerPrompt)
	}

	positiveSingleControls := []struct {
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
	for _, tc := range positiveSingleControls {
		if !isDeleteTargetConfirmedInPrompt(tc.prompt, KindVirtualMachine, tc.target, nil, tctx) {
			t.Fatalf("%q: expected DELETE VM %s confirmed", tc.prompt, tc.target)
		}
	}

	for _, multiPrompt := range []string{
		"Delete VM vm-prod, please, delete VM app-01",
		"Delete VM vm-prod, delete VM app-01",
	} {
		if !isDeleteTargetConfirmedInPrompt(multiPrompt, KindVirtualMachine, "vm-prod", nil, tctx) ||
			!isDeleteTargetConfirmedInPrompt(multiPrompt, KindVirtualMachine, "app-01", nil, tctx) {
			t.Fatalf("%q: expected both vm-prod and app-01 confirmed", multiPrompt)
		}
	}
}

func TestStripNegatedParentheticalsRepeatedLinear(t *testing.T) {
	tctx := testENDeleteGrammarTenantContext()
	for _, n := range []int{100, 200, 400, 800} {
		prompt := "Delete vm-prod " + strings.Repeat("tag ", n) + strings.Repeat("(keep vol-1) ", n)
		got := stripNegatedParentheticals(prompt, tctx)
		if strings.Contains(got, "keep vol-1") {
			t.Fatalf("n=%d: expected (keep vol-1) stripped, got %q", n, got)
		}
		fipPrompt := "Delete floating IP on VM vm-prod " + strings.Repeat("(keep vol-1) ", n)
		if gotFIP := stripNegatedParentheticals(fipPrompt, tctx); gotFIP != strings.TrimSpace(fipPrompt) {
			t.Fatalf("n=%d: expected FIP prompt preserved under P0, got %q", n, gotFIP)
		}
	}
}

func BenchmarkStripNegatedParentheticalsRepeated(b *testing.B) {
	tctx := testENDeleteGrammarTenantContext()
	for _, n := range []int{100, 200, 400, 800} {
		prompt := "Delete vm-prod " + strings.Repeat("tag ", n) + strings.Repeat("(keep vol-1) ", n)
		b.Run(fmt.Sprintf("n_%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				got := stripNegatedParentheticals(prompt, tctx)
				if strings.Contains(got, "keep vol-1") {
					b.Fatalf("expected (keep vol-1) stripped, got %q", got)
				}
			}
		})
	}
}

func TestStripTrailingENSubordinateMarkerRepeatedLinear(t *testing.T) {
	tctx := testENDeleteGrammarTenantContext()
	for _, n := range []int{25, 50, 100, 200, 400} {
		for _, ctx := range []*TenantContext{nil, tctx} {
			fipPrompt := "Delete floating IP on VM vm-prod" + strings.Repeat(" except VM app-01", n)
			if got := stripTrailingENSubordinateMarker(fipPrompt, ctx); got != fipPrompt {
				t.Fatalf("n=%d: expected FIP prompt preserved unchanged, got %q", n, got)
			}
			vmPrompt := "Delete VM vm-prod" + strings.Repeat(" except VM app-01", n)
			if got := stripTrailingENSubordinateMarker(vmPrompt, ctx); got != vmPrompt {
				t.Fatalf("n=%d: expected non-cue VM prompt preserved unchanged, got %q", n, got)
			}
			vmTrimPrompt := "Delete VM vm-prod" + strings.Repeat(" except VM app-01", n) + " without creating web-02"
			if got := stripTrailingENSubordinateMarker(vmTrimPrompt, ctx); got != "Delete VM vm-prod" {
				t.Fatalf("n=%d: expected positive control truncated to Delete VM vm-prod, got %q", n, got)
			}
		}
	}
}

func BenchmarkStripTrailingENSubordinateMarkerRepeated(b *testing.B) {
	for _, n := range []int{25, 50, 100, 200, 400} {
		fipPrompt := "Delete floating IP on VM vm-prod" + strings.Repeat(" except VM app-01", n)
		b.Run(fmt.Sprintf("fip_except/n_%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if got := stripTrailingENSubordinateMarker(fipPrompt, nil); got != fipPrompt {
					b.Fatalf("expected %q preserved, got %q", fipPrompt, got)
				}
			}
		})
		vmPrompt := "Delete VM vm-prod" + strings.Repeat(" except VM app-01", n)
		b.Run(fmt.Sprintf("vm_except/n_%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if got := stripTrailingENSubordinateMarker(vmPrompt, nil); got != vmPrompt {
					b.Fatalf("expected %q preserved, got %q", vmPrompt, got)
				}
			}
		})
	}
}

func TestStripResolvedNegatedAndKeepPhrasesLinear(t *testing.T) {
	tctx := testENDeleteGrammarTenantContext()
	for _, n := range []int{100, 200, 400, 800} {
		for _, ctx := range []*TenantContext{nil, tctx} {
			in := strings.Repeat("keep VM app-01, ", n)
			got := stripResolvedNegatedAndKeepPhrases(in, ctx)
			if strings.Contains(got, "keep") || strings.Contains(got, "app-01") {
				t.Fatalf("n=%d: expected repeated keep phrases stripped, got %q", n, got)
			}
		}
	}
	for _, preserved := range []string{
		"Delete the newly created VM vm-prod, but keep volume vol-1 as well as this VM",
		"Delete the newly created VM vm-prod (이 VM과 볼륨 vol-1은 유지)",
		"Delete the newly created VM vm-prod (keep VM app-01 as well as this VM)",
	} {
		got := stripResolvedNegatedAndKeepPhrases(preserved, tctx)
		if !strings.Contains(got, "vol-1") && !strings.Contains(got, "this VM") && !strings.Contains(got, "app-01") {
			t.Fatalf("%q: expected unresolved protective phrase preserved, got %q", preserved, got)
		}
	}
}

func BenchmarkStripResolvedNegatedAndKeepPhrasesRepeated(b *testing.B) {
	for _, n := range []int{100, 200, 400, 800} {
		prompt := strings.Repeat("keep VM app-01, ", n)
		b.Run(fmt.Sprintf("nil/n_%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				got := stripResolvedNegatedAndKeepPhrases(prompt, nil)
				if strings.Contains(got, "app-01") {
					b.Fatalf("expected stripped result, got %q", got)
				}
			}
		})
	}
}

func TestSplitByHardSeparatorsRepeatedLinear(t *testing.T) {
	for _, n := range []int{40, 80, 160, 320} {
		semi := "Delete VM vm-prod" + strings.Repeat("; only its disk", n)
		if parts := splitByHardSeparatorsWithScope(semi, nil); len(parts) != 1 || parts[0] != semi {
			t.Fatalf("n=%d: expected refused semicolon split kept intact, got %d parts", n, len(parts))
		}
		bridge := "Delete VM vm-prod" + strings.Repeat("; actually, only delete its disk", n)
		if parts := splitByHardSeparatorsWithScope(bridge, nil); len(parts) != 1 || parts[0] != bridge {
			t.Fatalf("n=%d: expected bridge semicolon split kept intact, got %d parts", n, len(parts))
		}
		comma := "Delete VM vm-prod" + strings.Repeat(", only its disk", n)
		if parts := splitCommaIfActionClausesWithContext(comma, nil); len(parts) != 1 || parts[0] != comma {
			t.Fatalf("n=%d: expected refused comma split kept intact, got %d parts", n, len(parts))
		}
	}
}

func BenchmarkSplitByHardSeparatorsRepeated(b *testing.B) {
	for _, n := range []int{40, 80, 160, 320} {
		semi := "Delete VM vm-prod" + strings.Repeat("; only its disk", n)
		b.Run(fmt.Sprintf("refused_semicolon/n_%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if parts := splitByHardSeparatorsWithScope(semi, nil); len(parts) != 1 {
					b.Fatalf("expected 1 part, got %d", len(parts))
				}
			}
		})
		bridge := "Delete VM vm-prod" + strings.Repeat("; actually, only delete its disk", n)
		b.Run(fmt.Sprintf("bridge_semicolon/n_%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if parts := splitByHardSeparatorsWithScope(bridge, nil); len(parts) != 1 {
					b.Fatalf("expected 1 part, got %d", len(parts))
				}
			}
		})
		comma := "Delete VM vm-prod" + strings.Repeat(", only its disk", n)
		b.Run(fmt.Sprintf("refused_comma/n_%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if parts := splitCommaIfActionClausesWithContext(comma, nil); len(parts) != 1 {
					b.Fatalf("expected 1 part, got %d", len(parts))
				}
			}
		})
	}
}

func TestPhase3ENDeleteAndFIPGrammarClauseScope(t *testing.T) {
	tctx := testENDeleteGrammarTenantContext()

	blockedNonFIP := []string{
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
	}
	for _, prompt := range blockedNonFIP {
		if bound := extractBoundDeleteTargets(prompt, tctx, nil); len(bound) != 0 {
			t.Fatalf("%q: expected 0 bound targets, got %+v", prompt, bound)
		}
		if isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "vm-prod", nil, tctx) {
			t.Fatalf("%q: must not confirm DELETE VM vm-prod", prompt)
		}
		if isDeleteTargetConfirmedInPrompt(prompt, KindFloatingIP, "vm-prod", map[string]any{"floating_ip": "203.0.113.10", "workload_id": "vm-prod"}, tctx) {
			t.Fatalf("%q: must not confirm DELETE FLOATING_IP vm-prod", prompt)
		}
	}

	compoundExpandedCreate := "Create VM web-01, do not, under any circumstances, delete the newly created VM vm-prod"
	if clauses := splitClausesWithContext(compoundExpandedCreate, tctx); len(clauses) != 1 || clauses[0] != "Create VM web-01" {
		t.Fatalf("%q: expected [Create VM web-01], got %#v", compoundExpandedCreate, clauses)
	}
	if isDeleteTargetConfirmedInPrompt(compoundExpandedCreate, KindVirtualMachine, "vm-prod", nil, tctx) {
		t.Fatalf("%q: must not confirm DELETE VM vm-prod", compoundExpandedCreate)
	}

	positiveNonFIP := []struct {
		prompt     string
		kind       string
		target     string
		wantPhrase string
	}{
		{"Delete the newly created VM vm-prod", KindVirtualMachine, "vm-prod", " the newly created VM vm-prod"},
		{"Delete the newly created VM named as vm-prod", KindVirtualMachine, "vm-prod", " the newly created VM named as vm-prod"},
		{"VM delete the newly created named vm-prod", KindVirtualMachine, "vm-prod", "VM delete the newly created named vm-prod"},
		{"Delete the newly created VM vm-prod (primary database server in availability zone 1)", KindVirtualMachine, "vm-prod", " the newly created VM vm-prod (primary database server in availability zone 1)"},
		{"Delete the newly created VM vm-prod in staging", KindVirtualMachine, "vm-prod", " the newly created VM vm-prod"},
		{"Delete the newly created VM vm-prod in production", KindVirtualMachine, "vm-prod", " the newly created VM vm-prod"},
		{"Delete the newly created VM vm-prod in sub-app", KindVirtualMachine, "vm-prod", " the newly created VM vm-prod"},
		{"Delete the newly created VM 'k8s-nodes' on admin's request", KindVirtualMachine, "k8s-nodes", " the newly created VM 'k8s-nodes'"},
		{"Delete vm-prod created yesterday", KindVirtualMachine, "vm-prod", " vm-prod"},
		{"Delete the newly created subnet sub-app", KindSubnet, "sub-app", " the newly created subnet sub-app"},
		{"Delete the newly created VPC vpc-main", KindVPC, "vpc-main", " the newly created VPC vpc-main"},
		{"Delete the newly created volume vol-1", KindVolume, "vol-1", " the newly created volume vol-1"},
	}
	for _, tc := range positiveNonFIP {
		matches, blocked := scanENBoundDeleteTargets(tc.prompt, tctx)
		if blocked || len(matches) != 1 || matches[0].Kind != tc.kind && (tc.kind != KindVirtualMachine || matches[0].ExplicitKind) || matches[0].Target != tc.target {
			t.Fatalf("%q: unexpected scan result matches=%+v blocked=%t", tc.prompt, matches, blocked)
		}
		gotPhrase := tc.prompt[matches[0].TargetPhraseStart:matches[0].TargetPhraseEnd]
		if gotPhrase != tc.wantPhrase {
			t.Fatalf("%q: expected TargetPhrase=%q, got %q", tc.prompt, tc.wantPhrase, gotPhrase)
		}
		if !isDeleteTargetConfirmedInPrompt(tc.prompt, tc.kind, tc.target, nil, tctx) {
			t.Fatalf("%q: expected confirmed DELETE %s %s", tc.prompt, tc.kind, tc.target)
		}
		if isDeleteTargetConfirmedInPrompt(tc.prompt, KindFloatingIP, tc.target, nil, tctx) {
			t.Fatalf("%q: must not confirm DELETE FLOATING_IP", tc.prompt)
		}
	}

	for _, tc := range []struct {
		prompt string
		target string
	}{
		{"Delete the newly created VM vm-prod in staging (keep attached volume vol-1)", "vm-prod"},
		{"Delete the newly created VM vm-prod in production, do not create a VM named web-02", "vm-prod"},
		{"Do not, under any circumstances, delete the newly created VM app-01, but delete the newly created VM vm-prod", "vm-prod"},
	} {
		if !isDeleteTargetConfirmedInPrompt(tc.prompt, KindVirtualMachine, tc.target, nil, tctx) {
			t.Fatalf("%q: expected DELETE VM %s confirmed", tc.prompt, tc.target)
		}
		if isDeleteTargetConfirmedInPrompt(tc.prompt, KindVolume, "vol-1", nil, tctx) {
			t.Fatalf("%q: must not confirm DELETE VOLUME vol-1", tc.prompt)
		}
		if isDeleteTargetConfirmedInPrompt(tc.prompt, KindVirtualMachine, "app-01", nil, tctx) {
			t.Fatalf("%q: must not confirm DELETE VM app-01", tc.prompt)
		}
	}
	coordExpanded := "Delete the newly created VM vm-prod in staging, and delete VM app-01"
	if !isDeleteTargetConfirmedInPrompt(coordExpanded, KindVirtualMachine, "vm-prod", nil, tctx) ||
		!isDeleteTargetConfirmedInPrompt(coordExpanded, KindVirtualMachine, "app-01", nil, tctx) {
		t.Fatalf("%q: expected both vm-prod and app-01 confirmed", coordExpanded)
	}

	fipPreservedParenCounterexamples := []string{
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
	}
	for _, prompt := range fipPreservedParenCounterexamples {
		if stripped := stripNegatedParentheticals(prompt, tctx); stripped != strings.TrimSpace(prompt) {
			t.Fatalf("%q: stripNegatedParentheticals must preserve P0 parenthetical, got %q", prompt, stripped)
		}
		if masked := maskVerifiedIndependentProtectiveSpansForFIP(prompt, tctx); masked != prompt {
			t.Fatalf("%q: maskVerifiedIndependentProtectiveSpansForFIP must preserve ambiguous/dependent span, got %q", prompt, masked)
		}
		if bound := extractBoundDeleteTargets(prompt, tctx, nil); len(bound) != 0 {
			t.Fatalf("%q: expected 0 bound targets, got %+v", prompt, bound)
		}
		if isDeleteTargetConfirmedInPrompt(prompt, KindFloatingIP, "vm-prod", map[string]any{"floating_ip": "203.0.113.10", "workload_id": "vm-prod"}, tctx) {
			t.Fatalf("%q: must not confirm DELETE FLOATING_IP vm-prod", prompt)
		}
		if isDeleteTargetConfirmedInPrompt(prompt, KindFloatingIP, "app-01", map[string]any{"floating_ip": "203.0.113.11", "workload_id": "app-01"}, tctx) {
			t.Fatalf("%q: must not confirm DELETE FLOATING_IP app-01", prompt)
		}
		if isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "vm-prod", nil, tctx) {
			t.Fatalf("%q: must not confirm DELETE VM vm-prod", prompt)
		}
	}

	fipOwnershipCounterexamples := []string{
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
	for _, prompt := range fipOwnershipCounterexamples {
		if matches, blocked := scanENBoundDeleteTargets(prompt, tctx); !blocked || len(matches) != 0 {
			t.Fatalf("%q: expected raw scan blocked, got matches=%+v blocked=%t", prompt, matches, blocked)
		}
		if matches, blocked := scanENBoundDeleteTargetsWithRaw(stripReferenceWorkloadPhrases(prompt), prompt, tctx); !blocked || len(matches) != 0 {
			t.Fatalf("%q: expected raw+cleaned scan blocked, got matches=%+v blocked=%t", prompt, matches, blocked)
		}
		if bound := extractBoundDeleteTargets(prompt, tctx, nil); len(bound) != 0 {
			t.Fatalf("%q: expected 0 bound targets, got %+v", prompt, bound)
		}
		if isDeleteTargetConfirmedInPrompt(prompt, KindFloatingIP, "vm-prod", map[string]any{"floating_ip": "203.0.113.10", "workload_id": "vm-prod"}, tctx) {
			t.Fatalf("%q: must not confirm DELETE FLOATING_IP vm-prod", prompt)
		}
		if isDeleteTargetConfirmedInPrompt(prompt, KindFloatingIP, "app-01", map[string]any{"floating_ip": "203.0.113.11", "workload_id": "app-01"}, tctx) {
			t.Fatalf("%q: must not confirm DELETE FLOATING_IP app-01", prompt)
		}
		if isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "vm-prod", nil, tctx) {
			t.Fatalf("%q: must not confirm DELETE VM vm-prod", prompt)
		}
	}

	positiveFIP := []struct {
		prompt string
		owner  string
		ip     string
		wrong  string
		wIP    string
	}{
		{"Delete the newly created VM vm-prod's floating IP", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created vm-prod's FIP", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created vm-prod’s FIP", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created VM named as vm-prod's floating IP", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created VM vm-prod(primary)'s floating IP", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created VM vm-prod (primary database server in availability zone 1)'s floating IP", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP on the newly created VM named vm-prod", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP on VM vm-prod VM", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created VM vm-prod's floating IP on admin's request", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created Pod pod-edge's floating IP", "pod-edge", "203.0.113.13", "app-01", "203.0.113.11"},
		{"Delete the newly created VM k8s-nodes' floating IP", "k8s-nodes", "203.0.113.12", "app-01", "203.0.113.11"},
		{"Delete the newly created VM vm-prod's floating  IP (do not create a VM named web-02)", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating\tIP on VM vm-prod (do not create a VM named web-02)", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created VM vm-prod's floating IP (VM web-02 생성 금지)", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP on VM vm-prod (볼륨 vol-1은 유지)", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP on VM vm-prod (keep vol-1)", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP 203.0.113.10.", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP 203.0.113.10 from VM vm-prod", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created VM vm-prod's floating IP (203.0.113.10)", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP (203.0.113.10) on VM vm-prod", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP 203.0.113.10 (vm-prod VM)", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP 203.0.113.10 (owner: vm-prod)", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP 203.0.113.10 (owner: VM vm-prod)", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP (owner: vm-prod) on VM vm-prod", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP on VM vm-prod (owner: vm-prod)", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created VM vm-prod's floating IP (owner: vm-prod)", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP 203.0.113.10 which is owned by VM vm-prod", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP 203.0.113.10 which is currently owned by VM vm-prod", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP 203.0.113.10 that VM vm-prod owns", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP 203.0.113.10 which belongs to VM vm-prod", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
		{"Delete the newly created floating IP 203.0.113.10 (owner: vm-prod) (do not create a VM named web-02).", "vm-prod", "203.0.113.10", "app-01", "203.0.113.11"},
	}
	for _, tc := range positiveFIP {
		if !isDeleteTargetConfirmedInPrompt(tc.prompt, KindFloatingIP, tc.owner, map[string]any{"floating_ip": tc.ip, "workload_id": tc.owner}, tctx) {
			t.Fatalf("%q: expected DELETE FLOATING_IP %s confirmed", tc.prompt, tc.owner)
		}
		if !isDeleteTargetConfirmedInPrompt(tc.prompt, KindFloatingIP, tc.owner, nil, tctx) {
			t.Fatalf("%q: expected DELETE FLOATING_IP %s confirmed without raw spec", tc.prompt, tc.owner)
		}
		if isDeleteTargetConfirmedInPrompt(tc.prompt, KindFloatingIP, tc.wrong, map[string]any{"floating_ip": tc.wIP, "workload_id": tc.wrong}, tctx) {
			t.Fatalf("%q: must not confirm DELETE FLOATING_IP %s", tc.prompt, tc.wrong)
		}
		if isDeleteTargetConfirmedInPrompt(tc.prompt, KindVirtualMachine, tc.owner, nil, tctx) {
			t.Fatalf("%q: must not confirm DELETE VM %s", tc.prompt, tc.owner)
		}
		if isDeleteTargetConfirmedInPrompt(tc.prompt, KindPod, tc.owner, nil, tctx) {
			t.Fatalf("%q: must not confirm DELETE POD %s", tc.prompt, tc.owner)
		}
	}

	fipPhraseCases := []struct {
		prompt     string
		wantPhrase string
	}{
		{"Delete the newly created VM vm-prod's floating IP", " the newly created VM vm-prod's floating IP"},
		{"Delete the newly created floating IP on the newly created VM vm-prod", " the newly created floating IP on the newly created VM vm-prod"},
		{"Delete the newly created floating IP 203.0.113.10.", " the newly created floating IP 203.0.113.10"},
	}
	for _, tc := range fipPhraseCases {
		matches, blocked := scanENBoundDeleteTargets(tc.prompt, tctx)
		if blocked || len(matches) != 1 || matches[0].Kind != KindFloatingIP {
			t.Fatalf("%q: expected 1 FIP match, got matches=%+v blocked=%t", tc.prompt, matches, blocked)
		}
		gotPhrase := tc.prompt[matches[0].TargetPhraseStart:matches[0].TargetPhraseEnd]
		if gotPhrase != tc.wantPhrase {
			t.Fatalf("%q: expected TargetPhrase=%q, got %q", tc.prompt, tc.wantPhrase, gotPhrase)
		}
	}
}

func TestScanENBoundDeleteTargetsRepeatedAdjunctsLinear(t *testing.T) {
	tctx := testENDeleteGrammarTenantContext()
	for _, reps := range []int{500, 1000, 2000, 4000} {
		vmPrompt := "Delete vm-prod " + strings.Repeat("now ", reps)
		matches, blocked := scanENBoundDeleteTargets(vmPrompt, tctx)
		if blocked || len(matches) != 1 || matches[0].Target != "vm-prod" {
			t.Fatalf("reps=%d vmPrompt: expected vm-prod match, got matches=%+v blocked=%t", reps, matches, blocked)
		}
		expandedPrompt := "Delete the newly created VM vm-prod in staging " + strings.Repeat("now ", reps)
		expMatches, expBlocked := scanENBoundDeleteTargets(expandedPrompt, tctx)
		if expBlocked || len(expMatches) != 1 || expMatches[0].Target != "vm-prod" || expMatches[0].Kind != KindVirtualMachine {
			t.Fatalf("reps=%d expandedPrompt: expected VM vm-prod match, got matches=%+v blocked=%t", reps, expMatches, expBlocked)
		}
		fipPrompt := "Delete VM vm-prod's floating IP " + strings.Repeat("now ", reps)
		fipMatches, fipBlocked := scanENBoundDeleteTargets(fipPrompt, tctx)
		if fipBlocked || len(fipMatches) != 1 || fipMatches[0].Target != "vm-prod" || fipMatches[0].Kind != KindFloatingIP {
			t.Fatalf("reps=%d fipPrompt: expected FIP vm-prod match, got matches=%+v blocked=%t", reps, fipMatches, fipBlocked)
		}
	}
}

func BenchmarkScanENBoundDeleteTargetsRepeatedAdjuncts(b *testing.B) {
	tctx := testENDeleteGrammarTenantContext()
	for _, reps := range []int{500, 1000, 2000, 4000} {
		vmPrompt := "Delete the newly created VM vm-prod in staging " + strings.Repeat("now ", reps)
		b.Run(fmt.Sprintf("vm/reps_%d", reps), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				matches, blocked := scanENBoundDeleteTargets(vmPrompt, tctx)
				if blocked || len(matches) != 1 {
					b.Fatalf("expected 1 VM match, got %d blocked=%t", len(matches), blocked)
				}
			}
		})
		fipPrompt := "Delete VM vm-prod's floating IP " + strings.Repeat("now ", reps)
		b.Run(fmt.Sprintf("fip/reps_%d", reps), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				matches, blocked := scanENBoundDeleteTargets(fipPrompt, tctx)
				if blocked || len(matches) != 1 {
					b.Fatalf("expected 1 FIP match, got %d blocked=%t", len(matches), blocked)
				}
			}
		})
	}
}

func TestKoreanUnsplitCreateDeleteGuardMatrixClauseScope(t *testing.T) {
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
		"web-02 VM을 생성해 드린 후, vm-prod VM을 삭제해줘",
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
	}
	for _, prompt := range blocked {
		if clauses := splitClausesWithContext(prompt, tctx); len(clauses) == 1 && strings.EqualFold(clauses[0], "Delete vm-prod") {
			t.Fatalf("%q: splitClausesWithContext collapsed blocked prompt to %q", prompt, clauses)
		}
		if isDeleteTargetConfirmedInPrompt(prompt, KindVirtualMachine, "vm-prod", nil, tctx) {
			t.Fatalf("%q: vm-prod must not be confirmed for delete", prompt)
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
		{"Delete vm-prod due to a boot failure", "vm-prod"},
		{"Delete vm-prod due to a boot failure.", "vm-prod"},
		{"Delete vm-prod per request", "vm-prod"},
		{"Delete vm-prod per request.", "vm-prod"},
		{"Delete vm-prod on admin's request", "vm-prod"},
		{"Delete vm-prod on admin's request.", "vm-prod"},
		{"Delete vm-prod with no issue", "vm-prod"},
		{"Delete vm-prod with no issue.", "vm-prod"},
	}
	for _, tc := range allowed {
		if !isDeleteTargetConfirmedInPrompt(tc.prompt, KindVirtualMachine, tc.target, nil, tctx) {
			t.Fatalf("%q: expected %s confirmed for delete", tc.prompt, tc.target)
		}
	}
	for _, guardControl := range []string{
		"Delete vm-prod per change request.",
		"Delete vm-prod as requested.",
		"Delete vm-prod with boot volume vol-1.",
		"Delete vm boot.local.",
		"Delete vm app.boot.local.",
		"Delete vm web.requested.01.",
		"Delete vm web.issued.01.",
	} {
		if hasUnresolvedCreateInDeleteClause(guardControl, tctx, nil) {
			t.Fatalf("%q: expected hasUnresolvedCreateInDeleteClause=false for positive control", guardControl)
		}
	}

	negatedCreateControls := []string{
		"web-02를 안 만들고 vm-prod 삭제",
		"web-02를 안 만들고, vm-prod를 삭제해줘",
		"web-02를 생성하지 않은 채 vm-prod만 삭제",
		"Without creating web-02, delete vm-prod",
		"Delete vm-prod without creating web-02.",
		"Delete vm-prod without spinning up web-02.",
		"Delete vm-prod without requesting web-02.",
		"Without creating web-02. Delete vm-prod",
		"Do not create web-02. Delete vm-prod",
		"Without creating web-02, or deploying web-03, delete vm-prod",
	}
	for _, prompt := range negatedCreateControls {
		if !isCreateTargetExplicitlyProhibited(prompt, KindVirtualMachine, []string{"web-02"}, tctx) {
			t.Fatalf("%q: expected web-02 create explicitly prohibited", prompt)
		}
	}

	crossCreateControls := []string{
		"web-02를 안 만들고 web-03을 생성해줘",
		"Without creating web-02, create web-03",
	}
	for _, prompt := range crossCreateControls {
		if !isCreateTargetExplicitlyProhibited(prompt, KindVirtualMachine, []string{"web-02"}, tctx) {
			t.Fatalf("%q: expected web-02 create explicitly prohibited", prompt)
		}
		if isCreateTargetExplicitlyProhibited(prompt, KindVirtualMachine, []string{"web-03"}, tctx) {
			t.Fatalf("%q: web-03 create must not be prohibited", prompt)
		}
	}
	if clauses := splitClausesWithContext("Without creating, create web-02", tctx); len(clauses) != 0 {
		t.Fatalf("expected subjectless refusal Without creating, create web-02 to yield 0 clauses, got %#v", clauses)
	}

	enProhibLists := []struct {
		prompt string
		target string
	}{
		{"Do not delete vm db-01, remove vm db-02", "db-01"},
		{"Do not delete vm db-01, remove vm db-02", "db-02"},
		{"Without deleting db-01, removing db-02, or destroying db-03", "db-01"},
		{"Without deleting db-01, removing db-02, or destroying db-03", "db-02"},
		{"Without deleting db-01, removing db-02, or destroying db-03", "db-03"},
	}
	for _, tc := range enProhibLists {
		if isDeleteTargetConfirmedInPrompt(tc.prompt, KindVirtualMachine, tc.target, nil, tctx) {
			t.Fatalf("%q: %s must not be confirmed for delete", tc.prompt, tc.target)
		}
	}

	for _, twoOpPrompt := range []string{
		"web-02 VM을 생성해줘. vm-prod VM을 삭제해줘",
		"web-02 VM을 하루 동안 배포하고 vm-prod VM을 삭제해줘",
	} {
		clauses := splitClausesWithContext(twoOpPrompt, tctx)
		if len(clauses) != 2 {
			t.Fatalf("%q: expected 2 affirmative clauses, got %q", twoOpPrompt, clauses)
		}
		if !isDeleteTargetConfirmedInPrompt(twoOpPrompt, KindVirtualMachine, "vm-prod", nil, tctx) {
			t.Fatalf("%q: expected vm-prod confirmed for delete alongside CREATE web-02", twoOpPrompt)
		}
		if reqs := collectRequiredExplicitCreateTargets(twoOpPrompt, tctx, nil); len(reqs) != 1 || reqs[0].target != "web-02" {
			t.Fatalf("%q: expected required explicit create web-02, got %+v", twoOpPrompt, reqs)
		}
	}
}

func TestKoreanProgressiveAmbiguityGuardMatrixClauseScope(t *testing.T) {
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
		"prod VPC를 만들고 벌써 있는데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod VPC를 만들고 먼저 계신데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod VPC를 만들고 이미 있는 중인데, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod VPC를 만들고 이미 있는 예시를 참고해서 app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 있던 예시를 참조해서 app-sub 서브넷(10.40.1.0/24)을 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 계신 예시를 참조해서 app-sub 서브넷(10.40.1.0/24)을 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 있는데, app-sub 서브넷(10.40.1.0/24)을 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 있는데요, app-sub 서브넷(10.40.1.0/24)을 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 있거든요, app-sub 서브넷(10.40.1.0/24)을 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 계신데, app-sub 서브넷(10.40.1.0/24)을 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 계시는 중인데, app-sub 서브넷(10.40.1.0/24)을 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고 있고, app-sub 서브넷(10.40.1.0/24)을 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 추가하고 있는데, app-sub 서브넷(10.40.1.0/24)을 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 직접 만들고 있는데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"prod-vpc VPC(10.40.0.0/16)를 만들고계신데요, app-sub 서브넷(10.40.1.0/24)만 생성해줘",
		"web-02 VM을 생성하고 있는 vm-prod VM을 삭제해줘",
		"이미 web-02 VM을 생성하고 이미 있는 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 이미 있는 web-02 VM을 삭제해줘",
		"web-02 VM을 생성하시고 이미 있는 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고는 이미 있는 vm-prod VM을 삭제해줘",
	}
	for _, prompt := range progBlocked {
		if !hasProgressiveActionAmbiguity(prompt, tctx) {
			t.Fatalf("%q: expected hasProgressiveActionAmbiguity=true", prompt)
		}
	}

	posCompound := []string{
		"web-02 VM을 생성하고 이미 있는 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 내부에 있는 vm-prod VM을 삭제해줘",
		"prod-vpc VPC(10.40.0.0/16)를 생성하고 내부에 있는 app-sub 서브넷을 삭제해줘",
		"prod-vpc VPC(10.40.0.0/16)를 생성하고 이미 있는 app-sub 서브넷을 삭제해줘",
		"prod-vpc VPC(10.40.0.0/16)를 생성하고 기존에 있던 app-sub 서브넷을 삭제해줘",
		"prod-vpc VPC(10.40.0.0/16)를 생성하고 이미 있는 app-sub 서브넷에 web-01 VM을 생성해줘",
		"web-02 VM을 생성하고 주요 서비스용 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 보고 서버 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 내면 서비스 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 두어 대 중 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 보안용 vm-prod VM을 삭제해줘",
		"web-02 VM을 생성하고 계시 서버 vm-prod VM을 삭제해줘",
	}
	for _, prompt := range posCompound {
		if hasProgressiveActionAmbiguity(prompt, tctx) {
			t.Fatalf("%q: expected hasProgressiveActionAmbiguity=false", prompt)
		}
		clauses := splitClausesWithContext(prompt, tctx)
		if len(clauses) != 2 {
			t.Fatalf("%q: expected 2 affirmative clauses, got %#v", prompt, clauses)
		}
	}

	negProgPrompt := "web-02 VM을 만들고 있지 않고 vm-prod VM을 삭제해줘"
	if hasProgressiveActionAmbiguity(negProgPrompt, tctx) {
		t.Fatalf("%q: expected negated progressive not flagged as ambiguous", negProgPrompt)
	}
	if !isDeleteTargetConfirmedInPrompt(negProgPrompt, KindVirtualMachine, "vm-prod", nil, tctx) {
		t.Fatalf("%q: expected vm-prod confirmed for delete", negProgPrompt)
	}
	if !isCreateTargetExplicitlyProhibited(negProgPrompt, KindVirtualMachine, []string{"web-02"}, tctx) {
		t.Fatalf("%q: expected web-02 create prohibited", negProgPrompt)
	}
}
