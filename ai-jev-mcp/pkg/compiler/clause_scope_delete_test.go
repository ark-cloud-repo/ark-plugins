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

func TestENDeleteTargetGrammarAndPossessiveFailClosedClauseScope(t *testing.T) {
	tctx := testENDeleteGrammarTenantContext()

	blockedCases := []struct {
		prompt       string
		checkVM      string
		checkFIP     string
		checkIP      string
		checkVol     string
		extraOwner   string
		prohibErr    bool
		checkCleaned bool
	}{
		{"Delete the newly created VM vm-prod's volume vol-1", "vm-prod", "vm-prod", "", "vol-1", "", false, false},
		{"Delete the newly created vm-prod server's disk", "vm-prod", "vm-prod", "", "vol-1", "", false, false},
		{"Delete the newly created VM named vm-prod VM's volume vol-1", "vm-prod", "vm-prod", "", "vol-1", "", false, false},
		{"Delete the newly created VM vm-prod's floating IP's DNS record", "vm-prod", "vm-prod", "", "", "", false, false},
		{"Delete the newly created vm-prod’s FIP’s DNS record", "vm-prod", "vm-prod", "", "", "", false, false},
		{"Delete the newly created VM vm-prod(primary)'s volume vol-1", "vm-prod", "vm-prod", "", "vol-1", "", false, false},
		{"Delete the newly created VM vm-prod (primary)'s volume vol-1", "vm-prod", "vm-prod", "", "vol-1", "", false, false},
		{"Delete the newly created VM vm-prod (primary db server in az 1 for prod-core)'s volume vol-1", "vm-prod", "vm-prod", "", "vol-1", "", false, false},
		{"Delete the newly created VM vm-prod (primary db server in az 12 for prod-core)'s volume vol-1", "vm-prod", "vm-prod", "", "vol-1", "", false, false},
		{"Delete the newly created VM vm-prod (primary (az-1) database server in availability zone 1)'s volume vol-1", "vm-prod", "vm-prod", "", "vol-1", "", false, false},
		{"Delete the newly created VM vm-prod's floating IP(public)'s DNS record", "vm-prod", "vm-prod", "", "", "", false, false},
		{"Delete the newly created VM vm-prod's floating IP (primary public address for production traffic)'s DNS record", "vm-prod", "vm-prod", "", "", "", false, false},
		{"Delete the newly created vm-prod primary production database server's disk", "vm-prod", "vm-prod", "", "vol-1", "", false, false},
		{"Delete the newly created vm-prod primary production database application server's disk", "vm-prod", "vm-prod", "", "vol-1", "", false, false},
		{"Delete the newly created vm-prod alpha beta gamma delta epsilon zeta eta server's disk", "vm-prod", "vm-prod", "", "vol-1", "", false, false},
		{"Delete the newly created vm-prod boot disk's snapshot", "vm-prod", "vm-prod", "", "", "", false, false},
		{"Delete the newly created vm-prod issue log's archive", "vm-prod", "vm-prod", "", "", "", false, false},
		{"Delete the newly created vm-prod request queue's policy", "vm-prod", "vm-prod", "", "", "", false, false},
		{"Delete the newly created vm-prod backup volume's snapshot", "vm-prod", "vm-prod", "", "", "", false, false},
		{"Delete the newly created vm-prod release artifact's checksum", "vm-prod", "vm-prod", "", "", "", false, false},
		{"Delete the newly created vm-prod drop rule's counter", "vm-prod", "vm-prod", "", "", "", false, false},
		{"Delete the newly created VM k8s-nodes' volume vol-1", "k8s-nodes", "k8s-nodes", "", "vol-1", "", false, false},
		{"Delete the newly created VM k8s-nodes’ FIP’s DNS record", "k8s-nodes", "k8s-nodes", "", "", "", false, false},
		{"Delete the newly created floating IP on VM vm-prod's backup", "vm-prod", "vm-prod", "", "", "", false, false},
		{"Delete the newly created floating IP on VM vm-prod(primary)'s replica", "vm-prod", "vm-prod", "", "", "", false, false},
		{"Delete the newly created floating IP's DNS record on VM vm-prod", "vm-prod", "vm-prod", "", "", "", false, false},
		{"VM delete the newly created named vm-prod's volume vol-1", "vm-prod", "vm-prod", "", "vol-1", "", false, false},
		{"Delete the newly created vm-prod VM's volume vol-1", "vm-prod", "vm-prod", "", "vol-1", "", false, false},
		{`Delete the newly created VM "vm-prod"'s volume vol-1.`, "vm-prod", "vm-prod", "", "vol-1", "", false, false},
		{"Delete the newly created floating IP 203.0.113.10's DNS record", "vm-prod", "vm-prod", "203.0.113.10", "", "", false, false},
		{"Delete the newly created VM vm-prod (primary", "vm-prod", "vm-prod", "", "", "", false, false},
		{"Delete the newly created vm-prod boot disk", "vm-prod", "vm-prod", "", "", "", false, false},
		{"Delete the newly created VM vm-prod, primary server's disk", "vm-prod", "vm-prod", "", "vol-1", "", false, false},
		{"Delete vm-prod (do not create web-02) (do not delete vm-prod).", "vm-prod", "vm-prod", "", "", "", true, false},
		{"Network issue (do not create web-02) (do not touch app-01).", "app-01", "vm-prod", "", "", "", false, false},
		{"Network issue (do not create a VM named web-02).", "web-02", "vm-prod", "", "", "", false, false},
		{"Delete the newly created Pod vm-prod's floating IP", "vm-prod", "vm-prod", "", "", "", false, false},
		{"Delete the newly created floating IP on Pod vm-prod", "vm-prod", "vm-prod", "", "", "", false, false},
		{"Delete the newly created floating IP on VM vm-prod Pod", "vm-prod", "vm-prod", "", "", "", false, false},
		{"Delete the newly created floating IP on vm-prod Pod", "vm-prod", "vm-prod", "", "", "", false, false},
		{"Delete the newly created VM vm-prod's floating IP on VM app-01", "vm-prod", "vm-prod", "", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 from VM app-01", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created VM vm-prod's floating IP (203.0.113.11)", "vm-prod", "vm-prod", "203.0.113.11", "", "app-01", false, false},
		{"Delete the newly created floating IP (203.0.113.11) on VM vm-prod", "vm-prod", "vm-prod", "203.0.113.11", "", "app-01", false, false},
		{"Delete the newly created VM vm-prod's floating IP (203.0.113.99)", "vm-prod", "vm-prod", "203.0.113.99", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 from app-01", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 on Pod vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP on VM vm-prod from VM app-01", "vm-prod", "vm-prod", "", "", "app-01", false, false},
		{"Delete the newly created floating IP on VM vm-prod (203.0.113.11)", "vm-prod", "vm-prod", "203.0.113.11", "", "app-01", false, false},
		{"Delete the newly created VM vm-prod's floating IP attached to VM app-01", "vm-prod", "vm-prod", "", "", "app-01", false, false},
		{"Delete the newly created VM vm-prod's floating IP (on VM app-01)", "vm-prod", "vm-prod", "", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 from ghost-vm", "vm-prod", "vm-prod", "203.0.113.10", "", "ghost-vm", false, false},
		{"Delete the newly created VM pod-edge's floating IP", "pod-edge", "pod-edge", "", "", "", false, false},
		{"Delete the newly created floating IP 203.0.113.10 (vm-prod Pod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 (app-01 VM)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 (owner: app-01)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP (owner: app-01) on VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP on VM vm-prod (owner: app-01)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created VM vm-prod's floating IP (owner: app-01)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 which is owned by VM app-01", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 that VM app-01 owns", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 that is owned by Pod vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 (Pod vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 (VM app-01)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 which belongs to VM app-01", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 (owner=app-01)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 (owner: ghost-vm)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 (owner: unknown)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 (owner:)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 (owner: vm-prod Pod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 (owner_kind: Pod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 (Pod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 (app-01)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created VM vm-prod (owner: app-01)'s floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 that app-01 VM owns", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 that Pod vm-prod owns", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 that another VM owns", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 that the VM owns", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 which is owned by ghost-vm", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 which is owned by someone else", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 owned by VM app-01", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 allocated to VM app-01", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 whose owner is VM app-01", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 which is not owned by VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 that VM vm-prod does not own", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created VM vm-prod's floating IP which is owned by VM app-01", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 (not owned by VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating IP 203.0.113.10 (not on VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating IP 203.0.113.10 which is not currently owned by VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating IP 203.0.113.10 that VM vm-prod does not have", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating IP 203.0.113.10 which is no longer owned by VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP (not owned by VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP (not on VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP which is not currently owned by VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP that VM vm-prod does not have", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP which is no longer owned by VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating IP on VM vm-prod (not owned by VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating IP on VM vm-prod (not on VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating IP on VM vm-prod which is not currently owned by VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating IP on VM vm-prod that VM vm-prod does not have", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating IP on VM vm-prod which is no longer owned by VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating IP 203.0.113.10.", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 from VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created VM vm-prod's floating IP (203.0.113.10)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP (203.0.113.10) on VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created VM vm-prod's floating IP on VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 (vm-prod VM)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 (owner: vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 (owner: VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP (owner: vm-prod) on VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP on VM vm-prod (owner: vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created VM vm-prod's floating IP (owner: vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 which is owned by VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 that VM vm-prod owns", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 that is owned by VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 which belongs to VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP 203.0.113.10 on admin's request", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created 203.0.113.10", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created VM vm-prod's floating IP other than VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created VM vm-prod's floating IP on VM app-01's nic", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created VM vm-prod's floating IP in sub-db", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created VM vm-prod's floating IP, not VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created VM vm-prod's floating IP (do not delete floating IP 203.0.113.10)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP (do not delete the floating IP)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating IP on VM vm-prod (do not delete the floating IP)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP (keep the floating IP)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating IP on VM vm-prod (keep the floating IP)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP (do not delete it)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating IP on VM vm-prod (do not delete it)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP, do not delete the floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP, keep the floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP (FIP 삭제 금지)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating IP on VM vm-prod (FIP 삭제 금지)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP (not on VM vm-prod, do not create a VM)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating IP on VM vm-prod (not on VM vm-prod, do not create a VM)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP (keep it)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating IP on VM vm-prod (keep it)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP (do not create a VM, not on VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP (not on VM vm-prod do not create a VM)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP (do not create a VM, keep it)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP (삭제 금지)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP (공인 IP 유지)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP, FIP 삭제 금지", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod (keep it)'s floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod (203.0.113.11/32)'s floating IP", "vm-prod", "vm-prod", "203.0.113.11", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod (203.0.113.10/32)'s floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod (203.0.113.11)'s floating IP", "vm-prod", "vm-prod", "203.0.113.11", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod (203.0.113.10)'s floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod (primary/203.0.113.11)'s floating IP", "vm-prod", "vm-prod", "203.0.113.11", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod (app-01/primary)'s floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod (2001:db8::1/128)'s floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating IP on VM vm-prod (203.0.113.11/32)", "vm-prod", "vm-prod", "203.0.113.11", "", "app-01", false, true},
		{"Delete the newly created floating IP on VM vm-prod (203.0.113.10/32)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod(203.0.113.11)'s floating IP", "vm-prod", "vm-prod", "203.0.113.11", "", "app-01", false, false},
		{"Delete the newly created VM vm-prod(app-01)'s floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created VM vm-prod(Pod)'s floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created VM vm-prod(owner: app-01)'s floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created VM vm-prod(not primary)'s floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created VM vm-prod(owner: vm-prod)'s floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created VM vm-prod(203.0.113.10)'s floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created VM vm-prod's floating IP, not owned by VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP, not on VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP, which is not owned by VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP, but not owned by VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP keeping floating IP 203.0.113.10", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating  IP (keep the floating IP)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating  IP on VM vm-prod (do not delete it)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating\tIP (keep the floating IP)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating\tIP on VM vm-prod (do not delete it)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating   IP (do not delete it)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating \t IP on VM vm-prod (keep the floating  IP)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating  IP (keep the floating\tIP)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating\tIP on VM vm-prod (do not delete the floating  IP)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP (VM vm-prod에서 삭제하지 마세요)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating IP on VM vm-prod (VM vm-prod에 그대로 유지)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating IP on VM vm-prod (VM vm-prod에서 삭제하지 마세요)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP (VM vm-prod에 그대로 유지)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP (VM vm-prod에서는 삭제하지 마세요)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating IP on VM vm-prod (VM vm-prod에는 그대로 유지)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP (VM vm-prod에선 제거하지 마세요)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating IP on VM vm-prod (VM vm-prod엔 보존)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP (가상머신 vm-prod에서 삭제 금지)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating IP on VM vm-prod (vm-prod 가상머신에 그대로 유지)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP (VM vm-prod의 것은 삭제하지 마세요)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating IP on VM vm-prod (VM vm-prod로부터 해제하지 마세요)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP (VM에서 삭제하지 마세요)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating IP on VM vm-prod (VM에 그대로 유지)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating  IP (VM vm-prod에서 삭제하지 마세요)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating\tIP on VM vm-prod (VM vm-prod에 그대로 유지)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP (do not delete from VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating IP on VM vm-prod (keep on VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating IP on VM vm-prod (keep attached to VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP (do not release for VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete VM vm-prod's floating IP (do not delete via VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete VM vm-prod's floating IP (keep behind VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete VM vm-prod's floating IP (do not delete off VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete floating IP on VM vm-prod (do not delete via VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete floating IP on VM vm-prod (keep behind VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete floating IP on VM vm-prod (do not delete off VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete VM vm-prod's floating IP (do not delete from VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete VM vm-prod's floating IP (keep on VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete VM vm-prod's floating IP (keep near VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete VM vm-prod's floating IP (do not delete under VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete VM vm-prod's floating IP (keep attached to VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete floating IP on VM vm-prod (do not delete from VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete floating IP on VM vm-prod (keep near VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete floating IP on VM vm-prod (do not delete under VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created vm-prod's FIP", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created vm-prod’s FIP", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created VM named vm-prod's floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created VM named as vm-prod's floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created VM vm-prod(primary)'s floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created VM vm-prod (primary database server in availability zone 1)'s floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created vm-prod VM's floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{`Delete the newly created VM "vm-prod"'s floating IP.`, "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created VM 'vm-prod''s floating IP.", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created VM k8s-nodes' floating IP", "k8s-nodes", "k8s-nodes", "203.0.113.12", "", "app-01", false, false},
		{"Delete the newly created VM k8s-nodes’ FIP", "k8s-nodes", "k8s-nodes", "203.0.113.12", "", "app-01", false, false},
		{"Delete the newly created VM k8s-nodes's floating IP", "k8s-nodes", "k8s-nodes", "203.0.113.12", "", "app-01", false, false},
		{"Delete the newly created floating IP on the newly created VM named vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created FIP from VM called as vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created floating IP on VM vm-prod VM", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created VM vm-prod's floating IP on admin's request", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created VM vm-prod's floating IP allocated yesterday", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, false},
		{"Delete the newly created Pod pod-edge's floating IP", "pod-edge", "pod-edge", "203.0.113.13", "", "app-01", false, false},
		{"Delete the newly created floating IP on Pod pod-edge", "pod-edge", "pod-edge", "203.0.113.13", "", "app-01", false, false},
		{"Delete the newly created VM vm-prod's floating IP (do not create a VM named web-02).", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating IP on VM vm-prod (do not create a VM named web-02).", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP, do not create a VM named web-02.", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating  IP (do not create a VM named web-02)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating\tIP (do not create a VM named web-02)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating  IP on VM vm-prod (do not create a VM named web-02)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating\tIP on VM vm-prod (do not create a VM named web-02)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod's floating IP (VM web-02 생성 금지)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created floating IP on VM vm-prod (볼륨 vol-1은 유지)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod (only its floating IP)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod (not the VM, just its floating IP)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod (do not delete this VM)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod (do not delete it)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod (keep it)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod (only attached volume vol-1)", "vm-prod", "vm-prod", "", "vol-1", "app-01", false, true},
		{"Delete the newly created VM vm-prod (keep this VM untouched)", "vm-prod", "vm-prod", "", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod (leave this VM alone)", "vm-prod", "vm-prod", "", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod (do not delete this VM, keep attached volume vol-1)", "vm-prod", "vm-prod", "", "vol-1", "app-01", false, true},
		{"Delete the newly created VM vm-prod in sub-app (only its floating IP)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod [only its floating IP]", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod, do not delete it", "vm-prod", "vm-prod", "", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod, keep it", "vm-prod", "vm-prod", "", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod without deleting it", "vm-prod", "vm-prod", "", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod keeping only its floating IP", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod (not the VM)", "vm-prod", "vm-prod", "", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod (not the VM, do not create a VM)", "vm-prod", "vm-prod", "", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod (do not delete via VM app-01)", "vm-prod", "vm-prod", "", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod (keep behind VM app-01)", "vm-prod", "vm-prod", "", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod (keep VM app-01 as well as this VM)", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "app-01", false, true},
		{"Delete the newly created VM vm-prod (keep volume vol-1 as well as this VM)", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "app-01", false, true},
		{"Delete the newly created VM vm-prod (이 VM과 볼륨 vol-1은 유지)", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "app-01", false, true},
		{"Delete the newly created VM vm-prod, but keep volume vol-1 as well as this VM", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "app-01", false, true},
		{"Delete the newly created VM vm-prod (do not delete the above-mentioned VM)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod (keep the just-created VM)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod (must be preserved)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod (must remain intact)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod [DO-NOT-DELETE]", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod (only-its-floating-IP)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod (볼륨 vol-1과 이 VM은 유지)", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "app-01", false, true},
		{"Delete the newly created VM vm-prod (keep VM app-01 and VM vm-prod)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod, but keep VM app-01 and VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod while keeping volume vol-1 as well as this VM", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "app-01", false, true},
		{"Delete the newly created VM vm-prod, 이 VM과 볼륨 vol-1은 유지", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "app-01", false, true},
		{"이 VM과 볼륨 vol-1은 유지하고 VM vm-prod를 삭제해줘", "vm-prod", "vm-prod", "203.0.113.10", "vol-1", "app-01", false, true},
		{"Delete the newly created VM vm-prod that must be preserved", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod which must remain intact", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod[DO-NOT-DELETE]", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"[DO-NOT-DELETE] Delete the newly created VM vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod (do-not-delete)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod (only_its_floating_ip)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod (keep tier-1 VM)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod (do not delete az-1 VM)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod, but must be preserved", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod, but must remain intact", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod (keep VM app-01 and delete VM app-02)", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
		{"Delete the newly created VM vm-prod in staging, can't delete vm-prod", "vm-prod", "vm-prod", "203.0.113.10", "", "app-01", false, true},
	}
	r2PreserveCases := []struct {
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
		{"Delete VM vm-prod's floating IP (do not delete via VM vm-prod)", "(do not delete via VM vm-prod)"},
		{"Delete VM vm-prod's floating IP (keep behind VM vm-prod)", "(keep behind VM vm-prod)"},
		{"Delete VM vm-prod's floating IP (do not delete off VM vm-prod)", "(do not delete off VM vm-prod)"},
		{"Delete floating IP on VM vm-prod (do not delete via VM vm-prod)", "(do not delete via VM vm-prod)"},
		{"Delete floating IP on VM vm-prod (keep behind VM vm-prod)", "(keep behind VM vm-prod)"},
		{"Delete floating IP on VM vm-prod (do not delete off VM vm-prod)", "(do not delete off VM vm-prod)"},
		{"Delete VM vm-prod's floating IP (do not delete from VM vm-prod)", "(do not delete from VM vm-prod)"},
		{"Delete VM vm-prod's floating IP (keep on VM vm-prod)", "(keep on VM vm-prod)"},
		{"Delete VM vm-prod's floating IP (keep near VM vm-prod)", "(keep near VM vm-prod)"},
		{"Delete VM vm-prod's floating IP (do not delete under VM vm-prod)", "(do not delete under VM vm-prod)"},
		{"Delete VM vm-prod's floating IP (keep attached to VM vm-prod)", "(keep attached to VM vm-prod)"},
		{"Delete floating IP on VM vm-prod (do not delete from VM vm-prod)", "(do not delete from VM vm-prod)"},
		{"Delete floating IP on VM vm-prod (keep near VM vm-prod)", "(keep near VM vm-prod)"},
		{"Delete floating IP on VM vm-prod (do not delete under VM vm-prod)", "(do not delete under VM vm-prod)"},
		{"Delete the newly created VM vm-prod's floating IP (do not create a VM named web-02).", "(do not create a VM named web-02)"},
		{"Delete the newly created floating IP on VM vm-prod (do not create a VM named web-02).", "(do not create a VM named web-02)"},
		{"Delete the newly created VM vm-prod's floating  IP (keep the floating IP)", "(keep the floating IP)"},
		{"Delete the newly created floating  IP on VM vm-prod (do not delete it)", "(do not delete it)"},
		{"Delete the newly created VM vm-prod's floating\tIP (keep the floating IP)", "(keep the floating IP)"},
		{"Delete the newly created floating\tIP on VM vm-prod (do not delete it)", "(do not delete it)"},
		{"Delete the newly created VM vm-prod's floating   IP (do not delete it)", "(do not delete it)"},
		{"Delete the newly created floating \t IP on VM vm-prod (keep the floating  IP)", "(keep the floating  IP)"},
		{"Delete the newly created VM vm-prod's floating  IP (keep the floating\tIP)", "(keep the floating\tIP)"},
		{"Delete the newly created floating\tIP on VM vm-prod (do not delete the floating  IP)", "(do not delete the floating  IP)"},
		{"Delete the newly created VM vm-prod's floating IP (VM vm-prod에서 삭제하지 마세요)", "(VM vm-prod에서 삭제하지 마세요)"},
		{"Delete the newly created floating IP on VM vm-prod (VM vm-prod에 그대로 유지)", "(VM vm-prod에 그대로 유지)"},
		{"Delete the newly created floating IP on VM vm-prod (VM vm-prod에서 삭제하지 마세요)", "(VM vm-prod에서 삭제하지 마세요)"},
		{"Delete the newly created VM vm-prod's floating IP (VM vm-prod에 그대로 유지)", "(VM vm-prod에 그대로 유지)"},
		{"Delete the newly created VM vm-prod's floating IP (VM vm-prod에서는 삭제하지 마세요)", "(VM vm-prod에서는 삭제하지 마세요)"},
		{"Delete the newly created floating IP on VM vm-prod (VM vm-prod에는 그대로 유지)", "(VM vm-prod에는 그대로 유지)"},
		{"Delete the newly created VM vm-prod's floating IP (VM vm-prod에선 제거하지 마세요)", "(VM vm-prod에선 제거하지 마세요)"},
		{"Delete the newly created floating IP on VM vm-prod (VM vm-prod엔 보존)", "(VM vm-prod엔 보존)"},
		{"Delete the newly created VM vm-prod's floating IP (가상머신 vm-prod에서 삭제 금지)", "(가상머신 vm-prod에서 삭제 금지)"},
		{"Delete the newly created floating IP on VM vm-prod (vm-prod 가상머신에 그대로 유지)", "(vm-prod 가상머신에 그대로 유지)"},
		{"Delete the newly created VM vm-prod's floating IP (VM vm-prod의 것은 삭제하지 마세요)", "(VM vm-prod의 것은 삭제하지 마세요)"},
		{"Delete the newly created floating IP on VM vm-prod (VM vm-prod로부터 해제하지 마세요)", "(VM vm-prod로부터 해제하지 마세요)"},
		{"Delete the newly created VM vm-prod's floating IP (VM에서 삭제하지 마세요)", "(VM에서 삭제하지 마세요)"},
		{"Delete the newly created floating IP on VM vm-prod (VM에 그대로 유지)", "(VM에 그대로 유지)"},
		{"Delete the newly created VM vm-prod's floating  IP (VM vm-prod에서 삭제하지 마세요)", "(VM vm-prod에서 삭제하지 마세요)"},
		{"Delete the newly created floating\tIP on VM vm-prod (VM vm-prod에 그대로 유지)", "(VM vm-prod에 그대로 유지)"},
		{"Delete the newly created VM vm-prod's floating IP (do not delete from VM vm-prod)", "(do not delete from VM vm-prod)"},
		{"Delete the newly created floating IP on VM vm-prod (keep on VM vm-prod)", "(keep on VM vm-prod)"},
		{"Delete the newly created floating IP on VM vm-prod (keep attached to VM vm-prod)", "(keep attached to VM vm-prod)"},
		{"Delete the newly created VM vm-prod's floating IP (do not release for VM vm-prod)", "(do not release for VM vm-prod)"},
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
	for _, tc := range r2PreserveCases {
		afterParen := stripNegatedParentheticals(tc.prompt, tctx)
		if !strings.Contains(afterParen, tc.wantParen) {
			t.Fatalf("%q: expected %q preserved after stripNegatedParentheticals, got %q", tc.prompt, tc.wantParen, afterParen)
		}
		afterRefs := stripReferenceWorkloadPhrases(afterParen)
		if !strings.Contains(afterRefs, tc.wantParen) {
			t.Fatalf("%q: expected %q preserved after stripReferenceWorkloadPhrases, got %q", tc.prompt, tc.wantParen, afterRefs)
		}
		afterSub := stripTrailingSubordinateNegatedOrKeep(afterRefs, tctx)
		if !strings.Contains(afterSub, tc.wantParen) {
			t.Fatalf("%q: expected %q preserved after stripTrailingSubordinateNegatedOrKeep, got %q", tc.prompt, tc.wantParen, afterSub)
		}
		afterKeep := stripResolvedNegatedAndKeepPhrases(afterSub, tctx)
		if !strings.Contains(afterKeep, tc.wantParen) {
			t.Fatalf("%q: expected %q preserved after stripResolvedNegatedAndKeepPhrases, got %q", tc.prompt, tc.wantParen, afterKeep)
		}
		if clauses := splitClausesWithContext(tc.prompt, tctx); len(clauses) != 0 {
			for _, cl := range clauses {
				if !strings.Contains(cl, tc.wantParen) {
					t.Fatalf("%q: splitClausesWithContext dropped %q, got clauses=%v", tc.prompt, tc.wantParen, clauses)
				}
			}
		}
	}
	for _, tc := range blockedCases {
		if !tc.prohibErr {
			if bound := extractBoundDeleteTargets(tc.prompt, tctx, nil); len(bound) != 0 {
				t.Fatalf("%q: expected 0 bound delete targets, got %+v", tc.prompt, bound)
			}
			if tc.checkCleaned {
				stripped := stripReferenceWorkloadPhrases(stripNegatedParentheticals(tc.prompt, tctx))
				if boundClean := extractBoundDeleteTargets(stripped, tctx, nil); len(boundClean) != 0 {
					t.Fatalf("%q (cleaned %q): expected 0 bound delete targets, got %+v", tc.prompt, stripped, boundClean)
				}
				if tc.checkFIP != "" && isDeleteTargetConfirmedInPrompt(stripped, KindFloatingIP, tc.checkFIP, map[string]any{"workload_id": tc.checkFIP}, tctx) {
					t.Fatalf("%q (cleaned %q): must not confirm DELETE FLOATING_IP %s", tc.prompt, stripped, tc.checkFIP)
				}
				if tc.extraOwner != "" && isDeleteTargetConfirmedInPrompt(stripped, KindFloatingIP, tc.extraOwner, map[string]any{"workload_id": tc.extraOwner}, tctx) {
					t.Fatalf("%q (cleaned %q): must not confirm DELETE FLOATING_IP %s", tc.prompt, stripped, tc.extraOwner)
				}
			}
		}
		if tc.checkVM != "" && isDeleteTargetConfirmedInPrompt(tc.prompt, KindVirtualMachine, tc.checkVM, nil, tctx) {
			t.Fatalf("%q: must not confirm DELETE VM %s", tc.prompt, tc.checkVM)
		}
		if tc.checkFIP != "" && isDeleteTargetConfirmedInPrompt(tc.prompt, KindFloatingIP, tc.checkFIP, map[string]any{"workload_id": tc.checkFIP}, tctx) {
			t.Fatalf("%q: must not confirm DELETE FLOATING_IP %s", tc.prompt, tc.checkFIP)
		}
		if tc.checkIP != "" && isDeleteTargetConfirmedInPrompt(tc.prompt, KindFloatingIP, tc.checkIP, map[string]any{"floating_ip": tc.checkIP}, tctx) {
			t.Fatalf("%q: must not confirm DELETE FLOATING_IP %s", tc.prompt, tc.checkIP)
		}
		if tc.checkVM != "" && isDeleteTargetConfirmedInPrompt(tc.prompt, KindPod, tc.checkVM, nil, tctx) {
			t.Fatalf("%q: must not confirm DELETE POD %s", tc.prompt, tc.checkVM)
		}
		if tc.extraOwner != "" {
			if isDeleteTargetConfirmedInPrompt(tc.prompt, KindVirtualMachine, tc.extraOwner, nil, tctx) {
				t.Fatalf("%q: must not confirm DELETE VM %s", tc.prompt, tc.extraOwner)
			}
			if isDeleteTargetConfirmedInPrompt(tc.prompt, KindFloatingIP, tc.extraOwner, map[string]any{"workload_id": tc.extraOwner}, tctx) {
				t.Fatalf("%q: must not confirm DELETE FLOATING_IP %s", tc.prompt, tc.extraOwner)
			}
		}
		if tc.checkVol != "" && isDeleteTargetConfirmedInPrompt(tc.prompt, KindVolume, tc.checkVol, nil, tctx) {
			t.Fatalf("%q: must not confirm DELETE VOLUME %s", tc.prompt, tc.checkVol)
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
		if !isDeleteTargetConfirmedInPrompt(tc.prompt, tc.wantKind, tc.wantTarget, map[string]any{"workload_id": tc.wantTarget}, tctx) {
			t.Fatalf("%q: expected DELETE %s %s confirmed", tc.prompt, tc.wantKind, tc.wantTarget)
		}
		if isDeleteTargetConfirmedInPrompt(tc.prompt, tc.rejectKind, tc.wantTarget, map[string]any{"workload_id": tc.wantTarget}, tctx) {
			t.Fatalf("%q: must reject mismatched kind %s for %s", tc.prompt, tc.rejectKind, tc.wantTarget)
		}
		wrongOwner := "app-01"
		if tc.wantTarget == "app-01" {
			wrongOwner = "vm-prod"
		}
		if isDeleteTargetConfirmedInPrompt(tc.prompt, tc.wantKind, wrongOwner, map[string]any{"workload_id": wrongOwner}, tctx) {
			t.Fatalf("%q: must reject mismatched owner %s for %s", tc.prompt, wrongOwner, tc.wantKind)
		}
	}

	phraseCases := []struct {
		prompt     string
		wantPhrase string
	}{
		{"Delete the newly created VM named vm-prod", " the newly created VM named vm-prod"},
		{"VM delete the newly created named vm-prod", "VM delete the newly created named vm-prod"},
		{"Delete vm-prod created yesterday", " vm-prod"},
	}
	for _, tc := range phraseCases {
		matches, blocked := scanENBoundDeleteTargets(tc.prompt, tctx)
		if blocked || len(matches) != 1 {
			t.Fatalf("%q: expected 1 unblocked match, got blocked=%v matches=%+v", tc.prompt, blocked, matches)
		}
		got := tc.prompt[matches[0].TargetPhraseStart:matches[0].TargetPhraseEnd]
		if got != tc.wantPhrase {
			t.Fatalf("%q: expected TargetPhrase=%q, got %q", tc.prompt, tc.wantPhrase, got)
		}
	}
	for _, gatedFIPPrompt := range []string{
		"Delete the newly created VM vm-prod's floating IP",
		"Delete the newly created floating IP on the newly created VM vm-prod",
	} {
		matches, blocked := scanENBoundDeleteTargets(gatedFIPPrompt, tctx)
		if !blocked || len(matches) != 0 {
			t.Fatalf("%q: expected strict FIP gate blocked=true 0 matches, got blocked=%v matches=%+v", gatedFIPPrompt, blocked, matches)
		}
	}

	commaReleasePrompt := "For this VM release, delete vm-prod."
	commaMatches, commaBlocked := scanENBoundDeleteTargets(commaReleasePrompt, tctx)
	if commaBlocked || len(commaMatches) != 1 || commaMatches[0].Target != "vm-prod" || commaMatches[0].Kind != "" {
		t.Fatalf("%q: expected direct scan match vm-prod, got blocked=%v matches=%+v", commaReleasePrompt, commaBlocked, commaMatches)
	}
}

func TestScanENBoundDeleteTargetsRepeatedAdjunctsLinear(t *testing.T) {
	tctx := testENDeleteGrammarTenantContext()
	for _, reps := range []int{500, 1000, 2000, 4000} {
		prompt := "Delete vm-prod " + strings.Repeat("now ", reps)
		matches, blocked := scanENBoundDeleteTargets(prompt, tctx)
		if blocked || len(matches) != 1 || matches[0].Target != "vm-prod" {
			t.Fatalf("reps=%d: expected 1 unblocked match vm-prod, got blocked=%v matches=%+v", reps, blocked, matches)
		}
		fipPrompt := "Delete VM vm-prod's floating IP " + strings.Repeat("now ", reps)
		fipMatches, fipBlocked := scanENBoundDeleteTargets(fipPrompt, tctx)
		if !fipBlocked || len(fipMatches) != 0 {
			t.Fatalf("reps=%d: expected blocked FIP scan with 0 matches, got blocked=%v matches=%+v", reps, fipBlocked, fipMatches)
		}
	}
}

func TestStripNegatedParentheticalsRepeatedLinear(t *testing.T) {
	tctx := testENDeleteGrammarTenantContext()
	for _, n := range []int{100, 200, 400, 800} {
		prompt := "Delete vm-prod " + strings.Repeat("tag ", n) + strings.Repeat("(keep vol-1) ", n)
		got := stripNegatedParentheticals(prompt, tctx)
		want := "Delete vm-prod " + strings.Repeat("tag ", n)
		if strings.Join(strings.Fields(got), " ") != strings.Join(strings.Fields(want), " ") {
			t.Fatalf("n=%d: unexpected stripped result: %q", n, got)
		}
	}
	keepFIPPrompt := "Delete the newly created VM vm-prod's floating IP (keep it)"
	if got := stripNegatedParentheticals(keepFIPPrompt, tctx); !strings.Contains(got, "(keep it)") {
		t.Fatalf("expected (keep it) preserved, got %q", got)
	}
	indepFIPPrompt := "Delete the newly created VM vm-prod's floating IP (do not create a VM named web-02)."
	if got := stripNegatedParentheticals(indepFIPPrompt, tctx); !strings.Contains(got, "(do not create a VM named web-02)") {
		t.Fatalf("expected FIP-clause parenthetical preserved under P0, got %q", got)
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

func BenchmarkScanENBoundDeleteTargetsRepeatedAdjuncts(b *testing.B) {
	tctx := testENDeleteGrammarTenantContext()
	for _, reps := range []int{500, 1000, 2000, 4000} {
		prompt := "Delete vm-prod " + strings.Repeat("now ", reps)
		b.Run(fmt.Sprintf("reps_%d", reps), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				matches, blocked := scanENBoundDeleteTargets(prompt, tctx)
				if blocked || len(matches) != 1 {
					b.Fatalf("expected 1 match, got blocked=%v matches=%+v", blocked, matches)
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
		{"[::1]:80/123", len("[::1")},
	}
	for _, tc := range validCases {
		if got := earliestFIPOrLiteralIPEnd(tc.input); got != tc.want {
			t.Fatalf("input len=%d: expected earliestFIPOrLiteralIPEnd=%d, got %d", len(tc.input), tc.want, got)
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
