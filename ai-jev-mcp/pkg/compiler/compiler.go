package compiler

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var (
	ErrEmptyPrompt = errors.New("intent prompt is required")

	reNamed     = regexp.MustCompile(`(?i)\b(?:named|called|name)\s+([a-z0-9][a-z0-9-]{0,62})`)
	reTarget    = regexp.MustCompile(`(?i)\b(?:vm|virtual\s*machine|pod|vpc|subnet|volume|disk|floating\s*ip|fip)\s+([a-z0-9][a-z0-9-]{0,62})`)
	reCIDR      = regexp.MustCompile(`\b(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})\b`)
	reVCPU      = regexp.MustCompile(`(?i)\b(\d+)\s*(?:vcpu|cpu|cores?)\b`)
	reMemGiB    = regexp.MustCompile(`(?i)\b(\d+)\s*(?:gb|gib|g)\s*(?:ram|mem|memory)?\b`)
	reSizeGiB   = regexp.MustCompile(`(?i)\b(\d+)\s*(?:gb|gib)\b`)
	reSplitConj = regexp.MustCompile(`(?i)\s*(?:;|&&|\bthen\b|\band\b)\s*`)
)

func Compile(input CompileInput) (TransactionRequest, error) {
	prompt := strings.TrimSpace(input.Prompt)
	if prompt == "" {
		return TransactionRequest{}, ErrEmptyPrompt
	}
	tenant := strings.TrimSpace(input.TenantID)
	if tenant == "" {
		tenant = "default"
	}

	clauses := splitClauses(prompt)
	ops := make([]TransactionOperation, 0, len(clauses))
	diffs := make([]GhostResourceDiff, 0, len(clauses))

	for idx, clause := range clauses {
		op := compileClause(idx+1, clause, tenant)
		ops = append(ops, op)
		diffs = append(diffs, GhostResourceDiff{
			OperationID: op.OperationID,
			Action:      op.Action,
			Kind:        op.Kind,
			TargetName:  op.TargetName,
			PreviewNote: fmt.Sprintf("Ghost preview: %s %s %q (staged, not committed)", op.Action, op.Kind, op.TargetName),
		})
	}

	return TransactionRequest{
		Mode:       TransactionModeStaged,
		Comment:    fmt.Sprintf("Jev staged ghost blueprint: %s", prompt),
		AutoCommit: false,
		Operations: ops,
		GhostState: GhostPreview{
			StagedOnly:           true,
			AutoCommit:           false,
			RequiresConfirmation: true,
			DryRunBadge:          "STAGED_GHOST_PREVIEW",
			ResourceDiffs:        diffs,
		},
	}, nil
}

func splitClauses(prompt string) []string {
	parts := reSplitConj.Split(prompt, -1)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return []string{prompt}
	}
	return out
}

func compileClause(index int, clause, tenant string) TransactionOperation {
	lower := strings.ToLower(clause)
	action := detectAction(lower)
	kind := detectKind(lower)
	target := detectTargetName(clause, kind, index)
	spec := buildSpec(clause, lower, kind, action)

	return TransactionOperation{
		OperationID: fmt.Sprintf("jev-op-%02d", index),
		Action:      action,
		Kind:        kind,
		TenantID:    tenant,
		TargetName:  target,
		Spec:        spec,
	}
}

func detectAction(lower string) string {
	switch {
	case containsAny(lower, "delete", "remove", "destroy", "drop", "release"):
		return ActionDelete
	case containsAny(lower, "update", "resize", "scale", "patch", "modify", "attach"):
		return ActionUpdate
	default:
		return ActionCreate
	}
}

func detectKind(lower string) string {
	switch {
	case containsAny(lower, "floating ip", "floating-ip", "fip"):
		return KindFloatingIP
	case containsAny(lower, "subnet"):
		return KindSubnet
	case containsAny(lower, "vpc"):
		return KindVPC
	case containsAny(lower, "volume", "disk", "pvc", "storage"):
		return KindVolume
	case containsAny(lower, "pod", "container", "function"):
		return KindPod
	default:
		return KindVirtualMachine
	}
}

func detectTargetName(clause, kind string, index int) string {
	if m := reNamed.FindStringSubmatch(clause); len(m) == 2 {
		return strings.ToLower(m[1])
	}
	if m := reTarget.FindStringSubmatch(clause); len(m) == 2 {
		candidate := strings.ToLower(m[1])
		if candidate != "with" && candidate != "in" && candidate != "on" && candidate != "for" {
			return candidate
		}
	}
	prefix := "vm"
	switch kind {
	case KindPod:
		prefix = "pod"
	case KindVPC:
		prefix = "vpc"
	case KindSubnet:
		prefix = "subnet"
	case KindVolume:
		prefix = "vol"
	case KindFloatingIP:
		prefix = "fip"
	}
	return fmt.Sprintf("ghost-%s-%02d", prefix, index)
}

func buildSpec(clause, lower, kind, action string) map[string]any {
	spec := map[string]any{
		"ghostPreview": true,
		"sourceClause": clause,
	}
	if action == ActionDelete {
		return spec
	}
	switch kind {
	case KindVirtualMachine:
		vcpu := 2
		if m := reVCPU.FindStringSubmatch(clause); len(m) == 2 {
			if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
				vcpu = n
			}
		}
		memMiB := 4096
		if m := reMemGiB.FindStringSubmatch(clause); len(m) == 2 {
			if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
				memMiB = n * 1024
			}
		}
		spec["vcpu"] = vcpu
		spec["memory_mib"] = memMiB
		spec["image_ref"] = "ubuntu-24.04-cloudimg"
	case KindPod:
		vcpu := 1
		if m := reVCPU.FindStringSubmatch(clause); len(m) == 2 {
			if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
				vcpu = n
			}
		}
		memMiB := 1024
		if m := reMemGiB.FindStringSubmatch(clause); len(m) == 2 {
			if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
				memMiB = n * 1024
			}
		}
		spec["vcpu"] = vcpu
		spec["memory_mib"] = memMiB
		spec["image_ref"] = "ghcr.io/ark-cloud-os/workload:latest"
	case KindVPC:
		cidr := "10.100.0.0/16"
		if m := reCIDR.FindStringSubmatch(clause); len(m) == 2 {
			cidr = m[1]
		}
		spec["cidr_block"] = cidr
		spec["mtu"] = 1400
	case KindSubnet:
		cidr := "10.100.1.0/24"
		if m := reCIDR.FindStringSubmatch(clause); len(m) == 2 {
			cidr = m[1]
		}
		spec["cidr_block"] = cidr
		spec["nat_outgoing"] = !strings.Contains(lower, "private")
	case KindVolume:
		sizeGiB := 20
		if m := reSizeGiB.FindStringSubmatch(clause); len(m) == 2 {
			if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
				sizeGiB = n
			}
		}
		spec["size_gib"] = sizeGiB
		spec["storage_pool"] = "ceph-rbd-nvme"
	case KindFloatingIP:
		spec["nic_name"] = "eth0"
	}
	return spec
}

func CompileWithContext(_ context.Context, input CompileInput, _ Config) (TransactionRequest, error) {
	tx, err := Compile(input)
	if err != nil {
		return TransactionRequest{}, err
	}
	tx.EngineSource = EngineSourceDeterministicFallback
	return tx, nil
}

func normalizeTenant(tenant string) string {
	trimmed := strings.ToLower(strings.TrimSpace(tenant))
	if trimmed == "" {
		return "default"
	}
	return trimmed
}

func containsAny(s string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}
