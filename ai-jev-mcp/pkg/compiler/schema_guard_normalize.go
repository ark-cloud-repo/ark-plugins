package compiler

import (
	"fmt"
	"strings"
)

func normalizeAction(raw string) (string, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case ActionCreate, "CREATE":
		return ActionCreate, nil
	case ActionUpdate, "UPDATE":
		return ActionUpdate, nil
	case ActionDelete, "DELETE":
		return ActionDelete, nil
	default:
		return "", fmt.Errorf("unsupported action %q", raw)
	}
}

func validateAllowedKind(raw string) (string, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case KindVirtualMachine, "VIRTUAL_MACHINE":
		return KindVirtualMachine, nil
	case KindPod, "POD":
		return KindPod, nil
	case KindVPC, "VPC":
		return KindVPC, nil
	case KindSubnet, "SUBNET":
		return KindSubnet, nil
	case KindFloatingIP, "FLOATING_IP":
		return KindFloatingIP, nil
	case KindVolume, "VOLUME":
		return KindVolume, nil
	default:
		return "", fmt.Errorf("resource kind %q is not allowed", raw)
	}
}

func enforceCreateRequiredImageRef(
	kind string,
	target string,
	raw map[string]any,
	tctx *TenantContext,
	prompt string,
	extraSubnets []string,
) error {
	reqImg, hasReqImg, err := extractRequiredCreateImageRef(kind, target, raw, tctx, prompt, extraSubnets)
	if err != nil {
		return err
	}
	if !hasReqImg {
		return nil
	}
	gotImg := readString(raw["image_ref"])
	if gotImg == "" {
		return fmt.Errorf("create %s %q omitted explicitly requested image_ref %q", kind, target, reqImg)
	}
	if gotImg != reqImg {
		return fmt.Errorf("create %s %q image_ref %q does not match prompt image_ref %q", kind, target, gotImg, reqImg)
	}
	return nil
}
