package compiler

import (
	"strings"
	"testing"
)

func TestWorkloadImageParserStandardOCIReference(t *testing.T) {
	validRefs := []string{
		"127.0.0.1:80/123",
		"[::1]:80/123",
		"[::1]/123",
		"127.0.0.1/12/34",
		"127.0.0.1:80/123/update:latest",
		"[::1]:80/123/delete:latest",
		"registry:80/acme/nginx",
		"registry:80/org/foo__bar:prod",
		"registry:80/org/foo--bar:prod",
		"localhost:7/nginx",
		"ubuntu:24.04",
		"ubuntu-24.04-cloudimg",
		"oci://127.0.0.1:80/123",
		"oci://[::1]:80/123",
		"docker://127.0.0.1:80/123",
		"https://127.0.0.1:8443/123.qcow2",
		"https://[::1]:8443/123.qcow2",
		"127.0.0.1:80/123@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}
	for _, ref := range validRefs {
		if !isValidWorkloadImageRef(ref) {
			t.Fatalf("expected valid image ref %q to pass", ref)
		}
	}

	invalidRefs := []string{
		"registry:80/org/foo._bar:prod",
		"registry:80/org/foo_.bar:prod",
		"registry:80/org/foo..bar:prod",
		"registry:80/org/foo___bar:prod",
		"registry:80/org/FooBar:prod",
		"oci://registry:80/org/foo._bar:prod",
		"registry:0/org/app:prod",
		"registry:080/org/app:prod",
		"registry:70000/org/app:prod",
		"[:::]:80/123",
		"[::ffff:127.0.0.1]:80/123",
		"999.999.999.999:80/123",
		"12345",
		"127.0.0.1",
		"127.0.0.1:80/123@sha256:short",
		"https://bad_host/img.qcow2",
		"https://127.0.0.1:8443/",
	}
	for _, ref := range invalidRefs {
		if isValidWorkloadImageRef(ref) {
			t.Fatalf("expected invalid image ref %q to be rejected", ref)
		}
	}

	for _, img := range []string{
		"127.0.0.1:80/123",
		"[::1]:80/123",
		"oci://127.0.0.1:80/123",
		"oci://[::1]:80/123",
		"https://[::1]:8443/123.qcow2",
	} {
		prompt := "Create VM vm-a\nimage: " + img
		matches := scanExplicitWorkloadImageMatches(prompt)
		if len(matches) != 1 || matches[0].err != nil || matches[0].val != img {
			t.Fatalf("prompt %q: expected match %q, got %+v", prompt, img, matches)
		}
		if masked := maskExplicitWorkloadImages(prompt); strings.Contains(masked, img) || !strings.Contains(masked, "#IMG#") {
			t.Fatalf("prompt %q: expected #IMG# mask, got %q", prompt, masked)
		}
		phPrompt, table := maskExplicitWorkloadImagePlaceholders(prompt)
		if strings.Contains(phPrompt, img) || len(table) != 1 || restoreExplicitWorkloadImagePlaceholders(phPrompt, table) != prompt {
			t.Fatalf("prompt %q: unexpected placeholder roundtrip ph=%q table=%+v", prompt, phPrompt, table)
		}
	}

	badMatches := scanExplicitWorkloadImageMatches("Create VM vm-a\nimage: registry:80/org/foo._bar:prod")
	if len(badMatches) != 1 || badMatches[0].err == nil {
		t.Fatalf("expected error match for invalid separator foo._bar, got %+v", badMatches)
	}
}
