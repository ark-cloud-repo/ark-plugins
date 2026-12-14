package manifestcheck

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestJevChartRenderedEnvEnforcesAuthOnCompiledServer(t *testing.T) {
	root := repoRoot(t)
	chartDir := filepath.Join(root, "ai-jev-mcp", "charts", "ai-jev-mcp")

	cmd := exec.Command(
		"helm", "template", "jev-test", chartDir,
		"--namespace", "ark-plugins",
		"--set", "auth.existingSecret=jev-auth",
		"--set", "gemini.existingSecret=jev-gemini",
	)
	rendered, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helm template failed: %v\n%s", err, string(rendered))
	}

	var deployDoc map[string]any
	dec := yaml.NewDecoder(bytes.NewReader(rendered))
	for {
		var doc map[string]any
		dErr := dec.Decode(&doc)
		if dErr == io.EOF {
			break
		}
		if dErr != nil {
			t.Fatalf("decode rendered YAML: %v", dErr)
		}
		if doc["kind"] == "Deployment" {
			deployDoc = doc
			break
		}
	}
	if deployDoc == nil {
		t.Fatal("rendered chart missing Deployment")
	}

	podSpec := deployDoc["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	containers := podSpec["containers"].([]any)
	c0 := containers[0].(map[string]any)
	imageRef, _ := c0["image"].(string)
	if imageRef != "ghcr.io/ark-cloud-repo/ai-jev-mcp:0.6.0" {
		t.Fatalf("unexpected container image %q", imageRef)
	}

	rawArgs := c0["args"].([]any)
	var defaultTenantArg string
	hasAddr8093 := false
	for _, a := range rawArgs {
		s, _ := a.(string)
		if s == "-addr=:8093" {
			hasAddr8093 = true
		}
		if strings.HasPrefix(s, "-default-tenant=") {
			defaultTenantArg = s
		}
	}
	if !hasAddr8093 || defaultTenantArg != "-default-tenant=default" {
		t.Fatalf("unexpected rendered args: %v", rawArgs)
	}

	envList := c0["env"].([]any)
	childEnv := append([]string(nil), os.Environ()...)
	seenKeys := make(map[string]bool)
	for _, item := range envList {
		m := item.(map[string]any)
		name, _ := m["name"].(string)
		seenKeys[name] = true
		if val, ok := m["value"].(string); ok {
			childEnv = append(childEnv, fmt.Sprintf("%s=%s", name, val))
			continue
		}
		vf, _ := m["valueFrom"].(map[string]any)
		ref, _ := vf["secretKeyRef"].(map[string]any)
		if name == "JEV_MCP_AUTH_TOKEN" {
			if ref["name"] != "jev-auth" || ref["key"] != "JEV_MCP_AUTH_TOKEN" {
				t.Fatalf("unexpected JEV_MCP_AUTH_TOKEN secretKeyRef: %+v", ref)
			}
			childEnv = append(childEnv, "JEV_MCP_AUTH_TOKEN=chart-rendered-secret")
		}
		if name == "GEMINI_API_KEY" {
			if ref["name"] != "jev-gemini" || ref["key"] != "GEMINI_API_KEY" {
				t.Fatalf("unexpected GEMINI_API_KEY secretKeyRef: %+v", ref)
			}
		}
	}
	for _, reqKey := range []string{
		"JEV_MCP_AUTH_TOKEN",
		"GEMINI_API_KEY",
		"GEMINI_MODEL",
		"GEMINI_BASE_URL",
		"GEMINI_ALLOWED_HOSTS",
		"GEMINI_TIMEOUT_MS",
		"MCP_MAX_BODY_BYTES",
		"MCP_MAX_CONCURRENT",
	} {
		if !seenKeys[reqKey] {
			t.Fatalf("rendered deployment missing env var %s", reqKey)
		}
	}

	binPath := filepath.Join(t.TempDir(), "jev-mcp")
	buildCmd := exec.Command("go", "build", "-o", binPath, "./ai-jev-mcp/cmd/jev-mcp")
	buildCmd.Dir = root
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build jev-mcp: %v\n%s", err, string(out))
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen 127.0.0.1:0: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	tcpLn, ok := ln.(*net.TCPListener)
	if !ok {
		t.Fatal("expected TCPListener")
	}
	sockFile, err := tcpLn.File()
	if err != nil {
		t.Fatalf("listener File(): %v", err)
	}
	t.Cleanup(func() { _ = sockFile.Close() })

	srvCmd := exec.Command(binPath, "-addr=fd:3", defaultTenantArg)
	srvCmd.Env = childEnv
	srvCmd.ExtraFiles = []*os.File{sockFile}
	var logBuf bytes.Buffer
	srvCmd.Stdout = &logBuf
	srvCmd.Stderr = &logBuf
	if err := srvCmd.Start(); err != nil {
		t.Fatalf("start jev-mcp: %v", err)
	}
	t.Cleanup(func() {
		if srvCmd.Process != nil {
			_ = srvCmd.Process.Kill()
			_, _ = srvCmd.Process.Wait()
		}
	})

	baseURL := "http://" + ln.Addr().String()
	httpClient := &http.Client{Timeout: 5 * time.Second}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, reqErr := httpClient.Get(baseURL + "/healthz")
		if reqErr == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}

	hzResp, err := httpClient.Get(baseURL + "/healthz")
	if err != nil {
		t.Fatalf("/healthz request failed: %v\nlogs:\n%s", err, logBuf.String())
	}
	_ = hzResp.Body.Close()
	if hzResp.StatusCode != http.StatusOK {
		t.Fatalf("expected /healthz 200, got %d", hzResp.StatusCode)
	}

	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize"}`
	unauthResp, err := httpClient.Post(baseURL+"/mcp", "application/json", strings.NewReader(initBody))
	if err != nil {
		t.Fatalf("unauthenticated POST /mcp failed: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", unauthResp.StatusCode)
	}

	wrongReq, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(initBody))
	wrongReq.Header.Set("Authorization", "Bearer wrong-token")
	wrongReq.Header.Set("Content-Type", "application/json")
	wrongResp, err := httpClient.Do(wrongReq)
	if err != nil {
		t.Fatalf("wrong-token POST /mcp failed: %v", err)
	}
	_ = wrongResp.Body.Close()
	if wrongResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 with invalid bearer token, got %d", wrongResp.StatusCode)
	}

	okReq, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(initBody))
	okReq.Header.Set("Authorization", "Bearer chart-rendered-secret")
	okReq.Header.Set("Content-Type", "application/json")
	okResp, err := httpClient.Do(okReq)
	if err != nil {
		t.Fatalf("authorized POST /mcp failed: %v", err)
	}
	defer okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with chart-rendered bearer token, got %d", okResp.StatusCode)
	}
	var rpcOut struct {
		Result map[string]any `json:"result"`
		Error  any            `json:"error"`
	}
	if err := json.NewDecoder(okResp.Body).Decode(&rpcOut); err != nil {
		t.Fatalf("decode authorized /mcp response: %v", err)
	}
	if rpcOut.Error != nil || rpcOut.Result == nil {
		t.Fatalf("expected successful initialize result, got %+v", rpcOut)
	}
}
