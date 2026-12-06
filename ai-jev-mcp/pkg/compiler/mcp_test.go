package compiler

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMCPAuthTenantBindingBodyAndConcurrencyLimits(t *testing.T) {
	unauthWithKey := NewHandlerWithConfig("default", Config{APIKey: "gemini-key"})
	callReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)))
	unauthRec := httptest.NewRecorder()
	unauthWithKey.ServeHTTP(unauthRec, callReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when APIKey configured without AuthToken, got %d", unauthRec.Code)
	}

	h := NewHandlerWithConfig("default", Config{
		AuthToken:     "control-plane-token",
		MaxBodyBytes:  256,
		MaxConcurrent: 1,
	})

	noHdrRec := httptest.NewRecorder()
	h.ServeHTTP(noHdrRec, httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))))
	if noHdrRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", noHdrRec.Code)
	}

	mismatchReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader([]byte(
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"compile_intent_to_staged_tx","arguments":{"prompt":"create vpc v1","tenant_id":"tenant-a","tenant_context":{"tenant_id":"tenant-b"}}}}`,
	)))
	mismatchReq.Header.Set("Authorization", "Bearer control-plane-token")
	mismatchRec := httptest.NewRecorder()
	h.ServeHTTP(mismatchRec, mismatchReq)
	if mismatchRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on tenant_context mismatch, got %d", mismatchRec.Code)
	}

	oversized := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"compile_intent_to_staged_tx","arguments":{"prompt":"` + strings.Repeat("a", 300) + `"}}}`
	overReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader([]byte(oversized)))
	overReq.Header.Set("Authorization", "Bearer control-plane-token")
	overRec := httptest.NewRecorder()
	h.ServeHTTP(overRec, overReq)
	if overRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on oversized body, got %d", overRec.Code)
	}
}

func TestMCPBodyReadTimeoutAndConcurrencyBeforeBodyRead(t *testing.T) {
	h := NewHandlerWithConfig("default", Config{
		AuthToken:       "tok",
		BodyReadTimeout: 100 * time.Millisecond,
		MaxConcurrent:   1,
	})
	srv := httptest.NewServer(h)
	defer srv.Close()

	slowStart := time.Now()
	pr, pw := io.Pipe()

	slowReq, err := http.NewRequest(http.MethodPost, srv.URL+"/mcp", pr)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	slowReq.Header.Set("Authorization", "Bearer tok")
	slowReq.Header.Set("Content-Type", "application/json")
	slowReq.ContentLength = -1

	type respResult struct {
		status int
		err    error
	}
	slowDone := make(chan respResult, 1)
	go func() {
		resp, reqErr := srv.Client().Do(slowReq)
		if reqErr != nil {
			slowDone <- respResult{err: reqErr}
			return
		}
		_ = resp.Body.Close()
		slowDone <- respResult{status: resp.StatusCode}
	}()

	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0"`)
	time.Sleep(25 * time.Millisecond)

	secondReq, err := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
	if err != nil {
		t.Fatalf("NewRequest second: %v", err)
	}
	secondReq.Header.Set("Authorization", "Bearer tok")
	secondReq.Header.Set("Content-Type", "application/json")
	secondResp, err := srv.Client().Do(secondReq)
	if err != nil {
		t.Fatalf("second request failed: %v", err)
	}
	_ = secondResp.Body.Close()
	if secondResp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 before stalled body read while semaphore occupied, got %d", secondResp.StatusCode)
	}

	slowRes := <-slowDone
	_ = pw.Close()
	if slowRes.err != nil {
		t.Fatalf("slow request transport err: %v", slowRes.err)
	}
	if slowRes.status != http.StatusRequestTimeout {
		t.Fatalf("expected 408 on stalled request body, got %d", slowRes.status)
	}
	if elapsed := time.Since(slowStart); elapsed > 2*time.Second {
		t.Fatalf("body read timeout took too long: %s", elapsed)
	}
}
