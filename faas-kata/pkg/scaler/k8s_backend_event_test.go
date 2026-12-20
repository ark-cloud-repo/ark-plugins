package scaler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCheckFunctionPodReadyFastFailsOnSandboxEvent(t *testing.T) {
	var mu sync.Mutex
	var scaledToZero bool

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/pods"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{
						"metadata": map[string]any{"name": "fn-echo-abc123"},
						"status": map[string]any{
							"conditions":        []map[string]any{},
							"containerStatuses": []map[string]any{},
						},
					},
				},
			})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/events"):
			if !strings.Contains(r.URL.RawQuery, "fn-echo-abc123") {
				t.Fatalf("expected involvedObject.name fieldSelector, got %q", r.URL.RawQuery)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{
						"reason":  "FailedCreatePodSandBox",
						"message": "Failed to create pod sandbox: no runtime for \"kata\" is configured",
					},
				},
			})
		case r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/deployments/fn-echo/scale"):
			mu.Lock()
			scaledToZero = true
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"spec": map[string]any{"replicas": 0}})
		case r.Method == http.MethodPatch:
			_ = json.NewEncoder(w).Encode(map[string]any{})
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer ts.Close()

	kb := &KubernetesBackend{
		baseURL:       ts.URL,
		namespace:     "ark-plugins",
		tokenProvider: func(bool) (string, error) { return "test-tok", nil },
		httpClient:    ts.Client(),
		pollInterval:  10 * time.Millisecond,
	}

	ready, fatalErr, err := kb.checkFunctionPodReady(context.Background(), "echo")
	if err != nil {
		t.Fatalf("unexpected transient error: %v", err)
	}
	if ready {
		t.Fatal("expected pod not ready")
	}
	if !errors.Is(fatalErr, ErrKataRuntimeUnavailable) {
		t.Fatalf("expected ErrKataRuntimeUnavailable, got %v", fatalErr)
	}

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, scaleErr := kb.Start(ctx, FunctionSpec{Name: "echo", Image: "echo:v1"})
	if !errors.Is(scaleErr, ErrKataRuntimeUnavailable) {
		t.Fatalf("expected Start ErrKataRuntimeUnavailable, got %v", scaleErr)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("expected fast fail, took %v", time.Since(start))
	}
	mu.Lock()
	defer mu.Unlock()
	if !scaledToZero {
		t.Fatal("expected rollback scale-to-zero patch on sandbox runtime failure")
	}
}
