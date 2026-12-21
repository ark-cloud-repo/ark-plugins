package scaler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCheckFunctionPodReadyFastFailsOnSandboxEvent(t *testing.T) {
	var mu sync.Mutex
	var scaleReplicas []int
	var eventQuery string

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/pods"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{
						"metadata": map[string]any{"name": "fn-echo-abc123", "uid": "pod-uid-cur"},
						"status": map[string]any{
							"conditions":        []map[string]any{},
							"containerStatuses": []map[string]any{},
						},
					},
				},
			})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/events"):
			mu.Lock()
			eventQuery = r.URL.RawQuery
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{
						"involvedObject": map[string]any{"uid": "pod-uid-cur"},
						"reason":         "FailedCreatePodSandBox",
						"message":        "Failed to create pod sandbox on node-secret-host: no runtime for \"kata\" is configured",
					},
				},
			})
		case r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/deployments/fn-echo/scale"):
			var body struct {
				Spec struct {
					Replicas int `json:"replicas"`
				} `json:"spec"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode scale patch: %v", err)
			}
			mu.Lock()
			scaleReplicas = append(scaleReplicas, body.Spec.Replicas)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"spec": map[string]any{"replicas": body.Spec.Replicas}})
		case r.Method == http.MethodPatch:
			_ = json.NewEncoder(w).Encode(map[string]any{})
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer ts.Close()

	kb := &KubernetesBackend{
		baseURL:           ts.URL,
		namespace:         "ark-plugins",
		tokenProvider:     func(bool) (string, error) { return "test-tok", nil },
		httpClient:        ts.Client(),
		pollInterval:      10 * time.Millisecond,
		eventPollInterval: 50 * time.Millisecond,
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
	if strings.Contains(fatalErr.Error(), "node-secret-host") {
		t.Fatalf("expected sanitized error without raw node event text, got %q", fatalErr.Error())
	}

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, scaleErr := kb.Start(ctx, FunctionSpec{Name: "echo", Image: "echo:v1"})
	if !errors.Is(scaleErr, ErrKataRuntimeUnavailable) {
		t.Fatalf("expected Start ErrKataRuntimeUnavailable, got %v", scaleErr)
	}
	if strings.Contains(scaleErr.Error(), "node-secret-host") {
		t.Fatalf("expected Start sanitized error, got %q", scaleErr.Error())
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("expected fast fail, took %v", time.Since(start))
	}

	mu.Lock()
	defer mu.Unlock()
	decoded, _ := url.QueryUnescape(eventQuery)
	if !strings.Contains(decoded, "involvedObject.name=fn-echo-abc123") ||
		!strings.Contains(decoded, "involvedObject.uid=pod-uid-cur") ||
		!strings.Contains(decoded, "reason=FailedCreatePodSandBox") {
		t.Fatalf("unexpected event fieldSelector query: %q", decoded)
	}
	if !reflect.DeepEqual(scaleReplicas, []int{1, 0}) {
		t.Fatalf("expected scale patch sequence [1 0], got %v", scaleReplicas)
	}
}

func TestCheckPodRuntimeEventsIgnoresStaleUIDAndCNIMessages(t *testing.T) {
	var mu sync.Mutex
	var scaleReplicas []int
	var eventCalls int

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/pods"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{
						"metadata": map[string]any{"name": "fn-echo-abc123", "uid": "pod-uid-cur"},
						"status": map[string]any{
							"conditions":        []map[string]any{},
							"containerStatuses": []map[string]any{},
						},
					},
				},
			})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/events"):
			mu.Lock()
			eventCalls++
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{
						"involvedObject": map[string]any{"uid": "pod-uid-old"},
						"reason":         "FailedCreatePodSandBox",
						"message":        "Failed to create pod sandbox: no runtime for \"kata\" is configured",
					},
					{
						"involvedObject": map[string]any{"uid": "pod-uid-cur"},
						"reason":         "FailedCreatePodSandBox",
						"message":        "networkPlugin cni failed to set up pod fn-kata-echo_ark-plugins network: kvm bridge timeout",
					},
				},
			})
		case r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/deployments/fn-echo/scale"):
			var body struct {
				Spec struct {
					Replicas int `json:"replicas"`
				} `json:"spec"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			scaleReplicas = append(scaleReplicas, body.Spec.Replicas)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"spec": map[string]any{"replicas": body.Spec.Replicas}})
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer ts.Close()

	kb := &KubernetesBackend{
		baseURL:           ts.URL,
		namespace:         "ark-plugins",
		tokenProvider:     func(bool) (string, error) { return "test-tok", nil },
		httpClient:        ts.Client(),
		pollInterval:      10 * time.Millisecond,
		eventPollInterval: 5 * time.Second,
	}

	throttle := make(map[string]time.Time)
	ready, fatalErr, err := kb.checkFunctionPodReadyWithThrottle(context.Background(), "echo", throttle)
	if err != nil || ready || fatalErr != nil {
		t.Fatalf("expected stale UID and CNI event ignored, got ready=%v fatal=%v err=%v", ready, fatalErr, err)
	}
	ready, fatalErr, err = kb.checkFunctionPodReadyWithThrottle(context.Background(), "echo", throttle)
	if err != nil || ready || fatalErr != nil {
		t.Fatalf("expected throttled poll clean, got ready=%v fatal=%v err=%v", ready, fatalErr, err)
	}

	mu.Lock()
	defer mu.Unlock()
	if eventCalls != 1 {
		t.Fatalf("expected 1 throttled /events call per pod UID, got %d", eventCalls)
	}
	if len(scaleReplicas) != 0 {
		t.Fatalf("expected no scale patches for stale/CNI events, got %v", scaleReplicas)
	}
}
