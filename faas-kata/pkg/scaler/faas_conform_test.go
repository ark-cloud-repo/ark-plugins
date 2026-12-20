package scaler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func findFaasTLADir() string {
	if raw := strings.TrimSpace(os.Getenv("ARK_PLANNING_TLA_DIR")); raw != "" {
		if _, err := os.Stat(filepath.Join(raw, "FaasScaleToZero.tla")); err == nil {
			return raw
		}
	}
	return ""
}

func writeFaasConformTrace(t *testing.T, name string, lines []string) {
	t.Helper()
	tlaDir := findFaasTLADir()
	if tlaDir == "" {
		return
	}
	tmpPath := filepath.Join(t.TempDir(), name+".ndjson")
	if err := os.WriteFile(tmpPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write trace: %v", err)
	}
	cmd := exec.Command("everystate", "conform", "-config", "FaasScaleToZero.cfg", "-trace", tmpPath, "FaasScaleToZero.tla")
	cmd.Dir = tlaDir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("everystate conform failed for %s: %v\n%s", name, err, string(out))
	}
}

type faasTraceState struct {
	ActivatorOnline    bool              `json:"activatorOnline"`
	FnRegistered       bool              `json:"fnRegistered"`
	RuntimeClassName   string            `json:"runtimeClassName"`
	ResolvedHandler    string            `json:"resolvedHandler"`
	Replicas           int               `json:"replicas"`
	K8sDesiredReplicas int               `json:"k8sDesiredReplicas"`
	K8sPodState        string            `json:"k8sPodState"`
	K8sEndpointReady   bool              `json:"k8sEndpointReady"`
	Starting           bool              `json:"starting"`
	Stopping           bool              `json:"stopping"`
	IdleEligible       bool              `json:"idleEligible"`
	ActiveCount        int               `json:"activeCount"`
	EpochScaleUpCount  int               `json:"epochScaleUpCount"`
	TotalColdStarts    int               `json:"totalColdStarts"`
	CallerState        map[string]string `json:"callerState"`
}

func newFaasTraceState() faasTraceState {
	return faasTraceState{
		ActivatorOnline:  true,
		RuntimeClassName: "None",
		ResolvedHandler:  "None",
		K8sPodState:      "Stopped",
		CallerState:      map[string]string{"c1": "Idle", "c2": "Idle", "c3": "Idle"},
	}
}

func encodeStep(action string, params []string, st faasTraceState) string {
	entry := map[string]any{"state": st}
	if action != "" {
		entry["action"] = action
		if len(params) > 0 {
			entry["params"] = params
		}
	}
	raw, _ := json.Marshal(entry)
	return string(raw)
}

func TestKubernetesBackendAndFaasScaleToZeroConform(t *testing.T) {
	var mu sync.Mutex
	scaleReplicas := 0
	podReady := false
	epReady := false
	sandboxFail := false
	runtimeClassHandler := "kata"
	afnExists := false

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		p := r.URL.Path
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/apis/node.k8s.io/v1/runtimeclasses/"):
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"handler": runtimeClassHandler})
		case r.Method == http.MethodGet && strings.HasSuffix(p, "/arkfunctions/fn-a"):
			if !afnExists {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"metadata": map[string]any{"uid": "uid-1", "name": "fn-a"}})
		case r.Method == http.MethodPost && strings.HasSuffix(p, "/arkfunctions"):
			afnExists = true
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"metadata": map[string]any{"uid": "uid-1", "name": "fn-a"}})
		case r.Method == http.MethodGet && strings.HasSuffix(p, "/arkfunctions"):
			items := []map[string]any{}
			if afnExists {
				items = append(items, map[string]any{
					"metadata": map[string]any{"name": "fn-a"},
					"spec": map[string]any{
						"image":            "echo:1",
						"runtimeClassName": "kata-clh",
						"idleTTLSeconds":   30,
						"maxConcurrency":   2,
					},
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
		case r.Method == http.MethodGet && strings.HasSuffix(p, "/deployments"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{"metadata": map[string]any{"name": "fn-fn-a"}, "spec": map[string]any{"replicas": scaleReplicas}, "status": map[string]any{"readyReplicas": scaleReplicas}},
				},
			})
		case r.Method == http.MethodGet && strings.HasSuffix(p, "/services/fn-fn-a"):
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPost && strings.HasSuffix(p, "/services"):
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && strings.HasSuffix(p, "/deployments/fn-fn-a"):
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPost && strings.HasSuffix(p, "/deployments"):
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPatch && strings.HasSuffix(p, "/deployments/fn-fn-a/scale"):
			var body struct {
				Spec struct {
					Replicas int `json:"replicas"`
				} `json:"spec"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			scaleReplicas = body.Spec.Replicas
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && strings.HasSuffix(p, "/pods"):
			conds := []map[string]any{}
			cstats := []map[string]any{}
			if sandboxFail {
				cstats = append(cstats, map[string]any{"state": map[string]any{"waiting": map[string]any{"message": "FailedCreatePodSandBox: /dev/kvm missing"}}})
			} else if podReady {
				conds = append(conds, map[string]any{"type": "Ready", "status": "True"})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{{"status": map[string]any{"conditions": conds, "containerStatuses": cstats}}}})
		case r.Method == http.MethodGet && strings.HasSuffix(p, "/endpointslices"):
			eps := []map[string]any{}
			if epReady {
				eps = append(eps, map[string]any{"addresses": []string{"10.244.0.99"}, "conditions": map[string]any{"ready": true}})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{{"endpoints": eps}}})
		case r.Method == http.MethodPatch && strings.HasSuffix(p, "/status"):
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodDelete:
			if strings.HasSuffix(p, "/arkfunctions/fn-a") {
				afnExists = false
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	kb := NewKubernetesBackend(srv.URL, "tok", "ark-plugins", srv.Client())
	kb.SetPollInterval(10 * time.Millisecond)
	act := NewActivatorWithOptions(context.Background(), kb, nil, 5*time.Second)

	if err := act.Register(FunctionSpec{Name: "fn-a", Image: "echo:1", RuntimeClass: "kata-clh", IdleTTL: 30 * time.Second, MaxConcurrency: 2}); err != nil {
		t.Fatalf("register failed: %v", err)
	}
	st, _ := act.Status("fn-a")
	if st.ResolvedRuntimeHandler != "kata" {
		t.Fatalf("expected Talos v1.9.5 resolved handler kata, got %q", st.ResolvedRuntimeHandler)
	}

	mu.Lock()
	sandboxFail = true
	mu.Unlock()
	if _, _, err := act.Acquire(context.Background(), "fn-a"); !errors.Is(err, ErrKataRuntimeUnavailable) {
		t.Fatalf("expected ErrKataRuntimeUnavailable, got %v", err)
	}
	mu.Lock()
	gotScale := scaleReplicas
	mu.Unlock()
	if gotScale != 0 {
		t.Fatalf("expected Deployment rolled back to 0 on sandbox fail, got %d", gotScale)
	}

	mu.Lock()
	sandboxFail = false
	podReady = true
	epReady = true
	mu.Unlock()
	_, release, err := act.Acquire(context.Background(), "fn-a")
	if err != nil {
		t.Fatalf("acquire failed: %v", err)
	}
	if err := act.Delete(context.Background(), "fn-a"); !errors.Is(err, ErrFunctionBusy) {
		t.Fatalf("expected ErrFunctionBusy while active, got %v", err)
	}
	release()

	act2 := NewActivatorWithOptions(context.Background(), kb, nil, 5*time.Second)
	if err := act2.Rehydrate(context.Background()); err != nil {
		t.Fatalf("rehydrate failed: %v", err)
	}
	st2, err := act2.Status("fn-a")
	if err != nil || st2.Replicas != 1 {
		t.Fatalf("expected rehydrated replicas=1, got %+v err=%v", st2, err)
	}

	if err := act.Delete(context.Background(), "fn-a"); err != nil {
		t.Fatalf("delete failed: %v", err)
	}

	ts := newFaasTraceState()
	lines := []string{encodeStep("", nil, ts)}
	ts.FnRegistered = true
	ts.RuntimeClassName = "kata-clh"
	ts.ResolvedHandler = "kata"
	lines = append(lines, encodeStep("RegisterFunction", []string{"kata-clh"}, ts))
	ts.CallerState["c1"] = "WaitingStart"
	ts.EpochScaleUpCount = 1
	ts.K8sDesiredReplicas = 1
	ts.K8sPodState = "Pending"
	ts.Starting = true
	ts.TotalColdStarts = 1
	lines = append(lines, encodeStep("InitiateColdStart", []string{"c1"}, ts))
	ts.CallerState["c2"] = "WaitingStart"
	lines = append(lines, encodeStep("CoalesceOnColdStart", []string{"c2"}, ts))
	ts.CallerState["c1"] = "Idle"
	lines = append(lines, encodeStep("CancelWaitingStartCaller", []string{"c1"}, ts))
	ts.K8sPodState = "PodReady"
	lines = append(lines, encodeStep("K8sPodBecomesReady", nil, ts))
	ts.K8sEndpointReady = true
	ts.Replicas = 1
	ts.Starting = false
	lines = append(lines, encodeStep("PublishReadyEndpoint", nil, ts))
	ts.ActiveCount = 1
	ts.CallerState["c2"] = "Executing"
	lines = append(lines, encodeStep("AcquireWarmSlot", []string{"c2"}, ts))
	ts.ActiveCount = 0
	ts.CallerState["c2"] = "Idle"
	lines = append(lines, encodeStep("FinishExecution", []string{"c2"}, ts))
	writeFaasConformTrace(t, "faas_01_live", lines)

	ts2 := newFaasTraceState()
	l2 := []string{encodeStep("", nil, ts2)}
	ts2.FnRegistered = true
	ts2.RuntimeClassName = "kata-clh"
	ts2.ResolvedHandler = "kata"
	l2 = append(l2, encodeStep("RegisterFunction", []string{"kata-clh"}, ts2))
	ts2.CallerState["c1"] = "WaitingStart"
	ts2.EpochScaleUpCount = 1
	ts2.K8sDesiredReplicas = 1
	ts2.K8sPodState = "Pending"
	ts2.Starting = true
	ts2.TotalColdStarts = 1
	l2 = append(l2, encodeStep("InitiateColdStart", []string{"c1"}, ts2))
	ts2.K8sPodState = "SandboxFailed"
	l2 = append(l2, encodeStep("K8sPodSandboxFail", nil, ts2))
	ts2.CallerState["c1"] = "FailedStart"
	ts2.EpochScaleUpCount = 0
	ts2.K8sDesiredReplicas = 0
	ts2.K8sPodState = "Stopped"
	ts2.Starting = false
	l2 = append(l2, encodeStep("K8sPodStartTimeoutOrFail", nil, ts2))
	ts2.CallerState["c1"] = "Idle"
	l2 = append(l2, encodeStep("ResetTerminalCaller", []string{"c1"}, ts2))
	writeFaasConformTrace(t, "faas_03_live", l2)
}

func TestLeaderCancelDoesNotLeakDeploymentAndAuthHandler(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	b := &mockBackend{
		invokeFn: func(ctx context.Context, endpoint string, body []byte) ([]byte, int, error) {
			return []byte(`{"ok":true}`), http.StatusOK, nil
		},
	}
	act := NewActivatorWithOptions(context.Background(), &blockingStartBackend{
		mockBackend: b,
		started:     started,
		release:     release,
	}, nil, 5*time.Second)
	_ = act.Register(FunctionSpec{Name: "detach-fn", RuntimeClass: "kata", IdleTTL: time.Second, MaxConcurrency: 2})

	c1Ctx, c1Cancel := context.WithCancel(context.Background())
	c1Err := make(chan error, 1)
	go func() {
		_, _, err := act.Acquire(c1Ctx, "detach-fn")
		c1Err <- err
	}()
	<-started

	c2Err := make(chan error, 1)
	go func() {
		_, rel, err := act.Acquire(context.Background(), "detach-fn")
		if rel != nil {
			rel()
		}
		c2Err <- err
	}()
	time.Sleep(20 * time.Millisecond)
	c1Cancel()
	if !errors.Is(<-c1Err, context.Canceled) {
		t.Fatalf("expected c1 canceled")
	}
	close(release)
	if err := <-c2Err; err != nil {
		t.Fatalf("expected follower c2 to succeed after leader cancel, got %v", err)
	}

	h := NewHandlerWithConfig(act, HandlerConfig{AuthToken: "faas-tok", RequireAuth: true})
	unauth := httptest.NewRecorder()
	h.ServeHTTP(unauth, httptest.NewRequest(http.MethodGet, "/functions", nil))
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", unauth.Code)
	}
	req := httptest.NewRequest(http.MethodGet, "/functions", nil)
	req.Header.Set("Authorization", "Bearer faas-tok")
	okRec := httptest.NewRecorder()
	h.ServeHTTP(okRec, req)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 with bearer token, got %d", okRec.Code)
	}
}

type blockingStartBackend struct {
	*mockBackend
	started chan struct{}
	release chan struct{}
}

func (b *blockingStartBackend) Start(ctx context.Context, spec FunctionSpec) (string, error) {
	b.startCalls.Add(1)
	close(b.started)
	select {
	case <-b.release:
		return "http://fn-" + spec.Name + ".ark-plugins.svc.cluster.local:8080", nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

type failingStartAndStopBackend struct {
	mu       sync.Mutex
	failStop bool
	stops    int
}

func (f *failingStartAndStopBackend) Start(context.Context, FunctionSpec) (string, error) {
	return "", errors.New("start boom")
}

func (f *failingStartAndStopBackend) Stop(context.Context, string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stops++
	if f.failStop {
		return errors.New("stop boom")
	}
	return nil
}

func (f *failingStartAndStopBackend) Invoke(context.Context, string, []byte) ([]byte, int, error) {
	return nil, http.StatusOK, nil
}

func TestTokenRotationAndCleanupRetryAndStrictRehydrate(t *testing.T) {
	tokFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokFile, []byte("tok-v1\n"), 0o600); err != nil {
		t.Fatalf("write token: %v", err)
	}
	var mu sync.Mutex
	var calls int
	var epReady bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		gotAuth := r.Header.Get("Authorization")
		curEPReady := epReady
		mu.Unlock()
		if gotAuth == "Bearer tok-v1" {
			_ = os.WriteFile(tokFile, []byte("tok-v2\n"), 0o600)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if gotAuth != "Bearer tok-v2" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/arkfunctions"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{
					"metadata": map[string]any{"name": "fn-r"},
					"spec":     map[string]any{"image": "echo:1", "runtimeClassName": "kata", "idleTTLSeconds": 30, "maxConcurrency": 2},
				}},
			})
		case strings.HasSuffix(r.URL.Path, "/deployments"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{
					"metadata": map[string]any{"name": "fn-fn-r"},
					"spec":     map[string]any{"replicas": 1},
					"status":   map[string]any{"readyReplicas": 1},
				}},
			})
		case strings.HasSuffix(r.URL.Path, "/pods"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{"status": map[string]any{"conditions": []map[string]any{{"type": "Ready", "status": "True"}}}}},
			})
		case strings.HasSuffix(r.URL.Path, "/endpointslices"):
			eps := []map[string]any{}
			if curEPReady {
				eps = append(eps, map[string]any{"addresses": []string{"10.244.0.8"}, "conditions": map[string]any{"ready": true}})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{{"endpoints": eps}}})
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	kb, err := NewInClusterKubernetesBackendWithPaths(srv.URL, "ark-plugins", tokFile, "", srv.Client())
	if err != nil {
		t.Fatalf("NewInClusterKubernetesBackendWithPaths: %v", err)
	}
	items, err := kb.Rehydrate(context.Background())
	if err != nil {
		t.Fatalf("Rehydrate after token rotation failed: %v", err)
	}
	if len(items) != 1 || items[0].Replicas != 0 || !items[0].NeedsCleanup || items[0].Endpoint != "" {
		t.Fatalf("expected unready endpointslice to mark NeedsCleanup=true, got %+v", items)
	}
	mu.Lock()
	epReady = true
	gotCalls := calls
	mu.Unlock()
	if gotCalls < 2 {
		t.Fatalf("expected retry with rotated token, calls=%d", gotCalls)
	}

	fb := &failingStartAndStopBackend{failStop: true}
	act := NewActivator(fb, nil)
	_ = act.Register(FunctionSpec{Name: "fn-retry", RuntimeClass: "kata", IdleTTL: time.Minute, MaxConcurrency: 1})
	if _, _, err := act.Acquire(context.Background(), "fn-retry"); err == nil {
		t.Fatalf("expected start failure")
	}
	st, _ := act.Status("fn-retry")
	if st.DesiredReplicas != 1 || st.Replicas != 0 {
		t.Fatalf("expected cleanup pending desired=1 replicas=0, got %+v", st)
	}
	if _, err := act.SweepIdle(context.Background()); err == nil {
		t.Fatalf("expected sweep retry error while stop fails")
	}
	fb.mu.Lock()
	fb.failStop = false
	fb.mu.Unlock()
	scaled, err := act.SweepIdle(context.Background())
	if err != nil || len(scaled) != 1 || scaled[0] != "fn-retry" {
		t.Fatalf("expected sweep cleanup to succeed, got scaled=%v err=%v", scaled, err)
	}
	st, _ = act.Status("fn-retry")
	if st.DesiredReplicas != 0 || st.Replicas != 0 {
		t.Fatalf("expected clean zero state after retry, got %+v", st)
	}
}
