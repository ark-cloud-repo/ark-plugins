package scaler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type mockBackend struct {
	startCalls atomic.Int32
	stopCalls  atomic.Int32
	startDelay time.Duration
	startErr   error
	invokeFn   func(ctx context.Context, endpoint string, body []byte) ([]byte, int, error)
}

func (m *mockBackend) Start(ctx context.Context, spec FunctionSpec) (string, error) {
	m.startCalls.Add(1)
	if m.startDelay > 0 {
		select {
		case <-time.After(m.startDelay):
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	if m.startErr != nil {
		return "", m.startErr
	}
	return "http://mock-" + spec.Name + ".local:8080", nil
}

func (m *mockBackend) Stop(ctx context.Context, name string) error {
	m.stopCalls.Add(1)
	return nil
}

func (m *mockBackend) Invoke(ctx context.Context, endpoint string, body []byte) ([]byte, int, error) {
	if m.invokeFn != nil {
		return m.invokeFn(ctx, endpoint, body)
	}
	return []byte(`{"ok":true}`), http.StatusOK, nil
}

func TestColdStartCoalescing(t *testing.T) {
	backend := &mockBackend{startDelay: 40 * time.Millisecond}
	act := NewActivator(backend, nil)
	if err := act.Register(FunctionSpec{
		Name:           "resize-img",
		RuntimeClass:   "kata-clh",
		IdleTTL:        30 * time.Second,
		MaxConcurrency: 32,
	}); err != nil {
		t.Fatalf("Register error: %v", err)
	}

	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, code, err := act.Invoke(context.Background(), "resize-img", []byte(`{}`))
			if err != nil {
				errs <- err
				return
			}
			if code != http.StatusOK {
				errs <- errors.New("unexpected status")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent invoke failed: %v", err)
	}

	if got := backend.startCalls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 cold start call across %d requests, got %d", workers, got)
	}
	st, err := act.Status("resize-img")
	if err != nil {
		t.Fatalf("Status error: %v", err)
	}
	if st.ColdStarts != 1 || st.CoalescedWaits != workers-1 || st.Replicas != 1 || st.ActiveRequests != 0 {
		t.Fatalf("unexpected function status: %+v", st)
	}
}

func TestConcurrencyCap(t *testing.T) {
	entered := make(chan struct{}, 2)
	releaseBackend := make(chan struct{})
	backend := &mockBackend{
		invokeFn: func(ctx context.Context, endpoint string, body []byte) ([]byte, int, error) {
			entered <- struct{}{}
			<-releaseBackend
			return []byte(`{"done":true}`), http.StatusOK, nil
		},
	}
	act := NewActivator(backend, nil)
	if err := act.Register(FunctionSpec{
		Name:           "capped-fn",
		RuntimeClass:   "kata-qemu",
		IdleTTL:        30 * time.Second,
		MaxConcurrency: 2,
	}); err != nil {
		t.Fatalf("Register error: %v", err)
	}

	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, err := act.Invoke(context.Background(), "capped-fn", nil)
			if err != nil {
				t.Errorf("in-cap invoke error: %v", err)
			}
		}()
	}

	<-entered
	<-entered

	_, _, err := act.Invoke(context.Background(), "capped-fn", nil)
	if !errors.Is(err, ErrConcurrencyLimit) {
		t.Fatalf("expected ErrConcurrencyLimit, got %v", err)
	}

	close(releaseBackend)
	wg.Wait()

	_, code, err := act.Invoke(context.Background(), "capped-fn", nil)
	if err != nil || code != http.StatusOK {
		t.Fatalf("expected invoke to succeed after release, got code=%d err=%v", code, err)
	}
}

func TestIdleTTLScaleToZero(t *testing.T) {
	var mu sync.Mutex
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	backend := &mockBackend{}
	act := NewActivator(backend, nowFn)
	if err := act.Register(FunctionSpec{
		Name:           "ttl-fn",
		RuntimeClass:   "kata-qemu",
		IdleTTL:        45 * time.Second,
		MaxConcurrency: 4,
	}); err != nil {
		t.Fatalf("Register error: %v", err)
	}

	if _, _, err := act.Invoke(context.Background(), "ttl-fn", nil); err != nil {
		t.Fatalf("Invoke error: %v", err)
	}

	advance(30 * time.Second)
	scaled, err := act.SweepIdle(context.Background())
	if err != nil || len(scaled) != 0 {
		t.Fatalf("expected no scale down before TTL, got %v err=%v", scaled, err)
	}

	advance(20 * time.Second)
	scaled, err = act.SweepIdle(context.Background())
	if err != nil {
		t.Fatalf("SweepIdle error: %v", err)
	}
	if len(scaled) != 1 || scaled[0] != "ttl-fn" {
		t.Fatalf("expected [ttl-fn] scaled down, got %v", scaled)
	}
	if backend.stopCalls.Load() != 1 {
		t.Fatalf("expected 1 stop call, got %d", backend.stopCalls.Load())
	}
	st, _ := act.Status("ttl-fn")
	if st.Replicas != 0 {
		t.Fatalf("expected replicas=0 after scale down, got %d", st.Replicas)
	}
}

func TestHandlerHealthzAndInvoke(t *testing.T) {
	backend := &mockBackend{}
	act := NewActivator(backend, nil)
	h := NewHandler(act)

	hzReq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	hzRec := httptest.NewRecorder()
	h.ServeHTTP(hzRec, hzReq)
	if hzRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got %d", hzRec.Code)
	}

	regPayload := []byte(`{"name":"echo-fn","runtimeClass":"kata-clh","idleTtlSeconds":30,"maxConcurrency":2}`)
	regReq := httptest.NewRequest(http.MethodPost, "/functions", bytes.NewReader(regPayload))
	regRec := httptest.NewRecorder()
	h.ServeHTTP(regRec, regReq)
	if regRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 on POST /functions, got %d: %s", regRec.Code, regRec.Body.String())
	}

	invReq := httptest.NewRequest(http.MethodPost, "/invoke/echo-fn", bytes.NewReader([]byte(`{"msg":"hi"}`)))
	invRec := httptest.NewRecorder()
	h.ServeHTTP(invRec, invReq)
	if invRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on POST /invoke/echo-fn, got %d: %s", invRec.Code, invRec.Body.String())
	}

	var status FunctionStatus
	stReq := httptest.NewRequest(http.MethodGet, "/functions/echo-fn/status", nil)
	stRec := httptest.NewRecorder()
	h.ServeHTTP(stRec, stReq)
	if stRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on status, got %d", stRec.Code)
	}
	if err := json.Unmarshal(stRec.Body.Bytes(), &status); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if status.Replicas != 1 || status.RuntimeClass != "kata-clh" {
		t.Fatalf("unexpected status: %+v", status)
	}
}
