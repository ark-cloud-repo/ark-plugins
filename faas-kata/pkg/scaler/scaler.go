package scaler

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

var (
	ErrFunctionNotFound = errors.New("function not found")
	ErrConcurrencyLimit = errors.New("concurrency limit reached")
	ErrInvalidFunction  = errors.New("invalid function specification")
)

type FunctionSpec struct {
	Name           string        `json:"name"`
	Image          string        `json:"image,omitempty"`
	RuntimeClass   string        `json:"runtimeClass,omitempty"`
	IdleTTL        time.Duration `json:"idleTtl"`
	MaxConcurrency int           `json:"maxConcurrency"`
	TargetURL      string        `json:"targetUrl,omitempty"`
}

type FunctionStatus struct {
	Name           string    `json:"name"`
	RuntimeClass   string    `json:"runtimeClass"`
	Replicas       int       `json:"replicas"`
	ActiveRequests int       `json:"activeRequests"`
	MaxConcurrency int       `json:"maxConcurrency"`
	IdleTTLSeconds int64     `json:"idleTtlSeconds"`
	ColdStarts     int64     `json:"coldStarts"`
	CoalescedWaits int64     `json:"coalescedWaits"`
	LastUsed       time.Time `json:"lastUsed,omitempty"`
	Endpoint       string    `json:"endpoint,omitempty"`
}

type Backend interface {
	Start(ctx context.Context, spec FunctionSpec) (string, error)
	Stop(ctx context.Context, name string) error
	Invoke(ctx context.Context, endpoint string, body []byte) ([]byte, int, error)
}

type HTTPBackend struct {
	Client *http.Client
}

func (b *HTTPBackend) Start(ctx context.Context, spec FunctionSpec) (string, error) {
	if strings.TrimSpace(spec.TargetURL) != "" {
		return spec.TargetURL, nil
	}
	return fmt.Sprintf("http://%s.ark-plugins.svc.cluster.local:8080", spec.Name), nil
}

func (b *HTTPBackend) Stop(ctx context.Context, name string) error {
	return nil
}

func (b *HTTPBackend) Invoke(ctx context.Context, endpoint string, body []byte) ([]byte, int, error) {
	client := b.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	return out, resp.StatusCode, nil
}

type fnState struct {
	spec       FunctionSpec
	replicas   int
	endpoint   string
	active     int
	lastUsed   time.Time
	starting   bool
	startCh    chan struct{}
	startErr   error
	stopping   bool
	stopCh     chan struct{}
	coldStarts int64
	coalesced  int64
}

type Activator struct {
	mu        sync.Mutex
	functions map[string]*fnState
	backend   Backend
	now       func() time.Time
}

func NewActivator(backend Backend, nowFn func() time.Time) *Activator {
	if backend == nil {
		backend = &HTTPBackend{}
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Activator{
		functions: make(map[string]*fnState),
		backend:   backend,
		now:       nowFn,
	}
}

func (a *Activator) Register(spec FunctionSpec) error {
	name := strings.TrimSpace(spec.Name)
	if name == "" {
		return fmt.Errorf("%w: name is required", ErrInvalidFunction)
	}
	if strings.TrimSpace(spec.RuntimeClass) == "" {
		spec.RuntimeClass = "kata-qemu"
	}
	if spec.RuntimeClass != "kata-qemu" && spec.RuntimeClass != "kata-clh" {
		return fmt.Errorf("%w: unsupported runtimeClass %q", ErrInvalidFunction, spec.RuntimeClass)
	}
	if spec.IdleTTL <= 0 {
		spec.IdleTTL = 60 * time.Second
	}
	if spec.MaxConcurrency <= 0 {
		spec.MaxConcurrency = 10
	}
	spec.Name = name

	a.mu.Lock()
	defer a.mu.Unlock()
	if existing, ok := a.functions[name]; ok {
		existing.spec = spec
		return nil
	}
	a.functions[name] = &fnState{
		spec: spec,
	}
	return nil
}

func (a *Activator) Status(name string) (FunctionStatus, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	st, ok := a.functions[name]
	if !ok {
		return FunctionStatus{}, ErrFunctionNotFound
	}
	return statusFromState(st), nil
}

func (a *Activator) List() []FunctionStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]FunctionStatus, 0, len(a.functions))
	for _, st := range a.functions {
		out = append(out, statusFromState(st))
	}
	return out
}

func statusFromState(st *fnState) FunctionStatus {
	return FunctionStatus{
		Name:           st.spec.Name,
		RuntimeClass:   st.spec.RuntimeClass,
		Replicas:       st.replicas,
		ActiveRequests: st.active,
		MaxConcurrency: st.spec.MaxConcurrency,
		IdleTTLSeconds: int64(st.spec.IdleTTL.Seconds()),
		ColdStarts:     st.coldStarts,
		CoalescedWaits: st.coalesced,
		LastUsed:       st.lastUsed,
		Endpoint:       st.endpoint,
	}
}

func (a *Activator) Acquire(ctx context.Context, name string) (string, func(), error) {
	a.mu.Lock()
	st, ok := a.functions[name]
	if !ok {
		a.mu.Unlock()
		return "", nil, ErrFunctionNotFound
	}

	for {
		if st.stopping {
			ch := st.stopCh
			a.mu.Unlock()
			select {
			case <-ch:
			case <-ctx.Done():
				return "", nil, ctx.Err()
			}
			a.mu.Lock()
			continue
		}

		if st.replicas == 0 {
			if st.starting {
				st.coalesced++
				ch := st.startCh
				a.mu.Unlock()
				select {
				case <-ch:
				case <-ctx.Done():
					return "", nil, ctx.Err()
				}
				a.mu.Lock()
				if st.startErr != nil {
					err := st.startErr
					a.mu.Unlock()
					return "", nil, err
				}
				continue
			}

			st.starting = true
			st.startErr = nil
			st.startCh = make(chan struct{})
			ch := st.startCh
			spec := st.spec
			a.mu.Unlock()

			ep, err := a.backend.Start(ctx, spec)

			a.mu.Lock()
			st.starting = false
			if err != nil {
				st.startErr = err
				close(ch)
				a.mu.Unlock()
				return "", nil, err
			}
			st.replicas = 1
			st.endpoint = ep
			st.coldStarts++
			st.lastUsed = a.now()
			close(ch)
			continue
		}

		if st.active >= st.spec.MaxConcurrency {
			a.mu.Unlock()
			return "", nil, ErrConcurrencyLimit
		}

		st.active++
		st.lastUsed = a.now()
		ep := st.endpoint
		a.mu.Unlock()

		var once sync.Once
		release := func() {
			once.Do(func() {
				a.mu.Lock()
				if st.active > 0 {
					st.active--
				}
				st.lastUsed = a.now()
				a.mu.Unlock()
			})
		}
		return ep, release, nil
	}
}

func (a *Activator) Invoke(ctx context.Context, name string, payload []byte) ([]byte, int, error) {
	ep, release, err := a.Acquire(ctx, name)
	if err != nil {
		return nil, http.StatusServiceUnavailable, err
	}
	defer release()
	return a.backend.Invoke(ctx, ep, payload)
}

func (a *Activator) SweepIdle(ctx context.Context) ([]string, error) {
	now := a.now()
	type candidate struct {
		name string
		st   *fnState
		ch   chan struct{}
	}
	var toStop []candidate

	a.mu.Lock()
	for name, st := range a.functions {
		if st.replicas > 0 && st.active == 0 && !st.starting && !st.stopping {
			if now.Sub(st.lastUsed) >= st.spec.IdleTTL {
				st.stopping = true
				st.stopCh = make(chan struct{})
				toStop = append(toStop, candidate{name: name, st: st, ch: st.stopCh})
			}
		}
	}
	a.mu.Unlock()

	var scaledDown []string
	var firstErr error
	for _, c := range toStop {
		err := a.backend.Stop(ctx, c.name)
		a.mu.Lock()
		c.st.stopping = false
		if err == nil {
			c.st.replicas = 0
			c.st.endpoint = ""
			scaledDown = append(scaledDown, c.name)
		} else if firstErr == nil {
			firstErr = err
		}
		close(c.ch)
		a.mu.Unlock()
	}
	return scaledDown, firstErr
}

func (a *Activator) RunSweeper(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_, _ = a.SweepIdle(ctx)
		}
	}
}
