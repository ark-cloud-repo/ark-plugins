package scaler

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	ErrFunctionNotFound       = errors.New("function not found")
	ErrFunctionBusy           = errors.New("function is busy")
	ErrConcurrencyLimit       = errors.New("concurrency limit reached")
	ErrInvalidFunction        = errors.New("invalid function specification")
	ErrKataRuntimeUnavailable = errors.New("KATA_RUNTIME_OR_KVM_UNAVAILABLE")
)

const (
	PhaseScaledToZero = "SCALED_TO_ZERO"
	PhaseColdStarting = "COLD_STARTING"
	PhaseReady        = "READY"
	PhaseScalingDown  = "SCALING_DOWN"
	PhaseDegraded     = "DEGRADED"
)

type FunctionSpec struct {
	Name           string            `json:"name"`
	Image          string            `json:"image,omitempty"`
	RuntimeClass   string            `json:"runtimeClass,omitempty"`
	IdleTTL        time.Duration     `json:"idleTtl"`
	MaxConcurrency int               `json:"maxConcurrency"`
	TargetURL      string            `json:"targetUrl,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
}

type FunctionStatus struct {
	Name                   string    `json:"name"`
	Image                  string    `json:"image,omitempty"`
	RuntimeClass           string    `json:"runtimeClass"`
	ResolvedRuntimeHandler string    `json:"resolvedRuntimeHandler,omitempty"`
	Phase                  string    `json:"phase"`
	Replicas               int       `json:"replicas"`
	DesiredReplicas        int       `json:"desiredReplicas"`
	ActiveRequests         int       `json:"activeRequests"`
	MaxConcurrency         int       `json:"maxConcurrency"`
	IdleTTLSeconds         int64     `json:"idleTtlSeconds"`
	ColdStarts             int64     `json:"coldStarts"`
	CoalescedWaits         int64     `json:"coalescedWaits"`
	StatusDetail           string    `json:"statusDetail,omitempty"`
	LastUsed               time.Time `json:"lastUsed,omitempty"`
	CreatedAt              time.Time `json:"createdAt,omitempty"`
	Endpoint               string    `json:"endpoint,omitempty"`
}

type RehydratedFunction struct {
	Spec            FunctionSpec
	ResolvedHandler string
	Replicas        int
	DesiredReplicas int
	NeedsCleanup    bool
	Endpoint        string
	CreatedAt       time.Time
}

type Backend interface {
	Start(ctx context.Context, spec FunctionSpec) (string, error)
	Stop(ctx context.Context, name string) error
	Invoke(ctx context.Context, endpoint string, body []byte) ([]byte, int, error)
}

type FunctionLifecycleBackend interface {
	EnsureFunction(ctx context.Context, spec FunctionSpec) (string, error)
	DeleteFunction(ctx context.Context, name string) error
	Rehydrate(ctx context.Context) ([]RehydratedFunction, error)
}

func ResolveRuntimeHandler(rc string) string {
	switch strings.TrimSpace(rc) {
	case "", "kata", "kata-clh", "kata-qemu":
		return "kata"
	default:
		return strings.TrimSpace(rc)
	}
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
	spec            FunctionSpec
	resolvedHandler string
	replicas        int
	desiredReplicas int
	endpoint        string
	active          int
	pendingWaiters  int
	lastUsed        time.Time
	createdAt       time.Time
	starting        bool
	startCh         chan struct{}
	startErr        error
	stopping        bool
	stopCh          chan struct{}
	coldStarts      int64
	coalesced       int64
	needsCleanup    bool
	statusDetail    string
}

type Activator struct {
	mu               sync.Mutex
	functions        map[string]*fnState
	backend          Backend
	now              func() time.Time
	baseCtx          context.Context
	coldStartTimeout time.Duration
}

func NewActivator(backend Backend, nowFn func() time.Time) *Activator {
	return NewActivatorWithOptions(context.Background(), backend, nowFn, 45*time.Second)
}

func NewActivatorWithOptions(baseCtx context.Context, backend Backend, nowFn func() time.Time, coldStartTimeout time.Duration) *Activator {
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	if backend == nil {
		backend = &HTTPBackend{}
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	if coldStartTimeout <= 0 {
		coldStartTimeout = 45 * time.Second
	}
	return &Activator{
		functions:        make(map[string]*fnState),
		backend:          backend,
		now:              nowFn,
		baseCtx:          baseCtx,
		coldStartTimeout: coldStartTimeout,
	}
}

func normalizeSpec(spec FunctionSpec) (FunctionSpec, error) {
	name := strings.TrimSpace(spec.Name)
	if name == "" {
		return spec, fmt.Errorf("%w: name is required", ErrInvalidFunction)
	}
	if strings.TrimSpace(spec.RuntimeClass) == "" {
		spec.RuntimeClass = "kata"
	}
	switch spec.RuntimeClass {
	case "kata", "kata-qemu", "kata-clh":
	default:
		return spec, fmt.Errorf("%w: unsupported runtimeClass %q", ErrInvalidFunction, spec.RuntimeClass)
	}
	if spec.IdleTTL <= 0 {
		spec.IdleTTL = 60 * time.Second
	}
	if spec.MaxConcurrency <= 0 {
		spec.MaxConcurrency = 10
	}
	spec.Name = name
	return spec, nil
}

func (a *Activator) Register(spec FunctionSpec) error {
	return a.RegisterWithContext(a.baseCtx, spec)
}

func (a *Activator) RegisterWithContext(ctx context.Context, spec FunctionSpec) error {
	spec, err := normalizeSpec(spec)
	if err != nil {
		return err
	}
	resolved := ResolveRuntimeHandler(spec.RuntimeClass)
	if lc, ok := a.backend.(FunctionLifecycleBackend); ok {
		r, ensureErr := lc.EnsureFunction(ctx, spec)
		if ensureErr != nil {
			return ensureErr
		}
		if strings.TrimSpace(r) != "" {
			resolved = strings.TrimSpace(r)
		}
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if existing, ok := a.functions[spec.Name]; ok {
		existing.spec = spec
		existing.resolvedHandler = resolved
		existing.statusDetail = ""
		return nil
	}
	a.functions[spec.Name] = &fnState{
		spec:            spec,
		resolvedHandler: resolved,
		createdAt:       a.now(),
	}
	return nil
}

func (a *Activator) Delete(ctx context.Context, name string) error {
	a.mu.Lock()
	st, ok := a.functions[name]
	if !ok {
		a.mu.Unlock()
		return ErrFunctionNotFound
	}
	if st.active > 0 || st.pendingWaiters > 0 || st.starting || st.stopping {
		a.mu.Unlock()
		return ErrFunctionBusy
	}
	a.mu.Unlock()

	if lc, ok := a.backend.(FunctionLifecycleBackend); ok {
		if err := lc.DeleteFunction(ctx, name); err != nil {
			return err
		}
	}

	a.mu.Lock()
	delete(a.functions, name)
	a.mu.Unlock()
	return nil
}

func (a *Activator) Rehydrate(ctx context.Context) error {
	lc, ok := a.backend.(FunctionLifecycleBackend)
	if !ok {
		return nil
	}
	items, err := lc.Rehydrate(ctx)
	if err != nil {
		return err
	}
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, item := range items {
		spec, err := normalizeSpec(item.Spec)
		if err != nil {
			continue
		}
		resolved := item.ResolvedHandler
		if strings.TrimSpace(resolved) == "" {
			resolved = ResolveRuntimeHandler(spec.RuntimeClass)
		}
		created := item.CreatedAt
		if created.IsZero() {
			created = now
		}
		detail := ""
		if item.NeedsCleanup {
			detail = "scale-down cleanup pending"
		}
		a.functions[spec.Name] = &fnState{
			spec:            spec,
			resolvedHandler: resolved,
			replicas:        item.Replicas,
			desiredReplicas: item.DesiredReplicas,
			needsCleanup:    item.NeedsCleanup,
			statusDetail:    detail,
			endpoint:        item.Endpoint,
			lastUsed:        now,
			createdAt:       created,
		}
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
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out
}

func statusFromState(st *fnState) FunctionStatus {
	phase := PhaseScaledToZero
	switch {
	case st.stopping:
		phase = PhaseScalingDown
	case st.starting:
		phase = PhaseColdStarting
	case st.statusDetail != "" && st.replicas == 0:
		phase = PhaseDegraded
	case st.replicas > 0:
		phase = PhaseReady
	}
	return FunctionStatus{
		Name:                   st.spec.Name,
		Image:                  st.spec.Image,
		RuntimeClass:           st.spec.RuntimeClass,
		ResolvedRuntimeHandler: st.resolvedHandler,
		Phase:                  phase,
		Replicas:               st.replicas,
		DesiredReplicas:        st.desiredReplicas,
		ActiveRequests:         st.active,
		MaxConcurrency:         st.spec.MaxConcurrency,
		IdleTTLSeconds:         int64(st.spec.IdleTTL.Seconds()),
		ColdStarts:             st.coldStarts,
		CoalescedWaits:         st.coalesced,
		StatusDetail:           st.statusDetail,
		LastUsed:               st.lastUsed,
		CreatedAt:              st.createdAt,
		Endpoint:               st.endpoint,
	}
}

func (a *Activator) Acquire(ctx context.Context, name string) (string, func(), error) {
	ep, release, _, err := a.acquireWithMeta(ctx, name)
	return ep, release, err
}

func (a *Activator) acquireWithMeta(ctx context.Context, name string) (string, func(), bool, error) {
	a.mu.Lock()
	st, ok := a.functions[name]
	if !ok {
		a.mu.Unlock()
		return "", nil, false, ErrFunctionNotFound
	}
	coldStarted := false

	for {
		if st.stopping {
			st.pendingWaiters++
			ch := st.stopCh
			a.mu.Unlock()
			select {
			case <-ch:
			case <-ctx.Done():
				a.mu.Lock()
				st.pendingWaiters--
				a.mu.Unlock()
				return "", nil, coldStarted, ctx.Err()
			}
			a.mu.Lock()
			st.pendingWaiters--
			continue
		}

		if st.replicas == 0 {
			if st.starting {
				st.coalesced++
				st.pendingWaiters++
				ch := st.startCh
				a.mu.Unlock()
				select {
				case <-ch:
				case <-ctx.Done():
					a.mu.Lock()
					st.pendingWaiters--
					a.mu.Unlock()
					return "", nil, coldStarted, ctx.Err()
				}
				a.mu.Lock()
				st.pendingWaiters--
				if st.startErr != nil {
					err := st.startErr
					a.mu.Unlock()
					return "", nil, coldStarted, err
				}
				continue
			}

			coldStarted = true
			st.starting = true
			st.startErr = nil
			st.statusDetail = ""
			st.desiredReplicas = 1
			st.startCh = make(chan struct{})
			ch := st.startCh
			spec := st.spec
			st.pendingWaiters++
			a.mu.Unlock()

			go func() {
				startCtx, cancel := context.WithTimeout(a.baseCtx, a.coldStartTimeout)
				defer cancel()
				ep, err := a.backend.Start(startCtx, spec)
				var stopErr error
				if err != nil {
					stopCtx, stopCancel := context.WithTimeout(context.Background(), 10*time.Second)
					stopErr = a.backend.Stop(stopCtx, spec.Name)
					stopCancel()
				}

				a.mu.Lock()
				st.starting = false
				if err != nil {
					st.startErr = err
					st.replicas = 0
					st.endpoint = ""
					if stopErr != nil {
						st.needsCleanup = true
						st.desiredReplicas = 1
						st.statusDetail = err.Error() + "; scale-down cleanup pending"
					} else {
						st.needsCleanup = false
						st.desiredReplicas = 0
						st.statusDetail = err.Error()
					}
				} else {
					st.replicas = 1
					st.desiredReplicas = 1
					st.needsCleanup = false
					st.endpoint = ep
					st.coldStarts++
					st.lastUsed = a.now()
					st.statusDetail = ""
				}
				close(ch)
				a.mu.Unlock()
			}()

			select {
			case <-ch:
			case <-ctx.Done():
				a.mu.Lock()
				st.pendingWaiters--
				a.mu.Unlock()
				return "", nil, coldStarted, ctx.Err()
			}
			a.mu.Lock()
			st.pendingWaiters--
			if st.startErr != nil {
				err := st.startErr
				a.mu.Unlock()
				return "", nil, coldStarted, err
			}
			continue
		}

		if st.active >= st.spec.MaxConcurrency {
			a.mu.Unlock()
			return "", nil, coldStarted, ErrConcurrencyLimit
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
		return ep, release, coldStarted, nil
	}
}

func (a *Activator) Invoke(ctx context.Context, name string, payload []byte) ([]byte, int, error) {
	body, code, _, err := a.InvokeWithMeta(ctx, name, payload)
	return body, code, err
}

func (a *Activator) InvokeWithMeta(ctx context.Context, name string, payload []byte) ([]byte, int, bool, error) {
	ep, release, coldStarted, err := a.acquireWithMeta(ctx, name)
	if err != nil {
		return nil, http.StatusServiceUnavailable, coldStarted, err
	}
	defer release()
	body, code, err := a.backend.Invoke(ctx, ep, payload)
	return body, code, coldStarted, err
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
		if st.active != 0 || st.pendingWaiters != 0 || st.starting || st.stopping {
			continue
		}
		if st.needsCleanup || (st.replicas > 0 && now.Sub(st.lastUsed) >= st.spec.IdleTTL) {
			st.stopping = true
			st.desiredReplicas = 0
			st.stopCh = make(chan struct{})
			toStop = append(toStop, candidate{name: name, st: st, ch: st.stopCh})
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
			c.st.desiredReplicas = 0
			c.st.needsCleanup = false
			c.st.endpoint = ""
			scaledDown = append(scaledDown, c.name)
		} else {
			if c.st.needsCleanup {
				c.st.desiredReplicas = 1
			} else {
				c.st.desiredReplicas = c.st.replicas
			}
			if firstErr == nil {
				firstErr = err
			}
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
