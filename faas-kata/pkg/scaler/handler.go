package scaler

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type HandlerConfig struct {
	AuthToken   string
	RequireAuth bool
}

type registerRequest struct {
	Name           string            `json:"name"`
	Image          string            `json:"image,omitempty"`
	RuntimeClass   string            `json:"runtimeClass,omitempty"`
	IdleTTLSeconds int64             `json:"idleTtlSeconds,omitempty"`
	MaxConcurrency int               `json:"maxConcurrency,omitempty"`
	TargetURL      string            `json:"targetUrl,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
}

func NewHandler(act *Activator) http.Handler {
	return NewHandlerWithConfig(act, HandlerConfig{})
}

func NewHandlerWithConfig(act *Activator, cfg HandlerConfig) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{
			"status":  "ok",
			"service": "faas-kata",
		})
	})

	guard := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if cfg.RequireAuth {
				expected := strings.TrimSpace(cfg.AuthToken)
				if expected == "" {
					writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "auth token not configured"})
					return
				}
				authHeader := r.Header.Get("Authorization")
				token, ok := strings.CutPrefix(authHeader, "Bearer ")
				if !ok {
					writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing bearer token"})
					return
				}
				token = strings.TrimSpace(token)
				if len(token) != len(expected) || subtle.ConstantTimeCompare([]byte(token), []byte(expected)) != 1 {
					writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid bearer token"})
					return
				}
			}
			next(w, r)
		}
	}

	mux.HandleFunc("GET /functions", guard(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"functions": act.List(),
		})
	}))

	upsertFn := func(w http.ResponseWriter, r *http.Request, nameOverride string, createdStatus int) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var req registerRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if nameOverride != "" {
			req.Name = nameOverride
		}
		spec := FunctionSpec{
			Name:           req.Name,
			Image:          req.Image,
			RuntimeClass:   req.RuntimeClass,
			IdleTTL:        time.Duration(req.IdleTTLSeconds) * time.Second,
			MaxConcurrency: req.MaxConcurrency,
			TargetURL:      req.TargetURL,
			Env:            req.Env,
		}
		if err := act.RegisterWithContext(r.Context(), spec); err != nil {
			status := http.StatusBadRequest
			msg := err.Error()
			if errors.Is(err, ErrKataRuntimeUnavailable) {
				status = http.StatusPreconditionFailed
				msg = ErrKataRuntimeUnavailable.Error()
			}
			writeJSON(w, status, map[string]string{"error": msg})
			return
		}
		st, _ := act.Status(spec.Name)
		writeJSON(w, createdStatus, st)
	}

	mux.HandleFunc("POST /functions", guard(func(w http.ResponseWriter, r *http.Request) {
		upsertFn(w, r, "", http.StatusCreated)
	}))

	mux.HandleFunc("PUT /functions/{name}", guard(func(w http.ResponseWriter, r *http.Request) {
		upsertFn(w, r, r.PathValue("name"), http.StatusOK)
	}))

	mux.HandleFunc("GET /functions/{name}", guard(func(w http.ResponseWriter, r *http.Request) {
		st, err := act.Status(r.PathValue("name"))
		if err != nil {
			if errors.Is(err, ErrFunctionNotFound) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, st)
	}))

	mux.HandleFunc("DELETE /functions/{name}", guard(func(w http.ResponseWriter, r *http.Request) {
		err := act.Delete(r.Context(), r.PathValue("name"))
		if err != nil {
			switch {
			case errors.Is(err, ErrFunctionNotFound):
				writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			case errors.Is(err, ErrFunctionBusy):
				writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
			default:
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			}
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"deleted": r.PathValue("name")})
	}))

	mux.HandleFunc("GET /functions/{name}/status", guard(func(w http.ResponseWriter, r *http.Request) {
		st, err := act.Status(r.PathValue("name"))
		if err != nil {
			if errors.Is(err, ErrFunctionNotFound) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, st)
	}))

	mux.HandleFunc("POST /invoke/{name}", guard(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		start := time.Now()
		respBody, statusCode, coldStarted, err := act.InvokeWithMeta(r.Context(), r.PathValue("name"), body)
		durationMs := time.Since(start).Milliseconds()
		if err != nil {
			switch {
			case errors.Is(err, ErrFunctionNotFound):
				writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			case errors.Is(err, ErrConcurrencyLimit):
				writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": err.Error()})
			case errors.Is(err, ErrKataRuntimeUnavailable):
				writeJSON(w, http.StatusPreconditionFailed, map[string]string{"error": ErrKataRuntimeUnavailable.Error()})
			default:
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Ark-Cold-Started", strconv.FormatBool(coldStarted))
		w.Header().Set("X-Ark-Duration-Ms", strconv.FormatInt(durationMs, 10))
		w.WriteHeader(statusCode)
		_, _ = w.Write(respBody)
	}))

	mux.HandleFunc("POST /sweep", guard(func(w http.ResponseWriter, r *http.Request) {
		scaledDown, err := act.SweepIdle(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"scaledDown": scaledDown})
	}))

	return mux
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
