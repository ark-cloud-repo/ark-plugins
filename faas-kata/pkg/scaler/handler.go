package scaler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

type registerRequest struct {
	Name           string `json:"name"`
	Image          string `json:"image,omitempty"`
	RuntimeClass   string `json:"runtimeClass,omitempty"`
	IdleTTLSeconds int64  `json:"idleTtlSeconds,omitempty"`
	MaxConcurrency int    `json:"maxConcurrency,omitempty"`
	TargetURL      string `json:"targetUrl,omitempty"`
}

func NewHandler(act *Activator) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{
			"status":  "ok",
			"service": "faas-kata",
		})
	})

	mux.HandleFunc("GET /functions", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"functions": act.List(),
		})
	})

	mux.HandleFunc("POST /functions", func(w http.ResponseWriter, r *http.Request) {
		var req registerRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		spec := FunctionSpec{
			Name:           req.Name,
			Image:          req.Image,
			RuntimeClass:   req.RuntimeClass,
			IdleTTL:        time.Duration(req.IdleTTLSeconds) * time.Second,
			MaxConcurrency: req.MaxConcurrency,
			TargetURL:      req.TargetURL,
		}
		if err := act.Register(spec); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		st, _ := act.Status(spec.Name)
		writeJSON(w, http.StatusCreated, st)
	})

	mux.HandleFunc("GET /functions/{name}/status", func(w http.ResponseWriter, r *http.Request) {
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
	})

	mux.HandleFunc("POST /invoke/{name}", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		respBody, statusCode, err := act.Invoke(r.Context(), r.PathValue("name"), body)
		if err != nil {
			switch {
			case errors.Is(err, ErrFunctionNotFound):
				writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			case errors.Is(err, ErrConcurrencyLimit):
				writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": err.Error()})
			default:
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(statusCode)
		_, _ = w.Write(respBody)
	})

	mux.HandleFunc("POST /sweep", func(w http.ResponseWriter, r *http.Request) {
		scaledDown, err := act.SweepIdle(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"scaledDown": scaledDown})
	})

	return mux
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
