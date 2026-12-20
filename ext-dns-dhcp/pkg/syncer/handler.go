package syncer

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"
)

type HandlerConfig struct {
	AuthToken   string
	RequireAuth bool
}

func NewHandler(s *Syncer) http.Handler {
	return NewHandlerWithConfig(s, HandlerConfig{})
}

func NewHandlerWithConfig(s *Syncer, cfg HandlerConfig) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{
			"status":  "ok",
			"service": "ext-dns-dhcp",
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

	mux.HandleFunc("GET /status", guard(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.Status())
	}))

	mux.HandleFunc("POST /preview", guard(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var req SyncRequest
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		report, err := s.Preview(req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, report)
	}))

	mux.HandleFunc("POST /sync", guard(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var req SyncRequest
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := ValidateSyncRequest(req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		report, err := s.SyncAll(r.Context(), req)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{
				"error":  err.Error(),
				"report": report,
			})
			return
		}
		writeJSON(w, http.StatusOK, report)
	}))
	return mux
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
