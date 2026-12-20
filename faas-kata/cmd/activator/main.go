package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/ark-cloud-os/ark-plugins/faas-kata/pkg/scaler"
)

func main() {
	addr := flag.String("addr", envOrDefault("LISTEN_ADDR", ":8092"), "listen address")
	sweepInterval := flag.Duration("sweep-interval", 5*time.Second, "idle sweep interval")
	flag.Parse()

	authToken := strings.TrimSpace(os.Getenv("FAAS_KATA_AUTH_TOKEN"))
	requireAuth := !strings.EqualFold(strings.TrimSpace(os.Getenv("FAAS_KATA_REQUIRE_AUTH")), "false")
	if requireAuth && authToken == "" {
		log.Fatal("FAAS_KATA_AUTH_TOKEN is required when FAAS_KATA_REQUIRE_AUTH is enabled")
	}

	rootCtx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()

	backendMode := strings.ToLower(strings.TrimSpace(envOrDefault("FAAS_KATA_BACKEND", "kubernetes")))
	var backend scaler.Backend
	switch backendMode {
	case "http":
		backend = &scaler.HTTPBackend{}
	default:
		ns := envOrDefault("POD_NAMESPACE", "ark-plugins")
		k8sBackend, err := scaler.NewInClusterKubernetesBackend(ns)
		if err != nil {
			log.Fatalf("init kubernetes backend: %v", err)
		}
		backend = k8sBackend
	}

	act := scaler.NewActivatorWithOptions(rootCtx, backend, nil, 45*time.Second)
	if backendMode != "http" {
		if err := act.Rehydrate(rootCtx); err != nil {
			log.Printf("rehydrate warning: %v", err)
		}
	}

	go act.RunSweeper(rootCtx, *sweepInterval)

	srv := &http.Server{
		Addr:              *addr,
		Handler:           scaler.NewHandlerWithConfig(act, scaler.HandlerConfig{AuthToken: authToken, RequireAuth: requireAuth}),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      90 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		log.Printf("faas-kata activator listening on %s (backend=%s)", *addr, backendMode)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("listen: %v", err)
		}
	}()

	<-rootCtx.Done()
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutCtx)
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
