package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ark-cloud-os/ark-plugins/faas-kata/pkg/scaler"
)

func main() {
	addr := flag.String("addr", envOrDefault("LISTEN_ADDR", ":8092"), "listen address")
	sweepInterval := flag.Duration("sweep-interval", 5*time.Second, "idle sweep interval")
	flag.Parse()

	act := scaler.NewActivator(&scaler.HTTPBackend{}, nil)

	rootCtx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()

	go act.RunSweeper(rootCtx, *sweepInterval)

	srv := &http.Server{
		Addr:              *addr,
		Handler:           scaler.NewHandler(act),
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		log.Printf("faas-kata activator listening on %s", *addr)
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
