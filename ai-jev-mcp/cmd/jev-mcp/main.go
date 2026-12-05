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

	"github.com/ark-cloud-os/ark-plugins/ai-jev-mcp/pkg/compiler"
)

func main() {
	addr := flag.String("addr", envOrDefault("LISTEN_ADDR", ":8093"), "listen address")
	defaultTenant := flag.String("default-tenant", envOrDefault("DEFAULT_TENANT", "default"), "default tenant ID")
	flag.Parse()

	cfg := compiler.ConfigFromEnv()
	srv := &http.Server{
		Addr:              *addr,
		Handler:           compiler.NewHandlerWithConfig(*defaultTenant, cfg),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		log.Printf("ai-jev-mcp listening on %s (gemini_configured=%v model=%s)", *addr, cfg.APIKey != "", cfg.Model)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("listen: %v", err)
		}
	}()

	<-sigCh
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
