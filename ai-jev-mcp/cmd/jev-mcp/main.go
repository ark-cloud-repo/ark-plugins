package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ark-cloud-os/ark-plugins/ai-jev-mcp/pkg/compiler"
)

func listenAddrOrFD(addr string) (net.Listener, error) {
	if strings.HasPrefix(addr, "fd:") {
		fdNum, err := strconv.Atoi(strings.TrimPrefix(addr, "fd:"))
		if err != nil || fdNum < 3 {
			return nil, fmt.Errorf("invalid listener fd %q", addr)
		}
		if err := ensureListeningSocket(fdNum); err != nil {
			return nil, err
		}
		f := os.NewFile(uintptr(fdNum), addr)
		if f == nil {
			return nil, fmt.Errorf("invalid file descriptor %d", fdNum)
		}
		defer func() { _ = f.Close() }()
		return net.FileListener(f)
	}
	return net.Listen("tcp", addr)
}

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

	ln, err := listenAddrOrFD(*addr)
	if err != nil {
		log.Fatalf("listen %s: %v", *addr, err)
	}

	go func() {
		log.Printf("ai-jev-mcp listening on %s (gemini_configured=%v model=%s)", ln.Addr().String(), cfg.APIKey != "", cfg.Model)
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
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
