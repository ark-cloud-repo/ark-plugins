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

	"github.com/ark-cloud-os/ark-plugins/ext-dns-dhcp/pkg/syncer"
)

func main() {
	addr := flag.String("addr", envOrDefault("LISTEN_ADDR", ":8091"), "listen address")
	keaURL := flag.String("kea-url", os.Getenv("KEA_URL"), "Kea control agent URL")
	pdnsURL := flag.String("powerdns-url", os.Getenv("POWERDNS_URL"), "PowerDNS API base URL")
	pdnsKey := flag.String("powerdns-api-key", os.Getenv("POWERDNS_API_KEY"), "PowerDNS X-API-Key")
	pdnsServer := flag.String("powerdns-server-id", envOrDefault("POWERDNS_SERVER_ID", "localhost"), "PowerDNS server ID")
	techURL := flag.String("technitium-url", os.Getenv("TECHNITIUM_URL"), "Technitium API base URL")
	techToken := flag.String("technitium-token", os.Getenv("TECHNITIUM_TOKEN"), "Technitium API token")
	flag.Parse()

	authToken := strings.TrimSpace(os.Getenv("EXT_DNS_DHCP_AUTH_TOKEN"))
	requireAuth := !strings.EqualFold(strings.TrimSpace(os.Getenv("EXT_DNS_DHCP_REQUIRE_AUTH")), "false")
	if requireAuth && authToken == "" {
		log.Fatal("EXT_DNS_DHCP_AUTH_TOKEN is required when EXT_DNS_DHCP_REQUIRE_AUTH is enabled")
	}

	svc := syncer.NewSyncer(syncer.TargetsConfig{
		KeaURL:           *keaURL,
		PowerDNSURL:      *pdnsURL,
		PowerDNSAPIKey:   *pdnsKey,
		PowerDNSServerID: *pdnsServer,
		TechnitiumURL:    *techURL,
		TechnitiumToken:  *techToken,
	}, nil)

	srv := &http.Server{
		Addr:              *addr,
		Handler:           syncer.NewHandlerWithConfig(svc, syncer.HandlerConfig{AuthToken: authToken, RequireAuth: requireAuth}),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		log.Printf("ext-dns-dhcp syncer listening on %s", *addr)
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
