# Ark Official Plugins (`ark-plugins`)

Official plugin suite for Ark Cloud OS (`ark.cloudos.io/v1`). Each plugin ships a schema-validated `plugin.yaml` manifest, a Go runtime service, a container `Dockerfile`, and a Kubernetes Helm chart targeting the `ark-plugins` namespace.

## Plugins

| Plugin | Version | Route Path | Inspector Domain | Description |
| --- | --- | --- | --- | --- |
| `ext-dns-dhcp` | `1.4.0` | `/extensions/dns-dhcp` | `subnet` | Synchronizes tenant subnet leases to Kea DHCP4, CoreDNS RFC1035 zones, PowerDNS RRsets, and Technitium HTTP APIs. |
| `faas-kata` | `0.9.2` | `/extensions/faas-kata` | `workload` | Scale-to-zero activator with idle TTL tracking, 0->1 cold-start coalescing, concurrency caps, and Kata `RuntimeClass` (`kata-qemu`, `kata-clh`). |
| `ai-jev-mcp` | `0.6.0` | `/extensions/jev-assistant` | `workload` | Post-MVP Phase 5 TODO-UX 4 MCP server compiling natural language prompts into staged `TransactionRequest` Ghost State previews. |

## Verification

```bash
go test -count=1 -v ./...
go build ./...
```

All `plugin.yaml` manifests are validated against `../ark-proto/schemas/plugin-manifest.schema.json` in `pkg/manifestcheck/validate_test.go`.
