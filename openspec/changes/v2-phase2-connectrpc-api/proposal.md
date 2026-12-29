# Proposal: Phase 2 — ConnectRPC API, Plugin Contracts, State Migration & Minimal Boot HTTP Server

- Change ID: `v2-phase2-connectrpc-api`
- Respects: `S-0001 R4`, `S-0002 R1`, `S-0002 R2`, `S-0002 R3`, `S-0003 R1`, `S-0003 R2`, `S-0003 R3`, `S-0003 R4`, `S-0004 R2`, `S-0007 R3`, `S-0008 R1`, `S-0008 R3`
- Decided first: `S-0001`, `S-0002`, `S-0003`, `S-0007`, `S-0008` (accepted)

## Why

With the Phase 1 domain, storage, PQC crypto, and Talos v1.14+ engine in place, Sigils needs its typed ConnectRPC control-plane transport (`:9090`), Protobuf plugin contracts (`sigils.plugin.v1`), logical state export/import for SQLite-to-PostgreSQL migrations and DR, an optional isolated stdlib boot HTTP server (disabled by default; `:8888` when enabled), and proper graceful shutdown — replacing the broken Huma/Chi/OpenAPI v1 stack.

## What changes

- Set up `buf.yaml`, `buf.gen.yaml`, `proto/sigils/v1/*.proto`, and `proto/sigils/plugin/v1/*.proto` (`EnricherPluginService`, `ExecutorPluginService`), generating Go and ConnectRPC stubs.
- Implement ConnectRPC control-plane handlers on `:9090` (gRPC, gRPC-Web, Connect JSON, reflection, health) for `TopologyService`, `MachineService`, `MachinePoolService`, `LabelRuleService`, `ClusterService`, `PatchService`, `SchematicService`, `ConfigService`, `StateService` (`ExportState`, `ImportState`, `RotateMasterKey`), and `OperationsService` (including `ReportOperationProgress` and streaming `WatchOperation`).
- Implement ConnectRPC/gRPC plugin clients and local subprocess plugin binary launchers (over Unix domain sockets) for `EnricherPluginService` and `ExecutorPluginService`, alongside zero-SDK built-in enrichers (HTTP/webhook, static file, DNS).
- Replace the Huma/Chi router with an optional minimal stdlib `net/http` boot server (disabled by default; `:8888` when enabled via `boot_http.enabled` / `--boot-http-listen`) supporting multi-identifier and pool+token `/machineconfig` lookup, `503 Retry-After` during `pending_enrichment`, CIDR allowlists, `/healthz`, and metrics (`:9001`).
- Fix server lifecycle so `SIGINT`/`SIGTERM` cleanly drains HTTP/ConnectRPC listeners and closes database pools before exiting.
- Remove Huma, Chi, `oapi-codegen`, `docs/sigils-openapi.yaml`, `API.md`, and `sdk/sdk.go`.

## Non-goals

- OIDC/token/mTLS authn, RBAC policies, `CredentialService` policy gating, and `audit_events` (Phase 3: `v2-phase3-auth-rbac-audit`).
- Built-in `local` executor live node reconciliation and CLI subcommands (Phase 4: `v2-phase4-local-executor-cli`).

## Impact

- Implements `docs/contracts/control-plane-v1.md`, `docs/contracts/boot-http-v1.md`, and `docs/contracts/plugin-v1.md`.
- Spec deltas: `control-plane-api` (new), `plugins` (new), `state-migration` (new), `boot-config` (modified/removed v1 OpenAPI & Huma routes).
