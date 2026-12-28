# Design: Phase 2 — ConnectRPC API, Plugin Contracts, State Migration & Minimal Boot HTTP Server

## Decisions

1. **Protobuf & ConnectRPC setup (`proto/` + `buf`).**
   - `proto/sigils/v1/` holds one `.proto` per domain service (`topology.proto`, `machine.proto`, `pool.proto`, `label_rule.proto`, `cluster.proto`, `patch.proto`, `schematic.proto`, `config.proto`, `credential.proto`, `auth.proto`, `state.proto`, `operations.proto`) (`S-0003 R1`).
   - `proto/sigils/plugin/v1/` holds `enricher.proto` and `executor.proto` (`S-0008 R1`). The plugin router supports built-in zero-SDK implementations (in-process), standalone local plugin binaries spawned over a Unix domain socket, and remote ConnectRPC/gRPC services over TLS 1.3 + PQC.
   - Serve with `golang.org/x/net/http2/h2c` when plaintext internal mesh is configured, and TLS 1.3 + hybrid PQC with `VerifyClientCertIfGiven` in standard TLS mode (`S-0002 R1`).
   - Enable `connectrpc.com/grpcreflect` and `connectrpc.com/grpchealth`.
   - *ADR:* accepted as `S-0003`.

2. **Logical State Snapshot (`StateService`).**
   - `ExportState` serializes a versioned JSON/Protobuf snapshot containing clusters (including decrypted-then-re-wrapped `secrets.Bundle` sealed to the target/export public key via ML-KEM-1024 HPKE + AES-256-GCM + SHA-384 checksum + optional ML-DSA-87 signature), topology nodes, machines, identifiers, links, pools, patches, bindings, label rules, schematic rules, and access policies (`S-0001 R4`, `S-0002 R2`, `S-0002 R3`).
   - `ImportState` verifies checksum (and ML-DSA-87 signature when present), supports `dry_run=true` conflict detection, and inside a single `Store.WithTx` re-encrypts every `secrets.Bundle` under the target server's `KeyManager` (`S-0007 R3`).
   - *Not a new ADR:* snapshot wire encoding details belong here; the logical-migration and PQC rules are already locked in `S-0001 R4` and `S-0002 R2`.

3. **Optional Minimal Boot HTTP Server (Disabled by Default; `:8888` When Enabled).**
   - Disabled by default (`boot_http.enabled: false`); enabled explicitly via server configuration (`boot_http.enabled` / `boot_http.listen`) or `--boot-http-listen` (`S-0003 R2`).
   - Pure stdlib `net/http` `ServeMux` with `GET /machineconfig` and `GET /healthz`, bound independently from `:9090` (`S-0003 R2`).
   - Resolves `?uuid=`, `?mac=`, `?fqdn=`, `?instance_id=`, `?provider_id=`, `?serial=` via `machine_identifiers` (never panicking on empty or missing UUIDs, fixing the v1 `uuid.MustParse` crash) (`S-0004 R2`).
   - Supports `?pool=<name>&token=<tok>` verified with constant-time hash check against `machine_pools.bootstrap_token_hash`.
   - Returns `503 Service Unavailable` + `Retry-After: 5` when a matched machine is in `pending_enrichment` or unassigned `discovered` state.
   - Enforces optional CIDR allowlist middleware before hitting storage.

4. **Graceful Shutdown.**
   - Coordinate control plane (`:9090`), optional boot HTTP (when enabled), and metrics (`:9001`) listeners with `errgroup` + `signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)`; wait for `Shutdown(shutdownCtx)` on every active listener and `store.Close()` before `main` returns (fixing v1's detached goroutine exit bug).

## Rejected Alternatives

- **Keep Huma/REST alongside ConnectRPC:** Rejected because ConnectRPC already serves HTTP/JSON natively alongside gRPC and gRPC-Web; keeping two control-plane stacks doubles maintenance (`S-0003 R4`).
- **Serve `/machineconfig` on the ConnectRPC port:** Rejected because provisioning VLANs/PXE nodes should never have network reachability to admin control-plane RPCs (`S-0003 R2`).

## Risks

- Removing v1 REST routes and `sdk/sdk.go` temporarily leaves v1 CLI subcommands (`cmd/host.go`, `cmd/profile.go`, `cmd/talosconfig.go`) unable to talk to v2 until Phase 4 rebuilds `cmd/`; keep `cmd/` compiling cleanly by wiring minimal stubs or feature-gating legacy subcommands until Phase 4.
