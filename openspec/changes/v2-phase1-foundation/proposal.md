# Proposal: Phase 1 — Foundation, Talos v1.14+, PQC Crypto & Dual Storage Layer

- Change ID: `v2-phase1-foundation`
- Respects: `S-0001 R1`, `S-0001 R2`, `S-0001 R3`, `S-0002 R1`, `S-0002 R2`, `S-0002 R3`, `S-0002 R4`, `S-0004 R1`, `S-0004 R2`, `S-0004 R3`, `S-0004 R4`, `S-0005 R1`, `S-0005 R2`, `S-0005 R3`, `S-0006 R1`, `S-0006 R2`, `S-0006 R3`, `S-0006 R4`
- Decided first: `S-0001`, `S-0002`, `S-0004`, `S-0005`, `S-0006` (accepted)

## Why

Sigils v1 has structural SQL/schema defects (`GROUP BY` patch collapse, `BLOB`/`TEXT` MAC mismatch, ~4 GiB SQLite cache per connection, discarded `secrets.Bundle`, CGO dependency) and cannot model multi-NIC servers, cloud instances (bare-metal or VM), composable placement hierarchies, label-selector cluster membership, Talos `v1.14+` multi-doc configs, or post-quantum cryptographic protection of cluster root CAs.

## What changes

- Upgrade Go toolchain to `1.26+` and `github.com/siderolabs/talos/pkg/machinery` to `v1.14.x`.
- Introduce a clean-slate v2 `Store` interface backed by dual `sqlc` dialects and embedded migrations: pure-Go SQLite (`modernc.org/sqlite`) and PostgreSQL (`jackc/pgx/v5` + `pgxpool`).
- Implement composable `TopologyNode` trees (`EnsureTopologyPath`), provider-agnostic `Machine`s with `machine_identifiers` and `facts`, `MachinePool`s, effective label resolution, CEL `LabelRule` engine, and `Enricher` router.
- Implement transactional single-cluster membership enforcement with `cluster_locked` and `managed_by` guards.
- Implement `internal/crypto`: CNSA 2.0 crypto-agile `KeyManager` (ML-KEM-1024 `crypto/hpke` + AES-256-GCM + HKDF-SHA-384, `RotateMasterKey`), SHA-384/512 digests, optional ML-DSA-87 export signing, PQC TLS 1.3 config helper, and crypto-agile `CertSigner`.
- Implement `internal/talos`: `secrets.Bundle` generation, deterministic 7-stage multi-doc + opt-in Go `text/template` renderer, `KubeNodeConfig` projection, auto-`HostnameConfig`, `SchematicRule` resolution, validation, and offline short-lived Talos/K8s cert minting.

## Non-goals

- ConnectRPC transport, Protobuf codegen, and Boot HTTP replacement (Phase 2: `v2-phase2-connectrpc-api`).
- Auth/RBAC interceptors and `audit_events` enforcement (Phase 3: `v2-phase3-auth-rbac-audit`).
- Live node reconciliation executor and CLI overhaul (Phase 4: `v2-phase4-local-executor-cli`).
- External provider enrichers and Temporal rolling upgrades (Phase 5: `v2-phase5-plugins-upgrades`).

## Impact

- New packages: `internal/crypto/`, `internal/talos/`, `internal/inventory/`, `internal/repository/{sqlite,postgres}/`, `migrations/{sqlite,postgres}/`.
- Spec deltas: `storage` (new), `crypto` (new), `inventory` (replaces v1 `hosts`), `clusters` (upgrades to encrypted `secrets.Bundle` + selectors + schematics), `patching` (replaces v1 `profiles`).
