# System overview (living design)

> Living document: edit in place as the system evolves; Git history is the record.
> If an edit contradicts an accepted ADR rule, add a superseding ADR first (`S-0010 R2`).

## Target v2 Architecture

```mermaid
flowchart TD
    CLI["sigils CLI / kubectl exec / Terraform / gRPC & JSON Clients"] -->|"ConnectRPC (gRPC / gRPC-Web / JSON) + TLS 1.3 PQC"| RPC["ConnectRPC Control Plane (:9090)"]
    IDP["OIDC IdPs / Federated Auth Service (JWKS / Static Keys / ext_authz)"] -.->|"OIDC Discovery / JWKS / Minted JWT"| AUTH["Auth (OIDC / JWT / Token / mTLS) + RBAC"]
    RPC --> AUTH
    AUTH --> SVC["Domain Services (Topology, Machine, Pool, Cluster, Patch, Schematic, Config, Credential, State, Operations, Version)"]
    EXT["Pluggable Enrichers (Built-in Lightweight / Local Binaries / Remote gRPC)"] <-->|"EnricherPluginService (In-Process / Unix Socket / gRPC)"| ENRICH["Enricher Router + CEL LabelRules"]
    ENRICH --> SVC
    SVC --> CRYPTO["PQC Crypto Envelope (ML-KEM-1024 HPKE + AES-256-GCM + SHA-384)"]
    SVC --> DB["Dual Store (SQLite Bootstrap / PostgreSQL In-Cluster HA)"]
    SVC --> VERS["Version Matrix (SDK checks + release inventory + sync)"]
    VERS -.->|"HTTPS release sync (leader replica)"| UP["Image Factory / GitHub / ghcr.io / dl.k8s.io or mirror"]
    SVC --> TALOS["Talos v1.14+ Engine (Template + 7-Stage Multi-Doc Render, Validate, Cert Mint)"]
    BOOT["PXE / Bare Metal / Cloud Instance"] -.->|"Optional HTTP/HTTPS GET /machineconfig"| HTTP["Minimal Boot HTTP Server (Disabled by Default; :8888)"]
    HTTP --> SVC
    SVC <-->|"ExecutorPluginService (Built-in Local / Local Binary / Remote gRPC)"| EXEC["Operation Executor (Local Runner / Plugin Binaries / Temporal Workers)"]
    EXEC -->|"Ephemeral 5m Certs -> Talos apid:50000 + K8s API"| NODES["Live Talos Nodes (Stage-2 Apply / Move / Rolling Upgrades)"]
    PROM["Prometheus"] -->|"HTTP GET /metrics"| METRICS["Metrics Server (:9001)"]
```

## Components & Ownership

| Component | Package / Surface | Owns | Depends on |
|-----------|-------------------|------|------------|
| **Control Plane API** | `proto/sigils/v1/`, ConnectRPC `:9090` | Typed gRPC/gRPC-Web/Connect JSON RPCs, reflection, dynamic gRPC health, `/healthz`, `/readyz` (`S-0003 R1`, `S-0013 R1`) | Auth/RBAC, Domain Services |
| **Minimal Boot HTTP** | `net/http` (disabled by default; `:8888` when enabled) | Opt-in `GET /machineconfig` multi-identifier & pool lookup, `/healthz`, `/readyz`, hot-reloadable CIDR/token guard (`S-0003 R2`, `S-0013 R1`, `S-0013 R3`) | Config & Machine Services |
| **Metrics & Probes Server** | `net/http` `:9001` | Prometheus `/metrics` (including the `sigils_version_*` metrics in [`../operations/version-matrix.md`](../operations/version-matrix.md) and the rollout, drift, health, and reconcile metrics in [`rollouts.md#metrics-reference`](rollouts.md#metrics-reference)) and plaintext Kubernetes `/healthz` & `/readyz` probes (`S-0013 R1`) | Prom Registry, ProbeState, Store collectors |
| **Auth, RBAC & Audit** | `internal/auth/` | Configurable authenticator chain (OIDC discovery, direct JWKS / static-key internal JWTs on custom headers, Argon2id/SHA-384 bearer tokens, direct or trusted-proxy mTLS), `cluster_access_policies`, `audit_events` (`S-0009 R1`, `S-0009 R2`, `S-0009 R3`) | Store, Crypto |
| **PQC Crypto Layer** | `internal/crypto/` | TLS 1.3 hybrid PQC config, `KeyManager` (local Go-stdlib ML-KEM-1024 HPKE + AES-256-GCM + HKDF-SHA-384 in Phase 1; pluggable external KMS/Vault/HSM via out-of-process Kubernetes KMS v2 Unix-socket gRPC or stdlib HTTP Vault/OpenBao Transit), SHA-384/512 digests, ML-DSA-87 export signing, `CertSigner` (`S-0002 R1`, `S-0002 R2`, `S-0002 R3`, `S-0002 R4`) | Go `1.26+` stdlib |
| **Dual Persistence** | `internal/repository/`, `migrations/{sqlite,postgres}/` | `Store` interface + `WithTx`, pure-Go SQLite (`modernc.org/sqlite`) & PostgreSQL (`pgx/v5` + `pgxpool`) (`S-0001 R1`, `S-0001 R2`, `S-0001 R3`) | SQLite / PostgreSQL |
| **Inventory & Enrichment** | Domain services + CEL `LabelRule` engine + `Enricher` router | Sparse auto-vivifying `TopologyNode` tree (`EnsureTopologyPath`), provider-agnostic `Machine`s + `machine_identifiers`, `MachinePool`s, effective label precedence, zero-SDK built-in enrichers (HTTP/webhook, static file, DNS) + external plugin binaries (`S-0004 R1`, `S-0004 R2`, `S-0004 R3`, `S-0004 R4`, `S-0008 R1`) | Store, `EnricherPluginService` |
| **Clusters & Membership** | Cluster service | Encrypted `secrets.Bundle`, cluster `kubeconfig_auth` (OIDC/`exec` options), label selectors, transactional single-cluster invariant, `cluster_locked`/`managed_by` guards, `SchematicRule`s (`S-0005 R1`, `S-0005 R2`, `S-0005 R3`) | Store, Crypto |
| **Version Matrix** | `internal/versions/`, `internal/versions/catalog/`, `VersionService` | SDK-derived Talos/Kubernetes pair and upgrade-path checks with the one-minor rule, release inventory (seed, upstream sync, manual), Image Factory extension/overlay data per release, global default (`latest` or `pinned`), single-replica sync via advisory lock, `sigils_version_*` metrics — see [`version-matrix.md`](version-matrix.md) (`S-0014 R1`, `S-0014 R2`, `S-0014 R3`, `S-0014 R4`) | Talos machinery SDK, Store, upstream HTTPS (Image Factory, GitHub, `ghcr.io`, `dl.k8s.io`) or a mirror |
| **Declarative Rollouts** | `internal/rollout/`, `RolloutService`, health observer in `internal/reconcile/local/` | Desired vs observed separation, drift detection, `RolloutPolicy` resources, the pure topology-aware planner (nested budgets, canary, catch-up hop chains, extension gate), the rollout controller (leases, windows, soak, retries, blocked/paused/aborted rules, safety self-check), imperative upgrades and holds, Talos-only health — see [`rollouts.md`](rollouts.md) (`S-0015 R1`–`R8`) | Store, Version Matrix, Talos Render Engine, Operations & Executors |
| **Talos Render Engine** | `internal/talos/` | Talos `v1.14+` multi-doc 7-stage pipeline (Stage 0 renders each machine's observed versions, `S-0015 R1`), opt-in Go `text/template`, `HostnameConfig`, `KubeNodeConfig`, validation, offline short-lived cert minting (`S-0006 R1`, `S-0006 R2`, `S-0006 R3`, `S-0006 R4`) | `siderolabs/talos/pkg/machinery v1.14+`, Crypto |
| **Operations & Executors** | `internal/reconcile/local/`, `proto/sigils/plugin/v1/` | Persistent `operations` queue, sync state machine, `reconcile_policy`, built-in `local` executor, separate plugin binaries (local subprocess over Unix socket or remote gRPC / Temporal) (`S-0008 R1`, `S-0008 R2`, `S-0008 R3`) | Talos client, `ConfigService`, `CredentialService` |
| **CLI & Day-0 Bootstrap** | `cmd/` | ConnectRPC CLI, `sigils server --bootstrap`, `sigils state migrate`, `sigils login`, `exec-credential` (`S-0007 R1`, `S-0007 R3`) | Control Plane API |

## Deterministic 7-Stage Machine Config Rendering Pipeline

Constrained by `S-0006 R1`, `S-0006 R2`, `S-0006 R3`, `S-0006 R4`:

```text
Stage 0: Base Config           (secrets.Bundle + cluster talos/k8s versions + resolved Schematic installer image)
   ▼
Stage 1: Synthesized Docs      (auto HostnameConfig from machine.fqdn + KubeNodeConfig from synced effective labels)
   ▼
Stage 2: Global Selectors      (label_selector bindings with cluster_id=NULL; priority ASC, name ASC)
   ▼
Stage 3: Topology Hierarchy    (topology_node bindings from root -> leaf + secondary groups; depth ASC, priority ASC, name ASC)
   ▼
Stage 4: Cluster Generic       (cluster bindings: target_role='all' then machine's role; priority ASC, name ASC)
   ▼
Stage 5: Cluster Selectors     (label_selector bindings scoped to machine's cluster; priority ASC, name ASC)
   ▼
Stage 6: Pool & Machine-Pinned (machine_pool bindings, then machine-pinned bindings; priority ASC, name ASC)
   ▼
Template Eval (opt-in patches) -> Talos Multi-Doc Apply -> Validate(runtimeMode) -> Encode YAML + SHA-384/512 Hash + Provenance Trace
```

## Supported Provisioning Flows

Constrained by `S-0007 R1`, `S-0007 R2`, `S-0007 R3`:

1. **Decoupled Compute Lease + Talos Maintenance Mode Push *(Recommended for Cloud Instances & Day-0 Laptop Bootstrap)*:**
   - Provision compute with a cluster-agnostic Talos Maintenance Mode image (no cluster secrets in cloud metadata / `user_data`, no inbound reachability to operator laptop).
   - Run `UpsertMachine(..., enrich=true)` to discover facts/topology via enrichers and match a cluster.
   - Push the complete Stage-2 config outbound to `management_address:50000` (`ApplyMachineConfig --insecure`). Moving a node to another cluster later uses Talos `Reset` + `ApplyConfiguration` with zero cloud delete/clean cycle.
2. **Staged `user_data` + Post-Create Apply (Cloud ConfigDrive / Metadata Service):**
   - Pre-create: call `RenderBootstrapConfig` (Stage-1, excluding `post_enrich` patches).
   - Post-create: enrich machine (`UpsertMachine(..., enrich=true)`); background reconciler (`auto_post_bootstrap`) or CLI pushes Stage-2 full config to `apid:50000`.
3. **Cluster-Agnostic Pull URL (PXE / `talos.config=https://...` — *requires enabling optional Boot HTTP*):**
   - When the optional Boot HTTP listener is enabled (`boot_http.enabled` / `--boot-http-listen`), nodes boot with `https://sigils:8888/machineconfig?uuid=${uuid}&mac=${mac}` (or `pool` + `token`). While `pending_enrichment`, `/machineconfig` triggers on-demand enrichment or returns `503` with `Retry-After: 5`.

## Active Cross-Cutting ADR Rules

- Storage & migration: `S-0001 R1`, `S-0001 R2`, `S-0001 R3`, `S-0001 R4`
- PQC & crypto agility: `S-0002 R1`, `S-0002 R2`, `S-0002 R3`, `S-0002 R4`
- API & listener separation: `S-0003 R1`, `S-0003 R2`, `S-0003 R3`, `S-0003 R4`
- Composable inventory: `S-0004 R1`, `S-0004 R2`, `S-0004 R3`, `S-0004 R4`
- Single-cluster invariant: `S-0005 R1`, `S-0005 R2`, `S-0005 R3`
- Unified patching & rendering: `S-0006 R1`, `S-0006 R2`, `S-0006 R3`, `S-0006 R4`
- Day-0 bootstrap & state migration: `S-0007 R1`, `S-0007 R2`, `S-0007 R3`
- Plugin boundary & secret safety: `S-0008 R1`, `S-0008 R2`, `S-0008 R3`
- Auth, RBAC & audit: `S-0009 R1`, `S-0009 R2`, `S-0009 R3`
- Governance: `S-0010 R1`, `S-0010 R2`, `S-0010 R3`, `S-0010 R4`
- Testing & RPC metadata: `S-0011 R1`, `S-0011 R2`, `S-0011 R3`, `S-0012 R1`, `S-0012 R2`, `S-0012 R3`, `S-0012 R4`
- Kubernetes lifecycle, probes & hot-reload: `S-0013 R1`, `S-0013 R2`, `S-0013 R3`, `S-0013 R4`
- Talos/Kubernetes version matrix: `S-0014 R1`, `S-0014 R2`, `S-0014 R3`, `S-0014 R4`

## v1 Baseline Audit Summary (Why v2 Is a Clean-Slate Schema)

The current `main` branch implements v1 (`chi/v5`, `huma/v2`, `mattn/go-sqlite3`, `talos/pkg/machinery v1.9.3`, `oapi-codegen` SDK) with the following critical defects addressed by the v2 phased changes:

- **SQL joins & patch filtering** (`internal/repository/custom.go`): `GROUP BY profile_id` collapses patches before outer `nodetype`/`fqdn` filtering; `INNER JOIN` hides hosts without profiles; `FULL JOIN` yields `NULL` host columns for empty clusters and fails `rows.Scan`.
- **MAC lookup & panics** (`internal/route/host.go`, `internal/route/machineconfig.go`): `InsertHost` writes `mac` as `BLOB` while `GetMachineConfig` queries `TEXT`; empty query params match unrelated hosts; `uuid.MustParse(input.UUID)` panics on `?mac=`/`?fqdn=`; `LoadPatches` error is ignored.
- **Cluster routes** (`internal/route/cluster.go`): `POST /clusters` has inverted `if cIn.Uuid != ""` and returns an empty body; `POST /clusters/generate` only reads `input.Body[0]`; `GET /clusters/{uuid}` swallows errors.
- **Schema & SQLite** (`schema.sql`, `internal/repository/sqlite.go`): `host_clusters.cluster_uuid` is `INTEGER` instead of `BLOB`; `UNIQUE(mac)`/`UNIQUE(fqdn)` break `AutoAdd`; `_cache_size=1000000` allocates ~4 GiB/conn; `QueryRowContext` hits `readDB`; single-MAC host schema cannot model multi-NIC servers or cloud VMs.
- **CLI & lifecycle** (`cmd/server.go`, `internal/talosconfig/cluster.go`): `sigils host update` panics and cascades away cluster links; `attach-*` commands are stubs; `sigils server` exits before graceful shutdown/DB close; `secrets.Bundle` is discarded after generation; zero unit/integration tests.
