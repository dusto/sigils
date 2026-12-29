# Design: Phase 1 — Foundation, Talos v1.14+, PQC Crypto & Dual Storage Layer

## Decisions

1. **Dual `sqlc` backends behind `internal/repository.Store`.**
   - SQLite uses `modernc.org/sqlite` (WAL mode, `_cache_size=-64000`, foreign keys ON, split read/write pools, `QueryRowContext` routed cleanly so writes stay on the write pool) (`S-0001 R1`, `S-0001 R2`, `S-0001 R3`).
   - PostgreSQL uses `jackc/pgx/v5` + `pgxpool` over TLS 1.3 + hybrid PQC (`S-0002 R1`), `JSONB` columns for facts/labels/metadata, `TIMESTAMPTZ`, and advisory/row locking inside `WithTx`.
   - Shared Go contract test suite runs against both in-memory/temp SQLite and PostgreSQL (skipped when `SIGILS_TEST_POSTGRES_DSN` is unset, run in CI).
   - *ADR:* accepted as `S-0001`.

2. **CNSA 2.0 / FIPS 203 & 204 Crypto Envelope (`internal/crypto`).**
   - Envelope JSON/binary header: `{version, kem_alg, aead_alg, kdf_alg, key_id, wrapped_dek, nonce, ciphertext}` defaulting to `ML-KEM-1024` (`crypto/hpke`), `AES-256-GCM`, and `HKDF-SHA-384` (`S-0002 R2`).
   - `KeyManager` interface supports `WrapDEK`, `UnwrapDEK`, `RotateMasterKey`, and `PublicKey` (so offline `ExportState` can wrap to a target server's ML-KEM-1024 public key with zero shared symmetric KEK).
   - Phase 1 ships the Go-stdlib local `KeyManager` (auto-generated keyfile or Kubernetes Secret mount). External KMS, Vault/OpenBao, and HSM backends plug in behind the same `KeyManager` interface in a follow-up — via out-of-process Kubernetes KMS v2 Unix-socket gRPC (unlocking AWS KMS, GCP KMS, Azure Key Vault, Vault/OpenBao, and PKCS#11 HSMs with zero cloud SDKs or CGO in Sigils core) or a lightweight stdlib HTTP Vault/OpenBao Transit client (`S-0001 R3`, `S-0002 R2`, `S-0008 R1`).
   - Digests use `crypto/sha512` (`SHA-384` / `SHA-512`); optional export signatures use ML-DSA-87 (`S-0002 R3`).
   - TLS helper returns `*tls.Config` enforcing `MinVersion: tls.VersionTLS13` and prioritizing `SecP384r1MLKEM1024` / `X25519MLKEM768` (`S-0002 R1`).
   - `CertSigner` wraps offline X.509 issuance from `secrets.Bundle.Certs.OS` (Ed25519 / ECDSA P-384) and `Certs.K8s` (ECDSA P-384 + SHA-384) with strict short-lived TTL bounds (`S-0002 R4`).
   - *ADR:* accepted as `S-0002`.

3. **Composable Topology & Multi-Identifier Machines.**
   - `topology_nodes(id, kind, name, parent_id, labels_json, metadata_json, source, external_id)` with unique `(parent_id, kind, name)`.
   - `EnsureTopologyPath` walks `(kind, name)` segments top-down inside a transaction, reusing existing nodes and inserting missing ones with `source = 'auto'` (`S-0004 R1`).
   - `machines` stores `facts_json` and `auto_labels_json` separately from `manual_labels_json`, `managed_by`, and `owner_ref` (`S-0004 R3`).
   - `machine_identifiers(machine_id, kind, value)` enforces `UNIQUE(kind, value)` with normalized lowercase MACs (`S-0004 R2`).
   - Effective label merge order is fixed (`S-0004 R4`): primary topology ancestors → secondary links (`priority ASC`) → pool labels → `auto_labels` → `manual_labels`.
   - CEL `LabelRule` engine uses `github.com/google/cel-go` evaluating over `(machine, facts, identifiers, topology)` to produce `auto_labels`.
   - *ADR:* accepted as `S-0004`.

4. **Transactional Single-Cluster Selector Enforcement.**
   - Any mutation to machine labels/topology/pool or cluster selectors runs inside `Store.WithTx`, recomputing affected machines' effective labels and matching against all clusters' `controlplane_selector` and `worker_selector` (`S-0005 R1`, `S-0005 R2`).
   - Any multi-cluster or dual-role match aborts the transaction with `ErrSelectorConflict` (mapped to `CodeFailedPrecondition`).
   - Reassigning or unassigning a machine with `cluster_locked = true` or `managed_by != "sigils"` aborts with `ErrOwnershipLocked` unless `force = true` (`S-0005 R3`).
   - *ADR:* accepted as `S-0005`.

5. **7-Stage Talos `v1.14+` Multi-Doc Renderer & Unified Patching.**
   - Replaces v1 `profiles` with `patches` (`format: strategic|json6902`, `render_mode: static|template`, `stage: all|bootstrap_only|post_enrich`) and `patch_bindings` (5 scopes: `cluster`, `topology_node`, `label_selector`, `machine_pool`, `machine`) (`S-0006 R1`, `S-0006 R3`).
   - Stage 0 resolves installer image via `schematic_rules` (matching cluster, topology, label selector, pool, or machine by priority) combined with `cluster.talos_version` and `cluster.installer_registry`.
   - Stage 1 synthesizes `HostnameConfig` (when `auto_hostname_config` is enabled and `machine.fqdn` is set) and `KubeNodeConfig` (on Talos `v1.14+`, or `machine.nodeLabels` fallback on `<v1.14`), excluding `sigils.io/*` by default and warning on `node-role.kubernetes.io/*` (`S-0006 R4`).
   - Opt-in templates run Go `text/template` with `Option("missingkey=error")` and safe helpers (`cidrHost`, `join`, `default`, `toYaml`) over typed `TemplateContext{Machine, Cluster, Topology}` (`S-0006 R2`).
   - Output is validated with `cfg.Validate(runtimeMode)`, hashed with SHA-384, and returned with a provenance trace listing every binding/patch applied.
   - *ADR:* accepted as `S-0006`.

## Rejected Alternatives

- **Keep `mattn/go-sqlite3` and add Postgres:** Rejected because CGO breaks single-binary cross-compilation for macOS/Linux Day-0 laptop bootstrap (`S-0001 R3`).
- **Hardcoded `sites` / `racks` / `azs` tables:** Rejected because bare metal (`site → cab-pair → cabinet`) and cloud environments (`cloud → region → availability-zone → host-group`) need different hierarchies without schema migrations (`S-0004 R1`).
- **Single flat `labels` column:** Rejected because enricher runs would overwrite operator/IaC-declared labels and trigger Terraform/Pulumi state drift (`S-0004 R3`).
- **Always-on Go templates for all patches:** Rejected because static Talos YAML frequently contains `{{` syntax (e.g., Go templates in manifests or Prometheus configs); opt-in `render_mode = template` prevents accidental interpolation (`S-0006 R2`).

## Risks

- `siderolabs/talos/pkg/machinery v1.14.x` API surface changes from `v1.9.3`: verify `KubeNodeConfig`, `HostnameConfig`, and `secrets.NewBundle` signatures directly against the upgraded module before implementing Stage 0/1.
- Go `1.26+` `crypto/hpke` / `crypto/mlkem` APIs: isolate behind `internal/crypto` interfaces so algorithm identifiers and tests verify round-trip serialization.
