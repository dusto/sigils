# Sigils

Sigils is a Talos Linux `v1.14+` configuration control plane, composable inventory, credential minter, and node lifecycle orchestrator built as a single CGO-free Go binary.

## Architecture highlights

- **Dual persistence (`S-0001`):** Pure-Go SQLite (`modernc.org/sqlite`, WAL mode, bounded 64 MiB cache) for Day-0 laptop bootstrap and homelabs, and PostgreSQL (`pgx/v5` + `pgxpool` over TLS 1.3) for production HA — behind one `Store` interface with transactional `sigils state migrate`.
- **Post-quantum crypto agility (`S-0002`):** TLS 1.3 with hybrid PQC key exchange (`SecP384r1MLKEM1024` / `X25519MLKEM768`, `--tls-pqc-only`), ML-KEM-1024 HPKE + AES-256-GCM + HKDF-SHA-384 envelope encryption for cluster `secrets.Bundle` and exports, SHA-384/Argon2id digests, and ML-DSA-87 export signatures using Go stdlib crypto.
- **ConnectRPC control plane + optional Boot HTTP (`S-0003`):** Typed Protobuf/ConnectRPC API on `:9090` (gRPC, gRPC-Web, Connect JSON, reflection, health), Prometheus metrics on `:9001`, and an optional minimal stdlib Boot HTTP server (disabled by default; enabled via `--boot-http-listen :8888`).
- **Composable topology & 7-stage rendering (`S-0004`–`S-0006`):** Sparse auto-vivifying `TopologyNode` trees, multi-identifier `Machine` resolution, CEL `LabelRule`s, transactional single-cluster membership enforcement, opt-in Go `text/template` patches (`missingkey=error`), `HostnameConfig`, `KubeNodeConfig`, and Image Factory `SchematicRule`s.
- **Flexible auth, RBAC & kubeconfig distribution (`S-0009`):** Configurable authenticator chain supporting OIDC discovery, direct JWKS, static-key internal JWTs (e.g., Envoy `ext_authz` on custom headers over trusted-proxy mTLS), hashed service tokens, and mTLS; native OIDC/`exec` kubeconfig distribution (`sigils kubeconfig`) plus policy-gated short-lived client cert minting (`sigils talosconfig`, `sigils exec-credential`).
- **SDK-derived version matrix (`S-0014`):** Talos/Kubernetes pairs and upgrade paths are checked against the compiled Talos SDK plus a one-minor-at-a-time rule; a synced release inventory supplies a `latest` or pinned default (`sigils versions`). See [docs/operations/version-matrix.md](docs/operations/version-matrix.md).
- **Declarative, topology-aware rollouts (`S-0015`):** desired versions applied through the API roll out on their own under rollout policies (nested site/rack budgets, canary, soak, maintenance windows), with catch-up hops for lagging machines, an extension/overlay gate, and automatic blocking when constraints cannot be met (`sigils rollout`). See [docs/operations/rollouts.md](docs/operations/rollouts.md).
- **Zero-SDK core & pluggable executors/enrichers (`S-0008`):** Built-in `local` executor and lightweight enrichers (static file, HTTP webhook, DNS), plus standalone plugin binaries over Unix domain sockets or remote ConnectRPC/gRPC without leaking root CA secrets.

## Quick start (Day-0 laptop bootstrap)

```sh
# 1. Start local bootstrap server on 127.0.0.1:9090 (auto-creates ./sigils.db, ./sigils.key, and ~/.config/sigils/config.yaml)
sigils server --bootstrap

# 2. Verify CLI connectivity
sigils auth whoami

# 3. Once the in-cluster PostgreSQL Sigils server is running, migrate state transactionally with zero-drift verification
sigils state migrate --to https://sigils.mgmt.internal:9090
```

## Development & verification

```sh
make check
```

See [docs/design/system-overview.md](docs/design/system-overview.md), [docs/adr/README.md](docs/adr/README.md), and [docs/contracts/README.md](docs/contracts/README.md) for architecture and wire contracts.
