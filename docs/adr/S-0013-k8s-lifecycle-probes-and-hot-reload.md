# S-0013: Kubernetes pod lifecycle probes, zero-downtime TLS/config hot-reload, and serialized migrations

- Status: accepted
- Date: 2026-12-30
- PR: —
- Sign-off: —
- Supersedes: —
- Superseded-by: —

## Context

Running `sigils server` inside a multi-replica Kubernetes `Deployment` introduces four operational failure modes that startup-only configuration and static health handlers cannot satisfy:

1. **Probe and drain races:** `api.NewMux` registers a static `grpc.health.v1.Health` checker that always reports `SERVING`, the `:9001` metrics listener serves only Prometheus metrics, and `SIGTERM` immediately closes listeners sequentially without marking the pod unready first. During rolling updates, kube-proxy/Ingress endpoints can continue routing traffic to a terminating pod (causing `ECONNREFUSED`), while failing liveness on transient database blips or shutdown drain causes kubelet to `SIGKILL` pods mid-drain.
2. **Rotated TLS certificates and mTLS CA bundles:** In Kubernetes (cert-manager, CSI Secrets Store, Vault Agent), TLS keypairs and mTLS client CA bundles rotate on disk via atomic `..data` directory symlink swaps. Loading `Certificates` and `ClientCAs` once at startup causes handshakes to fail once certificates expire or client CAs rotate, and `tls.Config.GetCertificate` alone cannot reload `ClientCAs` or `ClientAuth`.
3. **Configuration drift and unsafe partial reloads:** Declarative YAML server configuration (`--server-config`) and referenced JWT key/JWKS files rotate in ConfigMaps and Secrets. Mutating live auth, RBAC, enricher, Boot HTTP, or reconciler state without full validation risks breaking active requests on malformed updates or dropping in-memory `--bootstrap` tokens.
4. **Concurrent multi-replica migrations:** When multiple PostgreSQL-backed replicas boot simultaneously against a fresh database or new migration, unserialized `CREATE TABLE IF NOT EXISTS schema_migrations` and `INSERT` statements race and cause startup crash loops.

## Decision

- **R1** The control-plane (`:9090`) and internal metrics/probe (`:9001`) listeners MUST separate liveness (`GET /healthz`, returning `200 OK` whenever the server process is alive, including during graceful drain and transient storage blips) from readiness (`GET /readyz` and dynamic `grpc.health.v1.Health`, returning `503 Service Unavailable` / `NOT_SERVING` before listeners bind, immediately upon `SIGTERM`/`SIGINT` drain, or when a bounded `Store.Ping` fails). During graceful shutdown, the server MUST mark itself unready immediately, honor any configured pre-shutdown drain delay, drain ConnectRPC (closing active server-streaming watchers) and optional Boot HTTP listeners in parallel, shut down the metrics/probe listener last, and always close the `Store`.
- **R2** File-backed TLS listeners (ConnectRPC `:9090` and optional Boot HTTP `:8888`) MUST dynamically reload server keypairs, mTLS `ClientCAs`, and `ClientAuth` policy via `tls.Config.GetConfigForClient` backed by an atomically swapped immutable `*tls.Config` enforcing `S-0002 R1` (TLS 1.3 + hybrid PQC) and `S-0003 R1` (`h2` ALPN), and MUST retain the last-known-good `*tls.Config` on any read, parse, or key-mismatch error.
- **R3** Configuration hot-reload (`--server-config` plus referenced JWT key/JWKS and TLS files, triggered by parent-directory `fsnotify` watching with SHA-384 content gating, a fallback poll interval, and Unix `SIGHUP`) MUST validate and build replacement runtime components before atomically swapping them into live handlers, preserving the last-known-good configuration on error and keeping in-memory `--bootstrap` tokens intact.
- **R4** PostgreSQL startup migrations MUST hold a PostgreSQL session advisory lock (`pg_advisory_lock`) across `schema_migrations` creation and migration execution so concurrent multi-replica pod startups serialize cleanly.

## Consequences

- Kubelet can use plaintext `httpGet` probes on `:9001` (`/healthz`, `/readyz`) even when `:9090` enforces strict mTLS or `--tls-pqc-only`, or use HTTPS/gRPC probes on `:9090` directly.
- Certificate, mTLS CA, JWT key/JWKS, RBAC policy, enricher, reconciler, and Boot HTTP runtime updates take effect without pod restarts while malformed updates cannot break live traffic.
- `github.com/fsnotify/fsnotify` (pure Go, `CGO_ENABLED=0`) provides sub-second event-driven reload across Linux, macOS, and Windows while parent-directory watching and fallback polling handle Kubernetes `..data` symlink swaps and tight `inotify` limits gracefully.
- Multi-replica Kubernetes rollouts against PostgreSQL converge cleanly without migration race failures.
