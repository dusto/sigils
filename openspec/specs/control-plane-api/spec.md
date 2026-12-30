# Specification: control-plane-api

## Requirements

### Requirement: ConnectRPC control-plane server
The system SHALL serve all `sigils.v1` services defined in
`docs/contracts/control-plane-v1.md` on a dedicated ConnectRPC HTTP/2 listener
(default `:9090`) supporting gRPC, gRPC-Web, and Connect HTTP/JSON, with gRPC
reflection and health checks enabled. (Constrained by: `S-0002 R1`, `S-0003 R1`, `S-0003 R3`)

#### Scenario: Multi-protocol RPC invocation
- **WHEN** a client calls `ClusterService.ListClusters` using Connect JSON over HTTP/2 or a standard gRPC client
- **THEN** both clients receive an identical structured response

#### Scenario: Selector conflict error code
- **WHEN** a `MachineService` or `ClusterService` RPC violates the single-cluster invariant (`S-0005 R2`)
- **THEN** the ConnectRPC server returns `CodeFailedPrecondition`

### Requirement: Kubernetes liveness, readiness, and dynamic gRPC health probes
The system SHALL separate liveness (`GET /healthz`) from readiness (`GET /readyz`
and dynamic `grpc.health.v1.Health`) across both the plaintext internal metrics/probe
listener (`:9001`) and the ConnectRPC control-plane listener (`:9090`). `/healthz`
SHALL remain `200 OK` while the process is alive (including during graceful drain and
transient storage blips), while `/readyz` and `grpc.health.v1.Health` SHALL report
`503 Service Unavailable` / `NOT_SERVING` before listeners bind, immediately upon
shutdown drain, or when a bounded `Store.Ping` fails.
(Constrained by: `S-0003 R1`, `S-0009 R1`, `S-0012 R2`, `S-0013 R1`)

#### Scenario: Plaintext kubelet probes with TLS control plane
- **WHEN** kubelet sends `GET /healthz` and `GET /readyz` to `:9001` while `:9090` enforces TLS 1.3 and mTLS
- **THEN** both return `200 OK` when started and `Store.Ping` succeeds, and `/readyz` returns `503 Service Unavailable` while `/healthz` stays `200 OK` if `Store.Ping` fails

#### Scenario: Dynamic gRPC health protocol check
- **WHEN** a client calls `grpc.health.v1.Health/Check` on `:9090` for a registered service or empty service name
- **THEN** the server returns `SERVING` while ready, `NOT_SERVING` when draining or unready, and `CodeNotFound` for an unknown service name

### Requirement: Coordinated Kubernetes graceful shutdown
The system SHALL immediately mark readiness unready (`503` / `NOT_SERVING`) while
keeping `/healthz` returning `200 OK` on `SIGINT` or `SIGTERM`, honor any configured
pre-shutdown drain delay (`ShutdownDelay`), close active `WatchOperation` streams,
drain ConnectRPC and (when enabled) Boot HTTP listeners in parallel, shut down the
metrics/probe listener last, and close all database pools cleanly (including on bind
failures) before exiting.
(Constrained by: `S-0013 R1`)

#### Scenario: SIGTERM readiness drain and stream termination
- **WHEN** the server receives `SIGTERM` while an RPC and a `WatchOperation` stream are active and `ShutdownDelay` is configured
- **THEN** `/readyz` immediately returns `503` and `grpc.health.v1.Health` returns `NOT_SERVING`, `/healthz` remains `200 OK` throughout the delay, `WatchOperation` terminates cleanly with `CodeUnavailable`, in-flight unary RPCs complete within `ShutdownTimeout`, `:9001` shuts down last, and the `Store` is closed before process exit

### Requirement: Atomic configuration hot-reload
The system SHALL watch `--server-config` and referenced JWT key/JWKS and enricher TLS
files via cross-platform parent-directory `fsnotify` watching gated by SHA-384 content
digests, paired with a fallback poll interval and Unix `SIGHUP`, validating and
building replacement auth, RBAC policy, default kubeconfig auth, enricher, Boot HTTP
guard, reconciler schedule, and remote executor components before atomically swapping
them in and retaining last-known-good state on error.
(Constrained by: `S-0002 R3`, `S-0007 R1`, `S-0013 R3`)

#### Scenario: Live JWT key and RBAC policy rotation via Kubernetes ConfigMap swap
- **WHEN** a Kubernetes `..data` symlink swap updates `server.yaml` and a referenced JWT `public_key_file`
- **THEN** subsequent RPCs authenticate against the rotated key and evaluate the updated declarative RBAC policies without restarting the server while preserving `--bootstrap` static tokens

#### Scenario: Malformed configuration preserves last-known-good state
- **WHEN** an invalid YAML update is written to `--server-config`
- **THEN** the reload fails cleanly, increments `sigils_config_reloads_total{result="error"}`, and leaves the previously active auth, policy, and handler state serving uninterrupted
