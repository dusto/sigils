# S-0003: ConnectRPC control plane separated from minimal boot HTTP server

- Status: accepted
- Date: 2026-12-26
- PR: —
- Sign-off: —
- Supersedes: —
- Superseded-by: —

## Context

Sigils v1 serves all CRUD endpoints, OpenAPI docs, and unauthenticated PXE `/machineconfig` fetches on a single Huma/Chi HTTP listener (`:8888`). That couples admin management APIs with boot-time provisioning traffic, makes network isolation difficult, and lacks native streaming for long-running node operations or typed gRPC contracts for external plugins.

Moving the control plane to ConnectRPC over Protobuf (`buf`) gives typed wire-compatible gRPC, gRPC-Web, and Connect HTTP/JSON clients while allowing the boot pull surface to stay minimal, stdlib-only, and independently bindable.

## Decision

- **R1** All control-plane APIs MUST be defined as versioned Protobuf packages (`proto/sigils/v1/*.proto`) managed by `buf` and served via ConnectRPC (`connectrpc.com/connect`) over HTTP/2 (`TLS` or explicit `h2c`) with server reflection and health checks.
- **R2** The boot HTTP server (`GET /machineconfig`, `GET /healthz`) MUST be a configurable option disabled by default; when explicitly enabled (via config or `--boot-http-listen`, default address `:8888`), it MUST run on a separately bindable stdlib `net/http` listener isolated from the ConnectRPC control plane (default `:9090`) and Prometheus metrics listener (default `:9001`), and MUST support optional CIDR allowlists and provisioning tokens.
- **R3** Within a Protobuf package major version (e.g., `sigils.v1`), schema changes MUST be additive only; removing fields, changing semantics, or breaking wire compatibility requires a new major package version (`sigils.v2`).
- **R4** Huma, Chi, `oapi-codegen`, and the generated OpenAPI REST SDK MUST be removed once the ConnectRPC control plane replaces v1 routes.

## Consequences

- Installations that provision exclusively via outbound Maintenance Mode push or `user_data` never expose an unauthenticated boot HTTP port; operators who need pull-based boot can explicitly enable `:8888` on provisioning/PXE VLANs while keeping `:9090` behind mTLS/OIDC on management networks.
- CLI, Terraform/Pulumi providers, and external plugins share strongly typed Protobuf/ConnectRPC contracts with server-streaming support for `WatchOperation`.
- `buf` becomes part of the codegen and lint toolchain.
