# Contracts

Living wire and API contracts implemented by Sigils core, CLI, IaC providers, and external plugins.

| Contract | Transport / Package | Governing ADRs |
|----------|---------------------|----------------|
| [`control-plane-v1.md`](control-plane-v1.md) | ConnectRPC (`proto/sigils/v1/*.proto`) on `:9090` | `S-0002 R1`, `S-0003 R1`, `S-0003 R3`, `S-0009 R1`, `S-0014 R1` |
| [`boot-http-v1.md`](boot-http-v1.md) | Optional stdlib HTTP/HTTPS (disabled by default; `:8888` when enabled) + Metrics `:9001` | `S-0002 R1`, `S-0003 R2`, `S-0004 R2` |
| [`plugin-v1.md`](plugin-v1.md) | ConnectRPC/gRPC (`proto/sigils/plugin/v1/*.proto`) | `S-0002 R1`, `S-0008 R1`, `S-0008 R2`, `S-0008 R3` |

## Versioning Rule

Within a major version (`v1`), changes MUST be additive only (new optional fields, new RPCs). Breaking changes require a new major package/path version (`v2`) (`S-0003 R3`).
