# Contract: Optional Minimal Boot HTTP (`:8888`) & Metrics (`:9001`)

- Listener (Boot): **disabled by default**; configurable opt-in stdlib `net/http` listener enabled via server config (`boot_http.enabled: true` / `boot_http.listen`) or `--boot-http-listen` (default listen address `:8888` when enabled — `S-0003 R2`, `S-0007 R1`)
- Listener (Metrics): stdlib `net/http` (`:9001` default)
- Governing rules: `S-0002 R1`, `S-0003 R2`, `S-0004 R2`, `S-0006 R1`, `S-0007 R1`, `S-0013 R1`, `S-0013 R2`, `S-0013 R3`

> Living contract. Additive changes only.

## Boot HTTP Endpoints (Disabled by Default; `:8888` When Enabled)

### `GET /machineconfig`

Resolves a booting machine or pool and returns rendered multi-document Talos YAML (`Content-Type: application/yaml`).

#### Query Parameters (at least one lookup identifier or `pool`+`token` required)

| Parameter | Identifier Kind / Purpose |
|-----------|---------------------------|
| `uuid` | `smbios_uuid` |
| `mac` | `mac` (normalized lowercase colon-separated; matches any registered NIC) |
| `fqdn` | `fqdn` |
| `instance_id` | `instance_id` |
| `provider_id` | `provider_id` |
| `serial` | `serial` |
| `pool` + `token` | Renders config for a `MachinePool` after verifying `bootstrap_token_hash` |

#### Security Controls
- Optional CIDR allowlist (`--boot-cidr-allowlist`) restricts callers to provisioning VLANs (`403 Forbidden` outside allowlist).
- Optional provisioning token header or query parameter.
- When TLS is configured, enforces TLS 1.3 minimum with hybrid PQC key exchange (`S-0002 R1`).

#### Responses

| Status | Meaning |
|--------|---------|
| `200 OK` | `Content-Type: application/yaml`, header `X-Sigils-Config-Hash: sha384:...` |
| `400 Bad Request` | No lookup parameters passed or malformed identifier |
| `401 Unauthorized` / `403 Forbidden` | Invalid pool/provisioning token or source IP outside CIDR allowlist |
| `404 Not Found` | Machine not found (if `auto_discover` is enabled, records a `discovered` machine without panicking or failing on empty fields) |
| `503 Service Unavailable` | Machine exists in `pending_enrichment` or `discovered` (unassigned) state; includes `Retry-After: 5` header while enrichment/assignment completes |
| `500 Internal Server Error` | Render or validation failure (never panics) |

### `GET /healthz`
- Returns `200 OK` when the HTTP server and backing `Store` are reachable; `503 Service Unavailable` otherwise.

### `GET /readyz`
- Returns `200 OK` when the server has started, is not draining for shutdown, and bounded `Store.Ping` succeeds; `503 Service Unavailable` otherwise (`S-0013 R1`).

## Metrics & Probe Endpoints (`:9001`)

### `GET /metrics`
- Serves Prometheus exposition format including database pool metrics, RPC/HTTP request latency & error counters, enrichment runs, reconciliation sync counts, credential mint counters, and hot-reload/TLS certificate expiry metrics (`sigils_config_reloads_total`, `sigils_config_last_reload_success_timestamp_seconds`, `sigils_tls_reloads_total`, `sigils_tls_certificate_expiry_timestamp_seconds`, `sigils_tls_client_ca_expiry_timestamp_seconds`).

### `GET /healthz`
- Plaintext Kubernetes liveness probe (`200 OK` while the process is alive, including during graceful shutdown drain and transient storage blips — `S-0013 R1`).

### `GET /readyz`
- Plaintext Kubernetes readiness probe (`200 OK` only when listeners are started, not draining, and bounded `Store.Ping` succeeds; `503 Service Unavailable` otherwise — `S-0013 R1`).

## Changelog

| Date | Change |
|------|--------|
| 2026-12-26 | Initial v2 boot HTTP and metrics contract |
| 2026-12-30 | Added `/healthz` and `/readyz` on `:9001`, additive `/readyz` on `:8888`, hot-reloadable Boot HTTP guards, and config/TLS reload Prometheus metrics (`S-0013 R1`–`R3`) |
