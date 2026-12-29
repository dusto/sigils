## ADDED Requirements

### Requirement: Optional isolated minimal boot HTTP server with CIDR and pool token guards
The system SHALL keep the boot HTTP server disabled by default and SHALL allow
enabling it via configuration (`boot_http.enabled` / `--boot-http-listen`, default
address `:8888` when enabled). When enabled, it SHALL serve `GET /machineconfig` and
`GET /healthz` on a separately bindable stdlib `net/http` listener isolated from the
ConnectRPC control plane, enforcing optional CIDR allowlists and verifying `pool` +
`token` lookups against `bootstrap_token_hash`.
(Constrained by: `S-0002 R1`, `S-0003 R2`)

#### Scenario: Boot HTTP disabled by default
- **WHEN** `sigils server` starts with default configuration and no `--boot-http-listen` flag
- **THEN** no Boot HTTP listener is started and port `8888` is not opened

#### Scenario: Reject caller outside CIDR allowlist
- **WHEN** `--boot-cidr-allowlist` is configured and a request arrives from an unlisted IP
- **THEN** the boot server responds with HTTP `403 Forbidden`

#### Scenario: MachinePool user-data fetch
- **WHEN** a booting VM requests `GET /machineconfig?pool=gpu-workers&token=<valid>`
- **THEN** the server responds with HTTP `200 OK` and `Content-Type: application/yaml` rendered for the pool

#### Scenario: Pending enrichment retry-after
- **WHEN** a booting server matches a machine in `pending_enrichment` state
- **THEN** the server responds with HTTP `503 Service Unavailable` and header `Retry-After: 5`

## MODIFIED Requirements

### Requirement: Machine configuration HTTP endpoint
When the optional Boot HTTP listener is enabled (`boot_http.enabled` /
`--boot-http-listen`), the service SHALL expose `GET /machineconfig` on that isolated
listener (default `:8888`), resolving machines by any registered identifier query
parameter (`uuid`, `mac`, `fqdn`, `instance_id`, `provider_id`, `serial`) without
panicking on omitted parameters, returning Talos `v1.14+` multi-doc
`application/yaml` with `X-Sigils-Config-Hash`, and safely recording unknown hosts as
`discovered` when `auto_discover` is enabled.
(Constrained by: `S-0003 R2`, `S-0004 R2`, `S-0006 R1`)

#### Scenario: Lookup by MAC without UUID parameter
- **WHEN** a booting host requests `GET /machineconfig?mac=aa:bb:cc:dd:ee:02`
- **THEN** the server resolves the machine via `machine_identifiers` and returns `200 OK` with rendered YAML

#### Scenario: Missing query parameters
- **WHEN** a client calls `GET /machineconfig` with no lookup parameters
- **THEN** the server responds with HTTP `400 Bad Request`

## REMOVED Requirements

### Requirement: OpenAPI documentation and Prometheus metrics
**Reason**: Huma/Chi OpenAPI `/docs` and `/openapi.json` are removed with the transition to ConnectRPC (`S-0003 R4`); Prometheus `/metrics` continues on `:9001` as documented in `docs/contracts/boot-http-v1.md`. · **Migration**: Use ConnectRPC reflection and `proto/sigils/v1/*.proto` for API discovery; keep scraping `:9001/metrics`.
