# Specification: bootstrap-migration

## Requirements

### Requirement: Day-0 laptop bootstrap mode
The system SHALL support `sigils server --bootstrap` running from a single CGO-free
static binary, binding ConnectRPC strictly to `127.0.0.1:9090`, keeping the optional
`/machineconfig` HTTP listener disabled by default unless `--boot-http-listen` is
passed, auto-initializing local SQLite (`./sigils.db`) and a local ML-KEM-1024/AES-256
keypair (`./sigils.key`), bypassing external OIDC, and writing a local bootstrap
bearer token to `~/.config/sigils/config.yaml`.
(Constrained by: `S-0001 R3`, `S-0002 R2`, `S-0003 R2`, `S-0007 R1`)

#### Scenario: Zero-dependency laptop startup
- **WHEN** an operator runs `sigils server --bootstrap` in an empty directory
- **THEN** `./sigils.db` and `./sigils.key` are initialized, ConnectRPC listens only on `127.0.0.1:9090`, port `8888` is not opened, and local CLI commands authenticate immediately via `~/.config/sigils/config.yaml`

### Requirement: Transactional management cluster state migration
The system SHALL provide `sigils state migrate --to <target-url>` to export state from the
local server and transactionally import it into a remote production server (e.g.,
in-cluster PostgreSQL) over TLS 1.3 + PQC, re-encrypting every `secrets.Bundle` under
the target `KeyManager` and verifying zero `desired_config_hash` drift across all
machines before reporting success.
(Constrained by: `S-0001 R4`, `S-0002 R1`, `S-0007 R3`)

#### Scenario: Laptop SQLite to in-cluster PostgreSQL migration
- **WHEN** an operator runs `sigils state migrate --to https://sigils.mgmt.internal:9090`
- **THEN** all clusters, topology, machines, patches, rules, schematics, and policies are imported transactionally into the remote PostgreSQL server with re-encrypted `secrets.Bundle` records and verified zero config-hash drift
