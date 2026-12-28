# Specification: storage

## Requirements

### Requirement: Unified dual-backend Store interface
The system SHALL persist all domain entities behind a single `Store` interface
supporting transactional `WithTx` execution, implemented by both a CGO-free SQLite
backend (`modernc.org/sqlite`) and a PostgreSQL backend (`pgx/v5` + `pgxpool`).
(Constrained by: `S-0001 R1`, `S-0001 R2`, `S-0001 R3`)

#### Scenario: SQLite bootstrap initialization
- **WHEN** Sigils initializes a fresh SQLite database file
- **THEN** embedded SQLite migrations run automatically, WAL mode and foreign keys are enabled, and cache size is bounded to 64 MiB (`_cache_size=-64000`)

#### Scenario: PostgreSQL HA initialization
- **WHEN** Sigils connects to a PostgreSQL DSN with TLS enabled
- **THEN** connections enforce TLS 1.3 minimum (`S-0002 R1`) and embedded PostgreSQL migrations bring the schema to the latest version

#### Scenario: Backend parity
- **WHEN** the repository contract test suite runs against SQLite and against PostgreSQL
- **THEN** all CRUD, identifier uniqueness, topology traversal, and transactional rollback tests pass identically on both backends
