# S-0001: Dual-backend storage behind a unified Store interface

- Status: accepted
- Date: 2026-12-26
- PR: —
- Sign-off: —
- Supersedes: —
- Superseded-by: —

## Context

Sigils v1 hardcodes `mattn/go-sqlite3` (requiring CGO), allocates ~4 GiB per connection via `_cache_size=1000000`, mixes `BLOB` and `TEXT` column types, and cannot run multi-replica HA inside a Kubernetes management cluster. At the same time, operators must be able to bootstrap the management cluster on Day 0 from a macOS or Linux laptop with a single static binary and zero external database dependencies.

Supporting both Day-0 laptop bootstrap and production in-cluster HA requires a clean-slate v2 schema behind one domain persistence boundary with two `sqlc`-generated dialects.

## Decision

- **R1** All persistence goes through the domain `Store` interface (including transactional `WithTx`); domain services MUST NOT import SQLite or PostgreSQL drivers directly.
- **R2** Both `sqlc`-generated backends — pure-Go SQLite (`modernc.org/sqlite`) and PostgreSQL (`jackc/pgx/v5` + `pgxpool`) — MUST pass the same persistence contract test suite and maintain dialect-specific embedded migrations under `migrations/sqlite/` and `migrations/postgres/`.
- **R3** The SQLite backend MUST be CGO-free (`modernc.org/sqlite`), run in WAL mode with split read/write pools, and enforce a bounded cache size (`_cache_size=-64000`, 64 MiB).
- **R4** Migrating state between storage backends (including laptop SQLite to in-cluster PostgreSQL via `sigils state migrate`) MUST use logical `ExportState` / `ImportState` snapshots rather than raw database file copying.

## Consequences

- Single static cross-compiled binaries run natively on macOS and Linux laptops for Day-0 bootstrap with no CGO toolchain.
- In-cluster HA deployments gain PostgreSQL `JSONB` indexing, `TIMESTAMPTZ`, and row/advisory locking for transactional cluster-membership enforcement (`S-0005 R2`).
- Every schema change requires paired SQLite and PostgreSQL migrations and `sqlc` queries.
