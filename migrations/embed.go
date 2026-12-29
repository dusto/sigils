package migrations

import "embed"

// SQLiteFS embeds the SQLite schema migration SQL files.
//
//go:embed sqlite/*.sql
var SQLiteFS embed.FS

// PostgresFS embeds the PostgreSQL schema migration SQL files.
//
//go:embed postgres/*.sql
var PostgresFS embed.FS
