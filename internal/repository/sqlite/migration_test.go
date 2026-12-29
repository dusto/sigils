package sqlite_test

import (
	"context"
	"database/sql"
	"io/fs"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/migrations"
)

func TestSQLiteUpgradeFrom0001To0002PreservesExistingMachines(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "upgrade.db")

	// 1. Initialize a database at schema version 0001 (prior to applying_owner column).
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		t.Fatalf("create schema_migrations: %v", err)
	}
	ddl0001, err := fs.ReadFile(migrations.SQLiteFS, "sqlite/0001_init.sql")
	if err != nil {
		t.Fatalf("read 0001_init.sql: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx, string(ddl0001)); err != nil {
		t.Fatalf("exec 0001_init.sql: %v", err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := rawDB.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (1, ?)`, now); err != nil {
		t.Fatalf("record migration 1: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx, `
		INSERT INTO machines (
			id, name, fqdn, provider_type, role, management_address,
			facts_json, auto_labels_json, manual_labels_json, managed_by, owner_ref,
			cluster_locked, provisioning_state, sync_status, desired_config_hash,
			applied_config_hash, observed_talos_version, observed_k8s_version,
			observed_schematic_id, created_at, updated_at
		) VALUES ('m-legacy', 'legacy-node', '', 'generic', 'worker', '10.1.2.3',
			'{}', '{}', '{}', 'sigils', '', 0, 'enriched', 'out_of_sync', '', '', '', '', '', ?, ?)`,
		now, now); err != nil {
		t.Fatalf("insert pre-0002 machine: %v", err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatalf("close rawDB: %v", err)
	}

	// 2. Reopen via sqlite.Open: migration 0002 must apply cleanly and preserve existing reads/writes.
	st, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open after 0001: %v", err)
	}
	defer func() { _ = st.Close() }()

	m, err := st.GetMachine(ctx, "m-legacy")
	if err != nil {
		t.Fatalf("GetMachine pre-0002 row: %v", err)
	}
	if m.Name != "legacy-node" || m.ApplyingOwner != "" {
		t.Fatalf("unexpected migrated machine: %+v", m)
	}
	m.SyncStatus = "applying"
	m.ApplyingOwner = store.ApplyOwnerOperation("op-123")
	if err := st.UpdateMachine(ctx, m); err != nil {
		t.Fatalf("UpdateMachine after 0002 migration: %v", err)
	}
	updated, err := st.GetMachine(ctx, "m-legacy")
	if err != nil {
		t.Fatalf("GetMachine after update: %v", err)
	}
	if updated.ApplyingOwner != "op:op-123" || updated.SyncStatus != "applying" {
		t.Fatalf("expected updated applying_owner persisted, got status=%q owner=%q", updated.SyncStatus, updated.ApplyingOwner)
	}
}

func TestSQLiteMigration0002IsIdempotentWhenColumnAlreadyExists(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "interim.db")

	// Simulate an interim DB created at version 1 that already includes machines.applying_owner.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		t.Fatalf("create schema_migrations: %v", err)
	}
	ddl0001, _ := fs.ReadFile(migrations.SQLiteFS, "sqlite/0001_init.sql")
	ddl0002, _ := fs.ReadFile(migrations.SQLiteFS, "sqlite/0002_machine_applying_owner.sql")
	if _, err := rawDB.ExecContext(ctx, string(ddl0001)); err != nil {
		t.Fatalf("exec 0001: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx, string(ddl0002)); err != nil {
		t.Fatalf("exec 0002 pre-seed: %v", err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := rawDB.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (1, ?)`, now); err != nil {
		t.Fatalf("record migration 1: %v", err)
	}
	_ = rawDB.Close()

	st, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open on interim DB with pre-existing applying_owner failed: %v", err)
	}
	defer func() { _ = st.Close() }()
}
