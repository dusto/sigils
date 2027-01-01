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

func TestSQLiteMigration0001To0002(t *testing.T) {
	ctx := context.Background()
	ddl0001, err := fs.ReadFile(migrations.SQLiteFS, "sqlite/0001_init.sql")
	if err != nil {
		t.Fatalf("read 0001_init.sql: %v", err)
	}
	ddl0002, err := fs.ReadFile(migrations.SQLiteFS, "sqlite/0002_machine_applying_owner.sql")
	if err != nil {
		t.Fatalf("read 0002_machine_applying_owner.sql: %v", err)
	}
	ddl0003, err := fs.ReadFile(migrations.SQLiteFS, "sqlite/0003_machine_operation_generation.sql")
	if err != nil {
		t.Fatalf("read 0003_machine_operation_generation.sql: %v", err)
	}

	tests := []struct {
		name        string
		preSeed0002 bool
		preSeed0003 bool
		seedMachine bool
	}{
		{
			name:        "upgrades legacy 0001 schema through 0003 and preserves existing machines",
			preSeed0002: false,
			preSeed0003: false,
			seedMachine: true,
		},
		{
			name:        "idempotent when applying_owner and operation_generation columns already exist on version 1 DB",
			preSeed0002: true,
			preSeed0003: true,
			seedMachine: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dbPath := filepath.Join(t.TempDir(), "upgrade.db")

			rawDB, err := sql.Open("sqlite", dbPath)
			if err != nil {
				t.Fatalf("sql.Open: %v", err)
			}
			if _, err := rawDB.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
				t.Fatalf("create schema_migrations: %v", err)
			}
			if _, err := rawDB.ExecContext(ctx, string(ddl0001)); err != nil {
				t.Fatalf("exec 0001_init.sql: %v", err)
			}
			if tc.preSeed0002 {
				if _, err := rawDB.ExecContext(ctx, string(ddl0002)); err != nil {
					t.Fatalf("exec 0002 pre-seed: %v", err)
				}
			}
			if tc.preSeed0003 {
				if _, err := rawDB.ExecContext(ctx, string(ddl0003)); err != nil {
					t.Fatalf("exec 0003 pre-seed: %v", err)
				}
			}
			now := time.Now().UTC().Format(time.RFC3339Nano)
			if _, err := rawDB.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (1, ?)`, now); err != nil {
				t.Fatalf("record migration 1: %v", err)
			}
			if tc.seedMachine {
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
			}
			if err := rawDB.Close(); err != nil {
				t.Fatalf("close rawDB: %v", err)
			}

			st, err := sqlite.Open(ctx, dbPath)
			if err != nil {
				t.Fatalf("sqlite.Open: %v", err)
			}
			defer func() { _ = st.Close() }()

			if tc.seedMachine {
				m, err := st.GetMachine(ctx, "m-legacy")
				if err != nil {
					t.Fatalf("GetMachine pre-0002 row: %v", err)
				}
				if m.Name != "legacy-node" || m.ApplyingOwner != "" || m.OperationGeneration != 0 {
					t.Fatalf("unexpected migrated machine: %+v", m)
				}
				m.SyncStatus = "applying"
				m.ApplyingOwner = store.ApplyOwnerOperation("op-123")
				m.OperationGeneration = 4
				if err := st.UpdateMachine(ctx, m); err != nil {
					t.Fatalf("UpdateMachine after 0003 migration: %v", err)
				}
				updated, err := st.GetMachine(ctx, "m-legacy")
				if err != nil {
					t.Fatalf("GetMachine after update: %v", err)
				}
				if updated.ApplyingOwner != "op:op-123" || updated.SyncStatus != "applying" || updated.OperationGeneration != 4 {
					t.Fatalf("expected updated applying_owner and operation_generation persisted, got status=%q owner=%q gen=%d",
						updated.SyncStatus, updated.ApplyingOwner, updated.OperationGeneration)
				}
			}
		})
	}
}
