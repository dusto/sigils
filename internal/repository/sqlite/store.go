package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	_ "modernc.org/sqlite"

	"github.com/dusto/sigils/internal/repository/sqlite/sqlcgen"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/migrations"
)

// Store implements store.Store backed by CGO-free modernc.org/sqlite (S-0001 R1, R2, R3).
type Store struct {
	writeDB *sql.DB
	readDB  *sql.DB
	tx      *sql.Tx
	q       *sqlcgen.Queries
	readQ   *sqlcgen.Queries
	// versionSyncMu serializes version sync within this process; a SQLite database has a
	// single writer process, so no cross-process lock is needed (S-0014).
	versionSyncMu *sync.Mutex
}

// Open opens (and migrates) a pure-Go SQLite database in WAL mode with split read/write pools
// and a bounded 64 MiB cache (_cache_size=-64000) (S-0001 R3).
func Open(ctx context.Context, path string) (*Store, error) {
	if path == "" {
		return nil, fmt.Errorf("%w: sqlite path is required", store.ErrInvalidArgument)
	}

	inMemory := path == ":memory:" || strings.Contains(path, "mode=memory")
	dsn := buildDSN(path, inMemory)

	writeDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite write pool: %w", err)
	}
	writeDB.SetMaxOpenConns(1)
	writeDB.SetMaxIdleConns(1)

	if err := configurePragmas(ctx, writeDB, inMemory); err != nil {
		_ = writeDB.Close()
		return nil, err
	}
	if err := applyMigrations(ctx, writeDB); err != nil {
		_ = writeDB.Close()
		return nil, err
	}

	readDB := writeDB
	if !inMemory {
		readDB, err = sql.Open("sqlite", dsn)
		if err != nil {
			_ = writeDB.Close()
			return nil, fmt.Errorf("open sqlite read pool: %w", err)
		}
		readDB.SetMaxOpenConns(4)
		readDB.SetMaxIdleConns(4)
		if err := configurePragmas(ctx, readDB, false); err != nil {
			_ = readDB.Close()
			_ = writeDB.Close()
			return nil, err
		}
	}

	return &Store{
		writeDB:       writeDB,
		readDB:        readDB,
		q:             sqlcgen.New(writeDB),
		readQ:         sqlcgen.New(readDB),
		versionSyncMu: &sync.Mutex{},
	}, nil
}

func buildDSN(path string, inMemory bool) string {
	if strings.HasPrefix(path, "file:") {
		return path
	}
	if inMemory {
		return "file:sigils_mem?mode=memory&cache=shared"
	}
	q := url.Values{}
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "cache_size(-64000)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "synchronous(NORMAL)")
	return "file:" + path + "?" + q.Encode()
}

func configurePragmas(ctx context.Context, db *sql.DB, inMemory bool) error {
	pragmas := []string{
		"PRAGMA foreign_keys = ON;",
		"PRAGMA busy_timeout = 5000;",
		"PRAGMA cache_size = -64000;",
	}
	if !inMemory {
		pragmas = append(pragmas, "PRAGMA journal_mode = WAL;", "PRAGMA synchronous = NORMAL;")
	}
	for _, p := range pragmas {
		if _, err := db.ExecContext(ctx, p); err != nil {
			return fmt.Errorf("apply sqlite pragma %q: %w", p, err)
		}
	}
	return nil
}

func applyMigrations(ctx context.Context, db *sql.DB) error {
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}
	entries, err := fs.ReadDir(migrations.SQLiteFS, "sqlite")
	if err != nil {
		return fmt.Errorf("read embedded sqlite migrations: %w", err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		versionStr, _, _ := strings.Cut(entry.Name(), "_")
		ver, err := strconv.Atoi(versionStr)
		if err != nil {
			return fmt.Errorf("parse migration version %s: %w", entry.Name(), err)
		}
		var existing int
		err = db.QueryRowContext(ctx, `SELECT version FROM schema_migrations WHERE version = ?`, ver).Scan(&existing)
		if err == nil {
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("check migration %d: %w", ver, err)
		}
		ddl, err := fs.ReadFile(migrations.SQLiteFS, "sqlite/"+entry.Name())
		if err != nil {
			return fmt.Errorf("read migration %s: %w", entry.Name(), err)
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin migration %d tx: %w", ver, err)
		}
		skipDDL := false
		switch ver {
		case 2:
			hasCol, colErr := sqliteTableHasColumn(ctx, tx, "machines", "applying_owner")
			if colErr != nil {
				_ = tx.Rollback()
				return fmt.Errorf("check machines.applying_owner before migration %d: %w", ver, colErr)
			}
			skipDDL = hasCol
		case 3:
			hasCol, colErr := sqliteTableHasColumn(ctx, tx, "machines", "operation_generation")
			if colErr != nil {
				_ = tx.Rollback()
				return fmt.Errorf("check machines.operation_generation before migration %d: %w", ver, colErr)
			}
			skipDDL = hasCol
		}
		if !skipDDL {
			if _, err := tx.ExecContext(ctx, string(ddl)); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("exec migration %s: %w", entry.Name(), err)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`, ver, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record migration %d: %w", ver, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration %d: %w", ver, err)
		}
	}
	return nil
}

func sqliteTableHasColumn(ctx context.Context, tx *sql.Tx, table, column string) (bool, error) {
	rows, err := tx.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
	if err != nil {
		return false, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var (
			cid     int
			name    string
			colType string
			notNull int
			dflt    sql.NullString
			pk      int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			return false, err
		}
		if strings.EqualFold(name, column) {
			return true, nil
		}
	}
	return false, rows.Err()
}

// WriteDB exposes the write pool for metrics registration.
func (s *Store) WriteDB() *sql.DB { return s.writeDB }

// ReadDB exposes the read pool for metrics registration.
func (s *Store) ReadDB() *sql.DB { return s.readDB }

func (s *Store) reader() *sqlcgen.Queries {
	if s.tx != nil {
		return s.q
	}
	return s.readQ
}

// Ping implements store.Store.
func (s *Store) Ping(ctx context.Context) error {
	return s.writeDB.PingContext(ctx)
}

// Close implements store.Store.
func (s *Store) Close() error {
	if s.tx != nil {
		return nil
	}
	var err error
	if s.readDB != nil && s.readDB != s.writeDB {
		err = errors.Join(err, s.readDB.Close())
	}
	if s.writeDB != nil {
		err = errors.Join(err, s.writeDB.Close())
	}
	return err
}

// WithTx implements store.Store.
func (s *Store) WithTx(ctx context.Context, fn func(tx store.Store) error) error {
	if s.tx != nil {
		return fn(s)
	}
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin sqlite tx: %w", err)
	}
	txStore := &Store{
		writeDB:       s.writeDB,
		readDB:        s.readDB,
		tx:            tx,
		q:             sqlcgen.New(tx),
		readQ:         sqlcgen.New(tx),
		versionSyncMu: s.versionSyncMu,
	}
	if err := fn(txStore); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit sqlite tx: %w", err)
	}
	return nil
}

// --- Topology ---

// CreateTopologyNode implements store.Store.
func (s *Store) CreateTopologyNode(ctx context.Context, n *store.TopologyNode) error {
	if n.ID == "" {
		n.ID = uuid.NewString()
	}
	now := nowIfZero(n.CreatedAt)
	n.CreatedAt = now
	n.UpdatedAt = now
	if n.Source == "" {
		n.Source = "manual"
	}
	err := s.q.InsertTopologyNode(ctx, sqlcgen.InsertTopologyNodeParams{
		ID:           n.ID,
		Kind:         n.Kind,
		Name:         n.Name,
		ParentID:     toNullString(n.ParentID),
		LabelsJson:   mustJSON(n.Labels, "{}"),
		MetadataJson: mustJSON(n.Metadata, "{}"),
		Source:       n.Source,
		ExternalID:   n.ExternalID,
		CreatedAt:    formatTime(n.CreatedAt),
		UpdatedAt:    formatTime(n.UpdatedAt),
	})
	return mapErr(err)
}

// GetTopologyNode implements store.Store.
func (s *Store) GetTopologyNode(ctx context.Context, id string) (*store.TopologyNode, error) {
	row, err := s.reader().GetTopologyNode(ctx, id)
	if err != nil {
		return nil, mapErr(err)
	}
	return toTopologyNode(row), nil
}

// FindTopologyNode implements store.Store.
func (s *Store) FindTopologyNode(ctx context.Context, parentID *string, kind, name string) (*store.TopologyNode, error) {
	if parentID == nil || *parentID == "" {
		row, err := s.reader().FindRootTopologyNode(ctx, sqlcgen.FindRootTopologyNodeParams{Kind: kind, Name: name})
		if err != nil {
			return nil, mapErr(err)
		}
		return toTopologyNode(row), nil
	}
	row, err := s.reader().FindTopologyNodeByParent(ctx, sqlcgen.FindTopologyNodeByParentParams{
		ParentID: sql.NullString{String: *parentID, Valid: true},
		Kind:     kind,
		Name:     name,
	})
	if err != nil {
		return nil, mapErr(err)
	}
	return toTopologyNode(row), nil
}

// ListTopologyNodes implements store.Store.
func (s *Store) ListTopologyNodes(ctx context.Context) ([]*store.TopologyNode, error) {
	rows, err := s.reader().ListTopologyNodes(ctx)
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]*store.TopologyNode, 0, len(rows))
	for _, r := range rows {
		out = append(out, toTopologyNode(r))
	}
	return out, nil
}

// UpdateTopologyNode implements store.Store.
func (s *Store) UpdateTopologyNode(ctx context.Context, n *store.TopologyNode) error {
	n.UpdatedAt = time.Now().UTC()
	rows, err := s.q.UpdateTopologyNode(ctx, sqlcgen.UpdateTopologyNodeParams{
		Kind:         n.Kind,
		Name:         n.Name,
		ParentID:     toNullString(n.ParentID),
		LabelsJson:   mustJSON(n.Labels, "{}"),
		MetadataJson: mustJSON(n.Metadata, "{}"),
		Source:       n.Source,
		ExternalID:   n.ExternalID,
		UpdatedAt:    formatTime(n.UpdatedAt),
		ID:           n.ID,
	})
	return mapRowsErr(rows, err)
}

// DeleteTopologyNode implements store.Store.
func (s *Store) DeleteTopologyNode(ctx context.Context, id string) error {
	rows, err := s.q.DeleteTopologyNode(ctx, id)
	return mapRowsErr(rows, err)
}

// --- Clusters ---

// CreateCluster implements store.Store.
func (s *Store) CreateCluster(ctx context.Context, c *store.Cluster) error {
	if c.ID == "" {
		c.ID = uuid.NewString()
	}
	now := nowIfZero(c.CreatedAt)
	c.CreatedAt = now
	c.UpdatedAt = now
	if c.InstallerRegistry == "" {
		c.InstallerRegistry = "factory.talos.dev"
	}
	if c.ReconcilePolicy == "" {
		c.ReconcilePolicy = "auto_post_bootstrap"
	}
	if c.Revision <= 0 {
		c.Revision = 1
	}
	err := s.q.InsertCluster(ctx, sqlcgen.InsertClusterParams{
		ID:                       c.ID,
		Name:                     c.Name,
		Endpoint:                 c.Endpoint,
		TalosVersion:             c.TalosVersion,
		KubernetesVersion:        c.KubernetesVersion,
		InstallerRegistry:        c.InstallerRegistry,
		DefaultSchematicID:       c.DefaultSchematicID,
		GenOptionsJson:           mustJSON(c.GenOptions, "{}"),
		KubeconfigAuthJson:       mustJSON(c.KubeconfigAuth, "{}"),
		ControlplaneSelectorJson: mustJSON(c.ControlPlaneSelector, "{}"),
		WorkerSelectorJson:       mustJSON(c.WorkerSelector, "{}"),
		K8sLabelSyncJson:         mustJSON(c.K8sLabelSync, "{}"),
		AutoHostnameConfig:       boolToInt(c.AutoHostnameConfig),
		ReconcilePolicy:          c.ReconcilePolicy,
		SecretsBundleEnc:         c.SecretsBundleEnc,
		SecretsNonce:             c.SecretsNonce,
		SecretsKeyID:             c.SecretsKeyID,
		Revision:                 c.Revision,
		CreatedAt:                formatTime(c.CreatedAt),
		UpdatedAt:                formatTime(c.UpdatedAt),
		RolloutPolicyID:          toNullString(c.RolloutPolicyID),
	})
	return mapErr(err)
}

// GetCluster implements store.Store.
func (s *Store) GetCluster(ctx context.Context, id string) (*store.Cluster, error) {
	row, err := s.reader().GetCluster(ctx, id)
	if err != nil {
		return nil, mapErr(err)
	}
	return toCluster(row), nil
}

// GetClusterByName implements store.Store.
func (s *Store) GetClusterByName(ctx context.Context, name string) (*store.Cluster, error) {
	row, err := s.reader().GetClusterByName(ctx, name)
	if err != nil {
		return nil, mapErr(err)
	}
	return toCluster(row), nil
}

// ListClusters implements store.Store.
func (s *Store) ListClusters(ctx context.Context) ([]*store.Cluster, error) {
	rows, err := s.reader().ListClusters(ctx)
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]*store.Cluster, 0, len(rows))
	for _, r := range rows {
		out = append(out, toCluster(r))
	}
	return out, nil
}

// UpdateCluster implements store.Store.
func (s *Store) UpdateCluster(ctx context.Context, c *store.Cluster) error {
	c.UpdatedAt = time.Now().UTC()
	c.Revision++
	rows, err := s.q.UpdateCluster(ctx, sqlcgen.UpdateClusterParams{
		Name:                     c.Name,
		Endpoint:                 c.Endpoint,
		TalosVersion:             c.TalosVersion,
		KubernetesVersion:        c.KubernetesVersion,
		InstallerRegistry:        c.InstallerRegistry,
		DefaultSchematicID:       c.DefaultSchematicID,
		GenOptionsJson:           mustJSON(c.GenOptions, "{}"),
		KubeconfigAuthJson:       mustJSON(c.KubeconfigAuth, "{}"),
		ControlplaneSelectorJson: mustJSON(c.ControlPlaneSelector, "{}"),
		WorkerSelectorJson:       mustJSON(c.WorkerSelector, "{}"),
		K8sLabelSyncJson:         mustJSON(c.K8sLabelSync, "{}"),
		AutoHostnameConfig:       boolToInt(c.AutoHostnameConfig),
		ReconcilePolicy:          c.ReconcilePolicy,
		SecretsBundleEnc:         c.SecretsBundleEnc,
		SecretsNonce:             c.SecretsNonce,
		SecretsKeyID:             c.SecretsKeyID,
		Revision:                 c.Revision,
		UpdatedAt:                formatTime(c.UpdatedAt),
		RolloutPolicyID:          toNullString(c.RolloutPolicyID),
		ID:                       c.ID,
	})
	return mapRowsErr(rows, err)
}

// CompareAndSwapClusterVersions implements store.Store.
func (s *Store) CompareAndSwapClusterVersions(ctx context.Context, clusterID string, expected, next store.ClusterVersions) (bool, error) {
	const query = `UPDATE clusters SET talos_version = ?, kubernetes_version = ?, revision = revision + 1, updated_at = ?
WHERE id = ? AND talos_version = ? AND kubernetes_version = ?`
	args := []any{next.Talos, next.Kubernetes, formatTime(time.Now().UTC()), clusterID, expected.Talos, expected.Kubernetes}
	var res sql.Result
	var err error
	if s.tx != nil {
		res, err = s.tx.ExecContext(ctx, query, args...)
	} else {
		res, err = s.writeDB.ExecContext(ctx, query, args...)
	}
	if err != nil {
		return false, mapErr(err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return rows > 0, nil
}

// DeleteCluster implements store.Store.
func (s *Store) DeleteCluster(ctx context.Context, id string) error {
	rows, err := s.q.DeleteCluster(ctx, id)
	return mapRowsErr(rows, err)
}

// --- Machine Pools ---

// CreateMachinePool implements store.Store.
func (s *Store) CreateMachinePool(ctx context.Context, p *store.MachinePool) error {
	if p.ID == "" {
		p.ID = uuid.NewString()
	}
	now := nowIfZero(p.CreatedAt)
	p.CreatedAt = now
	p.UpdatedAt = now
	if p.Role == "" {
		p.Role = "worker"
	}
	if p.ProviderType == "" {
		p.ProviderType = "generic"
	}
	err := s.q.InsertMachinePool(ctx, sqlcgen.InsertMachinePoolParams{
		ID:                 p.ID,
		Name:               p.Name,
		ClusterID:          toNullString(p.ClusterID),
		Role:               p.Role,
		ProviderType:       p.ProviderType,
		TopologyNodeID:     toNullString(p.TopologyNodeID),
		LabelsJson:         mustJSON(p.Labels, "{}"),
		SchematicID:        p.SchematicID,
		BootstrapTokenHash: p.BootstrapTokenHash,
		CreatedAt:          formatTime(p.CreatedAt),
		UpdatedAt:          formatTime(p.UpdatedAt),
		RolloutPolicyID:    toNullString(p.RolloutPolicyID),
	})
	return mapErr(err)
}

// GetMachinePool implements store.Store.
func (s *Store) GetMachinePool(ctx context.Context, id string) (*store.MachinePool, error) {
	row, err := s.reader().GetMachinePool(ctx, id)
	if err != nil {
		return nil, mapErr(err)
	}
	return toMachinePool(row), nil
}

// GetMachinePoolByName implements store.Store.
func (s *Store) GetMachinePoolByName(ctx context.Context, name string) (*store.MachinePool, error) {
	row, err := s.reader().GetMachinePoolByName(ctx, name)
	if err != nil {
		return nil, mapErr(err)
	}
	return toMachinePool(row), nil
}

// ListMachinePools implements store.Store.
func (s *Store) ListMachinePools(ctx context.Context) ([]*store.MachinePool, error) {
	rows, err := s.reader().ListMachinePools(ctx)
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]*store.MachinePool, 0, len(rows))
	for _, r := range rows {
		out = append(out, toMachinePool(r))
	}
	return out, nil
}

// UpdateMachinePool implements store.Store.
func (s *Store) UpdateMachinePool(ctx context.Context, p *store.MachinePool) error {
	p.UpdatedAt = time.Now().UTC()
	rows, err := s.q.UpdateMachinePool(ctx, sqlcgen.UpdateMachinePoolParams{
		Name:               p.Name,
		ClusterID:          toNullString(p.ClusterID),
		Role:               p.Role,
		ProviderType:       p.ProviderType,
		TopologyNodeID:     toNullString(p.TopologyNodeID),
		LabelsJson:         mustJSON(p.Labels, "{}"),
		SchematicID:        p.SchematicID,
		BootstrapTokenHash: p.BootstrapTokenHash,
		UpdatedAt:          formatTime(p.UpdatedAt),
		RolloutPolicyID:    toNullString(p.RolloutPolicyID),
		ID:                 p.ID,
	})
	return mapRowsErr(rows, err)
}

// DeleteMachinePool implements store.Store.
func (s *Store) DeleteMachinePool(ctx context.Context, id string) error {
	rows, err := s.q.DeleteMachinePool(ctx, id)
	return mapRowsErr(rows, err)
}

// --- Machines ---

// CreateMachine implements store.Store.
func (s *Store) CreateMachine(ctx context.Context, m *store.Machine) error {
	if m.ID == "" {
		m.ID = uuid.NewString()
	}
	now := nowIfZero(m.CreatedAt)
	m.CreatedAt = now
	m.UpdatedAt = now
	if m.ProviderType == "" {
		m.ProviderType = "generic"
	}
	if m.ManagedBy == "" {
		m.ManagedBy = "sigils"
	}
	if m.ProvisioningState == "" {
		m.ProvisioningState = "discovered"
	}
	if m.SyncStatus == "" {
		m.SyncStatus = "pending_bootstrap"
	}
	return s.WithTx(ctx, func(tx store.Store) error {
		st := tx.(*Store)
		if err := st.q.InsertMachine(ctx, sqlcgen.InsertMachineParams{
			ID:                   m.ID,
			Name:                 m.Name,
			Fqdn:                 m.FQDN,
			ProviderType:         m.ProviderType,
			TopologyNodeID:       toNullString(m.TopologyNodeID),
			PoolID:               toNullString(m.PoolID),
			ClusterID:            toNullString(m.ClusterID),
			Role:                 m.Role,
			ManagementAddress:    m.ManagementAddress,
			FactsJson:            mustJSON(m.Facts, "{}"),
			AutoLabelsJson:       mustJSON(m.AutoLabels, "{}"),
			ManualLabelsJson:     mustJSON(m.ManualLabels, "{}"),
			ManagedBy:            m.ManagedBy,
			OwnerRef:             m.OwnerRef,
			ClusterLocked:        boolToInt(m.ClusterLocked),
			ProvisioningState:    m.ProvisioningState,
			SyncStatus:           m.SyncStatus,
			ApplyingOwner:        m.ApplyingOwner,
			OperationGeneration:  m.OperationGeneration,
			DesiredConfigHash:    m.DesiredConfigHash,
			AppliedConfigHash:    m.AppliedConfigHash,
			ObservedTalosVersion: m.ObservedTalosVersion,
			ObservedK8sVersion:   m.ObservedK8sVersion,
			ObservedSchematicID:  m.ObservedSchematicID,
			LastEnrichedAt:       toNullTime(m.LastEnrichedAt),
			CreatedAt:            formatTime(m.CreatedAt),
			UpdatedAt:            formatTime(m.UpdatedAt),
		}); err != nil {
			return mapErr(err)
		}
		if len(m.Identifiers) > 0 {
			if err := st.SetMachineIdentifiers(ctx, m.ID, m.Identifiers); err != nil {
				return err
			}
		}
		if len(m.SecondaryLinks) > 0 {
			if err := st.SetMachineTopologyLinks(ctx, m.ID, m.SecondaryLinks); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) hydrateMachine(ctx context.Context, row sqlcgen.Machine) (*store.Machine, error) {
	m := toMachine(row)
	ids, err := s.reader().ListMachineIdentifiers(ctx, m.ID)
	if err != nil {
		return nil, mapErr(err)
	}
	for _, id := range ids {
		m.Identifiers = append(m.Identifiers, store.MachineIdentifier{
			MachineID: id.MachineID,
			Kind:      id.Kind,
			Value:     id.Value,
		})
	}
	links, err := s.reader().ListMachineTopologyLinks(ctx, m.ID)
	if err != nil {
		return nil, mapErr(err)
	}
	for _, l := range links {
		m.SecondaryLinks = append(m.SecondaryLinks, store.MachineTopologyLink{
			MachineID:      l.MachineID,
			TopologyNodeID: l.TopologyNodeID,
			Priority:       int(l.Priority),
		})
	}
	return m, nil
}

// GetMachine implements store.Store.
func (s *Store) GetMachine(ctx context.Context, id string) (*store.Machine, error) {
	row, err := s.reader().GetMachine(ctx, id)
	if err != nil {
		return nil, mapErr(err)
	}
	return s.hydrateMachine(ctx, row)
}

// GetMachineByName implements store.Store.
func (s *Store) GetMachineByName(ctx context.Context, name string) (*store.Machine, error) {
	row, err := s.reader().GetMachineByName(ctx, name)
	if err != nil {
		return nil, mapErr(err)
	}
	return s.hydrateMachine(ctx, row)
}

// FindMachineByIdentifier implements store.Store.
func (s *Store) FindMachineByIdentifier(ctx context.Context, kind, value string) (*store.Machine, error) {
	k, v := store.NormalizeIdentifier(kind, value)
	row, err := s.reader().FindMachineByIdentifier(ctx, sqlcgen.FindMachineByIdentifierParams{Kind: k, Value: v})
	if err != nil {
		return nil, mapErr(err)
	}
	return s.hydrateMachine(ctx, row)
}

// ListMachines implements store.Store.
func (s *Store) ListMachines(ctx context.Context, filter store.MachineFilter) ([]*store.Machine, error) {
	rows, err := s.reader().ListMachines(ctx)
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]*store.Machine, 0, len(rows))
	for _, r := range rows {
		m, err := s.hydrateMachine(ctx, r)
		if err != nil {
			return nil, err
		}
		if !matchesMachineFilter(m, filter) {
			continue
		}
		out = append(out, m)
	}
	return out, nil
}

// UpdateMachine implements store.Store.
func (s *Store) UpdateMachine(ctx context.Context, m *store.Machine) error {
	m.UpdatedAt = time.Now().UTC()
	rows, err := s.q.UpdateMachine(ctx, sqlcgen.UpdateMachineParams{
		Name:                 m.Name,
		Fqdn:                 m.FQDN,
		ProviderType:         m.ProviderType,
		TopologyNodeID:       toNullString(m.TopologyNodeID),
		PoolID:               toNullString(m.PoolID),
		ClusterID:            toNullString(m.ClusterID),
		Role:                 m.Role,
		ManagementAddress:    m.ManagementAddress,
		FactsJson:            mustJSON(m.Facts, "{}"),
		AutoLabelsJson:       mustJSON(m.AutoLabels, "{}"),
		ManualLabelsJson:     mustJSON(m.ManualLabels, "{}"),
		ManagedBy:            m.ManagedBy,
		OwnerRef:             m.OwnerRef,
		ClusterLocked:        boolToInt(m.ClusterLocked),
		ProvisioningState:    m.ProvisioningState,
		SyncStatus:           m.SyncStatus,
		ApplyingOwner:        m.ApplyingOwner,
		OperationGeneration:  m.OperationGeneration,
		DesiredConfigHash:    m.DesiredConfigHash,
		AppliedConfigHash:    m.AppliedConfigHash,
		ObservedTalosVersion: m.ObservedTalosVersion,
		ObservedK8sVersion:   m.ObservedK8sVersion,
		ObservedSchematicID:  m.ObservedSchematicID,
		LastEnrichedAt:       toNullTime(m.LastEnrichedAt),
		UpdatedAt:            formatTime(m.UpdatedAt),
		ID:                   m.ID,
	})
	return mapRowsErr(rows, err)
}

// DeleteMachine implements store.Store.
func (s *Store) DeleteMachine(ctx context.Context, id string) error {
	rows, err := s.q.DeleteMachine(ctx, id)
	return mapRowsErr(rows, err)
}

// SetMachineIdentifiers implements store.Store.
func (s *Store) SetMachineIdentifiers(ctx context.Context, machineID string, ids []store.MachineIdentifier) error {
	return s.WithTx(ctx, func(tx store.Store) error {
		st := tx.(*Store)
		if err := st.q.DeleteMachineIdentifiers(ctx, machineID); err != nil {
			return mapErr(err)
		}
		seen := make(map[string]struct{}, len(ids))
		for _, id := range ids {
			k, v := store.NormalizeIdentifier(id.Kind, id.Value)
			if k == "" || v == "" {
				continue
			}
			key := k + "\x00" + v
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			if err := st.q.InsertMachineIdentifier(ctx, sqlcgen.InsertMachineIdentifierParams{
				MachineID: machineID,
				Kind:      k,
				Value:     v,
			}); err != nil {
				return mapErr(err)
			}
		}
		return nil
	})
}

// AddMachineIdentifiers implements store.Store.
func (s *Store) AddMachineIdentifiers(ctx context.Context, machineID string, ids []store.MachineIdentifier) error {
	return s.WithTx(ctx, func(tx store.Store) error {
		st := tx.(*Store)
		existing, err := st.q.ListMachineIdentifiers(ctx, machineID)
		if err != nil {
			return mapErr(err)
		}
		have := make(map[string]struct{}, len(existing))
		for _, e := range existing {
			have[e.Kind+"\x00"+e.Value] = struct{}{}
		}
		for _, id := range ids {
			k, v := store.NormalizeIdentifier(id.Kind, id.Value)
			if k == "" || v == "" {
				continue
			}
			if _, ok := have[k+"\x00"+v]; ok {
				continue
			}
			have[k+"\x00"+v] = struct{}{}
			if err := st.q.InsertMachineIdentifier(ctx, sqlcgen.InsertMachineIdentifierParams{
				MachineID: machineID,
				Kind:      k,
				Value:     v,
			}); err != nil {
				return mapErr(err)
			}
		}
		return nil
	})
}

// SetMachineTopologyLinks implements store.Store.
func (s *Store) SetMachineTopologyLinks(ctx context.Context, machineID string, links []store.MachineTopologyLink) error {
	return s.WithTx(ctx, func(tx store.Store) error {
		st := tx.(*Store)
		if err := st.q.DeleteMachineTopologyLinks(ctx, machineID); err != nil {
			return mapErr(err)
		}
		for _, l := range links {
			prio := l.Priority
			if prio == 0 {
				prio = 100
			}
			if err := st.q.InsertMachineTopologyLink(ctx, sqlcgen.InsertMachineTopologyLinkParams{
				MachineID:      machineID,
				TopologyNodeID: l.TopologyNodeID,
				Priority:       int64(prio),
			}); err != nil {
				return mapErr(err)
			}
		}
		return nil
	})
}

// --- Label Rules ---

// CreateLabelRule implements store.Store.
func (s *Store) CreateLabelRule(ctx context.Context, r *store.LabelRule) error {
	if r.ID == "" {
		r.ID = uuid.NewString()
	}
	now := nowIfZero(r.CreatedAt)
	r.CreatedAt = now
	r.UpdatedAt = now
	return mapErr(s.q.InsertLabelRule(ctx, sqlcgen.InsertLabelRuleParams{
		ID:          r.ID,
		Name:        r.Name,
		Description: r.Description,
		Expression:  r.Expression,
		Priority:    int64(r.Priority),
		Enabled:     boolToInt(r.Enabled),
		CreatedAt:   formatTime(r.CreatedAt),
		UpdatedAt:   formatTime(r.UpdatedAt),
	}))
}

// GetLabelRule implements store.Store.
func (s *Store) GetLabelRule(ctx context.Context, id string) (*store.LabelRule, error) {
	row, err := s.reader().GetLabelRule(ctx, id)
	if err != nil {
		return nil, mapErr(err)
	}
	return toLabelRule(row), nil
}

// ListLabelRules implements store.Store.
func (s *Store) ListLabelRules(ctx context.Context) ([]*store.LabelRule, error) {
	rows, err := s.reader().ListLabelRules(ctx)
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]*store.LabelRule, 0, len(rows))
	for _, r := range rows {
		out = append(out, toLabelRule(r))
	}
	return out, nil
}

// UpdateLabelRule implements store.Store.
func (s *Store) UpdateLabelRule(ctx context.Context, r *store.LabelRule) error {
	r.UpdatedAt = time.Now().UTC()
	rows, err := s.q.UpdateLabelRule(ctx, sqlcgen.UpdateLabelRuleParams{
		Name:        r.Name,
		Description: r.Description,
		Expression:  r.Expression,
		Priority:    int64(r.Priority),
		Enabled:     boolToInt(r.Enabled),
		UpdatedAt:   formatTime(r.UpdatedAt),
		ID:          r.ID,
	})
	return mapRowsErr(rows, err)
}

// DeleteLabelRule implements store.Store.
func (s *Store) DeleteLabelRule(ctx context.Context, id string) error {
	rows, err := s.q.DeleteLabelRule(ctx, id)
	return mapRowsErr(rows, err)
}

// --- Patches & Bindings ---

// CreatePatch implements store.Store.
func (s *Store) CreatePatch(ctx context.Context, p *store.Patch) error {
	if p.ID == "" {
		p.ID = uuid.NewString()
	}
	now := nowIfZero(p.CreatedAt)
	p.CreatedAt = now
	p.UpdatedAt = now
	if p.Format == "" {
		p.Format = "strategic"
	}
	if p.RenderMode == "" {
		p.RenderMode = "static"
	}
	if p.Stage == "" {
		p.Stage = "all"
	}
	return mapErr(s.q.InsertPatch(ctx, sqlcgen.InsertPatchParams{
		ID:          p.ID,
		Name:        p.Name,
		Description: p.Description,
		Format:      p.Format,
		RenderMode:  p.RenderMode,
		Stage:       p.Stage,
		Content:     p.Content,
		CreatedAt:   formatTime(p.CreatedAt),
		UpdatedAt:   formatTime(p.UpdatedAt),
	}))
}

// GetPatch implements store.Store.
func (s *Store) GetPatch(ctx context.Context, id string) (*store.Patch, error) {
	row, err := s.reader().GetPatch(ctx, id)
	if err != nil {
		return nil, mapErr(err)
	}
	return toPatch(row), nil
}

// GetPatchByName implements store.Store.
func (s *Store) GetPatchByName(ctx context.Context, name string) (*store.Patch, error) {
	row, err := s.reader().GetPatchByName(ctx, name)
	if err != nil {
		return nil, mapErr(err)
	}
	return toPatch(row), nil
}

// ListPatches implements store.Store.
func (s *Store) ListPatches(ctx context.Context) ([]*store.Patch, error) {
	rows, err := s.reader().ListPatches(ctx)
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]*store.Patch, 0, len(rows))
	for _, r := range rows {
		out = append(out, toPatch(r))
	}
	return out, nil
}

// UpdatePatch implements store.Store.
func (s *Store) UpdatePatch(ctx context.Context, p *store.Patch) error {
	p.UpdatedAt = time.Now().UTC()
	rows, err := s.q.UpdatePatch(ctx, sqlcgen.UpdatePatchParams{
		Name:        p.Name,
		Description: p.Description,
		Format:      p.Format,
		RenderMode:  p.RenderMode,
		Stage:       p.Stage,
		Content:     p.Content,
		UpdatedAt:   formatTime(p.UpdatedAt),
		ID:          p.ID,
	})
	return mapRowsErr(rows, err)
}

// DeletePatch implements store.Store.
func (s *Store) DeletePatch(ctx context.Context, id string) error {
	rows, err := s.q.DeletePatch(ctx, id)
	return mapRowsErr(rows, err)
}

// CreatePatchBinding implements store.Store.
func (s *Store) CreatePatchBinding(ctx context.Context, b *store.PatchBinding) error {
	if b.ID == "" {
		b.ID = uuid.NewString()
	}
	now := nowIfZero(b.CreatedAt)
	b.CreatedAt = now
	b.UpdatedAt = now
	if b.TargetRole == "" {
		b.TargetRole = "all"
	}
	return mapErr(s.q.InsertPatchBinding(ctx, sqlcgen.InsertPatchBindingParams{
		ID:                 b.ID,
		PatchID:            b.PatchID,
		ScopeKind:          b.ScopeKind,
		ClusterID:          toNullString(b.ClusterID),
		TopologyNodeID:     toNullString(b.TopologyNodeID),
		IncludeDescendants: boolToInt(b.IncludeDescendants),
		SelectorJson:       mustJSON(b.Selector, "{}"),
		PoolID:             toNullString(b.PoolID),
		MachineID:          toNullString(b.MachineID),
		TargetRole:         b.TargetRole,
		Priority:           int64(b.Priority),
		CreatedAt:          formatTime(b.CreatedAt),
		UpdatedAt:          formatTime(b.UpdatedAt),
	}))
}

// GetPatchBinding implements store.Store.
func (s *Store) GetPatchBinding(ctx context.Context, id string) (*store.PatchBinding, error) {
	row, err := s.reader().GetPatchBinding(ctx, id)
	if err != nil {
		return nil, mapErr(err)
	}
	return toPatchBinding(row), nil
}

// ListPatchBindings implements store.Store.
func (s *Store) ListPatchBindings(ctx context.Context) ([]*store.PatchBinding, error) {
	rows, err := s.reader().ListPatchBindings(ctx)
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]*store.PatchBinding, 0, len(rows))
	for _, r := range rows {
		out = append(out, toPatchBinding(r))
	}
	return out, nil
}

// UpdatePatchBinding implements store.Store.
func (s *Store) UpdatePatchBinding(ctx context.Context, b *store.PatchBinding) error {
	b.UpdatedAt = time.Now().UTC()
	rows, err := s.q.UpdatePatchBinding(ctx, sqlcgen.UpdatePatchBindingParams{
		PatchID:            b.PatchID,
		ScopeKind:          b.ScopeKind,
		ClusterID:          toNullString(b.ClusterID),
		TopologyNodeID:     toNullString(b.TopologyNodeID),
		IncludeDescendants: boolToInt(b.IncludeDescendants),
		SelectorJson:       mustJSON(b.Selector, "{}"),
		PoolID:             toNullString(b.PoolID),
		MachineID:          toNullString(b.MachineID),
		TargetRole:         b.TargetRole,
		Priority:           int64(b.Priority),
		UpdatedAt:          formatTime(b.UpdatedAt),
		ID:                 b.ID,
	})
	return mapRowsErr(rows, err)
}

// DeletePatchBinding implements store.Store.
func (s *Store) DeletePatchBinding(ctx context.Context, id string) error {
	rows, err := s.q.DeletePatchBinding(ctx, id)
	return mapRowsErr(rows, err)
}

// --- Schematic Rules ---

// CreateSchematicRule implements store.Store.
func (s *Store) CreateSchematicRule(ctx context.Context, r *store.SchematicRule) error {
	if r.ID == "" {
		r.ID = uuid.NewString()
	}
	now := nowIfZero(r.CreatedAt)
	r.CreatedAt = now
	r.UpdatedAt = now
	return mapErr(s.q.InsertSchematicRule(ctx, sqlcgen.InsertSchematicRuleParams{
		ID:             r.ID,
		Name:           r.Name,
		Description:    r.Description,
		ScopeKind:      r.ScopeKind,
		ClusterID:      toNullString(r.ClusterID),
		TopologyNodeID: toNullString(r.TopologyNodeID),
		SelectorJson:   mustJSON(r.Selector, "{}"),
		PoolID:         toNullString(r.PoolID),
		MachineID:      toNullString(r.MachineID),
		SchematicID:    r.SchematicID,
		Priority:       int64(r.Priority),
		CreatedAt:      formatTime(r.CreatedAt),
		UpdatedAt:      formatTime(r.UpdatedAt),
		ExtensionsJson: mustJSON(r.Extensions, "[]"),
		Overlay:        r.Overlay,
	}))
}

// GetSchematicRule implements store.Store.
func (s *Store) GetSchematicRule(ctx context.Context, id string) (*store.SchematicRule, error) {
	row, err := s.reader().GetSchematicRule(ctx, id)
	if err != nil {
		return nil, mapErr(err)
	}
	return toSchematicRule(row), nil
}

// ListSchematicRules implements store.Store.
func (s *Store) ListSchematicRules(ctx context.Context) ([]*store.SchematicRule, error) {
	rows, err := s.reader().ListSchematicRules(ctx)
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]*store.SchematicRule, 0, len(rows))
	for _, r := range rows {
		out = append(out, toSchematicRule(r))
	}
	return out, nil
}

// UpdateSchematicRule implements store.Store.
func (s *Store) UpdateSchematicRule(ctx context.Context, r *store.SchematicRule) error {
	r.UpdatedAt = time.Now().UTC()
	rows, err := s.q.UpdateSchematicRule(ctx, sqlcgen.UpdateSchematicRuleParams{
		Name:           r.Name,
		Description:    r.Description,
		ScopeKind:      r.ScopeKind,
		ClusterID:      toNullString(r.ClusterID),
		TopologyNodeID: toNullString(r.TopologyNodeID),
		SelectorJson:   mustJSON(r.Selector, "{}"),
		PoolID:         toNullString(r.PoolID),
		MachineID:      toNullString(r.MachineID),
		SchematicID:    r.SchematicID,
		Priority:       int64(r.Priority),
		UpdatedAt:      formatTime(r.UpdatedAt),
		ExtensionsJson: mustJSON(r.Extensions, "[]"),
		Overlay:        r.Overlay,
		ID:             r.ID,
	})
	return mapRowsErr(rows, err)
}

// DeleteSchematicRule implements store.Store.
func (s *Store) DeleteSchematicRule(ctx context.Context, id string) error {
	rows, err := s.q.DeleteSchematicRule(ctx, id)
	return mapRowsErr(rows, err)
}

// --- Operations ---

// CreateOperation implements store.Store.
func (s *Store) CreateOperation(ctx context.Context, op *store.Operation) error {
	if op.ID == "" {
		op.ID = uuid.NewString()
	}
	now := nowIfZero(op.CreatedAt)
	op.CreatedAt = now
	op.UpdatedAt = now
	if op.Status == "" {
		op.Status = "PENDING"
	}
	if op.ApplyMode == "" {
		op.ApplyMode = "AUTO"
	}
	return mapErr(s.q.InsertOperation(ctx, sqlcgen.InsertOperationParams{
		ID:                  op.ID,
		Kind:                op.Kind,
		ClusterID:           op.ClusterID,
		MachineIdsJson:      mustJSON(op.MachineIDs, "[]"),
		DesiredConfigHash:   op.DesiredConfigHash,
		ApplyMode:           op.ApplyMode,
		Status:              op.Status,
		ExternalExecutionID: op.ExternalExecutionID,
		ExternalRunID:       op.ExternalRunID,
		TargetVersion:       op.TargetVersion,
		FailureDomainKind:   op.FailureDomainKind,
		PayloadJson:         mustJSON(op.Payload, "{}"),
		ProgressJson:        mustJSON(op.Progress, "{}"),
		ErrorMessage:        op.ErrorMessage,
		CreatedBy:           op.CreatedBy,
		CreatedAt:           formatTime(op.CreatedAt),
		UpdatedAt:           formatTime(op.UpdatedAt),
	}))
}

// GetOperation implements store.Store.
func (s *Store) GetOperation(ctx context.Context, id string) (*store.Operation, error) {
	row, err := s.reader().GetOperation(ctx, id)
	if err != nil {
		return nil, mapErr(err)
	}
	return toOperation(row), nil
}

// GetOperationForUpdate implements store.Store. Inside SQLite WithTx, writes are serialized
// on the single-connection write pool; reading through s.q ensures the read participates in
// the active write transaction.
func (s *Store) GetOperationForUpdate(ctx context.Context, id string) (*store.Operation, error) {
	row, err := s.q.GetOperation(ctx, id)
	if err != nil {
		return nil, mapErr(err)
	}
	return toOperation(row), nil
}

// ListOperations implements store.Store.
func (s *Store) ListOperations(ctx context.Context, clusterID string) ([]*store.Operation, error) {
	var rows []sqlcgen.Operation
	var err error
	if clusterID != "" {
		rows, err = s.reader().ListOperationsByCluster(ctx, clusterID)
	} else {
		rows, err = s.reader().ListOperations(ctx)
	}
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]*store.Operation, 0, len(rows))
	for _, r := range rows {
		out = append(out, toOperation(r))
	}
	return out, nil
}

// UpdateOperation implements store.Store. Non-empty external_execution_id / external_run_id
// values already attached by dispatch are preserved if the caller passes empty strings.
func (s *Store) UpdateOperation(ctx context.Context, op *store.Operation) error {
	const query = `
UPDATE operations
SET status = ?,
    external_execution_id = CASE WHEN ? = '' THEN external_execution_id ELSE ? END,
    external_run_id = CASE WHEN ? = '' THEN external_run_id ELSE ? END,
    progress_json = ?,
    error_message = ?,
    updated_at = ?
WHERE id = ?`
	op.UpdatedAt = time.Now().UTC()
	var res sql.Result
	var err error
	args := []any{
		op.Status,
		op.ExternalExecutionID, op.ExternalExecutionID,
		op.ExternalRunID, op.ExternalRunID,
		mustJSON(op.Progress, "{}"),
		op.ErrorMessage,
		formatTime(op.UpdatedAt),
		op.ID,
	}
	if s.tx != nil {
		res, err = s.tx.ExecContext(ctx, query, args...)
	} else {
		res, err = s.writeDB.ExecContext(ctx, query, args...)
	}
	if err != nil {
		return mapErr(err)
	}
	rows, err := res.RowsAffected()
	return mapRowsErr(rows, err)
}

// AttachOperationExecution implements store.Store.
func (s *Store) AttachOperationExecution(ctx context.Context, id, externalExecutionID, externalRunID string) (*store.Operation, error) {
	const query = `
UPDATE operations
SET external_execution_id = ?,
    external_run_id = ?,
    status = CASE WHEN status = 'PENDING' THEN 'RUNNING' ELSE status END,
    updated_at = ?
WHERE id = ?`
	now := formatTime(time.Now().UTC())
	var res sql.Result
	var err error
	if s.tx != nil {
		res, err = s.tx.ExecContext(ctx, query, externalExecutionID, externalRunID, now, id)
	} else {
		res, err = s.writeDB.ExecContext(ctx, query, externalExecutionID, externalRunID, now, id)
	}
	if err != nil {
		return nil, mapErr(err)
	}
	rows, err := res.RowsAffected()
	if err := mapRowsErr(rows, err); err != nil {
		return nil, err
	}
	row, err := s.q.GetOperation(ctx, id)
	if err != nil {
		return nil, mapErr(err)
	}
	return toOperation(row), nil
}

// --- Service Tokens, Cluster Access Policies & Audit Events ---

// CreateServiceToken implements store.Store.
func (s *Store) CreateServiceToken(ctx context.Context, tok *store.ServiceToken) error {
	if tok.ID == "" {
		tok.ID = uuid.NewString()
	}
	tok.CreatedAt = nowIfZero(tok.CreatedAt)
	return mapErr(s.q.InsertServiceToken(ctx, sqlcgen.InsertServiceTokenParams{
		ID:         tok.ID,
		Name:       tok.Name,
		Prefix:     tok.Prefix,
		TokenHash:  tok.TokenHash,
		Subject:    tok.Subject,
		GroupsJson: mustJSON(tok.Groups, "[]"),
		RolesJson:  mustJSON(tok.Roles, "[]"),
		ExpiresAt:  toNullTime(tok.ExpiresAt),
		RevokedAt:  toNullTime(tok.RevokedAt),
		CreatedBy:  tok.CreatedBy,
		CreatedAt:  formatTime(tok.CreatedAt),
	}))
}

// GetServiceToken implements store.Store.
func (s *Store) GetServiceToken(ctx context.Context, id string) (*store.ServiceToken, error) {
	row, err := s.reader().GetServiceToken(ctx, id)
	if err != nil {
		return nil, mapErr(err)
	}
	return toServiceToken(row), nil
}

// ListServiceTokensByPrefix implements store.Store.
func (s *Store) ListServiceTokensByPrefix(ctx context.Context, prefix string) ([]*store.ServiceToken, error) {
	rows, err := s.reader().ListServiceTokensByPrefix(ctx, prefix)
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]*store.ServiceToken, 0, len(rows))
	for _, r := range rows {
		out = append(out, toServiceToken(r))
	}
	return out, nil
}

// ListServiceTokens implements store.Store.
func (s *Store) ListServiceTokens(ctx context.Context) ([]*store.ServiceToken, error) {
	rows, err := s.reader().ListServiceTokens(ctx)
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]*store.ServiceToken, 0, len(rows))
	for _, r := range rows {
		out = append(out, toServiceToken(r))
	}
	return out, nil
}

// RevokeServiceToken implements store.Store.
func (s *Store) RevokeServiceToken(ctx context.Context, id string) error {
	rows, err := s.q.RevokeServiceToken(ctx, sqlcgen.RevokeServiceTokenParams{
		RevokedAt: sql.NullString{String: formatTime(time.Now().UTC()), Valid: true},
		ID:        id,
	})
	return mapRowsErr(rows, err)
}

// UpsertClusterAccessPolicy implements store.Store.
func (s *Store) UpsertClusterAccessPolicy(ctx context.Context, pol *store.ClusterAccessPolicy) error {
	if pol.ID == "" {
		pol.ID = uuid.NewString()
	}
	now := nowIfZero(pol.CreatedAt)
	pol.CreatedAt = now
	pol.UpdatedAt = time.Now().UTC()
	if pol.ClusterIDPattern == "" {
		pol.ClusterIDPattern = "*"
	}
	return mapErr(s.q.UpsertClusterAccessPolicy(ctx, sqlcgen.UpsertClusterAccessPolicyParams{
		ID:                    pol.ID,
		Name:                  pol.Name,
		Issuer:                pol.Issuer,
		Subject:               pol.Subject,
		GroupName:             pol.GroupName,
		ClusterIDPattern:      pol.ClusterIDPattern,
		ManagementRolesJson:   mustJSON(pol.ManagementRoles, "[]"),
		AllowedTalosRolesJson: mustJSON(pol.AllowedTalosRoles, "[]"),
		AllowedK8sGroupsJson:  mustJSON(pol.AllowedK8sGroups, "[]"),
		MaxTalosTtlSeconds:    pol.MaxTalosTTLSeconds,
		MaxK8sTtlSeconds:      pol.MaxK8sTTLSeconds,
		CreatedAt:             formatTime(pol.CreatedAt),
		UpdatedAt:             formatTime(pol.UpdatedAt),
	}))
}

// GetClusterAccessPolicy implements store.Store.
func (s *Store) GetClusterAccessPolicy(ctx context.Context, id string) (*store.ClusterAccessPolicy, error) {
	row, err := s.reader().GetClusterAccessPolicy(ctx, id)
	if err != nil {
		return nil, mapErr(err)
	}
	return toClusterAccessPolicy(row), nil
}

// ListClusterAccessPolicies implements store.Store.
func (s *Store) ListClusterAccessPolicies(ctx context.Context) ([]*store.ClusterAccessPolicy, error) {
	rows, err := s.reader().ListClusterAccessPolicies(ctx)
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]*store.ClusterAccessPolicy, 0, len(rows))
	for _, r := range rows {
		out = append(out, toClusterAccessPolicy(r))
	}
	return out, nil
}

// DeleteClusterAccessPolicy implements store.Store.
func (s *Store) DeleteClusterAccessPolicy(ctx context.Context, id string) error {
	rows, err := s.q.DeleteClusterAccessPolicy(ctx, id)
	return mapRowsErr(rows, err)
}

// InsertAuditEvent implements store.Store.
func (s *Store) InsertAuditEvent(ctx context.Context, ev *store.AuditEvent) error {
	if ev.ID == "" {
		ev.ID = uuid.NewString()
	}
	ev.Timestamp = nowIfZero(ev.Timestamp)
	return mapErr(s.q.InsertAuditEvent(ctx, sqlcgen.InsertAuditEventParams{
		ID:           ev.ID,
		Timestamp:    formatTime(ev.Timestamp),
		Issuer:       ev.Issuer,
		Subject:      ev.Subject,
		AuthMethod:   ev.AuthMethod,
		Action:       ev.Action,
		ResourceType: ev.ResourceType,
		ResourceID:   ev.ResourceID,
		Outcome:      ev.Outcome,
		DetailJson:   mustJSON(ev.Detail, "{}"),
		RemoteAddr:   ev.RemoteAddr,
	}))
}

// ListAuditEvents implements store.Store.
func (s *Store) ListAuditEvents(ctx context.Context, filter store.AuditFilter) ([]*store.AuditEvent, error) {
	limit := filter.Limit
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.reader().ListAuditEvents(ctx, sqlcgen.ListAuditEventsParams{
		Action:     filter.Action,
		Subject:    filter.Subject,
		Outcome:    filter.Outcome,
		LimitCount: int64(limit),
	})
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]*store.AuditEvent, 0, len(rows))
	for _, r := range rows {
		out = append(out, toAuditEvent(r))
	}
	return out, nil
}

// --- Mapping helpers ---

func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	}
	msg := err.Error()
	if strings.Contains(msg, "UNIQUE constraint failed") || strings.Contains(msg, "constraint failed: UNIQUE") {
		return fmt.Errorf("%w: %w", store.ErrAlreadyExists, err)
	}
	return err
}

func mapRowsErr(rows int64, err error) error {
	if err != nil {
		return mapErr(err)
	}
	if rows == 0 {
		return store.ErrNotFound
	}
	return nil
}

func nowIfZero(t time.Time) time.Time {
	if t.IsZero() {
		return time.Now().UTC()
	}
	return t.UTC()
}

func formatTime(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func parseTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}

func toNullString(p *string) sql.NullString {
	if p == nil || *p == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: *p, Valid: true}
}

func fromNullString(ns sql.NullString) *string {
	if !ns.Valid || ns.String == "" {
		return nil
	}
	v := ns.String
	return &v
}

func toNullTime(t *time.Time) sql.NullString {
	if t == nil || t.IsZero() {
		return sql.NullString{}
	}
	return sql.NullString{String: formatTime(*t), Valid: true}
}

func fromNullTime(ns sql.NullString) *time.Time {
	if !ns.Valid || ns.String == "" {
		return nil
	}
	t := parseTime(ns.String)
	return &t
}

func boolToInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

func mustJSON(v any, fallback string) string {
	if v == nil {
		return fallback
	}
	b, err := json.Marshal(v)
	if err != nil || string(b) == "null" {
		return fallback
	}
	return string(b)
}

func unmarshalMapStr(s string) map[string]string {
	out := make(map[string]string)
	if s != "" {
		_ = json.Unmarshal([]byte(s), &out)
	}
	return out
}

func unmarshalMapAny(s string) map[string]any {
	out := make(map[string]any)
	if s != "" {
		_ = json.Unmarshal([]byte(s), &out)
	}
	return out
}

func unmarshalSliceStr(s string) []string {
	var out []string
	if s != "" {
		_ = json.Unmarshal([]byte(s), &out)
	}
	if out == nil {
		out = []string{}
	}
	return out
}

func toTopologyNode(r sqlcgen.TopologyNode) *store.TopologyNode {
	return &store.TopologyNode{
		ID:         r.ID,
		Kind:       r.Kind,
		Name:       r.Name,
		ParentID:   fromNullString(r.ParentID),
		Labels:     unmarshalMapStr(r.LabelsJson),
		Metadata:   unmarshalMapAny(r.MetadataJson),
		Source:     r.Source,
		ExternalID: r.ExternalID,
		CreatedAt:  parseTime(r.CreatedAt),
		UpdatedAt:  parseTime(r.UpdatedAt),
	}
}

func toCluster(r sqlcgen.Cluster) *store.Cluster {
	var kcAuth store.KubeconfigAuthConfig
	if r.KubeconfigAuthJson != "" {
		_ = json.Unmarshal([]byte(r.KubeconfigAuthJson), &kcAuth)
	}
	var labelSync store.K8sLabelSyncConfig
	if r.K8sLabelSyncJson != "" {
		_ = json.Unmarshal([]byte(r.K8sLabelSyncJson), &labelSync)
	}
	return &store.Cluster{
		ID:                   r.ID,
		Name:                 r.Name,
		Endpoint:             r.Endpoint,
		TalosVersion:         r.TalosVersion,
		KubernetesVersion:    r.KubernetesVersion,
		InstallerRegistry:    r.InstallerRegistry,
		DefaultSchematicID:   r.DefaultSchematicID,
		GenOptions:           unmarshalMapAny(r.GenOptionsJson),
		KubeconfigAuth:       kcAuth,
		ControlPlaneSelector: unmarshalMapStr(r.ControlplaneSelectorJson),
		WorkerSelector:       unmarshalMapStr(r.WorkerSelectorJson),
		K8sLabelSync:         labelSync,
		AutoHostnameConfig:   r.AutoHostnameConfig != 0,
		ReconcilePolicy:      r.ReconcilePolicy,
		SecretsBundleEnc:     r.SecretsBundleEnc,
		SecretsNonce:         r.SecretsNonce,
		SecretsKeyID:         r.SecretsKeyID,
		Revision:             r.Revision,
		RolloutPolicyID:      fromNullString(r.RolloutPolicyID),
		CreatedAt:            parseTime(r.CreatedAt),
		UpdatedAt:            parseTime(r.UpdatedAt),
	}
}

func toMachinePool(r sqlcgen.MachinePool) *store.MachinePool {
	return &store.MachinePool{
		ID:                 r.ID,
		Name:               r.Name,
		ClusterID:          fromNullString(r.ClusterID),
		Role:               r.Role,
		ProviderType:       r.ProviderType,
		TopologyNodeID:     fromNullString(r.TopologyNodeID),
		Labels:             unmarshalMapStr(r.LabelsJson),
		SchematicID:        r.SchematicID,
		BootstrapTokenHash: r.BootstrapTokenHash,
		RolloutPolicyID:    fromNullString(r.RolloutPolicyID),
		CreatedAt:          parseTime(r.CreatedAt),
		UpdatedAt:          parseTime(r.UpdatedAt),
	}
}

func toMachine(r sqlcgen.Machine) *store.Machine {
	return &store.Machine{
		ID:                   r.ID,
		Name:                 r.Name,
		FQDN:                 r.Fqdn,
		ProviderType:         r.ProviderType,
		TopologyNodeID:       fromNullString(r.TopologyNodeID),
		PoolID:               fromNullString(r.PoolID),
		ClusterID:            fromNullString(r.ClusterID),
		Role:                 r.Role,
		ManagementAddress:    r.ManagementAddress,
		Facts:                unmarshalMapAny(r.FactsJson),
		AutoLabels:           unmarshalMapStr(r.AutoLabelsJson),
		ManualLabels:         unmarshalMapStr(r.ManualLabelsJson),
		ManagedBy:            r.ManagedBy,
		OwnerRef:             r.OwnerRef,
		ClusterLocked:        r.ClusterLocked != 0,
		ProvisioningState:    r.ProvisioningState,
		SyncStatus:           r.SyncStatus,
		ApplyingOwner:        r.ApplyingOwner,
		OperationGeneration:  r.OperationGeneration,
		DesiredConfigHash:    r.DesiredConfigHash,
		AppliedConfigHash:    r.AppliedConfigHash,
		ObservedTalosVersion: r.ObservedTalosVersion,
		ObservedK8sVersion:   r.ObservedK8sVersion,
		ObservedSchematicID:  r.ObservedSchematicID,
		LastEnrichedAt:       fromNullTime(r.LastEnrichedAt),
		CreatedAt:            parseTime(r.CreatedAt),
		UpdatedAt:            parseTime(r.UpdatedAt),
	}
}

func toLabelRule(r sqlcgen.LabelRule) *store.LabelRule {
	return &store.LabelRule{
		ID:          r.ID,
		Name:        r.Name,
		Description: r.Description,
		Expression:  r.Expression,
		Priority:    int(r.Priority),
		Enabled:     r.Enabled != 0,
		CreatedAt:   parseTime(r.CreatedAt),
		UpdatedAt:   parseTime(r.UpdatedAt),
	}
}

func toPatch(r sqlcgen.Patch) *store.Patch {
	return &store.Patch{
		ID:          r.ID,
		Name:        r.Name,
		Description: r.Description,
		Format:      r.Format,
		RenderMode:  r.RenderMode,
		Stage:       r.Stage,
		Content:     r.Content,
		CreatedAt:   parseTime(r.CreatedAt),
		UpdatedAt:   parseTime(r.UpdatedAt),
	}
}

func toPatchBinding(r sqlcgen.PatchBinding) *store.PatchBinding {
	return &store.PatchBinding{
		ID:                 r.ID,
		PatchID:            r.PatchID,
		ScopeKind:          r.ScopeKind,
		ClusterID:          fromNullString(r.ClusterID),
		TopologyNodeID:     fromNullString(r.TopologyNodeID),
		IncludeDescendants: r.IncludeDescendants != 0,
		Selector:           unmarshalMapStr(r.SelectorJson),
		PoolID:             fromNullString(r.PoolID),
		MachineID:          fromNullString(r.MachineID),
		TargetRole:         r.TargetRole,
		Priority:           int(r.Priority),
		CreatedAt:          parseTime(r.CreatedAt),
		UpdatedAt:          parseTime(r.UpdatedAt),
	}
}

func toSchematicRule(r sqlcgen.SchematicRule) *store.SchematicRule {
	return &store.SchematicRule{
		ID:             r.ID,
		Name:           r.Name,
		Description:    r.Description,
		ScopeKind:      r.ScopeKind,
		ClusterID:      fromNullString(r.ClusterID),
		TopologyNodeID: fromNullString(r.TopologyNodeID),
		Selector:       unmarshalMapStr(r.SelectorJson),
		PoolID:         fromNullString(r.PoolID),
		MachineID:      fromNullString(r.MachineID),
		SchematicID:    r.SchematicID,
		Extensions:     nilIfEmpty(unmarshalSliceStr(r.ExtensionsJson)),
		Overlay:        r.Overlay,
		Priority:       int(r.Priority),
		CreatedAt:      parseTime(r.CreatedAt),
		UpdatedAt:      parseTime(r.UpdatedAt),
	}
}

func toOperation(r sqlcgen.Operation) *store.Operation {
	return &store.Operation{
		ID:                  r.ID,
		Kind:                r.Kind,
		ClusterID:           r.ClusterID,
		MachineIDs:          unmarshalSliceStr(r.MachineIdsJson),
		DesiredConfigHash:   r.DesiredConfigHash,
		ApplyMode:           r.ApplyMode,
		Status:              r.Status,
		ExternalExecutionID: r.ExternalExecutionID,
		ExternalRunID:       r.ExternalRunID,
		TargetVersion:       r.TargetVersion,
		FailureDomainKind:   r.FailureDomainKind,
		Payload:             unmarshalMapAny(r.PayloadJson),
		Progress:            unmarshalMapAny(r.ProgressJson),
		ErrorMessage:        r.ErrorMessage,
		CreatedBy:           r.CreatedBy,
		CreatedAt:           parseTime(r.CreatedAt),
		UpdatedAt:           parseTime(r.UpdatedAt),
	}
}

func toServiceToken(r sqlcgen.ServiceToken) *store.ServiceToken {
	return &store.ServiceToken{
		ID:        r.ID,
		Name:      r.Name,
		Prefix:    r.Prefix,
		TokenHash: r.TokenHash,
		Subject:   r.Subject,
		Groups:    unmarshalSliceStr(r.GroupsJson),
		Roles:     unmarshalSliceStr(r.RolesJson),
		ExpiresAt: fromNullTime(r.ExpiresAt),
		RevokedAt: fromNullTime(r.RevokedAt),
		CreatedBy: r.CreatedBy,
		CreatedAt: parseTime(r.CreatedAt),
	}
}

func toClusterAccessPolicy(r sqlcgen.ClusterAccessPolicy) *store.ClusterAccessPolicy {
	return &store.ClusterAccessPolicy{
		ID:                 r.ID,
		Name:               r.Name,
		Issuer:             r.Issuer,
		Subject:            r.Subject,
		GroupName:          r.GroupName,
		ClusterIDPattern:   r.ClusterIDPattern,
		ManagementRoles:    unmarshalSliceStr(r.ManagementRolesJson),
		AllowedTalosRoles:  unmarshalSliceStr(r.AllowedTalosRolesJson),
		AllowedK8sGroups:   unmarshalSliceStr(r.AllowedK8sGroupsJson),
		MaxTalosTTLSeconds: r.MaxTalosTtlSeconds,
		MaxK8sTTLSeconds:   r.MaxK8sTtlSeconds,
		CreatedAt:          parseTime(r.CreatedAt),
		UpdatedAt:          parseTime(r.UpdatedAt),
	}
}

func toAuditEvent(r sqlcgen.AuditEvent) *store.AuditEvent {
	return &store.AuditEvent{
		ID:           r.ID,
		Timestamp:    parseTime(r.Timestamp),
		Issuer:       r.Issuer,
		Subject:      r.Subject,
		AuthMethod:   r.AuthMethod,
		Action:       r.Action,
		ResourceType: r.ResourceType,
		ResourceID:   r.ResourceID,
		Outcome:      r.Outcome,
		Detail:       unmarshalMapAny(r.DetailJson),
		RemoteAddr:   r.RemoteAddr,
	}
}

func matchesMachineFilter(m *store.Machine, f store.MachineFilter) bool {
	if f.ClusterID != "" && (m.ClusterID == nil || *m.ClusterID != f.ClusterID) {
		return false
	}
	if f.TopologyNodeID != "" && (m.TopologyNodeID == nil || *m.TopologyNodeID != f.TopologyNodeID) {
		return false
	}
	if f.PoolID != "" && (m.PoolID == nil || *m.PoolID != f.PoolID) {
		return false
	}
	if f.ProviderType != "" && m.ProviderType != f.ProviderType {
		return false
	}
	if f.ProvisioningState != "" && m.ProvisioningState != f.ProvisioningState {
		return false
	}
	if f.SyncStatus != "" && m.SyncStatus != f.SyncStatus {
		return false
	}
	if f.Search != "" {
		q := strings.ToLower(f.Search)
		if !strings.Contains(strings.ToLower(m.Name), q) && !strings.Contains(strings.ToLower(m.FQDN), q) {
			return false
		}
	}
	return true
}
