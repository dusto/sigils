package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/repository/postgres/sqlcgen"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/migrations"
)

// Store implements store.Store backed by pgx/v5 + pgxpool over TLS 1.3 PQC (S-0001 R1, R2; S-0002 R1).
type Store struct {
	pool *pgxpool.Pool
	tx   pgx.Tx
	q    *sqlcgen.Queries
}

// OpenOptions configures PostgreSQL connection and TLS settings.
type OpenOptions struct {
	DSN                    string
	TLS                    *sigilscrypto.TLSOptions
	PQCOnly                bool
	AllowInsecurePlaintext bool  // explicit opt-in for local dev/mesh plaintext TCP; ignored when PQCOnly or TLS is set
	MaxConns               int32 // optional pgxpool max connections cap (0 uses pgxpool default)
}

// Open connects to PostgreSQL via pgxpool (enforcing TLS 1.3 + hybrid PQC when TLS is active) and applies migrations.
func Open(ctx context.Context, opts OpenOptions) (*Store, error) {
	if opts.DSN == "" {
		return nil, fmt.Errorf("%w: postgres DSN is required", store.ErrInvalidArgument)
	}
	cfg, err := pgxpool.ParseConfig(opts.DSN)
	if err != nil {
		return nil, fmt.Errorf("parse postgres DSN: %w", err)
	}
	if opts.MaxConns > 0 {
		cfg.MaxConns = opts.MaxConns
	}
	if err := hardenPoolConfig(cfg, opts); err != nil {
		return nil, err
	}

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect postgres pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	if err := applyMigrations(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	return &Store{
		pool: pool,
		q:    sqlcgen.New(pool),
	}, nil
}

// Pool returns the underlying pgxpool.Pool.
func (s *Store) Pool() *pgxpool.Pool {
	return s.pool
}

func isUnixSocketHost(host string) bool {
	return strings.HasPrefix(host, "/")
}

// hardenPoolConfig enforces TLS 1.3 + hybrid/PQC curve policy across every pgx TCP connection
// candidate (primary and fallbacks) and refuses plaintext TCP unless AllowInsecurePlaintext is
// explicitly set without PQCOnly or TLS options (S-0002 R1).
func hardenPoolConfig(cfg *pgxpool.Config, opts OpenOptions) error {
	pqcOnly := opts.PQCOnly || (opts.TLS != nil && opts.TLS.PQCOnly)
	allowPlaintextTCP := opts.AllowInsecurePlaintext && !pqcOnly && opts.TLS == nil

	hardenCandidate := func(host string, current **pgconn.FallbackConfig, primary bool) (keep bool, err error) {
		if isUnixSocketHost(host) {
			return true, nil
		}
		var existing *sigilscrypto.TLSOptions
		if opts.TLS != nil {
			cp := *opts.TLS
			if pqcOnly {
				cp.PQCOnly = true
			}
			existing = &cp
		}

		if primary {
			if cfg.ConnConfig.TLSConfig == nil {
				if !allowPlaintextTCP {
					return false, fmt.Errorf("%w: postgres TLS is required for TCP connection to %s (refusing plaintext without explicit opt-in)", store.ErrInvalidArgument, host)
				}
				return true, nil
			}
			if existing != nil {
				if existing.ServerName == "" {
					existing.ServerName = cfg.ConnConfig.TLSConfig.ServerName
				}
				tlsCfg, err := sigilscrypto.NewClientTLSConfig(*existing)
				if err != nil {
					return false, fmt.Errorf("configure postgres TLS: %w", err)
				}
				cfg.ConnConfig.TLSConfig = tlsCfg
				return true, nil
			}
			pqcCfg, err := sigilscrypto.NewClientTLSConfig(sigilscrypto.TLSOptions{
				ServerName: cfg.ConnConfig.TLSConfig.ServerName,
				PQCOnly:    pqcOnly,
			})
			if err != nil {
				return false, fmt.Errorf("configure postgres TLS: %w", err)
			}
			cfg.ConnConfig.TLSConfig.MinVersion = pqcCfg.MinVersion
			cfg.ConnConfig.TLSConfig.CurvePreferences = pqcCfg.CurvePreferences
			return true, nil
		}

		fb := *current
		if fb.TLSConfig == nil {
			// Always drop plaintext TCP fallbacks (e.g. pgx default sslmode=prefer fallback)
			// unless explicit plaintext opt-in is active without TLS.
			if !allowPlaintextTCP || cfg.ConnConfig.TLSConfig != nil {
				return false, nil
			}
			return true, nil
		}
		if existing != nil {
			if existing.ServerName == "" {
				existing.ServerName = fb.TLSConfig.ServerName
			}
			tlsCfg, err := sigilscrypto.NewClientTLSConfig(*existing)
			if err != nil {
				return false, fmt.Errorf("configure postgres fallback TLS: %w", err)
			}
			fb.TLSConfig = tlsCfg
			return true, nil
		}
		pqcCfg, err := sigilscrypto.NewClientTLSConfig(sigilscrypto.TLSOptions{
			ServerName: fb.TLSConfig.ServerName,
			PQCOnly:    pqcOnly,
		})
		if err != nil {
			return false, fmt.Errorf("configure postgres fallback TLS: %w", err)
		}
		fb.TLSConfig.MinVersion = pqcCfg.MinVersion
		fb.TLSConfig.CurvePreferences = pqcCfg.CurvePreferences
		return true, nil
	}

	if _, err := hardenCandidate(cfg.ConnConfig.Host, nil, true); err != nil {
		return err
	}

	filtered := make([]*pgconn.FallbackConfig, 0, len(cfg.ConnConfig.Fallbacks))
	for _, fb := range cfg.ConnConfig.Fallbacks {
		fbCopy := fb
		keep, err := hardenCandidate(fbCopy.Host, &fbCopy, false)
		if err != nil {
			return err
		}
		if keep {
			filtered = append(filtered, fbCopy)
		}
	}
	cfg.ConnConfig.Fallbacks = filtered
	return nil
}

// postgresMigrationAdvisoryLockID is a fixed session advisory lock key ("SIGILSMG")
// used to serialize startup migrations across concurrent multi-replica pods (S-0013 R4).
const postgresMigrationAdvisoryLockID int64 = 0x534947494c534d47

func applyMigrations(ctx context.Context, pool *pgxpool.Pool) error {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("acquire postgres connection for migrations: %w", err)
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, postgresMigrationAdvisoryLockID); err != nil {
		return fmt.Errorf("acquire postgres migration advisory lock: %w", err)
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = conn.Exec(unlockCtx, `SELECT pg_advisory_unlock($1)`, postgresMigrationAdvisoryLockID)
	}()

	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL)`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}
	entries, err := fs.ReadDir(migrations.PostgresFS, "postgres")
	if err != nil {
		return fmt.Errorf("read embedded postgres migrations: %w", err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		ver, err := strconv.Atoi(strings.SplitN(entry.Name(), "_", 2)[0])
		if err != nil {
			return fmt.Errorf("parse migration version %s: %w", entry.Name(), err)
		}
		var existing int
		err = conn.QueryRow(ctx, `SELECT version FROM schema_migrations WHERE version = $1`, ver).Scan(&existing)
		if err == nil {
			continue
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("check migration %d: %w", ver, err)
		}
		ddl, err := fs.ReadFile(migrations.PostgresFS, "postgres/"+entry.Name())
		if err != nil {
			return fmt.Errorf("read migration %s: %w", entry.Name(), err)
		}
		tx, err := conn.Begin(ctx)
		if err != nil {
			return fmt.Errorf("begin migration %d tx: %w", ver, err)
		}
		if _, err := tx.Exec(ctx, string(ddl)); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("exec migration %s: %w", entry.Name(), err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES ($1, $2)`, ver, time.Now().UTC()); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("record migration %d: %w", ver, err)
		}
		if err := tx.Commit(ctx); err != nil {
			return fmt.Errorf("commit migration %d: %w", ver, err)
		}
	}
	return nil
}

// Ping implements store.Store.
func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

// Close implements store.Store.
func (s *Store) Close() error {
	if s.tx != nil {
		return nil
	}
	if s.pool != nil {
		s.pool.Close()
	}
	return nil
}

const postgresTxMaxRetries = 5

func postgresTxOptions() pgx.TxOptions {
	// Serializable isolation prevents write-skew across concurrent cluster selector
	// and machine/topology/pool label updates (S-0005 R1, R2).
	return pgx.TxOptions{IsoLevel: pgx.Serializable}
}

func isRetryableTxErr(err error) bool {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		// 40001: serialization_failure, 40P01: deadlock_detected.
		return pgErr.Code == "40001" || pgErr.Code == "40P01"
	}
	return false
}

// WithTx implements store.Store using SERIALIZABLE isolation with bounded retry on
// transient PostgreSQL serialization/deadlock conflicts (SQLSTATE 40001/40P01).
func (s *Store) WithTx(ctx context.Context, fn func(tx store.Store) error) error {
	if s.tx != nil {
		return fn(s)
	}
	var lastErr error
	for attempt := range postgresTxMaxRetries {
		tx, err := s.pool.BeginTx(ctx, postgresTxOptions())
		if err != nil {
			return fmt.Errorf("begin postgres tx: %w", err)
		}
		txStore := &Store{
			pool: s.pool,
			tx:   tx,
			q:    sqlcgen.New(tx),
		}
		if err := fn(txStore); err != nil {
			_ = tx.Rollback(ctx)
			if isRetryableTxErr(err) && attempt+1 < postgresTxMaxRetries {
				lastErr = err
				if waitErr := waitRetryBackoff(ctx, attempt); waitErr != nil {
					return waitErr
				}
				continue
			}
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			if isRetryableTxErr(err) && attempt+1 < postgresTxMaxRetries {
				lastErr = err
				if waitErr := waitRetryBackoff(ctx, attempt); waitErr != nil {
					return waitErr
				}
				continue
			}
			return fmt.Errorf("commit postgres tx: %w", err)
		}
		return nil
	}
	return fmt.Errorf("postgres tx serialization conflict after %d attempts: %w", postgresTxMaxRetries, lastErr)
}

func waitRetryBackoff(ctx context.Context, attempt int) error {
	delay := time.Duration(attempt+1) * 10 * time.Millisecond
	t := time.NewTimer(delay)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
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
	return mapErr(s.q.InsertTopologyNode(ctx, sqlcgen.InsertTopologyNodeParams{
		ID:           n.ID,
		Kind:         n.Kind,
		Name:         n.Name,
		ParentID:     toPGText(n.ParentID),
		LabelsJson:   mustJSONBytes(n.Labels, "{}"),
		MetadataJson: mustJSONBytes(n.Metadata, "{}"),
		Source:       n.Source,
		ExternalID:   n.ExternalID,
		CreatedAt:    toPGTimestamp(n.CreatedAt),
		UpdatedAt:    toPGTimestamp(n.UpdatedAt),
	}))
}

// GetTopologyNode implements store.Store.
func (s *Store) GetTopologyNode(ctx context.Context, id string) (*store.TopologyNode, error) {
	row, err := s.q.GetTopologyNode(ctx, id)
	if err != nil {
		return nil, mapErr(err)
	}
	return toTopologyNode(row), nil
}

// FindTopologyNode implements store.Store.
func (s *Store) FindTopologyNode(ctx context.Context, parentID *string, kind, name string) (*store.TopologyNode, error) {
	if parentID == nil || *parentID == "" {
		row, err := s.q.FindRootTopologyNode(ctx, sqlcgen.FindRootTopologyNodeParams{Kind: kind, Name: name})
		if err != nil {
			return nil, mapErr(err)
		}
		return toTopologyNode(row), nil
	}
	row, err := s.q.FindTopologyNodeByParent(ctx, sqlcgen.FindTopologyNodeByParentParams{
		ParentID: pgtype.Text{String: *parentID, Valid: true},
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
	rows, err := s.q.ListTopologyNodes(ctx)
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
		ParentID:     toPGText(n.ParentID),
		LabelsJson:   mustJSONBytes(n.Labels, "{}"),
		MetadataJson: mustJSONBytes(n.Metadata, "{}"),
		Source:       n.Source,
		ExternalID:   n.ExternalID,
		UpdatedAt:    toPGTimestamp(n.UpdatedAt),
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
	return mapErr(s.q.InsertCluster(ctx, sqlcgen.InsertClusterParams{
		ID:                       c.ID,
		Name:                     c.Name,
		Endpoint:                 c.Endpoint,
		TalosVersion:             c.TalosVersion,
		KubernetesVersion:        c.KubernetesVersion,
		InstallerRegistry:        c.InstallerRegistry,
		DefaultSchematicID:       c.DefaultSchematicID,
		GenOptionsJson:           mustJSONBytes(c.GenOptions, "{}"),
		KubeconfigAuthJson:       mustJSONBytes(c.KubeconfigAuth, "{}"),
		ControlplaneSelectorJson: mustJSONBytes(c.ControlPlaneSelector, "{}"),
		WorkerSelectorJson:       mustJSONBytes(c.WorkerSelector, "{}"),
		K8sLabelSyncJson:         mustJSONBytes(c.K8sLabelSync, "{}"),
		AutoHostnameConfig:       c.AutoHostnameConfig,
		ReconcilePolicy:          c.ReconcilePolicy,
		SecretsBundleEnc:         c.SecretsBundleEnc,
		SecretsNonce:             c.SecretsNonce,
		SecretsKeyID:             c.SecretsKeyID,
		Revision:                 c.Revision,
		CreatedAt:                toPGTimestamp(c.CreatedAt),
		UpdatedAt:                toPGTimestamp(c.UpdatedAt),
	}))
}

// GetCluster implements store.Store.
func (s *Store) GetCluster(ctx context.Context, id string) (*store.Cluster, error) {
	row, err := s.q.GetCluster(ctx, id)
	if err != nil {
		return nil, mapErr(err)
	}
	return toCluster(row), nil
}

// GetClusterByName implements store.Store.
func (s *Store) GetClusterByName(ctx context.Context, name string) (*store.Cluster, error) {
	row, err := s.q.GetClusterByName(ctx, name)
	if err != nil {
		return nil, mapErr(err)
	}
	return toCluster(row), nil
}

// ListClusters implements store.Store.
func (s *Store) ListClusters(ctx context.Context) ([]*store.Cluster, error) {
	rows, err := s.q.ListClusters(ctx)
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
		GenOptionsJson:           mustJSONBytes(c.GenOptions, "{}"),
		KubeconfigAuthJson:       mustJSONBytes(c.KubeconfigAuth, "{}"),
		ControlplaneSelectorJson: mustJSONBytes(c.ControlPlaneSelector, "{}"),
		WorkerSelectorJson:       mustJSONBytes(c.WorkerSelector, "{}"),
		K8sLabelSyncJson:         mustJSONBytes(c.K8sLabelSync, "{}"),
		AutoHostnameConfig:       c.AutoHostnameConfig,
		ReconcilePolicy:          c.ReconcilePolicy,
		SecretsBundleEnc:         c.SecretsBundleEnc,
		SecretsNonce:             c.SecretsNonce,
		SecretsKeyID:             c.SecretsKeyID,
		Revision:                 c.Revision,
		UpdatedAt:                toPGTimestamp(c.UpdatedAt),
		ID:                       c.ID,
	})
	return mapRowsErr(rows, err)
}

// CompareAndSwapClusterTalosVersion implements store.Store.
func (s *Store) CompareAndSwapClusterTalosVersion(ctx context.Context, clusterID, expectedCurrent, newVersion string) (bool, error) {
	return s.casClusterVersion(ctx, "talos_version", clusterID, expectedCurrent, newVersion)
}

// CompareAndSwapClusterKubernetesVersion implements store.Store.
func (s *Store) CompareAndSwapClusterKubernetesVersion(ctx context.Context, clusterID, expectedCurrent, newVersion string) (bool, error) {
	return s.casClusterVersion(ctx, "kubernetes_version", clusterID, expectedCurrent, newVersion)
}

func (s *Store) casClusterVersion(ctx context.Context, col, clusterID, expectedCurrent, newVersion string) (bool, error) {
	var query string
	switch col {
	case "talos_version":
		query = `UPDATE clusters SET talos_version = $1, revision = revision + 1, updated_at = $2 WHERE id = $3 AND talos_version = $4`
	case "kubernetes_version":
		query = `UPDATE clusters SET kubernetes_version = $1, revision = revision + 1, updated_at = $2 WHERE id = $3 AND kubernetes_version = $4`
	default:
		return false, fmt.Errorf("%w: invalid cluster version column %q", store.ErrInvalidArgument, col)
	}
	now := toPGTimestamp(time.Now().UTC())
	var tag pgconn.CommandTag
	var err error
	if s.tx != nil {
		tag, err = s.tx.Exec(ctx, query, newVersion, now, clusterID, expectedCurrent)
	} else {
		tag, err = s.pool.Exec(ctx, query, newVersion, now, clusterID, expectedCurrent)
	}
	if err != nil {
		return false, mapErr(err)
	}
	return tag.RowsAffected() > 0, nil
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
	return mapErr(s.q.InsertMachinePool(ctx, sqlcgen.InsertMachinePoolParams{
		ID:                 p.ID,
		Name:               p.Name,
		ClusterID:          toPGText(p.ClusterID),
		Role:               p.Role,
		ProviderType:       p.ProviderType,
		TopologyNodeID:     toPGText(p.TopologyNodeID),
		LabelsJson:         mustJSONBytes(p.Labels, "{}"),
		SchematicID:        p.SchematicID,
		BootstrapTokenHash: p.BootstrapTokenHash,
		CreatedAt:          toPGTimestamp(p.CreatedAt),
		UpdatedAt:          toPGTimestamp(p.UpdatedAt),
	}))
}

// GetMachinePool implements store.Store.
func (s *Store) GetMachinePool(ctx context.Context, id string) (*store.MachinePool, error) {
	row, err := s.q.GetMachinePool(ctx, id)
	if err != nil {
		return nil, mapErr(err)
	}
	return toMachinePool(row), nil
}

// GetMachinePoolByName implements store.Store.
func (s *Store) GetMachinePoolByName(ctx context.Context, name string) (*store.MachinePool, error) {
	row, err := s.q.GetMachinePoolByName(ctx, name)
	if err != nil {
		return nil, mapErr(err)
	}
	return toMachinePool(row), nil
}

// ListMachinePools implements store.Store.
func (s *Store) ListMachinePools(ctx context.Context) ([]*store.MachinePool, error) {
	rows, err := s.q.ListMachinePools(ctx)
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
		ClusterID:          toPGText(p.ClusterID),
		Role:               p.Role,
		ProviderType:       p.ProviderType,
		TopologyNodeID:     toPGText(p.TopologyNodeID),
		LabelsJson:         mustJSONBytes(p.Labels, "{}"),
		SchematicID:        p.SchematicID,
		BootstrapTokenHash: p.BootstrapTokenHash,
		UpdatedAt:          toPGTimestamp(p.UpdatedAt),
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
			TopologyNodeID:       toPGText(m.TopologyNodeID),
			PoolID:               toPGText(m.PoolID),
			ClusterID:            toPGText(m.ClusterID),
			Role:                 m.Role,
			ManagementAddress:    m.ManagementAddress,
			FactsJson:            mustJSONBytes(m.Facts, "{}"),
			AutoLabelsJson:       mustJSONBytes(m.AutoLabels, "{}"),
			ManualLabelsJson:     mustJSONBytes(m.ManualLabels, "{}"),
			ManagedBy:            m.ManagedBy,
			OwnerRef:             m.OwnerRef,
			ClusterLocked:        m.ClusterLocked,
			ProvisioningState:    m.ProvisioningState,
			SyncStatus:           m.SyncStatus,
			ApplyingOwner:        m.ApplyingOwner,
			OperationGeneration:  m.OperationGeneration,
			DesiredConfigHash:    m.DesiredConfigHash,
			AppliedConfigHash:    m.AppliedConfigHash,
			ObservedTalosVersion: m.ObservedTalosVersion,
			ObservedK8sVersion:   m.ObservedK8sVersion,
			ObservedSchematicID:  m.ObservedSchematicID,
			LastEnrichedAt:       toPGNullTimestamp(m.LastEnrichedAt),
			CreatedAt:            toPGTimestamp(m.CreatedAt),
			UpdatedAt:            toPGTimestamp(m.UpdatedAt),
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
	ids, err := s.q.ListMachineIdentifiers(ctx, m.ID)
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
	links, err := s.q.ListMachineTopologyLinks(ctx, m.ID)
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
	row, err := s.q.GetMachine(ctx, id)
	if err != nil {
		return nil, mapErr(err)
	}
	return s.hydrateMachine(ctx, row)
}

// GetMachineByName implements store.Store.
func (s *Store) GetMachineByName(ctx context.Context, name string) (*store.Machine, error) {
	row, err := s.q.GetMachineByName(ctx, name)
	if err != nil {
		return nil, mapErr(err)
	}
	return s.hydrateMachine(ctx, row)
}

// FindMachineByIdentifier implements store.Store.
func (s *Store) FindMachineByIdentifier(ctx context.Context, kind, value string) (*store.Machine, error) {
	k, v := store.NormalizeIdentifier(kind, value)
	row, err := s.q.FindMachineByIdentifier(ctx, sqlcgen.FindMachineByIdentifierParams{Kind: k, Value: v})
	if err != nil {
		return nil, mapErr(err)
	}
	return s.hydrateMachine(ctx, row)
}

// ListMachines implements store.Store.
func (s *Store) ListMachines(ctx context.Context, filter store.MachineFilter) ([]*store.Machine, error) {
	rows, err := s.q.ListMachines(ctx)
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
		TopologyNodeID:       toPGText(m.TopologyNodeID),
		PoolID:               toPGText(m.PoolID),
		ClusterID:            toPGText(m.ClusterID),
		Role:                 m.Role,
		ManagementAddress:    m.ManagementAddress,
		FactsJson:            mustJSONBytes(m.Facts, "{}"),
		AutoLabelsJson:       mustJSONBytes(m.AutoLabels, "{}"),
		ManualLabelsJson:     mustJSONBytes(m.ManualLabels, "{}"),
		ManagedBy:            m.ManagedBy,
		OwnerRef:             m.OwnerRef,
		ClusterLocked:        m.ClusterLocked,
		ProvisioningState:    m.ProvisioningState,
		SyncStatus:           m.SyncStatus,
		ApplyingOwner:        m.ApplyingOwner,
		OperationGeneration:  m.OperationGeneration,
		DesiredConfigHash:    m.DesiredConfigHash,
		AppliedConfigHash:    m.AppliedConfigHash,
		ObservedTalosVersion: m.ObservedTalosVersion,
		ObservedK8sVersion:   m.ObservedK8sVersion,
		ObservedSchematicID:  m.ObservedSchematicID,
		LastEnrichedAt:       toPGNullTimestamp(m.LastEnrichedAt),
		UpdatedAt:            toPGTimestamp(m.UpdatedAt),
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
				Priority:       int32(prio),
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
		Priority:    int32(r.Priority),
		Enabled:     r.Enabled,
		CreatedAt:   toPGTimestamp(r.CreatedAt),
		UpdatedAt:   toPGTimestamp(r.UpdatedAt),
	}))
}

// GetLabelRule implements store.Store.
func (s *Store) GetLabelRule(ctx context.Context, id string) (*store.LabelRule, error) {
	row, err := s.q.GetLabelRule(ctx, id)
	if err != nil {
		return nil, mapErr(err)
	}
	return toLabelRule(row), nil
}

// ListLabelRules implements store.Store.
func (s *Store) ListLabelRules(ctx context.Context) ([]*store.LabelRule, error) {
	rows, err := s.q.ListLabelRules(ctx)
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
		Priority:    int32(r.Priority),
		Enabled:     r.Enabled,
		UpdatedAt:   toPGTimestamp(r.UpdatedAt),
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
		CreatedAt:   toPGTimestamp(p.CreatedAt),
		UpdatedAt:   toPGTimestamp(p.UpdatedAt),
	}))
}

// GetPatch implements store.Store.
func (s *Store) GetPatch(ctx context.Context, id string) (*store.Patch, error) {
	row, err := s.q.GetPatch(ctx, id)
	if err != nil {
		return nil, mapErr(err)
	}
	return toPatch(row), nil
}

// GetPatchByName implements store.Store.
func (s *Store) GetPatchByName(ctx context.Context, name string) (*store.Patch, error) {
	row, err := s.q.GetPatchByName(ctx, name)
	if err != nil {
		return nil, mapErr(err)
	}
	return toPatch(row), nil
}

// ListPatches implements store.Store.
func (s *Store) ListPatches(ctx context.Context) ([]*store.Patch, error) {
	rows, err := s.q.ListPatches(ctx)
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
		UpdatedAt:   toPGTimestamp(p.UpdatedAt),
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
		ClusterID:          toPGText(b.ClusterID),
		TopologyNodeID:     toPGText(b.TopologyNodeID),
		IncludeDescendants: b.IncludeDescendants,
		SelectorJson:       mustJSONBytes(b.Selector, "{}"),
		PoolID:             toPGText(b.PoolID),
		MachineID:          toPGText(b.MachineID),
		TargetRole:         b.TargetRole,
		Priority:           int32(b.Priority),
		CreatedAt:          toPGTimestamp(b.CreatedAt),
		UpdatedAt:          toPGTimestamp(b.UpdatedAt),
	}))
}

// GetPatchBinding implements store.Store.
func (s *Store) GetPatchBinding(ctx context.Context, id string) (*store.PatchBinding, error) {
	row, err := s.q.GetPatchBinding(ctx, id)
	if err != nil {
		return nil, mapErr(err)
	}
	return toPatchBinding(row), nil
}

// ListPatchBindings implements store.Store.
func (s *Store) ListPatchBindings(ctx context.Context) ([]*store.PatchBinding, error) {
	rows, err := s.q.ListPatchBindings(ctx)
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
		ClusterID:          toPGText(b.ClusterID),
		TopologyNodeID:     toPGText(b.TopologyNodeID),
		IncludeDescendants: b.IncludeDescendants,
		SelectorJson:       mustJSONBytes(b.Selector, "{}"),
		PoolID:             toPGText(b.PoolID),
		MachineID:          toPGText(b.MachineID),
		TargetRole:         b.TargetRole,
		Priority:           int32(b.Priority),
		UpdatedAt:          toPGTimestamp(b.UpdatedAt),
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
		ClusterID:      toPGText(r.ClusterID),
		TopologyNodeID: toPGText(r.TopologyNodeID),
		SelectorJson:   mustJSONBytes(r.Selector, "{}"),
		PoolID:         toPGText(r.PoolID),
		MachineID:      toPGText(r.MachineID),
		SchematicID:    r.SchematicID,
		Priority:       int32(r.Priority),
		CreatedAt:      toPGTimestamp(r.CreatedAt),
		UpdatedAt:      toPGTimestamp(r.UpdatedAt),
	}))
}

// GetSchematicRule implements store.Store.
func (s *Store) GetSchematicRule(ctx context.Context, id string) (*store.SchematicRule, error) {
	row, err := s.q.GetSchematicRule(ctx, id)
	if err != nil {
		return nil, mapErr(err)
	}
	return toSchematicRule(row), nil
}

// ListSchematicRules implements store.Store.
func (s *Store) ListSchematicRules(ctx context.Context) ([]*store.SchematicRule, error) {
	rows, err := s.q.ListSchematicRules(ctx)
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
		ClusterID:      toPGText(r.ClusterID),
		TopologyNodeID: toPGText(r.TopologyNodeID),
		SelectorJson:   mustJSONBytes(r.Selector, "{}"),
		PoolID:         toPGText(r.PoolID),
		MachineID:      toPGText(r.MachineID),
		SchematicID:    r.SchematicID,
		Priority:       int32(r.Priority),
		UpdatedAt:      toPGTimestamp(r.UpdatedAt),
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
		MachineIdsJson:      mustJSONBytes(op.MachineIDs, "[]"),
		DesiredConfigHash:   op.DesiredConfigHash,
		ApplyMode:           op.ApplyMode,
		Status:              op.Status,
		ExternalExecutionID: op.ExternalExecutionID,
		ExternalRunID:       op.ExternalRunID,
		TargetVersion:       op.TargetVersion,
		FailureDomainKind:   op.FailureDomainKind,
		PayloadJson:         mustJSONBytes(op.Payload, "{}"),
		ProgressJson:        mustJSONBytes(op.Progress, "{}"),
		ErrorMessage:        op.ErrorMessage,
		CreatedBy:           op.CreatedBy,
		CreatedAt:           toPGTimestamp(op.CreatedAt),
		UpdatedAt:           toPGTimestamp(op.UpdatedAt),
	}))
}

// GetOperation implements store.Store.
func (s *Store) GetOperation(ctx context.Context, id string) (*store.Operation, error) {
	row, err := s.q.GetOperation(ctx, id)
	if err != nil {
		return nil, mapErr(err)
	}
	return toOperation(row), nil
}

// GetOperationForUpdate implements store.Store using SELECT ... FOR UPDATE so overlapping
// progress callbacks and execution attachments serialize cleanly on the operation row.
func (s *Store) GetOperationForUpdate(ctx context.Context, id string) (*store.Operation, error) {
	const query = `
SELECT id, kind, cluster_id, machine_ids_json, desired_config_hash, apply_mode,
       status, external_execution_id, external_run_id, target_version, failure_domain_kind,
       payload_json, progress_json, error_message, created_by, created_at, updated_at
FROM operations
WHERE id = $1
FOR UPDATE`
	var row pgx.Row
	if s.tx != nil {
		row = s.tx.QueryRow(ctx, query, id)
	} else {
		row = s.pool.QueryRow(ctx, query, id)
	}
	var op sqlcgen.Operation
	if err := row.Scan(
		&op.ID,
		&op.Kind,
		&op.ClusterID,
		&op.MachineIdsJson,
		&op.DesiredConfigHash,
		&op.ApplyMode,
		&op.Status,
		&op.ExternalExecutionID,
		&op.ExternalRunID,
		&op.TargetVersion,
		&op.FailureDomainKind,
		&op.PayloadJson,
		&op.ProgressJson,
		&op.ErrorMessage,
		&op.CreatedBy,
		&op.CreatedAt,
		&op.UpdatedAt,
	); err != nil {
		return nil, mapErr(err)
	}
	return toOperation(op), nil
}

// ListOperations implements store.Store.
func (s *Store) ListOperations(ctx context.Context, clusterID string) ([]*store.Operation, error) {
	var rows []sqlcgen.Operation
	var err error
	if clusterID != "" {
		rows, err = s.q.ListOperationsByCluster(ctx, clusterID)
	} else {
		rows, err = s.q.ListOperations(ctx)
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
SET status = $1,
    external_execution_id = CASE WHEN $2 = '' THEN external_execution_id ELSE $2 END,
    external_run_id = CASE WHEN $3 = '' THEN external_run_id ELSE $3 END,
    progress_json = $4,
    error_message = $5,
    updated_at = $6
WHERE id = $7`
	op.UpdatedAt = time.Now().UTC()
	var tag pgconn.CommandTag
	var err error
	args := []any{
		op.Status,
		op.ExternalExecutionID,
		op.ExternalRunID,
		mustJSONBytes(op.Progress, "{}"),
		op.ErrorMessage,
		toPGTimestamp(op.UpdatedAt),
		op.ID,
	}
	if s.tx != nil {
		tag, err = s.tx.Exec(ctx, query, args...)
	} else {
		tag, err = s.pool.Exec(ctx, query, args...)
	}
	if err != nil {
		return mapErr(err)
	}
	return mapRowsErr(tag.RowsAffected(), nil)
}

// AttachOperationExecution implements store.Store.
func (s *Store) AttachOperationExecution(ctx context.Context, id, externalExecutionID, externalRunID string) (*store.Operation, error) {
	const query = `
UPDATE operations
SET external_execution_id = $1,
    external_run_id = $2,
    status = CASE WHEN status = 'PENDING' THEN 'RUNNING' ELSE status END,
    updated_at = $3
WHERE id = $4`
	now := toPGTimestamp(time.Now().UTC())
	var tag pgconn.CommandTag
	var err error
	if s.tx != nil {
		tag, err = s.tx.Exec(ctx, query, externalExecutionID, externalRunID, now, id)
	} else {
		tag, err = s.pool.Exec(ctx, query, externalExecutionID, externalRunID, now, id)
	}
	if err != nil {
		return nil, mapErr(err)
	}
	if err := mapRowsErr(tag.RowsAffected(), nil); err != nil {
		return nil, err
	}
	return s.GetOperation(ctx, id)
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
		GroupsJson: mustJSONBytes(tok.Groups, "[]"),
		RolesJson:  mustJSONBytes(tok.Roles, "[]"),
		ExpiresAt:  toPGNullTimestamp(tok.ExpiresAt),
		RevokedAt:  toPGNullTimestamp(tok.RevokedAt),
		CreatedBy:  tok.CreatedBy,
		CreatedAt:  toPGTimestamp(tok.CreatedAt),
	}))
}

// GetServiceToken implements store.Store.
func (s *Store) GetServiceToken(ctx context.Context, id string) (*store.ServiceToken, error) {
	row, err := s.q.GetServiceToken(ctx, id)
	if err != nil {
		return nil, mapErr(err)
	}
	return toServiceToken(row), nil
}

// ListServiceTokensByPrefix implements store.Store.
func (s *Store) ListServiceTokensByPrefix(ctx context.Context, prefix string) ([]*store.ServiceToken, error) {
	rows, err := s.q.ListServiceTokensByPrefix(ctx, prefix)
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
	rows, err := s.q.ListServiceTokens(ctx)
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
		RevokedAt: toPGTimestamp(time.Now().UTC()),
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
		ManagementRolesJson:   mustJSONBytes(pol.ManagementRoles, "[]"),
		AllowedTalosRolesJson: mustJSONBytes(pol.AllowedTalosRoles, "[]"),
		AllowedK8sGroupsJson:  mustJSONBytes(pol.AllowedK8sGroups, "[]"),
		MaxTalosTtlSeconds:    pol.MaxTalosTTLSeconds,
		MaxK8sTtlSeconds:      pol.MaxK8sTTLSeconds,
		CreatedAt:             toPGTimestamp(pol.CreatedAt),
		UpdatedAt:             toPGTimestamp(pol.UpdatedAt),
	}))
}

// GetClusterAccessPolicy implements store.Store.
func (s *Store) GetClusterAccessPolicy(ctx context.Context, id string) (*store.ClusterAccessPolicy, error) {
	row, err := s.q.GetClusterAccessPolicy(ctx, id)
	if err != nil {
		return nil, mapErr(err)
	}
	return toClusterAccessPolicy(row), nil
}

// ListClusterAccessPolicies implements store.Store.
func (s *Store) ListClusterAccessPolicies(ctx context.Context) ([]*store.ClusterAccessPolicy, error) {
	rows, err := s.q.ListClusterAccessPolicies(ctx)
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
		Timestamp:    toPGTimestamp(ev.Timestamp),
		Issuer:       ev.Issuer,
		Subject:      ev.Subject,
		AuthMethod:   ev.AuthMethod,
		Action:       ev.Action,
		ResourceType: ev.ResourceType,
		ResourceID:   ev.ResourceID,
		Outcome:      ev.Outcome,
		DetailJson:   mustJSONBytes(ev.Detail, "{}"),
		RemoteAddr:   ev.RemoteAddr,
	}))
}

// ListAuditEvents implements store.Store.
func (s *Store) ListAuditEvents(ctx context.Context, filter store.AuditFilter) ([]*store.AuditEvent, error) {
	limit := filter.Limit
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.q.ListAuditEvents(ctx, sqlcgen.ListAuditEventsParams{
		Action:     filter.Action,
		Subject:    filter.Subject,
		Outcome:    filter.Outcome,
		LimitCount: int32(limit),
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

// --- Helpers ---

func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return store.ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return fmt.Errorf("%w: %s", store.ErrAlreadyExists, pgErr.Detail)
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

func toPGText(p *string) pgtype.Text {
	if p == nil || *p == "" {
		return pgtype.Text{}
	}
	return pgtype.Text{String: *p, Valid: true}
}

func fromPGText(t pgtype.Text) *string {
	if !t.Valid || t.String == "" {
		return nil
	}
	v := t.String
	return &v
}

func toPGTimestamp(t time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: t.UTC(), Valid: true}
}

func toPGNullTimestamp(t *time.Time) pgtype.Timestamptz {
	if t == nil || t.IsZero() {
		return pgtype.Timestamptz{}
	}
	return pgtype.Timestamptz{Time: t.UTC(), Valid: true}
}

func fromPGNullTimestamp(t pgtype.Timestamptz) *time.Time {
	if !t.Valid {
		return nil
	}
	v := t.Time.UTC()
	return &v
}

func mustJSONBytes(v any, fallback string) []byte {
	if v == nil {
		return []byte(fallback)
	}
	b, err := json.Marshal(v)
	if err != nil || string(b) == "null" {
		return []byte(fallback)
	}
	return b
}

func unmarshalMapStr(b []byte) map[string]string {
	out := make(map[string]string)
	if len(b) > 0 {
		_ = json.Unmarshal(b, &out)
	}
	return out
}

func unmarshalMapAny(b []byte) map[string]any {
	out := make(map[string]any)
	if len(b) > 0 {
		_ = json.Unmarshal(b, &out)
	}
	return out
}

func unmarshalSliceStr(b []byte) []string {
	var out []string
	if len(b) > 0 {
		_ = json.Unmarshal(b, &out)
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
		ParentID:   fromPGText(r.ParentID),
		Labels:     unmarshalMapStr(r.LabelsJson),
		Metadata:   unmarshalMapAny(r.MetadataJson),
		Source:     r.Source,
		ExternalID: r.ExternalID,
		CreatedAt:  r.CreatedAt.Time.UTC(),
		UpdatedAt:  r.UpdatedAt.Time.UTC(),
	}
}

func toCluster(r sqlcgen.Cluster) *store.Cluster {
	var kcAuth store.KubeconfigAuthConfig
	if len(r.KubeconfigAuthJson) > 0 {
		_ = json.Unmarshal(r.KubeconfigAuthJson, &kcAuth)
	}
	var labelSync store.K8sLabelSyncConfig
	if len(r.K8sLabelSyncJson) > 0 {
		_ = json.Unmarshal(r.K8sLabelSyncJson, &labelSync)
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
		AutoHostnameConfig:   r.AutoHostnameConfig,
		ReconcilePolicy:      r.ReconcilePolicy,
		SecretsBundleEnc:     r.SecretsBundleEnc,
		SecretsNonce:         r.SecretsNonce,
		SecretsKeyID:         r.SecretsKeyID,
		Revision:             r.Revision,
		CreatedAt:            r.CreatedAt.Time.UTC(),
		UpdatedAt:            r.UpdatedAt.Time.UTC(),
	}
}

func toMachinePool(r sqlcgen.MachinePool) *store.MachinePool {
	return &store.MachinePool{
		ID:                 r.ID,
		Name:               r.Name,
		ClusterID:          fromPGText(r.ClusterID),
		Role:               r.Role,
		ProviderType:       r.ProviderType,
		TopologyNodeID:     fromPGText(r.TopologyNodeID),
		Labels:             unmarshalMapStr(r.LabelsJson),
		SchematicID:        r.SchematicID,
		BootstrapTokenHash: r.BootstrapTokenHash,
		CreatedAt:          r.CreatedAt.Time.UTC(),
		UpdatedAt:          r.UpdatedAt.Time.UTC(),
	}
}

func toMachine(r sqlcgen.Machine) *store.Machine {
	return &store.Machine{
		ID:                   r.ID,
		Name:                 r.Name,
		FQDN:                 r.Fqdn,
		ProviderType:         r.ProviderType,
		TopologyNodeID:       fromPGText(r.TopologyNodeID),
		PoolID:               fromPGText(r.PoolID),
		ClusterID:            fromPGText(r.ClusterID),
		Role:                 r.Role,
		ManagementAddress:    r.ManagementAddress,
		Facts:                unmarshalMapAny(r.FactsJson),
		AutoLabels:           unmarshalMapStr(r.AutoLabelsJson),
		ManualLabels:         unmarshalMapStr(r.ManualLabelsJson),
		ManagedBy:            r.ManagedBy,
		OwnerRef:             r.OwnerRef,
		ClusterLocked:        r.ClusterLocked,
		ProvisioningState:    r.ProvisioningState,
		SyncStatus:           r.SyncStatus,
		ApplyingOwner:        r.ApplyingOwner,
		OperationGeneration:  r.OperationGeneration,
		DesiredConfigHash:    r.DesiredConfigHash,
		AppliedConfigHash:    r.AppliedConfigHash,
		ObservedTalosVersion: r.ObservedTalosVersion,
		ObservedK8sVersion:   r.ObservedK8sVersion,
		ObservedSchematicID:  r.ObservedSchematicID,
		LastEnrichedAt:       fromPGNullTimestamp(r.LastEnrichedAt),
		CreatedAt:            r.CreatedAt.Time.UTC(),
		UpdatedAt:            r.UpdatedAt.Time.UTC(),
	}
}

func toLabelRule(r sqlcgen.LabelRule) *store.LabelRule {
	return &store.LabelRule{
		ID:          r.ID,
		Name:        r.Name,
		Description: r.Description,
		Expression:  r.Expression,
		Priority:    int(r.Priority),
		Enabled:     r.Enabled,
		CreatedAt:   r.CreatedAt.Time.UTC(),
		UpdatedAt:   r.UpdatedAt.Time.UTC(),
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
		CreatedAt:   r.CreatedAt.Time.UTC(),
		UpdatedAt:   r.UpdatedAt.Time.UTC(),
	}
}

func toPatchBinding(r sqlcgen.PatchBinding) *store.PatchBinding {
	return &store.PatchBinding{
		ID:                 r.ID,
		PatchID:            r.PatchID,
		ScopeKind:          r.ScopeKind,
		ClusterID:          fromPGText(r.ClusterID),
		TopologyNodeID:     fromPGText(r.TopologyNodeID),
		IncludeDescendants: r.IncludeDescendants,
		Selector:           unmarshalMapStr(r.SelectorJson),
		PoolID:             fromPGText(r.PoolID),
		MachineID:          fromPGText(r.MachineID),
		TargetRole:         r.TargetRole,
		Priority:           int(r.Priority),
		CreatedAt:          r.CreatedAt.Time.UTC(),
		UpdatedAt:          r.UpdatedAt.Time.UTC(),
	}
}

func toSchematicRule(r sqlcgen.SchematicRule) *store.SchematicRule {
	return &store.SchematicRule{
		ID:             r.ID,
		Name:           r.Name,
		Description:    r.Description,
		ScopeKind:      r.ScopeKind,
		ClusterID:      fromPGText(r.ClusterID),
		TopologyNodeID: fromPGText(r.TopologyNodeID),
		Selector:       unmarshalMapStr(r.SelectorJson),
		PoolID:         fromPGText(r.PoolID),
		MachineID:      fromPGText(r.MachineID),
		SchematicID:    r.SchematicID,
		Priority:       int(r.Priority),
		CreatedAt:      r.CreatedAt.Time.UTC(),
		UpdatedAt:      r.UpdatedAt.Time.UTC(),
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
		CreatedAt:           r.CreatedAt.Time.UTC(),
		UpdatedAt:           r.UpdatedAt.Time.UTC(),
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
		ExpiresAt: fromPGNullTimestamp(r.ExpiresAt),
		RevokedAt: fromPGNullTimestamp(r.RevokedAt),
		CreatedBy: r.CreatedBy,
		CreatedAt: r.CreatedAt.Time.UTC(),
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
		CreatedAt:          r.CreatedAt.Time.UTC(),
		UpdatedAt:          r.UpdatedAt.Time.UTC(),
	}
}

func toAuditEvent(r sqlcgen.AuditEvent) *store.AuditEvent {
	return &store.AuditEvent{
		ID:           r.ID,
		Timestamp:    r.Timestamp.Time.UTC(),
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
