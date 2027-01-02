package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"github.com/dusto/sigils/internal/repository/sqlite/sqlcgen"
	"github.com/dusto/sigils/internal/store"
)

// Rollout persistence (S-0015). Lease and state timestamps use the fixed-width sortable layout so
// TEXT comparisons in SQL (lease expiry) match time ordering.

func nilIfEmpty(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	return s
}

func toNullSortable(t *time.Time) sql.NullString { return toNullSortableTime(t) }

func toMachineStatus(r sqlcgen.MachineStatus) *store.MachineStatus {
	return &store.MachineStatus{
		MachineID: r.MachineID, ClusterID: r.ClusterID, Health: r.Health, HealthDetail: r.HealthDetail,
		LastSeenAt: fromNullTime(r.LastSeenAt), ProbedAt: fromNullTime(r.ProbedAt),
		CatchupK8sVersion: r.CatchupK8sVersion, UpdatedAt: parseTime(r.UpdatedAt),
	}
}

// GetMachineStatus implements store.Store.
func (s *Store) GetMachineStatus(ctx context.Context, machineID string) (*store.MachineStatus, error) {
	r, err := s.reader().GetMachineStatus(ctx, machineID)
	if err != nil {
		return nil, mapErr(err)
	}
	return toMachineStatus(r), nil
}

// ListMachineStatuses implements store.Store.
func (s *Store) ListMachineStatuses(ctx context.Context, clusterID string) ([]*store.MachineStatus, error) {
	var (
		rows []sqlcgen.MachineStatus
		err  error
	)
	if clusterID == "" {
		rows, err = s.reader().ListMachineStatuses(ctx)
	} else {
		rows, err = s.reader().ListMachineStatusesByCluster(ctx, clusterID)
	}
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]*store.MachineStatus, 0, len(rows))
	for _, r := range rows {
		out = append(out, toMachineStatus(r))
	}
	return out, nil
}

// UpsertMachineStatus implements store.Store.
func (s *Store) UpsertMachineStatus(ctx context.Context, st *store.MachineStatus) error {
	st.UpdatedAt = time.Now().UTC()
	if st.Health == "" {
		st.Health = store.HealthUnknown
	}
	return mapErr(s.q.UpsertMachineStatus(ctx, sqlcgen.UpsertMachineStatusParams{
		MachineID: st.MachineID, ClusterID: st.ClusterID, Health: st.Health, HealthDetail: st.HealthDetail,
		LastSeenAt: toNullTime(st.LastSeenAt), ProbedAt: toNullTime(st.ProbedAt),
		CatchupK8sVersion: st.CatchupK8sVersion, UpdatedAt: formatTime(st.UpdatedAt),
	}))
}

func toClusterStatus(r sqlcgen.ClusterStatus) *store.ClusterStatus {
	out := &store.ClusterStatus{ClusterID: r.ClusterID, UpdatedAt: parseTime(r.UpdatedAt)}
	if r.DriftSinceJson != "" && r.DriftSinceJson != "{}" {
		_ = json.Unmarshal([]byte(r.DriftSinceJson), &out.DriftSince)
	}
	if r.HoldJson != "" {
		var h store.RolloutHold
		if json.Unmarshal([]byte(r.HoldJson), &h) == nil {
			out.Hold = &h
		}
	}
	return out
}

func holdJSON(h *store.RolloutHold) string {
	if h == nil {
		return ""
	}
	return mustJSON(h, "")
}

// GetClusterStatus implements store.Store.
func (s *Store) GetClusterStatus(ctx context.Context, clusterID string) (*store.ClusterStatus, error) {
	r, err := s.reader().GetClusterStatus(ctx, clusterID)
	if err != nil {
		return nil, mapErr(err)
	}
	return toClusterStatus(r), nil
}

// ListClusterStatuses implements store.Store.
func (s *Store) ListClusterStatuses(ctx context.Context) ([]*store.ClusterStatus, error) {
	rows, err := s.reader().ListClusterStatuses(ctx)
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]*store.ClusterStatus, 0, len(rows))
	for _, r := range rows {
		out = append(out, toClusterStatus(r))
	}
	return out, nil
}

// UpsertClusterStatus implements store.Store.
func (s *Store) UpsertClusterStatus(ctx context.Context, st *store.ClusterStatus) error {
	st.UpdatedAt = time.Now().UTC()
	return mapErr(s.q.UpsertClusterStatus(ctx, sqlcgen.UpsertClusterStatusParams{
		ClusterID: st.ClusterID, DriftSinceJson: mustJSON(st.DriftSince, "{}"),
		HoldJson: holdJSON(st.Hold), UpdatedAt: formatTime(st.UpdatedAt),
	}))
}

func toRolloutPolicy(r sqlcgen.RolloutPolicy) *store.RolloutPolicy {
	return &store.RolloutPolicy{
		ID: r.ID, Name: r.Name, Description: r.Description, SpecJSON: r.SpecJson,
		CreatedAt: parseTime(r.CreatedAt), UpdatedAt: parseTime(r.UpdatedAt),
	}
}

// CreateRolloutPolicy implements store.Store.
func (s *Store) CreateRolloutPolicy(ctx context.Context, p *store.RolloutPolicy) error {
	if p.ID == "" {
		p.ID = uuid.NewString()
	}
	now := nowIfZero(p.CreatedAt)
	p.CreatedAt, p.UpdatedAt = now, now
	if p.SpecJSON == "" {
		p.SpecJSON = "{}"
	}
	return mapErr(s.q.InsertRolloutPolicy(ctx, sqlcgen.InsertRolloutPolicyParams{
		ID: p.ID, Name: p.Name, Description: p.Description, SpecJson: p.SpecJSON,
		CreatedAt: formatTime(p.CreatedAt), UpdatedAt: formatTime(p.UpdatedAt),
	}))
}

// GetRolloutPolicy implements store.Store.
func (s *Store) GetRolloutPolicy(ctx context.Context, id string) (*store.RolloutPolicy, error) {
	r, err := s.reader().GetRolloutPolicy(ctx, id)
	if err != nil {
		return nil, mapErr(err)
	}
	return toRolloutPolicy(r), nil
}

// GetRolloutPolicyByName implements store.Store.
func (s *Store) GetRolloutPolicyByName(ctx context.Context, name string) (*store.RolloutPolicy, error) {
	r, err := s.reader().GetRolloutPolicyByName(ctx, name)
	if err != nil {
		return nil, mapErr(err)
	}
	return toRolloutPolicy(r), nil
}

// ListRolloutPolicies implements store.Store.
func (s *Store) ListRolloutPolicies(ctx context.Context) ([]*store.RolloutPolicy, error) {
	rows, err := s.reader().ListRolloutPolicies(ctx)
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]*store.RolloutPolicy, 0, len(rows))
	for _, r := range rows {
		out = append(out, toRolloutPolicy(r))
	}
	return out, nil
}

// UpdateRolloutPolicy implements store.Store.
func (s *Store) UpdateRolloutPolicy(ctx context.Context, p *store.RolloutPolicy) error {
	p.UpdatedAt = time.Now().UTC()
	rows, err := s.q.UpdateRolloutPolicy(ctx, sqlcgen.UpdateRolloutPolicyParams{
		Name: p.Name, Description: p.Description, SpecJson: p.SpecJSON, UpdatedAt: formatTime(p.UpdatedAt), ID: p.ID,
	})
	return mapRowsErr(rows, err)
}

// DeleteRolloutPolicy implements store.Store.
func (s *Store) DeleteRolloutPolicy(ctx context.Context, id string) error {
	rows, err := s.q.DeleteRolloutPolicy(ctx, id)
	return mapRowsErr(rows, err)
}

func toRollout(r sqlcgen.Rollout) *store.Rollout {
	return &store.Rollout{
		ID: r.ID, ClusterID: r.ClusterID, Kind: r.Kind,
		TargetTalosVersion: r.TargetTalosVersion, TargetKubernetesVersion: r.TargetKubernetesVersion,
		TargetKey: r.TargetKey, Trigger: r.TriggerKind, State: r.State, StateReason: r.StateReason,
		StateEnteredAt: parseSortableTime(r.StateEnteredAt), Approved: r.Approved != 0, CurrentWave: int(r.CurrentWave),
		PolicyJSON: r.PolicyJson, PlanJSON: r.PlanJson, ProgressJSON: r.ProgressJson,
		Owner: r.Owner, LeaseExpiresAt: fromNullTime(r.LeaseExpiresAt), CreatedBy: r.CreatedBy,
		SupersededBy: r.SupersededBy, Revision: r.Revision,
		CreatedAt: parseSortableTime(r.CreatedAt), UpdatedAt: parseSortableTime(r.UpdatedAt),
		FinishedAt: fromNullTime(r.FinishedAt),
	}
}

func parseSortableTime(s string) time.Time {
	if t, err := time.Parse(sortableTimeLayout, s); err == nil {
		return t
	}
	return parseTime(s)
}

// CreateRollout implements store.Store.
func (s *Store) CreateRollout(ctx context.Context, r *store.Rollout) error {
	if r.ID == "" {
		r.ID = uuid.NewString()
	}
	now := nowIfZero(r.CreatedAt)
	r.CreatedAt, r.UpdatedAt = now, now
	if r.StateEnteredAt.IsZero() {
		r.StateEnteredAt = now
	}
	r.Revision = 1
	return mapErr(s.q.InsertRollout(ctx, sqlcgen.InsertRolloutParams{
		ID: r.ID, ClusterID: r.ClusterID, Kind: r.Kind,
		TargetTalosVersion: r.TargetTalosVersion, TargetKubernetesVersion: r.TargetKubernetesVersion,
		TargetKey: r.TargetKey, TriggerKind: r.Trigger, State: r.State, StateReason: r.StateReason,
		StateEnteredAt: formatSortableTime(r.StateEnteredAt), Approved: boolToInt(r.Approved),
		CurrentWave: int64(r.CurrentWave), PolicyJson: orEmptyObject(r.PolicyJSON), PlanJson: orEmptyObject(r.PlanJSON),
		ProgressJson: orEmptyObject(r.ProgressJSON), Owner: r.Owner, LeaseExpiresAt: toNullSortable(r.LeaseExpiresAt),
		CreatedBy: r.CreatedBy, SupersededBy: r.SupersededBy, Revision: r.Revision,
		CreatedAt: formatSortableTime(r.CreatedAt), UpdatedAt: formatSortableTime(r.UpdatedAt),
		FinishedAt: toNullSortable(r.FinishedAt),
	}))
}

func orEmptyObject(s string) string {
	if s == "" {
		return "{}"
	}
	return s
}

// GetRollout implements store.Store.
func (s *Store) GetRollout(ctx context.Context, id string) (*store.Rollout, error) {
	r, err := s.reader().GetRollout(ctx, id)
	if err != nil {
		return nil, mapErr(err)
	}
	return toRollout(r), nil
}

// GetActiveRollout implements store.Store.
func (s *Store) GetActiveRollout(ctx context.Context, clusterID string) (*store.Rollout, error) {
	r, err := s.reader().GetActiveRollout(ctx, clusterID)
	if err != nil {
		return nil, mapErr(err)
	}
	return toRollout(r), nil
}

// ListRollouts implements store.Store.
func (s *Store) ListRollouts(ctx context.Context, f store.RolloutFilter) ([]*store.Rollout, error) {
	var (
		rows []sqlcgen.Rollout
		err  error
	)
	switch {
	case f.ClusterID != "":
		rows, err = s.reader().ListRolloutsByCluster(ctx, f.ClusterID)
	case f.ActiveOnly:
		rows, err = s.reader().ListActiveRollouts(ctx)
	default:
		rows, err = s.reader().ListRollouts(ctx)
	}
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]*store.Rollout, 0, len(rows))
	for _, r := range rows {
		ro := toRollout(r)
		if f.ActiveOnly && store.IsTerminalRolloutState(ro.State) {
			continue
		}
		out = append(out, ro)
		if f.Limit > 0 && len(out) >= f.Limit {
			break
		}
	}
	return out, nil
}

// UpdateRollout implements store.Store.
func (s *Store) UpdateRollout(ctx context.Context, r *store.Rollout) error {
	now := time.Now().UTC()
	n, err := s.q.UpdateRollout(ctx, sqlcgen.UpdateRolloutParams{
		TargetTalosVersion: r.TargetTalosVersion, TargetKubernetesVersion: r.TargetKubernetesVersion,
		TargetKey: r.TargetKey, State: r.State, StateReason: r.StateReason,
		StateEnteredAt: formatSortableTime(r.StateEnteredAt), Approved: boolToInt(r.Approved),
		CurrentWave: int64(r.CurrentWave), PolicyJson: orEmptyObject(r.PolicyJSON), PlanJson: orEmptyObject(r.PlanJSON),
		ProgressJson: orEmptyObject(r.ProgressJSON), SupersededBy: r.SupersededBy, Revision: r.Revision + 1,
		UpdatedAt: formatSortableTime(now), FinishedAt: toNullSortable(r.FinishedAt),
		ID: r.ID, Revision_2: r.Revision,
	})
	if err != nil {
		return mapErr(err)
	}
	if n == 0 {
		if _, gErr := s.q.GetRollout(ctx, r.ID); gErr != nil {
			return mapErr(gErr)
		}
		return store.ErrConflict
	}
	r.Revision++
	r.UpdatedAt = now
	return nil
}

// ClaimRolloutLease implements store.Store.
func (s *Store) ClaimRolloutLease(ctx context.Context, id, owner string, now, expiresAt time.Time) (bool, error) {
	n, err := s.q.ClaimRolloutLease(ctx, sqlcgen.ClaimRolloutLeaseParams{
		Owner: owner, LeaseExpiresAt: toNullSortable(&expiresAt), ID: id,
		Owner_2: owner, LeaseExpiresAt_2: toNullSortable(&now),
	})
	if err != nil {
		return false, mapErr(err)
	}
	return n > 0, nil
}

// ReleaseRolloutLease implements store.Store.
func (s *Store) ReleaseRolloutLease(ctx context.Context, id, owner string) error {
	return mapErr(s.q.ReleaseRolloutLease(ctx, sqlcgen.ReleaseRolloutLeaseParams{ID: id, Owner: owner}))
}

func toRolloutSuppression(r sqlcgen.RolloutSuppression) *store.RolloutSuppression {
	return &store.RolloutSuppression{
		ClusterID: r.ClusterID, Kind: r.Kind, TargetKey: r.TargetKey, RolloutID: r.RolloutID,
		Reason: r.Reason, CreatedAt: parseTime(r.CreatedAt),
	}
}

// UpsertRolloutSuppression implements store.Store.
func (s *Store) UpsertRolloutSuppression(ctx context.Context, sp *store.RolloutSuppression) error {
	sp.CreatedAt = nowIfZero(sp.CreatedAt)
	return mapErr(s.q.UpsertRolloutSuppression(ctx, sqlcgen.UpsertRolloutSuppressionParams{
		ClusterID: sp.ClusterID, Kind: sp.Kind, TargetKey: sp.TargetKey, RolloutID: sp.RolloutID,
		Reason: sp.Reason, CreatedAt: formatTime(sp.CreatedAt),
	}))
}

// GetRolloutSuppression implements store.Store.
func (s *Store) GetRolloutSuppression(ctx context.Context, clusterID, kind string) (*store.RolloutSuppression, error) {
	r, err := s.reader().GetRolloutSuppression(ctx, sqlcgen.GetRolloutSuppressionParams{ClusterID: clusterID, Kind: kind})
	if err != nil {
		return nil, mapErr(err)
	}
	return toRolloutSuppression(r), nil
}

// ListRolloutSuppressions implements store.Store.
func (s *Store) ListRolloutSuppressions(ctx context.Context) ([]*store.RolloutSuppression, error) {
	rows, err := s.reader().ListRolloutSuppressions(ctx)
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]*store.RolloutSuppression, 0, len(rows))
	for _, r := range rows {
		out = append(out, toRolloutSuppression(r))
	}
	return out, nil
}

// DeleteRolloutSuppression implements store.Store.
func (s *Store) DeleteRolloutSuppression(ctx context.Context, clusterID, kind string) error {
	return mapErr(s.q.DeleteRolloutSuppression(ctx, sqlcgen.DeleteRolloutSuppressionParams{ClusterID: clusterID, Kind: kind}))
}
