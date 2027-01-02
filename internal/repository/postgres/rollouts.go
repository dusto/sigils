package postgres

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"github.com/dusto/sigils/internal/repository/postgres/sqlcgen"
	"github.com/dusto/sigils/internal/store"
)

// Rollout persistence (S-0015).

func nilIfEmpty(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	return s
}

func mustJSON(v any, fallback string) string { return string(mustJSONBytes(v, fallback)) }

func toMachineStatus(r sqlcgen.MachineStatus) *store.MachineStatus {
	return &store.MachineStatus{
		MachineID: r.MachineID, ClusterID: r.ClusterID, Health: r.Health, HealthDetail: r.HealthDetail,
		LastSeenAt: fromPGNullTimestamp(r.LastSeenAt), ProbedAt: fromPGNullTimestamp(r.ProbedAt),
		CatchupK8sVersion: r.CatchupK8sVersion, UpdatedAt: r.UpdatedAt.Time.UTC(),
	}
}

// GetMachineStatus implements store.Store.
func (s *Store) GetMachineStatus(ctx context.Context, machineID string) (*store.MachineStatus, error) {
	r, err := s.q.GetMachineStatus(ctx, machineID)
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
		rows, err = s.q.ListMachineStatuses(ctx)
	} else {
		rows, err = s.q.ListMachineStatusesByCluster(ctx, clusterID)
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
		LastSeenAt: toPGNullTimestamp(st.LastSeenAt), ProbedAt: toPGNullTimestamp(st.ProbedAt),
		CatchupK8sVersion: st.CatchupK8sVersion, UpdatedAt: toPGTimestamp(st.UpdatedAt),
	}))
}

func toClusterStatus(r sqlcgen.ClusterStatus) *store.ClusterStatus {
	out := &store.ClusterStatus{ClusterID: r.ClusterID, UpdatedAt: r.UpdatedAt.Time.UTC()}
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
	r, err := s.q.GetClusterStatus(ctx, clusterID)
	if err != nil {
		return nil, mapErr(err)
	}
	return toClusterStatus(r), nil
}

// ListClusterStatuses implements store.Store.
func (s *Store) ListClusterStatuses(ctx context.Context) ([]*store.ClusterStatus, error) {
	rows, err := s.q.ListClusterStatuses(ctx)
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
		HoldJson: holdJSON(st.Hold), UpdatedAt: toPGTimestamp(st.UpdatedAt),
	}))
}

func toRolloutPolicy(r sqlcgen.RolloutPolicy) *store.RolloutPolicy {
	return &store.RolloutPolicy{
		ID: r.ID, Name: r.Name, Description: r.Description, SpecJSON: r.SpecJson,
		CreatedAt: r.CreatedAt.Time.UTC(), UpdatedAt: r.UpdatedAt.Time.UTC(),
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
		CreatedAt: toPGTimestamp(p.CreatedAt), UpdatedAt: toPGTimestamp(p.UpdatedAt),
	}))
}

// GetRolloutPolicy implements store.Store.
func (s *Store) GetRolloutPolicy(ctx context.Context, id string) (*store.RolloutPolicy, error) {
	r, err := s.q.GetRolloutPolicy(ctx, id)
	if err != nil {
		return nil, mapErr(err)
	}
	return toRolloutPolicy(r), nil
}

// GetRolloutPolicyByName implements store.Store.
func (s *Store) GetRolloutPolicyByName(ctx context.Context, name string) (*store.RolloutPolicy, error) {
	r, err := s.q.GetRolloutPolicyByName(ctx, name)
	if err != nil {
		return nil, mapErr(err)
	}
	return toRolloutPolicy(r), nil
}

// ListRolloutPolicies implements store.Store.
func (s *Store) ListRolloutPolicies(ctx context.Context) ([]*store.RolloutPolicy, error) {
	rows, err := s.q.ListRolloutPolicies(ctx)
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
		Name: p.Name, Description: p.Description, SpecJson: p.SpecJSON, UpdatedAt: toPGTimestamp(p.UpdatedAt), ID: p.ID,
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
		StateEnteredAt: r.StateEnteredAt.Time.UTC(), Approved: r.Approved, CurrentWave: int(r.CurrentWave),
		PolicyJSON: r.PolicyJson, PlanJSON: r.PlanJson, ProgressJSON: r.ProgressJson,
		Owner: r.Owner, LeaseExpiresAt: fromPGNullTimestamp(r.LeaseExpiresAt), CreatedBy: r.CreatedBy,
		SupersededBy: r.SupersededBy, Revision: r.Revision,
		CreatedAt: r.CreatedAt.Time.UTC(), UpdatedAt: r.UpdatedAt.Time.UTC(),
		FinishedAt: fromPGNullTimestamp(r.FinishedAt),
	}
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
		StateEnteredAt: toPGTimestamp(r.StateEnteredAt), Approved: r.Approved,
		CurrentWave: int32(r.CurrentWave), PolicyJson: orEmptyObject(r.PolicyJSON), PlanJson: orEmptyObject(r.PlanJSON),
		ProgressJson: orEmptyObject(r.ProgressJSON), Owner: r.Owner, LeaseExpiresAt: toPGNullTimestamp(r.LeaseExpiresAt),
		CreatedBy: r.CreatedBy, SupersededBy: r.SupersededBy, Revision: r.Revision,
		CreatedAt: toPGTimestamp(r.CreatedAt), UpdatedAt: toPGTimestamp(r.UpdatedAt),
		FinishedAt: toPGNullTimestamp(r.FinishedAt),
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
	r, err := s.q.GetRollout(ctx, id)
	if err != nil {
		return nil, mapErr(err)
	}
	return toRollout(r), nil
}

// GetActiveRollout implements store.Store.
func (s *Store) GetActiveRollout(ctx context.Context, clusterID string) (*store.Rollout, error) {
	r, err := s.q.GetActiveRollout(ctx, clusterID)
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
		rows, err = s.q.ListRolloutsByCluster(ctx, f.ClusterID)
	case f.ActiveOnly:
		rows, err = s.q.ListActiveRollouts(ctx)
	default:
		rows, err = s.q.ListRollouts(ctx)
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
		StateEnteredAt: toPGTimestamp(r.StateEnteredAt), Approved: r.Approved,
		CurrentWave: int32(r.CurrentWave), PolicyJson: orEmptyObject(r.PolicyJSON), PlanJson: orEmptyObject(r.PlanJSON),
		ProgressJson: orEmptyObject(r.ProgressJSON), SupersededBy: r.SupersededBy, Revision: r.Revision + 1,
		UpdatedAt: toPGTimestamp(now), FinishedAt: toPGNullTimestamp(r.FinishedAt),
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
		Owner: owner, LeaseExpiresAt: toPGNullTimestamp(&expiresAt), ID: id,
		Owner_2: owner, LeaseExpiresAt_2: toPGNullTimestamp(&now),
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
		Reason: r.Reason, CreatedAt: r.CreatedAt.Time.UTC(),
	}
}

// UpsertRolloutSuppression implements store.Store.
func (s *Store) UpsertRolloutSuppression(ctx context.Context, sp *store.RolloutSuppression) error {
	sp.CreatedAt = nowIfZero(sp.CreatedAt)
	return mapErr(s.q.UpsertRolloutSuppression(ctx, sqlcgen.UpsertRolloutSuppressionParams{
		ClusterID: sp.ClusterID, Kind: sp.Kind, TargetKey: sp.TargetKey, RolloutID: sp.RolloutID,
		Reason: sp.Reason, CreatedAt: toPGTimestamp(sp.CreatedAt),
	}))
}

// GetRolloutSuppression implements store.Store.
func (s *Store) GetRolloutSuppression(ctx context.Context, clusterID, kind string) (*store.RolloutSuppression, error) {
	r, err := s.q.GetRolloutSuppression(ctx, sqlcgen.GetRolloutSuppressionParams{ClusterID: clusterID, Kind: kind})
	if err != nil {
		return nil, mapErr(err)
	}
	return toRolloutSuppression(r), nil
}

// ListRolloutSuppressions implements store.Store.
func (s *Store) ListRolloutSuppressions(ctx context.Context) ([]*store.RolloutSuppression, error) {
	rows, err := s.q.ListRolloutSuppressions(ctx)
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
