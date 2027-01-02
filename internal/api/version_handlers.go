package api

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/internal/auth"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/versions"
	"github.com/dusto/sigils/internal/versions/catalog"
)

// VersionHandler implements sigilsv1connect.VersionServiceHandler (S-0014).
type VersionHandler struct {
	catalog *catalog.Catalog
	syncer  *catalog.Syncer
}

// NewVersionHandler constructs a VersionHandler over a catalog and an optional syncer.
func NewVersionHandler(c *catalog.Catalog, syncer *catalog.Syncer) *VersionHandler {
	return &VersionHandler{catalog: c, syncer: syncer}
}

var errSyncNotConfigured = connect.NewError(connect.CodeFailedPrecondition, errors.New("version sync is not configured on this server"))

// SyncVersions handles the SyncVersions ConnectRPC method (admin; audited by policy). Upstream
// failures are reported per source in the response rather than as an RPC error.
func (h *VersionHandler) SyncVersions(ctx context.Context, req *connect.Request[sigilsv1.SyncVersionsRequest]) (*connect.Response[sigilsv1.SyncVersionsResponse], error) {
	if h.syncer == nil {
		return nil, errSyncNotConfigured
	}
	res, err := h.syncer.Sync(ctx, catalog.TriggerManual, req.Msg.GetDryRun())
	if err != nil {
		return nil, toConnectErr(err)
	}
	resp := &sigilsv1.SyncVersionsResponse{
		Skipped:        res.Skipped,
		SkippedReason:  res.SkippedReason,
		DryRun:         res.DryRun,
		Defaults:       protoVersionDefaults(res.Defaults),
		DefaultChanged: res.DefaultChanged,
	}
	for i := range res.Runs {
		r := protoSyncRun(&res.Runs[i].VersionSyncRun)
		r.Discovered = res.Runs[i].Discovered
		resp.Runs = append(resp.Runs, r)
	}
	return connect.NewResponse(resp), nil
}

// GetSyncStatus handles the GetSyncStatus ConnectRPC method.
func (h *VersionHandler) GetSyncStatus(ctx context.Context, _ *connect.Request[sigilsv1.GetSyncStatusRequest]) (*connect.Response[sigilsv1.GetSyncStatusResponse], error) {
	if h.syncer == nil {
		return nil, errSyncNotConfigured
	}
	st, err := h.syncer.Status(ctx)
	if err != nil {
		return nil, toConnectErr(err)
	}
	resp := &sigilsv1.GetSyncStatusResponse{Enabled: st.Enabled, MirrorUrl: st.MirrorURL}
	if st.Interval > 0 {
		resp.Interval = durationpb.New(st.Interval)
	}
	if !st.NextRun.IsZero() {
		resp.NextRunAt = timestamppb.New(st.NextRun)
	}
	for _, src := range st.Sources {
		ss := &sigilsv1.SourceSyncStatus{Source: src.Source, LastRun: protoSyncRun(src.LastRun)}
		if src.LastSuccess != nil {
			ss.LastSuccessAt = timestamppb.New(src.LastSuccess.StartedAt)
		}
		resp.Sources = append(resp.Sources, ss)
	}
	return connect.NewResponse(resp), nil
}

// GetTalosRelease handles the GetTalosRelease ConnectRPC method: one Talos release with SDK
// support and the Image Factory extensions/overlays recorded for it.
func (h *VersionHandler) GetTalosRelease(ctx context.Context, req *connect.Request[sigilsv1.GetTalosReleaseRequest]) (*connect.Response[sigilsv1.GetTalosReleaseResponse], error) {
	v, err := versions.Canonical(req.Msg.GetVersion())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	resp, err := talosReleaseResponse(ctx, store.FromContext(ctx, h.catalog.Store()), v)
	if err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(resp), nil
}

func talosReleaseResponse(ctx context.Context, st store.Store, v string) (*sigilsv1.GetTalosReleaseResponse, error) {
	r, err := st.GetRelease(ctx, store.ReleaseKindTalos, v)
	if err != nil {
		return nil, err
	}
	arts, err := st.ListTalosReleaseArtifacts(ctx, v)
	if err != nil {
		return nil, err
	}
	resp := &sigilsv1.GetTalosReleaseResponse{Release: protoTalosRelease(catalog.TalosInfo(r))}
	for _, a := range arts {
		pa := &sigilsv1.ReleaseArtifact{Name: a.Name, Ref: a.Ref, Digest: a.Digest, Description: a.Description}
		if a.Kind == store.ArtifactKindOverlay {
			resp.Overlays = append(resp.Overlays, pa)
		} else {
			resp.Extensions = append(resp.Extensions, pa)
		}
	}
	return resp, nil
}

// ImportTalosArtifacts handles the ImportTalosArtifacts ConnectRPC method: it records the complete
// Image Factory extension/overlay lists of a known Talos release (air-gapped or manual releases),
// replacing any recorded data and setting artifacts_synced_at (S-0015 R7).
func (h *VersionHandler) ImportTalosArtifacts(ctx context.Context, req *connect.Request[sigilsv1.ImportTalosArtifactsRequest]) (*connect.Response[sigilsv1.ImportTalosArtifactsResponse], error) {
	v, err := versions.Canonical(req.Msg.GetVersion())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	var arts []store.ReleaseArtifact
	seen := map[[2]string]bool{}
	add := func(kind string, in []*sigilsv1.ReleaseArtifact) error {
		for _, a := range in {
			name := strings.TrimSpace(a.GetName())
			if name == "" {
				return fmt.Errorf("%s names must not be empty", kind)
			}
			if seen[[2]string{kind, name}] {
				return fmt.Errorf("duplicate %s %q", kind, name)
			}
			seen[[2]string{kind, name}] = true
			arts = append(arts, store.ReleaseArtifact{TalosVersion: v, Kind: kind, Name: name,
				Ref: a.GetRef(), Digest: a.GetDigest(), Description: a.GetDescription()})
		}
		return nil
	}
	if err := add(store.ArtifactKindExtension, req.Msg.GetExtensions()); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if err := add(store.ArtifactKindOverlay, req.Msg.GetOverlays()); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	st := store.FromContext(ctx, h.catalog.Store())
	var resp *sigilsv1.GetTalosReleaseResponse
	if err := st.WithTx(ctx, func(tx store.Store) error {
		if err := tx.ReplaceTalosReleaseArtifacts(ctx, v, arts); err != nil {
			return err
		}
		resp, err = talosReleaseResponse(ctx, tx, v)
		return err
	}); err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.ImportTalosArtifactsResponse{
		Release: resp.GetRelease(), Extensions: resp.GetExtensions(), Overlays: resp.GetOverlays(),
	}), nil
}

func protoSyncRun(r *store.VersionSyncRun) *sigilsv1.VersionSyncRun {
	if r == nil {
		return nil
	}
	return &sigilsv1.VersionSyncRun{
		Source:            r.Source,
		Trigger:           r.Trigger,
		StartedAt:         timestamppb.New(r.StartedAt),
		FinishedAt:        optionalTimestamp(r.FinishedAt),
		Result:            r.Result,
		Error:             r.Error,
		AddedCount:        int32(min(r.AddedCount, 1<<31-1)),        //nolint:gosec // clamped
		AboveCeilingCount: int32(min(r.AboveCeilingCount, 1<<31-1)), //nolint:gosec // clamped
	}
}

// ListVersions handles the ListVersions ConnectRPC method.
func (h *VersionHandler) ListVersions(ctx context.Context, _ *connect.Request[sigilsv1.ListVersionsRequest]) (*connect.Response[sigilsv1.ListVersionsResponse], error) {
	l, err := h.catalog.List(ctx)
	if err != nil {
		return nil, toConnectErr(err)
	}
	resp := &sigilsv1.ListVersionsResponse{
		Sdk:                protoSdkInfo(),
		Defaults:           protoVersionDefaults(l.Defaults),
		NeedsSigilsUpgrade: l.NeedsSigilsUpgrade,
	}
	for i := range l.Talos {
		resp.TalosReleases = append(resp.TalosReleases, protoTalosRelease(l.Talos[i]))
	}
	for i := range l.Kubernetes {
		resp.KubernetesReleases = append(resp.KubernetesReleases, protoKubernetesRelease(l.Kubernetes[i]))
	}
	return connect.NewResponse(resp), nil
}

// CheckVersions handles the CheckVersions ConnectRPC method: a read-only dry-run of the checks
// CreateCluster, UpgradeTalos, and UpgradeKubernetes perform.
func (h *VersionHandler) CheckVersions(ctx context.Context, req *connect.Request[sigilsv1.CheckVersionsRequest]) (*connect.Response[sigilsv1.CheckVersionsResponse], error) {
	m := req.Msg
	talos, k8s := m.GetTalosVersion(), m.GetKubernetesVersion()
	curTalos, curK8s := m.GetCurrentTalosVersion(), m.GetCurrentKubernetesVersion()
	checker := h.catalog.Checker()

	type planned struct {
		check      versions.Check
		talos, k8s string
		run        func() error
	}
	var checks []planned
	if talos != "" && k8s != "" {
		checks = append(checks, planned{versions.CheckNamePair, talos, k8s, func() error {
			if err := checker.CheckPair(versions.CheckNamePair, talos, k8s); err != nil {
				return err
			}
			if err := h.catalog.CheckKnown(ctx, versions.CheckNamePair, store.ReleaseKindTalos, talos); err != nil {
				return checker.Observe(err)
			}
			return checker.Observe(h.catalog.CheckKnown(ctx, versions.CheckNamePair, store.ReleaseKindKubernetes, k8s))
		}})
	}
	if talos != "" && curTalos != "" {
		clusterK8s := curK8s
		if clusterK8s == "" {
			clusterK8s = k8s
		}
		checks = append(checks, planned{versions.CheckNameTalosUpgrade, talos, clusterK8s, func() error {
			if err := checker.CheckTalosUpgrade(curTalos, talos, clusterK8s); err != nil {
				return err
			}
			return checker.Observe(h.catalog.CheckKnown(ctx, versions.CheckNameTalosUpgrade, store.ReleaseKindTalos, talos))
		}})
	}
	if k8s != "" && curK8s != "" {
		clusterTalos := curTalos
		if clusterTalos == "" {
			clusterTalos = talos
		}
		checks = append(checks, planned{versions.CheckNameK8sUpgrade, clusterTalos, k8s, func() error {
			if clusterTalos == "" {
				return &versions.CheckError{Check: versions.CheckNameK8sUpgrade, Reason: versions.ReasonInvalidVersion,
					Message: "a Kubernetes upgrade check needs the cluster's Talos version (current_talos_version or talos_version)"}
			}
			if err := checker.CheckKubernetesUpgrade(clusterTalos, curK8s, k8s); err != nil {
				return err
			}
			return checker.Observe(h.catalog.CheckKnown(ctx, versions.CheckNameK8sUpgrade, store.ReleaseKindKubernetes, k8s))
		}})
	}
	if len(checks) == 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New(
			"nothing to check: set talos_version and kubernetes_version for a pair check, or a target plus current_talos_version / current_kubernetes_version for an upgrade check"))
	}

	resp := &sigilsv1.CheckVersionsResponse{Ok: true}
	for _, c := range checks {
		res := &sigilsv1.VersionCheckResult{Check: string(c.check), Ok: true, TalosVersion: c.talos, KubernetesVersion: c.k8s}
		if err := c.run(); err != nil {
			ce, ok := errors.AsType[*versions.CheckError](err)
			if !ok {
				return nil, toConnectErr(err)
			}
			res.Ok, res.Reason, res.Message = false, string(ce.Reason), ce.Message
			resp.Ok = false
		}
		resp.Results = append(resp.Results, res)
	}
	return connect.NewResponse(resp), nil
}

// GetDefaultVersions handles the GetDefaultVersions ConnectRPC method.
func (h *VersionHandler) GetDefaultVersions(ctx context.Context, _ *connect.Request[sigilsv1.GetDefaultVersionsRequest]) (*connect.Response[sigilsv1.GetDefaultVersionsResponse], error) {
	res, err := h.catalog.ResolveDefault(ctx)
	if err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.GetDefaultVersionsResponse{Defaults: protoVersionDefaults(res)}), nil
}

// SetDefaultVersions handles the SetDefaultVersions ConnectRPC method (admin; audited by policy).
func (h *VersionHandler) SetDefaultVersions(ctx context.Context, req *connect.Request[sigilsv1.SetDefaultVersionsRequest]) (*connect.Response[sigilsv1.SetDefaultVersionsResponse], error) {
	var mode string
	switch req.Msg.GetMode() {
	case sigilsv1.VersionDefaultMode_VERSION_DEFAULT_MODE_LATEST:
		mode = store.VersionDefaultModeLatest
	case sigilsv1.VersionDefaultMode_VERSION_DEFAULT_MODE_PINNED:
		mode = store.VersionDefaultModePinned
	default:
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("mode must be VERSION_DEFAULT_MODE_LATEST or VERSION_DEFAULT_MODE_PINNED"))
	}
	res, err := h.catalog.SetDefaults(ctx, mode, req.Msg.GetTalosVersion(), req.Msg.GetKubernetesVersion(), principalName(ctx))
	if err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.SetDefaultVersionsResponse{Defaults: protoVersionDefaults(res)}), nil
}

// AddRelease handles the AddRelease ConnectRPC method (admin; audited by policy).
func (h *VersionHandler) AddRelease(ctx context.Context, req *connect.Request[sigilsv1.AddReleaseRequest]) (*connect.Response[sigilsv1.AddReleaseResponse], error) {
	var kind string
	switch req.Msg.GetKind() {
	case sigilsv1.ReleaseKind_RELEASE_KIND_TALOS:
		kind = store.ReleaseKindTalos
	case sigilsv1.ReleaseKind_RELEASE_KIND_KUBERNETES:
		kind = store.ReleaseKindKubernetes
	default:
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("kind must be RELEASE_KIND_TALOS or RELEASE_KIND_KUBERNETES"))
	}
	var releasedAt *time.Time
	if req.Msg.GetReleasedAt() != nil {
		t := req.Msg.GetReleasedAt().AsTime()
		releasedAt = &t
	}
	r, added, err := h.catalog.AddRelease(ctx, kind, req.Msg.GetVersion(), releasedAt)
	if err != nil {
		return nil, toConnectErr(err)
	}
	resp := &sigilsv1.AddReleaseResponse{Added: added}
	if kind == store.ReleaseKindTalos {
		resp.TalosRelease = protoTalosRelease(catalog.TalosInfo(r))
	} else {
		resp.KubernetesRelease = protoKubernetesRelease(catalog.KubernetesInfo(r))
	}
	return connect.NewResponse(resp), nil
}

func principalName(ctx context.Context) string {
	p, ok := auth.PrincipalFromContext(ctx)
	if !ok || p == nil {
		return ""
	}
	if p.Email != "" {
		return p.Email
	}
	if p.Issuer != "" {
		return fmt.Sprintf("%s/%s", p.Issuer, p.Subject)
	}
	return p.Subject
}

func protoSdkInfo() *sigilsv1.VersionSdkInfo {
	info := &sigilsv1.VersionSdkInfo{SdkVersion: versions.SDKVersion(), TalosCeiling: versions.Ceiling().String()}
	for _, m := range versions.SupportedTalosMinors() {
		info.SupportedTalosMinors = append(info.SupportedTalosMinors, m.String())
	}
	return info
}

func optionalTimestamp(t *time.Time) *timestamppb.Timestamp {
	if t == nil {
		return nil
	}
	return timestamppb.New(*t)
}

func protoTalosRelease(r catalog.TalosReleaseInfo) *sigilsv1.TalosRelease {
	out := &sigilsv1.TalosRelease{
		Version:            r.Version,
		Minor:              r.Minor,
		Source:             r.Source,
		ReleasedAt:         optionalTimestamp(r.ReleasedAt),
		DiscoveredAt:       timestamppb.New(r.DiscoveredAt),
		Supported:          r.Supported,
		NeedsSigilsUpgrade: r.NeedsSigilsUpgrade,
		ArtifactsSyncedAt:  optionalTimestamp(r.ArtifactsSyncedAt),
	}
	if r.KubernetesRange != nil {
		out.KubernetesRange = &sigilsv1.KubernetesRange{MinMinor: r.KubernetesRange.Min.String(), MaxMinor: r.KubernetesRange.Max.String()}
	}
	return out
}

func protoKubernetesRelease(r catalog.KubernetesReleaseInfo) *sigilsv1.KubernetesRelease {
	out := &sigilsv1.KubernetesRelease{
		Version:      r.Version,
		Minor:        r.Minor,
		Source:       r.Source,
		ReleasedAt:   optionalTimestamp(r.ReleasedAt),
		DiscoveredAt: timestamppb.New(r.DiscoveredAt),
	}
	for _, m := range r.SupportedTalosMinors {
		out.SupportedTalosMinors = append(out.SupportedTalosMinors, m.String())
	}
	return out
}

func protoVersionDefaults(r *catalog.ResolvedDefaults) *sigilsv1.VersionDefaults {
	if r == nil {
		return nil
	}
	out := &sigilsv1.VersionDefaults{
		TalosVersion:      r.Pair.Talos,
		KubernetesVersion: r.Pair.Kubernetes,
		Valid:             r.Valid(),
		UpdatedBy:         r.Stored.UpdatedBy,
	}
	if !r.Stored.UpdatedAt.IsZero() {
		out.UpdatedAt = timestamppb.New(r.Stored.UpdatedAt)
	}
	switch r.Stored.Mode {
	case store.VersionDefaultModePinned:
		out.Mode = sigilsv1.VersionDefaultMode_VERSION_DEFAULT_MODE_PINNED
		out.PinnedTalosVersion = r.Stored.TalosVersion
		out.PinnedKubernetesVersion = r.Stored.KubernetesVersion
	default:
		out.Mode = sigilsv1.VersionDefaultMode_VERSION_DEFAULT_MODE_LATEST
	}
	if r.Err != nil {
		out.Error = r.Err.Error()
		if ce, ok := errors.AsType[*versions.CheckError](r.Err); ok {
			out.ErrorReason = string(ce.Reason)
		}
	}
	return out
}
