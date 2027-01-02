package catalog

import (
	"context"
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/siderolabs/talos/pkg/machinery/constants"

	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/versions"
)

type rel struct{ kind, version, source string }

func talosRel(v, src string) rel { return rel{store.ReleaseKindTalos, v, src} }
func k8sRel(v, src string) rel   { return rel{store.ReleaseKindKubernetes, v, src} }

func seedReleases(t *testing.T, s store.Store, rels ...rel) {
	t.Helper()
	for _, r := range rels {
		row, err := NewRelease(r.kind, r.version, r.source)
		if err != nil {
			t.Fatalf("NewRelease %s: %v", r.version, err)
		}
		if _, err := s.InsertRelease(context.Background(), row); err != nil {
			t.Fatalf("InsertRelease %s: %v", r.version, err)
		}
	}
}

func sdkPair(t *testing.T) Pair {
	t.Helper()
	talos, err := versions.Canonical(versions.SDKVersion())
	if err != nil {
		t.Fatal(err)
	}
	k8s, err := versions.Canonical(constants.DefaultKubernetesVersion)
	if err != nil {
		t.Fatal(err)
	}
	return Pair{Talos: talos, Kubernetes: k8s}
}

func wantReason(t *testing.T, err error, reason versions.Reason, msg string) {
	t.Helper()
	var ce *versions.CheckError
	if !errors.As(err, &ce) {
		t.Fatalf("expected *versions.CheckError (%s), got %v", reason, err)
	}
	if ce.Reason != reason || !strings.Contains(ce.Message, msg) {
		t.Fatalf("got %s %q; want %s containing %q", ce.Reason, ce.Message, reason, msg)
	}
}

func TestResolveDefault(t *testing.T) {
	tests := []struct {
		name      string
		releases  []rel
		defaults  *store.VersionDefaults
		want      Pair
		useSDK    bool
		wantValid bool
		wantErr   versions.Reason
	}{
		{
			name:      "empty inventory falls back to the SDK seed pair",
			useSDK:    true,
			wantValid: true,
		},
		{
			name: "latest picks newest talos at or below the ceiling and newest compatible k8s",
			releases: []rel{
				talosRel("v1.13.5", "sync"), talosRel("v1.14.2", "sync"), talosRel("v1.15.0", "sync"),
				k8sRel("v1.36.2", "sync"), k8sRel("v1.37.9", "sync"), k8sRel("v1.38.0", "sync"),
			},
			want:      Pair{Talos: "v1.14.9", Kubernetes: "v1.37.9"}, // SDK tag v1.14.9 is an implicit candidate
			wantValid: true,
		},
		{
			name:      "latest skips pre-releases",
			releases:  []rel{talosRel("v1.14.99-beta.0", "manual"), k8sRel("v1.37.50-rc.1", "manual")},
			useSDK:    true,
			wantValid: true,
		},
		{
			name:      "pinned pair is used as stored",
			defaults:  &store.VersionDefaults{Mode: store.VersionDefaultModePinned, TalosVersion: "v1.13.5", KubernetesVersion: "v1.35.0"},
			want:      Pair{Talos: "v1.13.5", Kubernetes: "v1.35.0"},
			wantValid: true,
		},
		{
			name:     "stale pin fails loudly instead of falling back",
			defaults: &store.VersionDefaults{Mode: store.VersionDefaultModePinned, TalosVersion: "v1.14.9", KubernetesVersion: "v1.31.0"},
			want:     Pair{Talos: "v1.14.9", Kubernetes: "v1.31.0"},
			wantErr:  versions.ReasonK8sOutOfRange,
		},
		{
			name:     "pin above the ceiling is invalid",
			defaults: &store.VersionDefaults{Mode: store.VersionDefaultModePinned, TalosVersion: "v1.15.0", KubernetesVersion: "v1.37.0"},
			want:     Pair{Talos: "v1.15.0", Kubernetes: "v1.37.0"},
			wantErr:  versions.ReasonAboveCeiling,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			s := openStore(t)
			seedReleases(t, s, tt.releases...)
			if tt.defaults != nil {
				if err := s.SetVersionDefaults(ctx, tt.defaults); err != nil {
					t.Fatal(err)
				}
			}
			res, err := New(s, nil, nil).ResolveDefault(ctx)
			if err != nil {
				t.Fatalf("ResolveDefault: %v", err)
			}
			want := tt.want
			if tt.useSDK {
				want = sdkPair(t)
			}
			if res.Pair != want {
				t.Errorf("pair = %+v, want %+v", res.Pair, want)
			}
			if res.Valid() != tt.wantValid {
				t.Errorf("Valid() = %v, want %v (err %v)", res.Valid(), tt.wantValid, res.Err)
			}
			if tt.wantErr != "" {
				wantReason(t, res.Err, tt.wantErr, "")
			}
		})
	}
}

func TestResolveClusterVersions(t *testing.T) {
	synced := []rel{
		talosRel("v1.13.5", "sync"), talosRel("v1.14.2", "sync"), talosRel("v1.14.9", "sync"), talosRel("v1.15.0", "sync"),
		k8sRel("v1.35.4", "sync"), k8sRel("v1.36.2", "sync"), k8sRel("v1.37.1", "sync"),
	}
	tests := []struct {
		name     string
		releases []rel
		defaults *store.VersionDefaults
		talos    string
		k8s      string
		want     Pair
		wantErr  versions.Reason
		errMsg   string
		wantCode connect.Code
	}{
		{name: "both given and normalized", releases: synced, talos: "1.14.2", k8s: "1.36.2", want: Pair{"v1.14.2", "v1.36.2"}},
		{name: "both empty uses latest default", releases: synced, want: Pair{"v1.14.9", "v1.37.1"}},
		{
			name: "both empty uses pinned default", releases: synced,
			defaults: &store.VersionDefaults{Mode: store.VersionDefaultModePinned, TalosVersion: "v1.13.5", KubernetesVersion: "v1.35.4"},
			want:     Pair{"v1.13.5", "v1.35.4"},
		},
		{
			name: "both empty with stale pin fails", releases: synced,
			defaults: &store.VersionDefaults{Mode: store.VersionDefaultModePinned, TalosVersion: "v1.13.5", KubernetesVersion: "v1.37.1"},
			wantErr:  versions.ReasonK8sOutOfRange, errMsg: "default version pair (pinned mode) is not usable",
			wantCode: connect.CodeFailedPrecondition, // server policy, not caller input
		},
		{name: "only talos picks newest compatible k8s", releases: synced, talos: "v1.13.5", want: Pair{"v1.13.5", "v1.36.2"}},
		{name: "only k8s picks newest talos supporting it", releases: synced, k8s: "v1.37.1", want: Pair{"v1.14.9", "v1.37.1"}},
		{name: "only k8s skips talos above the ceiling", releases: synced, k8s: "v1.35.4", want: Pair{"v1.14.9", "v1.35.4"}},
		{
			name: "only talos above ceiling", releases: synced, talos: "v1.15.0",
			wantErr: versions.ReasonAboveCeiling, errMsg: "requires a Sigils release",
		},
		{
			name: "only k8s with no supporting talos", releases: synced, k8s: "v1.30.0",
			wantErr: versions.ReasonK8sOutOfRange, errMsg: "no known Talos release",
		},
		{
			name: "unsupported pair", releases: synced, talos: "v1.14.9", k8s: "v1.31.0",
			wantErr: versions.ReasonK8sOutOfRange, errMsg: "supports Kubernetes v1.32–v1.37",
		},
		{
			name: "unknown patch in a synced minor", releases: synced, talos: "v1.14.99", k8s: "v1.37.1",
			wantErr: versions.ReasonUnknownRelease, errMsg: "Talos v1.14.99 is not a known release",
		},
		{
			name: "unknown k8s patch in a synced minor", releases: synced, talos: "v1.14.9", k8s: "v1.37.77",
			wantErr: versions.ReasonUnknownRelease, errMsg: "Kubernetes v1.37.77",
		},
		{
			name:     "unknown patch accepted when the minor is seed or manual only",
			releases: []rel{talosRel("v1.14.9", "seed"), k8sRel("v1.37.1", "manual")},
			talos:    "v1.14.3", k8s: "v1.37.4",
			want: Pair{"v1.14.3", "v1.37.4"},
		},
		{
			name: "invalid version", releases: synced, talos: "v1.14", k8s: "v1.37.1",
			wantErr: versions.ReasonInvalidVersion, errMsg: "invalid Talos version",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			s := openStore(t)
			seedReleases(t, s, tt.releases...)
			if tt.defaults != nil {
				if err := s.SetVersionDefaults(ctx, tt.defaults); err != nil {
					t.Fatal(err)
				}
			}
			reg := prometheus.NewRegistry()
			vm := versions.NewMetrics(reg)
			got, err := New(s, versions.NewChecker(vm), nil).ResolveClusterVersions(ctx, tt.talos, tt.k8s)
			if tt.wantErr != "" {
				wantReason(t, err, tt.wantErr, tt.errMsg)
				var ce *versions.CheckError
				if errors.As(err, &ce) && tt.wantCode != 0 && ce.Code() != tt.wantCode {
					t.Errorf("code = %v, want %v", ce.Code(), tt.wantCode)
				}
				if n := testutil.CollectAndCount(reg, "sigils_version_check_rejections_total"); n != 1 {
					t.Errorf("rejection series = %d, want 1", n)
				}
				return
			}
			if err != nil {
				t.Fatalf("ResolveClusterVersions: %v", err)
			}
			if got != tt.want {
				t.Fatalf("pair = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestResolveClusterVersionsRaisesDefaultInvalid(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	seedReleases(t, s, talosRel("v1.13.5", "sync"), k8sRel("v1.37.1", "sync"))
	m := NewMetrics(prometheus.NewRegistry())
	c := New(s, versions.NewChecker(nil), m)
	if _, err := c.Refresh(ctx, ""); err != nil {
		t.Fatal(err)
	}
	// The pin goes stale after startup (e.g. written by another replica); the next
	// defaulted create must fail and flip the gauge on this replica too.
	if err := s.SetVersionDefaults(ctx, &store.VersionDefaults{
		Mode: store.VersionDefaultModePinned, TalosVersion: "v1.13.5", KubernetesVersion: "v1.37.1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ResolveClusterVersions(ctx, "", ""); err == nil {
		t.Fatal("ResolveClusterVersions with a stale pin succeeded")
	}
	if got := testutil.ToFloat64(m.defaultInvalid); got != 1 {
		t.Errorf("default_invalid = %v, want 1", got)
	}
}

// TestPinnedDefaultGetsInventoryCheck pins a patch before sync knows its minor, then
// discovers a sibling: the pin must now fail exactly as an explicit request would.
func TestPinnedDefaultGetsInventoryCheck(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	seedReleases(t, s, k8sRel("v1.37.1", "sync"))
	m := NewMetrics(prometheus.NewRegistry())
	c := New(s, versions.NewChecker(nil), m)
	if _, err := c.SetDefaults(ctx, store.VersionDefaultModePinned, "v1.14.99", "v1.37.1", "admin"); err != nil {
		t.Fatalf("pin before sync: %v", err)
	}
	seedReleases(t, s, talosRel("v1.14.10", "sync"))

	_, explicitErr := c.ResolveClusterVersions(ctx, "v1.14.99", "v1.37.1")
	_, defaultErr := c.ResolveClusterVersions(ctx, "", "")
	for name, err := range map[string]error{"explicit": explicitErr, "default": defaultErr} {
		ce, ok := errors.AsType[*versions.CheckError](err)
		if !ok || ce.Code() != connect.CodeFailedPrecondition {
			t.Errorf("%s: err = %v, want FailedPrecondition CheckError", name, err)
		}
	}
	if ce, _ := errors.AsType[*versions.CheckError](defaultErr); ce == nil || !ce.InvalidDefault {
		t.Errorf("default: InvalidDefault not set: %v", defaultErr)
	}
	if got := testutil.ToFloat64(m.defaultInvalid); got != 1 {
		t.Errorf("default_invalid = %v, want 1", got)
	}
}

func TestSetDefaultsAndMetrics(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	seedReleases(t, s,
		talosRel("v1.14.9", "sync"), talosRel("v1.13.5", "sync"),
		k8sRel("v1.36.2", "sync"), k8sRel("v1.37.1", "sync"))
	reg := prometheus.NewRegistry()
	m := NewMetrics(reg)
	c := New(s, versions.NewChecker(nil), m)

	seeded, err := Seed(ctx, s, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.NoteSeed(ctx, seeded); err != nil {
		t.Fatal(err)
	}
	if got := testutil.ToFloat64(m.defaultChanges.WithLabelValues("latest", CauseSeed)); got != 1 {
		t.Errorf("seed changes = %v, want 1", got)
	}
	if got := testutil.ToFloat64(m.defaultInfo.WithLabelValues("latest", "v1.14.9", "v1.37.1")); got != 1 {
		t.Errorf("default_info for latest pair = %v, want 1", got)
	}

	tests := []struct {
		name      string
		mode      string
		talos     string
		k8s       string
		wantErr   error
		wantPair  Pair
		wantMode  string
		wantInfos int
	}{
		{name: "pin a supported pair", mode: store.VersionDefaultModePinned, talos: "v1.13.5", k8s: "v1.36.2", wantPair: Pair{"v1.13.5", "v1.36.2"}, wantMode: "pinned"},
		{name: "pin needs both versions", mode: store.VersionDefaultModePinned, talos: "v1.13.5", wantErr: store.ErrInvalidArgument},
		{name: "latest rejects versions", mode: store.VersionDefaultModeLatest, talos: "v1.13.5", wantErr: store.ErrInvalidArgument},
		{name: "unknown mode", mode: "newest", wantErr: store.ErrInvalidArgument},
		{name: "back to latest", mode: store.VersionDefaultModeLatest, wantPair: Pair{"v1.14.9", "v1.37.1"}, wantMode: "latest"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := c.SetDefaults(ctx, tt.mode, tt.talos, tt.k8s, "alice")
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("SetDefaults = %v, want %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("SetDefaults: %v", err)
			}
			if res.Pair != tt.wantPair || res.Stored.Mode != tt.wantMode || res.Stored.UpdatedBy != "alice" {
				t.Fatalf("SetDefaults = %+v", res)
			}
			if got := testutil.ToFloat64(m.defaultInfo.WithLabelValues(tt.wantMode, tt.wantPair.Talos, tt.wantPair.Kubernetes)); got != 1 {
				t.Errorf("default_info = %v, want 1", got)
			}
			if n := testutil.CollectAndCount(reg, "sigils_version_default_info"); n != 1 {
				t.Errorf("default_info series = %d, want exactly 1", n)
			}
		})
	}

	// Pin a rejected pair: nothing changes.
	if _, err := c.SetDefaults(ctx, store.VersionDefaultModePinned, "v1.14.9", "v1.31.0", "alice"); err == nil {
		t.Fatal("pinning an unsupported pair succeeded")
	}
	if got := testutil.ToFloat64(m.defaultChanges.WithLabelValues("pinned", CauseAPI)); got != 1 {
		t.Errorf("api changes (pinned) = %v, want 1", got)
	}

	// A stale pin (as after an SDK bump) raises default_invalid on refresh.
	if err := s.SetVersionDefaults(ctx, &store.VersionDefaults{Mode: store.VersionDefaultModePinned, TalosVersion: "v1.14.9", KubernetesVersion: "v1.31.0"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Refresh(ctx, CauseSync); err != nil {
		t.Fatal(err)
	}
	if got := testutil.ToFloat64(m.defaultInvalid); got != 1 {
		t.Errorf("default_invalid = %v, want 1", got)
	}

	// Latest moves forward when a newer release appears; the change is counted with its cause.
	if _, err := c.SetDefaults(ctx, store.VersionDefaultModeLatest, "", "", "alice"); err != nil {
		t.Fatal(err)
	}
	seedReleases(t, s, k8sRel("v1.37.4", "sync"))
	res, err := c.Refresh(ctx, CauseSync)
	if err != nil {
		t.Fatal(err)
	}
	if res.Pair != (Pair{"v1.14.9", "v1.37.4"}) {
		t.Fatalf("latest after sync = %+v", res.Pair)
	}
	if got := testutil.ToFloat64(m.defaultChanges.WithLabelValues("latest", CauseSync)); got != 1 {
		t.Errorf("sync changes = %v, want 1", got)
	}
	if got := testutil.ToFloat64(m.defaultInvalid); got != 0 {
		t.Errorf("default_invalid = %v, want 0", got)
	}
}

func TestListAnnotatesSDKSupport(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	seedReleases(t, s, talosRel("v1.15.0", "sync"), talosRel("v1.14.9", "seed"), k8sRel("v1.37.1", "seed"), k8sRel("v1.31.2", "sync"))
	l, err := New(s, nil, nil).List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.NeedsSigilsUpgrade) != 1 || l.NeedsSigilsUpgrade[0] != "v1.15.0" {
		t.Errorf("NeedsSigilsUpgrade = %v", l.NeedsSigilsUpgrade)
	}
	if l.Talos[0].Version != "v1.15.0" || l.Talos[0].Supported || !l.Talos[0].NeedsSigilsUpgrade {
		t.Errorf("above-ceiling release = %+v", l.Talos[0])
	}
	if !l.Talos[1].Supported || l.Talos[1].KubernetesRange == nil || l.Talos[1].KubernetesRange.String() != "v1.32–v1.37" {
		t.Errorf("supported release = %+v", l.Talos[1])
	}
	var minors []string
	for _, m := range l.Kubernetes[1].SupportedTalosMinors {
		minors = append(minors, m.String())
	}
	if got := strings.Join(minors, ","); got != "v1.8,v1.9,v1.10,v1.11,v1.12,v1.13" {
		t.Errorf("v1.31.2 supported Talos minors = %s", got)
	}
	if !l.Defaults.Valid() {
		t.Errorf("default not valid: %v", l.Defaults.Err)
	}
}

func TestCatalogErrorsWrapCause(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	if err := s.SetVersionDefaults(ctx, &store.VersionDefaults{Mode: store.VersionDefaultModePinned, TalosVersion: "v1.14.9", KubernetesVersion: "v1.31.0"}); err != nil {
		t.Fatal(err)
	}
	c := New(s, nil, nil)
	tests := []struct {
		name  string
		talos string
		k8s   string
		check func(t *testing.T, cause error)
	}{
		{name: "stale pin wraps the SDK pair rejection", check: func(t *testing.T, cause error) {
			var inner *versions.CheckError
			if !errors.As(cause, &inner) || inner.Reason != versions.ReasonK8sOutOfRange {
				t.Fatalf("cause = %v, want the k8s_out_of_range pair rejection", cause)
			}
		}},
		{name: "invalid version wraps the parse error", talos: "v1.14", k8s: "v1.37.1", check: func(t *testing.T, cause error) {
			if cause == nil || errors.As(cause, new(*versions.CheckError)) {
				t.Fatalf("cause = %v, want the underlying parse error", cause)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := c.ResolveClusterVersions(ctx, tt.talos, tt.k8s)
			if err == nil {
				t.Fatal("expected an error")
			}
			tt.check(t, errors.Unwrap(err))
		})
	}
}
