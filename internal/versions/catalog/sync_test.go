package catalog

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/versions"
)

// fakeUpstream serves every sync source from one httptest server. Each route can be overridden
// with a status code or a raw body to simulate outages, rate limiting, and malformed payloads.
type fakeUpstream struct {
	mu       sync.Mutex
	status   map[string]int
	body     map[string]string
	requests map[string]int
	srv      *httptest.Server
}

func newFakeUpstream(t *testing.T) *fakeUpstream {
	t.Helper()
	f := &fakeUpstream{status: map[string]int{}, body: map[string]string{}, requests: map[string]int{}}
	mustJSON := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	// Defaults: a healthy world where Talos 1.15.0 exists upstream but is above this build's ceiling.
	f.body["/factory/versions"] = mustJSON([]string{"v1.12.9", "v1.13.5", "v1.14.8", "v1.14.9", "v1.14.10", "v1.15.0", "v1.15.0-alpha.1", "v1.9.0"})
	f.body["/factory/version/*/extensions/official"] = mustJSON([]map[string]string{{"name": "siderolabs/iscsi-tools", "ref": "ghcr.io/siderolabs/iscsi-tools:v0.2.0", "digest": "sha256:aa"}})
	f.body["/factory/version/*/overlays/official"] = mustJSON([]map[string]string{{"name": "rpi_generic", "image": "ghcr.io/siderolabs/sbc-raspberrypi:v0.1.0"}})
	f.body["/github/repos/siderolabs/talos/releases"] = mustJSON([]map[string]any{
		{"tag_name": "v1.14.9", "published_at": "2026-12-01T00:00:00Z"},
		{"tag_name": "v1.14.11", "published_at": "2026-12-20T00:00:00Z"},
		{"tag_name": "v1.15.0-beta.0", "prerelease": true},
	})
	f.body["/ghcr/token"] = `{"token":"anon"}`
	f.body["/ghcr/v2/siderolabs/kubelet/tags/list"] = mustJSON(map[string]any{"tags": []string{"v1.29.0", "v1.35.4", "v1.36.2", "v1.37.0", "v1.37.2", "v1.38.0", "v1.37.3-rc.0"}})
	f.body["/ghcr/v2/siderolabs/kubelet/tags/list?page=2"] = mustJSON(map[string]any{"tags": []string{"v1.36.5"}})
	f.body["/dl/release/stable-1.37.txt"] = "v1.37.4\n"
	f.body["/dl/release/stable-1.36.txt"] = "v1.36.6\n"
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeUpstream) route(r *http.Request) string {
	p := r.URL.Path
	if strings.HasPrefix(p, "/factory/version/") {
		parts := strings.Split(p, "/")
		if len(parts) == 6 {
			parts[3] = "*"
			return strings.Join(parts, "/")
		}
	}
	if p == "/ghcr/v2/siderolabs/kubelet/tags/list" && r.URL.Query().Get("page") == "2" {
		return p + "?page=2"
	}
	return p
}

func (f *fakeUpstream) serve(w http.ResponseWriter, r *http.Request) {
	key := f.route(r)
	f.mu.Lock()
	f.requests[key]++
	status, body := f.status[key], f.body[key]
	f.mu.Unlock()
	if key == "/ghcr/v2/siderolabs/kubelet/tags/list" && r.Header.Get("Authorization") != "Bearer anon" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if key == "/ghcr/v2/siderolabs/kubelet/tags/list" {
		w.Header().Set("Link", `</ghcr/v2/siderolabs/kubelet/tags/list?n=1000&page=2>; rel="next"`)
	}
	if status != 0 {
		w.WriteHeader(status)
		return
	}
	if body == "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	_, _ = fmt.Fprint(w, body)
}

func (f *fakeUpstream) set(key string, status int, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status[key] = status
	if body != "" {
		f.body[key] = body
	}
}

func (f *fakeUpstream) config() SyncConfig {
	return SyncConfig{
		Bootstrap:          true,
		ImageFactoryURL:    f.srv.URL + "/factory",
		GitHubAPIURL:       f.srv.URL + "/github",
		KubeletRegistryURL: f.srv.URL + "/ghcr",
		DLK8sURL:           f.srv.URL + "/dl",
		RequestTimeout:     5 * time.Second,
		HTTPClient:         f.srv.Client(),
	}
}

type syncFixture struct {
	st      store.Store
	cat     *Catalog
	syncer  *Syncer
	metrics *Metrics
	reg     *prometheus.Registry
	audits  []*store.AuditEvent
	up      *fakeUpstream
}

func newSyncFixture(t *testing.T, mutate func(*SyncConfig)) *syncFixture {
	t.Helper()
	fx := &syncFixture{st: openStore(t), reg: prometheus.NewRegistry(), up: newFakeUpstream(t)}
	if _, err := Seed(context.Background(), fx.st, nil); err != nil {
		t.Fatal(err)
	}
	fx.metrics = NewMetrics(fx.reg)
	fx.cat = New(fx.st, versions.NewChecker(nil), fx.metrics)
	cfg := fx.up.config()
	if mutate != nil {
		mutate(&cfg)
	}
	fx.syncer = NewSyncer(fx.cat, cfg, fx.metrics, nil, func(_ context.Context, ev *store.AuditEvent) error {
		fx.audits = append(fx.audits, ev)
		return nil
	})
	return fx
}

func (fx *syncFixture) counter(t *testing.T, c *prometheus.CounterVec, labels ...string) float64 {
	t.Helper()
	return testutil.ToFloat64(c.WithLabelValues(labels...))
}

func (fx *syncFixture) has(t *testing.T, kind, version string) bool {
	t.Helper()
	_, err := fx.st.GetRelease(context.Background(), kind, version)
	return err == nil
}

func runBySource(res *SyncResult) map[string]SyncRun {
	out := map[string]SyncRun{}
	for _, r := range res.Runs {
		out[r.Source] = r
	}
	return out
}

func TestSyncHealthyUpstreams(t *testing.T) {
	ctx := context.Background()
	fx := newSyncFixture(t, nil)
	res, err := fx.syncer.Sync(ctx, TriggerSchedule, false)
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	runs := runBySource(res)
	if len(runs) != 2 || runs[SourceImageFactory].Result != store.SyncResultSuccess || runs[SourceKubeletRegistry].Result != store.SyncResultSuccess {
		t.Fatalf("runs = %+v", res.Runs)
	}

	tests := []struct {
		kind, version string
		want          bool
	}{
		{store.ReleaseKindTalos, "v1.14.10", true},
		{store.ReleaseKindTalos, "v1.12.9", true},          // ceiling-2 is tracked
		{store.ReleaseKindTalos, "v1.15.0", true},          // above ceiling: recorded, never usable
		{store.ReleaseKindTalos, "v1.9.0", false},          // too old to track
		{store.ReleaseKindTalos, "v1.15.0-alpha.1", false}, // pre-releases skipped
		{store.ReleaseKindKubernetes, "v1.37.2", true},
		{store.ReleaseKindKubernetes, "v1.36.5", true}, // second registry page
		{store.ReleaseKindKubernetes, "v1.38.0", true}, // above every supported range
		{store.ReleaseKindKubernetes, "v1.29.0", false},
		{store.ReleaseKindKubernetes, "v1.37.3-rc.0", false},
	}
	for _, tt := range tests {
		t.Run(tt.kind+" "+tt.version, func(t *testing.T) {
			if got := fx.has(t, tt.kind, tt.version); got != tt.want {
				t.Fatalf("inventory has %s %s = %v, want %v", tt.kind, tt.version, got, tt.want)
			}
		})
	}
	if runs[SourceImageFactory].AboveCeilingCount != 1 || runs[SourceKubeletRegistry].AboveCeilingCount != 1 {
		t.Errorf("above-ceiling counts = %d/%d, want 1/1", runs[SourceImageFactory].AboveCeilingCount, runs[SourceKubeletRegistry].AboveCeilingCount)
	}

	// Latest default advanced to the newest supported pair and the change was audited.
	if !res.DefaultChanged || res.Defaults.Pair != (Pair{"v1.14.10", "v1.37.2"}) {
		t.Fatalf("default = %+v changed=%v", res.Defaults.Pair, res.DefaultChanged)
	}
	if len(fx.audits) != 1 || fx.audits[0].Subject != SyncPrincipal || fx.audits[0].Detail["talos_version"] != "v1.14.10" {
		t.Fatalf("audits = %+v", fx.audits)
	}

	// Image Factory data stored for supported releases only.
	arts, err := fx.st.ListTalosReleaseArtifacts(ctx, "v1.14.10")
	if err != nil || len(arts) != 2 {
		t.Fatalf("artifacts for v1.14.10 = %+v, %v", arts, err)
	}
	if a, _ := fx.st.ListTalosReleaseArtifacts(ctx, "v1.15.0"); len(a) != 0 {
		t.Errorf("above-ceiling release got artifacts: %+v", a)
	}

	// Metrics.
	checks := []struct {
		name string
		got  float64
		want float64
	}{
		{"runs image_factory success", fx.counter(t, fx.metrics.syncRuns, SourceImageFactory, TriggerSchedule, "success"), 1},
		{"runs kubelet_registry success", fx.counter(t, fx.metrics.syncRuns, SourceKubeletRegistry, TriggerSchedule, "success"), 1},
		{"discovered talos", fx.counter(t, fx.metrics.discovered, MetricKindTalos, SourceImageFactory), 5}, // 1.12.9, 1.13.5, 1.14.8, 1.14.10, 1.15.0 (1.14.9 seeded)
		{"discovered schematic", fx.counter(t, fx.metrics.discovered, MetricKindSchematic, SourceImageFactory), 5},
		{"http 200 factory", fx.counter(t, fx.metrics.upstreamHTTP, SourceImageFactory, "200"), 11},
		{"default change sync", fx.counter(t, fx.metrics.defaultChanges, "latest", CauseSync), 0}, // first refresh in process only primes
		{"above ceiling talos gauge", testutil.ToFloat64(fx.metrics.aboveCeiling.WithLabelValues("talos")), 1},
		{"above ceiling k8s gauge", testutil.ToFloat64(fx.metrics.aboveCeiling.WithLabelValues("kubernetes")), 1},
		{"known talos seed", testutil.ToFloat64(fx.metrics.known.WithLabelValues("talos", "seed")), 1},
		{"known talos sync", testutil.ToFloat64(fx.metrics.known.WithLabelValues("talos", "sync")), 5},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %v, want %v", c.name, c.got, c.want)
		}
	}
	if ts := testutil.ToFloat64(fx.metrics.syncLastSuccess.WithLabelValues(SourceImageFactory)); ts <= 0 {
		t.Errorf("last_success_timestamp not set: %v", ts)
	}

	// A second sync is idempotent: nothing new, no new artifact fetches, default unchanged.
	beforeArtifactReqs := fx.up.requests["/factory/version/*/extensions/official"]
	res2, err := fx.syncer.Sync(ctx, TriggerManual, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res2.Runs {
		if r.AddedCount != 0 || r.Result != store.SyncResultSuccess {
			t.Errorf("second run %s = %+v, want success with nothing added", r.Source, r.VersionSyncRun)
		}
	}
	if res2.DefaultChanged || fx.up.requests["/factory/version/*/extensions/official"] != beforeArtifactReqs {
		t.Errorf("second sync changed default (%v) or refetched artifacts", res2.DefaultChanged)
	}
}

func TestSyncUpstreamFailures(t *testing.T) {
	tests := []struct {
		name        string
		setup       func(up *fakeUpstream)
		wantRuns    map[string]string // source -> result
		wantErrors  map[string]string // source -> reason
		wantHTTP    [3]string         // source, code, (non-empty means >= 1)
		wantPresent []string          // talos or k8s versions expected after sync
	}{
		{
			name:       "image factory rate limited falls back to github",
			setup:      func(up *fakeUpstream) { up.set("/factory/versions", http.StatusTooManyRequests, "") },
			wantRuns:   map[string]string{SourceImageFactory: "failed", SourceGitHub: "success", SourceKubeletRegistry: "success"},
			wantErrors: map[string]string{SourceImageFactory: ErrReasonHTTPStatus},
			wantHTTP:   [3]string{SourceImageFactory, "429", "x"},
			// github lists v1.14.11 which the factory did not.
			wantPresent: []string{"v1.14.11"},
		},
		{
			name: "both talos sources down",
			setup: func(up *fakeUpstream) {
				up.set("/factory/versions", http.StatusServiceUnavailable, "")
				up.set("/github/repos/siderolabs/talos/releases", http.StatusForbidden, "")
			},
			wantRuns:   map[string]string{SourceImageFactory: "failed", SourceGitHub: "failed", SourceKubeletRegistry: "success"},
			wantErrors: map[string]string{SourceImageFactory: ErrReasonHTTPStatus, SourceGitHub: ErrReasonHTTPStatus},
			wantHTTP:   [3]string{SourceGitHub, "403", "x"},
		},
		{
			name:       "malformed image factory payload",
			setup:      func(up *fakeUpstream) { up.set("/factory/versions", 0, `{"not":"a list"`) },
			wantRuns:   map[string]string{SourceImageFactory: "failed", SourceGitHub: "success"},
			wantErrors: map[string]string{SourceImageFactory: ErrReasonParse},
		},
		{
			name:        "registry unauthorized falls back to dl.k8s.io",
			setup:       func(up *fakeUpstream) { up.set("/ghcr/token", http.StatusUnauthorized, "") },
			wantRuns:    map[string]string{SourceKubeletRegistry: "failed", SourceDLK8s: "success"},
			wantErrors:  map[string]string{SourceKubeletRegistry: ErrReasonHTTPStatus},
			wantPresent: []string{"v1.37.4", "v1.36.6"},
		},
		{
			name: "artifact failure makes the run partial",
			setup: func(up *fakeUpstream) {
				up.set("/factory/version/*/overlays/official", http.StatusInternalServerError, "")
			},
			wantRuns:   map[string]string{SourceImageFactory: "partial"},
			wantErrors: map[string]string{SourceImageFactory: ErrReasonHTTPStatus},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			fx := newSyncFixture(t, nil)
			tt.setup(fx.up)
			res, err := fx.syncer.Sync(ctx, TriggerManual, false)
			if err != nil {
				t.Fatalf("Sync returned a Go error for an upstream failure: %v", err)
			}
			runs := runBySource(res)
			for src, want := range tt.wantRuns {
				if runs[src].Result != want {
					t.Errorf("%s result = %q (%s), want %q", src, runs[src].Result, runs[src].Error, want)
				}
				if got := fx.counter(t, fx.metrics.syncRuns, src, TriggerManual, want); got != 1 {
					t.Errorf("runs_total{%s,manual,%s} = %v, want 1", src, want, got)
				}
			}
			for src, reason := range tt.wantErrors {
				if got := fx.counter(t, fx.metrics.syncErrors, src, reason); got < 1 {
					t.Errorf("errors_total{%s,%s} = %v, want >= 1", src, reason, got)
				}
			}
			if tt.wantHTTP[0] != "" {
				if got := fx.counter(t, fx.metrics.upstreamHTTP, tt.wantHTTP[0], tt.wantHTTP[1]); got < 1 {
					t.Errorf("upstream_http_requests_total{%s,%s} = %v, want >= 1", tt.wantHTTP[0], tt.wantHTTP[1], got)
				}
			}
			for _, v := range tt.wantPresent {
				if !fx.has(t, store.ReleaseKindTalos, v) && !fx.has(t, store.ReleaseKindKubernetes, v) {
					t.Errorf("expected %s in inventory after fallback", v)
				}
			}
			// Each attempted source is persisted for GetSyncStatus.
			status, err := fx.syncer.Status(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if len(status.Sources) != len(res.Runs) {
				t.Errorf("status sources = %d, runs = %d", len(status.Sources), len(res.Runs))
			}
			for _, s := range status.Sources {
				if s.LastRun == nil || s.LastRun.Result != runs[s.Source].Result {
					t.Errorf("status %s = %+v, want last result %s", s.Source, s.LastRun, runs[s.Source].Result)
				}
				if runs[s.Source].Result == store.SyncResultFailed && s.LastSuccess != nil {
					t.Errorf("status %s reports a success that never happened", s.Source)
				}
			}
		})
	}
}

func TestSyncSkippedWhenLocked(t *testing.T) {
	ctx := context.Background()
	fx := newSyncFixture(t, nil)
	release, ok, err := fx.st.TryVersionSyncLock(ctx)
	if err != nil || !ok {
		t.Fatalf("take lock: %v %v", ok, err)
	}
	res, err := fx.syncer.Sync(ctx, TriggerSchedule, false)
	release()
	if err != nil || !res.Skipped || res.SkippedReason != "skipped_locked" {
		t.Fatalf("Sync while locked = %+v, %v", res, err)
	}
	for _, src := range []string{SourceImageFactory, SourceKubeletRegistry} {
		if got := fx.counter(t, fx.metrics.syncRuns, src, TriggerSchedule, "skipped_locked"); got != 1 {
			t.Errorf("runs_total{%s,schedule,skipped_locked} = %v, want 1", src, got)
		}
	}
	if n := len(fx.up.requests); n != 0 {
		t.Errorf("skipped sync made %d upstream requests", n)
	}
	if runs, _ := fx.st.ListVersionSyncRuns(ctx, "", 10); len(runs) != 0 {
		t.Errorf("skipped sync persisted runs: %+v", runs)
	}

	// The leader's persisted result is reflected in this replica's gauges on the next skip.
	leaderRun := &store.VersionSyncRun{Source: SourceImageFactory, Trigger: TriggerSchedule, StartedAt: time.Unix(1_800_000_000, 0), Result: store.SyncResultSuccess}
	if err := fx.st.InsertVersionSyncRun(ctx, leaderRun); err != nil {
		t.Fatal(err)
	}
	release, _, _ = fx.st.TryVersionSyncLock(ctx)
	defer release()
	if _, err := fx.syncer.Sync(ctx, TriggerSchedule, false); err != nil {
		t.Fatal(err)
	}
	if got := testutil.ToFloat64(fx.metrics.syncLastSuccess.WithLabelValues(SourceImageFactory)); got != 1_800_000_000 {
		t.Errorf("non-leader last_success{image_factory} = %v, want the leader's run time", got)
	}
}

func TestSyncDryRunWritesNothing(t *testing.T) {
	ctx := context.Background()
	fx := newSyncFixture(t, nil)
	res, err := fx.syncer.Sync(ctx, TriggerManual, true)
	if err != nil {
		t.Fatal(err)
	}
	runs := runBySource(res)
	if !res.DryRun || res.DefaultChanged || len(runs[SourceImageFactory].Discovered) != 5 {
		t.Fatalf("dry run = %+v", res)
	}
	if fx.has(t, store.ReleaseKindTalos, "v1.14.10") {
		t.Error("dry run inserted a release")
	}
	if runs, _ := fx.st.ListVersionSyncRuns(ctx, "", 10); len(runs) != 0 {
		t.Errorf("dry run persisted runs: %+v", runs)
	}
	if got := fx.counter(t, fx.metrics.syncRuns, SourceImageFactory, TriggerManual, "success"); got != 0 {
		t.Errorf("dry run counted as a sync run: %v", got)
	}
	if len(fx.audits) != 0 {
		t.Errorf("dry run audited: %+v", fx.audits)
	}
}

func TestSyncMirrorReplacesSources(t *testing.T) {
	ctx := context.Background()
	fx := newSyncFixture(t, nil)
	doc := MirrorDocument{
		Talos:      []mirrorRelease{{Version: "v1.14.12"}, {Version: "v1.15.1"}},
		Kubernetes: []mirrorRelease{{Version: "v1.37.5"}},
		TalosArtifacts: map[string]mirrorArtifacts{
			"v1.14.12": {Extensions: []factoryArtifact{{Name: "siderolabs/gvisor", Ref: "ghcr.io/siderolabs/gvisor:v1"}}},
		},
	}
	b, _ := json.Marshal(doc)
	fx.up.set("/mirror/versions.json", 0, string(b))
	fx.syncer = NewSyncer(fx.cat, SyncConfig{Bootstrap: true, MirrorURL: fx.up.srv.URL + "/mirror/versions.json", HTTPClient: fx.up.srv.Client()}, fx.metrics, nil, nil)

	res, err := fx.syncer.Sync(ctx, TriggerManual, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Runs) != 1 || res.Runs[0].Source != SourceMirror || res.Runs[0].Result != store.SyncResultSuccess || res.Runs[0].AboveCeilingCount != 1 {
		t.Fatalf("mirror runs = %+v", res.Runs)
	}
	if fx.up.requests["/factory/versions"] != 0 || fx.up.requests["/ghcr/token"] != 0 {
		t.Error("mirror mode contacted public upstreams")
	}
	if !fx.has(t, store.ReleaseKindTalos, "v1.14.12") || !fx.has(t, store.ReleaseKindKubernetes, "v1.37.5") {
		t.Error("mirror releases not recorded")
	}
	if arts, _ := fx.st.ListTalosReleaseArtifacts(ctx, "v1.14.12"); len(arts) != 1 {
		t.Errorf("mirror artifacts = %+v", arts)
	}
	if got := fx.counter(t, fx.metrics.discovered, MetricKindTalos, SourceMirror); got != 2 {
		t.Errorf("discovered{talos,mirror} = %v, want 2", got)
	}
	if res.Defaults.Pair != (Pair{"v1.14.12", "v1.37.5"}) {
		t.Errorf("default after mirror sync = %+v", res.Defaults.Pair)
	}
}

func TestSyncPinnedDefaultDoesNotMove(t *testing.T) {
	ctx := context.Background()
	fx := newSyncFixture(t, nil)
	if _, err := fx.cat.SetDefaults(ctx, store.VersionDefaultModePinned, "v1.14.9", "v1.37.1", "alice"); err != nil {
		t.Fatal(err)
	}
	res, err := fx.syncer.Sync(ctx, TriggerSchedule, false)
	if err != nil {
		t.Fatal(err)
	}
	if res.DefaultChanged || res.Defaults.Pair != (Pair{"v1.14.9", "v1.37.1"}) || len(fx.audits) != 0 {
		t.Fatalf("pinned default moved: %+v changed=%v audits=%d", res.Defaults.Pair, res.DefaultChanged, len(fx.audits))
	}
}

func TestSyncCountsDefaultAdvanceAfterPriming(t *testing.T) {
	ctx := context.Background()
	fx := newSyncFixture(t, nil)
	if _, err := fx.cat.Refresh(ctx, ""); err != nil { // startup priming (NoteSeed in the server)
		t.Fatal(err)
	}
	if _, err := fx.syncer.Sync(ctx, TriggerSchedule, false); err != nil {
		t.Fatal(err)
	}
	if got := fx.counter(t, fx.metrics.defaultChanges, "latest", CauseSync); got != 1 {
		t.Fatalf("default_changes_total{latest,sync} = %v, want 1", got)
	}
	if got := testutil.ToFloat64(fx.metrics.defaultInfo.WithLabelValues("latest", "v1.14.10", "v1.37.2")); got != 1 {
		t.Fatalf("default_info not updated to the synced pair")
	}
}

func TestRestoreMetricsAfterRestart(t *testing.T) {
	ctx := context.Background()
	fx := newSyncFixture(t, nil)
	fx.up.set("/ghcr/token", http.StatusBadGateway, "")
	fx.up.set("/dl/release/stable-1.37.txt", http.StatusBadGateway, "")
	if _, err := fx.syncer.Sync(ctx, TriggerSchedule, false); err != nil {
		t.Fatal(err)
	}
	// A fresh process: new registry and metrics over the same store.
	reg := prometheus.NewRegistry()
	m := NewMetrics(reg)
	s2 := NewSyncer(New(fx.st, nil, m), fx.up.config(), m, nil, nil)
	if err := s2.RestoreMetrics(ctx); err != nil {
		t.Fatal(err)
	}
	if ts := testutil.ToFloat64(m.syncLastSuccess.WithLabelValues(SourceImageFactory)); ts <= 0 {
		t.Errorf("restored last_success{image_factory} = %v", ts)
	}
	if ts := testutil.ToFloat64(m.syncLastAttempt.WithLabelValues(SourceKubeletRegistry)); ts <= 0 {
		t.Errorf("restored last_attempt{kubelet_registry} = %v", ts)
	}
	if n := testutil.CollectAndCount(reg, "sigils_version_sync_last_success_timestamp_seconds"); n != 1 {
		t.Errorf("last_success series = %d, want 1 (only image_factory succeeded)", n)
	}
	if got := testutil.ToFloat64(m.known.WithLabelValues("talos", "sync")); got != 5 {
		t.Errorf("restored known{talos,sync} = %v, want 5", got)
	}
}

func TestSyncConfigValidate(t *testing.T) {
	tests := []struct {
		name    string
		cfg     SyncConfig
		wantErr string
	}{
		{name: "defaults", cfg: SyncConfig{}},
		{name: "https mirror", cfg: SyncConfig{MirrorURL: "https://mirror.internal/versions.json"}},
		{name: "bootstrap loopback http allowed", cfg: SyncConfig{Bootstrap: true, ImageFactoryURL: "http://127.0.0.1:8080"}},
		{name: "bootstrap remote http rejected", cfg: SyncConfig{Bootstrap: true, MirrorURL: "http://mirror.internal/v.json"}, wantErr: "must use https"},
		{name: "plain http off-host rejected", cfg: SyncConfig{MirrorURL: "http://mirror.internal/v.json"}, wantErr: "must use https"},
		{name: "relative URL rejected", cfg: SyncConfig{GitHubAPIURL: "api.github.com"}, wantErr: "not an absolute URL"},
		{name: "unsupported scheme", cfg: SyncConfig{DLK8sURL: "ftp://dl.k8s.io"}, wantErr: "unsupported scheme"},
		{name: "negative interval", cfg: SyncConfig{Interval: -time.Second}, wantErr: "must not be negative"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.Validate()
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Validate = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

func TestRunSchedulesAndStops(t *testing.T) {
	fx := newSyncFixture(t, func(c *SyncConfig) {
		c.Interval = time.Hour
		c.InitialDelay = 10 * time.Millisecond
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- fx.syncer.Run(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	// Wait until the first scheduled sync finished and the next run was scheduled.
	for time.Now().Before(deadline) && time.Until(fx.syncer.NextRun()) < 50*time.Minute {
		time.Sleep(10 * time.Millisecond)
	}
	if next := fx.syncer.NextRun(); time.Until(next) < 50*time.Minute {
		t.Errorf("next run %v is not ~1h out after the first sync", next)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop on context cancellation")
	}
	if got := fx.counter(t, fx.metrics.syncRuns, SourceImageFactory, TriggerSchedule, "success"); got != 1 {
		t.Errorf("scheduled runs = %v, want 1", got)
	}

	disabled := NewSyncer(fx.cat, SyncConfig{}, nil, nil, nil)
	if err := disabled.Run(context.Background()); err != nil || disabled.Enabled() {
		t.Fatalf("disabled Run = %v, enabled=%v", err, disabled.Enabled())
	}
}

func TestScheduledSyncInterval(t *testing.T) {
	for _, tc := range []struct {
		name, previous, trigger string
		elapsed                 time.Duration
		wantSkip                bool
	}{
		{"second scheduled tick", TriggerSchedule, TriggerSchedule, time.Minute, true},
		{"next interval", TriggerSchedule, TriggerSchedule, time.Hour, false},
		{"manual run after scheduled", TriggerSchedule, TriggerManual, time.Minute, false},
		{"manual run before scheduled", TriggerManual, TriggerSchedule, time.Minute, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newSyncFixture(t, func(c *SyncConfig) { c.Interval = time.Hour })
			now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
			fx.syncer.now = func() time.Time { return now }
			if _, err := fx.syncer.Sync(t.Context(), tc.previous, false); err != nil {
				t.Fatal(err)
			}
			now = now.Add(tc.elapsed)
			res, err := fx.syncer.Sync(t.Context(), tc.trigger, false)
			if err != nil {
				t.Fatal(err)
			}
			if res.Skipped != tc.wantSkip || tc.wantSkip && res.SkippedReason != "skipped_recent" {
				t.Fatalf("skip = %v (%s), want %v", res.Skipped, res.SkippedReason, tc.wantSkip)
			}
			want := 2
			if tc.wantSkip {
				want = 1
			}
			if got := fx.up.requests["/factory/versions"]; got != want {
				t.Errorf("factory requests = %d, want %d", got, want)
			}
		})
	}
}

func TestSyncRedirectPolicy(t *testing.T) {
	for _, tc := range []struct {
		name, from, to string
		bearer, reject bool
	}{
		{"download CDN", "https://origin", "https://cdn", false, false},
		{"HTTPS downgrade", "https://origin", "http://origin", false, true},
		{"bootstrap leaves loopback", "http://127.0.0.1", "http://origin", false, true},
		{"registry same host", "https://origin", "https://origin/tags", true, false},
		{"registry changes port", "https://origin", "https://origin:8443/tags", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := httptest.NewRequest(http.MethodGet, tc.from, nil)
			if tc.bearer {
				first.Header.Set("Authorization", "Bearer anon")
			}
			next := httptest.NewRequest(http.MethodGet, tc.to, nil)
			err := checkSyncRedirect(next, []*http.Request{first})
			if tc.reject {
				if err == nil || !strings.Contains(err.Error(), "origin policy") {
					t.Fatalf("wanted redirect policy rejection, got %v", err)
				}
			} else if err != nil {
				t.Fatalf("allowed redirect: %v", err)
			}
		})
	}
}

func TestRegistryPaginationOrigin(t *testing.T) {
	for _, tc := range []struct {
		name, link string
		reject     bool
	}{
		{"relative query keeps tags path", "?page=2", false},
		{"foreign origin", "https://other.invalid/tags", true},
		{"scheme relative origin", "//other.invalid/tags", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/token":
					_, _ = fmt.Fprint(w, `{"token":"anon"}`)
				case "/v2/siderolabs/kubelet/tags/list":
					if r.URL.Query().Get("page") == "2" {
						_, _ = fmt.Fprint(w, `{"tags":["v1.36.2"]}`)
						return
					}
					w.Header().Set("Link", "<"+tc.link+">; rel=next")
					_, _ = fmt.Fprint(w, `{"tags":["v1.36.1"]}`)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			f := fetcher{client: srv.Client(), timeout: time.Second}
			rels, err := f.kubeletRegistryK8s(t.Context(), srv.URL)
			if tc.reject {
				if err == nil || errReason(err) != ErrReasonParse || !strings.Contains(err.Error(), "changed origin") {
					t.Fatalf("expected registry origin rejection, got %v", err)
				}
				return
			}
			if err != nil || len(rels) != 2 || rels[1].version != "v1.36.2" {
				t.Fatalf("paginated tags = %v, err %v", rels, err)
			}
		})
	}
}

// TestSyncMirrorSparseArtifacts: a mirror document that has artifacts only for its oldest
// release must not spend a fetch budget on the newer entries and starve it.
func TestSyncMirrorSparseArtifacts(t *testing.T) {
	ctx := context.Background()
	fx := newSyncFixture(t, nil)
	doc := MirrorDocument{
		Kubernetes: []mirrorRelease{{Version: "v1.37.5"}},
		TalosArtifacts: map[string]mirrorArtifacts{
			"v1.14.0": {Extensions: []factoryArtifact{{Name: "siderolabs/gvisor", Ref: "ghcr.io/siderolabs/gvisor:v1"}}},
		},
	}
	for p := range DefaultMaxArtifactReleases + 1 {
		doc.Talos = append(doc.Talos, mirrorRelease{Version: fmt.Sprintf("v1.14.%d", p)})
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	fx.up.set("/mirror/versions.json", 0, string(b))
	fx.syncer = NewSyncer(fx.cat, SyncConfig{Bootstrap: true, MirrorURL: fx.up.srv.URL + "/mirror/versions.json", HTTPClient: fx.up.srv.Client()}, fx.metrics, nil, nil)

	if _, err := fx.syncer.Sync(ctx, TriggerManual, false); err != nil {
		t.Fatal(err)
	}
	if arts, err := fx.st.ListTalosReleaseArtifacts(ctx, "v1.14.0"); err != nil || len(arts) != 1 {
		t.Fatalf("artifacts for the oldest mirror release = %+v, %v; want 1", arts, err)
	}
}

// TestSyncRedactsConfiguredURLs: credentials and signed query parameters in configured URLs
// must not reach GetSyncStatus, stored sync errors, or logs.
func TestSyncRedactsConfiguredURLs(t *testing.T) {
	ctx := context.Background()
	const secret = "s3cr3t"
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()

	tests := []struct {
		name   string
		mirror func(fx *syncFixture) string
	}{
		{name: "HTTP error", mirror: func(fx *syncFixture) string {
			fx.up.set("/mirror/versions.json", http.StatusForbidden, "")
			return strings.Replace(fx.up.srv.URL, "http://", "http://user:"+secret+"@", 1) + "/mirror/versions.json?X-Signature=" + secret
		}},
		{name: "transport error", mirror: func(*syncFixture) string {
			return strings.Replace(closed.URL, "http://", "http://user:"+secret+"@", 1) + "/versions.json?X-Signature=" + secret
		}},
		{name: "decode error", mirror: func(fx *syncFixture) string {
			fx.up.set("/mirror/versions.json", 0, "not json")
			return fx.up.srv.URL + "/mirror/versions.json?token=" + secret
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fx := newSyncFixture(t, nil)
			var logs strings.Builder
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			fx.syncer = NewSyncer(fx.cat, SyncConfig{Bootstrap: true, MirrorURL: tt.mirror(fx), HTTPClient: fx.up.srv.Client(), RequestTimeout: 2 * time.Second}, fx.metrics, logger, nil)

			res, err := fx.syncer.Sync(ctx, TriggerManual, false)
			if err != nil {
				t.Fatal(err)
			}
			st, err := fx.syncer.Status(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Runs) != 1 || res.Runs[0].Error == "" {
				t.Fatalf("runs = %+v, want one failed mirror run", res.Runs)
			}
			for name, got := range map[string]string{
				"run error": res.Runs[0].Error, "status mirror_url": st.MirrorURL,
				"status last run": st.Sources[0].LastRun.Error, "logs": logs.String(),
			} {
				if strings.Contains(got, secret) {
					t.Errorf("%s leaks the secret: %s", name, got)
				}
			}
			if !strings.Contains(st.MirrorURL, "/versions.json") {
				t.Errorf("status mirror_url = %q, want the redacted path", st.MirrorURL)
			}
		})
	}
}

// TestSyncDoesNotClaimConcurrentAdminDefaultChange: an administrator changes the default while
// a sync that discovers nothing is running; the sync must not report or audit the change as
// its own (S-0009 R3).
func TestSyncDoesNotClaimConcurrentAdminDefaultChange(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name  string
		admin func(t *testing.T, fx *syncFixture)
	}{
		{name: "pin during sync", admin: func(t *testing.T, fx *syncFixture) {
			if _, err := fx.cat.SetDefaults(ctx, store.VersionDefaultModePinned, "v1.13.5", "v1.35.4", "admin"); err != nil {
				t.Errorf("SetDefaults: %v", err)
			}
		}},
		{name: "manual release during sync in latest mode", admin: func(t *testing.T, fx *syncFixture) {
			if _, _, err := fx.cat.AddRelease(ctx, store.ReleaseKindKubernetes, "v1.37.9", nil); err != nil {
				t.Errorf("AddRelease: %v", err)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fx := newSyncFixture(t, nil)
			seedReleases(t, fx.st, talosRel("v1.13.5", "sync"), talosRel("v1.14.9", "sync"),
				k8sRel("v1.35.4", "sync"), k8sRel("v1.37.1", "sync"))
			mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				tt.admin(t, fx)
				w.WriteHeader(http.StatusTooManyRequests)
			}))
			t.Cleanup(mirror.Close)
			var audits []*store.AuditEvent
			fx.syncer = NewSyncer(fx.cat, SyncConfig{Bootstrap: true, MirrorURL: mirror.URL + "/versions.json", HTTPClient: mirror.Client()},
				fx.metrics, nil, func(_ context.Context, ev *store.AuditEvent) error {
					audits = append(audits, ev)
					return nil
				})
			before, err := fx.cat.ResolveDefault(ctx)
			if err != nil {
				t.Fatal(err)
			}

			res, err := fx.syncer.Sync(ctx, TriggerSchedule, false)
			if err != nil {
				t.Fatal(err)
			}
			if res.Defaults.Pair == before.Pair {
				t.Fatalf("admin change did not move the default (%+v); test is not exercising the race", res.Defaults.Pair)
			}
			if res.DefaultChanged {
				t.Error("DefaultChanged = true for a sync that discovered nothing")
			}
			if len(audits) != 0 {
				t.Errorf("sync audited %d events, want 0: %+v", len(audits), audits[0])
			}
			if got := fx.counter(t, fx.metrics.defaultChanges, res.Defaults.Stored.Mode, CauseSync); got != 0 {
				t.Errorf("default_changes{cause=sync} = %v, want 0", got)
			}
		})
	}
}
