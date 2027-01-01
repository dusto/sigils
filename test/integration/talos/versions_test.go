//go:build integration

package talos

import (
	"bytes"
	"context"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/dusto/sigils/cmd"
	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/internal/repository/postgres"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/versions"
	"github.com/dusto/sigils/internal/versions/catalog"
)

func versionMirror(t *testing.T, handler http.HandlerFunc) *catalog.SyncConfig {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	caFile := filepath.Join(t.TempDir(), "mirror.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	client, err := catalog.NewSyncHTTPClient(false, caFile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	cfg := &catalog.SyncConfig{MirrorURL: srv.URL, HTTPClient: client}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func assertVersionMetric(t *testing.T, reg *prometheus.Registry, name string, labels prometheus.Labels, want float64) {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() != "sigils_version_"+name {
			continue
		}
		for _, metric := range family.GetMetric() {
			if len(metric.GetLabel()) != len(labels) {
				continue
			}
			match := true
			for _, label := range metric.GetLabel() {
				if labels[label.GetName()] != label.GetValue() {
					match = false
				}
			}
			if match {
				got := metric.GetGauge().GetValue() + metric.GetCounter().GetValue()
				if got != want {
					t.Errorf("%s%v = %v, want %v", name, labels, got, want)
				}
				return
			}
		}
	}
	t.Errorf("missing metric %s%v", name, labels)
}

// Simulate a snapshot from a different Sigils build. The source's stored
// cluster and pin predate the target's SDK checks, as in a downgrade.
func TestVersionMatrixRestoredState(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	src := StartSigils(t, SigilsOptions{})
	resp, err := src.Clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name: "future", Endpoint: "https://future:6443",
	}))
	if err != nil {
		t.Fatal(err)
	}
	c, err := src.Store.GetCluster(ctx, resp.Msg.GetCluster().GetId())
	if err != nil {
		t.Fatal(err)
	}
	ceiling := versions.Ceiling()
	c.TalosVersion = fmt.Sprintf("v%d.%d.0", ceiling.Major, ceiling.Minor+1)
	if err := src.Store.UpdateCluster(ctx, c); err != nil {
		t.Fatal(err)
	}
	rng, ok := versions.SupportedRange(ceiling)
	if !ok {
		t.Fatal("missing SDK range")
	}
	if err := src.Store.SetVersionDefaults(ctx, &store.VersionDefaults{
		Mode: store.VersionDefaultModePinned, TalosVersion: versions.SDKVersion(),
		KubernetesVersion: fmt.Sprintf("v%d.%d.0", rng.Min.Major, rng.Min.Minor-1), UpdatedBy: "admin",
	}); err != nil {
		t.Fatal(err)
	}
	cfg := LoadConfig(t, 0)
	dst := StartSigils(t, SigilsOptions{Store: cfg.Store, PostgresDSN: cfg.PostgresDSN})
	_, err = cmd.MigrateState(ctx,
		cmd.ClientContext{Endpoint: src.URL, Token: src.Token, H2C: true},
		cmd.ClientContext{Endpoint: dst.URL, Token: dst.Token, H2C: true},
	)
	if err != nil {
		t.Fatal(err)
	}
	assertVersionMetric(t, dst.Registry, "default_invalid", nil, 1)
	_, err = dst.Config.RenderBootstrapConfig(ctx, connect.NewRequest(&sigilsv1.RenderBootstrapConfigRequest{
		ClusterId: c.ID, Role: "controlplane",
	}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("render restored Talos %s: got %v, want FailedPrecondition", c.TalosVersion, err)
	}
	_, err = dst.Clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name: "implicit", Endpoint: "https://implicit:6443",
	}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("create with stale default: got %v, want FailedPrecondition", err)
	}
	defaults, err := dst.Versions.GetDefaultVersions(ctx, connect.NewRequest(&sigilsv1.GetDefaultVersionsRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if d := defaults.Msg.GetDefaults(); d.GetValid() || d.GetErrorReason() != "k8s_out_of_range" {
		t.Errorf("stale pin should be reported as invalid: %v", d)
	}
	_, err = dst.Versions.SetDefaultVersions(ctx, connect.NewRequest(&sigilsv1.SetDefaultVersionsRequest{
		Mode: sigilsv1.VersionDefaultMode_VERSION_DEFAULT_MODE_LATEST,
	}))
	if err != nil {
		t.Fatal(err)
	}
	assertVersionMetric(t, dst.Registry, "default_invalid", nil, 0)
	created, err := dst.Clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name: "implicit", Endpoint: "https://implicit:6443",
	}))
	if err != nil || created.Msg.GetCluster().GetTalosVersion() != versions.SDKVersion() {
		t.Fatalf("create after resetting default: %v (err %v)", created, err)
	}
}

// An edit to desired state can reach an assigned node via auto reconciliation.
// Check the actual machine render as well as the upgrade entry point (S-0014 R2).
func TestVersionMatrixAssignedMachineMinorSkip(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cfg := LoadConfig(t, 0)
	sig := StartSigils(t, SigilsOptions{Store: cfg.Store, PostgresDSN: cfg.PostgresDSN})
	cluster, err := sig.Clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name: "edit", Endpoint: "https://edit:6443", TalosVersion: "v1.12.4", KubernetesVersion: "v1.33.0",
		ControlplaneSelector: map[string]string{"it": "cp"}, ReconcilePolicy: "auto",
	}))
	if err != nil {
		t.Fatal(err)
	}
	id := cluster.Msg.GetCluster().GetId()
	node, err := sig.Machines.UpsertMachine(ctx, connect.NewRequest(&sigilsv1.UpsertMachineRequest{
		Name: "cp", ManualLabels: map[string]string{"it": "cp"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	_, err = sig.Operations.UpgradeKubernetes(ctx, connect.NewRequest(&sigilsv1.UpgradeKubernetesRequest{
		ClusterId: id, TargetK8SVersion: "v1.35.2",
	}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("minor skip: %v, want InvalidArgument", err)
	}
	for _, tc := range []struct {
		name, talos, k8s string
	}{
		{"Talos skip", "1.14.9", ""},
		{"Kubernetes skip", "", "1.35.2"},
		{"Kubernetes downgrade", "", "1.32.0"},
		{"combined skip", "1.14.9", "1.35.2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := sig.Clusters.UpdateCluster(ctx, connect.NewRequest(&sigilsv1.UpdateClusterRequest{
				Id: id, TalosVersion: tc.talos, KubernetesVersion: tc.k8s,
			}))
			if connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Errorf("UpdateCluster: got %v, want InvalidArgument", err)
			}
		})
	}
	render, err := sig.Config.RenderMachineConfig(ctx, connect.NewRequest(&sigilsv1.RenderMachineConfigRequest{
		MachineId: node.Msg.GetMachine().GetId(),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if yaml := render.Msg.GetYaml(); !strings.HasSuffix(render.Msg.GetInstallerImage(), ":v1.12.4") || !bytes.Contains(yaml, []byte(":v1.33.0")) || bytes.Contains(yaml, []byte(":v1.35.2")) {
		t.Error("machine config should still use Talos v1.12.4 and Kubernetes v1.33.0 after a rejected minor skip")
	}
	updated, err := sig.Clusters.UpdateCluster(ctx, connect.NewRequest(&sigilsv1.UpdateClusterRequest{
		Id: id, TalosVersion: "1.13.5", KubernetesVersion: "1.34.4",
	}))
	if err != nil || updated.Msg.GetCluster().GetTalosVersion() != "v1.13.5" || updated.Msg.GetCluster().GetKubernetesVersion() != "v1.34.4" {
		t.Fatalf("adjacent minor edit: %v (err %v)", updated, err)
	}
}

func TestVersionMatrixSyncAndUpgrade(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	var rateLimited atomic.Bool
	mirror := versionMirror(t, func(w http.ResponseWriter, _ *http.Request) {
		if rateLimited.Load() {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = fmt.Fprint(w, `{
			"talos":[{"version":"v1.14.10"},{"version":"v1.15.0"}],
			"kubernetes":[{"version":"v1.34.0"},{"version":"v1.36.2"}],
			"talos_artifacts":{"v1.14.10":{"extensions":[{"name":"test-ext"}],"overlays":[{"name":"test-board"}]}}
		}`)
	})
	cfg := LoadConfig(t, 0)
	sig := StartSigils(t, SigilsOptions{Store: cfg.Store, PostgresDSN: cfg.PostgresDSN, VersionSync: mirror})
	syncVersions := func(dry bool, want string) {
		t.Helper()
		r, err := sig.Versions.SyncVersions(ctx, connect.NewRequest(&sigilsv1.SyncVersionsRequest{DryRun: dry}))
		if err != nil {
			t.Fatal(err)
		}
		if runs := r.Msg.GetRuns(); len(runs) != 1 || runs[0].GetSource() != "mirror" || runs[0].GetResult() != want || r.Msg.GetDryRun() != dry {
			t.Fatalf("sync dry_run=%v: got %v, want %s", dry, r.Msg, want)
		}
	}
	syncVersions(true, "success")
	releaseReq := connect.NewRequest(&sigilsv1.GetTalosReleaseRequest{Version: "1.14.10"})
	if _, err := sig.Versions.GetTalosRelease(ctx, releaseReq); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("release after dry run: %v, want NotFound", err)
	}
	syncVersions(false, "success")
	assertVersionMetric(t, sig.Registry, "releases_above_ceiling", prometheus.Labels{"kind": "talos"}, 1)
	events, err := sig.Store.ListAuditEvents(ctx, store.AuditFilter{
		Subject: catalog.SyncPrincipal, Action: "version.default.auto_advance", Outcome: "success",
	})
	if err != nil || len(events) != 1 {
		t.Fatalf("expected one audited default advance, got %d (err %v)", len(events), err)
	}
	list, err := sig.Versions.ListVersions(ctx, connect.NewRequest(&sigilsv1.ListVersionsRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if list.Msg.GetDefaults().GetTalosVersion() != "v1.14.10" || !slices.Contains(list.Msg.GetNeedsSigilsUpgrade(), "v1.15.0") {
		t.Fatalf("unexpected inventory after sync: %v", list.Msg)
	}
	release, err := sig.Versions.GetTalosRelease(ctx, releaseReq)
	if err != nil {
		t.Fatal(err)
	}
	if exts, overlays := release.Msg.GetExtensions(), release.Msg.GetOverlays(); len(exts) != 1 || exts[0].GetName() != "test-ext" || len(overlays) != 1 || overlays[0].GetName() != "test-board" {
		t.Fatalf("missing synced artifacts: %v", release.Msg)
	}
	cluster, err := sig.Clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name: "synced", Endpoint: "https://synced:6443", KubernetesVersion: "1.34.0",
	}))
	if err != nil {
		t.Fatal(err)
	}
	c := cluster.Msg.GetCluster()
	if c.GetTalosVersion() != "v1.14.10" || c.GetKubernetesVersion() != "v1.34.0" {
		t.Fatalf("resolved pair = %s/%s", c.GetTalosVersion(), c.GetKubernetesVersion())
	}
	check, err := sig.Versions.CheckVersions(ctx, connect.NewRequest(&sigilsv1.CheckVersionsRequest{
		CurrentTalosVersion: c.GetTalosVersion(), CurrentKubernetesVersion: c.GetKubernetesVersion(), KubernetesVersion: "1.36.2",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if results := check.Msg.GetResults(); check.Msg.GetOk() || len(results) != 1 || results[0].GetReason() != "minor_skip" {
		t.Fatalf("upgrade check = %v, want minor_skip", check.Msg)
	}
	_, err = sig.Operations.UpgradeTalos(ctx, connect.NewRequest(&sigilsv1.UpgradeTalosRequest{ClusterId: c.GetId(), TargetTalosVersion: "1.14.99"}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("unknown patch: %v, want FailedPrecondition", err)
	}
	if ops, err := sig.Store.ListOperations(ctx, c.GetId()); err != nil || len(ops) != 0 {
		t.Fatalf("operations after rejected upgrades: %d, err %v", len(ops), err)
	}

	rateLimited.Store(true)
	syncVersions(false, "failed")
	assertVersionMetric(t, sig.Registry, "sync_errors_total", prometheus.Labels{"source": "mirror", "reason": "http_status"}, 1)
	status, err := sig.Versions.GetSyncStatus(ctx, connect.NewRequest(&sigilsv1.GetSyncStatusRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if src := status.Msg.GetSources(); len(src) != 1 || src[0].GetLastRun().GetResult() != "failed" || src[0].GetLastSuccessAt() == nil {
		t.Fatalf("unexpected status after rate limit: %v", status.Msg)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sig.URL+"/readyz", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := newH2CClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("readiness after rate limit: %s", resp.Status)
	}
}

// The jitter in Syncer.Run means that replica B can wake up just after
// replica A releases its lock, still within the same scheduled interval.
func TestVersionMatrixScheduledReplicas(t *testing.T) {
	cfg := LoadConfig(t, 0)
	if cfg.Store != "postgres" {
		t.Skip("SIGILS_IT_STORE=postgres required for two independent replicas")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	first := StartSigils(t, SigilsOptions{Store: cfg.Store, PostgresDSN: cfg.PostgresDSN})
	second, err := postgres.Open(ctx, postgres.OpenOptions{
		DSN: cfg.PostgresDSN, AllowInsecurePlaintext: strings.Contains(cfg.PostgresDSN, "sslmode=disable"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = second.Close() }()
	var requests atomic.Int32
	mirror := versionMirror(t, func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = fmt.Fprint(w, `{"talos":[{"version":"v1.14.10"}]}`)
	})

	const interval = 6 * time.Hour
	mirror.Interval, mirror.InitialDelay = interval, time.Millisecond
	for i, db := range []store.Store{first.Store, second} {
		reg := prometheus.NewRegistry()
		metrics := catalog.NewMetrics(reg)
		s := catalog.NewSyncer(catalog.New(db, nil, metrics), *mirror, metrics, nil, nil)
		runCtx, stop := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { done <- s.Run(runCtx) }()
		// Wait for the first tick to finish before simulating the second tick.
		for time.Until(s.NextRun()) < interval/2 && ctx.Err() == nil {
			time.Sleep(10 * time.Millisecond)
		}
		stop()
		if err := <-done; err != nil || ctx.Err() != nil {
			t.Fatalf("scheduler: %v, context: %v", err, ctx.Err())
		}
		result := []string{"success", "skipped_recent"}[i]
		assertVersionMetric(t, reg, "sync_runs_total", prometheus.Labels{"source": "mirror", "trigger": "schedule", "result": result}, 1)
	}
	if n := requests.Load(); n != 1 {
		t.Errorf("two replicas fetched the mirror %d times in one interval, want 1", n)
	}
}
