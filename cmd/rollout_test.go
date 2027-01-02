package cmd

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dusto/sigils/internal/api"
	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/store"
)

func TestRolloutCLI(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	c := &store.Cluster{Name: "prod", Endpoint: "https://prod:6443", TalosVersion: "v1.14.2", KubernetesVersion: "v1.36.2",
		SecretsBundleEnc: []byte("enc"), SecretsNonce: []byte("nonce"), SecretsKeyID: "k1"}
	if err := st.CreateCluster(ctx, c); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"w-1", "w-lag"} {
		v := "v1.14.2"
		if n == "w-lag" {
			v = "v1.12.4"
		}
		if err := st.CreateMachine(ctx, &store.Machine{Name: n, ClusterID: &c.ID, Role: "worker", ObservedTalosVersion: v}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.InsertRelease(ctx, &store.Release{Kind: store.ReleaseKindTalos, Version: "v1.13.5", Minor: "1.13", Source: store.ReleaseSourceManual}); err != nil {
		t.Fatal(err)
	}
	mux := api.NewMux(api.NewServices(api.Dependencies{Store: st}))
	p := new(http.Protocols)
	p.SetHTTP1(true)
	p.SetUnencryptedHTTP2(true)
	srv := httptest.NewUnstartedServer(mux)
	srv.Config.Protocols = p
	srv.Start()
	t.Cleanup(srv.Close)

	specFile := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(specFile, []byte("trigger: auto\nworkers: {max_unavailable: 2}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		args    []string
		wantErr string
		wantOut []string
	}{
		{name: "create policy", args: []string{"rollout-policy", "create", "--name", "two", "--file", specFile}, wantOut: []string{`"name": "two"`}},
		{name: "list policies", args: []string{"rollout-policy", "list"}, wantOut: []string{`"two"`}},
		{
			name:    "plan table with a catch-up chain",
			args:    []string{"rollout", "plan", "--cluster", "prod", "--talos", "v1.14.9", "--policy", "two"},
			wantOut: []string{"WAVE", "w-1", "v1.12.4 → v1.13.5 → v1.14.9", "catch-up via v1.13.5"},
		},
		{name: "plan json", args: []string{"rollout", "plan", "--cluster", c.ID, "-o", "json"}, wantOut: []string{`"policy_json"`}},
		{name: "unknown cluster", args: []string{"rollout", "plan", "--cluster", "nope"}, wantErr: "cluster \"nope\""},
		{name: "hold", args: []string{"cluster", "hold", "--cluster", "prod", "--reason", "change freeze", "--until", "24h"}, wantOut: []string{`"reason": "change freeze"`}},
		{name: "release", args: []string{"cluster", "release", "--cluster", "prod"}, wantOut: []string{"hold released"}},
		{name: "imperative target other than desired needs --hold", args: []string{"upgrade", "talos", "--cluster", "prod", "--version", "v1.14.9"}, wantErr: "target differs"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := NewRoot(nil, nil)
			var out bytes.Buffer
			root.SetOut(&out)
			root.SetErr(&bytes.Buffer{})
			root.SetArgs(append([]string{"--config", filepath.Join(t.TempDir(), "none.yaml"), "--endpoint", srv.URL, "--h2c", "--token", "x"}, tt.args...))
			err := root.ExecuteContext(ctx)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v (output %s)", err, out.String())
			}
			for _, w := range tt.wantOut {
				if !strings.Contains(out.String(), w) {
					t.Fatalf("output does not contain %q:\n%s", w, out.String())
				}
			}
		})
	}
}
