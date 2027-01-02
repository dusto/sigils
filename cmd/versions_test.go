package cmd

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dusto/sigils/internal/api"
	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/versions/catalog"
)

func TestVersionsCLI(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := catalog.Seed(ctx, st, nil); err != nil {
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

	tests := []struct {
		name    string
		args    []string
		wantErr string
		wantOut string
	}{
		{name: "list", args: []string{"versions", "list"}, wantOut: `"talos_ceiling": "v1.14"`},
		{name: "check ok", args: []string{"versions", "check", "--talos", "v1.14.9", "--kubernetes", "v1.37.1"}, wantOut: `"ok": true`},
		{
			name:    "check failure exits non-zero",
			args:    []string{"versions", "check", "--talos", "v1.14.9", "--current-talos", "v1.12.0", "--current-kubernetes", "v1.34.0"},
			wantErr: errVersionCheckFailed.Error(), wantOut: `"reason": "minor_skip"`,
		},
		{name: "default set needs a mode", args: []string{"versions", "default", "set"}, wantErr: "one of --pin or --latest"},
		{name: "pin needs both versions", args: []string{"versions", "default", "set", "--pin", "--talos", "v1.14.9"}, wantErr: "--pin requires"},
		{name: "latest takes no versions", args: []string{"versions", "default", "set", "--latest", "--talos", "v1.14.9"}, wantErr: "--latest does not take"},
		{name: "pin and latest are exclusive", args: []string{"versions", "default", "set", "--pin", "--latest"}, wantErr: "none of the others can be"},
		{name: "pin via CLI", args: []string{"versions", "default", "set", "--pin", "--talos", "v1.14.9", "--kubernetes", "v1.37.1"}, wantOut: `"mode": "VERSION_DEFAULT_MODE_PINNED"`},
		{name: "add release bad kind", args: []string{"versions", "add-release", "--kind", "helm", "--version", "v1.0.0"}, wantErr: "--kind must be"},
		{name: "add release", args: []string{"versions", "add-release", "--kind", "k8s", "--version", "v1.36.2"}, wantOut: `"added": true`},
		{name: "import artifacts for an unknown release", args: []string{"versions", "import-artifacts", "--version", "v1.13.99"}, wantErr: "not_found"},
		{name: "add talos release", args: []string{"versions", "add-release", "--kind", "talos", "--version", "v1.14.7"}, wantOut: `"added": true`},
		{
			name:    "import artifacts",
			args:    []string{"versions", "import-artifacts", "--version", "v1.14.7", "--extension", "siderolabs/iscsi-tools=ghcr.io/siderolabs/iscsi-tools:v0.2.0", "--overlay", "rpi_generic"},
			wantOut: `"artifacts_synced_at"`,
		},
		{name: "import artifacts rejects duplicates", args: []string{"versions", "import-artifacts", "--version", "v1.14.7", "--extension", "a", "--extension", "a"}, wantErr: "duplicate extension"},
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
				if tt.wantErr == errVersionCheckFailed.Error() && !errors.Is(err, errVersionCheckFailed) {
					t.Fatalf("err = %v, want errVersionCheckFailed", err)
				}
			} else if err != nil {
				t.Fatalf("unexpected error: %v (output %s)", err, out.String())
			}
			if tt.wantOut != "" && !strings.Contains(out.String(), tt.wantOut) {
				t.Fatalf("output does not contain %q:\n%s", tt.wantOut, out.String())
			}
		})
	}
}

func TestResolveVersionSyncConfig(t *testing.T) {
	tests := []struct {
		name         string
		fc           VersionsConfigFile
		bootstrap    bool
		wantInterval time.Duration
		wantErr      string
	}{
		{name: "server default", wantInterval: catalog.DefaultSyncInterval},
		{name: "bootstrap default is off", bootstrap: true, wantInterval: 0},
		{name: "bootstrap loopback mirror", bootstrap: true, fc: VersionsConfigFile{MirrorURL: "http://127.0.0.1/v.json"}},
		{name: "loopback mirror outside bootstrap", fc: VersionsConfigFile{MirrorURL: "http://127.0.0.1/v.json"}, wantErr: "must use https"},
		{name: "bootstrap explicit interval", bootstrap: true, fc: VersionsConfigFile{SyncInterval: "12h"}, wantInterval: 12 * time.Hour},
		{name: "explicit zero disables", fc: VersionsConfigFile{SyncInterval: "0"}, wantInterval: 0},
		{name: "below minimum", fc: VersionsConfigFile{SyncInterval: "10s"}, wantErr: "below the 1m minimum"},
		{name: "unparsable", fc: VersionsConfigFile{SyncInterval: "daily"}, wantErr: "versions.sync_interval"},
		{name: "plain http mirror", fc: VersionsConfigFile{MirrorURL: "http://mirror.example/v.json"}, wantErr: "must use https"},
		{name: "missing CA file", fc: VersionsConfigFile{CAFile: "/nonexistent/ca.pem"}, wantErr: "root CA"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := resolveVersionSyncConfig(tt.fc, tt.bootstrap, false)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Interval != tt.wantInterval || cfg.HTTPClient == nil {
				t.Fatalf("interval = %v (client %v), want %v", cfg.Interval, cfg.HTTPClient != nil, tt.wantInterval)
			}
		})
	}
}
