package api_test

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"connectrpc.com/connect"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/gen/proto/sigils/v1/sigilsv1connect"
	"github.com/dusto/sigils/internal/api"
	"github.com/dusto/sigils/internal/auth"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/versions"
	"github.com/dusto/sigils/internal/versions/catalog"
)

type bearer string

func (b bearer) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		req.Header().Set("Authorization", "Bearer "+string(b))
		return next(ctx, req)
	}
}
func (b bearer) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}
func (b bearer) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return next
}

// newAuthedVersionServer serves the full mux behind the real auth/RBAC/audit interceptor with an
// admin and a viewer static token.
func newAuthedVersionServer(t *testing.T) (store.Store, string, map[string]string) {
	t.Helper()
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := catalog.Seed(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	km, _ := sigilscrypto.NewEphemeralKeyManager()
	celEng, _ := inventory.NewCELEngine()
	authz, err := auth.NewAuthorizer(st, nil)
	if err != nil {
		t.Fatal(err)
	}
	tokens := map[string]string{}
	var static []auth.StaticBootstrapToken
	for _, role := range []string{"admin", "viewer"} {
		raw, _, hash, err := auth.GenerateServiceToken()
		if err != nil {
			t.Fatal(err)
		}
		tokens[role] = raw
		static = append(static, auth.StaticBootstrapToken{TokenHash: hash, Subject: "test-" + role, Roles: []string{role}})
	}
	chain, err := auth.NewChain(ctx, st, auth.Config{StaticTokens: static})
	if err != nil {
		t.Fatal(err)
	}
	interceptor, err := auth.NewConnectInterceptor(chain, authz, auth.NewAuditLogger(st, slog.Default()))
	if err != nil {
		t.Fatal(err)
	}
	svcs := api.NewServices(api.Dependencies{
		Store: st, KeyManager: km, CELEngine: celEng,
		VersionCatalog: catalog.New(st, versions.NewChecker(nil), nil),
	})
	srv := httptest.NewServer(auth.HTTPContextMiddleware(api.NewMux(svcs, connect.WithInterceptors(interceptor))))
	t.Cleanup(srv.Close)
	return st, srv.URL, tokens
}

func versionClientFor(url, token string) sigilsv1connect.VersionServiceClient {
	return sigilsv1connect.NewVersionServiceClient(http.DefaultClient, url, connect.WithInterceptors(bearer(token)))
}

func TestVersionServiceRBACAndAudit(t *testing.T) {
	ctx := context.Background()
	st, url, tokens := newAuthedVersionServer(t)
	admin, viewer := versionClientFor(url, tokens["admin"]), versionClientFor(url, tokens["viewer"])

	tests := []struct {
		name     string
		call     func(c sigilsv1connect.VersionServiceClient) error
		role     string
		wantCode connect.Code // 0 means success
	}{
		{name: "viewer lists versions", role: "viewer", call: func(c sigilsv1connect.VersionServiceClient) error {
			_, err := c.ListVersions(ctx, connect.NewRequest(&sigilsv1.ListVersionsRequest{}))
			return err
		}},
		{name: "viewer reads defaults", role: "viewer", call: func(c sigilsv1connect.VersionServiceClient) error {
			_, err := c.GetDefaultVersions(ctx, connect.NewRequest(&sigilsv1.GetDefaultVersionsRequest{}))
			return err
		}},
		{name: "viewer cannot pin defaults", role: "viewer", wantCode: connect.CodePermissionDenied, call: func(c sigilsv1connect.VersionServiceClient) error {
			_, err := c.SetDefaultVersions(ctx, connect.NewRequest(&sigilsv1.SetDefaultVersionsRequest{
				Mode: sigilsv1.VersionDefaultMode_VERSION_DEFAULT_MODE_PINNED, TalosVersion: "v1.14.9", KubernetesVersion: "v1.36.2",
			}))
			return err
		}},
		{name: "viewer cannot add releases", role: "viewer", wantCode: connect.CodePermissionDenied, call: func(c sigilsv1connect.VersionServiceClient) error {
			_, err := c.AddRelease(ctx, connect.NewRequest(&sigilsv1.AddReleaseRequest{Kind: sigilsv1.ReleaseKind_RELEASE_KIND_KUBERNETES, Version: "v1.36.2"}))
			return err
		}},
		{name: "admin rejected pin maps to InvalidArgument", role: "admin", wantCode: connect.CodeInvalidArgument, call: func(c sigilsv1connect.VersionServiceClient) error {
			_, err := c.SetDefaultVersions(ctx, connect.NewRequest(&sigilsv1.SetDefaultVersionsRequest{
				Mode: sigilsv1.VersionDefaultMode_VERSION_DEFAULT_MODE_PINNED, TalosVersion: "v1.14.9", KubernetesVersion: "v1.31.0",
			}))
			return err
		}},
		{name: "admin pin above ceiling maps to FailedPrecondition", role: "admin", wantCode: connect.CodeFailedPrecondition, call: func(c sigilsv1connect.VersionServiceClient) error {
			_, err := c.SetDefaultVersions(ctx, connect.NewRequest(&sigilsv1.SetDefaultVersionsRequest{
				Mode: sigilsv1.VersionDefaultMode_VERSION_DEFAULT_MODE_PINNED, TalosVersion: "v1.15.0", KubernetesVersion: "v1.37.0",
			}))
			return err
		}},
		{name: "admin adds a release", role: "admin", call: func(c sigilsv1connect.VersionServiceClient) error {
			_, err := c.AddRelease(ctx, connect.NewRequest(&sigilsv1.AddReleaseRequest{Kind: sigilsv1.ReleaseKind_RELEASE_KIND_KUBERNETES, Version: "1.36.2"}))
			return err
		}},
		{name: "admin pins defaults", role: "admin", call: func(c sigilsv1connect.VersionServiceClient) error {
			_, err := c.SetDefaultVersions(ctx, connect.NewRequest(&sigilsv1.SetDefaultVersionsRequest{
				Mode: sigilsv1.VersionDefaultMode_VERSION_DEFAULT_MODE_PINNED, TalosVersion: "v1.14.9", KubernetesVersion: "v1.36.2",
			}))
			return err
		}},
		{name: "check without inputs is InvalidArgument", role: "viewer", wantCode: connect.CodeInvalidArgument, call: func(c sigilsv1connect.VersionServiceClient) error {
			_, err := c.CheckVersions(ctx, connect.NewRequest(&sigilsv1.CheckVersionsRequest{}))
			return err
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := admin
			if tt.role == "viewer" {
				c = viewer
			}
			err := tt.call(c)
			if tt.wantCode == 0 {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if connect.CodeOf(err) != tt.wantCode {
				t.Fatalf("code = %v (%v), want %v", connect.CodeOf(err), err, tt.wantCode)
			}
		})
	}

	d, err := viewer.GetDefaultVersions(ctx, connect.NewRequest(&sigilsv1.GetDefaultVersionsRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	got := d.Msg.GetDefaults()
	if got.GetMode() != sigilsv1.VersionDefaultMode_VERSION_DEFAULT_MODE_PINNED || got.GetTalosVersion() != "v1.14.9" ||
		got.GetKubernetesVersion() != "v1.36.2" || !got.GetValid() || got.GetUpdatedBy() == "" {
		t.Fatalf("defaults after pin = %+v", got)
	}

	events, err := st.ListAuditEvents(ctx, store.AuditFilter{Action: sigilsv1connect.VersionServiceSetDefaultVersionsProcedure})
	if err != nil {
		t.Fatal(err)
	}
	outcomes := map[string]int{}
	for _, ev := range events {
		outcomes[ev.Outcome]++
	}
	if len(events) < 4 || outcomes["success"] != 1 {
		t.Fatalf("SetDefaultVersions audit events = %v (n=%d); want every attempt audited with one success", outcomes, len(events))
	}
}

func TestCheckVersionsReportsEachCheck(t *testing.T) {
	ctx := context.Background()
	_, url, tokens := newAuthedVersionServer(t)
	c := versionClientFor(url, tokens["viewer"])

	type result struct {
		check  string
		ok     bool
		reason string
	}
	tests := []struct {
		name   string
		req    *sigilsv1.CheckVersionsRequest
		wantOK bool
		want   []result
	}{
		{
			name:   "supported pair",
			req:    &sigilsv1.CheckVersionsRequest{TalosVersion: "v1.14.9", KubernetesVersion: "v1.37.1"},
			wantOK: true,
			want:   []result{{"pair", true, ""}},
		},
		{
			name: "talos upgrade with kubernetes too old",
			req:  &sigilsv1.CheckVersionsRequest{TalosVersion: "v1.14.9", CurrentTalosVersion: "v1.13.5", CurrentKubernetesVersion: "v1.31.4"},
			want: []result{{"talos_upgrade", false, "upgrade_other_first"}},
		},
		{
			name: "full upgrade plan: pair ok, talos ok, kubernetes skips a minor",
			req: &sigilsv1.CheckVersionsRequest{
				TalosVersion: "v1.14.9", KubernetesVersion: "v1.37.1",
				CurrentTalosVersion: "v1.13.5", CurrentKubernetesVersion: "v1.35.0",
			},
			want: []result{{"pair", true, ""}, {"talos_upgrade", true, ""}, {"k8s_upgrade", false, "minor_skip"}},
		},
		{
			name: "kubernetes upgrade needs talos first",
			req:  &sigilsv1.CheckVersionsRequest{KubernetesVersion: "v1.37.1", CurrentTalosVersion: "v1.13.5", CurrentKubernetesVersion: "v1.36.2"},
			want: []result{{"k8s_upgrade", false, "upgrade_other_first"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp, err := c.CheckVersions(ctx, connect.NewRequest(tt.req))
			if err != nil {
				t.Fatalf("CheckVersions: %v", err)
			}
			if resp.Msg.GetOk() != tt.wantOK {
				t.Errorf("ok = %v, want %v", resp.Msg.GetOk(), tt.wantOK)
			}
			if len(resp.Msg.GetResults()) != len(tt.want) {
				t.Fatalf("results = %+v, want %d", resp.Msg.GetResults(), len(tt.want))
			}
			for i, w := range tt.want {
				r := resp.Msg.GetResults()[i]
				if r.GetCheck() != w.check || r.GetOk() != w.ok || r.GetReason() != w.reason {
					t.Errorf("result %d = %s/%v/%s (%s), want %s/%v/%s", i, r.GetCheck(), r.GetOk(), r.GetReason(), r.GetMessage(), w.check, w.ok, w.reason)
				}
			}
		})
	}
}

func TestVersionSyncRPCs(t *testing.T) {
	ctx := context.Background()
	st, url, tokens := newAuthedVersionServer(t)
	admin, viewer := versionClientFor(url, tokens["admin"]), versionClientFor(url, tokens["viewer"])

	if _, err := viewer.SyncVersions(ctx, connect.NewRequest(&sigilsv1.SyncVersionsRequest{})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("viewer SyncVersions = %v, want PermissionDenied", err)
	}
	if _, err := admin.SyncVersions(ctx, connect.NewRequest(&sigilsv1.SyncVersionsRequest{DryRun: true})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("SyncVersions without a syncer = %v, want FailedPrecondition", err)
	}

	r, err := catalog.NewRelease(store.ReleaseKindTalos, "v1.14.10", store.ReleaseSourceSync)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.InsertRelease(ctx, r); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceTalosReleaseArtifacts(ctx, "v1.14.10", []store.ReleaseArtifact{
		{Kind: store.ArtifactKindExtension, Name: "siderolabs/iscsi-tools"},
		{Kind: store.ArtifactKindOverlay, Name: "rpi_generic"},
	}); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name     string
		version  string
		wantCode connect.Code
	}{
		{name: "known release with artifacts", version: "1.14.10"},
		{name: "unknown release", version: "v1.14.77", wantCode: connect.CodeNotFound},
		{name: "invalid version", version: "latest", wantCode: connect.CodeInvalidArgument},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp, err := viewer.GetTalosRelease(ctx, connect.NewRequest(&sigilsv1.GetTalosReleaseRequest{Version: tt.version}))
			if tt.wantCode != 0 {
				if connect.CodeOf(err) != tt.wantCode {
					t.Fatalf("code = %v (%v), want %v", connect.CodeOf(err), err, tt.wantCode)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			m := resp.Msg
			if !m.GetRelease().GetSupported() || len(m.GetExtensions()) != 1 || len(m.GetOverlays()) != 1 ||
				m.GetRelease().GetKubernetesRange().GetMaxMinor() != "v1.37" {
				t.Fatalf("GetTalosRelease = %+v", m)
			}
		})
	}
}
