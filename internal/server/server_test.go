package server

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/dusto/sigils/internal/api"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/talos"
)

func TestServerFailClosedTLSSelection(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()
	km, err := sigilscrypto.NewEphemeralKeyManager()
	if err != nil {
		t.Fatalf("NewEphemeralKeyManager: %v", err)
	}
	celEng, _ := inventory.NewCELEngine()
	talosEng := talos.NewEngine(st, km)
	svcs := api.NewServices(api.Dependencies{Store: st, KeyManager: km, CELEngine: celEng, TalosEngine: talosEng})

	tests := []struct {
		name    string
		cfg     Config
		wantErr bool
	}{
		{
			name:    "default empty config without TLS or H2C fails closed",
			cfg:     Config{},
			wantErr: true,
		},
		{
			name: "partial TLS without key fails closed even when H2C is true",
			cfg: Config{
				TLS: &sigilscrypto.TLSOptions{CertFile: "/tmp/cert.pem"},
				H2C: true,
			},
			wantErr: true,
		},
		{
			name:    "explicit H2C without auth interceptor fails closed",
			cfg:     Config{H2C: true},
			wantErr: true,
		},
		{
			name:    "explicit H2C with test opt-in succeeds",
			cfg:     Config{H2C: true, AllowUnauthenticatedForTests: true},
			wantErr: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(tc.cfg, st, svcs, talosEng)
			if (err != nil) != tc.wantErr {
				t.Fatalf("server.New err=%v, wantErr=%v", err, tc.wantErr)
			}
		})
	}
}
