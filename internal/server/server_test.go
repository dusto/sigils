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

	// 1. Default empty config (no TLS, H2C=false) must fail closed.
	if _, err := New(Config{}, st, svcs, talosEng); err == nil {
		t.Fatalf("expected server.New to reject missing TLS when H2C is false")
	}

	// 2. Partial TLS (cert without key) must fail closed even if H2C=true.
	if _, err := New(Config{
		TLS: &sigilscrypto.TLSOptions{CertFile: "/tmp/cert.pem"},
		H2C: true,
	}, st, svcs, talosEng); err == nil {
		t.Fatalf("expected server.New to reject partial TLS configuration")
	}

	// 3. Explicit H2C without partial TLS succeeds (documented mesh/bootstrap mode).
	if _, err := New(Config{H2C: true}, st, svcs, talosEng); err != nil {
		t.Fatalf("expected explicit H2C mode to succeed: %v", err)
	}
}
