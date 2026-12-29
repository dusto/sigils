package postgres

import (
	"crypto/tls"
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	sigilscrypto "github.com/dusto/sigils/internal/crypto"
)

func TestHardenPoolConfigPreventsPlaintextFallback(t *testing.T) {
	t.Run("RejectPlaintextPrimaryWithPQCOnly", func(t *testing.T) {
		for _, dsn := range []string{
			"postgres://user:pass@db.internal:5432/sigils?sslmode=disable",
			"postgres://user:pass@db.internal:5432/sigils?sslmode=allow",
		} {
			cfg, err := pgxpool.ParseConfig(dsn)
			if err != nil {
				t.Fatalf("ParseConfig(%s): %v", dsn, err)
			}
			if err := hardenPoolConfig(cfg, OpenOptions{DSN: dsn, PQCOnly: true}); err == nil {
				t.Fatalf("expected error for plaintext candidate in %s with PQCOnly=true", dsn)
			}
		}
	})

	t.Run("RejectPlaintextPrimaryWithExplicitTLS", func(t *testing.T) {
		dsn := "postgres://user:pass@db.internal:5432/sigils?sslmode=disable"
		cfg, err := pgxpool.ParseConfig(dsn)
		if err != nil {
			t.Fatalf("ParseConfig: %v", err)
		}
		if err := hardenPoolConfig(cfg, OpenOptions{
			DSN: dsn,
			TLS: &sigilscrypto.TLSOptions{ServerName: "db.internal"},
		}); err == nil {
			t.Fatalf("expected error for sslmode=disable when TLS options are set")
		}
	})

	t.Run("StripPreferPlaintextFallbackAndHardenMultiHost", func(t *testing.T) {
		// Default pgx sslmode=prefer produces plaintext FallbackConfig entries for each host.
		dsn := "postgres://user:pass@db1.internal:5432,db2.internal:5432/sigils"
		cfg, err := pgxpool.ParseConfig(dsn)
		if err != nil {
			t.Fatalf("ParseConfig: %v", err)
		}
		if len(cfg.ConnConfig.Fallbacks) == 0 {
			t.Fatalf("expected pgx to generate fallback candidates for default sslmode=prefer")
		}
		if err := hardenPoolConfig(cfg, OpenOptions{DSN: dsn, PQCOnly: true}); err != nil {
			t.Fatalf("hardenPoolConfig: %v", err)
		}
		if cfg.ConnConfig.TLSConfig == nil {
			t.Fatalf("expected primary TLSConfig to be set")
		}
		if cfg.ConnConfig.TLSConfig.MinVersion != tls.VersionTLS13 {
			t.Fatalf("expected TLS 1.3 on primary, got 0x%x", cfg.ConnConfig.TLSConfig.MinVersion)
		}
		for _, curve := range cfg.ConnConfig.TLSConfig.CurvePreferences {
			if curve == tls.X25519 || curve == tls.CurveP256 || curve == tls.CurveP384 {
				t.Fatalf("unexpected classical curve 0x%x in primary PQCOnly config", curve)
			}
		}
		for i, fb := range cfg.ConnConfig.Fallbacks {
			if fb.TLSConfig == nil {
				t.Fatalf("fallback %d (%s) still allows plaintext!", i, fb.Host)
			}
			if fb.TLSConfig.MinVersion != tls.VersionTLS13 {
				t.Fatalf("fallback %d (%s) expected TLS 1.3, got 0x%x", i, fb.Host, fb.TLSConfig.MinVersion)
			}
			for _, curve := range fb.TLSConfig.CurvePreferences {
				if curve == tls.X25519 || curve == tls.CurveP256 || curve == tls.CurveP384 {
					t.Fatalf("fallback %d (%s) has classical curve 0x%x in PQCOnly mode", i, fb.Host, curve)
				}
			}
		}
	})

	t.Run("RejectPlaintextTCPByDefaultEvenWithoutPQCOnly", func(t *testing.T) {
		for _, dsn := range []string{
			"postgres://user:pass@db.internal:5432/sigils?sslmode=disable",
			"postgres://user:pass@db.internal:5432/sigils?sslmode=allow",
		} {
			cfg, err := pgxpool.ParseConfig(dsn)
			if err != nil {
				t.Fatalf("ParseConfig(%s): %v", dsn, err)
			}
			if err := hardenPoolConfig(cfg, OpenOptions{DSN: dsn}); err == nil {
				t.Fatalf("expected plaintext TCP DSN %s to be rejected by default when AllowInsecurePlaintext is false", dsn)
			}
		}
	})

	t.Run("RejectPlaintextEvenWithAllowInsecureWhenPQCOnlySet", func(t *testing.T) {
		dsn := "postgres://user:pass@db.internal:5432/sigils?sslmode=disable"
		cfg, err := pgxpool.ParseConfig(dsn)
		if err != nil {
			t.Fatalf("ParseConfig: %v", err)
		}
		if err := hardenPoolConfig(cfg, OpenOptions{DSN: dsn, PQCOnly: true, AllowInsecurePlaintext: true}); err == nil {
			t.Fatalf("expected PQCOnly to override AllowInsecurePlaintext and reject plaintext TCP")
		}
	})

	t.Run("AllowExplicitInsecurePlaintextOptInWithoutTLSOrPQC", func(t *testing.T) {
		dsn := "postgres://user:pass@127.0.0.1:5432/sigils_test?sslmode=disable"
		cfg, err := pgxpool.ParseConfig(dsn)
		if err != nil {
			t.Fatalf("ParseConfig: %v", err)
		}
		if err := hardenPoolConfig(cfg, OpenOptions{DSN: dsn, AllowInsecurePlaintext: true}); err != nil {
			t.Fatalf("expected explicit AllowInsecurePlaintext without PQCOnly/TLS to succeed: %v", err)
		}
	})
}

func TestPostgresTxIsolationAndRetryClassification(t *testing.T) {
	opts := postgresTxOptions()
	if opts.IsoLevel != pgx.Serializable {
		t.Fatalf("expected pgx.Serializable transaction isolation, got %q", opts.IsoLevel)
	}
	if !isRetryableTxErr(&pgconn.PgError{Code: "40001"}) {
		t.Fatalf("expected SQLSTATE 40001 (serialization_failure) to be retryable")
	}
	if !isRetryableTxErr(fmt.Errorf("wrapped: %w", &pgconn.PgError{Code: "40P01"})) {
		t.Fatalf("expected wrapped SQLSTATE 40P01 (deadlock_detected) to be retryable")
	}
	if isRetryableTxErr(&pgconn.PgError{Code: "23505"}) {
		t.Fatalf("expected unique violation 23505 NOT to be retryable")
	}
	if isRetryableTxErr(errors.New("plain error")) {
		t.Fatalf("expected plain error NOT to be retryable")
	}
}
