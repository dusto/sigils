package crypto

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func generateTestCAAndServerCert(t *testing.T) (caCertPEM, caKeyPEM, srvCertPEM, srvKeyPEM []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("gen CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "sigils-test-ca"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	caKeyDER, err := x509.MarshalPKCS8PrivateKey(caKey)
	if err != nil {
		t.Fatalf("marshal CA key: %v", err)
	}
	caCertPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caKeyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: caKeyDER})

	srvKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("gen server key: %v", err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create server cert: %v", err)
	}
	srvKeyDER, err := x509.MarshalPKCS8PrivateKey(srvKey)
	if err != nil {
		t.Fatalf("marshal server key: %v", err)
	}
	srvCertPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	srvKeyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: srvKeyDER})
	return
}

func TestTLS13AndStrictPQC(t *testing.T) {
	caCertPEM, _, srvCertPEM, srvKeyPEM := generateTestCAAndServerCert(t)
	srvCert, err := tls.X509KeyPair(srvCertPEM, srvKeyPEM)
	if err != nil {
		t.Fatalf("load server keypair: %v", err)
	}

	srvCfg, err := NewServerTLSConfig(TLSOptions{
		Certificates: []tls.Certificate{srvCert},
		PQCOnly:      true,
	})
	if err != nil {
		t.Fatalf("NewServerTLSConfig: %v", err)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_ = c.(*tls.Conn).Handshake()
			}(conn)
		}
	}()

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caCertPEM)

	pqcCliCfg, err := NewClientTLSConfig(TLSOptions{
		RootCAPEM:  caCertPEM,
		ServerName: "localhost",
		PQCOnly:    true,
	})
	if err != nil {
		t.Fatalf("NewClientTLSConfig: %v", err)
	}

	tests := []struct {
		name        string
		clientCfg   *tls.Config
		wantErr     bool
		wantVersion uint16
	}{
		{
			name: "rejects TLS 1.2 client",
			clientCfg: &tls.Config{
				MaxVersion: tls.VersionTLS12,
				RootCAs:    pool,
				ServerName: "localhost",
			},
			wantErr: true,
		},
		{
			name: "rejects classical-only TLS 1.3 client in PQC-only mode",
			clientCfg: &tls.Config{
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
				RootCAs:          pool,
				ServerName:       "localhost",
			},
			wantErr: true,
		},
		{
			name:        "accepts PQC TLS 1.3 client",
			clientCfg:   pqcCliCfg,
			wantErr:     false,
			wantVersion: tls.VersionTLS13,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := tls.Dial("tcp", ln.Addr().String(), tc.clientCfg)
			if tc.wantErr {
				if err == nil {
					_ = conn.Close()
					t.Fatalf("expected TLS handshake to fail")
				}
				return
			}
			if err != nil {
				t.Fatalf("expected TLS handshake to succeed: %v", err)
			}
			state := conn.ConnectionState()
			_ = conn.Close()
			if state.Version != tc.wantVersion {
				t.Fatalf("expected TLS version 0x%x, got 0x%x", tc.wantVersion, state.Version)
			}
		})
	}
}

func TestKeyManagerSealOpenRotateAndFilePersistence(t *testing.T) {
	ctx := context.Background()
	keyPath := filepath.Join(t.TempDir(), "sigils.key")

	km, err := LoadOrCreateKeyFile(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateKeyFile: %v", err)
	}
	origKeyID := km.KeyID()

	secret := []byte(`{"cluster":"prod","ca_key":"super-secret-material"}`)
	env, err := km.Seal(ctx, secret)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if env.KEMAlg != AlgMLKEM1024 || env.AEADAlg != AlgAES256GCM || env.KDFAlg != AlgHKDFSHA384 {
		t.Fatalf("unexpected envelope algorithms: %+v", env)
	}
	if env.KeyID != origKeyID {
		t.Fatalf("expected key_id %s, got %s", origKeyID, env.KeyID)
	}

	rawEnv, err := env.Marshal()
	if err != nil {
		t.Fatalf("Marshal envelope: %v", err)
	}
	parsedEnv, err := UnmarshalEnvelope(rawEnv)
	if err != nil {
		t.Fatalf("UnmarshalEnvelope: %v", err)
	}

	opened, err := km.Open(ctx, parsedEnv)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(opened, secret) {
		t.Fatalf("decrypted plaintext mismatch")
	}

	// Rotate master key and re-wrap.
	newKeyID, err := km.RotateMasterKey(ctx)
	if err != nil {
		t.Fatalf("RotateMasterKey: %v", err)
	}
	if newKeyID == origKeyID {
		t.Fatalf("expected new key ID after rotation")
	}

	rewrapped, err := km.RewrapEnvelope(ctx, parsedEnv)
	if err != nil {
		t.Fatalf("RewrapEnvelope: %v", err)
	}
	if rewrapped.KeyID != newKeyID {
		t.Fatalf("expected rewrapped key_id %s, got %s", newKeyID, rewrapped.KeyID)
	}

	// Retire old key and confirm rewrapped envelope still decrypts after reload.
	if err := km.RetireKey(origKeyID); err != nil {
		t.Fatalf("RetireKey: %v", err)
	}
	reloaded, err := LoadOrCreateKeyFile(keyPath)
	if err != nil {
		t.Fatalf("reload keyfile: %v", err)
	}
	openedAfterRotate, err := reloaded.Open(ctx, rewrapped)
	if err != nil {
		t.Fatalf("Open after rotate & reload: %v", err)
	}
	if !bytes.Equal(openedAfterRotate, secret) {
		t.Fatalf("decrypted plaintext mismatch after rotate")
	}
	if _, err := reloaded.Open(ctx, parsedEnv); err == nil {
		t.Fatalf("expected old envelope to fail after retiring old key")
	}

	// Offline SealToPublicKey targeting reloaded KM.
	pubBytes, err := reloaded.PublicKey()
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	exportEnv, err := SealToPublicKey(pubBytes, reloaded.KeyID(), secret)
	if err != nil {
		t.Fatalf("SealToPublicKey: %v", err)
	}
	openedExport, err := reloaded.Open(ctx, exportEnv)
	if err != nil {
		t.Fatalf("Open SealToPublicKey envelope: %v", err)
	}
	if !bytes.Equal(openedExport, secret) {
		t.Fatalf("offline export plaintext mismatch")
	}
}

func TestDigestsArgon2idAndMLDSA87(t *testing.T) {
	payload := []byte("sigils-state-snapshot-v1")
	h384 := SHA384Hex(payload)

	t.Run("sha384", func(t *testing.T) {
		tests := []struct {
			name    string
			payload []byte
			want    bool
		}{
			{name: "matching payload verifies", payload: payload, want: true},
			{name: "tampered payload rejected", payload: []byte("tampered"), want: false},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				if got := VerifySHA384(tc.payload, h384); got != tc.want {
					t.Fatalf("VerifySHA384 = %v, want %v", got, tc.want)
				}
			})
		}
	})

	t.Run("argon2id", func(t *testing.T) {
		token := "sgl_test_secret_bearer_token_12345"
		encoded, err := HashTokenArgon2id(token)
		if err != nil {
			t.Fatalf("HashTokenArgon2id: %v", err)
		}
		tests := []struct {
			name  string
			token string
			want  bool
		}{
			{name: "matching token verifies", token: token, want: true},
			{name: "wrong token rejected", token: "wrong-token", want: false},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				ok, err := VerifyTokenArgon2id(tc.token, encoded)
				if err != nil {
					t.Fatalf("VerifyTokenArgon2id: %v", err)
				}
				if ok != tc.want {
					t.Fatalf("VerifyTokenArgon2id = %v, want %v", ok, tc.want)
				}
			})
		}
	})

	t.Run("mldsa87", func(t *testing.T) {
		kp, err := GenerateMLDSA87Key()
		if err != nil {
			t.Fatalf("GenerateMLDSA87Key: %v", err)
		}
		sig, err := SignMLDSA87(kp.Private, payload)
		if err != nil {
			t.Fatalf("SignMLDSA87: %v", err)
		}
		tampered := append([]byte(nil), payload...)
		tampered[0] ^= 0xff

		tests := []struct {
			name    string
			payload []byte
			wantErr bool
		}{
			{name: "valid signature verifies", payload: payload, wantErr: false},
			{name: "tampered payload rejected", payload: tampered, wantErr: true},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				err := VerifyMLDSA87(kp.Public.Bytes(), tc.payload, sig)
				if (err != nil) != tc.wantErr {
					t.Fatalf("VerifyMLDSA87 err=%v, wantErr=%v", err, tc.wantErr)
				}
			})
		}
	})
}

func TestCertSignerMintClientCert(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCAAndServerCert(t)
	signer := NewDefaultCertSigner()
	now := time.Now().UTC().Truncate(time.Second)

	tests := []struct {
		name    string
		req     CertMintRequest
		wantErr bool
		wantTTL time.Duration
	}{
		{
			name: "mints valid ephemeral client cert within max TTL",
			req: CertMintRequest{
				CACertPEM:     caCertPEM,
				CAKeyPEM:      caKeyPEM,
				Subject:       "alice@example.com",
				Organizations: []string{"os:reader", "platform-admins"},
				TTL:           15 * time.Minute,
				MaxTTL:        time.Hour,
				Now:           now,
			},
			wantErr: false,
			wantTTL: 15 * time.Minute,
		},
		{
			name: "rejects TTL exceeding MaxTTL",
			req: CertMintRequest{
				CACertPEM: caCertPEM,
				CAKeyPEM:  caKeyPEM,
				Subject:   "alice@example.com",
				TTL:       2 * time.Hour,
				MaxTTL:    time.Hour,
				Now:       now,
			},
			wantErr: true,
		},
	}

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caCertPEM)

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			minted, err := signer.MintClientCert(context.Background(), tc.req)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected MintClientCert to fail")
				}
				return
			}
			if err != nil {
				t.Fatalf("MintClientCert: %v", err)
			}
			if minted.NotAfter.Sub(minted.NotBefore) != tc.wantTTL {
				t.Fatalf("expected %s TTL, got %s", tc.wantTTL, minted.NotAfter.Sub(minted.NotBefore))
			}

			block, _ := pem.Decode(minted.CertPEM)
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				t.Fatalf("parse minted cert: %v", err)
			}
			if cert.Subject.CommonName != tc.req.Subject {
				t.Fatalf("unexpected CN: %s", cert.Subject.CommonName)
			}
			if _, err := cert.Verify(x509.VerifyOptions{
				Roots:       pool,
				CurrentTime: now.Add(time.Minute),
				KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			}); err != nil {
				t.Fatalf("minted cert failed CA verification: %v", err)
			}
		})
	}
}

func TestKeyManagerFailedRotationDoesNotPublishKey(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "keys")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	keyPath := filepath.Join(dir, "sigils.key")

	km, err := LoadOrCreateKeyFile(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateKeyFile: %v", err)
	}
	origKeyID := km.KeyID()
	envBefore, err := km.Seal(ctx, []byte("secret-before"))
	if err != nil {
		t.Fatalf("Seal before: %v", err)
	}

	// Make directory read-only so writing/renaming the temp keyfile fails.
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatalf("chmod ro: %v", err)
	}
	defer func() { _ = os.Chmod(dir, 0o700) }()

	if _, err := km.RotateMasterKey(ctx); err == nil {
		t.Fatalf("expected RotateMasterKey to fail when keyfile directory is read-only")
	}
	if km.KeyID() != origKeyID {
		t.Fatalf("failed rotation mutated active key_id: got %s, want %s", km.KeyID(), origKeyID)
	}

	// Subsequent writes must still seal with the persisted original key and survive restart.
	envAfter, err := km.Seal(ctx, []byte("secret-after-failed-rotate"))
	if err != nil {
		t.Fatalf("Seal after failed rotation: %v", err)
	}
	if envAfter.KeyID != origKeyID {
		t.Fatalf("expected post-failed-rotation envelope to use %s, got %s", origKeyID, envAfter.KeyID)
	}

	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod rw: %v", err)
	}
	reloaded, err := LoadOrCreateKeyFile(keyPath)
	if err != nil {
		t.Fatalf("reload keyfile: %v", err)
	}
	cases := []struct {
		name string
		env  *Envelope
		want string
	}{
		{name: "sealed before failed rotation", env: envBefore, want: "secret-before"},
		{name: "sealed after failed rotation", env: envAfter, want: "secret-after-failed-rotate"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plain, err := reloaded.Open(ctx, tc.env)
			if err != nil {
				t.Fatalf("reloaded.Open: %v", err)
			}
			if string(plain) != tc.want {
				t.Fatalf("reloaded.Open = %q, want %q", plain, tc.want)
			}
		})
	}
}
