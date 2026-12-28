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

	// 1. Reject TLS 1.2 client.
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caCertPEM)
	tls12Conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		MaxVersion: tls.VersionTLS12,
		RootCAs:    pool,
		ServerName: "localhost",
	})
	if err == nil {
		_ = tls12Conn.Close()
		t.Fatalf("expected TLS 1.2 handshake to be rejected")
	}

	// 2. Reject classical-only TLS 1.3 client in PQC-only mode.
	classicalConn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		RootCAs:          pool,
		ServerName:       "localhost",
	})
	if err == nil {
		_ = classicalConn.Close()
		t.Fatalf("expected classical-only TLS 1.3 handshake to fail in PQC-only mode")
	}

	// 3. Succeed with PQC client config.
	cliCfg, err := NewClientTLSConfig(TLSOptions{
		RootCAPEM:  caCertPEM,
		ServerName: "localhost",
		PQCOnly:    true,
	})
	if err != nil {
		t.Fatalf("NewClientTLSConfig: %v", err)
	}
	pqcConn, err := tls.Dial("tcp", ln.Addr().String(), cliCfg)
	if err != nil {
		t.Fatalf("expected PQC TLS 1.3 handshake to succeed: %v", err)
	}
	state := pqcConn.ConnectionState()
	_ = pqcConn.Close()
	if state.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3, got 0x%x", state.Version)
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
	if !VerifySHA384(payload, h384) {
		t.Fatalf("SHA-384 verify failed")
	}
	if VerifySHA384([]byte("tampered"), h384) {
		t.Fatalf("expected tampered SHA-384 verify to fail")
	}

	token := "sgl_test_secret_bearer_token_12345"
	encoded, err := HashTokenArgon2id(token)
	if err != nil {
		t.Fatalf("HashTokenArgon2id: %v", err)
	}
	ok, err := VerifyTokenArgon2id(token, encoded)
	if err != nil || !ok {
		t.Fatalf("expected Argon2id token verify to succeed: ok=%v err=%v", ok, err)
	}
	ok, err = VerifyTokenArgon2id("wrong-token", encoded)
	if err != nil || ok {
		t.Fatalf("expected wrong token to fail verification")
	}

	kp, err := GenerateMLDSA87Key()
	if err != nil {
		t.Fatalf("GenerateMLDSA87Key: %v", err)
	}
	sig, err := SignMLDSA87(kp.Private, payload)
	if err != nil {
		t.Fatalf("SignMLDSA87: %v", err)
	}
	if err := VerifyMLDSA87(kp.Public.Bytes(), payload, sig); err != nil {
		t.Fatalf("VerifyMLDSA87 failed: %v", err)
	}
	tampered := append([]byte(nil), payload...)
	tampered[0] ^= 0xff
	if err := VerifyMLDSA87(kp.Public.Bytes(), tampered, sig); err == nil {
		t.Fatalf("expected ML-DSA-87 verification to fail on tampered payload")
	}
}

func TestCertSignerMintClientCert(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCAAndServerCert(t)
	signer := NewDefaultCertSigner()
	now := time.Now().UTC().Truncate(time.Second)

	minted, err := signer.MintClientCert(context.Background(), CertMintRequest{
		CACertPEM:     caCertPEM,
		CAKeyPEM:      caKeyPEM,
		Subject:       "alice@example.com",
		Organizations: []string{"os:reader", "platform-admins"},
		TTL:           15 * time.Minute,
		MaxTTL:        time.Hour,
		Now:           now,
	})
	if err != nil {
		t.Fatalf("MintClientCert: %v", err)
	}
	if minted.NotAfter.Sub(minted.NotBefore) != 15*time.Minute {
		t.Fatalf("expected 15m TTL, got %s", minted.NotAfter.Sub(minted.NotBefore))
	}

	block, _ := pem.Decode(minted.CertPEM)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse minted cert: %v", err)
	}
	if cert.Subject.CommonName != "alice@example.com" {
		t.Fatalf("unexpected CN: %s", cert.Subject.CommonName)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caCertPEM)
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:       pool,
		CurrentTime: now.Add(time.Minute),
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Fatalf("minted cert failed CA verification: %v", err)
	}

	// Exceeding MaxTTL must fail.
	if _, err := signer.MintClientCert(context.Background(), CertMintRequest{
		CACertPEM: caCertPEM,
		CAKeyPEM:  caKeyPEM,
		Subject:   "alice@example.com",
		TTL:       2 * time.Hour,
		MaxTTL:    time.Hour,
	}); err == nil {
		t.Fatalf("expected TTL exceeding MaxTTL to fail")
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
	for name, tc := range map[string]struct {
		env  *Envelope
		want string
	}{
		"before": {env: envBefore, want: "secret-before"},
		"after":  {env: envAfter, want: "secret-after-failed-rotate"},
	} {
		plain, err := reloaded.Open(ctx, tc.env)
		if err != nil {
			t.Fatalf("reloaded.Open(%s): %v", name, err)
		}
		if string(plain) != tc.want {
			t.Fatalf("reloaded.Open(%s) = %q, want %q", name, plain, tc.want)
		}
	}
}
