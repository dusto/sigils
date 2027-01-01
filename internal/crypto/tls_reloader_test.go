package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func generateTestCertSignedBy(t *testing.T, serial int64, cn string, isCA bool, parentCert *x509.Certificate, parentKey *ecdsa.PrivateKey, extUsage []x509.ExtKeyUsage) (certPEM, keyPEM []byte, parsed *x509.Certificate, priv *ecdsa.PrivateKey) {
	t.Helper()
	var err error
	priv, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"admin"}},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Duration(serial) * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           extUsage,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	}
	signerCert := tmpl
	signerKey := priv
	if parentCert != nil && parentKey != nil {
		signerCert = parentCert
		signerKey = parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &priv.PublicKey, signerKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	parsed, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, parsed, priv
}

// writeK8sSecretDir lays out a Kubernetes-style projected Secret directory:
//
//	<dir>/<versionDir>/<file>
//	<dir>/..data -> <versionDir>
//	<dir>/<file> -> ..data/<file>
func writeK8sSecretDir(t *testing.T, dir, versionDir string, files map[string][]byte) {
	t.Helper()
	verPath := filepath.Join(dir, versionDir)
	if err := os.MkdirAll(verPath, 0o755); err != nil {
		t.Fatalf("MkdirAll %s: %v", verPath, err)
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(verPath, name), content, 0o600); err != nil {
			t.Fatalf("WriteFile %s: %v", name, err)
		}
	}
	tmpLink := filepath.Join(dir, "..data_tmp")
	_ = os.Remove(tmpLink)
	if err := os.Symlink(versionDir, tmpLink); err != nil {
		t.Fatalf("Symlink tmp: %v", err)
	}
	if err := os.Rename(tmpLink, filepath.Join(dir, "..data")); err != nil {
		t.Fatalf("Rename ..data: %v", err)
	}
	for name := range files {
		linkPath := filepath.Join(dir, name)
		if _, err := os.Lstat(linkPath); os.IsNotExist(err) {
			if err := os.Symlink(filepath.Join("..data", name), linkPath); err != nil {
				t.Fatalf("Symlink %s: %v", name, err)
			}
		}
	}
}

func TestServerTLSReloaderValidationTable(t *testing.T) {
	dir := t.TempDir()
	caPEM, _, caCert, caKey := generateTestCertSignedBy(t, 1, "ca-1", true, nil, nil, nil)
	srvCertPEM, srvKeyPEM, _, _ := generateTestCertSignedBy(t, 10, "localhost", false, caCert, caKey, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})

	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	caPath := filepath.Join(dir, "ca.crt")
	badCAPath := filepath.Join(dir, "bad-ca.crt")
	emptyPath := filepath.Join(dir, "empty.pem")
	whitespacePath := filepath.Join(dir, "whitespace.pem")
	_ = os.WriteFile(certPath, srvCertPEM, 0o600)
	_ = os.WriteFile(keyPath, srvKeyPEM, 0o600)
	_ = os.WriteFile(caPath, caPEM, 0o600)
	_ = os.WriteFile(badCAPath, []byte("not-a-pem"), 0o600)
	_ = os.WriteFile(emptyPath, nil, 0o600)
	_ = os.WriteFile(whitespacePath, []byte("   \n\t  "), 0o600)

	tests := []struct {
		name           string
		opts           TLSOptions
		wantErr        bool
		wantWatchCount int
	}{
		{
			name:    "cert without key fails closed",
			opts:    TLSOptions{CertFile: certPath},
			wantErr: true,
		},
		{
			name:    "key without cert fails closed",
			opts:    TLSOptions{KeyFile: keyPath},
			wantErr: true,
		},
		{
			name:    "empty cert file fails closed",
			opts:    TLSOptions{CertFile: emptyPath, KeyFile: keyPath},
			wantErr: true,
		},
		{
			name:    "empty key file fails closed",
			opts:    TLSOptions{CertFile: certPath, KeyFile: emptyPath},
			wantErr: true,
		},
		{
			name:    "empty client CA file fails closed",
			opts:    TLSOptions{CertFile: certPath, KeyFile: keyPath, ClientCAFile: emptyPath},
			wantErr: true,
		},
		{
			name:    "empty client CA file with require client cert fails closed",
			opts:    TLSOptions{CertFile: certPath, KeyFile: keyPath, ClientCAFile: emptyPath, RequireClientC: true},
			wantErr: true,
		},
		{
			name:    "whitespace-only client CA file fails closed",
			opts:    TLSOptions{CertFile: certPath, KeyFile: keyPath, ClientCAFile: whitespacePath, RequireClientC: true},
			wantErr: true,
		},
		{
			name:    "require client cert without client CA fails closed",
			opts:    TLSOptions{CertFile: certPath, KeyFile: keyPath, RequireClientC: true},
			wantErr: true,
		},
		{
			name:    "invalid client CA fails closed",
			opts:    TLSOptions{CertFile: certPath, KeyFile: keyPath, ClientCAFile: badCAPath},
			wantErr: true,
		},
		{
			name:           "valid server cert and key succeeds",
			opts:           TLSOptions{CertFile: certPath, KeyFile: keyPath},
			wantErr:        false,
			wantWatchCount: 2,
		},
		{
			name:           "valid server cert, key, and mTLS client CA succeeds",
			opts:           TLSOptions{CertFile: certPath, KeyFile: keyPath, ClientCAFile: caPath, RequireClientC: true, PQCOnly: true},
			wantErr:        false,
			wantWatchCount: 3,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, err := NewServerTLSReloader(tc.opts, nil)
			if (err != nil) != tc.wantErr {
				t.Fatalf("NewServerTLSReloader err=%v, wantErr=%v", err, tc.wantErr)
			}
			if _, cfgErr := NewServerTLSConfig(tc.opts); (cfgErr != nil) != tc.wantErr {
				t.Fatalf("NewServerTLSConfig err=%v, wantErr=%v", cfgErr, tc.wantErr)
			}
			if tc.wantErr {
				return
			}
			if got := len(r.WatchedFiles()); got != tc.wantWatchCount {
				t.Fatalf("WatchedFiles len=%d, want %d", got, tc.wantWatchCount)
			}
			if r.LeafNotAfter().IsZero() {
				t.Fatalf("expected non-zero LeafNotAfter")
			}
			if tc.opts.ClientCAFile != "" && r.ClientCANotAfter().IsZero() {
				t.Fatalf("expected non-zero ClientCANotAfter")
			}
			reloaded, err := r.Reload()
			if err != nil || reloaded {
				t.Fatalf("expected no-op Reload on unchanged files, got reloaded=%v err=%v", reloaded, err)
			}
		})
	}
}

func TestServerTLSReloaderHotReloadCertAndClientCAViaK8sSymlink(t *testing.T) {
	// Generate server CA + server certs v1 (serial 101) and v2 (serial 202).
	srvCAPEM, _, srvCACert, srvCAKey := generateTestCertSignedBy(t, 1, "srv-ca", true, nil, nil, nil)
	srvCert1PEM, srvKey1PEM, _, _ := generateTestCertSignedBy(t, 101, "localhost", false, srvCACert, srvCAKey, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	srvCert2PEM, srvKey2PEM, _, _ := generateTestCertSignedBy(t, 202, "localhost", false, srvCACert, srvCAKey, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})

	// Generate two distinct client CAs (A and B) and matching client certs.
	clientCAA_PEM, _, clientCAA, clientCAAKey := generateTestCertSignedBy(t, 11, "client-ca-a", true, nil, nil, nil)
	clientCAB_PEM, _, clientCAB, clientCABKey := generateTestCertSignedBy(t, 12, "client-ca-b", true, nil, nil, nil)
	cliACertPEM, cliAKeyPEM, _, _ := generateTestCertSignedBy(t, 301, "client-a", false, clientCAA, clientCAAKey, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	cliBCertPEM, cliBKeyPEM, _, _ := generateTestCertSignedBy(t, 302, "client-b", false, clientCAB, clientCABKey, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})

	cliAPair, err := tls.X509KeyPair(cliACertPEM, cliAKeyPEM)
	if err != nil {
		t.Fatalf("cliAPair: %v", err)
	}
	cliBPair, err := tls.X509KeyPair(cliBCertPEM, cliBKeyPEM)
	if err != nil {
		t.Fatalf("cliBPair: %v", err)
	}

	secretDir := t.TempDir()
	writeK8sSecretDir(t, secretDir, "..v1", map[string][]byte{
		"tls.crt": srvCert1PEM,
		"tls.key": srvKey1PEM,
		"ca.crt":  clientCAA_PEM,
	})

	reloader, err := NewServerTLSReloader(TLSOptions{
		CertFile:       filepath.Join(secretDir, "tls.crt"),
		KeyFile:        filepath.Join(secretDir, "tls.key"),
		ClientCAFile:   filepath.Join(secretDir, "ca.crt"),
		RequireClientC: true,
		NextProtos:     []string{"h2", "http/1.1"},
	}, nil)
	if err != nil {
		t.Fatalf("NewServerTLSReloader: %v", err)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", reloader.TLSConfig())
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_ = conn.(*tls.Conn).Handshake()
				// Read a byte so TLS 1.3 post-handshake client-cert alerts propagate cleanly.
				buf := make([]byte, 1)
				_, _ = conn.Read(buf)
			}(c)
		}
	}()

	srvPool := x509.NewCertPool()
	srvPool.AppendCertsFromPEM(srvCAPEM)

	dial := func(clientPair tls.Certificate) (serial int64, proto string, err error) {
		conn, dErr := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			MinVersion:   tls.VersionTLS13,
			RootCAs:      srvPool,
			ServerName:   "localhost",
			NextProtos:   []string{"h2", "http/1.1"},
			Certificates: []tls.Certificate{clientPair},
		})
		if dErr != nil {
			return 0, "", dErr
		}
		defer func() { _ = conn.Close() }()
		// Force TLS 1.3 server verification of client certificate by writing and reading EOF/alert.
		if _, wErr := conn.Write([]byte("x")); wErr != nil {
			return 0, "", wErr
		}
		_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		buf := make([]byte, 1)
		if _, rErr := conn.Read(buf); rErr != nil {
			var ne net.Error
			if (!errors.As(rErr, &ne) || !ne.Timeout()) && !errors.Is(rErr, io.EOF) {
				return 0, "", rErr
			}
		}
		st := conn.ConnectionState()
		return st.PeerCertificates[0].SerialNumber.Int64(), st.NegotiatedProtocol, nil
	}

	// 1. Initial state: Cert v1 (101), ClientCA-A accepted, ClientCA-B rejected.
	ser, proto, err := dial(cliAPair)
	if err != nil {
		t.Fatalf("expected client A to succeed initially: %v", err)
	}
	if ser != 101 || proto != "h2" {
		t.Fatalf("expected serial=101 proto=h2, got serial=%d proto=%q", ser, proto)
	}
	if _, _, err := dial(cliBPair); err == nil {
		t.Fatalf("expected client B to be rejected before ClientCA rotation")
	}

	// 2. Atomic Kubernetes ..data symlink swap to Cert v2 (202) + ClientCA-B.
	writeK8sSecretDir(t, secretDir, "..v2", map[string][]byte{
		"tls.crt": srvCert2PEM,
		"tls.key": srvKey2PEM,
		"ca.crt":  clientCAB_PEM,
	})
	reloaded, err := reloader.Reload()
	if err != nil || !reloaded {
		t.Fatalf("expected reload to succeed after symlink swap, got reloaded=%v err=%v", reloaded, err)
	}

	// 3. New handshakes MUST present Cert v2 (202), accept ClientCA-B, and reject ClientCA-A (S-0013 R2).
	ser, proto, err = dial(cliBPair)
	if err != nil {
		t.Fatalf("expected client B to succeed after mTLS CA reload: %v", err)
	}
	if ser != 202 || proto != "h2" {
		t.Fatalf("expected serial=202 proto=h2 after rotation, got serial=%d proto=%q", ser, proto)
	}
	if _, _, err := dial(cliAPair); err == nil {
		t.Fatalf("expected client A to be rejected after mTLS CA rotated to CA-B")
	}

	// 4. Corrupt cert/key swap MUST fail reload and retain LKG Cert v2 + ClientCA-B (S-0013 R2).
	writeK8sSecretDir(t, secretDir, "..v3-bad", map[string][]byte{
		"tls.crt": []byte("corrupt-cert"),
		"tls.key": srvKey2PEM,
		"ca.crt":  clientCAB_PEM,
	})
	if reloaded, err := reloader.Reload(); err == nil || reloaded {
		t.Fatalf("expected reload to fail on corrupt cert, got reloaded=%v err=%v", reloaded, err)
	}
	ser, proto, err = dial(cliBPair)
	if err != nil || ser != 202 || proto != "h2" {
		t.Fatalf("expected LKG cert 202 + CA-B to remain active after failed reload, got ser=%d proto=%q err=%v", ser, proto, err)
	}

	// 5. Zero-byte server cert swap MUST fail reload and retain LKG Cert v2 + ClientCA-B.
	writeK8sSecretDir(t, secretDir, "..v4-empty-cert", map[string][]byte{
		"tls.crt": nil,
		"tls.key": srvKey2PEM,
		"ca.crt":  clientCAB_PEM,
	})
	if reloaded, err := reloader.Reload(); err == nil || reloaded {
		t.Fatalf("expected reload to fail on empty server cert, got reloaded=%v err=%v", reloaded, err)
	}
	ser, proto, err = dial(cliBPair)
	if err != nil || ser != 202 || proto != "h2" {
		t.Fatalf("expected LKG cert 202 + CA-B to remain active after empty cert reload, got ser=%d proto=%q err=%v", ser, proto, err)
	}

	// 6. Zero-byte client CA swap MUST fail reload and MUST NOT downgrade ClientAuth to NoClientCert.
	writeK8sSecretDir(t, secretDir, "..v5-empty-ca", map[string][]byte{
		"tls.crt": srvCert2PEM,
		"tls.key": srvKey2PEM,
		"ca.crt":  nil,
	})
	if reloaded, err := reloader.Reload(); err == nil || reloaded {
		t.Fatalf("expected reload to fail on empty client CA, got reloaded=%v err=%v", reloaded, err)
	}
	ser, proto, err = dial(cliBPair)
	if err != nil || ser != 202 || proto != "h2" {
		t.Fatalf("expected LKG cert 202 + CA-B to remain active after empty CA reload, got ser=%d proto=%q err=%v", ser, proto, err)
	}
	if _, _, err := dial(cliAPair); err == nil {
		t.Fatalf("expected client A to remain rejected (mTLS not downgraded) after empty CA reload")
	}

	// 7. Partially truncated 2-CA bundle MUST fail reload and retain LKG ClientCA-B (never silently dropping CA 2).
	truncatedTwoCA := append(append([]byte(nil), clientCAA_PEM...), clientCAB_PEM[:len(clientCAB_PEM)/2]...)
	writeK8sSecretDir(t, secretDir, "..v6-truncated-two-ca", map[string][]byte{
		"tls.crt": srvCert2PEM,
		"tls.key": srvKey2PEM,
		"ca.crt":  truncatedTwoCA,
	})
	if reloaded, err := reloader.Reload(); err == nil || reloaded {
		t.Fatalf("expected reload to fail on partially truncated 2-CA bundle, got reloaded=%v err=%v", reloaded, err)
	}
	ser, proto, err = dial(cliBPair)
	if err != nil || ser != 202 || proto != "h2" {
		t.Fatalf("expected LKG cert 202 + CA-B to remain active after truncated 2-CA bundle reload, got ser=%d proto=%q err=%v", ser, proto, err)
	}
	if _, _, err := dial(cliAPair); err == nil {
		t.Fatalf("expected client A to remain rejected after failed truncated 2-CA reload")
	}

	// 8. Complete valid 2-CA bundle reloads cleanly and accepts BOTH ClientCA-A and ClientCA-B.
	validTwoCA := append(append([]byte(nil), clientCAA_PEM...), clientCAB_PEM...)
	writeK8sSecretDir(t, secretDir, "..v7-valid-two-ca", map[string][]byte{
		"tls.crt": srvCert2PEM,
		"tls.key": srvKey2PEM,
		"ca.crt":  validTwoCA,
	})
	if reloaded, err := reloader.Reload(); err != nil || !reloaded {
		t.Fatalf("expected valid 2-CA bundle reload to succeed, got reloaded=%v err=%v", reloaded, err)
	}
	if _, _, err := dial(cliAPair); err != nil {
		t.Fatalf("expected client A to succeed with valid 2-CA bundle: %v", err)
	}
	if _, _, err := dial(cliBPair); err != nil {
		t.Fatalf("expected client B to succeed with valid 2-CA bundle: %v", err)
	}

	// 9. PrepareServerTLS + ApplyPrepared publishes the validated snapshot without re-reading disk.
	nextDir := t.TempDir()
	nextCertPath := filepath.Join(nextDir, "tls.crt")
	nextKeyPath := filepath.Join(nextDir, "tls.key")
	nextCAPath := filepath.Join(nextDir, "ca.crt")
	_ = os.WriteFile(nextCertPath, srvCert1PEM, 0o600)
	_ = os.WriteFile(nextKeyPath, srvKey1PEM, 0o600)
	_ = os.WriteFile(nextCAPath, clientCAA_PEM, 0o600)
	snap, err := PrepareServerTLS(TLSOptions{
		CertFile:       nextCertPath,
		KeyFile:        nextKeyPath,
		ClientCAFile:   nextCAPath,
		RequireClientC: true,
		NextProtos:     []string{"h2", "http/1.1"},
	})
	if err != nil {
		t.Fatalf("PrepareServerTLS: %v", err)
	}
	// Remove files on disk BEFORE publishing to prove ApplyPrepared does not re-read disk.
	_ = os.Remove(nextCertPath)
	_ = os.Remove(nextKeyPath)
	_ = os.Remove(nextCAPath)
	if !reloader.ApplyPrepared(snap) {
		t.Fatalf("expected ApplyPrepared to report TLS state changed")
	}
	if got := reloader.WatchedFiles(); len(got) != 3 || got[0] != nextCertPath {
		t.Fatalf("expected WatchedFiles to switch to prepared paths, got %v", got)
	}
	ser, proto, err = dial(cliAPair)
	if err != nil || ser != 101 || proto != "h2" {
		t.Fatalf("expected prepared cert 101 + CA-A to be active after ApplyPrepared, got ser=%d proto=%q err=%v", ser, proto, err)
	}
}

func TestStrictCABundleValidationTable(t *testing.T) {
	ca1PEM, _, _, _ := generateTestCertSignedBy(t, 1, "ca-1", true, nil, nil, nil)
	ca2PEM, _, _, _ := generateTestCertSignedBy(t, 2, "ca-2", true, nil, nil, nil)
	srvCertPEM, srvKeyPEM, _, _ := generateTestCertSignedBy(t, 10, "localhost", false, nil, nil, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	srvPair, err := tls.X509KeyPair(srvCertPEM, srvKeyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}

	corruptDERBlock := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not-valid-der")})
	wrongTypeBlock := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("abc")})

	tests := []struct {
		name    string
		caPEM   []byte
		wantErr bool
	}{
		{
			name:    "valid two-certificate bundle accepted",
			caPEM:   append(append([]byte(nil), ca1PEM...), ca2PEM...),
			wantErr: false,
		},
		{
			name:    "valid bundle with leading comments accepted",
			caPEM:   append(append([]byte("# CA 1\n"), ca1PEM...), append([]byte("# CA 2\n"), ca2PEM...)...),
			wantErr: false,
		},
		{
			name:    "partially truncated second certificate rejected",
			caPEM:   append(append([]byte(nil), ca1PEM...), ca2PEM[:len(ca2PEM)/2]...),
			wantErr: true,
		},
		{
			name:    "truncated header after first certificate rejected",
			caPEM:   append(append([]byte(nil), ca1PEM...), []byte("-----BEG")...),
			wantErr: true,
		},
		{
			name:    "corrupt DER in second certificate rejected",
			caPEM:   append(append([]byte(nil), ca1PEM...), corruptDERBlock...),
			wantErr: true,
		},
		{
			name:    "truncated certificate sandwiched between two valid certificates rejected",
			caPEM:   append(append(append([]byte(nil), ca1PEM...), ca2PEM[:len(ca2PEM)/2]...), ca2PEM...),
			wantErr: true,
		},
		{
			name:    "non-CERTIFICATE PEM block rejected",
			caPEM:   append(append([]byte(nil), ca1PEM...), wrongTypeBlock...),
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, srvErr := NewServerTLSConfig(TLSOptions{
				Certificates:   []tls.Certificate{srvPair},
				ClientCAPEM:    tc.caPEM,
				RequireClientC: true,
			})
			if (srvErr != nil) != tc.wantErr {
				t.Fatalf("NewServerTLSConfig err=%v, wantErr=%v", srvErr, tc.wantErr)
			}
			_, cliErr := NewClientTLSConfig(TLSOptions{
				RootCAPEM: tc.caPEM,
			})
			if (cliErr != nil) != tc.wantErr {
				t.Fatalf("NewClientTLSConfig err=%v, wantErr=%v", cliErr, tc.wantErr)
			}
		})
	}
}
