package server

import (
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
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/gen/proto/sigils/v1/sigilsv1connect"
	"github.com/dusto/sigils/internal/api"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/talos"
)

func generateLoopbackTLSFiles(t *testing.T) (certFile, keyFile string, rootPool *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	dir := t.TempDir()
	certFile = filepath.Join(dir, "server.crt")
	keyFile = filepath.Join(dir, "server.key")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatalf("WriteFile cert: %v", err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatalf("WriteFile key: %v", err)
	}
	return certFile, keyFile, pool
}

func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen free port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestProductionTLSNegotiatesHTTP2AndServesNativeGRPC(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	km, err := sigilscrypto.NewEphemeralKeyManager()
	if err != nil {
		t.Fatalf("NewEphemeralKeyManager: %v", err)
	}
	celEng, _ := inventory.NewCELEngine()
	talosEng := talos.NewEngine(st, km)
	svcs := api.NewServices(api.Dependencies{Store: st, KeyManager: km, CELEngine: celEng, TalosEngine: talosEng})

	certFile, keyFile, rootPool := generateLoopbackTLSFiles(t)
	rpcAddr := freeLoopbackAddr(t)
	metAddr := freeLoopbackAddr(t)

	var bgStarted atomic.Bool
	srv, err := New(Config{
		ControlPlaneAddr:             rpcAddr,
		MetricsAddr:                  metAddr,
		AllowUnauthenticatedForTests: true,
		TLS: &sigilscrypto.TLSOptions{
			CertFile: certFile,
			KeyFile:  keyFile,
		},
		BackgroundTasks: []func(ctx context.Context) error{
			func(bgCtx context.Context) error {
				bgStarted.Store(true)
				<-bgCtx.Done()
				return nil
			},
		},
	}, st, svcs, talosEng)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Run(ctx)
	}()

	// Wait for TLS listener to accept connections and verify ALPN negotiates "h2" over TLS 1.3 (S-0003 R1).
	var negotiatedProto string
	var tlsVer uint16
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, dialErr := tls.DialWithDialer(&net.Dialer{Timeout: 200 * time.Millisecond}, "tcp", rpcAddr, &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    rootPool,
			NextProtos: []string{"h2", "http/1.1"},
		})
		if dialErr == nil {
			state := conn.ConnectionState()
			negotiatedProto = state.NegotiatedProtocol
			tlsVer = state.Version
			_ = conn.Close()
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if tlsVer != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3, got 0x%x", tlsVer)
	}
	if negotiatedProto != "h2" {
		t.Fatalf("expected ALPN negotiated protocol %q, got %q (breaks native gRPC / S-0003 R1)", "h2", negotiatedProto)
	}

	// Execute a native gRPC RPC over HTTP/2 + TLS 1.3 against the production Server.
	h2Protos := new(http.Protocols)
	h2Protos.SetHTTP2(true)
	httpCli := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS13,
				RootCAs:    rootPool,
				NextProtos: []string{"h2"},
			},
			Protocols: h2Protos,
		},
		Timeout: 5 * time.Second,
	}
	grpcClient := sigilsv1connect.NewClusterServiceClient(httpCli, "https://"+rpcAddr, connect.WithGRPC())
	resp, err := grpcClient.ListClusters(ctx, connect.NewRequest(&sigilsv1.ListClustersRequest{}))
	if err != nil {
		t.Fatalf("native gRPC ListClusters over TLS failed: %v", err)
	}
	if resp == nil || resp.Msg == nil {
		t.Fatalf("expected non-nil gRPC response")
	}
	if !bgStarted.Load() {
		t.Fatalf("expected server background task to have started")
	}

	cancel()
	select {
	case runErr := <-errCh:
		if runErr != nil {
			t.Fatalf("server.Run exited with error: %v", runErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("server.Run did not shut down cleanly")
	}
}
