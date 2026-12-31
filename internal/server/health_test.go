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
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"connectrpc.com/grpchealth"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/gen/proto/sigils/v1/sigilsv1connect"
	"github.com/dusto/sigils/internal/api"
	"github.com/dusto/sigils/internal/boothttp"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
)

type stubPingStore struct {
	store.Store
	pingErr atomic.Pointer[error]
	closed  atomic.Bool
}

func (s *stubPingStore) Ping(ctx context.Context) error {
	if ep := s.pingErr.Load(); ep != nil && *ep != nil {
		return *ep
	}
	if s.Store != nil {
		return s.Store.Ping(ctx)
	}
	return nil
}

func (s *stubPingStore) Close() error {
	s.closed.Store(true)
	if s.Store != nil {
		return s.Store.Close()
	}
	return nil
}

func TestProbeStateHealthzAndReadyzTable(t *testing.T) {
	pingFailure := errors.New("db down")
	extraFailure := errors.New("dependency not ready")

	tests := []struct {
		name            string
		started         bool
		draining        bool
		storeErr        error
		extraErr        error
		wantHealthzCode int
		wantReadyzCode  int
		wantReadyzSub   string
	}{
		{
			name:            "before startup healthz is 200 and readyz is 503",
			started:         false,
			wantHealthzCode: http.StatusOK,
			wantReadyzCode:  http.StatusServiceUnavailable,
			wantReadyzSub:   "server not started",
		},
		{
			name:            "started with healthy store returns 200 on both probes",
			started:         true,
			wantHealthzCode: http.StatusOK,
			wantReadyzCode:  http.StatusOK,
			wantReadyzSub:   "ok",
		},
		{
			name:            "transient store outage fails readyz while healthz stays 200",
			started:         true,
			storeErr:        pingFailure,
			wantHealthzCode: http.StatusOK,
			wantReadyzCode:  http.StatusServiceUnavailable,
			wantReadyzSub:   "store unavailable",
		},
		{
			name:            "draining fails readyz immediately while healthz stays 200",
			started:         true,
			draining:        true,
			wantHealthzCode: http.StatusOK,
			wantReadyzCode:  http.StatusServiceUnavailable,
			wantReadyzSub:   "server shutting down",
		},
		{
			name:            "extra readiness check failure returns 503",
			started:         true,
			extraErr:        extraFailure,
			wantHealthzCode: http.StatusOK,
			wantReadyzCode:  http.StatusServiceUnavailable,
			wantReadyzSub:   "dependency not ready",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st := &stubPingStore{}
			if tc.storeErr != nil {
				errCopy := tc.storeErr
				st.pingErr.Store(&errCopy)
			}
			var extra func(context.Context) error
			if tc.extraErr != nil {
				extra = func(context.Context) error { return tc.extraErr }
			}
			p := NewProbeState(st, 200*time.Millisecond, extra)
			if tc.started {
				p.MarkStarted()
			}
			if tc.draining {
				p.MarkDraining()
			}

			hzRec := httptest.NewRecorder()
			p.HealthzHandler().ServeHTTP(hzRec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
			if hzRec.Code != tc.wantHealthzCode {
				t.Fatalf("/healthz code=%d, want %d", hzRec.Code, tc.wantHealthzCode)
			}

			rzRec := httptest.NewRecorder()
			p.ReadyzHandler().ServeHTTP(rzRec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
			if rzRec.Code != tc.wantReadyzCode {
				t.Fatalf("/readyz code=%d, want %d (body=%q)", rzRec.Code, tc.wantReadyzCode, rzRec.Body.String())
			}
			if !strings.Contains(rzRec.Body.String(), tc.wantReadyzSub) {
				t.Fatalf("/readyz body=%q, want substring %q", rzRec.Body.String(), tc.wantReadyzSub)
			}
		})
	}
}

func generateLoopbackCertWithSerial(t *testing.T, serial int64) (certPEM, keyPEM []byte, pool *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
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
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pool = x509.NewCertPool()
	pool.AddCert(parsed)
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, pool
}

func TestServerK8sProbesGracefulDrainWatchStreamAndHotReload(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	rawStore, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	st := &stubPingStore{Store: rawStore}

	km, err := sigilscrypto.NewEphemeralKeyManager()
	if err != nil {
		t.Fatalf("NewEphemeralKeyManager: %v", err)
	}
	celEng, _ := inventory.NewCELEngine()
	talosEng := talos.NewEngine(st, km)
	svcs := api.NewServices(api.Dependencies{Store: st, KeyManager: km, CELEngine: celEng, TalosEngine: talosEng})

	// Seed a non-terminal operation so WatchOperation stays open until shutdown closes the broker.
	op := &store.Operation{
		ID:         "op-watch-drain",
		Kind:       "APPLY_CONFIG",
		ClusterID:  "cluster-1",
		MachineIDs: []string{"m-1"},
		Status:     "RUNNING",
	}
	if err := st.CreateOperation(ctx, op); err != nil {
		t.Fatalf("CreateOperation: %v", err)
	}

	tlsDir := t.TempDir()
	certFile := filepath.Join(tlsDir, "tls.crt")
	keyFile := filepath.Join(tlsDir, "tls.key")
	cert1, key1, pool1 := generateLoopbackCertWithSerial(t, 501)
	if err := os.WriteFile(certFile, cert1, 0o600); err != nil {
		t.Fatalf("write cert1: %v", err)
	}
	if err := os.WriteFile(keyFile, key1, 0o600); err != nil {
		t.Fatalf("write key1: %v", err)
	}

	rpcAddr := freeLoopbackAddr(t)
	metAddr := freeLoopbackAddr(t)
	bootAddr := freeLoopbackAddr(t)

	srv, err := New(Config{
		ControlPlaneAddr:             rpcAddr,
		MetricsAddr:                  metAddr,
		AllowUnauthenticatedForTests: true,
		ShutdownDelay:                250 * time.Millisecond,
		ShutdownTimeout:              5 * time.Second,
		OnShutdown:                   svcs.Operations.Broker().Close,
		TLS: &sigilscrypto.TLSOptions{
			CertFile: certFile,
			KeyFile:  keyFile,
		},
		BootHTTP: boothttp.Options{
			Enabled:    true,
			ListenAddr: bootAddr,
		},
	}, st, svcs, talosEng)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Run(ctx)
	}()

	plainHTTP := &http.Client{Timeout: 2 * time.Second}
	waitHTTP200 := func(url string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			resp, gErr := plainHTTP.Get(url)
			if gErr == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					return
				}
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for 200 OK from %s", url)
	}

	// 1. Verify plaintext metrics/probe listener (:9001) serves /healthz, /readyz, and /metrics (S-0013 R1).
	waitHTTP200("http://" + metAddr + "/readyz")
	waitHTTP200("http://" + metAddr + "/healthz")
	waitHTTP200("http://" + metAddr + "/metrics")

	newTLSHTTPClient := func(pool *x509.CertPool) *http.Client {
		h2 := new(http.Protocols)
		h2.SetHTTP1(true)
		h2.SetHTTP2(true)
		return &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS13,
					RootCAs:    pool,
					NextProtos: []string{"h2", "http/1.1"},
				},
				Protocols: h2,
			},
			Timeout: 5 * time.Second,
		}
	}

	cli1 := newTLSHTTPClient(pool1)
	// Verify /healthz, /readyz, and dynamic grpc.health.v1.Health on :9090 + :8888.
	for _, u := range []string{
		"https://" + rpcAddr + "/healthz",
		"https://" + rpcAddr + "/readyz",
		"https://" + bootAddr + "/healthz",
		"https://" + bootAddr + "/readyz",
	} {
		resp, gErr := cli1.Get(u)
		if gErr != nil {
			t.Fatalf("GET %s: %v", u, gErr)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status=%d, want 200", u, resp.StatusCode)
		}
	}

	healthClient := grpchealth.NewClient(cli1, "https://"+rpcAddr, connect.WithGRPC())
	hResp, err := healthClient.Check(ctx, &grpchealth.CheckRequest{})
	if err != nil || hResp.Status != grpchealth.StatusServing {
		t.Fatalf("expected grpc.health SERVING, got status=%v err=%v", hResp, err)
	}
	if _, err := healthClient.Check(ctx, &grpchealth.CheckRequest{Service: "unknown.Service"}); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("expected CodeNotFound for unknown gRPC health service, got %v", err)
	}

	// 2. Verify live TLS cert hot-reload applies to BOTH :9090 and :8888 (S-0013 R2).
	cert2, key2, pool2 := generateLoopbackCertWithSerial(t, 502)
	if err := os.WriteFile(certFile, cert2, 0o600); err != nil {
		t.Fatalf("write cert2: %v", err)
	}
	if err := os.WriteFile(keyFile, key2, 0o600); err != nil {
		t.Fatalf("write key2: %v", err)
	}
	reloaded, err := srv.TLSReloader().Reload()
	if err != nil || !reloaded {
		t.Fatalf("expected TLS reload to succeed, got reloaded=%v err=%v", reloaded, err)
	}
	cli2 := newTLSHTTPClient(pool2)
	for _, u := range []string{"https://" + rpcAddr + "/readyz", "https://" + bootAddr + "/readyz"} {
		resp, gErr := cli2.Get(u)
		if gErr != nil {
			t.Fatalf("GET %s with rotated cert failed: %v", u, gErr)
		}
		if resp.TLS == nil || resp.TLS.PeerCertificates[0].SerialNumber.Int64() != 502 {
			t.Fatalf("expected rotated cert serial 502 on %s", u)
		}
		_ = resp.Body.Close()
	}

	// 3. Open a live WatchOperation stream so we verify shutdown closes streaming RPCs cleanly (S-0013 R1).
	opsClient := sigilsv1connect.NewOperationsServiceClient(cli2, "https://"+rpcAddr, connect.WithGRPC())
	stream, err := opsClient.WatchOperation(context.Background(), connect.NewRequest(&sigilsv1.WatchOperationRequest{
		Id: op.ID,
	}))
	if err != nil {
		t.Fatalf("WatchOperation: %v", err)
	}
	if !stream.Receive() {
		t.Fatalf("expected initial WatchOperation snapshot, err=%v", stream.Err())
	}

	streamDone := make(chan error, 1)
	go func() {
		for stream.Receive() {
		}
		streamDone <- stream.Err()
	}()

	// 4. Trigger graceful shutdown (SIGTERM equivalent) and observe readiness flip DURING ShutdownDelay.
	cancel()

	deadline := time.Now().Add(200 * time.Millisecond)
	saw503 := false
	for time.Now().Before(deadline) {
		resp, gErr := plainHTTP.Get("http://" + metAddr + "/readyz")
		if gErr == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusServiceUnavailable {
				saw503 = true
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !saw503 {
		t.Fatalf("expected :9001/readyz to flip to 503 immediately on shutdown drain")
	}

	// During ShutdownDelay, /healthz MUST still return 200 OK and grpc.health MUST report NOT_SERVING (S-0013 R1).
	hzResp, err := plainHTTP.Get("http://" + metAddr + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz during ShutdownDelay failed: %v", err)
	}
	_ = hzResp.Body.Close()
	if hzResp.StatusCode != http.StatusOK {
		t.Fatalf("expected /healthz 200 during ShutdownDelay, got %d", hzResp.StatusCode)
	}

	healthClient2 := grpchealth.NewClient(cli2, "https://"+rpcAddr, connect.WithGRPC())
	hResp2, err := healthClient2.Check(context.Background(), &grpchealth.CheckRequest{})
	if err != nil || hResp2.Status != grpchealth.StatusNotServing {
		t.Fatalf("expected grpc.health NOT_SERVING during ShutdownDelay, got status=%v err=%v", hResp2, err)
	}

	// WatchOperation stream MUST terminate cleanly instead of hanging until ShutdownTimeout.
	select {
	case sErr := <-streamDone:
		if connect.CodeOf(sErr) != connect.CodeUnavailable {
			t.Fatalf("expected WatchOperation stream to close with CodeUnavailable on shutdown, got %v", sErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("WatchOperation stream did not close on shutdown")
	}

	select {
	case runErr := <-errCh:
		if runErr != nil {
			t.Fatalf("server.Run exited with error: %v", runErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("server.Run did not shut down cleanly")
	}
	if !st.closed.Load() {
		t.Fatalf("expected server.Run to close Store on exit")
	}
}

func TestServerClosesStoreOnListenFailure(t *testing.T) {
	ctx := context.Background()
	rawStore, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	st := &stubPingStore{Store: rawStore}

	km, _ := sigilscrypto.NewEphemeralKeyManager()
	celEng, _ := inventory.NewCELEngine()
	talosEng := talos.NewEngine(st, km)
	svcs := api.NewServices(api.Dependencies{Store: st, KeyManager: km, CELEngine: celEng, TalosEngine: talosEng})

	// Hold a TCP port open so server.Run fails on net.Listen.
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("occupy port: %v", err)
	}
	defer func() { _ = occupied.Close() }()

	srv, err := New(Config{
		ControlPlaneAddr:             occupied.Addr().String(),
		MetricsAddr:                  freeLoopbackAddr(t),
		H2C:                          true,
		AllowUnauthenticatedForTests: true,
	}, st, svcs, talosEng)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	if err := srv.Run(ctx); err == nil {
		t.Fatalf("expected server.Run to fail when control-plane address is already in use")
	}
	if !st.closed.Load() {
		t.Fatalf("expected Store.Close to be called even when net.Listen fails")
	}
}

type slowShutdownEnricher struct {
	startedCh  chan struct{}
	canceledCh chan struct{}
}

func (e *slowShutdownEnricher) Name() string { return "slow-enricher" }

func (e *slowShutdownEnricher) Enrich(ctx context.Context, _ *inventory.EnrichRequest) (*inventory.EnrichResponse, error) {
	close(e.startedCh)
	select {
	case <-ctx.Done():
		close(e.canceledCh)
		return nil, ctx.Err()
	case <-time.After(30 * time.Second):
		return &inventory.EnrichResponse{}, nil
	}
}

func TestServerCancelsInFlightEnrichmentAtShutdownTimeout(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	rawStore, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	st := &stubPingStore{Store: rawStore}
	km, _ := sigilscrypto.NewEphemeralKeyManager()
	celEng, _ := inventory.NewCELEngine()
	talosEng := talos.NewEngine(st, km)

	slow := &slowShutdownEnricher{
		startedCh:  make(chan struct{}),
		canceledCh: make(chan struct{}),
	}
	var cleaned atomic.Bool
	router := inventory.NewEnricherRouter(st, celEng)
	router.ReplaceEnrichers([]inventory.Enricher{slow}, func() error {
		cleaned.Store(true)
		return nil
	})

	svcs := api.NewServices(api.Dependencies{
		Store:          st,
		KeyManager:     km,
		CELEngine:      celEng,
		EnricherRouter: router,
		TalosEngine:    talosEng,
	})

	rpcAddr := freeLoopbackAddr(t)
	metAddr := freeLoopbackAddr(t)
	srv, err := New(Config{
		ControlPlaneAddr:             rpcAddr,
		MetricsAddr:                  metAddr,
		H2C:                          true,
		AllowUnauthenticatedForTests: true,
		ShutdownTimeout:              150 * time.Millisecond,
	}, st, svcs, talosEng)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- srv.Run(ctx)
	}()

	// Wait until server is ready.
	plainHTTP := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, gErr := plainHTTP.Get("http://" + metAddr + "/readyz")
		if gErr == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Start a slow UpsertMachine(..., enrich=true) RPC that blocks inside slowShutdownEnricher.
	h2cProto := new(http.Protocols)
	h2cProto.SetUnencryptedHTTP2(true)
	rpcClient := &http.Client{
		Transport: &http.Transport{Protocols: h2cProto},
		Timeout:   10 * time.Second,
	}
	machines := sigilsv1connect.NewMachineServiceClient(rpcClient, "http://"+rpcAddr, connect.WithGRPC())
	rpcDone := make(chan error, 1)
	go func() {
		_, err := machines.UpsertMachine(context.Background(), connect.NewRequest(&sigilsv1.UpsertMachineRequest{
			Name:   "slow-node",
			Enrich: true,
		}))
		rpcDone <- err
	}()

	select {
	case <-slow.startedCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for slow enricher to start")
	}

	// Trigger shutdown: after ShutdownTimeout (150ms), Server.Run MUST cancel the in-flight request
	// context so both Run and subsequent EnricherRouter.Close finish promptly (well under 2s).
	shutStart := time.Now()
	cancel()

	select {
	case <-slow.canceledCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected Server.Run to cancel in-flight enrichment context at ShutdownTimeout")
	}

	select {
	case runErr := <-runErrCh:
		if runErr != nil && !errors.Is(runErr, context.DeadlineExceeded) {
			t.Fatalf("Server.Run returned unexpected error: %v", runErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("Server.Run did not exit promptly after ShutdownTimeout")
	}

	if err := router.Close(); err != nil {
		t.Fatalf("router.Close: %v", err)
	}
	if elapsed := time.Since(shutStart); elapsed > 2*time.Second {
		t.Fatalf("shutdown + EnricherRouter.Close outlasted ShutdownTimeout: %s", elapsed)
	}
	if !cleaned.Load() {
		t.Fatalf("expected EnricherRouter.Close to run cleanup callback")
	}
	if err := <-rpcDone; err == nil {
		t.Fatalf("expected in-flight UpsertMachine RPC to fail on shutdown cancellation")
	}
}

type blockingPingStore struct {
	store.Store
	pingStarted chan struct{}
	releasePing chan struct{}
}

func (s *blockingPingStore) Ping(ctx context.Context) error {
	close(s.pingStarted)
	select {
	case <-s.releasePing:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestProbeStateCheckReadyRechecksDrainingAfterInFlightPing(t *testing.T) {
	st := &blockingPingStore{
		pingStarted: make(chan struct{}),
		releasePing: make(chan struct{}),
	}
	p := NewProbeState(st, 2*time.Second, nil)
	p.MarkStarted()

	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.ReadyzHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	}()

	select {
	case <-st.pingStarted:
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for in-flight Ping to start")
	}

	// Mark draining while Ping is still in flight, then let Ping succeed.
	p.MarkDraining()
	close(st.releasePing)

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for ReadyzHandler to return")
	}
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("in-flight /readyz returned %d after MarkDraining(), want 503 (body=%q)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "server shutting down") {
		t.Fatalf("expected 'server shutting down' body, got %q", rec.Body.String())
	}
}
