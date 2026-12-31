package plugin

import (
	"context"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"testing"
	"time"

	"connectrpc.com/connect"

	pluginv1 "github.com/dusto/sigils/gen/proto/sigils/plugin/v1"
	"github.com/dusto/sigils/gen/proto/sigils/plugin/v1/pluginv1connect"
	"github.com/dusto/sigils/internal/inventory"
)

type helperEnricherHandler struct{}

func (helperEnricherHandler) Enrich(_ context.Context, _ *connect.Request[pluginv1.EnrichRequest]) (*connect.Response[pluginv1.EnrichResponse], error) {
	return connect.NewResponse(&pluginv1.EnrichResponse{
		SuggestedAutoLabels: map[string]string{"source": "subprocess-helper"},
		FactsPatchJson:      `{"helper":"alive"}`,
	}), nil
}

// TestHelperSubprocessPlugin acts as a standalone Unix-socket enricher plugin when invoked with
// SIGILS_TEST_SUBPROCESS_PLUGIN=serve or =hang.
func TestHelperSubprocessPlugin(t *testing.T) {
	mode := os.Getenv("SIGILS_TEST_SUBPROCESS_PLUGIN")
	if mode == "" {
		return
	}
	if mode == "hang" {
		time.Sleep(10 * time.Second)
		os.Exit(0)
	}

	sockPath := os.Getenv("SIGILS_PLUGIN_SOCKET")
	if sockPath == "" {
		os.Exit(2)
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		os.Exit(3)
	}
	defer func() { _ = ln.Close() }()

	mux := http.NewServeMux()
	mux.Handle(pluginv1connect.NewEnricherPluginServiceHandler(helperEnricherHandler{}))
	p := new(http.Protocols)
	p.SetHTTP1(true)
	p.SetUnencryptedHTTP2(true)
	srv := &http.Server{Handler: mux, Protocols: p}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigCh
		_ = srv.Close()
	}()
	_ = srv.Serve(ln)
	os.Exit(0)
}

func TestSubprocessPluginStartWithStartupContextSurvivesStartupCancel(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	lifeCtx, cancelLife := context.WithCancel(context.Background())
	defer cancelLife()
	startupCtx, cancelStartup := context.WithTimeout(context.Background(), 5*time.Second)

	sp := &SubprocessPlugin{
		Name:       "helper",
		BinaryPath: exe,
		Args:       []string{"-test.run=^TestHelperSubprocessPlugin$", "--"},
		Env:        []string{"SIGILS_TEST_SUBPROCESS_PLUGIN=serve"},
	}
	if err := sp.StartWithStartupContext(lifeCtx, startupCtx, 5*time.Second); err != nil {
		cancelStartup()
		t.Fatalf("StartWithStartupContext: %v", err)
	}
	defer func() { _ = sp.Close() }()

	// Cancel startupCtx immediately after startup completes; the subprocess MUST stay alive.
	cancelStartup()
	time.Sleep(100 * time.Millisecond)

	re, err := NewRemoteEnricher(ClientConfig{
		Name:     "helper",
		Endpoint: sp.Endpoint(),
	}, nil)
	if err != nil {
		t.Fatalf("NewRemoteEnricher: %v", err)
	}
	resp, err := re.Enrich(context.Background(), &inventory.EnrichRequest{MachineID: "m-1", Name: "node-1"})
	if err != nil {
		t.Fatalf("expected subprocess enricher to survive startupCtx cancellation, got: %v", err)
	}
	if resp.SuggestedAutoLabels["source"] != "subprocess-helper" {
		t.Fatalf("unexpected enricher response: %+v", resp)
	}

	if err := sp.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Idempotent second Close must not error or panic.
	if err := sp.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestSubprocessPluginStartWithStartupContextHonorsStartupTimeout(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	lifeCtx, cancelLife := context.WithCancel(context.Background())
	defer cancelLife()
	startupCtx, cancelStartup := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancelStartup()

	sp := &SubprocessPlugin{
		Name:       "hanging-helper",
		BinaryPath: exe,
		Args:       []string{"-test.run=^TestHelperSubprocessPlugin$", "--"},
		Env:        []string{"SIGILS_TEST_SUBPROCESS_PLUGIN=hang"},
	}
	if err := sp.StartWithStartupContext(lifeCtx, startupCtx, 5*time.Second); err == nil {
		_ = sp.Close()
		t.Fatalf("expected StartWithStartupContext to fail when startupCtx expires before socket opens")
	}
}
