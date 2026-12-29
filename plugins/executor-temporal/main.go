package main

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"connectrpc.com/connect"
	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/api/serviceerror"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/worker"
	"google.golang.org/protobuf/types/known/timestamppb"

	pluginv1 "github.com/dusto/sigils/gen/proto/sigils/plugin/v1"
	"github.com/dusto/sigils/gen/proto/sigils/plugin/v1/pluginv1connect"
)

// TemporalBridgeHandler implements sigils.plugin.v1.ExecutorPluginService backed by Temporal (S-0008 R1, R3).
type TemporalBridgeHandler struct {
	temporalClient client.Client
	taskQueue      string
}

// NewTemporalBridgeHandler constructs a TemporalBridgeHandler.
func NewTemporalBridgeHandler(tc client.Client, taskQueue string) *TemporalBridgeHandler {
	if taskQueue == "" {
		taskQueue = TaskQueue
	}
	return &TemporalBridgeHandler{temporalClient: tc, taskQueue: taskQueue}
}

// StartOperation schedules a Temporal workflow carrying only opaque IDs and intent (never callback URLs or secrets).
func (h *TemporalBridgeHandler) StartOperation(ctx context.Context, req *connect.Request[pluginv1.StartOperationRequest]) (*connect.Response[pluginv1.StartOperationResponse], error) {
	in := OperationWorkflowInput{
		OperationID:             req.Msg.GetOperationId(),
		Kind:                    req.Msg.GetKind(),
		ClusterID:               req.Msg.GetClusterId(),
		MachineIDs:              req.Msg.GetMachineIds(),
		DesiredConfigHash:       req.Msg.GetDesiredConfigHash(),
		ApplyMode:               req.Msg.GetApplyMode(),
		TryTimeoutSeconds:       req.Msg.GetTryTimeoutSeconds(),
		InsecureMaintenanceMode: req.Msg.GetInsecureMaintenanceMode(),
		DryRun:                  req.Msg.GetDryRun(),
		FailureDomainKind:       req.Msg.GetFailureDomainKind(),
		MaxConcurrencyPerDomain: req.Msg.GetMaxConcurrencyPerDomain(),
		TargetVersion:           req.Msg.GetTargetVersion(),
	}
	wfID := "sigils-op-" + in.OperationID
	we, err := h.temporalClient.ExecuteWorkflow(ctx, client.StartWorkflowOptions{
		ID:        wfID,
		TaskQueue: h.taskQueue,
	}, SigilsOperationWorkflow, in)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("start temporal workflow: %w", err))
	}
	return connect.NewResponse(&pluginv1.StartOperationResponse{
		ExternalExecutionId: we.GetID(),
		ExternalRunId:       we.GetRunID(),
		AcceptedAt:          timestamppb.New(time.Now().UTC()),
	}), nil
}

func mapTemporalStatus(s enumspb.WorkflowExecutionStatus) string {
	switch s {
	case enumspb.WORKFLOW_EXECUTION_STATUS_RUNNING, enumspb.WORKFLOW_EXECUTION_STATUS_CONTINUED_AS_NEW:
		return "RUNNING"
	case enumspb.WORKFLOW_EXECUTION_STATUS_COMPLETED:
		return "SUCCEEDED"
	case enumspb.WORKFLOW_EXECUTION_STATUS_CANCELED:
		return "CANCELLED"
	case enumspb.WORKFLOW_EXECUTION_STATUS_FAILED, enumspb.WORKFLOW_EXECUTION_STATUS_TIMED_OUT, enumspb.WORKFLOW_EXECUTION_STATUS_TERMINATED:
		return "FAILED"
	default:
		return "PENDING"
	}
}

func mapDescribeWorkflowError(err error) error {
	if _, ok := errors.AsType[*serviceerror.NotFound](err); ok {
		return connect.NewError(connect.CodeNotFound, err)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return connect.NewError(connect.CodeDeadlineExceeded, err)
	}
	if errors.Is(err, context.Canceled) {
		return connect.NewError(connect.CodeCanceled, err)
	}
	return connect.NewError(connect.CodeUnavailable, err)
}

// GetOperationStatus queries Temporal workflow status and maps it to Sigils plugin contract states.
func (h *TemporalBridgeHandler) GetOperationStatus(ctx context.Context, req *connect.Request[pluginv1.GetOperationStatusRequest]) (*connect.Response[pluginv1.GetOperationStatusResponse], error) {
	wfID := req.Msg.GetExternalExecutionId()
	if wfID == "" {
		wfID = "sigils-op-" + req.Msg.GetOperationId()
	}
	desc, err := h.temporalClient.DescribeWorkflowExecution(ctx, wfID, "")
	if err != nil {
		return nil, mapDescribeWorkflowError(err)
	}
	rawStatus := desc.GetWorkflowExecutionInfo().GetStatus()
	mapped := mapTemporalStatus(rawStatus)
	var errDetail string
	if mapped == "FAILED" || mapped == "CANCELLED" {
		errDetail = "temporal workflow status: " + rawStatus.String()
	}
	return connect.NewResponse(&pluginv1.GetOperationStatusResponse{
		Status: &pluginv1.OperationStatus{
			OperationId: req.Msg.GetOperationId(),
			Status:      mapped,
			ErrorDetail: errDetail,
		},
	}), nil
}

// CancelOperation cancels the Temporal workflow execution.
func (h *TemporalBridgeHandler) CancelOperation(ctx context.Context, req *connect.Request[pluginv1.CancelOperationRequest]) (*connect.Response[pluginv1.CancelOperationResponse], error) {
	wfID := req.Msg.GetExternalExecutionId()
	if wfID == "" {
		wfID = "sigils-op-" + req.Msg.GetOperationId()
	}
	if err := h.temporalClient.CancelWorkflow(ctx, wfID, ""); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&pluginv1.CancelOperationResponse{
		Status: &pluginv1.OperationStatus{
			OperationId: req.Msg.GetOperationId(),
			Status:      "CANCELLED",
		},
	}), nil
}

// WatchOperation streams operation events to callers.
func (h *TemporalBridgeHandler) WatchOperation(_ context.Context, req *connect.Request[pluginv1.WatchOperationRequest], stream *connect.ServerStream[pluginv1.WatchOperationResponse]) error {
	return stream.Send(&pluginv1.WatchOperationResponse{
		Event: &pluginv1.OperationEvent{
			OperationId: req.Msg.GetOperationId(),
			Status:      "RUNNING",
			Step:        "temporal_watch",
			Timestamp:   timestamppb.New(time.Now().UTC()),
		},
	})
}

type bridgeAuthInterceptor struct {
	expectedToken string
}

func (b *bridgeAuthInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		if err := b.check(req.Header()); err != nil {
			return nil, err
		}
		return next(ctx, req)
	}
}

func (b *bridgeAuthInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

func (b *bridgeAuthInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		if err := b.check(conn.RequestHeader()); err != nil {
			return err
		}
		return next(ctx, conn)
	}
}

func (b *bridgeAuthInterceptor) check(hdr http.Header) error {
	if b.expectedToken == "" {
		return nil
	}
	raw, ok := strings.CutPrefix(hdr.Get("Authorization"), "Bearer ")
	if !ok || subtle.ConstantTimeCompare([]byte(strings.TrimSpace(raw)), []byte(b.expectedToken)) != 1 {
		return connect.NewError(connect.CodeUnauthenticated, errors.New("invalid or missing bridge bearer token"))
	}
	return nil
}

func buildBridgeTLSConfig(certFile, keyFile, clientCAFile string) (*tls.Config, error) {
	if (certFile != "") != (keyFile != "") {
		return nil, errors.New("incomplete bridge TLS flags: both --tls-cert and --tls-key must be set")
	}
	if certFile == "" {
		if clientCAFile != "" {
			return nil, errors.New("--tls-client-ca requires --tls-cert and --tls-key")
		}
		return nil, nil
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load bridge TLS keypair: %w", err)
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	}
	if clientCAFile != "" {
		caPEM, err := os.ReadFile(clientCAFile)
		if err != nil {
			return nil, fmt.Errorf("read bridge client CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("parse bridge client CA PEM failed")
		}
		tlsCfg.ClientCAs = pool
		tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return tlsCfg, nil
}

func validateBridgeListener(socketPath, bridgeToken, tlsCert, tlsKey, tlsClientCA string, insecureH2C bool) (*tls.Config, error) {
	tlsCfg, err := buildBridgeTLSConfig(tlsCert, tlsKey, tlsClientCA)
	if err != nil {
		return nil, err
	}
	if socketPath != "" {
		return tlsCfg, nil
	}
	if insecureH2C && tlsCfg != nil {
		return nil, errors.New("--insecure-h2c cannot be combined with TLS flags (--tls-cert/--tls-key)")
	}
	if tlsCfg == nil && !insecureH2C {
		return nil, errors.New("remote TCP bridge listener requires TLS (--tls-cert and --tls-key); set --insecure-h2c only behind an explicit mesh")
	}
	if bridgeToken == "" && (tlsCfg == nil || tlsCfg.ClientAuth != tls.RequireAndVerifyClientCert) {
		return nil, errors.New("remote TCP bridge listener requires caller authentication: configure --bridge-token (SIGILS_BRIDGE_TOKEN) or mTLS (--tls-cert, --tls-key, --tls-client-ca)")
	}
	return tlsCfg, nil
}

func main() {
	if err := run(); err != nil {
		slog.Error("temporal executor bridge exited with error", "error", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		socketPath     = flag.String("socket", os.Getenv("SIGILS_PLUGIN_SOCKET"), "Unix domain socket path for local subprocess mode")
		listenAddr     = flag.String("listen", ":9450", "TCP listen address for remote gRPC/Connect mode")
		bridgeToken    = flag.String("bridge-token", os.Getenv("SIGILS_BRIDGE_TOKEN"), "Bearer token required from Sigils control-plane callers on TCP listeners")
		tlsCert        = flag.String("tls-cert", "", "Path to TLS server certificate PEM for remote bridge listener")
		tlsKey         = flag.String("tls-key", "", "Path to TLS server private key PEM for remote bridge listener")
		tlsClientCA    = flag.String("tls-client-ca", "", "Path to client CA PEM to require mTLS on remote bridge listener")
		insecureH2C    = flag.Bool("insecure-h2c", false, "Allow plaintext HTTP/2 (h2c) on remote TCP bridge listener behind an explicit mesh")
		temporalAddr   = flag.String("temporal-address", "127.0.0.1:7233", "Temporal frontend address")
		sigilsEndpoint = flag.String("sigils-endpoint", "https://127.0.0.1:9090", "Trusted Sigils control-plane endpoint (sole credential destination)")
		serviceToken   = flag.String("sigils-token", os.Getenv("SIGILS_EXECUTOR_TOKEN"), "Scoped executor-worker service token")
	)
	flag.Parse()

	if strings.TrimSpace(*sigilsEndpoint) == "" {
		return errors.New("--sigils-endpoint must be configured")
	}

	tlsCfg, err := validateBridgeListener(*socketPath, *bridgeToken, *tlsCert, *tlsKey, *tlsClientCA, *insecureH2C)
	if err != nil {
		return err
	}

	tc, err := client.Dial(client.Options{HostPort: *temporalAddr})
	if err != nil {
		return fmt.Errorf("dial temporal: %w", err)
	}
	defer tc.Close()

	w := worker.New(tc, TaskQueue, worker.Options{})
	w.RegisterWorkflow(SigilsOperationWorkflow)
	w.RegisterActivity(&Activities{
		SigilsEndpoint: *sigilsEndpoint,
		ServiceToken:   *serviceToken,
		Runner:         &TalosNodeRunner{},
	})
	if err := w.Start(); err != nil {
		return fmt.Errorf("start temporal worker: %w", err)
	}
	defer w.Stop()

	var handlerOpts []connect.HandlerOption
	if *bridgeToken != "" {
		handlerOpts = append(handlerOpts, connect.WithInterceptors(&bridgeAuthInterceptor{expectedToken: *bridgeToken}))
	}
	mux := http.NewServeMux()
	mux.Handle(pluginv1connect.NewExecutorPluginServiceHandler(NewTemporalBridgeHandler(tc, TaskQueue), handlerOpts...))

	var ln net.Listener
	if *socketPath != "" {
		_ = os.Remove(*socketPath)
		ln, err = net.Listen("unix", *socketPath)
		if err == nil {
			_ = os.Chmod(*socketPath, 0o600)
		}
	} else {
		ln, err = net.Listen("tcp", *listenAddr)
	}
	if err != nil {
		return fmt.Errorf("listen failed: %w", err)
	}

	var protocols *http.Protocols
	if tlsCfg == nil {
		protocols = new(http.Protocols)
		protocols.SetHTTP1(true)
		protocols.SetUnencryptedHTTP2(true)
	} else {
		protocols = new(http.Protocols)
		protocols.SetHTTP1(true)
		protocols.SetHTTP2(true)
	}
	srv := &http.Server{
		Handler:           mux,
		TLSConfig:         tlsCfg,
		Protocols:         protocols,
		ReadHeaderTimeout: 10 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	slog.Info("sigils temporal executor bridge listening", "addr", ln.Addr().String(), "tls", tlsCfg != nil)
	var serveErr error
	if tlsCfg != nil {
		serveErr = srv.ServeTLS(ln, "", "")
	} else {
		serveErr = srv.Serve(ln)
	}
	if serveErr != nil && serveErr != http.ErrServerClosed {
		return fmt.Errorf("serve failed: %w", serveErr)
	}
	return nil
}
