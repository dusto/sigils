package api

import (
	"context"
	"fmt"
	"net/http"

	"connectrpc.com/connect"
	"connectrpc.com/grpchealth"
	"connectrpc.com/grpcreflect"

	"github.com/dusto/sigils/gen/proto/sigils/v1/sigilsv1connect"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/plugin"
	"github.com/dusto/sigils/internal/rollout"
	"github.com/dusto/sigils/internal/state"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
	"github.com/dusto/sigils/internal/versions"
	"github.com/dusto/sigils/internal/versions/catalog"
)

// Services groups all ConnectRPC control-plane service handlers.
type Services struct {
	Topology   *TopologyHandler
	Machine    *MachineHandler
	Pool       *MachinePoolHandler
	LabelRule  *LabelRuleHandler
	Cluster    *ClusterHandler
	Patch      *PatchHandler
	Schematic  *SchematicHandler
	Config     *ConfigHandler
	State      *StateHandler
	Operations *OperationsHandler
	Version    *VersionHandler
	Rollout    *RolloutHandler

	// Optional handlers registered when wired (Phase 3 Auth & Credentials).
	Auth       sigilsv1connect.AuthServiceHandler
	Credential sigilsv1connect.CredentialServiceHandler
}

// Dependencies supplies domain dependencies to build all ConnectRPC handlers.
type Dependencies struct {
	Store            store.Store
	KeyManager       sigilscrypto.KeyManager
	CELEngine        *inventory.CELEngine
	EnricherRouter   *inventory.EnricherRouter
	TalosEngine      *talos.Engine
	StateManager     *state.Manager
	Executor         plugin.Executor
	ExecutorIssuer   string
	ExecutorSubject  string
	CallbackEndpoint string
	RenderAccess     RenderAccessFunc
	OpAccess         OpAccessFunc
	AuthHandler      sigilsv1connect.AuthServiceHandler
	CredHandler      sigilsv1connect.CredentialServiceHandler
	// VersionCatalog answers release-inventory and default-version questions; support checks
	// always come from the compiled Talos SDK (S-0014 R1). Built without metrics when nil.
	VersionCatalog *catalog.Catalog
	// VersionSyncer runs upstream release sync for SyncVersions / GetSyncStatus (optional).
	VersionSyncer *catalog.Syncer
	// RolloutMetrics records rollout and extension-gate metrics (optional).
	RolloutMetrics *rollout.Metrics
}

// NewServices constructs the control-plane ConnectRPC handlers.
func NewServices(deps Dependencies) *Services {
	if deps.TalosEngine == nil {
		deps.TalosEngine = talos.NewEngine(deps.Store, deps.KeyManager)
	}
	if deps.StateManager == nil {
		deps.StateManager = state.NewManager(deps.Store, deps.KeyManager, nil)
	}
	if deps.VersionCatalog == nil {
		deps.VersionCatalog = catalog.New(deps.Store, versions.NewChecker(nil), nil)
	}
	if deps.EnricherRouter == nil {
		deps.EnricherRouter = inventory.NewEnricherRouter(deps.Store, deps.CELEngine)
	}
	poolHandler := NewMachinePoolHandler(deps.Store, deps.TalosEngine)
	poolHandler.SetRenderAccess(deps.RenderAccess)
	cfgHandler := NewConfigHandler(deps.Store, deps.TalosEngine)
	cfgHandler.SetRenderAccess(deps.RenderAccess)
	opsHandler := NewOperationsHandler(deps.Store, deps.TalosEngine, deps.Executor, NewOperationBroker(), deps.CallbackEndpoint)
	opsHandler.SetOpAccess(deps.OpAccess)
	opsHandler.SetExecutorIdentity(deps.ExecutorIssuer, deps.ExecutorSubject)
	opsHandler.SetVersionCatalog(deps.VersionCatalog)
	clusterHandler := NewClusterHandler(deps.Store, deps.KeyManager)
	clusterHandler.SetVersionCatalog(deps.VersionCatalog)
	clusterHandler.SetRolloutMetrics(deps.RolloutMetrics)
	schematicHandler := NewSchematicHandler(deps.Store)
	schematicHandler.SetRolloutMetrics(deps.RolloutMetrics)
	rolloutHandler := NewRolloutHandler(deps.Store, deps.VersionCatalog.Checker(), deps.RolloutMetrics)
	rolloutHandler.SetDrain(opsHandler.Broker().Done())
	stateHandler := NewStateHandler(deps.StateManager, deps.KeyManager)
	stateHandler.SetVersionCatalog(deps.VersionCatalog)
	return &Services{
		Topology:   NewTopologyHandler(deps.Store),
		Machine:    NewMachineHandler(deps.Store, deps.EnricherRouter),
		Pool:       poolHandler,
		LabelRule:  NewLabelRuleHandler(deps.Store, deps.CELEngine),
		Cluster:    clusterHandler,
		Patch:      NewPatchHandler(deps.Store),
		Schematic:  schematicHandler,
		Config:     cfgHandler,
		State:      stateHandler,
		Operations: opsHandler,
		Version:    NewVersionHandler(deps.VersionCatalog, deps.VersionSyncer),
		Rollout:    rolloutHandler,
		Auth:       deps.AuthHandler,
		Credential: deps.CredHandler,
	}
}

// MuxOptions configures optional dynamic health and HTTP probe handlers mounted on the control-plane mux (S-0013 R1).
type MuxOptions struct {
	ReadyCheck     func(context.Context) error
	HealthChecker  grpchealth.Checker
	HealthzHandler http.Handler
	ReadyzHandler  http.Handler
}

type dynamicHealthChecker struct {
	services map[string]struct{}
	readyFn  func(context.Context) error
}

// NewDynamicHealthChecker creates a grpchealth.Checker backed by readyFn (S-0003 R1, S-0013 R1).
// Returns StatusServing when readyFn(ctx) == nil and StatusNotServing otherwise; unknown non-empty
// service names return CodeNotFound per the gRPC Health Checking Protocol.
func NewDynamicHealthChecker(readyFn func(context.Context) error, serviceNames ...string) grpchealth.Checker {
	svcs := make(map[string]struct{}, len(serviceNames))
	for _, s := range serviceNames {
		svcs[s] = struct{}{}
	}
	return &dynamicHealthChecker{
		services: svcs,
		readyFn:  readyFn,
	}
}

func (c *dynamicHealthChecker) Check(ctx context.Context, req *grpchealth.CheckRequest) (*grpchealth.CheckResponse, error) {
	if req != nil && req.Service != "" {
		if _, ok := c.services[req.Service]; !ok {
			return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("unknown service %q", req.Service))
		}
	}
	if c.readyFn != nil {
		if err := c.readyFn(ctx); err != nil {
			return &grpchealth.CheckResponse{Status: grpchealth.StatusNotServing}, nil //nolint:nilerr // gRPC health protocol signals unready via StatusNotServing.
		}
	}
	return &grpchealth.CheckResponse{Status: grpchealth.StatusServing}, nil
}

// NewMux mounts all ConnectRPC services, gRPC reflection, and gRPC health checks (S-0003 R1).
func NewMux(svcs *Services, opts ...connect.HandlerOption) *http.ServeMux {
	return NewMuxWithOptions(svcs, MuxOptions{}, opts...)
}

// NewMuxWithOptions mounts all ConnectRPC services, gRPC reflection, dynamic gRPC health checks,
// and optional unauthenticated /healthz and /readyz endpoints (S-0003 R1, S-0009 R1, S-0013 R1).
func NewMuxWithOptions(svcs *Services, muxOpts MuxOptions, opts ...connect.HandlerOption) *http.ServeMux {
	mux := http.NewServeMux()
	serviceNames := []string{
		sigilsv1connect.TopologyServiceName,
		sigilsv1connect.MachineServiceName,
		sigilsv1connect.MachinePoolServiceName,
		sigilsv1connect.LabelRuleServiceName,
		sigilsv1connect.ClusterServiceName,
		sigilsv1connect.PatchServiceName,
		sigilsv1connect.SchematicServiceName,
		sigilsv1connect.ConfigServiceName,
		sigilsv1connect.StateServiceName,
		sigilsv1connect.OperationsServiceName,
		sigilsv1connect.VersionServiceName,
		sigilsv1connect.RolloutServiceName,
	}

	mux.Handle(sigilsv1connect.NewTopologyServiceHandler(svcs.Topology, opts...))
	mux.Handle(sigilsv1connect.NewMachineServiceHandler(svcs.Machine, opts...))
	mux.Handle(sigilsv1connect.NewMachinePoolServiceHandler(svcs.Pool, opts...))
	mux.Handle(sigilsv1connect.NewLabelRuleServiceHandler(svcs.LabelRule, opts...))
	mux.Handle(sigilsv1connect.NewClusterServiceHandler(svcs.Cluster, opts...))
	mux.Handle(sigilsv1connect.NewPatchServiceHandler(svcs.Patch, opts...))
	mux.Handle(sigilsv1connect.NewSchematicServiceHandler(svcs.Schematic, opts...))
	mux.Handle(sigilsv1connect.NewConfigServiceHandler(svcs.Config, opts...))
	mux.Handle(sigilsv1connect.NewStateServiceHandler(svcs.State, opts...))
	mux.Handle(sigilsv1connect.NewOperationsServiceHandler(svcs.Operations, opts...))
	mux.Handle(sigilsv1connect.NewVersionServiceHandler(svcs.Version, opts...))
	mux.Handle(sigilsv1connect.NewRolloutServiceHandler(svcs.Rollout, opts...))

	if svcs.Auth != nil {
		mux.Handle(sigilsv1connect.NewAuthServiceHandler(svcs.Auth, opts...))
		serviceNames = append(serviceNames, sigilsv1connect.AuthServiceName)
	}
	if svcs.Credential != nil {
		mux.Handle(sigilsv1connect.NewCredentialServiceHandler(svcs.Credential, opts...))
		serviceNames = append(serviceNames, sigilsv1connect.CredentialServiceName)
	}

	checker := muxOpts.HealthChecker
	if checker == nil {
		if muxOpts.ReadyCheck != nil {
			checker = NewDynamicHealthChecker(muxOpts.ReadyCheck, serviceNames...)
		} else {
			checker = grpchealth.NewStaticChecker(serviceNames...)
		}
	}
	mux.Handle(grpchealth.NewHandler(checker))

	reflector := grpcreflect.NewStaticReflector(serviceNames...)
	mux.Handle(grpcreflect.NewHandlerV1(reflector))
	mux.Handle(grpcreflect.NewHandlerV1Alpha(reflector))

	if muxOpts.HealthzHandler != nil {
		mux.Handle("GET /healthz", muxOpts.HealthzHandler)
	}
	if muxOpts.ReadyzHandler != nil {
		mux.Handle("GET /readyz", muxOpts.ReadyzHandler)
	}

	return mux
}
