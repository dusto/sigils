package api

import (
	"net/http"

	"connectrpc.com/connect"
	"connectrpc.com/grpchealth"
	"connectrpc.com/grpcreflect"

	"github.com/dusto/sigils/gen/proto/sigils/v1/sigilsv1connect"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/plugin"
	"github.com/dusto/sigils/internal/state"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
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
}

// NewServices constructs the control-plane ConnectRPC handlers.
func NewServices(deps Dependencies) *Services {
	if deps.TalosEngine == nil {
		deps.TalosEngine = talos.NewEngine(deps.Store, deps.KeyManager)
	}
	if deps.StateManager == nil {
		deps.StateManager = state.NewManager(deps.Store, deps.KeyManager, nil)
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
	return &Services{
		Topology:   NewTopologyHandler(deps.Store),
		Machine:    NewMachineHandler(deps.Store, deps.EnricherRouter),
		Pool:       poolHandler,
		LabelRule:  NewLabelRuleHandler(deps.Store, deps.CELEngine),
		Cluster:    NewClusterHandler(deps.Store, deps.KeyManager),
		Patch:      NewPatchHandler(deps.Store),
		Schematic:  NewSchematicHandler(deps.Store),
		Config:     cfgHandler,
		State:      NewStateHandler(deps.StateManager, deps.KeyManager),
		Operations: opsHandler,
		Auth:       deps.AuthHandler,
		Credential: deps.CredHandler,
	}
}

// NewMux mounts all ConnectRPC services, gRPC reflection, and gRPC health checks (S-0003 R1).
func NewMux(svcs *Services, opts ...connect.HandlerOption) *http.ServeMux {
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

	if svcs.Auth != nil {
		mux.Handle(sigilsv1connect.NewAuthServiceHandler(svcs.Auth, opts...))
		serviceNames = append(serviceNames, sigilsv1connect.AuthServiceName)
	}
	if svcs.Credential != nil {
		mux.Handle(sigilsv1connect.NewCredentialServiceHandler(svcs.Credential, opts...))
		serviceNames = append(serviceNames, sigilsv1connect.CredentialServiceName)
	}

	checker := grpchealth.NewStaticChecker(serviceNames...)
	mux.Handle(grpchealth.NewHandler(checker))

	reflector := grpcreflect.NewStaticReflector(serviceNames...)
	mux.Handle(grpcreflect.NewHandlerV1(reflector))
	mux.Handle(grpcreflect.NewHandlerV1Alpha(reflector))

	return mux
}
