package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	talosmachine "github.com/siderolabs/talos/pkg/machinery/api/machine"
	talosrole "github.com/siderolabs/talos/pkg/machinery/role"
	"go.temporal.io/api/serviceerror"
	"go.temporal.io/sdk/testsuite"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	pluginv1 "github.com/dusto/sigils/gen/proto/sigils/plugin/v1"
	"github.com/dusto/sigils/gen/proto/sigils/plugin/v1/pluginv1connect"
	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/gen/proto/sigils/v1/sigilsv1connect"
)

type mockMachineSvc struct {
	sigilsv1connect.UnimplementedMachineServiceHandler
	mu       sync.Mutex
	machines map[string]*sigilsv1.Machine
}

func (m *mockMachineSvc) GetMachine(_ context.Context, req *connect.Request[sigilsv1.GetMachineRequest]) (*connect.Response[sigilsv1.GetMachineResponse], error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if machine, ok := m.machines[req.Msg.GetId()]; ok {
		return connect.NewResponse(&sigilsv1.GetMachineResponse{Machine: machine}), nil
	}
	return nil, connect.NewError(connect.CodeNotFound, errors.New("machine not found"))
}

type mockConfigSvc struct {
	mu      sync.Mutex
	renders []string
	denyCP  map[string]bool
	yamlFn  func(machineID string) *sigilsv1.RenderMachineConfigResponse
}

func (m *mockConfigSvc) RenderBootstrapConfig(context.Context, *connect.Request[sigilsv1.RenderBootstrapConfigRequest]) (*connect.Response[sigilsv1.RenderBootstrapConfigResponse], error) {
	return nil, nil
}
func (m *mockConfigSvc) RenderMachineConfig(_ context.Context, req *connect.Request[sigilsv1.RenderMachineConfigRequest]) (*connect.Response[sigilsv1.RenderMachineConfigResponse], error) {
	m.mu.Lock()
	m.renders = append(m.renders, req.Msg.GetMachineId())
	denied := m.denyCP[req.Msg.GetMachineId()]
	fn := m.yamlFn
	m.mu.Unlock()
	if denied {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("control-plane machine configs cannot be retrieved by external executors"))
	}
	if fn != nil {
		return connect.NewResponse(fn(req.Msg.GetMachineId())), nil
	}
	return connect.NewResponse(&sigilsv1.RenderMachineConfigResponse{
		Yaml:              []byte("version: v1alpha1\nmachine:\n  type: worker\n"),
		DesiredConfigHash: "sha384:abcdef123456",
		SchematicId:       "nvidia-schem",
		InstallerImage:    "factory.talos.dev/installer/nvidia-schem:v1.14.0",
	}), nil
}
func (m *mockConfigSvc) DiffMachineConfig(context.Context, *connect.Request[sigilsv1.DiffMachineConfigRequest]) (*connect.Response[sigilsv1.DiffMachineConfigResponse], error) {
	return nil, nil
}

type mockCredSvc struct {
	mu            sync.Mutex
	mints         atomic.Int32
	reqs          []*sigilsv1.MintTalosConfigRequest
	allowedRoles  map[string][]string // optional clusterID -> allowed roles enforcement
	enforceGrants bool
}

func (m *mockCredSvc) GetKubeconfig(context.Context, *connect.Request[sigilsv1.GetKubeconfigRequest]) (*connect.Response[sigilsv1.GetKubeconfigResponse], error) {
	return nil, nil
}
func (m *mockCredSvc) MintTalosConfig(_ context.Context, req *connect.Request[sigilsv1.MintTalosConfigRequest]) (*connect.Response[sigilsv1.MintTalosConfigResponse], error) {
	if req.Msg.GetTtl().AsDuration() > 5*time.Minute {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("TTL exceeds 5m"))
	}
	m.mu.Lock()
	if m.enforceGrants {
		allowed := m.allowedRoles[req.Msg.GetClusterId()]
		for _, r := range req.Msg.GetRoles() {
			if !slices.Contains(allowed, r) {
				m.mu.Unlock()
				return nil, connect.NewError(connect.CodePermissionDenied, errors.New("requested role not permitted by cluster grant: "+r))
			}
		}
	}
	m.reqs = append(m.reqs, req.Msg)
	m.mu.Unlock()
	m.mints.Add(1)
	return connect.NewResponse(&sigilsv1.MintTalosConfigResponse{
		TalosconfigYaml: []byte("context: " + req.Msg.GetClusterId() + " roles=" + strings.Join(req.Msg.GetRoles(), ",") + "\n# -----BEGIN PRIVATE KEY----- SUPER_SECRET_EPHEMERAL_KEY"),
		Serial:          "ser-1",
		ExpiresAt:       timestamppb.New(time.Now().Add(5 * time.Minute)),
	}), nil
}
func (m *mockCredSvc) MintKubeconfig(context.Context, *connect.Request[sigilsv1.MintKubeconfigRequest]) (*connect.Response[sigilsv1.MintKubeconfigResponse], error) {
	return nil, nil
}

type mockOpsSvc struct {
	mu           sync.Mutex
	reports      []*sigilsv1.ReportOperationProgressRequest
	ops          map[string]*sigilsv1.Operation
	onMaintReady func(machineID string)
	failReports  int // number of initial SUCCEEDED ReportOperationProgress calls to fail transiently
}

func (m *mockOpsSvc) ApplyMachineConfig(context.Context, *connect.Request[sigilsv1.ApplyMachineConfigRequest]) (*connect.Response[sigilsv1.ApplyMachineConfigResponse], error) {
	return nil, nil
}
func (m *mockOpsSvc) BootstrapCluster(context.Context, *connect.Request[sigilsv1.BootstrapClusterRequest]) (*connect.Response[sigilsv1.BootstrapClusterResponse], error) {
	return nil, nil
}
func (m *mockOpsSvc) ReconcileCluster(context.Context, *connect.Request[sigilsv1.ReconcileClusterRequest]) (*connect.Response[sigilsv1.ReconcileClusterResponse], error) {
	return nil, nil
}
func (m *mockOpsSvc) DecommissionMachine(context.Context, *connect.Request[sigilsv1.DecommissionMachineRequest]) (*connect.Response[sigilsv1.DecommissionMachineResponse], error) {
	return nil, nil
}
func (m *mockOpsSvc) MoveMachine(context.Context, *connect.Request[sigilsv1.MoveMachineRequest]) (*connect.Response[sigilsv1.MoveMachineResponse], error) {
	return nil, nil
}
func (m *mockOpsSvc) UpgradeTalos(context.Context, *connect.Request[sigilsv1.UpgradeTalosRequest]) (*connect.Response[sigilsv1.UpgradeTalosResponse], error) {
	return nil, nil
}
func (m *mockOpsSvc) UpgradeKubernetes(context.Context, *connect.Request[sigilsv1.UpgradeKubernetesRequest]) (*connect.Response[sigilsv1.UpgradeKubernetesResponse], error) {
	return nil, nil
}
func (m *mockOpsSvc) ReportOperationProgress(_ context.Context, req *connect.Request[sigilsv1.ReportOperationProgressRequest]) (*connect.Response[sigilsv1.ReportOperationProgressResponse], error) {
	m.mu.Lock()
	if req.Msg.GetStatus() == "SUCCEEDED" && m.failReports > 0 {
		m.failReports--
		m.mu.Unlock()
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("transient callback outage"))
	}
	// Mirror Sigils core: terminal operations reject conflicting status transitions.
	if op, ok := m.ops[req.Msg.GetOperationId()]; ok {
		switch op.GetStatus() {
		case "SUCCEEDED", "FAILED", "CANCELLED":
			if req.Msg.GetStatus() != "" && req.Msg.GetStatus() != op.GetStatus() {
				m.mu.Unlock()
				return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("operation %s is already terminal (%s)", op.GetId(), op.GetStatus()))
			}
		}
	}
	m.reports = append(m.reports, req.Msg)
	hook := m.onMaintReady
	m.mu.Unlock()
	if req.Msg.GetStep() == "maintenance_ready" && hook != nil {
		hook(req.Msg.GetMachineId())
	}
	return connect.NewResponse(&sigilsv1.ReportOperationProgressResponse{
		Operation: &sigilsv1.Operation{Id: req.Msg.GetOperationId(), Status: req.Msg.GetStatus()},
	}), nil
}
func (m *mockOpsSvc) GetOperation(_ context.Context, req *connect.Request[sigilsv1.GetOperationRequest]) (*connect.Response[sigilsv1.GetOperationResponse], error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if op, ok := m.ops[req.Msg.GetId()]; ok {
		return connect.NewResponse(&sigilsv1.GetOperationResponse{Operation: op}), nil
	}
	return connect.NewResponse(&sigilsv1.GetOperationResponse{Operation: &sigilsv1.Operation{Id: req.Msg.GetId()}}), nil
}
func (m *mockOpsSvc) ListOperations(context.Context, *connect.Request[sigilsv1.ListOperationsRequest]) (*connect.Response[sigilsv1.ListOperationsResponse], error) {
	return nil, nil
}
func (m *mockOpsSvc) WatchOperation(context.Context, *connect.Request[sigilsv1.WatchOperationRequest], *connect.ServerStream[sigilsv1.WatchOperationResponse]) error {
	return nil
}

type recordingRunner struct {
	mu                 sync.Mutex
	events             []string
	appliedConfigs     [][]byte
	applyInsecureFlags []bool
	applyTryTimeouts   []time.Duration
	upgradeImages      []string
	upgradeTargets     []string
	k8sAddrs           []string
	failFirstVerify    bool
	verifyAttempts     atomic.Int32
	upgradeCalls       atomic.Int32
	resetCalls         atomic.Int32
	waitMaintErr       error
	precheckQuorumErr  error
	upgradeErr         error
}

func (r *recordingRunner) ApplyConfiguration(_ context.Context, addr string, cfgYAML, _ []byte, _ string, tryTimeout time.Duration, insecureMaintenance, _ bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, "apply:"+addr)
	r.appliedConfigs = append(r.appliedConfigs, append([]byte(nil), cfgYAML...))
	r.applyInsecureFlags = append(r.applyInsecureFlags, insecureMaintenance)
	r.applyTryTimeouts = append(r.applyTryTimeouts, tryTimeout)
	return nil
}
func (r *recordingRunner) EtcdLeave(_ context.Context, addr string, tc []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, "etcd_leave:"+addr+":"+firstLine(tc))
	return nil
}
func (r *recordingRunner) Reset(_ context.Context, addr string, tc []byte, _ bool) error {
	r.resetCalls.Add(1)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, "reset:"+addr+":"+firstLine(tc))
	return nil
}
func (r *recordingRunner) WaitMaintenanceReady(_ context.Context, addr string, _ time.Duration) error {
	r.mu.Lock()
	r.events = append(r.events, "wait_maintenance:"+addr)
	err := r.waitMaintErr
	r.mu.Unlock()
	return err
}
func (r *recordingRunner) VerifyEtcdQuorumForDisruption(_ context.Context, addr string, tc []byte, _ []string) error {
	if len(tc) == 0 {
		return errors.New("missing precheck cert")
	}
	r.mu.Lock()
	r.events = append(r.events, "precheck_quorum:"+addr+":"+firstLine(tc))
	err := r.precheckQuorumErr
	r.mu.Unlock()
	return err
}
func (r *recordingRunner) Upgrade(_ context.Context, addr string, tc []byte, installerImage string) error {
	if len(tc) == 0 {
		return errors.New("missing ephemeral cert")
	}
	r.upgradeCalls.Add(1)
	if r.upgradeErr != nil {
		return r.upgradeErr
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, "upgrade:"+addr+":"+firstLine(tc))
	r.upgradeImages = append(r.upgradeImages, installerImage)
	r.upgradeTargets = append(r.upgradeTargets, addr)
	return nil
}
func (r *recordingRunner) VerifyNodeUpgrade(_ context.Context, addr string, tc []byte, targetVersion string, _ bool, _ []string, _ int) (string, error) {
	if len(tc) == 0 {
		return "", errors.New("missing verify cert")
	}
	if r.failFirstVerify && r.verifyAttempts.Add(1) == 1 {
		return "", errors.New("node rebooting, apid temporarily unreachable")
	}
	r.mu.Lock()
	r.events = append(r.events, "verify:"+addr+":"+firstLine(tc))
	r.mu.Unlock()
	return targetVersion, nil
}
func (r *recordingRunner) UpgradeKubernetes(_ context.Context, addr string, tc []byte, targetVersion string, _ bool) error {
	if len(tc) == 0 {
		return errors.New("missing k8s upgrade cert")
	}
	r.mu.Lock()
	r.events = append(r.events, "upgrade_k8s:"+addr+":"+targetVersion+":"+firstLine(tc))
	r.k8sAddrs = append(r.k8sAddrs, addr)
	r.mu.Unlock()
	return nil
}

func firstLine(b []byte) string {
	line, _, _ := strings.Cut(string(b), "\n")
	return line
}

func TestRequiredTalosRolesMatchPinnedTalosV114RPCRoleTable(t *testing.T) {
	// Pinned Talos v1.14.9 machined.go authorization table:
	//   /machine.MachineService/ApplyConfiguration (configured) -> Admin
	//   /machine.MachineService/EtcdLeaveCluster               -> Admin
	//   /machine.MachineService/Reset                          -> Admin
	//   /machine.MachineService/Upgrade                        -> Admin
	//   /machine.MachineService/Kubeconfig                     -> Admin
	//   /machine.MachineService/Version, ServiceList, Etcd*    -> Admin, Operator, Reader
	tests := []struct {
		step       string
		allowedSet talosrole.Set
		wantExact  []string
	}{
		{step: "APPLY_CONFIG", allowedSet: talosrole.MakeSet(talosrole.Admin)},
		{step: "MOVE_MACHINE", allowedSet: talosrole.MakeSet(talosrole.Admin)},
		{step: "DECOMMISSION_MACHINE", allowedSet: talosrole.MakeSet(talosrole.Admin)},
		{step: "UPGRADE_TALOS", allowedSet: talosrole.MakeSet(talosrole.Admin)},
		{step: "UPGRADE_KUBERNETES", allowedSet: talosrole.MakeSet(talosrole.Admin)},
		{
			step:       "precheck_etcd_quorum",
			allowedSet: talosrole.MakeSet(talosrole.Admin, talosrole.Operator, talosrole.Reader),
			wantExact:  []string{"os:reader"},
		},
		{
			step:       "verify_upgrade",
			allowedSet: talosrole.MakeSet(talosrole.Admin, talosrole.Operator, talosrole.Reader),
			wantExact:  []string{"os:reader"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.step, func(t *testing.T) {
			requested := requiredTalosRoles(tc.step)
			parsed, unknown := talosrole.Parse(requested)
			if len(unknown) > 0 {
				t.Fatalf("unknown Talos roles: %v", unknown)
			}
			if !tc.allowedSet.IncludesAny(parsed) {
				t.Fatalf("requested roles %v are NOT authorized by pinned Talos v1.14.9 RPC role table (allowed=%v)", requested, tc.allowedSet.Strings())
			}
			if len(tc.wantExact) > 0 && !slices.Equal(requested, tc.wantExact) {
				t.Fatalf("requested roles = %v, want least-privilege %v", requested, tc.wantExact)
			}
		})
	}
}

func TestTemporalWorkflowControlPlaneUpgradeUsesTargetImageWithoutRenderAndRemints(t *testing.T) {
	machineSvc := &mockMachineSvc{
		machines: map[string]*sigilsv1.Machine{
			"cp-1": {Id: "cp-1", Name: "cp-1", ClusterId: "cluster-prod", Role: "controlplane", ManagementAddress: "10.42.0.11:50000"},
		},
	}
	// Core denies RenderMachineConfig for control-plane machines; UPGRADE_TALOS MUST NOT call it!
	cfgSvc := &mockConfigSvc{denyCP: map[string]bool{"cp-1": true}}
	credSvc := &mockCredSvc{
		enforceGrants: true,
		allowedRoles: map[string][]string{
			"cluster-prod": {"os:admin", "os:reader"},
		},
	}
	opsSvc := &mockOpsSvc{
		ops: map[string]*sigilsv1.Operation{
			"op-temporal-1": {
				Id:            "op-temporal-1",
				Kind:          "UPGRADE_TALOS",
				TargetVersion: "v1.15.0",
				ProgressJson:  `{"upgrade_targets":{"cp-1":{"installer_image":"factory.talos.dev/installer/nvidia-schem:v1.15.0","schematic_id":"nvidia-schem","target_version":"v1.15.0"}}}`,
			},
		},
	}
	mux := http.NewServeMux()
	mux.Handle(sigilsv1connect.NewMachineServiceHandler(machineSvc))
	mux.Handle(sigilsv1connect.NewConfigServiceHandler(cfgSvc))
	mux.Handle(sigilsv1connect.NewCredentialServiceHandler(credSvc))
	mux.Handle(sigilsv1connect.NewOperationsServiceHandler(opsSvc))
	sigilsSrv := httptest.NewServer(mux)
	defer sigilsSrv.Close()

	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	// Fail VerifyNodeUpgrade on first attempt AND fail ReportOperationProgress twice:
	// Temporal MUST retry ONLY VerifyNodeUpgrade and ReportOperationProgress — NEVER calling Upgrade twice!
	opsSvc.failReports = 2
	runner := &recordingRunner{failFirstVerify: true}
	acts := &Activities{
		SigilsEndpoint: sigilsSrv.URL,
		ServiceToken:   "sgl_worker_scoped",
		HTTPClient:     sigilsSrv.Client(),
		Runner:         runner,
	}
	env.RegisterWorkflow(SigilsOperationWorkflow)
	env.RegisterActivity(acts)

	input := OperationWorkflowInput{
		OperationID:       "op-temporal-1",
		Kind:              "UPGRADE_TALOS",
		ClusterID:         "cluster-prod",
		MachineIDs:        []string{"cp-1"},
		DesiredConfigHash: "sha384:abcdef123456",
		ApplyMode:         "AUTO",
		TargetVersion:     "v1.15.0",
	}

	inBytes, _ := json.Marshal(input)
	if strings.Contains(string(inBytes), "PRIVATE KEY") || strings.Contains(string(inBytes), "secrets.Bundle") {
		t.Fatalf("workflow input contains secret material: %s", string(inBytes))
	}

	env.ExecuteWorkflow(SigilsOperationWorkflow, input)
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("workflow failed: completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}

	var result OperationWorkflowOutput
	if err := env.GetWorkflowResult(&result); err != nil {
		t.Fatalf("GetWorkflowResult: %v", err)
	}
	resBytes, _ := json.Marshal(result)
	if strings.Contains(string(resBytes), "PRIVATE KEY") || strings.Contains(string(resBytes), "SUPER_SECRET_EPHEMERAL_KEY") {
		t.Fatalf("workflow output/history leaked private key material: %s", string(resBytes))
	}

	// RenderMachineConfig MUST NEVER be called during UPGRADE_TALOS (control-plane secrets stay untouched).
	cfgSvc.mu.Lock()
	renderCalls := len(cfgSvc.renders)
	cfgSvc.mu.Unlock()
	if renderCalls != 0 {
		t.Fatalf("expected 0 RenderMachineConfig calls during UPGRADE_TALOS, got %d", renderCalls)
	}

	// Destructive Upgrade MUST execute EXACTLY ONCE even though VerifyNodeUpgrade failed once and ReportOperationProgress failed twice!
	if runner.upgradeCalls.Load() != 1 {
		t.Fatalf("expected Upgrade called EXACTLY ONCE across verify+callback retries, got %d", runner.upgradeCalls.Load())
	}
	// Precheck (1) + Upgrade (1) + Verify attempt 1 (1) + Verify attempt 2 (1) = 4 fresh 5m cert mints.
	if credSvc.mints.Load() != 4 {
		t.Fatalf("expected 4 fresh 5m ephemeral cert mints (precheck + upgrade + 2 verify attempts), got %d", credSvc.mints.Load())
	}
	credSvc.mu.Lock()
	for i, req := range credSvc.reqs {
		if !slices.Equal(req.GetEndpoints(), []string{"10.42.0.11"}) {
			t.Fatalf("mint request %d expected Endpoints [10.42.0.11], got %v", i, req.GetEndpoints())
		}
	}
	credSvc.mu.Unlock()

	if len(runner.upgradeTargets) != 1 || runner.upgradeTargets[0] != "10.42.0.11:50000" {
		t.Fatalf("expected runner Upgrade to target 10.42.0.11:50000, got %v", runner.upgradeTargets)
	}
	if len(runner.upgradeImages) != 1 || runner.upgradeImages[0] != "factory.talos.dev/installer/nvidia-schem:v1.15.0" {
		t.Fatalf("expected runner Upgrade to use target-version v1.15.0 image, got %v", runner.upgradeImages)
	}

	// Cluster grant lacking os:admin MUST fail mutating InitiateNodeUpgrade before calling Upgrade.
	credSvc.mu.Lock()
	credSvc.allowedRoles["cluster-prod"] = []string{"os:operator", "os:reader"}
	credSvc.mu.Unlock()
	deniedRunner := &recordingRunner{}
	deniedActs := &Activities{SigilsEndpoint: sigilsSrv.URL, ServiceToken: "sgl_worker_scoped", HTTPClient: sigilsSrv.Client(), Runner: deniedRunner}
	if err := deniedActs.InitiateNodeUpgrade(context.Background(), InitiateUpgradeInput{
		ClusterID:         "cluster-prod",
		MachineID:         "cp-1",
		ManagementAddress: "10.42.0.11:50000",
		InstallerImage:    "factory.talos.dev/installer/nvidia-schem:v1.15.0",
	}); err == nil || !strings.Contains(err.Error(), "os:admin") {
		t.Fatalf("expected cluster grant without os:admin to reject InitiateNodeUpgrade, got: %v", err)
	}
	if len(deniedRunner.upgradeTargets) != 0 {
		t.Fatalf("runner Upgrade must not be called when os:admin grant is rejected")
	}

	// Pre-upgrade etcd quorum check failure MUST abort BEFORE calling Runner.Upgrade.
	credSvc.mu.Lock()
	credSvc.allowedRoles["cluster-prod"] = []string{"os:admin", "os:reader"}
	credSvc.mu.Unlock()
	precheckFailRunner := &recordingRunner{precheckQuorumErr: errors.New("insufficient etcd quorum margin: 2/2 voters")}
	precheckActs := &Activities{SigilsEndpoint: sigilsSrv.URL, ServiceToken: "sgl_worker_scoped", HTTPClient: sigilsSrv.Client(), Runner: precheckFailRunner}
	if err := precheckActs.PrecheckEtcdQuorum(context.Background(), PrecheckQuorumInput{
		ClusterID:         "cluster-prod",
		MachineID:         "cp-1",
		ManagementAddress: "10.42.0.11:50000",
		ControlPlaneAddrs: []string{"10.42.0.11:50000"},
	}); err == nil || !strings.Contains(err.Error(), "pre-upgrade etcd quorum check") {
		t.Fatalf("expected pre-upgrade quorum check error, got: %v", err)
	}
	if len(precheckFailRunner.upgradeTargets) != 0 {
		t.Fatalf("runner Upgrade must NOT be called when pre-upgrade etcd quorum check fails")
	}
}

func TestValidateEtcdQuorumRejectsTwoVoterClusterBeforeDisruption(t *testing.T) {
	status := func(id, leader uint64) *talosmachine.EtcdMemberStatus {
		return &talosmachine.EtcdMemberStatus{MemberId: id, Leader: leader}
	}
	voters2 := []*talosmachine.EtcdMember{{Id: 1, Hostname: "cp-1"}, {Id: 2, Hostname: "cp-2"}}
	voters3 := []*talosmachine.EtcdMember{{Id: 1, Hostname: "cp-1"}, {Id: 2, Hostname: "cp-2"}, {Id: 3, Hostname: "cp-3"}}

	tests := []struct {
		name       string
		members    []*talosmachine.EtcdMember
		statuses   []*talosmachine.EtcdMemberStatus
		wantErrSub string
	}{
		{
			name:       "2-voter cluster fails disruption margin check",
			members:    voters2,
			statuses:   []*talosmachine.EtcdMemberStatus{status(1, 1), status(2, 1)},
			wantErrSub: "insufficient etcd quorum margin",
		},
		{
			name:       "degraded 2/3 cluster fails disruption margin check",
			members:    voters3,
			statuses:   []*talosmachine.EtcdMemberStatus{status(1, 1), status(2, 1)},
			wantErrSub: "insufficient etcd quorum margin",
		},
		{
			name:     "healthy 3/3 cluster passes disruption margin check",
			members:  voters3,
			statuses: []*talosmachine.EtcdMemberStatus{status(1, 1), status(2, 1), status(3, 1)},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateEtcdQuorum(tc.members, tc.statuses, status(1, 1), nil, true)
			if tc.wantErrSub == "" {
				if err != nil {
					t.Fatalf("expected nil error, got: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErrSub) {
				t.Fatalf("validateEtcdQuorum err=%v, want substring %q", err, tc.wantErrSub)
			}
		})
	}
}

func TestTemporalMoveMachineResetsSourceVerifiesMaintenanceAndAppliesDestination(t *testing.T) {
	ctx := context.Background()
	currentCluster := "source-cluster"
	machineSvc := &mockMachineSvc{
		machines: map[string]*sigilsv1.Machine{
			"m-move": {Id: "m-move", Name: "cp-move", ClusterId: "source-cluster", Role: "controlplane", ManagementAddress: "10.42.0.20"},
		},
	}
	cfgSvc := &mockConfigSvc{
		yamlFn: func(_ string) *sigilsv1.RenderMachineConfigResponse {
			return &sigilsv1.RenderMachineConfigResponse{
				Yaml:              []byte("cluster: " + currentCluster + "\n"),
				DesiredConfigHash: "sha384:dest-hash",
				SchematicId:       "base-schem",
			}
		},
	}
	credSvc := &mockCredSvc{
		enforceGrants: true,
		allowedRoles: map[string][]string{
			"source-cluster": {"os:admin"},
		},
	}
	opsSvc := &mockOpsSvc{
		ops: map[string]*sigilsv1.Operation{
			"op-move-1": {
				Id:           "op-move-1",
				Kind:         "MOVE_MACHINE",
				ProgressJson: `{"move":{"source_cluster_id":"source-cluster","source_role":"controlplane","target_cluster_id":"dest-cluster","target_role":"worker"}}`,
			},
		},
		onMaintReady: func(_ string) {
			currentCluster = "dest-cluster"
			machineSvc.mu.Lock()
			machineSvc.machines["m-move"].ClusterId = "dest-cluster"
			machineSvc.machines["m-move"].Role = "worker"
			machineSvc.mu.Unlock()
		},
	}
	mux := http.NewServeMux()
	mux.Handle(sigilsv1connect.NewMachineServiceHandler(machineSvc))
	mux.Handle(sigilsv1connect.NewConfigServiceHandler(cfgSvc))
	mux.Handle(sigilsv1connect.NewCredentialServiceHandler(credSvc))
	mux.Handle(sigilsv1connect.NewOperationsServiceHandler(opsSvc))
	sigilsSrv := httptest.NewServer(mux)
	defer sigilsSrv.Close()

	// 1. If WaitMaintenanceReady fails, membership commit MUST NOT happen, ApplyConfiguration MUST NOT run,
	// AND the workflow MUST report terminal FAILED back to Sigils!
	var tsFail testsuite.WorkflowTestSuite
	failEnv := tsFail.NewTestWorkflowEnvironment()
	failRunner := &recordingRunner{waitMaintErr: errors.New("still serving old cluster mTLS")}
	failActs := &Activities{SigilsEndpoint: sigilsSrv.URL, ServiceToken: "tok", HTTPClient: sigilsSrv.Client(), Runner: failRunner}
	failEnv.RegisterWorkflow(SigilsOperationWorkflow)
	failEnv.RegisterActivity(failActs)
	failEnv.ExecuteWorkflow(SigilsOperationWorkflow, OperationWorkflowInput{
		OperationID: "op-move-1",
		Kind:        "MOVE_MACHINE",
		ClusterID:   "dest-cluster",
		MachineIDs:  []string{"m-move"},
	})
	if failEnv.GetWorkflowError() == nil {
		t.Fatalf("expected MOVE_MACHINE workflow to fail when WaitMaintenanceReady fails")
	}
	if failRunner.resetCalls.Load() != 1 {
		t.Fatalf("expected Reset called EXACTLY ONCE even when WaitMaintenanceReady retried and exhausted, got %d", failRunner.resetCalls.Load())
	}
	if currentCluster != "source-cluster" {
		t.Fatalf("expected membership NOT committed on WaitMaintenanceReady failure, got %q", currentCluster)
	}
	if len(failRunner.appliedConfigs) != 0 {
		t.Fatalf("destination config MUST NOT be applied when WaitMaintenanceReady fails")
	}
	opsSvc.mu.Lock()
	var sawFailedReport bool
	for _, rep := range opsSvc.reports {
		if rep.GetOperationId() == "op-move-1" && rep.GetStatus() == "FAILED" {
			sawFailedReport = true
		}
	}
	opsSvc.reports = nil
	opsSvc.mu.Unlock()
	if !sawFailedReport {
		t.Fatalf("expected failed Temporal workflow to report FAILED to Sigils OperationsService")
	}

	// 2. Full MOVE_MACHINE executes EtcdLeave(source, os:admin) -> Reset(source, os:admin) -> WaitMaintenanceReady -> commit -> ApplyConfiguration(dest, insecureMaintenance=true)
	// and callback retry MUST NOT re-run Reset or ApplyConfiguration!
	var tsOK testsuite.WorkflowTestSuite
	okEnv := tsOK.NewTestWorkflowEnvironment()
	opsSvc.failReports = 2
	okRunner := &recordingRunner{}
	okActs := &Activities{SigilsEndpoint: sigilsSrv.URL, ServiceToken: "tok", HTTPClient: sigilsSrv.Client(), Runner: okRunner}
	okEnv.RegisterWorkflow(SigilsOperationWorkflow)
	okEnv.RegisterActivity(okActs)
	okEnv.ExecuteWorkflow(SigilsOperationWorkflow, OperationWorkflowInput{
		OperationID: "op-move-1",
		Kind:        "MOVE_MACHINE",
		ClusterID:   "dest-cluster",
		MachineIDs:  []string{"m-move"},
	})
	if err := okEnv.GetWorkflowError(); err != nil {
		t.Fatalf("MOVE_MACHINE workflow failed: %v", err)
	}
	var out OperationWorkflowOutput
	if err := okEnv.GetWorkflowResult(&out); err != nil {
		t.Fatalf("GetWorkflowResult: %v", err)
	}
	if len(out.Steps) != 1 || out.Steps[0].AppliedConfigHash != "sha384:dest-hash" || currentCluster != "dest-cluster" {
		t.Fatalf("expected committed destination move, out=%+v cluster=%q", out, currentCluster)
	}
	if okRunner.resetCalls.Load() != 1 {
		t.Fatalf("expected Reset called EXACTLY ONCE across callback retries, got %d", okRunner.resetCalls.Load())
	}
	wantSeq := []string{
		"etcd_leave:10.42.0.20:context: source-cluster roles=os:admin",
		"reset:10.42.0.20:context: source-cluster roles=os:admin",
		"wait_maintenance:10.42.0.20",
		"apply:10.42.0.20",
	}
	if !slices.Equal(okRunner.events, wantSeq) {
		t.Fatalf("unexpected MOVE_MACHINE execution sequence:\n got: %v\nwant: %v", okRunner.events, wantSeq)
	}
	if len(okRunner.appliedConfigs) != 1 || !strings.Contains(string(okRunner.appliedConfigs[0]), "cluster: dest-cluster") {
		t.Fatalf("expected destination cluster YAML applied once, got %d (%q)", len(okRunner.appliedConfigs), okRunner.appliedConfigs)
	}
	if len(okRunner.applyInsecureFlags) != 1 || !okRunner.applyInsecureFlags[0] {
		t.Fatalf("expected destination ApplyConfiguration to run in maintenance mode")
	}
	_ = ctx
}

func TestSharedActivitiesSafeUnderConcurrentWorkflows(t *testing.T) {
	ctx := context.Background()
	machineSvc := &mockMachineSvc{
		machines: map[string]*sigilsv1.Machine{
			"w-1": {Id: "w-1", Name: "w-1", ClusterId: "c-1", Role: "worker", ManagementAddress: "10.42.0.31"},
			"w-2": {Id: "w-2", Name: "w-2", ClusterId: "c-1", Role: "worker", ManagementAddress: "10.42.0.32"},
		},
	}
	credSvc := &mockCredSvc{}
	opsSvc := &mockOpsSvc{}
	mux := http.NewServeMux()
	mux.Handle(sigilsv1connect.NewMachineServiceHandler(machineSvc))
	mux.Handle(sigilsv1connect.NewConfigServiceHandler(&mockConfigSvc{}))
	mux.Handle(sigilsv1connect.NewCredentialServiceHandler(credSvc))
	mux.Handle(sigilsv1connect.NewOperationsServiceHandler(opsSvc))
	sigilsSrv := httptest.NewServer(mux)
	defer sigilsSrv.Close()

	sharedActs := &Activities{
		SigilsEndpoint: sigilsSrv.URL,
		ServiceToken:   "tok",
		HTTPClient:     sigilsSrv.Client(),
		Runner:         &recordingRunner{},
	}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := range 8 {
		wg.Add(1)
		mID := "w-1"
		if i%2 == 1 {
			mID = "w-2"
		}
		go func(id string) {
			defer wg.Done()
			_, err := sharedActs.ExecuteApplyConfig(ctx, ApplyConfigInput{
				OperationID: "op-conc",
				ClusterID:   "c-1",
				MachineID:   id,
			})
			errs <- err
		}(mID)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent ExecuteMachineStep failed: %v", err)
		}
	}
}

type fakeTalosServer struct {
	talosmachine.UnimplementedMachineServiceServer
	mu             sync.Mutex
	appliedData    []byte
	tryModeTimeout time.Duration
}

func (f *fakeTalosServer) Version(_ context.Context, _ *emptypb.Empty) (*talosmachine.VersionResponse, error) {
	return &talosmachine.VersionResponse{
		Messages: []*talosmachine.Version{{Version: &talosmachine.VersionInfo{Tag: "v1.14.9"}}},
	}, nil
}

func (f *fakeTalosServer) ApplyConfiguration(_ context.Context, req *talosmachine.ApplyConfigurationRequest) (*talosmachine.ApplyConfigurationResponse, error) {
	f.mu.Lock()
	f.appliedData = append([]byte(nil), req.GetData()...)
	if req.GetTryModeTimeout() != nil {
		f.tryModeTimeout = req.GetTryModeTimeout().AsDuration()
	}
	f.mu.Unlock()
	return &talosmachine.ApplyConfigurationResponse{
		Messages: []*talosmachine.ApplyConfiguration{{ModeDetails: "applied"}},
	}, nil
}

func generateTestCertFiles(t *testing.T) (tls.Certificate, *x509.CertPool, string, string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "temporal-bridge-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	dir := t.TempDir()
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")
	caPath := filepath.Join(dir, "ca.crt")
	_ = os.WriteFile(certPath, certPEM, 0o600)
	_ = os.WriteFile(keyPath, keyPEM, 0o600)
	_ = os.WriteFile(caPath, certPEM, 0o600)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, pool, certPath, keyPath, caPath
}

func TestTalosNodeRunnerInMemoryAndAnonymousFDZeroTempFiles(t *testing.T) {
	ctx := context.Background()
	cert, pool, _, _, _ := generateTestCertFiles(t)

	// 1. In-memory TalosNodeRunner talks directly to the target maintenance-mode API without writing config to disk.
	maintLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	fakeSrv := &fakeTalosServer{}
	grpcSrv := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.NoClientCert,
	})))
	talosmachine.RegisterMachineServiceServer(grpcSrv, fakeSrv)
	go func() { _ = grpcSrv.Serve(maintLis) }()
	defer grpcSrv.Stop()

	// Configured mTLS apid must be rejected by WaitMaintenanceReady.
	mtlsLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mtls: %v", err)
	}
	mtlsSrv := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	})))
	talosmachine.RegisterMachineServiceServer(mtlsSrv, &fakeTalosServer{})
	go func() { _ = mtlsSrv.Serve(mtlsLis) }()
	defer mtlsSrv.Stop()

	runner := &TalosNodeRunner{MaintenancePollInterval: 20 * time.Millisecond}
	if err := runner.WaitMaintenanceReady(ctx, mtlsLis.Addr().String(), 120*time.Millisecond); err == nil {
		t.Fatalf("expected WaitMaintenanceReady to reject mTLS configured node")
	}
	if err := runner.WaitMaintenanceReady(ctx, maintLis.Addr().String(), 2*time.Second); err != nil {
		t.Fatalf("WaitMaintenanceReady failed against maintenance API: %v", err)
	}
	wantYAML := []byte("version: v1alpha1\nmachine:\n  type: worker\n")
	if err := runner.ApplyConfiguration(ctx, maintLis.Addr().String(), wantYAML, nil, "TRY", 180*time.Second, true, false); err != nil {
		t.Fatalf("ApplyConfiguration failed: %v", err)
	}
	fakeSrv.mu.Lock()
	gotYAML := string(fakeSrv.appliedData)
	gotTryTimeout := fakeSrv.tryModeTimeout
	fakeSrv.mu.Unlock()
	if gotYAML != string(wantYAML) {
		t.Fatalf("expected in-memory ApplyConfiguration payload %q, got %q", wantYAML, gotYAML)
	}
	if gotTryTimeout != 180*time.Second {
		t.Fatalf("expected TryModeTimeout 180s propagated to Talos ApplyConfiguration, got %s", gotTryTimeout)
	}

	// 2. UpgradeKubernetes uses the Talos Go SDK in memory with zero external CLI binaries or temp files.
	t.Setenv("PATH", "")
	if err := runner.UpgradeKubernetes(ctx, "", []byte("tc"), "v1.33.1", true); err == nil || !strings.Contains(err.Error(), "management address") {
		t.Fatalf("expected management address validation error, got: %v", err)
	}
	if err := runner.UpgradeKubernetes(ctx, "10.42.0.10:50000", []byte("not-a-talosconfig"), "v1.33.1", true); err == nil || !strings.Contains(err.Error(), "parse ephemeral talosconfig") {
		t.Fatalf("expected in-memory Talos SDK config parse error with empty PATH, got: %v", err)
	}
}

func TestValidateBridgeListenerRequiresTLSAndCallerAuth(t *testing.T) {
	_, _, certPath, keyPath, caPath := generateTestCertFiles(t)

	cases := []struct {
		name        string
		socket      string
		token       string
		cert        string
		key         string
		ca          string
		insecureH2C bool
		wantErr     string
	}{
		{
			name:    "tcp with bearer token only (plaintext) rejected",
			token:   "secret-token",
			wantErr: "requires TLS",
		},
		{
			name:    "tcp with TLS only (no caller auth) rejected",
			cert:    certPath,
			key:     keyPath,
			wantErr: "requires caller authentication",
		},
		{
			name:        "tcp with insecure-h2c only (no caller auth) rejected",
			insecureH2C: true,
			wantErr:     "requires caller authentication",
		},
		{
			name:        "tcp with insecure-h2c and TLS flags rejected",
			token:       "secret-token",
			cert:        certPath,
			key:         keyPath,
			insecureH2C: true,
			wantErr:     "cannot be combined",
		},
		{
			name:  "tcp with TLS and bearer token accepted",
			token: "secret-token",
			cert:  certPath,
			key:   keyPath,
		},
		{
			name: "tcp with mTLS accepted",
			cert: certPath,
			key:  keyPath,
			ca:   caPath,
		},
		{
			name:        "tcp with explicit insecure-h2c and bearer token accepted",
			token:       "secret-token",
			insecureH2C: true,
		},
		{
			name:   "unix domain socket accepted",
			socket: "/tmp/sigils-temporal.sock",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := validateBridgeListener(tc.socket, tc.token, tc.cert, tc.key, tc.ca, tc.insecureH2C)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("expected nil error, got: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantErr, err)
			}
		})
	}
}

func TestActivitiesRequireRunnerAndProtectDryRunAndBridgeAuth(t *testing.T) {
	ctx := context.Background()
	machineSvc := &mockMachineSvc{
		machines: map[string]*sigilsv1.Machine{
			"m-1":  {Id: "m-1", Name: "worker-1", ClusterId: "c-1", Role: "worker", ManagementAddress: "10.42.0.50"},
			"cp-1": {Id: "cp-1", Name: "cp-1", ClusterId: "c-1", Role: "controlplane", ManagementAddress: "10.42.0.10"},
		},
	}
	credSvc := &mockCredSvc{}
	opsSvc := &mockOpsSvc{}
	mux := http.NewServeMux()
	mux.Handle(sigilsv1connect.NewMachineServiceHandler(machineSvc))
	mux.Handle(sigilsv1connect.NewConfigServiceHandler(&mockConfigSvc{}))
	mux.Handle(sigilsv1connect.NewCredentialServiceHandler(credSvc))
	mux.Handle(sigilsv1connect.NewOperationsServiceHandler(opsSvc))
	sigilsSrv := httptest.NewServer(mux)
	defer sigilsSrv.Close()

	// 1. Nil Runner MUST fail instead of reporting synthetic SUCCEEDED.
	noRunnerActs := &Activities{
		SigilsEndpoint: sigilsSrv.URL,
		ServiceToken:   "sgl_worker_scoped",
		HTTPClient:     sigilsSrv.Client(),
	}
	if _, err := noRunnerActs.ExecuteApplyConfig(ctx, ApplyConfigInput{
		OperationID: "op-nil-runner",
		ClusterID:   "c-1",
		MachineID:   "m-1",
	}); err == nil {
		t.Fatalf("expected ExecuteApplyConfig to fail when Runner is nil")
	}
	if _, err := noRunnerActs.ExecuteK8sUpgradeStep(ctx, K8sUpgradeInput{
		OperationID:   "op-nil-k8s",
		ClusterID:     "c-1",
		MachineIDs:    []string{"cp-1"},
		TargetVersion: "v1.33.1",
	}); err == nil {
		t.Fatalf("expected ExecuteK8sUpgradeStep to fail when Runner is nil")
	}

	// 2. DryRun must NOT report an AppliedConfigHash or ObservedTalosVersion, and ExecuteK8sUpgradeStep targets CP address with os:admin.
	okRunner := &recordingRunner{}
	dryActs := &Activities{
		SigilsEndpoint: sigilsSrv.URL,
		ServiceToken:   "sgl_worker_scoped",
		HTTPClient:     sigilsSrv.Client(),
		Runner:         okRunner,
	}
	res, err := dryActs.ExecuteApplyConfig(ctx, ApplyConfigInput{
		OperationID: "op-dry",
		ClusterID:   "c-1",
		MachineID:   "m-1",
		DryRun:      true,
	})
	if err != nil {
		t.Fatalf("dry-run ExecuteApplyConfig: %v", err)
	}
	if res.AppliedConfigHash != "" || res.ObservedVersion != "" {
		t.Fatalf("dry-run must not report applied hash or observed version, got %+v", res)
	}
	if _, err := dryActs.ExecuteK8sUpgradeStep(ctx, K8sUpgradeInput{
		OperationID:   "op-k8s-1",
		ClusterID:     "c-1",
		MachineIDs:    []string{"m-1", "cp-1"},
		TargetVersion: "v1.33.1",
	}); err != nil {
		t.Fatalf("ExecuteK8sUpgradeStep: %v", err)
	}
	if !slices.Equal(okRunner.k8sAddrs, []string{"10.42.0.10"}) {
		t.Fatalf("expected ExecuteK8sUpgradeStep to target controlplane 10.42.0.10, got %v", okRunner.k8sAddrs)
	}

	// 3. Bridge caller authentication interceptor rejects unauthenticated/wrong-token callers.
	t.Run("bridge auth interceptor rejects missing or invalid bearer token", func(t *testing.T) {
		bridgeMux := http.NewServeMux()
		bridgeMux.Handle(pluginv1connect.NewExecutorPluginServiceHandler(
			NewTemporalBridgeHandler(nil, TaskQueue),
			connect.WithInterceptors(&bridgeAuthInterceptor{expectedToken: "bridge-secret-token"}),
		))
		bridgeSrv := httptest.NewServer(bridgeMux)
		defer bridgeSrv.Close()

		bridgeCli := pluginv1connect.NewExecutorPluginServiceClient(bridgeSrv.Client(), bridgeSrv.URL)
		authCases := []struct {
			name    string
			opID    string
			authHdr string
		}{
			{name: "missing bearer token", opID: "op-unauth"},
			{name: "wrong bearer token", opID: "op-badtok", authHdr: "Bearer wrong-token"},
		}
		for _, tc := range authCases {
			t.Run(tc.name, func(t *testing.T) {
				req := connect.NewRequest(&pluginv1.StartOperationRequest{OperationId: tc.opID, Kind: "APPLY_CONFIG"})
				if tc.authHdr != "" {
					req.Header().Set("Authorization", tc.authHdr)
				}
				if _, err := bridgeCli.StartOperation(ctx, req); connect.CodeOf(err) != connect.CodeUnauthenticated {
					t.Fatalf("StartOperation code=%v (err=%v), want CodeUnauthenticated", connect.CodeOf(err), err)
				}
			})
		}
	})
}

func TestTemporalUpgradeRespectsFailureDomainOrderAndTryTimeoutPropagation(t *testing.T) {
	// Scrambled inventory order: pair-02 worker first, then cp-1, then pair-01 workers.
	machineSvc := &mockMachineSvc{
		machines: map[string]*sigilsv1.Machine{
			"w-p2-1": {Id: "w-p2-1", Name: "w-p2-1", ClusterId: "c-1", Role: "worker", ManagementAddress: "10.42.2.1"},
			"cp-1":   {Id: "cp-1", Name: "cp-1", ClusterId: "c-1", Role: "controlplane", ManagementAddress: "10.42.0.1"},
			"w-p1-2": {Id: "w-p1-2", Name: "w-p1-2", ClusterId: "c-1", Role: "worker", ManagementAddress: "10.42.1.2"},
			"w-p1-1": {Id: "w-p1-1", Name: "w-p1-1", ClusterId: "c-1", Role: "worker", ManagementAddress: "10.42.1.1"},
		},
	}
	opsSvc := &mockOpsSvc{
		ops: map[string]*sigilsv1.Operation{
			"op-fd-upg": {
				Id:            "op-fd-upg",
				Kind:          "UPGRADE_TALOS",
				TargetVersion: "v1.15.0",
				ProgressJson: `{
					"upgrade_targets": {
						"cp-1":   {"installer_image":"factory.talos.dev/installer/base:v1.15.0","schematic_id":"base","failure_domain":"pair-01"},
						"w-p2-1": {"installer_image":"factory.talos.dev/installer/base:v1.15.0","schematic_id":"base","failure_domain":"pair-02"},
						"w-p1-1": {"installer_image":"factory.talos.dev/installer/base:v1.15.0","schematic_id":"base","failure_domain":"pair-01"},
						"w-p1-2": {"installer_image":"factory.talos.dev/installer/base:v1.15.0","schematic_id":"base","failure_domain":"pair-01"}
					},
					"upgrade_waves": [
						{"domain": "pair-01", "machine_ids": ["w-p1-1", "w-p1-2"]},
						{"domain": "pair-02", "machine_ids": ["w-p2-1"]}
					]
				}`,
			},
		},
	}
	mux := http.NewServeMux()
	mux.Handle(sigilsv1connect.NewMachineServiceHandler(machineSvc))
	mux.Handle(sigilsv1connect.NewConfigServiceHandler(&mockConfigSvc{}))
	mux.Handle(sigilsv1connect.NewCredentialServiceHandler(&mockCredSvc{}))
	mux.Handle(sigilsv1connect.NewOperationsServiceHandler(opsSvc))
	sigilsSrv := httptest.NewServer(mux)
	defer sigilsSrv.Close()

	// 1. Failure-domain rolling upgrade ordering: cp-1 -> pair-01 (w-p1-1, w-p1-2) -> pair-02 (w-p2-1).
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	runner := &recordingRunner{}
	acts := &Activities{SigilsEndpoint: sigilsSrv.URL, ServiceToken: "tok", HTTPClient: sigilsSrv.Client(), Runner: runner}
	env.RegisterWorkflow(SigilsOperationWorkflow)
	env.RegisterActivity(acts)
	env.ExecuteWorkflow(SigilsOperationWorkflow, OperationWorkflowInput{
		OperationID:       "op-fd-upg",
		Kind:              "UPGRADE_TALOS",
		ClusterID:         "c-1",
		MachineIDs:        []string{"w-p2-1", "cp-1", "w-p1-2", "w-p1-1"},
		FailureDomainKind: "cab-pair",
		TargetVersion:     "v1.15.0",
	})
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("failure-domain upgrade workflow failed: %v", err)
	}
	wantOrder := []string{"10.42.0.1", "10.42.1.1", "10.42.1.2", "10.42.2.1"}
	if !slices.Equal(runner.upgradeTargets, wantOrder) {
		t.Fatalf("expected CP then pair-01 then pair-02 upgrade order %v, got %v", wantOrder, runner.upgradeTargets)
	}

	// 2. TRY rollback timeout propagation in APPLY_CONFIG workflow.
	var tsApply testsuite.WorkflowTestSuite
	applyEnv := tsApply.NewTestWorkflowEnvironment()
	applyRunner := &recordingRunner{}
	applyActs := &Activities{SigilsEndpoint: sigilsSrv.URL, ServiceToken: "tok", HTTPClient: sigilsSrv.Client(), Runner: applyRunner}
	applyEnv.RegisterWorkflow(SigilsOperationWorkflow)
	applyEnv.RegisterActivity(applyActs)
	applyEnv.ExecuteWorkflow(SigilsOperationWorkflow, OperationWorkflowInput{
		OperationID:       "op-try-1",
		Kind:              "APPLY_CONFIG",
		ClusterID:         "c-1",
		MachineIDs:        []string{"w-p1-1"},
		ApplyMode:         "TRY",
		TryTimeoutSeconds: 180,
	})
	if err := applyEnv.GetWorkflowError(); err != nil {
		t.Fatalf("TRY apply workflow failed: %v", err)
	}
	if len(applyRunner.applyTryTimeouts) != 1 || applyRunner.applyTryTimeouts[0] != 180*time.Second {
		t.Fatalf("expected TRY timeout 180s propagated to NodeRunner, got %v", applyRunner.applyTryTimeouts)
	}
}

func TestTemporalParallelUpgradeWithinFailureDomainAndRefuseControlPlaneMove(t *testing.T) {
	// 1. Parallel upgrade with MaxConcurrencyPerDomain=2 across pair-01 (3 workers) and pair-02 (2 workers).
	machineSvc := &mockMachineSvc{
		machines: map[string]*sigilsv1.Machine{
			"w-p1-1": {Id: "w-p1-1", Name: "w-p1-1", ClusterId: "c-1", Role: "worker", ManagementAddress: "10.50.1.1"},
			"w-p1-2": {Id: "w-p1-2", Name: "w-p1-2", ClusterId: "c-1", Role: "worker", ManagementAddress: "10.50.1.2"},
			"w-p1-3": {Id: "w-p1-3", Name: "w-p1-3", ClusterId: "c-1", Role: "worker", ManagementAddress: "10.50.1.3"},
			"w-p2-1": {Id: "w-p2-1", Name: "w-p2-1", ClusterId: "c-1", Role: "worker", ManagementAddress: "10.50.2.1"},
			"w-p2-2": {Id: "w-p2-2", Name: "w-p2-2", ClusterId: "c-1", Role: "worker", ManagementAddress: "10.50.2.2"},
			"m-cp":   {Id: "m-cp", Name: "m-cp", ClusterId: "src-cluster", Role: "worker", ManagementAddress: "10.50.9.1"},
		},
	}
	opsSvc := &mockOpsSvc{
		ops: map[string]*sigilsv1.Operation{
			"op-par-upg": {
				Id:            "op-par-upg",
				Kind:          "UPGRADE_TALOS",
				TargetVersion: "v1.15.0",
				ProgressJson: `{
					"upgrade_targets": {
						"w-p1-1": {"installer_image":"factory.talos.dev/installer/base:v1.15.0","schematic_id":"base","failure_domain":"pair-01"},
						"w-p1-2": {"installer_image":"factory.talos.dev/installer/base:v1.15.0","schematic_id":"base","failure_domain":"pair-01"},
						"w-p1-3": {"installer_image":"factory.talos.dev/installer/base:v1.15.0","schematic_id":"base","failure_domain":"pair-01"},
						"w-p2-1": {"installer_image":"factory.talos.dev/installer/base:v1.15.0","schematic_id":"base","failure_domain":"pair-02"},
						"w-p2-2": {"installer_image":"factory.talos.dev/installer/base:v1.15.0","schematic_id":"base","failure_domain":"pair-02"}
					},
					"upgrade_waves": [
						{"domain": "pair-01", "machine_ids": ["w-p1-1", "w-p1-2", "w-p1-3"]},
						{"domain": "pair-02", "machine_ids": ["w-p2-1", "w-p2-2"]}
					]
				}`,
			},
			"op-move-cp": {
				Id:           "op-move-cp",
				Kind:         "MOVE_MACHINE",
				ProgressJson: `{"move":{"source_cluster_id":"src-cluster","source_role":"worker","target_cluster_id":"dst-cluster","target_role":"controlplane"}}`,
			},
		},
	}
	mux := http.NewServeMux()
	mux.Handle(sigilsv1connect.NewMachineServiceHandler(machineSvc))
	mux.Handle(sigilsv1connect.NewConfigServiceHandler(&mockConfigSvc{denyCP: map[string]bool{"m-cp": true}}))
	mux.Handle(sigilsv1connect.NewCredentialServiceHandler(&mockCredSvc{}))
	mux.Handle(sigilsv1connect.NewOperationsServiceHandler(opsSvc))
	sigilsSrv := httptest.NewServer(mux)
	defer sigilsSrv.Close()

	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	parRunner := &recordingRunner{}
	parActs := &Activities{SigilsEndpoint: sigilsSrv.URL, ServiceToken: "tok", HTTPClient: sigilsSrv.Client(), Runner: parRunner}
	env.RegisterWorkflow(SigilsOperationWorkflow)
	env.RegisterActivity(parActs)
	env.ExecuteWorkflow(SigilsOperationWorkflow, OperationWorkflowInput{
		OperationID:             "op-par-upg",
		Kind:                    "UPGRADE_TALOS",
		ClusterID:               "c-1",
		MachineIDs:              []string{"w-p1-1", "w-p1-2", "w-p1-3", "w-p2-1", "w-p2-2"},
		FailureDomainKind:       "cab-pair",
		MaxConcurrencyPerDomain: 2,
		TargetVersion:           "v1.15.0",
	})
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("parallel failure-domain upgrade workflow failed: %v", err)
	}
	if len(parRunner.upgradeTargets) != 5 {
		t.Fatalf("expected all 5 workers upgraded, got %v", parRunner.upgradeTargets)
	}
	// All 3 pair-01 workers (10.50.1.*) MUST complete before either pair-02 worker (10.50.2.*) starts.
	for i := range 3 {
		if !strings.HasPrefix(parRunner.upgradeTargets[i], "10.50.1.") {
			t.Fatalf("expected pair-01 workers in first 3 upgrades, got order %v", parRunner.upgradeTargets)
		}
	}
	for i := 3; i < 5; i++ {
		if !strings.HasPrefix(parRunner.upgradeTargets[i], "10.50.2.") {
			t.Fatalf("expected pair-02 workers in final 2 upgrades, got order %v", parRunner.upgradeTargets)
		}
	}

	// 2. Remote MOVE_MACHINE targeting controlplane destination MUST abort BEFORE Reset so node is never stranded!
	var tsMove testsuite.WorkflowTestSuite
	moveEnv := tsMove.NewTestWorkflowEnvironment()
	moveRunner := &recordingRunner{}
	moveActs := &Activities{SigilsEndpoint: sigilsSrv.URL, ServiceToken: "tok", HTTPClient: sigilsSrv.Client(), Runner: moveRunner}
	moveEnv.RegisterWorkflow(SigilsOperationWorkflow)
	moveEnv.RegisterActivity(moveActs)
	moveEnv.ExecuteWorkflow(SigilsOperationWorkflow, OperationWorkflowInput{
		OperationID: "op-move-cp",
		Kind:        "MOVE_MACHINE",
		ClusterID:   "dst-cluster",
		MachineIDs:  []string{"m-cp"},
	})
	if moveEnv.GetWorkflowError() == nil {
		t.Fatalf("expected MOVE_MACHINE to controlplane destination to fail in Temporal worker")
	}
	if moveRunner.resetCalls.Load() != 0 {
		t.Fatalf("MoveResetSource reset the node before rejecting unsupported controlplane destination! resetCalls=%d", moveRunner.resetCalls.Load())
	}
}

func TestResolveUpgradePlanSeparatesIdenticallyNamedFailureDomainsByNodeID(t *testing.T) {
	ctx := context.Background()
	machineSvc := &mockMachineSvc{
		machines: map[string]*sigilsv1.Machine{
			"w-dc1": {Id: "w-dc1", Name: "w-dc1", ClusterId: "c-1", Role: "worker", ManagementAddress: "10.60.1.1"},
			"w-dc2": {Id: "w-dc2", Name: "w-dc2", ClusterId: "c-1", Role: "worker", ManagementAddress: "10.60.2.1"},
		},
	}
	// Test BOTH paths:
	// 1. upgrade_waves with distinct domain_ids and identical bare domain names
	// 2. fallback grouping from upgrade_targets (without upgrade_waves) with distinct failure_domain_ids and identical failure_domain names
	opsSvc := &mockOpsSvc{
		ops: map[string]*sigilsv1.Operation{
			"op-waves": {
				Id:            "op-waves",
				Kind:          "UPGRADE_TALOS",
				TargetVersion: "v1.15.0",
				ProgressJson: `{
					"upgrade_targets": {
						"w-dc1": {"installer_image":"factory.talos.dev/installer/base:v1.15.0","schematic_id":"base","failure_domain_id":"node-dc1-pair01","failure_domain":"site:dc1/cab-pair:pair-01"},
						"w-dc2": {"installer_image":"factory.talos.dev/installer/base:v1.15.0","schematic_id":"base","failure_domain_id":"node-dc2-pair01","failure_domain":"site:dc2/cab-pair:pair-01"}
					},
					"upgrade_waves": [
						{"domain_id": "node-dc1-pair01", "domain": "site:dc1/cab-pair:pair-01", "machine_ids": ["w-dc1"]},
						{"domain_id": "node-dc2-pair01", "domain": "site:dc2/cab-pair:pair-01", "machine_ids": ["w-dc2"]}
					]
				}`,
			},
			"op-fallback": {
				Id:            "op-fallback",
				Kind:          "UPGRADE_TALOS",
				TargetVersion: "v1.15.0",
				ProgressJson: `{
					"upgrade_targets": {
						"w-dc1": {"installer_image":"factory.talos.dev/installer/base:v1.15.0","schematic_id":"base","failure_domain_id":"node-dc1-pair01","failure_domain":"pair-01"},
						"w-dc2": {"installer_image":"factory.talos.dev/installer/base:v1.15.0","schematic_id":"base","failure_domain_id":"node-dc2-pair01","failure_domain":"pair-01"}
					}
				}`,
			},
		},
	}
	mux := http.NewServeMux()
	mux.Handle(sigilsv1connect.NewMachineServiceHandler(machineSvc))
	mux.Handle(sigilsv1connect.NewOperationsServiceHandler(opsSvc))
	sigilsSrv := httptest.NewServer(mux)
	defer sigilsSrv.Close()

	acts := &Activities{
		SigilsEndpoint: sigilsSrv.URL,
		ServiceToken:   "tok",
		HTTPClient:     sigilsSrv.Client(),
		Runner:         &recordingRunner{},
	}

	tests := []struct {
		name string
		opID string
	}{
		{name: "explicit upgrade_waves with distinct domain_ids", opID: "op-waves"},
		{name: "fallback upgrade_targets grouping by failure_domain_id", opID: "op-fallback"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			plan, err := acts.ResolveUpgradePlan(ctx, ResolveUpgradePlanInput{
				OperationID:       tc.opID,
				ClusterID:         "c-1",
				MachineIDs:        []string{"w-dc1", "w-dc2"},
				FailureDomainKind: "cab-pair",
				TargetVersion:     "v1.15.0",
			})
			if err != nil {
				t.Fatalf("ResolveUpgradePlan: %v", err)
			}
			if len(plan.WorkerWaves) != 2 {
				t.Fatalf("expected 2 distinct waves for identically named domains across sites, got %d (%+v)", len(plan.WorkerWaves), plan.WorkerWaves)
			}
			if plan.WorkerWaves[0].DomainID == plan.WorkerWaves[1].DomainID {
				t.Fatalf("expected distinct wave DomainIDs, got %q == %q", plan.WorkerWaves[0].DomainID, plan.WorkerWaves[1].DomainID)
			}
		})
	}
}

func TestMapDescribeWorkflowErrorDistinguishesNotFoundFromTransientErrors(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		wantCode connect.Code
	}{
		{
			name:     "Temporal NotFound maps to CodeNotFound",
			err:      serviceerror.NewNotFound("workflow not found"),
			wantCode: connect.CodeNotFound,
		},
		{
			name:     "polling timeout maps to CodeDeadlineExceeded",
			err:      context.DeadlineExceeded,
			wantCode: connect.CodeDeadlineExceeded,
		},
		{
			name:     "Temporal Unavailable maps to CodeUnavailable",
			err:      serviceerror.NewUnavailable("temporal cluster overloaded"),
			wantCode: connect.CodeUnavailable,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := connect.CodeOf(mapDescribeWorkflowError(tc.err)); got != tc.wantCode {
				t.Fatalf("mapDescribeWorkflowError code = %v, want %v", got, tc.wantCode)
			}
		})
	}
}

func TestTemporalMoveMachinePinsVerifiedEndpointAcrossDestinationApply(t *testing.T) {
	currentCluster := "source-cluster"
	machineSvc := &mockMachineSvc{
		machines: map[string]*sigilsv1.Machine{
			"m-pin": {Id: "m-pin", Name: "pin-worker", ClusterId: "source-cluster", Role: "worker", ManagementAddress: "10.9.2.1"},
		},
	}
	cfgSvc := &mockConfigSvc{
		yamlFn: func(_ string) *sigilsv1.RenderMachineConfigResponse {
			return &sigilsv1.RenderMachineConfigResponse{
				Yaml:              []byte("cluster: " + currentCluster + "\n"),
				DesiredConfigHash: "sha384:dest-hash",
				SchematicId:       "base-schem",
			}
		},
	}
	credSvc := &mockCredSvc{
		enforceGrants: true,
		allowedRoles: map[string][]string{
			"source-cluster": {"os:admin"},
		},
	}
	opsSvc := &mockOpsSvc{
		ops: map[string]*sigilsv1.Operation{
			"op-move-pin": {
				Id:           "op-move-pin",
				Kind:         "MOVE_MACHINE",
				ProgressJson: `{"move":{"source_cluster_id":"source-cluster","source_role":"worker","target_cluster_id":"dest-cluster","target_role":"worker","management_address":"10.9.2.1"}}`,
			},
		},
		onMaintReady: func(_ string) {
			currentCluster = "dest-cluster"
			machineSvc.mu.Lock()
			machineSvc.machines["m-pin"].ClusterId = "dest-cluster"
			machineSvc.machines["m-pin"].ManagementAddress = "10.9.2.11"
			machineSvc.mu.Unlock()
		},
	}
	mux := http.NewServeMux()
	mux.Handle(sigilsv1connect.NewMachineServiceHandler(machineSvc))
	mux.Handle(sigilsv1connect.NewConfigServiceHandler(cfgSvc))
	mux.Handle(sigilsv1connect.NewCredentialServiceHandler(credSvc))
	mux.Handle(sigilsv1connect.NewOperationsServiceHandler(opsSvc))
	sigilsSrv := httptest.NewServer(mux)
	defer sigilsSrv.Close()

	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	runner := &recordingRunner{}
	acts := &Activities{SigilsEndpoint: sigilsSrv.URL, ServiceToken: "tok", HTTPClient: sigilsSrv.Client(), Runner: runner}
	env.RegisterWorkflow(SigilsOperationWorkflow)
	env.RegisterActivity(acts)
	env.ExecuteWorkflow(SigilsOperationWorkflow, OperationWorkflowInput{
		OperationID: "op-move-pin",
		Kind:        "MOVE_MACHINE",
		ClusterID:   "dest-cluster",
		MachineIDs:  []string{"m-pin"},
	})
	if env.GetWorkflowError() == nil {
		t.Fatalf("expected MOVE_MACHINE workflow to fail when management_address drifted from 10.9.2.1 to 10.9.2.11")
	}
	if len(runner.appliedConfigs) != 0 {
		t.Fatalf("destination config MUST NOT be pushed to drifted address 10.9.2.11 (got %d apply calls)", len(runner.appliedConfigs))
	}
}

func TestTemporalMoveMachineRejectsReassignmentToUnintendedCluster(t *testing.T) {
	currentCluster := "cluster-a"
	machineSvc := &mockMachineSvc{
		machines: map[string]*sigilsv1.Machine{
			"m-re": {Id: "m-re", Name: "move-worker", ClusterId: "cluster-a", Role: "worker", ManagementAddress: "10.9.2.1"},
		},
	}
	cfgSvc := &mockConfigSvc{
		yamlFn: func(_ string) *sigilsv1.RenderMachineConfigResponse {
			return &sigilsv1.RenderMachineConfigResponse{
				Yaml:              []byte("cluster: " + currentCluster + "\n"),
				DesiredConfigHash: "sha384:hash-" + currentCluster,
				SchematicId:       "base-schem",
			}
		},
	}
	credSvc := &mockCredSvc{
		enforceGrants: true,
		allowedRoles: map[string][]string{
			"cluster-a": {"os:admin"},
		},
	}
	opsSvc := &mockOpsSvc{
		ops: map[string]*sigilsv1.Operation{
			"op-move-b": {
				Id:           "op-move-b",
				Kind:         "MOVE_MACHINE",
				ClusterId:    "cluster-b",
				ProgressJson: `{"move":{"source_cluster_id":"cluster-a","source_role":"worker","target_cluster_id":"cluster-b","target_role":"worker","management_address":"10.9.2.1"}}`,
			},
		},
		onMaintReady: func(_ string) {
			// Machine gets reassigned to cluster-c (same endpoint 10.9.2.1) before destination apply!
			currentCluster = "cluster-c"
			machineSvc.mu.Lock()
			machineSvc.machines["m-re"].ClusterId = "cluster-c"
			machineSvc.mu.Unlock()
		},
	}
	mux := http.NewServeMux()
	mux.Handle(sigilsv1connect.NewMachineServiceHandler(machineSvc))
	mux.Handle(sigilsv1connect.NewConfigServiceHandler(cfgSvc))
	mux.Handle(sigilsv1connect.NewCredentialServiceHandler(credSvc))
	mux.Handle(sigilsv1connect.NewOperationsServiceHandler(opsSvc))
	sigilsSrv := httptest.NewServer(mux)
	defer sigilsSrv.Close()

	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	runner := &recordingRunner{}
	acts := &Activities{SigilsEndpoint: sigilsSrv.URL, ServiceToken: "tok", HTTPClient: sigilsSrv.Client(), Runner: runner}
	env.RegisterWorkflow(SigilsOperationWorkflow)
	env.RegisterActivity(acts)
	env.ExecuteWorkflow(SigilsOperationWorkflow, OperationWorkflowInput{
		OperationID: "op-move-b",
		Kind:        "MOVE_MACHINE",
		ClusterID:   "cluster-b",
		MachineIDs:  []string{"m-re"},
	})
	if env.GetWorkflowError() == nil {
		t.Fatalf("expected MOVE_MACHINE targeting cluster-b to fail when machine was reassigned to cluster-c")
	}
	if len(runner.appliedConfigs) != 0 {
		t.Fatalf("cluster-c configuration MUST NOT be applied during cluster-b move (got %d apply calls)", len(runner.appliedConfigs))
	}
}

func TestTemporalDecommissionFailsClosedWithoutOperationMetadata(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name string
		ops  map[string]*sigilsv1.Operation
	}{
		{
			name: "missing operation record fails closed without resetting replacement address",
			ops:  map[string]*sigilsv1.Operation{},
		},
		{
			name: "operation without pinned management_address fails closed",
			ops: map[string]*sigilsv1.Operation{
				"op-decomm-1": {
					Id:           "op-decomm-1",
					Kind:         "DECOMMISSION_MACHINE",
					ClusterId:    "c-1",
					ProgressJson: `{"force":false}`,
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			machineSvc := &mockMachineSvc{
				machines: map[string]*sigilsv1.Machine{
					"m-dc": {Id: "m-dc", Name: "dc-w1", ClusterId: "c-1", Role: "worker", ManagementAddress: "10.9.9.2"},
				},
			}
			credSvc := &mockCredSvc{
				enforceGrants: true,
				allowedRoles:  map[string][]string{"c-1": {"os:admin"}},
			}
			opsSvc := &mockOpsSvc{ops: tc.ops}
			mux := http.NewServeMux()
			mux.Handle(sigilsv1connect.NewMachineServiceHandler(machineSvc))
			mux.Handle(sigilsv1connect.NewCredentialServiceHandler(credSvc))
			mux.Handle(sigilsv1connect.NewOperationsServiceHandler(opsSvc))
			sigilsSrv := httptest.NewServer(mux)
			defer sigilsSrv.Close()

			runner := &recordingRunner{}
			acts := &Activities{SigilsEndpoint: sigilsSrv.URL, ServiceToken: "tok", HTTPClient: sigilsSrv.Client(), Runner: runner}
			_, err := acts.ExecuteDecommissionNode(ctx, DecommissionInput{
				OperationID: "op-decomm-1",
				ClusterID:   "c-1",
				MachineID:   "m-dc",
			})
			if err == nil {
				t.Fatalf("expected ExecuteDecommissionNode to fail closed")
			}
			if runner.resetCalls.Load() != 0 {
				t.Fatalf("decommission reset replacement node (%d calls), want 0", runner.resetCalls.Load())
			}
		})
	}
}

func TestTemporalDestructiveStepsRefuseTerminalOperations(t *testing.T) {
	ctx := context.Background()
	newActs := func(t *testing.T, ops map[string]*sigilsv1.Operation) (*Activities, *recordingRunner, *mockOpsSvc) {
		t.Helper()
		machineSvc := &mockMachineSvc{
			machines: map[string]*sigilsv1.Machine{
				"m-1": {Id: "m-1", Name: "w1", ClusterId: "c-src", Role: "worker", ManagementAddress: "10.9.7.1"},
			},
		}
		credSvc := &mockCredSvc{
			enforceGrants: true,
			allowedRoles:  map[string][]string{"c-src": {"os:admin"}},
		}
		opsSvc := &mockOpsSvc{ops: ops}
		mux := http.NewServeMux()
		mux.Handle(sigilsv1connect.NewMachineServiceHandler(machineSvc))
		mux.Handle(sigilsv1connect.NewCredentialServiceHandler(credSvc))
		mux.Handle(sigilsv1connect.NewOperationsServiceHandler(opsSvc))
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)
		runner := &recordingRunner{}
		return &Activities{SigilsEndpoint: srv.URL, ServiceToken: "tok", HTTPClient: srv.Client(), Runner: runner}, runner, opsSvc
	}
	assertNoClaimOrReset := func(t *testing.T, runner *recordingRunner, opsSvc *mockOpsSvc) {
		t.Helper()
		if n := runner.resetCalls.Load(); n != 0 {
			t.Fatalf("destructive reset executed %d times for a terminal operation, want 0", n)
		}
		opsSvc.mu.Lock()
		defer opsSvc.mu.Unlock()
		for _, r := range opsSvc.reports {
			if r.GetStatus() == "RUNNING" {
				t.Fatalf("claim recorded for terminal operation: %+v", r)
			}
		}
	}

	for _, status := range []string{"FAILED", "CANCELLED"} {
		t.Run("move reset refused for "+status+" operation", func(t *testing.T) {
			acts, runner, opsSvc := newActs(t, map[string]*sigilsv1.Operation{
				"op-mv": {
					Id:           "op-mv",
					Kind:         "MOVE_MACHINE",
					ClusterId:    "c-dst",
					Status:       status,
					ProgressJson: `{"move":{"source_cluster_id":"c-src","source_role":"worker","target_cluster_id":"c-dst","target_role":"worker","management_address":"10.9.7.1"}}`,
				},
			})
			if _, err := acts.MoveResetSource(ctx, MoveResetInput{OperationID: "op-mv", MachineID: "m-1"}); err == nil {
				t.Fatalf("expected MoveResetSource to refuse a %s operation", status)
			}
			assertNoClaimOrReset(t, runner, opsSvc)
		})
		t.Run("decommission refused for "+status+" operation", func(t *testing.T) {
			acts, runner, opsSvc := newActs(t, map[string]*sigilsv1.Operation{
				"op-dc": {
					Id:           "op-dc",
					Kind:         "DECOMMISSION_MACHINE",
					ClusterId:    "c-src",
					Status:       status,
					ProgressJson: `{"force":false,"management_address":"10.9.7.1"}`,
				},
			})
			if _, err := acts.ExecuteDecommissionNode(ctx, DecommissionInput{OperationID: "op-dc", ClusterID: "c-src", MachineID: "m-1"}); err == nil {
				t.Fatalf("expected ExecuteDecommissionNode to refuse a %s operation", status)
			}
			assertNoClaimOrReset(t, runner, opsSvc)
		})
	}

	t.Run("decommission claims ownership before reset for an active operation", func(t *testing.T) {
		acts, runner, opsSvc := newActs(t, map[string]*sigilsv1.Operation{
			"op-dc": {
				Id:           "op-dc",
				Kind:         "DECOMMISSION_MACHINE",
				ClusterId:    "c-src",
				Status:       "RUNNING",
				ProgressJson: `{"force":false,"management_address":"10.9.7.1"}`,
			},
		})
		if _, err := acts.ExecuteDecommissionNode(ctx, DecommissionInput{OperationID: "op-dc", ClusterID: "c-src", MachineID: "m-1"}); err != nil {
			t.Fatalf("ExecuteDecommissionNode: %v", err)
		}
		if runner.resetCalls.Load() != 1 {
			t.Fatalf("reset calls = %d, want 1", runner.resetCalls.Load())
		}
		opsSvc.mu.Lock()
		defer opsSvc.mu.Unlock()
		if len(opsSvc.reports) == 0 || opsSvc.reports[0].GetStatus() != "RUNNING" || opsSvc.reports[0].GetMachineId() != "m-1" {
			t.Fatalf("expected a RUNNING ownership claim before reset, got %+v", opsSvc.reports)
		}
	})
}
