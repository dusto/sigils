package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/durationpb"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/gen/proto/sigils/v1/sigilsv1connect"
)

// ApplyConfigInput carries ONLY opaque IDs and apply intent (S-0008 R3).
type ApplyConfigInput struct {
	OperationID             string `json:"operation_id"`
	ClusterID               string `json:"cluster_id"`
	MachineID               string `json:"machine_id"`
	ApplyMode               string `json:"apply_mode"`
	TryTimeoutSeconds       int32  `json:"try_timeout_seconds"`
	InsecureMaintenanceMode bool   `json:"insecure_maintenance_mode"`
	DryRun                  bool   `json:"dry_run"`
}

// MoveResetInput carries ONLY opaque IDs for the source reset phase of MOVE_MACHINE.
type MoveResetInput struct {
	OperationID string `json:"operation_id"`
	MachineID   string `json:"machine_id"`
	DryRun      bool   `json:"dry_run"`
}

// MoveResetOutput carries non-secret handoff metadata to WaitMaintenanceReady, CommitMoveMembership, and ExecuteMoveApplyDestination.
type MoveResetOutput struct {
	ManagementAddress    string `json:"management_address"`
	TargetClusterID      string `json:"target_cluster_id"`
	TargetRole           string `json:"target_role"`
	NeedsMaintenanceWait bool   `json:"needs_maintenance_wait"`
}

// WaitMaintenanceInput carries the node address to probe for Talos Maintenance Mode.
type WaitMaintenanceInput struct {
	MachineID         string `json:"machine_id"`
	ManagementAddress string `json:"management_address"`
}

// CommitMoveInput carries ONLY IDs to commit destination membership after maintenance verification.
type CommitMoveInput struct {
	OperationID       string `json:"operation_id"`
	MachineID         string `json:"machine_id"`
	ManagementAddress string `json:"management_address"`
}

// MoveApplyInput carries ONLY IDs, pinned endpoint, expected destination, and apply options for destination apply during MOVE_MACHINE.
type MoveApplyInput struct {
	OperationID       string `json:"operation_id"`
	MachineID         string `json:"machine_id"`
	ManagementAddress string `json:"management_address"`
	ExpectedClusterID string `json:"expected_cluster_id"`
	ExpectedRole      string `json:"expected_role"`
	ApplyMode         string `json:"apply_mode"`
	TryTimeoutSeconds int32  `json:"try_timeout_seconds"`
	DryRun            bool   `json:"dry_run"`
}

// DecommissionInput carries ONLY IDs for DECOMMISSION_MACHINE.
type DecommissionInput struct {
	OperationID string `json:"operation_id"`
	ClusterID   string `json:"cluster_id"`
	MachineID   string `json:"machine_id"`
	DryRun      bool   `json:"dry_run"`
}

// ResolveUpgradePlanInput carries operation metadata to plan failure-domain rolling Talos upgrades.
type ResolveUpgradePlanInput struct {
	OperationID       string   `json:"operation_id"`
	ClusterID         string   `json:"cluster_id"`
	MachineIDs        []string `json:"machine_ids"`
	FailureDomainKind string   `json:"failure_domain_kind"`
	TargetVersion     string   `json:"target_version"`
}

// UpgradeNodePlan carries resolved non-secret metadata for upgrading a single node.
type UpgradeNodePlan struct {
	MachineID         string `json:"machine_id"`
	Name              string `json:"name"`
	Role              string `json:"role"`
	ManagementAddress string `json:"management_address"`
	InstallerImage    string `json:"installer_image"`
	SchematicID       string `json:"schematic_id"`
	FailureDomainID   string `json:"failure_domain_id,omitempty"`
	FailureDomain     string `json:"failure_domain"`
}

// UpgradeWorkerWave groups workers belonging to one failure domain.
type UpgradeWorkerWave struct {
	DomainID   string            `json:"domain_id,omitempty"`
	DomainName string            `json:"domain_name"`
	Nodes      []UpgradeNodePlan `json:"nodes"`
}

// UpgradePlan contains deterministic control-plane sequence + failure-domain worker waves (zero secrets).
type UpgradePlan struct {
	ControlPlanes     []UpgradeNodePlan   `json:"control_planes"`
	ControlPlaneAddrs []string            `json:"control_plane_addrs"`
	WorkerWaves       []UpgradeWorkerWave `json:"worker_waves"`
}

// PrecheckQuorumInput carries non-secret parameters for pre-upgrade etcd quorum checks.
type PrecheckQuorumInput struct {
	ClusterID         string   `json:"cluster_id"`
	MachineID         string   `json:"machine_id"`
	ManagementAddress string   `json:"management_address"`
	ControlPlaneAddrs []string `json:"control_plane_addrs"`
}

// InitiateUpgradeInput carries non-secret parameters for initiating Talos Upgrade on one node.
type InitiateUpgradeInput struct {
	ClusterID         string `json:"cluster_id"`
	MachineID         string `json:"machine_id"`
	ManagementAddress string `json:"management_address"`
	InstallerImage    string `json:"installer_image"`
	DryRun            bool   `json:"dry_run"`
}

// VerifyUpgradeInput carries non-secret parameters for verifying post-reboot Talos upgrade health.
type VerifyUpgradeInput struct {
	ClusterID           string   `json:"cluster_id"`
	MachineID           string   `json:"machine_id"`
	ManagementAddress   string   `json:"management_address"`
	TargetVersion       string   `json:"target_version"`
	SchematicID         string   `json:"schematic_id"`
	IsControlPlane      bool     `json:"is_control_plane"`
	ControlPlaneAddrs   []string `json:"control_plane_addrs"`
	RemainingCPUpgrades int      `json:"remaining_cp_upgrades"`
	DryRun              bool     `json:"dry_run"`
}

// K8sUpgradeInput carries cluster upgrade metadata for UpgradeKubernetes.
type K8sUpgradeInput struct {
	OperationID   string   `json:"operation_id"`
	ClusterID     string   `json:"cluster_id"`
	MachineIDs    []string `json:"machine_ids"`
	TargetVersion string   `json:"target_version"`
	DryRun        bool     `json:"dry_run"`
}

// ReportProgressInput carries opaque progress/terminal status to report to Sigils core.
type ReportProgressInput struct {
	OperationID          string `json:"operation_id"`
	MachineID            string `json:"machine_id,omitempty"`
	Status               string `json:"status"`
	Step                 string `json:"step"`
	Message              string `json:"message,omitempty"`
	AppliedConfigHash    string `json:"applied_config_hash,omitempty"`
	ObservedTalosVersion string `json:"observed_talos_version,omitempty"`
	ObservedK8sVersion   string `json:"observed_k8s_version,omitempty"`
	ObservedSchematicID  string `json:"observed_schematic_id,omitempty"`
	ErrorMessage         string `json:"error_message,omitempty"`
}

// NodeRunner abstracts live in-memory Talos node execution invoked inside Temporal activities.
type NodeRunner interface {
	ApplyConfiguration(ctx context.Context, addr string, cfgYAML, ephemeralTC []byte, mode string, tryTimeout time.Duration, insecureMaintenance, dryRun bool) error
	EtcdLeave(ctx context.Context, addr string, ephemeralTC []byte) error
	Reset(ctx context.Context, addr string, ephemeralTC []byte, graceful bool) error
	WaitMaintenanceReady(ctx context.Context, addr string, timeout time.Duration) error
	VerifyEtcdQuorumForDisruption(ctx context.Context, addr string, ephemeralTC []byte, controlPlaneAddrs []string) error
	Upgrade(ctx context.Context, addr string, ephemeralTC []byte, installerImage string) error
	VerifyNodeUpgrade(ctx context.Context, addr string, ephemeralTC []byte, targetVersion string, checkEtcdQuorum bool, controlPlaneAddrs []string, remainingCPUpgrades int) (observedVersion string, err error)
	UpgradeKubernetes(ctx context.Context, addr string, ephemeralTC []byte, targetVersion string, dryRun bool) error
}

// Activities implements Temporal activities that authenticate ONLY to the operator-configured
// trusted SigilsEndpoint (never a request-supplied callback URL), resolve trusted machine
// management addresses from Sigils, mint fresh 5-minute ephemeral certs in memory per attempt
// with least-privilege Talos roles required by each RPC (never written to disk or persisted
// in workflow history — S-0002 R4, S-0008 R3), execute via Runner, and report verified progress
// in dedicated durable steps so callback retries never repeat destructive node operations.
// All fields are immutable after worker registration so Activities is safe for concurrent use.
type Activities struct {
	SigilsEndpoint string
	ServiceToken   string
	HTTPClient     *http.Client
	Runner         NodeRunner
}

// requiredTalosRoles returns the minimum Talos RBAC roles required by the pinned Talos
// v1.14.9 server authorization table for each operational step.
func requiredTalosRoles(step string) []string {
	switch step {
	case "precheck_etcd_quorum", "verify_upgrade":
		// Version, ServiceList, EtcdMemberList, EtcdAlarmList, and EtcdStatus allow os:reader.
		return []string{"os:reader"}
	case "APPLY_CONFIG", "MOVE_MACHINE", "DECOMMISSION_MACHINE", "UPGRADE_TALOS", "UPGRADE_KUBERNETES":
		// ApplyConfiguration (configured), EtcdLeaveCluster, Reset, Upgrade, and Kubeconfig require os:admin.
		return []string{"os:admin"}
	default:
		return []string{"os:reader"}
	}
}

func (a *Activities) authHeader(req connect.AnyRequest) {
	if a.ServiceToken != "" {
		req.Header().Set("Authorization", "Bearer "+a.ServiceToken)
	}
}

func (a *Activities) trustedEndpoint() (string, error) {
	if a.SigilsEndpoint == "" {
		return "", errors.New("trusted SigilsEndpoint must be configured on Temporal worker")
	}
	return a.SigilsEndpoint, nil
}

func (a *Activities) httpClient() *http.Client {
	if a.HTTPClient != nil {
		return a.HTTPClient
	}
	return &http.Client{Timeout: 60 * time.Second}
}

func (a *Activities) mintEphemeral(ctx context.Context, credCli sigilsv1connect.CredentialServiceClient, clusterID, managementAddr, step string) ([]byte, error) {
	mintReq := connect.NewRequest(&sigilsv1.MintTalosConfigRequest{
		ClusterId: clusterID,
		Endpoints: []string{stripPort(managementAddr)},
		Roles:     requiredTalosRoles(step),
		Ttl:       durationpb.New(5 * time.Minute),
	})
	a.authHeader(mintReq)
	mintResp, err := credCli.MintTalosConfig(ctx, mintReq)
	if err != nil {
		return nil, fmt.Errorf("mint 5m ephemeral talosconfig (%s) for cluster %s (%s): %w", step, clusterID, managementAddr, err)
	}
	return mintResp.Msg.GetTalosconfigYaml(), nil
}

func (a *Activities) fetchMachine(ctx context.Context, machineCli sigilsv1connect.MachineServiceClient, machineID string) (*sigilsv1.Machine, string, error) {
	mReq := connect.NewRequest(&sigilsv1.GetMachineRequest{Id: machineID})
	a.authHeader(mReq)
	mResp, err := machineCli.GetMachine(ctx, mReq)
	if err != nil {
		return nil, "", fmt.Errorf("fetch machine %s: %w", machineID, err)
	}
	m := mResp.Msg.GetMachine()
	addr := strings.TrimSpace(m.GetManagementAddress())
	if addr == "" {
		return nil, "", fmt.Errorf("machine %s has no management_address", machineID)
	}
	return m, addr, nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// ReportOperationProgress is a dedicated, idempotent, retryable activity for reporting step
// progress and terminal outcomes to Sigils core without re-executing destructive node steps.
func (a *Activities) ReportOperationProgress(ctx context.Context, in ReportProgressInput) error {
	ep, err := a.trustedEndpoint()
	if err != nil {
		return err
	}
	opsCli := sigilsv1connect.NewOperationsServiceClient(a.httpClient(), ep)
	repReq := connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId:          in.OperationID,
		MachineId:            in.MachineID,
		Status:               in.Status,
		Step:                 in.Step,
		Message:              in.Message,
		AppliedConfigHash:    in.AppliedConfigHash,
		ObservedTalosVersion: in.ObservedTalosVersion,
		ObservedK8SVersion:   in.ObservedK8sVersion,
		ObservedSchematicId:  in.ObservedSchematicID,
		ErrorMessage:         in.ErrorMessage,
	})
	a.authHeader(repReq)
	if _, err := opsCli.ReportOperationProgress(ctx, repReq); err != nil {
		return fmt.Errorf("report operation progress (%s/%s): %w", in.OperationID, in.Status, err)
	}
	return nil
}

// claimDestructiveStep refuses to continue for a terminal operation and then reports a fresh
// per-machine RUNNING claim to Sigils core. Core rejects the claim unless the operation is
// still active and still durably owns the machine (same generation, cluster, pinned endpoint,
// and S-0005 R3 restrictions), so a destructive Reset never runs for a failed, cancelled, or
// superseded operation. Callers must re-read the machine after a successful claim.
func (a *Activities) claimDestructiveStep(ctx context.Context, op *sigilsv1.Operation, machineID, step string) error {
	if op == nil {
		return fmt.Errorf("cannot %s machine %s: operation metadata unavailable", step, machineID)
	}
	switch st := strings.ToUpper(strings.TrimSpace(op.GetStatus())); st {
	case "SUCCEEDED", "FAILED", "CANCELLED":
		return fmt.Errorf("refusing %s for machine %s: operation %s is already %s", step, machineID, op.GetId(), st)
	}
	if err := a.ReportOperationProgress(ctx, ReportProgressInput{
		OperationID: op.GetId(),
		MachineID:   machineID,
		Status:      "RUNNING",
		Step:        step,
		Message:     fmt.Sprintf("claiming machine %s for %s", machineID, step),
	}); err != nil {
		return fmt.Errorf("refusing %s for machine %s: ownership claim rejected: %w", step, machineID, err)
	}
	return nil
}

// ExecuteApplyConfig applies rendered machine config to one node (run with MaximumAttempts=1 on live runs).
func (a *Activities) ExecuteApplyConfig(ctx context.Context, in ApplyConfigInput) (*MachineStepResult, error) {
	if a.Runner == nil {
		return nil, errors.New("no NodeRunner configured on Temporal worker; refusing to report success without node execution")
	}
	ep, err := a.trustedEndpoint()
	if err != nil {
		return nil, err
	}
	hc := a.httpClient()
	machineCli := sigilsv1connect.NewMachineServiceClient(hc, ep)
	cfgCli := sigilsv1connect.NewConfigServiceClient(hc, ep)
	credCli := sigilsv1connect.NewCredentialServiceClient(hc, ep)

	// Claim the machine (pinning its current endpoint in Sigils core) before reading the
	// endpoint, so a completion for a replacement endpoint is rejected by core.
	if err := a.ReportOperationProgress(ctx, ReportProgressInput{
		OperationID: in.OperationID,
		MachineID:   in.MachineID,
		Status:      "RUNNING",
		Step:        "apply_config",
		Message:     "claiming machine for apply_config",
	}); err != nil {
		return nil, fmt.Errorf("refusing apply_config for machine %s: ownership claim rejected: %w", in.MachineID, err)
	}
	_, managementAddr, err := a.fetchMachine(ctx, machineCli, in.MachineID)
	if err != nil {
		return nil, err
	}
	renderReq := connect.NewRequest(&sigilsv1.RenderMachineConfigRequest{MachineId: in.MachineID})
	a.authHeader(renderReq)
	renderResp, err := cfgCli.RenderMachineConfig(ctx, renderReq)
	if err != nil {
		return nil, fmt.Errorf("fetch rendered config: %w", err)
	}
	var ephemeralTC []byte
	if !in.InsecureMaintenanceMode {
		ephemeralTC, err = a.mintEphemeral(ctx, credCli, in.ClusterID, managementAddr, "APPLY_CONFIG")
		if err != nil {
			return nil, err
		}
		defer zeroBytes(ephemeralTC)
	}
	tryTimeout := time.Duration(in.TryTimeoutSeconds) * time.Second
	if err := a.Runner.ApplyConfiguration(ctx, managementAddr, renderResp.Msg.GetYaml(), ephemeralTC, in.ApplyMode, tryTimeout, in.InsecureMaintenanceMode, in.DryRun); err != nil {
		return nil, err
	}
	res := &MachineStepResult{
		MachineID: in.MachineID,
		Status:    "SUCCEEDED",
	}
	if !in.DryRun {
		res.AppliedConfigHash = renderResp.Msg.GetDesiredConfigHash()
		res.ObservedSchematic = renderResp.Msg.GetSchematicId()
	}
	return res, nil
}

// MoveResetSource executes ONLY the destructive source EtcdLeave + Reset step (MaximumAttempts=1).
func (a *Activities) MoveResetSource(ctx context.Context, in MoveResetInput) (*MoveResetOutput, error) {
	if a.Runner == nil {
		return nil, errors.New("no NodeRunner configured on Temporal worker")
	}
	ep, err := a.trustedEndpoint()
	if err != nil {
		return nil, err
	}
	hc := a.httpClient()
	machineCli := sigilsv1connect.NewMachineServiceClient(hc, ep)
	credCli := sigilsv1connect.NewCredentialServiceClient(hc, ep)
	opsCli := sigilsv1connect.NewOperationsServiceClient(hc, ep)

	m, managementAddr, err := a.fetchMachine(ctx, machineCli, in.MachineID)
	if err != nil {
		return nil, err
	}

	opReq := connect.NewRequest(&sigilsv1.GetOperationRequest{Id: in.OperationID})
	a.authHeader(opReq)
	opResp, err := opsCli.GetOperation(ctx, opReq)
	if err != nil {
		return nil, fmt.Errorf("fetch move operation %s: %w", in.OperationID, err)
	}
	sourceClusterID := m.GetClusterId()
	sourceRole := m.GetRole()
	targetClusterID := strings.TrimSpace(opResp.Msg.GetOperation().GetClusterId())
	targetRole := ""
	pinnedAddr := ""
	forceMove := false
	membershipCommitted := false
	if raw := opResp.Msg.GetOperation().GetProgressJson(); raw != "" {
		var prog map[string]any
		if err := json.Unmarshal([]byte(raw), &prog); err == nil {
			if mv, ok := prog["move"].(map[string]any); ok {
				if v, ok := mv["source_cluster_id"].(string); ok {
					sourceClusterID = v
				}
				if v, ok := mv["source_role"].(string); ok && v != "" {
					sourceRole = v
				}
				if v, ok := mv["target_cluster_id"].(string); ok && strings.TrimSpace(v) != "" {
					targetClusterID = strings.TrimSpace(v)
				}
				if v, ok := mv["target_role"].(string); ok && v != "" {
					targetRole = strings.TrimSpace(v)
				}
				if v, ok := mv["management_address"].(string); ok {
					pinnedAddr = strings.TrimSpace(v)
				}
				forceMove, _ = mv["force"].(bool)
				membershipCommitted, _ = mv["membership_committed"].(bool)
			}
		}
	}
	// Claim BEFORE any destructive step and re-read the machine afterwards so every check
	// below runs against post-claim state.
	if !membershipCommitted {
		if err := a.claimDestructiveStep(ctx, opResp.Msg.GetOperation(), in.MachineID, "move_reset_source"); err != nil {
			return nil, err
		}
		m, managementAddr, err = a.fetchMachine(ctx, machineCli, in.MachineID)
		if err != nil {
			return nil, err
		}
	}
	if !forceMove && (m.GetClusterLocked() || (m.GetManagedBy() != "" && m.GetManagedBy() != "sigils")) {
		return nil, fmt.Errorf("refusing to move machine %s (locked=%v, managed_by=%q) without force=true (S-0005 R3)", in.MachineID, m.GetClusterLocked(), m.GetManagedBy())
	}
	if pinnedAddr != "" && strings.TrimSpace(managementAddr) != pinnedAddr {
		return nil, fmt.Errorf("machine %s management_address changed before move reset (%q -> %q)", in.MachineID, pinnedAddr, managementAddr)
	}

	effectiveTargetRole := targetRole
	if effectiveTargetRole == "" {
		effectiveTargetRole = sourceRole
	}
	// Defense in depth: external executor-worker principals are denied control-plane configs
	// (S-0008 R3). Refuse BEFORE resetting the node so it can never be stranded in Maintenance Mode.
	if effectiveTargetRole == "controlplane" {
		return nil, errors.New("refusing to reset node for MOVE_MACHINE to controlplane destination: external executor-worker cannot fetch control-plane configs (S-0008 R3)")
	}

	out := &MoveResetOutput{
		ManagementAddress: managementAddr,
		TargetClusterID:   targetClusterID,
		TargetRole:        targetRole,
	}
	if !in.DryRun && sourceClusterID != "" && !membershipCommitted {
		sourceTC, err := a.mintEphemeral(ctx, credCli, sourceClusterID, managementAddr, "MOVE_MACHINE")
		if err != nil {
			return nil, err
		}
		defer zeroBytes(sourceTC)
		if sourceRole == "controlplane" {
			if err := a.Runner.EtcdLeave(ctx, managementAddr, sourceTC); err != nil {
				return nil, fmt.Errorf("move etcd leave failed on %s: %w", managementAddr, err)
			}
		}
		if err := a.Runner.Reset(ctx, managementAddr, sourceTC, true); err != nil {
			return nil, fmt.Errorf("move source reset failed on %s: %w", managementAddr, err)
		}
		out.NeedsMaintenanceWait = true
	}
	return out, nil
}

// WaitMaintenanceReady is a retryable read-only probe confirming the node entered Maintenance Mode.
func (a *Activities) WaitMaintenanceReady(ctx context.Context, in WaitMaintenanceInput) error {
	if a.Runner == nil {
		return errors.New("no NodeRunner configured on Temporal worker")
	}
	if err := a.Runner.WaitMaintenanceReady(ctx, in.ManagementAddress, 5*time.Minute); err != nil {
		return fmt.Errorf("move maintenance verification failed on %s: %w", in.ManagementAddress, err)
	}
	return nil
}

// CommitMoveMembership is an idempotent retryable callback committing destination cluster membership.
func (a *Activities) CommitMoveMembership(ctx context.Context, in CommitMoveInput) error {
	return a.ReportOperationProgress(ctx, ReportProgressInput{
		OperationID: in.OperationID,
		MachineID:   in.MachineID,
		Status:      "RUNNING",
		Step:        "maintenance_ready",
		Message:     fmt.Sprintf("verified maintenance mode on %s; committing destination membership", in.ManagementAddress),
	})
}

// ExecuteMoveApplyDestination renders destination config and pushes it to the verified endpoint in Maintenance Mode (MaximumAttempts=1).
func (a *Activities) ExecuteMoveApplyDestination(ctx context.Context, in MoveApplyInput) (*MachineStepResult, error) {
	if a.Runner == nil {
		return nil, errors.New("no NodeRunner configured on Temporal worker")
	}
	ep, err := a.trustedEndpoint()
	if err != nil {
		return nil, err
	}
	hc := a.httpClient()
	machineCli := sigilsv1connect.NewMachineServiceClient(hc, ep)
	cfgCli := sigilsv1connect.NewConfigServiceClient(hc, ep)

	curMachine, curAddr, err := a.fetchMachine(ctx, machineCli, in.MachineID)
	if err != nil {
		return nil, err
	}
	targetAddr := strings.TrimSpace(in.ManagementAddress)
	if targetAddr != "" && strings.TrimSpace(curAddr) != targetAddr {
		return nil, fmt.Errorf("machine %s management_address changed during move (verified %q, current %q)", in.MachineID, targetAddr, curAddr)
	}
	if targetAddr == "" {
		targetAddr = strings.TrimSpace(curAddr)
	}
	expectedCluster := strings.TrimSpace(in.ExpectedClusterID)
	expectedRole := strings.TrimSpace(in.ExpectedRole)
	if expectedCluster != "" && strings.TrimSpace(curMachine.GetClusterId()) != expectedCluster {
		return nil, fmt.Errorf("machine %s cluster %q does not match planned move destination %q", in.MachineID, curMachine.GetClusterId(), expectedCluster)
	}
	if expectedRole != "" && strings.TrimSpace(curMachine.GetRole()) != expectedRole {
		return nil, fmt.Errorf("machine %s role %q does not match planned move destination role %q", in.MachineID, curMachine.GetRole(), expectedRole)
	}
	renderReq := connect.NewRequest(&sigilsv1.RenderMachineConfigRequest{MachineId: in.MachineID})
	a.authHeader(renderReq)
	renderResp, err := cfgCli.RenderMachineConfig(ctx, renderReq)
	if err != nil {
		return nil, fmt.Errorf("fetch destination config: %w", err)
	}
	// Re-verify membership and pinned endpoint right before pushing configuration over the wire.
	preApplyMachine, preApplyAddr, err := a.fetchMachine(ctx, machineCli, in.MachineID)
	if err != nil {
		return nil, fmt.Errorf("verify pre-apply move machine %s: %w", in.MachineID, err)
	}
	if strings.TrimSpace(preApplyAddr) != targetAddr {
		return nil, fmt.Errorf("machine %s management_address changed before move apply (verified %q, current %q)", in.MachineID, targetAddr, preApplyAddr)
	}
	if expectedCluster != "" && strings.TrimSpace(preApplyMachine.GetClusterId()) != expectedCluster {
		return nil, fmt.Errorf("machine %s cluster %q does not match planned move destination %q before apply", in.MachineID, preApplyMachine.GetClusterId(), expectedCluster)
	}
	if expectedRole != "" && strings.TrimSpace(preApplyMachine.GetRole()) != expectedRole {
		return nil, fmt.Errorf("machine %s role %q does not match planned move destination role %q before apply", in.MachineID, preApplyMachine.GetRole(), expectedRole)
	}
	tryTimeout := time.Duration(in.TryTimeoutSeconds) * time.Second
	if err := a.Runner.ApplyConfiguration(ctx, targetAddr, renderResp.Msg.GetYaml(), nil, in.ApplyMode, tryTimeout, true, in.DryRun); err != nil {
		return nil, err
	}
	if !in.DryRun {
		afterMachine, afterAddr, err := a.fetchMachine(ctx, machineCli, in.MachineID)
		if err != nil {
			return nil, fmt.Errorf("verify post-move machine %s: %w", in.MachineID, err)
		}
		if strings.TrimSpace(afterAddr) != targetAddr {
			return nil, fmt.Errorf("machine %s management_address changed during move apply (applied to %q, current %q)", in.MachineID, targetAddr, afterAddr)
		}
		wantCluster := expectedCluster
		if wantCluster == "" {
			wantCluster = strings.TrimSpace(curMachine.GetClusterId())
		}
		if wantCluster != "" && strings.TrimSpace(afterMachine.GetClusterId()) != wantCluster {
			return nil, fmt.Errorf("machine %s cluster changed during move apply (%q -> %q)", in.MachineID, wantCluster, afterMachine.GetClusterId())
		}
		if expectedRole != "" && strings.TrimSpace(afterMachine.GetRole()) != expectedRole {
			return nil, fmt.Errorf("machine %s role changed during move apply (%q -> %q)", in.MachineID, expectedRole, afterMachine.GetRole())
		}
	}
	res := &MachineStepResult{
		MachineID: in.MachineID,
		Status:    "SUCCEEDED",
	}
	if !in.DryRun {
		res.AppliedConfigHash = renderResp.Msg.GetDesiredConfigHash()
		res.ObservedSchematic = renderResp.Msg.GetSchematicId()
	}
	return res, nil
}

// ExecuteDecommissionNode executes EtcdLeave (if CP) + Reset once without callback-retry duplication (MaximumAttempts=1).
func (a *Activities) ExecuteDecommissionNode(ctx context.Context, in DecommissionInput) (*MachineStepResult, error) {
	if a.Runner == nil {
		return nil, errors.New("no NodeRunner configured on Temporal worker")
	}
	ep, err := a.trustedEndpoint()
	if err != nil {
		return nil, err
	}
	hc := a.httpClient()
	machineCli := sigilsv1connect.NewMachineServiceClient(hc, ep)
	credCli := sigilsv1connect.NewCredentialServiceClient(hc, ep)
	opsCli := sigilsv1connect.NewOperationsServiceClient(hc, ep)

	// Fail closed: operation metadata (including the pinned management_address and force flag
	// recorded at dispatch time) is required so decommission can never fall back to a replacement
	// node's current address.
	if strings.TrimSpace(in.OperationID) == "" {
		return nil, errors.New("cannot decommission: operation_id is required")
	}
	opReq := connect.NewRequest(&sigilsv1.GetOperationRequest{Id: in.OperationID})
	a.authHeader(opReq)
	opResp, oErr := opsCli.GetOperation(ctx, opReq)
	if oErr != nil {
		return nil, fmt.Errorf("cannot decommission: fetch operation %s metadata: %w", in.OperationID, oErr)
	}
	rawProg := strings.TrimSpace(opResp.Msg.GetOperation().GetProgressJson())
	if rawProg == "" {
		return nil, fmt.Errorf("cannot decommission: operation %s has no recorded metadata", in.OperationID)
	}
	var prog map[string]any
	if err := json.Unmarshal([]byte(rawProg), &prog); err != nil {
		return nil, fmt.Errorf("cannot decommission: decode operation %s metadata: %w", in.OperationID, err)
	}
	forceDecommission, _ := prog["force"].(bool)
	expectedAddr := ""
	if v, ok := prog["management_address"].(string); ok {
		expectedAddr = strings.TrimSpace(v)
	}
	if expectedAddr == "" {
		return nil, fmt.Errorf("cannot decommission: operation %s has no pinned management_address", in.OperationID)
	}
	if err := a.claimDestructiveStep(ctx, opResp.Msg.GetOperation(), in.MachineID, "decommission"); err != nil {
		return nil, err
	}

	m, managementAddr, err := a.fetchMachine(ctx, machineCli, in.MachineID)
	if err != nil {
		return nil, err
	}
	if in.ClusterID != "" && m.GetClusterId() != in.ClusterID {
		return nil, fmt.Errorf("machine %s cluster %q does not match decommission cluster %q", in.MachineID, m.GetClusterId(), in.ClusterID)
	}
	if !forceDecommission && (m.GetClusterLocked() || (m.GetManagedBy() != "" && m.GetManagedBy() != "sigils")) {
		return nil, fmt.Errorf("refusing to decommission machine %s (locked=%v, managed_by=%q) without force=true (S-0005 R3)", in.MachineID, m.GetClusterLocked(), m.GetManagedBy())
	}
	if strings.TrimSpace(managementAddr) != expectedAddr {
		return nil, fmt.Errorf("machine %s management_address changed before decommission (%q -> %q)", in.MachineID, expectedAddr, managementAddr)
	}
	ephemeralTC, err := a.mintEphemeral(ctx, credCli, in.ClusterID, expectedAddr, "DECOMMISSION_MACHINE")
	if err != nil {
		return nil, err
	}
	defer zeroBytes(ephemeralTC)

	if !in.DryRun {
		if m.GetRole() == "controlplane" {
			if err := a.Runner.EtcdLeave(ctx, expectedAddr, ephemeralTC); err != nil {
				return nil, err
			}
		}
		if err := a.Runner.Reset(ctx, expectedAddr, ephemeralTC, true); err != nil {
			return nil, err
		}
		after, afterAddr, err := a.fetchMachine(ctx, machineCli, in.MachineID)
		if err != nil {
			return nil, fmt.Errorf("verify post-decommission machine %s: %w", in.MachineID, err)
		}
		if strings.TrimSpace(afterAddr) != expectedAddr {
			return nil, fmt.Errorf("machine %s management_address changed during decommission (reset %q, current %q)", in.MachineID, expectedAddr, afterAddr)
		}
		if in.ClusterID != "" && after.GetClusterId() != in.ClusterID {
			return nil, fmt.Errorf("machine %s cluster changed during decommission (%q -> %q)", in.MachineID, in.ClusterID, after.GetClusterId())
		}
	}
	return &MachineStepResult{
		MachineID: in.MachineID,
		Status:    "SUCCEEDED",
	}, nil
}

// ResolveUpgradePlan reads secret-free upgrade_targets and failure-domain wave ordering from
// the Sigils Operation + Machine records (never calling RenderMachineConfig — S-0008 R3).
func (a *Activities) ResolveUpgradePlan(ctx context.Context, in ResolveUpgradePlanInput) (*UpgradePlan, error) {
	ep, err := a.trustedEndpoint()
	if err != nil {
		return nil, err
	}
	hc := a.httpClient()
	machineCli := sigilsv1connect.NewMachineServiceClient(hc, ep)
	opsCli := sigilsv1connect.NewOperationsServiceClient(hc, ep)

	opReq := connect.NewRequest(&sigilsv1.GetOperationRequest{Id: in.OperationID})
	a.authHeader(opReq)
	opResp, err := opsCli.GetOperation(ctx, opReq)
	if err != nil {
		return nil, fmt.Errorf("fetch upgrade operation %s: %w", in.OperationID, err)
	}
	progressJSON := opResp.Msg.GetOperation().GetProgressJson()

	var cps []UpgradeNodePlan
	var workers []UpgradeNodePlan
	for _, mID := range in.MachineIDs {
		m, addr, err := a.fetchMachine(ctx, machineCli, mID)
		if err != nil {
			return nil, err
		}
		installerImage, schematicID, targetDomainID, targetDomain, err := extractUpgradeTarget(progressJSON, mID)
		if err != nil {
			return nil, fmt.Errorf("resolve upgrade target for machine %s: %w", mID, err)
		}
		domain := targetDomain
		if domain == "" && strings.TrimSpace(in.FailureDomainKind) != "" {
			if v := strings.TrimSpace(m.GetEffectiveLabels()[strings.TrimSpace(in.FailureDomainKind)]); v != "" {
				domain = v
			}
		}
		if domain == "" {
			domain = "default"
		}
		domainID := targetDomainID
		if domainID == "" {
			domainID = domain
		}
		node := UpgradeNodePlan{
			MachineID:         mID,
			Name:              m.GetName(),
			Role:              m.GetRole(),
			ManagementAddress: addr,
			InstallerImage:    installerImage,
			SchematicID:       schematicID,
			FailureDomainID:   domainID,
			FailureDomain:     domain,
		}
		if node.Name == "" {
			node.Name = mID
		}
		if m.GetRole() == "controlplane" {
			cps = append(cps, node)
		} else {
			workers = append(workers, node)
		}
	}

	sort.Slice(cps, func(i, j int) bool { return cps[i].Name < cps[j].Name })
	cpAddrs := make([]string, 0, len(cps))
	for _, cp := range cps {
		cpAddrs = append(cpAddrs, cp.ManagementAddress)
	}

	// Group workers by failure domain identity (preferring core-computed upgrade_waves when present).
	workerByID := make(map[string]UpgradeNodePlan, len(workers))
	for _, w := range workers {
		workerByID[w.MachineID] = w
	}

	var waves []UpgradeWorkerWave
	if rawWaves := extractUpgradeWaves(progressJSON); len(rawWaves) > 0 {
		seen := make(map[string]struct{}, len(workers))
		for _, rw := range rawWaves {
			var waveNodes []UpgradeNodePlan
			for _, id := range rw.machineIDs {
				if w, ok := workerByID[id]; ok {
					waveNodes = append(waveNodes, w)
					seen[id] = struct{}{}
				}
			}
			if len(waveNodes) > 0 {
				waves = append(waves, UpgradeWorkerWave{DomainID: rw.domainID, DomainName: rw.domain, Nodes: waveNodes})
			}
		}
		// Include any workers not listed in upgrade_waves in a trailing default wave.
		var remaining []UpgradeNodePlan
		for _, w := range workers {
			if _, ok := seen[w.MachineID]; !ok {
				remaining = append(remaining, w)
			}
		}
		if len(remaining) > 0 {
			sort.Slice(remaining, func(i, j int) bool { return remaining[i].Name < remaining[j].Name })
			waves = append(waves, UpgradeWorkerWave{DomainID: "default", DomainName: "default", Nodes: remaining})
		}
	} else {
		grouped := make(map[string][]UpgradeNodePlan)
		labels := make(map[string]string)
		for _, w := range workers {
			key := w.FailureDomainID
			if key == "" {
				key = w.FailureDomain
			}
			grouped[key] = append(grouped[key], w)
			if _, ok := labels[key]; !ok {
				labels[key] = w.FailureDomain
			}
		}
		domainIDs := make([]string, 0, len(grouped))
		for id := range grouped {
			domainIDs = append(domainIDs, id)
		}
		sort.Slice(domainIDs, func(i, j int) bool {
			li, lj := labels[domainIDs[i]], labels[domainIDs[j]]
			if li != lj {
				return li < lj
			}
			return domainIDs[i] < domainIDs[j]
		})
		for _, id := range domainIDs {
			nodes := grouped[id]
			sort.Slice(nodes, func(i, j int) bool { return nodes[i].Name < nodes[j].Name })
			waves = append(waves, UpgradeWorkerWave{DomainID: id, DomainName: labels[id], Nodes: nodes})
		}
	}

	return &UpgradePlan{
		ControlPlanes:     cps,
		ControlPlaneAddrs: cpAddrs,
		WorkerWaves:       waves,
	}, nil
}

// PrecheckEtcdQuorum verifies etcd quorum disruption margin using read-only os:reader credentials.
func (a *Activities) PrecheckEtcdQuorum(ctx context.Context, in PrecheckQuorumInput) error {
	if a.Runner == nil {
		return errors.New("no NodeRunner configured on Temporal worker")
	}
	ep, err := a.trustedEndpoint()
	if err != nil {
		return err
	}
	credCli := sigilsv1connect.NewCredentialServiceClient(a.httpClient(), ep)
	precheckTC, err := a.mintEphemeral(ctx, credCli, in.ClusterID, in.ManagementAddress, "precheck_etcd_quorum")
	if err != nil {
		return err
	}
	defer zeroBytes(precheckTC)
	if err := a.Runner.VerifyEtcdQuorumForDisruption(ctx, in.ManagementAddress, precheckTC, in.ControlPlaneAddrs); err != nil {
		return fmt.Errorf("pre-upgrade etcd quorum check failed on %s: %w", in.ManagementAddress, err)
	}
	return nil
}

// InitiateNodeUpgrade sends the Talos Upgrade RPC once (MaximumAttempts=1 so verification or
// callback retries NEVER trigger a second upgrade on an already-upgrading/upgraded node).
func (a *Activities) InitiateNodeUpgrade(ctx context.Context, in InitiateUpgradeInput) error {
	if a.Runner == nil {
		return errors.New("no NodeRunner configured on Temporal worker")
	}
	if in.DryRun {
		return nil
	}
	ep, err := a.trustedEndpoint()
	if err != nil {
		return err
	}
	credCli := sigilsv1connect.NewCredentialServiceClient(a.httpClient(), ep)
	upgradeTC, err := a.mintEphemeral(ctx, credCli, in.ClusterID, in.ManagementAddress, "UPGRADE_TALOS")
	if err != nil {
		return err
	}
	defer zeroBytes(upgradeTC)
	return a.Runner.Upgrade(ctx, in.ManagementAddress, upgradeTC, in.InstallerImage)
}

// VerifyNodeUpgrade is a retryable read-only verification step minting a fresh 5m os:reader cert per attempt.
func (a *Activities) VerifyNodeUpgrade(ctx context.Context, in VerifyUpgradeInput) (*MachineStepResult, error) {
	if a.Runner == nil {
		return nil, errors.New("no NodeRunner configured on Temporal worker")
	}
	if in.DryRun {
		return &MachineStepResult{MachineID: in.MachineID, Status: "SUCCEEDED"}, nil
	}
	ep, err := a.trustedEndpoint()
	if err != nil {
		return nil, err
	}
	credCli := sigilsv1connect.NewCredentialServiceClient(a.httpClient(), ep)
	verifyTC, err := a.mintEphemeral(ctx, credCli, in.ClusterID, in.ManagementAddress, "verify_upgrade")
	if err != nil {
		return nil, err
	}
	defer zeroBytes(verifyTC)

	obsVer, err := a.Runner.VerifyNodeUpgrade(ctx, in.ManagementAddress, verifyTC, in.TargetVersion, in.IsControlPlane, in.ControlPlaneAddrs, in.RemainingCPUpgrades)
	if err != nil {
		return nil, err
	}
	if normalizeVersion(obsVer) != normalizeVersion(in.TargetVersion) {
		return nil, fmt.Errorf("node %s reported version %q instead of target %q", in.ManagementAddress, obsVer, in.TargetVersion)
	}
	return &MachineStepResult{
		MachineID:         in.MachineID,
		Status:            "SUCCEEDED",
		ObservedVersion:   obsVer,
		ObservedSchematic: in.SchematicID,
	}, nil
}

// ExecuteK8sUpgradeStep runs the Kubernetes upgrade once (MaximumAttempts=1 on live runs);
// progress reporting is performed in a separate retryable ReportOperationProgress activity.
func (a *Activities) ExecuteK8sUpgradeStep(ctx context.Context, in K8sUpgradeInput) (*MachineStepResult, error) {
	if a.Runner == nil {
		return nil, errors.New("no NodeRunner configured on Temporal worker; refusing to report synthetic k8s upgrade success")
	}
	ep, err := a.trustedEndpoint()
	if err != nil {
		return nil, err
	}
	hc := a.httpClient()
	machineCli := sigilsv1connect.NewMachineServiceClient(hc, ep)
	credCli := sigilsv1connect.NewCredentialServiceClient(hc, ep)

	var cpAddr string
	for _, mID := range in.MachineIDs {
		mReq := connect.NewRequest(&sigilsv1.GetMachineRequest{Id: mID})
		a.authHeader(mReq)
		mResp, err := machineCli.GetMachine(ctx, mReq)
		if err != nil {
			continue
		}
		m := mResp.Msg.GetMachine()
		if m.GetRole() == "controlplane" && strings.TrimSpace(m.GetManagementAddress()) != "" {
			cpAddr = strings.TrimSpace(m.GetManagementAddress())
			break
		}
	}
	if cpAddr == "" {
		return nil, fmt.Errorf("no control-plane machine with management_address found for cluster %s upgrade-k8s", in.ClusterID)
	}

	ephemeralTC, err := a.mintEphemeral(ctx, credCli, in.ClusterID, cpAddr, "UPGRADE_KUBERNETES")
	if err != nil {
		return nil, err
	}
	defer zeroBytes(ephemeralTC)

	if err := a.Runner.UpgradeKubernetes(ctx, cpAddr, ephemeralTC, in.TargetVersion, in.DryRun); err != nil {
		return nil, err
	}

	obsVer := in.TargetVersion
	if in.DryRun {
		obsVer = ""
	}
	return &MachineStepResult{Status: "SUCCEEDED", ObservedVersion: obsVer}, nil
}

type rawWave struct {
	domainID   string
	domain     string
	machineIDs []string
}

func extractUpgradeWaves(progressJSON string) []rawWave {
	if strings.TrimSpace(progressJSON) == "" {
		return nil
	}
	var prog map[string]any
	if err := json.Unmarshal([]byte(progressJSON), &prog); err != nil {
		return nil
	}
	rawList, ok := prog["upgrade_waves"].([]any)
	if !ok || len(rawList) == 0 {
		return nil
	}
	out := make([]rawWave, 0, len(rawList))
	for _, item := range rawList {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		dom, _ := m["domain"].(string)
		if dom == "" {
			dom = "default"
		}
		domID, _ := m["domain_id"].(string)
		if domID == "" {
			domID = dom
		}
		var ids []string
		if rawIDs, ok := m["machine_ids"].([]any); ok {
			for _, id := range rawIDs {
				if s, ok := id.(string); ok && s != "" {
					ids = append(ids, s)
				}
			}
		}
		if len(ids) > 0 {
			out = append(out, rawWave{domainID: domID, domain: dom, machineIDs: ids})
		}
	}
	return out
}

func extractUpgradeTarget(progressJSON, machineID string) (installerImage, schematicID, failureDomainID, failureDomain string, err error) {
	if strings.TrimSpace(progressJSON) == "" {
		return "", "", "", "", errors.New("operation progress missing upgrade_targets metadata")
	}
	var prog map[string]any
	if err := json.Unmarshal([]byte(progressJSON), &prog); err != nil {
		return "", "", "", "", fmt.Errorf("parse operation progress_json: %w", err)
	}
	targets, _ := prog["upgrade_targets"].(map[string]any)
	entry, _ := targets[machineID].(map[string]any)
	if entry == nil {
		return "", "", "", "", fmt.Errorf("no upgrade_targets entry for machine %s", machineID)
	}
	installerImage, _ = entry["installer_image"].(string)
	schematicID, _ = entry["schematic_id"].(string)
	failureDomainID, _ = entry["failure_domain_id"].(string)
	failureDomain, _ = entry["failure_domain"].(string)
	if strings.TrimSpace(installerImage) == "" {
		return "", "", "", "", fmt.Errorf("empty installer_image for machine %s", machineID)
	}
	return strings.TrimSpace(installerImage), strings.TrimSpace(schematicID), strings.TrimSpace(failureDomainID), strings.TrimSpace(failureDomain), nil
}
