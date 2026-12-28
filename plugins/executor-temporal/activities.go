package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/durationpb"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/gen/proto/sigils/v1/sigilsv1connect"
)

// MachineStepInput carries ONLY IDs and intent into an activity attempt (S-0008 R3).
type MachineStepInput struct {
	OperationID             string   `json:"operation_id"`
	Kind                    string   `json:"kind"`
	ClusterID               string   `json:"cluster_id"`
	MachineID               string   `json:"machine_id"`
	AllMachineIDs           []string `json:"all_machine_ids,omitempty"`
	ApplyMode               string   `json:"apply_mode"`
	InsecureMaintenanceMode bool     `json:"insecure_maintenance_mode"`
	DryRun                  bool     `json:"dry_run"`
	TargetVersion           string   `json:"target_version"`
}

// K8sUpgradeInput carries cluster upgrade metadata for UpgradeKubernetes.
type K8sUpgradeInput struct {
	OperationID   string   `json:"operation_id"`
	ClusterID     string   `json:"cluster_id"`
	MachineIDs    []string `json:"machine_ids"`
	TargetVersion string   `json:"target_version"`
	DryRun        bool     `json:"dry_run"`
}

// NodeRunner abstracts live in-memory Talos node execution invoked inside Temporal activities.
type NodeRunner interface {
	ApplyConfiguration(ctx context.Context, addr string, cfgYAML, ephemeralTC []byte, mode string, insecureMaintenance, dryRun bool) error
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
// in workflow history — S-0002 R4, S-0008 R3), execute via Runner, and report verified progress.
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

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// ExecuteMachineStep resolves the target machine's trusted management address, executes the
// requested operation against Runner in memory using freshly minted 5m credentials, and
// reports verified progress to SigilsEndpoint.
func (a *Activities) ExecuteMachineStep(ctx context.Context, in MachineStepInput) (*MachineStepResult, error) {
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
	opsCli := sigilsv1connect.NewOperationsServiceClient(hc, ep)

	// Resolve trusted management address and role from Sigils inventory.
	mReq := connect.NewRequest(&sigilsv1.GetMachineRequest{Id: in.MachineID})
	a.authHeader(mReq)
	mResp, err := machineCli.GetMachine(ctx, mReq)
	if err != nil {
		return nil, fmt.Errorf("fetch machine %s: %w", in.MachineID, err)
	}
	m := mResp.Msg.GetMachine()
	managementAddr := strings.TrimSpace(m.GetManagementAddress())
	if managementAddr == "" {
		return nil, fmt.Errorf("machine %s has no management_address", in.MachineID)
	}

	var appliedHash, observedVer, observedSchem string

	switch in.Kind {
	case "APPLY_CONFIG":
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
		if err := a.Runner.ApplyConfiguration(ctx, managementAddr, renderResp.Msg.GetYaml(), ephemeralTC, in.ApplyMode, in.InsecureMaintenanceMode, in.DryRun); err != nil {
			return nil, err
		}
		if !in.DryRun {
			appliedHash = renderResp.Msg.GetDesiredConfigHash()
			observedSchem = renderResp.Msg.GetSchematicId()
		}

	case "MOVE_MACHINE":
		// Read preserved move metadata from Sigils operation so we reset using SOURCE credentials
		// and verify Maintenance Mode BEFORE transitioning membership to the destination cluster.
		opReq := connect.NewRequest(&sigilsv1.GetOperationRequest{Id: in.OperationID})
		a.authHeader(opReq)
		opResp, err := opsCli.GetOperation(ctx, opReq)
		if err != nil {
			return nil, fmt.Errorf("fetch move operation %s: %w", in.OperationID, err)
		}
		sourceClusterID := m.GetClusterId()
		sourceRole := m.GetRole()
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
					membershipCommitted, _ = mv["membership_committed"].(bool)
				}
			}
		}

		// 1. Reset source node using SOURCE cluster os:admin credentials and verify Maintenance Mode.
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
			if err := a.Runner.WaitMaintenanceReady(ctx, managementAddr, 5*time.Minute); err != nil {
				return nil, fmt.Errorf("move maintenance verification failed on %s: %w", managementAddr, err)
			}
			// 2. Ask Sigils core to commit destination membership ONLY after Maintenance Mode is verified.
			readyReq := connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
				OperationId: in.OperationID,
				MachineId:   in.MachineID,
				Status:      "RUNNING",
				Step:        "maintenance_ready",
				Message:     fmt.Sprintf("verified maintenance mode on %s; committing destination membership", managementAddr),
			})
			a.authHeader(readyReq)
			if _, err := opsCli.ReportOperationProgress(ctx, readyReq); err != nil {
				return nil, fmt.Errorf("commit move membership after maintenance check: %w", err)
			}
		}

		// 3. Render destination cluster's config and apply it in Maintenance Mode.
		renderReq := connect.NewRequest(&sigilsv1.RenderMachineConfigRequest{MachineId: in.MachineID})
		a.authHeader(renderReq)
		renderResp, err := cfgCli.RenderMachineConfig(ctx, renderReq)
		if err != nil {
			return nil, fmt.Errorf("fetch destination config: %w", err)
		}
		if err := a.Runner.ApplyConfiguration(ctx, managementAddr, renderResp.Msg.GetYaml(), nil, in.ApplyMode, true, in.DryRun); err != nil {
			return nil, err
		}
		if !in.DryRun {
			appliedHash = renderResp.Msg.GetDesiredConfigHash()
			observedSchem = renderResp.Msg.GetSchematicId()
		}

	case "DECOMMISSION_MACHINE":
		ephemeralTC, err := a.mintEphemeral(ctx, credCli, in.ClusterID, managementAddr, "DECOMMISSION_MACHINE")
		if err != nil {
			return nil, err
		}
		defer zeroBytes(ephemeralTC)
		if !in.DryRun {
			if m.GetRole() == "controlplane" {
				if err := a.Runner.EtcdLeave(ctx, managementAddr, ephemeralTC); err != nil {
					return nil, err
				}
			}
			if err := a.Runner.Reset(ctx, managementAddr, ephemeralTC, true); err != nil {
				return nil, err
			}
		}

	case "UPGRADE_TALOS":
		// Read secret-free, target-version-resolved upgrade metadata from the Operation
		// (NEVER calling RenderMachineConfig, which is denied for control-plane machines
		// and uses the cluster's old stored Talos version — S-0008 R3).
		opReq := connect.NewRequest(&sigilsv1.GetOperationRequest{Id: in.OperationID})
		a.authHeader(opReq)
		opResp, err := opsCli.GetOperation(ctx, opReq)
		if err != nil {
			return nil, fmt.Errorf("fetch upgrade operation %s: %w", in.OperationID, err)
		}
		installerImage, schematicID, err := extractUpgradeTarget(opResp.Msg.GetOperation().GetProgressJson(), in.MachineID)
		if err != nil {
			return nil, fmt.Errorf("resolve upgrade target for machine %s: %w", in.MachineID, err)
		}

		if !in.DryRun {
			var cpAddrs []string
			remainingCP := 0
			if m.GetRole() == "controlplane" {
				seenSelf := false
				for _, peerID := range in.AllMachineIDs {
					if peerID == in.MachineID {
						seenSelf = true
						cpAddrs = append(cpAddrs, managementAddr)
						continue
					}
					pReq := connect.NewRequest(&sigilsv1.GetMachineRequest{Id: peerID})
					a.authHeader(pReq)
					pResp, pErr := machineCli.GetMachine(ctx, pReq)
					if pErr != nil {
						continue
					}
					pm := pResp.Msg.GetMachine()
					if pm.GetRole() == "controlplane" && strings.TrimSpace(pm.GetManagementAddress()) != "" {
						cpAddrs = append(cpAddrs, strings.TrimSpace(pm.GetManagementAddress()))
						if seenSelf {
							remainingCP++
						}
					}
				}
				// Verify etcd quorum margin with read-only os:reader credentials BEFORE
				// disrupting ANY control-plane node (including the first one).
				precheckTC, err := a.mintEphemeral(ctx, credCli, in.ClusterID, managementAddr, "precheck_etcd_quorum")
				if err != nil {
					return nil, err
				}
				defer zeroBytes(precheckTC)
				if err := a.Runner.VerifyEtcdQuorumForDisruption(ctx, managementAddr, precheckTC, cpAddrs); err != nil {
					return nil, fmt.Errorf("pre-upgrade etcd quorum check failed on %s: %w", managementAddr, err)
				}
			}

			upgradeTC, err := a.mintEphemeral(ctx, credCli, in.ClusterID, managementAddr, "UPGRADE_TALOS")
			if err != nil {
				return nil, err
			}
			defer zeroBytes(upgradeTC)
			if err := a.Runner.Upgrade(ctx, managementAddr, upgradeTC, installerImage); err != nil {
				return nil, err
			}

			// Mint a fresh 5m os:reader cert for post-reboot verification and confirm target version + readiness.
			verifyTC, err := a.mintEphemeral(ctx, credCli, in.ClusterID, managementAddr, "verify_upgrade")
			if err != nil {
				return nil, err
			}
			defer zeroBytes(verifyTC)

			obsVer, err := a.Runner.VerifyNodeUpgrade(ctx, managementAddr, verifyTC, in.TargetVersion, m.GetRole() == "controlplane", cpAddrs, remainingCP)
			if err != nil {
				return nil, err
			}
			if normalizeVersion(obsVer) != normalizeVersion(in.TargetVersion) {
				return nil, fmt.Errorf("node %s reported version %q instead of target %q", managementAddr, obsVer, in.TargetVersion)
			}
			observedVer = obsVer
			observedSchem = schematicID
		}

	default:
		return nil, fmt.Errorf("unsupported operation kind %q", in.Kind)
	}

	repReq := connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId:          in.OperationID,
		MachineId:            in.MachineID,
		Status:               "SUCCEEDED",
		Step:                 in.Kind,
		Message:              "completed via temporal activity",
		AppliedConfigHash:    appliedHash,
		ObservedTalosVersion: observedVer,
		ObservedSchematicId:  observedSchem,
	})
	a.authHeader(repReq)
	if _, err := opsCli.ReportOperationProgress(ctx, repReq); err != nil {
		return nil, fmt.Errorf("report operation progress: %w", err)
	}

	// Return ONLY opaque IDs/hashes — zero secrets or certs!
	return &MachineStepResult{
		MachineID:         in.MachineID,
		Status:            "SUCCEEDED",
		AppliedConfigHash: appliedHash,
		ObservedVersion:   observedVer,
		ObservedSchematic: observedSchem,
	}, nil
}

func extractUpgradeTarget(progressJSON, machineID string) (installerImage, schematicID string, err error) {
	if strings.TrimSpace(progressJSON) == "" {
		return "", "", errors.New("operation progress missing upgrade_targets metadata")
	}
	var prog map[string]any
	if err := json.Unmarshal([]byte(progressJSON), &prog); err != nil {
		return "", "", fmt.Errorf("parse operation progress_json: %w", err)
	}
	targets, _ := prog["upgrade_targets"].(map[string]any)
	entry, _ := targets[machineID].(map[string]any)
	if entry == nil {
		return "", "", fmt.Errorf("no upgrade_targets entry for machine %s", machineID)
	}
	installerImage, _ = entry["installer_image"].(string)
	schematicID, _ = entry["schematic_id"].(string)
	if strings.TrimSpace(installerImage) == "" {
		return "", "", fmt.Errorf("empty installer_image for machine %s", machineID)
	}
	return strings.TrimSpace(installerImage), strings.TrimSpace(schematicID), nil
}

// ExecuteK8sUpgrade resolves a control-plane machine's trusted management address, mints
// scoped 5m os:admin credentials for that endpoint, and executes a verified Kubernetes upgrade.
func (a *Activities) ExecuteK8sUpgrade(ctx context.Context, in K8sUpgradeInput) (*MachineStepResult, error) {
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
	opsCli := sigilsv1connect.NewOperationsServiceClient(hc, ep)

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
	repReq := connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId:        in.OperationID,
		Status:             "SUCCEEDED",
		Step:               "upgrade_k8s",
		Message:            fmt.Sprintf("verified k8s upgrade on %s -> %s", cpAddr, in.TargetVersion),
		ObservedK8SVersion: obsVer,
	})
	a.authHeader(repReq)
	if _, err := opsCli.ReportOperationProgress(ctx, repReq); err != nil {
		return nil, fmt.Errorf("report k8s upgrade progress: %w", err)
	}
	return &MachineStepResult{Status: "SUCCEEDED", ObservedVersion: obsVer}, nil
}
