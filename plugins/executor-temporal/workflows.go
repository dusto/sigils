package main

import (
	"fmt"
	"time"

	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"
)

// TaskQueue is the default Temporal task queue for Sigils operations.
const TaskQueue = "sigils-operations"

// OperationWorkflowInput carries ONLY opaque IDs and operational intent — NEVER secrets.Bundle,
// CA private keys, or untrusted callback URLs (S-0008 R3).
type OperationWorkflowInput struct {
	OperationID             string   `json:"operation_id"`
	Kind                    string   `json:"kind"`
	ClusterID               string   `json:"cluster_id"`
	MachineIDs              []string `json:"machine_ids"`
	DesiredConfigHash       string   `json:"desired_config_hash"`
	ApplyMode               string   `json:"apply_mode"`
	TryTimeoutSeconds       int32    `json:"try_timeout_seconds"`
	InsecureMaintenanceMode bool     `json:"insecure_maintenance_mode"`
	DryRun                  bool     `json:"dry_run"`
	FailureDomainKind       string   `json:"failure_domain_kind"`
	MaxConcurrencyPerDomain int32    `json:"max_concurrency_per_domain"`
	TargetVersion           string   `json:"target_version"`
}

// MachineStepResult contains ONLY opaque status and hashes — NEVER private keys or certificates (S-0008 R3).
type MachineStepResult struct {
	MachineID         string `json:"machine_id"`
	Status            string `json:"status"`
	AppliedConfigHash string `json:"applied_config_hash"`
	ObservedVersion   string `json:"observed_version"`
	ObservedSchematic string `json:"observed_schematic"`
}

// OperationWorkflowOutput summarizes workflow completion with zero secret material in Temporal event history.
type OperationWorkflowOutput struct {
	OperationID string              `json:"operation_id"`
	Status      string              `json:"status"`
	Steps       []MachineStepResult `json:"steps"`
}

// SigilsOperationWorkflow orchestrates ApplyMachineConfig, MoveMachine, DecommissionMachine,
// UpgradeTalos (control plane 1-by-1 + failure-domain worker waves), and UpgradeKubernetes.
// Execution, verification, and progress reporting are separated into distinct durable activities:
// destructive/mutating node steps use MaximumAttempts=1 so transient callback or verification
// failures never repeat destructive operations, and workflow errors always report terminal
// FAILED/CANCELLED status back to Sigils core.
func SigilsOperationWorkflow(ctx workflow.Context, input OperationWorkflowInput) (*OperationWorkflowOutput, error) {
	retryableOpts := workflow.ActivityOptions{
		StartToCloseTimeout: 10 * time.Minute,
		RetryPolicy: &temporal.RetryPolicy{
			InitialInterval:    2 * time.Second,
			BackoffCoefficient: 2.0,
			MaximumInterval:    30 * time.Second,
			MaximumAttempts:    5,
		},
	}
	nonRetryableOpts := workflow.ActivityOptions{
		StartToCloseTimeout: 10 * time.Minute,
		RetryPolicy: &temporal.RetryPolicy{
			MaximumAttempts: 1,
		},
	}
	retryCtx := workflow.WithActivityOptions(ctx, retryableOpts)
	execCtx := workflow.WithActivityOptions(ctx, nonRetryableOpts)

	var acts *Activities
	out := &OperationWorkflowOutput{
		OperationID: input.OperationID,
		Status:      "SUCCEEDED",
	}

	failWorkflow := func(machineID, step string, err error) (*OperationWorkflowOutput, error) {
		termStatus := "FAILED"
		if temporal.IsCanceledError(err) {
			termStatus = "CANCELLED"
		}
		out.Status = termStatus
		// Use a disconnected context so failure/cancellation reporting still reaches Sigils even on workflow cancel.
		discCtx, cancel := workflow.NewDisconnectedContext(ctx)
		defer cancel()
		repCtx := workflow.WithActivityOptions(discCtx, workflow.ActivityOptions{
			StartToCloseTimeout: 2 * time.Minute,
			RetryPolicy: &temporal.RetryPolicy{
				InitialInterval:    1 * time.Second,
				BackoffCoefficient: 2.0,
				MaximumInterval:    15 * time.Second,
				MaximumAttempts:    5,
			},
		})
		_ = workflow.ExecuteActivity(repCtx, acts.ReportOperationProgress, ReportProgressInput{
			OperationID:  input.OperationID,
			MachineID:    machineID,
			Status:       termStatus,
			Step:         step,
			Message:      fmt.Sprintf("temporal workflow %s at step %s", termStatus, step),
			ErrorMessage: err.Error(),
		}).Get(repCtx, nil)
		return out, err
	}

	switch input.Kind {
	case "APPLY_CONFIG":
		applyCtx := execCtx
		if input.DryRun {
			applyCtx = retryCtx
		}
		for _, mID := range input.MachineIDs {
			var stepRes MachineStepResult
			if err := workflow.ExecuteActivity(applyCtx, acts.ExecuteApplyConfig, ApplyConfigInput{
				OperationID:             input.OperationID,
				ClusterID:               input.ClusterID,
				MachineID:               mID,
				ApplyMode:               input.ApplyMode,
				TryTimeoutSeconds:       input.TryTimeoutSeconds,
				InsecureMaintenanceMode: input.InsecureMaintenanceMode,
				DryRun:                  input.DryRun,
			}).Get(ctx, &stepRes); err != nil {
				return failWorkflow(mID, "apply_config", fmt.Errorf("machine %s apply_config failed: %w", mID, err))
			}
			if err := workflow.ExecuteActivity(retryCtx, acts.ReportOperationProgress, ReportProgressInput{
				OperationID:         input.OperationID,
				MachineID:           mID,
				Status:              "SUCCEEDED",
				Step:                "APPLY_CONFIG",
				Message:             "completed via temporal activity",
				AppliedConfigHash:   stepRes.AppliedConfigHash,
				ObservedSchematicID: stepRes.ObservedSchematic,
			}).Get(ctx, nil); err != nil {
				return failWorkflow(mID, "report_progress", fmt.Errorf("machine %s report progress failed: %w", mID, err))
			}
			out.Steps = append(out.Steps, stepRes)
		}

	case "MOVE_MACHINE":
		applyCtx := execCtx
		if input.DryRun {
			applyCtx = retryCtx
		}
		for _, mID := range input.MachineIDs {
			// Step 1 (non-retryable): EtcdLeave + Reset source node once.
			var resetOut MoveResetOutput
			if err := workflow.ExecuteActivity(execCtx, acts.MoveResetSource, MoveResetInput{
				OperationID: input.OperationID,
				MachineID:   mID,
				DryRun:      input.DryRun,
			}).Get(ctx, &resetOut); err != nil {
				return failWorkflow(mID, "move_reset_source", fmt.Errorf("machine %s move reset failed: %w", mID, err))
			}
			if resetOut.NeedsMaintenanceWait {
				// Step 2 (retryable): verify node entered Talos Maintenance Mode.
				if err := workflow.ExecuteActivity(retryCtx, acts.WaitMaintenanceReady, WaitMaintenanceInput{
					MachineID:         mID,
					ManagementAddress: resetOut.ManagementAddress,
				}).Get(ctx, nil); err != nil {
					return failWorkflow(mID, "wait_maintenance", fmt.Errorf("machine %s wait maintenance failed: %w", mID, err))
				}
				// Step 3 (idempotent retryable): commit destination cluster membership in Sigils core.
				if err := workflow.ExecuteActivity(retryCtx, acts.CommitMoveMembership, CommitMoveInput{
					OperationID:       input.OperationID,
					MachineID:         mID,
					ManagementAddress: resetOut.ManagementAddress,
				}).Get(ctx, nil); err != nil {
					return failWorkflow(mID, "commit_move_membership", fmt.Errorf("machine %s commit move membership failed: %w", mID, err))
				}
			}
			// Step 4 (non-retryable on live apply): push destination cluster config to the SAME verified endpoint in Maintenance Mode.
			expectedDestCluster := resetOut.TargetClusterID
			if expectedDestCluster == "" {
				expectedDestCluster = input.ClusterID
			}
			var stepRes MachineStepResult
			if err := workflow.ExecuteActivity(applyCtx, acts.ExecuteMoveApplyDestination, MoveApplyInput{
				OperationID:       input.OperationID,
				MachineID:         mID,
				ManagementAddress: resetOut.ManagementAddress,
				ExpectedClusterID: expectedDestCluster,
				ExpectedRole:      resetOut.TargetRole,
				ApplyMode:         input.ApplyMode,
				TryTimeoutSeconds: input.TryTimeoutSeconds,
				DryRun:            input.DryRun,
			}).Get(ctx, &stepRes); err != nil {
				return failWorkflow(mID, "move_apply_destination", fmt.Errorf("machine %s move destination apply failed: %w", mID, err))
			}
			// Step 5 (idempotent retryable): report completion to Sigils core.
			if err := workflow.ExecuteActivity(retryCtx, acts.ReportOperationProgress, ReportProgressInput{
				OperationID:         input.OperationID,
				MachineID:           mID,
				Status:              "SUCCEEDED",
				Step:                "MOVE_MACHINE",
				Message:             "completed via temporal activity",
				AppliedConfigHash:   stepRes.AppliedConfigHash,
				ObservedSchematicID: stepRes.ObservedSchematic,
			}).Get(ctx, nil); err != nil {
				return failWorkflow(mID, "report_progress", fmt.Errorf("machine %s report move progress failed: %w", mID, err))
			}
			out.Steps = append(out.Steps, stepRes)
		}

	case "DECOMMISSION_MACHINE":
		for _, mID := range input.MachineIDs {
			// Step 1 (non-retryable): EtcdLeave + Reset once.
			var stepRes MachineStepResult
			if err := workflow.ExecuteActivity(execCtx, acts.ExecuteDecommissionNode, DecommissionInput{
				OperationID: input.OperationID,
				ClusterID:   input.ClusterID,
				MachineID:   mID,
				DryRun:      input.DryRun,
			}).Get(ctx, &stepRes); err != nil {
				return failWorkflow(mID, "decommission", fmt.Errorf("machine %s decommission failed: %w", mID, err))
			}
			// Step 2 (idempotent retryable): report completion.
			if err := workflow.ExecuteActivity(retryCtx, acts.ReportOperationProgress, ReportProgressInput{
				OperationID: input.OperationID,
				MachineID:   mID,
				Status:      "SUCCEEDED",
				Step:        "DECOMMISSION_MACHINE",
				Message:     "completed via temporal activity",
			}).Get(ctx, nil); err != nil {
				return failWorkflow(mID, "report_progress", fmt.Errorf("machine %s report decommission progress failed: %w", mID, err))
			}
			out.Steps = append(out.Steps, stepRes)
		}

	case "UPGRADE_TALOS":
		var plan UpgradePlan
		if err := workflow.ExecuteActivity(retryCtx, acts.ResolveUpgradePlan, ResolveUpgradePlanInput{
			OperationID:       input.OperationID,
			ClusterID:         input.ClusterID,
			MachineIDs:        input.MachineIDs,
			FailureDomainKind: input.FailureDomainKind,
			TargetVersion:     input.TargetVersion,
		}).Get(ctx, &plan); err != nil {
			return failWorkflow("", "resolve_upgrade_plan", fmt.Errorf("resolve upgrade plan failed: %w", err))
		}

		runUpgradeNode := func(nodeCtx workflow.Context, node UpgradeNodePlan, isCP bool, remainingCP int) (MachineStepResult, string, error) {
			nodeRetryCtx := workflow.WithActivityOptions(nodeCtx, retryableOpts)
			nodeExecCtx := workflow.WithActivityOptions(nodeCtx, nonRetryableOpts)
			if isCP && !input.DryRun {
				// Step 1 (retryable read-only): verify etcd quorum disruption margin BEFORE disrupting node.
				if err := workflow.ExecuteActivity(nodeRetryCtx, acts.PrecheckEtcdQuorum, PrecheckQuorumInput{
					ClusterID:         input.ClusterID,
					MachineID:         node.MachineID,
					ManagementAddress: node.ManagementAddress,
					ControlPlaneAddrs: plan.ControlPlaneAddrs,
				}).Get(nodeCtx, nil); err != nil {
					return MachineStepResult{}, "precheck_etcd_quorum", fmt.Errorf("machine %s precheck_etcd_quorum failed: %w", node.MachineID, err)
				}
			}
			// Step 2 (non-retryable destructive): initiate Talos upgrade once.
			if err := workflow.ExecuteActivity(nodeExecCtx, acts.InitiateNodeUpgrade, InitiateUpgradeInput{
				ClusterID:         input.ClusterID,
				MachineID:         node.MachineID,
				ManagementAddress: node.ManagementAddress,
				InstallerImage:    node.InstallerImage,
				DryRun:            input.DryRun,
			}).Get(nodeCtx, nil); err != nil {
				return MachineStepResult{}, "initiate_upgrade", fmt.Errorf("machine %s upgrade failed: %w", node.MachineID, err)
			}
			// Step 3 (retryable read-only): verify target version, service health, and etcd quorum.
			var stepRes MachineStepResult
			if err := workflow.ExecuteActivity(nodeRetryCtx, acts.VerifyNodeUpgrade, VerifyUpgradeInput{
				ClusterID:           input.ClusterID,
				MachineID:           node.MachineID,
				ManagementAddress:   node.ManagementAddress,
				TargetVersion:       input.TargetVersion,
				SchematicID:         node.SchematicID,
				IsControlPlane:      isCP,
				ControlPlaneAddrs:   plan.ControlPlaneAddrs,
				RemainingCPUpgrades: remainingCP,
				DryRun:              input.DryRun,
			}).Get(nodeCtx, &stepRes); err != nil {
				return MachineStepResult{}, "verify_upgrade", fmt.Errorf("machine %s verify_upgrade failed: %w", node.MachineID, err)
			}
			// Step 4 (idempotent retryable): report verified completion to Sigils core.
			if err := workflow.ExecuteActivity(nodeRetryCtx, acts.ReportOperationProgress, ReportProgressInput{
				OperationID:          input.OperationID,
				MachineID:            node.MachineID,
				Status:               "SUCCEEDED",
				Step:                 "UPGRADE_TALOS",
				Message:              fmt.Sprintf("upgraded and verified %s (domain=%s)", stepRes.ObservedVersion, node.FailureDomain),
				ObservedTalosVersion: stepRes.ObservedVersion,
				ObservedSchematicID:  stepRes.ObservedSchematic,
			}).Get(nodeCtx, nil); err != nil {
				return MachineStepResult{}, "report_progress", fmt.Errorf("machine %s report upgrade progress failed: %w", node.MachineID, err)
			}
			return stepRes, "", nil
		}

		// 1. Control-plane nodes strictly one-by-one.
		for i, cp := range plan.ControlPlanes {
			remainingCP := len(plan.ControlPlanes) - 1 - i
			stepRes, failStep, err := runUpgradeNode(ctx, cp, true, remainingCP)
			if err != nil {
				return failWorkflow(cp.MachineID, failStep, err)
			}
			out.Steps = append(out.Steps, stepRes)
		}

		// 2. Worker nodes grouped by failure_domain_kind: complete each domain wave healthy before starting the next.
		maxConc := int(input.MaxConcurrencyPerDomain)
		if maxConc < 1 {
			maxConc = 1
		}
		for _, wave := range plan.WorkerWaves {
			if maxConc == 1 || len(wave.Nodes) <= 1 {
				for _, w := range wave.Nodes {
					stepRes, failStep, err := runUpgradeNode(ctx, w, false, 0)
					if err != nil {
						return failWorkflow(w.MachineID, failStep, err)
					}
					out.Steps = append(out.Steps, stepRes)
				}
				continue
			}

			// Bounded concurrency strictly within the single active failure domain wave.
			type waveResult struct {
				idx      int
				res      MachineStepResult
				machine  string
				failStep string
				err      error
			}
			sem := workflow.NewBufferedChannel(ctx, maxConc)
			for range maxConc {
				sem.Send(ctx, struct{}{})
			}
			resCh := workflow.NewBufferedChannel(ctx, len(wave.Nodes))
			for i, w := range wave.Nodes {
				idx := i
				node := w
				workflow.Go(ctx, func(gCtx workflow.Context) {
					var token struct{}
					sem.Receive(gCtx, &token)
					defer sem.Send(gCtx, struct{}{})
					stepRes, failStep, err := runUpgradeNode(gCtx, node, false, 0)
					resCh.Send(gCtx, waveResult{idx: idx, res: stepRes, machine: node.MachineID, failStep: failStep, err: err})
				})
			}
			waveSteps := make([]MachineStepResult, len(wave.Nodes))
			var firstErr error
			var firstMachine, firstStep string
			for range len(wave.Nodes) {
				var wr waveResult
				resCh.Receive(ctx, &wr)
				if wr.err != nil && firstErr == nil {
					firstErr = wr.err
					firstMachine = wr.machine
					firstStep = wr.failStep
				} else if wr.err == nil {
					waveSteps[wr.idx] = wr.res
				}
			}
			if firstErr != nil {
				return failWorkflow(firstMachine, firstStep, firstErr)
			}
			out.Steps = append(out.Steps, waveSteps...)
		}

	case "UPGRADE_KUBERNETES":
		k8sCtx := execCtx
		if input.DryRun {
			k8sCtx = retryCtx
		}
		var stepRes MachineStepResult
		if err := workflow.ExecuteActivity(k8sCtx, acts.ExecuteK8sUpgradeStep, K8sUpgradeInput{
			OperationID:   input.OperationID,
			ClusterID:     input.ClusterID,
			MachineIDs:    input.MachineIDs,
			TargetVersion: input.TargetVersion,
			DryRun:        input.DryRun,
		}).Get(ctx, &stepRes); err != nil {
			return failWorkflow("", "upgrade_k8s", err)
		}
		if err := workflow.ExecuteActivity(retryCtx, acts.ReportOperationProgress, ReportProgressInput{
			OperationID:        input.OperationID,
			Status:             "SUCCEEDED",
			Step:               "upgrade_k8s",
			Message:            fmt.Sprintf("verified k8s upgrade -> %s", input.TargetVersion),
			ObservedK8sVersion: stepRes.ObservedVersion,
		}).Get(ctx, nil); err != nil {
			return failWorkflow("", "report_progress", err)
		}
		out.Steps = append(out.Steps, stepRes)

	default:
		return failWorkflow("", "validate_kind", fmt.Errorf("unsupported operation kind %q", input.Kind))
	}

	return out, nil
}
