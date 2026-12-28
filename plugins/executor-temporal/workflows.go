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

// SigilsOperationWorkflow orchestrates ApplyMachineConfig, MoveMachine, DecommissionMachine, UpgradeTalos, and UpgradeKubernetes.
func SigilsOperationWorkflow(ctx workflow.Context, input OperationWorkflowInput) (*OperationWorkflowOutput, error) {
	ao := workflow.ActivityOptions{
		StartToCloseTimeout: 10 * time.Minute,
		RetryPolicy: &temporal.RetryPolicy{
			InitialInterval:    2 * time.Second,
			BackoffCoefficient: 2.0,
			MaximumInterval:    30 * time.Second,
			MaximumAttempts:    5,
		},
	}
	ctx = workflow.WithActivityOptions(ctx, ao)

	var acts *Activities
	out := &OperationWorkflowOutput{
		OperationID: input.OperationID,
		Status:      "SUCCEEDED",
	}

	switch input.Kind {
	case "APPLY_CONFIG", "MOVE_MACHINE", "DECOMMISSION_MACHINE", "UPGRADE_TALOS":
		for _, mID := range input.MachineIDs {
			var stepRes MachineStepResult
			err := workflow.ExecuteActivity(ctx, acts.ExecuteMachineStep, MachineStepInput{
				OperationID:             input.OperationID,
				Kind:                    input.Kind,
				ClusterID:               input.ClusterID,
				MachineID:               mID,
				AllMachineIDs:           input.MachineIDs,
				ApplyMode:               input.ApplyMode,
				InsecureMaintenanceMode: input.InsecureMaintenanceMode,
				DryRun:                  input.DryRun,
				TargetVersion:           input.TargetVersion,
			}).Get(ctx, &stepRes)
			if err != nil {
				out.Status = "FAILED"
				return out, fmt.Errorf("machine %s step %s failed: %w", mID, input.Kind, err)
			}
			out.Steps = append(out.Steps, stepRes)
		}

	case "UPGRADE_KUBERNETES":
		var stepRes MachineStepResult
		if err := workflow.ExecuteActivity(ctx, acts.ExecuteK8sUpgrade, K8sUpgradeInput{
			OperationID:   input.OperationID,
			ClusterID:     input.ClusterID,
			MachineIDs:    input.MachineIDs,
			TargetVersion: input.TargetVersion,
			DryRun:        input.DryRun,
		}).Get(ctx, &stepRes); err != nil {
			out.Status = "FAILED"
			return out, err
		}
		out.Steps = append(out.Steps, stepRes)

	default:
		return nil, fmt.Errorf("unsupported operation kind %q", input.Kind)
	}

	return out, nil
}
