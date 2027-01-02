package local

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/cosi-project/runtime/pkg/safe"
	talosmachine "github.com/siderolabs/talos/pkg/machinery/api/machine"
	"github.com/siderolabs/talos/pkg/machinery/resources/block"

	pluginv1 "github.com/dusto/sigils/gen/proto/sigils/plugin/v1"
	"github.com/dusto/sigils/internal/store"
)

// SystemVolume is one Talos volume reported over apid (VolumeStatus).
type SystemVolume struct {
	ID             string
	Partition      bool
	Ready          bool
	ParentLocation string
}

// Reprovisioner is the optional node-client capability reprovisioning needs. A node client
// without it refuses reprovisioning.
type Reprovisioner interface {
	SystemVolumes(ctx context.Context, addr string, talosConfigYAML []byte) ([]SystemVolume, error)
	ResetSystemPartitions(ctx context.Context, addr string, talosConfigYAML []byte, labels []string) error
}

// SystemVolumes implements Reprovisioner with Talos VolumeStatus resources.
func (c *TalosNodeClient) SystemVolumes(ctx context.Context, addr string, talosConfigYAML []byte) ([]SystemVolume, error) {
	cli, err := c.dial(ctx, addr, false, talosConfigYAML)
	if err != nil {
		return nil, err
	}
	defer func() { _ = cli.Close() }()
	list, err := safe.StateListAll[*block.VolumeStatus](ctx, cli.COSI)
	if err != nil {
		return nil, fmt.Errorf("list volume status: %w", err)
	}
	var out []SystemVolume
	for v := range list.All() {
		spec := v.TypedSpec()
		out = append(out, SystemVolume{
			ID: v.Metadata().ID(), Partition: spec.Type == block.VolumeTypePartition,
			Ready: spec.Phase == block.VolumePhaseReady, ParentLocation: spec.ParentLocation,
		})
	}
	return out, nil
}

// ResetSystemPartitions implements Reprovisioner: a non-graceful reset that wipes only the
// listed Talos system partitions and reboots.
func (c *TalosNodeClient) ResetSystemPartitions(ctx context.Context, addr string, talosConfigYAML []byte, labels []string) error {
	cli, err := c.dial(ctx, addr, false, talosConfigYAML)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()
	req := &talosmachine.ResetRequest{Graceful: false, Reboot: true, Mode: talosmachine.ResetRequest_SYSTEM_DISK}
	for _, l := range labels {
		req.SystemPartitionsToWipe = append(req.SystemPartitionsToWipe, &talosmachine.ResetPartitionSpec{Label: l, Wipe: true})
	}
	return cli.ResetGeneric(ctx, req)
}

// allowedWipeLabels are the only partitions a rollout may wipe (S-0015 R8).
var allowedWipeLabels = []string{"STATE", "EPHEMERAL"}

// checkWipeLayout refuses unless every label to wipe is an allowed Talos system partition that
// is present, ready, and on the same system disk as the others. When unsure, refuse.
func checkWipeLayout(vols []SystemVolume, labels []string) error {
	if len(labels) == 0 {
		return errors.New("no system partitions to wipe")
	}
	byID := map[string]SystemVolume{}
	for _, v := range vols {
		byID[v.ID] = v
	}
	parent := ""
	for _, l := range labels {
		if !slices.Contains(allowedWipeLabels, l) {
			return fmt.Errorf("refusing to wipe %q: only %v may be wiped", l, allowedWipeLabels)
		}
		v, ok := byID[l]
		switch {
		case !ok:
			return fmt.Errorf("system partition %s not found", l)
		case !v.Partition || !v.Ready:
			return fmt.Errorf("system partition %s is not a ready partition", l)
		case v.ParentLocation == "":
			return fmt.Errorf("system partition %s has no parent disk", l)
		case parent != "" && v.ParentLocation != parent:
			return fmt.Errorf("system partitions are on different disks (%s, %s)", parent, v.ParentLocation)
		}
		parent = v.ParentLocation
	}
	if state, ok := byID["STATE"]; !ok || state.ParentLocation != parent {
		return errors.New("STATE is not on the disk being reprovisioned")
	}
	return nil
}

// ErrReprovisionRefused marks a reprovision a guard refused before any wipe.
var ErrReprovisionRefused = errors.New("reprovision refused")

// runReprovision reinstalls one worker at the target Talos version: it checks the disk layout,
// wipes only the listed system partitions (user volumes and other disks are never touched,
// S-0015 R8), waits for maintenance mode, applies the config rendered for the target, and
// verifies the node reports the target. The node boots the target from its platform boot
// source (PXE/iPXE, ISO, or image); secrets never leave Sigils core (S-0008 R3).
func (e *Executor) runReprovision(ctx context.Context, req *pluginv1.StartOperationRequest) error {
	if len(req.GetMachineIds()) != 1 {
		return fmt.Errorf("%w: reprovision takes exactly one machine", store.ErrInvalidArgument)
	}
	rp, ok := e.nodeClient.(Reprovisioner)
	if !ok {
		return fmt.Errorf("%w: node client cannot inspect volumes", ErrReprovisionRefused)
	}
	m, err := e.store.GetMachine(ctx, req.GetMachineIds()[0])
	if err != nil {
		return err
	}
	if strings.EqualFold(m.Role, "controlplane") {
		return fmt.Errorf("%w: control-plane machines are never reprovisioned by a rollout", ErrReprovisionRefused)
	}
	if m.ApplyingOwner != "" && m.ApplyingOwner != store.ApplyOwnerOperation(req.GetOperationId()) {
		return fmt.Errorf("%w: machine %q is actively owned by %s", ErrReprovisionRefused, m.Name, m.ApplyingOwner)
	}
	fail := func(step string, err error) error {
		_ = e.report(ctx, &ProgressUpdate{OperationID: req.GetOperationId(), MachineID: m.ID, Status: "FAILED", Step: step, ErrorMessage: err.Error()})
		return err
	}
	if err := e.report(ctx, &ProgressUpdate{OperationID: req.GetOperationId(), MachineID: m.ID, Status: "RUNNING", Step: "reprovision",
		Message: fmt.Sprintf("reprovisioning %s at %s (wiping %s)", m.Name, req.GetTargetVersion(), strings.Join(req.GetWipeSystemLabels(), ", "))}); err != nil {
		return err
	}
	if req.GetDryRun() {
		return nil
	}
	tc, err := e.mintEphemeralTalosConfig(ctx, req.GetClusterId(), m.ManagementAddress)
	if err != nil {
		return fail("reprovision_precheck", err)
	}
	vols, err := rp.SystemVolumes(ctx, m.ManagementAddress, tc)
	if err != nil {
		return fail("reprovision_precheck", fmt.Errorf("%w: volume discovery failed: %w", ErrReprovisionRefused, err))
	}
	if err := checkWipeLayout(vols, req.GetWipeSystemLabels()); err != nil {
		return fail("reprovision_precheck", fmt.Errorf("%w: %w", ErrReprovisionRefused, err))
	}
	res, err := e.engine.RenderMachineConfigForInstall(ctx, m.ID, req.GetTargetVersion())
	if err != nil {
		return fail("reprovision_render", err)
	}
	if err := rp.ResetSystemPartitions(ctx, m.ManagementAddress, tc, req.GetWipeSystemLabels()); err != nil {
		return fail("reprovision_reset", err)
	}
	if err := e.nodeClient.WaitMaintenanceReady(ctx, m.ManagementAddress, 20*time.Minute); err != nil {
		return fail("reprovision_maintenance", err)
	}
	if _, err := e.nodeClient.ApplyConfiguration(ctx, m.ManagementAddress, res.YAML, ApplyOptions{InsecureMaintenanceMode: true, Mode: "REBOOT"}); err != nil {
		return fail("reprovision_apply", err)
	}
	verifyTC, err := e.mintEphemeralTalosConfig(ctx, req.GetClusterId(), m.ManagementAddress)
	if err != nil {
		return fail("reprovision_verify", err)
	}
	obs, err := e.nodeClient.VerifyNodeUpgrade(ctx, m.ManagementAddress, verifyTC, req.GetTargetVersion(), false, nil, 0)
	if err == nil && normalizeVersion(obs) != normalizeVersion(req.GetTargetVersion()) {
		err = fmt.Errorf("node %s reported %q after reinstall, want %q (does its boot source serve the target?)", m.Name, obs, req.GetTargetVersion())
	}
	if err != nil {
		return fail("reprovision_verify", err)
	}
	return e.report(ctx, &ProgressUpdate{
		OperationID: req.GetOperationId(), MachineID: m.ID, Status: "SUCCEEDED", Step: "reprovision",
		Message: "reinstalled at " + obs, AppliedConfigHash: res.DesiredConfigHash,
		ObservedTalosVersion: obs, ObservedK8sVersion: res.KubernetesVersion, ObservedSchematicID: res.SchematicID,
	})
}
