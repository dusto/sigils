package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/siderolabs/go-kubernetes/kubernetes/ssa"
	k8supgrade "github.com/siderolabs/go-kubernetes/kubernetes/upgrade"
	taloscluster "github.com/siderolabs/talos/pkg/cluster"
	talosk8s "github.com/siderolabs/talos/pkg/cluster/kubernetes"
	talosmachine "github.com/siderolabs/talos/pkg/machinery/api/machine"
	talosclient "github.com/siderolabs/talos/pkg/machinery/client"
	clientconfig "github.com/siderolabs/talos/pkg/machinery/client/config"
	"github.com/siderolabs/talos/pkg/machinery/config/encoder"
	talosconstants "github.com/siderolabs/talos/pkg/machinery/constants"
	"google.golang.org/protobuf/types/known/durationpb"
)

// TalosNodeRunner executes live Talos and Kubernetes node operations strictly in memory
// using the official Talos Go SDK (never shelling out to external CLIs or writing private
// credentials or rendered configs to disk — S-0008 R3).
type TalosNodeRunner struct {
	// MaintenancePollInterval controls how often WaitMaintenanceReady polls (defaults to 2s).
	MaintenancePollInterval time.Duration
	// UpgradePollInterval controls how often VerifyNodeUpgrade polls (defaults to 5s).
	UpgradePollInterval time.Duration
	// UpgradeVerifyTimeout bounds how long VerifyNodeUpgrade waits (defaults to 5m).
	UpgradeVerifyTimeout time.Duration
}

func (r *TalosNodeRunner) dial(ctx context.Context, addr string, insecure bool, ephemeralTC []byte) (*talosclient.Client, error) {
	if strings.TrimSpace(addr) == "" {
		return nil, errors.New("target management address is required")
	}
	endpoint := normalizeEndpoint(addr)
	if insecure {
		return talosclient.New(ctx,
			talosclient.WithEndpoints(endpoint),
			talosclient.WithTLSConfig(&tls.Config{InsecureSkipVerify: true}), //nolint:gosec // Talos Maintenance Mode uses insecure TLS by design (S-0007 R1).
		)
	}
	if len(ephemeralTC) == 0 {
		return nil, errors.New("ephemeral talosconfig is required for authenticated Talos RPC")
	}
	cfg, err := clientconfig.FromBytes(ephemeralTC)
	if err != nil {
		return nil, fmt.Errorf("parse ephemeral talosconfig: %w", err)
	}
	return talosclient.New(ctx,
		talosclient.WithEndpoints(endpoint),
		talosclient.WithConfig(cfg),
	)
}

// ApplyConfiguration pushes cfgYAML directly to addr over the in-memory Talos gRPC client.
func (r *TalosNodeRunner) ApplyConfiguration(ctx context.Context, addr string, cfgYAML, ephemeralTC []byte, mode string, tryTimeout time.Duration, insecureMaintenance, dryRun bool) error {
	cli, err := r.dial(ctx, addr, insecureMaintenance, ephemeralTC)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()

	req := &talosmachine.ApplyConfigurationRequest{
		Data:   cfgYAML,
		Mode:   mapApplyMode(mode),
		DryRun: dryRun,
	}
	if tryTimeout > 0 {
		req.TryModeTimeout = durationpb.New(tryTimeout)
	}
	_, err = cli.ApplyConfiguration(ctx, req)
	if err != nil {
		return fmt.Errorf("talos ApplyConfiguration(%s): %w", addr, err)
	}
	return nil
}

// EtcdLeave removes the target control-plane node from the source etcd cluster before reset.
func (r *TalosNodeRunner) EtcdLeave(ctx context.Context, addr string, ephemeralTC []byte) error {
	cli, err := r.dial(ctx, addr, false, ephemeralTC)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()
	if err := cli.EtcdLeaveCluster(ctx, &talosmachine.EtcdLeaveClusterRequest{}); err != nil {
		return fmt.Errorf("talos EtcdLeave(%s): %w", addr, err)
	}
	return nil
}

// Reset wipes the node back into Talos Maintenance Mode.
func (r *TalosNodeRunner) Reset(ctx context.Context, addr string, ephemeralTC []byte, graceful bool) error {
	cli, err := r.dial(ctx, addr, false, ephemeralTC)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()
	if err := cli.Reset(ctx, graceful, true); err != nil {
		return fmt.Errorf("talos Reset(%s): %w", addr, err)
	}
	return nil
}

// WaitMaintenanceReady verifies the node has entered Talos Maintenance Mode by requiring
// an unauthenticated TLS Version RPC to succeed (configured apid enforces mTLS and rejects it).
func (r *TalosNodeRunner) WaitMaintenanceReady(ctx context.Context, addr string, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	poll := r.MaintenancePollInterval
	if poll <= 0 {
		poll = 2 * time.Second
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var lastErr error
	for {
		if err := r.probeMaintenanceOnce(waitCtx, addr); err == nil {
			return nil
		} else {
			lastErr = err
		}
		select {
		case <-waitCtx.Done():
			return fmt.Errorf("node %s did not enter Talos maintenance mode within %s: %w (last error: %w)", addr, timeout, waitCtx.Err(), lastErr)
		case <-time.After(poll):
		}
	}
}

func (r *TalosNodeRunner) probeMaintenanceOnce(ctx context.Context, addr string) error {
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	cli, err := r.dial(probeCtx, addr, true, nil)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()

	resp, err := cli.Version(probeCtx)
	if err != nil {
		return err
	}
	if resp == nil || len(resp.GetMessages()) == 0 {
		return errors.New("maintenance API returned empty Version response")
	}
	return nil
}

// VerifyEtcdQuorumForDisruption checks cluster-wide etcd voting-member health and
// verifies that taking the target control-plane node offline preserves quorum
// (healthyVoters - 1 >= quorum for all multi-voter clusters, including rejecting 2-voter clusters).
func (r *TalosNodeRunner) VerifyEtcdQuorumForDisruption(ctx context.Context, addr string, ephemeralTC []byte, controlPlaneAddrs []string) error {
	cli, err := r.dial(ctx, addr, false, ephemeralTC)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()

	members, statuses, targetStatus, alarms, err := r.collectEtcdHealth(ctx, cli, addr, ephemeralTC, controlPlaneAddrs)
	if err != nil {
		return err
	}
	return validateEtcdQuorum(members, statuses, targetStatus, alarms, true)
}

func (r *TalosNodeRunner) collectEtcdHealth(
	ctx context.Context,
	cli *talosclient.Client,
	addr string,
	ephemeralTC []byte,
	controlPlaneAddrs []string,
) ([]*talosmachine.EtcdMember, []*talosmachine.EtcdMemberStatus, *talosmachine.EtcdMemberStatus, []*talosmachine.EtcdMemberAlarm, error) {
	membersResp, err := cli.EtcdMemberList(ctx, &talosmachine.EtcdMemberListRequest{})
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("etcd member list: %w", err)
	}
	var members []*talosmachine.EtcdMember
	for _, msg := range membersResp.GetMessages() {
		members = append(members, msg.GetMembers()...)
	}

	alarmResp, err := cli.EtcdAlarmList(ctx)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("etcd alarm list: %w", err)
	}
	var alarms []*talosmachine.EtcdMemberAlarm
	for _, msg := range alarmResp.GetMessages() {
		alarms = append(alarms, msg.GetMemberAlarms()...)
	}

	statusResp, err := cli.EtcdStatus(ctx)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("etcd status: %w", err)
	}
	var statuses []*talosmachine.EtcdMemberStatus
	var targetStatus *talosmachine.EtcdMemberStatus
	for _, msg := range statusResp.GetMessages() {
		if st := msg.GetMemberStatus(); st != nil {
			if targetStatus == nil {
				targetStatus = st
			}
			statuses = append(statuses, st)
		}
	}

	selfEP := normalizeEndpoint(addr)
	seen := map[string]struct{}{selfEP: {}}
	for _, cpAddr := range controlPlaneAddrs {
		if strings.TrimSpace(cpAddr) == "" {
			continue
		}
		ep := normalizeEndpoint(cpAddr)
		if _, ok := seen[ep]; ok {
			continue
		}
		seen[ep] = struct{}{}
		pCtx, pCancel := context.WithTimeout(ctx, 5*time.Second)
		pCli, dErr := r.dial(pCtx, cpAddr, false, ephemeralTC)
		if dErr != nil {
			pCancel()
			continue
		}
		if ps, sErr := pCli.EtcdStatus(pCtx); sErr == nil {
			for _, msg := range ps.GetMessages() {
				if st := msg.GetMemberStatus(); st != nil {
					statuses = append(statuses, st)
				}
			}
		}
		if pa, aErr := pCli.EtcdAlarmList(pCtx); aErr == nil {
			for _, msg := range pa.GetMessages() {
				alarms = append(alarms, msg.GetMemberAlarms()...)
			}
		}
		_ = pCli.Close()
		pCancel()
	}
	return members, statuses, targetStatus, alarms, nil
}

func validateEtcdQuorum(
	members []*talosmachine.EtcdMember,
	statuses []*talosmachine.EtcdMemberStatus,
	targetStatus *talosmachine.EtcdMemberStatus,
	alarms []*talosmachine.EtcdMemberAlarm,
	requireDisruptionMargin bool,
) error {
	voters := map[uint64]struct{}{}
	for _, m := range members {
		if m != nil && !m.GetIsLearner() && m.GetId() != 0 {
			voters[m.GetId()] = struct{}{}
		}
	}
	if len(voters) == 0 {
		return errors.New("etcd reports zero voting members")
	}
	for _, a := range alarms {
		if a != nil && a.GetAlarm() != talosmachine.EtcdMemberAlarm_NONE {
			return fmt.Errorf("etcd member %x has active alarm %s", a.GetMemberId(), a.GetAlarm().String())
		}
	}
	if targetStatus == nil || targetStatus.GetIsLearner() || targetStatus.GetLeader() == 0 || len(targetStatus.GetErrors()) > 0 {
		return errors.New("target etcd member not healthy with active leader")
	}
	if _, ok := voters[targetStatus.GetMemberId()]; !ok {
		return fmt.Errorf("target etcd member %x not in voting membership", targetStatus.GetMemberId())
	}
	healthyVoters := map[uint64]struct{}{}
	var leaderID uint64
	for _, st := range statuses {
		if st == nil || st.GetIsLearner() || st.GetMemberId() == 0 {
			continue
		}
		if _, ok := voters[st.GetMemberId()]; !ok {
			continue
		}
		if len(st.GetErrors()) > 0 {
			return fmt.Errorf("etcd voter %x reports errors: %s", st.GetMemberId(), strings.Join(st.GetErrors(), "; "))
		}
		if st.GetLeader() == 0 {
			continue
		}
		if _, leaderIsVoter := voters[st.GetLeader()]; !leaderIsVoter {
			return fmt.Errorf("etcd voter %x reports unknown leader %x", st.GetMemberId(), st.GetLeader())
		}
		if leaderID == 0 {
			leaderID = st.GetLeader()
		} else if leaderID != st.GetLeader() {
			return fmt.Errorf("etcd split-brain: conflicting leaders %x and %x", leaderID, st.GetLeader())
		}
		healthyVoters[st.GetMemberId()] = struct{}{}
	}
	if leaderID == 0 {
		return errors.New("etcd quorum has no active leader among voting members")
	}
	if _, ok := healthyVoters[targetStatus.GetMemberId()]; !ok {
		return fmt.Errorf("target etcd member %x is not healthy", targetStatus.GetMemberId())
	}
	totalVoters := len(voters)
	quorum := totalVoters/2 + 1
	if len(healthyVoters) < quorum {
		return fmt.Errorf("etcd quorum not met: %d/%d healthy voting members (need >= %d)", len(healthyVoters), totalVoters, quorum)
	}
	// Reject taking any control-plane voter offline in a multi-voter cluster (including
	// 2-voter clusters where quorum=2) unless healthyVoters-1 still meets quorum.
	if requireDisruptionMargin && totalVoters > 1 && len(healthyVoters)-1 < quorum {
		return fmt.Errorf("insufficient etcd quorum margin: %d/%d healthy voters (taking a voter offline leaves %d < quorum %d)", len(healthyVoters), totalVoters, len(healthyVoters)-1, quorum)
	}
	return nil
}

// Upgrade initiates a Talos OS upgrade on addr using the resolved installer image.
func (r *TalosNodeRunner) Upgrade(ctx context.Context, addr string, ephemeralTC []byte, installerImage string) error {
	if strings.TrimSpace(installerImage) == "" {
		return errors.New("installer image is required for Talos upgrade")
	}
	cli, err := r.dial(ctx, addr, false, ephemeralTC)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()
	//nolint:staticcheck // Use legacy machine Upgrade RPC for compatibility across Talos v1.x nodes.
	if _, err := cli.Upgrade(ctx, installerImage, false, false); err != nil {
		return fmt.Errorf("talos Upgrade(%s, %s): %w", addr, installerImage, err)
	}
	return nil
}

// VerifyNodeUpgrade polls addr until targetVersion, affirmative Talos service health, and
// (for control-plane nodes) cluster-wide etcd voting-member health & quorum margin are verified.
func (r *TalosNodeRunner) VerifyNodeUpgrade(ctx context.Context, addr string, ephemeralTC []byte, targetVersion string, checkEtcdQuorum bool, controlPlaneAddrs []string, remainingCPUpgrades int) (string, error) {
	poll := r.UpgradePollInterval
	if poll <= 0 {
		poll = 5 * time.Second
	}
	timeout := r.UpgradeVerifyTimeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	wantNorm := normalizeVersion(targetVersion)
	var lastErr error
	for {
		obsVer, err := r.checkUpgradeOnce(waitCtx, addr, ephemeralTC, wantNorm, checkEtcdQuorum, controlPlaneAddrs, remainingCPUpgrades)
		if err == nil {
			return obsVer, nil
		}
		lastErr = err
		select {
		case <-waitCtx.Done():
			return "", fmt.Errorf("node %s did not reach healthy %s within %s: %w (last error: %w)", addr, targetVersion, timeout, waitCtx.Err(), lastErr)
		case <-time.After(poll):
		}
	}
}

func (r *TalosNodeRunner) checkUpgradeOnce(ctx context.Context, addr string, ephemeralTC []byte, wantNorm string, checkEtcdQuorum bool, controlPlaneAddrs []string, remainingCPUpgrades int) (string, error) {
	cli, err := r.dial(ctx, addr, false, ephemeralTC)
	if err != nil {
		return "", err
	}
	defer func() { _ = cli.Close() }()

	verResp, err := cli.Version(ctx)
	if err != nil {
		return "", fmt.Errorf("version check: %w", err)
	}
	if verResp == nil || len(verResp.GetMessages()) == 0 {
		return "", errors.New("empty version response")
	}
	obsTag := verResp.GetMessages()[0].GetVersion().GetTag()
	if wantNorm != "" && normalizeVersion(obsTag) != wantNorm {
		return "", fmt.Errorf("node running %q, waiting for %q", obsTag, wantNorm)
	}

	svcResp, err := cli.ServiceList(ctx)
	if err != nil {
		return "", fmt.Errorf("service list: %w", err)
	}
	svcByID := map[string]*talosmachine.ServiceInfo{}
	for _, msg := range svcResp.GetMessages() {
		for _, svc := range msg.GetServices() {
			if svc != nil {
				svcByID[svc.GetId()] = svc
			}
		}
	}
	required := []string{"apid", "machined"}
	if checkEtcdQuorum {
		required = append(required, "etcd")
	}
	for _, id := range required {
		svc, ok := svcByID[id]
		if !ok || svc == nil {
			return "", fmt.Errorf("required service %s missing", id)
		}
		if !strings.EqualFold(svc.GetState(), "Running") {
			return "", fmt.Errorf("service %s state %q (expected Running)", id, svc.GetState())
		}
		if svc.GetHealth() == nil || svc.GetHealth().GetUnknown() || !svc.GetHealth().GetHealthy() {
			return "", fmt.Errorf("service %s not affirmatively healthy", id)
		}
	}

	if checkEtcdQuorum {
		members, statuses, upgradedStatus, alarms, err := r.collectEtcdHealth(ctx, cli, addr, ephemeralTC, controlPlaneAddrs)
		if err != nil {
			return "", err
		}
		if err := validateEtcdQuorum(members, statuses, upgradedStatus, alarms, remainingCPUpgrades > 0); err != nil {
			return "", err
		}
	}
	return obsTag, nil
}

// UpgradeKubernetes executes the Talos Kubernetes upgrade workflow directly in memory via
// the official Talos Go SDK (pkg/cluster/kubernetes.Upgrade) with no external CLI dependency
// or credential files written to disk (S-0008 R3).
func (r *TalosNodeRunner) UpgradeKubernetes(ctx context.Context, addr string, ephemeralTC []byte, targetVersion string, dryRun bool) error {
	if strings.TrimSpace(addr) == "" {
		return errors.New("control-plane management address is required for upgrade-k8s")
	}
	if strings.TrimSpace(targetVersion) == "" {
		return errors.New("target Kubernetes version is required for upgrade-k8s")
	}
	if len(ephemeralTC) == 0 {
		return errors.New("ephemeral talosconfig is required for upgrade-k8s")
	}
	cfg, err := clientconfig.FromBytes(ephemeralTC)
	if err != nil {
		return fmt.Errorf("parse ephemeral talosconfig: %w", err)
	}
	cli, err := talosclient.New(ctx,
		talosclient.WithEndpoints(normalizeEndpoint(addr)),
		talosclient.WithConfig(cfg),
	)
	if err != nil {
		return fmt.Errorf("connect talos client for upgrade-k8s (%s): %w", addr, err)
	}
	defer func() { _ = cli.Close() }()

	clientProvider := &taloscluster.ConfigClientProvider{
		DefaultClient: cli,
		TalosConfig:   cfg,
	}
	defer func() { _ = clientProvider.Close() }()

	state := struct {
		taloscluster.ClientProvider
		taloscluster.K8sProvider
	}{
		ClientProvider: clientProvider,
		K8sProvider: &taloscluster.KubernetesClient{
			ClientProvider: clientProvider,
		},
	}

	policy, err := ssa.ParseInventoryPolicy("AdoptIfNoInventory")
	if err != nil {
		return fmt.Errorf("parse kubernetes SSA inventory policy: %w", err)
	}

	var logBuf bytes.Buffer
	opts := talosk8s.UpgradeOptions{
		DryRun:                 dryRun,
		LogOutput:              &logBuf,
		PrePullImages:          true,
		UpgradeKubelet:         true,
		EncoderOpt:             encoder.WithComments(encoder.CommentsDisabled),
		KubeletImage:           talosconstants.KubeletImage,
		APIServerImage:         talosconstants.KubernetesAPIServerImage,
		ControllerManagerImage: talosconstants.KubernetesControllerManagerImage,
		SchedulerImage:         talosconstants.KubernetesSchedulerImage,
		ProxyImage:             talosconstants.KubeProxyImage,
		ReconcileTimeout:       5 * time.Minute,
		InventoryPolicy:        policy,
	}

	nodeCtx := talosclient.WithNode(ctx, stripPort(addr))
	fromVer, err := talosk8s.DetectLowestVersion(nodeCtx, &state, opts)
	if err != nil {
		return fmt.Errorf("detect lowest Kubernetes version via Talos SDK (%s): %w", addr, err)
	}
	opts.Path, err = k8supgrade.NewPath(fromVer, targetVersion)
	if err != nil {
		return fmt.Errorf("compute Kubernetes upgrade path %s -> %s: %w", fromVer, targetVersion, err)
	}
	if err := talosk8s.Upgrade(nodeCtx, &state, opts); err != nil {
		return fmt.Errorf("talos SDK upgrade-k8s (%s -> %s) failed: %w: %s", fromVer, targetVersion, err, strings.TrimSpace(logBuf.String()))
	}
	return nil
}

func mapApplyMode(mode string) talosmachine.ApplyConfigurationRequest_Mode {
	switch strings.ToUpper(mode) {
	case "NO_REBOOT":
		return talosmachine.ApplyConfigurationRequest_NO_REBOOT
	case "STAGED":
		return talosmachine.ApplyConfigurationRequest_STAGED
	case "REBOOT":
		//nolint:staticcheck // Retain explicit REBOOT mode mapping when requested by callers.
		return talosmachine.ApplyConfigurationRequest_REBOOT
	case "TRY":
		return talosmachine.ApplyConfigurationRequest_TRY
	default:
		return talosmachine.ApplyConfigurationRequest_AUTO
	}
}

func normalizeVersion(v string) string {
	return strings.TrimPrefix(strings.TrimSpace(v), "v")
}

func normalizeEndpoint(addr string) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return net.JoinHostPort(addr, "50000")
}

func stripPort(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}
