package local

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

// ApplyOptions controls Talos ApplyConfiguration behavior.
type ApplyOptions struct {
	InsecureMaintenanceMode bool
	DryRun                  bool
	Mode                    string // "AUTO" | "NO_REBOOT" | "STAGED" | "REBOOT" | "TRY"
	TryTimeout              time.Duration
	TalosConfigYAML         []byte
}

// ApplyOutcome reports the result of a Talos ApplyConfiguration or DryRun call.
type ApplyOutcome struct {
	RebootRequired bool
	Message        string
}

// NodeClient abstracts live Talos apid:50000 operations for testability and clean separation.
type NodeClient interface {
	WaitReachable(ctx context.Context, addr string, timeout time.Duration) error
	WaitMaintenanceReady(ctx context.Context, addr string, timeout time.Duration) error
	ApplyConfiguration(ctx context.Context, addr string, cfgYAML []byte, opts ApplyOptions) (*ApplyOutcome, error)
	Bootstrap(ctx context.Context, addr string, talosConfigYAML []byte) error
	EtcdLeave(ctx context.Context, addr string, talosConfigYAML []byte) error
	Reset(ctx context.Context, addr string, talosConfigYAML []byte, graceful bool) error
	Upgrade(ctx context.Context, addr string, talosConfigYAML []byte, installerImage string) error
	HealthCheck(ctx context.Context, addr string, talosConfigYAML []byte) error
	VerifyEtcdQuorumForDisruption(ctx context.Context, addr string, talosConfigYAML []byte, controlPlaneAddrs []string) error
	VerifyNodeUpgrade(ctx context.Context, addr string, talosConfigYAML []byte, targetVersion string, checkEtcdQuorum bool, controlPlaneAddrs []string, remainingCPUpgrades int) (observedVersion string, err error)
	UpgradeKubernetes(ctx context.Context, addr string, talosConfigYAML []byte, targetVersion string, dryRun bool) error
}

// TalosNodeClient talks to live Talos nodes over apid:50000 using siderolabs/talos/pkg/machinery/client.
type TalosNodeClient struct {
	// MaintenancePollInterval controls how often WaitMaintenanceReady probes the maintenance API (defaults to 2s).
	MaintenancePollInterval time.Duration
	// UpgradePollInterval controls how often VerifyNodeUpgrade polls apid (defaults to 5s).
	UpgradePollInterval time.Duration
	// UpgradeVerifyTimeout bounds how long VerifyNodeUpgrade waits for target version + readiness (defaults to 5m).
	UpgradeVerifyTimeout time.Duration
	// K8sUpgrader optionally overrides the default Talos SDK kubernetes.Upgrade backend.
	K8sUpgrader func(ctx context.Context, addr string, talosConfigYAML []byte, targetVersion string, dryRun bool) error
}

// NewTalosNodeClient constructs NewTalosNodeClient.
func NewTalosNodeClient() *TalosNodeClient { return &TalosNodeClient{} }

// WaitReachable implements TalosNodeClient.WaitReachable.
func (c *TalosNodeClient) WaitReachable(ctx context.Context, addr string, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	target := normalizeEndpoint(addr)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		d := net.Dialer{Timeout: 2 * time.Second}
		conn, err := d.DialContext(ctx, "tcp", target)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	return fmt.Errorf("talos apid %s not reachable within %s", target, timeout)
}

// WaitMaintenanceReady polls the node using an unauthenticated Talos Maintenance Mode
// TLS connection and requires a valid Version API response. Configured Talos nodes
// enforce mTLS on apid:50000 and reject unauthenticated clients, so a successful response
// proves the node has wiped and rebooted into Maintenance Mode rather than still serving
// the previous cluster's API.
func (c *TalosNodeClient) WaitMaintenanceReady(ctx context.Context, addr string, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	pollInterval := c.MaintenancePollInterval
	if pollInterval <= 0 {
		pollInterval = 2 * time.Second
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var lastErr error
	for {
		err := c.probeMaintenanceOnce(waitCtx, addr)
		if err == nil {
			return nil
		}
		lastErr = err
		select {
		case <-waitCtx.Done():
			return fmt.Errorf("node %s did not enter Talos maintenance mode within %s: %w (last error: %w)", addr, timeout, waitCtx.Err(), lastErr)
		case <-time.After(pollInterval):
		}
	}
}

func (c *TalosNodeClient) probeMaintenanceOnce(ctx context.Context, addr string) error {
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	cli, err := c.dial(probeCtx, addr, true, nil)
	if err != nil {
		return fmt.Errorf("dial maintenance API: %w", err)
	}
	defer func() { _ = cli.Close() }()

	verResp, err := cli.Version(probeCtx)
	if err != nil {
		return fmt.Errorf("maintenance API Version check: %w", err)
	}
	if verResp == nil || len(verResp.GetMessages()) == 0 {
		return errors.New("maintenance API returned empty Version response")
	}
	return nil
}

func (c *TalosNodeClient) dial(ctx context.Context, addr string, insecure bool, talosConfigYAML []byte) (*talosclient.Client, error) {
	endpoint := normalizeEndpoint(addr)
	if insecure {
		return talosclient.New(ctx,
			talosclient.WithEndpoints(endpoint),
			talosclient.WithTLSConfig(&tls.Config{InsecureSkipVerify: true}), //nolint:gosec // Talos Maintenance Mode intentionally uses insecure TLS (S-0007 R1).
		)
	}
	cfg, err := clientconfig.FromBytes(talosConfigYAML)
	if err != nil {
		return nil, fmt.Errorf("parse ephemeral talosconfig: %w", err)
	}
	return talosclient.New(ctx,
		talosclient.WithEndpoints(endpoint),
		talosclient.WithConfig(cfg),
	)
}

// ApplyConfiguration implements TalosNodeClient.ApplyConfiguration.
func (c *TalosNodeClient) ApplyConfiguration(ctx context.Context, addr string, cfgYAML []byte, opts ApplyOptions) (*ApplyOutcome, error) {
	cli, err := c.dial(ctx, addr, opts.InsecureMaintenanceMode, opts.TalosConfigYAML)
	if err != nil {
		return nil, err
	}
	defer func() { _ = cli.Close() }()

	req := &talosmachine.ApplyConfigurationRequest{
		Data:   cfgYAML,
		Mode:   mapApplyMode(opts.Mode),
		DryRun: opts.DryRun,
	}
	if opts.TryTimeout > 0 {
		req.TryModeTimeout = durationpb.New(opts.TryTimeout)
	}
	resp, err := cli.ApplyConfiguration(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("talos ApplyConfiguration(%s): %w", addr, err)
	}
	outcome := &ApplyOutcome{}
	if resp != nil && len(resp.Messages) > 0 {
		msg := resp.Messages[0]
		outcome.Message = msg.GetModeDetails()
		outcome.RebootRequired = applyRequiresReboot(msg.GetMode(), outcome.Message)
	}
	return outcome, nil
}

// Bootstrap implements TalosNodeClient.Bootstrap.
func (c *TalosNodeClient) Bootstrap(ctx context.Context, addr string, talosConfigYAML []byte) error {
	cli, err := c.dial(ctx, addr, false, talosConfigYAML)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()
	return cli.Bootstrap(ctx, &talosmachine.BootstrapRequest{})
}

// EtcdLeave implements TalosNodeClient.EtcdLeave.
func (c *TalosNodeClient) EtcdLeave(ctx context.Context, addr string, talosConfigYAML []byte) error {
	cli, err := c.dial(ctx, addr, false, talosConfigYAML)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()
	return cli.EtcdLeaveCluster(ctx, &talosmachine.EtcdLeaveClusterRequest{})
}

// Reset implements TalosNodeClient.Reset.
func (c *TalosNodeClient) Reset(ctx context.Context, addr string, talosConfigYAML []byte, graceful bool) error {
	cli, err := c.dial(ctx, addr, false, talosConfigYAML)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()
	return cli.Reset(ctx, graceful, true)
}

// Upgrade implements TalosNodeClient.Upgrade.
func (c *TalosNodeClient) Upgrade(ctx context.Context, addr string, talosConfigYAML []byte, installerImage string) error {
	cli, err := c.dial(ctx, addr, false, talosConfigYAML)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()
	//nolint:staticcheck // Use legacy machine Upgrade RPC for compatibility across Talos v1.x nodes.
	_, err = cli.Upgrade(ctx, installerImage, false, false)
	return err
}

// HealthCheck implements TalosNodeClient.HealthCheck.
func (c *TalosNodeClient) HealthCheck(ctx context.Context, addr string, talosConfigYAML []byte) error {
	cli, err := c.dial(ctx, addr, false, talosConfigYAML)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()
	_, err = cli.Version(ctx)
	return err
}

// VerifyEtcdQuorumForDisruption checks cluster-wide etcd voting-member health and
// verifies that taking the target control-plane node offline will still preserve etcd
// quorum (healthyVoters - 1 >= quorum for multi-voter clusters, rejecting 2-voter and
// degraded 3+/5+ clusters before issuing any disruptive upgrade).
func (c *TalosNodeClient) VerifyEtcdQuorumForDisruption(ctx context.Context, addr string, talosConfigYAML []byte, controlPlaneAddrs []string) error {
	cli, err := c.dial(ctx, addr, false, talosConfigYAML)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()

	members, statuses, targetStatus, alarms, err := c.collectEtcdHealth(ctx, cli, addr, talosConfigYAML, controlPlaneAddrs)
	if err != nil {
		return err
	}
	return validateEtcdQuorum(members, statuses, targetStatus, alarms, true)
}

func (c *TalosNodeClient) collectEtcdHealth(
	ctx context.Context,
	cli *talosclient.Client,
	addr string,
	talosConfigYAML []byte,
	controlPlaneAddrs []string,
) ([]*talosmachine.EtcdMember, []*talosmachine.EtcdMemberStatus, *talosmachine.EtcdMemberStatus, []*talosmachine.EtcdMemberAlarm, error) {
	membersResp, err := cli.EtcdMemberList(ctx, &talosmachine.EtcdMemberListRequest{})
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("etcd member list: %w", err)
	}
	var etcdMembers []*talosmachine.EtcdMember
	for _, msg := range membersResp.GetMessages() {
		etcdMembers = append(etcdMembers, msg.GetMembers()...)
	}

	alarmResp, err := cli.EtcdAlarmList(ctx)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("etcd alarm list: %w", err)
	}
	var etcdAlarms []*talosmachine.EtcdMemberAlarm
	for _, msg := range alarmResp.GetMessages() {
		etcdAlarms = append(etcdAlarms, msg.GetMemberAlarms()...)
	}

	statusResp, err := cli.EtcdStatus(ctx)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("etcd status check on %s: %w", addr, err)
	}
	var etcdStatuses []*talosmachine.EtcdMemberStatus
	var targetStatus *talosmachine.EtcdMemberStatus
	for _, msg := range statusResp.GetMessages() {
		if st := msg.GetMemberStatus(); st != nil {
			if targetStatus == nil {
				targetStatus = st
			}
			etcdStatuses = append(etcdStatuses, st)
		}
	}

	// Query remaining control-plane endpoints so we establish cluster-wide healthy
	// voting member count rather than trusting only the local member's status.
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

		peerCtx, peerCancel := context.WithTimeout(ctx, 5*time.Second)
		peerCli, dialErr := c.dial(peerCtx, cpAddr, false, talosConfigYAML)
		if dialErr != nil {
			peerCancel()
			continue
		}
		if peerStatus, sErr := peerCli.EtcdStatus(peerCtx); sErr == nil {
			for _, msg := range peerStatus.GetMessages() {
				if st := msg.GetMemberStatus(); st != nil {
					etcdStatuses = append(etcdStatuses, st)
				}
			}
		}
		if peerAlarms, aErr := peerCli.EtcdAlarmList(peerCtx); aErr == nil {
			for _, msg := range peerAlarms.GetMessages() {
				etcdAlarms = append(etcdAlarms, msg.GetMemberAlarms()...)
			}
		}
		_ = peerCli.Close()
		peerCancel()
	}
	return etcdMembers, etcdStatuses, targetStatus, etcdAlarms, nil
}

// VerifyNodeUpgrade polls the upgraded node until it reports targetVersion, required Talos
// services are affirmatively Running and Healthy, and (for control-plane nodes) etcd has
// zero active alarms, a consistent leader, the upgraded node itself is a healthy voting
// member, and enough healthy voting members remain to tolerate taking the next control-plane
// node offline.
func (c *TalosNodeClient) VerifyNodeUpgrade(ctx context.Context, addr string, talosConfigYAML []byte, targetVersion string, checkEtcdQuorum bool, controlPlaneAddrs []string, remainingCPUpgrades int) (string, error) {
	pollInterval := c.UpgradePollInterval
	if pollInterval <= 0 {
		pollInterval = 5 * time.Second
	}
	timeout := c.UpgradeVerifyTimeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	wantNorm := normalizeVersion(targetVersion)
	var lastErr error
	for {
		obsVer, err := c.checkUpgradeOnce(waitCtx, addr, talosConfigYAML, wantNorm, checkEtcdQuorum, controlPlaneAddrs, remainingCPUpgrades)
		if err == nil {
			return obsVer, nil
		}
		lastErr = err
		select {
		case <-waitCtx.Done():
			return "", fmt.Errorf("node %s did not reach healthy %s within %s: %w (last error: %w)", addr, targetVersion, timeout, waitCtx.Err(), lastErr)
		case <-time.After(pollInterval):
		}
	}
}

func (c *TalosNodeClient) checkUpgradeOnce(ctx context.Context, addr string, talosConfigYAML []byte, wantNorm string, checkEtcdQuorum bool, controlPlaneAddrs []string, remainingCPUpgrades int) (string, error) {
	cli, err := c.dial(ctx, addr, false, talosConfigYAML)
	if err != nil {
		return "", err
	}
	defer func() { _ = cli.Close() }()

	verResp, err := cli.Version(ctx)
	if err != nil {
		return "", fmt.Errorf("version check: %w", err)
	}
	if verResp == nil || len(verResp.GetMessages()) == 0 {
		return "", errors.New("empty version response from node")
	}
	obsTag := verResp.GetMessages()[0].GetVersion().GetTag()

	svcResp, err := cli.ServiceList(ctx)
	if err != nil {
		return "", fmt.Errorf("service health check: %w", err)
	}
	var services []*talosmachine.ServiceInfo
	for _, msg := range svcResp.GetMessages() {
		services = append(services, msg.GetServices()...)
	}

	var (
		etcdMembers    []*talosmachine.EtcdMember
		etcdStatuses   []*talosmachine.EtcdMemberStatus
		etcdAlarms     []*talosmachine.EtcdMemberAlarm
		upgradedStatus *talosmachine.EtcdMemberStatus
	)

	if checkEtcdQuorum {
		etcdMembers, etcdStatuses, upgradedStatus, etcdAlarms, err = c.collectEtcdHealth(ctx, cli, addr, talosConfigYAML, controlPlaneAddrs)
		if err != nil {
			return "", err
		}
	}

	if err := validateUpgradeHealth(obsTag, wantNorm, services, etcdMembers, etcdStatuses, upgradedStatus, etcdAlarms, checkEtcdQuorum, remainingCPUpgrades); err != nil {
		return "", err
	}
	return obsTag, nil
}

// validateUpgradeHealth enforces affirmative target version, required Talos service
// readiness, and (for control-plane upgrades) cluster-wide etcd voting-member quorum
// safety before advancing to the next node.
func validateUpgradeHealth(
	obsTag string,
	wantNorm string,
	services []*talosmachine.ServiceInfo,
	etcdMembers []*talosmachine.EtcdMember,
	etcdStatuses []*talosmachine.EtcdMemberStatus,
	upgradedStatus *talosmachine.EtcdMemberStatus,
	etcdAlarms []*talosmachine.EtcdMemberAlarm,
	checkEtcdQuorum bool,
	remainingCPUpgrades int,
) error {
	if strings.TrimSpace(obsTag) == "" {
		return errors.New("node reported empty version tag")
	}
	if wantNorm != "" && normalizeVersion(obsTag) != wantNorm {
		return fmt.Errorf("node still running %q, waiting for %q", obsTag, wantNorm)
	}

	svcByID := make(map[string]*talosmachine.ServiceInfo, len(services))
	for _, svc := range services {
		if svc != nil {
			svcByID[svc.GetId()] = svc
		}
	}
	requiredServices := []string{"apid", "machined"}
	if checkEtcdQuorum {
		requiredServices = append(requiredServices, "etcd")
	}
	for _, id := range requiredServices {
		svc, ok := svcByID[id]
		if !ok || svc == nil {
			return fmt.Errorf("required talos service %s missing from service list", id)
		}
		if !strings.EqualFold(svc.GetState(), "Running") {
			return fmt.Errorf("talos service %s is in state %q (expected Running)", id, svc.GetState())
		}
		if svc.GetHealth() == nil {
			return fmt.Errorf("talos service %s missing health status", id)
		}
		if svc.GetHealth().GetUnknown() {
			return fmt.Errorf("talos service %s health is unknown", id)
		}
		if !svc.GetHealth().GetHealthy() {
			return fmt.Errorf("talos service %s unhealthy: %s", id, svc.GetHealth().GetLastMessage())
		}
	}

	if !checkEtcdQuorum {
		return nil
	}
	return validateEtcdQuorum(etcdMembers, etcdStatuses, upgradedStatus, etcdAlarms, remainingCPUpgrades > 0)
}

func validateEtcdQuorum(
	etcdMembers []*talosmachine.EtcdMember,
	etcdStatuses []*talosmachine.EtcdMemberStatus,
	targetStatus *talosmachine.EtcdMemberStatus,
	etcdAlarms []*talosmachine.EtcdMemberAlarm,
	requireDisruptionMargin bool,
) error {
	votingMembers := make(map[uint64]struct{}, len(etcdMembers))
	for _, m := range etcdMembers {
		if m != nil && !m.GetIsLearner() && m.GetId() != 0 {
			votingMembers[m.GetId()] = struct{}{}
		}
	}
	totalVoters := len(votingMembers)
	if totalVoters == 0 {
		return errors.New("etcd reports zero voting members")
	}

	for _, alarm := range etcdAlarms {
		if alarm != nil && alarm.GetAlarm() != talosmachine.EtcdMemberAlarm_NONE {
			return fmt.Errorf("etcd member %x has active alarm %s", alarm.GetMemberId(), alarm.GetAlarm().String())
		}
	}

	if targetStatus == nil {
		return errors.New("target control-plane node returned empty etcd status")
	}
	if targetStatus.GetIsLearner() {
		return errors.New("target control-plane node is still an etcd learner")
	}
	if _, ok := votingMembers[targetStatus.GetMemberId()]; !ok {
		return fmt.Errorf("target control-plane node etcd member %x not found in voting membership", targetStatus.GetMemberId())
	}
	if len(targetStatus.GetErrors()) > 0 {
		return fmt.Errorf("target control-plane node etcd reports errors: %s", strings.Join(targetStatus.GetErrors(), "; "))
	}
	if targetStatus.GetLeader() == 0 {
		return errors.New("target control-plane node etcd reports no active leader")
	}

	healthyVoters := make(map[uint64]struct{}, totalVoters)
	var leaderID uint64
	for _, st := range etcdStatuses {
		if st == nil || st.GetIsLearner() || st.GetMemberId() == 0 {
			continue
		}
		if _, isVoter := votingMembers[st.GetMemberId()]; !isVoter {
			continue
		}
		if len(st.GetErrors()) > 0 {
			return fmt.Errorf("etcd voting member %x reports errors: %s", st.GetMemberId(), strings.Join(st.GetErrors(), "; "))
		}
		if st.GetLeader() == 0 {
			continue
		}
		if _, leaderIsVoter := votingMembers[st.GetLeader()]; !leaderIsVoter {
			return fmt.Errorf("etcd voting member %x reports unknown leader %x", st.GetMemberId(), st.GetLeader())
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
		return fmt.Errorf("target control-plane node etcd member %x is not healthy", targetStatus.GetMemberId())
	}

	quorum := totalVoters/2 + 1
	healthyCount := len(healthyVoters)
	if healthyCount < quorum {
		return fmt.Errorf("etcd quorum not met: %d/%d healthy voting members (need >= %d)", healthyCount, totalVoters, quorum)
	}
	// When taking a control-plane node offline in any multi-voter cluster (including a 2-voter
	// cluster where quorum=2), verify that healthyCount-1 still preserves quorum.
	if requireDisruptionMargin && totalVoters > 1 && healthyCount-1 < quorum {
		return fmt.Errorf("insufficient etcd quorum margin to disrupt control-plane node: %d/%d healthy voting members (taking a voter offline leaves %d < quorum %d)", healthyCount, totalVoters, healthyCount-1, quorum)
	}
	return nil
}

// UpgradeKubernetes executes the Talos Kubernetes upgrade workflow directly in memory using
// the official Talos Go SDK (pkg/cluster/kubernetes.Upgrade) with no external CLI dependency
// or credential files written to disk (S-0008 R3).
func (c *TalosNodeClient) UpgradeKubernetes(ctx context.Context, addr string, talosConfigYAML []byte, targetVersion string, dryRun bool) error {
	if c.K8sUpgrader != nil {
		return c.K8sUpgrader(ctx, addr, talosConfigYAML, targetVersion, dryRun)
	}
	if strings.TrimSpace(addr) == "" {
		return errors.New("control-plane management address is required for UpgradeKubernetes")
	}
	if strings.TrimSpace(targetVersion) == "" {
		return errors.New("target Kubernetes version is required for UpgradeKubernetes")
	}
	cfg, err := clientconfig.FromBytes(talosConfigYAML)
	if err != nil {
		return fmt.Errorf("parse ephemeral talosconfig: %w", err)
	}
	cli, err := talosclient.New(ctx,
		talosclient.WithEndpoints(normalizeEndpoint(addr)),
		talosclient.WithConfig(cfg),
	)
	if err != nil {
		return fmt.Errorf("connect talos client for UpgradeKubernetes(%s): %w", addr, err)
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

// applyRequiresReboot interprets a Talos ApplyConfiguration (or DryRun) response. Talos v1.14 resolves
// AUTO to NO_REBOOT and reports "Applied configuration without a reboot" (prefixed by "Dry run summary:"
// for dry runs), so the mere word "reboot" must not be read as a reboot requirement.
func applyRequiresReboot(mode talosmachine.ApplyConfigurationRequest_Mode, details string) bool {
	//nolint:staticcheck // Retain compatibility with Talos apply modes that explicitly report REBOOT.
	if mode == talosmachine.ApplyConfigurationRequest_REBOOT || mode == talosmachine.ApplyConfigurationRequest_STAGED {
		return true
	}
	d := strings.ToLower(details)
	if strings.Contains(d, "without a reboot") {
		return false
	}
	return strings.Contains(d, "reboot")
}

func normalizeVersion(v string) string {
	return strings.TrimPrefix(strings.TrimSpace(v), "v")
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
