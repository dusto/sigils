//go:build integration

package talos

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/dusto/sigils/internal/reconcile/local"
)

// Talos ports.
const (
	ApidPort       = 50000
	KubeAPIPort    = 6443
	ProviderType   = "container"
	RuntimeLabel   = "sigils.io/runtime"
	RuntimeValue   = "container"
	NodeDomain     = "it.sigils.test"
	maintenanceTTL = 3 * time.Minute
)

// Env is one isolated live-Talos run: a per-run bridge network plus the Talos containers on it.
type Env struct {
	T       testing.TB
	Cfg     Config
	RT      *ContainerRuntime
	Mode    string // NetworkModeBridge | NetworkModePortmap
	RunID   string
	Network string
	Started time.Time

	mu    sync.Mutex
	nodes []*Node
	bench *benchSampler
}

// Node is one live Talos container.
type Node struct {
	Name      string // short machine name, e.g. "cp-1"
	FQDN      string
	Role      string // "controlplane" | "worker"
	Container string
	// BridgeIP is the container's address on the per-run bridge network (node <-> node traffic).
	BridgeIP string
	// MgmtAddr is the host-reachable apid address Sigils dials: "<bridge-ip>" (bridge mode)
	// or "127.0.0.1:<mapped-50000>" (portmap mode).
	MgmtAddr string
	// KubeHostAddr is the host-reachable kube-apiserver "host:port" (control planes only).
	KubeHostAddr string
}

// NodeSpec requests one Talos container.
type NodeSpec struct {
	Name string
	Role string
	// UserData optionally injects a Stage-1 machine config via USERDATA (S-0006 R3); when empty the
	// node boots into Talos Maintenance Mode (S-0007 R1, R2).
	UserData []byte
	// Hostname overrides the boot hostname (default: the container name, so a short node name
	// proves Sigils' HostnameConfig applied). Coarse Stage-1 configs carry no per-machine
	// hostname, so USERDATA nodes model a cloud instance whose hostname comes from metadata.
	Hostname string
}

// NewEnv detects the container runtime, runs preflight checks, creates the per-run network,
// and registers cleanup (diagnostics on failure, then removal unless SIGILS_IT_KEEP_ON_FAIL=1).
func NewEnv(t testing.TB, cfg Config) *Env {
	t.Helper()
	rt := DetectRuntime(t, cfg.ContainerCLI)
	rt.Preflight(t)
	e := &Env{
		T:       t,
		Cfg:     cfg,
		RT:      rt,
		Mode:    rt.ResolveNetworkMode(cfg.NetworkMode),
		RunID:   newRunID(),
		Started: time.Now(),
	}
	e.Network = "sigils-it-" + e.RunID
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := rt.CreateNetwork(ctx, e.Network, e.RunID); err != nil {
		t.Fatalf("create network: %v", err)
	}
	t.Logf("live Talos run %s: runtime=%s rootless=%v network-mode=%s image=%s", e.RunID, rt.Bin, rt.Rootless, e.Mode, cfg.Image)
	// Register cleanup before startBench: its SIGILS_IT_BENCH_FILE preflight can Fatalf, and the
	// per-run network created above must still be swept.
	t.Cleanup(e.cleanup)
	e.startBench()
	return e
}

func newRunID() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Launch starts Talos containers in parallel and resolves their addresses.
func (e *Env) Launch(ctx context.Context, specs ...NodeSpec) []*Node {
	e.T.Helper()
	nodes := make([]*Node, len(specs))
	g, gctx := errgroup.WithContext(ctx)
	for i, spec := range specs {
		g.Go(func() error {
			n, err := e.launchOne(gctx, spec)
			if err != nil {
				return fmt.Errorf("launch %s: %w", spec.Name, err)
			}
			nodes[i] = n
			return nil
		})
	}
	err := g.Wait()
	e.mu.Lock()
	for _, n := range nodes {
		if n != nil {
			e.nodes = append(e.nodes, n)
		}
	}
	e.mu.Unlock()
	if err != nil {
		e.T.Fatal(err)
	}
	return nodes
}

func (e *Env) launchOne(ctx context.Context, spec NodeSpec) (*Node, error) {
	n := &Node{
		Name:      spec.Name,
		FQDN:      spec.Name + "." + NodeDomain,
		Role:      spec.Role,
		Container: "sigils-it-" + e.RunID + "-" + spec.Name,
	}
	hostname := spec.Hostname
	if hostname == "" {
		hostname = n.Container
	}
	cs := ContainerSpec{
		Name:     n.Container,
		Hostname: hostname,
		Network:  e.Network,
		Image:    e.Cfg.Image,
		RunID:    e.RunID,
		Labels:   map[string]string{"sigils.io/it-node": spec.Name, "sigils.io/it-role": spec.Role},
	}
	if len(spec.UserData) > 0 {
		cs.Env = map[string]string{"USERDATA": base64.StdEncoding.EncodeToString(spec.UserData)}
	}
	if e.Mode == NetworkModePortmap {
		cs.PublishPorts = []int{ApidPort}
		if spec.Role == "controlplane" {
			cs.PublishPorts = append(cs.PublishPorts, KubeAPIPort)
		}
	}
	if _, err := e.RT.RunTalos(ctx, cs); err != nil {
		return nil, err
	}
	ip, err := e.RT.ContainerIP(ctx, n.Container, e.Network)
	if err != nil {
		return n, err
	}
	n.BridgeIP = ip
	switch e.Mode {
	case NetworkModePortmap:
		p, err := e.RT.HostPort(ctx, n.Container, ApidPort)
		if err != nil {
			return n, err
		}
		n.MgmtAddr = net.JoinHostPort("127.0.0.1", p)
		if spec.Role == "controlplane" {
			kp, err := e.RT.HostPort(ctx, n.Container, KubeAPIPort)
			if err != nil {
				return n, err
			}
			n.KubeHostAddr = net.JoinHostPort("127.0.0.1", kp)
		}
	default:
		n.MgmtAddr = ip
		if spec.Role == "controlplane" {
			n.KubeHostAddr = net.JoinHostPort(ip, fmt.Sprint(KubeAPIPort))
		}
	}
	return n, nil
}

// WaitMaintenance blocks until every node answers the unauthenticated Maintenance Mode API.
func (e *Env) WaitMaintenance(ctx context.Context, nodes ...*Node) {
	e.T.Helper()
	cli := local.NewTalosNodeClient()
	cli.MaintenancePollInterval = time.Second
	g, gctx := errgroup.WithContext(ctx)
	for _, n := range nodes {
		g.Go(func() error {
			start := time.Now()
			if err := cli.WaitMaintenanceReady(gctx, n.MgmtAddr, maintenanceTTL); err != nil {
				return fmt.Errorf("%s: %w", n.Name, err)
			}
			e.T.Logf("%s maintenance mode ready at %s after %s", n.Name, n.MgmtAddr, time.Since(start).Round(time.Second))
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		e.T.Fatal(err)
	}
}

// ClusterEndpoint is the in-network Kubernetes endpoint every node (including workers) reaches
// over the bridge network, regardless of network mode.
func ClusterEndpoint(cp *Node) string {
	return "https://" + net.JoinHostPort(cp.BridgeIP, fmt.Sprint(KubeAPIPort))
}

// KubeServerURL is the host-reachable kube-apiserver URL used for minted kubeconfigs
// (Cluster.KubeconfigAuth.ServerURL in portmap mode).
func KubeServerURL(cp *Node) string { return "https://" + cp.KubeHostAddr }

// Nodes returns every node launched in this run.
func (e *Env) Nodes() []*Node {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]*Node(nil), e.nodes...)
}

// LogStats records a one-shot resource snapshot (Slice 4 local benchmarking input).
func (e *Env) LogStats(ctx context.Context, phase string) {
	e.markPhase(phase)
	nodes := e.Nodes()
	if len(nodes) == 0 {
		return
	}
	names := make([]string, 0, len(nodes))
	for _, n := range nodes {
		names = append(names, n.Container)
	}
	sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := e.RT.Stats(sctx, names...)
	if err != nil {
		e.T.Logf("[%s +%s] stats unavailable: %v", phase, time.Since(e.Started).Round(time.Second), err)
		return
	}
	e.T.Logf("[%s +%s] container stats:\n%s", phase, time.Since(e.Started).Round(time.Second), strings.TrimSpace(out))
}

func (e *Env) cleanup() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	e.finishBench(ctx)
	if e.T.Failed() {
		for _, n := range e.Nodes() {
			logs, err := e.RT.Logs(ctx, n.Container, 150)
			if err != nil {
				e.T.Logf("logs %s: %v", n.Container, err)
			}
			e.T.Logf("==== %s (%s, %s) last log lines ====\n%s", n.Name, n.Container, n.MgmtAddr, logs)
		}
		if e.Cfg.KeepOnFail {
			e.T.Logf("SIGILS_IT_KEEP_ON_FAIL=1: keeping containers/network for run %s (clean up with: %s rm -fv $(%s ps -aq --filter label=%s=%s); %s network rm %s)",
				e.RunID, e.RT.Bin, e.RT.Bin, RunLabel, e.RunID, e.RT.Bin, e.Network)
			return
		}
	}
	if err := e.RT.SweepRun(ctx, e.RunID); err != nil {
		e.T.Logf("sweep run %s: %v", e.RunID, err)
	}
}
