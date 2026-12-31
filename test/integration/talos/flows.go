//go:build integration

package talos

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	talosclient "github.com/siderolabs/talos/pkg/machinery/client"
	clientconfig "github.com/siderolabs/talos/pkg/machinery/client/config"
	"google.golang.org/protobuf/types/known/durationpb"
	"gopkg.in/yaml.v3"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/internal/plugin"
	"github.com/dusto/sigils/internal/store"
)

// WriteStaticInventory writes a StaticFileEnricher inventory (keyed by machine name) and returns its path.
func WriteStaticInventory(t testing.TB, records map[string]plugin.StaticFileRecord) string {
	t.Helper()
	raw, err := yaml.Marshal(records)
	if err != nil {
		t.Fatalf("marshal static inventory: %v", err)
	}
	path := filepath.Join(t.TempDir(), "inventory.yaml")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write static inventory: %v", err)
	}
	return path
}

// ContainerRecord is the baseline enrichment record for a live Talos container: it supplies the
// host-reachable management address, provider identity, facts, and the sigils.io/runtime label
// that selects the container-compat patch.
func ContainerRecord(e *Env, n *Node, topologyPath string, facts map[string]any) plugin.StaticFileRecord {
	f := map[string]any{"platform": "container", "runtime_cli": e.RT.Bin, "bridge_ip": n.BridgeIP}
	for k, v := range facts {
		f[k] = v
	}
	return plugin.StaticFileRecord{
		Identifiers:       []store.MachineIdentifier{{Kind: "provider_id", Value: "container://" + n.Container}},
		Facts:             f,
		TopologyPath:      topologyPath,
		SuggestedLabels:   map[string]string{RuntimeLabel: RuntimeValue},
		ManagementAddress: n.MgmtAddr,
	}
}

// ContainerCompatPatch is bound by label_selector (sigils.io/runtime=container) rather than being
// hardcoded in Sigils core, keeping core provider-agnostic (S-0004 R1). It targets the Talos v1.14+
// multi-doc Kubernetes config: kubelet settings live in KubeletConfig and apiserver SANs in
// KubeAPIServerConfig (setting the legacy v1alpha1 .machine.kubelet fails render validation).
//
// failSwapOn=false lets kubelet start on hosts with swap (Linux laptops, WSL2, Docker Desktop VMs).
// In portmap mode host-side clients dial 127.0.0.1:<mapped-port>, so 127.0.0.1 must be in the apid
// and kube-apiserver certificate SANs.
func ContainerCompatPatch(mode string) string {
	var b strings.Builder
	if mode == NetworkModePortmap {
		b.WriteString("machine:\n  certSANs:\n    - 127.0.0.1\n---\n")
		b.WriteString("apiVersion: v1alpha1\nkind: KubeAPIServerConfig\ncertExtraSANs:\n  - 127.0.0.1\n---\n")
	}
	b.WriteString("apiVersion: v1alpha1\nkind: KubeletConfig\nconfig:\n  failSwapOn: false\n")
	return b.String()
}

// BindContainerCompatPatch creates the container-compat patch with a global label_selector binding.
func BindContainerCompatPatch(ctx context.Context, t testing.TB, s *Sigils, mode string) {
	t.Helper()
	p, err := s.Patches.CreatePatch(ctx, connect.NewRequest(&sigilsv1.CreatePatchRequest{
		Name:        "00-container-compat",
		Description: "Talos PLATFORM=container host compatibility (swap, loopback SANs in portmap mode)",
		Format:      "strategic",
		RenderMode:  "static",
		Stage:       "all",
		Content:     ContainerCompatPatch(mode),
	}))
	if err != nil {
		t.Fatalf("CreatePatch container-compat: %v", err)
	}
	if _, err := s.Patches.CreatePatchBinding(ctx, connect.NewRequest(&sigilsv1.CreatePatchBindingRequest{
		PatchId:   p.Msg.GetPatch().GetId(),
		ScopeKind: "label_selector",
		Selector:  map[string]string{RuntimeLabel: RuntimeValue},
		Priority:  1,
	})); err != nil {
		t.Fatalf("CreatePatchBinding container-compat: %v", err)
	}
}

// MintTalosConfig mints a short-lived talosconfig via CredentialService (S-0002 R4, S-0009 R2).
func (s *Sigils) MintTalosConfig(ctx context.Context, t testing.TB, clusterID string, roles []string, endpoints ...string) []byte {
	t.Helper()
	resp, err := s.Credentials.MintTalosConfig(ctx, connect.NewRequest(&sigilsv1.MintTalosConfigRequest{
		ClusterId: clusterID,
		Roles:     roles,
		Ttl:       durationpb.New(15 * time.Minute),
		Endpoints: endpoints,
	}))
	if err != nil {
		t.Fatalf("MintTalosConfig(%v): %v", roles, err)
	}
	return resp.Msg.GetTalosconfigYaml()
}

// MintKube mints a short-lived client-certificate kubeconfig and returns a client for it.
func (s *Sigils) MintKube(ctx context.Context, t testing.TB, clusterID string, groups ...string) *KubeClient {
	t.Helper()
	resp, err := s.Credentials.MintKubeconfig(ctx, connect.NewRequest(&sigilsv1.MintKubeconfigRequest{
		ClusterId: clusterID,
		Groups:    groups,
		Ttl:       durationpb.New(15 * time.Minute),
	}))
	if err != nil {
		t.Fatalf("MintKubeconfig(%v): %v", groups, err)
	}
	kc, err := NewKubeClient(resp.Msg.GetData())
	if err != nil {
		t.Fatalf("NewKubeClient: %v", err)
	}
	return kc
}

// DialTalos dials a node's apid with a minted talosconfig.
func DialTalos(ctx context.Context, talosconfigYAML []byte, mgmtAddr string) (*talosclient.Client, error) {
	cfg, err := clientconfig.FromBytes(talosconfigYAML)
	if err != nil {
		return nil, err
	}
	return talosclient.New(ctx, talosclient.WithConfig(cfg), talosclient.WithEndpoints(apidEndpoint(mgmtAddr)))
}

func apidEndpoint(addr string) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return net.JoinHostPort(addr, "50000")
}

// WaitTalosAPI waits until a configured node serves mTLS apid with the cluster's credentials.
func WaitTalosAPI(ctx context.Context, t testing.TB, talosconfigYAML []byte, n *Node, timeout time.Duration) {
	t.Helper()
	start := time.Now()
	deadline := start.Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		lastErr = func() error {
			cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			cli, err := DialTalos(cctx, talosconfigYAML, n.MgmtAddr)
			if err != nil {
				return err
			}
			defer func() { _ = cli.Close() }()
			_, err = cli.Version(cctx)
			return err
		}()
		if lastErr == nil {
			t.Logf("%s configured apid (mTLS) ready after %s", n.Name, time.Since(start).Round(time.Second))
			return
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatalf("%s apid did not accept cluster mTLS credentials within %s: %v", n.Name, timeout, lastErr)
}

// BootstrapCluster runs OperationsService.BootstrapCluster, retrying while etcd is still
// preparing (Talos rejects bootstrap until the etcd service is waiting for it).
func (s *Sigils) BootstrapCluster(ctx context.Context, t testing.TB, clusterID, machineID string, timeout time.Duration) *sigilsv1.Operation {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for attempt := 1; ; attempt++ {
		resp, err := s.Operations.BootstrapCluster(ctx, connect.NewRequest(&sigilsv1.BootstrapClusterRequest{
			ClusterId: clusterID,
			MachineId: machineID,
		}))
		if err != nil {
			t.Fatalf("BootstrapCluster: %v", err)
		}
		op := s.WaitOperation(ctx, t, resp.Msg.GetOperation().GetId(), 2*time.Minute)
		if op.GetStatus() == "SUCCEEDED" {
			t.Logf("BootstrapCluster succeeded on attempt %d", attempt)
			return op
		}
		if time.Now().After(deadline) || !retryableBootstrapErr(op.GetErrorMessage()) {
			t.Fatalf("BootstrapCluster attempt %d finished %s: %s", attempt, op.GetStatus(), op.GetErrorMessage())
		}
		t.Logf("BootstrapCluster attempt %d not ready yet: %s", attempt, op.GetErrorMessage())
		time.Sleep(5 * time.Second)
	}
}

func retryableBootstrapErr(msg string) bool {
	msg = strings.ToLower(msg)
	if strings.Contains(msg, "already") {
		return false
	}
	for _, s := range []string{"unavailable", "not ready", "connection refused", "deadline exceeded", "etcd", "preparing", "eof"} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}
