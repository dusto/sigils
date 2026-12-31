//go:build integration

package talos

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	talosmachine "github.com/siderolabs/talos/pkg/machinery/api/machine"
	talosclient "github.com/siderolabs/talos/pkg/machinery/client"
	clientconfig "github.com/siderolabs/talos/pkg/machinery/client/config"
	"golang.org/x/sync/errgroup"
	"google.golang.org/protobuf/types/known/durationpb"
	"gopkg.in/yaml.v3"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/internal/inventory"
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
// multi-doc Kubernetes config: kubelet settings live in KubeletConfig (setting the legacy v1alpha1
// .machine.kubelet fails render validation).
//
// failSwapOn=false lets kubelet start on hosts with swap (Linux laptops, WSL2, Docker Desktop VMs).
// In portmap mode host-side clients dial 127.0.0.1:<mapped-port>, so 127.0.0.1 must be in the apid
// certificate SANs (all nodes) and the kube-apiserver SANs (ContainerAPIServerCompatPatch).
func ContainerCompatPatch(mode string) string {
	var b strings.Builder
	if mode == NetworkModePortmap {
		b.WriteString("machine:\n  certSANs:\n    - 127.0.0.1\n---\n")
	}
	b.WriteString("apiVersion: v1alpha1\nkind: KubeletConfig\nconfig:\n  failSwapOn: false\n")
	return b.String()
}

// ContainerAPIServerCompatPatch adds 127.0.0.1 to the kube-apiserver SANs in portmap mode. Talos only
// allows KubeAPIServerConfig on control planes, so it is bound with target_role=controlplane.
const ContainerAPIServerCompatPatch = "apiVersion: v1alpha1\nkind: KubeAPIServerConfig\ncertExtraSANs:\n  - 127.0.0.1\n"

// BindContainerCompatPatch creates the container-compat patch(es) with global label_selector bindings.
func BindContainerCompatPatch(ctx context.Context, t testing.TB, s *Sigils, mode string) {
	t.Helper()
	patches := []struct{ name, description, content, role string }{
		{"00-container-compat", "Talos PLATFORM=container host compatibility (swap, loopback apid SAN in portmap mode)", ContainerCompatPatch(mode), ""},
	}
	if mode == NetworkModePortmap {
		patches = append(patches, struct{ name, description, content, role string }{
			"01-container-compat-apiserver", "Loopback kube-apiserver SAN for portmap mode", ContainerAPIServerCompatPatch, "controlplane",
		})
	}
	for _, cp := range patches {
		p, err := s.Patches.CreatePatch(ctx, connect.NewRequest(&sigilsv1.CreatePatchRequest{
			Name:        cp.name,
			Description: cp.description,
			Format:      "strategic",
			RenderMode:  "static",
			Stage:       "all",
			Content:     cp.content,
		}))
		if err != nil {
			t.Fatalf("CreatePatch %s: %v", cp.name, err)
		}
		if _, err := s.Patches.CreatePatchBinding(ctx, connect.NewRequest(&sigilsv1.CreatePatchBindingRequest{
			PatchId:    p.Msg.GetPatch().GetId(),
			ScopeKind:  "label_selector",
			Selector:   map[string]string{RuntimeLabel: RuntimeValue},
			TargetRole: cp.role,
			Priority:   1,
		})); err != nil {
			t.Fatalf("CreatePatchBinding %s: %v", cp.name, err)
		}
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
		// Admin max is 1h; live waits (bootstrap + several Ready/label waits) can exceed 15m.
		Ttl: durationpb.New(time.Hour),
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
	for _, s := range []string{"unavailable", "not ready", "connection refused", "deadline exceeded", "etcd", "preparing", "eof", "not available yet"} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

// ApplyMaintenance pushes each machine's rendered config to its Maintenance Mode apid concurrently
// (one ApplyMachineConfig operation per machine, S-0007 R1) and fails unless every operation SUCCEEDED.
func (s *Sigils) ApplyMaintenance(ctx context.Context, t testing.TB, machineIDs ...string) {
	t.Helper()
	g, gctx := errgroup.WithContext(ctx)
	for _, id := range machineIDs {
		g.Go(func() error {
			resp, err := s.Operations.ApplyMachineConfig(gctx, connect.NewRequest(&sigilsv1.ApplyMachineConfigRequest{
				MachineId:               id,
				InsecureMaintenanceMode: true,
			}))
			if err != nil {
				return fmt.Errorf("ApplyMachineConfig(%s): %w", id, err)
			}
			op, err := s.AwaitOperation(gctx, resp.Msg.GetOperation().GetId(), 3*time.Minute)
			if err != nil {
				return err
			}
			if op.GetStatus() != "SUCCEEDED" {
				return fmt.Errorf("ApplyMachineConfig(%s) finished %s: %s", id, op.GetStatus(), op.GetErrorMessage())
			}
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		t.Fatal(err)
	}
}

// WaitReadyNodes waits until exactly the named Kubernetes nodes are registered and Ready.
func WaitReadyNodes(ctx context.Context, t testing.TB, kube *KubeClient, names []string, timeout time.Duration) []KubeNode {
	t.Helper()
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	nodes, err := kube.WaitNodes(ctx, timeout, func(ns []KubeNode) error {
		got := make([]string, 0, len(ns))
		var notReady []string
		for _, n := range ns {
			got = append(got, n.Name)
			if !n.Ready {
				notReady = append(notReady, n.Name)
			}
		}
		sort.Strings(got)
		if len(ns) != len(want) {
			return fmt.Errorf("want nodes %v, got %v", sortedKeys(want), got)
		}
		for _, n := range ns {
			if !want[n.Name] {
				return fmt.Errorf("unexpected node %q (want %v)", n.Name, sortedKeys(want))
			}
		}
		if len(notReady) > 0 {
			return fmt.Errorf("nodes not Ready: %v", notReady)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return nodes
}

// WaitNodeLabels waits until every named node carries the wanted labels (Talos applies
// KubeNodeConfig labels asynchronously after registration). A wanted value of "" asserts absence.
func WaitNodeLabels(ctx context.Context, t testing.TB, kube *KubeClient, want map[string]map[string]string, timeout time.Duration) []KubeNode {
	t.Helper()
	return waitNodeMeta(ctx, t, kube, "label", func(n KubeNode) map[string]string { return n.Labels }, want, timeout)
}

// WaitNodeAnnotations is WaitNodeLabels for v1.Node annotations (KubeNodeConfig.annotations).
func WaitNodeAnnotations(ctx context.Context, t testing.TB, kube *KubeClient, want map[string]map[string]string, timeout time.Duration) []KubeNode {
	t.Helper()
	return waitNodeMeta(ctx, t, kube, "annotation", func(n KubeNode) map[string]string { return n.Annotations }, want, timeout)
}

func waitNodeMeta(ctx context.Context, t testing.TB, kube *KubeClient, what string, field func(KubeNode) map[string]string, want map[string]map[string]string, timeout time.Duration) []KubeNode {
	t.Helper()
	nodes, err := kube.WaitNodes(ctx, timeout, func(ns []KubeNode) error {
		byName := map[string]KubeNode{}
		for _, n := range ns {
			byName[n.Name] = n
		}
		for name, kv := range want {
			n, ok := byName[name]
			if !ok {
				return fmt.Errorf("node %s not registered", name)
			}
			got := field(n)
			for k, v := range kv {
				g, present := got[k]
				if v == "" && present {
					return fmt.Errorf("node %s must not carry %s %s (=%q)", name, what, k, g)
				}
				if v != "" && g != v {
					return fmt.Errorf("node %s %s %s = %q, want %q (%ss=%v)", name, what, k, g, v, what, got)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return nodes
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// MetadataWebhook serves a cloud-metadata-style enrichment endpoint consumed by the built-in
// HTTPWebhookEnricher (S-0008 R2). respond returns nil for machines it does not know.
type MetadataWebhook struct {
	URL string

	mu    sync.Mutex
	calls []inventory.EnrichRequest
}

// NewMetadataWebhook starts an httptest server that requires the bearer token and answers with respond.
func NewMetadataWebhook(t testing.TB, token string, respond func(*inventory.EnrichRequest) *inventory.EnrichResponse) *MetadataWebhook {
	t.Helper()
	w := &MetadataWebhook{}
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(rw, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req inventory.EnrichRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(rw, err.Error(), http.StatusBadRequest)
			return
		}
		w.mu.Lock()
		w.calls = append(w.calls, req)
		w.mu.Unlock()
		resp := respond(&req)
		if resp == nil {
			resp = &inventory.EnrichResponse{}
		}
		rw.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(rw).Encode(resp)
	}))
	t.Cleanup(srv.Close)
	w.URL = srv.URL
	return w
}

// Calls returns the enrichment requests received so far.
func (w *MetadataWebhook) Calls() []inventory.EnrichRequest {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]inventory.EnrichRequest(nil), w.calls...)
}

// EtcdMembers lists etcd members as seen by node n.
func EtcdMembers(ctx context.Context, talosconfigYAML []byte, n *Node) ([]*talosmachine.EtcdMember, error) {
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cli, err := DialTalos(cctx, talosconfigYAML, n.MgmtAddr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = cli.Close() }()
	resp, err := cli.EtcdMemberList(cctx, &talosmachine.EtcdMemberListRequest{})
	if err != nil {
		return nil, err
	}
	var out []*talosmachine.EtcdMember
	for _, msg := range resp.GetMessages() {
		out = append(out, msg.GetMembers()...)
	}
	return out, nil
}
