package local

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"testing"

	pluginv1 "github.com/dusto/sigils/gen/proto/sigils/plugin/v1"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
)

type reprovisionClient struct {
	*fakeNodeClient
	vols        []SystemVolume
	wiped       []string
	insecureCfg bool
	version     string
}

func (c *reprovisionClient) SystemVolumes(context.Context, string, []byte) ([]SystemVolume, error) {
	return c.vols, nil
}

func (c *reprovisionClient) ResetSystemPartitions(_ context.Context, _ string, _ []byte, labels []string) error {
	c.wiped = append(c.wiped, labels...)
	return nil
}

func (c *reprovisionClient) ApplyConfiguration(_ context.Context, _ string, _ []byte, opts ApplyOptions) (*ApplyOutcome, error) {
	c.insecureCfg = opts.InsecureMaintenanceMode
	if opts.InsecureMaintenanceMode && len(c.wiped) > 0 {
		c.version = "v1.14.9" // the platform boot source served the target; the node installs it
	}
	return &ApplyOutcome{}, nil
}

func (c *reprovisionClient) VerifyNodeUpgrade(context.Context, string, []byte, string, bool, []string, int) (string, error) {
	return c.version, nil
}

func TestRunReprovision(t *testing.T) {
	ctx := context.Background()
	good := []SystemVolume{
		{ID: "STATE", Partition: true, Ready: true, ParentLocation: "/dev/sda"},
		{ID: "EPHEMERAL", Partition: true, Ready: true, ParentLocation: "/dev/sda"},
	}
	tests := []struct {
		name      string
		role      string
		vols      []SystemVolume
		wantErr   error
		wantWiped []string
	}{
		{name: "reinstalls a worker at the target", role: "worker", vols: good, wantWiped: []string{"STATE", "EPHEMERAL"}},
		{name: "an unexpected disk layout is refused before any wipe", role: "worker", vols: good[:1], wantErr: ErrReprovisionRefused},
		{name: "control planes are refused", role: "controlplane", vols: good, wantErr: ErrReprovisionRefused},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "reprov.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			km, _ := sigilscrypto.NewEphemeralKeyManager()
			b, _ := talos.GenerateSecretsBundle("v1.14.0")
			enc, nonce, keyID, _ := talos.SealSecretsBundle(ctx, km, b)
			c := &store.Cluster{Name: "prod", Endpoint: "https://prod:6443", TalosVersion: "v1.14.9", KubernetesVersion: "v1.34.1",
				SecretsBundleEnc: enc, SecretsNonce: nonce, SecretsKeyID: keyID}
			if err := st.CreateCluster(ctx, c); err != nil {
				t.Fatal(err)
			}
			m := &store.Machine{Name: "w-lag", ClusterID: &c.ID, Role: tt.role, ManagementAddress: "10.0.0.9", ObservedTalosVersion: "v1.12.4"}
			if err := st.CreateMachine(ctx, m); err != nil {
				t.Fatal(err)
			}
			client := &reprovisionClient{fakeNodeClient: &fakeNodeClient{}, vols: tt.vols, version: "v1.12.4"}
			exec := NewExecutor(st, km, nil, talos.NewEngine(st, km), client, nil)
			err = exec.runReprovision(ctx, &pluginv1.StartOperationRequest{
				OperationId: "op-reprov", Kind: "REPROVISION", ClusterId: c.ID, MachineIds: []string{m.ID},
				TargetVersion: "v1.14.9", WipeSystemLabels: []string{"STATE", "EPHEMERAL"},
			})
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) || len(client.wiped) != 0 {
					t.Fatalf("runReprovision = %v (wiped %v), want %v before any wipe", err, client.wiped, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("runReprovision: %v", err)
			}
			if !slices.Equal(client.wiped, tt.wantWiped) || !client.insecureCfg {
				t.Fatalf("wiped %v (insecure apply %v), want %v", client.wiped, client.insecureCfg, tt.wantWiped)
			}
		})
	}
}
