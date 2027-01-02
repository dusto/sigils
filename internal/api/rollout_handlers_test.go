package api_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"connectrpc.com/connect"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/gen/proto/sigils/v1/sigilsv1connect"
	"github.com/dusto/sigils/internal/store"
)

const nestedPolicyYAML = `
trigger: auto
workers:
  max_unavailable: 50%
  levels:
    - {kind: site, max_concurrent: 1}
    - {kind: rack, max_concurrent_per_parent: 2, max_unavailable_per_node: 1}
`

func TestRolloutPolicyCRUDAndPlanRollout(t *testing.T) {
	ctx := context.Background()
	st, _, srv, _ := newTestControlPlane(t, &spyExecutor{status: "RUNNING"})
	rollouts := sigilsv1connect.NewRolloutServiceClient(http.DefaultClient, srv.URL)
	clusters := sigilsv1connect.NewClusterServiceClient(http.DefaultClient, srv.URL)

	// 2 sites × 2 racks × 2 workers, plus one control plane, all on v1.14.2.
	c := &store.Cluster{Name: "plan", Endpoint: "https://plan:6443", TalosVersion: "v1.14.2", KubernetesVersion: "v1.36.2",
		ControlPlaneSelector: map[string]string{"tier": "cp"}, WorkerSelector: map[string]string{"tier": "worker"},
		SecretsBundleEnc: []byte("enc"), SecretsNonce: []byte("nonce"), SecretsKeyID: "k1"}
	if err := st.CreateCluster(ctx, c); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateMachine(ctx, &store.Machine{Name: "cp-1", ClusterID: &c.ID, Role: "controlplane", ManualLabels: map[string]string{"tier": "cp"}, ObservedTalosVersion: "v1.14.2", ObservedK8sVersion: "v1.36.2"}); err != nil {
		t.Fatal(err)
	}
	for _, site := range []string{"dc1", "dc2"} {
		sn := &store.TopologyNode{Kind: "site", Name: site}
		if err := st.CreateTopologyNode(ctx, sn); err != nil {
			t.Fatal(err)
		}
		for _, rack := range []string{"r1", "r2"} {
			rn := &store.TopologyNode{Kind: "rack", Name: rack, ParentID: &sn.ID}
			if err := st.CreateTopologyNode(ctx, rn); err != nil {
				t.Fatal(err)
			}
			for _, n := range []string{"a", "b"} {
				if err := st.CreateMachine(ctx, &store.Machine{Name: fmt.Sprintf("%s-%s-%s", site, rack, n), ClusterID: &c.ID, Role: "worker",
					ManualLabels: map[string]string{"tier": "worker"}, TopologyNodeID: &rn.ID, ObservedTalosVersion: "v1.14.2"}); err != nil {
					t.Fatal(err)
				}
			}
		}
	}

	if _, err := rollouts.CreateRolloutPolicy(ctx, connect.NewRequest(&sigilsv1.CreateRolloutPolicyRequest{Name: "bad", Spec: `{"talos_version": "v1.14.9"}`})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("policy with a version field = %v, want InvalidArgument", err)
	}
	created, err := rollouts.CreateRolloutPolicy(ctx, connect.NewRequest(&sigilsv1.CreateRolloutPolicyRequest{Name: "racks", Spec: nestedPolicyYAML}))
	if err != nil {
		t.Fatalf("CreateRolloutPolicy: %v", err)
	}
	pol := created.Msg.GetPolicy()
	if !strings.Contains(pol.GetSpecJson(), `"max_unavailable":"50%"`) {
		t.Fatalf("spec_json = %s, want the normalized spec", pol.GetSpecJson())
	}
	missing := "missing"
	if _, err := clusters.UpdateCluster(ctx, connect.NewRequest(&sigilsv1.UpdateClusterRequest{Id: c.ID, RolloutPolicyId: &missing})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("attach unknown policy = %v, want InvalidArgument", err)
	}
	id := pol.GetId()
	upd, err := clusters.UpdateCluster(ctx, connect.NewRequest(&sigilsv1.UpdateClusterRequest{Id: c.ID, RolloutPolicyId: &id}))
	if err != nil || upd.Msg.GetCluster().GetRolloutPolicyId() != id {
		t.Fatalf("attach policy = %v, %v", upd, err)
	}

	plan, err := rollouts.PlanRollout(ctx, connect.NewRequest(&sigilsv1.PlanRolloutRequest{ClusterId: c.ID, TargetTalosVersion: "v1.14.9"}))
	if err != nil {
		t.Fatalf("PlanRollout: %v", err)
	}
	p := plan.Msg.GetPlan()
	if p.GetBlocked() || p.GetKind() != "talos" || len(p.GetWaves()) != 5 {
		t.Fatalf("plan = %+v", p)
	}
	if p.GetWaves()[0].GetPhase() != "control_plane" {
		t.Fatalf("first wave = %s, want control_plane", p.GetWaves()[0].GetPhase())
	}
	first := p.GetWaves()[1]
	if len(first.GetMachines()) != 2 || !strings.HasPrefix(first.GetMachines()[0].GetName(), "dc1-r1") || !strings.HasPrefix(first.GetMachines()[1].GetName(), "dc1-r2") {
		t.Fatalf("first worker wave = %+v, want one machine from each dc1 rack", first.GetMachines())
	}
	// The plan is a dry run: desired state is untouched and no rollout exists.
	if got, _ := st.GetCluster(ctx, c.ID); got.TalosVersion != "v1.14.2" {
		t.Fatalf("PlanRollout changed desired state: %s", got.TalosVersion)
	}

	legacy, err := rollouts.PlanRollout(ctx, connect.NewRequest(&sigilsv1.PlanRolloutRequest{ClusterId: c.ID, TargetTalosVersion: "v1.14.9", FailureDomainKind: "rack"}))
	if err != nil {
		t.Fatalf("legacy PlanRollout: %v", err)
	}
	if n := len(legacy.Msg.GetPlan().GetWaves()); n != 1+8 {
		t.Fatalf("legacy plan waves = %d, want one control plane and one wave per worker", n)
	}
	if _, err := rollouts.PlanRollout(ctx, connect.NewRequest(&sigilsv1.PlanRolloutRequest{ClusterId: c.ID, FailureDomainKind: "rack", RolloutPolicyId: id})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("legacy + policy = %v, want InvalidArgument", err)
	}
	skip, err := rollouts.PlanRollout(ctx, connect.NewRequest(&sigilsv1.PlanRolloutRequest{ClusterId: c.ID, TargetTalosVersion: "v1.12.4"}))
	if err != nil {
		t.Fatalf("PlanRollout downgrade: %v", err)
	}
	if len(skip.Msg.GetPlan().GetSkipped()) != 9 {
		t.Fatalf("downgrade by two minors should skip every machine, got %+v", skip.Msg.GetPlan())
	}

	if _, err := rollouts.DeleteRolloutPolicy(ctx, connect.NewRequest(&sigilsv1.DeleteRolloutPolicyRequest{Id: id})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("delete attached policy = %v, want FailedPrecondition", err)
	}
	empty := ""
	if _, err := clusters.UpdateCluster(ctx, connect.NewRequest(&sigilsv1.UpdateClusterRequest{Id: c.ID, RolloutPolicyId: &empty})); err != nil {
		t.Fatal(err)
	}
	if _, err := rollouts.DeleteRolloutPolicy(ctx, connect.NewRequest(&sigilsv1.DeleteRolloutPolicyRequest{Id: id})); err != nil {
		t.Fatalf("delete detached policy: %v", err)
	}
}

func TestRolloutOperatorActions(t *testing.T) {
	ctx := context.Background()
	st, _, srv, _ := newTestControlPlane(t, &spyExecutor{status: "RUNNING"})
	cli := sigilsv1connect.NewRolloutServiceClient(http.DefaultClient, srv.URL)
	c := &store.Cluster{Name: "ops", Endpoint: "https://ops:6443", TalosVersion: "v1.14.9", KubernetesVersion: "v1.36.2",
		SecretsBundleEnc: []byte("enc"), SecretsNonce: []byte("nonce"), SecretsKeyID: "k1"}
	if err := st.CreateCluster(ctx, c); err != nil {
		t.Fatal(err)
	}
	r := &store.Rollout{ClusterID: c.ID, Kind: "talos", TargetTalosVersion: "v1.14.9", TargetKey: "talos=v1.14.9", Trigger: store.RolloutTriggerDeclarative,
		State: store.RolloutPending, ProgressJSON: `{"machines":{"m1":{"name":"w-1","role":"worker","status":"failed","hops":[{"talos":"v1.14.9"}],"attempts":[2]}}}`}
	if err := st.CreateRollout(ctx, r); err != nil {
		t.Fatal(err)
	}
	steps := []struct {
		name      string
		call      func() (*sigilsv1.Rollout, error)
		wantCode  connect.Code
		wantState string
	}{
		{name: "approve a pending rollout", call: func() (*sigilsv1.Rollout, error) {
			resp, err := cli.ApproveRollout(ctx, connect.NewRequest(&sigilsv1.ApproveRolloutRequest{Id: r.ID}))
			return msgRollout(resp, err)
		}, wantState: store.RolloutPending},
		{name: "approving twice is refused", call: func() (*sigilsv1.Rollout, error) {
			resp, err := cli.ApproveRollout(ctx, connect.NewRequest(&sigilsv1.ApproveRolloutRequest{Id: r.ID}))
			return msgRollout(resp, err)
		}, wantCode: connect.CodeFailedPrecondition},
		{name: "pause", call: func() (*sigilsv1.Rollout, error) {
			resp, err := cli.PauseRollout(ctx, connect.NewRequest(&sigilsv1.PauseRolloutRequest{Id: r.ID}))
			return msgRollout(resp, err)
		}, wantState: store.RolloutPaused},
		{name: "retry the failed machine", call: func() (*sigilsv1.Rollout, error) {
			resp, err := cli.RetryRolloutMachine(ctx, connect.NewRequest(&sigilsv1.RetryRolloutMachineRequest{Id: r.ID, MachineId: "m1"}))
			return msgRollout(resp, err)
		}, wantState: store.RolloutPaused},
		{name: "resume", call: func() (*sigilsv1.Rollout, error) {
			resp, err := cli.ResumeRollout(ctx, connect.NewRequest(&sigilsv1.ResumeRolloutRequest{Id: r.ID}))
			return msgRollout(resp, err)
		}, wantState: store.RolloutProgressing},
		{name: "abort suppresses the target", call: func() (*sigilsv1.Rollout, error) {
			resp, err := cli.AbortRollout(ctx, connect.NewRequest(&sigilsv1.AbortRolloutRequest{Id: r.ID}))
			return msgRollout(resp, err)
		}, wantState: store.RolloutAborted},
		{name: "a terminal rollout refuses actions", call: func() (*sigilsv1.Rollout, error) {
			resp, err := cli.PauseRollout(ctx, connect.NewRequest(&sigilsv1.PauseRolloutRequest{Id: r.ID}))
			return msgRollout(resp, err)
		}, wantCode: connect.CodeFailedPrecondition},
	}
	for _, s := range steps {
		got, err := s.call()
		if s.wantCode != 0 {
			if connect.CodeOf(err) != s.wantCode {
				t.Fatalf("%s: err = %v, want %v", s.name, err, s.wantCode)
			}
			continue
		}
		if err != nil || got.GetState() != s.wantState {
			t.Fatalf("%s: rollout = %v, %v; want state %s", s.name, got.GetState(), err, s.wantState)
		}
	}
	got, err := cli.GetRollout(ctx, connect.NewRequest(&sigilsv1.GetRolloutRequest{Id: r.ID}))
	if err != nil || got.Msg.GetRollout().GetSuppressedTarget().GetReason() != "operator" || got.Msg.GetRollout().GetMachines()[0].GetStatus() != "pending" {
		t.Fatalf("GetRollout = %+v, %v", got, err)
	}
	// Watch ends immediately on a terminal rollout after one snapshot.
	stream, err := cli.WatchRollout(ctx, connect.NewRequest(&sigilsv1.WatchRolloutRequest{Id: r.ID}))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for stream.Receive() {
		n++
	}
	if n != 1 || stream.Err() != nil {
		t.Fatalf("watch messages = %d, err %v", n, stream.Err())
	}
	if _, err := cli.RetryRollout(ctx, connect.NewRequest(&sigilsv1.RetryRolloutRequest{ClusterId: c.ID, Kind: "talos"})); err != nil {
		t.Fatalf("RetryRollout: %v", err)
	}
	if _, err := st.GetRolloutSuppression(ctx, c.ID, "talos"); err == nil {
		t.Fatal("RetryRollout left the suppression")
	}
	list, err := cli.ListRollouts(ctx, connect.NewRequest(&sigilsv1.ListRolloutsRequest{ClusterId: c.ID}))
	if err != nil || len(list.Msg.GetRollouts()) != 1 {
		t.Fatalf("ListRollouts = %v, %v", list, err)
	}
}

func msgRollout[T any](resp *connect.Response[T], err error) (*sigilsv1.Rollout, error) {
	if err != nil {
		return nil, err
	}
	return any(resp.Msg).(interface{ GetRollout() *sigilsv1.Rollout }).GetRollout(), nil
}
