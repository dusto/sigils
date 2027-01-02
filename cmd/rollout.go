package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"connectrpc.com/connect"
	"github.com/spf13/cobra"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/gen/proto/sigils/v1/sigilsv1connect"
)

type rolloutClients struct {
	rollout sigilsv1connect.RolloutServiceClient
	cluster sigilsv1connect.ClusterServiceClient
}

func newRolloutClients(gf *globalFlags) (*rolloutClients, error) {
	cc, err := gf.resolveContext()
	if err != nil {
		return nil, err
	}
	hc, err := newConnectHTTPClient(cc)
	if err != nil {
		return nil, err
	}
	return &rolloutClients{
		rollout: sigilsv1connect.NewRolloutServiceClient(hc, cc.Endpoint, clientOpts(cc)...),
		cluster: sigilsv1connect.NewClusterServiceClient(hc, cc.Endpoint, clientOpts(cc)...),
	}, nil
}

// clusterID resolves a cluster ID or name.
func (c *rolloutClients) clusterID(ctx context.Context, ref string) (string, error) {
	if ref == "" {
		return "", errors.New("--cluster is required")
	}
	if resp, err := c.cluster.GetCluster(ctx, connect.NewRequest(&sigilsv1.GetClusterRequest{Id: ref})); err == nil {
		return resp.Msg.GetCluster().GetId(), nil
	}
	resp, err := c.cluster.GetCluster(ctx, connect.NewRequest(&sigilsv1.GetClusterRequest{Name: ref}))
	if err != nil {
		return "", fmt.Errorf("cluster %q: %w", ref, err)
	}
	return resp.Msg.GetCluster().GetId(), nil
}

func readSpecFile(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	var (
		b   []byte
		err error
	)
	if path == "-" {
		b, err = io.ReadAll(os.Stdin)
	} else {
		b, err = os.ReadFile(path) //nolint:gosec // operator-supplied path
	}
	if err != nil {
		return "", fmt.Errorf("read policy spec: %w", err)
	}
	return string(b), nil
}

func newRolloutCmd(gf *globalFlags) *cobra.Command {
	cmd := &cobra.Command{Use: "rollout", Short: "Plan and operate declarative, topology-aware rollouts"}
	cmd.AddCommand(newRolloutPlanCmd(gf), newRolloutGetCmd(gf), newRolloutListCmd(gf), newRolloutWatchCmd(gf))
	cmd.AddCommand(newRolloutActionCmds(gf)...)
	return cmd
}

func newRolloutGetCmd(gf *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "get <rollout-id>",
		Short: "Show a rollout: state, per-machine hops and attempts, skipped machines, blocking violations",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cli, err := newRolloutClients(gf)
			if err != nil {
				return err
			}
			resp, err := cli.rollout.GetRollout(cmd.Context(), connect.NewRequest(&sigilsv1.GetRolloutRequest{Id: args[0]}))
			if err != nil {
				return err
			}
			return printProto(cmd, resp.Msg)
		},
	}
}

func newRolloutListCmd(gf *globalFlags) *cobra.Command {
	var cluster string
	var active bool
	var limit int32
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List rollouts, newest first",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cli, err := newRolloutClients(gf)
			if err != nil {
				return err
			}
			req := &sigilsv1.ListRolloutsRequest{ActiveOnly: active, Limit: limit}
			if cluster != "" {
				if req.ClusterId, err = cli.clusterID(cmd.Context(), cluster); err != nil {
					return err
				}
			}
			resp, err := cli.rollout.ListRollouts(cmd.Context(), connect.NewRequest(req))
			if err != nil {
				return err
			}
			return printProto(cmd, resp.Msg)
		},
	}
	cmd.Flags().StringVar(&cluster, "cluster", "", "Cluster ID or name")
	cmd.Flags().BoolVar(&active, "active", false, "Only non-terminal rollouts")
	cmd.Flags().Int32Var(&limit, "limit", 20, "Maximum rollouts to list")
	return cmd
}

func newRolloutWatchCmd(gf *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "watch <rollout-id>",
		Short: "Stream a rollout until it finishes",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cli, err := newRolloutClients(gf)
			if err != nil {
				return err
			}
			stream, err := cli.rollout.WatchRollout(cmd.Context(), connect.NewRequest(&sigilsv1.WatchRolloutRequest{Id: args[0]}))
			if err != nil {
				return err
			}
			for stream.Receive() {
				r := stream.Msg().GetRollout()
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s  %s(%s)  %.0f%%  waves=%d\n",
					r.GetUpdatedAt().AsTime().Format("15:04:05"), r.GetState(), r.GetStateReason(), r.GetProgressRatio()*100, r.GetWavesCompleted())
			}
			return stream.Err()
		},
	}
}

// newRolloutActionCmds builds the operator commands: approve, pause, resume, abort, retry, skip.
func newRolloutActionCmds(gf *globalFlags) []*cobra.Command {
	type action struct {
		use, short string
		machine    bool // --machine supported
		// optionalMachine leaves --machine optional.
		optionalMachine bool
		run             func(ctx context.Context, cli *rolloutClients, id, machine, reason string) (proto.Message, error)
	}
	actions := []action{
		{use: "approve", short: "Approve a pending rollout (manual trigger), or with --machine a reprovision awaiting approval", machine: true, optionalMachine: true,
			run: func(ctx context.Context, c *rolloutClients, id, machine, _ string) (proto.Message, error) {
				if machine != "" {
					r, err := c.rollout.ApproveRolloutMachine(ctx, connect.NewRequest(&sigilsv1.ApproveRolloutMachineRequest{Id: id, MachineId: machine}))
					return respMsg(r, err)
				}
				r, err := c.rollout.ApproveRollout(ctx, connect.NewRequest(&sigilsv1.ApproveRolloutRequest{Id: id}))
				return respMsg(r, err)
			}},
		{use: "pause", short: "Pause a rollout (the wave in flight finishes)", run: func(ctx context.Context, c *rolloutClients, id, _, reason string) (proto.Message, error) {
			r, err := c.rollout.PauseRollout(ctx, connect.NewRequest(&sigilsv1.PauseRolloutRequest{Id: id, Reason: reason}))
			return respMsg(r, err)
		}},
		{use: "resume", short: "Resume a paused rollout", run: func(ctx context.Context, c *rolloutClients, id, _, _ string) (proto.Message, error) {
			r, err := c.rollout.ResumeRollout(ctx, connect.NewRequest(&sigilsv1.ResumeRolloutRequest{Id: id}))
			return respMsg(r, err)
		}},
		{use: "abort", short: "Abort a rollout and suppress its target until desired changes or retry", run: func(ctx context.Context, c *rolloutClients, id, _, reason string) (proto.Message, error) {
			r, err := c.rollout.AbortRollout(ctx, connect.NewRequest(&sigilsv1.AbortRolloutRequest{Id: id, Reason: reason}))
			return respMsg(r, err)
		}},
		{use: "skip", short: "Skip a machine in a rollout", machine: true, run: func(ctx context.Context, c *rolloutClients, id, machine, reason string) (proto.Message, error) {
			r, err := c.rollout.SkipRolloutMachine(ctx, connect.NewRequest(&sigilsv1.SkipRolloutMachineRequest{Id: id, MachineId: machine, Reason: reason}))
			return respMsg(r, err)
		}},
	}
	var cmds []*cobra.Command
	for _, a := range actions {
		var machine, reason string
		cmd := &cobra.Command{
			Use:   a.use + " <rollout-id>",
			Short: a.short,
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				cli, err := newRolloutClients(gf)
				if err != nil {
					return err
				}
				out, err := a.run(cmd.Context(), cli, args[0], machine, reason)
				if err != nil {
					return err
				}
				return printProto(cmd, out)
			},
		}
		cmd.Flags().StringVar(&reason, "reason", "", "Reason recorded with the action")
		if a.machine {
			cmd.Flags().StringVar(&machine, "machine", "", "Machine ID")
			if !a.optionalMachine {
				_ = cmd.MarkFlagRequired("machine")
			}
		}
		cmds = append(cmds, cmd)
	}
	var cluster, kind, machine string
	retry := &cobra.Command{
		Use:   "retry [<rollout-id>]",
		Short: "Retry a failed machine (--machine) or clear a cluster's suppressed target (--cluster)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cli, err := newRolloutClients(gf)
			if err != nil {
				return err
			}
			if machine != "" {
				if len(args) != 1 {
					return errors.New("retry --machine needs the rollout ID")
				}
				r, err := cli.rollout.RetryRolloutMachine(cmd.Context(), connect.NewRequest(&sigilsv1.RetryRolloutMachineRequest{Id: args[0], MachineId: machine}))
				if err != nil {
					return err
				}
				return printProto(cmd, r.Msg)
			}
			id, err := cli.clusterID(cmd.Context(), cluster)
			if err != nil {
				return err
			}
			if _, err := cli.rollout.RetryRollout(cmd.Context(), connect.NewRequest(&sigilsv1.RetryRolloutRequest{ClusterId: id, Kind: kind})); err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), "suppressed target cleared")
			return err
		},
	}
	retry.Flags().StringVar(&machine, "machine", "", "Machine ID to retry within the rollout")
	retry.Flags().StringVar(&cluster, "cluster", "", "Cluster ID or name whose suppressed target to clear")
	retry.Flags().StringVar(&kind, "kind", "talos", "Rollout kind: talos or kubernetes")
	return append(cmds, retry)
}

func respMsg[T any](r *connect.Response[T], err error) (proto.Message, error) {
	if err != nil {
		return nil, err
	}
	m, _ := any(r.Msg).(proto.Message)
	return m, nil
}

func newRolloutPlanCmd(gf *globalFlags) *cobra.Command {
	var (
		cluster, kind, talosV, k8sV, policy, policyFile, domainKind, output string
		maxConc                                                             int32
	)
	cmd := &cobra.Command{
		Use:   "plan",
		Short: "Dry-run a rollout: waves, domains, hop chains, budget, skipped machines, and violations",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cli, err := newRolloutClients(gf)
			if err != nil {
				return err
			}
			id, err := cli.clusterID(cmd.Context(), cluster)
			if err != nil {
				return err
			}
			spec, err := readSpecFile(policyFile)
			if err != nil {
				return err
			}
			req := &sigilsv1.PlanRolloutRequest{
				ClusterId: id, Kind: kind, TargetTalosVersion: talosV, TargetKubernetesVersion: k8sV,
				PolicySpec: spec, FailureDomainKind: domainKind, MaxConcurrencyPerDomain: maxConc,
			}
			if policy != "" {
				p, err := cli.rollout.GetRolloutPolicy(cmd.Context(), connect.NewRequest(&sigilsv1.GetRolloutPolicyRequest{Name: policy}))
				if err != nil {
					p, err = cli.rollout.GetRolloutPolicy(cmd.Context(), connect.NewRequest(&sigilsv1.GetRolloutPolicyRequest{Id: policy}))
				}
				if err != nil {
					return fmt.Errorf("rollout policy %q: %w", policy, err)
				}
				req.RolloutPolicyId = p.Msg.GetPolicy().GetId()
			}
			resp, err := cli.rollout.PlanRollout(cmd.Context(), connect.NewRequest(req))
			if err != nil {
				return err
			}
			if output == "json" {
				return printProto(cmd, resp.Msg)
			}
			printRolloutPlan(cmd.OutOrStdout(), resp.Msg.GetPlan())
			return nil
		},
	}
	cmd.Flags().StringVar(&cluster, "cluster", "", "Cluster ID or name")
	cmd.Flags().StringVar(&kind, "kind", "", "talos or kubernetes (default: chosen by the SDK-derived order)")
	cmd.Flags().StringVar(&talosV, "talos", "", "Hypothetical target Talos version (default: desired)")
	cmd.Flags().StringVar(&k8sV, "kubernetes", "", "Hypothetical target Kubernetes version (default: desired)")
	cmd.Flags().StringVar(&policy, "policy", "", "Plan with this rollout policy (name or ID) instead of the cluster's")
	cmd.Flags().StringVar(&policyFile, "policy-file", "", "Plan with an inline policy spec (YAML/JSON file, - for stdin)")
	cmd.Flags().StringVar(&domainKind, "failure-domain-kind", "", "Preview the legacy UpgradeTalos failure-domain mapping")
	cmd.Flags().Int32Var(&maxConc, "max-concurrency-per-domain", 0, "Legacy mapping: workers per failure domain")
	cmd.Flags().StringVarP(&output, "output", "o", "table", "Output format: table or json")
	_ = cmd.MarkFlagRequired("cluster")
	return cmd
}

func hopChain(m *sigilsv1.PlannedMachine) string {
	parts := []string{m.GetFromVersion()}
	for _, h := range m.GetHops() {
		s := h.GetTalosVersion()
		if s == "" {
			s = "k8s " + h.GetKubernetesVersion()
		} else if h.GetKubernetesVersion() != "" {
			s += " (kubelet " + h.GetKubernetesVersion() + ")"
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, " → ")
}

func printRolloutPlan(w io.Writer, p *sigilsv1.RolloutPlan) {
	pf := func(format string, a ...any) { _, _ = fmt.Fprintf(w, format, a...) }
	pf("Kind: %s   Target: Talos %s / Kubernetes %s", p.GetKind(), p.GetTargetTalosVersion(), p.GetTargetKubernetesVersion())
	if p.GetOrder() != "" {
		pf("   Order: %s", p.GetOrder())
	}
	pf("\nTargeted: %d   Remaining: %d", p.GetTargeted(), p.GetRemaining())
	if p.GetBlocked() {
		pf("   BLOCKED (%s)", p.GetBlockedReason())
	}
	pf("\n")
	if len(p.GetWaves()) > 0 {
		pf("\n")
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "WAVE\tPHASE\tMACHINE\tROLE\tDOMAIN\tACTION\tHOPS\tBUDGET")
		for _, wave := range p.GetWaves() {
			for i, m := range wave.GetMachines() {
				idx, phase, budget := "", "", ""
				if i == 0 {
					idx, phase, budget = fmt.Sprint(wave.GetIndex()), wave.GetPhase(), fmt.Sprint(wave.GetBudgetUsed())
				}
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", idx, phase, m.GetName(), m.GetRole(), m.GetDomain(), m.GetAction(), hopChain(m), budget)
			}
		}
		_ = tw.Flush()
	}
	if len(p.GetSkipped()) > 0 {
		pf("\nSkipped:\n")
		for _, s := range p.GetSkipped() {
			pf("  %s: %s\n", s.GetName(), s.GetReason())
		}
	}
	if len(p.GetViolations()) > 0 {
		pf("\nViolations:\n")
		for _, v := range p.GetViolations() {
			pf("  [%s] %s: %s\n", v.GetSeverity(), v.GetConstraint(), v.GetMessage())
		}
	}
	if len(p.GetFetchArtifacts()) > 0 {
		pf("\nArtifact data needed for: %s\n", strings.Join(p.GetFetchArtifacts(), ", "))
	}
}

func newRolloutPolicyCmd(gf *globalFlags) *cobra.Command {
	cmd := &cobra.Command{Use: "rollout-policy", Short: "Manage rollout policies (triggers, windows, topology limits, canary, soak)"}
	client := func() (sigilsv1connect.RolloutServiceClient, error) {
		c, err := newRolloutClients(gf)
		if err != nil {
			return nil, err
		}
		return c.rollout, nil
	}

	var name, desc, file string
	create := &cobra.Command{
		Use:   "create",
		Short: "Create a rollout policy from a YAML or JSON spec",
		RunE: func(cmd *cobra.Command, _ []string) error {
			spec, err := readSpecFile(file)
			if err != nil {
				return err
			}
			cli, err := client()
			if err != nil {
				return err
			}
			resp, err := cli.CreateRolloutPolicy(cmd.Context(), connect.NewRequest(&sigilsv1.CreateRolloutPolicyRequest{Name: name, Description: desc, Spec: spec}))
			if err != nil {
				return err
			}
			return printProto(cmd, resp.Msg)
		},
	}
	create.Flags().StringVar(&name, "name", "", "Policy name")
	create.Flags().StringVar(&desc, "description", "", "Description")
	create.Flags().StringVar(&file, "file", "", "Policy spec file (YAML/JSON, - for stdin)")
	_ = create.MarkFlagRequired("name")

	var getName string
	get := &cobra.Command{
		Use:   "get",
		Short: "Show a rollout policy by name or ID",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cli, err := client()
			if err != nil {
				return err
			}
			resp, err := cli.GetRolloutPolicy(cmd.Context(), connect.NewRequest(&sigilsv1.GetRolloutPolicyRequest{Name: getName}))
			if err != nil {
				resp, err = cli.GetRolloutPolicy(cmd.Context(), connect.NewRequest(&sigilsv1.GetRolloutPolicyRequest{Id: getName}))
			}
			if err != nil {
				return err
			}
			return printProto(cmd, resp.Msg)
		},
	}
	get.Flags().StringVar(&getName, "name", "", "Policy name or ID")
	_ = get.MarkFlagRequired("name")

	list := &cobra.Command{
		Use:   "list",
		Short: "List rollout policies",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cli, err := client()
			if err != nil {
				return err
			}
			resp, err := cli.ListRolloutPolicies(cmd.Context(), connect.NewRequest(&sigilsv1.ListRolloutPoliciesRequest{}))
			if err != nil {
				return err
			}
			return printProto(cmd, resp.Msg)
		},
	}

	var updID, updName, updDesc, updFile string
	update := &cobra.Command{
		Use:   "update",
		Short: "Update a rollout policy",
		RunE: func(cmd *cobra.Command, _ []string) error {
			spec, err := readSpecFile(updFile)
			if err != nil {
				return err
			}
			cli, err := client()
			if err != nil {
				return err
			}
			req := &sigilsv1.UpdateRolloutPolicyRequest{Id: updID, Name: updName, Spec: spec}
			if cmd.Flags().Changed("description") {
				req.Description = &updDesc
			}
			resp, err := cli.UpdateRolloutPolicy(cmd.Context(), connect.NewRequest(req))
			if err != nil {
				return err
			}
			return printProto(cmd, resp.Msg)
		},
	}
	update.Flags().StringVar(&updID, "id", "", "Policy ID")
	update.Flags().StringVar(&updName, "name", "", "New name")
	update.Flags().StringVar(&updDesc, "description", "", "New description")
	update.Flags().StringVar(&updFile, "file", "", "Replacement spec file (YAML/JSON, - for stdin)")
	_ = update.MarkFlagRequired("id")

	var delID string
	del := &cobra.Command{
		Use:   "delete",
		Short: "Delete a rollout policy that no cluster or pool uses",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cli, err := client()
			if err != nil {
				return err
			}
			if _, err := cli.DeleteRolloutPolicy(cmd.Context(), connect.NewRequest(&sigilsv1.DeleteRolloutPolicyRequest{Id: delID})); err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), "deleted")
			return err
		},
	}
	del.Flags().StringVar(&delID, "id", "", "Policy ID")
	_ = del.MarkFlagRequired("id")

	cmd.AddCommand(create, get, list, update, del)
	return cmd
}

// newClusterHoldCmds builds `cluster hold` and `cluster release`.
func newClusterHoldCmds(gf *globalFlags) []*cobra.Command {
	var cluster, reason, until string
	hold := &cobra.Command{
		Use:   "hold",
		Short: "Hold declarative rollouts for a cluster (until released, --until, or a desired change)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cli, err := newRolloutClients(gf)
			if err != nil {
				return err
			}
			id, err := cli.clusterID(cmd.Context(), cluster)
			if err != nil {
				return err
			}
			req := &sigilsv1.SetClusterRolloutHoldRequest{ClusterId: id, Hold: true, Reason: reason}
			if until != "" {
				d, err := time.ParseDuration(until)
				if err != nil {
					return fmt.Errorf("--until: %w", err)
				}
				req.Until = timestamppb.New(time.Now().Add(d))
			}
			resp, err := cli.rollout.SetClusterRolloutHold(cmd.Context(), connect.NewRequest(req))
			if err != nil {
				return err
			}
			return printProto(cmd, resp.Msg)
		},
	}
	hold.Flags().StringVar(&cluster, "cluster", "", "Cluster ID or name")
	hold.Flags().StringVar(&reason, "reason", "", "Why declarative rollouts are held")
	hold.Flags().StringVar(&until, "until", "", "Release automatically after this duration (e.g. 24h)")
	_ = hold.MarkFlagRequired("cluster")
	_ = hold.MarkFlagRequired("reason")

	var relCluster string
	release := &cobra.Command{
		Use:   "release",
		Short: "Release a cluster's rollout hold",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cli, err := newRolloutClients(gf)
			if err != nil {
				return err
			}
			id, err := cli.clusterID(cmd.Context(), relCluster)
			if err != nil {
				return err
			}
			if _, err := cli.rollout.SetClusterRolloutHold(cmd.Context(), connect.NewRequest(&sigilsv1.SetClusterRolloutHoldRequest{ClusterId: id})); err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), "hold released")
			return err
		},
	}
	release.Flags().StringVar(&relCluster, "cluster", "", "Cluster ID or name")
	_ = release.MarkFlagRequired("cluster")
	return []*cobra.Command{hold, release}
}
