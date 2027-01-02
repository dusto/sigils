package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"connectrpc.com/connect"
	"github.com/spf13/cobra"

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
	cmd.AddCommand(newRolloutPlanCmd(gf))
	return cmd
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
