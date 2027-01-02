package cmd

import (
	"connectrpc.com/connect"
	"github.com/spf13/cobra"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/gen/proto/sigils/v1/sigilsv1connect"
)

// newUpgradeCmd builds imperative upgrades. Each creates a rollout sharing the declarative
// path's lock, planner, and gates (S-0015 R2, R3); `sigils rollout` operates it afterwards.
func newUpgradeCmd(gf *globalFlags) *cobra.Command {
	upg := &cobra.Command{
		Use:   "upgrade",
		Short: "Start an imperative, topology-aware Talos or Kubernetes rollout",
	}

	var clusterID, targetVer, failureDomain, policy, policyFile, maxUnavailable, holdReason string
	var maxConcurrency int32
	var dryRun, hold, ignoreWindow bool

	talosCmd := &cobra.Command{
		Use:   "talos",
		Short: "Roll Talos out to the desired (or, with --hold, another) version",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cli, err := newRolloutClients(gf)
			if err != nil {
				return err
			}
			id, err := cli.clusterID(cmd.Context(), clusterID)
			if err != nil {
				return err
			}
			spec, err := readSpecFile(policyFile)
			if err != nil {
				return err
			}
			req := &sigilsv1.UpgradeTalosRequest{
				ClusterId: id, TargetTalosVersion: targetVer, FailureDomainKind: failureDomain,
				MaxConcurrencyPerDomain: maxConcurrency, DryRun: dryRun, RolloutPolicy: spec,
				Hold: hold, HoldReason: holdReason, MaxUnavailable: maxUnavailable, IgnoreWindow: ignoreWindow,
			}
			if policy != "" {
				p, err := cli.rollout.GetRolloutPolicy(cmd.Context(), connect.NewRequest(&sigilsv1.GetRolloutPolicyRequest{Name: policy}))
				if err != nil {
					return err
				}
				req.RolloutPolicyId = p.Msg.GetPolicy().GetId()
			}
			ops, err := operationsClient(gf)
			if err != nil {
				return err
			}
			resp, err := ops.UpgradeTalos(cmd.Context(), connect.NewRequest(req))
			if err != nil {
				return err
			}
			return printProto(cmd, resp.Msg)
		},
	}
	talosCmd.Flags().StringVar(&clusterID, "cluster", "", "Cluster ID or name")
	talosCmd.Flags().StringVar(&targetVer, "version", "", "Target Talos version (e.g. v1.14.9)")
	talosCmd.Flags().StringVar(&failureDomain, "failure-domain", "", "Legacy: one TopologyNode failure domain of this kind at a time")
	talosCmd.Flags().Int32Var(&maxConcurrency, "max-concurrency", 0, "Legacy: workers per failure domain")
	talosCmd.Flags().StringVar(&policy, "policy", "", "Use this rollout policy (name) instead of the cluster's")
	talosCmd.Flags().StringVar(&policyFile, "policy-file", "", "Use an inline rollout policy spec (YAML/JSON file, - for stdin)")
	talosCmd.Flags().StringVar(&maxUnavailable, "max-unavailable", "", "Override the worker budget (count or percentage)")
	talosCmd.Flags().BoolVar(&ignoreWindow, "ignore-window", false, "Start waves outside the policy's maintenance windows")
	talosCmd.Flags().BoolVar(&hold, "hold", false, "Allow a target other than desired and hold declarative rollouts")
	talosCmd.Flags().StringVar(&holdReason, "hold-reason", "", "Reason recorded with --hold")
	talosCmd.Flags().BoolVar(&dryRun, "dry-run", false, "Plan upgrade without modifying nodes")
	_ = talosCmd.MarkFlagRequired("cluster")
	_ = talosCmd.MarkFlagRequired("version")

	var k8sCluster, k8sVer, k8sHoldReason string
	var k8sDryRun, k8sHold, k8sIgnoreWindow bool
	k8sCmd := &cobra.Command{
		Use:   "kubernetes",
		Short: "Roll Kubernetes out cluster-wide (upgrade-k8s)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cli, err := newRolloutClients(gf)
			if err != nil {
				return err
			}
			id, err := cli.clusterID(cmd.Context(), k8sCluster)
			if err != nil {
				return err
			}
			ops, err := operationsClient(gf)
			if err != nil {
				return err
			}
			resp, err := ops.UpgradeKubernetes(cmd.Context(), connect.NewRequest(&sigilsv1.UpgradeKubernetesRequest{
				ClusterId: id, TargetK8SVersion: k8sVer, DryRun: k8sDryRun,
				Hold: k8sHold, HoldReason: k8sHoldReason, IgnoreWindow: k8sIgnoreWindow,
			}))
			if err != nil {
				return err
			}
			return printProto(cmd, resp.Msg)
		},
	}
	k8sCmd.Flags().StringVar(&k8sCluster, "cluster", "", "Cluster ID or name")
	k8sCmd.Flags().StringVar(&k8sVer, "version", "", "Target Kubernetes version (e.g. v1.33.1)")
	k8sCmd.Flags().BoolVar(&k8sHold, "hold", false, "Allow a target other than desired and hold declarative rollouts")
	k8sCmd.Flags().StringVar(&k8sHoldReason, "hold-reason", "", "Reason recorded with --hold")
	k8sCmd.Flags().BoolVar(&k8sIgnoreWindow, "ignore-window", false, "Start outside the policy's maintenance windows")
	k8sCmd.Flags().BoolVar(&k8sDryRun, "dry-run", false, "Plan upgrade without modifying cluster")
	_ = k8sCmd.MarkFlagRequired("cluster")
	_ = k8sCmd.MarkFlagRequired("version")

	upg.AddCommand(talosCmd, k8sCmd)
	return upg
}

func operationsClient(gf *globalFlags) (sigilsv1connect.OperationsServiceClient, error) {
	cc, err := gf.resolveContext()
	if err != nil {
		return nil, err
	}
	hc, err := newConnectHTTPClient(cc)
	if err != nil {
		return nil, err
	}
	return sigilsv1connect.NewOperationsServiceClient(hc, cc.Endpoint, clientOpts(cc)...), nil
}
