package cmd

import (
	"connectrpc.com/connect"
	"github.com/spf13/cobra"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/gen/proto/sigils/v1/sigilsv1connect"
)

func newUpgradeCmd(gf *globalFlags) *cobra.Command {
	upg := &cobra.Command{
		Use:   "upgrade",
		Short: "Orchestrate failure-domain-aware Talos and Kubernetes upgrades",
	}

	var clusterID, targetVer, failureDomain string
	var maxConcurrency int32
	var dryRun bool

	talosCmd := &cobra.Command{
		Use:   "talos",
		Short: "Run a failure-domain-aware rolling Talos upgrade",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cc, err := gf.resolveContext()
			if err != nil {
				return err
			}
			hc, err := newConnectHTTPClient(cc)
			if err != nil {
				return err
			}
			cli := sigilsv1connect.NewOperationsServiceClient(hc, cc.Endpoint, clientOpts(cc)...)
			resp, err := cli.UpgradeTalos(cmd.Context(), connect.NewRequest(&sigilsv1.UpgradeTalosRequest{
				ClusterId:               clusterID,
				TargetTalosVersion:      targetVer,
				FailureDomainKind:       failureDomain,
				MaxConcurrencyPerDomain: maxConcurrency,
				DryRun:                  dryRun,
			}))
			if err != nil {
				return err
			}
			return printJSON(cmd, resp.Msg.GetOperation())
		},
	}
	talosCmd.Flags().StringVar(&clusterID, "cluster", "", "Cluster ID")
	talosCmd.Flags().StringVar(&targetVer, "version", "", "Target Talos version (e.g. v1.14.9)")
	talosCmd.Flags().StringVar(&failureDomain, "failure-domain", "cab-pair", "TopologyNode failure domain kind")
	talosCmd.Flags().Int32Var(&maxConcurrency, "max-concurrency", 1, "Max concurrent workers per failure domain")
	talosCmd.Flags().BoolVar(&dryRun, "dry-run", false, "Plan upgrade without modifying nodes")
	_ = talosCmd.MarkFlagRequired("cluster")
	_ = talosCmd.MarkFlagRequired("version")

	var k8sCluster, k8sVer string
	var k8sDryRun bool
	k8sCmd := &cobra.Command{
		Use:   "kubernetes",
		Short: "Run an orchestrated Kubernetes upgrade",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cc, err := gf.resolveContext()
			if err != nil {
				return err
			}
			hc, err := newConnectHTTPClient(cc)
			if err != nil {
				return err
			}
			cli := sigilsv1connect.NewOperationsServiceClient(hc, cc.Endpoint, clientOpts(cc)...)
			resp, err := cli.UpgradeKubernetes(cmd.Context(), connect.NewRequest(&sigilsv1.UpgradeKubernetesRequest{
				ClusterId:        k8sCluster,
				TargetK8SVersion: k8sVer,
				DryRun:           k8sDryRun,
			}))
			if err != nil {
				return err
			}
			return printJSON(cmd, resp.Msg.GetOperation())
		},
	}
	k8sCmd.Flags().StringVar(&k8sCluster, "cluster", "", "Cluster ID")
	k8sCmd.Flags().StringVar(&k8sVer, "version", "", "Target Kubernetes version (e.g. v1.33.1)")
	k8sCmd.Flags().BoolVar(&k8sDryRun, "dry-run", false, "Plan upgrade without modifying cluster")
	_ = k8sCmd.MarkFlagRequired("cluster")
	_ = k8sCmd.MarkFlagRequired("version")

	upg.AddCommand(talosCmd, k8sCmd)
	return upg
}
