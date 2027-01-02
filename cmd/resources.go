package cmd

import (
	"encoding/json"
	"fmt"
	"time"

	"connectrpc.com/connect"
	"github.com/spf13/cobra"
	"google.golang.org/protobuf/types/known/durationpb"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/gen/proto/sigils/v1/sigilsv1connect"
)

func printJSON(cmd *cobra.Command, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(cmd.OutOrStdout(), string(b))
	return err
}

func newTopologyCmd(gf *globalFlags) *cobra.Command {
	top := &cobra.Command{Use: "topology", Short: "Manage composable TopologyNode hierarchy"}
	top.AddCommand(&cobra.Command{
		Use: "list", Short: "List topology nodes",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cc, err := gf.resolveContext()
			if err != nil {
				return err
			}
			hc, err := newConnectHTTPClient(cc)
			if err != nil {
				return err
			}
			cli := sigilsv1connect.NewTopologyServiceClient(hc, cc.Endpoint, clientOpts(cc)...)
			resp, err := cli.ListTopologyNodes(cmd.Context(), connect.NewRequest(&sigilsv1.ListTopologyNodesRequest{}))
			if err != nil {
				return err
			}
			return printJSON(cmd, resp.Msg.GetNodes())
		},
	})
	var pathStr string
	ensureCmd := &cobra.Command{
		Use: "ensure", Short: "Ensure a topology path (e.g. 'site:dc1 / cab-pair:pair-01 / cabinet:cab-01a')",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cc, err := gf.resolveContext()
			if err != nil {
				return err
			}
			hc, err := newConnectHTTPClient(cc)
			if err != nil {
				return err
			}
			cli := sigilsv1connect.NewTopologyServiceClient(hc, cc.Endpoint, clientOpts(cc)...)
			resp, err := cli.EnsureTopologyPath(cmd.Context(), connect.NewRequest(&sigilsv1.EnsureTopologyPathRequest{Path: pathStr}))
			if err != nil {
				return err
			}
			return printJSON(cmd, resp.Msg)
		},
	}
	ensureCmd.Flags().StringVar(&pathStr, "path", "", "Slash-delimited kind:name topology path")
	_ = ensureCmd.MarkFlagRequired("path")
	top.AddCommand(ensureCmd)
	return top
}

func newMachineCmd(gf *globalFlags) *cobra.Command {
	mCmd := &cobra.Command{Use: "machine", Short: "Manage provider-agnostic Machines"}
	var clusterFilter string
	listCmd := &cobra.Command{
		Use: "list", Short: "List machines",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cc, err := gf.resolveContext()
			if err != nil {
				return err
			}
			hc, err := newConnectHTTPClient(cc)
			if err != nil {
				return err
			}
			cli := sigilsv1connect.NewMachineServiceClient(hc, cc.Endpoint, clientOpts(cc)...)
			resp, err := cli.ListMachines(cmd.Context(), connect.NewRequest(&sigilsv1.ListMachinesRequest{ClusterId: clusterFilter}))
			if err != nil {
				return err
			}
			return printJSON(cmd, resp.Msg.GetMachines())
		},
	}
	listCmd.Flags().StringVar(&clusterFilter, "cluster", "", "Filter by cluster ID")
	mCmd.AddCommand(listCmd)
	return mCmd
}

func newPoolCmd(gf *globalFlags) *cobra.Command {
	pCmd := &cobra.Command{Use: "pool", Short: "Manage MachinePools"}
	pCmd.AddCommand(&cobra.Command{
		Use: "list", Short: "List machine pools",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cc, err := gf.resolveContext()
			if err != nil {
				return err
			}
			hc, err := newConnectHTTPClient(cc)
			if err != nil {
				return err
			}
			cli := sigilsv1connect.NewMachinePoolServiceClient(hc, cc.Endpoint, clientOpts(cc)...)
			resp, err := cli.ListPools(cmd.Context(), connect.NewRequest(&sigilsv1.ListPoolsRequest{}))
			if err != nil {
				return err
			}
			return printJSON(cmd, resp.Msg.GetPools())
		},
	})
	return pCmd
}

func newClusterCmd(gf *globalFlags) *cobra.Command {
	cCmd := &cobra.Command{Use: "cluster", Short: "Manage Talos Kubernetes clusters"}
	cCmd.AddCommand(newClusterHoldCmds(gf)...)
	cCmd.AddCommand(&cobra.Command{
		Use: "list", Short: "List clusters",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cc, err := gf.resolveContext()
			if err != nil {
				return err
			}
			hc, err := newConnectHTTPClient(cc)
			if err != nil {
				return err
			}
			cli := sigilsv1connect.NewClusterServiceClient(hc, cc.Endpoint, clientOpts(cc)...)
			resp, err := cli.ListClusters(cmd.Context(), connect.NewRequest(&sigilsv1.ListClustersRequest{}))
			if err != nil {
				return err
			}
			return printJSON(cmd, resp.Msg.GetClusters())
		},
	})
	return cCmd
}

func newPatchCmd(gf *globalFlags) *cobra.Command {
	pCmd := &cobra.Command{Use: "patch", Short: "Manage unified Patches and PatchBindings"}
	pCmd.AddCommand(&cobra.Command{
		Use: "list", Short: "List patches",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cc, err := gf.resolveContext()
			if err != nil {
				return err
			}
			hc, err := newConnectHTTPClient(cc)
			if err != nil {
				return err
			}
			cli := sigilsv1connect.NewPatchServiceClient(hc, cc.Endpoint, clientOpts(cc)...)
			resp, err := cli.ListPatches(cmd.Context(), connect.NewRequest(&sigilsv1.ListPatchesRequest{}))
			if err != nil {
				return err
			}
			return printJSON(cmd, resp.Msg.GetPatches())
		},
	})
	return pCmd
}

func newLabelRuleCmd(gf *globalFlags) *cobra.Command {
	rCmd := &cobra.Command{Use: "label-rule", Short: "Manage CEL LabelRules"}
	rCmd.AddCommand(&cobra.Command{
		Use: "list", Short: "List label rules",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cc, err := gf.resolveContext()
			if err != nil {
				return err
			}
			hc, err := newConnectHTTPClient(cc)
			if err != nil {
				return err
			}
			cli := sigilsv1connect.NewLabelRuleServiceClient(hc, cc.Endpoint, clientOpts(cc)...)
			resp, err := cli.ListLabelRules(cmd.Context(), connect.NewRequest(&sigilsv1.ListLabelRulesRequest{}))
			if err != nil {
				return err
			}
			return printJSON(cmd, resp.Msg.GetRules())
		},
	})
	return rCmd
}

func newSchematicCmd(gf *globalFlags) *cobra.Command {
	sCmd := &cobra.Command{Use: "schematic", Short: "Manage Image Factory SchematicRules"}
	sCmd.AddCommand(&cobra.Command{
		Use: "list", Short: "List schematic rules",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cc, err := gf.resolveContext()
			if err != nil {
				return err
			}
			hc, err := newConnectHTTPClient(cc)
			if err != nil {
				return err
			}
			cli := sigilsv1connect.NewSchematicServiceClient(hc, cc.Endpoint, clientOpts(cc)...)
			resp, err := cli.ListSchematicRules(cmd.Context(), connect.NewRequest(&sigilsv1.ListSchematicRulesRequest{}))
			if err != nil {
				return err
			}
			return printJSON(cmd, resp.Msg.GetRules())
		},
	})
	return sCmd
}

func newConfigCmd(gf *globalFlags) *cobra.Command {
	cfgCmd := &cobra.Command{Use: "config", Short: "Render and diff machine configurations"}
	cfgCmd.AddCommand(&cobra.Command{
		Use: "render <machine-id>", Args: cobra.ExactArgs(1), Short: "Render machine configuration",
		RunE: func(cmd *cobra.Command, args []string) error {
			cc, err := gf.resolveContext()
			if err != nil {
				return err
			}
			hc, err := newConnectHTTPClient(cc)
			if err != nil {
				return err
			}
			cli := sigilsv1connect.NewConfigServiceClient(hc, cc.Endpoint, clientOpts(cc)...)
			resp, err := cli.RenderMachineConfig(cmd.Context(), connect.NewRequest(&sigilsv1.RenderMachineConfigRequest{MachineId: args[0]}))
			if err != nil {
				return err
			}
			_, err = cmd.OutOrStdout().Write(resp.Msg.GetYaml())
			return err
		},
	})
	cfgCmd.AddCommand(&cobra.Command{
		Use: "diff <machine-id>", Args: cobra.ExactArgs(1), Short: "Diff desired vs applied machine configuration",
		RunE: func(cmd *cobra.Command, args []string) error {
			cc, err := gf.resolveContext()
			if err != nil {
				return err
			}
			hc, err := newConnectHTTPClient(cc)
			if err != nil {
				return err
			}
			cli := sigilsv1connect.NewConfigServiceClient(hc, cc.Endpoint, clientOpts(cc)...)
			resp, err := cli.DiffMachineConfig(cmd.Context(), connect.NewRequest(&sigilsv1.DiffMachineConfigRequest{MachineId: args[0]}))
			if err != nil {
				return err
			}
			return printJSON(cmd, resp.Msg)
		},
	})
	return cfgCmd
}

func newApplyCmd(gf *globalFlags) *cobra.Command {
	var mode string
	var insecure, dryRun bool
	cmd := &cobra.Command{
		Use:     "apply <machine-id>",
		Aliases: []string{"reconcile"},
		Args:    cobra.ExactArgs(1),
		Short:   "Apply rendered Talos machine config to a live node",
		RunE: func(cmd *cobra.Command, args []string) error {
			cc, err := gf.resolveContext()
			if err != nil {
				return err
			}
			hc, err := newConnectHTTPClient(cc)
			if err != nil {
				return err
			}
			cli := sigilsv1connect.NewOperationsServiceClient(hc, cc.Endpoint, clientOpts(cc)...)
			resp, err := cli.ApplyMachineConfig(cmd.Context(), connect.NewRequest(&sigilsv1.ApplyMachineConfigRequest{
				MachineId:               args[0],
				ApplyMode:               mode,
				InsecureMaintenanceMode: insecure,
				DryRun:                  dryRun,
			}))
			if err != nil {
				return err
			}
			return printJSON(cmd, resp.Msg.GetOperation())
		},
	}
	cmd.Flags().StringVar(&mode, "mode", "AUTO", "Talos apply mode (AUTO|NO_REBOOT|STAGED|REBOOT|TRY)")
	cmd.Flags().BoolVar(&insecure, "insecure", false, "Push outbound in Talos Maintenance Mode")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Run Talos DryRun pre-check only")
	return cmd
}

func newTalosconfigCmd(gf *globalFlags) *cobra.Command {
	var clusterID string
	var roles, endpoints []string
	var ttl time.Duration
	cmd := &cobra.Command{
		Use:   "talosconfig",
		Short: "Mint a short-lived talosconfig via CredentialService",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cc, err := gf.resolveContext()
			if err != nil {
				return err
			}
			hc, err := newConnectHTTPClient(cc)
			if err != nil {
				return err
			}
			cli := sigilsv1connect.NewCredentialServiceClient(hc, cc.Endpoint, clientOpts(cc)...)
			resp, err := cli.MintTalosConfig(cmd.Context(), connect.NewRequest(&sigilsv1.MintTalosConfigRequest{
				ClusterId: clusterID,
				Roles:     roles,
				Endpoints: endpoints,
				Ttl:       durationpb.New(ttl),
			}))
			if err != nil {
				return err
			}
			_, err = cmd.OutOrStdout().Write(resp.Msg.GetTalosconfigYaml())
			return err
		},
	}
	cmd.Flags().StringVar(&clusterID, "cluster", "", "Cluster ID or name")
	cmd.Flags().StringSliceVar(&roles, "roles", []string{"os:reader"}, "Requested Talos roles")
	cmd.Flags().StringSliceVar(&endpoints, "endpoints", nil, "Talos apid endpoints")
	cmd.Flags().DurationVar(&ttl, "ttl", 30*time.Minute, "Requested certificate TTL")
	_ = cmd.MarkFlagRequired("cluster")
	return cmd
}

func newKubeconfigCmd(gf *globalFlags) *cobra.Command {
	var clusterID, contextName, namespace string
	var clientCert bool
	var groups []string
	var ttl time.Duration
	cmd := &cobra.Command{
		Use:   "kubeconfig",
		Short: "Fetch cluster-configured OIDC kubeconfig (or mint a short-lived client-cert kubeconfig with --client-cert)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cc, err := gf.resolveContext()
			if err != nil {
				return err
			}
			hc, err := newConnectHTTPClient(cc)
			if err != nil {
				return err
			}
			cli := sigilsv1connect.NewCredentialServiceClient(hc, cc.Endpoint, clientOpts(cc)...)
			if clientCert {
				resp, err := cli.MintKubeconfig(cmd.Context(), connect.NewRequest(&sigilsv1.MintKubeconfigRequest{
					ClusterId: clusterID,
					Groups:    groups,
					Ttl:       durationpb.New(ttl),
					Format:    sigilsv1.KubeconfigFormat_KUBECONFIG_FORMAT_YAML,
				}))
				if err != nil {
					return err
				}
				_, err = cmd.OutOrStdout().Write(resp.Msg.GetData())
				return err
			}
			resp, err := cli.GetKubeconfig(cmd.Context(), connect.NewRequest(&sigilsv1.GetKubeconfigRequest{
				ClusterId:   clusterID,
				ContextName: contextName,
				Namespace:   namespace,
			}))
			if err != nil {
				return err
			}
			_, err = cmd.OutOrStdout().Write(resp.Msg.GetKubeconfigYaml())
			return err
		},
	}
	cmd.Flags().StringVar(&clusterID, "cluster", "", "Cluster ID or name")
	cmd.Flags().StringVar(&contextName, "context-name", "", "Override kubeconfig context name")
	cmd.Flags().StringVar(&namespace, "namespace", "", "Override default namespace")
	cmd.Flags().BoolVar(&clientCert, "client-cert", false, "Mint a policy-gated short-lived client cert kubeconfig instead of OIDC/exec")
	cmd.Flags().StringSliceVar(&groups, "groups", []string{"system:authenticated"}, "Kubernetes groups (with --client-cert)")
	cmd.Flags().DurationVar(&ttl, "ttl", 30*time.Minute, "Certificate TTL (with --client-cert)")
	_ = cmd.MarkFlagRequired("cluster")
	return cmd
}

func newExecCredentialCmd(gf *globalFlags) *cobra.Command {
	var clusterID string
	var groups []string
	var ttl time.Duration
	cmd := &cobra.Command{
		Use:   "exec-credential",
		Short: "Print client.authentication.k8s.io/v1 ExecCredential JSON for kubectl",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cc, err := gf.resolveContext()
			if err != nil {
				return err
			}
			hc, err := newConnectHTTPClient(cc)
			if err != nil {
				return err
			}
			cli := sigilsv1connect.NewCredentialServiceClient(hc, cc.Endpoint, clientOpts(cc)...)
			resp, err := cli.MintKubeconfig(cmd.Context(), connect.NewRequest(&sigilsv1.MintKubeconfigRequest{
				ClusterId: clusterID,
				Groups:    groups,
				Ttl:       durationpb.New(ttl),
				Format:    sigilsv1.KubeconfigFormat_KUBECONFIG_FORMAT_EXEC_CREDENTIAL,
			}))
			if err != nil {
				return err
			}
			_, err = cmd.OutOrStdout().Write(resp.Msg.GetData())
			return err
		},
	}
	cmd.Flags().StringVar(&clusterID, "cluster", "", "Cluster ID or name")
	cmd.Flags().StringSliceVar(&groups, "groups", []string{"system:masters"}, "Requested Kubernetes groups")
	cmd.Flags().DurationVar(&ttl, "ttl", 15*time.Minute, "Requested certificate TTL")
	_ = cmd.MarkFlagRequired("cluster")
	return cmd
}

func newAuthCmd(gf *globalFlags) *cobra.Command {
	aCmd := &cobra.Command{Use: "auth", Short: "Inspect caller identity, service tokens, policies, and audit logs"}
	aCmd.AddCommand(&cobra.Command{
		Use: "whoami", Short: "Show authenticated principal",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cc, err := gf.resolveContext()
			if err != nil {
				return err
			}
			hc, err := newConnectHTTPClient(cc)
			if err != nil {
				return err
			}
			cli := sigilsv1connect.NewAuthServiceClient(hc, cc.Endpoint, clientOpts(cc)...)
			resp, err := cli.WhoAmI(cmd.Context(), connect.NewRequest(&sigilsv1.WhoAmIRequest{}))
			if err != nil {
				return err
			}
			return printJSON(cmd, resp.Msg.GetPrincipal())
		},
	})
	aCmd.AddCommand(&cobra.Command{
		Use: "audit", Short: "List recent audit events",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cc, err := gf.resolveContext()
			if err != nil {
				return err
			}
			hc, err := newConnectHTTPClient(cc)
			if err != nil {
				return err
			}
			cli := sigilsv1connect.NewAuthServiceClient(hc, cc.Endpoint, clientOpts(cc)...)
			resp, err := cli.ListAuditEvents(cmd.Context(), connect.NewRequest(&sigilsv1.ListAuditEventsRequest{Limit: 100}))
			if err != nil {
				return err
			}
			return printJSON(cmd, resp.Msg.GetEvents())
		},
	})
	return aCmd
}
