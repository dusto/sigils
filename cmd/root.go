package cmd

import (
	"log/slog"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/spf13/cobra"
)

// NewRoot constructs the v2 Sigils CLI root command.
func NewRoot(logger *slog.Logger, registry *prometheus.Registry) *cobra.Command {
	gf := &globalFlags{}
	root := &cobra.Command{
		Use:   "sigils",
		Short: "Sigils — Talos Linux configuration control plane and lifecycle orchestrator",
	}
	root.PersistentFlags().StringVar(&gf.configPath, "config", "", "Path to CLI config file (default ~/.config/sigils/config.yaml)")
	root.PersistentFlags().StringVar(&gf.context, "context", "", "Named CLI context to use")
	root.PersistentFlags().StringVar(&gf.endpoint, "endpoint", "", "Override Sigils control-plane endpoint URL")
	root.PersistentFlags().StringVar(&gf.token, "token", "", "Override Bearer token")
	root.PersistentFlags().BoolVar(&gf.h2c, "h2c", false, "Use plaintext HTTP/2 (h2c)")

	root.AddCommand(
		newServerCmd(logger, registry, gf),
		newLoginCmd(gf),
		newStateCmd(gf),
		newTopologyCmd(gf),
		newMachineCmd(gf),
		newPoolCmd(gf),
		newClusterCmd(gf),
		newPatchCmd(gf),
		newLabelRuleCmd(gf),
		newSchematicCmd(gf),
		newConfigCmd(gf),
		newApplyCmd(gf),
		newUpgradeCmd(gf),
		newTalosconfigCmd(gf),
		newKubeconfigCmd(gf),
		newExecCredentialCmd(gf),
		newAuthCmd(gf),
		newVersionsCmd(gf),
		newRolloutCmd(gf),
		newRolloutPolicyCmd(gf),
	)
	return root
}
