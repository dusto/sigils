package cmd

import (
	"log/slog"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/spf13/cobra"
)

// NewRoot constructs the v2 Sigils CLI root command.
func NewRoot(logger *slog.Logger, registry *prometheus.Registry) *cobra.Command {
	root := &cobra.Command{
		Use:   "sigils",
		Short: "Sigils — Talos Linux configuration control plane and lifecycle orchestrator",
	}
	root.AddCommand(newServerCmd(logger, registry))
	return root
}
