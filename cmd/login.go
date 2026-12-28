package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
)

func newLoginCmd(gf *globalFlags) *cobra.Command {
	var (
		ctxName  string
		endpoint string
		token    string
		caFile   string
		pqcOnly  bool
		h2c      bool
	)
	cmd := &cobra.Command{
		Use:   "login",
		Short: "Configure a Sigils CLI context and store credentials in ~/.config/sigils/config.yaml",
		RunE: func(cmd *cobra.Command, args []string) error {
			if endpoint == "" {
				return fmt.Errorf("--endpoint is required")
			}
			if ctxName == "" {
				ctxName = "default"
			}
			cfg, err := loadClientConfig(gf.configPath)
			if err != nil {
				return err
			}
			cfg.CurrentContext = ctxName
			cfg.Contexts[ctxName] = ClientContext{
				Endpoint:   endpoint,
				Token:      token,
				TLSCAFile:  caFile,
				TLSPQCOnly: pqcOnly,
				H2C:        h2c,
			}
			if err := saveClientConfig(gf.configPath, cfg); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Saved context %q (%s)\n", ctxName, endpoint)
			return nil
		},
	}
	cmd.Flags().StringVar(&ctxName, "name", "default", "Context name")
	cmd.Flags().StringVar(&endpoint, "endpoint", "", "Sigils control-plane URL")
	cmd.Flags().StringVar(&token, "token", "", "Bearer/OIDC token")
	cmd.Flags().StringVar(&caFile, "ca-file", "", "TLS CA certificate file")
	cmd.Flags().BoolVar(&pqcOnly, "tls-pqc-only", false, "Enforce hybrid/PQC TLS 1.3 key exchange")
	cmd.Flags().BoolVar(&h2c, "h2c", false, "Use plaintext HTTP/2 (h2c)")
	return cmd
}
