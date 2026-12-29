package cmd

import (
	"context"
	"fmt"
	"log/slog"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/spf13/cobra"

	"github.com/dusto/sigils/internal/api"
	"github.com/dusto/sigils/internal/auth"
	"github.com/dusto/sigils/internal/boothttp"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/repository/postgres"
	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/server"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
)

func newServerCmd(logger *slog.Logger, registry *prometheus.Registry) *cobra.Command {
	var (
		sqlitePath       string
		postgresDSN      string
		keyFile          string
		listenAddr       string
		metricsAddr      string
		bootHTTPListen   string
		bootCIDRs        []string
		bootAutoDiscover bool
		tlsCert          string
		tlsKey           string
		tlsClientCA      string
		tlsPQCOnly       bool
		h2cEnabled       bool
	)

	cmd := &cobra.Command{
		Use:   "server",
		Short: "Run the Sigils v2 ConnectRPC control plane",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			var st store.Store
			var err error
			if postgresDSN != "" {
				st, err = postgres.Open(ctx, postgres.OpenOptions{
					DSN:     postgresDSN,
					PQCOnly: tlsPQCOnly,
				})
			} else {
				st, err = sqlite.Open(ctx, sqlitePath)
			}
			if err != nil {
				return fmt.Errorf("open store: %w", err)
			}

			km, err := sigilscrypto.LoadOrCreateKeyFile(keyFile)
			if err != nil {
				_ = st.Close()
				return fmt.Errorf("init key manager: %w", err)
			}

			celEng, err := inventory.NewCELEngine()
			if err != nil {
				_ = st.Close()
				return err
			}

			talosEng := talos.NewEngine(st, km)
			authz := auth.NewAuthorizer(st, nil)
			svcs := api.NewServices(api.Dependencies{
				Store:       st,
				KeyManager:  km,
				CELEngine:   celEng,
				TalosEngine: talosEng,
				AuthHandler: api.NewAuthHandler(st),
				CredHandler: api.NewCredentialHandler(st, km, nil, authz, nil),
			})

			if (tlsCert != "") != (tlsKey != "") {
				_ = st.Close()
				return fmt.Errorf("incomplete TLS flags: both --tls-cert and --tls-key must be set")
			}
			var tlsOpts *sigilscrypto.TLSOptions
			if tlsCert != "" && tlsKey != "" {
				tlsOpts = &sigilscrypto.TLSOptions{
					CertFile:     tlsCert,
					KeyFile:      tlsKey,
					ClientCAFile: tlsClientCA,
					PQCOnly:      tlsPQCOnly,
				}
			}

			srv, err := server.New(server.Config{
				ControlPlaneAddr: listenAddr,
				MetricsAddr:      metricsAddr,
				TLS:              tlsOpts,
				H2C:              h2cEnabled,
				BootHTTP: boothttp.Options{
					Enabled:       bootHTTPListen != "",
					ListenAddr:    bootHTTPListen,
					CIDRAllowlist: bootCIDRs,
					AutoDiscover:  bootAutoDiscover,
				},
				Logger:   logger,
				Registry: registry,
			}, st, svcs, talosEng)
			if err != nil {
				_ = st.Close()
				return err
			}
			return srv.Run(ctx)
		},
	}

	cmd.Flags().StringVar(&sqlitePath, "sqlite", filepath.Join(".", "sigils.db"), "Path to SQLite database file")
	cmd.Flags().StringVar(&postgresDSN, "postgres-dsn", "", "PostgreSQL DSN (uses PostgreSQL backend when set)")
	cmd.Flags().StringVar(&keyFile, "key-file", filepath.Join(".", "sigils.key"), "Path to local ML-KEM-1024 master keyfile")
	cmd.Flags().StringVar(&listenAddr, "listen", ":9090", "ConnectRPC control-plane listen address")
	cmd.Flags().StringVar(&metricsAddr, "metrics-listen", ":9001", "Prometheus metrics listen address")
	cmd.Flags().StringVar(&bootHTTPListen, "boot-http-listen", "", "Enable optional Boot HTTP listener at address (e.g. :8888; disabled by default)")
	cmd.Flags().StringSliceVar(&bootCIDRs, "boot-cidr-allowlist", nil, "Optional CIDR allowlist for Boot HTTP requests")
	cmd.Flags().BoolVar(&bootAutoDiscover, "boot-auto-discover", false, "Record unknown Boot HTTP callers as discovered machines")
	cmd.Flags().StringVar(&tlsCert, "tls-cert", "", "Path to TLS certificate PEM")
	cmd.Flags().StringVar(&tlsKey, "tls-key", "", "Path to TLS private key PEM")
	cmd.Flags().StringVar(&tlsClientCA, "tls-client-ca", "", "Optional client CA bundle PEM for mTLS")
	cmd.Flags().BoolVar(&tlsPQCOnly, "tls-pqc-only", false, "Require hybrid/post-quantum TLS 1.3 key exchange")
	cmd.Flags().BoolVar(&h2cEnabled, "h2c", false, "Allow plaintext HTTP/2 (h2c) behind an internal mesh")
	return cmd
}
