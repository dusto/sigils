package cmd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/internal/api"
	"github.com/dusto/sigils/internal/auth"
	"github.com/dusto/sigils/internal/boothttp"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/plugin"
	"github.com/dusto/sigils/internal/reconcile/local"
	"github.com/dusto/sigils/internal/repository/postgres"
	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/server"
	"github.com/dusto/sigils/internal/state"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
)

// EnricherConfig configures a single enricher in the server's ordered enrichment chain (S-0008 R1, R2).
type EnricherConfig struct {
	Name     string   `yaml:"name"`
	Type     string   `yaml:"type"` // "static_file" | "http_webhook" | "dns" | "grpc" | "subprocess"
	Path     string   `yaml:"path,omitempty"`
	URL      string   `yaml:"url,omitempty"`
	Endpoint string   `yaml:"endpoint,omitempty"`
	Token    string   `yaml:"token,omitempty"`
	Binary   string   `yaml:"binary,omitempty"`
	Args     []string `yaml:"args,omitempty"`
	Env      []string `yaml:"env,omitempty"`
	CAFile   string   `yaml:"ca_file,omitempty"`
	CertFile string   `yaml:"cert_file,omitempty"`
	KeyFile  string   `yaml:"key_file,omitempty"`
	PQCOnly  bool     `yaml:"pqc_only,omitempty"`
}

// ServerConfigFile is the declarative YAML server configuration file.
type ServerConfigFile struct {
	Auth      auth.Config      `yaml:"auth"`
	Enrichers []EnricherConfig `yaml:"enrichers,omitempty"`
	Reconcile struct {
		Interval string `yaml:"interval,omitempty"`
		Disabled bool   `yaml:"disabled,omitempty"`
	} `yaml:"reconcile,omitempty"`
	Executor struct {
		Mode     string `yaml:"mode"` // "local" | "grpc"
		Endpoint string `yaml:"endpoint"`
		Token    string `yaml:"token"`
		Issuer   string `yaml:"issuer"`  // expected callback principal issuer for remote executor (required when mode=grpc)
		Subject  string `yaml:"subject"` // expected callback principal subject bound to dispatched operations (required when mode=grpc)
	} `yaml:"executor"`
	BootHTTP struct {
		Enabled           bool     `yaml:"enabled"`
		Listen            string   `yaml:"listen"`
		CIDRAllowlist     []string `yaml:"cidr_allowlist"`
		ProvisioningToken string   `yaml:"provisioning_token"`
		AutoDiscover      bool     `yaml:"auto_discover"`
	} `yaml:"boot_http"`
}

// BuildEnricherRouter constructs an EnricherRouter from declarative server enricher configs
// (built-in static_file/http_webhook/dns, remote grpc, and Unix-socket subprocess plugins — S-0008 R1, R2).
func BuildEnricherRouter(ctx context.Context, st store.Store, cel *inventory.CELEngine, cfgs []EnricherConfig) (*inventory.EnricherRouter, func() error, error) {
	var (
		enrichers []inventory.Enricher
		subprocs  []*plugin.SubprocessPlugin
	)
	cleanup := func() error {
		var err error
		for _, sp := range subprocs {
			err = errors.Join(err, sp.Close())
		}
		return err
	}

	for i, cfg := range cfgs {
		name := strings.TrimSpace(cfg.Name)
		kind := strings.ToLower(strings.TrimSpace(cfg.Type))
		if name == "" {
			name = fmt.Sprintf("%s-%d", kind, i)
		}
		switch kind {
		case "static_file", "static":
			if strings.TrimSpace(cfg.Path) == "" {
				_ = cleanup()
				return nil, nil, fmt.Errorf("enricher %q (static_file): path is required", name)
			}
			enrichers = append(enrichers, plugin.NewStaticFileEnricher(name, cfg.Path))
		case "http_webhook", "webhook", "http":
			if strings.TrimSpace(cfg.URL) == "" {
				_ = cleanup()
				return nil, nil, fmt.Errorf("enricher %q (http_webhook): url is required", name)
			}
			enrichers = append(enrichers, plugin.NewHTTPWebhookEnricher(name, cfg.URL, cfg.Token, nil))
		case "dns":
			enrichers = append(enrichers, plugin.NewDNSEnricher(name))
		case "grpc", "remote":
			if strings.TrimSpace(cfg.Endpoint) == "" {
				_ = cleanup()
				return nil, nil, fmt.Errorf("enricher %q (grpc): endpoint is required", name)
			}
			var tlsOpts *sigilscrypto.TLSOptions
			if cfg.CAFile != "" || cfg.CertFile != "" || cfg.KeyFile != "" || cfg.PQCOnly {
				tlsOpts = &sigilscrypto.TLSOptions{
					RootCAFile: cfg.CAFile,
					CertFile:   cfg.CertFile,
					KeyFile:    cfg.KeyFile,
					PQCOnly:    cfg.PQCOnly,
				}
			}
			re, err := plugin.NewRemoteEnricher(plugin.ClientConfig{
				Name:        name,
				Endpoint:    cfg.Endpoint,
				BearerToken: cfg.Token,
				TLS:         tlsOpts,
			}, nil)
			if err != nil {
				_ = cleanup()
				return nil, nil, fmt.Errorf("enricher %q (grpc): %w", name, err)
			}
			enrichers = append(enrichers, re)
		case "subprocess", "binary":
			if strings.TrimSpace(cfg.Binary) == "" {
				_ = cleanup()
				return nil, nil, fmt.Errorf("enricher %q (subprocess): binary is required", name)
			}
			sp := &plugin.SubprocessPlugin{
				Name:       name,
				BinaryPath: cfg.Binary,
				Args:       cfg.Args,
				Env:        cfg.Env,
			}
			if err := sp.Start(ctx, 10*time.Second); err != nil {
				_ = cleanup()
				return nil, nil, fmt.Errorf("enricher %q (subprocess): %w", name, err)
			}
			subprocs = append(subprocs, sp)
			re, err := plugin.NewRemoteEnricher(plugin.ClientConfig{
				Name:        name,
				Endpoint:    sp.Endpoint(),
				BearerToken: cfg.Token,
			}, nil)
			if err != nil {
				_ = cleanup()
				return nil, nil, fmt.Errorf("enricher %q (subprocess client): %w", name, err)
			}
			enrichers = append(enrichers, re)
		default:
			_ = cleanup()
			return nil, nil, fmt.Errorf("enricher %q: unsupported type %q (expected static_file, http_webhook, dns, grpc, or subprocess)", name, cfg.Type)
		}
	}

	return inventory.NewEnricherRouter(st, cel, enrichers...), cleanup, nil
}

// BootstrapInit initializes Day-0 local SQLite, PQC keyfile, and local bootstrap bearer token in clientConfigPath (S-0007 R1).
func BootstrapInit(dataDir, clientConfigPath string) (dbPath, keyPath, rawToken, tokenHash string, err error) {
	if dataDir == "" {
		dataDir = "."
	}
	dbPath = filepath.Join(dataDir, "sigils.db")
	keyPath = filepath.Join(dataDir, "sigils.key")
	if _, err = sigilscrypto.LoadOrCreateKeyFile(keyPath); err != nil {
		return "", "", "", "", err
	}
	rawToken, _, tokenHash, err = auth.GenerateServiceToken()
	if err != nil {
		return "", "", "", "", err
	}
	cfg, err := loadClientConfig(clientConfigPath)
	if err != nil {
		return "", "", "", "", err
	}
	cfg.CurrentContext = "bootstrap"
	cfg.Contexts["bootstrap"] = ClientContext{
		Endpoint: "http://127.0.0.1:9090",
		Token:    rawToken,
		H2C:      true,
	}
	if err := saveClientConfig(clientConfigPath, cfg); err != nil {
		return "", "", "", "", err
	}
	return dbPath, keyPath, rawToken, tokenHash, nil
}

func newServerCmd(logger *slog.Logger, registry *prometheus.Registry, gf *globalFlags) *cobra.Command {
	var (
		configFile                string
		bootstrapMode             bool
		sqlitePath                string
		postgresDSN               string
		postgresInsecurePlaintext bool
		keyFile                   string
		listenAddr                string
		metricsAddr               string
		bootHTTPListen            string
		bootCIDRs                 []string
		bootAutoDiscover          bool
		tlsCert                   string
		tlsKey                    string
		tlsClientCA               string
		tlsPQCOnly                bool
		h2cEnabled                bool
		executorMode              string
		executorEndpoint          string
		executorIssuer            string
		executorSubject           string
		reconcileInterval         time.Duration
	)

	cmd := &cobra.Command{
		Use:   "server",
		Short: "Run the Sigils v2 ConnectRPC control plane",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			var fileCfg ServerConfigFile
			if configFile != "" {
				raw, err := os.ReadFile(configFile)
				if err != nil {
					return fmt.Errorf("read server config %s: %w", configFile, err)
				}
				if err := yaml.Unmarshal(raw, &fileCfg); err != nil {
					return fmt.Errorf("parse server config %s: %w", configFile, err)
				}
			}

			if bootstrapMode {
				// Day-0 laptop bootstrap mode (S-0001 R3, S-0007 R1):
				// strict 127.0.0.1:9090, boot HTTP disabled unless --boot-http-listen is explicitly passed,
				// auto-init ./sigils.db + ./sigils.key + local bearer token in ~/.config/sigils/config.yaml.
				listenAddr = "127.0.0.1:9090"
				h2cEnabled = true
				dbPath, kPath, _, tokHash, err := BootstrapInit(".", gf.configPath)
				if err != nil {
					return fmt.Errorf("bootstrap init: %w", err)
				}
				sqlitePath = dbPath
				keyFile = kPath
				postgresDSN = ""
				fileCfg.Auth.StaticTokens = append(fileCfg.Auth.StaticTokens, auth.StaticBootstrapToken{
					TokenHash: tokHash,
					Subject:   "bootstrap-admin",
					Roles:     []string{"admin"},
				})
				logger.Info("Day-0 bootstrap mode initialized", "listen", listenAddr, "sqlite", sqlitePath, "key_file", keyFile)
			}

			var st store.Store
			var err error
			if postgresDSN != "" {
				st, err = postgres.Open(ctx, postgres.OpenOptions{
					DSN:                    postgresDSN,
					PQCOnly:                tlsPQCOnly,
					AllowInsecurePlaintext: postgresInsecurePlaintext,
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
			authz, err := auth.NewAuthorizer(st, fileCfg.Auth.Policies)
			if err != nil {
				_ = st.Close()
				return fmt.Errorf("init authorizer: %w", err)
			}
			auditLogger := auth.NewAuditLogger(st, logger)

			enricherRouter, cleanupEnrichers, err := BuildEnricherRouter(ctx, st, celEng, fileCfg.Enrichers)
			if err != nil {
				_ = st.Close()
				return fmt.Errorf("init enrichers: %w", err)
			}
			defer func() { _ = cleanupEnrichers() }()

			stateMgr := state.NewManager(st, km, nil)
			if _, err := stateMgr.ReconcileMasterKey(ctx); err != nil {
				logger.Warn("failed to reconcile pending master key activation on startup", "error", err)
			}

			svcs := api.NewServices(api.Dependencies{
				Store:          st,
				KeyManager:     km,
				CELEngine:      celEng,
				EnricherRouter: enricherRouter,
				TalosEngine:    talosEng,
				StateManager:   stateMgr,
				RenderAccess:   api.RenderAccessFromAuthorizer(authz),
				OpAccess:       api.OpAccessFromAuthorizer(authz),
				AuthHandler:    api.NewAuthHandler(st),
				CredHandler:    api.NewCredentialHandler(st, km, nil, authz, fileCfg.Auth.DefaultKubeconfigAuth),
			})

			// Wire executor: built-in local (default) or remote gRPC/Unix-socket plugin (S-0008 R1, R2).
			// Use Cobra's Changed("executor") so YAML-only executor.mode: grpc is not silently overridden
			// by --executor's default value "local".
			mode, ep, execIssuer, execSubject, err := resolveExecutorSettings(
				fileCfg,
				cmd.Flags().Changed("executor"),
				executorMode,
				executorEndpoint,
				executorIssuer,
				executorSubject,
			)
			if err != nil {
				_ = st.Close()
				return err
			}
			var bgTasks []func(ctx context.Context) error
			if mode == "grpc" {
				remoteExec, err := plugin.NewRemoteExecutor(plugin.ClientConfig{
					Endpoint:    ep,
					BearerToken: fileCfg.Executor.Token,
				}, nil)
				if err != nil {
					_ = st.Close()
					return fmt.Errorf("init remote executor: %w", err)
				}
				svcs.Operations.SetExecutor(remoteExec)
				svcs.Operations.SetRemoteExecutor(true)
				svcs.Operations.SetExecutorIdentity(execIssuer, execSubject)
			} else {
				localExec := local.NewExecutor(st, km, nil, talosEng, nil, func(ctx context.Context, ev *local.ProgressUpdate) error {
					internalCtx := auth.WithPrincipal(ctx, &auth.Principal{
						Issuer:     execIssuer,
						Subject:    execSubject,
						Roles:      []string{"admin"},
						AuthMethod: "internal",
					})
					_, err := svcs.Operations.ReportOperationProgress(internalCtx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
						OperationId:          ev.OperationID,
						MachineId:            ev.MachineID,
						Status:               ev.Status,
						Step:                 ev.Step,
						Message:              ev.Message,
						AppliedConfigHash:    ev.AppliedConfigHash,
						ObservedTalosVersion: ev.ObservedTalosVersion,
						ObservedK8SVersion:   ev.ObservedK8sVersion,
						ObservedSchematicId:  ev.ObservedSchematicID,
						ErrorMessage:         ev.ErrorMessage,
					}))
					return err
				})
				svcs.Operations.SetExecutor(localExec)
				svcs.Operations.SetExecutorIdentity(execIssuer, execSubject)
				if err := localExec.RecoverOrphanedOperations(ctx); err != nil {
					logger.Warn("failed to recover orphaned local operations on startup", "error", err)
				}

				// Start the automatic reconciliation controller loop unless explicitly disabled (S-0008 R2).
				if !fileCfg.Reconcile.Disabled {
					interval := reconcileInterval
					if !cmd.Flags().Changed("reconcile-interval") && strings.TrimSpace(fileCfg.Reconcile.Interval) != "" {
						parsed, pErr := time.ParseDuration(strings.TrimSpace(fileCfg.Reconcile.Interval))
						if pErr != nil {
							_ = st.Close()
							return fmt.Errorf("invalid reconcile.interval %q: %w", fileCfg.Reconcile.Interval, pErr)
						}
						interval = parsed
					}
					reconcileCtrl := local.NewReconcileController(st, talosEng, nil, localExec)
					reconcileCtrl.SetLogger(logger)
					bgTasks = append(bgTasks, func(bgCtx context.Context) error {
						return reconcileCtrl.Run(bgCtx, interval)
					})
				}
			}

			// Always install authentication, RBAC, and fail-closed audit interceptors (S-0009 R1..R3).
			chain, err := auth.NewChain(ctx, st, fileCfg.Auth)
			if err != nil {
				_ = st.Close()
				return fmt.Errorf("init auth chain: %w", err)
			}
			interceptor, err := auth.NewConnectInterceptor(chain, authz, auditLogger)
			if err != nil {
				_ = st.Close()
				return fmt.Errorf("init auth interceptor: %w", err)
			}
			handlerOpts := []connect.HandlerOption{
				connect.WithInterceptors(interceptor),
			}

			if (tlsCert != "") != (tlsKey != "") {
				_ = st.Close()
				return fmt.Errorf("incomplete TLS flags: both --tls-cert and --tls-key must be set")
			}
			var tlsOpts *sigilscrypto.TLSOptions
			if tlsCert != "" && tlsKey != "" && !bootstrapMode {
				tlsOpts = &sigilscrypto.TLSOptions{
					CertFile:     tlsCert,
					KeyFile:      tlsKey,
					ClientCAFile: tlsClientCA,
					PQCOnly:      tlsPQCOnly,
				}
			}

			bootEnabled := fileCfg.BootHTTP.Enabled || bootHTTPListen != ""
			bootAddr := fileCfg.BootHTTP.Listen
			if bootHTTPListen != "" {
				bootAddr = bootHTTPListen
			}
			cidrs := fileCfg.BootHTTP.CIDRAllowlist
			if len(bootCIDRs) > 0 {
				cidrs = bootCIDRs
			}

			srv, err := server.New(server.Config{
				ControlPlaneAddr: listenAddr,
				MetricsAddr:      metricsAddr,
				TLS:              tlsOpts,
				H2C:              h2cEnabled,
				HTTPMiddleware:   auth.HTTPContextMiddleware,
				HandlerOpts:      handlerOpts,
				BackgroundTasks:  bgTasks,
				BootHTTP: boothttp.Options{
					Enabled:           bootEnabled,
					ListenAddr:        bootAddr,
					CIDRAllowlist:     cidrs,
					ProvisioningToken: fileCfg.BootHTTP.ProvisioningToken,
					AutoDiscover:      fileCfg.BootHTTP.AutoDiscover || bootAutoDiscover,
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

	cmd.Flags().StringVar(&configFile, "server-config", "", "Path to YAML server configuration file")
	cmd.Flags().BoolVar(&bootstrapMode, "bootstrap", false, "Day-0 laptop bootstrap mode (127.0.0.1:9090, local SQLite + PQC key + local bearer token)")
	cmd.Flags().StringVar(&sqlitePath, "sqlite", filepath.Join(".", "sigils.db"), "Path to SQLite database file")
	cmd.Flags().StringVar(&postgresDSN, "postgres-dsn", "", "PostgreSQL DSN (uses PostgreSQL backend when set)")
	cmd.Flags().BoolVar(&postgresInsecurePlaintext, "postgres-insecure-plaintext", false, "Explicitly allow plaintext PostgreSQL TCP connections (local test or trusted mesh only)")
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
	cmd.Flags().StringVar(&executorMode, "executor", "local", "Operation executor mode (local | grpc)")
	cmd.Flags().StringVar(&executorEndpoint, "executor-endpoint", "", "Remote or unix:// ExecutorPluginService endpoint (when --executor=grpc)")
	cmd.Flags().StringVar(&executorSubject, "executor-subject", "", "Principal subject bound to operations dispatched to the remote executor (required when --executor=grpc)")
	cmd.Flags().StringVar(&executorIssuer, "executor-issuer", "", "Principal issuer bound to operations dispatched to the remote executor (required when --executor=grpc)")
	cmd.Flags().DurationVar(&reconcileInterval, "reconcile-interval", 30*time.Second, "Automatic reconciliation controller poll interval")
	return cmd
}

func resolveExecutorSettings(fileCfg ServerConfigFile, modeFlagChanged bool, flagMode, flagEndpoint, flagIssuer, flagSubject string) (mode, endpoint, issuer, subject string, err error) {
	switch {
	case modeFlagChanged:
		mode = strings.TrimSpace(flagMode)
	case strings.TrimSpace(fileCfg.Executor.Mode) != "":
		mode = strings.TrimSpace(fileCfg.Executor.Mode)
	default:
		mode = "local"
	}

	switch mode {
	case "local":
		return "local", "", "sigils:internal", "sigils-local-executor", nil
	case "grpc":
		endpoint = firstNonEmpty(flagEndpoint, fileCfg.Executor.Endpoint)
		if endpoint == "" {
			return "", "", "", "", fmt.Errorf("remote gRPC executor requires --executor-endpoint (or executor.endpoint in server config)")
		}
		issuer = firstNonEmpty(flagIssuer, fileCfg.Executor.Issuer)
		if issuer == "" {
			return "", "", "", "", fmt.Errorf("remote gRPC executor requires --executor-issuer (or executor.issuer in server config) to unambiguously bind operation callback ownership")
		}
		subject = firstNonEmpty(flagSubject, fileCfg.Executor.Subject)
		if subject == "" {
			return "", "", "", "", fmt.Errorf("remote gRPC executor requires --executor-subject (or executor.subject in server config) to unambiguously bind operation callback ownership")
		}
		return "grpc", endpoint, issuer, subject, nil
	default:
		return "", "", "", "", fmt.Errorf("unsupported executor mode %q (expected local or grpc)", mode)
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}
