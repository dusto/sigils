package cmd

import (
	"bytes"
	"context"
	"crypto/tls"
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
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/spf13/cobra"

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
	"github.com/dusto/sigils/internal/rollout"
	"github.com/dusto/sigils/internal/server"
	"github.com/dusto/sigils/internal/state"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
	"github.com/dusto/sigils/internal/versions"
	"github.com/dusto/sigils/internal/versions/catalog"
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

// ServerTLSConfigFile configures file-backed TLS/mTLS settings in YAML server config (S-0002 R1, S-0013 R2).
type ServerTLSConfigFile struct {
	CertFile          string `yaml:"cert_file,omitempty"`
	KeyFile           string `yaml:"key_file,omitempty"`
	ClientCAFile      string `yaml:"client_ca_file,omitempty"`
	PQCOnly           bool   `yaml:"pqc_only,omitempty"`
	RequireClientCert bool   `yaml:"require_client_cert,omitempty"`
}

// ServerLifecycleConfigFile configures Kubernetes drain and hot-reload intervals in YAML server config (S-0013 R1..R3).
type ServerLifecycleConfigFile struct {
	ShutdownTimeout string `yaml:"shutdown_timeout,omitempty"`
	ShutdownDelay   string `yaml:"shutdown_delay,omitempty"`
	ReloadInterval  string `yaml:"reload_interval,omitempty"`
}

// VersionsConfigFile configures release inventory sync (S-0014). Changes take effect on restart.
type VersionsConfigFile struct {
	// SyncInterval between scheduled syncs (Go duration). Default "6h"; "0" disables scheduled
	// sync. Defaults to disabled in --bootstrap mode unless set explicitly.
	SyncInterval string `yaml:"sync_interval,omitempty"`
	// MirrorURL replaces every upstream with one JSON document (air-gapped installs).
	MirrorURL          string `yaml:"mirror_url,omitempty"`
	ImageFactoryURL    string `yaml:"image_factory_url,omitempty"`
	GitHubAPIURL       string `yaml:"github_api_url,omitempty"`
	KubeletRegistryURL string `yaml:"kubelet_registry_url,omitempty"`
	DLK8sURL           string `yaml:"dl_k8s_io_url,omitempty"`
	// CAFile replaces the system roots for upstream/mirror TLS verification.
	CAFile string `yaml:"ca_file,omitempty"`
}

// ServerConfigFile is the declarative YAML server configuration file.
type ServerConfigFile struct {
	Auth      auth.Config               `yaml:"auth"`
	TLS       ServerTLSConfigFile       `yaml:"tls,omitempty"`
	Server    ServerLifecycleConfigFile `yaml:"server,omitempty"`
	Enrichers []EnricherConfig          `yaml:"enrichers,omitempty"`
	Versions  VersionsConfigFile        `yaml:"versions,omitempty"`
	Reconcile struct {
		Interval string `yaml:"interval,omitempty"`
		Disabled bool   `yaml:"disabled,omitempty"`
		// HealthProbeInterval is the Talos-only health observer period ("0s" disables it).
		HealthProbeInterval string `yaml:"health_probe_interval,omitempty"`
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

// buildEnricherRouter constructs an EnricherRouter from declarative server enricher configs
// (built-in static_file/http_webhook/dns, remote grpc, and Unix-socket subprocess plugins — S-0008 R1, R2).
// preRead supplies already-read file contents (may be nil).
func buildEnricherRouter(lifeCtx, startupCtx context.Context, st store.Store, cel *inventory.CELEngine, cfgs []EnricherConfig, preRead map[string][]byte) (*inventory.EnricherRouter, func() error, error) {
	enrichers, cleanup, err := buildEnrichersWithFiles(lifeCtx, startupCtx, cfgs, preRead)
	if err != nil {
		return nil, nil, err
	}
	router := inventory.NewEnricherRouter(st, cel)
	router.ReplaceEnrichers(enrichers, cleanup)
	return router, router.Close, nil
}

func readPreReadOrFile(path string, preRead map[string][]byte) ([]byte, error) {
	p := strings.TrimSpace(path)
	if raw, ok := preRead[p]; ok {
		return raw, nil
	}
	return os.ReadFile(p)
}

func materializeAuthConfig(cfg auth.Config, preRead map[string][]byte) (auth.Config, error) {
	if len(preRead) == 0 || len(cfg.JWTIssuers) == 0 {
		return cfg, nil
	}
	out := cfg
	out.JWTIssuers = append([]auth.JWTIssuerConfig(nil), cfg.JWTIssuers...)
	for i := range out.JWTIssuers {
		iss := &out.JWTIssuers[i]
		if p := strings.TrimSpace(iss.PublicKeyFile); p != "" && len(iss.PublicKeyPEM) == 0 {
			if raw, ok := preRead[p]; ok {
				if len(bytes.TrimSpace(raw)) == 0 {
					return auth.Config{}, fmt.Errorf("init JWT issuer %q: read public_key_file %s: file is empty", iss.Issuer, p)
				}
				iss.PublicKeyPEM = raw
			}
		}
		if p := strings.TrimSpace(iss.JWKSFile); p != "" && len(iss.JWKSBytes) == 0 {
			if raw, ok := preRead[p]; ok {
				if len(bytes.TrimSpace(raw)) == 0 {
					return auth.Config{}, fmt.Errorf("init JWT issuer %q: read jwks_file %s: file is empty", iss.Issuer, p)
				}
				iss.JWKSBytes = raw
			}
		}
	}
	return out, nil
}

func buildEnrichersWithFiles(lifeCtx, startupCtx context.Context, cfgs []EnricherConfig, preRead map[string][]byte) ([]inventory.Enricher, func() error, error) {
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
					PQCOnly: cfg.PQCOnly,
				}
				if strings.TrimSpace(cfg.CAFile) != "" {
					caBytes, err := readPreReadOrFile(cfg.CAFile, preRead)
					if err != nil {
						_ = cleanup()
						return nil, nil, fmt.Errorf("enricher %q (grpc): read ca_file %s: %w", name, cfg.CAFile, err)
					}
					if len(bytes.TrimSpace(caBytes)) == 0 {
						_ = cleanup()
						return nil, nil, fmt.Errorf("enricher %q (grpc): read ca_file %s: file is empty", name, cfg.CAFile)
					}
					tlsOpts.RootCAPEM = caBytes
				}
				hasCert := strings.TrimSpace(cfg.CertFile) != ""
				hasKey := strings.TrimSpace(cfg.KeyFile) != ""
				if hasCert != hasKey {
					_ = cleanup()
					return nil, nil, fmt.Errorf("enricher %q (grpc): both cert_file and key_file must be provided", name)
				}
				if hasCert {
					certBytes, err := readPreReadOrFile(cfg.CertFile, preRead)
					if err != nil {
						_ = cleanup()
						return nil, nil, fmt.Errorf("enricher %q (grpc): read cert_file %s: %w", name, cfg.CertFile, err)
					}
					keyBytes, err := readPreReadOrFile(cfg.KeyFile, preRead)
					if err != nil {
						_ = cleanup()
						return nil, nil, fmt.Errorf("enricher %q (grpc): read key_file %s: %w", name, cfg.KeyFile, err)
					}
					pair, err := tls.X509KeyPair(certBytes, keyBytes)
					if err != nil {
						_ = cleanup()
						return nil, nil, fmt.Errorf("enricher %q (grpc): load client TLS keypair: %w", name, err)
					}
					tlsOpts.Certificates = []tls.Certificate{pair}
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
			if err := sp.StartWithStartupContext(lifeCtx, startupCtx, 10*time.Second); err != nil {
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

	return enrichers, cleanup, nil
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
		tlsRequireClientCert      bool
		h2cEnabled                bool
		executorMode              string
		executorEndpoint          string
		executorIssuer            string
		executorSubject           string
		reconcileInterval         time.Duration
		healthProbeInterval       time.Duration
		shutdownTimeout           time.Duration
		shutdownDelay             time.Duration
		reloadInterval            time.Duration
	)

	cmd := &cobra.Command{
		Use:   "server",
		Short: "Run the Sigils v2 ConnectRPC control plane",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			// Resolve Kubernetes-friendly environment variable fallbacks when CLI flags are unset.
			configFile = resolveFlagOrEnv(cmd, "server-config", configFile, "SIGILS_SERVER_CONFIG")
			postgresDSN = resolveFlagOrEnv(cmd, "postgres-dsn", postgresDSN, "SIGILS_POSTGRES_DSN")
			keyFile = resolveFlagOrEnv(cmd, "key-file", keyFile, "SIGILS_KEY_FILE")
			tlsCert, tlsCertPinned := resolveFlagOrEnvPinned(cmd, "tls-cert", tlsCert, "SIGILS_TLS_CERT")
			tlsKey, tlsKeyPinned := resolveFlagOrEnvPinned(cmd, "tls-key", tlsKey, "SIGILS_TLS_KEY")
			tlsClientCA, tlsClientCAPinned := resolveFlagOrEnvPinned(cmd, "tls-client-ca", tlsClientCA, "SIGILS_TLS_CLIENT_CA")

			overrides := reloadCLIOverrides{
				executorModeChanged:      cmd.Flags().Changed("executor"),
				flagExecutorMode:         executorMode,
				flagExecutorEndpoint:     executorEndpoint,
				flagExecutorIssuer:       executorIssuer,
				flagExecutorSubject:      executorSubject,
				reconcileIntervalChanged: cmd.Flags().Changed("reconcile-interval"),
				flagReconcileInterval:    reconcileInterval,
				bootCIDRsOverride:        bootCIDRs,
				bootAutoDiscoverOverride: bootAutoDiscover,
				bootListenPin:            bootHTTPListen != "",
				tlsCertPin:               tlsCertPinned,
				flagTLSCert:              tlsCert,
				tlsKeyPin:                tlsKeyPinned,
				flagTLSKey:               tlsKey,
				tlsClientCAPin:           tlsClientCAPinned,
				flagTLSClientCA:          tlsClientCA,
				tlsPQCOnlyPin:            cmd.Flags().Changed("tls-pqc-only"),
				flagTLSPQCOnly:           tlsPQCOnly,
				tlsRequireClientCertPin:  cmd.Flags().Changed("tls-require-client-cert"),
				flagTLSRequireClientCert: tlsRequireClientCert,
				h2cOrBootstrap:           h2cEnabled || bootstrapMode,
			}

			var (
				fileCfg             ServerConfigFile
				fileCfgRaw          []byte
				initialWatchedFiles map[string][]byte
			)
			if configFile != "" {
				configPath := strings.TrimSpace(configFile)
				var extraTLSPathsFn func(ServerConfigFile) []string
				if !overrides.h2cOrBootstrap {
					extraTLSPathsFn = func(cfg ServerConfigFile) []string {
						return candidateTLSFiles(cfg.TLS, overrides)
					}
				}
				raw, parsedCfg, _, watched, err := readConsistentConfigSnapshot(configPath, extraTLSPathsFn, nil)
				if err != nil {
					return err
				}
				fileCfg = parsedCfg
				fileCfgRaw = raw
				initialWatchedFiles = watched
			}

			var bootstrapTokens []auth.StaticBootstrapToken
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
				bootTok := auth.StaticBootstrapToken{
					TokenHash: tokHash,
					Subject:   "bootstrap-admin",
					Roles:     []string{"admin"},
				}
				bootstrapTokens = append(bootstrapTokens, bootTok)
				fileCfg.Auth.StaticTokens = append(fileCfg.Auth.StaticTokens, bootTok)
				logger.Info("Day-0 bootstrap mode initialized", "listen", listenAddr, "sqlite", sqlitePath, "key_file", keyFile)
			}

			if err := validateLifecycleDurations(fileCfg.Server); err != nil {
				return err
			}
			if _, err := resolveReconcileInterval(cmd.Flags().Changed("reconcile-interval"), reconcileInterval, fileCfg.Reconcile.Interval); err != nil {
				return err
			}
			effectiveShutdownTimeout, err := resolveDurationSetting(cmd.Flags().Changed("shutdown-timeout"), shutdownTimeout, fileCfg.Server.ShutdownTimeout, "server.shutdown_timeout")
			if err != nil {
				return err
			}
			effectiveShutdownDelay, err := resolveDurationSetting(cmd.Flags().Changed("shutdown-delay"), shutdownDelay, fileCfg.Server.ShutdownDelay, "server.shutdown_delay")
			if err != nil {
				return err
			}
			effectiveReloadInterval, err := resolveDurationSetting(cmd.Flags().Changed("reload-interval"), reloadInterval, fileCfg.Server.ReloadInterval, "server.reload_interval")
			if err != nil {
				return err
			}

			// Fail closed on incomplete TLS settings before opening storage or external connections.
			tlsOpts, err := resolveTLSOptions(fileCfg.TLS, overrides)
			if err != nil {
				return err
			}
			if tlsOpts == nil && !h2cEnabled {
				return errors.New("TLS certificate and key are required unless explicit --h2c or --bootstrap mode is enabled")
			}
			effectivePQCOnly := tlsPQCOnly
			if tlsOpts != nil {
				effectivePQCOnly = tlsOpts.PQCOnly
			}

			var tlsReloader *sigilscrypto.ServerTLSReloader
			if tlsOpts != nil {
				if len(initialWatchedFiles) > 0 {
					preparedTLS, pErr := sigilscrypto.PrepareServerTLSFromBytes(
						*tlsOpts,
						initialWatchedFiles[strings.TrimSpace(tlsOpts.CertFile)],
						initialWatchedFiles[strings.TrimSpace(tlsOpts.KeyFile)],
						initialWatchedFiles[strings.TrimSpace(tlsOpts.ClientCAFile)],
					)
					if pErr != nil {
						return fmt.Errorf("init server TLS reloader: %w", pErr)
					}
					tlsReloader, err = sigilscrypto.NewServerTLSReloaderFromPrepared(preparedTLS, logger)
				} else {
					tlsReloader, err = sigilscrypto.NewServerTLSReloader(*tlsOpts, logger)
				}
				if err != nil {
					return fmt.Errorf("init server TLS reloader: %w", err)
				}
			}

			var st store.Store
			if postgresDSN != "" {
				st, err = postgres.Open(ctx, postgres.OpenOptions{
					DSN:                    postgresDSN,
					PQCOnly:                effectivePQCOnly,
					AllowInsecurePlaintext: postgresInsecurePlaintext,
				})
			} else {
				st, err = sqlite.Open(ctx, sqlitePath)
			}
			if err != nil {
				return fmt.Errorf("open store: %w", err)
			}
			storeOwnedByServer := false
			defer func() {
				if !storeOwnedByServer {
					_ = st.Close()
				}
			}()

			// Seed the release inventory and default version policy (S-0014); support itself is
			// always computed from the compiled Talos SDK.
			seedRes, err := catalog.Seed(ctx, st, logger)
			if err != nil {
				return fmt.Errorf("seed version inventory: %w", err)
			}
			logger.Info("version inventory seeded",
				"talos_added", seedRes.TalosAdded,
				"kubernetes_added", seedRes.KubernetesAdded,
				"defaults_initialized", seedRes.DefaultsInitialized,
				"sdk_version", versions.SDKVersion(),
				"talos_ceiling", versions.Ceiling().String())
			versionChecker := versions.NewChecker(versions.NewMetrics(registry))
			catalogMetrics := catalog.NewMetrics(registry)
			versionCatalog := catalog.New(st, versionChecker, catalogMetrics)
			rolloutMetrics := rollout.NewMetrics(registry)
			if _, err := versionCatalog.NoteSeed(ctx, seedRes); err != nil {
				return fmt.Errorf("resolve default versions: %w", err)
			}

			km, err := sigilscrypto.LoadOrCreateKeyFile(keyFile)
			if err != nil {
				return fmt.Errorf("init key manager: %w", err)
			}

			celEng, err := inventory.NewCELEngine()
			if err != nil {
				return err
			}

			talosEng := talos.NewEngine(st, km)
			talosEng.SetRenderMetrics(talos.NewRenderMetrics(registry))
			authz, err := auth.NewAuthorizer(st, fileCfg.Auth.Policies)
			if err != nil {
				return fmt.Errorf("init authorizer: %w", err)
			}
			auditLogger := auth.NewAuditLogger(st, logger)

			// Keep startup-created subprocess enrichers alive across SIGTERM / ShutdownDelay / request drain,
			// matching reloaded subprocess enrichers; only their initial startup wait uses the signal ctx.
			subprocLifeCtx, cancelSubprocLife := context.WithCancel(context.Background())
			enricherRouter, rawCleanupEnrichers, err := buildEnricherRouter(subprocLifeCtx, ctx, st, celEng, fileCfg.Enrichers, initialWatchedFiles)
			if err != nil {
				cancelSubprocLife()
				return fmt.Errorf("init enrichers: %w", err)
			}
			cleanupEnrichers := func() error {
				cancelSubprocLife()
				return rawCleanupEnrichers()
			}

			stateMgr := state.NewManager(st, km, nil)
			if _, err := stateMgr.ReconcileMasterKey(ctx); err != nil {
				logger.Warn("failed to reconcile pending master key activation on startup", "error", err)
			}

			syncCfg, err := resolveVersionSyncConfig(fileCfg.Versions, bootstrapMode, effectivePQCOnly)
			if err != nil {
				return err
			}
			versionSyncer := catalog.NewSyncer(versionCatalog, syncCfg, catalogMetrics, logger, auditLogger.Record)
			if err := versionSyncer.RestoreMetrics(ctx); err != nil {
				logger.Warn("failed to restore version sync metrics", "error", err)
			}

			credHandler := api.NewCredentialHandler(st, km, nil, authz, fileCfg.Auth.DefaultKubeconfigAuth)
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
				CredHandler:    credHandler,
				VersionCatalog: versionCatalog,
				VersionSyncer:  versionSyncer,
				RolloutMetrics: rolloutMetrics,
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
				_ = cleanupEnrichers()
				return err
			}
			var (
				bgTasks          []func(ctx context.Context) error
				reconcileUpdates chan local.ReconcileSettings
			)
			if versionSyncer.Enabled() {
				// Upstream sync failures only show up in metrics and GetSyncStatus; they never
				// affect readiness (S-0013 R1).
				bgTasks = append(bgTasks, versionSyncer.Run)
			}
			// Talos-only health observer and scrape-time rollout gauges run in every executor mode:
			// observed state is Sigils-owned and never depends on the executor (S-0015 R1).
			probeInterval, err := resolveDurationSetting(cmd.Flags().Changed("health-probe-interval"), healthProbeInterval,
				fileCfg.Reconcile.HealthProbeInterval, "reconcile.health_probe_interval")
			if err != nil {
				_ = cleanupEnrichers()
				return err
			}
			// The rollout controller dispatches waves through the configured executor (local or
			// remote) and holds a per-rollout lease, so multi-replica servers never double-drive
			// a rollout (S-0015 R2, S-0013).
			rolloutCtrl := rollout.NewController(st, svcs.Operations, versionChecker, rolloutMetrics, rolloutOwnerID())
			rolloutCtrl.SetLogger(logger)
			rolloutCtrl.SetAudit(auditLogger.Record)
			if versionSyncer != nil {
				rolloutCtrl.SetArtifactFetcher(versionSyncer)
			}
			svcs.Operations.SetRolloutController(rolloutCtrl)
			healthObserver := local.NewHealthObserver(st, km, nil, nil, rolloutMetrics)
			healthObserver.SetLogger(logger)
			bgTasks = append(bgTasks, func(bgCtx context.Context) error { return healthObserver.Run(bgCtx, probeInterval) })
			if registry != nil {
				versions.RegisterOrReuse(registry, rollout.NewCollector(st, logger))
			}
			logger.Info("version sync configured", "enabled", versionSyncer.Enabled(),
				"interval", syncCfg.Interval.String(), "mirror", syncCfg.MirrorURL != "")
			if mode == "grpc" {
				remoteExec, err := plugin.NewRemoteExecutor(plugin.ClientConfig{
					Endpoint:    ep,
					BearerToken: fileCfg.Executor.Token,
				}, nil)
				if err != nil {
					_ = cleanupEnrichers()
					return fmt.Errorf("init remote executor: %w", err)
				}
				svcs.Operations.ConfigureExecutor(remoteExec, true, execIssuer, execSubject)
				// No local reconcile loop runs with a remote executor; rollouts get their own loop.
				if !fileCfg.Reconcile.Disabled {
					interval, rErr := resolveReconcileInterval(cmd.Flags().Changed("reconcile-interval"), reconcileInterval, fileCfg.Reconcile.Interval)
					if rErr != nil {
						_ = cleanupEnrichers()
						return rErr
					}
					bgTasks = append(bgTasks, func(bgCtx context.Context) error { return rolloutCtrl.Run(bgCtx, interval) })
				}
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
				localExec.SetMetrics(rolloutMetrics)
				svcs.Operations.ConfigureExecutor(localExec, false, execIssuer, execSubject)
				if err := localExec.RecoverOrphanedOperations(ctx); err != nil {
					logger.Warn("failed to recover orphaned local operations on startup", "error", err)
				}

				// Always start the dynamic reconciliation loop in local mode so reconcile.disabled
				// and reconcile.interval can be hot-reloaded without restarting the pod (S-0008 R2, S-0013 R3).
				interval, rErr := resolveReconcileInterval(cmd.Flags().Changed("reconcile-interval"), reconcileInterval, fileCfg.Reconcile.Interval)
				if rErr != nil {
					_ = cleanupEnrichers()
					return rErr
				}
				reconcileUpdates = make(chan local.ReconcileSettings, 1)
				reconcileCtrl := local.NewReconcileController(st, talosEng, nil, localExec)
				reconcileCtrl.SetLogger(logger)
				reconcileCtrl.SetMetrics(rolloutMetrics)
				reconcileCtrl.SetAfterSweep(rolloutCtrl.Tick)
				initialReconcile := local.ReconcileSettings{
					Interval: interval,
					Disabled: fileCfg.Reconcile.Disabled,
				}
				bgTasks = append(bgTasks, func(bgCtx context.Context) error {
					return reconcileCtrl.RunDynamic(bgCtx, initialReconcile, reconcileUpdates)
				})
			}

			// Always install authentication, RBAC, and fail-closed audit interceptors (S-0009 R1..R3).
			startupAuthCfg, err := materializeAuthConfig(fileCfg.Auth, initialWatchedFiles)
			if err != nil {
				_ = cleanupEnrichers()
				return fmt.Errorf("init auth chain: %w", err)
			}
			chain, err := auth.NewChain(ctx, st, startupAuthCfg)
			if err != nil {
				_ = cleanupEnrichers()
				return fmt.Errorf("init auth chain: %w", err)
			}
			authz.BindChain(chain)
			interceptor, err := auth.NewConnectInterceptor(chain, authz, auditLogger)
			if err != nil {
				_ = cleanupEnrichers()
				return fmt.Errorf("init auth interceptor: %w", err)
			}
			handlerOpts := []connect.HandlerOption{
				connect.WithInterceptors(interceptor),
			}

			bootEnabled := fileCfg.BootHTTP.Enabled || bootHTTPListen != ""
			bootAddr := fileCfg.BootHTTP.Listen
			if bootHTTPListen != "" {
				bootAddr = bootHTTPListen
			}
			if bootEnabled && bootAddr == "" {
				bootAddr = ":8888"
			}
			cidrs := fileCfg.BootHTTP.CIDRAllowlist
			if len(bootCIDRs) > 0 {
				cidrs = bootCIDRs
			}

			var reloadCtrl *reloadController
			if configFile != "" || tlsReloader != nil {
				bgTasks = append(bgTasks, func(bgCtx context.Context) error {
					return reloadCtrl.Run(bgCtx)
				})
			}

			srv, err := server.New(server.Config{
				ControlPlaneAddr: listenAddr,
				MetricsAddr:      metricsAddr,
				TLSReloader:      tlsReloader,
				H2C:              h2cEnabled,
				ShutdownTimeout:  effectiveShutdownTimeout,
				ShutdownDelay:    effectiveShutdownDelay,
				OnShutdown:       svcs.Operations.Broker().Close,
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
				_ = cleanupEnrichers()
				return err
			}

			if configFile != "" || tlsReloader != nil {
				reloadCtrl = newReloadController(reloadControllerConfig{
					ConfigFile:          configFile,
					InitialCfg:          fileCfg,
					InitialConfigRaw:    fileCfgRaw,
					InitialWatchedFiles: initialWatchedFiles,
					BootstrapTokens:     bootstrapTokens,
					Bootstrap:           bootstrapMode,
					Overrides:           overrides,
					ActiveExecutorMode:  mode,
					BootEnabled:         bootEnabled,
					BootListen:          bootAddr,
					Store:               st,
					CELEngine:           celEng,
					Chain:               chain,
					Authorizer:          authz,
					CredHandler:         credHandler,
					EnricherRouter:      enricherRouter,
					CleanupEnrichers:    cleanupEnrichers,
					SubprocLifeCtx:      subprocLifeCtx,
					SubprocLifeCancel:   cancelSubprocLife,
					OpsHandler:          svcs.Operations,
					BootHandler:         srv.BootHandler(),
					ReconcileUpdates:    reconcileUpdates,
					TLSReloader:         srv.TLSReloader(),
					ReloadInterval:      effectiveReloadInterval,
					Logger:              logger,
					Registry:            registry,
				})
				defer func() { _ = reloadCtrl.Close() }()
			} else {
				defer func() { _ = cleanupEnrichers() }()
			}

			storeOwnedByServer = true
			return srv.Run(ctx)
		},
	}

	cmd.Flags().StringVar(&configFile, "server-config", "", "Path to YAML server configuration file (env: SIGILS_SERVER_CONFIG)")
	cmd.Flags().BoolVar(&bootstrapMode, "bootstrap", false, "Day-0 laptop bootstrap mode (127.0.0.1:9090, local SQLite + PQC key + local bearer token)")
	cmd.Flags().StringVar(&sqlitePath, "sqlite", filepath.Join(".", "sigils.db"), "Path to SQLite database file")
	cmd.Flags().StringVar(&postgresDSN, "postgres-dsn", "", "PostgreSQL DSN (uses PostgreSQL backend when set; env: SIGILS_POSTGRES_DSN)")
	cmd.Flags().BoolVar(&postgresInsecurePlaintext, "postgres-insecure-plaintext", false, "Explicitly allow plaintext PostgreSQL TCP connections (local test or trusted mesh only)")
	cmd.Flags().StringVar(&keyFile, "key-file", filepath.Join(".", "sigils.key"), "Path to local ML-KEM-1024 master keyfile (env: SIGILS_KEY_FILE)")
	cmd.Flags().StringVar(&listenAddr, "listen", ":9090", "ConnectRPC control-plane listen address")
	cmd.Flags().StringVar(&metricsAddr, "metrics-listen", ":9001", "Prometheus metrics and Kubernetes probe (/healthz, /readyz) listen address")
	cmd.Flags().StringVar(&bootHTTPListen, "boot-http-listen", "", "Enable optional Boot HTTP listener at address (e.g. :8888; disabled by default)")
	cmd.Flags().StringSliceVar(&bootCIDRs, "boot-cidr-allowlist", nil, "Optional CIDR allowlist for Boot HTTP requests")
	cmd.Flags().BoolVar(&bootAutoDiscover, "boot-auto-discover", false, "Record unknown Boot HTTP callers as discovered machines")
	cmd.Flags().StringVar(&tlsCert, "tls-cert", "", "Path to TLS certificate PEM (env: SIGILS_TLS_CERT)")
	cmd.Flags().StringVar(&tlsKey, "tls-key", "", "Path to TLS private key PEM (env: SIGILS_TLS_KEY)")
	cmd.Flags().StringVar(&tlsClientCA, "tls-client-ca", "", "Optional client CA bundle PEM for mTLS (env: SIGILS_TLS_CLIENT_CA)")
	cmd.Flags().BoolVar(&tlsPQCOnly, "tls-pqc-only", false, "Require hybrid/post-quantum TLS 1.3 key exchange")
	cmd.Flags().BoolVar(&tlsRequireClientCert, "tls-require-client-cert", false, "Require verified mTLS client certificates on TLS listeners")
	cmd.Flags().BoolVar(&h2cEnabled, "h2c", false, "Allow plaintext HTTP/2 (h2c) behind an internal mesh")
	cmd.Flags().StringVar(&executorMode, "executor", "local", "Operation executor mode (local | grpc)")
	cmd.Flags().StringVar(&executorEndpoint, "executor-endpoint", "", "Remote or unix:// ExecutorPluginService endpoint (when --executor=grpc)")
	cmd.Flags().StringVar(&executorSubject, "executor-subject", "", "Principal subject bound to operations dispatched to the remote executor (required when --executor=grpc)")
	cmd.Flags().StringVar(&executorIssuer, "executor-issuer", "", "Principal issuer bound to operations dispatched to the remote executor (required when --executor=grpc)")
	cmd.Flags().DurationVar(&reconcileInterval, "reconcile-interval", 30*time.Second, "Automatic reconciliation controller poll interval")
	cmd.Flags().DurationVar(&healthProbeInterval, "health-probe-interval", time.Minute, "Talos-only machine health observer interval (0 disables)")
	cmd.Flags().DurationVar(&shutdownTimeout, "shutdown-timeout", 25*time.Second, "Maximum time to drain in-flight requests during graceful shutdown")
	cmd.Flags().DurationVar(&shutdownDelay, "shutdown-delay", 0, "Pre-shutdown drain delay after marking /readyz unready (e.g. 5s in Kubernetes)")
	cmd.Flags().DurationVar(&reloadInterval, "reload-interval", 30*time.Second, "Fallback poll interval alongside fsnotify for config and TLS hot-reload (0 disables fallback polling)")
	return cmd
}

func resolveFlagOrEnv(cmd *cobra.Command, flagName, flagVal, envName string) string {
	val, _ := resolveFlagOrEnvPinned(cmd, flagName, flagVal, envName)
	return val
}

func resolveFlagOrEnvPinned(cmd *cobra.Command, flagName, flagVal, envName string) (string, bool) {
	if cmd != nil && cmd.Flags().Changed(flagName) {
		return flagVal, true
	}
	if envVal, ok := os.LookupEnv(envName); ok && strings.TrimSpace(envVal) != "" {
		return strings.TrimSpace(envVal), true
	}
	return flagVal, false
}

func validateLifecycleDurations(lc ServerLifecycleConfigFile) error {
	if _, err := resolveDurationSetting(false, 0, lc.ShutdownTimeout, "server.shutdown_timeout"); err != nil {
		return err
	}
	if _, err := resolveDurationSetting(false, 0, lc.ShutdownDelay, "server.shutdown_delay"); err != nil {
		return err
	}
	if _, err := resolveDurationSetting(false, 0, lc.ReloadInterval, "server.reload_interval"); err != nil {
		return err
	}
	return nil
}

func resolveReconcileInterval(flagChanged bool, flagVal time.Duration, yamlVal string) (time.Duration, error) {
	interval := flagVal
	if interval <= 0 {
		interval = 30 * time.Second
	}
	if strings.TrimSpace(yamlVal) != "" {
		parsed, err := time.ParseDuration(strings.TrimSpace(yamlVal))
		if err != nil {
			return 0, fmt.Errorf("invalid reconcile.interval %q: %w", yamlVal, err)
		}
		if parsed <= 0 {
			return 0, fmt.Errorf("invalid reconcile.interval %q: duration must be positive", yamlVal)
		}
		if !flagChanged {
			interval = parsed
		}
	}
	return interval, nil
}

func resolveDurationSetting(flagChanged bool, flagVal time.Duration, yamlVal, fieldName string) (time.Duration, error) {
	if flagChanged || strings.TrimSpace(yamlVal) == "" {
		return flagVal, nil
	}
	parsed, err := time.ParseDuration(strings.TrimSpace(yamlVal))
	if err != nil {
		return 0, fmt.Errorf("invalid %s %q: %w", fieldName, yamlVal, err)
	}
	if parsed < 0 {
		return 0, fmt.Errorf("invalid %s %q: duration must be non-negative", fieldName, yamlVal)
	}
	return parsed, nil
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

// resolveVersionSyncConfig turns the versions: block into a catalog.SyncConfig. Scheduled sync
// defaults to catalog.DefaultSyncInterval, or to disabled in --bootstrap mode.
func resolveVersionSyncConfig(fc VersionsConfigFile, bootstrap, pqcOnly bool) (catalog.SyncConfig, error) {
	cfg := catalog.SyncConfig{
		Bootstrap:          bootstrap,
		Interval:           catalog.DefaultSyncInterval,
		MirrorURL:          strings.TrimSpace(fc.MirrorURL),
		ImageFactoryURL:    strings.TrimSpace(fc.ImageFactoryURL),
		GitHubAPIURL:       strings.TrimSpace(fc.GitHubAPIURL),
		KubeletRegistryURL: strings.TrimSpace(fc.KubeletRegistryURL),
		DLK8sURL:           strings.TrimSpace(fc.DLK8sURL),
	}
	switch raw := strings.TrimSpace(fc.SyncInterval); {
	case raw == "" && bootstrap:
		cfg.Interval = 0
	case raw == "0":
		cfg.Interval = 0
	case raw != "":
		d, err := time.ParseDuration(raw)
		if err != nil {
			return cfg, fmt.Errorf("versions.sync_interval: %w", err)
		}
		if d > 0 && d < time.Minute {
			return cfg, fmt.Errorf("versions.sync_interval %s is below the 1m minimum", d)
		}
		cfg.Interval = d
	}
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	client, err := catalog.NewSyncHTTPClient(pqcOnly, strings.TrimSpace(fc.CAFile))
	if err != nil {
		return cfg, err
	}
	cfg.HTTPClient = client
	return cfg, nil
}

// rolloutOwnerID identifies this replica in rollout leases (hostname plus a per-process suffix).
func rolloutOwnerID() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "sigils"
	}
	return host + "/" + uuid.NewString()[:8]
}
