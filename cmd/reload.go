package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/prometheus/client_golang/prometheus"
	"gopkg.in/yaml.v3"

	"github.com/dusto/sigils/internal/api"
	"github.com/dusto/sigils/internal/auth"
	"github.com/dusto/sigils/internal/boothttp"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/plugin"
	"github.com/dusto/sigils/internal/reconcile/local"
	"github.com/dusto/sigils/internal/store"
)

const (
	defaultReloadDebounce    = 200 * time.Millisecond
	defaultReloadMaxDebounce = 1 * time.Second
	defaultReloadTimeout     = 15 * time.Second
	fallbackPollNoNotify     = 5 * time.Second
)

type reloadMetrics struct {
	configReloads       *prometheus.CounterVec
	configLastSuccessTS prometheus.Gauge
	tlsReloads          *prometheus.CounterVec
	tlsLeafExpiryTS     prometheus.Gauge
	tlsClientCAExpiryTS prometheus.Gauge
}

func newReloadMetrics(reg *prometheus.Registry) *reloadMetrics {
	if reg == nil {
		return nil
	}
	m := &reloadMetrics{
		configReloads: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "sigils",
			Name:      "config_reloads_total",
			Help:      "Total number of server configuration hot-reload attempts by result.",
		}, []string{"result"}),
		configLastSuccessTS: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "sigils",
			Name:      "config_last_reload_success_timestamp_seconds",
			Help:      "Unix timestamp of the last successful server configuration load or hot-reload.",
		}),
		tlsReloads: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "sigils",
			Name:      "tls_reloads_total",
			Help:      "Total number of TLS/mTLS certificate or client CA hot-reload attempts by result.",
		}, []string{"result"}),
		tlsLeafExpiryTS: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "sigils",
			Name:      "tls_certificate_expiry_timestamp_seconds",
			Help:      "Unix timestamp when the active server TLS leaf certificate expires.",
		}),
		tlsClientCAExpiryTS: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "sigils",
			Name:      "tls_client_ca_expiry_timestamp_seconds",
			Help:      "Unix timestamp of the earliest expiring certificate in the active mTLS client CA bundle.",
		}),
	}
	m.configReloads = registerOrReuse(reg, m.configReloads)
	m.configLastSuccessTS = registerOrReuse(reg, m.configLastSuccessTS)
	m.tlsReloads = registerOrReuse(reg, m.tlsReloads)
	m.tlsLeafExpiryTS = registerOrReuse(reg, m.tlsLeafExpiryTS)
	m.tlsClientCAExpiryTS = registerOrReuse(reg, m.tlsClientCAExpiryTS)
	return m
}

func registerOrReuse[T prometheus.Collector](reg *prometheus.Registry, c T) T {
	if err := reg.Register(c); err != nil {
		var already prometheus.AlreadyRegisteredError
		if errors.As(err, &already) {
			if existing, ok := already.ExistingCollector.(T); ok {
				return existing
			}
		}
	}
	return c
}

type reloadCLIOverrides struct {
	executorModeChanged      bool
	flagExecutorMode         string
	flagExecutorEndpoint     string
	flagExecutorIssuer       string
	flagExecutorSubject      string
	reconcileIntervalChanged bool
	flagReconcileInterval    time.Duration
	bootCIDRsOverride        []string
	bootAutoDiscoverOverride bool
	bootListenPin            bool
	tlsCertPin               bool
	flagTLSCert              string
	tlsKeyPin                bool
	flagTLSKey               string
	tlsClientCAPin           bool
	flagTLSClientCA          string
	tlsPQCOnlyPin            bool
	flagTLSPQCOnly           bool
	tlsRequireClientCertPin  bool
	flagTLSRequireClientCert bool
	h2cOrBootstrap           bool
}

type reloadControllerConfig struct {
	ConfigFile          string
	InitialCfg          ServerConfigFile
	InitialConfigRaw    []byte
	InitialWatchedFiles map[string][]byte
	BootstrapTokens     []auth.StaticBootstrapToken
	// Bootstrap is the --bootstrap flag; it relaxes versions.* URL validation to http://127.0.0.1.
	Bootstrap          bool
	Overrides          reloadCLIOverrides
	ActiveExecutorMode string
	BootEnabled        bool
	BootListen         string
	Store              store.Store
	CELEngine          *inventory.CELEngine
	Chain              *auth.Chain
	Authorizer         *auth.Authorizer
	CredHandler        *api.CredentialHandler
	EnricherRouter     *inventory.EnricherRouter
	CleanupEnrichers   func() error
	SubprocLifeCtx     context.Context
	SubprocLifeCancel  context.CancelFunc
	OpsHandler         *api.OperationsHandler
	BootHandler        *boothttp.Handler
	ReconcileUpdates   chan local.ReconcileSettings
	TLSReloader        *sigilscrypto.ServerTLSReloader
	ReloadInterval     time.Duration
	Debounce           time.Duration
	MaxDebounce        time.Duration
	Logger             *slog.Logger
	Registry           *prometheus.Registry
}

// reloadController watches configuration and TLS/mTLS files using cross-platform fsnotify
// (watching parent directories for Kubernetes ..data symlink swaps and atomic renames),
// gated by SHA-384 content digests (S-0002 R3), plus a fallback poll interval and Unix SIGHUP (S-0013 R2, R3).
type reloadController struct {
	cfg reloadControllerConfig

	subprocCtx    context.Context
	subprocCancel context.CancelFunc

	mu                 sync.Mutex
	currentCfg         ServerConfigFile
	bootYAMLWasEnabled bool
	configFingerprint  string
	enricherFP         string
	remoteExecutorFP   string
	cleanupEnrichers   func() error
	pendingWatchFiles  []string
	watchedDirs        map[string]struct{}
	metrics            *reloadMetrics
	logger             *slog.Logger
	debounce           time.Duration
	maxDebounce        time.Duration

	// afterConfigRead is an optional test hook invoked immediately after reading ConfigFile
	// and before computing watched-file fingerprints.
	afterConfigRead func()
	// afterConfigReload is an optional test hook invoked immediately after reloadConfig
	// returns inside recheckOnce.
	afterConfigReload func()
	// beforeWatchSync is an optional test hook invoked immediately before syncWatchedDirs
	// inside recheck.
	beforeWatchSync func()
}

func newReloadController(cfg reloadControllerConfig) *reloadController {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Debounce <= 0 {
		cfg.Debounce = defaultReloadDebounce
	}
	maxDebounce := cfg.MaxDebounce
	if maxDebounce <= 0 {
		maxDebounce = min(5*cfg.Debounce, defaultReloadMaxDebounce)
	}
	if maxDebounce < cfg.Debounce {
		maxDebounce = cfg.Debounce
	}
	subprocCtx, subprocCancel := cfg.SubprocLifeCtx, cfg.SubprocLifeCancel
	if subprocCtx == nil || subprocCancel == nil {
		subprocCtx, subprocCancel = context.WithCancel(context.Background())
	}
	rc := &reloadController{
		cfg:                cfg,
		subprocCtx:         subprocCtx,
		subprocCancel:      subprocCancel,
		currentCfg:         cfg.InitialCfg,
		bootYAMLWasEnabled: cfg.InitialCfg.BootHTTP.Enabled,
		cleanupEnrichers:   cfg.CleanupEnrichers,
		watchedDirs:        make(map[string]struct{}),
		metrics:            newReloadMetrics(cfg.Registry),
		logger:             cfg.Logger,
		debounce:           cfg.Debounce,
		maxDebounce:        maxDebounce,
	}
	if cfg.Chain != nil && cfg.Authorizer != nil {
		cfg.Authorizer.BindChain(cfg.Chain)
	}
	if cfg.EnricherRouter != nil {
		cfg.EnricherRouter.SetCleanupErrorHandler(func(err error) {
			rc.logger.Warn("failed to close superseded enricher subprocesses", "error", err)
		})
	}
	var initialFiles map[string][]byte
	if cfg.ConfigFile != "" {
		configPath := strings.TrimSpace(cfg.ConfigFile)
		preRead := make(map[string][]byte, len(cfg.InitialWatchedFiles)+1)
		for k, v := range cfg.InitialWatchedFiles {
			preRead[strings.TrimSpace(k)] = v
		}
		if cfg.InitialConfigRaw != nil {
			if _, ok := preRead[configPath]; !ok {
				preRead[configPath] = cfg.InitialConfigRaw
			}
		}
		if fp, files, err := computeFilesFingerprint(configWatchedFiles(configPath, cfg.InitialCfg), preRead); err == nil {
			rc.configFingerprint = fp
			initialFiles = files
		}
		if rc.metrics != nil {
			rc.metrics.configLastSuccessTS.SetToCurrentTime()
		}
	} else if len(cfg.InitialWatchedFiles) > 0 {
		initialFiles = cfg.InitialWatchedFiles
	}
	rc.enricherFP = computeEnrichersFingerprint(cfg.InitialCfg.Enrichers, initialFiles)
	rc.remoteExecutorFP = computeRemoteExecutorFingerprint(cfg.InitialCfg, cfg.Overrides)
	rc.recordTLSMetrics()
	return rc
}

// Close releases any active subprocess enrichers owned by the controller.
func (rc *reloadController) Close() error {
	if rc.subprocCancel != nil {
		rc.subprocCancel()
	}
	rc.mu.Lock()
	fn := rc.cleanupEnrichers
	rc.cleanupEnrichers = nil
	router := rc.cfg.EnricherRouter
	rc.mu.Unlock()
	if router != nil {
		return router.Close()
	}
	if fn != nil {
		return fn()
	}
	return nil
}

// Run executes the fsnotify + fallback poll + Unix SIGHUP hot-reload loop until ctx is cancelled.
func (rc *reloadController) Run(ctx context.Context) error {
	if rc.cfg.ConfigFile == "" && rc.cfg.TLSReloader == nil {
		<-ctx.Done()
		return nil
	}

	pollInterval := rc.cfg.ReloadInterval
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		rc.logger.Warn("fsnotify watcher unavailable; falling back to periodic polling", "error", err)
		if pollInterval <= 0 || pollInterval > fallbackPollNoNotify {
			pollInterval = fallbackPollNoNotify
		}
	} else {
		defer func() { _ = watcher.Close() }()
		rc.syncWatchedDirs(watcher)
	}

	// Recheck once immediately after installing watches so any config or TLS rotation
	// that happened between initial startup load and watch registration is not missed
	// when fallback polling is disabled (--reload-interval=0).
	if ctx.Err() == nil {
		rc.recheck(ctx, watcher, false)
	}

	sighupCh := make(chan os.Signal, 1)
	notifyReloadSignal(sighupCh)
	defer stopReloadSignal(sighupCh)

	var (
		pollTicker *time.Ticker
		pollCh     <-chan time.Time
	)
	if pollInterval > 0 {
		pollTicker = time.NewTicker(pollInterval)
		defer pollTicker.Stop()
		pollCh = pollTicker.C
	}

	var (
		debounceTimer    *time.Timer
		debounceCh       <-chan time.Time
		debounceDeadline time.Time
	)
	resetDebounce := func() {
		now := time.Now()
		if debounceTimer == nil {
			debounceDeadline = now.Add(rc.maxDebounce)
			debounceTimer = time.NewTimer(rc.debounce)
			debounceCh = debounceTimer.C
			return
		}
		remaining := time.Until(debounceDeadline)
		if remaining <= 0 {
			// Max debounce delay reached; let the pending timer fire without extending it.
			return
		}
		nextWait := min(rc.debounce, remaining)
		if !debounceTimer.Stop() {
			// Timer already fired; leave the tick in debounceCh so select picks it up promptly.
			return
		}
		debounceTimer.Reset(nextWait)
	}
	defer func() {
		if debounceTimer != nil {
			debounceTimer.Stop()
		}
	}()

	var (
		eventsCh <-chan fsnotify.Event
		errorsCh <-chan error
	)
	if watcher != nil {
		eventsCh = watcher.Events
		errorsCh = watcher.Errors
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-sighupCh:
			rc.logger.Info("received reload signal (SIGHUP); checking configuration and TLS files")
			rc.recheck(ctx, watcher, true)
		case ev, ok := <-eventsCh:
			if !ok {
				eventsCh = nil
				continue
			}
			if ev.Op&(fsnotify.Create|fsnotify.Write|fsnotify.Rename|fsnotify.Remove|fsnotify.Chmod) != 0 {
				resetDebounce()
			}
		case wErr, ok := <-errorsCh:
			if !ok {
				errorsCh = nil
				continue
			}
			rc.logger.Warn("fsnotify watcher error", "error", wErr)
		case <-debounceCh:
			debounceCh = nil
			debounceTimer = nil
			debounceDeadline = time.Time{}
			rc.recheck(ctx, watcher, false)
		case <-pollCh:
			rc.recheck(ctx, watcher, false)
		}
	}
}

func (rc *reloadController) recheck(ctx context.Context, watcher *fsnotify.Watcher, force bool) {
	// Loop when syncWatchedDirs registers new parent directories so a referenced file
	// created between a failed read and watcher.Add is picked up immediately even with
	// --reload-interval=0.
	const maxWatchRechecks = 8
	for attempt := range maxWatchRechecks {
		if ctx.Err() != nil {
			return
		}
		rc.recheckOnce(ctx, force && attempt == 0)
		if rc.beforeWatchSync != nil {
			rc.beforeWatchSync()
		}
		if watcher == nil || !rc.syncWatchedDirs(watcher) {
			return
		}
	}
}

func (rc *reloadController) recheckOnce(ctx context.Context, force bool) {
	if rc.cfg.ConfigFile != "" {
		// Coordinate TLS publication with configuration reload via a single consistent
		// snapshot so a rejected config update never installs a new certificate and a
		// concurrent Kubernetes ..data swap cannot mix generations. Independent TLS-only
		// rotations are still applied from that snapshot when the config is unchanged.
		if _, err := rc.reloadConfig(ctx, force, true); err != nil {
			rc.logger.Error("server configuration hot-reload failed; retaining last-known-good configuration", "path", rc.cfg.ConfigFile, "error", err)
		}
		if rc.afterConfigReload != nil {
			rc.afterConfigReload()
		}
		return
	}
	if rc.cfg.TLSReloader != nil {
		if _, err := rc.ReloadTLS(); err != nil {
			rc.logger.Error("TLS/mTLS hot-reload failed; retaining last-known-good TLS configuration", "error", err)
		}
	}
}

// ReloadTLS checks and reloads TLS/mTLS files via ServerTLSReloader, recording metrics (S-0013 R2).
func (rc *reloadController) ReloadTLS() (bool, error) {
	if rc.cfg.TLSReloader == nil {
		return false, nil
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	reloaded, err := rc.cfg.TLSReloader.Reload()
	if err != nil {
		if rc.metrics != nil {
			rc.metrics.tlsReloads.WithLabelValues("error").Inc()
		}
		return false, err
	}
	if reloaded {
		rc.recordTLSMetrics()
		if rc.metrics != nil {
			rc.metrics.tlsReloads.WithLabelValues("success").Inc()
		}
		rc.logger.Info("hot-reloaded server TLS/mTLS configuration",
			"leaf_not_after", rc.cfg.TLSReloader.LeafNotAfter().Format(time.RFC3339),
			"client_ca_not_after", formatOptionalTime(rc.cfg.TLSReloader.ClientCANotAfter()),
		)
	}
	return reloaded, nil
}

// reloadConfig validates and atomically swaps changed server configuration components,
// retaining last-known-good state on any validation, parse, or discovery error (S-0013 R3).
func (rc *reloadController) reloadConfig(ctx context.Context, force, applyTLSOnUnchanged bool) (bool, error) {
	if rc.cfg.ConfigFile == "" {
		return false, nil
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.subprocCtx != nil && rc.subprocCtx.Err() != nil {
		return false, rc.subprocCtx.Err()
	}

	configPath := strings.TrimSpace(rc.cfg.ConfigFile)
	var extraTLSPathsFn func(ServerConfigFile) []string
	if rc.cfg.TLSReloader != nil && !rc.cfg.Overrides.h2cOrBootstrap {
		extraTLSPathsFn = func(cfg ServerConfigFile) []string {
			return candidateTLSFiles(cfg.TLS, rc.cfg.Overrides)
		}
	}
	_, nextCfg, nextFP, watchedFiles, err := readConsistentConfigSnapshot(configPath, extraTLSPathsFn, rc.afterConfigRead)
	if err != nil {
		// If YAML parsed into a candidate config before a referenced file failed to read,
		// still track candidate watch dirs so fsnotify notices when missing files appear.
		var partialErr *partialConfigSnapshotError
		if errors.As(err, &partialErr) {
			if !force && partialErr.cfgFP != "" && partialErr.cfgFP == rc.configFingerprint {
				// Config and its JWT/enricher dependencies did not change; record the
				// error against TLS reload metrics when coordinating TLS on unchanged config.
				if applyTLSOnUnchanged && rc.cfg.TLSReloader != nil && !rc.cfg.Overrides.h2cOrBootstrap {
					rc.recordTLSError()
					rc.logger.Error("TLS/mTLS hot-reload failed; retaining last-known-good TLS configuration", "error", err)
				}
				return false, nil
			}
			if partialErr.cfgFP != "" && rc.cfg.TLSReloader != nil && !rc.cfg.Overrides.h2cOrBootstrap {
				// Config and its JWT/enricher files were readable, so the read failure
				// came from server TLS files during SIGHUP or a simultaneous config update.
				rc.recordTLSError()
			}
			rc.pendingWatchFiles = rc.candidateWatchFiles(configPath, partialErr.cfg)
		}
		rc.recordConfigError()
		return false, err
	}

	// Track candidate file paths (including newly referenced TLS/key directories) so that if
	// validation fails below, fsnotify still watches them until the update succeeds or is superseded.
	rc.pendingWatchFiles = rc.candidateWatchFiles(configPath, nextCfg)

	if !force && nextFP == rc.configFingerprint {
		rc.pendingWatchFiles = nil
		if applyTLSOnUnchanged && rc.cfg.TLSReloader != nil && !rc.cfg.Overrides.h2cOrBootstrap {
			rc.applyTLSFromSnapshotLocked(nextCfg.TLS, watchedFiles)
		}
		return false, nil
	}

	// Preserve Day-0 --bootstrap in-memory static tokens across reloads (S-0007 R1, S-0013 R3).
	if len(rc.cfg.BootstrapTokens) > 0 {
		nextCfg.Auth.StaticTokens = append([]auth.StaticBootstrapToken(nil), rc.cfg.BootstrapTokens...)
	}

	reloadCtx, cancel := context.WithTimeout(ctx, defaultReloadTimeout)
	defer cancel()

	// 0. Validate restart-only lifecycle durations with the same rules enforced at startup so
	// hot-reload never accepts a configuration that would fail on the next restart.
	if lErr := validateLifecycleDurations(nextCfg.Server); lErr != nil {
		rc.recordConfigError()
		return false, lErr
	}
	if nextCfg.Server != rc.currentCfg.Server {
		rc.logger.Warn("server lifecycle duration changes require server restart; keeping active lifecycle timings")
	}
	// Version sync settings are restart-only but validated now so a bad edit is caught before
	// the next restart (S-0014).
	if _, vErr := resolveVersionSyncConfig(nextCfg.Versions, rc.cfg.Bootstrap, false); vErr != nil {
		rc.recordConfigError()
		return false, vErr
	}
	if nextCfg.Versions != rc.currentCfg.Versions {
		rc.logger.Warn("versions sync settings change requires server restart; keeping active sync configuration")
	}

	// 1. Validate reconcile settings using the same rules enforced at startup.
	var nextReconcile local.ReconcileSettings
	interval, rErr := resolveReconcileInterval(rc.cfg.Overrides.reconcileIntervalChanged, rc.cfg.Overrides.flagReconcileInterval, nextCfg.Reconcile.Interval)
	if rErr != nil {
		rc.recordConfigError()
		return false, rErr
	}
	if rc.cfg.ActiveExecutorMode == "local" {
		nextReconcile = local.ReconcileSettings{
			Interval: interval,
			Disabled: nextCfg.Reconcile.Disabled,
		}
	}

	// 2. Validate Boot HTTP runtime guard options (preserve active guards if YAML disables Boot HTTP while listener stays open).
	var (
		nextBootOpts   boothttp.Options
		updateBootOpts bool
	)
	if rc.cfg.BootHandler != nil {
		if !nextCfg.BootHTTP.Enabled && (!rc.cfg.Overrides.bootListenPin || rc.bootYAMLWasEnabled) {
			rc.logger.Warn("boot_http.enabled=false requires server restart; keeping existing listener and guards active")
		} else {
			if strings.TrimSpace(nextCfg.BootHTTP.Listen) != "" && strings.TrimSpace(nextCfg.BootHTTP.Listen) != rc.cfg.BootListen {
				rc.logger.Warn("boot_http.listen change requires server restart; keeping existing listener address", "active", rc.cfg.BootListen, "configured", nextCfg.BootHTTP.Listen)
			}
			cidrs := nextCfg.BootHTTP.CIDRAllowlist
			if len(rc.cfg.Overrides.bootCIDRsOverride) > 0 {
				cidrs = rc.cfg.Overrides.bootCIDRsOverride
			}
			for _, cidr := range cidrs {
				c := strings.TrimSpace(cidr)
				if c == "" {
					continue
				}
				if _, pErr := netip.ParsePrefix(c); pErr != nil {
					rc.recordConfigError()
					return false, fmt.Errorf("invalid boot_http.cidr_allowlist entry %q: %w", c, pErr)
				}
			}
			nextBootOpts = boothttp.Options{
				Enabled:           true,
				ListenAddr:        rc.cfg.BootListen,
				CIDRAllowlist:     cidrs,
				ProvisioningToken: nextCfg.BootHTTP.ProvisioningToken,
				AutoDiscover:      nextCfg.BootHTTP.AutoDiscover || rc.cfg.Overrides.bootAutoDiscoverOverride,
			}
			updateBootOpts = true
		}
	} else if nextCfg.BootHTTP.Enabled {
		rc.logger.Warn("boot_http.enabled=true requires server restart to open listener; ignoring listener change")
	}

	// 3. Validate executor settings (warn on restart-only mode change; rebuild remote grpc client if changed).
	var (
		newRemoteExec        plugin.Executor
		nextExecIssuer       string
		nextExecSubject      string
		updateRemoteExecutor bool
		nextExecFP           = computeRemoteExecutorFingerprint(nextCfg, rc.cfg.Overrides)
	)
	mode, ep, issuer, subject, execErr := resolveExecutorSettings(
		nextCfg,
		rc.cfg.Overrides.executorModeChanged,
		rc.cfg.Overrides.flagExecutorMode,
		rc.cfg.Overrides.flagExecutorEndpoint,
		rc.cfg.Overrides.flagExecutorIssuer,
		rc.cfg.Overrides.flagExecutorSubject,
	)
	if execErr != nil {
		rc.recordConfigError()
		return false, execErr
	}
	if mode != rc.cfg.ActiveExecutorMode {
		rc.logger.Warn("executor.mode change requires server restart; keeping active executor mode", "active", rc.cfg.ActiveExecutorMode, "configured", mode)
	} else if rc.cfg.ActiveExecutorMode == "grpc" && nextExecFP != rc.remoteExecutorFP {
		re, rErr := plugin.NewRemoteExecutor(plugin.ClientConfig{
			Endpoint:    ep,
			BearerToken: nextCfg.Executor.Token,
		}, nil)
		if rErr != nil {
			rc.recordConfigError()
			return false, fmt.Errorf("rebuild remote executor: %w", rErr)
		}
		newRemoteExec = re
		nextExecIssuer = issuer
		nextExecSubject = subject
		updateRemoteExecutor = true
	}

	// 4. Validate and prepare optional YAML TLS snapshot from the exact consistent snapshot bytes
	// captured above (never re-reading disk so TLS certs cannot come from a different generation).
	// Removing both cert_file and key_file while a TLS listener is active fails closed rather than silently skipping TLS.
	var nextTLS *sigilscrypto.PreparedServerTLS
	if rc.cfg.TLSReloader != nil && !rc.cfg.Overrides.h2cOrBootstrap {
		resolvedTLS, tErr := resolveTLSOptions(nextCfg.TLS, rc.cfg.Overrides)
		if tErr != nil {
			rc.recordTLSError()
			rc.recordConfigError()
			return false, tErr
		}
		if resolvedTLS == nil {
			rc.recordTLSError()
			rc.recordConfigError()
			return false, errors.New("TLS certificate and key are required while a TLS listener is active")
		}
		prepared, vErr := sigilscrypto.PrepareServerTLSFromBytes(
			*resolvedTLS,
			watchedFiles[strings.TrimSpace(resolvedTLS.CertFile)],
			watchedFiles[strings.TrimSpace(resolvedTLS.KeyFile)],
			watchedFiles[strings.TrimSpace(resolvedTLS.ClientCAFile)],
		)
		if vErr != nil {
			rc.recordTLSError()
			rc.recordConfigError()
			return false, fmt.Errorf("validate updated TLS config: %w", vErr)
		}
		nextTLS = prepared
	}

	// 5. Build replacement enrichers ONLY if enricher config or enricher TLS files changed.
	// Bind subprocess enricher lifetime to rc.subprocCtx (server lifetime) while bounding only startup with reloadCtx.
	nextEnricherFP := computeEnrichersFingerprint(nextCfg.Enrichers, watchedFiles)
	var (
		newEnrichers     []inventory.Enricher
		newCleanup       func() error
		replaceEnrichers bool
	)
	if nextEnricherFP != rc.enricherFP && rc.cfg.EnricherRouter != nil {
		var eErr error
		newEnrichers, newCleanup, eErr = buildEnrichersWithFiles(rc.subprocCtx, reloadCtx, nextCfg.Enrichers, watchedFiles)
		if eErr != nil {
			rc.recordConfigError()
			return false, fmt.Errorf("rebuild enrichers: %w", eErr)
		}
		replaceEnrichers = true
	}

	// 6. Validate and prepare replacement authenticator chain + static policies together
	// BEFORE publishing any change (OIDC discovery / JWKS / static keys from exact fingerprinted bytes).
	var preparedAuth *auth.PreparedChain
	if rc.cfg.Chain != nil {
		materializedAuth, mErr := materializeAuthConfig(nextCfg.Auth, watchedFiles)
		if mErr != nil {
			if newCleanup != nil {
				_ = newCleanup()
			}
			rc.recordConfigError()
			return false, fmt.Errorf("reload auth chain: %w", mErr)
		}
		var cErr error
		preparedAuth, cErr = auth.PrepareChain(reloadCtx, rc.cfg.Store, materializedAuth)
		if cErr != nil {
			if newCleanup != nil {
				_ = newCleanup()
			}
			rc.recordConfigError()
			return false, fmt.Errorf("reload auth chain: %w", cErr)
		}
	}

	// 7. Commit all remaining atomic swaps (all validations above succeeded).
	if preparedAuth != nil && rc.cfg.Chain != nil {
		rc.cfg.Chain.ApplyPrepared(preparedAuth)
	} else if rc.cfg.Authorizer != nil {
		rc.cfg.Authorizer.SetStaticPolicies(nextCfg.Auth.Policies)
	}
	if rc.cfg.CredHandler != nil {
		rc.cfg.CredHandler.SetDefaultKubeconfigAuth(nextCfg.Auth.DefaultKubeconfigAuth)
	}
	if updateBootOpts && rc.cfg.BootHandler != nil {
		_ = rc.cfg.BootHandler.UpdateOptions(nextBootOpts)
	}
	if nextCfg.BootHTTP.Enabled {
		rc.bootYAMLWasEnabled = true
	}
	if rc.cfg.ActiveExecutorMode == "local" && rc.cfg.ReconcileUpdates != nil {
		sendLatestReconcile(rc.cfg.ReconcileUpdates, nextReconcile)
	}
	if updateRemoteExecutor && rc.cfg.OpsHandler != nil {
		rc.cfg.OpsHandler.ConfigureExecutor(newRemoteExec, true, nextExecIssuer, nextExecSubject)
		rc.remoteExecutorFP = nextExecFP
	}
	if replaceEnrichers {
		// ReplaceEnrichers defers cleanup of superseded subprocess enrichers until all
		// in-flight enrichments using the previous generation finish.
		rc.cfg.EnricherRouter.ReplaceEnrichers(newEnrichers, newCleanup)
		rc.enricherFP = nextEnricherFP
	}
	if nextTLS != nil && rc.cfg.TLSReloader != nil {
		if rc.cfg.TLSReloader.ApplyPrepared(nextTLS) {
			rc.recordTLSMetrics()
			if rc.metrics != nil {
				rc.metrics.tlsReloads.WithLabelValues("success").Inc()
			}
		}
	}

	rc.currentCfg = nextCfg
	rc.configFingerprint = nextFP
	rc.pendingWatchFiles = nil
	if rc.metrics != nil {
		rc.metrics.configReloads.WithLabelValues("success").Inc()
		rc.metrics.configLastSuccessTS.SetToCurrentTime()
	}
	rc.logger.Info("hot-reloaded server configuration", "path", rc.cfg.ConfigFile)
	return true, nil
}

func (rc *reloadController) recordConfigError() {
	if rc.metrics != nil {
		rc.metrics.configReloads.WithLabelValues("error").Inc()
	}
}

func (rc *reloadController) recordTLSError() {
	if rc.metrics != nil {
		rc.metrics.tlsReloads.WithLabelValues("error").Inc()
	}
}

func (rc *reloadController) applyTLSFromSnapshotLocked(yamlTLS ServerTLSConfigFile, watchedFiles map[string][]byte) {
	resolvedTLS, tErr := resolveTLSOptions(yamlTLS, rc.cfg.Overrides)
	if tErr != nil {
		rc.recordTLSError()
		rc.logger.Error("TLS/mTLS hot-reload failed; retaining last-known-good TLS configuration", "error", tErr)
		return
	}
	if resolvedTLS == nil {
		return
	}
	prepared, vErr := sigilscrypto.PrepareServerTLSFromBytes(
		*resolvedTLS,
		watchedFiles[strings.TrimSpace(resolvedTLS.CertFile)],
		watchedFiles[strings.TrimSpace(resolvedTLS.KeyFile)],
		watchedFiles[strings.TrimSpace(resolvedTLS.ClientCAFile)],
	)
	if vErr != nil {
		rc.recordTLSError()
		rc.logger.Error("TLS/mTLS hot-reload failed; retaining last-known-good TLS configuration", "error", vErr)
		return
	}
	if rc.cfg.TLSReloader.ApplyPrepared(prepared) {
		rc.recordTLSMetrics()
		if rc.metrics != nil {
			rc.metrics.tlsReloads.WithLabelValues("success").Inc()
		}
		rc.logger.Info("hot-reloaded server TLS/mTLS configuration",
			"leaf_not_after", rc.cfg.TLSReloader.LeafNotAfter().Format(time.RFC3339),
			"client_ca_not_after", formatOptionalTime(rc.cfg.TLSReloader.ClientCANotAfter()),
		)
	}
}

func (rc *reloadController) recordTLSMetrics() {
	if rc.metrics == nil || rc.cfg.TLSReloader == nil {
		return
	}
	if exp := rc.cfg.TLSReloader.LeafNotAfter(); !exp.IsZero() {
		rc.metrics.tlsLeafExpiryTS.Set(float64(exp.Unix()))
	}
	if caExp := rc.cfg.TLSReloader.ClientCANotAfter(); !caExp.IsZero() {
		rc.metrics.tlsClientCAExpiryTS.Set(float64(caExp.Unix()))
	}
}

func (rc *reloadController) candidateWatchFiles(configPath string, cfg ServerConfigFile) []string {
	files := configWatchedFiles(configPath, cfg)
	if rc.cfg.TLSReloader != nil && !rc.cfg.Overrides.h2cOrBootstrap {
		files = append(files, candidateTLSFiles(cfg.TLS, rc.cfg.Overrides)...)
	}
	return files
}

func candidateTLSFiles(yamlTLS ServerTLSConfigFile, ov reloadCLIOverrides) []string {
	if ov.h2cOrBootstrap {
		return nil
	}
	cert := strings.TrimSpace(yamlTLS.CertFile)
	if ov.tlsCertPin {
		cert = strings.TrimSpace(ov.flagTLSCert)
	}
	key := strings.TrimSpace(yamlTLS.KeyFile)
	if ov.tlsKeyPin {
		key = strings.TrimSpace(ov.flagTLSKey)
	}
	clientCA := strings.TrimSpace(yamlTLS.ClientCAFile)
	if ov.tlsClientCAPin {
		clientCA = strings.TrimSpace(ov.flagTLSClientCA)
	}
	var out []string
	for _, p := range []string{cert, key, clientCA} {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func existingWatchDir(dir string) string {
	cur := dir
	for {
		if st, err := os.Stat(cur); err == nil && st.IsDir() {
			return cur
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return dir
		}
		cur = parent
	}
}

func (rc *reloadController) desiredWatchDirs() map[string]struct{} {
	rc.mu.Lock()
	cfg := rc.currentCfg
	pending := append([]string(nil), rc.pendingWatchFiles...)
	rc.mu.Unlock()

	dirs := make(map[string]struct{})
	addFile := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		abs, err := filepath.Abs(p)
		if err == nil {
			p = abs
		}
		dirs[existingWatchDir(filepath.Dir(p))] = struct{}{}
	}
	for _, p := range configWatchedFiles(rc.cfg.ConfigFile, cfg) {
		addFile(p)
	}
	for _, p := range pending {
		addFile(p)
	}
	if rc.cfg.TLSReloader != nil {
		for _, p := range rc.cfg.TLSReloader.WatchedFiles() {
			addFile(p)
		}
	}
	return dirs
}

func (rc *reloadController) syncWatchedDirs(watcher *fsnotify.Watcher) bool {
	desired := rc.desiredWatchDirs()

	// Reconcile against watcher.WatchList() rather than only local state so directories
	// whose watch was dropped by the OS (e.g. directory rename/replace on Linux inotify)
	// are re-registered as soon as a replacement exists at that path.
	active := make(map[string]struct{})
	for _, d := range watcher.WatchList() {
		if abs, err := filepath.Abs(d); err == nil {
			d = abs
		}
		active[d] = struct{}{}
	}

	added := false
	for d := range desired {
		if _, ok := active[d]; ok {
			continue
		}
		if err := watcher.Add(d); err != nil {
			rc.logger.Warn("failed to watch directory for hot-reload", "dir", d, "error", err)
			continue
		}
		active[d] = struct{}{}
		added = true
	}
	for d := range active {
		if _, ok := desired[d]; ok {
			continue
		}
		_ = watcher.Remove(d)
		delete(active, d)
	}
	rc.watchedDirs = active
	return added
}

func configWatchedFiles(configFile string, cfg ServerConfigFile) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	add(configFile)
	for _, iss := range cfg.Auth.JWTIssuers {
		add(iss.PublicKeyFile)
		add(iss.JWKSFile)
	}
	for _, en := range cfg.Enrichers {
		add(en.CAFile)
		add(en.CertFile)
		add(en.KeyFile)
	}
	return out
}

type partialConfigSnapshotError struct {
	cfg   ServerConfigFile
	cfgFP string
	err   error
}

func (e *partialConfigSnapshotError) Error() string { return e.err.Error() }
func (e *partialConfigSnapshotError) Unwrap() error { return e.err }

func parseServerConfigYAML(configPath string, raw []byte) (ServerConfigFile, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return ServerConfigFile{}, fmt.Errorf("parse server config %s: file is empty", configPath)
	}
	nodeDec := yaml.NewDecoder(bytes.NewReader(raw))
	var doc yaml.Node
	if err := nodeDec.Decode(&doc); err != nil {
		return ServerConfigFile{}, fmt.Errorf("parse server config %s: %w", configPath, err)
	}
	if doc.Kind == 0 || len(doc.Content) == 0 {
		return ServerConfigFile{}, fmt.Errorf("parse server config %s: configuration document is empty", configPath)
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode || len(root.Content) == 0 {
		return ServerConfigFile{}, fmt.Errorf("parse server config %s: configuration must be a non-empty YAML mapping", configPath)
	}
	// Reject any subsequent YAML document (including trailing `---` documents).
	var extra yaml.Node
	if err := nodeDec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err != nil {
			return ServerConfigFile{}, fmt.Errorf("parse server config %s: invalid trailing document: %w", configPath, err)
		}
		return ServerConfigFile{}, fmt.Errorf("parse server config %s: multiple YAML documents are not supported", configPath)
	}

	// Strictly decode with KnownFields(true) so typos (e.g. misspelled reconcile.disabled) fail closed.
	var cfg ServerConfigFile
	strictDec := yaml.NewDecoder(bytes.NewReader(raw))
	strictDec.KnownFields(true)
	if err := strictDec.Decode(&cfg); err != nil {
		return ServerConfigFile{}, fmt.Errorf("parse server config %s: %w", configPath, err)
	}
	return cfg, nil
}

func mergeUniquePaths(groups ...[]string) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, g := range groups {
		for _, p := range g {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			if _, ok := seen[p]; !ok {
				seen[p] = struct{}{}
				out = append(out, p)
			}
		}
	}
	return out
}

func evalSymlinkOrClean(p string) string {
	resolved, err := filepath.EvalSymlinks(p)
	if err == nil {
		return resolved
	}
	abs, err := filepath.Abs(p)
	if err == nil {
		return abs
	}
	return filepath.Clean(p)
}

// readConsistentConfigSnapshot reads server.yaml, referenced JWT/enricher files, and any
// extraPathsFn files (such as server TLS keypairs and client CAs) from a single consistent
// generation so a concurrent Kubernetes ..data symlink swap cannot mix YAML settings with
// keys or certificates from a different generation.
// The returned fp hashes only configWatchedFiles(configPath, cfg) while files contains bytes
// for every file read across both configWatchedFiles and extraPathsFn.
func readConsistentConfigSnapshot(configPath string, extraPathsFn func(ServerConfigFile) []string, afterConfigRead func()) (raw []byte, cfg ServerConfigFile, fp string, files map[string][]byte, err error) {
	const maxAttempts = 5
	for attempt := range maxAttempts {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt) * 25 * time.Millisecond)
		}

		beforeCfgTarget := evalSymlinkOrClean(configPath)
		raw, err = os.ReadFile(configPath)
		if err != nil {
			return nil, ServerConfigFile{}, "", nil, fmt.Errorf("read server config %s: %w", configPath, err)
		}
		cfg, err = parseServerConfigYAML(configPath, raw)
		if err != nil {
			return nil, ServerConfigFile{}, "", nil, err
		}
		if afterConfigRead != nil {
			afterConfigRead()
		}

		cfgPaths := configWatchedFiles(configPath, cfg)
		var extraPaths []string
		if extraPathsFn != nil {
			extraPaths = extraPathsFn(cfg)
		}
		allPaths := mergeUniquePaths(cfgPaths, extraPaths)
		if len(allPaths) == 1 && allPaths[0] == configPath {
			fp, files, err = computeFilesFingerprint(cfgPaths, map[string][]byte{configPath: raw})
			return raw, cfg, fp, files, err
		}

		beforeTargets := make(map[string]string, len(allPaths))
		beforeTargets[configPath] = beforeCfgTarget
		for _, p := range allPaths {
			if p == configPath {
				continue
			}
			beforeTargets[p] = evalSymlinkOrClean(p)
		}

		_, files, err = computeFilesFingerprint(allPaths, map[string][]byte{configPath: raw})
		if err != nil {
			if attempt < maxAttempts-1 {
				// Retry in case a referenced file was transiently swapped mid-read.
				if evalSymlinkOrClean(configPath) != beforeCfgTarget {
					continue
				}
			}
			cfgFP, _, _ := computeFilesFingerprint(cfgPaths, map[string][]byte{configPath: raw})
			return nil, ServerConfigFile{}, "", nil, &partialConfigSnapshotError{cfg: cfg, cfgFP: cfgFP, err: err}
		}

		consistent := evalSymlinkOrClean(configPath) == beforeCfgTarget
		if consistent {
			verifyCfg, vErr := os.ReadFile(configPath)
			if vErr != nil || !bytes.Equal(verifyCfg, raw) {
				consistent = false
			}
		}
		if consistent {
			for _, p := range allPaths {
				if p == configPath {
					continue
				}
				if evalSymlinkOrClean(p) != beforeTargets[p] {
					consistent = false
					break
				}
				verifyP, vErr := os.ReadFile(p)
				if vErr != nil || !bytes.Equal(verifyP, files[p]) {
					consistent = false
					break
				}
			}
		}
		if consistent {
			fp, _, err = computeFilesFingerprint(cfgPaths, files)
			return raw, cfg, fp, files, err
		}
	}
	return nil, ServerConfigFile{}, "", nil, &partialConfigSnapshotError{
		cfg: cfg,
		err: fmt.Errorf("server config %s and referenced files changed concurrently during reload", configPath),
	}
}

func computeFilesFingerprint(paths []string, preRead map[string][]byte) (string, map[string][]byte, error) {
	files := make(map[string][]byte, len(paths))
	var b strings.Builder
	for _, p := range paths {
		raw, ok := preRead[p]
		if !ok {
			var err error
			raw, err = os.ReadFile(p)
			if err != nil {
				return "", nil, fmt.Errorf("read watched file %s: %w", p, err)
			}
		}
		files[p] = raw
		b.WriteString(p)
		b.WriteByte('=')
		b.WriteString(sigilscrypto.SHA384Hex(raw))
		b.WriteByte('\n')
	}
	return sigilscrypto.SHA384Hex([]byte(b.String())), files, nil
}

func computeEnrichersFingerprint(cfgs []EnricherConfig, preRead map[string][]byte) string {
	raw, _ := yaml.Marshal(cfgs)
	var b strings.Builder
	b.WriteString(sigilscrypto.SHA384Hex(raw))
	for _, en := range cfgs {
		for _, p := range []string{en.CAFile, en.CertFile, en.KeyFile} {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			data, ok := preRead[p]
			if !ok {
				var err error
				data, err = os.ReadFile(p)
				if err != nil {
					continue
				}
			}
			b.WriteByte('|')
			b.WriteString(p)
			b.WriteByte('=')
			b.WriteString(sigilscrypto.SHA384Hex(data))
		}
	}
	return sigilscrypto.SHA384Hex([]byte(b.String()))
}

func computeRemoteExecutorFingerprint(cfg ServerConfigFile, ov reloadCLIOverrides) string {
	ep := firstNonEmpty(ov.flagExecutorEndpoint, cfg.Executor.Endpoint)
	iss := firstNonEmpty(ov.flagExecutorIssuer, cfg.Executor.Issuer)
	sub := firstNonEmpty(ov.flagExecutorSubject, cfg.Executor.Subject)
	return sigilscrypto.SHA384Hex([]byte(strings.Join([]string{ep, cfg.Executor.Token, iss, sub}, "\x00")))
}

func resolveTLSOptions(yamlTLS ServerTLSConfigFile, ov reloadCLIOverrides) (*sigilscrypto.TLSOptions, error) {
	if ov.h2cOrBootstrap {
		return nil, nil
	}
	cert := strings.TrimSpace(yamlTLS.CertFile)
	if ov.tlsCertPin {
		cert = strings.TrimSpace(ov.flagTLSCert)
	}
	key := strings.TrimSpace(yamlTLS.KeyFile)
	if ov.tlsKeyPin {
		key = strings.TrimSpace(ov.flagTLSKey)
	}
	clientCA := strings.TrimSpace(yamlTLS.ClientCAFile)
	if ov.tlsClientCAPin {
		clientCA = strings.TrimSpace(ov.flagTLSClientCA)
	}
	pqcOnly := yamlTLS.PQCOnly
	if ov.tlsPQCOnlyPin {
		pqcOnly = ov.flagTLSPQCOnly
	}
	reqClient := yamlTLS.RequireClientCert
	if ov.tlsRequireClientCertPin {
		reqClient = ov.flagTLSRequireClientCert
	}

	if (cert != "") != (key != "") {
		return nil, errors.New("incomplete TLS configuration: both certificate and private key must be provided")
	}
	if cert == "" && key == "" {
		return nil, nil
	}
	if reqClient && clientCA == "" {
		return nil, errors.New("invalid TLS configuration: require_client_cert requires a client CA file")
	}
	return &sigilscrypto.TLSOptions{
		CertFile:       cert,
		KeyFile:        key,
		ClientCAFile:   clientCA,
		PQCOnly:        pqcOnly,
		RequireClientC: reqClient,
		NextProtos:     []string{"h2", "http/1.1"},
	}, nil
}

func sendLatestReconcile(ch chan local.ReconcileSettings, settings local.ReconcileSettings) {
	select {
	case ch <- settings:
	default:
		select {
		case <-ch:
		default:
		}
		select {
		case ch <- settings:
		default:
		}
	}
}

func formatOptionalTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
