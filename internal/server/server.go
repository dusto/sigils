package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"golang.org/x/sync/errgroup"

	"github.com/dusto/sigils/internal/api"
	"github.com/dusto/sigils/internal/boothttp"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
)

// Config configures the Sigils multi-listener server (ConnectRPC :9090, optional Boot HTTP, Metrics & Probes :9001).
type Config struct {
	ControlPlaneAddr             string
	MetricsAddr                  string
	TLS                          *sigilscrypto.TLSOptions
	TLSReloader                  *sigilscrypto.ServerTLSReloader
	H2C                          bool
	BootHTTP                     boothttp.Options
	ShutdownTimeout              time.Duration
	ShutdownDelay                time.Duration
	ReadinessCheckTimeout        time.Duration
	ExtraReadyCheck              func(context.Context) error
	OnShutdown                   func()
	Logger                       *slog.Logger
	Registry                     *prometheus.Registry
	HTTPMiddleware               func(http.Handler) http.Handler
	HandlerOpts                  []connect.HandlerOption
	BackgroundTasks              []func(ctx context.Context) error
	AllowUnauthenticatedForTests bool
}

// Server coordinates ConnectRPC, optional Boot HTTP (disabled by default), and Metrics/Probe listeners
// with Kubernetes-safe readiness draining, TLS/mTLS hot-reload, and graceful shutdown (S-0003 R1, R2; S-0013 R1, R2).
type Server struct {
	cfg         Config
	store       store.Store
	services    *api.Services
	talosEng    *talos.Engine
	probes      *ProbeState
	tlsReloader *sigilscrypto.ServerTLSReloader
	bootHandler *boothttp.Handler
	rpcServer   *http.Server
	bootServer  *http.Server
	metServer   *http.Server
}

// New constructs a Server; Boot HTTP is only instantiated when cfg.BootHTTP.Enabled is true (S-0003 R2).
func New(cfg Config, s store.Store, svcs *api.Services, talosEng *talos.Engine) (*Server, error) {
	if cfg.ControlPlaneAddr == "" {
		cfg.ControlPlaneAddr = ":9090"
	}
	if cfg.MetricsAddr == "" {
		cfg.MetricsAddr = ":9001"
	}
	if cfg.ShutdownTimeout <= 0 {
		cfg.ShutdownTimeout = 10 * time.Second
	}
	if cfg.ReadinessCheckTimeout <= 0 {
		cfg.ReadinessCheckTimeout = defaultReadinessPingTimeout
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Registry == nil {
		cfg.Registry = prometheus.NewRegistry()
	}

	var (
		tlsCfg      *tls.Config
		tlsReloader *sigilscrypto.ServerTLSReloader
	)
	if cfg.TLS != nil {
		hasCertFile := cfg.TLS.CertFile != ""
		hasKeyFile := cfg.TLS.KeyFile != ""
		if hasCertFile != hasKeyFile {
			return nil, errors.New("incomplete TLS configuration: both certificate and private key must be provided")
		}
	}
	if !cfg.H2C {
		switch {
		case cfg.TLSReloader != nil:
			tlsReloader = cfg.TLSReloader
			tlsCfg = tlsReloader.TLSConfig()
		case cfg.TLS != nil && cfg.TLS.CertFile != "" && cfg.TLS.KeyFile != "":
			opts := *cfg.TLS
			if len(opts.NextProtos) == 0 {
				opts.NextProtos = []string{"h2", "http/1.1"}
			}
			var err error
			tlsReloader, err = sigilscrypto.NewServerTLSReloader(opts, cfg.Logger)
			if err != nil {
				return nil, fmt.Errorf("configure server TLS reloader: %w", err)
			}
			tlsCfg = tlsReloader.TLSConfig()
		case cfg.TLS != nil && len(cfg.TLS.Certificates) > 0:
			var err error
			tlsCfg, err = sigilscrypto.NewServerTLSConfig(*cfg.TLS)
			if err != nil {
				return nil, fmt.Errorf("configure server TLS: %w", err)
			}
		}
	}
	if tlsCfg == nil && !cfg.H2C {
		return nil, errors.New("TLS certificate and key are required unless explicit --h2c or --bootstrap mode is enabled")
	}
	if len(cfg.HandlerOpts) == 0 && !cfg.AllowUnauthenticatedForTests {
		return nil, errors.New("authentication/RBAC/audit interceptor is required on the control plane")
	}

	probes := NewProbeState(s, cfg.ReadinessCheckTimeout, cfg.ExtraReadyCheck)

	var rpcHandler http.Handler = api.NewMuxWithOptions(svcs, api.MuxOptions{
		ReadyCheck:     probes.CheckReady,
		HealthzHandler: probes.HealthzHandler(),
		ReadyzHandler:  probes.ReadyzHandler(),
	}, cfg.HandlerOpts...)
	if cfg.HTTPMiddleware != nil {
		rpcHandler = cfg.HTTPMiddleware(rpcHandler)
	}

	var protocols *http.Protocols
	if tlsCfg == nil {
		protocols = new(http.Protocols)
		protocols.SetHTTP1(true)
		protocols.SetUnencryptedHTTP2(true)
	} else {
		// Explicitly advertise HTTP/2 (h2) ALPN over TLS 1.3 for native gRPC + ConnectRPC (S-0003 R1).
		if len(tlsCfg.NextProtos) == 0 {
			tlsCfg.NextProtos = []string{"h2", "http/1.1"}
		}
		protocols = new(http.Protocols)
		protocols.SetHTTP1(true)
		protocols.SetHTTP2(true)
	}

	httpErrLog := slog.NewLogLogger(cfg.Logger.Handler(), slog.LevelWarn)

	metMux := http.NewServeMux()
	metMux.Handle("GET /metrics", promhttp.HandlerFor(cfg.Registry, promhttp.HandlerOpts{}))
	metMux.Handle("GET /healthz", probes.HealthzHandler())
	metMux.Handle("GET /readyz", probes.ReadyzHandler())

	srv := &Server{
		cfg:         cfg,
		store:       s,
		services:    svcs,
		talosEng:    talosEng,
		probes:      probes,
		tlsReloader: tlsReloader,
		rpcServer: &http.Server{
			Addr:              cfg.ControlPlaneAddr,
			Handler:           rpcHandler,
			TLSConfig:         tlsCfg,
			Protocols:         protocols,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       120 * time.Second,
			ErrorLog:          httpErrLog,
		},
		metServer: &http.Server{
			Addr:              cfg.MetricsAddr,
			Handler:           metMux,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
			ErrorLog:          httpErrLog,
		},
	}

	if cfg.BootHTTP.Enabled {
		listenAddr := cfg.BootHTTP.ListenAddr
		if listenAddr == "" {
			listenAddr = ":8888"
		}
		bootHandler, err := boothttp.NewHandler(s, talosEng, cfg.BootHTTP)
		if err != nil {
			return nil, fmt.Errorf("init boot HTTP server: %w", err)
		}
		bootHandler.SetReadyCheck(probes.CheckReady)
		srv.bootHandler = bootHandler
		srv.bootServer = &http.Server{
			Addr:              listenAddr,
			Handler:           bootHandler,
			TLSConfig:         tlsCfg,
			Protocols:         protocols,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       60 * time.Second,
			ErrorLog:          httpErrLog,
		}
	}

	return srv, nil
}

// Probes returns the server's liveness/readiness ProbeState.
func (s *Server) Probes() *ProbeState { return s.probes }

// TLSReloader returns the active file-backed TLS/mTLS reloader (nil when running h2c or in-memory certs).
func (s *Server) TLSReloader() *sigilscrypto.ServerTLSReloader { return s.tlsReloader }

// BootHandler returns the active Boot HTTP handler (nil when Boot HTTP is disabled).
func (s *Server) BootHandler() *boothttp.Handler { return s.bootHandler }

// Run starts all enabled listeners and shuts them down cleanly when ctx is cancelled:
// flipping readiness immediately, honoring ShutdownDelay, draining RPC & Boot HTTP in parallel,
// shutting down Metrics/Probes last, and always closing Store (S-0013 R1).
func (s *Server) Run(ctx context.Context) (retErr error) {
	var closeOnce sync.Once
	closeStore := func() error {
		var cErr error
		closeOnce.Do(func() {
			if s.store != nil {
				cErr = s.store.Close()
			}
		})
		return cErr
	}
	defer func() {
		retErr = errors.Join(retErr, closeStore())
	}()

	rpcLn, err := net.Listen("tcp", s.rpcServer.Addr)
	if err != nil {
		return fmt.Errorf("listen control plane %s: %w", s.rpcServer.Addr, err)
	}

	metLn, err := net.Listen("tcp", s.metServer.Addr)
	if err != nil {
		_ = rpcLn.Close()
		return fmt.Errorf("listen metrics %s: %w", s.metServer.Addr, err)
	}

	var bootLn net.Listener
	if s.bootServer != nil {
		bootLn, err = net.Listen("tcp", s.bootServer.Addr)
		if err != nil {
			_ = rpcLn.Close()
			_ = metLn.Close()
			return fmt.Errorf("listen boot HTTP %s: %w", s.bootServer.Addr, err)
		}
	}

	// Listeners are bound and accepting connections; mark ready (S-0013 R1).
	s.probes.MarkStarted()

	g, gCtx := errgroup.WithContext(ctx)
	bgCtx, cancelBG := context.WithCancel(context.Background())
	defer cancelBG()
	reqBaseCtx, cancelReqs := context.WithCancel(context.Background())
	defer cancelReqs()

	s.rpcServer.BaseContext = func(net.Listener) context.Context { return reqBaseCtx }
	if s.bootServer != nil {
		s.bootServer.BaseContext = func(net.Listener) context.Context { return reqBaseCtx }
	}

	g.Go(func() error {
		s.cfg.Logger.Info("ConnectRPC control plane listening", "addr", rpcLn.Addr().String(), "tls", s.rpcServer.TLSConfig != nil)
		var serveErr error
		if s.rpcServer.TLSConfig != nil {
			// Use ServeTLS so net/http configures HTTP/2 framing and h2 ALPN negotiation (S-0003 R1).
			serveErr = s.rpcServer.ServeTLS(rpcLn, "", "")
		} else {
			serveErr = s.rpcServer.Serve(rpcLn)
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			return fmt.Errorf("control plane server: %w", serveErr)
		}
		return nil
	})

	g.Go(func() error {
		s.cfg.Logger.Info("Prometheus metrics and probe server listening", "addr", metLn.Addr().String())
		if err := s.metServer.Serve(metLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("metrics server: %w", err)
		}
		return nil
	})

	if s.bootServer != nil {
		g.Go(func() error {
			s.cfg.Logger.Info("Optional Boot HTTP server listening", "addr", bootLn.Addr().String(), "tls", s.bootServer.TLSConfig != nil)
			var serveErr error
			if s.bootServer.TLSConfig != nil {
				serveErr = s.bootServer.ServeTLS(bootLn, "", "")
			} else {
				serveErr = s.bootServer.Serve(bootLn)
			}
			if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				return fmt.Errorf("boot HTTP server: %w", serveErr)
			}
			return nil
		})
	}

	for _, task := range s.cfg.BackgroundTasks {
		if task == nil {
			continue
		}
		bgTask := task
		g.Go(func() error {
			return bgTask(bgCtx)
		})
	}

	g.Go(func() error {
		<-gCtx.Done()
		// 1. Immediately report unready (/readyz -> 503, grpc.health -> NOT_SERVING) while /healthz stays 200 (S-0013 R1).
		s.probes.MarkDraining()
		cancelBG()
		s.cfg.Logger.Info("shutting down Sigils server",
			"shutdown_delay", s.cfg.ShutdownDelay.String(),
			"shutdown_timeout", s.cfg.ShutdownTimeout.String(),
		)

		// 2. Optional pre-shutdown grace delay for Kubernetes EndpointSlice / kube-proxy propagation.
		if s.cfg.ShutdownDelay > 0 {
			timer := time.NewTimer(s.cfg.ShutdownDelay)
			<-timer.C
		}

		// 3. Signal long-lived streaming RPCs (e.g. WatchOperation) to close cleanly before draining.
		if s.cfg.OnShutdown != nil {
			s.cfg.OnShutdown()
		}

		// 4. Drain ConnectRPC and Boot HTTP in parallel under ShutdownTimeout.
		shutCtx, cancel := context.WithTimeout(context.Background(), s.cfg.ShutdownTimeout)
		defer cancel()

		var (
			rpcShutErr  error
			bootShutErr error
			wg          sync.WaitGroup
		)
		wg.Add(1)
		go func() {
			defer wg.Done()
			rpcShutErr = s.rpcServer.Shutdown(shutCtx)
		}()
		if s.bootServer != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				bootShutErr = s.bootServer.Shutdown(shutCtx)
			}()
		}
		wg.Wait()

		// Cancel any in-flight request contexts that outlived ShutdownTimeout and forcibly close
		// timed-out listeners so slow downstream RPCs (e.g. remote enrichers) cannot keep the pod
		// alive past the drain deadline during post-Run resource cleanup (S-0013 R1).
		cancelReqs()
		if rpcShutErr != nil {
			_ = s.rpcServer.Close()
		}
		if bootShutErr != nil && s.bootServer != nil {
			_ = s.bootServer.Close()
		}

		// 5. Shut down metrics/probes listener LAST so kubelet probes & final scrapes succeed during drain (S-0013 R1).
		metShutCtx := shutCtx
		var metCancel context.CancelFunc
		if metShutCtx.Err() != nil {
			metShutCtx, metCancel = context.WithTimeout(context.Background(), 2*time.Second)
			defer metCancel()
		}
		metShutErr := s.metServer.Shutdown(metShutCtx)
		return errors.Join(rpcShutErr, bootShutErr, metShutErr)
	})

	return g.Wait()
}
