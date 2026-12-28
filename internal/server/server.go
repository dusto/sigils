package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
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

// Config configures the Sigils multi-listener server (ConnectRPC :9090, optional Boot HTTP, Metrics :9001).
type Config struct {
	ControlPlaneAddr string
	MetricsAddr      string
	TLS              *sigilscrypto.TLSOptions
	H2C              bool
	BootHTTP         boothttp.Options
	ShutdownTimeout  time.Duration
	Logger           *slog.Logger
	Registry         *prometheus.Registry
	HTTPMiddleware   func(http.Handler) http.Handler
	HandlerOpts      []connect.HandlerOption
}

// Server coordinates ConnectRPC, optional Boot HTTP (disabled by default), and Metrics listeners with graceful shutdown.
type Server struct {
	cfg        Config
	store      store.Store
	services   *api.Services
	talosEng   *talos.Engine
	rpcServer  *http.Server
	bootServer *http.Server
	metServer  *http.Server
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
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Registry == nil {
		cfg.Registry = prometheus.NewRegistry()
	}

	var tlsCfg *tls.Config
	if cfg.TLS != nil {
		hasCertFile := cfg.TLS.CertFile != ""
		hasKeyFile := cfg.TLS.KeyFile != ""
		if hasCertFile != hasKeyFile {
			return nil, errors.New("incomplete TLS configuration: both certificate and private key must be provided")
		}
		hasCerts := (hasCertFile && hasKeyFile) || len(cfg.TLS.Certificates) > 0
		if hasCerts && !cfg.H2C {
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

	var rpcHandler http.Handler = api.NewMux(svcs, cfg.HandlerOpts...)
	if cfg.HTTPMiddleware != nil {
		rpcHandler = cfg.HTTPMiddleware(rpcHandler)
	}
	var protocols *http.Protocols
	if tlsCfg == nil {
		protocols = new(http.Protocols)
		protocols.SetHTTP1(true)
		protocols.SetUnencryptedHTTP2(true)
	}

	srv := &Server{
		cfg:      cfg,
		store:    s,
		services: svcs,
		talosEng: talosEng,
		rpcServer: &http.Server{
			Addr:              cfg.ControlPlaneAddr,
			Handler:           rpcHandler,
			TLSConfig:         tlsCfg,
			Protocols:         protocols,
			ReadHeaderTimeout: 10 * time.Second,
		},
		metServer: &http.Server{
			Addr:              cfg.MetricsAddr,
			Handler:           promhttp.HandlerFor(cfg.Registry, promhttp.HandlerOpts{}),
			ReadHeaderTimeout: 5 * time.Second,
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
		srv.bootServer = &http.Server{
			Addr:              listenAddr,
			Handler:           bootHandler,
			TLSConfig:         tlsCfg,
			ReadHeaderTimeout: 10 * time.Second,
		}
	}

	return srv, nil
}

// Run starts all enabled listeners and shuts them down cleanly (draining in-flight requests and closing Store) when ctx is cancelled.
func (s *Server) Run(ctx context.Context) error {
	rpcLn, err := net.Listen("tcp", s.rpcServer.Addr)
	if err != nil {
		return fmt.Errorf("listen control plane %s: %w", s.rpcServer.Addr, err)
	}
	if s.rpcServer.TLSConfig != nil {
		rpcLn = tls.NewListener(rpcLn, s.rpcServer.TLSConfig)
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
		if s.bootServer.TLSConfig != nil {
			bootLn = tls.NewListener(bootLn, s.bootServer.TLSConfig)
		}
	}

	g, gCtx := errgroup.WithContext(ctx)

	g.Go(func() error {
		s.cfg.Logger.Info("ConnectRPC control plane listening", "addr", rpcLn.Addr().String())
		if err := s.rpcServer.Serve(rpcLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("control plane server: %w", err)
		}
		return nil
	})

	g.Go(func() error {
		s.cfg.Logger.Info("Prometheus metrics listening", "addr", metLn.Addr().String())
		if err := s.metServer.Serve(metLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("metrics server: %w", err)
		}
		return nil
	})

	if s.bootServer != nil {
		g.Go(func() error {
			s.cfg.Logger.Info("Optional Boot HTTP server listening", "addr", bootLn.Addr().String())
			if err := s.bootServer.Serve(bootLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return fmt.Errorf("boot HTTP server: %w", err)
			}
			return nil
		})
	}

	g.Go(func() error {
		<-gCtx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), s.cfg.ShutdownTimeout)
		defer cancel()
		s.cfg.Logger.Info("shutting down Sigils server")
		var shutErr error
		shutErr = errors.Join(shutErr, s.rpcServer.Shutdown(shutCtx))
		shutErr = errors.Join(shutErr, s.metServer.Shutdown(shutCtx))
		if s.bootServer != nil {
			shutErr = errors.Join(shutErr, s.bootServer.Shutdown(shutCtx))
		}
		shutErr = errors.Join(shutErr, s.store.Close())
		return shutErr
	})

	return g.Wait()
}
