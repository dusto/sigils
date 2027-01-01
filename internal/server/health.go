package server

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/dusto/sigils/internal/store"
)

const defaultReadinessPingTimeout = 2 * time.Second

// ProbeState tracks Kubernetes liveness (/healthz) and readiness (/readyz + grpc.health.v1.Health)
// state across server startup, steady-state serving, and graceful shutdown drain (S-0013 R1).
type ProbeState struct {
	started         atomic.Bool
	draining        atomic.Bool
	store           store.Store
	pingTimeout     time.Duration
	extraReadyCheck func(context.Context) error
}

// NewProbeState creates a ProbeState initially marked not-started (readiness returns 503 until MarkStarted).
func NewProbeState(s store.Store, pingTimeout time.Duration, extraReadyCheck func(context.Context) error) *ProbeState {
	if pingTimeout <= 0 {
		pingTimeout = defaultReadinessPingTimeout
	}
	return &ProbeState{
		store:           s,
		pingTimeout:     pingTimeout,
		extraReadyCheck: extraReadyCheck,
	}
}

// MarkStarted signals that all configured listeners are bound and accepting traffic.
func (p *ProbeState) MarkStarted() {
	p.started.Store(true)
}

// MarkDraining signals that graceful shutdown has started so readiness fails immediately
// while liveness remains healthy during drain (S-0013 R1).
func (p *ProbeState) MarkDraining() {
	p.draining.Store(true)
}

// IsDraining reports whether the server is currently draining for shutdown.
func (p *ProbeState) IsDraining() bool {
	return p.draining.Load()
}

// CheckReady verifies startup completion, non-draining state, bounded Store.Ping, and optional extra checks.
func (p *ProbeState) CheckReady(ctx context.Context) error {
	if !p.started.Load() {
		return errors.New("server not started")
	}
	if p.draining.Load() {
		return errors.New("server shutting down")
	}
	pingCtx, cancel := context.WithTimeout(ctx, p.pingTimeout)
	defer cancel()
	if p.store != nil {
		if err := p.store.Ping(pingCtx); err != nil {
			return errors.New("store unavailable")
		}
	}
	if p.extraReadyCheck != nil {
		if err := p.extraReadyCheck(pingCtx); err != nil {
			return err
		}
	}
	// Recheck draining after blocking checks complete so an in-flight readiness probe
	// never returns ready once graceful shutdown has begun (S-0013 R1).
	if p.draining.Load() {
		return errors.New("server shutting down")
	}
	return nil
}

// HealthzHandler returns a Kubernetes liveness probe handler (GET /healthz).
// Liveness intentionally stays 200 OK during graceful drain and transient storage blips so kubelet
// does not SIGKILL a draining pod or crash-loop all replicas on a brief database hiccup (S-0013 R1).
func (p *ProbeState) HealthzHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
}

// ReadyzHandler returns a Kubernetes readiness probe handler (GET /readyz) returning 200 OK
// only when the server has started, is not draining, and its backing Store responds to Ping (S-0013 R1).
func (p *ProbeState) ReadyzHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := p.CheckReady(r.Context()); err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
}
