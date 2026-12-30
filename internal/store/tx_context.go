package store

import (
	"context"
	"slices"
	"sync"
)

type (
	txCtxKey      struct{}
	txHooksCtxKey struct{}
)

// TxHooks collects per-attempt transaction lifecycle callbacks so non-database side effects
// (such as staged master-key activation) commit only after the outer store transaction commits
// and roll back cleanly on abort or serialization retry.
type TxHooks struct {
	mu         sync.Mutex
	onCommit   []func() error
	onRollback []func()
	finalized  bool
}

// NewTxHooks constructs a fresh per-attempt TxHooks registry.
func NewTxHooks() *TxHooks {
	return &TxHooks{}
}

// Register adds commit and rollback callbacks to h.
func (h *TxHooks) Register(onCommit func() error, onRollback func()) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if onCommit != nil {
		h.onCommit = append(h.onCommit, onCommit)
	}
	if onRollback != nil {
		h.onRollback = append(h.onRollback, onRollback)
	}
}

// RunCommit executes registered commit callbacks once in FIFO order.
func (h *TxHooks) RunCommit() error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	if h.finalized {
		h.mu.Unlock()
		return nil
	}
	h.finalized = true
	fns := slices.Clone(h.onCommit)
	h.mu.Unlock()

	for _, fn := range fns {
		if err := fn(); err != nil {
			return err
		}
	}
	return nil
}

// RunRollback executes registered rollback callbacks once in LIFO order.
func (h *TxHooks) RunRollback() {
	if h == nil {
		return
	}
	h.mu.Lock()
	if h.finalized {
		h.mu.Unlock()
		return
	}
	h.finalized = true
	fns := slices.Clone(h.onRollback)
	h.mu.Unlock()

	for i := len(fns) - 1; i >= 0; i-- {
		fns[i]()
	}
}

// WithTxStore attaches an active transactional Store to ctx so handlers participating
// in an outer transaction (such as atomic mutation + audit persistence) execute on the
// same transaction without acquiring a second pool connection.
func WithTxStore(ctx context.Context, tx Store) context.Context {
	if tx == nil {
		return ctx
	}
	return context.WithValue(ctx, txCtxKey{}, tx)
}

// WithTxHooks attaches per-attempt transaction lifecycle hooks to ctx.
func WithTxHooks(ctx context.Context, hooks *TxHooks) context.Context {
	if hooks == nil {
		return ctx
	}
	return context.WithValue(ctx, txHooksCtxKey{}, hooks)
}

// RegisterTxHooks registers commit/rollback callbacks on the active outer transaction in ctx.
// Returns false when no outer transaction hook registry is present in ctx.
func RegisterTxHooks(ctx context.Context, onCommit func() error, onRollback func()) bool {
	hooks, ok := ctx.Value(txHooksCtxKey{}).(*TxHooks)
	if !ok || hooks == nil {
		return false
	}
	hooks.Register(onCommit, onRollback)
	return true
}

// FromContext returns the active transactional Store attached to ctx, or fallback when
// no transaction is active.
func FromContext(ctx context.Context, fallback Store) Store {
	if tx, ok := ctx.Value(txCtxKey{}).(Store); ok && tx != nil {
		return tx
	}
	return fallback
}
