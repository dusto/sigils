package store

import "context"

type txCtxKey struct{}

// WithTxStore attaches an active transactional Store to ctx so handlers participating
// in an outer transaction (such as atomic mutation + audit persistence) execute on the
// same transaction without acquiring a second pool connection.
func WithTxStore(ctx context.Context, tx Store) context.Context {
	if tx == nil {
		return ctx
	}
	return context.WithValue(ctx, txCtxKey{}, tx)
}

// FromContext returns the active transactional Store attached to ctx, or fallback when
// no transaction is active.
func FromContext(ctx context.Context, fallback Store) Store {
	if tx, ok := ctx.Value(txCtxKey{}).(Store); ok && tx != nil {
		return tx
	}
	return fallback
}
