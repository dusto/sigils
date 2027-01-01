package auth

import (
	"context"
	"crypto/x509"
	"net/http"

	"github.com/dusto/sigils/internal/store"
)

// Principal is the normalized authenticated identity produced by any Authenticator (S-0009 R1).
type Principal struct {
	Issuer     string
	Subject    string
	Email      string
	Groups     []string
	Roles      []string
	TokenID    string
	AuthMethod string // "service_token" | "jwt" | "oidc" | "mtls" | "bootstrap_token"
}

type ctxKey int

// Supported configuration constants.
const (
	ctxKeyPrincipal ctxKey = iota + 1
	ctxKeyPeerCerts
	ctxKeyRemoteAddr
	ctxKeyAuthorizedRoles
	ctxKeyStaticPolicies
)

func withStaticPoliciesSnapshot(ctx context.Context, policies []store.ClusterAccessPolicy) context.Context {
	return context.WithValue(ctx, ctxKeyStaticPolicies, policies)
}

func staticPoliciesFromContext(ctx context.Context) ([]store.ClusterAccessPolicy, bool) {
	policies, ok := ctx.Value(ctxKeyStaticPolicies).([]store.ClusterAccessPolicy)
	return policies, ok
}

// WithAuthorizedRoles records the subset of a principal's effective roles that matched
// the active RPC's declared sigils.v1.rpc_auth policy so downstream handler authorization
// checks (such as AuthorizeConfigRender) cannot elevate via roles disallowed on the RPC.
func WithAuthorizedRoles(ctx context.Context, roles []string) context.Context {
	cp := append([]string(nil), roles...)
	return context.WithValue(ctx, ctxKeyAuthorizedRoles, cp)
}

// AuthorizedRolesFromContext returns the RPC-scoped roles recorded by the auth interceptor.
func AuthorizedRolesFromContext(ctx context.Context) ([]string, bool) {
	roles, ok := ctx.Value(ctxKeyAuthorizedRoles).([]string)
	return roles, ok
}

// WithPrincipal constructs or handles WithPrincipal.
func WithPrincipal(ctx context.Context, p *Principal) context.Context {
	return context.WithValue(ctx, ctxKeyPrincipal, p)
}

// PrincipalFromContext constructs or handles PrincipalFromContext.
func PrincipalFromContext(ctx context.Context) (*Principal, bool) {
	p, ok := ctx.Value(ctxKeyPrincipal).(*Principal)
	return p, ok && p != nil
}

// WithPeerCertificates constructs or handles WithPeerCertificates.
func WithPeerCertificates(ctx context.Context, certs []*x509.Certificate) context.Context {
	return context.WithValue(ctx, ctxKeyPeerCerts, certs)
}

// PeerCertificatesFromContext constructs or handles PeerCertificatesFromContext.
func PeerCertificatesFromContext(ctx context.Context) []*x509.Certificate {
	certs, _ := ctx.Value(ctxKeyPeerCerts).([]*x509.Certificate)
	return certs
}

// WithRemoteAddr constructs or handles WithRemoteAddr.
func WithRemoteAddr(ctx context.Context, addr string) context.Context {
	return context.WithValue(ctx, ctxKeyRemoteAddr, addr)
}

// RemoteAddrFromContext constructs or handles RemoteAddrFromContext.
func RemoteAddrFromContext(ctx context.Context) string {
	addr, _ := ctx.Value(ctxKeyRemoteAddr).(string)
	return addr
}

// HTTPContextMiddleware captures TLS peer certificates and RemoteAddr into context before ConnectRPC dispatch.
func HTTPContextMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := WithRemoteAddr(r.Context(), r.RemoteAddr)
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			ctx = WithPeerCertificates(ctx, r.TLS.PeerCertificates)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
