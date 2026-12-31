package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/store"
)

// Package sentinel errors and variables.
var (
	ErrUnauthenticated  = errors.New("unauthenticated")
	ErrPermissionDenied = errors.New("permission denied")
)

// Authenticator authenticates an incoming RPC from context + HTTP headers.
// Returning (nil, nil) indicates no credentials for this backend were present.
type Authenticator interface {
	Name() string
	Authenticate(ctx context.Context, hdr http.Header) (*Principal, error)
}

// GenerateServiceToken creates a new prefixed opaque service token ("sgl_<prefix>_<secret>") and Argon2id hash.
func GenerateServiceToken() (rawToken, prefix, hash string, err error) {
	b := make([]byte, 24)
	if _, err = rand.Read(b); err != nil {
		return "", "", "", fmt.Errorf("generate service token bytes: %w", err)
	}
	prefix = hex.EncodeToString(b[:4])
	secret := hex.EncodeToString(b[4:])
	rawToken = "sgl_" + prefix + "_" + secret
	hash, err = sigilscrypto.HashTokenArgon2id(rawToken)
	if err != nil {
		return "", "", "", err
	}
	return rawToken, prefix, hash, nil
}

// ServiceTokenAuthenticator validates prefixed Argon2id/SHA-384 bearer tokens (S-0002 R3, S-0009 R1).
type ServiceTokenAuthenticator struct {
	store        store.Store
	staticTokens []StaticBootstrapToken
}

// NewServiceTokenAuthenticator constructs or handles NewServiceTokenAuthenticator.
func NewServiceTokenAuthenticator(s store.Store, staticTokens []StaticBootstrapToken) *ServiceTokenAuthenticator {
	return &ServiceTokenAuthenticator{store: s, staticTokens: staticTokens}
}

// Name implements ServiceTokenAuthenticator.Name.
func (a *ServiceTokenAuthenticator) Name() string { return "service_token" }

// Authenticate implements ServiceTokenAuthenticator.Authenticate.
func (a *ServiceTokenAuthenticator) Authenticate(ctx context.Context, hdr http.Header) (*Principal, error) {
	authz := strings.TrimSpace(hdr.Get("Authorization"))
	if !strings.HasPrefix(authz, "Bearer ") {
		return nil, nil
	}
	tok := strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
	if !strings.HasPrefix(tok, "sgl_") {
		return nil, nil
	}

	// Check static in-memory bootstrap tokens first.
	for _, st := range a.staticTokens {
		if verifyTokenHash(tok, st.TokenHash) {
			return &Principal{
				Issuer:     "sigils:bootstrap",
				Subject:    st.Subject,
				Groups:     st.Groups,
				Roles:      st.Roles,
				AuthMethod: "bootstrap_token",
			}, nil
		}
	}

	parts := strings.SplitN(tok, "_", 3)
	if len(parts) != 3 || parts[1] == "" {
		return nil, ErrUnauthenticated
	}
	candidates, err := a.store.ListServiceTokensByPrefix(ctx, parts[1])
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	for _, c := range candidates {
		if c.RevokedAt != nil {
			continue
		}
		if c.ExpiresAt != nil && now.After(*c.ExpiresAt) {
			continue
		}
		if verifyTokenHash(tok, c.TokenHash) {
			return &Principal{
				Issuer:     "sigils:service-token",
				Subject:    c.Subject,
				Groups:     c.Groups,
				Roles:      c.Roles,
				TokenID:    c.ID,
				AuthMethod: "service_token",
			}, nil
		}
	}
	return nil, ErrUnauthenticated
}

func verifyTokenHash(rawToken, storedHash string) bool {
	if strings.HasPrefix(storedHash, "$argon2id$") {
		ok, err := sigilscrypto.VerifyTokenArgon2id(rawToken, storedHash)
		return err == nil && ok
	}
	if strings.HasPrefix(storedHash, "sha384:") {
		return sigilscrypto.VerifySHA384([]byte(rawToken), storedHash)
	}
	return false
}

// MTLSAuthenticator authenticates direct mTLS clients while guarding trusted proxies (Envoy/mesh) (S-0009 R1).
type MTLSAuthenticator struct {
	cfg MTLSConfig
}

// NewMTLSAuthenticator constructs or handles NewMTLSAuthenticator.
func NewMTLSAuthenticator(cfg MTLSConfig) *MTLSAuthenticator {
	return &MTLSAuthenticator{cfg: cfg}
}

// Name implements MTLSAuthenticator.Name.
func (a *MTLSAuthenticator) Name() string { return "mtls" }

// Authenticate implements MTLSAuthenticator.Authenticate.
func (a *MTLSAuthenticator) Authenticate(ctx context.Context, _ http.Header) (*Principal, error) {
	if !a.cfg.Enabled {
		return nil, nil
	}
	certs := PeerCertificatesFromContext(ctx)
	if len(certs) == 0 {
		return nil, nil
	}
	leaf := certs[0]
	// Never authenticate a trusted gateway/Envoy proxy as the caller principal!
	if isTrustedProxyPeer(ctx, a.cfg.TrustedProxies) {
		return nil, nil
	}
	email := ""
	if len(leaf.EmailAddresses) > 0 {
		email = leaf.EmailAddresses[0]
	}
	return &Principal{
		Issuer:     "sigils:mtls",
		Subject:    leaf.Subject.CommonName,
		Email:      email,
		Groups:     append([]string(nil), leaf.Subject.Organization...),
		AuthMethod: "mtls",
	}, nil
}

func isTrustedProxyPeer(ctx context.Context, trustedProxies []string) bool {
	if len(trustedProxies) == 0 {
		return false
	}
	certs := PeerCertificatesFromContext(ctx)
	if len(certs) == 0 {
		return false
	}
	leaf := certs[0]
	if slices.Contains(trustedProxies, leaf.Subject.CommonName) {
		return true
	}
	for _, dns := range leaf.DNSNames {
		if slices.Contains(trustedProxies, dns) {
			return true
		}
	}
	for _, uri := range leaf.URIs {
		if slices.Contains(trustedProxies, uri.String()) {
			return true
		}
	}
	return false
}

type chainState struct {
	authenticators []Authenticator
	mtlsCfg        MTLSConfig
	staticPolicies []store.ClusterAccessPolicy
}

// PreparedChain holds a validated, immutable authentication-and-policy snapshot ready to be
// atomically published into a Chain without torn reads between authenticators and RBAC policies (S-0013 R3).
type PreparedChain struct {
	state *chainState
}

// PrepareChain validates and compiles authenticators together with declarative static RBAC policies
// into a single immutable snapshot that can be published via Chain.ApplyPrepared.
func PrepareChain(ctx context.Context, s store.Store, cfg Config) (*PreparedChain, error) {
	st, err := buildChainState(ctx, s, cfg)
	if err != nil {
		return nil, err
	}
	return &PreparedChain{state: st}, nil
}

// Chain executes configured authenticators in operator-defined order (default: service_token -> jwt -> mtls)
// and supports lock-free atomic hot-reload of authenticators and matched static RBAC policies (S-0009 R1, S-0013 R3).
type Chain struct {
	writeMu sync.Mutex
	state   atomic.Pointer[chainState]
}

// NewChain constructs or handles NewChain.
func NewChain(ctx context.Context, s store.Store, cfg Config) (*Chain, error) {
	st, err := buildChainState(ctx, s, cfg)
	if err != nil {
		return nil, err
	}
	chain := &Chain{}
	chain.state.Store(st)
	return chain, nil
}

// ApplyPrepared atomically swaps a previously prepared authenticator-and-policy snapshot into the live Chain.
func (c *Chain) ApplyPrepared(p *PreparedChain) {
	if c == nil || p == nil || p.state == nil {
		return
	}
	c.writeMu.Lock()
	c.state.Store(p.state)
	c.writeMu.Unlock()
}

// Reload validates and compiles a replacement authenticator chain (and its declarative policies)
// and atomically swaps it in. On error, the previously active chain remains in effect (S-0013 R3).
func (c *Chain) Reload(ctx context.Context, s store.Store, cfg Config) error {
	prepared, err := PrepareChain(ctx, s, cfg)
	if err != nil {
		return err
	}
	c.ApplyPrepared(prepared)
	return nil
}

func (c *Chain) snapshot() *chainState {
	if c == nil {
		return nil
	}
	return c.state.Load()
}

func (c *Chain) setStaticPolicies(policies []store.ClusterAccessPolicy) {
	if c == nil {
		return
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	cur := c.state.Load()
	next := &chainState{
		staticPolicies: append([]store.ClusterAccessPolicy(nil), policies...),
	}
	if cur != nil {
		next.authenticators = cur.authenticators
		next.mtlsCfg = cur.mtlsCfg
	}
	c.state.Store(next)
}

func buildChainState(ctx context.Context, s store.Store, cfg Config) (*chainState, error) {
	jwtAuth, err := NewJWTAuthenticator(ctx, cfg.JWTIssuers, cfg.MTLS)
	if err != nil {
		return nil, err
	}
	byName := map[string]Authenticator{
		"service_token": NewServiceTokenAuthenticator(s, cfg.StaticTokens),
		"jwt":           &jwtAdapter{ja: jwtAuth},
		"mtls":          NewMTLSAuthenticator(cfg.MTLS),
	}
	order := cfg.ChainOrder
	if len(order) == 0 {
		order = []string{"service_token", "jwt", "mtls"}
	}
	st := &chainState{
		mtlsCfg:        cfg.MTLS,
		staticPolicies: append([]store.ClusterAccessPolicy(nil), cfg.Policies...),
	}
	seen := make(map[string]struct{}, len(order))
	hasServiceToken := false
	for _, rawName := range order {
		name := strings.TrimSpace(rawName)
		a, ok := byName[name]
		if !ok {
			return nil, fmt.Errorf("invalid auth.chain_order entry %q (supported: service_token, jwt, mtls)", rawName)
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		if name == "service_token" {
			hasServiceToken = true
		}
		st.authenticators = append(st.authenticators, a)
	}
	if len(cfg.StaticTokens) > 0 && !hasServiceToken {
		// Always preserve Day-0 --bootstrap in-memory static tokens even when chain_order omits service_token (S-0007 R1, S-0013 R3).
		st.authenticators = append([]Authenticator{newStaticBootstrapAuthenticator(cfg.StaticTokens)}, st.authenticators...)
	}
	return st, nil
}

type staticBootstrapAuthenticator struct {
	staticTokens []StaticBootstrapToken
}

func newStaticBootstrapAuthenticator(tokens []StaticBootstrapToken) *staticBootstrapAuthenticator {
	return &staticBootstrapAuthenticator{
		staticTokens: append([]StaticBootstrapToken(nil), tokens...),
	}
}

func (a *staticBootstrapAuthenticator) Name() string { return "bootstrap_token" }

func (a *staticBootstrapAuthenticator) Authenticate(_ context.Context, hdr http.Header) (*Principal, error) {
	authz := strings.TrimSpace(hdr.Get("Authorization"))
	if !strings.HasPrefix(authz, "Bearer ") {
		return nil, nil
	}
	tok := strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
	if !strings.HasPrefix(tok, "sgl_") {
		return nil, nil
	}
	for _, st := range a.staticTokens {
		if verifyTokenHash(tok, st.TokenHash) {
			return &Principal{
				Issuer:     "sigils:bootstrap",
				Subject:    st.Subject,
				Groups:     st.Groups,
				Roles:      st.Roles,
				AuthMethod: "bootstrap_token",
			}, nil
		}
	}
	return nil, nil
}

type jwtAdapter struct{ ja *JWTAuthenticator }

// Name implements jwtAdapter.Name.
func (j *jwtAdapter) Name() string { return "jwt" }

// Authenticate implements jwtAdapter.Authenticate.
func (j *jwtAdapter) Authenticate(ctx context.Context, hdr http.Header) (*Principal, error) {
	return j.ja.Authenticate(ctx, hdr)
}

func authenticateWithState(ctx context.Context, st *chainState, hdr http.Header) (*Principal, error) {
	if st == nil {
		return nil, ErrUnauthenticated
	}
	var lastErr error
	for _, a := range st.authenticators {
		p, err := a.Authenticate(ctx, hdr)
		if err != nil {
			lastErr = err
			continue
		}
		if p != nil {
			return p, nil
		}
	}
	if lastErr != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnauthenticated, lastErr)
	}
	return nil, ErrUnauthenticated
}

// Authenticate runs each configured authenticator in order and returns the first verified Principal.
func (c *Chain) Authenticate(ctx context.Context, hdr http.Header) (*Principal, error) {
	return authenticateWithState(ctx, c.snapshot(), hdr)
}
