package auth

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
)

type compiledIssuer struct {
	cfg      JWTIssuerConfig
	verifier *oidc.IDTokenVerifier
}

// JWTAuthenticator validates multi-issuer OIDC discovery, direct JWKS, and static-key internal JWTs (S-0009 R1).
type JWTAuthenticator struct {
	issuers []*compiledIssuer
	mtls    MTLSConfig
}

// NewJWTAuthenticator constructs or handles NewJWTAuthenticator.
func NewJWTAuthenticator(ctx context.Context, cfgs []JWTIssuerConfig, mtlsCfg MTLSConfig) (*JWTAuthenticator, error) {
	ja := &JWTAuthenticator{mtls: mtlsCfg}
	for _, cfg := range cfgs {
		ci, err := compileIssuer(ctx, cfg)
		if err != nil {
			return nil, fmt.Errorf("init JWT issuer %q: %w", cfg.Issuer, err)
		}
		ja.issuers = append(ja.issuers, ci)
	}
	return ja, nil
}

func compileIssuer(ctx context.Context, cfg JWTIssuerConfig) (*compiledIssuer, error) {
	if cfg.Issuer == "" {
		return nil, errors.New("issuer is required")
	}
	if cfg.Header == "" {
		cfg.Header = "Authorization"
		if cfg.HeaderPrefix == "" {
			cfg.HeaderPrefix = "Bearer "
		}
	}
	if cfg.SubjectClaim == "" {
		cfg.SubjectClaim = "sub"
	}
	if cfg.EmailClaim == "" {
		cfg.EmailClaim = "email"
	}
	if cfg.GroupsClaim == "" {
		cfg.GroupsClaim = "groups"
	}
	mode := cfg.Mode
	if mode == "" {
		switch {
		case cfg.PublicKeyFile != "" || len(cfg.PublicKeyPEM) > 0 || cfg.JWKSFile != "" || len(cfg.JWKSBytes) > 0:
			mode = JWTModeStaticKeys
		case cfg.JWKSURL != "":
			mode = JWTModeJWKS
		default:
			mode = JWTModeOIDCDiscovery
		}
	}

	verifyCtx := ctx
	if cfg.HTTPClient != nil {
		verifyCtx = oidc.ClientContext(ctx, cfg.HTTPClient)
	}

	oidcCfg := &oidc.Config{
		SkipClientIDCheck:          len(cfg.Audiences) == 0,
		SupportedSigningAlgs:       cfg.AllowedAlgs,
		InsecureSkipSignatureCheck: false,
	}
	if len(cfg.Audiences) == 1 {
		oidcCfg.ClientID = cfg.Audiences[0]
	} else if len(cfg.Audiences) > 1 {
		// Validate multi-audience list explicitly after signature verification.
		oidcCfg.SkipClientIDCheck = true
	}

	var verifier *oidc.IDTokenVerifier
	switch mode {
	case JWTModeOIDCDiscovery:
		discURL := cfg.DiscoveryURL
		if discURL == "" {
			discURL = cfg.Issuer
		}
		if discURL != cfg.Issuer {
			verifyCtx = oidc.InsecureIssuerURLContext(verifyCtx, cfg.Issuer)
		}
		provider, err := oidc.NewProvider(verifyCtx, discURL)
		if err != nil {
			return nil, fmt.Errorf("oidc discovery %s: %w", discURL, err)
		}
		verifier = provider.Verifier(oidcCfg)

	case JWTModeJWKS:
		if cfg.JWKSURL == "" {
			return nil, errors.New("jwks_url is required for jwks mode")
		}
		keySet := oidc.NewRemoteKeySet(verifyCtx, cfg.JWKSURL)
		verifier = oidc.NewVerifier(cfg.Issuer, keySet, oidcCfg)

	case JWTModeStaticKeys:
		keys, err := loadStaticKeys(cfg)
		if err != nil {
			return nil, err
		}
		keySet := &oidc.StaticKeySet{PublicKeys: keys}
		verifier = oidc.NewVerifier(cfg.Issuer, keySet, oidcCfg)

	default:
		return nil, fmt.Errorf("unsupported JWT mode %q", mode)
	}

	return &compiledIssuer{cfg: cfg, verifier: verifier}, nil
}

func loadStaticKeys(cfg JWTIssuerConfig) ([]crypto.PublicKey, error) {
	if len(cfg.JWKSBytes) > 0 || cfg.JWKSFile != "" {
		raw := cfg.JWKSBytes
		if len(raw) == 0 {
			var err error
			raw, err = os.ReadFile(cfg.JWKSFile)
			if err != nil {
				return nil, fmt.Errorf("read jwks_file %s: %w", cfg.JWKSFile, err)
			}
		}
		var jwks jose.JSONWebKeySet
		if err := json.Unmarshal(raw, &jwks); err != nil {
			return nil, fmt.Errorf("parse jwks_file %s: %w", cfg.JWKSFile, err)
		}
		out := make([]crypto.PublicKey, 0, len(jwks.Keys))
		for _, k := range jwks.Keys {
			out = append(out, k.Key)
		}
		if len(out) == 0 {
			return nil, errors.New("jwks_file contains no keys")
		}
		return out, nil
	}

	pemBytes := cfg.PublicKeyPEM
	if len(pemBytes) == 0 && cfg.PublicKeyFile != "" {
		var err error
		pemBytes, err = os.ReadFile(cfg.PublicKeyFile)
		if err != nil {
			return nil, fmt.Errorf("read public_key_file %s: %w", cfg.PublicKeyFile, err)
		}
	}
	if len(pemBytes) == 0 {
		return nil, errors.New("static_keys mode requires public_key_file, public_key_pem, or jwks_file")
	}

	var keys []crypto.PublicKey
	rest := pemBytes
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		switch block.Type {
		case "CERTIFICATE":
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parse public certificate: %w", err)
			}
			keys = append(keys, cert.PublicKey)
		default:
			pub, err := x509.ParsePKIXPublicKey(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parse PKIX public key: %w", err)
			}
			keys = append(keys, pub)
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("no PEM public keys found")
	}
	return keys, nil
}

// Authenticate extracts and verifies a JWT from any configured issuer header.
// Returns (nil, nil) if no configured JWT header was present on the request.
func (ja *JWTAuthenticator) Authenticate(ctx context.Context, hdr http.Header) (*Principal, error) {
	if len(ja.issuers) == 0 {
		return nil, nil
	}
	sawCandidate := false
	var lastErr error

	for _, ci := range ja.issuers {
		raw := strings.TrimSpace(hdr.Get(ci.cfg.Header))
		if raw == "" {
			continue
		}
		if ci.cfg.HeaderPrefix != "" {
			if !strings.HasPrefix(raw, ci.cfg.HeaderPrefix) {
				continue
			}
			raw = strings.TrimSpace(strings.TrimPrefix(raw, ci.cfg.HeaderPrefix))
		}
		if raw == "" || strings.HasPrefix(raw, "sgl_") {
			continue
		}
		sawCandidate = true

		if ci.cfg.RequireTrustedProxyMTLS && !isTrustedProxyPeer(ctx, ja.mtls.TrustedProxies) {
			lastErr = errors.New("issuer requires trusted proxy mTLS peer certificate")
			continue
		}

		idTok, err := ci.verifier.Verify(ctx, raw)
		if err != nil {
			lastErr = err
			continue
		}

		if len(ci.cfg.Audiences) > 1 {
			audOK := false
			for _, want := range ci.cfg.Audiences {
				if slices.Contains(idTok.Audience, want) {
					audOK = true
					break
				}
			}
			if !audOK {
				lastErr = fmt.Errorf("token audience %v not in allowed list %v", idTok.Audience, ci.cfg.Audiences)
				continue
			}
		}

		var claims map[string]any
		if err := idTok.Claims(&claims); err != nil {
			lastErr = fmt.Errorf("extract JWT claims: %w", err)
			continue
		}

		sub := claimString(claims, ci.cfg.SubjectClaim)
		if sub == "" {
			sub = idTok.Subject
		}
		email := claimString(claims, ci.cfg.EmailClaim)
		groups := claimStringSlice(claims, ci.cfg.GroupsClaim)

		method := "jwt"
		if ci.cfg.Mode == JWTModeOIDCDiscovery || ci.cfg.Mode == "" {
			method = "oidc"
		}
		return &Principal{
			Issuer:     idTok.Issuer,
			Subject:    sub,
			Email:      email,
			Groups:     groups,
			AuthMethod: method,
		}, nil
	}

	if sawCandidate {
		return nil, fmt.Errorf("invalid JWT: %w", lastErr)
	}
	return nil, nil
}

func claimLookup(claims map[string]any, path string) (any, bool) {
	if path == "" {
		return nil, false
	}
	if v, ok := claims[path]; ok {
		return v, true
	}
	parts := strings.Split(path, ".")
	var cur any = claims
	for _, p := range parts {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		val, exists := m[p]
		if !exists {
			return nil, false
		}
		cur = val
	}
	return cur, true
}

func claimString(claims map[string]any, path string) string {
	v, ok := claimLookup(claims, path)
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func claimStringSlice(claims map[string]any, path string) []string {
	v, ok := claimLookup(claims, path)
	if !ok || v == nil {
		return nil
	}
	switch t := v.(type) {
	case string:
		if t == "" {
			return nil
		}
		return strings.Fields(t)
	case []string:
		return t
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			out = append(out, fmt.Sprint(item))
		}
		return out
	default:
		return nil
	}
}
