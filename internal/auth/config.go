package auth

import (
	"net/http"

	"github.com/dusto/sigils/internal/store"
)

// JWTIssuerMode selects how a JWT issuer's verification keys are obtained.
type JWTIssuerMode string

// Supported configuration constants.
const (
	JWTModeOIDCDiscovery JWTIssuerMode = "oidc_discovery"
	JWTModeJWKS          JWTIssuerMode = "jwks"
	JWTModeStaticKeys    JWTIssuerMode = "static_keys"
)

// JWTIssuerConfig configures one trusted OIDC or internal JWT issuer (S-0009 R1).
type JWTIssuerConfig struct {
	Name                    string        `yaml:"name" json:"name"`
	Mode                    JWTIssuerMode `yaml:"mode" json:"mode"`
	Issuer                  string        `yaml:"issuer" json:"issuer"`
	DiscoveryURL            string        `yaml:"discovery_url,omitempty" json:"discovery_url,omitempty"`
	JWKSURL                 string        `yaml:"jwks_url,omitempty" json:"jwks_url,omitempty"`
	PublicKeyFile           string        `yaml:"public_key_file,omitempty" json:"public_key_file,omitempty"`
	PublicKeyPEM            []byte        `yaml:"-" json:"-"`
	JWKSFile                string        `yaml:"jwks_file,omitempty" json:"jwks_file,omitempty"`
	JWKSBytes               []byte        `yaml:"-" json:"-"`
	Header                  string        `yaml:"header,omitempty" json:"header,omitempty"` // default: "Authorization"
	HeaderPrefix            string        `yaml:"header_prefix,omitempty" json:"header_prefix,omitempty"`
	Audiences               []string      `yaml:"audiences,omitempty" json:"audiences,omitempty"`
	AllowedAlgs             []string      `yaml:"allowed_algs,omitempty" json:"allowed_algs,omitempty"`
	SubjectClaim            string        `yaml:"subject_claim,omitempty" json:"subject_claim,omitempty"`
	EmailClaim              string        `yaml:"email_claim,omitempty" json:"email_claim,omitempty"`
	GroupsClaim             string        `yaml:"groups_claim,omitempty" json:"groups_claim,omitempty"`
	RequireTrustedProxyMTLS bool          `yaml:"require_trusted_proxy_mtls,omitempty" json:"require_trusted_proxy_mtls,omitempty"`
	HTTPClient              *http.Client  `yaml:"-" json:"-"`
}

// MTLSConfig configures direct client-cert authentication and trusted proxy (e.g. Envoy/mesh) mTLS delegation.
type MTLSConfig struct {
	Enabled        bool     `yaml:"enabled" json:"enabled"`
	TrustedProxies []string `yaml:"trusted_proxies,omitempty" json:"trusted_proxies,omitempty"`
}

// StaticBootstrapToken defines an in-memory hashed token (used by Day-0 --bootstrap loopback mode).
type StaticBootstrapToken struct {
	TokenHash string
	Subject   string
	Roles     []string
	Groups    []string
}

// Config configures the Sigils authentication chain and declarative RBAC policies (S-0009 R1, R2).
type Config struct {
	ChainOrder             []string                    `yaml:"chain_order,omitempty" json:"chain_order,omitempty"`
	JWTIssuers             []JWTIssuerConfig           `yaml:"jwt_issuers,omitempty" json:"jwt_issuers,omitempty"`
	MTLS                   MTLSConfig                  `yaml:"mtls" json:"mtls"`
	StaticTokens           []StaticBootstrapToken      `yaml:"-" json:"-"`
	Policies               []store.ClusterAccessPolicy `yaml:"policies,omitempty" json:"policies,omitempty"`
	DefaultKubeconfigAuth  *store.KubeconfigAuthConfig `yaml:"default_kubeconfig_auth,omitempty" json:"default_kubeconfig_auth,omitempty"`
	DisableAuthForLoopback bool                        `yaml:"-" json:"-"`
}
