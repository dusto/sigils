package cmd

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"connectrpc.com/connect"
	"gopkg.in/yaml.v3"

	sigilscrypto "github.com/dusto/sigils/internal/crypto"
)

// ClientContext describes a single named Sigils server connection in ~/.config/sigils/config.yaml.
type ClientContext struct {
	Endpoint     string `yaml:"endpoint"`
	Token        string `yaml:"token,omitempty"`
	RefreshToken string `yaml:"refresh_token,omitempty"`
	OIDCIssuer   string `yaml:"oidc_issuer,omitempty"`
	OIDCClientID string `yaml:"oidc_client_id,omitempty"`
	TLSCAFile    string `yaml:"tls_ca_file,omitempty"`
	CertFile     string `yaml:"cert_file,omitempty"`
	KeyFile      string `yaml:"key_file,omitempty"`
	TLSPQCOnly   bool   `yaml:"tls_pqc_only,omitempty"`
	H2C          bool   `yaml:"h2c,omitempty"`
}

// ClientConfig is persisted at ~/.config/sigils/config.yaml (0600 permissions).
type ClientConfig struct {
	CurrentContext string                   `yaml:"current_context"`
	Contexts       map[string]ClientContext `yaml:"contexts"`
}

func defaultClientConfigPath() string {
	if env := os.Getenv("SIGILS_CONFIG"); env != "" {
		return env
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(".", ".sigils-config.yaml")
	}
	return filepath.Join(home, ".config", "sigils", "config.yaml")
}

func loadClientConfig(path string) (*ClientConfig, error) {
	if path == "" {
		path = defaultClientConfigPath()
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &ClientConfig{Contexts: map[string]ClientContext{}}, nil
		}
		return nil, err
	}
	var cfg ClientConfig
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	if cfg.Contexts == nil {
		cfg.Contexts = map[string]ClientContext{}
	}
	return &cfg, nil
}

func saveClientConfig(path string, cfg *ClientConfig) error {
	if path == "" {
		path = defaultClientConfigPath()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

type globalFlags struct {
	configPath string
	context    string
	endpoint   string
	token      string
	h2c        bool
}

func (g *globalFlags) resolveContext() (ClientContext, error) {
	cfg, err := loadClientConfig(g.configPath)
	if err != nil {
		return ClientContext{}, err
	}
	ctxName := g.context
	if ctxName == "" {
		ctxName = cfg.CurrentContext
	}
	cc := cfg.Contexts[ctxName]
	if g.endpoint != "" {
		cc.Endpoint = g.endpoint
	}
	if g.token != "" {
		cc.Token = g.token
	}
	if g.h2c {
		cc.H2C = true
	}
	if cc.Endpoint == "" {
		cc.Endpoint = "http://127.0.0.1:9090"
		cc.H2C = true
	}
	return cc, nil
}

func newConnectHTTPClient(cc ClientContext) (*http.Client, error) {
	if strings.HasPrefix(cc.Endpoint, "http://") || cc.H2C {
		p := new(http.Protocols)
		p.SetUnencryptedHTTP2(true)
		return &http.Client{
			Transport: &http.Transport{Protocols: p},
			Timeout:   60 * time.Second,
		}, nil
	}
	tlsCfg, err := sigilscrypto.NewClientTLSConfig(sigilscrypto.TLSOptions{
		RootCAFile: cc.TLSCAFile,
		CertFile:   cc.CertFile,
		KeyFile:    cc.KeyFile,
		PQCOnly:    cc.TLSPQCOnly,
	})
	if err != nil {
		return nil, fmt.Errorf("configure client TLS: %w", err)
	}
	p := new(http.Protocols)
	p.SetHTTP2(true)
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
			Protocols:       p,
		},
		Timeout: 60 * time.Second,
	}, nil
}

func bearerInterceptor(token string) connect.UnaryInterceptorFunc {
	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			if token != "" && req.Header().Get("Authorization") == "" {
				req.Header().Set("Authorization", "Bearer "+token)
			}
			return next(ctx, req)
		}
	}
}

func clientOpts(cc ClientContext) []connect.ClientOption {
	if cc.Token == "" {
		return nil
	}
	return []connect.ClientOption{connect.WithInterceptors(bearerInterceptor(cc.Token))}
}
