package talos

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	talosx509 "github.com/siderolabs/crypto/x509"
	clientconfig "github.com/siderolabs/talos/pkg/machinery/client/config"
	"github.com/siderolabs/talos/pkg/machinery/config/generate/secrets"
	"gopkg.in/yaml.v3"

	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/store"
)

// TalosConfigResult contains a minted short-lived talosconfig YAML and metadata.
//
//nolint:revive // Matches Talos config domain naming across packages.
type TalosConfigResult struct {
	YAML      []byte
	Serial    string
	ExpiresAt time.Time
}

// KubeconfigFormat selects standalone kubeconfig YAML vs kubectl ExecCredential JSON.
type KubeconfigFormat string

// Supported kubeconfig output formats.
const (
	KubeconfigFormatYAML           KubeconfigFormat = "kubeconfig"
	KubeconfigFormatExecCredential KubeconfigFormat = "exec_credential"
)

// KubeconfigResult contains rendered kubeconfig YAML or ExecCredential JSON.
type KubeconfigResult struct {
	Data      []byte
	Format    KubeconfigFormat
	Serial    string
	ExpiresAt time.Time
}

// MintTalosConfig mints a short-lived Talos client certificate offline from bundle.Certs.OS (S-0002 R4, S-0009 R2).
func MintTalosConfig(
	ctx context.Context,
	signer sigilscrypto.CertSigner,
	bundle *secrets.Bundle,
	contextName string,
	endpoints []string,
	subject string,
	roles []string,
	ttl, maxTTL time.Duration,
) (*TalosConfigResult, error) {
	if bundle == nil || bundle.Certs == nil || bundle.Certs.OS == nil {
		return nil, errors.New("secrets bundle missing OS CA")
	}
	minted, err := signer.MintClientCert(ctx, sigilscrypto.CertMintRequest{
		CACertPEM:     bundle.Certs.OS.Crt,
		CAKeyPEM:      bundle.Certs.OS.Key,
		Subject:       subject,
		Organizations: roles,
		TTL:           ttl,
		MaxTTL:        maxTTL,
	})
	if err != nil {
		return nil, err
	}

	if contextName == "" {
		contextName = "sigils"
	}
	cfg := clientconfig.NewConfig(contextName, endpoints, bundle.Certs.OS.Crt, &talosx509.PEMEncodedCertificateAndKey{
		Crt: minted.CertPEM,
		Key: minted.KeyPEM,
	})
	raw, err := cfg.Bytes()
	if err != nil {
		return nil, fmt.Errorf("marshal talosconfig: %w", err)
	}
	return &TalosConfigResult{
		YAML:      raw,
		Serial:    minted.Serial,
		ExpiresAt: minted.NotAfter,
	}, nil
}

// MintKubeconfig mints a short-lived Kubernetes client certificate offline from bundle.Certs.K8s (S-0002 R4, S-0009 R2).
func MintKubeconfig(
	ctx context.Context,
	signer sigilscrypto.CertSigner,
	bundle *secrets.Bundle,
	cluster *store.Cluster,
	subject string,
	groups []string,
	ttl, maxTTL time.Duration,
	format KubeconfigFormat,
) (*KubeconfigResult, error) {
	if bundle == nil || bundle.Certs == nil || bundle.Certs.K8s == nil {
		return nil, errors.New("secrets bundle missing Kubernetes CA")
	}
	minted, err := signer.MintClientCert(ctx, sigilscrypto.CertMintRequest{
		CACertPEM:     bundle.Certs.K8s.Crt,
		CAKeyPEM:      bundle.Certs.K8s.Key,
		Subject:       subject,
		Organizations: groups,
		TTL:           ttl,
		MaxTTL:        maxTTL,
	})
	if err != nil {
		return nil, err
	}

	if format == KubeconfigFormatExecCredential {
		execCred := map[string]any{
			"apiVersion": "client.authentication.k8s.io/v1",
			"kind":       "ExecCredential",
			"status": map[string]any{
				"expirationTimestamp":   minted.NotAfter.UTC().Format(time.RFC3339),
				"clientCertificateData": string(minted.CertPEM),
				"clientKeyData":         string(minted.KeyPEM),
			},
		}
		b, err := json.Marshal(execCred)
		if err != nil {
			return nil, fmt.Errorf("marshal ExecCredential: %w", err)
		}
		return &KubeconfigResult{
			Data:      b,
			Format:    KubeconfigFormatExecCredential,
			Serial:    minted.Serial,
			ExpiresAt: minted.NotAfter,
		}, nil
	}

	serverURL := cluster.Endpoint
	if cluster.KubeconfigAuth.ServerURL != "" {
		serverURL = cluster.KubeconfigAuth.ServerURL
	}
	ctxName := cluster.Name
	if cluster.KubeconfigAuth.ContextName != "" {
		ctxName = cluster.KubeconfigAuth.ContextName
	}
	kc := buildKubeconfigDoc(cluster.Name, serverURL, bundle.Certs.K8s.Crt, ctxName, cluster.KubeconfigAuth.DefaultNamespace, map[string]any{
		"client-certificate-data": base64.StdEncoding.EncodeToString(minted.CertPEM),
		"client-key-data":         base64.StdEncoding.EncodeToString(minted.KeyPEM),
	})
	raw, err := yaml.Marshal(kc)
	if err != nil {
		return nil, fmt.Errorf("marshal kubeconfig YAML: %w", err)
	}
	return &KubeconfigResult{
		Data:      raw,
		Format:    KubeconfigFormatYAML,
		Serial:    minted.Serial,
		ExpiresAt: minted.NotAfter,
	}, nil
}

// BuildOIDCKubeconfig renders a kubeconfig YAML using only the cluster's public Kubernetes CA
// and configured OIDC / exec auth options (inheriting serverDefaults where cluster fields are empty).
func BuildOIDCKubeconfig(
	publicK8sCAPEM []byte,
	cluster *store.Cluster,
	serverDefaults *store.KubeconfigAuthConfig,
	contextOverride, namespaceOverride string,
) ([]byte, error) {
	if len(publicK8sCAPEM) == 0 {
		return nil, errors.New("public Kubernetes CA certificate is required")
	}

	effective := mergeKubeconfigAuth(serverDefaults, &cluster.KubeconfigAuth)
	var execCfg *store.KubeconfigExecConfig
	switch {
	case effective.Exec != nil:
		execCfg = effective.Exec
	case effective.OIDC != nil:
		execCfg = buildOIDCExecConfig(effective.OIDC)
	default:
		return nil, fmt.Errorf("%w: cluster %q has no kubeconfig OIDC/exec auth configured", store.ErrInvalidArgument, cluster.Name)
	}

	serverURL := cluster.Endpoint
	if effective.ServerURL != "" {
		serverURL = effective.ServerURL
	}
	ctxName := cluster.Name
	if effective.ContextName != "" {
		ctxName = effective.ContextName
	}
	if contextOverride != "" {
		ctxName = contextOverride
	}
	ns := effective.DefaultNamespace
	if namespaceOverride != "" {
		ns = namespaceOverride
	}

	kc := buildKubeconfigDoc(cluster.Name, serverURL, publicK8sCAPEM, ctxName, ns, map[string]any{
		"exec": execCfg,
	})
	raw, err := yaml.Marshal(kc)
	if err != nil {
		return nil, fmt.Errorf("marshal OIDC kubeconfig YAML: %w", err)
	}
	return raw, nil
}

func mergeKubeconfigAuth(base, override *store.KubeconfigAuthConfig) store.KubeconfigAuthConfig {
	var out store.KubeconfigAuthConfig
	if base != nil {
		out = *base
		if base.OIDC != nil {
			cp := *base.OIDC
			out.OIDC = &cp
		}
		if base.Exec != nil {
			cp := *base.Exec
			out.Exec = &cp
		}
	}
	if override == nil {
		return out
	}
	if override.ServerURL != "" {
		out.ServerURL = override.ServerURL
	}
	if override.ContextName != "" {
		out.ContextName = override.ContextName
	}
	if override.DefaultNamespace != "" {
		out.DefaultNamespace = override.DefaultNamespace
	}
	if override.Exec != nil {
		cp := *override.Exec
		out.Exec = &cp
		out.OIDC = nil
	} else if override.OIDC != nil {
		if out.OIDC == nil {
			cp := *override.OIDC
			out.OIDC = &cp
		} else {
			if override.OIDC.IssuerURL != "" {
				out.OIDC.IssuerURL = override.OIDC.IssuerURL
			}
			if override.OIDC.ClientID != "" {
				out.OIDC.ClientID = override.OIDC.ClientID
			}
			if override.OIDC.ClientSecret != "" {
				out.OIDC.ClientSecret = override.OIDC.ClientSecret
			}
			if len(override.OIDC.ExtraScopes) > 0 {
				out.OIDC.ExtraScopes = override.OIDC.ExtraScopes
			}
			if len(override.OIDC.ExtraArgs) > 0 {
				out.OIDC.ExtraArgs = override.OIDC.ExtraArgs
			}
			if override.OIDC.ExecCommand != "" {
				out.OIDC.ExecCommand = override.OIDC.ExecCommand
			}
		}
		out.Exec = nil
	}
	return out
}

func buildOIDCExecConfig(o *store.KubeconfigOIDCConfig) *store.KubeconfigExecConfig {
	cmd := o.ExecCommand
	args := []string{}
	if cmd == "" {
		cmd = "kubectl"
		args = append(args, "oidc-login", "get-token")
	}
	if o.IssuerURL != "" {
		args = append(args, "--oidc-issuer-url="+o.IssuerURL)
	}
	if o.ClientID != "" {
		args = append(args, "--oidc-client-id="+o.ClientID)
	}
	if o.ClientSecret != "" {
		args = append(args, "--oidc-client-secret="+o.ClientSecret)
	}
	for _, sc := range o.ExtraScopes {
		args = append(args, "--oidc-extra-scope="+sc)
	}
	args = append(args, o.ExtraArgs...)
	return &store.KubeconfigExecConfig{
		APIVersion:      "client.authentication.k8s.io/v1",
		Command:         cmd,
		Args:            args,
		InteractiveMode: "IfAvailable",
	}
}

func buildKubeconfigDoc(clusterName, serverURL string, caPEM []byte, contextName, namespace string, userObj map[string]any) map[string]any {
	ctxEntry := map[string]any{
		"cluster": clusterName,
		"user":    contextName,
	}
	if namespace != "" {
		ctxEntry["namespace"] = namespace
	}
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Config",
		"clusters": []map[string]any{
			{
				"name": clusterName,
				"cluster": map[string]any{
					"server":                     serverURL,
					"certificate-authority-data": base64.StdEncoding.EncodeToString(caPEM),
				},
			},
		},
		"contexts": []map[string]any{
			{
				"name":    contextName,
				"context": ctxEntry,
			},
		},
		"current-context": contextName,
		"users": []map[string]any{
			{
				"name": contextName,
				"user": userObj,
			},
		},
	}
}
