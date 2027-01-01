//go:build integration

package talos

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	sigilscrypto "github.com/dusto/sigils/internal/crypto"
)

// KubeClient is a deliberately tiny Kubernetes REST client built from a Sigils-minted kubeconfig.
// It avoids promoting client-go to a direct dependency while still exercising the real
// kube-apiserver with the minted short-lived client certificate.
type KubeClient struct {
	Server string
	http   *http.Client
}

type kubeconfigFile struct {
	Clusters []struct {
		Cluster struct {
			Server                   string `yaml:"server"`
			CertificateAuthorityData string `yaml:"certificate-authority-data"`
		} `yaml:"cluster"`
	} `yaml:"clusters"`
	Users []struct {
		User struct {
			ClientCertificateData string `yaml:"client-certificate-data"`
			ClientKeyData         string `yaml:"client-key-data"`
		} `yaml:"user"`
	} `yaml:"users"`
}

// NewKubeClient parses a standalone kubeconfig with embedded CA and client certificate data.
func NewKubeClient(kubeconfigYAML []byte) (*KubeClient, error) {
	var kc kubeconfigFile
	if err := yaml.Unmarshal(kubeconfigYAML, &kc); err != nil {
		return nil, fmt.Errorf("parse kubeconfig: %w", err)
	}
	if len(kc.Clusters) == 0 || len(kc.Users) == 0 {
		return nil, errors.New("kubeconfig has no clusters or users")
	}
	caPEM, err := base64.StdEncoding.DecodeString(kc.Clusters[0].Cluster.CertificateAuthorityData)
	if err != nil {
		return nil, fmt.Errorf("decode CA: %w", err)
	}
	certPEM, err := base64.StdEncoding.DecodeString(kc.Users[0].User.ClientCertificateData)
	if err != nil {
		return nil, fmt.Errorf("decode client cert: %w", err)
	}
	keyPEM, err := base64.StdEncoding.DecodeString(kc.Users[0].User.ClientKeyData)
	if err != nil {
		return nil, fmt.Errorf("decode client key: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("kubeconfig CA contains no certificates")
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("load client key pair: %w", err)
	}
	return &KubeClient{
		Server: strings.TrimRight(kc.Clusters[0].Cluster.Server, "/"),
		http: &http.Client{
			Timeout: 15 * time.Second,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{
				RootCAs:          pool,
				Certificates:     []tls.Certificate{pair},
				MinVersion:       tls.VersionTLS13, // S-0002 R1
				CurvePreferences: sigilscrypto.DefaultPQCCurves,
			}},
		},
	}, nil
}

// KubeNode is the subset of v1.Node the tests assert on.
type KubeNode struct {
	Name           string
	Labels         map[string]string
	Annotations    map[string]string
	Ready          bool
	KubeletVersion string
	InternalIPs    []string
}

// ListNodes lists v1.Node objects.
func (k *KubeClient) ListNodes(ctx context.Context) ([]KubeNode, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.Server+"/api/v1/nodes", nil)
	if err != nil {
		return nil, err
	}
	resp, err := k.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET /api/v1/nodes: %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Name        string            `json:"name"`
				Labels      map[string]string `json:"labels"`
				Annotations map[string]string `json:"annotations"`
			} `json:"metadata"`
			Status struct {
				NodeInfo struct {
					KubeletVersion string `json:"kubeletVersion"`
				} `json:"nodeInfo"`
				Conditions []struct {
					Type   string `json:"type"`
					Status string `json:"status"`
				} `json:"conditions"`
				Addresses []struct {
					Type    string `json:"type"`
					Address string `json:"address"`
				} `json:"addresses"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("decode node list: %w", err)
	}
	out := make([]KubeNode, 0, len(list.Items))
	for _, it := range list.Items {
		n := KubeNode{
			Name:           it.Metadata.Name,
			Labels:         it.Metadata.Labels,
			Annotations:    it.Metadata.Annotations,
			KubeletVersion: it.Status.NodeInfo.KubeletVersion,
		}
		for _, c := range it.Status.Conditions {
			if c.Type == "Ready" && c.Status == "True" {
				n.Ready = true
			}
		}
		for _, a := range it.Status.Addresses {
			if a.Type == "InternalIP" && a.Address != "" {
				n.InternalIPs = append(n.InternalIPs, a.Address)
			}
		}
		out = append(out, n)
	}
	return out, nil
}

// WaitNodes polls until cond holds over the node list or the timeout expires.
func (k *KubeClient) WaitNodes(ctx context.Context, timeout time.Duration, cond func([]KubeNode) error) ([]KubeNode, error) {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		nodes, err := k.ListNodes(ctx)
		if err == nil {
			if err = cond(nodes); err == nil {
				return nodes, nil
			}
		}
		lastErr = err
		if time.Now().After(deadline) {
			return nodes, fmt.Errorf("kubernetes nodes condition not met within %s: %w", timeout, lastErr)
		}
		select {
		case <-ctx.Done():
			return nodes, ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
}
