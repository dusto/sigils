//go:build integration

package talos

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// KubeTaint is the subset of a v1.Node spec taint the tests assert on.
type KubeTaint struct {
	Key    string `json:"key"`
	Value  string `json:"value"`
	Effect string `json:"effect"`
}

// ControlPlaneNoScheduleTaint is the taint Talos registers control-plane nodes with unless
// scheduling on control planes is allowed.
const ControlPlaneNoScheduleTaint = "node-role.kubernetes.io/control-plane"

// NodeTaints returns the spec.taints of the named v1.Node.
func (k *KubeClient) NodeTaints(ctx context.Context, name string) ([]KubeTaint, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.Server+"/api/v1/nodes/"+url.PathEscape(name), nil)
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
		return nil, fmt.Errorf("GET /api/v1/nodes/%s: %s: %s", name, resp.Status, strings.TrimSpace(string(body)))
	}
	var node struct {
		Spec struct {
			Taints []KubeTaint `json:"taints"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(body, &node); err != nil {
		return nil, fmt.Errorf("decode node %s: %w", name, err)
	}
	return node.Spec.Taints, nil
}

// HasTaint reports whether taints contains key with the given effect.
func HasTaint(taints []KubeTaint, key, effect string) bool {
	for _, t := range taints {
		if t.Key == key && t.Effect == effect {
			return true
		}
	}
	return false
}
