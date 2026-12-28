package plugin

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/store"
)

// StaticFileRecord defines static enrichment data for a machine in a YAML/JSON file.
type StaticFileRecord struct {
	Identifiers       []store.MachineIdentifier `json:"identifiers" yaml:"identifiers"`
	Facts             map[string]any            `json:"facts" yaml:"facts"`
	TopologyPath      string                    `json:"topology_path" yaml:"topology_path"`
	SuggestedLabels   map[string]string         `json:"suggested_auto_labels" yaml:"suggested_auto_labels"`
	ManagementAddress string                    `json:"management_address" yaml:"management_address"`
}

// StaticFileEnricher is a zero-SDK built-in enricher reading a static YAML/JSON inventory file (S-0008 R2).
type StaticFileEnricher struct {
	name string
	path string
}

// NewStaticFileEnricher constructs or executes NewStaticFileEnricher.
func NewStaticFileEnricher(name, path string) *StaticFileEnricher {
	if name == "" {
		name = "static-file"
	}
	return &StaticFileEnricher{name: name, path: path}
}

// Name implements StaticFileEnricher.Name.
func (e *StaticFileEnricher) Name() string { return e.name }

// Enrich implements StaticFileEnricher.Enrich.
func (e *StaticFileEnricher) Enrich(_ context.Context, req *inventory.EnrichRequest) (*inventory.EnrichResponse, error) {
	raw, err := os.ReadFile(e.path)
	if err != nil {
		return nil, fmt.Errorf("read static enricher file %s: %w", e.path, err)
	}
	var records map[string]StaticFileRecord
	if err := yaml.Unmarshal(raw, &records); err != nil {
		return nil, fmt.Errorf("parse static enricher file %s: %w", e.path, err)
	}

	rec, ok := records[req.Name]
	if !ok && req.FQDN != "" {
		rec, ok = records[req.FQDN]
	}
	if !ok {
		for _, id := range req.Identifiers {
			if r, found := records[id.Value]; found {
				rec, ok = r, true
				break
			}
		}
	}
	if !ok {
		return &inventory.EnrichResponse{}, nil
	}

	var segs []store.TopologySegment
	if rec.TopologyPath != "" {
		segs, err = inventory.ParseTopologyPath(rec.TopologyPath)
		if err != nil {
			return nil, err
		}
	}
	return &inventory.EnrichResponse{
		DiscoveredIdentifiers: rec.Identifiers,
		FactsPatch:            rec.Facts,
		TopologyPath:          segs,
		SuggestedAutoLabels:   rec.SuggestedLabels,
		ManagementAddress:     rec.ManagementAddress,
	}, nil
}

// HTTPWebhookEnricher is a zero-SDK built-in enricher posting JSON to an HTTP endpoint (S-0008 R2).
type HTTPWebhookEnricher struct {
	name   string
	url    string
	token  string
	client *http.Client
}

// NewHTTPWebhookEnricher constructs or executes NewHTTPWebhookEnricher.
func NewHTTPWebhookEnricher(name, url, bearerToken string, client *http.Client) *HTTPWebhookEnricher {
	if name == "" {
		name = "http-webhook"
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	return &HTTPWebhookEnricher{name: name, url: url, token: bearerToken, client: client}
}

// Name implements HTTPWebhookEnricher.Name.
func (e *HTTPWebhookEnricher) Name() string { return e.name }

// Enrich implements HTTPWebhookEnricher.Enrich.
func (e *HTTPWebhookEnricher) Enrich(ctx context.Context, req *inventory.EnrichRequest) (*inventory.EnrichResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, e.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if e.token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+e.token)
	}
	resp, err := e.client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("webhook enricher %s POST %s: %w", e.name, e.url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("webhook enricher %s returned HTTP %d", e.name, resp.StatusCode)
	}
	var out inventory.EnrichResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("decode webhook enricher response: %w", err)
	}
	return &out, nil
}

// DNSEnricher is a zero-SDK built-in enricher populating DNS forward/reverse lookup facts (S-0008 R2).
type DNSEnricher struct {
	name     string
	resolver *net.Resolver
}

// NewDNSEnricher constructs or executes NewDNSEnricher.
func NewDNSEnricher(name string) *DNSEnricher {
	if name == "" {
		name = "dns"
	}
	return &DNSEnricher{name: name, resolver: net.DefaultResolver}
}

// Name implements DNSEnricher.Name.
func (e *DNSEnricher) Name() string { return e.name }

// Enrich implements DNSEnricher.Enrich.
func (e *DNSEnricher) Enrich(ctx context.Context, req *inventory.EnrichRequest) (*inventory.EnrichResponse, error) {
	if req.FQDN == "" {
		return &inventory.EnrichResponse{}, nil
	}
	addrs, err := e.resolver.LookupHost(ctx, req.FQDN)
	if err != nil || len(addrs) == 0 {
		//nolint:nilerr // Missing DNS records are non-fatal during optional DNS enrichment.
		return &inventory.EnrichResponse{}, nil
	}
	return &inventory.EnrichResponse{
		FactsPatch: map[string]any{
			"dns_addresses": addrs,
			"dns_primary":   strings.TrimSpace(addrs[0]),
		},
		ManagementAddress: addrs[0],
	}, nil
}
