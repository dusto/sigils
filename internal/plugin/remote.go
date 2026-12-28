package plugin

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"connectrpc.com/connect"

	pluginv1 "github.com/dusto/sigils/gen/proto/sigils/plugin/v1"
	"github.com/dusto/sigils/gen/proto/sigils/plugin/v1/pluginv1connect"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/store"
)

// ClientConfig configures a ConnectRPC/gRPC plugin client over TLS 1.3 PQC, h2c, or Unix domain socket.
type ClientConfig struct {
	Name        string
	Endpoint    string // "https://...", "http://..." (h2c), or "unix:///path/to.sock"
	BearerToken string
	TLS         *sigilscrypto.TLSOptions
	Timeout     time.Duration
}

// NewPluginHTTPClient constructs an HTTP/2-capable client for remote or Unix-socket plugin endpoints.
func NewPluginHTTPClient(cfg ClientConfig) (*http.Client, string, error) {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	if after, ok := strings.CutPrefix(cfg.Endpoint, "unix://"); ok {
		sockPath := after
		p := new(http.Protocols)
		p.SetUnencryptedHTTP2(true)
		tr := &http.Transport{
			Protocols: p,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		}
		return &http.Client{Transport: tr, Timeout: timeout}, "http://sigils-plugin.local", nil
	}

	if strings.HasPrefix(cfg.Endpoint, "http://") {
		p := new(http.Protocols)
		p.SetUnencryptedHTTP2(true)
		tr := &http.Transport{
			Protocols: p,
		}
		return &http.Client{Transport: tr, Timeout: timeout}, cfg.Endpoint, nil
	}

	tlsOpts := sigilscrypto.TLSOptions{}
	if cfg.TLS != nil {
		tlsOpts = *cfg.TLS
	}
	tlsCfg, err := sigilscrypto.NewClientTLSConfig(tlsOpts)
	if err != nil {
		return nil, "", fmt.Errorf("plugin TLS config: %w", err)
	}
	p := new(http.Protocols)
	p.SetHTTP2(true)
	tr := &http.Transport{
		TLSClientConfig: tlsCfg,
		Protocols:       p,
	}
	return &http.Client{Transport: tr, Timeout: timeout}, cfg.Endpoint, nil
}

// RemoteEnricher adapts a remote or Unix-socket EnricherPluginService to inventory.Enricher (S-0008 R1).
type RemoteEnricher struct {
	name   string
	token  string
	client pluginv1connect.EnricherPluginServiceClient
}

// NewRemoteEnricher constructs or executes NewRemoteEnricher.
func NewRemoteEnricher(cfg ClientConfig, customHTTP *http.Client) (*RemoteEnricher, error) {
	var httpClient *http.Client
	baseURL := cfg.Endpoint
	if customHTTP != nil {
		httpClient = customHTTP
	} else {
		var err error
		httpClient, baseURL, err = NewPluginHTTPClient(cfg)
		if err != nil {
			return nil, err
		}
	}
	name := cfg.Name
	if name == "" {
		name = cfg.Endpoint
	}
	return &RemoteEnricher{
		name:   name,
		token:  cfg.BearerToken,
		client: pluginv1connect.NewEnricherPluginServiceClient(httpClient, baseURL),
	}, nil
}

// Name implements RemoteEnricher.Name.
func (r *RemoteEnricher) Name() string { return r.name }

// Enrich implements RemoteEnricher.Enrich.
func (r *RemoteEnricher) Enrich(ctx context.Context, req *inventory.EnrichRequest) (*inventory.EnrichResponse, error) {
	factsBytes, _ := json.Marshal(req.ExistingFacts)
	pbIDs := make([]*pluginv1.Identifier, 0, len(req.Identifiers))
	for _, id := range req.Identifiers {
		pbIDs = append(pbIDs, &pluginv1.Identifier{Kind: id.Kind, Value: id.Value})
	}
	pbPath := make([]*pluginv1.TopologySegment, 0, len(req.ExistingTopologyPath))
	for _, seg := range req.ExistingTopologyPath {
		metaBytes, _ := json.Marshal(seg.Metadata)
		pbPath = append(pbPath, &pluginv1.TopologySegment{
			Kind:         seg.Kind,
			Name:         seg.Name,
			ExternalId:   seg.ExternalID,
			Labels:       seg.Labels,
			MetadataJson: string(metaBytes),
		})
	}

	cReq := connect.NewRequest(&pluginv1.EnrichRequest{
		MachineId:            req.MachineID,
		Name:                 req.Name,
		Fqdn:                 req.FQDN,
		ProviderType:         req.ProviderType,
		Identifiers:          pbIDs,
		ExistingFactsJson:    string(factsBytes),
		ExistingTopologyPath: pbPath,
	})
	if r.token != "" {
		cReq.Header().Set("Authorization", "Bearer "+r.token)
	}

	resp, err := r.client.Enrich(ctx, cReq)
	if err != nil {
		return nil, err
	}
	msg := resp.Msg
	out := &inventory.EnrichResponse{
		SuggestedAutoLabels:  msg.GetSuggestedAutoLabels(),
		SecondaryTopologyIDs: msg.GetSecondaryTopologyRefs(),
		ManagementAddress:    msg.GetManagementAddress(),
		AsyncOperationID:     msg.GetAsyncOperationId(),
		FactsPatch:           map[string]any{},
	}
	if msg.GetFactsPatchJson() != "" {
		if err := json.Unmarshal([]byte(msg.GetFactsPatchJson()), &out.FactsPatch); err != nil {
			return nil, fmt.Errorf("parse enricher facts_patch_json: %w", err)
		}
	}
	for _, id := range msg.GetDiscoveredIdentifiers() {
		out.DiscoveredIdentifiers = append(out.DiscoveredIdentifiers, store.MachineIdentifier{
			Kind:  id.GetKind(),
			Value: id.GetValue(),
		})
	}
	for _, seg := range msg.GetTopologyPath() {
		meta := map[string]any{}
		if seg.GetMetadataJson() != "" {
			_ = json.Unmarshal([]byte(seg.GetMetadataJson()), &meta)
		}
		out.TopologyPath = append(out.TopologyPath, store.TopologySegment{
			Kind:       seg.GetKind(),
			Name:       seg.GetName(),
			ExternalID: seg.GetExternalId(),
			Labels:     seg.GetLabels(),
			Metadata:   meta,
		})
	}
	return out, nil
}

// Executor defines the internal interface backed by both in-process local executor and external gRPC/subprocess executors (S-0008 R1..R3).
type Executor interface {
	StartOperation(ctx context.Context, req *pluginv1.StartOperationRequest) (*pluginv1.StartOperationResponse, error)
	GetOperationStatus(ctx context.Context, req *pluginv1.GetOperationStatusRequest) (*pluginv1.OperationStatus, error)
	CancelOperation(ctx context.Context, req *pluginv1.CancelOperationRequest) (*pluginv1.OperationStatus, error)
}

// RemoteExecutor invokes an external ExecutorPluginService over ConnectRPC/gRPC or Unix socket.
type RemoteExecutor struct {
	token  string
	client pluginv1connect.ExecutorPluginServiceClient
}

// NewRemoteExecutor constructs or executes NewRemoteExecutor.
func NewRemoteExecutor(cfg ClientConfig, customHTTP *http.Client) (*RemoteExecutor, error) {
	var httpClient *http.Client
	baseURL := cfg.Endpoint
	if customHTTP != nil {
		httpClient = customHTTP
	} else {
		var err error
		httpClient, baseURL, err = NewPluginHTTPClient(cfg)
		if err != nil {
			return nil, err
		}
	}
	return &RemoteExecutor{
		token:  cfg.BearerToken,
		client: pluginv1connect.NewExecutorPluginServiceClient(httpClient, baseURL),
	}, nil
}

// StartOperation implements RemoteExecutor.StartOperation.
func (e *RemoteExecutor) StartOperation(ctx context.Context, req *pluginv1.StartOperationRequest) (*pluginv1.StartOperationResponse, error) {
	cReq := connect.NewRequest(req)
	if e.token != "" {
		cReq.Header().Set("Authorization", "Bearer "+e.token)
	}
	resp, err := e.client.StartOperation(ctx, cReq)
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// GetOperationStatus implements RemoteExecutor.GetOperationStatus.
func (e *RemoteExecutor) GetOperationStatus(ctx context.Context, req *pluginv1.GetOperationStatusRequest) (*pluginv1.OperationStatus, error) {
	cReq := connect.NewRequest(req)
	if e.token != "" {
		cReq.Header().Set("Authorization", "Bearer "+e.token)
	}
	resp, err := e.client.GetOperationStatus(ctx, cReq)
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetStatus(), nil
}

// CancelOperation implements RemoteExecutor.CancelOperation.
func (e *RemoteExecutor) CancelOperation(ctx context.Context, req *pluginv1.CancelOperationRequest) (*pluginv1.OperationStatus, error) {
	cReq := connect.NewRequest(req)
	if e.token != "" {
		cReq.Header().Set("Authorization", "Bearer "+e.token)
	}
	resp, err := e.client.CancelOperation(ctx, cReq)
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetStatus(), nil
}
