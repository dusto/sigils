package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"connectrpc.com/connect"

	pluginv1 "github.com/dusto/sigils/gen/proto/sigils/plugin/v1"
	"github.com/dusto/sigils/gen/proto/sigils/plugin/v1/pluginv1connect"
)

// CloudInstancePayload is the generic JSON schema returned by a cloud provider metadata/compute API.
type CloudInstancePayload struct {
	InstanceID        string            `json:"instance_id"`
	ProviderID        string            `json:"provider_id"`
	Serial            string            `json:"serial"`
	AssetTag          string            `json:"asset_tag"`
	Flavor            string            `json:"flavor"`
	Region            string            `json:"region"`
	AvailabilityZone  string            `json:"availability_zone"`
	HostGroup         string            `json:"host_group"`
	ManagementAddress string            `json:"management_address"`
	MACs              []string          `json:"macs"`
	Labels            map[string]string `json:"labels"`
	HardwareFacts     map[string]any    `json:"hardware_facts"`
}

// CloudEnricherHandler implements sigils.plugin.v1.EnricherPluginService against a cloud compute API (S-0004 R2, S-0008 R1).
type CloudEnricherHandler struct {
	apiURL string
	token  string
	client *http.Client
}

func NewCloudEnricherHandler(apiURL, token string, client *http.Client) *CloudEnricherHandler {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	return &CloudEnricherHandler{
		apiURL: strings.TrimRight(apiURL, "/"),
		token:  token,
		client: client,
	}
}

func (h *CloudEnricherHandler) Enrich(ctx context.Context, req *connect.Request[pluginv1.EnrichRequest]) (*connect.Response[pluginv1.EnrichResponse], error) {
	lookupID := ""
	for _, id := range req.Msg.GetIdentifiers() {
		if id.GetKind() == "instance_id" || id.GetKind() == "provider_id" {
			lookupID = id.GetValue()
			break
		}
	}
	if lookupID == "" {
		lookupID = req.Msg.GetName()
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/v1/instances/%s", h.apiURL, lookupID), nil)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if h.token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+h.token)
	}
	resp, err := h.client.Do(httpReq)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("cloud API lookup: %w", err))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return connect.NewResponse(&pluginv1.EnrichResponse{}), nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("cloud API returned HTTP %d", resp.StatusCode))
	}

	var inst CloudInstancePayload
	if err := json.NewDecoder(resp.Body).Decode(&inst); err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("decode cloud instance: %w", err))
	}

	var ids []*pluginv1.Identifier
	if inst.InstanceID != "" {
		ids = append(ids, &pluginv1.Identifier{Kind: "instance_id", Value: inst.InstanceID})
	}
	if inst.ProviderID != "" {
		ids = append(ids, &pluginv1.Identifier{Kind: "provider_id", Value: inst.ProviderID})
	}
	if inst.Serial != "" {
		ids = append(ids, &pluginv1.Identifier{Kind: "serial", Value: inst.Serial})
	}
	if inst.AssetTag != "" {
		ids = append(ids, &pluginv1.Identifier{Kind: "asset_tag", Value: inst.AssetTag})
	}
	for _, mac := range inst.MACs {
		ids = append(ids, &pluginv1.Identifier{Kind: "mac", Value: strings.ToLower(mac)})
	}

	facts := map[string]any{
		"cloud_flavor": inst.Flavor,
		"cloud_region": inst.Region,
		"cloud_az":     inst.AvailabilityZone,
	}
	if inst.HostGroup != "" {
		facts["cloud_host_group"] = inst.HostGroup
	}
	maps.Copy(facts, inst.HardwareFacts)
	factsJSON, _ := json.Marshal(facts)

	var topo []*pluginv1.TopologySegment
	if inst.Region != "" {
		topo = append(topo, &pluginv1.TopologySegment{Kind: "region", Name: inst.Region})
	}
	if inst.AvailabilityZone != "" {
		topo = append(topo, &pluginv1.TopologySegment{Kind: "availability-zone", Name: inst.AvailabilityZone})
	}
	if inst.HostGroup != "" {
		topo = append(topo, &pluginv1.TopologySegment{Kind: "host-group", Name: inst.HostGroup})
	}

	return connect.NewResponse(&pluginv1.EnrichResponse{
		DiscoveredIdentifiers: ids,
		FactsPatchJson:        string(factsJSON),
		TopologyPath:          topo,
		SuggestedAutoLabels:   inst.Labels,
		ManagementAddress:     inst.ManagementAddress,
	}), nil
}

func main() {
	if err := run(); err != nil {
		slog.Error("cloud enricher exited with error", "error", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		socketPath = flag.String("socket", os.Getenv("SIGILS_PLUGIN_SOCKET"), "Unix domain socket path for local subprocess mode")
		listenAddr = flag.String("listen", ":9451", "TCP listen address for remote gRPC/Connect mode")
		apiURL     = flag.String("api-url", os.Getenv("CLOUD_API_URL"), "Cloud compute API base URL")
		apiToken   = flag.String("api-token", os.Getenv("CLOUD_API_TOKEN"), "Cloud compute API bearer token")
	)
	flag.Parse()

	mux := http.NewServeMux()
	mux.Handle(pluginv1connect.NewEnricherPluginServiceHandler(NewCloudEnricherHandler(*apiURL, *apiToken, nil)))

	var ln net.Listener
	var err error
	if *socketPath != "" {
		_ = os.Remove(*socketPath)
		ln, err = net.Listen("unix", *socketPath)
	} else {
		ln, err = net.Listen("tcp", *listenAddr)
	}
	if err != nil {
		return fmt.Errorf("listen failed: %w", err)
	}

	p := new(http.Protocols)
	p.SetHTTP1(true)
	p.SetUnencryptedHTTP2(true)
	srv := &http.Server{
		Handler:           mux,
		Protocols:         p,
		ReadHeaderTimeout: 10 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	slog.Info("sigils cloud enricher plugin listening", "addr", ln.Addr().String())
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		return fmt.Errorf("serve failed: %w", err)
	}
	return nil
}
