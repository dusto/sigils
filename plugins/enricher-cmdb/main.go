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

// CMDBDevicePayload is the generic JSON schema returned by a datacenter CMDB API.
type CMDBDevicePayload struct {
	DeviceID     string         `json:"device_id"`
	Site         string         `json:"site"`
	CabPair      string         `json:"cab_pair"`
	Cabinet      string         `json:"cabinet"`
	ToRBGPASN    int            `json:"tor_bgp_asn"`
	RackVLAN     int            `json:"rack_vlan"`
	BondMode     string         `json:"bond_mode"`
	CIDR         string         `json:"cidr"`
	Gateway      string         `json:"gateway"`
	NetworkFacts map[string]any `json:"network_facts"`
}

// CMDBEnricherHandler implements sigils.plugin.v1.EnricherPluginService against a CMDB REST API (S-0004 R1, R3; S-0008 R1).
type CMDBEnricherHandler struct {
	apiURL string
	token  string
	client *http.Client
}

func NewCMDBEnricherHandler(apiURL, token string, client *http.Client) *CMDBEnricherHandler {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	return &CMDBEnricherHandler{
		apiURL: strings.TrimRight(apiURL, "/"),
		token:  token,
		client: client,
	}
}

func (h *CMDBEnricherHandler) Enrich(ctx context.Context, req *connect.Request[pluginv1.EnrichRequest]) (*connect.Response[pluginv1.EnrichResponse], error) {
	lookup := ""
	for _, pref := range []string{"provider_id", "serial", "mac", "fqdn"} {
		for _, id := range req.Msg.GetIdentifiers() {
			if id.GetKind() == pref && id.GetValue() != "" {
				lookup = id.GetValue()
				break
			}
		}
		if lookup != "" {
			break
		}
	}
	if lookup == "" {
		lookup = req.Msg.GetFqdn()
	}
	if lookup == "" {
		lookup = req.Msg.GetName()
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/v1/devices/%s", h.apiURL, lookup), nil)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if h.token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+h.token)
	}
	resp, err := h.client.Do(httpReq)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("CMDB lookup: %w", err))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return connect.NewResponse(&pluginv1.EnrichResponse{}), nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("CMDB API returned HTTP %d", resp.StatusCode))
	}

	var dev CMDBDevicePayload
	if err := json.NewDecoder(resp.Body).Decode(&dev); err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("decode CMDB device: %w", err))
	}

	var ids []*pluginv1.Identifier
	if dev.DeviceID != "" {
		ids = append(ids, &pluginv1.Identifier{Kind: "cmdb_device_id", Value: dev.DeviceID})
	}

	var topo []*pluginv1.TopologySegment
	if dev.Site != "" {
		topo = append(topo, &pluginv1.TopologySegment{Kind: "site", Name: dev.Site})
	}
	if dev.CabPair != "" {
		metaJSON, _ := json.Marshal(map[string]any{"bgp_asn": dev.ToRBGPASN})
		topo = append(topo, &pluginv1.TopologySegment{Kind: "cab-pair", Name: dev.CabPair, MetadataJson: string(metaJSON)})
	}
	if dev.Cabinet != "" {
		metaJSON, _ := json.Marshal(map[string]any{"rack_vlan": dev.RackVLAN})
		topo = append(topo, &pluginv1.TopologySegment{Kind: "cabinet", Name: dev.Cabinet, MetadataJson: string(metaJSON)})
	}

	facts := map[string]any{
		"tor_bgp_asn": dev.ToRBGPASN,
		"rack_vlan":   dev.RackVLAN,
		"bond_mode":   dev.BondMode,
		"rack_cidr":   dev.CIDR,
		"gateway":     dev.Gateway,
	}
	maps.Copy(facts, dev.NetworkFacts)
	factsJSON, _ := json.Marshal(facts)

	return connect.NewResponse(&pluginv1.EnrichResponse{
		DiscoveredIdentifiers: ids,
		FactsPatchJson:        string(factsJSON),
		TopologyPath:          topo,
	}), nil
}

func main() {
	if err := run(); err != nil {
		slog.Error("cmdb enricher exited with error", "error", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		socketPath = flag.String("socket", os.Getenv("SIGILS_PLUGIN_SOCKET"), "Unix domain socket path for local subprocess mode")
		listenAddr = flag.String("listen", ":9452", "TCP listen address for remote gRPC/Connect mode")
		apiURL     = flag.String("api-url", os.Getenv("CMDB_API_URL"), "CMDB API base URL")
		apiToken   = flag.String("api-token", os.Getenv("CMDB_API_TOKEN"), "CMDB API bearer token")
	)
	flag.Parse()

	mux := http.NewServeMux()
	mux.Handle(pluginv1connect.NewEnricherPluginServiceHandler(NewCMDBEnricherHandler(*apiURL, *apiToken, nil)))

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

	slog.Info("sigils cmdb enricher plugin listening", "addr", ln.Addr().String())
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		return fmt.Errorf("serve failed: %w", err)
	}
	return nil
}
