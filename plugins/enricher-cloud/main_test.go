package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect"

	pluginv1 "github.com/dusto/sigils/gen/proto/sigils/plugin/v1"
)

func TestCloudEnricherMockAPI(t *testing.T) {
	mockCloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/instances/inst-42" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(CloudInstancePayload{
			InstanceID:        "inst-42",
			ProviderID:        "bm-node-99",
			Serial:            "SN-42",
			Flavor:            "bm.gpu.a100",
			Region:            "us-east-1",
			AvailabilityZone:  "us-east-1a",
			ManagementAddress: "10.99.0.42",
			MACs:              []string{"AA:BB:CC:DD:EE:01", "AA:BB:CC:DD:EE:02"},
			HardwareFacts:     map[string]any{"gpu_vendor": "nvidia"},
		})
	}))
	defer mockCloud.Close()

	h := NewCloudEnricherHandler(mockCloud.URL, "", mockCloud.Client())
	resp, err := h.Enrich(context.Background(), connect.NewRequest(&pluginv1.EnrichRequest{
		MachineId:   "m1",
		Identifiers: []*pluginv1.Identifier{{Kind: "instance_id", Value: "inst-42"}},
	}))
	if err != nil {
		t.Fatalf("Enrich: %v", err)
	}
	if resp.Msg.GetManagementAddress() != "10.99.0.42" {
		t.Fatalf("unexpected management_address: %q", resp.Msg.GetManagementAddress())
	}
	if len(resp.Msg.GetTopologyPath()) != 2 || resp.Msg.GetTopologyPath()[1].GetKind() != "availability-zone" {
		t.Fatalf("unexpected topology path: %+v", resp.Msg.GetTopologyPath())
	}
	if !strings.Contains(resp.Msg.GetFactsPatchJson(), `"gpu_vendor":"nvidia"`) {
		t.Fatalf("missing hardware facts: %s", resp.Msg.GetFactsPatchJson())
	}
}
