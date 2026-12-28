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

func TestCMDBEnricherMockAPI(t *testing.T) {
	mockCMDB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/devices/bm-node-99" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(CMDBDevicePayload{
			DeviceID:  "cmdb-dev-100",
			Site:      "dc1",
			CabPair:   "pair-01",
			Cabinet:   "cab-01a",
			ToRBGPASN: 65100,
			RackVLAN:  100,
			BondMode:  "802.3ad",
			CIDR:      "10.20.0.0/24",
			Gateway:   "10.20.0.1",
		})
	}))
	defer mockCMDB.Close()

	h := NewCMDBEnricherHandler(mockCMDB.URL, "", mockCMDB.Client())
	resp, err := h.Enrich(context.Background(), connect.NewRequest(&pluginv1.EnrichRequest{
		MachineId:   "m1",
		Identifiers: []*pluginv1.Identifier{{Kind: "provider_id", Value: "bm-node-99"}},
	}))
	if err != nil {
		t.Fatalf("Enrich: %v", err)
	}
	if len(resp.Msg.GetTopologyPath()) != 3 || resp.Msg.GetTopologyPath()[2].GetName() != "cab-01a" {
		t.Fatalf("expected site -> cab-pair -> cabinet topology path, got %+v", resp.Msg.GetTopologyPath())
	}
	if !strings.Contains(resp.Msg.GetFactsPatchJson(), `"bond_mode":"802.3ad"`) {
		t.Fatalf("missing bond/network facts: %s", resp.Msg.GetFactsPatchJson())
	}
}
