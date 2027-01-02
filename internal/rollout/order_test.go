package rollout

import (
	"errors"
	"testing"

	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/versions"
)

func TestChooseOrder(t *testing.T) {
	tests := []struct {
		name      string
		cur, next Pair
		want      string
		wantOK    bool
	}{
		{name: "nothing changes", cur: Pair{"v1.14.9", "v1.36.2"}, next: Pair{"v1.14.9", "v1.36.2"}, want: OrderNone, wantOK: true},
		{name: "talos only", cur: Pair{"v1.13.5", "v1.34.1"}, next: Pair{"v1.14.9", "v1.34.1"}, want: OrderTalos, wantOK: true},
		{name: "kubernetes only", cur: Pair{"v1.14.9", "v1.34.1"}, next: Pair{"v1.14.9", "v1.35.0"}, want: OrderKubernetes, wantOK: true},
		{name: "talos first when the new talos runs the old kubernetes", cur: Pair{"v1.13.5", "v1.36.2"}, next: Pair{"v1.14.9", "v1.37.1"}, want: OrderTalosFirst, wantOK: true},
		{name: "kubernetes first when the new talos drops the old kubernetes", cur: Pair{"v1.13.5", "v1.31.4"}, next: Pair{"v1.14.9", "v1.32.3"}, want: OrderKubernetesFirst, wantOK: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := ChooseOrder(tt.cur, tt.next)
			if got != tt.want || ok != tt.wantOK {
				t.Fatalf("ChooseOrder = %q, %v; want %q, %v", got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestObservedBaseline(t *testing.T) {
	tests := []struct {
		name      string
		desired   Pair
		talos     []string
		cpK8s     []string
		wantTalos string
		wantK8s   string
	}{
		{name: "no observations fall back to desired", desired: Pair{"v1.14.9", "v1.36.2"}, wantTalos: "v1.14.9", wantK8s: "v1.36.2"},
		{name: "lowest observed wins", desired: Pair{"v1.14.9", "v1.36.2"}, talos: []string{"v1.14.9", "1.13.5", ""}, cpK8s: []string{"v1.36.2", "v1.35.0"}, wantTalos: "v1.13.5", wantK8s: "v1.35.0"},
		{name: "lagging machines are excluded", desired: Pair{"v1.14.9", "v1.36.2"}, talos: []string{"v1.12.4", "v1.14.2"}, wantTalos: "v1.14.2", wantK8s: "v1.36.2"},
		{name: "only lagging machines fall back to desired", desired: Pair{"v1.14.9", "v1.36.2"}, talos: []string{"v1.12.4"}, wantTalos: "v1.14.9", wantK8s: "v1.36.2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := ObservedBaseline(tt.desired, tt.talos, tt.cpK8s)
			if b.Talos != tt.wantTalos || b.Kubernetes != tt.wantK8s {
				t.Fatalf("baseline = %+v, want %s/%s", b, tt.wantTalos, tt.wantK8s)
			}
		})
	}
}

func TestCheckDesiredEdit(t *testing.T) {
	tests := []struct {
		name       string
		base       Baseline
		next       Pair
		wantReason versions.Reason
	}{
		{name: "one minor from the lowest observed", base: Baseline{Talos: "v1.13.5", Kubernetes: "v1.34.1"}, next: Pair{"v1.14.9", "v1.34.1"}},
		{name: "minor skip from the lowest observed", base: Baseline{Talos: "v1.12.4", Kubernetes: "v1.34.1"}, next: Pair{"v1.14.9", "v1.34.1"}, wantReason: versions.ReasonMinorSkip},
		{name: "kubernetes checked against every observed talos", base: Baseline{Talos: "v1.13.5", TalosVersions: []string{"v1.13.5", "v1.14.9"}, Kubernetes: "v1.36.2"}, next: Pair{"v1.14.9", "v1.37.1"}},
		{name: "kubernetes too new for an observed talos", base: Baseline{Talos: "v1.13.5", TalosVersions: []string{"v1.13.5"}, Kubernetes: "v1.36.2"}, next: Pair{"v1.13.5", "v1.37.1"}, wantReason: versions.ReasonUpgradeOtherFirst},
		{name: "kubernetes first when required", base: Baseline{Talos: "v1.13.5", Kubernetes: "v1.31.4"}, next: Pair{"v1.14.9", "v1.32.3"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckDesiredEdit(versions.NewChecker(nil), tt.base, tt.next)
			if tt.wantReason == "" {
				if err != nil {
					t.Fatalf("CheckDesiredEdit: %v", err)
				}
				return
			}
			var ce *versions.CheckError
			if !errors.As(err, &ce) || ce.Reason != tt.wantReason {
				t.Fatalf("CheckDesiredEdit = %v, want %s", err, tt.wantReason)
			}
		})
	}
}

func TestCheckArtifacts(t *testing.T) {
	synced := ArtifactData{Synced: true, Extensions: map[string]bool{"siderolabs/iscsi-tools": true}, Overlays: map[string]bool{"rpi_generic": true}}
	tests := []struct {
		name         string
		req          Requirement
		data         ArtifactData
		wantMissing  []MissingArtifact
		wantDataMiss bool
	}{
		{name: "nothing required skips the gate", data: ArtifactData{}},
		{name: "all present", req: Requirement{Extensions: []string{"siderolabs/iscsi-tools"}, Overlay: "rpi_generic"}, data: synced},
		{name: "no data blocks", req: Requirement{Extensions: []string{"siderolabs/iscsi-tools"}}, data: ArtifactData{}, wantDataMiss: true},
		{
			name: "missing extension and overlay", req: Requirement{Extensions: []string{"siderolabs/nvidia", "siderolabs/nvidia"}, Overlay: "rock5b"}, data: synced,
			wantMissing: []MissingArtifact{{Kind: store.ArtifactKindExtension, Name: "siderolabs/nvidia", Version: "v1.14.9"}, {Kind: store.ArtifactKindOverlay, Name: "rock5b", Version: "v1.14.9"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			missing, dataMiss := CheckArtifacts(tt.req, "v1.14.9", tt.data)
			if dataMiss != tt.wantDataMiss || len(missing) != len(tt.wantMissing) {
				t.Fatalf("CheckArtifacts = %v, %v; want %v, %v", missing, dataMiss, tt.wantMissing, tt.wantDataMiss)
			}
			for i := range missing {
				if missing[i] != tt.wantMissing[i] {
					t.Fatalf("missing[%d] = %+v, want %+v", i, missing[i], tt.wantMissing[i])
				}
			}
		})
	}
}
