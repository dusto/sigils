package rollout

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/dusto/sigils/internal/store"
)

// Artifact-gate reasons reported in sigils_extension_check_rejections_total{reason}.
const (
	ReasonMissingExtension = "missing_extension"
	ReasonMissingOverlay   = "missing_overlay"
	ReasonDataMissing      = "data_missing"
)

// Requirement is the set of Image Factory artifacts a machine's resolved schematic requires.
type Requirement struct {
	Extensions []string `json:"extensions,omitempty"`
	Overlay    string   `json:"overlay,omitempty"`
}

// Empty reports whether nothing is required (the gate is skipped).
func (r Requirement) Empty() bool {
	return len(r.Extensions) == 0 && strings.TrimSpace(r.Overlay) == ""
}

// ArtifactData is the recorded Image Factory data of one Talos release.
type ArtifactData struct {
	// Synced is true when the release has artifacts_synced_at: its lists are authoritative.
	Synced     bool
	Extensions map[string]bool
	Overlays   map[string]bool
}

// MissingArtifact is a required artifact not published for a release.
type MissingArtifact struct {
	Kind    string `json:"kind"` // extension | overlay
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Reason returns the metric reason for m.
func (m MissingArtifact) Reason() string {
	if m.Kind == store.ArtifactKindOverlay {
		return ReasonMissingOverlay
	}
	return ReasonMissingExtension
}

// CheckArtifacts checks req against the recorded data of version (S-0015 R7). dataMissing is true
// when the release has no artifact data yet: absence cannot be proven, but the step must still
// block rather than assume the artifacts exist. This is an availability check only and never
// changes version support (S-0014 R1).
func CheckArtifacts(req Requirement, version string, data ArtifactData) (missing []MissingArtifact, dataMissing bool) {
	if req.Empty() {
		return nil, false
	}
	if !data.Synced {
		return nil, true
	}
	exts := slices.Clone(req.Extensions)
	slices.Sort(exts)
	for _, e := range slices.Compact(exts) {
		if e = strings.TrimSpace(e); e != "" && !data.Extensions[e] {
			missing = append(missing, MissingArtifact{Kind: store.ArtifactKindExtension, Name: e, Version: version})
		}
	}
	if o := strings.TrimSpace(req.Overlay); o != "" && !data.Overlays[o] {
		missing = append(missing, MissingArtifact{Kind: store.ArtifactKindOverlay, Name: o, Version: version})
	}
	return missing, false
}

// LoadArtifactData reads the recorded artifact data of a Talos release. An unknown release has
// no data.
func LoadArtifactData(ctx context.Context, s store.Store, version string) (ArtifactData, error) {
	out := ArtifactData{Extensions: map[string]bool{}, Overlays: map[string]bool{}}
	rel, err := s.GetRelease(ctx, store.ReleaseKindTalos, version)
	if errors.Is(err, store.ErrNotFound) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if rel.ArtifactsSyncedAt == nil {
		return out, nil
	}
	arts, err := s.ListTalosReleaseArtifacts(ctx, version)
	if err != nil {
		return out, err
	}
	out.Synced = true
	for _, a := range arts {
		if a.Kind == store.ArtifactKindOverlay {
			out.Overlays[a.Name] = true
		} else {
			out.Extensions[a.Name] = true
		}
	}
	return out, nil
}
