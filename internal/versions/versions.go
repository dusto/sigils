// Package versions decides Talos/Kubernetes compatibility and upgrade paths using only the
// compiled Talos machinery SDK plus the no-minor-skip rule (S-0014 R1, R2, R3).
//
// The package never reads persisted data: release inventory and defaults live in
// internal/versions/catalog and can never widen or narrow what this package accepts.
package versions

import (
	"fmt"
	"slices"
	"strings"
	"sync"

	"connectrpc.com/connect"
	"github.com/blang/semver/v4"
	"github.com/siderolabs/talos/pkg/machinery/api/machine"
	"github.com/siderolabs/talos/pkg/machinery/compatibility"
	"github.com/siderolabs/talos/pkg/machinery/gendata"
)

// Minor is a MAJOR.MINOR version line (e.g. Talos 1.14 or Kubernetes 1.37).
type Minor struct {
	Major uint64
	Minor uint64
}

// String renders the minor as "v1.14".
func (m Minor) String() string { return fmt.Sprintf("v%d.%d", m.Major, m.Minor) }

// Label renders the minor without a "v" prefix ("1.14"), as used in metric labels and storage.
func (m Minor) Label() string { return fmt.Sprintf("%d.%d", m.Major, m.Minor) }

// Less reports whether m sorts before o.
func (m Minor) Less(o Minor) bool {
	if m.Major != o.Major {
		return m.Major < o.Major
	}
	return m.Minor < o.Minor
}

// MinorOf returns the minor line of a parsed version.
func MinorOf(v semver.Version) Minor { return Minor{Major: v.Major, Minor: v.Minor} }

// KubeRange is the inclusive range of Kubernetes minors the SDK supports with one Talos minor.
type KubeRange struct {
	Min Minor
	Max Minor
}

// String renders the range as "v1.32–v1.37".
func (r KubeRange) String() string { return r.Min.String() + "–" + r.Max.String() }

// Contains reports whether the Kubernetes minor lies in the range.
func (r KubeRange) Contains(m Minor) bool { return !m.Less(r.Min) && !r.Max.Less(m) }

// Parse parses a full MAJOR.MINOR.PATCH version with an optional "v" prefix and pre-release suffix.
// Partial versions such as "1.14" are rejected so stored versions always name a concrete release.
func Parse(s string) (semver.Version, error) {
	trimmed := strings.TrimPrefix(strings.TrimSpace(s), "v")
	if trimmed == "" {
		return semver.Version{}, fmt.Errorf("empty version")
	}
	core, _, _ := strings.Cut(trimmed, "-")
	core, _, _ = strings.Cut(core, "+")
	if strings.Count(core, ".") != 2 {
		return semver.Version{}, fmt.Errorf("version %q must be MAJOR.MINOR.PATCH", s)
	}
	v, err := semver.Parse(trimmed)
	if err != nil {
		return semver.Version{}, fmt.Errorf("invalid version %q: %w", s, err)
	}
	return v, nil
}

// Canonical returns the canonical stored form of a version ("v1.14.9").
func Canonical(s string) (string, error) {
	v, err := Parse(s)
	if err != nil {
		return "", err
	}
	return "v" + v.String(), nil
}

// SDKVersion returns the Talos machinery SDK version Sigils was built with.
func SDKVersion() string { return gendata.VersionTag }

// sdkProbeMaxMinor bounds how far SDK probing searches for Talos and Kubernetes minors.
const sdkProbeMaxMinor = 99

type sdkTable struct {
	talosMinors []Minor
	ranges      map[Minor]KubeRange
}

// loadSDKTable probes compatibility.KubernetesVersion.SupportedWith for every Talos and Kubernetes
// 1.x minor so no hand-maintained copy of the SDK matrix exists (S-0014 R1).
var loadSDKTable = sync.OnceValue(func() sdkTable {
	t := sdkTable{ranges: make(map[Minor]KubeRange)}
	for tm := uint64(0); tm <= sdkProbeMaxMinor; tm++ {
		talos := Minor{Major: 1, Minor: tm}
		tv, err := sdkTalos(semver.Version{Major: 1, Minor: tm})
		if err != nil {
			continue
		}
		var rng KubeRange
		found := false
		for km := uint64(0); km <= sdkProbeMaxMinor; km++ {
			kv, err := compatibility.ParseKubernetesVersion(fmt.Sprintf("1.%d.0", km))
			if err != nil || kv.SupportedWith(tv) != nil {
				continue
			}
			m := Minor{Major: 1, Minor: km}
			if !found {
				rng.Min = m
				found = true
			}
			rng.Max = m
		}
		if found {
			t.talosMinors = append(t.talosMinors, talos)
			t.ranges[talos] = rng
		}
	}
	return t
})

// Ceiling returns the newest Talos minor the compiled SDK supports (S-0014 R3).
func Ceiling() Minor {
	ms := loadSDKTable().talosMinors
	if len(ms) == 0 {
		return Minor{}
	}
	return ms[len(ms)-1]
}

// SupportedTalosMinors lists every Talos minor the compiled SDK supports, oldest first.
func SupportedTalosMinors() []Minor { return slices.Clone(loadSDKTable().talosMinors) }

// SupportedRange returns the Kubernetes minors the SDK supports with a Talos minor.
func SupportedRange(talos Minor) (KubeRange, bool) {
	r, ok := loadSDKTable().ranges[talos]
	return r, ok
}

// AboveCeiling reports whether a Talos version is newer than the SDK ceiling.
func AboveCeiling(talos semver.Version) bool { return Ceiling().Less(MinorOf(talos)) }

func sdkTalos(v semver.Version) (*compatibility.TalosVersion, error) {
	return compatibility.ParseTalosVersion(&machine.VersionInfo{Tag: "v" + v.String()})
}

// Check names which check produced a result or rejection.
type Check string

// Checks reported in CheckError.Check and the sigils_version_check_rejections_total "check" label.
const (
	CheckNamePair         Check = "pair"
	CheckNameTalosUpgrade Check = "talos_upgrade"
	CheckNameK8sUpgrade   Check = "k8s_upgrade"
)

// Reason is a low-cardinality rejection reason.
type Reason string

// Rejection reasons reported in CheckError.Reason and the metrics "reason" label.
const (
	ReasonInvalidVersion    Reason = "invalid_version"
	ReasonAboveCeiling      Reason = "above_ceiling"
	ReasonK8sOutOfRange     Reason = "k8s_out_of_range"
	ReasonMinorSkip         Reason = "minor_skip"
	ReasonDowngrade         Reason = "downgrade"
	ReasonSDKUpgradePath    Reason = "sdk_upgrade_path"
	ReasonUpgradeOtherFirst Reason = "upgrade_other_first"
	ReasonUnknownRelease    Reason = "unknown_release"
)

// CheckError is a version compatibility or upgrade-path rejection.
type CheckError struct {
	Check   Check
	Reason  Reason
	Message string
}

func (e *CheckError) Error() string { return e.Message }

// Code returns the ConnectRPC code callers should see for this rejection.
func (e *CheckError) Code() connect.Code {
	switch e.Reason {
	case ReasonAboveCeiling, ReasonUpgradeOtherFirst, ReasonUnknownRelease:
		return connect.CodeFailedPrecondition
	default:
		return connect.CodeInvalidArgument
	}
}

func reject(check Check, reason Reason, format string, args ...any) *CheckError {
	return &CheckError{Check: check, Reason: reason, Message: fmt.Sprintf(format, args...)}
}

func parseFor(check Check, kind, s string) (semver.Version, *CheckError) {
	v, err := Parse(s)
	if err != nil {
		return semver.Version{}, reject(check, ReasonInvalidVersion, "invalid %s version: %v", kind, err)
	}
	return v, nil
}

// CheckPair reports whether Kubernetes k8s is supported with Talos talos according to the SDK.
func CheckPair(talos, k8s string) error {
	if err := checkPair(CheckNamePair, talos, k8s); err != nil {
		return err
	}
	return nil
}

// pairFailure classifies an SDK pair rejection so upgrade checks can suggest which side to move.
type pairFailure int

const (
	pairOK pairFailure = iota
	pairK8sTooOld
	pairK8sTooNew
	pairOther
)

func checkPair(check Check, talos, k8s string) *CheckError {
	_, err := checkPairDetailed(check, talos, k8s)
	return err
}

func checkPairDetailed(check Check, talos, k8s string) (pairFailure, *CheckError) {
	tv, cerr := parseFor(check, "Talos", talos)
	if cerr != nil {
		return pairOther, cerr
	}
	kv, cerr := parseFor(check, "Kubernetes", k8s)
	if cerr != nil {
		return pairOther, cerr
	}
	tm := MinorOf(tv)
	if AboveCeiling(tv) {
		return pairOther, reject(check, ReasonAboveCeiling,
			"Talos %s requires a Sigils release built with Talos SDK ≥ %s (this build uses %s)", tm, tm, SDKVersion())
	}
	rng, ok := SupportedRange(tm)
	if !ok {
		minors := SupportedTalosMinors()
		return pairOther, reject(check, ReasonInvalidVersion,
			"Talos %s is not supported by Talos SDK %s (supported Talos minors: %s–%s)",
			tm, SDKVersion(), minors[0], minors[len(minors)-1])
	}
	sdkT, err := sdkTalos(tv)
	if err != nil {
		return pairOther, reject(check, ReasonInvalidVersion, "invalid Talos version %q: %v", talos, err)
	}
	sdkK, err := compatibility.ParseKubernetesVersion(kv.String())
	if err != nil {
		return pairOther, reject(check, ReasonInvalidVersion, "invalid Kubernetes version %q: %v", k8s, err)
	}
	if err := sdkK.SupportedWith(sdkT); err != nil {
		failure := pairK8sTooNew
		if MinorOf(kv).Less(rng.Min) {
			failure = pairK8sTooOld
		}
		return failure, reject(check, ReasonK8sOutOfRange,
			"Kubernetes v%s is not supported with Talos v%s: Talos %s supports Kubernetes %s",
			kv, tv, tm, rng)
	}
	return pairOK, nil
}

// CheckTalosUpgrade reports whether a cluster on Talos current (running Kubernetes clusterK8s)
// may upgrade or downgrade to Talos target: one minor at a time, any patch within it (S-0014 R2).
func CheckTalosUpgrade(current, target, clusterK8s string) error {
	if err := checkTalosUpgrade(current, target, clusterK8s); err != nil {
		return err
	}
	return nil
}

func checkTalosUpgrade(current, target, clusterK8s string) *CheckError {
	const check = CheckNameTalosUpgrade
	cur, cerr := parseFor(check, "current Talos", current)
	if cerr != nil {
		return cerr
	}
	tgt, cerr := parseFor(check, "target Talos", target)
	if cerr != nil {
		return cerr
	}
	if AboveCeiling(tgt) {
		tm := MinorOf(tgt)
		return reject(check, ReasonAboveCeiling,
			"Talos %s requires a Sigils release built with Talos SDK ≥ %s (this build uses %s)", tm, tm, SDKVersion())
	}
	curM, tgtM := MinorOf(cur), MinorOf(tgt)
	if cur.Major != tgt.Major {
		return reject(check, ReasonMinorSkip, "Talos upgrades must stay within one major version: v%s → v%s", cur, tgt)
	}
	switch diff := int64(tgt.Minor) - int64(cur.Minor); {
	case diff > 1:
		return reject(check, ReasonMinorSkip,
			"Talos upgrades must not skip minor versions: %s → %s; upgrade to the newest v%d.%d patch first",
			curM, tgtM, cur.Major, cur.Minor+1)
	case diff < -1:
		return reject(check, ReasonDowngrade,
			"Talos downgrades are limited to one minor version: %s → %s", curM, tgtM)
	}
	sdkTgt, err := sdkTalos(tgt)
	if err != nil {
		return reject(check, ReasonInvalidVersion, "invalid target Talos version %q: %v", target, err)
	}
	sdkCur, err := sdkTalos(cur)
	if err != nil {
		return reject(check, ReasonInvalidVersion, "invalid current Talos version %q: %v", current, err)
	}
	// The one-minor rule above is the upgrade path; any patch of the target minor is allowed, so
	// v1.13.0 → v1.14.9 is one step. UpgradeableFrom is only an extra guard (denied host versions,
	// downgrade bounds): its MinimumHostUpgradeVersion (e.g. 1.12 for Talos 1.14) describes which
	// older nodes still work alongside the target during a rolling upgrade, not a path that may
	// skip a minor (S-0014 R2).
	if err := sdkTgt.UpgradeableFrom(sdkCur); err != nil {
		return reject(check, ReasonSDKUpgradePath, "Talos SDK rejects v%s → v%s: %v", cur, tgt, err)
	}
	if strings.TrimSpace(clusterK8s) == "" {
		return nil
	}
	failure, perr := checkPairDetailed(check, target, clusterK8s)
	if perr == nil {
		return nil
	}
	if failure == pairK8sTooOld {
		rng, _ := SupportedRange(tgtM)
		return reject(check, ReasonUpgradeOtherFirst,
			"cluster Kubernetes %s is too old for Talos v%s (supports Kubernetes %s); upgrade Kubernetes to %s or newer first",
			clusterK8s, tgt, rng, rng.Min)
	}
	return perr
}

// CheckKubernetesUpgrade reports whether a cluster on Talos clusterTalos may move Kubernetes
// from current to target (S-0014 R2).
func CheckKubernetesUpgrade(clusterTalos, current, target string) error {
	if err := checkKubernetesUpgrade(clusterTalos, current, target); err != nil {
		return err
	}
	return nil
}

func checkKubernetesUpgrade(clusterTalos, current, target string) *CheckError {
	const check = CheckNameK8sUpgrade
	cur, cerr := parseFor(check, "current Kubernetes", current)
	if cerr != nil {
		return cerr
	}
	tgt, cerr := parseFor(check, "target Kubernetes", target)
	if cerr != nil {
		return cerr
	}
	curM, tgtM := MinorOf(cur), MinorOf(tgt)
	if cur.Major != tgt.Major {
		return reject(check, ReasonMinorSkip, "Kubernetes upgrades must stay within one major version: v%s → v%s", cur, tgt)
	}
	switch diff := int64(tgt.Minor) - int64(cur.Minor); {
	case diff < 0:
		return reject(check, ReasonDowngrade,
			"Kubernetes cannot be downgraded across minor versions: %s → %s", curM, tgtM)
	case diff > 1:
		return reject(check, ReasonMinorSkip,
			"Kubernetes upgrades must not skip minor versions: %s → %s; upgrade to the newest v%d.%d patch first",
			curM, tgtM, cur.Major, cur.Minor+1)
	}
	failure, perr := checkPairDetailed(check, clusterTalos, target)
	if perr == nil {
		return nil
	}
	if failure == pairK8sTooNew {
		tv, _ := Parse(clusterTalos)
		rng, _ := SupportedRange(MinorOf(tv))
		return reject(check, ReasonUpgradeOtherFirst,
			"Kubernetes v%s is too new for cluster Talos %s (supports Kubernetes %s); upgrade Talos first",
			tgt, clusterTalos, rng)
	}
	return perr
}
