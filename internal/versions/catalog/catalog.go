package catalog

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/blang/semver/v4"
	"github.com/siderolabs/talos/pkg/machinery/constants"

	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/versions"
)

// Causes recorded on sigils_version_default_changes_total.
const (
	CauseSeed = "seed"
	CauseAPI  = "api"
	CauseSync = "sync"
)

// Pair is a Talos/Kubernetes version pair in canonical form.
type Pair struct {
	Talos      string
	Kubernetes string
}

// ResolvedDefaults is the stored default policy plus the pair it resolves to right now.
type ResolvedDefaults struct {
	Stored store.VersionDefaults
	// Pair is the resolved pair (the stored pin in pinned mode, even when invalid).
	Pair Pair
	// Err is non-nil (a *versions.CheckError) when the default cannot be used (S-0014 R4).
	Err error
}

// Valid reports whether new clusters can use the resolved default.
func (r *ResolvedDefaults) Valid() bool { return r != nil && r.Err == nil && r.Pair.Talos != "" }

// Catalog answers inventory questions (which releases exist, what the default is) on top of a
// Store. Every support decision is delegated to the SDK-backed versions.Checker (S-0014 R1).
type Catalog struct {
	store   store.Store
	checker *versions.Checker
	metrics *Metrics
	now     func() time.Time

	mu           sync.Mutex
	lastResolved *Pair
}

// New constructs a Catalog. checker and metrics may be nil.
func New(s store.Store, checker *versions.Checker, metrics *Metrics) *Catalog {
	return &Catalog{store: s, checker: checker, metrics: metrics, now: time.Now}
}

// Checker returns the SDK checker used by the catalog.
func (c *Catalog) Checker() *versions.Checker { return c.checker }

// Store returns the underlying store.
func (c *Catalog) Store() store.Store { return c.store }

type parsedRelease struct {
	rel *store.Release
	v   semver.Version
}

// releases returns the inventory for kind parsed and sorted newest first, skipping rows that
// do not parse (they can only come from a manual insert of a malformed value).
func (c *Catalog) releases(ctx context.Context, s store.Store, kind string) ([]parsedRelease, error) {
	rels, err := s.ListReleases(ctx, kind)
	if err != nil {
		return nil, err
	}
	out := make([]parsedRelease, 0, len(rels))
	for _, r := range rels {
		v, err := versions.Parse(r.Version)
		if err != nil {
			continue
		}
		out = append(out, parsedRelease{rel: r, v: v})
	}
	slices.SortFunc(out, func(a, b parsedRelease) int { return b.v.Compare(a.v) })
	return out, nil
}

func stable(v semver.Version) bool { return len(v.Pre) == 0 }

// sdkSeedVersion returns the release Seed records for kind: the SDK's own Talos tag or its
// default Kubernetes version.
func sdkSeedVersion(kind string) string {
	if kind == store.ReleaseKindTalos {
		return versions.SDKVersion()
	}
	return constants.DefaultKubernetesVersion
}

// candidates returns the inventory for kind plus the SDK seed release, so default resolution
// works even before Seed has run (e.g. embedded or test servers).
func (c *Catalog) candidates(ctx context.Context, s store.Store, kind string) ([]parsedRelease, error) {
	rels, err := c.releases(ctx, s, kind)
	if err != nil {
		return nil, err
	}
	seed, err := NewRelease(kind, sdkSeedVersion(kind), store.ReleaseSourceSeed)
	if err != nil {
		return nil, fmt.Errorf("parse SDK seed %s version: %w", kind, err)
	}
	for _, r := range rels {
		if r.rel.Version == seed.Version {
			return rels, nil
		}
	}
	v, _ := versions.Parse(seed.Version)
	rels = append(rels, parsedRelease{rel: seed, v: v})
	slices.SortFunc(rels, func(a, b parsedRelease) int { return b.v.Compare(a.v) })
	return rels, nil
}

func invalidVersion(check versions.Check, kind, version string, err error) error {
	return &versions.CheckError{Check: check, Reason: versions.ReasonInvalidVersion,
		Message: fmt.Sprintf("invalid %s version %q", kind, version), Err: err}
}

// latestPair picks the newest stable Talos release at or below the SDK ceiling that has a
// supported stable Kubernetes release, and the newest such Kubernetes release.
func latestPair(talos, k8s []parsedRelease) (Pair, bool) {
	for _, t := range talos {
		if !stable(t.v) || versions.AboveCeiling(t.v) {
			continue
		}
		if k, ok := newestK8sFor(t.rel.Version, k8s); ok {
			return Pair{Talos: t.rel.Version, Kubernetes: k}, true
		}
	}
	return Pair{}, false
}

func newestK8sFor(talos string, k8s []parsedRelease) (string, bool) {
	for _, k := range k8s {
		if stable(k.v) && versions.CheckPair(versions.CheckNamePair, talos, k.rel.Version) == nil {
			return k.rel.Version, true
		}
	}
	return "", false
}

func newestTalosFor(k8s string, talos []parsedRelease) (string, bool) {
	for _, t := range talos {
		if stable(t.v) && !versions.AboveCeiling(t.v) && versions.CheckPair(versions.CheckNamePair, t.rel.Version, k8s) == nil {
			return t.rel.Version, true
		}
	}
	return "", false
}

// ResolveDefault resolves the stored default policy without touching metrics. A non-nil error
// means the store failed; an unusable default is reported in ResolvedDefaults.Err.
func (c *Catalog) ResolveDefault(ctx context.Context) (*ResolvedDefaults, error) {
	s := store.FromContext(ctx, c.store)
	d, err := s.GetVersionDefaults(ctx)
	switch {
	case errors.Is(err, store.ErrNotFound):
		d = &store.VersionDefaults{Mode: store.VersionDefaultModeLatest}
	case err != nil:
		return nil, err
	}
	res := &ResolvedDefaults{Stored: *d}
	if d.Mode == store.VersionDefaultModePinned {
		res.Pair = Pair{Talos: d.TalosVersion, Kubernetes: d.KubernetesVersion}
		// A pin is re-checked on every use so an SDK bump that drops it, or a sync that shows it
		// was never published, fails loudly (S-0014 R4). It gets the same inventory existence
		// check as an explicit pair.
		res.Err = versions.CheckPair(versions.CheckNamePair, d.TalosVersion, d.KubernetesVersion)
		if res.Err == nil {
			res.Err = c.CheckKnown(ctx, versions.CheckNamePair, store.ReleaseKindTalos, d.TalosVersion)
		}
		if res.Err == nil {
			res.Err = c.CheckKnown(ctx, versions.CheckNamePair, store.ReleaseKindKubernetes, d.KubernetesVersion)
		}
		if _, ok := errors.AsType[*versions.CheckError](res.Err); res.Err != nil && !ok {
			return nil, res.Err // store failure, not an unusable default
		}
		return res, nil
	}
	talos, err := c.candidates(ctx, s, store.ReleaseKindTalos)
	if err != nil {
		return nil, err
	}
	k8s, err := c.candidates(ctx, s, store.ReleaseKindKubernetes)
	if err != nil {
		return nil, err
	}
	pair, ok := latestPair(talos, k8s)
	if !ok {
		res.Err = &versions.CheckError{Check: versions.CheckNamePair, Reason: versions.ReasonUnknownRelease,
			Message: "no known Talos/Kubernetes release pair is supported by this build; add releases with AddRelease or run SyncVersions"}
		return res, nil
	}
	res.Pair = pair
	return res, nil
}

// Refresh resolves the default and publishes it to the default metrics, counting a change with
// cause when the resolved pair or mode moved since the last refresh in this process.
func (c *Catalog) Refresh(ctx context.Context, cause string) (*ResolvedDefaults, error) {
	res, err := c.ResolveDefault(ctx)
	if err != nil {
		return nil, err
	}
	// ImportState can be rolled back by the outer audit transaction.
	if !store.RegisterTxHooks(ctx, func() error {
		c.publish(res, cause, false)
		return nil
	}, nil) {
		c.publish(res, cause, false)
	}
	return res, nil
}

func (c *Catalog) publish(res *ResolvedDefaults, cause string, forceChange bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cur := res.Pair
	changed := forceChange || (c.lastResolved != nil && *c.lastResolved != cur)
	c.lastResolved = &cur
	c.metrics.setDefault(res)
	if changed && cause != "" {
		c.metrics.countDefaultChange(res.Stored.Mode, cause)
	}
}

// NoteSeed counts the initial default creation performed by Seed.
func (c *Catalog) NoteSeed(ctx context.Context, seeded SeedResult) (*ResolvedDefaults, error) {
	res, err := c.ResolveDefault(ctx)
	if err != nil {
		return nil, err
	}
	c.publish(res, CauseSeed, seeded.DefaultsInitialized)
	return res, nil
}

// CheckKnown rejects a version that is missing from an inventory minor that sync has populated
// (unknown_release). Seed-only or manual-only minors accept any version: the inventory is an
// existence check, never a support decision (S-0014 R1). It does not record metrics; callers
// record the rejection with Checker.Observe.
func (c *Catalog) CheckKnown(ctx context.Context, check versions.Check, kind, version string) error {
	s := store.FromContext(ctx, c.store)
	v, err := versions.Parse(version)
	if err != nil {
		return invalidVersion(check, kind, version, err)
	}
	canonical, minor := "v"+v.String(), versions.MinorOf(v).Label()
	rels, err := s.ListReleases(ctx, kind)
	if err != nil {
		return err
	}
	authoritative := false
	var known []string
	for _, r := range rels {
		if r.Minor != minor {
			continue
		}
		if r.Version == canonical {
			return nil
		}
		if r.Source == store.ReleaseSourceSync {
			authoritative = true
		}
		known = append(known, r.Version)
	}
	if !authoritative {
		return nil
	}
	name := "Talos"
	if kind == store.ReleaseKindKubernetes {
		name = "Kubernetes"
	}
	return &versions.CheckError{Check: check, Reason: versions.ReasonUnknownRelease,
		Message: fmt.Sprintf("%s %s is not a known release (known v%s releases: %d, newest %s); run SyncVersions or AddRelease if it was just published",
			name, canonical, minor, len(known), newestOf(known))}
}

func newestOf(vs []string) string {
	var best semver.Version
	bestS := ""
	for _, s := range vs {
		if v, err := versions.Parse(s); err == nil && (bestS == "" || v.GT(best)) {
			best, bestS = v, s
		}
	}
	return bestS
}

// CheckTalosUpgrade validates an UpgradeTalos target for a cluster and returns it in canonical
// form: SDK upgrade path, the one-minor rule, the Kubernetes cross-check (S-0014 R1, R2), and
// the inventory existence check.
func (c *Catalog) CheckTalosUpgrade(ctx context.Context, cluster *store.Cluster, target string) (string, error) {
	const check = versions.CheckNameTalosUpgrade
	canonical, err := versions.Canonical(target)
	if err != nil {
		return "", c.checker.Observe(invalidVersion(check, "target Talos", target, err))
	}
	if err := c.checker.CheckTalosUpgrade(cluster.TalosVersion, canonical, cluster.KubernetesVersion); err != nil {
		return "", err
	}
	if err := c.CheckKnown(ctx, check, store.ReleaseKindTalos, canonical); err != nil {
		return "", c.checker.Observe(err)
	}
	return canonical, nil
}

// CheckKubernetesUpgrade validates an UpgradeKubernetes target for a cluster and returns it in
// canonical form (S-0014 R1, R2).
func (c *Catalog) CheckKubernetesUpgrade(ctx context.Context, cluster *store.Cluster, target string) (string, error) {
	const check = versions.CheckNameK8sUpgrade
	canonical, err := versions.Canonical(target)
	if err != nil {
		return "", c.checker.Observe(invalidVersion(check, "target Kubernetes", target, err))
	}
	if err := c.checker.CheckKubernetesUpgrade(cluster.TalosVersion, cluster.KubernetesVersion, canonical); err != nil {
		return "", err
	}
	if err := c.CheckKnown(ctx, check, store.ReleaseKindKubernetes, canonical); err != nil {
		return "", c.checker.Observe(err)
	}
	return canonical, nil
}

// ResolveClusterVersions fills in missing cluster versions and validates the result, as used by
// CreateCluster and ImportCluster. Both empty: the resolved default. Only Talos: the newest known
// Kubernetes release supported with it. Only Kubernetes: the newest known Talos release at or below
// the ceiling that supports it. The pair is then checked against the SDK and the inventory.
func (c *Catalog) ResolveClusterVersions(ctx context.Context, talos, k8s string) (_ Pair, err error) {
	defer func() { _ = c.checker.Observe(err) }()
	s := store.FromContext(ctx, c.store)
	const check = versions.CheckNamePair
	var pair Pair
	if talos != "" {
		v, err := versions.Canonical(talos)
		if err != nil {
			return Pair{}, invalidVersion(check, "Talos", talos, err)
		}
		pair.Talos = v
	}
	if k8s != "" {
		v, err := versions.Canonical(k8s)
		if err != nil {
			return Pair{}, invalidVersion(check, "Kubernetes", k8s, err)
		}
		pair.Kubernetes = v
	}

	switch {
	case pair.Talos == "" && pair.Kubernetes == "":
		res, err := c.Refresh(ctx, "")
		if err != nil {
			return Pair{}, err
		}
		if res.Err != nil {
			var ce *versions.CheckError
			if errors.As(res.Err, &ce) {
				return Pair{}, &versions.CheckError{Check: ce.Check, Reason: ce.Reason, InvalidDefault: true,
					Message: fmt.Sprintf("default version pair (%s mode) is not usable", res.Stored.Mode), Err: res.Err}
			}
			return Pair{}, res.Err
		}
		return res.Pair, nil
	case pair.Kubernetes == "":
		tv, _ := versions.Parse(pair.Talos)
		if _, ok := versions.SupportedRange(versions.MinorOf(tv)); !ok {
			// Produces the precise above_ceiling / unsupported-minor rejection.
			return Pair{}, versions.CheckPair(versions.CheckNamePair, pair.Talos, "v1.0.0")
		}
		k8sRels, err := c.candidates(ctx, s, store.ReleaseKindKubernetes)
		if err != nil {
			return Pair{}, err
		}
		k, ok := newestK8sFor(pair.Talos, k8sRels)
		if !ok {
			rng, _ := versions.SupportedRange(versions.MinorOf(tv))
			return Pair{}, &versions.CheckError{Check: check, Reason: versions.ReasonK8sOutOfRange,
				Message: fmt.Sprintf("no known Kubernetes release is supported with Talos %s (supports Kubernetes %s); set kubernetes_version",
					pair.Talos, rng)}
		}
		pair.Kubernetes = k
	case pair.Talos == "":
		talosRels, err := c.candidates(ctx, s, store.ReleaseKindTalos)
		if err != nil {
			return Pair{}, err
		}
		t, ok := newestTalosFor(pair.Kubernetes, talosRels)
		if !ok {
			return Pair{}, &versions.CheckError{Check: check, Reason: versions.ReasonK8sOutOfRange,
				Message: fmt.Sprintf("no known Talos release at or below %s supports Kubernetes %s; set talos_version",
					versions.Ceiling(), pair.Kubernetes)}
		}
		pair.Talos = t
	}

	if err := versions.CheckPair(versions.CheckNamePair, pair.Talos, pair.Kubernetes); err != nil {
		return Pair{}, err
	}
	if err := c.CheckKnown(ctx, check, store.ReleaseKindTalos, pair.Talos); err != nil {
		return Pair{}, err
	}
	if err := c.CheckKnown(ctx, check, store.ReleaseKindKubernetes, pair.Kubernetes); err != nil {
		return Pair{}, err
	}
	return pair, nil
}

// SetDefaults stores a new default policy. Pinning checks the pair against the SDK and the
// inventory first.
func (c *Catalog) SetDefaults(ctx context.Context, mode, talos, k8s, principal string) (*ResolvedDefaults, error) {
	d := &store.VersionDefaults{Mode: mode, UpdatedBy: principal, UpdatedAt: c.now().UTC()}
	switch mode {
	case store.VersionDefaultModeLatest:
		if talos != "" || k8s != "" {
			return nil, fmt.Errorf("%w: talos_version and kubernetes_version must be empty in latest mode", store.ErrInvalidArgument)
		}
	case store.VersionDefaultModePinned:
		if talos == "" || k8s == "" {
			return nil, fmt.Errorf("%w: pinning requires both talos_version and kubernetes_version", store.ErrInvalidArgument)
		}
		pair, err := c.ResolveClusterVersions(ctx, talos, k8s)
		if err != nil {
			return nil, err
		}
		d.TalosVersion, d.KubernetesVersion = pair.Talos, pair.Kubernetes
	default:
		return nil, fmt.Errorf("%w: unknown default mode %q", store.ErrInvalidArgument, mode)
	}
	if err := store.FromContext(ctx, c.store).SetVersionDefaults(ctx, d); err != nil {
		return nil, err
	}
	res, err := c.ResolveDefault(ctx)
	if err != nil {
		return nil, err
	}
	c.publish(res, CauseAPI, true)
	return res, nil
}

// AddRelease records a manually supplied release. Releases above the SDK ceiling are recorded
// (and listed as needing a Sigils upgrade) but can never be used (S-0014 R3).
func (c *Catalog) AddRelease(ctx context.Context, kind, version string, releasedAt *time.Time) (*store.Release, bool, error) {
	if kind != store.ReleaseKindTalos && kind != store.ReleaseKindKubernetes {
		return nil, false, fmt.Errorf("%w: unknown release kind %q", store.ErrInvalidArgument, kind)
	}
	r, err := NewRelease(kind, version, store.ReleaseSourceManual)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %w", store.ErrInvalidArgument, err)
	}
	r.ReleasedAt = releasedAt
	s := store.FromContext(ctx, c.store)
	added, err := s.InsertRelease(ctx, r)
	if err != nil {
		return nil, false, err
	}
	stored, err := s.GetRelease(ctx, kind, r.Version)
	if err != nil {
		return nil, false, err
	}
	if _, err := c.Refresh(ctx, CauseAPI); err != nil {
		return nil, false, err
	}
	return stored, added, nil
}

// TalosReleaseInfo is a Talos inventory row with SDK-computed support fields.
type TalosReleaseInfo struct {
	store.Release
	Supported          bool
	NeedsSigilsUpgrade bool
	KubernetesRange    *versions.KubeRange
}

// KubernetesReleaseInfo is a Kubernetes inventory row with the SDK Talos minors supporting it.
type KubernetesReleaseInfo struct {
	store.Release
	SupportedTalosMinors []versions.Minor
}

// Listing is the inventory annotated with SDK support, plus the resolved default.
type Listing struct {
	Talos              []TalosReleaseInfo
	Kubernetes         []KubernetesReleaseInfo
	Defaults           *ResolvedDefaults
	NeedsSigilsUpgrade []string
}

// TalosInfo annotates a Talos release with SDK support.
func TalosInfo(r *store.Release) TalosReleaseInfo {
	info := TalosReleaseInfo{Release: *r}
	v, err := versions.Parse(r.Version)
	if err != nil {
		return info
	}
	if versions.AboveCeiling(v) {
		info.NeedsSigilsUpgrade = true
		return info
	}
	if rng, ok := versions.SupportedRange(versions.MinorOf(v)); ok {
		info.Supported = true
		info.KubernetesRange = &rng
	}
	return info
}

// KubernetesInfo annotates a Kubernetes release with the Talos minors supporting it.
func KubernetesInfo(r *store.Release) KubernetesReleaseInfo {
	info := KubernetesReleaseInfo{Release: *r}
	v, err := versions.Parse(r.Version)
	if err != nil {
		return info
	}
	for _, tm := range versions.SupportedTalosMinors() {
		if rng, ok := versions.SupportedRange(tm); ok && rng.Contains(versions.MinorOf(v)) {
			info.SupportedTalosMinors = append(info.SupportedTalosMinors, tm)
		}
	}
	return info
}

// List returns the inventory (newest first) annotated with SDK support and the resolved default.
func (c *Catalog) List(ctx context.Context) (*Listing, error) {
	s := store.FromContext(ctx, c.store)
	talos, err := c.releases(ctx, s, store.ReleaseKindTalos)
	if err != nil {
		return nil, err
	}
	k8s, err := c.releases(ctx, s, store.ReleaseKindKubernetes)
	if err != nil {
		return nil, err
	}
	out := &Listing{}
	for _, t := range talos {
		info := TalosInfo(t.rel)
		if info.NeedsSigilsUpgrade {
			out.NeedsSigilsUpgrade = append(out.NeedsSigilsUpgrade, t.rel.Version)
		}
		out.Talos = append(out.Talos, info)
	}
	for _, k := range k8s {
		out.Kubernetes = append(out.Kubernetes, KubernetesInfo(k.rel))
	}
	out.Defaults, err = c.ResolveDefault(ctx)
	if err != nil {
		return nil, err
	}
	return out, nil
}
