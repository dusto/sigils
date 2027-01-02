package rollout

import (
	"errors"
	"fmt"

	"github.com/dusto/sigils/internal/versions"
)

// Pair is a Talos/Kubernetes version pair.
type Pair struct {
	Talos      string `json:"talos"`
	Kubernetes string `json:"kubernetes"`
}

// Component orders chosen by ChooseOrder (§2). The SDK decides which component may move first.
const (
	OrderNone            = ""
	OrderTalos           = "talos"            // only Talos changes
	OrderKubernetes      = "kubernetes"       // only Kubernetes changes
	OrderTalosFirst      = "talos_first"      // both change; Talos goes first
	OrderKubernetesFirst = "kubernetes_first" // both change; Kubernetes goes first
)

// ChooseOrder returns the order in which every intermediate pair between cur and next passes the
// SDK pair check (S-0014 R1): Talos first when (next.Talos, cur.Kubernetes) is supported, else
// Kubernetes first when (cur.Talos, next.Kubernetes) is. ok is false when neither works.
// It records no metrics; callers run the authoritative path checks through a Checker.
func ChooseOrder(cur, next Pair) (order string, ok bool) {
	tChanged := next.Talos != "" && next.Talos != cur.Talos
	kChanged := next.Kubernetes != "" && next.Kubernetes != cur.Kubernetes
	switch {
	case !tChanged && !kChanged:
		return OrderNone, true
	case tChanged && !kChanged:
		return OrderTalos, true
	case kChanged && !tChanged:
		return OrderKubernetes, true
	case versions.CheckPair(versions.CheckNamePair, next.Talos, cur.Kubernetes) == nil:
		return OrderTalosFirst, true
	case versions.CheckPair(versions.CheckNamePair, cur.Talos, next.Kubernetes) == nil:
		return OrderKubernetesFirst, true
	default:
		return OrderNone, false
	}
}

// Baseline is what a cluster observably runs: the lowest observed Talos version (machines being
// caught up excluded), every distinct observed Talos version, and the control plane's observed
// Kubernetes version. Desired edits are path-checked against it, never against stored desired
// state (S-0015 R6).
type Baseline struct {
	Talos         string
	TalosVersions []string
	Kubernetes    string
}

// ObservedBaseline builds the baseline from observed versions. A machine more than one minor
// behind the cluster's current desired Talos version is lagging: it is being caught up by hops
// and is excluded from the minimum. Missing observations fall back to desired.
func ObservedBaseline(desired Pair, observedTalos []string, controlPlaneK8s []string) Baseline {
	b := Baseline{Talos: desired.Talos, Kubernetes: desired.Kubernetes}
	dv, dErr := versions.Parse(desired.Talos)
	seen := map[string]bool{}
	var kept []string
	for _, o := range observedTalos {
		v, err := versions.Parse(o)
		if err != nil {
			continue
		}
		if dErr == nil && IsLagging(v, dv) {
			continue
		}
		c := "v" + v.String()
		kept = append(kept, c)
		if !seen[c] {
			seen[c] = true
			b.TalosVersions = append(b.TalosVersions, c)
		}
	}
	if low := versions.Lowest(kept); low != "" {
		b.Talos = low
	}
	if len(b.TalosVersions) == 0 && b.Talos != "" {
		b.TalosVersions = []string{b.Talos}
	}
	if k := versions.Lowest(controlPlaneK8s); k != "" {
		b.Kubernetes = k
	}
	return b
}

// CheckDesiredEdit validates moving a cluster from its observed baseline to the desired pair
// next (S-0014 R2, S-0015 R6): each changed component must be one legal step from what the
// machines run, and when both change an SDK-valid order must exist. Rejections come from
// internal/versions and are counted once by checker.
func CheckDesiredEdit(checker *versions.Checker, base Baseline, next Pair) error {
	cur := Pair{Talos: base.Talos, Kubernetes: base.Kubernetes}
	order, ok := ChooseOrder(cur, next)
	talosVersions := base.TalosVersions
	if len(talosVersions) == 0 {
		talosVersions = []string{base.Talos}
	}
	k8sStep := func(talos []string) error {
		for _, t := range talos {
			if err := checker.CheckKubernetesUpgrade(t, base.Kubernetes, next.Kubernetes); err != nil {
				return err
			}
		}
		return nil
	}
	switch {
	case !ok:
		if err := checker.CheckTalosUpgrade(base.Talos, next.Talos, base.Kubernetes); err != nil {
			return err
		}
		if err := checker.CheckKubernetesUpgrade(base.Talos, base.Kubernetes, next.Kubernetes); err != nil {
			return err
		}
		return checker.Observe(&versions.CheckError{Check: versions.CheckNamePair, Reason: versions.ReasonUpgradeOtherFirst,
			Message: fmt.Sprintf("no upgrade order from Talos %s / Kubernetes %s to Talos %s / Kubernetes %s keeps every step supported",
				base.Talos, base.Kubernetes, next.Talos, next.Kubernetes)})
	case order == OrderNone:
		return nil
	case order == OrderTalos:
		return checker.CheckTalosUpgrade(base.Talos, next.Talos, base.Kubernetes)
	case order == OrderKubernetes:
		return k8sStep(talosVersions)
	case order == OrderTalosFirst:
		if err := checker.CheckTalosUpgrade(base.Talos, next.Talos, base.Kubernetes); err != nil {
			return err
		}
		return k8sStep([]string{next.Talos})
	case order == OrderKubernetesFirst:
		if err := k8sStep(talosVersions); err != nil {
			return err
		}
		return checker.CheckTalosUpgrade(base.Talos, next.Talos, next.Kubernetes)
	}
	return errors.New("unreachable upgrade order")
}
