package rollout

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"sigs.k8s.io/yaml"
)

// Policy triggers.
const (
	TriggerManual            = "manual"
	TriggerAuto              = "auto"
	TriggerMaintenanceWindow = "maintenance_window"
)

// Unplaced handling for machines with no topology node of a listed level kind (S-0004 R1).
const (
	UnplacedSerial        = "serial"
	UnplacedBlock         = "block"
	UnplacedDefaultDomain = "default-domain"
)

// Catch-up reprovision modes (S-0015 R8).
const (
	ReprovisionNever     = "never"
	ReprovisionOnFailure = "on_failure"
	ReprovisionPrefer    = "prefer"

	ReprovisionKeepEphemeral = "keep_ephemeral"
	ReprovisionWipeEphemeral = "wipe_ephemeral"
)

// Duration is a JSON duration: a Go duration string ("5m", "1h30m") or a number of seconds.
type Duration time.Duration

// D returns the time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// MarshalJSON implements json.Marshaler.
func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

// UnmarshalJSON implements json.Unmarshaler.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		if strings.TrimSpace(s) == "" {
			*d = 0
			return nil
		}
		v, err := time.ParseDuration(strings.TrimSpace(s))
		if err != nil {
			return fmt.Errorf("invalid duration %q: %w", s, err)
		}
		*d = Duration(v)
		return nil
	}
	var secs float64
	if err := json.Unmarshal(b, &secs); err != nil {
		return fmt.Errorf("duration must be a string like \"5m\" or a number of seconds")
	}
	*d = Duration(time.Duration(secs * float64(time.Second)))
	return nil
}

// IntOrPercent is a count ("3", 3) or a percentage of a total ("10%").
type IntOrPercent struct {
	Value   int
	Percent bool
}

// MarshalJSON implements json.Marshaler.
func (v IntOrPercent) MarshalJSON() ([]byte, error) {
	if v.Percent {
		return json.Marshal(strconv.Itoa(v.Value) + "%")
	}
	return json.Marshal(v.Value)
}

// UnmarshalJSON implements json.Unmarshaler.
func (v *IntOrPercent) UnmarshalJSON(b []byte) error {
	var n int
	if err := json.Unmarshal(b, &n); err == nil {
		*v = IntOrPercent{Value: n}
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errors.New(`must be an integer or a percentage like "10%"`)
	}
	s = strings.TrimSpace(s)
	pct := strings.HasSuffix(s, "%")
	n, err := strconv.Atoi(strings.TrimSuffix(s, "%"))
	if err != nil {
		return fmt.Errorf("invalid count or percentage %q", s)
	}
	*v = IntOrPercent{Value: n, Percent: pct}
	return nil
}

// IsZero reports whether v is unset.
func (v IntOrPercent) IsZero() bool { return v.Value == 0 && !v.Percent }

// Resolve returns the count v allows out of total. A percentage rounds down but allows at least
// one machine when it is positive.
func (v IntOrPercent) Resolve(total int) int {
	if !v.Percent {
		return v.Value
	}
	n := int(math.Floor(float64(total) * float64(v.Value) / 100))
	if n < 1 && v.Value > 0 {
		n = 1
	}
	return n
}

// Window is a maintenance window: it opens at Start (HH:MM in Timezone) on every day the RRULE
// selects and stays open for Duration. Supported RRULE subset: FREQ=DAILY|WEEKLY with an
// optional BYDAY list.
type Window struct {
	RRule    string   `json:"rrule"`
	Start    string   `json:"start"`
	Duration Duration `json:"duration"`
	Timezone string   `json:"timezone,omitempty"`
}

// ControlPlane limits (the etcd quorum check is always on).
type ControlPlane struct {
	MaxUnavailable int      `json:"max_unavailable,omitempty"`
	Soak           Duration `json:"soak,omitempty"`
}

// Level is one nested topology constraint, matched against TopologyNode.kind, outer to inner.
type Level struct {
	Kind                   string `json:"kind"`
	MaxConcurrent          int    `json:"max_concurrent,omitempty"`
	MaxConcurrentPerParent int    `json:"max_concurrent_per_parent,omitempty"`
	MaxUnavailablePerNode  int    `json:"max_unavailable_per_node,omitempty"`
}

// Workers limits.
type Workers struct {
	MaxUnavailable IntOrPercent `json:"max_unavailable"`
	Levels         []Level      `json:"levels,omitempty"`
	Unplaced       string       `json:"unplaced,omitempty"`
}

// CanarySelector picks canary machines by primary topology path prefix ("site:dc1/rack:r01"),
// labels, and/or count.
type CanarySelector struct {
	TopologyPath string            `json:"topology_path,omitempty"`
	Labels       map[string]string `json:"labels,omitempty"`
	Count        int               `json:"count,omitempty"`
}

// Canary is the first wave, soaked before anything else moves.
type Canary struct {
	Selector CanarySelector `json:"selector"`
	Soak     Duration       `json:"soak,omitempty"`
}

// Health verification (Talos-only in v1).
type Health struct {
	TalosServices *bool    `json:"talos_services,omitempty"`
	Timeout       Duration `json:"timeout,omitempty"`
}

// Failure retry limits (the failure rules themselves are fixed).
type Failure struct {
	MaxAttemptsPerMachine int      `json:"max_attempts_per_machine,omitempty"`
	Backoff               Duration `json:"backoff,omitempty"`
}

// Catchup controls optional reprovisioning of lagging workers.
type Catchup struct {
	Reprovision     string `json:"reprovision,omitempty"`
	ReprovisionMode string `json:"reprovision_mode,omitempty"`
	RequireApproval *bool  `json:"require_approval,omitempty"`
}

// Policy is a RolloutPolicy spec. It carries no version fields: targets come only from
// desired cluster state (S-0014 R1).
type Policy struct {
	Trigger          string       `json:"trigger,omitempty"`
	Windows          []Window     `json:"windows,omitempty"`
	ControlPlane     ControlPlane `json:"control_plane"`
	Workers          Workers      `json:"workers"`
	Canary           *Canary      `json:"canary,omitempty"`
	SoakBetweenWaves Duration     `json:"soak_between_waves,omitempty"`
	Health           Health       `json:"health"`
	Failure          Failure      `json:"failure"`
	Catchup          Catchup      `json:"catchup"`
}

// Defaults applied by Normalize.
const (
	defaultHealthTimeout = 15 * time.Minute
	defaultAttempts      = 2
	defaultBackoff       = 2 * time.Minute
)

// DefaultPolicy is the built-in policy for clusters without one: manual trigger, one control
// plane and one worker at a time, no canary or soak.
func DefaultPolicy() Policy {
	p := Policy{}
	p.Normalize()
	return p
}

// LegacyPolicy maps UpgradeTalos' failure_domain_kind / max_concurrency_per_domain to a
// single-level ephemeral policy that reproduces "one failure domain at a time".
func LegacyPolicy(failureDomainKind string, maxConcurrencyPerDomain int32) Policy {
	perDomain := max(1, int(maxConcurrencyPerDomain))
	p := Policy{Trigger: TriggerManual}
	p.Failure.MaxAttemptsPerMachine = 1
	if kind := strings.TrimSpace(failureDomainKind); kind != "" {
		p.Workers.MaxUnavailable = IntOrPercent{Value: 100, Percent: true}
		p.Workers.Levels = []Level{{Kind: kind, MaxConcurrent: 1, MaxUnavailablePerNode: perDomain}}
		p.Workers.Unplaced = UnplacedDefaultDomain
	} else {
		p.Workers.MaxUnavailable = IntOrPercent{Value: perDomain}
	}
	p.Normalize()
	return p
}

// Normalize fills defaults.
func (p *Policy) Normalize() {
	if p.Trigger == "" {
		p.Trigger = TriggerManual
	}
	if p.ControlPlane.MaxUnavailable == 0 {
		p.ControlPlane.MaxUnavailable = 1
	}
	if p.Workers.MaxUnavailable.IsZero() {
		p.Workers.MaxUnavailable = IntOrPercent{Value: 1}
	}
	if p.Workers.Unplaced == "" {
		p.Workers.Unplaced = UnplacedSerial
	}
	if p.Health.TalosServices == nil {
		t := true
		p.Health.TalosServices = &t
	}
	if p.Health.Timeout == 0 {
		p.Health.Timeout = Duration(defaultHealthTimeout)
	}
	if p.Failure.MaxAttemptsPerMachine == 0 {
		p.Failure.MaxAttemptsPerMachine = defaultAttempts
	}
	if p.Failure.Backoff == 0 && p.Failure.MaxAttemptsPerMachine > 1 {
		p.Failure.Backoff = Duration(defaultBackoff)
	}
	if p.Catchup.Reprovision == "" {
		p.Catchup.Reprovision = ReprovisionNever
	}
	if p.Catchup.RequireApproval == nil {
		t := true
		p.Catchup.RequireApproval = &t
	}
}

// RequireApproval reports whether reprovisioning needs per-machine approval.
func (p *Policy) RequireApproval() bool {
	return p.Catchup.RequireApproval == nil || *p.Catchup.RequireApproval
}

// Validate checks a normalized policy.
func (p *Policy) Validate() error {
	var errs []error
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	switch p.Trigger {
	case TriggerManual, TriggerAuto:
	case TriggerMaintenanceWindow:
		if len(p.Windows) == 0 {
			add("trigger maintenance_window requires at least one window")
		}
	default:
		add("trigger must be manual, auto, or maintenance_window, got %q", p.Trigger)
	}
	for i, w := range p.Windows {
		if _, err := w.compile(); err != nil {
			add("windows[%d]: %w", i, err)
		}
	}
	if p.ControlPlane.MaxUnavailable != 1 {
		add("control_plane.max_unavailable is capped at 1 (etcd quorum), got %d", p.ControlPlane.MaxUnavailable)
	}
	if p.Workers.MaxUnavailable.Value < 1 || (p.Workers.MaxUnavailable.Percent && p.Workers.MaxUnavailable.Value > 100) {
		add("workers.max_unavailable must be a count ≥ 1 or a percentage in 1%%–100%%")
	}
	kinds := map[string]bool{}
	for i, l := range p.Workers.Levels {
		switch {
		case strings.TrimSpace(l.Kind) == "":
			add("workers.levels[%d].kind is required", i)
		case kinds[l.Kind]:
			add("workers.levels[%d].kind %q is listed twice", i, l.Kind)
		}
		kinds[l.Kind] = true
		if l.MaxConcurrent < 0 || l.MaxConcurrentPerParent < 0 || l.MaxUnavailablePerNode < 0 {
			add("workers.levels[%d] limits must not be negative", i)
		}
		if l.MaxConcurrent == 0 && l.MaxConcurrentPerParent == 0 && l.MaxUnavailablePerNode == 0 {
			add("workers.levels[%d] (%s) sets no limit", i, l.Kind)
		}
		if i == 0 && l.MaxConcurrentPerParent > 0 {
			add("workers.levels[0].max_concurrent_per_parent needs an outer level; use max_concurrent")
		}
	}
	switch p.Workers.Unplaced {
	case UnplacedSerial, UnplacedBlock, UnplacedDefaultDomain:
	default:
		add("workers.unplaced must be serial, block, or default-domain, got %q", p.Workers.Unplaced)
	}
	if p.Canary != nil {
		s := p.Canary.Selector
		if s.Count < 0 {
			add("canary.selector.count must not be negative")
		}
		if s.TopologyPath == "" && len(s.Labels) == 0 && s.Count == 0 {
			add("canary.selector needs topology_path, labels, or count")
		}
	}
	if p.Failure.MaxAttemptsPerMachine < 1 {
		add("failure.max_attempts_per_machine must be ≥ 1")
	}
	if p.Health.Timeout < 0 || p.Failure.Backoff < 0 || p.SoakBetweenWaves < 0 || p.ControlPlane.Soak < 0 {
		add("durations must not be negative")
	}
	switch p.Catchup.Reprovision {
	case ReprovisionNever:
	case ReprovisionOnFailure, ReprovisionPrefer:
		switch p.Catchup.ReprovisionMode {
		case ReprovisionWipeEphemeral:
		case ReprovisionKeepEphemeral:
			// Keeping /var across a multi-minor reinstall must be proven safe on real hardware
			// before it ships.
			add("catchup.reprovision_mode keep_ephemeral is not available yet: keeping /var across a multi-minor reinstall has not been validated; use wipe_ephemeral")
		default:
			add("catchup.reprovision %s requires catchup.reprovision_mode wipe_ephemeral", p.Catchup.Reprovision)
		}
	default:
		add("catchup.reprovision must be never, on_failure, or prefer, got %q", p.Catchup.Reprovision)
	}
	return errors.Join(errs...)
}

// versionKeys are rejected anywhere in a policy spec: a policy must never become a second source
// of allowed versions (S-0014 R1).
func containsVersionKey(v any) (string, bool) {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if strings.Contains(strings.ToLower(k), "version") {
				return k, true
			}
			if key, ok := containsVersionKey(t[k]); ok {
				return key, true
			}
		}
	case []any:
		for _, e := range t {
			if key, ok := containsVersionKey(e); ok {
				return key, true
			}
		}
	}
	return "", false
}

// ParsePolicy parses, normalizes, and validates a policy spec in JSON or YAML. Unknown fields are
// rejected, and any version field is rejected explicitly.
func ParsePolicy(spec []byte) (Policy, error) {
	var p Policy
	spec = bytes.TrimSpace(spec)
	if len(spec) == 0 {
		spec = []byte("{}")
	}
	raw, err := yaml.YAMLToJSON(spec)
	if err != nil {
		return p, fmt.Errorf("parse rollout policy: %w", err)
	}
	var generic any
	if err := json.Unmarshal(raw, &generic); err != nil {
		return p, fmt.Errorf("parse rollout policy: %w", err)
	}
	if key, ok := containsVersionKey(generic); ok {
		return p, fmt.Errorf("rollout policies carry no version fields (found %q): targets come only from desired cluster state", key)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return p, fmt.Errorf("parse rollout policy: %w", err)
	}
	p.Normalize()
	if err := p.Validate(); err != nil {
		return p, fmt.Errorf("invalid rollout policy: %w", err)
	}
	return p, nil
}

// JSON returns the normalized policy as JSON.
func (p Policy) JSON() string {
	b, _ := json.Marshal(p)
	return string(b)
}
