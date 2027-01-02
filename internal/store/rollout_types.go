package store

import (
	"errors"
	"slices"
	"time"
)

// ErrConflict reports an optimistic-concurrency conflict: the row changed since it was read.
var ErrConflict = errors.New("resource was modified concurrently")

// Machine health states recorded by the Talos-only health observer (S-0015 R1).
const (
	HealthHealthy     = "healthy"
	HealthDegraded    = "degraded"
	HealthUnreachable = "unreachable"
	HealthUnknown     = "unknown"
)

// MachineStatus is Sigils-owned observed state for a machine, kept apart from the IaC-owned
// machines row so controller writes never race with API writes (S-0015 R1).
type MachineStatus struct {
	MachineID    string     `json:"machine_id"`
	ClusterID    string     `json:"cluster_id"`
	Health       string     `json:"health"`
	HealthDetail string     `json:"health_detail,omitempty"`
	LastSeenAt   *time.Time `json:"last_seen_at,omitempty"`
	ProbedAt     *time.Time `json:"probed_at,omitempty"`
	// CatchupK8sVersion is the Kubernetes version a mid-chain worker renders (§2 catch-up
	// kubelet contract); empty outside a catch-up chain.
	CatchupK8sVersion string    `json:"catchup_k8s_version,omitempty"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// RolloutHold suppresses declarative rollouts for a cluster until cleared, Until passes, or
// desired state changes.
type RolloutHold struct {
	Reason string     `json:"reason"`
	By     string     `json:"by"`
	Until  *time.Time `json:"until,omitempty"`
	// Desired records the desired versions the hold was placed against ("talos/kubernetes"),
	// so a later desired change clears it.
	Desired   string    `json:"desired,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// Active reports whether the hold applies at now.
func (h *RolloutHold) Active(now time.Time) bool {
	return h != nil && (h.Until == nil || now.Before(*h.Until))
}

// ClusterStatus is Sigils-owned (or operator-owned, for holds) per-cluster rollout status.
type ClusterStatus struct {
	ClusterID string `json:"cluster_id"`
	// DriftSince maps a drift kind (talos, schematic, kubernetes) to when it was first detected.
	DriftSince map[string]time.Time `json:"drift_since,omitempty"`
	Hold       *RolloutHold         `json:"hold,omitempty"`
	UpdatedAt  time.Time            `json:"updated_at"`
}

// RolloutPolicy is a named rollout policy. SpecJSON is validated and interpreted by
// internal/rollout; policies never carry version fields (S-0014 R1).
type RolloutPolicy struct {
	ID          string    `json:"id" yaml:"id,omitempty"`
	Name        string    `json:"name" yaml:"name"`
	Description string    `json:"description" yaml:"description,omitempty"`
	SpecJSON    string    `json:"spec_json" yaml:"spec_json"`
	CreatedAt   time.Time `json:"created_at" yaml:"created_at,omitempty"`
	UpdatedAt   time.Time `json:"updated_at" yaml:"updated_at,omitempty"`
}

// Rollout states. Terminal states release the per-cluster lock (S-0015 R2).
const (
	RolloutPending            = "pending"
	RolloutWaitingForWindow   = "waiting_for_window"
	RolloutProgressing        = "progressing"
	RolloutSoaking            = "soaking"
	RolloutBlocked            = "blocked"
	RolloutPaused             = "paused"
	RolloutSucceeded          = "succeeded"
	RolloutSucceededWithSkips = "succeeded_with_skips"
	RolloutAborted            = "aborted"
	RolloutFailed             = "failed"
	RolloutSuperseded         = "superseded"
)

// Rollout triggers.
const (
	RolloutTriggerDeclarative = "declarative"
	RolloutTriggerImperative  = "imperative"
)

var terminalRolloutStates = []string{RolloutSucceeded, RolloutSucceededWithSkips, RolloutAborted, RolloutFailed, RolloutSuperseded}

// TerminalRolloutStates returns the states that end a rollout.
func TerminalRolloutStates() []string { return slices.Clone(terminalRolloutStates) }

// IsTerminalRolloutState reports whether state ends a rollout.
func IsTerminalRolloutState(state string) bool { return slices.Contains(terminalRolloutStates, state) }

// Rollout is one durable rollout toward a cluster's target versions (S-0015). PolicyJSON,
// PlanJSON, and ProgressJSON are owned by internal/rollout.
type Rollout struct {
	ID                      string     `json:"id"`
	ClusterID               string     `json:"cluster_id"`
	Kind                    string     `json:"kind"` // talos | kubernetes
	TargetTalosVersion      string     `json:"target_talos_version"`
	TargetKubernetesVersion string     `json:"target_kubernetes_version"`
	TargetKey               string     `json:"target_key"`
	Trigger                 string     `json:"trigger"`
	State                   string     `json:"state"`
	StateReason             string     `json:"state_reason"`
	StateEnteredAt          time.Time  `json:"state_entered_at"`
	Approved                bool       `json:"approved"`
	CurrentWave             int        `json:"current_wave"`
	PolicyJSON              string     `json:"policy_json"`
	PlanJSON                string     `json:"plan_json"`
	ProgressJSON            string     `json:"progress_json"`
	Owner                   string     `json:"owner"`
	LeaseExpiresAt          *time.Time `json:"lease_expires_at,omitempty"`
	CreatedBy               string     `json:"created_by"`
	SupersededBy            string     `json:"superseded_by"`
	Revision                int64      `json:"revision"`
	CreatedAt               time.Time  `json:"created_at"`
	UpdatedAt               time.Time  `json:"updated_at"`
	FinishedAt              *time.Time `json:"finished_at,omitempty"`
}

// RolloutFilter filters ListRollouts.
type RolloutFilter struct {
	ClusterID  string
	ActiveOnly bool
	Limit      int
}

// RolloutSuppression records an aborted target that must not be retried automatically until
// desired state changes or an operator retries it (S-0015 R5).
type RolloutSuppression struct {
	ClusterID string    `json:"cluster_id"`
	Kind      string    `json:"kind"`
	TargetKey string    `json:"target_key"`
	RolloutID string    `json:"rollout_id"`
	Reason    string    `json:"reason"`
	CreatedAt time.Time `json:"created_at"`
}
