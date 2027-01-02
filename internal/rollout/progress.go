package rollout

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"time"
)

// Machine statuses within a rollout (sigils_rollout_machines{status}).
const (
	MachinePending             = "pending"
	MachineInProgress          = "in_progress"
	MachineSucceeded           = "succeeded"
	MachineFailed              = "failed"
	MachineSkipped             = "skipped"
	MachineAwaitingReprovision = "awaiting_reprovision"
	MachineReprovisioning      = "reprovisioning"
)

// State reasons (the fixed enum of sigils_rollout_transitions_total{reason}), beyond the
// planner constraints.
const (
	ReasonCanaryFailed          = "canary_failed"
	ReasonCanaryUnrecovered     = "canary_unrecovered"
	ReasonWaveFailed            = "wave_failed"
	ReasonSafetyViolation       = "safety_violation"
	ReasonSuperseded            = "superseded"
	ReasonOperator              = "operator"
	ReasonWindow                = "window"
	ReasonAwaitingApproval      = "awaiting_approval"
	ReasonCompleted             = "completed"
	ReasonCreated               = "created"
	ReasonDispatchFailed        = "dispatch_failed"
	ReasonDesiredInvalid        = "version_check"
	ReasonCPCatchupIncompatible = ConstraintCPCatchupIncompatible
	ReasonRetry                 = "retry"
	ReasonSoak                  = "soak"
	ReasonResumed               = "resumed"
	ReasonSkipped               = "skipped"
)

// MachineProgress is one machine's state within a rollout.
type MachineProgress struct {
	Name   string `json:"name"`
	Role   string `json:"role"`
	Status string `json:"status"`
	// From / FromSchematic are the machine's observed state before the rollout touched it; the
	// canary auto-abort verifies a failed machine is back on them (S-0015 R5).
	From          string `json:"from"`
	FromSchematic string `json:"from_schematic,omitempty"`
	Action        string `json:"action"`
	Hops          []Hop  `json:"hops"`
	HopIndex      int    `json:"hop_index"`
	// Attempts counts dispatches per hop.
	Attempts      []int      `json:"attempts"`
	OperationID   string     `json:"operation_id,omitempty"`
	LastError     string     `json:"last_error,omitempty"`
	Canary        bool       `json:"canary,omitempty"`
	WaitingSync   bool       `json:"waiting_sync,omitempty"`
	NextAttemptAt *time.Time `json:"next_attempt_at,omitempty"`
	StartedAt     *time.Time `json:"started_at,omitempty"`
	// FailedAt is when the machine's retries ran out; canary verification waits for a health
	// probe taken after it.
	FailedAt   *time.Time `json:"failed_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	SkipReason string     `json:"skip_reason,omitempty"`
	Wave       int        `json:"wave"`
	// Reprovision bookkeeping: what triggered it, effective mode, and who approved it.
	ReprovisionTrigger string `json:"reprovision_trigger,omitempty"`
	ReprovisionMode    string `json:"reprovision_mode,omitempty"`
	ApprovedBy         string `json:"approved_by,omitempty"`
}

// CurrentHop returns the hop the machine is on (the last one once finished).
func (m *MachineProgress) CurrentHop() Hop {
	if len(m.Hops) == 0 {
		return Hop{}
	}
	return m.Hops[min(m.HopIndex, len(m.Hops)-1)]
}

// Lagging reports whether the machine is on a multi-hop catch-up chain.
func (m *MachineProgress) Lagging() bool { return len(m.Hops) > 1 }

// ActiveWave is the wave currently dispatched.
type ActiveWave struct {
	Index        int       `json:"index"`
	Phase        string    `json:"phase"`
	MachineIDs   []string  `json:"machine_ids"`
	DispatchedAt time.Time `json:"dispatched_at"`
}

// Progress is a rollout's durable progress (rollouts.progress_json).
type Progress struct {
	Machines       map[string]*MachineProgress `json:"machines"`
	Wave           *ActiveWave                 `json:"wave,omitempty"`
	WavesCompleted int                         `json:"waves_completed"`
	CanaryDone     bool                        `json:"canary_done,omitempty"`
	SoakUntil      *time.Time                  `json:"soak_until,omitempty"`
	// BlockedViolations is the live planner output while blocked (shown by GetRollout).
	BlockedViolations []Violation `json:"blocked_violations,omitempty"`
	// Skipped lists machines the last plan skipped (over-ahead, no observed version).
	Skipped []Skipped `json:"skipped,omitempty"`
	// Targeted is the planner's count of machines the rollout covers.
	Targeted int `json:"targeted"`
	// Order is the component order when both versions change.
	Order string `json:"order,omitempty"`
	// Desired is the cluster's desired pair when an imperative rollout started; a later
	// desired change supersedes it.
	Desired *Pair `json:"desired,omitempty"`
}

// ParseProgress decodes progress_json (an empty document is a fresh rollout).
func ParseProgress(s string) *Progress {
	p := &Progress{}
	if strings.TrimSpace(s) != "" {
		_ = json.Unmarshal([]byte(s), p)
	}
	if p.Machines == nil {
		p.Machines = map[string]*MachineProgress{}
	}
	return p
}

// JSON encodes p.
func (p *Progress) JSON() string {
	b, _ := json.Marshal(p)
	return string(b)
}

// Done returns the machines the rollout finished (for re-planning).
func (p *Progress) Done() map[string]bool {
	out := map[string]bool{}
	for id, m := range p.Machines {
		if m.Status == MachineSucceeded {
			out[id] = true
		}
	}
	return out
}

// InFlight returns machines holding a slot (dispatched, retrying, or between hops).
func (p *Progress) InFlight() map[string]bool {
	out := map[string]bool{}
	for id, m := range p.Machines {
		switch m.Status {
		case MachineInProgress, MachineAwaitingReprovision, MachineReprovisioning:
			out[id] = true
		}
	}
	return out
}

// Skips returns operator-skipped machines.
func (p *Progress) Skips() map[string]string {
	out := map[string]string{}
	for id, m := range p.Machines {
		if m.Status == MachineSkipped {
			out[id] = m.SkipReason
		}
	}
	return out
}

// Counts returns machines per status.
func (p *Progress) Counts() map[string]int {
	out := map[string]int{MachinePending: 0, MachineInProgress: 0, MachineSucceeded: 0, MachineFailed: 0, MachineSkipped: 0}
	for _, m := range p.Machines {
		switch m.Status {
		case MachineAwaitingReprovision, MachineReprovisioning:
			out[MachineInProgress]++
		default:
			out[m.Status]++
		}
	}
	return out
}

// Ratio is machines done over machines targeted (skipped excluded; a catch-up machine counts
// only after its final hop).
func (p *Progress) Ratio() float64 {
	c := p.Counts()
	denom := max(p.Targeted, c[MachineSucceeded]+c[MachineInProgress]+c[MachineFailed]+c[MachinePending])
	if denom == 0 {
		return 1
	}
	return float64(c[MachineSucceeded]) / float64(denom)
}

// TargetKey identifies what a rollout converges to: the target version and, for Talos, every
// machine's desired schematic. An aborted target stays suppressed until the key changes (S-0015 R5).
func TargetKey(kind string, target Pair, machines []Machine) string {
	if kind == KindKubernetes {
		return "kubernetes=" + target.Kubernetes
	}
	parts := make([]string, 0, len(machines))
	for _, m := range machines {
		parts = append(parts, m.ID+"="+m.DesiredSchematic)
	}
	slices.Sort(parts)
	sum := sha256.Sum256([]byte(strings.Join(parts, ",")))
	return "talos=" + target.Talos + ";schematics=" + hex.EncodeToString(sum[:8])
}
