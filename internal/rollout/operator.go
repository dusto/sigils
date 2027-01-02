package rollout

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/dusto/sigils/internal/store"
)

// Operator actions on a rollout.
const (
	ActionApprove      = "approve"
	ActionPause        = "pause"
	ActionResume       = "resume"
	ActionAbort        = "abort"
	ActionRetryMachine = "retry_machine"
	ActionSkipMachine  = "skip_machine"
)

// ErrActionNotAllowed reports an operator action that does not apply to the rollout's state.
var ErrActionNotAllowed = errors.New("action not allowed in the rollout's current state")

// OperatorResult describes what an operator action changed.
type OperatorResult struct {
	From, To, Reason string
	// Suppress is true when the target must be suppressed (operator abort).
	Suppress bool
}

// ApplyOperatorAction applies an operator action to r (pure; the caller persists it). Leaving
// paused always takes an explicit action (S-0015 R5).
func ApplyOperatorAction(r *store.Rollout, action, machineID, reason string, now time.Time) (OperatorResult, error) {
	res := OperatorResult{From: r.State, To: r.State, Reason: ReasonOperator}
	if store.IsTerminalRolloutState(r.State) {
		return res, fmt.Errorf("%w: rollout is %s", ErrActionNotAllowed, r.State)
	}
	prog := ParseProgress(r.ProgressJSON)
	setState := func(state, why string) {
		if r.State != state || r.StateReason != why {
			r.State, r.StateReason, r.StateEnteredAt = state, why, now
		}
		res.To, res.Reason = state, why
	}
	resumeIfClear := func() {
		if r.State != store.RolloutPaused || !r.Approved {
			return
		}
		switch r.StateReason {
		case ReasonWaveFailed, ReasonCanaryUnrecovered, ReasonCPCatchupIncompatible:
		default:
			return
		}
		for _, m := range prog.Machines {
			if m.Status == MachineFailed {
				return
			}
		}
		setState(store.RolloutProgressing, ReasonResumed)
	}
	switch action {
	case ActionApprove:
		if r.State != store.RolloutPending || r.Approved {
			return res, fmt.Errorf("%w: only an unapproved pending rollout can be approved", ErrActionNotAllowed)
		}
		r.Approved = true
		r.StateReason = ReasonOperator
	case ActionPause:
		if r.State == store.RolloutPaused {
			return res, fmt.Errorf("%w: rollout is already paused", ErrActionNotAllowed)
		}
		setState(store.RolloutPaused, ReasonOperator)
	case ActionResume:
		if r.State != store.RolloutPaused {
			return res, fmt.Errorf("%w: only a paused rollout can be resumed", ErrActionNotAllowed)
		}
		if !r.Approved {
			setState(store.RolloutPending, ReasonAwaitingApproval)
			break
		}
		setState(store.RolloutProgressing, ReasonResumed)
	case ActionAbort:
		setState(store.RolloutAborted, ReasonOperator)
		r.FinishedAt = &now
		res.Suppress = true
	case ActionRetryMachine, ActionSkipMachine:
		m := prog.Machines[machineID]
		if m == nil {
			return res, fmt.Errorf("%w: machine %s is not part of this rollout", store.ErrInvalidArgument, machineID)
		}
		if action == ActionRetryMachine {
			if m.Status != MachineFailed {
				return res, fmt.Errorf("%w: machine %s has not failed", ErrActionNotAllowed, m.Name)
			}
			if m.Action == ActionReprovision {
				m.Status = MachineReprovisioning
			} else {
				m.Status = MachinePending
			}
			m.NextAttemptAt, m.FailedAt = nil, nil
			for i := range m.Attempts {
				m.Attempts[i] = 0
			}
		} else {
			if m.Status == MachineSucceeded || m.Status == MachineSkipped {
				return res, fmt.Errorf("%w: machine %s is already %s", ErrActionNotAllowed, m.Name, m.Status)
			}
			if (m.Status == MachineInProgress || m.Status == MachineReprovisioning) && m.OperationID != "" {
				return res, fmt.Errorf("%w: machine %s has an operation in flight", ErrActionNotAllowed, m.Name)
			}
			if reason == "" {
				reason = SkipOperator
			}
			m.Status, m.SkipReason = MachineSkipped, reason
		}
		resumeIfClear()
	default:
		return res, fmt.Errorf("%w: unknown action %q", store.ErrInvalidArgument, action)
	}
	if prog.Wave != nil && action == ActionSkipMachine {
		prog.Wave.MachineIDs = slices.DeleteFunc(prog.Wave.MachineIDs, func(id string) bool { return id == machineID })
	}
	r.ProgressJSON = prog.JSON()
	return res, nil
}

// ApproveReprovision releases a machine waiting in awaiting_reprovision. Only that
// machine was held; the rest of the rollout kept going.
func ApproveReprovision(r *store.Rollout, machineID, principal string, now time.Time) error {
	if store.IsTerminalRolloutState(r.State) {
		return fmt.Errorf("%w: rollout is %s", ErrActionNotAllowed, r.State)
	}
	prog := ParseProgress(r.ProgressJSON)
	m := prog.Machines[machineID]
	if m == nil {
		return fmt.Errorf("%w: machine %s is not part of this rollout", store.ErrInvalidArgument, machineID)
	}
	if m.Status != MachineAwaitingReprovision {
		return fmt.Errorf("%w: machine %s is not awaiting reprovision approval (%s)", ErrActionNotAllowed, m.Name, m.Status)
	}
	if principal == "" {
		principal = "operator"
	}
	m.Status, m.ApprovedBy = MachineReprovisioning, principal
	_ = now
	r.ProgressJSON = prog.JSON()
	return nil
}
