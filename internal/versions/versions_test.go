package versions

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// These tests pin behavior to the compiled SDK (v1.14.x: ceiling Talos 1.14, K8s 1.32–1.37).
// An SDK bump changes the ceiling and ranges by design (S-0014 R1): update the versions below
// when TestCeilingMatchesSDKTag or the range assertions start failing after a bump.

func TestCeilingMatchesSDKTag(t *testing.T) {
	tag, err := Parse(SDKVersion())
	if err != nil {
		t.Fatalf("parse SDK tag %q: %v", SDKVersion(), err)
	}
	if got, want := Ceiling(), MinorOf(tag); got != want {
		t.Fatalf("Ceiling() = %s, want the SDK tag minor %s", got, want)
	}
	if _, ok := SupportedRange(Ceiling()); !ok {
		t.Fatalf("no Kubernetes range for the ceiling %s", Ceiling())
	}
	next := Minor{Major: Ceiling().Major, Minor: Ceiling().Minor + 1}
	if _, ok := SupportedRange(next); ok {
		t.Fatalf("SDK unexpectedly supports %s above the ceiling", next)
	}
}

func TestSupportedRange(t *testing.T) {
	tests := []struct {
		name   string
		talos  Minor
		want   string
		wantOK bool
	}{
		{name: "talos 1.14", talos: Minor{1, 14}, want: "v1.32–v1.37", wantOK: true},
		{name: "talos 1.13", talos: Minor{1, 13}, want: "v1.31–v1.36", wantOK: true},
		{name: "talos 1.12", talos: Minor{1, 12}, want: "v1.30–v1.35", wantOK: true},
		{name: "above ceiling", talos: Minor{1, 15}, wantOK: false},
		{name: "below SDK floor", talos: Minor{1, 1}, wantOK: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := SupportedRange(tt.talos)
			if ok != tt.wantOK {
				t.Fatalf("SupportedRange(%s) ok = %v, want %v", tt.talos, ok, tt.wantOK)
			}
			if ok && got.String() != tt.want {
				t.Fatalf("SupportedRange(%s) = %s, want %s", tt.talos, got, tt.want)
			}
		})
	}
}

func TestCanonical(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    string
		wantErr bool
	}{
		{name: "with v prefix", in: "v1.14.9", want: "v1.14.9"},
		{name: "without v prefix", in: "1.37.1", want: "v1.37.1"},
		{name: "surrounding whitespace", in: "  v1.33.0 ", want: "v1.33.0"},
		{name: "pre-release kept", in: "v1.15.0-alpha.1", want: "v1.15.0-alpha.1"},
		{name: "missing patch", in: "v1.14", wantErr: true},
		{name: "garbage", in: "latest", wantErr: true},
		{name: "empty", in: "", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Canonical(tt.in)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("Canonical(%q) = %q, want error", tt.in, got)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("Canonical(%q) = %q, %v; want %q", tt.in, got, err, tt.want)
			}
		})
	}
}

type wantRejection struct {
	reason  Reason
	code    connect.Code
	message string // substring
}

func assertRejection(t *testing.T, err error, check Check, want *wantRejection) {
	t.Helper()
	if want == nil {
		if err != nil {
			t.Fatalf("unexpected rejection: %v", err)
		}
		return
	}
	var ce *CheckError
	if !errors.As(err, &ce) {
		t.Fatalf("expected *CheckError with reason %s, got %v", want.reason, err)
	}
	if ce.Check != check {
		t.Errorf("check = %s, want %s", ce.Check, check)
	}
	if ce.Reason != want.reason {
		t.Errorf("reason = %s, want %s (message: %s)", ce.Reason, want.reason, ce.Message)
	}
	if ce.Code() != want.code {
		t.Errorf("code = %s, want %s", ce.Code(), want.code)
	}
	if !strings.Contains(ce.Message, want.message) {
		t.Errorf("message %q does not contain %q", ce.Message, want.message)
	}
}

func TestCheckPair(t *testing.T) {
	tests := []struct {
		name  string
		talos string
		k8s   string
		want  *wantRejection
	}{
		{name: "supported pair", talos: "v1.14.9", k8s: "v1.37.1"},
		{name: "lowest supported k8s", talos: "v1.14.0", k8s: "1.32.0"},
		{name: "older talos minor", talos: "v1.13.5", k8s: "v1.36.2"},
		{
			name: "k8s too old", talos: "v1.14.9", k8s: "v1.31.0",
			want: &wantRejection{ReasonK8sOutOfRange, connect.CodeInvalidArgument, "Talos v1.14 supports Kubernetes v1.32–v1.37"},
		},
		{
			name: "k8s too new", talos: "v1.13.5", k8s: "v1.37.1",
			want: &wantRejection{ReasonK8sOutOfRange, connect.CodeInvalidArgument, "Talos v1.13 supports Kubernetes v1.31–v1.36"},
		},
		{
			name: "talos above ceiling", talos: "v1.15.0", k8s: "v1.37.1",
			want: &wantRejection{ReasonAboveCeiling, connect.CodeFailedPrecondition, "Talos v1.15 requires a Sigils release built with Talos SDK ≥ v1.15"},
		},
		{
			name: "talos next major", talos: "v2.0.0", k8s: "v1.37.1",
			want: &wantRejection{ReasonAboveCeiling, connect.CodeFailedPrecondition, "requires a Sigils release"},
		},
		{
			name: "talos below SDK floor", talos: "v1.1.0", k8s: "v1.24.0",
			want: &wantRejection{ReasonInvalidVersion, connect.CodeInvalidArgument, "not supported by Talos SDK"},
		},
		{
			name: "unparsable talos", talos: "v1.14", k8s: "v1.37.1",
			want: &wantRejection{ReasonInvalidVersion, connect.CodeInvalidArgument, "invalid Talos version"},
		},
		{
			name: "unparsable k8s", talos: "v1.14.9", k8s: "stable",
			want: &wantRejection{ReasonInvalidVersion, connect.CodeInvalidArgument, "invalid Kubernetes version"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRejection(t, CheckPair(CheckNamePair, tt.talos, tt.k8s), CheckNamePair, tt.want)
		})
	}
}

func TestCheckTalosUpgrade(t *testing.T) {
	tests := []struct {
		name       string
		current    string
		target     string
		clusterK8s string
		want       *wantRejection
	}{
		{name: "patch upgrade", current: "v1.14.2", target: "v1.14.9", clusterK8s: "v1.35.0"},
		{name: "patch downgrade", current: "v1.14.9", target: "v1.14.2", clusterK8s: "v1.35.0"},
		{name: "same version", current: "v1.14.9", target: "v1.14.9", clusterK8s: "v1.35.0"},
		{name: "one minor up", current: "v1.13.5", target: "v1.14.9", clusterK8s: "v1.36.2"},
		{name: "oldest patch to newest patch of the next minor", current: "v1.13.0", target: "v1.14.9", clusterK8s: "v1.35.0"},
		{name: "one minor down", current: "v1.14.9", target: "v1.13.5", clusterK8s: "v1.35.0"},
		{name: "no cluster k8s skips pair check", current: "v1.13.5", target: "v1.14.9"},
		{
			// Talos 1.14 still works alongside 1.12 nodes (SDK host bound), but that is not an upgrade path.
			name: "minor skip rejected despite SDK host compatibility", current: "v1.12.4", target: "v1.14.9", clusterK8s: "v1.34.0",
			want: &wantRejection{ReasonMinorSkip, connect.CodeInvalidArgument, "upgrade to the newest v1.13 patch first"},
		},
		{
			name: "two minors down", current: "v1.14.9", target: "v1.12.4", clusterK8s: "v1.34.0",
			want: &wantRejection{ReasonDowngrade, connect.CodeInvalidArgument, "limited to one minor"},
		},
		{
			name: "major change", current: "v1.14.9", target: "v2.0.0", clusterK8s: "v1.37.1",
			want: &wantRejection{ReasonAboveCeiling, connect.CodeFailedPrecondition, "requires a Sigils release"},
		},
		{
			name: "target above ceiling", current: "v1.14.9", target: "v1.15.0", clusterK8s: "v1.37.1",
			want: &wantRejection{ReasonAboveCeiling, connect.CodeFailedPrecondition, "Talos SDK ≥ v1.15"},
		},
		{
			name: "kubernetes too old for target talos", current: "v1.13.5", target: "v1.14.9", clusterK8s: "v1.31.4",
			want: &wantRejection{ReasonUpgradeOtherFirst, connect.CodeFailedPrecondition, "upgrade Kubernetes to v1.32 or newer first"},
		},
		{
			name: "kubernetes too new for downgrade target", current: "v1.14.9", target: "v1.13.5", clusterK8s: "v1.37.1",
			want: &wantRejection{ReasonK8sOutOfRange, connect.CodeInvalidArgument, "Talos v1.13 supports Kubernetes v1.31–v1.36"},
		},
		{
			name: "unparsable target", current: "v1.14.9", target: "next", clusterK8s: "v1.37.1",
			want: &wantRejection{ReasonInvalidVersion, connect.CodeInvalidArgument, "invalid target Talos version"},
		},
		{
			name: "unparsable current", current: "", target: "v1.14.9", clusterK8s: "v1.37.1",
			want: &wantRejection{ReasonInvalidVersion, connect.CodeInvalidArgument, "invalid current Talos version"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRejection(t, CheckTalosUpgrade(tt.current, tt.target, tt.clusterK8s), CheckNameTalosUpgrade, tt.want)
		})
	}
}

func TestCheckKubernetesUpgrade(t *testing.T) {
	tests := []struct {
		name         string
		clusterTalos string
		current      string
		target       string
		want         *wantRejection
	}{
		{name: "patch upgrade", clusterTalos: "v1.14.9", current: "v1.37.0", target: "v1.37.1"},
		{name: "patch downgrade", clusterTalos: "v1.14.9", current: "v1.37.1", target: "v1.37.0"},
		{name: "one minor up", clusterTalos: "v1.14.9", current: "v1.36.2", target: "v1.37.1"},
		{
			name: "minor skip", clusterTalos: "v1.14.9", current: "v1.34.0", target: "v1.36.0",
			want: &wantRejection{ReasonMinorSkip, connect.CodeInvalidArgument, "upgrade to the newest v1.35 patch first"},
		},
		{
			name: "minor downgrade", clusterTalos: "v1.14.9", current: "v1.36.0", target: "v1.35.9",
			want: &wantRejection{ReasonDowngrade, connect.CodeInvalidArgument, "cannot be downgraded across minor versions"},
		},
		{
			name: "target too new for cluster talos", clusterTalos: "v1.13.5", current: "v1.36.2", target: "v1.37.1",
			want: &wantRejection{ReasonUpgradeOtherFirst, connect.CodeFailedPrecondition, "upgrade Talos first"},
		},
		{
			name: "target still too old for cluster talos", clusterTalos: "v1.14.9", current: "v1.30.0", target: "v1.31.0",
			want: &wantRejection{ReasonK8sOutOfRange, connect.CodeInvalidArgument, "Talos v1.14 supports Kubernetes v1.32–v1.37"},
		},
		{
			name: "cluster talos above ceiling", clusterTalos: "v1.15.1", current: "v1.37.0", target: "v1.37.1",
			want: &wantRejection{ReasonAboveCeiling, connect.CodeFailedPrecondition, "requires a Sigils release"},
		},
		{
			name: "major change", clusterTalos: "v1.14.9", current: "v1.37.1", target: "v2.0.0",
			want: &wantRejection{ReasonMinorSkip, connect.CodeInvalidArgument, "within one major version"},
		},
		{
			name: "unparsable target", clusterTalos: "v1.14.9", current: "v1.37.0", target: "1.38",
			want: &wantRejection{ReasonInvalidVersion, connect.CodeInvalidArgument, "invalid target Kubernetes version"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRejection(t, CheckKubernetesUpgrade(tt.clusterTalos, tt.current, tt.target), CheckNameK8sUpgrade, tt.want)
		})
	}
}

func TestCheckerRecordsRejections(t *testing.T) {
	tests := []struct {
		name   string
		run    func(c *Checker) error
		check  Check
		reason Reason
		delta  float64
	}{
		{
			name:  "accepted pair records nothing",
			run:   func(c *Checker) error { return c.CheckPair(CheckNamePair, "v1.14.9", "v1.37.1") },
			check: CheckNamePair, reason: ReasonK8sOutOfRange, delta: 0,
		},
		{
			name:  "pair out of range",
			run:   func(c *Checker) error { return c.CheckPair(CheckNamePair, "v1.14.9", "v1.31.0") },
			check: CheckNamePair, reason: ReasonK8sOutOfRange, delta: 1,
		},
		{
			name:  "talos minor skip",
			run:   func(c *Checker) error { return c.CheckTalosUpgrade("v1.12.0", "v1.14.9", "v1.34.0") },
			check: CheckNameTalosUpgrade, reason: ReasonMinorSkip, delta: 1,
		},
		{
			name:  "k8s upgrade other first",
			run:   func(c *Checker) error { return c.CheckKubernetesUpgrade("v1.13.5", "v1.36.0", "v1.37.0") },
			check: CheckNameK8sUpgrade, reason: ReasonUpgradeOtherFirst, delta: 1,
		},
		{
			name: "external unknown release",
			run: func(c *Checker) error {
				return c.Observe(fmt.Errorf("wrapped: %w", &CheckError{Check: CheckNamePair, Reason: ReasonUnknownRelease}))
			},
			check: CheckNamePair, reason: ReasonUnknownRelease, delta: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reg := prometheus.NewRegistry()
			m := NewMetrics(reg)
			_ = tt.run(NewChecker(m))
			got := testutil.ToFloat64(m.rejections.WithLabelValues(string(tt.check), string(tt.reason)))
			if got != tt.delta {
				t.Fatalf("rejections{check=%s,reason=%s} = %v, want %v", tt.check, tt.reason, got, tt.delta)
			}
		})
	}
}

func TestSDKCeilingInfoMetric(t *testing.T) {
	reg := prometheus.NewRegistry()
	NewMetrics(reg)
	NewMetrics(reg) // re-registration must reuse the existing collectors
	want := fmt.Sprintf(`
# HELP sigils_version_sdk_ceiling_info Always 1; labels report the newest Talos minor and SDK version this build supports.
# TYPE sigils_version_sdk_ceiling_info gauge
sigils_version_sdk_ceiling_info{sdk_version=%q,talos_minor=%q} 1
`, SDKVersion(), Ceiling().Label())
	if err := testutil.GatherAndCompare(reg, strings.NewReader(want), "sigils_version_sdk_ceiling_info"); err != nil {
		t.Fatal(err)
	}
}

func TestNilCheckerIsUsable(t *testing.T) {
	var c *Checker
	if err := c.CheckPair(CheckNamePair, "v1.14.9", "v1.37.1"); err != nil {
		t.Fatalf("nil checker rejected a supported pair: %v", err)
	}
	var ce *CheckError
	if err := c.CheckPair(CheckNamePair, "v1.14.9", "v1.20.0"); !errors.As(err, &ce) || ce.Reason != ReasonK8sOutOfRange {
		t.Fatalf("nil checker returned %v, want k8s_out_of_range", err)
	}
}

func TestCheckErrorWrapsCause(t *testing.T) {
	tests := []struct {
		name      string
		err       error
		wantCause bool
	}{
		{name: "unparsable version keeps the parse error", err: CheckPair(CheckNamePair, "v1.14", "v1.37.1"), wantCause: true},
		{name: "k8s out of range keeps the SDK error", err: CheckPair(CheckNamePair, "v1.14.9", "v1.31.0"), wantCause: true},
		{name: "upgrade other first keeps the SDK error", err: CheckTalosUpgrade("v1.13.5", "v1.14.9", "v1.31.4"), wantCause: true},
		{name: "minor skip is a policy rejection without a cause", err: CheckTalosUpgrade("v1.12.4", "v1.14.9", "v1.34.0")},
		{name: "above ceiling has no cause", err: CheckPair(CheckNamePair, "v1.15.0", "v1.37.1")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var ce *CheckError
			if !errors.As(tt.err, &ce) {
				t.Fatalf("expected *CheckError, got %v", tt.err)
			}
			cause := errors.Unwrap(tt.err)
			if (cause != nil) != tt.wantCause {
				t.Fatalf("Unwrap = %v, want cause=%v", cause, tt.wantCause)
			}
			if cause != nil && !strings.HasSuffix(tt.err.Error(), ": "+cause.Error()) {
				t.Fatalf("Error() %q does not end with the cause %q", tt.err.Error(), cause.Error())
			}
			if errors.As(cause, new(*CheckError)) {
				t.Fatalf("cause is itself a *CheckError (double wrapping): %v", cause)
			}
		})
	}
}

func TestCheckTalosCeiling(t *testing.T) {
	tests := []struct {
		name       string
		talos      string
		wantReason Reason
	}{
		{name: "SDK minor", talos: "v1.14.9"},
		{name: "older supported minor", talos: "v1.12.4"},
		{name: "above ceiling", talos: "v1.15.0", wantReason: ReasonAboveCeiling},
		{name: "unparsable", talos: "v1.15", wantReason: ReasonInvalidVersion},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckTalosCeiling(CheckNamePair, tt.talos)
			if tt.wantReason == "" {
				if err != nil {
					t.Fatalf("CheckTalosCeiling(%s) = %v", tt.talos, err)
				}
				return
			}
			var ce *CheckError
			if !errors.As(err, &ce) || ce.Reason != tt.wantReason || ce.Check != CheckNamePair {
				t.Fatalf("CheckTalosCeiling(%s) = %v, want %s/%s", tt.talos, err, CheckNamePair, tt.wantReason)
			}
		})
	}
}

func TestCheckErrorCode(t *testing.T) {
	tests := []struct {
		name string
		err  *CheckError
		want connect.Code
	}{
		{name: "caller input", err: &CheckError{Reason: ReasonK8sOutOfRange}, want: connect.CodeInvalidArgument},
		{name: "above ceiling", err: &CheckError{Reason: ReasonAboveCeiling}, want: connect.CodeFailedPrecondition},
		{name: "stale server default", err: &CheckError{Reason: ReasonK8sOutOfRange, InvalidDefault: true}, want: connect.CodeFailedPrecondition},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.err.Code(); got != tt.want {
				t.Fatalf("Code() = %v, want %v", got, tt.want)
			}
		})
	}
}
