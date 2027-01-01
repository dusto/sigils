//go:build integration

package talos

import (
	"context"
	"crypto/x509"
	"errors"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestRedactConfigForLog(t *testing.T) {
	tests := []struct {
		name        string
		raw         string
		wantContain string
		wantForbid  []string
	}{
		{
			name:        "secret-bearing Talos YAML is redacted while preserving non-secret annotations",
			raw:         "version: v1alpha1\nmachine:\n  token: super-secret-token\n  ca:\n    crt: pub\n    key: LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0t\ncluster:\n  secret: cluster-secret-val\n---\napiVersion: v1alpha1\nkind: KubeNodeConfig\nannotations:\n  it.sigils.dev/phase: bootstrap\n",
			wantContain: "it.sigils.dev/phase: bootstrap",
			wantForbid:  []string{"super-secret-token", "LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0t", "cluster-secret-val"},
		},
		{
			name:        "plain-text error body without secrets is preserved",
			raw:         "machine pending enrichment",
			wantContain: "machine pending enrichment",
		},
		{
			name:        "malformed YAML with raw private key is omitted",
			raw:         ":::not valid yaml\n-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
			wantContain: "<redacted unparseable config payload",
			wantForbid:  []string{"BEGIN PRIVATE KEY"},
		},
		{
			name:        "scalar PEM private key is omitted",
			raw:         "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
			wantContain: "<redacted unparseable config payload",
			wantForbid:  []string{"BEGIN PRIVATE KEY"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := redactConfigForLog([]byte(tc.raw))
			if tc.wantContain != "" && !strings.Contains(got, tc.wantContain) {
				t.Fatalf("redactConfigForLog() = %q, want substring %q", got, tc.wantContain)
			}
			for _, f := range tc.wantForbid {
				if strings.Contains(got, f) {
					t.Fatalf("redactConfigForLog() leaked %q in %q", f, got)
				}
			}
		})
	}
}

func TestIsCredentialRejectionErr(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil error", err: nil, want: false},
		{name: "context deadline exceeded", err: context.DeadlineExceeded, want: false},
		{name: "grpc deadline exceeded", err: status.Error(codes.DeadlineExceeded, "context deadline exceeded"), want: false},
		{name: "connection refused", err: status.Error(codes.Unavailable, "dial tcp 10.0.0.2:50000: connect: connection refused"), want: false},
		{name: "grpc handshake wrapper around EOF", err: status.Error(codes.Unavailable, `connection error: desc = "transport: authentication handshake failed: EOF"`), want: false},
		{name: "grpc handshake wrapper around connection reset", err: status.Error(codes.Unavailable, `connection error: desc = "transport: authentication handshake failed: read tcp 10.0.0.1:43210->10.0.0.2:50000: read: connection reset by peer"`), want: false},
		{name: "grpc handshake wrapper around io timeout", err: status.Error(codes.Unavailable, `connection error: desc = "transport: authentication handshake failed: read tcp 10.0.0.1:43210->10.0.0.2:50000: i/o timeout"`), want: false},
		{name: "grpc unauthenticated", err: status.Error(codes.Unauthenticated, "invalid client cert"), want: true},
		{name: "grpc permission denied", err: status.Error(codes.PermissionDenied, "not authorized"), want: true},
		{name: "x509 unknown authority", err: x509.UnknownAuthorityError{}, want: true},
		{name: "grpc tls handshake unknown authority", err: status.Error(codes.Unavailable, `connection error: desc = "transport: authentication handshake failed: tls: failed to verify certificate: x509: certificate signed by unknown authority"`), want: true},
		{name: "grpc tls handshake unknown CA alert", err: status.Error(codes.Unavailable, `connection error: desc = "transport: authentication handshake failed: remote error: tls: unknown certificate authority"`), want: true},
		{name: "tls bad certificate alert", err: errors.New("remote error: tls: bad certificate"), want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isCredentialRejectionErr(tc.err); got != tc.want {
				t.Fatalf("isCredentialRejectionErr(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}
