package auth

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"connectrpc.com/connect"

	"github.com/dusto/sigils/internal/store"
)

// AuditLogger writes structured logs and immutable audit_events records (S-0009 R3).
type AuditLogger struct {
	store  store.Store
	logger *slog.Logger
}

// NewAuditLogger constructs or handles NewAuditLogger.
func NewAuditLogger(s store.Store, logger *slog.Logger) *AuditLogger {
	if logger == nil {
		logger = slog.Default()
	}
	return &AuditLogger{store: s, logger: logger}
}

// Record implements AuditLogger.Record.
func (a *AuditLogger) Record(ctx context.Context, ev *store.AuditEvent) error {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	if ev.RemoteAddr == "" {
		ev.RemoteAddr = RemoteAddrFromContext(ctx)
	}
	a.logger.Info("audit",
		"action", ev.Action,
		"issuer", ev.Issuer,
		"subject", ev.Subject,
		"auth_method", ev.AuthMethod,
		"resource_type", ev.ResourceType,
		"resource_id", ev.ResourceID,
		"outcome", ev.Outcome,
		"remote_addr", ev.RemoteAddr,
	)
	return a.store.InsertAuditEvent(ctx, ev)
}

// NewConnectInterceptor enforces authentication, RBAC authorization, and audit logging across all ConnectRPC calls (S-0009 R1, R3).
func NewConnectInterceptor(chain *Chain, authz *Authorizer, audit *AuditLogger) connect.Interceptor {
	return &authInterceptor{chain: chain, authz: authz, audit: audit}
}

type authInterceptor struct {
	chain *Chain
	authz *Authorizer
	audit *AuditLogger
}

// WrapUnary implements authInterceptor.WrapUnary.
func (i *authInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		proc := req.Spec().Procedure
		if isPublicProcedure(proc) {
			return next(ctx, req)
		}

		principal, err := i.chain.Authenticate(ctx, req.Header())
		if err != nil {
			_ = i.audit.Record(ctx, &store.AuditEvent{
				Action:  proc,
				Outcome: "unauthenticated",
				Detail:  map[string]any{"error": "authentication failed"},
			})
			return nil, connect.NewError(connect.CodeUnauthenticated, ErrUnauthenticated)
		}

		ctx = WithPrincipal(ctx, principal)
		if err := i.authz.AuthorizeRPC(ctx, principal, proc); err != nil {
			_ = i.audit.Record(ctx, &store.AuditEvent{
				Issuer:     principal.Issuer,
				Subject:    principal.Subject,
				AuthMethod: principal.AuthMethod,
				Action:     proc,
				Outcome:    "denied",
				Detail:     map[string]any{"error": err.Error()},
			})
			return nil, connect.NewError(connect.CodePermissionDenied, err)
		}

		resp, callErr := next(ctx, req)
		if shouldAuditProcedure(proc) || callErr != nil {
			outcome := "success"
			detail := map[string]any{}
			if callErr != nil {
				outcome = "error"
				if errors.Is(callErr, ErrPermissionDenied) || connect.CodeOf(callErr) == connect.CodePermissionDenied {
					outcome = "denied"
				}
				detail["error"] = callErr.Error()
			}
			auditErr := i.audit.Record(ctx, &store.AuditEvent{
				Issuer:     principal.Issuer,
				Subject:    principal.Subject,
				AuthMethod: principal.AuthMethod,
				Action:     proc,
				Outcome:    outcome,
				Detail:     detail,
			})
			// Fail closed on audit write failures for security-critical operations.
			if auditErr != nil && isSecurityCriticalProcedure(proc) {
				return nil, connect.NewError(connect.CodeInternal, auditErr)
			}
		}
		return resp, callErr
	}
}

// WrapStreamingClient implements authInterceptor.WrapStreamingClient.
func (i *authInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

// WrapStreamingHandler implements authInterceptor.WrapStreamingHandler.
func (i *authInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		proc := conn.Spec().Procedure
		if isPublicProcedure(proc) {
			return next(ctx, conn)
		}
		principal, err := i.chain.Authenticate(ctx, conn.RequestHeader())
		if err != nil {
			_ = i.audit.Record(ctx, &store.AuditEvent{Action: proc, Outcome: "unauthenticated"})
			return connect.NewError(connect.CodeUnauthenticated, ErrUnauthenticated)
		}
		ctx = WithPrincipal(ctx, principal)
		if err := i.authz.AuthorizeRPC(ctx, principal, proc); err != nil {
			_ = i.audit.Record(ctx, &store.AuditEvent{
				Issuer: principal.Issuer, Subject: principal.Subject, AuthMethod: principal.AuthMethod,
				Action: proc, Outcome: "denied",
			})
			return connect.NewError(connect.CodePermissionDenied, err)
		}
		return next(ctx, conn)
	}
}

func isPublicProcedure(proc string) bool {
	return strings.HasPrefix(proc, "/grpc.health.v1.Health/") ||
		strings.HasPrefix(proc, "/grpc.reflection.")
}

func shouldAuditProcedure(proc string) bool {
	return !isReadOnlyProcedure(proc) || strings.HasSuffix(proc, "/GetKubeconfig")
}

func isSecurityCriticalProcedure(proc string) bool {
	for _, suffix := range []string{"/MintTalosConfig", "/MintKubeconfig", "/RotateMasterKey", "/ExportState", "/ImportState"} {
		if strings.HasSuffix(proc, suffix) {
			return true
		}
	}
	return false
}
