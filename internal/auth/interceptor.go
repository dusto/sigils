package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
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

// PrepareAuditEvent fills default timestamp and remote address fields on ev.
func PrepareAuditEvent(ctx context.Context, ev *store.AuditEvent) {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	if ev.RemoteAddr == "" {
		ev.RemoteAddr = RemoteAddrFromContext(ctx)
	}
}

// LogAuditEvent emits the structured slog entry for a persisted/committed audit event (S-0009 R3).
func LogAuditEvent(logger *slog.Logger, ev *store.AuditEvent) {
	if ev == nil {
		return
	}
	if logger == nil {
		logger = slog.Default()
	}
	logger.Info("audit",
		"action", ev.Action,
		"issuer", ev.Issuer,
		"subject", ev.Subject,
		"auth_method", ev.AuthMethod,
		"resource_type", ev.ResourceType,
		"resource_id", ev.ResourceID,
		"outcome", ev.Outcome,
		"remote_addr", ev.RemoteAddr,
	)
}

// PersistAuditEvent prepares and inserts ev into s without emitting a structured log yet.
// Call LogAuditEvent only after the governing store transaction commits.
func PersistAuditEvent(ctx context.Context, s store.Store, ev *store.AuditEvent) error {
	PrepareAuditEvent(ctx, ev)
	return s.InsertAuditEvent(ctx, ev)
}

// RecordAuditEvent persists ev using s and emits its structured audit log entry only after
// persistence succeeds (S-0009 R3).
func RecordAuditEvent(ctx context.Context, s store.Store, logger *slog.Logger, ev *store.AuditEvent) error {
	if logger == nil {
		logger = slog.Default()
	}
	if err := PersistAuditEvent(ctx, s, ev); err != nil {
		logger.Error("audit_persist_failed",
			"action", ev.Action,
			"issuer", ev.Issuer,
			"subject", ev.Subject,
			"auth_method", ev.AuthMethod,
			"resource_type", ev.ResourceType,
			"resource_id", ev.ResourceID,
			"intended_outcome", ev.Outcome,
			"remote_addr", ev.RemoteAddr,
			"error", err,
		)
		return err
	}
	LogAuditEvent(logger, ev)
	return nil
}

// Record implements AuditLogger.Record.
func (a *AuditLogger) Record(ctx context.Context, ev *store.AuditEvent) error {
	return a.RecordWithStore(ctx, a.store, ev)
}

// RecordWithStore persists ev via s and emits its structured audit log only after persistence succeeds.
func (a *AuditLogger) RecordWithStore(ctx context.Context, s store.Store, ev *store.AuditEvent) error {
	if s == nil {
		s = a.store
	}
	return RecordAuditEvent(ctx, s, a.logger, ev)
}

// NewConnectInterceptor enforces authentication, Protobuf-declared RBAC authorization,
// and audit logging across all ConnectRPC calls (S-0009 R1, R3, S-0012 R1..R4).
func NewConnectInterceptor(chain *Chain, authz *Authorizer, audit *AuditLogger) (connect.Interceptor, error) {
	if chain == nil {
		return nil, fmt.Errorf("auth interceptor requires a non-nil authenticator chain")
	}
	if authz == nil {
		return nil, fmt.Errorf("auth interceptor requires a non-nil authorizer")
	}
	if audit == nil {
		return nil, fmt.Errorf("auth interceptor requires a non-nil audit logger")
	}
	table := authz.rpcTable
	if table == nil {
		var err error
		table, err = loadSigilsV1RPCAuthTable()
		if err != nil {
			return nil, fmt.Errorf("load RPC auth options: %w", err)
		}
	}
	return &authInterceptor{
		chain:     chain,
		authz:     authz,
		audit:     audit,
		rpcTable:  table,
		procLocks: make(map[string]*sync.Mutex),
	}, nil
}

type authInterceptor struct {
	chain     *Chain
	authz     *Authorizer
	audit     *AuditLogger
	rpcTable  *rpcAuthTable
	procMu    sync.Mutex
	procLocks map[string]*sync.Mutex
}

// lockProcedure acquires a per-procedure mutex so transactional-audit RPCs (such as
// RotateMasterKey) execute strictly sequentially through DB commit, post-commit hooks,
// and ambiguous-commit reconciliation without risking out-of-order activation.
func (i *authInterceptor) lockProcedure(proc string) func() {
	i.procMu.Lock()
	mu, ok := i.procLocks[proc]
	if !ok {
		mu = &sync.Mutex{}
		i.procLocks[proc] = mu
	}
	i.procMu.Unlock()
	mu.Lock()
	return mu.Unlock
}

func (i *authInterceptor) defaultResourceType(proc string) string {
	if policy := i.rpcTable.lookup(proc); policy != nil {
		return policy.resourceType
	}
	return ""
}

func (i *authInterceptor) effectiveAuditPolicy(proc string, reqMsg any) sigilsv1.AuditPolicy {
	policy := i.rpcTable.lookup(proc)
	if policy == nil {
		// Fail closed for auditing on unknown procedures.
		return sigilsv1.AuditPolicy_AUDIT_POLICY_ALWAYS
	}
	if isConditionalMutation(policy, reqMsg) {
		return policy.condAuditPolicy
	}
	return policy.auditPolicy
}

// criticalHandlerError wraps a handler error returned inside a transactional-audit WithTx
// callback while preserving Unwrap() so storage backends (such as PostgreSQL SERIALIZABLE
// retry loops) still see retryable underlying errors like SQLSTATE 40001 / 40P01.
type criticalHandlerError struct {
	err error
}

func (e *criticalHandlerError) Error() string { return e.err.Error() }
func (e *criticalHandlerError) Unwrap() error { return e.err }

// WrapUnary implements authInterceptor.WrapUnary.
func (i *authInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		proc := req.Spec().Procedure
		if isPublicProcedure(proc) {
			return next(ctx, req)
		}

		policy := i.rpcTable.lookup(proc)
		defaultResType := ""
		if policy != nil {
			defaultResType = policy.resourceType
		}
		auditPolicy := i.effectiveAuditPolicy(proc, req.Any())
		isCritical := auditPolicy == sigilsv1.AuditPolicy_AUDIT_POLICY_SECURITY_CRITICAL
		resType, resID, reqDetail := extractAuditMetadata(defaultResType, req.Any(), nil)

		// Capture one atomic auth-and-policy snapshot for the entire RPC so authentication
		// and authorization can never evaluate against mismatched reload generations.
		authSnap := i.chain.snapshot()
		principal, err := authenticateWithState(ctx, authSnap, req.Header())
		if err != nil {
			detail := cloneAuditDetail(reqDetail)
			detail["error"] = "authentication failed"
			auditErr := i.audit.Record(ctx, &store.AuditEvent{
				Action:       proc,
				ResourceType: resType,
				ResourceID:   resID,
				Outcome:      "unauthenticated",
				Detail:       detail,
			})
			if auditErr != nil && isCritical {
				return nil, connect.NewError(connect.CodeInternal, auditErr)
			}
			return nil, connect.NewError(connect.CodeUnauthenticated, ErrUnauthenticated)
		}

		ctx = WithPrincipal(ctx, principal)
		if i.authz.isBoundTo(i.chain) && authSnap != nil {
			ctx = withStaticPoliciesSnapshot(ctx, authSnap.staticPolicies)
		}
		matchedRoles, err := i.authz.authorizeRPCRequestRoles(ctx, principal, proc, req.Any())
		if err != nil {
			detail := cloneAuditDetail(reqDetail)
			i.enrichAuditDetail(ctx, req.Any(), detail)
			detail["error"] = err.Error()
			auditErr := i.audit.Record(ctx, &store.AuditEvent{
				Issuer:       principal.Issuer,
				Subject:      principal.Subject,
				AuthMethod:   principal.AuthMethod,
				Action:       proc,
				ResourceType: resType,
				ResourceID:   resID,
				Outcome:      "denied",
				Detail:       detail,
			})
			if auditErr != nil && isCritical {
				return nil, connect.NewError(connect.CodeInternal, auditErr)
			}
			return nil, connect.NewError(connect.CodePermissionDenied, err)
		}
		ctx = WithAuthorizedRoles(ctx, matchedRoles)

		var (
			resp    connect.AnyResponse
			callErr error
		)

		// For security-critical DB mutations declared via transactional_audit in proto,
		// serialize per-procedure through DB commit and post-commit hooks so concurrent
		// rotations cannot activate keys out of order, and execute the handler + success
		// audit_events insert in the same store transaction (S-0012 R1, R4).
		if isCritical && requiresTransactionalAudit(policy, req.Any()) && i.audit.store != nil {
			unlock := i.lockProcedure(proc)
			var (
				attemptResp      connect.AnyResponse
				attemptAuditEv   *store.AuditEvent
				attemptHooks     *store.TxHooks
				attemptClosureOK bool
			)
			txErr := i.audit.store.WithTx(ctx, func(tx store.Store) error {
				// A WithTx retry only runs after the previous attempt was definitively rolled back
				// (e.g., SQLSTATE 40001/40P01). Always treat a retried attempt as a definite rollback
				// without querying the outer store pool while this new tx holds a pool connection.
				if attemptHooks != nil {
					attemptHooks.RunRollback()
				}
				attemptResp = nil
				attemptAuditEv = nil
				attemptClosureOK = false
				attemptHooks = store.NewTxHooks()

				txCtx := store.WithTxHooks(store.WithTxStore(ctx, tx), attemptHooks)
				r, err := next(txCtx, req)
				if err != nil {
					return &criticalHandlerError{err: err}
				}
				var respMsg any
				if r != nil {
					respMsg = r.Any()
				}
				txResType, txResID, detail := extractAuditMetadata(defaultResType, req.Any(), respMsg)
				i.enrichAuditDetailWithStore(txCtx, tx, req.Any(), detail)
				ev := &store.AuditEvent{
					Issuer:       principal.Issuer,
					Subject:      principal.Subject,
					AuthMethod:   principal.AuthMethod,
					Action:       proc,
					ResourceType: txResType,
					ResourceID:   txResID,
					Outcome:      "success",
					Detail:       detail,
				}
				if err := PersistAuditEvent(txCtx, tx, ev); err != nil {
					return err
				}
				attemptResp = r
				attemptAuditEv = ev
				attemptClosureOK = true
				return nil
			})
			if txErr == nil {
				// The database mutation and audit_events row have committed; emit the matching
				// structured audit log before running post-commit hooks so logs never disagree
				// with committed audit_events if a post-commit hook fails.
				LogAuditEvent(i.audit.logger, attemptAuditEv)
				var hookErr error
				if attemptHooks != nil {
					hookErr = attemptHooks.RunCommit()
				}
				unlock()
				if hookErr != nil {
					i.audit.logger.Error("post_commit_hook_failed",
						"action", proc,
						"issuer", principal.Issuer,
						"subject", principal.Subject,
						"resource_type", attemptAuditEv.ResourceType,
						"resource_id", attemptAuditEv.ResourceID,
						"error", hookErr,
					)
					return nil, connect.NewError(connect.CodeInternal, hookErr)
				}
				return attemptResp, nil
			}
			if attemptHooks != nil {
				if attemptClosureOK {
					// Commit outcome is ambiguous (e.g. connection dropped before commit ACK);
					// reconcile against persisted store state rather than blindly deleting staged artifacts.
					attemptHooks.RunAmbiguous()
				} else {
					attemptHooks.RunRollback()
				}
			}
			unlock()
			var hErr *criticalHandlerError
			if !errors.As(txErr, &hErr) {
				i.audit.logger.Error("audit_tx_failed",
					"action", proc,
					"issuer", principal.Issuer,
					"subject", principal.Subject,
					"resource_type", resType,
					"resource_id", resID,
					"error", txErr,
				)
				return nil, connect.NewError(connect.CodeInternal, txErr)
			}
			resp = nil
			callErr = hErr.err
		} else {
			resp, callErr = next(ctx, req)
		}

		shouldAudit := callErr != nil ||
			auditPolicy == sigilsv1.AuditPolicy_AUDIT_POLICY_ALWAYS ||
			isCritical
		if shouldAudit {
			var respMsg any
			if resp != nil {
				respMsg = resp.Any()
			}
			resType, resID, detail := extractAuditMetadata(defaultResType, req.Any(), respMsg)
			i.enrichAuditDetail(ctx, req.Any(), detail)
			outcome := "success"
			if callErr != nil {
				outcome = "error"
				if errors.Is(callErr, ErrPermissionDenied) || connect.CodeOf(callErr) == connect.CodePermissionDenied {
					outcome = "denied"
				}
				detail["error"] = callErr.Error()
			}
			auditErr := i.audit.Record(ctx, &store.AuditEvent{
				Issuer:       principal.Issuer,
				Subject:      principal.Subject,
				AuthMethod:   principal.AuthMethod,
				Action:       proc,
				ResourceType: resType,
				ResourceID:   resID,
				Outcome:      outcome,
				Detail:       detail,
			})
			// Fail closed on audit write failures for security-critical operations (S-0012 R4).
			if auditErr != nil && isCritical {
				return nil, connect.NewError(connect.CodeInternal, auditErr)
			}
		}
		return resp, callErr
	}
}

type auditStreamingConn struct {
	connect.StreamingHandlerConn
	resourceID string
}

func (c *auditStreamingConn) Receive(msg any) error {
	err := c.StreamingHandlerConn.Receive(msg)
	if err == nil && c.resourceID == "" {
		c.resourceID = extractIDFromMessage(msg)
	}
	return err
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
		defaultResType := i.defaultResourceType(proc)
		auditPolicy := i.effectiveAuditPolicy(proc, nil)
		isCritical := auditPolicy == sigilsv1.AuditPolicy_AUDIT_POLICY_SECURITY_CRITICAL

		authSnap := i.chain.snapshot()
		principal, err := authenticateWithState(ctx, authSnap, conn.RequestHeader())
		if err != nil {
			auditErr := i.audit.Record(ctx, &store.AuditEvent{
				Action:       proc,
				ResourceType: defaultResType,
				Outcome:      "unauthenticated",
				Detail:       map[string]any{"error": "authentication failed"},
			})
			if auditErr != nil && isCritical {
				return connect.NewError(connect.CodeInternal, auditErr)
			}
			return connect.NewError(connect.CodeUnauthenticated, ErrUnauthenticated)
		}
		ctx = WithPrincipal(ctx, principal)
		if i.authz.isBoundTo(i.chain) && authSnap != nil {
			ctx = withStaticPoliciesSnapshot(ctx, authSnap.staticPolicies)
		}
		matchedRoles, err := i.authz.authorizeRPCRequestRoles(ctx, principal, proc, nil)
		if err != nil {
			auditErr := i.audit.Record(ctx, &store.AuditEvent{
				Issuer:       principal.Issuer,
				Subject:      principal.Subject,
				AuthMethod:   principal.AuthMethod,
				Action:       proc,
				ResourceType: defaultResType,
				Outcome:      "denied",
				Detail:       map[string]any{"error": err.Error()},
			})
			if auditErr != nil && isCritical {
				return connect.NewError(connect.CodeInternal, auditErr)
			}
			return connect.NewError(connect.CodePermissionDenied, err)
		}
		ctx = WithAuthorizedRoles(ctx, matchedRoles)

		wrapped := &auditStreamingConn{StreamingHandlerConn: conn}
		callErr := next(ctx, wrapped)
		shouldAudit := callErr != nil ||
			auditPolicy == sigilsv1.AuditPolicy_AUDIT_POLICY_ALWAYS ||
			isCritical
		if shouldAudit {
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
				Issuer:       principal.Issuer,
				Subject:      principal.Subject,
				AuthMethod:   principal.AuthMethod,
				Action:       proc,
				ResourceType: defaultResType,
				ResourceID:   wrapped.resourceID,
				Outcome:      outcome,
				Detail:       detail,
			})
			if auditErr != nil && isCritical {
				return connect.NewError(connect.CodeInternal, auditErr)
			}
		}
		return callErr
	}
}

func isPublicProcedure(proc string) bool {
	return strings.HasPrefix(proc, "/grpc.health.v1.Health/") ||
		strings.HasPrefix(proc, "/grpc.reflection.")
}

func cloneAuditDetail(src map[string]any) map[string]any {
	dst := make(map[string]any, len(src)+1)
	maps.Copy(dst, src)
	return dst
}

// enrichAuditDetail resolves machine-derived cluster_id and role for RenderBootstrapConfig
// requests that specify only machine_id so the audit event always records full target context.
func (i *authInterceptor) enrichAuditDetail(ctx context.Context, reqMsg any, detail map[string]any) {
	if i.audit == nil {
		return
	}
	i.enrichAuditDetailWithStore(ctx, i.audit.store, reqMsg, detail)
}

func (i *authInterceptor) enrichAuditDetailWithStore(ctx context.Context, s store.Store, reqMsg any, detail map[string]any) {
	if s == nil || detail == nil {
		return
	}
	if m, ok := reqMsg.(*sigilsv1.RenderBootstrapConfigRequest); ok && m.GetMachineId() != "" {
		_, hasCluster := detail["cluster_id"]
		_, hasRole := detail["role"]
		if !hasCluster || !hasRole {
			if machine, err := s.GetMachine(ctx, m.GetMachineId()); err == nil {
				if !hasCluster && machine.ClusterID != nil && *machine.ClusterID != "" {
					detail["cluster_id"] = *machine.ClusterID
				}
				if !hasRole && machine.Role != "" {
					detail["role"] = machine.Role
				}
			}
		}
	}
}

// extractAuditMetadata derives ResourceType, ResourceID, and safe structured Detail fields
// (e.g. credential mint cluster_id, requested roles/groups, TTL) from ConnectRPC request and
// response messages without ever recording secret tokens, keys, or credential payloads (S-0009 R3, S-0012 R1).
func extractAuditMetadata(defaultResourceType string, reqMsg, respMsg any) (resourceType, resourceID string, detail map[string]any) {
	detail = map[string]any{}
	resourceType = defaultResourceType

	// Extract typed credential & state metadata first (S-0009 R3).
	switch m := reqMsg.(type) {
	case *sigilsv1.MintKubeconfigRequest:
		resourceType = "cluster"
		resourceID = m.GetClusterId()
		if m.GetClusterId() != "" {
			detail["cluster_id"] = m.GetClusterId()
		}
		groups := m.GetGroups()
		if len(groups) == 0 {
			groups = []string{"system:authenticated"}
		}
		detail["requested_groups"] = groups
		if m.GetTtl() != nil && m.GetTtl().AsDuration() > 0 {
			d := m.GetTtl().AsDuration()
			detail["requested_ttl"] = d.String()
			detail["requested_ttl_seconds"] = int64(d.Seconds())
		}
		detail["format"] = m.GetFormat().String()
	case *sigilsv1.MintTalosConfigRequest:
		resourceType = "cluster"
		resourceID = m.GetClusterId()
		if m.GetClusterId() != "" {
			detail["cluster_id"] = m.GetClusterId()
		}
		roles := m.GetRoles()
		if len(roles) == 0 {
			roles = []string{"os:reader"}
		}
		detail["requested_roles"] = roles
		if m.GetTtl() != nil && m.GetTtl().AsDuration() > 0 {
			d := m.GetTtl().AsDuration()
			detail["requested_ttl"] = d.String()
			detail["requested_ttl_seconds"] = int64(d.Seconds())
		}
		if len(m.GetEndpoints()) > 0 {
			detail["endpoints"] = m.GetEndpoints()
		}
	case *sigilsv1.GetKubeconfigRequest:
		resourceType = "cluster"
		resourceID = m.GetClusterId()
		if m.GetClusterId() != "" {
			detail["cluster_id"] = m.GetClusterId()
		}
		if m.GetNamespace() != "" {
			detail["namespace"] = m.GetNamespace()
		}
		if m.GetContextName() != "" {
			detail["context_name"] = m.GetContextName()
		}
	case *sigilsv1.UpsertClusterPolicyRequest:
		resourceType = "cluster_access_policy"
		if p := m.GetPolicy(); p != nil {
			resourceID = firstNonEmptyStr(p.GetId(), p.GetName())
		}
	case *sigilsv1.ImportStateRequest:
		resourceType = "state"
		detail["dry_run"] = m.GetDryRun()
		if m.GetChecksum() != "" {
			detail["checksum"] = m.GetChecksum()
		}
	case *sigilsv1.RenderBootstrapConfigRequest:
		if m.GetClusterId() != "" {
			detail["cluster_id"] = m.GetClusterId()
		}
		if m.GetRole() != "" {
			detail["role"] = m.GetRole()
		}
		if m.GetMachineId() != "" {
			resourceType = "machine"
			resourceID = m.GetMachineId()
			detail["machine_id"] = m.GetMachineId()
		} else {
			resourceType = "cluster"
			resourceID = m.GetClusterId()
		}
		detail["mark_bootstrap_applied"] = m.GetMarkBootstrapApplied()
	default:
		resourceID = extractIDFromMessage(reqMsg)
	}

	// Enrich with response identifiers (e.g. newly generated IDs, minted cert serials, key rotation IDs).
	switch r := respMsg.(type) {
	case *sigilsv1.MintKubeconfigResponse:
		if r.GetSerial() != "" {
			detail["serial"] = r.GetSerial()
		}
		if r.GetExpiresAt() != nil {
			detail["expires_at"] = r.GetExpiresAt().AsTime().UTC().Format(time.RFC3339)
		}
	case *sigilsv1.MintTalosConfigResponse:
		if r.GetSerial() != "" {
			detail["serial"] = r.GetSerial()
		}
		if r.GetExpiresAt() != nil {
			detail["expires_at"] = r.GetExpiresAt().AsTime().UTC().Format(time.RFC3339)
		}
	case *sigilsv1.RotateMasterKeyResponse:
		if r.GetNewKeyId() != "" {
			resourceID = r.GetNewKeyId()
			detail["new_key_id"] = r.GetNewKeyId()
		}
		detail["clusters_rewrapped"] = r.GetClustersRewrapped()
	case *sigilsv1.CreateClusterResponse:
		if r.GetCluster() != nil && r.GetCluster().GetId() != "" {
			resourceID = r.GetCluster().GetId()
		}
	case *sigilsv1.ImportClusterResponse:
		if r.GetCluster() != nil && r.GetCluster().GetId() != "" {
			resourceID = r.GetCluster().GetId()
		}
	case *sigilsv1.CreateMachineResponse:
		if r.GetMachine() != nil && r.GetMachine().GetId() != "" {
			resourceID = r.GetMachine().GetId()
		}
	case *sigilsv1.UpsertMachineResponse:
		if r.GetMachine() != nil && r.GetMachine().GetId() != "" {
			resourceID = r.GetMachine().GetId()
		}
	case *sigilsv1.CreatePoolResponse:
		if r.GetPool() != nil && r.GetPool().GetId() != "" {
			resourceID = r.GetPool().GetId()
		}
	case *sigilsv1.CreateTopologyNodeResponse:
		if r.GetNode() != nil && r.GetNode().GetId() != "" {
			resourceID = r.GetNode().GetId()
		}
	case *sigilsv1.EnsureTopologyPathResponse:
		if r.GetLeaf() != nil && r.GetLeaf().GetId() != "" {
			resourceID = r.GetLeaf().GetId()
		}
	case *sigilsv1.CreatePatchResponse:
		if r.GetPatch() != nil && r.GetPatch().GetId() != "" {
			resourceID = r.GetPatch().GetId()
		}
	case *sigilsv1.CreatePatchBindingResponse:
		if r.GetBinding() != nil && r.GetBinding().GetId() != "" {
			resourceID = r.GetBinding().GetId()
		}
	case *sigilsv1.CreateLabelRuleResponse:
		if r.GetRule() != nil && r.GetRule().GetId() != "" {
			resourceID = r.GetRule().GetId()
		}
	case *sigilsv1.CreateSchematicRuleResponse:
		if r.GetRule() != nil && r.GetRule().GetId() != "" {
			resourceID = r.GetRule().GetId()
		}
	case *sigilsv1.CreateServiceTokenResponse:
		if r.GetToken() != nil && r.GetToken().GetId() != "" {
			resourceID = r.GetToken().GetId()
		}
	case *sigilsv1.UpsertClusterPolicyResponse:
		if r.GetPolicy() != nil && r.GetPolicy().GetId() != "" {
			resourceID = r.GetPolicy().GetId()
		}
	default:
		if op := extractOperationFromResponse(respMsg); op != nil && op.GetId() != "" {
			resourceID = op.GetId()
		}
	}

	return resourceType, resourceID, detail
}

func extractIDFromMessage(msg any) string {
	if msg == nil {
		return ""
	}
	if x, ok := msg.(interface{ GetOperationId() string }); ok && x.GetOperationId() != "" {
		return x.GetOperationId()
	}
	if x, ok := msg.(interface{ GetId() string }); ok && x.GetId() != "" {
		return x.GetId()
	}
	if x, ok := msg.(interface{ GetMachineId() string }); ok && x.GetMachineId() != "" {
		return x.GetMachineId()
	}
	if x, ok := msg.(interface{ GetClusterId() string }); ok && x.GetClusterId() != "" {
		return x.GetClusterId()
	}
	if x, ok := msg.(interface{ GetPoolId() string }); ok && x.GetPoolId() != "" {
		return x.GetPoolId()
	}
	if x, ok := msg.(interface{ GetTopologyNodeId() string }); ok && x.GetTopologyNodeId() != "" {
		return x.GetTopologyNodeId()
	}
	if x, ok := msg.(interface{ GetName() string }); ok && x.GetName() != "" {
		return x.GetName()
	}
	return ""
}

func extractOperationFromResponse(msg any) *sigilsv1.Operation {
	if x, ok := msg.(interface{ GetOperation() *sigilsv1.Operation }); ok {
		return x.GetOperation()
	}
	return nil
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
