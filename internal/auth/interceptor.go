package auth

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"strings"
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

		resType, resID, reqDetail := extractAuditMetadata(proc, req.Any(), nil)

		principal, err := i.chain.Authenticate(ctx, req.Header())
		if err != nil {
			detail := cloneAuditDetail(reqDetail)
			detail["error"] = "authentication failed"
			_ = i.audit.Record(ctx, &store.AuditEvent{
				Action:       proc,
				ResourceType: resType,
				ResourceID:   resID,
				Outcome:      "unauthenticated",
				Detail:       detail,
			})
			return nil, connect.NewError(connect.CodeUnauthenticated, ErrUnauthenticated)
		}

		ctx = WithPrincipal(ctx, principal)
		if err := i.authz.AuthorizeRPCRequest(ctx, principal, proc, req.Any()); err != nil {
			detail := cloneAuditDetail(reqDetail)
			i.enrichAuditDetail(ctx, req.Any(), detail)
			detail["error"] = err.Error()
			_ = i.audit.Record(ctx, &store.AuditEvent{
				Issuer:       principal.Issuer,
				Subject:      principal.Subject,
				AuthMethod:   principal.AuthMethod,
				Action:       proc,
				ResourceType: resType,
				ResourceID:   resID,
				Outcome:      "denied",
				Detail:       detail,
			})
			return nil, connect.NewError(connect.CodePermissionDenied, err)
		}

		resp, callErr := next(ctx, req)
		if shouldAuditRequest(proc, req.Any()) || callErr != nil {
			var respMsg any
			if resp != nil {
				respMsg = resp.Any()
			}
			resType, resID, detail := extractAuditMetadata(proc, req.Any(), respMsg)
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

func shouldAuditRequest(proc string, reqMsg any) bool {
	return !isReadOnlyRequest(proc, reqMsg) || strings.HasSuffix(proc, "/GetKubeconfig")
}

func isSecurityCriticalProcedure(proc string) bool {
	for _, suffix := range []string{"/MintTalosConfig", "/MintKubeconfig", "/RotateMasterKey", "/ExportState", "/ImportState"} {
		if strings.HasSuffix(proc, suffix) {
			return true
		}
	}
	return false
}

func cloneAuditDetail(src map[string]any) map[string]any {
	dst := make(map[string]any, len(src)+1)
	maps.Copy(dst, src)
	return dst
}

// enrichAuditDetail resolves machine-derived cluster_id and role for RenderBootstrapConfig
// requests that specify only machine_id so the audit event always records full target context.
func (i *authInterceptor) enrichAuditDetail(ctx context.Context, reqMsg any, detail map[string]any) {
	if i.audit == nil || i.audit.store == nil || detail == nil {
		return
	}
	if m, ok := reqMsg.(*sigilsv1.RenderBootstrapConfigRequest); ok && m.GetMachineId() != "" {
		_, hasCluster := detail["cluster_id"]
		_, hasRole := detail["role"]
		if !hasCluster || !hasRole {
			if machine, err := i.audit.store.GetMachine(ctx, m.GetMachineId()); err == nil {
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
// response messages without ever recording secret tokens, keys, or credential payloads (S-0009 R3).
func extractAuditMetadata(proc string, reqMsg, respMsg any) (resourceType, resourceID string, detail map[string]any) {
	detail = map[string]any{}
	resourceType = resourceTypeForProcedure(proc)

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

func resourceTypeForProcedure(proc string) string {
	switch {
	case strings.Contains(proc, "CredentialService/"):
		return "cluster"
	case strings.Contains(proc, "ClusterService/"):
		return "cluster"
	case strings.Contains(proc, "MachineService/"):
		return "machine"
	case strings.Contains(proc, "MachinePoolService/"):
		return "machine_pool"
	case strings.Contains(proc, "TopologyService/"):
		return "topology_node"
	case strings.Contains(proc, "PatchService/") && strings.Contains(proc, "Binding"):
		return "patch_binding"
	case strings.Contains(proc, "PatchService/"):
		return "patch"
	case strings.Contains(proc, "LabelRuleService/"):
		return "label_rule"
	case strings.Contains(proc, "SchematicService/"):
		return "schematic_rule"
	case strings.Contains(proc, "ConfigService/"):
		return "config"
	case strings.Contains(proc, "StateService/"):
		return "state"
	case strings.Contains(proc, "OperationsService/"):
		return "operation"
	case strings.Contains(proc, "AuthService/") && strings.Contains(proc, "Token"):
		return "service_token"
	case strings.Contains(proc, "AuthService/") && strings.Contains(proc, "Policy"):
		return "cluster_access_policy"
	case strings.Contains(proc, "AuthService/"):
		return "auth"
	default:
		return ""
	}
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
