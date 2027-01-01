package api

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/internal/auth"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
)

// AuthHandler implements sigilsv1connect.AuthServiceHandler (S-0009 R1..R3).
type AuthHandler struct {
	store store.Store
}

// NewAuthHandler constructs or handles NewAuthHandler.
func NewAuthHandler(s store.Store) *AuthHandler { return &AuthHandler{store: s} }

// WhoAmI implements AuthHandler.WhoAmI.
func (h *AuthHandler) WhoAmI(ctx context.Context, _ *connect.Request[sigilsv1.WhoAmIRequest]) (*connect.Response[sigilsv1.WhoAmIResponse], error) {
	p, ok := auth.PrincipalFromContext(ctx)
	if !ok {
		return nil, connect.NewError(connect.CodeUnauthenticated, auth.ErrUnauthenticated)
	}
	return connect.NewResponse(&sigilsv1.WhoAmIResponse{
		Principal: &sigilsv1.Principal{
			Issuer:     p.Issuer,
			Subject:    p.Subject,
			Email:      p.Email,
			Groups:     p.Groups,
			Roles:      p.Roles,
			AuthMethod: p.AuthMethod,
		},
	}), nil
}

// CreateServiceToken implements AuthHandler.CreateServiceToken.
func (h *AuthHandler) CreateServiceToken(ctx context.Context, req *connect.Request[sigilsv1.CreateServiceTokenRequest]) (*connect.Response[sigilsv1.CreateServiceTokenResponse], error) {
	rawTok, prefix, hash, err := auth.GenerateServiceToken()
	if err != nil {
		return nil, toConnectErr(err)
	}
	createdBy := ""
	if p, ok := auth.PrincipalFromContext(ctx); ok {
		createdBy = p.Subject
	}
	var expiresAt *time.Time
	if req.Msg.GetExpiresAt() != nil {
		t := req.Msg.GetExpiresAt().AsTime().UTC()
		expiresAt = &t
	}
	tok := &store.ServiceToken{
		Name:      req.Msg.GetName(),
		Prefix:    prefix,
		TokenHash: hash,
		Subject:   req.Msg.GetSubject(),
		Groups:    req.Msg.GetGroups(),
		Roles:     req.Msg.GetRoles(),
		ExpiresAt: expiresAt,
		CreatedBy: createdBy,
	}
	if err := store.FromContext(ctx, h.store).CreateServiceToken(ctx, tok); err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.CreateServiceTokenResponse{
		Token:    protoServiceToken(tok),
		RawToken: rawTok,
	}), nil
}

// ListServiceTokens implements AuthHandler.ListServiceTokens.
func (h *AuthHandler) ListServiceTokens(ctx context.Context, _ *connect.Request[sigilsv1.ListServiceTokensRequest]) (*connect.Response[sigilsv1.ListServiceTokensResponse], error) {
	tokens, err := h.store.ListServiceTokens(ctx)
	if err != nil {
		return nil, toConnectErr(err)
	}
	resp := &sigilsv1.ListServiceTokensResponse{}
	for _, t := range tokens {
		resp.Tokens = append(resp.Tokens, protoServiceToken(t))
	}
	return connect.NewResponse(resp), nil
}

// RevokeServiceToken implements AuthHandler.RevokeServiceToken.
func (h *AuthHandler) RevokeServiceToken(ctx context.Context, req *connect.Request[sigilsv1.RevokeServiceTokenRequest]) (*connect.Response[sigilsv1.RevokeServiceTokenResponse], error) {
	if err := store.FromContext(ctx, h.store).RevokeServiceToken(ctx, req.Msg.GetId()); err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.RevokeServiceTokenResponse{}), nil
}

// UpsertClusterPolicy implements AuthHandler.UpsertClusterPolicy.
func (h *AuthHandler) UpsertClusterPolicy(ctx context.Context, req *connect.Request[sigilsv1.UpsertClusterPolicyRequest]) (*connect.Response[sigilsv1.UpsertClusterPolicyResponse], error) {
	in := req.Msg.GetPolicy()
	if in == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("policy is required"))
	}
	pol := &store.ClusterAccessPolicy{
		ID:                 in.GetId(),
		Name:               in.GetName(),
		Issuer:             in.GetIssuer(),
		Subject:            in.GetSubject(),
		GroupName:          in.GetGroupName(),
		ClusterIDPattern:   in.GetClusterIdPattern(),
		ManagementRoles:    in.GetManagementRoles(),
		AllowedTalosRoles:  in.GetAllowedTalosRoles(),
		AllowedK8sGroups:   in.GetAllowedK8SGroups(),
		MaxTalosTTLSeconds: in.GetMaxTalosTtlSeconds(),
		MaxK8sTTLSeconds:   in.GetMaxK8STtlSeconds(),
	}
	if err := store.FromContext(ctx, h.store).UpsertClusterAccessPolicy(ctx, pol); err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.UpsertClusterPolicyResponse{Policy: protoClusterPolicy(pol)}), nil
}

// ListClusterPolicies implements AuthHandler.ListClusterPolicies.
func (h *AuthHandler) ListClusterPolicies(ctx context.Context, _ *connect.Request[sigilsv1.ListClusterPoliciesRequest]) (*connect.Response[sigilsv1.ListClusterPoliciesResponse], error) {
	policies, err := h.store.ListClusterAccessPolicies(ctx)
	if err != nil {
		return nil, toConnectErr(err)
	}
	resp := &sigilsv1.ListClusterPoliciesResponse{}
	for _, pol := range policies {
		resp.Policies = append(resp.Policies, protoClusterPolicy(pol))
	}
	return connect.NewResponse(resp), nil
}

// DeleteClusterPolicy implements AuthHandler.DeleteClusterPolicy.
func (h *AuthHandler) DeleteClusterPolicy(ctx context.Context, req *connect.Request[sigilsv1.DeleteClusterPolicyRequest]) (*connect.Response[sigilsv1.DeleteClusterPolicyResponse], error) {
	if err := store.FromContext(ctx, h.store).DeleteClusterAccessPolicy(ctx, req.Msg.GetId()); err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.DeleteClusterPolicyResponse{}), nil
}

// ListAuditEvents implements AuthHandler.ListAuditEvents.
func (h *AuthHandler) ListAuditEvents(ctx context.Context, req *connect.Request[sigilsv1.ListAuditEventsRequest]) (*connect.Response[sigilsv1.ListAuditEventsResponse], error) {
	events, err := h.store.ListAuditEvents(ctx, store.AuditFilter{
		Action:  req.Msg.GetAction(),
		Subject: req.Msg.GetSubject(),
		Outcome: req.Msg.GetOutcome(),
		Limit:   int(req.Msg.GetLimit()),
	})
	if err != nil {
		return nil, toConnectErr(err)
	}
	resp := &sigilsv1.ListAuditEventsResponse{}
	for _, ev := range events {
		resp.Events = append(resp.Events, &sigilsv1.AuditEvent{
			Id:           ev.ID,
			Timestamp:    timestamppb.New(ev.Timestamp),
			Issuer:       ev.Issuer,
			Subject:      ev.Subject,
			AuthMethod:   ev.AuthMethod,
			Action:       ev.Action,
			ResourceType: ev.ResourceType,
			ResourceId:   ev.ResourceID,
			Outcome:      ev.Outcome,
			DetailJson:   marshalJSONStr(ev.Detail),
			RemoteAddr:   ev.RemoteAddr,
		})
	}
	return connect.NewResponse(resp), nil
}

// CredentialHandler implements sigilsv1connect.CredentialServiceHandler (S-0002 R4, S-0009 R2, S-0013 R3).
type CredentialHandler struct {
	store                 store.Store
	km                    sigilscrypto.KeyManager
	signer                sigilscrypto.CertSigner
	authz                 *auth.Authorizer
	defaultKubeconfigAuth atomic.Pointer[store.KubeconfigAuthConfig]
}

// NewCredentialHandler constructs or handles NewCredentialHandler.
func NewCredentialHandler(
	s store.Store,
	km sigilscrypto.KeyManager,
	signer sigilscrypto.CertSigner,
	authz *auth.Authorizer,
	defaultKubeconfigAuth *store.KubeconfigAuthConfig,
) *CredentialHandler {
	if signer == nil {
		signer = sigilscrypto.NewDefaultCertSigner()
	}
	h := &CredentialHandler{
		store:  s,
		km:     km,
		signer: signer,
		authz:  authz,
	}
	h.SetDefaultKubeconfigAuth(defaultKubeconfigAuth)
	return h
}

// SetDefaultKubeconfigAuth atomically replaces the server-level default kubeconfig auth config (S-0013 R3).
func (h *CredentialHandler) SetDefaultKubeconfigAuth(cfg *store.KubeconfigAuthConfig) {
	if h == nil {
		return
	}
	if cfg == nil {
		h.defaultKubeconfigAuth.Store(nil)
		return
	}
	cp := *cfg
	h.defaultKubeconfigAuth.Store(&cp)
}

// RenderAccessFromAuthorizer adapts auth.Authorizer into a ConfigHandler RenderAccessFunc (S-0008 R3).
func RenderAccessFromAuthorizer(authz *auth.Authorizer) RenderAccessFunc {
	return func(ctx context.Context, clusterID, machineRole string) (bool, error) {
		p, ok := auth.PrincipalFromContext(ctx)
		if !ok || p == nil {
			return true, connect.NewError(connect.CodeUnauthenticated, auth.ErrUnauthenticated)
		}
		if authz == nil {
			return true, connect.NewError(connect.CodePermissionDenied, auth.ErrPermissionDenied)
		}
		redact, err := authz.AuthorizeConfigRender(ctx, p, clusterID, machineRole)
		if err != nil {
			if errors.Is(err, auth.ErrUnauthenticated) {
				return true, connect.NewError(connect.CodeUnauthenticated, err)
			}
			return true, connect.NewError(connect.CodePermissionDenied, err)
		}
		return redact, nil
	}
}

// OpAccessFromAuthorizer adapts auth.Authorizer into an OperationsHandler OpAccessFunc
// so operation reads and progress callbacks (including MOVE_MACHINE membership commits)
// are strictly bound to the assigned executor identity and authorized clusters, reading
// policies through the active transaction store s (S-0008 R3, S-0009 R1).
func OpAccessFromAuthorizer(authz *auth.Authorizer) OpAccessFunc {
	return func(ctx context.Context, s store.Store, op *store.Operation, action string) error {
		p, ok := auth.PrincipalFromContext(ctx)
		if !ok || p == nil {
			return connect.NewError(connect.CodeUnauthenticated, auth.ErrUnauthenticated)
		}
		if authz == nil {
			return connect.NewError(connect.CodePermissionDenied, auth.ErrPermissionDenied)
		}
		if err := authz.WithStore(s).AuthorizeOperationAccess(ctx, p, op, action); err != nil {
			if errors.Is(err, auth.ErrUnauthenticated) {
				return connect.NewError(connect.CodeUnauthenticated, err)
			}
			return connect.NewError(connect.CodePermissionDenied, err)
		}
		return nil
	}
}

// GetKubeconfig renders cluster-configured OIDC/exec kubeconfig YAML using only the public K8s CA (S-0009 R2).
func (h *CredentialHandler) GetKubeconfig(ctx context.Context, req *connect.Request[sigilsv1.GetKubeconfigRequest]) (*connect.Response[sigilsv1.GetKubeconfigResponse], error) {
	if p, ok := auth.PrincipalFromContext(ctx); !ok || p == nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, auth.ErrUnauthenticated)
	}
	cluster, err := h.lookupCluster(ctx, req.Msg.GetClusterId())
	if err != nil {
		return nil, toConnectErr(err)
	}
	bundle, err := talos.OpenSecretsBundle(ctx, h.km, cluster)
	if err != nil {
		return nil, toConnectErr(err)
	}
	if bundle.Certs == nil || bundle.Certs.K8s == nil {
		return nil, connect.NewError(connect.CodeInternal, errors.New("cluster missing Kubernetes CA certificate"))
	}
	yamlBytes, err := talos.BuildOIDCKubeconfig(
		bundle.Certs.K8s.Crt,
		cluster,
		h.defaultKubeconfigAuth.Load(),
		req.Msg.GetContextName(),
		req.Msg.GetNamespace(),
	)
	if err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.GetKubeconfigResponse{KubeconfigYaml: yamlBytes}), nil
}

// MintTalosConfig implements CredentialHandler.MintTalosConfig.
func (h *CredentialHandler) MintTalosConfig(ctx context.Context, req *connect.Request[sigilsv1.MintTalosConfigRequest]) (*connect.Response[sigilsv1.MintTalosConfigResponse], error) {
	p, ok := auth.PrincipalFromContext(ctx)
	if !ok || p == nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, auth.ErrUnauthenticated)
	}
	if h.authz == nil {
		return nil, connect.NewError(connect.CodePermissionDenied, auth.ErrPermissionDenied)
	}
	cluster, err := h.lookupCluster(ctx, req.Msg.GetClusterId())
	if err != nil {
		return nil, toConnectErr(err)
	}
	ttl := sigilscrypto.DefaultHumanCertTTL
	if req.Msg.GetTtl() != nil && req.Msg.GetTtl().AsDuration() > 0 {
		ttl = req.Msg.GetTtl().AsDuration()
	}
	roles := req.Msg.GetRoles()
	if len(roles) == 0 {
		roles = []string{"os:reader"}
	}
	subject := p.Subject
	if p.Email != "" {
		subject = p.Email
	}
	maxTTL, err := h.authz.AuthorizeCredentialMint(ctx, p, cluster.ID, "talos", roles, ttl)
	if err != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, err)
	}

	bundle, err := talos.OpenSecretsBundle(ctx, h.km, cluster)
	if err != nil {
		return nil, toConnectErr(err)
	}
	res, err := talos.MintTalosConfig(ctx, h.signer, bundle, cluster.Name, req.Msg.GetEndpoints(), subject, roles, ttl, maxTTL)
	if err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.MintTalosConfigResponse{
		TalosconfigYaml: res.YAML,
		Serial:          res.Serial,
		ExpiresAt:       timestamppb.New(res.ExpiresAt),
	}), nil
}

// MintKubeconfig implements CredentialHandler.MintKubeconfig.
func (h *CredentialHandler) MintKubeconfig(ctx context.Context, req *connect.Request[sigilsv1.MintKubeconfigRequest]) (*connect.Response[sigilsv1.MintKubeconfigResponse], error) {
	p, ok := auth.PrincipalFromContext(ctx)
	if !ok || p == nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, auth.ErrUnauthenticated)
	}
	if h.authz == nil {
		return nil, connect.NewError(connect.CodePermissionDenied, auth.ErrPermissionDenied)
	}
	cluster, err := h.lookupCluster(ctx, req.Msg.GetClusterId())
	if err != nil {
		return nil, toConnectErr(err)
	}
	ttl := sigilscrypto.DefaultHumanCertTTL
	if req.Msg.GetTtl() != nil && req.Msg.GetTtl().AsDuration() > 0 {
		ttl = req.Msg.GetTtl().AsDuration()
	}
	groups := req.Msg.GetGroups()
	if len(groups) == 0 {
		groups = []string{"system:authenticated"}
	}
	subject := p.Subject
	if p.Email != "" {
		subject = p.Email
	}
	maxTTL, err := h.authz.AuthorizeCredentialMint(ctx, p, cluster.ID, "k8s", groups, ttl)
	if err != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, err)
	}

	bundle, err := talos.OpenSecretsBundle(ctx, h.km, cluster)
	if err != nil {
		return nil, toConnectErr(err)
	}
	format := talos.KubeconfigFormatYAML
	pbFmt := sigilsv1.KubeconfigFormat_KUBECONFIG_FORMAT_YAML
	if req.Msg.GetFormat() == sigilsv1.KubeconfigFormat_KUBECONFIG_FORMAT_EXEC_CREDENTIAL {
		format = talos.KubeconfigFormatExecCredential
		pbFmt = sigilsv1.KubeconfigFormat_KUBECONFIG_FORMAT_EXEC_CREDENTIAL
	}
	res, err := talos.MintKubeconfig(ctx, h.signer, bundle, cluster, subject, groups, ttl, maxTTL, format)
	if err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.MintKubeconfigResponse{
		Data:      res.Data,
		Format:    pbFmt,
		Serial:    res.Serial,
		ExpiresAt: timestamppb.New(res.ExpiresAt),
	}), nil
}

func (h *CredentialHandler) lookupCluster(ctx context.Context, idOrName string) (*store.Cluster, error) {
	c, err := h.store.GetCluster(ctx, idOrName)
	if err == nil {
		return c, nil
	}
	return h.store.GetClusterByName(ctx, idOrName)
}

func protoServiceToken(t *store.ServiceToken) *sigilsv1.ServiceToken {
	pb := &sigilsv1.ServiceToken{
		Id:        t.ID,
		Name:      t.Name,
		Prefix:    t.Prefix,
		Subject:   t.Subject,
		Groups:    t.Groups,
		Roles:     t.Roles,
		CreatedBy: t.CreatedBy,
		CreatedAt: timestamppb.New(t.CreatedAt),
	}
	if t.ExpiresAt != nil {
		pb.ExpiresAt = timestamppb.New(*t.ExpiresAt)
	}
	if t.RevokedAt != nil {
		pb.RevokedAt = timestamppb.New(*t.RevokedAt)
	}
	return pb
}

func protoClusterPolicy(p *store.ClusterAccessPolicy) *sigilsv1.ClusterAccessPolicy {
	return &sigilsv1.ClusterAccessPolicy{
		Id:                 p.ID,
		Name:               p.Name,
		Issuer:             p.Issuer,
		Subject:            p.Subject,
		GroupName:          p.GroupName,
		ClusterIdPattern:   p.ClusterIDPattern,
		ManagementRoles:    p.ManagementRoles,
		AllowedTalosRoles:  p.AllowedTalosRoles,
		AllowedK8SGroups:   p.AllowedK8sGroups,
		MaxTalosTtlSeconds: p.MaxTalosTTLSeconds,
		MaxK8STtlSeconds:   p.MaxK8sTTLSeconds,
		CreatedAt:          timestamppb.New(p.CreatedAt),
		UpdatedAt:          timestamppb.New(p.UpdatedAt),
	}
}
