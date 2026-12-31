package auth

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/dusto/sigils/internal/store"
)

// Authorizer enforces RBAC and per-cluster credential minting policies (S-0008 R3, S-0009 R1, R2, S-0012 R1..R3, S-0013 R3).
type Authorizer struct {
	store          store.Store
	staticPolicies *atomic.Pointer[[]store.ClusterAccessPolicy]
	boundChain     *atomic.Pointer[Chain]
	rpcTable       *rpcAuthTable
}

// NewAuthorizer constructs an Authorizer and validates all sigils.v1 RPC auth options once (S-0012 R2).
func NewAuthorizer(s store.Store, staticPolicies []store.ClusterAccessPolicy) (*Authorizer, error) {
	table, err := loadSigilsV1RPCAuthTable()
	if err != nil {
		return nil, fmt.Errorf("load RPC auth options: %w", err)
	}
	polPtr := &atomic.Pointer[[]store.ClusterAccessPolicy]{}
	cp := append([]store.ClusterAccessPolicy(nil), staticPolicies...)
	polPtr.Store(&cp)
	return &Authorizer{
		store:          s,
		staticPolicies: polPtr,
		boundChain:     &atomic.Pointer[Chain]{},
		rpcTable:       table,
	}, nil
}

// BindChain links this Authorizer to chain so every RPC captures one atomic
// authentication-and-policy snapshot across hot-reloads (S-0013 R3).
func (a *Authorizer) BindChain(chain *Chain) {
	if a == nil || a.boundChain == nil || chain == nil {
		return
	}
	if st := chain.snapshot(); st != nil && len(st.staticPolicies) == 0 && a.staticPolicies != nil {
		if existing := a.staticPolicies.Load(); existing != nil && len(*existing) > 0 {
			chain.setStaticPolicies(*existing)
		}
	}
	a.boundChain.Store(chain)
}

func (a *Authorizer) isBoundTo(chain *Chain) bool {
	if a == nil || a.boundChain == nil || chain == nil {
		return false
	}
	return a.boundChain.Load() == chain
}

// SetStaticPolicies atomically replaces declarative static policies across this Authorizer
// and any shallow copies created via WithStore (S-0013 R3).
func (a *Authorizer) SetStaticPolicies(staticPolicies []store.ClusterAccessPolicy) {
	if a == nil {
		return
	}
	cp := append([]store.ClusterAccessPolicy(nil), staticPolicies...)
	if a.boundChain != nil {
		if c := a.boundChain.Load(); c != nil {
			c.setStaticPolicies(cp)
		}
	}
	if a.staticPolicies != nil {
		a.staticPolicies.Store(&cp)
	}
}

// WithStore returns a shallow copy of Authorizer that reads policies from s
// (such as an active transaction store inside WithTx) instead of acquiring a
// second connection from the outer pool.
func (a *Authorizer) WithStore(s store.Store) *Authorizer {
	if s == nil {
		return a
	}
	return &Authorizer{
		store:          s,
		staticPolicies: a.staticPolicies,
		boundChain:     a.boundChain,
		rpcTable:       a.rpcTable,
	}
}

func (a *Authorizer) allPolicies(ctx context.Context) ([]store.ClusterAccessPolicy, error) {
	var out []store.ClusterAccessPolicy
	if snapPolicies, ok := staticPoliciesFromContext(ctx); ok {
		out = append(out, snapPolicies...)
	} else if a.boundChain != nil && a.boundChain.Load() != nil {
		if st := a.boundChain.Load().snapshot(); st != nil {
			out = append(out, st.staticPolicies...)
		}
	} else if a.staticPolicies != nil {
		if staticPtr := a.staticPolicies.Load(); staticPtr != nil {
			out = append(out, (*staticPtr)...)
		}
	}
	dbPolicies, err := a.store.ListClusterAccessPolicies(ctx)
	if err != nil {
		return nil, err
	}
	for _, p := range dbPolicies {
		out = append(out, *p)
	}
	return out, nil
}

func (a *Authorizer) matchingPolicies(ctx context.Context, p *Principal, clusterID string) ([]store.ClusterAccessPolicy, error) {
	all, err := a.allPolicies(ctx)
	if err != nil {
		return nil, err
	}
	var matched []store.ClusterAccessPolicy
	for _, pol := range all {
		if pol.Issuer != "" && pol.Issuer != "*" && pol.Issuer != p.Issuer {
			continue
		}
		if pol.Subject != "" && pol.Subject != p.Subject && pol.Subject != p.Email {
			continue
		}
		if pol.GroupName != "" && !slices.Contains(p.Groups, pol.GroupName) {
			continue
		}
		if clusterID != "" {
			if pol.ClusterIDPattern == "" {
				continue
			}
			if pol.ClusterIDPattern != "*" {
				ok, _ := path.Match(pol.ClusterIDPattern, clusterID)
				if !ok && pol.ClusterIDPattern != clusterID {
					continue
				}
			}
		}
		matched = append(matched, pol)
	}
	return matched, nil
}

func (a *Authorizer) effectiveRoles(ctx context.Context, p *Principal) ([]string, error) {
	roleSet := make(map[string]struct{})
	for _, r := range p.Roles {
		roleSet[r] = struct{}{}
	}
	// Built-in group-to-role mapping for convenience (e.g. mTLS O=executor-worker).
	for _, g := range p.Groups {
		switch g {
		case "admin", "operator", "viewer", "executor-worker":
			roleSet[g] = struct{}{}
		}
	}
	policies, err := a.matchingPolicies(ctx, p, "")
	if err != nil {
		return nil, err
	}
	for _, pol := range policies {
		for _, r := range pol.ManagementRoles {
			roleSet[r] = struct{}{}
		}
	}
	out := make([]string, 0, len(roleSet))
	for r := range roleSet {
		out = append(out, r)
	}
	return out, nil
}

// AuthorizeRPC checks whether principal is permitted to call the given ConnectRPC procedure.
func (a *Authorizer) AuthorizeRPC(ctx context.Context, p *Principal, procedure string) error {
	return a.AuthorizeRPCRequest(ctx, p, procedure, nil)
}

// AuthorizeRPCRequest checks whether principal is permitted to call the given ConnectRPC
// procedure with the supplied request message using the Protobuf-declared sigils.v1.rpc_auth
// method options, failing closed on any unannotated or unknown procedure (S-0008 R3, S-0009 R1, S-0012 R1..R3).
func (a *Authorizer) AuthorizeRPCRequest(ctx context.Context, p *Principal, procedure string, reqMsg any) error {
	_, err := a.authorizeRPCRequestRoles(ctx, p, procedure, reqMsg)
	return err
}

func (a *Authorizer) authorizeRPCRequestRoles(ctx context.Context, p *Principal, procedure string, reqMsg any) ([]string, error) {
	if p == nil {
		return nil, ErrUnauthenticated
	}
	policy := a.rpcTable.lookup(procedure)
	if policy == nil {
		return nil, fmt.Errorf("%w: procedure %s has no declared authorization policy", ErrPermissionDenied, procedure)
	}

	condMut := isConditionalMutation(policy, reqMsg)
	if !condMut && policy.allowAnyAuthenticated {
		return nil, nil
	}

	roles, err := a.effectiveRoles(ctx, p)
	if err != nil {
		return nil, err
	}

	allowed := policy.allowedRoles
	if condMut {
		allowed = policy.condAllowedRoles
	}
	var matched []string
	for _, r := range roles {
		if _, ok := allowed[r]; ok {
			matched = append(matched, r)
		}
	}
	if len(matched) > 0 {
		return matched, nil
	}

	return nil, fmt.Errorf("%w: principal %q (roles %v) is not permitted to invoke %s", ErrPermissionDenied, p.Subject, roles, procedure)
}

// scopedEffectiveRoles returns the principal's effective roles intersected with the roles
// permitted by the active RPC policy (when invoked through the auth interceptor), so
// combined-role principals cannot exercise roles disallowed on the invoked RPC.
func (a *Authorizer) scopedEffectiveRoles(ctx context.Context, p *Principal) ([]string, error) {
	roles, err := a.effectiveRoles(ctx, p)
	if err != nil {
		return nil, err
	}
	rpcRoles, ok := AuthorizedRolesFromContext(ctx)
	if !ok {
		return roles, nil
	}
	scoped := make([]string, 0, len(roles))
	for _, r := range roles {
		if slices.Contains(rpcRoles, r) {
			scoped = append(scoped, r)
		}
	}
	return scoped, nil
}

// AuthorizeConfigRender determines whether principal may retrieve rendered Talos YAML for a machine
// and whether sensitive secret material (CA private keys, cluster tokens) must be redacted (S-0008 R3).
func (a *Authorizer) AuthorizeConfigRender(ctx context.Context, p *Principal, clusterID, machineRole string) (redact bool, err error) {
	if p == nil {
		return true, ErrUnauthenticated
	}
	roles, err := a.scopedEffectiveRoles(ctx, p)
	if err != nil {
		return true, err
	}
	if slices.Contains(roles, "admin") {
		return false, nil
	}
	if slices.Contains(roles, "operator") {
		// Operators may inspect worker configs, while control-plane secrets remain redacted outside the trusted provisioning path.
		return machineRole == "controlplane", nil
	}
	if slices.Contains(roles, "executor-worker") {
		// Control-plane configs contain issuing CA private keys and MUST stay inside the trusted provisioning path (S-0008 R3).
		if machineRole == "controlplane" {
			return true, fmt.Errorf("%w: control-plane machine configs contain issuing CA private keys and cannot be retrieved by external executors", ErrPermissionDenied)
		}
		if clusterID == "" {
			return true, fmt.Errorf("%w: target cluster is required for executor-worker config render", ErrPermissionDenied)
		}
		policies, err := a.matchingPolicies(ctx, p, clusterID)
		if err != nil {
			return true, err
		}
		if len(policies) == 0 {
			return true, fmt.Errorf("%w: no cluster access policy grants executor-worker access to cluster %s", ErrPermissionDenied, clusterID)
		}
		return false, nil
	}
	if slices.Contains(roles, "viewer") {
		return true, nil
	}
	return true, fmt.Errorf("%w: principal %q is not permitted to render configs", ErrPermissionDenied, p.Subject)
}

// AuthorizeOperationAccess verifies that principal is authorized to read or report
// progress on op, binding executor-worker callers to explicit cluster grants for EVERY
// cluster touched by the operation (including both source and target clusters on MOVE_MACHINE).
func (a *Authorizer) AuthorizeOperationAccess(ctx context.Context, p *Principal, op *store.Operation, action string) error {
	if p == nil {
		return ErrUnauthenticated
	}
	if op == nil {
		return fmt.Errorf("%w: operation is required", ErrPermissionDenied)
	}
	roles, err := a.scopedEffectiveRoles(ctx, p)
	if err != nil {
		return err
	}
	if slices.Contains(roles, "admin") || slices.Contains(roles, "operator") {
		return nil
	}
	if slices.Contains(roles, "viewer") {
		if action == "get" {
			return nil
		}
		return fmt.Errorf("%w: viewer role cannot mutate operation %s", ErrPermissionDenied, op.ID)
	}
	if slices.Contains(roles, "executor-worker") {
		assignedIssuer, assignedSubject := assignedExecutorIdentity(op)
		if strings.HasPrefix(action, "report:") {
			if assignedIssuer == "" || assignedSubject == "" {
				return fmt.Errorf("%w: operation %s has incomplete assigned executor identity (both issuer and subject are required)", ErrPermissionDenied, op.ID)
			}
			if p.Issuer != assignedIssuer || p.Subject != assignedSubject {
				return fmt.Errorf("%w: executor (%q, %q) is not assigned to operation %s (assigned to (%q, %q))", ErrPermissionDenied, p.Issuer, p.Subject, op.ID, assignedIssuer, assignedSubject)
			}
		} else if assignedSubject != "" || assignedIssuer != "" {
			if assignedIssuer == "" || assignedSubject == "" || p.Issuer != assignedIssuer || p.Subject != assignedSubject {
				return fmt.Errorf("%w: executor (%q, %q) is not assigned to operation %s (assigned to (%q, %q))", ErrPermissionDenied, p.Issuer, p.Subject, op.ID, assignedIssuer, assignedSubject)
			}
		}
		clusterIDs := operationClusterScope(op)
		if len(clusterIDs) == 0 {
			return fmt.Errorf("%w: operation %s has no cluster scope for executor-worker authorization", ErrPermissionDenied, op.ID)
		}
		for _, cid := range clusterIDs {
			policies, err := a.matchingPolicies(ctx, p, cid)
			if err != nil {
				return err
			}
			if len(policies) == 0 {
				return fmt.Errorf("%w: no cluster access policy grants executor-worker access to cluster %s for operation %s", ErrPermissionDenied, cid, op.ID)
			}
		}
		return nil
	}
	return fmt.Errorf("%w: principal %q is not permitted to access operation %s", ErrPermissionDenied, p.Subject, op.ID)
}

func assignedExecutorIdentity(op *store.Operation) (issuer, subject string) {
	if op == nil || op.Progress == nil {
		return "", ""
	}
	raw, ok := op.Progress["assigned_executor"].(map[string]any)
	if !ok || raw == nil {
		return "", ""
	}
	issuer, _ = raw["issuer"].(string)
	subject, _ = raw["subject"].(string)
	return strings.TrimSpace(issuer), strings.TrimSpace(subject)
}

func operationClusterScope(op *store.Operation) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" {
			return
		}
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	add(op.ClusterID)
	if op.Progress != nil {
		if mv, ok := op.Progress["move"].(map[string]any); ok {
			if src, ok := mv["source_cluster_id"].(string); ok {
				add(src)
			}
			if dst, ok := mv["target_cluster_id"].(string); ok {
				add(dst)
			}
		}
	}
	return out
}

// AuthorizeCredentialMint enforces per-cluster allowed Talos roles, K8s groups, and max TTL together on a matching grant (S-0009 R2).
func (a *Authorizer) AuthorizeCredentialMint(
	ctx context.Context,
	p *Principal,
	clusterID string,
	kind string, // "talos" | "k8s"
	requested []string,
	ttl time.Duration,
) (time.Duration, error) {
	if p == nil {
		return 0, ErrUnauthenticated
	}
	if clusterID == "" {
		return 0, fmt.Errorf("%w: target cluster_id is required", ErrPermissionDenied)
	}
	if len(requested) == 0 {
		return 0, fmt.Errorf("%w: at least one %s role/group must be requested", ErrPermissionDenied, kind)
	}
	roles, err := a.scopedEffectiveRoles(ctx, p)
	if err != nil {
		return 0, err
	}
	isAdmin := slices.Contains(roles, "admin")
	isExecutor := slices.Contains(roles, "executor-worker") && !isAdmin

	policies, err := a.matchingPolicies(ctx, p, clusterID)
	if err != nil {
		return 0, err
	}

	// Admin with no restrictive policies gets default 1h max TTL.
	if isAdmin && len(policies) == 0 {
		maxTTL := time.Hour
		if ttl > maxTTL {
			return 0, fmt.Errorf("%w: requested TTL %s exceeds max %s", ErrPermissionDenied, ttl, maxTTL)
		}
		return maxTTL, nil
	}

	// Non-admin callers (including executor-worker) MUST have an explicit matching grant for target clusterID.
	if len(policies) == 0 {
		return 0, fmt.Errorf("%w: no cluster access policy grants %s credentials on cluster %s", ErrPermissionDenied, kind, clusterID)
	}

	// Evaluate each matching policy atomically so roles/groups and TTL are enforced together on the same grant.
	var bestMaxTTL time.Duration
	var lastReason string
	for _, pol := range policies {
		var list []string
		var secs int64
		if kind == "talos" {
			list = pol.AllowedTalosRoles
			secs = pol.MaxTalosTTLSeconds
		} else {
			list = pol.AllowedK8sGroups
			secs = pol.MaxK8sTTLSeconds
		}
		polTTL := time.Duration(secs) * time.Second
		if polTTL <= 0 || len(list) == 0 {
			lastReason = fmt.Sprintf("cluster access policy %q does not permit %s credential minting", pol.Name, kind)
			continue
		}
		if isExecutor && polTTL > 5*time.Minute {
			polTTL = 5 * time.Minute
		}
		if ttl > polTTL {
			lastReason = fmt.Sprintf("requested TTL %s exceeds policy max %s", ttl, polTTL)
			continue
		}
		if !allRequestedPermitted(requested, list) {
			lastReason = fmt.Sprintf("requested %s roles/groups %v not permitted by cluster policy %q", kind, requested, pol.Name)
			continue
		}
		if polTTL > bestMaxTTL {
			bestMaxTTL = polTTL
		}
	}

	if bestMaxTTL <= 0 {
		if lastReason == "" {
			lastReason = fmt.Sprintf("no cluster access policy permits %s credential minting on cluster %s", kind, clusterID)
		}
		return 0, fmt.Errorf("%w: %s", ErrPermissionDenied, lastReason)
	}
	return bestMaxTTL, nil
}

func allRequestedPermitted(requested, allowed []string) bool {
	if slices.Contains(allowed, "*") {
		return true
	}
	for _, reqItem := range requested {
		if !slices.Contains(allowed, reqItem) {
			return false
		}
	}
	return true
}
