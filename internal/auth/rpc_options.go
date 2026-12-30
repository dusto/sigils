package auth

import (
	"fmt"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
)

const sigilsV1Package = protoreflect.FullName("sigils.v1")

type rpcMethodPolicy struct {
	procedure             string
	allowAnyAuthenticated bool
	allowedRoles          map[string]struct{}
	readOnly              bool
	auditPolicy           sigilsv1.AuditPolicy
	resourceType          string
	condField             protoreflect.FieldDescriptor
	condInputMsg          protoreflect.MessageDescriptor
	condAllowedRoles      map[string]struct{}
	condAuditPolicy       sigilsv1.AuditPolicy
	note                  string
	transactionalAudit    bool
	txAuditSkipField      protoreflect.FieldDescriptor
	txAuditInputMsg       protoreflect.MessageDescriptor
}

type rpcAuthTable struct {
	methods map[string]*rpcMethodPolicy
}

func (t *rpcAuthTable) lookup(procedure string) *rpcMethodPolicy {
	if t == nil {
		return nil
	}
	return t.methods[procedure]
}

// ValidateRPCAuthOptions validates that every RPC declared in package sigils.v1
// carries valid sigils.v1.rpc_auth method options (S-0012 R1..R4).
func ValidateRPCAuthOptions() error {
	_, err := loadSigilsV1RPCAuthTable()
	return err
}

func sigilsV1FileDescriptors() []protoreflect.FileDescriptor {
	// Reference the generated options descriptor to guarantee package sigilsv1 init has registered all descriptors.
	_ = sigilsv1.File_sigils_v1_options_proto

	var files []protoreflect.FileDescriptor
	protoregistry.GlobalFiles.RangeFilesByPackage(sigilsV1Package, func(fd protoreflect.FileDescriptor) bool {
		files = append(files, fd)
		return true
	})
	slices.SortFunc(files, func(a, b protoreflect.FileDescriptor) int {
		return strings.Compare(a.Path(), b.Path())
	})
	return files
}

func loadSigilsV1RPCAuthTable() (*rpcAuthTable, error) {
	files := sigilsV1FileDescriptors()
	if len(files) == 0 {
		return nil, fmt.Errorf("no protobuf descriptors registered for package %s", sigilsV1Package)
	}
	return loadRPCAuthTableFromFiles(files)
}

func loadRPCAuthTableFromFiles(files []protoreflect.FileDescriptor) (*rpcAuthTable, error) {
	methods := make(map[string]*rpcMethodPolicy)
	for _, fd := range files {
		services := fd.Services()
		for i := 0; i < services.Len(); i++ {
			svc := services.Get(i)
			svcMethods := svc.Methods()
			for j := 0; j < svcMethods.Len(); j++ {
				m := svcMethods.Get(j)
				policy, err := parseMethodAuthPolicy(svc, m)
				if err != nil {
					return nil, err
				}
				if _, exists := methods[policy.procedure]; exists {
					return nil, fmt.Errorf("duplicate RPC auth policy for procedure %s", policy.procedure)
				}
				methods[policy.procedure] = policy
			}
		}
	}
	if len(methods) == 0 {
		return nil, fmt.Errorf("no RPC methods found in provided protobuf descriptors")
	}
	return &rpcAuthTable{methods: methods}, nil
}

func parseMethodAuthPolicy(svc protoreflect.ServiceDescriptor, m protoreflect.MethodDescriptor) (*rpcMethodPolicy, error) {
	proc := fmt.Sprintf("/%s/%s", svc.FullName(), m.Name())
	opts := m.Options()
	if opts == nil || !proto.HasExtension(opts, sigilsv1.E_RpcAuth) {
		return nil, fmt.Errorf("RPC %s is missing required (sigils.v1.rpc_auth) method options", proc)
	}
	ext, ok := proto.GetExtension(opts, sigilsv1.E_RpcAuth).(*sigilsv1.RpcAuthOptions)
	if !ok || ext == nil {
		return nil, fmt.Errorf("RPC %s has invalid or nil (sigils.v1.rpc_auth) extension", proc)
	}

	allowAny := ext.GetAllowAnyAuthenticated()
	allowedRoles, err := parseRoleSet(proc, "allowed_roles", ext.GetAllowedRoles())
	if err != nil {
		return nil, err
	}
	if allowAny && len(allowedRoles) > 0 {
		return nil, fmt.Errorf("RPC %s sets both allow_any_authenticated=true and non-empty allowed_roles", proc)
	}
	if !allowAny && len(allowedRoles) == 0 {
		return nil, fmt.Errorf("RPC %s must set non-empty allowed_roles or allow_any_authenticated=true", proc)
	}

	auditPolicy := ext.GetAuditPolicy()
	if !isValidAuditPolicy(auditPolicy) {
		return nil, fmt.Errorf("RPC %s has invalid audit_policy %v", proc, auditPolicy)
	}
	if !ext.GetReadOnly() && auditPolicy == sigilsv1.AuditPolicy_AUDIT_POLICY_ON_FAILURE {
		return nil, fmt.Errorf("RPC %s is non-read-only and must not use AUDIT_POLICY_ON_FAILURE", proc)
	}

	resourceType := strings.TrimSpace(ext.GetResourceType())
	if resourceType == "" {
		return nil, fmt.Errorf("RPC %s must set a non-empty resource_type", proc)
	}

	policy := &rpcMethodPolicy{
		procedure:             proc,
		allowAnyAuthenticated: allowAny,
		allowedRoles:          allowedRoles,
		readOnly:              ext.GetReadOnly(),
		auditPolicy:           auditPolicy,
		resourceType:          resourceType,
		note:                  strings.TrimSpace(ext.GetNote()),
		transactionalAudit:    ext.GetTransactionalAudit(),
	}

	skipFieldName := strings.TrimSpace(ext.GetTransactionalAuditSkipField())
	if policy.transactionalAudit {
		if m.IsStreamingClient() || m.IsStreamingServer() {
			return nil, fmt.Errorf("RPC %s cannot set transactional_audit on a streaming RPC", proc)
		}
		if ext.GetReadOnly() {
			return nil, fmt.Errorf("RPC %s cannot set transactional_audit on a read_only RPC", proc)
		}
		if auditPolicy != sigilsv1.AuditPolicy_AUDIT_POLICY_SECURITY_CRITICAL {
			return nil, fmt.Errorf("RPC %s transactional_audit requires AUDIT_POLICY_SECURITY_CRITICAL (got %v)", proc, auditPolicy)
		}
		if skipFieldName != "" {
			inputDesc := m.Input()
			sfd := inputDesc.Fields().ByName(protoreflect.Name(skipFieldName))
			if sfd == nil {
				return nil, fmt.Errorf("RPC %s transactional_audit_skip_field %q not found on request message %s", proc, skipFieldName, inputDesc.FullName())
			}
			if sfd.Kind() != protoreflect.BoolKind || sfd.IsList() || sfd.IsMap() {
				return nil, fmt.Errorf("RPC %s transactional_audit_skip_field %q on %s must be a scalar bool field (got %v)", proc, skipFieldName, inputDesc.FullName(), sfd.Kind())
			}
			policy.txAuditSkipField = sfd
			policy.txAuditInputMsg = inputDesc
		}
	} else if skipFieldName != "" {
		return nil, fmt.Errorf("RPC %s sets transactional_audit_skip_field without transactional_audit=true", proc)
	}

	condFieldName := strings.TrimSpace(ext.GetConditionalMutationField())
	if condFieldName == "" {
		if len(ext.GetConditionalMutationAllowedRoles()) > 0 {
			return nil, fmt.Errorf("RPC %s sets conditional_mutation_allowed_roles without conditional_mutation_field", proc)
		}
		if ext.GetConditionalMutationAuditPolicy() != sigilsv1.AuditPolicy_AUDIT_POLICY_UNSPECIFIED {
			return nil, fmt.Errorf("RPC %s sets conditional_mutation_audit_policy without conditional_mutation_field", proc)
		}
		return policy, nil
	}

	if m.IsStreamingClient() || m.IsStreamingServer() {
		return nil, fmt.Errorf("RPC %s cannot declare conditional_mutation_field on a streaming RPC", proc)
	}
	if !ext.GetReadOnly() {
		return nil, fmt.Errorf("RPC %s declares conditional_mutation_field %q but read_only is false", proc, condFieldName)
	}
	inputDesc := m.Input()
	fd := inputDesc.Fields().ByName(protoreflect.Name(condFieldName))
	if fd == nil {
		return nil, fmt.Errorf("RPC %s conditional_mutation_field %q not found on request message %s", proc, condFieldName, inputDesc.FullName())
	}
	if fd.Kind() != protoreflect.BoolKind || fd.IsList() || fd.IsMap() {
		return nil, fmt.Errorf("RPC %s conditional_mutation_field %q on %s must be a scalar bool field (got %v)", proc, condFieldName, inputDesc.FullName(), fd.Kind())
	}

	condRoles, err := parseRoleSet(proc, "conditional_mutation_allowed_roles", ext.GetConditionalMutationAllowedRoles())
	if err != nil {
		return nil, err
	}
	if len(condRoles) == 0 {
		return nil, fmt.Errorf("RPC %s sets conditional_mutation_field %q without conditional_mutation_allowed_roles", proc, condFieldName)
	}
	if !allowAny {
		for r := range condRoles {
			if _, ok := allowedRoles[r]; !ok {
				return nil, fmt.Errorf("RPC %s conditional_mutation_allowed_roles contains role %q absent from allowed_roles", proc, r)
			}
		}
	}

	condAudit := ext.GetConditionalMutationAuditPolicy()
	if condAudit != sigilsv1.AuditPolicy_AUDIT_POLICY_ALWAYS && condAudit != sigilsv1.AuditPolicy_AUDIT_POLICY_SECURITY_CRITICAL {
		return nil, fmt.Errorf("RPC %s conditional_mutation_audit_policy must be AUDIT_POLICY_ALWAYS or AUDIT_POLICY_SECURITY_CRITICAL (got %v)", proc, condAudit)
	}

	policy.condField = fd
	policy.condInputMsg = inputDesc
	policy.condAllowedRoles = condRoles
	policy.condAuditPolicy = condAudit
	return policy, nil
}

func parseRoleSet(proc, field string, roles []sigilsv1.Role) (map[string]struct{}, error) {
	if len(roles) == 0 {
		return nil, nil
	}
	out := make(map[string]struct{}, len(roles))
	for _, r := range roles {
		name, ok := protoRoleToString(r)
		if !ok {
			return nil, fmt.Errorf("RPC %s has invalid role %v in %s", proc, r, field)
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("RPC %s has duplicate role %q in %s", proc, name, field)
		}
		out[name] = struct{}{}
	}
	return out, nil
}

func protoRoleToString(r sigilsv1.Role) (string, bool) {
	switch r {
	case sigilsv1.Role_ROLE_ADMIN:
		return "admin", true
	case sigilsv1.Role_ROLE_OPERATOR:
		return "operator", true
	case sigilsv1.Role_ROLE_VIEWER:
		return "viewer", true
	case sigilsv1.Role_ROLE_EXECUTOR_WORKER:
		return "executor-worker", true
	default:
		return "", false
	}
}

func isValidAuditPolicy(p sigilsv1.AuditPolicy) bool {
	switch p {
	case sigilsv1.AuditPolicy_AUDIT_POLICY_ON_FAILURE,
		sigilsv1.AuditPolicy_AUDIT_POLICY_ALWAYS,
		sigilsv1.AuditPolicy_AUDIT_POLICY_SECURITY_CRITICAL:
		return true
	default:
		return false
	}
}

// isConditionalMutation evaluates a declared conditional_mutation_field via protoreflect.
// Fails closed (returns true) when reqMsg is nil or does not match the method's request
// message descriptor so callers without a request payload cannot bypass mutation guards (S-0012 R3).
func isConditionalMutation(policy *rpcMethodPolicy, reqMsg any) bool {
	if policy == nil || policy.condField == nil {
		return false
	}
	pm, ok := reqMsg.(proto.Message)
	if !ok || pm == nil {
		return true
	}
	ref := pm.ProtoReflect()
	if !ref.IsValid() || ref.Descriptor().FullName() != policy.condInputMsg.FullName() {
		return true
	}
	return ref.Get(policy.condField).Bool()
}

// requiresTransactionalAudit reports whether the RPC declares transactional_audit in its
// sigils.v1.rpc_auth options and is not skipped by transactional_audit_skip_field (S-0012 R1, R4).
func requiresTransactionalAudit(policy *rpcMethodPolicy, reqMsg any) bool {
	if policy == nil || !policy.transactionalAudit {
		return false
	}
	if policy.txAuditSkipField == nil {
		return true
	}
	if pm, ok := reqMsg.(proto.Message); ok && pm != nil {
		ref := pm.ProtoReflect()
		if ref.IsValid() && ref.Descriptor().FullName() == policy.txAuditInputMsg.FullName() && ref.Get(policy.txAuditSkipField).Bool() {
			return false
		}
	}
	return true
}
