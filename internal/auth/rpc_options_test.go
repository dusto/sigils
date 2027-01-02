package auth

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/gen/proto/sigils/v1/sigilsv1connect"
	"github.com/dusto/sigils/internal/store"
)

func TestAllRegisteredSigilsV1RPCsHaveValidAuthOptions(t *testing.T) {
	if err := ValidateRPCAuthOptions(); err != nil {
		t.Fatalf("ValidateRPCAuthOptions failed: %v", err)
	}
	table, err := loadSigilsV1RPCAuthTable()
	if err != nil {
		t.Fatalf("loadSigilsV1RPCAuthTable failed: %v", err)
	}

	expectedServices := []string{
		sigilsv1connect.TopologyServiceName,
		sigilsv1connect.MachineServiceName,
		sigilsv1connect.MachinePoolServiceName,
		sigilsv1connect.LabelRuleServiceName,
		sigilsv1connect.ClusterServiceName,
		sigilsv1connect.PatchServiceName,
		sigilsv1connect.SchematicServiceName,
		sigilsv1connect.ConfigServiceName,
		sigilsv1connect.StateServiceName,
		sigilsv1connect.OperationsServiceName,
		sigilsv1connect.AuthServiceName,
		sigilsv1connect.CredentialServiceName,
		sigilsv1connect.VersionServiceName,
		sigilsv1connect.RolloutServiceName,
	}

	totalMethods := 0
	for _, svcName := range expectedServices {
		desc, err := protoregistry.GlobalFiles.FindDescriptorByName(protoreflect.FullName(svcName))
		if err != nil {
			t.Fatalf("service %s not found in GlobalFiles: %v", svcName, err)
		}
		svcDesc, ok := desc.(protoreflect.ServiceDescriptor)
		if !ok {
			t.Fatalf("descriptor %s is not a ServiceDescriptor", svcName)
		}
		for i := 0; i < svcDesc.Methods().Len(); i++ {
			m := svcDesc.Methods().Get(i)
			proc := "/" + string(svcDesc.FullName()) + "/" + string(m.Name())
			totalMethods++
			pol := table.lookup(proc)
			if pol == nil {
				t.Errorf("registered RPC %s missing from loaded RPC auth table", proc)
				continue
			}
			if pol.resourceType == "" {
				t.Errorf("RPC %s has empty resourceType", proc)
			}
		}
	}

	if totalMethods != len(table.methods) {
		t.Fatalf("registered method count = %d, loaded table count = %d (unregistered service in sigils.v1?)", totalMethods, len(table.methods))
	}
	if totalMethods != 106 {
		t.Fatalf("expected 106 sigils.v1 RPCs, got %d (update test if RPCs were added)", totalMethods)
	}
}

func makeSyntheticFileDescriptor(t *testing.T, opts *sigilsv1.RpcAuthOptions, setExt bool, serverStream bool) protoreflect.FileDescriptor {
	t.Helper()

	methodOpts := &descriptorpb.MethodOptions{}
	if setExt {
		proto.SetExtension(methodOpts, sigilsv1.E_RpcAuth, opts)
	}

	fdp := &descriptorpb.FileDescriptorProto{
		Name:    proto.String("sigils/v1/synthetic_test.proto"),
		Package: proto.String("sigils.v1"),
		Syntax:  proto.String("proto3"),
		MessageType: []*descriptorpb.DescriptorProto{
			{
				Name: proto.String("SyntheticRequest"),
				Field: []*descriptorpb.FieldDescriptorProto{
					{
						Name:     proto.String("mutate"),
						Number:   proto.Int32(1),
						Label:    descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
						Type:     descriptorpb.FieldDescriptorProto_TYPE_BOOL.Enum(),
						JsonName: proto.String("mutate"),
					},
					{
						Name:     proto.String("label"),
						Number:   proto.Int32(2),
						Label:    descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
						Type:     descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
						JsonName: proto.String("label"),
					},
					{
						Name:     proto.String("flags"),
						Number:   proto.Int32(3),
						Label:    descriptorpb.FieldDescriptorProto_LABEL_REPEATED.Enum(),
						Type:     descriptorpb.FieldDescriptorProto_TYPE_BOOL.Enum(),
						JsonName: proto.String("flags"),
					},
				},
			},
			{
				Name: proto.String("SyntheticResponse"),
			},
		},
		Service: []*descriptorpb.ServiceDescriptorProto{
			{
				Name: proto.String("SyntheticService"),
				Method: []*descriptorpb.MethodDescriptorProto{
					{
						Name:            proto.String("DoWork"),
						InputType:       proto.String(".sigils.v1.SyntheticRequest"),
						OutputType:      proto.String(".sigils.v1.SyntheticResponse"),
						ServerStreaming: proto.Bool(serverStream),
						Options:         methodOpts,
					},
				},
			},
		},
	}

	fd, err := protodesc.NewFile(fdp, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatalf("protodesc.NewFile: %v", err)
	}
	return fd
}

func TestParseMethodAuthPolicyValidation(t *testing.T) {
	tests := []struct {
		name         string
		setExt       bool
		serverStream bool
		opts         *sigilsv1.RpcAuthOptions
		wantErrSub   string
	}{
		{
			name:   "valid read-only RPC",
			setExt: true,
			opts: &sigilsv1.RpcAuthOptions{
				AllowedRoles: []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN, sigilsv1.Role_ROLE_VIEWER},
				ReadOnly:     true,
				AuditPolicy:  sigilsv1.AuditPolicy_AUDIT_POLICY_ON_FAILURE,
				ResourceType: "widget",
			},
		},
		{
			name:   "valid allow_any_authenticated RPC",
			setExt: true,
			opts: &sigilsv1.RpcAuthOptions{
				AllowAnyAuthenticated: true,
				ReadOnly:              true,
				AuditPolicy:           sigilsv1.AuditPolicy_AUDIT_POLICY_ON_FAILURE,
				ResourceType:          "auth",
			},
		},
		{
			name:   "valid conditional mutation RPC",
			setExt: true,
			opts: &sigilsv1.RpcAuthOptions{
				AllowedRoles:                    []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN, sigilsv1.Role_ROLE_OPERATOR, sigilsv1.Role_ROLE_VIEWER},
				ReadOnly:                        true,
				AuditPolicy:                     sigilsv1.AuditPolicy_AUDIT_POLICY_ON_FAILURE,
				ResourceType:                    "config",
				ConditionalMutationField:        "mutate",
				ConditionalMutationAllowedRoles: []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN, sigilsv1.Role_ROLE_OPERATOR},
				ConditionalMutationAuditPolicy:  sigilsv1.AuditPolicy_AUDIT_POLICY_ALWAYS,
			},
		},
		{
			name:       "missing rpc_auth extension fails",
			setExt:     false,
			wantErrSub: "missing required (sigils.v1.rpc_auth)",
		},
		{
			name:   "empty allowed_roles without allow_any_authenticated fails",
			setExt: true,
			opts: &sigilsv1.RpcAuthOptions{
				ReadOnly:     true,
				AuditPolicy:  sigilsv1.AuditPolicy_AUDIT_POLICY_ON_FAILURE,
				ResourceType: "widget",
			},
			wantErrSub: "must set non-empty allowed_roles or allow_any_authenticated=true",
		},
		{
			name:   "both allow_any_authenticated and allowed_roles fails",
			setExt: true,
			opts: &sigilsv1.RpcAuthOptions{
				AllowAnyAuthenticated: true,
				AllowedRoles:          []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN},
				ReadOnly:              true,
				AuditPolicy:           sigilsv1.AuditPolicy_AUDIT_POLICY_ON_FAILURE,
				ResourceType:          "auth",
			},
			wantErrSub: "sets both allow_any_authenticated=true and non-empty allowed_roles",
		},
		{
			name:   "ROLE_UNSPECIFIED rejected",
			setExt: true,
			opts: &sigilsv1.RpcAuthOptions{
				AllowedRoles: []sigilsv1.Role{sigilsv1.Role_ROLE_UNSPECIFIED},
				ReadOnly:     true,
				AuditPolicy:  sigilsv1.AuditPolicy_AUDIT_POLICY_ON_FAILURE,
				ResourceType: "widget",
			},
			wantErrSub: "invalid role",
		},
		{
			name:   "duplicate role rejected",
			setExt: true,
			opts: &sigilsv1.RpcAuthOptions{
				AllowedRoles: []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN, sigilsv1.Role_ROLE_ADMIN},
				ReadOnly:     true,
				AuditPolicy:  sigilsv1.AuditPolicy_AUDIT_POLICY_ON_FAILURE,
				ResourceType: "widget",
			},
			wantErrSub: "duplicate role",
		},
		{
			name:   "AUDIT_POLICY_UNSPECIFIED rejected",
			setExt: true,
			opts: &sigilsv1.RpcAuthOptions{
				AllowedRoles: []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN},
				ReadOnly:     true,
				AuditPolicy:  sigilsv1.AuditPolicy_AUDIT_POLICY_UNSPECIFIED,
				ResourceType: "widget",
			},
			wantErrSub: "invalid audit_policy",
		},
		{
			name:   "non-read-only RPC with AUDIT_POLICY_ON_FAILURE rejected",
			setExt: true,
			opts: &sigilsv1.RpcAuthOptions{
				AllowedRoles: []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN},
				ReadOnly:     false,
				AuditPolicy:  sigilsv1.AuditPolicy_AUDIT_POLICY_ON_FAILURE,
				ResourceType: "widget",
			},
			wantErrSub: "non-read-only and must not use AUDIT_POLICY_ON_FAILURE",
		},
		{
			name:   "empty resource_type rejected",
			setExt: true,
			opts: &sigilsv1.RpcAuthOptions{
				AllowedRoles: []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN},
				ReadOnly:     true,
				AuditPolicy:  sigilsv1.AuditPolicy_AUDIT_POLICY_ON_FAILURE,
			},
			wantErrSub: "must set a non-empty resource_type",
		},
		{
			name:   "conditional roles without conditional_mutation_field rejected",
			setExt: true,
			opts: &sigilsv1.RpcAuthOptions{
				AllowedRoles:                    []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN},
				ReadOnly:                        true,
				AuditPolicy:                     sigilsv1.AuditPolicy_AUDIT_POLICY_ON_FAILURE,
				ResourceType:                    "widget",
				ConditionalMutationAllowedRoles: []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN},
			},
			wantErrSub: "sets conditional_mutation_allowed_roles without conditional_mutation_field",
		},
		{
			name:   "conditional audit_policy without conditional_mutation_field rejected",
			setExt: true,
			opts: &sigilsv1.RpcAuthOptions{
				AllowedRoles:                   []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN},
				ReadOnly:                       true,
				AuditPolicy:                    sigilsv1.AuditPolicy_AUDIT_POLICY_ON_FAILURE,
				ResourceType:                   "widget",
				ConditionalMutationAuditPolicy: sigilsv1.AuditPolicy_AUDIT_POLICY_ALWAYS,
			},
			wantErrSub: "sets conditional_mutation_audit_policy without conditional_mutation_field",
		},
		{
			name:         "conditional_mutation_field on streaming RPC rejected",
			setExt:       true,
			serverStream: true,
			opts: &sigilsv1.RpcAuthOptions{
				AllowedRoles:                    []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN, sigilsv1.Role_ROLE_VIEWER},
				ReadOnly:                        true,
				AuditPolicy:                     sigilsv1.AuditPolicy_AUDIT_POLICY_ON_FAILURE,
				ResourceType:                    "widget",
				ConditionalMutationField:        "mutate",
				ConditionalMutationAllowedRoles: []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN},
				ConditionalMutationAuditPolicy:  sigilsv1.AuditPolicy_AUDIT_POLICY_ALWAYS,
			},
			wantErrSub: "cannot declare conditional_mutation_field on a streaming RPC",
		},
		{
			name:   "conditional_mutation_field with read_only=false rejected",
			setExt: true,
			opts: &sigilsv1.RpcAuthOptions{
				AllowedRoles:                    []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN},
				ReadOnly:                        false,
				AuditPolicy:                     sigilsv1.AuditPolicy_AUDIT_POLICY_ALWAYS,
				ResourceType:                    "widget",
				ConditionalMutationField:        "mutate",
				ConditionalMutationAllowedRoles: []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN},
				ConditionalMutationAuditPolicy:  sigilsv1.AuditPolicy_AUDIT_POLICY_ALWAYS,
			},
			wantErrSub: "read_only is false",
		},
		{
			name:   "nonexistent conditional_mutation_field rejected",
			setExt: true,
			opts: &sigilsv1.RpcAuthOptions{
				AllowedRoles:                    []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN, sigilsv1.Role_ROLE_VIEWER},
				ReadOnly:                        true,
				AuditPolicy:                     sigilsv1.AuditPolicy_AUDIT_POLICY_ON_FAILURE,
				ResourceType:                    "widget",
				ConditionalMutationField:        "does_not_exist",
				ConditionalMutationAllowedRoles: []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN},
				ConditionalMutationAuditPolicy:  sigilsv1.AuditPolicy_AUDIT_POLICY_ALWAYS,
			},
			wantErrSub: "not found on request message",
		},
		{
			name:   "non-bool conditional_mutation_field rejected",
			setExt: true,
			opts: &sigilsv1.RpcAuthOptions{
				AllowedRoles:                    []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN, sigilsv1.Role_ROLE_VIEWER},
				ReadOnly:                        true,
				AuditPolicy:                     sigilsv1.AuditPolicy_AUDIT_POLICY_ON_FAILURE,
				ResourceType:                    "widget",
				ConditionalMutationField:        "label",
				ConditionalMutationAllowedRoles: []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN},
				ConditionalMutationAuditPolicy:  sigilsv1.AuditPolicy_AUDIT_POLICY_ALWAYS,
			},
			wantErrSub: "must be a scalar bool field",
		},
		{
			name:   "repeated bool conditional_mutation_field rejected",
			setExt: true,
			opts: &sigilsv1.RpcAuthOptions{
				AllowedRoles:                    []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN, sigilsv1.Role_ROLE_VIEWER},
				ReadOnly:                        true,
				AuditPolicy:                     sigilsv1.AuditPolicy_AUDIT_POLICY_ON_FAILURE,
				ResourceType:                    "widget",
				ConditionalMutationField:        "flags",
				ConditionalMutationAllowedRoles: []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN},
				ConditionalMutationAuditPolicy:  sigilsv1.AuditPolicy_AUDIT_POLICY_ALWAYS,
			},
			wantErrSub: "must be a scalar bool field",
		},
		{
			name:   "conditional_mutation_field missing conditional_mutation_allowed_roles rejected",
			setExt: true,
			opts: &sigilsv1.RpcAuthOptions{
				AllowedRoles:                   []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN, sigilsv1.Role_ROLE_VIEWER},
				ReadOnly:                       true,
				AuditPolicy:                    sigilsv1.AuditPolicy_AUDIT_POLICY_ON_FAILURE,
				ResourceType:                   "widget",
				ConditionalMutationField:       "mutate",
				ConditionalMutationAuditPolicy: sigilsv1.AuditPolicy_AUDIT_POLICY_ALWAYS,
			},
			wantErrSub: "without conditional_mutation_allowed_roles",
		},
		{
			name:   "conditional_mutation_allowed_roles outside allowed_roles rejected",
			setExt: true,
			opts: &sigilsv1.RpcAuthOptions{
				AllowedRoles:                    []sigilsv1.Role{sigilsv1.Role_ROLE_OPERATOR, sigilsv1.Role_ROLE_VIEWER},
				ReadOnly:                        true,
				AuditPolicy:                     sigilsv1.AuditPolicy_AUDIT_POLICY_ON_FAILURE,
				ResourceType:                    "widget",
				ConditionalMutationField:        "mutate",
				ConditionalMutationAllowedRoles: []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN},
				ConditionalMutationAuditPolicy:  sigilsv1.AuditPolicy_AUDIT_POLICY_ALWAYS,
			},
			wantErrSub: "absent from allowed_roles",
		},
		{
			name:   "conditional_mutation_audit_policy ON_FAILURE rejected",
			setExt: true,
			opts: &sigilsv1.RpcAuthOptions{
				AllowedRoles:                    []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN, sigilsv1.Role_ROLE_VIEWER},
				ReadOnly:                        true,
				AuditPolicy:                     sigilsv1.AuditPolicy_AUDIT_POLICY_ON_FAILURE,
				ResourceType:                    "widget",
				ConditionalMutationField:        "mutate",
				ConditionalMutationAllowedRoles: []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN},
				ConditionalMutationAuditPolicy:  sigilsv1.AuditPolicy_AUDIT_POLICY_ON_FAILURE,
			},
			wantErrSub: "must be AUDIT_POLICY_ALWAYS or AUDIT_POLICY_SECURITY_CRITICAL",
		},
		{
			name:   "valid transactional_audit with skip field",
			setExt: true,
			opts: &sigilsv1.RpcAuthOptions{
				AllowedRoles:                []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN},
				ReadOnly:                    false,
				AuditPolicy:                 sigilsv1.AuditPolicy_AUDIT_POLICY_SECURITY_CRITICAL,
				ResourceType:                "state",
				TransactionalAudit:          true,
				TransactionalAuditSkipField: "mutate",
			},
		},
		{
			name:   "transactional_audit without AUDIT_POLICY_SECURITY_CRITICAL rejected",
			setExt: true,
			opts: &sigilsv1.RpcAuthOptions{
				AllowedRoles:       []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN},
				ReadOnly:           false,
				AuditPolicy:        sigilsv1.AuditPolicy_AUDIT_POLICY_ALWAYS,
				ResourceType:       "state",
				TransactionalAudit: true,
			},
			wantErrSub: "transactional_audit requires AUDIT_POLICY_SECURITY_CRITICAL",
		},
		{
			name:   "transactional_audit on read_only RPC rejected",
			setExt: true,
			opts: &sigilsv1.RpcAuthOptions{
				AllowedRoles:       []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN},
				ReadOnly:           true,
				AuditPolicy:        sigilsv1.AuditPolicy_AUDIT_POLICY_SECURITY_CRITICAL,
				ResourceType:       "state",
				TransactionalAudit: true,
			},
			wantErrSub: "cannot set transactional_audit on a read_only RPC",
		},
		{
			name:         "transactional_audit on streaming RPC rejected",
			setExt:       true,
			serverStream: true,
			opts: &sigilsv1.RpcAuthOptions{
				AllowedRoles:       []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN},
				ReadOnly:           false,
				AuditPolicy:        sigilsv1.AuditPolicy_AUDIT_POLICY_SECURITY_CRITICAL,
				ResourceType:       "state",
				TransactionalAudit: true,
			},
			wantErrSub: "cannot set transactional_audit on a streaming RPC",
		},
		{
			name:   "transactional_audit_skip_field without transactional_audit rejected",
			setExt: true,
			opts: &sigilsv1.RpcAuthOptions{
				AllowedRoles:                []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN},
				ReadOnly:                    false,
				AuditPolicy:                 sigilsv1.AuditPolicy_AUDIT_POLICY_SECURITY_CRITICAL,
				ResourceType:                "state",
				TransactionalAuditSkipField: "mutate",
			},
			wantErrSub: "sets transactional_audit_skip_field without transactional_audit=true",
		},
		{
			name:   "transactional_audit_skip_field nonexistent rejected",
			setExt: true,
			opts: &sigilsv1.RpcAuthOptions{
				AllowedRoles:                []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN},
				ReadOnly:                    false,
				AuditPolicy:                 sigilsv1.AuditPolicy_AUDIT_POLICY_SECURITY_CRITICAL,
				ResourceType:                "state",
				TransactionalAudit:          true,
				TransactionalAuditSkipField: "no_such_field",
			},
			wantErrSub: "not found on request message",
		},
		{
			name:   "transactional_audit_skip_field non-bool rejected",
			setExt: true,
			opts: &sigilsv1.RpcAuthOptions{
				AllowedRoles:                []sigilsv1.Role{sigilsv1.Role_ROLE_ADMIN},
				ReadOnly:                    false,
				AuditPolicy:                 sigilsv1.AuditPolicy_AUDIT_POLICY_SECURITY_CRITICAL,
				ResourceType:                "state",
				TransactionalAudit:          true,
				TransactionalAuditSkipField: "label",
			},
			wantErrSub: "must be a scalar bool field",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fd := makeSyntheticFileDescriptor(t, tc.opts, tc.setExt, tc.serverStream)
			_, err := loadRPCAuthTableFromFiles([]protoreflect.FileDescriptor{fd})
			if tc.wantErrSub == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErrSub)
			}
			if !strings.Contains(err.Error(), tc.wantErrSub) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErrSub)
			}
		})
	}
}

type noopPolicyStore struct {
	store.Store
	failAudit bool
	events    []*store.AuditEvent
}

func (s *noopPolicyStore) WithTx(_ context.Context, fn func(tx store.Store) error) error {
	return fn(s)
}

func (s *noopPolicyStore) ListClusterAccessPolicies(_ context.Context) ([]*store.ClusterAccessPolicy, error) {
	return nil, nil
}

func (s *noopPolicyStore) GetMachine(_ context.Context, _ string) (*store.Machine, error) {
	return nil, store.ErrNotFound
}

func (s *noopPolicyStore) InsertAuditEvent(_ context.Context, ev *store.AuditEvent) error {
	if s.failAudit {
		return errors.New("audit storage unavailable")
	}
	cp := *ev
	s.events = append(s.events, &cp)
	return nil
}

func TestAuthorizerRPCMatrix(t *testing.T) {
	ctx := context.Background()
	st := &noopPolicyStore{}
	authz, err := NewAuthorizer(st, nil)
	if err != nil {
		t.Fatalf("NewAuthorizer: %v", err)
	}

	tests := []struct {
		name      string
		principal *Principal
		procedure string
		reqMsg    any
		wantErr   error
	}{
		{
			name:      "nil principal fails unauthenticated",
			principal: nil,
			procedure: sigilsv1connect.AuthServiceWhoAmIProcedure,
			wantErr:   ErrUnauthenticated,
		},
		{
			name:      "WhoAmI allows authenticated principal with zero roles",
			principal: &Principal{Subject: "no-roles"},
			procedure: sigilsv1connect.AuthServiceWhoAmIProcedure,
		},
		{
			name:      "AuthService.ListServiceTokens allows admin",
			principal: &Principal{Subject: "a", Roles: []string{"admin"}},
			procedure: sigilsv1connect.AuthServiceListServiceTokensProcedure,
		},
		{
			name:      "AuthService.ListServiceTokens denies viewer",
			principal: &Principal{Subject: "v", Roles: []string{"viewer"}},
			procedure: sigilsv1connect.AuthServiceListServiceTokensProcedure,
			wantErr:   ErrPermissionDenied,
		},
		{
			name:      "AuthService.ListServiceTokens denies operator",
			principal: &Principal{Subject: "o", Roles: []string{"operator"}},
			procedure: sigilsv1connect.AuthServiceListServiceTokensProcedure,
			wantErr:   ErrPermissionDenied,
		},
		{
			name:      "AuthService.ListClusterPolicies denies viewer",
			principal: &Principal{Subject: "v", Roles: []string{"viewer"}},
			procedure: sigilsv1connect.AuthServiceListClusterPoliciesProcedure,
			wantErr:   ErrPermissionDenied,
		},
		{
			name:      "AuthService.ListAuditEvents denies viewer",
			principal: &Principal{Subject: "v", Roles: []string{"viewer"}},
			procedure: sigilsv1connect.AuthServiceListAuditEventsProcedure,
			wantErr:   ErrPermissionDenied,
		},
		{
			name:      "AuthService.ListAuditEvents denies operator+viewer",
			principal: &Principal{Subject: "ov", Roles: []string{"operator", "viewer"}},
			procedure: sigilsv1connect.AuthServiceListAuditEventsProcedure,
			wantErr:   ErrPermissionDenied,
		},
		{
			name:      "StateService.GetEncryptionPublicKey allows operator",
			principal: &Principal{Subject: "o", Roles: []string{"operator"}},
			procedure: sigilsv1connect.StateServiceGetEncryptionPublicKeyProcedure,
		},
		{
			name:      "StateService.GetEncryptionPublicKey allows viewer",
			principal: &Principal{Subject: "v", Roles: []string{"viewer"}},
			procedure: sigilsv1connect.StateServiceGetEncryptionPublicKeyProcedure,
		},
		{
			name:      "StateService.GetEncryptionPublicKey denies executor-worker",
			principal: &Principal{Subject: "w", Roles: []string{"executor-worker"}},
			procedure: sigilsv1connect.StateServiceGetEncryptionPublicKeyProcedure,
			wantErr:   ErrPermissionDenied,
		},
		{
			name:      "PatchService.ValidatePatch allows viewer",
			principal: &Principal{Subject: "v", Roles: []string{"viewer"}},
			procedure: sigilsv1connect.PatchServiceValidatePatchProcedure,
		},
		{
			name:      "PatchService.ValidatePatch denies executor-worker",
			principal: &Principal{Subject: "w", Roles: []string{"executor-worker"}},
			procedure: sigilsv1connect.PatchServiceValidatePatchProcedure,
			wantErr:   ErrPermissionDenied,
		},
		{
			name:      "CredentialService.MintTalosConfig denies viewer",
			principal: &Principal{Subject: "v", Roles: []string{"viewer"}},
			procedure: sigilsv1connect.CredentialServiceMintTalosConfigProcedure,
			wantErr:   ErrPermissionDenied,
		},
		{
			name:      "CredentialService.MintKubeconfig denies viewer",
			principal: &Principal{Subject: "v", Roles: []string{"viewer"}},
			procedure: sigilsv1connect.CredentialServiceMintKubeconfigProcedure,
			wantErr:   ErrPermissionDenied,
		},
		{
			name:      "CredentialService.MintKubeconfig allows executor-worker",
			principal: &Principal{Subject: "w", Roles: []string{"executor-worker"}},
			procedure: sigilsv1connect.CredentialServiceMintKubeconfigProcedure,
		},
		{
			name:      "RenderBootstrapConfig preview allows viewer",
			principal: &Principal{Subject: "v", Roles: []string{"viewer"}},
			procedure: sigilsv1connect.ConfigServiceRenderBootstrapConfigProcedure,
			reqMsg:    &sigilsv1.RenderBootstrapConfigRequest{MarkBootstrapApplied: false},
		},
		{
			name:      "RenderBootstrapConfig mark_bootstrap_applied=true denies viewer",
			principal: &Principal{Subject: "v", Roles: []string{"viewer"}},
			procedure: sigilsv1connect.ConfigServiceRenderBootstrapConfigProcedure,
			reqMsg:    &sigilsv1.RenderBootstrapConfigRequest{MarkBootstrapApplied: true},
			wantErr:   ErrPermissionDenied,
		},
		{
			name:      "RenderBootstrapConfig mark_bootstrap_applied=true allows operator+viewer union",
			principal: &Principal{Subject: "ov", Roles: []string{"viewer", "operator"}},
			procedure: sigilsv1connect.ConfigServiceRenderBootstrapConfigProcedure,
			reqMsg:    &sigilsv1.RenderBootstrapConfigRequest{MarkBootstrapApplied: true},
		},
		{
			name:      "RenderBootstrapConfig nil reqMsg fails closed for viewer",
			principal: &Principal{Subject: "v", Roles: []string{"viewer"}},
			procedure: sigilsv1connect.ConfigServiceRenderBootstrapConfigProcedure,
			reqMsg:    nil,
			wantErr:   ErrPermissionDenied,
		},
		{
			name:      "RenderBootstrapConfig wrong reqMsg type fails closed for viewer",
			principal: &Principal{Subject: "v", Roles: []string{"viewer"}},
			procedure: sigilsv1connect.ConfigServiceRenderBootstrapConfigProcedure,
			reqMsg:    &sigilsv1.WhoAmIRequest{},
			wantErr:   ErrPermissionDenied,
		},
		{
			name:      "RenderBootstrapConfig nil reqMsg allows operator",
			principal: &Principal{Subject: "o", Roles: []string{"operator"}},
			procedure: sigilsv1connect.ConfigServiceRenderBootstrapConfigProcedure,
			reqMsg:    nil,
		},
		{
			name:      "unknown/unannotated procedure fails closed even for admin",
			principal: &Principal{Subject: "a", Roles: []string{"admin"}},
			procedure: "/sigils.v1.UnknownService/UnannotatedMethod",
			wantErr:   ErrPermissionDenied,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := authz.AuthorizeRPCRequest(ctx, tc.principal, tc.procedure, tc.reqMsg)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("AuthorizeRPCRequest unexpected error: %v", err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("AuthorizeRPCRequest err=%v, want %v", err, tc.wantErr)
			}
		})
	}
}

type fakeAnyRequest struct {
	connect.AnyRequest
	proc   string
	msg    any
	header http.Header
}

func (r *fakeAnyRequest) Any() any            { return r.msg }
func (r *fakeAnyRequest) Spec() connect.Spec  { return connect.Spec{Procedure: r.proc} }
func (r *fakeAnyRequest) Header() http.Header { return r.header }

func TestNewConnectInterceptorValidation(t *testing.T) {
	ctx := context.Background()
	st := &noopPolicyStore{}
	chain, err := NewChain(ctx, st, Config{})
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}
	authz, err := NewAuthorizer(st, nil)
	if err != nil {
		t.Fatalf("NewAuthorizer: %v", err)
	}
	auditLogger := NewAuditLogger(st, nil)

	tests := []struct {
		name       string
		chain      *Chain
		authz      *Authorizer
		audit      *AuditLogger
		wantErrSub string
	}{
		{name: "nil chain rejected", authz: authz, audit: auditLogger, wantErrSub: "authenticator chain"},
		{name: "nil authorizer rejected", chain: chain, audit: auditLogger, wantErrSub: "authorizer"},
		{name: "nil audit logger rejected", chain: chain, authz: authz, wantErrSub: "audit logger"},
		{name: "valid dependencies succeed", chain: chain, authz: authz, audit: auditLogger},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewConnectInterceptor(tc.chain, tc.authz, tc.audit)
			if tc.wantErrSub == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErrSub) {
				t.Fatalf("err=%v, want substring %q", err, tc.wantErrSub)
			}
		})
	}
}

func TestConnectInterceptorAuditPoliciesAndFailClosed(t *testing.T) {
	ctx := context.Background()
	adminTok, _, adminHash, err := GenerateServiceToken()
	if err != nil {
		t.Fatalf("GenerateServiceToken: %v", err)
	}

	tests := []struct {
		name             string
		procedure        string
		reqMsg           any
		failAudit        bool
		wantCode         connect.Code
		wantAudited      bool
		wantResourceType string
	}{
		{
			name:        "ValidatePatch success not audited (ON_FAILURE)",
			procedure:   sigilsv1connect.PatchServiceValidatePatchProcedure,
			reqMsg:      &sigilsv1.ValidatePatchRequest{},
			wantAudited: false,
		},
		{
			name:        "GetEncryptionPublicKey success not audited (ON_FAILURE)",
			procedure:   sigilsv1connect.StateServiceGetEncryptionPublicKeyProcedure,
			reqMsg:      &sigilsv1.GetEncryptionPublicKeyRequest{},
			wantAudited: false,
		},
		{
			name:             "GetKubeconfig success audited (ALWAYS) and best-effort on write failure",
			procedure:        sigilsv1connect.CredentialServiceGetKubeconfigProcedure,
			reqMsg:           &sigilsv1.GetKubeconfigRequest{ClusterId: "c1"},
			failAudit:        true,
			wantCode:         0,
			wantAudited:      false,
			wantResourceType: "cluster",
		},
		{
			name:             "CreateCluster audited on success (ALWAYS)",
			procedure:        sigilsv1connect.ClusterServiceCreateClusterProcedure,
			reqMsg:           &sigilsv1.CreateClusterRequest{Name: "c1"},
			wantAudited:      true,
			wantResourceType: "cluster",
		},
		{
			name:        "RenderBootstrapConfig preview not audited",
			procedure:   sigilsv1connect.ConfigServiceRenderBootstrapConfigProcedure,
			reqMsg:      &sigilsv1.RenderBootstrapConfigRequest{ClusterId: "c1", MarkBootstrapApplied: false},
			wantAudited: false,
		},
		{
			name:             "RenderBootstrapConfig mark_bootstrap_applied=true audited",
			procedure:        sigilsv1connect.ConfigServiceRenderBootstrapConfigProcedure,
			reqMsg:           &sigilsv1.RenderBootstrapConfigRequest{MachineId: "m1", MarkBootstrapApplied: true},
			wantAudited:      true,
			wantResourceType: "machine",
		},
		{
			name:             "unknown procedure denied and audited",
			procedure:        "/sigils.v1.UnknownService/Nope",
			reqMsg:           &sigilsv1.WhoAmIRequest{},
			wantCode:         connect.CodePermissionDenied,
			wantAudited:      true,
			wantResourceType: "",
		},
		// All 10 AUDIT_POLICY_SECURITY_CRITICAL RPCs fail closed with CodeInternal on audit write error (S-0012 R4).
		{
			name:      "security-critical MintTalosConfig fails closed on audit error",
			procedure: sigilsv1connect.CredentialServiceMintTalosConfigProcedure,
			reqMsg:    &sigilsv1.MintTalosConfigRequest{ClusterId: "c1"},
			failAudit: true,
			wantCode:  connect.CodeInternal,
		},
		{
			name:      "security-critical MintKubeconfig fails closed on audit error",
			procedure: sigilsv1connect.CredentialServiceMintKubeconfigProcedure,
			reqMsg:    &sigilsv1.MintKubeconfigRequest{ClusterId: "c1"},
			failAudit: true,
			wantCode:  connect.CodeInternal,
		},
		{
			name:      "security-critical ExportState fails closed on audit error",
			procedure: sigilsv1connect.StateServiceExportStateProcedure,
			reqMsg:    &sigilsv1.ExportStateRequest{},
			failAudit: true,
			wantCode:  connect.CodeInternal,
		},
		{
			name:      "security-critical ImportState fails closed on audit error",
			procedure: sigilsv1connect.StateServiceImportStateProcedure,
			reqMsg:    &sigilsv1.ImportStateRequest{},
			failAudit: true,
			wantCode:  connect.CodeInternal,
		},
		{
			name:      "security-critical RotateMasterKey fails closed on audit error",
			procedure: sigilsv1connect.StateServiceRotateMasterKeyProcedure,
			reqMsg:    &sigilsv1.RotateMasterKeyRequest{},
			failAudit: true,
			wantCode:  connect.CodeInternal,
		},
		{
			name:      "security-critical ImportCluster fails closed on audit error",
			procedure: sigilsv1connect.ClusterServiceImportClusterProcedure,
			reqMsg:    &sigilsv1.ImportClusterRequest{Name: "c1"},
			failAudit: true,
			wantCode:  connect.CodeInternal,
		},
		{
			name:      "security-critical CreateServiceToken fails closed on audit error",
			procedure: sigilsv1connect.AuthServiceCreateServiceTokenProcedure,
			reqMsg:    &sigilsv1.CreateServiceTokenRequest{Name: "t1"},
			failAudit: true,
			wantCode:  connect.CodeInternal,
		},
		{
			name:      "security-critical RevokeServiceToken fails closed on audit error",
			procedure: sigilsv1connect.AuthServiceRevokeServiceTokenProcedure,
			reqMsg:    &sigilsv1.RevokeServiceTokenRequest{Id: "t1"},
			failAudit: true,
			wantCode:  connect.CodeInternal,
		},
		{
			name:      "security-critical UpsertClusterPolicy fails closed on audit error",
			procedure: sigilsv1connect.AuthServiceUpsertClusterPolicyProcedure,
			reqMsg:    &sigilsv1.UpsertClusterPolicyRequest{Policy: &sigilsv1.ClusterAccessPolicy{Name: "p1"}},
			failAudit: true,
			wantCode:  connect.CodeInternal,
		},
		{
			name:      "security-critical DeleteClusterPolicy fails closed on audit error",
			procedure: sigilsv1connect.AuthServiceDeleteClusterPolicyProcedure,
			reqMsg:    &sigilsv1.DeleteClusterPolicyRequest{Id: "p1"},
			failAudit: true,
			wantCode:  connect.CodeInternal,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st := &noopPolicyStore{failAudit: tc.failAudit}
			chain, err := NewChain(ctx, st, Config{
				StaticTokens: []StaticBootstrapToken{{
					TokenHash: adminHash,
					Subject:   "admin-user",
					Roles:     []string{"admin"},
				}},
			})
			if err != nil {
				t.Fatalf("NewChain: %v", err)
			}
			authz, err := NewAuthorizer(st, nil)
			if err != nil {
				t.Fatalf("NewAuthorizer: %v", err)
			}
			auditLogger := NewAuditLogger(st, nil)
			ic, err := NewConnectInterceptor(chain, authz, auditLogger)
			if err != nil {
				t.Fatalf("NewConnectInterceptor: %v", err)
			}

			wrapped := ic.WrapUnary(func(_ context.Context, _ connect.AnyRequest) (connect.AnyResponse, error) {
				return connect.NewResponse(&sigilsv1.WhoAmIResponse{}), nil
			})
			hdr := make(http.Header)
			hdr.Set("Authorization", "Bearer "+adminTok)
			_, callErr := wrapped(ctx, &fakeAnyRequest{
				proc:   tc.procedure,
				msg:    tc.reqMsg,
				header: hdr,
			})

			if tc.wantCode != 0 {
				if connect.CodeOf(callErr) != tc.wantCode {
					t.Fatalf("code=%v (err=%v), want %v", connect.CodeOf(callErr), callErr, tc.wantCode)
				}
			} else if callErr != nil {
				t.Fatalf("unexpected error: %v", callErr)
			}

			if !tc.failAudit {
				if tc.wantAudited && len(st.events) != 1 {
					t.Fatalf("expected 1 audit event, got %d", len(st.events))
				}
				if !tc.wantAudited && len(st.events) != 0 {
					t.Fatalf("expected 0 audit events, got %d (%+v)", len(st.events), st.events)
				}
				if tc.wantAudited && st.events[0].ResourceType != tc.wantResourceType {
					t.Fatalf("audit resource_type=%q, want %q", st.events[0].ResourceType, tc.wantResourceType)
				}
			}
		})
	}
}
