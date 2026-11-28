// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	"github.com/PRO-Robotech/kaname/internal/observability/metrics"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	rolerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname/role"
	"github.com/PRO-Robotech/kaname/internal/testsupport/catalogfixture"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestCreateAndUserUnblockRequireAuthorityAtPublicStartup(t *testing.T) {
	ctx := t.Context()
	cfg := loginLaneCfg()
	t.Setenv(cfg.AuthN.BootstrapMint.ResolveSigningKeyEnv(), "")
	poolConfig, err := pgxpool.ParseConfig("postgres://kaname@localhost/kaname?sslmode=disable")
	require.NoError(t, err)
	var connections atomic.Int32
	poolConfig.BeforeConnect = func(context.Context, *pgx.ConnConfig) error {
		connections.Add(1)
		return errors.New("unexpected PostgreSQL connection")
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	primary := kanamepg.New(pool, nil)
	ops := operations.NewRepo(pool, "kaname")
	accountID := ids.NewID(domain.PrefixAccount)
	roleID := ids.NewID(domain.PrefixRole)
	readRole := roleAdmissionRead{role: domain.Role{ID: domain.RoleID(roleID), AccountID: domain.AccountID(accountID), Name: "existing_role"}}
	repo := roleAdmissionRepository{Repository: primary, read: readRole}
	svcs := buildServices(pool, nil, ops, repo, primary, catalogfixture.Source(), nil, kanamepg.NewCatalogRepo(pool),
		metrics.NewRegistry(), cfg, moduleidentity.Roster{}, nil, quietLogger())
	conn := signedUserUnblockPublicConnection(t, svcs, ops, ids.NewID(domain.PrefixUser), nil)
	caller := metadata.AppendToOutgoingContext(ctx, "test-verified-unblock-assurance", "2")

	account, err := iamv1.NewAccountServiceClient(conn).Create(caller, &iamv1.CreateAccountRequest{Name: "unsigned-account"})
	require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
	require.Nil(t, account)
	project, err := iamv1.NewProjectServiceClient(conn).Create(caller, &iamv1.CreateProjectRequest{
		AccountId: ids.NewID(domain.PrefixAccount), Name: "unsigned-project",
	})
	require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
	require.Nil(t, project)
	unblock, err := iamv1.NewUserServiceClient(conn).Unblock(caller, &iamv1.UnblockUserRequest{UserId: ids.NewID(domain.PrefixUser)})
	require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
	require.Nil(t, unblock)

	t.Run("user_invite", func(t *testing.T) {
		op, err := iamv1.NewUserServiceClient(conn).Invite(caller, &iamv1.InviteUserRequest{
			AccountId: accountID, Email: "startup-invite@example.test",
		})
		require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
		require.Nil(t, op)
	})
	t.Run("membership_create", func(t *testing.T) {
		op, err := iamv1.NewMembershipServiceClient(conn).Create(caller, &iamv1.CreateMembershipRequest{
			AccountId: accountID, Email: "startup-membership@example.test",
		})
		require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
		require.Nil(t, op)
	})

	role := iamv1.NewRoleServiceClient(conn)
	t.Run("role_create", func(t *testing.T) {
		req := &iamv1.CreateRoleRequest{
			Name: "unsigned_role", DefinitionTier: &iamv1.DefinitionTier{TierType: "iam.account", TierId: accountID},
			Rules: []*iamv1.Rule{{Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}}},
		}
		op, err := role.Create(caller, req)
		require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
		require.Nil(t, op)
		_, err = role.Create(ctx, req)
		require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
		req.Rules = nil
		_, err = role.Create(caller, req)
		require.Equal(t, codes.InvalidArgument, status.Code(err), "%v", err)
	})
	t.Run("role_update_metadata", func(t *testing.T) {
		req := &iamv1.UpdateRoleRequest{RoleId: roleID, Description: "changed", UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"description"}}}
		op, err := role.Update(caller, req)
		require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
		require.Nil(t, op)
		_, err = role.Update(ctx, req)
		require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
		req.UpdateMask.Paths = []string{"permissions"}
		_, err = role.Update(caller, req)
		require.Equal(t, codes.InvalidArgument, status.Code(err), "%v", err)
	})
	t.Run("role_update_labels", func(t *testing.T) {
		op, err := role.Update(caller, &iamv1.UpdateRoleRequest{RoleId: roleID,
			Labels:     map[string]string{"visibility": "public"},
			UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"labels"}},
		})
		require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
		require.Nil(t, op)
	})
	t.Run("role_update_rules", func(t *testing.T) {
		req := &iamv1.UpdateRoleRequest{RoleId: roleID, ResourceVersion: "1",
			Rules:      []*iamv1.Rule{{Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}}},
			UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"rules"}},
		}
		op, err := role.Update(caller, req)
		require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
		require.Nil(t, op)
		req.ResourceVersion = "2"
		_, err = role.Update(caller, req)
		require.Equal(t, codes.FailedPrecondition, status.Code(err), "%v", err)
	})
	require.Zero(t, connections.Load(), "refusals must precede database reads, operation creation and mutations")
}

func TestResourceMutationsRequireSignedDecisionsAtInternalStartup(t *testing.T) {
	ctx := t.Context()
	cfg := loginLaneCfg()
	cfg.AuthorityProtocol = config.AuthorityProtocolConfig{}
	t.Setenv(cfg.AuthN.BootstrapMint.ResolveSigningKeyEnv(), "")
	poolConfig, err := pgxpool.ParseConfig("postgres://kaname@localhost/kaname?sslmode=disable")
	require.NoError(t, err)
	var connections atomic.Int32
	poolConfig.BeforeConnect = func(context.Context, *pgx.ConnConfig) error {
		connections.Add(1)
		return errors.New("unexpected PostgreSQL connection")
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	repo := kanamepg.New(pool, nil)
	roster, err := moduleidentity.Parse([]string{"kacho/kacho-registry=module-writer"})
	require.NoError(t, err)
	svcs := buildServices(pool, nil, operations.NewRepo(pool, "kaname"), repo, repo, catalogfixture.Source(), nil,
		kanamepg.NewCatalogRepo(pool), metrics.NewRegistry(), cfg, roster, nil, quietLogger())
	client := startupModuleRegistrationClient(t, cfg, svcs, pool, nil, roster, "kacho-registry")
	registry := ids.NewID("reg")
	project := ids.NewID(domain.PrefixProject)
	version := timestamppb.Now()
	for _, tuple := range []struct {
		name     string
		subject  string
		relation string
		object   string
	}{
		{"resource", "project:" + project, "project", "registry_registry:" + registry},
		{"publication", domain.PublicationSubject, domain.PublicationRelation, "registry_repository:" + registry + "/team/app"},
	} {
		t.Run(tuple.name, func(t *testing.T) {
			registered, err := client.RegisterResource(ctx, &iamv1.RegisterResourceRequest{
				SubjectId: tuple.subject, Relation: tuple.relation, Object: tuple.object, SourceVersion: version,
			})
			require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
			require.Nil(t, registered)
			unregistered, err := client.UnregisterResource(ctx, &iamv1.UnregisterResourceRequest{
				SubjectId: tuple.subject, Relation: tuple.relation, Object: tuple.object, SourceVersion: version,
			})
			require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
			require.Nil(t, unregistered)
		})
	}
	require.Zero(t, connections.Load(), "missing signed decisions must not open a raw reader or writer")
}

// Role.Update resolves the target and its version before checking write availability.
// All actual PostgreSQL connections, including through Writer or operations, are forbidden by the test pool.
type roleAdmissionRepository struct {
	kaname.Repository
	read roleAdmissionRead
}

func (r roleAdmissionRepository) Reader(context.Context) (kaname.Reader, error) { return r.read, nil }

type roleAdmissionRead struct {
	kaname.Reader
	rolerepo.ReaderIface
	role domain.Role
}

func (r roleAdmissionRead) Roles() rolerepo.ReaderIface    { return r }
func (r roleAdmissionRead) Rollback(context.Context) error { return nil }
func (r roleAdmissionRead) GetWithVersion(context.Context, domain.RoleID) (domain.Role, string, error) {
	return r.role, "1", nil
}
