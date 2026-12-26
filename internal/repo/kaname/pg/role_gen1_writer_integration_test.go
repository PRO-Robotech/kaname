// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"

	"github.com/PRO-Robotech/corelib/operations"
	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	roleapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/role"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

func TestRoleGen1EnrolledWriterPublicCreateUpdate(t *testing.T) {
	world := delegationUCFixture(t)
	r := world.r
	owner := lifecycleOwner(r)
	groupCreationOwner(t, r, owner)
	unrelated := roleFinalCreate(t, world, nil, "role_gen1_unrelated")
	seatPool, _, diagnostic := roleActorFiniteLogin(t, r)
	seat := kanamepg.New(seatPool, nil)

	install, err := r.admin.Begin(r.ctx)
	roleFinalCleanup(t, install)
	require.NoError(t, err)
	_, err = install.Exec(r.ctx, `SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_binding_gen1_metadata_install_v1()`)
	require.NoError(t, err)
	require.NoError(t, install.Commit(r.ctx))
	base, err := kanamepg.NewEnrolledBindingMetadataWriter(r.ctx, r.repo, seat, r.bundle)
	require.NoError(t, err)
	missing, err := kanamepg.NewEnrolledRoleMutationWriter(r.ctx, base)
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	require.Nil(t, missing)

	install, err = r.admin.Begin(r.ctx)
	roleFinalCleanup(t, install)
	require.NoError(t, err)
	_, err = install.Exec(r.ctx, `SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_role_gen1_install_v1()`)
	require.NoError(t, err)
	require.NoError(t, install.Commit(r.ctx))
	command, err := kanamepg.NewEnrolledRoleMutationWriter(r.ctx, base)
	require.NoError(t, err)

	var originalVersion string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT xmin::text FROM ONLY kaname.roles WHERE id=$1`, unrelated.ID).Scan(&originalVersion))
	for _, repo := range []*kanamepg.Repository{r.repo, seat} {
		w, err := repo.Writer(r.ctx)
		roleFinalCleanup(t, w)
		require.NoError(t, err)
		_, err = w.RolesW().Update(r.ctx, domain.Role{ID: unrelated.ID, Description: "raw"}, []string{"description"})
		require.ErrorIs(t, err, iamerr.ErrInternal)
		require.EqualError(t, err, "internal: database error: sqlstate 42501")
		require.NoError(t, w.Rollback(r.ctx))
	}
	requireRoleGuard := func(err error) {
		t.Helper()
		var blocked *pgconn.PgError
		require.ErrorAs(t, err, &blocked)
		require.Equal(t, "42501", blocked.Code)
		require.Equal(t, "role_gen1_enrolled_command", blocked.ConstraintName)
	}
	_, err = r.runtime.Exec(r.ctx, `INSERT INTO kaname.roles(id,account_id,name,permissions,rules,created_at,updated_at)
VALUES('rol_gen1_raw_rejected',$1,'gen1_raw_rejected','[]',
    '[{"module":"iam","resources":["group"],"verbs":["get"]}]',now(),now())`, r.a)
	requireRoleGuard(err)
	_, err = seatPool.Exec(r.ctx, `UPDATE ONLY kaname.roles SET description='raw' WHERE id=$1`, unrelated.ID)
	requireRoleGuard(err)

	installation, err := r.repo.InstallationAuthorityWriter(r.ctx, kaname.AuthorityRole)
	roleFinalCleanup(t, installation)
	require.NoError(t, err)
	_, _, err = installation.RolesW().UpsertSystemRole(r.ctx, domain.Role{
		ID: "rol_gen1_raw_cluster", ClusterID: domain.ClusterSingletonID, Name: "gen1_raw_cluster",
		Rules: domain.Rules{{Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}}},
	})
	require.ErrorIs(t, err, iamerr.ErrInternal)
	require.EqualError(t, err, iamerr.ErrInternal.Error())
	require.NoError(t, installation.Rollback(r.ctx))
	var version string
	var rawRoles int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT xmin::text,
 (SELECT count(*) FROM ONLY kaname.roles WHERE id IN ('rol_gen1_raw_rejected','rol_gen1_raw_cluster'))
 FROM ONLY kaname.roles WHERE id=$1`, unrelated.ID).Scan(&version, &rawRoles))
	require.Equal(t, originalVersion, version)
	require.Zero(t, rawRoles)

	handler := roleapp.NewHandler(roleapp.NewCreateRoleUseCase(r.repo, world.ops, world.source),
		roleapp.NewUpdateRoleUseCase(r.repo, world.ops, world.source).WithTupleReconciler(bindingapp.NewRoleTupleReconciler()),
		nil, nil, nil).WithRoleMutationCommand(command)
	ownerCtx, memberCtx := declarerCtx(r.ctx, world.owner), declarerCtx(r.ctx, world.member)
	for _, phase := range []string{"prepared", "active"} {
		if phase == "active" {
			require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
		}
		t.Run(phase, func(t *testing.T) {
			request := &iamv1.CreateRoleRequest{AccountId: r.a, Name: "gen1_public_" + phase,
				Rules: []*iamv1.Rule{{Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}}}}
			rejected, err := handler.Create(memberCtx, request)
			require.NoError(t, err)
			denied := roleFinalAwaitOperation(t, world, rejected.GetId())
			require.NotNil(t, denied.Error)
			require.EqualValues(t, codes.PermissionDenied, denied.Error.GetCode(), "%s", diagnostic.snapshot())

			created, err := handler.Create(ownerCtx, request)
			require.NoError(t, err)
			require.Nil(t, roleFinalAwaitOperation(t, world, created.GetId()).Error, "%s", diagnostic.snapshot())
			var md iamv1.CreateRoleMetadata
			require.NoError(t, created.GetMetadata().UnmarshalTo(&md))

			update := &iamv1.UpdateRoleRequest{RoleId: md.GetRoleId(), Description: "changed",
				UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"description", "rules"}},
				Rules:      []*iamv1.Rule{{Module: "iam", Resources: []string{"group"}, Verbs: []string{"list"}}}}
			rejected, err = handler.Update(memberCtx, update)
			require.NoError(t, err)
			denied = roleFinalAwaitOperation(t, world, rejected.GetId())
			require.NotNil(t, denied.Error)
			require.EqualValues(t, codes.PermissionDenied, denied.Error.GetCode(), "%s", diagnostic.snapshot())
			updated, err := handler.Update(ownerCtx, update)
			require.NoError(t, err)
			require.Nil(t, roleFinalAwaitOperation(t, world, updated.GetId()).Error, "%s", diagnostic.snapshot())
			var description string
			var verbs []string
			var audits int
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT description,
    ARRAY(SELECT verb FROM ONLY kaname.role_verb WHERE role_id=$1 ORDER BY verb),
    (SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_payload->>'resource_id'=$1)
FROM ONLY kaname.roles WHERE id=$1`, md.GetRoleId()).Scan(&description, &verbs, &audits))
			require.Equal(t, update.GetDescription(), description)
			require.Equal(t, []string{"list"}, verbs)
			require.Equal(t, 2, audits)
		})
	}
	t.Run("verified-creation-history", func(t *testing.T) {
		caller := globalOperationLogin(t, r.ctx, r.admin, r.runtime, world.owner, "ar301")
		other := globalOperationLogin(t, r.ctx, r.admin, r.runtime, world.member, "ar302")
		ops, err := kanamepg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
		require.NoError(t, err)
		public := roleapp.NewHandler(roleapp.NewCreateRoleUseCase(r.repo, ops, world.source),
			roleapp.NewUpdateRoleUseCase(r.repo, ops, world.source), nil, nil, nil).WithRoleMutationCommand(command)
		operation, err := public.Create(caller, &iamv1.CreateRoleRequest{
			AccountId: r.a, Name: "gen1_role_history",
			Rules: []*iamv1.Rule{{Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}}},
		})
		require.NoError(t, err)
		completed := awaitOperation(t, r.ctx, ops, operation.GetId())
		require.Nil(t, completed.Error)
		var md iamv1.CreateRoleMetadata
		require.NoError(t, completed.Metadata.UnmarshalTo(&md))
		list := shared.NewResourceOperationsUseCase(ops, "iam.role", &operationListCheck{})
		page, _, err := list.Execute(caller, md.RoleId, 1, "")
		require.NoError(t, err)
		require.Len(t, page, 1)
		require.Equal(t, operation.GetId(), page[0].ID)
		require.Equal(t, "Create", shared.HistoryOperationToProto(&page[0]).GetDescription())
		page, _, err = list.Execute(other, md.RoleId, 1, "")
		require.NoError(t, err)
		require.Empty(t, page, "a different author cannot see the creator's operation")
	})
}
