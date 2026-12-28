// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"

	"github.com/PRO-Robotech/corelib/operations"
	roleapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/role"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

// The same disposable PG16 server exercises the two writer configurations.
// Clone the freshly migrated database before its first fixture connection.
// Role setup uses the enrolled Gen1 command, registrations use FULL.
func testBindingObserverRoleOrder(t *testing.T, ctx context.Context, dsn, schema, run string) {
	t.Helper()
	cfg, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	require.Equal(t, "kacho_aa11_registration_template", cfg.ConnConfig.Database)
	cfg.ConnConfig.Database = "postgres"
	bootstrap, err := pgx.ConnectConfig(ctx, cfg.ConnConfig.Copy())
	require.NoError(t, err)
	defer bootstrap.Close(ctx)
	_, err = bootstrap.Exec(ctx, "CREATE DATABASE kaname_aa11_role TEMPLATE kacho_aa11_registration_template")
	require.NoError(t, err)
	cfg.ConnConfig.Database = "kaname_aa11_role"
	admin, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(admin.Close)
	_, account := kac127SeedUserAndAccount(t, ctx, admin, "aa11-role-owner")
	runtime, role := deliveryProtocolRuntime(t, ctx, admin)
	_, err = admin.Exec(ctx, "GRANT EXECUTE ON FUNCTION kaname.operation_hold_active_account(text,uuid) TO "+pgx.Identifier{role}.Sanitize())
	require.NoError(t, err)
	r := protocolRig{ctx: ctx, admin: admin, runtime: runtime, role: role, a: account,
		repo: kanamepg.New(runtime, nil), bundle: semanticBundleDB(t, ctx, admin)}
	owner := lifecycleOwner(r)
	user := groupCreationOwner(t, r, owner)
	require.NoError(t, owner.PrepareAuthorityBundle(ctx, r.bundle))
	pool, _, _ := roleActorFiniteLogin(t, r)
	tx, err := admin.Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx, `SELECT kaname.authority_protocol_drain();
		SELECT kaname.authority_binding_gen1_metadata_install_v1();
		SELECT kaname.authority_role_gen1_install_v1()`)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(ctx))
	base, err := kanamepg.NewEnrolledBindingMetadataWriter(ctx, r.repo, kanamepg.New(pool, nil), r.bundle)
	require.NoError(t, err)
	command, err := kanamepg.NewEnrolledRoleMutationWriter(ctx, base)
	require.NoError(t, err)
	require.NoError(t, owner.ActivateAuthorityBundle(ctx, r.bundle))
	ops, err := kanamepg.NewOperationRepo(runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(runtime, "kaname")))
	require.NoError(t, err)
	caller := globalOperationLogin(t, ctx, admin, runtime, user, "aa712")
	handler := roleapp.NewHandler(roleapp.NewCreateRoleUseCase(r.repo, ops, rolePolicyCatalog(t, r)),
		roleapp.NewUpdateRoleUseCase(r.repo, ops, rolePolicyCatalog(t, r)), nil, nil, nil).WithRoleMutationCommand(command)
	observer := renderBindingCommitObserver(t, ctx, schema, "kaname", run)
	prepareBindingCommitSchema(t, ctx, admin, schema)
	check := func(name string, attached bool) {
		t.Helper()
		_, guardErr := admin.Exec(ctx, "SELECT kaname._authority_output_guards_v1(true,true)")
		if attached {
			var pgErr *pgconn.PgError
			require.ErrorAs(t, guardErr, &pgErr)
			require.Equal(t, "42501", pgErr.Code)
			require.Equal(t, "output identity trigger contract differs", pgErr.Message)
		} else {
			require.NoError(t, guardErr)
		}
		op, err := handler.Create(caller, &iamv1.CreateRoleRequest{
			Name: name, DefinitionTier: &iamv1.DefinitionTier{TierType: "iam.account", TierId: account},
			Rules: []*iamv1.Rule{{Module: "iam", Resources: []string{"project"}, Verbs: []string{"get"}, MatchLabels: map[string]string{"ci-binding-reader": "on"}}},
		})
		require.NoError(t, err)
		done := awaitOperation(t, ctx, ops, op.GetId())
		requireResourceOperationEffect(t, r, done.ID, !attached)
		var md iamv1.CreateRoleMetadata
		require.NoError(t, op.GetMetadata().UnmarshalTo(&md))
		require.NotEmpty(t, md.RoleId)
		// Each request is independent. No retry of an uncertain effect.
		want := 1
		if attached {
			want = 0
			require.NotNil(t, done.Error)
			require.EqualValues(t, codes.Internal, done.Error.GetCode())
		} else {
			require.Nil(t, done.Error)
		}
		var effects []int32
		require.NoError(t, admin.QueryRow(ctx, `SELECT ARRAY[
			(SELECT count(*) FROM ONLY kaname.roles WHERE id=$1 OR (name=$2 AND account_id=$3)),
			(SELECT count(*) FROM ONLY kaname.role_rule_selectors WHERE role_id=$1 AND live),
			(SELECT count(*) FROM ONLY kaname.role_verb WHERE role_id=$1),
			(SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_payload->>'resource_id'=$1),
			(SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox WHERE object_type='iam.role' AND object_id=$1)
		]::int[]`, md.RoleId, name, account).Scan(&effects))
		for _, n := range effects {
			require.EqualValues(t, want, n)
		}
	}
	check("aa11_before_observer", false)
	execBindingCommitObserverSQL(t, ctx, admin, "install", observer.Install)
	check("aa11_with_observer", true)
	execBindingCommitObserverSQL(t, ctx, admin, "cleanup", observer.Cleanup)
	check("aa11_after_observer", false)
}
