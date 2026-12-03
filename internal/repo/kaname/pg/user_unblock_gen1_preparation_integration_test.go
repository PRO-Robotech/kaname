// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/fga_outbox"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
)

func TestUserUnblockGen1Preparation(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	human := seedMemberUser(t, r.ctx, r.admin, r.a, "unblock-gen1-human")
	// The held reverse account fact uses an account ID from the normal generator.
	r.a = string(seedAccount(t, r.ctx, owner, "unblock-gen1-home", domain.UserID(human)).ID)
	machine := seedSAID(t, r.ctx, r.admin, r.a, "unblock-gen1-machine")
	noMethod := seedSAID(t, r.ctx, r.admin, r.a, "unblock-gen1-no-method")
	blocked := seedMemberUser(t, r.ctx, r.admin, r.a, "unblock-gen1-blocked")
	active := seedMemberUser(t, r.ctx, r.admin, r.a, "unblock-gen1-active")
	seed := tokenStorageTx(t, r.ctx, r.admin)
	_, err := seed.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, human)
	require.NoError(t, err)
	_, err = seed.Exec(r.ctx, `UPDATE kaname.users SET invite_status='BLOCKED' WHERE id=$1`, blocked)
	require.NoError(t, err)
	cluster := kanamepg.NewClusterAdminGrantWriter(r.admin)
	_, created, err := cluster.Grant(r.ctx, seed, domain.GrantSubjectTypeUser, domain.SubjectID(human), human)
	require.NoError(t, err)
	require.True(t, created)
	_, created, err = cluster.Grant(r.ctx, seed, domain.GrantSubjectTypeServiceAccount, domain.SubjectID(machine), human)
	require.NoError(t, err)
	require.True(t, created)
	require.NoError(t, fga_outbox.EmitWriteTx(r.ctx, seed, []clients.RelationTuple{
		{User: "user:" + human, Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID},
		{User: "service_account:" + machine, Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID},
		{User: "account:" + r.a, Relation: "account", Object: "iam_user:" + blocked},
		{User: "account:" + r.a, Relation: "account", Object: "iam_user:" + active},
		{User: "cluster:" + domain.ClusterSingletonID, Relation: "cluster", Object: "account:" + r.a},
	}))
	require.NoError(t, seed.Commit(r.ctx))

	ctxFor := func(kind, actor string) context.Context {
		ctx := operations.WithPrincipal(r.ctx, operations.Principal{Type: kind, ID: actor})
		return callerorigin.With(ctx, callerorigin.PresentedCredential)
	}
	machineCtx := ctxFor("service_account", machine)
	humanCtx := callerorigin.WithAssurance(ctxFor("user", human), "2")
	noMethodCtx := ctxFor("service_account", noMethod)
	ops := operations.NewRepo(r.runtime, "kaname")
	pending := func(t *testing.T, caller context.Context, target string) string {
		t.Helper()
		op, err := operations.NewFromContext(caller, domain.PrefixOperationIAM, "Unblock user",
			&iamv1.UnblockUserMetadata{UserId: target, AccountId: r.a})
		require.NoError(t, err)
		require.NoError(t, ops.Create(caller, op))
		return op.ID
	}

	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	seat, seatName, _ := roleActorFiniteLogin(t, r)
	executor := kanamepg.New(seat, nil)
	check := func(ctx context.Context, request, target string) (domain.InviteStatus, error) {
		return kanamepg.ProbeUserUnblockGen1PreparationForTest(ctx, r.repo, executor, r.bundle, domain.UserID(target), request)
	}

	first := pending(t, machineCtx, blocked)
	_, err = check(machineCtx, first, blocked)
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	bundle := r.bundle.Identity()
	const install = `SELECT kaname.authority_user_unblock_gen1_install_v1($1::regrole,$2::regrole,$3,$4,$5)`
	_, err = r.admin.Exec(r.ctx, install, r.role, seatName, bundle.ModelID, bundle.CatalogID, bundle.ProjectorVersion)
	require.NoError(t, err)
	const readback = `SELECT kaname.authority_user_unblock_gen1_readback_v1($1,$2,$3,$4)`
	_, err = r.runtime.Exec(r.ctx, readback, first, "service_account", machine, blocked)
	requireAccessDefinitionSQLState(t, err, "42501")
	_, err = seat.Exec(r.ctx, readback, first, "service_account", machine, blocked)
	requireAccessDefinitionSQLState(t, err, "42501")

	const hold = `SELECT kaname.authority_user_unblock_gen1_hold_v1()`
	checkScope := func(t *testing.T, caller context.Context, request, target string) (domain.UserID, domain.InviteStatus, error) {
		held, err := kanamepg.ProbeUserUnblockGen1HeldScopeForTest(caller, r.repo, executor, r.bundle, domain.UserID(target), request)
		if err != nil {
			return "", "", err
		}
		require.Equal(t, request, held.Scope.Request)
		require.Equal(t, domain.AccountID(r.a), held.Scope.Home)
		require.NotEmpty(t, held.Scope.Memberships)
		require.NotEmpty(t, held.Scope.Accounts)
		require.False(t, held.Cutoff.IsZero())
		for _, member := range held.Scope.Memberships {
			require.NotEmpty(t, member.Xmin)
			require.Len(t, member.SHA256, 64)
		}
		return held.Scope.Target, held.Scope.Status, nil
	}
	_, _, err = checkScope(t, machineCtx, first, blocked)
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	const installScope = `SELECT kaname.authority_user_unblock_gen1_sources_install_v1($1::regrole,$2::regrole,$3,$4,$5)`
	_, err = r.admin.Exec(r.ctx, installScope, r.role, seatName, bundle.ModelID, bundle.CatalogID, bundle.ProjectorVersion)
	require.NoError(t, err)
	_, err = r.runtime.Exec(r.ctx, hold)
	requireAccessDefinitionSQLState(t, err, "42501")
	_, err = seat.Exec(r.ctx, hold)
	requireAccessDefinitionSQLState(t, err, "42501")
	var coreOpen bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `
	SELECT has_function_privilege($1::name,'kaname._authority_user_unblock_prepare_v1(text,text,text,text,uuid,bigint,text)','EXECUTE')
	    OR has_function_privilege($1::name,'kaname._authority_user_unblock_hold_sources_v1(uuid,text,text,text,text)','EXECUTE')
	    OR has_function_privilege($1::name,'kaname._authority_user_unblock_effect_v1(uuid,text,timestamptz,bytea)','EXECUTE')`,
		seatName).Scan(&coreOpen))
	require.False(t, coreOpen)

	run := func(t *testing.T) {
		blockedRequest := pending(t, machineCtx, blocked)
		activeRequest := pending(t, humanCtx, active)
		deniedRequest := pending(t, noMethodCtx, blocked)
		statuses := func() string {
			t.Helper()
			var snapshot string
			require.NoError(t, r.admin.QueryRow(r.ctx, `
				SELECT jsonb_build_array(
				 (SELECT jsonb_agg(jsonb_build_array(u.xmin::text,u.ctid::text,to_jsonb(u)) ORDER BY u.id)
				   FROM ONLY kaname.users u WHERE u.id=ANY($1::text[])),
				 (SELECT jsonb_agg(jsonb_build_array(m.xmin::text,m.ctid::text,to_jsonb(m)) ORDER BY m.id)
				   FROM ONLY kaname.memberships m WHERE m.user_id=ANY($1::text[])),
				 (SELECT jsonb_agg(jsonb_build_array(o.xmin::text,o.ctid::text,to_jsonb(o)) ORDER BY o.id)
				   FROM ONLY kaname.operations o WHERE o.id=ANY($2::text[])),
				 (SELECT count(*) FROM ONLY kaname.audit_outbox a WHERE a.event_type='iam.user.unblocked'),
				 (SELECT count(*) FROM ONLY kaname.resource_journal j WHERE j.resource_kind='iam_user' AND j.resource_id=ANY($1::text[]))
				)::text`, []string{blocked, active}, []string{blockedRequest, activeRequest, deniedRequest}).Scan(&snapshot))
			return snapshot
		}
		before := statuses()
		t.Run("blocked-verified-machine", func(t *testing.T) {
			status, err := check(machineCtx, blockedRequest, blocked)
			require.NoError(t, err)
			require.Equal(t, domain.InviteStatusBlocked, status)
		})
		t.Run("active-verified-human", func(t *testing.T) {
			status, err := check(humanCtx, activeRequest, active)
			require.NoError(t, err)
			require.Equal(t, domain.InviteStatusActive, status)
			status, err = check(humanCtx, activeRequest, active)
			require.NoError(t, err)
			require.Equal(t, domain.InviteStatusActive, status)
		})
		t.Run("method-or-request-denied", func(t *testing.T) {
			_, err := check(noMethodCtx, deniedRequest, blocked)
			require.ErrorIs(t, err, iamerr.ErrPermissionDenied)
			_, err = check(machineCtx, deniedRequest, blocked)
			requireAccessDefinitionSQLState(t, err, "42501")
			_, err = check(callerorigin.WithAssurance(humanCtx, "1"), activeRequest, active)
			require.Error(t, err)
		})
		t.Run("held-scope", func(t *testing.T) {
			id, status, err := checkScope(t, machineCtx, blockedRequest, blocked)
			require.NoError(t, err)
			require.Equal(t, domain.UserID(blocked), id)
			require.Equal(t, domain.InviteStatusBlocked, status)
			id, status, err = checkScope(t, humanCtx, activeRequest, active)
			require.NoError(t, err)
			require.Equal(t, domain.UserID(active), id)
			require.Equal(t, domain.InviteStatusActive, status)
			_, _, err = checkScope(t, machineCtx, activeRequest, active)
			requireAccessDefinitionSQLState(t, err, "42501")
			_, _, err = checkScope(t, noMethodCtx, deniedRequest, blocked)
			require.ErrorIs(t, err, iamerr.ErrPermissionDenied)
		})
		require.Equal(t, before, statuses())
	}
	t.Run("prepared", run)
	require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
	t.Run("active", run)
}
