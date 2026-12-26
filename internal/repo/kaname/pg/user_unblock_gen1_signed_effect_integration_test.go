// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/fga_outbox"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

func TestUserUnblockGen1SignedEffectSQL(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	holder := seedMemberUser(t, r.ctx, r.admin, r.a, "unblock-ports-owner")
	r.a = string(seedAccount(t, r.ctx, owner, "unblock-ports-home", domain.UserID(holder)).ID)
	actor := seedSAID(t, r.ctx, r.admin, r.a, "unblock-ports-actor")
	sibling := seedSAID(t, r.ctx, r.admin, r.a, "unblock-ports-sibling")
	blocked := seedMemberUser(t, r.ctx, r.admin, r.a, "unblock-ports-blocked")
	neighbor := seedMemberUser(t, r.ctx, r.admin, r.b, "unblock-ports-neighbor")
	active := seedMemberUser(t, r.ctx, r.admin, r.a, "unblock-ports-active")
	heldBlocked := seedMemberUser(t, r.ctx, r.admin, r.a, "unblock-held-blocked")
	heldPromote := seedMemberUser(t, r.ctx, r.admin, r.a, "unblock-held-pending-home")
	promote := seedMemberUser(t, r.ctx, r.admin, r.a, "unblock-ports-pending-home")

	definition, err := owner.AddAccessLabelValues(r.ctx, kanamepg.AccessLabelDeclaration{
		Account: r.a, Module: "iam", Resource: "user", Key: "unblock-ports", Values: []string{"allowed"},
	})
	require.NoError(t, err)
	siblingDefinition, err := owner.AddAccessLabelValues(r.ctx, kanamepg.AccessLabelDeclaration{
		Account: r.a, Module: "iam", Resource: "user", Key: "unblock-sibling", Values: []string{"allowed"},
	})
	require.NoError(t, err)
	scope := domain.ScopeAnchor{Type: "account", ID: r.a}
	grant := func(kind domain.SubjectType, id, name string) domain.AccessBindingID {
		return seedMetadataActualApplyForSubject(t, r, domain.Subject{Type: kind, ID: domain.SubjectID(id)},
			scope, domain.RoleName(name), nil, definition.ID)
	}
	source := grant(domain.SubjectTypeServiceAccount, actor, "unblock_ports_issuer")
	wanted := grant(domain.SubjectTypeUser, blocked, "unblock_ports_target")
	grant(domain.SubjectTypeUser, heldBlocked, "unblock_held_target")
	seedMetadataActualApplyForSubject(t, r, domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(sibling)},
		scope, "unblock_held_sibling", nil, siblingDefinition.ID)
	seed := tokenStorageTx(t, r.ctx, r.admin)
	_, err = seed.Exec(r.ctx, `UPDATE kaname.users SET invite_status='BLOCKED' WHERE id=ANY($1::text[])`, []string{blocked, heldBlocked, neighbor})
	require.NoError(t, err)
	_, err = seed.Exec(r.ctx, `UPDATE kaname.memberships SET state='PENDING' WHERE user_id=ANY($1::text[]) AND account_id=$2`, []string{blocked, promote, heldPromote}, r.a)
	require.NoError(t, err)
	for _, machine := range []string{actor, sibling} {
		_, granted, err := kanamepg.NewClusterAdminGrantWriter(r.admin).Grant(r.ctx, seed, domain.GrantSubjectTypeServiceAccount, domain.SubjectID(machine), holder)
		require.NoError(t, err)
		require.True(t, granted)
		require.NoError(t, fga_outbox.EmitWriteTx(r.ctx, seed, []clients.RelationTuple{
			{User: "service_account:" + machine, Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID},
		}))
	}
	require.NoError(t, fga_outbox.EmitWriteTx(r.ctx, seed, []clients.RelationTuple{
		{User: "user:" + heldBlocked, Relation: "subject", Object: "iam_user:" + heldBlocked},
		{User: "account:" + r.a, Relation: "account", Object: "iam_user:" + heldBlocked},
		{User: "account:" + r.a, Relation: "account", Object: "iam_user:" + heldPromote},
		{User: "cluster:" + domain.ClusterSingletonID, Relation: "cluster", Object: "account:" + r.a},
	}))
	require.NoError(t, seed.Commit(r.ctx))

	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	seat, seatName, _ := roleActorFiniteLogin(t, r)
	require.NoError(t, pgx.BeginFunc(r.ctx, r.admin, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.ctx, `SELECT kaname.authority_protocol_drain()`); err != nil {
			return err
		}
		_, err := tx.Exec(r.ctx, `SELECT kaname.authority_group_create_install_v1($1::regrole,$2::regrole)`, r.role, seatName)
		return err
	}))
	id := r.bundle.Identity()
	const install = `SELECT kaname.authority_user_unblock_gen1_effects_install_v1($1::regrole,$2::regrole,$3,$4,$5)`
	const ready = `SELECT kaname.authority_user_unblock_gen1_effects_ready_v1($1::oid,$2,$3,$4,$5)`
	const reserve = `SELECT kaname.authority_user_unblock_gen1_reserve_v1($1)`
	const execute = `SELECT kaname.authority_user_unblock_gen1_execute_v1($1)`
	const population = `(SELECT jsonb_build_object('generation',generation,'count',row_count,'revision',revision_sum)
	      FROM kaname.authority_policy_population_read(100000))`
	const prepare = `SELECT kaname.authority_user_unblock_gen1_prepare_v1($1,'service_account',$2,$3,$4,$5,$6,` + population + `,$7::oid,$8)`
	const hold = `SELECT kaname.authority_user_unblock_gen1_hold_v1()`
	const apply = `SELECT
	    (s->>'allowed')::boolean,(s->>'rows')::integer,(s->>'reads')::integer
	    FROM kaname.authority_user_unblock_gen1_apply_source_v1(
	      $1,'service_account',$2,'account',$3,$4::uuid,$5,$6,'service_account',$2,
	      $7,$8,$9,$10,$11,$12,100,10,$13,$14,$15) s`
	var runtimeOID uint32
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT session_user::regrole::oid`).Scan(&runtimeOID))
	readyArgs := []any{runtimeOID, r.role, id.ModelID, id.CatalogID, id.ProjectorVersion}

	executor := kanamepg.New(seat, nil)
	_, err = kanamepg.NewStagedUserUnblockWriter(r.ctx, r.repo, executor, r.bundle)
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	var uninstalled bool
	err = seat.QueryRow(r.ctx, ready, readyArgs...).Scan(&uninstalled)
	requireAccessDefinitionSQLState(t, err, "42501")
	for range 2 {
		_, err = r.admin.Exec(r.ctx, install, r.role, seatName, id.ModelID, id.CatalogID, id.ProjectorVersion)
		require.NoError(t, err)
	}

	t.Run("finite-ACL", func(t *testing.T) {
		var available bool
		require.NoError(t, seat.QueryRow(r.ctx, ready, readyArgs...).Scan(&available))
		require.True(t, available)
		err := r.runtime.QueryRow(r.ctx, ready, readyArgs...).Scan(&available)
		requireAccessDefinitionSQLState(t, err, "42501")
		require.NoError(t, seat.QueryRow(r.ctx, `SELECT kaname.authority_group_create_ready_v1($1::oid,$2)`, runtimeOID, r.role).Scan(&available))
		require.True(t, available, "same-pair installation preserves the group-creation grants")
		var leaked int
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM pg_proc p
		  WHERE p.pronamespace='kaname'::regnamespace
		    AND (starts_with(p.proname::text,'_authority_user_unblock_') AND has_function_privilege($2::name,p.oid,'EXECUTE')
		         OR (starts_with(p.proname::text,'_authority_user_unblock_')
		            OR starts_with(p.proname::text,'authority_user_unblock_gen1_'))
		            AND has_function_privilege($1::name,p.oid,'EXECUTE'))`, r.role, seatName).Scan(&leaked))
		require.Zero(t, leaked)
		_, err = seat.Exec(r.ctx, reserve, "evt_0000000000000000081000")
		requireAccessDefinitionSQLState(t, err, "42501")
	})

	type coordinates struct {
		rule, role, bindingXmin, bindingCtid, roleXmin, roleCtid string
	}
	stamps := func(t *testing.T, binding domain.AccessBindingID) coordinates {
		t.Helper()
		var c coordinates
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT a.rule_fp,g.id,b.xmin::text,b.ctid::text,g.xmin::text,g.ctid::text
		    FROM ONLY kaname.access_bindings b JOIN ONLY kaname.roles g ON g.id=b.role_id
		    JOIN ONLY kaname.authority_role_access_label_rule a ON a.role_id=g.id WHERE b.id=$1 AND a.definition_id=$2::uuid`,
			binding, definition.ID).Scan(&c.rule, &c.role, &c.bindingXmin, &c.bindingCtid, &c.roleXmin, &c.roleCtid))
		return c
	}
	sourceStamp, wantedStamp := stamps(t, source), stamps(t, wanted)
	ops := operations.NewRepo(r.runtime, "kaname")
	caller := operations.WithPrincipal(r.ctx, operations.Principal{Type: "service_account", ID: actor})
	t.Run("held-Go", func(t *testing.T) {
		writer, err := kanamepg.NewStagedUserUnblockWriter(r.ctx, r.repo, executor, r.bundle)
		require.NoError(t, err)
		claimer := ops.(interface {
			ClaimForExecution(context.Context, string) (bool, error)
		})
		run := func(t *testing.T, callerID, target string, status domain.InviteStatus, allowed bool) {
			t.Helper()
			principal := operations.Principal{Type: "service_account", ID: callerID}
			actor := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(callerID)}
			ctx := callerorigin.With(operations.WithPrincipal(r.ctx, principal), callerorigin.PresentedCredential)
			op, err := operations.NewFromContext(ctx, domain.PrefixOperationIAM, "Unblock user",
				&iamv1.UnblockUserMetadata{UserId: target, AccountId: r.a})
			require.NoError(t, err)
			require.NoError(t, ops.Create(ctx, op))
			apply := func() (*anypb.Any, error) {
				return writer.UnblockUser(ctx, actor, domain.UserID(target), domain.AccountID(r.a), op.ID)
			}
			_, err = apply()
			require.ErrorIs(t, err, iamerr.ErrUnavailable)
			claimed, err := claimer.ClaimForExecution(ctx, op.ID)
			require.NoError(t, err)
			require.True(t, claimed)
			count := func() (audit, journal int) {
				t.Helper()
				require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
				  (SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_type='iam.user.unblocked' AND event_payload->>'resource_id'=$1),
				  (SELECT count(*) FROM ONLY kaname.resource_journal WHERE resource_kind='iam_user' AND resource_id=$1)`, target).
					Scan(&audit, &journal))
				return
			}
			beforeAudit, beforeJournal := count()
			var result *anypb.Any
			if allowed && status == domain.InviteStatusBlocked {
				barrier := newSnapshotRace(t, r, "SELECT kaname.authority_user_unblock_gen1_prepare_v1", "full policy population changed")
				contended, buildErr := kanamepg.NewStagedUserUnblockWriter(ctx, r.repo, barrier.repo(t, r, seat), r.bundle)
				require.NoError(t, buildErr)
				err = barrier.run(t, r, func() error {
					var effectErr error
					result, effectErr = contended.UnblockUser(ctx, actor, domain.UserID(target), domain.AccountID(r.a), op.ID)
					return effectErr
				})
			} else {
				result, err = apply()
			}
			complete, getErr := ops.Get(r.ctx, op.ID)
			require.NoError(t, getErr)
			audit, journal := count()
			var actual domain.InviteStatus
			var state domain.MembershipState
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT u.invite_status,m.state
			    FROM ONLY kaname.users u JOIN ONLY kaname.memberships m ON m.user_id=u.id
			    WHERE u.id=$1 AND m.account_id=$2`, target, r.a).Scan(&actual, &state))
			if !allowed {
				require.ErrorIs(t, err, iamerr.ErrPermissionDenied)
				require.Nil(t, result)
				require.False(t, complete.Done)
				require.Equal(t, beforeAudit, audit)
				require.Equal(t, beforeJournal, journal)
				require.Equal(t, status, actual)
				return
			}
			require.NoError(t, err)
			require.True(t, complete.Done)
			require.Nil(t, complete.Error)
			require.Equal(t, result.GetValue(), complete.Response.GetValue())
			var user iamv1.User
			require.NoError(t, result.UnmarshalTo(&user))
			require.Equal(t, target, user.GetId())
			require.Equal(t, iamv1.User_ACTIVE, user.GetInviteStatus())
			require.Equal(t, domain.InviteStatusActive, actual)
			require.Equal(t, domain.MembershipStateActive, state)
			require.Equal(t, beforeAudit+1, audit)
			if status == domain.InviteStatusBlocked {
				beforeJournal++
			}
			require.Equal(t, beforeJournal, journal)
		}
		t.Run("blocked-sibling-Apply-denied", func(t *testing.T) { run(t, sibling, heldBlocked, domain.InviteStatusBlocked, false) })
		t.Run("blocked-exact-Apply-committed", func(t *testing.T) { run(t, actor, heldBlocked, domain.InviteStatusBlocked, true) })
		t.Run("active-home-disclosure-committed", func(t *testing.T) { run(t, actor, heldPromote, domain.InviteStatusActive, true) })
	})

	for _, tc := range []struct {
		name, target, audit string
		disclosure, journal bool
	}{
		{name: "blocked", target: blocked, audit: "evt_0000000000000000081001", disclosure: true, journal: true},
		{name: "active", target: active, audit: "evt_0000000000000000081002"},
		{name: "active-pending-home", target: promote, audit: "evt_0000000000000000081003", disclosure: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			op, err := operations.NewFromContext(caller, domain.PrefixOperationIAM, "Unblock user",
				&iamv1.UnblockUserMetadata{UserId: tc.target, AccountId: r.a})
			require.NoError(t, err)
			require.NoError(t, ops.Create(caller, op))
			claimer, ok := ops.(interface {
				ClaimForExecution(context.Context, string) (bool, error)
			})
			require.True(t, ok)
			claimed, err := claimer.ClaimForExecution(caller, op.ID)
			require.NoError(t, err)
			require.True(t, claimed)
			claimedOp, err := ops.Get(r.ctx, op.ID)
			require.NoError(t, err)
			response, err := proto.Marshal(&iamv1.User{Id: tc.target, InviteStatus: iamv1.User_ACTIVE})
			require.NoError(t, err)

			snapshot := func(t *testing.T) string {
				t.Helper()
				var image string
				require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT jsonb_build_array(
				    (SELECT to_jsonb(u) FROM ONLY kaname.users u WHERE id=$1),
				    (SELECT to_jsonb(m) FROM ONLY kaname.memberships m WHERE user_id=$1 AND account_id=$2),
				    (SELECT count(*) FROM ONLY kaname.audit_outbox WHERE id=$3),
				    (SELECT count(*) FROM ONLY kaname.resource_journal WHERE resource_kind='iam_user' AND resource_id=$1))::text`,
					tc.target, r.a, tc.audit).Scan(&image))
				return image
			}
			before := snapshot(t)
			var priorJournal int
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM ONLY kaname.resource_journal WHERE resource_kind='iam_user' AND resource_id=$1`, tc.target).Scan(&priorJournal))

			prepareArgs := []any{op.ID, actor, tc.target, id.ModelID, id.CatalogID, id.ProjectorVersion, runtimeOID, r.role}
			run := func(t *testing.T, commit bool) time.Time {
				t.Helper()
				tx, err := seat.Begin(r.ctx)
				require.NoError(t, err)
				defer func() { _ = tx.Rollback(r.ctx) }()
				_, err = tx.Exec(r.ctx, `SET LOCAL lock_timeout='1s'`)
				require.NoError(t, err)
				refuse := func(sql string, args ...any) {
					t.Helper()
					sub, err := tx.Begin(r.ctx)
					require.NoError(t, err)
					defer func() { _ = sub.Rollback(r.ctx) }()
					_, err = sub.Exec(r.ctx, sql, args...)
					requireAccessDefinitionSQLState(t, err, "42501")
				}
				_, err = tx.Exec(r.ctx, prepare, prepareArgs...)
				require.NoError(t, err)
				_, err = tx.Exec(r.ctx, hold)
				require.NoError(t, err)
				var native, grants, disclosure bool
				require.NoError(t, tx.QueryRow(r.ctx, `SELECT
				    count(*) FILTER (WHERE relation='kaname.resource_scope_edge'::regclass AND mode='AccessShareLock')=1,
				    count(*) FILTER (WHERE relation IN ('kaname.clusters'::regclass,'kaname.cluster_admin_grants'::regclass,
				      'kaname.service_accounts'::regclass) AND mode='ShareLock')=3,
				    count(*) FILTER (WHERE relation IN ('kaname.access_bindings'::regclass,'kaname.access_binding_subjects'::regclass)
				      AND mode='ShareLock')=2
				    FROM pg_locks WHERE pid=pg_backend_pid() AND locktype='relation' AND granted`).Scan(&native, &grants, &disclosure))
				require.True(t, native)
				require.True(t, grants)
				require.Equal(t, tc.disclosure, disclosure)

				refuse(execute, response)
				_, err = tx.Exec(r.ctx, reserve, tc.audit)
				require.NoError(t, err)
				refuse(reserve, tc.audit)
				var finalAt time.Time
				require.NoError(t, tx.QueryRow(r.ctx, `SELECT decision_at FROM kaname.authority_policy_epoch_lock_full_v2(
				      kaname.authority_policy_epoch_read(ARRAY['*']),ARRAY[]::text[],`+population+`,100000)`).Scan(&finalAt))
				refuse(reserve, tc.audit)
				if tc.journal {
					args := []any{tc.target, actor, r.a, definition.ID, finalAt, source, sourceStamp.rule, sourceStamp.role,
						sourceStamp.bindingXmin, sourceStamp.bindingCtid, sourceStamp.roleXmin, sourceStamp.roleCtid, wanted, wantedStamp.role, wantedStamp.rule}
					var allowed bool
					var rows, reads int
					require.NoError(t, tx.QueryRow(r.ctx, apply, args...).Scan(&allowed, &rows, &reads))
					require.True(t, allowed)
					require.GreaterOrEqual(t, rows, 25)
					require.Equal(t, 10, reads)
					args[0] = active
					refuse(apply, args...)
					args[0] = tc.target
					args[4] = finalAt.Add(time.Microsecond)
					refuse(apply, args...)
				}
				var appliedAt time.Time
				require.NoError(t, tx.QueryRow(r.ctx, execute, response).Scan(&appliedAt))
				require.True(t, finalAt.Equal(appliedAt))
				refuse(execute, response)
				if commit {
					require.NoError(t, tx.Commit(r.ctx))
				}
				return appliedAt
			}

			var appliedAt time.Time
			if tc.journal {
				unchanged := func(t *testing.T) {
					t.Helper()
					require.Equal(t, before, snapshot(t))
					pending, err := ops.Get(r.ctx, op.ID)
					require.NoError(t, err)
					require.Equal(t, claimedOp, pending)
				}
				run(t, false)
				unchanged(t)
				probe := userUnblockSignedReservation{seat: seat, prepare: prepare, hold: hold, reserve: reserve, args: prepareArgs}
				probe.checkOverlaps(t, r, op.ID, tc.target, tc.audit, unchanged)
				appliedAt = userUnblockWithIndependentLocks(t, r, ops, caller, tc.target, neighbor, run, unchanged)
				requireAccessDefinitionSQLState(t, probe.try(t, r.ctx, tc.audit), "42501")
				requireUserUnblockExactCommit(t, r, op.ID, tc.target, actor, tc.audit, appliedAt, response)
			} else {
				appliedAt = run(t, true)
			}
			complete, err := ops.Get(r.ctx, op.ID)
			require.NoError(t, err)
			require.True(t, complete.Done)
			require.Nil(t, complete.Error)
			require.True(t, appliedAt.Equal(complete.ModifiedAt))
			require.Equal(t, response, complete.Response.Value)
			var status, state string
			var journal, audit int
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
			    (SELECT invite_status FROM ONLY kaname.users WHERE id=$1),
			    (SELECT state FROM ONLY kaname.memberships WHERE user_id=$1 AND account_id=$2),
			    (SELECT count(*) FROM ONLY kaname.resource_journal WHERE resource_kind='iam_user' AND resource_id=$1),
			    (SELECT count(*) FROM ONLY kaname.audit_outbox WHERE id=$3 AND event_type='iam.user.unblocked'
			       AND created_at=$4 AND event_payload->>'actor'=$5 AND event_payload->>'resource_id'=$1)`,
				tc.target, r.a, tc.audit, appliedAt, actor).Scan(&status, &state, &journal, &audit))
			require.Equal(t, "ACTIVE", status)
			require.Equal(t, "ACTIVE", state)
			if tc.journal {
				priorJournal++
			}
			require.Equal(t, priorJournal, journal)
			require.Equal(t, 1, audit)
		})
	}
}
