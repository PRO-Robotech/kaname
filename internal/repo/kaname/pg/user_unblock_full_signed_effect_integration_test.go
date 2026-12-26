// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestUserUnblockFullSignedEffectSQL(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	holder := seedMemberUser(t, r.ctx, r.admin, r.a, "full-unblock-owner")
	r.a = string(seedAccount(t, r.ctx, owner, "full-unblock-home", domain.UserID(holder)).ID)
	actor := seedSAID(t, r.ctx, r.admin, r.a, "full-unblock-actor")
	blocked := seedMemberUser(t, r.ctx, r.admin, r.a, "full-unblock-blocked")
	neighbor := seedMemberUser(t, r.ctx, r.admin, r.b, "full-unblock-neighbor")
	active := seedMemberUser(t, r.ctx, r.admin, r.a, "full-unblock-active")
	definition, err := owner.AddAccessLabelValues(r.ctx, kanamepg.AccessLabelDeclaration{
		Account: r.a, Module: "iam", Resource: "user", Key: "full-unblock", Values: []string{"allowed"},
	})
	require.NoError(t, err)
	scope := domain.ScopeAnchor{Type: "account", ID: r.a}
	source := seedMetadataActualApplyForSubject(t, r, domain.Subject{
		Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(actor),
	}, scope, "full_unblock_issuer", nil, definition.ID)
	wanted := seedMetadataActualApplyForSubject(t, r, domain.Subject{
		Type: domain.SubjectTypeUser, ID: domain.SubjectID(blocked),
	}, scope, "full_unblock_target", nil, definition.ID)
	seed := tokenStorageTx(t, r.ctx, r.admin)
	_, err = seed.Exec(r.ctx, `UPDATE kaname.users SET invite_status='BLOCKED' WHERE id=ANY($1::text[])`, []string{blocked, neighbor})
	require.NoError(t, err)
	_, err = seed.Exec(r.ctx, `UPDATE kaname.memberships SET state='PENDING' WHERE user_id=$1 AND account_id=$2`, blocked, r.a)
	require.NoError(t, err)
	require.NoError(t, seed.Commit(r.ctx))

	const install = `SELECT kaname.authority_user_unblock_full_install_v1($1::regrole,$2::regrole,$3,$4,$5,$6,$7)`
	const ready = `SELECT kaname.authority_user_unblock_full_ready_v1($1::oid,$2,$3,$4,$5,$6,$7)`
	const population = `(SELECT jsonb_build_object('generation',generation,'count',row_count,'revision',revision_sum)
	      FROM kaname.authority_policy_population_read(100000))`
	const prepare = `SELECT kaname.authority_user_unblock_full_prepare_v1(
	      $1,'service_account',$2,$3,$4,$5,$6,` + population + `,$7::oid,$8,$9,$10)`
	const hold = `SELECT kaname.authority_user_unblock_full_hold_v1()`
	const reserve = `SELECT kaname.authority_user_unblock_full_reserve_v1($1)`
	const readback = `SELECT kaname.authority_user_unblock_full_readback_v1($1,'service_account',$2,$3)`
	const execute = `SELECT kaname.authority_user_unblock_full_execute_v1($1)`
	const finalize = `SELECT decision_at FROM kaname.authority_policy_epoch_lock_full_v2(
	      kaname.authority_policy_epoch_read(ARRAY['*']),ARRAY[]::text[],` + population + `,100000)`
	const applyArgs = `($1,'service_account',$2,'account',$3,$4::uuid,$5,$6,'service_account',$2,
	      $7,$8,$9,$10,$11,$12,100,10,$13,$14,$15)`
	const apply = `SELECT (s->>'allowed')::boolean,(s->>'rows')::integer,(s->>'reads')::integer
	      FROM kaname.authority_user_unblock_full_apply_source_v1` + applyArgs + ` s`
	const gen1Apply = `SELECT kaname.authority_user_unblock_gen1_apply_source_v1` + applyArgs

	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	seat, seatName, _ := roleActorFiniteLogin(t, r)
	id := r.bundle.Identity()
	var runtimeOID uint32
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT session_user::regrole::oid`).Scan(&runtimeOID))
	installFull := func(revision int64, digest string) error {
		_, err := r.admin.Exec(r.ctx, install, r.role, seatName, id.ModelID, id.CatalogID, id.ProjectorVersion, revision, digest)
		return err
	}
	isReady := func(t *testing.T, revision int64, digest string, want bool) {
		t.Helper()
		var available bool
		require.NoError(t, seat.QueryRow(r.ctx, ready,
			runtimeOID, r.role, id.ModelID, id.CatalogID, id.ProjectorVersion, revision, digest).Scan(&available))
		require.Equal(t, want, available)
	}

	requireAccessDefinitionSQLState(t, installFull(0, ""), "42501")
	_, err = r.admin.Exec(r.ctx, `SELECT kaname.authority_user_unblock_gen1_effects_install_v1(
	      $1::regrole,$2::regrole,$3,$4,$5)`, r.role, seatName, id.ModelID, id.CatalogID, id.ProjectorVersion)
	require.NoError(t, err)
	require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
	require.NoError(t, owner.CloseAuthorityBundle(r.ctx))
	fullContractActivate(t, r)
	require.NoError(t, installFull(0, ""))
	require.NoError(t, installFull(0, ""))
	isReady(t, 0, "", true)
	isReady(t, 1, "sha256:"+id.ModelID, false)

	t.Run("finite-ACL", func(t *testing.T) {
		var available bool
		err := r.runtime.QueryRow(r.ctx, ready, runtimeOID, r.role, id.ModelID, id.CatalogID, id.ProjectorVersion, int64(0), "").Scan(&available)
		requireAccessDefinitionSQLState(t, err, "42501")
		_, err = seat.Exec(r.ctx, install, r.role, seatName, id.ModelID, id.CatalogID, id.ProjectorVersion, int64(0), "")
		requireAccessDefinitionSQLState(t, err, "42501")
		_, err = seat.Exec(r.ctx, `SELECT id FROM ONLY kaname.operations LIMIT 1`)
		requireAccessDefinitionSQLState(t, err, "42501")
		_, err = seat.Exec(r.ctx, `SELECT kaname._authority_user_unblock_full_request_frame_v1(false)`)
		requireAccessDefinitionSQLState(t, err, "42501")
		tx, err := seat.Begin(r.ctx)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback(r.ctx) }()
		_, err = tx.Exec(r.ctx, `SELECT kaname.authority_protocol_enter_full_v3('global',ARRAY[]::text[],'[]'::jsonb,
		    'identity',$1,$2,$3,'decision',`+population+`)`, id.ModelID, id.CatalogID, id.ProjectorVersion)
		require.NoError(t, err)
		_, err = tx.Exec(r.ctx, hold)
		requireAccessDefinitionSQLState(t, err, "42501")
		require.NoError(t, tx.Rollback(r.ctx))

		fake, err := seat.Begin(r.ctx)
		require.NoError(t, err)
		defer func() { _ = fake.Rollback(r.ctx) }()
		_, err = fake.Exec(r.ctx, `CREATE TEMP TABLE kaname_user_unblock_full_request(singleton boolean)`)
		require.NoError(t, err)
		_, err = fake.Exec(r.ctx, hold)
		requireAccessDefinitionSQLState(t, err, "42501")
	})

	ops := operations.NewRepo(r.runtime, "kaname")
	caller := operations.WithPrincipal(r.ctx, operations.Principal{Type: "service_account", ID: actor})
	newOperation := func(t *testing.T, target string) operations.Operation {
		t.Helper()
		op, err := operations.NewFromContext(caller, domain.PrefixOperationIAM, "Unblock user",
			&iamv1.UnblockUserMetadata{UserId: target, AccountId: r.a})
		require.NoError(t, err)
		require.NoError(t, ops.Create(caller, op))
		return op
	}
	claim := func(t *testing.T, op operations.Operation) {
		t.Helper()
		claimer, ok := ops.(interface {
			ClaimForExecution(context.Context, string) (bool, error)
		})
		require.True(t, ok)
		claimed, err := claimer.ClaimForExecution(caller, op.ID)
		require.NoError(t, err)
		require.True(t, claimed)
	}
	prepareArgs := func(op, target string, revision int64, digest string) []any {
		return []any{op, actor, target, id.ModelID, id.CatalogID, id.ProjectorVersion, runtimeOID, r.role, revision, digest}
	}
	refusePrepare := func(t *testing.T, args []any) {
		t.Helper()
		tx, err := seat.Begin(r.ctx)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback(r.ctx) }()
		_, err = tx.Exec(r.ctx, prepare, args...)
		requireAccessDefinitionSQLState(t, err, "42501")
	}

	type stamp struct{ rule, role, bindingXmin, bindingCtid, roleXmin, roleCtid string }
	stamps := func(binding domain.AccessBindingID) stamp {
		t.Helper()
		var s stamp
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT a.rule_fp,g.id,b.xmin::text,b.ctid::text,g.xmin::text,g.ctid::text
		  FROM ONLY kaname.access_bindings b JOIN ONLY kaname.roles g ON g.id=b.role_id
		  JOIN ONLY kaname.authority_role_access_label_rule a ON a.role_id=g.id WHERE b.id=$1 AND a.definition_id=$2::uuid`,
			binding, definition.ID).Scan(&s.rule, &s.role, &s.bindingXmin, &s.bindingCtid, &s.roleXmin, &s.roleCtid))
		return s
	}
	sourceStamp, wantedStamp := stamps(source), stamps(wanted)
	type effects struct {
		status, membership string
		audits, journal    int
	}
	snapshot := func(t *testing.T, target, audit string) effects {
		t.Helper()
		var e effects
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
		    (SELECT invite_status FROM ONLY kaname.users WHERE id=$1),
		    (SELECT state FROM ONLY kaname.memberships WHERE user_id=$1 AND account_id=$2),
		    (SELECT count(*) FROM ONLY kaname.audit_outbox WHERE id=$3),
		    (SELECT count(*) FROM ONLY kaname.resource_journal WHERE resource_kind='iam_user' AND resource_id=$1)`,
			target, r.a, audit).Scan(&e.status, &e.membership, &e.audits, &e.journal))
		return e
	}
	run := func(t *testing.T, op operations.Operation, target, audit string, revision int64, digest string, blocked, commit bool) time.Time {
		t.Helper()
		tx, err := seat.Begin(r.ctx)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback(r.ctx) }()
		_, err = tx.Exec(r.ctx, `SET LOCAL lock_timeout='1s'`)
		require.NoError(t, err)
		refuse := func(query string, args ...any) {
			t.Helper()
			child, err := tx.Begin(r.ctx)
			require.NoError(t, err)
			defer func() { _ = child.Rollback(r.ctx) }()
			_, err = child.Exec(r.ctx, query, args...)
			requireAccessDefinitionSQLState(t, err, "42501")
		}
		var start time.Time
		require.NoError(t, tx.QueryRow(r.ctx, prepare, prepareArgs(op.ID, target, revision, digest)...).Scan(&start))
		var contract, purpose string
		require.NoError(t, tx.QueryRow(r.ctx, `SELECT p->>'writer_contract',p->>'purpose'
		  FROM kaname.authority_protocol_attestation() p`).Scan(&contract, &purpose))
		require.Equal(t, "2", contract)
		require.Equal(t, "decision", purpose)
		refuse(reserve, audit)
		_, err = tx.Exec(r.ctx, hold)
		require.NoError(t, err)
		refuse(readback, op.ID, actor, target)
		_, err = tx.Exec(r.ctx, reserve, audit)
		require.NoError(t, err)
		var finalAt time.Time
		require.NoError(t, tx.QueryRow(r.ctx, finalize).Scan(&finalAt))
		require.True(t, finalAt.After(start))
		refuse(readback, op.ID, actor, holder)
		var savedStatus, savedHome string
		require.NoError(t, tx.QueryRow(r.ctx, `SELECT s->>'status',s->>'home' FROM
		  kaname.authority_user_unblock_full_readback_v1($1,'service_account',$2,$3) s`, op.ID, actor, target).
			Scan(&savedStatus, &savedHome))
		require.Equal(t, r.a, savedHome)
		if blocked {
			require.Equal(t, "BLOCKED", savedStatus)
			args := []any{target, actor, r.a, definition.ID, finalAt, source, sourceStamp.rule, sourceStamp.role,
				sourceStamp.bindingXmin, sourceStamp.bindingCtid, sourceStamp.roleXmin, sourceStamp.roleCtid,
				wanted, wantedStamp.role, wantedStamp.rule}
			refuse(gen1Apply, args...)
			var allowed bool
			var rows, reads int
			require.NoError(t, tx.QueryRow(r.ctx, apply, args...).Scan(&allowed, &rows, &reads))
			require.True(t, allowed)
			require.GreaterOrEqual(t, rows, 25)
			require.Equal(t, 10, reads)
			args[4] = finalAt.Add(time.Microsecond)
			refuse(apply, args...)
			args[4] = finalAt
			args[14] = "sibling-rule"
			refuse(apply, args...)
		} else {
			require.Equal(t, "ACTIVE", savedStatus)
		}
		response, err := proto.Marshal(&iamv1.User{Id: target, InviteStatus: iamv1.User_ACTIVE})
		require.NoError(t, err)

		// A repeated generic clock cannot substitute for the decision time used
		// by the exact readback and source ports.
		refinalize, err := tx.Begin(r.ctx)
		require.NoError(t, err)
		defer func() { _ = refinalize.Rollback(r.ctx) }()
		var later time.Time
		require.NoError(t, refinalize.QueryRow(r.ctx, finalize).Scan(&later))
		require.True(t, later.After(finalAt))
		_, err = refinalize.Exec(r.ctx, execute, response)
		requireAccessDefinitionSQLState(t, err, "42501")
		require.NoError(t, refinalize.Rollback(r.ctx))

		var appliedAt time.Time
		require.NoError(t, tx.QueryRow(r.ctx, execute, response).Scan(&appliedAt))
		require.True(t, appliedAt.Equal(finalAt))
		refuse(execute, response)
		if commit {
			require.NoError(t, tx.Commit(r.ctx))
			complete, err := ops.Get(caller, op.ID)
			require.NoError(t, err)
			require.True(t, complete.Done)
			require.Nil(t, complete.Error)
			require.True(t, appliedAt.Equal(complete.ModifiedAt))
			require.Equal(t, response, complete.Response.Value)
		}
		return appliedAt
	}

	t.Run("static-blocked-rollback-and-commit", func(t *testing.T) {
		const audit = "evt_0000000000000000083001"
		op := newOperation(t, blocked)
		refusePrepare(t, prepareArgs(op.ID, blocked, 0, ""))
		claim(t, op)
		refusePrepare(t, prepareArgs(op.ID, active, 0, ""))
		before := snapshot(t, blocked, audit)
		claimed, err := ops.Get(caller, op.ID)
		require.NoError(t, err)
		unchanged := func(t *testing.T) {
			t.Helper()
			require.Equal(t, before, snapshot(t, blocked, audit))
			pending, err := ops.Get(caller, op.ID)
			require.NoError(t, err)
			require.Equal(t, claimed, pending)
		}
		run(t, op, blocked, audit, 0, "", true, false)
		unchanged(t)

		probe := userUnblockSignedReservation{seat: seat, prepare: prepare, hold: hold, reserve: reserve, args: prepareArgs(op.ID, blocked, 0, "")}
		probe.checkOverlaps(t, r, op.ID, blocked, audit, unchanged)
		appliedAt := userUnblockWithIndependentLocks(t, r, ops, caller, blocked, neighbor, func(t *testing.T, commit bool) time.Time {
			return run(t, op, blocked, audit, 0, "", true, commit)
		}, unchanged)
		require.Equal(t, effects{"ACTIVE", "ACTIVE", before.audits + 1, before.journal + 1}, snapshot(t, blocked, audit))
		refusePrepare(t, prepareArgs(op.ID, blocked, 0, ""))
		response, err := proto.Marshal(&iamv1.User{Id: blocked, InviteStatus: iamv1.User_ACTIVE})
		require.NoError(t, err)
		requireUserUnblockExactCommit(t, r, op.ID, blocked, actor, audit, appliedAt, response)
	})
	t.Run("published-active-noop", func(t *testing.T) {
		const audit = "evt_0000000000000000083002"
		published, err := owner.BootstrapCatalogPublication(r.ctx, r.bundle, nil)
		require.NoError(t, err)
		isReady(t, 0, "", false)
		isReady(t, published.Revision, "sha256:wrong", false)
		isReady(t, published.Revision, published.Digest, true)
		requireAccessDefinitionSQLState(t, installFull(0, ""), "42501")

		op := newOperation(t, active)
		claim(t, op)
		refusePrepare(t, prepareArgs(op.ID, active, 0, ""))
		refusePrepare(t, prepareArgs(op.ID, active, published.Revision+1, published.Digest))
		before := snapshot(t, active, audit)
		run(t, op, active, audit, published.Revision, published.Digest, false, true)
		require.Equal(t, effects{"ACTIVE", "ACTIVE", before.audits + 1, before.journal}, snapshot(t, active, audit))
	})
}
