// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func suspensionLogin(t *testing.T, r protocolRig, who, tag string) (context.Context, domain.HumanSessionID) {
	t.Helper()
	raw, s := forwardedOperationLoginACR(t, r.ctx, r.admin, who, tag, "2")
	_, valid := domain.ParseHumanSessionID(string(s.ID))
	require.True(t, valid)
	_, err := r.admin.Exec(r.ctx, `INSERT INTO kaname.user_login_methods (user_id,kind,verifier,state)
 VALUES ($1,'totp','material','active')`, who)
	require.NoError(t, err)
	refreshSuspensionFactor(t, r, s.ID, true)
	return edgecredential.From(raw), s.ID
}

func refreshSuspensionFactor(t *testing.T, r protocolRig, sid domain.HumanSessionID, valid bool) {
	t.Helper()
	changed, err := r.admin.Exec(r.ctx, `UPDATE kaname.human_sessions SET
 second_factor_verified_at=CASE WHEN $2 THEN clock_timestamp() END,
 assurance_level='2',presented_methods=ARRAY['password','totp'] WHERE id=$1`, string(sid), valid)
	require.NoError(t, err)
	require.EqualValues(t, 1, changed.RowsAffected())
}

func suspensionControl(t *testing.T, r protocolRig) (*pg.AccountSuspensionControl, *pg.OperationRepo) {
	t.Helper()
	ops, err := pg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
	require.NoError(t, err)
	c, err := pg.NewAccountSuspensionControl(r.ctx, r.repo, r.bundle, ops)
	require.NoError(t, err)
	return c, ops
}

func checkTransitions(t *testing.T, r protocolRig, ops, revision int) {
	t.Helper()
	checkAccountTransitions(t, r, r.a, ops, revision)
}

func checkAccountTransitions(t *testing.T, r protocolRig, target string, ops, revision int) {
	t.Helper()
	var commands, receipts, events, audits, current int
	var suspended bool
	err := r.admin.QueryRow(r.ctx, `SELECT
 (SELECT count(*) FROM kaname.authority_account_access_commands WHERE account_id=$1),
 (SELECT count(*) FROM kaname.operations WHERE account_id=$1 AND metadata_type IN
  ('type.googleapis.com/kaname.cloud.iam.v1.SuspendAccountMetadata','type.googleapis.com/kaname.cloud.iam.v1.ResumeAccountMetadata')),
 (SELECT count(*) FROM kaname.authority_account_access_events e JOIN kaname.operations o ON o.id=e.operation_id
  WHERE e.account_id=$1 AND o.done AND o.error_code IS NULL AND e.revision>0 AND e.changed_at=o.modified_at),
 (SELECT count(*) FROM kaname.audit_outbox a JOIN kaname.authority_account_access_events e
 ON a.event_payload->>'operation_id'=e.operation_id AND (a.event_payload->>'revision')::bigint=e.revision
 WHERE e.account_id=$1 AND a.tenant_account_id=$1 AND a.event_payload->>'account_id'=$1
 AND a.event_type=CASE WHEN e.suspended THEN 'iam.account.suspended' ELSE 'iam.account.resumed' END),
 (SELECT revision FROM kaname.authority_account_access_state WHERE account_id=$1),
 (SELECT suspended FROM kaname.authority_account_access_state WHERE account_id=$1)`, target).Scan(&commands, &receipts, &events, &audits, &current, &suspended)
	require.NoError(t, err)
	require.Equal(t, []int{ops, ops, revision, revision, revision}, []int{commands, receipts, events, audits, current})
	require.Equal(t, revision%2 == 1, suspended)
}

// Observe only the invalidation fields through a second, read-only
// connection to the test primary. No change to runtime journal privileges.
// READ COMMITTED gives one fresh snapshot per poll, including the fallback
// state if the caller lost a notification or presents a stale cursor.
type accessObservation struct {
	instance string
	head     int
	held     bool
	next     int
	stop     bool
}

func observeAccountChanges(t *testing.T, r protocolRig) func(string, string, int) accessObservation {
	t.Helper()
	reader, err := r.admin.BeginTx(r.ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.ReadCommitted})
	require.NoError(t, err)
	t.Cleanup(func() { _ = reader.Rollback(r.ctx) })
	return func(account, generation string, after int) accessObservation {
		t.Helper()
		var result accessObservation
		err := reader.QueryRow(r.ctx, `SELECT t.generation::text, s.revision, s.suspended,
 coalesce(e.revision,0),coalesce(e.suspended,false)
 FROM kaname.operation_live_target('iam.account',$1) t
 JOIN ONLY kaname.authority_account_access_state s ON s.account_id=t.account_id
 LEFT JOIN LATERAL (
     SELECT revision,suspended FROM ONLY kaname.authority_account_access_events
     WHERE account_id=t.account_id AND generation=t.generation
       AND generation::text=$2 AND revision>$3
     ORDER BY revision LIMIT 1
 ) e ON true WHERE t.account_id=$1`, account, generation, after).Scan(&result.instance, &result.head, &result.held, &result.next, &result.stop)
		require.NoError(t, err)
		require.NotEmpty(t, result.instance)
		return result
	}
}

func TestAccountSuspensionCommands(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	t.Run("administrative-reset", checkSuspensionFactorReset)
	f, operator := prepareSuspensionOperator(t, false)
	r := f.r
	c, _ := suspensionControl(t, r)
	ctx, sid := suspensionLogin(t, r, operator, "cd42")
	in := domain.AccountAccessChange{Account: domain.AccountID(r.a), Reason: domain.SuspendForAbuse, Key: "suspend-a"}
	denied := func(input domain.AccountAccessChange, want codes.Code) {
		t.Helper()
		op, e := c.ChangeAccountAccess(ctx, input)
		require.Nil(t, op)
		require.Equal(t, want, status.Code(e), "%v", e)
	}
	success := func(input domain.AccountAccessChange) string {
		t.Helper()
		op, e := c.ChangeAccountAccess(ctx, input)
		require.NoError(t, e)
		require.NotEmpty(t, op.ID)
		require.True(t, op.Done)
		require.Nil(t, op.Error)
		return op.ID
	}
	denied(in, codes.PermissionDenied)
	missing := in
	missing.Account = "aid36-absent"
	denied(missing, codes.PermissionDenied)
	for _, id := range []domain.AccountID{in.Account, missing.Account} {
		denied(domain.AccountAccessChange{Account: id, Reason: domain.ResumeAfterAbuse, ExpectedRevision: 1, Key: "aid36-resume"}, codes.PermissionDenied)
	}
	checkTransitions(t, r, 0, 0)
	grant, err := f.grant.Execute(f.ctx(), iamv1.ClusterGrantSubjectType_USER, operator)
	require.NoError(t, err)
	require.Nil(t, grant.GetError())
	refreshSuspensionFactor(t, r, sid, false)
	denied(in, codes.PermissionDenied)
	checkTransitions(t, r, 0, 0)
	refreshSuspensionFactor(t, r, sid, true)
	first, finish, err := c.AdmitAccountAccessForTest(ctx, in)
	require.NoError(t, err)
	require.NotNil(t, finish)
	checkTransitions(t, r, 1, 0)
	poll := observeAccountChanges(t, r)
	a := poll(r.a, "", 0)
	b := poll(r.b, "", 0)
	require.Equal(t, accessObservation{instance: a.instance}, a)
	require.Equal(t, accessObservation{instance: b.instance}, b)
	require.NotEqual(t, a.instance, b.instance)
	// A is admitted but unfinished. Committing B first may only advance B.
	success(domain.AccountAccessChange{Account: domain.AccountID(r.b), Reason: domain.SuspendForAbuse, Key: "suspend-b"})
	heldB := accessObservation{instance: b.instance, head: 1, held: true, next: 1, stop: true}
	require.Equal(t, heldB, poll(r.b, b.instance, 0))
	require.Equal(t, a, poll(r.a, a.instance, 0))
	result, err := finish()
	require.NoError(t, err)
	require.Nil(t, result.Error)
	require.Equal(t, first, success(in))
	checkTransitions(t, r, 1, 1)
	heldA := accessObservation{instance: a.instance, head: 1, held: true, next: 1, stop: true}
	require.Equal(t, heldA, poll(r.a, a.instance, 0))
	// Losing the first response and retrying delivers the same transition.
	require.Equal(t, heldA, poll(r.a, a.instance, 0))
	require.Equal(t, accessObservation{instance: a.instance, head: 1, held: true}, poll(r.a, a.instance, 1))
	restore := domain.AccountAccessChange{Account: in.Account, Reason: domain.ResumeAfterAbuse, ExpectedRevision: 1, Key: in.Key}
	denied(restore, codes.AlreadyExists)
	restore.Key = "resume-a"
	id := success(restore)
	require.Equal(t, id, success(restore))
	require.NotEqual(t, first, id)
	checkTransitions(t, r, 2, 2)
	in.Key = "suspend-again"
	success(in)
	restore.Key = "stale"
	denied(restore, codes.FailedPrecondition)
	checkTransitions(t, r, 3, 3)
	// A delayed resume event must not restore access. The current snapshot
	// already includes the subsequent suspension even with a one-item page.
	require.Equal(t, accessObservation{instance: a.instance, head: 3, held: true, next: 2}, poll(r.a, a.instance, 1))
	require.Equal(t, accessObservation{instance: a.instance, head: 3, held: true, next: 3, stop: true}, poll(r.a, a.instance, 2))
	// An unrelated or lost cursor can only recover from the current state.
	for _, generation := range []string{"", b.instance} {
		require.Equal(t, accessObservation{instance: a.instance, head: 3, held: true}, poll(r.a, generation, 0))
	}
	require.Equal(t, accessObservation{instance: a.instance, head: 3, held: true}, poll(r.a, a.instance, 3))
	require.Equal(t, heldB, poll(r.b, b.instance, 0))
	restore.ExpectedRevision = 3
	restore.Key = "resume-again"
	_, finish, err = c.AdmitAccountAccessForTest(ctx, restore)
	require.NoError(t, err)
	require.NotNil(t, finish)
	revoked, err := f.revoke.Execute(declarerCtx(ctx, f.keeper), iamv1.ClusterGrantSubjectType_USER, operator)
	require.NoError(t, err)
	require.Nil(t, revoked.GetError())
	result, err = finish()
	require.NoError(t, err)
	require.True(t, result.Done)
	require.Equal(t, int32(codes.PermissionDenied), result.Error.GetCode())
	denied(restore, codes.PermissionDenied)
	checkTransitions(t, r, 4, 3)
}

// A single administrative reset must invalidate both pending commands
// even when the session row and its former proof are still present.
func checkSuspensionFactorReset(t *testing.T) {
	f := newClusterParticipantFixture(t, true)
	r := f.r
	grant, err := f.grant.Execute(f.ctx(), iamv1.ClusterGrantSubjectType_USER, f.target)
	require.NoError(t, err)
	require.Nil(t, grant.GetError())
	c, _ := suspensionControl(t, r)
	ctx, sid := suspensionLogin(t, r, f.target, "cd46")
	first, err := c.ChangeAccountAccess(ctx, domain.AccountAccessChange{Account: domain.AccountID(r.a), Reason: domain.SuspendForAbuse, Key: "before-reset"})
	require.NoError(t, err)
	require.True(t, first.Done)
	require.Nil(t, first.Error)
	resume := domain.AccountAccessChange{Account: domain.AccountID(r.a), Reason: domain.ResumeAfterAbuse, ExpectedRevision: 1, Key: "reset-resume"}
	suspend := domain.AccountAccessChange{Account: domain.AccountID(r.b), Reason: domain.SuspendForAbuse, Key: "reset-suspend"}
	pending := func(change domain.AccountAccessChange) func() {
		t.Helper()
		id, finish, err := c.AdmitAccountAccessForTest(ctx, change)
		require.NoError(t, err)
		require.NotNil(t, finish)
		return func() {
			t.Helper()
			receipt, err := finish()
			require.NoError(t, err)
			require.Equal(t, id, receipt.ID)
			require.True(t, receipt.Done)
			require.Equal(t, int32(codes.PermissionDenied), receipt.Error.GetCode())
			change.Key += "-retry"
			retry, err := c.ChangeAccountAccess(ctx, change)
			require.Equal(t, codes.PermissionDenied, status.Code(err))
			require.Nil(t, retry)
		}
	}
	finishResume, finishSuspend := pending(resume), pending(suspend)

	actor := operations.Principal{Type: "user", ID: f.actor}
	resetCtx := callerorigin.With(operations.WithPrincipal(r.ctx, actor), callerorigin.PresentedCredential)
	resetCtx = callerorigin.WithAssurance(resetCtx, "2")
	reset := resetSecondFactorPending(t, r, f.target, actor)
	tx, _, _ := resetSecondFactorEnter(t, r, false, kaname.AuthorityIdentity)
	at, _, err := pg.ApplyOwnerResetSecondFactorForTest(resetCtx, tx, reset, pg.PublicationAuthorityBundle{}, resetEffectAudit)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(resetCtx))
	var preserved bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT s.ended_at IS NULL AND s.second_factor_verified_at IS NOT NULL
 AND s.second_factor_verified_at <= u.revoke_before AND u.revoke_before = $2 AND u.reason=$3
 FROM kaname.human_sessions s JOIN kaname.user_token_revocations u ON u.user_id=s.user_id WHERE s.id=$1`,
		string(sid), at, domain.RevokeReasonSecondFactorReset).Scan(&preserved))
	require.True(t, preserved)
	finishResume()
	finishSuspend()
	checkTransitions(t, r, 2, 1)
	checkAccountTransitions(t, r, r.b, 1, 0)
}

func TestAccountSuspensionFullControl(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	var operator string
	w := sevenCRUDPublicFixture(t, "role.delete", "", func(w *sevenCRUDPublicWorld) {
		operator = seedMemberUser(t, w.r.ctx, w.r.admin, w.r.b, "suspension-full")
		_, e := w.r.admin.Exec(w.r.ctx, "UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1", operator)
		require.NoError(t, e)
		tx := mustBeginTx(t, w.r.ctx, w.r.admin)
		_, created, err := pg.NewClusterAdminGrantWriter(w.r.admin).Grant(w.r.ctx, tx, domain.GrantSubjectTypeUser, domain.SubjectID(operator), w.owner)
		require.NoError(t, err)
		require.True(t, created)
		require.NoError(t, pg.NewFGAOutboxEmitter().EmitWriteTx(w.r.ctx, tx, fgaTuplesGrantSystemAdmin(operator)))
		require.NoError(t, tx.Commit(w.r.ctx))
	})
	r := w.r
	r.ctx, r.repo = w.ctx, w.full
	ctx, sid := suspensionLogin(t, r, operator, "cd44")
	c, ops := suspensionControl(t, r)
	owned := ops.PublicReads().(operations.OwnedOperationRepo)
	author := operations.OwnerFromPrincipal(operations.Principal{ID: operator, Type: "user"})
	in := domain.AccountAccessChange{Account: domain.AccountID(r.a), Reason: domain.SuspendForAbuse, Key: "full-a"}
	id, finish, err := c.AdmitAccountAccessForTest(ctx, in)
	require.NoError(t, err)
	require.NotNil(t, finish)
	pending, err := owned.GetOwned(ctx, id, author)
	require.NoError(t, err)
	require.False(t, pending.Done)
	require.Nil(t, pending.Metadata)
	_, err = owned.CancelOwned(ctx, id, author)
	require.ErrorIs(t, err, operations.ErrNotFound)
	refreshSuspensionFactor(t, r, sid, false)
	result, err := finish()
	require.NoError(t, err)
	require.Equal(t, int32(codes.PermissionDenied), result.Error.GetCode())
	_, err = owned.GetOwned(ctx, id, author)
	require.ErrorIs(t, err, operations.ErrNotFound)
	checkTransitions(t, r, 1, 0)
	refreshSuspensionFactor(t, r, sid, true)
	op, err := c.ChangeAccountAccess(ctx, in)
	require.NoError(t, err)
	require.Equal(t, id, op.ID)
	require.Equal(t, int32(codes.PermissionDenied), op.Error.GetCode())
	checkTransitions(t, r, 1, 0)
	in.Key = "full-b"
	op, err = c.ChangeAccountAccess(ctx, in)
	require.NoError(t, err)
	require.True(t, op.Done)
	require.Nil(t, op.Error)
	require.NotEqual(t, id, op.ID)
	checkTransitions(t, r, 2, 1)
	confirmed, err := owned.GetOwned(ctx, op.ID, author)
	require.NoError(t, err)
	require.True(t, confirmed.Done)
	require.Nil(t, confirmed.Metadata)
	require.Empty(t, confirmed.Description)
	require.Empty(t, confirmed.ResourceID)
	require.Empty(t, confirmed.Principal)
	require.Equal(t, "type.googleapis.com/google.protobuf.Empty", confirmed.Response.GetTypeUrl())
	raw, _ := forwardedOperationLoginACR(t, r.ctx, r.admin, w.owner, "cd45", "1")
	owner := edgecredential.From(raw)
	_, err = owned.GetOwned(owner, op.ID, operations.OwnerFromPrincipal(operations.Principal{Type: "user", ID: w.owner}))
	require.ErrorIs(t, err, operations.ErrNotFound)
	state, err := c.AccountAccessStatus(owner, in.Account)
	require.NoError(t, err)
	require.True(t, state.Suspended)
	restore := domain.AccountAccessChange{Account: in.Account, Reason: domain.ResumeAfterAbuse, ExpectedRevision: 1, Key: "full-c"}
	receipt, err := c.ChangeAccountAccess(ctx, restore)
	require.NoError(t, err)
	require.Nil(t, receipt.Error)
	checkTransitions(t, r, 3, 2)
	t.Run("command-clock", func(t *testing.T) { checkSuspensionCommandAges(t, r, c, ctx, sid) })
}

// Freeze only the final post-lock decision time in this test's private
// database. The policy clock still runs on wall time, so the SQL guard
// must independently reject an expired proof at admission and completion.
// Only the clock expression changes. ACLs, login and factor checks stay in use.
func suspensionCommandClock(t *testing.T, r protocolRig, sid domain.HumanSessionID) func(time.Duration) {
	t.Helper()
	const clock = "clock_timestamp()"
	var original string
	var proof time.Time
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT pg_get_functiondef(
  'kaname.account_access_command(text,text,text,bytea,boolean,bigint,text,bytea,text)'::regprocedure),
  second_factor_verified_at FROM kaname.human_sessions WHERE id=$1`, string(sid)).Scan(&original, &proof))
	require.Equal(t, 1, strings.Count(original, clock))
	require.Contains(t, original, "decision_time:="+clock)
	t.Cleanup(func() {
		_, err := r.admin.Exec(r.ctx, original)
		require.NoError(t, err)
	})
	return func(age time.Duration) {
		t.Helper()
		at := proof.Add(age).UTC().Format(time.RFC3339Nano)
		_, err := r.admin.Exec(r.ctx, strings.Replace(original, clock, "TIMESTAMPTZ '"+at+"'", 1))
		require.NoError(t, err)
	}
}

func checkSuspensionCommandAges(t *testing.T, r protocolRig, c *pg.AccountSuspensionControl, ctx context.Context, sid domain.HumanSessionID) {
	t.Helper()
	setAge := suspensionCommandClock(t, r, sid)
	const limit = 5 * time.Minute
	const expired = limit + time.Millisecond
	ops, revision := 3, 2 // FullControl has already suspended and resumed A.
	for _, age := range []time.Duration{limit - time.Millisecond, limit} {
		for _, resume := range []bool{false, true} {
			change := domain.AccountAccessChange{Account: domain.AccountID(r.a), Reason: domain.SuspendForAbuse}
			if resume {
				change.Reason, change.ExpectedRevision = domain.ResumeAfterAbuse, int64(revision)
			}
			name := fmt.Sprintf("age-%d-%t", age.Milliseconds(), resume)
			invalid := -time.Millisecond
			if age == limit {
				invalid = expired
			}
			setAge(invalid)
			change.Key = name + "-invalid"
			op, err := c.ChangeAccountAccess(ctx, change)
			require.Equal(t, codes.PermissionDenied, status.Code(err), change.Key)
			require.Nil(t, op)
			checkTransitions(t, r, ops, revision)

			if age == limit {
				setAge(age)
				change.Key = name + "-expires"
				id, finish, err := c.AdmitAccountAccessForTest(ctx, change)
				require.NoError(t, err, change.Key)
				require.NotNil(t, finish)
				ops++
				checkTransitions(t, r, ops, revision)
				setAge(expired)
				receipt, err := finish()
				require.NoError(t, err, change.Key)
				require.Equal(t, id, receipt.ID)
				require.True(t, receipt.Done)
				require.Equal(t, int32(codes.PermissionDenied), receipt.Error.GetCode(), change.Key)
				checkTransitions(t, r, ops, revision)
			}

			setAge(age)
			change.Key = name + "-valid"
			op, err = c.ChangeAccountAccess(ctx, change)
			require.NoError(t, err, change.Key)
			require.True(t, op.Done)
			require.Nil(t, op.Error, change.Key)
			ops++
			revision++
			checkTransitions(t, r, ops, revision)
		}
	}
}

func TestAccountSuspensionConcurrentRetryAndRollback(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	f, _ := prepareSuspensionOperator(t, false)
	r := f.r
	c, ops := suspensionControl(t, r)
	ctx, _ := suspensionLogin(t, r, f.keeper, "cd47")
	handler := account.NewHandler(nil, nil, nil, nil, nil).WithSuspensionControl(c)
	reply := shared.OperationReplyUnary(ops.PublicReads())
	call := func(key string) (*operationpb.Operation, error) {
		req := &iamv1.SuspendAccountRequest{AccountId: r.a, Reason: iamv1.SuspendAccountRequest_REASON_ABUSE, IdempotencyKey: key}
		out, err := reply(ctx, req, &grpc.UnaryServerInfo{FullMethod: iamv1.AccountService_Suspend_FullMethodName},
			func(ctx context.Context, in any) (any, error) {
				return handler.Suspend(ctx, in.(*iamv1.SuspendAccountRequest))
			})
		if err != nil {
			return nil, err
		}
		return out.(*operationpb.Operation), nil
	}
	// A failure after the state and event writes rolls back both of them.
	_, err := r.admin.Exec(ctx, `ALTER TABLE kaname.audit_outbox ADD CONSTRAINT refuse_suspension_for_test
 CHECK(event_type<>'iam.account.suspended') NOT VALID`)
	require.NoError(t, err)
	poll := observeAccountChanges(t, r)
	snapshot := poll(r.a, "", 0)
	failed, err := call("fail-audit")
	require.NoError(t, err)
	require.True(t, failed.GetDone())
	require.Equal(t, int32(codes.Unavailable), failed.GetError().GetCode())
	checkTransitions(t, r, 1, 0)
	require.Equal(t, snapshot, poll(r.a, snapshot.instance, 0))
	_, err = r.admin.Exec(ctx, "ALTER TABLE kaname.audit_outbox DROP CONSTRAINT refuse_suspension_for_test")
	require.NoError(t, err)
	repeated, err := call("fail-audit")
	require.NoError(t, err)
	require.Equal(t, failed.Id, repeated.Id)
	require.Equal(t, failed.GetError().GetCode(), repeated.GetError().GetCode())
	type result struct {
		op  *operationpb.Operation
		err error
	}
	const n = 4
	replies := make(chan result, n)
	start := make(chan struct{})
	for range n {
		go func() {
			<-start
			op, e := call("concurrent")
			replies <- result{op, e}
		}()
	}
	close(start)
	var id string
	for range n {
		r := <-replies
		require.NoError(t, r.err)
		require.NotEmpty(t, r.op.GetId())
		require.Nil(t, r.op.GetError())
		require.Nil(t, r.op.GetMetadata())
		if id == "" {
			id = r.op.Id
		}
		require.Equal(t, id, r.op.Id)
	}
	checkTransitions(t, r, 2, 1)
	out, err := handler.GetSuspensionStatus(ctx, &iamv1.GetAccountSuspensionStatusRequest{AccountId: r.a})
	require.NoError(t, err)
	require.True(t, out.GetSuspended())
	require.EqualValues(t, 1, out.GetRevision())
	require.NotNil(t, out.GetChangedAt())
	restore := &iamv1.ResumeAccountRequest{AccountId: r.a, Reason: iamv1.ResumeAccountRequest_REASON_ABUSE_RESOLVED, IdempotencyKey: "concurrent-resume", ExpectedRevision: 1}
	restored, err := reply(ctx, restore, &grpc.UnaryServerInfo{FullMethod: iamv1.AccountService_Resume_FullMethodName},
		func(ctx context.Context, in any) (any, error) {
			return handler.Resume(ctx, in.(*iamv1.ResumeAccountRequest))
		})
	require.NoError(t, err)
	receipt := restored.(*operationpb.Operation)
	require.True(t, receipt.GetDone())
	require.Nil(t, receipt.GetError())
	require.Nil(t, receipt.GetMetadata())
	checkTransitions(t, r, 3, 2)
}

func TestAccountSuspensionExpiredOperationRollsBack(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	f, _ := prepareSuspensionOperator(t, false)
	r := f.r
	c, ops := suspensionControl(t, r)
	ctx, _ := suspensionLogin(t, r, f.keeper, "cd49")
	change := domain.AccountAccessChange{Account: domain.AccountID(r.a), Reason: domain.SuspendForAbuse, Key: "expire-suspension-attempt"}
	id, finish, err := c.AdmitAccountAccessForTest(ctx, change)
	require.NoError(t, err)
	require.NotNil(t, finish)
	checkTransitions(t, r, 1, 0)

	// The operator must pass this business lock before the command can write
	// the typed receipt. Expire the actual claim while the executor waits.
	lock := mustBeginTx(t, ctx, r.admin)
	defer func() { _ = lock.Rollback(context.WithoutCancel(ctx)) }()
	_, err = lock.Exec(ctx, `SELECT 1 FROM ONLY kaname.authority_account_access_state WHERE account_id=$1 FOR UPDATE`, r.a)
	require.NoError(t, err)
	done := asyncOperationExecution(finish)
	require.Eventually(t, func() bool {
		var claimed bool
		err := r.admin.QueryRow(ctx, `SELECT execution_token IS NOT NULL FROM ONLY kaname.operations WHERE id=$1`, id).Scan(&claimed)
		return err == nil && claimed
	}, 5*time.Second, 10*time.Millisecond)
	tag, err := r.admin.Exec(ctx, `UPDATE ONLY kaname.operations
		SET execution_started_at=statement_timestamp()-interval '31 seconds',
		    execution_due_at=statement_timestamp()-interval '1 second'
		WHERE id=$1 AND execution_token IS NOT NULL`, id)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	require.NoError(t, lock.Commit(ctx))
	result := awaitOperationExecution(t, ctx, done)
	require.Equal(t, codes.Unavailable, status.Code(result.err), "%v", result.err)
	require.Nil(t, result.value)
	checkTransitions(t, r, 1, 0)
	state := readOperationExecution(t, ctx, r.admin, id)
	require.False(t, state.done)
	require.Nil(t, state.responseType)

	duplicate, err := c.ChangeAccountAccess(ctx, change)
	require.NoError(t, err)
	require.Equal(t, id, duplicate.ID)
	require.False(t, duplicate.Done)
	require.Equal(t, state, readOperationExecution(t, ctx, r.admin, id))
	recovered, err := ops.RecoverOperation(ctx)
	require.NoError(t, err)
	require.Equal(t, pg.OperationRecoveryInterrupted, recovered.Outcome)
	duplicate, err = c.ChangeAccountAccess(ctx, change)
	require.NoError(t, err)
	require.Equal(t, id, duplicate.ID)
	require.True(t, duplicate.Done)
	require.NotNil(t, duplicate.Error)
	checkTransitions(t, r, 1, 0)
}

func TestAccountSuspensionLostCommitReply(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	f, _ := prepareSuspensionOperator(t, false)
	r := f.r
	base, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	loss := &operationExecutionReplyLoss{reached: make(chan struct{}), release: make(chan struct{}), ctx: base}
	release := sync.OnceFunc(func() { close(loss.release) })
	defer release()
	next := new(atomic.Pointer[operationExecutionReplyLoss])
	config := r.runtime.Config()
	config.ConnConfig.Tracer = &accountAccessCommitLoss{next: next, loss: loss}
	dial := config.ConnConfig.DialFunc
	config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return operationExecutionFaultConn{Conn: conn, next: next}, nil
	}
	r.runtime = openSecretSweepReplica(t, config)
	r.repo = pg.New(r.runtime, nil)
	c, _ := suspensionControl(t, r)
	ctx, _ := suspensionLogin(t, r, f.keeper, "cd51")
	change := domain.AccountAccessChange{Account: domain.AccountID(r.a), Reason: domain.SuspendForAbuse, Key: "lost-suspension-commit"}
	id, finish, err := c.AdmitAccountAccessForTest(ctx, change)
	require.NoError(t, err)
	require.NotNil(t, finish)
	done := asyncOperationExecution(finish)
	select {
	case <-loss.reached:
	case <-base.Done():
		t.Fatal("worker did not reach the COMMIT response")
	}
	require.Eventually(t, func() bool {
		var committed bool
		err := r.admin.QueryRow(base, `SELECT EXISTS(SELECT FROM ONLY kaname.operations o
			JOIN ONLY kaname.authority_account_access_events e ON e.operation_id=o.id
			JOIN ONLY kaname.audit_outbox a ON a.event_payload->>'operation_id'=o.id
			WHERE o.id=$1 AND o.done AND o.error_code IS NULL AND o.execution_token IS NOT NULL
			AND o.response_type='type.googleapis.com/google.protobuf.Empty' AND o.response_data=''::bytea
			AND o.xmin=e.xmin AND o.xmin=a.xmin)`, id).Scan(&committed)
		return err == nil && committed
	}, 5*time.Second, 10*time.Millisecond)
	release()
	result := awaitOperationExecution(t, base, done)
	require.NoError(t, result.err)
	require.Equal(t, id, result.value.ID)
	require.True(t, result.value.Done)
	require.Nil(t, result.value.Error)
	retry, err := c.ChangeAccountAccess(ctx, change)
	require.NoError(t, err)
	require.Equal(t, result.value, retry)
	checkTransitions(t, r, 1, 1)
}

type accountAccessCommitLoss struct {
	next    *atomic.Pointer[operationExecutionReplyLoss]
	loss    *operationExecutionReplyLoss
	backend atomic.Uint32
	armed   atomic.Bool
}

func (l *accountAccessCommitLoss) TraceQueryStart(ctx context.Context, conn *pgx.Conn, query pgx.TraceQueryStartData) context.Context {
	if _, ok := shared.OperationExecutionFromContext(ctx); !ok {
		return ctx
	}
	pid := conn.PgConn().PID()
	if strings.Contains(query.SQL, "FROM kaname.account_access_command(") {
		l.backend.Store(pid)
	}
	if strings.EqualFold(query.SQL, "commit") && l.backend.Load() == pid && l.armed.CompareAndSwap(false, true) {
		l.next.Store(l.loss)
	}
	return ctx
}

func (*accountAccessCommitLoss) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}
