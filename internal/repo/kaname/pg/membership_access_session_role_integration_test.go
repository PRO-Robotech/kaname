// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

func TestMembershipAccessReadersUseEnrolledRoleSeat(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	r, owner := writerProtocolRigBeforePreparation(t)
	user := seedMemberUser(t, r.ctx, r.admin, r.a, "membership-reader-target")
	seedMembership(t, r.ctx, r.admin, domain.UserID(user), domain.AccountID(r.a), "ACTIVE")
	var membership, incarnation string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT membership_id,generation::text
		FROM ONLY kaname_history.membership_instances WHERE account_id=$1 AND user_id=$2`,
		r.a, user).Scan(&membership, &incarnation))
	other := seedMemberUser(t, r.ctx, r.admin, r.a, "membership-reader-other")
	seedMembership(t, r.ctx, r.admin, domain.UserID(other), domain.AccountID(r.a), "ACTIVE")
	var otherMembership string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT id FROM ONLY kaname.memberships WHERE account_id=$1 AND user_id=$2`,
		r.a, other).Scan(&otherMembership))
	logins := operationLoginsWithScope(t, r.admin, true)
	operator := domain.UserID(logins.first.ctx.UserID)
	sid, jti := logins.first.ctx.SessionID, logins.first.at.JTI
	lmTOTP(t, pg.NewLoginMethodRepo(r.admin), operator, "synthetic-role-seat-factor", domain.LoginMethodStateActive)
	_, err := r.admin.Exec(r.ctx, `UPDATE ONLY kaname.human_sessions SET second_factor_verified_at=clock_timestamp()
		WHERE id=$1 AND user_id=$2`, sid, operator)
	require.NoError(t, err)

	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	seat, seatName, _ := roleActorFiniteLogin(t, r)
	const pair = `SELECT user_id,incarnation::text,revision,account_revision,suspended,
		account_owner IS NULL AND pause_incarnation IS NULL AND pause_admission IS NULL
		FROM kaname.membership_access_read_pair($1,$2,$3,$4,$5)`
	const login = `SELECT kaname.membership_access_session_current($1,$2,$3,$4,$5,$6)`
	var good bool
	requireAccessDefinitionSQLState(t, seat.QueryRow(r.ctx, login, operator, sid, jti, r.a, "global", time.Now()).Scan(&good), "42501")
	_, err = seat.Exec(r.ctx, pair, membership, r.a, nil, nil, true)
	requireAccessDefinitionSQLState(t, err, "42501")
	require.NoError(t, owner.EnrollMembershipAccess(r.ctx, pg.New(seat, nil), pg.WriterEnrollment{
		Bundle: r.bundle, RuntimeRole: r.role, ExecutorRole: seatName,
	}))

	for _, private := range []string{
		"kaname.operation_live_instances", "kaname.operation_admissions", "kaname.operations",
		"kaname_history.membership_instances", "kaname_history.membership_access",
		"kaname.authority_account_access_state", "kaname.human_sessions", "kaname.access_tokens",
		"kaname.token_families", "kaname.user_login_methods", "kaname.user_token_revocations", "kaname.session_revocations",
	} {
		var direct bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT has_table_privilege($1::name,$2,'SELECT')
			OR has_any_column_privilege($1::name,$2,'SELECT')`, seatName, private).Scan(&direct))
		require.False(t, direct, "reader enrollment preserves the private table %s", private)
	}
	for _, reader := range []string{
		"kaname.membership_access_fact_scopes(text[],text[])",
		"kaname.membership_access_read_pair(text,text,text,bigint,boolean)",
		"kaname.membership_access_session_current(text,text,text,text,text,timestamptz)",
	} {
		var ordinary bool
		require.NoError(t, r.admin.QueryRow(r.ctx, "SELECT has_function_privilege($1::name,$2,'EXECUTE')",
			r.role, reader).Scan(&ordinary))
		require.False(t, ordinary, "ordinary runtime cannot execute %s", reader)
	}

	read := func(tx pgx.Tx, discovery bool, wantRevision int64, wantSuspended bool) {
		t.Helper()
		var foundUser, generation string
		var revision, accountRevision int64
		var suspended, minimal bool
		require.NoError(t, tx.QueryRow(r.ctx, pair, membership, r.a, nil, nil, discovery).
			Scan(&foundUser, &generation, &revision, &accountRevision, &suspended, &minimal))
		require.Equal(t, user, foundUser)
		require.Equal(t, incarnation, generation)
		require.Equal(t, wantRevision, revision)
		require.Zero(t, accountRevision)
		require.Equal(t, wantSuspended, suspended)
		require.True(t, minimal, "lookup by IDs has no owner or pause internals")
	}
	rr, err := seat.BeginTx(r.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	require.NoError(t, err)
	defer func() { _ = rr.Rollback(r.ctx) }()
	read(rr, true, 0, false)
	require.NoError(t, rr.QueryRow(r.ctx, `SELECT NOT EXISTS(
		SELECT FROM kaname.membership_access_read_pair($1,$2,NULL,NULL,true))`, membership, r.b).Scan(&good))
	require.True(t, good, "the reader uses the exact account owner of the membership")
	require.NoError(t, rr.Rollback(r.ctx))
	_, err = seat.Exec(r.ctx, pair, membership, r.a, nil, nil, false)
	requireAccessDefinitionSQLState(t, err, "42501")

	actor := bindingPublicOwner(t, r)
	const op = "membership-reader-role-pause"
	var applied string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT kaname_history.record_membership_access(
		$1,sha256(convert_to($2,'UTF8')),$2,$3,$4,$5,$6::uuid,0,true,'ABUSE')`,
		actor, op, membership, r.a, user, incarnation).Scan(&applied))
	require.Equal(t, op, applied)
	require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))

	held, err := seat.Begin(r.ctx)
	require.NoError(t, err)
	defer func() { _ = held.Rollback(r.ctx) }()
	var runtimeOID uint32
	require.NoError(t, r.runtime.QueryRow(r.ctx, "SELECT session_user::regrole::oid").Scan(&runtimeOID))
	id := r.bundle.Identity()
	const population = `(SELECT jsonb_build_object('generation',generation,'count',row_count,'revision',revision_sum)
		FROM kaname.authority_policy_population_read(100000))`
	request := map[string]any{
		"actor": string(operator), "account": r.a, "membership": membership, "person": user, "generation": incarnation,
		"revision": 1, "account_revision": 0, "suspended": true, "pause": false, "expected": 1, "scope_mode": "global",
		"operation": ids.NewID(domain.PrefixOperationIAM), "step": "admit",
	}
	var started, at time.Time
	require.NoError(t, held.QueryRow(r.ctx, `SELECT kaname.membership_access_prepare(
		$1,$2,$3,$4,$5,0,'',`+population+`,$6::jsonb,sha256(convert_to('membership-reader-role-command','UTF8')),$7,$8)`,
		runtimeOID, r.role, id.ModelID, id.CatalogID, id.ProjectorVersion, request, sid, jti).Scan(&started))
	require.NoError(t, held.QueryRow(r.ctx, `SELECT decision_at FROM kaname.authority_policy_epoch_lock_full_v2(
		kaname.authority_policy_epoch_read(ARRAY['*']),ARRAY[]::text[],`+population+`,100000)`).Scan(&at))
	require.True(t, at.After(started))
	require.NoError(t, held.QueryRow(r.ctx, `SELECT array_agg(account_id ORDER BY ordinal)=ARRAY[$1,$2,'']::text[]
        AND array_agg(active ORDER BY ordinal)=ARRAY[true,true,false]
        FROM kaname.membership_access_fact_scopes(ARRAY['account','account','account'],ARRAY[$1,$2,'absent'])
             WITH ORDINALITY AS s(active,account_id,global,ordinal)`, r.a, r.b).Scan(&good))
	require.True(t, good, "owner lookup preserves the exact order and missing target")
	read(held, false, 1, true)
	require.NoError(t, held.QueryRow(r.ctx, `SELECT NOT EXISTS(
		SELECT FROM kaname.membership_access_read_pair($1,$2,NULL,NULL,false))`, otherMembership, r.a).Scan(&good))
	require.True(t, good, "the held command cannot read a different active pair")
	require.NoError(t, held.QueryRow(r.ctx, `SELECT account_owner IS NOT NULL AND pause_incarnation=$5::uuid AND pause_admission IS NOT NULL
		FROM kaname.membership_access_read_pair($1,$2,$3,$4,false)`,
		membership, r.a, user, int64(1), incarnation).Scan(&good))
	require.True(t, good, "the exact resume comparison receives its three held witnesses")
	require.NoError(t, held.QueryRow(r.ctx, login, operator, sid, jti, r.a, "global", at).Scan(&good))
	require.True(t, good, "the seat reads the current login through the owner entry")
	require.NoError(t, held.QueryRow(r.ctx, login, operator, sid, jti, r.a, "global", at.Add(-time.Microsecond)).Scan(&good))
	require.False(t, good, "the reader uses the final clock held by the command")
	require.NoError(t, held.QueryRow(r.ctx, login, operator, sid, jti, r.a, "account", at).Scan(&good))
	require.False(t, good, "the owner entry retains the exact login scope")
}
