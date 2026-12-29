// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/operations"
	internaliam "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestSessionSweepSkipsForceLogoutEvidenceHeldByKeyShare(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16 in Docker")
	}
	dsn := setupTestDB(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	writer := replicaPool(t, ctx, dsn)
	observer := replicaPool(t, ctx, dsn)
	sessions := kanamepg.NewHumanSessionRepo(writer)
	clock := kanamepg.NewSharedClock(writer)

	first := ceremonyScene(t, ctx, writer, "sweep1")
	second := siblingOf(first, "sweep2")
	now, err := clock.Now(ctx)
	require.NoError(t, err)
	secondSession := hsSession(domain.UserID(first.UserID), "sweep2", now)
	hsIssue(t, sessions, secondSession)
	second.SessionID = string(secondSession.ID)

	ceremony := kanamepg.NewOAuthCeremonyRepo(writer)
	for i, scene := range []domain.CeremonyContext{first, second} {
		require.NoError(t, ceremony.IssueAuthorizationCode(ctx, kanamepg.NewAuthorizationCode{
			Context:             scene,
			CodeDigest:          ceremonyDigest(0x12820 + i),
			RedirectURI:         "https://app.example.test/cb",
			CodeChallenge:       ceremonyChallenge,
			CodeChallengeMethod: domain.PKCEMethodS256,
			ACR:                 "1",
			TTL:                 time.Minute,
		}))
	}
	admin := delayedLogoutAdmin(t, ctx, writer)
	unrelated := hsSession(admin, "sweepx", now.Add(-hsTTL-time.Hour))
	hsIssue(t, sessions, unrelated)

	// The Kind observer protects two live session keys before taking its
	// temporary advisory lock. It rolls back only that lock before ForceLogout.
	holder, err := observer.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	require.NoError(t, err)
	defer func() { _ = holder.Rollback(context.WithoutCancel(ctx)) }()
	oldIDs := []string{first.SessionID, second.SessionID}
	pinned, err := holder.Exec(ctx, `
		SELECT id FROM kaname.human_sessions
		WHERE user_id=$1 AND id=ANY($2) AND ended_at IS NULL
		ORDER BY id FOR KEY SHARE`, first.UserID, oldIDs)
	require.NoError(t, err)
	require.EqualValues(t, 2, pinned.RowsAffected())
	_, err = holder.Exec(ctx, "SAVEPOINT pause_writer")
	require.NoError(t, err)
	const advisoryKey = 1282
	_, err = holder.Exec(ctx, "SELECT pg_advisory_xact_lock($1::bigint)", advisoryKey)
	require.NoError(t, err)

	var advisoryAvailable bool
	require.NoError(t, writer.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock($1::bigint)", advisoryKey).Scan(&advisoryAvailable))
	require.False(t, advisoryAvailable)
	_, err = holder.Exec(ctx, "ROLLBACK TO SAVEPOINT pause_writer")
	require.NoError(t, err)
	require.NoError(t, writer.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock($1::bigint)", advisoryKey).Scan(&advisoryAvailable))
	require.True(t, advisoryAvailable, "the temporary advisory lock was released")

	operationRepo, err := kanamepg.NewOperationRepo(writer,
		shared.NewTerminalRefusalRepo(operations.NewRepo(writer, "kaname")))
	require.NoError(t, err)
	plans, err := authzmodel.New(authzmodel.DSL)
	require.NoError(t, err)
	handler := internaliam.NewHandler(internaliam.NewLookupSubjectUseCase(nil), nil).
		WithAdminChecker(authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(writer, plans), personmarks.New(writer))).
		WithOperations(operationRepo).
		WithOwnSessions(sessions).
		WithCutoffClock(clock)
	adminCtx := operations.WithPrincipal(ctx, operations.Principal{Type: "user", ID: string(admin)})
	op, err := handler.ForceLogout(adminCtx, &iamv1.ForceLogoutRequest{UserId: first.UserID})
	require.NoError(t, err)
	require.True(t, op.GetDone())
	require.Nil(t, op.GetError())
	var result iamv1.ForceLogoutResult
	require.NoError(t, op.GetResponse().UnmarshalTo(&result))
	require.EqualValues(t, 1, result.GetRevokedCount())

	removed, full, err := sessions.SweepUnservableSessions(ctx, 0, 100)
	require.NoError(t, err)
	require.False(t, full)
	require.EqualValues(t, 1, removed, "the sweep can collect the unrelated expired session")
	var unrelatedExists bool
	require.NoError(t, writer.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM kaname.human_sessions WHERE id=$1)`, unrelated.ID).Scan(&unrelatedExists))
	require.False(t, unrelatedExists)

	// Read committed evidence from a separate connection after the sweep.
	for _, scene := range []domain.CeremonyContext{first, second} {
		var endedAt, cutoff, revokedAt time.Time
		var endedReason, revokedReason string
		var live bool
		require.NoError(t, writer.QueryRow(ctx, `
			SELECT s.ended_at, r.revoke_before, s.ended_reason, f.revoked_at, f.revoked_reason, f.live
			FROM kaname.human_sessions s
			JOIN kaname.user_token_revocations r ON r.user_id=s.user_id
			JOIN kaname.token_families f ON f.session_id=s.id AND f.user_id=s.user_id
			WHERE s.id=$1 AND f.id=$2`, scene.SessionID, scene.FamilyID).
			Scan(&endedAt, &cutoff, &endedReason, &revokedAt, &revokedReason, &live))
		require.True(t, cutoff.Equal(endedAt), "the original session ended at the cutoff")
		require.Equal(t, domain.RevokeReasonAdminForceLogout, endedReason)
		require.False(t, revokedAt.Before(cutoff), "the family was revoked at or after the cutoff")
		require.EqualValues(t, domain.FamilyRevokedBySessionEnd, revokedReason)
		require.False(t, live)
	}

	require.NoError(t, holder.Rollback(ctx))
	removed, full, err = sessions.SweepUnservableSessions(ctx, 0, 100)
	require.NoError(t, err)
	require.False(t, full)
	require.EqualValues(t, 2, removed, "both ended sessions are collected after releasing the observer")
	var sessionsLeft, familiesLeft int
	require.NoError(t, writer.QueryRow(ctx, `
		SELECT (SELECT count(*) FROM kaname.human_sessions WHERE id=ANY($1)),
		       (SELECT count(*) FROM kaname.token_families WHERE id=ANY($2))`,
		oldIDs, []string{first.FamilyID, second.FamilyID}).Scan(&sessionsLeft, &familiesLeft))
	require.Zero(t, sessionsLeft)
	require.Zero(t, familiesLeft, "session deletion cascades to both families")
}
