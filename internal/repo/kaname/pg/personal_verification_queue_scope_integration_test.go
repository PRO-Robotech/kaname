// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	userapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/invite_mail_outbox"
	"github.com/PRO-Robotech/kaname/internal/testsupport/momentclock"
)

func TestEnrolledPersonalVerificationQueueScope(t *testing.T) {
	stage := migrationStage{source: migrations.FS, version: 20261227063000}
	var invited domain.User
	w, seat, seatPool := personalBootstrapTestRig(t, "active", false, func(r protocolRig, repo *kanamepg.Repository) {
		inviter := bindingPublicOwner(t, r)
		writer, err := repo.Writer(r.ctx)
		require.NoError(t, err)
		defer policyFixtureRollback(writer)
		invited = seedPersonalDeliveryInvite(t, r.ctx, writer, r.a, inviter)
		require.NoError(t, writer.Commit(r.ctx))
	}, stage)
	r := w.r
	r.runtime = personalDeliveryPool(t, r)
	r.repo = kanamepg.New(r.runtime, nil)
	w.r = r
	participant := personalBootstrapAdmission(t, r, seat)
	store := kanamepg.NewRegistrationStore(r.runtime).WithHumanAdmissionParticipant(participant)
	registrar, hasher, rule := admissionRegistrar(t, r, regStore{inner: store})

	register := func(t *testing.T, email string) registration.Output {
		t.Helper()
		out, err := registrar.Execute(r.ctx, registration.Input{Email: email, Password: "correct-horse-battery-staple-9"})
		require.NoError(t, err)
		require.Equal(t, domain.InviteStatusActive, out.View.User.InviteStatus)
		require.False(t, out.View.EmailVerified)
		return out
	}

	deps := humansession.VerificationDeps{
		RequirePreparedWrite: true,
		Store: admissionVerificationStore{
			sessions: kanamepg.NewHumanSessionRepo(r.runtime),
			inner:    store,
		},
		Pace:   admissionPace(),
		Logger: slog.New(slog.DiscardHandler),
	}
	// Advance beyond the minimum resend interval for the registration letter.
	deps.Now = func() time.Time { return time.Now().Add(2 * deps.Pace.Interval) }

	t.Run("request_verification", func(t *testing.T) {
		out := register(t, "verification-request-queue-scope@example.invalid")
		id := out.View.User.ID
		request, err := humansession.NewRequestVerificationUseCase(deps)
		require.NoError(t, err)
		countLetters := func() int {
			return sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.invite_mail_outbox
				WHERE event_type=$1 AND payload->>'user_id'=$2`, invite_mail_outbox.EventVerificationSend, id)
		}
		require.Equal(t, 1, countLetters())

		withPersonalVerificationShare(t, r, "invite_mail_outbox", func(ctx context.Context, trace *personalDeliveryTraceState) {
			result, err := request.Execute(ctx, out.Bearer)
			require.ErrorIs(t, err, iamerr.ErrAborted)
			require.Zero(t, result.NextAllowedIn)
			requirePersonalVerificationQueueConflict(t, trace, "LOCK TABLE ONLY kaname.invite_mail_outbox IN ROW EXCLUSIVE MODE NOWAIT")
			require.Equal(t, 1, countLetters())
			require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.email_verification_codes WHERE user_id=$1`, id))
		})

		withPersonalVerificationShare(t, r, "audit_outbox", func(ctx context.Context, trace *personalDeliveryTraceState) {
			result, err := request.Execute(ctx, out.Bearer)
			require.NoError(t, err, "verification letter conflicted with the audit lock: %+v", trace.conflicts)
			require.Equal(t, deps.Pace.Interval, result.NextAllowedIn)
			require.Empty(t, trace.conflicts)
			require.Equal(t, 2, countLetters(), "exactly one additional letter committed")
			require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.email_verification_codes
				WHERE user_id=$1 AND superseded_at IS NOT NULL`, id))
			require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.email_verification_codes
				WHERE user_id=$1 AND superseded_at IS NULL AND consumed_at IS NULL`, id))
			require.Empty(t, personalDeliveryAudit(t, w, id))
		})
		authorityWaitReleased(t, r.runtime)
		authorityWaitReleased(t, seatPool)
	})

	t.Run("confirm_active_user", func(t *testing.T) {
		out := register(t, "verification-confirm-queue-scope@example.invalid")
		id := out.View.User.ID
		confirm, err := humansession.NewConfirmVerificationUseCase(deps)
		require.NoError(t, err)
		in := humansession.ConfirmVerificationInput{
			Bearer: out.Bearer, Code: admissionLetter(t, r, id, invite_mail_outbox.EventVerificationSend),
		}
		withPersonalVerificationShare(t, r, "audit_outbox", func(ctx context.Context, trace *personalDeliveryTraceState) {
			result, err := confirm.Execute(ctx, in)
			require.ErrorIs(t, err, iamerr.ErrAborted)
			require.True(t, result.Bearer.IsZero())
			requirePersonalVerificationQueueConflict(t, trace, "LOCK TABLE ONLY kaname.audit_outbox IN ROW EXCLUSIVE MODE NOWAIT")
			require.Equal(t, 0, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.email_verification_codes
				WHERE user_id=$1 AND consumed_at IS NOT NULL`, id))
		})
		withPersonalVerificationShare(t, r, "invite_mail_outbox", func(ctx context.Context, trace *personalDeliveryTraceState) {
			result, err := confirm.Execute(ctx, in)
			require.NoError(t, err, "ordinary confirmation conflicted with the mail lock: %+v", trace.conflicts)
			require.True(t, result.View.EmailVerified)
			require.Equal(t, id, result.View.User.ID)
			require.False(t, result.Bearer.IsZero())
			require.Empty(t, trace.conflicts)
			require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.email_verification_codes
				WHERE user_id=$1 AND consumed_at IS NOT NULL`, id))
			require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.audit_outbox
				WHERE event_type=$1 AND event_payload->>'user_id'=$2`, humansession.AuditEmailVerified, id))
			require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.invite_mail_outbox
				WHERE event_type=$1 AND payload->>'user_id'=$2`, invite_mail_outbox.EventVerificationSend, id))
		})
		authorityWaitReleased(t, r.runtime)
		authorityWaitReleased(t, seatPool)
	})

	t.Run("ordinary_confirmation_rechecks_pending_invitation", func(t *testing.T) {
		startPersonalDeliveryInvite(t, r, registrar, invited)
		before := personalDeliverySnapshot(t, w)
		// Reproduce a stale ordinary-confirmation intent while the stored
		// subject still needs signed activation. The callback must stay closed.
		withPersonalVerificationShare(t, r, "invite_mail_outbox", func(ctx context.Context, trace *personalDeliveryTraceState) {
			called := false
			err := store.RunVerificationWrite(ctx, invited.ID, humansession.VerificationConfirmAddress,
				func(context.Context, *kanamepg.RegistrationWriter) error {
					called = true
					return nil
				})
			require.ErrorIs(t, err, iamerr.ErrAborted)
			require.False(t, called)
			require.Empty(t, trace.conflicts, "the locked person check must reject the stale intent")
			require.True(t, before == personalDeliverySnapshot(t, w))
		})
		authorityWaitReleased(t, r.runtime)
		authorityWaitReleased(t, seatPool)
	})

	t.Run("recovery_with_no_address_match", func(t *testing.T) {
		sessions := kanamepg.NewHumanSessionRepo(r.runtime)
		recovery, err := kanamepg.NewRecoveryCompletionStore(r.runtime, userapp.ActivateInviteForLane)
		require.NoError(t, err)
		complete, err := humansession.NewCompleteRecoveryUseCase(humansession.CompleteRecoveryDeps{
			RequirePreparedWrite: true, Store: sessions, Completion: recovery.WithHumanAdmissionParticipant(participant),
			Hasher: hasher, Rule: rule, TTL: 24 * time.Hour, CutoffClock: momentclock.Func(time.Now),
			Limits: humansession.Limits{AddressAttempts: 50, AddressWindow: time.Hour, SourceAttempts: 500, SourceWindow: time.Hour},
			Logger: slog.New(slog.DiscardHandler),
		})
		require.NoError(t, err)
		in := humansession.CompleteRecoveryInput{
			Email: "recovery-queue-scope-missing@example.invalid", Code: "AAAAA-AAAAA",
			NewPassword: "different-correct-horse-battery-7",
		}
		_, found, err := sessions.RecoveryTarget(r.ctx, domain.Email(in.Email))
		require.NoError(t, err)
		require.False(t, found)
		before := personalDeliverySnapshot(t, w)

		for _, table := range []string{"audit_outbox", "invite_mail_outbox"} {
			t.Run(table, func(t *testing.T) {
				withPersonalVerificationShare(t, r, table, func(ctx context.Context, trace *personalDeliveryTraceState) {
					result, err := complete.Execute(ctx, in)
					require.ErrorIs(t, err, iamerr.ErrAborted)
					require.EqualError(t, err, "aborted: "+iamerr.SerializationConflictSyncText)
					require.True(t, result.Bearer.IsZero())
					require.Empty(t, result.View.User.ID)
					requirePersonalVerificationQueueConflict(t, trace, "LOCK TABLE ONLY kaname.audit_outbox, ONLY kaname.invite_mail_outbox IN ROW EXCLUSIVE MODE NOWAIT")
					require.True(t, before == personalDeliverySnapshot(t, w))
				})
				authorityWaitReleased(t, r.runtime)
				authorityWaitReleased(t, seatPool)
			})
		}
	})
}

func withPersonalVerificationShare(t *testing.T, r protocolRig, table string, run func(context.Context, *personalDeliveryTraceState)) {
	t.Helper()
	tx, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	var pid uint32
	require.NoError(t, tx.QueryRow(r.ctx, `SELECT pg_backend_pid()`).Scan(&pid))
	_, err = tx.Exec(r.ctx, "LOCK TABLE ONLY "+pgx.Identifier{"kaname", table}.Sanitize()+" IN SHARE MODE NOWAIT")
	require.NoError(t, err)
	requirePersonalDeliveryLock(t, r, pid, table, "ShareLock")

	ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	trace := &personalDeliveryTraceState{}
	run(context.WithValue(ctx, personalDeliveryTraceKey{}, trace), trace)
	require.NoError(t, ctx.Err())
	requirePersonalDeliveryLock(t, r, pid, table, "ShareLock")
	require.NoError(t, tx.Rollback(r.ctx))
}

func requirePersonalVerificationQueueConflict(t *testing.T, trace *personalDeliveryTraceState, sql string) {
	t.Helper()
	require.Len(t, trace.conflicts, 3)
	require.Equal(t, []int{1, 2, 3}, trace.rolledBack)
	for _, conflict := range trace.conflicts {
		require.Equal(t, "55P03", conflict.code)
		assert.Equal(t, sql, conflict.sql)
	}
}
