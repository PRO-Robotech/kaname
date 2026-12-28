// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	"github.com/PRO-Robotech/kaname/internal/auditdelivery"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5/multitracer"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func TestParallelHumanRegistrationWithSIEMBudget(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	for _, profile := range []string{"gen1-enrolled", "full"} {
		t.Run(profile, func(t *testing.T) {
			r, store := registrationBindingWorkRig(t, profile)
			ctx, cancel := context.WithCancel(r.ctx)
			defer cancel()

			// Activate the same durable accounting that a configured primary
			// SIEM sink activates at startup. Leave its configured limits intact.
			siem := auditdelivery.NewPGOutboxStore(r.runtime)
			depth, reserve, err := siem.EnsureSIEMBudget(ctx)
			require.NoError(t, err)
			require.Positive(t, reserve)
			backlog, err := siem.PendingCount(ctx)
			require.NoError(t, err)
			const auditsPerRegistration int64 = 3
			require.GreaterOrEqual(t, depth-reserve-backlog, 2*auditsPerRegistration)
			checkPending := func(want int64) { requireSIEMPending(t, ctx, r, siem, want) }
			checkPending(backlog)

			before := readRegistrationCarrierRevisions(t, r)
			firstEmail := "siem-first-" + ids.NewID("tst") + "@example.invalid"
			secondEmail := "siem-second-" + ids.NewID("tst") + "@example.invalid"
			first, firstResult := startParallelAdmission(t, ctx, r, store, firstEmail)
			firstCandidate := waitParallelAdmissionApplied(t, "first with SIEM enabled", first, firstResult)
			requireRegistrationCarrierRollback(t, r, before, firstCandidate.UserID, firstEmail)
			checkPending(backlog)

			second, secondResult := startParallelAdmission(t, ctx, r, store, secondEmail)
			secondCandidate := waitParallelAdmissionApplied(t, "independent second with the first held and SIEM enabled", second, secondResult)
			require.NotEqual(t, registrationCarrierBackend(t, r, firstEmail), registrationCarrierBackend(t, r, secondEmail))
			requireRegistrationCarrierRollback(t, r, before, secondCandidate.UserID, secondEmail)
			checkPending(backlog)

			// The second request must commit on its own backend while the
			// first remains at the barrier before seal and COMMIT.
			close(second.resume)
			committedSecond := requireFirstRegistrationCommit(t, ctx, second, secondResult)
			require.Equal(t, secondCandidate.UserID, committedSecond.View.User.ID)
			requireRegistrationCarrierPublished(t, r, secondEmail, committedSecond)
			secondAuditID := requireRegistrationSIEMAudit(t, r, committedSecond)
			requireRegistrationCarrierAdvance(t, r, before, secondCandidate.UserID)
			requireRegistrationCarrierAbsent(t, r, firstCandidate.UserID)
			checkPending(backlog + auditsPerRegistration)

			acknowledgedAt, err := siem.Now(ctx)
			require.NoError(t, err)
			receipt := map[string]auditdelivery.DeliveryReceipt{
				secondAuditID: {Sink: auditdelivery.DefaultSIEMSinkName, Stream: "audit", ReceiptID: "siem-registration-receipt", ChecksumSHA256: strings.Repeat("a", 64), AcknowledgedAt: acknowledgedAt},
			}
			for range 2 {
				require.NoError(t, siem.MarkDelivered(ctx, receipt))
				checkPending(backlog + auditsPerRegistration - 1)
			}

			close(first.resume)
			committedFirst := requireFirstRegistrationCommit(t, ctx, first, firstResult)
			require.Equal(t, firstCandidate.UserID, committedFirst.View.User.ID)
			require.NotEqual(t, committedSecond.View.User.AccountID, committedFirst.View.User.AccountID)
			requireRegistrationCarrierPublished(t, r, firstEmail, committedFirst)
			requireRegistrationSIEMAudit(t, r, committedFirst)
			requireRegistrationCarrierAdvance(t, r, before, firstCandidate.UserID, secondCandidate.UserID)
			checkPending(backlog + 2*auditsPerRegistration - 1)

			world := sevenCRUDPublicWorld{r: r, ctx: ctx}
			for _, pair := range [][2]registration.Output{{committedFirst, committedSecond}, {committedSecond, committedFirst}} {
				owner, other := pair[0].View.User, pair[1].View.User
				requirePersonalBootstrapGraph(t, world, string(owner.ID), string(owner.AccountID))
				sevenCRUDFact(t, world, "user:"+string(other.ID), "owner", "account:"+string(owner.AccountID), false)
			}
			authorityWaitReleased(t, r.runtime)
		})
	}
}

func requireRegistrationSIEMAudit(t *testing.T, r protocolRig, out registration.Output) string {
	t.Helper()
	var kinds []string
	var registrationEventID string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT array_agg(event_type),
		max(id) FILTER (WHERE event_type=$2 AND event_payload->>'user_id'=$3 AND event_payload->>'session_id'=$4)
		FROM kaname.audit_outbox WHERE tenant_account_id=$1`,
		out.View.User.AccountID, registration.AuditUserRegistered, out.View.User.ID, out.View.Session.ID).Scan(&kinds, &registrationEventID))
	require.ElementsMatch(t, []string{"iam.access_binding.granted", "iam.user.created", registration.AuditUserRegistered}, kinds)
	return registrationEventID
}

func TestParallelHumanRegistrationSIEMBudgetBusy(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	r, _ := registrationBindingWorkRig(t, "full")
	ctx, cancel := context.WithTimeout(r.ctx, 12*time.Second)
	defer cancel()

	trace := &legacyFenceErrors{}
	cfg := r.runtime.Config()
	if cfg.ConnConfig.Tracer == nil {
		cfg.ConnConfig.Tracer = trace
	} else {
		cfg.ConnConfig.Tracer = multitracer.New(cfg.ConnConfig.Tracer, trace)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	r.runtime, r.repo = pool, kanamepg.New(pool, nil)
	r.repo, _ = fullContractRepository(t, r)
	participant, err := kanamepg.NewHumanAdmissionParticipant(ctx, r.repo, r.bundle)
	require.NoError(t, err)
	store := kanamepg.NewRegistrationStore(pool).WithHumanAdmissionParticipant(participant)

	siem := auditdelivery.NewPGOutboxStore(pool)
	_, _, err = siem.EnsureSIEMBudget(ctx)
	require.NoError(t, err)
	backlog, err := siem.PendingCount(ctx)
	require.NoError(t, err)
	before := readRegistrationCarrierRevisions(t, r)

	// A producer can own the budget before it takes its own root lock.
	// Registration must reach seal and refuse to wait in the reverse order.
	holder, err := r.admin.Begin(ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(holder)
	_, err = holder.Exec(ctx, `SELECT singleton FROM ONLY kaname.workload_siem_budget
		WHERE singleton FOR NO KEY UPDATE NOWAIT`)
	require.NoError(t, err)
	email := "siem-budget-busy-" + ids.NewID("tst") + "@example.invalid"
	attempt, result := startParallelAdmission(t, ctx, r, store, email)
	candidate := waitParallelAdmissionApplied(t, "independent application while budget is held", attempt, result)
	close(attempt.resume)

	budgetHeld, stopWait := context.WithTimeout(ctx, 2*time.Second)
	defer stopWait()
	var rejected parallelAdmissionResult
waitForRejection:
	for {
		select {
		case <-attempt.applied:
			// An ordinary registration retry must reach the same barrier.
		case rejected = <-result:
			break waitForRejection
		case <-budgetHeld.Done():
			t.Fatal("registration waited for the conflicting SIEM budget")
		}
	}
	require.Error(t, rejected.err)
	trace.mu.Lock()
	observed := append([]*pgconn.PgError(nil), trace.list...)
	trace.mu.Unlock()
	require.NotEmpty(t, observed)
	for _, pgErr := range observed {
		require.Equal(t, "40001", pgErr.Code)
		require.Equal(t, "registration SIEM budget is busy", pgErr.Message)
	}
	requireRegistrationCarrierRollback(t, r, before, candidate.UserID, email)
	requireSIEMPending(t, ctx, r, siem, backlog)
	require.NoError(t, holder.Rollback(ctx))

	retry, retryResult := startParallelAdmission(t, ctx, r, store, email)
	retryCandidate := waitParallelAdmissionApplied(t, "retry after budget release", retry, retryResult)
	close(retry.resume)
	committed := requireFirstRegistrationCommit(t, ctx, retry, retryResult)
	require.Equal(t, retryCandidate.UserID, committed.View.User.ID)
	requireRegistrationCarrierPublished(t, r, email, committed)
	requireRegistrationCarrierAdvance(t, r, before, retryCandidate.UserID)
	requireRegistrationSIEMAudit(t, r, committed)
	requireSIEMPending(t, ctx, r, siem, backlog+3)
	authorityWaitReleased(t, pool)
}

func requireSIEMPending(t *testing.T, ctx context.Context, r protocolRig, siem *auditdelivery.PGOutboxStore, want int64) {
	t.Helper()
	var charged int64
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT pending FROM kaname.workload_siem_budget WHERE singleton`).Scan(&charged))
	pending, err := siem.PendingCount(ctx)
	require.NoError(t, err)
	require.Equal(t, want, pending, "committed audit awaiting primary SIEM receipt")
	require.Equal(t, pending, charged, "durable budget must agree with the committed audit and receipts")
}
