// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/audit"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	userapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/invite_mail_outbox"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/testsupport/momentclock"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

type personalDeliveryTraceKey struct{}
type personalDeliveryQueryKey struct{}
type personalGrantAuditQueryKey struct{}

type personalDeliveryConflict struct {
	code, message, sql, constraint string
}

type personalDeliveryTraceState struct {
	beforeCommit chan uint32
	release      chan struct{}
	skipCommits  int
	conflicts    []personalDeliveryConflict
	rolledBack   []int
	grantAudit   *personalGrantAuditTrace
}

// Observe the actual writer's transaction after its final SQL statement and
// before PostgreSQL receives COMMIT. The barrier adds no locks of its own.
type personalDeliveryTrace struct{}

func (personalDeliveryTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	s, ok := ctx.Value(personalDeliveryTraceKey{}).(*personalDeliveryTraceState)
	if !ok {
		return ctx
	}
	ctx = context.WithValue(ctx, personalDeliveryQueryKey{}, q.SQL)
	if s.grantAudit != nil && s.grantAudit.queryStart(ctx, conn, q) {
		ctx = context.WithValue(ctx, personalGrantAuditQueryKey{}, true)
	}
	if s.beforeCommit == nil || !strings.EqualFold(q.SQL, "commit") {
		return ctx
	}
	if s.skipCommits > 0 {
		s.skipCommits--
		return ctx
	}
	entered := s.beforeCommit
	s.beforeCommit = nil
	select {
	case entered <- conn.PgConn().PID():
		select {
		case <-s.release:
		case <-ctx.Done():
		}
	case <-ctx.Done():
	}
	return ctx
}

func (personalDeliveryTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryEndData) {
	s, ok := ctx.Value(personalDeliveryTraceKey{}).(*personalDeliveryTraceState)
	if !ok {
		return
	}
	sql, _ := ctx.Value(personalDeliveryQueryKey{}).(string)
	if strings.EqualFold(strings.TrimSpace(sql), "rollback") && q.Err == nil && q.CommandTag.String() == "ROLLBACK" && len(s.conflicts) > 0 {
		s.rolledBack = append(s.rolledBack, len(s.conflicts))
	}
	if s.grantAudit != nil {
		s.grantAudit.queryEnd(sql, ctx.Value(personalGrantAuditQueryKey{}) == true, q)
	}
	var pgErr *pgconn.PgError
	if errors.As(q.Err, &pgErr) && (pgErr.Code == "P1034" || pgErr.Code == "55P03") {
		s.conflicts = append(s.conflicts, personalDeliveryConflict{
			code: pgErr.Code, message: pgErr.Message, sql: strings.Join(strings.Fields(sql), " "),
		})
	}
}

func personalDeliveryPool(t *testing.T, r protocolRig) *pgxpool.Pool {
	t.Helper()
	cfg := r.runtime.Config()
	cfg.MaxConns = 1
	cfg.ConnConfig.Tracer = personalDeliveryTrace{}
	pool, err := pgxpool.NewWithConfig(r.ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	return pool
}

func personalDeliveryAsync(t *testing.T, ctx context.Context, run func(context.Context)) <-chan struct{} {
	t.Helper()
	ctx, cancel := context.WithCancel(ctx)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-finished:
		case <-time.After(5 * time.Second):
			t.Error("concurrent transaction did not release its connection after cancellation")
		}
	})
	return finished
}

func personalDeliveryAwait(t *testing.T, ctx context.Context, finished <-chan struct{}) {
	t.Helper()
	select {
	case <-finished:
	case <-ctx.Done():
		t.Fatal("concurrent transaction did not finish within the test deadline")
	}
}

func personalDeliveryAwaitBarrier(t *testing.T, ctx context.Context, barrier <-chan uint32, finished <-chan struct{}) uint32 {
	t.Helper()
	select {
	case pid := <-barrier:
		return pid
	case <-finished:
		t.Fatal("transaction completed before reaching the COMMIT barrier")
	case <-ctx.Done():
		t.Fatal("transaction did not reach the COMMIT barrier")
	}
	return 0
}

// Snapshot the queue independently of access_bindings. A failed write
// must not leave an orphan or change another generation's ownership.
func personalDeliverySnapshot(t *testing.T, w sevenCRUDPublicWorld) [4]string {
	t.Helper()
	state := personalBootstrapSnapshot(t, w)
	var work string
	require.NoError(t, w.r.admin.QueryRow(w.ctx, `SELECT md5(coalesce(
		jsonb_agg(to_jsonb(q) ORDER BY binding_id)::text,'[]'))
		FROM kaname.binding_reconcile_work AS q`).Scan(&work))
	return [4]string{state.accounts[0], state.accounts[1], state.human, work}
}

func requirePersonalDeliveryLock(t *testing.T, r protocolRig, pid uint32, table, mode string) {
	t.Helper()
	var held bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT EXISTS (
		SELECT FROM pg_locks WHERE pid=$1 AND locktype='relation'
		AND relation=$2::regclass AND mode=$3 AND granted)`, int32(pid), "kaname."+table, mode).Scan(&held))
	require.True(t, held, "transaction must retain the outbox lock while the other transaction completes")
}

type personalDeliveryScenario struct {
	name, queue       string
	confirmationFirst bool
	holdACK           bool
	user, unrelated   domain.User
}

func TestEnrolledPersonalBootstrapUnderDelivery(t *testing.T) {
	for _, schema := range []struct {
		name    string
		version int64
		legacy  bool
	}{
		{"20261227060000", 20261227060000, true},
		{"20261227063000", 20261227063000, false},
		{"20261227064500", 20261227064500, false},
		{"20261227065000", 20261227065000, false},
	} {
		t.Run(schema.name, func(t *testing.T) {
			scenarios := []personalDeliveryScenario{
				{name: "audit-claim-first", queue: "audit"},
				{name: "mail-claim-first", queue: "mail"},
			}
			if !schema.legacy {
				scenarios = append(scenarios,
					personalDeliveryScenario{name: "confirmation-first-audit", queue: "audit", confirmationFirst: true},
					personalDeliveryScenario{name: "confirmation-first-mail", queue: "mail", confirmationFirst: true},
					personalDeliveryScenario{name: "audit-ack-first", queue: "audit", holdACK: true},
					personalDeliveryScenario{name: "mail-ack-first", queue: "mail", holdACK: true},
				)
			}
			stage := migrationStage{source: migrations.FS, version: schema.version}
			w, seat, seatPool := personalBootstrapTestRig(t, "active", false, func(r protocolRig, repo *kanamepg.Repository) {
				var unrelatedInviter string
				require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT owner_user_id FROM kaname.accounts WHERE id=$1`, r.b).Scan(&unrelatedInviter))
				inviter := bindingPublicOwner(t, r)
				writer, err := repo.Writer(r.ctx)
				require.NoError(t, err)
				defer policyFixtureRollback(writer)
				for i := range scenarios {
					scenarios[i].user = seedPersonalDeliveryInvite(t, r.ctx, writer, r.a, inviter)
					if scenarios[i].queue == "mail" {
						scenarios[i].unrelated = seedPersonalDeliveryInvite(t, r.ctx, writer, r.b, unrelatedInviter)
					}
				}
				require.NoError(t, writer.Commit(r.ctx))
			}, stage)
			r := w.r
			var version int
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT current_setting('server_version_num')::int`).Scan(&version))
			require.Equal(t, 16, version/10000)
			historicalMigrationProvider(t, r, stage)

			for index, scenario := range scenarios {
				t.Run(scenario.name, func(t *testing.T) {
					runPersonalBootstrapDelivery(t, w, seat, seatPool, scenario, schema.legacy, index)
				})
			}
		})
	}
}

func runPersonalBootstrapDelivery(t *testing.T, w sevenCRUDPublicWorld, seat *kanamepg.Repository, seatPool *pgxpool.Pool, scenario personalDeliveryScenario, legacy bool, index int) {
	t.Helper()
	r := bindingFunctionalRequestRig(t, w.r, context.WithoutCancel(w.ctx))
	r.runtime = personalDeliveryPool(t, r)
	r.repo = kanamepg.New(r.runtime, nil)
	w.r, w.ctx = r, r.ctx
	delivery := r
	delivery.runtime = personalDeliveryPool(t, r)
	mail := invite_mail_outbox.NewDeliveryQueue(delivery.runtime, 5)
	store := personalBootstrapRegistrationStore(t, r, seat)
	registrar, _, _ := admissionRegistrar(t, r, regStore{inner: store})

	letters := make(map[int64][]byte)
	start := func(user domain.User) (humansession.ConfirmVerificationInput, int64) {
		t.Helper()
		out := startPersonalDeliveryInvite(t, r, registrar, user)
		var letter int64
		var payload []byte
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT id,payload FROM kaname.invite_mail_outbox
			WHERE event_type=$1 AND resource_id=$2 AND sent_at IS NULL AND payload->>'user_id'=$2
			  AND payload->>'account_id'=$3 AND jsonb_typeof(payload->'to')='string' AND payload->>'to'=$4`,
			invite_mail_outbox.EventVerificationSend, user.ID, user.AccountID, user.Email).Scan(&letter, &payload))
		require.NotEmpty(t, payload)
		letters[letter] = payload
		return humansession.ConfirmVerificationInput{
			Bearer: out.Bearer, Code: admissionLetter(t, r, user.ID, invite_mail_outbox.EventVerificationSend),
		}, letter
	}
	deliverLetter := func(ctx context.Context, id int64) error {
		claim, err := mail.Claim(ctx, 30*time.Second, "example.invalid")
		if err != nil {
			return err
		}
		if claim == nil || claim.ID != id || claim.Attempts != 1 {
			return errors.New("mail claim did not select the expected queued letter on its first attempt")
		}
		if claim.EventType != invite_mail_outbox.EventVerificationSend || !bytes.Equal(letters[id], claim.Payload) {
			return errors.New("the claimed letter differs from its committed recipient or payload")
		}
		return mail.Finish(ctx, *claim, invite_mail_outbox.DeliveryAccepted, 0)
	}
	user := scenario.user.ID
	input, letter := start(scenario.user)
	require.NoError(t, deliverLetter(r.ctx, letter))
	var independentLetter int64
	if scenario.queue == "mail" {
		_, independentLetter = start(scenario.unrelated)
	}
	mailCount := sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.invite_mail_outbox`)
	// Delay earlier fixture records so the worker deterministically claims the
	// unrelated event. All new events retain their normal database deadline.
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.audit_outbox SET next_attempt_at=now()+interval '1 day' WHERE sent_at IS NULL`)
	require.NoError(t, err)

	var table string
	var deliver func(context.Context) error
	var requireClaimCommitted func()
	switch scenario.queue {
	case "audit":
		table = "audit_outbox"
		foreign := r
		foreign.a = r.b
		event := auditEvent(t, foreign, 801+index)
		requireClaimCommitted = func() {
			require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.audit_delivery
				WHERE event_id=$1 AND lease_until>clock_timestamp()`, event))
		}
		worker := auditWorker(t, delivery, func(_ context.Context, rec audit.Record) error {
			if rec.ID != event {
				return errors.New("audit claim did not select the expected queued event")
			}
			return nil
		})
		deliver = func(ctx context.Context) error {
			moved, err := worker.DeliverOne(ctx)
			if err == nil && !moved {
				return errors.New("expected an independent audit event")
			}
			return err
		}
		defer func() {
			if !t.Failed() {
				auditSentCounts(t, r, []string{event}, 1)
			}
		}()
	case "mail":
		table = "invite_mail_outbox"
		requireClaimCommitted = func() {
			require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.invite_mail_delivery
				WHERE mail_id=$1 AND lease_until>clock_timestamp()`, independentLetter))
		}
		deliver = func(ctx context.Context) error { return deliverLetter(ctx, independentLetter) }
		defer func() {
			if !t.Failed() {
				requirePersonalDeliveryLetterSent(t, w, independentLetter)
			}
		}()
	default:
		t.Fatal("unknown delivery queue")
	}

	sessions := kanamepg.NewHumanSessionRepo(r.runtime)
	observed := &personalBootstrapVerificationObserver{admissionVerificationStore: admissionVerificationStore{sessions, store}}
	verify, err := humansession.NewConfirmVerificationUseCase(humansession.VerificationDeps{
		RequirePreparedWrite: true, Store: observed, Pace: admissionPace(),
	})
	require.NoError(t, err)

	verifyTrace, deliveryTrace := &personalDeliveryTraceState{}, &personalDeliveryTraceState{}
	firstTrace := deliveryTrace
	if scenario.confirmationFirst {
		firstTrace = verifyTrace
	}
	entered := make(chan uint32, 1)
	if scenario.holdACK {
		// Both product delivery paths commit the claim and then its ACK.
		firstTrace.skipCommits = 1
	}
	firstTrace.beforeCommit = entered
	firstTrace.release = make(chan struct{})

	ctx, cancel := context.WithTimeout(r.ctx, 8*time.Second)
	defer cancel()
	verifyCtx := context.WithValue(ctx, personalDeliveryTraceKey{}, verifyTrace)
	deliveryCtx := context.WithValue(ctx, personalDeliveryTraceKey{}, deliveryTrace)
	var out humansession.ConfirmVerificationOutput
	var verifyErr, deliverErr error
	confirm := func(ctx context.Context) { out, verifyErr = verify.Execute(ctx, input) }
	process := func(ctx context.Context) { deliverErr = deliver(ctx) }

	if scenario.confirmationFirst {
		finished := personalDeliveryAsync(t, verifyCtx, confirm)
		pid := personalDeliveryAwaitBarrier(t, ctx, entered, finished)
		requirePersonalDeliveryLock(t, r, pid, table, "RowExclusiveLock")
		require.Empty(t, personalDeliveryAudit(t, w, user))
		process(deliveryCtx)
		require.NoError(t, deliverErr)
		requirePersonalDeliveryLock(t, r, pid, table, "RowExclusiveLock")
		require.Empty(t, personalDeliveryAudit(t, w, user))
		authorityWaitReleased(t, delivery.runtime)
		close(firstTrace.release)
		personalDeliveryAwait(t, ctx, finished)
	} else {
		finished := personalDeliveryAsync(t, deliveryCtx, process)
		pid := personalDeliveryAwaitBarrier(t, ctx, entered, finished)
		requirePersonalDeliveryLock(t, r, pid, table, "RowExclusiveLock")
		if scenario.holdACK {
			requireClaimCommitted()
		}
		var requireRollback func()
		if legacy {
			before := personalDeliverySnapshot(t, w)
			requireRollback = func() {
				require.True(t, before == personalDeliverySnapshot(t, w), "the refusal does not change the committed invitation, authorization or delivery state")
			}
		}
		confirm(verifyCtx)
		requirePersonalDeliveryLock(t, r, pid, table, "RowExclusiveLock")
		authorityWaitReleased(t, r.runtime)
		authorityWaitReleased(t, seatPool)
		if legacy {
			require.ErrorIs(t, verifyErr, iamerr.ErrAborted)
			require.ErrorIs(t, observed.err, iamerr.ErrAborted)
			require.Len(t, verifyTrace.conflicts, 3)
			require.Equal(t, []int{1, 2, 3}, verifyTrace.rolledBack)
			for _, conflict := range verifyTrace.conflicts {
				require.Equal(t, "P1034", conflict.code)
				require.Equal(t, "personal bootstrap physical frontier is busy", conflict.message)
				require.Equal(t, "SELECT kaname.authority_personal_bootstrap_prepare_v1($1::uuid,$2,$3::jsonb,$4)", conflict.sql)
			}
			require.True(t, out.Bearer.IsZero())
			requireRollback()
			require.Empty(t, personalDeliveryAudit(t, w, user))
			t.Log("confirmation aborted after three PostgreSQL P1034 responses while the independent writer retained its lock")
		}
		close(firstTrace.release)
		personalDeliveryAwait(t, ctx, finished)
		require.NoError(t, deliverErr)
	}
	authorityWaitReleased(t, delivery.runtime)
	authorityWaitReleased(t, r.runtime)
	authorityWaitReleased(t, seatPool)
	if legacy {
		verifyTrace.conflicts = nil
		confirm(verifyCtx)
	}
	require.NoError(t, observed.err)
	require.NoError(t, verifyErr)
	require.Empty(t, verifyTrace.conflicts, "independent delivery must not force a retry")
	require.True(t, out.View.EmailVerified)
	require.Equal(t, user, out.View.User.ID)
	require.Equal(t, domain.InviteStatusActive, out.View.User.InviteStatus)
	require.Equal(t, scenario.user.AccountID, out.View.User.AccountID)
	resolved, reason, err := kanamepg.NewHumanSessionRepo(delivery.runtime).Resolve(r.ctx, out.Bearer.Digest(), time.Now())
	require.NoError(t, err)
	require.Equal(t, humansession.SessionFound, reason)
	require.True(t, resolved.EmailVerified)
	require.Equal(t, user, resolved.User.ID)
	requirePersonalDeliveryEffects(t, w, user, string(scenario.user.InvitedBy))
	_, err = verify.Execute(r.ctx, input)
	require.ErrorIs(t, err, humansession.ErrAuthenticationFailed)
	requirePersonalDeliveryLetterSent(t, w, letter)
	for id, payload := range letters {
		require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.invite_mail_outbox
			WHERE id=$1 AND payload=$2::jsonb AND event_type=$3`, id, payload, invite_mail_outbox.EventVerificationSend))
	}
	require.Equal(t, mailCount, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.invite_mail_outbox`),
		"confirmation and replay preserve the original verification letter without enqueuing another")
	requirePersonalDeliveryEffects(t, w, user, string(scenario.user.InvitedBy))

	wantIDs := requirePersonalDeliveryPendingAudits(t, w, user, humansession.AuditEmailVerified)
	var deliveredIDs []string
	worker := auditWorker(t, delivery, func(_ context.Context, rec audit.Record) error {
		deliveredIDs = append(deliveredIDs, rec.ID)
		return nil
	})
	for range wantIDs {
		moved, err := worker.DeliverOne(r.ctx)
		require.NoError(t, err)
		require.True(t, moved, "another connection delivers the newly committed audit")
	}
	require.ElementsMatch(t, wantIDs, deliveredIDs)
	moved, err := worker.DeliverOne(r.ctx)
	require.NoError(t, err)
	require.False(t, moved, "no activation event can be delivered twice")
	auditSentCounts(t, r, wantIDs, len(wantIDs))
	requirePersonalDeliveryActivation(t, w, user, string(scenario.user.InvitedBy))
	authorityWaitReleased(t, delivery.runtime)
	authorityWaitReleased(t, r.runtime)
	authorityWaitReleased(t, seatPool)
	require.Equal(t, 0, sevenCRUDCount(t, w, `SELECT count(*) FROM pg_stat_activity
		WHERE datname=current_database() AND usename=ANY($1) AND xact_start IS NOT NULL`, []string{r.role, seatPool.Config().ConnConfig.User}))
}

type personalDeliveryAuditRow struct {
	kind    string
	pending bool
}

func personalDeliveryAudit(t *testing.T, w sevenCRUDPublicWorld, user domain.UserID) map[string]personalDeliveryAuditRow {
	t.Helper()
	rows, err := w.r.admin.Query(w.ctx, `SELECT id,event_type,status='pending' AND sent_at IS NULL AND attempts=0
		FROM kaname.audit_outbox WHERE
		(event_type=ANY($1) AND event_payload->>'user_id'=$2)
		OR (event_type='iam.user.updated' AND event_payload->>'resource_id'=$2 AND event_payload->>'actor'=$2)
		OR (event_type='iam.access_binding.granted' AND event_payload->>'subject_id'=$2 AND event_payload->>'actor'=$2)`, []string{humansession.AuditEmailVerified, humansession.AuditRecoveryCompleted}, user)
	require.NoError(t, err)
	defer rows.Close()
	events := map[string]personalDeliveryAuditRow{}
	for rows.Next() {
		var id string
		var row personalDeliveryAuditRow
		require.NoError(t, rows.Scan(&id, &row.kind, &row.pending))
		events[id] = row
	}
	require.NoError(t, rows.Err())
	return events
}

func requirePersonalDeliveryPendingAudits(t *testing.T, w sevenCRUDPublicWorld, user domain.UserID, outcome string) []string {
	t.Helper()
	events := personalDeliveryAudit(t, w, user)
	require.Len(t, events, 3)
	var ids, kinds []string
	for id, row := range events {
		ids = append(ids, id)
		kinds = append(kinds, row.kind)
		require.True(t, row.pending, "the newly committed audit starts pending")
	}
	require.ElementsMatch(t, []string{outcome, "iam.user.updated", "iam.access_binding.granted"}, kinds)
	// Compare the three identities with independently committed rows. A
	// matching event type alone does not establish who got which resource.
	require.Equal(t, 3, sevenCRUDCount(t, w, `SELECT count(*)
		FROM kaname.audit_outbox e JOIN kaname.users u ON u.id=$1
		WHERE e.id=ANY($2::text[]) AND CASE e.event_type
		  WHEN $3 THEN e.tenant_account_id=u.account_id AND e.event_payload->>'user_id'=u.id
		    AND EXISTS (SELECT FROM kaname.human_sessions s WHERE s.user_id=u.id
		      AND s.id=e.event_payload->>'session_id' AND s.ended_at IS NULL)
		  WHEN 'iam.user.updated' THEN e.tenant_account_id=u.account_id AND e.event_payload->>'actor'=u.id
		    AND e.event_payload->>'resource_id'=u.id AND e.event_payload->>'account_id'=u.account_id
		  WHEN 'iam.access_binding.granted' THEN e.event_payload->>'actor'=u.id
		    AND e.event_payload->>'subject_id'=u.id AND EXISTS (
		      SELECT FROM kaname.accounts a JOIN kaname.access_bindings b ON b.resource_id=a.id
		      WHERE b.subject_id=u.id AND b.resource_type='account' AND b.role_id=$4 AND a.owner_user_id=u.id
		        AND e.tenant_account_id=a.id AND e.event_payload->>'resource_id'=a.id
		        AND e.event_payload->>'binding_id'=b.id)
		  ELSE false END`, user, ids, outcome, domain.OwnerRoleID))
	return ids
}

func requirePersonalDeliveryLetterSent(t *testing.T, w sevenCRUDPublicWorld, id int64) {
	t.Helper()
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.invite_mail_outbox m
		WHERE m.id=$1 AND m.attempt_count=1 AND m.sent_at IS NOT NULL
		  AND NOT EXISTS (SELECT FROM kaname.invite_mail_delivery d WHERE d.mail_id=m.id)`, id))
}

func seedPersonalDeliveryInvite(t *testing.T, ctx context.Context, writer kaname.Writer, account, inviter string) domain.User {
	t.Helper()
	user, _, err := writer.UsersW().InsertPending(ctx, domain.User{
		ID:           domain.UserID(ids.NewID(domain.PrefixUser)),
		AccountID:    domain.AccountID(account),
		Email:        domain.Email("bootstrap-delivery-" + ids.NewID("tst") + "@example.invalid"),
		InviteStatus: domain.InviteStatusPending,
		InvitedBy:    domain.UserID(inviter),
	}, time.Now().Add(time.Hour))
	require.NoError(t, err)
	return user
}

func requirePersonalDeliveryEffects(t *testing.T, w sevenCRUDPublicWorld, user domain.UserID, inviter string) {
	t.Helper()
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.email_verification_codes
		WHERE user_id=$1 AND consumed_at IS NOT NULL`, user))
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.audit_outbox
		WHERE event_type=$1 AND event_payload->>'user_id'=$2`, humansession.AuditEmailVerified, user))
	requirePersonalDeliveryActivation(t, w, user, inviter)
}

func requirePersonalDeliveryActivation(t *testing.T, w sevenCRUDPublicWorld, user domain.UserID, inviter string) {
	t.Helper()
	r := w.r
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.accounts WHERE owner_user_id=$1`, user))
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.users
		WHERE id=$1 AND invite_status='ACTIVE' AND email_verified_at IS NOT NULL`, user))
	var account, project string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT a.id,p.id FROM kaname.accounts a
		JOIN kaname.projects p ON p.account_id=a.id WHERE a.owner_user_id=$1`, user).Scan(&account, &project))
	require.NotEqual(t, r.a, account)
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.projects WHERE account_id=$1`, account))
	require.Equal(t, 2, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.access_bindings WHERE
		(resource_type='account' AND resource_id=$1 OR resource_type='project' AND resource_id=$2)
		AND subject_type='user' AND subject_id=$3 AND status='ACTIVE'`, account, project, user))
	requirePersonalBootstrapGraph(t, w, string(user), account)
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.binding_reconcile_work AS q
		JOIN kaname.access_bindings AS b ON b.id=q.binding_id
		WHERE b.resource_type='account' AND b.resource_id=$1 AND b.subject_id=$2
		  AND q.requested=1 AND q.completed=0 AND q.lease_token IS NULL
		  AND q.xmin=b.xmin`, account, user), "the owner binding and its pending reconciliation must commit together")

	plans, err := authzmodel.New(r.bundle.ModelSource())
	require.NoError(t, err)
	door := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(r.runtime, plans), personmarks.New(r.runtime))
	for _, object := range []string{"account:" + account, "project:" + project} {
		allowed, err := door.Check(r.ctx, "user:"+string(user), "v_get", object)
		require.NoError(t, err)
		require.True(t, allowed, "invitee can read own personal resources")
		allowed, err = door.Check(r.ctx, "user:"+inviter, "v_get", object)
		require.NoError(t, err)
		require.False(t, allowed, "inviter cannot read the invitee's personal resources")
	}
}

func startPersonalDeliveryInvite(t *testing.T, r protocolRig, registrar *registration.RegisterUseCase, user domain.User) registration.Output {
	t.Helper()
	out, err := registrar.Execute(r.ctx, registration.Input{
		Email: string(user.Email), Password: "correct-horse-battery-staple-9",
	})
	require.NoError(t, err)
	require.True(t, out.Invited)
	require.False(t, out.View.EmailVerified)
	require.Equal(t, user.ID, out.View.User.ID)
	return out
}

func TestEnrolledPersonalBootstrapUnderQueueDDL(t *testing.T) {
	scenarios := []struct {
		lane, table string
		user        domain.User
	}{
		{lane: "verification", table: "audit_outbox"},
		{lane: "verification", table: "invite_mail_outbox"},
		{lane: "recovery", table: "audit_outbox"},
		{lane: "recovery", table: "invite_mail_outbox"},
	}
	var unrelated domain.User
	stage := migrationStage{source: migrations.FS, version: 20261227063000}
	w, seat, seatPool := personalBootstrapTestRig(t, "active", false, func(r protocolRig, repo *kanamepg.Repository) {
		inviter := bindingPublicOwner(t, r)
		writer, err := repo.Writer(r.ctx)
		require.NoError(t, err)
		defer policyFixtureRollback(writer)
		for i := range scenarios {
			scenarios[i].user = seedPersonalDeliveryInvite(t, r.ctx, writer, r.a, inviter)
		}
		var unrelatedInviter string
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT owner_user_id FROM kaname.accounts WHERE id=$1`, r.b).Scan(&unrelatedInviter))
		unrelated = seedPersonalDeliveryInvite(t, r.ctx, writer, r.b, unrelatedInviter)
		require.NoError(t, writer.Commit(r.ctx))
	}, stage)
	historicalMigrationProvider(t, w.r, stage)
	foreign := w.r
	foreign.a = w.r.b
	auditEvent(t, foreign, 901)
	registrar, _, _ := admissionRegistrar(t, w.r, regStore{inner: personalBootstrapRegistrationStore(t, w.r, seat)})
	startPersonalDeliveryInvite(t, w.r, registrar, unrelated)

	for _, scenario := range scenarios {
		t.Run(scenario.lane+"/"+scenario.table, func(t *testing.T) {
			r := bindingFunctionalRequestRig(t, w.r, context.WithoutCancel(w.ctx))
			r.runtime = personalDeliveryPool(t, r)
			r.repo = kanamepg.New(r.runtime, nil)
			w := sevenCRUDPublicWorld{r: r, ctx: r.ctx}
			user := scenario.user
			complete := preparePersonalDeliveryCeremony(t, r, seat, user, scenario.lane)

			before := personalDeliverySnapshot(t, w)
			ddl, err := r.admin.Begin(r.ctx)
			require.NoError(t, err)
			lifecycleRollback(t, ddl)
			var pid uint32
			require.NoError(t, ddl.QueryRow(r.ctx, `SELECT pg_backend_pid()`).Scan(&pid))
			_, err = ddl.Exec(r.ctx, "LOCK TABLE ONLY "+pgx.Identifier{"kaname", scenario.table}.Sanitize()+" IN SHARE MODE NOWAIT")
			require.NoError(t, err)
			requirePersonalDeliveryLock(t, r, pid, scenario.table, "ShareLock")

			// The request must finish before the administrative transaction can
			// release its lock. A caller-side timeout does not count as refusal.
			ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
			defer cancel()
			trace := &personalDeliveryTraceState{}
			view, bearer, err := complete(context.WithValue(ctx, personalDeliveryTraceKey{}, trace))
			require.NoError(t, ctx.Err())
			require.ErrorIs(t, err, iamerr.ErrAborted)
			require.Len(t, trace.conflicts, 3)
			require.Equal(t, []int{1, 2, 3}, trace.rolledBack)
			for _, conflict := range trace.conflicts {
				require.Equal(t, "55P03", conflict.code)
				require.Equal(t, "LOCK TABLE ONLY kaname.audit_outbox, ONLY kaname.invite_mail_outbox IN ROW EXCLUSIVE MODE NOWAIT", conflict.sql)
			}
			require.Empty(t, view.User.ID)
			require.True(t, bearer.IsZero())
			requirePersonalDeliveryLock(t, r, pid, scenario.table, "ShareLock")
			require.True(t, before == personalDeliverySnapshot(t, w), "the refusal does not change the committed invitation, authorization or delivery state")
			require.Empty(t, personalDeliveryAudit(t, w, user.ID))
			authorityWaitReleased(t, r.runtime)
			authorityWaitReleased(t, seatPool)
			require.NoError(t, ddl.Rollback(r.ctx))

			view, bearer, err = complete(r.ctx)
			require.NoError(t, err)
			require.False(t, bearer.IsZero())
			require.True(t, view.EmailVerified)
			require.Equal(t, user.ID, view.User.ID)
			require.Equal(t, user.AccountID, view.User.AccountID)
			if scenario.lane == "verification" {
				requirePersonalDeliveryEffects(t, w, user.ID, string(user.InvitedBy))
				requirePersonalDeliveryPendingAudits(t, w, user.ID, humansession.AuditEmailVerified)
			} else {
				require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.recovery_codes
					WHERE user_id=$1 AND consumed_at IS NOT NULL`, user.ID))
				require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.recovery_completions WHERE user_id=$1`, user.ID))
				requirePersonalDeliveryActivation(t, w, user.ID, string(user.InvitedBy))
				requirePersonalDeliveryPendingAudits(t, w, user.ID, humansession.AuditRecoveryCompleted)
			}
			authorityWaitReleased(t, r.runtime)
			authorityWaitReleased(t, seatPool)
		})
	}
}

func preparePersonalDeliveryCeremony(t *testing.T, r protocolRig, seat *kanamepg.Repository, user domain.User, lane string) func(context.Context) (humansession.SessionView, domain.SessionBearer, error) {
	t.Helper()
	participant := personalBootstrapAdmission(t, r, seat)
	store := kanamepg.NewRegistrationStore(r.runtime).WithHumanAdmissionParticipant(participant)
	registrar, hasher, rule := admissionRegistrar(t, r, regStore{inner: store})
	started := startPersonalDeliveryInvite(t, r, registrar, user)
	sessions := kanamepg.NewHumanSessionRepo(r.runtime)
	if lane == "verification" {
		verify, err := humansession.NewConfirmVerificationUseCase(humansession.VerificationDeps{
			RequirePreparedWrite: true, Store: admissionVerificationStore{sessions, store}, Pace: admissionPace(),
		})
		require.NoError(t, err)
		input := humansession.ConfirmVerificationInput{
			Bearer: started.Bearer, Code: admissionLetter(t, r, user.ID, invite_mail_outbox.EventVerificationSend),
		}
		return func(ctx context.Context) (humansession.SessionView, domain.SessionBearer, error) {
			out, err := verify.Execute(ctx, input)
			return out.View, out.Bearer, err
		}
	}

	request, err := humansession.NewRequestRecoveryUseCase(humansession.RequestRecoveryDeps{
		Store: sessions, CodeTTL: 30 * time.Minute, Dispatcher: humansession.SyncDispatcher{},
		Sources: sessions, SourcePace: humansession.SourcePace{Limit: 10000, Window: time.Hour},
		MailLimit: outboxtypes.InviteMailRateLimit{MaxPerWindow: 20, Window: time.Hour},
	})
	require.NoError(t, err)
	require.NoError(t, request.Execute(r.ctx, humansession.RequestRecoveryInput{Email: string(user.Email)}))
	recovery, err := kanamepg.NewRecoveryCompletionStore(r.runtime, userapp.ActivateInviteForLane)
	require.NoError(t, err)
	complete, err := humansession.NewCompleteRecoveryUseCase(humansession.CompleteRecoveryDeps{
		RequirePreparedWrite: true, Store: sessions, Completion: recovery.WithHumanAdmissionParticipant(participant), Hasher: hasher, Rule: rule,
		Limits: humansession.Limits{AddressAttempts: 50, AddressWindow: time.Hour, SourceAttempts: 500, SourceWindow: time.Hour},
		TTL:    24 * time.Hour, CutoffClock: momentclock.Func(time.Now),
	})
	require.NoError(t, err)
	input := humansession.CompleteRecoveryInput{
		Email: string(user.Email), Code: admissionLetter(t, r, user.ID, invite_mail_outbox.EventRecoverySend),
		NewPassword: "different-correct-horse-battery-7",
	}
	return func(ctx context.Context) (humansession.SessionView, domain.SessionBearer, error) {
		out, err := complete.Execute(ctx, input)
		return out.View, out.Bearer, err
	}
}

// The grant is emitted after the transaction reads the signed decision clock.
// Pausing the real insert lets PostgreSQL's trigger and unique index decide
// each conflict. Only the test can pin a random ID on subsequent attempts.
type personalGrantAuditTrace struct {
	beforeInsert  chan personalGrantAuditInsert
	resume        chan struct{}
	pinID         bool
	dropDuplicate bool
	clockRead     bool
	clockedGrants int
	candidates    []string
	insertCounts  []int64
	insertErrors  []personalDeliveryConflict
	commitErrors  []personalDeliveryConflict
	rollbacks     int
}

type personalGrantAuditInsert struct {
	id, account, payload string
	pid                  uint32
	afterClock           bool
}

const personalGrantAuditType = "iam.access_binding.granted"

func (a *personalGrantAuditTrace) queryStart(ctx context.Context, conn *pgx.Conn, q pgx.TraceQueryStartData) bool {
	if !strings.HasPrefix(q.SQL, "INSERT INTO kaname.audit_outbox") || len(q.Args) != 4 || q.Args[1] != personalGrantAuditType {
		return false
	}
	id, _ := q.Args[0].(string)
	a.candidates = append(a.candidates, id)
	if a.clockRead {
		a.clockedGrants++
	}
	if len(a.candidates) == 1 && a.beforeInsert != nil {
		account, _ := q.Args[2].(string)
		payload, _ := q.Args[3].([]byte)
		select {
		case a.beforeInsert <- personalGrantAuditInsert{id, account, string(payload), conn.PgConn().PID(), a.clockRead}:
			select {
			case <-a.resume:
			case <-ctx.Done():
			}
		case <-ctx.Done():
		}
	}
	a.clockRead = false
	if a.pinID {
		q.Args[0] = a.candidates[0]
	}
	if a.dropDuplicate {
		q.Args[0] = personalGrantAuditIgnoreDuplicate{id}
	}
	return true
}

// Only the xmin control changes the statement. It simulates a successful
// Exec with zero inserted rows when another transaction owns the exact event.
type personalGrantAuditIgnoreDuplicate struct{ id string }

func (r personalGrantAuditIgnoreDuplicate) RewriteQuery(_ context.Context, _ *pgx.Conn, sql string, args []any) (string, []any, error) {
	return sql + " ON CONFLICT (id) DO NOTHING", append([]any{r.id}, args...), nil
}

func (a *personalGrantAuditTrace) queryEnd(sql string, grantWrite bool, result pgx.TraceQueryEndData) {
	var pgErr *pgconn.PgError
	isPGError := errors.As(result.Err, &pgErr)
	switch {
	case strings.Contains(sql, "SELECT decision_at,digest FROM kaname.authority_personal_bootstrap_clock_v1"):
		a.clockRead = result.Err == nil && result.CommandTag.RowsAffected() == 1
	case grantWrite:
		if isPGError {
			a.insertErrors = append(a.insertErrors, personalDeliveryConflict{
				code: pgErr.Code, message: pgErr.Message, constraint: pgErr.ConstraintName,
			})
		} else if result.Err == nil {
			a.insertCounts = append(a.insertCounts, result.CommandTag.RowsAffected())
		}
	case strings.EqualFold(sql, "rollback"):
		if result.Err == nil {
			a.rollbacks++
		}
	case strings.EqualFold(sql, "commit"):
		if isPGError {
			a.commitErrors = append(a.commitErrors, personalDeliveryConflict{code: pgErr.Code, message: pgErr.Message})
		}
	}
}

func TestEnrolledPersonalBootstrapAuditIDCollision(t *testing.T) {
	modes := []string{"open-rollback", "open-commit", "committed-id", "independent-id", "foreign-matching-xmin"}
	users := make(map[string]map[string]domain.User)
	stage := migrationStage{source: migrations.FS, version: 20261227063000}
	w, seat, seatPool := personalBootstrapTestRig(t, "active", false, func(r protocolRig, repo *kanamepg.Repository) {
		inviter := bindingPublicOwner(t, r)
		writer, err := repo.Writer(r.ctx)
		require.NoError(t, err)
		defer policyFixtureRollback(writer)
		for _, lane := range []string{"verification", "recovery"} {
			users[lane] = make(map[string]domain.User)
			for _, mode := range modes {
				users[lane][mode] = seedPersonalDeliveryInvite(t, r.ctx, writer, r.a, inviter)
			}
		}
		require.NoError(t, writer.Commit(r.ctx))
	}, stage)
	historicalMigrationProvider(t, w.r, stage)
	var pgVersion int
	require.NoError(t, w.r.admin.QueryRow(w.ctx, `SELECT current_setting('server_version_num')::int`).Scan(&pgVersion))
	require.Equal(t, 16, pgVersion/10000)

	for _, lane := range []string{"verification", "recovery"} {
		for _, mode := range modes {
			t.Run(lane+"/"+mode, func(t *testing.T) {
				runPersonalBootstrapAuditIDCollision(t, w, seat, seatPool, users[lane][mode], lane, mode)
			})
		}
	}
}

type personalGrantAuditRow struct {
	xmin, contents string
}

func requirePersonalGrantAuditKey(t *testing.T, w sevenCRUDPublicWorld, pid uint32, id string) {
	t.Helper()
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM pg_locks
		WHERE pid=$1 AND locktype='advisory' AND classid=1262569298 AND objsubid=2 AND granted
		  AND mode='ExclusiveLock' AND objid::text::bigint=(hashtext($2)::bigint & 4294967295)`, int32(pid), id),
		"the other LOGIN's real INSERT must hold the trigger's exact advisory key")
}

func requirePersonalGrantAuditRow(t *testing.T, w sevenCRUDPublicWorld, id string, want personalGrantAuditRow) {
	t.Helper()
	var got personalGrantAuditRow
	require.NoError(t, w.r.admin.QueryRow(w.ctx, `SELECT xmin::text,to_jsonb(a)::text FROM kaname.audit_outbox a WHERE id=$1`, id).
		Scan(&got.xmin, &got.contents))
	require.True(t, got == want, "the first writer's stored audit, including its xmin, must be preserved")
}

func runPersonalBootstrapAuditIDCollision(t *testing.T, w sevenCRUDPublicWorld, seat *kanamepg.Repository, seatPool *pgxpool.Pool, user domain.User, lane, mode string) {
	t.Helper()
	r := bindingFunctionalRequestRig(t, w.r, context.WithoutCancel(w.ctx))
	r.runtime = personalDeliveryPool(t, r)
	r.repo = kanamepg.New(r.runtime, nil)
	w = sevenCRUDPublicWorld{r: r, ctx: r.ctx}
	other := personalDeliveryPool(t, r)
	complete := preparePersonalDeliveryCeremony(t, r, seat, user, lane)
	before := personalDeliverySnapshot(t, w)
	require.Empty(t, personalDeliveryAudit(t, w, user.ID))

	openCollision := mode == "open-rollback" || mode == "open-commit"
	grant := &personalGrantAuditTrace{
		beforeInsert: make(chan personalGrantAuditInsert, 1), resume: make(chan struct{}),
		pinID: openCollision, dropDuplicate: mode == "foreign-matching-xmin",
	}
	ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	trace := &personalDeliveryTraceState{grantAudit: grant}
	var view humansession.SessionView
	var bearer domain.SessionBearer
	var runErr error
	finished := personalDeliveryAsync(t, context.WithValue(ctx, personalDeliveryTraceKey{}, trace), func(ctx context.Context) {
		view, bearer, runErr = complete(ctx)
	})

	var planned personalGrantAuditInsert
	select {
	case planned = <-grant.beforeInsert:
	case <-finished:
		require.FailNow(t, "activation returned before reaching the mandatory grant audit", "%v", runErr)
	case <-ctx.Done():
		require.FailNow(t, "activation did not reach the grant audit within the test deadline")
	}
	require.True(t, planned.afterClock, "the signed database decision clock must already have been read")
	require.NotEmpty(t, planned.id)
	require.NotEmpty(t, planned.account)
	require.NotEmpty(t, planned.payload)
	var activationXmin string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT backend_xid::text FROM pg_stat_activity WHERE pid=$1`, int32(planned.pid)).Scan(&activationXmin))

	otherID, kind, account, payload := planned.id, "iam.user.updated", r.b, `{"fixture":"independent audit writer"}`
	if mode == "foreign-matching-xmin" {
		kind, account, payload = personalGrantAuditType, planned.account, planned.payload
	}
	if mode == "independent-id" {
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT $1::text||n::text FROM generate_series(0,9) n
			WHERE hashtext($1::text||n::text)<>hashtext($1::text) ORDER BY n LIMIT 1`, planned.id).Scan(&otherID))
	}
	competing, err := other.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, competing)
	var first personalGrantAuditRow
	require.NoError(t, competing.QueryRow(r.ctx, `INSERT INTO kaname.audit_outbox AS a (id,event_type,tenant_account_id,event_payload)
		VALUES ($1,$2,$3,$4::jsonb) RETURNING xmin::text,to_jsonb(a)::text`,
		otherID, kind, account, payload).Scan(&first.xmin, &first.contents))
	require.NotEqual(t, activationXmin, first.xmin)
	requirePersonalGrantAuditKey(t, w, competing.Conn().PgConn().PID(), otherID)
	if mode == "committed-id" || mode == "foreign-matching-xmin" {
		require.NoError(t, competing.Commit(r.ctx))
		requirePersonalGrantAuditRow(t, w, otherID, first)
		if mode == "foreign-matching-xmin" {
			require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.audit_outbox
				WHERE id=$1 AND event_type=$2 AND tenant_account_id=$3 AND event_payload=$4::jsonb AND xmin::text=$5`,
				planned.id, personalGrantAuditType, planned.account, planned.payload, first.xmin),
				"the committed foreign row must match the mandatory grant in every application field")
		}
		before = personalDeliverySnapshot(t, w)
	} else {
		require.Equal(t, 0, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.audit_outbox WHERE id=$1`, otherID))
	}

	close(grant.resume)
	personalDeliveryAwait(t, ctx, finished)
	require.NoError(t, ctx.Err(), "the public outcome must precede the test deadline")
	require.Equal(t, len(grant.candidates), grant.clockedGrants, "each attempt reaches a fresh database decision clock before issuing its grant")
	authorityWaitReleased(t, r.runtime)
	authorityWaitReleased(t, seatPool)
	if mode == "independent-id" || openCollision {
		requirePersonalGrantAuditKey(t, w, competing.Conn().PgConn().PID(), otherID)
	}

	if mode == "independent-id" {
		require.NoError(t, runErr)
		require.NotEmpty(t, grant.candidates)
		require.Equal(t, []int64{1}, grant.insertCounts)
		require.Empty(t, grant.insertErrors)
		require.Empty(t, grant.commitErrors)
		require.Equal(t, 0, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.audit_outbox WHERE id=$1`, otherID))
		require.NoError(t, competing.Commit(r.ctx))
		requirePersonalGrantAuditRow(t, w, otherID, first)
	} else {
		require.Empty(t, view.User.ID)
		require.True(t, bearer.IsZero())
		require.True(t, before == personalDeliverySnapshot(t, w), "the failed activation must roll back the code, session, graph and queues")
		switch {
		case openCollision:
			require.ErrorIs(t, runErr, iamerr.ErrAborted)
			require.Len(t, trace.conflicts, 3)
			require.Len(t, grant.insertErrors, 3)
			require.Len(t, grant.candidates, 3)
			require.Equal(t, 3, grant.rollbacks)
			require.Empty(t, grant.insertCounts)
			require.Empty(t, grant.commitErrors)
			for i, refusal := range grant.insertErrors {
				require.Equal(t, "P1034", refusal.code)
				require.Equal(t, "personal bootstrap callback key is busy", refusal.message)
				require.Equal(t, i, slices.Index(grant.candidates, grant.candidates[i]), "every rolled-back attempt generates a fresh ID before the test pins it")
			}
			if mode == "open-rollback" {
				require.NoError(t, competing.Rollback(r.ctx))
				require.Equal(t, 0, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.audit_outbox WHERE id=$1`, otherID))
			} else {
				require.NoError(t, competing.Commit(r.ctx))
				requirePersonalGrantAuditRow(t, w, otherID, first)
			}
		case mode == "committed-id":
			require.ErrorIs(t, runErr, humansession.ErrStoreUnavailable)
			require.Len(t, grant.candidates, 1)
			require.Len(t, grant.insertErrors, 1)
			require.Equal(t, "23505", grant.insertErrors[0].code)
			require.Equal(t, "audit_outbox_pkey", grant.insertErrors[0].constraint)
			require.Equal(t, 1, grant.rollbacks)
			require.Empty(t, grant.insertCounts)
			require.Empty(t, grant.commitErrors)
			requirePersonalGrantAuditRow(t, w, otherID, first)
		case mode == "foreign-matching-xmin":
			require.ErrorIs(t, runErr, humansession.ErrStoreUnavailable)
			require.Len(t, grant.candidates, 1)
			require.Empty(t, grant.insertErrors)
			require.Equal(t, []int64{0}, grant.insertCounts, "the fault must omit the grant in the current transaction")
			require.Equal(t, []personalDeliveryConflict{{code: "42501", message: "personal bootstrap self-binding audit differs"}}, grant.commitErrors)
			requirePersonalGrantAuditRow(t, w, otherID, first)
		}

		retry := &personalGrantAuditTrace{}
		view, bearer, err = complete(context.WithValue(r.ctx, personalDeliveryTraceKey{}, &personalDeliveryTraceState{grantAudit: retry}))
		require.NoError(t, err)
		require.Len(t, retry.candidates, 1)
		require.NotContains(t, grant.candidates, retry.candidates[0], "the same code must enter a new transaction with a freshly generated grant ID")
		require.Equal(t, []int64{1}, retry.insertCounts)
		require.Empty(t, retry.insertErrors)
		require.Empty(t, retry.commitErrors)
		grant = retry
		if mode != "open-rollback" {
			requirePersonalGrantAuditRow(t, w, otherID, first)
		}
	}

	require.False(t, bearer.IsZero())
	require.True(t, view.EmailVerified)
	require.Equal(t, user.ID, view.User.ID)
	require.Equal(t, user.AccountID, view.User.AccountID)
	requirePersonalDeliveryActivation(t, w, user.ID, string(user.InvitedBy))
	outcome := humansession.AuditEmailVerified
	if lane == "recovery" {
		outcome = humansession.AuditRecoveryCompleted
		require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.recovery_codes WHERE user_id=$1 AND consumed_at IS NOT NULL`, user.ID))
		require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.recovery_completions WHERE user_id=$1`, user.ID))
	} else {
		require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.email_verification_codes WHERE user_id=$1 AND consumed_at IS NOT NULL`, user.ID))
	}
	events := personalDeliveryAudit(t, w, user.ID)
	if mode == "foreign-matching-xmin" {
		require.Equal(t, personalGrantAuditType, events[otherID].kind)
		delete(events, otherID)
	}
	require.Len(t, grant.candidates, 1)
	require.Equal(t, 1, grant.clockedGrants)
	require.Equal(t, personalGrantAuditType, events[grant.candidates[0]].kind)
	var kinds []string
	for _, event := range events {
		require.True(t, event.pending)
		kinds = append(kinds, event.kind)
	}
	require.ElementsMatch(t, []string{outcome, "iam.user.updated", personalGrantAuditType}, kinds)
	authorityWaitReleased(t, other)
	authorityWaitReleased(t, r.runtime)
	authorityWaitReleased(t, seatPool)
}
