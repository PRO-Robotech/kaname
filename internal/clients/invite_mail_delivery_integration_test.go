// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package clients_test

import (
	"bytes"
	"context"
	"log/slog"
	"net/mail"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/maildelivery"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/invite_mail_outbox"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

const leasedMailDomain = "sender.example.invalid"

func TestLeasedInviteMailHandoffAndClaimRecovery(t *testing.T) {
	pool := setupInviteMailDB(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	setLeasedMailMode(t, ctx, pool, false)
	first := enqueueLeasedMail(t, ctx, pool, "user-first")
	next := enqueueLeasedMail(t, ctx, pool, "user-first")
	neighbor := enqueueLeasedMail(t, ctx, pool, "user-neighbor")
	a := invite_mail_outbox.NewDeliveryQueue(pool, 3)
	b := invite_mail_outbox.NewDeliveryQueue(pool, 3)
	claim, err := a.Claim(ctx, time.Second, leasedMailDomain)
	require.NoError(t, err)
	require.Nil(t, claim)
	require.Zero(t, attemptCount(ctx, t, pool, "user-neighbor"))
	setLeasedMailMode(t, ctx, pool, true)

	// Concurrent workers may take different users but cannot take the same head
	// or pass an older pending intent for that user.
	type response struct {
		claim *invite_mail_outbox.DeliveryClaim
		err   error
	}
	start := make(chan struct{})
	responses := make(chan response, 2)
	for _, q := range []*invite_mail_outbox.DeliveryQueue{a, b} {
		go func() {
			<-start
			claim, err := q.Claim(ctx, 30*time.Second, leasedMailDomain)
			responses <- response{claim, err}
		}()
	}
	close(start)
	claimed := make(map[int64]invite_mail_outbox.DeliveryClaim, 2)
	for range 2 {
		result := <-responses
		require.NoError(t, result.err)
		require.NotNil(t, result.claim)
		claimed[result.claim.ID] = *result.claim
	}
	require.Contains(t, claimed, first)
	require.Contains(t, claimed, neighbor)
	require.NoError(t, b.Finish(ctx, claimed[neighbor], invite_mail_outbox.DeliveryAccepted, 0))
	claim, err = a.Claim(ctx, 30*time.Second, leasedMailDomain)
	require.NoError(t, err)
	require.Nil(t, claim)

	makeLeasedMailDue(t, ctx, pool, first)
	require.ErrorIs(t, a.Finish(ctx, claimed[first], invite_mail_outbox.DeliveryAccepted, 0), invite_mail_outbox.ErrDeliveryClaimLost)
	claim, err = b.Claim(ctx, 30*time.Second, "replacement.example.invalid")
	require.NoError(t, err)
	require.NotNil(t, claim)
	require.Equal(t, first, claim.ID)
	require.NotEqual(t, claimed[first].Token, claim.Token)
	require.Equal(t, claimed[first].MessageKey, claim.MessageKey)
	require.Equal(t, leasedMailDomain, claim.MessageDomain)
	require.Equal(t, claimed[first].MessageDate, claim.MessageDate)
	require.ErrorIs(t, a.Finish(ctx, claimed[first], invite_mail_outbox.DeliveryAccepted, 0), invite_mail_outbox.ErrDeliveryClaimLost)
	require.NoError(t, b.Finish(ctx, *claim, invite_mail_outbox.DeliveryAccepted, 0))
	claim, err = a.Claim(ctx, 30*time.Second, leasedMailDomain)
	require.NoError(t, err)
	require.NotNil(t, claim)
	require.Equal(t, next, claim.ID)

	// The old retention path only sees genuinely sent rows, and completion
	// removes their delivery metadata in the same transaction.
	var stamps int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM kaname.invite_mail_delivery WHERE mail_id=ANY($1)`, []int64{first, neighbor}).Scan(&stamps))
	require.Zero(t, stamps)

	_, err = pool.Exec(ctx, `UPDATE kaname.delivery_protocol SET generation=gen_random_uuid() WHERE singleton`)
	require.NoError(t, err)
	require.ErrorIs(t, a.Finish(ctx, *claim, invite_mail_outbox.DeliveryAccepted, 0), invite_mail_outbox.ErrDeliveryClaimLost,
		"changing the delivery generation invalidates a still-live attempt")
	require.False(t, leasedMailSent(t, ctx, pool, next))
	makeLeasedMailDue(t, ctx, pool, next)
	replacement, err := b.Claim(ctx, 30*time.Second, leasedMailDomain)
	require.NoError(t, err)
	require.NotNil(t, replacement)
	require.Equal(t, next, replacement.ID)
	require.NotEqual(t, claim.Generation, replacement.Generation)
	require.Equal(t, claim.MessageKey, replacement.MessageKey)
	require.NoError(t, b.Finish(ctx, *replacement, invite_mail_outbox.DeliveryAccepted, 0))
}

func TestLeasedInviteMailSenderDoesNotHoldConnection(t *testing.T) {
	admin := setupInviteMailDB(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	setLeasedMailMode(t, ctx, admin, true)
	cfg := admin.Config()
	cfg.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	first := enqueueLeasedMail(t, ctx, admin, "user-delayed")
	next := enqueueLeasedMail(t, ctx, admin, "user-delayed")
	started := make(chan string, 3)
	release := make(chan struct{})
	transport := deliveryTransport(func(ctx context.Context, ev clients.MailEvent) error {
		started <- ev.UserID
		if ev.UserID == "user-delayed" {
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	})
	w := newLeasedMailWorker(pool, 3, 5*time.Second, transport)
	done := make(chan error, 1)
	workerCtx, stopWorker := context.WithCancel(ctx)
	defer stopWorker()
	go func() { done <- w.Run(workerCtx) }()
	select {
	case user := <-started:
		require.Equal(t, "user-delayed", user)
	case <-ctx.Done():
		t.Fatal("first SMTP call did not start")
	}
	require.Eventually(t, func() bool { return pool.Stat().AcquiredConns() == 0 }, time.Second, 5*time.Millisecond)
	probe, cancelProbe := context.WithTimeout(ctx, time.Second)
	var check int
	require.NoError(t, pool.QueryRow(probe, `SELECT 1`).Scan(&check), "SMTP has finished using the only connection before this read")
	cancelProbe()
	neighbor := enqueueLeasedMail(t, ctx, admin, "user-unrelated")
	select {
	case user := <-started:
		require.Equal(t, "user-unrelated", user)
	case <-ctx.Done():
		t.Fatal("an unrelated recipient did not progress")
	}
	awaitLeasedMailSent(t, ctx, admin, neighbor)
	require.False(t, leasedMailSent(t, ctx, admin, next))
	close(release)
	awaitLeasedMailSent(t, ctx, admin, first)
	awaitLeasedMailSent(t, ctx, admin, next)
	stopWorker()
	require.NoError(t, <-done)
}

func TestLeasedInviteMailDeduplicatesAtSupportingRelayAfterLostReplies(t *testing.T) {
	pool := setupInviteMailDB(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	setLeasedMailMode(t, ctx, pool, true)
	id := enqueueLeasedMail(t, ctx, pool, "user-retry")
	var mu sync.Mutex
	effects := make(map[string]bool)
	address, capture := capturingRelayWithReply(t, func(body []byte) bool {
		message, err := mail.ReadMessage(bytes.NewReader(body))
		if err != nil || message.Header.Get("Message-ID") == "" {
			return false
		}
		mu.Lock()
		defer mu.Unlock()
		key := message.Header.Get("Message-ID")
		if effects[key] {
			return true
		}
		effects[key] = true
		return false // committed to the receiver but the final SMTP 250 is lost
	})
	sender := clients.NewInviteMailSender(clients.MailRelay{
		Addr: address, From: "noreply@" + leasedMailDomain, AttemptTimeout: 2 * time.Second,
		TLSMode: clients.MailTLSDisabledForTest,
	})
	w := newLeasedMailWorker(pool, 3, 3*time.Second, sender)
	require.True(t, w.DeliverOne(ctx))
	require.False(t, leasedMailSent(t, ctx, pool, id))
	require.False(t, w.DeliverOne(ctx), "the lost reply sets a durable retry delay")
	makeLeasedMailDue(t, ctx, pool, id)

	q := invite_mail_outbox.NewDeliveryQueue(pool, 3)
	claim, err := q.Claim(ctx, 30*time.Second, leasedMailDomain)
	require.NoError(t, err)
	require.NotNil(t, claim)
	event, err := clients.DecodeMailEvent(claim.Payload)
	require.NoError(t, err)
	event.Kind = claim.EventType
	event.Delivery = &clients.MailDeliveryStamp{Key: claim.MessageKey, Domain: claim.MessageDomain, Date: claim.MessageDate}
	require.NoError(t, sender.Send(ctx, event))
	// Simulate death after SMTP 250, before the database receives the ACK.
	require.False(t, leasedMailSent(t, ctx, pool, id))
	makeLeasedMailDue(t, ctx, pool, id)
	peer := newLeasedMailWorker(pool, 3, 3*time.Second, sender)
	require.True(t, peer.DeliverOne(ctx))
	require.ErrorIs(t, q.Finish(ctx, *claim, invite_mail_outbox.DeliveryAccepted, 0), invite_mail_outbox.ErrDeliveryClaimLost)
	require.True(t, leasedMailSent(t, ctx, pool, id))
	require.False(t, peer.DeliverOne(ctx))
	letters, requests := capture.snapshot()
	require.Equal(t, 3, requests)
	require.Len(t, letters, 3)
	for _, letter := range letters[1:] {
		require.Equal(t, letters[0], letter, "a transport retry delivers the same message")
	}
	mu.Lock()
	defer mu.Unlock()
	require.Len(t, effects, 1, "the receiver deduplicates by the stable Message-ID")
}

func TestLeasedInviteMailPoisonBackoffLetsOtherRecipientsProgress(t *testing.T) {
	pool := setupInviteMailDB(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	setLeasedMailMode(t, ctx, pool, true)
	blocked := enqueueLeasedMail(t, ctx, pool, "user-poison")
	next := enqueueLeasedMail(t, ctx, pool, "user-poison")
	neighbor := enqueueLeasedMail(t, ctx, pool, "user-free")
	w := newLeasedMailWorker(pool, 1, 2*time.Second, deliveryTransport(func(_ context.Context, ev clients.MailEvent) error {
		if ev.UserID == "user-poison" {
			return clients.ErrMailTransient
		}
		return nil
	}))
	require.True(t, w.DeliverOne(ctx))
	var parked bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT o.attempt_count=1 AND d.available_at>clock_timestamp()+interval '4 minutes'
		FROM kaname.invite_mail_outbox o JOIN kaname.invite_mail_delivery d ON d.mail_id=o.id WHERE o.id=$1`, blocked).Scan(&parked))
	require.True(t, parked)
	require.True(t, w.DeliverOne(ctx))
	require.True(t, leasedMailSent(t, ctx, pool, neighbor))
	require.False(t, w.DeliverOne(ctx))
	require.False(t, leasedMailSent(t, ctx, pool, next))
	makeLeasedMailDue(t, ctx, pool, blocked)
	repaired := newLeasedMailWorker(pool, 1, 2*time.Second, deliveryTransport(func(context.Context, clients.MailEvent) error { return nil }))
	require.True(t, repaired.DeliverOne(ctx))
	require.True(t, leasedMailSent(t, ctx, pool, blocked))
	require.True(t, repaired.DeliverOne(ctx))
	require.True(t, leasedMailSent(t, ctx, pool, next))
}

func TestLeasedInviteMailCancellationKeepsTheUnacknowledgedMessage(t *testing.T) {
	pool := setupInviteMailDB(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	setLeasedMailMode(t, ctx, pool, true)
	id := enqueueLeasedMail(t, ctx, pool, "user-cancelled")
	accepted := make(chan struct{})
	allowReply := make(chan struct{})
	defer close(allowReply)
	var first sync.Once
	address, capture := capturingRelayWithReply(t, func([]byte) bool {
		first.Do(func() {
			close(accepted)
			<-allowReply
		})
		return true
	})
	sender := clients.NewInviteMailSender(clients.MailRelay{
		Addr: address, From: "noreply@" + leasedMailDomain, AttemptTimeout: 10 * time.Second,
		TLSMode: clients.MailTLSDisabledForTest,
	})
	w := newLeasedMailWorker(pool, 3, 12*time.Second, sender)
	workCtx, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan bool, 1)
	go func() { done <- w.DeliverOne(workCtx) }()
	select {
	case <-accepted:
	case <-ctx.Done():
		t.Fatal("the receiver did not see the first attempt")
	}
	stop()
	select {
	case finished := <-done:
		require.True(t, finished, "the bounded finalization recorded a retry")
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation did not interrupt the pending SMTP reply")
	}
	require.False(t, leasedMailSent(t, ctx, pool, id))
	require.False(t, w.DeliverOne(workCtx), "a cancelled worker cannot claim or send again")
	_, attempts := capture.snapshot()
	require.Equal(t, 1, attempts)
	var readyLater bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT lease_token IS NULL AND available_at>=message_date+interval '1 second'
		FROM kaname.invite_mail_delivery WHERE mail_id=$1`, id).Scan(&readyLater))
	require.True(t, readyLater)
}

func TestLeasedInviteMailMigrationRollbackProtectsPendingStamp(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	dsn := pgtest.NewEmptyDB(t)
	pool, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	db := stdlib.OpenDB(*pool.Config().ConnConfig)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS, goose.WithTableName("public.goose_db_version"))
	require.NoError(t, err)
	const version = 20261227010000
	_, err = provider.UpTo(ctx, version)
	require.NoError(t, err)
	setLeasedMailMode(t, ctx, pool, true)
	down, err := provider.Down(ctx)
	require.NoError(t, err, "an empty active installation is safe to downgrade")
	require.EqualValues(t, version, down.Source.Version)
	_, err = provider.UpByOne(ctx)
	require.NoError(t, err)
	setLeasedMailMode(t, ctx, pool, true)

	writer, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = writer.Rollback(ctx) }()
	require.NoError(t, invite_mail_outbox.EmitTx(ctx, writer, "user-writer", "account", "user-writer@example.invalid", ""))
	downCtx, cancelDown := context.WithTimeout(ctx, 2*time.Second)
	_, err = provider.Down(downCtx)
	cancelDown()
	var lockErr *pgconn.PgError
	require.ErrorAs(t, err, &lockErr)
	require.Equal(t, "55P03", lockErr.Code, "rollback must fail without waiting for the producer's lock")
	require.NoError(t, writer.Rollback(ctx))

	id := enqueueLeasedMail(t, ctx, pool, "user-rollback")
	queue := invite_mail_outbox.NewDeliveryQueue(pool, 3)
	claim, err := queue.Claim(ctx, 30*time.Second, leasedMailDomain)
	require.NoError(t, err)
	require.NotNil(t, claim)
	require.Equal(t, id, claim.ID)
	_, err = pool.Exec(ctx, `UPDATE kaname.delivery_protocol SET leased=false,pending=false WHERE singleton`)
	require.NoError(t, err)
	_, err = provider.Down(ctx)
	require.ErrorContains(t, err, "resolve pending mail delivery stamps before rollback")
	require.False(t, leasedMailSent(t, ctx, pool, id))
	require.NoError(t, queue.Finish(ctx, *claim, invite_mail_outbox.DeliveryAccepted, 0), "pause allows the in-flight attempt to acknowledge")
	down, err = provider.Down(ctx)
	require.NoError(t, err)
	require.EqualValues(t, version, down.Source.Version)
	require.True(t, leasedMailSent(t, ctx, pool, id))

	setLeasedMailMode(t, ctx, pool, true)
	pending := enqueueLeasedMail(t, ctx, pool, "user-missing-schema")
	effects := 0
	w := newLeasedMailWorker(pool, 3, 2*time.Second, deliveryTransport(func(context.Context, clients.MailEvent) error {
		effects++
		return nil
	}))
	require.False(t, w.DeliverOne(ctx))
	require.Zero(t, effects)
	require.False(t, leasedMailSent(t, ctx, pool, pending))
}

type deliveryTransport func(context.Context, clients.MailEvent) error

func (send deliveryTransport) Send(ctx context.Context, event clients.MailEvent) error {
	return send(ctx, event)
}

func newLeasedMailWorker(pool *pgxpool.Pool, attempts int, timeout time.Duration, transport clients.InviteMailTransport) *maildelivery.Worker {
	logger := slog.New(slog.DiscardHandler)
	return maildelivery.New(invite_mail_outbox.NewDeliveryQueue(pool, attempts), leasedMailDomain,
		clients.NewInviteMailApplier(transport, nil, logger),
		maildelivery.Config{MaxAttempts: attempts, ApplyTimeout: timeout, PollInterval: 10 * time.Millisecond}, logger)
}

func setLeasedMailMode(t *testing.T, ctx context.Context, pool *pgxpool.Pool, enabled bool) {
	t.Helper()
	tag, err := pool.Exec(ctx, `UPDATE kaname.delivery_protocol SET leased=$1,pending=NOT $1 WHERE singleton`, enabled)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
}

func enqueueLeasedMail(t *testing.T, ctx context.Context, pool *pgxpool.Pool, user string) int64 {
	t.Helper()
	var id int64
	require.NoError(t, pool.QueryRow(ctx, `INSERT INTO kaname.invite_mail_outbox (event_type,resource_id,payload)
		VALUES ('mail.invite.send',$1,jsonb_build_object('to',$1||'@example.invalid','user_id',$1,'account_id','account')) RETURNING id`, user).Scan(&id))
	return id
}

func makeLeasedMailDue(t *testing.T, ctx context.Context, pool *pgxpool.Pool, id int64) {
	t.Helper()
	tag, err := pool.Exec(ctx, `UPDATE kaname.invite_mail_delivery SET available_at=clock_timestamp()-interval '1 second',
		lease_until=CASE WHEN lease_token IS NULL THEN NULL ELSE clock_timestamp()-interval '1 second' END WHERE mail_id=$1`, id)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
}

func leasedMailSent(t *testing.T, ctx context.Context, pool *pgxpool.Pool, id int64) bool {
	t.Helper()
	var sent bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT sent_at IS NOT NULL FROM kaname.invite_mail_outbox WHERE id=$1`, id).Scan(&sent))
	return sent
}

func awaitLeasedMailSent(t *testing.T, ctx context.Context, pool *pgxpool.Pool, id int64) {
	t.Helper()
	require.Eventually(t, func() bool {
		var sent bool
		err := pool.QueryRow(ctx, `SELECT sent_at IS NOT NULL FROM kaname.invite_mail_outbox WHERE id=$1`, id).Scan(&sent)
		return err == nil && sent
	}, 2*time.Second, 20*time.Millisecond)
}
