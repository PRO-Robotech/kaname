// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package clients_test

import (
	"bytes"
	"context"
	"net/mail"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/outbox/drainer"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/invite_mail_outbox"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func TestMailDeadlineRequiresTimestampWhenPresent(t *testing.T) {
	for _, invalid := range []string{`null`, `""`, `"0001-01-01T00:00:00Z"`, `"2026-02-30T01:02:03Z"`, `[]`, `0`} {
		_, err := clients.DecodeMailEvent([]byte(`{"to":"a@example.invalid","code_valid_minutes":15,"code_expires_at":` + invalid + `}`))
		require.ErrorIs(t, err, drainer.ErrPermanent)
	}
	legacy, err := clients.DecodeMailEvent([]byte(`{"to":"a@example.invalid","code_valid_minutes":15}`))
	require.NoError(t, err)
	require.True(t, legacy.CodeExpiresAt.IsZero())
	require.Equal(t, 15, legacy.CodeValidMinutes)
}

func TestLeasedRecoveryMailKeepsDeadlineAndMessageIDAcrossWorkers(t *testing.T) {
	pool := setupInviteMailDB(t)
	ctx := t.Context()
	setLeasedMailMode(t, ctx, pool, true)
	var deadline time.Time
	require.NoError(t, pool.QueryRow(ctx, `SELECT clock_timestamp()+interval '95.654321 seconds'`).Scan(&deadline))
	id := enqueueRecoveryMail(t, pool, "recovery-retry", deadline)
	var payload []byte
	require.NoError(t, pool.QueryRow(ctx, `SELECT payload FROM kaname.invite_mail_outbox WHERE id=$1`, id).Scan(&payload))
	event, err := clients.DecodeMailEvent(payload)
	require.NoError(t, err)
	require.True(t, event.CodeExpiresAt.Equal(deadline), "the queued timestamp matches the database deadline to the microsecond")
	require.Zero(t, event.CodeValidMinutes)

	var mu sync.Mutex
	effects := make(map[string]bool)
	address, capture := capturingRelayWithReply(t, func(body []byte) bool {
		letter, err := mail.ReadMessage(bytes.NewReader(body))
		if err != nil || letter.Header.Get("Message-ID") == "" {
			return false
		}
		mu.Lock()
		defer mu.Unlock()
		id := letter.Header.Get("Message-ID")
		seen := effects[id]
		effects[id] = true
		return seen // The relay records the first copy and loses its reply.
	})
	relay := clients.MailRelay{Addr: address, From: "noreply@" + leasedMailDomain, TLSMode: clients.MailTLSDisabledForTest}
	first := newLeasedMailWorker(pool, 3, 3*time.Second, clients.NewInviteMailSender(relay))
	peer := newLeasedMailWorker(pool, 3, 3*time.Second, clients.NewInviteMailSender(relay))
	require.True(t, first.DeliverOne(ctx))
	require.False(t, leasedMailSent(t, ctx, pool, id))
	makeLeasedMailDue(t, ctx, pool, id)
	require.True(t, peer.DeliverOne(ctx))
	require.True(t, leasedMailSent(t, ctx, pool, id))

	letters, calls := capture.snapshot()
	require.Equal(t, 2, calls)
	require.Len(t, letters, 2)
	require.Equal(t, letters[0], letters[1], "the second worker must reproduce the original message after the lost reply")
	require.Contains(t, string(letters[0]), "Код действует до "+deadline.UTC().Format("02.01.2006 15:04:05.999999999 UTC"))
	require.NotContains(t, string(letters[0]), "с момента отправки")
	mu.Lock()
	defer mu.Unlock()
	require.Len(t, effects, 1)
}

func TestLeasedRecoveryMailSkipsExpiredRetryAndLetsSuccessorAdvance(t *testing.T) {
	pool := setupInviteMailDB(t)
	ctx := t.Context()
	setLeasedMailMode(t, ctx, pool, true)
	const recipient = "recovery-expiry"
	var deadline time.Time
	require.NoError(t, pool.QueryRow(ctx, `SELECT clock_timestamp()+interval '2 seconds'`).Scan(&deadline))
	id := enqueueRecoveryMail(t, pool, recipient, deadline)
	next := enqueueLeasedMail(t, ctx, pool, recipient)

	var attempts int
	first := newLeasedMailWorker(pool, 3, 5*time.Second, deliveryTransport(func(_ context.Context, event clients.MailEvent) error {
		attempts++
		require.Equal(t, clients.EventRecoveryMailSend, event.Kind)
		return clients.ErrMailTransient
	}))
	require.True(t, first.DeliverOne(ctx))
	require.Equal(t, 1, attempts)
	var messageKey string
	require.NoError(t, pool.QueryRow(ctx, `SELECT message_key::text FROM kaname.invite_mail_delivery WHERE mail_id=$1`, id).Scan(&messageKey))
	require.Eventually(t, func() bool {
		var expired bool
		return pool.QueryRow(ctx, `SELECT clock_timestamp()>=$1`, deadline).Scan(&expired) == nil && expired
	}, 5*time.Second, 20*time.Millisecond)
	makeLeasedMailDue(t, ctx, pool, id)

	var sentKinds []string
	peer := newLeasedMailWorker(pool, 3, 5*time.Second, deliveryTransport(func(_ context.Context, event clients.MailEvent) error {
		sentKinds = append(sentKinds, event.Kind)
		return nil
	}))
	require.True(t, peer.DeliverOne(ctx), "the replacement worker disposes of the expired intent")
	require.Empty(t, sentKinds, "the expired code is skipped before invoking the transport")
	var terminal bool
	var retainedKey, diagnostic string
	require.NoError(t, pool.QueryRow(ctx, `SELECT d.terminal,d.message_key::text,m.last_error
		FROM kaname.invite_mail_delivery d JOIN kaname.invite_mail_outbox m ON m.id=d.mail_id WHERE m.id=$1`, id).
		Scan(&terminal, &retainedKey, &diagnostic))
	require.True(t, terminal)
	require.Equal(t, messageKey, retainedKey, "the relay effect of an earlier attempt could still need reconciliation")
	require.Contains(t, diagnostic, "no longer usable")
	require.False(t, leasedMailSent(t, ctx, pool, id))
	require.True(t, peer.DeliverOne(ctx))
	require.Equal(t, []string{clients.EventInviteMailSend}, sentKinds)
	require.True(t, leasedMailSent(t, ctx, pool, next))
	require.False(t, peer.DeliverOne(ctx))
}

func TestLeasedLegacyRecoveryMailUsesOnlyAConfirmedDeadline(t *testing.T) {
	pool := setupInviteMailDB(t)
	ctx := t.Context()
	setLeasedMailMode(t, ctx, pool, true)
	const user = "usr00000000000000123"
	const account = "acc00000000000000123"
	const address = "legacy-recovery@example.invalid"
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, `SET CONSTRAINTS ALL DEFERRED`)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, `INSERT INTO kaname.users (id,external_id,email,display_name,account_id,invite_status,recovery_path_opened_at)
		VALUES ($1,'mail-legacy',$2,'Mail legacy',$3,'ACTIVE',now())`, user, address, account)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, `INSERT INTO kaname.accounts (id,name,owner_user_id) VALUES ($1,'mail-legacy',$2)`, account, user)
	require.NoError(t, err)
	var liveDeadline time.Time
	require.NoError(t, tx.QueryRow(ctx, `SELECT now()+interval '5 minutes'`).Scan(&liveDeadline))
	for _, record := range []struct {
		id       string
		code     string
		deadline time.Time
		used     bool
		exact    bool
	}{
		{"legacy-expired", "ABCDE-FGHJK", liveDeadline.Add(-10 * time.Minute), false, false},
		{"legacy-used", "ABCDE-MNPQR", liveDeadline, true, false},
		{"exact-used", "77ABC-DEF88", liveDeadline, true, true},
		{"legacy-live", "ABCDE-STVWX", liveDeadline, false, false},
	} {
		digest := domain.PresentedRecoveryCode(record.code).Digest()
		_, err = tx.Exec(ctx, `INSERT INTO kaname.recovery_codes (id,user_id,code_digest,issued_at,expires_at,consumed_at)
			VALUES ($1,$2,$3,now()-interval '10 minutes',$4,CASE WHEN $5 THEN now() END)`, record.id, user, string(digest), record.deadline, record.used)
		require.NoError(t, err)
		if record.exact {
			require.NoError(t, invite_mail_outbox.EmitRecoveryUntilTx(ctx, tx, user, account, address, record.code, record.deadline))
		} else {
			require.NoError(t, invite_mail_outbox.EmitRecoveryTx(ctx, tx, user, account, address, record.code, 5*time.Minute))
		}
	}
	require.NoError(t, tx.Commit(ctx))

	// The same bearer in a letter written by a different transaction does not
	// establish which issuance the letter belongs to.
	tx, err = pool.Begin(ctx)
	require.NoError(t, err)
	require.NoError(t, invite_mail_outbox.EmitRecoveryTx(ctx, tx, user, account, address, "ABCDE-FGHJK", 5*time.Minute))
	require.NoError(t, tx.Commit(ctx))

	var sent []clients.MailEvent
	first := newLeasedMailWorker(pool, 3, 3*time.Second, deliveryTransport(func(_ context.Context, event clients.MailEvent) error {
		sent = append(sent, event)
		return clients.ErrMailTransient
	}))
	for range 4 {
		require.True(t, first.DeliverOne(ctx))
	}
	require.Len(t, sent, 1, "the confirmed expired and used codes must never reach transport")
	require.Equal(t, "ABCDE-STVWX", sent[0].Code)
	require.True(t, liveDeadline.Equal(sent[0].CodeExpiresAt))
	var retryID int64
	var confirmedDeadline time.Time
	require.NoError(t, pool.QueryRow(ctx, `SELECT m.id,(m.payload->>'code_expires_at')::timestamptz
		FROM kaname.invite_mail_outbox m JOIN kaname.invite_mail_delivery d ON d.mail_id=m.id WHERE NOT d.terminal`).
		Scan(&retryID, &confirmedDeadline))
	require.True(t, liveDeadline.Equal(confirmedDeadline))
	// A replaced or swept code cannot make the same Message-ID change body.
	_, err = pool.Exec(ctx, `DELETE FROM kaname.recovery_codes WHERE id='legacy-live'`)
	require.NoError(t, err)
	makeLeasedMailDue(t, ctx, pool, retryID)
	peer := newLeasedMailWorker(pool, 3, 3*time.Second, deliveryTransport(func(_ context.Context, event clients.MailEvent) error {
		sent = append(sent, event)
		return nil
	}))
	require.True(t, peer.DeliverOne(ctx))
	require.True(t, peer.DeliverOne(ctx))
	require.False(t, peer.DeliverOne(ctx))
	require.Len(t, sent, 3)
	relay := clients.MailRelay{From: "noreply@" + leasedMailDomain}
	original := clients.RenderRecoveryMail(relay, sent[0])
	require.NotEmpty(t, original)
	require.Equal(t, original, clients.RenderRecoveryMail(relay, sent[1]))
	require.Equal(t, "ABCDE-FGHJK", sent[2].Code)
	require.True(t, sent[2].CodeExpiresAt.IsZero(), "never assign another issuance's deadline to a legacy letter")
}

func enqueueRecoveryMail(t *testing.T, pool *pgxpool.Pool, user string, deadline time.Time) int64 {
	t.Helper()
	ctx := t.Context()
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	require.NoError(t, invite_mail_outbox.EmitRecoveryUntilTx(ctx, tx, user, "account", user+"@example.invalid", "ABCDE-FGHJK", deadline))
	var id int64
	require.NoError(t, tx.QueryRow(ctx, `SELECT max(id) FROM kaname.invite_mail_outbox WHERE resource_id=$1`, user).Scan(&id))
	require.NoError(t, tx.Commit(ctx))
	return id
}
