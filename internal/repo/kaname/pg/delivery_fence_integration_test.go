// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/audit"
	"github.com/PRO-Robotech/corelib/outbox/drainer"
	outboxmetrics "github.com/PRO-Robotech/corelib/outbox/metrics"
	"github.com/PRO-Robotech/corelib/outbox/reconciler"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/invite_mail_outbox"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

// The claim SQL built by corelib v1.17.0 for product 11f8531. Keep the
// UPDATE, row-locking subquery, and RETURNING together when testing a held claim.
const legacyDeliveryAuditClaim = `UPDATE kaname.audit_outbox AS t SET attempts=t.attempts+1
 WHERE t.id IN (SELECT id FROM kaname.audit_outbox WHERE status<>'sent' AND next_attempt_at<=now()
   AND id<>ALL($2) ORDER BY created_at,id FOR UPDATE SKIP LOCKED LIMIT $1)
 RETURNING t.id,t.event_type,t.created_at,to_jsonb(t.*)`

const legacyDeliveryMailClaim = `UPDATE kaname.invite_mail_outbox SET attempt_count=attempt_count+1
 WHERE id IN (SELECT t.id FROM kaname.invite_mail_outbox t WHERE t.sent_at IS NULL AND t.attempt_count<$1
   AND NOT EXISTS (SELECT 1 FROM kaname.invite_mail_outbox p WHERE p.sent_at IS NULL AND p.attempt_count<$1
   AND p.id<t.id AND p.resource_id=t.resource_id) ORDER BY t.attempt_count,t.id FOR UPDATE OF t SKIP LOCKED LIMIT $2)
 RETURNING id,event_type,payload,attempt_count`

func markDeliveryFenceGeneration(t *testing.T, ctx context.Context, tx pgx.Tx) {
	t.Helper()
	tag, err := tx.Exec(ctx, `SELECT set_config('kaname.leased_delivery_generation', generation::text, true)
 FROM kaname.delivery_protocol WHERE singleton FOR SHARE`)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
}

func seedDeliveryFenceMail(t *testing.T, r protocolRig) int64 {
	t.Helper()
	tx, err := r.runtime.Begin(r.ctx)
	require.NoError(t, err)
	defer attestationLocksetRollback(tx)
	require.NoError(t, invite_mail_outbox.EmitTx(r.ctx, tx, "delivery-fence-recipient", r.a, "recipient@example.invalid", ""))
	require.NoError(t, tx.Commit(r.ctx))
	var id int64
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT id FROM kaname.invite_mail_outbox WHERE resource_id='delivery-fence-recipient'`).Scan(&id))
	return id
}

type legacyMailTraceKey struct{}

type legacyMailTrace struct{ claim chan error }

func (p legacyMailTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	if strings.Contains(d.SQL, "SET attempt_count = attempt_count + 1") && strings.Contains(d.SQL, "FOR UPDATE OF t SKIP LOCKED") {
		return context.WithValue(ctx, legacyMailTraceKey{}, true)
	}
	return ctx
}

func (p legacyMailTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryEndData) {
	if ctx.Value(legacyMailTraceKey{}) != nil {
		select {
		case p.claim <- d.Err:
		default:
		}
	}
}

func requireLegacyMailTransportFenced(t *testing.T, r protocolRig, log *slog.Logger) {
	t.Helper()
	trace := legacyMailTrace{claim: make(chan error, 1)}
	config := r.runtime.Config()
	config.ConnConfig.Tracer = trace
	ctx, cancel := context.WithTimeout(r.ctx, 4*time.Second)
	defer cancel()
	pool, err := pgxpool.NewWithConfig(ctx, config)
	require.NoError(t, err)
	defer pool.Close()
	var calls atomic.Int64
	worker, err := drainer.New(pool, drainer.Config{
		Table: invite_mail_outbox.Table, Channel: "kaname_invite_mail_outbox",
		PartitionColumn: invite_mail_outbox.DeliveryPartitionColumn, MaxAttempts: 3,
	}, func(raw []byte) (json.RawMessage, error) { return raw, nil }, func(context.Context, string, json.RawMessage) error {
		calls.Add(1)
		return nil
	}, log)
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- worker.Run(ctx) }()
	select {
	case err = <-trace.claim:
	case <-ctx.Done():
		err = ctx.Err()
	}
	cancel()
	select {
	case runErr := <-done:
		require.NoError(t, runErr)
	case <-r.ctx.Done():
		t.Fatal("legacy mail worker did not stop")
	}
	requireAccessDefinitionSQLState(t, err, "55000")
	require.Zero(t, calls.Load(), "legacy SMTP transport must not receive even one message")
}

func legacyMailBackstop(t *testing.T, r protocolRig, log *slog.Logger) *reconciler.Reconciler {
	t.Helper()
	backstop, err := reconciler.NewRedriveOnly(r.runtime, reconciler.Config{
		Table: invite_mail_outbox.Table, Channel: "kaname_invite_mail_outbox",
		PartitionColumn: invite_mail_outbox.DeliveryPartitionColumn, MaxAttempts: 3,
	}, log)
	require.NoError(t, err)
	return backstop
}

func assertLegacyDeliveryDenied(t *testing.T, r protocolRig, generation, event string, log *slog.Logger) {
	t.Helper()
	var deliveries int
	shipper, err := audit.NewShipper(r.runtime, auditReceiver(func(context.Context, audit.Record) error {
		deliveries++
		return nil
	}), outboxmetrics.NewMemRecorder(), log, audit.ShipperConfig{Table: "kaname.audit_outbox"})
	require.NoError(t, err)
	_, err = shipper.Pass(r.ctx)
	requireAccessDefinitionSQLState(t, err, "55000")
	require.Zero(t, deliveries, "legacy audit sink must not receive even one event")
	requireLegacyMailTransportFenced(t, r, log)

	_, err = legacyMailBackstop(t, r, log).RedrivePoisoned(r.ctx)
	requireAccessDefinitionSQLState(t, err, "55000")
	_, err = r.runtime.Exec(r.ctx, `INSERT INTO kaname.audit_delivery(event_id,generation,lease_token,lease_until)
 VALUES ($1,$2,gen_random_uuid(),clock_timestamp()+interval '30 seconds') ON CONFLICT(event_id) DO UPDATE
 SET lease_token=excluded.lease_token WHERE audit_delivery.lease_until<=clock_timestamp()`, event, generation)
	requireAccessDefinitionSQLState(t, err, "55000")
}

func deliveryFenceContractFixture(t *testing.T, contract string, stage ...migrationStage) protocolRig {
	t.Helper()
	r := writerProtocolRig(t, stage...)
	roleActorFiniteLogin(t, r)
	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
	if contract == "FULL" {
		require.NoError(t, lifecycleOwner(r).CloseAuthorityBundle(r.ctx))
		fullContractActivate(t, r)
	}
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.audit_outbox SET next_attempt_at=now()+interval '1 day' WHERE sent_at IS NULL`)
	require.NoError(t, err)
	return r
}

// These are the earlier leased consumers' claim statements from 0f3e9ec.
// They claim independently of the later fence and invoke transport only
// after this transaction returns a claim and commits it.
type earlyLeasedAudit struct {
	id, eventType, generation, token string
	created, next                    time.Time
	attempts                         int
	lastError                        *string
	fields                           json.RawMessage
}

func claimEarlyLeasedAudit(r protocolRig) (earlyLeasedAudit, error) {
	var claim earlyLeasedAudit
	err := pgx.BeginFunc(r.ctx, r.runtime, func(tx pgx.Tx) error {
		if err := tx.QueryRow(r.ctx, `SELECT generation::text FROM kaname.delivery_protocol
 WHERE singleton AND leased FOR SHARE`).Scan(&claim.generation); err != nil {
			return err
		}
		if err := tx.QueryRow(r.ctx, `SELECT a.id,a.event_type,a.created_at,a.attempts,a.next_attempt_at,a.last_error,
 to_jsonb(a)-ARRAY['id','event_type','created_at','status','attempts','next_attempt_at','sent_at','last_error']
 FROM kaname.audit_outbox a
 WHERE a.sent_at IS NULL AND a.status='pending' AND a.next_attempt_at<=statement_timestamp()
 AND NOT EXISTS (SELECT FROM kaname.audit_delivery d WHERE d.event_id=a.id AND d.lease_until>statement_timestamp())
 ORDER BY a.created_at,a.id LIMIT 1 FOR UPDATE OF a SKIP LOCKED`).
			Scan(&claim.id, &claim.eventType, &claim.created, &claim.attempts, &claim.next, &claim.lastError, &claim.fields); err != nil {
			return err
		}
		return tx.QueryRow(r.ctx, `INSERT INTO kaname.audit_delivery AS d(event_id,generation,lease_token,lease_until)
 VALUES ($1,$2,gen_random_uuid(),clock_timestamp()+interval '30 seconds') ON CONFLICT(event_id) DO UPDATE
 SET generation=excluded.generation,lease_token=excluded.lease_token,lease_until=excluded.lease_until
 WHERE d.lease_until<=clock_timestamp() RETURNING lease_token::text`, claim.id, claim.generation).Scan(&claim.token)
	})
	return claim, err
}

func claimEarlyLeasedMail(r protocolRig) (invite_mail_outbox.DeliveryClaim, error) {
	var claim invite_mail_outbox.DeliveryClaim
	err := pgx.BeginFunc(r.ctx, r.runtime, func(tx pgx.Tx) error {
		var leased, pending bool
		if err := tx.QueryRow(r.ctx, `SELECT generation::text, leased, pending FROM kaname.delivery_protocol
 WHERE singleton FOR SHARE`).Scan(&claim.Generation, &leased, &pending); err != nil || !leased || pending {
			return err
		}
		if err := tx.QueryRow(r.ctx, `SELECT m.id,m.event_type,m.payload
 FROM kaname.invite_mail_outbox m LEFT JOIN kaname.invite_mail_delivery d ON d.mail_id=m.id
 WHERE m.sent_at IS NULL
 AND (d.mail_id IS NULL OR (NOT d.terminal AND d.available_at<=statement_timestamp()
 AND (d.lease_until IS NULL OR d.lease_until<=statement_timestamp())))
 AND (d.mail_id IS NOT NULL OR m.attempt_count<$1 OR NOT EXISTS (
 SELECT FROM kaname.invite_mail_outbox s WHERE s.resource_id=m.resource_id AND s.id>m.id AND s.sent_at IS NOT NULL))
 AND NOT EXISTS (
 SELECT FROM kaname.invite_mail_outbox p LEFT JOIN kaname.invite_mail_delivery pd ON pd.mail_id=p.id
 WHERE p.resource_id=m.resource_id AND p.id<m.id AND p.sent_at IS NULL
 AND (pd.mail_id IS NOT NULL AND NOT pd.terminal OR pd.mail_id IS NULL AND (
 p.attempt_count<$1 OR NOT EXISTS (SELECT FROM kaname.invite_mail_outbox s WHERE s.resource_id=p.resource_id
 AND s.id>p.id AND s.sent_at IS NOT NULL))))
 ORDER BY m.attempt_count,m.id LIMIT 1 FOR UPDATE OF m SKIP LOCKED`, 3).
			Scan(&claim.ID, &claim.EventType, &claim.Payload); err != nil {
			return err
		}
		if err := tx.QueryRow(r.ctx, `INSERT INTO kaname.invite_mail_delivery AS d(mail_id,message_domain,lease_token,lease_until)
 VALUES ($1,$2,gen_random_uuid(),clock_timestamp()+make_interval(secs=>$3))
 ON CONFLICT(mail_id) DO UPDATE SET message_domain=coalesce(nullif(d.message_domain,''),excluded.message_domain),
 lease_token=excluded.lease_token,lease_until=excluded.lease_until
 WHERE NOT d.terminal AND d.available_at<=clock_timestamp() AND (d.lease_until IS NULL OR d.lease_until<=clock_timestamp())
 RETURNING message_key::text,message_domain,message_date,lease_token::text`, claim.ID, "sender.example.invalid", 30.0).
			Scan(&claim.MessageKey, &claim.MessageDomain, &claim.MessageDate, &claim.Token); err != nil {
			return err
		}
		return tx.QueryRow(r.ctx, `UPDATE kaname.invite_mail_outbox SET attempt_count=CASE
 WHEN attempt_count >= $2 THEN 1 ELSE attempt_count+1 END WHERE id=$1 RETURNING attempt_count`, claim.ID, 3).Scan(&claim.Attempts)
	})
	return claim, err
}

func TestDeliveryFenceUpgradeWhileLeased(t *testing.T) {
	stage, previous := historicalMigrationStage(t, "_delivery_fence.sql")
	pre := migrationStage{source: stage.source, version: previous}
	for _, contract := range []string{"Gen1", "FULL"} {
		t.Run(contract, func(t *testing.T) {
			r := deliveryFenceContractFixture(t, contract, pre)
			before := deliveryProtocolRead(t, r.ctx, r.admin)
			require.True(t, before.leased)
			require.False(t, before.pending)
			event := auditEvent(t, r, 406)
			mail := seedDeliveryFenceMail(t, r)
			oldAudit, err := claimEarlyLeasedAudit(r)
			require.NoError(t, err)
			require.Equal(t, event, oldAudit.id)
			require.NotEmpty(t, oldAudit.token)
			oldMail, err := claimEarlyLeasedMail(r)
			require.NoError(t, err)
			require.Equal(t, mail, oldMail.ID)
			require.Equal(t, 1, oldMail.Attempts)
			require.NotEmpty(t, oldMail.Token)

			_, err = r.admin.Exec(r.ctx, `ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC`)
			require.NoError(t, err)
			provider := historicalMigrationProvider(t, r, pre)
			_, err = provider.UpTo(r.ctx, stage.version)
			require.NoError(t, err)
			require.Equal(t, before, deliveryProtocolRead(t, r.ctx, r.admin))
			_, err = r.runtime.Exec(r.ctx, `UPDATE kaname.audit_outbox SET status='sent', attempts=attempts+1,
 sent_at=clock_timestamp(),last_error=NULL WHERE id=$1`, event)
			requireAccessDefinitionSQLState(t, err, "55000")
			_, err = r.runtime.Exec(r.ctx, `UPDATE kaname.invite_mail_outbox SET sent_at=CASE WHEN $2 THEN clock_timestamp() ELSE sent_at END,
 last_error=nullif($3,''),attempt_count=CASE WHEN $4 THEN greatest(attempt_count,$5) ELSE attempt_count END WHERE id=$1`, mail, true, "", false, 3)
			requireAccessDefinitionSQLState(t, err, "55000")

			_, err = r.admin.Exec(r.ctx, `UPDATE kaname.audit_delivery SET lease_until=clock_timestamp()-interval '1 second';
 UPDATE kaname.invite_mail_delivery SET lease_until=clock_timestamp()-interval '1 second'`)
			require.NoError(t, err)
			_, err = claimEarlyLeasedAudit(r)
			requireAccessDefinitionSQLState(t, err, "55000")
			_, err = claimEarlyLeasedMail(r)
			requireAccessDefinitionSQLState(t, err, "55000")
			var auditRetained, mailRetained bool
			require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT
 EXISTS(SELECT FROM kaname.audit_delivery WHERE event_id=$1 AND lease_token=$2::uuid),
 EXISTS(SELECT FROM kaname.invite_mail_delivery WHERE mail_id=$3 AND lease_token=$4::uuid)`,
				event, oldAudit.token, mail, oldMail.Token).Scan(&auditRetained, &mailRetained))
			require.True(t, auditRetained)
			require.True(t, mailRetained, "an old failed claim must roll back its tentative new token")

			worker := auditWorker(t, r, func(_ context.Context, record audit.Record) error {
				require.Equal(t, event, record.ID)
				return nil
			})
			moved, err := worker.DeliverOne(r.ctx)
			require.NoError(t, err)
			require.True(t, moved)
			auditSentCounts(t, r, []string{event}, 1)
			queue := invite_mail_outbox.NewDeliveryQueue(r.runtime, 3)
			claim, err := queue.Claim(r.ctx, 30*time.Second, "sender.example.invalid")
			require.NoError(t, err)
			require.NotNil(t, claim)
			require.Equal(t, oldMail.MessageKey, claim.MessageKey)
			require.Equal(t, oldMail.MessageDate, claim.MessageDate)
			require.NotEqual(t, oldMail.Token, claim.Token)
			require.Equal(t, 2, claim.Attempts)
			require.NoError(t, queue.Finish(r.ctx, *claim, invite_mail_outbox.DeliveryAccepted, 0))
		})
	}
}

func TestDeliveryFenceLegacyTransportAndPause(t *testing.T) {
	for _, contract := range []string{"Gen1", "FULL"} {
		t.Run(contract, func(t *testing.T) {
			r := deliveryFenceContractFixture(t, contract)
			requireDeliveryProtocolRuntimeAccess(t, r, deliveryProtocolRead(t, r.ctx, r.admin))
			event := auditEvent(t, r, 401)
			mail := seedDeliveryFenceMail(t, r)
			_, err := r.admin.Exec(r.ctx, `UPDATE kaname.delivery_protocol SET leased=false,pending=true WHERE singleton`)
			require.NoError(t, err)
			pending := deliveryProtocolRead(t, r.ctx, r.admin)

			// Both old transactions keep their claim open during I/O. Only the
			// statement fence shares the protocol row with these old consumers.
			for _, statement := range []struct {
				query string
				args  []any
			}{
				{legacyDeliveryAuditClaim, []any{1, []string{}}},
				{legacyDeliveryMailClaim, []any{3, 1}},
			} {
				tx, err := r.runtime.Begin(r.ctx)
				require.NoError(t, err)
				defer attestationLocksetRollback(tx)
				tag, err := tx.Exec(r.ctx, statement.query, statement.args...)
				require.NoError(t, err)
				require.EqualValues(t, 1, tag.RowsAffected())
				_, err = r.admin.Exec(r.ctx, testDeliveryProtocolRead+` FOR UPDATE NOWAIT`)
				requireAccessDefinitionSQLState(t, err, "55P03")
				require.NoError(t, tx.Rollback(r.ctx))
			}
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			var poisoned int64
			require.NoError(t, r.runtime.QueryRow(r.ctx, `INSERT INTO kaname.invite_mail_outbox(event_type,resource_id,payload,attempt_count)
 VALUES('mail.invite.send','delivery-fence-poison','{"to":"poison@example.invalid"}',3) RETURNING id`).Scan(&poisoned))
			n, err := legacyMailBackstop(t, r, logger).RedrivePoisoned(r.ctx)
			require.NoError(t, err)
			require.Equal(t, 1, n, "legacy writable CTE still works during the handoff")
			_, err = r.runtime.Exec(r.ctx, `UPDATE kaname.invite_mail_outbox SET attempt_count=3 WHERE id=$1`, poisoned)
			require.NoError(t, err)

			var leased testDeliveryProtocolState
			require.NoError(t, leased.scan(r.admin.QueryRow(r.ctx, testDeliveryProtocolActivate, pending.generation)))
			require.True(t, leased.leased)
			assertLegacyDeliveryDenied(t, r, leased.generation, event, logger)
			_, err = r.admin.Exec(r.ctx, `UPDATE kaname.audit_outbox SET attempts=1 WHERE id=$1`, event)
			requireAccessDefinitionSQLState(t, err, "55000")

			queue := invite_mail_outbox.NewDeliveryQueue(r.runtime, 3)
			claim, err := queue.Claim(r.ctx, 30*time.Second, "sender.example.invalid")
			require.NoError(t, err)
			require.NotNil(t, claim)
			require.Equal(t, mail, claim.ID)
			worker := auditWorker(t, r, func(_ context.Context, in audit.Record) error {
				require.Equal(t, event, in.ID)
				_, err := r.admin.Exec(r.ctx, `UPDATE kaname.delivery_protocol SET leased=false WHERE singleton`)
				return err
			})
			moved, err := worker.DeliverOne(r.ctx)
			require.NoError(t, err, "the current lease may acknowledge after the owner pauses")
			require.True(t, moved)
			require.NoError(t, queue.Finish(r.ctx, *claim, invite_mail_outbox.DeliveryAccepted, 0))
			var pausedMail int64
			require.NoError(t, r.runtime.QueryRow(r.ctx, `INSERT INTO kaname.invite_mail_outbox(event_type,resource_id,payload)
 VALUES('mail.invite.send','delivery-fence-paused','{"to":"paused@example.invalid"}') RETURNING id`).Scan(&pausedMail))
			var apiEvent string
			require.NoError(t, r.runtime.QueryRow(r.ctx, `INSERT INTO kaname.audit_outbox(id,event_type,tenant_account_id,event_payload)
 VALUES('evt_000000000000000000000402','iam.user.updated',$1,'{}') RETURNING id`, r.a).Scan(&apiEvent))
			claim, err = queue.Claim(r.ctx, 30*time.Second, "sender.example.invalid")
			require.NoError(t, err)
			require.Nil(t, claim)
			assertLegacyDeliveryDenied(t, r, leased.generation, apiEvent, logger)
			auditSentCounts(t, r, []string{event}, 1)
			auditSentCounts(t, r, []string{apiEvent}, 0)
			var received bool
			require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT sent_at IS NOT NULL AND attempt_count=1
 FROM kaname.invite_mail_outbox WHERE id=$1`, mail).Scan(&received))
			require.True(t, received)
			require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT sent_at IS NULL AND attempt_count=3
 FROM kaname.invite_mail_outbox WHERE id=$1`, poisoned).Scan(&received))
			require.True(t, received, "legacy redrive must preserve an unresolved obligation after activation")
			require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT sent_at IS NULL AND attempt_count=0
 FROM kaname.invite_mail_outbox WHERE id=$1`, pausedMail).Scan(&received))
			require.True(t, received, "new API work stays available after the maintenance pause")
			var dangling int
			require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT count(*) FROM kaname.invite_mail_delivery WHERE mail_id=$1`, mail).Scan(&dangling))
			require.Zero(t, dangling)

			// Retention uses DELETE/ctid, and producer/API permissions are checked
			// independently of the worker protocol setting.
			tag, err := r.runtime.Exec(r.ctx, `DELETE FROM kaname.invite_mail_outbox WHERE ctid IN
 (SELECT ctid FROM kaname.invite_mail_outbox WHERE id=$1 AND sent_at IS NOT NULL)`, mail)
			require.NoError(t, err)
			require.EqualValues(t, 1, tag.RowsAffected())
			_, err = r.admin.Exec(r.ctx, `UPDATE kaname.delivery_protocol SET generation=gen_random_uuid() WHERE singleton`)
			require.NoError(t, err)
			tx, err := r.runtime.Begin(r.ctx)
			require.NoError(t, err)
			defer attestationLocksetRollback(tx)
			_, err = tx.Exec(r.ctx, `SELECT set_config('kaname.leased_delivery_generation',$1,true)`, leased.generation)
			require.NoError(t, err)
			_, err = tx.Exec(r.ctx, legacyDeliveryAuditClaim, 1, []string{})
			requireAccessDefinitionSQLState(t, err, "55000")
			require.NoError(t, tx.Rollback(r.ctx))
		})
	}
}

func TestDeliveryFenceRestoresClaimsAndReceiptsAfterGuardLoss(t *testing.T) {
	for _, contract := range []string{"Gen1", "FULL"} {
		t.Run(contract, func(t *testing.T) {
			r := deliveryFenceContractFixture(t, contract)
			event := auditEvent(t, r, 404)
			mail := seedDeliveryFenceMail(t, r)
			var sourceFenceDDL, attemptFenceDDL string
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT pg_get_triggerdef(oid) FROM pg_trigger
 WHERE tgrelid='kaname.audit_outbox'::regclass AND tgname='delivery_fence_audit_attempt'`).Scan(&sourceFenceDDL))
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT pg_get_triggerdef(oid) FROM pg_trigger
 WHERE tgrelid='kaname.audit_delivery'::regclass AND tgname='delivery_fence_audit_claim'`).Scan(&attemptFenceDDL))
			_, err := r.admin.Exec(r.ctx, `DROP TRIGGER delivery_fence_audit_attempt ON kaname.audit_outbox`)
			require.NoError(t, err)
			var eventCalls int
			worker := auditWorker(t, r, func(_ context.Context, in audit.Record) error {
				require.Equal(t, event, in.ID)
				eventCalls++
				if eventCalls == 1 {
					_, err := r.admin.Exec(r.ctx, `DROP TRIGGER delivery_fence_audit_claim ON kaname.audit_delivery`)
					return err
				}
				return nil
			})
			moved, err := worker.DeliverOne(r.ctx)
			requireAccessDefinitionSQLState(t, err, "55000")
			require.False(t, moved)
			require.Zero(t, eventCalls, "missing source fence must prevent the new audit sink call")

			queue := invite_mail_outbox.NewDeliveryQueue(r.runtime, 3)
			claim, err := queue.Claim(r.ctx, 30*time.Second, "sender.example.invalid")
			require.NoError(t, err, "loss of the audit fence must not stop mail")
			require.NotNil(t, claim)
			require.Equal(t, mail, claim.ID)
			_, err = r.admin.Exec(r.ctx, `ALTER TABLE kaname.invite_mail_outbox DISABLE TRIGGER delivery_fence_mail_attempt`)
			require.NoError(t, err)
			requireAccessDefinitionSQLState(t, queue.Finish(r.ctx, *claim, invite_mail_outbox.DeliveryAccepted, 0), "55000")
			blocked, err := queue.Claim(r.ctx, 30*time.Second, "sender.example.invalid")
			requireAccessDefinitionSQLState(t, err, "55000")
			require.Nil(t, blocked)
			var conserved bool
			require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT sent_at IS NULL AND attempt_count=1
 AND EXISTS(SELECT FROM kaname.invite_mail_delivery WHERE mail_id=$1 AND lease_token=$2::uuid)
 FROM kaname.invite_mail_outbox WHERE id=$1`, mail, claim.Token).Scan(&conserved))
			require.True(t, conserved, "a missing fence must preserve the original mail attempt")

			_, err = r.admin.Exec(r.ctx, sourceFenceDDL)
			require.NoError(t, err)
			moved, err = worker.DeliverOne(r.ctx)
			requireAccessDefinitionSQLState(t, err, "55000")
			require.False(t, moved)
			require.Equal(t, 1, eventCalls, "failure after the callback leaves the original audit lease available for recovery")
			require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT sent_at IS NULL AND attempts=0
 AND EXISTS(SELECT FROM kaname.audit_delivery WHERE event_id=$1) FROM kaname.audit_outbox WHERE id=$1`, event).Scan(&conserved))
			require.True(t, conserved)

			// Recreate the audit trigger under a new OID and expire both preserved
			// attempts. The mail stamp and audit ID remain the same on retry.
			_, err = r.admin.Exec(r.ctx, attemptFenceDDL)
			require.NoError(t, err)
			_, err = r.admin.Exec(r.ctx, `ALTER TABLE kaname.invite_mail_outbox ENABLE TRIGGER delivery_fence_mail_attempt;
 UPDATE kaname.invite_mail_delivery SET lease_until=clock_timestamp()-interval '1 second';
 UPDATE kaname.audit_delivery SET lease_until=clock_timestamp()-interval '1 second'`)
			require.NoError(t, err)
			replacement, err := queue.Claim(r.ctx, 30*time.Second, "sender.example.invalid")
			require.NoError(t, err)
			require.NotNil(t, replacement)
			require.Equal(t, claim.ID, replacement.ID)
			require.Equal(t, claim.MessageKey, replacement.MessageKey)
			require.Equal(t, claim.MessageDate, replacement.MessageDate)
			require.NotEqual(t, claim.Token, replacement.Token)
			require.ErrorIs(t, queue.Finish(r.ctx, *claim, invite_mail_outbox.DeliveryAccepted, 0), invite_mail_outbox.ErrDeliveryClaimLost)
			require.NoError(t, queue.Finish(r.ctx, *replacement, invite_mail_outbox.DeliveryAccepted, 0))
			moved, err = worker.DeliverOne(r.ctx)
			require.NoError(t, err)
			require.True(t, moved)
			require.Equal(t, 2, eventCalls)
			auditSentCounts(t, r, []string{event}, 1)
		})
	}
}

func TestDeliveryFenceMigrationContentionAndRollback(t *testing.T) {
	stage, previous := historicalMigrationStage(t, "_delivery_fence.sql")
	require.GreaterOrEqual(t, previous, int64(20261226230000))
	pre := migrationStage{source: stage.source, version: previous}
	r := writerProtocolRig(t, pre)
	roleActorFiniteLogin(t, r)
	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
	provider := historicalMigrationProvider(t, r, pre)
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.audit_outbox SET next_attempt_at=now()+interval '1 day' WHERE sent_at IS NULL`)
	require.NoError(t, err)
	_, err = r.admin.Exec(r.ctx, `UPDATE kaname.delivery_protocol SET leased=false,pending=true WHERE singleton`)
	require.NoError(t, err)
	event := auditEvent(t, r, 403)
	mail := seedDeliveryFenceMail(t, r)
	for _, statement := range []struct {
		query string
		args  []any
	}{
		{legacyDeliveryAuditClaim, []any{1, []string{}}},
		{legacyDeliveryMailClaim, []any{3, 1}},
	} {
		tx, err := r.runtime.Begin(r.ctx)
		require.NoError(t, err)
		defer attestationLocksetRollback(tx)
		tag, err := tx.Exec(r.ctx, statement.query, statement.args...)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
		_, err = provider.UpTo(r.ctx, stage.version)
		requireAccessDefinitionSQLState(t, err, "55P03")
		require.NoError(t, tx.Rollback(r.ctx))
		var absent bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT to_regprocedure('kaname.guard_delivery_fence_v1()') IS NULL`).Scan(&absent))
		require.True(t, absent, "installing the fence cannot overtake an already-open legacy claim")
	}
	_, err = provider.UpTo(r.ctx, stage.version)
	require.NoError(t, err)
	pending := deliveryProtocolRead(t, r.ctx, r.admin)
	var leased testDeliveryProtocolState
	require.NoError(t, leased.scan(r.admin.QueryRow(r.ctx, testDeliveryProtocolActivate, pending.generation)))
	require.True(t, leased.leased)

	for _, order := range [][2]string{{"audit_outbox", "invite_mail_outbox"}, {"invite_mail_outbox", "audit_outbox"}} {
		tx, err := r.runtime.Begin(r.ctx)
		require.NoError(t, err)
		defer attestationLocksetRollback(tx)
		_, err = tx.Exec(r.ctx, "LOCK TABLE kaname."+order[0]+" IN ROW EXCLUSIVE MODE")
		require.NoError(t, err)
		_, err = provider.Down(r.ctx)
		requireAccessDefinitionSQLState(t, err, "55P03")
		_, err = tx.Exec(r.ctx, "LOCK TABLE kaname."+order[1]+" IN ROW EXCLUSIVE MODE NOWAIT")
		require.NoError(t, err, "a busy downgrade releases the tables needed for the second effect")
		require.NoError(t, tx.Commit(r.ctx))
		require.Equal(t, leased, deliveryProtocolRead(t, r.ctx, r.admin))
	}

	queue := invite_mail_outbox.NewDeliveryQueue(r.runtime, 3)
	claim, err := queue.Claim(r.ctx, 30*time.Second, "sender.example.invalid")
	require.NoError(t, err)
	require.NotNil(t, claim)
	require.Equal(t, mail, claim.ID)
	worker := auditWorker(t, r, func(_ context.Context, in audit.Record) error {
		require.Equal(t, event, in.ID)
		_, err := provider.Down(r.ctx)
		require.ErrorContains(t, err, "resolve outstanding audit attempts before rollback")
		return nil
	})
	moved, err := worker.DeliverOne(r.ctx)
	require.NoError(t, err)
	require.True(t, moved)
	_, err = provider.Down(r.ctx)
	require.ErrorContains(t, err, "resolve pending mail delivery stamps before rollback")
	require.Equal(t, leased, deliveryProtocolRead(t, r.ctx, r.admin))
	require.NoError(t, queue.Finish(r.ctx, *claim, invite_mail_outbox.DeliveryAccepted, 0))
	_, err = provider.Down(r.ctx)
	require.NoError(t, err)
	paused := deliveryProtocolRead(t, r.ctx, r.admin)
	require.False(t, paused.leased)
	require.False(t, paused.pending)
	require.NotEqual(t, leased.generation, paused.generation)
	_, err = provider.UpTo(r.ctx, stage.version)
	require.NoError(t, err)
	require.Equal(t, paused, deliveryProtocolRead(t, r.ctx, r.admin))
	auditSentCounts(t, r, []string{event}, 1)
	var received bool
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT sent_at IS NOT NULL AND attempt_count=1
 FROM kaname.invite_mail_outbox WHERE id=$1`, mail).Scan(&received))
	require.True(t, received)
}

func TestDeliveryFenceMarkerDoesNotGrantAuthorityOrSurviveTheTransaction(t *testing.T) {
	r := auditFixture(t)
	conn, err := r.runtime.Acquire(r.ctx)
	require.NoError(t, err)
	defer conn.Release()
	for _, commit := range []bool{true, false} {
		tx, err := conn.Begin(r.ctx)
		require.NoError(t, err)
		defer attestationLocksetRollback(tx)
		var generation string
		require.NoError(t, tx.QueryRow(r.ctx, `WITH protocol AS MATERIALIZED (
 SELECT generation FROM kaname.delivery_protocol WHERE singleton AND leased FOR SHARE
 ) SELECT kaname.mark_delivery_fence_generation_v1(generation,'audit') FROM protocol`).Scan(&generation))
		require.Equal(t, deliveryProtocolRead(t, r.ctx, r.admin).generation, generation)
		if commit {
			require.NoError(t, tx.Commit(r.ctx))
		} else {
			require.NoError(t, tx.Rollback(r.ctx))
		}
		var cleared bool
		require.NoError(t, conn.QueryRow(r.ctx, `SELECT nullif(current_setting('kaname.leased_delivery_generation',true),'') IS NULL`).Scan(&cleared))
		require.True(t, cleared)
		_, err = conn.Exec(r.ctx, legacyDeliveryAuditClaim, 1, []string{})
		requireAccessDefinitionSQLState(t, err, "55000")
	}

	_, err = r.admin.Exec(r.ctx, `REVOKE UPDATE ON kaname.audit_outbox FROM `+pgx.Identifier{r.role}.Sanitize())
	require.NoError(t, err)
	tx, err := conn.Begin(r.ctx)
	require.NoError(t, err)
	defer attestationLocksetRollback(tx)
	markDeliveryFenceGeneration(t, r.ctx, tx)
	_, err = tx.Exec(r.ctx, legacyDeliveryAuditClaim, 1, []string{})
	requireAccessDefinitionSQLState(t, err, "42501")
	require.NoError(t, tx.Rollback(r.ctx))
}
