// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/audit"
	"github.com/PRO-Robotech/kaname/internal/auditdelivery"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

type auditAckTraceKey struct{}

type auditAckTrace struct {
	sourceLocks, sourceConflicts int
	afterFirstConflict           func(context.Context, *pgx.Conn)
	afterFirstRollback           func()
}

func (tr *auditAckTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	switch {
	case strings.Contains(q.SQL, "SELECT 1 FROM kaname.audit_outbox a") && strings.Contains(q.SQL, "FOR UPDATE NOWAIT"):
		return context.WithValue(ctx, auditAckTraceKey{}, "source")
	case q.SQL == "rollback":
		return context.WithValue(ctx, auditAckTraceKey{}, "rollback")
	default:
		return ctx
	}
}

func (tr *auditAckTrace) TraceQueryEnd(ctx context.Context, conn *pgx.Conn, q pgx.TraceQueryEndData) {
	switch ctx.Value(auditAckTraceKey{}) {
	case "source":
		tr.sourceLocks++
		var pgErr *pgconn.PgError
		if errors.As(q.Err, &pgErr) && pgErr.Code == "55P03" {
			tr.sourceConflicts++
			if tr.sourceConflicts == 1 && tr.afterFirstConflict != nil {
				tr.afterFirstConflict(ctx, conn)
			}
		}
	case "rollback":
		if tr.sourceConflicts == 1 && q.Err == nil && tr.afterFirstRollback != nil {
			release := tr.afterFirstRollback
			tr.afterFirstRollback = nil
			release()
		}
	}
}

type auditAckLease struct {
	generation, token string
	until             time.Time
}

func readAuditAckLease(t *testing.T, r protocolRig, id string) auditAckLease {
	t.Helper()
	var l auditAckLease
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT generation::text,lease_token::text,lease_until
		FROM kaname.audit_delivery WHERE event_id=$1`, id).Scan(&l.generation, &l.token, &l.until))
	return l
}

func TestLeasedAuditAckSourceContention(t *testing.T) {
	for _, scenario := range []struct {
		name                   string
		sourceLocks, conflicts int
	}{
		{"accepted", 2, 1},
		{"refused", 2, 1},
		{"lease-expired", 2, 1},
		{"generation-changed", 1, 1},
		{"held-source", 4, 4},
		{"held-lease", 1, 0},
		{"rollback-failed", 1, 1},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			r := auditFixture(t)
			id := auditEvent(t, r, 401)
			var blocker pgx.Tx
			defer func() {
				if blocker != nil {
					attestationLocksetRollback(blocker)
				}
			}()
			var lease auditAckLease
			var before string
			var due time.Time
			trace := &auditAckTrace{}
			switch scenario.name {
			case "rollback-failed":
				trace.afterFirstConflict = func(ctx context.Context, conn *pgx.Conn) {
					require.NoError(t, conn.PgConn().Close(ctx))
				}
			case "held-source", "held-lease":
				// Keep the row locked until DeliverOne has returned.
			default:
				// PostgreSQL has returned 55P03 and completed ROLLBACK before
				// this barrier lets go of the source or changes ownership.
				trace.afterFirstRollback = func() {
					require.Equal(t, lease, readAuditAckLease(t, r, id))
					require.NoError(t, blocker.Rollback(r.ctx))
					blocker = nil
					switch scenario.name {
					case "lease-expired":
						require.NoError(t, r.admin.QueryRow(r.ctx, `UPDATE kaname.audit_delivery
							SET lease_until=clock_timestamp()-interval '1 second' WHERE event_id=$1
							RETURNING lease_until`, id).Scan(&lease.until))
					case "generation-changed":
						tag, err := r.admin.Exec(r.ctx, `UPDATE kaname.delivery_protocol SET generation=gen_random_uuid() WHERE singleton`)
						require.NoError(t, err)
						require.EqualValues(t, 1, tag.RowsAffected())
					}
				}
			}
			cfg := r.runtime.Config()
			cfg.MaxConns = 1
			cfg.ConnConfig.Tracer = trace
			pool, err := pgxpool.NewWithConfig(r.ctx, cfg)
			require.NoError(t, err)
			defer pool.Close()
			r.runtime = pool
			calls := 0
			w := auditWorker(t, r, func(_ context.Context, record audit.Record) error {
				calls++
				require.Equal(t, id, record.ID)
				verifyAuditRecord(t, r, record)
				require.Zero(t, pool.Stat().AcquiredConns())
				lease = readAuditAckLease(t, r, id)
				blocker, err = r.admin.Begin(r.ctx)
				require.NoError(t, err)
				require.NoError(t, blocker.QueryRow(r.ctx, `SELECT to_jsonb(a)::text,next_attempt_at
					FROM kaname.audit_outbox a WHERE id=$1`, id).Scan(&before, &due))
				lockSQL := `SELECT 1 FROM kaname.audit_outbox WHERE id=$1 FOR UPDATE`
				if scenario.name == "held-lease" {
					lockSQL = `SELECT 1 FROM kaname.audit_delivery WHERE event_id=$1 FOR UPDATE`
				}
				tag, err := blocker.Exec(r.ctx, lockSQL, id)
				require.NoError(t, err)
				require.EqualValues(t, 1, tag.RowsAffected())
				if scenario.name == "refused" {
					return errors.New("receiver refused the audit record")
				}
				return nil
			})

			moved, err := w.DeliverOne(r.ctx)
			require.Equal(t, 1, calls)
			require.Equal(t, scenario.sourceLocks, trace.sourceLocks)
			require.Equal(t, scenario.conflicts, trace.sourceConflicts)
			switch scenario.name {
			case "accepted":
				require.NoError(t, err)
				require.True(t, moved)
				auditSentCounts(t, r, []string{id}, 1)
				return
			case "refused":
				require.NoError(t, err)
				require.True(t, moved)
				var scheduled bool
				require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT a.status='pending' AND a.attempts=1
					AND a.sent_at IS NULL AND a.last_error='audit delivery not confirmed' AND a.next_attempt_at>$2
					AND NOT EXISTS (SELECT FROM kaname.audit_delivery d WHERE d.event_id=a.id)
					FROM kaname.audit_outbox a WHERE a.id=$1`, id, due).Scan(&scheduled))
				require.True(t, scheduled)
				return
			case "lease-expired", "generation-changed":
				require.ErrorIs(t, err, auditdelivery.ErrClaimLost)
			case "rollback-failed":
				require.ErrorContains(t, err, "roll back contended audit acknowledgement")
				// pgxpool destroys a closed connection asynchronously. A new
				// checkout on this one-slot pool must still make progress.
				ctx, cancel := context.WithTimeout(r.ctx, 2*time.Second)
				defer cancel()
				require.NoError(t, pool.Ping(ctx))
			default:
				var pgErr *pgconn.PgError
				require.ErrorAs(t, err, &pgErr)
				require.Equal(t, "55P03", pgErr.Code)
			}
			require.False(t, moved)
			var after string
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT to_jsonb(a)::text FROM kaname.audit_outbox a WHERE id=$1`, id).Scan(&after))
			require.Equal(t, before, after)
			require.Equal(t, lease, readAuditAckLease(t, r, id))
		})
	}
}
