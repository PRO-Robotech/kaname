// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func providerRefIssueFixture(actorID string, svaID domain.ServiceAccountID, name string, provider workloadfed.ExternalIssuer,
	policy workloadfed.IssuerPolicy) (domain.ServiceAccountOAuthClient, workloadfed.ProviderRefBindingSpec) {
	return domain.ServiceAccountOAuthClient{
			ID: domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient)), SvaID: svaID,
			CreatedByUserID: domain.UserID(actorID), Name: domain.OAuthClientName(name),
			CredentialKind: domain.CredentialKindFederated, DeclaredAudiences: []string{"https://api.example.test"},
		}, workloadfed.ProviderRefBindingSpec{
			ProviderID: provider.ID, PolicyVersion: policy.Version, PolicyDigest: policy.Digest,
			Subject: "system:serviceaccount:testing:" + name,
		}
}

func testProtectedProviderRefReplacementOrder(
	t *testing.T, parent context.Context, r protocolRig, seat *pgxpool.Pool,
	newWriter func(*testing.T, *pgxpool.Pool) *kanamepg.SAKeyIssueWriter, actorID string, svaID domain.ServiceAccountID,
	provider workloadfed.ExternalIssuer, policy workloadfed.IssuerPolicy,
) {
	t.Helper()
	actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(actorID)}
	writer := newWriter(t, seat)
	for _, tc := range []struct {
		name           string
		legacyExchange bool
		legacyRollback bool
		expireOnWait   bool
		loseReply      bool
	}{
		{name: "legacy-delete"},
		{name: "legacy-rollback", legacyRollback: true},
		{name: "expiry-after-legacy-rollback", legacyRollback: true, expireOnWait: true},
		{name: "legacy-exchange", legacyExchange: true},
		{name: "lost-rollback-reply", loseReply: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(declarerCtx(parent, actorID), 10*time.Second)
			defer cancel()
			old, spec := providerRefIssueFixture(actorID, svaID, "pref-"+tc.name, provider, policy)
			_, err := writer.IssueProviderRefSAKey(ctx, actor, old, spec)
			require.NoError(t, err)
			replacement, _ := providerRefIssueFixture(actorID, svaID, "pref-replacement-"+tc.name, provider, policy)
			spec.ReplacesKeyID = old.ID

			trace := &providerReplacementTrace{}
			cfg := seat.Config()
			cfg.ConnConfig.Tracer = trace
			if tc.loseReply {
				loss := &operationExecutionReplyLoss{reached: make(chan struct{}), release: make(chan struct{}), ctx: ctx}
				close(loss.release)
				trace.loss = loss
				dial := cfg.ConnConfig.DialFunc
				cfg.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
					conn, err := dial(ctx, network, address)
					if err != nil {
						return nil, err
					}
					return operationExecutionFaultConn{Conn: conn, next: &trace.next}, nil
				}
			}
			replacingPool := openSecretSweepReplica(t, cfg)
			replacing := newWriter(t, replacingPool)

			legacy, err := r.runtime.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
			require.NoError(t, err)
			lifecycleRollback(t, legacy)
			legacyPID := int32(legacy.Conn().PgConn().PID())
			// Use the old exchange or revoker lock order under the runtime LOGIN.
			waitRelation, busy := "federated_subject_bindings", "sa_key_provider_ref_replacement_busy"
			var held string
			if tc.legacyExchange {
				waitRelation, busy = "service_account_oauth_clients", "sa_key_provider_ref_replacement_credential_busy"
				require.NoError(t, legacy.QueryRow(ctx, `
SELECT id FROM kaname.service_account_oauth_clients WHERE id=$1 AND sva_id=$2 FOR KEY SHARE
`, old.ID, svaID).Scan(&held))
			} else {
				require.NoError(t, legacy.QueryRow(ctx, `
SELECT credential_id FROM kaname.federated_subject_bindings
 WHERE credential_id=$1 AND sva_id=$2 FOR UPDATE
`, old.ID, svaID).Scan(&held))
			}
			require.Equal(t, string(old.ID), held)
			if tc.expireOnWait {
				var deadline time.Time
				require.NoError(t, r.admin.QueryRow(ctx, `SELECT clock_timestamp() + interval '2 seconds'`).Scan(&deadline))
				// The public issue path uses the same deadline for both records.
				replacement.ExpiresAt, spec.NotAfter = &deadline, &deadline
			}

			done := lifecycleAsync(t, ctx, func(attempt context.Context) error {
				_, err := replacing.IssueProviderRefSAKey(attempt, actor, replacement, spec)
				return err
			})

			var want [6]int
			if tc.loseReply {
				err := lifecycleResult(t, ctx, done)
				require.NoError(t, ctx.Err(), "uncertain cleanup must return while the conflicting row is held")
				require.ErrorIs(t, err, iamerr.ErrUnavailable)
				require.NotErrorIs(t, err, iamerr.ErrAborted)
				require.True(t, shared.OperationCleanupFailed(err))
				require.Len(t, trace.prewait, 1)
				require.Equal(t, 1, trace.snapshots)
				require.Len(t, trace.rollbacks, 1)
				require.Error(t, trace.rollbacks[0].Err)
				select {
				case <-trace.loss.reached:
				default:
					t.Fatal("the rollback reply was not interrupted")
				}
				require.NoError(t, legacy.Rollback(ctx))
				want = [6]int{1, 1, 0, 0, 0, 0}
			} else {
				var waiterPID int32
				require.EventuallyWithT(t, func(c *assert.CollectT) {
					require.NoError(c, r.admin.QueryRow(ctx, `
SELECT COALESCE((SELECT pid FROM pg_catalog.pg_stat_activity
 WHERE usename=$1 AND $2 = ANY(pg_catalog.pg_blocking_pids(pid))
   AND position('FROM ONLY kaname.' || $3 IN query)>0 AND position('FOR UPDATE' IN query)>0
 LIMIT 1),0)`, r.role, legacyPID, waitRelation).Scan(&waiterPID))
					require.NotZero(c, waiterPID, "the runtime wait reaches the conflicting row in PostgreSQL")
				}, 5*time.Second, 10*time.Millisecond)
				require.Zero(t, replacingPool.Stat().AcquiredConns(), "the failed protected attempt returned its connection")
				var waitHasWriteLocks bool
				require.NoError(t, r.admin.QueryRow(ctx, `
SELECT EXISTS (SELECT FROM pg_catalog.pg_locks WHERE pid=$1
 AND (locktype='advisory' OR (locktype='relation' AND mode IN ('RowExclusiveLock','ShareRowExclusiveLock'))))
`, waiterPID).Scan(&waitHasWriteLocks))
				require.False(t, waitHasWriteLocks, "the runtime wait holds no authority or write-table lock")
				if tc.expireOnWait {
					var live bool
					require.NoError(t, r.admin.QueryRow(ctx, `SELECT clock_timestamp() < $1`, spec.NotAfter).Scan(&live))
					require.True(t, live, "the deadline is live when the standalone wait begins")
					_, err = r.admin.Exec(ctx, `SELECT pg_sleep_until($1)`, spec.NotAfter)
					require.NoError(t, err)
					require.NoError(t, r.admin.QueryRow(ctx, `SELECT clock_timestamp() < $1`, spec.NotAfter).Scan(&live))
					require.False(t, live, "expiry precedes the legacy rollback")
				}

				other, otherSpec := providerRefIssueFixture(actorID, svaID, "pref-independent-"+tc.name, provider, policy)
				saved, err := writer.IssueProviderRefSAKey(ctx, actor, other, otherSpec)
				require.NoError(t, err, "the independent binding can be issued while the legacy writer holds the target")
				require.Equal(t, other.ID, saved.ID)

				if tc.legacyExchange {
					require.NoError(t, legacy.QueryRow(ctx, `
SELECT credential_id FROM kaname.federated_subject_bindings
 WHERE credential_id=$1 AND sva_id=$2 FOR KEY SHARE NOWAIT
`, old.ID, svaID).Scan(&held), "the legacy exchange can still lock the binding")
					tag, err := legacy.Exec(ctx, `
UPDATE kaname.service_account_oauth_clients SET last_used_at=clock_timestamp() WHERE id=$1
`, old.ID)
					require.NoError(t, err, "the legacy exchange can still write last_used_at")
					require.EqualValues(t, 1, tag.RowsAffected())
				} else {
					require.NoError(t, r.runtime.QueryRow(ctx, `
SELECT id FROM kaname.service_account_oauth_clients WHERE id=$1 AND sva_id=$2 FOR UPDATE NOWAIT
`, old.ID, svaID).Scan(&held), "waiting on the binding released the credential row")
					tag, err := legacy.Exec(ctx, `
DELETE FROM kaname.service_account_oauth_clients WHERE id=$1 AND sva_id=$2
`, old.ID, svaID)
					require.NoError(t, err, "legacy DELETE can acquire both the credential table and row locks")
					require.EqualValues(t, 1, tag.RowsAffected())
				}
				if tc.legacyRollback {
					require.NoError(t, legacy.Rollback(ctx))
				} else {
					require.NoError(t, legacy.Commit(ctx))
				}

				err = lifecycleResult(t, ctx, done)
				if tc.expireOnWait {
					require.ErrorIs(t, err, workloadfed.ErrChainInactive)
					require.NotErrorIs(t, err, iamerr.ErrInvalidArg)
					want = [6]int{1, 1, 0, 0, 0, 0}
					require.Len(t, trace.rollbacks, 2)
					require.Empty(t, trace.execute)
				} else if tc.legacyExchange || tc.legacyRollback {
					require.NoError(t, err)
					want = [6]int{0, 0, 1, 1, 1, 1}
					require.Len(t, trace.rollbacks, 1)
				} else {
					require.ErrorIs(t, err, workloadfed.ErrReplacementMismatch)
					require.Len(t, trace.rollbacks, 2)
				}
				require.Equal(t, 2, trace.snapshots)
				if tc.expireOnWait {
					require.Len(t, trace.prewait, 1, "the new deadline check precedes the SQL input check")
					require.NoError(t, trace.rollbacks[1].Err)
					require.Equal(t, "ROLLBACK", trace.rollbacks[1].CommandTag.String())
				} else {
					require.Len(t, trace.prewait, 2)
				}
				require.NoError(t, trace.rollbacks[0].Err)
				require.Equal(t, "ROLLBACK", trace.rollbacks[0].CommandTag.String())
			}

			var lockErr *pgconn.PgError
			require.ErrorAs(t, trace.prewait[0], &lockErr)
			require.Equal(t, "40001", lockErr.Code)
			require.Equal(t, busy, lockErr.ConstraintName)
			requireProviderRefReplacementEffects(t, ctx, r.admin, old.ID, replacement.ID, want)
		})
	}
}

func requireProviderRefReplacementEffects(t *testing.T, ctx context.Context, pool *pgxpool.Pool, old, replacement domain.SAOAuthClientID, want [6]int) {
	t.Helper()
	var effects [6]int
	require.NoError(t, pool.QueryRow(ctx, `
SELECT (SELECT count(*) FROM kaname.service_account_oauth_clients WHERE id=$1),
       (SELECT count(*) FROM kaname.federated_subject_bindings WHERE credential_id=$1),
       (SELECT count(*) FROM kaname.service_account_oauth_clients WHERE id=$2),
       (SELECT count(*) FROM kaname.federated_subject_bindings WHERE credential_id=$2),
       (SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.sa_key.issued' AND event_payload->>'key_id'=$2),
       (SELECT count(*) FROM kaname.federation_invalidation_events WHERE kind='FEDERATION_BINDING_REVOKED' AND object_id=$1)
`, old, replacement).Scan(&effects[0], &effects[1], &effects[2], &effects[3], &effects[4], &effects[5]))
	require.Equal(t, want, effects, "old credential and binding, replacement credential, binding and audit, old invalidation")
}

type providerReplacementTraceStep struct{}

type providerReplacementTrace struct {
	snapshots     int
	needsRollback bool
	prewait       []error
	execute       []error
	rollbacks     []pgx.TraceQueryEndData
	loss          *operationExecutionReplyLoss
	next          atomic.Pointer[operationExecutionReplyLoss]
}

func (f *providerReplacementTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	switch {
	case strings.HasPrefix(data.SQL, "begin isolation level repeatable read"):
		f.snapshots++
	case data.SQL == "SELECT transaction_timestamp() >= $1::timestamptz":
		f.needsRollback = true
	case strings.HasPrefix(data.SQL, "SELECT kaname.authority_sa_key_issue_prewait_v1("):
		return context.WithValue(ctx, providerReplacementTraceStep{}, "prewait")
	case strings.Contains(data.SQL, "FROM kaname.authority_sa_key_issue_execute_v1("):
		return context.WithValue(ctx, providerReplacementTraceStep{}, "execute")
	case data.SQL == "rollback" && f.needsRollback:
		if f.loss != nil && len(f.rollbacks) == 0 {
			f.next.Store(f.loss)
		}
		return context.WithValue(ctx, providerReplacementTraceStep{}, "rollback")
	}
	return ctx
}

func (f *providerReplacementTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	switch ctx.Value(providerReplacementTraceStep{}) {
	case "prewait":
		f.prewait = append(f.prewait, data.Err)
		f.needsRollback = data.Err != nil
	case "execute":
		f.execute = append(f.execute, data.Err)
	case "rollback":
		f.rollbacks = append(f.rollbacks, data)
		f.needsRollback = false
	}
}
