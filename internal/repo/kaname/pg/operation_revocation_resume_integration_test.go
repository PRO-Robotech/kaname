// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/operations"
	sessionrev "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/session_revocations"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/moduleroster"
	"github.com/PRO-Robotech/kaname/internal/testsupport/momentclock"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestOperationRevocationResumeAfterCutoff(t *testing.T) {
	base, owner, runtime := secretSweepDatabase(t)
	ctx, stop := context.WithTimeout(base, 90*time.Second)
	defer stop()
	_, err := owner.Exec(ctx, "GRANT EXECUTE ON FUNCTION kaname.operation_revocation_intent_v1(text,bytea,jsonb) TO "+pgx.Identifier{runtime.Config().ConnConfig.User}.Sanitize())
	require.NoError(t, err)
	observer := openSecretSweepReplica(t, runtime.Config())
	roster := moduleroster.Roster(t)
	reader := operationRecoveryRepo(t, observer).WithRevocationAuthority(roster, moduleroster.Domain())
	modes := []string{"resume", "changed-roster", "changed-trust", "corrupt-jti", "missing-proof", "absent-expiry", "expired", "later-lawful-command", "busy-jti", "other-subject", "deferred-refusal"}
	users := lmPeople(t, owner, "rev07", len(modes))
	for i, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			user, jti := string(users[i]), fmt.Sprintf("rev-stage-%d", i)
			cutoff := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
			expires := cutoff.Add(time.Hour)
			if mode == "expired" {
				expires = time.Now().UTC().Add(1800 * time.Millisecond).Truncate(time.Microsecond)
			}
			req := &iamv1.RevokeRequest{UserId: user, TokenJti: jti, Reason: "stage-one", RevokeAllUserTokens: true, TtlExpiresAt: timestamppb.New(expires)}
			gateway := (moduleroster.Form{SAN: "spiffe://" + moduleroster.DomainName + "/ns/kacho/sa/kacho-api-gateway", Verified: true}).Context(ctx)
			live, cancel := context.WithCancel(gateway)
			defer cancel()
			loss := &operationExecutionReplyLoss{ctx: ctx, reached: make(chan struct{}), release: make(chan struct{})}
			release := sync.OnceFunc(func() { close(loss.release) })
			defer release()
			var commits atomic.Int32
			var armed atomic.Pointer[operationExecutionReplyLoss]
			cfg := runtime.Config()
			cfg.ConnConfig.Tracer = secretSweepTraceFunc(func(_ context.Context, d pgx.TraceQueryStartData) {
				// 1 = admission. 2 = claim. 3 = cutoff rows, intent witness, audit.
				if strings.EqualFold(d.SQL, "commit") && commits.Add(1) == 3 {
					armed.Store(loss)
				}
			})
			dial := cfg.ConnConfig.DialFunc
			cfg.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
				c, err := dial(ctx, network, address)
				if err != nil {
					return nil, err
				}
				return operationExecutionFaultConn{Conn: c, next: &armed}, nil
			}
			api := openSecretSweepReplica(t, cfg)
			ops := operationRecoveryRepo(t, api).WithRevocationAuthority(roster, moduleroster.Domain())
			writer := pg.NewSessionRevocationsAdapter(api)
			h := sessionrev.NewHandler(sessionrev.NewRevokeUseCase(writer, ops, momentclock.At(cutoff)), writer)
			done := asyncOperationExecution(func() (*operationpb.Operation, error) { return h.Revoke(live, req) })
			select {
			case <-loss.reached:
			case out := <-done:
				t.Fatalf("did not reach cutoff COMMIT: %v", out.err)
			case <-ctx.Done():
				t.Fatal("no cutoff")
			}

			var id, token string
			var admitted time.Time
			require.Eventually(t, func() bool {
				return owner.QueryRow(ctx, `SELECT o.id,o.execution_token::text, (convert_from(p.intent,'UTF8')::jsonb->>'Revoked')::timestamptz
                  FROM ONLY kaname.operations o JOIN ONLY kaname_reconcile.operation_revocation p ON p.operation_id=o.id
                  JOIN ONLY kaname.user_token_revocations u ON u.user_id=o.resource_id
                  JOIN ONLY kaname.minted_token_revocations m ON m.subject=u.user_id
                  JOIN ONLY kaname.audit_outbox a ON a.event_payload->>'subject_id'=o.resource_id
                  WHERE o.resource_id=$1 AND o.execution_effect='cutoff' AND NOT o.done AND u.revoke_before=$2 AND m.revoke_before=$2
                    AND o.xmin=u.xmin AND u.xmin=m.xmin AND m.xmin=a.xmin AND a.event_type='iam.session.all_revoked'`, user, cutoff).Scan(&id, &token, &admitted) == nil
			}, 5*time.Second, 10*time.Millisecond)
			cancel()
			release()
			out := awaitOperationExecution(t, ctx, done)
			require.Error(t, out.err)
			require.Nil(t, out.value)
			api.Close()
			checkOperationRecovery(t, ctx, reader, pg.OperationRecoveryResult{})
			var gotBefore int
			require.NoError(t, owner.QueryRow(ctx, "SELECT count(*) FROM ONLY kaname.session_revocations WHERE token_jti=$1", jti).Scan(&gotBefore))
			require.Zero(t, gotBefore)
			actor := reader
			applied := false
			partialCode := codes.Unavailable
			audits := 1
			var busy pgx.Tx
			switch mode {
			case "other-subject":
				partialCode = codes.Internal
				_, err = owner.Exec(ctx, `INSERT INTO kaname.session_revocations
				    (token_jti,revoked_at,reason,user_id,ttl_expires_at)
				    VALUES ($1,clock_timestamp(),'other command',$2,$3)`, jti, string(users[0]), expires)
			case "deferred-refusal":
				partialCode = codes.Internal
				_, err = owner.Exec(ctx, `CREATE FUNCTION kaname.refuse_resumed_jti() RETURNS trigger
				    LANGUAGE plpgsql AS $body$ BEGIN
				        RAISE EXCEPTION 'deferred JTI fixture refusal' USING ERRCODE='23514';
				    END $body$;
				    CREATE CONSTRAINT TRIGGER refuse_resumed_jti AFTER INSERT ON kaname.session_revocations
				    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION kaname.refuse_resumed_jti()`)
				t.Cleanup(func() {
					_, cleanupErr := owner.Exec(ctx, `DROP TRIGGER refuse_resumed_jti ON kaname.session_revocations;
					    DROP FUNCTION kaname.refuse_resumed_jti()`)
					require.NoError(t, cleanupErr)
				})
			case "changed-roster":
				different, err := moduleidentity.Parse([]string{"other/kacho-api-gateway=edge"})
				require.NoError(t, err)
				actor = operationRecoveryRepo(t, observer).WithRevocationAuthority(different, moduleroster.Domain())
			case "changed-trust":
				actor = operationRecoveryRepo(t, observer).WithRevocationAuthority(roster, grpcsrv.NewTrustDomain("other.test"))
			case "corrupt-jti":
				_, err = owner.Exec(ctx, `UPDATE ONLY kaname_reconcile.operation_revocation SET intent=convert_to(replace(convert_from(intent,'UTF8'),$2,'other-identifier'),'UTF8') WHERE operation_id=$1`, id, jti)
			case "missing-proof":
				_, err = owner.Exec(ctx, "DELETE FROM ONLY kaname_reconcile.operation_revocation WHERE operation_id=$1", id)
			case "absent-expiry":
				_, err = owner.Exec(ctx, `WITH f AS (SELECT convert_to((convert_from(intent,'UTF8')::jsonb-'Expires')::text,'UTF8') AS v FROM ONLY kaname_reconcile.operation_revocation WHERE operation_id=$1)
                        UPDATE ONLY kaname_reconcile.operation_revocation SET intent=f.v,digest=sha256(f.v) FROM f WHERE operation_id=$1`, id)
			case "expired":
				require.Eventually(t, func() bool {
					var expired bool
					return owner.QueryRow(ctx, "SELECT clock_timestamp()>$1", expires).Scan(&expired) == nil && expired
				}, 4*time.Second, 20*time.Millisecond)
			case "later-lawful-command", "busy-jti":
				// A new authorization for the same JTI has its own receipt.
				later := pg.NewSessionRevocationsAdapter(runtime)
				subsequent := sessionrev.NewHandler(sessionrev.NewRevokeUseCase(later, operationRecoveryRepo(t, runtime).WithRevocationAuthority(roster, moduleroster.Domain()), momentclock.At(cutoff.Add(time.Second))), later)
				again, err := subsequent.Revoke(gateway, &iamv1.RevokeRequest{UserId: user, TokenJti: jti, Reason: "second-command", RevokeAllUserTokens: true, TtlExpiresAt: timestamppb.New(expires.Add(time.Hour))})
				require.NoError(t, err)
				require.NotEqual(t, id, again.Id)
				audits++
				applied = true
				if mode == "busy-jti" {
					busy, err = owner.Begin(ctx)
					require.NoError(t, err)
					defer func() { _ = busy.Rollback(ctx) }()
					_, err = busy.Exec(ctx, "SELECT * FROM kaname.session_revocations WHERE token_jti=$1 FOR UPDATE", jti)
					require.NoError(t, err)
				}
			default:
				applied = true
			}
			require.NoError(t, err)

			expire := func() {
				tag, err := owner.Exec(ctx, `UPDATE ONLY kaname.operations SET execution_started_at=clock_timestamp()-interval '31 seconds',execution_due_at=clock_timestamp()-interval '1 second' WHERE id=$1 AND NOT done AND execution_effect='cutoff'`, id)
				require.NoError(t, err)
				require.EqualValues(t, 1, tag.RowsAffected())
			}
			expire()
			if busy != nil {
				checkOperationRecovery(t, ctx, actor, pg.OperationRecoveryResult{Outcome: pg.OperationRecoveryDeferred})
				require.NoError(t, busy.Rollback(ctx))
				require.False(t, readOperationExecution(t, ctx, owner, id).done)
				expire()
			}
			want := pg.OperationRecoveryPartial
			if applied {
				want = pg.OperationRecoveryApplied
			}
			checkOperationRecovery(t, ctx, actor, pg.OperationRecoveryResult{Outcome: want})
			op, err := reader.Get(ctx, id)
			require.NoError(t, err)
			require.True(t, op.Done)
			state := readOperationExecution(t, ctx, observer, id)
			if applied {
				require.NotEqual(t, token, *state.token)
				require.Nil(t, op.Error)
				m, err := operations.MetadataFor[*iamv1.RevokeMetadata](op)
				require.NoError(t, err)
				require.EqualValues(t, 2, m.RevokedCount)
				require.Equal(t, user, m.UserId)
				var reply iamv1.SessionRevocation
				require.NoError(t, op.Response.UnmarshalTo(&reply))
				require.Equal(t, user, reply.UserId)
				require.Equal(t, jti, reply.TokenJti)

				var saved, deadline time.Time
				var reason string
				require.NoError(t, owner.QueryRow(ctx, `SELECT revoked_at,ttl_expires_at,reason FROM ONLY kaname.session_revocations WHERE token_jti=$1 AND user_id=$2`, jti, user).Scan(&saved, &deadline, &reason))
				require.True(t, reply.RevokedAt.AsTime().Equal(saved.Truncate(time.Second)))
				require.True(t, reply.TtlExpiresAt.AsTime().Equal(deadline.Truncate(time.Second)))
				require.Equal(t, reply.Reason, reason)
				if audits == 1 {
					require.WithinDuration(t, admitted, saved, time.Microsecond)
					require.True(t, expires.Equal(deadline))
					require.Equal(t, req.Reason, reason)
				} else {
					require.True(t, expires.Add(time.Hour).Equal(deadline))
					require.Equal(t, "second-command", reason)
				}
			} else {
				require.Nil(t, op.Response)
				require.Equal(t, int32(partialCode), op.Error.GetCode())
				require.NotContains(t, op.Error.GetMessage(), "fixture")
				require.NotContains(t, op.Error.GetMessage(), jti)
				require.Equal(t, "cutoff", *state.effect)
				if mode == "other-subject" {
					var preserved bool
					require.NoError(t, owner.QueryRow(ctx, `SELECT user_id=$2 AND reason='other command'
						FROM ONLY kaname.session_revocations WHERE token_jti=$1`, jti, string(users[0])).Scan(&preserved))
					require.True(t, preserved)
				}
			}
			checkOperationRecovery(t, ctx, reader, pg.OperationRecoveryResult{})
			var a, j, n int
			require.NoError(t, owner.QueryRow(ctx, `SELECT
                count(*) FILTER(WHERE event_type='iam.session.all_revoked'),
                count(*) FILTER(WHERE event_type='iam.session.revoked'),
                (SELECT count(*) FROM ONLY kaname.session_revocations WHERE user_id=$1)
                FROM ONLY kaname.audit_outbox WHERE event_payload->>'subject_id'=$1`, user).Scan(&a, &j, &n))
			require.Equal(t, audits, a)
			if applied {
				require.Equal(t, audits, j)
				require.Equal(t, 1, n)
			} else {
				require.Zero(t, j)
				require.Zero(t, n)
			}
			require.Zero(t, observer.Stat().AcquiredConns())
		})
	}
}
