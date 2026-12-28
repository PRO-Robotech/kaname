// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	userapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/fga_outbox"
	"github.com/PRO-Robotech/kaname/internal/tokenrevocation"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"
)

const userUnblockBusyConstraint = "kaname_user_unblock_effect_busy_v1"

type userUnblockRetryTraceKey struct{}
type userUnblockRetryQueryKey struct{}

type userUnblockRetryQuery struct {
	step, audit, nonce, txid string
	requestMatches           bool
}

type userUnblockRetryEvent struct {
	userUnblockRetryQuery
	pid                              uint32
	txStatus                         byte
	commandTag, sqlstate, constraint string
	failed                           bool
}

type userUnblockRetryTrace struct {
	portPrefix, request   string
	events                []userUnblockRetryEvent
	signedAttempt         bool
	paused                bool
	firstRollback, resume chan struct{}
	afterReserve          func(context.Context)
}

type userUnblockRetryTracer struct{}

func (userUnblockRetryTracer) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	trace, _ := ctx.Value(userUnblockRetryTraceKey{}).(*userUnblockRetryTrace)
	if trace == nil {
		return ctx
	}
	query := strings.ToLower(strings.TrimSpace(data.SQL))
	var observed userUnblockRetryQuery
	switch {
	case strings.HasPrefix(query, "begin isolation level repeatable read"):
		observed.step = "snapshot"
	case strings.HasPrefix(query, trace.portPrefix+"prepare_v1("):
		observed.step = "prepare"
		request, _ := data.Args[0].(string)
		observed.requestMatches = request == trace.request
	case strings.HasPrefix(query, trace.portPrefix+"hold_v1("):
		observed.step = "hold"
	case strings.HasPrefix(query, trace.portPrefix+"reserve_v1("):
		observed.step = "reserve"
		observed.audit, _ = data.Args[0].(string)
		// Read the active frame on the same finite LOGIN before Reserve can
		// abort the transaction. Only compare its nonce and transaction ID.
		probe := context.WithValue(ctx, userUnblockRetryTraceKey{}, nil)
		if err := conn.QueryRow(probe, `SELECT proof->>'nonce', proof->>'transaction_id'
		  FROM (SELECT kaname.authority_protocol_attestation() AS proof) f`).Scan(&observed.nonce, &observed.txid); err != nil {
			observed.nonce, observed.txid = "", ""
		}
	case strings.HasPrefix(query, "select decision_at, population_rows from kaname.authority_policy_epoch_lock_full_v2("):
		observed.step = "finalize"
	case strings.HasPrefix(query, trace.portPrefix+"execute_v1("):
		observed.step = "execute"
	case query == "rollback" && trace.signedAttempt:
		observed.step = "rollback"
	case query == "commit":
		observed.step = "commit"
	default:
		return ctx
	}
	return context.WithValue(ctx, userUnblockRetryQueryKey{}, observed)
}

func (userUnblockRetryTracer) TraceQueryEnd(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryEndData) {
	query, ok := ctx.Value(userUnblockRetryQueryKey{}).(userUnblockRetryQuery)
	if !ok {
		return
	}
	trace := ctx.Value(userUnblockRetryTraceKey{}).(*userUnblockRetryTrace)
	event := userUnblockRetryEvent{
		userUnblockRetryQuery: query,
		pid:                   conn.PgConn().PID(), txStatus: conn.PgConn().TxStatus(),
		commandTag: data.CommandTag.String(), failed: data.Err != nil,
	}
	var pgErr *pgconn.PgError
	if errors.As(data.Err, &pgErr) {
		event.sqlstate, event.constraint = pgErr.Code, pgErr.ConstraintName
	}
	trace.events = append(trace.events, event)
	if query.step == "reserve" && !event.failed && trace.afterReserve != nil {
		trace.afterReserve(ctx)
	}
	if query.step == "prepare" {
		trace.signedAttempt = true
	}
	if query.step == "rollback" || query.step == "commit" {
		trace.signedAttempt = false
	}
	if query.step == "rollback" && !event.failed && event.txStatus == 'I' && event.commandTag == "ROLLBACK" {
		if trace.firstRollback != nil && !trace.paused {
			// Pause after PostgreSQL has rolled back the transaction. The
			// controller can now release the competitor or cancel the request.
			trace.paused = true
			close(trace.firstRollback)
			<-trace.resume
		}
	}
}

func (trace *userUnblockRetryTrace) requireAttempts(t *testing.T, busy int, committed bool) (audit string, pid uint32) {
	t.Helper()
	var expected []string
	for range busy {
		expected = append(expected, "snapshot", "prepare", "hold", "reserve", "rollback")
	}
	if committed {
		expected = append(expected, "snapshot", "prepare", "hold", "reserve", "finalize", "execute", "commit")
	}
	return trace.requireSequence(t, expected, busy, "55P03", userUnblockBusyConstraint)
}

func (trace *userUnblockRetryTrace) requireSequence(t *testing.T, expected []string, failures int, sqlstate, constraint string) (audit string, pid uint32) {
	t.Helper()
	actual := make([]string, 0, len(trace.events))
	for _, event := range trace.events {
		actual = append(actual, event.step)
	}
	require.Equal(t, expected, actual)
	pid = trace.events[0].pid
	failedReservations := 0
	nonces, transactions := map[string]bool{}, map[string]bool{}
	for _, event := range trace.events {
		require.Equal(t, pid, event.pid, "one invocation holds one executor connection")
		switch event.step {
		case "prepare":
			require.True(t, event.requestMatches, "Prepare must use the original operation")
			require.False(t, event.failed, event.step)
			require.Equal(t, byte('T'), event.txStatus, event.step)
		case "reserve":
			require.True(t, event.nonce != "" && !nonces[event.nonce], "every Reserve must use a fresh signed frame")
			require.True(t, event.txid != "" && !transactions[event.txid], "every Reserve must use a new transaction")
			nonces[event.nonce], transactions[event.txid] = true, true
			require.NotEmpty(t, event.audit)
			if audit == "" {
				audit = event.audit
			}
			require.True(t, audit == event.audit, "retries use the same command audit ID")
			if len(nonces) <= failures {
				failedReservations++
				require.True(t, event.failed)
				require.Equal(t, sqlstate, event.sqlstate)
				require.Equal(t, constraint, event.constraint)
				require.Equal(t, byte('E'), event.txStatus)
			} else {
				require.False(t, event.failed)
				require.Equal(t, byte('T'), event.txStatus)
			}
		case "rollback", "commit":
			require.False(t, event.failed)
			require.Equal(t, strings.ToUpper(event.step), event.commandTag)
			require.Equal(t, byte('I'), event.txStatus)
		default:
			require.False(t, event.failed, event.step)
			require.Equal(t, byte('T'), event.txStatus, event.step)
		}
	}
	require.Equal(t, failures, failedReservations)
	return audit, pid
}

type userUnblockRetryState struct {
	image, cutoffs     string
	status, membership string
	audits, journal    int
}

func userUnblockRetrySnapshot(t *testing.T, r protocolRig, target, operation string) userUnblockRetryState {
	t.Helper()
	var state userUnblockRetryState
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT encode(sha256(convert_to(jsonb_build_array(
	  to_jsonb(u),
	  (SELECT jsonb_agg(to_jsonb(m) ORDER BY m.id) FROM ONLY kaname.memberships m WHERE m.user_id=u.id),
	  (SELECT to_jsonb(o) FROM ONLY kaname.operations o WHERE o.id=$3))::text,'UTF8')),'hex'),
	  encode(sha256(convert_to(jsonb_build_array(
	    (SELECT jsonb_build_array(c.xmin::text,to_jsonb(c)) FROM ONLY kaname.user_token_revocations c WHERE c.user_id=u.id),
	    (SELECT jsonb_build_array(c.xmin::text,to_jsonb(c)) FROM ONLY kaname.minted_token_revocations c WHERE c.subject=u.id))::text,'UTF8')),'hex'),
	  u.invite_status,
	  (SELECT state FROM ONLY kaname.memberships WHERE user_id=u.id AND account_id=$2),
	  (SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_type='iam.user.unblocked' AND event_payload->>'resource_id'=u.id),
	  (SELECT count(*) FROM ONLY kaname.resource_journal WHERE resource_kind='iam_user' AND resource_id=u.id)
	  FROM ONLY kaname.users u WHERE u.id=$1`, target, r.a, operation).
		Scan(&state.image, &state.cutoffs, &state.status, &state.membership, &state.audits, &state.journal))
	return state
}

func userUnblockRetryTokenRevoked(t *testing.T, r protocolRig, target string, issued time.Time) bool {
	t.Helper()
	revoked, err := tokenrevocation.Revoked(r.ctx, kanamepg.NewMintedTokenRevocationRepo(r.runtime),
		jwt.MapClaims{"sub": target, "iat": float64(issued.Unix())})
	require.NoError(t, err)
	return revoked
}

type userUnblockRetryFixture struct {
	protocolRig
	seat    *pgxpool.Pool
	writer  *kanamepg.UserUnblockWriter
	actor   string
	targets []string
	issued  time.Time
	expires time.Time
}

const (
	unblockExpiresAfterReserve = "expiry-after-reserve"
	unblockNoWayIn             = "missing-password"
	unblockRecoveryWayIn       = "recovery-marker-without-password"
)

func seedUserUnblockWayInTwin(t *testing.T, r protocolRig, tx pgx.Tx, target string, recovery bool) {
	t.Helper()
	tag, err := tx.Exec(r.ctx, userUnblockPasswordDelete, target)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	_, err = tx.Exec(r.ctx, `INSERT INTO kaname.memberships(id,user_id,account_id,state) VALUES($1,$2,$3,'PENDING')`,
		ids.NewHyphenID("mbr"), target, r.b)
	require.NoError(t, err)
	if recovery {
		tag, err := tx.Exec(r.ctx, `UPDATE ONLY kaname.users SET recovery_path_opened_at=clock_timestamp() WHERE id=$1 AND invite_status='BLOCKED'`, target)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
	}
}

func userUnblockTwinState(t *testing.T, r protocolRig, target string, hasRecovery bool) (time.Time, string) {
	t.Helper()
	var marker time.Time
	var methods int
	var membership string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT coalesce(u.recovery_path_opened_at,'epoch'),
		(SELECT count(*) FROM ONLY kaname.user_login_methods l WHERE l.user_id=u.id),
		encode(sha256(record_send(m)),'hex')
		FROM ONLY kaname.users u JOIN ONLY kaname.memberships m ON m.user_id=u.id
		WHERE u.id=$1 AND m.account_id=$2 AND m.state='PENDING'`, target, r.b).Scan(&marker, &methods, &membership))
	require.Equal(t, hasRecovery, marker.After(time.Unix(0, 0)))
	require.Zero(t, methods)
	return marker, membership
}

func userUnblockPasswordRetryFixture(t *testing.T, full bool, cases []string) userUnblockRetryFixture {
	t.Helper()
	return userUnblockRetryFixtureWithIssuerLifetime(t, full, cases, false)
}

func userUnblockRetryFixtureWithIssuerLifetime(t *testing.T, full bool, cases []string, expiringIssuer bool, stages ...migrationStage) userUnblockRetryFixture {
	t.Helper()
	r, owner := writerProtocolRigBeforePreparation(t, stages...)
	holder := seedMemberUser(t, r.ctx, r.admin, r.a, "unblock-retry-owner")
	r.a = string(seedAccount(t, r.ctx, owner, "unblock-retry-home", domain.UserID(holder)).ID)
	actor := seedSAID(t, r.ctx, r.admin, r.a, "unblock-retry-actor")
	definition, err := owner.AddAccessLabelValues(r.ctx, kanamepg.AccessLabelDeclaration{
		Account: r.a, Module: "iam", Resource: "user", Key: "unblock-retry", Values: []string{"allowed"},
	})
	require.NoError(t, err)
	scope := domain.ScopeAnchor{Type: "account", ID: r.a}
	issuer := seedMetadataActualApplyForSubject(t, r, domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(actor)},
		scope, "unblock_retry_issuer", nil, definition.ID)

	targets := make([]string, 0, len(cases))
	issued := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	tuples := []clients.RelationTuple{
		{User: "service_account:" + actor, Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID},
		{User: "cluster:" + domain.ClusterSingletonID, Relation: "cluster", Object: "account:" + r.a},
	}
	for i, name := range cases {
		target := seedMemberUser(t, r.ctx, r.admin, r.a, "unblock-retry-"+name)
		_, err := r.admin.Exec(r.ctx, `UPDATE ONLY kaname.users SET email_verified_at=transaction_timestamp() WHERE id=$1`, target)
		require.NoError(t, err)
		require.False(t, userUnblockRetryTokenRevoked(t, r, target, issued))
		targets = append(targets, target)
		seedMetadataActualApplyForSubject(t, r, domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(target)},
			scope, domain.RoleName(fmt.Sprintf("unblock_retry_target_%d", i)), nil, definition.ID)
		tuples = append(tuples,
			clients.RelationTuple{User: "user:" + target, Relation: "subject", Object: "iam_user:" + target},
			clients.RelationTuple{User: "account:" + r.a, Relation: "account", Object: "iam_user:" + target})
	}
	seed := tokenStorageTx(t, r.ctx, r.admin)
	_, err = seed.Exec(r.ctx, `UPDATE kaname.users SET invite_status='BLOCKED' WHERE id=ANY($1::text[])`, targets)
	require.NoError(t, err)
	_, err = seed.Exec(r.ctx, `UPDATE kaname.memberships SET state='PENDING' WHERE user_id=ANY($1::text[]) AND account_id=$2`, targets, r.a)
	require.NoError(t, err)
	for i, name := range cases {
		if name == unblockNoWayIn || name == unblockRecoveryWayIn {
			seedUserUnblockWayInTwin(t, r, seed, targets[i], name == unblockRecoveryWayIn)
		}
	}
	_, granted, err := kanamepg.NewClusterAdminGrantWriter(r.admin).Grant(r.ctx, seed,
		domain.GrantSubjectTypeServiceAccount, domain.SubjectID(actor), holder)
	require.NoError(t, err)
	require.True(t, granted)
	require.NoError(t, fga_outbox.EmitWriteTx(r.ctx, seed, tuples))
	require.NoError(t, seed.Commit(r.ctx))

	cutoffs := kanamepg.NewUserTokenRevocationRepo(r.admin)
	for _, target := range targets {
		require.NoError(t, cutoffs.UpsertRevokeAll(r.ctx, domain.UserTokenRevocation{
			UserID: domain.UserID(target), RevokeBefore: issued.Add(time.Second), Reason: domain.RevokeReasonAdminForceLogout,
		}, domain.UserID(holder)))
		require.True(t, userUnblockRetryTokenRevoked(t, r, target, issued))
	}

	seat, seatName, _ := roleActorFiniteLogin(t, r)
	cfg := seat.Config()
	cfg.MaxConns = 1
	cfg.ConnConfig.Tracer = userUnblockRetryTracer{}
	observed, err := pgxpool.NewWithConfig(r.ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(observed.Close)
	executor := kanamepg.New(observed, nil)
	enrollment := kanamepg.WriterEnrollment{Bundle: r.bundle, RuntimeRole: r.role, ExecutorRole: seatName, Full: full}

	fixture := userUnblockRetryFixture{protocolRig: r, seat: observed, actor: actor, targets: targets, issued: issued}
	if expiringIssuer {
		require.NoError(t, r.admin.QueryRow(r.ctx, `UPDATE ONLY kaname.access_bindings
		  SET expires_at=clock_timestamp()+interval '20 seconds' WHERE id=$1 RETURNING expires_at`, issuer).Scan(&fixture.expires))
	}
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	if !full {
		require.NoError(t, owner.EnrollGen1UserUnblock(r.ctx, executor, enrollment))
		fixture.writer, err = kanamepg.NewStagedUserUnblockWriter(r.ctx, r.repo, executor, r.bundle)
		require.NoError(t, err)
		return fixture
	}

	require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
	require.NoError(t, owner.CloseAuthorityBundle(r.ctx))
	runtime, _ := fullContractActivate(t, r)
	require.NoError(t, owner.EnrollFullUserUnblock(r.ctx, executor, enrollment))
	contract, err := kanamepg.NewFullWriterContract(r.ctx, executor, r.bundle)
	require.NoError(t, err)
	executor, err = executor.WithFullWriterContract(contract)
	require.NoError(t, err)
	roles, err := kanamepg.NewRolePolicyWriters(r.ctx, runtime, executor, r.bundle)
	require.NoError(t, err)
	fixture.writer, err = kanamepg.NewEnrolledUserUnblockWriter(r.ctx, roles, 0, "")
	require.NoError(t, err)
	return fixture
}

func TestUserUnblockSignedGoExactPasswordContention(t *testing.T) {
	for _, generation := range []string{"Gen1", "FULL"} {
		t.Run(generation, func(t *testing.T) {
			full := generation == "FULL"
			cases := []string{"release-after-rollback", "three-attempts-exhausted", "cancel-after-rollback", unblockNoWayIn, unblockRecoveryWayIn}
			fixture := userUnblockPasswordRetryFixture(t, full, cases)
			prefix := "select kaname.authority_user_unblock_" + strings.ToLower(generation) + "_"
			for i, name := range cases {
				t.Run(name, func(t *testing.T) {
					testUserUnblockPasswordRetry(t, fixture, prefix, name, fixture.targets[i])
				})
			}
			t.Run(unblockExpiresAfterReserve, func(t *testing.T) {
				fixture := userUnblockRetryFixtureWithIssuerLifetime(t, full, []string{unblockExpiresAfterReserve}, true)
				testUserUnblockPasswordRetry(t, fixture, prefix, unblockExpiresAfterReserve, fixture.targets[0])
			})
		})
	}
}

func TestSignedUserUnblockOperationExecution(t *testing.T) {
	for _, generation := range []string{"Gen1", "FULL"} {
		t.Run(generation, func(t *testing.T) {
			f := userUnblockPasswordRetryFixture(t, generation == "FULL", []string{"fenced-worker"})
			r := f.protocolRig
			target := f.targets[0]
			caller := signedUserTestLogin(t, r, operations.Principal{Type: "service_account", ID: f.actor})
			ops, err := kanamepg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
			require.NoError(t, err)
			handler := userapp.NewHandler(nil, nil, nil, nil, nil, nil, nil).WithSignedUnblockWriter(r.repo, ops,
				func(context.Context) (userapp.SignedUserUnblockWriter, error) { return f.writer, nil })
			pending, err := handler.Unblock(caller, &iamv1.UnblockUserRequest{UserId: target})
			require.NoError(t, err)
			done := awaitOperation(t, r.ctx, ops, pending.GetId())
			require.Nil(t, done.Error)
			var response iamv1.User
			require.NoError(t, done.Response.UnmarshalTo(&response))
			require.Equal(t, target, response.GetId())
			require.Equal(t, iamv1.User_ACTIVE, response.GetInviteStatus())
			require.NotNil(t, readOperationExecution(t, r.ctx, r.admin, done.ID).token)
			state := userUnblockRetrySnapshot(t, r, target, done.ID)
			require.Equal(t, "ACTIVE", state.status)
			require.Equal(t, "ACTIVE", state.membership)
			require.Equal(t, 1, state.audits)
		})
	}
}

func testUserUnblockPasswordRetry(t *testing.T, f userUnblockRetryFixture, prefix, name, target string) {
	t.Helper()
	r := f.protocolRig
	actor := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(f.actor)}
	caller := callerorigin.With(operations.WithPrincipal(r.ctx,
		operations.Principal{Type: "service_account", ID: f.actor}), callerorigin.PresentedCredential)
	ops := operations.NewRepo(r.runtime, "kaname")
	claimer := ops.(interface {
		ClaimForExecution(context.Context, string) (bool, error)
	})
	op, err := operations.NewFromContext(caller, domain.PrefixOperationIAM, "Unblock user",
		&iamv1.UnblockUserMetadata{UserId: target, AccountId: r.a})
	require.NoError(t, err)
	require.NoError(t, ops.Create(caller, op))
	claimed, err := claimer.ClaimForExecution(caller, op.ID)
	require.NoError(t, err)
	require.True(t, claimed)

	before := userUnblockRetrySnapshot(t, r, target, op.ID)
	require.Equal(t, "BLOCKED", before.status)
	require.Equal(t, "PENDING", before.membership)
	require.Zero(t, before.audits)
	for _, readCutoff := range []func(context.Context, string) (time.Time, bool, error){
		kanamepg.NewUserTokenRevocationRepo(r.runtime).RevokedBefore,
		kanamepg.NewMintedTokenRevocationRepo(r.runtime).RevokedBefore,
	} {
		cutoff, found, err := readCutoff(r.ctx, target)
		require.NoError(t, err)
		require.True(t, found)
		require.True(t, cutoff.After(f.issued))
	}
	assertCommitted := func(response *anypb.Any, audit string, releasedAt time.Time) {
		t.Helper()
		require.NotNil(t, response)
		var user iamv1.User
		require.NoError(t, response.UnmarshalTo(&user))
		require.True(t, target == user.GetId(), "response must identify the requested user")
		require.Equal(t, iamv1.User_ACTIVE, user.GetInviteStatus())
		complete, err := ops.Get(caller, op.ID)
		require.NoError(t, err)
		require.True(t, complete.Done)
		require.Nil(t, complete.Error)
		require.True(t, bytes.Equal(response.GetValue(), complete.Response.GetValue()), "terminal response must match the signed result")
		require.True(t, complete.ModifiedAt.After(releasedAt), "the successful decision time must follow release")
		after := userUnblockRetrySnapshot(t, r, target, op.ID)
		require.Equal(t, "ACTIVE", after.status)
		require.Equal(t, "ACTIVE", after.membership)
		require.Equal(t, 1, after.audits)
		require.Equal(t, before.journal+1, after.journal)
		require.Equal(t, before.cutoffs, after.cutoffs)
		require.True(t, userUnblockRetryTokenRevoked(t, r, target, f.issued))
		require.False(t, userUnblockRetryTokenRevoked(t, r, target, releasedAt.Add(time.Second)))
		requireUserUnblockExactCommit(t, r, op.ID, target, f.actor, audit, complete.ModifiedAt, response.GetValue())
	}
	assertSeatReturned := func(pid uint32) {
		t.Helper()
		require.Zero(t, f.seat.Stat().AcquiredConns())
		var reused uint32
		var frameGone bool
		require.NoError(t, f.seat.QueryRow(r.ctx, `SELECT pg_backend_pid(),
		  to_regclass('pg_temp.kaname_user_unblock_pending') IS NULL
		  AND to_regclass('pg_temp.kaname_user_unblock_gen1_request') IS NULL
		  AND to_regclass('pg_temp.kaname_user_unblock_full_request') IS NULL`).Scan(&reused, &frameGone))
		require.Equal(t, pid, reused)
		require.True(t, frameGone)
	}
	apply := func(ctx context.Context, trace *userUnblockRetryTrace) (*anypb.Any, error) {
		return f.writer.UnblockUser(context.WithValue(ctx, userUnblockRetryTraceKey{}, trace),
			actor, domain.UserID(target), domain.AccountID(r.a), op.ID)
	}

	trace := &userUnblockRetryTrace{portPrefix: prefix, request: op.ID}
	switch name {
	case unblockExpiresAfterReserve:
		var reservedAt time.Time
		var waitErr error
		trace.afterReserve = func(ctx context.Context) {
			waitErr = r.admin.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&reservedAt)
			if waitErr == nil {
				_, waitErr = r.admin.Exec(ctx, `SELECT pg_sleep_until($1::timestamptz)`, f.expires)
			}
		}
		response, err := apply(caller, trace)
		require.NoError(t, waitErr)
		require.True(t, !reservedAt.IsZero() && reservedAt.Before(f.expires), "Apply authority must still be valid when Reserve finishes")
		require.Nil(t, response)
		public := status.Convert(shared.MapRepoErrAt(caller, err))
		require.Equal(t, codes.PermissionDenied, public.Code())
		_, pid := trace.requireSequence(t, []string{"snapshot", "prepare", "hold", "reserve", "finalize", "rollback"}, 0, "", "")
		assertSeatReturned(pid)
		require.Equal(t, before, userUnblockRetrySnapshot(t, r, target, op.ID))
		return
	case unblockNoWayIn, unblockRecoveryWayIn:
		hasRecovery := name == unblockRecoveryWayIn
		marker, membership := userUnblockTwinState(t, r, target, hasRecovery)
		var startedAt time.Time
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT clock_timestamp()`).Scan(&startedAt))
		if !hasRecovery {
			// The mapper logs its internal resource hint. This test checks
			// the public result and the SQL refusal without publishing that log.
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.DiscardHandler))
			defer slog.SetDefault(previous)
		}
		response, err := apply(caller, trace)
		if hasRecovery {
			require.NoError(t, err)
			audit, pid := trace.requireAttempts(t, 0, true)
			assertSeatReturned(pid)
			assertCommitted(response, audit, startedAt)
		} else {
			require.Nil(t, response)
			public := status.Convert(shared.MapRepoErrAt(caller, err))
			require.Equal(t, codes.Internal, public.Code())
			require.Equal(t, "internal error", public.Message())
			_, pid := trace.requireSequence(t, []string{"snapshot", "prepare", "hold", "reserve", "rollback"}, 1, "23503", "users_active_has_a_way_in_fk")
			assertSeatReturned(pid)
			require.Equal(t, before, userUnblockRetrySnapshot(t, r, target, op.ID))
		}
		finalMarker, finalMembership := userUnblockTwinState(t, r, target, hasRecovery)
		require.True(t, marker.Equal(finalMarker), "the recovery marker must stay unchanged")
		require.True(t, membership == finalMembership, "the non-home membership must stay unchanged")
		return
	}

	blocker := (userUnblockStorageLock{sql: userUnblockLoginMethodLock, pool: r.admin, args: []any{target, "password"}}).take(t, r.ctx)
	releaseBlocker := func() time.Time {
		t.Helper()
		require.NoError(t, blocker.Rollback(r.ctx))
		var releasedAt time.Time
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT clock_timestamp()`).Scan(&releasedAt))
		return releasedAt
	}
	if name == "three-attempts-exhausted" {
		response, err := apply(caller, trace)
		require.Nil(t, response)
		require.ErrorIs(t, err, iamerr.ErrAborted)
		public := status.Convert(shared.MapRepoErrAt(caller, err))
		require.Equal(t, codes.Aborted, public.Code())
		require.Equal(t, iamerr.SerializationConflictSyncText, public.Message())
		_, pid := trace.requireAttempts(t, 3, false)
		assertSeatReturned(pid)
		require.Equal(t, before, userUnblockRetrySnapshot(t, r, target, op.ID))
		releasedAt := releaseBlocker()

		retry := &userUnblockRetryTrace{portPrefix: prefix, request: op.ID}
		response, err = apply(caller, retry)
		require.NoError(t, err)
		audit, _ := retry.requireAttempts(t, 0, true)
		assertCommitted(response, audit, releasedAt)
		return
	}

	ctx, cancel := context.WithCancel(caller)
	defer cancel()
	trace.firstRollback, trace.resume = make(chan struct{}), make(chan struct{}, 1)
	defer close(trace.resume)
	type outcome struct {
		response *anypb.Any
		err      error
	}
	finished := make(chan outcome, 1)
	go func() {
		response, err := apply(ctx, trace)
		finished <- outcome{response, err}
	}()
	select {
	case <-trace.firstRollback:
	case outcome := <-finished:
		t.Fatalf("writer returned before the completed rollback barrier: %v", outcome.err)
	case <-r.ctx.Done():
		t.Fatal(r.ctx.Err())
	}
	require.Equal(t, before, userUnblockRetrySnapshot(t, r, target, op.ID))
	canceled := name == "cancel-after-rollback"
	var releasedAt time.Time
	if canceled {
		cancel()
	} else {
		releasedAt = releaseBlocker()
	}
	trace.resume <- struct{}{}
	var result outcome
	select {
	case result = <-finished:
	case <-r.ctx.Done():
		t.Fatal(r.ctx.Err())
	}
	if !canceled {
		require.NoError(t, result.err)
		audit, _ := trace.requireAttempts(t, 1, true)
		assertCommitted(result.response, audit, releasedAt)
		return
	}
	require.Nil(t, result.response)
	require.Error(t, result.err)
	public := status.Convert(shared.MapRepoErrAt(ctx, result.err))
	require.Equal(t, codes.Unavailable, public.Code())
	require.Equal(t, shared.UnavailableMessage, public.Message())
	_, pid := trace.requireAttempts(t, 1, false)
	assertSeatReturned(pid)
	require.Equal(t, before, userUnblockRetrySnapshot(t, r, target, op.ID))
	require.NoError(t, blocker.Rollback(r.ctx))
}
