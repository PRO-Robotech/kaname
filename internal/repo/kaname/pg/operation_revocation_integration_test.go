// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	internalops "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_operations"
	sessionrev "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/session_revocations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	pg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/testsupport/moduleroster"
	"github.com/PRO-Robotech/kaname/internal/testsupport/momentclock"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const revokeEvidenceGateway = "spiffe://kacho.cloud/ns/kacho/sa/kacho-api-gateway"
const revokeEvidenceForeign = "spiffe://kacho.cloud/ns/kacho/sa/kacho-vpc"

type revokeEvidenceRig struct {
	ctx            context.Context
	owner, runtime *pgxpool.Pool
	policy         grpc.UnaryServerInterceptor
	users          []domain.UserID
}

func newRevokeEvidenceRig(t *testing.T, people int) revokeEvidenceRig {
	t.Helper()
	ctx, owner, runtime := secretSweepDatabase(t)
	role := pgx.Identifier{runtime.Config().ConnConfig.User}.Sanitize()
	_, err := owner.Exec(ctx, "GRANT EXECUTE ON FUNCTION kaname.operation_revocation_intent_v1(text,bytea,jsonb) TO "+role)
	require.NoError(t, err)
	policy := authzguard.NewCallerPolicy(true, authzguard.GatewayFrontedInternalRPCs()).
		WithModuleRoster(moduleroster.Roster(t)).Unary()
	return revokeEvidenceRig{ctx: ctx, owner: owner, runtime: runtime, policy: policy, users: lmPeople(t, owner, "gate07", people)}
}

func (f revokeEvidenceRig) repo(t *testing.T, runtime *pgxpool.Pool) *pg.OperationRepo {
	t.Helper()
	repo, err := pg.NewOperationRepo(runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(runtime, "kaname")))
	require.NoError(t, err)
	return repo.WithRevocationAuthority(moduleroster.Roster(t), moduleroster.Domain())
}

func (f revokeEvidenceRig) handler(t *testing.T, runtime *pgxpool.Pool, cutoff time.Time) *sessionrev.Handler {
	t.Helper()
	adapter := pg.NewSessionRevocationsAdapter(runtime)
	return sessionrev.NewHandler(sessionrev.NewRevokeUseCase(adapter, f.repo(t, runtime),
		momentclock.Func(func() time.Time { return cutoff })), adapter)
}

func revokeEvidenceContext(ctx context.Context, san string, verified bool) context.Context {
	ctx = (moduleroster.Form{SAN: san, Verified: verified}).Context(ctx)
	return operations.WithPrincipal(ctx, operations.Principal{Type: "service_account", ID: "kacho-api-gateway"})
}

func (f revokeEvidenceRig) call(ctx context.Context, h *sessionrev.Handler, req *iamv1.RevokeRequest) (*operationpb.Operation, error) {
	out, err := f.policy(ctx, req, &grpc.UnaryServerInfo{FullMethod: iamv1.InternalSessionRevocationsService_Revoke_FullMethodName},
		func(ctx context.Context, req any) (any, error) { return h.Revoke(ctx, req.(*iamv1.RevokeRequest)) })
	if err != nil {
		return nil, err
	}
	return out.(*operationpb.Operation), nil
}

func (f revokeEvidenceRig) findID(t *testing.T, ctx context.Context, user domain.UserID) string {
	t.Helper()
	var id string
	require.NoError(t, f.owner.QueryRow(ctx, `SELECT id FROM ONLY kaname.operations
		WHERE resource_id=$1 AND metadata_type='type.googleapis.com/kaname.cloud.iam.v1.RevokeMetadata'`, user).Scan(&id))
	return id
}

type revokeEvidenceFacts struct {
	userAt, mintedAt, jtiAt, ttl *time.Time
	bulkAudit, jtiAudit, jtiRows int
}

func (f revokeEvidenceRig) facts(t *testing.T, ctx context.Context, user domain.UserID, jti string) revokeEvidenceFacts {
	t.Helper()
	var v revokeEvidenceFacts
	require.NoError(t, f.owner.QueryRow(ctx, `SELECT
		(SELECT revoke_before FROM ONLY kaname.user_token_revocations WHERE user_id=$1),
		(SELECT revoke_before FROM ONLY kaname.minted_token_revocations WHERE subject=$1),
		(SELECT revoked_at FROM ONLY kaname.session_revocations WHERE token_jti=$2 AND user_id=$1),
		(SELECT ttl_expires_at FROM ONLY kaname.session_revocations WHERE token_jti=$2 AND user_id=$1),
		(SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_type='iam.session.all_revoked' AND event_payload->>'subject_id'=$1),
		(SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_type='iam.session.revoked' AND event_payload->>'subject_id'=$1),
		(SELECT count(*) FROM ONLY kaname.session_revocations WHERE user_id=$1)`,
		user, jti).Scan(&v.userAt, &v.mintedAt, &v.jtiAt, &v.ttl, &v.bulkAudit, &v.jtiAudit, &v.jtiRows))
	return v
}

func requireRevokeEvidenceCutoff(t *testing.T, v revokeEvidenceFacts, cutoff time.Time) {
	t.Helper()
	require.NotNil(t, v.userAt)
	require.NotNil(t, v.mintedAt)
	require.True(t, cutoff.Equal(*v.userAt))
	require.True(t, cutoff.Equal(*v.mintedAt))
	require.Equal(t, 1, v.bulkAudit)
}

func (f revokeEvidenceRig) history(t *testing.T, admin domain.UserID) (*internalops.Handler, context.Context) {
	t.Helper()
	_, err := f.owner.Exec(f.ctx, `UPDATE ONLY kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, admin)
	require.NoError(t, err)
	tx, err := f.owner.Begin(f.ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(f.ctx) }()
	_, created, err := pg.NewClusterAdminGrantWriter(f.owner).Grant(f.ctx, tx, domain.GrantSubjectTypeUser, domain.SubjectID(admin), string(admin))
	require.NoError(t, err)
	require.True(t, created)
	require.NoError(t, pg.NewFGAOutboxEmitter().EmitWriteTx(f.ctx, tx, []service.RelationTuple{{
		User: "user:" + string(admin), Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID,
	}}))
	require.NoError(t, tx.Commit(f.ctx))

	plans, err := authzmodel.New(authzmodel.DSL)
	require.NoError(t, err)
	checker := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(f.runtime, plans), personmarks.New(f.runtime))
	list := internalops.NewListIamOperationsUseCase(f.repo(t, f.runtime)).WithAdminChecker(checker)
	return internalops.NewHandler(list), globalOperationLogin(t, f.ctx, f.owner, f.runtime, string(admin), "gate07")
}

func TestRevokeRPCPersistsExactOutcomesOnPostgres(t *testing.T) {
	f := newRevokeEvidenceRig(t, 4)
	cutoff := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Second)
	ttl := cutoff.Add(10 * time.Minute)
	h := f.handler(t, f.runtime, cutoff)
	var deniedAdmissions int
	for _, caller := range []struct {
		san      string
		verified bool
	}{
		{revokeEvidenceForeign, true},
		{revokeEvidenceGateway, false},
	} {
		req := &iamv1.RevokeRequest{UserId: string(f.users[3]), TokenJti: "denied-jti", RevokeAllUserTokens: true}
		op, err := f.call(revokeEvidenceContext(f.ctx, caller.san, caller.verified), h, req)
		require.Equal(t, codes.PermissionDenied, status.Code(err))
		require.Nil(t, op)
		require.Equal(t, revokeEvidenceFacts{}, f.facts(t, f.ctx, f.users[3], req.TokenJti))
		require.NoError(t, f.owner.QueryRow(f.ctx, `SELECT count(*) FROM ONLY kaname_reconcile.operation_revocation`).Scan(&deniedAdmissions))
		require.Zero(t, deniedAdmissions)
		require.NoError(t, f.owner.QueryRow(f.ctx, `SELECT count(*) FROM ONLY kaname.operations`).Scan(&deniedAdmissions))
		require.Zero(t, deniedAdmissions)
	}

	outcomes := make(map[string]struct{})
	for _, tc := range []struct {
		name string
		user domain.UserID
		jti  string
		bulk bool
		want int32
	}{
		{"jti", f.users[0], "single-jti", false, 1},
		{"bulk", f.users[1], "", true, 1},
		{"dual", f.users[2], "dual-jti", true, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := &iamv1.RevokeRequest{UserId: string(tc.user), TokenJti: tc.jti, RevokeAllUserTokens: tc.bulk, Reason: "revocation evidence"}
			if tc.jti != "" {
				req.TtlExpiresAt = timestamppb.New(ttl)
			}
			op, err := f.call(revokeEvidenceContext(f.ctx, revokeEvidenceGateway, true), h, req)
			require.NoError(t, err)
			requireRevokeEvidenceSuccess(t, f, f.ctx, op, req, cutoff, tc.want)
			outcomes[op.GetId()] = struct{}{}
		})
	}
	history, admin := f.history(t, f.users[3])
	page, err := history.ListIamOperations(admin, &iamv1.ListIamOperationsRequest{PageSize: 20})
	require.NoError(t, err)
	require.Len(t, page.GetOperations(), len(outcomes))
	for _, item := range page.GetOperations() {
		require.Contains(t, outcomes, item.GetId())
		require.True(t, item.GetDone())
		require.Nil(t, item.GetError())
		require.Equal(t, "Revoke", item.GetDescription())
		require.Nil(t, item.GetMetadata())
		require.Equal(t, "type.googleapis.com/google.protobuf.Empty", item.GetResponse().GetTypeUrl())
		delete(outcomes, item.GetId())
	}
	require.Empty(t, outcomes)
}

func requireRevokeEvidenceSuccess(t *testing.T, f revokeEvidenceRig, ctx context.Context, op *operationpb.Operation, req *iamv1.RevokeRequest, cutoff time.Time, want int32) {
	t.Helper()
	require.NotNil(t, op)
	require.True(t, op.GetDone())
	require.Nil(t, op.GetError())
	stored, err := operations.NewRepo(f.runtime, "kaname").Get(ctx, op.GetId())
	require.NoError(t, err)
	require.True(t, stored.Done)
	require.Nil(t, stored.Error)
	require.True(t, proto.Equal(op.GetMetadata(), stored.Metadata))
	require.True(t, proto.Equal(op.GetResponse(), stored.Response))

	var meta iamv1.RevokeMetadata
	require.NoError(t, stored.Metadata.UnmarshalTo(&meta))
	require.Equal(t, req.GetUserId(), meta.UserId)
	require.Equal(t, want, meta.RevokedCount)
	var result iamv1.SessionRevocation
	require.NoError(t, stored.Response.UnmarshalTo(&result))
	require.Equal(t, req.GetUserId(), result.GetUserId())
	require.Equal(t, req.GetTokenJti(), result.GetTokenJti())
	require.Equal(t, req.GetReason(), result.GetReason())

	v := f.facts(t, ctx, domain.UserID(req.GetUserId()), req.GetTokenJti())
	if req.GetRevokeAllUserTokens() {
		requireRevokeEvidenceCutoff(t, v, cutoff)
	} else {
		require.Nil(t, v.userAt)
		require.Nil(t, v.mintedAt)
		require.Zero(t, v.bulkAudit)
	}
	if req.GetTokenJti() != "" {
		require.NotNil(t, v.jtiAt)
		require.NotNil(t, v.ttl)
		require.Equal(t, 1, v.jtiAudit)
		require.Equal(t, 1, v.jtiRows)
		require.True(t, req.GetTtlExpiresAt().AsTime().Equal(*v.ttl))
		require.True(t, result.GetRevokedAt().AsTime().Equal(v.jtiAt.Truncate(time.Second)))
		require.True(t, result.GetTtlExpiresAt().AsTime().Equal(v.ttl.Truncate(time.Second)))
	} else {
		require.Nil(t, v.jtiAt)
		require.Zero(t, v.jtiAudit)
		require.Zero(t, v.jtiRows)
		require.True(t, cutoff.Truncate(time.Second).Equal(result.GetRevokedAt().AsTime()))
	}
	row := readOperationExecution(t, ctx, f.owner, op.GetId())
	require.NotNil(t, row.effect)
	require.Equal(t, "applied", *row.effect)
	if req.GetRevokeAllUserTokens() {
		requireRevokeEvidenceBulkCommit(t, f, ctx, req.GetUserId(), op.GetId(), req.GetTokenJti() == "")
	}
	if req.GetTokenJti() != "" {
		var sameCommit bool
		require.NoError(t, f.owner.QueryRow(ctx, `SELECT o.xmin=j.xmin AND j.xmin=a.xmin
			FROM ONLY kaname.operations o
			JOIN ONLY kaname.session_revocations j ON j.token_jti=$2
			JOIN ONLY kaname.audit_outbox a ON a.event_type='iam.session.revoked' AND a.event_payload->>'token_jti'=$2
			WHERE o.id=$1`, op.GetId(), req.GetTokenJti()).Scan(&sameCommit))
		require.True(t, sameCommit)
	}

	var intentAt, intentRevoked, intentExpiry time.Time
	var intentID, intentUser, intentJTI, intentReason string
	require.NoError(t, f.owner.QueryRow(ctx, `
		WITH p AS (SELECT convert_from(intent,'UTF8')::jsonb AS body FROM ONLY kaname_reconcile.operation_revocation WHERE operation_id=$1)
		SELECT body->>'ID',body->>'User',body->>'JTI',body->>'Reason',
		       (body->>'Cutoff')::timestamptz,(body->>'Revoked')::timestamptz,(body->>'Expires')::timestamptz
		FROM p`, op.GetId()).Scan(&intentID, &intentUser, &intentJTI, &intentReason, &intentAt, &intentRevoked, &intentExpiry))
	require.Equal(t, op.GetId(), intentID)
	require.Equal(t, req.GetUserId(), intentUser)
	require.Equal(t, req.GetTokenJti(), intentJTI)
	require.Equal(t, req.GetReason(), intentReason)
	if req.GetRevokeAllUserTokens() {
		require.True(t, cutoff.Equal(intentAt))
	}
	if req.GetTokenJti() != "" {
		// Reading an intent JSON timestamp rounds to a PostgreSQL microsecond;
		// pgx writes the business row at truncated microsecond precision.
		require.WithinDuration(t, intentRevoked, *v.jtiAt, time.Microsecond)
		require.True(t, v.ttl.Equal(intentExpiry))
	}
}

func requireRevokeEvidenceBulkCommit(t *testing.T, f revokeEvidenceRig, ctx context.Context, user, id string, withReceipt bool) {
	t.Helper()
	var together, receipt bool
	require.NoError(t, f.owner.QueryRow(ctx, `SELECT u.xmin=m.xmin AND m.xmin=a.xmin, u.xmin=o.xmin
		FROM ONLY kaname.operations o
		JOIN ONLY kaname.user_token_revocations u ON u.user_id=$1
		JOIN ONLY kaname.minted_token_revocations m ON m.subject=$1
		JOIN ONLY kaname.audit_outbox a ON a.event_type='iam.session.all_revoked' AND a.event_payload->>'subject_id'=$1
		WHERE o.id=$2`, user, id).Scan(&together, &receipt))
	require.True(t, together)
	if withReceipt {
		require.True(t, receipt)
	}
}

func (f revokeEvidenceRig) dropCommitReply(t *testing.T, ctx context.Context, nth int32) (*pgxpool.Pool, *operationExecutionReplyLoss) {
	t.Helper()
	config := f.runtime.Config()
	dial := config.ConnConfig.DialFunc
	var next atomic.Pointer[operationExecutionReplyLoss]
	var commits atomic.Int32
	loss := &operationExecutionReplyLoss{reached: make(chan struct{}), release: make(chan struct{}), ctx: ctx}
	config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return operationExecutionFaultConn{Conn: conn, next: &next}, nil
	}
	config.ConnConfig.Tracer = secretSweepTraceFunc(func(_ context.Context, data pgx.TraceQueryStartData) {
		if strings.EqualFold(data.SQL, "commit") && commits.Add(1) == nth {
			next.Store(loss)
		}
	})
	return openSecretSweepReplica(t, config), loss
}

func TestRevokeRPCResolvesLostCommitRepliesOnPrimary(t *testing.T) {
	f := newRevokeEvidenceRig(t, 4)
	cutoff := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Second)
	for i, phase := range []struct {
		name          string
		commit        int32
		bulk, withJTI bool
		count         int32
		effect        string
	}{
		// Admission and claim commit before the revocation transactions.
		{"jti_only", 3, false, true, 1, "applied"},
		{"cutoff_only", 3, true, false, 1, "applied"},
		{"dual_cutoff", 3, true, true, 2, "cutoff"},
		{"dual_jti", 4, true, true, 2, "applied"},
	} {
		t.Run(phase.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(f.ctx, 15*time.Second)
			defer cancel()
			faulty, loss := f.dropCommitReply(t, ctx, phase.commit)
			h := f.handler(t, faulty, cutoff)
			user := f.users[i]
			req := &iamv1.RevokeRequest{UserId: string(user), RevokeAllUserTokens: phase.bulk, Reason: "connection lost after commit"}
			if phase.withJTI {
				req.TokenJti = "lost-" + phase.name
				req.TtlExpiresAt = timestamppb.New(cutoff.Add(10 * time.Minute))
			}
			done := asyncOperationExecution(func() (*operationpb.Operation, error) {
				return f.call(revokeEvidenceContext(ctx, revokeEvidenceGateway, true), h, req)
			})
			select {
			case <-loss.reached:
			case early := <-done:
				t.Fatalf("Revoke returned before the selected COMMIT reply: %s", status.Code(early.err))
			case <-ctx.Done():
				t.Fatal("the test did not reach the selected COMMIT reply")
			}
			id := f.findID(t, ctx, user)
			require.Eventually(t, func() bool {
				var observed *string
				err := f.owner.QueryRow(ctx, `SELECT execution_effect FROM ONLY kaname.operations WHERE id=$1`, id).Scan(&observed)
				return err == nil && observed != nil && *observed == phase.effect
			}, 3*time.Second, 5*time.Millisecond)
			before := f.facts(t, ctx, user, req.TokenJti)
			if phase.bulk {
				requireRevokeEvidenceCutoff(t, before, cutoff)
			} else {
				require.Nil(t, before.userAt)
				require.Nil(t, before.mintedAt)
				require.Zero(t, before.bulkAudit)
			}
			row := readOperationExecution(t, ctx, f.owner, id)
			if phase.effect == "cutoff" {
				require.False(t, row.done)
				require.Nil(t, row.responseType)
				requireRevokeEvidenceBulkCommit(t, f, ctx, string(user), id, true)
			} else {
				require.True(t, row.done)
			}
			if phase.withJTI && phase.effect == "applied" {
				require.NotNil(t, before.jtiAt)
				require.Equal(t, 1, before.jtiAudit)
			} else {
				require.Nil(t, before.jtiAt)
				require.Zero(t, before.jtiAudit)
			}
			close(loss.release)
			result := awaitOperationExecution(t, ctx, done)
			require.NoError(t, result.err)
			require.Equal(t, id, result.value.GetId())
			requireRevokeEvidenceSuccess(t, f, ctx, result.value, req, cutoff, phase.count)
		})
	}
}

func TestRevokeLostCommitCannotAdoptNewEpoch(t *testing.T) {
	f := newRevokeEvidenceRig(t, 2)
	cutoff := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Second)
	for i, tc := range []struct {
		name   string
		commit int32
		effect string
	}{
		{"cutoff", 3, "cutoff"},
		{"jti", 4, "applied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(f.ctx, 15*time.Second)
			defer cancel()
			faulty, loss := f.dropCommitReply(t, ctx, tc.commit)
			h := f.handler(t, faulty, cutoff)
			user := f.users[i]
			req := &iamv1.RevokeRequest{
				UserId: string(user), RevokeAllUserTokens: true, Reason: "lost commit across epoch",
				TokenJti: "lost-epoch-" + tc.name, TtlExpiresAt: timestamppb.New(cutoff.Add(10 * time.Minute)),
			}
			done := asyncOperationExecution(func() (*operationpb.Operation, error) {
				return f.call(revokeEvidenceContext(ctx, revokeEvidenceGateway, true), h, req)
			})
			select {
			case <-loss.reached:
			case early := <-done:
				t.Fatalf("no lost COMMIT reply: %v", early.err)
			case <-ctx.Done():
				t.Fatal("revocation did not reach the selected COMMIT reply")
			}
			id := f.findID(t, ctx, user)
			var committed operationExecutionState
			require.Eventually(t, func() bool {
				committed = readOperationExecution(t, ctx, f.owner, id)
				return committed.effect != nil && *committed.effect == tc.effect
			}, 5*time.Second, 10*time.Millisecond)
			require.NotNil(t, committed.token)
			before := f.facts(t, ctx, user, req.TokenJti)
			require.Equal(t, 1, before.bulkAudit)
			if tc.effect == "cutoff" {
				require.False(t, committed.done)
				require.Zero(t, before.jtiRows)
			} else {
				require.True(t, committed.done)
				require.Equal(t, 1, before.jtiRows)
				require.Equal(t, 1, before.jtiAudit)
			}
			rebindOperationExecution(t, ctx, f.owner, false, id)
			close(loss.release)
			out := awaitOperationExecution(t, ctx, done)
			require.Equal(t, codes.Unavailable, status.Code(out.err))
			require.Nil(t, out.value)
			require.Equal(t, committed, readOperationExecution(t, ctx, f.owner, id))
			require.Equal(t, before, f.facts(t, ctx, user, req.TokenJti))
		})
	}
}

func TestRevokeRPCCutoffRequiresConfirmedRollback(t *testing.T) {
	f := newRevokeEvidenceRig(t, 4)
	_, err := f.owner.Exec(f.ctx, `
		CREATE FUNCTION kaname.reject_cutoff_audit() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'synthetic cutoff refusal' USING ERRCODE='40001'; END $$;
		CREATE TRIGGER reject_cutoff_audit AFTER INSERT ON kaname.audit_outbox FOR EACH ROW
			WHEN (NEW.event_type='iam.session.all_revoked') EXECUTE FUNCTION kaname.reject_cutoff_audit()`)
	require.NoError(t, err)
	for i, tc := range []struct {
		name           string
		lost, combined bool
	}{
		{"bulk-confirmed", false, false}, {"bulk-lost", true, false},
		{"dual-confirmed", false, true}, {"dual-lost", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(f.ctx, 15*time.Second)
			defer cancel()
			trace := &operationRollbackTrace{observed: make(chan uint32, 2)}
			cfg := f.runtime.Config()
			cfg.ConnConfig.Tracer = trace
			if tc.lost {
				trace.loss = &operationExecutionReplyLoss{reached: make(chan struct{}), release: make(chan struct{}), ctx: ctx}
				dial := cfg.ConnConfig.DialFunc
				cfg.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
					conn, err := dial(ctx, network, address)
					if err != nil {
						return nil, err
					}
					return operationExecutionFaultConn{Conn: conn, next: &trace.next}, nil
				}
			}
			pool := openSecretSweepReplica(t, cfg)
			user := f.users[i]
			cutoff := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Second)
			req := &iamv1.RevokeRequest{UserId: string(user), RevokeAllUserTokens: true, Reason: "rollback evidence"}
			if tc.combined {
				req.TokenJti = "synthetic-" + tc.name
				req.TtlExpiresAt = timestamppb.New(cutoff.Add(10 * time.Minute))
			}
			before := f.facts(t, ctx, user, req.TokenJti)
			handler := f.handler(t, pool, cutoff)
			done := asyncOperationExecution(func() (*operationpb.Operation, error) {
				return f.call(revokeEvidenceContext(ctx, revokeEvidenceGateway, true), handler, req)
			})
			var pid uint32
			select {
			case pid = <-trace.observed:
			case <-ctx.Done():
				t.Fatal("no cutoff rollback observed")
			}
			if tc.lost {
				select {
				case <-trace.loss.reached:
				case <-ctx.Done():
					t.Fatal("no read of rollback reply")
				}
				require.Eventually(t, func() bool {
					var settled bool
					err := f.owner.QueryRow(ctx, `SELECT state='idle' AND lower(query)='rollback' AND xact_start IS NULL
						FROM pg_stat_activity WHERE pid=$1`, int32(pid)).Scan(&settled)
					return err == nil && settled
				}, 3*time.Second, 10*time.Millisecond)
				close(trace.loss.release)
			}
			result := awaitOperationExecution(t, ctx, done)
			require.Nil(t, result.value)
			id := f.findID(t, ctx, user)
			require.Equal(t, before, f.facts(t, ctx, user, req.TokenJti))
			row := readOperationExecution(t, ctx, f.owner, id)
			require.Nil(t, row.effect)
			require.NotNil(t, row.token)
			// pgx destroys a broken connection asynchronously. A new query
			// must be able to take the only slot and hand it back.
			require.NoError(t, pool.Ping(ctx))
			require.Zero(t, pool.Stat().AcquiredConns())
			if !tc.lost {
				require.Equal(t, codes.Aborted, status.Code(result.err))
				require.True(t, row.done)
				require.Equal(t, int32(codes.Aborted), *row.errorCode)
				return
			}
			require.False(t, row.done, "an unconfirmed rollback must leave the operation for recovery")
			require.Nil(t, row.errorCode)
			require.Equal(t, codes.Unavailable, status.Code(result.err))
			_, err := f.owner.Exec(ctx, `UPDATE ONLY kaname.operations SET execution_started_at=clock_timestamp()-interval '20 seconds',
				execution_due_at=clock_timestamp()-interval '1 second' WHERE id=$1`, id)
			require.NoError(t, err)
			peer := f.repo(t, f.runtime)
			checkOperationRecovery(t, ctx, peer, pg.OperationRecoveryResult{Outcome: pg.OperationRecoveryInterrupted})
			checkOperationRecoveryRow(t, ctx, f.owner, id, true, "", codes.Internal, "operation interrupted before completion")
			checkOperationRecovery(t, ctx, peer, pg.OperationRecoveryResult{})
			require.Equal(t, before, f.facts(t, ctx, user, req.TokenJti))
		})
	}
}

func TestRevokeRPCConflictAfterCutoffDoesNotRecommendRepeatingTheCommand(t *testing.T) {
	t.Run("statement", func(t *testing.T) {
		testRevokeRPCConflict(t, "CREATE TRIGGER probe_refuse_jti BEFORE INSERT ON kaname.session_revocations")
	})
	t.Run("commit", func(t *testing.T) {
		testRevokeRPCConflict(t, "CREATE CONSTRAINT TRIGGER probe_refuse_jti AFTER INSERT ON kaname.session_revocations DEFERRABLE INITIALLY DEFERRED")
	})
}

func testRevokeRPCConflict(t *testing.T, trigger string) {
	t.Helper()
	f := newRevokeEvidenceRig(t, 4)
	ctx := f.ctx
	_, err := f.owner.Exec(ctx, `
		CREATE FUNCTION kaname.probe_refuse_jti() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
		    RAISE EXCEPTION 'synthetic statement failure' USING ERRCODE=NEW.reason;
		END $$;
		`+trigger+` FOR EACH ROW EXECUTE FUNCTION kaname.probe_refuse_jti()`)
	require.NoError(t, err)
	cutoff := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Second)
	h := f.handler(t, f.runtime, cutoff)
	for i, state := range []string{"40001", "40P01"} {
		for j, combined := range []bool{false, true} {
			target := f.users[2*i+j]
			req := &iamv1.RevokeRequest{UserId: string(target), TokenJti: "refused-" + string(target),
				Reason: state, RevokeAllUserTokens: combined}
			op, err := f.call(revokeEvidenceContext(ctx, revokeEvidenceGateway, true), h, req)
			require.Nil(t, op)
			require.Equal(t, codes.Aborted, status.Code(err))
			message := status.Convert(err).Message()
			row := readOperationExecution(t, ctx, f.owner, f.findID(t, ctx, target))
			require.True(t, row.done)
			require.EqualValues(t, codes.Aborted, *row.errorCode)
			require.Empty(t, row.response)
			facts := f.facts(t, ctx, target, req.TokenJti)
			require.Zero(t, facts.jtiRows)
			require.Zero(t, facts.jtiAudit)
			if !combined {
				require.Nil(t, row.effect)
				require.Nil(t, facts.userAt)
				require.Nil(t, facts.mintedAt)
				require.Zero(t, facts.bulkAudit)
				require.Equal(t, iamerr.SerializationConflictSyncText, message)
				require.Equal(t, iamerr.SerializationConflictTerminalText, *row.errorMessage)
				continue
			}
			requireRevokeEvidenceCutoff(t, facts, cutoff)
			require.Equal(t, 1, facts.bulkAudit)
			require.Equal(t, "cutoff", *row.effect)
			require.Equal(t, "operation interrupted after applying revocation cutoff", message)
			require.Equal(t, message, *row.errorMessage)
			checkOperationRecovery(t, ctx, f.repo(t, f.runtime), pg.OperationRecoveryResult{})
			require.Equal(t, facts, f.facts(t, ctx, target, req.TokenJti))
		}
	}
}

type cancelAfterRevocationRollback struct {
	cancel context.CancelFunc
	seen   atomic.Bool
}

func (*cancelAfterRevocationRollback) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return ctx
}

func (c *cancelAfterRevocationRollback) TraceQueryEnd(_ context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	if data.Err == nil && data.CommandTag.String() == "ROLLBACK" {
		c.seen.Store(true)
		c.cancel()
	}
}

func TestRevokeRPCConfirmedJTIRefusalSurvivesCancellation(t *testing.T) {
	f := newRevokeEvidenceRig(t, 1)
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	_, err := f.owner.Exec(ctx, `
		CREATE FUNCTION kaname.reject_one_jti() RETURNS trigger LANGUAGE plpgsql AS $fixture$
		BEGIN RAISE EXCEPTION 'synthetic second stage refusal' USING ERRCODE='40001'; END $fixture$;
		CREATE TRIGGER reject_one_jti BEFORE INSERT ON kaname.session_revocations
		FOR EACH ROW EXECUTE FUNCTION kaname.reject_one_jti()`)
	require.NoError(t, err)
	trace := &cancelAfterRevocationRollback{cancel: cancel}
	cfg := f.runtime.Config()
	cfg.ConnConfig.Tracer = trace
	writer := openSecretSweepReplica(t, cfg)
	cutoff := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Second)
	req := &iamv1.RevokeRequest{UserId: string(f.users[0]), TokenJti: "confirmed-refusal", RevokeAllUserTokens: true}
	op, err := f.call(revokeEvidenceContext(ctx, revokeEvidenceGateway, true), f.handler(t, writer, cutoff), req)
	require.True(t, trace.seen.Load())
	require.ErrorIs(t, ctx.Err(), context.Canceled)
	require.Nil(t, op)
	require.Equal(t, codes.Aborted, status.Code(err))
	id := f.findID(t, f.ctx, f.users[0])
	row := readOperationExecution(t, f.ctx, f.owner, id)
	require.True(t, row.done, "caller cancellation cannot turn a confirmed refusal into a resumable JTI")
	require.EqualValues(t, codes.Aborted, *row.errorCode)
	require.Equal(t, "operation interrupted after applying revocation cutoff", *row.errorMessage)
	require.Equal(t, "cutoff", *row.effect)
	require.Empty(t, row.response)
	facts := f.facts(t, f.ctx, f.users[0], req.TokenJti)
	requireRevokeEvidenceCutoff(t, facts, cutoff)
	require.Zero(t, facts.jtiRows)
	require.Zero(t, facts.jtiAudit)
	_, err = f.owner.Exec(f.ctx, `DROP TRIGGER reject_one_jti ON kaname.session_revocations;
		UPDATE ONLY kaname.operations SET execution_started_at=clock_timestamp()-interval '20 seconds',
		execution_due_at=clock_timestamp()-interval '1 second' WHERE execution_effect='cutoff'`)
	require.NoError(t, err)
	checkOperationRecovery(t, f.ctx, f.repo(t, f.runtime), pg.OperationRecoveryResult{})
	require.Equal(t, facts, f.facts(t, f.ctx, f.users[0], req.TokenJti))
}

type revokeCommittedReplyLossRepo struct {
	*pg.OperationRepo
	committed chan struct{}
	release   chan struct{}
}

func (r *revokeCommittedReplyLossRepo) MarkError(ctx context.Context, id string, failure *rpcstatus.Status) error {
	if err := r.OperationRepo.MarkError(ctx, id, failure); err != nil {
		return err
	}
	close(r.committed)
	// Let the observer read the committed terminal before the caller sees
	// a transport error in place of the successful write acknowledgement.
	select {
	case <-r.release:
		return io.ErrUnexpectedEOF
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestRevokeRPCConfirmsLostPartialReceipt(t *testing.T) {
	for _, fixture := range []string{"exact", "different_epoch", "different_phase", "different_code"} {
		t.Run(fixture, func(t *testing.T) {
			f := newRevokeEvidenceRig(t, 1)
			ctx, cancel := context.WithTimeout(f.ctx, 15*time.Second)
			defer cancel()
			installRevokeJTIRefusal(t, f)
			ops := &revokeCommittedReplyLossRepo{
				OperationRepo: f.repo(t, f.runtime),
				committed:     make(chan struct{}),
				release:       make(chan struct{}),
			}
			cutoff := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Second)
			target := f.users[0]
			req := &iamv1.RevokeRequest{UserId: string(target), TokenJti: "lost-terminal-reply", RevokeAllUserTokens: true}
			writer := pg.NewSessionRevocationsAdapter(f.runtime)
			h := sessionrev.NewHandler(sessionrev.NewRevokeUseCase(writer, ops, momentclock.At(cutoff)), writer)
			done := asyncOperationExecution(func() (*operationpb.Operation, error) {
				return f.call(revokeEvidenceContext(ctx, revokeEvidenceGateway, true), h, req)
			})
			select {
			case <-ops.committed:
			case early := <-done:
				t.Fatalf("Revoke returned before the terminal reply: %s", status.Code(early.err))
			case <-ctx.Done():
				t.Fatal("the test did not reach the terminal reply")
			}
			id := f.findID(t, ctx, target)
			row := readOperationExecution(t, ctx, f.owner, id)
			require.True(t, row.done)
			require.NotNil(t, row.effect)
			require.Equal(t, "cutoff", *row.effect)
			require.NotNil(t, row.errorCode)
			require.EqualValues(t, codes.Aborted, *row.errorCode)
			require.NotNil(t, row.errorMessage)
			require.Equal(t, "operation interrupted after applying revocation cutoff", *row.errorMessage)
			require.Nil(t, row.responseType)
			switch fixture {
			case "different_epoch":
				rebindOperationExecution(t, ctx, f.owner, false, id)
			case "different_phase":
				_, err := f.owner.Exec(ctx, `UPDATE ONLY kaname.operations SET execution_effect='applied' WHERE id=$1`, id)
				require.NoError(t, err)
			case "different_code":
				_, err := f.owner.Exec(ctx, `UPDATE ONLY kaname.operations SET error_code=$2 WHERE id=$1`, id, int32(codes.Internal))
				require.NoError(t, err)
			}
			close(ops.release)
			result := awaitOperationExecution(t, ctx, done)
			require.Nil(t, result.value)
			if fixture == "exact" {
				require.Equal(t, codes.Aborted, status.Code(result.err))
				require.Equal(t, *row.errorMessage, status.Convert(result.err).Message())
			} else {
				require.Equal(t, codes.Unavailable, status.Code(result.err))
				require.Equal(t, shared.UnavailableMessage, status.Convert(result.err).Message())
			}
			facts := f.facts(t, ctx, target, req.TokenJti)
			requireRevokeEvidenceCutoff(t, facts, cutoff)
			require.Zero(t, facts.jtiRows)
			require.Zero(t, facts.jtiAudit)
			checkOperationRecovery(t, ctx, f.repo(t, f.runtime), pg.OperationRecoveryResult{})
			require.Equal(t, facts, f.facts(t, ctx, target, req.TokenJti))
		})
	}
}

func TestRevokeRPCUnwrittenPartialReceiptCanRecoverJTI(t *testing.T) {
	f := newRevokeEvidenceRig(t, 1)
	ctx := f.ctx
	installRevokeJTIRefusal(t, f)
	_, err := f.owner.Exec(ctx, `
		CREATE FUNCTION kaname.reject_revocation_terminal() RETURNS trigger LANGUAGE plpgsql AS $fixture$
		BEGIN RAISE EXCEPTION 'synthetic terminal write refusal' USING ERRCODE='40001'; END $fixture$;
		CREATE TRIGGER reject_revocation_terminal BEFORE UPDATE ON kaname.operations FOR EACH ROW
		WHEN (OLD.execution_effect='cutoff' AND NOT OLD.done AND NEW.done AND NEW.error_code IS NOT NULL)
		EXECUTE FUNCTION kaname.reject_revocation_terminal()`)
	require.NoError(t, err)

	cutoff := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Second)
	target := f.users[0]
	req := &iamv1.RevokeRequest{UserId: string(target), TokenJti: "unwritten-terminal-receipt", RevokeAllUserTokens: true}
	out, err := f.call(revokeEvidenceContext(ctx, revokeEvidenceGateway, true), f.handler(t, f.runtime, cutoff), req)
	require.Nil(t, out)
	require.Equal(t, codes.Unavailable, status.Code(err))
	require.Equal(t, shared.UnavailableMessage, status.Convert(err).Message())
	id := f.findID(t, ctx, target)
	row := readOperationExecution(t, ctx, f.owner, id)
	require.False(t, row.done)
	require.NotNil(t, row.effect)
	require.Equal(t, "cutoff", *row.effect)
	require.Nil(t, row.errorCode)
	require.Nil(t, row.responseType)
	facts := f.facts(t, ctx, target, req.TokenJti)
	requireRevokeEvidenceCutoff(t, facts, cutoff)
	require.Zero(t, facts.jtiRows)
	require.Zero(t, facts.jtiAudit)

	_, err = f.owner.Exec(ctx, `DROP TRIGGER reject_fixture_revocation_jti ON kaname.session_revocations`)
	require.NoError(t, err)
	_, err = f.owner.Exec(ctx, `UPDATE ONLY kaname.operations SET execution_started_at=clock_timestamp()-interval '20 seconds',
		execution_due_at=clock_timestamp()-interval '1 second' WHERE id=$1`, id)
	require.NoError(t, err)
	peer := f.repo(t, f.runtime)
	checkOperationRecovery(t, ctx, peer, pg.OperationRecoveryResult{Outcome: pg.OperationRecoveryApplied})
	checkOperationRecovery(t, ctx, peer, pg.OperationRecoveryResult{})
	recovered := readOperationExecution(t, ctx, f.owner, id)
	require.True(t, recovered.done)
	require.NotNil(t, recovered.effect)
	require.Equal(t, "applied", *recovered.effect)
	require.Nil(t, recovered.errorCode)
	require.NotNil(t, recovered.responseType)
	facts = f.facts(t, ctx, target, req.TokenJti)
	requireRevokeEvidenceCutoff(t, facts, cutoff)
	require.Equal(t, 1, facts.jtiRows)
	require.Equal(t, 1, facts.jtiAudit)
}

func installRevokeJTIRefusal(t *testing.T, f revokeEvidenceRig) {
	t.Helper()
	_, err := f.owner.Exec(f.ctx, `
		CREATE FUNCTION kaname.reject_fixture_revocation_jti() RETURNS trigger LANGUAGE plpgsql AS $fixture$
		BEGIN RAISE EXCEPTION 'synthetic JTI refusal' USING ERRCODE='40001'; END $fixture$;
		CREATE TRIGGER reject_fixture_revocation_jti BEFORE INSERT ON kaname.session_revocations
		FOR EACH ROW EXECUTE FUNCTION kaname.reject_fixture_revocation_jti()`)
	require.NoError(t, err)
}

func TestRevokeRPCPublishesPartialReceiptWhenJTICommitRollsBack(t *testing.T) {
	f := newRevokeEvidenceRig(t, 2)
	target := f.users[0]
	ctx := f.ctx
	history, admin := f.history(t, f.users[1])
	_, err := f.owner.Exec(ctx, `
		CREATE FUNCTION kaname.probe_revoke_jti_commit_refusal() RETURNS trigger
		LANGUAGE plpgsql AS $$
		BEGIN
			RAISE EXCEPTION 'test JTI commit refusal' USING ERRCODE='23514';
		END $$;
		CREATE CONSTRAINT TRIGGER probe_revoke_jti_commit_refusal AFTER INSERT ON kaname.session_revocations
		DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION kaname.probe_revoke_jti_commit_refusal()`)
	require.NoError(t, err)

	cutoff := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Second)
	h := f.handler(t, f.runtime, cutoff)
	req := &iamv1.RevokeRequest{UserId: string(target), TokenJti: "refused-at-commit", RevokeAllUserTokens: true}
	op, err := f.call(revokeEvidenceContext(ctx, revokeEvidenceGateway, true), h, req)
	require.Nil(t, op)
	require.Equal(t, codes.Internal, status.Code(err))
	require.NotContains(t, status.Convert(err).Message(), "test JTI")

	id := f.findID(t, ctx, target)
	stored := readOperationExecution(t, ctx, f.owner, id)
	require.True(t, stored.done)
	require.NotNil(t, stored.effect)
	require.Equal(t, "cutoff", *stored.effect)
	require.NotNil(t, stored.errorCode)
	require.EqualValues(t, status.Code(err), *stored.errorCode)
	require.NotNil(t, stored.errorMessage)
	require.Equal(t, status.Convert(err).Message(), *stored.errorMessage)
	require.Nil(t, stored.responseType)
	require.Empty(t, stored.response)

	v := f.facts(t, ctx, target, req.TokenJti)
	requireRevokeEvidenceCutoff(t, v, cutoff)
	requireRevokeEvidenceBulkCommit(t, f, ctx, string(target), id, false)
	require.Nil(t, v.jtiAt)
	require.Nil(t, v.ttl)
	require.Zero(t, v.jtiAudit)
	require.Zero(t, v.jtiRows)
	page, err := history.ListIamOperations(admin, &iamv1.ListIamOperationsRequest{PageSize: 20})
	require.NoError(t, err)
	require.Len(t, page.GetOperations(), 1)
	receipt := page.GetOperations()[0]
	require.Equal(t, id, receipt.GetId())
	require.True(t, receipt.GetDone())
	require.EqualValues(t, codes.Internal, receipt.GetError().GetCode())
	require.Nil(t, receipt.GetResponse())
}

func TestRevokeAdmittedIntentRejectsOperationAndJTISubstitution(t *testing.T) {
	f := newRevokeEvidenceRig(t, 2)
	ctx := revokeEvidenceContext(f.ctx, revokeEvidenceGateway, true)
	target := f.users[0]
	repo := f.repo(t, f.runtime)
	writer := pg.NewSessionRevocationsAdapter(f.runtime)
	cutoff := time.Now().UTC().Truncate(time.Microsecond)
	original := domain.SessionRevocation{UserID: target, TokenJTI: "admitted-jti", RevokedAt: cutoff,
		TTLExpiresAt: cutoff.Add(10 * time.Minute), Reason: "admitted command"}
	op, err := operations.NewFromContext(ctx, domain.PrefixOperationIAM, "Revoke",
		&iamv1.RevokeMetadata{UserId: string(target)})
	require.NoError(t, err)
	require.NoError(t, repo.AdmitRevocation(ctx, op, nil, &original, ""))
	current, stop, err := shared.StartOperation(ctx, repo, op.ID)
	require.NoError(t, err)
	defer stop()

	other, err := operations.NewFromContext(ctx, domain.PrefixOperationIAM, "Revoke",
		&iamv1.RevokeMetadata{UserId: string(target)})
	require.NoError(t, err)
	require.NoError(t, repo.AdmitRevocation(ctx, other, nil, &original, ""))
	_, _, err = writer.ExecuteRevocation(current, other.ID, nil, &original, "")
	require.Error(t, err)
	changed := original
	changed.TokenJTI = "substituted-jti"
	require.Error(t, repo.AdmitRevocation(ctx, op, nil, &changed, ""))
	_, _, err = writer.ExecuteRevocation(current, op.ID, nil, &changed, "")
	require.Error(t, err)
	require.Equal(t, revokeEvidenceFacts{}, f.facts(t, ctx, target, original.TokenJTI))
	require.Equal(t, revokeEvidenceFacts{}, f.facts(t, ctx, target, changed.TokenJTI))
	require.False(t, readOperationExecution(t, ctx, f.owner, op.ID).done)
	require.False(t, readOperationExecution(t, ctx, f.owner, other.ID).done)

	meta, response, err := writer.ExecuteRevocation(current, op.ID, nil, &original, "")
	require.NoError(t, err)
	require.NotNil(t, meta)
	require.NotNil(t, response)
	v := f.facts(t, ctx, target, original.TokenJTI)
	require.NotNil(t, v.jtiAt)
	require.Equal(t, 1, v.jtiAudit)
	require.Equal(t, 1, v.jtiRows)
	require.Nil(t, f.facts(t, ctx, target, changed.TokenJTI).jtiAt)
	require.True(t, readOperationExecution(t, ctx, f.owner, op.ID).done)
	require.False(t, readOperationExecution(t, ctx, f.owner, other.ID).done)
}

func TestRevokeReceiptsSurviveALaterRevocationOfTheSameSubjectAndJTI(t *testing.T) {
	f := newRevokeEvidenceRig(t, 1)
	ctx := revokeEvidenceContext(f.ctx, revokeEvidenceGateway, true)
	target := f.users[0]
	early := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Second)
	later := early.Add(time.Second)
	earlyTTL, laterTTL := early.Add(10*time.Minute), early.Add(20*time.Minute)
	firstRequest := &iamv1.RevokeRequest{
		UserId: string(target), TokenJti: "shared-jti", RevokeAllUserTokens: true,
		Reason: "earlier decision", TtlExpiresAt: timestamppb.New(earlyTTL),
	}
	first, err := f.call(ctx, f.handler(t, f.runtime, early), firstRequest)
	require.NoError(t, err)
	requireRevokeEvidenceSuccess(t, f, f.ctx, first, firstRequest, early, 2)

	secondRequest := proto.CloneOf(firstRequest)
	secondRequest.Reason = "later decision"
	secondRequest.TtlExpiresAt = timestamppb.New(laterTTL)
	second, err := f.call(ctx, f.handler(t, f.runtime, later), secondRequest)
	require.NoError(t, err)
	require.True(t, second.GetDone())
	require.NotEqual(t, first.GetId(), second.GetId())

	repo := operations.NewRepo(f.runtime, "kaname")
	original, err := repo.Get(f.ctx, first.GetId())
	require.NoError(t, err)
	require.True(t, proto.Equal(first.GetMetadata(), original.Metadata))
	require.True(t, proto.Equal(first.GetResponse(), original.Response))
	v := f.facts(t, f.ctx, target, firstRequest.TokenJti)
	require.NotNil(t, v.userAt)
	require.NotNil(t, v.mintedAt)
	require.True(t, later.Equal(*v.userAt))
	require.True(t, later.Equal(*v.mintedAt))
	require.NotNil(t, v.ttl)
	require.True(t, laterTTL.Equal(*v.ttl))
	require.Equal(t, 2, v.bulkAudit)
	require.Equal(t, 2, v.jtiAudit)
	var committed iamv1.SessionRevocation
	require.NoError(t, second.GetResponse().UnmarshalTo(&committed))
	require.Equal(t, secondRequest.Reason, committed.GetReason())
	require.NotNil(t, v.jtiAt)
	require.True(t, committed.GetRevokedAt().AsTime().Equal(v.jtiAt.Truncate(time.Second)))
	require.True(t, committed.GetTtlExpiresAt().AsTime().Equal(v.ttl.Truncate(time.Second)))
}
