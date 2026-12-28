// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/credsecret"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	internalops "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

type credentialRecoveryRoute struct {
	issuer                                                               func(*testing.T, *pgxpool.Pool, *pgxpool.Pool) credentialRecoveryCall
	table, targetColumn, target, event, auditKey, actor, outsider, admin string
}

func (s credentialRecoveryRoute) saKey() bool { return s.targetColumn == "sva_id" }

func (s credentialRecoveryRoute) admission(t *testing.T, op *operations.Operation) string {
	t.Helper()
	require.Equal(t, s.actor, op.Principal.ID)
	require.Equal(t, s.actor, op.CreatedBy)
	if s.saKey() {
		var m iamv1.IssueSAKeyMetadata
		require.NoError(t, op.Metadata.UnmarshalTo(&m))
		require.Equal(t, s.target, m.GetServiceAccountId())
		require.NotEmpty(t, m.GetKeyId())
		return m.GetKeyId()
	}
	var m iamv1.IssueUserTokenMetadata
	require.NoError(t, op.Metadata.UnmarshalTo(&m))
	require.Equal(t, s.target, m.GetUserId())
	require.NotEmpty(t, m.GetKeyId())
	return m.GetKeyId()
}

func (s credentialRecoveryRoute) inspect(ctx context.Context, db *pgxpool.Pool, key string) (credentialIssueState, error) {
	var state credentialIssueState
	err := db.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM ONLY `+s.table+` WHERE id=$1),
		(SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_type=$3 AND event_payload->>$4=$1),
		coalesce((SELECT encode(secret_hash,'hex')||public_key_pem FROM ONLY `+s.table+` WHERE id=$1),''),
		EXISTS(SELECT FROM ONLY `+s.table+` WHERE id=$1 AND `+s.targetColumn+` IS DISTINCT FROM $2),
		EXISTS(SELECT FROM ONLY kaname.audit_outbox
		       WHERE event_type=$3 AND event_payload->>$4=$1 AND event_payload->>'actor' IS DISTINCT FROM $5)`,
		key, s.target, s.event, s.auditKey, s.actor).Scan(&state.rows, &state.audits, &state.verifier, &state.wrongTarget, &state.wrongActor)
	return state, err
}

type credentialIssueState struct {
	wrongTarget, wrongActor bool
	rows, audits            int
	verifier                string
}

func (s credentialRecoveryRoute) requireState(t *testing.T, r protocolRig, key string, n int) credentialIssueState {
	t.Helper()
	state, err := s.inspect(r.ctx, r.admin, key)
	require.NoError(t, err)
	require.Equal(t, [2]int{n, n}, [2]int{state.rows, state.audits})
	require.Equal(t, n > 0, state.verifier != "")
	require.False(t, state.wrongTarget || state.wrongActor)
	return state
}

func (s credentialRecoveryRoute) requireReceipt(t *testing.T, op *operations.Operation, kind iamv1.CredentialKind) string {
	t.Helper()
	require.True(t, op.Done && op.Error == nil)
	key := s.admission(t, op)
	m := s.unpack(t, op.Response)
	require.Equal(t, [4]string{key, key, key, s.target}, [4]string{m.id, m.client, m.key, m.target})
	require.Equal(t, kind, m.kind)
	require.True(t, m.secret == "" && m.clientSecret == "" && m.privatePEM == "")
	return key
}

type credentialIssueMaterial struct {
	id, target, client, key, secret, clientSecret, privatePEM, publicPEM string
	kind                                                                 iamv1.CredentialKind
}

func (s credentialRecoveryRoute) unpack(t *testing.T, response *anypb.Any) credentialIssueMaterial {
	t.Helper()
	require.NotNil(t, response)
	if s.saKey() {
		var reply iamv1.IssueSAKeyResponse
		require.NoError(t, response.UnmarshalTo(&reply))
		return credentialIssueMaterial{reply.GetKey().GetId(), reply.GetKey().GetSvaId(), reply.GetClientId(), reply.GetKeyId(),
			reply.GetSecret(), reply.GetClientSecret(), reply.GetPrivateKeyPem(), reply.GetPublicKeyPem(), reply.GetKey().GetCredentialKind()}
	}
	var reply iamv1.IssueUserTokenResponse
	require.NoError(t, response.UnmarshalTo(&reply))
	return credentialIssueMaterial{reply.GetToken().GetId(), reply.GetToken().GetUserId(), reply.GetClientId(), reply.GetKeyId(),
		reply.GetSecret(), "", reply.GetPrivateKeyPem(), reply.GetPublicKeyPem(), reply.GetToken().GetCredentialKind()}
}

type credentialIssueBarrier struct {
	id, key string
	done    bool
	state   credentialIssueState
	err     error
}

type credentialIssueCommitTrace struct {
	armed   atomic.Bool
	backend uint32
	opID    string
	before  chan credentialIssueBarrier
	after   chan pgx.TraceQueryEndData
	admin   *pgxpool.Pool
	route   credentialRecoveryRoute
	next    *atomic.Pointer[operationExecutionReplyLoss]
	loss    *operationExecutionReplyLoss
}

func (f *credentialIssueCommitTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, query pgx.TraceQueryStartData) context.Context {
	pid := conn.PgConn().PID()
	if strings.Contains(query.SQL, "kaname.record_operation_issuance_v1(") {
		f.opID, _ = query.Args[0].(string)
		f.backend = pid
	}
	if !strings.EqualFold(query.SQL, "commit") || f.backend != pid {
		return ctx
	}
	first := f.armed.CompareAndSwap(false, true)
	if !first {
		if f.loss == nil {
			// The prepared writer may retry a confirmed rollback. Keep the
			// failure active for the complete retry budget.
			_, _ = conn.PgConn().Exec(ctx, "SELECT 1/0").ReadAll()
		}
		return ctx
	}
	x := credentialIssueBarrier{id: f.opID}
	var data []byte
	x.err = f.admin.QueryRow(ctx, `SELECT done, metadata_data FROM ONLY kaname.operations
		WHERE id=$1 AND execution_token IS NOT NULL AND execution_effect IS NULL`, x.id).Scan(&x.done, &data)
	if x.err == nil && f.route.saKey() {
		var m iamv1.IssueSAKeyMetadata
		x.err = proto.Unmarshal(data, &m)
		x.key = m.GetKeyId()
	} else if x.err == nil {
		var m iamv1.IssueUserTokenMetadata
		x.err = proto.Unmarshal(data, &m)
		x.key = m.GetKeyId()
	}
	if x.err == nil {
		x.state, x.err = f.route.inspect(ctx, f.admin, x.key)
	}
	if f.loss != nil {
		f.next.Store(f.loss)
	} else {
		// Leave this actual transaction in the failed state without altering
		// any protected table or going through the prepared writer's retry.
		// PostgreSQL must answer the subsequent COMMIT with command tag ROLLBACK.
		_, err := conn.PgConn().Exec(ctx, "SELECT 1/0").ReadAll()
		var failure *pgconn.PgError
		if x.err == nil && (!errors.As(err, &failure) || failure.Code != "22012") {
			x.err = errors.New("fixture did not abort its issuance transaction")
		}
	}
	f.before <- x
	return context.WithValue(ctx, credentialIssueCommitKey{}, true)
}

type credentialIssueCommitKey struct{}

func (f *credentialIssueCommitTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, query pgx.TraceQueryEndData) {
	if ctx.Value(credentialIssueCommitKey{}) != nil {
		f.after <- query
	}
}

type credentialRecoveryCall func(context.Context, iamv1.CredentialKind, string) (*operationpb.Operation, error)

func testCredentialCommitRecovery(t *testing.T, r protocolRig, seat *pgxpool.Pool, route credentialRecoveryRoute) {
	t.Helper()
	var version int
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT current_setting('server_version_num')::int`).Scan(&version))
	require.Equal(t, 16, version/10000)
	for _, kind := range []iamv1.CredentialKind{iamv1.CredentialKind_CREDENTIAL_KIND_SECRET, iamv1.CredentialKind_CREDENTIAL_KIND_KEYPAIR} {
		t.Run(kind.String(), func(t *testing.T) {
			for _, mode := range []string{"commit-rollback", "original-rpc", "verification-unavailable", "rpc-stopped", "receipt-substitution", "author-substitution"} {
				t.Run(mode, func(t *testing.T) { runCredentialCommitRecovery(t, r, seat, route, kind, mode) })
			}
		})
	}
}

func runCredentialCommitRecovery(t *testing.T, r protocolRig, baseline *pgxpool.Pool, route credentialRecoveryRoute, kind iamv1.CredentialKind, mode string) {
	t.Helper()
	ctx, end := context.WithTimeout(r.ctx, 20*time.Second)
	defer end()
	var next atomic.Pointer[operationExecutionReplyLoss]
	trace := &credentialIssueCommitTrace{
		before: make(chan credentialIssueBarrier, 1), after: make(chan pgx.TraceQueryEndData, 1), admin: r.admin, next: &next, route: route,
	}
	writerConfig := baseline.Config()
	writerConfig.ConnConfig.Tracer = trace
	if mode != "commit-rollback" {
		trace.loss = &operationExecutionReplyLoss{reached: make(chan struct{}), release: make(chan struct{}), ctx: ctx}
		dial := writerConfig.ConnConfig.DialFunc
		writerConfig.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return operationExecutionFaultConn{Conn: conn, next: &next}, nil
		}
	}
	seat := openSecretSweepReplica(t, writerConfig)
	runtimeConfig := r.runtime.Config()
	var confirmed atomic.Int32
	runtimeConfig.ConnConfig.Tracer = secretSweepTraceFunc(func(_ context.Context, query pgx.TraceQueryStartData) {
		if strings.Contains(query.SQL, "o.response_type=$3 AND p.singleton") {
			confirmed.Add(1)
		}
	})
	runtime := openSecretSweepReplica(t, runtimeConfig)
	reader := operationRecoveryRepo(t, openSecretSweepReplica(t, r.runtime.Config()))
	call := route.issuer(t, runtime, seat)
	caller := declarerCtx(ctx, route.actor)
	if mode == "rpc-stopped" {
		caller = signedUserTestLogin(t, r, operations.Principal{Type: "user", ID: route.actor})
	}
	rpc, stopRPC := context.WithTimeout(caller, 15*time.Second)
	defer stopRPC()
	release := sync.OnceFunc(func() {
		if trace.loss != nil {
			close(trace.loss.release)
		}
	})
	defer release()
	reply := asyncOperationExecution(func() (*operationpb.Operation, error) { return call(rpc, kind, "issue-"+mode) })
	var pre credentialIssueBarrier
	select {
	case pre = <-trace.before:
	case early := <-reply:
		select {
		case pre = <-trace.before:
			buffered := make(chan operationExecutionOutcome[*operationpb.Operation], 1)
			buffered <- early
			reply = buffered
		default:
			require.NoError(t, early.err)
			if early.value.GetError() != nil {
				t.Fatalf("issuer refused before reaching COMMIT (code %d)", early.value.GetError().GetCode())
			}
			t.Fatal("issuer returned before reaching COMMIT")
		}
	case <-ctx.Done():
		t.Fatal("writer did not attempt the issuance COMMIT")
	}
	require.NoError(t, pre.err)
	require.False(t, pre.done)
	require.NotEmpty(t, pre.key)
	require.True(t, pre.state == credentialIssueState{})
	if mode == "commit-rollback" {
		result := awaitOperationExecution(t, ctx, reply)
		commit := <-trace.after
		require.NoError(t, commit.Err)
		require.Equal(t, "ROLLBACK", commit.CommandTag.String())
		require.NoError(t, result.err)
		require.Equal(t, pre.id, result.value.GetId())
		require.True(t, result.value.GetDone() && result.value.GetResponse() == nil)
		require.EqualValues(t, codes.Aborted, result.value.GetError().GetCode())
		failed, err := reader.Get(ctx, pre.id)
		require.NoError(t, err)
		require.True(t, failed.Done && failed.Response == nil)
		require.EqualValues(t, codes.Aborted, failed.Error.GetCode())
		require.Nil(t, readOperationExecution(t, ctx, r.admin, pre.id).effect)
		route.requireState(t, r, pre.key, 0)
		return
	}
	select {
	case <-trace.loss.reached:
	case <-ctx.Done():
		t.Fatal("issuer did not reach the COMMIT reply")
	}
	var receipt *operations.Operation
	require.Eventually(t, func() bool {
		var err error
		receipt, err = reader.Get(ctx, pre.id)
		return err == nil && receipt.Done
	}, 5*time.Second, 10*time.Millisecond)
	require.Equal(t, pre.key, route.requireReceipt(t, receipt, kind))
	initial := route.requireState(t, r, pre.key, 1)

	var hold pgx.Tx
	switch mode {
	case "verification-unavailable":
		var err error
		hold, err = r.admin.Begin(ctx)
		require.NoError(t, err)
		defer func() { _ = hold.Rollback(context.WithoutCancel(ctx)) }()
		_, err = hold.Exec(ctx, `SELECT 1 FROM ONLY kaname.delivery_protocol WHERE singleton FOR UPDATE`)
		require.NoError(t, err)
	case "rpc-stopped":
		stopRPC()
	case "author-substitution":
		_, err := r.admin.Exec(ctx, `UPDATE ONLY kaname.operations SET principal_id=$2 WHERE id=$1`, pre.id, route.outsider)
		require.NoError(t, err)
	case "receipt-substitution":
		swapped := swapIssueReceiptClient(t, route.saKey(), receipt.Response)
		_, err := r.admin.Exec(ctx, `UPDATE ONLY kaname.operations SET response_data=$2 WHERE id=$1`, pre.id, swapped)
		require.NoError(t, err)
	}
	release()
	result := awaitOperationExecution(t, ctx, reply)
	require.Error(t, (<-trace.after).Err)
	if mode == "original-rpc" {
		require.NoError(t, result.err)
		require.Equal(t, pre.id, result.value.GetId())
		route.requireDirect(t, r, kind, pre.key, result.value.GetResponse(), receipt.Response)
	} else {
		require.True(t, result.err != nil || result.value.GetError() != nil)
		require.Nil(t, result.value.GetResponse())
	}
	if hold != nil {
		require.Positive(t, confirmed.Load(), "the original RPC attempted the fenced receipt read")
		require.NoError(t, hold.Rollback(ctx))
	}
	if mode == "author-substitution" {
		_, err := r.admin.Exec(ctx, `UPDATE ONLY kaname.operations SET principal_id=$2 WHERE id=$1`, pre.id, route.actor)
		require.NoError(t, err)
	}
	if mode == "receipt-substitution" {
		_, err := r.admin.Exec(ctx, `UPDATE ONLY kaname.operations SET response_data=$2 WHERE id=$1`, pre.id, receipt.Response.Value)
		require.NoError(t, err)
	}
	if mode == "rpc-stopped" {
		seat.Close()
		runtime.Close()
		reader = operationRecoveryRepo(t, openSecretSweepReplica(t, r.runtime.Config()))
	}
	stayed, err := reader.Get(ctx, receipt.ID)
	require.NoError(t, err)
	require.True(t, proto.Equal(receipt.Response, stayed.Response))
	require.True(t, initial == route.requireState(t, r, pre.key, 1), "credential verifier or audit changed after ambiguity")
	if mode == "rpc-stopped" {
		requireCredentialScopedReaders(t, r, route, reader, caller, stayed)
		requireCredentialAdminHistory(t, r, route, reader, stayed.ID)
	} else {
		requirePublicIssueReads(t, declarerCtx(ctx, route.actor), reader, stayed)
	}
	denied, err := shared.PublicOperationHandler(reader).Get(declarerCtx(ctx, route.outsider), &operationpb.GetOperationRequest{OperationId: receipt.ID})
	require.Equal(t, codes.NotFound, status.Code(err))
	require.Nil(t, denied)
	_, _, err = shared.StartOperation(declarerCtx(ctx, route.actor), reader, receipt.ID)
	require.Equal(t, codes.Unavailable, status.Code(err))
	checkOperationRecovery(t, ctx, reader, kanamepg.OperationRecoveryResult{})
	route.requireState(t, r, pre.key, 1)
}

func swapIssueReceiptClient(t *testing.T, sa bool, receipt *anypb.Any) []byte {
	t.Helper()
	const replacement = "synthetic-other-client"
	if sa {
		var reply iamv1.IssueSAKeyResponse
		require.NoError(t, receipt.UnmarshalTo(&reply))
		reply.ClientId = replacement
		return secretSweepMessage(t, &reply).Value
	}
	var reply iamv1.IssueUserTokenResponse
	require.NoError(t, receipt.UnmarshalTo(&reply))
	reply.ClientId = replacement
	return secretSweepMessage(t, &reply).Value
}

func (s credentialRecoveryRoute) requireDirect(t *testing.T, r protocolRig, kind iamv1.CredentialKind, id string, direct, receipt *anypb.Any) {
	t.Helper()
	shown, stored := s.unpack(t, direct), s.unpack(t, receipt)
	const secret = iamv1.CredentialKind_CREDENTIAL_KIND_SECRET
	require.True(t, (kind == secret) == (shown.secret != ""))
	require.True(t, (kind != secret) == (shown.privatePEM != ""))
	var hash []byte
	var public string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT secret_hash,public_key_pem FROM ONLY `+s.table+` WHERE id=$1`, id).Scan(&hash, &public))
	if kind == secret {
		parts, err := credsecret.Parse(shown.secret)
		require.NoError(t, err)
		require.Equal(t, id, parts.CredentialID)
		require.True(t, public == "" && credsecret.Verify(id, parts.SecretPart, hash))
	} else {
		block, _ := pem.Decode([]byte(shown.privatePEM))
		require.True(t, block != nil)
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		require.True(t, err == nil)
		private, ok := parsed.(*ecdsa.PrivateKey)
		require.True(t, ok)
		key, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
		require.NoError(t, err)
		require.True(t, len(hash) == 0 && public == string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: key})))
	}
	for _, material := range []string{shown.secret, shown.clientSecret, shown.privatePEM} {
		if material == "" {
			continue
		}
		var leaked bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT EXISTS(
			SELECT FROM ONLY kaname.operations WHERE position(convert_to($2,'UTF8') IN response_data)>0
			OR position(convert_to($2,'UTF8') IN metadata_data)>0 OR position($2 IN coalesce(error_message,''))>0
			UNION ALL SELECT FROM ONLY kaname.audit_outbox
			WHERE event_type=$3 AND event_payload->>$4=$1 AND position(to_jsonb($2::text)::text IN event_payload::text)>0)`,
			id, material, s.event, s.auditKey).Scan(&leaked))
		require.False(t, leaked, "closed material appeared in durable operation or audit")
	}
	shown.secret, shown.clientSecret, shown.privatePEM = "", "", ""
	require.True(t, shown == stored, "direct issuance public fields differ from the durable receipt")
}

// Independent admissions of the same request body serialize the charge at
// the target's actual ceiling. They still allocate two operation and key IDs.
func testCredentialIssueQuota(t *testing.T, r protocolRig, seat *pgxpool.Pool, route credentialRecoveryRoute, quota string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(declarerCtx(r.ctx, route.actor), 20*time.Second)
	defer cancel()
	replica := openSecretSweepReplica(t, r.runtime.Config())
	secondSeat := openSecretSweepReplica(t, seat.Config())
	calls := []credentialRecoveryCall{route.issuer(t, r.runtime, seat), route.issuer(t, replica, secondSeat)}
	observer := operationRecoveryRepo(t, replica)
	kind := iamv1.CredentialKind_CREDENTIAL_KIND_SECRET
	var baseline int64
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT limit_value FROM kaname.own_ceilings WHERE kind=$1`, quota).Scan(&baseline))
	t.Cleanup(func() { setCredLimit(t, r.ctx, r.admin, quota, baseline) })
	for _, slots := range []int{2, 1} {
		var used int64
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT used FROM kaname.project_resource_quotas WHERE carrier_id=$1 AND kind=$2`, route.target, quota).Scan(&used))
		setCredLimit(t, ctx, r.admin, quota, used+int64(slots))
		fire := make(chan struct{})
		out := make([]<-chan operationExecutionOutcome[*operationpb.Operation], 0, len(calls))
		for _, call := range calls {
			out = append(out, asyncOperationExecution(func() (*operationpb.Operation, error) {
				<-fire
				return call(ctx, kind, "shared-ceiling")
			}))
		}
		close(fire)
		success := 0
		id, key := make([]string, 0, 2), make([]string, 0, 2)
		for _, pending := range out {
			result := awaitOperationExecution(t, ctx, pending)
			require.NoError(t, result.err)
			saved := awaitOperation(t, ctx, observer, result.value.GetId())
			client := route.admission(t, saved)
			id, key = append(id, saved.ID), append(key, client)
			if saved.Error == nil {
				success++
				require.Equal(t, client, route.requireReceipt(t, saved, kind))
				route.requireState(t, r, client, 1)
				continue
			}
			require.Nil(t, result.value.GetResponse())
			require.Nil(t, saved.Response)
			require.Equal(t, codes.ResourceExhausted, status.FromProto(saved.Error).Code())
			var reason string
			for _, detail := range status.FromProto(saved.Error).Details() {
				if info, ok := detail.(*errdetails.ErrorInfo); ok {
					reason = info.GetReason()
				}
			}
			require.Equal(t, "QUOTA_EXCEEDED", reason)
			route.requireState(t, r, client, 0)
		}
		require.NotEqual(t, id[0], id[1])
		require.NotEqual(t, key[0], key[1])
		require.Equal(t, slots, success)
	}
}

func testCredentialAdmissionSubstitutions(t *testing.T, r protocolRig, route credentialRecoveryRoute) {
	t.Helper()
	first := operationRecoveryRepo(t, r.runtime)
	second := operationRecoveryRepo(t, openSecretSweepReplica(t, r.runtime.Config()))
	ctx := declarerCtx(r.ctx, route.actor)
	metadata := func(target, key, account string) proto.Message {
		if route.saKey() {
			return &iamv1.IssueSAKeyMetadata{ServiceAccountId: target, KeyId: key, AccountId: account}
		}
		return &iamv1.IssueUserTokenMetadata{UserId: target, KeyId: key, AccountId: account}
	}
	prefix := domain.PrefixUserOAuthClient
	if route.saKey() {
		prefix = domain.PrefixSAOAuthClient
	}
	key, otherKey := ids.NewID(prefix), ids.NewID(prefix)
	original := operationFor(t, ctx, metadata(route.target, key, r.a))
	alternative := operationFor(t, ctx, metadata(route.target, otherKey, r.a))
	require.NoError(t, first.Create(ctx, original))
	require.NoError(t, second.Create(ctx, alternative))
	for _, mode := range []string{"admission", "target", "key", "account", "author"} {
		t.Run(mode, func(t *testing.T) {
			caller, swapped := ctx, original
			switch mode {
			case "admission":
				swapped.ID = alternative.ID
			case "target":
				target := route.outsider
				if route.saKey() {
					target = ids.NewID(domain.PrefixServiceAccount)
				}
				swapped.Metadata = secretSweepMessage(t, metadata(target, key, r.a))
			case "key":
				swapped.Metadata = alternative.Metadata
			case "account":
				swapped.Metadata = secretSweepMessage(t, metadata(route.target, key, r.b))
			case "author":
				caller = declarerCtx(r.ctx, route.outsider)
			}
			err := shared.RunCredentialIssue(caller, second, &swapped, func(context.Context) (proto.Message, error) {
				t.Error("substituted admission reached issuance")
				return nil, status.Error(codes.Internal, "synthetic issuance was called")
			})
			require.Equal(t, codes.Unavailable, status.Code(err))
		})
	}
	ctxAttempt, stop, err := shared.StartOperation(ctx, first, original.ID)
	require.NoError(t, err)
	defer stop()
	if _, ok := shared.OperationExecutionFromContext(ctxAttempt); !ok {
		t.Fatal("the first replica did not take the execution attempt")
	}
	_, _, err = shared.StartOperation(ctx, second, original.ID)
	require.Equal(t, codes.Unavailable, status.Code(err))
	for _, id := range []string{original.ID, alternative.ID} {
		expireOperationRecovery(t, r.ctx, r.admin, id, "")
	}
	for range 2 {
		checkOperationRecovery(t, r.ctx, second, kanamepg.OperationRecoveryResult{Outcome: kanamepg.OperationRecoveryInterrupted})
	}
	require.ErrorIs(t, first.Cancel(ctx, original.ID), operations.ErrAlreadyDone)
	route.requireState(t, r, key, 0)
	route.requireState(t, r, otherKey, 0)
}

func requireCredentialScopedReaders(t *testing.T, r protocolRig, route credentialRecoveryRoute, ops *kanamepg.OperationRepo, caller context.Context, saved *operations.Operation) {
	t.Helper()
	// The deployed resource reader may grant subsequent access to the parent,
	// but its API type is different from the one-time issuance reply.
	allowedReader := ops.PublicResultReads(func(_ context.Context, ref domain.ResourceRef) (proto.Message, error) {
		require.Equal(t, route.target, ref.ID)
		if route.saKey() {
			return &iamv1.ServiceAccount{Id: ref.ID}, nil
		}
		return &iamv1.User{Id: ref.ID}, nil
	})
	lostAccess := ops.PublicResultReads(func(context.Context, domain.ResourceRef) (proto.Message, error) {
		return nil, status.Error(codes.PermissionDenied, "synthetic access withdrawal")
	})
	outsider := signedUserTestLogin(t, r, operations.Principal{Type: "user", ID: route.outsider})
	for _, reader := range []operations.Repo{allowedReader, lostAccess} {
		req := &operationpb.GetOperationRequest{OperationId: saved.ID}
		got, err := shared.PublicOperationHandler(reader).Get(caller, req)
		require.NoError(t, err)
		require.Equal(t, saved.ID, got.GetId())
		require.True(t, got.GetDone() && got.GetError() == nil)
		require.Equal(t, "type.googleapis.com/google.protobuf.Empty", got.GetResponse().GetTypeUrl())
		require.Empty(t, got.GetResponse().GetValue())
		denied, err := shared.PublicOperationHandler(reader).Get(outsider, req)
		require.Equal(t, codes.NotFound, status.Code(err))
		require.Nil(t, denied)
	}
	_, err := shared.PublicOperationHandler(allowedReader).Cancel(caller, &operationpb.CancelOperationRequest{OperationId: saved.ID})
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
}

func testCredentialIssueLosesFence(t *testing.T, r protocolRig, seat *pgxpool.Pool, route credentialRecoveryRoute, cancelWins bool) {
	t.Helper()
	cfg := seat.Config()
	reached, release := make(chan string, 1), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	cfg.ConnConfig.Tracer = secretSweepTraceFunc(func(ctx context.Context, query pgx.TraceQueryStartData) {
		if !strings.Contains(query.SQL, "kaname.record_operation_issuance_v1(") {
			return
		}
		id, _ := query.Args[0].(string)
		reached <- id
		select {
		case <-release:
		case <-ctx.Done():
		}
	})
	call := route.issuer(t, r.runtime, openSecretSweepReplica(t, cfg))
	observer := operationRecoveryRepo(t, openSecretSweepReplica(t, r.runtime.Config()))
	caller := signedUserTestLogin(t, r, operations.Principal{Type: "user", ID: route.actor})
	ctx, cancel := context.WithTimeout(caller, 10*time.Second)
	defer cancel()
	reply := asyncOperationExecution(func() (*operationpb.Operation, error) {
		return call(ctx, iamv1.CredentialKind_CREDENTIAL_KIND_SECRET, "issue-fenced")
	})
	var id string
	select {
	case id = <-reached:
	case result := <-reply:
		require.NoError(t, result.err)
		t.Fatalf("writer returned before its final fence (code %d)", result.value.GetError().GetCode())
	case <-ctx.Done():
		t.Fatal("writer did not arrive at its final fence")
	}
	pending, err := observer.Get(ctx, id)
	require.NoError(t, err)
	require.False(t, pending.Done)
	key := route.admission(t, pending)
	route.requireState(t, r, key, 0)
	_, _, err = shared.StartOperation(ctx, observer, id)
	require.Equal(t, codes.Unavailable, status.Code(err))
	want := codes.Canceled
	if cancelWins {
		h := shared.PublicOperationHandler(observer.PublicReads())
		for range 2 {
			answer, err := h.Cancel(ctx, &operationpb.CancelOperationRequest{OperationId: id})
			require.NoError(t, err)
			require.Equal(t, id, answer.GetId())
			require.EqualValues(t, want, answer.GetError().GetCode())
		}
	} else {
		want = codes.Internal
		_, err = r.admin.Exec(ctx, `UPDATE ONLY kaname.operations
		    SET execution_started_at=clock_timestamp()-interval '60 seconds',execution_due_at=clock_timestamp()-interval '1 second'
		    WHERE id=$1 AND execution_token IS NOT NULL AND NOT done`, id)
		require.NoError(t, err)
		checkOperationRecovery(t, ctx, observer, kanamepg.OperationRecoveryResult{Outcome: kanamepg.OperationRecoveryInterrupted})
	}
	unblock()
	result := awaitOperationExecution(t, ctx, reply)
	require.Nil(t, result.value.GetResponse())
	failed, err := observer.Get(ctx, id)
	require.NoError(t, err)
	require.True(t, failed.Done)
	require.Nil(t, failed.Response)
	require.EqualValues(t, want, failed.Error.GetCode())
	route.requireState(t, r, key, 0)
}

func seedCredentialHistoryAdmin(t *testing.T, r protocolRig) string {
	t.Helper()
	admin := string(mustSeedUser(t, r.ctx, r.admin, "issue-history-admin"))
	tx, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(context.WithoutCancel(r.ctx)) }()
	_, err = tx.Exec(r.ctx, `UPDATE ONLY kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, admin)
	require.NoError(t, err)
	_, granted, err := kanamepg.NewClusterAdminGrantWriter(r.admin).Grant(r.ctx, tx,
		domain.GrantSubjectTypeUser, domain.SubjectID(admin), admin)
	require.NoError(t, err)
	require.True(t, granted)
	require.NoError(t, kanamepg.NewFGAOutboxEmitter().EmitWriteTx(r.ctx, tx, fgaTuplesGrantSystemAdmin(admin)))
	require.NoError(t, tx.Commit(r.ctx))
	return admin
}

func requireCredentialAdminHistory(t *testing.T, r protocolRig, route credentialRecoveryRoute, ops *kanamepg.OperationRepo, id string) {
	t.Helper()
	checker := authzcascade.WrapAdmitted(relverdict.NewAsker(r.runtime), personmarks.New(r.runtime))
	history := internalops.NewHandler(internalops.NewListIamOperationsUseCase(ops).WithAdminChecker(checker))
	request := &iamv1.ListIamOperationsRequest{PageSize: 100}
	ctx := signedUserTestLogin(t, r, operations.Principal{Type: "user", ID: route.admin})
	page, err := history.ListIamOperations(ctx, request)
	require.NoError(t, err)
	var receipt *operationpb.Operation
	for _, op := range page.GetOperations() {
		if op.GetId() == id {
			receipt = op
			break
		}
	}
	require.NotNil(t, receipt)
	require.True(t, receipt.GetDone() && receipt.GetError() == nil)
	require.Equal(t, "type.googleapis.com/google.protobuf.Empty", receipt.GetResponse().GetTypeUrl())
	require.Empty(t, receipt.GetResponse().GetValue())
	outsider := signedUserTestLogin(t, r, operations.Principal{Type: "user", ID: route.outsider})
	denied, err := history.ListIamOperations(outsider, request)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.Nil(t, denied)
}
