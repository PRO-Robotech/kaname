// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/multitracer"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	sakeys "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/sa_keys"
	usertokens "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user_tokens"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// The signed command writes the client and audit inside a PL/pgSQL
// exception block. PostgreSQL gives both a subtransaction xmin and releases
// its XID lock before the top-level COMMIT. Bracket that COMMIT on a second
// connection and verify which backend owned the final operation version.
type issuanceCommits struct {
	db        *pgxpool.Pool
	mu        sync.Mutex
	writers   map[uint32]string
	confirmed map[string]int
	err       error
}
type issuanceCommitKey struct{}
type issueCommit struct{ op, client, xid string }

func (c *issuanceCommits) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	c.mu.Lock()
	defer c.mu.Unlock()
	pid := conn.PgConn().PID()
	if strings.Contains(data.SQL, "kaname.record_operation_issuance_v1(") {
		id, _ := data.Args[0].(string)
		c.writers[pid] = id
	}
	id := c.writers[pid]
	if id == "" {
		return ctx
	}
	if strings.EqualFold(strings.TrimSpace(data.SQL), "rollback") {
		delete(c.writers, pid)
	}
	if !strings.EqualFold(strings.TrimSpace(data.SQL), "commit") {
		return ctx
	}
	delete(c.writers, pid)
	// Inspect the admission through the observer. No row written by the
	// effect command may have escaped before this COMMIT.
	var raw []byte
	var m iamv1.IssueUserTokenMetadata
	err := c.db.QueryRow(ctx, `SELECT metadata_data FROM kaname.operations
	   WHERE id=$1 AND NOT done AND execution_token IS NOT NULL AND execution_effect IS NULL`, id).Scan(&raw)
	if err != nil || proto.Unmarshal(raw, &m) != nil || m.KeyId == "" {
		c.err = fmt.Errorf("issued credential already visible or missing pending admission")
		return ctx
	}
	guard := issueCommit{op: id, client: m.KeyId}
	err = c.db.QueryRow(ctx, `SELECT transactionid::text FROM pg_locks
		 WHERE pid=$1 AND locktype='transactionid' AND granted AND mode='ExclusiveLock'
		   AND NOT EXISTS(SELECT FROM ONLY kaname.user_oauth_clients WHERE id=$2)
		   AND NOT EXISTS(SELECT FROM ONLY kaname.audit_outbox WHERE event_type='iam.user_token.issued'
		      AND event_payload->>'resource_id'=$2)`, pid, m.KeyId).Scan(&guard.xid)
	if err != nil {
		c.err = err
		return ctx
	}
	return context.WithValue(ctx, issuanceCommitKey{}, guard)
}

func (c *issuanceCommits) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	guard, ok := ctx.Value(issuanceCommitKey{}).(issueCommit)
	if !ok || data.Err != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var exact bool
	err := c.db.QueryRow(ctx, `SELECT count(*)=1 FROM ONLY kaname.operations o,
		ONLY kaname.user_oauth_clients k, ONLY kaname.audit_outbox a
		WHERE o.id=$1 AND k.id=$2 AND a.event_type='iam.user_token.issued' AND a.event_payload->>'resource_id'=k.id
		  AND o.done AND o.execution_token IS NOT NULL AND o.execution_effect='applied'
		  AND o.execution_review IS NULL AND o.error_code IS NULL AND o.response_data IS NOT NULL
		  AND o.xmin::text=$3 AND k.xmin=a.xmin`, guard.op, guard.client, guard.xid).Scan(&exact)
	if err != nil {
		c.err = err
		return
	}
	if exact {
		c.confirmed[guard.op]++
	}
}

func observeIssuanceCommits(t *testing.T, r protocolRig, seat *pgxpool.Pool) (*pgxpool.Pool, *issuanceCommits) {
	t.Helper()
	watch := &issuanceCommits{db: r.admin, writers: make(map[uint32]string), confirmed: make(map[string]int)}
	cfg := seat.Config()
	cfg.ConnConfig.Tracer = multitracer.New(cfg.ConnConfig.Tracer, watch)
	pool, err := pgxpool.NewWithConfig(r.ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	return pool, watch
}

func (c *issuanceCommits) requireUserIssue(t *testing.T, opID string) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	require.NoError(t, c.err)
	require.Equal(t, 1, c.confirmed[opID], "one observed COMMIT publishes the operation, issued token and audit")
}

func requireCommittedIssue(t *testing.T, r protocolRig, opID, clientID, table string) {
	t.Helper()
	var sameTransaction bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT o.done AND o.execution_token IS NOT NULL
		AND o.execution_effect='applied' AND o.execution_review IS NULL AND o.error_code IS NULL
		AND o.response_data IS NOT NULL AND o.xmin=c.xmin
		FROM ONLY kaname.operations o, ONLY `+pgx.Identifier{"kaname", table}.Sanitize()+` c
		WHERE o.id=$1 AND c.id=$2`, opID, clientID).Scan(&sameTransaction))
	require.True(t, sameTransaction, "public issuance receipt and client must commit together")
}

// OH-14. Check the first commit, both public transports and history. Repeat
// the receipt reads at a second server around cleanup of legacy responses.
func TestOperationTarget_CredentialDelivery(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	rig := protocolRig{ctx: ctx, admin: pool}
	l := operationLoginsWithScope(t, pool, true)
	l.first = operationAssuredLogin(t, l.rig, l.first)
	const sa = "sva00000000000000077"
	_, err := pool.Exec(ctx, "INSERT INTO kaname.service_accounts(id,account_id,name) VALUES ($1,$2,$1)", sa, string(l.a))
	require.NoError(t, err)
	repo, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
	require.NoError(t, err)
	tx := pg.NewPoolTxBeginner(pool)
	audit := pg.NewAuditOutboxEmitter(pool)
	keys := sakeys.NewIssueSAKeyUseCase(pg.NewSAOAuthClientRepo(pool), tx, repo).WithOwnIssuance().WithAuditEmitter(audit)
	tokens := usertokens.NewIssueUserTokenUseCase(pg.NewUserOAuthClientRepo(pool), tx, repo).WithOwnIssuance().WithIssuanceClock(pg.NewSharedClock(pool)).WithAuditEmitter(audit)
	// Even an author who can read the subject cannot retrieve credentials.
	readable := func(_ context.Context, target domain.ResourceRef) (proto.Message, error) {
		switch target {
		case domain.ResourceRef{Type: "iam.user", ID: l.first.ctx.UserID}:
			return &iamv1.User{Id: target.ID}, nil
		case domain.ResourceRef{Type: "iam.serviceAccount", ID: sa}:
			return &iamv1.ServiceAccount{Id: sa, AccountId: string(l.a)}, nil
		}
		return nil, errors.New("unexpected target")
	}
	var issuer *grpc.Server
	conn, front := operationWireReader(t, l, repo.PublicResultReads(readable), func(s *grpc.Server) {
		issuer = s
		iamv1.RegisterSAKeyServiceServer(s, sakeys.NewHandler(keys, nil, nil))
		iamv1.RegisterUserTokenServiceServer(s, usertokens.NewHandler(tokens, nil, nil))
	})
	bearer := "Bearer " + l.first.at.Token
	call := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("authorization", bearer))
	client := operationpb.NewOperationServiceClient(conn)
	login := l.presented(t, l.first)
	request := func(t *testing.T, method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
		req.Header.Set("Authorization", bearer)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		front.ServeHTTP(rec, req)
		return rec
	}
	rest := func(t *testing.T, method, path, body string) *operationpb.Operation {
		t.Helper()
		rec := request(t, method, path, body)
		require.Equal(t, http.StatusOK, rec.Code)
		var out operationpb.Operation
		require.True(t, protojson.Unmarshal(rec.Body.Bytes(), &out) == nil)
		return &out
	}
	type legacyIssuance struct {
		id      string
		receipt *operationpb.Operation
		clean   proto.Message
		body    *anypb.Any
	}
	var saved []legacyIssuance
	for _, target := range []struct{ kind, id string }{
		{"iam.serviceAccount", sa}, {"iam.user", l.first.ctx.UserID},
	} {
		list := shared.NewResourceOperationsUseCase(repo, target.kind, &operationListCheck{})
		for _, kind := range []iamv1.CredentialKind{iamv1.CredentialKind_CREDENTIAL_KIND_KEYPAIR, iamv1.CredentialKind_CREDENTIAL_KIND_SECRET} {
			t.Run(target.kind+"/"+kind.String(), func(t *testing.T) {
				var direct *operationpb.Operation
				var clean proto.Message
				var keyID, clientTable string
				var hasPrivate, hasSecret bool
				if target.kind == "iam.serviceAccount" {
					reply, err := iamv1.NewSAKeyServiceClient(conn).Issue(call, &iamv1.IssueSAKeyRequest{ServiceAccountId: target.id, CredentialKind: kind})
					require.NoError(t, err)
					direct = reply
					var issued iamv1.IssueSAKeyResponse
					require.True(t, direct.GetDone() && direct.GetResponse() != nil && direct.GetResponse().UnmarshalTo(&issued) == nil)
					hasPrivate, hasSecret = issued.PrivateKeyPem != "", issued.Secret != ""
					issued.PrivateKeyPem, issued.Secret = "", ""
					clean = &issued
					keyID, clientTable = issued.GetKeyId(), "service_account_oauth_clients"
				} else {
					direct = rest(t, http.MethodPost, "/iam/v1/users/"+target.id+"/tokens", `{"credentialKind":"`+kind.String()+`"}`)
					var issued iamv1.IssueUserTokenResponse
					require.True(t, direct.GetDone() && direct.GetResponse() != nil && direct.GetResponse().UnmarshalTo(&issued) == nil)
					hasPrivate, hasSecret = issued.PrivateKeyPem != "", issued.Secret != ""
					issued.PrivateKeyPem, issued.Secret = "", ""
					clean = &issued
					keyID, clientTable = issued.GetKeyId(), "user_oauth_clients"
				}
				require.Equal(t, kind == iamv1.CredentialKind_CREDENTIAL_KIND_KEYPAIR, hasPrivate)
				require.Equal(t, kind == iamv1.CredentialKind_CREDENTIAL_KIND_SECRET, hasSecret)
				require.True(t, direct.Metadata == nil && direct.PrincipalId == "" && direct.Description == "")
				require.NotEmpty(t, keyID)
				requireCommittedIssue(t, rig, direct.Id, keyID, clientTable)
				stored, err := repo.Get(ctx, direct.Id)
				require.NoError(t, err)
				require.True(t, stored.Done && stored.Response != nil)
				persisted, err := stored.Response.UnmarshalNew()
				require.NoError(t, err)
				require.True(t, proto.Equal(clean, persisted), "first row must contain exactly the public issuance fields")
				receipt := shared.AuthorReceipt(stored)
				immediate, err := client.Get(call, &operationpb.GetOperationRequest{OperationId: direct.Id})
				require.NoError(t, err)
				require.True(t, proto.Equal(receipt, immediate))
				require.True(t, proto.Equal(receipt, rest(t, http.MethodGet, "/operations/"+direct.Id, "")))
				// A completed issuance cannot be cancelled. Neither transport
				// returns the issued material on the rejection path.
				_, err = client.Cancel(call, &operationpb.CancelOperationRequest{OperationId: direct.Id})
				expected := status.Newf(codes.FailedPrecondition, "operation %s already completed", direct.Id).Proto()
				require.True(t, err != nil && proto.Equal(expected, status.Convert(err).Proto()))
				rejected := request(t, http.MethodPost, "/operations/"+direct.Id+":cancel", "")
				require.Equal(t, http.StatusBadRequest, rejected.Code)
				var refusal rpcstatus.Status
				require.True(t, protojson.Unmarshal(rejected.Body.Bytes(), &refusal) == nil)
				require.True(t, proto.Equal(expected, &refusal))
				rows, _, err := list.Execute(login, target.id, 10, "")
				require.NoError(t, err)
				found := false
				for i := range rows {
					if rows[i].ID != direct.Id {
						continue
					}
					require.False(t, found)
					found = true
					entry := shared.HistoryOperationToProto(&rows[i])
					require.Equal(t, "Issue", entry.Description)
					require.True(t, entry.Metadata == nil && proto.Equal(receipt.GetResponse(), entry.GetResponse()))
				}
				require.True(t, found)

				legacy := proto.Clone(clean)
				switch msg := legacy.(type) {
				case *iamv1.IssueSAKeyResponse:
					msg.PrivateKeyPem, msg.ClientSecret, msg.Secret = "fixture-private", "fixture-client", "fixture-secret"
				case *iamv1.IssueUserTokenResponse:
					msg.PrivateKeyPem, msg.Secret = "fixture-private", "fixture-secret"
				}
				body, err := anypb.New(legacy)
				require.NoError(t, err)
				saved = append(saved, legacyIssuance{id: direct.Id, receipt: receipt, clean: clean, body: body})
			})
		}
	}
	require.Len(t, saved, 4)
	issuer.Stop()
	second, _ := deliveryProtocolRuntime(t, ctx, pool)
	secondRepo, err := pg.NewOperationRepo(second, shared.NewTerminalRefusalRepo(operations.NewRepo(second, "kaname")))
	require.NoError(t, err)
	secondConn, secondFront := operationWireReader(t, l, secondRepo.PublicResultReads(readable), nil)
	secondClient := operationpb.NewOperationServiceClient(secondConn)
	stranger := l.otherPerson(t, "sk7th", 0x728a)
	strangerBearer := "Bearer " + stranger.at.Token
	foreignCall := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("authorization", strangerBearer))

	checkReaders := func() {
		t.Helper()
		for _, row := range saved {
			query := &operationpb.GetOperationRequest{OperationId: row.id}
			reply, err := secondClient.Get(call, query)
			require.NoError(t, err)
			require.True(t, proto.Equal(row.receipt, reply), "author can recover the same receipt at another server")
			reply, err = secondClient.Get(foreignCall, query)
			require.Equal(t, codes.NotFound, status.Code(err))
			require.Nil(t, reply)
			for _, actor := range []struct {
				bearer string
				code   int
			}{{bearer, http.StatusOK}, {strangerBearer, http.StatusNotFound}} {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/operations/"+row.id, nil)
				req.Header.Set("Authorization", actor.bearer)
				resp := httptest.NewRecorder()
				secondFront.ServeHTTP(resp, req)
				require.Equal(t, actor.code, resp.Code)
				if resp.Code == http.StatusOK {
					var wire operationpb.Operation
					require.True(t, protojson.Unmarshal(resp.Body.Bytes(), &wire) == nil)
					require.True(t, proto.Equal(row.receipt, &wire))
				}
			}
		}
	}
	checkReaders()

	for _, row := range saved {
		// Simulate the persisted response of a previous writer after checking
		// the new issuer's first committed, public-only result.
		_, err := pool.Exec(ctx, `UPDATE kaname.operations
			SET response_data=$2, modified_at=statement_timestamp()-interval '25 hours' WHERE id=$1`, row.id, row.body.Value)
		require.NoError(t, err)
	}
	checkReaders()
	targets := saKeySweepTargets(t)
	targets[0].Fields = append(targets[0].Fields, "secret")
	userType, err := anypb.New(&iamv1.IssueUserTokenResponse{})
	require.NoError(t, err)
	targets = append(targets, pg.SecretSweepTarget{ResponseType: userType.TypeUrl, Fields: []string{"private_key_pem", "secret"}})
	sweep, err := pg.NewOpsResponseRedactor(second, "kaname").SweepStrandedSecrets(ctx, pg.SecretSweepSpec{
		Targets: targets, Settled: time.Minute, Limit: 200,
	})
	require.NoError(t, err)
	require.Equal(t, pg.SecretSweepResult{Scanned: 4, Redacted: 4}, sweep)
	checkReaders()
	for _, row := range saved {
		got, err := secondRepo.Get(ctx, row.id)
		require.NoError(t, err)
		body, err := got.Response.UnmarshalNew()
		require.NoError(t, err)
		require.True(t, proto.Equal(row.clean, body), "legacy response retains the exact public fields")
	}
}
