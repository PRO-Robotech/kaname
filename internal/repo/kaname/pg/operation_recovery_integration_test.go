// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

func operationRecoveryRepo(t *testing.T, pool *pgxpool.Pool) *pg.OperationRepo {
	t.Helper()
	repo, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
	require.NoError(t, err)
	return repo
}

func setOperationRecoveryGate(t *testing.T, ctx context.Context, owner *pgxpool.Pool, pending bool) {
	t.Helper()
	tag, err := owner.Exec(ctx, `UPDATE ONLY kaname.delivery_protocol
		SET response_review_pending=$1, operation_approved_epoch=CASE WHEN NOT $1 THEN operation_epoch END,
			operation_attachment=coalesce(operation_attachment,repeat('a',64)) WHERE singleton`, pending)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
}

func insertOperationRecovery(t *testing.T, ctx context.Context, owner *pgxpool.Pool, id string, metadata *anypb.Any) {
	t.Helper()
	_, err := owner.Exec(ctx, `INSERT INTO kaname.operations (id,description,metadata_type,metadata_data)
		VALUES ($1,'synthetic recovery fixture',nullif($2,''),$3)`, id, metadata.GetTypeUrl(), metadata.GetValue())
	require.NoError(t, err)
}

func expireOperationRecovery(t *testing.T, ctx context.Context, owner *pgxpool.Pool, id, effect string) {
	t.Helper()
	tag, err := owner.Exec(ctx, `UPDATE ONLY kaname.operations SET execution_due_at=clock_timestamp()-interval '1 second',
		execution_token=CASE WHEN $2<>'' THEN gen_random_uuid() END,
		execution_started_at=CASE WHEN $2<>'' THEN clock_timestamp()-interval '20 seconds' END,
		execution_effect=nullif($2,'') WHERE id=$1 AND execution_due_at IS NOT NULL`, id, effect)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected(), "fixture must have a protected admission")
}

func checkOperationRecovery(t *testing.T, ctx context.Context, repo *pg.OperationRepo, want pg.OperationRecoveryResult) {
	t.Helper()
	got, err := repo.RecoverOperation(ctx)
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func checkOperationRecoveryRow(t *testing.T, ctx context.Context, owner *pgxpool.Pool, id string, done bool, review string, code codes.Code, message string) {
	t.Helper()
	var actualDone, noPayload bool
	var actualReview, actualMessage string
	var actualCode *int32
	require.NoError(t, owner.QueryRow(ctx, `SELECT done,coalesce(execution_review,''),error_code,coalesce(error_message,''),
		response_type IS NULL AND response_data IS NULL AND error_details IS NULL FROM ONLY kaname.operations WHERE id=$1`, id).
		Scan(&actualDone, &actualReview, &actualCode, &actualMessage, &noPayload))
	require.Equal(t, done, actualDone, id)
	require.Equal(t, review, actualReview, id)
	require.Equal(t, message, actualMessage, id)
	if code == codes.OK {
		require.Nil(t, actualCode, id)
	} else {
		require.NotNil(t, actualCode, id)
		require.Equal(t, int32(code), *actualCode, id)
	}
	require.True(t, noPayload, id)
}

func TestOperationRecovery_OutcomeAndQueueProgress(t *testing.T) {
	ctx, owner, runtime := secretSweepDatabase(t)
	var version int
	require.NoError(t, runtime.QueryRow(ctx, `SELECT current_setting('server_version_num')::int`).Scan(&version))
	require.Equal(t, 16, version/10000)
	cfg := runtime.Config()
	var claimSQL string
	var claimArgs []any
	cfg.ConnConfig.Tracer = secretSweepTraceFunc(func(_ context.Context, data pgx.TraceQueryStartData) {
		if strings.Contains(data.SQL, "FOR NO KEY UPDATE SKIP LOCKED") {
			claimSQL = data.SQL
			claimArgs = append([]any(nil), data.Args...)
		}
	})
	replica := openSecretSweepReplica(t, cfg)
	repo := operationRecoveryRepo(t, replica)
	known := secretSweepMessage(t, &iamv1.BlockUserMetadata{UserId: "fixture-user"})

	setOperationRecoveryGate(t, ctx, owner, false)
	const count = 105
	tag, err := owner.Exec(ctx, `INSERT INTO kaname.operations (id,description,metadata_type,metadata_data)
		SELECT 'aa-recovery-old-'||lpad(i::text,3,'0'),'unknown legacy metadata','type.googleapis.com/kaname.test.FutureMetadata',''::bytea
		FROM generate_series(1,$1::int) i`, count)
	require.NoError(t, err)
	require.EqualValues(t, count, tag.RowsAffected())
	insertOperationRecovery(t, ctx, owner, "aa-recovery-legacy", known)
	// Simulate the NULL deadline retained by Up for earlier admissions.
	tag, err = owner.Exec(ctx, `UPDATE ONLY kaname.operations SET execution_due_at=NULL,execution_instance=NULL,execution_epoch=NULL
		WHERE id LIKE 'aa-recovery-old-%' OR id='aa-recovery-legacy'`)
	require.NoError(t, err)
	require.EqualValues(t, count+1, tag.RowsAffected())
	setOperationRecoveryGate(t, ctx, owner, true)
	checkOperationRecovery(t, ctx, repo, pg.OperationRecoveryResult{})
	setOperationRecoveryGate(t, ctx, owner, false)

	_, err = owner.Exec(ctx, `INSERT INTO kaname.operations (id,description,done)
		SELECT 'aa-recovery-history-'||i,'synthetic operation history',true FROM generate_series(1,4000) i`)
	require.NoError(t, err)
	_, err = owner.Exec(ctx, `ANALYZE kaname.operations`)
	require.NoError(t, err)
	require.NotEmpty(t, claimSQL)
	var plan string
	require.NoError(t, replica.QueryRow(ctx, `EXPLAIN (FORMAT JSON) `+claimSQL, claimArgs...).Scan(&plan))
	require.Equal(t, 2, strings.Count(plan, `"Index Name": "operations_pending_execution"`), plan)

	insertOperationRecovery(t, ctx, owner, "aa-recovery-future", known)
	insertOperationRecovery(t, ctx, owner, "aa-recovery-poison", &anypb.Any{TypeUrl: known.TypeUrl, Value: []byte{0x0a, 0xff}})
	expireOperationRecovery(t, ctx, owner, "aa-recovery-poison", "applied")
	insertOperationRecovery(t, ctx, owner, "aa-recovery-expired", known)
	expireOperationRecovery(t, ctx, owner, "aa-recovery-expired", "")
	checkOperationRecovery(t, ctx, repo, pg.OperationRecoveryResult{Outcome: pg.OperationRecoveryReview, ReviewReason: "legacy"})
	checkOperationRecoveryRow(t, ctx, owner, "aa-recovery-legacy", false, "legacy", codes.OK, "")
	for i := 1; i <= count; i++ {
		checkOperationRecovery(t, ctx, repo, pg.OperationRecoveryResult{Outcome: pg.OperationRecoveryReview, ReviewReason: "unknown"})
		checkOperationRecoveryRow(t, ctx, owner, fmt.Sprintf("aa-recovery-old-%03d", i), false, "unknown", codes.OK, "")
	}
	checkOperationRecovery(t, ctx, repo, pg.OperationRecoveryResult{Outcome: pg.OperationRecoveryReview, ReviewReason: "unreadable"})
	checkOperationRecoveryRow(t, ctx, owner, "aa-recovery-poison", false, "unreadable", codes.OK, "")
	checkOperationRecovery(t, ctx, repo, pg.OperationRecoveryResult{Outcome: pg.OperationRecoveryInterrupted})
	checkOperationRecoveryRow(t, ctx, owner, "aa-recovery-expired", true, "", codes.Internal, "operation interrupted before completion")
	checkOperationRecovery(t, ctx, repo, pg.OperationRecoveryResult{})
	checkOperationRecoveryRow(t, ctx, owner, "aa-recovery-future", false, "", codes.OK, "")

	applied := secretSweepMessage(t, &iamv1.IssueSAKeyMetadata{ServiceAccountId: "fixture-service-account", KeyId: "fixture-key"})
	partial := secretSweepMessage(t, &iamv1.RevokeMetadata{UserId: "fixture-user"})
	unknownField := &iamv1.BlockUserMetadata{UserId: "fixture-user"}
	unknownField.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1))
	unknownURL := &anypb.Any{TypeUrl: "type.invalid/kaname.cloud.iam.v1.BlockUserMetadata", Value: known.Value}

	for _, tc := range []struct {
		id       string
		metadata *anypb.Any
		effect   string
		outcome  pg.OperationRecoveryOutcome
		review   string
		code     codes.Code
		message  string
	}{
		{"applied", applied, "applied", pg.OperationRecoveryApplied, "", codes.OK, ""},
		{"cutoff", partial, "cutoff", pg.OperationRecoveryPartial, "", codes.Unavailable, "operation interrupted after applying revocation cutoff"},
		{"bad-cutoff", known, "cutoff", pg.OperationRecoveryReview, "conflict", codes.OK, ""},
		{"missing-target", secretSweepMessage(t, &iamv1.BlockUserMetadata{}), "applied", pg.OperationRecoveryReview, "unreadable", codes.OK, ""},
		{"jti-only", secretSweepMessage(t, &iamv1.RevokeMetadata{}), "applied", pg.OperationRecoveryApplied, "", codes.OK, ""},
		{"unknown-field", secretSweepMessage(t, unknownField), "applied", pg.OperationRecoveryReview, "unreadable", codes.OK, ""},
		{"unreviewed-url", unknownURL, "applied", pg.OperationRecoveryReview, "unknown", codes.OK, ""},
	} {
		t.Run(tc.id, func(t *testing.T) {
			id := "aa-recovery-" + tc.id
			insertOperationRecovery(t, ctx, owner, id, tc.metadata)
			expireOperationRecovery(t, ctx, owner, id, tc.effect)
			checkOperationRecovery(t, ctx, repo, pg.OperationRecoveryResult{Outcome: tc.outcome, ReviewReason: tc.review})
			checkOperationRecoveryRow(t, ctx, owner, id, tc.review == "", tc.review, tc.code, tc.message)
			checkOperationRecovery(t, ctx, repo, pg.OperationRecoveryResult{})
		})
	}
	require.Zero(t, replica.Stat().AcquiredConns())
	require.NoError(t, replica.Ping(ctx))
}

func TestOperationRecovery_PermanentRowFailureDoesNotStarveTheQueue(t *testing.T) {
	ctx, owner, runtime := secretSweepDatabase(t)
	setOperationRecoveryGate(t, ctx, owner, false)
	cfg := runtime.Config()
	cfg.MaxConns = 1
	replica := openSecretSweepReplica(t, cfg)
	repo := operationRecoveryRepo(t, replica)
	known := secretSweepMessage(t, &iamv1.BlockUserMetadata{UserId: "fixture-user"})
	const poisoned = "aa-00-unwritable"
	const committed = "aa-01-deferred"
	const healthy = "aa-02-healthy"
	for _, id := range []string{poisoned, committed, healthy} {
		insertOperationRecovery(t, ctx, owner, id, known)
		expireOperationRecovery(t, ctx, owner, id, "")
	}
	// One row refuses every UPDATE. A second row fails only at COMMIT.
	// Both active operations have the same deadline to exercise the ID tie.
	_, err := owner.Exec(ctx, `
	    INSERT INTO kaname.operations(id,description,metadata_type,metadata_data)
	        SELECT 'aa-10-future-'||i, 'unknown legacy metadata','type.googleapis.com/kaname.test.FutureMetadata',''::bytea
	        FROM generate_series(1,105) AS i;
	    UPDATE ONLY kaname.operations SET execution_due_at=NULL,execution_instance=NULL,execution_epoch=NULL
	        WHERE id='aa-00-unwritable' OR id LIKE 'aa-10-future-%';
	    UPDATE ONLY kaname.operations SET execution_due_at=statement_timestamp()-interval '5 seconds'
	        WHERE id IN ('aa-01-deferred','aa-02-healthy');
	    CREATE FUNCTION kaname.refuse_recovery_fixture() RETURNS trigger LANGUAGE plpgsql AS $body$
	    BEGIN RAISE EXCEPTION 'fixture operation could not be changed' USING ERRCODE='23514'; END $body$;
	    CREATE TRIGGER refuse_recovery_now BEFORE UPDATE ON kaname.operations FOR EACH ROW
	        WHEN (OLD.id='aa-00-unwritable') EXECUTE FUNCTION kaname.refuse_recovery_fixture();
	    CREATE CONSTRAINT TRIGGER refuse_recovery_commit AFTER UPDATE ON kaname.operations
	        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (OLD.id='aa-01-deferred')
	        EXECUTE FUNCTION kaname.refuse_recovery_fixture()`)
	require.NoError(t, err)
	refusal := func(id string) {
		t.Helper()
		result, err := repo.RecoverOperation(ctx)
		require.Zero(t, result)
		var db *pgconn.PgError
		require.ErrorAs(t, err, &db)
		require.Equal(t, "23514", db.Code)
		require.ErrorIs(t, err, pg.ErrOperationRecoveryRow)
		checkOperationRecoveryRow(t, ctx, owner, id, false, "", codes.OK, "")
		require.Zero(t, replica.Stat().AcquiredConns())
		require.NoError(t, replica.Ping(ctx))
	}
	refusal(poisoned)
	for range 105 {
		checkOperationRecovery(t, ctx, repo, pg.OperationRecoveryResult{Outcome: pg.OperationRecoveryReview, ReviewReason: "unknown"})
	}
	refusal(committed)
	// The next key sits after two permanent rejections. A busy protocol
	// must neither rewind to the first rejection nor skip the healthy key.
	gate, err := owner.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = gate.Rollback(context.WithoutCancel(ctx)) }()
	_, err = gate.Exec(ctx, `SELECT FROM kaname.delivery_protocol WHERE singleton FOR UPDATE`)
	require.NoError(t, err)
	for range 2 {
		checkOperationRecovery(t, ctx, repo, pg.OperationRecoveryResult{Outcome: pg.OperationRecoveryProtocolUnavailable})
		require.Zero(t, replica.Stat().AcquiredConns())
		require.NoError(t, replica.Ping(ctx))
	}
	var stillPending bool
	require.NoError(t, gate.QueryRow(ctx, `
	    SELECT NOT done AND execution_review IS NULL
	    FROM ONLY kaname.operations WHERE id=$1 FOR UPDATE NOWAIT`, healthy).Scan(&stillPending))
	require.True(t, stillPending)
	require.NoError(t, gate.Rollback(ctx))
	interrupted := pg.OperationRecoveryResult{Outcome: pg.OperationRecoveryInterrupted}
	checkOperationRecovery(t, ctx, repo, interrupted)
	checkOperationRecoveryRow(t, ctx, owner, healthy, true, "", codes.Internal, "operation interrupted before completion")
	checkOperationRecovery(t, ctx, repo, pg.OperationRecoveryResult{})
	// The next poll revisits both failures. Neither has a false receipt.
	refusal(poisoned)
	refusal(committed)
	checkOperationRecovery(t, ctx, repo, pg.OperationRecoveryResult{})
	_, err = owner.Exec(ctx, `DROP TRIGGER refuse_recovery_now ON kaname.operations;
	    DROP TRIGGER refuse_recovery_commit ON kaname.operations; DROP FUNCTION kaname.refuse_recovery_fixture()`)
	require.NoError(t, err)
	checkOperationRecovery(t, ctx, repo, pg.OperationRecoveryResult{Outcome: pg.OperationRecoveryReview, ReviewReason: "legacy"})
	checkOperationRecovery(t, ctx, repo, interrupted)
	checkOperationRecovery(t, ctx, repo, pg.OperationRecoveryResult{})
	require.Zero(t, replica.Stat().AcquiredConns())
}

func TestOperationRecovery_LegacyCreationWitness(t *testing.T) {
	ctx, owner, runtime := secretSweepDatabase(t)
	setOperationRecoveryGate(t, ctx, owner, false)
	logins := twoOperationLogins(t, owner)
	login := logins.presented(t, logins.first)
	admitter := operationRecoveryRepo(t, owner)
	const project = "prj00000000000000128"
	metadata := &iamv1.CreateProjectMetadata{ProjectId: project, AccountId: string(logins.a)}
	admit := func() (operations.Operation, context.Context) {
		cmd := operationFor(t, login, metadata)
		attach, err := shared.AdmitResourceCreation(login, admitter, cmd)
		require.NoError(t, err)
		return cmd, attach(operations.WithPrincipal(ctx, cmd.Principal))
	}
	confirmed, writerCtx := admit()
	unconfirmed, _ := admit()
	tag, err := owner.Exec(ctx, `UPDATE ONLY kaname.operations SET execution_due_at=NULL,execution_instance=NULL,execution_epoch=NULL
		WHERE id=ANY($1)`, []string{confirmed.ID, unconfirmed.ID})
	require.NoError(t, err)
	require.EqualValues(t, 2, tag.RowsAffected())
	insert := func(ctx context.Context) {
		t.Helper()
		writer, err := pg.New(owner, nil).Writer(ctx)
		require.NoError(t, err)
		defer func() { _ = writer.Rollback(ctx) }()
		_, err = writer.ProjectsW().Insert(ctx, domain.Project{ID: project, AccountID: logins.a, Name: "synthetic-recovery-project"})
		require.NoError(t, err)
		require.NoError(t, writer.Commit(ctx))
	}
	insert(writerCtx)
	_, err = owner.Exec(ctx, `DELETE FROM kaname.projects WHERE id=$1`, project)
	require.NoError(t, err)
	insert(ctx) // An independent creation reuses the proposed ID.
	setOperationRecoveryGate(t, ctx, owner, false)

	repo := operationRecoveryRepo(t, openSecretSweepReplica(t, runtime.Config()))
	outcomes := map[pg.OperationRecoveryOutcome]int{}
	for range 2 {
		result, err := repo.RecoverOperation(ctx)
		require.NoError(t, err)
		outcomes[result.Outcome]++
	}
	require.Equal(t, map[pg.OperationRecoveryOutcome]int{pg.OperationRecoveryApplied: 1, pg.OperationRecoveryReview: 1}, outcomes)
	checkOperationRecoveryRow(t, ctx, owner, confirmed.ID, true, "", codes.OK, "")
	checkOperationRecoveryRow(t, ctx, owner, unconfirmed.ID, false, "legacy", codes.OK, "")
	checkOperationRecovery(t, ctx, repo, pg.OperationRecoveryResult{})
}

type operationRecoveryAttempt struct {
	result pg.OperationRecoveryResult
	err    error
}

func startOperationRecovery(ctx context.Context, repo *pg.OperationRepo) <-chan operationRecoveryAttempt {
	finished := make(chan operationRecoveryAttempt, 1)
	go func() {
		result, err := repo.RecoverOperation(ctx)
		finished <- operationRecoveryAttempt{result, err}
	}()
	return finished
}

func waitOperationRecovery(t *testing.T, ctx context.Context, finished <-chan operationRecoveryAttempt) operationRecoveryAttempt {
	t.Helper()
	select {
	case got := <-finished:
		return got
	case <-ctx.Done():
		t.Fatal("recovery did not return:", ctx.Err())
		return operationRecoveryAttempt{}
	}
}

func TestOperationRecovery_SingleConnectionReplicas(t *testing.T) {
	for _, maxConns := range []int32{1, 2} {
		t.Run(fmt.Sprintf("max-conns-%d", maxConns), func(t *testing.T) {
			checkOperationRecoveryReplicaPools(t, maxConns)
		})
	}
}

func checkOperationRecoveryReplicaPools(t *testing.T, maxConns int32) {
	t.Helper()
	ctx, owner, runtime := secretSweepDatabase(t)
	setOperationRecoveryGate(t, ctx, owner, false)
	logins := twoOperationLogins(t, owner)
	author := logins.presented(t, logins.first)
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	admission := operationRecoveryRepo(t, owner)
	expired := func(project int) string {
		t.Helper()
		op := operationFor(t, author, &iamv1.CreateProjectMetadata{
			AccountId: string(logins.a), ProjectId: fmt.Sprintf("prj%017d", project),
		})
		require.NoError(t, admission.Create(author, op))
		expireOperationRecovery(t, ctx, owner, op.ID, "")
		return op.ID
	}
	held, keyB, keyC := expired(7101), expired(7102), expired(7103)

	type replica struct {
		pool    *pgxpool.Pool
		repo    *pg.OperationRepo
		client  operationpb.OperationServiceClient
		barrier *stageQueryBarrier
	}
	openReplica := func() replica {
		t.Helper()
		barrier := stageBarrier(t, "SELECT coalesce(metadata_type,'')")
		cfg := runtime.Config()
		cfg.MaxConns = maxConns
		cfg.ConnConfig.Tracer = barrier
		pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
		require.NoError(t, err)
		pgtest.ClosePoolAtEnd(t, pool)
		require.Equal(t, maxConns, pool.Stat().MaxConns())
		var version int
		require.NoError(t, pool.QueryRow(ctx, "SELECT current_setting('server_version_num')::int").Scan(&version))
		require.Equal(t, 16, version/10000)
		repo := operationRecoveryRepo(t, pool)
		wireLogins := logins
		wireLogins.reader, err = presentedcred.New(presentedcred.Config{
			Issuer: assertionIssuer, Audience: presentedAudience, AllowedAlgorithms: []string{tokenpolicy.AlgES256},
			Keys: logins.rig.keys, Revocations: pg.NewMintedTokenRevocationRepo(pool), RevocationCacheTTL: time.Minute,
			Logger: slog.New(slog.DiscardHandler),
		})
		require.NoError(t, err)
		conn, _ := operationWire(t, wireLogins, repo, nil)
		return replica{pool: pool, repo: repo, client: operationpb.NewOperationServiceClient(conn), barrier: barrier}
	}
	a, b, c := openReplica(), openReplica(), openReplica()
	get := func(on replica, id string, done bool) {
		t.Helper()
		request := metadata.NewOutgoingContext(ctx, metadata.Pairs(presentedcred.MetadataKey, "Bearer "+logins.first.at.Token))
		reply, err := on.client.Get(request, &operationpb.GetOperationRequest{OperationId: id})
		require.NoError(t, err)
		want := &operationpb.Operation{Id: id, Done: done}
		if done {
			want.Result = &operationpb.Operation_Error{Error: &rpcstatus.Status{Code: int32(codes.Internal)}}
		}
		require.True(t, proto.Equal(want, reply), "unexpected public operation receipt")
	}
	awaitClaim := func(on replica) {
		t.Helper()
		select {
		case <-on.barrier.reached:
		case <-ctx.Done():
			t.Fatal("replica did not reach the recovery row barrier")
		}
		require.EqualValues(t, 1, on.pool.Stat().AcquiredConns())
	}

	get(a, held, false)
	interrupted := pg.OperationRecoveryResult{Outcome: pg.OperationRecoveryInterrupted}
	aCtx, stop := context.WithCancel(ctx)
	defer stop()
	first := startOperationRecovery(aCtx, a.repo)
	awaitClaim(a)
	var id string
	require.ErrorIs(t, owner.QueryRow(ctx, `SELECT id FROM kaname.operations WHERE id=$1 FOR NO KEY UPDATE SKIP LOCKED`, held).Scan(&id), pgx.ErrNoRows)
	// The share lock is taken after the operation and lasts until settlement.
	_, err := owner.Exec(ctx, `SELECT FROM kaname.delivery_protocol WHERE singleton FOR UPDATE NOWAIT`)
	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "55P03", pgErr.Code)

	second := startOperationRecovery(ctx, b.repo)
	awaitClaim(b)
	require.ErrorIs(t, owner.QueryRow(ctx, `SELECT id FROM kaname.operations WHERE id=$1 FOR NO KEY UPDATE SKIP LOCKED`, keyB).Scan(&id), pgx.ErrNoRows)
	third := startOperationRecovery(ctx, c.repo)
	awaitClaim(c)
	pids := map[uint32]struct{}{
		a.barrier.pid.Load(): {}, b.barrier.pid.Load(): {}, c.barrier.pid.Load(): {},
	}
	require.Equal(t, 3, len(pids))
	var unlocked int
	require.NoError(t, owner.QueryRow(ctx, `SELECT count(*) FROM (
 SELECT id FROM kaname.operations WHERE id=ANY($1) FOR NO KEY UPDATE SKIP LOCKED
) AS ready`, []string{held, keyB, keyC}).Scan(&unlocked))
	require.Zero(t, unlocked)
	close(b.barrier.release)
	close(c.barrier.release)
	for _, worker := range []<-chan operationRecoveryAttempt{second, third} {
		finished := waitOperationRecovery(t, ctx, worker)
		require.NoError(t, finished.err)
		require.Equal(t, interrupted, finished.result)
	}
	checkOperationRecoveryRow(t, ctx, owner, held, false, "", codes.OK, "")
	checkOperationRecoveryRow(t, ctx, owner, keyB, true, "", codes.Internal, "operation interrupted before completion")
	checkOperationRecoveryRow(t, ctx, owner, keyC, true, "", codes.Internal, "operation interrupted before completion")
	get(b, keyC, true)
	get(c, keyB, true)
	if maxConns > 1 {
		get(a, keyB, true)
	}
	require.EqualValues(t, 1, a.pool.Stat().AcquiredConns())
	checkOperationRecovery(t, ctx, b.repo, pg.OperationRecoveryResult{})

	stop()
	finished := waitOperationRecovery(t, ctx, first)
	require.Error(t, finished.err)
	require.Zero(t, finished.result)
	close(a.barrier.release)
	require.Zero(t, a.pool.Stat().AcquiredConns())
	get(a, keyB, true)
	checkOperationRecoveryRow(t, ctx, owner, held, false, "", codes.OK, "")
	checkOperationRecovery(t, ctx, c.repo, interrupted)
	checkOperationRecovery(t, ctx, a.repo, pg.OperationRecoveryResult{})
	get(a, held, true)

	fenced := expired(7104)
	tx, err := owner.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	_, err = tx.Exec(ctx, `SELECT FROM kaname.delivery_protocol WHERE singleton FOR UPDATE`)
	require.NoError(t, err)
	checkOperationRecovery(t, ctx, b.repo, pg.OperationRecoveryResult{Outcome: pg.OperationRecoveryProtocolUnavailable})
	require.Zero(t, b.pool.Stat().AcquiredConns())
	checkOperationRecoveryRow(t, ctx, owner, fenced, false, "", codes.OK, "")
	require.NoError(t, tx.Rollback(ctx))

	// Exhaust every slot of B. C still serves the public API while recovery
	// on B times out waiting for a connection.
	conns := make([]*pgxpool.Conn, 0, maxConns)
	for range maxConns {
		conn, err := b.pool.Acquire(ctx)
		require.NoError(t, err)
		defer conn.Release()
		conns = append(conns, conn)
	}
	require.Equal(t, maxConns, b.pool.Stat().AcquiredConns())
	canceled := b.pool.Stat().CanceledAcquireCount()
	busy, release := context.WithTimeout(ctx, 50*time.Millisecond)
	defer release()
	blocked := startOperationRecovery(busy, b.repo)
	get(c, fenced, false)
	finished = waitOperationRecovery(t, ctx, blocked)
	release()
	require.ErrorIs(t, finished.err, context.DeadlineExceeded)
	require.Zero(t, finished.result)
	require.Equal(t, canceled+1, b.pool.Stat().CanceledAcquireCount())
	require.Equal(t, maxConns, b.pool.Stat().AcquiredConns())
	conns[0].Release()
	get(b, fenced, false)
	require.Equal(t, maxConns-1, b.pool.Stat().AcquiredConns())
	for _, conn := range conns[1:] {
		conn.Release()
	}
	checkOperationRecovery(t, ctx, a.repo, interrupted)
	for _, on := range []replica{a, b, c} {
		get(on, fenced, true)
		require.Zero(t, on.pool.Stat().AcquiredConns())
		require.NoError(t, on.pool.Ping(ctx))
	}
}

func TestOperationRecovery_DisconnectBeforeCommit(t *testing.T) {
	ctx, owner, runtime := secretSweepDatabase(t)
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	setOperationRecoveryGate(t, ctx, owner, false)
	const id = "aa-recovery-before-commit"
	insertOperationRecovery(t, ctx, owner, id, secretSweepMessage(t, &iamv1.BlockUserMetadata{UserId: "fixture-user"}))
	expireOperationRecovery(t, ctx, owner, id, "")

	cfg := runtime.Config()
	barrier := stageBarrier(t, "commit")
	cfg.ConnConfig.Tracer = barrier
	firstPool := openSecretSweepReplica(t, cfg)
	first := startOperationRecovery(ctx, operationRecoveryRepo(t, firstPool))
	select {
	case <-barrier.reached:
	case <-ctx.Done():
		t.Fatal("first replica never reached COMMIT")
	}
	checkOperationRecoveryRow(t, ctx, owner, id, false, "", codes.OK, "")
	var terminated bool
	require.NoError(t, owner.QueryRow(ctx, `SELECT pg_terminate_backend($1,5000)`, int32(barrier.pid.Load())).Scan(&terminated))
	require.True(t, terminated)
	close(barrier.release)
	failed := waitOperationRecovery(t, ctx, first)
	require.Error(t, failed.err)
	require.Zero(t, failed.result)
	checkOperationRecoveryRow(t, ctx, owner, id, false, "", codes.OK, "")

	repo := operationRecoveryRepo(t, openSecretSweepReplica(t, runtime.Config()))
	checkOperationRecovery(t, ctx, repo, pg.OperationRecoveryResult{Outcome: pg.OperationRecoveryInterrupted})
	checkOperationRecoveryRow(t, ctx, owner, id, true, "", codes.Internal, "operation interrupted before completion")
	checkOperationRecovery(t, ctx, repo, pg.OperationRecoveryResult{})
	require.Zero(t, firstPool.Stat().AcquiredConns())
	require.NoError(t, firstPool.Ping(ctx))
}

func TestOperationRecovery_LostCommitReply(t *testing.T) {
	ctx, owner, runtime := secretSweepDatabase(t)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	setOperationRecoveryGate(t, ctx, owner, false)

	block := secretSweepMessage(t, &iamv1.BlockUserMetadata{UserId: "fixture-user"})
	revoke := secretSweepMessage(t, &iamv1.RevokeMetadata{UserId: "fixture-user"})
	unknown := &anypb.Any{TypeUrl: "type.googleapis.com/kaname.test.UnregisteredMetadata"}
	interrupted := pg.OperationRecoveryResult{Outcome: pg.OperationRecoveryInterrupted}
	applied := pg.OperationRecoveryResult{Outcome: pg.OperationRecoveryApplied}
	partial := pg.OperationRecoveryResult{Outcome: pg.OperationRecoveryPartial}
	review := pg.OperationRecoveryResult{Outcome: pg.OperationRecoveryReview, ReviewReason: "unknown"}
	const interruptedMessage = "operation interrupted before completion"
	const partialMessage = "operation interrupted after applying revocation cutoff"
	for _, tc := range []struct {
		name        string
		metadata    *anypb.Any
		effect      string
		stored      pg.OperationRecoveryResult
		code        codes.Code
		message     string
		afterCommit string
		missing     bool
		unavailable bool
	}{
		{name: "interrupted", metadata: block, stored: interrupted, code: codes.Internal, message: interruptedMessage},
		{name: "applied", metadata: block, effect: "applied", stored: applied},
		{name: "partial", metadata: revoke, effect: "cutoff", stored: partial, code: codes.Unavailable, message: partialMessage},
		{name: "review", metadata: unknown, stored: review},
		{name: "another-write-of-the-same-result", metadata: block, effect: "applied", stored: applied,
			afterCommit: `UPDATE ONLY kaname.operations SET modified_at=modified_at WHERE id=$1`},
		{name: "another-primary-epoch", metadata: unknown, stored: review,
			afterCommit: `UPDATE ONLY kaname.delivery_protocol p SET operation_epoch=next.epoch, operation_approved_epoch=next.epoch
				FROM (SELECT gen_random_uuid() AS epoch) next WHERE p.singleton
				AND EXISTS (SELECT FROM ONLY kaname.operations o WHERE o.id=$1 AND o.execution_epoch=p.operation_epoch)`},
		{name: "missing", metadata: block, stored: interrupted, code: codes.Internal, message: interruptedMessage,
			afterCommit: `DELETE FROM ONLY kaname.operations WHERE id=$1`, missing: true},
		{name: "verification-unavailable", metadata: block, stored: interrupted, code: codes.Internal, message: interruptedMessage, unavailable: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := "aa-recovery-lost-commit-" + tc.name
			insertOperationRecovery(t, ctx, owner, id, tc.metadata)
			expireOperationRecovery(t, ctx, owner, id, tc.effect)

			cfg := runtime.Config()
			cfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeExec
			dial := cfg.ConnConfig.DialFunc
			release := make(chan struct{})
			releaseReply := sync.OnceFunc(func() { close(release) })
			defer releaseReply()
			var drop, blockDial atomic.Bool
			var dials, commits atomic.Int32
			cfg.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
				dials.Add(1)
				if blockDial.Load() {
					return nil, fmt.Errorf("synthetic confirmation connection failure")
				}
				conn, err := dial(ctx, network, address)
				if err != nil {
					return nil, err
				}
				return secretSweepLostReplyConn{Conn: conn, drop: &drop, release: release}, nil
			}
			cfg.ConnConfig.Tracer = secretSweepTraceFunc(func(_ context.Context, data pgx.TraceQueryStartData) {
				if strings.EqualFold(data.SQL, "commit") && commits.Add(1) == 1 {
					drop.Store(true)
				}
			})
			a := openSecretSweepReplica(t, cfg)
			first := startOperationRecovery(ctx, operationRecoveryRepo(t, a))
			done := tc.stored.Outcome != pg.OperationRecoveryReview
			require.Eventually(t, func() bool {
				var committed bool
				err := owner.QueryRow(ctx, `SELECT done=$2 AND coalesce(execution_review,'')=$3 AND coalesce(error_code,0)=$4
				FROM ONLY kaname.operations WHERE id=$1`, id, done, tc.stored.ReviewReason, int32(tc.code)).Scan(&committed)
				return err == nil && committed
			}, 6*time.Second, 10*time.Millisecond, tc.name)
			checkOperationRecoveryRow(t, ctx, owner, id, done, tc.stored.ReviewReason, tc.code, tc.message)
			if tc.afterCommit != "" {
				tag, err := owner.Exec(ctx, tc.afterCommit, id)
				require.NoError(t, err, tc.name)
				require.EqualValues(t, 1, tag.RowsAffected(), tc.name)
			}
			var version string
			if !tc.missing {
				require.NoError(t, owner.QueryRow(ctx, `SELECT xmin::text FROM ONLY kaname.operations WHERE id=$1`, id).Scan(&version))
			}
			blockDial.Store(tc.unavailable)
			releaseReply()
			finished := waitOperationRecovery(t, ctx, first)
			if tc.afterCommit != "" || tc.unavailable {
				require.ErrorIs(t, finished.err, pg.ErrOperationRecoveryCommitUnconfirmed, tc.name)
				require.NotErrorIs(t, finished.err, pg.ErrOperationRecoveryRow, tc.name)
				require.Zero(t, finished.result, tc.name)
			} else {
				require.NoError(t, finished.err, tc.name)
				require.Equal(t, tc.stored, finished.result, tc.name)
			}
			require.GreaterOrEqual(t, dials.Load(), int32(2), tc.name)
			require.EqualValues(t, 1, commits.Load(), tc.name)
			require.Zero(t, a.Stat().AcquiredConns(), tc.name)
			blockDial.Store(false)
			require.NoError(t, a.Ping(ctx), tc.name)
			checkOperationRecovery(t, ctx, operationRecoveryRepo(t, runtime), pg.OperationRecoveryResult{})
			var finalVersion string
			err := owner.QueryRow(ctx, `SELECT xmin::text FROM ONLY kaname.operations WHERE id=$1`, id).Scan(&finalVersion)
			if tc.missing {
				require.ErrorIs(t, err, pgx.ErrNoRows, tc.name)
			} else {
				require.NoError(t, err, tc.name)
				require.Equal(t, version, finalVersion, tc.name)
			}
			a.Close()
		})
	}
}
