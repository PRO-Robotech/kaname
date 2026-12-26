// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/pgtest"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
	"google.golang.org/protobuf/types/known/anypb"
)

func secretSweepDatabase(t *testing.T) (context.Context, *pgxpool.Pool, *pgxpool.Pool) {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping PostgreSQL integration test")
	}
	ctx := t.Context()
	owner, err := pgxpool.New(ctx, setupRedactorPG(t))
	require.NoError(t, err)
	pgtest.ClosePoolAtEnd(t, owner)
	runtime, role := deliveryProtocolRuntime(t, ctx, owner)
	var ordinaryLogin bool
	require.NoError(t, runtime.QueryRow(ctx, `
		SELECT current_user = session_user AND current_user = $1
			AND NOT (rolsuper OR rolcreaterole OR rolbypassrls)
			AND NOT pg_has_role(current_user, (SELECT relowner FROM pg_class
				WHERE oid = 'kaname.operations'::regclass), 'MEMBER')
		FROM pg_roles WHERE rolname = current_user`, role).Scan(&ordinaryLogin))
	require.True(t, ordinaryLogin)
	return ctx, owner, runtime
}

func openSecretSweepReplica(t *testing.T, cfg *pgxpool.Config) *pgxpool.Pool {
	t.Helper()
	cfg.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	require.NoError(t, err)
	pgtest.ClosePoolAtEnd(t, pool)
	return pool
}

func secretSweepMessage(t *testing.T, msg proto.Message) *anypb.Any {
	t.Helper()
	body, err := anypb.New(msg)
	require.NoError(t, err)
	return body
}

func secretSweepInsert(t *testing.T, ctx context.Context, pool *pgxpool.Pool, id string, at time.Time, done bool, body *anypb.Any) {
	t.Helper()
	var typeURL string
	var data []byte
	if body != nil {
		typeURL = body.TypeUrl
		data = body.Value
	}
	_, err := pool.Exec(ctx, `
		INSERT INTO kaname.operations(id, description, created_at, modified_at, done, response_type, response_data)
		VALUES($1, 'synthetic legacy response', $2, $2, $3, NULLIF($4, ''), $5)`, id, at, done, typeURL, data)
	require.NoError(t, err)
}

func secretSweepRead(t *testing.T, ctx context.Context, pool *pgxpool.Pool, id string) (*int16, []byte) {
	t.Helper()
	var state *int16
	var data []byte
	require.NoError(t, pool.QueryRow(ctx, `
		SELECT CASE WHEN secret_response_id=id AND secret_response_type=response_type
			AND secret_response_at=modified_at AND secret_response_hash=pg_catalog.sha256(response_data)
			THEN secret_response_state END, response_data
		FROM kaname.operations WHERE id=$1`, id).Scan(&state, &data))
	return state, data
}

func secretSweepRequireRaw(t *testing.T, ctx context.Context, pool *pgxpool.Pool, id string, wantState int16, wantData []byte) {
	t.Helper()
	state, data := secretSweepRead(t, ctx, pool, id)
	if wantState == 0 {
		require.Nil(t, state)
	} else {
		require.NotNil(t, state)
		require.Equal(t, wantState, *state)
	}
	require.Equal(t, wantData == nil, data == nil, "SQL NULL and an empty protobuf are distinct")
	require.True(t, bytes.Equal(wantData, data), "stored response bytes changed")
}

func secretSweepAt(t *testing.T, ctx context.Context, pool *pgxpool.Pool) time.Time {
	t.Helper()
	var at time.Time
	require.NoError(t, pool.QueryRow(ctx, "SELECT statement_timestamp() - interval '25 hours'").Scan(&at))
	return at
}

type secretSweepTraceFunc func(context.Context, pgx.TraceQueryStartData)

func (f secretSweepTraceFunc) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	f(ctx, data)
	return ctx
}

func (secretSweepTraceFunc) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestSweepStrandedSecrets_StrictDatabaseTimeBounds(t *testing.T) {
	ctx, owner, runtime := secretSweepDatabase(t)
	body := secretSweepMessage(t, &iamv1.IssueSAKeyResponse{ClientId: "fixture", PrivateKeyPem: "synthetic-secret"})
	clean := secretSweepMessage(t, &iamv1.IssueSAKeyResponse{ClientId: "fixture"})
	other := secretSweepMessage(t, &iamv1.Account{Id: "unrelated-fixture"})
	secretOnly := secretSweepMessage(t, &iamv1.IssueSAKeyResponse{PrivateKeyPem: "synthetic-secret"})
	empty := &anypb.Any{TypeUrl: body.TypeUrl, Value: []byte{}}
	spec := kanamepg.SecretSweepSpec{Targets: saKeySweepTargets(t), Settled: time.Minute, Window: time.Hour, Limit: 200}

	// The store has already captured the primary's timestamp by this point.
	// Populate rows relative to the actual bounds used by its pending query.
	cfg := runtime.Config()
	seeded := false
	cfg.ConnConfig.Tracer = secretSweepTraceFunc(func(ctx context.Context, data pgx.TraceQueryStartData) {
		if seeded || !strings.Contains(data.SQL, "ORDER BY modified_at, id") {
			return
		}
		seeded = true
		upper := data.Args[1].(time.Time)
		lower := *data.Args[2].(*time.Time)
		require.Equal(t, spec.Window-spec.Settled, upper.Sub(lower))
		for _, edge := range []struct {
			name string
			at   time.Time
		}{
			{"upper-before", upper.Add(-time.Microsecond)},
			{"upper-equal", upper},
			{"upper-after", upper.Add(time.Microsecond)},
			{"lower-before", lower.Add(-time.Microsecond)},
			{"lower-equal", lower},
			{"lower-after", lower.Add(time.Microsecond)},
		} {
			secretSweepInsert(t, ctx, owner, edge.name, edge.at, true, body)
		}
		within := upper.Add(-time.Second)
		secretSweepInsert(t, ctx, owner, "pending", within, false, body)
		secretSweepInsert(t, ctx, owner, "missing", within, true, nil)
		secretSweepInsert(t, ctx, owner, "other", within, true, other)
		secretSweepInsert(t, ctx, owner, "empty", within, true, empty)
		secretSweepInsert(t, ctx, owner, "secret-only", within, true, secretOnly)
	})
	worker := openSecretSweepReplica(t, cfg)
	result, err := kanamepg.NewOpsResponseRedactor(worker, "kaname").SweepStrandedSecrets(ctx, spec)
	require.NoError(t, err)
	require.True(t, seeded)
	require.Equal(t, kanamepg.SecretSweepResult{Scanned: 4, Redacted: 3}, result)
	for _, id := range []string{"upper-before", "lower-after"} {
		secretSweepRequireRaw(t, ctx, owner, id, 1, clean.Value)
	}
	for _, id := range []string{"upper-equal", "upper-after", "lower-before", "lower-equal", "pending"} {
		secretSweepRequireRaw(t, ctx, owner, id, 0, body.Value)
	}
	secretSweepRequireRaw(t, ctx, owner, "missing", 0, nil)
	secretSweepRequireRaw(t, ctx, owner, "empty", 1, []byte{})
	secretSweepRequireRaw(t, ctx, owner, "secret-only", 1, []byte{})
	secretSweepRequireRaw(t, ctx, owner, "other", 0, other.Value)
}

func TestSweepStrandedSecrets_DurableBatchesAndMalformedResponse(t *testing.T) {
	ctx, owner, runtime := secretSweepDatabase(t)
	at := secretSweepAt(t, ctx, owner).Add(23 * time.Hour)
	public := &iamv1.IssueSAKeyResponse{
		Key:      &iamv1.ServiceAccountOAuthClient{Id: "fixture-key", SvaId: "fixture-sa", Labels: map[string]string{"key": "value"}},
		ClientId: "fixture-key", KeyId: "fixture-key", Algorithm: "ES256", PublicKeyPem: "public-fixture",
		Audiences: []string{"https://example.invalid"},
	}
	public.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 100, protowire.VarintType), 4))
	public.Key.ProtoReflect().SetUnknown(protowire.AppendString(protowire.AppendTag(nil, 3, protowire.BytesType), "legacy-public-field"))
	private := proto.Clone(public).(*iamv1.IssueSAKeyResponse)
	private.ClientSecret = "synthetic-client-secret"
	private.PrivateKeyPem = "synthetic-private-key"
	private.Secret = "synthetic-legacy-secret"
	cleanBody := secretSweepMessage(t, public)
	secretBody := secretSweepMessage(t, private)
	invalid := []byte{0xff, 0x0a, 0xff}
	_, err := owner.Exec(ctx, `
		INSERT INTO kaname.operations(id, description, created_at, modified_at, done, response_type, response_data)
		SELECT 'aa-legacy-' || lpad(n::text, 3, '0'), 'synthetic legacy response', $1::timestamptz,
			CASE WHEN n <= 200 THEN $1 ELSE $1 + interval '1 microsecond' END, true, $2,
			CASE WHEN n <= 200 THEN $3::bytea WHEN n = 201 THEN $4::bytea ELSE $5::bytea END
		FROM generate_series(1, 203) n`, at, cleanBody.TypeUrl, cleanBody.Value, invalid, secretBody.Value)
	require.NoError(t, err)

	checkLegacySelection := func() {
		t.Helper()
		var head, tail int
		require.NoError(t, owner.QueryRow(ctx, `
			SELECT count(*) FILTER (WHERE id <= 'aa-legacy-200'), count(*) FILTER (WHERE id > 'aa-legacy-200')
			FROM (
				SELECT id FROM kaname.operations
				WHERE done AND response_type=$1 AND response_data IS NOT NULL
				  AND modified_at < now() - interval '1 minute'
				  AND modified_at > now() - interval '24 hours'
				ORDER BY modified_at ASC LIMIT 200
			) old_candidates`, cleanBody.TypeUrl).Scan(&head, &tail))
		require.Equal(t, 200, head)
		require.Zero(t, tail, "the legacy query cannot see the untouched tail")
	}
	checkLegacySelection()

	userPrivate := &iamv1.IssueUserTokenResponse{ClientId: "fixture-user", PublicKeyPem: "user-public", PrivateKeyPem: "synthetic-user-key"}
	userBody := secretSweepMessage(t, userPrivate)
	secretSweepInsert(t, ctx, owner, "aa-user-token", at, true, userBody)
	userPublic := proto.Clone(userPrivate).(*iamv1.IssueUserTokenResponse)
	userPublic.PrivateKeyPem = ""
	userClean := secretSweepMessage(t, userPublic)

	targets := saKeySweepTargets(t)
	targets[0].Fields = append(targets[0].Fields, "secret")
	targets = append(targets, kanamepg.SecretSweepTarget{ResponseType: userBody.TypeUrl, Fields: []string{"private_key_pem"}})
	spec := kanamepg.SecretSweepSpec{Targets: targets, Settled: time.Minute, Limit: 200}
	workerA := openSecretSweepReplica(t, runtime.Config())
	a, err := kanamepg.NewOpsResponseRedactor(workerA, "kaname").SweepStrandedSecrets(ctx, spec)
	require.NoError(t, err)
	require.Equal(t, kanamepg.SecretSweepResult{Scanned: 201, Redacted: 1}, a)
	workerA.Close()
	checkLegacySelection()
	secretSweepRequireRaw(t, ctx, owner, "aa-user-token", 1, userClean.Value)
	secretSweepRequireRaw(t, ctx, owner, "aa-legacy-202", 0, secretBody.Value)

	workerB := openSecretSweepReplica(t, runtime.Config())
	backstop := kanamepg.NewOpsResponseRedactor(workerB, "kaname")
	b, err := backstop.SweepStrandedSecrets(ctx, spec)
	require.NoError(t, err)
	require.Equal(t, kanamepg.SecretSweepResult{Scanned: 3, Redacted: 2, NeedsReview: 1}, b)
	c, err := backstop.SweepStrandedSecrets(ctx, spec)
	require.NoError(t, err)
	require.Zero(t, c)
	var originalHead, checked int
	require.NoError(t, owner.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE id <= 'aa-legacy-200' AND response_data = $1),
		       count(*) FILTER (WHERE secret_response_state = 1 AND modified_at =
				CASE WHEN id <= 'aa-legacy-200' THEN $2::timestamptz ELSE $2::timestamptz + interval '1 microsecond' END)
		FROM kaname.operations WHERE id LIKE 'aa-legacy-%'`, cleanBody.Value, at).Scan(&originalHead, &checked))
	require.Equal(t, 200, originalHead)
	require.Equal(t, 202, checked)
	secretSweepRequireRaw(t, ctx, owner, "aa-legacy-201", 2, invalid)
	for _, id := range []string{"aa-legacy-202", "aa-legacy-203"} {
		_, data := secretSweepRead(t, ctx, owner, id)
		var got iamv1.IssueSAKeyResponse
		require.NoError(t, proto.Unmarshal(data, &got))
		require.True(t, proto.Equal(public, &got), "redaction changed public or unknown fields")
		require.True(t, bytes.Equal(public.ProtoReflect().GetUnknown(), got.ProtoReflect().GetUnknown()))
		require.True(t, bytes.Equal(public.Key.ProtoReflect().GetUnknown(), got.Key.ProtoReflect().GetUnknown()))
	}

	// A format failure leaves the same row for investigation. Correcting its
	// source returns it to the shared pending set automatically.
	_, err = owner.Exec(ctx, "UPDATE kaname.operations SET response_data=$2 WHERE id=$1", "aa-legacy-201", secretBody.Value)
	require.NoError(t, err)
	secretSweepRequireRaw(t, ctx, owner, "aa-legacy-201", 0, secretBody.Value)
	c, err = backstop.SweepStrandedSecrets(ctx, spec)
	require.NoError(t, err)
	require.Equal(t, kanamepg.SecretSweepResult{Scanned: 1, Redacted: 1}, c)

	// An opaque response remains subject to the usual terminal retention.
	_, err = owner.Exec(ctx, `
		UPDATE kaname.operations SET response_data=$2, modified_at=now()-interval '8 days' WHERE id=$1`,
		"aa-legacy-201", invalid)
	require.NoError(t, err)
	c, err = backstop.SweepStrandedSecrets(ctx, spec)
	require.NoError(t, err)
	require.Equal(t, kanamepg.SecretSweepResult{Scanned: 1, NeedsReview: 1}, c)
	terminal := operations.NewRepo(workerB, "kaname").(operations.TerminalSweeper)
	removed, _, err := terminal.SweepTerminal(ctx, operations.OperationRetention+operations.ClockDrift, 200)
	require.NoError(t, err)
	require.EqualValues(t, 1, removed)
	var exists bool
	require.NoError(t, owner.QueryRow(ctx, "SELECT EXISTS (SELECT FROM kaname.operations WHERE id='aa-legacy-201')").Scan(&exists))
	require.False(t, exists)
}

type secretSweepOutcome struct {
	result kanamepg.SecretSweepResult
	err    error
}

func secretSweepAsync(ctx context.Context, pool *pgxpool.Pool, spec kanamepg.SecretSweepSpec) <-chan secretSweepOutcome {
	finished := make(chan secretSweepOutcome, 1)
	go func() {
		result, err := kanamepg.NewOpsResponseRedactor(pool, "kaname").SweepStrandedSecrets(ctx, spec)
		finished <- secretSweepOutcome{result, err}
	}()
	return finished
}

func secretSweepFinish(t *testing.T, ctx context.Context, finished <-chan secretSweepOutcome) secretSweepOutcome {
	t.Helper()
	select {
	case result := <-finished:
		return result
	case <-ctx.Done():
		t.Fatal("sweep did not return within the test budget")
		return secretSweepOutcome{}
	}
}

func secretSweepWaitForCommit(t *testing.T, ctx context.Context, gate pgx.Tx, workerPID int) time.Time {
	t.Helper()
	var blockedAt time.Time
	require.Eventually(t, func() bool {
		err := gate.QueryRow(ctx, `
			SELECT statement_timestamp() FROM pg_locks
			WHERE pid=$1 AND locktype='advisory' AND NOT granted
			  AND pg_backend_pid() = ANY(pg_blocking_pids(pid))`, workerPID).Scan(&blockedAt)
		return err == nil
	}, 6*time.Second, 10*time.Millisecond, "replica A must be stopped at the commit barrier")
	return blockedAt
}

func TestSweepStrandedSecrets_CompetingReplicasAndCommitFailures(t *testing.T) {
	ctx, owner, runtime := secretSweepDatabase(t)
	ctx, timeout := context.WithTimeout(ctx, 45*time.Second)
	defer timeout()
	at := secretSweepAt(t, ctx, owner)
	body := secretSweepMessage(t, &iamv1.IssueSAKeyResponse{ClientId: "fixture", PrivateKeyPem: "synthetic-secret"})
	clean := secretSweepMessage(t, &iamv1.IssueSAKeyResponse{ClientId: "fixture"})
	spec := kanamepg.SecretSweepSpec{Targets: saKeySweepTargets(t), Settled: time.Minute, Limit: 1}
	secretSweepInsert(t, ctx, owner, "aa-first", at, true, body)
	secretSweepInsert(t, ctx, owner, "aa-second", at, true, body)

	_, err := owner.Exec(ctx, `
		CREATE FUNCTION kaname.test_secret_sweep_commit() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			CASE current_setting('kaname_test.secret_sweep_commit', true)
				WHEN 'wait' THEN PERFORM pg_advisory_xact_lock(-1282, 11);
				WHEN 'reject' THEN RAISE EXCEPTION 'fixture refused commit' USING ERRCODE='KSS01';
				ELSE NULL;
			END CASE;
			RETURN NULL;
		END $$;
		CREATE CONSTRAINT TRIGGER test_secret_sweep_commit AFTER UPDATE ON kaname.operations
			DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
			WHEN (NEW.secret_response_state IS DISTINCT FROM OLD.secret_response_state)
			EXECUTE FUNCTION kaname.test_secret_sweep_commit();
		CREATE CONSTRAINT TRIGGER test_secret_retention_commit AFTER DELETE ON kaname.operations
			DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
			EXECUTE FUNCTION kaname.test_secret_sweep_commit()`)
	require.NoError(t, err)
	a := openSecretSweepReplica(t, runtime.Config())
	b := openSecretSweepReplica(t, runtime.Config())
	var pidA, pidB int
	require.NoError(t, a.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&pidA))
	require.NoError(t, b.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&pidB))
	require.NotEqual(t, pidA, pidB)

	gate, err := owner.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = gate.Rollback(context.WithoutCancel(ctx)) }()
	_, err = gate.Exec(ctx, "SELECT pg_advisory_xact_lock(-1282, 11)")
	require.NoError(t, err)
	_, err = a.Exec(ctx, "SET kaname_test.secret_sweep_commit = 'wait'")
	require.NoError(t, err)
	aCtx, cancelA := context.WithCancel(ctx)
	defer cancelA()
	var requestedAt time.Time
	require.NoError(t, gate.QueryRow(ctx, "SELECT statement_timestamp()").Scan(&requestedAt))
	first := secretSweepAsync(aCtx, a, spec)
	blockedAt := secretSweepWaitForCommit(t, ctx, gate, pidA)

	workerB := kanamepg.NewOpsResponseRedactor(b, "kaname")
	other, err := workerB.SweepStrandedSecrets(ctx, spec)
	require.NoError(t, err, "a busy response must not delay the next free response")
	require.Equal(t, kanamepg.SecretSweepResult{Scanned: 1, Redacted: 1}, other)
	secretSweepRequireRaw(t, ctx, owner, "aa-first", 0, body.Value)
	secretSweepRequireRaw(t, ctx, owner, "aa-second", 1, clean.Value)

	cancelA()
	result := secretSweepFinish(t, ctx, first)
	require.ErrorIs(t, result.err, context.Canceled)
	require.Zero(t, result.result.Redacted)
	// Keep the barrier held until the canceled backend has released its row.
	require.Eventually(t, func() bool {
		var unlocked bool
		err := owner.QueryRow(ctx, `
			SELECT EXISTS (SELECT FROM kaname.operations WHERE id='aa-first' FOR NO KEY UPDATE SKIP LOCKED)`).Scan(&unlocked)
		return err == nil && unlocked
	}, 6*time.Second, 10*time.Millisecond, "cancellation must release the original row")
	var releasedAt time.Time
	require.NoError(t, gate.QueryRow(ctx, "SELECT statement_timestamp()").Scan(&releasedAt))
	t.Logf("PostgreSQL commit barrier reached in %s, observed held for %s", blockedAt.Sub(requestedAt), releasedAt.Sub(blockedAt))
	secretSweepRequireRaw(t, ctx, owner, "aa-first", 0, body.Value)
	require.NoError(t, a.Ping(ctx))
	require.Zero(t, a.Stat().AcquiredConns())

	// Kill a different backend while its update awaits COMMIT. The
	// connection failure must be distinct from a format failure.
	_, err = a.Exec(ctx, "SET kaname_test.secret_sweep_commit = 'wait'")
	require.NoError(t, err)
	require.NoError(t, a.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&pidA))
	terminated := secretSweepAsync(ctx, a, spec)
	secretSweepWaitForCommit(t, ctx, gate, pidA)
	var killed bool
	require.NoError(t, owner.QueryRow(ctx, "SELECT pg_terminate_backend($1)", pidA).Scan(&killed))
	require.True(t, killed)
	result = secretSweepFinish(t, ctx, terminated)
	require.Error(t, result.err)
	require.Zero(t, result.result.Redacted)
	require.Zero(t, result.result.NeedsReview)
	require.NoError(t, gate.Rollback(ctx))
	secretSweepRequireRaw(t, ctx, owner, "aa-first", 0, body.Value)

	_, err = a.Exec(ctx, "SET kaname_test.secret_sweep_commit = 'reject'")
	require.NoError(t, err)
	rejected, err := kanamepg.NewOpsResponseRedactor(a, "kaname").SweepStrandedSecrets(ctx, spec)
	requireAccessDefinitionSQLState(t, err, "KSS01")
	require.Zero(t, rejected.Redacted)
	secretSweepRequireRaw(t, ctx, owner, "aa-first", 0, body.Value)

	recovered, err := workerB.SweepStrandedSecrets(ctx, spec)
	require.NoError(t, err)
	require.Equal(t, kanamepg.SecretSweepResult{Scanned: 1, Redacted: 1}, recovered)
	secretSweepRequireRaw(t, ctx, owner, "aa-first", 1, clean.Value)
	again, err := workerB.SweepStrandedSecrets(ctx, spec)
	require.NoError(t, err)
	require.Zero(t, again)

	t.Run("terminal-retention", func(t *testing.T) {
		keep := operations.OperationRetention + operations.ClockDrift
		old := at.Add(-keep)
		// Retention must skip the row with an in-flight redaction, yet remove
		// a different old row and keep an open operation and a recent one.
		secretSweepInsert(t, ctx, owner, "aa-old-first", old, true, body)
		secretSweepInsert(t, ctx, owner, "aa-old-second", old.Add(time.Second), true, body)
		secretSweepInsert(t, ctx, owner, "aa-open", old, false, body)
		secretSweepInsert(t, ctx, owner, "aa-retain", old.Add(26*time.Hour), true, clean)
		gate, err := owner.Begin(ctx)
		require.NoError(t, err)
		defer func() { _ = gate.Rollback(context.WithoutCancel(ctx)) }()
		_, err = gate.Exec(ctx, "SELECT pg_advisory_xact_lock(-1282, 11)")
		require.NoError(t, err)
		_, err = a.Exec(ctx, "SET kaname_test.secret_sweep_commit = 'wait'")
		require.NoError(t, err)
		require.NoError(t, a.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&pidA))
		sweep := secretSweepAsync(ctx, a, spec)
		secretSweepWaitForCommit(t, ctx, gate, pidA)
		retain := operations.NewRepo(b, "kaname").(operations.TerminalSweeper)
		removed, _, err := retain.SweepTerminal(ctx, keep, 10)
		require.NoError(t, err)
		require.EqualValues(t, 1, removed)
		var exists bool
		require.NoError(t, owner.QueryRow(ctx, "SELECT EXISTS (SELECT FROM kaname.operations WHERE id='aa-old-second')").Scan(&exists))
		require.False(t, exists)
		secretSweepRequireRaw(t, ctx, owner, "aa-old-first", 0, body.Value)
		secretSweepRequireRaw(t, ctx, owner, "aa-open", 0, body.Value)
		secretSweepRequireRaw(t, ctx, owner, "aa-retain", 0, clean.Value)
		require.NoError(t, gate.Rollback(ctx))
		outcome := secretSweepFinish(t, ctx, sweep)
		require.NoError(t, outcome.err)
		require.EqualValues(t, 1, outcome.result.Redacted)
		removed, _, err = retain.SweepTerminal(ctx, keep, 10)
		require.NoError(t, err)
		require.EqualValues(t, 1, removed)

		// In the reverse order, the in-flight retention owns the oldest
		// operation and the scrub still checks the next eligible response.
		secretSweepInsert(t, ctx, owner, "aa-old-retention", old, true, body)
		gate, err = owner.Begin(ctx)
		require.NoError(t, err)
		_, err = gate.Exec(ctx, "SELECT pg_advisory_xact_lock(-1282, 11)")
		require.NoError(t, err)
		terminal := operations.NewRepo(a, "kaname").(operations.TerminalSweeper)
		deleted := make(chan error, 1)
		go func() {
			_, _, err := terminal.SweepTerminal(ctx, keep, 1)
			deleted <- err
		}()
		secretSweepWaitForCommit(t, ctx, gate, pidA)
		survivor, err := workerB.SweepStrandedSecrets(ctx, spec)
		require.NoError(t, err)
		require.Equal(t, kanamepg.SecretSweepResult{Scanned: 1}, survivor)
		secretSweepRequireRaw(t, ctx, owner, "aa-retain", 1, clean.Value)
		require.NoError(t, gate.Rollback(ctx))
		select {
		case err := <-deleted:
			require.NoError(t, err)
		case <-ctx.Done():
			t.Fatal("terminal retention did not return")
		}
		retry, err := workerB.SweepStrandedSecrets(ctx, spec)
		require.NoError(t, err)
		require.Zero(t, retry)
		require.NoError(t, owner.QueryRow(ctx, "SELECT EXISTS (SELECT FROM kaname.operations WHERE id='aa-old-retention')").Scan(&exists))
		require.False(t, exists)
		secretSweepRequireRaw(t, ctx, owner, "aa-open", 0, body.Value)
		require.Zero(t, a.Stat().AcquiredConns())
		require.Zero(t, b.Stat().AcquiredConns())
	})
}

func TestSweepStrandedSecrets_RejectsStalePayload(t *testing.T) {
	ctx, owner, runtime := secretSweepDatabase(t)
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	at := secretSweepAt(t, ctx, owner)
	body := secretSweepMessage(t, &iamv1.IssueSAKeyResponse{ClientId: "fixture", PrivateKeyPem: "synthetic-original"})
	replacement := secretSweepMessage(t, &iamv1.IssueSAKeyResponse{ClientId: "replacement", PrivateKeyPem: "synthetic-replacement"})
	clean := secretSweepMessage(t, &iamv1.IssueSAKeyResponse{ClientId: "replacement"})
	spec := kanamepg.SecretSweepSpec{Targets: saKeySweepTargets(t), Settled: time.Minute, Limit: 1}

	for _, action := range []string{"replace", "delete", "same-response"} {
		t.Run(action, func(t *testing.T) {
			id := "aa-" + action
			secretSweepInsert(t, ctx, owner, id, at, true, body)
			cfg := runtime.Config()
			barrier := stageBarrier(t, "SET response_data = COALESCE")
			cfg.ConnConfig.Tracer = barrier
			a := openSecretSweepReplica(t, cfg)
			b := openSecretSweepReplica(t, runtime.Config())
			workerB := kanamepg.NewOpsResponseRedactor(b, "kaname")
			first := secretSweepAsync(ctx, a, spec)
			select {
			case <-barrier.reached:
			case <-ctx.Done():
				t.Fatal("initial reader did not reach the write barrier")
			}

			switch action {
			case "replace":
				// Keep both type and modification timestamp. Only a content
				// check can distinguish this write from the original payload.
				_, err := b.Exec(ctx, "UPDATE kaname.operations SET response_data=$2 WHERE id=$1", id, replacement.Value)
				require.NoError(t, err)
			case "delete":
				_, err := b.Exec(ctx, "DELETE FROM kaname.operations WHERE id=$1", id)
				require.NoError(t, err)
			case "same-response":
				winner, err := workerB.SweepStrandedSecrets(ctx, spec)
				require.NoError(t, err)
				require.Equal(t, kanamepg.SecretSweepResult{Scanned: 1, Redacted: 1}, winner)
			}
			close(barrier.release)
			result := secretSweepFinish(t, ctx, first)
			require.NoError(t, result.err)
			require.Equal(t, kanamepg.SecretSweepResult{Scanned: 1}, result.result)

			switch action {
			case "replace":
				secretSweepRequireRaw(t, ctx, owner, id, 0, replacement.Value)
				after, err := workerB.SweepStrandedSecrets(ctx, spec)
				require.NoError(t, err)
				require.Equal(t, kanamepg.SecretSweepResult{Scanned: 1, Redacted: 1}, after)
				secretSweepRequireRaw(t, ctx, owner, id, 1, clean.Value)
			case "delete":
				var exists bool
				require.NoError(t, owner.QueryRow(ctx, "SELECT EXISTS (SELECT FROM kaname.operations WHERE id=$1)", id).Scan(&exists))
				require.False(t, exists)
			}
		})
	}
}

func TestSweepStrandedSecrets_RespectsReviewProtocolFence(t *testing.T) {
	ctx, owner, runtime := secretSweepDatabase(t)
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	body := secretSweepMessage(t, &iamv1.IssueSAKeyResponse{ClientId: "fixture", PrivateKeyPem: "synthetic-secret"})
	clean := secretSweepMessage(t, &iamv1.IssueSAKeyResponse{ClientId: "fixture"})
	spec := kanamepg.SecretSweepSpec{Targets: saKeySweepTargets(t), Settled: time.Minute, Limit: 1}
	at := secretSweepAt(t, ctx, owner)
	const id = "aa-review-protocol"
	secretSweepInsert(t, ctx, owner, id, at, true, body)
	setPending := func(pending bool) {
		t.Helper()
		tag, err := owner.Exec(ctx, "UPDATE kaname.delivery_protocol SET response_review_pending=$1 WHERE singleton", pending)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
	}
	setPending(true)
	b := openSecretSweepReplica(t, runtime.Config())
	second := kanamepg.NewOpsResponseRedactor(b, "kaname")
	result, err := second.SweepStrandedSecrets(ctx, spec)
	require.NoError(t, err)
	require.Zero(t, result)
	secretSweepRequireRaw(t, ctx, owner, id, 0, body.Value)

	// Pause after read, then close the protocol gate on another connection.
	setPending(false)
	cfg := runtime.Config()
	barrier := stageBarrier(t, "SET response_data = COALESCE")
	cfg.ConnConfig.Tracer = barrier
	a := openSecretSweepReplica(t, cfg)
	first := secretSweepAsync(ctx, a, spec)
	select {
	case <-barrier.reached:
	case <-ctx.Done():
		t.Fatal("sweep did not reach the protocol recheck")
	}
	setPending(true)
	close(barrier.release)
	stale := secretSweepFinish(t, ctx, first)
	require.NoError(t, stale.err)
	require.Equal(t, kanamepg.SecretSweepResult{Scanned: 1}, stale.result)
	secretSweepRequireRaw(t, ctx, owner, id, 0, body.Value)

	// An in-flight protocol change also leaves the row pending.
	setPending(false)
	tx, err := owner.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	_, err = tx.Exec(ctx, "UPDATE kaname.delivery_protocol SET response_review_pending=true WHERE singleton")
	require.NoError(t, err)
	result, err = second.SweepStrandedSecrets(ctx, spec)
	require.NoError(t, err)
	require.Equal(t, kanamepg.SecretSweepResult{Scanned: 1}, result)
	require.NoError(t, tx.Rollback(ctx))
	secretSweepRequireRaw(t, ctx, owner, id, 0, body.Value)

	result, err = second.SweepStrandedSecrets(ctx, spec)
	require.NoError(t, err)
	require.Equal(t, kanamepg.SecretSweepResult{Scanned: 1, Redacted: 1}, result)
	secretSweepRequireRaw(t, ctx, owner, id, 1, clean.Value)

	const absentID = "aa-review-protocol-missing"
	secretSweepInsert(t, ctx, owner, absentID, at, true, body)
	_, err = owner.Exec(ctx, "DELETE FROM kaname.delivery_protocol WHERE singleton")
	require.NoError(t, err)
	result, err = second.SweepStrandedSecrets(ctx, spec)
	require.NoError(t, err)
	require.Zero(t, result)
	secretSweepRequireRaw(t, ctx, owner, absentID, 0, body.Value)
}

type secretSweepPausedMessage struct {
	protoreflect.MessageType
	pause func()
}

func (m secretSweepPausedMessage) New() protoreflect.Message {
	m.pause()
	return m.MessageType.New()
}

var secretSweepFixtureTypeSequence atomic.Uint64

func TestSweepStrandedSecrets_ReleasesConnectionBeforeDecoding(t *testing.T) {
	ctx, owner, runtime := secretSweepDatabase(t)
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	name := fmt.Sprintf("Response%d", secretSweepFixtureTypeSequence.Add(1))
	file, err := protodesc.NewFile(&descriptorpb.FileDescriptorProto{
		Name:    proto.String(name + ".proto"),
		Package: proto.String("kaname.testsweeper"),
		Syntax:  proto.String("proto3"),
		MessageType: []*descriptorpb.DescriptorProto{{
			Name: proto.String(name),
			Field: []*descriptorpb.FieldDescriptorProto{{
				Name: proto.String("private_key_pem"), Number: proto.Int32(1),
				Type: descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
			}},
		}},
	}, nil)
	require.NoError(t, err)
	messageType := dynamicpb.NewMessageType(file.Messages().Get(0))
	reached, release := make(chan struct{}), make(chan struct{})
	require.NoError(t, protoregistry.GlobalTypes.RegisterMessage(secretSweepPausedMessage{
		MessageType: messageType,
		pause: func() {
			close(reached)
			select {
			case <-release:
			case <-ctx.Done():
			}
		},
	}))
	msg := messageType.New()
	msg.Set(msg.Descriptor().Fields().Get(0), protoreflect.ValueOfString("synthetic-original"))
	body := secretSweepMessage(t, msg.Interface())
	const id = "aa-decoding"
	secretSweepInsert(t, ctx, owner, id, secretSweepAt(t, ctx, owner), true, body)

	a := openSecretSweepReplica(t, runtime.Config())
	b := openSecretSweepReplica(t, runtime.Config())
	var startedAt, readyAt, replacedAt time.Time
	require.NoError(t, b.QueryRow(ctx, "SELECT statement_timestamp()").Scan(&startedAt))
	result := secretSweepAsync(ctx, a, kanamepg.SecretSweepSpec{
		Targets: []kanamepg.SecretSweepTarget{{ResponseType: body.TypeUrl, Fields: []string{"private_key_pem"}}},
		Settled: time.Minute, Limit: 1,
	})
	select {
	case <-reached:
	case <-ctx.Done():
		t.Fatal("decoder did not reach its barrier")
	}
	// The one-connection pool must still be usable while decoding is paused.
	require.NoError(t, a.QueryRow(ctx, "SELECT statement_timestamp()").Scan(&readyAt))
	newBody := protowire.AppendString(protowire.AppendTag(nil, 1, protowire.BytesType), "synthetic-replacement")
	require.NoError(t, b.QueryRow(ctx, `
		UPDATE kaname.operations SET response_data=$2 WHERE id=$1 RETURNING statement_timestamp()`, id, newBody).Scan(&replacedAt))
	close(release)
	sweep := secretSweepFinish(t, ctx, result)
	require.NoError(t, sweep.err)
	require.Equal(t, kanamepg.SecretSweepResult{Scanned: 1}, sweep.result)
	secretSweepRequireRaw(t, ctx, owner, id, 0, newBody)
	t.Logf("PostgreSQL read and pool reacquisition took %s; competing write observed %s later",
		readyAt.Sub(startedAt), replacedAt.Sub(readyAt))
}

func TestOpsResponseRedactor_ConcurrentFieldEditsPreserveBothRedactions(t *testing.T) {
	ctx, owner, runtime := secretSweepDatabase(t)
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	const id = "aa-direct-redaction"
	body := secretSweepMessage(t, &iamv1.IssueSAKeyResponse{
		ClientId: "fixture", PrivateKeyPem: "synthetic-private-key", ClientSecret: "synthetic-client-secret",
	})
	clean := secretSweepMessage(t, &iamv1.IssueSAKeyResponse{ClientId: "fixture"})
	secretSweepInsert(t, ctx, owner, id, secretSweepAt(t, ctx, owner), true, body)

	cfg := runtime.Config()
	barrier := stageBarrier(t, "SET response_data = $5")
	cfg.ConnConfig.Tracer = barrier
	a := openSecretSweepReplica(t, cfg)
	b := openSecretSweepReplica(t, runtime.Config())
	done := make(chan error, 1)
	go func() {
		done <- kanamepg.NewOpsResponseRedactor(a, "kaname").RedactResponseField(ctx, id, []string{"private_key_pem"})
	}()
	select {
	case <-barrier.reached:
	case <-ctx.Done():
		t.Fatal("direct redactor did not reach the write barrier")
	}
	redacted, err := kanamepg.NewOpsResponseRedactor(b, "kaname").RedactResponseFields(ctx, id, []string{"client_secret"})
	require.NoError(t, err)
	require.True(t, redacted)
	partlyCleared := secretSweepMessage(t, &iamv1.IssueSAKeyResponse{ClientId: "fixture", PrivateKeyPem: "synthetic-private-key"})
	secretSweepRequireRaw(t, ctx, owner, id, 0, partlyCleared.Value)
	close(barrier.release)
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-ctx.Done():
		t.Fatal("direct redactor did not return within the test budget")
	}
	secretSweepRequireRaw(t, ctx, owner, id, 0, clean.Value)
}

// A single read on the armed connection loses the server response. The test
// releases it only after a separate connection has observed the commit.
type secretSweepLostReplyConn struct {
	net.Conn
	drop    *atomic.Bool
	release <-chan struct{}
}

func (c secretSweepLostReplyConn) Read(dst []byte) (int, error) {
	if !c.drop.Swap(false) {
		return c.Conn.Read(dst)
	}
	<-c.release
	_ = c.Conn.Close()
	return 0, io.ErrUnexpectedEOF
}

func TestSweepStrandedSecrets_ReconcilesLostCommitReply(t *testing.T) {
	ctx, owner, runtime := secretSweepDatabase(t)
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	body := secretSweepMessage(t, &iamv1.IssueSAKeyResponse{ClientId: "fixture", PrivateKeyPem: "synthetic-secret"})
	clean := secretSweepMessage(t, &iamv1.IssueSAKeyResponse{ClientId: "fixture"})
	unknown := &anypb.Any{TypeUrl: "type.googleapis.com/kaname.test.UnregisteredLegacyResponse", Value: []byte{0x0a, 0x01, 0x61}}
	for _, fixture := range []struct {
		name  string
		body  *anypb.Any
		want  []byte
		state int16
	}{
		{"redacted", body, clean.Value, 1},
		{"unreadable", unknown, unknown.Value, 2},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			id := "aa-lost-reply-" + fixture.name
			secretSweepInsert(t, ctx, owner, id, secretSweepAt(t, ctx, owner), true, fixture.body)

			cfg := runtime.Config()
			cfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeExec
			originalDial := cfg.ConnConfig.DialFunc
			release := make(chan struct{})
			defer func() {
				select {
				case <-release:
				default:
					close(release)
				}
			}()
			var drop atomic.Bool
			cfg.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
				conn, err := originalDial(ctx, network, address)
				if err != nil {
					return nil, err
				}
				return secretSweepLostReplyConn{Conn: conn, drop: &drop, release: release}, nil
			}
			cfg.ConnConfig.Tracer = secretSweepTraceFunc(func(_ context.Context, data pgx.TraceQueryStartData) {
				if strings.Contains(data.SQL, "SET response_data = COALESCE") {
					drop.Store(true)
				}
			})
			a := openSecretSweepReplica(t, cfg)
			spec := kanamepg.SecretSweepSpec{
				Targets: []kanamepg.SecretSweepTarget{{ResponseType: fixture.body.TypeUrl, Fields: []string{"private_key_pem"}}},
				Settled: time.Minute, Limit: 1,
			}
			receipt := secretSweepAsync(ctx, a, spec)
			require.Eventually(t, func() bool {
				var checked bool
				err := owner.QueryRow(ctx, `
			SELECT COALESCE(secret_response_state=$3, false) AND response_data=$2
			FROM kaname.operations WHERE id=$1`, id, fixture.want, fixture.state).Scan(&checked)
				return err == nil && checked
			}, 6*time.Second, 10*time.Millisecond, "primary must commit before the first worker loses its receipt")
			close(release)

			result := secretSweepFinish(t, ctx, receipt)
			require.Error(t, result.err)
			require.Zero(t, result.result.Redacted)
			require.Zero(t, result.result.NeedsReview)
			require.Eventually(t, func() bool { return a.Stat().AcquiredConns() == 0 }, 5*time.Second, 10*time.Millisecond)
			require.NoError(t, a.Ping(ctx))
			a.Close()

			b := openSecretSweepReplica(t, runtime.Config())
			retry, err := kanamepg.NewOpsResponseRedactor(b, "kaname").SweepStrandedSecrets(ctx, spec)
			require.NoError(t, err)
			require.Zero(t, retry)
			secretSweepRequireRaw(t, ctx, owner, id, fixture.state, fixture.want)
		})
	}
}
