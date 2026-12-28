// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os/exec"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/iamtemplate"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
)

func TestBindingRegistrationCommitObserver(t *testing.T) {
	if testing.Short() {
		t.Skip("requires a durable PostgreSQL 16 fixture")
	}

	const run = "0123456789ab"
	const schema = "kaname_kind_aa11_" + run
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()

	// The shared pgtest server starts with fsync=off. Start this disposable
	// server with durable WAL and apply the same embedded product migrations.
	container, err := postgres.Run(ctx, "postgres:16-alpine",
		postgres.WithDatabase("kacho_aa11_registration_template"),
		postgres.BasicWaitStrategies(),
		testcontainers.WithCmd("postgres", "-c", "fsync=on"))
	testcontainers.CleanupContainer(t, container)
	require.NoError(t, err)
	dsn, err := container.ConnectionString(ctx, "sslmode=disable")
	require.NoError(t, err)
	dsn = pgtest.WithSearchPath(dsn, "kaname,public")
	require.NoError(t, iamtemplate.Migrate(ctx, dsn))
	t.Run("selector-role", func(t *testing.T) {
		testBindingObserverRoleOrder(t, ctx, dsn, schema, run)
	})
	admin, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	pgtest.ClosePoolAtEnd(t, admin)

	var version, applied int
	var fsync, syncCommit string
	require.NoError(t, admin.QueryRow(ctx, `
		SELECT current_setting('server_version_num')::int, current_setting('fsync'),
		       current_setting('synchronous_commit'),
		       (SELECT count(*) FROM public.goose_db_version WHERE version_id>0 AND is_applied)
	`).Scan(&version, &fsync, &syncCommit, &applied))
	require.Equal(t, 16, version/10000)
	require.Equal(t, "on", fsync)
	require.Equal(t, "on", syncCommit)
	shipped, err := fs.Glob(migrations.FS, "*.sql")
	require.NoError(t, err)
	require.NotEmpty(t, shipped)
	require.Equal(t, len(shipped), applied)
	t.Run("root-waits", func(t *testing.T) {
		testBindingRootWaits(t, ctx, admin)
	})

	inviter, account := kac127SeedUserAndAccount(t, ctx, admin, "commit-observer")
	runtime, role := deliveryProtocolRuntime(t, ctx, admin)
	r := protocolRig{ctx: ctx, admin: admin, runtime: runtime, role: role,
		repo: kanamepg.New(runtime, nil), bundle: semanticBundleDB(t, ctx, admin)}
	owner := lifecycleOwner(r)
	email := func(slot int) string {
		return fmt.Sprintf("binding-reg-%s-%d@kaname.example.test", run, slot)
	}
	seed, err := owner.Writer(ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(seed)
	pending, _, err := seed.UsersW().InsertPending(ctx, domain.User{
		ID: domain.UserID(ids.NewID(domain.PrefixUser)), AccountID: domain.AccountID(account),
		Email: domain.Email(email(1)), InviteStatus: domain.InviteStatusPending, InvitedBy: domain.UserID(inviter),
	}, time.Now().Add(time.Hour))
	require.NoError(t, err)
	require.NoError(t, seed.Commit(ctx))

	require.NoError(t, owner.PrepareAuthorityBundle(ctx, r.bundle))
	full, _ := fullContractActivate(t, r)
	participant, err := kanamepg.NewHumanAdmissionParticipant(ctx, full, r.bundle)
	require.NoError(t, err)
	store := kanamepg.NewRegistrationStore(runtime).WithHumanAdmissionParticipant(participant)
	observed := &personalBootstrapRegistrationObserver{regStore: regStore{inner: store}}
	registrar, _, _ := admissionRegistrar(t, r, observed)

	statements := renderBindingCommitObserver(t, ctx, schema, "kaname", run)
	prepareBindingCommitSchema(t, ctx, admin, schema)
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 8*time.Second)
		defer stop()
		execBindingCommitObserverSQL(t, cleanup, admin, "cleanup", statements.Cleanup)
	})
	execBindingCommitObserverSQL(t, ctx, admin, "install", statements.Install)
	var private bool
	require.NoError(t, admin.QueryRow(ctx, `
		SELECT NOT has_schema_privilege($1::name,$2,'USAGE,CREATE')
		   AND NOT has_table_privilege($1::name,$2||'.registration_commits','SELECT,INSERT,UPDATE,DELETE')
		   AND NOT has_function_privilege($1::name,$2||'.capture_registration_commit()','EXECUTE')
	`, role, schema).Scan(&private))
	require.True(t, private, "the normal runtime LOGIN cannot access the observer")

	dbClock := func() int64 {
		t.Helper()
		var now int64
		require.NoError(t, admin.QueryRow(ctx, `
			SELECT floor(extract(epoch FROM clock_timestamp())*1000000)::bigint*1000
		`).Scan(&now))
		return now
	}
	freshCtx, stopFresh := context.WithCancel(ctx)
	defer stopFresh()
	barrier, result := startParallelAdmission(t, freshCtx, r, store, email(0))
	candidate := waitParallelAdmissionApplied(t, "fresh", barrier, result)
	var visible bool
	require.NoError(t, admin.QueryRow(ctx, `
		SELECT EXISTS (SELECT FROM `+schema+`.registration_commits)
		    OR EXISTS (SELECT FROM kaname.audit_outbox
		               WHERE event_type='iam.user.registered' AND event_payload->>'user_id'=$1)
	`, candidate.UserID).Scan(&visible))
	require.False(t, visible, "the audit event and receipt stay private until the registration commits")
	freshStart := dbClock()
	fresh := finishParallelAdmission(t, ctx, barrier, result)
	freshEnd := dbClock()
	require.False(t, fresh.Invited)
	require.Equal(t, candidate.UserID, fresh.View.User.ID)

	invitedStart := dbClock()
	invited, err := registrar.Execute(ctx, registration.Input{
		Email: email(1), Password: "correct-horse-battery-staple-9",
	})
	invitedEnd := dbClock()
	require.NoError(t, observed.err)
	require.NoError(t, err)
	require.True(t, invited.Invited)
	require.Equal(t, pending.ID, invited.View.User.ID)
	require.Equal(t, pending.AccountID, invited.View.User.AccountID)

	resultSets := execBindingCommitObserverSQL(t, ctx, admin, "collect", statements.Collect)
	require.Len(t, resultSets, 3)
	require.Len(t, resultSets[1].Rows, 1)
	require.Len(t, resultSets[1].Rows[0], 1)
	var receipts []struct {
		Slot           int           `json:"slot"`
		UserID         domain.UserID `json:"user_id"`
		Invited        bool          `json:"invited"`
		BeforeCommitNS int64         `json:"before_commit_ns"`
	}
	decodeReceipts := json.NewDecoder(bytes.NewReader(resultSets[1].Rows[0][0]))
	decodeReceipts.DisallowUnknownFields()
	require.NoError(t, decodeReceipts.Decode(&receipts))
	require.Len(t, receipts, 2)
	for _, want := range []struct {
		out        registration.Output
		start, end int64
	}{{fresh, freshStart, freshEnd}, {invited, invitedStart, invitedEnd}} {
		slot := 0
		if want.out.Invited {
			slot = 1
		}
		receipt := receipts[slot]
		require.Equal(t, slot, receipt.Slot)
		require.Equal(t, want.out.View.User.ID, receipt.UserID)
		require.Equal(t, want.out.Invited, receipt.Invited)
		require.GreaterOrEqual(t, receipt.BeforeCommitNS, want.start)
		require.LessOrEqual(t, receipt.BeforeCommitNS, want.end)
		require.Zero(t, receipt.BeforeCommitNS%1000)
		requireBindingRegistrationAudit(t, ctx, admin, want.out)
	}

	execBindingCommitObserverSQL(t, ctx, admin, "cleanup", statements.Cleanup)
	var cleaned bool
	require.NoError(t, admin.QueryRow(ctx, `
		SELECT to_regclass($1||'.plans') IS NOT NULL
		   AND to_regclass($1||'.registration_commits') IS NULL
		   AND to_regprocedure($1||'.capture_registration_commit()') IS NULL
		   AND NOT EXISTS (SELECT FROM pg_trigger
		                   WHERE tgrelid='kaname.audit_outbox'::regclass AND tgname=$2)
	`, schema, "aa11_registration_commit_"+run).Scan(&cleaned))
	require.True(t, cleaned, "cleanup removes only the registration observer")
	requireBindingRegistrationAudit(t, ctx, admin, fresh)
	requireBindingRegistrationAudit(t, ctx, admin, invited)
	testCommitObserverControls(t, ctx, admin, schema, run)
}

// Exercise malformed histories only on synthetic relations. An invalid
// receipt must invalidate the measurement, without rolling back the writer.
func testCommitObserverControls(t *testing.T, ctx context.Context, admin *pgxpool.Pool, schema, run string) {
	t.Helper()
	statements := renderBindingCommitObserver(t, ctx, schema, "aa11_source", run)
	execute := func(sql string) {
		t.Helper()
		execBindingCommitObserverSQL(t, ctx, admin, "control", sql)
	}
	execute(`CREATE SCHEMA aa11_source;
		CREATE TABLE aa11_source.users (id text PRIMARY KEY, account_id text, email text);
		CREATE TABLE aa11_source.human_sessions (id text PRIMARY KEY, user_id text, assurance_level text);
		CREATE TABLE aa11_source.audit_outbox (id text PRIMARY KEY, event_type text, tenant_account_id text,
			event_payload jsonb, status text);
		INSERT INTO aa11_source.users VALUES ('u','a','binding-reg-` + run + `-0@kaname.example.test'),
			('outside','a','binding-reg-111111111111-1@kaname.example.test'),
			('padded','a','binding-reg-` + run + `-01@kaname.example.test');`)
	execute(statements.Install)
	execute(statements.Install)
	const session = `INSERT INTO aa11_source.human_sessions VALUES ('s','u','1');`
	event := func(id, user string) string {
		return fmt.Sprintf(`INSERT INTO aa11_source.audit_outbox VALUES
			('%s','iam.user.registered','a','{"user_id":"%s","session_id":"s","invited":false}','pending');`, id, user)
	}
	assertEvidence := func(t *testing.T, count int, valid bool) {
		t.Helper()
		var receipts int
		require.NoError(t, admin.QueryRow(ctx, `SELECT count(*) FROM `+schema+`.registration_commits`).Scan(&receipts))
		require.Equal(t, count, receipts)
		results := execBindingCommitObserverSQL(t, ctx, admin, "control inventory", statements.Collect)
		require.Len(t, results, 3)
		require.Len(t, results[1].Rows, 1)
		require.Equal(t, valid, results[1].Rows[0][0] != nil)
	}
	audit := event("event", "u")
	reset := `TRUNCATE aa11_source.audit_outbox, aa11_source.human_sessions, ` + schema + `.registration_commits;`
	t.Run("rollback", func(t *testing.T) {
		execute("BEGIN;" + session + audit + "ROLLBACK;")
		execute(event("outside", "outside") + event("padded", "padded"))
		assertEvidence(t, 0, false)
	})
	t.Run("delivery", func(t *testing.T) {
		execute(reset + "BEGIN;" + session + audit + "COMMIT;")
		execute("UPDATE aa11_source.audit_outbox SET status='sent';")
		assertEvidence(t, 1, true)
		execute("DELETE FROM aa11_source.audit_outbox;")
		assertEvidence(t, 1, false)
	})
	for _, tc := range []struct {
		name, sql string
		count     int
	}{
		{"other-transaction", "BEGIN;" + session + "COMMIT;BEGIN;" + audit + "COMMIT;", 1},
		{"session-subtransaction", "BEGIN;SAVEPOINT nested;" + session + "RELEASE nested;" + audit + "COMMIT;", 1},
		{"audit-subtransaction", "BEGIN;SAVEPOINT nested;" + audit + "RELEASE nested;" + session + "COMMIT;", 1},
		{"duplicate", "BEGIN;" + audit + session + event("other", "u") + "COMMIT;", 2},
		{"async", "BEGIN;SET LOCAL synchronous_commit=off;" + session + audit + "COMMIT;", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			execute(reset + tc.sql)
			assertEvidence(t, tc.count, false)
		})
	}
	execute("ALTER TABLE aa11_source.audit_outbox DISABLE TRIGGER aa11_registration_commit_" + run)
	execute(statements.Cleanup)
	execute(statements.Cleanup)
	execute(`DROP TABLE aa11_source.audit_outbox, aa11_source.human_sessions, aa11_source.users;
		DROP SCHEMA aa11_source;`)
}

type bindingCommitObserverStatements struct {
	Install, Collect, Cleanup string
}

func renderBindingCommitObserver(t *testing.T, ctx context.Context, schema, tables, run string) bindingCommitObserverStatements {
	t.Helper()
	const render = `
import importlib.util
import json
import sys

path, observer, tables, run = sys.argv[1:]
spec = importlib.util.spec_from_file_location("binding_commit_observer", path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
print(json.dumps({
    key: module.render_observer_sql(getattr(module, key.upper() + "_SQL"), observer, tables, run)
    for key in ("install", "collect", "cleanup")
}))
`
	command := exec.CommandContext(ctx, "python3", "-I", "-B", "-c", render,
		"../../../../operator/test/kind/binding-commit-observer.py", schema, tables, run)
	rendered, err := command.Output()
	require.NoError(t, err, "rendering the Kind observer requires local python3")
	var statements bindingCommitObserverStatements
	require.NoError(t, json.Unmarshal(rendered, &statements))
	require.NotEmpty(t, statements.Install)
	require.NotEmpty(t, statements.Collect)
	require.NotEmpty(t, statements.Cleanup)
	return statements
}

func execBindingCommitObserverSQL(t *testing.T, ctx context.Context, admin *pgxpool.Pool, stage, sql string) []*pgconn.Result {
	t.Helper()
	conn, err := admin.Acquire(ctx)
	require.NoError(t, err)
	defer conn.Release()
	results, err := conn.Conn().PgConn().Exec(ctx, sql).ReadAll()
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			t.Fatalf("AA-11 registration observer %s failed with SQLSTATE %s", stage, pgErr.Code)
		}
		t.Fatalf("AA-11 registration observer %s failed", stage)
	}
	return results
}

func requireBindingRegistrationAudit(t *testing.T, ctx context.Context, admin *pgxpool.Pool, out registration.Output) {
	t.Helper()
	var exact bool
	require.NoError(t, admin.QueryRow(ctx, `
		SELECT count(*)=1 AND coalesce(bool_and(a.tenant_account_id=$2
		    AND a.event_payload->'invited'=to_jsonb($4::boolean)
		    AND EXISTS (SELECT FROM kaname.human_sessions s
		                WHERE s.id=$3 AND s.id=a.event_payload->>'session_id' AND s.user_id=$1
		                  AND s.assurance_level='1' AND s.xmin=a.xmin)),false)
		FROM kaname.audit_outbox a
		WHERE a.event_type='iam.user.registered' AND a.event_payload->>'user_id'=$1
	`, out.View.User.ID, out.View.User.AccountID, out.View.Session.ID, out.Invited).Scan(&exact))
	require.True(t, exact, "registration emits one normal audit event with its exact session and transaction")
}

func prepareBindingCommitSchema(t *testing.T, ctx context.Context, admin *pgxpool.Pool, schema string) {
	t.Helper()
	execBindingCommitObserverSQL(t, ctx, admin, "create P8 marker", `
		BEGIN;
		CREATE SCHEMA `+schema+`;
		COMMENT ON SCHEMA `+schema+` IS 'Kaname Kind AA-11 binding window observer';
		REVOKE ALL ON SCHEMA `+schema+` FROM PUBLIC;
		CREATE TABLE `+schema+`.plans (fixture_marker boolean);
		COMMIT;
	`)
}
