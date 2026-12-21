// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	internaliam "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/iorihistory"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/testsupport/moduleroster"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

type ioriHistoryTestAuthority func(iorihistory.Primary) (iorihistory.Fence, error)

type ioriRegistrationQueryCounter struct {
	pgx.Tx
	queries int
}

func (c *ioriRegistrationQueryCounter) QueryRow(ctx context.Context, query string, args ...any) pgx.Row {
	c.queries++
	return c.Tx.QueryRow(ctx, query, args...)
}

func (f ioriHistoryTestAuthority) Confirm(_ context.Context, primary iorihistory.Primary, _ string) (iorihistory.Fence, error) {
	return f(primary)
}

func newIORIRegistrationDatabase(t *testing.T) string {
	t.Helper()
	setup, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	// The testcontainers PostgreSQL module defaults to fsync=off. The history
	// admission checks the durable WAL position, so give this test its own primary.
	db, err := postgres.Run(setup, "postgres:16-alpine",
		postgres.WithDatabase("kacho_iam_iori_registration"),
		postgres.WithUsername("iam"),
		postgres.WithPassword("iam"),
		postgres.BasicWaitStrategies(),
		testcontainers.WithCmd("postgres", "-c", "fsync=on"),
	)
	testcontainers.CleanupContainer(t, db)
	require.NoError(t, err)
	dsn, err := db.ConnectionString(setup, "sslmode=disable")
	require.NoError(t, err)
	dsn = pgtest.WithSearchPath(dsn, "kaname,public")
	require.NoError(t, pgtest.Goose(migrations.FS)(setup, dsn))
	return dsn
}

func TestIORIRegistrationPrimaryLifecycle(t *testing.T) {
	if testing.Short() {
		t.Skip("real PostgreSQL registration transaction")
	}
	dsn := newIORIRegistrationDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	primary, err := pgx.Connect(ctx, dsn)
	require.NoError(t, err)
	defer primary.Close(context.Background())
	var fsync string
	require.NoError(t, primary.QueryRow(ctx, "SHOW fsync").Scan(&fsync))
	require.Equal(t, "on", fsync, "history admission requires a durable PostgreSQL fixture")
	writer, err := pgx.Connect(ctx, dsn)
	require.NoError(t, err)
	defer writer.Close(context.Background())
	pool, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	defer pool.Close()
	read := func() pgx.Tx {
		t.Helper()
		tx, err := primary.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		require.NoError(t, err)
		t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
		return tx
	}
	requireUnconfirmed := func(reader *Repository, message string) {
		t.Helper()
		admission, err := reader.OpenIORIHistory(ctx)
		if admission != nil {
			defer func() { require.NoError(t, admission.Close(ctx)) }()
		}
		require.ErrorIs(t, err, errIORIRegistrationUnconfirmed, message)
	}
	authorityCalled := false
	inactiveReader := NewIORIRegistrationReader(pool, ioriHistoryTestAuthority(func(iorihistory.Primary) (iorihistory.Fence, error) {
		authorityCalled = true
		return iorihistory.Fence{}, iorihistory.ErrUnavailable
	}))
	requireUnconfirmed(inactiveReader, "a primary without a bootstrap marker cannot admit history reads")
	require.False(t, authorityCalled, "registration never reaches the external owner without a structural bootstrap marker")
	projectTarget := kaname.RegistrationTarget{Type: "project", ID: "iori-reg-project"}
	unwired := NewIORIRegistrationReader(nil, nil)
	registration, err := unwired.ReadRegistrationSnapshot(ctx, kaname.RegistrationRead{Target: projectTarget, ProjectID: projectTarget.ID})
	require.ErrorIs(t, err, errIORIRegistrationUnconfirmed)
	require.Equal(t, kaname.RegistrationUnavailable, registration.Outcome)
	require.Nil(t, registration.Snapshot)
	projectID, accountID, active, err := unwired.ReadIORIObjectScope(ctx, "project", projectTarget.ID)
	require.ErrorIs(t, err, errIORIRegistrationUnconfirmed)
	require.Empty(t, projectID)
	require.Empty(t, accountID)
	require.False(t, active)
	_, err = primary.Exec(ctx, `CREATE TABLE public.kaname_iori_history_bootstrap (
            singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
            system_identifier bigint NOT NULL, database_oid oid NOT NULL
        );
        INSERT INTO public.kaname_iori_history_bootstrap(system_identifier,database_oid)
        SELECT s.system_identifier,d.oid FROM pg_control_system() s CROSS JOIN pg_database d WHERE d.datname = current_database();
        SELECT kaname.iori_registration_begin_history();`)
	require.NoError(t, err)

	const account, project = "acc1a18042d81fb438d6", "iori-reg-project"
	const app, env = "iap-00000000000000001", "ien-00000000000000002"
	_, err = primary.Exec(ctx, `INSERT INTO kaname.catalog_module(module) VALUES ('iori');
INSERT INTO kaname.catalog_resource(module,resource,dotted,object_type,permanent_project,parent_names,parent_types)
VALUES ('iori','application','iori.application','iori_application',true,ARRAY['project'],ARRAY['project']),
       ('iori','environment','iori.environment','iori_environment',true,ARRAY['parent'],ARRAY['iori_application']);
INSERT INTO kaname.projects(id,account_id,name) VALUES ('iori-reg-project','acc1a18042d81fb438d6','iori-reg-project');`)
	require.NoError(t, err)

	role := fmt.Sprintf("iori_read_%d", primary.PgConn().PID())
	roleSQL := pgx.Identifier{role}.Sanitize()
	_, err = primary.Exec(ctx, "CREATE ROLE "+roleSQL+" LOGIN PASSWORD 'iori-registry-test' NOSUPERUSER NOBYPASSRLS NOINHERIT")
	require.NoError(t, err)
	t.Cleanup(func() {
		cleanup, err := pgx.Connect(context.Background(), dsn)
		if err == nil {
			defer cleanup.Close(context.Background())
			_, _ = cleanup.Exec(context.Background(), "DROP OWNED BY "+roleSQL+"; DROP ROLE "+roleSQL)
		}
	})
	for range 2 {
		_, err = primary.Exec(ctx, `SELECT kaname.authority_protocol_grant_runtime($1::regrole)`, role)
		require.NoError(t, err)
	}
	cfg, err := pgx.ParseConfig(dsn)
	require.NoError(t, err)
	cfg.User, cfg.Password = role, "iori-registry-test"
	runtime, err := pgx.ConnectConfig(ctx, cfg)
	require.NoError(t, err)
	defer runtime.Close(context.Background())
	var mayReadHistory, mayChangeHistory, mayReadPrivate, historyReady bool
	require.NoError(t, runtime.QueryRow(ctx, `SELECT
		has_table_privilege(session_user,'kaname.authority_iori_registration_lifecycle','SELECT'),
		has_table_privilege(session_user,'kaname.authority_iori_registration_lifecycle','INSERT,UPDATE,DELETE,TRUNCATE'),
		has_table_privilege(session_user,'kaname.authority_child_parent_state','SELECT'),
		kaname.iori_registration_history_ready()`).Scan(&mayReadHistory, &mayChangeHistory, &mayReadPrivate, &historyReady))
	require.False(t, mayReadHistory)
	require.True(t, historyReady)
	require.False(t, mayChangeHistory)
	require.False(t, mayReadPrivate)

	application := kaname.RegistrationTarget{Type: "iori_application", ID: app}
	environment := kaname.RegistrationTarget{Type: "iori_environment", ID: env}
	version := time.Unix(1810000000, 0).UTC()
	appChain := []string{"project:" + project, "account:" + account}
	envChain := []string{"iori_application:" + app, "project:" + project, "account:" + account}
	register := func(tx pgx.Tx, target kaname.RegistrationTarget, dotted, relation string, ancestors []string) error {
		t.Helper()
		_, err := tx.Exec(ctx, `INSERT INTO kaname.resource_mirror(object_type,object_id,parent_project_id,parent_account_id,source_version)
            VALUES ($1,$2,$3,$4,$5::timestamptz)`, dotted, target.ID, project, account, version)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO kaname.resource_parent_edge(object_type,object_id,parent_type,parent_id,depth,source_version)
            SELECT $1,$2,split_part(r.ref,':',1),split_part(r.ref,':',2),r.depth,$3::timestamptz
            FROM unnest($4::text[]) WITH ORDINALITY r(ref,depth)`, target.Type, target.ID, version, ancestors)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO kaname.resource_registration_scope(object_type,object_id,project_id,account_id)
            VALUES ($1,$2,$3,$4)`, target.Type, target.ID, project, account)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject,source_version)
            VALUES ($1,$2,$3,$4,$5::timestamptz)`, target.Type, target.ID, relation, ancestors[0], version)
		return err
	}

	old := read()
	var observations int
	require.NoError(t, old.QueryRow(ctx, `SELECT count(*) FROM kaname.iori_registration_history_observation()`).Scan(&observations),
		"read the primary history observation before decoding it")
	require.Equal(t, 1, observations, "the durable primary with a bootstrap marker must yield one observation")
	identity, _, _, err := observeIORIPrimary(ctx, old)
	require.NoError(t, err)
	fence := iorihistory.Fence{Active: true, Primary: identity, Generation: "1", Revision: "1", MinimumFlushLSN: "0/1"}
	checkpointRecorded := false
	reader := NewIORIRegistrationReader(pool, ioriHistoryTestAuthority(func(primary iorihistory.Primary) (iorihistory.Fence, error) {
		if primary != fence.Primary {
			return iorihistory.Fence{}, iorihistory.ErrUnavailable
		}
		if !checkpointRecorded {
			_, err := writer.Exec(ctx, `CREATE TABLE public.iori_test_checkpoint (position int);
				INSERT INTO public.iori_test_checkpoint VALUES (1)`)
			if err != nil {
				return iorihistory.Fence{}, err
			}
			checkpointRecorded = true
		}
		return fence, nil
	}))
	func() {
		admission, err := reader.OpenIORIHistory(ctx)
		require.NoError(t, err)
		defer func() { require.NoError(t, admission.Close(ctx)) }()
		var position int
		require.NoError(t, admission.Transaction().QueryRow(ctx, "SELECT position FROM public.iori_test_checkpoint").Scan(&position))
		require.Equal(t, 1, position, "the decision snapshot must start after the owner's checkpoint confirmation")
		var transactionTime time.Time
		require.NoError(t, admission.Transaction().QueryRow(ctx, "SELECT transaction_timestamp()").Scan(&transactionTime))
		require.True(t, admission.DecisionAt().Equal(transactionTime), "permission conditions keep the exact snapshot clock")
		require.NoError(t, admission.Confirm(ctx))
		fence.Revision = "2"
		require.ErrorIs(t, admission.Confirm(ctx), errIORIRegistrationUnconfirmed, "confirmation must recheck the external revision")
	}()
	object, err := readIORIRegistration(ctx, old, environment)
	require.NoError(t, err)
	require.Equal(t, kaname.RegistrationNeverRegistered, object.outcome)
	tx, err := writer.Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(context.Background())
	require.NoError(t, register(tx, application, "iori.application", "project", appChain))
	require.NoError(t, register(tx, environment, "iori.environment", "parent", envChain))
	require.NoError(t, tx.Commit(ctx))
	object, err = readIORIRegistration(ctx, old, environment)
	require.NoError(t, err)
	require.Equal(t, kaname.RegistrationNeverRegistered, object.outcome, "repeatable read retained its earlier, consistent snapshot")
	require.NoError(t, old.Rollback(ctx))

	live := read()
	object, err = readIORIRegistration(ctx, live, environment)
	require.NoError(t, err)
	require.Equal(t, kaname.RegistrationConfirmed, object.outcome)
	require.Equal(t, version, object.version.UTC())
	require.Equal(t, project, object.projectID)
	require.Equal(t, account, object.accountID)
	require.Equal(t, application, object.ancestors[0])
	liveCount := &ioriRegistrationQueryCounter{Tx: live}
	ancestorsLive, err := registrationAncestorsLive(ctx, liveCount, environment, object)
	require.NoError(t, err)
	require.True(t, ancestorsLive)
	require.Equal(t, 2, liveCount.queries, "read the application gate and provenance together, then check the project gate")
	require.NoError(t, live.Rollback(ctx))
	runtimeTx, err := runtime.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	require.NoError(t, err)
	defer runtimeTx.Rollback(context.Background())
	runtimeObject, err := readIORIRegistration(ctx, runtimeTx, environment)
	require.NoError(t, err)
	require.Equal(t, kaname.RegistrationConfirmed, runtimeObject.outcome, "the grant-runner permits the narrow reader without table privileges")
	ancestorsLive, err = registrationAncestorsLive(ctx, runtimeTx, environment, runtimeObject)
	require.NoError(t, err)
	require.True(t, ancestorsLive, "the same grant-runner permits the combined parent read")
	require.NoError(t, runtimeTx.Rollback(ctx))

	// Use the runtime login and a new snapshot each time, as the project gate does.
	verifyActive := func(want bool) {
		t.Helper()
		fresh, e := runtime.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		require.NoError(t, e)
		defer func() { _ = fresh.Rollback(ctx) }()
		p, a, ok, e := activeRegistrationProject(ctx, fresh, project)
		require.NoError(t, e)
		require.Equal(t, want, ok)
		if want {
			require.Equal(t, project, p)
			require.Equal(t, account, a)
		} else {
			require.Empty(t, p)
			require.Empty(t, a)
		}
	}
	verifyActive(true)
	for i, suspend := range []bool{true, false} {
		tag, e := writer.Exec(ctx, `UPDATE kaname.authority_account_access_state SET suspended=$2,revision=revision+1 WHERE account_id=$1 AND revision=$3`, account, suspend, int64(i))
		require.NoError(t, e)
		require.EqualValues(t, 1, tag.RowsAffected())
		verifyActive(!suspend)
	}

	// Physical deletions for the parent and its child arrive in one transaction.
	withdraw := func(tx pgx.Tx) {
		t.Helper()
		for _, statement := range []string{
			`DELETE FROM kaname.resource_mirror WHERE object_id = ANY($1)`,
			`DELETE FROM kaname.resource_parent_edge WHERE object_id = ANY($1)`,
			`DELETE FROM kaname.relation_fact WHERE object_id = ANY($1)`,
		} {
			_, err := tx.Exec(ctx, statement, []string{app, env})
			require.NoError(t, err)
		}
	}
	aborted, err := writer.Begin(ctx)
	require.NoError(t, err)
	withdraw(aborted)
	require.NoError(t, aborted.Rollback(ctx))
	still := read()
	object, err = readIORIRegistration(ctx, still, environment)
	require.NoError(t, err)
	require.Equal(t, kaname.RegistrationConfirmed, object.outcome)
	require.NoError(t, still.Rollback(ctx))
	// Parent closure keeps the original mirrors and edges, as CloseChildParent does.
	_, err = writer.Exec(ctx, `INSERT INTO kaname.authority_child_parent_state(object_type,object_id,closed_at)
            VALUES ('iori.application',$1,statement_timestamp())`, app)
	require.NoError(t, err)
	sealedParent := read()
	object, err = readIORIRegistration(ctx, sealedParent, environment)
	require.NoError(t, err)
	require.Equal(t, kaname.RegistrationConfirmed, object.outcome, "the child's persisted facts did not change")
	closedCount := &ioriRegistrationQueryCounter{Tx: sealedParent}
	ancestorsLive, err = registrationAncestorsLive(ctx, closedCount, environment, object)
	require.NoError(t, err)
	require.False(t, ancestorsLive, "a parent closed to children cannot support a registration snapshot")
	require.Equal(t, 1, closedCount.queries, "a closed application stops the parent traversal")
	require.NoError(t, sealedParent.Rollback(ctx))
	var parentOpen bool
	require.NoError(t, runtime.QueryRow(ctx, `SELECT kaname.iori_registration_parent_open('iori.application',$1,'iori.environment',$2,$3)`,
		app, env, version).Scan(&parentOpen))
	require.False(t, parentOpen, "runtime reads the verdict without a grant on private child-state rows")
	retire, err := writer.Begin(ctx)
	require.NoError(t, err)
	withdraw(retire)
	require.NoError(t, retire.Commit(ctx))
	closed := read()
	for _, target := range []kaname.RegistrationTarget{application, environment} {
		object, err := readIORIRegistration(ctx, closed, target)
		require.NoError(t, err)
		require.Equal(t, kaname.RegistrationMissingOrMismatch, object.outcome)
	}
	require.NoError(t, closed.Rollback(ctx))
	replay, err := writer.Begin(ctx)
	require.NoError(t, err)
	var retired *pgconn.PgError
	require.ErrorAs(t, register(replay, environment, "iori.environment", "parent", envChain), &retired)
	require.Equal(t, "23001", retired.Code)
	require.Equal(t, "iori_registration_identity_retired", retired.ConstraintName)
	require.NoError(t, replay.Rollback(ctx))

	t.Run("CheckRegistration observes suspension", func(t *testing.T) {
		verifyRegistrationSuspension(t, ctx, pool, cfg, reader.ioriHistory)
	})

	// Independent identity loss is treated like restoring to another database or
	// promoting a new timeline. A surviving ledger row cannot reopen reads.
	_, err = primary.Exec(ctx, `UPDATE kaname.authority_iori_registration_history SET timeline = 'FFFFFFFF'`)
	require.NoError(t, err)
	requireUnconfirmed(reader, "a different local marker needs independent admission")
}

// The same authenticated reader is enrolled in two real projects on one
// publication. Keep the owner confirmation and the caller fixed throughout.
func verifyRegistrationSuspension(t *testing.T, ctx context.Context, pool *pgxpool.Pool, cfg *pgx.ConnConfig, owner IORIHistoryAuthority) {
	t.Helper()
	const name = moduleidentity.AccountPrefix + "iori"
	const peer = "iori-registration/" + name
	ca := moduleroster.NewCA(t, "registration")
	roster, err := moduleidentity.ParseWithIssuers([]string{peer + "=iori-registration-read@own"}, moduleidentity.IssuerSet{"own": {ca.Cert()}})
	require.NoError(t, err)
	type scope struct{ project, account string }
	stage := func(label string) scope {
		t.Helper()
		s := scope{ids.NewID("prj"), ids.NewID("acc")}
		_, e := pool.Exec(ctx, `INSERT INTO kaname.accounts(id,name,owner_user_id)
            SELECT $1,$2,owner_user_id FROM kaname.accounts WHERE id='acc1a18042d81fb438d6'`, s.account, label)
		require.NoError(t, e)
		_, e = pool.Exec(ctx, `INSERT INTO kaname.projects(id,account_id,name) VALUES($1,$2,$3)`, s.project, s.account, label)
		require.NoError(t, e)
		return s
	}
	a, b := stage("iori-first"), stage("iori-second")
	grants, err := moduleidentity.ParseIORIProjectGrants(roster, []string{peer + "=" + a.project + "/" + a.account, peer + "=" + b.project + "/" + b.account})
	require.NoError(t, err)
	halves, err := NewCatalogRepo(pool).ReadCatalogHalves(ctx)
	require.NoError(t, err)
	bundle, err := granteffect.NewBundle(ctx, authzmodel.DSL, halves, granteffect.ProjectorVersion)
	require.NoError(t, err)
	head, err := New(pool, nil).BootstrapCatalogPublication(ctx, bundle, nil)
	require.NoError(t, err)

	config := pool.Config()
	config.ConnConfig = cfg.Copy()
	runtime, err := pgxpool.NewWithConfig(ctx, config)
	require.NoError(t, err)
	defer runtime.Close()
	reader := NewIORIRegistrationReader(runtime, owner)
	gate := authzguard.NewIORIReadGate(roster, grants, reader)
	handler := internaliam.NewHandler(nil, nil).WithRegistrationReader(reader, gate)
	caller := ca.PeerContext(t, "spiffe://"+moduleroster.DomainName+"/ns/iori-registration/sa/"+name)
	check := func(s scope, active bool) {
		t.Helper()
		out, e := handler.CheckRegistration(caller, &iamv1.CheckRegistrationRequest{
			Object: "project:" + s.project, ProjectId: s.project, TraceId: "suspension", ModelRevision: head.Revision, ModelDigest: head.Digest,
		})
		require.NoError(t, e)
		if !active {
			require.Equal(t, iamv1.CheckRegistrationOutcome_CHECK_REGISTRATION_OUTCOME_MISSING_OR_MISMATCH, out.GetOutcome())
			require.Nil(t, out.GetSnapshot())
			return
		}
		require.Equal(t, iamv1.CheckRegistrationOutcome_CHECK_REGISTRATION_OUTCOME_CONFIRMED, out.GetOutcome())
		require.True(t, out.GetSnapshot().GetActive())
		require.Equal(t, s.project, out.GetSnapshot().GetProjectId())
		require.Equal(t, s.account, out.GetSnapshot().GetAccountId())
	}
	check(a, true)
	check(b, true)
	for i, held := range []bool{true, false} {
		SetAccountSuspensionForTest(t, ctx, pool, bundle, a.account, held, int64(i))
		check(a, !held)
		check(b, true)
	}
}
