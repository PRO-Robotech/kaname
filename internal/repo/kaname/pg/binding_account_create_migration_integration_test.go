// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	accountapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	bindingAccountCreateVerifier = "kaname.authority_binding_stage_rebase_publication_v3(text,text[],jsonb,bigint,uuid,integer,integer)"
	bindingAccountCreateProducer = "kaname._authority_binding_record_account_create_v1()"
	bindingAccountCreateJournal  = "ALTER TABLE ONLY kaname_reconcile.binding_account_create_delta "
	bindingAccountCreateDropPK   = bindingAccountCreateJournal + "DROP CONSTRAINT binding_account_create_delta_pkey"
	bindingAccountCreateAddPK    = bindingAccountCreateJournal + "ADD CONSTRAINT binding_account_create_delta_pkey PRIMARY KEY (slot)"
)

type bindingAccountCreateV2 struct {
	oid, owner uint32
	body, acl  string
}

func bindingAccountCreatePreviousVerifier(t *testing.T, r protocolRig) bindingAccountCreateV2 {
	t.Helper()
	var v bindingAccountCreateV2
	var validOwner bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT p.oid,p.proowner,p.prosrc,coalesce(p.proacl::text,''),
		p.proowner=n.nspowner AND p.proowner=current_user::regrole
		FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
		WHERE p.oid=to_regprocedure($1)`, bindingVerificationGlobal).Scan(&v.oid, &v.owner, &v.body, &v.acl, &validOwner))
	require.True(t, validOwner, "v2 must belong to the migration and schema owner")
	var executable bool
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT has_function_privilege(current_user,$1,'EXECUTE')`,
		bindingVerificationGlobal).Scan(&executable))
	require.True(t, executable)
	return v
}

func bindingAccountCreateCatalog(t *testing.T, r protocolRig, present bool) {
	t.Helper()
	var routines, relations, triggers int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
		(SELECT count(p) FROM unnest(ARRAY[to_regprocedure($1),to_regprocedure($2)]) f(p)),
		(SELECT count(c) FROM unnest(ARRAY[
			to_regclass('kaname_reconcile.binding_account_create_delta'),
			to_regclass('kaname_reconcile.binding_account_create_delta_pkey'),
			to_regclass('kaname_reconcile.binding_account_create_delta_xid'),
			to_regclass('kaname.binding_account_create_pointer_subject'),
			to_regclass('kaname.binding_account_create_mirror_parent')]) rel(c)),
		(SELECT count(*) FROM pg_trigger WHERE tgrelid='kaname.authority_binding_epoch'::regclass
			AND tgname='binding_account_create_delta')`, bindingAccountCreateVerifier, bindingAccountCreateProducer).
		Scan(&routines, &relations, &triggers))
	if !present {
		require.Zero(t, routines)
		require.Zero(t, relations)
		require.Zero(t, triggers)
		return
	}
	require.Equal(t, 2, routines)
	require.Equal(t, 5, relations)
	require.Equal(t, 1, triggers)
	var valid int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM pg_proc p
		JOIN pg_namespace n ON n.oid=p.pronamespace
		WHERE p.oid IN (to_regprocedure($1),to_regprocedure($2))
			AND p.proowner=n.nspowner AND p.proowner=current_user::regrole
			AND p.prosecdef
			AND has_function_privilege($3::name,p.oid,'EXECUTE')=(p.oid=to_regprocedure($1))
			AND (EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
				WHERE a.grantee=0 AND a.grantor=p.proowner AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
				=(p.oid=to_regprocedure($1))
			AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
				WHERE a.grantee<>p.proowner AND (a.grantee<>0 OR a.is_grantable))`,
		bindingAccountCreateVerifier, bindingAccountCreateProducer, r.role).Scan(&valid))
	require.Equal(t, 2, valid)

	var privateJournal bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT c.relowner=n.nspowner AND c.relowner=current_user::regrole
		AND NOT has_table_privilege($1::name,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
		AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
			WHERE a.grantee<>c.relowner)
		FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
		WHERE c.oid='kaname_reconcile.binding_account_create_delta'::regclass`, r.role).Scan(&privateJournal))
	require.True(t, privateJournal)
}

// The trace distinguishes an accepted predecessor from a strict fallback
// and shows the optional entry which disappeared during a live downgrade.
type bindingAccountCreateMigrationTrace struct {
	bindingDeltaRollbackTrace
	verifiers []string
}

func (tr *bindingAccountCreateMigrationTrace) TraceQueryStart(ctx context.Context, c *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	switch {
	case strings.Contains(q.SQL, verificationRebase):
		tr.verifiers = append(tr.verifiers, "v2")
	case strings.Contains(q.SQL, creationRebaseCall):
		tr.verifiers = append(tr.verifiers, "v3")
	case strings.Contains(q.SQL, inviteRebaseCall):
		tr.verifiers = append(tr.verifiers, "v4")
	}
	return tr.bindingDeltaRollbackTrace.TraceQueryStart(ctx, c, q)
}

// Seed historical storage before FULL activation, with all shipped triggers in
// place. These external objects lie outside the project binding under test.
func seedBindingAccountCreateMigrationPopulation(t *testing.T, r protocolRig) {
	t.Helper()
	const (
		rows      = 16384
		batchSize = 512
	)
	// Each pointer's unique subject takes a transaction-level advisory lock.
	// Commit each batch to release the locks before inserting the next batch.
	for first := 1; first <= rows; first += batchSize {
		last := min(first+batchSize-1, rows)
		mirror, err := r.admin.Exec(r.ctx, `INSERT INTO kaname.resource_mirror
			(object_type,object_id,parent_account_id)
			SELECT 'vpc.network','create-migration-population-'||i,
				CASE WHEN i%2=0 THEN $1 ELSE $2 END
			FROM generate_series($3::int,$4::int) i`, r.a, r.b, first, last)
		require.NoError(t, err, "mirror batch %d..%d", first, last)
		require.EqualValues(t, last-first+1, mirror.RowsAffected())

		pointer, err := r.admin.Exec(r.ctx, `INSERT INTO kaname.resource_registration_pointer
			(module,object_type,object_id,relation,subject,source_version)
			SELECT 'vpc','vpc_network','create-migration-population-'||i,'reader',
				'user:create-migration-population-'||i,statement_timestamp()
			FROM generate_series($1::int,$2::int) i`, first, last)
		require.NoError(t, err, "pointer batch %d..%d", first, last)
		require.EqualValues(t, last-first+1, pointer.RowsAffected())
	}
}

type bindingAccountCreateIndexRows struct {
	pointer, mirror int64
}

func bindingAccountCreateMigrationRows(t *testing.T, r protocolRig) bindingAccountCreateIndexRows {
	t.Helper()
	var rows bindingAccountCreateIndexRows
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
		(SELECT count(*) FROM ONLY kaname.resource_registration_pointer),
		(SELECT count(*) FROM ONLY kaname.resource_mirror)`).Scan(&rows.pointer, &rows.mirror))
	return rows
}

type bindingAccountCreateDDLStep struct {
	name       string
	start, end time.Time
	backend    uint32
	ok         bool
}

type bindingAccountCreateDDLKey struct{}

type bindingAccountCreateDDLTrace struct {
	steps []bindingAccountCreateDDLStep
}

func (*bindingAccountCreateDDLTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	sql := strings.TrimSuffix(strings.TrimSpace(q.SQL), ";")
	var name string
	switch {
	case sql == "SELECT kaname.authority_protocol_drain()":
		name = "drain"
	case strings.HasPrefix(sql, "CREATE INDEX "):
		name, _, _ = strings.Cut(strings.TrimPrefix(sql, "CREATE INDEX "), " ")
	case sql == "commit":
		name = "commit"
	default:
		return ctx
	}
	return context.WithValue(ctx, bindingAccountCreateDDLKey{}, bindingAccountCreateDDLStep{
		name: name, start: time.Now(), backend: conn.PgConn().PID(),
	})
}

func (tr *bindingAccountCreateDDLTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryEndData) {
	step, ok := ctx.Value(bindingAccountCreateDDLKey{}).(bindingAccountCreateDDLStep)
	if !ok {
		return
	}
	step.end = time.Now()
	step.ok = q.Err == nil && (step.name != "commit" || q.CommandTag.String() == "COMMIT")
	tr.steps = append(tr.steps, step)
}

func (tr *bindingAccountCreateDDLTrace) check(t *testing.T, phase string, version int64, rows bindingAccountCreateIndexRows, migrationErr error) {
	t.Helper()
	steps := tr.steps
	tr.steps = nil
	var names []string
	for _, step := range steps {
		t.Logf("C07 phase=%s migration=%d step=%s round_trip=%s success=%t",
			phase, version, step.name, step.end.Sub(step.start), step.ok)
		names = append(names, step.name)
	}
	require.NoError(t, migrationErr)

	expected := []string{"drain"}
	if phase != "down" {
		expected = append(expected, "binding_account_create_pointer_subject",
			"binding_account_create_mirror_parent", "binding_account_create_delta_xid")
	}
	require.Equal(t, append(expected, "commit"), names)
	drain, commit := steps[0], steps[len(steps)-1]
	for _, step := range steps {
		require.True(t, step.ok, step.name)
		require.Equal(t, drain.backend, step.backend, step.name)
	}

	// PostgreSQL acquires the barrier during drain and releases it during
	// COMMIT. Bracket the hold with the client-observed statement boundaries.
	t.Logf("C07 phase=%s migration=%d pointer_rows=%d mirror_rows=%d drain_hold_lower=%s drain_hold_upper=%s",
		phase, version, rows.pointer, rows.mirror, commit.start.Sub(drain.end), commit.end.Sub(drain.start))
	if phase != "down" {
		var indexTotal time.Duration
		for _, step := range steps[1 : len(steps)-1] {
			indexTotal += step.end.Sub(step.start)
		}
		// The migration creates the journal and its index in one transaction.
		t.Logf("C07 phase=%s migration=%d create_index_total=%s journal_rows_at_build=0", phase, version, indexTotal)
	}
}

func TestBindingAccountCreateMigrationRoundTrip(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	stage, previous := historicalMigrationStage(t, "_binding_account_create_delta.sql")
	require.EqualValues(t, 20261228044317, stage.version)
	require.EqualValues(t, 20261228044314, previous)
	ancestor := migrationStage{source: stage.source, version: previous}
	r := writerProtocolRig(t, ancestor)
	base := context.WithoutCancel(r.ctx)
	ddlTrace := &bindingAccountCreateDDLTrace{}
	conn := r.admin.Config().ConnConfig
	conn.Tracer = ddlTrace
	db := stdlib.OpenDB(*conn)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	provider := stagedMigrationProvider(t, db, ancestor.source)
	observe := bindingC06History(t, provider, "create")
	observe(t, r, "initial", previous)
	ddlTrace.steps = nil
	var serverVersion int
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT current_setting('server_version_num')::integer`).Scan(&serverVersion))
	require.Equal(t, 16, serverVersion/10000)
	t.Logf("server_version_num=%d", serverVersion)

	target := seedBindingPublicationTarget(t, r, r.a, "create_rt", "project")
	drifts := []struct {
		name, change, repair string
	}{
		{
			"missing-verifier",
			"ALTER FUNCTION " + bindingAccountCreateVerifier + " RENAME TO binding_test_hidden_verifier",
			"ALTER FUNCTION kaname.binding_test_hidden_verifier(text,text[],jsonb,bigint,uuid,integer,integer) RENAME TO authority_binding_stage_rebase_publication_v3",
		},
		{
			"missing-index",
			"ALTER INDEX kaname_reconcile.binding_account_create_delta_xid RENAME TO binding_test_hidden_xid",
			"ALTER INDEX kaname_reconcile.binding_test_hidden_xid RENAME TO binding_account_create_delta_xid",
		},
		{
			"missing-primary-key",
			bindingAccountCreateDropPK,
			bindingAccountCreateAddPK,
		},
		{
			"renamed-primary-key",
			bindingAccountCreateJournal + "RENAME CONSTRAINT binding_account_create_delta_pkey TO binding_test_hidden_pkey",
			bindingAccountCreateJournal + "RENAME CONSTRAINT binding_test_hidden_pkey TO binding_account_create_delta_pkey",
		},
		{
			"unique-instead-of-primary-key",
			bindingAccountCreateDropPK + "; " + bindingAccountCreateJournal + "ADD CONSTRAINT binding_account_create_delta_pkey UNIQUE (slot)",
			bindingAccountCreateDropPK + "; " + bindingAccountCreateAddPK,
		},
		{
			"deferrable-primary-key",
			bindingAccountCreateDropPK + "; " + bindingAccountCreateAddPK + " DEFERRABLE",
			bindingAccountCreateDropPK + "; " + bindingAccountCreateAddPK,
		},
		{
			"wrong-primary-key-column",
			bindingAccountCreateDropPK + "; " + bindingAccountCreateJournal + "ADD CONSTRAINT binding_account_create_delta_pkey PRIMARY KEY (event_xid)",
			bindingAccountCreateDropPK + "; " + bindingAccountCreateAddPK,
		},
		{
			"disabled-trigger",
			"ALTER TABLE ONLY kaname.authority_binding_epoch DISABLE TRIGGER binding_account_create_delta",
			"ALTER TABLE ONLY kaname.authority_binding_epoch ENABLE ALWAYS TRIGGER binding_account_create_delta",
		},
		{
			"wrong-index-collation",
			`DROP INDEX kaname.binding_account_create_pointer_subject;
			 CREATE INDEX binding_account_create_pointer_subject ON kaname.resource_registration_pointer(subject COLLATE "C")`,
			`DROP INDEX kaname.binding_account_create_pointer_subject;
			 CREATE INDEX binding_account_create_pointer_subject ON kaname.resource_registration_pointer(subject)`,
		},
		{
			"wrong-index-class",
			`DROP INDEX kaname.binding_account_create_mirror_parent;
			 CREATE INDEX binding_account_create_mirror_parent ON kaname.resource_mirror(parent_account_id text_pattern_ops)`,
			`DROP INDEX kaname.binding_account_create_mirror_parent;
			 CREATE INDEX binding_account_create_mirror_parent ON kaname.resource_mirror(parent_account_id)`,
		},
		{
			"wrong-index-key",
			`DROP INDEX kaname.binding_account_create_mirror_parent;
			 CREATE INDEX binding_account_create_mirror_parent ON kaname.resource_mirror(parent_project_id)`,
			`DROP INDEX kaname.binding_account_create_mirror_parent;
			 CREATE INDEX binding_account_create_mirror_parent ON kaname.resource_mirror(parent_account_id)`,
		},
	}
	// Goose applies migration reversals in descending order. Execute the two
	// shipped bodies directly to isolate producer drift with all v3 objects kept.
	publicationSQL, err := migrations.FS.ReadFile("20261228044314_binding_publication_full.sql")
	require.NoError(t, err)
	_, publication, ok := strings.Cut(string(publicationSQL), "-- +goose Up")
	require.True(t, ok)
	publicationUp, publicationDown, ok := strings.Cut(publication, "-- +goose Down")
	require.True(t, ok)
	drifts = append(drifts, struct{ name, change, repair string }{
		"old-publisher", publicationDown, publicationUp,
	})
	driftTargets := make([]bindingPublicationTarget, 0, len(drifts))
	// Keep descriptive subtest names independent of the bounded role name.
	for i := range drifts {
		driftTargets = append(driftTargets, seedBindingPublicationTarget(t, r, r.a, "drift_"+strconv.Itoa(i), "project"))
	}
	r = bindingFunctionalRequestRig(t, r, base)
	seedBindingAccountCreateMigrationPopulation(t, r)
	populated := bindingAccountCreateMigrationRows(t, r)
	r = bindingFunctionalRequestRig(t, r, base)
	r.repo, _ = fullContractActivate(t, r)

	role := pgx.Identifier{r.role}.Sanitize()
	_, err = r.admin.Exec(r.ctx, "ALTER DEFAULT PRIVILEGES IN SCHEMA kaname GRANT EXECUTE ON FUNCTIONS TO "+role+" WITH GRANT OPTION; "+
		"ALTER DEFAULT PRIVILEGES IN SCHEMA kaname_reconcile GRANT ALL ON TABLES TO "+role+", PUBLIC")
	require.NoError(t, err)

	v2 := bindingAccountCreatePreviousVerifier(t, r)
	bindingAccountCreateCatalog(t, r, false)
	checkSweep := func(t *testing.T, r protocolRig, want string) {
		t.Helper()
		queue, claim := claimVerificationTarget(t, r, target.binding)
		trace := &bindingAccountCreateMigrationTrace{
			bindingDeltaRollbackTrace: bindingDeltaRollbackTrace{stageQueryBarrier: stageBarrier(t, "binding account create inert trace marker")},
		}
		require.NoError(t, bindingAccountDeltaFullEngine(t, r, trace).SweepBinding(seed.WithBindingClaim(r.ctx, claim), target.binding))
		require.Equal(t, []string{want}, trace.verifiers)
		require.EqualValues(t, 1, trace.censuses.Load())
		verificationFinishClaim(t, r, queue, claim)
	}
	checkSweep(t, r, "v2")
	upgrade := func(r protocolRig, phase string) {
		t.Helper()
		rows := bindingAccountCreateMigrationRows(t, r)
		require.Equal(t, populated, rows)
		applied, err := provider.UpByOne(r.ctx)
		ddlTrace.check(t, phase, stage.version, rows, err)
		require.Equal(t, stage.version, applied.Source.Version)
		observe(t, r, phase, stage.version)
		bindingAccountCreateCatalog(t, r, true)
		require.Equal(t, v2, bindingAccountCreatePreviousVerifier(t, r))
	}

	r = bindingFunctionalRequestRig(t, r, base)
	upgrade(r, "up")
	checkSweep(t, r, "v3")
	for i, drift := range drifts {
		t.Run(drift.name, func(t *testing.T) {
			r := bindingFunctionalRequestRig(t, r, base)
			target := driftTargets[i]
			queue, claim := claimVerificationTarget(t, r, target.binding)
			before := bindingVerificationPreserved(t, r, claim)
			_, err := r.admin.Exec(r.ctx, drift.change)
			require.NoError(t, err)
			repaired := false
			repair := func(t *testing.T) {
				t.Helper()
				_, err := r.admin.Exec(r.ctx, drift.repair)
				require.NoError(t, err)
				repaired = true
			}
			defer func() {
				if !repaired {
					repair(t)
				}
			}()
			trace := &bindingAccountCreateMigrationTrace{
				bindingDeltaRollbackTrace: bindingDeltaRollbackTrace{stageQueryBarrier: stageBarrier(t, "binding account create inert trace marker")},
			}
			engine := bindingAccountDeltaFullEngine(t, r, trace)
			err = engine.SweepBinding(seed.WithBindingClaim(r.ctx, claim), claim.ID)
			assert.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
			assert.Empty(t, trace.verifiers)
			assert.Zero(t, trace.prepares.Load())
			verificationAssertUnapplied(t, r, claim)

			// Repair the catalog, preserving the same binding, live lease and
			// requested generation. A different probe cannot witness recovery.
			t.Run("same_claim_v3", func(t *testing.T) {
				require.Equal(t, before, bindingVerificationPreserved(t, r, claim))
				repair(t)
				require.Equal(t, before, bindingVerificationPreserved(t, r, claim))
				checkBindingPublicationProducer(t, r, bindingPublicationBothBody)
				claim.Observation = &seed.BindingObservation{}
				trace := &bindingAccountCreateMigrationTrace{
					bindingDeltaRollbackTrace: bindingDeltaRollbackTrace{stageQueryBarrier: stageBarrier(t, "binding account create inert trace marker")},
				}
				engine := bindingAccountDeltaFullEngine(t, r, trace)
				require.NoError(t, engine.SweepBinding(seed.WithBindingClaim(r.ctx, claim), claim.ID))
				require.Equal(t, []string{"v3"}, trace.verifiers)
				require.EqualValues(t, 1, trace.censuses.Load())
				require.EqualValues(t, 1, trace.prepares.Load())
				require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, target.binding,
					"user:"+target.user, "v_get", "project:"+string(target.project)))
				verificationFinishClaim(t, r, queue, claim)
				checkBindingAccountCreateConfirmedReader(t, r, claim, "v3")
			})
		})
	}

	checkDowngrade := func(t *testing.T, complete bool) {
		t.Helper()
		r := bindingFunctionalRequestRig(t, r, base)
		queue, claim := claimVerificationTarget(t, r, target.binding)
		claim.Observation = &seed.BindingObservation{}
		trace := &bindingAccountCreateMigrationTrace{
			bindingDeltaRollbackTrace: bindingDeltaRollbackTrace{stageQueryBarrier: stageBarrier(t, verificationEntry)},
		}
		engine := bindingAccountDeltaFullEngine(t, r, trace)
		ctx, cancel := context.WithCancel(seed.WithBindingClaim(r.ctx, claim))
		done := make(chan struct{})
		var sweepErr error
		go func() {
			defer close(done)
			sweepErr = engine.SweepBinding(ctx, claim.ID)
		}()
		t.Cleanup(func() {
			cancel()
			<-done
		})
		select {
		case <-trace.reached:
		case <-done:
			t.Fatalf("the sweep ended before the downgrade barrier: %v", sweepErr)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		stageAssertBeforeEntry(t, r, trace.stageQueryBarrier)
		before := bindingVerificationPreserved(t, r, claim)
		rows := bindingAccountCreateMigrationRows(t, r)
		require.Equal(t, populated, rows)
		rolledBack, err := provider.Down(r.ctx)
		ddlTrace.check(t, "down", stage.version, rows, err)
		require.Equal(t, stage.version, rolledBack.Source.Version)
		phase := "down"
		if complete {
			phase = "complete-down"
		}
		observe(t, r, phase, previous)
		bindingAccountCreateCatalog(t, r, false)
		require.Equal(t, v2, bindingAccountCreatePreviousVerifier(t, r))
		require.Equal(t, before, bindingVerificationPreserved(t, r, claim))
		if complete {
			publication, roleOutput := historicalMigrationStage(t, "_binding_publication_full.sql")
			require.Equal(t, previous, publication.version)
			require.EqualValues(t, 20261228044311, roleOutput)
			rolledBack, err := provider.Down(r.ctx)
			require.NoError(t, err)
			require.Equal(t, publication.version, rolledBack.Source.Version)
			userUnblockUpgradeLedger(t, r, provider, roleOutput)
			observe(t, r, "publication-down", roleOutput)
			bindingAccountCreateCatalog(t, r, false)
			checkBindingPublicationProducer(t, r, bindingPublicationGen1Body)
			require.Equal(t, v2, bindingAccountCreatePreviousVerifier(t, r))
			require.Equal(t, before, bindingVerificationPreserved(t, r, claim))
			verificationAssertUnapplied(t, r, claim)
		}
		close(trace.release)
		select {
		case <-done:
			require.NoError(t, sweepErr)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		require.Equal(t, []string{"v3", "v2"}, trace.verifiers)
		require.EqualValues(t, 1, trace.missing.Load())
		require.EqualValues(t, 2, trace.censuses.Load())
		require.EqualValues(t, 1, trace.prepares.Load())
		require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, target.binding, "user:"+target.user, "v_get", "project:"+string(target.project)))
		verificationFinishClaim(t, r, queue, claim)
		checkBindingAccountCreateConfirmedReader(t, r, claim, "v2")
		t.Log("Down preserved the v2 verifier and the live claim; the new reader retried its census and applied through v2")
	}

	checkDowngrade(t, false)
	r = bindingFunctionalRequestRig(t, r, base)
	upgrade(r, "re-up")
	checkSweep(t, r, "v3")
	if !t.Run("complete_down_v2", func(t *testing.T) { checkDowngrade(t, true) }) {
		return
	}
	r = bindingFunctionalRequestRig(t, r, base)
	applied, err := provider.UpByOne(r.ctx)
	require.NoError(t, err)
	require.Equal(t, previous, applied.Source.Version)
	observe(t, r, "publication-re-up", previous)
	checkBindingPublicationProducer(t, r, bindingPublicationBothBody)
	require.Equal(t, v2, bindingAccountCreatePreviousVerifier(t, r))
	bindingAccountCreateCatalog(t, r, false)
	checkSweep(t, r, "v2")
	ddlTrace.steps = nil
	r = bindingFunctionalRequestRig(t, r, base)
	upgrade(r, "complete-re-up")
	checkSweep(t, r, "v3")
}

func checkBindingAccountCreateConfirmedReader(t *testing.T, r protocolRig, claim seed.BindingClaim, want string) {
	t.Helper()
	var reader string
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT o.attempts->-1->>'project_verifier'
		FROM kaname.binding_reconcile_observation o
		JOIN kaname.binding_reconcile_completion c USING (binding_id,generation,worker,claimed_at)
		WHERE o.binding_id=$1 AND o.generation=$2 AND o.xmin=c.xmin
		  AND o.outcome=c.outcome AND c.outcome='converged' AND NOT o.recovered
		  AND o.attempts->-1->>'path'='global' AND o.attempts->-1->'apply_phases' ? 'commit_ns'`,
		claim.ID, claim.Generation).Scan(&reader))
	require.Equal(t, want, reader)
}

func TestBindingAccountCreateMigrationWithoutJournalPrimaryKey(t *testing.T) {
	checkBindingAccountCreatePartialSchema(t,
		bindingAccountCreateDropPK, bindingAccountCreateAddPK, "primary-key")
}

func TestBindingAccountCreateMigrationWithoutReverseIndex(t *testing.T) {
	for _, tc := range []struct {
		label string
		index string
	}{
		{"parent", "resource_mirror_parent_project_idx"},
		{"subject", "relation_fact_by_subject"},
		{"pointer", "binding_account_create_pointer_subject"},
		{"mirror", "binding_account_create_mirror_parent"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			checkBindingAccountCreatePartialSchema(t,
				"ALTER INDEX kaname."+tc.index+" RENAME TO test_hidden_reverse_index",
				"ALTER INDEX kaname.test_hidden_reverse_index RENAME TO "+tc.index, tc.label)
		})
	}
}

func checkBindingAccountCreatePartialSchema(t *testing.T, missing, restored, label string) {
	t.Helper()
	w := sevenCRUDPublicFixture(t, "account.create", "")
	base := context.WithoutCancel(w.ctx)
	create := accountapp.NewCreateAccountUseCase(w.full, w.ops).RequireAccountCreationAuthority().
		WithRelationStore(w.door, nil).WithAccountCreateWriter(w.factory)
	handler := accountapp.NewHandler(create, nil, nil, nil, nil)

	checkBirth := func(ddl, name string, attempt, wantBirths int) {
		t.Helper()
		r := bindingFunctionalRequestRig(t, w.r, base)
		requestWorld := w
		requestWorld.ctx = r.ctx
		_, err := r.admin.Exec(r.ctx, ddl)
		require.NoError(t, err)
		before := readProjectAccountCreateEpochs(t, r)
		op, err := handler.Create(declarerCtx(r.ctx, w.actor), &iamv1.CreateAccountRequest{Name: name})
		require.NoError(t, err)
		require.NotNil(t, op)
		done := sevenCRUDOwnOperation(t, requestWorld, op.GetId())
		require.Nil(t, done.Error, name)
		require.NotNil(t, done.Response)
		meta := accountCreateGrantMetadata(t, done)
		after := readProjectAccountCreateEpochs(t, r)
		checkProjectAccountCreateCommit(t, r, w.actor, meta, attempt, before, after)

		var births, committed int
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*),
			count(*) FILTER (WHERE d.keys[1]=$1 AND d.keys[3]=$3 AND d.xmin=a.xmin AND d.xmin=e.xmin
				AND e.generation=d.event_xid::text AND e.revision=d.account_revision)
			FROM ONLY kaname_reconcile.binding_account_create_delta d
			JOIN ONLY kaname.accounts a ON a.id=d.keys[2]
			JOIN ONLY kaname.authority_binding_epoch e ON e.scope=a.id
			WHERE d.keys[2]=$2`, w.actor, meta.GetAccountId(), meta.GetDefaultProjectId()).Scan(&births, &committed))
		require.Equal(t, wantBirths, births, name)
		require.Equal(t, wantBirths, committed, name)
	}
	checkBirth(missing, "account-birth-missing-"+label, 1, 0)
	checkBirth(restored, "account-birth-restored-"+label, 2, 1)
}
