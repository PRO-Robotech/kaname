// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/iamtemplate"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
)

func testBindingEmptyAccountLogicalRestoreACL(t *testing.T) {
	const sourceDB, restoredDB = "kacho_binding_acl_template", "binding_acl_restored"
	const verify = "kaname.authority_binding_verify_empty_account_v1(text,text[],jsonb,bigint,uuid,boolean,integer,integer)"
	const finalize = "kaname.authority_binding_finalize_empty_account_v1(text,text[],jsonb,bigint,uuid,integer,integer)"
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	container, err := postgres.Run(ctx, "postgres:16-alpine", postgres.WithDatabase(sourceDB), postgres.BasicWaitStrategies())
	testcontainers.CleanupContainer(t, container)
	require.NoError(t, err)
	dsn, err := container.ConnectionString(ctx, "sslmode=disable")
	require.NoError(t, err)
	dsn = pgtest.WithSearchPath(dsn, "kaname,public")
	require.NoError(t, iamtemplate.Migrate(ctx, dsn))
	admin, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	pgtest.ClosePoolAtEnd(t, admin)
	_, a := kac127SeedUserAndAccount(t, ctx, admin, "acl-a")
	reader, b := kac127SeedUserAndAccount(t, ctx, admin, "acl-b")
	runtime, role := deliveryProtocolRuntime(t, ctx, admin)
	r := protocolRig{ctx: ctx, admin: admin, runtime: runtime, role: role, repo: kanamepg.New(runtime, nil),
		bundle: semanticBundleDB(t, ctx, admin), a: a, b: b}
	require.NoError(t, lifecycleOwner(r).PrepareAuthorityBundle(ctx, r.bundle))
	empty, _ := emptyAccountFixture(t, r)
	// A cluster-scoped binding uses the full staged path even when unchanged.
	control := scopedGroupLifecycleBinding(t, r, domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID},
		reader, "restore_acl_control", domain.Rule{Module: "iam", Resources: []string{"account"}, Verbs: []string{"get"}})
	r.strict(t)
	var expected int
	require.NoError(t, admin.QueryRow(ctx, `SELECT count(*) FROM kaname.access_bindings WHERE status='ACTIVE'`).Scan(&expected))
	require.GreaterOrEqual(t, expected, 2)

	checkACL := func(t *testing.T, r protocolRig, implicit bool) {
		t.Helper()
		var version, allowed int
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT current_setting('server_version_num')::int / 10000,
		    count(*) FILTER (WHERE (p.proacl IS NULL)=$1 AND has_function_privilege($2::name,p.oid,'EXECUTE'))
		FROM pg_proc p WHERE p.oid IN ($3::text::regprocedure,$4::text::regprocedure)`,
			implicit, role, verify, finalize).Scan(&version, &allowed))
		require.Equal(t, 16, version)
		require.Equal(t, 2, allowed)
	}
	startup := func(t *testing.T, r protocolRig, label string) string {
		t.Helper()
		engine := bindingStageEngine(t, r, nil)
		adapter := kanamepg.NewReconcileAdapter(r.runtime, rolePolicyCatalog(t, r))
		startRegistrationBindingWorker(t, r.ctx, r.runtime, engine, adapter, label)
		queue := kanamepg.NewBindingWorkQueue(r.runtime, label).ForRelease("restore-acl-test")
		runner := seed.NewBackfillRunner(nil, nil, seed.BackfillConfig{
			Work: queue, Interval: time.Minute, Logger: slog.New(slog.DiscardHandler),
		})
		result, err := runner.RunOnce(r.ctx)
		t.Logf("P8 %s examined=%d reconciled=%d failed=%d deferred=%d chunks=%d",
			label, result.BindingsExamined, result.BindingsReconciled, result.BindingsFailed, result.BindingsDeferred, result.Chunks)
		require.Equal(t, expected, result.BindingsExamined)
		require.Equal(t, expected, result.BindingsReconciled)
		require.Zero(t, result.BindingsFailed)
		require.Zero(t, result.BindingsDeferred)
		require.NoError(t, err)
		require.True(t, result.Executed)
		require.NotEmpty(t, result.StartupOrigin)
		var pass string
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT r.pass_id::text FROM kaname.binding_reconcile_report r
		    JOIN kaname.binding_reconcile_schedule s USING (pass_id) WHERE s.kind='converge' AND r.witnessed=$1`, expected).Scan(&pass))
		return pass
	}
	var sourcePass string
	require.True(t, t.Run("source", func(t *testing.T) {
		checkACL(t, r, false)
		sourcePass = startup(t, r, "source")
	}))
	// The source grants match PostgreSQL's defaults. The archive restores
	// both as implicit ACLs with the same effective privileges.
	runOperationTimelinePostgres(t, ctx, container, "sh", "-ec", `
		umask 077
		archive=$(mktemp)
		trap 'rm -f "$archive"' EXIT
		pg_dump -w -U postgres -d "$1" -Fc -f "$archive"
		createdb -w -U postgres -T template0 "$2"
		pg_restore -w -U postgres -d "$2" --single-transaction --exit-on-error "$archive"
	`, "binding-acl-restore", sourceDB, restoredDB)

	adminConfig := r.admin.Config()
	adminConfig.ConnConfig.Database = restoredDB
	r.admin, err = pgxpool.NewWithConfig(ctx, adminConfig)
	require.NoError(t, err)
	pgtest.ClosePoolAtEnd(t, r.admin)
	runtimeConfig := r.runtime.Config()
	runtimeConfig.ConnConfig.Database = restoredDB
	r.runtime, err = pgxpool.NewWithConfig(ctx, runtimeConfig)
	require.NoError(t, err)
	pgtest.ClosePoolAtEnd(t, r.runtime)
	r.repo = kanamepg.New(r.runtime, nil)
	checkACL(t, r, true)
	require.True(t, t.Run("restored", func(t *testing.T) {
		restoredPass := startup(t, r, "restored")
		require.NotEqual(t, sourcePass, restoredPass)
		require.True(t, ledgerHasTuple(t, ctx, r.runtime, control, "user:"+reader, "v_get", "account:"+b))
		var confirmed bool
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT EXISTS (
		    SELECT FROM kaname.binding_reconcile_census c JOIN kaname.binding_reconcile_observation o
		      ON (o.binding_id,o.generation)=(c.binding_id,c.observed_generation)
		    WHERE c.pass_id=$1 AND c.binding_id=$2 AND c.result='converged' AND o.outcome=c.result
		      AND o.attempts @> '[{"empty_account":true}]'::jsonb)`, restoredPass, empty).Scan(&confirmed))
		require.True(t, confirmed)
		// P8 covers its captured generations. Let the worker finish any
		// later generations before admitting the independent ACL probe.
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			var drained bool
			require.NoError(c, r.runtime.QueryRow(ctx, `SELECT NOT EXISTS (
			    SELECT FROM kaname.binding_reconcile_work WHERE completed<requested)`).Scan(&drained))
			require.True(c, drained)
		}, 10*time.Second, 25*time.Millisecond)
	}))

	// An explicit REVOKE must still result in a rejected attempt without a receipt.
	_, err = r.admin.Exec(ctx, "REVOKE EXECUTE ON FUNCTION "+finalize+" FROM PUBLIC")
	require.NoError(t, err)
	queue := kanamepg.NewBindingWorkQueue(r.runtime, "revoked")
	const event = 900_001
	require.NoError(t, queue.RequestBinding(ctx, empty, event))
	claim, err := queue.ClaimBinding(ctx, time.Minute)
	require.NoError(t, err)
	require.Equal(t, empty, claim.ID)
	var generation int64
	require.NoError(t, r.runtime.QueryRow(ctx, `SELECT generation FROM kaname.binding_reconcile_event
	    WHERE binding_id=$1 AND event_id=$2`, empty, event).Scan(&generation))
	require.Equal(t, generation, claim.Generation)
	require.ErrorIs(t, bindingStageEngine(t, r, nil).ConvergeBinding(seed.WithBindingClaim(ctx, claim), empty), kaname.ErrSourceUnconfirmed)
	verificationAssertUnapplied(t, r, claim)
}
