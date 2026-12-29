// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"net/url"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/corelib/schemaguard"
	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	projectapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/reconcile_outbox"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// S26 compares upgrades from the common ancestor and current main with a
// fresh installation. Each database uses the migrator LOGIN from its first Up.
func TestActiveActiveUpgradeFromCommonAncestor(t *testing.T) {
	const projectionHead = 20261228044338
	const targetProjectHead = 20261229001342
	targetProject, projection := historicalMigrationStage(t, "_binding_target_project.sql")
	require.EqualValues(t, projectionHead, projection)
	require.EqualValues(t, targetProjectHead, targetProject.version)
	stage, mainHead := historicalMigrationStage(t, "_logical_restore_function_privileges.sql")
	require.EqualValues(t, 20261228010000, mainHead, "last migration on a8482f5")
	require.EqualValues(t, 20261228044050, stage.version)
	controlDSN := pgtest.NewEmptyDB(t)
	binary := filepath.Join(t.TempDir(), "kaname-migrator")
	build := exec.CommandContext(t.Context(), "go", "build", "-mod=readonly", "-o", binary, "./cmd/migrator")
	build.Dir = "../../../.."
	output, err := build.CombinedOutput()
	require.NoError(t, err, "%s", output)
	ctx := t.Context()
	control, err := pgx.Connect(ctx, controlDSN)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, control.Close(context.Background())) })
	migrator := activeActiveUpgradeCreateLogin(t, ctx, control, "migrator")
	runtime := activeActiveUpgradeCreateLogin(t, ctx, control, "runtime")
	roleWriter := activeActiveUpgradeCreateLogin(t, ctx, control, "role_writer")
	var pgVersion int
	require.NoError(t, control.QueryRow(ctx, `SELECT current_setting('server_version_num')::int`).Scan(&pgVersion))
	require.Equal(t, 16, pgVersion/10000)
	previousRelease, currentRelease := historicalReadinessPair(t, targetProject, projectionHead)
	openDatabase := func(t *testing.T) (protocolRig, *goose.Provider) {
		t.Helper()
		databaseCtx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		t.Cleanup(cancel)
		return activeActiveUpgradeDatabase(t, databaseCtx, control, migrator, runtime, stage)
	}
	checkReadiness := func(t *testing.T, r protocolRig, upgraded bool) {
		t.Helper()
		readVersion := schemaguard.PgxVersionReader(r.admin)
		require.NoError(t, currentRelease.Check(readVersion)(r.ctx))
		if upgraded {
			require.ErrorContains(t, previousRelease.Check(readVersion)(r.ctx), fmt.Sprint(targetProjectHead))
		} else {
			require.NoError(t, previousRelease.Check(readVersion)(r.ctx))
		}
	}

	// Database cleanup in this subtest precedes the parent cleanup of its LOGINs.
	t.Run("populated-and-fresh", func(t *testing.T) {
		fresh212, catalog := openDatabase(t)
		var versions []int64
		for _, source := range catalog.ListSources() {
			versions = append(versions, source.Version)
		}
		require.Len(t, versions, 213)
		require.Equal(t, []int64{20261228044326, 20261228044329, 20261228044332, 20261228044335, projectionHead, targetProjectHead}, versions[207:])

		install := func(r protocolRig, through int, target int64) []activeActiveUpgradeSchemaEntry {
			activeActiveUpgradeCLI(t, r, binary, target)
			activeActiveUpgradeHistory(t, r.admin, r.ctx, versions[:through])
			r = activeActiveUpgradePrepare(t, r, roleWriter.name, false)
			checkReadiness(t, r, through == 213)
			clean := activeActiveUpgradeReadProtocol(t, r.ctx, r.admin)
			require.True(t, clean.leased)
			require.False(t, clean.pending)
			requireDeliveryProtocolRuntimeAccess(t, r, clean.testDeliveryProtocolState)
			schema := activeActiveUpgradeSchema(t, r)
			activeActiveUpgradeRepeat(t, r, binary, target, versions[:through], schema)
			require.Equal(t, clean, activeActiveUpgradeReadProtocol(t, r.ctx, r.admin), "a repeat Up must preserve the fresh protocol")
			return schema
		}
		schema212 := install(fresh212, 212, projectionHead)

		baselines := []struct {
			revision  string
			installed int
			last      int64
			first     int64
		}{
			{revision: "65c18ba", installed: 158, last: 20261221161000, first: 20261223170000},
			{revision: "a8482f5", installed: 166, last: mainHead, first: stage.version},
		}
		// Keep the earlier populated checks, then repeat both historical starts
		// with a staged upgrade and with a single CLI Up all the way to 213.
		var schema213 []activeActiveUpgradeSchemaEntry
		for _, path := range []string{"212", "staged", "direct"} {
			if path == "staged" {
				fresh213, _ := openDatabase(t)
				schema213 = install(fresh213, 213, 0)
				require.Len(t, schema213, len(schema212)+2, "213 adds the two target project functions")
				unchanged := slices.DeleteFunc(slices.Clone(schema213), func(entry activeActiveUpgradeSchemaEntry) bool {
					return strings.HasPrefix(entry.name, "function kaname.authority_binding_stage_capture_target_project_v1(") ||
						strings.HasPrefix(entry.name, "function kaname._authority_binding_stage_target_project_coordinates_v1(")
				})
				activeActiveUpgradeEqualSchema(t, schema212, unchanged)
				t.Logf("PostgreSQL %d.%d: S26 clean 213, %d migrations through %d, %d final schema entries",
					pgVersion/10000, pgVersion%10000, len(versions), targetProjectHead, len(schema213))
			}
			for _, baseline := range baselines {
				name := "from-" + baseline.revision
				if path != "212" {
					name += "-" + path + "-213"
				}
				t.Run(name, func(t *testing.T) {
					previous := versions[:baseline.installed]
					require.Equal(t, baseline.last, previous[len(previous)-1], "last migration in baseline")
					require.Equal(t, baseline.first, versions[baseline.installed], "first migration after baseline")
					upgraded, _ := openDatabase(t)
					activeActiveUpgradeCLI(t, upgraded, binary, baseline.last)
					activeActiveUpgradeHistory(t, upgraded.admin, upgraded.ctx, previous)
					baselineLedger := activeActiveUpgradeLedger(t, upgraded, baseline.last)
					upgraded = activeActiveUpgradePrepare(t, upgraded, roleWriter.name, true)
					fixture := activeActiveUpgradeSeed(t, upgraded)
					before := fixture.snapshot(t, upgraded)
					fixture.requireRead(t, upgraded, codes.OK)

					checkpoint := func(through int, target int64, schema []activeActiveUpgradeSchemaEntry) activeActiveUpgradeProtocol {
						activeActiveUpgradeCLI(t, upgraded, binary, target)
						activeActiveUpgradeHistory(t, upgraded.admin, upgraded.ctx, versions[:through])
						checkReadiness(t, upgraded, through == 213)
						require.Equal(t, baselineLedger, activeActiveUpgradeLedger(t, upgraded, baseline.last))
						require.Equal(t, before, fixture.snapshot(t, upgraded), "upgrade must preserve each prior fact")
						fixture.requireRead(t, upgraded, codes.OK)
						pending := activeActiveUpgradeReadProtocol(t, upgraded.ctx, upgraded.admin)
						require.True(t, pending.pending)
						require.False(t, pending.leased)
						requireDeliveryProtocolRuntimeAccess(t, upgraded, pending.testDeliveryProtocolState)

						// Compare after the same role setup as on the fresh
						// installation. The preceding runtime checks use the
						// privileges left by Up itself.
						upgraded = activeActiveUpgradePrepare(t, upgraded, roleWriter.name, false)
						activeActiveUpgradeEqualSchema(t, schema, activeActiveUpgradeSchema(t, upgraded))
						activeActiveUpgradeRepeat(t, upgraded, binary, target, versions[:through], schema)
						require.Equal(t, before, fixture.snapshot(t, upgraded), "a repeat Up must preserve each prior fact")
						require.Equal(t, pending, activeActiveUpgradeReadProtocol(t, upgraded.ctx, upgraded.admin), "a repeat Up must preserve the pending protocol")
						return pending
					}

					if path == "direct" {
						pending := checkpoint(213, 0, schema213)
						fixture.resumeAndRevoke(t, upgraded, pending)
					} else {
						pending := checkpoint(212, projectionHead, schema212)
						if path == "staged" {
							ledger212 := activeActiveUpgradeLedger(t, upgraded, projectionHead)
							require.Equal(t, pending, checkpoint(213, 0, schema213), "213 preserves the pending protocol")
							require.Equal(t, ledger212, activeActiveUpgradeLedger(t, upgraded, projectionHead))
						}
						fixture.resumeAndRevoke(t, upgraded, pending)
					}
					if t.Failed() {
						return
					}
					if path == "212" {
						t.Logf("PostgreSQL %d.%d: S26 from %s (%d installed), %d migrations from %d through %d, %d final schema entries",
							pgVersion/10000, pgVersion%10000, baseline.revision, baseline.installed, 212-baseline.installed, baseline.first, projectionHead, len(schema212))
						return
					}
					t.Logf("PostgreSQL %d.%d: S26 %s 213 from %s (%d installed), %d migrations from %d through %d, %d final schema entries",
						pgVersion/10000, pgVersion%10000, path, baseline.revision, baseline.installed, 213-baseline.installed, baseline.first, targetProjectHead, len(schema213))
				})
			}
		}
	})
}

func activeActiveUpgradeCLI(t *testing.T, r protocolRig, binary string, target int64) {
	t.Helper()
	cfg := r.admin.Config().ConnConfig
	dsn, err := url.Parse(cfg.ConnString())
	require.NoError(t, err)
	dsn.User = url.UserPassword(cfg.User, cfg.Password)
	args := []string{"--dsn", dsn.String(), "up"}
	if target != 0 {
		args = append(args, "--target", fmt.Sprint(target))
	}
	require.NoError(t, exec.CommandContext(r.ctx, binary, args...).Run(), "migrator Up to %d", target)
}

func activeActiveUpgradeLedger(t *testing.T, r protocolRig, through int64) string {
	t.Helper()
	var digest string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT md5(jsonb_agg(jsonb_build_array(v.xmin::text,to_jsonb(v)) ORDER BY v.id)::text)
		FROM ONLY public.goose_db_version v WHERE version_id<=$1`, through).Scan(&digest))
	return digest
}

func activeActiveUpgradeRepeat(t *testing.T, r protocolRig, binary string, target int64, versions []int64, wantSchema []activeActiveUpgradeSchemaEntry) {
	t.Helper()
	head := versions[len(versions)-1]
	before := activeActiveUpgradeLedger(t, r, head)
	activeActiveUpgradeCLI(t, r, binary, target)
	activeActiveUpgradeHistory(t, r.admin, r.ctx, versions)
	require.Equal(t, before, activeActiveUpgradeLedger(t, r, head), "repeat Up must leave every ledger entry intact")
	activeActiveUpgradeEqualSchema(t, wantSchema, activeActiveUpgradeSchema(t, r))
}

type activeActiveUpgradeLogin struct{ name, password string }

func activeActiveUpgradeCreateLogin(t *testing.T, ctx context.Context, control *pgx.Conn, purpose string) activeActiveUpgradeLogin {
	t.Helper()
	login := activeActiveUpgradeLogin{name: "aa_s26_" + purpose + "_" + ids.NewID("rol"), password: ids.NewID("pwd")}
	quoted := pgx.Identifier{login.name}.Sanitize()
	_, err := control.Exec(ctx, "CREATE ROLE "+quoted+" LOGIN PASSWORD '"+login.password+"' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT")
	require.NoError(t, err)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := control.Exec(cleanup, "DROP ROLE "+quoted)
		require.NoError(t, err)
	})
	return login
}

func activeActiveUpgradeDatabase(t *testing.T, ctx context.Context, control *pgx.Conn,
	migrator, runtime activeActiveUpgradeLogin, stage migrationStage,
) (protocolRig, *goose.Provider) {
	t.Helper()
	cfg, err := pgxpool.ParseConfig(pgtest.NewEmptyDB(t))
	require.NoError(t, err)
	_, err = control.Exec(ctx, "ALTER DATABASE "+pgx.Identifier{cfg.ConnConfig.Database}.Sanitize()+" OWNER TO "+pgx.Identifier{migrator.name}.Sanitize())
	require.NoError(t, err)
	connect := func(login activeActiveUpgradeLogin, owner bool) *pgxpool.Pool {
		t.Helper()
		config := cfg.Copy()
		config.ConnConfig.User, config.ConnConfig.Password = login.name, login.password
		pool, err := pgxpool.NewWithConfig(ctx, config)
		require.NoError(t, err)
		t.Cleanup(pool.Close)
		var valid, ownsDatabase bool
		require.NoError(t, pool.QueryRow(ctx, `SELECT session_user=$1 AND current_user=session_user AND rolcanlogin
			AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls OR rolinherit),
			d.datdba=r.oid FROM pg_roles r CROSS JOIN pg_database d
			WHERE r.rolname=session_user AND d.datname=current_database()`, login.name).Scan(&valid, &ownsDatabase))
		require.True(t, valid, "expected the configured LOGIN without elevated role attributes")
		require.Equal(t, owner, ownsDatabase)
		return pool
	}
	owner, application := connect(migrator, true), connect(runtime, false)
	db := stdlib.OpenDB(*owner.Config().ConnConfig)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	provider := stagedMigrationProvider(t, db, stage.source)
	return protocolRig{ctx: ctx, admin: owner, runtime: application, repo: kanamepg.New(application, nil), role: runtime.name}, provider
}

func activeActiveUpgradePrepare(t *testing.T, r protocolRig, roleWriter string, ancestor bool) protocolRig {
	t.Helper()
	r.bundle = semanticBundleDB(t, r.ctx, r.admin)
	owner := lifecycleOwner(r)
	if ancestor {
		// Use the same preparation as the historical writer protocol fixture.
		_, err := r.admin.Exec(r.ctx, `SELECT kaname.authority_protocol_grant_runtime($1::regrole)`, r.role)
		require.NoError(t, err)
		require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	} else {
		_, err := owner.BootstrapMetadataAuthority(r.ctx, r.bundle, r.role)
		require.NoError(t, err)
	}
	_, err := r.admin.Exec(r.ctx, `SELECT kaname.authority_role_actor_login_configure_v1($1::regrole,$2::regrole)`, r.role, roleWriter)
	require.NoError(t, err)
	return r
}

func activeActiveUpgradeApplied(t *testing.T, want []int64, applied []*goose.MigrationResult) {
	t.Helper()
	var got []int64
	for _, m := range applied {
		require.Equal(t, "up", m.Direction)
		require.NoError(t, m.Error)
		got = append(got, m.Source.Version)
	}
	require.Equal(t, want, got, "migration catalog application order")
}

func activeActiveUpgradeHistory(t *testing.T, owner *pgxpool.Pool, ctx context.Context, want []int64) {
	t.Helper()
	rows, err := owner.Query(ctx, `SELECT version_id, is_applied FROM public.goose_db_version ORDER BY id`)
	require.NoError(t, err)
	defer rows.Close()
	var got []int64
	for rows.Next() {
		var version int64
		var applied bool
		require.NoError(t, rows.Scan(&version, &applied))
		require.True(t, applied, "unexpected Down record for migration %d", version)
		got = append(got, version)
	}
	require.NoError(t, rows.Err())
	require.Equal(t, append([]int64{0}, want...), got, "one Up entry for every catalog version")
}

type activeActiveUpgradeFixture struct {
	project                domain.Project
	binding                domain.AccessBindingID
	owner, member, invitee string
	event                  int64
}

func activeActiveUpgradeSeed(t *testing.T, r protocolRig) activeActiveUpgradeFixture {
	t.Helper()
	owner, account := kac127SeedUserAndAccount(t, r.ctx, r.admin, "s26-owner")
	member := seedMemberUser(t, r.ctx, r.admin, account, "s26-member")
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, member)
	require.NoError(t, err)
	const email = "s26-pending@example.invalid"
	invitee := string(seedInviteRenewalTarget(t, r, email, time.Now().Add(time.Hour), owner, account))
	seedClusterAdmin(t, r.ctx, r.admin, domain.UserID(owner))
	w, err := lifecycleOwner(r).Writer(r.ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(w)
	project, err := w.ProjectsW().Insert(r.ctx, domain.Project{
		ID: domain.ProjectID(ids.NewID(domain.PrefixProject)), AccountID: domain.AccountID(account),
		Name: "s26-project", Labels: domain.Labels{"team": "s26"},
	})
	require.NoError(t, err)
	tuples := []service.RelationTuple{{User: "user:" + owner, Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID}}
	for _, fact := range project.StructuralFacts() {
		tuples = append(tuples, service.RelationTuple{User: fact.User, Relation: fact.Relation, Object: fact.Object})
	}
	require.NoError(t, w.EmitFGARelationWrite(r.ctx, tuples))
	queued, err := w.EmitInviteMail(r.ctx, outboxtypes.InviteMailIntent{UserID: invitee, AccountID: account, To: email,
		Limit: outboxtypes.InviteMailRateLimit{MaxPerWindow: 1, Window: time.Hour}})
	require.NoError(t, err)
	require.True(t, queued)
	require.NoError(t, w.EmitAuditEvent(r.ctx, service.AuditEvent{EventType: "iam.project.created", TenantAccountID: account,
		Payload: map[string]any{"resource_id": project.ID, "actor": owner}}))
	require.NoError(t, w.EmitReconcileEvent(r.ctx, reconcile_outbox.EventUpsert, "iam.project", string(project.ID)))
	require.NoError(t, w.Commit(r.ctx))
	fixture := activeActiveUpgradeFixture{project: project, owner: owner, member: member, invitee: invitee}
	fixture.requireRead(t, r, codes.NotFound)
	fixture.binding = groupLifecycleBinding(t, r, account, member, "s26_reader", domain.Rule{
		Module: "iam", Resources: []string{"project"}, Verbs: []string{"get"}, MatchLabels: map[string]string{"team": "s26"},
	})
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT id FROM kaname.resource_reconcile_outbox
		WHERE (object_type,object_id,event_type)=('iam.project',$1,$2) AND sent_at IS NULL`, project.ID, reconcile_outbox.EventUpsert).Scan(&fixture.event))
	catalog := rolePolicyCatalog(t, r)
	engine := reconcile.New(kanamepg.NewReconcileAdapter(r.admin, catalog), slog.Default(), catalog)
	require.NoError(t, engine.ReconcileObjectForward(r.ctx, "iam.project", string(project.ID)))
	require.True(t, ledgerHasTuple(t, r.ctx, r.admin, fixture.binding, "user:"+member, "v_get", "project:"+string(project.ID)))
	return fixture
}

func (f activeActiveUpgradeFixture) requireRead(t *testing.T, r protocolRig, want codes.Code) {
	t.Helper()
	read := projectapp.NewGetProjectUseCase(r.repo).WithRelationStore(delegationNativeDoor{r: r})
	project, err := read.Execute(declarerCtx(r.ctx, f.member), f.project.ID)
	require.Equal(t, want, status.Code(err), "project read as the same ordinary participant: %v", err)
	if want == codes.OK {
		require.Equal(t, f.project, project)
	}
}

func (f activeActiveUpgradeFixture) snapshot(t *testing.T, r protocolRig) string {
	t.Helper()
	var counts []int64
	var snapshot string
	require.NoError(t, r.admin.QueryRow(r.ctx, `WITH
		project AS (SELECT * FROM kaname.projects WHERE id=$1),
		binding AS (SELECT * FROM kaname.access_bindings WHERE id=$2 AND status='ACTIVE'),
		invite AS (SELECT id,account_id,external_id,email,display_name,created_at,invite_status,invited_by,invite_expires_at,labels,email_verified_at
			FROM kaname.users WHERE id=$3 AND invite_status='PENDING'),
		membership AS (SELECT * FROM kaname.memberships WHERE user_id=$3 AND account_id=$4 AND state='PENDING'),
		mail AS (SELECT * FROM kaname.invite_mail_outbox WHERE resource_id=$3),
		event AS (SELECT * FROM kaname.resource_reconcile_outbox WHERE object_type='iam.project' AND object_id=$1 AND event_type=$5),
		audit AS (SELECT * FROM kaname.audit_outbox WHERE event_type='iam.project.created' AND event_payload->>'resource_id'=$1),
		grant_tuple AS (SELECT * FROM kaname.access_binding_emitted_tuples
			WHERE binding_id=$2 AND object='project:'||$1 AND relation='v_get' AND fga_user=$6)
	SELECT ARRAY[(SELECT count(*) FROM project), (SELECT count(*) FROM binding), (SELECT count(*) FROM invite),
		(SELECT count(*) FROM membership), (SELECT count(*) FROM mail), (SELECT count(*) FROM event WHERE id=$7 AND sent_at IS NULL),
		(SELECT count(*) FROM audit WHERE status='pending'), (SELECT count(*) FROM grant_tuple)],
		encode(sha256(convert_to(jsonb_build_array((SELECT to_jsonb(p) FROM project p), (SELECT to_jsonb(b) FROM binding b),
			(SELECT to_jsonb(u) FROM invite u), (SELECT to_jsonb(m) FROM membership m), (SELECT to_jsonb(o) FROM mail o),
			(SELECT to_jsonb(e) FROM event e), (SELECT to_jsonb(a) FROM audit a), (SELECT to_jsonb(g) FROM grant_tuple g))::text,'UTF8')),'hex')`,
		f.project.ID, f.binding, f.invitee, f.project.AccountID, reconcile_outbox.EventUpsert, "user:"+f.member, f.event).Scan(&counts, &snapshot))
	require.Equal(t, []int64{1, 1, 1, 1, 1, 1, 1, 1}, counts, "one project, grant, invitation, membership, mail, pending event, audit and read tuple")
	return snapshot
}

func (f activeActiveUpgradeFixture) resumeAndRevoke(t *testing.T, r protocolRig, pending activeActiveUpgradeProtocol) {
	t.Helper()
	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
	queue := kanamepg.NewBindingWorkQueue(r.runtime, "s26-upgraded")
	attempt, err := queue.ClaimReconcileAttempt(r.ctx, time.Minute)
	require.NoError(t, err)
	require.Equal(t, reconcile_outbox.Event{ID: f.event, ObjectType: "iam.project", ObjectID: string(f.project.ID), EventType: reconcile_outbox.EventUpsert}, attempt.Event)
	require.NotEmpty(t, attempt.Token)
	resource, err := kanamepg.NewResourceObjectParticipant(r.ctx, r.repo, r.bundle)
	require.NoError(t, err)
	engine, err := resource.NewObjectReconciler(slog.Default())
	require.NoError(t, err)
	require.NoError(t, engine.ReconcileObject(seed.WithReconcileAttempt(r.ctx, attempt), attempt.Event.ObjectType, attempt.Event.ObjectID))
	failures, err := queue.FinishReconcileAttempt(r.ctx, attempt, nil, false)
	require.NoError(t, err)
	require.Zero(t, failures)
	_, err = queue.FinishReconcileAttempt(r.ctx, attempt, nil, false)
	require.ErrorIs(t, err, seed.ErrReconcileAttemptLost)
	var completed bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT sent_at IS NOT NULL AND attempt_count=0
		AND NOT EXISTS (SELECT FROM kaname.resource_reconcile_attempt WHERE event_id=$1)
		FROM kaname.resource_reconcile_outbox WHERE id=$1`, f.event).Scan(&completed))
	require.True(t, completed)
	f.requireRead(t, r, codes.OK)

	ops := operationRecoveryRepo(t, r.runtime)
	revoke := bindingapp.NewRevokeAccessBindingUseCase(r.repo, ops).
		WithBindingWithdrawal(withdrawalParticipant(t, r, nil)).WithRelationStore(delegationNativeDoor{r: r}, slog.Default())
	// Replaying Up must not approve the new operation epoch. Before the
	// owner handoff a caller gets a temporary refusal without any mutation.
	caller := globalOperationLogin(t, r.ctx, r.admin, r.runtime, f.owner, "s26")
	op, err := revoke.Execute(caller, f.binding)
	require.Nil(t, op)
	require.Equal(t, codes.Unavailable, status.Code(err))
	require.NotContains(t, err.Error(), "SQLSTATE")
	require.Equal(t, domain.AccessBindingStatusActive, bindingRow(t, r, f.binding).Status)
	f.requireRead(t, r, codes.OK)
	activeActiveUpgradeApprove(t, r, pending)
	op, err = revoke.Execute(caller, f.binding)
	require.NoError(t, err)
	require.Nil(t, awaitOperation(t, r.ctx, ops, op.ID).Error)
	require.Equal(t, domain.AccessBindingStatusRevoked, bindingRow(t, r, f.binding).Status)
	var projectPreserved bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT EXISTS(SELECT FROM kaname.projects WHERE (id,account_id,name)=($1,$2,$3))`,
		f.project.ID, f.project.AccountID, f.project.Name).Scan(&projectPreserved))
	require.True(t, projectPreserved, "revocation preserves the same project")
	require.True(t, ledgerHasTuple(t, r.ctx, r.admin, f.binding, "user:"+f.member, "v_get", "project:"+string(f.project.ID)),
		"soft revocation preserves the original emission record")
	f.requireRead(t, r, codes.NotFound)
}

type activeActiveUpgradeProtocol struct {
	testDeliveryProtocolState
	instance, epoch, timeline       string
	reviewPending                   bool
	approvedEpoch, attachment, seal *string
}

func activeActiveUpgradeReadProtocol(t *testing.T, ctx context.Context, db operationExecutionQueryer) activeActiveUpgradeProtocol {
	t.Helper()
	var p activeActiveUpgradeProtocol
	require.NoError(t, db.QueryRow(ctx, `SELECT generation::text, leased, pending,
		operation_instance::text, operation_epoch::text, operation_timeline, response_review_pending,
		operation_approved_epoch::text, operation_attachment, operation_seal::text
		FROM ONLY kaname.delivery_protocol WHERE singleton`).
		Scan(&p.generation, &p.leased, &p.pending, &p.instance, &p.epoch, &p.timeline,
			&p.reviewPending, &p.approvedEpoch, &p.attachment, &p.seal))
	require.NotEmpty(t, p.generation)
	require.NotEqual(t, "00000000-0000-0000-0000-000000000000", p.generation)
	return p
}

// S26 has an isolated owner, no old processes and no past operations to
// review. Bind its test-only approval to the exact pending generation and
// operation epoch on this primary. Operator tests exercise the multi-pod
// review and drain.
func activeActiveUpgradeApprove(t *testing.T, r protocolRig, pending activeActiveUpgradeProtocol) {
	t.Helper()
	require.True(t, pending.pending)
	require.False(t, pending.leased)
	require.True(t, pending.reviewPending)
	require.Nil(t, pending.approvedEpoch)
	require.Nil(t, pending.attachment)
	require.Nil(t, pending.seal)
	requireReviewPending(t, r, true)
	const wrongEpoch = "00000000-0000-0000-0000-000000000000"
	require.NotEmpty(t, pending.epoch)
	require.NotEqual(t, wrongEpoch, pending.epoch)
	tx, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	defer attestationLocksetRollback(tx)
	_, err = tx.Exec(r.ctx, `LOCK TABLE ONLY kaname.operations, ONLY kaname.delivery_protocol,
		ONLY kaname.operation_admissions, ONLY kaname_reconcile.operation_revocation
		IN SHARE ROW EXCLUSIVE MODE NOWAIT`)
	require.NoError(t, err)
	require.Equal(t, pending, activeActiveUpgradeReadProtocol(t, r.ctx, tx), "the original pending protocol must survive until approval")
	const approve = `UPDATE ONLY kaname.delivery_protocol p
		SET leased=true, pending=false, response_review_pending=false,
		    operation_approved_epoch=operation_epoch,
		    operation_attachment=encode(sha256(convert_to('s26/'||operation_instance::text,'UTF8')),'hex')
		WHERE p.singleton AND p.pending AND NOT p.leased AND p.response_review_pending
		  AND p.generation=$1::uuid AND p.operation_epoch=$2::uuid AND p.operation_seal IS NULL
		  AND p.operation_instance=$3::uuid AND p.operation_timeline=$4
		  AND p.operation_approved_epoch IS NULL AND p.operation_attachment IS NULL
		  AND (p.operation_instance,p.operation_timeline)=
		      (SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
		  AND NOT EXISTS (SELECT FROM kaname.operations)
		  AND NOT EXISTS (SELECT FROM kaname.operation_admissions)
		  AND NOT EXISTS (SELECT FROM kaname_reconcile.operation_revocation)`
	tag, err := tx.Exec(r.ctx, approve, pending.generation, wrongEpoch, pending.instance, pending.timeline)
	require.NoError(t, err)
	require.Zero(t, tag.RowsAffected(), "approval for another epoch must leave the pending protocol untouched")
	require.Equal(t, pending, activeActiveUpgradeReadProtocol(t, r.ctx, tx))

	tag, err = tx.Exec(r.ctx, approve, pending.generation, pending.epoch, pending.instance, pending.timeline)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	require.NoError(t, tx.Commit(r.ctx))
	attachment := fmt.Sprintf("%x", sha256.Sum256([]byte("s26/"+pending.instance)))
	want := pending
	want.leased = true
	want.pending = false
	want.reviewPending = false
	want.approvedEpoch = &pending.epoch
	want.attachment = &attachment
	require.Equal(t, want, activeActiveUpgradeReadProtocol(t, r.ctx, r.admin), "approval must commit only for the saved operation epoch")
	requireReviewPending(t, r, false)
}

type activeActiveUpgradeSchemaEntry struct{ name, definition string }

// Inspect the catalogs through the owner connection independently of goose.
// The fingerprints compare definitions using names instead of database-local OIDs.
func activeActiveUpgradeSchema(t *testing.T, r protocolRig) []activeActiveUpgradeSchemaEntry {
	t.Helper()
	return activeActiveUpgradeSchemaWithReaddedColumns(t, r, nil)
}

// PostgreSQL retains dropped column slots. Only a named re-added column
// can have a different physical position in a logical round-trip comparison.
func activeActiveUpgradeSchemaWithReaddedColumns(t *testing.T, r protocolRig, readded []string) []activeActiveUpgradeSchemaEntry {
	t.Helper()
	rows, err := r.admin.Query(r.ctx, `WITH namespaces AS (
		SELECT * FROM pg_namespace WHERE nspname='public' OR nspname='kaname' OR left(nspname,7)='kaname_'
	), relations AS (
		SELECT c.*,format('%I.%I',n.nspname,c.relname) AS qualified
		FROM pg_class c JOIN namespaces n ON n.oid=c.relnamespace
	), definitions(name, definition) AS (
		SELECT 'schema '||nspname, jsonb_build_array(pg_get_userbyid(nspowner),
			ARRAY(SELECT a::text FROM unnest(coalesce(nspacl,acldefault('n',nspowner))) a ORDER BY 1)) FROM namespaces
		UNION ALL
		SELECT 'relation '||qualified, jsonb_build_array(relkind,pg_get_userbyid(relowner),relpersistence,relrowsecurity,relforcerowsecurity,
			ARRAY(SELECT a::text FROM unnest(coalesce(relacl,acldefault(CASE WHEN relkind='S' THEN 's'::"char" ELSE 'r'::"char" END,relowner))) a ORDER BY 1),
			CASE WHEN relkind IN ('i','I') THEN pg_get_indexdef(oid) WHEN relkind IN ('v','m') THEN pg_get_viewdef(oid) END) FROM relations
		UNION ALL
		SELECT 'column '||r.qualified||'.'||quote_ident(a.attname), jsonb_build_array(a.attnum,format_type(a.atttypid,a.atttypmod),
			a.attnotnull,a.attidentity,a.attgenerated,pg_get_expr(d.adbin,d.adrelid),ARRAY(SELECT g::text FROM unnest(a.attacl) g ORDER BY 1))
		FROM pg_attribute a JOIN relations r ON r.oid=a.attrelid LEFT JOIN pg_attrdef d ON (d.adrelid,d.adnum)=(a.attrelid,a.attnum)
		WHERE a.attnum>0 AND NOT a.attisdropped AND r.relkind NOT IN ('i','I')
		UNION ALL
		SELECT 'function '||format('%I.%I(%s)',n.nspname,p.proname,pg_get_function_identity_arguments(p.oid)),
			jsonb_build_array(pg_get_userbyid(p.proowner),pg_get_functiondef(p.oid),
				ARRAY(SELECT a::text FROM unnest(coalesce(p.proacl,acldefault('f',p.proowner))) a ORDER BY 1))
		FROM pg_proc p JOIN namespaces n ON n.oid=p.pronamespace WHERE p.prokind<>'a'
		UNION ALL
		SELECT 'constraint '||r.qualified||'.'||quote_ident(c.conname),jsonb_build_array(pg_get_constraintdef(c.oid),c.convalidated)
		FROM pg_constraint c JOIN relations r ON r.oid=c.conrelid
		UNION ALL
		SELECT 'trigger '||r.qualified||'.'||quote_ident(g.tgname),jsonb_build_array(pg_get_triggerdef(g.oid),g.tgenabled)
		FROM pg_trigger g JOIN relations r ON r.oid=g.tgrelid WHERE NOT g.tgisinternal
		UNION ALL
		SELECT 'sequence '||r.qualified, jsonb_build_array(s.seqstart,s.seqincrement,s.seqmin,s.seqmax,s.seqcache,s.seqcycle)
		FROM pg_sequence s JOIN relations r ON r.oid=s.seqrelid
	) SELECT name,encode(sha256(convert_to((CASE WHEN name LIKE 'column %' AND name=ANY($1::text[])
		THEN definition - 0 ELSE definition END)::text,'UTF8')),'hex')
	FROM definitions ORDER BY name COLLATE "C"`, readded)
	require.NoError(t, err)
	defer rows.Close()
	var objects []activeActiveUpgradeSchemaEntry
	for rows.Next() {
		var entry activeActiveUpgradeSchemaEntry
		require.NoError(t, rows.Scan(&entry.name, &entry.definition))
		objects = append(objects, entry)
	}
	require.NoError(t, rows.Err())
	require.NotEmpty(t, objects)
	return objects
}

func activeActiveUpgradeEqualSchema(t *testing.T, want, got []activeActiveUpgradeSchemaEntry) {
	t.Helper()
	require.Len(t, got, len(want))
	for i := range want {
		require.Equal(t, want[i], got[i], "schema definition, ownership and ACL for %s", want[i].name)
	}
}
