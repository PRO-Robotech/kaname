// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/observability/health"
	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/corelib/schemaguard"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

var invitationDeliveryRoutines = [...]struct {
	name, signature string
	digests         [2]string
}{
	{"frontier", "kaname._authority_personal_bootstrap_frontier_v1(jsonb)", [2]string{"94642272750d2587b19d1a019128aa657f79eff3535fece237a051f497aca377", "c6105da179be622c7156cd4dc729c5263faf06e86dae7fbcdcff9e1d188a4f9e"}},
	{"personal", "kaname.authority_personal_bootstrap_ready_v1()", [2]string{"4586070d6a0442f8cddf943e7a39038f4bcb3137dd325bcde59b67a0ede53f09", "17adaa5e4f17c204ff071b1cc6e2d34296911f53d0c7f432a5a9478dc4b3a015"}},
	{"dependencies", "kaname._authority_project_create_gen1_dependencies_v1(oid)", [2]string{"ca80415f2c75e958b4de887c8bae37713c011d6a222668fb2885a93ba2b56061", "d6b5243743798d9cd545801b82244941a98f49a8bd16c0491fc83ddcada5875c"}},
	{"project", "kaname.authority_project_create_gen1_ready_v1(oid,text)", [2]string{"f7746b5cae1316ed78f7adeb34d9d25bc65c47bcb2570b883715af9d289cefb4", "21623349e73a8b08f0672b1849c9769f5167abff1ffdf18d5eda098e33a13598"}},
}

func invitationDeliveryCatalog(t *testing.T, r protocolRig) []userUnblockUpgradeRoutine {
	t.Helper()
	result := make([]userUnblockUpgradeRoutine, len(invitationDeliveryRoutines))
	for i, routine := range invitationDeliveryRoutines {
		s := &result[i]
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT p.oid, p.xmin::text,
      (to_jsonb(p)-'oid'-'pronamespace'-'prosrc')::text,
      encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')
      FROM pg_proc p WHERE p.oid=$1::regprocedure`, routine.signature).Scan(&s.oid, &s.xmin, &s.attributes, &s.digest))
	}
	return result
}

func requireInvitationDeliveryCatalog(t *testing.T, r protocolRig, original []userUnblockUpgradeRoutine, generation int) {
	t.Helper()
	current := invitationDeliveryCatalog(t, r)
	for i, s := range current {
		routine := invitationDeliveryRoutines[i]
		require.Equal(t, original[i].oid, s.oid, routine.name)
		require.Equal(t, original[i].attributes, s.attributes, routine.name)
		require.Equal(t, routine.digests[generation], s.digest, routine.name)
	}
}

// Use the actual migration histories and health handlers, with requests from
// separate HTTP clients while the database owner is upgrading or rolling back.
func invitationDeliveryProbes(t *testing.T, pool *pgxpool.Pool, schema schemaguard.Set) func(*testing.T, int) {
	t.Helper()
	checks := health.New([]health.Checker{{Name: "database", Check: pool.Ping},
		{Name: schemaguard.CheckerName, Check: schema.Check(schemaguard.PgxVersionReader(pool))}})
	mux := http.NewServeMux()
	mux.Handle("/readyz", checks.ReadyHandler())
	mux.Handle("/healthz", checks.LiveHandler())
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	client := server.Client()
	client.Timeout = 3 * time.Second
	return func(t *testing.T, ready int) {
		t.Helper()
		for _, probe := range []struct {
			path string
			code int
		}{{"/healthz", http.StatusOK}, {"/readyz", ready}} {
			resp, err := client.Get(server.URL + probe.path)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			require.Equal(t, probe.code, resp.StatusCode, "schema %d %s", schema.Version, probe.path)
		}
	}
}

func invitationDeliveryVersions(t *testing.T) (migrationStage, migrationStage) {
	t.Helper()
	stage, previous := historicalMigrationStage(t, "_invitation_delivery.sql")
	require.EqualValues(t, 20261227060000, previous)
	require.EqualValues(t, 20261227063000, stage.version)
	return migrationStage{source: stage.source, version: previous}, stage
}

func TestInvitationDeliveryMigrationRoundTrip(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	prior, stage := invitationDeliveryVersions(t)
	ctx := t.Context()
	control, err := pgx.Connect(ctx, pgtest.NewEmptyDB(t))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, control.Close(context.Background())) })
	var version int
	require.NoError(t, control.QueryRow(ctx, `SELECT current_setting('server_version_num')::int`).Scan(&version))
	require.Equal(t, 16, version/10000)
	owner := activeActiveUpgradeCreateLogin(t, ctx, control, "delivery_owner")
	runtime := activeActiveUpgradeCreateLogin(t, ctx, control, "delivery_app")
	database := func(version int64) (protocolRig, *goose.Provider) {
		r, provider := activeActiveUpgradeDatabase(t, ctx, control, owner, runtime, stage)
		_, err := provider.UpTo(ctx, version)
		require.NoError(t, err)
		_, err = r.admin.Exec(ctx, `SELECT kaname.authority_protocol_grant_runtime($1::regrole)`, r.role)
		require.NoError(t, err)
		invitationDeliveryGrantReadiness(t, r)
		userUnblockUpgradeLedger(t, r, provider, version)
		return r, provider
	}
	r, provider := database(prior.version)
	fresh, _ := database(stage.version)
	before := invitationDeliveryCatalog(t, r)
	beforeSchema := activeActiveUpgradeSchema(t, r)
	freshSchema := activeActiveUpgradeSchema(t, fresh)
	ledger := userUnblockUpgradeLedger(t, r, provider, prior.version)
	old, current := historicalReadinessPair(t, stage, prior.version)
	oldHTTP := invitationDeliveryProbes(t, r.runtime, old)
	currentHTTP := invitationDeliveryProbes(t, r.runtime, current)
	check := func(t *testing.T, generation int) {
		t.Helper()
		requireInvitationDeliveryCatalog(t, r, before, generation)
		currentHTTP(t, http.StatusOK)
		if generation == 0 {
			require.Equal(t, ledger, userUnblockUpgradeLedger(t, r, provider, prior.version))
			activeActiveUpgradeEqualSchema(t, beforeSchema, activeActiveUpgradeSchema(t, r))
			oldHTTP(t, http.StatusOK)
		} else {
			userUnblockUpgradeLedger(t, r, provider, stage.version)
			activeActiveUpgradeEqualSchema(t, freshSchema, activeActiveUpgradeSchema(t, r))
			oldHTTP(t, http.StatusServiceUnavailable)
			for i, other := range invitationDeliveryCatalog(t, fresh) {
				require.Equal(t, before[i].attributes, other.attributes)
				require.Equal(t, invitationDeliveryRoutines[i].digests[1], other.digest)
			}
		}
	}
	check(t, 0)
	if !t.Run("uncommitted-up", func(t *testing.T) {
		// Stop after both SQL and the version row exist, before COMMIT.
		// The two probes use a distinct pool with only the launcher's grants.
		body, err := fs.ReadFile(stage.source, "20261227063000_invitation_delivery.sql")
		require.NoError(t, err)
		up, _, ok := strings.Cut(string(body), "-- +goose Down")
		require.True(t, ok)
		tx, err := r.admin.Begin(ctx)
		require.NoError(t, err)
		lifecycleRollback(t, tx)
		_, err = tx.Exec(ctx, up, pgx.QueryExecModeSimpleProtocol)
		require.NoError(t, err)
		_, err = tx.Exec(ctx, `INSERT INTO public.goose_db_version(version_id,is_applied) VALUES($1,true)`, stage.version)
		require.NoError(t, err)
		var head int64
		require.NoError(t, tx.QueryRow(ctx, `SELECT max(version_id) FROM public.goose_db_version WHERE is_applied`).Scan(&head))
		require.Equal(t, stage.version, head)
		for _, routine := range invitationDeliveryRoutines {
			var digest string
			require.NoError(t, tx.QueryRow(ctx, `SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex')
				FROM pg_proc WHERE oid=$1::regprocedure`, routine.signature).Scan(&digest))
			require.Equal(t, routine.digests[1], digest, routine.name)
		}
		oldHTTP(t, http.StatusOK)
		currentHTTP(t, http.StatusOK)
		require.NoError(t, tx.Rollback(ctx))
		check(t, 0)
	}) {
		return
	}
	for _, name := range []string{"up", "down", "up-again"} {
		if !t.Run(name, func(t *testing.T) {
			if name == "down" {
				removed, err := provider.Down(ctx)
				require.NoError(t, err)
				require.Equal(t, stage.version, removed.Source.Version)
				check(t, 0)
			} else {
				installed, err := provider.UpTo(ctx, stage.version)
				require.NoError(t, err)
				activeActiveUpgradeApplied(t, []int64{stage.version}, installed)
				check(t, 1)
			}
		}) {
			return
		}
	}
}

func invitationDeliveryGrantReadiness(t *testing.T, r protocolRig) {
	t.Helper()
	// Mirror the launcher's two column grants on the migration ledger.
	_, err := r.admin.Exec(r.ctx, `GRANT SELECT (version_id,is_applied) ON public.goose_db_version TO `+pgx.Identifier{r.role}.Sanitize())
	require.NoError(t, err)
	_, err = schemaguard.PgxVersionReader(r.runtime)(r.ctx)
	require.NoError(t, err)
}

func invitationDeliveryPins(t *testing.T, r protocolRig, seat *pgxpool.Pool, valid bool) {
	t.Helper()
	var runtimeID, writerID uint32
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT runtime_oid,executor_oid FROM kaname.authority_project_create_executor WHERE singleton`).Scan(&runtimeID, &writerID))
	for _, probe := range []struct {
		name string
		pool *pgxpool.Pool
		sql  string
		args []any
	}{
		{"personal", seat, kanamepg.PersonalIssuerCheckForTest, nil},
		{"project", seat, kanamepg.PersonalProjectCheckForTest, nil},
		{"owner", r.admin, kanamepg.PersonalOwnerCheckForTest, []any{runtimeID, writerID, true}},
	} {
		var accepted bool
		require.NoError(t, probe.pool.QueryRow(r.ctx, probe.sql, probe.args...).Scan(&accepted), probe.name)
		require.Equal(t, valid, accepted, probe.name)
	}
}

// Both transitions run with a live, enrolled pair and a real pending invitation.
func TestInvitationDeliveryEnrolledTransition(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	prior, stage := invitationDeliveryVersions(t)
	var invited [5]domain.User
	var owner string
	var account domain.Account
	w, seat, seatPool := personalBootstrapTestRig(t, "active", false, func(r protocolRig, admin *kanamepg.Repository) {
		owner = bindingPublicOwner(t, r)
		account, _ = sevenCRUDSeedAccount(t, r, "delivery-project-parent")
		_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, account.OwnerUserID)
		require.NoError(t, err)
		writer, err := admin.Writer(r.ctx)
		require.NoError(t, err)
		defer policyFixtureRollback(writer)
		for i := range invited {
			invited[i] = seedPersonalDeliveryInvite(t, r.ctx, writer, r.a, owner)
		}
		require.NoError(t, writer.Commit(r.ctx))
	}, prior)
	r := w.r
	invitationDeliveryGrantReadiness(t, r)
	provider := historicalMigrationProvider(t, r, prior)
	original := invitationDeliveryCatalog(t, r)
	old, newer := historicalReadinessPair(t, stage, prior.version)
	oldHTTP := invitationDeliveryProbes(t, r.runtime, old)
	nextHTTP := invitationDeliveryProbes(t, r.runtime, newer)
	check := func(t *testing.T, generation int) {
		t.Helper()
		r := bindingFunctionalRequestRig(t, r, t.Context())
		requireInvitationDeliveryCatalog(t, r, original, generation)
		invitationDeliveryPins(t, r, seatPool, true)
		nextHTTP(t, http.StatusOK)
		if generation == 0 {
			oldHTTP(t, http.StatusOK)
		} else {
			oldHTTP(t, http.StatusServiceUnavailable)
		}
		personalBootstrapAdmission(t, r, seat)
		projects, err := kanamepg.NewStagedProjectCreation(r.ctx, r.repo, seat, r.bundle)
		require.NoError(t, err)
		require.NotNil(t, projects)
	}

	commands := func(t *testing.T, i int) {
		t.Helper()
		r := bindingFunctionalRequestRig(t, r, t.Context())
		w := sevenCRUDPublicWorld{r: r, ctx: r.ctx, actor: string(account.OwnerUserID)}
		registrar, _, _ := admissionRegistrar(t, r, regStore{inner: personalBootstrapRegistrationStore(t, r, seat)})
		out, err := registrar.Execute(r.ctx, registration.Input{Email: "fresh-" + ids.NewID("tst") + "@example.invalid", Password: "correct-horse-battery-staple-9"})
		require.NoError(t, err)
		require.False(t, out.Invited)
		requirePersonalBootstrapRegistration(t, w, out)
		verify := preparePersonalDeliveryCeremony(t, r, seat, invited[i], "verification")
		view, _, err := verify(r.ctx)
		require.NoError(t, err)
		require.Equal(t, invited[i].ID, view.User.ID)
		requirePersonalDeliveryActivation(t, w, invited[i].ID, owner)
		recoverInvite := preparePersonalDeliveryCeremony(t, r, seat, invited[i+2], "recovery")
		recovered, _, err := recoverInvite(r.ctx)
		require.NoError(t, err)
		require.Equal(t, invited[i+2].ID, recovered.User.ID)
		requirePersonalDeliveryActivation(t, w, invited[i+2].ID, owner)
		projects, err := kanamepg.NewStagedProjectCreation(r.ctx, r.repo, seat, r.bundle)
		require.NoError(t, err)
		require.NotNil(t, projects)
		target := domain.Project{ID: domain.ProjectID(ids.NewID(domain.PrefixProject)), AccountID: account.ID, Name: domain.ProjectName(fmt.Sprintf("delivery-project-%d", i))}
		actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(account.OwnerUserID)}
		result, err := projects.CreateProject(declarerCtx(r.ctx, string(actor.ID)), target, actor)
		require.NoError(t, err)
		require.Equal(t, target.ID, result.ID)
		require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.projects WHERE id=$1 AND account_id=$2 AND name=$3`, target.ID, account.ID, target.Name))
		sevenCRUDCommitted(t, w, "iam.project.created", "project", "iam.project", string(target.ID))
	}
	if !t.Run("previous-commands", func(t *testing.T) { check(t, 0); commands(t, 0) }) {
		return
	}
	if !t.Run("up-waits", func(t *testing.T) {
		r := bindingFunctionalRequestRig(t, r, t.Context())
		held, err := personalBootstrapRegistrationStore(t, r, seat).VerificationWriter(r.ctx, invited[1].ID)
		require.NoError(t, err)
		defer held.Rollback(context.Background())
		ctx, cancel := context.WithTimeout(r.ctx, 8*time.Second)
		defer cancel()
		up := make(chan error, 1)
		go func() { _, err := provider.UpTo(ctx, stage.version); up <- err; close(up) }()
		defer func() { cancel(); <-up }()
		require.Eventually(t, func() bool {
			var waits bool
			err := r.admin.QueryRow(ctx, `SELECT EXISTS(
        SELECT FROM pg_locks l JOIN pg_stat_activity a ON a.pid=ANY(pg_blocking_pids(l.pid))
        WHERE l.locktype='advisory' AND l.database=(SELECT oid FROM pg_database WHERE datname=current_database())
        AND l.classid=1262569283 AND l.objid=0 AND l.objsubid=2 AND l.mode='ExclusiveLock'
        AND NOT l.granted AND a.usename=$1)`, r.role).Scan(&waits)
			return err == nil && waits
		}, 4*time.Second, 10*time.Millisecond)
		require.Equal(t, original, invitationDeliveryCatalog(t, r))
		oldHTTP(t, http.StatusOK)
		require.NoError(t, held.Rollback(ctx))
		require.NoError(t, <-up)
		check(t, 1)
	}) {
		return
	}

	if !t.Run("current-commands", func(t *testing.T) { commands(t, 1) }) {
		return
	}
	if !t.Run("down-busy", func(t *testing.T) {
		r := bindingFunctionalRequestRig(t, r, t.Context())
		catalog := invitationDeliveryCatalog(t, r)
		history := userUnblockUpgradeLedger(t, r, provider, stage.version)
		held, err := personalBootstrapRegistrationStore(t, r, seat).VerificationWriter(r.ctx, invited[1].ID)
		require.NoError(t, err)
		defer held.Rollback(context.Background())
		ctx, cancel := context.WithTimeout(r.ctx, 2*time.Second)
		defer cancel()
		_, err = provider.Down(ctx)
		busy := bindingVerificationSQLState(t, err, "55P03")
		require.Equal(t, "personal activation authority protocol is busy", busy.Message)
		require.Equal(t, catalog, invitationDeliveryCatalog(t, r))
		require.Equal(t, history, userUnblockUpgradeLedger(t, r, provider, stage.version))
		require.NoError(t, held.Rollback(r.ctx))
	}) {
		return
	}
	if !t.Run("down-restores-readiness", func(t *testing.T) {
		_, err := provider.Down(t.Context())
		require.NoError(t, err)
		check(t, 0)
	}) {
		return
	}
	if !t.Run("down-invitee-project", func(t *testing.T) {
		// Match the mixed-version Kind journey. After Down the actor is a
		// newly confirmed invitee creating a project in their personal account.
		r := bindingFunctionalRequestRig(t, r, t.Context())
		user := invited[4]
		verify := preparePersonalDeliveryCeremony(t, r, seat, user, "verification")
		view, _, err := verify(r.ctx)
		require.NoError(t, err)
		require.Equal(t, user.ID, view.User.ID)
		w := sevenCRUDPublicWorld{r: r, ctx: r.ctx, actor: string(user.ID)}
		requirePersonalDeliveryActivation(t, w, user.ID, owner)
		var personal domain.AccountID
		require.NoError(t, r.admin.QueryRow(r.ctx,
			`SELECT id FROM kaname.accounts WHERE owner_user_id=$1`, user.ID).Scan(&personal))
		projects, err := kanamepg.NewStagedProjectCreation(r.ctx, r.repo, seat, r.bundle)
		require.NoError(t, err)
		actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(user.ID)}
		target := domain.Project{ID: domain.ProjectID(ids.NewID(domain.PrefixProject)), AccountID: personal, Name: "delivery-after-down"}
		result, err := projects.CreateProject(declarerCtx(r.ctx, w.actor), target, actor)
		require.NoError(t, err)
		require.Equal(t, target.ID, result.ID)
		require.Equal(t, 1, sevenCRUDCount(t, w,
			`SELECT count(*) FROM kaname.projects WHERE account_id=$1 AND name=$2 AND id=$3`, personal, target.Name, target.ID))
		sevenCRUDCommitted(t, w, "iam.project.created", "project", "iam.project", string(target.ID))
	}) {
		return
	}
	t.Run("up-again", func(t *testing.T) {
		_, err := provider.UpTo(t.Context(), stage.version)
		require.NoError(t, err)
		check(t, 1)
	})
}

// A partial deployment or a forged definition is never a usable predecessor.
// Fail even on the fourth replacement and verify the whole committed catalog
// and ledger again from another connection.
func TestInvitationDeliveryMigrationRefusesDrift(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	prior, stage := invitationDeliveryVersions(t)
	w, seat, seatPool := personalBootstrapTestRig(t, "active", false, nil, prior)
	r := w.r
	invitationDeliveryGrantReadiness(t, r)
	provider := historicalMigrationProvider(t, r, prior)
	before := invitationDeliveryCatalog(t, r)
	old, _ := historicalReadinessPair(t, stage, prior.version)
	oldHTTP := invitationDeliveryProbes(t, r.runtime, old)
	bodies := [2][]string{}
	for generation := 0; generation < 2; generation++ {
		if generation == 1 {
			_, err := provider.UpTo(t.Context(), stage.version)
			require.NoError(t, err)
		}
		requireInvitationDeliveryCatalog(t, r, before, generation)
		invitationDeliveryPins(t, r, seatPool, true)
		for _, routine := range invitationDeliveryRoutines {
			bodies[generation] = append(bodies[generation], userUnblockUpgradeBody(t, r, routine.signature))
		}
	}
	_, err := provider.Down(t.Context())
	require.NoError(t, err)
	var owner string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT session_user::text`).Scan(&owner))
	for generation, direction := range []string{"up", "down"} {
		version, status := prior.version, http.StatusOK
		if generation == 1 {
			_, err := provider.UpTo(t.Context(), stage.version)
			require.NoError(t, err)
			version, status = stage.version, http.StatusServiceUnavailable
		}
		for i, routine := range invitationDeliveryRoutines {
			for _, defect := range []string{"mixed", "body", "acl", "overload", "parameter", "owner", "path"} {
				if !t.Run(direction+"/"+routine.name+"/"+defect, func(t *testing.T) {
					r := bindingFunctionalRequestRig(t, r, t.Context())
					requireInvitationDeliveryCatalog(t, r, before, generation)
					invitationDeliveryPins(t, r, seatPool, true)
					signature := routine.signature
					exec := func(sql string) {
						t.Helper()
						_, err := r.admin.Exec(r.ctx, sql)
						require.NoError(t, err)
					}
					switch defect {
					case "mixed", "body":
						body := bodies[generation][i] + "\n-- unrecognized revision"
						if defect == "mixed" {
							body = bodies[1-generation][i]
						}
						userUnblockUpgradeSetBody(t, r, signature, body)
						defer userUnblockUpgradeSetBody(t, r, signature, bodies[generation][i])
						participant, err := kanamepg.NewHumanAdmissionParticipant(r.ctx, r.repo, r.bundle)
						require.NoError(t, err)
						_, err = participant.WithPersonalBootstrapExecutor(r.ctx, seat)
						require.Error(t, err)
						_, err = kanamepg.NewStagedProjectCreation(r.ctx, r.repo, seat, r.bundle)
						require.Error(t, err)
					case "acl":
						exec("GRANT EXECUTE ON FUNCTION " + signature + " TO PUBLIC")
						defer exec("REVOKE EXECUTE ON FUNCTION " + signature + " FROM PUBLIC")
					case "overload":
						name, _, _ := strings.Cut(signature, "(")
						exec("CREATE FUNCTION " + name + "(integer,integer) RETURNS boolean LANGUAGE sql AS 'SELECT false'")
						defer exec("DROP FUNCTION " + name + "(integer,integer)")
					case "parameter":
						exec("ALTER FUNCTION " + signature + " RETURNS NULL ON NULL INPUT")
						defer exec("ALTER FUNCTION " + signature + " CALLED ON NULL INPUT")
					case "owner":
						exec("ALTER FUNCTION " + signature + " OWNER TO " + pgx.Identifier{r.role}.Sanitize())
						defer exec("ALTER FUNCTION " + signature + " OWNER TO " + pgx.Identifier{owner}.Sanitize())
					case "path":
						exec("ALTER FUNCTION " + signature + " SET search_path=pg_catalog")
						defer exec("ALTER FUNCTION " + signature + " SET search_path=pg_catalog,pg_temp")
					}

					invitationDeliveryPins(t, r, seatPool, false)
					damaged := invitationDeliveryCatalog(t, r)
					history := userUnblockUpgradeLedger(t, r, provider, version)
					var err error
					if generation == 0 {
						_, err = provider.UpTo(r.ctx, stage.version)
					} else {
						_, err = provider.Down(r.ctx)
					}
					refused := bindingVerificationSQLState(t, err, "55000")
					require.Contains(t, refused.Message, "unexpected personal activation predecessor")
					require.Contains(t, refused.Message, strings.TrimPrefix(signature, "kaname."))
					require.Equal(t, history, userUnblockUpgradeLedger(t, r, provider, version))
					require.Equal(t, damaged, invitationDeliveryCatalog(t, r))
					oldHTTP(t, status)
				}) {
					return
				}
			}
		}
		r := bindingFunctionalRequestRig(t, r, t.Context())
		requireInvitationDeliveryCatalog(t, r, before, generation)
		invitationDeliveryPins(t, r, seatPool, true)
	}
}
