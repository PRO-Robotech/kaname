// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"strings"
	"testing"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

var userUnblockUpgradeRoutines = []struct {
	name, signature, language, before, after string
}{
	{"reserve", "kaname._authority_user_unblock_effect_reserve_v1(uuid,text,text)", "plpgsql",
		"7f55e485baffb6d69307dee09f4c1aa54cbeddccd3980d5e78b9ad423f221e84",
		"d214a5b9e8047fd6e6b4487b6354c77ff793f293f22022dd406fa5a01cbca7b6"},
	{"enrollment", "kaname._authority_user_unblock_enrollment_storage_v1()", "sql",
		"33675067f6b8fecb096fb55af225885df42a47c0d1d5b79e24bfa757712a711a",
		"13c8b1d1e91a763f39d1123f9c141693e0da5c4e5237ce0c74b05885716de2bb"},
}

type userUnblockUpgradeRoutine struct {
	oid                      uint32
	attributes, digest, xmin string
}

func userUnblockUpgradeCatalog(t *testing.T, r protocolRig) []userUnblockUpgradeRoutine {
	t.Helper()
	catalog := make([]userUnblockUpgradeRoutine, 0, len(userUnblockUpgradeRoutines))
	for _, routine := range userUnblockUpgradeRoutines {
		var snapshot userUnblockUpgradeRoutine
		var closed bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT p.oid, p.xmin::text,
			(to_jsonb(p)-'oid'-'pronamespace'-'prosrc')::text,
			encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),
			p.proowner=n.nspowner AND p.proowner=session_user::regrole
			AND p.prokind='f' AND NOT p.prosecdef AND l.lanname::text=$3
			AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
			AND NOT has_function_privilege($2::name,p.oid,'EXECUTE')
			AND EXISTS (SELECT FROM aclexplode(p.proacl) a
			            WHERE a.grantee=p.proowner AND a.grantor=p.proowner AND a.privilege_type='EXECUTE')
			AND NOT EXISTS (SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
			                WHERE a.grantee<>p.proowner)
			FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
			JOIN pg_language l ON l.oid=p.prolang WHERE p.oid=$1::regprocedure`,
			routine.signature, r.role, routine.language).
			Scan(&snapshot.oid, &snapshot.xmin, &snapshot.attributes, &snapshot.digest, &closed))
		require.True(t, closed, "owner, ACL and execution attributes of %s", routine.name)
		catalog = append(catalog, snapshot)
	}
	return catalog
}

func userUnblockUpgradeBody(t *testing.T, r protocolRig, signature string) string {
	t.Helper()
	var source string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT prosrc FROM pg_proc WHERE oid=$1::regprocedure`, signature).Scan(&source))
	return source
}

func userUnblockUpgradeSetBody(t *testing.T, r protocolRig, signature, source string) {
	t.Helper()
	var definition string
	require.NoError(t, r.admin.QueryRow(r.ctx, `WITH routine AS (
		SELECT prosrc, pg_get_functiondef(oid) AS ddl FROM pg_proc WHERE oid=$1::regprocedure
	), delimited AS (
		SELECT *, substring(left(ddl,strpos(ddl,prosrc)-1) FROM '([$][[:alnum:]_]*[$])$') AS marker
		FROM routine
	)
	SELECT replace(ddl,marker||prosrc||marker,quote_literal($2))
	FROM delimited WHERE strpos(ddl,marker||prosrc||marker)>0`, signature, source).Scan(&definition))
	_, err := r.admin.Exec(r.ctx, definition)
	require.NoError(t, err)
}

func userUnblockUpgradeLedger(t *testing.T, r protocolRig, provider *goose.Provider, want int64) string {
	t.Helper()
	version, err := provider.GetDBVersion(r.ctx)
	require.NoError(t, err)
	require.Equal(t, want, version)
	var versions []int64
	for _, source := range provider.ListSources() {
		if source.Version <= want {
			versions = append(versions, source.Version)
		}
	}
	activeActiveUpgradeHistory(t, r.admin, r.ctx, versions)
	var digest string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT encode(sha256(convert_to(
		jsonb_agg(to_jsonb(v) ORDER BY v.id)::text,'UTF8')),'hex') FROM public.goose_db_version v`).Scan(&digest))
	return digest
}

func userUnblockUpgradeSeedOperation(t *testing.T, r protocolRig) func(*testing.T) string {
	t.Helper()
	caller := operations.WithPrincipal(r.ctx, operations.Principal{Type: "service_account", ID: "sva00000000000000001"})
	ops := operations.NewRepo(r.runtime, "kaname")
	op, err := operations.NewFromContext(caller, domain.PrefixOperationIAM, "Unblock user",
		&iamv1.UnblockUserMetadata{UserId: "usr00000000000000001", AccountId: "acc00000000000000001"})
	require.NoError(t, err)
	require.NoError(t, ops.Create(caller, op))
	return func(t *testing.T) string {
		t.Helper()
		var digest string
		require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT encode(sha256(convert_to(
			jsonb_build_array(o.xmin::text,to_jsonb(o))::text,'UTF8')),'hex')
			FROM ONLY kaname.operations o WHERE id=$1 AND NOT done`, op.ID).Scan(&digest))
		return digest
	}
}

func userUnblockUpgradeSeat(t *testing.T, r protocolRig, writer activeActiveUpgradeLogin) *pgxpool.Pool {
	t.Helper()
	cfg := r.runtime.Config()
	cfg.ConnConfig.User, cfg.ConnConfig.Password = writer.name, writer.password
	seat := openSecretSweepReplica(t, cfg)
	var valid bool
	require.NoError(t, seat.QueryRow(r.ctx, `SELECT session_user=$1 AND session_user=current_user AND rolcanlogin
		AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls OR rolinherit)
		FROM pg_roles WHERE rolname=session_user`, writer.name).Scan(&valid))
	require.True(t, valid, "independent finite executor LOGIN")
	return seat
}

// U04: use the shipped migrations and compare the persisted owner catalog and
// Goose history from independent sessions.
func TestUserUnblockReservationUpgrade(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16 and isolated databases")
	}
	stage, previous := historicalMigrationStage(t, "_user_unblock_effect_reservation.sql")
	require.EqualValues(t, 20261227040000, previous)
	require.EqualValues(t, 20261227050000, stage.version)
	ctx := t.Context()
	control, err := pgx.Connect(ctx, pgtest.NewEmptyDB(t))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, control.Close(context.Background())) })
	var pgVersion int
	require.NoError(t, control.QueryRow(ctx, `SELECT current_setting('server_version_num')::int`).Scan(&pgVersion))
	require.Equal(t, 16, pgVersion/10000)
	t.Logf("PostgreSQL server_version_num=%d", pgVersion)
	owner := activeActiveUpgradeCreateLogin(t, ctx, control, "unblock_owner")
	runtime := activeActiveUpgradeCreateLogin(t, ctx, control, "unblock_app")
	writer := activeActiveUpgradeCreateLogin(t, ctx, control, "unblock_executor")

	up := func(t *testing.T, provider *goose.Provider) {
		t.Helper()
		applied, err := provider.UpTo(ctx, stage.version)
		require.NoError(t, err)
		activeActiveUpgradeApplied(t, []int64{stage.version}, applied)
	}
	database := func(t *testing.T, version int64) (protocolRig, *goose.Provider) {
		t.Helper()
		r, provider := activeActiveUpgradeDatabase(t, ctx, control, owner, runtime, stage)
		_, err := provider.UpTo(ctx, version)
		require.NoError(t, err)
		return r, provider
	}

	t.Run("round-trip", func(t *testing.T) {
		r, provider := database(t, previous)
		fresh, installer := database(t, stage.version)
		for _, rig := range []protocolRig{r, fresh} {
			_, err := rig.admin.Exec(ctx, `SELECT kaname.authority_protocol_grant_runtime($1::regrole)`, rig.role)
			require.NoError(t, err)
		}
		before := userUnblockUpgradeCatalog(t, r)
		history := userUnblockUpgradeLedger(t, r, provider, previous)
		userUnblockUpgradeLedger(t, fresh, installer, stage.version)
		operation := userUnblockUpgradeSeedOperation(t, r)
		pending := operation(t)

		beforeSchema := activeActiveUpgradeSchema(t, r)
		freshSchema := activeActiveUpgradeSchema(t, fresh)
		freshCatalog := userUnblockUpgradeCatalog(t, fresh)
		check := func(t *testing.T, upgraded bool) {
			t.Helper()
			version, schema := previous, beforeSchema
			if upgraded {
				version, schema = stage.version, freshSchema
			}
			activeActiveUpgradeEqualSchema(t, schema, activeActiveUpgradeSchema(t, r))
			userUnblockUpgradeLedger(t, r, provider, version)
			require.Equal(t, pending, operation(t), "pending operation remained unchanged")
			var intact bool
			require.NoError(t, r.admin.QueryRow(ctx, `SELECT kaname._authority_user_unblock_enrollment_storage_v1()`).Scan(&intact))
			require.True(t, intact)
			for i, actual := range userUnblockUpgradeCatalog(t, r) {
				routine := userUnblockUpgradeRoutines[i]
				require.Equal(t, before[i].oid, actual.oid, routine.name)
				require.Equal(t, before[i].attributes, actual.attributes, routine.name)
				if upgraded {
					require.Equal(t, routine.after, actual.digest, routine.name)
					require.Equal(t, freshCatalog[i].digest, actual.digest, routine.name)
					require.Equal(t, freshCatalog[i].attributes, actual.attributes, routine.name)
				} else {
					require.Equal(t, routine.before, actual.digest, routine.name)
				}
			}
		}
		check(t, false)
		up(t, provider)
		check(t, true)
		down, err := provider.Down(ctx)
		require.NoError(t, err)
		require.Equal(t, "down", down.Direction)
		require.Equal(t, stage.version, down.Source.Version)
		check(t, false)
		require.Equal(t, history, userUnblockUpgradeLedger(t, r, provider, previous), "rollback restored the original ledger")
		up(t, provider)
		check(t, true)
	})

	t.Run("ddl-drift", func(t *testing.T) {
		r, provider := database(t, previous)
		_, err := r.admin.Exec(ctx, `SELECT kaname.authority_protocol_grant_runtime($1::regrole)`, r.role)
		require.NoError(t, err)
		operation := userUnblockUpgradeSeedOperation(t, r)
		pending := operation(t)
		version := previous
		for _, direction := range []string{"up", "down"} {
			if direction == "down" {
				up(t, provider)
				version = stage.version
			}
			checkRefused := func(t *testing.T, signature string) {
				t.Helper()
				damaged := userUnblockUpgradeCatalog(t, r)
				history := userUnblockUpgradeLedger(t, r, provider, version)

				var err error
				if direction == "up" {
					_, err = provider.UpTo(ctx, stage.version)
				} else {
					_, err = provider.Down(ctx)
				}
				var rejected *pgconn.PgError
				require.ErrorAs(t, err, &rejected)
				require.Equal(t, "55000", rejected.Code)
				require.Contains(t, rejected.Message, "unexpected user unblock predecessor")
				require.Contains(t, rejected.Message, strings.TrimPrefix(signature, "kaname."))
				require.Equal(t, damaged, userUnblockUpgradeCatalog(t, r), "neither routine was rewritten")
				require.Equal(t, history, userUnblockUpgradeLedger(t, r, provider, version))
				require.Equal(t, pending, operation(t))
			}
			for i, routine := range userUnblockUpgradeRoutines {
				t.Run(direction+"-rejects-"+routine.name, func(t *testing.T) {
					source := userUnblockUpgradeBody(t, r, routine.signature)
					t.Cleanup(func() { userUnblockUpgradeSetBody(t, r, routine.signature, source) })
					userUnblockUpgradeSetBody(t, r, routine.signature, source+"\n-- synthetic body drift\n")
					checkRefused(t, routine.signature)
				})
				t.Run(direction+"-rejects-"+routine.name+"-volatility", func(t *testing.T) {
					before := userUnblockUpgradeCatalog(t, r)[i]
					change := func(t *testing.T, volatility string) {
						t.Helper()
						_, err := r.admin.Exec(ctx, "ALTER FUNCTION "+routine.signature+" "+volatility)
						require.NoError(t, err)
					}
					original, wrong := "VOLATILE", "STABLE"
					if routine.name == "enrollment" {
						original, wrong = "STABLE", "VOLATILE"
					}
					t.Cleanup(func() { change(t, original) })
					change(t, wrong)
					after := userUnblockUpgradeCatalog(t, r)[i]
					require.Equal(t, before.digest, after.digest)
					require.NotEqual(t, before.attributes, after.attributes)
					checkRefused(t, routine.signature)
				})
			}
		}
	})

	for _, model := range []string{"gen1", "full"} {
		t.Run(model+"-pairs", func(t *testing.T) {
			r, provider := database(t, previous)
			r = activeActiveUpgradePrepare(t, r, writer.name, true)
			seat := userUnblockUpgradeSeat(t, r, writer)
			executor := kanamepg.New(seat, nil)
			id := r.bundle.Identity()
			args := []any{r.role, writer.name, id.ModelID, id.CatalogID, id.ProjectorVersion}
			const installGen1 = `SELECT kaname.authority_user_unblock_gen1_effects_install_v1($1::regrole,$2::regrole,$3,$4,$5)`
			const installFull = `SELECT kaname.authority_user_unblock_full_install_v1($1::regrole,$2::regrole,$3,$4,$5,0,'')`
			install := installGen1
			ready := `SELECT kaname.authority_user_unblock_gen1_effects_ready_v1($1::oid,$2,$3,$4,$5)`
			newWriter := func() (*kanamepg.UserUnblockWriter, error) {
				return kanamepg.NewStagedUserUnblockWriter(ctx, r.repo, executor, r.bundle)
			}
			if model == "full" {
				require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(ctx, r.bundle))
				require.NoError(t, lifecycleOwner(r).CloseAuthorityBundle(ctx))
				shared, _ := fullContractActivate(t, r)
				contract, err := kanamepg.NewFullWriterContract(ctx, executor, r.bundle)
				require.NoError(t, err)
				executor, err = executor.WithFullWriterContract(contract)
				require.NoError(t, err)
				roles, err := kanamepg.NewRolePolicyWriters(ctx, shared, executor, r.bundle)
				require.NoError(t, err)
				newWriter = func() (*kanamepg.UserUnblockWriter, error) {
					return kanamepg.NewEnrolledUserUnblockWriter(ctx, roles, 0, "")
				}
				install = installFull
				ready = `SELECT kaname.authority_user_unblock_full_ready_v1($1::oid,$2,$3,$4,$5,0,'')`
			}
			_, err := r.admin.Exec(ctx, install, args...)
			require.NoError(t, err)

			var oid uint32
			require.NoError(t, r.runtime.QueryRow(ctx, `SELECT session_user::regrole::oid`).Scan(&oid))
			readyArgs := []any{oid, r.role, id.ModelID, id.CatalogID, id.ProjectorVersion}
			check := func(t *testing.T, sqlReady, goReady bool) {
				t.Helper()
				var available bool
				require.NoError(t, seat.QueryRow(ctx, ready, readyArgs...).Scan(&available))
				require.Equal(t, sqlReady, available, "SQL ready for the enrolled executor")
				err := r.runtime.QueryRow(ctx, ready, readyArgs...).Scan(&available)
				requireAccessDefinitionSQLState(t, err, "42501")
				writer, err := newWriter()
				if goReady {
					require.NoError(t, err)
					require.NotNil(t, writer)
				} else {
					require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
					require.Nil(t, writer)
				}
			}
			t.Run("previous-pair", func(t *testing.T) { check(t, true, false) })
			oldBodies := make([]string, 0, len(userUnblockUpgradeRoutines))
			for _, routine := range userUnblockUpgradeRoutines {
				oldBodies = append(oldBodies, userUnblockUpgradeBody(t, r, routine.signature))
			}
			up(t, provider)
			t.Run("current-pair", func(t *testing.T) { check(t, true, true) })
			for i, routine := range userUnblockUpgradeRoutines {
				t.Run("rejects-previous-"+routine.name, func(t *testing.T) {
					body := userUnblockUpgradeBody(t, r, routine.signature)
					t.Cleanup(func() { userUnblockUpgradeSetBody(t, r, routine.signature, body) })
					userUnblockUpgradeSetBody(t, r, routine.signature, oldBodies[i])
					check(t, false, false)
				})
			}
		})
	}
}
