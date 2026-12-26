// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"io/fs"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/audit"
	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	roleOutputUpgradeEntry = "kaname._authority_role_gen1_outputs_v1(jsonb,jsonb,text,jsonb,jsonb)"
	roleOutputUpgradeGuard = "kaname._authority_output_guards_v1(boolean,boolean)"
)

type roleOutputUpgradeRoutine struct {
	oid                      uint32
	xmin, attributes, digest string
}

func roleOutputUpgradeCatalog(t *testing.T, r protocolRig, signature string) roleOutputUpgradeRoutine {
	t.Helper()
	var routine roleOutputUpgradeRoutine
	var exactOwner bool
	err := r.admin.QueryRow(r.ctx, `SELECT p.oid,p.xmin::text,
		(to_jsonb(p)-'oid'-'pronamespace'-'prosrc')::text,
		encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),
		p.proowner=n.nspowner AND p.proowner=session_user::regrole
		AND p.prokind='f' AND l.lanname='plpgsql' AND p.provolatile='v'
		AND NOT (p.prosecdef OR p.proisstrict OR p.proretset OR p.proleakproof)
		AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
		AND EXISTS(SELECT FROM aclexplode(p.proacl) a
		    WHERE a.grantee=p.proowner AND a.grantor=p.proowner AND a.privilege_type='EXECUTE')
		AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
		    WHERE a.grantee<>p.proowner)
		FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
		JOIN pg_language l ON l.oid=p.prolang WHERE p.oid=to_regprocedure($1)`, signature).
		Scan(&routine.oid, &routine.xmin, &routine.attributes, &routine.digest, &exactOwner)
	if err == pgx.ErrNoRows {
		return routine
	}
	require.NoError(t, err)
	require.True(t, exactOwner, "%s belongs exclusively to the migration owner", signature)
	return routine
}

type roleOutputUpgradeSeat struct {
	name string
	pool *pgxpool.Pool
}

func roleOutputUpgradePrivileges(t *testing.T, r protocolRig, seats []roleOutputUpgradeSeat, installed bool) []string {
	t.Helper()
	result := make([]string, 0, len(seats))
	for _, seat := range seats {
		var mask string
		require.NoError(t, seat.pool.QueryRow(r.ctx, `WITH relations AS (
			SELECT c.oid,c.relname FROM pg_class c WHERE c.oid IN
			  ('kaname.roles'::regclass,'kaname.audit_outbox'::regclass,
			   'kaname.resource_reconcile_outbox'::regclass,'kaname.audit_delivery'::regclass)
		), permissions AS (
			SELECT r.relname||'.table.'||p.name AS name,has_table_privilege(current_user,r.oid,p.name) AS permitted
			FROM relations r CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER']) p(name)
			UNION ALL
			SELECT r.relname||'.'||a.attname||'.'||p.name,has_column_privilege(current_user,r.oid,a.attnum,p.name)
			FROM relations r JOIN pg_attribute a ON a.attrelid=r.oid AND a.attnum>0 AND NOT a.attisdropped
			CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','REFERENCES']) p(name)
			UNION ALL
			SELECT s.name||'.'||p.name,has_sequence_privilege(current_user,s.name,p.name)
			FROM unnest(ARRAY['kaname.resource_reconcile_outbox_id_seq',
			  'kaname.fga_outbox_id_seq','kaname.resource_journal_sequence_no_seq']) s(name)
			CROSS JOIN unnest(ARRAY['USAGE','SELECT','UPDATE']) p(name)
		) SELECT jsonb_object_agg(name,permitted)::text FROM permissions`).Scan(&mask), seat.name)
		result = append(result, mask)
		var schemaUsage bool
		require.NoError(t, seat.pool.QueryRow(r.ctx, `SELECT has_schema_privilege(current_user,'kaname','USAGE')`).Scan(&schemaUsage))
		require.True(t, schemaUsage, seat.name)
		type invocation struct{ signature, sql string }
		commands := []invocation{
			{roleOutputUpgradeEntry, `SELECT kaname._authority_role_gen1_outputs_v1('{}','{}',NULL,NULL,'{}')`},
		}
		if installed {
			commands = append(commands, invocation{
				roleOutputUpgradeGuard, `SELECT kaname._authority_output_guards_v1(true,true)`,
			})
		}
		for _, command := range commands {
			var allowed bool
			require.NoError(t, seat.pool.QueryRow(r.ctx, `SELECT has_function_privilege(current_user,$1,'EXECUTE')`,
				command.signature).Scan(&allowed), seat.name)
			require.False(t, allowed, seat.name)
			_, err := seat.pool.Exec(r.ctx, command.sql)
			denied := requireRoleGen1OutputSQLState(t, err, "42501")
			require.Contains(t, denied.Message, "permission denied for function", seat.name)
		}

	}
	return result
}

func TestRoleOutputReservationUpgrade(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16 and isolated databases")
	}
	stage, previous := historicalMigrationStage(t, "_role_output_reservation.sql")
	require.EqualValues(t, 20261227065500, previous)
	require.EqualValues(t, 20261227065600, stage.version)
	ctx := t.Context()
	control, err := pgx.Connect(ctx, pgtest.NewEmptyDB(t))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, control.Close(context.Background())) })
	var pgVersion int
	require.NoError(t, control.QueryRow(ctx, `SELECT current_setting('server_version_num')::int`).Scan(&pgVersion))
	require.Equal(t, 16, pgVersion/10000)
	owner := activeActiveUpgradeCreateLogin(t, ctx, control, "role_output_owner")
	runtime := activeActiveUpgradeCreateLogin(t, ctx, control, "role_output_app")
	writer := activeActiveUpgradeCreateLogin(t, ctx, control, "role_output_writer")
	outsider := activeActiveUpgradeCreateLogin(t, ctx, control, "role_output_other")
	open := func(version int64) (protocolRig, *goose.Provider, []roleOutputUpgradeSeat) {
		t.Helper()
		r, provider := activeActiveUpgradeDatabase(t, ctx, control, owner, runtime, stage)
		_, err := provider.UpTo(ctx, version)
		require.NoError(t, err)
		r = activeActiveUpgradePrepare(t, r, writer.name, true)
		_, r.a = kac127SeedUserAndAccount(t, r.ctx, r.admin, "ddl-writer")
		groupCreationOwner(t, r, lifecycleOwner(r))
		installRoleOutputAuthorityCommand(t, r)
		invitationDeliveryGrantReadiness(t, r)
		_, err = r.admin.Exec(ctx, "GRANT USAGE ON SCHEMA kaname TO "+pgx.Identifier{outsider.name}.Sanitize())
		require.NoError(t, err)
		executor := userUnblockUpgradeSeat(t, r, writer)
		var ready bool
		require.NoError(t, executor.QueryRow(ctx, `SELECT kaname.authority_role_actor_login_ready_v1()`).Scan(&ready))
		require.True(t, ready)
		return r, provider, []roleOutputUpgradeSeat{
			{"runtime", r.runtime}, {"role_executor", executor}, {"outsider", userUnblockUpgradeSeat(t, r, outsider)},
		}
	}

	r, provider, seats := open(previous)
	fresh, install, freshSeats := open(stage.version)
	command := roleOutputAuthorityCommand(t, r, seats[1].pool)
	actor := bindingPublicOwner(t, r)
	beforeSchema, freshSchema := activeActiveUpgradeSchema(t, r), activeActiveUpgradeSchema(t, fresh)
	beforeCatalog := roleOutputUpgradeCatalog(t, r, roleOutputUpgradeEntry)
	originalBody := userUnblockUpgradeBody(t, r, roleOutputUpgradeEntry)
	installedBody := userUnblockUpgradeBody(t, fresh, roleOutputUpgradeEntry)
	freshEntry, freshGuard := roleOutputUpgradeCatalog(t, fresh, roleOutputUpgradeEntry), roleOutputUpgradeCatalog(t, fresh, roleOutputUpgradeGuard)
	require.NotZero(t, beforeCatalog.oid)
	require.NotZero(t, freshGuard.oid)
	require.NotEqual(t, beforeCatalog.oid, freshEntry.oid, "fresh installation has independently allocated OIDs")
	require.NotEqual(t, originalBody, installedBody)
	require.Contains(t, installedBody, "kaname._authority_output_guards_v1")
	originalLedger := userUnblockUpgradeLedger(t, r, provider, previous)
	userUnblockUpgradeLedger(t, fresh, install, stage.version)
	beforeACL := roleOutputUpgradePrivileges(t, r, seats, false)
	require.Equal(t, beforeACL, roleOutputUpgradePrivileges(t, fresh, freshSeats, true))

	old, current := historicalReadinessPair(t, stage, previous)
	oldHTTP := invitationDeliveryProbes(t, r.runtime, old)
	currentHTTP := invitationDeliveryProbes(t, r.runtime, current)
	invitationDeliveryProbes(t, fresh.runtime, old)(t, http.StatusServiceUnavailable)
	invitationDeliveryProbes(t, fresh.runtime, current)(t, http.StatusOK)

	readiness := func(t *testing.T, installed bool) {
		t.Helper()
		oldStatus := http.StatusOK
		if installed {
			oldStatus = http.StatusServiceUnavailable
		}
		oldHTTP(t, oldStatus)
		currentHTTP(t, http.StatusOK)
	}
	check := func(t *testing.T, installed bool) {
		t.Helper()
		readiness(t, installed)
		require.Equal(t, beforeACL, roleOutputUpgradePrivileges(t, r, seats, installed))
		entry := roleOutputUpgradeCatalog(t, r, roleOutputUpgradeEntry)
		guard := roleOutputUpgradeCatalog(t, r, roleOutputUpgradeGuard)
		require.Equal(t, beforeCatalog.oid, entry.oid)
		require.Equal(t, beforeCatalog.attributes, entry.attributes)
		actual := userUnblockUpgradeBody(t, r, roleOutputUpgradeEntry)
		if installed {
			require.NotZero(t, guard.oid)
			require.NotEqual(t, freshGuard.oid, guard.oid)
			require.Equal(t, freshEntry.digest, entry.digest)
			require.Equal(t, freshGuard.digest, guard.digest)
			require.Equal(t, freshGuard.attributes, guard.attributes)
			require.Equal(t, installedBody, actual)
			userUnblockUpgradeLedger(t, r, provider, stage.version)
			activeActiveUpgradeEqualSchema(t, freshSchema, activeActiveUpgradeSchema(t, r))
		} else {
			require.Zero(t, guard.oid)
			require.Equal(t, beforeCatalog.digest, entry.digest)
			require.Equal(t, originalBody, actual)
			require.Equal(t, originalLedger, userUnblockUpgradeLedger(t, r, provider, previous))
			activeActiveUpgradeEqualSchema(t, beforeSchema, activeActiveUpgradeSchema(t, r))
		}
	}
	up := func(t *testing.T) {
		t.Helper()
		applied, err := provider.UpTo(ctx, stage.version)
		require.NoError(t, err)
		activeActiveUpgradeApplied(t, []int64{stage.version}, applied)
	}
	down := func(t *testing.T) {
		t.Helper()
		removed, err := provider.Down(ctx)
		require.NoError(t, err)
		require.Equal(t, "down", removed.Direction)
		require.Equal(t, stage.version, removed.Source.Version)
	}
	rejectUnchanged := func(t *testing.T, version int64, state, message string, migrate func() error) {
		t.Helper()
		schema := activeActiveUpgradeSchema(t, r)
		ledger := userUnblockUpgradeLedger(t, r, provider, version)
		entry, guard := roleOutputUpgradeCatalog(t, r, roleOutputUpgradeEntry), roleOutputUpgradeCatalog(t, r, roleOutputUpgradeGuard)
		require.Contains(t, requireRoleGen1OutputSQLState(t, migrate(), state).Message, message)
		require.Equal(t, ledger, userUnblockUpgradeLedger(t, r, provider, version))
		require.Equal(t, entry, roleOutputUpgradeCatalog(t, r, roleOutputUpgradeEntry))
		require.Equal(t, guard, roleOutputUpgradeCatalog(t, r, roleOutputUpgradeGuard))
		activeActiveUpgradeEqualSchema(t, schema, activeActiveUpgradeSchema(t, r))
	}

	if !t.Run("predecessor-drift", func(t *testing.T) {
		check(t, false)
		userUnblockUpgradeSetBody(t, r, roleOutputUpgradeEntry, originalBody+"\n-- synthetic predecessor drift")
		rejectUnchanged(t, previous, "55000", "unexpected Gen1 role output predecessor", func() error {
			_, err := provider.UpTo(ctx, stage.version)
			return err
		})
		userUnblockUpgradeSetBody(t, r, roleOutputUpgradeEntry, originalBody)
		check(t, false)
	}) {
		return
	}

	if !t.Run("active-writer-and-up", func(t *testing.T) {
		uncommittedRoleOutputUp(t, r, stage, readiness)
		check(t, false)

		request := roleOutputAuthorityRequest(r)
		role, blocker := startRoleOutputCommand(t, r, command, actor, request, "kaname._authority_role_gen1_apply_v1(")
		requireRoleOutputAuthorityGate(t, r, blocker, true)
		requireRoleOutputCommandEffects(t, r, request, 0)
		upCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		type outcome struct {
			applied []*goose.MigrationResult
			err     error
		}
		finished := make(chan outcome, 1)
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			applied, err := provider.UpTo(upCtx, stage.version)
			finished <- outcome{applied, err}
		}()
		defer func() { cancel(); <-stopped }()
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			var blocked bool
			require.NoError(c, r.admin.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid
				WHERE l.locktype='advisory' AND l.classid=1262569283 AND l.objid=0 AND l.objsubid=2
				 AND l.mode='ExclusiveLock' AND NOT l.granted AND $1=ANY(pg_blocking_pids(l.pid))
				 AND position('SELECT pg_catalog.pg_advisory_xact_lock(1262569283,0)' in a.query)>0)`, blocker).Scan(&blocked))
			require.True(c, blocked)
		}, 5*time.Second, 10*time.Millisecond)
		require.Zero(t, roleOutputUpgradeCatalog(t, r, roleOutputUpgradeGuard).oid)
		require.Equal(t, originalBody, userUnblockUpgradeBody(t, r, roleOutputUpgradeEntry))
		readiness(t, false)
		close(role.proceed)
		require.NoError(t, <-role.finished)
		result := <-finished
		require.NoError(t, result.err)
		activeActiveUpgradeApplied(t, []int64{stage.version}, result.applied)
		requireRoleOutputCommandEffects(t, r, request, 1)
		check(t, true)
	}) {
		return
	}

	if !t.Run("installed-drift", func(t *testing.T) {
		for _, signature := range []string{roleOutputUpgradeEntry, roleOutputUpgradeGuard} {
			original := userUnblockUpgradeBody(t, r, signature)
			userUnblockUpgradeSetBody(t, r, signature, original+"\n-- synthetic installed drift")
			message := "unexpected Gen1 role output predecessor"
			if signature == roleOutputUpgradeGuard {
				message = "unexpected queue guard catalog"
			}
			rejectUnchanged(t, stage.version, "55000", message, func() error {
				_, err := provider.Down(ctx)
				return err
			})
			userUnblockUpgradeSetBody(t, r, signature, original)
			check(t, true)
		}

		request := roleOutputAuthorityRequest(r)
		role, blocker := startRoleOutputCommand(t, r, command, actor, request, "kaname._authority_role_gen1_apply_v1(")
		requireRoleOutputAuthorityGate(t, r, blocker, true)
		requireRoleOutputCommandEffects(t, r, request, 0)
		rejectUnchanged(t, stage.version, "55P03", "role output protocol is busy", func() error {
			_, err := provider.Down(ctx)
			return err
		})
		close(role.proceed)
		require.NoError(t, <-role.finished)
		requireRoleOutputCommandEffects(t, r, request, 1)
		check(t, true)
	}) {
		return
	}

	t.Run("down-up-live-audit", func(t *testing.T) {
		guardOID := roleOutputUpgradeCatalog(t, r, roleOutputUpgradeGuard).oid
		roleOutputUpgradeLiveAudit(t, r, func(snapshot func() string) {
			t.Helper()
			debt := snapshot()
			down(t)
			require.Equal(t, debt, snapshot())
			check(t, false)
			up(t)
			require.Equal(t, debt, snapshot())
			check(t, true)
			require.NotEqual(t, guardOID, roleOutputUpgradeCatalog(t, r, roleOutputUpgradeGuard).oid)
		})
	})
}

func uncommittedRoleOutputUp(t *testing.T, r protocolRig, stage migrationStage, readiness func(*testing.T, bool)) {
	t.Helper()
	migration, err := fs.ReadFile(stage.source, "20261227065600_role_output_reservation.sql")
	require.NoError(t, err)
	up, _, ok := strings.Cut(string(migration), "-- +goose Down")
	require.True(t, ok)
	tx := beginRoleGen1Probe(t, r.ctx, r.admin)
	_, err = tx.Exec(r.ctx, up, pgx.QueryExecModeSimpleProtocol)
	require.NoError(t, err)
	_, err = tx.Exec(r.ctx, `INSERT INTO public.goose_db_version(version_id,is_applied) VALUES($1,true)`, stage.version)
	require.NoError(t, err)
	var inside, outside bool
	require.NoError(t, tx.QueryRow(r.ctx, `SELECT to_regprocedure($1) IS NOT NULL`, roleOutputUpgradeGuard).Scan(&inside))
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT to_regprocedure($1) IS NOT NULL`, roleOutputUpgradeGuard).Scan(&outside))
	require.True(t, inside)
	require.False(t, outside)
	readiness(t, false)
	require.NoError(t, tx.Rollback(r.ctx))
}

func roleOutputUpgradeLiveAudit(t *testing.T, r protocolRig, migrate func(func() string)) {
	t.Helper()
	_, r.a = kac127SeedUserAndAccount(t, r.ctx, r.admin, "role-output-upgrade")
	_, err := r.admin.Exec(r.ctx, `UPDATE ONLY kaname.audit_outbox
		SET next_attempt_at=clock_timestamp()+interval '1 day' WHERE sent_at IS NULL`)
	require.NoError(t, err)
	var active bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT leased AND NOT pending FROM kaname.delivery_protocol WHERE singleton`).Scan(&active))
	require.True(t, active)
	id := auditEvent(t, r, 65600)
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	entered := make(chan audit.Record, 1)
	release := make(chan struct{})
	worker := auditWorker(t, r, func(ctx context.Context, event audit.Record) error {
		entered <- event
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	result := deliverAsync(ctx, worker)
	select {
	case sent := <-entered:
		require.Equal(t, id, sent.ID)
		verifyAuditRecord(t, r, sent)
	case early := <-result:
		require.FailNowf(t, "worker finished before leasing the audit event", "moved %t, error %v", early.moved, early.err)
	case <-ctx.Done():
		require.FailNow(t, "worker did not reach the receiver")
	}
	snapshot := func() string {
		t.Helper()
		var debt string
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT encode(sha256(convert_to(
			jsonb_build_array(to_jsonb(a),to_jsonb(d),p.generation,p.leased,p.pending)::text,'UTF8')),'hex')
			FROM ONLY kaname.audit_outbox a JOIN ONLY kaname.audit_delivery d ON d.event_id=a.id
			CROSS JOIN ONLY kaname.delivery_protocol p
			WHERE a.id=$1 AND a.status='pending' AND a.attempts=0 AND a.sent_at IS NULL
			 AND p.singleton AND p.generation=d.generation AND p.leased AND NOT p.pending
			 AND d.lease_token IS NOT NULL AND lease_until>clock_timestamp()`, id).Scan(&debt))
		return debt
	}
	migrate(snapshot)
	close(release)
	select {
	case report := <-result:
		require.NoError(t, report.err)
		require.True(t, report.moved)
	case <-ctx.Done():
		require.FailNow(t, "worker did not acknowledge the original audit lease")
	}
	auditSentCounts(t, r, []string{id}, 1)
}
