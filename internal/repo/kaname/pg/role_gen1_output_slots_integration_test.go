// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type roleGen1OutputQueue struct {
	name, table, guard, insert, update string
	namespace                          int32
}

var roleGen1OutputQueues = []roleGen1OutputQueue{
	{
		name: "audit", table: "audit_outbox", guard: "authority_audit_id_guard_v2", namespace: 1262569298,
		insert: `INSERT INTO kaname.audit_outbox(id,event_type,tenant_account_id,event_payload)
			VALUES ($1,'iam.user.updated',$2,'{"fixture":"role output peer"}')`,
		update: `UPDATE ONLY kaname.audit_outbox SET id=$1 WHERE id=$2`,
	},
	{
		name: "reconcile", table: "resource_reconcile_outbox", guard: "authority_reconcile_id_guard_v2", namespace: 1262569299,
		insert: `INSERT INTO kaname.resource_reconcile_outbox(id,object_type,object_id,event_type)
			OVERRIDING SYSTEM VALUE VALUES ($1::text::bigint,'iam.group',$2,'mirror.upsert')`,
		update: `UPDATE ONLY kaname.resource_reconcile_outbox SET id=DEFAULT WHERE id=$1::text::bigint`,
	},
}

type roleGen1OutputAttempt struct {
	role, audit string
	reconcile   int64
	command     roleGen1ProbeCommand
}

const roleGen1ReconcileSequence = "kaname.resource_reconcile_outbox_id_seq"

func newRoleGen1OutputAttempt(t *testing.T, r protocolRig, project string) roleGen1OutputAttempt {
	t.Helper()
	a := roleGen1OutputAttempt{
		role: ids.NewID(domain.PrefixRole), audit: roleGen1OutputAuditID(),
	}
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT nextval($1::regclass)`, roleGen1ReconcileSequence).Scan(&a.reconcile))
	a.reconcile++
	resetRoleGen1ReconcilePrewait(t, r, a)
	a.command = captureRoleGen1Probe(t, r, domain.Role{}, a.role, project)
	return a
}

func resetRoleGen1ReconcilePrewait(t *testing.T, r protocolRig, a roleGen1OutputAttempt) {
	t.Helper()
	// Gen1 takes one sequence value for table/sequence prewait before
	// requesting the real reconcile event ID.
	_, err := r.admin.Exec(r.ctx, `SELECT setval($1::regclass,$2,false)`, roleGen1ReconcileSequence, a.reconcile-1)
	require.NoError(t, err)
}

func (q roleGen1OutputQueue) key(a roleGen1OutputAttempt) string {
	if q.name == "audit" {
		return a.audit
	}
	return strconv.FormatInt(a.reconcile, 10)
}

func (q roleGen1OutputQueue) peerInsert(ctx context.Context, tx pgx.Tx, r protocolRig, key string) error {
	object := "group_output_slot_peer"
	if q.name == "audit" {
		object = r.b
	}
	_, err := tx.Exec(ctx, q.insert, key, object)
	return err
}

func roleGen1OutputAuditID() string {
	return "evt_00000" + strings.TrimPrefix(ids.NewID(domain.PrefixAuditEvent), "evt_")
}

func (q roleGen1OutputQueue) independentKey(a roleGen1OutputAttempt, offset int64) string {
	if q.name == "audit" {
		return roleGen1OutputAuditID()
	}
	// The peer provides the ID explicitly. Leave a gap beyond every value
	// allocated from the real sequence in this fixture.
	return strconv.FormatInt(a.reconcile*2+1000000+offset, 10)
}

func requireRoleGen1OutputSQLState(t *testing.T, err error, state string) *pgconn.PgError {
	t.Helper()
	var failure *pgconn.PgError
	require.ErrorAs(t, err, &failure)
	require.Equal(t, state, failure.Code)
	return failure
}

func requireRoleGen1Outputs(t *testing.T, r protocolRig, a roleGen1OutputAttempt, roleEffects, auditSlot, reconcileSlot int) {
	t.Helper()
	var role, verb, ref, selector, journal, capabilities, bindings, audit, reconcile, auditID, reconcileID int
	var version string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
		(SELECT count(*) FROM ONLY kaname.roles WHERE id=$1),
		coalesce((SELECT xmin::text FROM ONLY kaname.roles WHERE id=$1),''),
		(SELECT count(*) FROM ONLY kaname.role_verb WHERE role_id=$1 AND object_type='iam.group' AND verb='get'),
		(SELECT count(*) FROM ONLY kaname.role_rule_ref WHERE role_id=$1 AND module='iam' AND resource='group' AND verb='get'),
		(SELECT count(*) FROM ONLY kaname.role_rule_selectors WHERE role_id=$1 AND verbs_by_type='{"iam.group":["get"]}'),
		(SELECT count(*) FROM ONLY kaname.resource_journal WHERE resource_kind='iam_role' AND resource_id=$1),
		(SELECT count(*) FROM ONLY kaname.role_create_binding_rule WHERE role_id=$1)
		  + (SELECT count(*) FROM ONLY kaname.role_bind_role_rule WHERE role_id=$1)
		  + (SELECT count(*) FROM ONLY kaname.role_selector_verbs_pending WHERE role_id=$1),
		(SELECT count(*) FROM ONLY kaname.access_bindings WHERE role_id=$1),
		(SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_type='iam.role.created' AND event_payload->>'resource_id'=$1),
		(SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox WHERE object_type='iam.role' AND object_id=$1),
		(SELECT count(*) FROM ONLY kaname.audit_outbox WHERE id=$2),
		(SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox WHERE id=$3)`,
		a.role, a.audit, a.reconcile).Scan(&role, &version, &verb, &ref, &selector, &journal, &capabilities,
		&bindings, &audit, &reconcile, &auditID, &reconcileID))
	require.Equal(t, []int{roleEffects, roleEffects, roleEffects, roleEffects, roleEffects, 0, 0, roleEffects, roleEffects, auditSlot, reconcileSlot},
		[]int{role, verb, ref, selector, journal, capabilities, bindings, audit, reconcile, auditID, reconcileID})
	reader, err := r.repo.Reader(r.ctx)
	require.NoError(t, err)
	defer func() { _ = reader.Rollback(r.ctx) }()
	stored, actualVersion, err := reader.Roles().GetWithVersion(r.ctx, domain.RoleID(a.role))
	if roleEffects == 0 {
		require.Empty(t, version)
		require.ErrorIs(t, err, iamerr.ErrNotFound)
	} else {
		require.NoError(t, err)
		require.NotEmpty(t, version)
		require.Equal(t, version, actualVersion)
		require.Equal(t, domain.Rules{{Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}}}, stored.Rules)
		require.Equal(t, domain.Permissions{"iam.group.*.get"}, stored.Permissions)
	}
}

func requireRoleGen1OwnerIsolation(t *testing.T, r protocolRig) {
	t.Helper()
	owner := bindingPublicOwner(t, r)
	neighbor := r
	neighbor.a = r.b
	outsider := bindingPublicOwner(t, neighbor)
	for _, actor := range []struct {
		user string
		want bool
	}{{owner, true}, {outsider, false}} {
		allowed, err := (delegationNativeDoor{r}).Check(r.ctx, "user:"+actor.user, "owner", "account:"+r.a)
		require.NoError(t, err)
		require.Equal(t, actor.want, allowed)
	}
}

func requireRoleGen1PeerRow(t *testing.T, r protocolRig, q roleGen1OutputQueue, key string, want bool) {
	t.Helper()
	var exists bool
	if q.name == "audit" {
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT EXISTS(SELECT FROM ONLY kaname.audit_outbox
			WHERE id=$1 AND event_type='iam.user.updated' AND tenant_account_id=$2
			  AND event_payload='{"fixture":"role output peer"}'::jsonb)`, key, r.b).Scan(&exists))
	} else {
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT EXISTS(SELECT FROM ONLY kaname.resource_reconcile_outbox
			WHERE id=$1::text::bigint AND object_type='iam.group' AND object_id='group_output_slot_peer'
			  AND event_type='mirror.upsert')`, key).Scan(&exists))
	}
	require.Equal(t, want, exists)
}

func requireRoleGen1OutputKeysReleased(t *testing.T, r protocolRig, a roleGen1OutputAttempt) {
	t.Helper()
	tx := beginRoleGen1Probe(t, r.ctx, r.admin)
	for _, q := range roleGen1OutputQueues {
		var free bool
		require.NoError(t, tx.QueryRow(r.ctx, `SELECT pg_try_advisory_xact_lock($1,hashtext($2))`, q.namespace, q.key(a)).Scan(&free))
		require.True(t, free)
	}
	require.NoError(t, tx.Rollback(r.ctx))
}

func TestRoleGen1EnrolledOutputSlots(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	project := kac127SeedProject(t, r.ctx, r.admin, r.a, "gen1-output-slots")
	actor := groupCreationOwner(t, r, owner)
	pool, login, _ := roleActorFiniteLogin(t, r)
	installRoleGen1RowProbe(t, r, login)
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	installRoleOutputAuthorityCommand(t, r)
	writer := roleOutputAuthorityCommand(t, r, pool)
	for _, phase := range []string{"prepared", "active"} {
		if phase == "active" {
			require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
		}
		t.Run(phase, func(t *testing.T) {
			for _, q := range roleGen1OutputQueues {
				t.Run(q.name, func(t *testing.T) {
					t.Run("peer_insert_holds_key", func(t *testing.T) {
						roleGen1PeerFirst(t, r, pool, project, q, false)
					})
					t.Run("peer_commits_after_statement_snapshot", func(t *testing.T) {
						roleGen1PeerFirst(t, r, pool, project, q, true)
					})
					t.Run("reservation_commit_rejects_peer_insert", func(t *testing.T) {
						roleGen1ReservationFirst(t, r, pool, project, q, true, false)
					})
					t.Run("reservation_rollback_releases_peer_insert", func(t *testing.T) {
						roleGen1ReservationFirst(t, r, pool, project, q, false, false)
					})
					t.Run("reservation_commit_rejects_peer_id_update", func(t *testing.T) {
						roleGen1ReservationFirst(t, r, pool, project, q, true, true)
					})
					t.Run("reservation_rollback_releases_peer_id_update", func(t *testing.T) {
						roleGen1ReservationFirst(t, r, pool, project, q, false, true)
					})
					testRoleGen1OutputCatalog(t, r, pool, project, q)
					testRoleOutputAuthorityDDL(t, r, writer, actor, q)
				})
			}
		})
	}
}

func roleGen1PeerFirst(t *testing.T, r protocolRig, pool *pgxpool.Pool, project string, q roleGen1OutputQueue, commit bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	a := newRoleGen1OutputAttempt(t, r, project)
	peer := beginRoleGen1Probe(t, ctx, r.runtime)
	require.NoError(t, q.peerInsert(ctx, peer, r, q.key(a)))
	cmd := beginRoleGen1Probe(t, ctx, pool)
	var err error
	if commit {
		// This rendezvous starts the command's SQL statement before peer
		// COMMIT while the product's key and absence check run afterwards.
		gate := int64(6400900771)
		_, err = peer.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, gate)
		require.NoError(t, err)
		waiter, blocker := int32(cmd.Conn().PgConn().PID()), int32(peer.Conn().PgConn().PID())
		result := make(chan error, 1)
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, attemptErr := runRoleGen1RowProbe(ctx, cmd, r, a.command, a.audit, true, &gate)
			result <- attemptErr
		}()
		defer func() { cancel(); <-done }()
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			var blocked bool
			require.NoError(c, r.admin.QueryRow(ctx, `SELECT $2=ANY(pg_blocking_pids($1))`, waiter, blocker).Scan(&blocked))
			require.True(c, blocked)
		}, 5*time.Second, 10*time.Millisecond)
		require.NoError(t, peer.Commit(ctx))
		err = <-result
	} else {
		_, err = runRoleGen1RowProbe(ctx, cmd, r, a.command, a.audit, true, nil)
	}
	failure := requireRoleGen1OutputSQLState(t, err, "40001")
	require.Equal(t, "Gen1 role "+q.name+" slot busy", failure.Message)
	require.NoError(t, cmd.Rollback(ctx))

	audit, reconcile := 0, 0
	if commit {
		if q.name == "audit" {
			audit = 1
		} else {
			reconcile = 1
		}
	} else {
		requireRoleGen1Outputs(t, r, a, 0, 0, 0)
		require.NoError(t, peer.Rollback(ctx))
	}
	requireRoleGen1Outputs(t, r, a, 0, audit, reconcile)
	requireRoleGen1PeerRow(t, r, q, q.key(a), commit)
	requireRoleGen1OutputKeysReleased(t, r, a)
	requireRoleGen1OwnerIsolation(t, r)
}

func roleGen1ReservationFirst(t *testing.T, r protocolRig, pool *pgxpool.Pool, project string, q roleGen1OutputQueue, commit, update bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	a := newRoleGen1OutputAttempt(t, r, project)
	var source string
	if update {
		source = q.independentKey(a, 0)
		seed := beginRoleGen1Probe(t, ctx, r.runtime)
		require.NoError(t, q.peerInsert(ctx, seed, r, source))
		require.NoError(t, seed.Commit(ctx))
	}
	gen1 := beginRoleGen1Probe(t, ctx, pool)
	reserved, err := runRoleGen1RowProbe(ctx, gen1, r, a.command, a.audit, true, nil)
	require.NoError(t, err)
	require.NotNil(t, reserved.Outputs.Audit)
	require.NotNil(t, reserved.Outputs.Reconcile)
	require.Equal(t, a.audit, reserved.Outputs.Audit.ID)
	require.Equal(t, a.reconcile, reserved.Outputs.Reconcile.ID)
	requireRoleGen1Outputs(t, r, a, 0, 0, 0)

	peer := beginRoleGen1Probe(t, ctx, r.runtime)
	updateArgs := []any{q.key(a), source}
	if q.name == "reconcile" {
		// PostgreSQL only permits an identity column UPDATE to DEFAULT.
		updateArgs = []any{source}
	}
	if update {
		var canUpdate bool
		require.NoError(t, peer.QueryRow(ctx, `SELECT has_column_privilege(current_user,$1,'id','UPDATE')`, "kaname."+q.table).Scan(&canUpdate))
		if !canUpdate {
			t.Log("runtime ID update denied by queue privileges")
			_, err = peer.Exec(ctx, q.update, updateArgs...)
			requireRoleGen1OutputSQLState(t, err, "42501")
			require.NoError(t, peer.Rollback(ctx))
			peer = beginRoleGen1Probe(t, ctx, r.admin)
		}
		if q.name == "reconcile" {
			_, err := r.admin.Exec(ctx, `SELECT setval($1::regclass,$2,false)`, roleGen1ReconcileSequence, a.reconcile)
			require.NoError(t, err)
		}
	}
	waiter, blocker := int32(peer.Conn().PgConn().PID()), int32(gen1.Conn().PgConn().PID())
	result := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if update {
			tag, updateErr := peer.Exec(ctx, q.update, updateArgs...)
			if updateErr == nil && tag.RowsAffected() != 1 {
				updateErr = fmt.Errorf("ID update affected %d rows", tag.RowsAffected())
			}
			result <- updateErr
		} else {
			result <- q.peerInsert(ctx, peer, r, q.key(a))
		}
	}()
	defer func() { cancel(); <-done }()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var blocked bool
		require.NoError(c, r.admin.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_locks l
			WHERE l.pid=$1 AND l.locktype='advisory' AND l.classid=$3::int::oid
			  AND l.objid=(hashtext($4)::bigint & 4294967295)::oid AND l.objsubid=2
			  AND NOT l.granted AND $2=ANY(pg_blocking_pids(l.pid)))`, waiter, blocker, q.namespace, q.key(a)).Scan(&blocked))
		require.True(c, blocked)
	}, 5*time.Second, 10*time.Millisecond)
	independent := beginRoleGen1Probe(t, ctx, r.runtime)
	key := q.independentKey(a, 1)
	require.NoError(t, q.peerInsert(ctx, independent, r, key))
	require.NoError(t, independent.Commit(ctx))
	requireRoleGen1PeerRow(t, r, q, key, true)
	if commit {
		require.NoError(t, gen1.Commit(ctx))
		failure := requireRoleGen1OutputSQLState(t, <-result, "23505")
		require.Equal(t, q.table+"_pkey", failure.ConstraintName)
		require.NoError(t, peer.Rollback(ctx))
		requireRoleGen1Outputs(t, r, a, 1, 1, 1)
	} else {
		require.NoError(t, gen1.Rollback(ctx))
		require.NoError(t, <-result)
		require.NoError(t, peer.Commit(ctx))
		if q.name == "audit" {
			requireRoleGen1Outputs(t, r, a, 0, 1, 0)
		} else {
			requireRoleGen1Outputs(t, r, a, 0, 0, 1)
		}
	}
	if update {
		requireRoleGen1PeerRow(t, r, q, source, commit)
	}
	requireRoleGen1PeerRow(t, r, q, q.key(a), !commit)
	requireRoleGen1OutputKeysReleased(t, r, a)
	requireRoleGen1OwnerIsolation(t, r)
}

func testRoleGen1OutputCatalog(t *testing.T, r protocolRig, pool *pgxpool.Pool, project string, q roleGen1OutputQueue) {
	t.Helper()
	table := "kaname." + q.table
	guard := "kaname." + q.guard + "()"
	var triggerDef, functionDef string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT pg_get_triggerdef(t.oid),pg_get_functiondef(t.tgfoid)
		FROM pg_trigger t WHERE t.tgrelid=$1::regclass AND t.tgname=$2`, table, q.guard).Scan(&triggerDef, &functionDef))
	dropGuard := "DROP TRIGGER " + q.guard + " ON " + table
	restoreGuard := dropGuard + "; " + triggerDef
	resetGuard := "ALTER TABLE ONLY " + table + " ENABLE TRIGGER " + q.guard
	createGuard := "CREATE TRIGGER " + q.guard + " BEFORE INSERT OR UPDATE OF id ON " + table + " FOR EACH ROW "
	dropPrimary := "ALTER TABLE ONLY " + table + " DROP CONSTRAINT " + q.table + "_pkey"
	addPrimary := "ALTER TABLE ONLY " + table + " ADD CONSTRAINT " + q.table + "_pkey PRIMARY KEY "
	wrongPrimary := dropPrimary + "; " + addPrimary + "(event_type,id)"
	restorePrimary := dropPrimary + "; " + addPrimary + "(id)"
	if q.name == "reconcile" || q.name == "audit" {
		// Both the reconcile attempts and the per-sink audit receipts now
		// reference id. Preserve their exact definitions around the fixture.
		var detach, attach string
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
			coalesce(string_agg(format('ALTER TABLE ONLY %s DROP CONSTRAINT %I;',
			  conrelid::regclass, conname),' ' ORDER BY conrelid,conname),''),
			coalesce(string_agg(format('ALTER TABLE ONLY %s ADD CONSTRAINT %I %s;',
			  conrelid::regclass, conname, pg_get_constraintdef(oid)),' ' ORDER BY conrelid,conname),'')
			FROM pg_constraint WHERE contype='f' AND confrelid=$1::regclass`, table).Scan(&detach, &attach))
		require.NotEmpty(t, detach)
		require.NotEmpty(t, attach)
		wrongPrimary = detach + " " + wrongPrimary
		restorePrimary += "; " + attach
	}
	type catalogDrift struct{ name, mutate, restore string }
	drifts := []catalogDrift{
		{"disabled_guard", "ALTER TABLE ONLY " + table + " DISABLE TRIGGER " + q.guard, resetGuard},
		{"replica_only_guard", "ALTER TABLE ONLY " + table + " ENABLE REPLICA TRIGGER " + q.guard, resetGuard},
		{"conditional_guard", dropGuard + "; " + createGuard + "WHEN (false) EXECUTE FUNCTION " + guard, restoreGuard},
		{"insert_only_guard", dropGuard + "; CREATE TRIGGER " + q.guard + " BEFORE INSERT ON " + table +
			" FOR EACH ROW EXECUTE FUNCTION " + guard, restoreGuard},
		{"substituted_guard_body", "CREATE OR REPLACE FUNCTION " + guard + " RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER " +
			"SET search_path=pg_catalog,pg_temp AS 'BEGIN RETURN NEW; END'", functionDef},
		{"extra_update_id_mutator", `CREATE FUNCTION role_gen1_probe.rewrite_id() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN NEW.id := TG_ARGV[0]; RETURN NEW; END $$; CREATE TRIGGER role_gen1_extra_id_mutator BEFORE UPDATE ON ` + table +
			" FOR EACH ROW EXECUTE FUNCTION role_gen1_probe.rewrite_id('" + q.independentKey(roleGen1OutputAttempt{}, 0) + "')",
			"DROP TRIGGER role_gen1_extra_id_mutator ON " + table + "; DROP FUNCTION role_gen1_probe.rewrite_id()"},
		{"inherited_queue", "CREATE TABLE role_gen1_probe.inherited_queue () INHERITS (" + table + ")",
			"DROP TABLE role_gen1_probe.inherited_queue"},
		{"wrong_primary_key", wrongPrimary, restorePrimary},
	}
	if q.name == "audit" {
		// PostgreSQL pins the attribute type through the UPDATE OF guard.
		// Restore that same guard within each catalog change.
		drifts = append(drifts, catalogDrift{"wrong_id_collation",
			dropGuard + `; ALTER TABLE ONLY kaname.audit_outbox ALTER COLUMN id TYPE text COLLATE "C"; ` + triggerDef,
			dropGuard + `; ALTER TABLE ONLY kaname.audit_outbox ALTER COLUMN id TYPE text COLLATE "default"; ` + triggerDef})
	}
	for _, drift := range drifts {
		t.Run(drift.name, func(t *testing.T) {
			a := newRoleGen1OutputAttempt(t, r, project)
			_, err := r.admin.Exec(r.ctx, drift.mutate)
			if failure, ok := err.(*pgconn.PgError); ok {
				require.NoError(t, err, "%s", failure.Detail)
			}
			require.NoError(t, err)
			restored := false
			t.Cleanup(func() {
				if !restored {
					_, err := r.admin.Exec(r.ctx, drift.restore)
					require.NoError(t, err)
				}
			})
			roleGen1RejectCatalog(t, r, pool, a, "42501")
			_, err = r.admin.Exec(r.ctx, drift.restore)
			require.NoError(t, err)
			restored = true
			roleGen1RecoveredCatalog(t, r, pool, a)
		})
	}
	t.Run("concurrent_ddl_commit", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
		defer cancel()
		a := newRoleGen1OutputAttempt(t, r, project)
		ddl := beginRoleGen1Probe(t, ctx, r.admin)
		_, err := ddl.Exec(ctx, "ALTER TABLE ONLY "+table+" DISABLE TRIGGER "+q.guard)
		require.NoError(t, err)
		cmd := beginRoleGen1Probe(t, ctx, pool)
		waiter, blocker := int32(cmd.Conn().PgConn().PID()), int32(ddl.Conn().PgConn().PID())
		result := make(chan error, 1)
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, attemptErr := runRoleGen1RowProbe(ctx, cmd, r, a.command, a.audit, true, nil)
			result <- attemptErr
		}()
		defer func() { cancel(); <-done }()
		// The existing table prewait may wait for DDL before the decision
		// clock. The newly committed guard drift must still fail closed.
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			var waiting bool
			require.NoError(c, r.admin.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_locks l
				WHERE l.pid=$1 AND l.locktype='relation' AND l.relation=$3::regclass
				  AND l.mode='RowExclusiveLock' AND NOT l.granted AND $2=ANY(pg_blocking_pids(l.pid)))`, waiter, blocker, table).Scan(&waiting))
			require.True(c, waiting)
		}, 5*time.Second, 10*time.Millisecond)
		require.NoError(t, ddl.Commit(ctx))
		restored := false
		t.Cleanup(func() {
			if !restored {
				_, err := r.admin.Exec(r.ctx, resetGuard)
				require.NoError(t, err)
			}
		})
		requireRoleGen1OutputSQLState(t, <-result, "42501")
		require.NoError(t, cmd.Rollback(ctx))
		requireRoleGen1CatalogNoEffect(t, r, a)
		_, err = r.admin.Exec(ctx, resetGuard)
		require.NoError(t, err)
		restored = true
		roleGen1RecoveredCatalog(t, r, pool, a)
	})
}

func roleGen1RejectCatalog(t *testing.T, r protocolRig, pool *pgxpool.Pool, a roleGen1OutputAttempt, state string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	tx := beginRoleGen1Probe(t, ctx, pool)
	_, err := runRoleGen1RowProbe(ctx, tx, r, a.command, a.audit, true, nil)
	requireRoleGen1OutputSQLState(t, err, state)
	require.NoError(t, tx.Rollback(ctx))
	requireRoleGen1CatalogNoEffect(t, r, a)
}

func requireRoleGen1CatalogNoEffect(t *testing.T, r protocolRig, a roleGen1OutputAttempt) {
	t.Helper()
	requireRoleGen1Outputs(t, r, a, 0, 0, 0)
	requireRoleGen1OutputKeysReleased(t, r, a)
	var last int64
	var issued bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT last_value,is_called FROM kaname.resource_reconcile_outbox_id_seq`).Scan(&last, &issued))
	require.Equal(t, a.reconcile-1, last, "catalog checks must precede allocation of the event ID")
	require.True(t, issued, "the existing sequence prewait still runs")
}

func roleGen1RecoveredCatalog(t *testing.T, r protocolRig, pool *pgxpool.Pool, a roleGen1OutputAttempt) {
	t.Helper()
	ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	resetRoleGen1ReconcilePrewait(t, r, a)
	tx := beginRoleGen1Probe(t, ctx, pool)
	result, err := runRoleGen1RowProbe(ctx, tx, r, a.command, a.audit, true, nil)
	require.NoError(t, err)
	require.NotNil(t, result.Outputs.Audit)
	require.NotNil(t, result.Outputs.Reconcile)
	require.Equal(t, a.audit, result.Outputs.Audit.ID)
	require.Equal(t, a.reconcile, result.Outputs.Reconcile.ID)
	var role, audit, reconcile bool
	require.NoError(t, tx.QueryRow(ctx, `SELECT
		EXISTS(SELECT FROM ONLY kaname.roles WHERE id=$1),
		EXISTS(SELECT FROM ONLY kaname.audit_outbox WHERE id=$2),
		EXISTS(SELECT FROM ONLY kaname.resource_reconcile_outbox WHERE id=$3)`,
		a.role, a.audit, a.reconcile).Scan(&role, &audit, &reconcile))
	require.True(t, role && audit && reconcile)
	require.NoError(t, tx.Rollback(ctx))
	requireRoleGen1Outputs(t, r, a, 0, 0, 0)
	requireRoleGen1OutputKeysReleased(t, r, a)
}

func installRoleOutputAuthorityCommand(t *testing.T, r protocolRig) {
	t.Helper()
	tx := beginRoleGen1Probe(t, r.ctx, r.admin)
	_, err := tx.Exec(r.ctx, `SELECT kaname.authority_protocol_drain();
		SELECT kaname.authority_binding_gen1_metadata_install_v1();
		SELECT kaname.authority_role_gen1_install_v1()`)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(r.ctx))
}

func roleOutputAuthorityCommand(t *testing.T, r protocolRig, seat *pgxpool.Pool) *kanamepg.EnrolledRoleMutationWriter {
	t.Helper()
	cfg := seat.Config()
	cfg.ConnConfig.Tracer = roleOutputAuthorityTracer{}
	enrolled := openSecretSweepReplica(t, cfg)
	base, err := kanamepg.NewEnrolledBindingMetadataWriter(r.ctx, r.repo, kanamepg.New(enrolled, nil), r.bundle)
	require.NoError(t, err)
	writer, err := kanamepg.NewEnrolledRoleMutationWriter(r.ctx, base)
	require.NoError(t, err)
	return writer
}

type roleOutputAuthorityTracer struct{}
type roleOutputAuthorityPauseKey struct{}

type roleOutputAuthorityPause struct {
	query    string
	reached  chan int32
	proceed  chan struct{}
	finished chan error
}

func (roleOutputAuthorityTracer) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	pause, _ := ctx.Value(roleOutputAuthorityPauseKey{}).(*roleOutputAuthorityPause)
	if pause != nil && strings.Contains(data.SQL, pause.query) {
		select {
		case pause.reached <- int32(conn.PgConn().PID()):
			select {
			case <-pause.proceed:
			case <-ctx.Done():
			}
		default:
		}
	}
	return ctx
}

func (roleOutputAuthorityTracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func startRoleOutputCommand(t *testing.T, r protocolRig, writer *kanamepg.EnrolledRoleMutationWriter, actor string,
	request kaname.RoleMutationRequest, query string,
) (*roleOutputAuthorityPause, int32) {
	t.Helper()
	pause := &roleOutputAuthorityPause{query: query, reached: make(chan int32, 1), proceed: make(chan struct{}), finished: make(chan error, 1)}
	ctx, cancel := context.WithTimeout(declarerCtx(r.ctx, actor), 8*time.Second)
	ctx = context.WithValue(ctx, roleOutputAuthorityPauseKey{}, pause)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, err := writer.ApplyRoleMutation(ctx, request)
		pause.finished <- err
	}()
	t.Cleanup(func() { cancel(); <-done })
	select {
	case pid := <-pause.reached:
		return pause, pid
	case err := <-pause.finished:
		require.FailNowf(t, "role command finished before the requested boundary", "%v", err)
	case <-ctx.Done():
		require.FailNow(t, "role command did not reach the requested boundary")
	}
	return pause, 0
}

func roleOutputAuthorityRequest(r protocolRig) kaname.RoleMutationRequest {
	id := ids.NewID(domain.PrefixRole)
	return kaname.RoleMutationRequest{
		Create: true, Rules: true,
		Role: domain.Role{
			ID: domain.RoleID(id), Name: domain.RoleName("role_output_gate_" + id), AccountID: domain.AccountID(r.a),
			Rules: domain.Rules{{Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}}},
		},
	}
}

func requireRoleOutputCommandEffects(t *testing.T, r protocolRig, request kaname.RoleMutationRequest, want int) {
	t.Helper()
	var role, audit, reconcile, verb, selector, ref, journal int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
		(SELECT count(*) FROM ONLY kaname.roles WHERE id=$1 AND account_id=$2 AND xmin::text<>'0'),
		(SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_payload->>'resource_id'=$1),
		(SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox WHERE object_type='iam.role' AND object_id=$1),
		(SELECT count(*) FROM ONLY kaname.role_verb WHERE role_id=$1 AND object_type='iam.group' AND verb='get'),
		(SELECT count(*) FROM ONLY kaname.role_rule_selectors WHERE role_id=$1 AND verbs_by_type='{"iam.group":["get"]}'),
		(SELECT count(*) FROM ONLY kaname.role_rule_ref WHERE role_id=$1 AND module='iam' AND resource='group' AND verb='get'),
		(SELECT count(*) FROM ONLY kaname.resource_journal WHERE resource_kind='iam_role' AND resource_id=$1)`,
		request.Role.ID, r.a).Scan(&role, &audit, &reconcile, &verb, &selector, &ref, &journal))
	require.Equal(t, []int{want, want, want, want, want, want, want}, []int{role, audit, reconcile, verb, selector, ref, journal})
}

func requireRoleOutputAuthorityGate(t *testing.T, r protocolRig, pid int32, reserved bool) {
	t.Helper()
	var gate, outputs bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
		EXISTS(SELECT FROM pg_locks WHERE pid=$1 AND granted AND locktype='advisory'
		  AND classid=1262569283 AND objid=0 AND objsubid=2),
		(SELECT count(DISTINCT classid)=2 FROM pg_locks WHERE pid=$1 AND granted AND locktype='advisory'
		  AND classid IN (1262569298,1262569299) AND objsubid=2)`, pid).Scan(&gate, &outputs))
	require.True(t, gate)
	require.Equal(t, reserved, outputs)
}

func waitRoleOutputAuthorityGate(t *testing.T, r protocolRig, waiter, blocker int32) {
	t.Helper()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var waiting bool
		require.NoError(c, r.admin.QueryRow(r.ctx, `SELECT EXISTS(SELECT FROM pg_locks l
			WHERE l.pid=$1 AND l.locktype='advisory' AND l.classid=1262569283 AND l.objid=0 AND l.objsubid=2
			  AND NOT l.granted AND $2=ANY(pg_blocking_pids(l.pid)))`, waiter, blocker).Scan(&waiting))
		require.True(c, waiting)
	}, 5*time.Second, 10*time.Millisecond)
}

func testRoleOutputAuthorityDDL(t *testing.T, r protocolRig, writer *kanamepg.EnrolledRoleMutationWriter,
	actor string, q roleGen1OutputQueue,
) {
	t.Helper()
	alter := func(ctx context.Context, tx pgx.Tx, mode string) error {
		_, err := tx.Exec(ctx, "ALTER TABLE ONLY kaname."+q.table+" "+mode+" TRIGGER "+q.guard)
		return err
	}
	drain := func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT kaname.authority_protocol_drain()`)
		return err
	}
	restore := func(t *testing.T) {
		t.Helper()
		tx := beginRoleGen1Probe(t, r.ctx, r.admin)
		require.NoError(t, drain(r.ctx, tx))
		require.NoError(t, alter(r.ctx, tx, "ENABLE"))
		require.NoError(t, tx.Commit(r.ctx))
	}
	for _, writerFirst := range []bool{true, false} {
		name := "role_after_authority_ddl"
		if writerFirst {
			name = "authority_ddl_after_role_reservation"
		}
		t.Run(name, func(t *testing.T) {
			request := roleOutputAuthorityRequest(r)
			query := "kaname._authority_role_gen1_fence_v1("
			if writerFirst {
				query = "kaname._authority_role_gen1_apply_v1("
			}
			role, rolePID := startRoleOutputCommand(t, r, writer, actor, request, query)
			requireRoleOutputCommandEffects(t, r, request, 0)
			ctx, cancel := context.WithTimeout(r.ctx, 8*time.Second)
			defer cancel()
			ddl := beginRoleGen1Probe(t, ctx, r.admin)
			ddlPID := int32(ddl.Conn().PgConn().PID())
			needsRestore := false
			defer func() {
				if needsRestore {
					restore(t)
				}
			}()
			if writerFirst {
				// Freeze the real command after reservation and before application.
				requireRoleOutputAuthorityGate(t, r, rolePID, true)
				drained := make(chan error, 1)
				drainDone := make(chan struct{})
				go func() {
					defer close(drainDone)
					drained <- drain(ctx, ddl)
				}()
				defer func() { cancel(); <-drainDone }()
				waitRoleOutputAuthorityGate(t, r, ddlPID, rolePID)
				close(role.proceed)
				require.NoError(t, <-role.finished)
				require.NoError(t, <-drained)
				require.NoError(t, alter(ctx, ddl, "DISABLE"))
				require.NoError(t, ddl.Commit(ctx))
				needsRestore = true
				requireRoleOutputCommandEffects(t, r, request, 1)
				request = roleOutputAuthorityRequest(r)
				_, err := writer.ApplyRoleMutation(declarerCtx(r.ctx, actor), request)
				requireRoleGen1OutputSQLState(t, err, "42501")
			} else {
				// Discovery has released its RR snapshot. Delay the RC fence
				// until the owner is making the protected DDL change.
				require.NoError(t, drain(ctx, ddl))
				requireRoleOutputAuthorityGate(t, r, ddlPID, false)
				require.NoError(t, alter(ctx, ddl, "DISABLE"))
				close(role.proceed)
				waitRoleOutputAuthorityGate(t, r, rolePID, ddlPID)
				require.NoError(t, ddl.Commit(ctx))
				needsRestore = true
				requireRoleGen1OutputSQLState(t, <-role.finished, "42501")
			}
			requireRoleOutputCommandEffects(t, r, request, 0)
			restore(t)
			needsRestore = false
			_, err := writer.ApplyRoleMutation(declarerCtx(r.ctx, actor), request)
			require.NoError(t, err)
			requireRoleOutputCommandEffects(t, r, request, 1)
		})
	}
}
