// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
)

func TestBindingInventoryProjectWithPendingUsers(t *testing.T) {
	const pendingCount, foreignProjects = 420, 60
	const lastInvited = "usr00000000000000419"
	var foreignProject string
	world, seat, _ := personalBootstrapTestRig(t, "active", false, func(r protocolRig, _ *kanamepg.Repository) {
		for i := range foreignProjects {
			suffix := fmt.Sprintf("inv%02d", i)
			inviter, account := kac127SeedUserAndAccount(t, r.ctx, r.admin, suffix)
			foreignProject = kac127SeedProject(t, r.ctx, r.admin, account, suffix)
			if i < 6 {
				_, err := r.admin.Exec(r.ctx, `WITH invited AS (
    INSERT INTO kaname.users(id,account_id,external_id,email,invite_status,invited_by,invite_expires_at)
    SELECT 'usr'||lpad(g::text,17,'0'),$1,'','pending-inventory-'||g::text||'@example.invalid','PENDING',$2,now()+interval '7 days'
    FROM generate_series($3::integer,$4::integer) g RETURNING id,account_id
)
INSERT INTO kaname.fga_outbox(event_type,payload)
SELECT 'fga.tuple.write',jsonb_build_object('user','account:'||account_id,'relation','account','object','iam_user:'||id)
FROM invited`, account, inviter, i*70, (i+1)*70-1)
				require.NoError(t, err)
			}
		}
		_, err := r.admin.Exec(r.ctx, `WITH invitation AS (
    INSERT INTO kaname.memberships(id,user_id,account_id,state,invited_by)
    SELECT kaname.membership_mirror_id($1,a.id),$1,a.id,'PENDING',a.owner_user_id
    FROM kaname.accounts a WHERE a.id=$2 RETURNING user_id,account_id
)
INSERT INTO kaname.fga_outbox(event_type,payload)
SELECT 'fga.tuple.write',jsonb_build_object('user','account:'||account_id,'relation','account','object','iam_user:'||user_id)
FROM invitation`, lastInvited, r.b)
		require.NoError(t, err)
	})
	base := context.WithoutCancel(world.r.ctx)
	r := bindingFunctionalRequestRig(t, world.r, base)
	var pending int
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT count(*) FROM kaname.users u
    JOIN kaname.memberships m ON m.user_id=u.id AND m.account_id=u.account_id
    WHERE u.email LIKE 'pending-inventory-%' AND u.invite_status='PENDING' AND m.state='PENDING'`).Scan(&pending))
	require.Equal(t, pendingCount, pending)
	store := &personalBootstrapRegistrationObserver{regStore: regStore{inner: personalBootstrapRegistrationStore(t, r, seat)}}
	registrar, _, _ := admissionRegistrar(t, r, store)
	registered, err := registrar.Execute(r.ctx, registration.Input{Email: "owner-inventory@example.invalid", Password: "correct-horse-battery-staple-9"})
	require.NoError(t, store.err)
	require.NoError(t, err)
	require.False(t, registered.Invited)
	user := registered.View.User.ID
	var binding domain.AccessBindingID
	var project, ownerAccount string
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT b.id,b.resource_id,p.account_id
    FROM kaname.access_bindings b JOIN kaname.projects p ON p.id=b.resource_id
    WHERE b.subject_id=$1 AND b.role_id=$2 AND b.resource_type='project' AND b.status='ACTIVE'`, user, domain.ClusterAdminRoleID).Scan(&binding, &project, &ownerAccount))

	trace := &bindingRejectionTrace{prepared: make(chan struct{}), proceed: make(chan struct{})}
	engine := bindingStageEngine(t, r, trace)
	r = bindingFunctionalRequestRig(t, r, base)
	done := make(chan error, 1)
	go func() { done <- engine.SweepBinding(r.ctx, binding) }()
	select {
	case <-trace.prepared:
	case err := <-done:
		t.Fatalf("sweep ended before preparing the owner rejection batch: %v", err)
	case <-r.ctx.Done():
		t.Fatal(r.ctx.Err())
	}
	// Insert a fresh foreign project between the old RR plan and signed apply.
	// Its rejection must come from the recaptured census.
	concurrent, err := registrar.Execute(r.ctx, registration.Input{Email: "concurrent-inventory@example.invalid", Password: "correct-horse-battery-staple-9"})
	require.NoError(t, store.err)
	require.NoError(t, err)
	var freshProject string
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT b.resource_id FROM kaname.access_bindings b
    WHERE b.subject_id=$1 AND b.role_id=$2 AND b.resource_type='project' AND b.status='ACTIVE'`,
		concurrent.View.User.ID, domain.ClusterAdminRoleID).Scan(&freshProject))
	trace.releaseStage()
	select {
	case err = <-done:
		require.NoError(t, err)
	case <-r.ctx.Done():
		t.Fatal(r.ctx.Err())
	}
	membersBefore, auditsBefore := bindingRejectionEffects(t, r, binding)
	checkBindingRejectionDiff(t, trace.payload, binding, ownerAccount, membersBefore, auditsBefore)
	require.NoError(t, engine.ConvergeBinding(r.ctx, binding))
	membersAfter, auditsAfter := bindingRejectionEffects(t, r, binding)
	require.ElementsMatch(t, membersBefore, membersAfter, "unchanged rejections keep their row versions")
	require.ElementsMatch(t, auditsBefore, auditsAfter, "unchanged rejections keep their existing audits")
	require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, binding, "user:"+string(user), "admin", "project:"+project))
	require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, binding, "user:"+string(user), "admin", "project:"+foreignProject))
	for _, coord := range []reconcile.MemberCoord{
		{ObjectType: "iam.project", ObjectID: foreignProject},
		{ObjectType: "iam.project", ObjectID: freshProject},
		{ObjectType: "iam.user", ObjectID: lastInvited},
	} {
		typ, id := coord.ObjectType, coord.ObjectID
		var members, audits int
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
    (SELECT count(*) FROM kaname.access_binding_target_members WHERE binding_id=$1 AND object_type=$2 AND object_id=$3 AND verification_status='REJECTED'),
    (SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.access_binding.containment_rejected'
        AND tenant_account_id=$4 AND event_payload @> jsonb_build_object('binding_id',$1::text,'object_type',$2::text,
            'object_id',$3::text,'scope_type','project','scope_id',$5::text))`, binding, typ, id, ownerAccount, project).Scan(&members, &audits))
		require.Positive(t, members, typ)
		require.Positive(t, audits, typ)
	}

	trace.mu.Lock()
	proposal := append([]byte(nil), trace.payload...)
	rrRows, rrReads := trace.beforeRRRows, trace.beforeRRReads
	captures, prepares := trace.captureCalls, trace.prepareCalls
	batchCaptures, batchApplies, statementApplies := trace.captures, trace.applies, trace.statementApplies
	trace.mu.Unlock()
	require.Equal(t, 3, captures)
	require.Equal(t, 2, prepares)
	require.Equal(t, 2, batchCaptures)
	require.Equal(t, 1, batchApplies)
	require.Equal(t, 1, statementApplies, "current schema must execute the verified statement batch")
	require.Greater(t, rrReads, 3000, "the runtime reads the inventory by page")
	t.Logf("signed project inventory: %d pending users, %d foreign projects, owner capture starts with %d of 4096 reads", pending, foreignProjects, rrReads)

	// The same role can invoke the signed compiler but cannot call its helper.
	var directAccess bool
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT bool_or(has_function_privilege(signature,'EXECUTE')) FROM unnest(ARRAY[
    'kaname._authority_binding_stage_inventory_v1(jsonb,oid,integer,integer)',
    'kaname._authority_binding_stage_coordinate_certificate_v1(jsonb,jsonb,text,jsonb,jsonb)',
    'kaname._authority_binding_stage_special_member_v1(jsonb,jsonb,text,jsonb,jsonb,jsonb)'
]) signature`).Scan(&directAccess))
	require.False(t, directAccess)
	_, err = r.runtime.Exec(r.ctx, `SELECT kaname.authority_binding_stage_apply_rejections_v1($1,100000,4096)`, binding)
	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "42501", pgErr.Code)
	require.Contains(t, pgErr.Message, "authority transaction attestation required")
	_, err = r.runtime.Exec(r.ctx, `SELECT kaname.authority_binding_stage_apply_rejections_v2($1,100000,4096)`, binding)
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "42501", pgErr.Code)
	require.Contains(t, pgErr.Message, "authority transaction attestation required")

	// Verify both memberships in the complete set, then remove one from the
	// proposal and require the independent owner reads to detect the change.
	var input struct {
		Binding     domain.AccessBindingID `json:"binding"`
		Converge    bool                   `json:"converge"`
		Coordinates []json.RawMessage      `json:"coordinates"`
		Sources     []struct {
			Kind       int      `json:"kind"`
			Type       string   `json:"type"`
			ID         string   `json:"id"`
			Projection string   `json:"projection"`
			States     []string `json:"states"`
		} `json:"sources"`
	}
	require.NoError(t, json.Unmarshal(proposal, &input))
	verify := func(payload []byte, readBudget int) (int, error) {
		t.Helper()
		tx, err := r.runtime.BeginTx(r.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
		require.NoError(t, err)
		defer func() { _ = tx.Rollback(r.ctx) }()
		var rows, reads int
		err = tx.QueryRow(r.ctx, `SELECT logical_rows,logical_reads
    FROM kaname.authority_binding_stage_sequence_capture_v3($1::jsonb,NULL::text[],kaname.authority_binding_epoch_read(NULL::text[]),$2,$3)`,
			payload, rrRows, readBudget).Scan(&rows, &reads)
		return reads, err
	}
	reads, err := verify(proposal, rrReads)
	require.NoError(t, err)
	require.Positive(t, reads)
	require.Less(t, reads, len(input.Sources), "each reread covers a complete set of requested keys")
	_, err = verify(proposal, 0)
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "54000", pgErr.Code)

	found := false
	for i := range input.Sources {
		source := &input.Sources[i]
		if source.Kind == 31 && source.Type == "iam.user" && source.ID == lastInvited {
			require.Len(t, source.States, 2)
			source.States = source.States[:1]
			found = true
			break
		}
	}
	require.True(t, found)
	incomplete, err := json.Marshal(input)
	require.NoError(t, err)
	_, err = verify(incomplete, rrReads)
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "42501", pgErr.Code)
	require.Contains(t, pgErr.Message, "source witness differs from canonical rows")
}

func TestBindingInventoryMigrationRoundTrip(t *testing.T) {
	const version = 20261226010000
	stage := migrationStage{source: migrations.FS, version: version}
	ctx, admin, _ := authorityTestDB(t, stage)
	db := stdlib.OpenDB(*admin.Config().ConnConfig)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	provider := stagedMigrationProvider(t, db, migrations.FS)

	down, err := provider.Down(ctx)
	require.NoError(t, err)
	require.EqualValues(t, version, down.Source.Version)
	var remaining int
	const helpers = `SELECT count(*) FROM unnest(ARRAY[
    'kaname._authority_binding_stage_inventory_v1(jsonb,oid,integer,integer)',
    'kaname._authority_binding_stage_coordinate_certificate_v1(jsonb,jsonb,text,jsonb,jsonb)',
    'kaname._authority_binding_stage_special_member_v1(jsonb,jsonb,text,jsonb,jsonb,jsonb)'
]) signature WHERE to_regprocedure(signature) IS NOT NULL`
	require.NoError(t, admin.QueryRow(ctx, helpers).Scan(&remaining))
	require.Zero(t, remaining)

	up, err := provider.UpByOne(ctx)
	require.NoError(t, err)
	require.EqualValues(t, version, up.Source.Version)
	require.NoError(t, admin.QueryRow(ctx, helpers).Scan(&remaining))
	require.Equal(t, 3, remaining)
}
