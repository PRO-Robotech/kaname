// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

type originalBindingCoord struct {
	Type string
	ID   string
}

type originalBindingSource struct {
	Kind int
	originalBindingCoord
	Projection string
}

// TestBindingOriginalProjectPopulation reproduces the selected project binding
// from the PostgreSQL 16 profile of kaname#1262.
func TestBindingOriginalProjectPopulation(t *testing.T) {
	const invitations, projects, freshRegistrations = 420, 43, 30
	world, seat, _ := personalBootstrapTestRig(t, "active", false, func(r protocolRig, _ *kanamepg.Repository) {
		for i := range projects - freshRegistrations {
			name := fmt.Sprintf("op-prj%02d", i)
			_, account := kac127SeedUserAndAccount(t, r.ctx, r.admin, name)
			kac127SeedProject(t, r.ctx, r.admin, account, name)
		}
		const inviteAccounts = 6
		for i := range inviteAccounts {
			inviter, account := kac127SeedUserAndAccount(t, r.ctx, r.admin, fmt.Sprintf("op-inv%02d", i))
			const perAccount = invitations / inviteAccounts
			_, err := r.admin.Exec(r.ctx, `WITH invited AS (
    INSERT INTO kaname.users(id,account_id,external_id,email,invite_status,invited_by,invite_expires_at)
    SELECT 'usr'||lpad(n::text,17,'0'),$1,'','original-pending-'||n||'@example.invalid','PENDING',$2,now()+interval '7 days'
    FROM generate_series($3::integer,$4::integer) n RETURNING id,account_id
)
INSERT INTO kaname.fga_outbox(event_type,payload)
SELECT 'fga.tuple.write',jsonb_build_object('user','account:'||account_id,'relation','account','object','iam_user:'||id)
FROM invited`, account, inviter, i*perAccount, (i+1)*perAccount-1)
			require.NoError(t, err)
		}
	})
	base := context.WithoutCancel(world.r.ctx)
	r := bindingFunctionalRequestRig(t, world.r, base)
	store := &personalBootstrapRegistrationObserver{regStore: regStore{inner: personalBootstrapRegistrationStore(t, r, seat)}}
	registrar, _, _ := admissionRegistrar(t, r, store)
	register := func(email string, invited bool) domain.UserID {
		t.Helper()
		req := bindingFunctionalRequestRig(t, r, base)
		out, err := registrar.Execute(req.ctx, registration.Input{Email: email, Password: "correct-horse-battery-staple-9"})
		require.NoError(t, store.err)
		require.NoError(t, err)
		require.Equal(t, invited, out.Invited)
		return out.View.User.ID
	}
	user := register("original-owner-0@example.invalid", false)
	for i := 1; i < freshRegistrations; i++ {
		register(fmt.Sprintf("original-owner-%d@example.invalid", i), false)
	}
	for i := range 3 {
		register(fmt.Sprintf("original-pending-%d@example.invalid", i), true)
	}

	r = bindingFunctionalRequestRig(t, r, base)
	var pending, pendingTotal, projectCount, activeBindings int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
    (SELECT count(*) FROM kaname.users u JOIN kaname.memberships m ON m.user_id=u.id AND m.account_id=u.account_id
        WHERE u.email LIKE 'original-pending-%' AND u.invite_status='PENDING' AND m.state='PENDING'),
    (SELECT count(*) FROM kaname.users WHERE invite_status='PENDING'),
    (SELECT count(*) FROM kaname.projects),
    (SELECT count(*) FROM kaname.access_bindings WHERE status='ACTIVE')`).Scan(&pending, &pendingTotal, &projectCount, &activeBindings))
	require.Equal(t, invitations, pending)
	require.Equal(t, invitations+1, pendingTotal, "the base fixture has one additional pending user")
	require.Equal(t, projects, projectCount)
	require.Equal(t, 65, activeBindings)

	var binding domain.AccessBindingID
	var project, tenant string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT b.id,p.id,p.account_id
    FROM kaname.access_bindings b JOIN kaname.projects p ON p.id=b.resource_id
    WHERE b.subject_id=$1 AND b.role_id=$2 AND b.resource_type='project'
      AND b.status='ACTIVE' AND b.target='{"allInScope":true}'::jsonb`, user, domain.ClusterAdminRoleID).Scan(&binding, &project, &tenant))
	coords, sources, rejected, expectedAudits := originalBindingInventory(t, r, binding, project, tenant)
	require.Len(t, coords, 683)
	require.Len(t, sources, 1206)
	require.NotEmpty(t, rejected)

	const readLimit, rowLimit = 4096, 100000
	var budget relverdict.AdministrativeReadBudget
	require.Equal(t, readLimit, budget.RemainingReads())
	require.Equal(t, rowLimit, budget.RemainingRows())
	trace := &capturedGroupTrace{}
	engine := bindingStageEngine(t, r, trace)
	var previousMembers []bindingRejectionMember
	for i, pass := range []struct {
		name string
		run  func(context.Context, domain.AccessBindingID) error
	}{{"sweep", engine.SweepBinding}, {"converge", engine.ConvergeBinding}} {
		t.Run(pass.name, func(t *testing.T) {
			req := bindingFunctionalRequestRig(t, r, base)
			require.NoError(t, pass.run(req.ctx, binding))
			require.Equal(t, i+1, trace.captureCalls)
			require.Equal(t, i+1, trace.prepareCalls)
			require.Zero(t, trace.failures)
			require.Positive(t, trace.beforePrepareReads)
			require.Less(t, trace.beforePrepareReads, trace.beforeRRReads, "prepare carries forward the reads already charged")
			require.Less(t, trace.beforeRRReads, readLimit)
			require.Positive(t, trace.beforePrepareRows)
			require.Less(t, trace.beforePrepareRows, trace.beforeRRRows)
			require.Less(t, trace.beforeRRRows, rowLimit)

			var capture struct {
				Binding     domain.AccessBindingID
				Converge    bool
				Coordinates []originalBindingCoord
				Sources     []originalBindingSource
			}
			require.NoError(t, json.Unmarshal(trace.payload, &capture))
			require.Equal(t, binding, capture.Binding)
			require.Equal(t, i > 0, capture.Converge)
			require.ElementsMatch(t, coords, capture.Coordinates)
			require.ElementsMatch(t, sources, capture.Sources)

			members, audits := bindingRejectionEffects(t, req, binding)
			keys := make([][4]string, 0, len(members))
			for _, member := range members {
				keys = append(keys, member.Key)
			}
			require.ElementsMatch(t, rejected, keys)
			require.ElementsMatch(t, expectedAudits, audits)
			if i > 0 {
				require.ElementsMatch(t, previousMembers, members, "steady rejections preserve physical row versions")
			}
			previousMembers = members
			require.True(t, ledgerHasTuple(t, req.ctx, req.runtime, binding, "user:"+string(user), "admin", "project:"+project))
			var rejectedTuples int
			require.NoError(t, req.admin.QueryRow(req.ctx, `SELECT count(*)
    FROM kaname.access_binding_emitted_tuples e JOIN kaname.access_binding_target_members m
        ON (m.binding_id,m.object_type,m.object_id)=(e.binding_id,e.member_object_type,e.member_object_id)
    WHERE e.binding_id=$1 AND m.verification_status='REJECTED'`, binding).Scan(&rejectedTuples))
			require.Zero(t, rejectedTuples)
		})
	}
	require.False(t, t.Failed(), "both passes must succeed before testing a spent budget")

	r = bindingFunctionalRequestRig(t, r, base)
	tx, err := r.runtime.BeginTx(r.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(r.ctx) }()
	_, err = tx.Exec(r.ctx, `SELECT * FROM kaname.authority_binding_stage_sequence_capture_v3(
    $1::jsonb,NULL::text[],kaname.authority_binding_epoch_read(NULL::text[]),$2,0)`, trace.payload, trace.beforeRRRows)
	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "54000", pgErr.Code)
}

func originalBindingInventory(t *testing.T, r protocolRig, binding domain.AccessBindingID, project, tenant string) (
	[]originalBindingCoord, []originalBindingSource, [][4]string, []bindingRejectionAudit,
) {
	t.Helper()
	const role = domain.ClusterAdminRoleID
	var rule string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT rule_fp FROM kaname.role_rule_selectors
    WHERE role_id=$1 AND live AND arm='anchor'`, role).Scan(&rule))
	// Read the raw IAM tables before either pass. Project ownership is taken
	// from each object's row, independently of the staged census and its commands.
	rows, err := r.admin.Query(r.ctx, `
    SELECT 'iam.account', id, '' FROM kaname.accounts
    UNION ALL SELECT 'iam.project', id, id FROM kaname.projects
    UNION ALL SELECT 'iam.user', id, '' FROM kaname.users
    UNION ALL SELECT 'iam.group', id, '' FROM kaname.groups
    UNION ALL SELECT 'iam.serviceAccount', id, '' FROM kaname.service_accounts
    UNION ALL SELECT 'iam.role', id, coalesce(project_id,'') FROM kaname.roles
    UNION ALL SELECT 'iam.accessBinding', id,
        CASE WHEN resource_type='project' THEN resource_id ELSE '' END FROM kaname.access_bindings`)
	require.NoError(t, err)
	defer rows.Close()

	// Kind numbers are part of the signed capture format. The SQL owner
	// independently rereads each source's contents, including empty sources.
	const projectRow, groupMembers, groupLedger, objectRow, memberships = 1, 21, 22, 30, 31
	var coords []originalBindingCoord
	var sources []originalBindingSource
	var rejected [][4]string
	var audits []bindingRejectionAudit
	addSource := func(kind int, typ, id string) {
		sources = append(sources, originalBindingSource{Kind: kind, originalBindingCoord: originalBindingCoord{Type: typ, ID: id}})
	}
	for _, kind := range []int{8, 9, 10, 11} { // binding, subjects, members, ledger
		addSource(kind, "binding", string(binding))
	}
	for _, kind := range []int{12, 13} { // role, selectors
		addSource(kind, "role", role)
	}
	for rows.Next() {
		var coord originalBindingCoord
		var parentProject string
		require.NoError(t, rows.Scan(&coord.Type, &coord.ID, &parentProject))
		coords = append(coords, coord)
		addSource(objectRow, coord.Type, coord.ID)
		switch coord.Type {
		case "iam.project":
			addSource(projectRow, "project", coord.ID)
		case "iam.user":
			addSource(memberships, coord.Type, coord.ID)
		case "iam.group":
			addSource(groupMembers, coord.Type, coord.ID)
			addSource(groupLedger, coord.Type, coord.ID)
		}
		if parentProject != project {
			rejected = append(rejected, [4]string{role, rule, coord.Type, coord.ID})
			audits = append(audits, bindingRejectionAudit{Tenant: tenant, Payload: map[string]string{
				"binding_id": string(binding), "object_type": coord.Type, "object_id": coord.ID,
				"scope_type": "project", "scope_id": project, "reason": "not contained in scope",
			}})
		}
	}
	require.NoError(t, rows.Err())
	return coords, sources, rejected, audits
}
