// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"strings"
	"testing"

	projectapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/fga_outbox"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type targetProjectChange struct {
	f                           targetProjectSQLFixture
	id                          domain.AccessBindingID
	subject, alternate, sibling string
}

func targetProjectChangeOne(t *testing.T, r protocolRig, sql string, args ...any) {
	t.Helper()
	tag, err := r.admin.Exec(r.ctx, sql, args...)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
}

func targetProjectStructure(id, account string) []clients.RelationTuple {
	project := domain.Project{ID: domain.ProjectID(id), AccountID: domain.AccountID(account)}
	var tuples []clients.RelationTuple
	for _, fact := range project.StructuralFacts() {
		tuples = append(tuples, clients.RelationTuple{User: fact.User, Relation: fact.Relation, Object: fact.Object})
	}
	return tuples
}

func targetProjectChangeOwner(t *testing.T, r protocolRig, c targetProjectChange) {
	t.Helper()
	tx, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	tag, err := tx.Exec(r.ctx, `UPDATE ONLY kaname.projects SET account_id=$2 WHERE id=$1`, c.f.project, r.b)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	require.NoError(t, fga_outbox.EmitDeleteTx(r.ctx, tx, targetProjectStructure(c.f.project, c.f.account)))
	require.NoError(t, fga_outbox.EmitWriteTx(r.ctx, tx, targetProjectStructure(c.f.project, r.b)))
	require.NoError(t, tx.Commit(r.ctx))
}

func targetProjectChangeDelete(t *testing.T, r protocolRig, c targetProjectChange) {
	t.Helper()
	tx, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	tag, err := tx.Exec(r.ctx, `DELETE FROM ONLY kaname.projects WHERE id=$1`, c.f.project)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	require.NoError(t, fga_outbox.EmitDeleteTx(r.ctx, tx, targetProjectStructure(c.f.project, c.f.account)))
	require.NoError(t, tx.Commit(r.ctx))
}

func targetProjectChangeInsert(t *testing.T, r protocolRig, c targetProjectChange) {
	t.Helper()
	tx, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	tag, err := tx.Exec(r.ctx, `INSERT INTO kaname.projects(id,account_id,name) VALUES($1,$2,'recreated-point-project')`, c.f.project, c.f.account)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	require.NoError(t, fga_outbox.EmitWriteTx(r.ctx, tx, targetProjectStructure(c.f.project, c.f.account)))
	require.NoError(t, tx.Commit(r.ctx))
}

func targetProjectChangeTarget(t *testing.T, r protocolRig, c targetProjectChange) {
	t.Helper()
	target := domain.AccessTarget{Resources: []domain.ResourceRef{{Type: "iam.project", ID: c.sibling}}}
	encoded, err := relverdict.EncodeTarget(target)
	require.NoError(t, err)
	targetProjectChangeOne(t, r, `UPDATE ONLY kaname.access_bindings SET target=$2,target_digest=$3 WHERE id=$1`,
		c.id, encoded, target.Digest())
}

func targetProjectChangeSubject(t *testing.T, r protocolRig, c targetProjectChange) {
	t.Helper()
	tx, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	for _, sql := range []string{
		`UPDATE ONLY kaname.access_bindings SET subject_id=$2 WHERE id=$1`,
		`UPDATE ONLY kaname.access_binding_subjects SET subject_id=$2 WHERE binding_id=$1 AND ordinal=0`,
	} {
		tag, err := tx.Exec(r.ctx, sql, c.id, c.alternate)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
	}
	require.NoError(t, tx.Commit(r.ctx))
}

func targetProjectChangeRole(t *testing.T, r protocolRig, c targetProjectChange) {
	t.Helper()
	id := bindingRow(t, r, c.id).RoleID
	rule := domain.Rule{Module: "iam", Resources: []string{"project"}, Verbs: []string{"get"}, ResourceNames: []string{c.sibling}}
	rules := domain.Rules{rule}
	permissions, err := domain.CompileRules(rules)
	require.NoError(t, err)
	w, err := lifecycleOwner(r).Writer(r.ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(w)
	role, err := w.RolesW().Update(r.ctx, domain.Role{ID: id, Rules: rules, Permissions: permissions}, []string{"rules", "permissions"})
	require.NoError(t, err)
	require.Equal(t, rules, role.Rules)
	projection, err := r.bundle.Projection(role)
	require.NoError(t, err)
	require.NoError(t, w.RolesW().ReplaceRuleSelectors(r.ctx, id, projection.Selectors))
	require.NoError(t, w.RolesW().ReplaceRoleVerbs(r.ctx, id, projection.Verbs))
	require.NoError(t, w.Commit(r.ctx))
}

func targetProjectChangeHistorical(t *testing.T, r protocolRig, c targetProjectChange) {
	t.Helper()
	targetProjectChangeOne(t, r, `INSERT INTO kaname.access_binding_target_members
		(binding_id,object_type,object_id,verification_status,role_id,rule_fp)
		SELECT id,'iam.project',$2,'REJECTED',role_id,'synthetic-history'
		FROM ONLY kaname.access_bindings WHERE id=$1`, c.id, c.f.foreignProject)
}

func targetProjectChangeCaptureBudget(t *testing.T, statement verificationStatement) {
	t.Helper()
	require.GreaterOrEqual(t, len(statement.args), 5)
	require.IsType(t, int(0), statement.args[3])
	require.IsType(t, int(0), statement.args[4])
	require.Positive(t, statement.args[3].(int))
	require.Positive(t, statement.args[4].(int))
	require.Less(t, statement.args[3].(int), 100000)
	require.Less(t, statement.args[4].(int), 4096)
}

// Use the genuine RR capture statement as the barrier. The administrator
// observes the live snapshot before the second connection commits its change.
func assertTargetProjectOpenSnapshot(t *testing.T, r protocolRig) {
	t.Helper()
	var active int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM pg_catalog.pg_stat_activity
		WHERE usename=$1 AND state='idle in transaction' AND backend_xmin IS NOT NULL`, r.role).Scan(&active))
	require.Equal(t, 1, active)
}

func assertTargetProjectChangesLedger(t *testing.T, r protocolRig, c targetProjectChange, wantSubject, wantProject string) {
	t.Helper()
	rows, err := r.runtime.Query(r.ctx, `SELECT fga_user, object FROM ONLY kaname.access_binding_emitted_tuples
		WHERE binding_id=$1 AND relation='v_get' AND object LIKE 'project:%' ORDER BY fga_user,object`, c.id)
	require.NoError(t, err)
	actual, err := pgx.CollectRows(rows, pgx.RowToStructByPos[targetProjectLedgerPair])
	require.NoError(t, err)
	if wantProject == "" {
		require.Empty(t, actual)
		return
	}
	require.Equal(t, []targetProjectLedgerPair{{"user:" + wantSubject, "project:" + wantProject}}, actual)
}

type targetProjectLedgerPair struct{ User, Object string }

func newTargetProjectReader(t *testing.T, r protocolRig) *projectapp.GetProjectUseCase {
	t.Helper()
	plans, err := authzmodel.New(r.bundle.ModelSource())
	require.NoError(t, err)
	primary := kanamepg.NewPrimaryAccountDecisions(r.runtime, plans)
	return projectapp.NewGetProjectUseCase(primary.PublicViews(r.repo)).WithRelationStore(primary)
}

func assertTargetProjectChangesRead(t *testing.T, r protocolRig, subject, project string, want bool) {
	t.Helper()
	assertTargetProjectRead(t, r.ctx, newTargetProjectReader(t, r), subject, project, want)
}

func assertTargetProjectRead(t *testing.T, ctx context.Context, read *projectapp.GetProjectUseCase, subject, project string, want bool) {
	t.Helper()
	got, err := read.Execute(declarerCtx(ctx, subject), domain.ProjectID(project))
	if want {
		require.NoError(t, err)
		require.Equal(t, project, string(got.ID))
		return
	}
	require.Equal(t, codes.NotFound, status.Code(err), "the ordinary participant must receive a hidden-project denial")
}

func targetProjectChangesUniverse(t *testing.T, r protocolRig) int {
	t.Helper()
	var coordinates int
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT
		(SELECT count(*) FROM ONLY kaname.accounts)+(SELECT count(*) FROM ONLY kaname.projects)`).Scan(&coordinates))
	return coordinates
}

func TestBindingTargetProjectChanges(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	type change func(*testing.T, protocolRig, targetProjectChange)
	for _, tc := range []struct {
		name                     string
		before, mutate           change
		first, retry             string
		wantSubject, wantProject string
		control                  bool
	}{
		{name: "project-appears", before: targetProjectChangeDelete, mutate: targetProjectChangeInsert,
			first: "full", retry: "point", wantSubject: "original", wantProject: "original"},
		{name: "new-historical-coordinate", mutate: targetProjectChangeHistorical,
			first: "point", retry: "full", wantSubject: "original", wantProject: "original"},
		{name: "owner-moves", mutate: targetProjectChangeOwner, first: "point", retry: "full"},
		{name: "project-deleted", mutate: targetProjectChangeDelete, first: "point", retry: "full"},
		{name: "project-recreated", mutate: func(t *testing.T, r protocolRig, c targetProjectChange) {
			targetProjectChangeDelete(t, r, c)
			targetProjectChangeInsert(t, r, c)
		}, first: "point", retry: "point", wantSubject: "original", wantProject: "original"},
		{name: "target-changes", mutate: targetProjectChangeTarget,
			first: "point", retry: "point", wantSubject: "original", wantProject: "sibling"},
		{name: "role-changes", mutate: targetProjectChangeRole, first: "point", retry: "full"},
		{name: "subject-changes", mutate: targetProjectChangeSubject,
			first: "point", retry: "point", wantSubject: "alternate", wantProject: "original"},
		{name: "membership-changes", mutate: func(t *testing.T, r protocolRig, c targetProjectChange) {
			targetProjectChangeOne(t, r, `UPDATE ONLY kaname.memberships SET created_at=created_at-interval '1 second' WHERE user_id=$1 AND account_id=$2`, c.subject, c.f.account)
		}, first: "point", retry: "point", wantSubject: "original", wantProject: "original"},
		{name: "membership-activates", before: func(t *testing.T, r protocolRig, c targetProjectChange) {
			targetProjectChangeOne(t, r, `UPDATE ONLY kaname.memberships SET state='PENDING' WHERE user_id=$1 AND account_id=$2 AND state='ACTIVE'`, c.subject, c.f.account)
		}, mutate: func(t *testing.T, r protocolRig, c targetProjectChange) {
			targetProjectChangeOne(t, r, `UPDATE ONLY kaname.memberships SET state='ACTIVE' WHERE user_id=$1 AND account_id=$2 AND state='PENDING'`, c.subject, c.f.account)
		}, first: "full", retry: "point", wantSubject: "original", wantProject: "original"},
		{name: "independent-project", mutate: func(t *testing.T, r protocolRig, c targetProjectChange) {
			targetProjectChangeOne(t, r, `UPDATE ONLY kaname.projects SET description='independent-change' WHERE id=$1`, c.f.foreignProject)
		}, first: "point", retry: "point", wantSubject: "original", wantProject: "original"},
		{name: "212-independent-project", control: true, mutate: func(t *testing.T, r protocolRig, c targetProjectChange) {
			targetProjectChangeOne(t, r, `UPDATE ONLY kaname.projects SET description='independent-change' WHERE id=$1`, c.f.foreignProject)
		}, first: "full", retry: "full", wantSubject: "original", wantProject: "original"},
		{name: "212-target-changes", control: true, mutate: targetProjectChangeTarget,
			first: "full", retry: "full", wantSubject: "original", wantProject: "sibling"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, c := targetProjectChangesFixture(t, tc.control, tc.wantProject == "sibling" || tc.name == "role-changes")
			if tc.before != nil {
				tc.before(t, r, c)
			}
			queue, claim := claimVerificationTarget(t, r, c.id)
			claim.Observation = &seed.BindingObservation{}
			capture := func(path string) string {
				if path == "point" {
					return pointCaptureCall
				}
				return verificationCapture
			}
			sweep, trace := startTargetProjectSweep(t, r, claim, capture(tc.first), capture(tc.retry))
			first := sweep.pause(t)
			assertTargetProjectOpenSnapshot(t, r)
			targetProjectChangeCaptureBudget(t, first)
			if tc.first == "full" {
				targetProjectFullCensus(t, c.id, first.args[0].([]byte), targetProjectChangesUniverse(t, r))
			}
			worker := assertProjectInviteLease(t, r, claim)
			assertTargetProjectChangesLedger(t, r, c, "", "")
			tc.mutate(t, r, c)
			mutated := targetProjectChangeEffects(t, r, c)
			close(first.resume)

			next := sweep.pause(t)
			assertTargetProjectOpenSnapshot(t, r)
			targetProjectChangeCaptureBudget(t, next)
			if tc.retry == "full" {
				targetProjectFullCensus(t, c.id, next.args[0].([]byte), targetProjectChangesUniverse(t, r))
			}
			require.Equal(t, worker, assertProjectInviteLease(t, r, claim))
			require.Equal(t, mutated, targetProjectChangeEffects(t, r, c))
			assertTargetProjectChangesLedger(t, r, c, "", "")
			require.Len(t, trace.conflicts, 1)
			require.True(t, strings.HasPrefix(trace.conflicts[0], verificationGlobalLock))
			if strings.HasSuffix(tc.name, "independent-project") {
				require.Equal(t, first.args[3:5], next.args[3:5], "unrelated metadata preserves both RR budget charges")
			}
			require.Zero(t, trace.applies)
			close(next.resume)

			<-sweep.done
			require.NoError(t, sweep.err)
			require.Len(t, claim.Observation.Attempts, 2)
			require.Equal(t, "snapshot", claim.Observation.Attempts[0].Conflict)
			require.Empty(t, claim.Observation.Attempts[0].ProjectCensus)
			require.Empty(t, claim.Observation.Attempts[1].Failure)
			require.Equal(t, 1, trace.applies)
			wantPoint := 0
			if tc.first == "point" {
				wantPoint++
			}
			if tc.retry == "point" {
				wantPoint++
			}
			require.Len(t, trace.point, wantPoint)
			require.Len(t, trace.full, 2-wantPoint)
			require.Zero(t, trace.rebases)
			require.Zero(t, trace.localLocks)
			if tc.first == "point" {
				requireTargetProjectPair(t, c.f, c.id, trace.point[0])
			}
			wantSubject, wantProject := "", ""
			switch tc.wantSubject {
			case "original":
				wantSubject = c.subject
			case "alternate":
				wantSubject = c.alternate
			}
			switch tc.wantProject {
			case "original":
				wantProject = c.f.project
			case "sibling":
				wantProject = c.sibling
			}
			if tc.retry == "point" {
				final := c.f
				final.project = wantProject
				requireTargetProjectPair(t, final, c.id, trace.point[wantPoint-1])
				require.Equal(t, "target_v1", claim.Observation.Attempts[1].ProjectCensus)
				require.Equal(t, new(2), claim.Observation.Attempts[1].ProjectCoordinates)
			}
			require.Equal(t, worker, verificationFinishClaim(t, r, queue, claim).worker)
			assertProjectInviteWork(t, r, claim, claim.Generation, claim.Generation)
			assertTargetProjectChangesLedger(t, r, c, wantSubject, wantProject)
			for _, project := range []string{c.f.project, c.f.foreignProject, c.sibling} {
				if project == "" {
					continue
				}
				assertTargetProjectChangesRead(t, r, c.subject, project, project == wantProject && wantSubject == c.subject)
				assertTargetProjectChangesRead(t, r, c.alternate, project, project == wantProject && wantSubject == c.alternate)
			}
		})
	}
}

func targetProjectChangesFixture(t *testing.T, control, sibling bool) (protocolRig, targetProjectChange) {
	t.Helper()
	r := writerProtocolRig(t)
	if control {
		step, prior := historicalMigrationStage(t, "_binding_target_project.sql")
		require.EqualValues(t, 20261228044338, prior)
		provider := historicalMigrationProvider(t, r, step)
		down, err := provider.Down(r.ctx)
		require.NoError(t, err)
		require.Equal(t, step.version, down.Source.Version)
		requireTargetProjectSQLCatalog(t, r, false)
	}
	invitationDeliveryGrantReadiness(t, r)
	f := seedTargetProjectSQLFixture(t, r)
	r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))
	c := targetProjectChange{f: f, subject: f.recipients[0], alternate: f.recipients[1]}
	if sibling {
		c.sibling = kac127SeedProject(t, r.ctx, r.admin, f.account, "point-sibling")
	}
	targetProjectPublishStructure(t, r, f, c.sibling)
	c.id = f.bind(t, r, c.subject, "anchor")
	return r, c
}

func targetProjectPublishStructure(t *testing.T, r protocolRig, f targetProjectSQLFixture, sibling string) {
	t.Helper()
	// The census fixture has projects but no journal hierarchy. Publish
	// the same structural facts as Project.Create for effective read checks.
	tx, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	tuples := targetProjectStructure(f.project, f.account)
	if sibling != "" {
		tuples = append(tuples, targetProjectStructure(sibling, f.account)...)
	}
	var foreignAccount string
	require.NoError(t, tx.QueryRow(r.ctx, `SELECT account_id FROM ONLY kaname.projects WHERE id=$1`, f.foreignProject).Scan(&foreignAccount))
	tuples = append(tuples, targetProjectStructure(f.foreignProject, foreignAccount)...)
	require.NoError(t, fga_outbox.EmitWriteTx(r.ctx, tx, tuples))
	require.NoError(t, tx.Commit(r.ctx))
}
