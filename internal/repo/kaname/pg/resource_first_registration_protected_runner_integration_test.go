// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/testsupport/bindingset"
	"github.com/PRO-Robotech/kaname/internal/testsupport/registrationscene"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

type protectedRunnerFixture struct {
	r        protocolRig
	scene    registrationscene.Scene
	ctx      context.Context
	runner   *kanamepg.ResourceDecisionRunner
	seatPool *pgxpool.Pool
	input    kaname.ResourceDecisionIntent
	actorRef string
}

func newProtectedRunnerFixture(t *testing.T, clusterAdmin bool) protectedRunnerFixture {
	t.Helper()
	r, setup := writerProtocolRigBeforePreparation(t)
	scene := registrationscene.Seed(t, r.ctx, r.admin)
	roster, err := moduleidentity.Parse([]string{"modules/kacho-vpc=module-writer"})
	require.NoError(t, err)
	actor := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(authzguard.ServiceAccountIDForService("vpc"))}
	var ownerID string
	require.NoError(t, r.admin.QueryRow(r.ctx, "SELECT owner_user_id FROM kaname.accounts WHERE id=$1", scene.Account).Scan(&ownerID))

	// Seed the project/account pointers and the independent, canonical holder
	// of the folded cluster grant before activating FULL.
	owner, err := setup.Writer(r.ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(owner)
	_, err = owner.ServiceAccountsW().Insert(r.ctx, domain.ServiceAccount{
		ID: domain.ServiceAccountID(actor.ID), AccountID: domain.AccountID(r.a), Name: "kacho-vpc",
	})
	require.NoError(t, err)
	project := domain.Project{ID: domain.ProjectID(scene.Project), AccountID: domain.AccountID(scene.Account)}
	account := domain.Account{ID: domain.AccountID(scene.Account), OwnerUserID: domain.UserID(ownerID)}
	var structural []service.RelationTuple
	for _, f := range append(project.StructuralFacts(), account.StructuralFacts()...) {
		structural = append(structural, service.RelationTuple{User: f.User, Relation: f.Relation, Object: f.Object})
	}
	require.NoError(t, owner.EmitFGARelationWrite(r.ctx, structural))
	require.NoError(t, owner.Commit(r.ctx))

	actorRef := domain.FGASubjectRef(string(actor.Type), string(actor.ID))
	if clusterAdmin {
		tx, err := r.admin.Begin(r.ctx)
		require.NoError(t, err)
		lifecycleRollback(t, tx)
		_, created, err := kanamepg.NewClusterAdminGrantWriter(r.admin).Grant(r.ctx, tx, domain.GrantSubjectTypeServiceAccount, actor.ID, ownerID)
		require.NoError(t, err)
		require.True(t, created)
		require.NoError(t, kanamepg.NewFGAOutboxEmitter().EmitWriteTx(r.ctx, tx, []service.RelationTuple{
			{User: actorRef, Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID},
		}))
		require.NoError(t, tx.Commit(r.ctx))
	}
	require.NoError(t, seed.ApplyRegistrationAccountWriters(r.ctx, kanamepg.NewRegistrationAccountWriterStore(r.admin), roster,
		seed.RegistrationWriterPlan{Assignments: []domain.RegistrationAccountWriter{{AssignmentID: "protected-runner", AccountID: scene.Account, Module: "vpc"}}}))

	definition, err := setup.AddAccessLabelValues(r.ctx, kanamepg.AccessLabelDeclaration{
		Account: scene.Account, Project: scene.Project, Module: "vpc", Resource: "network", Key: "team", Values: []string{"protected"},
	})
	require.NoError(t, err)
	applyBinding := seedMetadataActualApplyForSubject(t, r, actor, domain.ScopeAnchor{Type: "project", ID: scene.Project},
		"protected_runner_apply", nil, definition.ID)

	// This role selects only networks with the exact protected label. The
	// real Grant decision must cover the resulting NEW effect for the user.
	reader := domain.Role{
		ID: domain.RoleID(ids.NewID(domain.PrefixRole)), ProjectID: project.ID, Name: "protected_runner_reader",
		Rules: domain.Rules{{Module: "vpc", Resources: []string{"network"}, Verbs: []string{"get"}, MatchAccessLabels: map[string]string{"team": "protected"}}},
	}
	reader.Permissions, err = domain.CompileRules(reader.Rules)
	require.NoError(t, err)
	projection, err := r.bundle.Projection(reader)
	require.NoError(t, err)
	writer, err := setup.Writer(r.ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(writer)
	_, err = writer.RolesW().Insert(r.ctx, reader)
	require.NoError(t, err)
	require.NoError(t, writer.RolesW().ReplaceRuleSelectors(r.ctx, reader.ID, projection.Selectors))
	require.NoError(t, writer.RolesW().ReplaceRoleVerbs(r.ctx, reader.ID, projection.Verbs))
	require.NoError(t, writer.RolesW().ReplaceRuleRefs(r.ctx, reader.ID, domain.RuleRefsOf(reader.Rules)))
	recipient := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(ownerID)}
	_, err = bindingset.Insert(r.ctx, writer.AccessBindingsW(), domain.AccessBinding{
		ID: domain.AccessBindingID(ids.NewID(domain.PrefixAccessBinding)), RoleID: reader.ID, ResourceType: "project", ResourceID: scene.Project,
		Scope: domain.ScopeProject, SubjectType: recipient.Type, SubjectID: recipient.ID, Subjects: []domain.Subject{recipient},
		Status: domain.AccessBindingStatusActive, Target: domain.AccessTarget{AllInScope: true},
	})
	require.NoError(t, err)
	require.NoError(t, writer.Commit(r.ctx))

	require.NoError(t, setup.PrepareAuthorityBundle(r.ctx, r.bundle))
	shared, _ := fullContractActivate(t, r)
	pool, seat, _ := roleActorFiniteLogin(t, r)
	enrolled := kanamepg.New(pool, nil)
	contract, err := kanamepg.NewFullWriterContract(r.ctx, enrolled, r.bundle)
	require.NoError(t, err)
	enrolled, err = enrolled.WithFullWriterContract(contract)
	require.NoError(t, err)
	role, err := kanamepg.NewRolePolicyWriters(r.ctx, shared, enrolled, r.bundle)
	require.NoError(t, err)
	var login string
	var writable bool
	require.NoError(t, pool.QueryRow(r.ctx, `SELECT session_user::text,
	has_column_privilege(session_user,'kaname.resource_mirror','access_labels','INSERT')
	OR has_table_privilege(session_user,'kaname.object_project_binding','INSERT')`).Scan(&login, &writable))
	require.Equal(t, seat, login)
	require.NotEqual(t, r.role, login)
	require.False(t, writable)

	gate := authzguard.NewRelationWriteGate(delegationNativeDoor{r}).WithModuleRoster(roster)
	ordinary, err := kanamepg.NewResourceDecisionRunner(r.ctx, shared, r.bundle, gate)
	require.NoError(t, err)
	require.False(t, ordinary.CanRegisterInitialAccessLabels())
	runner, err := ordinary.WithInstalledFirstRegistration(r.ctx, role)
	require.NoError(t, err)
	require.True(t, runner.CanRegisterInitialAccessLabels())
	ctx := grpcsrv.WithCertIdentityIn(r.ctx, grpcsrv.NewTrustDomain("kacho.cloud"), "spiffe://kacho.cloud/ns/modules/sa/kacho-vpc", true)
	require.NoError(t, gate.AuthorizeAccount(ctx, scene.Account))

	// Check the enrolled fixture's persisted Apply coordinate and both the
	// canonical and folded cluster authority independently of the runner.
	_, caps, err := domain.SplitGrantCapabilityRules(domain.Rules{accessRoleApply(definition.ID)})
	require.NoError(t, err)
	require.Len(t, caps, 1)
	var exactApply, canonicalGrant, foldedGrant bool
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM kaname.access_bindings b
		JOIN kaname.access_binding_subjects s ON s.binding_id=b.id
		JOIN kaname.authority_role_access_label_rule cap ON cap.role_id=b.role_id
		WHERE b.id=$1 AND b.status='ACTIVE' AND b.expires_at IS NULL AND b.grant_capability_version=1
		  AND b.resource_type='project' AND b.resource_id=$2 AND s.subject_type='service_account' AND s.subject_id=$3
		  AND cap.rule_fp=$4 AND cap.definition_id=$5::uuid),
		EXISTS (SELECT 1 FROM kaname.cluster_admin_grants WHERE cluster_id=$6
		  AND subject_type='service_account' AND subject_id=$3 AND granted_until IS NULL),
		EXISTS (SELECT 1 FROM kaname.relation_fact WHERE object_type='cluster' AND object_id=$6
		  AND relation='system_admin' AND subject=$7)`,
		applyBinding, scene.Project, actor.ID, caps[0].RuleFP, definition.ID, domain.ClusterSingletonID, actorRef).
		Scan(&exactApply, &canonicalGrant, &foldedGrant))
	require.True(t, exactApply)
	require.Equal(t, clusterAdmin, canonicalGrant)
	require.Equal(t, clusterAdmin, foldedGrant)

	version := time.Now().UTC().Truncate(time.Microsecond)
	const id = "protected-product-network"
	input := kaname.ResourceDecisionIntent{
		Action: kaname.ResourceDecisionRegister,
		Tuple:  outboxtypes.RelationTuple{User: "project:" + scene.Project, Relation: "project", Object: "vpc_network:" + id},
		Mirror: outboxtypes.ResourceMirrorRow{
			ObjectType: "vpc_network", ObjectID: id, ParentAccountID: scene.Account, ParentProjectID: scene.Project,
			ParentChain: scene.ProjectChain(), SourceVersion: version, Labels: map[string]string{"team": "ordinary", "env": "development"},
		},
		InitialAccessLabels: domain.Labels{"team": "protected"},
	}
	return protectedRunnerFixture{r: r, scene: scene, ctx: ctx, runner: runner, seatPool: pool, input: input, actorRef: actorRef}
}

func TestResourceFirstRegistrationProtectedRunner(t *testing.T) {
	f := newProtectedRunnerFixture(t, true)
	result, err := f.runner.RunResourceDecision(f.ctx, f.input)
	require.NoError(t, err)
	require.Equal(t, kaname.ResourceDecisionResult{CatalogType: "vpc.network", Changed: true}, result)
	assertProtectedRunnerWrites(t, f.r, f.scene, f.input, f.actorRef)

	t.Run("existing mirror cannot consume a second initial grant", func(t *testing.T) {
		before := resourcePublicSnapshot(t, f.r)
		replay := f.input.Snapshot()
		replay.Mirror.SourceVersion = f.input.Mirror.SourceVersion.Add(time.Second)
		replay.Mirror.Labels["team"] = "replay"
		result, err := f.runner.RunResourceDecision(f.ctx, replay)
		require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
		require.Zero(t, result)
		require.Equal(t, before, resourcePublicSnapshot(t, f.r))
		assertProtectedRunnerWrites(t, f.r, f.scene, f.input, f.actorRef)
	})

	t.Run("linked runtime privilege revoked", func(t *testing.T) {
		quoted := pgx.Identifier{f.r.role}.Sanitize()
		var canRead bool
		const privilege = `SELECT has_table_privilege($1, 'kaname.object_project_binding', 'SELECT')`
		require.NoError(t, f.r.admin.QueryRow(f.ctx, privilege, f.r.role).Scan(&canRead))
		require.True(t, canRead)
		_, err := f.r.admin.Exec(f.ctx, "REVOKE SELECT ON TABLE kaname.object_project_binding FROM "+quoted)
		require.NoError(t, err)
		t.Cleanup(func() {
			_, err := f.r.admin.Exec(f.r.ctx, "GRANT SELECT ON TABLE kaname.object_project_binding TO "+quoted)
			require.NoError(t, err)
		})
		require.NoError(t, f.r.admin.QueryRow(f.ctx, privilege, f.r.role).Scan(&canRead))
		require.False(t, canRead)
		twin := f.input.Snapshot()
		twin.Mirror.ObjectID += "-denied"
		twin.Tuple.Object = "vpc_network:" + twin.Mirror.ObjectID
		before := resourcePublicSnapshot(t, f.r)
		result, err := f.runner.RunResourceDecision(f.ctx, twin)
		var denied *pgconn.PgError
		require.ErrorAs(t, err, &denied)
		require.Equal(t, "42501", denied.Code)
		require.Zero(t, result)
		require.Equal(t, before, resourcePublicSnapshot(t, f.r))
		var binding int
		require.NoError(t, f.r.admin.QueryRow(f.ctx, "SELECT count(*) FROM kaname.object_project_binding WHERE object_type='vpc_network' AND object_id=$1", twin.Mirror.ObjectID).Scan(&binding))
		require.Zero(t, binding)
	})
}

func TestResourceFirstRegistrationProtectedRunnerRequiresGrant(t *testing.T) {
	f := newProtectedRunnerFixture(t, false)
	before := resourcePublicSnapshot(t, f.r)
	result, err := f.runner.RunResourceDecision(f.ctx, f.input)
	require.ErrorIs(t, err, iamerr.ErrPermissionDenied)
	var attempt interface{ Unwrap() []error }
	require.ErrorAs(t, err, &attempt)
	causes := attempt.Unwrap()
	require.Len(t, causes, 1, "successful rollback adds no cleanup error")
	require.ErrorContains(t, causes[0], "Grant authority denied")
	authorityWaitReleased(t, f.seatPool)
	require.Zero(t, result)
	require.Equal(t, before, resourcePublicSnapshot(t, f.r))
	var bindings int
	require.NoError(t, f.r.admin.QueryRow(f.ctx, `SELECT count(*) FROM kaname.object_project_binding
		WHERE object_type=$1 AND object_id=$2`, f.input.Mirror.ObjectType, f.input.Mirror.ObjectID).Scan(&bindings))
	require.Zero(t, bindings)
}

// Read the committed tables from the independent fixture owner connection.
// The arrays make duplicate, missing and wrong-kind effects visible.
func assertProtectedRunnerWrites(t *testing.T, r protocolRig, scene registrationscene.Scene, in kaname.ResourceDecisionIntent, actor string) {
	t.Helper()
	var got []byte
	err := r.admin.QueryRow(r.ctx, `SELECT jsonb_build_object(
	'mirror',(SELECT jsonb_agg(jsonb_build_array(labels,access_labels,parent_project_id,parent_account_id,source_version=$2::timestamptz))
		FROM kaname.resource_mirror WHERE object_type='vpc.network' AND object_id=$1),
	'edges',(SELECT jsonb_agg(jsonb_build_array(depth,parent_type,parent_id,source_version=$2) ORDER BY depth)
		FROM kaname.resource_parent_edge WHERE object_type='vpc_network' AND object_id=$1),
	'scopes',(SELECT jsonb_agg(jsonb_build_array(project_id,account_id))
		FROM kaname.resource_registration_scope WHERE object_type='vpc_network' AND object_id=$1),
	'facts',(SELECT jsonb_agg(jsonb_build_array(relation,subject,source_version=$2,condition_name,condition_params))
		FROM kaname.relation_fact WHERE object_type='vpc_network' AND object_id=$1),
	'journal',(SELECT jsonb_agg(jsonb_build_array(event_type,payload->>'relation',payload->>'user',(payload->>'source_version')::timestamptz=$2))
		FROM kaname.fga_outbox WHERE payload->>'object'='vpc_network:'||$1),
	'audit',(SELECT jsonb_agg(jsonb_build_array(event_type,tenant_account_id,event_payload->>'actor',event_payload->>'outcome',
		event_payload->>'subject',event_payload->>'relation',event_payload->'parent_chain',event_payload->>'source_version'))
		FROM kaname.audit_outbox WHERE event_payload#>>'{object,id}'=$1 AND event_payload#>>'{object,type}'='vpc.network'),
	'reconcile',(SELECT jsonb_agg(jsonb_build_array(event_type,attempt_count,sent_at)) FROM kaname.resource_reconcile_outbox
		WHERE object_type='vpc.network' AND object_id=$1))`, in.Mirror.ObjectID, in.Mirror.SourceVersion).Scan(&got)
	require.NoError(t, err)
	want, err := json.Marshal(map[string]any{
		"mirror":    [][]any{{in.Mirror.Labels, in.InitialAccessLabels, scene.Project, scene.Account, true}},
		"edges":     [][]any{{1, "project", scene.Project, true}, {2, "account", scene.Account, true}},
		"scopes":    [][]string{{scene.Project, scene.Account}},
		"facts":     [][]any{{in.Tuple.Relation, in.Tuple.User, true, "", map[string]string{}}},
		"journal":   [][]any{{"fga.tuple.write", in.Tuple.Relation, in.Tuple.User, true}},
		"audit":     [][]any{{"iam.resource_registration.registered", scene.Account, actor, "registered", in.Tuple.User, in.Tuple.Relation, scene.ProjectChain(), in.Mirror.SourceVersion.Format(time.RFC3339Nano)}},
		"reconcile": [][]any{{"mirror.upsert", 0, nil}},
	})
	require.NoError(t, err)
	require.JSONEq(t, string(want), string(got))
}
