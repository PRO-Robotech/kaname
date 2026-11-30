// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/resource_mirror"
	"github.com/PRO-Robotech/kaname/internal/testsupport/registrationscene"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func TestGen1UnregisterRoleWithdrawalReceipt(t *testing.T) {
	r := writerProtocolRig(t)
	ctx := r.ctx
	scene := registrationscene.Seed(t, ctx, r.admin)
	const resourceType, removed, retained = "vpc.network", "withdraw_role_removed", "withdraw_role_retained"
	version := time.Now().UTC().Truncate(time.Microsecond)
	mirror := resource_mirror.Row{ObjectType: resourceType, ObjectID: removed,
		ParentProjectID: scene.Project, ParentAccountID: scene.Account, ParentChain: scene.ProjectChain(), SourceVersion: version}
	setup, err := r.admin.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = setup.Rollback(ctx) }()
	applied, err := resource_mirror.UpsertTx(ctx, setup, mirror)
	require.NoError(t, err)
	require.True(t, applied.Applied)
	sibling := mirror
	sibling.ObjectType = "vpc.address"
	applied, err = resource_mirror.UpsertTx(ctx, setup, sibling)
	require.NoError(t, err)
	require.True(t, applied.Applied)
	_, err = setup.Exec(ctx, `INSERT INTO kaname.resource_registration_scope(object_type,object_id,project_id,account_id)
 VALUES('vpc_network',$1,$2,$3), ('vpc_address',$1,$2,$3)`, removed, scene.Project, scene.Account)
	require.NoError(t, err)
	require.NoError(t, kanamepg.NewFGAOutboxEmitter().EmitWriteTx(ctx, setup, []outboxtypes.RelationTuple{
		{User: "project:" + scene.Project, Relation: "project", Object: "vpc_network:" + removed},
	}))
	require.NoError(t, setup.Commit(ctx))

	var halves catalog.Halves
	require.NoError(t, json.Unmarshal(r.bundle.CanonicalCatalog(), &halves))
	facts, err := catalog.NewFacts(halves)
	require.NoError(t, err)
	rules := domain.Rules{{Module: "vpc", Resources: []string{"network", "address"},
		Verbs: []string{"get"}, ResourceNames: []string{removed, retained}}}
	projection, err := facts.ProjectGrantRules(rules, domain.TenantPolicy())
	require.NoError(t, err)
	writer, err := lifecycleOwner(r).Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = writer.Rollback(ctx) }()
	role, err := writer.RolesW().Insert(ctx, domain.Role{
		ID: domain.RoleID(ids.NewID("rol")), ProjectID: domain.ProjectID(scene.Project),
		Name: "gen1_resource_role_withdrawal", Rules: rules, Permissions: projection.Permissions,
	})
	require.NoError(t, err)
	require.NoError(t, writer.RolesW().ReplaceRuleSelectors(ctx, role.ID, projection.Selectors))
	require.NoError(t, writer.RolesW().ReplaceRoleVerbs(ctx, role.ID, projection.Verbs))
	require.NoError(t, writer.RolesW().ReplaceRuleRefs(ctx, role.ID, domain.RuleRefsOf(rules)))
	unrelatedRules := domain.Rules{{Module: "vpc", Resources: []string{"network"}, Verbs: []string{"get"}, ResourceNames: []string{retained}}}
	unrelatedProjection, err := facts.ProjectGrantRules(unrelatedRules, domain.TenantPolicy())
	require.NoError(t, err)
	unrelated, err := writer.RolesW().Insert(ctx, domain.Role{ID: domain.RoleID(ids.NewID("rol")), ProjectID: domain.ProjectID(scene.Project),
		Name: "gen1_unrelated_role", Rules: unrelatedRules, Permissions: unrelatedProjection.Permissions})
	require.NoError(t, err)
	require.NoError(t, writer.RolesW().ReplaceRuleSelectors(ctx, unrelated.ID, unrelatedProjection.Selectors))
	require.NoError(t, writer.RolesW().ReplaceRoleVerbs(ctx, unrelated.ID, unrelatedProjection.Verbs))
	require.NoError(t, writer.RolesW().ReplaceRuleRefs(ctx, unrelated.ID, domain.RuleRefsOf(unrelatedRules)))
	_, err = writer.ServiceAccountsW().Insert(ctx, domain.ServiceAccount{
		ID:        domain.ServiceAccountID(authzguard.ServiceAccountIDForService("vpc")),
		AccountID: domain.AccountID(r.a), Name: "kacho-vpc",
	})
	require.NoError(t, err)
	require.NoError(t, writer.Commit(ctx))
	roster, err := moduleidentity.Parse([]string{"modules/kacho-vpc=module-writer"})
	require.NoError(t, err)
	require.NoError(t, seed.ApplyRegistrationAccountWriters(ctx, kanamepg.NewRegistrationAccountWriterStore(r.admin), roster,
		seed.RegistrationWriterPlan{Assignments: []domain.RegistrationAccountWriter{{
			AssignmentID: "gen1-role-withdrawal-vpc", AccountID: scene.Account, Module: "vpc",
		}}}))
	installGen1ResourceRoleReceipts(t, r)

	moduleCtx := grpcsrv.WithCertIdentityIn(ctx, grpcsrv.NewTrustDomain("kacho.cloud"), "spiffe://kacho.cloud/ns/modules/sa/kacho-vpc", true)
	gate := authzguard.NewRelationWriteGate(delegationNativeDoor{r}).WithModuleRoster(roster)
	require.NoError(t, gate.AuthorizeAccount(moduleCtx, scene.Account))
	runner, err := kanamepg.NewResourceDecisionRunner(ctx, r.repo, r.bundle, gate)
	require.NoError(t, err)
	intent := kaname.ResourceDecisionIntent{
		Action: kaname.ResourceDecisionUnregister,
		Tuple:  outboxtypes.RelationTuple{User: "project:" + scene.Project, Relation: "project", Object: "vpc_network:" + removed},
		Mirror: outboxtypes.ResourceMirrorRow{ObjectType: "vpc_network", ObjectID: removed, SourceVersion: version},
	}

	// This bridge belongs to the test database. Production exposes no routine
	// to read the proof or accept an asserted physical deletion from SQL callers.
	login := pgx.Identifier{r.role}.Sanitize()
	_, err = r.admin.Exec(ctx, `CREATE SCHEMA unregister_role_probe;
GRANT USAGE ON SCHEMA unregister_role_probe TO `+login+`;
CREATE FUNCTION unregister_role_probe.candidate(text,text,text) RETURNS jsonb
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $probe$
    SELECT kaname._authority_unregister_role_candidate_v1($1,$2,$3);
$probe$;
REVOKE ALL ON FUNCTION unregister_role_probe.candidate(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION unregister_role_probe.candidate(text,text,text) TO `+login)
	require.NoError(t, err)

	participant, err := kanamepg.NewResourceObjectParticipant(ctx, r.repo, r.bundle)
	require.NoError(t, err)
	beginner, err := participant.RegistrationTxBeginner(r.runtime)
	require.NoError(t, err)
	begin := func(t *testing.T) pgx.Tx {
		t.Helper()
		tx, err := beginner.Begin(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = tx.Rollback(ctx) })
		return tx.(pgx.Tx)
	}
	denied := func(t *testing.T, err error, why string) {
		t.Helper()
		var pgFailure *pgconn.PgError
		require.ErrorAs(t, err, &pgFailure)
		require.Equal(t, "42501", pgFailure.Code)
		require.Contains(t, pgFailure.Message, why)
	}
	probe := func(tx pgx.Tx, typ, object, roleID string) error {
		var proposal json.RawMessage
		return tx.QueryRow(ctx, `SELECT unregister_role_probe.candidate($1,$2,$3)`, typ, object, roleID).Scan(&proposal)
	}

	t.Run("ordinary login has no proof facade", func(t *testing.T) {
		tx := begin(t)
		_, err := tx.Exec(ctx, `SELECT kaname._authority_unregister_role_candidate_v1($1,$2,$3)`, resourceType, removed, role.ID)
		denied(t, err, "permission denied")
	})
	var beforeRole, beforeOther string
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT to_jsonb(r)::text FROM kaname.roles r WHERE id=$1`, role.ID).Scan(&beforeRole))
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT to_jsonb(r)::text FROM kaname.roles r WHERE id=$1`, unrelated.ID).Scan(&beforeOther))

	requireStoredMirror := func(t *testing.T) {
		t.Helper()
		var project, account, roleImage, otherImage string
		var saved time.Time
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT parent_project_id,parent_account_id,source_version
 FROM kaname.resource_mirror WHERE object_type=$1 AND object_id=$2`, resourceType, removed).Scan(&project, &account, &saved))
		require.Equal(t, scene.Project, project)
		require.Equal(t, scene.Account, account)
		require.True(t, saved.Equal(version))
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT to_jsonb(r)::text FROM kaname.roles r WHERE id=$1`, role.ID).Scan(&roleImage))
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT to_jsonb(r)::text FROM kaname.roles r WHERE id=$1`, unrelated.ID).Scan(&otherImage))
		require.JSONEq(t, beforeRole, roleImage)
		require.JSONEq(t, beforeOther, otherImage)
	}

	t.Run("signed stale tombstone leaves both roles and mirror unchanged", func(t *testing.T) {
		stale := intent
		stale.Mirror.SourceVersion = version.Add(-time.Second)
		result, err := runner.RunResourceDecision(moduleCtx, stale)
		resourcePublicRequireNoError(t, err)
		require.False(t, result.Changed)
		requireStoredMirror(t)
		tx := begin(t)
		denied(t, probe(tx, resourceType, removed, string(role.ID)), "lacks a physical receipt")
	})
	t.Run("a typed participant cannot substitute a raw deletion", func(t *testing.T) {
		tx := begin(t)
		_, err := resource_mirror.DeleteTx(ctx, tx, resourceType, removed, version)
		denied(t, err, "requires a signed write program")
	})
	t.Run("a typed participant cannot substitute a replacement", func(t *testing.T) {
		tx := begin(t)
		replacement := mirror
		replacement.SourceVersion = version.Add(time.Second)
		_, err := resource_mirror.UpsertTx(ctx, tx, replacement)
		denied(t, err, "requires a signed write program")
	})

	t.Run("application temporary table cannot mint evidence", func(t *testing.T) {
		tx := begin(t)
		_, err := tx.Exec(ctx, `CREATE TEMP TABLE pg_temp.kaname_unregister_role_receipts (deleted jsonb) ON COMMIT DROP`)
		require.NoError(t, err)
		denied(t, probe(tx, resourceType, removed, string(role.ID)), "untrusted Gen1 registration withdrawal storage")
	})
	t.Run("missing ordered physical evidence rolls back the signed withdrawal", func(t *testing.T) {
		installReceiptLossProbe(t, r)
		_, err := r.admin.Exec(ctx, `CREATE TRIGGER zz_test_forget_unregister_role_receipt
 AFTER DELETE ON kaname.resource_mirror FOR EACH ROW EXECUTE FUNCTION kaname.test_forget_unregister_role_receipt()`)
		require.NoError(t, err)
		defer func() {
			_, err = r.admin.Exec(ctx, `DROP TRIGGER zz_test_forget_unregister_role_receipt ON kaname.resource_mirror`)
			require.NoError(t, err)
		}()
		_, err = runner.RunResourceDecision(moduleCtx, intent)
		require.Error(t, err)
		require.Contains(t, resourcePublicErrorDetails(err), "lacks matching earlier mirror DELETE")
		requireStoredMirror(t)
	})

	t.Run("raw write cannot change the retained role metadata", func(t *testing.T) {
		tx := begin(t)
		_, err := tx.Exec(ctx, `UPDATE kaname.roles SET description='arbitrary' WHERE id=$1`, role.ID)
		denied(t, err, "Gen1 role write requires the enrolled command")
	})

	t.Run("different signed writer does not mint a receipt", func(t *testing.T) {
		tx, err := r.runtime.Begin(ctx)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback(ctx) }()
		r.enter(t, tx, kaname.AuthorityWriteIntent{Kind: kaname.AuthorityRole, Bundle: r.bundle,
			Plan: kaname.AuthorityFencePlan{Mode: kaname.AuthorityFenceGlobal}}, "participant")
		denied(t, probe(tx, resourceType, removed, string(role.ID)), "lacks a physical receipt")
	})
	t.Run("signed withdrawal narrows only the matching type and role", func(t *testing.T) {
		result, err := runner.RunResourceDecision(moduleCtx, intent)
		resourcePublicRequireNoError(t, err)
		require.True(t, result.Changed)
		require.Equal(t, resourceType, result.CatalogType)
		var preservedMetadata, selectorsExact, removedMirror, retainedSibling bool
		var permissions []string
		var selectorCount, roleAudits int
		var otherRole string
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT
 (to_jsonb(r)-ARRAY['rules','permissions','updated_at'])=($5::jsonb-ARRAY['rules','permissions','updated_at']),
 ARRAY(SELECT permission FROM jsonb_array_elements_text(r.permissions) AS entries(permission) ORDER BY permission),
 (SELECT jsonb_object_agg(s.object_types[1],to_jsonb(s.resource_names))=
      jsonb_build_object($2::text,jsonb_build_array($4::text),'vpc.address',jsonb_build_array($3::text,$4::text))
 FROM kaname.role_rule_selectors s WHERE s.role_id=r.id AND s.live),
 (SELECT count(*) FROM kaname.role_rule_selectors s WHERE s.role_id=r.id AND s.live),
 EXISTS(SELECT FROM kaname.resource_mirror WHERE object_type=$2 AND object_id=$3),
 EXISTS(SELECT FROM kaname.resource_mirror WHERE object_type='vpc.address' AND object_id=$3 AND parent_project_id=$7 AND parent_account_id=$8 AND source_version=$9),
 (SELECT to_jsonb(o)::text FROM kaname.roles o WHERE id=$6),
 (SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.role.resource_unregistered_narrowed'
   AND event_payload#>>'{unregistered_resource,id}'=$3 AND event_payload->>'role_id'=$1)
 FROM kaname.roles r WHERE r.id=$1`, role.ID, resourceType, removed, retained, beforeRole, unrelated.ID,
			scene.Project, scene.Account, version).Scan(&preservedMetadata, &permissions, &selectorsExact, &selectorCount,
			&removedMirror, &retainedSibling, &otherRole, &roleAudits))
		require.True(t, preservedMetadata)
		require.True(t, selectorsExact)
		require.Equal(t, 2, selectorCount)
		require.Equal(t, []string{"vpc.address." + removed + ".get", "vpc.address." + retained + ".get", "vpc.network." + retained + ".get"}, permissions)
		require.False(t, removedMirror)
		require.True(t, retainedSibling)
		require.JSONEq(t, beforeOther, otherRole)
		require.Equal(t, 1, roleAudits)
	})
	authorityWaitReleased(t, r.runtime)

}
