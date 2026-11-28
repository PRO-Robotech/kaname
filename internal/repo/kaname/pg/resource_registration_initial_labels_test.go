// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
)

func initialRegistrationCaptureFixture(t *testing.T) *resourceRegistrationPreparation {
	t.Helper()
	parents, _, module, intent := resourceRegistrationPrepareFixture(t)
	const project, account = "prj-next------------", "acc-next------------"
	parentCaptureObject(t, parents, "object", "key", "", domain.WritePolicy{
		Pointers: []domain.ParentPointer{{Name: "project", Type: "project"}},
	})
	parentCaptureProject(t, parents, project, account)
	parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourceMirror, typ: "example.object", id: "key"})
	intent.Tuple.User, intent.Tuple.Relation = "project:"+project, "project"
	intent.Mirror.ParentProjectID = project
	intent.Mirror.ParentChain = domain.ProjectHierarchy(project, account).Links
	intent.Mirror.Labels = map[string]string{"team": "ordinary"}
	intent.InitialAccessLabels = domain.Labels{"team": "protected"}
	intent.Mirror.SourceVersion = time.Date(2026, 11, 25, 16, 0, 0, 0, time.UTC)
	p, err := prepareResourceRegistration(context.Background(), parents, module, intent)
	require.NoError(t, err)
	require.Equal(t, account, p.row.ParentAccountID, "данные владельца берутся из канонической строки проекта")

	for _, kind := range []resourceSourceKind{
		resourceSourceDescendantEdges, resourceSourceRegistrationPointers, resourceSourceObjectReceipts,
		resourceSourceObjectPublication, resourceSourceObjectRetirement, resourceSourceFactLedgerHolders,
	} {
		parentCaptureRows(t, parents, resourceSourceKey{kind: kind, typ: "object", id: "key"})
	}
	for _, kind := range []resourceSourceKind{resourceSourceObjectMembers, resourceSourceObjectLedger, resourceSourceBindingsNamingObject, resourceSourceMetadataPolicyReceipt} {
		parentCaptureRows(t, parents, resourceSourceKey{kind: kind, typ: "example.object", id: "key"})
	}
	parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourceIAMObject, typ: "iam.project", id: project},
		map[string]any{"id": project, "account_id": account, "labels": map[string]string{"ordinary-parent": "yes"}})
	parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourceIAMObject, typ: "iam.account", id: account},
		map[string]any{"id": account, "owner_user_id": "usr-owner-----------", "access_labels": map[string]string{"protected-parent": "yes"}})
	parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourceIAMObject, typ: "iam.user", id: "usr-owner-----------"},
		map[string]any{"id": "usr-owner-----------"})
	parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourcePointerFacts, typ: "project", id: project},
		map[string]any{"object_type": "project", "object_id": project, "relation": "account", "subject": "account:" + account,
			"condition_name": "", "condition_params": map[string]any{}})
	parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourcePointerFacts, typ: "account", id: account},
		map[string]any{"object_type": "account", "object_id": account, "relation": "cluster", "subject": "cluster:" + domain.ClusterSingletonID,
			"condition_name": "", "condition_params": map[string]any{}},
		map[string]any{"object_type": "account", "object_id": account, "relation": "owner", "subject": "user:usr-owner-----------",
			"condition_name": "", "condition_params": map[string]any{}})
	parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourcePointerFacts, typ: "cluster", id: domain.ClusterSingletonID})
	for _, scope := range []domain.ScopeAnchor{{Type: "project", ID: project}, {Type: "account", ID: account}, {Type: "cluster", ID: domain.ClusterSingletonID}} {
		parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourceFactLedgerHolders, typ: scope.Type, id: scope.ID})
		parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourceRegistrationScopeBindings, typ: scope.Type, id: scope.ID})
		parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourceRegistrationScopeRelations, typ: scope.Type, id: scope.ID})
	}
	for _, scope := range initialRegistrationBindingScopes(project, account) {
		parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourceParentEdges, typ: scope.Type, id: scope.ID})
	}
	parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourceRegistrationCluster, typ: "cluster", id: domain.ClusterSingletonID},
		map[string]string{"id": domain.ClusterSingletonID})
	parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourceRegistrationParents, typ: "project", id: project},
		initialRegistrationTestEdge("project", project, "account", account, 1))
	parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourceRegistrationParents, typ: "account", id: account},
		initialRegistrationTestEdge("account", account, "cluster", domain.ClusterSingletonID, 1))
	parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourceRegistrationParents, typ: "cluster", id: domain.ClusterSingletonID})
	parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourceClusterFactHolders, typ: "cluster", id: domain.ClusterSingletonID})
	parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourceRegistrationOtherClusterBindings, typ: "cluster", id: domain.ClusterSingletonID})
	parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourceRegistrationOtherClusterRelations, typ: "cluster", id: domain.ClusterSingletonID})
	return p
}

func TestInitialRegistrationCaptureUsesAbsentRootAndCanonicalNew(t *testing.T) {
	p := initialRegistrationCaptureFixture(t)
	capture, err := p.captureInitialRegistrationLabels(context.Background())
	require.NoError(t, err)
	require.Same(t, p.parents.source, capture.source)
	require.False(t, capture.source.sealed)
	require.Equal(t, p.row.SourceVersion, capture.sourceVersion)
	require.Equal(t, domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(p.module.actor)}, capture.actor)
	require.Equal(t, domain.ResourceRef{Type: "example.object", ID: "key"}, capture.image.Root)
	require.Equal(t, "prj-next------------", capture.image.New.ParentProjectID)
	require.Equal(t, []string{"acc-next------------"}, capture.image.New.ParentAccountIDs)
	require.Equal(t, map[string]string{"team": "protected"}, capture.image.New.AccessLabels)
	require.Equal(t, map[string]string{"team": "ordinary"}, capture.image.New.Labels)
	require.Len(t, capture.image.Ancestors, 3)
	require.Equal(t, map[string]string{"ordinary-parent": "yes"}, capture.image.Ancestors[0].Object.Labels)
	require.Equal(t, map[string]string{"protected-parent": "yes"}, capture.image.Ancestors[1].Object.AccessLabels)
	require.Equal(t, []authzmodel.EffectHop{
		{From: "object", Pointer: "project", To: "project"},
		{From: "project", Pointer: "account", To: "account"},
		{From: "account", Pointer: "cluster", To: "cluster"},
	}, capture.image.Ancestors[2].Path)
	require.Len(t, capture.ancestors, 3)
	require.Empty(t, capture.bindings)
	require.Equal(t, "account_owner:acc-next------------", capture.accountOwner.SourceID)
	require.Equal(t, domain.Subject{Type: domain.SubjectTypeUser, ID: "usr-owner-----------"}, capture.accountOwner.Recipient)
	p.input.InitialAccessLabels["team"] = "later"
	require.Equal(t, map[string]string{"team": "protected"}, capture.image.New.AccessLabels)
	p.row.Labels["team"] = "mutated"
	require.Equal(t, map[string]string{"team": "ordinary"}, capture.image.New.Labels)
}

func TestInitialRegistrationCaptureRefusesUnconfirmedAccountOwner(t *testing.T) {
	for _, test := range []struct {
		name          string
		subject       string
		params        map[string]any
		omitCondition bool
	}{
		{name: "no folded owner"},
		{name: "different folded owner", subject: "user:usr-other-----------", params: map[string]any{}},
		{name: "condition parameters", subject: "user:usr-owner-----------", params: map[string]any{"role": "owner"}},
		{name: "missing condition name", subject: "user:usr-owner-----------", params: map[string]any{}, omitCondition: true},
		{name: "null condition parameters", subject: "user:usr-owner-----------"},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := initialRegistrationCaptureFixture(t)
			key := resourceSourceKey{kind: resourceSourcePointerFacts, typ: "account", id: "acc-next------------"}
			if test.subject == "" {
				parentCaptureRows(t, p.parents, key)
			} else {
				row := map[string]any{
					"object_type": "account", "object_id": "acc-next------------", "relation": "owner",
					"subject": test.subject, "condition_params": test.params,
				}
				if !test.omitCondition {
					row["condition_name"] = ""
				}
				parentCaptureRows(t, p.parents, key, row)
			}
			capture, err := p.captureInitialRegistrationLabels(context.Background())
			require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
			require.Nil(t, capture)
		})
	}
	t.Run("missing canonical user", func(t *testing.T) {
		p := initialRegistrationCaptureFixture(t)
		parentCaptureRows(t, p.parents, resourceSourceKey{kind: resourceSourceIAMObject, typ: "iam.user", id: "usr-owner-----------"})
		capture, err := p.captureInitialRegistrationLabels(context.Background())
		require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
		require.Nil(t, capture)
	})
}

func TestInitialRegistrationCaptureKeepsAuthoredBindingWithoutSelectorRow(t *testing.T) {
	p := initialRegistrationCaptureFixture(t)
	parents := p.parents
	const bindingID, roleID = "acb-initial---------", "rol-initial---------"
	expires := time.Date(2026, 11, 26, 16, 0, 0, 0, time.UTC)
	rules := domain.Rules{{Module: "example", Resources: []string{"object"}, Verbs: []string{"get"}, MatchAccessLabels: map[string]string{"team": "protected"}}}
	rulesJSON, err := domain.EncodeRules(rules)
	require.NoError(t, err)
	bindingRow := map[string]any{"id": bindingID, "role_id": roleID, "scope": int(domain.ScopeProject),
		"resource_type": "project", "resource_id": "prj-next------------", "status": "PENDING", "expires_at": expires,
		"grant_capability_version": 1, "labels": map[string]string{}, "target": map[string]bool{"allInScope": true}}
	parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourceRegistrationScopeBindings, typ: "project", id: "prj-next------------"},
		bindingRow, map[string]any{"id": "acb-revoked---------", "scope": int(domain.ScopeProject), "resource_type": "project",
			"resource_id": "prj-next------------", "status": "REVOKED", "target": map[string]bool{"allInScope": true}})
	parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourceBinding, typ: "binding", id: bindingID}, bindingRow)
	parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourceBindingSubjects, typ: "binding", id: bindingID},
		map[string]any{"binding_id": bindingID, "subject_type": "user", "subject_id": "usr-first-----------", "ordinal": 0},
		map[string]any{"binding_id": bindingID, "subject_type": "user", "subject_id": "usr-second----------", "ordinal": 1})
	parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourceRole, typ: "role", id: roleID},
		map[string]any{"id": roleID, "project_id": "prj-next------------", "rules": json.RawMessage(rulesJSON),
			"permissions": []string{}, "labels": map[string]string{}, "live": true})
	for _, kind := range []resourceSourceKind{resourceSourceRoleSelectors, resourceSourceRoleVerbs} {
		parentCaptureRows(t, parents, resourceSourceKey{kind: kind, typ: "role", id: roleID})
	}
	parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourceRolePendingVerbs, typ: "role", id: roleID}, map[string]any{"role_id": roleID})

	// The uncached create_binding and bind_role predicates return no rows.
	tx := &resourceSourceTx{conn: parents.source.conn}
	parents.tx, parents.source.stageTX = tx, tx
	capture, err := p.captureInitialRegistrationLabels(context.Background())
	require.NoError(t, err)
	require.Len(t, tx.limits, 2)
	for _, kind := range []resourceSourceKind{resourceSourceRoleCreateRules, resourceSourceRoleBindRules} {
		key := resourceSourceKey{kind: kind, typ: "role", id: roleID}
		require.Contains(t, capture.source.entries, key)
		require.Empty(t, capture.source.entries[key])
	}
	require.Equal(t, []int{2, 0, 0, 0}, capture.counts)
	require.Equal(t, []string{bindingID}, capture.scopeIDs)
	require.Len(t, capture.bindings, 1)
	got := capture.bindings[0]
	require.Equal(t, bindingID, got.binding.SourceID)
	require.Equal(t, []domain.Subject{{Type: domain.SubjectTypeUser, ID: "usr-first-----------"}, {Type: domain.SubjectTypeUser, ID: "usr-second----------"}}, got.binding.Subjects)
	require.Equal(t, 1, got.binding.CapabilityVersion)
	require.Equal(t, rules[0].MatchAccessLabels, got.authoredRules[0].MatchAccessLabels)
	require.True(t, got.pending)
	require.True(t, got.projectionPending)
	require.Equal(t, &expires, got.expiresAt)
}

func TestInitialRegistrationCaptureReadsLedgerOnlyRoleChildren(t *testing.T) {
	p := initialRegistrationCaptureFixture(t)
	parents := p.parents
	const roleID, bindingID = "rol-ledger----------", "acb-ledger----------"
	parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourceFactLedgerHolders, typ: "account", id: "acc-next------------"},
		map[string]any{"binding_id": bindingID, "source": "binding", "object": "account:acc-next------------", "relation": "viewer", "fga_user": "user:usr-reader"})
	parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourceBinding, typ: "binding", id: bindingID},
		map[string]any{"id": bindingID, "role_id": roleID, "status": "REVOKED", "revoked_at": time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC),
			"scope": int(domain.ScopeProject), "resource_type": "project", "resource_id": "prj-other-----------",
			"target": map[string]bool{"allInScope": true}, "subject_type": "user", "subject_id": "usr-reader"})
	parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourceBindingSubjects, typ: "binding", id: bindingID},
		map[string]any{"binding_id": bindingID, "subject_type": "user", "subject_id": "usr-reader", "ordinal": 0,
			"resource_type": "project", "resource_id": "prj-other-----------"})
	parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourceRole, typ: "role", id: roleID},
		map[string]any{"id": roleID, "live": true, "rules": []string{}, "permissions": []string{}, "labels": map[string]string{}})
	parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourceRoleSelectors, typ: "role", id: roleID})
	for _, kind := range []resourceSourceKind{resourceSourceRoleVerbs, resourceSourceRoleCreateRules, resourceSourceRolePendingVerbs} {
		parentCaptureRows(t, parents, resourceSourceKey{kind: kind, typ: "role", id: roleID})
	}
	const payload = `{"role_id":"rol-ledger----------","rule_fp":"d44c4686643f98547de949fab00aa44dc9f05d8a16885b426236199855ffc75c","bound_role_id":"rol-target"}`
	row := resourceSourceRow{state: `["52","(0,4)",` + payload + `]`, value: json.RawMessage(payload)}
	tx := &resourceSourceTx{conn: parents.source.conn, rows: []resourceSourceRow{row}}
	parents.tx, parents.source.stageTX = tx, tx

	capture, err := p.captureInitialRegistrationLabels(t.Context())
	require.NoError(t, err)
	require.Empty(t, capture.bindings)
	require.Equal(t, []domain.RoleID{roleID}, capture.projectionRoleIDs())
	require.Len(t, tx.limits, 1)
	key := resourceSourceKey{kind: resourceSourceRoleBindRules, typ: "role", id: roleID}
	require.Equal(t, []resourceSourceRow{row}, capture.source.entries[key])
}

func TestInitialRegistrationCaptureRefusesOldSourcesAndUnprovenScope(t *testing.T) {
	for _, kind := range []resourceSourceKind{resourceSourceMirror, resourceSourceRegistrationScopes,
		resourceSourceObjectReceipts, resourceSourceObjectRetirement, resourceSourcePointerFacts, resourceSourceDescendantEdges,
		resourceSourceObjectLedger} {
		p := initialRegistrationCaptureFixture(t)
		typ := "object"
		if kind == resourceSourceMirror || kind == resourceSourceObjectLedger {
			typ = "example.object"
		}
		parentCaptureRows(t, p.parents, resourceSourceKey{kind: kind, typ: typ, id: "key"}, map[string]string{"old": "source"})
		capture, err := p.captureInitialRegistrationLabels(context.Background())
		require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed, "прошлая регистрация, даже без зеркала, не является пустым OLD")
		require.Nil(t, capture)
	}
	for _, mutate := range []func(*resourceRegistrationPreparation){
		func(p *resourceRegistrationPreparation) { p.row.SourceVersion = time.Time{} },
		func(p *resourceRegistrationPreparation) { p.row.SourceVersion = p.row.SourceVersion.Add(time.Second) },
		func(p *resourceRegistrationPreparation) { p.row.Labels["team"] = "mismatch" },
		func(p *resourceRegistrationPreparation) { p.row.ParentAccountID = "acc-other-----------" },
		func(p *resourceRegistrationPreparation) { p.row.ParentChain = p.row.ParentChain[:1] },
		func(p *resourceRegistrationPreparation) { p.parents.source.sealed = true },
	} {
		p := initialRegistrationCaptureFixture(t)
		mutate(p)
		capture, err := p.captureInitialRegistrationLabels(context.Background())
		require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
		require.Nil(t, capture)
	}
	p := initialRegistrationCaptureFixture(t)
	parentCaptureRows(t, p.parents, resourceSourceKey{kind: resourceSourcePointerFacts, typ: "project", id: "prj-next------------"},
		map[string]any{"object_type": "project", "object_id": "prj-next------------", "relation": "account", "subject": "account:acc-other-----------",
			"condition_name": "", "condition_params": map[string]any{}})
	capture, err := p.captureInitialRegistrationLabels(context.Background())
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
	require.Nil(t, capture)
}

func TestInitialRegistrationIssuerRequiresSameModuleSnapshotAndBudget(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*initialRegistrationCapture) error
		want   error
	}{
		{"different module actor", func(c *initialRegistrationCapture) error { c.actor.ID = "module-other"; return nil }, kaname.ErrSourceUnconfirmed},
		{"RR already sealed", func(c *initialRegistrationCapture) error { return c.source.seal() }, kaname.ErrSourceUnconfirmed},
		{"shared reads exhausted", func(c *initialRegistrationCapture) error {
			return c.source.budget.Charge(0, c.source.budget.RemainingReads())
		}, kaname.ErrSourceReadLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := initialRegistrationCaptureFixture(t)
			c, err := p.captureInitialRegistrationLabels(t.Context())
			require.NoError(t, err)
			tx := p.parents.tx.(*resourceRegistrationPrepareTx)
			before := tx.queries
			require.NoError(t, tc.change(c))
			plan, err := c.captureIssuerPolicy(t.Context(), &Repository{})
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, plan)
			require.Equal(t, before, tx.queries)
		})
	}
}

func TestInitialRegistrationIssuerRecheckStaysOnPreparedWriter(t *testing.T) {
	ctx := t.Context()
	p := initialRegistrationCaptureFixture(t)
	c, err := p.captureInitialRegistrationLabels(ctx)
	require.NoError(t, err)
	source := c.source
	tx := &capturedTx{conn: source.conn, settings: capturedSettings{"repeatable read", "on"}}
	producers, err := captureProducerPopulation(ctx, tx, source.lifetime.bundle, c.actor, source.budget)
	require.NoError(t, err)
	require.Empty(t, producers.receipts)
	require.NoError(t, source.seal())
	writer := capturedWriter(tx, producers).authorityWriteTx
	writer.fence.mode = kaname.AuthorityFenceGlobal
	require.NoError(t, source.lifetime.prepare(writer))
	proposal := &resourceDecisionProposal{prepared: writer, lifetime: source.lifetime}
	plan := &policyPlan{global: true, request: policyWriteRequest{kind: kaname.AuthorityResource, actor: c.actor},
		guards: map[string]bool{"*": true, subjectPolicyKey(c.actor): true}, epochs: json.RawMessage(`{}`),
		native: &nativeReadBoundary{bundle: source.lifetime.bundle}, nativeBudget: source.budget,
		population: &policyPopulationToken{generation: "1", count: 1, revision: "0"}, producers: producers}
	issuer := &initialRegistrationIssuerCapture{registration: c, policyPlan: plan}
	queries := tx.rowQueries
	other := *writer
	require.ErrorIs(t, issuer.recheck(ctx, proposal, &other), kaname.ErrSourceUnconfirmed)
	issuer.producers = nil
	require.ErrorIs(t, issuer.recheck(ctx, proposal, writer), kaname.ErrSourceUnconfirmed)
	issuer.producers = producers
	issuer.population = nil
	require.ErrorIs(t, issuer.recheck(ctx, proposal, writer), kaname.ErrSourceUnconfirmed)
	require.Equal(t, queries, tx.rowQueries)
}

func TestInitialRegistrationIssuerBindsOnlyToCheckedDecision(t *testing.T) {
	ctx := t.Context()
	p := initialRegistrationCaptureFixture(t)
	c, err := p.captureInitialRegistrationLabels(ctx)
	require.NoError(t, err)
	source := c.source
	tx := &capturedTx{conn: source.conn, settings: capturedSettings{"repeatable read", "on"}}
	producers, err := captureProducerPopulation(ctx, tx, source.lifetime.bundle, c.actor, source.budget)
	require.NoError(t, err)
	require.NoError(t, source.seal())
	w := capturedWriter(tx, producers).authorityWriteTx
	w.fence.mode = kaname.AuthorityFenceGlobal
	require.NoError(t, source.lifetime.prepare(w))
	proposal := &resourceDecisionProposal{prepared: w, lifetime: source.lifetime, enrolled: true}
	issuer := &initialRegistrationIssuerCapture{registration: c, policyPlan: &policyPlan{
		request: policyWriteRequest{kind: kaname.AuthorityResource, actor: c.actor},
		guards:  map[string]bool{"*": true, subjectPolicyKey(c.actor): true},
		native:  &nativeReadBoundary{bundle: source.lifetime.bundle}, nativeBudget: source.budget, producers: producers,
	}}
	assertRejected := func(p *resourceDecisionProposal, w *authorityWriteTx) {
		t.Helper()
		semantic, err := issuer.bindForGrant(ctx, p, w)
		require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
		require.Nil(t, semantic)
	}
	assertRejected(proposal, w)
	// The integration probe exercises the database recheck. Model its
	// successful return here to test the lifetime checks without database I/O.
	issuer.checked = proposal
	assertRejected(proposal, w)
	require.NoError(t, source.lifetime.bind(w))
	anotherProposal := *proposal
	assertRejected(&anotherProposal, w)
	anotherWriter := *w
	assertRejected(proposal, &anotherWriter)
	proposal.enrolled = false
	assertRejected(proposal, w)
	proposal.enrolled = true
	require.Nil(t, w.nativeRead)
	require.Nil(t, w.producerCaptures)

	semantic, err := issuer.bindForGrant(ctx, proposal, w)
	require.NoError(t, err)
	require.Same(t, source.budget, w.producerBudget)
	require.Equal(t, issuer.guards, w.policyGuards)
	receipt, err := semantic.CapturedProducerPopulation(ctx, c.actor)
	require.NoError(t, err)
	require.NoError(t, receipt.Validate(semantic, c.actor, source.lifetime.at))
	otherActor := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: "sva-other-----------"}
	require.ErrorIs(t, receipt.Validate(semantic, otherActor, source.lifetime.at), kaname.ErrSourceUnconfirmed)
	require.ErrorIs(t, receipt.Validate(semantic, c.actor, source.lifetime.at.Add(time.Microsecond)), kaname.ErrSourceUnconfirmed)
	assertRejected(proposal, w)
	w.fence.decisionAt = w.fence.decisionAt.Add(time.Microsecond)
	require.ErrorIs(t, receipt.Validate(semantic, c.actor, source.lifetime.at), kaname.ErrSourceUnconfirmed)
}
