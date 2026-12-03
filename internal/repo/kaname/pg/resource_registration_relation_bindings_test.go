// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
)

func TestInitialRegistrationRolelessScopeCensus(t *testing.T) {
	const account = "acc-next------------"
	scope := resourceSourceKey{kind: resourceSourceRegistrationScopeRelations, typ: "account", id: account}
	deadline := time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)
	binding := func(id, status string) map[string]any {
		return map[string]any{"id": id, "status": status, "role_id": nil, "is_system": true, "granted_relation": "viewer",
			"resource_type": "account", "resource_id": account, "scope": int(domain.ScopeAccount), "expires_at": deadline,
			"target": map[string]bool{"allInScope": true}, "subject_type": "user", "subject_id": "same-id"}
	}
	t.Run("emission and fold are independent of each durable recipient", func(t *testing.T) {
		p := initialRegistrationCaptureFixture(t)
		active, pending := binding("acb-z-active", "ACTIVE"), binding("acb-a-pending", "PENDING")
		parentCaptureRows(t, p.parents, scope, active, pending)
		for _, row := range []map[string]any{active, pending} {
			id := row["id"].(string)
			parentCaptureRows(t, p.parents, resourceSourceKey{kind: resourceSourceBinding, typ: "binding", id: id}, row)
			subs := resourceSourceKey{kind: resourceSourceBindingSubjects, typ: "binding", id: id}
			subject := map[string]any{"binding_id": id, "subject_type": "user", "subject_id": "same-id", "ordinal": 0, "resource_type": "account", "resource_id": account}
			if id == "acb-a-pending" {
				parentCaptureRows(t, p.parents, subs,
					subject, map[string]any{"binding_id": id, "subject_type": "group", "subject_id": "same-id", "ordinal": 1, "resource_type": "account", "resource_id": account})
			} else {
				parentCaptureRows(t, p.parents, subs, subject)
			}
		}
		parentCaptureRows(t, p.parents, resourceSourceKey{kind: resourceSourceFactLedgerHolders, typ: "account", id: account},
			map[string]any{"binding_id": "acb-z-active", "source": "binding", "fga_user": "user:same-id", "relation": "viewer", "object": "account:" + account})
		parentCaptureRows(t, p.parents, resourceSourceKey{kind: resourceSourcePointerFacts, typ: "account", id: account},
			map[string]any{"object_type": "account", "object_id": account, "relation": "cluster", "subject": "cluster:" + domain.ClusterSingletonID,
				"condition_name": "", "condition_params": map[string]any{}},
			map[string]any{"object_type": "account", "object_id": account, "relation": "owner", "subject": "user:usr-owner-----------",
				"condition_name": "", "condition_params": map[string]any{}},
			map[string]any{"object_type": "account", "object_id": account, "relation": "viewer", "subject": "user:same-id",
				"condition_name": "", "condition_params": map[string]any{}})
		c, err := p.captureInitialRegistrationLabels(t.Context())
		require.NoError(t, err)
		scopes := c.relationHolds.Scopes
		require.Len(t, scopes, 4)
		require.Equal(t, []string{"prj-next------------", account, domain.ClusterSingletonID, domain.ClusterSingletonID},
			[]string{scopes[0].ID, scopes[1].ID, scopes[2].ID, scopes[3].ID})
		require.Equal(t, resourceSourceRegistrationOtherClusterRelations, scopes[3].Kind)
		require.Equal(t, []string{}, scopes[3].States)
		subjects := c.relationHolds.Subjects
		require.Len(t, subjects, 2)
		require.Equal(t, "acb-a-pending", subjects[0].ID)
		require.Equal(t, resourceSourceBindingSubjects, subjects[0].Kind)
		require.Len(t, subjects[0].States, 2)
		require.Equal(t, resourceSourceBindingSubjects, subjects[1].Kind)
		require.Equal(t, "acb-z-active", subjects[1].ID)
		require.Len(t, subjects[1].States, 1)
		grants, err := c.relationGrantCandidates(t.Context(), granteffect.NewProofBudget())
		require.NoError(t, err)
		require.Len(t, grants, 3)
		for _, grant := range grants {
			require.Equal(t, account, grant.source.ObjectID)
			require.Equal(t, "account", grant.source.ObjectType)
			require.Equal(t, "viewer", grant.source.Relation)
			require.Equal(t, string(grant.binding.ID), grant.source.SourceID)
			require.Equal(t, &deadline, grant.binding.ExpiresAt)
		}
		require.Equal(t, domain.AccessBindingStatusActive, grants[0].binding.Status)
		require.True(t, grants[0].emitted)
		require.True(t, grants[0].folded)
		require.Equal(t, domain.AccessBindingStatusPending, grants[1].binding.Status)
		require.False(t, grants[1].emitted)
		require.True(t, grants[1].folded, "an independent binding emitted the shared user tuple")
		require.Equal(t, domain.Subject{Type: domain.SubjectTypeGroup, ID: "same-id"}, grants[2].source.Recipient)
		require.False(t, grants[2].emitted)
		require.False(t, grants[2].folded)

		work := granteffect.NewProofBudget()
		require.True(t, work.Charge(granteffect.MaxSteps))
		_, err = c.relationGrantCandidates(t.Context(), work)
		require.ErrorIs(t, err, kaname.ErrSourceReadLimit)
	})
	t.Run("point passport changed", func(t *testing.T) {
		p := initialRegistrationCaptureFixture(t)
		row := binding("acb-stale-----------", "ACTIVE")
		parentCaptureRows(t, p.parents, scope, row)
		row["expires_at"] = nil
		parentCaptureRows(t, p.parents, resourceSourceKey{kind: resourceSourceBinding, typ: "binding", id: "acb-stale-----------"}, row)
		c, err := p.captureInitialRegistrationLabels(t.Context())
		require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
		require.Nil(t, c)
	})
	t.Run("subject points to another scope", func(t *testing.T) {
		p := initialRegistrationCaptureFixture(t)
		row := binding("acb-wrong-scope-----", "ACTIVE")
		parentCaptureRows(t, p.parents, scope, row)
		parentCaptureRows(t, p.parents, resourceSourceKey{kind: resourceSourceBinding, typ: "binding", id: "acb-wrong-scope-----"}, row)
		parentCaptureRows(t, p.parents, resourceSourceKey{kind: resourceSourceBindingSubjects, typ: "binding", id: "acb-wrong-scope-----"},
			map[string]any{"binding_id": "acb-wrong-scope-----", "subject_type": "user", "subject_id": "same-id", "ordinal": 0,
				"resource_type": "account", "resource_id": "acc-other-----------"})
		c, err := p.captureInitialRegistrationLabels(t.Context())
		require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
		require.Nil(t, c)
	})
	t.Run("missing recipient rows", func(t *testing.T) {
		p := initialRegistrationCaptureFixture(t)
		row := binding("acb-missing-subjects", "ACTIVE")
		parentCaptureRows(t, p.parents, scope, row)
		parentCaptureRows(t, p.parents, resourceSourceKey{kind: resourceSourceBinding, typ: "binding", id: "acb-missing-subjects"}, row)
		parentCaptureRows(t, p.parents, resourceSourceKey{kind: resourceSourceBindingSubjects, typ: "binding", id: "acb-missing-subjects"})
		c, err := p.captureInitialRegistrationLabels(t.Context())
		require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
		require.Nil(t, c)
	})
	t.Run("ambiguous recipient", func(t *testing.T) {
		p := initialRegistrationCaptureFixture(t)
		row := binding("acb-unknown---------", "ACTIVE")
		row["subject_id"] = "*"
		parentCaptureRows(t, p.parents, scope, row)
		parentCaptureRows(t, p.parents, resourceSourceKey{kind: resourceSourceBinding, typ: "binding", id: "acb-unknown---------"}, row)
		parentCaptureRows(t, p.parents, resourceSourceKey{kind: resourceSourceBindingSubjects, typ: "binding", id: "acb-unknown---------"},
			map[string]any{"binding_id": "acb-unknown---------", "subject_type": "user", "subject_id": "*", "ordinal": 0, "resource_type": "account", "resource_id": account})
		c, err := p.captureInitialRegistrationLabels(t.Context())
		require.NoError(t, err)
		grants, err := c.relationGrantCandidates(t.Context(), granteffect.NewProofBudget())
		require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
		require.Nil(t, grants)
	})
	t.Run("revoked without residue", func(t *testing.T) {
		p := initialRegistrationCaptureFixture(t)
		retired := binding("acb-revoked---------", "REVOKED")
		retired["target"] = map[string]any{"obsolete_layout": true}
		retired["revoked_at"] = deadline
		parentCaptureRows(t, p.parents, scope, retired)
		c, err := p.captureInitialRegistrationLabels(t.Context())
		require.NoError(t, err)
		require.Empty(t, c.relationBindings)
		require.NotNil(t, c.relationHolds.Subjects)
		require.Empty(t, c.relationHolds.Subjects)
		_, loaded := c.source.entries[resourceSourceKey{kind: resourceSourceBindingSubjects, typ: "binding", id: "acb-revoked---------"}]
		require.False(t, loaded)
	})
	for _, tc := range []struct {
		name string
		key  resourceSourceKey
		edit func(map[string]any)
	}{
		{"finite target", scope, func(r map[string]any) {
			r["target"] = map[string]any{"resources": []map[string]string{{"type": "iam.account", "id": account}}}
		}},
		{"foreign cluster", resourceSourceKey{kind: resourceSourceRegistrationOtherClusterRelations, typ: "cluster", id: domain.ClusterSingletonID},
			func(r map[string]any) {
				r["scope"], r["resource_type"], r["resource_id"] = int(domain.ScopeCluster), "cluster", "foreign"
			}},
		{"non-system", scope, func(r map[string]any) { r["is_system"] = false }},
		{"revoked pending", scope, func(r map[string]any) { r["revoked_at"] = deadline }},
		{"unknown state", scope, func(r map[string]any) { r["status"] = "INVALID" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := initialRegistrationCaptureFixture(t)
			row := binding("acb-invalid", "PENDING")
			tc.edit(row)
			parentCaptureRows(t, p.parents, tc.key, row)
			c, err := p.captureInitialRegistrationLabels(t.Context())
			require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
			require.Nil(t, c)
		})
	}
}
