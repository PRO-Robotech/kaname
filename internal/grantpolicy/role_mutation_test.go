// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package grantpolicy

import (
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/stretchr/testify/require"
)

func TestRoleMutationGrantRecipientsAndDefinitionFallback(t *testing.T) {
	halves := catalog.Halves{Live: catalog.Rows{Modules: []string{"iam"}, Resources: []catalog.ResourceRow{
		{Module: "iam", Resource: "role", ObjectType: "iam_role"},
	}, Verbs: []catalog.VerbRow{{Module: "iam", Resource: "role", Verb: "list", PerObject: true}}}}
	bundle, err := granteffect.NewBundle(t.Context(), authzmodel.DSL, halves, granteffect.ProjectorVersion)
	require.NoError(t, err)
	actor := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr-actor"}
	one := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr-one"}
	two := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: "sva-two"}
	decision := time.Now().UTC()
	checkActor := errors.New("must establish actor authority")
	w := metadataPolicyWriter{bundle: bundle, at: decision, admit: checkActor}
	rule := domain.Rule{Module: "iam", Resources: []string{"role"}, Verbs: []string{"list"}}
	before := domain.Role{ID: "rol-focal", AccountID: "acc-a", Rules: domain.Rules{rule}, Labels: domain.Labels{"env": "green"}}
	after := before
	after.Labels = domain.Labels{"env": "blue"}
	binding := func(source string, labels map[string]string, subjects ...domain.Subject) RoleMutationCarrier {
		r := rule
		r.MatchLabels = labels
		return RoleMutationCarrier{InObjectScope: true, Binding: granteffect.Binding{SourceID: source, Role: domain.Role{ID: domain.RoleID("rol-" + source), Rules: domain.Rules{r}},
			Scope: roleScope(before), Target: domain.AccessTarget{AllInScope: true}, Subjects: subjects, CapabilityVersion: 1}}
	}
	wanted := binding("selected", map[string]string{"env": "blue"}, one, two)
	// A separate source selecting the very same role only on OLD can
	// cover the grant when both its recipients and lifetime cover NEW.
	prior := binding("prior", map[string]string{"env": "green"}, one, two)
	require.NoError(t, RequireRoleMutationGrants(t.Context(), w, actor, &before, after, false, []RoleMutationCarrier{wanted, prior}))
	missingSecond := prior
	missingSecond.Binding.Subjects = []domain.Subject{one}
	require.ErrorIs(t, RequireRoleMutationGrants(t.Context(), w, actor, &before, after, false, []RoleMutationCarrier{wanted, missingSecond}), checkActor)
	prior.Pending = true
	require.ErrorIs(t, RequireRoleMutationGrants(t.Context(), w, actor, &before, after, false, []RoleMutationCarrier{wanted, prior}), checkActor)
	prior.Pending = false
	expires := decision.Add(time.Hour)
	prior.ExpiresAt = &expires
	require.ErrorIs(t, RequireRoleMutationGrants(t.Context(), w, actor, &before, after, false, []RoleMutationCarrier{wanted, prior}), checkActor)

	// An ordinary label matching the proposed protected predicate gives
	// no OLD coverage to the protected carrier. An independently held
	// ordinary carrier can cover the same focal permission for its recipients.
	protectedBefore := before
	protectedBefore.Labels = domain.Labels{"env": "blue"}
	protectedAfter := protectedBefore
	protectedAfter.AccessLabels = domain.Labels{"env": "blue"}
	protected := binding("protected", nil, one, two)
	protected.Binding.Role.Rules[0].MatchAccessLabels = map[string]string{"env": "blue"}
	require.ErrorIs(t, RequireRoleMutationGrants(t.Context(), w, actor, &protectedBefore, protectedAfter, false, []RoleMutationCarrier{protected}), checkActor)
	require.NoError(t, RequireRoleMutationGrants(t.Context(), w, actor, &protectedBefore, protectedAfter, false, []RoleMutationCarrier{protected, wanted}))
	require.NoError(t, RequireRoleMutationGrants(t.Context(), w, actor, &protectedAfter, protectedBefore, false, []RoleMutationCarrier{protected}))

	own := binding("own", nil, one)
	own.Binding.Role = before
	own.Pending = true
	require.NoError(t, RequireRoleMutationGrants(t.Context(), w, actor, &before, before, true, []RoleMutationCarrier{own}))
	// An expired last carrier cannot suppress the definition-scope gate.
	own.ExpiresAt = &decision
	require.ErrorIs(t, RequireRoleMutationGrants(t.Context(), w, actor, &before, before, true, []RoleMutationCarrier{own}), checkActor)
}
