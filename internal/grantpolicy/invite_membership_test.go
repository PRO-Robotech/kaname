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
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
)

func TestInviteGrantUsesEffectiveHolderAndExpiry(t *testing.T) {
	ctx := t.Context()
	cat := catalog.Halves{Live: catalog.Rows{
		Modules: []string{"iam"},
		Resources: []catalog.ResourceRow{
			{Module: "iam", Resource: "account", ObjectType: "account", ParentTypes: []string{"cluster"}, ParentNames: []string{"cluster"}},
			{Module: "iam", Resource: "user", ObjectType: "iam_user", ParentTypes: []string{"account"}, ParentNames: []string{"account"}},
		},
		Verbs: []catalog.VerbRow{{Module: "iam", Resource: "user", Verb: "get", PerObject: true}},
	}}
	bundle, err := granteffect.NewBundle(ctx, authzmodel.DSL, cat, granteffect.ProjectorVersion)
	require.NoError(t, err)
	needsGrant := errors.New("issuer source requested")
	w := metadataPolicyWriter{bundle: bundle, at: time.Now().UTC(), admit: needsGrant}
	a := domain.Account{ID: "acc-new", Labels: domain.Labels{}, AccessLabels: domain.Labels{}}
	b := domain.Account{ID: "acc-old", Labels: domain.Labels{}, AccessLabels: domain.Labels{}}
	person := domain.User{ID: "usr-joined", AccountID: b.ID, Labels: domain.Labels{}, AccessLabels: domain.Labels{"team": "blue"}}
	actor := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: "sva-method"}
	holder := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr-holder"}
	binding := metadataPolicyBinding("tenant", holder, nil)
	binding.Role.Rules = domain.Rules{{Module: "iam", Resources: []string{"user"}, Verbs: []string{"get"}, MatchAccessLabels: map[string]string{"team": "blue"}}}
	binding.Scope = domain.ScopeAnchor{Type: "account", ID: string(a.ID)}
	check := func(previous []domain.Account, src ...InviteMembershipSource) error {
		return RequireInviteMembershipGrant(ctx, w, actor, person, true, previous, a, domain.ClusterSingletonID, src, granteffect.NewProofBudget())
	}
	source := InviteMembershipSource{Binding: &binding}
	require.ErrorIs(t, check([]domain.Account{b}, source), needsGrant)
	require.NoError(t, check([]domain.Account{a, b}, source))
	source.Pending = true
	require.ErrorIs(t, check([]domain.Account{b}, source), needsGrant)
	source.ExpiresAt = &w.at
	require.NoError(t, check([]domain.Account{b}, source))
	source.ExpiresAt = nil
	binding.Role.Rules[0].MatchAccessLabels = map[string]string{"team": "other"}
	require.NoError(t, check([]domain.Account{b}, source))
	projected := domain.Rules{{Module: "iam", Resources: []string{"user"}, Verbs: []string{"get"}, MatchAccessLabels: map[string]string{"team": "blue"}}}
	source.ProjectedRules = &projected
	require.ErrorIs(t, check([]domain.Account{b}, source), needsGrant)
	source.ProjectedRules = nil
	owner := granteffect.Direct{SourceID: "owner", ObjectType: "account", ObjectID: string(a.ID), Relation: "owner", Recipient: holder}
	require.ErrorIs(t, check([]domain.Account{b}, source, InviteMembershipSource{Direct: &owner}), needsGrant)
	require.NoError(t, check([]domain.Account{a, b}, source, InviteMembershipSource{Direct: &owner}))
	require.ErrorIs(t, check([]domain.Account{b}, source, InviteMembershipSource{}), kaname.ErrSourceUnconfirmed)
}
