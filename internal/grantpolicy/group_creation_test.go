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
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
)

func TestGroupCreationRequiresGrantFromTypedActorAtAccount(t *testing.T) {
	ctx := t.Context()
	rows := catalog.Halves{Live: catalog.Rows{
		Modules: []string{"iam"},
		Resources: []catalog.ResourceRow{
			{Module: "iam", Resource: "account", ObjectType: "account", ParentTypes: []string{"cluster"}, ParentNames: []string{"cluster"}},
			{Module: "iam", Resource: "group", ObjectType: "iam_group", ParentTypes: []string{"account"}, ParentNames: []string{"account"}},
		},
		Verbs: []catalog.VerbRow{{Module: "iam", Resource: "group", Verb: "get", PerObject: true}},
	}}
	bundle, err := granteffect.NewBundle(ctx, authzmodel.DSL, rows, granteffect.ProjectorVersion)
	require.NoError(t, err)
	needsGrant := errors.New("issuer census required")
	w := metadataPolicyWriter{bundle: bundle, at: time.Now().UTC(), admit: needsGrant}
	group := domain.Group{ID: "grp-new", AccountID: "acc-own", Labels: domain.Labels{"team": "blue"}}
	account := domain.Account{ID: group.AccountID, Labels: domain.Labels{}, AccessLabels: domain.Labels{}}
	actor := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr_actor"}
	holder := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr_holder"}
	other := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: "sva_holder"}
	binding := metadataPolicyBinding("held", holder, nil)
	binding.Scope = domain.ScopeAnchor{Type: "account", ID: string(account.ID)}
	binding.Subjects = []domain.Subject{holder, other}
	rule := domain.Rule{Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}, MatchLabels: map[string]string{"team": "blue"}}
	binding.Role.Rules = domain.Rules{rule}
	source := NativeCreationSource{Binding: &binding}
	check := func(actor domain.Subject, source NativeCreationSource) error {
		return RequireGroupCreationGrant(ctx, w, actor, group, account, domain.ClusterSingletonID, []NativeCreationSource{source}, granteffect.NewProofBudget())
	}
	require.ErrorIs(t, check(actor, source), needsGrant)
	require.ErrorIs(t, check(other, source), needsGrant)
	require.ErrorIs(t, check(domain.Subject{Type: domain.SubjectTypeGroup, ID: "grp-actor"}, source), iamerr.ErrUnavailable)
	source.ExpiresAt = &w.at
	require.NoError(t, check(actor, source))
	source.ExpiresAt = nil
	rule.MatchLabels = map[string]string{"team": "unmatched"}
	binding.Role.Rules = domain.Rules{rule}
	require.NoError(t, check(actor, source))
	projected := rule
	projected.MatchLabels = map[string]string{"team": "blue"}
	source.ProjectedRules = &domain.Rules{projected}
	require.ErrorIs(t, check(actor, source), needsGrant)
	// Reject the full write even if only the final recipient is malformed.
	binding.Subjects = append(binding.Subjects, holder)
	require.ErrorIs(t, check(actor, source), kaname.ErrSourceUnconfirmed)
	require.ErrorIs(t, check(actor, NativeCreationSource{}), kaname.ErrSourceUnconfirmed)
	exhausted := granteffect.NewProofBudget()
	require.True(t, exhausted.Charge(granteffect.MaxSteps))
	require.ErrorIs(t, RequireGroupCreationGrant(ctx, w, actor, group, account, domain.ClusterSingletonID, []NativeCreationSource{source}, exhausted), kaname.ErrSourceReadLimit)
}
