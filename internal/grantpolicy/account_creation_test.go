// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package grantpolicy

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/group"
	"github.com/stretchr/testify/require"
)

func TestAccountCreationProtectedLabelGrowthRequiresHeldGrantEvenToRequester(t *testing.T) {
	ctx := t.Context()
	bundle, err := granteffect.NewBundle(ctx, authzmodel.DSL, catalog.Halves{Live: catalog.Rows{
		Modules: []string{"iam"},
		Resources: []catalog.ResourceRow{
			{Module: "iam", Resource: "account", ObjectType: "account", ParentTypes: []string{"cluster"}, ParentNames: []string{"cluster"}},
			{Module: "iam", Resource: "project", ObjectType: "project", ParentTypes: []string{"account", "cluster"}, ParentNames: []string{"account", "cluster"}},
			{Module: "iam", Resource: "accessBinding", ObjectType: "iam_access_binding", ParentTypes: []string{"project", "account", "cluster"}, ParentNames: []string{"project", "account", "cluster"}},
		},
		Verbs: []catalog.VerbRow{{Module: "iam", Resource: "account", Verb: "get", PerObject: true}},
	}}, granteffect.ProjectorVersion)
	require.NoError(t, err)
	at := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	actor := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr_requester"}
	other := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr_other"}
	for _, tc := range []struct {
		name                   string
		protected              domain.Labels
		recipient              domain.Subject
		heldAdmin, nativeAdmin bool
		wantGrant, wantDenied  bool
	}{
		{name: "ordinary twin", recipient: other},
		{name: "different protected value", protected: domain.Labels{"team": "red"}, recipient: other},
		{name: "new recipient", protected: domain.Labels{"team": "blue"}, recipient: other, wantGrant: true, wantDenied: true},
		{name: "new self recipient", protected: domain.Labels{"team": "blue"}, recipient: actor, wantGrant: true, wantDenied: true},
		{name: "native admin without OLD source", protected: domain.Labels{"team": "blue"}, recipient: actor, nativeAdmin: true, wantGrant: true, wantDenied: true},
		{name: "OLD source without native admin", protected: domain.Labels{"team": "blue"}, recipient: actor, heldAdmin: true, wantGrant: true, wantDenied: true},
		{name: "witnessed OLD admin", protected: domain.Labels{"team": "blue"}, recipient: actor, heldAdmin: true, nativeAdmin: true, wantGrant: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := kaname.AccountCreateAuthority{
				Account: domain.Account{ID: "acc_new", OwnerUserID: domain.UserID(actor.ID),
					Labels: domain.Labels{"team": "blue"}, AccessLabels: tc.protected},
				DefaultProjectID: "prj_new", OwnerBindingID: "acb_owner", IDSource: "generated",
			}
			image, err := bundle.PrepareAccountCreation(req.Account, req.DefaultProjectID, req.OwnerBindingID, actor)
			require.NoError(t, err)
			carrier := metadataPolicyBinding("acb_held", tc.recipient, nil)
			carrier.Role.Rules[0].MatchAccessLabels = map[string]string{"team": "blue"}
			delta := image.Binding(carrier)
			require.True(t, delta.Before.Complete(), "%+v", delta.Before.Obligations())
			require.True(t, delta.After.Complete(), "%+v", delta.After.Obligations())
			require.Empty(t, delta.Before.Effects())
			require.Equal(t, tc.wantGrant, len(delta.After.Effects()) > 0)

			writer := accountCreationPolicyWriter{
				metadataPolicyWriter: metadataPolicyWriter{bundle: bundle, at: at,
					allow: map[string]bool{"system_admin cluster:" + domain.ClusterSingletonID: tc.nativeAdmin}},
				heldAdmin: tc.heldAdmin,
			}
			err = RequireAccountCreationGrant(ctx, writer, actor, req, granteffect.NewProofBudget(),
				[]InitialRegistrationGrant{{Recipient: tc.recipient, Binding: &carrier, Authored: delta.After}})
			if tc.wantDenied {
				require.ErrorIs(t, err, iamerr.ErrPermissionDenied)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

type accountCreationPolicyWriter struct {
	metadataPolicyWriter
	heldAdmin bool
}

func (w accountCreationPolicyWriter) Groups() group.ReaderIface {
	return accountCreationPolicyGroups{}
}

func (w accountCreationPolicyWriter) AccessBindings() access_binding.ReaderIface {
	return accountCreationPolicyBindings{}
}

func (w accountCreationPolicyWriter) CanonicalDirectSources(_ context.Context, f kaname.CanonicalSourceFilter) ([]kaname.CanonicalDirectSource, string, error) {
	if !w.heldAdmin {
		return nil, "", nil
	}
	return []kaname.CanonicalDirectSource{{
		SourceKind: kaname.CanonicalClusterAdmin, SourceID: "old-cluster-admin",
		ObjectType: "cluster", ObjectID: domain.ClusterSingletonID, Relation: "system_admin", Recipient: f.Actor,
	}}, "", nil
}

func (w accountCreationPolicyWriter) CanonicalCreatorSources(context.Context, kaname.CanonicalSourceFilter) ([]kaname.CanonicalCreatorSource, string, error) {
	return nil, "", nil
}

func (w accountCreationPolicyWriter) ProducerSources(context.Context, kaname.CanonicalSourceFilter) (kaname.ProducerSourcePage, string, error) {
	return kaname.ProducerSourcePage{Cost: kaname.SourceReadCost{Reads: 1}}, "", nil
}

type accountCreationPolicyGroups struct{ group.ReaderIface }

func (accountCreationPolicyGroups) List(context.Context, group.ListFilter) ([]domain.Group, string, error) {
	return nil, "", nil
}

type accountCreationPolicyBindings struct{ access_binding.ReaderIface }

func (accountCreationPolicyBindings) ListBySubject(context.Context, domain.SubjectType, domain.SubjectID, access_binding.PageFilter) ([]domain.AccessBinding, string, error) {
	return nil, "", nil
}
