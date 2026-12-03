// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
)

func TestInitialRegistrationLedgerHoldersKeepIndependentCarriers(t *testing.T) {
	p := initialRegistrationCaptureFixture(t)
	parents := p.parents
	const account = "acc-next------------"
	actor := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: "same-id"}
	tuple := domain.MembershipTuple{User: "service_account:same-id", Relation: "fga_writer", Object: "account:" + account}
	key := resourceSourceKey{kind: resourceSourceFactLedgerHolders, typ: "account", id: account}
	row := func(id string) map[string]any {
		return map[string]any{"binding_id": id, "source": "binding",
			"member_object_type": "", "member_object_id": "",
			"fga_user": tuple.User, "relation": tuple.Relation, "object": tuple.Object}
	}
	seed := func(id string, typ domain.SubjectType, status string) {
		parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourceBinding, typ: "binding", id: id},
			map[string]any{"id": id, "is_system": true, "granted_relation": tuple.Relation, "status": status,
				"resource_type": "account", "resource_id": account, "scope": int(domain.ScopeAccount),
				"target": map[string]bool{"allInScope": true}, "subject_type": typ, "subject_id": actor.ID})
		parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourceBindingSubjects, typ: "binding", id: id},
			map[string]any{"binding_id": id, "subject_type": typ, "subject_id": actor.ID, "ordinal": 0})
	}
	seed("acb-active", actor.Type, "ACTIVE")
	seed("acb-other-----------", domain.SubjectTypeUser, "REVOKED")
	parentCaptureRows(t, parents, key, row("acb-active"), row("acb-other-----------"))

	capture, err := p.captureInitialRegistrationLabels(context.Background())
	require.NoError(t, err)
	require.Len(t, capture.ledgerHolders, 2)
	byID := make(map[domain.AccessBindingID]initialRegistrationLedgerHolder)
	for _, holder := range capture.ledgerHolders {
		require.Equal(t, tuple, holder.tuple)
		require.Zero(t, holder.member)
		byID[holder.binding.ID] = holder
	}
	require.Equal(t, actor, byID["acb-active"].recipient)
	require.Equal(t, domain.AccessBindingStatusRevoked, byID["acb-other-----------"].binding.Status)
	require.Zero(t, byID["acb-other-----------"].recipient, "an equal ID with a different subject type is not a match")

	t.Run("member holder survives an empty current membership", func(t *testing.T) {
		member := row("acb-other-----------")
		member["source"] = "member"
		member["member_object_type"] = "iam.account"
		member["member_object_id"] = account
		parentCaptureRows(t, parents, key, member)
		memberKey := resourceSourceKey{kind: resourceSourceObjectMembers, typ: "iam.account", id: account}
		parentCaptureRows(t, parents, memberKey)
		capture, err := p.captureInitialRegistrationLabels(context.Background())
		require.NoError(t, err)
		require.Len(t, capture.ledgerHolders, 1)
		require.Equal(t, domain.ResourceRef{Type: "iam.account", ID: account}, capture.ledgerHolders[0].member)
		require.Contains(t, capture.source.entries, memberKey)
		require.Empty(t, capture.source.entries[memberKey])
	})

	t.Run("inconsistent ledger coordinate", func(t *testing.T) {
		malformed := row("acb-active")
		malformed["member_object_type"] = "iam.account"
		parentCaptureRows(t, parents, key, malformed)
		capture, err := p.captureInitialRegistrationLabels(context.Background())
		require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
		require.Nil(t, capture)
	})
	t.Run("member id differs from folded object", func(t *testing.T) {
		malformed := row("acb-active")
		malformed["source"] = "member"
		malformed["member_object_type"] = "iam.account"
		malformed["member_object_id"] = "acc-other-----------"
		parentCaptureRows(t, parents, key, malformed)
		capture, err := p.captureInitialRegistrationLabels(context.Background())
		require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
		require.Nil(t, capture)
	})
}

func TestInitialRegistrationRelationHoldersKeepTypedFoldAndLifecycle(t *testing.T) {
	const account = "acc-next------------"
	expiry := time.Date(2026, time.November, 26, 1, 0, 0, 0, time.UTC)
	fact := resourceSourceRow{value: []byte(`{
		"object_type":"account","object_id":"acc-next------------","relation":"fga_writer",
		"subject":"service_account:same-id","condition_name":"","condition_params":{}
	}`)}
	held := func(id, user string, typ domain.SubjectType) initialRegistrationLedgerHolder {
		subject := domain.Subject{Type: typ, ID: "same-id"}
		return initialRegistrationLedgerHolder{
			tuple:     domain.MembershipTuple{User: user, Relation: "fga_writer", Object: "account:" + account},
			recipient: subject,
			binding: domain.AccessBinding{
				ID: domain.AccessBindingID(id), System: true, GrantedRelation: "fga_writer",
				Scope: domain.ScopeAccount, ResourceType: "account", ResourceID: account,
				Subjects: []domain.Subject{subject}, Target: domain.AccessTarget{AllInScope: true},
				Status: domain.AccessBindingStatusActive, ExpiresAt: &expiry,
			},
		}
	}
	service := held("acb-service", "service_account:same-id", domain.SubjectTypeServiceAccount)
	user := held("acb-user", "user:same-id", domain.SubjectTypeUser)
	user.binding.Status = domain.AccessBindingStatusRevoked
	named := held("acb-finite", "service_account:same-id", domain.SubjectTypeServiceAccount)
	named.binding.Target = domain.AccessTarget{Resources: []domain.ResourceRef{{Type: "iam.account", ID: account}}}
	capture := initialRegistrationCapture{
		ledgerHolders: []initialRegistrationLedgerHolder{service, user, named},
		ancestors: []initialRegistrationAncestorSources{
			{coordinate: domain.ScopeAnchor{Type: "account", ID: account}, facts: []resourceSourceRow{fact}},
		},
	}
	grants, err := capture.relationGrantCandidates(context.Background(), granteffect.NewProofBudget())
	require.NoError(t, err)
	require.Len(t, grants, 2)
	require.Equal(t, "acb-service", grants[0].source.SourceID)
	require.True(t, grants[0].folded)
	require.Equal(t, &expiry, grants[0].binding.ExpiresAt)
	require.Equal(t, "acb-user", grants[1].source.SourceID)
	require.False(t, grants[1].folded)
	require.Equal(t, domain.AccessBindingStatusRevoked, grants[1].binding.Status)
	require.Len(t, capture.ledgerHolders, 3, "a classified relation never drops the raw holder census")
}
