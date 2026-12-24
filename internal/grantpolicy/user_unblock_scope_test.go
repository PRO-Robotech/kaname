// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package grantpolicy

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/account"
	"github.com/stretchr/testify/require"
)

type heldUnblockScopeFixture struct {
	userUnblockGrantFixture
	held  func(context.Context, domain.ScopeAnchor) (UserUnblockScope, error)
	owner domain.AccountID
	pause domain.AccountID
}

func (w heldUnblockScopeFixture) HeldUserUnblockScope(ctx context.Context, scope domain.ScopeAnchor) (UserUnblockScope, error) {
	return w.held(ctx, scope)
}

func (w heldUnblockScopeFixture) Accounts() account.ReaderIface {
	return unblockPublicAccountFixture{pause: w.pause}
}

func (w heldUnblockScopeFixture) CanonicalDirectSources(ctx context.Context, f kaname.CanonicalSourceFilter) ([]kaname.CanonicalDirectSource, string, error) {
	if w.owner == "" {
		return w.userUnblockGrantFixture.CanonicalDirectSources(ctx, f)
	}
	return []kaname.CanonicalDirectSource{{
		SourceKind: kaname.CanonicalAccountOwner, SourceID: string(w.owner), ObjectType: "account",
		ObjectID: string(w.owner), AccountID: w.owner, Relation: "owner", Recipient: f.Actor,
	}}, "", nil
}

type unblockPublicAccountFixture struct {
	account.ReaderIface
	pause domain.AccountID
}

func (r unblockPublicAccountFixture) Get(_ context.Context, id domain.AccountID) (domain.Account, error) {
	if id == r.pause {
		return domain.Account{}, iamerr.ErrNotFound
	}
	return domain.Account{ID: id}, nil
}

func TestUserUnblockScopeObjectsKeepHeldLabels(t *testing.T) {
	accountScope := domain.ScopeAnchor{Type: "account", ID: "acc-held"}
	projectScope := domain.ScopeAnchor{Type: "project", ID: "prj_held"}
	facts := UserUnblockScope{
		Account: "acc-held", AccountLabels: domain.Labels{"tier": "account"}, AccountAccessLabels: domain.Labels{"tier": "account-readers"},
	}
	projectFacts := facts
	projectFacts.Project = "prj_held"
	projectFacts.ProjectLabels = domain.Labels{"tier": "project"}
	projectFacts.ProjectAccessLabels = domain.Labels{"tier": "project-readers"}
	for _, tc := range []struct {
		name  string
		scope domain.ScopeAnchor
		facts UserUnblockScope
		want  map[string]scopeObject
	}{
		{
			name: "account", scope: accountScope, facts: facts,
			want: map[string]scopeObject{
				"cluster": {anchor: domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}},
				"account": {anchor: accountScope, account: "acc-held", labels: domain.Labels{"tier": "account"}, accessLabels: domain.Labels{"tier": "account-readers"}},
			},
		},
		{
			name: "project", scope: projectScope, facts: projectFacts,
			want: map[string]scopeObject{
				"cluster": {anchor: domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}},
				"account": {anchor: accountScope, account: "acc-held", labels: domain.Labels{"tier": "account"}, accessLabels: domain.Labels{"tier": "account-readers"}},
				"project": {anchor: projectScope, account: "acc-held", labels: domain.Labels{"tier": "project"}, accessLabels: domain.Labels{"tier": "project-readers"}},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requested []domain.ScopeAnchor
			w := heldUnblockScopeFixture{pause: facts.Account, held: func(_ context.Context, scope domain.ScopeAnchor) (UserUnblockScope, error) {
				requested = append(requested, scope)
				return tc.facts, nil
			}}
			got, err := scopeObjects(t.Context(), w, tc.scope)
			require.NoError(t, err)
			require.Equal(t, []domain.ScopeAnchor{tc.scope}, requested)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestUserUnblockScopeObjectsRejectMismatchedOrMissingCoordinates(t *testing.T) {
	accountScope := domain.ScopeAnchor{Type: "account", ID: "acc-held"}
	projectScope := domain.ScopeAnchor{Type: "project", ID: "prj_held"}
	for _, tc := range []struct {
		name   string
		scope  domain.ScopeAnchor
		facts  UserUnblockScope
		cause  error
		expect error
	}{
		{"missing requested ID", domain.ScopeAnchor{Type: "account"}, UserUnblockScope{Account: "acc-held"}, nil, kaname.ErrSourceUnconfirmed},
		{"missing account", accountScope, UserUnblockScope{}, nil, kaname.ErrSourceUnconfirmed},
		{"different account", accountScope, UserUnblockScope{Account: "acc-other"}, nil, kaname.ErrSourceUnconfirmed},
		{"project on account request", accountScope, UserUnblockScope{Account: "acc-held", Project: "prj_held"}, nil, kaname.ErrSourceUnconfirmed},
		{"missing project", projectScope, UserUnblockScope{Account: "acc-held"}, nil, kaname.ErrSourceUnconfirmed},
		{"different project", projectScope, UserUnblockScope{Account: "acc-held", Project: "prj_other"}, nil, kaname.ErrSourceUnconfirmed},
		{"missing project parent", projectScope, UserUnblockScope{Project: "prj_held"}, nil, kaname.ErrSourceUnconfirmed},
		{"held read unavailable", accountScope, UserUnblockScope{Account: "acc-held"}, iamerr.ErrUnavailable, iamerr.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := heldUnblockScopeFixture{held: func(_ context.Context, scope domain.ScopeAnchor) (UserUnblockScope, error) {
				require.Equal(t, tc.scope, scope)
				return tc.facts, tc.cause
			}}
			got, err := scopeObjects(t.Context(), w, tc.scope)
			require.ErrorIs(t, err, tc.expect)
			require.Nil(t, got)
		})
	}
}

func TestUserUnblockGrantNeedsAuthorityInHeldPausedAccount(t *testing.T) {
	const (
		paused domain.AccountID = "acc-paused"
		active domain.AccountID = "acc-active"
	)
	actor := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr_actor"}
	target := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr_target"}
	var requested []domain.ScopeAnchor
	w := heldUnblockScopeFixture{
		userUnblockGrantFixture: userUnblockGrantFixture{accessLabelPolicyWriter: &accessLabelPolicyWriter{
			metadataPolicyWriter: metadataPolicyWriter{
				bundle: metadataPolicyBundle(t), at: time.Unix(1_800_000_000, 0).UTC(),
				allow: map[string]bool{"identity_suspender iam_user:usr_target": true},
			},
		}},
		owner: active,
		pause: paused,
		held: func(_ context.Context, scope domain.ScopeAnchor) (UserUnblockScope, error) {
			requested = append(requested, scope)
			return UserUnblockScope{Account: domain.AccountID(scope.ID)}, nil
		},
	}
	self := kaname.CanonicalDirectSource{
		SourceKind: kaname.CanonicalUserSelf, Recipient: target, ObjectType: "iam_user",
		ObjectID: string(target.ID), SourceID: string(target.ID), Relation: "subject",
	}
	check := func(effects ...domain.AccountID) error {
		return RequireUserUnblockGrant(t.Context(), w, actor, target, nil, nil, []kaname.CanonicalDirectSource{self},
			nil, nil, effects, granteffect.NewProofBudget())
	}
	activeScope := domain.ScopeAnchor{Type: "account", ID: string(active)}
	pausedScope := domain.ScopeAnchor{Type: "account", ID: string(paused)}
	require.NoError(t, check(active))
	require.Equal(t, []domain.ScopeAnchor{activeScope}, requested)
	requested = nil

	// Both memberships are part of the signed decision. The owner source for
	// the active account covers its own effect, and the paused scope still
	// needs its own Grant even though its resource access is currently closed.
	require.ErrorIs(t, check(active, paused), iamerr.ErrPermissionDenied)
	require.Equal(t, []domain.ScopeAnchor{activeScope, pausedScope}, requested)
}
