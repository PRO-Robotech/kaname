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

func TestMembershipResumeEffectCoverage(t *testing.T) {
	bundle := nativeBoundaryBundle(t)
	user := nativeBoundaryActor()
	accountGet := func(id string) membershipResumeEffectSet {
		set := bundle.CompileDirect(granteffect.Direct{
			SourceID: id, ObjectType: "account", ObjectID: id, Relation: "v_get", Recipient: user,
		})
		require.True(t, set.Complete(), "%+v", set.Obligations())
		n, _, _ := set.Cost()
		require.Positive(t, n)
		return membershipResumeEffectSet{set: set, owner: domain.AccountID(id), objectType: "account", objectID: id}
	}
	a, b := accountGet("account-a"), accountGet("account-b")
	t.Run("full coverage", func(t *testing.T) {
		returns, err := returningMembershipEffect(granteffect.NewProofBudget(), a, []membershipResumeEffectSet{a}, nil)
		require.NoError(t, err)
		require.False(t, returns)
	})
	t.Run("disjoint tenant grant", func(t *testing.T) {
		returns, err := returningMembershipEffect(granteffect.NewProofBudget(), a, []membershipResumeEffectSet{b}, nil)
		require.NoError(t, err)
		require.True(t, returns)
	})
	t.Run("partial overlapping grant", func(t *testing.T) {
		candidate := membershipResumeEffectSet{set: granteffect.Union(a.set, b.set)}
		returns, err := returningMembershipEffect(granteffect.NewProofBudget(), candidate, []membershipResumeEffectSet{a}, nil)
		require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
		require.ErrorIs(t, err, errMembershipPartialCoverage)
		require.False(t, returns)
	})
	t.Run("a confirmed overlap cannot mask an uncertain source", func(t *testing.T) {
		candidate := membershipResumeEffectSet{set: granteffect.Union(a.set, b.set)}
		returns, err := returningMembershipEffect(granteffect.NewProofBudget(), candidate, []membershipResumeEffectSet{a}, []membershipResumeEffectSet{b})
		require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
		require.NotErrorIs(t, err, errMembershipPartialCoverage)
		require.False(t, returns)
	})
	t.Run("unconfirmed old producer", func(t *testing.T) {
		returns, err := returningMembershipEffect(granteffect.NewProofBudget(), a, nil, []membershipResumeEffectSet{a})
		require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
		require.False(t, returns)
	})
	t.Run("old producer expires first", func(t *testing.T) {
		soon := time.Unix(100, 0)
		shorter := a
		shorter.expiresAt = &soon
		returns, err := returningMembershipEffect(granteffect.NewProofBudget(), a, []membershipResumeEffectSet{shorter}, nil)
		require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
		require.False(t, returns)
	})
}

func TestMembershipResumeEffectIndependentAndGroupPaths(t *testing.T) {
	const a, b, c domain.AccountID = "account-a", "account-b", "account-c"
	gates := map[domain.AccountID]membershipResumeAccessGate{
		"": {true, true},
		a:  {false, true},
		b:  {true, true},
		c:  {false, false},
	}
	directB := membershipResumeEffectPath{account: b}
	review := membershipResumeEffectReview{paths: []membershipResumeEffectPath{directB}}
	review.applyGates(gates)
	require.Equal(t, []membershipResumeEffectPath{directB}, review.paths)
	require.False(t, review.hasReturningPaths())

	review.paths = []membershipResumeEffectPath{
		{account: a, groupAccount: b}, // group in B can still be a source in A
		{account: b, groupAccount: a}, // resuming A restores paths into B
		{groupAccount: a},             // includes global targets reached through A
		{account: a, groupAccount: c}, // another paused hop still blocks the path
		directB,
	}
	review.applyGates(gates)
	require.Equal(t, []membershipResumeEffectPath{
		{account: a, groupAccount: b, returns: true},
		{account: b, groupAccount: a, returns: true},
		{groupAccount: a, returns: true},
		directB,
	}, review.paths)
}

func TestMembershipResumeEffectFoldedAccount(t *testing.T) {
	require.Equal(t, domain.AccountID("account-a"), membershipResumeFoldedAccount("project", "account-a", ""))
	require.Equal(t, domain.AccountID("account-b"), membershipResumeFoldedAccount("project", "account-b", "account-a"))
	require.Equal(t, domain.AccountID("account-a"), membershipResumeFoldedAccount("iam_user", "", "account-a"))
	require.Empty(t, membershipResumeFoldedAccount("iam_user", "", ""))
}
