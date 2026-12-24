// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"testing"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantsource"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
)

func TestMembershipAccessPolicyDeclaresOnlyCommandRelation(t *testing.T) {
	actor := nativeBoundaryActor()
	witness := membershipAccessWitness{
		pair: grantsource.MembershipResumePair{
			MembershipID: "mbr-00000000000000001", AccountID: "acct-native000000000",
			UserID: "usr00000000000000002", Incarnation: "current", Revision: 3,
		}, accountRevision: 7,
	}
	suspend := domain.MembershipAccessChange{
		Account: witness.pair.AccountID, Membership: witness.pair.MembershipID,
		Reason: domain.SuspendForAbuse, Key: "synthetic-policy-key",
	}
	resume := suspend
	resume.Reason, resume.ExpectedRevision = domain.ResumeAfterAbuse, witness.pair.Revision

	for _, test := range []struct {
		change   domain.MembershipAccessChange
		relation string
	}{
		{suspend, "member_remover"},
		{resume, "editor"},
	} {
		request, err := membershipAccessCommandQuestions(actor, test.change, witness)
		require.NoError(t, err)
		require.True(t, request.global)
		require.Equal(t, []domain.AccountID{witness.pair.AccountID}, request.additionalAccounts)
		require.Equal(t, map[nativePolicyQuestion]struct{}{
			{subjectPolicyKey(actor), test.relation, "account", string(test.change.Account)}: {},
		}, request.nativeQuestions.roots)
	}

	require.True(t, witness.matchesTransition(suspend))
	require.False(t, witness.matchesTransition(resume))
	witness.suspended = true
	require.False(t, witness.matchesTransition(suspend))
	require.True(t, witness.matchesTransition(resume))
	resume.ExpectedRevision--
	require.False(t, witness.matchesTransition(resume))
	_, err := membershipAccessCommandQuestions(actor, resume, witness)
	require.NoError(t, err, "stale requests still need a genuine command verdict")

	self := witness
	self.pair.UserID = domain.UserID(actor.ID)
	_, err = membershipAccessCommandQuestions(actor, suspend, self)
	require.NoError(t, err, "a member may request suspension subject to member_remover")
	_, err = membershipAccessCommandQuestions(actor, resume, self)
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)

	resume.Account = "acct-issuer000000000"
	_, err = membershipAccessCommandQuestions(actor, resume, witness)
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
	resume.Account = witness.pair.AccountID
	witness.pair.Incarnation = ""
	_, err = membershipAccessCommandQuestions(actor, resume, witness)
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
}
