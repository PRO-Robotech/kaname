// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantsource"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
)

func TestMembershipResumeDecisionRequiresTheHeldPairAndClock(t *testing.T) {
	actor := nativeBoundaryActor()
	bundle := nativeBoundaryBundle(t)
	at := time.Now().UTC()
	pair := grantsource.MembershipResumePair{
		MembershipID: "mbr-00000000000000001", AccountID: "acct-native000000000",
		UserID: "usr00000000000000002", Incarnation: "current", Revision: 3,
	}
	target := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(pair.UserID)}
	budget := &relverdict.AdministrativeReadBudget{}
	tx := &struct{ pgx.Tx }{}
	w := &authorityWriteTx{
		writeTx:        &writeTx{readTx: readTx{tx: tx}},
		fence:          authorityFence{mode: kaname.AuthorityFenceGlobal, decisionAt: at},
		producerBudget: budget,
		population:     &policyPopulationToken{generation: "1", revision: "0", count: 1},
		policyGuards:   map[string]bool{subjectPolicyKey(actor): true, subjectPolicyKey(target): true},
		nativeRead: &protectedNativeRead{global: true, budget: budget,
			boundary: &nativeReadBoundary{bundle: bundle}},
	}
	s := &membershipResumeSources{accountRevision: 7, population: grantsource.MembershipResumePopulation{
		Pair: pair, Cutoff: at.Add(-time.Second),
	}}
	d := membershipResumeDecision{
		plannedSemanticWriteTx: &plannedSemanticWriteTx{
			semanticAuthorityWriteTx: &semanticAuthorityWriteTx{authorityWriteTx: w, bundle: bundle, checker: &membershipResumeIssuerTestChecker{}},
			actor:                    actor, nativeDeclared: true,
		},
		held: &membershipResumeHeldSources{sources: s, tx: tx, budget: budget},
		pair: pair, operator: actor, accountRevision: 7, work: granteffect.NewProofBudget(),
	}
	require.True(t, d.protects(actor, pair, at))
	refuse := func(p grantsource.MembershipResumePair) {
		t.Helper()
		_, err := d.HeldMembershipResume(t.Context(), actor, p, at)
		require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
	}
	stale := pair
	stale.Incarnation = "retired"
	refuse(stale)
	stale = pair
	stale.Revision--
	refuse(stale)
	require.False(t, d.protects(target, pair, at))
	require.ErrorIs(t, d.requireGrant(t.Context(), at.Add(time.Microsecond)), kaname.ErrSourceUnconfirmed)
	s.accountRevision++
	refuse(pair)
	s.accountRevision--
	d.held.tx = &struct{ pgx.Tx }{}
	refuse(pair)
	d.held.tx = tx
	d.held.budget = &relverdict.AdministrativeReadBudget{}
	refuse(pair)
	d.held.budget = budget
	require.True(t, d.protects(actor, pair, at))
	delete(w.policyGuards, subjectPolicyKey(target))
	refuse(pair)
	w.policyGuards[subjectPolicyKey(target)] = true
	w.closed = true
	refuse(pair)
}

func TestMembershipResumePlanIncludesEveryReturningScope(t *testing.T) {
	actor := nativeBoundaryActor()
	const a, b = "acct-native000000000", "acct-issuer000000000"
	now := time.Now().UTC()
	pop := grantsource.MembershipResumePopulation{
		Pair: grantsource.MembershipResumePair{
			MembershipID: "mbr-00000000000000001", AccountID: a,
			UserID: "usr00000000000000002", Incarnation: "current", Revision: 3,
		},
		Cutoff: now,
	}
	empty, err := membershipResumeQuestions(actor, pop, nil)
	require.NoError(t, err)
	require.True(t, empty.global)
	require.Equal(t, []domain.AccountID{a}, empty.additionalAccounts)
	require.Len(t, empty.nativeQuestions.roots, 1)
	require.Contains(t, empty.nativeQuestions.roots, nativePolicyQuestion{subjectPolicyKey(actor), "editor", "account", a})
	target := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(pop.Pair.UserID)}
	require.Equal(t, []domain.Subject{target}, empty.mutationSubjects)
	_, err = membershipResumeQuestions(target, pop, nil)
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)

	path := grantsource.MembershipResumeBinding{
		BindingSource: grantsource.BindingSource{Role: &domain.Role{ID: domain.SystemViewerRoleID}},
		Anchor:        domain.ScopeAnchor{Type: "account", ID: b}, AnchorAccount: b, CarrierAccount: a,
	}
	expired := path
	expired.Anchor = domain.ScopeAnchor{Type: "account", ID: a}
	expired.Binding.ExpiresAt = &now
	pop.Bindings = []grantsource.MembershipResumeBinding{path, path, expired}
	req, err := membershipResumeQuestions(actor, pop, nil)
	require.NoError(t, err)
	require.Equal(t, []domain.RoleID{domain.SystemViewerRoleID}, req.readRoles)
	require.Contains(t, req.nativeQuestions.roots, nativePolicyQuestion{subjectPolicyKey(actor), "admin", "account", b})
	require.NotContains(t, req.nativeQuestions.roots, nativePolicyQuestion{subjectPolicyKey(actor), "admin", "account", a})
}
