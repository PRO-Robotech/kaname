// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/group"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
)

type membershipResumeIssuerTestChecker struct{ checks []string }

func (c *membershipResumeIssuerTestChecker) Check(_ context.Context, _, _, object string) (bool, error) {
	c.checks = append(c.checks, object)
	return true, nil
}

type membershipResumeIssuerTestGroups struct {
	group.ReaderIface
	rows []domain.Group
}

func (r membershipResumeIssuerTestGroups) List(context.Context, group.ListFilter) ([]domain.Group, string, error) {
	return r.rows, "next-group", nil
}

type membershipResumeIssuerTestBindings struct {
	access_binding.ReaderIface
	rows []domain.AccessBinding
}

func (r membershipResumeIssuerTestBindings) ListBySubject(context.Context, domain.SubjectType, domain.SubjectID, access_binding.PageFilter) ([]domain.AccessBinding, string, error) {
	return r.rows, "next-binding", nil
}

func TestMembershipResumeIssuerFiltersCurrentPathsAndBindsDecision(t *testing.T) {
	const (
		paused  = "acct-native000000000"
		stopped = "acct-stopped00000000"
		active  = "acct-issuer000000000"
	)
	ctx := t.Context()
	actor := nativeBoundaryActor()
	bundle := nativeBoundaryBundle(t)
	at := time.Now().UTC()
	budget := &relverdict.AdministrativeReadBudget{}
	native := &membershipResumeIssuerTestChecker{}
	writer := &plannedSemanticWriteTx{
		semanticAuthorityWriteTx: &semanticAuthorityWriteTx{
			authorityWriteTx: &authorityWriteTx{
				writeTx:        &writeTx{readTx: readTx{tx: &struct{ pgx.Tx }{}}},
				fence:          authorityFence{mode: kaname.AuthorityFenceGlobal, decisionAt: at},
				producerBudget: budget,
				population:     &policyPopulationToken{generation: "1", revision: "0", count: 1},
				nativeRead: &protectedNativeRead{global: true, budget: budget, boundary: &nativeReadBoundary{
					bundle: bundle,
					questions: map[nativePolicyQuestion]nativeReadShape{
						{subjectPolicyKey(actor), "editor", "account", paused}:  {},
						{subjectPolicyKey(actor), "editor", "account", stopped}: {},
					},
				}},
			},
			bundle: bundle, checker: native,
		},
		actor: actor, nativeDeclared: true,
	}
	_, err := writer.MembershipResumeIssuer(ctx, actor, at.Add(time.Second))
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
	got, err := writer.MembershipResumeIssuer(ctx, actor, at)
	require.NoError(t, err)
	view := got.(*membershipResumeIssuer)
	view.paths = map[domain.ScopeAnchor]membershipResumeIssuerPath{
		membershipResumeIssuerAccount(paused):            {active: true},
		membershipResumeIssuerAccount(stopped):           {},
		membershipResumeIssuerAccount(active):            {active: true, membershipAllowed: true},
		{Type: "cluster", ID: domain.ClusterSingletonID}: {active: true, membershipAllowed: true},
	}
	// A paused membership cannot preempt a positive, already planned native
	// answer on an active tenant. The native implementation filters its sources.
	check := view.SemanticRelationChecker()
	allowed, err := check.Check(ctx, subjectPolicyKey(actor), "editor", "account:"+paused)
	require.NoError(t, err)
	require.True(t, allowed)
	allowed, err = check.Check(ctx, subjectPolicyKey(actor), "editor", "account:"+stopped)
	require.NoError(t, err)
	require.False(t, allowed)
	_, err = check.Check(ctx, subjectPolicyKey(actor), "editor", "account:"+active)
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed, "an undeclared question cannot extend the held plan")
	require.Equal(t, []string{"account:" + paused}, native.checks)

	newGroup := func() domain.GroupID { return domain.GroupID(ids.NewID(domain.PrefixGroup)) }
	pausedGroup, activeGroup := newGroup(), newGroup()
	groups := membershipResumeIssuerGroups{issuer: view, ReaderIface: membershipResumeIssuerTestGroups{rows: []domain.Group{
		{ID: pausedGroup, AccountID: paused},
		{ID: newGroup(), AccountID: stopped},
		{ID: activeGroup, AccountID: active},
	}}}
	remaining := budget.RemainingRows()
	kept, next, err := groups.List(ctx, group.ListFilter{Member: &actor})
	require.NoError(t, err)
	require.Equal(t, []domain.Group{{ID: activeGroup, AccountID: active}}, kept)
	require.Equal(t, "next-group", next)
	require.Equal(t, remaining-3, budget.RemainingRows(), "discarded rows and lookahead use the shared budget")

	newBinding := func() domain.AccessBindingID { return domain.AccessBindingID(ids.NewID(domain.PrefixAccessBinding)) }
	activeBinding, clusterBinding := newBinding(), newBinding()
	bindings := membershipResumeIssuerBindings{issuer: view, ReaderIface: membershipResumeIssuerTestBindings{rows: []domain.AccessBinding{
		{ID: newBinding(), ResourceType: "account", ResourceID: paused},
		{ID: newBinding(), ResourceType: "account", ResourceID: stopped},
		{ID: activeBinding, ResourceType: "account", ResourceID: active},
		{ID: clusterBinding, ResourceType: "cluster", ResourceID: domain.ClusterSingletonID},
	}}}
	_, _, err = bindings.ListBySubject(ctx, domain.SubjectTypeGroup, domain.SubjectID(pausedGroup), access_binding.PageFilter{})
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
	bs, next, err := bindings.ListBySubject(ctx, actor.Type, actor.ID, access_binding.PageFilter{})
	require.NoError(t, err)
	require.Equal(t, []domain.AccessBinding{
		{ID: activeBinding, ResourceType: "account", ResourceID: active},
		{ID: clusterBinding, ResourceType: "cluster", ResourceID: domain.ClusterSingletonID},
	}, bs)
	require.Equal(t, "next-binding", next)

	writer.fence.decisionAt = at.Add(time.Second)
	_, err = check.Check(ctx, subjectPolicyKey(actor), "editor", "account:"+paused)
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed, "reclocking invalidates an existing issuer view")
}
