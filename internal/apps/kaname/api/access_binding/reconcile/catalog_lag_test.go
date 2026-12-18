// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package reconcile

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/testsupport/publicreadfixture"
)

type lagCoverage struct {
	ReconcileStore
	local, live *catalog.Facts
	scope       BindingScope
	failure     error
	reads       int
}

func (s *lagCoverage) LocalCatalog() *catalog.Facts { return s.local }
func (s *lagCoverage) CurrentCoverage(context.Context, BindingScope) (*catalog.Facts, BindingScope, error) {
	s.reads++
	return s.live, s.scope, s.failure
}

func TestCatalogLag_ProtectsOnlyAnExistingClassReader(t *testing.T) {
	ctx := t.Context()
	doc, err := publicreadfixture.Read(publicreadfixture.ProbemodFile)
	require.NoError(t, err)
	live := sc65Facts(t, doc)
	rules := domain.Rules{{Module: "probemod", Resources: []string{"boxes"}, Verbs: []string{"get", "list"},
		Children: []domain.Rule{{Resources: []string{"items"}, Verbs: []string{"get", "list"}}}}}
	scope := sc65Scope("system_class", "anonymous", rules)
	scope.Active = true
	obj := sc65BoxObject()
	all, err := desiredMembersForObject(live, scope, obj, nil)
	require.NoError(t, err)
	var reader DesiredMember
	for _, m := range all {
		for _, tu := range m.Tuples {
			if tu.Relation == domain.PublicReaderRelation {
				reader = m
			}
		}
	}
	require.Len(t, reader.Tuples, 1)
	member := domain.TargetMember{ObjectType: obj.ObjectType, ObjectID: obj.ObjectID, RuleFP: reader.RuleFP, VerificationStatus: domain.VerificationActive}
	current := []domain.TargetMember{member}
	local := &catalog.Facts{}
	require.Empty(t, missingActiveMembers(live, live, current, nil))
	require.Empty(t, missingActiveMembers(local, live, current, all))
	require.Len(t, missingActiveMembers(live, local, current, nil), 1)
	s := &lagCoverage{local: local, live: live, scope: scope}
	r := &Reconciler{}
	recheck := func(rows ...LedgerRow) []DesiredMember {
		t.Helper()
		view := &emittedView{load: func(context.Context) ([]LedgerRow, error) { return rows, nil }}
		kept, err := r.keepCovered(ctx, s, s, scope, nil, missingActiveMembers(local, local, current, nil), view, &obj, &ancestorMemo{})
		require.NoError(t, err)
		return kept
	}
	row := LedgerRow{Member: desiredCoord(reader), Tuple: reader.Tuples[0]}
	require.Equal(t, []DesiredMember{reader}, recheck(row))
	// No issuance from another coordinate, even for the same tuple.
	other := row
	other.Member.ObjectID += "2"
	kept := recheck(other)
	require.Len(t, kept, 1)
	require.Empty(t, kept[0].Tuples)
	rules[0].Children = nil
	s.scope = sc65Scope("system_class", "anonymous", rules)
	s.scope.Active = true
	require.Empty(t, recheck(row), "снятое вложенное правило не удерживает public_reader")
	// A failed live read must abort before even reading the ledger for withdrawal.
	s.failure = errors.New("catalog unavailable")
	err = r.applyLocalDiff(ctx, s, scope, local, nil, current, nil, nil, &obj, &ancestorMemo{})
	require.ErrorIs(t, err, s.failure)
	require.Equal(t, 4, s.reads)
}
