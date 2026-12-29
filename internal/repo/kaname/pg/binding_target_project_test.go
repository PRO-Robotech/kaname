// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func targetProjectExample() (domain.AccessBinding, domain.Role) {
	b := domain.AccessBinding{
		ID: "binding", Scope: domain.ScopeAccount, ResourceType: "account", ResourceID: "a",
		RoleID: "r", GrantedByUserID: "owner", Status: domain.AccessBindingStatusActive,
		SubjectType: domain.SubjectTypeUser, SubjectID: "u", Subjects: []domain.Subject{{Type: domain.SubjectTypeUser, ID: "u"}},
		Target: domain.AccessTarget{Resources: []domain.ResourceRef{{Type: "iam.project", ID: "p"}}},
	}
	r := domain.Role{ID: b.RoleID, AccountID: "a", Rules: domain.Rules{{Module: "iam", Resources: []string{"project"}, Verbs: []string{"get"}}}}
	r.Lifecycle.State = domain.RoleLifecycleDeclared
	return b, r
}

func TestBindingTargetProjectEligibility(t *testing.T) {
	b, r := targetProjectExample()
	require.True(t, eligibleTargetProject(b, r))
	t.Run("subject_id", func(t *testing.T) {
		// The normal RR capture rejects a disagreement with the old first
		// subject before the eligibility check can see the binding.
		row := resourceSourceRow{value: json.RawMessage(`{"binding_id":"binding","subject_type":"user","subject_id":"other","ordinal":0}`)}
		_, err := resourceCapturedSubjects(b, []resourceSourceRow{row})
		require.ErrorContains(t, err, "disagrees")
		row.value = json.RawMessage(`{"binding_id":"binding","subject_type":"user","subject_id":"u","ordinal":0}`)
		got, err := resourceCapturedSubjects(b, []resourceSourceRow{row})
		require.NoError(t, err)
		require.Equal(t, b.Subjects, got)
	})
	r.Rules[0].ResourceNames = []string{"p"}
	require.True(t, eligibleTargetProject(b, r))
	for _, tc := range []struct {
		name   string
		change func(*domain.AccessBinding)
	}{
		{"scope", func(b *domain.AccessBinding) { b.Scope = domain.ScopeProject }},
		{"anchor", func(b *domain.AccessBinding) { b.ResourceType = "project" }},
		{"account", func(b *domain.AccessBinding) { b.ResourceID = "" }},
		{"status", func(b *domain.AccessBinding) { b.Status = domain.AccessBindingStatusRevoked }},
		{"revocation", func(b *domain.AccessBinding) { b.RevokedAt = new(time.Time) }},
		{"delegation", func(b *domain.AccessBinding) { b.DelegationID = "d" }},
		{"relation", func(b *domain.AccessBinding) { b.GrantedRelation = "reader" }},
		{"issuer", func(b *domain.AccessBinding) { b.GrantedByUserID = "" }},
		{"wide", func(b *domain.AccessBinding) { b.Target.AllInScope = true }},
		{"no_target", func(b *domain.AccessBinding) { b.Target.Resources = nil }},
		{"many_targets", func(b *domain.AccessBinding) {
			b.Target.Resources = append(b.Target.Resources, domain.ResourceRef{Type: "iam.project", ID: "q"})
		}},
		{"other_type", func(b *domain.AccessBinding) { b.Target.Resources[0].Type = "iam.account" }},
		{"empty", func(b *domain.AccessBinding) { b.Target.Resources[0].ID = "" }},
		{"wildcard", func(b *domain.AccessBinding) { b.Target.Resources[0].ID = "*" }},
		{"bad_name", func(b *domain.AccessBinding) { b.Target.Resources[0].ID = "proj:1" }},
		{"no_subject", func(b *domain.AccessBinding) { b.Subjects = nil }},
		{"subjects", func(b *domain.AccessBinding) {
			b.Subjects = append(b.Subjects, domain.Subject{Type: domain.SubjectTypeUser, ID: "second"})
		}},
		{"class", func(b *domain.AccessBinding) {
			b.SubjectType = domain.SubjectTypeServiceAccount
			b.Subjects[0].Type = b.SubjectType
		}},
		{"empty_subject", func(b *domain.AccessBinding) { b.SubjectID = ""; b.Subjects[0].ID = b.SubjectID }},
		{"all_users", func(b *domain.AccessBinding) { b.SubjectID = "*"; b.Subjects[0].ID = b.SubjectID }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, r := targetProjectExample()
			tc.change(&b)
			require.False(t, eligibleTargetProject(b, r))
		})
	}
	for _, tc := range []struct {
		name   string
		change func(*domain.Role)
	}{
		{"role_id", func(r *domain.Role) { r.ID = "other" }},
		{"owner", func(r *domain.Role) { r.AccountID = "other" }},
		{"state", func(r *domain.Role) { r.Lifecycle.State = domain.RoleLifecycleWithdrawn }},
		{"empty_rules", func(r *domain.Role) { r.Rules = nil }},
		{"two_rules", func(r *domain.Role) { r.Rules = append(r.Rules, r.Rules[0]) }},
		{"module", func(r *domain.Role) { r.Rules[0].Module = "app" }},
		{"resources", func(r *domain.Role) { r.Rules[0].Resources = []string{"project", "account"} }},
		{"verbs", func(r *domain.Role) { r.Rules[0].Verbs = []string{"get", "list"} }},
		{"children", func(r *domain.Role) { r.Rules[0].Children = []domain.Rule{{}} }},
		{"creator", func(r *domain.Role) { r.Rules[0].CreatedBySubject = true }},
		{"labels", func(r *domain.Role) { r.Rules[0].MatchLabels = map[string]string{"team": "a"} }},
		{"access_labels", func(r *domain.Role) { r.Rules[0].MatchAccessLabels = map[string]string{"area": "b"} }},
		{"names", func(r *domain.Role) { r.Rules[0].ResourceNames = []string{"p", "q"} }},
		{"mismatch", func(r *domain.Role) { r.Rules[0].ResourceNames = []string{"q"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, r := targetProjectExample()
			tc.change(&r)
			require.False(t, eligibleTargetProject(b, r))
		})
	}
}

func TestBindingTargetProjectSelector(t *testing.T) {
	_, role := targetProjectExample()
	raw := map[string]any{
		"role_id": "r", "arm": "anchor", "live": true, "object_types": []string{"iam.project"},
		"verbs_by_type": map[string][]string{"iam.project": {"get"}}, "resource_names": []string{},
		"container_type": nil, "created_by_subject": false, "match_labels": map[string]string{}, "match_access_labels": map[string]string{},
	}
	row := func() resourceSourceRow {
		b, err := json.Marshal(raw)
		require.NoError(t, err)
		return resourceSourceRow{value: b}
	}
	check := func(want bool, rows ...resourceSourceRow) {
		t.Helper()
		ok, err := targetProjectSelector(role, rows)
		require.NoError(t, err)
		require.Equal(t, want, ok)
	}
	check(true, row())
	check(false)
	check(false, row(), row())
	_, err := targetProjectSelector(role, []resourceSourceRow{{value: []byte("{")}})
	require.Error(t, err)
	for _, tc := range []struct {
		key string
		bad any
	}{
		{"role_id", "another"}, {"live", false}, {"arm", "names"}, {"object_types", []string{"iam.project", "iam.user"}},
		{"verbs_by_type", map[string][]string{"iam.project": {"list"}}}, {"resource_names", nil},
		{"container_type", "iam.account"}, {"created_by_subject", nil}, {"match_labels", map[string]string{"k": "v"}}, {"match_access_labels", nil},
	} {
		t.Run(tc.key, func(t *testing.T) {
			prev := raw[tc.key]
			defer func() { raw[tc.key] = prev }()
			raw[tc.key] = tc.bad
			ok, err := targetProjectSelector(role, []resourceSourceRow{row()})
			require.NoError(t, err)
			require.False(t, ok)
		})
	}
	raw["arm"] = "names"
	raw["resource_names"] = []string{"p"}
	role.Rules[0].ResourceNames = []string{"p"}
	check(true, row())
	raw["resource_names"] = []string{"q"}
	check(false, row())
}

func TestBindingTargetProjectInventory(t *testing.T) {
	p := bindingTargetProject{account: "a", project: "p"}
	current := reconcile.MemberCoord{ObjectType: "iam.project", ObjectID: "p"}
	account := reconcile.MemberCoord{ObjectType: "iam.account", ObjectID: "a"}
	inv := &bindingInventoryStore{members: map[reconcile.MemberCoord][]domain.TargetMember{current: nil}, ledger: map[reconcile.MemberCoord][]domain.MembershipTuple{account: nil, {}: nil}}
	require.True(t, p.covers(inv))
	for _, other := range []reconcile.MemberCoord{
		{ObjectType: "iam.project", ObjectID: "old"}, {ObjectType: "iam.project", ObjectID: "a"}, {ObjectType: "iam.account", ObjectID: "p"}, {ObjectType: "iam.user", ObjectID: "p"},
	} {
		inv.members[other] = nil
		require.False(t, p.covers(inv))
		delete(inv.members, other)
		inv.ledger[other] = nil
		require.False(t, p.covers(inv))
		delete(inv.ledger, other)
	}
	require.True(t, p.covers(inv))
}

type pointCatalogFixture struct {
	pair, previous string
	v5, point      int
	ledger         bool
}

var point213 = pointCatalogFixture{"valid", "valid", 1, 1, true}
var point212 = pointCatalogFixture{"absent", "valid", 1, 0, true}

func pointTestReader(t *testing.T, c pointCatalogFixture, rows, reads int) (*bindingSequenceCapture, *bindingProjectionQueryTx, *int) {
	t.Helper()
	budget := &relverdict.AdministrativeReadBudget{}
	require.NoError(t, budget.Charge(budget.RemainingRows()-rows, budget.RemainingReads()-reads))
	calls := 0
	tx := &bindingProjectionQueryTx{query: func(sql string, args []any) pgx.Row {
		calls++
		require.Equal(t, bindingTargetProjectCatalog, sql)
		require.Equal(t, []any{bindingTargetProjectCapture, bindingTargetProjectCaptureBody, bindingTargetProjectProof, bindingTargetProjectProofBody,
			bindingProjectionCapture, bindingProjectionCaptureBody, bindingProjectionRebase, bindingProjectionRebaseBody,
			bindingProjectionProof, bindingProjectionProofBody}, args)
		return bindingProjectionQueryRow(func(dest ...any) error {
			require.Len(t, dest, 5)
			*dest[0].(*string) = c.pair
			*dest[1].(*string) = c.previous
			*dest[2].(*int) = c.v5
			*dest[3].(*int) = c.point
			*dest[4].(*bool) = c.ledger
			return nil
		})
	}}
	s := &bindingSequenceCapture{parents: &resourceParentCapture{tx: tx, source: &resourceSourceCapture{budget: budget}}}
	return s, tx, &calls
}

func TestBindingTargetProjectCatalog(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name             string
		catalog          pointCatalogFixture
		enabled, invalid bool
	}{
		{"current", point213, true, false},
		{"previous", point212, false, false},
		{"older", pointCatalogFixture{"absent", "absent", 0, 0, true}, false, false},
		{"partial", pointCatalogFixture{"invalid", "valid", 1, 1, true}, false, true},
		{"precursor", pointCatalogFixture{"valid", "invalid", 1, 1, true}, false, true},
		{"missing", pointCatalogFixture{"absent", "valid", 1, 1, true}, false, true},
		{"unrecorded", pointCatalogFixture{"valid", "valid", 1, 0, true}, false, true},
		{"no_projection", pointCatalogFixture{"valid", "absent", 0, 1, true}, false, true},
		{"duplicate", pointCatalogFixture{"valid", "valid", 1, 2, true}, false, true},
		{"wrong_ledger", pointCatalogFixture{"valid", "valid", 1, 1, false}, false, true},
		{"projection_missing", pointCatalogFixture{"absent", "absent", 1, 0, true}, false, true},
		{"projection_unrecorded", pointCatalogFixture{"absent", "valid", 0, 0, true}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, tx, calls := pointTestReader(t, tc.catalog, 7, 1)
			enabled, err := s.targetProjectInstalled(ctx, tx)
			require.Equal(t, tc.enabled, enabled)
			if tc.invalid {
				require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, 1, *calls)
			require.Zero(t, s.parents.source.budget.RemainingRows())
			require.Zero(t, s.parents.source.budget.RemainingReads())
		})
	}
	for _, tc := range []struct {
		name        string
		rows, reads int
	}{
		{"one_row_short", 6, 1}, {"one_read_short", 7, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, tx, calls := pointTestReader(t, point213, tc.rows, tc.reads)
			enabled, err := s.targetProjectInstalled(ctx, tx)
			require.False(t, enabled)
			require.ErrorIs(t, err, kaname.ErrSourceReadLimit)
			require.Zero(t, *calls)
		})
	}
	t.Run("historical", func(t *testing.T) {
		for _, installed := range []bool{true, false} {
			s, tx, calls := pointTestReader(t, point212, 7, 1)
			s.targetCatalogChecked = true
			s.targetCatalogInstalled = installed
			err := s.confirmTargetProject(ctx, tx, nil)
			if installed {
				var conflict *bindingSnapshotConflict
				require.ErrorAs(t, err, &conflict)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, 1, *calls)
		}
		partial := point213
		partial.pair = "invalid"
		s, tx, calls := pointTestReader(t, partial, 7, 1)
		s.targetCatalogChecked = true
		s.targetCatalogInstalled = true
		require.ErrorIs(t, s.confirmTargetProject(ctx, tx, nil), kaname.ErrSourceUnconfirmed)
		require.Equal(t, 1, *calls)
	})
	t.Run("confirm", func(t *testing.T) {
		s, tx, calls := pointTestReader(t, point213, 7, 1)
		s.targetProject = &bindingTargetProject{}
		require.ErrorIs(t, s.confirmTargetProject(ctx, tx, []string{}), kaname.ErrSourceUnconfirmed)
		s.projectionDeltaReady = true
		require.ErrorIs(t, s.confirmTargetProject(ctx, tx, nil), kaname.ErrSourceUnconfirmed)
		s.projectionDeltaReady = false
		s.registrationDeltaReady = true
		require.ErrorIs(t, s.confirmTargetProject(ctx, tx, nil), kaname.ErrSourceUnconfirmed)
		s.registrationDeltaReady = false
		require.Zero(t, *calls)
		require.NoError(t, s.confirmTargetProject(ctx, tx, nil))
		require.Equal(t, 1, *calls)
	})
}

func TestBindingTargetProjectFailure(t *testing.T) {
	entry := &pgconn.PgError{Code: "42883", Routine: "ParseFuncOrColumn", Position: 22, Message: "function " + bindingTargetProjectCapture + " does not exist"}
	helper := &pgconn.PgError{Code: "42883", Routine: "ParseFuncOrColumn", InternalPosition: 12,
		Message: "function " + bindingTargetProjectProof + " does not exist", Where: "PL/pgSQL function " + bindingTargetProjectCapture,
		InternalQuery: "SELECT kaname._authority_binding_stage_target_project_coordinates_v1(source_index,binding,role_projection,p_rows-used_rows)"}
	ctx := context.Background()
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	partial := point213
	partial.pair = "invalid"
	other := *entry
	other.Message = "function other() does not exist"
	wrongRoutine := *entry
	wrongRoutine.Routine = "other"
	otherCode := *entry
	otherCode.Code = "42501"
	otherContext := *helper
	otherContext.InternalQuery = "SELECT other()"
	cleanup := preparedEntryFailure(entry, errors.New("rollback"))
	for _, tc := range []struct {
		name    string
		ctx     context.Context
		catalog pointCatalogFixture
		cause   error
		calls   int
		retry   bool
	}{
		{"entry", ctx, point212, entry, 1, true}, {"helper", ctx, point212, helper, 1, true},
		{"present", ctx, point213, entry, 1, false}, {"partial", ctx, partial, entry, 1, false},
		{"missing_projection", ctx, pointCatalogFixture{"absent", "absent", 0, 0, true}, entry, 1, false},
		{"different_function", ctx, point212, &other, 0, false}, {"routine", ctx, point212, &wrongRoutine, 0, false},
		{"code", ctx, point212, &otherCode, 0, false}, {"context", ctx, point212, &otherContext, 0, false},
		{"cancel", cancelled, point212, entry, 0, false}, {"rollback_failed", ctx, point212, cleanup, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, tx, calls := pointTestReader(t, tc.catalog, 7, 1)
			s.targetProject = &bindingTargetProject{}
			s.projectCensus = "target_v1"
			err := s.targetProjectFailure(tc.ctx, tx, tc.cause)
			require.ErrorIs(t, err, tc.cause)
			var conflict *bindingSnapshotConflict
			require.Equal(t, tc.retry, errors.As(err, &conflict))
			require.Equal(t, tc.calls, *calls)
		})
	}
}
