// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package seed

import (
	"context"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	"github.com/stretchr/testify/require"
)

type registrationPlanStore struct {
	calls int
	plan  RegistrationWriterPlan
}

func (s *registrationPlanStore) ApplyRegistrationAccountWriters(_ context.Context, plan RegistrationWriterPlan) error {
	s.calls++
	s.plan = plan
	return nil
}

func TestRegistrationWriterPlanCanonicalizesExactInitialScopes(t *testing.T) {
	roster, err := moduleidentity.Parse([]string{"modules/kacho-nlb=module-writer", "readers/kacho-geo=data-plane"})
	require.NoError(t, err)
	projectA, projectB := "prj00000000000000001", "prj00000000000000002"
	valid := []domain.RegistrationInitialScope{
		{ProjectID: projectB, ResourceTypes: []string{"loadbalancer.targetGroup", "loadbalancer.networkLoadBalancer"}},
		{ProjectID: projectA, ResourceTypes: []string{"loadbalancer.targetGroup"}},
	}
	assignment := domain.RegistrationAccountWriter{AssignmentID: "scoped", AccountID: "acc00000000000000001", Module: "nlb", InitialRegistrationScopes: valid}
	store := &registrationPlanStore{}
	require.NoError(t, ApplyRegistrationAccountWriters(context.Background(), store, roster,
		RegistrationWriterPlan{Assignments: []domain.RegistrationAccountWriter{assignment}}))
	require.Equal(t, []domain.RegistrationInitialScope{
		{ProjectID: projectA, ResourceTypes: []string{"loadbalancer.targetGroup"}},
		{ProjectID: projectB, ResourceTypes: []string{"loadbalancer.networkLoadBalancer", "loadbalancer.targetGroup"}},
	}, store.plan.Assignments[0].InitialRegistrationScopes)
	require.Equal(t, projectB, valid[0].ProjectID)
	require.Equal(t, "loadbalancer.targetGroup", valid[0].ResourceTypes[0])

	for _, tc := range []struct {
		name   string
		module string
		scopes []domain.RegistrationInitialScope
	}{
		{"repeated project", "nlb", append(valid, valid[0])},
		{"noncanonical project", "nlb", []domain.RegistrationInitialScope{{ProjectID: " " + projectA, ResourceTypes: valid[0].ResourceTypes}}},
		{"empty types", "nlb", []domain.RegistrationInitialScope{{ProjectID: projectA}}},
		{"repeated type", "nlb", []domain.RegistrationInitialScope{{ProjectID: projectA, ResourceTypes: []string{"loadbalancer.targetGroup", "loadbalancer.targetGroup"}}}},
		{"service alias instead of catalog module", "nlb", []domain.RegistrationInitialScope{{ProjectID: projectA, ResourceTypes: []string{"nlb.targetGroup"}}}},
		{"wildcard", "nlb", []domain.RegistrationInitialScope{{ProjectID: projectA, ResourceTypes: []string{"loadbalancer.*"}}}},
		{"extra segment", "nlb", []domain.RegistrationInitialScope{{ProjectID: projectA, ResourceTypes: []string{"loadbalancer.group.target"}}}},
		{"foreign module", "nlb", []domain.RegistrationInitialScope{{ProjectID: projectA, ResourceTypes: []string{"registry.registries"}}}},
		{"non-writer profile", "geo", []domain.RegistrationInitialScope{{ProjectID: projectA, ResourceTypes: []string{"geo.region"}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := assignment
			a.Module = tc.module
			a.InitialRegistrationScopes = tc.scopes
			store := &registrationPlanStore{}
			require.ErrorContains(t, ApplyRegistrationAccountWriters(context.Background(), store, roster,
				RegistrationWriterPlan{Assignments: []domain.RegistrationAccountWriter{a}}), "initial_registration_scopes")
			require.Zero(t, store.calls)
		})
	}
}
func TestRegistrationWriterPlan_ValidatesEntireBatchAgainstExistingRoster(t *testing.T) {
	roster, err := moduleidentity.Parse([]string{"modules/kacho-registry=module-writer"})
	require.NoError(t, err)
	valid := domain.RegistrationAccountWriter{AssignmentID: "installation-1", AccountID: "acc-a", Module: "registry"}
	for _, bad := range []domain.RegistrationAccountWriter{
		{AssignmentID: "", AccountID: "acc-a", Module: "registry"},
		{AssignmentID: "star", AccountID: "*", Module: "registry"},
		{AssignmentID: "unknown-module", AccountID: "acc-a", Module: "vpc"},
		valid,
	} {
		s := &registrationPlanStore{}
		err := ApplyRegistrationAccountWriters(context.Background(), s, roster, RegistrationWriterPlan{Assignments: []domain.RegistrationAccountWriter{valid, bad}})
		require.Error(t, err)
		require.Zero(t, s.calls)
	}
	s := &registrationPlanStore{}
	require.NoError(t, ApplyRegistrationAccountWriters(context.Background(), s, roster, RegistrationWriterPlan{Assignments: []domain.RegistrationAccountWriter{valid}}))
	require.Equal(t, 1, s.calls)
	s = &registrationPlanStore{}
	require.NoError(t, ApplyRegistrationAccountWriters(context.Background(), s, roster, RegistrationWriterPlan{Assignments: []domain.RegistrationAccountWriter{}}))
	require.Equal(t, 1, s.calls)
}
