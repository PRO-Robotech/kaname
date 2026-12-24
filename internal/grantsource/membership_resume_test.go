// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package grantsource

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/account"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/group"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/project"
)

type membershipResumeReader struct {
	*bindingWriter
	accounts resumeAccounts
	projects resumeProjects
	reads    int
	maxReads int
}

func (r *membershipResumeReader) Accounts() account.ReaderIface { return &r.accounts }
func (r *membershipResumeReader) Projects() project.ReaderIface { return &r.projects }
func (r *membershipResumeReader) ChargeSourceRead(cost kaname.SourceReadCost) error {
	r.reads += cost.Reads
	if r.maxReads > 0 && r.reads > r.maxReads {
		return kaname.ErrSourceReadLimit
	}
	return nil
}

type resumeAccounts struct {
	account.ReaderIface
	reads []domain.AccountID
}

func (r *resumeAccounts) Get(_ context.Context, id domain.AccountID) (domain.Account, error) {
	r.reads = append(r.reads, id)
	return domain.Account{ID: id}, nil
}

type resumeProjects struct {
	project.ReaderIface
	owners map[domain.ProjectID]domain.AccountID
	reads  []domain.ProjectID
}

func (r *resumeProjects) Get(_ context.Context, id domain.ProjectID) (domain.Project, error) {
	r.reads = append(r.reads, id)
	return domain.Project{ID: id, AccountID: r.owners[id]}, nil
}

func resumePair() MembershipResumePair {
	return MembershipResumePair{MembershipID: "mbr-a", AccountID: "acc-a", UserID: domain.UserID(sourceActor.ID), Incarnation: "active-incarnation", Revision: 7}
}

func TestMembershipResumePopulationKeepsBothSidesOfTenantBoundary(t *testing.T) {
	pair := resumePair()
	cutoff := time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC)
	inA := domain.Subject{Type: domain.SubjectTypeGroup, ID: "groups-a"}
	inB := domain.Subject{Type: domain.SubjectTypeGroup, ID: "groups-b"}
	makeBinding := func(id string, holder domain.Subject, scope, anchor string) domain.AccessBinding {
		b := sourceBinding(id)
		b.SubjectType, b.SubjectID = holder.Type, holder.ID
		b.ResourceType, b.ResourceID = domain.ResourceType(scope), anchor
		b.Scope = domain.DeriveFromResourceType(scope)
		return b
	}
	directA := makeBinding("direct-a", sourceActor, "account", "acc-a")
	directA.Status = domain.AccessBindingStatusPending
	afterCutoff := cutoff.Add(time.Nanosecond)
	directA.ExpiresAt = &afterCutoff
	sharedB := makeBinding("shared-b", sourceActor, "project", "prj-b")
	groupBToA := makeBinding("b-group-to-a", inB, "project", "prj-a")
	groupAToCluster := makeBinding("a-group-to-cluster", inA, "cluster", domain.ClusterSingletonID)
	platform := makeBinding("direct-platform", sourceActor, "cluster", domain.ClusterSingletonID)
	expired := makeBinding("expired-at-cutoff", inA, "project", "prj-a")
	expired.Status, expired.ExpiresAt = domain.AccessBindingStatusPending, &cutoff
	revoked := makeBinding("revoked-a", sourceActor, "account", "acc-a")
	revoked.Status = domain.AccessBindingStatusRevoked
	w := sourceWriter(directA, sharedB, groupBToA, groupAToCluster, platform, expired, revoked)
	w.at = cutoff.Add(time.Hour)
	w.versions[directA.ID] = 1
	w.bindings.subjects[sharedB.ID] = []domain.Subject{sourceActor, inA}
	empty := domain.Group{ID: "groups-empty", AccountID: "acc-b"}
	w.groups.list = func(filter group.ListFilter) ([]domain.Group, string, error) {
		require.NotNil(t, filter.Member)
		require.Equal(t, sourceActor, *filter.Member)
		require.Empty(t, filter.AccountID)
		if filter.PageToken == "" {
			return []domain.Group{{ID: domain.GroupID(inA.ID), AccountID: pair.AccountID}, empty}, "foreign-groups", nil
		}
		require.Equal(t, "foreign-groups", filter.PageToken)
		return []domain.Group{{ID: domain.GroupID(inB.ID), AccountID: "acc-b"}}, "", nil
	}
	w.bindings.list = func(holder domain.Subject, _ access_binding.PageFilter) ([]domain.AccessBinding, string, error) {
		switch holder {
		case sourceActor:
			return []domain.AccessBinding{directA, sharedB, platform, revoked}, "", nil
		case inA:
			return []domain.AccessBinding{sharedB, groupAToCluster, expired}, "", nil
		case inB:
			return []domain.AccessBinding{groupBToA}, "", nil
		default:
			require.Equal(t, domain.SubjectID(empty.ID), holder.ID)
			return nil, "", nil
		}
	}
	r := &membershipResumeReader{bindingWriter: w, projects: resumeProjects{owners: map[domain.ProjectID]domain.AccountID{
		"prj-a": pair.AccountID, "prj-b": "acc-b",
	}}}
	got, err := CaptureMembershipResumePopulation(t.Context(), r, pair, cutoff)
	require.NoError(t, err)
	require.Equal(t, pair, got.Pair)
	require.Equal(t, cutoff, got.Cutoff)
	require.Len(t, got.Groups, 3)
	require.Contains(t, got.Groups, empty)
	require.Equal(t, []domain.AccountID{pair.AccountID}, r.accounts.reads)
	require.ElementsMatch(t, []domain.ProjectID{"prj-a", "prj-b"}, r.projects.reads)
	require.Len(t, got.Bindings, 6)
	for _, result := range got.Bindings {
		require.Equal(t, domain.ScopeAnchor{Type: string(result.Binding.ResourceType), ID: result.Binding.ResourceID}, result.Anchor)
		switch result.Binding.ID {
		case directA.ID:
			require.Equal(t, domain.AccessBindingStatusPending, result.Binding.Status)
			require.Equal(t, 1, result.CapabilityVersion)
			require.True(t, result.DependsOnMembership(pair.AccountID, ""))
		case groupBToA.ID:
			require.Equal(t, domain.AccountID("acc-b"), result.CarrierAccount)
			require.Equal(t, pair.AccountID, result.AnchorAccount)
			require.True(t, result.DependsOnMembership(pair.AccountID, pair.AccountID))
		case sharedB.ID:
			require.Equal(t, domain.AccountID("acc-b"), result.AnchorAccount)
			require.Equal(t, result.Recipient == inA, result.DependsOnMembership(pair.AccountID, "acc-b"))
		case groupAToCluster.ID:
			require.Empty(t, result.AnchorAccount)
			require.True(t, result.DependsOnMembership(pair.AccountID, ""))
		case platform.ID:
			require.False(t, result.DependsOnMembership(pair.AccountID, pair.AccountID))
		default:
			t.Fatalf("unexpected binding in population: %s", result.Binding.ID)
		}
	}
}

func TestMembershipResumePopulationFailsClosedOnUnprovenScopeOrBudget(t *testing.T) {
	pair := resumePair()
	b := sourceBinding("bound-project")
	b.ResourceID = "prj-resume"
	w := sourceWriter(b)
	r := &membershipResumeReader{bindingWriter: w}
	got, err := CaptureMembershipResumePopulation(t.Context(), r, pair, w.at)
	require.ErrorIs(t, err, ErrBindingSourceInvalid)
	require.Empty(t, got)

	r.projects = resumeProjects{owners: map[domain.ProjectID]domain.AccountID{"prj-resume": pair.AccountID}}
	r.reads, r.maxReads = 0, 5 // group, binding, subjects, capabilities, role
	got, err = CaptureMembershipResumePopulation(t.Context(), r, pair, w.at)
	require.ErrorIs(t, err, ErrBindingSourceLimit)
	require.Empty(t, got)
	require.Empty(t, r.projects.reads, "scope resolution must share the source budget")

	pair.Incarnation = ""
	got, err = CaptureMembershipResumePopulation(t.Context(), r, pair, w.at)
	require.ErrorIs(t, err, ErrBindingSourceInvalid)
	require.Empty(t, got)
}
