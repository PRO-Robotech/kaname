// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
)

const (
	membershipCaller = "usr_caller"
	membershipOther  = "usr_other"
	membershipAdmin  = "usr_admin"
)

type membershipDecisionSnapshot struct {
	DecisionReader
	lookups [][]MembershipAccessPair
}

func (*membershipDecisionSnapshot) TargetScope(ref ResourceRef) TargetScope {
	switch ref.ID {
	case "project-a", "project-public":
		return TargetScope{Kind: TargetScopeAccount, AccountID: "acc_a", Active: true}
	case "project-b":
		return TargetScope{Kind: TargetScopeAccount, AccountID: "acc_b", Active: true}
	case domain.ClusterSingletonID:
		return TargetScope{Kind: TargetScopeGlobal, Active: true}
	default:
		return TargetScope{}
	}
}

func (r *membershipDecisionSnapshot) MembershipAccessAllowed(_ context.Context, pairs []MembershipAccessPair) ([]bool, error) {
	r.lookups = append(r.lookups, pairs)
	allowed := make([]bool, len(pairs))
	for i, pair := range pairs {
		allowed[i] = pair.AccountID != "acc_a" || pair.UserID != membershipCaller && pair.UserID != membershipAdmin
	}
	return allowed, nil
}

func (*membershipDecisionSnapshot) SubjectAdmitted(context.Context, string) (bool, error) {
	return true, nil
}

func (*membershipDecisionSnapshot) Check(_ context.Context, subject, relation, object string) (bool, error) {
	switch {
	case relation == "system_admin" && object == authzguard.ClusterObject():
		return subject == "user:"+membershipAdmin, nil
	case object == "project:project-public" && (relation == "v_get" || relation == "viewer"):
		return true, nil
	case object == "project:project-b" && (relation == "v_get" || relation == "viewer"):
		return true, nil
	case object == "project:project-a" && relation == "v_get":
		return subject == "user:"+membershipOther, nil
	default:
		return false, nil
	}
}

func (r *membershipDecisionSnapshot) CheckWithContext(ctx context.Context, subject, relation, object string, _ map[string]any) (bool, error) {
	return r.Check(ctx, subject, relation, object)
}

func (r *membershipDecisionSnapshot) BatchCheckWithContext(ctx context.Context, subject, relation string, objects []string, _ map[string]any) ([]bool, error) {
	verdicts := make([]bool, len(objects))
	for i, object := range objects {
		allowed, err := r.Check(ctx, subject, relation, object)
		if err != nil {
			return nil, err
		}
		verdicts[i] = allowed
	}
	return verdicts, nil
}

func membershipCheck(subject, project string) CheckRequest {
	return CheckRequest{
		Subject: "user:" + subject, Resource: ResourceRef{Type: "project", ID: project},
		Action: "iam.projects.get", RequiredRelation: "v_get",
	}
}

func TestAccountDecisionMembershipUsesCanonicalPairsInOneBatch(t *testing.T) {
	reader := &membershipDecisionSnapshot{}
	svc := NewAuthorizeService(AuthorizeServiceConfig{AccountDecisions: batchAuthorityDecisions{reader: reader}})
	ctx := operations.WithPrincipal(t.Context(), operations.Principal{Type: "user", ID: membershipAdmin})
	checks := []CheckRequest{
		membershipCheck(membershipCaller, "project-a"), membershipCheck(membershipCaller, "project-a"),
		membershipCheck(membershipCaller, "project-public"), membershipCheck(membershipCaller, "project-b"),
		membershipCheck(membershipAdmin, "project-a"), membershipCheck(membershipOther, "project-a"),
		{Subject: "user:" + membershipAdmin, Resource: ResourceRef{Type: "cluster", ID: domain.ClusterSingletonID}, Action: "iam.cluster.get", RequiredRelation: "system_admin"},
	}
	results, err := svc.BatchCheck(ctx, checks)
	require.NoError(t, err)
	require.Len(t, results, len(checks))
	for i, allowed := range []bool{false, false, true, true, true, true, true} {
		require.Equal(t, allowed, results[i].Allowed, "batch question %d", i)
		require.Empty(t, results[i].DenyReasons)
	}
	require.Equal(t, [][]MembershipAccessPair{{
		{AccountID: "acc_a", UserID: membershipAdmin}, {AccountID: "acc_a", UserID: membershipCaller},
		{AccountID: "acc_b", UserID: membershipAdmin}, {AccountID: "acc_b", UserID: membershipCaller},
		{AccountID: "acc_a", UserID: membershipOther},
	}}, reader.lookups)

	for _, q := range checks {
		single, err := svc.Check(ctx, q)
		require.NoError(t, err)
		internal, err := svc.CheckRelation(t.Context(), CheckRelationRequest{
			Subject: q.Subject, Relation: q.RequiredRelation, Object: q.Resource.Type + ":" + q.Resource.ID,
		})
		require.NoError(t, err)
		require.Equal(t, single, internal)
	}
}

func TestSuspendedCallerNeedsIndependentAuthorityForOtherSubjectsAndBatchAnchor(t *testing.T) {
	reader := &membershipDecisionSnapshot{}
	svc := NewAuthorizeService(AuthorizeServiceConfig{AccountDecisions: batchAuthorityDecisions{reader: reader}})
	ctx := operations.WithPrincipal(t.Context(), operations.Principal{Type: "user", ID: membershipCaller})
	q := membershipCheck(membershipOther, "project-a")
	result, err := svc.Check(ctx, q)
	require.ErrorIs(t, err, iamerr.ErrPermissionDenied)
	require.Nil(t, result)

	anchor := WithCheckCallerAuthority(ctx, "project-a", nil)
	results, err := svc.BatchCheck(anchor, nil)
	require.ErrorIs(t, err, iamerr.ErrPermissionDenied)
	require.Nil(t, results)
	require.Equal(t, []MembershipAccessPair{{AccountID: "acc_a", UserID: membershipCaller}}, reader.lookups[len(reader.lookups)-1])

	for _, project := range []string{"project-public", "project-b"} {
		results, err = svc.BatchCheck(WithCheckCallerAuthority(ctx, domain.ProjectID(project), nil), []CheckRequest{membershipCheck(membershipCaller, project)})
		require.NoError(t, err)
		require.Len(t, results, 1)
		require.True(t, results[0].Allowed)
	}
}
