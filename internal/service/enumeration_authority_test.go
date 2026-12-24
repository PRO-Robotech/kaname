// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/principalwire"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
)

const (
	enumerationAccountA = "acc00000000000000001"
	enumerationAccountB = "acc00000000000000002"
	enumerationUser     = "usr00000000000000001"
)

type enumerationSnapshot struct {
	DecisionReader
	stamp string
	calls []string
}

func (r *enumerationSnapshot) OperationSession(_ context.Context, user domain.UserID, sid domain.HumanSessionID, issuance string) (domain.HumanSessionID, domain.OperationScope, bool, error) {
	r.calls = append(r.calls, "login")
	if user != enumerationUser || sid != "" {
		return "", domain.OperationScope{}, false, nil
	}
	scope := domain.OperationScope{AccountID: enumerationAccountA}
	switch issuance {
	case "a":
		return "hss00000000000000001", scope, true, nil
	case "another-a":
		return "hss00000000000000002", scope, true, nil
	case "global":
		return "hss00000000000000003", domain.OperationScope{Global: true}, true, nil
	default:
		return "", domain.OperationScope{}, false, nil
	}
}

func (r *enumerationSnapshot) TargetScope(target ResourceRef) TargetScope {
	r.calls = append(r.calls, "target")
	switch target.Type {
	case "cluster":
		return TargetScope{Kind: TargetScopeGlobal, Active: true}
	case "account":
		account := domain.AccountID(target.ID)
		if target.ID == "another-target-in-a" {
			account = enumerationAccountA
		}
		return TargetScope{Kind: TargetScopeAccount, AccountID: account, Active: true}
	default:
		return TargetScope{}
	}
}

func (r *enumerationSnapshot) ResourceVisibility(_ context.Context, _ domain.AccountID, _ string, _, _ []string, _ bool) (string, error) {
	r.calls = append(r.calls, "visibility")
	return r.stamp, nil
}

func (r *enumerationSnapshot) ListSubjects(_ context.Context, _, _, _ string, _ int, after string) ([]string, string, error) {
	r.calls = append(r.calls, "list")
	if after == "" {
		return []string{"group:team"}, "group:team", nil
	}
	if after == "group:team" {
		return []string{"user:alice"}, "", nil
	}
	return nil, "", iamerr.ErrUnavailable
}

func (r *enumerationSnapshot) Sources(_ context.Context, _, _, _ string) ([]string, error) {
	r.calls = append(r.calls, "expand")
	return []string{"user:alice"}, nil
}

func enumerationSession(t *testing.T, reader *enumerationSnapshot, issuance string) context.Context {
	t.Helper()
	principal := operations.Principal{Type: "user", ID: enumerationUser}
	ctx := operations.WithPrincipal(t.Context(), principal)
	ctx = grpcsrv.WithTrustedPrincipal(ctx, principal, true)
	ctx = edgecredential.From(metadata.NewIncomingContext(ctx, metadata.Pairs(principalwire.MetaTokenJti, issuance)))
	return WithEnumerationCallerAuthority(ctx, func(_ context.Context, actual authzguard.RelationChecker, _ ResourceRef) error {
		require.Same(t, reader, actual, "caller authority uses the verdict snapshot")
		reader.calls = append(reader.calls, "authority")
		return nil
	})
}

func TestEnumerationsCheckLoginAndTargetBeforeAuthority(t *testing.T) {
	reader := &enumerationSnapshot{stamp: "visibility-1"}
	svc := NewAuthorizeService(AuthorizeServiceConfig{AccountDecisions: batchAuthorityDecisions{reader: reader}})
	scoped := enumerationSession(t, reader, "a")
	global := enumerationSession(t, reader, "global")
	for _, tt := range []struct {
		name   string
		ctx    context.Context
		kind   string
		id     string
		action string
		denied bool
	}{
		{"issued account", scoped, "account", enumerationAccountA, "iam.account.viewer", false},
		{"another account", scoped, "account", enumerationAccountB, "iam.account.viewer", true},
		{"global reference", scoped, "cluster", domain.ClusterSingletonID, "iam.cluster.viewer", true},
		{"global login", global, "account", enumerationAccountB, "iam.account.viewer", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			reader.calls = nil
			page, listErr := svc.ListSubjects(tt.ctx, ListSubjectsRequest{ResourceType: tt.kind, ResourceID: tt.id, Action: tt.action})
			if tt.denied {
				require.ErrorIs(t, listErr, iamerr.ErrPermissionDenied)
				require.Nil(t, page)
				require.Equal(t, []string{"login", "target"}, reader.calls)
			} else {
				require.NoError(t, listErr)
				require.Equal(t, []string{"group:team"}, page.Subjects)
				require.Equal(t, []string{"login", "target", "authority", "list"}, reader.calls)
			}
			reader.calls = nil
			tree, expandErr := svc.ExpandRelations(tt.ctx, ExpandRequest{ResourceType: tt.kind, ResourceID: tt.id, Relation: "viewer"})
			if tt.denied {
				require.ErrorIs(t, expandErr, iamerr.ErrPermissionDenied)
				require.Nil(t, tree)
				require.Equal(t, []string{"login", "target"}, reader.calls)
			} else {
				require.NoError(t, expandErr)
				require.Equal(t, []string{"user:alice"}, tree.Tree.Leaves)
				require.Equal(t, []string{"login", "target", "authority", "expand"}, reader.calls)
			}
		})
	}
}

func TestListSubjectsContinuationBindsEnumerationSnapshot(t *testing.T) {
	reader := &enumerationSnapshot{stamp: "visibility-1"}
	svc := NewAuthorizeService(AuthorizeServiceConfig{AccountDecisions: batchAuthorityDecisions{reader: reader}})
	caller := enumerationSession(t, reader, "a")
	cursor, err := ParseListSubjectsPageToken("")
	require.NoError(t, err)
	req := ListSubjectsRequest{
		ResourceType: "account", ResourceID: enumerationAccountA, Action: "iam.account.viewer",
		PageSize: 1, SubjectTypeFilter: "user", Cursor: cursor,
	}
	first, err := svc.ListSubjects(caller, req)
	require.NoError(t, err)
	require.Empty(t, first.Subjects)
	require.NotEmpty(t, first.NextPageToken)
	req.Cursor, err = ParseListSubjectsPageToken(first.NextPageToken)
	require.NoError(t, err)

	reject := func(ctx context.Context, request ListSubjectsRequest) {
		t.Helper()
		reader.calls = nil
		result, err := svc.ListSubjects(ctx, request)
		require.ErrorIs(t, err, ErrListSubjectsPageToken)
		require.Nil(t, result)
		require.NotContains(t, reader.calls, "list")
	}
	reject(enumerationSession(t, reader, "another-a"), req)
	filtered := req
	filtered.SubjectTypeFilter = "group"
	reject(caller, filtered)
	otherAction := req
	otherAction.Action = "iam.account.editor"
	reject(caller, otherAction)
	otherTarget := req
	otherTarget.ResourceID = "another-target-in-a"
	reject(caller, otherTarget)
	reader.stamp = "visibility-2"
	reject(caller, req)
	reader.stamp = "visibility-1"

	req.PageSize = 10
	last, err := svc.ListSubjects(caller, req)
	require.NoError(t, err)
	require.Equal(t, []string{"user:alice"}, last.Subjects)
	require.Empty(t, last.NextPageToken)
}
