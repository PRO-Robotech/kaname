// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package authorize

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/corelib/operations"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

type snapshotAuthority struct {
	disclosureAuthority
	service.AccountDecisions
}

func TestMissingDecisionSnapshotCannotReturnAnUncheckedAnswer(t *testing.T) {
	// This adapter returns answers without invoking the transaction callback.
	h := NewHandler(emailDisclosureVerdicts{}, nil).WithCallerAuthority(snapshotAuthority{})
	ctx := operations.WithPrincipal(t.Context(), operations.Principal{Type: "user", ID: "first"})
	req := &iamv1.AuthorizeCheckRequest{
		Subject: "user:second", Resource: &iamv1.ResourceRef{Type: "project", Id: "demo"},
		Action: "iam.projects.get", RequiredRelation: "v_get",
	}
	one, err := h.Check(ctx, req)
	require.Equal(t, codes.Unavailable, status.Code(err))
	require.Nil(t, one)
	batch, err := h.BatchCheck(ctx, &iamv1.BatchAuthorizeCheckRequest{Checks: []*iamv1.AuthorizeCheckRequest{req}})
	require.Equal(t, codes.Unavailable, status.Code(err))
	require.Nil(t, batch)
}

type whoAmIPagedReader struct {
	*fakeWhoAmIReader
	bindings *whoAmIBindingPages
}

func (r whoAmIPagedReader) AccessBindings() access_binding.ReaderIface { return r.bindings }

type whoAmIBindingPages struct {
	access_binding.ReaderIface
	t      *testing.T
	tokens []string
}

func (r *whoAmIBindingPages) ListBySubject(_ context.Context, kind domain.SubjectType, id domain.SubjectID, page access_binding.PageFilter) ([]domain.AccessBinding, string, error) {
	require.Equal(r.t, domain.SubjectTypeUser, kind)
	require.Equal(r.t, domain.SubjectID("person"), id)
	require.Equal(r.t, []domain.AccountID{"b"}, page.AccountTargets)
	r.tokens = append(r.tokens, page.PageToken)
	row := domain.AccessBinding{ResourceType: "account", ResourceID: "b", Status: domain.AccessBindingStatusActive}
	if page.PageToken == "" {
		row.RoleID = seededRoleIDEdit
		return []domain.AccessBinding{row}, "boundary", nil
	}
	row.RoleID = seededRoleIDAccountAdmin
	return []domain.AccessBinding{row}, "", nil
}

func TestWhoAmICollectsEveryRolePageInTheSelectedAccount(t *testing.T) {
	repo := &fakeWhoAmIRepo{
		accountsBy: map[domain.UserID][]domain.AccountID{"person": {"a", "b"}},
		accounts:   map[domain.AccountID]domain.Account{"b": {ID: "b", Name: "second"}},
		roles: map[domain.RoleID]domain.Role{
			seededRoleIDEdit:         {ID: seededRoleIDEdit, Name: "edit"},
			seededRoleIDAccountAdmin: {ID: seededRoleIDAccountAdmin, Name: "iam.account.admin"},
		},
	}
	pages := &whoAmIBindingPages{t: t}
	reader := whoAmIPagedReader{&fakeWhoAmIReader{parent: repo}, pages}
	got, err := collectAccounts(t.Context(), reader, "person", "b")
	require.NoError(t, err)
	require.Equal(t, []string{"", "boundary"}, pages.tokens)
	require.Equal(t, []WhoAmIAccountMembership{{AccountID: "b", AccountName: "second", Roles: []string{"admin", "editor"}}}, got)
}
