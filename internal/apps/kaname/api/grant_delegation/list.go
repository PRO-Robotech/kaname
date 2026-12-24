// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package grant_delegation

// list.go — ListGrantDelegationsUseCase (GD-61).

import (
	"context"

	"github.com/PRO-Robotech/corelib/safeconv"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/scopedpage"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	gdrepo "github.com/PRO-Robotech/kaname/internal/repo/kaname/grant_delegation"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/visibility"
)

const delegationPagePrefix = "gd1."

// ListGrantDelegationsUseCase — делегирования аккаунта.
type ListGrantDelegationsUseCase struct {
	repo      Repo
	relations clients.RelationStore
}

// NewListGrantDelegationsUseCase — над хранилищем службы.
func NewListGrantDelegationsUseCase(r Repo) *ListGrantDelegationsUseCase {
	return &ListGrantDelegationsUseCase{repo: r}
}

// WithRelationStore — дверь решения: право выдавать на аккаунте.
func (u *ListGrantDelegationsUseCase) WithRelationStore(relations clients.RelationStore) *ListGrantDelegationsUseCase {
	u.relations = relations
	return u
}

// ListInput — вход перечня.
type ListInput struct {
	AccountID string
	PageSize  int64
	PageToken string
}

// Execute проверяет формат страницы до допуска. Курсор `(created_at, id)`
// привязан к подтверждённому входу, аккаунту и ревизии выдачи.
func (u *ListGrantDelegationsUseCase) Execute(ctx context.Context, in ListInput) ([]domain.GrantDelegation, string, error) {
	after, err := scopedpage.Parse(delegationPagePrefix, in.PageToken, in.PageSize)
	if err != nil {
		return nil, "", err
	}
	if err := authzguard.RequireAuthenticated(ctx); err != nil {
		return nil, "", err
	}
	if in.AccountID == "" {
		return nil, "", shared.InvalidArg("account_id", "account_id: required")
	}
	if err := shared.ValidateAccountID(in.AccountID); err != nil {
		return nil, "", err
	}
	account := domain.AccountID(in.AccountID)
	view, err := shared.OpenResourceRead(ctx, u.repo, u.relations, nil)
	if err != nil {
		return nil, "", err
	}
	defer view.Close(ctx)

	login, err := requireDelegationReadLogin(ctx, view)
	if err != nil {
		return nil, "", err
	}
	if !login.Allows(account) {
		return nil, "", authzguard.PermissionDenied()
	}
	if err := requireAccountGrantAuthority(ctx, view.Repo, view.Relations, account); err != nil {
		return nil, "", err
	}
	stamp, err := scopedpage.Visibility(ctx, view, account, visibility.Scope{}, "grant_delegation")
	if err != nil {
		return nil, "", err
	}
	page := scopedpage.View{Prefix: delegationPagePrefix, Login: login, Account: account, Visibility: stamp}
	inner, err := page.Unwrap(ctx, in.PageToken, after)
	if err != nil {
		return nil, "", err
	}
	rd, err := view.Repo.Reader(ctx)
	if err != nil {
		return nil, "", shared.MapRepoErr(err)
	}
	defer func() { _ = rd.Rollback(ctx) }()
	rows, next, err := rd.AccessBindings().GrantDelegations().List(ctx, account, gdrepo.PageFilter{
		PageSize:  safeconv.ClampNonNegInt32(in.PageSize),
		PageToken: inner,
	})
	if err != nil {
		return nil, "", shared.MapRepoErr(err)
	}
	next, err = page.Wrap(ctx, next)
	if err != nil {
		return nil, "", err
	}
	return rows, next, nil
}
