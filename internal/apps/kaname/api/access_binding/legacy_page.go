// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package access_binding

import (
	"context"
	"encoding/json"

	"github.com/PRO-Robotech/corelib/pagetoken"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/scopedpage"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/visibility"
)

const (
	byScopePagePrefix   = "abs1."
	bySubjectPagePrefix = "abu1."
	byAccountPagePrefix = "aba1."
	byRolePagePrefix    = "abr1."
)

func legacyLogin(ctx context.Context, view shared.ResourceRead) (authzguard.ReadLogin, error) {
	login, ok, err := authzguard.ResolveReadLogin(ctx, view.OperationSessions())
	if err != nil {
		return authzguard.ReadLogin{}, shared.MapRepoErr(err)
	}
	if !ok {
		return authzguard.ReadLogin{}, authzguard.PermissionDenied()
	}
	return login, nil
}

// The four ListBy methods keep their repository keysets, including the
// descending account order and a continuation on a short filtered page.
// Only candidates from the verified scope may advance that keyset.
func legacyPage(
	ctx context.Context, view shared.ResourceRead, login authzguard.ReadLogin,
	prefix string, owner domain.AccountID, filters []any, raw string, after *pagetoken.Cursor,
) (scopedpage.View, string, error) {
	if login.Account != "" && !login.Allows(owner) {
		return scopedpage.View{}, "", authzguard.PermissionDenied()
	}
	filter, err := json.Marshal(filters)
	if err != nil {
		return scopedpage.View{}, "", shared.MapRepoErr(iamerr.ErrUnavailable)
	}
	page := scopedpage.View{Prefix: prefix, Login: login, Account: owner, Filter: string(filter)}
	// A role or a subject can select grants in many accounts. A cluster
	// anchor, in contrast, contains no account or project grants.
	if owner != "" || (prefix != byScopePagePrefix && prefix != assignablePagePrefix) {
		scope := visibility.Scope{Unrestricted: owner == ""}
		page.Visibility, err = scopedpage.Visibility(ctx, view, owner, scope, fgaBindingObjectType)
		if err != nil {
			return scopedpage.View{}, "", err
		}
	}
	inner, err := page.Unwrap(ctx, raw, after)
	return page, inner, err
}
