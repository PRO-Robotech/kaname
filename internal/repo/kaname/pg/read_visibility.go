// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
)

const accountPageVisibilitySQL = `SELECT kaname.account_page_visibility($1::text[])`

const resourcePageAccounts = `SELECT kaname.account_page_visibility(ARRAY(
    SELECT unnest($1::text[])
    UNION
    SELECT account_id FROM ONLY kaname.`
const resourcePagePredicate = ` WHERE id = ANY($2::text[])
))`

// Identifiers are constants of the repository, never request fields.
const projectPageVisibilitySQL = resourcePageAccounts + "projects" + resourcePagePredicate
const groupPageVisibilitySQL = resourcePageAccounts + "groups" + resourcePagePredicate
const serviceAccountPageVisibilitySQL = resourcePageAccounts + "service_accounts" + resourcePagePredicate
const accountTargetsVisibilitySQL = `SELECT kaname.account_page_visibility($1::text[] || $2::text[])`

const rolePageVisibilitySQL = `SELECT kaname.account_page_visibility(ARRAY(
    SELECT unnest($1::text[])
    UNION
    SELECT coalesce(p.account_id, r.account_id)
    FROM ONLY kaname.roles r
    LEFT JOIN ONLY kaname.projects p ON p.id = r.project_id
    WHERE r.id = ANY($2::text[]) AND r.cluster_id IS NULL
))`

const bindingPageVisibilitySQL = `SELECT kaname.account_page_visibility(ARRAY(
    SELECT unnest($1::text[])
    UNION
    SELECT CASE WHEN b.resource_type = 'account' THEN b.resource_id ELSE p.account_id END
    FROM ONLY kaname.access_bindings b
    LEFT JOIN ONLY kaname.projects p ON b.resource_type = 'project' AND p.id = b.resource_id
    WHERE b.id = ANY($2::text[]) AND b.resource_type IN ('account','project')
))`

const membershipPageVisibilitySQL = `SELECT kaname.account_page_visibility(ARRAY(
    SELECT m.account_id FROM ONLY kaname.memberships m WHERE m.user_id = $1
))`

// ResourceVisibility reads the restoration revisions for one traversal on its
// page snapshot. Candidate accounts include suspended accounts so a suspension
// can narrow the current page without changing the continuation.
func (r *publicReader) ResourceVisibility(ctx context.Context, account domain.AccountID, kind string, accounts, objects []string, unrestricted bool) (string, error) {
	if account != "" {
		return pageVisibility(ctx, r.tx, accountPageVisibilitySQL, []string{string(account)})
	}
	if unrestricted {
		return pageVisibility(ctx, r.tx, accountPageVisibilitySQL, nil)
	}
	var query string
	switch kind {
	case "iam_user":
		// Direct identity grants are global. Only the membership
		// candidates depend on an account's current visibility.
		return pageVisibility(ctx, r.tx, accountPageVisibilitySQL, nonNilStrings(accounts))
	case "project":
		query = projectPageVisibilitySQL
	case "iam_group":
		query = groupPageVisibilitySQL
	case "iam_service_account":
		query = serviceAccountPageVisibilitySQL
	case "iam_role":
		query = rolePageVisibilitySQL
	case "iam_access_binding":
		query = bindingPageVisibilitySQL
	case "account":
		query = accountTargetsVisibilitySQL
		if len(accounts) == 0 && len(objects) == 0 {
			accounts = []string{}
		}
	default:
		return "", iamerr.ErrUnavailable
	}
	return pageVisibility(ctx, r.tx, query, accounts, objects)
}

// MembershipVisibility reads the selected account or all of the caller's
// accounts, including suspended ones, on the membership page snapshot.
func (s *membershipSession) MembershipVisibility(ctx context.Context, account domain.AccountID, user domain.UserID) (string, error) {
	if account != "" {
		return pageVisibility(ctx, s.tx, accountPageVisibilitySQL, []string{string(account)})
	}
	if user == "" {
		return "", iamerr.ErrUnavailable
	}
	return pageVisibility(ctx, s.tx, membershipPageVisibilitySQL, string(user))
}

func pageVisibility(ctx context.Context, q rowQuerier, query string, args ...any) (string, error) {
	var stamp string
	if err := q.QueryRow(ctx, query, args...).Scan(&stamp); err != nil {
		return "", errors.Join(iamerr.ErrUnavailable, err)
	}
	if stamp == "" {
		return "", iamerr.ErrUnavailable
	}
	return stamp, nil
}
