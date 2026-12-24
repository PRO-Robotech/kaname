// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
)

const accountPageVisibilitySQL = `SELECT kaname.read_page_visibility($1::text, $2::text[])`

const resourcePageAccounts = `SELECT kaname.read_page_visibility($1::text, ARRAY(
    SELECT unnest($2::text[])
    UNION
    SELECT account_id FROM ONLY kaname.`
const resourcePagePredicate = ` WHERE id = ANY($3::text[])
))`

// Identifiers are constants of the repository, never request fields.
const projectPageVisibilitySQL = resourcePageAccounts + "projects" + resourcePagePredicate
const groupPageVisibilitySQL = resourcePageAccounts + "groups" + resourcePagePredicate
const serviceAccountPageVisibilitySQL = resourcePageAccounts + "service_accounts" + resourcePagePredicate
const accountTargetsVisibilitySQL = `SELECT kaname.read_page_visibility($1::text, $2::text[] || $3::text[])`

const rolePageVisibilitySQL = `SELECT kaname.read_page_visibility($1::text, ARRAY(
    SELECT unnest($2::text[])
    UNION
    SELECT coalesce(p.account_id, r.account_id)
    FROM ONLY kaname.roles r
    LEFT JOIN ONLY kaname.projects p ON p.id = r.project_id
    WHERE r.id = ANY($3::text[]) AND r.cluster_id IS NULL
))`

const bindingPageVisibilitySQL = `SELECT kaname.read_page_visibility($1::text, ARRAY(
    SELECT unnest($2::text[])
    UNION
    SELECT CASE WHEN b.resource_type = 'account' THEN b.resource_id ELSE p.account_id END
    FROM ONLY kaname.access_bindings b
    LEFT JOIN ONLY kaname.projects p ON b.resource_type = 'project' AND p.id = b.resource_id
    WHERE b.id = ANY($3::text[]) AND b.resource_type IN ('account','project')
))`

const membershipPageVisibilitySQL = `SELECT kaname.read_page_visibility($1::text, ARRAY(
    SELECT m.account_id FROM ONLY kaname.memberships m WHERE m.user_id = $2
))`

// ResourceVisibility reads the permission and restoration revisions on
// the page snapshot. Keeping suspended candidates in this set lets
// suspension narrow the page without invalidating the continuation.
func (r *publicReader) ResourceVisibility(ctx context.Context, account domain.AccountID, kind string, accounts, objects []string, unrestricted bool) (string, error) {
	return resourceVisibility(ctx, r.tx, account, kind, accounts, objects, unrestricted)
}

// For ListSubjects the viewer may be entirely independent of a restored
// recipient. Bind both dependencies to the same decision snapshot.
func (r primaryDecisionReader) ResourceVisibility(ctx context.Context, account domain.AccountID, _ string, _, _ []string, unrestricted bool) (string, error) {
	accounts := []string{}
	if account != "" {
		accounts = []string{string(account)}
	} else if unrestricted {
		accounts = nil
	}
	const reversePage = `SELECT kaname.read_page_visibility($1::text,$2::text[]) || ':' ||
		kaname.read_page_visibility('reverse',$2::text[])`
	return pageVisibility(ctx, r.tx, reversePage, accounts)
}

func resourceVisibility(ctx context.Context, q rowQuerier, account domain.AccountID, kind string, accounts, objects []string, unrestricted bool) (string, error) {
	if account != "" {
		return pageVisibility(ctx, q, accountPageVisibilitySQL, []string{string(account)})
	}
	if unrestricted {
		return pageVisibility(ctx, q, accountPageVisibilitySQL, nil)
	}
	var query string
	switch kind {
	case "iam_user":
		// Direct identity grants are global. Only the membership
		// candidates depend on an account's current visibility.
		return pageVisibility(ctx, q, accountPageVisibilitySQL, nonNilStrings(accounts))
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
	return pageVisibility(ctx, q, query, accounts, objects)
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
	// Only the authenticated actor's platform grants can change this
	// dependency. A target user supplied in a filter is not the actor.
	subject, _ := authzguard.PrincipalSubject(ctx)
	var stamp string
	if err := q.QueryRow(ctx, query, append([]any{subject}, args...)...).Scan(&stamp); err != nil {
		return "", errors.Join(iamerr.ErrUnavailable, err)
	}
	if stamp == "" {
		return "", iamerr.ErrUnavailable
	}
	return stamp, nil
}
