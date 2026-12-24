// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/corelib/pagetoken"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/scopedpage"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/jackc/pgx/v5"
)

// A list is one primary read. Neither the parent nor the login supplied
// by an earlier interceptor establishes visibility of this particular page.
type inventoryListing[T any] struct {
	prefix string
	parent service.ResourceRef
	query  func(context.Context, pgx.Tx, string, pagetoken.Cursor, int64) (pgx.Rows, error)
	scan   func(pgx.CollectableRow) (T, error)
	cursor func(T) pagetoken.Cursor
}

func (l inventoryListing[T]) read(ctx context.Context, decisions *PrimaryAccountDecisions, token string, size int32) ([]T, string, error) {
	after, err := scopedpage.Parse(l.prefix, token, int64(size))
	if err != nil {
		return nil, "", err
	}
	limit, err := effectivePageSize(size)
	if err != nil {
		return nil, "", err
	}
	if _, ok := authzguard.VerifiedPublicPrincipal(ctx); !ok || l.parent.ID == "" {
		return nil, "", iamerr.ErrPermissionDenied
	}
	var items []T
	var next string
	err = decisions.WithAccountDecisions(ctx, []service.ResourceRef{l.parent}, func(view service.DecisionReader, _ time.Time, _ []bool) error {
		reader, ok := view.(primaryDecisionReader)
		if !ok {
			return iamerr.ErrUnavailable
		}
		login, valid, err := authzguard.ResolveReadLogin(ctx, reader)
		if err != nil {
			return err
		}
		owner := reader.TargetScope(l.parent)
		if !valid || !owner.Active {
			return iamerr.ErrPermissionDenied
		}
		var relation string
		switch {
		case l.parent.Type == "iam_user" && owner.Kind == service.TargetScopeGlobal && login.Account == "":
			relation = "token_reader"
		case l.parent.Type == "iam_service_account" && owner.Kind == service.TargetScopeAccount && login.Allows(owner.AccountID):
			relation = "v_list"
		default:
			return iamerr.ErrPermissionDenied
		}
		object := l.parent.Type + ":" + l.parent.ID
		allowed, err := authzguard.InventoryOnSnapshot(ctx, reader, login.Subject, relation, object)
		if err != nil {
			return errors.Join(iamerr.ErrUnavailable, err)
		}
		if !allowed {
			return iamerr.ErrPermissionDenied
		}
		page := scopedpage.View{Prefix: l.prefix, Login: login, Account: owner.AccountID, Filter: object}
		page.Visibility, err = pageVisibility(ctx, reader.tx, accountPageVisibilitySQL, inventoryAccounts(owner))
		if err != nil {
			return err
		}
		if _, err = page.Unwrap(ctx, token, after); err != nil {
			return err
		}
		var cursor pagetoken.Cursor
		if after != nil {
			cursor = *after
		}
		rows, err := l.query(ctx, reader.tx, l.parent.ID, cursor, limit+1)
		if err != nil {
			return errors.Join(iamerr.ErrUnavailable, err)
		}
		items, err = pgx.CollectRows(rows, l.scan)
		if err != nil {
			return errors.Join(iamerr.ErrUnavailable, err)
		}
		if int64(len(items)) > limit {
			items = items[:limit:limit]
			last := l.cursor(items[limit-1])
			if last.ID == "" || last.CreatedAt.IsZero() {
				return iamerr.ErrUnavailable
			}
			next = page.Token(ctx, last)
		}
		return ctx.Err()
	})
	if err != nil {
		return nil, "", err
	}
	return items, next, nil
}

func inventoryAccounts(scope service.TargetScope) []string {
	if scope.Kind == service.TargetScopeAccount {
		return []string{string(scope.AccountID)}
	}
	return []string{}
}

// ListSAKeys returns metadata in the established id order. The public
// projection never reads the verification hash of a standing credential.
func (r *PrimaryAccountDecisions) ListSAKeys(ctx context.Context, id domain.ServiceAccountID, token string, size int32) ([]domain.ServiceAccountOAuthClient, string, error) {
	list := inventoryListing[domain.ServiceAccountOAuthClient]{
		prefix: scopedpage.SAKeyPrefix, parent: service.ResourceRef{Type: "iam_service_account", ID: string(id)},
		query: func(ctx context.Context, tx pgx.Tx, owner string, after pagetoken.Cursor, n int64) (pgx.Rows, error) {
			return tx.Query(ctx, `SELECT id, sva_id, description, created_by_user_id, created_at, expires_at, last_used_at,
       public_key_pem, key_algorithm, trusted_subjects, name, labels, declared_audiences, credential_kind, NULL::bytea
       FROM ONLY kaname.service_account_oauth_clients WHERE sva_id=$1 AND id>$2 ORDER BY id LIMIT $3`, owner, after.ID, n)
		},
		scan: func(row pgx.CollectableRow) (domain.ServiceAccountOAuthClient, error) { return scanSAOAuthClient(row) },
		cursor: func(row domain.ServiceAccountOAuthClient) pagetoken.Cursor {
			return pagetoken.Cursor{ID: string(row.ID), CreatedAt: row.CreatedAt}
		},
	}
	return list.read(ctx, r, token, size)
}

// ListUserTokens preserves the id order and the global identity boundary.
func (r *PrimaryAccountDecisions) ListUserTokens(ctx context.Context, id domain.UserID, token string, size int32) ([]domain.UserOAuthClient, string, error) {
	list := inventoryListing[domain.UserOAuthClient]{
		prefix: scopedpage.UserTokenPrefix, parent: service.ResourceRef{Type: "iam_user", ID: string(id)},
		query: func(ctx context.Context, tx pgx.Tx, owner string, after pagetoken.Cursor, n int64) (pgx.Rows, error) {
			return tx.Query(ctx, `SELECT id, user_id, description, created_by_user_id, created_at, expires_at, last_used_at,
       public_key_pem, key_algorithm, name, labels, credential_kind, NULL::bytea
       FROM ONLY kaname.user_oauth_clients WHERE user_id=$1 AND id>$2 ORDER BY id LIMIT $3`, owner, after.ID, n)
		},
		scan: func(row pgx.CollectableRow) (domain.UserOAuthClient, error) { return scanUserOAuthClient(row) },
		cursor: func(row domain.UserOAuthClient) pagetoken.Cursor {
			return pagetoken.Cursor{ID: string(row.ID), CreatedAt: row.CreatedAt}
		},
	}
	return list.read(ctx, r, token, size)
}

// ListAccessKeys projects only the public fields of a registered key.
func (r *PrimaryAccountDecisions) ListAccessKeys(ctx context.Context, id domain.UserID, token string, size int32) ([]domain.AccessKey, string, error) {
	list := inventoryListing[domain.AccessKey]{
		prefix: scopedpage.AccessKeyPrefix, parent: service.ResourceRef{Type: "iam_user", ID: string(id)},
		query: func(ctx context.Context, tx pgx.Tx, owner string, after pagetoken.Cursor, n int64) (pgx.Rows, error) {
			return tx.Query(ctx, `SELECT id,user_id,name,description,created_at,last_used_at
       FROM ONLY kaname.user_access_keys WHERE user_id=$1 AND (created_at,id)>($2::timestamptz,$3::text)
       ORDER BY created_at,id LIMIT $4`, owner, after.CreatedAt, after.ID, n)
		},
		scan: func(row pgx.CollectableRow) (domain.AccessKey, error) {
			var key domain.AccessKey
			err := row.Scan(&key.ID, &key.UserID, &key.Name, &key.Description, &key.CreatedAt, &key.LastUsedAt)
			return key, err
		},
		cursor: func(row domain.AccessKey) pagetoken.Cursor {
			return pagetoken.Cursor{ID: string(row.ID), CreatedAt: row.CreatedAt}
		},
	}
	return list.read(ctx, r, token, size)
}
