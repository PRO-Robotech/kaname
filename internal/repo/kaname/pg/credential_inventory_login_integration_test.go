// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestCredentialInventoryReadLogin(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx := t.Context()
	pool := hsPool(t)
	logins := twoOperationLogins(t, pool)
	person := domain.UserID(logins.first.ctx.UserID)
	require.Equal(t, person, domain.UserID(logins.second.ctx.UserID))

	globalLogin := func(tag string, nonce int) context.Context {
		t.Helper()
		session := hsSession(person, ceremonyPad(tag), time.Now().UTC().Add(-time.Minute))
		session.OperationScope = domain.OperationScope{Global: true}
		hsIssue(t, pg.NewHumanSessionRepo(pool), session)
		scene := siblingOf(logins.first.ctx, tag)
		scene.SessionID = string(session.ID)
		return logins.presented(t, logins.rig.exchangeIn(t, scene, nonce))
	}
	scopedA := logins.presented(t, logins.first)
	scopedB := logins.presented(t, logins.second)
	global := globalLogin("crd01", 0x46a0)
	otherGlobal := globalLogin("crd02", 0x46a2)

	repo := pg.New(pool, nil)
	saA := seedSA(t, ctx, repo, logins.a, "inventory-a")
	saB := seedSA(t, ctx, repo, logins.b, "inventory-b")
	ungranted := seedSA(t, ctx, repo, logins.b, "inventory-ungranted")
	absentSA := ids.NewID(domain.PrefixServiceAccount)
	_, err := pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
 VALUES ('iam_service_account',$1,'v_list',$3),('iam_service_account',$2,'v_list',$3),
        ('iam_user',$4,'subject',$3) ON CONFLICT DO NOTHING`,
		saA.ID, saB.ID, "user:"+string(person), person)
	require.NoError(t, err)
	keysA := seedCredentialInventorySAKeys(t, ctx, pool, saA.ID, person)
	keysB := seedCredentialInventorySAKeys(t, ctx, pool, saB.ID, person)

	var foreignUser domain.UserID
	require.NoError(t, pool.QueryRow(ctx, `SELECT owner_user_id FROM ONLY kaname.accounts WHERE id=$1`, logins.b).Scan(&foreignUser))
	require.NotEqual(t, person, foreignUser)
	absentUser := ids.NewID(domain.PrefixUser)
	userTokens := pg.NewUserOAuthClientRepo(pool)
	txb := pg.NewPoolTxBeginner(pool)
	accessKeys := pg.NewAccessKeyRepo(pool)
	akCeiling(t, pool, 2)
	var ownTokenIDs, ownAccessKeyIDs []string
	for i := range 2 {
		token := insertCredential(t, ctx, txb, userTokens, newUOC(person, fmt.Sprintf("inventory-token-%d", i)))
		ownTokenIDs = append(ownTokenIDs, string(token.ID))
		key := akInsert(t, accessKeys, akKey(person, fmt.Sprintf("inventory-own-%d", i)))
		ownAccessKeyIDs = append(ownAccessKeyIDs, string(key.ID))
	}
	insertCredential(t, ctx, txb, userTokens, newUOC(foreignUser, "inventory-foreign"))
	akInsert(t, accessKeys, akKey(foreignUser, "inventory-foreign"))

	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	views := pg.NewPrimaryAccountDecisions(pool, plans)
	t.Run("service_account_keys", func(t *testing.T) {
		list := credentialInventoryIDs(views.ListSAKeys, func(row domain.ServiceAccountOAuthClient) string { return string(row.ID) })
		scopedToken := credentialInventoryFirstPage(t, list, scopedA, string(saA.ID), keysA)
		req := &iamv1.ListSAKeysRequest{ServiceAccountId: string(saA.ID), PageToken: scopedToken, PageSize: 2}
		callForwardedProjectRead(t, membershipForwardedSession(ctx, logins.first), iamv1.SAKeyService_List_FullMethodName, req,
			func(c context.Context, _ any) (any, error) {
				page, next, err := views.ListSAKeys(c, saA.ID, scopedToken, 2)
				require.NoError(t, err)
				require.Empty(t, next)
				require.Len(t, page, 1)
				require.Contains(t, keysA, string(page[0].ID))
				require.Empty(t, page[0].SecretHash)
				return page, nil
			})
		credentialInventoryFirstPage(t, list, scopedB, string(saB.ID), keysB)
		token := credentialInventoryFirstPage(t, list, global, string(saA.ID), keysA)
		bToken := credentialInventoryFirstPage(t, list, global, string(saB.ID), keysB)
		credentialInventoryDenied(t, list, scopedA, string(saB.ID), "")
		credentialInventoryDenied(t, list, scopedB, string(saA.ID), "")
		credentialInventoryDenied(t, list, scopedA, absentSA, "")
		credentialInventoryDenied(t, list, global, absentSA, "")
		credentialInventoryDenied(t, list, global, string(ungranted.ID), "")
		for _, invalid := range []struct {
			caller context.Context
			id     string
		}{
			{otherGlobal, string(saA.ID)},
			{scopedA, string(saA.ID)},
			{global, string(saB.ID)},
		} {
			credentialInventoryInvalidPage(t, list, invalid.caller, invalid.id, token)
		}
		toggle := func(on bool) {
			t.Helper()
			changed, e := pool.Exec(ctx, `UPDATE ONLY kaname.authority_account_access_state SET suspended=$2,revision=revision+1
			  WHERE account_id=$1 AND suspended<>$2`, logins.a, on)
			require.NoError(t, e)
			require.EqualValues(t, 1, changed.RowsAffected())
		}
		toggle(true)
		credentialInventoryDenied(t, list, global, string(saA.ID), token)
		credentialInventoryDenied(t, list, scopedA, string(saA.ID), scopedToken)
		remaining, next, err := list(global, string(saB.ID), bToken, 2)
		require.NoError(t, err)
		require.Len(t, remaining, 1)
		require.Contains(t, keysB, remaining[0])
		require.Empty(t, next)
		toggle(false)
		credentialInventoryInvalidPage(t, list, global, string(saA.ID), token)
		credentialInventoryFirstPage(t, list, global, string(saA.ID), keysA)
	})

	for _, surface := range []struct {
		name string
		list credentialInventoryList
		ids  []string
	}{
		{"user_tokens", credentialInventoryIDs(views.ListUserTokens, func(row domain.UserOAuthClient) string { return string(row.ID) }), ownTokenIDs},
		{"access_keys", credentialInventoryIDs(views.ListAccessKeys, func(row domain.AccessKey) string { return string(row.ID) }), ownAccessKeyIDs},
	} {
		t.Run(surface.name, func(t *testing.T) {
			token := credentialInventoryFirstPage(t, surface.list, global, string(person), surface.ids)
			credentialInventoryFirstPage(t, surface.list, otherGlobal, string(person), surface.ids)
			credentialInventoryDenied(t, surface.list, scopedA, string(person), "")
			credentialInventoryDenied(t, surface.list, scopedB, string(person), token)
			credentialInventoryDenied(t, surface.list, global, string(foreignUser), "")
			credentialInventoryDenied(t, surface.list, global, absentUser, "")
			credentialInventoryInvalidPage(t, surface.list, otherGlobal, string(person), token)
			if surface.name == "user_tokens" {
				_, _, err := views.ListAccessKeys(global, person, token, 1)
				require.Equal(t, codes.InvalidArgument, status.Code(err))
			} else {
				_, _, err := views.ListUserTokens(global, person, token, 1)
				require.Equal(t, codes.InvalidArgument, status.Code(err))
			}
		})
	}
}

func seedCredentialInventorySAKeys(t *testing.T, ctx context.Context, pool *pgxpool.Pool, sa domain.ServiceAccountID,
	operator domain.UserID,
) []string {
	t.Helper()
	repo := pg.NewSAOAuthClientRepo(pool)
	tx := mustBeginTx(t, ctx, pool)
	defer func() { _ = tx.Rollback(ctx) }()
	var out []string
	for range 2 {
		row, err := repo.Insert(ctx, tx, domain.ServiceAccountOAuthClient{
			ID:              domain.SAOAuthClientID(domain.NewKac127ID(domain.PrefixSAOAuthClient)),
			SvaID:           sa,
			CreatedByUserID: operator,
			CredentialKind:  domain.CredentialKindKeypair,
			PublicKeyPEM:    "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
			KeyAlgorithm:    "ES256",
		})
		require.NoError(t, err)
		out = append(out, string(row.ID))
	}
	require.NoError(t, tx.Commit(ctx))
	return out
}

type credentialInventoryList func(context.Context, string, string, int32) ([]string, string, error)

func credentialInventoryIDs[ID ~string, Row any](
	list func(context.Context, ID, string, int32) ([]Row, string, error), id func(Row) string,
) credentialInventoryList {
	return func(ctx context.Context, target, token string, size int32) ([]string, string, error) {
		rows, next, err := list(ctx, ID(target), token, size)
		out := make([]string, 0, len(rows))
		for _, row := range rows {
			out = append(out, id(row))
		}
		return out, next, err
	}
}

func credentialInventoryFirstPage(t *testing.T, list credentialInventoryList, login context.Context, target string, want []string) string {
	t.Helper()
	first, token, err := list(login, target, "", 1)
	require.NoError(t, err)
	require.Len(t, first, 1)
	require.NotEmpty(t, token)
	second, next, err := list(login, target, token, 1)
	require.NoError(t, err)
	require.Len(t, second, 1)
	require.Empty(t, next)
	require.ElementsMatch(t, want, append(first, second...))
	return token
}

func credentialInventoryDenied(t *testing.T, list credentialInventoryList, login context.Context, target, token string) {
	t.Helper()
	rows, next, err := list(login, target, token, 1)
	require.ErrorIs(t, err, iamerr.ErrPermissionDenied)
	require.Empty(t, rows)
	require.Empty(t, next)
}

func credentialInventoryInvalidPage(t *testing.T, list credentialInventoryList, login context.Context, target, token string) {
	t.Helper()
	rows, next, err := list(login, target, token, 1)
	require.Equal(t, codes.InvalidArgument, status.Code(err), "%v", err)
	require.Empty(t, rows)
	require.Empty(t, next)
}
