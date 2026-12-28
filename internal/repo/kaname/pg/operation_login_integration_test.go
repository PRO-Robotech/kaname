// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/oauthceremony"
	"github.com/PRO-Robotech/corelib/principalwire"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/assurance"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
)

type operationLogins struct {
	first, second codeScene
	a, b          domain.AccountID
	reader        *presentedcred.Reader
	rig           familyRig
}

func twoOperationLogins(t *testing.T, pool *pgxpool.Pool) operationLogins {
	t.Helper()
	return operationLoginsWithScope(t, pool, false)
}

func operationLoginsWithScope(t *testing.T, pool *pgxpool.Pool, personWide bool) operationLogins {
	t.Helper()
	ctx := context.Background()
	f := newFamilyRig(t, pool)
	scene := ceremonyScene(t, ctx, pool, "hs18")
	user := domain.UserID(scene.UserID)
	owner := lmPeople(t, pool, "ohowner", 1)[0]
	account := func(id domain.UserID) domain.AccountID {
		t.Helper()
		var a string
		require.NoError(t, pool.QueryRow(ctx, "SELECT id FROM kaname.accounts WHERE owner_user_id=$1", string(id)).Scan(&a))
		return domain.AccountID(a)
	}
	a, b := account(user), account(owner)
	require.NotEqual(t, a, b)
	repo := pg.NewHumanSessionRepo(pool)
	issue := func(target domain.AccountID, allowed bool) string {
		t.Helper()
		w, err := repo.Writer(ctx)
		require.NoError(t, err)
		defer func() { _ = w.Rollback(ctx) }()
		s, _, err := humansession.IssueSession(ctx, w, humansession.IssueInput{
			User: domain.User{ID: user, AccountID: a}, Presented: []assurance.Presentation{assurance.PasswordPresented()},
			At: time.Now().UTC().Add(-time.Minute), TTL: time.Hour, OperationAccountID: target,
		})
		if !allowed {
			require.Error(t, err)
			return ""
		}
		require.NoError(t, err)
		require.NoError(t, w.Commit(ctx))
		return string(s.ID)
	}
	issue(b, false)
	seedMembership(t, ctx, pool, user, b, "ACTIVE")
	scope := a
	if personWide {
		scope = ""
	}
	scene.SessionID = issue(scope, true)
	other := siblingOf(scene, "hs18")
	other.SessionID = issue(b, true)
	reader, err := presentedcred.New(presentedcred.Config{
		Issuer: assertionIssuer, Audience: presentedAudience, AllowedAlgorithms: []string{tokenpolicy.AlgES256},
		Keys: f.keys, Revocations: pg.NewMintedTokenRevocationRepo(pool), RevocationCacheTTL: time.Minute,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	require.NoError(t, err)
	return operationLogins{first: f.exchangeIn(t, scene, 0x4310), second: f.exchangeIn(t, other, 0x4320), a: a, b: b, reader: reader, rig: f}
}

// The session's immutable scope is the authority for each code and family.
// A temporary account restriction is not a replay or a family revocation.
func checkScopedCeremony(t *testing.T, ctx context.Context, pool *pgxpool.Pool, l operationLogins) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	walk := l.rig.walk
	v := walk.v
	proof := hsSession(domain.UserID(l.first.ctx.UserID), ceremonyPad("ab611"), time.Now().UTC().Add(-time.Minute))
	proof.OperationScope = domain.OperationScope{Global: true}
	hsIssue(t, pg.NewHumanSessionRepo(pool), proof)
	wide := siblingOf(l.first.ctx, "ab612")
	wide.SessionID = string(proof.ID)
	global := l.rig.exchangeIn(t, wide, 0x4410)
	codeA, codeB := ceremonyDigest(0x4420), ceremonyDigest(0x4421)
	storeVaultCode(t, ctx, v, siblingOf(l.first.ctx, "ab613"), codeA)
	storeVaultCode(t, ctx, v, siblingOf(l.second.ctx, "ab614"), codeB)
	// The account transition owns the state row first. Wait until refresh
	// actually blocks, then commit the suspension before the final decision.
	const toggle = `UPDATE kaname.authority_account_access_state SET suspended=$2,revision=revision+1
 WHERE account_id=$1 AND suspended<>$2`
	pid, commit := holdingTx(t, ctx, pool, "suspend A", toggle, l.a, true)
	type rotation struct {
		out walkOutcome
		err error
	}
	done := make(chan rotation, 1)
	go func() {
		out, err := walk.rotate(ctx, l.first.rt, ceremonyDigest(0x4450))
		done <- rotation{out, err}
	}()
	awaitBlockedBy(t, ctx, pool, pid, "refresh A")
	commit()
	result := <-done
	require.ErrorIs(t, result.err, oauthceremony.ErrGrantNotFound)
	require.ErrorIs(t, result.err, domain.ErrCeremonyScopeInactive)
	require.Equal(t, walkRefused, result.out)
	requireRefreshNotRotatedNorFamilyRevoked(t, ctx, pool, l.first.rt)
	freshA := siblingOf(l.first.ctx, "ab615")
	sig := ceremonyDigest(0x4430)
	_, err := v.StoreAuthorizationCode(ctx, sig, vaultCodeRecord(freshA, "1", time.Now()))
	require.ErrorIs(t, err, domain.ErrCeremonyScopeInactive)
	storeVaultCode(t, ctx, v, siblingOf(l.second.ctx, "ab616"), ceremonyDigest(0x4431))

	out, err := walk.exchange(ctx, codeA, ceremonyDigest(0x4440))
	require.ErrorIs(t, err, oauthceremony.ErrGrantNotFound)
	require.Equal(t, walkRefused, out)
	requireCodeNotConsumedNorFamilyRevoked(t, ctx, pool, codeA)
	out, err = walk.exchange(ctx, codeB, ceremonyDigest(0x4441))
	requireWalkIssued(t, out, err, "exchange B")

	out, err = walk.rotate(ctx, l.second.rt, ceremonyDigest(0x4451))
	requireWalkIssued(t, out, err, "refresh B")
	out, err = walk.rotate(ctx, global.rt, ceremonyDigest(0x4452))
	requireWalkIssued(t, out, err, "global refresh")

	tag, err := pool.Exec(ctx, toggle, l.a, false)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	storeVaultCode(t, ctx, v, freshA, sig)
	out, err = walk.exchange(ctx, codeA, ceremonyDigest(0x4440))
	requireWalkIssued(t, out, err, "exchange A after resume")
	// In the other order the refresh holds A until settlement, never B.
	grant, err := v.FetchRefreshToken(ctx, l.first.rt)
	require.NoError(t, err)
	unit, err := v.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = v.Rollback(unit) }()
	locked, err := v.RotateRefreshToken(unit, grant.GrantID, l.first.rt)
	require.NoError(t, err)
	require.EqualValues(t, 1, locked.Rows())
	const lock = `SELECT account_id FROM kaname.authority_account_access_state WHERE account_id=$1 FOR UPDATE NOWAIT`
	_, err = pool.Exec(ctx, lock, l.b)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, lock, l.a)
	requireAccessDefinitionSQLState(t, err, "55P03")
	_, err = v.StoreRefreshToken(unit, ceremonyDigest(0x4450), "", withRefreshExpiry(grant))
	require.NoError(t, err)
	require.NoError(t, v.Commit(unit))
	_, err = pool.Exec(ctx, lock, l.a)
	require.NoError(t, err)
}

func TestOperationSession_RequiresCurrentIssuanceWithinLiveFamily(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	l := twoOperationLogins(t, pool)
	sessions := pg.NewHumanSessionRepo(pool)
	user := domain.UserID(l.first.ctx.UserID)
	sid := domain.HumanSessionID(l.first.ctx.SessionID)
	check := func(session domain.HumanSessionID, jti string, expected domain.AccountID) {
		t.Helper()
		got, scope, ok, err := sessions.OperationSession(ctx, user, session, jti)
		require.NoError(t, err)
		require.Equal(t, expected != "", ok)
		if !ok {
			require.Empty(t, got)
			require.Zero(t, scope)
			return
		}
		require.Equal(t, domain.OperationScope{AccountID: expected}, scope)
	}
	check(sid, l.first.at.JTI, l.a)
	now := time.Now().UTC()
	expired := "tok" + ceremonyPad("exp43")
	require.NoError(t, l.rig.ceremony.RecordAccessToken(ctx, expired, l.first.ctx.FamilyID, now.Add(-time.Hour), now.Add(-2*tokenpolicy.ClockSkew)))
	check(sid, expired, "")
	check("", expired, "")
	within := "tok" + ceremonyPad("exp44")
	require.NoError(t, l.rig.ceremony.RecordAccessToken(ctx, within, l.first.ctx.FamilyID, now.Add(-time.Hour), now.Add(-tokenpolicy.ClockSkew/2)))
	check(sid, within, l.a)
	sibling := "tok" + ceremonyPad("exp45")
	require.NoError(t, l.rig.ceremony.RecordAccessToken(ctx, sibling, l.first.ctx.FamilyID, now, now.Add(time.Hour)))
	check(sid, sibling, l.a)
	_, err := pg.NewSessionRevocationRepo(pool).RevokeWithAdmin(ctx, domain.SessionRevocation{
		UserID: user, TokenJTI: l.first.at.JTI, TTLExpiresAt: now.Add(time.Hour), Reason: "logout",
	}, user)
	require.NoError(t, err)
	check(sid, l.first.at.JTI, "")
	check("", l.first.at.JTI, "")
	check(sid, sibling, l.a)
	check("", sibling, l.a)
	check(sid, "", l.a)
	check(domain.HumanSessionID(l.second.ctx.SessionID), l.second.at.JTI, l.b)
}

func TestOperationSession_DirectCredentialsThroughRevocation(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	l := twoOperationLogins(t, pool)
	sessions := pg.NewHumanSessionRepo(pool)
	seen := func(scene codeScene, expected domain.AccountID) {
		t.Helper()
		presented := metadata.NewIncomingContext(ctx, metadata.Pairs(presentedcred.MetadataKey, "Bearer "+scene.at.Token,
			"x-session-id", l.second.ctx.SessionID, "x-account-id", string(l.b)))
		_, err := l.reader.UnaryOver(nil)(presented, nil, &grpc.UnaryServerInfo{FullMethod: "/kaname.cloud.iam.v1.ProjectService/ListOperations"}, func(c context.Context, _ any) (any, error) {
			login, ok, err := authzguard.ResolveOperationLogin(c, sessions)
			require.NoError(t, err)
			require.Equal(t, expected != "", ok)
			if ok {
				require.Equal(t, scene.ctx.SessionID, string(login.Session))
				require.Equal(t, domain.OperationScope{AccountID: expected}, login.Scope)
				require.Equal(t, scene.at.JTI, login.CredentialID)
			} else {
				require.Zero(t, login)
			}
			return nil, nil
		})
		require.NoError(t, err)
	}
	seen(l.first, l.a)
	seen(l.second, l.b)
	_, _, ok, err := sessions.OperationSession(ctx, domain.UserID(l.first.ctx.UserID), domain.HumanSessionID(l.first.ctx.SessionID), l.second.at.JTI)
	require.NoError(t, err)
	require.False(t, ok)
	t.Run("suspension", func(t *testing.T) { checkScopedCeremony(t, ctx, pool, l) })
	// Keep the reader's positive cache warm. Scope is checked again on primary.
	_, err = l.rig.ceremony.RevokeFamily(ctx, l.first.ctx.FamilyID, domain.FamilyRevocationReasons()[0])
	require.NoError(t, err)
	seen(l.first, "")
	seen(l.second, l.b)
	_, err = pool.Exec(ctx, "UPDATE kaname.human_sessions SET operation_scope=NULL WHERE id=$1", l.second.ctx.SessionID)
	require.NoError(t, err)
	seen(l.second, "")
}

// The forwarder supplies both a trusted session and a verified issuance.
// They must resolve to one row of one user, even for two live sessions.
func TestOperationSession_ForwardedProof(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	l := twoOperationLogins(t, pool)
	sessions := pg.NewHumanSessionRepo(pool)
	for _, tc := range []struct {
		sid, jti string
		want     domain.AccountID
	}{
		{l.first.ctx.SessionID, l.first.at.JTI, l.a},
		{l.second.ctx.SessionID, l.second.at.JTI, l.b},
		{l.first.ctx.SessionID, l.second.at.JTI, ""},
		{"", l.second.at.JTI, ""},
	} {
		md := metadata.Pairs(principalwire.MetaPrincipalType, "user", principalwire.MetaPrincipalID, l.first.ctx.UserID,
			principalwire.MetaTokenJti, tc.jti)
		if tc.sid != "" {
			md.Set(edgecredential.MetaSessionID, tc.sid)
		}
		handler := grpc.UnaryHandler(func(c context.Context, _ any) (any, error) {
			login, ok, err := authzguard.ResolveOperationLogin(c, sessions)
			require.NoError(t, err)
			require.Equal(t, tc.want != "", ok)
			require.Equal(t, tc.want, login.Scope.AccountID)
			require.False(t, login.Scope.Global)
			return nil, nil
		})
		chain := append(grpcsrv.PrincipalExtractUnary(grpcsrv.NewTrustDomain(""), grpcsrv.NewTrustedForwarders()), edgecredential.Unary())
		for i := len(chain) - 1; i >= 0; i-- {
			ic, next := chain[i], handler
			handler = func(c context.Context, r any) (any, error) {
				return ic(c, r, &grpc.UnaryServerInfo{FullMethod: "/kaname.cloud.iam.v1.ProjectService/ListOperations"}, next)
			}
		}
		_, err := handler(metadata.NewIncomingContext(ctx, md), nil)
		require.NoError(t, err)
	}
}
