// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/oauthceremony"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/signingkeys"
	"github.com/PRO-Robotech/kaname/internal/ceremonyport"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/tokensigner"
)

func TestSigningKey_IssuedAfterRefetchesAcrossRotation(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	dsn := setupTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*sceneWaitLimit)
	defer cancel()
	firstPool := replicaPool(t, ctx, dsn)
	firstRepo := kanamepg.NewSigningKeyRepo(firstPool)
	issuer := signingMaintenanceKeystore(t, firstRepo)
	secondRepo := kanamepg.NewSigningKeyRepo(replicaPool(t, ctx, dsn))
	require.NoError(t, issuer.EnsureSigningKey(ctx))
	original, err := firstRepo.Active(ctx)
	require.NoError(t, err)
	x, err := issuer.Generate(ctx)
	require.NoError(t, err)

	gate := &signingKeySnapshotGate{ks: issuer, read: make(chan time.Time, 2), release: make(chan struct{})}
	signer, err := tokensigner.NewFromKeySnapshot(tokensigner.SnapshotConfig{
		Issuer: contourIssuer, IssueTimeout: 3 * time.Second, MaxTokenTTL: tokenpolicy.MaxTokenTTL,
	}, gate)
	require.NoError(t, err)
	var at time.Time
	require.Eventually(t, func() bool {
		err := firstPool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&at)
		return err == nil && at.Sub(at.Truncate(time.Second)) < 100*time.Millisecond
	}, sceneWaitLimit, 10*time.Millisecond, "начало секунды на primary для отсечки внутри этой секунды")
	cutoff := at.Truncate(time.Second).Add(850 * time.Millisecond)
	const audience = "registry.kacho.local"
	type outcome struct {
		token tokensigner.Token
		err   error
	}
	done := make(chan outcome, 1)
	go func() {
		token, err := signer.Sign(ctx, tokensigner.Request{
			Subject: "sva-issuance-after-cutoff", Audience: []string{audience},
			TokenType: "at+jwt", TTL: tokenpolicy.MaxTokenTTL, IssuedAfter: cutoff,
		})
		done <- outcome{token, err}
	}()
	var selected time.Time
	select {
	case selected = <-gate.read:
	case failed := <-done:
		t.Fatalf("issuance failed before reading its original snapshot: %v", failed.err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	require.True(t, selected.Before(cutoff))
	require.Equal(t, cutoff.Unix(), selected.Unix())
	_, err = secondRepo.ReplaceActive(ctx, x.KID, original.KID, 0)
	require.NoError(t, err)
	close(gate.release)
	result := <-done
	require.NoError(t, result.err)
	require.Equal(t, x.KID, result.token.KID)
	require.Len(t, gate.read, 1, "после ожидания нужен ровно один новый снимок")
	selectedAgain := <-gate.read
	require.True(t, selectedAgain.After(cutoff))
	require.True(t, result.token.IssuedAt.Equal(selectedAgain.Truncate(time.Second)))
	require.True(t, result.token.IssuedAt.After(cutoff))
	require.Equal(t, tokenpolicy.MaxTokenTTL, result.token.ExpiresAt.Sub(result.token.IssuedAt))
	parsed, err := parseSigningProbeJWT(t, signingProbeJWKS(t, issuer), result.token, audience, selectedAgain)
	require.NoError(t, err)
	require.True(t, parsed.Valid)
	issuedAt, err := parsed.Claims.GetIssuedAt()
	require.NoError(t, err)
	expiresAt, err := parsed.Claims.GetExpirationTime()
	require.NoError(t, err)
	require.True(t, issuedAt.Time.Equal(result.token.IssuedAt))
	require.True(t, expiresAt.Time.Equal(result.token.ExpiresAt))
}

func TestSigningKey_AbortedAccessIssuanceHasNoCommittedRecord(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	for _, phase := range []struct {
		name   string
		unit   bool
		cause  error
		second error
	}{
		{"cancel-code-exchange", false, context.Canceled, nil},
		{"deadline-refresh", true, context.DeadlineExceeded, tokensigner.ErrClockUnavailable},
		{"compromise-before-return", true, tokensigner.ErrNoSigningKey, iamerr.ErrFailedPrecondition},
	} {
		t.Run(phase.name, func(t *testing.T) {
			ctx, pool := narrowPool(t, 1)
			ctx, cancel := context.WithTimeout(ctx, 3*sceneWaitLimit)
			defer cancel()
			repo := kanamepg.NewSigningKeyRepo(pool)
			ks := signingMaintenanceKeystore(t, repo)
			require.NoError(t, ks.EnsureSigningKey(ctx))
			first, err := repo.Active(ctx)
			require.NoError(t, err)
			sc := ceremonyScene(t, ctx, pool, "vsg1")
			vaults := ceremonyVaults(t, pool)
			sig := ceremonyDigest(0x7d1200)
			storeVaultCode(t, ctx, vaults, sc, sig)
			var authAt time.Time
			require.NoError(t, pool.QueryRow(ctx,
				`SELECT authenticated_at FROM kaname.human_sessions WHERE id = $1`, sc.SessionID).Scan(&authAt))
			// This probe stops a key snapshot after opening the transaction.
			// Let the login's issuance second arrive before taking any locks.
			awaitSigningKeyNextSecond(t, ctx, pool, authAt)
			now, err := kanamepg.NewSharedClock(pool).Now(ctx)
			require.NoError(t, err)
			grant := vaultCodeRecord(sc, "1", authAt).Grant
			grant.GrantedAudiences = []string{"registry.kacho.local"}
			grant.Session.ExpiresAt[oauthceremony.TokenKindAccess] = now.Add(10 * time.Minute)

			var issueCtx context.Context
			var settle func(context.Context) error
			if phase.unit {
				issueCtx, err = vaults.Begin(ctx)
				require.NoError(t, err)
				settle = func(context.Context) error { return vaults.Rollback(issueCtx) }
			} else {
				issueCtx, settle = vaults.OpenRequest(ctx)
				consumed, err := vaults.ConsumeAuthorizationCode(issueCtx, sig)
				require.NoError(t, err)
				require.EqualValues(t, 1, consumed.Rows())
			}
			settled := false
			defer func() {
				if !settled {
					require.NoError(t, settle(ctx))
				}
			}()

			cfg := tokensigner.SnapshotConfig{Issuer: contourIssuer, IssueTimeout: 3 * time.Second, MaxTokenTTL: tokenpolicy.MaxTokenTTL}
			normal, err := tokensigner.NewFromKeySnapshot(cfg, ks)
			require.NoError(t, err)
			// The final state check and the initial snapshot both fit the one
			// connection held by either ceremony transaction path.
			baseline, err := normal.Sign(issueCtx, tokensigner.Request{
				Subject: sc.UserID, Audience: grant.GrantedAudiences, TokenType: "at+jwt", TTL: time.Minute,
			})
			require.NoError(t, err)
			require.Equal(t, first.KID, baseline.KID)

			gate := &lateSigningKeySnapshot{ks: ks, taken: make(chan struct{}, 1), release: make(chan struct{})}
			signer, err := tokensigner.NewFromKeySnapshot(cfg, gate)
			require.NoError(t, err)
			access, err := ceremonyport.NewAccessTokens(signer, ks, kanamepg.NewOAuthCeremonyRepo(pool), kanamepg.NewCeremonyIssuanceRule(pool))
			require.NoError(t, err)
			callCtx, stop := context.WithCancel(issueCtx)
			defer stop()
			type outcome struct {
				issued oauthceremony.IssuedAccessToken
				err    error
			}
			done := make(chan outcome, 1)
			go func() {
				issued, err := access.IssueAccessToken(callCtx, grant)
				done <- outcome{issued, err}
			}()
			select {
			case <-gate.taken:
			case ended := <-done:
				t.Fatalf("issuance exited before reading the key: %v", ended.err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			switch phase.cause {
			case context.Canceled:
				stop()
			case tokensigner.ErrNoSigningKey:
				neighbor := kanamepg.NewSigningKeyRepo(replicaPool(t, ctx, pool.Config().ConnConfig.ConnString()))
				require.NoError(t, neighbor.Compromise(ctx, first.KID))
				close(gate.release)
			}
			result := <-done
			require.ErrorIs(t, result.err, phase.cause)
			if phase.second != nil {
				require.ErrorIs(t, result.err, phase.second)
			}
			require.Empty(t, result.issued.Token)
			require.Empty(t, result.issued.ID)
			require.NoError(t, settle(ctx))
			settled = true
			count := func() int {
				t.Helper()
				var n int
				require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM kaname.access_tokens WHERE family_id=$1`, sc.FamilyID).Scan(&n))
				return n
			}
			require.Zero(t, count())

			if phase.cause == tokensigner.ErrNoSigningKey {
				_, err := ks.Rotate(ctx)
				require.NoError(t, err)
			}
			access, err = ceremonyport.NewAccessTokens(normal, ks, kanamepg.NewOAuthCeremonyRepo(pool), kanamepg.NewCeremonyIssuanceRule(pool))
			require.NoError(t, err)
			token, err := access.IssueAccessToken(ctx, grant)
			require.NoError(t, err)
			require.NotEmpty(t, token.Token)
			require.Equal(t, 1, count(), "рабочий выпуск действительно фиксирует запись в этом семействе")
		})
	}
}

// lateSigningKeySnapshot models a process whose local work completes after the
// context deadline. The signed result still has to pass the signer's checks.
type lateSigningKeySnapshot struct {
	ks      *signingkeys.Keystore
	taken   chan struct{}
	release chan struct{}
}

func (g *lateSigningKeySnapshot) ActiveSigningSnapshot(ctx context.Context) (tokensigner.SigningSnapshot, error) {
	snapshot, err := g.ks.ActiveSigningSnapshot(ctx)
	if err != nil {
		return tokensigner.SigningSnapshot{}, err
	}
	g.taken <- struct{}{}
	select {
	case <-ctx.Done():
	case <-g.release:
	}
	return snapshot, nil
}

func (g *lateSigningKeySnapshot) CheckSigningKey(ctx context.Context, kid domain.KeyID) error {
	return g.ks.CheckSigningKey(ctx, kid)
}
