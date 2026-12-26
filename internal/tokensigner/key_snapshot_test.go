// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package tokensigner_test

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/tokensigner"
)

type keySnapshotFunc func(context.Context) (tokensigner.SigningSnapshot, error)

func (f keySnapshotFunc) ActiveSigningSnapshot(ctx context.Context) (tokensigner.SigningSnapshot, error) {
	return f(ctx)
}

func (f keySnapshotFunc) CheckSigningKey(_ context.Context, _ domain.KeyID) error { return nil }

func snapshotSigner(t *testing.T, timeout time.Duration, keys keySnapshotFunc) *tokensigner.Signer {
	t.Helper()
	signer, err := tokensigner.NewFromKeySnapshot(tokensigner.SnapshotConfig{
		Issuer: "https://kaname.kacho.local", MaxTokenTTL: time.Hour, IssueTimeout: timeout,
	}, keys)
	require.NoError(t, err)
	return signer
}

func TestSign_UsesReplacementKeyFromTheSnapshotAfterCutoffWait(t *testing.T) {
	at := time.Date(2026, 10, 7, 9, 37, 12, 990_000_000, time.UTC)
	old := newMaterial(t, "kaname-before-cutoff")
	next := newMaterial(t, "kaname-after-cutoff")
	nextSecond := at.Truncate(time.Second).Add(time.Second)
	reads := 0
	signer := snapshotSigner(t, time.Second, func(context.Context) (tokensigner.SigningSnapshot, error) {
		reads++
		if reads == 1 {
			return tokensigner.SigningSnapshot{Material: old, TakenAt: at}, nil
		}
		return tokensigner.SigningSnapshot{Material: next, TakenAt: nextSecond}, nil
	})
	tok, err := signer.Sign(context.Background(), afterRequest(at))
	require.NoError(t, err)
	require.Equal(t, 2, reads)
	require.Equal(t, next.KID, tok.KID)
	require.Equal(t, nextSecond, tok.IssuedAt)
}

func TestSign_CutoffWaitGuardRefusesWithoutWaiting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		at := time.Date(2026, 10, 7, 9, 37, 12, 500_000_000, time.UTC)
		material := newMaterial(t, "kaname-guarded-cutoff")
		reads := 0
		signer := snapshotSigner(t, time.Second, func(context.Context) (tokensigner.SigningSnapshot, error) {
			reads++
			return tokensigner.SigningSnapshot{Material: material, TakenAt: at}, nil
		})
		ctx := tokensigner.WithCutoffWaitGuard(context.Background(), func() bool { return false })
		start := time.Now()
		token, err := signer.Sign(ctx, afterRequest(at))
		require.ErrorIs(t, err, tokensigner.ErrIssueMomentNotAfterCutoff)
		require.True(t, token.Token == "")
		require.Equal(t, 1, reads, "the guarded call takes a single fresh snapshot")
		require.Zero(t, time.Since(start), "the guarded call refuses before creating a timer")
	})
}

func TestSign_DoesNotReturnAResultAfterItsSnapshotWindow(t *testing.T) {
	at := time.Date(2026, 10, 7, 9, 37, 12, 0, time.UTC)
	material := newMaterial(t, "kaname-window")
	for _, during := range []string{"key read", "JWT serialization"} {
		t.Run(during, func(t *testing.T) {
			var done <-chan struct{}
			signer := snapshotSigner(t, 30*time.Millisecond, func(ctx context.Context) (tokensigner.SigningSnapshot, error) {
				done = ctx.Done()
				if during == "key read" {
					<-done
				}
				return tokensigner.SigningSnapshot{Material: material, TakenAt: at}, nil
			})
			req := clockRequest()
			if during == "JWT serialization" {
				req.Claims = map[string]any{"delayed_claim": signingTestJSON(func() { <-done })}
			}
			token, err := signer.Sign(context.Background(), req)
			require.ErrorIs(t, err, tokensigner.ErrClockUnavailable)
			require.ErrorIs(t, err, context.DeadlineExceeded)
			require.Empty(t, token.Token)
		})
	}
}

type signingTestJSON func()

func (f signingTestJSON) MarshalJSON() ([]byte, error) {
	f()
	return []byte(`true`), nil
}
