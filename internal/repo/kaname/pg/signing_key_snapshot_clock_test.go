// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/signingkeys"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/keywrap"
	"github.com/PRO-Robotech/kaname/internal/signingkeygen"
	"github.com/PRO-Robotech/kaname/internal/tokensigner"
)

func TestSigningSnapshotPreservesDatabaseIssueMoment(t *testing.T) {
	mat, err := signingkeygen.Generate(domain.SigningAlgEdDSA)
	require.NoError(t, err)
	wrapper, err := keywrap.New(make([]byte, keywrap.KeySize))
	require.NoError(t, err)
	wrapped, err := wrapper.Wrap(mat.PrivateKeyPEM)
	require.NoError(t, err)

	repo := NewSigningKeyRepo(nil)
	keystore, err := signingkeys.New(signingkeys.Config{
		Algorithm: mat.Algorithm, KeyLifetime: 24 * time.Hour, RemovalGrace: time.Hour,
		RotationLead: time.Hour, HandoverLimit: time.Second, StrandedAfter: time.Minute,
	}, repo, repo, wrapper)
	require.NoError(t, err)
	signer, err := tokensigner.NewFromKeySnapshot(tokensigner.SnapshotConfig{
		Issuer: "https://signing.test", MaxTokenTTL: time.Hour, IssueTimeout: time.Second,
	}, keystore)
	require.NoError(t, err)

	// Use a DB timestamp far from the process clock. The first read is in the
	// cutoff second, so the signer must fetch a new key and time together.
	first := time.Date(2000, 1, 1, 12, 0, 0, 999_000_000, time.UTC)
	next := first.Truncate(time.Second).Add(time.Second)
	tx := &signingSnapshotClockTx{
		t: t, publicKey: mat.PublicKeyPEM, wrappedKey: wrapped,
		moments: []time.Time{first, next},
	}
	ctx := context.WithValue(t.Context(), ceremonyRequestKey{}, &ceremonyRequest{tx: tx})
	result, err := signer.Sign(ctx, tokensigner.Request{
		Subject: "synthetic-subject", Audience: []string{"test"}, TokenType: "at+jwt",
		TTL: time.Minute, IssuedAfter: first.Add(-time.Millisecond),
	})
	require.NoError(t, err)
	require.Equal(t, next, result.IssuedAt)
	require.Equal(t, next.Add(time.Minute), result.ExpiresAt)
	require.Equal(t, domain.KeyID("kaname-snapshot-2"), result.KID)
	require.Empty(t, tx.moments, "обе попытки читали общий момент")
	pub, err := jwt.ParseEdPublicKeyFromPEM([]byte(mat.PublicKeyPEM))
	require.NoError(t, err)
	claims := &jwt.RegisteredClaims{}
	_, err = jwt.ParseWithClaims(result.Token, claims, func(*jwt.Token) (any, error) {
		return pub, nil
	}, jwt.WithValidMethods([]string{string(mat.Algorithm)}), jwt.WithTimeFunc(func() time.Time { return next }), jwt.WithIssuedAt())
	require.NoError(t, err)
	require.NotNil(t, claims.IssuedAt)
	require.NotNil(t, claims.ExpiresAt)
	require.Equal(t, next.Unix(), claims.IssuedAt.Unix())
	require.Equal(t, next.Add(time.Minute).Unix(), claims.ExpiresAt.Unix())
}

type signingSnapshotClockTx struct {
	pgx.Tx
	t          *testing.T
	publicKey  string
	wrappedKey []byte
	moments    []time.Time
	selected   domain.KeyID
}

func (tx *signingSnapshotClockTx) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	tx.t.Helper()
	switch sql {
	case "SELECT " + signingKeyColumns + ", statement_timestamp() FROM kaname.token_signing_keys WHERE state = 'ACTIVE'":
		require.Equal(tx.t, []any{pgx.QueryExecModeSimpleProtocol}, args)
		require.NotEmpty(tx.t, tx.moments)
		at := tx.moments[0]
		tx.moments = tx.moments[1:]
		tx.selected = "kaname-snapshot-2"
		if len(tx.moments) > 0 {
			tx.selected = "kaname-snapshot-1"
		}
		return signingSnapshotClockRow(func(dest ...any) error {
			require.Len(tx.t, dest, 13)
			*dest[0].(*string) = string(tx.selected)
			*dest[1].(*string) = string(domain.SigningAlgEdDSA)
			*dest[2].(*string) = string(domain.SigningKeyActive)
			*dest[3].(*string) = tx.publicKey
			*dest[4].(*[]byte) = tx.wrappedKey
			*dest[len(dest)-1].(*time.Time) = at
			return nil
		})
	case "SELECT EXISTS (SELECT FROM kaname.token_signing_keys WHERE kid = $1 AND state IN ('ACTIVE','RETIRED'))":
		require.Equal(tx.t, []any{tx.selected}, args)
		return signingSnapshotClockRow(func(dest ...any) error {
			require.Len(tx.t, dest, 1)
			*dest[0].(*bool) = true
			return nil
		})
	default:
		tx.t.Fatal("подписант выполнил запрос вне чтения и проверки снимка ключа")
		return nil
	}
}

type signingSnapshotClockRow func(...any) error

func (f signingSnapshotClockRow) Scan(dest ...any) error { return f(dest...) }
