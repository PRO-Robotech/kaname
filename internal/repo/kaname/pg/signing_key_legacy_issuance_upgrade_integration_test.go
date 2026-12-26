// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/handler/jwksproxyhttp"
	"github.com/PRO-Robotech/kaname/internal/keywrap"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/signingkeygen"
	"github.com/PRO-Robotech/kaname/internal/tokensigner"
)

// TestSigningKey_UpgradeWaitsForLegacyIssuanceAfterActiveRead exercises the
// ordering from cdd75ba: the old reader loads ACTIVE before choosing iat.
func TestSigningKey_UpgradeWaitsForLegacyIssuanceAfterActiveRead(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16 and a staged migration")
	}
	stage, previous := historicalMigrationStage(t, "_signing_retirement_observation.sql")
	require.EqualValues(t, 20261227030000, previous)
	ctx := t.Context()
	control, err := pgx.Connect(ctx, pgtest.NewEmptyDB(t))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, control.Close(context.Background())) })
	owner := activeActiveUpgradeCreateLogin(t, ctx, control, "keys_owner")
	runtime := activeActiveUpgradeCreateLogin(t, ctx, control, "keys_worker")
	writer := activeActiveUpgradeCreateLogin(t, ctx, control, "keys_writer")
	t.Run("legacy-lookup-paused-across-up", func(t *testing.T) {
		rig, migration := activeActiveUpgradeDatabase(t, ctx, control, owner, runtime, stage)
		_, err := migration.UpTo(ctx, previous)
		require.NoError(t, err)
		rig = activeActiveUpgradePrepare(t, rig, writer.name, false)
		requireReviewPending(t, rig, false)
		generation := deliveryProtocolRead(t, ctx, rig.admin)
		require.True(t, generation.leased)
		require.False(t, generation.pending)
		probeCtx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()

		wrapper, err := keywrap.New(make([]byte, keywrap.KeySize))
		require.NoError(t, err)
		key, err := signingkeygen.Generate(domain.SigningAlgES256)
		require.NoError(t, err)
		wrapped, err := wrapper.Wrap(key.PrivateKeyPEM)
		require.NoError(t, err)
		const old domain.KeyID = "kaname-legacy-inflight"
		_, err = rig.runtime.Exec(probeCtx, `INSERT INTO kaname.token_signing_keys
			(kid,algorithm,state,public_key_pem,private_key_wrapped,created_at,not_after,activated_at)
			VALUES ($1,'ES256','ACTIVE',$2,$3,statement_timestamp(),statement_timestamp()+interval '1 day',statement_timestamp())`,
			old, key.PublicKeyPEM, wrapped)
		require.NoError(t, err)
		history, err := signingkeygen.Generate(domain.SigningAlgES256)
		require.NoError(t, err)
		historyWrapped, err := wrapper.Wrap(history.PrivateKeyPEM)
		require.NoError(t, err)
		const earlier domain.KeyID = "kaname-legacy-retired-before-up"
		_, err = rig.runtime.Exec(probeCtx, `INSERT INTO kaname.token_signing_keys
			(kid,algorithm,state,public_key_pem,private_key_wrapped,created_at,not_after,retired_at)
			VALUES ($1,'ES256','RETIRED',$2,$3,statement_timestamp()-interval '1 day',
				statement_timestamp()+interval '1 day',statement_timestamp()-interval '12 hours')`,
			earlier, history.PublicKeyPEM, historyWrapped)
		require.NoError(t, err)
		legacy, err := pgx.ConnectConfig(probeCtx, rig.runtime.Config().ConnConfig.Copy())
		require.NoError(t, err)
		defer legacy.Close(context.Background())
		var legacyPID int
		require.NoError(t, legacy.QueryRow(probeCtx, `SELECT pg_backend_pid()`).Scan(&legacyPID))
		keys := legacyIssuanceKeys{conn: legacy, wrapper: wrapper, read: make(chan domain.KeyID, 1), release: make(chan struct{})}
		clock := legacyIssuanceClock{conn: legacy, moments: make(chan time.Time, 1)}
		oldSigner, err := tokensigner.New(tokensigner.Config{
			Issuer: contourIssuer, Clock: clock, MaxTokenTTL: tokenpolicy.MaxTokenTTL,
		}, keys)
		require.NoError(t, err)
		const audience = "registry.kacho.local"
		request := tokensigner.Request{
			Subject: "sva-signing-upgrade", Audience: []string{audience}, TokenType: "at+jwt", TTL: tokenpolicy.MaxTokenTTL,
		}
		type issued struct {
			token tokensigner.Token
			err   error
		}
		oldResult := make(chan issued, 1)
		go func() {
			token, err := oldSigner.Sign(probeCtx, request)
			oldResult <- issued{token, err}
		}()
		select {
		case kid := <-keys.read:
			require.Equal(t, old, kid)
		case result := <-oldResult:
			t.Fatalf("legacy lookup exited before its barrier: %v", result.err)
		case <-probeCtx.Done():
			t.Fatal(probeCtx.Err())
		}
		select {
		case <-clock.moments:
			t.Fatal("legacy iat was chosen before the key-read barrier")
		default:
		}

		applied, err := migration.UpTo(probeCtx, stage.version)
		require.NoError(t, err)
		activeActiveUpgradeApplied(t, []int64{stage.version}, applied)
		requireReviewPending(t, rig, true)
		require.Equal(t, generation, deliveryProtocolRead(t, probeCtx, rig.admin))
		repo := kanamepg.NewSigningKeyRepo(rig.runtime)
		ks := signingMaintenanceKeystore(t, repo)
		newKey, err := ks.Generate(probeCtx)
		require.NoError(t, err)
		published, err := ks.PublishedSet(probeCtx)
		require.NoError(t, err)
		require.Len(t, published, 3, "преемник публикуется до активации")
		require.Equal(t, old, activeKID(t, rig.admin))
		require.NoError(t, ks.Activate(probeCtx, newKey.KID))
		require.Equal(t, newKey.KID, activeKID(t, rig.admin))
		require.NoError(t, ks.ObserveRetirements(probeCtx))
		retired := mustSigningKey(t, probeCtx, repo, old)
		require.Equal(t, domain.SigningKeyRetired, retired.State)
		require.NotNil(t, retired.RetiredAt)
		require.Nil(t, retired.RetirementSeenAt, "открытая legacy-выдача удерживает начало отсрочки")
		require.Nil(t, mustSigningKey(t, probeCtx, repo, earlier).RetirementSeenAt, "прежняя запись тоже ждёт допуска")
		awaitSigningKeyNextSecond(t, probeCtx, rig.admin, *retired.RetiredAt)

		close(keys.release)
		result := <-oldResult
		require.NoError(t, result.err)
		require.Equal(t, old, result.token.KID)
		chosen := <-clock.moments
		require.True(t, chosen.After(*retired.RetiredAt))
		require.True(t, result.token.IssuedAt.Equal(chosen.Truncate(time.Second)))
		require.True(t, result.token.IssuedAt.After(*retired.RetiredAt))
		require.Equal(t, tokenpolicy.MaxTokenTTL, result.token.ExpiresAt.Sub(result.token.IssuedAt))
		require.NoError(t, ks.ObserveRetirements(probeCtx))
		require.Nil(t, mustSigningKey(t, probeCtx, repo, old).RetirementSeenAt, "одного ответа legacy-подписанта недостаточно")
		require.NoError(t, legacy.Close(probeCtx))
		require.Eventually(t, func() bool {
			var drained bool
			err := rig.admin.QueryRow(probeCtx, `SELECT NOT EXISTS (SELECT FROM pg_stat_activity WHERE pid=$1)`, legacyPID).Scan(&drained)
			return err == nil && drained
		}, sceneWaitLimit, 10*time.Millisecond, "сессия прежнего подписанта завершена")

		var dbOID, tableOID uint32
		var rowVersion string
		require.NoError(t, rig.admin.QueryRow(probeCtx, `SELECT d.oid, p.tableoid, p.xmin::text
			FROM ONLY kaname.delivery_protocol p CROSS JOIN pg_database d WHERE singleton AND d.datname=current_database()`).
			Scan(&dbOID, &tableOID, &rowVersion))
		tag, err := rig.admin.Exec(probeCtx, `UPDATE ONLY kaname.delivery_protocol p SET response_review_pending=false
			WHERE singleton AND leased AND NOT pending AND response_review_pending AND generation=$1::uuid
			AND tableoid=$2::oid AND xmin=$3::text::xid
			AND $4::oid=(SELECT oid FROM pg_database WHERE datname=current_database())`, generation.generation, tableOID, rowVersion, dbOID)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
		requireReviewPending(t, rig, false)
		var beforeObservation time.Time
		require.NoError(t, rig.admin.QueryRow(probeCtx, `SELECT clock_timestamp()`).Scan(&beforeObservation))
		require.NoError(t, ks.ObserveRetirements(probeCtx))
		observed := mustSigningKey(t, probeCtx, repo, old).RetirementSeenAt
		require.NotNil(t, observed)
		require.False(t, observed.Before(beforeObservation))
		require.True(t, observed.After(chosen))
		earlierObserved := mustSigningKey(t, probeCtx, repo, earlier).RetirementSeenAt
		require.NotNil(t, earlierObserved)
		require.False(t, earlierObserved.Before(beforeObservation), "для прежней записи grace отсчитывается от наблюдения")
		count, err := ks.SweepRemovable(probeCtx)
		require.NoError(t, err)
		require.Zero(t, count)

		newSigner, err := tokensigner.NewFromKeySnapshot(tokensigner.SnapshotConfig{
			Issuer: contourIssuer, IssueTimeout: 3 * time.Second, MaxTokenTTL: tokenpolicy.MaxTokenTTL,
		}, ks)
		require.NoError(t, err)
		fresh, err := newSigner.Sign(probeCtx, request)
		require.NoError(t, err)
		require.Equal(t, newKey.KID, fresh.KID)
		response := httptest.NewRecorder()
		jwksproxyhttp.NewKeySetHandler(jwksproxyhttp.KeySetConfig{Source: ks}).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/keys", nil))
		require.Equal(t, http.StatusOK, response.Code)
		for _, token := range []tokensigner.Token{result.token, fresh} {
			pub := publicKeyFromKeySet(t, response.Body.String(), string(token.KID))
			parsed, err := jwt.Parse(token.Token, func(*jwt.Token) (any, error) { return pub, nil },
				jwt.WithIssuer(contourIssuer), jwt.WithAudience(audience), jwt.WithExpirationRequired(), jwt.WithValidMethods(tokenpolicy.Algorithms()),
				jwt.WithTimeFunc(func() time.Time { return token.ExpiresAt.Add(-time.Second) }))
			require.NoError(t, err)
			require.True(t, parsed.Valid)
		}
	})
}

type legacyIssuanceKeys struct {
	conn    *pgx.Conn
	wrapper *keywrap.Wrapper
	read    chan domain.KeyID
	release chan struct{}
}

func (k legacyIssuanceKeys) ActiveSigningKey(ctx context.Context) (tokensigner.SigningMaterial, error) {
	var material tokensigner.SigningMaterial
	var wrapped []byte
	err := k.conn.QueryRow(ctx, `SELECT kid, algorithm, public_key_pem, private_key_wrapped
		FROM kaname.token_signing_keys WHERE state='ACTIVE'`).Scan(&material.KID, &material.Algorithm, &material.PublicKeyPEM, &wrapped)
	if err != nil {
		return tokensigner.SigningMaterial{}, err
	}
	material.PrivateKeyPEM, err = k.wrapper.Unwrap(wrapped)
	if err != nil {
		return tokensigner.SigningMaterial{}, err
	}
	k.read <- material.KID
	select {
	case <-k.release:
		return material, nil
	case <-ctx.Done():
		return tokensigner.SigningMaterial{}, ctx.Err()
	}
}

type legacyIssuanceClock struct {
	conn    *pgx.Conn
	moments chan time.Time
}

func (c legacyIssuanceClock) Now(ctx context.Context) (time.Time, error) {
	var at time.Time
	if err := c.conn.QueryRow(ctx, `SELECT now()`).Scan(&at); err != nil {
		return time.Time{}, err
	}
	c.moments <- at
	return at, nil
}
