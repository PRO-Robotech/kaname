// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// issue_cutoff_second_test.go — токен доступа церемонии, выпущенный после
// отсечки человека в ТУ ЖЕ секунду, не рождается отозванным (задача
// PRO-Robotech/kaname#684; признак — сквозной кейс Ф13-25 набора
// `kaname-access-keys`: восстановление, вход паролем и обмен кода за одну
// секунду дают токен, отвергнутый первым предъявлением).
//
// Отсечка — микросекунды общего источника, `iat` — целые секунды того же
// источника, округлённые вниз, граница правила отзыва включающая. Правило
// выдачи судит момент аутентификации сессии в микросекундах и пропускает;
// планка — вердикт НАСТОЯЩЕГО правила отзыва (`tokenrevocation.Revoked`) о
// выпущенном токене.
package ceremonyport_test

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/ceremonyport"
	"github.com/PRO-Robotech/kaname/internal/tokenrevocation"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
)

// cutoffRule — правило выдачи и читатель правила отзыва над одной отсечкой
// субъекта пробы; адрес подтверждён, семейство живо.
type cutoffRule struct {
	admitAll
	cutoff time.Time
}

func (r cutoffRule) UserRevokedBefore(_ context.Context, userID string) (time.Time, bool, error) {
	if userID == testSubject {
		return r.cutoff, true, nil
	}
	return time.Time{}, false, nil
}

func (r cutoffRule) RevokedBefore(ctx context.Context, subject string) (time.Time, bool, error) {
	return r.UserRevokedBefore(ctx, subject)
}

func (cutoffRule) ServiceAccountEnabled(context.Context, string) (bool, error) { return true, nil }

func (cutoffRule) FamilyRevoked(context.Context, string) (bool, error) { return false, nil }

func (cutoffRule) FederationChainActive(context.Context, workloadfed.ChainRef) (bool, error) {
	return true, nil
}

// issueAfterCutoff — выпуск по гранту сессии, аутентифицированной через
// offset/2 после отсечки, часами, идущими от момента offset после неё.
func issueAfterCutoff(t *testing.T, cutoff time.Time, offset time.Duration) (jwt.MapClaims, bool) {
	t.Helper()
	start := time.Now()
	clock := func() time.Time { return cutoff.Add(offset + time.Since(start)) }
	ring := newKeyRing(t, testKID)
	rule := cutoffRule{cutoff: cutoff}
	a, err := ceremonyport.NewAccessTokens(newSigner(t, ring, clock), ring, &issuanceLog{}, rule)
	require.NoError(t, err)
	grant := grantWithin(clock().Add(10 * time.Minute))
	grant.Session.AuthTime = cutoff.Add(offset / 2)

	issued, err := a.IssueAccessToken(context.Background(), grant)
	require.NoError(t, err, "ПОЛОЖИТЕЛЬНЫЙ КОНТРОЛЬ: сессия после отсечки проходит правило выдачи")
	_, claims := unverifiedClaims(t, issued.Token)
	revoked, err := tokenrevocation.Revoked(context.Background(), rule, claims)
	require.NoError(t, err)
	return claims, revoked
}

// TestIssue_TokenIssuedAfterTheCutoffInTheSameSecondIsNotRevoked — красная до
// фикса: отсечка на 100 мс секунды, вход через 150 мс после неё, выпуск через
// 300 мс; выданный токен правилом отзыва не снят.
func TestIssue_TokenIssuedAfterTheCutoffInTheSameSecondIsNotRevoked(t *testing.T) {
	cutoff := time.Now().UTC().Truncate(time.Second).Add(time.Hour + 100*time.Millisecond)

	claims, revoked := issueAfterCutoff(t, cutoff, 300*time.Millisecond)

	iat, err := claims.GetIssuedAt()
	require.NoError(t, err)
	require.Falsef(t, revoked,
		"kaname#684: токен, выпущенный после отсечки %s, рождается отозванным — iat %s не позже неё",
		cutoff.Format(time.RFC3339Nano), iat.UTC().Format(time.RFC3339))
	require.True(t, iat.After(cutoff), "iat строго позже отсечки, по которой судила выдача")
}

// TestIssue_TokenIssuedAfterTheCutoffInAnEarlierSecondIsNotDelayed — близнец:
// отсечка в ПРЕДЫДУЩЕЙ секунде — токен жив, момент выпуска — секунда вызова.
func TestIssue_TokenIssuedAfterTheCutoffInAnEarlierSecondIsNotDelayed(t *testing.T) {
	cutoff := time.Now().UTC().Truncate(time.Second).Add(time.Hour + 100*time.Millisecond)

	claims, revoked := issueAfterCutoff(t, cutoff, time.Second)

	iat, err := claims.GetIssuedAt()
	require.NoError(t, err)
	require.False(t, revoked, "токен, выпущенный в секунду после отсечки, жив")
	require.Equal(t, cutoff.Truncate(time.Second).Add(time.Second).Unix(), iat.Unix(),
		"момент выпуска — секунда вызова: ожидания нет")
}

// A ForceLogout can take its timestamp, wait for the person row and commit
// after a later login has already exchanged its code. The issuer sees the
// preceding cutoff. Presentation on another replica sees the committed one.
func TestIssue_LaterLoginSurvivesDelayedCutoff(t *testing.T) {
	for _, test := range []struct {
		name  string
		login time.Duration
		at    time.Duration
	}{
		{"one-microsecond-later", 250*time.Millisecond + time.Microsecond, 320 * time.Millisecond},
		{"last-microsecond", time.Second - time.Microsecond, time.Second - time.Microsecond},
		{"exact-second", time.Second, time.Second},
		{"next-second", time.Second + time.Microsecond, 2 * time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				origin := time.Now()
				second := testAuthTime.Add(time.Hour).UTC().Truncate(time.Second)
				clock := func() time.Time { return second.Add(test.at + time.Since(origin)) }
				ring := newKeyRing(t, testKID)
				records := &issuanceLog{}
				preceding := cutoffRule{cutoff: second.Add(-time.Second)}
				issuer, err := ceremonyport.NewAccessTokens(newSigner(t, ring, clock), ring, records, preceding)
				require.NoError(t, err)
				grant := grantWithin(clock().Add(10 * time.Minute))
				grant.Session.AuthTime = second.Add(test.login)
				token, err := issuer.IssueAccessToken(t.Context(), grant)
				require.NoError(t, err)
				_, claims := unverifiedClaims(t, token.Token)
				committed := cutoffRule{cutoff: second.Add(250 * time.Millisecond)}
				require.True(t, committed.cutoff.Before(grant.Session.AuthTime))
				revoked, err := tokenrevocation.Revoked(t.Context(), committed, claims)
				require.NoError(t, err)
				require.False(t, revoked, "the earlier cutoff invalidated a later login")
				require.Len(t, records.all(), 1)
				require.Equal(t, clock().Truncate(time.Second), token.IssuedAt)
				require.Equal(t, max(time.Duration(0), time.Second-test.at), time.Since(origin))
				equal := cutoffRule{cutoff: token.IssuedAt}
				revoked, err = tokenrevocation.Revoked(t.Context(), equal, claims)
				require.NoError(t, err)
				require.True(t, revoked, "a later cutoff must still include the issue second")
			})
		})
	}
}

func TestIssue_LoginSecondWaitHonorsCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		origin := time.Now()
		login := testAuthTime.Add(time.Hour + 10*time.Millisecond)
		clock := func() time.Time { return login.Add(time.Since(origin)) }
		records := &issuanceLog{}
		issuer := newRecordingAccessTokens(t, newKeyRing(t, testKID), clock, records)
		grant := grantWithin(login.Add(10 * time.Minute))
		grant.Session.AuthTime = login
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		token, err := issuer.IssueAccessToken(ctx, grant)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Zero(t, token)
		require.Empty(t, records.all())
		require.Equal(t, 50*time.Millisecond, time.Since(origin))
	})
}
