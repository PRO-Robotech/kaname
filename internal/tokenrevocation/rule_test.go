// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// rule_test.go — правило отзыва: три исхода и симметрия «отозвать нечем».
package tokenrevocation_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/tokenrevocation"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
)

type stubReader struct {
	before       map[string]time.Time
	err          error
	asked        []string
	enabledOwner string
	ownerErr     error

	// families — ответ хранилища о семействе выпуска по его идентификатору:
	// true — семейство отозвано либо снято. Нет ключа — выпуск семейству не
	// принадлежит.
	families    map[string]bool
	familyErr   error
	familyAsked []string

	fedActive map[string]bool
	fedErr    error
	fedAsked  []workloadfed.ChainRef
}

func (s *stubReader) FederationChainActive(_ context.Context, ref workloadfed.ChainRef) (bool, error) {
	s.fedAsked = append(s.fedAsked, ref)
	if s.fedErr != nil {
		return false, s.fedErr
	}
	return s.fedActive[ref.CredentialID], nil
}

func (s *stubReader) ServiceAccountEnabled(_ context.Context, id string) (bool, error) {
	return id == s.enabledOwner, s.ownerErr
}

func TestServiceAccountRequiresActiveOwnerAndCurrentIssuance(t *testing.T) {
	const owner = "sva00000000000000001"
	issued := time.Date(2026, 9, 6, 12, 0, 0, 0, time.UTC)
	c := jwt.MapClaims{
		"sub": owner, "iat": float64(issued.Unix()),
		domain.ClaimPrincipalType: "service_account", domain.ClaimPrincipalID: owner,
	}
	r := &stubReader{enabledOwner: owner}
	check := func(want bool) {
		t.Helper()
		if got, err := tokenrevocation.Revoked(t.Context(), r, c); err != nil || got != want {
			t.Fatalf("revoked = %v, err = %v, want %v", got, err, want)
		}
	}
	check(false)
	r.enabledOwner = ""
	check(true)
	r.enabledOwner = owner
	r.before = map[string]time.Time{owner: issued}
	check(true)
	c["iat"] = float64(issued.Add(time.Second).Unix())
	check(false)
	r.ownerErr = errors.New("state unavailable")
	if _, err := tokenrevocation.Revoked(t.Context(), r, c); !errors.Is(err, r.ownerErr) {
		t.Fatalf("state read failure must reach the caller, got %v", err)
	}
	r.ownerErr = nil
	c[domain.ClaimPrincipalID] = "sva00000000000000002"
	check(true)
}

// PersonMarks — строк людей в мире дублёра нет: предмет этих проб — отзыв, а
// не отметка адреса (kaname#456, её держат пробы правила предъявления).
func (*stubReader) PersonMarks(context.Context, []string) (map[string]bool, error) {
	return map[string]bool{}, nil
}

func (s *stubReader) FamilyRevoked(_ context.Context, jti string) (bool, error) {
	s.familyAsked = append(s.familyAsked, jti)
	if s.familyErr != nil {
		return false, s.familyErr
	}
	return s.families[jti], nil
}

func (s *stubReader) RevokedBefore(_ context.Context, subject string) (time.Time, bool, error) {
	s.asked = append(s.asked, subject)
	if s.err != nil {
		return time.Time{}, false, s.err
	}
	t, ok := s.before[subject]
	return t, ok, nil
}

func claims(m map[string]any) jwt.MapClaims {
	c := jwt.MapClaims{}
	for k, v := range m {
		c[k] = v
	}
	return c
}

// Материал, у которого НЕТ НИ ОДНОГО ключа отсечки, отозвать нечем — как и
// материал без отметки выпуска. Оба исхода обязаны совпасть: асимметрия внутри
// одного правила означала бы, что безопасность держится внешним предусловием у
// одного из двух вызывающих, а не построением самого правила.
//
// Положительный близнец идёт первым, иначе отрицание зеленело бы на правиле,
// объявляющем отозванным вообще всё.
func TestRevoked_NothingToRevokeAgainstIsRefused(t *testing.T) {
	now := time.Date(2026, 9, 6, 12, 0, 0, 0, time.UTC)
	r := &stubReader{}

	t.Run("положительный близнец: субъект назван, отсечки нет", func(t *testing.T) {
		revoked, err := tokenrevocation.Revoked(context.Background(), r,
			claims(map[string]any{"sub": "usr-alice", "iat": float64(now.Unix())}))
		if err != nil {
			t.Fatalf("ошибка: %v", err)
		}
		if revoked {
			t.Error("токен с названным субъектом и без отсечки объявлен отозванным")
		}
	})

	t.Run("ни одного ключа отсечки", func(t *testing.T) {
		revoked, err := tokenrevocation.Revoked(context.Background(), r,
			claims(map[string]any{"iat": float64(now.Unix())}))
		if err != nil {
			t.Fatalf("ошибка: %v", err)
		}
		if !revoked {
			t.Error("материал без единого ключа отсечки принят — отозвать его нечем " +
				"ни сейчас, ни потом")
		}
	})

	t.Run("нет отметки выпуска", func(t *testing.T) {
		revoked, err := tokenrevocation.Revoked(context.Background(), r,
			claims(map[string]any{"sub": "usr-alice"}))
		if err != nil {
			t.Fatalf("ошибка: %v", err)
		}
		if !revoked {
			t.Error("материал без отметки выпуска принят — он не сопоставим ни с какой отсечкой")
		}
	})
}

// Недоступность хранилища — ТРЕТИЙ исход, а не «не отозван».
func TestRevoked_UnreachableStoreIsAThirdOutcome(t *testing.T) {
	now := time.Date(2026, 9, 6, 12, 0, 0, 0, time.UTC)
	r := &stubReader{err: errors.New("хранилище недоступно")}

	revoked, err := tokenrevocation.Revoked(context.Background(), r,
		claims(map[string]any{"sub": "usr-alice", "iat": float64(now.Unix())}))
	if err == nil {
		t.Fatal("сбой хранилища прочитан как суждение — он неотличим от отсутствия отзыва")
	}
	if revoked {
		t.Error("при ошибке суждение выдано вместе с ней")
	}
}

// Ключей отсечки НЕСКОЛЬКО, и это не несколько механизмов, а несколько ключей у
// одного: отзыв клиента снимает и выданные им токены.
func TestRevoked_ClientKeyRevokesTokensItIssued(t *testing.T) {
	now := time.Date(2026, 9, 6, 12, 0, 0, 0, time.UTC)
	c := claims(map[string]any{
		"sub": "usr-alice", "iat": float64(now.Unix()), "kaname_user_token_id": "utk-1",
	})

	r := &stubReader{before: map[string]time.Time{"utk-1": now.Add(time.Minute)}}
	revoked, err := tokenrevocation.Revoked(context.Background(), r, c)
	if err != nil {
		t.Fatalf("ошибка: %v", err)
	}
	if !revoked {
		t.Errorf("отзыв клиента не снял выданный им токен; спрошены ключи: %v", r.asked)
	}

	// Отзыв действует ВПЕРЁД: выпущенное ПОСЛЕ отсечки действительно.
	later := claims(map[string]any{
		"sub": "usr-alice", "iat": float64(now.Add(2 * time.Minute).Unix()), "kaname_user_token_id": "utk-1",
	})
	revoked, err = tokenrevocation.Revoked(context.Background(),
		&stubReader{before: map[string]time.Time{"utk-1": now.Add(time.Minute)}}, later)
	if err != nil {
		t.Fatalf("ошибка: %v", err)
	}
	if revoked {
		t.Error("отзыв заблокировал принципала навсегда вместо снятия выданного")
	}
}

// ─── Граница отсечки — включающая (kaname#171, приёмка
// subject-cutoff-writes-both-records-under-one-lock, стадия S3, Р6) ───────────
//
// Момент N — целая секунда: `iat` чеканится в секундах, и равенство с отсечкой
// выразимо ровно тогда, когда отсечка пришлась на целую секунду.

// boundaryN — момент N сценариев S3.
var boundaryN = time.Date(2026, 9, 6, 12, 0, 0, 0, time.UTC)

// TestRevoked_KN_SCL_14_CutoffExactlyAtIatRevokes — отсечка субъекта ровно в
// `iat`: токен отозван, как у прочих читателей той же отсечки.
func TestRevoked_KN_SCL_14_CutoffExactlyAtIatRevokes(t *testing.T) {
	r := &stubReader{before: map[string]time.Time{"usr-eq": boundaryN}}
	revoked, err := tokenrevocation.Revoked(context.Background(), r,
		claims(map[string]any{"sub": "usr-eq", "iat": float64(boundaryN.Unix())}))
	if err != nil {
		t.Fatalf("ошибка: %v", err)
	}
	if !revoked {
		t.Errorf("токен с iat, РАВНЫМ отсечке %s, принят: граница правила строгая, "+
			"а у прочих читателей отсечки — включающая; спрошены ключи: %v", boundaryN, r.asked)
	}
}

// TestRevoked_KN_SCL_15_CutoffASecondBeforeIatAdmits — близнец 14: отсечка на
// секунду раньше `iat`, токен действителен. Без него 14 проходила бы на
// правиле, которое отзывает всё.
func TestRevoked_KN_SCL_15_CutoffASecondBeforeIatAdmits(t *testing.T) {
	r := &stubReader{before: map[string]time.Time{"usr-eq": boundaryN.Add(-time.Second)}}
	revoked, err := tokenrevocation.Revoked(context.Background(), r,
		claims(map[string]any{"sub": "usr-eq", "iat": float64(boundaryN.Unix())}))
	if err != nil {
		t.Fatalf("ошибка: %v", err)
	}
	if revoked {
		t.Error("токен, выпущенный ПОСЛЕ отсечки, отозван: отзыв обязан действовать вперёд")
	}
}

// TestRevoked_KN_SCL_16_ClientKeyBoundaryIsInclusiveToo — та же граница на
// ключе клиента: граница одна на все ключи отсечки.
func TestRevoked_KN_SCL_16_ClientKeyBoundaryIsInclusiveToo(t *testing.T) {
	c := claims(map[string]any{
		"sub": "usr-eq", "iat": float64(boundaryN.Unix()), "kaname_user_token_id": "utk-1",
	})
	t.Run("равенство", func(t *testing.T) {
		r := &stubReader{before: map[string]time.Time{"utk-1": boundaryN}}
		revoked, err := tokenrevocation.Revoked(context.Background(), r, c)
		if err != nil {
			t.Fatalf("ошибка: %v", err)
		}
		if !revoked {
			t.Errorf("отсечка по ключу клиента ровно в iat не отозвала токен; спрошены ключи: %v", r.asked)
		}
	})
	t.Run("близнец: секундой раньше", func(t *testing.T) {
		r := &stubReader{before: map[string]time.Time{"utk-1": boundaryN.Add(-time.Second)}}
		revoked, err := tokenrevocation.Revoked(context.Background(), r, c)
		if err != nil {
			t.Fatalf("ошибка: %v", err)
		}
		if revoked {
			t.Error("отсечка по ключу клиента раньше iat отозвала токен, выпущенный после неё")
		}
	})
}
