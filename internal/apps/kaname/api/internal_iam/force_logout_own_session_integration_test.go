// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package internal_iam_test

// force_logout_own_session_integration_test.go — ПРИНУДИТЕЛЬНЫЙ ВЫХОД СНИМАЕТ
// НАШУ СЕССИЮ ВХОДА (задача kaname#313).
//
// ─────────────────────────────────────────────────────────────────────────────
// ПРЕДМЕТ, И ПОЧЕМУ ОТСЕЧКИ НЕ ХВАТАЕТ
//
// `ForceLogout` пишет ОТСЕЧКУ субъекта (`user_token_revocations.revoke_before`)
// и снимает сессию входа у ВНЕШНЕГО поставщика. На посадке `own` поставщика нет,
// а сессия входа — НАША строка (`human_sessions`), и её не трогает ничто.
//
// Отсечка эту строку не покрывает, и это сказано в самом продукте: резолв
// сессии (`internal/apps/kaname/api/humansession/resolve.go`) объявляет
// «Отсечку не применяет» и судит строку по трём признакам — снята · истекла ·
// личность неактивна.
//
// ЧТО ЭТА ПРОБА УТВЕРЖДАЕТ, А ЧТО НЕТ. Приёмка Ф3-25 ставит отказ предъявленной
// сессии НА КРАЮ — сравнением момента аутентификации с отсечкой, — и край живёт
// в другом доме. Про него здесь не утверждается ничего. Утверждается то, что
// измеримо отсюда: без снятия строка остаётся живой, и `Resolve` отвечает
// «сессия есть» на носитель, выданный ДО выхода. Отсюда же следует, что уборка
// такую строку не сносит (она сносит истёкшие и снятые), что след одного и того
// же выхода у человека и у распорядителя разный, и что «сессии нет» получает
// только тот, кто сверх резолва спросил и отсечку.
//
// Проба судит НАБЛЮДАЕМОЕ: тот же носитель, тем же резолвом, до и после.
//
// ─────────────────────────────────────────────────────────────────────────────
// ПОЛОЖИТЕЛЬНЫЙ БЛИЗНЕЦ СТОИТ РЯДОМ
//
// Без него «после выхода сессии нет» зеленело бы на сломанной фикстуре —
// на носителе, который не резолвился и ДО выхода. Поэтому тот же резолв
// спрашивается до вызова и обязан ответить «сессия есть».

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	internaliam "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/momentclock"
)

// ownPostureForceLogoutHandler — обработчик, собранный КАК ЕГО СОБИРАЕТ КОРЕНЬ
// на посадке `own`: отсечка, операция, страж — и снятие НАШИХ записей сессии
// входа. Чужой поставщик не провязан: его на этой посадке нет вовсе, и выбор
// корня проверяется отдельно (`cmd/kaname/force_logout_teardown_wiring_test.go`).
func ownPostureForceLogoutHandler(t *testing.T, pool *pgxpool.Pool) *internaliam.Handler {
	t.Helper()
	return internaliam.NewHandler(internaliam.NewLookupSubjectUseCase(nil), nil).
		WithAdminChecker(allowAdmin{}).
		WithOperations(operations.NewRepo(pool, "kaname")).
		WithOwnSessions(kanamepg.NewHumanSessionRepo(pool)).WithCutoffClock(momentclock.Func(time.Now))
}

// ownSessionBearerDigest — свёртка носителя в форме, которую держит
// `human_sessions_bearer_digest_check`. Значение фикстуры, не секрет.
const ownSessionBearerDigest = "5f2b1c9d4e6a8b0c2d4e6f8a0b1c3d5e7f9a1b3c5d7e9f0a2b4c6d8e0f1a3b5c"

// seedOwnLoginSession кладёт ЖИВУЮ запись сессии входа ТЕМ ЖЕ писателем,
// которым её кладёт полоса входа: фикстура не имеет права быть снисходительнее
// продукта, иначе проба судит собственную вольность.
func seedOwnLoginSession(t *testing.T, ctx context.Context, pool *pgxpool.Pool,
	uid domain.UserID, digest string,
) domain.HumanSessionID {
	t.Helper()
	return seedOwnLoginSessionAt(t, ctx, pool, uid, digest, time.Now().UTC().Add(-time.Minute))
}

func seedOwnLoginSessionAt(t *testing.T, ctx context.Context, pool *pgxpool.Pool,
	uid domain.UserID, digest string, at time.Time,
) domain.HumanSessionID {
	t.Helper()
	repo := kanamepg.NewHumanSessionRepo(pool)
	w, err := repo.Writer(ctx)
	require.NoError(t, err, "открыть транзакцию записи сессии")
	defer func() { _ = w.Rollback(ctx) }()
	sessionID := insertOwnLoginSession(t, ctx, w, uid, digest, at, domain.OperationScope{})
	require.NoError(t, w.Commit(ctx), "зафиксировать сессию")
	return sessionID
}

func insertOwnLoginSession(t *testing.T, ctx context.Context, w humansession.Writer,
	uid domain.UserID, digest string, at time.Time, scope domain.OperationScope,
) domain.HumanSessionID {
	t.Helper()
	s := domain.HumanSession{
		ID:               domain.HumanSessionID(ids.NewHyphenID("hss")),
		UserID:           uid,
		AuthenticatedAt:  at,
		LastPresentedAt:  at,
		ExpiresAt:        at.Add(12 * time.Hour),
		AssuranceLevel:   "1",
		PresentedMethods: []string{"password"},
		OperationScope:   scope,
	}
	require.NoError(t, w.InsertSession(ctx, s, domain.BearerDigest(digest)), "положить сессию")
	return s.ID
}

// TestIntegration_ForceLogoutEndsOurOwnLoginSession — после принудительного
// выхода наша сессия входа больше не резолвится.
func TestIntegration_ForceLogoutEndsOurOwnLoginSession(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test (requires Docker)")
	}
	ctx := context.Background()
	_, pool := newForceLogoutHandler(t)
	h := ownPostureForceLogoutHandler(t, pool)
	uid := seedForceLogoutUser(t, ctx, pool)
	seedOwnLoginSession(t, ctx, pool, uid, ownSessionBearerDigest)

	sessions := kanamepg.NewHumanSessionRepo(pool)

	// ПОЛОЖИТЕЛЬНЫЙ БЛИЗНЕЦ: до выхода тот же носитель резолвится.
	_, reason, err := sessions.Resolve(ctx, domain.BearerDigest(ownSessionBearerDigest), time.Now().UTC())
	require.NoError(t, err, "резолв сессии до выхода")
	require.Equal(t, humansession.SessionFound, reason,
		"фикстура не создала живой сессии — отрицание ниже зеленело бы на пустом месте")

	req := &iamv1.ForceLogoutRequest{
		UserId: string(uid),
		Reason: "admin-force-logout",
	}
	reg, err := seed.LoadPermissionRegistry(ctx, nil)
	require.NoError(t, err)
	floor := authzguard.NewACRFloor(reg, authzguard.GatewayFrontedInternalRPCs()).WithProductionMode(true).Unary()
	invoke := func(level string) error {
		admin := forceLogoutAdminCtx()
		admin = grpcsrv.WithTrustedPrincipal(admin, operations.PrincipalFromContext(admin), true)
		_, err := floor(grpcsrv.WithTrustedACR(admin, level, true), req,
			&grpc.UnaryServerInfo{FullMethod: iamv1.InternalIAMService_ForceLogout_FullMethodName},
			func(ctx context.Context, _ any) (any, error) { return h.ForceLogout(ctx, req) })
		return err
	}
	require.Equal(t, codes.PermissionDenied, status.Code(invoke("1")))
	_, reason, err = sessions.Resolve(ctx, domain.BearerDigest(ownSessionBearerDigest), time.Now().UTC())
	require.NoError(t, err)
	require.Equal(t, humansession.SessionFound, reason, "сеанс жив после запроса администратора с уровнем 1")

	err = invoke("2")
	require.NoError(t, err, "принудительный выход")

	// ПРЕДМЕТ: после выхода тот же носитель сессии не даёт.
	_, reason, err = sessions.Resolve(ctx, domain.BearerDigest(ownSessionBearerDigest), time.Now().UTC())
	require.NoError(t, err, "резолв сессии после выхода")
	require.NotEqual(t, humansession.SessionFound, reason,
		"принудительный выход НЕ снял нашу сессию входа: носитель, выданный до "+
			"выхода, резолвится дальше. Отсечка субъекта эту строку не покрывает — "+
			"резолв её не применяет by construction, и уборка не сносит не снятую строку")
	require.Equal(t, humansession.NoSessionEnded, reason,
		"сессия обязана отвечать «снята», а не «истекла» или «личность неактивна»: "+
			"причина отказа — выход, и журнал строки обязан это нести")
}
