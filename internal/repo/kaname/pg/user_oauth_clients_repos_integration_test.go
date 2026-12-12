// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

// user_oauth_clients_repos_integration_test.go — testcontainers Postgres 16
// integration-тесты репозитория персональных access-токенов пользователя
// (UserTokenService). Трассируются в acceptance-сценарии account-tokens-tab-USR-*.
//
// Покрыто:
//   - USR-01: Insert + Get + List round-trip (метаданные, без секрета в строке).
//   - USR-09(a): CHECK (expires_at > created_at) → 23514 → ErrInvalidArg.
//   - USR-09(b): две ПАРАЛЛЕЛЬНЫЕ Issue на одного user → две независимые строки
//     uoc_ (N:1), без коллизии, ни одна не «теряется».
//   - повтор идентификатора строки: коллизия ключа → 23505 → ErrAlreadyExists.
//   - USR-09(c): FK user_id → users ON DELETE CASCADE (удаление user снимает токены).
//   - USR-13: DeleteOwnedByID идемпотентен и СУЖЕН ВЛАДЕЛЬЦЕМ — повторное
//     снятие и снятие чужой строки дают found=false БЕЗ ошибки (kacho#1216).
//
// Запуск: `go test ./internal/repo/kaname/pg/... -run UserOAuthClient`. Skip с -short.

import (
	"context"
	stderrors "errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	coredb "github.com/PRO-Robotech/corelib/db"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/testsupport/activewayin"
)

// newUOC — доменная строка токена под данного user, с уникальным id.
func newUOC(userID domain.UserID, suffix string) domain.UserOAuthClient {
	return domain.UserOAuthClient{
		// Момент выдачи — обязательный вход записи (kaname#589).
		CreatedAt: time.Now().UTC(),
		// Вид ЗАПИСЫВАЕТСЯ каждым писателем (kacho#1142): закрытый
		// словарь таблицы отвергает строку, вида не назвавшую.
		CredentialKind:  domain.CredentialKindKeypair,
		ID:              domain.UserOAuthClientID(domain.NewKac127ID(domain.PrefixUserOAuthClient)),
		UserID:          userID,
		Description:     domain.Description("laptop CLI " + suffix),
		CreatedByUserID: userID,
		PublicKeyPEM:    "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
		KeyAlgorithm:    "ES256",
	}
}

// insertUOC — Insert через writer-tx + Commit.
func insertUOC(t *testing.T, ctx context.Context, txb service.TxBeginner, repo *kanamepg.UserOAuthClientRepo, c domain.UserOAuthClient) domain.UserOAuthClient {
	t.Helper()
	tx, err := txb.Begin(ctx)
	require.NoError(t, err)
	out, err := repo.Insert(ctx, tx, c)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(ctx))
	return out
}

func TestUserOAuthClient_IssueHoldsActiveOwnerThroughCommit(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test (requires Docker)")
	}
	ctx := context.Background()
	pool, err := coredb.NewPool(ctx, setupTestDB(t))
	require.NoError(t, err)
	defer pool.Close()

	uid := mustSeedUser(t, ctx, pool, "issuance-owner")
	actor := operations.Principal{Type: "user", ID: string(uid)}
	call := operations.WithPrincipal(ctx, actor)
	repo := kanamepg.NewUserOAuthClientRepo(pool)
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	row := newUOC(uid, "held")
	_, err = repo.InsertForActiveOwner(call, tx, actor, row)
	require.NoError(t, err)

	// Блокировка внешнего ключа (KEY SHARE) пропустила бы смену состояния.
	// Наблюдаем конфликт именно с блокировкой обновления неключевого столбца.
	_, err = pool.Exec(ctx, `SELECT id FROM kaname.users WHERE id=$1 FOR NO KEY UPDATE NOWAIT`, string(uid))
	var busy *pgconn.PgError
	require.ErrorAs(t, err, &busy)
	require.Equal(t, "55P03", busy.Code)
	require.NoError(t, tx.Commit(ctx))

	_, err = pool.Exec(ctx, `UPDATE kaname.users SET invite_status='BLOCKED' WHERE id=$1`, string(uid))
	require.NoError(t, err)
	refused, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = refused.Rollback(ctx) }()
	next := newUOC(uid, "blocked")
	_, err = repo.InsertForActiveOwner(call, refused, actor, next)
	require.ErrorIs(t, err, iamerr.ErrFailedPrecondition)
	require.NoError(t, refused.Commit(ctx))
	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM kaname.user_oauth_clients WHERE id=$1`, string(next.ID)).Scan(&count))
	require.Zero(t, count)
}

func TestUserOAuthClient_IssueHoldsDistinctIssuerUntilCommit(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test (requires Docker)")
	}
	ctx := context.Background()
	pool, err := coredb.NewPool(ctx, setupTestDB(t))
	require.NoError(t, err)
	defer pool.Close()

	repo := kanamepg.NewUserOAuthClientRepo(pool)
	target := mustSeedUser(t, ctx, pool, "uoc-target")
	human := mustSeedUser(t, ctx, pool, "uoc-admin")
	seedClusterAdmin(t, ctx, pool, human)
	var home domain.AccountID
	require.NoError(t, pool.QueryRow(ctx, `SELECT account_id FROM kaname.users WHERE id=$1`, string(target)).Scan(&home))
	machine := seedNativeSA(t, ctx, pool, home, "uoc-admin")
	grant, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = grant.Rollback(ctx) }()
	_, _, err = kanamepg.NewClusterAdminGrantWriter(pool).Grant(ctx, grant, domain.GrantSubjectTypeServiceAccount, domain.SubjectID(machine), string(human))
	require.NoError(t, err)
	require.NoError(t, grant.Commit(ctx))

	for _, tc := range []struct {
		name     string
		actor    operations.Principal
		creator  domain.UserID
		lock     string
		withdraw string
	}{
		{
			name: "human loses verified address", actor: operations.Principal{Type: "user", ID: string(human)}, creator: human,
			lock:     `SELECT id FROM kaname.users WHERE id=$1 FOR NO KEY UPDATE NOWAIT`,
			withdraw: `UPDATE kaname.users SET email_verified_at=NULL WHERE id=$1`,
		},
		{
			name: "human is blocked", actor: operations.Principal{Type: "user", ID: string(human)}, creator: human,
			lock:     `SELECT id FROM kaname.users WHERE id=$1 FOR NO KEY UPDATE NOWAIT`,
			withdraw: `UPDATE kaname.users SET invite_status='BLOCKED' WHERE id=$1`,
		},
		{
			name: "machine", actor: operations.Principal{Type: "service_account", ID: machine}, creator: target,
			lock:     `SELECT id FROM kaname.service_accounts WHERE id=$1 FOR NO KEY UPDATE NOWAIT`,
			withdraw: `UPDATE kaname.service_accounts SET enabled=false WHERE id=$1`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.actor.Type == "user" {
				markAddressVerified(t, ctx, pool, human)
			}
			call := operations.WithPrincipal(ctx, tc.actor)
			tx, err := pool.Begin(ctx)
			require.NoError(t, err)
			defer func() { _ = tx.Rollback(ctx) }()
			row := newUOC(target, "admin")
			row.CreatedByUserID = tc.creator
			_, err = repo.InsertForActiveOwner(call, tx, tc.actor, row)
			require.NoError(t, err)
			_, err = pool.Exec(ctx, tc.lock, tc.actor.ID)
			var busy *pgconn.PgError
			require.ErrorAs(t, err, &busy)
			require.Equal(t, "55P03", busy.Code)
			require.NoError(t, tx.Commit(ctx))

			_, err = pool.Exec(ctx, tc.withdraw, tc.actor.ID)
			require.NoError(t, err)
			refused, err := pool.Begin(ctx)
			require.NoError(t, err)
			defer func() { _ = refused.Rollback(ctx) }()
			next := newUOC(target, "refused")
			next.CreatedByUserID = tc.creator
			_, err = repo.InsertForActiveOwner(call, refused, tc.actor, next)
			require.ErrorIs(t, err, iamerr.ErrPermissionDenied)
			require.NoError(t, refused.Commit(ctx))
			var exists bool
			require.NoError(t, pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM kaname.user_oauth_clients WHERE id=$1)`, string(next.ID)).Scan(&exists))
			require.False(t, exists)
		})
	}
}

func TestUserOAuthClient_IssueRejectsDetachedActorOrCreator(t *testing.T) {
	// Обе проверки происходят до обращения к базе.
	repo := kanamepg.NewUserOAuthClientRepo(nil)
	id := domain.UserID(ids.NewID(domain.PrefixUser))
	other := ids.NewID(domain.PrefixUser)
	actor := operations.Principal{Type: "user", ID: string(id)}
	call := operations.WithPrincipal(context.Background(), actor)
	row := newUOC(id, "identity")
	_, err := repo.InsertForActiveOwner(context.Background(), nil, actor, row)
	require.ErrorIs(t, err, iamerr.ErrPermissionDenied)
	_, err = repo.InsertForActiveOwner(call, nil, operations.Principal{Type: "user", ID: other}, row)
	require.ErrorIs(t, err, iamerr.ErrPermissionDenied)
	row.CreatedByUserID = domain.UserID(other)
	_, err = repo.InsertForActiveOwner(call, nil, actor, row)
	require.ErrorIs(t, err, iamerr.ErrPermissionDenied)
}

func TestUserOAuthClient_01_InsertGetList_RoundTrip(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test (requires Docker)")
	}
	ctx := context.Background()
	dsn := setupTestDB(t)
	pool, err := coredb.NewPool(ctx, dsn)
	require.NoError(t, err)
	defer pool.Close()

	uid := mustSeedUser(t, ctx, pool, "uoc01")
	repo := kanamepg.NewUserOAuthClientRepo(pool)
	txb := kanamepg.NewPoolTxBeginner(pool)

	row := newUOC(uid, "a")
	ttl := time.Now().Add(24 * time.Hour)
	row.ExpiresAt = &ttl
	persisted := insertUOC(t, ctx, txb, repo, row)
	assert.Equal(t, row.ID, persisted.ID)
	assert.Equal(t, uid, persisted.UserID)
	require.NotNil(t, persisted.ExpiresAt)
	assert.Nil(t, persisted.LastUsedAt, "last_used_at unset until first use")

	got, err := repo.Get(ctx, row.ID)
	require.NoError(t, err)
	assert.Equal(t, row.Description, got.Description)
	assert.Equal(t, "ES256", got.KeyAlgorithm)

	list, next, err := repo.List(ctx, uid, "", 100)
	require.NoError(t, err)
	assert.Len(t, list, 1)
	assert.Empty(t, next)
}

func TestUserOAuthClient_09a_ExpiresBeforeCreated_CheckViolation(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test (requires Docker)")
	}
	ctx := context.Background()
	dsn := setupTestDB(t)
	pool, err := coredb.NewPool(ctx, dsn)
	require.NoError(t, err)
	defer pool.Close()

	uid := mustSeedUser(t, ctx, pool, "uoc09a")
	repo := kanamepg.NewUserOAuthClientRepo(pool)
	txb := kanamepg.NewPoolTxBeginner(pool)

	row := newUOC(uid, "expired")
	created := time.Now()
	past := created.Add(-1 * time.Hour)
	row.CreatedAt = created
	row.ExpiresAt = &past // expires_at <= created_at → CHECK violation

	tx, err := txb.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = repo.Insert(ctx, tx, row)
	require.Error(t, err)
	assert.True(t, stderrors.Is(err, iamerr.ErrInvalidArg),
		"CHECK (expires_at > created_at) SQLSTATE 23514 → ErrInvalidArg, got %v", err)
}

func TestUserOAuthClient_09b_ConcurrentIssue_NToOne(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test (requires Docker)")
	}
	ctx := context.Background()
	dsn := setupTestDB(t)
	pool, err := coredb.NewPool(ctx, dsn)
	require.NoError(t, err)
	defer pool.Close()

	uid := mustSeedUser(t, ctx, pool, "uoc09b")
	repo := kanamepg.NewUserOAuthClientRepo(pool)
	txb := kanamepg.NewPoolTxBeginner(pool)

	const n = 8
	var wg sync.WaitGroup
	errs := make([]error, n)
	ids := make([]domain.UserOAuthClientID, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			row := newUOC(uid, fmt.Sprintf("c%d", i))
			ids[i] = row.ID
			tx, err := txb.Begin(ctx)
			if err != nil {
				errs[i] = err
				return
			}
			if _, err := repo.Insert(ctx, tx, row); err != nil {
				_ = tx.Rollback(ctx)
				errs[i] = err
				return
			}
			errs[i] = tx.Commit(ctx)
		}(i)
	}
	wg.Wait()

	for i, e := range errs {
		require.NoError(t, e, "concurrent Issue %d must succeed (N:1 — no UNIQUE(user_id))", i)
	}
	// Все n строк независимы и присутствуют в List.
	list, _, err := repo.List(ctx, uid, "", 1000)
	require.NoError(t, err)
	assert.Len(t, list, n, "N:1 — все %d токенов одного user независимы", n)
	seen := map[domain.UserOAuthClientID]struct{}{}
	for _, c := range list {
		seen[c.ID] = struct{}{}
	}
	assert.Len(t, seen, n, "уникальные id, ни одна строка не потеряна")
}

// TestUserOAuthClient_DuplicateID_Collision — повтор идентификатора строки —
// отказ ErrAlreadyExists. Прежде предметом был уникальный индекс имени клиента
// у внешнего поставщика; столбец и индекс сняты (kaname#362), и отображение
// отказа уникальности держится на ключе строки.
func TestUserOAuthClient_DuplicateID_Collision(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test (requires Docker)")
	}
	ctx := context.Background()
	dsn := setupTestDB(t)
	pool, err := coredb.NewPool(ctx, dsn)
	require.NoError(t, err)
	defer pool.Close()

	uid := mustSeedUser(t, ctx, pool, "uocuniq")
	repo := kanamepg.NewUserOAuthClientRepo(pool)
	txb := kanamepg.NewPoolTxBeginner(pool)

	first := newUOC(uid, "dup")
	insertUOC(t, ctx, txb, repo, first)

	second := newUOC(uid, "dup2")
	second.ID = first.ID // тот же идентификатор строки

	tx, err := txb.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = repo.Insert(ctx, tx, second)
	require.Error(t, err)
	assert.True(t, stderrors.Is(err, iamerr.ErrAlreadyExists),
		"повтор ключа строки SQLSTATE 23505 → ErrAlreadyExists, got %v", err)
}

func TestUserOAuthClient_09c_UserDelete_CascadesTokens(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test (requires Docker)")
	}
	ctx := context.Background()
	dsn := setupTestDB(t)
	pool, err := coredb.NewPool(ctx, dsn)
	require.NoError(t, err)
	defer pool.Close()

	ownerID := mustSeedUser(t, ctx, pool, "uoc09c")
	repo := kanamepg.NewUserOAuthClientRepo(pool)
	txb := kanamepg.NewPoolTxBeginner(pool)

	// Второй, НЕ-owner user в том же account: его удаление не задевает взаимный FK
	// accounts.owner_user_id (тот указывает на ownerID) — изолируем именно CASCADE
	// user_oauth_clients.user_id → users.
	var accID string
	require.NoError(t, pool.QueryRow(ctx, `SELECT account_id FROM users WHERE id = $1`, string(ownerID)).Scan(&accID))
	memberID := domain.UserID(ids.NewID(domain.PrefixUser))
	_, err = pool.Exec(ctx, activewayin.WithWayIn(`
		INSERT INTO users (id, account_id, external_id, email, display_name, invite_status)
		VALUES ($1, $2, $3, $4, 'Member', 'ACTIVE')`),
		string(memberID), accID,
		"ext-member-"+string(memberID), "member-"+string(memberID)+"@example.com")
	require.NoError(t, err)

	row := insertUOC(t, ctx, txb, repo, newUOC(memberID, "cascade"))

	// Удаление user снимает его токены (ON DELETE CASCADE).
	_, err = pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, string(memberID))
	require.NoError(t, err)

	_, err = repo.Get(ctx, row.ID)
	require.Error(t, err)
	assert.True(t, stderrors.Is(err, iamerr.ErrNotFound),
		"FK ON DELETE CASCADE снял токен вместе с user, got %v", err)
}

// TestUserOAuthClient_13_DeleteOwnedByID_IdempotentAndOwnerScoped — USR-13 в
// редакции kacho#1216.
//
// Прежняя редакция утверждала обратное: «повторный revoke уже удалённого токена
// → ErrNotFound». Утверждение было верным про код, который здесь стоял, и
// противоречило приёмке базового токена BAT-1-44, которая называет исход
// повторного отзыва поимённо — УСПЕХ. Сменился не текст пробы, а контракт:
// снятие теперь идёт ОДНИМ оператором, суженным владельцем, и «строки нет» с
// «строка чужая» неразличимы by construction (security.md §Hardening #6).
func TestUserOAuthClient_13_DeleteOwnedByID_IdempotentAndOwnerScoped(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test (requires Docker)")
	}
	ctx := context.Background()
	dsn := setupTestDB(t)
	pool, err := coredb.NewPool(ctx, dsn)
	require.NoError(t, err)
	defer pool.Close()

	uid := mustSeedUser(t, ctx, pool, "uoc13")
	other := mustSeedUser(t, ctx, pool, "uoc13b")
	repo := kanamepg.NewUserOAuthClientRepo(pool)
	txb := kanamepg.NewPoolTxBeginner(pool)

	row := insertUOC(t, ctx, txb, repo, newUOC(uid, "del"))
	foreign := insertUOC(t, ctx, txb, repo, newUOC(other, "del-foreign"))

	// ── ПОЛОЖИТЕЛЬНЫЙ КОНТРОЛЬ: своя строка снимается и ВОЗВРАЩАЕТСЯ.
	// Без него три отрицания ниже были бы верны и об операторе, не снимающем
	// ничего никогда.
	tx, err := txb.Begin(ctx)
	require.NoError(t, err)
	got, _, found, err := repo.DeleteOwnedByID(ctx, tx, uid, row.ID)
	require.NoError(t, err)
	require.True(t, found, "своя живая строка не снята — отрицания ниже вакуумны")
	require.Equal(t, row.ID, got.ID, "снятая строка возвращена не та")
	require.NoError(t, tx.Commit(ctx))

	// ── (1) ПОВТОРНОЕ снятие: found=false БЕЗ ошибки (BAT-1-44).
	tx2, err := txb.Begin(ctx)
	require.NoError(t, err)
	_, _, found, err = repo.DeleteOwnedByID(ctx, tx2, uid, row.ID)
	require.NoError(t, err, "повторное снятие обязано быть законным исходом, а не ошибкой")
	assert.False(t, found, "повторное снятие сообщило, что что-то сняло")
	require.NoError(t, tx2.Commit(ctx))

	// ── (2) Идентификатор, которого не было НИКОГДА — тот же исход.
	tx3, err := txb.Begin(ctx)
	require.NoError(t, err)
	_, _, foundNever, errNever := repo.DeleteOwnedByID(ctx, tx3, uid, "uoc00000000000000404")
	require.NoError(t, errNever)
	assert.False(t, foundNever)
	require.NoError(t, tx3.Commit(ctx))

	// ── (3) ЧУЖАЯ строка: тот же исход, и строка ПЕРЕЖИВАЕТ вызов.
	tx4, err := txb.Begin(ctx)
	require.NoError(t, err)
	_, _, foundForeign, errForeign := repo.DeleteOwnedByID(ctx, tx4, uid, foreign.ID)
	require.NoError(t, errForeign)
	assert.False(t, foundForeign, "оператор снял ЧУЖУЮ строку — сужение владельцем не работает")
	require.NoError(t, tx4.Commit(ctx))

	survived, err := repo.Get(ctx, foreign.ID)
	require.NoError(t, err, "чужая строка исчезла после чужого отзыва")
	assert.Equal(t, foreign.ID, survived.ID)
}
