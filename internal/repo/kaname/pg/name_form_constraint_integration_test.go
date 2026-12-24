// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	coredb "github.com/PRO-Robotech/corelib/db"
	"github.com/PRO-Robotech/corelib/nameformdb"
	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/domain"
)

// TestIntegration_IAM_NameFormConstraintIsEnforced — задача kacho#1279.
//
// iam пришёл к единственной форме имени последним из семи схем: до этого его
// таблицы несли СВОЮ форму (`^[a-z][-a-z0-9]{2,62}$`), расходившуюся с каноном
// в обе стороны — она была уже канона по началу имени и его длине и ШИРЕ канона
// по хвостовому дефису.
//
// «Миграция применилась» и «ограничение отвергает негодную строку» — разные
// утверждения; здесь доказывается второе. Разбор класса, перечень значений и
// почему положительный контроль обязателен — `pkg/nameformdb`.
func TestIntegration_IAM_NameFormConstraintIsEnforced(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test (requires Docker)")
	}
	ctx := context.Background()
	pool, err := coredb.NewPool(ctx, setupTestDB(t))
	require.NoError(t, err)
	// Закрытие С ПРЕДЕЛОМ: отложенное `pool.Close()` ждёт соединение, которое
	// проба, упавшая внутри открытой транзакции, не вернёт никогда, — и уносит
	// с собой вердикт всего пакета (гейт `TestPoolCloseInTestsIsBounded`).
	pgtest.ClosePoolAtEnd(t, pool)

	// Владелец аккаунта — настоящая строка `users`: внешний ключ
	// `accounts_owner_fk` иначе отверг бы вставку 23503, и положительный
	// контроль падал бы по чужой причине.
	//
	// Владельцев ЗАВЕДОМО БОЛЬШЕ, чем вставок, и каждая вставка берёт своего.
	// Причина не в аккуратности: схема ограничивает ТЕМП заведения аккаунтов
	// одной личностью, и на общем владельце положительный контроль падал бы с
	// «превышен темп» — то есть по чужой причине, ровно так, как этот же
	// перечень значений и предостерегает.
	const ownersNeeded = 12
	owners := make([]domain.UserID, 0, ownersNeeded)
	for i := 0; i < ownersNeeded; i++ {
		owners = append(owners, mustSeedUser(t, ctx, pool, fmt.Sprintf("nameform%d", i)))
	}
	nextOwner := 0

	// Аккаунт-носитель для проекта, группы и служебной учётки — по той же
	// причине (`*_account_fk`). Имя аккаунта здесь каноничное и уникальное:
	// `accounts_name_unique` уникален по имени на ВЕСЬ кластер.
	acc := seedNameFormAccount(t, ctx, pool, owners[0])
	nextOwner++

	// Ключ доступа списывается триггером против объявленного потолка вида
	// (Ф7 Р8): без строки потолка вставка отвергается KQ002 РАНЬШЕ формы имени,
	// и положительный контроль падал бы по чужой причине. Величина щедрая —
	// счёт ведётся у одного человека, а проба берёт каждой строке своего.
	akCeiling(t, pool, 100)

	nameformdb.Probe{
		Schema: "kaname",
		Tables: []nameformdb.Table{
			{
				Name: "accounts",
				Row: func(name string, seq int) (string, []any) {
					o := owners[nextOwner%len(owners)]
					nextOwner++
					return `INSERT INTO kaname.accounts (id, name, owner_user_id)
					        VALUES ($1, $2, $3)`,
						[]any{fmt.Sprintf("acc%017d", seq), name, string(o)}
				},
			},
			{
				Name: "projects",
				Row: func(name string, seq int) (string, []any) {
					return `INSERT INTO kaname.projects (id, account_id, name)
					        VALUES ($1, $2, $3)`,
						[]any{fmt.Sprintf("prj%017d", seq), acc, name}
				},
			},
			{
				Name: "groups",
				Row: func(name string, seq int) (string, []any) {
					return `INSERT INTO kaname.groups (id, account_id, name)
					        VALUES ($1, $2, $3)`,
						[]any{fmt.Sprintf("grp%017d", seq), acc, name}
				},
			},
			{
				Name: "service_accounts",
				Row: func(name string, seq int) (string, []any) {
					return `INSERT INTO kaname.service_accounts (id, account_id, name)
					        VALUES ($1, $2, $3)`,
						[]any{fmt.Sprintf("sva%017d", seq), acc, name}
				},
			},
			{
				Name: "user_access_keys",
				Row: func(name string, seq int) (string, []any) {
					// Ключ доступа несёт имя той же формы дерева (Ф7 Р10):
					// удостоверение уникально по credential_id, поэтому каждая
					// строка берёт свой байт; открытый ключ непуст, алгоритм —
					// из словаря; строка, спотыкающаяся о них, до формы имени бы
					// не дошла. Владельца берём своего — потолок ключей у
					// одного человека иначе отверг бы вставку раньше формы.
					o := owners[nextOwner%len(owners)]
					nextOwner++
					return `INSERT INTO kaname.user_access_keys
					            (id, user_id, credential_id, public_key, algorithm, sign_count, name, description, discoverability)
					        VALUES ($1, $2, $3, '', -7, 0, $4, '', 'unreported')`,
						[]any{
							fmt.Sprintf("ak-%017d", seq),
							string(o),
							[]byte(fmt.Sprintf("cred-%011d", seq)),
							name,
						}
				},
			},
			{
				Name: "interactive_clients",
				Row: func(name string, seq int) (string, []any) {
					// id обязан отвечать `^ic-[0-9a-hjkmnp-tv-z]{17}$`, список
					// адресов возврата — быть непустым и https, способ
					// аутентификации — объявлен (kaname#317): эти проверки стоят
					// рядом с формой имени, и строка, спотыкающаяся о них, до
					// неё бы не дошла.
					return `INSERT INTO kaname.interactive_clients
					            (id, client_id, name, redirect_uris, token_endpoint_auth_method)
					        VALUES ($1, $2, $3, ARRAY['https://console.example/cb'], 'none')`,
						[]any{
							fmt.Sprintf("ic-%017d", seq),
							fmt.Sprintf("client-ic-%d", seq),
							name,
						}
				},
			},
			{
				Name: "external_issuers",
				Row: func(name string, seq int) (string, []any) {
					id := fmt.Sprintf("wip_nf%014d", seq)
					return `INSERT INTO kaname.external_issuers
					            (id, account_id, name, issuer, profile, assertion_audience, etag)
					        VALUES ($1, $2, $3, 'https://issuer.example.test', 'KUBERNETES', $4, 'v1')`,
						[]any{id, acc, name, fmt.Sprintf("https://kaname.internal/r4/%s/%s", acc, id)}
				},
			},
		},
		// Таблицы схемы со столбцом имени, которым форма НЕ ставится осознанно.
		Excluded: map[string]string{
			"service_account_oauth_clients": "имя ключа судит только доменный тип; дубля формы в базе " +
				"у этой таблицы не было и не заводится этой правкой",
			"user_oauth_clients": "имя токена судит только доменный тип; дубля формы в базе " +
				"у этой таблицы не было и не заводится этой правкой",
		},
		// Таблицы, несущие форму имени НАМЕРЕННО ДРУГУЮ.
		OtherForm: map[string]string{
			"roles": "идентификатор роли (`roles/vpc.admin`), а не косметическая метка: " +
				"на него ссылаются привязки — записанное решение владельца (kacho#715)",
			"clusters": "кластер — посевной синглтон, глагола создания у него нет; " +
				"имя приходит одной строкой миграции",
		},
	}.Run(ctx, t, pool)
}

// seedNameFormAccount заводит аккаунт-носитель для дочерних таблиц.
func seedNameFormAccount(t *testing.T, ctx context.Context, pool *pgxpool.Pool, owner domain.UserID) string {
	t.Helper()
	const id = "acc00000000000058019"
	_, err := pool.Exec(ctx,
		`INSERT INTO kaname.accounts (id, name, owner_user_id) VALUES ($1, $2, $3)`,
		id, "nameform-carrier", string(owner))
	require.NoError(t, err, "фикстура: аккаунт-носитель не завёлся — дочерние вставки недостижимы")
	return id
}
