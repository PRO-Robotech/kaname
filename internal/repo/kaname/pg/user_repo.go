// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

// user_repo.go — pgxpool-impl для user.ReaderIface / WriterIface.
//
// Строка человека — ОДНА НА ПЛАТФОРМУ, а не одна на аккаунт. Это свойство
// ключа, а не соглашения: `users_identity_email_uniq (lower(email))` объявлен
// БЕЗ условия, `users_identity_external_id_uniq (external_id) WHERE
// external_id <> ''` — с условием на непустоту. Принадлежность аккаунтам
// выражают ЧЛЕНСТВА (`memberships`), и их у человека может быть несколько.
//
// Здесь стояло «User is scoped per-Account (одна identity → N User-row)»
// — верное до отрыва идентичности от аккаунта (стадия S4-expand) и ложное
// после. Утверждение расходилось с перечнем инвариантов НИЖЕ В ЭТОЙ ЖЕ шапке:
// там уже стояли глобальные ключи. Два места об одном предмете, и неверным было
// то, которое читают первым.
//
// Колонка `users.account_id` при этом ЖИВА и называет ОДИН аккаунт из многих —
// легаси-поле перехода. Читать её как «аккаунт человека» НЕЛЬЗЯ: у человека их
// столько, сколько членств, и колонка выбирает из них одно без правила выбора.
// Её снятие — предмет открытой задачи kacho#1351 (стадия S4-contract), у неё же
// живёт предикат снятия; здесь он не пересказывается.
//
// Within-service refs — DB-level invariants:
//   - UNIQUE (lower(email))                                  → 23505 / iamerr.ErrAlreadyExists
//   - UNIQUE (external_id) WHERE external_id<>''             → 23505 / iamerr.ErrAlreadyExists
//   - DEFERRABLE FK users.account_id → accounts(id)          → 23503 на COMMIT;
//     ON DELETE SET NULL (kaname#664, Р3): снятие аккаунта оставляет его
//     участников без дома, NULL означает «дома нет» (`homeAccount`)
//   - DEFERRABLE FK accounts.owner_user_id → users(id)       → 23503 на COMMIT;
//     ON DELETE RESTRICT: владеющий аккаунтом человек не снимается —
//     «User <id> owns accounts and cannot be deleted» (порядок «аккаунт → личность»)
//   - РЕЕСТР issued_user_ids (kaname#664, Р11): идентификатор, выданный однажды,
//     вставкой не принимается → FailedPrecondition «User <id> not found»
//   - ключей RESTRICT со стороны записей, переживающих человека, нет: запись
//     отзыва удостоверения и «кто выпустил» у личного токена и ключа сервисного
//     аккаунта — мягкие ссылки (kaname#664, Р4); полную перепись ключей на
//     users и accounts держит ведомость `internal/migrations/person_and_account_keys.json`
//   - CHECK users_invite_status_consistency (PENDING ⇔ external_id='')
//   - InsertPending: атомарный ON CONFLICT (lower(email)) DO UPDATE — строка
//                    возвращается и на конфликте, поэтому конкурентное первое
//                    появление сериализуется, а не отказывает.
//   - ActivateInvite: атомарный UPDATE … WHERE invite_status='PENDING' RETURNING — 0 rows ⇒ NotFound.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/corelib/filter"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/listfilter"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/user"
)

type userReader struct {
	tx   pgx.Tx
	view publicView
}

// userCols — полный набор колонок. `labels` (D-3) — tenant-facing метки,
// делающие User label-selectable наравне с account/project (iam-direct ARM_LABELS).
const userCols = "id, account_id, external_id, email, display_name, invite_status, invited_by, created_at, labels, invite_expires_at, access_labels"

func (r *userReader) Get(ctx context.Context, id domain.UserID) (domain.User, error) {
	row := r.tx.QueryRow(ctx, fmt.Sprintf(`SELECT %s FROM users WHERE id = $1`, userCols), string(id))
	u, err := scanUser(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.User{}, iamerr.Wrapf(iamerr.ErrNotFound, "User %s not found", id)
		}
		return domain.User{}, mapErr(err, "", string(id))
	}
	return u, nil
}

// GetByEmail — cross-Account lookup, возвращает старейшую row с этим адресом
// (любого invite_status). Caller должен знать target Account — используй
// GetByAccountEmail.
//
// `ORDER BY created_at ASC, id ASC` СОХРАНЁН, хотя строк по адресу теперь не
// больше одной: ключ `users_identity_email_uniq` (миграция 20260823050000)
// сделал адрес глобально уникальным, и спора о выборе не бывает.
//
// Упорядочивание остаётся защитой для данных, заведённых ДО ключа, и стоит
// ровно поэтому — не потому, что «один адрес принадлежит N строкам»: это было
// верно, пока уникальность была парной с аккаунтом, и перестало быть верным.
// Снять его значило бы вернуть выбор физическому порядку строк на любой базе,
// которую ключ ещё не прошёл.
func (r *userReader) GetByEmail(ctx context.Context, email domain.Email) (domain.User, error) {
	row := r.tx.QueryRow(ctx,
		fmt.Sprintf(`SELECT %s FROM users WHERE lower(email) = lower($1) ORDER BY created_at ASC, id ASC LIMIT 1`, userCols),
		string(email))
	u, err := scanUser(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.User{}, iamerr.Wrapf(iamerr.ErrNotFound, "User with this email not found")
		}
		return domain.User{}, mapErr(err, "", "")
	}
	return u, nil
}

// GetByAccountEmail — поиск user-row в конкретном Account.
// Используется для idempotent Invite path: если row уже существует (любого
// статуса), use-case делает idempotent return / re-attach.
func (r *userReader) GetByAccountEmail(ctx context.Context, accountID domain.AccountID, email domain.Email) (domain.User, error) {
	// Принадлежность читается из ЧЛЕНСТВА, а не из колонки строки (kacho#470):
	// один человек состоит в скольких угодно аккаунтах, и «его строка в этом
	// аккаунте» перестала существовать как понятие. Вопрос теперь другой и
	// честный: есть ли человек с такой почтой и состоит ли он ЗДЕСЬ.
	//
	// Отказ остаётся прежним по тону и адресату: спрашивающий про аккаунт
	// получает ответ про аккаунт, а не «человека нет вообще» — иначе он узнал бы
	// о существовании чужой строки.
	row := r.tx.QueryRow(ctx,
		fmt.Sprintf(`SELECT %s FROM users
		              WHERE lower(email) = lower($2)
		                AND EXISTS (SELECT 1 FROM memberships m
		                             WHERE m.user_id = users.id AND m.account_id = $1)`, userCols),
		string(accountID), string(email))
	u, err := scanUser(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.User{}, iamerr.Wrapf(iamerr.ErrNotFound, "User with this email not found in account %s", accountID)
		}
		return domain.User{}, mapErr(err, "", string(accountID))
	}
	return u, nil
}

// MembershipExists — состоит ли человек в НАЗВАННОМ аккаунте.
//
// Вопрос задаётся паре, а не строке: `users.account_id` называет ОДИН аккаунт
// человека из многих (легаси-поле перехода IAM-ID-1), и ответ по ней был бы
// ответом про другой аккаунт.
func (r *userReader) MembershipExists(ctx context.Context, userID domain.UserID, accountID domain.AccountID) (bool, error) {
	var exists bool
	err := r.tx.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM memberships WHERE user_id = $1 AND account_id = $2`+r.view.and(activeAccount)+`)`,
		string(userID), string(accountID)).Scan(&exists)
	if err != nil {
		return false, mapErr(err, "", string(userID))
	}
	return exists, nil
}

// Membership — членство пары «человек × аккаунт» проекцией `membershipCols`:
// колонки объявлены ОДИН раз (`membership_repo.go`), и эта дорога к строке
// разойтись с аккаунт-скоупными чтениями не может — она их же проекцию и читает.
func (r *userReader) Membership(ctx context.Context, userID domain.UserID, accountID domain.AccountID) (domain.Membership, error) {
	if userID == "" || accountID == "" {
		// Пустая половина пары означала бы «любой», то есть строку, которую
		// вызывающий не называл. До запроса пустое значение доходить не должно.
		return domain.Membership{}, iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument membership pair")
	}
	q := fmt.Sprintf(`SELECT %s %s WHERE m.user_id = $1 AND m.account_id = $2`,
		membershipCols, membershipFrom)
	m, err := scanMembership(r.tx.QueryRow(ctx, q, string(userID), string(accountID)))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.Membership{}, iamerr.Wrapf(iamerr.ErrNotFound,
				"Membership of user %s in account %s not found", userID, accountID)
		}
		return domain.Membership{}, mapErr(err, "", string(userID))
	}
	return m, nil
}

// FindPendingByEmail — приглашённые строки по адресу.
//
// Строк по адресу больше не бывает больше одной (`users_identity_email_uniq`,
// миграция 20260823050000), поэтому «все через все аккаунты» — снятая посылка:
// у человека одна строка, а аккаунтов столько, сколько членств. Возвращаемый
// срез остаётся срезом намеренно — сигнатура порта принадлежит вызывающим, и
// сужать её здесь значило бы менять контракт ради формы.
//
// Использует partial index `users_email_pending_idx`.
func (r *userReader) FindPendingByEmail(ctx context.Context, email domain.Email) ([]domain.User, error) {
	rows, err := r.tx.Query(ctx,
		fmt.Sprintf(`SELECT %s FROM users WHERE invite_status = 'PENDING' AND lower(email) = lower($1) ORDER BY created_at ASC`, userCols),
		string(email))
	if err != nil {
		return nil, mapErr(err, "", "")
	}
	defer rows.Close()
	var out []domain.User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, mapErr(err, "", "")
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, mapErr(err, "", "")
	}
	return out, nil
}

const inviteServiceOriginMatcherOIDSQL = `pg_catalog.to_regprocedure('kaname.authority_invite_service_origin_matches_v1(text,text)')`

// A NULL result indicates an incomplete origin migration.
const inviteServiceOriginSchemaSQL = `CASE (
	(pg_catalog.to_regclass('kaname.authority_invite_service_origin') IS NOT NULL)::integer
	+ (pg_catalog.to_regclass('kaname.authority_invite_service_origin_ticket') IS NOT NULL)::integer
	+ (` + inviteServiceOriginMatcherOIDSQL + ` IS NOT NULL)::integer
) WHEN 0 THEN false WHEN 3 THEN true END`

func inviteServiceOriginAccess(ctx context.Context, tx pgx.Tx) (bool, bool, error) {
	var installed *bool
	var canMatch bool
	const query = `SELECT ` + inviteServiceOriginSchemaSQL + `,
		coalesce(pg_catalog.has_function_privilege(` + inviteServiceOriginMatcherOIDSQL + `::oid,'EXECUTE'),false)`
	if err := tx.QueryRow(ctx, query).Scan(&installed, &canMatch); err != nil {
		return false, false, err
	}
	if installed == nil {
		return false, false, kaname.ErrSourceUnconfirmed
	}
	return *installed, canMatch, nil
}

func inviteServiceOriginMatches(ctx context.Context, tx pgx.Tx, userID domain.UserID, accountID domain.AccountID) (bool, error) {
	_, canMatch, err := inviteServiceOriginAccess(ctx, tx)
	if err != nil || !canMatch {
		return false, err
	}
	var matches bool
	err = tx.QueryRow(ctx, `SELECT kaname.authority_invite_service_origin_matches_v1($1,$2) IS TRUE`, string(userID), string(accountID)).Scan(&matches)
	return matches, err
}

func (r *userReader) InviteServiceOriginMatches(ctx context.Context, userID domain.UserID, accountID domain.AccountID) (bool, error) {
	return inviteServiceOriginMatches(ctx, r.tx, userID, accountID)
}

var _ user.InviteServiceOriginReader = (*userReader)(nil)

// FindByExternalIDInStatuses — все row'ы по identity (субъект `sub`) через все
// Account'ы, ограниченные множеством invite_status'ов, ORDER BY created_at ASC.
// Видит и BLOCKED-row'ы: читатель (поиск субъекта) обязан отличать
// заблокированную личность от отсутствующей.
// Пустой externalID / пустой statuses → nil-срез.
func (r *userReader) FindByExternalIDInStatuses(ctx context.Context, externalID domain.ExternalSubject, statuses []domain.InviteStatus) ([]domain.User, error) {
	if externalID == "" || len(statuses) == 0 {
		return nil, nil
	}
	statusStrs := make([]string, 0, len(statuses))
	for _, s := range statuses {
		statusStrs = append(statusStrs, string(s))
	}
	rows, err := r.tx.Query(ctx,
		fmt.Sprintf(`SELECT %s FROM users WHERE external_id = $1 AND invite_status = ANY($2) ORDER BY created_at ASC`, userCols),
		string(externalID), statusStrs)
	if err != nil {
		return nil, mapErr(err, "", string(externalID))
	}
	defer rows.Close()
	var out []domain.User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, mapErr(err, "", "")
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, mapErr(err, "", "")
	}
	return out, nil
}

// FindActiveByEmail — все ACTIVE-row'ы по email (case-insensitive) через все
// Account'ы. ORDER BY created_at ASC — actives[0] и есть каноническая строка
// личности: тот же выбор делает FindByExternalIDInStatuses (тот же ORDER) и,
// следовательно, api-gateway через InternalIAMService.LookupSubject.
// Используется invite-flow'ом для привязки project-scoped AccessBinding к
// канонической identity-row.
func (r *userReader) FindActiveByEmail(ctx context.Context, email domain.Email) ([]domain.User, error) {
	if email == "" {
		return nil, nil
	}
	rows, err := r.tx.Query(ctx,
		fmt.Sprintf(`SELECT %s FROM users WHERE invite_status = 'ACTIVE' AND lower(email) = lower($1) ORDER BY created_at ASC`, userCols),
		string(email))
	if err != nil {
		return nil, mapErr(err, "", "")
	}
	defer rows.Close()
	var out []domain.User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, mapErr(err, "", "")
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, mapErr(err, "", "")
	}
	return out, nil
}

// Обычное чтение профиля и проверка эффекта Unblock используют один выбор
// субъектов. Истечение срока выдачи проверяется при допуске к ресурсам.
const activeUserAccountBindingsSQL = `
SELECT s.resource_id
  FROM ONLY kaname.access_binding_subjects s
  JOIN ONLY kaname.access_bindings b ON b.id = s.binding_id
 WHERE s.subject_type = 'user' AND s.subject_id = $1
   AND s.resource_type = 'account' AND b.status = 'ACTIVE'`

// ListAccountsForUser — все Account'ы, где человек СОСТОИТ либо которыми
// владеет. Снимок «мои аккаунты» собственного профиля (`AuthorizeService.WhoAmI`).
//
// Полный набор =
//
//	(1) аккаунты АКТИВНЫХ ЧЛЕНСТВ активной личности (kaname.memberships)
//	UNION
//	(2) аккаунты, где principal является owner (accounts.owner_user_id = $1) —
//	    владеть не значит состоять (решение по PRO-Robotech/kacho#610), поэтому
//	    источник самостоятельный, а не следствие первого
//	UNION
//	(3) аккаунты, на которые у principal есть ACTIVE AccessBinding
//	    (resource_type='account', субъект — 'user' $1) — сюда попадает
//	    приглашённый, чьё членство ещё «приглашён». Все субъекты читаются
//	    из набора access_binding_subjects по индексу субъекта и области.
//	    Выдача в статусе ACTIVE остаётся в этом снимке до перевода в REVOKED.
//
// Явная пауза пары аккаунт–пользователь скрывает (1) и (3) до чтения
// тегов ролей. Владение остаётся отдельным источником. Выдача (3)
// продолжает действовать и без строки членства.
//
// UNION автоматически устраняет дубли.
//
// Источник (1) прежде читал `users.account_id … AND invite_status = 'ACTIVE'`,
// то есть отсекал по состоянию ЛИЧНОСТИ. Зеркало 470001 переводит состояние
// строки в состояние членства правилом «PENDING → PENDING, ИНАЧЕ → ACTIVE»,
// поэтому у ЗАБЛОКИРОВАННОГО человека членство остаётся `ACTIVE` — намеренно:
// блокировка есть свойство личности, а не членства.
//
// Следствие: замена отбора `users.invite_status = 'ACTIVE'` на
// `memberships.state = 'ACTIVE'` НЕ эквивалентна — она начала бы называть
// аккаунты заблокированному, то есть расширила бы видимость под видом переноса
// источника. Поэтому соединение с личностью здесь обязательно, и оба условия
// стоят вместе. Держит это `TestBlockedIdentityGainsNoAccountThroughMembership`.
func (r *userReader) ListAccountsForUser(ctx context.Context, userID domain.UserID) ([]domain.AccountID, error) {
	const candidates = `
		SELECT m.account_id
		  FROM memberships m
		  JOIN users u ON u.id = m.user_id
		 WHERE m.user_id = $1 AND m.state = 'ACTIVE' AND u.invite_status = 'ACTIVE'
		   AND kaname.membership_access_allowed(m.account_id, m.user_id)
		UNION
		SELECT id FROM accounts WHERE owner_user_id = $1
		UNION ` + activeUserAccountBindingsSQL + `
		   AND kaname.membership_access_allowed(s.resource_id, $1)`
	query := candidates
	if r.view {
		query = "SELECT account_id FROM (" + candidates + ") memberships_and_grants JOIN kaname.active_account_ids USING (account_id)"
	}
	rows, err := r.tx.Query(ctx, query, string(userID))
	if err != nil {
		return nil, mapErr(err, "", string(userID))
	}
	defer rows.Close()
	var out []domain.AccountID
	for rows.Next() {
		var acc string
		if err := rows.Scan(&acc); err != nil {
			return nil, mapErr(err, "", "")
		}
		out = append(out, domain.AccountID(acc))
	}
	return out, rows.Err()
}

// membershipInAny — «человек состоит хотя бы в одном из НАЗВАННЫХ аккаунтов»,
// одним предикатом над таблицей членств.
//
// ЕДИНСТВЕННОЕ написание этого вопроса в списке пользователей. Три места
// спрашивали его тремя разными выражениями над колонкой `users.account_id`
// (фильтр запроса, множественный фильтр, сужение кандидатов), и после отрыва
// (kacho#471) они разошлись бы поодиночке — а расхождение здесь наблюдаемо
// только составом страницы, то есть тем, что читателю показали не тех людей.
//
// Полусоединение, а не соединение: строка человека обязана прийти в ответ ОДИН
// раз, сколько бы членств ни попало в названный набор. Индекс под предикат —
// `memberships_user_account_unique (user_id, account_id)` (470001).
func (r *userReader) membershipInAny(argIdx int) string {
	return fmt.Sprintf(
		"EXISTS (SELECT 1 FROM memberships m WHERE m.user_id = users.id AND m.account_id = ANY($%d)"+r.view.and("m."+activeAccount)+")",
		argIdx)
}

func parseUserListFilter(expr string, profileOnly bool) (*listfilter.Expression, error) {
	if !profileOnly {
		return parseListFilter(expr, "email", "external_id", "invite_status", "search")
	}
	ast, err := user.ParseProfileFilter(expr)
	if err != nil || ast == nil {
		return nil, err
	}
	return &listfilter.Expression{FilterAST: ast}, nil
}

func (r *userReader) List(ctx context.Context, f user.ListFilter) ([]domain.User, string, error) {
	pageSize, err := effectivePageSize(f.PageSize) // kacho-iam#184: сверх предела — отказ, молчаливого усечения нет
	if err != nil {
		return nil, "", err
	}
	conditions := []string{}
	args := []any{}
	argIdx := 1

	// AccountID filter (single). Читается ЧЛЕНСТВО, а не колонка: вопрос «кто
	// состоит в этом аккаунте» есть вопрос о членстве, и после отрыва (kacho#471)
	// у него не одна пара на человека. При одном членстве оба источника дают одно
	// и то же by construction — зеркало 470001 держит их в согласии.
	if f.AccountID != "" {
		conditions = append(conditions, r.membershipInAny(argIdx))
		args = append(args, []string{string(f.AccountID)})
		argIdx++
	}
	// AccountIDs filter (multi). Применяется только если AccountID не задан.
	//
	// ПИСАТЕЛЯ У ЭТОГО ПОЛЯ В ПРОДЕ НЕТ — единственный, кто его заполняет, это
	// интеграционная проба соседнего файла. Ветка сохранена, а не снята, потому
	// что снятие поля порта — отдельный предмет; здесь она приведена к той же
	// семантике, что и одиночная, чтобы два выражения одного вопроса не разошлись.
	if f.AccountID == "" && len(f.AccountIDs) > 0 {
		accounts := make([]string, 0, len(f.AccountIDs))
		for _, acc := range f.AccountIDs {
			accounts = append(accounts, string(acc))
		}
		conditions = append(conditions, r.membershipInAny(argIdx))
		args = append(args, accounts)
		argIdx++
	}

	profileOnly := bool(r.view) && f.AccountID != ""
	if f.Filter != "" {
		// Перечень разрешённых полей закрыт; выражение вне его отвергается по имени,
		// а не отбрасывается (kacho#445). Ресурс ветвится по разобранному полю, а не
		// выпускает ast.ToSQL, потому что ни один из четырёх терминов не адресуется
		// так, как записано поле: `email` сравнивается без учёта регистра, а
		// `search` — вовсе не столбец, а термин поверх двух столбцов. Переключатель
		// держит это соответствие в одном месте. Поле, добавленное в перечень без
		// ветви здесь, разобралось бы и не совпало ни с чем, поэтому ветвь по
		// умолчанию отказывает, а не расширяет страницу молча.
		ast, ferr := parseUserListFilter(f.Filter, profileOnly)
		if ferr != nil {
			return nil, "", ferr
		}
		if ast != nil {
			// Грамматика несёт ОПЕРАТОР, а переключатель читает только ast.Value —
			// поэтому до kacho#460 на `email CONTAINS "acme"` отвечали как на
			// `email = "acme"`: вызывающий спрашивал всех с этим доменом и получал
			// единственное точное совпадение под 200, и ничто в ответе не отличало
			// одно от другого. §«Принято-и-проигнорировано — ЗАПРЕЩЕНО» разрешает
			// реализовать, отказать по имени либо снять из контракта; здесь второе.
			//
			// Отказ вместо реализации — намеренный выбор, а не дешёвый: поиск по
			// подстроке у пользователя УЖЕ ЕСТЬ и опубликован как `search="…"`
			// (ListUsersRequest.filter), по почте и идентификатору. LIKE на `email` /
			// `external_id` / `invite_status` дал бы одному вопросу два написания,
			// которые пришлось бы держать согласными всегда, а у `invite_status` —
			// закрытого перечисления — подстрока не значит ничего. Поэтому сообщение
			// называет оператор, поле И то, где живёт поиск по подстроке: вызывающий,
			// которому сказали только «неверно», повторит то же выражение.
			if ast.Op != filter.OpEquals {
				return nil, "", iamerr.Wrapf(iamerr.ErrInvalidArg,
					`Operator %s is not supported for filter field %q. Substring search on User is spelled search="<value>"`,
					ast.Op, ast.Field)
			}
			switch {
			case ast.Label != nil:
				frag, fargs := labelFilterSQL(*ast.Label, argIdx)
				conditions = append(conditions, frag)
				args = append(args, fargs...)
			case ast.Field == "email":
				conditions = append(conditions, fmt.Sprintf("lower(email) = lower($%d)", argIdx))
				args = append(args, ast.Value)
			case ast.Field == "external_id":
				conditions = append(conditions, fmt.Sprintf("external_id = $%d", argIdx))
				args = append(args, ast.Value)
			case ast.Field == "invite_status":
				conditions = append(conditions, fmt.Sprintf("invite_status = $%d", argIdx))
				args = append(args, ast.Value)
			case ast.Field == "search":
				// Поиск по ПОДСТРОКЕ — по тому, чем пользователя знают: почта и
				// идентификатор. `name` у пользователя нет вовсе, а полное совпадение
				// `email="…"` отвечает только тому, кто уже знает адрес целиком.
				//
				// Сузить список на клиенте нельзя: клиент видит только загруженную
				// страницу и о том, что в неё не поместилось, врёт молча.
				//
				// Индекса под этот предикат нет намеренно. Строки таблицы сужены
				// аккаунтом вызывающего условием выше, и разбор здесь идёт по уже
				// суженному набору; триграммный индекс заводится ЗАМЕРОМ на боевом
				// объёме, а не догадкой о нём — заведённый вслепую, он стоил бы
				// расширения и записи на каждой правке почты, ничего не ускорив.
				conditions = append(conditions, fmt.Sprintf(
					`(lower(email) LIKE $%d ESCAPE '\' OR lower(id) LIKE $%d ESCAPE '\')`, argIdx, argIdx))
				args = append(args, "%"+escapeLikePattern(strings.ToLower(ast.Value))+"%")
			default:
				return nil, "", iamerr.Wrapf(iamerr.ErrInvalidArg,
					"Bad expression at column 1. Unknown field: %q", ast.Field)
			}
			argIdx = len(args) + 1
		}
	}
	// Курсор. Разобранный (After) имеет приоритет: путь, который его задаёт,
	// токена не передаёт вовсе, поэтому «оба заданы» здесь не встречается — но
	// порядок назван явно, чтобы это было свойством кода, а не совпадением.
	switch {
	case f.After != nil:
		conditions = append(conditions, fmt.Sprintf("(created_at, id) > ($%d, $%d)", argIdx, argIdx+1))
		args = append(args, f.After.CreatedAt, f.After.ID)
		argIdx += 2
	case f.PageToken != "":
		ts, id, err := decodePageToken(f.PageToken)
		if err != nil {
			return nil, "", iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument page_token")
		}
		conditions = append(conditions, fmt.Sprintf("(created_at, id) > ($%d, $%d)", argIdx, argIdx+1))
		args = append(args, ts, id)
		argIdx += 2
	}

	// Сужение набора КАНДИДАТОВ (задача kacho#645). Оно стоит здесь, в отборе строк, а
	// не после него: постфильтр по видимости теряет всякую запись, перед которой
	// лежит больше `page_size` невидимых предшественников — она до фильтра просто
	// не доезжает. Собственная строка вызывающего приходит в ObjectIDs (см. порт),
	// поэтому пол этой поверхности — тоже условие отбора, а не постфильтр.
	//
	// nil — не сужать (администратор облака, bootstrap); непустой указатель с
	// пустыми наборами не называет ни одной строки и потому не пропускает ни одной.
	//
	// Аккаунт кандидата берётся из ЧЛЕНСТВА. Отбор по СОСТОЯНИЮ членства здесь
	// запрещён и это не осторожность: набор кандидатов обязан быть НАДМНОЖЕСТВОМ
	// видимого (см. порт), а вердикт выносит модель. Колонка сегодня пропускает
	// кандидата при любом состоянии строки, включая «приглашён» и «заблокирован»;
	// добавив `state = 'ACTIVE'`, полусоединение сузило бы набор УЖЕ — то есть
	// потеряло бы строку до того, как её кто-либо осудил.
	if f.Candidates != nil {
		conditions = append(conditions,
			fmt.Sprintf("(%s OR id = ANY($%d))", r.membershipInAny(argIdx), argIdx+1))
		args = append(args, nonNilStrings(f.Candidates.AccountIDs), nonNilStrings(f.Candidates.ObjectIDs))
		argIdx += 2
	}

	where := ""
	if len(conditions) > 0 {
		where = "WHERE " + strings.Join(conditions, " AND ")
	}
	cols, scan := userCols, scanUser
	if profileOnly {
		cols, scan = userProfileColumns, scanUserProfile
	}
	q := fmt.Sprintf(`SELECT %s FROM users %s ORDER BY created_at ASC, id ASC LIMIT $%d`,
		cols, where, argIdx)
	args = append(args, pageSize+1)

	rows, err := r.tx.Query(ctx, q, args...)
	if err != nil {
		return nil, "", mapErr(err, "", "")
	}
	defer rows.Close()

	var out []domain.User
	for rows.Next() {
		u, err := scan(rows)
		if err != nil {
			return nil, "", mapErr(err, "", "")
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, "", mapErr(err, "", "")
	}
	var nextToken string
	if int64(len(out)) > pageSize {
		last := out[pageSize-1]
		nextToken = encodePageToken(last.CreatedAt, string(last.ID))
		out = out[:pageSize]
	}
	return out, nextToken, nil
}

type userWriter struct {
	userReader
	// The enclosing transaction owns both the membership fence and
	// the user/account hint for a deferred refusal at commit.
	membershipWriter *writeTx
}

// Signed identity participants and the compatibility Writer already hold
// the global fence. Cover renewals and no-op removals as well as row changes.
func (w *writeTx) requireMembershipAccount(ctx context.Context, account domain.AccountID) error {
	if w == nil {
		return iamerr.ErrUnavailable
	}
	ok, err := w.LockActiveAccounts(ctx, account)
	if err != nil {
		return err
	}
	if !ok {
		return iamerr.ErrPermissionDenied
	}
	return nil
}

// InsertPending — «человек существует и приглашён в ЭТОТ аккаунт», атомарно и
// идемпотентно.
//
// Возвращает строку человека и признак того, что она ЗАВЕДЕНА этим вызовом.
// Признак несущий: после отрыва принадлежности приглашение известной почты во
// второй аккаунт строки НЕ заводит, и отличить «завёл» от «нашёл» вызывающему
// больше нечем — прежде это следовало из самого факта конфликта.
//
// Одним стейтментом делаются обе половины операции: строка человека (глобальный
// арбитр по почте) и его членство в названном аккаунте. Разнести их на два
// стейтмента нельзя — между ними встала бы точка, в которой человек есть, а
// приглашение потерялось.
func (w *userWriter) InsertPending(ctx context.Context, u domain.User, inviteExpiresAt time.Time) (domain.User, bool, error) {
	if u.AccountID != "" {
		if err := w.membershipWriter.requireMembershipAccount(ctx, u.AccountID); err != nil {
			return domain.User{}, false, err
		}
	}
	now := time.Now().UTC()
	// СРОК — свойство ВЫДАННОГО приглашения, поэтому он записывается здесь, в
	// момент выдачи, а не вычисляется при выкупе от времени заведения: правка
	// ручки посадки иначе молча сдвинула бы срок уже выданным (ID-MAIL-1, §10
	// п. 22). Нулевое время означает «срок не назначен» и едет в NULL —
	// величина, которую построение подставляет молча, предметом стража быть не
	// может.
	var expires any
	if !inviteExpiresAt.IsZero() {
		expires = inviteExpiresAt.UTC()
	}
	invitedBy := nullableInvitedBy(u.InvitedBy)

	// Арбитр — ГЛОБАЛЬНЫЙ ключ почты (`users_identity_email_uniq`, миграция
	// 20260823050000), а не пара с аккаунтом: приглашение человека во второй
	// аккаунт обязано найти его СТРОКУ, а не завести вторую.
	//
	// `DO UPDATE`, а не `DO NOTHING`, и это несущее различие, а не стиль.
	// `DO NOTHING` строку не возвращает и не берёт на неё замок: конкурирующий
	// вызов не видит ещё не закоммиченную чужую вставку, добирающий SELECT
	// возвращает пусто, и вызывающий получает отказ на вводе, который заведомо
	// законен. `DO UPDATE` ждёт чужой транзакции и возвращает строку — то есть
	// СЕРИАЛИЗУЕТ конкурентное первое появление (IAM-ID-1-07).
	//
	// Присваивается СВОЁ ЖЕ значение: приглашающий не вправе переписать имя
	// человеку, который в платформе уже есть. Колонки `account_id`,
	// `invite_status` и `invited_by` в списке SET не названы — иначе сработал бы
	// зеркалящий триггер, объявленный `UPDATE OF` этих трёх, и переписал бы
	// членство по колонке строки вместо названного аккаунта.
	//
	// Членство пишется ЯВНО: при попадании в конфликт триггер не срабатывает
	// вовсе, и выразить «этот человек приглашён СЮДА» больше нечем.
	//
	// СРОК ПРОДЛЕВАЕТСЯ ПРИГЛАШЕНИЕМ И НИКОГДА НЕ УКОРАЧИВАЕТСЯ. Строка
	// приглашения ГЛОБАЛЬНА: человека, уже известного платформе, приглашают во
	// второй аккаунт ЭТОЙ ЖЕ строкой. Не тронув срок, мы выдали бы приглашение,
	// РОЖДЁННОЕ ИСТЁКШИМ: у того, чья прежняя строка своё отжила, активация
	// отказала бы сразу — и отказ говорил бы «попросите пригласить заново» тому,
	// кого только что пригласили.
	//
	// `GREATEST` берёт позднейший и отбрасывает NULL сам, поэтому три случая
	// покрыты одним выражением: срока не было — появится; был дальше —
	// останется; ручка не задана (величина NULL) — прежний срок уцелеет, а не
	// сотрётся. Выкупленной строки это не касается: у ACTIVE/BLOCKED срок
	// предмета не имеет, и писать его значило бы класть величину, которую никто
	// не читает.
	q := fmt.Sprintf(`
		WITH ins AS (
			INSERT INTO users (id, account_id, external_id, email, display_name, invite_status, invited_by, created_at, invite_expires_at)
			VALUES ($1, $2, '', $3, $4, 'PENDING', $5, $6, $7)
			ON CONFLICT (lower(email)) DO UPDATE
			   SET display_name = users.display_name,
			       invite_expires_at = CASE
			           WHEN users.invite_status <> 'PENDING' THEN users.invite_expires_at
			           ELSE GREATEST(users.invite_expires_at, $7::timestamptz)
			       END
			RETURNING %s, (xmax = 0) AS inserted
		), membership AS (
			INSERT INTO memberships (id, user_id, account_id, state, invited_by, created_at, updated_at)
			SELECT membership_mirror_id(i.id, $2), i.id, $2,
			       CASE WHEN i.invite_status = 'PENDING' THEN 'PENDING' ELSE 'ACTIVE' END,
			       $5, $6, $6
			  FROM ins i
			 WHERE $2 IS NOT NULL AND $2 <> ''
			ON CONFLICT (user_id, account_id) DO NOTHING
		)
		SELECT %s, inserted FROM ins`, userCols, userCols)

	row := w.tx.QueryRow(ctx, q,
		string(u.ID), string(u.AccountID), string(u.Email), string(u.DisplayName),
		invitedBy, now, expires,
	)
	var (
		out      domain.User
		inserted bool
	)
	if err := scanUserWithInserted(row, &out, &inserted); err != nil {
		return domain.User{}, false, mapErr(err, "", string(u.ID))
	}
	return out, inserted, nil
}

// ActivateInvite — атомарный UPDATE PENDING → ACTIVE с set external_id +
// (optional) display_name, И ТОЛЬКО ПОКА СРОК СТРОКИ НЕ ИСТЁК.
//
// # РЕШЕНИЕ ПРИНИМАЕТ ОПЕРАТОР, А НЕ ПРОВЕРКА-ПЕРЕД-ЗАПИСЬЮ
//
// Оба условия — состояние и срок — стоят в `WHERE` одного оператора, поэтому
// под конкуренцией выигрывает ровно одна транзакция, а остальные видят ноль
// строк (запрет #10: инвариант держит база, а не последовательность «прочитал →
// решил → записал»).
//
// # ПОЧЕМУ ПОСЛЕ НУЛЯ СТРОК ИДЁТ ВТОРОЕ ЧТЕНИЕ — И ПОЧЕМУ ЭТО НЕ TOCTOU
//
// После нуля строк второе чтение различает истёкший срок и неподтверждённый
// адрес. Прочие отказы возвращаются как ErrNotFound.
//
// NULL-срок означает «не назначен» и активацию не отвергает: иначе колонка,
// заведённая позже строк, обесценила бы каждое приглашение, выданное раньше.
//
// ОТМЕТКА ПОДТВЕРЖДЕНИЯ — третье условие того же оператора (kaname#456, Р11):
// приглашение активирует только подтверждение адреса, а оно ставит отметку той
// же транзакцией раньше активации. Внутренний глагол заведения личности
// отметки нашей полосы не несёт и приглашения не активирует.
func (w *userWriter) ActivateInvite(ctx context.Context, userID domain.UserID, externalID domain.ExternalSubject, displayName domain.DisplayName) (domain.User, error) {
	return w.activateInvite(ctx, userID, nil, externalID, displayName)
}

func (w *userWriter) ActivateInviteInAccount(ctx context.Context, userID domain.UserID, accountID domain.AccountID, externalID domain.ExternalSubject, displayName domain.DisplayName) (domain.User, error) {
	expected := string(accountID)
	return w.activateInvite(ctx, userID, &expected, externalID, displayName)
}

var _ user.ScopedInviteActivationWriter = (*userWriter)(nil)

func (w *userWriter) activateInvite(ctx context.Context, userID domain.UserID, accountID *string, externalID domain.ExternalSubject, displayName domain.DisplayName) (domain.User, error) {
	installed, canMatch, err := inviteServiceOriginAccess(ctx, w.tx)
	if err != nil {
		return domain.User{}, err
	}
	// An unenrolled login can activate human invitations on the new schema.
	// Only reference the private matcher in SQL when the login can execute it.
	originGuard := ""
	switch {
	case canMatch:
		originGuard = `AND CASE
			WHEN invited_by IS NOT NULL THEN true
			WHEN account_id <> '' THEN
				kaname.authority_invite_service_origin_matches_v1(id,account_id) IS TRUE
				AND EXISTS (SELECT FROM ONLY kaname.memberships m WHERE m.user_id = users.id
					AND m.account_id = users.account_id AND m.state = 'PENDING' AND m.invited_by IS NULL)
				AND NOT EXISTS (SELECT FROM ONLY kaname.memberships m WHERE m.user_id = users.id
					AND m.account_id IS DISTINCT FROM users.account_id)
			ELSE false END`
	case installed:
		originGuard = `AND invited_by IS NOT NULL`
	}
	q := fmt.Sprintf(`
		UPDATE users
		   SET external_id = $1,
		       display_name = COALESCE(NULLIF($2, ''), display_name),
		       invite_status = 'ACTIVE'
		 WHERE id = $3
		   AND ($4::text IS NULL OR account_id IS NOT DISTINCT FROM NULLIF($4, ''))
           AND EXISTS (
             SELECT FROM kaname.memberships m
             JOIN kaname.active_account_ids a ON a.account_id=m.account_id
             WHERE m.user_id=users.id AND m.state='PENDING'
           )
           AND invite_status = 'PENDING'
		   AND (invite_expires_at IS NULL OR invite_expires_at > now())
		   AND email_verified_at IS NOT NULL
		   %s
		RETURNING %s`, originGuard, userCols)
	row := w.tx.QueryRow(ctx, q, string(externalID), string(displayName), string(userID), accountID)
	out, err := scanUser(row)
	if err == nil {
		return out, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return domain.User{}, mapErr(err, "", string(userID))
	}
	return domain.User{}, w.explainRefusedActivation(ctx, userID)
}

// explainRefusedActivation отличает истёкший срок и неподтверждённый адрес.
func (w *userWriter) explainRefusedActivation(ctx context.Context, userID domain.UserID) error {
	var (
		status   string
		expired  bool
		verified bool
	)
	const q = `
		SELECT invite_status,
		       (invite_expires_at IS NOT NULL AND invite_expires_at <= now()) AS expired,
		       (email_verified_at IS NOT NULL) AS verified
		  FROM users
		 WHERE id = $1`
	if err := w.tx.QueryRow(ctx, q, string(userID)).Scan(&status, &expired, &verified); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return iamerr.Wrapf(iamerr.ErrNotFound, "User %s not found in PENDING state", userID)
		}
		return mapErr(err, "", string(userID))
	}
	if status == string(domain.InviteStatusPending) && expired {
		return iamerr.Wrapf(iamerr.ErrInviteExpired,
			"Invite for User %s has expired — ask an account administrator to invite again", userID)
	}
	if status == string(domain.InviteStatusPending) && !verified {
		// Приглашение живо, адрес не подтверждён нашей полосой (kaname#456,
		// Р11): активирует его только подтверждение. Свой признак — не «не
		// найдено» и не «срок истёк».
		return iamerr.Wrapf(iamerr.ErrInviteNotVerified,
			"Invite for User %s is activated only by confirming the address", userID)
	}
	// Состояние, аккаунт или происхождение строки не разрешает активацию.
	return iamerr.Wrapf(iamerr.ErrNotFound, "User %s not found in PENDING state", userID)
}

// InsertActive — INSERT ACTIVE-row напрямую (для bootstrap-flow).
// AccountID обязателен; FK violation на account_id (DEFERRABLE) проверяется
// на COMMIT транзакции.
func (w *userWriter) InsertActive(ctx context.Context, u domain.User) (domain.User, error) {
	now := time.Now().UTC()
	invitedBy := nullableInvitedBy(u.InvitedBy)
	q := fmt.Sprintf(`
		INSERT INTO users (id, account_id, external_id, email, display_name, invite_status, invited_by, created_at)
		VALUES ($1, $2, $3, $4, $5, 'ACTIVE', $6, $7)
		RETURNING %s`, userCols)
	row := w.tx.QueryRow(ctx, q,
		string(u.ID), string(u.AccountID), string(u.ExternalID),
		string(u.Email), string(u.DisplayName), invitedBy, now,
	)
	out, err := scanUser(row)
	if err != nil {
		// Подсказка — идентификатор строки: его называет отказ реестра
		// выданных идентификаторов (`issued_user_ids_pkey`, kaname#664).
		// Ветви уникальности по внешнему субъекту отвечают фиксированным
		// текстом и подсказки не читают.
		return domain.User{}, mapErr(err, "", string(u.ID))
	}
	return out, nil
}

// Delete — атомарный DELETE с гвардом NOT EXISTS на владение аккаунтами +
// ДЕЙСТВУЮЩИЕ access_bindings + access_binding_subjects ДЕЙСТВУЮЩИХ выдач +
// group_members.
//
// ВЛАДЕНИЕ — ПЕРВЫМ, и порядок несущий (kaname#664, KN664-31). Владелец
// аккаунта держит на нём собственническую выдачу, поэтому гвард выдач отвечал
// ему «has active access bindings» — текстом, не называющим шага. Шаг один:
// снять аккаунт, и выдача уйдёт вместе с ним. Отказ ключа `accounts_owner_fk`
// говорит то же самое («owns accounts»), но срабатывает только тогда, когда
// гвард выдач пропустил строку, — то есть не срабатывал никогда. Теперь
// гвард владения стоит в предикате, а ключ остаётся рубежом гонки: аккаунт,
// зафиксированный после снимка оператора, отвергнет снятие тем же текстом.
//
// ОТОЗВАННАЯ ВЫДАЧА НЕ ДЕРЖИТ (kaname#664, Р10). Условие действующей выдачи —
// `revoked_at IS NULL` — то же, что у частичной уникальности
// `access_bindings_active_grant_uniq` и у функции триггера
// `principal_not_referenced_as_subject`; у группы и сервисного аккаунта —
// дословно оно же. Текст отказа говорит «active», и он обязан быть правдой.
//
// Гвард access_bindings покрывает ЛЕГАСИ-проекцию subjects[0]; гвард
// access_binding_subjects — subjects[1..N], самостоятельного получателя выдачи с
// несколькими субъектами (модель правил RBAC, миграция 0028), чью ссылку гвард
// одного subjects[0] пропускал, оставляя висячую ссылку внутри службы и фантомную
// выдачу в движке прав (SEC r8, запрет #10). Окно гонки «удаление против
// добавления субъекта» закрыто на уровне базы триггером BEFORE DELETE (миграция
// 0050); этот программный гвард — быстрый отказ частого случая и канонический
// текст ошибки.
func (w *userWriter) Delete(ctx context.Context, id domain.UserID) error {
	const q = `
		WITH del AS (
			DELETE FROM users u
			WHERE u.id = $1
			  AND NOT EXISTS (SELECT 1 FROM accounts WHERE owner_user_id = $1)
			  AND NOT EXISTS (SELECT 1 FROM access_bindings b WHERE b.subject_type = 'user' AND b.subject_id = $1 AND b.revoked_at IS NULL)
			  AND NOT EXISTS (SELECT 1 FROM access_binding_subjects s JOIN access_bindings b ON b.id = s.binding_id WHERE s.subject_type = 'user' AND s.subject_id = $1 AND b.revoked_at IS NULL)
			  AND NOT EXISTS (SELECT 1 FROM group_members WHERE member_type = 'user' AND member_id = $1)
			RETURNING 1
		)
		SELECT
		  (SELECT count(*) FROM del)::int                                                    AS deleted,
		  EXISTS(SELECT 1 FROM users WHERE id = $1)                                          AS user_exists,
		  EXISTS(SELECT 1 FROM accounts WHERE owner_user_id = $1)                            AS owns_accounts,
		  (EXISTS(SELECT 1 FROM access_bindings b
		           WHERE b.subject_type = 'user' AND b.subject_id = $1 AND b.revoked_at IS NULL)
		   OR EXISTS(SELECT 1 FROM access_binding_subjects s JOIN access_bindings b ON b.id = s.binding_id
		              WHERE s.subject_type = 'user' AND s.subject_id = $1 AND b.revoked_at IS NULL)) AS has_bindings,
		  EXISTS(SELECT 1 FROM group_members WHERE member_type = 'user' AND member_id = $1)  AS has_group_mems
	`
	var (
		deleted                                             int
		userExists, ownsAccounts, hasBindings, hasGroupMems bool
	)
	// Оператор — под точкой сохранения (`deleteUnderSavepoint`): отказ схемы
	// на нём (ключ `accounts_owner_fk`, триггер выдач) отменяется до точки, и
	// остаток дочитывается на живой транзакции той же формой, что у охраны
	// (kaname#725, Р2).
	return deleteUnderSavepoint(ctx, w.tx, "User.Delete", string(id), func(sp pgx.Tx) error {
		err := sp.QueryRow(ctx, q, string(id)).Scan(&deleted, &userExists, &ownsAccounts, &hasBindings, &hasGroupMems)
		if err != nil {
			return mapErr(err, "User.Delete", string(id))
		}
		if deleted == 1 {
			return nil
		}
		if !userExists {
			return iamerr.Wrapf(iamerr.ErrNotFound, "User %s not found", id)
		}
		// Полоса всех трёх — «ещё ссылаются» с видом держащего, та же, что у
		// ветвей схемы в `fkText`: один отказ — одна полоса и одна форма, каким
		// бы рубежом он ни пришёл (kaname#725, Р2, Р3). Порядок видов — прежний.
		switch {
		case ownsAccounts:
			return heldRefusal(iamerr.HoldAccountsOwned, string(id))
		case hasBindings:
			return heldRefusal(iamerr.HoldActiveBindings, string(id))
		case hasGroupMems:
			return heldRefusal(iamerr.HoldGroupMembership, string(id))
		}
		return iamerr.Wrapf(iamerr.ErrNotFound, "User %s not found", id)
	})
}

// LockForRemoval — см. порт. После consumer admission берём строку, перечень
// членств — после неё: вставка членства берёт ключевой замок той же строки
// (`memberships_user_fk`) и сериализуется со снятием, поэтому перечень полон и
// под гонкой (kaname#664, Р6, KN664-41).
func (w *userWriter) LockForRemoval(ctx context.Context, id domain.UserID) ([]domain.AccountID, error) {
	// Тот же порядок, что у Account.LockOwner: consumer раньше users row.
	if _, err := w.tx.Exec(ctx, `SELECT kaname.authority_parent_prelock_admit_v3()`); err != nil {
		return nil, mapErr(err, "User.Delete", string(id))
	}
	var one int
	err := w.tx.QueryRow(ctx, `SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, string(id)).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, iamerr.Wrapf(iamerr.ErrNotFound, "User %s not found", id)
	}
	if err != nil {
		return nil, mapErr(err, "User.Delete", string(id))
	}
	rows, err := w.tx.Query(ctx,
		`SELECT account_id FROM memberships WHERE user_id = $1 ORDER BY account_id`, string(id))
	if err != nil {
		return nil, mapErr(err, "User.Delete", string(id))
	}
	defer rows.Close()
	var out []domain.AccountID
	for rows.Next() {
		var acc string
		if err := rows.Scan(&acc); err != nil {
			return nil, mapErr(err, "User.Delete", string(id))
		}
		out = append(out, domain.AccountID(acc))
	}
	if err := rows.Err(); err != nil {
		return nil, mapErr(err, "User.Delete", string(id))
	}
	return out, nil
}

// Now — см. порт: `clock_timestamp()` открытой транзакции (`momentInTx`), а не
// `now()` — тот был бы моментом её начала, то есть до ожидания замка строки.
func (w *userWriter) Now(ctx context.Context) (time.Time, error) {
	return momentInTx(ctx, w.tx)
}

// CutOffIdentity — см. порт. Запись — единственной дверью отсечки
// (`upsertSubjectCutoff`). При снятии личности первая запись уходит каскадом
// снятия строки той же транзакцией, вторая (`minted_token_revocations`) ключом
// на людей не связана и судит предъявление до уборки по горизонту; при
// блокировке остаются обе.
func (w *userWriter) CutOffIdentity(ctx context.Context, u domain.UserTokenRevocation, revokedBy domain.UserID) error {
	if err := u.Validate(); err != nil {
		return iamerr.Wrapf(iamerr.ErrInvalidArg, "%s", err.Error())
	}
	return upsertSubjectCutoff(ctx, w.tx, u, revokedBy)
}

// UpdateLabels — single-statement UPDATE tenant-facing меток. Row-lock на
// users-row сериализует конкурентные writer'ы (запрет #10 — last-writer-wins, не
// TOCTOU): параллельный writer ждет commit, видит обновленный row. 0 rows
// RETURNING → ErrNotFound. Identity-поля не затрагиваются.
func (w *userWriter) UpdateLabels(ctx context.Context, id domain.UserID, labels domain.Labels) (domain.User, error) {
	labelsJSON, err := marshalLabels(labels)
	if err != nil {
		return domain.User{}, iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument labels: %s", err.Error())
	}
	q := fmt.Sprintf(`UPDATE users SET labels = $2 WHERE id = $1 RETURNING %s`, userCols)
	row := w.tx.QueryRow(ctx, q, string(id), labelsJSON)
	out, err := scanUser(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.User{}, iamerr.Wrapf(iamerr.ErrNotFound, "User %s not found", id)
		}
		return domain.User{}, mapErr(err, "", string(id))
	}
	return out, nil
}

// SetInviteStatus — писатель административного запрета участию и его снятия
// (`UserService.Block` / `Unblock`). Меняет состояние ОДНОЙ строки членства.
//
// Аргумент — целевое СОСТОЯНИЕ, а не переход, поэтому повтор проходит: строка
// оказывается там, где просили, независимо от того, была ли она там уже.
// Compare-and-set по прежнему состоянию не купил бы здесь ни одного инварианта
// и превратил бы повтор запрета в отказ — направление, которое обязано быть
// самым лёгким.
//
// ПОЧЕМУ ОДИН СТЕЙТМЕНТ, А НЕ ПРОВЕРКА-ДО-ЗАПИСИ. Инвариант «приглашение без
// подтверждённой личности не переводится ни в ACTIVE, ни в BLOCKED» выражен
// предикатом самого UPDATE (запрет #10). Такая строка не несёт внешнего
// идентификатора, и DB-CHECK users_invite_status_consistency отверг бы запись —
// то есть без предиката вместо внятного отказа приходило бы нарушение
// констрейнта из глубины драйвера.
//
// ПОЧЕМУ ВОЗВРАЩАЕТСЯ ПРИЗНАК СУЩЕСТВОВАНИЯ. Предикат состояния даёт ноль строк
// в ДВУХ разных случаях — строки нет вовсе и строка есть, но PENDING. Ответы
// на них разные («User %s not found» против «is not active»), и различить их
// обязана сама запись: иначе строка, удалённая между синхронным пречеком
// use-case'а и работой воркера, получила бы FAILED_PRECONDITION там, где
// контракт-тон требует NOT_FOUND. LEFT JOIN на однострочный источник
// гарантирует ровно одну строку ответа, поэтому это по-прежнему один
// round-trip, а не «попробовал, потом уточнил».
func (w *userWriter) SetInviteStatus(ctx context.Context, id domain.UserID, st domain.InviteStatus) (domain.User, error) {
	if err := st.Validate(); err != nil {
		return domain.User{}, iamerr.Wrapf(iamerr.ErrInvalidArg, "%s", err.Error())
	}
	// Целевое состояние — bind-параметр: значение решает вызывающий, а SQL несёт
	// только инвариант.
	const q = `
		WITH upd AS (
			UPDATE users
			   SET invite_status = $2
			 WHERE id = $1 AND invite_status <> 'PENDING'
			RETURNING id, account_id, external_id, email, display_name,
			          invite_status, invited_by, created_at, labels, invite_expires_at, access_labels
		)
		SELECT EXISTS(SELECT 1 FROM users WHERE id = $1) AS row_exists,
		       u.id, u.account_id, u.external_id, u.email, u.display_name,
		       u.invite_status, u.invited_by, u.created_at, u.labels, u.invite_expires_at, u.access_labels
		  FROM (SELECT 1) AS one
		  LEFT JOIN upd u ON true`
	row := w.tx.QueryRow(ctx, q, string(id), string(st))

	out, updated, rowExists, err := scanUserStateWrite(row)
	if err != nil {
		return domain.User{}, mapErr(err, "User.SetInviteStatus", string(id))
	}
	switch {
	case updated:
		return out, nil
	case !rowExists:
		return domain.User{}, iamerr.Wrapf(iamerr.ErrNotFound, "User %s not found", id)
	default:
		// Строка есть, но её состояние записи не допускает — единственный
		// оставшийся случай при этом предикате.
		return domain.User{}, iamerr.Wrapf(iamerr.ErrFailedPrecondition, "User %s is not active", id)
	}
}

// ---- helpers ---------------------------------------------------------------

// scanUserStateWrite читает ответ SetInviteStatus: признак существования строки
// плюс её колонки, которые NULL, когда UPDATE не сматчился.
func scanUserStateWrite(row scanner) (domain.User, bool /*updated*/, bool /*rowExists*/, error) {
	var (
		rowExists                    bool
		userID                       sql.NullString
		accountID                    sql.NullString
		externalID                   sql.NullString
		email                        sql.NullString
		displayName                  sql.NullString
		inviteStatus                 sql.NullString
		invitedBy                    sql.NullString
		createdAt                    sql.NullTime
		labelsJSON, accessLabelsJSON []byte
		expiresAt                    sql.NullTime
	)
	if err := row.Scan(&rowExists, &userID, &accountID, &externalID, &email,
		&displayName, &inviteStatus, &invitedBy, &createdAt, &labelsJSON, &expiresAt, &accessLabelsJSON); err != nil {
		return domain.User{}, false, false, err
	}
	if !userID.Valid {
		return domain.User{}, false, rowExists, nil
	}
	u := domain.User{
		ID:           domain.UserID(userID.String),
		AccountID:    domain.AccountID(accountID.String),
		ExternalID:   domain.ExternalSubject(externalID.String),
		Email:        domain.Email(email.String),
		DisplayName:  domain.DisplayName(displayName.String),
		InviteStatus: domain.InviteStatus(inviteStatus.String),
		InvitedBy:    domain.UserID(invitedBy.String),
		CreatedAt:    createdAt.Time,
	}
	if expiresAt.Valid {
		u.InviteExpiresAt = expiresAt.Time
	}
	labels, err := unmarshalLabels(labelsJSON)
	if err != nil {
		return domain.User{}, false, rowExists, err
	}
	u.Labels = labels
	u.AccessLabels, err = unmarshalLabels(accessLabelsJSON)
	if err != nil {
		return domain.User{}, false, rowExists, err
	}
	return u, true, rowExists, nil
}

func scanUser(row scanner) (domain.User, error) {
	var u domain.User
	if err := scanUserInto(row, &u); err != nil {
		return domain.User{}, err
	}
	return u, nil
}

// homeAccount — колонка дома человека, прочитанная как есть. NULL означает «дома
// нет» и только это (kaname#664, Р3: снятие аккаунта пустит колонку его
// участников ключом `users_account_fk ON DELETE SET NULL`). Здесь он
// становится пустым идентификатором — тем же отсутствием, которым тип уже
// выражает человека без аккаунта; второго написания у отсутствия нет. Всякий
// читатель колонки сканирует её сюда, а не в `string`: скан NULL в `string`
// отказывает, и человек без дома не мог бы ни предъявить сессию, ни получить
// личный токен.
func homeAccount(col *string) domain.AccountID {
	if col == nil {
		return ""
	}
	return domain.AccountID(*col)
}

// scanUserInto — ЕДИНСТВЕННОЕ объявление порядка назначений под userCols.
// `extra` — приёмники, дописанные запросом ПОСЛЕ проекции (признак вставки у
// CTE-формы InsertPending); без них это обычное чтение userCols.
//
// Порядок объявлен один раз намеренно. Прежде его несли два независимых списка
// — `scanUser` и этот, — и компилятор их не связывал: расхождение выражалось бы
// только отказом живой Postgres на пути чтения. Ровно так у роли колонка,
// добавленная в проекцию и не добавленная во вторую копию списка, положила
// правку КАЖДОЙ роли (kacho#1943). Заводя колонку в userCols, правь список здесь.
func scanUserInto(row scanner, out *domain.User, extra ...any) error {
	var (
		accountID                    sql.NullString
		externalID                   sql.NullString
		displayName                  sql.NullString
		inviteStatus                 sql.NullString
		invitedBy                    sql.NullString
		labelsJSON, accessLabelsJSON []byte
		expiresAt                    sql.NullTime
	)
	dest := append([]any{
		(*string)(&out.ID),
		&accountID,
		&externalID,
		(*string)(&out.Email),
		&displayName,
		&inviteStatus,
		&invitedBy,
		&out.CreatedAt,
		&labelsJSON,
		&expiresAt,
		&accessLabelsJSON,
	}, extra...)
	if err := row.Scan(dest...); err != nil {
		return err
	}
	if expiresAt.Valid {
		out.InviteExpiresAt = expiresAt.Time
	}
	if accountID.Valid {
		out.AccountID = domain.AccountID(accountID.String)
	}
	if externalID.Valid {
		out.ExternalID = domain.ExternalSubject(externalID.String)
	}
	if displayName.Valid {
		out.DisplayName = domain.DisplayName(displayName.String)
	}
	if inviteStatus.Valid {
		out.InviteStatus = domain.InviteStatus(inviteStatus.String)
	}
	if invitedBy.Valid {
		out.InvitedBy = domain.UserID(invitedBy.String)
	}
	labels, err := unmarshalLabels(labelsJSON)
	if err != nil {
		return err
	}
	out.Labels = labels
	out.AccessLabels, err = unmarshalLabels(accessLabelsJSON)
	if err != nil {
		return err
	}
	return nil
}

func scanUserWithCreated(row scanner, out *domain.User, created *bool) error {
	return scanUserInto(row, out, created)
}

func scanUserWithInserted(row scanner, out *domain.User, inserted *bool) error {
	return scanUserWithCreated(row, out, inserted)
}

func nullableInvitedBy(id domain.UserID) any {
	if id == "" {
		return nil
	}
	return string(id)
}

// escapeLikePattern экранирует служебные знаки LIKE, чтобы образец искался как
// СИМВОЛЫ.
//
// Без этого ввод `%` находил бы всех, а `_` — любой одиночный знак: поиск
// отвечал бы не на тот вопрос, который задали, и выглядел бы при этом
// работающим. Обратный слэш экранируется первым — иначе экранирующий знак,
// добавленный следующими заменами, сам оказался бы экранирован.
var likePatternEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

func escapeLikePattern(s string) string { return likePatternEscaper.Replace(s) }

// RemoveMembership — снять членство человека в названном аккаунте.
//
// Один стейтмент: «человека здесь больше нет» выражается отсутствием строки, и
// проверка-перед-снятием была бы check-then-act (ban #10) — между вопросом и
// снятием членство успевает появиться повторным приглашением.
//
// Идемпотентность здесь не свойство кода, а свойство предмета: снятие
// отсутствующего членства и есть достигнутая цель. Поэтому 0 строк — не ошибка,
// а второй законный исход, и вызывающий отличает их по признаку возврата.
//
// Строка `users` не читается и не пишется: исключение — действие над ЧЛЕНСТВОМ.
// Колонка `users.account_id` намеренно остаётся как есть — она легаси-поле
// перехода и называет один аккаунт из многих; править её отсюда значило бы
// менять предмет, которого этот вызов не касается.
func (w *userWriter) RemoveMembership(ctx context.Context, userID domain.UserID, accountID domain.AccountID) (bool, error) {
	if err := w.membershipWriter.requireMembershipAccount(ctx, accountID); err != nil {
		return false, err
	}
	// Подсказка ставится ДО стейтмента: отказ придёт на COMMIT, и к тому моменту
	// ни человек, ни аккаунт из аргументов уже недоступны отображению ошибок.
	w.membershipWriter.membershipHint = string(userID) + "|" + string(accountID)
	// СНЯТИЕ УЧАСТИЯ ОБЕСЦЕНИВАЕТ НЕВЫКУПЛЕННОЕ ПРИГЛАШЕНИЕ — ОДНИМ ОПЕРАТОРОМ
	// (приёмка ID-MAIL-1, §10 п. 16, MAIL-24/MAIL-46).
	//
	// # Что было бы без второго плеча
	//
	// Строка приглашения ГЛОБАЛЬНА, членства — по аккаунту. Сняв членство и
	// оставив строку PENDING, мы оставляем приглашение выкупаемым: первый вход
	// человека переводит строку в ACTIVE и со-коммитит указатель на ТОТ САМЫЙ
	// аккаунт, из которого его только что исключили. Это и есть предъявитель,
	// переживший снятие участия, — и заметить его неоткуда: отказа нет,
	// красного нет, человек просто оказывается там, где ему быть не положено.
	//
	// # Почему «когда членств не осталось», а не «всегда»
	//
	// Человека приглашают в НЕСКОЛЬКО аккаунтов одной строкой. Обесценив её при
	// исключении из одного, мы отняли бы у него приглашение в остальные —
	// молча. Условие «не осталось ни одного членства» и есть исход глагола,
	// сформулированный по существу: человек перестал быть участником ГДЕ БЫ ТО
	// НИ БЫЛО.
	//
	// # Почему один оператор, а не два
	//
	// Между снятием членства и обесцениванием строки нет окна, в котором
	// активация увидела бы членств ноль и срок живым: оба плеча — одна команда,
	// её снимок общий (запрет #10). Читать-решать-писать здесь дало бы гонку
	// ровно с первым входом — тем самым, ради которого срок и вводится.
	//
	// Срок ставится `now()`, а не обнуляется в NULL и не удаляется: NULL означает
	// «срок не назначен» и активацию НЕ отвергает.
	const q = `
		WITH gone AS (
			DELETE FROM memberships
			 WHERE user_id = $1 AND account_id = $2
			RETURNING 1
		), expired AS (
			UPDATE users u
			   SET invite_expires_at = now()
			 WHERE u.id = $1
			   AND u.invite_status = 'PENDING'
			   AND EXISTS (SELECT 1 FROM gone)
			   AND NOT EXISTS (
			         SELECT 1 FROM memberships m
			          WHERE m.user_id = $1
			            AND NOT (m.account_id = $2)
			       )
			RETURNING 1
		)
		SELECT (SELECT count(*) FROM gone), (SELECT count(*) FROM expired)`
	var removed, expired int
	if err := w.tx.QueryRow(ctx, q, string(userID), string(accountID)).Scan(&removed, &expired); err != nil {
		return false, mapErr(err, "Membership.Remove", string(userID)+"|"+string(accountID))
	}
	return removed > 0, nil
}
