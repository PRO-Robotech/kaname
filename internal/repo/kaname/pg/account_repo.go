// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

// account_repo.go — pgxpool-impl for account.ReaderIface / WriterIface.
//
// Reader / Writer run over an arbitrary pgx.Tx (read-only / RW); outbox emit
// is a separate step driven by the use-case (see tx.go).
//
// Within-service refs — DB-level invariants:
//   - UNIQUE (name) — accounts_name_unique → 23505 → ErrAlreadyExists.
//   - FK accounts_owner_fk on users(id) RESTRICT — 23503 → ErrFailedPrecondition.
//   - Delete-non-empty (projects/SAs/groups/custom-roles) — atomic
//     DELETE-WHERE-NOT-EXISTS (see Delete below): 0 rows RETURNING + probe to
//     distinguish NotFound vs FailedPrecondition.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/corelib/db/pgfault"
	"github.com/PRO-Robotech/corelib/pagetoken"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/account"
)

// accountReader — Get/List/ExistsByName поверх pgx.Tx (read-only или RW).
type accountReader struct {
	tx pgx.Tx
}

const accountCols = "id, name, description, labels, owner_user_id, created_at, access_labels"

// accountUpdateQ — оператор записи аккаунта. СТАТИЧЕСКИЙ: набор колонок известен
// компилятору, применимость поля приезжает параметром (kacho#2065; разбор —
// `mutable_triplet_update.go`). `owner_user_id` неизменяем и в перечень не
// входит — вызывающий отвергает его до записи.
const accountUpdateQ = `UPDATE accounts SET` + mutableTripletSetSQL +
	` WHERE id = $1 AND EXISTS (SELECT 1 FROM kaname.active_account_ids s WHERE s.account_id = accounts.id) RETURNING ` + accountCols

// Get — well-formed-but-absent → NotFound с "Account <id> not found".
func (r *accountReader) Get(ctx context.Context, id domain.AccountID) (domain.Account, error) {
	q := fmt.Sprintf(`SELECT %s FROM accounts WHERE id = $1 AND EXISTS (SELECT 1 FROM kaname.active_account_ids s WHERE s.account_id = accounts.id)`, accountCols)
	row := r.tx.QueryRow(ctx, q, string(id))
	a, err := scanAccount(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.Account{}, iamerr.Wrapf(iamerr.ErrNotFound, "Account %s not found", id)
		}
		return domain.Account{}, mapErr(err, "", string(id))
	}
	return a, nil
}

// AccountCreationCompletion checks the account and its operation-generated
// default project in one primary snapshot. The signed create stamps both rows
// with the same transaction time.
func (r *Repository) AccountCreationCompletion(ctx context.Context, accountID domain.AccountID, projectID domain.ProjectID, ownerID domain.UserID) (domain.Account, error) {
	const query = `SELECT ` + accountCols + ` FROM ONLY kaname.accounts a
		WHERE a.id = $1 AND a.owner_user_id = $3
		AND EXISTS (
			SELECT 1 FROM ONLY kaname.projects p
			WHERE p.id = $2 AND p.account_id = a.id AND p.created_at = a.created_at
		)`
	a, err := scanAccount(r.master.QueryRow(ctx, query, string(accountID), string(projectID), string(ownerID)))
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Account{}, iamerr.ErrNotFound
	}
	if err != nil {
		return domain.Account{}, mapErr(err, "", string(accountID))
	}
	return a, nil
}

// List — cursor-based pagination + опционально filter по name (минимальный фильтр).
// Простой List без полного filter-парсера (он живет в corelib и нужен для
// API-уровня; здесь — внутренняя CQRS-iface).
func (r *accountReader) List(ctx context.Context, f account.ListFilter) ([]domain.Account, string, error) {
	pageSize, err := effectivePageSize(f.PageSize) // reject >max, no silent clamp
	if err != nil {
		return nil, "", err
	}

	conditions := []string{"EXISTS (SELECT 1 FROM kaname.active_account_ids s WHERE s.account_id = accounts.id)"}
	args := []any{}
	argIdx := 1
	if f.EffectiveAccountID != "" {
		conditions = append(conditions, fmt.Sprintf("accounts.id = $%d", argIdx))
		args = append(args, string(f.EffectiveAccountID))
		argIdx++
	}
	if f.Filter != "" {
		ast, ferr := parseListFilter(f.Filter, "name")
		if ferr != nil {
			return nil, "", ferr
		}
		if ast != nil {
			frag, fargs := listFilterSQL(ast, argIdx)
			conditions = append(conditions, frag)
			args = append(args, fargs...)
			argIdx += len(fargs)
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
	// не после него: постфильтр по видимости теряет всякий аккаунт, перед которым
	// лежит больше `page_size` невидимых предшественников — он до фильтра просто
	// не доезжает.
	//
	// Обе колонки сравнения — `id`: аккаунт сам себе аккаунт, поэтому «аккаунт
	// строки назван» и «названа сама строка» здесь про одну и ту же величину.
	//
	// nil — не сужать (администратор облака); непустой указатель с пустыми
	// наборами не называет ни одной строки и потому не пропускает ни одной.
	if f.Candidates != nil {
		conditions = append(conditions,
			fmt.Sprintf("(id = ANY($%d) OR id = ANY($%d))", argIdx, argIdx+1))
		args = append(args, nonNilStrings(f.Candidates.AccountIDs), nonNilStrings(f.Candidates.ObjectIDs))
		argIdx += 2
	}

	where := "WHERE " + strings.Join(conditions, " AND ")
	q := fmt.Sprintf(`SELECT %s FROM accounts %s ORDER BY created_at ASC, id ASC LIMIT $%d`,
		accountCols, where, argIdx)
	args = append(args, pageSize+1)

	rows, err := r.tx.Query(ctx, q, args...)
	if err != nil {
		return nil, "", mapErr(err, "", "")
	}
	defer rows.Close()

	var out []domain.Account
	for rows.Next() {
		a, err := scanAccount(rows)
		if err != nil {
			return nil, "", mapErr(err, "", "")
		}
		out = append(out, a)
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

// ExistsByName — отдельный метод iface; use-case'ы его не используют
// (запрет #10: UNIQUE-конструкция на DB-уровне — единственный backstop).
func (r *accountReader) ExistsByName(ctx context.Context, name domain.AccountName) (bool, error) {
	var exists bool
	err := r.tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM accounts WHERE name = $1)`, string(name)).
		Scan(&exists)
	if err != nil {
		return false, mapErr(err, "", string(name))
	}
	return exists, nil
}

// CountAccountsByOwner — COUNT(*) accounts WHERE owner_user_id = $1. Backs the
// RC-5 "owns-zero-accounts" bootstrap gate (use-case #10-safe read: it gates a
// bootstrap that re-checks the DB UNIQUE/FK invariants on write, not a
// software-only mutation guard). Unknown user → 0 (no error).
func (r *accountReader) CountAccountsByOwner(ctx context.Context, ownerUserID domain.UserID) (int, error) {
	var n int
	err := r.tx.QueryRow(ctx,
		`SELECT count(*) FROM accounts WHERE owner_user_id = $1`, string(ownerUserID)).
		Scan(&n)
	if err != nil {
		return 0, mapErr(err, "", string(ownerUserID))
	}
	return n, nil
}

// accountWriter — DML над accounts через writer-TX. Embeds accountReader
// (G.2 — writer видит свои writes в рамках той же TX).
type accountWriter struct {
	accountReader
	parallelPersonal bool
	// ownerFKHintSink — optional back-pointer into the enclosing writeTx (set by
	// writeTx.AccountsW). accounts_owner_fk is DEFERRABLE INITIALLY DEFERRED, so an
	// owner that does not exist is NOT caught by this INSERT statement — the 23503
	// surfaces at COMMIT. On a successful (deferred) INSERT we record the owner id
	// here so writeTx.Commit can render the canonical "User <id> not found" text if
	// the deferred FK fires at commit-time (otherwise the raw pgx error would hit
	// the sentinel-only INTERNAL fallback in shared.MapRepoErr).
	ownerFKHintSink *string
}

// accountInsertHint — подсказка отказа уникальности вставки аккаунта:
// идентификатор и имя через `|`. Ни один из них `|` не содержит: идентификатор
// принимается только в форме генератора, имя — по RFC 1123.
func accountInsertHint(id domain.AccountID, name domain.AccountName) string {
	return string(id) + "|" + string(name)
}

// splitAccountInsertHint — обратный разбор. Короткая форма — одно имя, как её
// передаёт правка имени, — возвращает пустой идентификатор.
func splitAccountInsertHint(hint string) (id, name string) {
	id, name, ok := strings.Cut(hint, "|")
	if !ok {
		return "", hint
	}
	return id, name
}

// Insert — INSERT INTO accounts ... RETURNING (id, created_at).
// CreatedAt здесь явно проставляется в UTC для детерминированности тестов.
//
// Здесь стояла ссылка на одноимённую запись СОСЕДНЕГО сервиса как на образец
// паритета, и она указывала на полирепо-путь, которого в дереве нет с переезда
// в монорепо. Следить за таким утверждением некому дважды: приватный адаптер
// чужого сервиса меняется своей полосой, а по коду сервисы друг от друга не
// зависят вовсе. Довод «UTC ради детерминированности» самодостаточен и в чужом
// подтверждении не нуждается (kacho#1951).
func (w *accountWriter) Insert(ctx context.Context, a domain.Account) (domain.Account, error) {
	return w.insertAt(ctx, a, time.Now().UTC())
}

// Prepared CRUD передаёт время из закрытой программы. Старый Insert сохраняет свои часы.
func (w *accountWriter) insertAt(ctx context.Context, a domain.Account, now time.Time) (domain.Account, error) {
	if len(a.AccessLabels) != 0 {
		return domain.Account{}, iamerr.Wrapf(iamerr.ErrInvalidArg, "Account use of accessLabels requires the signed creation writer")
	}
	labelsJSON, err := marshalLabels(a.Labels)
	if err != nil {
		return domain.Account{}, iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument labels: %s", err.Error())
	}
	// ON CONFLICT DO NOTHING БЕЗ ЦЕЛИ — арбитрами служат ОБА ключа вставки
	// (`accounts_pkey` и `accounts_name_unique`; других уникальных ключей у
	// таблицы нет), и столкновение по любому из них возвращает НОЛЬ строк, не
	// обрывая транзакцию. Несущих причин две, и обе — порядок, а не проглатывание:
	//
	//   - ключ имени создан в схеме раньше первичного, и база проверяет его
	//     первым; побайтовый повтор создания (тот же id и то же имя) без арбитра
	//     по id отказывался бы текстом имени (AID-13). Какой ключ занят, решает
	//     чтение идентификатора ниже — тем же порядком «сначала id»;
	//   - личный аккаунт регистрации перебирает свободное имя ТОЙ ЖЕ транзакцией
	//     (`user.BootstrapPersonalResourcesTx`, Ф4 Р9): сырое 23505 сделало бы
	//     транзакцию негодной до конца её тела, а ноль строк оставляет её годной
	//     для следующей попытки. Занятость имени судит само ограничение (ban #10).
	//
	// Гонку одного id решает та же спекулятивная вставка (AID-14): конкурирующая
	// незафиксированная строка дожидается своего исхода до решения арбитра.
	// Конфликт с реестром выданных — по-прежнему отказ его ключа из триггера: он
	// арбитром не является и поднимается как 23505.
	q := fmt.Sprintf(`
		INSERT INTO accounts (id, name, description, labels, owner_user_id, created_at)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT DO NOTHING
		RETURNING %s`, accountCols)
	if w.parallelPersonal {
		q = "SELECT " + accountCols + " FROM kaname.authority_parallel_personal_insert_account_v2($1,$2,$3,$4,$5,$6)"
	}

	row := w.tx.QueryRow(ctx, q,
		string(a.ID), string(a.Name), string(a.Description), labelsJSON,
		string(a.OwnerUserID), now,
	)
	out, err := scanAccount(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Account{}, w.insertConflict(ctx, a)
	}
	if err != nil {
		// Прочие UNIQUE (ключ реестра выданных из триггера) / FK / CHECK — через
		// mapErr с verbatim-text hint'ами.
		switch pgfault.Classify(err).Class {
		case pgfault.Unique:
			// Подсказка несёт И идентификатор, И имя: ключ реестра выданных
			// поднимается триггером, и текст обязан не зависеть от того, какой
			// ключ сработал.
			return domain.Account{}, mapErr(err, "", accountInsertHint(a.ID, a.Name))
		case pgfault.ForeignKey:
			return domain.Account{}, mapErr(err, "", string(a.OwnerUserID)) // accounts_owner_fk → "User <id> not found"
		case pgfault.Check:
			return domain.Account{}, mapErr(err, "", "")
		}
		return domain.Account{}, mapErr(err, "", string(a.ID))
	}
	// Deferred accounts_owner_fk: the INSERT succeeded but the owner-existence
	// check runs at COMMIT. Record the owner id so writeTx.Commit can produce the
	// canonical "User <id> not found" text on a commit-time 23503.
	if w.ownerFKHintSink != nil {
		*w.ownerFKHintSink = string(a.OwnerUserID)
	}
	return out, nil
}

// insertConflict — какой ключ занял вставку, ответившую нолём строк. Арбитров
// два (первичный и имени), и порядок ответа — «сначала идентификатор» (AID-13):
// занятый id называется идентификатором, иначе занятым было имя. Транзакция
// после нуля строк годна, поэтому чтение идёт ею же и видит строку, решившую
// арбитра: она зафиксирована к моменту решения.
//
// Признак — ErrAlreadyExists в обеих ветвях, текст — тот же, что у сырого
// 23505 соответствующего ключа (`uniqueText`), так что контракт глагола
// Create по столкновению не меняется. Если строку, решившую арбитр по id,
// успели удалить между вставкой и чтением, ответ назовёт имя; повтор вставки
// тем же id отвергнется ключом реестра выданных текстом идентификатора.
func (w *accountWriter) insertConflict(ctx context.Context, a domain.Account) error {
	var idTaken bool
	if err := w.tx.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM accounts WHERE id = $1)`, string(a.ID)).Scan(&idTaken); err != nil {
		return mapErr(err, "", string(a.ID))
	}
	if idTaken {
		return iamerr.Wrapf(iamerr.ErrAlreadyExists, "Account %s already exists", string(a.ID))
	}
	return iamerr.Wrapf(iamerr.ErrAlreadyExists, "%s", accountNameTakenText(string(a.Name)))
}

// Update — UPDATE на mutable полях (name, description, labels). owner_user_id
// hard-immutable — отвергнут на sync-уровне use-case'а (ErrInvalidArg), сюда
// не доходит.
//
// Mask может содержать "name" / "description" / "labels"; пустой mask
// (full-PATCH) применяется как «обновить все три». Caller (use-case) уже
// отфильтровал immutable.
func (w *accountWriter) Update(ctx context.Context, a domain.Account, updateMask []string) (domain.Account, error) {
	labelsJSON, err := marshalLabels(a.Labels)
	if err != nil {
		return domain.Account{}, iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument labels: %s", err.Error())
	}

	args, changed, err := mutableTripletUpdateArgs(
		string(a.ID), string(a.Name), string(a.Description), labelsJSON, updateMask)
	if err != nil {
		return domain.Account{}, err
	}
	if !changed {
		// Mask без mutable-полей → no-op; вернуть текущую row.
		return w.Get(ctx, a.ID)
	}

	row := w.tx.QueryRow(ctx, accountUpdateQ, args...)
	out, err := scanAccount(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.Account{}, iamerr.Wrapf(iamerr.ErrNotFound, "Account %s not found", a.ID)
		}
		return domain.Account{}, mapErr(err, "", string(a.Name))
	}
	return out, nil
}

const accountDeletionHoldSQL = `CASE
  WHEN EXISTS (SELECT 1 FROM projects         WHERE account_id = $1) THEN '` + string(iamerr.HoldProjects) + `'
  WHEN EXISTS (SELECT 1 FROM service_accounts WHERE account_id = $1) THEN '` + string(iamerr.HoldServiceAccounts) + `'
  WHEN EXISTS (SELECT 1 FROM groups           WHERE account_id = $1) THEN '` + string(iamerr.HoldGroups) + `'
  WHEN EXISTS (SELECT 1 FROM roles            WHERE account_id = $1) THEN '` + string(iamerr.HoldCustomRoles) + `'
  ELSE ''
END`

// Delete — атомарный DELETE-WHERE-NOT-EXISTS (запрет #10 — within-service refs
// обязаны держаться на DB-уровне).
//
// Сначала пытаемся DELETE с гвардом NOT EXISTS на projects/service_accounts/
// groups/roles. Если 0 rows — это либо «не существует», либо «есть дети» —
// проверяем через `SELECT EXISTS(... id=$1)` и возвращаем соответствующий sentinel:
//   - row есть   → есть хотя бы один child → ErrFailedPrecondition
//   - row нет    → ErrNotFound
//
// Это race-safe: DELETE атомарен (row-level lock на конкретной row + sub-SELECT
// EXISTS в одной WHERE-clause), параллельная попытка Insert-child будет либо
// до DELETE (тогда не пройдет FK ON DELETE RESTRICT и DELETE упадет сам), либо
// после (тогда дочерний INSERT не пройдет FK на удаленный account_id, 23503).
//
// **Замечание**: можно было бы положиться **только** на FK RESTRICT (Postgres
// поднимет 23503 при попытке DELETE с детьми), но тогда точный текст ошибки
// зависит от того, какой child-FK сработал первым — недетерминирован. Атомарный
// gate с custom-text дает стабильное сообщение, FK остается backstop'ом для
// race-конкурента.
func (w *accountWriter) Delete(ctx context.Context, id domain.AccountID) error {
	const q = `
		WITH del AS (
			DELETE FROM accounts a
			WHERE a.id = $1 AND EXISTS (SELECT 1 FROM kaname.active_account_ids s WHERE s.account_id = a.id)
			  AND NOT EXISTS (SELECT 1 FROM projects         WHERE account_id = $1)
			  AND NOT EXISTS (SELECT 1 FROM service_accounts WHERE account_id = $1)
			  AND NOT EXISTS (SELECT 1 FROM groups           WHERE account_id = $1)
			  AND NOT EXISTS (SELECT 1 FROM roles            WHERE account_id = $1)
			RETURNING 1
		)
		SELECT
		  (SELECT count(*) FROM del)::int AS deleted,
		  EXISTS(SELECT 1 FROM accounts WHERE id = $1 AND EXISTS (SELECT 1 FROM kaname.active_account_ids s WHERE s.account_id = accounts.id)) AS account_exists,
		  ` + accountDeletionHoldSQL + ` AS holds
	`
	var (
		deleted       int
		accountExists bool
		hold          iamerr.HoldKind
	)
	// Оператор — под точкой сохранения: отказ ключа `*_account_fk` (держащий
	// зафиксирован после снимка охраны) отменяется до точки, и остаток
	// дочитывается той же формой, что у охраны (kaname#725, Р2).
	return deleteUnderSavepoint(ctx, w.tx, "Account.Delete", string(id), func(sp pgx.Tx) error {
		err := sp.QueryRow(ctx, q, string(id)).
			Scan(&deleted, &accountExists, &hold)
		if err != nil {
			return mapErr(err, "Account.Delete", string(id))
		}
		if deleted == 1 {
			return nil
		}
		// Не удалили: либо нет, либо есть дети. Probe-результаты выше.
		if !accountExists {
			return iamerr.Wrapf(iamerr.ErrNotFound, "Account %s not found", id)
		}
		// Полоса — «ещё ссылаются» с видом держащего, как у ветвей ключей в
		// `fkText`: признак `REFERENCE_IN_USE` у отказа охраны и у отказа гонки
		// один (kaname#725, Р3). Порядок видов — прежний.
		if hold != "" {
			return heldRefusal(hold, string(id))
		}
		// Race: row исчез между DELETE-step и probe-SELECT (другой коммит). NotFound.
		return iamerr.Wrapf(iamerr.ErrNotFound, "Account %s not found", id)
	})
}

// LockForRemoval — см. порт. После consumer admission берём строку аккаунта,
// затем перечень участников: вставка членства берёт ключевой
// замок той же строки (`memberships_account_fk`) и сериализуется со снятием
// (kaname#664, Р6).
func (w *accountWriter) LockForRemoval(ctx context.Context, id domain.AccountID) ([]domain.UserID, error) {
	// Admission предшествует parent row: FK writer уже входит до своего row wait.
	if _, err := w.tx.Exec(ctx, `SELECT kaname.authority_parent_prelock_admit_v3()`); err != nil {
		return nil, mapErr(err, "", string(id))
	}
	var one int
	err := w.tx.QueryRow(ctx, `SELECT 1 FROM accounts WHERE id = $1 AND EXISTS (SELECT 1 FROM kaname.active_account_ids s WHERE s.account_id = accounts.id) FOR UPDATE`, string(id)).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, iamerr.Wrapf(iamerr.ErrNotFound, "Account %s not found", id)
	}
	if err != nil {
		return nil, mapErr(err, "Account.Delete", string(id))
	}
	// The new statement sees children committed before the account lock was
	// acquired. Refuse before draining the account's bindings and tuple ledger.
	// The final DELETE still checks the children and retains its FK backstop.
	var hold iamerr.HoldKind
	if err = w.tx.QueryRow(ctx, `SELECT `+accountDeletionHoldSQL, string(id)).Scan(&hold); err != nil {
		return nil, mapErr(err, "Account.Delete", string(id))
	}
	if hold != "" {
		return nil, nameHold(ctx, w.tx, heldRefusal(hold, string(id)), string(id))
	}
	rows, err := w.tx.Query(ctx,
		`SELECT user_id FROM memberships WHERE account_id = $1 ORDER BY user_id`, string(id))
	if err != nil {
		return nil, mapErr(err, "Account.Delete", string(id))
	}
	defer rows.Close()
	var out []domain.UserID
	for rows.Next() {
		var uid string
		if err := rows.Scan(&uid); err != nil {
			return nil, mapErr(err, "Account.Delete", string(id))
		}
		out = append(out, domain.UserID(uid))
	}
	if err := rows.Err(); err != nil {
		return nil, mapErr(err, "Account.Delete", string(id))
	}
	return out, nil
}

// LockOwner — см. порт. Ключевой замок (`FOR KEY SHARE`) — тот же, что берёт
// внешний ключ владельца при вставке аккаунта, только раньше и с текстом:
// отсутствие строки отвечает «User <id> not found» с кодом предусловия, тем же
// текстом, что отказ ключа `accounts_owner_fk` на фиксации.
func (w *accountWriter) LockOwner(ctx context.Context, owner domain.UserID) error {
	// Admission предшествует parent row: FK writer уже входит до своего row wait.
	if _, err := w.tx.Exec(ctx, `SELECT kaname.authority_parent_prelock_admit_v3()`); err != nil {
		return mapErr(err, "", string(owner))
	}
	var one int
	err := w.tx.QueryRow(ctx, `SELECT 1 FROM users WHERE id = $1 FOR KEY SHARE`, string(owner)).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return iamerr.Wrapf(iamerr.ErrFailedPrecondition, "User %s not found", owner)
	}
	if err != nil {
		return mapErr(err, "", string(owner))
	}
	return nil
}

// ---- helpers ---------------------------------------------------------------

type scanner interface {
	Scan(dest ...any) error
}

func scanAccount(row scanner) (domain.Account, error) {
	var (
		a                            domain.Account
		labelsJSON, accessLabelsJSON []byte
	)
	err := row.Scan(
		(*string)(&a.ID),
		(*string)(&a.Name),
		(*string)(&a.Description),
		&labelsJSON,
		(*string)(&a.OwnerUserID),
		&a.CreatedAt,
		&accessLabelsJSON,
	)
	if err != nil {
		return domain.Account{}, err
	}
	a.Labels, err = unmarshalLabels(labelsJSON)
	if err != nil {
		return domain.Account{}, err
	}
	a.AccessLabels, err = unmarshalLabels(accessLabelsJSON)
	if err != nil {
		return domain.Account{}, err
	}
	return a, nil
}

func marshalLabels(l domain.Labels) ([]byte, error) {
	if len(l) == 0 {
		return []byte(`{}`), nil
	}
	// stable map для предсказуемого вывода (JSON-объект сам по себе unordered,
	// но driver-level marshalling может варьироваться — encode'им через
	// map[string]string).
	m := make(map[string]string, len(l))
	for k, v := range l {
		m[string(k)] = string(v)
	}
	return json.Marshal(m)
}

func unmarshalLabels(b []byte) (domain.Labels, error) {
	if len(b) == 0 {
		return domain.Labels{}, nil
	}
	m := map[string]string{}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("unmarshal labels: %w", err)
	}
	out := make(domain.Labels, len(m))
	for k, v := range m {
		out[domain.LabelKey(k)] = domain.LabelVal(v)
	}
	return out, nil
}

// ---- filter / page-token helpers ------------------------------------------

// Форма курсора объявлена ОДИН раз — в `pkg/pagetoken` (kacho#652). Здесь стоял
// авторитетный кодек, а на границе приложения — его рукописное зеркало, и
// зеркало бежало ПЕРВЫМ: смена формы вносилась бы в два места, и первое же
// пропущенное дало бы ответ, зависящий от того, какой декодер отработал раньше.
func encodePageToken(ts time.Time, id string) string {
	return pagetoken.Encode(pagetoken.Cursor{CreatedAt: ts, ID: id})
}

func decodePageToken(token string) (time.Time, string, error) {
	c, ok := pagetoken.Decode(token)
	if !ok {
		return time.Time{}, "", fmt.Errorf("invalid page_token format")
	}
	if c == nil {
		// Пустой токен сюда не приходит — первую страницу вызывающий не
		// декодирует, — но отсутствие представимо, и молча возвращать нулевое
		// время значило бы выдать «начало эпохи» за границу страницы.
		return time.Time{}, "", fmt.Errorf("invalid page_token format")
	}
	return c.CreatedAt, c.ID, nil
}
