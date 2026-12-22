// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

// service_account_repo.go — pgxpool-impl для service_account.ReaderIface / WriterIface.
//
// Ban #10 (within-service refs — DB-уровень):
//   - FK service_accounts_account_fk (23503).
//   - UNIQUE service_accounts_account_name_unique (23505).
//   - Delete: atomic CAS WHERE NOT EXISTS на access_bindings + group_members
//     (subject_type='service_account'/'service_account'). probe для NotFound vs
//     FailedPrecondition + канонический Kachō error-text.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/corelib/db/pgfault"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/service_account"
)

type saReader struct {
	view publicView
	tx   pgx.Tx
}

// saCols — every column a caller of this aggregate is entitled to see.
//
// `enabled` is part of it because it decides whether the account may
// authenticate, and a projection that leaves it out hands every caller the same
// zero value: false for an enabled account and false for a disabled one, with
// nothing able to tell them apart. That is not a missing convenience, it is a
// state nobody downstream can read — including the operator who set it.
const saCols = "id, account_id, name, description, labels, created_at, enabled, access_labels"

// LookupIdentity is for authentication only. Grants on other accounts
// remain usable. Return neither the home account nor its metadata while
// suspended. Even an active principal needs no labels in this projection.
func (r *saReader) LookupIdentity(ctx context.Context, id domain.ServiceAccountID) (domain.ServiceAccount, error) {
	var identity domain.ServiceAccount
	err := r.tx.QueryRow(ctx, `SELECT s.id,s.enabled,coalesce(a.account_id,''),
  CASE WHEN a.account_id IS NOT NULL THEN s.name ELSE '' END,
  CASE WHEN a.account_id IS NOT NULL THEN s.description ELSE '' END
 FROM ONLY kaname.service_accounts s
 LEFT JOIN kaname.active_account_ids a ON a.account_id=s.account_id
 WHERE s.id=$1`, string(id)).Scan((*string)(&identity.ID), &identity.Enabled, (*string)(&identity.AccountID), (*string)(&identity.Name), (*string)(&identity.Description))
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.ServiceAccount{}, iamerr.ErrNotFound
	}
	if err != nil {
		return domain.ServiceAccount{}, mapErr(err, "", string(id))
	}
	return identity, nil
}

func (r *saReader) Get(ctx context.Context, id domain.ServiceAccountID) (domain.ServiceAccount, error) {
	row := r.tx.QueryRow(ctx,
		fmt.Sprintf(`SELECT %s FROM service_accounts WHERE id = $1`+r.view.and(activeAccount), saCols), string(id))
	out, err := scanSA(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.ServiceAccount{}, iamerr.Wrapf(iamerr.ErrNotFound, "ServiceAccount %s not found", id)
		}
		return domain.ServiceAccount{}, mapErr(err, "", string(id))
	}
	return out, nil
}

func (r *saReader) List(ctx context.Context, f service_account.ListFilter) ([]domain.ServiceAccount, string, error) {
	pageSize, err := effectivePageSize(f.PageSize) // kacho-iam#184: reject >max, no silent clamp
	if err != nil {
		return nil, "", err
	}
	conditions := r.view.where(activeAccount)
	args := []any{}
	argIdx := 1
	if f.AccountID != "" {
		conditions = append(conditions, fmt.Sprintf("account_id = $%d", argIdx))
		args = append(args, string(f.AccountID))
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
	// не после него: постфильтр по видимости теряет всякую служебную учётку, перед
	// которой лежит больше `page_size` невидимых предшественников — она до фильтра
	// просто не доезжает.
	//
	// nil — не сужать (администратор облака); непустой указатель с пустыми
	// наборами не называет ни одной строки и потому не пропускает ни одной.
	if f.Candidates != nil {
		conditions = append(conditions,
			fmt.Sprintf("(account_id = ANY($%d) OR id = ANY($%d))", argIdx, argIdx+1))
		args = append(args, nonNilStrings(f.Candidates.AccountIDs), nonNilStrings(f.Candidates.ObjectIDs))
		argIdx += 2
	}

	where := ""
	if len(conditions) > 0 {
		where = "WHERE " + strings.Join(conditions, " AND ")
	}
	q := fmt.Sprintf(`SELECT %s FROM service_accounts %s ORDER BY created_at ASC, id ASC LIMIT $%d`,
		saCols, where, argIdx)
	args = append(args, pageSize+1)

	rows, err := r.tx.Query(ctx, q, args...)
	if err != nil {
		return nil, "", mapErr(err, "", "")
	}
	defer rows.Close()

	var out []domain.ServiceAccount
	for rows.Next() {
		sa, err := scanSA(rows)
		if err != nil {
			return nil, "", mapErr(err, "", "")
		}
		out = append(out, sa)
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

type saWriter struct {
	saReader
}

func (w *saWriter) Insert(ctx context.Context, sa domain.ServiceAccount) (domain.ServiceAccount, error) {
	return w.insertAt(ctx, sa, time.Now().UTC())
}

// Prepared CRUD передаёт время из закрытой программы. Старый Insert сохраняет свои часы.
func (w *saWriter) insertAt(ctx context.Context, sa domain.ServiceAccount, now time.Time) (domain.ServiceAccount, error) {
	labelsJSON, err := marshalLabels(sa.Labels)
	if err != nil {
		return domain.ServiceAccount{}, iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument labels: %s", err.Error())
	}
	q := fmt.Sprintf(`
		INSERT INTO service_accounts (id, account_id, name, description, labels, created_at,
		                              created_by_type, created_by_id)
		VALUES ($1, $2, $3, $4, $5, $6, NULLIF($7, ''), NULLIF($8, ''))
		RETURNING %s`, saCols)
	// Факт создателя (kaname#1003, Р4) — тем же оператором, что строка учётки:
	// учётки без создателя при созданной глаголом не бывает. Пустая пара — NULL
	// обеими колонками (проверка пары в схеме).
	row := w.tx.QueryRow(ctx, q,
		string(sa.ID), string(sa.AccountID), string(sa.Name), string(sa.Description), labelsJSON, now,
		string(sa.CreatedBy.Type), string(sa.CreatedBy.ID),
	)
	out, err := scanSA(row)
	if err != nil {
		// Отсутствующая ссылка называет аккаунт, конфликт имени — учётку.
		hint := string(sa.Name)
		if fault := pgfault.Classify(err); fault.Class == pgfault.ForeignKey && fault.Constraint == "service_accounts_account_fk" {
			hint = string(sa.AccountID)
		}
		return domain.ServiceAccount{}, mapErr(err, "", hint)
	}
	return out, nil
}

// ─── Запись служебной учётки: набор колонок известен КОМПИЛЯТОРУ ────────────
//
// Оператор СТАТИЧЕСКИЙ, и это несущее свойство, а не стиль (задача продукта
// kacho#2058). Прежде список `SET` собирался из маски форматированием строки: какие
// колонки пишет оператор, решалось во время исполнения и не проверялось ни
// типами, ни компилятором. Применимость поля переехала из ТЕКСТА оператора в его
// ПАРАМЕТР: колонка, которую маска не назвала, переписывается сама в себя —
// наблюдаемо это тождественно прежнему поведению.
//
// `enabled` в перечень НЕ входит и входить не должен: на неё повешен триггер
// `AFTER UPDATE OF enabled`, срезающий отчеканенные токены при отключении учётки.
// Появись она среди присваиваний — триггер стал бы рассматривать КАЖДУЮ правку
// имени или меток.
const saUpdateQ = `UPDATE service_accounts SET
	       name        = CASE WHEN $2::boolean THEN $3::text  ELSE name        END,
	       description = CASE WHEN $4::boolean THEN $5::text  ELSE description END,
	       labels      = CASE WHEN $6::boolean THEN $7::jsonb ELSE labels      END
	 WHERE id = $1 RETURNING ` + saCols

const saSetEnabledQ = `UPDATE service_accounts SET enabled = $2 WHERE id = $1 RETURNING ` + saCols

func (w *saWriter) Update(ctx context.Context, sa domain.ServiceAccount, updateMask []string) (domain.ServiceAccount, error) {
	mutableFields := map[string]bool{"name": true, "description": true, "labels": true}
	apply := map[string]bool{}
	if len(updateMask) == 0 {
		for k := range mutableFields {
			apply[k] = true
		}
	} else {
		for _, f := range updateMask {
			if !mutableFields[f] {
				return domain.ServiceAccount{}, iamerr.Wrapf(iamerr.ErrInvalidArg,
					"Illegal argument update_mask field %q", f)
			}
			apply[f] = true
		}
	}
	if !apply["name"] && !apply["description"] && !apply["labels"] {
		return w.Get(ctx, sa.ID)
	}

	// Значение готовится ТОЛЬКО для названного поля: отказ разбора принадлежит
	// полю, которое вызывающий действительно прислал.
	var labelsJSON []byte
	if apply["labels"] {
		var err error
		if labelsJSON, err = marshalLabels(sa.Labels); err != nil {
			return domain.ServiceAccount{}, iamerr.Wrapf(iamerr.ErrInvalidArg,
				"Illegal argument labels: %s", err.Error())
		}
	}

	row := w.tx.QueryRow(ctx, saUpdateQ,
		string(sa.ID),
		apply["name"], string(sa.Name),
		apply["description"], string(sa.Description),
		apply["labels"], labelsJSON,
	)
	out, err := scanSA(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.ServiceAccount{}, iamerr.Wrapf(iamerr.ErrNotFound, "ServiceAccount %s not found", sa.ID)
		}
		return domain.ServiceAccount{}, mapErr(err, "", string(sa.Name))
	}
	return out, nil
}

// SetEnabled writes `enabled` — the state that decides whether this service
// account may authenticate.
//
// One statement, and the argument is the state rather than a transition: the
// row ends up holding what was asked for whether or not it already did. There
// is nothing to serialise here — two callers asking for the same state agree,
// and a compare-and-set would buy no invariant while turning the retry of a
// disable into a failure, which is the direction that must never be hard to
// reach.
//
// What this does NOT settle, and must not be read as settling: the ORDER of two
// opposite requests. That is not decided at this statement — the use-case hands
// the write to a background worker, so request order does not determine commit
// order at all (see set_enabled.go). Nothing available at this layer could fix
// that, and a row lock is not what would.
//
// The whole row comes back so the caller can name the account in an audit
// record without a second read.
func (w *saWriter) SetEnabled(ctx context.Context, id domain.ServiceAccountID, enabled bool) (domain.ServiceAccount, error) {
	row := w.tx.QueryRow(ctx, saSetEnabledQ, string(id), enabled)
	out, err := scanSA(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.ServiceAccount{}, iamerr.Wrapf(iamerr.ErrNotFound, "ServiceAccount %s not found", id)
		}
		return domain.ServiceAccount{}, mapErr(err, "ServiceAccount.SetEnabled", string(id))
	}
	return out, nil
}

// Delete — атомарный DELETE с гвардом NOT EXISTS на access_bindings +
// access_binding_subjects + group_members.
//
// The access_bindings guard covers the legacy subjects[0] projection; the
// access_binding_subjects guard covers subjects[1..N] — an independent grantee of a
// multi-subject binding (migration 0028) the subjects[0]-only guard missed (SEC r8,
// hard-rule #10). The concurrent delete-vs-add-subject window is closed at the DB
// level by the BEFORE DELETE trigger (migration 0050); this software guard is the
// fast common-case reject + canonical error text.
//
// Считаются только ДЕЙСТВУЮЩИЕ выдачи (`revoked_at IS NULL`) — то же условие, что
// у человека, группы и функции триггера (kaname#664, Р10).
func (w *saWriter) Delete(ctx context.Context, id domain.ServiceAccountID) error {
	// Строка учётки под `FOR UPDATE` — ПЕРВЫМ оператором (kaname#986, Д8).
	// Вставка делегирования держит её `FOR KEY SHARE` своим внешним ключом
	// `grant_delegations_active_delegate_fk`; замок ждёт фиксации вставки, и охрана
	// ниже — уже следующий оператор со свежим снимком — видит зафиксированное
	// делегирование и называет его текстом Р6. Без замка охрана судила бы снимок
	// до вставки, а отказ отдал бы ключ общим текстом.
	if _, err := w.tx.Exec(ctx, `SELECT 1 FROM service_accounts WHERE id = $1 FOR UPDATE`, string(id)); err != nil {
		return mapErr(err, "ServiceAccount.Delete", string(id))
	}
	const q = `
		WITH del AS (
			DELETE FROM service_accounts s
			WHERE s.id = $1
			  AND NOT EXISTS (SELECT 1 FROM access_bindings b WHERE b.subject_type = 'service_account' AND b.subject_id = $1 AND b.revoked_at IS NULL)
			  AND NOT EXISTS (SELECT 1 FROM access_binding_subjects s JOIN access_bindings b ON b.id = s.binding_id WHERE s.subject_type = 'service_account' AND s.subject_id = $1 AND b.revoked_at IS NULL)
			  AND NOT EXISTS (SELECT 1 FROM group_members WHERE member_type = 'service_account' AND member_id = $1)
			  AND NOT EXISTS (SELECT 1 FROM grant_delegations g WHERE g.active_delegate_id = $1)
			RETURNING 1
		)
		SELECT
		  (SELECT count(*) FROM del)::int                                                              AS deleted,
		  EXISTS(SELECT 1 FROM service_accounts WHERE id = $1)                                         AS sa_exists,
		  (EXISTS(SELECT 1 FROM access_bindings b
		           WHERE b.subject_type = 'service_account' AND b.subject_id = $1 AND b.revoked_at IS NULL)
		   OR EXISTS(SELECT 1 FROM access_binding_subjects s JOIN access_bindings b ON b.id = s.binding_id
		              WHERE s.subject_type = 'service_account' AND s.subject_id = $1 AND b.revoked_at IS NULL)) AS has_bindings,
		  EXISTS(SELECT 1 FROM group_members WHERE member_type='service_account' AND member_id = $1)                          AS has_group_mems,
		  COALESCE((SELECT g.id FROM grant_delegations g WHERE g.active_delegate_id = $1 ORDER BY g.id LIMIT 1), '')          AS active_delegation
	`
	var (
		deleted                             int
		saExists, hasBindings, hasGroupMems bool
		activeDelegation                    string
	)
	err := w.tx.QueryRow(ctx, q, string(id)).Scan(&deleted, &saExists, &hasBindings, &hasGroupMems, &activeDelegation)
	if err != nil {
		return mapErr(err, "ServiceAccount.Delete", string(id))
	}
	if deleted == 1 {
		return nil
	}
	if !saExists {
		return iamerr.Wrapf(iamerr.ErrNotFound, "ServiceAccount %s not found", id)
	}
	switch {
	// Учётка-делегат действующего делегирования права выдавать (kaname#986, Д8):
	// тот же порядок «сперва отозвать права», что у членства. Держит базу внешний
	// ключ `grant_delegations_active_delegate_fk`; здесь — текст отказа.
	case activeDelegation != "":
		return iamerr.Wrapf(iamerr.ErrFailedPrecondition,
			"service account %s holds an active grant delegation %s; revoke it first", id, activeDelegation)
	case hasBindings:
		return iamerr.Wrapf(iamerr.ErrFailedPrecondition,
			"ServiceAccount %s has active access bindings and cannot be deleted", id)
	case hasGroupMems:
		return iamerr.Wrapf(iamerr.ErrFailedPrecondition,
			"ServiceAccount %s is a member of one or more groups and cannot be deleted", id)
	}
	return iamerr.Wrapf(iamerr.ErrNotFound, "ServiceAccount %s not found", id)
}

func scanSA(row scanner) (domain.ServiceAccount, error) {
	var (
		sa                           domain.ServiceAccount
		labelsJSON, accessLabelsJSON []byte
	)
	err := row.Scan(
		(*string)(&sa.ID),
		(*string)(&sa.AccountID),
		(*string)(&sa.Name),
		(*string)(&sa.Description),
		&labelsJSON,
		&sa.CreatedAt,
		&sa.Enabled,
		&accessLabelsJSON,
	)
	if err != nil {
		return domain.ServiceAccount{}, err
	}
	sa.Labels, err = unmarshalLabels(labelsJSON)
	if err != nil {
		return domain.ServiceAccount{}, err
	}
	sa.AccessLabels, err = unmarshalLabels(accessLabelsJSON)
	if err != nil {
		return domain.ServiceAccount{}, err
	}
	return sa, nil
}
