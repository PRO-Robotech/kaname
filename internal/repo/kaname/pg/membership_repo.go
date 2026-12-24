// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

// membership_repo.go — чтение принадлежности человека аккаунту.
//
// # НЕСУЩЕЕ СВОЙСТВО: ключ сужения стоит в УСЛОВИИ ОТБОРА, а не в проверке после
//
// Оба аккаунт-скоупных запроса несут `m.account_id = $1` первым условием, свой
// список — `m.user_id = $1`. Значит чужих строк они не читают ВОВСЕ — и
// различию неоткуда взяться ни в теле ответа, ни во времени его получения. Это
// сильнее проверки после чтения: проверку можно забыть в следующей ветке, а
// условие отбора забыть нельзя — без него запрос не соберётся.
//
// Отсюда же следует полоса ответа одиночного чтения: well-formed идентификатор
// членства ЧУЖОГО аккаунта даёт `ErrNotFound` не потому, что вызывающий проверен
// и отвергнут, а потому, что запрос эту строку не выбирает. Идентификатор
// членства вычислим посторонним из пары «человек × аккаунт», поэтому различимый
// ответ здесь был бы полным межаккаунтным оракулом — перебирать нечего, адрес
// строится арифметикой.
//
// # Имя аккаунта — зеркало, и оно читается СОЕДИНЕНИЕМ, а не вторым запросом
//
// Аккаунт живёт в той же БД, и ссылка на него — настоящий внешний ключ. Второй
// запрос за именем дал бы окно, в котором имя относится к другому моменту, чем
// строка членства, и заплатил бы за это обращением на каждую строку страницы.

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/membership"
)

// MembershipReader открывает чтение членств.
//
// Отдельный корень, а не метод общего `kaname.Reader`: см. `membership.Repo` —
// там названы и довод, и его цена.
func (r *Repository) MembershipReader(ctx context.Context) (membership.Session, error) {
	tx, err := r.master.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return nil, mapErr(err, "", "")
	}
	return &membershipSession{tx: tx}, nil
}

// MembershipReader for account-scoped reads pins the model and the data
// together. The subject-only ListMine retains the narrow repository path.
func (r *PrimaryAccountDecisions) MembershipReader(ctx context.Context) (membership.Session, error) {
	reader, _, err := r.beginRead(ctx)
	if err != nil {
		return nil, err
	}
	return &membershipSession{tx: reader.tx, checker: reader}, nil
}

type membershipSession struct {
	tx      pgx.Tx
	checker authzguard.RelationChecker
}

func (s *membershipSession) CheckAccountViewer(ctx context.Context, subject string, account domain.AccountID) (bool, error) {
	if s.checker == nil {
		return false, iamerr.ErrUnavailable
	}
	var active bool
	err := s.tx.QueryRow(ctx, "SELECT ("+decisionScopes+")[1]", []string{"account"}, []string{string(account)}, domain.ClusterSingletonID).Scan(&active)
	if err != nil {
		return false, errors.Join(iamerr.ErrUnavailable, err)
	}
	if !active {
		return false, nil
	}
	return authzguard.ViewerOnSnapshot(ctx, s.checker, subject, "account:"+string(account))
}

func (s *membershipSession) Memberships() membership.ReaderIface { return &membershipReader{tx: s.tx} }
func (s *membershipSession) Close(ctx context.Context)           { _ = s.tx.Rollback(ctx) }

func (s *membershipSession) OperationSession(ctx context.Context, user domain.UserID, session domain.HumanSessionID, credential string) (domain.HumanSessionID, domain.OperationScope, bool, error) {
	return operationSessionQ(ctx, s.tx, user, session, credential)
}

type membershipReader struct{ tx pgx.Tx }

// membershipCols — проекция ОДНА на все три чтения.
//
// Одиночное чтение, список аккаунта и свой список отдают одно сообщение с
// одинаково заполненными полями, и держится это тем, что колонки объявлены
// один раз: расхождение проекций законно только там, где контракт назвал их
// разными, а он их разными не называет.
const membershipCols = `m.id, m.account_id, COALESCE(a.name, ''), m.user_id, m.state,
	COALESCE(m.invited_by, ''), m.created_at, m.updated_at`

// membershipFrom — источник строк всех чтений.
const membershipFrom = `FROM memberships m JOIN accounts a ON a.id = m.account_id
 JOIN kaname.active_account_ids live_account ON live_account.account_id = m.account_id`

// A historical create result is a snapshot of the invitation. Only live
// reads attach current suspension information on the same transaction.
const membershipReadCols = membershipCols + `, access_view.suspended, access_view.revision`
const membershipReadFrom = membershipFrom + `
 LEFT JOIN LATERAL kaname.membership_access_status(m.account_id,m.user_id,m.id) access_view ON true`

func membershipDestination(m *domain.Membership) []any {
	return []any{&m.ID, &m.AccountID, &m.AccountName, &m.UserID, &m.State,
		&m.InvitedBy, &m.CreatedAt, &m.UpdatedAt}
}

func scanMembership(row pgx.Row) (domain.Membership, error) {
	var m domain.Membership
	err := row.Scan(membershipDestination(&m)...)
	return m, err
}

func scanCurrentMembership(row pgx.Row) (domain.Membership, error) {
	var m domain.Membership
	var suspended *bool
	var revision *int64
	if err := row.Scan(append(membershipDestination(&m), &suspended, &revision)...); err != nil {
		return domain.Membership{}, err
	}
	if m.State == domain.MembershipStateActive {
		if suspended == nil || revision == nil || *revision < 0 {
			return domain.Membership{}, iamerr.ErrUnavailable
		}
		m.Access = &domain.MembershipAccessStatus{Suspended: *suspended, Revision: *revision}
	} else if suspended != nil || revision != nil {
		return domain.Membership{}, iamerr.ErrUnavailable
	}
	return m, nil
}

func (r *membershipReader) Get(
	ctx context.Context, accountID domain.AccountID, id domain.MembershipID,
) (domain.Membership, error) {
	if accountID == "" {
		// Пустой аккаунт означал бы «любой», то есть ровно межаккаунтное чтение.
		// Отказ здесь — не перестраховка: сигнатура требует аккаунт, и пустое
		// значение до запроса доходить не должно.
		return domain.Membership{}, iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument account_id")
	}
	q := fmt.Sprintf(`SELECT %s %s WHERE m.account_id = $1 AND m.id = $2`,
		membershipReadCols, membershipReadFrom)
	m, err := scanCurrentMembership(r.tx.QueryRow(ctx, q, string(accountID), string(id)))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// ОДИН И ТОТ ЖЕ текст для двух положений — «членство чужого аккаунта»
			// и «членства нет нигде», — и он подставляет ЗАПРОШЕННЫЙ
			// идентификатор, а не вырезанный и не внутреннее имя таблицы.
			// Различимый ответ выдал бы ровно то, что сужение отбора и
			// закрывает.
			return domain.Membership{}, iamerr.Wrapf(iamerr.ErrNotFound, "Membership %s not found", id)
		}
		return domain.Membership{}, mapErr(err, "", string(id))
	}
	return m, nil
}

func (r *membershipReader) List(
	ctx context.Context, f membership.ListFilter,
) ([]domain.Membership, string, error) {
	if f.AccountID == "" {
		return nil, "", iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument account_id")
	}
	// page_size вне [0..1000] ОТВЕРГАЕТСЯ, а не подрезается: молчаливое зажатие
	// отдаёт не ту страницу, о которой просили.
	pageSize, err := effectivePageSize(f.PageSize)
	if err != nil {
		return nil, "", err
	}

	conditions := []string{"m.account_id = $1"}
	args := []any{string(f.AccountID)}
	argIdx := 2

	// Белый список терма и объявленный оператор живут В ОДНОМ месте
	// (`membership.ParseListFilter`) и зовутся отсюда же: адаптер остаётся
	// авторитетным, а разбор не удваивается.
	ast, ferr := membership.ParseListFilter(f.Filter)
	if ferr != nil {
		return nil, "", ferr
	}
	if ast != nil {
		// Оператор уже проверен разбором; здесь применяется РАЗОБРАННЫЙ узел
		// целиком, а не одно его значение, — иначе оператор потерялся бы вместе
		// со значением.
		frag, fargs := ast.ToSQLOn(membership.FilterColumnUserID, argIdx)
		conditions = append(conditions, frag)
		args = append(args, fargs...)
		argIdx += len(fargs)
	}

	// Курсор. Разобранный имеет приоритет: путь, который его задаёт, токена не
	// передаёт вовсе — но порядок назван явно, чтобы это было свойством кода.
	switch {
	case f.After != nil:
		conditions = append(conditions,
			fmt.Sprintf("(m.created_at, m.id) > ($%d, $%d)", argIdx, argIdx+1))
		args = append(args, f.After.CreatedAt, f.After.ID)
		argIdx += 2
	case f.PageToken != "":
		ts, id, derr := decodePageToken(f.PageToken)
		if derr != nil {
			return nil, "", iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument page_token")
		}
		conditions = append(conditions,
			fmt.Sprintf("(m.created_at, m.id) > ($%d, $%d)", argIdx, argIdx+1))
		args = append(args, ts, id)
		argIdx += 2
	}

	// Порядок обхода — тот же, что у объявленного индекса
	// `memberships_account_cursor_idx (account_id, created_at, id)`: ведущее
	// равенство по аккаунту, за ним ключи курсора подряд и в согласованном
	// направлении.
	q := fmt.Sprintf(`SELECT %s %s WHERE %s ORDER BY m.created_at ASC, m.id ASC LIMIT $%d`,
		membershipReadCols, membershipReadFrom, strings.Join(conditions, " AND "), argIdx)
	args = append(args, pageSize+1)

	rows, err := r.tx.Query(ctx, q, args...)
	if err != nil {
		return nil, "", mapErr(err, "", "")
	}
	defer rows.Close()

	out := []domain.Membership{}
	for rows.Next() {
		m, serr := scanCurrentMembership(rows)
		if serr != nil {
			return nil, "", mapErr(serr, "", "")
		}
		out = append(out, m)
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

// ListMine — страница членств НАЗВАННОГО человека (IAM-ID-2, стадия S2).
//
// Человек стоит в WHERE первым условием — тем же приёмом, что аккаунт у
// аккаунт-скоупных чтений: строки других людей запрос не выбирает вовсе.
// Разбор курсора и предел страницы — ТЕ ЖЕ функции, что у списка аккаунта:
// второй кодек разошёлся бы с первым молча, на валидном входе оба отвечают
// «валидно».
func (r *membershipReader) ListMine(
	ctx context.Context, userID domain.UserID, page membership.MinePage,
) ([]domain.Membership, string, error) {
	if userID == "" {
		// Пустой человек означал бы «любой», то есть ровно тот межаккаунтный
		// перечень, которого на этой поверхности не бывает.
		return nil, "", iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument user_id")
	}
	pageSize, err := effectivePageSize(page.PageSize)
	if err != nil {
		return nil, "", err
	}

	conditions := []string{"m.user_id = $1"}
	args := []any{string(userID)}
	argIdx := 2
	if page.AccountID != "" {
		conditions = append(conditions, "m.account_id = $2")
		args = append(args, string(page.AccountID))
		argIdx++
	}
	if page.PageToken != "" {
		ts, id, derr := decodePageToken(page.PageToken)
		if derr != nil {
			return nil, "", iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument page_token")
		}
		conditions = append(conditions,
			fmt.Sprintf("(m.created_at, m.id) > ($%d, $%d)", argIdx, argIdx+1))
		args = append(args, ts, id)
		argIdx += 2
	}

	// Порядок обхода — тот же, что у объявленного индекса
	// `memberships_user_cursor_idx (user_id, created_at, id)`: ведущее
	// равенство по человеку, за ним ключи курсора подряд.
	q := fmt.Sprintf(`SELECT %s %s WHERE %s ORDER BY m.created_at ASC, m.id ASC LIMIT $%d`,
		membershipReadCols, membershipReadFrom, strings.Join(conditions, " AND "), argIdx)
	args = append(args, pageSize+1)

	rows, err := r.tx.Query(ctx, q, args...)
	if err != nil {
		return nil, "", mapErr(err, "", "")
	}
	defer rows.Close()

	out := []domain.Membership{}
	for rows.Next() {
		m, serr := scanCurrentMembership(rows)
		if serr != nil {
			return nil, "", mapErr(serr, "", "")
		}
		out = append(out, m)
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
