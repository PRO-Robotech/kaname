// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package membership

// list.go — ListMembershipsUseCase: страница членств НАЗВАННОГО аккаунта.

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/scopedpage"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	repomembership "github.com/PRO-Robotech/kaname/internal/repo/kaname/membership"
)

type ListMembershipsUseCase struct{ repo Repo }

const membershipPagePrefix = "ml1."

func NewListMembershipsUseCase(r Repo) *ListMembershipsUseCase {
	return &ListMembershipsUseCase{repo: r}
}

// Execute — страница членств одного аккаунта.
//
// # ПОРЯДОК: ФОРМА РАНЬШЕ ВСЕГО ОСТАЛЬНОГО, И ЭТО В ЭТОЙ ЖЕ ФУНКЦИИ
//
// Вопрос «правильно ли составлен запрос» имеет ОДИН ответ для всех вызывающих,
// поэтому отвечать на него надо раньше, чем на любой другой. Проверка стоит
// здесь, а не только в адаптере: путь, который до адаптера не доходит, её бы не
// исполнил, и один и тот же мусорный курсор получал бы разный ответ в
// зависимости от того, что вызывающему выдано.
//
// Разбор курсора зовётся ТОТ ЖЕ, что исполняется на пути чтения: второго кодека
// не заводится — он разошёлся бы с первым молча, потому что на валидном входе
// оба отвечают «валидно».
//
// Входная дверь проверяет право на аккаунт из пути. Подтверждённая область
// входа ограничивает чтение этого аккаунта и продолжение страницы.
func (u *ListMembershipsUseCase) Execute(
	ctx context.Context, f repomembership.ListFilter,
) ([]domain.Membership, string, error) {
	after, err := scopedpage.Parse(membershipPagePrefix, f.PageToken, int64(f.PageSize))
	if err != nil {
		return nil, "", err
	}
	if err := shared.ValidateAccountID(string(f.AccountID)); err != nil {
		return nil, "", err
	}
	// Терм и оператор — тем же разбором, что исполнится в адаптере. Отказ
	// СИНХРОННЫЙ и не оплачивается обращением к хранилищу.
	if _, err := repomembership.ParseListFilter(f.Filter); err != nil {
		return nil, "", shared.MapRepoErr(err)
	}

	rd, err := openMembershipRead(ctx, u.repo)
	if err != nil {
		return nil, "", shared.MapRepoErr(err)
	}
	defer rd.Close(ctx)
	if !rd.verified || !rd.login.Allows(f.AccountID) {
		return []domain.Membership{}, "", nil
	}
	if err := rd.requireViewer(ctx, f.AccountID); err != nil {
		return nil, "", err
	}
	visibility, err := rd.MembershipVisibility(ctx, f.AccountID, "")
	if err != nil {
		return nil, "", shared.MapRepoErr(err)
	}
	view := scopedpage.View{Prefix: membershipPagePrefix, Login: rd.login, Account: f.AccountID, Filter: f.Filter, Visibility: visibility}
	f.PageToken, err = view.Unwrap(ctx, f.PageToken, after)
	if err != nil {
		return nil, "", err
	}

	rows, next, err := rd.Memberships().List(ctx, f)
	if err != nil {
		return nil, "", shared.MapRepoErr(err)
	}
	next, err = view.Wrap(ctx, next)
	if err != nil {
		return nil, "", err
	}
	return rows, next, nil
}
