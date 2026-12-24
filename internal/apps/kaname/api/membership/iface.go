// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package membership — MembershipService: чтение принадлежности человека
// аккаунту на аккаунт-скоупных путях.
//
// # Аккаунтный допуск и область подтверждённого входа
//
// На аккаунтных путях входная дверь проверяет `viewer` на аккаунте из пути.
// Сценарий подтверждает область входа и повторяет проверку допуска на снимке,
// где читаются членства.
//
// Прямое следствие, названное вслух: служба НЕ регистрируется на внутреннем
// слушателе. Регистрация неделима по методам — общий слой переписывает ВСЕ
// методы дескриптора, — а на внутреннем слушателе края нет; значит у этих чтений
// там не осталось бы никакой проверки прав вовсе.
package membership

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	repomembership "github.com/PRO-Robotech/kaname/internal/repo/kaname/membership"
)

// Repo / Session — порты, объявленные ЗДЕСЬ, в use-case, и узкие намеренно:
// довод и его цена записаны у самого порта (`repo/kaname/membership`).
type (
	Repo    = repomembership.Repo
	Session = repomembership.Session
)

type membershipRead struct {
	Session
	login    authzguard.ReadLogin
	verified bool
}

func (r membershipRead) requireViewer(ctx context.Context, account domain.AccountID) error {
	allowed, err := r.CheckAccountViewer(ctx, r.login.Subject, account)
	if err != nil {
		return authzguard.AuthzBackendUnavailable()
	}
	if !allowed {
		return authzguard.PermissionDenied()
	}
	return nil
}

func openMembershipRead(ctx context.Context, repo Repo) (membershipRead, error) {
	s, err := repo.MembershipReader(ctx)
	if err != nil {
		return membershipRead{}, err
	}
	sessions, _ := s.(authzguard.OperationSessions)
	login, verified, err := authzguard.ResolveReadLogin(ctx, sessions)
	if err != nil {
		s.Close(ctx)
		return membershipRead{}, err
	}
	return membershipRead{Session: s, login: login, verified: verified}, nil
}
