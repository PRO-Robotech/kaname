// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package account

// list_all_operations.go — ListAllOperationsUseCase backing
// AccountService.ListAllOperations.
//
// Account-scoped public feed: returns ALL IAM operations whose denormalized
// operations.account_id == the given account (corelib ListFilter.AccountID,
// DB-level partial-index filter — not software aggregation).
// This is the server-side scope the IAM "Operations" nav page consumes; the VPC
// client-side fan-out pattern does not apply (IAM is not project-scoped).
//
// Authorisation = "cluster-admin OR self (account owner) OR account-admin (FGA
// admin@account)" — the same authority rule as access_binding.requireAccountAdmin
// / ListByAccount. Distinct from the per-resource AccountService.ListOperations,
// which filters by the account's own resource_id rows.
//
// ЯРУС: административный, и потому выдача здесь НЕ сужается по создателю
// операции — в отличие от всех per-resource списков, которые сужены
// (operations.ListForCaller). Обоснование — сама политика ярусов: администратор
// аккаунта может всё в пределах аккаунта, каскадом; аудит чужих действий внутри
// СВОЕЙ тенантности — это и есть предмет данного RPC («ListAll»), а не побочный
// эффект. Сужение по создателю сделало бы его тождественным per-resource списку
// и убрало бы единственную поверхность, на которой владелец аккаунта видит, что
// в его аккаунте происходило.
//
// Прежняя редакция этого комментария обосновывала отсутствие фильтра «паритетом
// с существующими per-resource списками». После их сужения такое обоснование
// стало ложным, поэтому заменено на настоящее — ярус доступа.
//
// Границы яруса: гейт ниже пропускает ТОЛЬКО кластерного администратора,
// владельца аккаунта и делегированного администратора аккаунта. Обычный тенант с
// правом на список сюда не попадает вовсе.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/PRO-Robotech/corelib/operations"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// ListAllOperationsUseCase aggregates every IAM operation of one account scope.
type ListAllOperationsUseCase struct {
	repo      Repo
	opsRepo   operations.Repo
	relations clients.RelationStore
	logger    *slog.Logger
}

// NewListAllOperationsUseCase wires the use-case.
func NewListAllOperationsUseCase(r Repo, opsRepo operations.Repo) *ListAllOperationsUseCase {
	return &ListAllOperationsUseCase{repo: r, opsRepo: opsRepo}
}

// WithRelationStore wires the FGA client for the delegated account-admin path.
// When unset (unit tests / degraded mode) only the account owner is allowed
// (fail-closed for non-owners).
func (u *ListAllOperationsUseCase) WithRelationStore(relations clients.RelationStore, logger *slog.Logger) *ListAllOperationsUseCase {
	u.relations = relations
	u.logger = logger
	return u
}

// Execute returns the account-scoped operations (cursor-paginated) and the
// next_page_token. Malformed account id → InvalidArgument (first statement);
// missing / forbidden account → PermissionDenied (existence hiding, parity with
// requireAccountAdmin).
func (u *ListAllOperationsUseCase) Execute(ctx context.Context, accountID string, pageSize int64, pageToken string) ([]operations.Operation, string, error) {
	if err := shared.ValidateAccountID(accountID); err != nil {
		return nil, "", err
	}
	if err := authzguard.RequireAuthenticated(ctx); err != nil {
		return nil, "", err
	}
	if pages, ok := u.opsRepo.(shared.AuditOperations); ok {
		filter := operations.ListFilter{AccountID: accountID, PageSize: pageSize, PageToken: pageToken}
		return pages.AuditOperationsPage(ctx, iamv1.AccountService_ListAllOperations_FullMethodName, filter,
			func(ctx context.Context, repo Repo, relations clients.RelationStore) error {
				view := *u
				view.repo = repo
				if u.relations != nil {
					view.relations = relations
				}
				return view.requireAccountViewAuthority(ctx, accountID, true)
			})
	}
	if err := u.requireAccountViewAuthority(ctx, accountID, false); err != nil {
		return nil, "", err
	}

	ops, next, err := u.opsRepo.List(ctx, operations.ListFilter{
		AccountID: accountID,
		PageSize:  pageSize,
		PageToken: pageToken,
	})
	if err != nil {
		// Classified by what the STORE answered, never by whether a cursor was
		// supplied — see shared.MapOperationsListErr.
		return nil, "", shared.MapOperationsListErr(err)
	}
	return ops, next, nil
}

// requireAccountViewAuthority admits cluster administrators, account owners,
// and delegated account administrators. A delegated audit page repeats the
// public door's v_list check on the page snapshot.
//
// Mirrors access_binding.requireAccountAdmin. Missing account → PermissionDenied
// (existence-leak prevention: a stranger cannot distinguish missing vs forbidden).
func (u *ListAllOperationsUseCase) requireAccountViewAuthority(ctx context.Context, accountID string, recheckList bool) error {
	open := u.repo.Reader
	if primary, ok := u.repo.(interface {
		ReaderFromPrimary(context.Context) (Reader, error)
	}); ok {
		open = primary.ReaderFromPrimary
	}
	rd, err := open(ctx)
	if err != nil {
		return shared.MapRepoErr(err)
	}
	defer func() { _ = rd.Rollback(ctx) }()

	acct, gerr := rd.Accounts().Get(ctx, domain.AccountID(accountID))
	if gerr != nil {
		// Исходы чтения разведены, и это тот же довод, что у вопроса о правах
		// ниже: отказ терминален, неполадка — нет. Схлопнув их, надзор выдавал
		// терминальный вердикт на преходящую беду, и аудитор, читающий операции
		// аккаунта, на недоступности хранилища заключал, что доступа нет.
		//
		// ПРОМАХ остаётся отказом в правах намеренно — это скрытие
		// существования, и ответ обязан быть ПОБАЙТОВО тем же, что у настоящего
		// отказа, иначе посторонний отличает «нет» от «нету» (задача kacho#2585).
		if errors.Is(gerr, iamerr.ErrNotFound) {
			return authzguard.PermissionDenied()
		}
		return shared.MapRepoErr(gerr)
	}

	// Path 0 — cluster-admin short-circuit: a cluster-admin may audit ANY
	// account's operations even without a per-account admin-tuple. nil-safe inside
	// IsClusterAdminE (unwired relations → (false, nil) → fall through).
	//
	// E-форма: исходов у надзора три. Путь 2 ниже свой отказ уже разводит, но он
	// спрашивает про ДРУГОЙ кортеж — ответив на него «нет», хранилище оставило бы
	// неполадку надзора невидимой, и аудитор прочитал бы её как «не положено».
	admin, aerr := authzguard.IsClusterAdminE(ctx, u.relations)
	if aerr != nil {
		return authzguard.AuthzBackendUnavailable()
	}
	if admin {
		return nil
	}

	// Path 1 — owner of the Account.
	if authzguard.IsSelf(ctx, "user", string(acct.OwnerUserID)) {
		return nil
	}

	// Path 2 — delegated admin via FGA.
	//
	// Исходы вопроса разведены: «хранилище ответило нет» и «хранилище не
	// ответило» — разные отказы. Прежде здесь стояло `if cerr == nil && allowed`,
	// после чего управление уходило на безусловный `PermissionDenied` — то есть
	// неполадка хранилища прав сообщала аудитору, что ему не положено, и повтор
	// выглядел бессмысленным.
	if u.relations != nil {
		if subject, ok := authzguard.PrincipalSubject(ctx); ok {
			object := fmt.Sprintf("account:%s", strings.ToLower(accountID))
			allowed, cerr := u.relations.Check(ctx, subject, "admin", object)
			if cerr == nil && allowed && recheckList {
				allowed, cerr = u.relations.Check(ctx, subject, "v_list", object)
			}
			if cerr != nil {
				return authzguard.AuthzBackendUnavailable()
			}
			if allowed {
				return nil
			}
		}
	}

	return authzguard.PermissionDenied()
}
