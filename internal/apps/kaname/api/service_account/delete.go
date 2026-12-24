// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package service_account

// delete.go — DeleteServiceAccountUseCase.
// AccessBinding и GroupMember refs — soft-ref на subject_id, проверяются
// атомарно в repo через DELETE WHERE NOT EXISTS (запрет #10).

import (
	"context"
	"fmt"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/operationchange"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/emptypb"
)

type DeleteServiceAccountUseCase struct {
	crudConfigured bool
	crudFactory    kanamerepo.ServiceAccountDeleteWriterFactory
	repo           Repo
	opsRepo        operations.Repo
}

func NewDeleteServiceAccountUseCase(r Repo, opsRepo operations.Repo) *DeleteServiceAccountUseCase {
	return &DeleteServiceAccountUseCase{repo: r, opsRepo: opsRepo}
}

func (u *DeleteServiceAccountUseCase) Execute(ctx context.Context, id domain.ServiceAccountID) (*operations.Operation, error) {
	if err := authzguard.RequireAuthenticated(ctx); err != nil {
		return nil, err
	}
	if err := shared.ValidateResourceID(string(id), domain.PrefixServiceAccount, "service account"); err != nil {
		return nil, err
	}
	rd, err := u.repo.Reader(ctx)
	if err != nil {
		return nil, shared.MapRepoErr(err)
	}
	// WHO may delete this service account is decided by the MODEL: the
	// api-gateway Checks `v_delete@iam_service_account:<service_account_id>`
	// before iam is dialed (§«Авторизация живёт в МОДЕЛИ, а не в
	// самодельных проверках»). The read below is existence/metadata only.
	sa, err := rd.ServiceAccounts().Get(ctx, id)
	_ = rd.Rollback(ctx)
	if err != nil {
		return nil, shared.MapRepoErr(err)
	}
	op, err := operations.NewFromContext(ctx,
		domain.PrefixOperationIAM,
		fmt.Sprintf("Delete service account %s", id),
		// account_id from the loaded SA (sa.AccountID) → account-scoped list.
		&iamv1.DeleteServiceAccountMetadata{ServiceAccountId: string(id), AccountId: string(sa.AccountID)},
	)
	if err != nil {
		return nil, err
	}
	worker, change, err := operationchange.AdmitResourceChange(ctx, u.opsRepo, op)
	if err != nil {
		return nil, err
	}
	actor := authzguard.PrincipalUserID(ctx)
	crudPrincipal := operations.PrincipalFromContext(ctx)
	operations.Run(ctx, worker, op.ID, func(ctx context.Context) (*anypb.Any, error) {
		ctx = operationchange.ResourceWorker(ctx, worker, crudPrincipal)
		return u.doDelete(ctx, id, actor, sa.AccountID, change)
	})
	return &op, nil
}

func (u *DeleteServiceAccountUseCase) doDelete(ctx context.Context, id domain.ServiceAccountID, actor string, accountID domain.AccountID, change kanamerepo.ResourceChange) (*anypb.Any, error) {
	reply, err := anypb.New(&emptypb.Empty{})
	if err != nil {
		return nil, err
	}
	if err := shared.DoWithWriteTxVoid(ctx, u.crudRepo(id),
		func(ctx context.Context, w Writer) error {
			finish, err := change(ctx, w, domain.ResourceRef{Type: "iam.serviceAccount", ID: string(id)}, accountID)
			if err != nil {
				return err
			}
			if derr := w.ServiceAccountsW().Delete(ctx, id); derr != nil {
				return derr
			}
			// Прямую связь Create снимаем здесь по подтверждённому владельцу.
			// Обработчик mirror.delete пересчитывает только факты выдач.
			if ferr := w.EmitFGARelationDelete(ctx, serviceAccountParent(accountID, id)); ferr != nil {
				return ferr
			}
			// Симметрия созданию (kacho#2055): создание со-коммитит событие
			// реконсайла, которым материализуется пообъектный кортеж владельца,
			// — снятие обязано со-коммитить ОТЗЫВ в ту же writer-tx. Каскад
			// `ON DELETE` его не заменяет: он ключуется по идентификатору
			// ПРИВЯЗКИ, а не снятого объекта. Воркер на событие зовёт
			// `ReconcileObject`, а тот на отсутствующем объекте получает пустой
			// желаемый набор — что и есть отзыв.
			if rerr := w.EmitReconcileEvent(ctx, shared.ReconcileEventDelete, "iam.serviceAccount", string(id)); rerr != nil {
				return rerr
			}
			if err := w.EmitAuditEvent(ctx, service.AuditEvent{
				EventType:       auditEventServiceAccountDeleted,
				TenantAccountID: string(accountID),
				Payload: map[string]any{
					"actor":         actor,
					"resource_type": "service_account",
					"resource_id":   string(id),
					"account_id":    string(accountID),
				},
			}); err != nil {
				return err
			}
			return finish(ctx, reply)
		}); err != nil {
		return nil, err
	}
	return reply, nil
}
