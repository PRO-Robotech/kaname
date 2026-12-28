// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package service_account

// create.go — CreateServiceAccountUseCase.

import (
	"context"
	"fmt"
	"log/slog"
	"reflect"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	corevalidate "github.com/PRO-Robotech/corelib/validate"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/types/known/anypb"
)

// ObjectReconciler — narrow port (rbac-contract-a-fix, C-01b): SYNCHRONOUSLY
// materialize the per-object access of every binding whose selector matches the
// freshly-created iam_service_account, right after Create commits. The flat
// rights model dropped the `<rel> from account` ACCESS cascade on
// iam_service_account, so the per-object tuple is materialized per-object; the
// sync call closes the GET-after-create race the async drain would otherwise lose.
// Implemented by reconcile.Reconciler. nil-safe (reconcile event + sweep backstop).
type ObjectReconciler interface {
	// ReconcileObjectForward is the ADDITIVE forward fast-path for the freshly-created
	// service-account-AS-OBJECT (iam.serviceAccount): it materializes ONLY that new SA's
	// per-object owner/admin tuples across the matching bindings while holding NO
	// advisory lock at all (neither EXCLUSIVE nor SHARE, no O(scope) recompute); the throughput fix for the owner-tuple
	// materialization lag under a parallel SA-create burst. It transparently delegates to
	// the FULL ReconcileObject if the object already has members (delete-stale guard).
	ReconcileObjectForwardNoStale(ctx context.Context, objectType, objectID string) error
	// ReconcileObjectForward — СТОРОЖЕВОЙ вход того же прохода: он сперва читает,
	// есть ли у объекта члены, и при непустом наборе уходит на полный проход ради
	// снятия устаревших. Пути СОЗДАНИЯ он не нужен (доказательство — выше), но
	// остаётся в порту: его зовёт правка того же пакета, где прежние факты есть
	// и снятие устаревших — как раз предмет.
	ReconcileObjectForward(ctx context.Context, objectType, objectID string) error
	// ReconcileObject is the FULL EXCLUSIVE object-fan-out (async at-least-once backstop —
	// delete-stale / audit / sweep), driven by the reconcile worker off the co-committed
	// reconcile-outbox event, not the create hot-path.
	ReconcileObject(ctx context.Context, objectType, objectID string) error
}

// ServiceAccountCreateCommand commits the account, audit, hierarchy and
// reconcile events in the transaction that verifies the issuer and grant.
type ServiceAccountCreateCommand interface {
	CreateServiceAccount(context.Context, domain.ServiceAccount, domain.Subject) (domain.ServiceAccount, error)
}

type CreateServiceAccountUseCase struct {
	createCommandSelected bool
	createCommand         ServiceAccountCreateCommand
	crudConfigured        bool
	crudFactory           kanamerepo.ServiceAccountCreateWriterFactory
	repo                  Repo
	opsRepo               operations.Repo
	// Optional FGA hierarchy-tuple writer. Writes
	// `iam_service_account:<id>#account@account:<acc>` after a successful
	// INSERT so iam_service_account-scoped authz cascades resolve.
	relations  clients.RelationStore
	reconciler ObjectReconciler // rbac-contract-a-fix — optional, nil-safe
	logger     *slog.Logger
}

func NewCreateServiceAccountUseCase(r Repo, opsRepo operations.Repo) *CreateServiceAccountUseCase {
	return &CreateServiceAccountUseCase{repo: r, opsRepo: opsRepo}
}

// WithServiceAccountCreateCommand selects the signed command at composition.
func (u *CreateServiceAccountUseCase) WithServiceAccountCreateCommand(command ServiceAccountCreateCommand) *CreateServiceAccountUseCase {
	if value := reflect.ValueOf(command); value.Kind() == reflect.Pointer && value.IsNil() {
		command = nil
	}
	u.createCommandSelected = true
	u.createCommand = command
	return u
}

// WithRelationStore wires the service-account→account hierarchy-tuple writer.
func (u *CreateServiceAccountUseCase) WithRelationStore(relations clients.RelationStore, logger *slog.Logger) *CreateServiceAccountUseCase {
	u.relations = relations
	u.logger = logger
	return u
}

// WithObjectReconciler wires the post-commit synchronous per-object materializer
// (rbac-contract-a-fix, C-01b). nil-safe.
func (u *CreateServiceAccountUseCase) WithObjectReconciler(r ObjectReconciler) *CreateServiceAccountUseCase {
	u.reconciler = r
	return u
}

func (u *CreateServiceAccountUseCase) Execute(ctx context.Context, sa domain.ServiceAccount) (*operations.Operation, error) {
	// Anti-anonymous: anonymous ServiceAccount.Create would create a persistent backdoor.
	if err := authzguard.RequireAuthenticated(ctx); err != nil {
		return nil, err
	}
	if sa.AccountID == "" {
		return nil, shared.InvalidArg("account_id", "account_id required")
	}
	if err := shared.ValidateAccountID(string(sa.AccountID)); err != nil {
		return nil, err
	}
	// Идентификатор рождается ДО проверки имени намеренно: пустое имя — законный
	// вход создания и означает «назови сам», а умолчание производится ОТ
	// ИДЕНТИФИКАТОРА, значит подставить его раньше нечем (kacho#1279).
	saID := ids.NewID(domain.PrefixServiceAccount)
	sa.Name = domain.SvcAccountName(corevalidate.NameOrDefault(string(sa.Name), saID))

	if err := sa.Validate(); err != nil {
		return nil, shared.MapValidationErr(err)
	}
	if len(sa.AccessLabels) > 0 && u.createCommand == nil {
		return nil, shared.MapRepoErr(iamerr.Wrapf(iamerr.ErrFailedPrecondition, "Protected accessLabels writer unavailable"))
	}
	op, err := operations.NewFromContext(ctx,
		domain.PrefixOperationIAM,
		fmt.Sprintf("Create service account %s", sa.Name),
		// account_id denormalized (D-8) — surfaces in the account-scoped list.
		&iamv1.CreateServiceAccountMetadata{ServiceAccountId: saID, AccountId: string(sa.AccountID)},
	)
	if err != nil {
		return nil, err
	}
	attachOperation, err := shared.AdmitResourceCreation(ctx, u.opsRepo, op)
	if err != nil {
		return nil, err
	}
	actor := authzguard.PrincipalUserID(ctx)
	sa.ID = domain.ServiceAccountID(saID)
	// Факт создателя (kaname#1003, Р4) — принципал вызова, а не поле запроса
	// (анти-подмена): каким бы путём ни пришло право создавать, создатель тот,
	// кто вызвал. Ведение по роли создателя получает только учётка, но факт
	// пишется на каждом создании.
	principal := operations.PrincipalFromContext(ctx)
	sa.CreatedBy = creatorOf(principal)
	snapshot, hasSnapshot := authzsnapshot.FromContext(ctx)
	shared.RunOperation(ctx, u.opsRepo, op.ID, func(ctx context.Context) (*anypb.Any, error) {
		ctx = attachOperation(ctx)
		ctx = operations.WithPrincipal(ctx, principal)
		if u.createCommandSelected && hasSnapshot {
			pinned, err := authzsnapshot.WithContext(ctx, snapshot)
			if err != nil {
				return nil, err
			}
			ctx = pinned
		}
		return u.doCreate(ctx, sa, actor)
	})
	return &op, nil
}

func (u *CreateServiceAccountUseCase) doCreate(ctx context.Context, sa domain.ServiceAccount, actor string) (*anypb.Any, error) {
	var created domain.ServiceAccount
	var err error
	if u.createCommandSelected {
		if u.createCommand == nil {
			return nil, shared.MapRepoErrAt(ctx, iamerr.ErrUnavailable)
		}
		sa.Enabled = true
		created, err = u.createCommand.CreateServiceAccount(ctx, sa, grantpolicy.Actor(ctx))
		err = shared.MapRepoErrAt(ctx, err)
	} else {
		created, err = u.createWithWriter(ctx, sa, actor)
	}
	if err != nil {
		return nil, err
	}

	u.reconcileObject(ctx, "iam.serviceAccount", string(created.ID))
	return marshalSA(created)
}

func (u *CreateServiceAccountUseCase) createWithWriter(ctx context.Context, sa domain.ServiceAccount, actor string) (domain.ServiceAccount, error) {
	return shared.DoWithOperationTx(ctx, u.crudRepo(sa),
		func(ctx context.Context, w Writer) (domain.ServiceAccount, error) {
			inserted, ierr := w.ServiceAccountsW().Insert(ctx, sa)
			if ierr != nil {
				return domain.ServiceAccount{}, ierr
			}
			if aerr := w.EmitAuditEvent(ctx, service.AuditEvent{
				EventType:       auditEventServiceAccountCreated,
				TenantAccountID: string(inserted.AccountID),
				Payload: map[string]any{
					"actor":         actor,
					"resource_type": "service_account",
					"resource_id":   string(inserted.ID),
					"account_id":    string(inserted.AccountID),
					"name":          string(inserted.Name),
				},
			}); aerr != nil {
				return domain.ServiceAccount{}, aerr
			}
			// FGA service-account→account hierarchy parent-pointer intent co-committed
			// in the SAME writer-tx (запрет #10). Under the FLAT rights model
			// (Contract-A) the `<rel> from account` ACCESS cascade on
			// iam_service_account was removed, so this parent-pointer is the
			// hierarchy/ownership lineage edge only — it no longer grants access. The
			// owner's/creator's actual access is materialized per-object by the
			// reconciler (see the reconcile-event emit below).
			if ferr := w.EmitFGARelationWrite(ctx, []service.RelationTuple{
				{User: "account:" + string(inserted.AccountID), Relation: "account", Object: "iam_service_account:" + string(inserted.ID)},
			}); ferr != nil {
				return domain.ServiceAccount{}, ferr
			}
			// rbac-contract-a-fix (forward-mat, C-01b): co-commit a reconcile event in
			// the SAME writer-tx (ban #10) so the reconciler materializes the owner
			// `*.*` per-object admin/v_* tuple on iam_service_account:<id> — the access
			// the flat model's removed `from account` cascade no longer derives.
			if rerr := w.EmitReconcileEvent(ctx, shared.ReconcileEventUpsert, "iam.serviceAccount", string(inserted.ID)); rerr != nil {
				return domain.ServiceAccount{}, rerr
			}
			return inserted, nil
		})
}

// reconcileObject runs the post-commit synchronous per-object materialization via the
// ADDITIVE forward fast-path (nil-safe, non-fatal — logs and proceeds; the co-committed
// reconcile event + periodic sweep are the at-least-once backstop).
func (u *CreateServiceAccountUseCase) reconcileObject(ctx context.Context, objectType, objectID string) {
	if u.reconciler == nil {
		return
	}
	if rerr := u.reconciler.ReconcileObjectForwardNoStale(ctx, objectType, objectID); rerr != nil && u.logger != nil {
		u.logger.Error("service_account create: object forward reconcile failed (event/sweep will retry)",
			"object_type", objectType, "object_id", objectID, "err", rerr)
	}
}

// creatorOf — субъект-создатель из принципала вызова (kaname#1003, Р4). Вид
// вне закрытого набора «человек | учётка» создателя не даёт: нулевое значение
// значит «создатель не записан», и по роли создателя такую учётку не ведёт
// никто — ошибка уходит в сторону отказа, а не выдачи.
func creatorOf(p operations.Principal) domain.Subject {
	switch domain.SubjectType(p.Type) {
	case domain.SubjectTypeUser, domain.SubjectTypeServiceAccount:
		if p.ID != "" {
			return domain.Subject{Type: domain.SubjectType(p.Type), ID: domain.SubjectID(p.ID)}
		}
	}
	return domain.Subject{}
}
