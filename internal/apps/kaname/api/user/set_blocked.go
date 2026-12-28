// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package user

// set_blocked.go — Block / Unblock: the two explicit actions over the state that
// decides whether a person still participates in an Account.
//
// ЧЕГО ЭТО КАСАЕТСЯ — ЛИЧНОСТИ ЦЕЛИКОМ, а не одного аккаунта (kacho#470/#981).
//
// Строка `users` БОЛЬШЕ НЕ ЕСТЬ ЧЛЕНСТВО. У человека одна строка на всю
// платформу — это держат глобальные ключи `users_identity_email_uniq` и
// `users_identity_external_id_uniq` (миграция 20260823050000), — а
// принадлежность аккаунтам выражается строками `memberships`, которых у него
// может быть несколько. Значит запрет, записанный в состояние строки, достаёт
// до КАЖДОГО аккаунта человека, и администратор одного аккаунта отключает его
// везде.
//
// Это следствие решения владельца «блокировка есть свойство личности»
// (вопрос В-8 приёмки IAM-ID-1), а не побочный эффект: членства при запрете НЕ
// трогаются, и снятие запрета их тоже не трогает.
//
// > [!warning] Здесь стояло обратное, и оно пережило свой предмет
// > Прежняя редакция объявляла запрет пер-аккаунтным: «a block belongs to the
// > Account that issued it, and the admin of Account A cannot switch a person
// > off in Account B». Это было верно ровно до того, как строка перестала быть
// > членством. Утверждение опасно не само по себе, а тем, что читается как
// > действующее ограничение безопасности: следующий, кто придёт сюда за
// > радиусом запрета, принял бы его за факт.
// >
// > Пробы, которые прежняя редакция называла «пиннящими» это свойство
// > (`internal_upsert_blocked_test.go`), идут на подставных портах и потому
// > глобального ключа не видят — зелёными они останутся при любой модели.
// > Радиус запрета утверждается там, где его видно: на настоящей базе
// > (`internal/apps/kaname/api/audit`).
//
// Выдача токена по-прежнему перебирает набор членств и обслуживает первое, что
// может аутентифицироваться (`internal/service/token_enrichment_service.go`),
// отказывая, когда не может ни одно, — но теперь
// «не может ни одно» наступает разом, потому что состояние одно на человека.
//
// WHY NOT A FIELD ON Update. Three reasons, each on its own sufficient:
//
//  1. An empty `update_mask` means full-object replacement by platform
//     convention, and a proto3 enum is indistinguishable from unset. Had the
//     state been added as a maskable field — the obvious design — a client that
//     simply did not fill it in would have blocked the membership, silently and
//     for every user it touched. The field was therefore never added; an action
//     has no mask, so there is nothing to forget.
//  2. "This membership was suspended" is an EVENT, not the editing of an
//     attribute, and the audit trail has to be able to say so. A year from now
//     "who blocked this person, and when" must not be a question you answer by
//     reading diffs.
//  3. It is a change of security posture, and the permission catalog classifies
//     it as such. Routine lifecycle is not in that band, and the two cannot share
//     one RPC. (The step-up floor that classification carries is INTERACTIVE-only
//     — a machine principal is exempt from it by platform rule. It sets what a
//     PERSON must do, not who may do it: that stays `v_update`, decided by the
//     model.)
//
// IDEMPOTENT. The input is the STATE, not a transition: blocking an
// already-blocked membership succeeds and reports it blocked. The direction that
// makes a system safer must never be the one that fails on retry.
//
// ORDER IS NOT GUARANTEED BETWEEN TWO IN-FLIGHT REQUESTS, and the reason is the
// Operation, not the database. The write is handed to a background worker, so
// request order does not decide commit order: an Unblock requested BEFORE a Block
// can commit AFTER it. The operator-visible remedy is the same as everywhere else
// in this platform — read the state back (`Get` reports `inviteStatus`) rather
// than assume the last request sent is the last one applied.
//
// ЧТО БЛОКИРОВКА ДЕЛАЕТ С РАНЕЕ ВЫДАННЫМ (kaname#717). Она отсекает его: в той
// же транзакции, что и состояние строки, ложится отсечка личности
// (`user_token_revocations` и `minted_token_revocations`) единственной дверью
// записи отсечки — тем же механизмом, что у принудительного выхода
// (`ForceLogout`) и снятия личности. Всё, выданное личности ЭТОЙ службой не
// позже момента блокировки, — её токены, её сессии консоли, обновление таких
// сессий — отвергается на предъявлении и на выдаче. Обещание сужено до
// выданного службой: про удостоверения иных издателей оно ничего не утверждает.
//
// Снятие блокировки выданного до неё НЕ возвращает — это свойство, а не
// задержка: `Unblock` возвращает только возможность войти, и после него
// действует лишь полномочие нового входа.
//
// Здесь стояло обратное: «уже выданное здесь не отзывается, отсечка личности
// намеренно не используется — её область вся личность, и она оборвала бы
// сессии человека, законно действующего в другом аккаунте». Довод пережил свой
// предмет: блокировка сама действует на личность целиком (шапка выше), и
// человека, «законно действующего в другом аккаунте», при блокировке нет.
// Вторую запись схема пишет и сама (`user_deactivation_cuts_minted_tokens`);
// дверь пишет обе, и свойство не держится на одном рубеже.

import (
	"context"
	"fmt"
	"log/slog"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/PRO-Robotech/corelib/operations"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/revocationpolicy"
	"github.com/PRO-Robotech/kaname/internal/service"
)

// setInviteStatusUseCase carries both directions. They differ in exactly two
// values — the state written and the event recorded — so they share one
// implementation rather than two that can drift apart.
//
// It is UNEXPORTED, and the two directions are distinct exported types below.
// That is not ceremony: a single exported type would make the two use-cases
// interchangeable to the compiler, and the composition root passes them
// adjacently into the handler. Swapped there, everything still builds, every test
// in this package still passes (they construct the use-cases directly), and
// `:block` quietly becomes `:unblock` — the one mistake that turns the control
// into its own opposite. Distinct types make that a compile error.
type setInviteStatusUseCase struct {
	identityWriter identityWriterSelection
	repo           Repo
	opsRepo        operations.Repo
	target         domain.InviteStatus
}

// BlockUserUseCase — the membership may no longer authenticate into its Account.
type BlockUserUseCase struct {
	setInviteStatusUseCase
}

// UnblockUserUseCase — the membership may authenticate again.
type UnblockUserUseCase struct {
	setInviteStatusUseCase
}

// NewBlockUserUseCase — the membership may no longer authenticate.
func NewBlockUserUseCase(r Repo, opsRepo operations.Repo) *BlockUserUseCase {
	return &BlockUserUseCase{setInviteStatusUseCase{
		repo: r, opsRepo: opsRepo, target: domain.InviteStatusBlocked,
	}}
}

// NewUnblockUserUseCase — the membership may authenticate again.
func NewUnblockUserUseCase(r Repo, opsRepo operations.Repo) *UnblockUserUseCase {
	return &UnblockUserUseCase{setInviteStatusUseCase{
		repo: r, opsRepo: opsRepo, target: domain.InviteStatusActive,
	}}
}

func (u *setInviteStatusUseCase) Execute(ctx context.Context, id domain.UserID) (*operations.Operation, error) {
	// Anti-anonymous floor only. WHO may suspend this membership is decided by
	// the MODEL: the api-gateway Checks `identity_suspender@iam_user:<user_id>`
	// (plus the step-up floor) before iam is dialed — каталог прав,
	// `UserService/Block` и `/Unblock`. Здесь стояло `v_update`, отношение,
	// СНЯТОЕ с этого типа вместе со своим читателем (kacho#1102, kacho#1128, kacho#1258) — §«Авторизация живёт в
	// МОДЕЛИ, а не в самодельных проверках». A second, hand-rolled rule here
	// would not be grantable, scopable, revocable or auditable, and it would lock
	// machine principals out of a control they are entitled to operate.
	if err := authzguard.RequireAuthenticated(ctx); err != nil {
		return nil, err
	}
	if err := shared.ValidateResourceID(string(id), domain.PrefixUser, "user"); err != nil {
		return nil, err
	}

	// Existence + owning account + current state, read before the Operation is
	// minted. Three things depend on it: the Operation metadata carries
	// `account_id` so the account-scoped operations feed includes this action; an
	// id that names nothing gets a synchronous answer instead of an Operation the
	// caller has to go and interpret; and a PENDING invitation is refused
	// synchronously with the reason in words rather than asynchronously from
	// inside a worker.
	//
	// This read is NOT the gate. The invariant it anticipates lives in the write
	// statement itself (`SetInviteStatus`), which is what makes the concurrent
	// case correct — a row that changes underneath this read still cannot be
	// written wrongly.
	rd, err := u.repo.Reader(ctx)
	if err != nil {
		return nil, shared.MapRepoErr(err)
	}
	current, err := rd.Users().Get(ctx, id)
	_ = rd.Rollback(ctx)
	if err != nil {
		return nil, shared.MapRepoErr(err)
	}
	if current.InviteStatus == domain.InviteStatusPending {
		return nil, shared.MapRepoErr(pendingRefusal(id))
	}

	verb, eventType := "Block", auditEventUserBlocked
	if u.target == domain.InviteStatusActive {
		verb, eventType = "Unblock", auditEventUserUnblocked
	}

	op, err := operations.NewFromContext(ctx,
		domain.PrefixOperationIAM,
		fmt.Sprintf("%s user %s", verb, id),
		u.metadata(id, current.AccountID),
	)
	if err != nil {
		return nil, err
	}
	if err := u.opsRepo.Create(ctx, op); err != nil {
		return nil, err
	}

	actor := authzguard.PrincipalUserID(ctx)
	shared.RunOperation(ctx, u.opsRepo, op.ID, func(ctx context.Context) (*anypb.Any, error) {
		return u.doSetInviteStatus(ctx, id, actor, eventType)
	})
	return &op, nil
}

// metadata picks the per-direction Operation metadata message. Two messages
// rather than one with a flag: the operations feed is read by people, and
// «Block» and «Unblock» are different things to find in it.
func (u *setInviteStatusUseCase) metadata(id domain.UserID, accountID domain.AccountID) proto.Message {
	if u.target == domain.InviteStatusActive {
		return &iamv1.UnblockUserMetadata{UserId: string(id), AccountId: string(accountID)}
	}
	return &iamv1.BlockUserMetadata{UserId: string(id), AccountId: string(accountID)}
}

// doSetInviteStatus writes the state and records the event in the SAME writer-tx.
//
// Same transaction on purpose: a state change nobody can account for is worse
// than no state change, and an audit row for a write that rolled back is a lie in
// the opposite direction. Either both land or neither does.
//
// Блокировка в той же транзакции пишет отсечку личности (`cutOffBlockedIdentity`):
// состояние без отсечки оставило бы ранее выданное живым после снятия
// блокировки, отсечка без состояния — заблокировала бы, не сказав об этом.
//
// The audit row is emitted on every accepted call, including one that finds the
// membership already in the requested state. Someone with the authority to do
// this asked for it, and «who tried, and when» is precisely what the trail is for
// — a repeat that leaves no trace is a repeat nobody can see.
func (u *setInviteStatusUseCase) doSetInviteStatus(ctx context.Context, id domain.UserID, actor, eventType string) (*anypb.Any, error) {
	kind := kaname.IdentityUnblock
	if u.target == domain.InviteStatusBlocked {
		kind = kaname.IdentityBlock
	}
	updated, err := shared.DoWithOperationTx(ctx, u.identityWriter.repository(u.repo, kind, id),
		func(ctx context.Context, w Writer) (domain.User, error) {
			row, serr := w.UsersW().SetInviteStatus(ctx, id, u.target)
			if serr != nil {
				return domain.User{}, serr
			}
			if u.target == domain.InviteStatusBlocked {
				if cerr := cutOffBlockedIdentity(ctx, w, id, actor); cerr != nil {
					return domain.User{}, cerr
				}
			}
			if aerr := w.EmitAuditEvent(ctx, service.AuditEvent{
				EventType:       eventType,
				TenantAccountID: string(row.AccountID),
				Payload: map[string]any{
					// WHO. The verified caller identity, never a value from the
					// request body.
					"actor": actor,
					// WHOM. The membership acted upon, and the tenancy it is in.
					"resource_type": "user",
					"resource_id":   string(row.ID),
					"account_id":    string(row.AccountID),
					// The state the membership was left in. Not the email or the
					// display name: those are mutable and personal — the trail
					// carries no PII and keys on the id, which stays true.
					"invite_status": string(row.InviteStatus),
				},
			}); aerr != nil {
				return domain.User{}, aerr
			}
			return row, nil
		})
	if err != nil {
		return nil, err
	}
	return marshalUser(updated)
}

// cutOffBlockedIdentity — отсечка личности на момент блокировки (kaname#717).
//
// Момент — часы базы ЭТОЙ транзакции после замка строки, взятого записью
// состояния: тот же источник, что у снятия личности и сбросов. Неустановленный
// момент — отказ UNAVAILABLE с фиксированным текстом, а не нулевая отсечка
// (нулевая не отсекла бы ничего), и он откатывает запись состояния вместе с
// собой: блокировка, не отсёкшая выданного, не фиксируется.
//
// Повтор блокировки двигает отсечку вперёд (`GREATEST`): пока личность
// заблокирована, новой выдачи у неё нет, и отсекать между двумя блокировками
// нечего.
func cutOffBlockedIdentity(ctx context.Context, w Writer, id domain.UserID, actor string) error {
	at, err := revocationpolicy.Moment(ctx, w.UsersW())
	if err != nil {
		slog.ErrorContext(ctx, "BlockUser: cutoff moment unavailable",
			"step", "cutoff-moment", "class", revocationpolicy.MomentFailureClass(err))
		return status.Error(codes.Unavailable, shared.MomentUnavailableMessage)
	}
	revokedBy := domain.UserID(actor)
	return w.UsersW().CutOffIdentity(ctx, domain.UserTokenRevocation{
		UserID: id, RevokeBefore: at, Reason: domain.RevokeReasonIdentityBlocked, RevokedBy: revokedBy,
	}, revokedBy)
}
