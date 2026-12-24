// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package service_account

// set_enabled.go — Disable / Enable: the two explicit actions over the state
// that decides whether a service account may authenticate.
//
// WHY NOT A FIELD ON Update. Three reasons, each on its own sufficient:
//
//  1. An empty `update_mask` means full-object replacement by platform
//     convention, and a proto3 `bool` is indistinguishable from unset. Had
//     `enabled` been added as a maskable field — the obvious design — a client
//     that simply did not fill it in would have disabled the account, silently
//     and for every account it touched. The field was therefore never added;
//     an action has no mask, so there is nothing to forget.
//  2. "This account was taken out of service" is an EVENT, not the editing of an
//     attribute, and the audit trail has to be able to say so. A year from now
//     "who disabled the CI bot" must not be a question you answer by reading
//     diffs.
//  3. It is a change of security posture, and the permission catalog classifies
//     it as such. Routine lifecycle is not in that band, and the two cannot
//     share one RPC. (The step-up floor that classification carries is
//     INTERACTIVE-only — a machine principal is exempt from it by platform rule.
//     It sets what a PERSON must do, not who may do it: that stays `v_update`,
//     decided by the model.)
//
// IDEMPOTENT. The input is the STATE, not a transition: disabling an already
// disabled account succeeds and reports it disabled. The direction that makes a
// system safer must never be the one that fails on retry.
//
// ORDER IS NOT GUARANTEED BETWEEN TWO IN-FLIGHT REQUESTS, and the reason is the
// Operation, not the database. The write is handed to a background worker, so
// request order does not decide commit order: an Enable requested BEFORE a
// Disable can commit AFTER it. In an incident that means an in-flight Enable can
// land on top of a Disable an operator just performed. The operator-visible
// remedy is the same as everywhere else in this platform — read the state back
// (`Get` reports `enabled`) rather than assume the last request sent is the last
// one applied. Making these two synchronous would remove the window; it would
// also make them the only mutations in this service that answer inline, which is
// a contract decision, not a fix to smuggle in here.
//
// При переходе в отключённое состояние триггер
// service_account_deactivation_cuts_minted_tokens в той же транзакции
// записывает отсечку выдачи. Enable её сохраняет. Kaname проверяет
// и эту отсечку, и текущее состояние при каждом предъявлении токена.

import (
	"context"
	"fmt"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/PRO-Robotech/corelib/operations"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/operationchange"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/service"
)

// setEnabledServiceAccountUseCase carries both directions. They differ in exactly
// two values — the state written and the event recorded — so they share one
// implementation rather than two that can drift apart.
//
// It is UNEXPORTED, and the two directions are distinct exported types below.
// That is not ceremony: a single exported type would make the two use-cases
// interchangeable to the compiler, and the composition root passes them
// adjacently into the handler. Swapped there, everything still builds, every
// test in this package still passes (they construct the use-cases directly), and
// `:disable` quietly becomes `:enable` — the one mistake that turns the control
// into its own opposite. Distinct types make that a compile error.
type setEnabledServiceAccountUseCase struct {
	stateConfigured bool
	stateFactory    kanamerepo.ServiceAccountStateWriterFactory
	repo            Repo
	opsRepo         operations.Repo
	enabled         bool
}

// DisableServiceAccountUseCase — the account may no longer authenticate.
type DisableServiceAccountUseCase struct {
	setEnabledServiceAccountUseCase
}

// EnableServiceAccountUseCase — the account may authenticate again.
type EnableServiceAccountUseCase struct {
	setEnabledServiceAccountUseCase
}

// NewDisableServiceAccountUseCase — the account may no longer authenticate.
func NewDisableServiceAccountUseCase(r Repo, opsRepo operations.Repo) *DisableServiceAccountUseCase {
	return &DisableServiceAccountUseCase{setEnabledServiceAccountUseCase{repo: r, opsRepo: opsRepo, enabled: false}}
}

// NewEnableServiceAccountUseCase — the account may authenticate again.
func NewEnableServiceAccountUseCase(r Repo, opsRepo operations.Repo) *EnableServiceAccountUseCase {
	return &EnableServiceAccountUseCase{setEnabledServiceAccountUseCase{repo: r, opsRepo: opsRepo, enabled: true}}
}

func (u *setEnabledServiceAccountUseCase) Execute(ctx context.Context, id domain.ServiceAccountID) (*operations.Operation, error) {
	// Anti-anonymous floor only. WHO may take this service account out of
	// service is decided by the MODEL: the api-gateway Checks
	// `v_update@iam_service_account:<service_account_id>` (plus the step-up
	// floor) before iam is dialed — §«Авторизация живёт в МОДЕЛИ, а
	// не в самодельных проверках». A second, hand-rolled rule here would not be
	// grantable, scopable, revocable or auditable, and it would lock machine
	// principals out of a control they are entitled to operate.
	if err := authzguard.RequireAuthenticated(ctx); err != nil {
		return nil, err
	}
	if err := shared.ValidateResourceID(string(id), domain.PrefixServiceAccount, "service account"); err != nil {
		return nil, err
	}

	// Existence + owning account, read before the Operation is minted: the
	// Operation metadata carries `account_id` so the account-scoped operations
	// feed includes this action, and an id that names nothing gets a synchronous
	// answer instead of an Operation that fails somewhere the caller has to go
	// and interpret.
	rd, err := u.repo.Reader(ctx)
	if err != nil {
		return nil, shared.MapRepoErr(err)
	}
	current, err := rd.ServiceAccounts().Get(ctx, id)
	_ = rd.Rollback(ctx)
	if err != nil {
		return nil, shared.MapRepoErr(err)
	}
	accountID := current.AccountID
	if current.ID != id || accountID == "" {
		return nil, shared.MapRepoErr(kanamerepo.ErrSourceUnconfirmed)
	}

	verb, eventType := "Disable", auditEventServiceAccountDisabled
	if u.enabled {
		verb, eventType = "Enable", auditEventServiceAccountEnabled
	}

	op, err := operations.NewFromContext(ctx,
		domain.PrefixOperationIAM,
		fmt.Sprintf("%s service account %s", verb, id),
		u.metadata(id, accountID),
	)
	if err != nil {
		return nil, err
	}
	worker, change, err := operationchange.AdmitResourceChange(ctx, u.opsRepo, op)
	if err != nil {
		return nil, err
	}

	principal := operations.PrincipalFromContext(ctx)
	operations.Run(ctx, worker, op.ID, func(ctx context.Context) (*anypb.Any, error) {
		ctx = operationchange.ResourceWorker(ctx, worker, principal)
		return u.doSetEnabled(ctx, id, accountID, principal, op.ID, eventType, change)
	})
	return &op, nil
}

// metadata picks the per-direction Operation metadata message. Two messages
// rather than one with a flag: the operations feed is read by people, and
// «Disable» and «Enable» are different things to find in it.
func (u *setEnabledServiceAccountUseCase) metadata(id domain.ServiceAccountID, accountID domain.AccountID) proto.Message {
	if u.enabled {
		return &iamv1.EnableServiceAccountMetadata{
			ServiceAccountId: string(id), AccountId: string(accountID),
		}
	}
	return &iamv1.DisableServiceAccountMetadata{
		ServiceAccountId: string(id), AccountId: string(accountID),
	}
}

// doSetEnabled writes the state, audit event and public operation result in
// one transaction. The admission verifies the target and owner before the write.
//
// The audit row is emitted on every successful call, including one that finds the
// account already in the requested state. Someone with the authority to do this
// asked for it, and «who tried, and when» is precisely what the trail is for —
// a repeat that leaves no trace is a repeat nobody can see.
func (u *setEnabledServiceAccountUseCase) doSetEnabled(ctx context.Context, id domain.ServiceAccountID, accountID domain.AccountID, actor operations.Principal, operationID, eventType string, change kanamerepo.ResourceChange) (*anypb.Any, error) {
	return shared.DoWithWriteTx(ctx, u.stateRepo(id),
		func(ctx context.Context, w Writer) (*anypb.Any, error) {
			finish, err := change(ctx, w, domain.ResourceRef{Type: "iam.serviceAccount", ID: string(id)}, accountID)
			if err != nil {
				return nil, err
			}
			sa, err := w.ServiceAccountsW().SetEnabled(ctx, id, u.enabled)
			if err != nil {
				return nil, err
			}
			if sa.ID != id || sa.AccountID != accountID || sa.Enabled != u.enabled {
				return nil, kanamerepo.ErrSourceUnconfirmed
			}
			reply, err := marshalSA(sa)
			if err != nil {
				return nil, err
			}
			if aerr := w.EmitAuditEvent(ctx, service.AuditEvent{
				EventType:       eventType,
				TenantAccountID: string(sa.AccountID),
				Payload: map[string]any{
					// WHO. The verified caller identity, never a value from the
					// request body.
					"actor":        actor.ID,
					"actor_type":   actor.Type,
					"operation_id": operationID,
					// WHOM. The account acted upon, and the tenancy it belongs to.
					"resource_type": "service_account",
					"resource_id":   string(sa.ID),
					"account_id":    string(sa.AccountID),
					// The state the account was left in. Not the name of the
					// account: `name` is a mutable label and would date the
					// record; the id is what stays true.
					"enabled": sa.Enabled,
				},
			}); aerr != nil {
				return nil, aerr
			}
			return reply, finish(ctx, reply)
		})
}
