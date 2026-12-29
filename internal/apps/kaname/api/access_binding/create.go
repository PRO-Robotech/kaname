// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package access_binding

// create.go — CreateAccessBindingUseCase.
//
// Strict create: a duplicate active grant (5-tuple WHERE revoked_at IS NULL)
// raises 23505 from partial UNIQUE access_bindings_active_grant_uniq, which
// `iamerr.WrapPgErr` translates to ErrAlreadyExists with verbatim text
// «these permissions are already granted to <subject_id> on <res_type>:<res_id>».
// The handler returns the failure inside `Operation.Error` as gRPC
// codes.AlreadyExists. The earlier idempotent ON CONFLICT path is gone
// (migration 0003 documents the rationale).
//
// Atomic grant emit-in-tx flow:
//   - The FGA tuple INSERT is queued via
//     `w.AccessBindingsW().EmitRelationWrite(ctx, tuples)` inside the same
//     writer-tx as the binding INSERT. Tx rollback ⇒ no orphan fga_outbox rows.
//   - Relations are resolved permission-based via
//     `authzmap.PermissionsToRelations(role.Permissions)`.
//   - The journal row becomes a direct fact by trigger, in the SAME commit —
//     there is no separate delivery step to wait for.

import (
	"context"
	stderrors "errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	abrepo "github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
)

// MinExpiresIn — the shortest lifetime AccessBinding.Create accepts. A binding's
// access is materialised asynchronously within a bounded window, so anything
// shorter risks being revoked before it is ever usable; such a request is refused
// by name rather than issued as a grant that cannot be delivered.
const MinExpiresIn = 5 * time.Minute

// SelectorReconciler materializes selector membership and access to a binding
// after Create commits. The reconcile worker serves the durable outbox, and
// the create path can take detached forward paths to shorten visibility lag.
//
// rbac-contract-a-fix (C-01b): the port ALSO exposes ReconcileObject — the
// freshly-created access_binding is itself an iam-native OBJECT (iam.accessBinding)
// whose per-object access (owner / account-admin admin/v_*) must be materialized
// under the flat model (the `from <scope>` ACCESS cascade on iam_access_binding is
// gone). ReconcileBinding materializes THIS binding's own grant membership;
// ReconcileObject materializes every OTHER binding's per-object access ON this new
// binding-object.
type SelectorReconciler interface {
	// ReconcileBindingForward is the ADDITIVE create-path fast-path (sub-phase IAM-FMB):
	// it materializes THIS freshly-created binding's per-object membership additively while
	// holding NO advisory lock at all (neither EXCLUSIVE nor SHARE, no FOR UPDATE, no
	// delete-stale); the throughput fix
	// for a mass-binding-create burst. It transparently delegates to the FULL
	// ReconcileBinding if the binding already has members (delete-stale guard).
	ReconcileBindingForward(ctx context.Context, bindingID domain.AccessBindingID) error
	// ReconcileBinding is the FULL EXCLUSIVE path (Role.Update fan-out + sweep backstop);
	// still consumed by the reconcile machinery, not by the create hot-path.
	ReconcileBinding(ctx context.Context, bindingID domain.AccessBindingID) error
	// ReconcileObjectForwardNoStale is the ADDITIVE forward fast-path for the freshly-created
	// binding-AS-OBJECT (iam.accessBinding): it materializes ONLY that new object's
	// per-object owner/admin tuples across the matching bindings while holding NO
	// advisory lock at all (neither EXCLUSIVE nor SHARE, no O(scope) recompute); the throughput fix for the owner-tuple
	// materialization lag under a parallel create burst.
	//
	// The …NoStale variant asserts what only this call site knows: the object id was minted
	// in the writer-tx that has just committed, so it never existed before and carries
	// nothing stale. That matters because the SIBLING pass above
	// (ReconcileBindingForward) may already have written a member row ON THIS VERY
	// OBJECT — an anchor/`*.*` role in scope covers iam.accessBinding, i.e. the row just
	// created — and the plain ReconcileObjectForward reads such rows as "this object
	// existed before" and falls back to the FULL EXCLUSIVE ReconcileObject, the very
	// serialization this fast-path exists to avoid (measured: account-admin verbs ~67s
	// after create). The delete-stale guard is untouched for every other caller.
	ReconcileObjectForwardNoStale(ctx context.Context, objectType, objectID string) error
	// ReconcileObject is the FULL EXCLUSIVE object-fan-out (async at-least-once backstop —
	// delete-stale / audit / sweep); still driven by the reconcile worker off the
	// co-committed reconcile-outbox event, not by the create hot-path.
	ReconcileObject(ctx context.Context, objectType, objectID string) error
}

type CreateAccessBindingUseCase struct {
	enrolled  ProtectedBindingCreation
	decisions kanamerepo.BindingDecisionRunner
	repo      Repo
	opsRepo   operations.Repo
	// cat — источник КАТАЛОЖНОГО ФАКТА: тип пообъектной цели годен тогда и
	// только тогда, когда у него есть живая строка каталога (kaname#904, Р1).
	// Тот же снимок судит правило роли (`CreateRoleUseCase`), поэтому выдача и
	// роль судятся одним множеством. Обязателен: без источника годного типа нет
	// ни одного (`domain.ValidTargetType` на nil — false), то есть отказ, а не
	// всеразрешение.
	cat catalog.Source
	// relations — the door to the rights decision. The grant TUPLES are NOT written
	// through it (they go via the atomic fga_outbox emit-in-tx flow, and a trigger
	// folds them into direct facts). It IS a live dependency on the READ side:
	// requireGrantAuthority
	// resolves delegated-admin grant-authority (Path 2 — FGA `admin`/
	// `system_admin` on the scope object) through this client. Do not drop it.
	relations  clients.RelationStore
	reconciler SelectorReconciler // γ — optional, nil-safe
	// keys — какие объекты цели зарегистрированы на приёме (kaname#963, Р8).
	keys shared.RegisteredKeys
	// delegated — делегированный путь права выдавать (kaname#986, Р2); nil —
	// путь выключен (отказ, а не всеразрешение).
	delegated     *DelegatedGrantPath
	logger        *slog.Logger
	bindingTiming bool
}

// EnableBindingTiming is configured once at startup. Selection is never
// controlled by a header or a field of the public request.
func (h *Handler) EnableBindingTiming() {
	h.create.bindingTiming = true
}

func NewCreateAccessBindingUseCase(r Repo, opsRepo operations.Repo, cat catalog.Source) *CreateAccessBindingUseCase {
	return &CreateAccessBindingUseCase{repo: r, opsRepo: opsRepo, cat: cat}
}

// targetTypeNotLiveSyncMsg — текст Т1 приёмки (Р3), синхронный отказ
// INVALID_ARGUMENT. Префикс до скобки — прежний текст побайтово (на нём стоят
// утверждения вхождением у клиентов); продление называет, где брать перечень
// годных типов, тем же адресом, что отказ правила роли (`domain.CatalogEndpoint`).
// Снятый тип отвергается ЭТИМ ЖЕ текстом (Р4): отдельного «снят» у цели нет.
func targetTypeNotLiveSyncMsg(typ string) string {
	return fmt.Sprintf("Illegal argument target.resources[].type %q (not a live entry of the platform resource catalog; grantable types are published by %s)",
		typ, domain.CatalogEndpoint)
}

// targetTypeNotLiveTxMsg — текст Т2 приёмки (Р3): `Operation.error`
// FAILED_PRECONDITION, когда тип снят между синхронной проверкой и записью.
func targetTypeNotLiveTxMsg(typ string) string {
	return fmt.Sprintf("target type %s is not a live entry of the platform resource catalog; grantable types are published by %s",
		typ, domain.CatalogEndpoint)
}

// refuseNonLiveTargetType — синхронная половина проверки цели (Р2): первый в
// порядке перечня тип без живой строки в СНИМКЕ каталога → INVALID_ARGUMENT,
// текст Т1. Снимок отстаёт от базы на окно обновления (П5), поэтому эта
// половина не последняя: транзакция записи спрашивает строку каталога ещё раз
// (`doCreate`).
func (u *CreateAccessBindingUseCase) refuseNonLiveTargetType(ctx context.Context, t domain.AccessTarget) error {
	var facts domain.TargetTypeCatalog
	if f := authzsnapshot.FactsForRequest(ctx, u.cat); f != nil {
		facts = f
	}
	if typ, bad := t.FirstNonLiveType(facts); bad {
		return status.Error(codes.InvalidArgument, targetTypeNotLiveSyncMsg(typ))
	}
	return nil
}

// WithRegisteredKeys — чтение регистрации объектов цели на приёме (kaname#963,
// Р8): выдача, принятая до снятия регистрации и записанная после, живой не
// остаётся. Провязывает корень службы.
func (u *CreateAccessBindingUseCase) WithRegisteredKeys(k shared.RegisteredKeys) *CreateAccessBindingUseCase {
	u.keys = k
	return u
}

// WithDelegatedGrantPath — делегированный путь права выдавать (kaname#986, Р2).
// Провязывает корень службы; без него выдача делегатом отвергается.
func (u *CreateAccessBindingUseCase) WithDelegatedGrantPath(p *DelegatedGrantPath) *CreateAccessBindingUseCase {
	u.delegated = p
	return u
}

// WithReconciler wires the γ selector reconciler (post-commit membership
// materialization). nil-safe.
func (u *CreateAccessBindingUseCase) WithReconciler(r SelectorReconciler) *CreateAccessBindingUseCase {
	u.reconciler = r
	return u
}

// WithRelationStore wires the door to the rights decision. Grant tuples are emitted
// via fga_outbox (not through this client), but the door is required on the
// READ side by requireGrantAuthority to resolve delegated-admin grant authority
// (FGA `admin`/`system_admin` on the scope object). Logger is used for failure
// diagnostics.
func (u *CreateAccessBindingUseCase) WithRelationStore(relations clients.RelationStore, logger *slog.Logger) *CreateAccessBindingUseCase {
	u.relations = relations
	u.logger = logger
	return u
}

func (u *CreateAccessBindingUseCase) Execute(ctx context.Context, b domain.AccessBinding) (*operations.Operation, error) {
	// Тип пообъектной цели — ПЕРВЫМ оператором, как он судился на входе ручки до
	// kaname#904: порядок относительно права выдавать и аутентификации не
	// меняется (Р2). Перечень живых типов публичен (`GET /iam/v1/permissionCatalog`),
	// поэтому отказ до права выдавать не сообщает ничего, чего вызывающий не мог
	// бы прочесть.
	if err := u.refuseNonLiveTargetType(ctx, b.Target); err != nil {
		return nil, err
	}
	// AccessBinding.Create grant-authority model.
	//
	// Grant authority follows from the GRANT SCOPE, not identity equality:
	// the caller may create a binding on `resource_id` iff they
	//   * own the owning Account (bootstrap path — DB owner_user_id check), OR
	//   * hold an FGA `admin` relation on the scope object (delegated admin).
	// A self-only `subject_id == principal.ID` rule would block the core
	// peer-access use-case (an Account/Project owner granting a role to
	// ANOTHER user). A non-admin still cannot grant; anonymous is still rejected.
	if err := authzguard.RequireAuthenticated(ctx); err != nil {
		return nil, err
	}
	// Resolve the canonical subjects[] set from the request — subjects[] is
	// canonical, the legacy single subject_type/subject_id is a one-element
	// projection; a conflicting pair is rejected sync (INVALID_ARGUMENT). The
	// binding row + the legacy projection + the active-grant UNIQUE anchor use
	// subjects[0].
	subjects, err := domain.NormalizeSubjects(b.Subjects, b.SubjectType, b.SubjectID)
	if err != nil {
		return nil, shared.MapValidationErr(err)
	}
	b.Subjects = subjects
	b.SubjectType = subjects[0].Type
	b.SubjectID = subjects[0].ID
	// Один server-minted ID используется preflight и повторным решением LRO.
	b.ID = domain.AccessBindingID(ids.NewID(domain.PrefixAccessBinding))
	// kaname#986: связь устанавливает только прошедший D5 precheck; входной
	// domain value не выбирает delegation и не переносит её от старой выдачи.
	b.DelegationID = ""

	// Stamp granted_by from the authenticated caller (anti-spoofing — never
	// from a request-body field).
	//
	// ИСПОЛНИТЕЛЬ и «выдал человек» — РАЗНЫЕ поля. `granted_by_user_id` называет
	// человека и только его: у выдачи, заведённой сервисной учёткой, он пуст
	// (SC-27), а исполнителя называет запись аудита (`actor`) — её пишет
	// принципал вызова, кем бы он ни был. Прежде оба поля брали один идентификатор,
	// и учётка становилась «пользователем, выдавшим право».
	actor := authzguard.PrincipalUserID(ctx)
	if p := operations.PrincipalFromContext(ctx); p.Type == string(domain.SubjectTypeUser) {
		b.GrantedByUserID = domain.UserID(actor)
	}
	// F9 gate 1 (IAM-1-26): scope well-formedness — first statement, BEFORE
	// domain.Validate, so a malformed scope id yields the canonical
	// "invalid access binding scope id '<x>'" (not a generic scope-mismatch).
	if err := validateScopeID(string(b.ResourceType), b.ResourceID); err != nil {
		return nil, err
	}
	if err := b.Validate(); err != nil {
		return nil, shared.MapValidationErr(err)
	}
	var timing *kanamerepo.BindingTiming
	dispatched := false
	if u.bindingTiming && u.logger != nil && u.logger.Enabled(ctx, slog.LevelInfo) &&
		u.decisions != nil && len(b.AccessLabels) == 0 {
		timing = &kanamerepo.BindingTiming{BindingSHA256: kanamerepo.BindingEvidenceDigest("binding", string(b.ID))}
		ctx = kanamerepo.WithBindingTiming(ctx, timing)
		// Only this goroutine owns the record until dispatch. A synchronous
		// refusal must not masquerade as a worker execution.
		defer func() {
			if !dispatched {
				u.logger.InfoContext(ctx, "binding create timing", "timing", timing)
			}
		}()
	}
	if len(b.AccessLabels) != 0 && u.decisions == nil && u.enrolled == nil {
		return nil, status.Error(codes.FailedPrecondition, "Protected access binding creation requires an enrolled writer")
	}
	// Lifetime floor — sync, before any Operation is minted. Access materialises
	// asynchronously (bounded, seconds), so a binding that elapses sooner than
	// MinExpiresIn could be revoked before it ever becomes usable: the caller
	// would be told the grant succeeded and would never see it work. Refuse by
	// name instead of issuing something that cannot be delivered.
	if b.ExpiresAt != nil && !b.ExpiresAt.After(time.Now().UTC().Add(MinExpiresIn)) {
		return nil, shared.InvalidArg("expires_at", "expires_at must be at least "+MinExpiresIn.String()+" in the future")
	}
	// Grant-authority on the binding's scope — AUTHZ FIRST, before ANY read of an
	// object the caller may not own. This RPC is `permission = "<exempt>"` in proto
	// (the api-gateway runs no per-RPC Check for it), so this handler is the ONLY
	// gate: a structural pre-check running first would let any authenticated
	// principal probe foreign role / project ids and tell them apart by the
	// distinguishable reject (absent role vs present-but-not-assignable vs denied) —
	// a cross-tenant existence + metadata oracle. Masking a structural reject as
	// PermissionDenied for an unauthorized caller is the DESIRED least-info outcome.
	//
	// It doubles as the group-amplification guard: a GROUP subject grants the role to
	// every member, so an admin/editor-tier binding with a GROUP subject must be
	// authored by a grant-authority holder on the scope. Enforced for EVERY Create,
	// so the guard holds by construction.
	if u.enrolled != nil && len(b.AccessLabels) != 0 {
		actor, err := bindingDecisionActor(ctx)
		if err != nil {
			return nil, err
		}
		if err = u.enrolled.CheckProtectedBindingCreation(ctx, actor, b, buildSubjectsDecisionTuples); err != nil {
			return nil, bindingDecisionError(err)
		}
	} else if u.decisions != nil {
		admissionCtx := ctx
		var failure *kanamerepo.BindingCreateFailure
		if u.logger != nil && len(b.AccessLabels) == 0 {
			admissionCtx, failure = kanamerepo.WithBindingCreateFailure(ctx)
		}
		id, err := u.checkBindingDecision(admissionCtx, b)
		if err != nil {
			if failure != nil && failure.Stage != "" && status.Code(err) == codes.Aborted {
				u.logger.WarnContext(ctx, "access_binding create admission aborted",
					"stage", failure.Stage, "class", failure.Class, "sqlstate", failure.SQLState,
					"serialization_source", failure.SerializationSource)
			}
			return nil, err
		}
		b.DelegationID = id
	} else if err := u.requireGrantAuthority(ctx, string(b.ResourceType), string(b.ResourceID)); err != nil {
		// Делегированный путь (kaname#986, Р2) — только после ОТКАЗА прежних путей и
		// на их месте: до структурных ворот, поэтому отказ ничего не говорит о роли
		// и объекте. Неполадка двери к нему не ведёт (условие CE-04). Ссылку на
		// делегирование ставит только он.
		if !isPermissionDenied(err) {
			return nil, hideObjectExistence(err)
		}
		gdl, derr := delegatedGrantAuthority(ctx, u.delegated, b, false)
		if derr != nil {
			return nil, derr
		}
		b.DelegationID = gdl
	}
	// F9 gates 2 & 3 (IAM-1-24/25): IsRoleAssignable + RoleCoversType — SYNC, before
	// any Operation is minted (Operation.error reserved for truly-async FGA
	// tuple-emission) and AFTER the authority gate above (they read the role + the
	// scope project).
	role, err := u.validateStructuralGates(ctx, b)
	if err != nil {
		return nil, err
	}
	// Ворота системного класса (Р4, Р5): после права выдавать и структурных
	// ворот, до правила кластера — порядок и его довод у самих ворот
	// (system_class_gates.go).
	if err := u.validateSystemClassGates(ctx, b); err != nil {
		return nil, err
	}

	// Reuse the authorized role read. A second lookup could fail or observe a
	// different role and must never turn a synchronous refusal into an Operation.
	if err := validateGlobalAllSelector(b, role); err != nil {
		return nil, err
	}

	// ПРИЁМ ВЫДАЧИ ЧИТАЕТСЯ ОТ МОМЕНТА ПРИЁМА (kaname#963, Р8, Д6). Объекты цели,
	// зарегистрированные сейчас, запись выдачи держит замком строки регистрации
	// и отказывает (Т1), если снятие успело раньше записи; свободный ключ — ключ
	// по ATC-03, выдача на него действует с ближайшей регистрации.
	if u.keys != nil && len(b.Target.Resources) > 0 {
		held, err := u.keys.RegisteredOf(ctx, b.Target.Resources)
		if err != nil {
			return nil, shared.MapRepoErr(err)
		}
		b.HeldTargets = held
	}

	// Strict create — generate a candidate id; on a duplicate active grant
	// the DB-level UNIQUE access_bindings_active_grant_uniq raises 23505
	// (mapped to ErrAlreadyExists in the worker). No pre-resolution via
	// FindExisting: idempotent-upsert behaviour is intentionally gone
	// (migration 0003).
	abID := string(b.ID)
	op, err := operations.NewFromContext(ctx,
		domain.PrefixOperationIAM,
		fmt.Sprintf("Create access binding (%s → %s on %s/%s)",
			subjectsLabel(b.Subjects), b.RoleID, b.ResourceType, b.ResourceID),
		// account_id NARROW-SCOPE: stamped only for account-scoped bindings
		// (ResourceType=="account" → ResourceID); project/cluster/cross-service
		// bindings leave it empty (SQL NULL → not in the account-scoped list,
		// visible per-resource + cluster-wide Internal). auditTenantAccountID is
		// the single decision point (also used for audit_outbox tenant scope).
		&iamv1.CreateAccessBindingMetadata{AccessBindingId: abID, AccountId: auditTenantAccountID(b)},
	)
	if err != nil {
		return nil, err
	}
	if timing != nil {
		timing.OperationSHA256 = kanamerepo.BindingEvidenceDigest("operation", op.ID)
	}
	parent := domain.ResourceRef{Type: domain.ScopeTypeToDotted(string(b.ResourceType)), ID: b.ResourceID}
	attachOperation, err := shared.AdmitResourceCreation(shared.WithOperationParent(ctx, parent), u.opsRepo, op)
	if err != nil {
		return nil, err
	}
	b.ID = domain.AccessBindingID(abID)

	// Operation.done = durability of the binding (doCreate commits the row + the
	// atomic fga_outbox / audit / reconcile events in one writer-tx). The binding's
	// per-object access (iam_access_binding:<id> # v_update/v_delete) materializes
	// eventually-consistent — synchronous post-commit ReconcileObject (window
	// optimization) plus the co-committed reconcile event + periodic sweep as the
	// at-least-once backstop. It does NOT gate op.done; an immediate mutate by the
	// creator may briefly race the materialization and is handled by the client's
	// bounded retry (design-review: eventual-consistency model).
	principal := operations.PrincipalFromContext(ctx)
	if timing != nil {
		// Dispatch may terminate without invoking the callback (for example,
		// if no worker can accept the claim). Preserve the admitted command
		// separately. A value snapshot cannot acquire a later claim, worker
		// timestamp or additional attempt. Completed checks are immutable.
		u.logger.InfoContext(ctx, "binding admission timing", "timing", *timing)
	}
	dispatched = true
	shared.RunOperation(ctx, u.opsRepo, op.ID, func(ctx context.Context) (res *anypb.Any, derr error) {
		if timing != nil {
			timing.WorkerNS = kanamerepo.BindingClockNS()
			ctx = kanamerepo.WithBindingTiming(ctx, timing)
			defer u.logger.InfoContext(ctx, "binding create timing", "timing", timing)
		}
		ctx = attachOperation(ctx)
		ctx = operations.WithPrincipal(ctx, principal)
		// The operations worker masks any non-gRPC-status error (including a
		// panic) from the worker fn as `Internal "internal worker error"` and
		// does not log it — so a failing async AccessBinding.Create silently
		// drops the FGA relation tuple, leaving the granted subject with
		// `no path` at the authz gate and no diagnostic trail. Recover here
		// and log the real cause (panic stack or error) before it is masked.
		defer func() {
			if r := recover(); r != nil {
				derr = fmt.Errorf("panic in access_binding doCreate: %v", r)
				if u.logger != nil {
					u.logger.Error("access_binding create operation panicked",
						"op", op.ID, "panic", fmt.Sprint(r),
						"subjects", subjectsLabel(b.Subjects),
						"role", b.RoleID, "resource", string(b.ResourceType)+":"+b.ResourceID)
				}
			}
		}()
		var failure *kanamerepo.BindingCreateFailure
		if u.logger != nil && u.decisions != nil && b.DelegationID == "" && len(b.AccessLabels) == 0 {
			ctx, failure = kanamerepo.WithBindingCreateFailure(ctx)
		}
		res, derr = u.doCreate(ctx, b, actor)
		if failure != nil && status.Code(derr) == codes.Internal {
			if failure.Stage == "" {
				failure.Record("write-decision", derr)
			}
			u.logger.ErrorContext(ctx, "access_binding create operation failed",
				"op", op.ID, "stage", failure.Stage, "class", failure.Class, "sqlstate", failure.SQLState)
		} else if derr != nil && u.logger != nil {
			u.logger.Error("access_binding create operation failed",
				"op", op.ID, "err", derr,
				"subjects", subjectsLabel(b.Subjects),
				"role", b.RoleID, "resource", string(b.ResourceType)+":"+b.ResourceID)
		}
		return res, derr
	})
	return &op, nil
}

func (u *CreateAccessBindingUseCase) doCreate(ctx context.Context, b domain.AccessBinding, actor string) (*anypb.Any, error) {
	if u.enrolled != nil && len(b.AccessLabels) != 0 {
		return u.doEnrolledCreate(ctx, b)
	}
	if u.decisions != nil {
		return u.doCreateDecision(ctx, b, actor)
	}
	if len(b.AccessLabels) != 0 {
		return nil, status.Error(codes.FailedPrecondition, "Protected access binding creation requires an enrolled writer")
	}
	w, err := u.repo.Writer(ctx)
	if err != nil {
		return nil, shared.MapRepoErr(err)
	}
	defer func() { _ = w.Rollback(context.WithoutCancel(ctx)) }()
	created, err := u.writeCreatedBinding(ctx, w, b, actor, false)
	if err != nil {
		return nil, err
	}
	if err = shared.RecordOperationEffect(ctx, w); err != nil {
		return nil, shared.MapRepoErrAt(ctx, err)
	}
	if err = w.Commit(ctx); err != nil {
		return nil, shared.MapRepoErr(err)
	}
	u.afterCreatedBinding(ctx, created)
	return marshalAB(created.binding)
}

func mapBindingCreateWriteError(ctx context.Context, capability bool, stage string, err error) error {
	kanamerepo.BindingCreateFailureFromContext(ctx).Record(stage, err)
	public := shared.MapRepoErr(err)
	if !capability || status.Code(public) != codes.Internal || status.Code(err) != codes.Unknown {
		return public
	}
	if stderrors.Is(err, kanamerepo.ErrAuthorityClassificationChanged) {
		return bindingCreateWriteConflict{public: public}
	}
	var backend interface{ SQLState() string }
	if stderrors.As(err, &backend) {
		switch backend.SQLState() {
		case "40001", "40P01":
			return bindingCreateWriteConflict{public: public}
		}
	}
	return public
}

type bindingCreationResult struct {
	binding domain.AccessBinding
	role    domain.Role
	eventID int64
}

type bindingCreationEventWriter interface {
	EmitReconcileEventWithID(ctx context.Context, eventType, objectType, objectID string) (int64, error)
}

// The primary-key lookup is opportunistic. Keep its wait separate from the
// time available for the detached forward path.
const bindingCreationReceiptTimeout = 100 * time.Millisecond

type bindingCreationEventReader interface {
	BindingCreationReconcileSent(ctx context.Context, bindingID domain.AccessBindingID, eventID int64) (bool, error)
}

func (u *CreateAccessBindingUseCase) writeCreatedBinding(ctx context.Context, w Writer, b domain.AccessBinding, actor string, capability bool) (bindingCreationResult, error) {
	// Вторая половина проверки цели (Р2) — В ЭТОЙ транзакции и ПЕРВЫМ её
	// оператором: строки каталога типов цели читаются под замком, согласованным с
	// применением манифеста (применитель держит `FOR UPDATE` на строках ресурсов
	// модуля, `catalogWriter.LockModuleResources`). Снятие, зафиксированное до
	// записи, даёт FAILED_PRECONDITION (Т2) и строки выдачи нет; снятие, начатое
	// и не зафиксированное, запись дожидается и судит по его исходу. Первым —
	// чтобы транзакция ждала применителя, ничего не держа сама.
	if types := b.Target.DistinctTypes(); len(types) > 0 {
		live, lerr := w.AccessBindingsW().LockLiveTargetTypes(ctx, types)
		if lerr != nil {
			return bindingCreationResult{}, mapBindingCreateWriteError(ctx, capability, "hold-live-target-types", lerr)
		}
		if typ, bad := b.Target.FirstNonLiveType(newLiveTypeSet(live)); bad {
			return bindingCreationResult{}, status.Error(codes.FailedPrecondition, targetTypeNotLiveTxMsg(typ))
		}
	}
	// Выдача делегатом (kaname#986): решение делегированного пути принято
	// синхронно, а запись идёт здесь, в исполнителе операции. Строка делегирования
	// берётся `FOR SHARE` по ЗАХВАЧЕННОМУ id с перепроверкой `ACTIVE` (условие CE-09):
	// отзыв, взявший её `FOR UPDATE` раньше, дожидается здесь фиксации, и выдача по
	// отозванному делегированию не пишется (Т-D1). Перевыбора по паре «аккаунт,
	// делегат» нет: у пары после отзыва может быть новое делегирование с другими
	// осями.
	auditTenant := auditTenantAccountID(b)
	var auditExtra map[string]any
	if b.DelegationID != "" {
		account, active, herr := w.AccessBindingsW().GrantDelegationsW().HoldActive(ctx, b.DelegationID)
		if herr != nil {
			return bindingCreationResult{}, shared.MapRepoErr(herr)
		}
		if !active {
			return bindingCreationResult{}, status.Errorf(codes.FailedPrecondition,
				"grant delegation %s was revoked before the access binding was written", b.DelegationID)
		}
		// Аудит выдачи делегатом несёт ссылку на делегирование, а аккаунт строки —
		// аккаунт делегирования при любой области выдачи (Р5).
		auditTenant = string(account)
		auditExtra = map[string]any{"delegation_id": string(b.DelegationID)}
	}
	// Read the role inside the writer-tx (the writer also satisfies the Reader
	// interface) BEFORE the binding INSERT for the permission-based FGA mapping
	// below. The structural gates (role-scope IsRoleAssignable, RoleCoversType) are
	// enforced SYNC before the Operation is minted (validateStructuralGates, F9) — a
	// mis-scoped role never reaches doCreate. A missing role is still handled here as
	// the FK-RESTRICT backstop (FAILED_PRECONDITION), defensive to a direct caller.
	role, err := w.Roles().Get(ctx, b.RoleID)
	if err != nil {
		if stderrors.Is(err, iamerr.ErrNotFound) {
			return bindingCreationResult{}, status.Errorf(codes.FailedPrecondition, "Role %s not found", b.RoleID)
		}
		return bindingCreationResult{}, mapBindingCreateWriteError(ctx, capability, "read-role-for-insert", err)
	}

	// Проверяем именно возвращаемый порт: внешний writer может продвинуть
	// методы embedded receiver, но переопределить AccessBindingsW. Несогласованная
	// пара legacy/semantic закрывается до вставки, не меняя путь проверки прав.
	port, marked := w.AccessBindingsW().(kanamerepo.BindingCapabilityWriter)
	if capability {
		if !marked || port.BindingCapabilityVersion() != 1 {
			return bindingCreationResult{}, authzguard.AuthzBackendUnavailable()
		}
	} else if marked {
		return bindingCreationResult{}, authzguard.AuthzBackendUnavailable()
	}
	created, err := w.AccessBindingsW().Insert(ctx, b)
	if err != nil {
		return bindingCreationResult{}, mapBindingCreateWriteError(ctx, capability, "insert-binding", err)
	}

	// Persist the multi-subject set atomically with the binding
	// INSERT. scanAB does not carry Subjects (it reads the legacy single columns),
	// so stamp the resolved set onto `created` for the per-subject tuple emission
	// below. A nil/zero Subjects would be a back-compat single-subject binding;
	// Execute always normalizes Subjects to ≥1 element before doCreate.
	created.Subjects = b.Subjects
	if err := w.AccessBindingsW().InsertSubjects(ctx, created.ID, b.Subjects); err != nil {
		return bindingCreationResult{}, mapBindingCreateWriteError(ctx, capability, "insert-subjects", err)
	}

	// Кортежи уровня выдачи — НЕЗАВИСИМЫЙ набор на каждого субъекта
	// (buildSubjectsBindingTuples): тот же построитель строит новую сторону
	// сверки при смене роли, поэтому обе стороны сравнения совпадают по составу
	// субъектов (kaname#880). Роль с правилами выпускает здесь только указатель
	// выдачи на родителя — доступ к объектам разворачивает материализатор после
	// коммита; роль «только разрешения» выпускает ярус на якоре области. Реестр
	// выпущенного ключуется (выдача, субъект, отношение, объект), поэтому след
	// каждого субъекта различим при снятии и в аудите.
	tuples := buildSubjectsBindingTuples(created, b.Subjects, role)

	// Atomic emit-in-tx. The fga_outbox INSERT commits iff the binding
	// INSERT commits (запрет #10), and a trigger on that INSERT folds the row
	// into a direct fact within the same commit.
	if err := w.AccessBindingsW().EmitRelationWrite(ctx, tuples); err != nil {
		return bindingCreationResult{}, mapBindingCreateWriteError(ctx, capability, "emit-relation-write", err)
	}
	// Persist the EXACT emitted-set in the SAME writer-tx (co-commit
	// with the fga_outbox emit, ban #10). This is the source of truth for a
	// SYMMETRIC revoke (delete.go reads it instead of re-deriving from the
	// possibly-mutated role) and the diff base for the Role.Update reconcile
	// fan-out. "What is emitted to FGA is what is recorded as emitted."
	if err := w.AccessBindingsW().InsertEmittedTuples(ctx, created.ID, tuples); err != nil {
		return bindingCreationResult{}, mapBindingCreateWriteError(ctx, capability, "insert-emitted-tuples", err)
	}

	// Emit a subject_change_outbox row + a durable audit_outbox compliance event
	// PER SUBJECT atomically with the binding creation: each
	// subject's authz-cache must be invalidated and each grant must be audited
	// independently ("who granted role R to <subject> on <resource>"). Both run in
	// the SAME writer-tx as the binding INSERT (ban #10).
	for _, s := range b.Subjects {
		if err := w.AccessBindingsW().EmitSubjectChangeEvent(ctx, abrepo.SubjectChangeEvent{
			SubjectID:   string(s.ID),
			SubjectType: string(s.Type),
			EventType:   "binding_grant",
			Op:          "binding_upsert",
		}); err != nil {
			return bindingCreationResult{}, mapBindingCreateWriteError(ctx, capability, "emit-subject-change", err)
		}
		if err := w.AccessBindingsW().EmitAuditEvent(ctx, abrepo.AuditEvent{
			EventType:       abrepo.AuditEventTypeGranted,
			Actor:           actor,
			SubjectType:     string(s.Type),
			SubjectID:       string(s.ID),
			ResourceType:    string(created.ResourceType),
			ResourceID:      created.ResourceID,
			RoleID:          string(created.RoleID),
			BindingID:       string(created.ID),
			TenantAccountID: auditTenant,
			ExtraPayload:    auditExtra,
		}); err != nil {
			return bindingCreationResult{}, mapBindingCreateWriteError(ctx, capability, "emit-audit-event", err)
		}
	}
	// rbac-contract-a-fix (forward-mat, C-01b): co-commit a reconcile event for the
	// NEW access_binding OBJECT in the SAME writer-tx (ban #10) so the owner `*.*`
	// (and any other ARM_ANCHOR/ARM_NAMES) binding materializes its per-object
	// admin/v_* tuple on iam_access_binding:<id> — under the flat model (Contract-A)
	// the `from account` ACCESS cascade on iam_access_binding is gone, so without this
	// a grant-owner gets 403 on GET of the binding they just created. The worker
	// also uses this event to retry THIS binding's own grant membership via
	// ReconcileBinding(created.ID) if the detached forward pass fails.
	result := bindingCreationResult{binding: created, role: role}
	if writer, ok := w.(bindingCreationEventWriter); ok {
		result.eventID, err = writer.EmitReconcileEventWithID(ctx, shared.ReconcileEventUpsert, "iam.accessBinding", string(created.ID))
	} else {
		err = w.EmitReconcileEvent(ctx, shared.ReconcileEventUpsert, "iam.accessBinding", string(created.ID))
	}
	if err != nil {
		return bindingCreationResult{}, mapBindingCreateWriteError(ctx, capability, "emit-reconcile-event", err)
	}
	if timing := kanamerepo.BindingDecisionTimingFromContext(ctx); timing != nil {
		// Only record successful per-subject audit and the original, durable
		// event on this writer. Neither one by itself establishes COMMIT.
		timing.Audit = len(b.Subjects) > 0
		timing.Outbox = result.eventID > 0
	}
	return result, nil
}

func (u *CreateAccessBindingUseCase) afterCreatedBinding(ctx context.Context, created bindingCreationResult) {
	if u.reconciler == nil {
		return
	}
	traceTiming := u.bindingTiming
	var scheduledNS int64
	if traceTiming {
		scheduledNS = kanamerepo.BindingClockNS()
	}
	shared.GoPostCommit(ctx, u.logger, "access_binding create materialization", func(ctx context.Context) {
		var timing *kanamerepo.BindingPostCommitTiming
		if traceTiming {
			timing = &kanamerepo.BindingPostCommitTiming{
				ScheduledNS: scheduledNS,
				StartedNS:   kanamerepo.BindingClockNS(),
			}
		}
		u.materializeCreatedBinding(ctx, created, timing)
	})
}

func (u *CreateAccessBindingUseCase) materializeCreatedBinding(ctx context.Context, created bindingCreationResult, timing *kanamerepo.BindingPostCommitTiming) {
	bindingID := created.binding.ID
	// The durable worker marks this exact create event sent only after both
	// passes. A pending, missing, or unreadable receipt leaves the forward
	// passes available immediately, including while a worker is in flight.
	if u.bindingCreationReconciled(ctx, bindingID, created.eventID) {
		return
	}
	if timing != nil {
		timing.ReceiptNS = kanamerepo.BindingClockNS()
	}
	if len(created.role.Rules.MaterializingSelectors()) > 0 {
		forward := ctx
		if timing != nil {
			forward = kanamerepo.WithBindingPostCommitTiming(ctx, bindingID, *timing)
		}
		if rerr := u.reconciler.ReconcileBindingForward(forward, bindingID); rerr != nil && u.logger != nil {
			u.logger.Error("access_binding create: rules forward reconcile failed (fga_outbox drainer + sweep will retry)",
				"binding_id", string(bindingID), "err", rerr)
		}
	}
	u.reconcileNewBindingObject(ctx, bindingID)
}

func (u *CreateAccessBindingUseCase) bindingCreationReconciled(ctx context.Context, bindingID domain.AccessBindingID, eventID int64) bool {
	reader, ok := u.repo.(bindingCreationEventReader)
	if !ok || eventID <= 0 {
		return false
	}
	readCtx, cancel := context.WithTimeout(ctx, bindingCreationReceiptTimeout)
	defer cancel()
	sent, err := reader.BindingCreationReconcileSent(readCtx, bindingID, eventID)
	return err == nil && sent
}

// reconcileNewBindingObject is the create-path's SECOND post-commit materialization
// pass (rbac-contract-a-fix, forward-mat C-01b). It materializes the per-object access
// of every binding (owner `*.*`, account-admin) whose selector matches the NEW
// access_binding OBJECT (iam.accessBinding) — SHORTENING the window in which a GET of
// the just-created binding is not yet authorized under the flat model. It does NOT
// close that window and is NOT waited on: materialization is eventually-consistent and
// Operation.done means the binding row is DURABLE, never that its tuples are visible
// (ban #9); an immediate reader converges via bounded client-retry, and the
// co-committed EmitReconcileEvent + periodic sweep are the at-least-once backstop.
// Distinct from ReconcileBindingForward (which materializes THIS binding's own grant
// membership). Best-effort/non-fatal.
//
// IAM-FMB throughput fix: it takes the ADDITIVE forward with the nothing-stale proof
// (ReconcileObjectForwardNoStale, NO advisory lock at all, single-object) instead of the FULL
// EXCLUSIVE ReconcileObject, whose per-binding advisory lock + O(scope) recompute
// serialized on the SINGLE owner/account binding every access_binding of an account
// shares. The …NoStale variant matters because the sibling ReconcileBindingForward has,
// moments earlier, written a member row ON THIS VERY OBJECT (an anchor/`*.*` role in
// scope covers iam.accessBinding — the row just created), which the plain forward's
// delete-stale guard reads as "already existed" and bounces onto the FULL path:
// measured against the Read API, the subject's own tuples landed in ~3s while the scope
// parent-pointer took ~61s and the account-admin's per-object verbs ~67s, against a 25s
// client poll budget. The id was minted in the tx that committed before this call, so
// nothing stale can exist on it. The FULL ReconcileObject REMAINS the async
// at-least-once backstop (delete-stale / audit / PENDING), driven by the co-committed
// EmitReconcileEvent.
func (u *CreateAccessBindingUseCase) reconcileNewBindingObject(ctx context.Context, bindingID domain.AccessBindingID) {
	if u.reconciler == nil {
		return
	}
	if rerr := u.reconciler.ReconcileObjectForwardNoStale(ctx, "iam.accessBinding", string(bindingID)); rerr != nil && u.logger != nil {
		u.logger.Error("access_binding create: object forward reconcile failed (event/sweep will retry)",
			"binding_id", string(bindingID), "err", rerr)
	}
}

// liveTypeSet — множество типов, чьи живые строки транзакция записи прочла под
// замком; реализует `domain.TargetTypeCatalog` для того же вопроса
// «первый неживой тип», что задаёт синхронная половина.
type liveTypeSet map[string]struct{}

func newLiveTypeSet(live []string) liveTypeSet {
	out := make(liveTypeSet, len(live))
	for _, ty := range live {
		out[ty] = struct{}{}
	}
	return out
}

// FGAObjectType реализует domain.TargetTypeCatalog: ok — тип среди прочитанных
// живых. Имя типа модели этой половине не нужно и не отдаётся.
func (s liveTypeSet) FGAObjectType(dotted string) (string, bool) {
	_, ok := s[dotted]
	return "", ok
}

// subjectsLabel — весь набор субъектов выдачи одной строкой «тип/id, тип/id»:
// описание операции и журнал называют КАЖДОГО субъекта, а не проекцию первого
// (kaname#917). У выдачи одному субъекту строка та же, что давала пара.
func subjectsLabel(subjects []domain.Subject) string {
	parts := make([]string, len(subjects))
	for i, s := range subjects {
		parts[i] = string(s.Type) + "/" + string(s.ID)
	}
	return strings.Join(parts, ", ")
}
