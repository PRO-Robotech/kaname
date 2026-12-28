// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package account

// create.go — CreateAccountUseCase.
//
// Canonical flow: sync validate → ops.Create → spawn worker → worker
// doCreate (Insert + outbox-emit + commit) → marshal anypb response.
//
// Sync validations (до Operation):
//   1. owner_user_id output-only, род принципала — пользователь.
//   2. Указанный `id` — форма генератора (INVALID_ARGUMENT, поле `id`), затем
//      право администратора облака (PERMISSION_DENIED / UNAVAILABLE).
//   3. domain.Account.Validate() — multierr (name regex, имя формы
//      идентификатора только своё / description length / labels).
// Async validations (внутри worker doCreate):
//   - FK accounts_owner_fk: user не существует → SQLSTATE 23503 →
//     ErrFailedPrecondition "User <id> not found".
//   - UNIQUE accounts_name_unique: дубль имени → SQLSTATE 23505 →
//     ErrAlreadyExists "Account with name <name> already exists".
//   - PK accounts_pkey либо реестр выданных issued_account_ids_pkey: занятый
//     или когда-либо выданный идентификатор → SQLSTATE 23505 →
//     ErrAlreadyExists "Account <id> already exists".
// Запрет #10: software-precheck `repo.ExistsByName` НЕ
// делаем — UNIQUE на DB-уровне атомарно ловит race.

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	corevalidate "github.com/PRO-Robotech/corelib/validate"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	abrepo "github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/types/known/anypb"
)

// OwnerBindingReconciler — narrow port (P6 C-01/C-01b): materialize the owner
// AccessBinding's per-object membership (scope-self verb-bearing tuples on
// account:<A> + ARM_ANCHOR forward over the account's content) after the account
// + owner-binding co-commit. Implemented by reconcile.Reconciler (the SAME single
// materialization path as AccessBinding.Create). nil-safe: when unwired the
// periodic sweep materializes it, just not synchronously.
type OwnerBindingReconciler interface {
	ReconcileBinding(ctx context.Context, bindingID domain.AccessBindingID) error
}

// ownerTuples builds the owner self-grant + SEC-L cluster parent-pointer
// owner-tuple intents for a freshly-created Account. Co-committed in the writer-tx
// (SEC-D); see doCreate.
//
// The SHAPE comes from domain.Account.StructuralFacts, which is also what
// internal/authzcascade supplies as a request-scoped fact so the account's owner and
// the cloud tier resolve before this intent has been delivered. Two copies of the
// projection would let those two answers drift apart; delegating leaves nothing to
// drift. (Both facts are structural — the owner self-grant is read by `account`'s
// verbs directly, see the model's owner refinement.)
func ownerTuples(a domain.Account) []service.RelationTuple {
	out := make([]service.RelationTuple, 0, 2)
	for _, st := range a.StructuralFacts() {
		out = append(out, service.RelationTuple{User: st.User, Relation: st.Relation, Object: st.Object})
	}
	return out
}

// ownerBindingHierarchyTuples builds the binding-OBJECT hierarchy parent-pointer
// intent for the owner AccessBinding (no-access-loss, КФ-БАГ-2):
//
//	account:<A>#account@iam_access_binding:<ownerBindingID>
//
// This mirrors access_binding.hierarchyParentTuple for an account-scoped binding,
// wiring the owner-binding OBJECT into the account hierarchy. rbac-contract-a-fix:
// under the flat rights model the `viewer/editor from account` ACCESS computed
// relations on iam_access_binding were removed, so this parent-pointer is the
// hierarchy/lineage edge only — the account owner's Get/List/Delete authz on the
// owner-binding OBJECT is materialized per-object by the reconciler (the owner `*.*`
// ARM_ANCHOR over iam.accessBinding). Co-committed in the writer-tx; see doCreate.
func ownerBindingHierarchyTuples(a domain.Account, bindingID domain.AccessBindingID) []service.RelationTuple {
	return []service.RelationTuple{
		{
			User:     "account:" + string(a.ID),
			Relation: "account",
			Object:   "iam_access_binding:" + string(bindingID),
		},
	}
}

// ownerBindingLedgerTuples builds the OWNER-BINDING-LIFECYCLE emitted-tuple ledger
// rows for the owner AccessBinding (symmetric revoke). A regular
// AccessBinding.Create records its emitted tuples into access_binding_emitted_tuples
// (InsertEmittedTuples) so delete.go's SYMMETRIC revoke (SelectEmittedTuples →
// EmitRelationDelete) removes EXACTLY what was emitted. The owner-binding emitted its
// FGA tuples but recorded NONE → revoking the owner-binding orphaned them, and because
// the FGA model derives account admin from owner (`define admin: … or owner`), the
// revoked owner retained standing admin (contradicts acceptance C-03).
//
// We record the two OWNER-BINDING-lifecycle tuples:
//   - the owner self-grant  user:<owner>#owner@account:<A>
//   - the hierarchy pointer account:<A>#account@iam_access_binding:<bindingID>
//
// The SEC-L cluster pointer (cluster:cluster_root#cluster@account:<A>) is
// DELIBERATELY excluded — it is ACCOUNT-lifecycle (mirrored by Project.Create / user
// upsert; ties the account to the cluster root) and MUST survive an owner-binding
// revoke, so it is not part of the owner-binding's revoke set. The reconciler-
// materialized per-object content/scope-self tuples (source='member') are recorded
// separately by the reconciler — these are the binding-lifecycle (source='binding')
// tuples a regular Create would record.
func ownerBindingLedgerTuples(a domain.Account, bindingID domain.AccessBindingID) []abrepo.RelationTuple {
	return []abrepo.RelationTuple{
		{User: "user:" + string(a.OwnerUserID), Relation: "owner", Object: "account:" + string(a.ID)},
		{User: "account:" + string(a.ID), Relation: "account", Object: "iam_access_binding:" + string(bindingID)},
	}
}

const (
	suppliedIDMalformedRule = "an account id is 3 to 30 characters of lowercase letters, digits and " +
		"single hyphens, starts with a letter and ends with a letter or digit"
	suppliedIDReservedRule = "this id has a reserved form and cannot be supplied"
)

func suppliedAccountIDRefusal(id string) error {
	switch domain.JudgeAccountID(id) {
	case domain.AccountIDAccepted:
		return nil
	case domain.AccountIDReserved:
		return shared.InvalidArg("id", fmt.Sprintf("invalid account id '%s': %s", id, suppliedIDReservedRule))
	default:
		return shared.InvalidArg("id", fmt.Sprintf("invalid account id '%s': %s", id, suppliedIDMalformedRule))
	}
}

// CreateAccountUseCase инициирует создание Account.
//
// Скоупный гэп с kacho-vpc-pattern: kaname НЕ имеет folder/parent peer-check
// на request-path (Account — top-level), поэтому FolderClient-аналога нет.
type CreateAccountUseCase struct {
	creationAuthorityRequired bool

	commandConfigured bool
	command           kanamerepo.AccountCreationCommand
	crudConfigured    bool
	crudFactory       kanamerepo.AccountCreateWriterFactory
	repo              Repo
	opsRepo           operations.Repo
	// relations — порт модели прав. Создание спрашивает его ровно об одном:
	// вправе ли вызывающий задать идентификатор аккаунта (администратор облака),
	// и только когда идентификатор указан. Неподключённый порт — отказ права,
	// а не пропуск. Кортеж владельца через него не пишется: он co-commit'ится в
	// kaname.fga_outbox в writer-tx (SEC-D) и применяется дренажом.
	// logger — запись о несработавшей пост-фиксационной материализации.
	relations clients.RelationStore
	logger    *slog.Logger
	// reconciler — P6 owner-binding materialization (C-01/C-01b). nil-safe.
	reconciler OwnerBindingReconciler
}

// NewCreateAccountUseCase создает use-case.
func NewCreateAccountUseCase(r Repo, opsRepo operations.Repo) *CreateAccountUseCase {
	return &CreateAccountUseCase{repo: r, opsRepo: opsRepo}
}

// RequireAccountCreationAuthority closes the RPC until a protected writer is wired.
func (u *CreateAccountUseCase) RequireAccountCreationAuthority() *CreateAccountUseCase {
	u.creationAuthorityRequired = true
	return u
}

// WithAccountCreationCommand selects the enrolled Gen1 bootstrap operation.
func (u *CreateAccountUseCase) WithAccountCreationCommand(command kanamerepo.AccountCreationCommand) *CreateAccountUseCase {
	u.commandConfigured, u.command = true, command
	return u
}

func (u *CreateAccountUseCase) hasAccountCreationAuthority() bool {
	if u.commandConfigured {
		return u.command != nil
	}
	return u.crudFactory != nil
}

// WithReconciler wires the owner-binding materialization reconciler (P6). nil-safe.
func (u *CreateAccountUseCase) WithReconciler(r OwnerBindingReconciler) *CreateAccountUseCase {
	u.reconciler = r
	return u
}

// WithRelationStore wires the rights-model port (asked only when the caller
// supplies an account id) and the logger.
func (u *CreateAccountUseCase) WithRelationStore(relations clients.RelationStore, logger *slog.Logger) *CreateAccountUseCase {
	u.relations = relations
	u.logger = logger
	return u
}

// Execute — sync validate + create Operation + запуск worker'а. Возвращает
// созданный Operation указателем (caller'у нужен он для `OperationService.Get`).
//
// Принимает `domain.Account` напрямую — никаких
// тривиальных `CreateInput`-оберток. Поле `a.ID` на входе — идентификатор,
// присланный вызывающим (`CreateAccountRequest.id`), либо пусто. Пусто —
// идентификатор чеканит генератор, побайтово как до появления поля; указан —
// принимается заданная форма (строка, выбранная тем, кто заводит аккаунт; форма
// генератора — её часть) и только от администратора облака (приёмка
// «идентификатор аккаунта можно указать при создании», Р1–Р3, kaname#1052).
//
// Порядок синхронных проверок (там же, §7 п. 3): аутентификация → поле
// `ownerUserId` и род принципала → форма `id` → право задавать `id` → имя и
// прочее → операция. Форма раньше права: негодная форма получает один ответ от
// любого вызывающего и в базу не ходит. Право раньше операции: до ответа модели
// нет ни чтения, ни строки операции с `account_id = id`, поэтому отказ права
// одинаков для занятого и свободного идентификатора.
func (u *CreateAccountUseCase) Execute(ctx context.Context, a domain.Account) (*operations.Operation, error) {
	// Anti-anonymous: anonymous create Account с произвольным owner → account hijack.
	if err := authzguard.RequireAuthenticated(ctx); err != nil {
		return nil, err
	}
	// F1 (redesign-2026): ownerUserId° is OUTPUT-ONLY, derived-from-caller. It is
	// NOT accepted in the Create body — supplying ANY value (even the caller's own
	// id) is a sync INVALID_ARGUMENT, first statement, before the Operation is
	// minted. This removes BOTH the AS-IS required-branch AND the anti-hijack
	// branch: the field is output-only by construction, so there is nothing to
	// hijack and nothing to require.
	if a.OwnerUserID != "" {
		return nil, shared.InvalidArg("ownerUserId", "Illegal argument ownerUserId (derived from caller)")
	}
	// Derive owner° from the authenticated caller (never a body field —
	// anti-spoofing). The verified principal becomes the account owner and the
	// subject of the owner AccessBinding co-committed by the saga.
	// ВЛАДЕТЬ АККАУНТОМ МОЖЕТ ТОЛЬКО ПОЛЬЗОВАТЕЛЬ — и это структурное предусловие,
	// а не решение о правах.
	//
	// Аккаунт есть корень тенантности и собственная область человека; владелец —
	// структурный источник прав на нём (создание и удаление якорятся на владельце).
	// Поэтому `accounts.owner_user_id` ссылается на `users(id)`. Служебная учётка —
	// ресурс ВНУТРИ тенантности: она вправе ДЕЙСТВОВАТЬ в аккаунте по выданной
	// привязке (см. machine_principal_reaches_usecase_test.go про Delete), но владеть
	// им не может — владение это ответственность.
	//
	// Проверять надо РОД принципала, а не только непустоту его идентификатора.
	// `authzguard.PrincipalUserID` — accessor АУДИТНЫЙ: его godoc прямо перечисляет
	// «user / service-account / system», потому что он отвечает на вопрос «кто
	// совершил действие», а не «кто может владеть». Здесь он использовался для вывода
	// ВЛАДЕЛЬЦА, и для машинного вызывающего отдавал `sva…` — идентификатор, которого
	// в `users` нет.
	//
	// Чем это оборачивалось (замер боевой посадки 2026-07-30): запрос ПРИНИМАЛСЯ,
	// операция заводилась, идентификатор аккаунта предвыделялся и уходил клиенту, а
	// падало всё на ФИКСАЦИИ — внешний ключ DEFERRABLE INITIALLY DEFERRED проверяется
	// на COMMIT — и приходило общее сообщение, не называющее ни поля, ни причины.
	// Клиент при этом уносил предвыделенный идентификатор несуществующего аккаунта и
	// продолжал работать с фантомом.
	//
	// Отказ обязан быть здесь: синхронно, первым стейтментом, с именем поля.
	principal := operations.PrincipalFromContext(ctx)
	if principal.Type != "user" {
		return nil, shared.InvalidArg("ownerUserId",
			"Illegal argument ownerUserId (an Account is owned by a user; "+
				"principal type is "+principal.Type+")")
	}
	principalID := authzguard.PrincipalUserID(ctx)
	if principalID == "" {
		return nil, shared.InvalidArg("ownerUserId", "Illegal argument ownerUserId (derived from caller)")
	}
	a.OwnerUserID = domain.UserID(principalID)

	// Идентификатор: присланный либо чеканный. Источник фиксируется ДО
	// подстановки — он идёт в событие аудита и выводится из того, был ли
	// идентификатор в запросе, а не сравнением результата.
	request := kanamerepo.NewAccountCreateAuthority(a)
	if a.ID != "" {
		// Validate the exact supplied bytes before checking who may choose an ID.
		if err := suppliedAccountIDRefusal(string(a.ID)); err != nil {
			return nil, err
		}
		// ПРАВО задавать идентификатор — вопрос модели, и задаётся он только при
		// непустом поле: без него поведение генератора от хранилища прав не
		// зависит. Модель решает, код выбирает вопрос.
		if err := authzguard.RequireClusterAdmin(ctx, u.relations); err != nil {
			return nil, err
		}
	} else {
		a.ID = request.Account.ID
	}
	// Идентификатор назначен ДО проверки имени намеренно: пустое имя — законный
	// вход создания и означает «назови сам», а умолчание производится ОТ
	// ИДЕНТИФИКАТОРА (kacho#1279); и правило имени формы идентификатора (Р6) судит
	// имя против СОБСТВЕННОГО идентификатора, которого без назначения нет.
	accID := string(a.ID)
	// F2: pre-allocate the default Project id so CreateAccountMetadata carries
	// BOTH accountId AND defaultProjectId before the Operation is done — the
	// client never has to List the default project.
	defaultProjID := ids.NewID(domain.PrefixProject)

	// Пустое имя заменяется именем, производным от идентификатора, — ДО
	// проверки формы, поэтому проверка судит ровно то, что будет записано, и
	// строка с пустым именем не возникает. Умолчание — сам идентификатор: он
	// глобально уникален by construction, а `accounts_name_unique` уникален по
	// имени на ВЕСЬ кластер, поэтому столкнуться безымянным создателям не на
	// чем — и без проверки-перед-вставкой (запрет #10).
	a.Name = domain.AccountName(corevalidate.NameOrDefault(string(a.Name), accID))

	// Sync 2: full domain validation (name form + description length + labels;
	// owner° now populated from caller).
	if err := a.Validate(); err != nil {
		return nil, shared.MapValidationErr(err)
	}

	// Резерв пространства личных аккаунтов (Ф4 Р9 п.3): имя из `personal-cloud-`
	// отвергается синхронно, ПОСЛЕ отказа по форме (её судит Validate выше) — это
	// вход арендатора в пространство, которое заполняет система. INVALID_ARGUMENT,
	// а не ALREADY_EXISTS: отвергается сам ВХОД, независимо от состояния каталога;
	// ничего с таким именем существовать не обязано (code-authoring §4.1 — форма
	// раньше резерва).
	if domain.IsPersonalAccountName(a.Name) {
		return nil, shared.InvalidArg("name", reservedAccountNameRefusal)
	}
	if !u.hasAccountCreationAuthority() {
		if err := shared.RejectAccessLabelsWrite(a.AccessLabels, nil); err != nil {
			return nil, err
		}
		if u.creationAuthorityRequired {
			return nil, shared.MapRepoErrAt(ctx, iamerr.ErrUnavailable)
		}
	}

	op, err := operations.NewFromContext(ctx,
		domain.PrefixOperationIAM,
		fmt.Sprintf("Create account %s", a.Name),
		&iamv1.CreateAccountMetadata{AccountId: accID, DefaultProjectId: defaultProjID},
	)
	if err != nil {
		return nil, err
	}
	attachOperation, err := shared.AdmitResourceCreation(ctx, u.opsRepo, op)
	if err != nil {
		return nil, err
	}

	// Capture the verified caller sync (anti-spoofing — never a body field) to
	// stamp the durable audit_outbox `actor`. The async worker ctx may not carry
	// the principal, so it is resolved here and passed into doCreate.
	actor := authzguard.PrincipalUserID(ctx)

	request.Account = a
	request.DefaultProjectID = domain.ProjectID(defaultProjID)
	crudPrincipal := operations.PrincipalFromContext(ctx)
	shared.RunOperation(ctx, u.opsRepo, op.ID, func(ctx context.Context) (*anypb.Any, error) {
		ctx = attachOperation(ctx)
		ctx = operations.WithPrincipal(ctx, crudPrincipal)
		return u.doCreate(ctx, request, actor)
	})
	return &op, nil
}

// doCreate — async часть (внутри Operation worker). Открывает Writer-TX,
// атомарно (запрет #10 / SEC-D / ВЗ-3) co-commit'ит: account INSERT + audit +
// FGA owner-tuple intent + **owner AccessBinding row + its subjects** (RBAC
// explicit-model 2026 P6 — D-8/C-01). После commit запускает reconcile owner-
// binding'а (scope-self verb-bearing tuples на account:<A> + ARM_ANCHOR forward
// над содержимым — C-01/C-01b; единый materialization-путь). Возвращает anypb с
// финальным state Account'а.
func (u *CreateAccountUseCase) doCreate(ctx context.Context, request kanamerepo.AccountCreateAuthority, actor string) (*anypb.Any, error) {
	// Идентификатор входит в prepared intent и затем единожды потребляется телом.
	ownerBindingID := domain.AccessBindingID(ids.NewID(domain.PrefixAccessBinding))
	request.OwnerBindingID = ownerBindingID
	a := request.Account
	if u.commandConfigured {
		if u.command == nil {
			return nil, shared.MapRepoErrAt(ctx, iamerr.ErrUnavailable)
		}
		created, err := u.command.CreateAccount(ctx, request, grantpolicy.Actor(ctx))
		if err != nil {
			return nil, shared.MapRepoErrAt(ctx, err)
		}
		return u.finishCreate(ctx, created, ownerBindingID)
	}
	type createdAccountAttempt struct {
		account domain.Account
		binding domain.AccessBinding
	}
	result, err := shared.DoWithOperationTx(ctx, u.crudRepo(request), func(ctx context.Context, w Writer) (createdAccountAttempt, error) {
		// ПЕРВЫЙ ОПЕРАТОР — ключевой замок строки владельца (kaname#664, KN664-40).
		// Снятие личности берёт ту же строку на изменение первым оператором, и две
		// транзакции сериализуются на ней: создание, пришедшее после снятия,
		// отвечает «User <id> not found» (FailedPrecondition) здесь, одним текстом.
		// Без замка отсутствие владельца первой находила вставка собственнической
		// выдачи (её триггер существования субъекта) — с другим текстом.
		//
		// Ключ accounts_owner_fk (23503) остаётся рубежом: он DEFERRABLE INITIALLY
		// DEFERRED, и его нарушение всплывает на COMMIT (см. writeTx.Commit), где
		// мапится в тот же "User <id> not found" через constraint-aware bridge.
		if lerr := w.AccountsW().LockOwner(ctx, a.OwnerUserID); lerr != nil {
			return createdAccountAttempt{}, lerr
		}
		inserted, ierr := w.AccountsW().Insert(ctx, a)
		if ierr != nil {
			return createdAccountAttempt{}, ierr
		}

		// F2 one-shot saga: co-commit the default "default" Project in the SAME
		// writer-tx (ban #10 — either Account+Project+owner-binding all commit, or
		// nothing; no phantom Account). FK projects_account_fk resolves against the
		// account inserted just above (same tx). The project is wired into the FGA
		// hierarchy exactly as ProjectService.Create does (account→project + cluster
		// pointer + reconcile event) so the owner `*.*` ARM_ANCHOR forward
		// (ReconcileBinding post-commit) materializes access to it.
		defaultProject := domain.Project{
			ID:        request.DefaultProjectID,
			AccountID: inserted.ID,
			Name:      domain.ProjectName("default"),
			Labels:    domain.Labels{},
		}
		if verr := defaultProject.Validate(); verr != nil {
			return createdAccountAttempt{}, shared.MapValidationErr(verr)
		}
		insertedProj, perr := w.ProjectsW().Insert(ctx, defaultProject)
		if perr != nil {
			return createdAccountAttempt{}, perr
		}
		// Same single projection as ProjectService.Create — see ownerTuples above.
		if ferr := w.EmitFGARelationWrite(ctx, projectStructuralTuples(insertedProj)); ferr != nil {
			return createdAccountAttempt{}, ferr
		}
		if rerr := w.EmitReconcileEvent(ctx, shared.ReconcileEventUpsert, "iam.project", string(insertedProj.ID)); rerr != nil {
			return createdAccountAttempt{}, rerr
		}
		// Durable audit_outbox compliance row in the SAME writer-tx (запрет #10).
		payload := map[string]any{
			"actor":         actor,
			"resource_type": "account",
			"resource_id":   string(inserted.ID),
			"name":          string(inserted.Name),
			"id_source":     request.IDSource,
		}
		if len(inserted.AccessLabels) != 0 {
			payload["access_labels"] = inserted.AccessLabels
		}
		if aerr := w.EmitAuditEvent(ctx, service.AuditEvent{
			EventType:       auditEventAccountCreated,
			TenantAccountID: string(inserted.ID),
			Payload:         payload,
		}); aerr != nil {
			return createdAccountAttempt{}, aerr
		}
		// FGA owner/hierarchy owner-tuple intent co-committed in the SAME writer-tx
		// (SEC-D):
		//   user:<owner>#owner@account:<id>          — owner self-grant (D-4: NOT
		//     reconstructible by the reconciler ⇒ in-tx emit is the ONLY guarantee).
		//   cluster:cluster_root#cluster@account:<id> — SEC-L cluster pointer.
		if ferr := w.EmitFGARelationWrite(ctx, ownerTuples(inserted)); ferr != nil {
			return createdAccountAttempt{}, ferr
		}

		// RBAC explicit-model 2026 P6 (D-8 / C-01 / ВЗ-3): co-commit the owner
		// AccessBinding (subject=creator, role=owner, scope=ACCOUNT:<A>,
		// deletion_protection=true) in the SAME writer-tx. The FK
		// access_bindings_role_fk references the `owner` system-role (seeded by
		// migration 0035); a missing role rolls the whole tx back (account included).
		// Per-object access tuples (scope-self + content) are materialized FORWARD by
		// the reconciler after commit (the account is empty at Create, D-8a) — the
		// single materialization path; no binding-time scope_grant emission.
		ownerBinding := domain.AccessBinding{
			ID:                 ownerBindingID,
			SubjectType:        domain.SubjectTypeUser,
			SubjectID:          domain.SubjectID(inserted.OwnerUserID),
			RoleID:             domain.OwnerRoleID,
			ResourceType:       "account",
			ResourceID:         string(inserted.ID),
			Scope:              domain.ScopeAccount,
			GrantedByUserID:    domain.UserID(actor),
			DeletionProtection: true,
			Subjects:           []domain.Subject{{Type: domain.SubjectTypeUser, ID: domain.SubjectID(inserted.OwnerUserID)}},
			// F8: the owner grant is whole-account (all objects under the account
			// anchor, incl. future) — the explicit allInScope opt-in, mirroring the
			// public AccessBinding.Create least-priv contract.
			Target: domain.AccessTarget{AllInScope: true},
		}
		// Self-validating-domain: assert the internally-built
		// owner-binding is well-formed BEFORE Insert — parity with the public
		// AccessBinding.Create path (which calls b.Validate()). All fields are
		// internally constructed, so a failure here means field drift, not bad input;
		// returning the error inside the worker-tx triggers Rollback (defer above),
		// fail-closed.
		if verr := ownerBinding.Validate(); verr != nil {
			return createdAccountAttempt{}, shared.MapValidationErr(verr)
		}
		createdBinding, berr := w.AccessBindingsW().Insert(ctx, ownerBinding)
		if berr != nil {
			return createdAccountAttempt{}, berr
		}
		if serr := w.AccessBindingsW().InsertSubjects(ctx, createdBinding.ID, ownerBinding.Subjects); serr != nil {
			return createdAccountAttempt{}, serr
		}
		// Owner-binding OBJECT hierarchy parent-pointer co-committed in the SAME
		// writer-tx (parity with a regular AccessBinding.Create, tuplesForBinding/
		// hierarchyParentTuple): account:<A>#account@iam_access_binding:<id>.
		// rbac-contract-a-fix: under the FLAT rights model (Contract-A) the
		// `viewer/editor from account` ACCESS cascade on iam_access_binding was REMOVED,
		// so this pointer is the hierarchy/lineage edge only — it no longer by itself
		// grants the scope owner a path to the binding OBJECT. The owner's Get/List/Delete
		// access on its OWN owner-binding object is MATERIALIZED per-object by the
		// reconciler: the owner `*.*` ARM_ANCHOR over iam.accessBinding (now in
		// AllMaterializableTypes, iam-direct scan of the access_bindings table within the
		// account scope) covers the owner-binding row itself, emitted by the post-commit
		// ReconcileBinding below (and the periodic sweep). The pointer is retained for
		// lineage parity (and so a future cascade re-introduction would not need a
		// migration), not for access.
		if ferr := w.EmitFGARelationWrite(ctx, ownerBindingHierarchyTuples(inserted, createdBinding.ID)); ferr != nil {
			return createdAccountAttempt{}, ferr
		}
		// Record the OWNER-BINDING-lifecycle tuples in the emitted-tuple ledger in the SAME
		// writer-tx (symmetric revoke). Without this the owner-binding's revoke
		// (delete.go SelectEmittedTuples) finds no rows for the owner self-grant + hierarchy
		// pointer and orphans them → standing admin via the FGA `or owner` derivation. This
		// mirrors what a regular AccessBinding.Create records (source='binding'). The SEC-L
		// cluster pointer is account-lifecycle and intentionally excluded (survives revoke).
		if lerr := w.AccessBindingsW().InsertEmittedTuples(ctx, createdBinding.ID,
			ownerBindingLedgerTuples(inserted, createdBinding.ID)); lerr != nil {
			return createdAccountAttempt{}, lerr
		}
		// Per-subject audit_outbox grant event in the SAME tx (parity with
		// AccessBinding.Create's grant audit).
		if aerr := w.AccessBindingsW().EmitAuditEvent(ctx, abrepo.AuditEvent{
			EventType:       abrepo.AuditEventTypeGranted,
			Actor:           actor,
			SubjectType:     string(domain.SubjectTypeUser),
			SubjectID:       string(inserted.OwnerUserID),
			ResourceType:    "account",
			ResourceID:      string(inserted.ID),
			RoleID:          domain.OwnerRoleID,
			BindingID:       string(createdBinding.ID),
			TenantAccountID: string(inserted.ID),
		}); aerr != nil {
			return createdAccountAttempt{}, aerr
		}
		if len(inserted.AccessLabels) != 0 {
			if rerr := w.EmitReconcileEvent(ctx, shared.ReconcileEventUpsert, "iam.account", string(inserted.ID)); rerr != nil {
				return createdAccountAttempt{}, rerr
			}
		}

		return createdAccountAttempt{inserted, createdBinding}, nil
	})
	if err != nil {
		return nil, err
	}
	return u.finishCreate(ctx, result.account, result.binding.ID)
}

func (u *CreateAccountUseCase) finishCreate(ctx context.Context, inserted domain.Account, bindingID domain.AccessBindingID) (*anypb.Any, error) {

	// Post-commit: materialize the owner-binding's per-object membership (scope-self
	// verb-bearing on account:<A> + ARM_ANCHOR over content). nil-safe; the periodic
	// sweep retries otherwise. Non-fatal to Create — the account + binding are
	// durably created.
	if u.reconciler != nil {
		if rerr := u.reconciler.ReconcileBinding(ctx, bindingID); rerr != nil && u.logger != nil {
			u.logger.Error("account create: owner-binding reconcile failed (sweep will retry)",
				"account_id", string(inserted.ID), "binding_id", string(bindingID), "err", rerr)
		}
	}

	return marshalAccount(inserted)
}

// projectStructuralTuples adapts domain.Project.StructuralFacts to the outbox intent
// type for the default project created alongside an Account. Mirrors the identically
// named helper in the project package; both read the one projection in domain.
func projectStructuralTuples(p domain.Project) []service.RelationTuple {
	facts := p.StructuralFacts()
	out := make([]service.RelationTuple, 0, len(facts))
	for _, st := range facts {
		out = append(out, service.RelationTuple{User: st.User, Relation: st.Relation, Object: st.Object})
	}
	return out
}
