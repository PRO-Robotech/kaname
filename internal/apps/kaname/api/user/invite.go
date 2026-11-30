// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package user

// invite.go — UserService.Invite use-case — И второй вход того же потока,
// `MembershipService.Create` (kaname#181, IAM-ID-1 §4 S3.2).
//
// # ДВА ГЛАГОЛА, ОДИН ПОТОК — и это решение, а не удобство
//
// Создание членства есть переезд глагола приглашения на ресурс членства:
// меняется КОНТРАКТ (адрес, имя, форма операции), а не то, что происходит с
// данными. Поэтому оба глагола входят в ОДНУ синхронную приёмку (`admit`) и ОДНУ
// транзакцию (`run`), и различаются ровно тем, чем различаются их контракты:
// сообщением в `metadata` и сообщением в `response`. Второй поток дал бы два
// места об одном предмете, и они разошлись бы на первой же правке семантики
// приглашения. До стадии S4 (снятие `UserService.Invite`) оба входа живут
// рядом; после неё остаётся вход членства.
//
// Flow:
//  1. sync: validate AccountID + email; permission-check через
//     `canInviteUsers` (invite_authz.go — один Check(editor) через
//     cascade-traversal покрывает editor/admin/owner; viewer не может).
//  2. (sync) validate project_id + role_id consistency; peer-check project
//     принадлежит указанному account.
//  3. async (LRO worker): InsertPending в TX — ВСЕГДА, и для новой почты, и
//     для строки, которая уже есть (в этом аккаунте либо в другом): оператор
//     вставки — единственный арбитр строки, членства и срока приглашения
//     (+ optionally INSERT AccessBinding).
//  4. response = User; metadata = {user_id, account_id}.
//
// The external identity provider's admin magic-link step was removed together
// with its client. Invite creates a PENDING user row + optional AccessBinding;
// the invitee activates the row by registering at the invited address, on the
// address-verification outcome (kaname#456).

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

	membershipapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/membership"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/service"
)

// InviteUserInput — параметры use-case'а (resolved из gRPC request).
type InviteUserInput struct {
	AccountID   domain.AccountID
	Email       domain.Email
	DisplayName domain.DisplayName // optional; если "" — defaults к email
	ProjectID   domain.ProjectID   // optional; если set → role_id обязателен
	RoleID      domain.RoleID      // required IFF ProjectID set
}

// ObjectReconciler — narrow port: SYNCHRONOUSLY
// materialize the per-object access of every binding whose selector matches the
// invite-flow's freshly-created iam-native objects (the project-scoped
// AccessBinding + a brand-new invitee user), right after the invite tx commits.
// Under the flat rights model the `from <scope>` ACCESS cascade on these leaf
// types is gone, so the owner/account-admin per-object tuple is materialized
// per-object; the sync call closes the GET-after-create race the async drain would
// otherwise lose. Implemented by reconcile.Reconciler. nil-safe (the co-committed
// reconcile event + periodic sweep are the at-least-once backstop).
type ObjectReconciler interface {
	// ReconcileObjectForward is the ADDITIVE forward fast-path for the invite-flow's
	// freshly-created iam-native objects (iam.user + the project-scoped iam.accessBinding):
	// it materializes ONLY that new object's per-object owner/admin tuples across the
	// matching bindings while holding NO advisory lock at all (neither EXCLUSIVE nor SHARE,
	// no O(scope) recompute),
	// the throughput fix for the owner-tuple materialization lag under a parallel
	// invite burst. It transparently delegates to the FULL ReconcileObject if the object
	// already has members (delete-stale guard).
	ReconcileObjectForwardNoStale(ctx context.Context, objectType, objectID string) error
	// ReconcileObjectForward — СТОРОЖЕВОЙ вход того же прохода: он сперва читает,
	// есть ли у объекта члены, и при непустом наборе уходит на полный проход ради
	// снятия устаревших. Пути СОЗДАНИЯ он не нужен (доказательство — выше), но
	// остаётся в порту: его зовёт правка того же пакета, где прежние факты есть
	// и снятие устаревших — как раз предмет.
	ReconcileObjectForward(ctx context.Context, objectType, objectID string) error
	// ReconcileObject is the FULL EXCLUSIVE object-fan-out (async at-least-once backstop —
	// delete-stale / audit / sweep), driven by the reconcile worker off the co-committed
	// reconcile-outbox event, not the invite hot-path.
	ReconcileObject(ctx context.Context, objectType, objectID string) error
	// ReconcileBinding materializes the invite-flow AccessBinding's OWN grant
	// membership through the unified reconciler — the per-object verb-bearing v_*
	// (+ back-compat tier) tuples derived from the granted role's verbs. Under
	// Design-B (flat-authz verb-bearing) enforcement resolves get→v_get,
	// update→v_update, … so the grant MUST carry v_* — a tier-only emit (the old
	// writeInviteBindingTuples path) leaves the invitee with `editor` but no
	// `v_get`/`v_update`, denied on GET/PATCH of the granted project. This is the
	// SAME materialization path
	// AccessBindingService.Create drives, so the invite-flow grant is identical to a
	// direct binding.
	ReconcileBinding(ctx context.Context, bindingID domain.AccessBindingID) error
}

// InviteUserUseCase — invite-or-bind use-case.
type InviteUserUseCase struct {
	repo    Repo
	opsRepo operations.Repo
	authz   AuthzChecker
	// relations — клиент движка прав. Кортежи им БОЛЬШЕ НЕ ПИШУТСЯ: указатели
	// на предков со-коммичены строкой журнала в самой транзакции приглашения
	// (см. doInvite), а членство выдачи материализует реконсайлер. Поле
	// остаётся ради второй своей роли — проверки права приглашать: тот же
	// клиент удовлетворяет узкому AuthzChecker, и WithRelationStore
	// перенаправляет на него `uc.authz`.
	relations  clients.RelationStore
	reconciler ObjectReconciler // optional, nil-safe
	logger     *slog.Logger
	// inviteTTL — срок, под которым выдаётся приглашение (приёмка ID-MAIL-1,
	// §10 п. 22). Ноль означает «посадка о сроке не высказалась»; величину
	// подставляет `WithInviteTTL` из настройки, а нулевое поле читается как
	// «срок не назначен» и едет в строку как NULL — ровно так выглядят строки,
	// заведённые до появления колонки.
	inviteTTL time.Duration
	// mailLimit — ограничение частоты писем на адрес (Р14/Р22, MAIL-25).
	// Подставляет композиционный корень из настройки; писатель очереди
	// списывает окно перед постановкой намерения, и нулевое ограничение он
	// отвергает — значения «без ограничения» не существует.
	mailLimit outboxtypes.InviteMailRateLimit
	// mailIntents — счётчик исходов намерения отправки (queued ·
	// rate_limited). nil-safe: без наблюдателя исход не считается, но и не
	// меняется.
	mailIntents               InviteMailIntentObserver
	inviteDecisions           InviteDecisionRunner
	inviteDecisionsConfigured bool
}

// InviteMailIntentObserver — узкий порт наблюдаемости намерения отправки.
// Реализует metrics.InviteMailIntentRecorder.
type InviteMailIntentObserver interface {
	IncInviteMailIntent(outcome string)
}

// Клетки счётчика намерений. Набор закрыт; имена совпадают с
// metrics.InviteMailIntentOutcomes дословно, и совпадение держит проба.
const (
	MailIntentQueued      = "queued"
	MailIntentRateLimited = "rate_limited"
)

func NewInviteUserUseCase(
	r Repo,
	opsRepo operations.Repo,
	authz AuthzChecker,
) *InviteUserUseCase {
	return &InviteUserUseCase{
		repo:    r,
		opsRepo: opsRepo,
		authz:   authz,
	}
}

// WithInviteTTL задаёт срок строки приглашения.
//
// Величину читает КОМПОЗИЦИОННЫЙ КОРЕНЬ из настройки и передаёт сюда: use-case
// настройки не читает, иначе он зависел бы от её формы, а не от величины.
// Незаданный срок (ноль) означает «строка выдана без срока», и это законное
// состояние — но не умолчание посадки: умолчание живёт у ручки
// (`config.InviteConfig.TTLOrDefault`), где его судит страж старта.
func (uc *InviteUserUseCase) WithInviteTTL(ttl time.Duration) *InviteUserUseCase {
	uc.inviteTTL = ttl
	return uc
}

// WithInviteMailRateLimit задаёт ограничение частоты писем на адрес и
// наблюдателя исходов намерения. Величину читает КОМПОЗИЦИОННЫЙ КОРЕНЬ из
// настройки (`invite.mail-rate-limit`); use-case её не читает и не судит —
// непозитивную отвергает страж старта, а если она доедет мимо него, откажет
// писатель очереди.
func (uc *InviteUserUseCase) WithInviteMailRateLimit(limit outboxtypes.InviteMailRateLimit, obs InviteMailIntentObserver) *InviteUserUseCase {
	uc.mailLimit = limit
	uc.mailIntents = obs
	return uc
}

// WithObjectReconciler wires the post-commit synchronous per-object materializer.
// nil-safe.
func (uc *InviteUserUseCase) WithObjectReconciler(r ObjectReconciler) *InviteUserUseCase {
	uc.reconciler = r
	return uc
}

// WithRelationStore wires the invite-flow AccessBinding FGA tuple writer.
//
// It also re-points the `CanInviteUsers` permission checker at the real FGA
// client: NewInviteUserUseCase is constructed with the no-op authzStub, so
// without this the invite permission gate always denies even for an account
// admin ("Permission denied to invite users" for the account owner).
// RelationStore satisfies the narrow AuthzChecker interface (both expose
// Check), so the same client backs the permission gate and the tuple writer.
func (uc *InviteUserUseCase) WithRelationStore(relations clients.RelationStore, logger *slog.Logger) *InviteUserUseCase {
	uc.relations = relations
	uc.authz = relations
	uc.logger = logger
	return uc
}

// Execute — вход `UserService.Invite`: metadata `InviteUserMetadata`, response
// `User`. Приёмка и транзакция общие со вторым входом — см. шапку файла.
func (uc *InviteUserUseCase) Execute(ctx context.Context, in InviteUserInput) (*operations.Operation, error) {
	adm, err := uc.admit(ctx, in)
	if err != nil {
		return nil, err
	}
	op, err := operations.NewFromContext(ctx,
		domain.PrefixOperationIAM,
		fmt.Sprintf("Invite user %s to account %s", in.Email, in.AccountID),
		&iamv1.InviteUserMetadata{
			UserId:    string(adm.candidateUserID),
			AccountId: string(in.AccountID),
		},
	)
	if err != nil {
		return nil, err
	}
	if err := uc.opsRepo.Create(ctx, op); err != nil {
		return nil, err
	}

	operations.Run(ctx, uc.opsRepo, op.ID, func(ctx context.Context) (*anypb.Any, error) {
		out, err := uc.run(ctx, adm, in)
		if err != nil {
			return nil, err
		}
		return marshalUser(out.user)
	})
	return &op, nil
}

// CreateMembership — вход `MembershipService.Create`: metadata
// `CreateMembershipMetadata`, response `Membership`.
//
// Ответ собирается из строки членства, прочитанной ТОЙ ЖЕ транзакцией, что её
// завела (`run`), — не чтением после коммита: узкий корень чтения членства
// открывает сессию на пуле чтения, и на реплике только что записанной строки
// могло бы ещё не быть.
func (uc *InviteUserUseCase) CreateMembership(ctx context.Context, in membershipapp.CreateInput) (*operations.Operation, error) {
	inv := InviteUserInput{
		AccountID:   in.AccountID,
		Email:       in.Email,
		DisplayName: in.DisplayName,
		ProjectID:   in.ProjectID,
		RoleID:      in.RoleID,
	}
	adm, err := uc.admit(ctx, inv)
	if err != nil {
		return nil, err
	}
	op, err := operations.NewFromContext(ctx,
		domain.PrefixOperationIAM,
		fmt.Sprintf("Create membership of %s in account %s", in.Email, in.AccountID),
		&iamv1.CreateMembershipMetadata{
			AccountId: string(in.AccountID),
			UserId:    string(adm.candidateUserID),
		},
	)
	if err != nil {
		return nil, err
	}
	if err := uc.opsRepo.Create(ctx, op); err != nil {
		return nil, err
	}

	operations.Run(ctx, uc.opsRepo, op.ID, func(ctx context.Context) (*anypb.Any, error) {
		out, err := uc.run(ctx, adm, inv)
		if err != nil {
			return nil, err
		}
		pb, err := membershipapp.ToProto(out.membership)
		if err != nil {
			return nil, err
		}
		return anypb.New(pb)
	})
	return &op, nil
}

// admission — то, что синхронная приёмка решила и что нужно транзакции:
// кандидат идентификатора человека (на случай заведения строки), след
// приглашения и выдавший — для выдачи на проект, которую кладёт приглашение.
type admission struct {
	candidateUserID domain.UserID
	invitedBy       domain.UserID
	// grantedBy — выдавший по правилу `AccessBindingService.Create`
	// (`authzguard.PrincipalUserID`): человек — его строка, служебная учётка —
	// её идентификатор. Не `invitedBy`: тот — внешний ключ в `users(id)` и
	// машину не называет, а столбец аудита выдачи называет любого принципала
	// (kaname#262).
	grantedBy domain.UserID
}

// admit — СИНХРОННАЯ приёмка, общая для обоих глаголов. Всё до чеканки
// операции: форма входа, право приглашать, согласие проекта с аккаунтом и
// назначаемость роли. Отказ здесь — отказ вызова, операции не существует.
//
// **Sync validation** (все до Operation):
//   - AccountID required, затем форма (own-owned id — первым стейтментом).
//   - Email format (RFC 5321 lite via domain.Email.Validate).
//   - ProjectID+RoleID consistency.
//   - Permission check (CanInviteUsers cascade). 401/PERMISSION_DENIED — НЕ
//     создаем Operation.
func (uc *InviteUserUseCase) admit(ctx context.Context, in InviteUserInput) (admission, error) {
	if err := uc.validateInviteDecisionSelection(); err != nil {
		return admission{}, shared.MapRepoErr(err)
	}
	// 1. Sync validation.
	if in.AccountID == "" {
		return admission{}, shared.InvalidArg("account_id", "Illegal argument account_id: required")
	}
	// Форма СВОЕГО идентификатора судится здесь, до вопроса к модели прав:
	// негодная строка не станет аккаунтом ни при каком ответе модели, и отвечать
	// на неё отказом прав значило бы предлагать просить права на то, чего нет.
	if err := shared.ValidateResourceID(string(in.AccountID), domain.PrefixAccount, "account"); err != nil {
		return admission{}, err
	}
	if err := in.Email.Validate(); err != nil {
		return admission{}, shared.MapValidationErr(err)
	}
	if in.DisplayName != "" {
		if err := in.DisplayName.Validate(); err != nil {
			return admission{}, shared.MapValidationErr(err)
		}
	}
	if in.ProjectID != "" && in.RoleID == "" {
		return admission{}, shared.InvalidArg("role_id", "Illegal argument role_id: required when project_id is set")
	}
	if in.ProjectID == "" && in.RoleID != "" {
		return admission{}, shared.InvalidArg("project_id", "Illegal argument project_id: required when role_id is set")
	}

	// 2. Permission check через cascade Check(editor).
	principal := operations.PrincipalFromContext(ctx)
	if principal.ID == "" {
		return admission{}, status.Error(codes.Unauthenticated, "principal required")
	}
	allowed, err := canInviteUsers(ctx, uc.authz, string(in.AccountID))
	if err != nil {
		return admission{}, fmt.Errorf("authz check: %w", err)
	}
	if !allowed {
		return admission{}, status.Errorf(codes.PermissionDenied,
			"Permission denied to invite users in account %s", in.AccountID)
	}

	// 3. Peer-check project (если указан) — он должен принадлежать тому же
	// Account. Same-DB read (Project — ресурс kaname, нет cross-service hop).
	if in.ProjectID != "" {
		rd, rerr := uc.repo.Reader(ctx)
		if rerr != nil {
			return admission{}, shared.MapRepoErr(rerr)
		}
		prj, perr := rd.Projects().Get(ctx, in.ProjectID)
		_ = rd.Rollback(ctx)
		if perr != nil {
			return admission{}, shared.MapRepoErr(perr)
		}
		if prj.AccountID != in.AccountID {
			return admission{}, status.Error(codes.FailedPrecondition,
				"project_id belongs to different account")
		}

		// The role must be assignable on the scope this invitation binds it to —
		// the same question AccessBinding.Create asks, asked here because this flow
		// is the OTHER writer of the same table and used to insert without asking.
		//
		// The account boundary is what it protects: a custom role belongs to the
		// account that defined it. Binding a foreign account's role does not hand
		// the inviter anything of that account's (the scope is their own project),
		// but it PINS the role in the other account for ever — the reference is
		// restrict-on-delete, so its owner is refused deletion while the listing
		// that would explain the refusal filters that binding out, because it lives
		// in a scope they hold no authority over.
		//
		// The database refuses this too (migration 0072), for every writer. This
		// gate is what makes the refusal say WHY, in the platform's contract tone,
		// instead of surfacing a constraint violation.
		if rerr := uc.assertRoleAssignableOnProject(ctx, in.RoleID, in.ProjectID, in.AccountID); rerr != nil {
			return admission{}, rerr
		}
	}

	// 4. Идентификатор человека в метаданных операции.
	//
	// ИЗВЕСТНАЯ почта — её строка (глобальный ключ почты: у человека строка
	// одна), НЕИЗВЕСТНАЯ — кандидат, который получит новая строка. Спросить
	// здесь, а не чеканить кандидата вслепую, нужно ради двух читателей
	// метаданных: вызывающего, который иначе получал бы идентификатор,
	// которого нет ни у одной строки, и разрешения осиротевшей операции,
	// которое ищет пару «человек × аккаунт» именно по этому полю.
	//
	// Это НЕ проверка-перед-записью: арбитр по-прежнему оператор вставки под
	// замком (`InsertPending`, ON CONFLICT по почте), и его исход от этого
	// чтения не зависит. Чтение лишь называет вероятную строку; окно между ним
	// и транзакцией (конкурентное первое появление того же человека) закрыто
	// самой транзакцией, а разрешение сироты на промахе велит повторить —
	// повтор идемпотентен по построению.
	userID, err := uc.knownUserID(ctx, in.Email)
	if err != nil {
		return admission{}, err
	}
	if userID == "" {
		userID = domain.UserID(ids.NewID(domain.PrefixUser))
	}

	// `users.invited_by` is a foreign key into `users(id)` — it names the USER who
	// invited, and nothing else can be named there. Stamping it from the principal
	// id regardless of the principal's TYPE wrote `sva…` into that column for a
	// machine caller, and the insert died on the constraint; the failure reached
	// the caller as the unmapped-FK fallback text, which names neither the column
	// nor the cause.
	//
	// A service account is a legitimate inviter — it simply is not a user, so there
	// is no inviting user to record. The column is left NULL, and the actor is not
	// lost: the Operation carries `principalType`/`principalId`, which is where a
	// non-user actor belongs. Same question the authz model answers through
	// authzguard.SubjectFromPrincipal — name the principal by the type it has,
	// never by a type that merely fits the column.
	return admission{
		candidateUserID: userID,
		invitedBy:       domain.UserID(authzguard.HumanUserID(ctx)),
		grantedBy:       domain.UserID(authzguard.PrincipalUserID(ctx)),
	}, nil
}

// knownUserID — строка человека по почте, если она в платформе уже есть; пусто,
// если нет. Прочие отказы чтения — отказ приёмки: молча подставить кандидата
// значило бы назвать в метаданных строку, которой не будет.
func (uc *InviteUserUseCase) knownUserID(ctx context.Context, email domain.Email) (domain.UserID, error) {
	rd, err := uc.repo.Reader(ctx)
	if err != nil {
		return "", shared.MapRepoErr(err)
	}
	defer func() { _ = rd.Rollback(ctx) }()
	u, err := rd.Users().GetByEmail(ctx, email)
	switch {
	case err == nil:
		return u.ID, nil
	case stderrors.Is(err, iamerr.ErrNotFound):
		return "", nil
	default:
		return "", shared.MapRepoErr(err)
	}
}

// assertRoleAssignableOnProject refuses an invitation whose role may not be bound on
// the invited project.
//
// It asks the same predicate AccessBinding.Create asks: a system role goes anywhere;
// a custom role of THIS account goes on its own account and on projects nested in it;
// a project role goes on its own project; nothing else. The account boundary is never
// crossed.
//
// A role that is not visible from this scope collapses to the absent-role text —
// byte-identical to a genuine miss — so a foreign account's role cannot be told apart
// from one that does not exist (the same hide-existence contract RoleService.Get
// keeps). Otherwise the refusal names the role and its tier, because the caller can
// act on that.
func (uc *InviteUserUseCase) assertRoleAssignableOnProject(
	ctx context.Context, roleID domain.RoleID, projectID domain.ProjectID, accountID domain.AccountID,
) error {
	rd, err := uc.repo.Reader(ctx)
	if err != nil {
		return shared.MapRepoErr(err)
	}
	defer func() { _ = rd.Rollback(ctx) }()

	roles := rd.Roles()
	if roles == nil {
		// Fail closed: an unwired catalog must refuse, never skip the question.
		return status.Error(codes.Unavailable, "role catalog unavailable")
	}
	role, err := roles.Get(ctx, roleID)
	if err != nil {
		if stderrors.Is(err, iamerr.ErrNotFound) {
			return status.Errorf(codes.FailedPrecondition, "Role %s not found", roleID)
		}
		return shared.MapRepoErr(err)
	}
	if domain.IsRoleAssignableInAccount(role, "project", string(projectID), string(accountID)) {
		return nil
	}
	// Not assignable. Visible from this scope means: a system catalog role, or a role
	// of this account's own tree. Anything else must not be distinguishable from
	// absent.
	if !role.IsSystem && string(role.AccountID) != string(accountID) && role.ProjectID == "" {
		return status.Errorf(codes.FailedPrecondition, "Role %s not found", roleID)
	}
	if role.ProjectID != "" && string(role.ProjectID) != string(projectID) {
		return status.Errorf(codes.FailedPrecondition, "Role %s not found", roleID)
	}
	return status.Errorf(codes.FailedPrecondition,
		"role %s is not assignable on project:%s", roleID, projectID)
}

// inviteOutcome — что транзакция приглашения оставила после себя: строка
// человека и её членство в названном аккаунте, прочитанное ТОЙ ЖЕ транзакцией.
// Каждый вход потока проецирует из этого своё `response`.
type inviteOutcome struct {
	user       domain.User
	membership domain.Membership
}

// run — асинхронная часть, общая для обоих глаголов: транзакция приглашения
// плюс синхронная материализация после коммита.
func (uc *InviteUserUseCase) run(ctx context.Context, adm admission, in InviteUserInput) (inviteOutcome, error) {
	candidateID, invitedBy := adm.candidateUserID, adm.invitedBy
	dn := in.DisplayName
	if dn == "" {
		dn = defaultDisplayName(in.Email)
	}

	// INSERT строки и членства + AB-INSERT в одной TX.
	type inviteTxResult struct {
		user       domain.User
		userIsNew  bool
		membership domain.Membership
		createdAB  domain.AccessBinding
		haveAB     bool
		// mailAsked/mailQueued — просили ли поставить письмо и поставлено ли
		// оно; расходятся ровно тогда, когда окно адресата полно.
		mailAsked  bool
		mailQueued bool
	}
	body := func(ctx context.Context, w kanamerepo.InviteMutationEffects, prepared PreparedInvite,
		insertPending func(context.Context, domain.User) (domain.User, bool, error),
	) (inviteTxResult, error) {
		var out inviteTxResult
		// ОПЕРАТОР ВСТАВКИ — ОДИН НА КАЖДОЙ ВЕТВИ, и строка, которая уже есть
		// в этом аккаунте, проходит через него так же, как новая и как строка
		// человека, приглашаемого во второй аккаунт (приёмка A198, Р5). Срок
		// приглашения пишет ТОЛЬКО он — правилом «продлить, не укорачивая,
		// лишь у PENDING» под замком строки (`ON CONFLICT … DO UPDATE`).
		// Прежде здесь стояла быстрая ветвь «строка уже в этом аккаунте —
		// взять как есть» по чтению ДО транзакции: она решала ветвь вне
		// замка (запрет #10) и обходила правило срока, так что повторное
		// приглашение истёкшей строки отвечало успехом, ставило письмо — и
		// оставляло приглашение невыкупаемым. Второй писатель срока в той
		// ветви дал бы два места об одном правиле; поэтому ветви нет вовсе.
		//
		// Признак заведения — несущий: с глобальным ключом идентичности
		// конфликт означает «человек уже есть в платформе», и для такой
		// строки указатель на предка и материализация не эмитятся.
		ins, insertedNow, err := insertPending(ctx, domain.User{
			ID:           candidateID,
			AccountID:    in.AccountID,
			Email:        in.Email,
			DisplayName:  dn,
			InviteStatus: domain.InviteStatusPending,
			InvitedBy:    invitedBy,
		})
		if err != nil {
			return inviteTxResult{}, err
		}
		if prepared != nil && ins.ID != prepared.RecipientID() {
			return inviteTxResult{}, iamerr.ErrAborted
		}
		out.user = ins
		out.userIsNew = insertedNow

		// Optional bind-to-Project. The insert is STRICT create, NOT idempotent:
		// the `ON CONFLICT DO UPDATE SET id = access_bindings.id` this comment used
		// to describe was deliberately removed (see abWriter.Insert in
		// internal/repo/kaname/pg/access_binding_repo.go — the silent upsert hid a
		// real duplicate grant and polluted the audit chain). Re-inviting into a
		// project the subject already holds an ACTIVE grant on collides on the
		// partial UNIQUE access_bindings_active_grant_uniq (migration 0003, the
		// 5-tuple + target digest WHERE revoked_at IS NULL) → SQLSTATE 23505 →
		// ErrAlreadyExists, and since this runs inside the invite writer-tx the
		// WHOLE invite rolls back with it. Do not "restore" idempotency here.
		//
		// The AccessBinding subject must be the SAME user-row that the
		// api-gateway resolves the invitee's JWT to (InternalIAMService.
		// LookupSubject → the oldest row of the identity that may
		// authenticate). With the
		// user-per-Account model one identity has N user-rows (one per Account):
		// `user` above is the per-Account row in `in.AccountID` (a fresh PENDING
		// row, or an existing row in that Account). If the invitee is ALREADY
		// ACTIVE in another Account (e.g. their bootstrap personal Account), the
		// gateway resolves the JWT to that older row, NOT this one — so a
		// project-grant tuple on `user.ID` would be `no path` for the
		// gateway-resolved subject. AccessBinding.subject_id is Account-agnostic
		// (it grants ANY user a role on ANY resource), so resolve the canonical
		// (gateway-visible) identity row and bind the project-scoped grant to it.
		if in.ProjectID != "" {
			var subjectID domain.SubjectID
			if prepared != nil {
				subjectID = domain.SubjectID(prepared.RecipientID())
			} else {
				subjectID = uc.resolveCanonicalSubjectID(ctx, out.user, in.Email)
			}
			ab := domain.AccessBinding{
				ID:           domain.AccessBindingID(ids.NewID(domain.PrefixAccessBinding)),
				SubjectType:  domain.SubjectTypeUser,
				SubjectID:    subjectID,
				RoleID:       in.RoleID,
				ResourceType: domain.ResourceType("project"),
				ResourceID:   string(in.ProjectID),
				// Выдавший — тем же правилом, что у AccessBindingService.Create:
				// одно право, положенное двумя глаголами, не различается по полю
				// аудита (kaname#262). Записи об отзыве и удалении берут актора
				// отсюда.
				GrantedByUserID: adm.grantedBy,
				// F8: whole-project invite grant (explicit allInScope).
				Target: domain.AccessTarget{AllInScope: true},
			}
			if prepared != nil {
				ab = prepared.Binding()
			}
			ins, abErr := w.AccessBindingsW().Insert(ctx, ab)
			if abErr != nil {
				return inviteTxResult{}, abErr
			}
			// Состав субъектов выдачи ОБЯЗАН быть записан вместе с ней.
			// Форма вердикта заходит в выдачи с пары «субъект + область»
			// через дочернюю таблицу: выдача без неё невидима вердикту
			// целиком — право записано, читается списками и не действует.
			// Отличить это состояние от «права не выдавали» нечем, поэтому
			// оно и прожило незамеченным, пока право вычислял внешний
			// движок: ему кортежи писались другим путём.
			if serr := w.AccessBindingsW().InsertSubjects(ctx, ins.ID,
				[]domain.Subject{{Type: domain.SubjectTypeUser, ID: subjectID}}); serr != nil {
				return inviteTxResult{}, serr
			}
			out.createdAB = ins
			out.haveAB = true
			// Co-commit a reconcile
			// event for the NEW access_binding object so the owner `*.*` binding
			// materializes admin on iam_access_binding:<id> (the flat model dropped
			// the `from <scope>` access cascade). ban #10 co-commit.
			if err := w.EmitReconcileEvent(ctx, shared.ReconcileEventUpsert, "iam.accessBinding", string(ins.ID)); err != nil {
				return inviteTxResult{}, err
			}
			// Указатель на предка для объекта привязки
			// (`iam_access_binding:<id>#project@project:<id>`), без которого
			// iam_access_binding-scoped Get/Delete не резолвится.
			//
			// СО-КОММИТ, а не запись после коммита. Прежде тут стоял
			// post-commit best-effort прямо в движок: он терял кортеж на
			// недоступности движка И — что тише и потому хуже — клал в движок
			// строку, которой НЕТ в журнале `kaname.fga_outbox`. Состояние
			// движка обязано быть свёрткой журнала (миграция 0098): кортеж мимо
			// журнала проекция `relation_fact` не увидит никогда, и форма E
			// ответит «нет» там, где движок отвечает «да», — молча, потому что
			// пустая проекция неотличима от честного отказа.
			//
			// ВЕДОМОСТЬ — ТЕМ ЖЕ НАБОРОМ И В ТОЙ ЖЕ ТРАНЗАКЦИИ (kaname#670, класс
			// #665). Снятие выдачи — штатное (`AccessBinding.Delete`) и дренажом
			// области при удалении проекта (`shared.RevokeBindingsInScope`) —
			// снимает РОВНО записанное в ведомости выпущенных кортежей. Без неё
			// строка выдачи уходила, а указатель оставался фактом модели прав на
			// проект, которого больше нет. Эмитируемое и записанное выпущенным —
			// одно значение, а не два списка.
			bindingTuples := []service.RelationTuple{{
				User:     fmt.Sprintf("project:%s", ins.ResourceID),
				Relation: "project",
				Object:   fmt.Sprintf("iam_access_binding:%s", ins.ID),
			}}
			if ferr := w.EmitFGARelationWrite(ctx, bindingTuples); ferr != nil {
				return inviteTxResult{}, ferr
			}
			if lerr := w.AccessBindingsW().InsertEmittedTuples(ctx, ins.ID, ledgerTuples(bindingTuples)); lerr != nil {
				return inviteTxResult{}, lerr
			}
		}
		// A freshly-inserted invitee user row must forward-materialize under the
		// owner `*.*` binding. Co-commit the reconcile event in the SAME writer-tx
		// as the InsertPending (ban #10).
		//
		// ЗДЕСЬ СТОЯЛО «the flat model dropped the iam_user `from account` access
		// cascade» — И ЭТО НЕВЕРНО. Модель объявляет `define super_admin: admin from
		// account` у типа `iam_user` и сегодня, а компилятор плана даёт от неё два
		// источника всем семи отношениям типа. Плоская модель сняла ЯРУСНЫЙ каскад
		// (`viewer`/`editor` от аккаунта), а не уровень супер-доступа. Комментарий,
		// объявляющий каскад снятым, ведёт к правке модели «раз его всё равно нет» —
		// и она отняла бы доступ у владельца аккаунта и у делегированного
		// администратора (измерено вердиктом, обе стороны).
		if out.userIsNew {
			if err := w.EmitReconcileEvent(ctx, shared.ReconcileEventUpsert, "iam.user", string(out.user.ID)); err != nil {
				return inviteTxResult{}, err
			}
			// Указатель `iam_user:<id>#account@account:<acc>`: без него
			// per-resource UserService.Get на приглашённом — FGA `no path`.
			// Со-коммит по той же причине, что и у привязки выше; форма
			// кортежа байт-идентична пути активации приглашения
			// (internal_upsert.go), который ушёл с post-commit-записи раньше.
			if ferr := w.EmitFGARelationWrite(ctx, []service.RelationTuple{{
				User:     fmt.Sprintf("account:%s", out.user.AccountID),
				Relation: "account",
				Object:   fmt.Sprintf("iam_user:%s", out.user.ID),
			}}); ferr != nil {
				return inviteTxResult{}, ferr
			}
		}
		// ПИСЬМО ПРИГЛАШЕНИЯ — намерение в очередь, В ЭТОЙ ЖЕ транзакции
		// (Р23/Р25 приёмки ID-MAIL-1). Атомарность несущая: при откате
		// приглашения намерения нет ВОВСЕ, поэтому письма о приглашении,
		// которого не случилось, не бывает by construction. Прямой вызов
		// ретранслятора отсюда не дал бы ни этого, ни переживания
		// намерением смерти процесса.
		//
		// ПИСЬМО УХОДИТ, ПОКА ПРИГЛАШЕНИЕ НЕ ВЫКУПЛЕНО, — и на заведении
		// строки, и на повторном приглашении того же адреса в тот же аккаунт
		// (MAIL-36: повтор идемпотентен, письмо отправляется повторно В
		// ПРЕДЕЛАХ ограничения частоты). Здесь стояло «только на заведении
		// строки», и предел держался построением, потому что ограничителя
		// ещё не было; теперь предел держит ОКНО АДРЕСАТА, которое писатель
		// очереди списывает перед постановкой (MAIL-25), и обладатель права
		// приглашать не сделает из глагола средство рассылки.
		//
		// Выкупленному (ACTIVE) и заблокированному письмо не уходит:
		// приглашать некуда, а писать «вы приглашены» тому, кто уже в
		// аккаунте, значит слать письмо без предмета.
		//
		// Адрес страницы входа намеренно НЕ передаётся: он величина
		// установки, а не сведение use-case'а, и подставляет его
		// отправитель из своей настройки.
		if out.user.InviteStatus == domain.InviteStatusPending {
			queued, merr := w.EmitInviteMail(ctx, outboxtypes.InviteMailIntent{
				UserID:    string(out.user.ID),
				AccountID: string(in.AccountID),
				To:        string(in.Email),
				Limit:     uc.mailLimit,
			})
			if merr != nil {
				return inviteTxResult{}, merr
			}
			out.mailQueued = queued
			out.mailAsked = true
		}
		// ЧЛЕНСТВО ЧИТАЕТСЯ ЗДЕСЬ — ЭТОЙ ЖЕ ТРАНЗАКЦИЕЙ, ДО ФИКСАЦИИ. Строка
		// заведена (или уже была) вставкой выше, и ответ операции создания
		// членства обязан нести именно её: идентификатор, состояние (из
		// личности) и след приглашения. Чтение после коммита узким корнем
		// шло бы на пул чтения, а на реплике этой строки могло бы ещё не быть.
		// Пары нет только при нарушенной конструкции хранилища — вставка
		// заводит её тем же оператором, — поэтому отсутствие здесь ОТКАЗ, а
		// не пустой ответ.
		m, merr := w.Users().Membership(ctx, out.user.ID, in.AccountID)
		if merr != nil {
			return inviteTxResult{}, fmt.Errorf("membership of %s in %s after invite: %w",
				out.user.ID, in.AccountID, merr)
		}
		out.membership = m
		return out, nil
	}
	var res inviteTxResult
	var err error
	if uc.inviteDecisionsConfigured {
		if err = uc.validateInviteDecisionSelection(); err != nil {
			return inviteOutcome{}, err
		}
		p := operations.PrincipalFromContext(ctx)
		intent := InviteDecisionIntent{
			Actor:                             domain.Subject{Type: domain.SubjectType(p.Type), ID: domain.SubjectID(p.ID)},
			CandidateUserID:                   candidateID,
			AccountID:                         in.AccountID,
			Email:                             in.Email,
			ProjectID:                         in.ProjectID,
			RoleID:                            in.RoleID,
			InvitedBy:                         adm.invitedBy,
			GrantedBy:                         adm.grantedBy,
			InviteTTL:                         uc.inviteTTL,
			AllowMembershipAtExistingDeadline: in.ProjectID == "",
		}
		if in.ProjectID != "" {
			intent.BindingID = domain.AccessBindingID(ids.NewID(domain.PrefixAccessBinding))
		}
		err = uc.inviteDecisions.RunInviteDecision(ctx, intent, func(ctx context.Context, w InviteMutationWriter, p PreparedInvite) error {
			var e error
			res, e = body(ctx, w, p, w.InsertPendingInvitee)
			return e
		})
	} else {
		res, err = shared.DoWithWriteTx(ctx, uc.repo, func(ctx context.Context, w Writer) (inviteTxResult, error) {
			return body(ctx, w, nil, func(ctx context.Context, candidate domain.User) (domain.User, bool, error) {
				return w.UsersW().InsertPending(ctx, candidate, uc.inviteDeadline())
			})
		})
	}
	if err != nil {
		// Runner сохраняет ошибки для whole-attempt retry; публичную полосу
		// переводим только после его завершения, как прежний DoWithWriteTx.
		return inviteOutcome{}, shared.MapRepoErrAt(ctx, err)
	}
	user := res.user
	userIsNew := res.userIsNew
	createdAB := res.createdAB
	haveAB := res.haveAB
	// Исход намерения считается ПОСЛЕ коммита: до него намерение ещё может
	// откатиться вместе с приглашением, и счётчик утверждал бы о письме,
	// которого не поставили.
	if res.mailAsked {
		uc.observeMailIntent(res.mailQueued)
	}

	// Указатели на предков (привязка→проект, пользователь→аккаунт) СО-КОММИЧЕНЫ
	// строкой журнала в транзакции выше — здесь их больше не пишут. Членство
	// выдачи (project-scoped v_* + tier) по-прежнему материализует общий
	// реконсайлер ниже, а не рука.

	// SYNCHRONOUSLY materialize the
	// per-object access on the just-committed invite-flow objects so the owner /
	// account-admin per-object admin/v_* tuple is observable when the Operation
	// reports done — closing the GET-after-create race the async event drain (the
	// co-committed EmitReconcileEvent rows above) would otherwise lose under the flat
	// model. Best-effort/non-fatal: rows are durably committed; reconcile event +
	// sweep backstop. nil-safe.
	if haveAB {
		// Materialize the invite grant's OWN membership (per-object v_* + tier from the
		// role's verbs) through the unified reconciler — Design-B verb-bearing parity
		// with AccessBindingService.Create (the invitee gets v_get/v_update on the
		// granted project, not just `editor`). nil-safe / non-fatal (sweep
		// backstops).
		uc.reconcileBinding(ctx, createdAB.ID)
		// Also reconcile the iam_access_binding OBJECT so the owner/account-admin's
		// per-object admin tuple on the new binding materializes (flat model).
		uc.reconcileObject(ctx, "iam.accessBinding", string(createdAB.ID))
	}
	if userIsNew {
		uc.reconcileObject(ctx, "iam.user", string(user.ID))
	}

	return inviteOutcome{user: user, membership: res.membership}, nil
}

// observeMailIntent — исход намерения отправки в счётчик. Ответ глагола от
// исхода не зависит (Р9): сверхнормативное письмо не отправляется молча для
// вызывающего и ГРОМКО для оператора — только здесь это различие и существует.
func (uc *InviteUserUseCase) observeMailIntent(queued bool) {
	if uc.mailIntents == nil {
		return
	}
	if queued {
		uc.mailIntents.IncInviteMailIntent(MailIntentQueued)
		return
	}
	uc.mailIntents.IncInviteMailIntent(MailIntentRateLimited)
}

// inviteDeadline — момент, после которого выданное сейчас приглашение перестанет
// активироваться. Нулевое время означает «срок не назначен».
//
// Отсчёт ведётся ЗДЕСЬ, а не в хранилище: срок есть свойство ВЫДАЧИ, и считать
// его надо от неё. Вычисление в хранилище от времени строки дало бы ту же
// величину сегодня и другую после правки ручки — у приглашений, выданных под
// прежней.
func (uc *InviteUserUseCase) inviteDeadline() time.Time {
	if uc.inviteTTL <= 0 {
		return time.Time{}
	}
	return time.Now().UTC().Add(uc.inviteTTL)
}

// reconcileObject runs the post-commit synchronous per-object materialization via the
// ADDITIVE forward fast-path (nil-safe, non-fatal — logs and proceeds; the co-committed
// reconcile event + periodic sweep are the at-least-once backstop). Both invite-flow
// objects it materializes (the brand-new iam.user + the project-scoped iam.accessBinding)
// have NO prior members, so the forward path stays additive — the throughput hot-path —
// instead of the FULL EXCLUSIVE ReconcileObject that serialized on the account's single
// owner binding under a parallel invite burst. The FULL ReconcileObject REMAINS the async
// at-least-once backstop, driven by the co-committed reconcile events emitted in doInvite.
func (uc *InviteUserUseCase) reconcileObject(ctx context.Context, objectType, objectID string) {
	if uc.reconciler == nil {
		return
	}
	if rerr := uc.reconciler.ReconcileObjectForwardNoStale(ctx, objectType, objectID); rerr != nil && uc.logger != nil {
		uc.logger.Error("invite user: object forward reconcile failed (event/sweep will retry)",
			"object_type", objectType, "object_id", objectID, "err", rerr)
	}
}

// reconcileBinding runs the post-commit synchronous grant-membership materialization
// for the invite-flow AccessBinding (nil-safe, non-fatal). It drives the unified
// reconciler so the grant emits the per-object verb-bearing v_* (+ back-compat tier)
// tuples derived from the granted role's verbs — Design-B parity with
// AccessBindingService.Create. The periodic sweep + the binding's reconcile-event
// backstop a transient failure.
func (uc *InviteUserUseCase) reconcileBinding(ctx context.Context, bindingID domain.AccessBindingID) {
	if uc.reconciler == nil {
		return
	}
	if rerr := uc.reconciler.ReconcileBinding(ctx, bindingID); rerr != nil && uc.logger != nil {
		uc.logger.Error("invite user: binding grant reconcile failed (sweep will retry)",
			"binding_id", string(bindingID), "err", rerr)
	}
}

// resolveCanonicalSubjectID returns the user-row id the api-gateway resolves
// the invitee's JWT to — the subject a project-scoped AccessBinding (and its
// FGA tuple) must be granted to so the per-RPC authz Check finds a path.
//
// The gateway resolves a JWT via InternalIAMService.LookupSubject, which reads
// the identity's rows by external_id ordered created_at ASC and answers with
// the first one that may authenticate (the oldest ACTIVE row of the identity).
// With the user-per-Account model one identity has N rows (one per Account);
// the invite-flow works on the per-Account row in `in.AccountID`, which is
// NOT necessarily that oldest ACTIVE row:
//
//   - the invitee may ALREADY be ACTIVE in another Account (e.g. a bootstrap
//     personal Account) — that older row carries the external_id and is what
//     the gateway resolves; the just-created per-Account PENDING row has an
//     empty external_id, so the identity lookup never reaches it;
//   - so a project-grant on the per-Account row's id would be `no path` for
//     the gateway-resolved subject.
//
// AccessBinding.subject_id is Account-agnostic, so this resolves the canonical
// (gateway-visible) identity row by EMAIL (the invitee identifier the invite
// request carries — the per-Account row's external_id may still be empty at
// AB-creation time): the oldest ACTIVE user-row with that email. When the
// invitee has no ACTIVE row anywhere (a genuinely new invitee who has never
// signed in), it falls back to the per-Account row's own id — once that
// PENDING row is activated by first-login it becomes the identity's row.
// Best-effort: any lookup error falls back to `perAccountRow.ID`.
func (uc *InviteUserUseCase) resolveCanonicalSubjectID(
	ctx context.Context, perAccountRow domain.User, email domain.Email,
) domain.SubjectID {
	fallback := domain.SubjectID(perAccountRow.ID)
	rd, err := uc.repo.Reader(ctx)
	if err != nil {
		return fallback
	}
	defer func() { _ = rd.Rollback(ctx) }()
	actives, err := rd.Users().FindActiveByEmail(ctx, email)
	if err != nil || len(actives) == 0 {
		return fallback
	}
	// FindActiveByEmail is ordered created_at ASC — actives[0] is the oldest
	// ACTIVE row, exactly the row LookupSubject (and thus the gateway) resolves
	// the invitee's JWT to.
	canonical := domain.SubjectID(actives[0].ID)
	if uc.logger != nil && string(canonical) != string(perAccountRow.ID) {
		// Почты здесь НЕТ намеренно: поток журнала уезжает оператору установки,
		// чью политику хранения мы не знаем, а личные данные в него не пишутся ни
		// на успешном пути, ни на отказном. Это норма периметра, а не
		// предпочтение: журнал переживает запрос и уходит туда, где мы не
		// распоряжаемся сроком хранения.
		// Коррелировать есть по чему — обе строки названы своими
		// идентификаторами, и именно они отвечают на вопрос «почему выдача ушла
		// не на свежую строку» (задача kacho#2482).
		uc.logger.Info("invite: project-grant bound to canonical identity row",
			"per_account_row", string(perAccountRow.ID),
			"canonical_row", string(canonical))
	}
	return canonical
}

// defaultDisplayName — extract local-part из email (до '@'); usable как
// placeholder display_name для PENDING-row до first-login.
func defaultDisplayName(email domain.Email) domain.DisplayName {
	s := string(email)
	if i := strings.IndexByte(s, '@'); i > 0 {
		return domain.DisplayName(s[:i])
	}
	return domain.DisplayName(s)
}
