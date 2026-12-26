// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package operationresolver implements the IAM operations.Resolver: given the
// metadata of an orphaned operation (a row left done=false because the worker
// process died mid-flight), it determines the terminal outcome by reading the
// committed reality of the resource. The reconciler engine lives in corelib; this
// resolver knows the IAM metadata types and resource tables.
package operationresolver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"google.golang.org/protobuf/types/known/anypb"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/dto"
	_ "github.com/PRO-Robotech/kaname/internal/dto/toproto" // переводы реестра: резолвер зависит от них сам, а не через соседа
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// kind — семантика операции для разрешения orphan'а по существованию ресурса.
type kind int

const (
	kindCreate kind = iota
	kindUpdate
	kindDelete
)

// AccessKeyReader — читатель строки ключа доступа по паре (человек, ключ):
// ключи живут своим адаптером, не в CQRS-корне `Reader`, поэтому порт свой
// (Ф7, kacho#1273).
type AccessKeyReader interface {
	KeyOwnedByID(ctx context.Context, userID domain.UserID, id domain.AccessKeyID) (domain.AccessKey, bool, error)
}

// Resolver реализует operations.Resolver поверх IAM-репозитория.
type Resolver struct {
	repo kanamerepo.Repository
	keys AccessKeyReader
	log  *slog.Logger
	// cat — ЖИВЫЕ строки каталога: набор глаголов типа для превью роли (kacho#1994).
	//
	// Нужен здесь по той же причине, что и на пути чтения: осиротевшая операция
	// над ролью доводится до терминального исхода ЭТИМ кодом, и её ответ несёт то
	// же превью, что вернул бы `Get`. Собрать его другим источником значило бы
	// отдать арендатору два разных ответа об одной роли.
	cat catalog.Source
}

// Option — функциональная опция Resolver.
type Option func(*Resolver)

// WithLogger подключает структурированный логгер.
func WithLogger(l *slog.Logger) Option {
	return func(r *Resolver) {
		if l != nil {
			r.log = l
		}
	}
}

// New конструирует Resolver.
//
// Каталожный факт приходит ОБЯЗАТЕЛЬНЫМ параметром: роль без набора глаголов
// проекция отвергает, и опция позволила бы забыть провязку — исход был бы виден
// только тогда, когда осиротевшая операция над ролью впервые дойдёт до резолва.
//
// Читатель ключей доступа — тоже ОБЯЗАТЕЛЬНЫЙ параметр: осиротевшая регистрация
// или снятие ключа без него ушли бы в ветку по умолчанию и не стали бы
// терминальными никогда (гейт `TestEveryOperationMetadataIsResolvedOrPinned`).
func New(repo kanamerepo.Repository, cat catalog.Source, keys AccessKeyReader, opts ...Option) *Resolver {
	r := &Resolver{repo: repo, cat: cat, keys: keys, log: slog.Default()}
	for _, o := range opts {
		o(r)
	}
	return r
}

// Resolve определяет терминальный исход осиротевшей операции по типу ее метаданных
// и committed-реальности ресурса. Неизвестный тип метаданных → Skip (строка
// остается done=false, не наша операция в этом прогоне).
func (r *Resolver) Resolve(ctx context.Context, op operations.Operation) (operations.ResolverResult, error) {
	if op.Metadata == nil {
		return skip(), nil
	}
	msg, err := op.Metadata.UnmarshalNew()
	if err != nil {
		r.log.Warn("operation resolver: undecodable metadata, skipping orphan",
			"op", op.ID, "type_url", op.Metadata.TypeUrl, "err", err)
		return skip(), nil
	}

	// Creates have a commit witness. Project changes finish in their own
	// transaction, so a pending row means they never committed. Re-reading
	// whatever currently has the proposed ID can give a false success or
	// put a different generation's data into the orphan's response.
	switch msg.(type) {
	case *iamv1.CreateAccountMetadata, *iamv1.CreateProjectMetadata,
		*iamv1.CreateGroupMetadata, *iamv1.CreateServiceAccountMetadata,
		*iamv1.CreateRoleMetadata, *iamv1.CreateAccessBindingMetadata,
		*iamv1.UpdateProjectMetadata, *iamv1.DeleteProjectMetadata:
		if proof, ok := r.repo.(interface {
			OperationCommitEvidence(context.Context, operations.Operation) (admitted, committed bool, err error)
		}); ok {
			admitted, committed, err := proof.OperationCommitEvidence(ctx, op)
			if err != nil {
				return operations.ResolverResult{}, fmt.Errorf("operationresolver: commit evidence: %w", err)
			}
			if admitted {
				if committed {
					return done(nil), nil
				}
				return interrupted(), nil
			}
		}
		// Internal and earlier operations without a public admission
		// retain their own completion contracts below.
	}

	// Ветки со своим доказательством коммита или без CQRS-читателя.
	switch m := msg.(type) {
	case *iamv1.CreateAccountMetadata:
		return r.resolveAccountCreation(ctx, op, m)
	case *iamv1.ResetSecondFactorMetadata:
		// The reset leaves the User row in place. Only its operation-bound,
		// atomic completion can attest that the factor was removed.
		custody, ok := r.repo.(interface {
			ResetSecondFactorCompletion(context.Context, operations.Operation) (*anypb.Any, error)
		})
		if !ok {
			return interrupted(), nil
		}
		response, err := custody.ResetSecondFactorCompletion(ctx, op)
		if err != nil {
			return operations.ResolverResult{}, fmt.Errorf("operationresolver: read second-factor reset completion: %w", err)
		}
		if response == nil {
			return interrupted(), nil
		}
		return done(response), nil
	case *iamv1.SuspendAccountMetadata, *iamv1.ResumeAccountMetadata:
		// The receipt commits in the same transaction as the transition.
		// A later change of state cannot prove that this command ran.
		return interrupted(), nil
	case *iamv1.UnblockUserMetadata:
		// The signed effect commits its receipt together with the audit and state.
		// A pending row proves no completion, even if the target is already ACTIVE.
		return interrupted(), nil
	case *iamv1.UpdateResourceMetadataMetadata:
		// The writer commits the mirror change and this operation's response in
		// one transaction. A pending operation can be interrupted safely.
		return interrupted(), nil
	case *iamv1.CreateIdentityProviderMetadata,
		*iamv1.PrepareIdentityProviderPolicyMetadata,
		*iamv1.RevokeIdentityProviderKeyMetadata,
		*iamv1.UpdateIdentityProviderConfigMetadata,
		*iamv1.EnableIdentityProviderMetadata,
		*iamv1.DisableIdentityProviderMetadata,
		*iamv1.RetireIdentityProviderMetadata:
		// ExecuteExternalIssuerCommandAtomic commits the IdentityProvider mutation
		// and marks the operation done in one PostgreSQL transaction. A pending
		// row proves the command did not commit and can be interrupted safely.
		return interrupted(), nil
	case *iamv1.UpdateGrantDelegationMetadata:
		// Метаданные содержат только ID делегирования и аккаунта, без целевых
		// осей или версии. Строка есть и ДО Update: даже primary не доказывает
		// коммит именно этой операции. Завершаем её ошибкой прерывания, без
		// ответа-успеха и вечного Skip. В corelib это INTERNAL; коммит мог уже
		// состояться. Клиент повторяет Update: равные оси дают no-op, а права,
		// ACTIVE и монотонность повторно проверяются на текущей строке.
		return interrupted(), nil
	case *iamv1.RegisterAccessKeyMetadata:
		// Регистрация вставляет строку ключа в той же транзакции, что снимает
		// испытание: строка есть ⇒ работа закоммичена, ответ — ключ той же
		// проекцией, что у перечня; строки нет ⇒ до коммита не дошло, и
		// повтор церемонии начинается заново (испытание одноразово).
		return resolveAccessKey(ctx, kindCreate,
			domain.UserID(m.GetUserId()), domain.AccessKeyID(m.GetAccessKeyId()), r.keys)
	case *iamv1.RevokeAccessKeyMetadata:
		// Снятие удаляет строку: строки нет ⇒ состоялось, ответ несёт
		// идентификатор; строка есть ⇒ не состоялось.
		return resolveAccessKey(ctx, kindDelete,
			domain.UserID(m.GetUserId()), domain.AccessKeyID(m.GetAccessKeyId()), r.keys)
	}

	openReader := r.repo.Reader
	switch msg.(type) {
	case *iamv1.CreateGrantDelegationMetadata, *iamv1.RevokeGrantDelegationMetadata:
		primary, ok := r.repo.(interface {
			ReaderFromPrimary(context.Context) (kanamerepo.Reader, error)
		})
		if !ok {
			return operations.ResolverResult{}, fmt.Errorf("operationresolver: grant delegation primary reader is not wired")
		}
		openReader = primary.ReaderFromPrimary
	}
	rd, err := openReader(ctx)
	if err != nil {
		return operations.ResolverResult{}, fmt.Errorf("operationresolver: open reader: %w", err)
	}
	defer func() { _ = rd.Rollback(ctx) }()

	switch m := msg.(type) {
	case *iamv1.UpdateAccountMetadata:
		return resolveExistence(ctx, kindUpdate, m.GetAccountId(), rd.Accounts().Get, marshalAccount)
	case *iamv1.DeleteAccountMetadata:
		return resolveExistence(ctx, kindDelete, m.GetAccountId(), rd.Accounts().Get, marshalAccount)

	case *iamv1.CreateProjectMetadata:
		return resolveExistence(ctx, kindCreate, m.GetProjectId(), rd.Projects().Get, marshalProject)
	case *iamv1.UpdateProjectMetadata:
		return resolveExistence(ctx, kindUpdate, m.GetProjectId(), rd.Projects().Get, marshalProject)
	case *iamv1.DeleteProjectMetadata:
		return resolveExistence(ctx, kindDelete, m.GetProjectId(), rd.Projects().Get, marshalProject)

	case *iamv1.UpdateUserMetadata:
		return resolveExistence(ctx, kindUpdate, m.GetUserId(), rd.Users().Get, marshalUser)
	case *iamv1.BlockUserMetadata:
		// Block retains the target row and changes its state. Resolve the same
		// way as Update, using the target as the response if it still exists.
		return resolveExistence(ctx, kindUpdate, m.GetUserId(), rd.Users().Get, marshalUser)
	case *iamv1.ResetAccessKeysMetadata:
		// Сброс ключей доступа администратором облака (kaname#638) строку человека
		// не меняет — его предмет в хранилище ключей и отсечке. Осиротевшая
		// операция разрешается как у сброса второго фактора: строка есть ⇒ ответ —
		// она же; строки нет ⇒ операция прервана. Сняты ли ключи на самом деле,
		// резолвер не утверждает: повтор вызова либо снимает, либо отвечает
		// «ключей нет», и оба исхода терминальны.
		return resolveExistence(ctx, kindUpdate, m.GetUserId(), rd.Users().Get, marshalUser)
	case *iamv1.ResendInviteMetadata:
		// Повторная отправка письма приглашения (ID-MAIL-1, §10 п. 9) НЕ меняет
		// строку человека: её предмет — намерение в очереди писем, поставленное
		// либо не поставленное (окно частоты). Осиротевшая операция —
		// процесс умер между чеканкой операции и коммитом намерения — разрешается
		// как Update: строка есть ⇒ ответ — она же, ровно тот ответ, что даёт и
		// состоявшийся вызов (в норме и сверх нормы он один by construction, Р9).
		// Строки нет ⇒ операция прервана. Сказать «письмо ушло» резолвер не
		// может и не говорит: письмо у приёмника наблюдает стенд, а не операция.
		return resolveExistence(ctx, kindUpdate, m.GetUserId(), rd.Users().Get, marshalUser)

	case *iamv1.CreateServiceAccountMetadata:
		return resolveExistence(ctx, kindCreate, m.GetServiceAccountId(), rd.ServiceAccounts().Get, marshalServiceAccount)
	case *iamv1.UpdateServiceAccountMetadata:
		return resolveExistence(ctx, kindUpdate, m.GetServiceAccountId(), rd.ServiceAccounts().Get, marshalServiceAccount)
	case *iamv1.DeleteServiceAccountMetadata:
		return resolveExistence(ctx, kindDelete, m.GetServiceAccountId(), rd.ServiceAccounts().Get, marshalServiceAccount)
	case *iamv1.DisableServiceAccountMetadata:
		// Disable/Enable RETAIN the row and change its state, so both resolve like
		// an Update (resource present afterwards → response = the service account),
		// never like a Delete. Without these two cases an ORPHANED disable — the
		// worker died between minting the Operation and committing — falls to the
		// default arm, is skipped forever, and the Operation stays `done=false`
		// while being re-claimed on every sweep. The operator who pulled a machine
		// identity during an incident would be left polling an answer that never
		// comes.
		return resolveExistence(ctx, kindUpdate, m.GetServiceAccountId(), rd.ServiceAccounts().Get, marshalServiceAccount)
	case *iamv1.EnableServiceAccountMetadata:
		return resolveExistence(ctx, kindUpdate, m.GetServiceAccountId(), rd.ServiceAccounts().Get, marshalServiceAccount)

	case *iamv1.CreateGroupMetadata:
		return resolveExistence(ctx, kindCreate, m.GetGroupId(), rd.Groups().Get, marshalGroup)
	case *iamv1.UpdateGroupMetadata:
		return resolveExistence(ctx, kindUpdate, m.GetGroupId(), rd.Groups().Get, marshalGroup)
	case *iamv1.DeleteGroupMetadata:
		return resolveExistence(ctx, kindDelete, m.GetGroupId(), rd.Groups().Get, marshalGroup)

	case *iamv1.CreateRoleMetadata:
		return r.resolveRole(ctx, rd, kindCreate, m.GetRoleId())
	case *iamv1.UpdateRoleMetadata:
		return r.resolveRole(ctx, rd, kindUpdate, m.GetRoleId())
	case *iamv1.DeleteRoleMetadata:
		return r.resolveRole(ctx, rd, kindDelete, m.GetRoleId())

	case *iamv1.CreateAccessBindingMetadata:
		return resolveExistence(ctx, kindCreate, m.GetAccessBindingId(), rd.AccessBindings().Get, marshalAccessBinding)
	case *iamv1.UpdateAccessBindingMetadata:
		return resolveExistence(ctx, kindUpdate, m.GetAccessBindingId(), rd.AccessBindings().Get, marshalAccessBinding)
	case *iamv1.DeleteAccessBindingMetadata:
		return resolveExistence(ctx, kindDelete, m.GetAccessBindingId(), rd.AccessBindings().Get, marshalAccessBinding)
	case *iamv1.RevokeAccessBindingMetadata:
		// Soft-revoke RETAINS the row (status→REVOKED), so it resolves like an
		// Update (resource present after the op → response = the REVOKED binding),
		// NOT like Delete (which resolves to absence).
		return resolveExistence(ctx, kindUpdate, m.GetAccessBindingId(), rd.AccessBindings().Get, marshalAccessBinding)

	// Делегирования права выдавать (kaname#986). Заведение вставляет строку
	// делегирования в той же транзакции, что аудит: строка есть ⇒ закоммичено.
	// Отзыв строку СОХРАНЯЕТ, поэтому присутствие ничего не говорит — исход решает
	// состояние строки: REVOKED ⇒ отзыв (вместе с выдачами по делегированию,
	// одна транзакция) закоммичен; ACTIVE ⇒ не дошёл до коммита.
	case *iamv1.CreateGrantDelegationMetadata:
		return resolveExistence(ctx, kindCreate, m.GetGrantDelegationId(),
			rd.AccessBindings().GrantDelegations().Get, marshalGrantDelegation)
	case *iamv1.RevokeGrantDelegationMetadata:
		return resolveGrantDelegationRevoke(ctx, domain.GrantDelegationID(m.GetGrantDelegationId()),
			rd.AccessBindings().GrantDelegations().Get)

	case *iamv1.RemoveUserFromAccountMetadata:
		// Исключение человека из аккаунта (kacho#1127). Разрешается по ОТСУТСТВИЮ
		// членства — той самой строки, которую операция и снимает.
		//
		// Общий `resolveExistence` здесь не годится, и это не оформительская
		// разница: он ищет ресурс по ОДНОМУ идентификатору, а членство есть ПАРА
		// (человек, аккаунт). Спросить по строке личности значило бы ответить про
		// другой аккаунт: `users.account_id` называет один аккаунт человека из
		// многих. Поэтому вопрос задаётся паре, и отвечает на него
		// `MembershipExists`.
		//
		// Семантика та же, что у `kindDelete`: членства нет — операция состоялась
		// (`Empty`); членство есть — не состоялась, и строка объявляется
		// прерванной, а не пропускается: иначе вызывающий поллил бы ответ, которого
		// не будет.
		exists, mErr := rd.Users().MembershipExists(ctx,
			domain.UserID(m.GetUserId()), domain.AccountID(m.GetAccountId()))
		if mErr != nil {
			return operations.ResolverResult{}, fmt.Errorf(
				"operationresolver: membership %q in %q: %w", m.GetUserId(), m.GetAccountId(), mErr)
		}
		if exists {
			return interrupted(), nil
		}
		return done(nil), nil

	case *iamv1.CreateMembershipMetadata:
		// Создание членства (kaname#181). Ресурс — ПАРА (человек, аккаунт), как
		// и у исключения выше, только полярность создания: пара есть → работа
		// закоммичена, ответ — членство; пары нет → до коммита не дошло.
		//
		// `user_id` метаданных — тот, что назначила приёмка: у известной почты
		// это её строка, у неизвестной — кандидат для новой. Если между приёмкой
		// и транзакцией человека завёл кто-то ещё (конкурентный первый вход),
		// строка получила ДРУГОЙ идентификатор, пары по кандидату нет, и исход
		// «прервана» велит повторить — повтор идемпотентен по построению: пара
		// уникальна, идентификатор членства вычислим из неё.
		return resolveMembershipPair(ctx,
			domain.UserID(m.GetUserId()), domain.AccountID(m.GetAccountId()), rd.Users().Membership)

	default:
		// Condition / прочие типы метаданных — не разрешаются этим resolver'ом.
		return skip(), nil
	}
}

// resolveMembershipPair — «существование пары → терминальный исход» для
// создания членства. Отдельно от `resolveExistence`, потому что ресурс
// адресуется двумя идентификаторами, а не одним.
func resolveMembershipPair(
	ctx context.Context,
	userID domain.UserID, accountID domain.AccountID,
	get func(context.Context, domain.UserID, domain.AccountID) (domain.Membership, error),
) (operations.ResolverResult, error) {
	m, err := get(ctx, userID, accountID)
	switch {
	case err == nil:
	case errors.Is(err, iamerr.ErrNotFound):
		return interrupted(), nil
	default:
		return operations.ResolverResult{}, fmt.Errorf(
			"operationresolver: membership %q in %q: %w", userID, accountID, err)
	}
	resp, err := marshalMembership(m)
	if err != nil {
		return operations.ResolverResult{}, fmt.Errorf(
			"operationresolver: marshal membership %q: %w", m.ID, err)
	}
	return done(resp), nil
}

// resolveAccessKey — «существование строки ключа у человека → терминальный
// исход» (Ф7). Отдельно от `resolveExistence`: ресурс адресуется парой
// (человек, ключ), а ответы обоих глаголов — свои сообщения контракта.
func resolveAccessKey(
	ctx context.Context,
	k kind,
	userID domain.UserID, keyID domain.AccessKeyID,
	keys AccessKeyReader,
) (operations.ResolverResult, error) {
	if keys == nil {
		return operations.ResolverResult{}, fmt.Errorf("operationresolver: access key %q of %q: reader is not wired", keyID, userID)
	}
	key, present, err := keys.KeyOwnedByID(ctx, userID, keyID)
	if err != nil {
		return operations.ResolverResult{}, fmt.Errorf("operationresolver: access key %q of %q: %w", keyID, userID, err)
	}
	if k == kindDelete {
		if present {
			return interrupted(), nil
		}
		resp, err := anypb.New(&iamv1.RevokeAccessKeyResponse{AccessKeyId: string(keyID)})
		if err != nil {
			return operations.ResolverResult{}, fmt.Errorf("operationresolver: marshal revoke %q: %w", keyID, err)
		}
		return done(resp), nil
	}
	if !present {
		return interrupted(), nil
	}
	var pb *iamv1.AccessKey
	if err := dto.Transfer(dto.FromTo(key, &pb)); err != nil {
		return operations.ResolverResult{}, fmt.Errorf("operationresolver: project access key %q: %w", keyID, err)
	}
	resp, err := anypb.New(&iamv1.RegisterAccessKeyResponse{AccessKey: pb})
	if err != nil {
		return operations.ResolverResult{}, fmt.Errorf("operationresolver: marshal access key %q: %w", keyID, err)
	}
	return done(resp), nil
}

func (r *Resolver) resolveAccountCreation(ctx context.Context, op operations.Operation, m *iamv1.CreateAccountMetadata) (operations.ResolverResult, error) {
	principal := op.Principal
	if principal.Type != string(domain.SubjectTypeUser) || principal.IsAnonymous() || principal.ID != op.CreatedBy {
		return interrupted(), nil
	}
	// Account.Create allocates a fresh default project ID for this operation.
	// Each other public creation path allocates its own project ID.
	accountID, projectID := m.GetAccountId(), m.GetDefaultProjectId()
	if !domain.IsAccountID(accountID) || !ids.IsValid(projectID, domain.PrefixProject) {
		return interrupted(), nil
	}
	proof, ok := r.repo.(interface {
		AccountCreationCompletion(context.Context, domain.AccountID, domain.ProjectID, domain.UserID) (domain.Account, error)
	})
	if !ok {
		return operations.ResolverResult{}, errors.New("operationresolver: account creation primary proof reader is not wired")
	}
	return resolveExistence(ctx, kindCreate, accountID, func(ctx context.Context, id domain.AccountID) (domain.Account, error) {
		return proof.AccountCreationCompletion(ctx, id, domain.ProjectID(projectID), domain.UserID(principal.ID))
	}, marshalAccount)
}

// resolveExistence — общая логика «существование ресурса → терминальный исход».
// get читает ресурс (iamerr.ErrNotFound → отсутствует); toAny упаковывает текущий
// ресурс в Operation.response для Done на Create/Update. ID ~string покрывает
// доменные newtypes (AccountID/RoleID/...): идентификатор из метаданных приходит
// строкой и конвертируется в типизированный id.
func resolveExistence[ID ~string, T any](
	ctx context.Context,
	k kind,
	idStr string,
	get func(context.Context, ID) (T, error),
	toAny func(T) (*anypb.Any, error),
) (operations.ResolverResult, error) {
	rec, err := get(ctx, ID(idStr))
	present := false
	switch {
	case err == nil:
		present = true
	case errors.Is(err, iamerr.ErrNotFound):
		present = false
	default:
		// transient read-ошибка → движок инкрементит reconcile_errors, пропускает.
		return operations.ResolverResult{}, fmt.Errorf("operationresolver: get %q: %w", idStr, err)
	}

	if k == kindDelete {
		if present {
			return interrupted(), nil
		}
		return done(nil), nil // Empty-семантика: ресурс удален, как и просили
	}
	// Create / Update: ресурс должен присутствовать.
	if !present {
		return interrupted(), nil
	}
	resp, err := toAny(rec)
	if err != nil {
		return operations.ResolverResult{}, fmt.Errorf("operationresolver: marshal %q: %w", idStr, err)
	}
	return done(resp), nil
}

func skip() operations.ResolverResult {
	return operations.ResolverResult{Outcome: operations.OutcomeSkip}
}

func done(resp *anypb.Any) operations.ResolverResult {
	return operations.ResolverResult{Outcome: operations.OutcomeDone, Response: resp}
}

func interrupted() operations.ResolverResult {
	return operations.ResolverResult{Outcome: operations.OutcomeInterrupted}
}

// ---- domain → Any маршалеры (через DTO-реестр) ----

func marshalMembership(m domain.Membership) (*anypb.Any, error) {
	var dst *iamv1.Membership
	if err := dto.Transfer(dto.FromTo(m, &dst)); err != nil {
		return nil, err
	}
	return anypb.New(dst)
}

func marshalAccount(a domain.Account) (*anypb.Any, error) {
	var dst *iamv1.Account
	if err := dto.Transfer(dto.FromTo(a, &dst)); err != nil {
		return nil, err
	}
	return anypb.New(dst)
}

func marshalProject(p domain.Project) (*anypb.Any, error) {
	var dst *iamv1.Project
	if err := dto.Transfer(dto.FromTo(p, &dst)); err != nil {
		return nil, err
	}
	return anypb.New(dst)
}

func marshalUser(u domain.User) (*anypb.Any, error) {
	var dst *iamv1.User
	if err := dto.Transfer(dto.FromTo(u, &dst)); err != nil {
		return nil, err
	}
	return anypb.New(dst)
}

func marshalServiceAccount(s domain.ServiceAccount) (*anypb.Any, error) {
	var dst *iamv1.ServiceAccount
	if err := dto.Transfer(dto.FromTo(s, &dst)); err != nil {
		return nil, err
	}
	return anypb.New(dst)
}

func marshalGroup(g domain.Group) (*anypb.Any, error) {
	var dst *iamv1.Group
	if err := dto.Transfer(dto.FromTo(g, &dst)); err != nil {
		return nil, err
	}
	return anypb.New(dst)
}

func (r *Resolver) resolveRole(ctx context.Context, rd kanamerepo.Reader, k kind, id string) (operations.ResolverResult, error) {
	return resolveExistence(ctx, k, id, rd.Roles().Get, func(role domain.Role) (*anypb.Any, error) {
		return r.marshalRole(ctx, rd, role)
	})
}

// The orphan response reads its preview through the transaction that found the role.
func (r *Resolver) marshalRole(ctx context.Context, rd kanamerepo.Reader, role domain.Role) (*anypb.Any, error) {
	roles := []domain.Role{role}
	if _, err := shared.AttachRolePreview(ctx, rd, authzsnapshot.FactsForRequest(ctx, r.cat), roles); err != nil {
		return nil, fmt.Errorf("read role preview: %w", err)
	}
	var dst *iamv1.Role
	if err := dto.Transfer(dto.FromTo(roles[0].WithoutComputedState(), &dst)); err != nil {
		return nil, err
	}
	return anypb.New(dst)
}

func marshalAccessBinding(ab domain.AccessBinding) (*anypb.Any, error) {
	var dst *iamv1.AccessBinding
	if err := dto.Transfer(dto.FromTo(ab, &dst)); err != nil {
		return nil, err
	}
	return anypb.New(dst)
}

func marshalGrantDelegation(d domain.GrantDelegation) (*anypb.Any, error) {
	var dst *iamv1.GrantDelegation
	if err := dto.Transfer(dto.FromTo(d, &dst)); err != nil {
		return nil, err
	}
	return anypb.New(dst)
}

// resolveGrantDelegationRevoke — исход осиротевшего отзыва делегирования по
// СОСТОЯНИЮ строки (kaname#986): строка остаётся и после отзыва, поэтому
// присутствие исхода не решает. REVOKED ⇒ отзыв закоммичен, ответ — отозванное
// делегирование; ACTIVE ⇒ отзыв не дошёл до коммита; строки нет ⇒ отзывать было
// нечего, работа не состоялась.
func resolveGrantDelegationRevoke(
	ctx context.Context,
	id domain.GrantDelegationID,
	get func(context.Context, domain.GrantDelegationID) (domain.GrantDelegation, error),
) (operations.ResolverResult, error) {
	d, err := get(ctx, id)
	switch {
	case err == nil:
	case errors.Is(err, iamerr.ErrNotFound):
		return interrupted(), nil
	default:
		return operations.ResolverResult{}, fmt.Errorf("operationresolver: grant delegation %q: %w", id, err)
	}
	if d.Status != domain.GrantDelegationRevoked {
		return interrupted(), nil
	}
	resp, err := marshalGrantDelegation(d)
	if err != nil {
		return operations.ResolverResult{}, fmt.Errorf("operationresolver: marshal grant delegation %q: %w", id, err)
	}
	return done(resp), nil
}
