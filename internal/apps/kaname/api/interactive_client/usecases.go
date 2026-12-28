// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package interactiveclient

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/oauthceremony"
	"github.com/PRO-Robotech/corelib/operations"
	corevalidate "github.com/PRO-Robotech/corelib/validate"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
)

// resourceKind — the noun used in the malformed-id message. One constant, so the
// sync format check and the not-found tone cannot drift apart.
const resourceKind = "interactive client"

// Способы аутентификации клиента на токен-эндпоинте — словарь схемы
// (`interactive_clients_auth_method_ck`, kaname#317). Способ решает реестр,
// который держит клиента; use-case судит согласие способа с материалом.
//
// Слова берутся у фундамента (`oauthceremony.ClientAuth*`), а не заводятся
// здесь: колонку пишет реестр этой службы, а читает церемония фундамента
// (`oauth_ceremony_vaults.go`), и два словаря одной колонки разошлись бы молча.

// grantTypesInteractive — the ONLY shape this resource registers. A constant and
// not a request field: the resource exists precisely to produce this shape, and
// offering a choice would offer something no caller can evaluate and no code
// downstream reads.
var grantTypesInteractive = []string{"authorization_code", "refresh_token"}

// validateID — malformed own-id → sync INVALID_ARGUMENT, always the first
// statement of an RPC that takes one. Without it a malformed id reaches the
// store and returns NOT_FOUND, which asserts the absence of a resource the
// caller never named.
//
// corevalidate.ResourceID lets the EMPTY string through by contract, so the
// required-check is made here rather than assumed: an empty id would otherwise
// travel on and come back as `InteractiveClient  not found`.
func validateID(id string) error {
	if id == "" {
		return shared.InvalidArg("interactive_client_id", "interactive_client_id: required")
	}
	return corevalidate.ResourceID(resourceKind, ids.PrefixInteractiveClientHyphen, id)
}

// parseNameFilter — the whitelist is one field (`name=`), matching the platform
// filter phase. Anything else is refused BY NAME rather than ignored: a filter
// silently dropped returns a page the caller did not ask for.
func parseNameFilter(filter string) (string, error) {
	if strings.TrimSpace(filter) == "" {
		return "", nil
	}
	const p = "name="
	f := strings.TrimSpace(filter)
	if !strings.HasPrefix(f, p) {
		return "", shared.InvalidArg("filter", "Illegal argument filter")
	}
	v := strings.Trim(strings.TrimPrefix(f, p), `"'`)
	if v == "" {
		return "", shared.InvalidArg("filter", "Illegal argument filter")
	}
	return v, nil
}

// ── Get ──────────────────────────────────────────────────────────────────────

// GetUseCase — sync read of one client.
type GetUseCase struct{ repo clientRepo }

// NewGetUseCase — constructor.
func NewGetUseCase(r clientRepo) *GetUseCase { return &GetUseCase{repo: r} }

// Execute — direct-read lane: a well-formed id with no row is NOT_FOUND.
func (uc *GetUseCase) Execute(ctx context.Context, id string) (domain.InteractiveClient, error) {
	if err := validateID(id); err != nil {
		return domain.InteractiveClient{}, err
	}
	c, err := uc.repo.Get(ctx, domain.InteractiveClientID(id))
	if err != nil {
		return domain.InteractiveClient{}, shared.MapRepoErr(err)
	}
	return c, nil
}

// ── List ─────────────────────────────────────────────────────────────────────

// ListUseCase — sync cursor-paginated read.
type ListUseCase struct{ repo clientRepo }

// NewListUseCase — constructor.
func NewListUseCase(r clientRepo) *ListUseCase { return &ListUseCase{repo: r} }

// ListResult — one page plus the cursor for the next.
type ListResult struct {
	Clients       []domain.InteractiveClient
	NextPageToken string
}

// Execute — pagination format is validated FIRST, so a garbage token or an
// out-of-range page size is INVALID_ARGUMENT independently of what the caller
// holds and of what the store contains. `page_size` out of range is REJECTED,
// never clamped: silent clamping returns a different page than the one asked
// for and the caller never learns of it.
func (uc *ListUseCase) Execute(ctx context.Context, pageSize int64, pageToken, filter string) (ListResult, error) {
	if pageSize < 0 || pageSize > int64(shared.MaxListPageSize) {
		return ListResult{}, shared.InvalidArg("page_size", "Illegal argument page_size")
	}
	if err := shared.ValidatePageToken("page_token", pageToken); err != nil {
		return ListResult{}, err
	}
	size, err := corevalidate.PageSize("page_size", pageSize)
	if err != nil {
		return ListResult{}, err
	}
	name, err := parseNameFilter(filter)
	if err != nil {
		return ListResult{}, err
	}

	rows, next, err := uc.repo.List(ctx, int(size), pageToken, name)
	if err != nil {
		return ListResult{}, shared.MapRepoErr(err)
	}
	return ListResult{Clients: rows, NextPageToken: next}, nil
}

// ── Create ───────────────────────────────────────────────────────────────────

// CreateUseCase — registers the client at the service's own registry, then
// records it. The client is confidential and its secret is shown once, in the
// answer of this call (kaname#405).
type CreateUseCase struct {
	repo      clientRepo
	provider  ProviderClients
	opsRepo   operations.Repo
	audiences []string
	logger    *slog.Logger
}

// providerReleaseTimeout — upper bound on the release call. Detached from the
// caller's cancellation: the release must run even when the request is already
// gone.
const providerReleaseTimeout = 5 * time.Second

// releaseProviderClient removes a registration made before the row was
// committed, by a direct idempotent deregistration.
//
// A DURABLE intent used to be the primary path here, for the registration made
// at an external identity provider: the intent survived a dead process and a
// failing release call. The external provider is gone (kaname#363) — the
// registry is our own, the release is a call to it — and the intent writer went
// with the provider.
func (uc *CreateUseCase) releaseProviderClient(ctx context.Context, clientID, reason string) {
	if clientID == "" {
		return
	}
	relCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), providerReleaseTimeout)
	defer cancel()

	if err := uc.provider.Deregister(relCtx, clientID); err != nil && uc.logger != nil {
		// Neither an intent nor a release: the registration stays at the
		// provider, and this line is the only handle left to remove it by hand.
		uc.logger.ErrorContext(relCtx,
			"interactive client: provider registration left behind after a failed insert",
			"provider_client_id", clientID, "reason", reason, "err", err.Error())
	}
}

// NewCreateUseCase — constructor. `audiences` comes from iam's own configuration
// (Р2): the caller never supplies it and it is echoed output-only.
func NewCreateUseCase(r clientRepo, p ProviderClients, ops operations.Repo, audiences []string, logger *slog.Logger) *CreateUseCase {
	return &CreateUseCase{repo: r, provider: p, opsRepo: ops, audiences: audiences, logger: logger}
}

// Execute — validate → persist Operation → register at the registry → check
// the secret triple → insert the row with the verification value → split the
// response bodies (stored without the secret, shown with it).
//
// WHY THE PROVIDER IS CONTACTED BEFORE THE ROW IS WRITTEN, AND WHAT PAYS FOR IT.
// The row must carry the provider's client id, so registration comes first. If
// the insert then fails — most often because the name is taken — the client that
// was just registered is deregistered again. Without that compensation an orphan
// would remain at the provider that the platform has no record of and no way to
// name: nothing would ever remove it, and it would keep accepting ceremonies.
//
// The Operation row is persisted BEFORE either side effect, so the id the caller
// receives is always pollable; a failure is recorded on it as a terminal error
// rather than leaving the caller polling a row that does not exist.
func (uc *CreateUseCase) Execute(ctx context.Context, req *iamv1.CreateInteractiveClientRequest) (*operationpb.Operation, error) {
	id := ids.NewHyphenID(ids.PrefixInteractiveClientHyphen)
	c := domain.InteractiveClient{
		ID: domain.InteractiveClientID(id),
		// Пустое имя — законный вход создания и означает «назови сам»: до
		// записи его заменяет имя, производное от идентификатора (kacho#1279). Имя
		// клиента уникально на ВЕСЬ кластер, поэтому умолчание обязано быть
		// производным именно от идентификатора — он глобально уникален by
		// construction, и два безымянных создания не столкнутся БЕЗ
		// проверки-перед-вставкой (запрет #10).
		Name:                   domain.InteractiveClientName(corevalidate.NameOrDefault(req.GetName(), id)),
		Description:            domain.Description(req.GetDescription()),
		Labels:                 labelsFromProto(req.GetLabels()),
		RedirectURIs:           req.GetRedirectUris(),
		PostLogoutRedirectURIs: req.GetPostLogoutRedirectUris(),
		Status:                 domain.InteractiveClientActive,
	}
	// Validation runs against the same entity that will be stored, so the rule
	// the caller is judged by and the rule the row satisfies are one rule.
	if err := c.Validate(); err != nil {
		return nil, shared.MapValidationErr(err)
	}

	op, oerr := operations.NewFromContext(ctx,
		domain.PrefixOperationIAM,
		fmt.Sprintf("Create interactive client %s", c.Name),
		&iamv1.CreateInteractiveClientMetadata{InteractiveClientId: string(c.ID)},
	)
	if oerr != nil {
		return nil, oerr
	}
	if err := uc.opsRepo.Create(ctx, op); err != nil {
		return nil, fmt.Errorf("persist operation: %w", err)
	}
	ctx, stop, err := shared.StartOperation(ctx, uc.opsRepo, op.ID)
	if err != nil {
		return nil, err
	}
	defer stop()

	fail := func(err error) error {
		gerr := shared.MapRepoErr(err)
		_ = uc.opsRepo.MarkError(ctx, op.ID, status.Convert(gerr).Proto())
		return gerr
	}
	// failTraced — отказ пути, чья причина — НАШ текст: ответ реестра (в том
	// числе срыв чеканки секрета), несогласие тройки, сборка тела ответа. Наружу
	// у него фиксированный текст INTERNAL, поэтому причина уходит в журнал
	// службы общим путём (`shared.LogMappedErr`) — иначе у дефекта реестра нет
	// следа нигде. Отказ ВСТАВКИ сюда не идёт намеренно: его причина — текст
	// хранилища, и IC-SECRET-13 (б) требует, чтобы отказ вне словаря не эхал
	// его и в журнал (`TestIntegration_IC13b_InternalInsertRefusalEchoesNothing`).
	failTraced := func(err error) error {
		_ = shared.LogMappedErr(ctx, uc.logger, "InteractiveClient.Create", err, shared.MapRepoErr(err))
		return fail(err)
	}

	_, active := shared.OperationExecutionFromContext(ctx)
	if _, local := uc.provider.(localProvider); active && !local {
		return nil, fail(iamerr.ErrUnavailable)
	}
	pc, err := uc.provider.Register(ctx, ProviderClientSpec{
		Name:                   string(c.Name),
		RedirectURIs:           c.RedirectURIs,
		PostLogoutRedirectURIs: c.PostLogoutRedirectURIs,
		Audiences:              uc.audiences,
		GrantTypes:             grantTypesInteractive,
	})
	if err != nil {
		return nil, failTraced(err)
	}
	// Согласие тройки «способ ⟺ материал ⟺ секрет» — ДО вставки (задача #405).
	// Схема держит только одно направление; без этой проверки возможен клиент
	// со способом секретом, которому нечего предъявить никогда.
	if err := secretMaterialAgrees(pc); err != nil {
		if !active {
			uc.releaseProviderClient(ctx, pc.ClientID, "registry answered a secret material that disagrees with the method")
		}
		return nil, failTraced(err)
	}
	c.ClientID = pc.ClientID
	c.GrantTypes = pc.GrantTypes
	c.TokenEndpointAuthMethod = pc.TokenEndpointAuthMethod
	c.Audiences = pc.Audiences

	// Проверочное значение ложится ТЕМ ЖЕ оператором, что строка (Р5): второго
	// писателя материала нет.
	if active {
		return commitClient(ctx, uc.repo, uc.opsRepo, &op, func(w ClientMutations) (domain.InteractiveClient, error) {
			return w.Insert(ctx, c, pc.SecretVerifier)
		}, func(saved domain.InteractiveClient) (*anypb.Any, *anypb.Any, error) {
			if saved.ID != c.ID || saved.ClientID == "" || saved.ClientID != pc.ClientID {
				return nil, nil, iamerr.ErrUnavailable
			}
			return createResponses(saved, pc.Secret)
		})
	}
	created, err := uc.repo.Insert(ctx, c, pc.SecretVerifier)
	if err != nil {
		// Compensate the half-done registration. The compensating intent cannot
		// ride the insert's transaction — that transaction is precisely the one
		// that failed — so it is committed on its own and delivered
		// at-least-once, which is what makes it survive both a dead process and
		// a provider that is itself the thing failing.
		uc.releaseProviderClient(ctx, pc.ClientID, "client row was not inserted")
		return nil, fail(err)
	}

	// Тело для строки операции — без секрета, тело вызывающему — с ним (Р3).
	// Оба собираются ДО терминальной записи и живут в этом вызове, а не в поле
	// use-case: use-case один на все запросы, и поле стало бы общим
	// состоянием — секрет одного вызывающего мог бы уйти другому.
	stored, shown, err := createResponses(created, pc.Secret)
	if err != nil {
		// Тело вызывающему не собралось — секрет не будет показан никому, и
		// клиент, которого никто не может доказать, не остаётся: строка
		// снимается, заведение у реестра отзывается.
		uc.abandonCreated(ctx, created)
		// Причина — только ТЕКСТОМ (%v), в цепочку она не входит нарочно:
		// чужой признак в цепочке переклассифицировал бы отказ в MapRepoErr.
		return nil, failTraced(iamerr.Wrapf(iamerr.ErrInternal, "interactive client Create: %v", err))
	}
	if err := uc.opsRepo.MarkDone(ctx, op.ID, stored); err != nil {
		if uc.logger != nil {
			uc.logger.ErrorContext(ctx, "interactive client Create: operation complete failed", "operation_id", op.ID)
		}
		if !pc.Secret.IsZero() {
			// Без подтверждённой записи нельзя выдать секрет. Отзываем
			// созданное удостоверение так же, как при срыве сборки ответа.
			uc.abandonCreated(ctx, created)
			return nil, fail(iamerr.Wrapf(iamerr.ErrInternal, "interactive client Create: terminal write failed"))
		}
	}
	// Подмена ПОСЛЕ записи: в строке лежит тело без секрета, вызывающий
	// получает тело с ним.
	// The administrative caller gets the one-time creation result.
	// The principal and the operation trace stay internal.
	return shared.OperationToProto(&operations.Operation{ID: op.ID, Done: true, Response: shown}), nil
}

// secretMaterialAgrees — согласие тройки «способ ⟺ материал ⟺ секрет» в ответе
// реестра. Способ секретом приходит с секретом И проверочным значением, `none`
// — без обоих; иное сочетание и способ вне словаря — дефект реестра, и отказ
// у него фиксированного текста (`INTERNAL`), без строки и без секрета.
func secretMaterialAgrees(pc ProviderClient) error {
	hasSecret, hasMaterial := !pc.Secret.IsZero(), !pc.SecretVerifier.IsZero()
	switch pc.TokenEndpointAuthMethod {
	case string(oauthceremony.ClientAuthBasic), string(oauthceremony.ClientAuthPost):
		if hasSecret && hasMaterial {
			return nil
		}
	case string(oauthceremony.ClientAuthNone):
		if !hasSecret && !hasMaterial {
			return nil
		}
	}
	return iamerr.Wrapf(iamerr.ErrInternal,
		"interactive client registry answered method %q with secret present=%t and verification value present=%t",
		pc.TokenEndpointAuthMethod, hasSecret, hasMaterial)
}

// abandonCreated снимает строку при невозможности выдать секрет
// и отзывает заведение у реестра. Отвязано от отмены вызывающего по
// той же причине, что `releaseProviderClient`: снятие обязано состояться и
// тогда, когда запроса уже нет.
func (uc *CreateUseCase) abandonCreated(ctx context.Context, created domain.InteractiveClient) {
	relCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), providerReleaseTimeout)
	defer cancel()
	if _, _, err := uc.repo.Delete(relCtx, created.ID); err != nil && uc.logger != nil {
		uc.logger.ErrorContext(relCtx,
			"interactive client: row of an abandoned Create left behind",
			"interactive_client_id", string(created.ID), "err", err.Error())
	}
	uc.releaseProviderClient(ctx, created.ClientID, "operation response could not be delivered")
}

// ── Update ───────────────────────────────────────────────────────────────────

// UpdateUseCase — applies the mutable fields.
type UpdateUseCase struct {
	repo    clientRepo
	opsRepo operations.Repo
	logger  *slog.Logger
}

// NewUpdateUseCase — constructor.
func NewUpdateUseCase(r clientRepo, ops operations.Repo, logger *slog.Logger) *UpdateUseCase {
	return &UpdateUseCase{repo: r, opsRepo: ops, logger: logger}
}

// mutableFields — the known-set the update mask is checked against.
var mutableFields = []string{"name", "description", "labels", "redirect_uris", "post_logout_redirect_uris"}

// immutableFields — named separately so a mask naming one of them is refused BY
// NAME. They must be checked BEFORE the known-set check: the known-set does not
// contain them, so the generic "unknown field" answer would fire first and the
// caller would never learn that the field exists and simply cannot be changed.
var immutableFields = []string{"id", "created_at", "client_id", "audiences", "grant_types", "token_endpoint_auth_method", "status"}

// Execute — mask discipline, then the write.
func (uc *UpdateUseCase) Execute(ctx context.Context, req *iamv1.UpdateInteractiveClientRequest) (*operationpb.Operation, error) {
	id := req.GetInteractiveClientId()
	if err := validateID(id); err != nil {
		return nil, err
	}

	paths := req.GetUpdateMask().GetPaths()
	// Immutable first — see the comment on immutableFields.
	for _, p := range paths {
		for _, im := range immutableFields {
			if normalizeFieldPath(p) == im {
				return nil, shared.InvalidArg("update_mask",
					fmt.Sprintf("%s is immutable after InteractiveClient.Create", im))
			}
		}
	}
	known := make(map[string]struct{}, len(mutableFields)*2)
	for _, f := range mutableFields {
		known[f] = struct{}{}
	}
	normalized := make([]string, 0, len(paths))
	for _, p := range paths {
		normalized = append(normalized, normalizeFieldPath(p))
	}
	if err := corevalidate.UpdateMask("update_mask", normalized, known); err != nil {
		return nil, err
	}

	cur, err := uc.repo.Get(ctx, domain.InteractiveClientID(id))
	if err != nil {
		return nil, shared.MapRepoErr(err)
	}

	// Empty mask → full-object PATCH over the mutable fields (api-conventions).
	// The request message carries no immutable field at all, so there is nothing
	// in the body to apply or to ignore beyond this set (kaname#562).
	set := make(map[string]bool, len(paths))
	for _, p := range paths {
		set[normalizeFieldPath(p)] = true
	}
	all := len(paths) == 0
	if all || set["name"] {
		cur.Name = domain.InteractiveClientName(req.GetName())
	}
	if all || set["description"] {
		cur.Description = domain.Description(req.GetDescription())
	}
	if all || set["labels"] {
		cur.Labels = labelsFromProto(req.GetLabels())
	}
	if all || set["redirect_uris"] {
		cur.RedirectURIs = req.GetRedirectUris()
	}
	if all || set["post_logout_redirect_uris"] {
		cur.PostLogoutRedirectURIs = req.GetPostLogoutRedirectUris()
	}
	// The updated entity is validated by the SAME rules as on Create — a mutable
	// field must not be reachable through Update in a shape Create would refuse.
	if err := cur.Validate(); err != nil {
		return nil, shared.MapValidationErr(err)
	}

	op, oerr := operations.NewFromContext(ctx,
		domain.PrefixOperationIAM,
		fmt.Sprintf("Update interactive client %s", id),
		&iamv1.UpdateInteractiveClientMetadata{InteractiveClientId: id},
	)
	if oerr != nil {
		return nil, oerr
	}
	if err := uc.opsRepo.Create(ctx, op); err != nil {
		return nil, fmt.Errorf("persist operation: %w", err)
	}
	ctx, stop, err := shared.StartOperation(ctx, uc.opsRepo, op.ID)
	if err != nil {
		return nil, err
	}
	defer stop()

	if _, active := shared.OperationExecutionFromContext(ctx); active {
		return commitClient(ctx, uc.repo, uc.opsRepo, &op, func(w ClientMutations) (domain.InteractiveClient, error) {
			saved, err := w.Update(ctx, cur)
			if err == nil && (saved.ID != cur.ID || saved.ClientID != cur.ClientID || !saved.CreatedAt.Equal(cur.CreatedAt)) {
				return domain.InteractiveClient{}, iamerr.ErrUnavailable
			}
			return saved, err
		}, ordinaryReply)
	}
	updated, err := uc.repo.Update(ctx, cur)
	if err != nil {
		gerr := shared.MapRepoErr(err)
		_ = uc.opsRepo.MarkError(ctx, op.ID, status.Convert(gerr).Proto())
		return nil, gerr
	}

	resp, merr := operationResponse(updated)
	if merr != nil {
		return nil, merr
	}
	if err := uc.opsRepo.MarkDone(ctx, op.ID, resp); err != nil && uc.logger != nil {
		uc.logger.ErrorContext(ctx, "interactive client Update: operation complete failed",
			"operation_id", op.ID, "err", err.Error())
	}
	return shared.OperationToProto(&operations.Operation{ID: op.ID, Done: true, Response: resp}), nil
}

// ── Delete ───────────────────────────────────────────────────────────────────

// DeleteUseCase — removes the client at the provider and its row.
type DeleteUseCase struct {
	repo     clientRepo
	provider ProviderClients
	opsRepo  operations.Repo
	logger   *slog.Logger
}

// NewDeleteUseCase — constructor.
func NewDeleteUseCase(r clientRepo, p ProviderClients, ops operations.Repo, logger *slog.Logger) *DeleteUseCase {
	return &DeleteUseCase{repo: r, provider: p, opsRepo: ops, logger: logger}
}

// Execute — idempotent by construction.
//
// Deleting an already-absent client succeeds and reports the same code as the
// first delete: the caller asked for the client to be gone, and it is. The row
// is removed first and the provider-side deregistration follows only when a row
// was actually taken — otherwise a repeated Delete would keep asking the
// provider to remove something already removed.
func (uc *DeleteUseCase) Execute(ctx context.Context, id string) (*operationpb.Operation, error) {
	if err := validateID(id); err != nil {
		return nil, err
	}

	op, oerr := operations.NewFromContext(ctx,
		domain.PrefixOperationIAM,
		fmt.Sprintf("Delete interactive client %s", id),
		&iamv1.DeleteInteractiveClientMetadata{InteractiveClientId: id},
	)
	if oerr != nil {
		return nil, oerr
	}
	if err := uc.opsRepo.Create(ctx, op); err != nil {
		return nil, fmt.Errorf("persist operation: %w", err)
	}
	ctx, stop, err := shared.StartOperation(ctx, uc.opsRepo, op.ID)
	if err != nil {
		return nil, err
	}
	defer stop()

	if _, active := shared.OperationExecutionFromContext(ctx); active {
		return commitClient(ctx, uc.repo, uc.opsRepo, &op, func(w ClientMutations) (domain.InteractiveClient, error) {
			if _, local := uc.provider.(localProvider); !local {
				return domain.InteractiveClient{}, iamerr.ErrUnavailable
			}
			saved, existed, err := w.Delete(ctx, domain.InteractiveClientID(id))
			if err != nil {
				return domain.InteractiveClient{}, err
			}
			if existed && string(saved.ID) != id {
				return domain.InteractiveClient{}, iamerr.ErrUnavailable
			}
			saved.ID = domain.InteractiveClientID(id)
			return saved, nil
		}, ordinaryReply)
	}
	removed, existed, err := uc.repo.Delete(ctx, domain.InteractiveClientID(id))
	if err != nil {
		gerr := shared.MapRepoErr(err)
		_ = uc.opsRepo.MarkError(ctx, op.ID, status.Convert(gerr).Proto())
		return nil, gerr
	}
	if existed && removed.ClientID != "" {
		if derr := uc.provider.Deregister(ctx, removed.ClientID); derr != nil {
			// The row is already gone, so the platform can no longer name this
			// provider client. Loud, never swallowed — this is the one line that
			// makes a leftover registration findable.
			if uc.logger != nil {
				uc.logger.ErrorContext(ctx,
					"interactive client: row removed but provider deregistration failed",
					"provider_client_id", removed.ClientID, "err", derr.Error())
			}
			gerr := shared.MapRepoErr(derr)
			_ = uc.opsRepo.MarkError(ctx, op.ID, status.Convert(gerr).Proto())
			return nil, gerr
		}
	}
	// The response echoes the removed resource when there was one; on the
	// idempotent repeat it echoes the id alone, because there is nothing left to
	// describe and inventing a body would be describing a row that does not exist.
	removed.ID = domain.InteractiveClientID(id)
	resp, merr := operationResponse(removed)
	if merr != nil {
		return nil, merr
	}
	if err := uc.opsRepo.MarkDone(ctx, op.ID, resp); err != nil && uc.logger != nil {
		uc.logger.ErrorContext(ctx, "interactive client Delete: operation complete failed",
			"operation_id", op.ID, "err", err.Error())
	}
	return shared.OperationToProto(&operations.Operation{ID: op.ID, Done: true, Response: resp}), nil
}

// normalizeFieldPath — masks arrive in either snake_case (proto) or camelCase
// (REST через grpc-gateway). Both name the same field, so both are accepted;
// refusing one of them would make the answer depend on which door was used.
func normalizeFieldPath(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		ch := p[i]
		if ch >= 'A' && ch <= 'Z' {
			b.WriteByte('_')
			b.WriteByte(ch - 'A' + 'a')
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func labelsFromProto(in map[string]string) domain.Labels {
	if len(in) == 0 {
		return domain.Labels{}
	}
	out := make(domain.Labels, len(in))
	for k, v := range in {
		out[domain.LabelKey(k)] = domain.LabelVal(v)
	}
	return out
}
