// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// handler.go — gRPC handler для kaname.cloud.iam.v1.UserTokenService.
package user_tokens

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/safeconv"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/scopedpage"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
)

// CredentialInventory reads the named person's tokens after confirming the
// caller and its authority to read the person's credentials.
type CredentialInventory interface {
	ListUserTokens(context.Context, domain.UserID, string, int32) ([]domain.UserOAuthClient, string, error)
}

// Handler — gRPC server impl.
type Handler struct {
	iamv1.UnimplementedUserTokenServiceServer
	issue     *IssueUserTokenUseCase
	revoke    *RevokeUserTokenUseCase
	inventory CredentialInventory
}

// NewHandler конструирует.
func NewHandler(issue *IssueUserTokenUseCase, revoke *RevokeUserTokenUseCase, inventory CredentialInventory) *Handler {
	return &Handler{issue: issue, revoke: revoke, inventory: inventory}
}

func (h *Handler) WithCredentialInventory(reader CredentialInventory) *Handler {
	h.inventory = reader
	return h
}

// WithIssueWriter returns the startup composition for a protected issuance
// lane while preserving the same revoke, list and credential-response wiring.
func (h *Handler) WithIssueWriter(writer IssueWriter) (*Handler, error) {
	if h == nil || h.issue == nil || writer == nil {
		return nil, status.Error(codes.FailedPrecondition, "user token issue writer is unavailable")
	}
	issue := *h.issue
	return NewHandler(issue.WithIssueWriter(writer), h.revoke, h.inventory), nil
}

// RequireIssueWriter closes issuance until the protected command is enrolled.
func (h *Handler) RequireIssueWriter() *Handler {
	issue := *h.issue
	issue.requiresIssueWriter = true
	return NewHandler(&issue, h.revoke, h.inventory)
}

// Issue implements UserTokenService.Issue.
//
// Identity-spoofing guard: `created_by_user_id` ОБЯЗАН приходить из
// аутентифицированного принципала; значение из тела запроса принимается только
// если совпадает с тем, которого сервис ЗАПИШЕТ (strict reject — silent-override
// прячет клиентские баги). Правило живёт в ОДНОМ месте на обе полосы выдачи —
// `shared.CreatedByLane`; здесь называется только то, чем эта полоса от
// соседней отличается.
//
// ЧЕМ ГЕЙТИТСЯ ЭТОТ ГЛАГОЛ — по каталогу прав, а не по памяти (kacho#1258):
//
//	ГЕЙТ КАТАЛОГА kaname.cloud.iam.v1.UserTokenService/Issue: token_issuer@iam_user
//
// Здесь стояло `v_update@iam_user`, и это было неверно дважды. Во-первых,
// каталог гейтит выпуск отношением `token_issuer` (область — из `user_id`
// запроса), а `v_update` не читает по этому глаголу никто. Во-вторых, `v_update`
// на строке личности СНЯТ с типа целиком (kacho#1128): отношения с таким именем у
// `iam_user` больше нет.
//
// Разница не косметическая, и «починка» кода под прежний текст расширила бы
// доступ. `token_issuer` объявлен вычисляемым (`token_issuer: subject`):
// обладать им можно единственным способом — БЫТЬ этим человеком. Его нельзя
// выдать ни кортежем, ни ролью, ни материализацией реконсайлера, и источников
// уровня аккаунта у него нет намеренно (kacho#1086): персональный токен делает
// предъявителя самим человеком во ВСЕХ аккаунтах, где тот состоит, поэтому
// право, взятое внутри одного аккаунта, вышло бы за его границу. `v_update` же
// — глагол, и глаголы выдаются ролями. Читатель, доверившийся прежнему тексту,
// искал бы, почему выдача не помогает, и «исправил» бы гейт на выдаваемое.
//
// Значит на полосе МАШИНЫ вызывающий приходит сюда единственным путём — плоским
// надзором администратора облака (`AuthorizeService.verdict` спрашивает его
// после отрицательного ответа модели, одинаково для любого отношения). Так
// работает и учётка первичной посадки, освобождённая от порога уверенности.
//
// Почему ответственным записывается ЦЕЛЕВОЙ пользователь, а не вызывающий:
// идентификатор служебной учётки (`sva…`) строкой `users(id)` не является, и
// запись `created_by = принципал` уронила бы внешний ключ (23503) непрозрачным
// асинхронным отказом. Подлога это не открывает — значение принуждено к
// `user_id` того же запроса, — а НАСТОЯЩИЙ актор (машина) остаётся в долговечном
// событии аудита (`usecases.go` doIssue, actor=PrincipalUserID).
//
// Предикат для следующего читателя (сверяет каталог, а не этот текст):
//
//	jq -r '.[]|select(.fqn=="kaname.cloud.iam.v1.UserTokenService/Issue")
//	       |"\(.required_relation)@\(.scope_extractor.object_type)"' \
//	  gateway/internal/middleware/embed/permission_catalog.json
//
// Присланное на этой полосе значение БОЛЬШЕ НЕ ВЫБРАСЫВАЕТСЯ МОЛЧА (kacho#1245).
// Прежде правило против подлога стояло только в ветке вызывающего-человека, и
// вызывающая машина получала успех при неприменённом параметре — запрещённый
// третий исход (§«Принято-и-проигнорировано»). Теперь
// совпавшее с записываемым значение применяется, любое другое отвергается
// синхронно, с именем поля.
func (h *Handler) Issue(ctx context.Context, req *iamv1.IssueUserTokenRequest) (*operationpb.Operation, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "empty request")
	}
	principal := authzguard.PrincipalUserID(ctx)
	if principal == "" {
		return nil, authzguard.PermissionDenied()
	}
	callerIsServiceAccount := operations.PrincipalFromContext(ctx).Type == "service_account"
	// Один источник правила на обе полосы выдачи: вызывающий-человек называет
	// свой принципал либо ничего, вызывающая машина — целевого пользователя либо
	// ничего. Всё прочее отвергается здесь, до создания асинхронной операции.
	if err := shared.CreatedByLaneForUserToken(principal, callerIsServiceAccount, req.GetUserId()).
		ValidateRequested(req.GetCreatedByUserId()); err != nil {
		return nil, err
	}
	createdBy := principal
	if callerIsServiceAccount {
		// SA caller — record created_by = the target user (self). Право на этот
		// вызов уже установлено выше по тракту: край спрашивает `token_issuer`
		// на `iam_user` (см. шапку метода), и машина проходит его плоским
		// надзором администратора облака.
		createdBy = req.GetUserId()
	}
	// Вид разбирается ДО операции: номер вне словаря отвергается синхронно,
	// с именем поля.
	kind, err := CredentialKindFromProto(req.GetCredentialKind())
	if err != nil {
		return nil, err
	}
	op, err := h.issue.Execute(ctx, IssueInput{
		UserID:          domain.UserID(req.GetUserId()),
		Description:     req.GetDescription(),
		TTLSeconds:      req.GetTtlSeconds(),
		CreatedByUserID: createdBy,
		// Create-only метаданные: name + labels выставляются на Issue и immutable
		// (ресурс несёт только Issue/List/Revoke — нет Update).
		Name:   req.GetName(),
		Labels: labelsFromProto(req.GetLabels()),
		// Вид удостоверения. Не назван — прежнее поведение дословно.
		CredentialKind: kind,
	})
	if err != nil {
		return nil, err
	}
	return shared.InlineOperationToProto(op), nil
}

// Revoke implements UserTokenService.Revoke.
func (h *Handler) Revoke(ctx context.Context, req *iamv1.RevokeUserTokenRequest) (*operationpb.Operation, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "empty request")
	}
	op, err := h.revoke.Execute(ctx, RevokeInput{
		UserID:  domain.UserID(req.GetUserId()),
		TokenID: domain.UserOAuthClientID(req.GetTokenId()),
	})
	if err != nil {
		return nil, err
	}
	return shared.OperationToProto(op), nil
}

// List implements UserTokenService.List.
//
// Validate the wire cursor and page size before asking for the authorized page.
func (h *Handler) List(ctx context.Context, req *iamv1.ListUserTokensRequest) (*iamv1.ListUserTokensResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "empty request")
	}
	if _, err := scopedpage.Parse(scopedpage.UserTokenPrefix, req.GetPageToken(), req.GetPageSize()); err != nil {
		return nil, err
	}
	id := domain.UserID(req.GetUserId())
	if id == "" {
		return nil, status.Error(codes.InvalidArgument, "user_id required")
	}
	if h.inventory == nil {
		return nil, status.Error(codes.Unavailable, shared.UnavailableMessage)
	}
	rows, nextToken, err := h.inventory.ListUserTokens(ctx, id, req.GetPageToken(), safeconv.ClampNonNegInt32(req.GetPageSize()))
	if err != nil {
		// Логгера у обработчика нет — умолчание процесса задано композиционным
		// корнем, и запись доезжает до того же приёмника (задача kacho#2507).
		return nil, mapPGErrLogged(ctx, nil, "user_tokens.List", err)
	}
	out := make([]*iamv1.UserOAuthClient, 0, len(rows))
	for _, c := range rows {
		out = append(out, userTokenToProto(c))
	}
	return &iamv1.ListUserTokensResponse{Tokens: out, NextPageToken: nextToken}, nil
}
