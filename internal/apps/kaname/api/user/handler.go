// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package user — UserService (public CRUD + Invite) + InternalUserService
// (Get).
package user

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/safeconv"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	repouser "github.com/PRO-Robotech/kaname/internal/repo/kaname/user"
)

// Handler — публичный UserService (Get/List/Invite/Update/Delete).
type Handler struct {
	iamv1.UnimplementedUserServiceServer

	get             *GetUserUseCase
	getByMembership *GetUserByMembershipUseCase
	list            *ListUsersUseCase
	update          *UpdateUserUseCase
	delete          *DeleteUserUseCase
	invite          *InviteUserUseCase
	block           *BlockUserUseCase
	unblock         *UnblockUserUseCase
	signedUnblock   *signedUserUnblockUseCase
	remove          *RemoveFromAccountUseCase
	resend          *ResendInviteUseCase
	listOp          *shared.ListOperationsUseCase
	reset           secondFactorResetExecutor
	keys            *ResetAccessKeysUseCase
}

func NewHandler(g *GetUserUseCase, l *ListUsersUseCase, u *UpdateUserUseCase, d *DeleteUserUseCase,
	i *InviteUserUseCase, block *BlockUserUseCase, unblock *UnblockUserUseCase,
	remove *RemoveFromAccountUseCase) *Handler {
	return &Handler{get: g, list: l, update: u, delete: d, invite: i,
		block: block, unblock: unblock, remove: remove}
}

// WithResendInvite wires the invite-letter resend use-case (ID-MAIL-1, §10
// п. 9). An unwired handler answers the RPC with FailedPrecondition rather than
// panicking — the composition root's wiring is held by cmd's probe.
func (h *Handler) WithResendInvite(uc *ResendInviteUseCase) *Handler {
	h.resend = uc
	return h
}

// WithResetSecondFactor устанавливает исполнитель для выбранного профиля запуска.
func (h *Handler) WithResetSecondFactor(uc secondFactorResetExecutor) *Handler {
	h.reset = uc
	return h
}

// WithResetAccessKeys — сброс ключей доступа администратором облака (kaname#638).
// Отдельной провязкой по той же причине, что [Handler.WithResetSecondFactor]:
// исполнитель несёт полоса входа (хранилища ключей и сессий), которую корень
// собирает после служб; вызов без провязки отвечает `Unimplemented`.
func (h *Handler) WithResetAccessKeys(uc *ResetAccessKeysUseCase) *Handler {
	h.keys = uc
	return h
}

// WithListOperations wires the per-resource operation-listing use-case.
// Mirrors Account/Project/Role/Group/ServiceAccount.
func (h *Handler) WithListOperations(uc *shared.ListOperationsUseCase) *Handler {
	h.listOp = uc
	return h
}

// ListOperations checks the current author or observer permission on every page.
func (h *Handler) ListOperations(ctx context.Context, req *iamv1.ListUserOperationsRequest) (*iamv1.ListUserOperationsResponse, error) {
	if err := shared.ValidateResourceID(req.GetUserId(), domain.PrefixUser, "user"); err != nil {
		return nil, err
	}
	ops, next, err := shared.ScopedOperationPage(ctx, h.listOp, req.GetUserId(), req.GetAllAuthors(), req.GetPageSize(), req.GetPageToken())
	if err != nil {
		return nil, err
	}
	out := make([]*operationpb.Operation, 0, len(ops))
	for i := range ops {
		out = append(out, shared.HistoryOperationToProto(&ops[i]))
	}
	return &iamv1.ListUserOperationsResponse{Operations: out, NextPageToken: next}, nil
}

func (h *Handler) Get(ctx context.Context, req *iamv1.GetUserRequest) (*iamv1.User, error) {
	u, err := h.get.Execute(ctx, domain.UserID(req.GetUserId()))
	if err != nil {
		return nil, err
	}
	pb, err := userToPb(u)
	if err != nil {
		return nil, status.Error(codes.Internal, "internal error")
	}
	return pb, nil
}

func (h *Handler) WithGetByMembership(uc *GetUserByMembershipUseCase) *Handler {
	h.getByMembership = uc
	return h
}

func (h *Handler) GetByMembership(ctx context.Context, req *iamv1.GetUserByMembershipRequest) (*iamv1.User, error) {
	if h.getByMembership == nil {
		return nil, status.Error(codes.Unimplemented, "membership profile read is not wired")
	}
	u, err := h.getByMembership.Execute(ctx, domain.MembershipID(req.GetMembershipId()))
	if err != nil {
		return nil, err
	}
	pb, err := userToPb(*u)
	if err != nil {
		return nil, status.Error(codes.Internal, "internal error")
	}
	return pb, nil
}

// List — sync read with pagination.
//
// Формат страницы судится по СЫРОМУ запросу первым стейтментом: сужение int64→int32
// ниже насыщающее, и отрицательный page_size превратился бы в 0 («умолчание») до
// того, как его кто-либо увидит.
func (h *Handler) List(ctx context.Context, req *iamv1.ListUsersRequest) (*iamv1.ListUsersResponse, error) {
	// Форма токена этого списка — граница ВИДИМОЙ последовательности (kacho#645), а не
	// сырой страницы, поэтому и на границе транспорта судится она.
	if err := shared.ValidateRawVisiblePagination(req.GetPageToken(), req.GetPageSize()); err != nil {
		return nil, err
	}
	filter := repouser.ListFilter{
		PageSize:  safeconv.ClampNonNegInt32(req.GetPageSize()),
		PageToken: req.GetPageToken(),
		Filter:    req.GetFilter(),
		AccountID: domain.AccountID(req.GetAccountId()),
	}
	rows, next, err := h.list.Execute(ctx, filter)
	if err != nil {
		return nil, err
	}
	out := make([]*iamv1.User, 0, len(rows))
	for _, u := range rows {
		pb, err := userToPb(u)
		if err != nil {
			return nil, status.Error(codes.Internal, "internal error")
		}
		out = append(out, pb)
	}
	return &iamv1.ListUsersResponse{Users: out, NextPageToken: next}, nil
}

// WithUserAccessLabelsWriter включает подписанную правку метаданных пользователя.
// Без установленного писателя запросы этой композиции закрыты.
func (h *Handler) WithUserAccessLabelsWriter(w kaname.UserAccessLabelsWriter) *Handler {
	h.update.accessLabelsWriter = w
	h.update.requireSignedMetadata = true
	return h
}

// Update передаёт обе карты и маску в сценарий изменения пользователя.
func (h *Handler) Update(ctx context.Context, req *iamv1.UpdateUserRequest) (*operationpb.Operation, error) {
	if h.update == nil || h.update.accessLabelsWriter == nil {
		if err := shared.RejectAccessLabelsWrite(req.GetAccessLabels(), req.GetUpdateMask().GetPaths()); err != nil {
			return nil, err
		}
	}
	in := UpdateUserInput{
		ID: domain.UserID(req.GetUserId()),
	}
	if len(req.GetAccessLabels()) > 0 {
		in.AccessLabels = labelsFromProto(req.GetAccessLabels())
	}
	if labels := req.GetLabels(); labels != nil {
		in.Labels = labelsFromProto(labels)
	}
	if mask := req.GetUpdateMask(); mask != nil {
		in.UpdateMask = append([]string{}, mask.GetPaths()...)
	}
	op, err := h.update.Execute(ctx, in)
	if err != nil {
		return nil, err
	}
	return shared.OperationToProto(op), nil
}

func (h *Handler) Delete(ctx context.Context, req *iamv1.DeleteUserRequest) (*operationpb.Operation, error) {
	op, err := h.delete.Execute(ctx, domain.UserID(req.GetUserId()))
	if err != nil {
		return nil, err
	}
	return shared.OperationToProto(op), nil
}

// Block — участие в Account'е запрещается. Действие, а не поле маски: почему
// разница не косметическая — см. set_blocked.go.
func (h *Handler) Block(ctx context.Context, req *iamv1.BlockUserRequest) (*operationpb.Operation, error) {
	op, err := h.block.Execute(ctx, domain.UserID(req.GetUserId()))
	if err != nil {
		return nil, err
	}
	return shared.OperationToProto(op), nil
}

// Unblock — участие разрешается снова.
func (h *Handler) Unblock(ctx context.Context, req *iamv1.UnblockUserRequest) (*operationpb.Operation, error) {
	if h.signedUnblock != nil || h.unblock == nil {
		op, err := h.signedUnblock.execute(ctx, domain.UserID(req.GetUserId()))
		if err != nil {
			return nil, err
		}
		return shared.OperationToProto(op), nil
	}
	op, err := h.unblock.Execute(ctx, domain.UserID(req.GetUserId()))
	if err != nil {
		return nil, err
	}
	return shared.OperationToProto(op), nil
}

// ResetSecondFactor — сброс второго фактора администратором облака (Ф12-30).
func (h *Handler) ResetSecondFactor(ctx context.Context, req *iamv1.ResetSecondFactorRequest) (*operationpb.Operation, error) {
	if h.reset == nil {
		return nil, status.Error(codes.Unimplemented, "second factor reset is not wired")
	}
	op, err := h.reset.Execute(ctx, domain.UserID(req.GetUserId()))
	if err != nil {
		return nil, err
	}
	return shared.OperationToProto(op), nil
}

// ResetAccessKeys — сброс ключей доступа администратором облака (kaname#638).
// Тонкий транспорт: разбор → глагол → форма ответа; непровязанный обработчик
// отвечает как контракт без исполнителя, а не паникой.
func (h *Handler) ResetAccessKeys(ctx context.Context, req *iamv1.ResetAccessKeysRequest) (*operationpb.Operation, error) {
	if h.keys == nil {
		return nil, status.Error(codes.Unimplemented, "access keys reset is not wired")
	}
	op, err := h.keys.Execute(ctx, domain.UserID(req.GetUserId()))
	if err != nil {
		return nil, err
	}
	return shared.OperationToProto(op), nil
}

// RemoveFromAccount — человек перестаёт состоять в названном аккаунте. Пара к
// Invite: тот вводит человека в аккаунт, этот выводит. Строку личности не
// трогает — её снятие спрашивает `identity_remover` (kacho#1131), а это отношение
// аккаунта `member_remover` (kacho#1127).
func (h *Handler) RemoveFromAccount(ctx context.Context, req *iamv1.RemoveUserFromAccountRequest) (*operationpb.Operation, error) {
	op, err := h.remove.Execute(ctx,
		domain.UserID(req.GetUserId()), domain.AccountID(req.GetAccountId()))
	if err != nil {
		return nil, err
	}
	return shared.OperationToProto(op), nil
}

// ResendInvite — письмо приглашения уходит ещё раз тому, кто его не выкупил.
// Пара к Invite по праву и по полу step-up; ограничение частоты — на пути
// use-case по построению (ID-MAIL-1, Р22).
func (h *Handler) ResendInvite(ctx context.Context, req *iamv1.ResendInviteRequest) (*operationpb.Operation, error) {
	if h.resend == nil {
		return nil, status.Error(codes.FailedPrecondition, "resend invite is not wired")
	}
	op, err := h.resend.Execute(ctx,
		domain.UserID(req.GetUserId()), domain.AccountID(req.GetAccountId()))
	if err != nil {
		return nil, err
	}
	return shared.OperationToProto(op), nil
}

// Invite — invite-or-bind use-case. Возвращает Operation (LRO).
func (h *Handler) Invite(ctx context.Context, req *iamv1.InviteUserRequest) (*operationpb.Operation, error) {
	in := InviteUserInput{
		AccountID:   domain.AccountID(req.GetAccountId()),
		Email:       domain.Email(req.GetEmail()),
		DisplayName: domain.DisplayName(req.GetDisplayName()),
		ProjectID:   domain.ProjectID(req.GetProjectId()),
		RoleID:      domain.RoleID(req.GetRoleId()),
	}
	op, err := h.invite.Execute(ctx, in)
	if err != nil {
		return nil, err
	}
	return shared.OperationToProto(op), nil
}

// NOTE: `UserService.Create` is deprecated. Текущий iam/v1 proto НЕ содержит
// `Create` RPC (его никогда не было; `Invite` создан с нуля), поэтому
// отдельный deprecated-handler не нужен. Если в будущем какой-то клиент
// ожидает `Create` — добавь RPC в proto с `option deprecated = true` и
// handler вернет FailedPrecondition с подсказкой использовать `Invite`.

// InternalHandler — InternalUserService (Get).
type InternalHandler struct {
	iamv1.UnimplementedInternalUserServiceServer

	get *GetUserUseCase
}

func NewInternalHandler(g *GetUserUseCase) *InternalHandler {
	return &InternalHandler{get: g}
}

func (h *InternalHandler) Get(ctx context.Context, req *iamv1.GetUserRequest) (*iamv1.User, error) {
	u, err := h.get.Execute(ctx, domain.UserID(req.GetUserId()))
	if err != nil {
		return nil, err
	}
	pb, err := userToPb(u)
	if err != nil {
		return nil, status.Error(codes.Internal, "internal error")
	}
	return pb, nil
}

// ---- shared ----

func userToPb(u domain.User) (*iamv1.User, error) {
	any, err := marshalUser(u)
	if err != nil {
		return nil, err
	}
	var pb iamv1.User
	if err := any.UnmarshalTo(&pb); err != nil {
		return nil, err
	}
	return &pb, nil
}
