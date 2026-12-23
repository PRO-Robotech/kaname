// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package account — use-case-структура AccountService.
//
// Slice-per-RPC layout: create.go / update.go / delete.go / get.go / list.go —
// каждый use-case в своем файле. Handler — тонкий transport-слой (parse request
// → uc.Execute() → format response). The reference impl for the other IAM
// resources (Project / User / SA / Group / Role / AccessBinding) mirrors
// the same shape.
package account

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/safeconv"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/account"
)

// Handler реализует iamv1.AccountServiceServer. Тонкий transport-слой: parse
// proto request → domain → uc.Execute() → format proto response.
type Handler struct {
	iamv1.UnimplementedAccountServiceServer

	create     *CreateAccountUseCase
	update     *UpdateAccountUseCase
	delete     *DeleteAccountUseCase
	get        *GetAccountUseCase
	list       *ListAccountsUseCase
	listOp     *shared.ListOperationsUseCase
	listAllOp  *ListAllOperationsUseCase
	suspension SuspensionControl
}

// NewHandler собирает Handler из готовых use-case'ов. Composition root —
// `cmd/kaname/main.go::buildServices`.
func NewHandler(c *CreateAccountUseCase, u *UpdateAccountUseCase, d *DeleteAccountUseCase, g *GetAccountUseCase, l *ListAccountsUseCase) *Handler {
	return &Handler{create: c, update: u, delete: d, get: g, list: l}
}

// WithListOperations wires the per-resource operation-listing use-case.
func (h *Handler) WithListOperations(uc *shared.ListOperationsUseCase) *Handler {
	h.listOp = uc
	return h
}

// WithListAllOperations wires the account-scoped aggregated operation feed
// (AccountService.ListAllOperations).
func (h *Handler) WithListAllOperations(uc *ListAllOperationsUseCase) *Handler {
	h.listAllOp = uc
	return h
}

// Create — sync-validation + create Operation + spawn worker.
func (h *Handler) Create(ctx context.Context, req *iamv1.CreateAccountRequest) (*operationpb.Operation, error) {
	a := domain.Account{
		// Пусто — идентификатор чеканит генератор; указан — use-case судит его
		// форму и право вызывающего задать его.
		ID:           domain.AccountID(req.GetId()),
		Name:         domain.AccountName(req.GetName()),
		Description:  domain.Description(req.GetDescription()),
		Labels:       labelsFromProto(req.GetLabels()),
		AccessLabels: labelsFromProto(req.GetAccessLabels()),
		OwnerUserID:  domain.UserID(req.GetOwnerUserId()),
	}
	op, err := h.create.Execute(ctx, a)
	if err != nil {
		return nil, err
	}
	return shared.OperationToProto(op), nil
}

// Update — sync mask validation + create Operation + spawn worker.
func (h *Handler) Update(ctx context.Context, req *iamv1.UpdateAccountRequest) (*operationpb.Operation, error) {
	if h.update.accessLabelsWriter() == nil {
		if err := shared.RejectAccessLabelsWrite(req.GetAccessLabels(), req.GetUpdateMask().GetPaths()); err != nil {
			return nil, err
		}
	}
	in := UpdateAccountInput{
		ID: domain.AccountID(req.GetAccountId()),
	}
	if name := req.GetName(); name != "" {
		n := domain.AccountName(name)
		in.Name = &n
	}
	if desc := req.GetDescription(); desc != "" {
		d := domain.Description(desc)
		in.Description = &d
	}
	if labels := req.GetLabels(); labels != nil {
		in.Labels = labelsFromProto(labels)
	}
	if labels := req.GetAccessLabels(); labels != nil {
		in.AccessLabels = labelsFromProto(labels)
	}
	if mask := req.GetUpdateMask(); mask != nil {
		in.UpdateMask = append([]string{}, mask.GetPaths()...)
	}
	if change := req.GetExternalIssuerChange(); change != nil {
		in.ExternalIssuerChange = change
	}
	op, err := h.update.Execute(ctx, in)
	if err != nil {
		return nil, err
	}
	return shared.OperationToProto(op), nil
}

// Delete — sync id-validation + create Operation + spawn worker.
func (h *Handler) Delete(ctx context.Context, req *iamv1.DeleteAccountRequest) (*operationpb.Operation, error) {
	op, err := h.delete.Execute(ctx, domain.AccountID(req.GetAccountId()))
	if err != nil {
		return nil, err
	}
	return shared.OperationToProto(op), nil
}

// Get — sync read.
func (h *Handler) Get(ctx context.Context, req *iamv1.GetAccountRequest) (*iamv1.Account, error) {
	a, err := h.get.Execute(ctx, domain.AccountID(req.GetAccountId()))
	if err != nil {
		return nil, err
	}
	pb, err := accountToPb(a)
	if err != nil {
		return nil, status.Error(codes.Internal, "internal error")
	}
	if req.GetIncludeExternalIssuers() {
		page, perr := h.get.externalIssuersPage(
			ctx,
			domain.AccountID(req.GetAccountId()),
			req.GetExternalIssuerProviderId(),
			req.GetExternalIssuersPageSize(),
			req.GetExternalIssuersPageToken(),
		)
		if perr != nil {
			return nil, perr
		}
		pb.ExternalIssuers = page
	}
	return pb, nil
}

// List — sync read with pagination.
//
// Формат страницы судится по СЫРОМУ запросу первым стейтментом: сужение int64→int32
// ниже насыщающее, и отрицательный page_size превратился бы в 0 («умолчание») до
// того, как его кто-либо увидит.
func (h *Handler) List(ctx context.Context, req *iamv1.ListAccountsRequest) (*iamv1.ListAccountsResponse, error) {
	// Форма токена этого списка — граница ВИДИМОЙ последовательности (kacho#645), а не
	// сырой страницы, поэтому и на границе транспорта судится она. Общая
	// ValidateRawPagination приняла бы токен прежней формы, и обход, начатый до
	// выкатки, продолжился бы приблизительно — молча пропуская строки.
	if err := shared.ValidateRawVisiblePagination(req.GetPageToken(), req.GetPageSize()); err != nil {
		return nil, err
	}
	filter := account.ListFilter{
		PageSize:  safeconv.ClampNonNegInt32(req.GetPageSize()),
		PageToken: req.GetPageToken(),
		Filter:    req.GetFilter(),
	}
	rows, next, err := h.list.Execute(ctx, filter)
	if err != nil {
		return nil, err
	}
	out := make([]*iamv1.Account, 0, len(rows))
	for _, a := range rows {
		pb, err := accountToPb(a)
		if err != nil {
			return nil, status.Error(codes.Internal, "internal error")
		}
		out = append(out, pb)
	}
	return &iamv1.ListAccountsResponse{Accounts: out, NextPageToken: next}, nil
}

// ListOperations checks the current author or observer permission on every page.
func (h *Handler) ListOperations(ctx context.Context, req *iamv1.ListAccountOperationsRequest) (*iamv1.ListAccountOperationsResponse, error) {
	if err := shared.ValidateAccountID(req.GetAccountId()); err != nil {
		return nil, err
	}
	ops, next, err := shared.ScopedOperationPage(ctx, h.listOp, req.GetAccountId(), req.GetAllAuthors(), req.GetPageSize(), req.GetPageToken())
	if err != nil {
		return nil, err
	}
	out := make([]*operationpb.Operation, 0, len(ops))
	for i := range ops {
		out = append(out, shared.HistoryOperationToProto(&ops[i]))
	}
	return &iamv1.ListAccountOperationsResponse{Operations: out, NextPageToken: next}, nil
}

// ListAllOperations — sync read of ALL IAM operations scoped to the account
// (filtered by the denormalized account_id column). Distinct from
// ListOperations (per-resource resource_id filter). Malformed id →
// InvalidArgument (first statement); missing / forbidden account →
// PermissionDenied (existence hiding). Viewer-on-account is enforced both by the
// api-gateway permission-catalog (distinct FQN iam.account_operationses.listAll)
// and the use-case requireAccountViewAuthority.
func (h *Handler) ListAllOperations(ctx context.Context, req *iamv1.ListAllAccountOperationsRequest) (*iamv1.ListAllAccountOperationsResponse, error) {
	ops, next, err := h.listAllOp.Execute(ctx, req.GetAccountId(), req.GetPageSize(), req.GetPageToken())
	if err != nil {
		return nil, err
	}
	out := make([]*operationpb.Operation, 0, len(ops))
	for i := range ops {
		out = append(out, shared.HistoryOperationToProto(&ops[i]))
	}
	return &iamv1.ListAllAccountOperationsResponse{Operations: out, NextPageToken: next}, nil
}

// labelsFromProto — proto map[string]string → domain.Labels.
func labelsFromProto(m map[string]string) domain.Labels {
	if len(m) == 0 {
		return domain.Labels{}
	}
	out := make(domain.Labels, len(m))
	for k, v := range m {
		out[domain.LabelKey(k)] = domain.LabelVal(v)
	}
	return out
}

// accountToPb — обертка над dto.Transfer для удобства handler'а.
func accountToPb(a domain.Account) (*iamv1.Account, error) {
	pb, err := marshalAccountToPb(a)
	if err != nil {
		return nil, err
	}
	return pb, nil
}

// marshalAccountToPb — helper, использует DTO-реестр. Тоже что marshalAccount
// в helpers.go, но возвращает *iamv1.Account, а не *anypb.Any (нужно для Get / List).
func marshalAccountToPb(a domain.Account) (*iamv1.Account, error) {
	any, err := marshalAccount(a)
	if err != nil {
		return nil, err
	}
	var pb iamv1.Account
	if err := any.UnmarshalTo(&pb); err != nil {
		return nil, err
	}
	return &pb, nil
}
