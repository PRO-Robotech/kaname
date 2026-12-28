// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package service_account — ServiceAccountService.
// Key-credentials (key/secret create) — отдельный pipeline (SAKeyService; токен
// по ключу чеканит токен-эндпоинт платформы, `POST /iam/v1/token`).
package service_account

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/safeconv"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/scopedpage"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	reposa "github.com/PRO-Robotech/kaname/internal/repo/kaname/service_account"
)

type Handler struct {
	iamv1.UnimplementedServiceAccountServiceServer

	create  *CreateServiceAccountUseCase
	update  *UpdateServiceAccountUseCase
	delete  *DeleteServiceAccountUseCase
	get     *GetServiceAccountUseCase
	list    *ListServiceAccountsUseCase
	disable *DisableServiceAccountUseCase
	enable  *EnableServiceAccountUseCase
	listOp  *shared.ListOperationsUseCase
}

func NewHandler(c *CreateServiceAccountUseCase, u *UpdateServiceAccountUseCase, d *DeleteServiceAccountUseCase,
	g *GetServiceAccountUseCase, l *ListServiceAccountsUseCase,
	disable *DisableServiceAccountUseCase, enable *EnableServiceAccountUseCase) *Handler {
	return &Handler{create: c, update: u, delete: d, get: g, list: l, disable: disable, enable: enable}
}

// WithListOperations wires the per-resource operation-listing use-case.
func (h *Handler) WithListOperations(uc *shared.ListOperationsUseCase) *Handler {
	h.listOp = uc
	return h
}

func (h *Handler) Create(ctx context.Context, req *iamv1.CreateServiceAccountRequest) (*operationpb.Operation, error) {
	sa := domain.ServiceAccount{
		AccountID:    domain.AccountID(req.GetAccountId()),
		Name:         domain.SvcAccountName(req.GetName()),
		Description:  domain.Description(req.GetDescription()),
		Labels:       labelsFromProto(req.GetLabels()),
		AccessLabels: labelsFromProto(req.GetAccessLabels()),
	}
	op, err := h.create.Execute(ctx, sa)
	if err != nil {
		return nil, err
	}
	return shared.OperationToProto(op), nil
}

func (h *Handler) Update(ctx context.Context, req *iamv1.UpdateServiceAccountRequest) (*operationpb.Operation, error) {
	if h.update.accessLabelsWriter() == nil {
		if err := shared.RejectAccessLabelsWrite(req.GetAccessLabels(), req.GetUpdateMask().GetPaths()); err != nil {
			return nil, err
		}
	}

	in := UpdateServiceAccountInput{
		ID: domain.ServiceAccountID(req.GetServiceAccountId()),
	}
	if req.GetAccessLabels() != nil {
		in.AccessLabels = labelsFromProto(req.GetAccessLabels())
	}
	if name := req.GetName(); name != "" {
		n := domain.SvcAccountName(name)
		in.Name = &n
	}
	if desc := req.GetDescription(); desc != "" {
		d := domain.Description(desc)
		in.Description = &d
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

func (h *Handler) Delete(ctx context.Context, req *iamv1.DeleteServiceAccountRequest) (*operationpb.Operation, error) {
	op, err := h.delete.Execute(ctx, domain.ServiceAccountID(req.GetServiceAccountId()))
	if err != nil {
		return nil, err
	}
	return shared.OperationToProto(op), nil
}

// Disable — the account may no longer authenticate. An action, not a masked
// field: see set_enabled.go for why the difference is not cosmetic.
func (h *Handler) Disable(ctx context.Context, req *iamv1.DisableServiceAccountRequest) (*operationpb.Operation, error) {
	op, err := h.disable.Execute(ctx, domain.ServiceAccountID(req.GetServiceAccountId()))
	if err != nil {
		return nil, err
	}
	return shared.OperationToProto(op), nil
}

// Enable — the account may authenticate again.
func (h *Handler) Enable(ctx context.Context, req *iamv1.EnableServiceAccountRequest) (*operationpb.Operation, error) {
	op, err := h.enable.Execute(ctx, domain.ServiceAccountID(req.GetServiceAccountId()))
	if err != nil {
		return nil, err
	}
	return shared.OperationToProto(op), nil
}

func (h *Handler) Get(ctx context.Context, req *iamv1.GetServiceAccountRequest) (*iamv1.ServiceAccount, error) {
	sa, err := h.get.Execute(ctx, domain.ServiceAccountID(req.GetServiceAccountId()))
	if err != nil {
		return nil, err
	}
	pb, err := saToPb(sa)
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
func (h *Handler) List(ctx context.Context, req *iamv1.ListServiceAccountsRequest) (*iamv1.ListServiceAccountsResponse, error) {
	// Форма токена этого списка — граница ВИДИМОЙ последовательности (kacho#645), а не
	// сырой страницы, поэтому и на границе транспорта судится она.
	if _, err := scopedpage.Parse(serviceAccountPagePrefix, req.GetPageToken(), req.GetPageSize()); err != nil {
		return nil, err
	}
	filter := reposa.ListFilter{
		AccountID: domain.AccountID(req.GetAccountId()),
		PageSize:  safeconv.ClampNonNegInt32(req.GetPageSize()),
		PageToken: req.GetPageToken(),
		Filter:    req.GetFilter(),
	}
	rows, next, err := h.list.Execute(ctx, filter)
	if err != nil {
		return nil, err
	}
	out := make([]*iamv1.ServiceAccount, 0, len(rows))
	for _, sa := range rows {
		pb, err := saToPb(sa)
		if err != nil {
			return nil, status.Error(codes.Internal, "internal error")
		}
		out = append(out, pb)
	}
	return &iamv1.ListServiceAccountsResponse{ServiceAccounts: out, NextPageToken: next}, nil
}

func (h *Handler) ListOperations(ctx context.Context, req *iamv1.ListServiceAccountOperationsRequest) (*iamv1.ListServiceAccountOperationsResponse, error) {
	if err := shared.ValidateResourceID(req.GetServiceAccountId(), domain.PrefixServiceAccount, "service account"); err != nil {
		return nil, err
	}
	ops, next, err := shared.ScopedOperationPage(ctx, h.listOp, req.GetServiceAccountId(), req.GetAllAuthors(), req.GetPageSize(), req.GetPageToken())
	if err != nil {
		return nil, err
	}
	out := make([]*operationpb.Operation, 0, len(ops))
	for i := range ops {
		out = append(out, shared.HistoryOperationToProto(&ops[i]))
	}
	return &iamv1.ListServiceAccountOperationsResponse{Operations: out, NextPageToken: next}, nil
}

// ----- shared utils -----

func saToPb(sa domain.ServiceAccount) (*iamv1.ServiceAccount, error) {
	any, err := marshalSA(sa)
	if err != nil {
		return nil, err
	}
	var pb iamv1.ServiceAccount
	if err := any.UnmarshalTo(&pb); err != nil {
		return nil, err
	}
	return &pb, nil
}
