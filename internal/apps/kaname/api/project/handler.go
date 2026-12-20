// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package project — use-case-структура ProjectService.
// Реализует iamv1.ProjectServiceServer.
package project

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/safeconv"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	repoproject "github.com/PRO-Robotech/kaname/internal/repo/kaname/project"
)

type Handler struct {
	iamv1.UnimplementedProjectServiceServer

	create *CreateProjectUseCase
	update *UpdateProjectUseCase
	delete *DeleteProjectUseCase
	get    *GetProjectUseCase
	list   *ListProjectsUseCase
	listOp *shared.ListOperationsUseCase
}

func NewHandler(c *CreateProjectUseCase, u *UpdateProjectUseCase, d *DeleteProjectUseCase,
	g *GetProjectUseCase, l *ListProjectsUseCase) *Handler {
	return &Handler{create: c, update: u, delete: d, get: g, list: l}
}

// WithListOperations wires the per-resource operation-listing use-case.
func (h *Handler) WithListOperations(uc *shared.ListOperationsUseCase) *Handler {
	h.listOp = uc
	return h
}

func (h *Handler) Create(ctx context.Context, req *iamv1.CreateProjectRequest) (*operationpb.Operation, error) {
	p := domain.Project{
		AccountID:    domain.AccountID(req.GetAccountId()),
		Name:         domain.ProjectName(req.GetName()),
		Description:  domain.Description(req.GetDescription()),
		Labels:       labelsFromProto(req.GetLabels()),
		AccessLabels: labelsFromProto(req.GetAccessLabels()),
	}
	op, err := h.create.Execute(ctx, p)
	if err != nil {
		return nil, err
	}
	return shared.OperationToProto(op), nil
}

func (h *Handler) Update(ctx context.Context, req *iamv1.UpdateProjectRequest) (*operationpb.Operation, error) {
	if h.update.accessLabelsWriter() == nil {
		if err := shared.RejectAccessLabelsWrite(req.GetAccessLabels(), req.GetUpdateMask().GetPaths()); err != nil {
			return nil, err
		}
	}
	in := UpdateProjectInput{
		ID: domain.ProjectID(req.GetProjectId()),
	}
	if name := req.GetName(); name != "" {
		n := domain.ProjectName(name)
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
	op, err := h.update.Execute(ctx, in)
	if err != nil {
		return nil, err
	}
	return shared.OperationToProto(op), nil
}

func (h *Handler) Delete(ctx context.Context, req *iamv1.DeleteProjectRequest) (*operationpb.Operation, error) {
	op, err := h.delete.Execute(ctx, domain.ProjectID(req.GetProjectId()))
	if err != nil {
		return nil, err
	}
	return shared.OperationToProto(op), nil
}

func (h *Handler) Get(ctx context.Context, req *iamv1.GetProjectRequest) (*iamv1.Project, error) {
	p, err := h.get.Execute(ctx, domain.ProjectID(req.GetProjectId()))
	if err != nil {
		return nil, err
	}
	pb, err := projectToPb(p)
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
func (h *Handler) List(ctx context.Context, req *iamv1.ListProjectsRequest) (*iamv1.ListProjectsResponse, error) {
	// Форма токена этого списка — визуальная граница ВИДИМОЙ последовательности
	// (kacho#645), а не сырой страницы, поэтому и на границе транспорта судится она.
	// Общая ValidateRawPagination приняла бы токен прежней формы, и обход,
	// начатый до выкатки, продолжился бы приблизительно — молча пропуская строки.
	if err := shared.ValidateRawVisiblePagination(req.GetPageToken(), req.GetPageSize()); err != nil {
		return nil, err
	}
	filter := repoproject.ListFilter{
		AccountID: domain.AccountID(req.GetAccountId()),
		PageSize:  safeconv.ClampNonNegInt32(req.GetPageSize()),
		PageToken: req.GetPageToken(),
		Filter:    req.GetFilter(),
	}
	rows, next, err := h.list.Execute(ctx, filter)
	if err != nil {
		return nil, err
	}
	out := make([]*iamv1.Project, 0, len(rows))
	for _, p := range rows {
		pb, err := projectToPb(p)
		if err != nil {
			return nil, status.Error(codes.Internal, "internal error")
		}
		out = append(out, pb)
	}
	return &iamv1.ListProjectsResponse{Projects: out, NextPageToken: next}, nil
}

func (h *Handler) ListOperations(ctx context.Context, req *iamv1.ListProjectOperationsRequest) (*iamv1.ListProjectOperationsResponse, error) {
	if err := shared.ValidateResourceID(req.GetProjectId(), domain.PrefixProject, "project"); err != nil {
		return nil, err
	}
	ops, next, err := shared.ScopedOperationPage(ctx, h.listOp, req.GetProjectId(), req.GetAllAuthors(), req.GetPageSize(), req.GetPageToken())
	if err != nil {
		return nil, err
	}
	out := make([]*operationpb.Operation, 0, len(ops))
	for i := range ops {
		out = append(out, shared.HistoryOperationToProto(&ops[i]))
	}
	return &iamv1.ListProjectOperationsResponse{Operations: out, NextPageToken: next}, nil
}

// ----- shared utils (parity с account/handler.go) -----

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

func projectToPb(p domain.Project) (*iamv1.Project, error) {
	any, err := marshalProject(p)
	if err != nil {
		return nil, err
	}
	var pb iamv1.Project
	if err := any.UnmarshalTo(&pb); err != nil {
		return nil, err
	}
	return &pb, nil
}
