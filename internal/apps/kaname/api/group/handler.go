// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package group — GroupService + member-management.
package group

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
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	repogroup "github.com/PRO-Robotech/kaname/internal/repo/kaname/group"
)

type Handler struct {
	iamv1.UnimplementedGroupServiceServer

	create       *CreateGroupUseCase
	update       *UpdateGroupUseCase
	delete       *DeleteGroupUseCase
	get          *GetGroupUseCase
	list         *ListGroupsUseCase
	addMember    *AddMemberUseCase
	removeMember *RemoveMemberUseCase
	listMembers  *ListMembersUseCase
	listOp       *shared.ListOperationsUseCase
}

func NewHandler(c *CreateGroupUseCase, u *UpdateGroupUseCase, d *DeleteGroupUseCase,
	g *GetGroupUseCase, l *ListGroupsUseCase,
	am *AddMemberUseCase, rm *RemoveMemberUseCase, lm *ListMembersUseCase) *Handler {
	return &Handler{create: c, update: u, delete: d, get: g, list: l,
		addMember: am, removeMember: rm, listMembers: lm}
}

// WithListOperations wires the per-resource operation-listing use-case.
func (h *Handler) WithListOperations(uc *shared.ListOperationsUseCase) *Handler {
	h.listOp = uc
	return h
}

func (h *Handler) Create(ctx context.Context, req *iamv1.CreateGroupRequest) (*operationpb.Operation, error) {
	if h.create == nil || h.create.fullCreation == nil {
		if err := shared.RejectAccessLabelsWrite(req.GetAccessLabels(), nil); err != nil {
			return nil, err
		}
	}
	g := domain.Group{
		AccountID:    domain.AccountID(req.GetAccountId()),
		Name:         domain.GroupName(req.GetName()),
		Description:  domain.Description(req.GetDescription()),
		Labels:       labelsFromProto(req.GetLabels()),
		AccessLabels: labelsFromProto(req.GetAccessLabels()),
	}
	op, err := h.create.Execute(ctx, g)
	if err != nil {
		return nil, err
	}
	return shared.OperationToProto(op), nil
}

// WithGroupAccessLabelsWriter подключает готовый контракт защищённой записи.
func (h *Handler) WithGroupAccessLabelsWriter(f kaname.GroupAccessLabelsWriterFactory) *Handler {
	h.update.accessLabelsWriter = f
	return h
}

func (h *Handler) Update(ctx context.Context, req *iamv1.UpdateGroupRequest) (*operationpb.Operation, error) {
	if !h.update.hasProtectedMetadataWriter() {
		if err := shared.RejectAccessLabelsWrite(req.GetAccessLabels(), req.GetUpdateMask().GetPaths()); err != nil {
			return nil, err
		}
	}
	in := UpdateGroupInput{
		ID: domain.GroupID(req.GetGroupId()),
	}
	if labels := req.GetAccessLabels(); len(labels) != 0 {
		in.AccessLabels = labelsFromProto(labels)
	}
	if name := req.GetName(); name != "" {
		n := domain.GroupName(name)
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

func (h *Handler) Delete(ctx context.Context, req *iamv1.DeleteGroupRequest) (*operationpb.Operation, error) {
	op, err := h.delete.Execute(ctx, domain.GroupID(req.GetGroupId()))
	if err != nil {
		return nil, err
	}
	return shared.OperationToProto(op), nil
}

func (h *Handler) Get(ctx context.Context, req *iamv1.GetGroupRequest) (*iamv1.Group, error) {
	g, err := h.get.Execute(ctx, domain.GroupID(req.GetGroupId()))
	if err != nil {
		return nil, err
	}
	pb, err := groupToPb(g)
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
func (h *Handler) List(ctx context.Context, req *iamv1.ListGroupsRequest) (*iamv1.ListGroupsResponse, error) {
	// Форма токена этого списка — граница ВИДИМОЙ последовательности (kacho#645), а не
	// сырой страницы, поэтому и на границе транспорта судится она.
	if _, err := scopedpage.Parse(groupPagePrefix, req.GetPageToken(), req.GetPageSize()); err != nil {
		return nil, err
	}
	filter := repogroup.ListFilter{
		AccountID: domain.AccountID(req.GetAccountId()),
		PageSize:  safeconv.ClampNonNegInt32(req.GetPageSize()),
		PageToken: req.GetPageToken(),
		Filter:    req.GetFilter(),
	}
	rows, next, err := h.list.Execute(ctx, filter)
	if err != nil {
		return nil, err
	}
	out := make([]*iamv1.Group, 0, len(rows))
	for _, g := range rows {
		pb, err := groupToPb(g)
		if err != nil {
			return nil, status.Error(codes.Internal, "internal error")
		}
		out = append(out, pb)
	}
	return &iamv1.ListGroupsResponse{Groups: out, NextPageToken: next}, nil
}

func (h *Handler) AddMember(ctx context.Context, req *iamv1.AddGroupMemberRequest) (*operationpb.Operation, error) {
	in := AddMemberInput{
		GroupID:    domain.GroupID(req.GetGroupId()),
		MemberType: domain.SubjectType(req.GetMemberType()),
		MemberID:   domain.SubjectID(req.GetMemberId()),
	}
	op, err := h.addMember.Execute(ctx, in)
	if err != nil {
		return nil, err
	}
	return shared.OperationToProto(op), nil
}

func (h *Handler) RemoveMember(ctx context.Context, req *iamv1.RemoveGroupMemberRequest) (*operationpb.Operation, error) {
	in := RemoveMemberInput{
		GroupID:    domain.GroupID(req.GetGroupId()),
		MemberType: domain.SubjectType(req.GetMemberType()),
		MemberID:   domain.SubjectID(req.GetMemberId()),
	}
	op, err := h.removeMember.Execute(ctx, in)
	if err != nil {
		return nil, err
	}
	return shared.OperationToProto(op), nil
}

func (h *Handler) ListMembers(ctx context.Context, req *iamv1.ListGroupMembersRequest) (*iamv1.ListGroupMembersResponse, error) {
	res, err := h.listMembers.Execute(ctx, ListMembersInput{
		GroupID:   domain.GroupID(req.GetGroupId()),
		PageSize:  req.GetPageSize(),
		PageToken: req.GetPageToken(),
	})
	if err != nil {
		return nil, err
	}
	out := make([]*iamv1.GroupMember, 0, len(res.Members))
	for _, m := range res.Members {
		pb, err := groupMemberToPb(m)
		if err != nil {
			return nil, status.Error(codes.Internal, "internal error")
		}
		out = append(out, pb)
	}
	return &iamv1.ListGroupMembersResponse{Members: out, NextPageToken: res.NextPageToken}, nil
}

func (h *Handler) ListOperations(ctx context.Context, req *iamv1.ListGroupOperationsRequest) (*iamv1.ListGroupOperationsResponse, error) {
	if err := shared.ValidateResourceID(req.GetGroupId(), domain.PrefixGroup, "group"); err != nil {
		return nil, err
	}
	ops, next, err := shared.ScopedOperationPage(ctx, h.listOp, req.GetGroupId(), req.GetAllAuthors(), req.GetPageSize(), req.GetPageToken())
	if err != nil {
		return nil, err
	}
	out := make([]*operationpb.Operation, 0, len(ops))
	for i := range ops {
		out = append(out, shared.HistoryOperationToProto(&ops[i]))
	}
	return &iamv1.ListGroupOperationsResponse{Operations: out, NextPageToken: next}, nil
}

// ----- helpers -----

func groupToPb(g domain.Group) (*iamv1.Group, error) {
	any, err := marshalGroup(g)
	if err != nil {
		return nil, err
	}
	var pb iamv1.Group
	if err := any.UnmarshalTo(&pb); err != nil {
		return nil, err
	}
	return &pb, nil
}

func groupMemberToPb(m domain.GroupMember) (*iamv1.GroupMember, error) {
	any, err := marshalGroupMember(m)
	if err != nil {
		return nil, err
	}
	var pb iamv1.GroupMember
	if err := any.UnmarshalTo(&pb); err != nil {
		return nil, err
	}
	return &pb, nil
}
