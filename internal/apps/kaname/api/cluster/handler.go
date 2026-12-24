// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package cluster

// handler.go — thin gRPC transport layer for InternalClusterService.
//
// Запрет #6: this handler is registered ONLY on the internal listener (:9091).
// Never on the external TLS endpoint. The public twin `ClusterService` is a
// separate transport (package clusterpublic) that delegates to THIS handler, so
// both twins share one translation path over the same use-cases.
//
// Each method delegates immediately to the appropriate use-case; no business
// logic lives here — only request parsing and response formatting.

import (
	"context"

	"google.golang.org/protobuf/types/known/timestamppb"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// Handler implements iamv1.InternalClusterServiceServer.
type Handler struct {
	iamv1.UnimplementedInternalClusterServiceServer

	get    *GetClusterUseCase
	grant  *GrantAdminUseCase
	revoke *RevokeAdminUseCase
	list   *ListAdminsUseCase
}

// NewHandler assembles the Handler from the four use-cases.
// Composition root: cmd/kaname/wiring.go.
func NewHandler(
	get *GetClusterUseCase,
	grant *GrantAdminUseCase,
	revoke *RevokeAdminUseCase,
	list *ListAdminsUseCase,
) *Handler {
	return &Handler{get: get, grant: grant, revoke: revoke, list: list}
}

// WithReadSnapshot configures both cluster reads to authorize and read on
// the same primary snapshot.
func (h *Handler) WithReadSnapshot(repo kaname.Repository) *Handler {
	read := clusterAdminRead{repo: repo}
	h.get = NewGetClusterUseCase(read)
	h.list = &ListAdminsUseCase{readActive: read.activeAdmins}
	return h
}

// Get — returns the singleton cluster row.
func (h *Handler) Get(ctx context.Context, _ *iamv1.GetClusterRequest) (*iamv1.Cluster, error) {
	c, err := h.get.Execute(edgecredential.From(ctx))
	if err != nil {
		return nil, shared.MapRepoErr(err)
	}
	return clusterToProto(c), nil
}

// GrantAdmin — grants cluster-admin authority to a subject (synchronous).
//
// REST default: the REST paths of both twins don't require subject_type —
// REST clients (UI/curl) typically omit it, defaulting to UNSPECIFIED. The
// transport substitutes UNSPECIFIED → USER; a service account is named
// explicitly (`subjectType = SERVICE_ACCOUNT`).
func (h *Handler) GrantAdmin(ctx context.Context, req *iamv1.GrantClusterAdminRequest) (*operationpb.Operation, error) {
	st := req.GetSubjectType()
	if st == iamv1.ClusterGrantSubjectType_CLUSTER_GRANT_SUBJECT_TYPE_UNSPECIFIED {
		st = iamv1.ClusterGrantSubjectType_USER
	}
	return h.grant.Execute(edgecredential.From(ctx), st, req.GetSubjectId())
}

// RevokeAdmin — revokes cluster-admin authority from a subject (synchronous).
// Same UNSPECIFIED → USER default as GrantAdmin (REST URL only carries id).
func (h *Handler) RevokeAdmin(ctx context.Context, req *iamv1.RevokeClusterAdminRequest) (*operationpb.Operation, error) {
	st := req.GetSubjectType()
	if st == iamv1.ClusterGrantSubjectType_CLUSTER_GRANT_SUBJECT_TYPE_UNSPECIFIED {
		st = iamv1.ClusterGrantSubjectType_USER
	}
	return h.revoke.Execute(edgecredential.From(ctx), st, req.GetSubjectId())
}

// ListAdmins — returns all currently-active cluster admin entries.
func (h *Handler) ListAdmins(ctx context.Context, _ *iamv1.ListClusterAdminsRequest) (*iamv1.ListClusterAdminsResponse, error) {
	entries, err := h.list.Execute(edgecredential.From(ctx))
	if err != nil {
		return nil, shared.MapRepoErr(err)
	}
	admins := make([]*iamv1.ClusterAdminEntry, 0, len(entries))
	for _, e := range entries {
		admins = append(admins, clusterAdminEntryToProto(e))
	}
	return &iamv1.ListClusterAdminsResponse{Admins: admins}, nil
}

// ── DTO helpers ──────────────────────────────────────────────────────────────

func clusterToProto(c domain.Cluster) *iamv1.Cluster {
	var createdAt *timestamppb.Timestamp
	if !c.CreatedAt.IsZero() {
		createdAt = timestamppb.New(c.CreatedAt.Truncate(1_000_000_000))
	}
	return &iamv1.Cluster{
		Id:          string(c.ID),
		Name:        string(c.Name),
		Description: string(c.Description),
		CreatedAt:   createdAt,
	}
}

// clusterGrantSubjectTypeToProto maps the stored `subject_type` to the wire
// enum. It used to be hard-coded to USER — harmless while every row was a user
// grant, but migration 0058 seeds a cluster system_admin grant for the
// bootstrap-admin ServiceAccount, which ListAdmins then reported as a human
// USER holding an `sva…` id. An unrecognised value stays UNSPECIFIED rather
// than claiming a type the row does not carry.
func clusterGrantSubjectTypeToProto(subjectType string) iamv1.ClusterGrantSubjectType {
	switch domain.GrantSubjectType(subjectType) {
	case domain.GrantSubjectTypeUser:
		return iamv1.ClusterGrantSubjectType_USER
	case domain.GrantSubjectTypeServiceAccount:
		return iamv1.ClusterGrantSubjectType_SERVICE_ACCOUNT
	default:
		return iamv1.ClusterGrantSubjectType_CLUSTER_GRANT_SUBJECT_TYPE_UNSPECIFIED
	}
}

// clusterAdminGrantToProto — the ClusterAdminGrant resource, as declared for
// the `response` of GrantAdmin / RevokeAdmin. `rationale` has no column on the
// row, so it stays empty rather than being invented here.
func clusterAdminGrantToProto(g domain.ClusterAdminGrant) *iamv1.ClusterAdminGrant {
	return &iamv1.ClusterAdminGrant{
		Id:              string(g.ID),
		SubjectType:     clusterGrantSubjectTypeToProto(string(g.SubjectType)),
		SubjectId:       string(g.SubjectID),
		GrantedByUserId: g.GrantedBy,
		GrantedAt:       timestamppb.New(g.GrantedAt.Truncate(1_000_000_000)),
	}
}

func clusterAdminEntryToProto(e domain.ClusterAdminEntry) *iamv1.ClusterAdminEntry {
	return &iamv1.ClusterAdminEntry{
		ClusterAdminGrantId: e.ClusterAdminGrantID,
		SubjectType:         clusterGrantSubjectTypeToProto(e.SubjectType),
		SubjectId:           e.SubjectID,
		SubjectEmail:        e.SubjectEmail,
		SubjectDisplayName:  e.SubjectDisplayName,
		GrantedByUserId:     e.GrantedByUserID,
		GrantedByEmail:      e.GrantedByEmail,
		GrantedAt:           timestamppb.New(e.GrantedAt.Truncate(1_000_000_000)),
	}
}
