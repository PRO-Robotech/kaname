// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package internal_iam

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func (h *Handler) WithModuleRegistrationReader(reader kaname.ModuleRegistrationReader) *Handler {
	h.moduleRegistrations = reader
	return h
}

func requireRegistrationWriter(peer moduleidentity.Identity, ok bool) (moduleidentity.Identity, error) {
	if !ok || peer.Profile != moduleidentity.ProfileModuleWriter || peer.Issuer == "" {
		return moduleidentity.Identity{}, status.Error(codes.PermissionDenied, "permission denied")
	}
	return peer, nil
}

func (h *Handler) ListModuleRegistrations(ctx context.Context, req *iamv1.ListModuleRegistrationsRequest) (*iamv1.ListModuleRegistrationsResponse, error) {
	peer, err := requireRegistrationWriter(h.readCallerModule(ctx))
	if err != nil {
		return nil, err
	}
	project := req.GetProjectId()
	if _, ok := kaname.NewRegistrationTarget("project", project); !ok {
		return nil, status.Error(codes.InvalidArgument, "invalid project_id")
	}
	size := req.GetPageSize()
	if size < 0 || size > kaname.MaxRegistrationPage {
		return nil, status.Error(codes.InvalidArgument, "invalid page_size")
	}
	if size == 0 {
		size = 50
	}
	q := kaname.RegistrationListQuery{Service: peer.Service, Module: peer.CatalogModule, ProjectID: project, Limit: int(size)}
	if token := req.GetPageToken(); token != "" && !readRegistrationCursor(&q, token) {
		return nil, status.Error(codes.InvalidArgument, "invalid page_token")
	}
	if h.moduleRegistrations == nil {
		return nil, status.Error(codes.Unavailable, "registrations unavailable")
	}
	page, err := h.moduleRegistrations.ListModuleRegistrations(ctx, q)
	switch {
	case errors.Is(err, iamerr.ErrPermissionDenied):
		return nil, status.Error(codes.PermissionDenied, "permission denied")
	case err != nil:
		if h.logger != nil {
			h.logger.WarnContext(ctx, "module registrations unavailable", shared.TraceAttr(req.GetTraceId()))
		}
		return nil, status.Error(codes.Unavailable, "registrations unavailable")
	case q.AfterAccount != "" && page.AccountID != q.AfterAccount:
		return nil, status.Error(codes.InvalidArgument, "invalid page_token")
	case page.AccountID == "" || len(page.Items) > q.Limit || (page.More && len(page.Items) != q.Limit):
		return nil, status.Error(codes.Unavailable, "registrations unavailable")
	}
	out := &iamv1.ListModuleRegistrationsResponse{}
	for _, item := range page.Items {
		out.Registrations = append(out.Registrations, &iamv1.ModuleRegistration{ObjectType: item.Type, ObjectId: item.ID, ProjectId: project, AccountId: page.AccountID})
	}
	if page.More {
		out.NextPageToken = registrationCursor(q, page.AccountID, page.Items[len(page.Items)-1])
	}
	return out, nil
}

// The token is only a keyset position. The request identity, owner and live
// assignment are resolved independently on every page.
func registrationCursor(q kaname.RegistrationListQuery, account string, last kaname.RegistrationTarget) string {
	data, _ := json.Marshal([6]string{q.Service, q.Module, q.ProjectID, account, last.Type, last.ID})
	return "mr1." + base64.RawURLEncoding.EncodeToString(data)
}
func readRegistrationCursor(q *kaname.RegistrationListQuery, token string) bool {
	body, ok := strings.CutPrefix(token, "mr1.")
	if !ok || len(body) > 16384 {
		return false
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(body)
	var v [6]string
	if err != nil || !utf8.Valid(data) || json.Unmarshal(data, &v) != nil {
		return false
	}
	for _, part := range v {
		if part == "" || strings.ContainsRune(part, 0) {
			return false
		}
	}
	last := kaname.RegistrationTarget{Type: v[4], ID: v[5]}
	if registrationCursor(*q, v[3], last) != token {
		return false
	}
	q.AfterAccount = v[3]
	q.After = last
	return true
}
