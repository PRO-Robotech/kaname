// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package internal_operations

// handler.go — thin gRPC transport for InternalOperationsService.
//
// Запрет #6: registered ONLY on the internal listener (:9091), never on the
// external TLS endpoint. Business logic (admin gate + filter) lives in the
// use-case; the handler only parses the request and formats the response.

import (
	"context"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
)

// Handler implements iamv1.InternalOperationsServiceServer.
type Handler struct {
	iamv1.UnimplementedInternalOperationsServiceServer

	list *ListIamOperationsUseCase
}

// NewHandler assembles the Handler. Composition root: cmd/kaname/wiring.go.
func NewHandler(list *ListIamOperationsUseCase) *Handler {
	return &Handler{list: list}
}

// ListIamOperations — cluster-wide admin feed (optional account_id filter).
func (h *Handler) ListIamOperations(ctx context.Context, req *iamv1.ListIamOperationsRequest) (*iamv1.ListIamOperationsResponse, error) {
	// The internal listener authenticates trusted forwarding but does not
	// install the public session interceptor. Apply its same verification
	// here so the feed can confirm a live login on primary.
	ops, next, err := h.list.Execute(edgecredential.From(ctx), req.GetAccountId(), req.GetPageSize(), req.GetPageToken())
	if err != nil {
		return nil, err
	}
	out := make([]*operationpb.Operation, 0, len(ops))
	for i := range ops {
		out = append(out, shared.HistoryOperationToProto(&ops[i]))
	}
	return &iamv1.ListIamOperationsResponse{Operations: out, NextPageToken: next}, nil
}
