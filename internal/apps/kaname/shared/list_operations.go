// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package shared provides the seven operation lists and the common
// classification of failures for resource and administrative feeds.
package shared

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// OperationListTargets is the closed set of resource lists whose
// ordinary view consumes a role grant. Return a fresh mapping to callers.
func OperationListTargets() map[string]string {
	return map[string]string{
		iamv1.AccountService_ListOperations_FullMethodName:        "iam.account",
		iamv1.ProjectService_ListOperations_FullMethodName:        "iam.project",
		iamv1.ServiceAccountService_ListOperations_FullMethodName: "iam.serviceAccount",
		iamv1.UserService_ListOperations_FullMethodName:           "iam.user",
		iamv1.AccessBindingService_ListOperations_FullMethodName:  "iam.accessBinding",
		iamv1.GroupService_ListOperations_FullMethodName:          "iam.group",
		iamv1.RoleService_ListOperations_FullMethodName:           "iam.role",
	}
}

// OperationListChecker binds the authority to the current page. A plain
// pool-backed checker cannot satisfy this interface.
type OperationListChecker interface {
	OperationListRelations(kaname.ResourceSnapshot) clients.RelationStore
}

type OperationListOnSnapshot struct{}

func (OperationListOnSnapshot) OperationListRelations(snapshot kaname.ResourceSnapshot) clients.RelationStore {
	return snapshot
}

// ResourceOperations reads a server-selected type. It may never turn the
// untrusted string of an ID into an object type or an access decision.
type ResourceOperations interface {
	ResourceOperationsPage(context.Context, OperationListChecker, domain.ResourceRef, bool, int64, string) ([]operations.Operation, string, error)
}

type ListOperationsUseCase struct {
	opsRepo    operations.Repo
	objectType string
	checker    OperationListChecker
}

func NewResourceOperationsUseCase(ops operations.Repo, kind string, checker OperationListChecker) *ListOperationsUseCase {
	return &ListOperationsUseCase{opsRepo: ops, objectType: kind, checker: checker}
}

// NewListOperationsUseCase wires the use-case to the operations repo.
func NewListOperationsUseCase(opsRepo operations.Repo) *ListOperationsUseCase {
	return &ListOperationsUseCase{opsRepo: opsRepo}
}

// Execute returns the resource's operations (cursor-paginated) and the
// next_page_token. Failures are classified by MapOperationsListErr.
func (u *ListOperationsUseCase) Execute(ctx context.Context, resourceID string, pageSize int64, pageToken string) ([]operations.Operation, string, error) {
	return ScopedOperationPage(ctx, u, resourceID, false, pageSize, pageToken)
}

func (u *ListOperationsUseCase) ownPage(ctx context.Context, resourceID string, pageSize int64, pageToken string) ([]operations.Operation, string, error) {
	ops, next, err := operations.ListForCaller(ctx, u.opsRepo, operations.ListFilter{
		ResourceID: resourceID,
		PageSize:   pageSize,
		PageToken:  pageToken,
	})
	if err != nil {
		return nil, "", MapOperationsListErr(err)
	}
	return ops, next, nil
}

// ScopedOperationPage selects an authorized view, never an unfiltered repository listing.
// The service uses a resource-specific port. Legacy author-only adapters cannot opt in
// to the observer view.
func ScopedOperationPage(ctx context.Context, u *ListOperationsUseCase, resourceID string, allAuthors bool, pageSize int64, pageToken string) ([]operations.Operation, string, error) {
	if u == nil {
		return nil, "", status.Error(codes.Unavailable, "operation authority unavailable")
	}
	r, ok := u.opsRepo.(ResourceOperations)
	if !ok && u.objectType == "" && !allAuthors {
		return u.ownPage(ctx, resourceID, pageSize, pageToken)
	}
	if !ok || u.objectType == "" {
		return nil, "", status.Error(codes.Unavailable, "operation authority unavailable")
	}
	return r.ResourceOperationsPage(ctx, u.checker, domain.ResourceRef{Type: u.objectType, ID: resourceID}, allAuthors, pageSize, pageToken)
}

// MapOperationsListErr classifies a failure of operations.Repo.List by WHAT THE
// STORE ANSWERED, never by what the caller happened to send.
//
// The operations repo validates the caller's page format itself and reports it
// as a gRPC InvalidArgument naming the field — a page_token it could not decode,
// a page_size outside [0..1000] (corevalidate.PageSize). That classification is
// authoritative and passes through unchanged, field violations included.
// A refusal of the current login scope stays a generic denial.
// Everything else the repo returns is a store failure and gets the fixed
// INTERNAL text (never the pgx/SQL text).
//
// The shape this replaces keyed on "was a page_token supplied", which is not a
// fact about the failure at all. It mislabelled in both directions: a database
// that was down was reported as a malformed cursor — sending the operator to fix
// a client that was fine — and a page_size out of range on the FIRST page (no
// token yet) was reported as an internal fault, filing a caller's mistake as an
// outage. Both are now decided by the store's own answer.
func MapOperationsListErr(err error) error {
	if err == nil {
		return nil
	}
	if st, ok := status.FromError(err); ok && st.Code() == codes.InvalidArgument {
		return err
	}
	if status.Code(err) == codes.PermissionDenied {
		return status.Error(codes.PermissionDenied, "permission denied")
	}
	return status.Error(codes.Internal, "list operations failed")
}
