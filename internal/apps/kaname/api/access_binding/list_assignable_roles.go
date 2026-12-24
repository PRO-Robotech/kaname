// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package access_binding

// list_assignable_roles.go — ListAssignableRolesUseCase
// (RPC AccessBindingService.ListAssignableRoles).
//
// Sync read returning the roles VALID for binding on a (resource_type,
// resource_id), each annotated with a server-computed scope_group. The
// validity predicate is the single source of truth domain.IsRoleAssignable
// — encoded in the repo WHERE filter (Reader.ListAssignable) so the
// assignable-set returned here is exactly the set AccessBinding.Create accepts.
//
// Order of sync steps (api-conventions / D-5 / D-6 / D-7), mirroring
// ListByScope + ListSubjectPrivileges:
//  1. resource_type whitelist (account|project|cluster) → InvalidArgument.
//  2. resource_id format ↔ type validation → InvalidArgument (FIRST repo-less
//     statement; cluster singleton guard).
//  3. validate the page format and require an authenticated principal.
//  4. confirm the anchor on the read snapshot, then require grant authority.
//     A missing anchor with a global login surfaces NotFound (D-7).
//  5. repo read filtered by IsRoleAssignable, keyset (created_at,id) paginated.
//  6. map each domain.Role → domain.AssignableRole with ScopeGroupOf.

import (
	"context"
	"errors"
	"log/slog"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/scopedpage"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	reporole "github.com/PRO-Robotech/kaname/internal/repo/kaname/role"
)

const assignablePagePrefix = "abm1."

type ListAssignableRolesUseCase struct {
	repo      Repo
	relations clients.RelationStore
	logger    *slog.Logger
}

func NewListAssignableRolesUseCase(r Repo) *ListAssignableRolesUseCase {
	return &ListAssignableRolesUseCase{repo: r}
}

// WithRelationStore wires the FGA client so the delegated-admin grant-authority
// path (and the cluster-scope authority, which has no DB owner) resolves. When
// unset (nil) the use-case falls back to owner-only authority and denies the
// FGA path — same contract as ListByScope.
func (u *ListAssignableRolesUseCase) WithRelationStore(relations clients.RelationStore, logger *slog.Logger) *ListAssignableRolesUseCase {
	u.relations = relations
	u.logger = logger
	return u
}

func (u *ListAssignableRolesUseCase) Execute(ctx context.Context, resourceType, resourceID string, f reporole.ListFilter) ([]domain.AssignableRole, string, error) {
	// 1+2. resource_type whitelist + resource_id↔type format — FIRST statements
	// (D-6), before any repo touch.
	if err := validateAssignableResource(resourceType, resourceID); err != nil {
		return nil, "", err
	}
	after, err := scopedpage.Parse(assignablePagePrefix, f.PageToken, int64(f.PageSize))
	if err != nil {
		return nil, "", err
	}

	if err := authzguard.RequireAuthenticated(ctx); err != nil {
		return nil, "", err
	}

	view, err := shared.OpenResourceRead(ctx, u.repo, u.relations, nil)
	if err != nil {
		return nil, "", err
	}
	defer view.Close(ctx)

	login, err := legacyLogin(ctx, view)
	if err != nil {
		return nil, "", err
	}
	owner, err := lookupLegacyBindingScopeOwner(ctx, view.Repo, login, domain.ResourceType(resourceType), resourceID)
	if err != nil {
		if login.Account != "" && errors.Is(err, iamerr.ErrNotFound) {
			return nil, "", authzguard.PermissionDenied()
		}
		return nil, "", shared.MapRepoErr(err)
	}
	page, inner, err := legacyPage(ctx, view, login, assignablePagePrefix, owner, []any{resourceType, resourceID}, f.PageToken, after)
	if err != nil {
		return nil, "", err
	}
	f.PageToken = inner

	// Use the same grant authority as Create on the confirmed anchor.
	if err := requireGrantAuthority(ctx, view.Repo, view.Relations, resourceType, resourceID); err != nil {
		return nil, "", err
	}

	// 5. Filtered, keyset-paginated repo read (predicate in SQL — D-2).
	rd, err := view.Repo.Reader(ctx)
	if err != nil {
		return nil, "", shared.MapRepoErr(err)
	}
	defer func() { _ = rd.Rollback(ctx) }()
	roles, next, err := rd.Roles().ListAssignable(ctx, resourceType, resourceID, f)
	if err != nil {
		return nil, "", shared.MapRepoErr(err)
	}
	next, err = page.Wrap(ctx, next)
	if err != nil {
		return nil, "", err
	}

	// 6. Project → AssignableRole with server-computed scope_group (D-4).
	out := make([]domain.AssignableRole, 0, len(roles))
	for _, r := range roles {
		out = append(out, domain.AssignableRole{
			RoleID:      r.ID,
			Name:        r.Name,
			Description: r.Description,
			IsSystem:    r.IsSystem,
			ScopeGroup:  domain.ScopeGroupOf(r),
			CreatedAt:   r.CreatedAt,
		})
	}
	return out, next, nil
}

// validateAssignableResource держит D-6: resource_type ∈ {account, project,
// cluster}, resource_id — в форме своего типа: у account — форма идентификатора
// аккаунта (`shared.ValidateAccountID`, kaname#1052: префикса может не быть),
// у project — префикс prj, у cluster — ровно cluster_root. Все отказы —
// синхронный InvalidArgument.
func validateAssignableResource(resourceType, resourceID string) error {
	switch resourceType {
	case "account":
		return shared.ValidateAccountID(resourceID)
	case "project":
		return shared.ValidateResourceID(resourceID, domain.PrefixProject, "project")
	case "cluster":
		if resourceID != domain.ClusterSingletonID {
			return status.Errorf(codes.InvalidArgument,
				"Illegal argument resource_id (expected %s)", domain.ClusterSingletonID)
		}
		return nil
	default:
		return status.Error(codes.InvalidArgument,
			"Illegal argument resource_type (allowed: account|project|cluster)")
	}
}
