// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package access_binding

// list_by_scope.go — ListByScopeUseCase: the read enumerates the bindings on a
// SCOPE anchor (resource_type/resource_id), not a per-object resource target.

import (
	"context"
	"errors"
	"log/slog"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/scopedpage"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	repoab "github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
)

type ListByScopeUseCase struct {
	repo      Repo
	relations clients.RelationStore
	// queries — FGA ListObjects-порт для D-6 union-floor (viewer ∪ v_list на
	// iam_access_binding). nil → только self/granted-floor (back-compat).
	queries clients.RelationQueries
	logger  *slog.Logger
}

func NewListByScopeUseCase(r Repo) *ListByScopeUseCase {
	return &ListByScopeUseCase{repo: r}
}

// WithRelationStore wires the FGA client for the scope-authority check.
func (u *ListByScopeUseCase) WithRelationStore(relations clients.RelationStore, logger *slog.Logger) *ListByScopeUseCase {
	u.relations = relations
	u.logger = logger
	return u
}

// WithRelationQueries wires the FGA ListObjects port for the D-6 viewer ∪ v_list
// union floor (label-selectable binding visibility). nil → granted-floor only.
func (u *ListByScopeUseCase) WithRelationQueries(q clients.RelationQueries) *ListByScopeUseCase {
	u.queries = q
	return u
}

// Execute — D-6 visibility: a grant-authority on the scope (owner / FGA-admin /
// cluster-admin) enumerates ALL bindings on the scope (the existing granted-floor,
// NOT shrunk). A non-authority caller still sees the bindings on the scope made
// visible to them by a label-selector grant (viewer ∪ v_list on iam_access_binding) —
// the additive union floor, resolved PER-OBJECT over the page (the previous
// ListObjects enumeration was silently capped at 1000 objects of the type in the
// store, which denied a legitimate grantee outright — internal/authzfilter).
// Anonymous → rejected. FGA error → UNAVAILABLE.
func (u *ListByScopeUseCase) Execute(ctx context.Context, resourceType domain.ResourceType, resourceID string, f repoab.PageFilter) ([]domain.AccessBinding, string, error) {
	after, err := scopedpage.Parse(byScopePagePrefix, f.PageToken, int64(f.PageSize))
	if err != nil {
		return nil, "", err
	}
	// Reject anonymous callers — listing bindings on a scope leaks structure.
	if err := authzguard.RequireAuthenticated(ctx); err != nil {
		return nil, "", err
	}
	// granted-floor: owner / FGA-admin / cluster-admin enumerate the FULL scope.
	view, err := shared.OpenResourceRead(ctx, u.repo, u.relations, u.queries)
	if err != nil {
		return nil, "", err
	}
	defer view.Close(ctx)

	login, err := legacyLogin(ctx, view)
	if err != nil {
		return nil, "", err
	}
	owner, err := legacyBindingScopeOwner(ctx, view.Repo, login, resourceType, resourceID)
	if err != nil {
		return nil, "", err
	}
	page, inner, err := legacyPage(ctx, view, login, byScopePagePrefix, owner, []any{resourceType, resourceID}, f.PageToken, after)
	if err != nil {
		return nil, "", err
	}
	f.PageToken = inner
	f.OwnerAccountID = login.Account

	hasAuthority := requireGrantAuthority(ctx, view.Repo, view.Relations, string(resourceType), resourceID) == nil

	rows, next, err := readBindingsWithSubjects(ctx, view.Repo, func(rd Reader) ([]domain.AccessBinding, string, error) {
		return rd.AccessBindings().ListByScope(ctx, resourceType, resourceID, f)
	})
	if err != nil {
		return nil, "", err
	}
	next, err = page.Wrap(ctx, next)
	if err != nil {
		return nil, "", err
	}
	if hasAuthority {
		return rows, next, nil
	}
	// Non-authority caller: surface only the v_list/viewer-visible subset of the
	// PAGE (D-6 union floor), resolved per-object. Fail-closed on FGA error.
	visible, ok, verr := visibleBindingIDsOnPage(ctx, view.Queries, bindingIDs(rows))
	if verr != nil {
		return nil, "", verr
	}
	out := []domain.AccessBinding{}
	if ok {
		out = filterVisibleBindings(rows, visible)
	}
	// Anti-leak deny. The authority precheck that decides it is `hasAuthority`
	// (requireGrantAuthority — owner / FGA scope-admin / cluster-admin), which asks
	// DIRECT per-object Checks and is therefore never truncated. It is combined with
	// "and the scope held nothing visible to you": a caller who is neither an
	// authority nor a grantee must not learn the scope exists, nor receive an empty
	// 200 that distinguishes it from a forbidden one.
	//
	// The second clause is evaluated only when this page is the LAST one
	// (next == ""), i.e. the whole scope has been examined. "Nothing visible ON THIS
	// PAGE" is NOT "no authority at all" — denying a mid-walk page would 403 a
	// legitimate grantee whose bindings simply sort onto a later page. A stranger
	// probing a scope issues an unpaginated first request, which still lands on the
	// deny (a scope smaller than one page has next == "").
	if len(out) == 0 && next == "" {
		return nil, "", authzguard.PermissionDenied()
	}
	return out, next, nil
}

// legacyBindingScopeOwner checks the anchor on the snapshot used to read its bindings.
func legacyBindingScopeOwner(ctx context.Context, repo Repo, login authzguard.ReadLogin, resourceType domain.ResourceType, resourceID string) (domain.AccountID, error) {
	owner, err := lookupLegacyBindingScopeOwner(ctx, repo, login, resourceType, resourceID)
	if errors.Is(err, iamerr.ErrNotFound) {
		return "", authzguard.PermissionDenied()
	}
	return owner, err
}

// lookupLegacyBindingScopeOwner leaves absence for the calling RPC to map.
func lookupLegacyBindingScopeOwner(ctx context.Context, repo Repo, login authzguard.ReadLogin, resourceType domain.ResourceType, resourceID string) (domain.AccountID, error) {
	if resourceType == "cluster" && resourceID == domain.ClusterSingletonID && login.Account == "" {
		return "", nil
	}
	if resourceType != "account" && resourceType != "project" {
		return "", authzguard.PermissionDenied()
	}
	rd, err := repo.Reader(ctx)
	if err != nil {
		return "", shared.MapRepoErr(err)
	}
	defer func() { _ = rd.Rollback(ctx) }()

	var owner domain.AccountID
	if resourceType == "account" {
		account, lookupErr := rd.Accounts().Get(ctx, domain.AccountID(resourceID))
		owner, err = account.ID, lookupErr
	} else {
		project, lookupErr := rd.Projects().Get(ctx, domain.ProjectID(resourceID))
		owner, err = project.AccountID, lookupErr
	}
	if errors.Is(err, iamerr.ErrNotFound) {
		return "", err
	}
	if err != nil {
		return "", shared.MapRepoErr(err)
	}
	if !login.Allows(owner) {
		return "", authzguard.PermissionDenied()
	}
	return owner, nil
}

// filterVisibleBindings keeps only the bindings whose id is in the visible set.
func filterVisibleBindings(rows []domain.AccessBinding, visible map[string]bool) []domain.AccessBinding {
	out := rows[:0]
	for _, b := range rows {
		if visible[string(b.ID)] {
			out = append(out, b)
		}
	}
	return out
}
