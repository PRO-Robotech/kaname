// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package access_binding

// list_by_account.go — ListByAccountUseCase.
//
// Admin path: returns every AccessBinding inside an Account's scope (direct
// + project-attached) so an account-admin can audit every subject with any
// access to the account, not only their own grants.
//
// Authorisation (handler-level — catalog declares `admin` relation on
// `account` but we still enforce at the use-case layer in case the gateway
// catalog drifts):
//   - account owner — allowed via authzguard.IsSelf on Account.OwnerUserID.
//   - FGA `admin` on `account:<id>` — allowed via a Check against the rights
//     model (delegated administration; mirrors requireGrantAuthority's Path 2).
//   - everyone else — PermissionDenied.

import (
	"context"
	"log/slog"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/scopedpage"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	repoab "github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
)

type ListByAccountUseCase struct {
	repo      Repo
	relations clients.RelationStore
	// queries — FGA ListObjects-порт для D-6 union-floor (viewer ∪ v_list на
	// iam_access_binding). nil → только account-admin floor (back-compat).
	queries clients.RelationQueries
	logger  *slog.Logger
}

func NewListByAccountUseCase(r Repo) *ListByAccountUseCase {
	return &ListByAccountUseCase{repo: r}
}

// WithRelationStore wires the FGA client for delegated-admin authority check.
// When unset (unit tests / degraded mode) only owner-based access is allowed.
func (u *ListByAccountUseCase) WithRelationStore(relations clients.RelationStore, logger *slog.Logger) *ListByAccountUseCase {
	u.relations = relations
	u.logger = logger
	return u
}

// WithRelationQueries wires the FGA ListObjects port for the D-6 viewer ∪ v_list
// union floor. nil → account-admin floor only.
func (u *ListByAccountUseCase) WithRelationQueries(q clients.RelationQueries) *ListByAccountUseCase {
	u.queries = q
	return u
}

// Execute — D-6 visibility on the account-audit list: an account-admin (owner /
// FGA-admin / cluster-admin) sees EVERY binding in the account (the existing admin
// floor, NOT shrunk). A non-admin caller sees only the bindings made visible by a
// label-selector grant (viewer ∪ v_list on iam_access_binding) — the additive union
// floor, resolved PER-OBJECT over the page rather than by the server-capped
// ListObjects enumeration it replaces (internal/authzfilter). Anonymous → rejected.
// FGA error → UNAVAILABLE.
func (u *ListByAccountUseCase) Execute(
	ctx context.Context,
	accountID string,
	f repoab.AccountPageFilter,
) ([]domain.AccessBinding, string, error) {
	after, err := scopedpage.Parse(byAccountPagePrefix, f.PageToken, int64(f.PageSize))
	if err != nil {
		return nil, "", err
	}
	if err := shared.ValidateAccountID(accountID); err != nil {
		return nil, "", err
	}
	if err := authzguard.RequireAuthenticated(ctx); err != nil {
		return nil, "", err
	}
	view, err := shared.OpenResourceRead(ctx, u.repo, u.relations, u.queries)
	if err != nil {
		return nil, "", err
	}
	defer view.Close(ctx)

	login, err := legacyLogin(ctx, view)
	if err != nil {
		return nil, "", err
	}
	owner, err := legacyBindingScopeOwner(ctx, view.Repo, login, "account", accountID)
	if err != nil {
		return nil, "", err
	}
	page, inner, err := legacyPage(ctx, view, login, byAccountPagePrefix, owner, []any{accountID, f.SubjectTypeFilter, f.IncludeRevoked}, f.PageToken, after)
	if err != nil {
		return nil, "", err
	}
	f.PageToken = inner

	isAdmin := requireGrantAuthority(ctx, view.Repo, view.Relations, "account", accountID) == nil

	// E-34: fill subjects[] on the account-audit list too (shared read skeleton).
	rows, next, err := readBindingsWithSubjects(ctx, view.Repo, func(rd Reader) ([]domain.AccessBinding, string, error) {
		return rd.AccessBindings().ListByAccount(ctx, domain.AccountID(accountID), f)
	})
	if err != nil {
		return nil, "", err
	}
	next, err = page.Wrap(ctx, next)
	if err != nil {
		return nil, "", err
	}
	if isAdmin {
		return rows, next, nil
	}
	visible, ok, verr := visibleBindingIDsOnPage(ctx, view.Queries, bindingIDs(rows))
	if verr != nil {
		return nil, "", verr
	}
	out := []domain.AccessBinding{}
	if ok {
		out = filterVisibleBindings(rows, visible)
	}
	// No admin floor and nothing visible in the WHOLE account (next == "" ⇒ the last
	// page) → existence-leak-safe deny (parity with the prior requireAccountAdmin →
	// PermissionDenied behaviour; a stranger must not learn the account exists nor get
	// an empty 200 distinguishing it). The authority precheck driving this is
	// requireGrantAuthority above — DIRECT per-object Checks, never a truncated
	// enumeration. See list_by_scope.go for why the emptiness clause is gated on the
	// last page rather than on any page.
	if len(out) == 0 && next == "" {
		return nil, "", authzguard.PermissionDenied()
	}
	return out, next, nil
}
