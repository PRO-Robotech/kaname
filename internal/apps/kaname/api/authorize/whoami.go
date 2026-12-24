// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// whoami.go — WhoAmIUseCase: aggregate caller identity + permission
// snapshot for `AuthorizeService.WhoAmI` (GET /iam/v1/me).
//
// The public reader pins the login, identity, cluster checks, membership
// sources and all pages of role bindings to one primary snapshot.
// The result is a bootstrap projection, not per-RPC authority.
package authorize

import (
	"context"
	"slices"
	"sort"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/corelib/operations"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	repoab "github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
)

// WhoAmICheckerForAuthz — minimal FGA port-iface for WhoAmI's two cluster
// Check calls (system_admin, viewer). Narrower than the full
// service.Authorizer so unit tests can mock just two methods.
type WhoAmICheckerForAuthz interface {
	CheckWithContext(ctx context.Context, subject, relation, object string, condCtx map[string]any) (bool, error)
}

// WhoAmIUseCase — aggregate identity + permission snapshot.
type WhoAmIUseCase struct {
	repo      kanamerepo.Repository
	relations WhoAmICheckerForAuthz // nil → cluster_admin / cluster_viewer always false
}

// NewWhoAmIUseCase — builder.
func NewWhoAmIUseCase(r kanamerepo.Repository, relations WhoAmICheckerForAuthz) *WhoAmIUseCase {
	return &WhoAmIUseCase{repo: r, relations: relations}
}

// WhoAmIAccountMembership — per-account membership snapshot returned by
// WhoAmI; coarse role tags derived from ACTIVE AccessBindings on the
// account object. Mirrors iamv1.AccountMembership (handler layer marshals).
type WhoAmIAccountMembership struct {
	AccountID   domain.AccountID
	AccountName string
	Roles       []string // coarse: owner | admin | editor | viewer
}

// WhoAmIResult — output.
type WhoAmIResult struct {
	Subject       string // "user:<id>" / "service_account:<id>"
	UserID        domain.UserID
	Email         string
	DisplayName   string
	SystemAdmin   bool
	ClusterViewer bool
	Accounts      []WhoAmIAccountMembership
	CheckedAt     time.Time
}

// Execute — see package doc.
func (u *WhoAmIUseCase) Execute(ctx context.Context) (*WhoAmIResult, error) {
	if u.repo == nil {
		return nil, status.Error(codes.Unavailable, "iam repo not wired")
	}
	if authzguard.IsAnonymous(ctx) {
		// Anonymous → Unauthenticated (NOT PermissionDenied). The catalog
		// marks WhoAmI as <exempt>, so the gateway passes anonymous
		// through; the handler is the authoritative gate.
		return nil, status.Error(codes.Unauthenticated, "authentication required")
	}
	rd, err := u.repo.Reader(ctx)
	if err != nil {
		return nil, shared.MapRepoErr(err)
	}
	defer func() { _ = rd.Rollback(ctx) }()
	sessions, _ := rd.(authzguard.OperationSessions)
	login, ok, err := authzguard.ResolveReadLogin(ctx, sessions)
	if err != nil {
		return nil, shared.MapRepoErr(err)
	}
	if !ok {
		// Primary can observe revocation before the presentation cache.
		// Both checks must give the same public refusal.
		if callerorigin.IsPresentedCredential(ctx) {
			return nil, status.Error(codes.Unauthenticated, presentedcred.RefusalMessage)
		}
		return nil, status.Error(codes.Unauthenticated, "authentication required")
	}
	p := operations.PrincipalFromContext(ctx)
	now := time.Now().UTC().Truncate(time.Second)
	res := &WhoAmIResult{
		Subject:   login.Subject,
		CheckedAt: now,
	}

	// Complete all required reads before querying optional cluster hints.
	// A failed SQL statement can abort the rest of the snapshot.
	switch p.Type {
	case "user":
		res.UserID = domain.UserID(p.ID)
		if err := fillUserIdentity(ctx, rd, res); err != nil {
			return nil, err
		}
		res.Accounts, err = collectAccounts(ctx, rd, res.UserID, login.Account)
		if err != nil {
			return nil, err
		}
	case "service_account":
		// A forwarded display name may predate a suspension.
		identity, err := rd.ServiceAccounts().LookupIdentity(ctx, domain.ServiceAccountID(p.ID))
		if err != nil {
			return nil, shared.MapRepoErr(err)
		}
		res.DisplayName = string(identity.Name)
	}

	// A scoped login may still read the public cluster catalog. It cannot
	// advertise a cluster-wide override to the UI.
	if checker := u.relations; checker != nil {
		if snap, ok := rd.(kanamerepo.ResourceSnapshot); ok {
			checker = snap
		}
		object := "cluster:" + domain.ClusterSingletonID
		// Missing hints leave the flags false, preserving the bootstrap contract.
		if login.Account == "" {
			if allowed, err := checker.CheckWithContext(ctx, res.Subject, "system_admin", object, nil); err == nil {
				res.SystemAdmin = allowed
			}
		}
		if allowed, err := checker.CheckWithContext(ctx, res.Subject, "viewer", object, nil); err == nil {
			res.ClusterViewer = allowed
		}
	}

	return res, nil
}

// fillUserIdentity reads the user's email + display_name. The user row may
// be missing during a brief window after first-login (PENDING → ACTIVE
// race); WhoAmI must still return the principal identity from the auth
// context, with empty email/display_name. ErrNotFound is therefore
// tolerated, never propagated as Internal.
func fillUserIdentity(ctx context.Context, rd kanamerepo.Reader, res *WhoAmIResult) error {
	user, err := rd.Users().Get(ctx, res.UserID)
	if err != nil {
		// Best-effort: a missing row is acceptable (auth-context
		// still identifies the principal); transport errors propagate.
		if mapped := shared.MapRepoErr(err); status.Code(mapped) == codes.NotFound {
			return nil
		}
		return shared.MapRepoErr(err)
	}
	res.Email = string(user.Email)
	res.DisplayName = string(user.DisplayName)
	return nil
}

// collectAccounts enumerates account-memberships for the user and labels
// each with coarse role tags. Always returns a non-nil slice (possibly
// length-0).
func collectAccounts(ctx context.Context, rd kanamerepo.Reader, userID domain.UserID, account domain.AccountID) ([]WhoAmIAccountMembership, error) {
	accountIDs, err := rd.Users().ListAccountsForUser(ctx, userID)
	if err != nil {
		return nil, shared.MapRepoErr(err)
	}
	if account != "" {
		if !slices.Contains(accountIDs, account) {
			return []WhoAmIAccountMembership{}, nil
		}
		accountIDs = []domain.AccountID{account}
	}
	if len(accountIDs) == 0 {
		return []WhoAmIAccountMembership{}, nil
	}

	// Constrain the query before LIMIT. One user can have more than a page
	// of bindings. Only account targets from this projection need role tags.
	rolesByAccount := make(map[domain.AccountID]map[string]struct{}, len(accountIDs))
	grants := make(map[domain.AccountID]map[domain.RoleID]struct{}, len(accountIDs))
	for _, id := range accountIDs {
		grants[id] = make(map[domain.RoleID]struct{})
	}
	boundRoles := make(map[domain.RoleID]struct{})
	page := repoab.PageFilter{PageSize: 1000, AccountTargets: accountIDs}
	for {
		bindings, next, err := rd.AccessBindings().ListBySubject(ctx, domain.SubjectTypeUser, domain.SubjectID(userID), page)
		if err != nil {
			return nil, shared.MapRepoErr(err)
		}
		for _, b := range bindings {
			ids, visible := grants[domain.AccountID(b.ResourceID)]
			if !visible || b.Status != domain.AccessBindingStatusActive || b.ResourceType != "account" {
				continue
			}
			ids[b.RoleID] = struct{}{}
			boundRoles[b.RoleID] = struct{}{}
		}
		if next == "" {
			break
		}
		if next == page.PageToken || len(bindings) == 0 {
			return nil, shared.MapRepoErr(iamerr.ErrUnavailable)
		}
		page.PageToken = next
	}
	tagByRole, err := roleTags(ctx, rd, boundRoles)
	if err != nil {
		return nil, err
	}
	for id, roles := range grants {
		tags := make(map[string]struct{}, len(roles))
		for role := range roles {
			tags[tagByRole[role]] = struct{}{}
		}
		rolesByAccount[id] = tags
	}

	out := make([]WhoAmIAccountMembership, 0, len(accountIDs))
	for _, aid := range accountIDs {
		acc, err := rd.Accounts().Get(ctx, aid)
		if err != nil {
			// Skip accounts that disappeared mid-query; dangling-ref
			// graceful per the cross-service ref convention, applied
			// here within-service for missing rows that may be an
			// in-flight DELETE.
			if status.Code(shared.MapRepoErr(err)) == codes.NotFound {
				continue
			}
			return nil, shared.MapRepoErr(err)
		}
		mem := WhoAmIAccountMembership{
			AccountID:   acc.ID,
			AccountName: string(acc.Name),
		}
		// owner-implicit: caller is accounts.owner_user_id → tag "owner"
		// even when there is no explicit AccessBinding row.
		if string(acc.OwnerUserID) == string(userID) {
			rolesByAccount[aid][roleTagOwner] = struct{}{}
		}
		if bucket := rolesByAccount[aid]; len(bucket) > 0 {
			tags := make([]string, 0, len(bucket))
			for t := range bucket {
				tags = append(tags, t)
			}
			sort.Strings(tags)
			mem.Roles = tags
		}
		out = append(out, mem)
	}
	// Stable order so UI lists don't shuffle between calls.
	sort.Slice(out, func(i, j int) bool {
		return string(out[i].AccountID) < string(out[j].AccountID)
	})
	return out, nil
}

// Словарь грубых тегов роли — тот самый, что объявлен полем
// `AccountMembership.roles` публичного контракта. Второго написания у этих
// значений нет: словарь назван здесь один раз и читается отсюда.
const (
	roleTagOwner  = "owner"
	roleTagAdmin  = "admin"
	roleTagEditor = "editor"
	roleTagViewer = "viewer"
)

// roleTags — грубый тег каждой РАЗЛИЧНОЙ роли, выданной привязками уровня
// аккаунта.
//
// Тег берётся у ИМЕНИ роли, а не у её идентификатора. Идентификатор роли есть
// `rol` плюс производный суффикс (`domain.SystemRoleID`) и тега не несёт **by
// construction**: сегмента, отделённого точкой, в нём нет ни у одной роли —
// ни у посевной, ни у заведённой арендатором. Имя же точку несёт
// (`iam.account.admin`) и остаётся единственным источником, из которого тег
// выводим.
//
// Роли, которой в каталоге нет, тег не сочиняется: она и есть «неопознанная»
// и получает наименьшую привилегию — то же, что объявляет контракт про
// нераспознанную роль. Отказ ЧТЕНИЯ каталога от этого отделён: он едет
// вызывающему ошибкой, а не тихим `viewer`.
func roleTags(ctx context.Context, rd kanamerepo.Reader, ids map[domain.RoleID]struct{}) (map[domain.RoleID]string, error) {
	out := make(map[domain.RoleID]string, len(ids))
	for id := range ids {
		r, err := rd.Roles().Get(ctx, id)
		if err != nil {
			if status.Code(shared.MapRepoErr(err)) == codes.NotFound {
				out[id] = roleTagViewer
				continue
			}
			return nil, shared.MapRepoErr(err)
		}
		out[id] = classifyRoleName(r.Name)
	}
	return out, nil
}

// classifyRoleName отображает ИМЯ роли в общую метку (owner / admin /
// editor / viewer): последний сегмент имени после точки, с переходом
// к `viewer` (минимальным привилегиям) для всего нераспознанного.
func classifyRoleName(name domain.RoleName) string {
	v := strings.ToLower(string(name))
	if i := strings.LastIndexByte(v, '.'); i >= 0 {
		v = v[i+1:]
	}
	switch v {
	case "admin":
		return roleTagAdmin
	case "edit", "editor":
		return roleTagEditor
	case "view", "viewer":
		return roleTagViewer
	case "owner":
		return roleTagOwner
	}
	return roleTagViewer
}
