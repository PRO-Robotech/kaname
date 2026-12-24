// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package access_binding

// get.go — GetAccessBindingUseCase. Sync read.

import (
	"context"
	stderrors "errors"
	"log/slog"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
)

type GetAccessBindingUseCase struct {
	repo      Repo
	relations clients.RelationStore
	// queries — FGA ListObjects-порт для D-6 label-grant Get-видимости (v_get/v_list
	// на iam_access_binding). nil → только self/granted-floor (back-compat).
	queries clients.RelationQueries
	logger  *slog.Logger
}

func NewGetAccessBindingUseCase(r Repo) *GetAccessBindingUseCase {
	return &GetAccessBindingUseCase{repo: r}
}

// WithRelationStore wires the FGA client so the resource-scope grant-authority check
// (requireGrantAuthority) can resolve delegated admins — notably cluster-scope
// bindings, whose authority is `system_admin@cluster` in FGA (no DB owner).
func (u *GetAccessBindingUseCase) WithRelationStore(relations clients.RelationStore, logger *slog.Logger) *GetAccessBindingUseCase {
	u.relations = relations
	u.logger = logger
	return u
}

// WithRelationQueries wires the FGA ListObjects port so a label-selector grant
// (viewer ∪ v_list on iam_access_binding) lets its grantee Get the labeled binding —
// the D-6 additive path, consistent with the gateway already Checking v_get on AB.Get.
// nil → self/granted-floor only.
func (u *GetAccessBindingUseCase) WithRelationQueries(q clients.RelationQueries) *GetAccessBindingUseCase {
	u.queries = q
	return u
}

func (u *GetAccessBindingUseCase) Execute(ctx context.Context, id domain.AccessBindingID) (domain.AccessBinding, error) {
	if err := shared.ValidateResourceID(string(id), domain.PrefixAccessBinding, "access binding"); err != nil {
		return domain.AccessBinding{}, err
	}
	// Direct use-case callers also require an authenticated principal.
	if err := authzguard.RequireAuthenticated(ctx); err != nil {
		return domain.AccessBinding{}, err
	}
	view, err := shared.OpenResourceRead(ctx, u.repo, u.relations, u.queries)
	if err != nil {
		return domain.AccessBinding{}, err
	}
	defer view.Close(ctx)

	login, verified, err := authzguard.ResolveReadLogin(ctx, view.OperationSessions())
	if err != nil {
		return domain.AccessBinding{}, shared.MapRepoErr(err)
	}
	if !verified {
		return domain.AccessBinding{}, authzguard.PermissionDenied()
	}

	rd, err := view.Repo.Reader(ctx)
	if err != nil {
		return domain.AccessBinding{}, shared.MapRepoErr(err)
	}
	defer func() { _ = rd.Rollback(ctx) }()
	got, err := rd.AccessBindings().Get(ctx, id)
	if err != nil {
		if stderrors.Is(err, iamerr.ErrNotFound) {
			// When an AB does not exist we return PermissionDenied, not
			// NotFound. This prevents existence-leakage (garbage-id probe cannot
			// distinguish "doesn't exist" from "exists but you lack access").
			// The authz-deny test `garbage-perresource` relies on 403 for all
			// subjects including authenticated non-owners.
			return domain.AccessBinding{}, authzguard.PermissionDenied()
		}
		// Всякий ИНОЙ отказ чтения — не скрытие существования, а преходящая беда
		// (таймаут оператора, сброс соединения). Отказ в правах ТЕРМИНАЛЕН: он
		// говорит, что повтор бессмыслен, потому что решение зависит от тройки
		// (субъект, отношение, объект) и одинаковый повтор не меняет ни одной.
		// Временный отказ о правах не говорит ничего — тот же вопрос мгновением
		// позже получает ответ. Схлопнув их, чтение выдаёт терминальный вердикт на
		// преходящую беду, и вызывающий, классифицирующий ответы соседа по полосе
		// (дренаж, реконсайлер, клиент соседа), пометит намерение окончательно
		// провалившимся. Паритет с правкой и удалением, где та же развилка стоит с
		// раунда r5; асимметрия трёх глаголов снята задачей kacho#2577.
		return domain.AccessBinding{}, shared.MapRepoErr(err)
	}
	if err := requireBindingReadScope(ctx, rd, login, got); err != nil {
		return domain.AccessBinding{}, err
	}
	// RBAC rules-model 2026: AccessBinding no longer carries
	// a resource-scoped target dimension (the "what object" decision lives on
	// role.rules now), so there is no per-binding target/selector to project here.
	// Набор субъектов читается на ТОЙ ЖЕ читающей транзакции (до того, как
	// фильтр области может её отпустить), чтобы ответ заполнил и subjects[]
	// (весь набор), и унаследованную одиночную пару (= subjects[0]). У
	// сохранённой выдачи набор непуст — это держит база
	// (`access_bindings_carry_a_subject`, kaname#902).
	subs, serr := rd.AccessBindings().ListSubjects(ctx, id)
	if serr != nil {
		return domain.AccessBinding{}, shared.MapRepoErr(serr)
	}
	got.Subjects = subs
	// Materialization observable — on the SAME reader-tx (before the scope-filter
	// may release it), same reason as the subjects load. Answers "has the access I
	// just granted gone live, and when" WITHOUT a server-side barrier: Get is the
	// natural poll target for the bounded client retry that already runs against
	// the transient 403 of the eventually-consistent window (ban #9 forbids gating
	// Operation.done on it). Zero ⇒ no ACTIVE per-object member yet.
	matAt, merr := rd.AccessBindings().ListMaterializedAtForBindings(ctx, []domain.AccessBindingID{id})
	if merr != nil {
		return domain.AccessBinding{}, shared.MapRepoErr(merr)
	}
	got.MaterializedAt = matAt[id]
	// Scope-filter: AB visible только если principal является:
	//   - subject (granted to self), OR
	//   - holder of grant-authority on the binding's scope (resource owner OR
	//     delegated FGA admin). requireGrantAuthority uniformly covers
	//     account / project (DB owner + FGA admin) AND cluster (FGA
	//     `system_admin@cluster` — no DB owner). Bug B follow-on: the previous
	//     ad-hoc account/project-only owner switch denied cluster-scope
	//     bindings to the bootstrap cluster-admin (newman get-cluster-binding).
	if callerIsSubjectOf(ctx, got) {
		return got, nil
	}
	// Release the read-TX before the authority check — requireGrantAuthority
	// opens its own Reader; holding two concurrently on the same fake/real
	// pool is unnecessary.
	_ = rd.Rollback(ctx)
	if err := requireGrantAuthority(ctx, view.Repo, view.Relations, string(got.ResourceType), got.ResourceID); err == nil {
		return got, nil
	}
	// D-6 additive path: a label-selector grant materializes viewer/v_list on the
	// binding-object itself (iam_access_binding:<id>). Its grantee may Get the labeled
	// binding even without scope grant-authority — consistent with the gateway's v_get
	// Check on AB.Get. Fail-closed: FGA error → UNAVAILABLE. Resolver unwired → deny.
	//
	// The question is asked DIRECTLY on this one object. It used to be answered by
	// membership in an enumeration of every visible binding, which the external
	// relations engine capped server-side at 1000 with no continuation token — past that
	// population a caller's OWN granted binding fell outside the prefix and this Get
	// returned 403 forever (internal/authzfilter package doc).
	visible, verr := bindingVisibleToCaller(ctx, view.Queries, string(got.ID))
	if verr != nil {
		return domain.AccessBinding{}, verr
	}
	if visible {
		return got, nil
	}
	return domain.AccessBinding{}, authzguard.PermissionDenied()
}

// The binding's grant anchor determines its account. Its role and recipients
// have independent scopes. Project ownership is read on the binding snapshot.
func requireBindingReadScope(ctx context.Context, rd Reader, login authzguard.ReadLogin, binding domain.AccessBinding) error {
	if login.Account == "" {
		return nil
	}
	switch {
	case binding.Scope == domain.ScopeAccount && binding.ResourceType == "account":
		if login.Allows(domain.AccountID(binding.ResourceID)) {
			return nil
		}
	case binding.Scope == domain.ScopeProject && binding.ResourceType == "project" && binding.ResourceID != "":
		project, err := rd.Projects().Get(ctx, domain.ProjectID(binding.ResourceID))
		if err != nil && !stderrors.Is(err, iamerr.ErrNotFound) {
			return shared.MapRepoErr(err)
		}
		if err == nil && login.Allows(project.AccountID) {
			return nil
		}
	}
	return authzguard.PermissionDenied()
}
