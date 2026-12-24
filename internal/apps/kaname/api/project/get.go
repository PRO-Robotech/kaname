// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package project

// get.go — GetProjectUseCase. Sync read.

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
)

type GetProjectUseCase struct {
	repo Repo
	// relations — FGA relation-Check port resolving the caller's v_get grant on
	// project:<id> (Design B). nil → fail-closed; production wires it via
	// WithRelationStore.
	relations clients.RelationStore
}

func NewGetProjectUseCase(r Repo) *GetProjectUseCase {
	return &GetProjectUseCase{repo: r}
}

// WithRelationStore wires the FGA client authorizing the read via the
// verb-bearing `v_get` relation on project:<id> (+ cluster-admin short-circuit).
// Mirrors ListProjectsUseCase. Without it a non-cluster-admin Get fails closed.
func (u *GetProjectUseCase) WithRelationStore(relations clients.RelationStore) *GetProjectUseCase {
	u.relations = relations
	return u
}

// Execute — sync read.
//
// Authz (Design B, D-6/D-9): the caller must hold `v_get` on project:<id> OR be
// a cluster-admin. Otherwise (incl. anonymous) → NotFound (hide existence).
// Replaces the prior authenticated-pass-through guard, which exposed every
// project's metadata to any authenticated caller.
func (u *GetProjectUseCase) Execute(ctx context.Context, id domain.ProjectID) (domain.Project, error) {
	if err := shared.ValidateResourceID(string(id), domain.PrefixProject, "project"); err != nil {
		return domain.Project{}, err
	}
	view, err := shared.OpenResourceRead(ctx, u.repo, u.relations, nil)
	if err != nil {
		return domain.Project{}, err
	}
	defer view.Close(ctx)

	rd, err := view.Repo.Reader(ctx)
	if err != nil {
		return domain.Project{}, shared.MapRepoErr(err)
	}
	defer func() { _ = rd.Rollback(ctx) }()

	p, err := rd.Projects().Get(ctx, id)
	if err != nil {
		return domain.Project{}, shared.MapRepoErr(err)
	}
	login, ok, err := resolveProjectRead(ctx, view)
	if err != nil {
		return domain.Project{}, err
	}
	if !ok || !login.allows(p.AccountID) {
		return domain.Project{}, shared.MapRepoErr(iamerr.Wrapf(iamerr.ErrNotFound, "Project %s not found", id))
	}
	allowed, azErr := authzguard.AllowsVGet(ctx, view.Relations, "project", string(id))
	if azErr != nil {
		// The read gate could not be evaluated. Not a denial, and above all not
		// "does not exist" — say so, and let the client retry.
		return domain.Project{}, shared.MapRepoErr(iamerr.ErrUnavailable)
	}
	if !allowed {
		return domain.Project{}, shared.MapRepoErr(iamerr.Wrapf(iamerr.ErrNotFound, "Project %s not found", id))
	}
	return p, nil
}
