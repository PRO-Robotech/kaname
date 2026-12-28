// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package group

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
)

type GetGroupUseCase struct {
	repo Repo
	// relations — FGA relation-Check port resolving the caller's v_get grant on
	// iam_group:<id> (Design B). nil → fail-closed; production wires it via
	// WithRelationStore.
	relations clients.RelationStore
}

func NewGetGroupUseCase(r Repo) *GetGroupUseCase {
	return &GetGroupUseCase{repo: r}
}

// WithRelationStore wires the FGA client authorizing the read via the
// verb-bearing `v_get` relation on iam_group:<id> (+ cluster-admin short-circuit).
// Without it a non-cluster-admin Get fails closed.
func (u *GetGroupUseCase) WithRelationStore(relations clients.RelationStore) *GetGroupUseCase {
	u.relations = relations
	return u
}

// Execute — sync read.
//
// Authz (Design B, D-6/D-9): the caller must hold `v_get` on iam_group:<id> OR be
// a cluster-admin. Otherwise (incl. anonymous) → NotFound (hide existence; no
// enumeration). Replaces the legacy owner-only gate that denied a delegate
// granted `iam.group.get`.
func (u *GetGroupUseCase) Execute(ctx context.Context, id domain.GroupID) (domain.Group, error) {
	if err := shared.ValidateResourceID(string(id), domain.PrefixGroup, "group"); err != nil {
		return domain.Group{}, err
	}
	view, err := shared.OpenResourceRead(ctx, u.repo, u.relations, nil)
	if err != nil {
		return domain.Group{}, err
	}
	defer view.Close(ctx)

	rd, err := view.Repo.Reader(ctx)
	if err != nil {
		return domain.Group{}, shared.MapRepoErr(err)
	}
	defer func() { _ = rd.Rollback(ctx) }()
	g, err := rd.Groups().Get(ctx, id)
	if err != nil {
		return domain.Group{}, shared.MapRepoErr(err)
	}
	login, ok, err := authzguard.ResolveReadLogin(ctx, view.OperationSessions())
	if err != nil {
		return domain.Group{}, shared.MapRepoErr(err)
	}
	if !ok || !login.Allows(g.AccountID) {
		return domain.Group{}, shared.MapRepoErr(iamerr.Wrapf(iamerr.ErrNotFound, "Group %s not found", id))
	}
	allowed, azErr := authzguard.AllowsVGet(ctx, view.Relations, "iam_group", string(id))
	if azErr != nil {
		// The read gate could not be evaluated. Not a denial, and above all not
		// "does not exist" — say so, and let the client retry.
		return domain.Group{}, shared.MapRepoErr(iamerr.ErrUnavailable)
	}
	if !allowed {
		return domain.Group{}, shared.MapRepoErr(iamerr.Wrapf(iamerr.ErrNotFound, "Group %s not found", id))
	}
	return g, nil
}
