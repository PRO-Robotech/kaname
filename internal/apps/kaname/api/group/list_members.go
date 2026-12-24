// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package group

// list_members.go — ListMembersUseCase.

import (
	"context"

	"github.com/PRO-Robotech/corelib/safeconv"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/scopedpage"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	repogroup "github.com/PRO-Robotech/kaname/internal/repo/kaname/group"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/visibility"
)

const groupMembersPagePrefix = "gm1."

// ListMembersInput — one page of a group's membership.
type ListMembersInput struct {
	GroupID   domain.GroupID
	PageSize  int64
	PageToken string
}

// ListMembersOutput — the page plus the continuation token, empty on the last page.
type ListMembersOutput struct {
	Members       []domain.GroupMember
	NextPageToken string
}

type ListMembersUseCase struct {
	repo Repo
	// relations — the relation-Check port this read re-asks about the group NAMED
	// IN THE REQUEST. See Execute.
	relations authzguard.RelationChecker
}

func NewListMembersUseCase(r Repo) *ListMembersUseCase {
	return &ListMembersUseCase{repo: r}
}

// WithRelationStore wires the relation-Check port. Unwired, the roster is served
// to nobody: a read whose remaining authorization lives one layer up must not
// quietly become a read with none.
func (u *ListMembersUseCase) WithRelationStore(relations authzguard.RelationChecker) *ListMembersUseCase {
	u.relations = relations
	return u
}

// Execute returns one page of the membership.
//
// page_size is validated HERE, before the storage is touched: an out-of-range value
// is a refusal, never a clamp (a clamped page makes the caller believe it received
// everything it asked for), and the refusal must not depend on how far down the
// call the storage happens to check. The adapter keeps its own check as the
// authoritative backstop.
//
// The same snapshot provides the issuing account, the group's owning account,
// the `v_list` verdict and the roster. A denied read uses the group's ordinary
// NotFound response. A decision source error produces Unavailable.
func (u *ListMembersUseCase) Execute(ctx context.Context, in ListMembersInput) (ListMembersOutput, error) {
	if err := shared.ValidateResourceID(string(in.GroupID), domain.PrefixGroup, "group"); err != nil {
		return ListMembersOutput{}, err
	}
	after, err := scopedpage.Parse(groupMembersPagePrefix, in.PageToken, in.PageSize)
	if err != nil {
		return ListMembersOutput{}, err
	}
	if u.relations == nil {
		return ListMembersOutput{}, groupRosterNotFound(in.GroupID)
	}
	view, err := shared.OpenResourceRead(ctx, u.repo, u.relations, nil)
	if err != nil {
		return ListMembersOutput{}, err
	}
	defer view.Close(ctx)

	login, ok, err := authzguard.ResolveReadLogin(ctx, view.OperationSessions())
	if err != nil {
		return ListMembersOutput{}, shared.MapRepoErr(err)
	}
	if !ok {
		return ListMembersOutput{}, groupRosterNotFound(in.GroupID)
	}
	rd, err := view.Repo.Reader(ctx)
	if err != nil {
		return ListMembersOutput{}, shared.MapRepoErr(err)
	}
	defer func() { _ = rd.Rollback(ctx) }()
	groups := rd.Groups()
	g, err := groups.Get(ctx, in.GroupID)
	if err != nil {
		return ListMembersOutput{}, shared.MapRepoErr(err)
	}
	if !login.Allows(g.AccountID) {
		return ListMembersOutput{}, groupRosterNotFound(in.GroupID)
	}
	allowed, azErr := authzguard.AllowsVerb(ctx, view.Relations, "v_list", fgaGroupType, string(in.GroupID))
	if azErr != nil {
		return ListMembersOutput{}, shared.MapRepoErr(iamerr.ErrUnavailable)
	}
	if !allowed {
		return ListMembersOutput{}, groupRosterNotFound(in.GroupID)
	}
	stamp, err := scopedpage.Visibility(ctx, view, g.AccountID, visibility.Scope{}, fgaGroupType)
	if err != nil {
		return ListMembersOutput{}, err
	}
	page := scopedpage.View{
		Prefix: groupMembersPagePrefix, Login: login, Account: g.AccountID, Filter: string(in.GroupID), Visibility: stamp,
	}
	position, err := page.Unwrap(ctx, in.PageToken, after)
	if err != nil {
		return ListMembersOutput{}, err
	}
	out, next, err := groups.ListMembers(ctx, in.GroupID, repogroup.MemberPage{
		PageSize:  int64(shared.EffectiveListPageSize(safeconv.ClampNonNegInt32(in.PageSize))),
		PageToken: position,
	})
	if err != nil {
		return ListMembersOutput{}, shared.MapRepoErr(err)
	}
	next, err = page.Wrap(ctx, next)
	if err != nil {
		return ListMembersOutput{}, err
	}
	return ListMembersOutput{Members: out, NextPageToken: next}, nil
}

func groupRosterNotFound(id domain.GroupID) error {
	return shared.MapRepoErr(iamerr.Wrapf(iamerr.ErrNotFound, "Group %s not found", id))
}
