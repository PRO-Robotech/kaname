// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package user

import (
	"context"
	"errors"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	repouser "github.com/PRO-Robotech/kaname/internal/repo/kaname/user"
)

const membershipProfileType = "membership"
const membershipProfileRelation = "profile_reader"

type GetUserByMembershipUseCase struct {
	repo      Repo
	relations clients.RelationStore
}

func NewGetUserByMembershipUseCase(repo Repo) *GetUserByMembershipUseCase {
	return &GetUserByMembershipUseCase{repo: repo}
}

func (u *GetUserByMembershipUseCase) WithRelationStore(relations clients.RelationStore) *GetUserByMembershipUseCase {
	u.relations = relations
	return u
}

func (u *GetUserByMembershipUseCase) Execute(ctx context.Context, id domain.MembershipID) (*domain.User, error) {
	if err := shared.ValidateMembershipID(string(id)); err != nil {
		return nil, err
	}
	if authzguard.IsAnonymous(ctx) {
		return nil, status.Error(codes.Unauthenticated, "authentication required")
	}
	if u.relations == nil {
		return nil, shared.MapRepoErr(iamerr.ErrUnavailable)
	}
	view, err := shared.OpenResourceRead(ctx, u.repo, u.relations, nil)
	if err != nil {
		return nil, err
	}
	defer view.Close(ctx)
	login, ok, err := authzguard.ResolveReadLogin(ctx, view.OperationSessions())
	if err != nil {
		return nil, shared.MapRepoErr(iamerr.ErrUnavailable)
	}
	if !ok {
		return nil, shared.MembershipProfileNotFound()
	}
	rd, err := view.Repo.Reader(ctx)
	if err != nil {
		return nil, shared.MapRepoErr(iamerr.ErrUnavailable)
	}
	defer func() { _ = rd.Rollback(ctx) }()
	profiles, ok := rd.Users().(repouser.ProfileReader)
	if !ok {
		return nil, shared.MapRepoErr(iamerr.ErrUnavailable)
	}
	owner, err := profiles.MembershipProfileAccount(ctx, id)
	if errors.Is(err, iamerr.ErrNotFound) {
		return nil, shared.MembershipProfileNotFound()
	}
	if err != nil {
		return nil, shared.MapRepoErr(iamerr.ErrUnavailable)
	}
	if !login.Allows(owner) {
		return nil, shared.MembershipProfileNotFound()
	}

	// The entry check can precede a revocation. Repeat it against the snapshot
	// that supplies the profile, even for the subject's own membership.
	allowed, err := view.Relations.Check(ctx, login.Subject, membershipProfileRelation, membershipProfileType+":"+string(id))
	if err != nil {
		return nil, shared.MapRepoErr(iamerr.ErrUnavailable)
	}
	if !allowed {
		return nil, shared.MembershipProfileNotFound()
	}
	row, err := profiles.ProfileByMembershipID(ctx, id)
	if errors.Is(err, iamerr.ErrNotFound) {
		return nil, shared.MembershipProfileNotFound()
	}
	if err != nil {
		return nil, shared.MapRepoErr(iamerr.ErrUnavailable)
	}
	profile := membershipProfile(row)
	return &profile, nil
}

// The account-scoped point and list surfaces expose the same identity fields.
func membershipProfile(u domain.User) domain.User {
	return domain.User{
		ID:           u.ID,
		Email:        u.Email,
		DisplayName:  u.DisplayName,
		InviteStatus: u.InviteStatus,
		CreatedAt:    u.CreatedAt,
	}
}
