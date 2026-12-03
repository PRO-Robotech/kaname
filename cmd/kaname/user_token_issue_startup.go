// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"sync"

	"github.com/PRO-Robotech/corelib/operations"
	usertokens "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user_tokens"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The signed server refuses Issue before enrollment. The physical guard
// also fences previously started ordinary writers once the owner enrolls it.
func (s *services) wireUserTokenIssueAdmission(ctx context.Context, primary *kanamepg.Repository, profile *fullStartupProfile,
	role *kanamepg.RolePolicyWriters, seat *pgxpool.Pool, stagedBundle *granteffect.Bundle) error {
	active, err := primary.UserTokenIssueAdmissionActive(ctx)
	if err != nil {
		return err
	}
	if s == nil || s.userTokensHandler == nil {
		if !active && profile == nil && stagedBundle == nil {
			return nil
		}
		return kaname.ErrSemanticIdentityUnavailable
	}
	guarded := s.userTokensHandler.RequireIssueWriter()
	if !active {
		s.userTokensHandler = guarded
		return nil
	}

	var writer usertokens.IssueWriter
	switch {
	case profile == nil && stagedBundle != nil && seat != nil:
		writer, err = kanamepg.NewStagedUserTokenIssueWriter(ctx, primary, kanamepg.New(seat, nil), stagedBundle)
	case profile == nil || profile.primary == nil || profile.contract == nil:
		return kaname.ErrSemanticIdentityUnavailable
	case profile.publication != nil:
		publication := profile.publication
		if publication.writers == nil || publication.snapshot == nil {
			return kaname.ErrSemanticIdentityUnavailable
		}
		pinned, pinErr := authzsnapshot.WithContext(ctx, publication.snapshot)
		if pinErr != nil {
			return pinErr
		}
		selected := &publishedUserTokenIssueWriter{generations: publication.writers, primary: primary}
		_, err = selected.writerFor(pinned)
		writer = selected
	default:
		tagged, tagErr := primary.WithFullWriterContract(profile.contract)
		if tagErr != nil {
			return tagErr
		}
		if err = role.ValidateFor(tagged, profile.bundle); err != nil {
			return err
		}
		writer, err = kanamepg.NewEnrolledUserTokenIssueWriter(ctx, role, 0, "")
	}
	if err != nil {
		return err
	}
	handler, err := guarded.WithIssueWriter(writer)
	if err != nil {
		return err
	}
	s.userTokensHandler = handler
	return nil
}

// The command receives the request's existing snapshot, including when an
// operations worker executes it later. It never pins a newer generation for
// that request. The database confirms the generation again under its fence.
type publishedUserTokenIssueWriter struct {
	generations *publishedWriterGenerations
	primary     *kanamepg.Repository
	mu          sync.Mutex
	generation  *publishedWriterGeneration
	writer      *kanamepg.UserTokenIssueWriter
}

func (p *publishedUserTokenIssueWriter) writerFor(ctx context.Context) (*kanamepg.UserTokenIssueWriter, error) {
	if _, pinned := authzsnapshot.FromContext(ctx); !pinned || p == nil || p.generations == nil || p.primary == nil {
		return nil, errors.Join(iamerr.ErrUnavailable, authzsnapshot.ErrUnconfirmed)
	}
	pinned, generation, err := p.generations.resolve(ctx)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if generation == p.generation {
		if err := p.generations.store.ConfirmPin(pinned); err != nil {
			return nil, errors.Join(iamerr.ErrUnavailable, err)
		}
		return p.writer, nil
	}
	if p.generation != nil && (generation.snapshot.Revision < p.generation.snapshot.Revision ||
		(generation.snapshot.Revision == p.generation.snapshot.Revision && (generation.snapshot.Digest != p.generation.snapshot.Digest ||
			generation.snapshot.CatalogID != p.generation.snapshot.CatalogID))) {
		return nil, errors.Join(iamerr.ErrUnavailable, authzsnapshot.ErrUnconfirmed)
	}
	tagged, err := p.primary.WithFullWriterContract(generation.contract)
	if err != nil {
		return nil, errors.Join(iamerr.ErrUnavailable, err)
	}
	role, ok := generation.roles.(*kanamepg.RolePolicyWriters)
	if !ok || role.ValidateFor(tagged, generation.bundle) != nil {
		return nil, errors.Join(iamerr.ErrUnavailable, kaname.ErrSemanticIdentityUnavailable)
	}
	writer, err := kanamepg.NewEnrolledUserTokenIssueWriter(pinned, role, generation.snapshot.Revision, generation.snapshot.Digest)
	if err != nil {
		return nil, errors.Join(iamerr.ErrUnavailable, err)
	}
	if err := p.generations.store.ConfirmPin(pinned); err != nil {
		return nil, errors.Join(iamerr.ErrUnavailable, err)
	}
	p.generation, p.writer = generation, writer
	return writer, nil
}

func (p *publishedUserTokenIssueWriter) IssueUserToken(ctx context.Context, actor operations.Principal, row domain.UserOAuthClient) (domain.UserOAuthClient, error) {
	writer, err := p.writerFor(ctx)
	if err != nil {
		return domain.UserOAuthClient{}, err
	}
	return writer.IssueUserToken(ctx, actor, row)
}
