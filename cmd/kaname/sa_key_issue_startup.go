// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"sync"

	sakeysapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/sa_keys"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5/pgxpool"
)

func (s *services) wireSAKeyIssueAdmission(ctx context.Context, primary *kanamepg.Repository, profile *fullStartupProfile,
	role *kanamepg.RolePolicyWriters, seat *pgxpool.Pool, stagedBundle *granteffect.Bundle) error {
	if s == nil || s.saKeysHandler == nil {
		return kaname.ErrSemanticIdentityUnavailable
	}
	active, err := primary.SAKeyIssueAdmissionActive(ctx)
	if err != nil {
		return err
	}
	var writer sakeysapp.IssueWriter
	switch {
	case !active:
		// Other SAKey verbs remain available before the owner enrolls issuance.
	case profile == nil && stagedBundle != nil && seat != nil:
		writer, err = kanamepg.NewStagedSAKeyIssueWriter(ctx, primary, kanamepg.New(seat, nil), stagedBundle)
	case profile == nil:
		err = kaname.ErrSemanticIdentityUnavailable
	case profile.publication != nil:
		publication := profile.publication
		if publication.writers == nil || publication.snapshot == nil {
			return kaname.ErrSemanticIdentityUnavailable
		}
		selected := &publishedSAKeyIssueWriter{generations: publication.writers}
		pinned, pinErr := authzsnapshot.WithContext(ctx, publication.snapshot)
		if pinErr != nil {
			return pinErr
		}
		_, err = selected.writerFor(pinned)
		writer = selected
	default:
		writer, err = kanamepg.NewEnrolledSAKeyIssueWriter(ctx, role, 0, "")
	}
	if err != nil {
		return err
	}
	s.saKeysHandler.RequireIssueWriter(writer)
	return nil
}

type publishedSAKeyIssueWriter struct {
	generations *publishedWriterGenerations
	mu          sync.Mutex
	generation  *publishedWriterGeneration
	writer      *kanamepg.SAKeyIssueWriter
}

// Selection uses the request pin even in a detached Operation worker.
func (p *publishedSAKeyIssueWriter) writerFor(ctx context.Context) (*kanamepg.SAKeyIssueWriter, error) {
	if _, pinned := authzsnapshot.FromContext(ctx); !pinned || p == nil || p.generations == nil {
		return nil, errors.Join(iamerr.ErrUnavailable, authzsnapshot.ErrUnconfirmed)
	}
	pinned, generation, err := p.generations.resolve(ctx)
	if err != nil {
		return nil, errors.Join(iamerr.ErrUnavailable, err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.generations.store.ConfirmPin(pinned); err != nil {
		return nil, errors.Join(iamerr.ErrUnavailable, err)
	}
	if generation == p.generation {
		return p.writer, nil
	}
	if p.generation != nil && generation.snapshot.Revision <= p.generation.snapshot.Revision {
		return nil, errors.Join(iamerr.ErrUnavailable, authzsnapshot.ErrUnconfirmed)
	}
	role, ok := generation.roles.(*kanamepg.RolePolicyWriters)
	if !ok {
		return nil, errors.Join(iamerr.ErrUnavailable, kaname.ErrSemanticIdentityUnavailable)
	}
	writer, err := kanamepg.NewEnrolledSAKeyIssueWriter(pinned, role, generation.snapshot.Revision, generation.snapshot.Digest)
	if err != nil {
		return nil, errors.Join(iamerr.ErrUnavailable, err)
	}
	if err := p.generations.store.ConfirmPin(pinned); err != nil {
		return nil, errors.Join(iamerr.ErrUnavailable, err)
	}
	p.generation, p.writer = generation, writer
	return writer, nil
}

func (p *publishedSAKeyIssueWriter) IssueSAKey(ctx context.Context, actor domain.Subject, row domain.ServiceAccountOAuthClient) (domain.ServiceAccountOAuthClient, error) {
	writer, err := p.writerFor(ctx)
	if err != nil {
		return domain.ServiceAccountOAuthClient{}, err
	}
	return writer.IssueSAKey(ctx, actor, row)
}

func (p *publishedSAKeyIssueWriter) IssueProviderRefSAKey(ctx context.Context, actor domain.Subject, row domain.ServiceAccountOAuthClient, spec kanamepg.ProviderRefBindingSpec) (domain.ServiceAccountOAuthClient, error) {
	writer, err := p.writerFor(ctx)
	if err != nil {
		return domain.ServiceAccountOAuthClient{}, err
	}
	return writer.IssueProviderRefSAKey(ctx, actor, row, spec)
}
