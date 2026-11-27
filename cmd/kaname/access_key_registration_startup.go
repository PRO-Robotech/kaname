// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"

	accesskeys "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_keys"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5/pgxpool"
)

func (s *services) wireAccessKeyRegistration(ctx context.Context, primary *kanamepg.Repository, profile *fullStartupProfile,
	role *kanamepg.RolePolicyWriters, seat *pgxpool.Pool, staged *granteffect.Bundle) error {
	if s.accessKeyHandler == nil {
		return nil
	}
	if profile == nil && staged == nil {
		s.accessKeyHandler.RequireRegistrationWriter(nil)
		return nil
	}
	active, err := primary.AccessKeyRegistrationAdmissionActive(ctx)
	if err != nil {
		return err
	}
	var writer accesskeys.ProtectedRegistrationWriter
	switch {
	case !active:
		// The remaining AccessKey verbs are usable while enrollment is pending.
	case profile == nil && staged != nil && seat != nil:
		writer, err = kanamepg.NewStagedAccessKeyRegistrationWriter(ctx, primary, kanamepg.New(seat, nil), staged)
	case profile == nil:
		return kaname.ErrSemanticIdentityUnavailable
	case profile.publication == nil:
		writer, err = kanamepg.NewEnrolledAccessKeyRegistrationWriter(ctx, role, 0, "")
	default:
		publication := profile.publication
		if publication.writers == nil || publication.snapshot == nil {
			return kaname.ErrSemanticIdentityUnavailable
		}
		pinned, err := authzsnapshot.WithContext(ctx, publication.snapshot)
		if err != nil {
			return err
		}
		selected := publishedAccessKeyRegistrationWriter{generations: publication.writers}
		if _, err := selected.writerFor(pinned); err != nil {
			return err
		}
		writer = selected
	}
	if err != nil {
		return err
	}
	s.accessKeyHandler.RequireRegistrationWriter(writer)
	return nil
}

type publishedAccessKeyRegistrationWriter struct {
	generations *publishedWriterGenerations
}

func (p publishedAccessKeyRegistrationWriter) writerFor(ctx context.Context) (*kanamepg.AccessKeyRegistrationWriter, error) {
	if _, pinned := authzsnapshot.FromContext(ctx); !pinned || p.generations == nil {
		return nil, errors.Join(iamerr.ErrUnavailable, authzsnapshot.ErrUnconfirmed)
	}
	pinned, generation, err := p.generations.resolve(ctx)
	if err != nil {
		return nil, errors.Join(iamerr.ErrUnavailable, err)
	}
	role, ok := generation.roles.(*kanamepg.RolePolicyWriters)
	if !ok {
		return nil, errors.Join(iamerr.ErrUnavailable, kaname.ErrSemanticIdentityUnavailable)
	}
	writer, err := kanamepg.NewEnrolledAccessKeyRegistrationWriter(pinned, role, generation.snapshot.Revision, generation.snapshot.Digest)
	if err != nil {
		return nil, errors.Join(iamerr.ErrUnavailable, err)
	}
	if err := p.generations.store.ConfirmPin(pinned); err != nil {
		return nil, errors.Join(iamerr.ErrUnavailable, err)
	}
	return writer, nil
}

func (p publishedAccessKeyRegistrationWriter) RegisterAccessKey(ctx context.Context, command accesskeys.RegistrationCommand) (domain.AccessKey, error) {
	writer, err := p.writerFor(ctx)
	if err != nil {
		return domain.AccessKey{}, err
	}
	return writer.RegisterAccessKey(ctx, command)
}
