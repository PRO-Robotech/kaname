// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
)

// The command and its public receipt must share the same operation repository.
// Only a participant has authority to decide on a suspended account.
func (s *services) wireAccountSuspension(ctx context.Context, primary *kanamepg.Repository, ops *kanamepg.OperationRepo, profile *fullStartupProfile, staged *granteffect.Bundle) error {
	if s == nil || s.accountHandler == nil || primary == nil || ops == nil {
		return kaname.ErrSemanticIdentityUnavailable
	}
	var control *kanamepg.AccountSuspensionControl
	var err error
	switch {
	case profile == nil:
		if staged == nil {
			return kaname.ErrSemanticIdentityUnavailable
		}
		control, err = kanamepg.NewAccountSuspensionControl(ctx, primary, staged, ops)
	case profile.publication == nil:
		control, err = kanamepg.NewAccountSuspensionControl(ctx, primary, profile.bundle, ops)
	default:
		publication := profile.publication
		if publication.writers == nil || publication.snapshot == nil {
			return kaname.ErrSemanticIdentityUnavailable
		}
		pinned, e := authzsnapshot.WithContext(ctx, publication.snapshot)
		if e != nil {
			return e
		}
		control, err = kanamepg.BindAccountSuspensionControl(pinned, ops, publication.writers.accountAccessPolicy)
	}
	if err != nil {
		return err
	}
	s.accountHandler.WithSuspensionControl(control)
	return nil
}

// Never upgrade an in-flight command to another publication. In particular
// the second decision may run after COMMIT of a newer authorization model.
func (r *publishedWriterGenerations) accountAccessPolicy(ctx context.Context) (context.Context, *kanamepg.GrantPolicyWriters, error) {
	if _, ok := authzsnapshot.FromContext(ctx); !ok || r == nil || r.store == nil {
		return ctx, nil, authzsnapshot.ErrUnconfirmed
	}
	pinned, g, err := r.resolve(ctx)
	if err != nil {
		return ctx, nil, err
	}
	if g == nil || g.policy == nil || g.policy.writers == nil {
		return ctx, nil, kaname.ErrSemanticIdentityUnavailable
	}
	return pinned, g.policy.writers, nil
}
