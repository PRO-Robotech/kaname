// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

const fullResetSecondFactorReadinessSQL = `SELECT current_user=session_user AND
		kaname.authority_reset_second_factor_full_ready_v1($1::oid,$2,$3,$4,$5,$6,$7)`

// NewEnrolledResetSecondFactorWriter selects the admitted FULL profile on both
// primary and executor pools. An owner must enroll its separate command ACL.
func NewEnrolledResetSecondFactorWriter(ctx context.Context, role *RolePolicyWriters, revision int64, digest string) (*ResetSecondFactorWriter, error) {
	if role == nil || role.policy == nil || role.policy.repo == nil || role.ValidateFor(role.shared, role.policy.bundle) != nil ||
		!role.shared.fullContract.profile.MatchesPublication(revision, digest) ||
		!role.policy.repo.fullContract.profile.MatchesPublication(revision, digest) {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	bundle := role.policy.bundle
	id := bundle.Identity()
	var ready bool
	if err := role.policy.repo.master.QueryRow(ctx, fullResetSecondFactorReadinessSQL,
		role.runtimeOID, role.runtimeName, id.ModelID, id.CatalogID, id.ProjectorVersion, revision, digest).Scan(&ready); err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	if !ready {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	return &ResetSecondFactorWriter{
		primary: role.shared, seat: role.policy.repo, bundle: bundle,
		full:       &PublicationAuthorityBundle{Bundle: bundle, CatalogID: id.CatalogID, Revision: revision, Digest: digest},
		runtimeOID: role.runtimeOID, runtimeName: role.runtimeName,
	}, nil
}

func (w *ResetSecondFactorWriter) confirmRequestPin(ctx context.Context) error {
	if w.full == nil {
		return nil
	}
	pinned, ok := authzsnapshot.FromContext(ctx)
	if (w.full.Revision > 0) != ok || (ok && (pinned == nil || pinned.Revision != w.full.Revision ||
		pinned.Digest != w.full.Digest || pinned.CatalogID != w.full.CatalogID)) {
		return errors.Join(kaname.ErrSemanticIdentityUnavailable, authzsnapshot.ErrUnconfirmed)
	}
	return nil
}
