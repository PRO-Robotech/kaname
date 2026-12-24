// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/granteffect"
)

func VerifyMembershipAccessProfileForTest(ctx context.Context, primary, seat *Repository, bundle *granteffect.Bundle,
	revision int64, digest string,
) error {
	_, err := newMembershipAccessProfile(ctx, primary, seat, bundle, revision, digest)
	return err
}
