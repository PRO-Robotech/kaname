// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package pg

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/jackc/pgx/v5"
)

// Nine indexed existence probes, with at most one row per probe and one result.
const ordinaryInviteRenewalProbes = 9

// The caller has confirmed the existing PENDING pair for this account. Renewal
// may eventually admit the person globally, so the negative predicates are by
// recipient, without an account filter on their sources. Check both binding
// subject representations and standing facts even for expired carriers: the
// ordinary fact reader and WhoAmI do not share the role arm's lifetime filter.
const ordinaryInviteRenewalSQL = `SELECT
 EXISTS (SELECT FROM kaname.users WHERE id=$1 AND account_id=$2 AND nullif(invited_by,'') IS NOT NULL)
 AND NOT EXISTS (SELECT FROM kaname.memberships WHERE user_id=$1 AND account_id<>$2)
 AND NOT EXISTS (SELECT FROM kaname.group_members WHERE member_type='user' AND member_id=$1)
 AND NOT EXISTS (SELECT FROM kaname.access_bindings WHERE subject_type='user' AND subject_id=$1)
 AND NOT EXISTS (SELECT FROM kaname.access_binding_subjects WHERE subject_type='user' AND subject_id=$1)
 AND NOT EXISTS (SELECT FROM kaname.accounts WHERE owner_user_id=$1)
 AND NOT EXISTS (SELECT FROM kaname.cluster_admin_grants WHERE cluster_id=$3 AND subject_type='user' AND subject_id=$1)
 AND NOT EXISTS (SELECT FROM kaname.producer_source_receipt WHERE active AND kind='registration_owner' AND subject_type='user' AND subject_id=$1)
 AND NOT EXISTS (SELECT FROM kaname.relation_fact WHERE subject='user:'||$1)`

func readOrdinaryInviteRenewal(ctx context.Context, tx pgx.Tx, user domain.UserID, account domain.AccountID) (bool, error) {
	var ordinary bool
	err := tx.QueryRow(ctx, ordinaryInviteRenewalSQL, string(user), string(account), domain.ClusterSingletonID).Scan(&ordinary)
	return ordinary, err
}
