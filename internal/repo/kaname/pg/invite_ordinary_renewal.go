// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package pg

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
)

// Each indexed existence probe yields at most one row. The matcher checks
// enrollment, role login and origin plus the three catalog custody probes.
const ordinaryInviteRenewalProbes = 8
const ordinaryInviteServiceOriginProbes = 6

// Older schemas can parse this statement without the service origin migration.
const ordinaryInviteRenewalSQL = `SELECT
 EXISTS (SELECT FROM kaname.users u WHERE u.id=$1 AND u.account_id=$2 AND nullif(u.invited_by,'') IS NOT NULL)` +
	ordinaryInviteRenewalStandingSQL

const ordinaryInviteServiceOriginRenewalSQL = `SELECT
 EXISTS (SELECT FROM kaname.users u WHERE u.id=$1 AND u.account_id=$2 AND CASE
   WHEN nullif(u.invited_by,'') IS NOT NULL THEN true
   ELSE kaname.authority_invite_service_origin_matches_v1($1,$2) END)` +
	ordinaryInviteRenewalStandingSQL

// The caller has confirmed the existing PENDING pair for this account. Renewal
// may eventually admit the person globally, so the negative predicates are by
// recipient, without an account filter on their sources. The binding subject
// set contains every stored binding's header pair. Check standing facts even
// for expired carriers because the ordinary fact reader and WhoAmI do not share
// the role arm's lifetime filter.
const ordinaryInviteRenewalStandingSQL = `
 AND NOT EXISTS (SELECT FROM kaname.memberships m WHERE m.user_id=$1 AND m.account_id<>$2)
 AND NOT EXISTS (SELECT FROM kaname.group_members gm WHERE gm.member_type='user' AND gm.member_id=$1)
 AND NOT EXISTS (SELECT FROM kaname.access_binding_subjects s WHERE s.subject_type='user' AND s.subject_id=$1)
 AND NOT EXISTS (SELECT FROM kaname.accounts a WHERE a.owner_user_id=$1)
 AND NOT EXISTS (SELECT FROM kaname.cluster_admin_grants g WHERE g.cluster_id=$3 AND g.subject_type='user' AND g.subject_id=$1)
 AND NOT EXISTS (SELECT FROM kaname.producer_source_receipt r WHERE r.active AND r.kind='registration_owner' AND r.subject_type='user' AND r.subject_id=$1)
 AND NOT EXISTS (SELECT FROM kaname.relation_fact f WHERE f.subject='user:'||$1)`

func readOrdinaryInviteRenewal(ctx context.Context, tx pgx.Tx, user domain.UserID, account domain.AccountID, serviceOriginEnrolled bool) (bool, error) {
	query := ordinaryInviteRenewalSQL
	if serviceOriginEnrolled {
		query = ordinaryInviteServiceOriginRenewalSQL
	}
	var ordinary bool
	err := tx.QueryRow(ctx, query, string(user), string(account), domain.ClusterSingletonID).Scan(&ordinary)
	return ordinary, err
}

// Match the invitation's complete single-recipient grant. The caller rechecks
// this read under invite preflight and authorizes against OLD state first.
func readInviteDuplicateProjectGrant(ctx context.Context, tx pgx.Tx, binding domain.AccessBinding) (bool, error) {
	if len(binding.Subjects) != 1 {
		return false, kaname.ErrSourceUnconfirmed
	}
	subject := binding.Subjects[0]
	var duplicate bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
        SELECT 1 FROM ONLY kaname.access_binding_subjects s
        JOIN ONLY kaname.access_bindings b ON b.id=s.binding_id
        WHERE s.subject_id=$1 AND s.subject_type=$2 AND s.resource_type=$4 AND s.resource_id=$5
        AND b.role_id=$3 AND b.resource_type=$4 AND b.resource_id=$5 AND b.target_digest=$6
        AND b.revoked_at IS NULL AND b.narrowed_at IS NULL
        AND NOT EXISTS (SELECT 1 FROM ONLY kaname.access_binding_subjects other
            WHERE other.binding_id=b.id AND (other.subject_type,other.subject_id)<>(s.subject_type,s.subject_id)))`,
		string(subject.ID), string(subject.Type), string(binding.RoleID),
		string(binding.ResourceType), binding.ResourceID, binding.Target.Digest()).Scan(&duplicate)
	return duplicate, err
}
