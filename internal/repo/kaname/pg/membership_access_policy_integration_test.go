// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/grantsource"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
)

func TestMembershipAccessPolicyHeldCommandAuthority(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	r, owner := writerProtocolRigBeforePreparation(t)
	actorID := seedMemberUser(t, r.ctx, r.admin, r.a, "membership-command-operator")
	platformID := seedMemberUser(t, r.ctx, r.admin, r.a, "membership-command-platform-operator")
	actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(actorID)}
	platform := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(platformID)}
	_, err := r.admin.Exec(r.ctx, `UPDATE ONLY kaname.users SET email_verified_at=clock_timestamp()
 WHERE id IN ($1,$2)`, actorID, platformID)
	require.NoError(t, err)
	seedMembership(t, r.ctx, r.admin, domain.UserID(actorID), domain.AccountID(r.b), "ACTIVE")
	tenantA := seedMemberUser(t, r.ctx, r.admin, r.a, "membership-command-member-a")
	tenantB := seedMemberUser(t, r.ctx, r.admin, r.b, "membership-command-member-b")
	sevenCRUDSystemRelation(t, r, actorID, "account", r.a, "editor")
	sevenCRUDSystemRelation(t, r, actorID, "account", r.b, "editor")

	var accountOwner string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT owner_user_id FROM ONLY kaname.accounts WHERE id=$1`, r.a).Scan(&accountOwner))
	_, err = r.admin.Exec(r.ctx, `WITH grant_row AS (
 INSERT INTO kaname.cluster_admin_grants(id,cluster_id,subject_type,subject_id,granted_by)
 VALUES($1,$2,'user',$3,$4) RETURNING cluster_id,subject_id
 ) INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
 SELECT 'cluster',cluster_id,'system_admin','user:'||subject_id FROM grant_row`,
		domain.NewKac127ID(domain.PrefixClusterAdminGrant), domain.ClusterSingletonID, platform.ID, accountOwner)
	require.NoError(t, err)
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))

	readPair := func(account, user string) grantsource.MembershipResumePair {
		t.Helper()
		p := grantsource.MembershipResumePair{AccountID: domain.AccountID(account), UserID: domain.UserID(user)}
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT membership_id,generation::text
 FROM ONLY kaname_history.membership_instances WHERE account_id=$1 AND user_id=$2`, account, user).Scan(&p.MembershipID, &p.Incarnation))
		return p
	}
	pA, pB := readPair(r.a, tenantA), readPair(r.b, tenantB)
	issuerPair := readPair(r.a, actorID)
	platformPair := readPair(r.a, platformID)
	check := func(operator domain.Subject, pair grantsource.MembershipResumePair, reason domain.AccountAccessReason) error {
		t.Helper()
		change := domain.MembershipAccessChange{
			Account: pair.AccountID, Membership: pair.MembershipID, Reason: reason, Key: "membership-command-check",
		}
		if reason == domain.ResumeAfterAbuse {
			change.ExpectedRevision = 1
		}
		return pg.MembershipAccessHeldCommandForTest(r.ctx, r.repo, r.bundle, operator, change, pair)
	}
	for _, reason := range []domain.AccountAccessReason{domain.SuspendForAbuse, domain.ResumeAfterAbuse} {
		require.NoError(t, check(actor, pA, reason))
		require.NoError(t, check(actor, pB, reason))
	}
	require.NoError(t, check(actor, issuerPair, domain.SuspendForAbuse))

	pause := func(pair grantsource.MembershipResumePair, operation string) {
		t.Helper()
		var receipt string
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT kaname_history.record_membership_access(
 $1,sha256(convert_to($2,'UTF8')),$2,$3,$4,$5,$6::uuid,0,true,'ABUSE')`,
			accountOwner, operation, pair.MembershipID, pair.AccountID, pair.UserID, pair.Incarnation).Scan(&receipt))
		require.Equal(t, operation, receipt)
	}
	pause(issuerPair, "synthetic-pause-command-operator")
	pause(platformPair, "synthetic-pause-command-platform-operator")
	for _, reason := range []domain.AccountAccessReason{domain.SuspendForAbuse, domain.ResumeAfterAbuse} {
		require.ErrorIs(t, check(actor, pA, reason), iamerr.ErrPermissionDenied, "the current Membership pause removes the tenant editor path")
		require.NoError(t, check(actor, pB, reason), "the separate editor path in B stays usable")
		require.NoError(t, check(platform, pA, reason), "the current platform path is independent of actor membership in A")
	}
}
