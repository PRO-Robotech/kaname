// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantsource"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
)

func TestMembershipResumeSourcesRecheckPhysicalCarriers(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	repo := pg.New(pool, nil)
	owner := mustSeedUser(t, ctx, pool, "membership-resume-owner")
	member := mustSeedUser(t, ctx, pool, "membership-resume-member")
	var a, b domain.AccountID
	require.NoError(t, pool.QueryRow(ctx, `SELECT id FROM ONLY kaname.accounts WHERE owner_user_id=$1`, owner).Scan(&a))
	require.NoError(t, pool.QueryRow(ctx, `SELECT id FROM ONLY kaname.accounts WHERE owner_user_id=$1`, member).Scan(&b))
	seedMembership(t, ctx, pool, member, a, "ACTIVE")
	pair := grantsource.MembershipResumePair{UserID: member, AccountID: a, Revision: 1}
	require.NoError(t, pool.QueryRow(ctx, `SELECT membership_id,generation::text FROM ONLY kaname_history.membership_instances
 WHERE account_id=$1 AND user_id=$2`, a, member).Scan(&pair.MembershipID, &pair.Incarnation))

	groupA := seedGroup(t, ctx, repo, a, "membership-resume-group-a")
	groupB := seedGroup(t, ctx, repo, b, "membership-resume-group-b")
	_, err := pool.Exec(ctx, `INSERT INTO kaname.group_members(group_id,member_type,member_id) VALUES($1,'user',$3),($2,'user',$3)`, groupA.ID, groupB.ID, member)
	require.NoError(t, err)
	projectA := seedProject(t, ctx, repo, a, "membership-resume-project-a")
	projectB := seedProject(t, ctx, repo, b, "membership-resume-project-b")
	var expiry time.Time
	require.NoError(t, pool.QueryRow(ctx, `SELECT clock_timestamp()+interval '1 hour'`).Scan(&expiry))
	binding := func(holder domain.Subject, id domain.ProjectID, status domain.AccessBindingStatus, expires *time.Time) domain.AccessBinding {
		t.Helper()
		return insertAB(t, ctx, repo, domain.AccessBinding{
			SubjectType: holder.Type, SubjectID: holder.ID, RoleID: domain.SystemViewerRoleID,
			ResourceType: "project", ResourceID: string(id), Status: status, ExpiresAt: expires,
		})
	}
	fromA := binding(domain.Subject{Type: domain.SubjectTypeGroup, ID: domain.SubjectID(groupA.ID)}, projectB.ID, domain.AccessBindingStatusActive, nil)
	fromB := binding(domain.Subject{Type: domain.SubjectTypeGroup, ID: domain.SubjectID(groupB.ID)}, projectA.ID, domain.AccessBindingStatusPending, &expiry)
	directB := binding(domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(member)}, projectB.ID, domain.AccessBindingStatusActive, nil)
	groupSpeaker := domain.FGASubjectRef(string(domain.SubjectTypeGroup), string(groupA.ID))
	_, err = pool.Exec(ctx, `WITH ledger AS (
   INSERT INTO kaname.access_binding_emitted_tuples(binding_id,member_object_type,member_object_id,fga_user,relation,object,source)
   VALUES($1,'iam.project',$2,$3,'v_get','project:'||$2,'member') RETURNING fga_user,relation
 ) INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
 SELECT 'project',$2,relation,fga_user FROM ledger`, fromA.ID, projectB.ID, groupSpeaker)
	require.NoError(t, err)

	change := func(pause bool, revision int64, tag string) {
		t.Helper()
		var op string
		require.NoError(t, pool.QueryRow(ctx, `SELECT kaname_history.record_membership_access(
 $1,sha256(convert_to($2,'UTF8')),$2,$3,$4,$5,$6::uuid,$7,$8,
 CASE WHEN $8 THEN 'ABUSE' ELSE 'ABUSE_RESOLVED' END)`, owner, tag, pair.MembershipID, a, member, pair.Incarnation, revision, pause).Scan(&op))
		require.Equal(t, tag, op)
	}
	change(true, 0, "membership-resume-sources-pause")
	type recheckSources func(context.Context, pgx.Tx, time.Time) (pg.MembershipResumeSourcesProbe, error)
	discover := func() (pg.MembershipResumeSourcesProbe, recheckSources, error) {
		t.Helper()
		tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		require.NoError(t, err)
		defer func() { _ = tx.Rollback(ctx) }()
		return pg.DiscoverMembershipResumeSourcesForTest(ctx, tx, pair)
	}
	check := func(recheck recheckSources, at time.Time, fenced bool) (pg.MembershipResumeSourcesProbe, error) {
		t.Helper()
		tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		require.NoError(t, err)
		defer func() { _ = tx.Rollback(ctx) }()
		if fenced {
			_, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(1262569283,0),pg_advisory_xact_lock(1262569292,0)`)
			require.NoError(t, err)
		}
		if at.IsZero() {
			require.NoError(t, tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&at))
		}
		return recheck(ctx, tx, at)
	}
	initial, recheck, err := discover()
	require.NoError(t, err)
	require.Equal(t, owner, initial.AccountOwner)
	require.Equal(t, pair, initial.Population.Pair)
	require.ElementsMatch(t, []domain.Group{groupA, groupB}, initial.Population.Groups)
	require.Len(t, initial.Population.Bindings, 3)
	for _, carrier := range initial.Population.Bindings {
		switch carrier.Binding.ID {
		case fromA.ID:
			require.Equal(t, a, carrier.CarrierAccount)
			require.Equal(t, b, carrier.AnchorAccount)
			require.True(t, carrier.DependsOnMembership(a, b))
		case fromB.ID:
			require.Equal(t, b, carrier.CarrierAccount)
			require.Equal(t, a, carrier.AnchorAccount)
			require.Equal(t, domain.AccessBindingStatusPending, carrier.Binding.Status)
			require.True(t, carrier.DependsOnMembership(a, a))
		case directB.ID:
			require.False(t, carrier.DependsOnMembership(a, b))
		default:
			t.Fatalf("unexpected binding %s", carrier.Binding.ID)
		}
	}
	got, err := check(recheck, time.Time{}, false)
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
	require.Empty(t, got)
	got, err = check(recheck, time.Time{}, true)
	require.NoError(t, err)
	require.Equal(t, initial.Population, got.Population)
	require.Equal(t, 1, got.Folded)
	got, err = check(recheck, expiry, true)
	require.NoError(t, err)
	require.Len(t, got.Population.Bindings, 2)
	for _, carrier := range got.Population.Bindings {
		require.NotEqual(t, fromB.ID, carrier.Binding.ID)
	}

	_, err = pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject) VALUES ('project',$1,'admin',$2)`, projectB.ID, groupSpeaker)
	require.NoError(t, err)
	_, incomplete, err := discover()
	require.NoError(t, err)
	got, err = check(incomplete, time.Time{}, true)
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
	require.ErrorContains(t, err, "standing fact has no current producer")
	require.Empty(t, got)
	_, err = pool.Exec(ctx, `DELETE FROM ONLY kaname.relation_fact WHERE object_type='project' AND object_id=$1 AND relation='admin' AND subject=$2`, projectB.ID, groupSpeaker)
	require.NoError(t, err)

	_, err = pool.Exec(ctx, `DELETE FROM ONLY kaname.group_members WHERE group_id=$1 AND member_type='user' AND member_id=$2`, groupA.ID, member)
	require.NoError(t, err)
	got, err = check(recheck, time.Time{}, true)
	require.ErrorIs(t, err, kaname.ErrAuthorityClassificationChanged)
	require.Empty(t, got)

	_, recheckRevision, err := discover()
	require.NoError(t, err)
	change(false, 1, "membership-resume-sources-resume")
	change(true, 2, "membership-resume-sources-pause-again")
	got, err = check(recheckRevision, time.Time{}, true)
	require.ErrorIs(t, err, kaname.ErrAuthorityClassificationChanged)
	require.Empty(t, got)
	_, _, err = discover()
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
}
