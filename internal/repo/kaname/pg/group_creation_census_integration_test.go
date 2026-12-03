// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func TestGroupCreationCensusHeldScopeAndConcurrentInsert(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	uid := bindingPublicOwner(t, r)
	actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(uid)}
	seed, err := owner.Writer(r.ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(seed)
	require.NoError(t, seed.EmitFGARelationWrite(r.ctx, []service.RelationTuple{{User: "user:" + uid, Relation: "owner", Object: "account:" + r.a}, {User: "cluster:" + domain.ClusterSingletonID, Relation: "cluster", Object: "account:" + r.a}}))
	require.NoError(t, seed.Commit(r.ctx))
	rule := domain.Rule{Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}, MatchLabels: map[string]string{"team": "blue"}}
	live := groupLifecycleBinding(t, r, r.a, uid, "group_census_live", rule)
	pending := groupLifecycleBinding(t, r, r.a, uid, "group_census_pending", rule)
	foreign := groupLifecycleBinding(t, r, r.b, uid, "group_census_foreign", rule)
	_, err = r.admin.Exec(r.ctx, `UPDATE kaname.access_bindings SET status='PENDING' WHERE id=$1`, pending)
	require.NoError(t, err)
	_, err = r.admin.Exec(r.ctx, `DELETE FROM kaname.role_rule_selectors WHERE role_id=(SELECT role_id FROM kaname.access_bindings WHERE id=$1)`, pending)
	require.NoError(t, err)
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	group := domain.Group{ID: domain.GroupID(ids.NewID(domain.PrefixGroup)), AccountID: domain.AccountID(r.a), Name: "group-census-race", Labels: domain.Labels{"team": "blue"}}
	probe := func(after func()) (map[string]kanamepg.GroupCreationCarrierProbe, error) {
		return kanamepg.ProbeGroupCreationCensus(r.ctx, r.repo, r.bundle, group, actor, after)
	}
	carriers, err := probe(nil)
	require.NoError(t, err)
	require.Contains(t, carriers, string(live))
	require.Contains(t, carriers, string(pending))
	require.NotContains(t, carriers, string(foreign))
	require.False(t, carriers[string(live)].Pending)
	require.Positive(t, carriers[string(live)].SelectorRows)
	require.True(t, carriers[string(pending)].Pending)
	require.Len(t, carriers[string(pending)].Authored, 1)
	require.Zero(t, carriers[string(pending)].SelectorRows)
	require.Equal(t, []domain.Subject{actor}, carriers[string(pending)].Recipients)
	_, err = probe(func() {
		participant := membershipParticipant(t, r)
		w, err := participant.GroupLifecycleWriter(r.ctx, kaname.GroupCreate, group)
		require.NoError(t, err)
		defer policyFixtureRollback(w)
		_, err = w.GroupsW().Insert(r.ctx, group)
		require.NoError(t, err)
		require.NoError(t, w.Commit(r.ctx))
	})
	require.ErrorIs(t, err, kaname.ErrAuthorityClassificationChanged)
	_, err = probe(nil)
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
}

func TestGroupCreationGrantFullDecisionUsesTypedIssuer(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	uid := bindingPublicOwner(t, r)
	other := seedMemberUser(t, r.ctx, r.admin, r.b, "group-census-no-grant")
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, other)
	require.NoError(t, err)
	seed, err := owner.Writer(r.ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(seed)
	require.NoError(t, seed.EmitFGARelationWrite(r.ctx, []service.RelationTuple{
		{User: "user:" + uid, Relation: "owner", Object: "account:" + r.a},
		{User: "cluster:" + domain.ClusterSingletonID, Relation: "cluster", Object: "account:" + r.a},
	}))
	require.NoError(t, seed.Commit(r.ctx))
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	group := domain.Group{ID: domain.GroupID(ids.NewID(domain.PrefixGroup)), AccountID: domain.AccountID(r.a), Name: "group-grant-review"}
	run := func(repo *kanamepg.Repository, uid string) error {
		return kanamepg.ProbeGroupCreationGrant(r.ctx, repo, r.bundle, group, domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(uid)})
	}
	require.ErrorIs(t, run(r.repo, uid), kaname.ErrSemanticIdentityUnavailable)
	full, _ := fullContractActivate(t, r)
	require.NoError(t, run(full, uid))
	require.ErrorIs(t, run(full, other), iamerr.ErrPermissionDenied)
	var inserted bool
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT EXISTS(SELECT FROM kaname.groups WHERE id=$1)`, group.ID).Scan(&inserted))
	require.False(t, inserted)
}

func TestGroupCreationPrivateCommandKeepsGrantAndEffectsAtomic(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	uid := bindingPublicOwner(t, r)
	actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(uid)}
	other := seedMemberUser(t, r.ctx, r.admin, r.b, "native-group-command")
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, other)
	require.NoError(t, err)
	seed, err := owner.Writer(r.ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(seed)
	require.NoError(t, seed.EmitFGARelationWrite(r.ctx, []service.RelationTuple{
		{User: "user:" + uid, Relation: "owner", Object: "account:" + r.a},
		{User: "cluster:" + domain.ClusterSingletonID, Relation: "cluster", Object: "account:" + r.a},
	}))
	require.NoError(t, seed.Commit(r.ctx))
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	full, _ := fullContractActivate(t, r)
	g := domain.Group{ID: domain.GroupID(ids.NewID(domain.PrefixGroup)), AccountID: domain.AccountID(r.a),
		Name: "native-group-command", Description: "private creation body", Labels: domain.Labels{"team": "blue"}}
	for _, signature := range []string{"_authority_group_create_complete_v1()", "_authority_group_create_prewait_v1(jsonb,text,text,text,integer,integer)", "_authority_group_create_apply_v1(timestamptz,integer,integer)"} {
		var executable bool
		require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT has_function_privilege(current_user,to_regprocedure('kaname.'||$1),'EXECUTE')`, signature).Scan(&executable))
		require.False(t, executable)
	}
	count := func(want int) {
		t.Helper()
		var rows, events, grants, folded, rec, journal int
		require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT
			(SELECT count(*) FROM kaname.groups WHERE id=$1),
			(SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.group.created' AND tenant_account_id=$2
			 AND event_payload=jsonb_build_object('actor',$3::text,'account_id',$2::text,'name',$4::text,'resource_type','group','resource_id',$1::text)),
			(SELECT count(*) FROM kaname.fga_outbox WHERE event_type='fga.tuple.write' AND payload=jsonb_build_object('user','account:'||$2,'object','iam_group:'||$1,'relation','account')),
			(SELECT count(*) FROM kaname.relation_fact WHERE object_type='iam_group' AND object_id=$1 AND relation='account' AND subject='account:'||$2),
			(SELECT count(*) FROM kaname.resource_reconcile_outbox WHERE object_type='iam.group' AND object_id=$1 AND event_type='mirror.upsert'),
			(SELECT count(*) FROM kaname.resource_journal WHERE resource_kind='iam_group' AND resource_id=$1 AND event_type='CREATED')`,
			g.ID, g.AccountID, actor.ID, g.Name).Scan(&rows, &events, &grants, &folded, &rec, &journal))
		require.Equal(t, []int{want, want, want, want, want, want}, []int{rows, events, grants, folded, rec, journal})
	}
	_, err = kanamepg.ProbeGroupCreationCommand(r.ctx, full, owner, r.bundle, g, domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(other)}, true)
	require.ErrorIs(t, err, iamerr.ErrPermissionDenied)
	count(0)
	got, err := kanamepg.ProbeGroupCreationCommand(r.ctx, full, owner, r.bundle, g, actor, false)
	require.NoError(t, err)
	require.Equal(t, g.ID, got.ID)
	count(0)
	got, err = kanamepg.ProbeGroupCreationCommand(r.ctx, full, owner, r.bundle, g, actor, true)
	require.NoError(t, err)
	require.Equal(t, g.Name, got.Name)
	require.Equal(t, g.Description, got.Description)
	require.Equal(t, g.Labels, got.Labels)
	require.Empty(t, got.AccessLabels)
	count(1)
	next := g
	next.ID = domain.GroupID(ids.NewID(domain.PrefixGroup))
	_, err = kanamepg.ProbeGroupCreationCommand(r.ctx, full, owner, r.bundle, next, actor, true)
	var pgerr *pgconn.PgError
	require.ErrorAs(t, err, &pgerr)
	require.Equal(t, "23505", pgerr.Code)
	require.Equal(t, "groups_account_name_unique", pgerr.ConstraintName)
	count(1)
}
