// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package relverdict_test

import (
	"context"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
)

func TestMembershipSuspensionLimitsOnlyTenantAuthority(t *testing.T) {
	withTx(t, func(ctx context.Context, tx pgx.Tx) {
		const (
			actor  = "user:usr-admin"
			group  = "group:grp-membership-suspension"
			netA   = "net-membership-suspension"
			netB   = "net-99"
			kind   = "vpc_network"
			action = "v_get"
		)
		seedTwoAccountsChain(t, ctx, tx, []string{netA})
		seedRole(t, ctx, tx, "rol-membership-suspension", kind, "get", "anchor", "{}")
		seedMembershipReadFixture(t, ctx, tx)
		exec(t, ctx, tx, `INSERT INTO kaname.groups (id,account_id,name)
			VALUES ('grp-membership-suspension','acc-1','membership-suspension')`)
		exec(t, ctx, tx, `INSERT INTO kaname.group_members (group_id,member_type,member_id)
			VALUES ('grp-membership-suspension','user','usr-admin')`)
		exec(t, ctx, tx, `INSERT INTO kaname.access_bindings
			(id,subject_type,subject_id,role_id,resource_type,resource_id,status)
			VALUES ('acb-membership-suspension','group','grp-membership-suspension',
			        'rol-membership-suspension','project','prj-1','ACTIVE')`)
		exec(t, ctx, tx, `INSERT INTO kaname.access_binding_subjects (binding_id,subject_type,subject_id)
			VALUES ('acb-membership-suspension','group','grp-membership-suspension')`)
		exec(t, ctx, tx, `INSERT INTO kaname.relation_fact (object_type,object_id,relation,subject)
			VALUES ('vpc_network',$1,'v_get',$3), ('vpc_network',$2,'v_get',$3)`, netA, netB, actor)

		check := func(wantA relverdict.Verdict, wantObjects []string) {
			t.Helper()
			for _, target := range []struct {
				id   string
				want relverdict.Verdict
			}{{netA, wantA}, {netB, relverdict.Allow}} {
				verdict, _, err := relverdict.Ask(ctx, tx, relverdict.Query{
					Subject: actor, ObjectType: kind, ObjectID: target.id, Relation: action,
				})
				require.NoError(t, err, "Check %s", target.id)
				require.Equal(t, target.want, verdict, "Check %s", target.id)
			}
			verdicts, _, err := relverdict.AskMany(ctx, tx, relverdict.QueryMany{
				Subject: actor, ObjectType: kind, ObjectIDs: []string{netA, netB}, Relation: action,
			})
			require.NoError(t, err, "batch Check")
			require.Equal(t, []relverdict.Verdict{wantA, relverdict.Allow}, verdicts)
			require.ElementsMatch(t, wantObjects, listAll(t, ctx, tx, actor, 1))

			subjects, _, err := relverdict.Subjects(ctx, tx, relverdict.SubjectsQuery{
				ObjectType: kind, ObjectID: netA, Relation: action, Limit: 20,
			})
			require.NoError(t, err, "ListSubjects")
			require.Contains(t, subjects, group, "the group remains the binding's recipient")
			require.Equal(t, wantA == relverdict.Allow, slices.Contains(subjects, actor), "ListSubjects result %v", subjects)
			sources, err := relverdict.Expand(ctx, tx, kind, netA, action)
			require.NoError(t, err, "ExpandRelations")
			var sourceSubjects []string
			for _, source := range sources {
				sourceSubjects = append(sourceSubjects, source.Subject)
			}
			require.Contains(t, sourceSubjects, group)
			require.Equal(t, wantA == relverdict.Allow, slices.Contains(sourceSubjects, actor), "ExpandRelations result %v", sources)
		}

		check(relverdict.Allow, []string{netA, netB})
		pauseMembershipReadFixture(t, ctx, tx)
		check(relverdict.Deny, []string{netB})

		exec(t, ctx, tx, `INSERT INTO kaname.relation_fact (object_type,object_id,relation,subject)
			VALUES ('cluster','cluster_root','system_admin',$1)`, actor)
		check(relverdict.Allow, []string{netA, netB})
	})
}

func TestMembershipSuspensionPreservesPublicSystemClassRead(t *testing.T) {
	withTx(t, func(ctx context.Context, tx pgx.Tx) {
		const (
			actor       = "user:usr-admin"
			publicClass = "system_class:anonymous"
			bindingID   = "acb-membership-public"
			netA        = "net-membership-public"
			netB        = "net-99"
			kind        = "vpc_network"
			action      = "v_get"
		)
		seedTwoAccountsChain(t, ctx, tx, []string{netA})
		seedRole(t, ctx, tx, "rol-sc", kind, "get", "anchor", "{}")
		seedMembershipReadFixture(t, ctx, tx)
		pauseMembershipReadFixture(t, ctx, tx)

		check := func(subject string, wantA relverdict.Verdict, wantObjects []string) {
			t.Helper()
			got, _, err := relverdict.Ask(ctx, tx, relverdict.Query{
				Subject: subject, ObjectType: kind, ObjectID: netA, Relation: action,
			})
			require.NoError(t, err, "Check %s", subject)
			require.Equal(t, wantA, got, "Check %s", subject)
			batch, _, err := relverdict.AskMany(ctx, tx, relverdict.QueryMany{
				Subject: subject, ObjectType: kind, ObjectIDs: []string{netA, netB}, Relation: action,
			})
			require.NoError(t, err, "batch Check %s", subject)
			require.Equal(t, []relverdict.Verdict{wantA, relverdict.Deny}, batch, "batch Check %s", subject)
			require.Equal(t, wantObjects, listAll(t, ctx, tx, subject, 1), "ListObjects %s", subject)
		}

		check(actor, relverdict.Deny, nil)
		check(publicClass, relverdict.Deny, nil)

		// A public project grant is a separate authority during the pause.
		scSeedClassGrant(t, ctx, tx, bindingID, "anonymous")
		check(actor, relverdict.Allow, []string{netA})
		check(publicClass, relverdict.Allow, []string{netA})

		subjects, _, err := relverdict.Subjects(ctx, tx, relverdict.SubjectsQuery{
			ObjectType: kind, ObjectID: netA, Relation: action, Limit: 20,
		})
		require.NoError(t, err, "ListSubjects")
		require.Contains(t, subjects, publicClass)
		require.NotContains(t, subjects, actor)

		sources, err := relverdict.Expand(ctx, tx, kind, netA, action)
		require.NoError(t, err, "ExpandRelations")
		require.Contains(t, sources, relverdict.Source{
			Kind: "binding", Subject: publicClass, Detail: bindingID + " (anchor)",
			ScopeType: "project", ScopeID: "prj-1",
		})
		require.False(t, slices.ContainsFunc(sources, func(source relverdict.Source) bool {
			return source.Subject == actor
		}), "the class grant has no named user recipient")
	})
}

func TestSuspendedGroupOwnerStopsOnlyDependentPaths(t *testing.T) {
	withTx(t, func(ctx context.Context, tx pgx.Tx) {
		const actor = "user:usr-admin"
		seedTwoAccountsChain(t, ctx, tx, []string{"net-group-owner"})
		seedRole(t, ctx, tx, "rol-group-owner", "vpc_network", "get", "anchor", "{}")
		exec(t, ctx, tx, `INSERT INTO kaname.groups (id,account_id,name)
			VALUES ('grp-owner','acc-1','group-owner')`)
		exec(t, ctx, tx, `INSERT INTO kaname.group_members (group_id,member_type,member_id)
			VALUES ('grp-owner','user','usr-admin')`)
		exec(t, ctx, tx, `INSERT INTO kaname.access_bindings
			(id,subject_type,subject_id,role_id,resource_type,resource_id,status)
			VALUES ('acb-group-owner','group','grp-owner','rol-group-owner','project','prj-9','ACTIVE')`)
		exec(t, ctx, tx, `INSERT INTO kaname.access_binding_subjects (binding_id,subject_type,subject_id)
			VALUES ('acb-group-owner','group','grp-owner')`)
		check := func(want relverdict.Verdict) {
			t.Helper()
			got, _, err := relverdict.Ask(ctx, tx, relverdict.Query{
				Subject: actor, ObjectType: "vpc_network", ObjectID: "net-99", Relation: "v_get",
			})
			require.NoError(t, err)
			require.Equal(t, want, got)
			batch, _, err := relverdict.AskMany(ctx, tx, relverdict.QueryMany{
				Subject: actor, ObjectType: "vpc_network", ObjectIDs: []string{"net-99"}, Relation: "v_get",
			})
			require.NoError(t, err)
			require.Equal(t, []relverdict.Verdict{want}, batch)
			require.Equal(t, want == relverdict.Allow, slices.Contains(listAll(t, ctx, tx, actor, 1), "net-99"))
			subjects, _, err := relverdict.Subjects(ctx, tx, relverdict.SubjectsQuery{
				ObjectType: "vpc_network", ObjectID: "net-99", Relation: "v_get", Limit: 20,
			})
			require.NoError(t, err)
			require.Equal(t, want == relverdict.Allow, slices.Contains(subjects, actor))
		}
		check(relverdict.Allow)
		const update = `UPDATE kaname.authority_account_access_state SET suspended=$1,revision=revision+1 WHERE account_id='acc-1'`
		exec(t, ctx, tx, update, true)
		check(relverdict.Deny)
		exec(t, ctx, tx, update, false)
		check(relverdict.Allow)
		exec(t, ctx, tx, `INSERT INTO kaname.relation_fact (object_type,object_id,relation,subject)
			VALUES ('vpc_network','net-99','v_get',$1)`, actor)
		exec(t, ctx, tx, update, true)
		check(relverdict.Allow)
	})
}

func seedMembershipReadFixture(t *testing.T, ctx context.Context, tx pgx.Tx) {
	t.Helper()
	exec(t, ctx, tx, `INSERT INTO kaname.memberships (id,account_id,user_id,state)
		VALUES (kaname.membership_mirror_id('usr-admin','acc-1'),'acc-1','usr-admin','ACTIVE')
		ON CONFLICT (account_id,user_id) DO NOTHING`)
}

func pauseMembershipReadFixture(t *testing.T, ctx context.Context, tx pgx.Tx) {
	t.Helper()
	// Install the same state consumed by the read-only authority on this
	// isolated transaction. The underlying membership stays in place.
	tag, err := tx.Exec(ctx, `INSERT INTO kaname_history.membership_access
		(account_id,user_id,membership_id,incarnation,suspended,revision,reason,confirmed_at,operation_id)
		SELECT account_id,user_id,membership_id,generation,true,1,'ABUSE',clock_timestamp(),'op-membership-suspension'
		FROM ONLY kaname_history.membership_instances
		WHERE account_id='acc-1' AND user_id='usr-admin'`)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected(), "the paused membership must exist")
}
