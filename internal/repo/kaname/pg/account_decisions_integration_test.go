// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/stretchr/testify/require"
)

func TestAccountSuspensionDecisionsOnPrimary(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	r, owner := writerProtocolRigBeforePreparation(t)
	pa := string(seedProject(t, r.ctx, owner, domain.AccountID(r.a), "decision-one").ID)
	pb := string(seedProject(t, r.ctx, owner, domain.AccountID(r.b), "decision-two").ID)
	principal := func(account string) string {
		var id string
		require.NoError(t, r.admin.QueryRow(r.ctx, "SELECT owner_user_id FROM kaname.accounts WHERE id=$1", account).Scan(&id))
		return "user:" + id
	}
	user, admin := principal(r.a), principal(r.b)
	_, err := r.admin.Exec(r.ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject) VALUES
 ('account',$1,'viewer',$5),('account',$2,'viewer',$5),
 ('project',$3,'viewer',$5),('project',$4,'viewer',$5),
 ('cluster',$6,'system_admin',$7)`, r.a, r.b, pa, pb, user, domain.ClusterSingletonID, admin)
	require.NoError(t, err)
	fullContractActivate(t, r)
	_, err = owner.BootstrapCatalogPublication(r.ctx, r.bundle, nil)
	require.NoError(t, err)
	active, err := kanamepg.NewCatalogRepo(r.runtime).LoadActivePublication(r.ctx)
	require.NoError(t, err)
	ctx, err := authzsnapshot.WithContext(r.ctx, &active)
	require.NoError(t, err)
	gates := authzcascade.WrapAdmitted(relverdict.NewAsker(r.runtime), personmarks.New(r.runtime))
	svc := service.NewAuthorizeService(service.AuthorizeServiceConfig{Relations: gates, ClusterAdminChecker: gates, AccountDecisions: r.repo})
	qa := service.CheckRequest{Subject: user, Resource: service.ResourceRef{Type: "account", ID: r.a}, Action: "iam.account.viewer", RequiredRelation: "viewer"}
	qb := qa
	qb.Resource.ID = r.b
	qpa, qpb := qa, qb
	qpa.Resource = service.ResourceRef{Type: "project", ID: pa}
	qpb.Resource = service.ResourceRef{Type: "project", ID: pb}
	qpa.Action = "iam.project.viewer"
	qpb.Action = qpa.Action
	ga, gb := qa, qb
	ga.Subject, gb.Subject = admin, admin
	ga.RequiredRelation, gb.RequiredRelation = "owner", "owner"
	wildcard := ga
	wildcard.Resource.ID = "*"
	global := ga
	global.Resource = service.ResourceRef{Type: "cluster", ID: domain.ClusterSingletonID}
	global.RequiredRelation = "system_admin"
	cursors := map[string]string{}
	validate := func(open bool) {
		t.Helper()
		requests := []service.CheckRequest{qa, qb, ga, gb, qpa, qpb, qa, wildcard, global}
		expected := []bool{open, true, open, true, open, true, open, false, true}
		results, e := svc.BatchCheck(ctx, requests)
		require.NoError(t, e)
		require.Len(t, results, len(requests))
		for i, q := range requests {
			require.Equal(t, expected[i], results[i].Allowed, "batch %d", i)
			v, e := svc.Check(ctx, q)
			require.NoError(t, e)
			require.Equal(t, expected[i], v.Allowed, "check %d", i)
			rel, e := svc.CheckRelation(ctx, service.CheckRelationRequest{Subject: q.Subject, Relation: q.RequiredRelation, Object: q.Resource.Type + ":" + q.Resource.ID})
			require.NoError(t, e)
			require.Equal(t, expected[i], rel.Allowed, "internal %d", i)
		}
		for _, q := range []service.CheckRequest{qa, qb} {
			query := service.ListSubjectsRequest{ResourceType: q.Resource.Type, ResourceID: q.Resource.ID, Action: q.Action, PageSize: 1}
			page, e1 := svc.ListSubjects(ctx, query)
			tree, e2 := svc.ExpandRelations(ctx, service.ExpandRequest{ResourceType: q.Resource.Type, ResourceID: q.Resource.ID, Relation: q.RequiredRelation})
			if q.Resource.ID == r.a && !open {
				require.ErrorIs(t, e1, iamerr.ErrPermissionDenied)
				require.ErrorIs(t, e2, iamerr.ErrPermissionDenied)
				require.Nil(t, page)
				require.Nil(t, tree)
				query.PageToken = cursors[q.Resource.ID]
				require.NotEmpty(t, query.PageToken)
				old, e := svc.ListSubjects(ctx, query)
				require.ErrorIs(t, e, iamerr.ErrPermissionDenied)
				require.Nil(t, old)
			} else {
				require.NoError(t, e1)
				require.NoError(t, e2)
				var subjects []string
				seen := map[string]bool{}
				for {
					require.LessOrEqual(t, len(page.Subjects), 1)
					subjects = append(subjects, page.Subjects...)
					query.PageToken = page.NextPageToken
					if query.PageToken == "" {
						break
					}
					require.False(t, seen[query.PageToken])
					seen[query.PageToken] = true
					if cursors[q.Resource.ID] == "" {
						cursors[q.Resource.ID] = query.PageToken
					}
					page, e1 = svc.ListSubjects(ctx, query)
					require.NoError(t, e1)
				}
				require.Contains(t, subjects, user)
				require.Contains(t, tree.Tree.Leaves, user)
			}
		}
	}
	validate(true)
	v, e := svc.Check(r.ctx, qa)
	require.ErrorIs(t, e, iamerr.ErrUnavailable)
	require.Nil(t, v)
	stale := active
	stale.Revision++
	wrong, e := authzsnapshot.WithContext(r.ctx, &stale)
	require.NoError(t, e)
	batch, e := svc.BatchCheck(wrong, []service.CheckRequest{qa, qb})
	require.ErrorIs(t, e, iamerr.ErrUnavailable)
	require.Nil(t, batch)
	require.NoError(t, r.repo.WithAccountDecisions(ctx, []service.ResourceRef{qa.Resource, qb.Resource}, func(reader service.DecisionReader, at time.Time, scopes []bool) error {
		require.Equal(t, []bool{true, true}, scopes)
		setSuspensionFixture(t, r, r.a, true, 0)
		// Already-admitted work sees the same snapshot. Fresh decisions must close A.
		ok, e := reader.Check(ctx, user, "viewer", "account:"+r.a)
		require.NoError(t, e)
		require.True(t, ok)
		return nil
	}))
	validate(false)
	setSuspensionFixture(t, r, r.a, false, 1)
	validate(true)
}
