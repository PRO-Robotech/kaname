// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/corelib/principalwire"
	authorizeapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/authorize"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestAuthorizeChecksRespectTheIssuedAccount(t *testing.T) {
	ctx := context.Background()
	pool := hsPool(t)
	logins := twoOperationLogins(t, pool)
	person := logins.first.ctx.UserID
	subject := "user:" + person
	repo := pg.New(pool, nil)
	projectA := seedProject(t, ctx, repo, logins.a, "check-project-a")
	projectB := seedProject(t, ctx, repo, logins.b, "check-project-b")
	_, err := pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject) VALUES
 ('account',$1,'v_get',$5),('account',$2,'v_get',$5),('project',$3,'v_get',$5),('project',$4,'v_get',$5),
 ('cluster',$6,'viewer',$5),('cluster',$6,'system_admin',$5),('iam_user',$7,'v_get',$5),('iam_role',$8,'v_list',$5)`,
		string(logins.a), string(logins.b), string(projectA.ID), string(projectB.ID), subject, domain.ClusterSingletonID,
		person, domain.SystemViewerRoleID)
	require.NoError(t, err)
	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	primary := pg.NewPrimaryAccountDecisions(pool, plans)
	svc := service.NewAuthorizeService(service.AuthorizeServiceConfig{AccountDecisions: primary})
	h := authorizeapp.NewHandler(svc, nil).WithCallerAuthority(primary)
	question := func(kind, id, action, relation string) *iamv1.AuthorizeCheckRequest {
		return &iamv1.AuthorizeCheckRequest{
			Subject: subject, Resource: &iamv1.ResourceRef{Type: kind, Id: id},
			Action: action, RequiredRelation: relation,
		}
	}
	qa := question("account", string(logins.a), "iam.accounts.get", "v_get")
	qb := question("account", string(logins.b), "iam.accounts.get", "v_get")
	qpa := question("project", string(projectA.ID), "iam.projects.get", "v_get")
	qpb := question("project", string(projectB.ID), "iam.projects.get", "v_get")
	viewer := question("cluster", "*", "compute.regions.list", "viewer")
	platform := question("cluster", domain.ClusterSingletonID, "iam.clusterGrants.grant", "system_admin")
	profile := question("iam_user", person, "iam.users.get", "v_get")
	profileWrite := question("iam_user", person, "iam.users.update", "record_writer")
	role := question("iam_role", domain.SystemViewerRoleID, "iam.roles.list", "v_list")
	roleWrite := question("iam_role", domain.SystemViewerRoleID, "iam.roles.update", "v_update")
	checks := []*iamv1.AuthorizeCheckRequest{qpb, qa, qpa, qb, qpa, viewer, platform, profile, profileWrite, role, roleWrite}
	owners := map[*iamv1.AuthorizeCheckRequest]domain.AccountID{qa: logins.a, qpa: logins.a, qb: logins.b, qpb: logins.b}

	check := func(t *testing.T, caller context.Context, account domain.AccountID) {
		t.Helper()
		batch, err := h.BatchCheck(caller, &iamv1.BatchAuthorizeCheckRequest{Checks: checks})
		require.NoError(t, err)
		require.Len(t, batch.GetResponses(), len(checks))
		for i, q := range checks {
			want := account == "" || owners[q] == account || q == viewer || q == profile || q == role
			got, err := h.Check(caller, q)
			require.NoError(t, err)
			require.Equal(t, want, got.GetAllowed(), "Check %d", i)
			require.Equal(t, want, batch.GetResponses()[i].GetAllowed(), "BatchCheck %d", i)
			if !want {
				require.Empty(t, got.GetDenyReasons())
				require.Empty(t, batch.GetResponses()[i].GetDenyReasons())
			}
		}
	}

	for _, login := range []struct {
		name    string
		scene   codeScene
		account domain.AccountID
	}{{"account-a", logins.first, logins.a}, {"account-b", logins.second, logins.b}} {
		t.Run(login.name, func(t *testing.T) {
			check(t, logins.presented(t, login.scene), login.account)
			for _, ref := range []struct{ key, value string }{
				{edgecredential.MetaSessionID, login.scene.ctx.SessionID},
				{principalwire.MetaTokenJti, login.scene.at.JTI},
			} {
				forwarded := metadata.NewIncomingContext(ctx, metadata.Pairs(
					principalwire.MetaPrincipalType, "user", principalwire.MetaPrincipalID, person, ref.key, ref.value,
				))
				callForwardedProjectRead(t, forwarded, iamv1.AuthorizeService_BatchCheck_FullMethodName, nil, func(c context.Context, _ any) (any, error) {
					check(t, c, login.account)
					return nil, nil
				})
			}
		})
	}
	t.Run("global", func(t *testing.T) {
		session := hsSession(domain.UserID(person), ceremonyPad("chkwd"), time.Now().UTC().Add(-time.Minute))
		session.OperationScope = domain.OperationScope{Global: true}
		ceremony := siblingOf(logins.first.ctx, "chkwd")
		ceremony.SessionID = string(session.ID)
		var wide codeScene
		target := service.ResourceRef{Type: "project", ID: string(projectA.ID)}
		err := primary.WithAccountDecisions(ctx, []service.ResourceRef{target}, func(reader service.DecisionReader, _ time.Time, active []bool) error {
			require.Equal(t, []bool{true}, active)
			hsIssue(t, pg.NewHumanSessionRepo(pool), session)
			wide = logins.rig.exchangeIn(t, ceremony, 0x4550)
			_, _, found, err := reader.OperationSession(ctx, domain.UserID(person), "", wide.at.JTI)
			require.NoError(t, err)
			require.False(t, found, "the decision snapshot predates the new issuance")
			return nil
		})
		require.NoError(t, err)
		check(t, logins.presented(t, wide), "")
	})
	t.Run("batch-anchor", func(t *testing.T) {
		caller := logins.presented(t, logins.first)
		in := &iamv1.BatchAuthorizeCheckRequest{ScopeId: string(projectA.ID), Checks: []*iamv1.AuthorizeCheckRequest{qpa, qpb}}
		page, err := h.BatchCheck(caller, in)
		require.NoError(t, err)
		require.Len(t, page.GetResponses(), 2)
		require.True(t, page.GetResponses()[0].GetAllowed())
		require.False(t, page.GetResponses()[1].GetAllowed())
		in.ScopeId = string(projectB.ID)
		_, err = h.BatchCheck(caller, in)
		require.Equal(t, codes.PermissionDenied, status.Code(err))
		in.Checks = nil
		_, err = h.BatchCheck(caller, in)
		require.Equal(t, codes.PermissionDenied, status.Code(err))
		in.ScopeId = string(projectA.ID)
		page, err = h.BatchCheck(caller, in)
		require.NoError(t, err)
		require.Empty(t, page.GetResponses())
	})
	t.Run("batch-caller-authority", func(t *testing.T) {
		var other string
		require.NoError(t, pool.QueryRow(ctx, "SELECT owner_user_id FROM kaname.accounts WHERE id=$1", string(logins.b)).Scan(&other))
		caller := logins.presented(t, logins.first)
		foreign := question("project", string(projectB.ID), "iam.projects.get", "v_get")
		foreign.Subject = "user:" + other
		page, err := h.BatchCheck(caller, &iamv1.BatchAuthorizeCheckRequest{Checks: []*iamv1.AuthorizeCheckRequest{qpa, foreign}})
		require.Equal(t, codes.PermissionDenied, status.Code(err))
		require.Nil(t, page)
	})
}

func TestAuthorizeBatchAnchorRequiresCurrentViewer(t *testing.T) {
	ctx := context.Background()
	pool := hsPool(t)
	logins := operationLoginsWithScope(t, pool, true)
	subject := "user:" + logins.first.ctx.UserID
	repo := pg.New(pool, nil)
	anchor := seedProject(t, ctx, repo, logins.b, "viewer-anchor")
	other := seedProject(t, ctx, repo, logins.b, "viewer-other-project")
	_, err := pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject) VALUES
 ('project',$1,'viewer',$3),('project',$2,'v_get',$3)`, string(anchor.ID), string(other.ID), subject)
	require.NoError(t, err)
	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	primary := pg.NewPrimaryAccountDecisions(pool, plans)
	admin, err := primary.Check(ctx, subject, "system_admin", "cluster:"+domain.ClusterSingletonID)
	require.NoError(t, err)
	require.False(t, admin)
	svc := service.NewAuthorizeService(service.AuthorizeServiceConfig{AccountDecisions: primary})
	h := authorizeapp.NewHandler(svc, nil).WithCallerAuthority(primary)
	caller := logins.presented(t, logins.first)
	question := &iamv1.AuthorizeCheckRequest{
		Subject: subject, Resource: &iamv1.ResourceRef{Type: "project", Id: string(other.ID)},
		Action: "iam.projects.get", RequiredRelation: "v_get",
	}
	for _, checks := range [][]*iamv1.AuthorizeCheckRequest{nil, {question}} {
		page, err := h.BatchCheck(caller, &iamv1.BatchAuthorizeCheckRequest{ScopeId: string(anchor.ID), Checks: checks})
		require.NoError(t, err)
		require.Len(t, page.GetResponses(), len(checks))
		for _, result := range page.GetResponses() {
			require.True(t, result.GetAllowed())
		}
		page, err = h.BatchCheck(caller, &iamv1.BatchAuthorizeCheckRequest{ScopeId: string(other.ID), Checks: checks})
		require.Equal(t, codes.PermissionDenied, status.Code(err))
		require.Nil(t, page)
	}
	_, err = pool.Exec(ctx, `DELETE FROM kaname.relation_fact
 WHERE object_type='project' AND object_id=$1 AND relation='viewer' AND subject=$2`, string(anchor.ID), subject)
	require.NoError(t, err)
	page, err := h.BatchCheck(caller, &iamv1.BatchAuthorizeCheckRequest{ScopeId: string(anchor.ID)})
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.Nil(t, page)
}
