// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	authorizeapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/authorize"
	projectapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestProjectOwnerReadAgreesAcrossPublicAndGatewayChecks(t *testing.T) {
	ctx := t.Context()
	pool := hsPool(t)
	logins := twoOperationLogins(t, pool)
	person := domain.UserID(logins.first.ctx.UserID)
	subject := "user:" + string(person)
	callerA, callerB := logins.presented(t, logins.first), logins.presented(t, logins.second)
	repo := pg.New(pool, nil)
	ownedFirst := seedProject(t, ctx, repo, logins.a, "owner-read-first")
	granted := seedProject(t, ctx, repo, logins.b, "owner-read-foreign-grant")
	ownedSecond := seedProject(t, ctx, repo, logins.a, "owner-read-second")
	private := seedProject(t, ctx, repo, logins.b, "owner-read-foreign-private")
	insertAB(t, ctx, repo, domain.AccessBinding{SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(person),
		RoleID: domain.SystemViewerRoleID, ResourceType: "project", ResourceID: string(granted.ID)})
	_, err := pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type, object_id, relation, subject)
 VALUES ('project',$1,'v_get',$2)`, string(granted.ID), subject)
	require.NoError(t, err)

	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	primary := pg.NewPrimaryAccountDecisions(pool, plans)
	views := primary.PublicViews(repo)
	projects := projectapp.NewHandler(nil, nil, nil,
		projectapp.NewGetProjectUseCase(views).WithRelationStore(unusedPageRelations{t}),
		projectapp.NewListProjectsUseCase(views).WithRelationStore(unusedPageRelations{t}))
	door, err := authzguard.NewOwnDoor(authzguard.OwnDoorOptions{SelfCheck: primary, ObjectDecisions: primary})
	require.NoError(t, err)
	gate := door.Unary()
	svc := service.NewAuthorizeService(service.AuthorizeServiceConfig{AccountDecisions: primary})
	authorize := authorizeapp.NewHandler(svc, nil).WithCallerAuthority(primary)

	type target struct {
		project domain.Project
		canRead bool
	}
	targets := []target{{ownedFirst, true}, {granted, true}, {ownedSecond, true}, {private, false}}
	callers := []struct {
		name    string
		ctx     context.Context
		account domain.AccountID
	}{
		{"account-a", callerA, logins.a},
		{"account-b", callerB, logins.b},
	}
	type question struct {
		request *iamv1.AuthorizeCheckRequest
		owner   domain.AccountID
		allowed bool
	}
	questions := func(project domain.Project, read, structural bool) []question {
		var out []question
		for _, verb := range []struct {
			action, relation string
			allowed          bool
		}{
			{"iam.projects.get", "v_get", read},
			{"iam.projects.update", "v_update", structural},
			{"iam.projects.get", "viewer", structural},
		} {
			out = append(out, question{
				request: &iamv1.AuthorizeCheckRequest{
					Subject: subject, Resource: &iamv1.ResourceRef{Type: "project", Id: string(project.ID)},
					Action: verb.action, RequiredRelation: verb.relation,
				},
				owner: project.AccountID, allowed: verb.allowed,
			})
		}
		return out
	}
	checkDecisions := func(t *testing.T, tests []question) {
		t.Helper()
		var requests []*iamv1.AuthorizeCheckRequest
		for _, q := range tests {
			r := q.request
			requests = append(requests, r)
			// The internal gateway question carries a subject and an object.
			// The end user's login scope is checked on the public listener.
			got, err := svc.CheckRelation(ctx, service.CheckRelationRequest{
				Subject: r.GetSubject(), Relation: r.GetRequiredRelation(), Object: "project:" + r.GetResource().GetId(),
			})
			require.NoError(t, err)
			require.Equal(t, q.allowed, got.Allowed, "CheckRelation %s %s", r.GetRequiredRelation(), r.GetResource().GetId())
		}
		for _, caller := range callers {
			t.Run(caller.name, func(t *testing.T) {
				batch, err := authorize.BatchCheck(caller.ctx, &iamv1.BatchAuthorizeCheckRequest{Checks: requests})
				require.NoError(t, err)
				require.Len(t, batch.GetResponses(), len(tests))
				for i, q := range tests {
					want := q.allowed && q.owner == caller.account
					got, err := authorize.Check(caller.ctx, q.request)
					require.NoError(t, err)
					require.Equal(t, want, got.GetAllowed(), "Check %s %s", q.request.GetRequiredRelation(), q.request.GetResource().GetId())
					require.Equal(t, want, batch.GetResponses()[i].GetAllowed(), "BatchCheck %s %s", q.request.GetRequiredRelation(), q.request.GetResource().GetId())
				}
			})
		}
	}

	t.Run("canonical-owner-and-direct-grant", func(t *testing.T) {
		var tests []question
		for _, target := range targets {
			tests = append(tests, questions(target.project, target.canRead, false)...)
		}
		checkDecisions(t, tests)
		for _, caller := range callers {
			t.Run(caller.name+"-resources", func(t *testing.T) {
				var expected []*iamv1.Project
				for _, target := range targets {
					req := &iamv1.GetProjectRequest{ProjectId: string(target.project.ID)}
					get, getErr := projects.Get(caller.ctx, req)
					guarded, gateErr := gate(caller.ctx, req, &grpc.UnaryServerInfo{FullMethod: iamv1.ProjectService_Get_FullMethodName},
						func(c context.Context, req any) (any, error) { return projects.Get(c, req.(*iamv1.GetProjectRequest)) })
					if !target.canRead || target.project.AccountID != caller.account {
						require.Equal(t, codes.NotFound, status.Code(getErr), "%s", target.project.Name)
						require.Equal(t, codes.NotFound, status.Code(gateErr), "%s", target.project.Name)
						continue
					}
					require.NoError(t, getErr)
					require.NoError(t, gateErr)
					require.Equal(t, req.GetProjectId(), get.GetId())
					require.True(t, proto.Equal(get, guarded.(*iamv1.Project)))
					expected = append(expected, get)
				}
				var token string
				for i, want := range expected {
					page, err := projects.List(caller.ctx, &iamv1.ListProjectsRequest{PageSize: 1, PageToken: token})
					require.NoError(t, err)
					require.Len(t, page.GetProjects(), 1)
					require.True(t, proto.Equal(want, page.GetProjects()[0]), "page %d: want %s", i+1, want.GetId())
					token = page.GetNextPageToken()
					if i < len(expected)-1 {
						require.NotEmpty(t, token)
					}
				}
				require.Empty(t, token)
			})
		}

		update := &iamv1.UpdateProjectRequest{ProjectId: string(ownedFirst.ID)}
		_, err := gate(callerA, update, &grpc.UnaryServerInfo{FullMethod: iamv1.ProjectService_Update_FullMethodName},
			func(context.Context, any) (any, error) {
				t.Fatal("read-only ownership passed the update door")
				return nil, nil
			})
		require.Equal(t, codes.PermissionDenied, status.Code(err))
		_, err = authorize.BatchCheck(callerA, &iamv1.BatchAuthorizeCheckRequest{ScopeId: string(ownedFirst.ID)})
		require.Equal(t, codes.PermissionDenied, status.Code(err), "the batch anchor still requires project viewer")
	})

	t.Run("project-snapshot-lifetime", func(t *testing.T) {
		type projectSource interface {
			OpenProjectSnapshot(context.Context, domain.ProjectID) (kaname.ResourceSnapshot, error)
		}
		source := views.(projectSource)
		another := pg.NewPrimaryAccountDecisions(pool, plans).PublicViews(repo).(projectSource)
		closed := func(c context.Context, view projectSource, id domain.ProjectID) {
			t.Helper()
			got, err := view.OpenProjectSnapshot(c, id)
			require.ErrorIs(t, err, iamerr.ErrUnavailable)
			require.Nil(t, got)
		}
		req := &iamv1.GetProjectRequest{ProjectId: string(ownedFirst.ID)}
		info := &grpc.UnaryServerInfo{FullMethod: iamv1.ProjectService_Get_FullMethodName}
		start := pool.Stat().AcquiredConns()
		var retained context.Context
		_, err := gate(callerA, req, info, func(c context.Context, _ any) (any, error) {
			retained = c
			closed(c, source, ownedSecond.ID)
			closed(c, source, granted.ID)
			closed(c, another, ownedFirst.ID)
			closed(operations.WithPrincipal(c, operations.Principal{}), source, ownedFirst.ID)
			// A direct login resolves the session from the issuance in SQL.
			// The separate gateway reference comes from the same fixture.
			require.NotEmpty(t, logins.second.ctx.SessionID)
			require.NotEqual(t, logins.first.at.JTI, logins.second.at.JTI)
			closed(callerorigin.WithSessionID(c, logins.second.ctx.SessionID), source, ownedFirst.ID)
			closed(callerorigin.WithCredentialID(c, logins.second.at.JTI), source, ownedFirst.ID)
			got, err := projects.Get(c, req)
			require.NoError(t, err)
			require.Equal(t, req.GetProjectId(), got.GetId())
			closed(c, source, ownedFirst.ID)
			return got, nil
		})
		require.NoError(t, err)
		require.NotNil(t, retained)
		closed(retained, source, ownedFirst.ID)

		// Abort before borrowing. The outer door owns cleanup even if its
		// caller is already cancelled and the handler never opens its view.
		cancelled, cancel := context.WithCancel(callerA)
		defer cancel()
		_, err = gate(cancelled, req, info, func(c context.Context, _ any) (any, error) {
			retained = context.WithoutCancel(c)
			cancel()
			return nil, c.Err()
		})
		require.ErrorIs(t, err, context.Canceled)
		closed(retained, source, ownedFirst.ID)

		// Form rejection can return before the first database call. A
		// retained context must not start a transaction after cleanup.
		_, err = primary.WithProjectGet(callerA, ownedFirst.ID, func(c context.Context) (any, error) {
			retained = c
			return nil, nil
		})
		require.NoError(t, err)
		_, err = primary.WithObjectDecision(retained, "project:"+string(ownedFirst.ID), func(authzguard.RelationChecker, bool) (bool, error) {
			t.Fatal("late decision used an expired request")
			return false, nil
		})
		require.ErrorIs(t, err, iamerr.ErrUnavailable)
		require.Eventually(t, func() bool { return pool.Stat().AcquiredConns() == start }, time.Second, time.Millisecond)
	})

	t.Run("committed-change-between-admission-and-get", func(t *testing.T) {
		req := &iamv1.GetProjectRequest{ProjectId: string(ownedFirst.ID)}
		info := &grpc.UnaryServerInfo{FullMethod: iamv1.ProjectService_Get_FullMethodName}
		before, err := projects.Get(callerA, req)
		require.NoError(t, err)
		const changed = "version committed after admission"
		require.NotEqual(t, changed, before.GetDescription())
		same, err := gate(callerA, req, info, func(c context.Context, _ any) (any, error) {
			tag, err := pool.Exec(ctx, "UPDATE kaname.projects SET description=$2 WHERE id=$1", req.GetProjectId(), changed)
			require.NoError(t, err)
			require.EqualValues(t, 1, tag.RowsAffected())
			return projects.Get(c, req)
		})
		require.NoError(t, err)
		require.True(t, proto.Equal(before, same.(*iamv1.Project)))
		next, err := gate(callerA, req, info, func(c context.Context, _ any) (any, error) {
			return projects.Get(c, req)
		})
		require.NoError(t, err)
		require.Equal(t, changed, next.(*iamv1.Project).GetDescription())
	})

	t.Run("inverse-reads", func(t *testing.T) {
		// The owner is a distinct holder even before the owner edge is
		// materialized. A later direct grant must not duplicate the owner.
		another := "user:" + ceremonyScene(t, ctx, pool, "zz321").UserID
		ref := service.ResourceRef{Type: "project", ID: string(ownedFirst.ID)}
		for _, holder := range []string{another, subject} {
			_, err := pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
 VALUES ('project',$1,'v_get',$2)`, ref.ID, holder)
			require.NoError(t, err)
			// Live delivery follows the same owner check before and after the
			// direct grant. Keep positions for foreign projects and duplicates.
			ids := []string{string(granted.ID), ref.ID, string(private.ID), ref.ID}
			visibleA, err := primary.SubscriptionLiveProjects(callerA, subject, ids)
			require.NoError(t, err)
			require.Equal(t, []bool{false, true, false, true}, visibleA)
			visibleB, err := primary.SubscriptionLiveProjects(callerB, subject, ids)
			require.NoError(t, err)
			require.Equal(t, []bool{true, false, false, false}, visibleB)
			err = primary.WithAccountDecisions(ctx, []service.ResourceRef{ref}, func(reader service.DecisionReader, _ time.Time, active []bool) error {
				require.Equal(t, []bool{true}, active)
				var subjects []string
				var next string
				for n := 0; n < 4; n++ {
					page, cursor, err := reader.ListSubjects(ctx, ref.Type, ref.ID, "v_get", 1, next)
					require.NoError(t, err)
					require.LessOrEqual(t, len(page), 1)
					subjects = append(subjects, page...)
					next = cursor
					if next == "" {
						break
					}
				}
				require.Empty(t, next)
				require.ElementsMatch(t, []string{subject, another}, subjects)
				sources, err := reader.Sources(ctx, ref.Type, ref.ID, "v_get")
				require.NoError(t, err)
				require.ElementsMatch(t, subjects, sources)
				return nil
			})
			require.NoError(t, err)
		}
	})

	t.Run("independent-structural-path", func(t *testing.T) {
		// Add the model's structural owner and parent facts after proving the
		// access supplied by the physical owner column alone.
		account := domain.Account{ID: logins.a, OwnerUserID: person}
		facts := append(account.StructuralFacts(), ownedSecond.StructuralFacts()...)
		tuples := make([]service.RelationTuple, 0, len(facts))
		for _, fact := range facts {
			tuples = append(tuples, service.RelationTuple{User: fact.User, Relation: fact.Relation, Object: fact.Object})
		}
		w, err := repo.Writer(ctx)
		require.NoError(t, err)
		defer func() { _ = w.Rollback(ctx) }()
		require.NoError(t, w.EmitFGARelationWrite(ctx, tuples))
		require.NoError(t, w.Commit(ctx))
		checkDecisions(t, questions(ownedSecond, true, true))
		anchor := &iamv1.BatchAuthorizeCheckRequest{ScopeId: string(ownedSecond.ID)}
		_, err = authorize.BatchCheck(callerA, anchor)
		require.NoError(t, err)
		_, err = authorize.BatchCheck(callerB, anchor)
		require.Equal(t, codes.PermissionDenied, status.Code(err))
	})

	t.Run("pending-additional-grant", func(t *testing.T) {
		// The same pending projection affects the owner's additional grant
		// in A and the sole grant in B. Only A has independent evidence.
		for _, p := range []domain.Project{ownedFirst, granted} {
			_, err := pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
 VALUES ('project',$1,'v_get',$2) ON CONFLICT DO NOTHING`, string(p.ID), subject)
			require.NoError(t, err)
			_, err = pool.Exec(ctx, `WITH dirty AS (
 INSERT INTO kaname.authority_access_label_dirty_root(root_type,root_id,generation,new_labels)
 VALUES ('iam.project',$1,gen_random_uuid(),'{}') RETURNING root_type,root_id,generation)
 INSERT INTO kaname.authority_access_label_dirty_fact(root_type,root_id,generation,object_type,object_id,relation,subject)
 SELECT root_type,root_id,generation,'project',root_id,'v_get',$2 FROM dirty`, string(p.ID), subject)
			require.NoError(t, err)
		}
		_, err := projects.Get(callerB, &iamv1.GetProjectRequest{ProjectId: string(granted.ID)})
		require.Equal(t, codes.Unavailable, status.Code(err))
		_, err = projects.List(callerB, &iamv1.ListProjectsRequest{})
		require.Equal(t, codes.Unavailable, status.Code(err))
		got, err := projects.Get(callerA, &iamv1.GetProjectRequest{ProjectId: string(ownedFirst.ID)})
		require.NoError(t, err)
		require.Equal(t, string(ownedFirst.ID), got.GetId())
		page, err := projects.List(callerA, &iamv1.ListProjectsRequest{})
		require.NoError(t, err)
		require.Len(t, page.GetProjects(), 2)
		require.True(t, proto.Equal(got, page.GetProjects()[0]))
		checkDecisions(t, questions(ownedFirst, true, false)[:1])
	})
}
