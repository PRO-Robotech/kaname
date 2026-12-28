// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/principalwire"
	authorizeapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/authorize"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/assurance"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	grpcmetadata "google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
)

func TestPublishedFullStartupProjectCreateConsumesAccountAccessLabelApply(t *testing.T) {
	t.Setenv(catalogSnapshotRefreshKnob, "30000")
	var accountID string
	var ownerPool *pgxpool.Pool
	startup := prepareFullCRUDStartup(t, true, fullCRUDStartupOptions{seed: func(ctx context.Context, owner *pgxpool.Pool, actor, account string) {
		// The fixture's verified person already has active membership in this
		// account. Record the canonical account facts before publication.
		accountID, ownerPool = account, owner
		w, err := kanamepg.New(owner, nil).Writer(ctx)
		require.NoError(t, err)
		defer func() { _ = w.Rollback(context.WithoutCancel(ctx)) }()
		parent := domain.Account{ID: domain.AccountID(account), OwnerUserID: domain.UserID(actor)}
		var tuples []service.RelationTuple
		for _, fact := range parent.StructuralFacts() {
			tuples = append(tuples, service.RelationTuple{User: fact.User, Relation: fact.Relation, Object: fact.Object})
		}
		require.NoError(t, w.EmitFGARelationWrite(ctx, tuples))
		require.NoError(t, w.Commit(ctx))
	}})
	ctx := startup.ctx
	publication, err := startup.owner.LoadPublicationAuthorityBundle(ctx)
	require.NoError(t, err)
	const protectedValue = "internal"
	declared, err := startup.owner.AddAccessLabelValues(ctx, kanamepg.AccessLabelDeclaration{
		Account: accountID, Module: "iam", Resource: "project", Key: "team", Values: []string{protectedValue},
	})
	require.NoError(t, err)
	issued, err := startup.owner.IssueInitialPublishedAccessLabelApply(ctx, kanamepg.InitialAccessLabelApply{
		Account: accountID, DefinitionID: domain.AccessLabelDefinitionID(declared.ID), ExpectedRevision: declared.Revision,
	}, publication)
	require.NoError(t, err)
	require.NotEmpty(t, issued.RoleID)
	require.NotEmpty(t, issued.BindingID)
	var hasApply bool
	require.NoError(t, ownerPool.QueryRow(ctx, `SELECT EXISTS (
 SELECT FROM ONLY kaname.access_bindings b
 JOIN ONLY kaname.access_binding_subjects s ON s.binding_id=b.id
 JOIN ONLY kaname.authority_role_access_label_rule r ON r.role_id=b.role_id
 WHERE b.id=$1 AND b.role_id=$2 AND b.resource_type='account' AND b.resource_id=$3
  AND b.status='ACTIVE' AND b.grant_capability_version=1 AND r.definition_id=$4::uuid
  AND s.subject_type='user' AND s.subject_id=$5)`,
		issued.BindingID, issued.RoleID, accountID, declared.ID, startup.actor).Scan(&hasApply))
	require.True(t, hasApply, "the account owner holds Apply for the declared project label")

	pin, err := authorizeapp.PublicationUnary(startup.profile.publication.store)
	require.NoError(t, err)
	door, err := authzguard.NewOwnDoor(authzguard.OwnDoorOptions{SelfCheck: startup.services.ownGates})
	require.NoError(t, err)
	gate := door.Unary()
	// Issue an actual login for the owner and use the listener's identity
	// chain for both RPCs. The same account binding must survive the write.
	sessions := kanamepg.NewHumanSessionRepo(startup.runtime)
	w, err := sessions.Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = w.Rollback(context.WithoutCancel(ctx)) }()
	issuedSession, bearer, err := humansession.IssueSession(ctx, w, humansession.IssueInput{
		User:               domain.User{ID: domain.UserID(startup.actor), AccountID: domain.AccountID(accountID)},
		OperationAccountID: domain.AccountID(accountID),
		Presented:          []assurance.Presentation{assurance.PasswordPresented()},
		At:                 time.Now().UTC(), TTL: time.Hour,
	})
	require.NoError(t, err)
	require.NoError(t, w.Commit(ctx))
	resolver, err := humansession.NewResolveUseCase(sessions, humansession.NopObserver{}, time.Now)
	require.NoError(t, err)
	resolved, err := humansession.NewHandler(resolver).Resolve(ctx, &iamv1.ResolveHumanSessionRequest{Bearer: bearer.CookieValue()})
	require.NoError(t, err)
	require.True(t, resolved.GetFound())
	session := resolved.GetSession()
	require.Equal(t, startup.actor, session.GetUserId())
	require.Equal(t, string(issuedSession.ID), session.GetSessionId())
	require.Equal(t, "1", session.GetAssuranceLevel())
	fromGateway := grpcmetadata.NewIncomingContext(ctx, grpcmetadata.Pairs(
		principalwire.MetaPrincipalType, "user", principalwire.MetaPrincipalID, session.GetUserId(),
		principalwire.MetaTokenSessionID, session.GetSessionId(), principalwire.MetaTokenACR, session.GetAssuranceLevel(),
	))
	chain := append(publicIdentityUnary(fwdCfg(fwdGatewaySAN), nil), pin, gate)
	invoke := chainUnaryServer(chain...)
	call := func(method string, req any, handler grpc.UnaryHandler) (any, error) {
		info := &grpc.UnaryServerInfo{FullMethod: method}
		return invoke(fromGateway, req, info, handler)
	}

	req := &iamv1.CreateProjectRequest{
		AccountId: accountID, Name: "startup-protected-project",
		Labels: map[string]string{"team": "ordinary"}, AccessLabels: map[string]string{"team": protectedValue},
	}
	result, err := call(iamv1.ProjectService_Create_FullMethodName, req, func(authorized context.Context, req any) (any, error) {
		return startup.services.projectHandler.Create(authorized, req.(*iamv1.CreateProjectRequest))
	})
	require.NoError(t, err)
	op, ok := result.(*operationpb.Operation)
	require.True(t, ok)
	require.NotEmpty(t, op.GetId())
	done := fullStartupAwait(t, ctx, startup.ops, op.GetId())
	require.Equal(t, operations.Principal{Type: "user", ID: startup.actor}, done.Principal)
	var metadata iamv1.CreateProjectMetadata
	require.NoError(t, done.Metadata.UnmarshalTo(&metadata))
	require.NotEmpty(t, metadata.GetProjectId())
	require.Equal(t, accountID, metadata.GetAccountId())
	var created iamv1.Project
	require.NoError(t, done.Response.UnmarshalTo(&created))
	require.Equal(t, metadata.GetProjectId(), created.GetId())
	require.Equal(t, accountID, created.GetAccountId())
	require.Equal(t, req.GetName(), created.GetName())
	require.Equal(t, req.GetLabels(), created.GetLabels())
	require.Equal(t, req.GetAccessLabels(), created.GetAccessLabels())

	var labels, accessLabels json.RawMessage
	var audits int
	require.NoError(t, startup.runtime.QueryRow(ctx, `SELECT p.labels, p.access_labels,
 (SELECT count(*) FROM ONLY kaname.audit_outbox a WHERE a.event_type='iam.project.created'
  AND a.tenant_account_id=p.account_id AND a.event_payload->>'resource_id'=p.id
  AND a.event_payload->>'actor'=$3 AND a.event_payload->'access_labels'=p.access_labels AND a.xmin=p.xmin)
 FROM ONLY kaname.projects p WHERE p.id=$1 AND p.account_id=$2`,
		created.GetId(), accountID, startup.actor).Scan(&labels, &accessLabels, &audits))
	require.JSONEq(t, `{"team":"ordinary"}`, string(labels))
	require.JSONEq(t, `{"team":"internal"}`, string(accessLabels))
	require.Equal(t, 1, audits)

	get := &iamv1.GetProjectRequest{ProjectId: created.GetId()}
	result, err = call(iamv1.ProjectService_Get_FullMethodName, get, func(authorized context.Context, req any) (any, error) {
		return startup.services.projectHandler.Get(authorized, req.(*iamv1.GetProjectRequest))
	})
	require.NoError(t, err)
	read, ok := result.(*iamv1.Project)
	require.True(t, ok)
	require.True(t, proto.Equal(&created, read), "Project.Get returns the committed project to its account owner")
}
