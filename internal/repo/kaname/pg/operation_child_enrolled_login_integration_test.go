// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	groupapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/group"
	projectapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	saapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/service_account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
)

type enrolledChildCreationClaim struct {
	*pg.OperationRepo
	arrived chan string
	release chan struct{}
}

func (c *enrolledChildCreationClaim) ClaimForExecution(ctx context.Context, id string) (bool, error) {
	select {
	case c.arrived <- id:
	case <-ctx.Done():
		return false, ctx.Err()
	}
	select {
	case <-c.release:
		return c.OperationRepo.ClaimForExecution(ctx, id)
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

type enrolledChildCreationResponse interface {
	proto.Message
	GetId() string
	GetAccountId() string
	GetName() string
}

func TestOperationTarget_EnrolledChildCreationRechecksAdmittedLogin(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	r, owner := writerProtocolRigBeforePreparation(t)
	a, _ := sevenCRUDSeedAccount(t, r, "child-create-logout")
	b, _ := sevenCRUDSeedAccount(t, r, "child-create-live")
	r.a, r.b = string(a.ID), string(b.ID)
	for _, account := range []domain.Account{a, b} {
		seedMembership(t, r.ctx, r.admin, account.OwnerUserID, account.ID, "ACTIVE")
	}
	projectCreationSeedOwnerProjection(t, r)
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	seatPool, seatName, _ := roleActorFiniteLogin(t, r)
	seat := pg.New(seatPool, nil)
	installProjectCreationGen1(t, r, seatName)
	tx, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	_, err = tx.Exec(r.ctx, `SELECT kaname.authority_protocol_drain()`)
	require.NoError(t, err)
	_, err = tx.Exec(r.ctx, `SELECT kaname.authority_group_create_install_v1($1::regrole,$2::regrole)`, r.role, seatName)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(r.ctx))
	enrollment := pg.WriterEnrollment{Bundle: r.bundle, RuntimeRole: r.role, ExecutorRole: seatName}
	require.NoError(t, owner.EnrollServiceAccountWriters(r.ctx, seat, enrollment, ""))
	require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))

	projectWriter, err := pg.NewStagedProjectCreation(r.ctx, r.repo, seat, r.bundle)
	require.NoError(t, err)
	require.NotNil(t, projectWriter)
	groupWriter, err := pg.NewStagedGroupCreation(r.ctx, r.repo, seat, r.bundle)
	require.NoError(t, err)
	require.NotNil(t, groupWriter)
	serviceAccountWriter, err := pg.NewStagedServiceAccountCreation(r.ctx, r.repo, seat, r.bundle)
	require.NoError(t, err)
	require.NotNil(t, serviceAccountWriter)
	ops, err := pg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
	require.NoError(t, err)
	live, _ := forwardedScopedOperationLogin(t, r.ctx, r.admin, string(b.OwnerUserID), "cc02", "",
		domain.OperationScope{AccountID: b.ID})
	live = edgecredential.From(live)
	require.True(t, edgecredential.CompleteReferences(live))

	for _, tc := range []struct {
		name     string
		tag      string
		call     func(context.Context, operations.Repo, domain.AccountID, string) (string, error)
		response enrolledChildCreationResponse
	}{
		{
			name: "Project", tag: "ccprj", response: new(iamv1.Project),
			call: func(ctx context.Context, repo operations.Repo, account domain.AccountID, name string) (string, error) {
				u := projectapp.NewCreateProjectUseCase(r.repo, repo).WithProjectCreateCommand(projectWriter)
				h := projectapp.NewHandler(u, nil, nil, nil, nil)
				op, err := h.Create(ctx, &iamv1.CreateProjectRequest{AccountId: string(account), Name: name})
				return op.GetId(), err
			},
		},
		{
			name: "Group", tag: "ccgrp", response: new(iamv1.Group),
			call: func(ctx context.Context, repo operations.Repo, account domain.AccountID, name string) (string, error) {
				u := groupapp.NewCreateGroupUseCase(r.repo, repo).WithGroupCreationWriter(groupWriter)
				h := groupapp.NewHandler(u, nil, nil, nil, nil, nil, nil, nil)
				op, err := h.Create(ctx, &iamv1.CreateGroupRequest{AccountId: string(account), Name: name})
				return op.GetId(), err
			},
		},
		{
			name: "ServiceAccount", tag: "ccsvc", response: new(iamv1.ServiceAccount),
			call: func(ctx context.Context, repo operations.Repo, account domain.AccountID, name string) (string, error) {
				u := saapp.NewCreateServiceAccountUseCase(r.repo, repo).WithServiceAccountCreateCommand(serviceAccountWriter)
				h := saapp.NewHandler(u, nil, nil, nil, nil, nil, nil)
				op, err := h.Create(ctx, &iamv1.CreateServiceAccountRequest{AccountId: string(account), Name: name})
				return op.GetId(), err
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caller, session := forwardedScopedOperationLogin(t, r.ctx, r.admin, string(a.OwnerUserID), tc.tag, "",
				domain.OperationScope{AccountID: a.ID})
			gate := &enrolledChildCreationClaim{OperationRepo: ops, arrived: make(chan string, 1), release: make(chan struct{})}
			release := sync.OnceFunc(func() { close(gate.release) })
			t.Cleanup(release)
			caller = edgecredential.From(caller)
			require.True(t, edgecredential.CompleteReferences(caller))
			opID, err := tc.call(caller, gate, a.ID, "logout-before-create")
			require.NoError(t, err)
			require.NotEmpty(t, opID)
			select {
			case claimed := <-gate.arrived:
				require.Equal(t, opID, claimed)
			case <-time.After(5 * time.Second):
				t.Fatal("worker never reached the claim")
			}
			pending, err := ops.Get(r.ctx, opID)
			require.NoError(t, err)
			require.False(t, pending.Done)
			id := requireEnrolledChildCreationReceipt(t, r, opID, a, false)

			sessions, err := pg.NewHumanSessionRepo(r.admin).Writer(r.ctx)
			require.NoError(t, err)
			defer func() { _ = sessions.Rollback(r.ctx) }()
			ended, err := sessions.EndSession(r.ctx, session.ID, time.Now().UTC(), domain.RevokeReasonLogout)
			require.NoError(t, err)
			require.True(t, ended)
			require.NoError(t, sessions.Commit(r.ctx))

			world := sevenCRUDPublicWorld{r: r, ctx: r.ctx}
			before := sevenCRUDSnapshot(t, world)
			release()
			refused := awaitOperation(t, r.ctx, ops, opID)
			require.EqualValues(t, codes.PermissionDenied, refused.Error.GetCode(), "%v", refused.Error)
			require.Nil(t, refused.Response)
			require.Equal(t, id, requireEnrolledChildCreationReceipt(t, r, opID, a, false))
			require.False(t, enrolledChildExists(t, r, id, a.ID))
			require.Equal(t, before, sevenCRUDSnapshot(t, world), "denial must leave resource, grants, audit and queues unchanged")

			const name = "live-after-other-logout"
			successID, err := tc.call(live, ops, b.ID, name)
			require.NoError(t, err)
			require.NotEmpty(t, successID)
			created := awaitOperation(t, r.ctx, ops, successID)
			require.Nil(t, created.Error)
			require.NotNil(t, created.Response)
			require.NoError(t, created.Response.UnmarshalTo(tc.response))
			createdID := requireEnrolledChildCreationReceipt(t, r, successID, b, true)
			require.Equal(t, createdID, tc.response.GetId())
			require.Equal(t, string(b.ID), tc.response.GetAccountId())
			require.Equal(t, name, tc.response.GetName())
			require.True(t, enrolledChildExists(t, r, createdID, b.ID))
		})
	}
}

func requireEnrolledChildCreationReceipt(t *testing.T, r protocolRig, operation string, account domain.Account, committed bool) string {
	t.Helper()
	var id, foundAccount, principal string
	var captured, proof, bound, live bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT a.target_id, a.account_id, a.principal_id,
     a.execution_login IS NOT NULL, a.write_proof IS NOT NULL, a.target_generation IS NOT NULL,
     EXISTS (SELECT FROM ONLY kaname.operation_live_instances i
             WHERE i.object_type=a.target_type AND i.object_id=a.target_id)
     FROM ONLY kaname.operation_admissions a WHERE a.operation_id=$1 AND a.principal_type='user'`, operation).
		Scan(&id, &foundAccount, &principal, &captured, &proof, &bound, &live))
	require.NotEmpty(t, id)
	require.Equal(t, string(account.ID), foundAccount)
	require.Equal(t, string(account.OwnerUserID), principal)
	require.True(t, captured, "admission must bind the session to the operation")
	require.Equal(t, !committed, proof)
	require.Equal(t, committed, bound)
	require.Equal(t, committed, live)
	return id
}

func enrolledChildExists(t *testing.T, r protocolRig, id string, account domain.AccountID) bool {
	t.Helper()
	var exists bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT EXISTS (
     SELECT FROM ONLY kaname.projects WHERE id=$1 AND account_id=$2
     UNION ALL SELECT FROM ONLY kaname.groups WHERE id=$1 AND account_id=$2
     UNION ALL SELECT FROM ONLY kaname.service_accounts WHERE id=$1 AND account_id=$2)`, id, account).Scan(&exists))
	return exists
}
