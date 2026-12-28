// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"net"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/principalwire"
	internalops "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestOperationExecutionInternalListenerReadOnly(t *testing.T) {
	fixture := newInstallationBootstrapWorld(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	owner := fixture.world.pool
	runtime := fullStartupRuntimePool(t, ctx, owner)
	var version int
	require.NoError(t, runtime.QueryRow(ctx, `SELECT current_setting('server_version_num')::integer`).Scan(&version))
	require.Equal(t, 16, version/10000)

	// The same authenticated administrator owns the project operation. Leave it
	// pending so the listener is tested against an operation that can be canceled.
	actor, cancelActor := context.WithTimeout(fixture.principal, 30*time.Second)
	defer cancelActor()
	var account string
	require.NoError(t, owner.QueryRow(ctx, `SELECT account_id FROM ONLY kaname.users WHERE id=$1`, fixture.world.user).Scan(&account))
	project := ids.NewID(domain.PrefixProject)
	_, err := owner.Exec(ctx, `INSERT INTO kaname.projects (id,account_id,name) VALUES ($1,$2,'operation-listener-test')`, project, account)
	require.NoError(t, err)
	repo, err := kanamepg.NewOperationRepo(runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(runtime, "kaname")))
	require.NoError(t, err)
	op, err := operations.NewFromContext(actor, domain.PrefixOperationIAM, "Update project", &iamv1.UpdateProjectMetadata{ProjectId: project, AccountId: account})
	require.NoError(t, err)
	require.NoError(t, repo.Create(actor, op))
	var pending bool
	require.NoError(t, owner.QueryRow(ctx, `SELECT NOT o.done AND o.execution_due_at IS NOT NULL AND a.target_generation IS NOT NULL
		FROM ONLY kaname.operations o JOIN ONLY kaname.operation_admissions a ON a.operation_id=o.id
		WHERE o.id=$1 AND a.target_id=$2 AND a.principal_id=o.principal_id`, op.ID, project).Scan(&pending))
	require.True(t, pending)
	readRow := func() [2]string {
		t.Helper()
		var row [2]string
		require.NoError(t, owner.QueryRow(ctx, `SELECT o.xmin::text,to_jsonb(o)::text FROM ONLY kaname.operations o WHERE o.id=$1`, op.ID).Scan(&row[0], &row[1]))
		return row
	}
	before := readRow()

	logger := quietLogger()
	registry, err := seed.LoadPermissionRegistry(ctx, logger)
	require.NoError(t, err)
	marks := personmarks.New(runtime)
	relations := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(runtime, fixture.model.plans), marks)
	services := &services{
		internalOperationsHandler: internalops.NewHandler(internalops.NewListIamOperationsUseCase(repo).WithAdminChecker(relations)),
	}
	cfg := fwdCfg(acrTestGatewaySAN)
	roster := testModuleRoster()
	gatewayMethods := authzguard.GatewayFrontedInternalRPCs()
	chain := append([]grpc.UnaryServerInterceptor{authzguard.DenyDetailUnary(registry)}, identityUnary(cfg)...)
	chain = append(chain,
		authzguard.NewCallerPolicy(true, gatewayMethods).WithModuleRoster(roster).Unary(),
		authzguard.NewAddressGate(marks).Unary(),
		authzguard.NewSystemViewerFloor(relations, authzguard.ReadFloorRPCs()).WithModuleRoster(roster).WithProductionMode(true).Unary(),
		authzguard.NewACRFloor(registry, gatewayMethods).WithProductionMode(true).Unary(),
	)
	serverTLS, clientTLS := secondLockTLS(t, acrTestGatewaySAN)
	server := grpcsrv.NewServer(grpc.Creds(credentials.NewTLS(serverTLS)), grpc.ChainUnaryInterceptor(chain...))
	_, internalLimits, err := admissionLimits(cfg)
	require.NoError(t, err)
	admission, err := newInternalAdmissions(internalLimits, instanceAdmissionLimits(internalLimits))
	require.NoError(t, err)
	registerInternalServices(admission.internalRegistrar(server), services, runtime, cfg, logger)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(server.Stop)
	go func() { _ = server.Serve(listener) }()
	conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(clientTLS)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	login, ok, err := authzguard.ResolveOperationLogin(actor, kanamepg.NewHumanSessionRepo(runtime))
	require.NoError(t, err)
	require.True(t, ok)
	acr, ok := callerorigin.AssuranceFrom(actor)
	require.True(t, ok)
	call := metadata.NewOutgoingContext(ctx, metadata.Pairs(
		principalwire.MetaPrincipalType, login.Principal.Type,
		principalwire.MetaPrincipalID, login.Principal.ID,
		principalwire.MetaTokenACR, acr,
		edgecredential.MetaSessionID, string(login.Session),
		principalwire.MetaTokenJti, login.CredentialID,
	))
	page, err := iamv1.NewInternalOperationsServiceClient(conn).ListIamOperations(call, &iamv1.ListIamOperationsRequest{AccountId: account})
	require.NoError(t, err)
	require.Len(t, page.GetOperations(), 1)
	listed := page.GetOperations()[0]
	require.Equal(t, op.ID, listed.GetId())
	require.False(t, listed.GetDone())
	require.Equal(t, before, readRow(), "internal list must leave the operation row unchanged")

	reply, err := operationpb.NewOperationServiceClient(conn).Cancel(call, &operationpb.CancelOperationRequest{OperationId: op.ID})
	require.Equal(t, codes.Unimplemented, status.Code(err), "%v", err)
	require.Nil(t, reply)
	require.Equal(t, before, readRow(), "Cancel on the internal listener must leave the operation row unchanged")
}
