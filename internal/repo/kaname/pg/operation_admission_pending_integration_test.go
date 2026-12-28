// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"

	"github.com/PRO-Robotech/corelib/principalwire"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/bootstrap_token"
	interactiveclient "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/interactive_client"
	roleapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/role"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/testsupport/catalogfixture"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

func TestOperationAdmissionPendingRoleUpdate(t *testing.T) {
	ctx, owner, runtime := secretSweepDatabase(t)
	// Production enrollment grants the account guard to the runtime login.
	role := pgx.Identifier{runtime.Config().ConnConfig.User}.Sanitize()
	_, err := owner.Exec(ctx, "GRANT EXECUTE ON FUNCTION kaname.operation_hold_active_account(text,uuid) TO "+role)
	require.NoError(t, err)
	logins := twoOperationLogins(t, owner)
	ops := operationRecoveryRepo(t, runtime)
	require.NoError(t, ops.RequireOperationAccountGate(ctx))

	roleID := seedAccountRole(t, ctx, owner, logins.a, "admission_gate_role")
	roleRepo := pg.New(runtime, nil)
	roleHandler := roleapp.NewHandler(nil,
		roleapp.NewUpdateRoleUseCase(roleRepo, ops, catalog.Fixed{F: catalogfixture.Facts()}), nil, nil, nil)
	roleConn, _ := operationWire(t, logins, ops, func(server *grpc.Server) {
		iamv1.RegisterRoleServiceServer(server, roleHandler)
	})
	roles := iamv1.NewRoleServiceClient(roleConn)
	human := metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+logins.first.at.Token))
	roleUpdate := &iamv1.UpdateRoleRequest{RoleId: string(roleID), Description: "changed after activation",
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"description"}}}
	const roleMetadata = "type.googleapis.com/kaname.cloud.iam.v1.UpdateRoleMetadata"
	roleState := func(description string, writes int) {
		t.Helper()
		var gotDescription string
		var operationCount, admissionCount, auditCount int
		require.NoError(t, owner.QueryRow(ctx, `
			SELECT description,
			       (SELECT count(*) FROM ONLY kaname.operations WHERE resource_id=$1 AND metadata_type=$2),
			       (SELECT count(*) FROM ONLY kaname.operation_admissions WHERE target_id=$1 AND metadata_type=$2),
			       (SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_type='iam.role.updated'
			          AND event_payload->>'resource_id'=$1)
			FROM ONLY kaname.roles WHERE id=$1`, roleID, roleMetadata).
			Scan(&gotDescription, &operationCount, &admissionCount, &auditCount))
		require.Equal(t, description, gotDescription)
		require.Equal(t, writes, operationCount)
		require.Equal(t, writes, admissionCount)
		require.Equal(t, writes, auditCount)
	}
	setOperationRecoveryGate(t, ctx, owner, true)
	roleOp, err := roles.Update(human, roleUpdate)
	require.Nil(t, roleOp)
	require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
	require.Equal(t, shared.UnavailableMessage, status.Convert(err).Message())
	roleState("account role admission_gate_role", 0)

	setOperationRecoveryGate(t, ctx, owner, false)
	roleOp, err = roles.Update(human, roleUpdate)
	require.NoError(t, err)
	updated := awaitOperation(t, ctx, ops, roleOp.GetId())
	require.Nil(t, updated.Error)
	require.Equal(t, logins.first.ctx.UserID, updated.Principal.ID)
	roleState(roleUpdate.Description, 1)
}

func TestOperationAdmissionPendingInteractiveClientCreate(t *testing.T) {
	ctx, owner, runtime := secretSweepDatabase(t)
	ops := operationRecoveryRepo(t, runtime)
	registry := pg.NewOAuthCeremonyRepo(runtime)
	provider, err := pg.NewOwnInteractiveClientProvider(registry, floorHasher(t))
	require.NoError(t, err)
	admin := authzcascade.WrapAdmitted(relverdict.NewAsker(runtime), personmarks.New(runtime))
	clientRepo := pg.NewInteractiveClientRepo(runtime)
	clientHandler := interactiveclient.NewHandler(nil, nil,
		interactiveclient.NewCreateUseCase(clientRepo, provider, ops, []string{"https://api.example.test"}, nil),
		nil, nil, admin)
	clients, _, _ := startInteractiveClientListener(t, clientHandler)
	machineID := bootstrap_token.DeriveIdentity().SvaID
	machine := metadata.NewOutgoingContext(ctx, metadata.Pairs(
		principalwire.MetaPrincipalType, "service_account", principalwire.MetaPrincipalID, machineID))
	clientCreate := &iamv1.CreateInteractiveClientRequest{Name: "admission-gate-client", RedirectUris: []string{icRedirect}}
	const clientMetadata = "type.googleapis.com/kaname.cloud.iam.v1.CreateInteractiveClientMetadata"
	clientState := func(writes int) {
		t.Helper()
		var operationCount, admissionCount, clientCount int
		require.NoError(t, owner.QueryRow(ctx, `
			SELECT (SELECT count(*) FROM ONLY kaname.operations WHERE metadata_type=$1),
			       (SELECT count(*) FROM ONLY kaname.operation_admissions WHERE metadata_type=$1),
			       (SELECT count(*) FROM ONLY kaname.interactive_clients WHERE name=$2)`, clientMetadata, clientCreate.Name).
			Scan(&operationCount, &admissionCount, &clientCount))
		require.Equal(t, writes, operationCount)
		require.Zero(t, admissionCount, "the private command does not create a public admission")
		require.Equal(t, writes, clientCount)
	}

	setOperationRecoveryGate(t, ctx, owner, true)
	clientOp, err := clients.Create(machine, clientCreate)
	require.Nil(t, clientOp)
	require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
	require.Contains(t, status.Convert(err).Message(), shared.UnavailableMessage)
	for _, diagnostic := range []string{"55000", "operation_admission_closed", "operation admission is not active"} {
		require.NotContains(t, status.Convert(err).Message(), diagnostic)
	}
	clientState(0)

	setOperationRecoveryGate(t, ctx, owner, false)
	clientOp, err = clients.Create(machine, clientCreate)
	require.NoError(t, err)
	require.True(t, clientOp.GetDone())
	require.Nil(t, clientOp.GetError())
	created, err := ops.Get(ctx, clientOp.GetId())
	require.NoError(t, err)
	require.Equal(t, "service_account", created.Principal.Type)
	require.Equal(t, machineID, created.Principal.ID)
	clientState(1)
}
