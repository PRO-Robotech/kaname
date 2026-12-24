// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	groupapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/group"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/tokensigner"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

func TestGroupChangeGen1EnrolledPublicUpdate(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	r, owner := writerProtocolRigBeforePreparation(t)
	base := context.WithoutCancel(r.ctx)
	logins := twoOperationLogins(t, r.admin)
	r.a = string(logins.a)
	r = bindingFunctionalRequestRig(t, r, base)
	actor := logins.first.ctx.UserID
	g := seedGroup(t, r.ctx, owner, logins.a, "group-gen1-public-admission")
	writer, err := owner.Writer(r.ctx)
	require.NoError(t, err)
	defer func() { _ = writer.Rollback(base) }()
	require.NoError(t, writer.EmitFGARelationWrite(r.ctx, []service.RelationTuple{
		{User: "account:" + r.a, Relation: "account", Object: "iam_group:" + string(g.ID)},
	}))
	require.NoError(t, writer.Commit(r.ctx))
	team := declareGroupCreationLabel(t, r, owner, r.a, "team")
	seedMetadataActualApplySourceInScope(t, r, actor, domain.ScopeAnchor{Type: "account", ID: r.a}, team)
	editGrant := groupMetadataEditorBinding(t, r, actor, "group_gen1_public_writer", "get", "update")
	native := rolePolicyCatalog(t, r)
	engine := reconcile.New(kanamepg.NewReconcileAdapter(r.admin, native), slog.Default(), native)
	require.NoError(t, engine.ReconcileBinding(r.ctx, editGrant))

	// The public update requires ACR1. Issue it from the test ceremony's
	// existing password session and bind this issuance to that same family.
	token, err := logins.rig.signer.Sign(r.ctx, tokensigner.Request{
		Subject: actor, Audience: []string{presentedAudience}, TokenType: tokenpolicy.TokenTypeAccess, TTL: assertionTokenTTL,
		Claims: map[string]any{domain.ClaimPrincipalType: "user", domain.ClaimPrincipalID: actor, "acr": "1"},
	})
	require.NoError(t, err)
	require.NoError(t, logins.rig.recorder.RecordAccessToken(r.ctx, token.JTI, logins.first.ctx.FamilyID, token.IssuedAt, token.ExpiresAt))

	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	seatPool, _, _ := roleActorFiniteLogin(t, r)
	seatConfig := seatPool.Config()
	seatConfig.MinConns, seatConfig.MaxConns = 0, 1
	seat, err := pgxpool.NewWithConfig(r.ctx, seatConfig)
	require.NoError(t, err)
	t.Cleanup(seat.Close)
	install, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	defer func() { _ = install.Rollback(base) }()
	_, err = install.Exec(r.ctx, `SELECT kaname.authority_protocol_drain()`)
	require.NoError(t, err)
	_, err = install.Exec(r.ctx, `SELECT kaname.authority_binding_gen1_metadata_install_v1()`)
	require.NoError(t, err)
	_, err = install.Exec(r.ctx, `SELECT kaname.authority_group_gen1_metadata_install_v1()`)
	require.NoError(t, err)
	require.NoError(t, install.Commit(r.ctx))
	seatRepo := kanamepg.New(seat, nil)
	baseWriter, err := kanamepg.NewEnrolledBindingMetadataWriter(r.ctx, r.repo, seatRepo, r.bundle)
	require.NoError(t, err)
	enrolled, err := kanamepg.NewEnrolledGroupMetadataWriter(r.ctx, baseWriter)
	require.NoError(t, err)
	const port = "kaname.group_operation_execute(text,text,text,text,text,text,text,timestamptz,boolean)"
	var canExecute, canRead bool
	require.NoError(t, seat.QueryRow(r.ctx, "SELECT has_function_privilege(current_user,$1,'EXECUTE'),"+
		"has_any_column_privilege(current_user,'kaname.operations','SELECT,INSERT,UPDATE,REFERENCES')"+
		" OR has_any_column_privilege(current_user,'kaname.operation_admissions','SELECT,INSERT,UPDATE,REFERENCES')", port).Scan(&canExecute, &canRead))
	require.True(t, canExecute)
	require.False(t, canRead)
	require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))

	ops, err := kanamepg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
	require.NoError(t, err)
	handler := groupapp.NewHandler(nil, groupapp.NewUpdateGroupUseCase(r.repo, ops), nil, nil, nil, nil, nil, nil).
		WithEnrolledGroupMetadata(enrolled)
	client := groupGen1ChangeClient(t, r, logins.reader, handler, ops)
	type snapshot struct {
		row                              string
		labels, accessLabels             map[string]string
		audits, reconciliations, journal int64
	}
	read := func() snapshot {
		t.Helper()
		var value snapshot
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT jsonb_build_array(to_jsonb(g),g.xmin::text,g.ctid::text)::text,
    g.labels, g.access_labels,
    (SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.group.updated' AND event_payload->>'resource_id'=g.id),
    (SELECT count(*) FROM kaname.resource_reconcile_outbox WHERE object_type='iam.group' AND object_id=g.id),
    (SELECT count(*) FROM kaname.resource_journal WHERE resource_kind='iam_group' AND resource_id=g.id)
 FROM ONLY kaname.groups g WHERE id=$1 AND account_id=$2`, g.ID, r.a).
			Scan(&value.row, &value.labels, &value.accessLabels, &value.audits, &value.reconciliations, &value.journal))
		return value
	}
	call := func(mask string, labels, accessLabels map[string]string) string {
		t.Helper()
		ctx := metadata.AppendToOutgoingContext(r.ctx, presentedcred.MetadataKey, "Bearer "+token.Token)
		op, err := client.Update(ctx, &iamv1.UpdateGroupRequest{
			GroupId: string(g.ID), Labels: labels, AccessLabels: accessLabels, UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{mask}},
		})
		require.NoError(t, err)
		require.NotEmpty(t, op.GetId())
		var bound bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT EXISTS (SELECT FROM ONLY kaname.operation_admissions
 WHERE operation_id=$1 AND principal_type='user' AND principal_id=$2 AND target_type='iam.group'
   AND target_id=$3 AND account_id=$4 AND octet_length(execution_login)>0)`, op.GetId(), actor, g.ID, r.a).Scan(&bound))
		require.True(t, bound, "the operation must be bound to the authenticated session")
		return op.GetId()
	}
	success := func(id string, wantLabels, wantAccessLabels map[string]string) snapshot {
		t.Helper()
		done := awaitOperation(t, r.ctx, ops, id)
		require.True(t, done.Done)
		require.Nil(t, done.Error)
		require.NotNil(t, done.Response)
		var response iamv1.Group
		require.NoError(t, done.Response.UnmarshalTo(&response))
		require.Equal(t, string(g.ID), response.GetId())
		require.Equal(t, r.a, response.GetAccountId())
		require.Equal(t, wantLabels, response.GetLabels())
		if len(wantAccessLabels) == 0 {
			require.Empty(t, response.GetAccessLabels())
		} else {
			require.Equal(t, wantAccessLabels, response.GetAccessLabels())
		}
		stored := read()
		require.Equal(t, wantLabels, stored.labels)
		if len(wantAccessLabels) == 0 {
			require.Empty(t, stored.accessLabels)
		} else {
			require.Equal(t, wantAccessLabels, stored.accessLabels)
		}
		return stored
	}
	expectEffects := func(before, after snapshot) {
		t.Helper()
		require.Equal(t, before.audits+1, after.audits)
		require.Equal(t, before.reconciliations+1, after.reconciliations)
		require.Equal(t, before.journal+1, after.journal)
	}

	r = bindingFunctionalRequestRig(t, r, base)
	labels := map[string]string{"display": "general"}
	before := read()
	ordinary := success(call("labels", labels, nil), labels, nil)
	expectEffects(before, ordinary)
	require.Equal(t, ordinary, success(call("labels", labels, nil), labels, nil))
	accessLabels := map[string]string{"team": "private"}
	protected := success(call("accessLabels", nil, accessLabels), labels, accessLabels)
	expectEffects(ordinary, protected)
	require.Equal(t, protected, success(call("accessLabels", nil, accessLabels), labels, accessLabels))

	r = bindingFunctionalRequestRig(t, r, base)
	// Hold the only executor connection. The real worker can receive the
	// command but cannot begin its prepared attempt before session revocation.
	held, err := seat.Acquire(r.ctx)
	require.NoError(t, err)
	release := sync.OnceFunc(held.Release)
	defer release()
	denied := call("labels", map[string]string{"display": "after-revocation"}, nil)
	pending, err := ops.Get(r.ctx, denied)
	require.NoError(t, err)
	require.False(t, pending.Done)
	sessionWriter, err := kanamepg.NewHumanSessionRepo(r.admin).Writer(r.ctx)
	require.NoError(t, err)
	defer func() { _ = sessionWriter.Rollback(base) }()
	ended, err := sessionWriter.EndSession(r.ctx, domain.HumanSessionID(logins.first.ctx.SessionID), time.Now().UTC(), domain.RevokeReasonLogout)
	require.NoError(t, err)
	require.True(t, ended)
	require.NoError(t, sessionWriter.Commit(r.ctx))
	release()
	done := awaitOperation(t, r.ctx, ops, denied)
	require.NotNil(t, done.Error)
	require.EqualValues(t, codes.PermissionDenied, done.Error.Code, "%v", done.Error)
	require.Nil(t, done.Response)
	require.Equal(t, protected, read())
}

func groupGen1ChangeClient(t *testing.T, r protocolRig, reader *presentedcred.Reader, handler *groupapp.Handler, ops *kanamepg.OperationRepo) iamv1.GroupServiceClient {
	t.Helper()
	plans, err := authzmodel.New(r.bundle.ModelSource())
	require.NoError(t, err)
	primary := kanamepg.NewPrimaryAccountDecisions(r.runtime, plans)
	door, err := authzguard.NewOwnDoor(authzguard.OwnDoorOptions{SelfCheck: primary, ObjectDecisions: primary})
	require.NoError(t, err)
	permissions, err := seed.LoadPermissionRegistry(r.ctx, slog.Default())
	require.NoError(t, err)
	policy := authzguard.NewPublicCallerPolicy(true, authzguard.PublicPeerCallableRPCs(), permissions, presentedcred.Presented)
	identity := grpcsrv.PrincipalExtractUnary(grpcsrv.NewTrustDomain(""), grpcsrv.NewTrustedForwarders())
	server := grpc.NewServer(grpc.ChainUnaryInterceptor(
		reader.UnaryOver(identity), policy.Unary(), authzguard.NewAddressGate(personmarks.New(r.runtime)).Unary(),
		shared.OperationReplyUnary(ops.PublicReads()), door.Unary(),
	))
	iamv1.RegisterGroupServiceServer(server, handler)
	listener := bufconn.Listen(1 << 20)
	t.Cleanup(func() { _ = listener.Close() })
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient("passthrough:///group-gen1-public", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return iamv1.NewGroupServiceClient(conn)
}
