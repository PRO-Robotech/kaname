// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	groupapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/group"
	usertokens "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user_tokens"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

func TestOperationTarget_StandingBasicGroupChangeGen1(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	r, owner := writerProtocolRigBeforePreparation(t)
	base := context.WithoutCancel(r.ctx)
	r = bindingFunctionalRequestRig(t, r, base)
	actor, account := kac127SeedUserAndAccount(t, r.ctx, r.admin, "stgrp")
	r.a = account
	g := seedGroup(t, r.ctx, owner, domain.AccountID(account), "group-standing-gen1")
	setup, err := owner.Writer(r.ctx)
	require.NoError(t, err)
	defer func() { _ = setup.Rollback(base) }()
	require.NoError(t, setup.EmitFGARelationWrite(r.ctx, []service.RelationTuple{{
		User: "account:" + account, Relation: "account", Object: "iam_group:" + string(g.ID),
	}}))
	require.NoError(t, setup.Commit(r.ctx))
	binding := groupMetadataEditorBinding(t, r, actor, "group_standing_writer", "get", "update")
	catalog := rolePolicyCatalog(t, r)
	engine := reconcile.New(pg.NewReconcileAdapter(r.admin, catalog), slog.Default(), catalog)
	require.NoError(t, engine.ReconcileBinding(r.ctx, binding))

	const primaryID, expiringID = "uocctnr0000000000075", "uocctnr0000000000076"
	primary := mintUserCredential(t, r.admin, primaryID, actor)
	expiring := mintUserCredential(t, r.admin, expiringID, actor)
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
	metadataWriter, err := pg.NewEnrolledBindingMetadataWriter(r.ctx, r.repo, pg.New(seat, nil), r.bundle)
	require.NoError(t, err)
	enrolled, err := pg.NewEnrolledGroupMetadataWriter(r.ctx, metadataWriter)
	require.NoError(t, err)
	const groupPort = "kaname.group_operation_execute(text,text,text,text,text,text,text,timestamptz,boolean)"
	var executable, canRead bool
	require.NoError(t, seat.QueryRow(r.ctx, `SELECT has_function_privilege(current_user,$1,'EXECUTE'),
 has_any_column_privilege(current_user,'kaname.operations','SELECT,INSERT,UPDATE,REFERENCES')
 OR has_any_column_privilege(current_user,'kaname.operation_admissions','SELECT,INSERT,UPDATE,REFERENCES')`,
		groupPort).Scan(&executable, &canRead))
	require.True(t, executable)
	require.False(t, canRead)
	require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))

	ops, err := pg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
	require.NoError(t, err)
	reader, err := presentedcred.New(presentedcred.Config{
		Issuer: assertionIssuer, Audience: presentedAudience, AllowedAlgorithms: []string{tokenpolicy.AlgES256},
		Keys: issuanceKeys{}, Revocations: pg.NewMintedTokenRevocationRepo(r.runtime), RevocationCacheTTL: time.Second,
		BasicCredentials: newBasicAuthority(t, r.runtime),
	})
	require.NoError(t, err)
	handler := groupapp.NewHandler(nil, groupapp.NewUpdateGroupUseCase(r.repo, ops), nil, nil, nil, nil, nil, nil).
		WithEnrolledGroupMetadata(enrolled)
	client := groupGen1ChangeClient(t, r, reader, handler, ops)
	submit := func(secret, label string) string {
		t.Helper()
		ctx := metadata.AppendToOutgoingContext(r.ctx, presentedcred.MetadataKey, "Bearer "+secret)
		op, err := client.Update(ctx, &iamv1.UpdateGroupRequest{
			GroupId: string(g.ID), Labels: map[string]string{"display": label},
			UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"labels"}},
		})
		require.NoError(t, err)
		require.NotEmpty(t, op.GetId())
		var standing bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT execution_standing IS NOT NULL AND execution_login IS NULL
 FROM ONLY kaname.operation_admissions
 WHERE operation_id=$1 AND principal_type='user' AND principal_id=$2 AND target_type='iam.group'
   AND target_id=$3 AND account_id=$4 AND target_generation IS NOT NULL AND NOT proposed`,
			op.GetId(), actor, g.ID, account).Scan(&standing))
		require.True(t, standing, "admission must bind the Basic credential without a human SID")
		return op.GetId()
	}
	type snapshot struct {
		row                              string
		labels                           map[string]string
		audits, reconciliations, journal int64
	}
	read := func() snapshot {
		t.Helper()
		var value snapshot
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT jsonb_build_array(to_jsonb(g),g.xmin::text,g.ctid::text)::text,
 g.labels,
 (SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_type='iam.group.updated' AND event_payload->>'resource_id'=g.id),
 (SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox WHERE object_type='iam.group' AND object_id=g.id),
 (SELECT count(*) FROM ONLY kaname.resource_journal WHERE resource_kind='iam_group' AND resource_id=g.id)
 FROM ONLY kaname.groups g WHERE id=$1 AND account_id=$2`, g.ID, account).
			Scan(&value.row, &value.labels, &value.audits, &value.reconciliations, &value.journal))
		return value
	}

	r = bindingFunctionalRequestRig(t, r, base)
	before := read()
	updated := awaitOperation(t, r.ctx, ops, submit(primary, "standing-success"))
	require.Nil(t, updated.Error)
	require.NotNil(t, updated.Response)
	var result iamv1.Group
	require.NoError(t, updated.Response.UnmarshalTo(&result))
	require.Equal(t, string(g.ID), result.GetId())
	require.Equal(t, account, result.GetAccountId())
	require.Equal(t, map[string]string{"display": "standing-success"}, result.GetLabels())
	stored := read()
	require.Equal(t, result.GetLabels(), stored.labels)
	require.Equal(t, before.audits+1, stored.audits)
	require.Equal(t, before.reconciliations+1, stored.reconciliations)
	require.Equal(t, before.journal+1, stored.journal)

	requireRefused := func(id string) {
		t.Helper()
		done := awaitOperation(t, r.ctx, ops, id)
		require.EqualValues(t, codes.PermissionDenied, done.Error.GetCode(), "%v", done.Error)
		require.Nil(t, done.Response)
		require.Equal(t, stored, read())
	}
	r = bindingFunctionalRequestRig(t, r, base)
	held, err := seat.Acquire(r.ctx)
	require.NoError(t, err)
	release := sync.OnceFunc(held.Release)
	defer release()
	revoked := submit(primary, "standing-revoked")
	pending, err := ops.Get(r.ctx, revoked)
	require.NoError(t, err)
	require.False(t, pending.Done)
	revokeOps := operations.NewRepo(r.admin, "kaname")
	revoke := usertokens.NewRevokeUserTokenUseCase(pg.NewUserOAuthClientRepo(r.admin), pg.NewPoolTxBeginner(r.admin), revokeOps)
	revokeOp, err := revoke.Execute(operations.WithPrincipal(r.ctx, operations.Principal{Type: "user", ID: actor}),
		usertokens.RevokeInput{UserID: domain.UserID(actor), TokenID: primaryID})
	require.NoError(t, err)
	// The Group worker cannot finish while the seat is held.
	require.Nil(t, awaitDelegatedOperation(t, r.ctx, revokeOps, revokeOp.ID).Error)
	release()
	requireRefused(revoked)

	r = bindingFunctionalRequestRig(t, r, base)
	// This ordinary AFTER trigger follows operation_standing_change by
	// name. It observes the successful CAS and lets the held credential
	// expire before the deferred commit check. The sequence survives rollback.
	_, err = r.admin.Exec(r.ctx, `CREATE SEQUENCE kaname.test_standing_group_before_commit;
 CREATE FUNCTION kaname.test_standing_group_wait_for_expiry() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 DECLARE deadline timestamptz;
 BEGIN
  SELECT expires_at INTO STRICT deadline FROM ONLY kaname.user_oauth_clients WHERE id=TG_ARGV[0];
  IF deadline>clock_timestamp() THEN
   PERFORM nextval('kaname.test_standing_group_before_commit'::regclass);
   PERFORM pg_sleep(greatest(0,extract(epoch FROM (deadline-clock_timestamp())))::double precision);
  END IF;
  RETURN NULL;
 END $$;
 CREATE TRIGGER zz_test_standing_group_wait_for_expiry AFTER UPDATE OF done ON kaname.operations
 FOR EACH ROW WHEN (NOT OLD.done AND NEW.done AND NEW.response_data IS NOT NULL
    AND NEW.metadata_type='type.googleapis.com/kaname.cloud.iam.v1.UpdateGroupMetadata')
 EXECUTE FUNCTION kaname.test_standing_group_wait_for_expiry('uocctnr0000000000076')`)
	require.NoError(t, err)
	tag, err := r.admin.Exec(r.ctx, `UPDATE ONLY kaname.user_oauth_clients
 SET expires_at=clock_timestamp()+interval '6 seconds' WHERE id=$1`, expiringID)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	requireRefused(submit(expiring, "standing-expired-at-commit"))
	var reached bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT is_called AND last_value=1
 FROM kaname.test_standing_group_before_commit`).Scan(&reached))
	require.True(t, reached, "the admitted key must expire after the successful CAS")
}
