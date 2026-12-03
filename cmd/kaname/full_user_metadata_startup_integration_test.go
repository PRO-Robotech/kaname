// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	authorizeapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/authorize"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/testsupport/activewayin"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

func TestPublishedFullStartupUserMetadataRequiresApply(t *testing.T) {
	t.Setenv(catalogSnapshotRefreshKnob, "30000")
	var ownerPool *pgxpool.Pool
	var accountID, userID string
	f := prepareFullCRUDStartup(t, true, fullCRUDStartupOptions{
		seed: func(ctx context.Context, owner *pgxpool.Pool, actor, account string) {
			ownerPool, accountID = owner, account
			userID = seedPublishedUserMetadataTarget(t, ctx, owner, actor, account)
		},
		enroll: func(ctx context.Context, tx pgx.Tx, runtime, seat string) error {
			_, err := tx.Exec(ctx, `SELECT kaname.authority_metadata_user_install_v1($1::regrole,$2::regrole,true)`, runtime, seat)
			return err
		},
	})
	ctx := callerorigin.WithAssurance(callerorigin.With(f.actorContext(), callerorigin.PresentedCredential), "1")
	publication, err := f.owner.LoadPublicationAuthorityBundle(ctx)
	require.NoError(t, err)
	declared, err := f.owner.AddAccessLabelValues(ctx, kanamepg.AccessLabelDeclaration{
		Account: accountID, Module: "iam", Resource: "user", Key: "classification", Values: []string{"internal"},
	})
	require.NoError(t, err)

	pin, err := authorizeapp.PublicationUnary(f.profile.publication.store)
	require.NoError(t, err)
	door, err := authzguard.NewOwnDoor(authzguard.OwnDoorOptions{SelfCheck: f.services.ownGates})
	require.NoError(t, err)
	gate := door.Unary()
	invoke := func(t *testing.T, caller context.Context, req *iamv1.UpdateUserRequest) (any, error) {
		t.Helper()
		info := &grpc.UnaryServerInfo{FullMethod: iamv1.UserService_Update_FullMethodName}
		return pin(caller, req, info, func(pinned context.Context, req any) (any, error) {
			snapshot, ok := authzsnapshot.FromContext(pinned)
			require.True(t, ok)
			require.Equal(t, publication.Revision, snapshot.Revision)
			require.Equal(t, publication.Digest, snapshot.Digest)
			require.Equal(t, publication.CatalogID, snapshot.CatalogID)
			return gate(pinned, req, info, func(authorized context.Context, req any) (any, error) {
				return f.services.userHandler.Update(authorized, req.(*iamv1.UpdateUserRequest))
			})
		})
	}
	update := func(t *testing.T, req *iamv1.UpdateUserRequest) string {
		t.Helper()
		result, err := invoke(t, ctx, req)
		require.NoError(t, err)
		op, ok := result.(*operationpb.Operation)
		require.True(t, ok)
		require.NotEmpty(t, op.GetId())
		return op.GetId()
	}

	type metadataState struct {
		row, xmin, ctid            string
		audits, journal, reconcile int
	}
	read := func(t *testing.T) metadataState {
		t.Helper()
		var state metadataState
		require.NoError(t, f.runtime.QueryRow(ctx, `SELECT to_jsonb(u)::text,u.xmin::text,u.ctid::text,
            (SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_type='iam.user.updated' AND event_payload->>'resource_id'=u.id),
            (SELECT count(*) FROM ONLY kaname.resource_journal WHERE resource_kind='iam_user' AND resource_id=u.id AND event_type='UPDATED'),
            (SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox WHERE object_type='iam.user' AND object_id=u.id AND event_type='mirror.upsert')
            FROM ONLY kaname.users u WHERE u.id=$1`, userID).Scan(&state.row, &state.xmin, &state.ctid, &state.audits, &state.journal, &state.reconcile))
		return state
	}
	checkMetadata := func(t *testing.T, op *operations.Operation, protected bool) {
		t.Helper()
		metadata, err := operations.MetadataFor[*iamv1.UpdateUserMetadata](op)
		require.NoError(t, err)
		require.Equal(t, userID, metadata.GetUserId())
		require.Equal(t, accountID, metadata.GetAccountId())
		require.Equal(t, protected, metadata.GetProtectedLabels())
	}
	checkCommit := func(t *testing.T, before metadataState, done *operations.Operation, req *iamv1.UpdateUserRequest, protected bool) {
		t.Helper()
		checkMetadata(t, done, protected)
		require.NotNil(t, done.Response)
		var user iamv1.User
		require.NoError(t, done.Response.UnmarshalTo(&user))
		require.Equal(t, userID, user.GetId())
		require.Equal(t, req.GetLabels(), user.GetLabels())
		patch := map[string]map[string]string{"labels": req.GetLabels()}
		changed := []string{"labels"}
		if protected {
			require.Equal(t, req.GetAccessLabels(), user.GetAccessLabels())
			patch["access_labels"] = req.GetAccessLabels()
			changed = append(changed, "access_labels")
		} else {
			require.Empty(t, user.GetAccessLabels())
		}
		encoded, err := json.Marshal(patch)
		require.NoError(t, err)
		after := read(t)
		require.NotEqual(t, before.xmin, after.xmin)
		require.Equal(t, before.audits+1, after.audits)
		require.Equal(t, before.journal+1, after.journal)
		require.Equal(t, before.reconcile+1, after.reconcile)
		var atomic bool
		require.NoError(t, f.runtime.QueryRow(ctx, `SELECT
            o.user_access_labels AND o.done AND o.xmin=u.xmin AND o.resource_id=u.id AND o.created_by=$3
              AND o.principal_type='user' AND o.principal_id=$3 AND o.account_id=$4
              AND o.error_code IS NULL AND o.response_type=$7 AND o.response_data=$8
              AND to_jsonb(u)=($5::jsonb||$6::jsonb)
              AND (SELECT count(*) FROM ONLY kaname.resource_journal j WHERE j.xmin=u.xmin
                AND j.resource_kind='iam_user' AND j.resource_id=u.id AND j.event_type='UPDATED'
                AND j.scope=jsonb_build_array(jsonb_build_object('type','account','id',$4::text))
                AND j.payload=jsonb_build_object('id',u.id))=1
              AND (SELECT count(*) FROM ONLY kaname.audit_outbox a WHERE a.xmin=u.xmin
                AND a.event_type='iam.user.updated' AND a.tenant_account_id=$4
                AND a.event_payload=jsonb_build_object('actor',$3::text,'resource_type','user',
                  'resource_id',u.id,'account_id',$4::text,'changed_fields',to_jsonb($9::text[])))=1
              AND (SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox q WHERE q.xmin=u.xmin
                AND q.object_type='iam.user' AND q.object_id=u.id AND q.event_type='mirror.upsert')=1
            FROM ONLY kaname.users u CROSS JOIN ONLY kaname.operations o WHERE u.id=$1 AND o.id=$2`,
			userID, done.ID, f.actor, accountID, before.row, encoded, done.Response.TypeUrl, done.Response.Value, changed).Scan(&atomic))
		require.True(t, atomic, "the User, terminal operation, audit, journal and reconcile event share one transaction")
	}

	accessLabels := map[string]string{"classification": "internal"}
	ordinary := &iamv1.UpdateUserRequest{
		UserId: userID, Labels: map[string]string{"team": "ordinary"}, AccessLabels: accessLabels,
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"labels"}},
	}
	t.Run("own-door-requires-record-writer", func(t *testing.T) {
		before := read(t)
		subject := operations.WithPrincipal(ctx, operations.Principal{Type: "user", ID: userID})
		result, err := invoke(t, subject, ordinary)
		require.Equal(t, codes.PermissionDenied, status.Code(err))
		require.Nil(t, result)
		var pending int
		require.NoError(t, f.runtime.QueryRow(ctx, `SELECT count(*) FROM ONLY kaname.operations WHERE resource_id=$1`, userID).Scan(&pending))
		require.Zero(t, pending)
		require.Equal(t, before, read(t))
	})
	t.Run("ordinary-labels-without-apply", func(t *testing.T) {
		before := read(t)
		done := fullStartupAwait(t, ctx, f.ops, update(t, ordinary))
		checkCommit(t, before, done, ordinary, false)
	})
	mixed := &iamv1.UpdateUserRequest{
		UserId: userID, Labels: map[string]string{"team": "approved"}, AccessLabels: accessLabels,
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"labels", "accessLabels"}},
	}
	t.Run("protected-labels-without-apply", func(t *testing.T) {
		before := read(t)
		id := update(t, mixed)
		var denied *operations.Operation
		require.Eventually(t, func() bool {
			var err error
			denied, err = f.ops.Get(ctx, id)
			require.NoError(t, err)
			return denied.Done
		}, 20*time.Second, 20*time.Millisecond)
		checkMetadata(t, denied, true)
		require.NotNil(t, denied.Error)
		require.Equal(t, int32(codes.PermissionDenied), denied.Error.Code, denied.Error.Message)
		require.Contains(t, denied.Error.Message, "Access label apply authority denied")
		require.Nil(t, denied.Response)
		require.Equal(t, before, read(t))
	})
	t.Run("protected-labels-with-published-apply", func(t *testing.T) {
		issued, err := f.owner.IssueInitialPublishedAccessLabelApply(ctx, kanamepg.InitialAccessLabelApply{
			Account: accountID, DefinitionID: domain.AccessLabelDefinitionID(declared.ID), ExpectedRevision: declared.Revision,
		}, publication)
		require.NoError(t, err)
		require.NotEmpty(t, issued.BindingID)
		var exactApply bool
		require.NoError(t, ownerPool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM ONLY kaname.access_bindings b
           JOIN ONLY kaname.authority_role_access_label_rule ar ON ar.role_id=b.role_id
           JOIN ONLY kaname.access_binding_subjects s ON s.binding_id=b.id AND s.subject_type='user' AND s.subject_id=$5
           WHERE b.id=$1 AND b.role_id=$2 AND b.resource_type='account' AND b.resource_id=$3 AND b.status='ACTIVE'
             AND b.grant_capability_version=1 AND ar.definition_id=$4::uuid)`,
			issued.BindingID, issued.RoleID, accountID, declared.ID, f.actor).Scan(&exactApply))
		require.True(t, exactApply)
		before := read(t)
		done := fullStartupAwait(t, ctx, f.ops, update(t, mixed))
		checkCommit(t, before, done, mixed, true)
	})
}

func seedPublishedUserMetadataTarget(t *testing.T, ctx context.Context, pool *pgxpool.Pool, actor, account string) string {
	t.Helper()
	userID := ids.NewID(domain.PrefixUser)
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	_, err = tx.Exec(ctx, `INSERT INTO kaname.users(id,account_id,external_id,email,display_name,invite_status,email_verified_at,labels)
        VALUES($1,$2,$3,$4,'Published metadata target','ACTIVE',clock_timestamp(),'{"team":"baseline"}'::jsonb)`,
		userID, account, "published-metadata-"+userID, userID+"@example.test")
	require.NoError(t, err)
	activewayin.Seed(t, ctx, tx)
	_, created, err := kanamepg.NewClusterAdminGrantWriter(pool).Grant(ctx, tx, domain.GrantSubjectTypeUser, domain.SubjectID(actor), "bootstrap")
	require.NoError(t, err)
	require.True(t, created)
	parent := domain.Account{ID: domain.AccountID(account), OwnerUserID: domain.UserID(actor)}
	tuples := []service.RelationTuple{
		{User: "user:" + actor, Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID},
		{User: "account:" + account, Relation: "account", Object: "iam_user:" + userID},
	}
	for _, fact := range parent.StructuralFacts() {
		tuples = append(tuples, service.RelationTuple{User: fact.User, Relation: fact.Relation, Object: fact.Object})
	}
	require.NoError(t, kanamepg.NewFGAOutboxEmitter().EmitWriteTx(ctx, tx, tuples))
	require.NoError(t, tx.Commit(ctx))
	return userID
}
