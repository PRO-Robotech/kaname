// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"

	"github.com/PRO-Robotech/corelib/operations"
	userapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

func TestUserMetadataGen1SignedOperations(t *testing.T) {
	for _, phase := range []string{"prepared", "active"} {
		t.Run(phase, func(t *testing.T) {
			r, owner := writerProtocolRigBeforePreparation(t)
			actor := bindingPublicOwner(t, r)
			user := seedMemberUser(t, r.ctx, r.admin, r.a, "signed-user-metadata")
			recipient := seedMemberUser(t, r.ctx, r.admin, r.a, "user-metadata-selector-recipient")
			_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, recipient)
			require.NoError(t, err)
			seedMembership(t, r.ctx, r.admin, domain.UserID(actor), domain.AccountID(r.a), "ACTIVE")
			seedMembership(t, r.ctx, r.admin, domain.UserID(user), domain.AccountID(r.a), "ACTIVE")
			apply, err := owner.AddAccessLabelValues(r.ctx, kanamepg.AccessLabelDeclaration{
				Account: r.a, Module: "iam", Resource: "user", Key: "classification", Values: []string{"internal"},
			})
			require.NoError(t, err)
			_, err = owner.AddAccessLabelValues(r.ctx, kanamepg.AccessLabelDeclaration{
				Account: r.a, Module: "iam", Resource: "user", Key: "review", Values: []string{"private"},
			})
			require.NoError(t, err)
			other, err := owner.AddAccessLabelValues(r.ctx, kanamepg.AccessLabelDeclaration{
				Account: r.a, Module: "iam", Resource: "account", Key: "initial_apply_other_resource", Values: []string{"private"},
			})
			require.NoError(t, err)
			binding := groupLifecycleBinding(t, r, r.a, recipient, "user_metadata_selector", domain.Rule{
				Module: "iam", Resources: []string{"user"}, Verbs: []string{"get"}, MatchLabels: map[string]string{"team": "ordinary"},
			})
			require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
			w := metadataFixtureModeWithRig(t, false, phase, r, func(r protocolRig) {
				require.NoError(t, pgx.BeginFunc(r.ctx, r.admin, func(tx pgx.Tx) error {
					if _, _, err := kanamepg.NewClusterAdminGrantWriter(r.admin).Grant(r.ctx, tx,
						domain.GrantSubjectTypeUser, domain.SubjectID(actor), actor); err != nil {
						return err
					}
					facts := append(fgaTuplesGrantSystemAdmin(actor),
						service.RelationTuple{User: "cluster:" + domain.ClusterSingletonID, Relation: "cluster", Object: "account:" + r.a},
						service.RelationTuple{User: "account:" + r.a, Relation: "account", Object: "iam_user:" + user})
					return kanamepg.NewFGAOutboxEmitter().EmitWriteTx(r.ctx, tx, facts)
				}))
			})
			initial := kanamepg.InitialAccessLabelApply{
				Account: r.a, DefinitionID: domain.AccessLabelDefinitionID(apply.ID), ExpectedRevision: apply.Revision,
			}
			_, err = r.repo.IssueInitialStagedAccountAccessLabelApply(r.ctx, initial, r.bundle)
			requireAccessDefinitionSQLState(t, err, "42501")
			stale := initial
			stale.ExpectedRevision++
			_, err = owner.IssueInitialStagedAccountAccessLabelApply(r.ctx, stale, r.bundle)
			requireAccessDefinitionSQLState(t, err, "42501")
			_, err = owner.IssueInitialStagedAccountAccessLabelApply(r.ctx, kanamepg.InitialAccessLabelApply{
				Account: r.a, DefinitionID: domain.AccessLabelDefinitionID(other.ID), ExpectedRevision: other.Revision,
			}, r.bundle)
			requireAccessDefinitionSQLState(t, err, "42501")
			issued, err := owner.IssueInitialStagedAccountAccessLabelApply(r.ctx, initial, r.bundle)
			require.NoError(t, err)
			repeated, err := owner.IssueInitialStagedAccountAccessLabelApply(r.ctx, initial, r.bundle)
			require.NoError(t, err)
			require.Equal(t, issued, repeated)
			var source bool
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT EXISTS(SELECT
				 FROM ONLY kaname.authority_initial_access_label_apply_issuance i
				 JOIN ONLY kaname.authority_role_access_label_rule p ON p.role_id=i.role_id AND p.definition_id=i.definition_id
				 JOIN ONLY kaname.access_bindings b ON b.id=i.binding_id AND b.role_id=i.role_id
				 WHERE i.definition_id=$1::uuid AND i.definition_revision=$2 AND i.account_id=$3 AND i.recipient_user_id=$4
				   AND i.role_id=$5 AND i.binding_id=$6 AND b.grant_capability_version=1
				   AND p.xmin=i.xmin AND b.xmin=i.xmin)`,
				initial.DefinitionID, initial.ExpectedRevision, r.a, actor, issued.RoleID, issued.BindingID).Scan(&source))
			require.True(t, source)
			seat, name, _ := roleActorFiniteLogin(t, r)
			seatRepo := kanamepg.New(seat, nil)
			writer, err := kanamepg.NewStagedUserMetadataWriter(r.ctx, r.repo, seatRepo, r.bundle)
			require.NoError(t, err)
			require.Nil(t, writer)
			// Configure and install each acquire their own drain in a fresh transaction.
			_, err = r.admin.Exec(r.ctx, `SELECT kaname.authority_user_gen1_metadata_install_v1($1::regrole,$2::regrole,true)`, r.role, name)
			require.NoError(t, err)
			writer, err = kanamepg.NewStagedUserMetadataWriter(r.ctx, r.repo, nil, r.bundle)
			require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
			require.Nil(t, writer)
			writer, err = kanamepg.NewStagedUserMetadataWriter(r.ctx, r.repo, seatRepo, r.bundle)
			require.NoError(t, err)
			require.NotNil(t, writer)

			t.Run("seat requires active account lookup", func(t *testing.T) {
				verifySuspensionReaderSetup(t, r, name, func() error {
					_, err := kanamepg.NewStagedUserMetadataWriter(r.ctx, r.repo, seatRepo, r.bundle)
					return err
				})
			})
			t.Run("public admission", func(t *testing.T) {
				checkSignedLabelAdmission(t, r, actor, user, writer.CreateUserAccessLabelsOperation)
			})
			ops, err := kanamepg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
			require.NoError(t, err)
			handler := userapp.NewHandler(nil, nil, userapp.NewUpdateUserUseCase(r.repo, ops), nil, nil, nil, nil).
				WithUserAccessLabelsWriter(writer)
			ctx := signedUserTestLogin(t, r, operations.Principal{Type: "user", ID: actor})
			engine := bindingStageEngine(t, r, nil)
			checkRecipient := func(want bool) {
				t.Helper()
				require.NoError(t, engine.ReconcileBinding(ctx, binding))
				allowed, err := w.door.Check(declarerCtx(r.ctx, recipient), "user:"+recipient, "v_get", "iam_user:"+user)
				require.NoError(t, err)
				require.Equal(t, want, allowed)
			}
			call := func(ctx context.Context, labels, access map[string]string, mask ...string) *operations.Operation {
				t.Helper()
				op, err := handler.Update(ctx, &iamv1.UpdateUserRequest{UserId: user, Labels: labels, AccessLabels: access,
					UpdateMask: &fieldmaskpb.FieldMask{Paths: mask}})
				require.NoError(t, err)
				return awaitOperation(t, ctx, ops, op.GetId())
			}
			snapshot := func() string {
				t.Helper()
				var img string
				require.NoError(t, r.admin.QueryRow(ctx, `SELECT jsonb_build_array(u.xmin::text,u.ctid::text,to_jsonb(u),
				 (SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_type='iam.user.updated' AND event_payload->>'resource_id'=u.id),
				 (SELECT count(*) FROM ONLY kaname.resource_journal WHERE resource_kind='iam_user' AND resource_id=u.id),
				 (SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox WHERE object_type='iam.user' AND object_id=u.id),
				 (SELECT to_jsonb(e) FROM ONLY kaname.authority_policy_epoch e WHERE e.key='user:'||u.id),
				 (SELECT to_jsonb(e) FROM ONLY kaname.authority_binding_epoch e WHERE e.scope=''))::text
				 FROM ONLY kaname.users u WHERE u.id=$1`, user).Scan(&img))
				return img
			}
			checkCommit := func(op *operations.Operation, labels, access map[string]string, protected bool, fields ...string) {
				t.Helper()
				require.Nil(t, op.Error)
				metadata, err := operations.MetadataFor[*iamv1.UpdateUserMetadata](op)
				require.NoError(t, err)
				require.Equal(t, protected, metadata.GetProtectedLabels())
				var out iamv1.User
				require.NoError(t, op.Response.UnmarshalTo(&out))
				require.Equal(t, labels, out.GetLabels())
				require.Equal(t, len(access), len(out.GetAccessLabels()))
				for k, v := range access {
					require.Equal(t, v, out.GetAccessLabels()[k])
				}
				var exact bool
				require.NoError(t, r.runtime.QueryRow(ctx, `SELECT u.xmin=o.xmin AND o.user_access_labels AND o.done AND o.execution_token IS NOT NULL
				 AND o.response_type=$3 AND o.response_data=$4 AND u.labels=$5::jsonb AND u.access_labels=$6::jsonb
				 AND (SELECT count(*) FROM ONLY kaname.audit_outbox a WHERE a.xmin=u.xmin
				      AND a.event_type='iam.user.updated' AND a.event_payload->>'resource_id'=u.id
				      AND a.event_payload->>'actor'=$7 AND a.event_payload->'changed_fields'=to_jsonb($8::text[]))=1
				 AND (SELECT count(*) FROM ONLY kaname.resource_journal j WHERE j.xmin=u.xmin
				      AND j.resource_kind='iam_user' AND j.resource_id=u.id AND j.event_type='UPDATED')=1
				 AND (SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox q WHERE q.xmin=u.xmin
				      AND q.object_type='iam.user' AND q.object_id=u.id AND q.event_type='mirror.upsert')=1
				 FROM ONLY kaname.users u CROSS JOIN ONLY kaname.operations o WHERE u.id=$1 AND o.id=$2`,
					user, op.ID, op.Response.TypeUrl, op.Response.Value, labels, access, actor, fields).Scan(&exact))
				require.True(t, exact)
			}
			checkRecipient(false)
			before := snapshot()
			labels := map[string]string{"team": "ordinary"}
			outsider := signedUserTestLogin(t, r, operations.Principal{Type: "user", ID: w.outsider})
			denied := call(outsider, labels, nil, "labels")
			require.NotNil(t, denied.Error)
			require.Equal(t, int32(codes.PermissionDenied), denied.Error.Code, denied.Error.Message)
			require.Equal(t, before, snapshot())
			request := &iamv1.UpdateUserRequest{UserId: user, Labels: labels,
				UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"labels"}}}
			admissionCounts := signedUserAdmissionCounts(t, r, user)
			setOperationRecoveryGate(t, r.ctx, r.admin, true)
			refused, err := handler.Update(ctx, request)
			require.Nil(t, refused)
			require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
			require.Equal(t, shared.UnavailableMessage, status.Convert(err).Message())
			require.Equal(t, admissionCounts, signedUserAdmissionCounts(t, r, user))
			require.Equal(t, before, snapshot())
			setOperationRecoveryGate(t, r.ctx, r.admin, false)
			admitted, err := handler.Update(ctx, request)
			require.NoError(t, err)
			committed := awaitOperation(t, ctx, ops, admitted.GetId())
			require.Equal(t, actor, committed.Principal.ID)
			checkCommit(committed, labels, map[string]string{}, false, "labels")
			checkRecipient(true)
			before = snapshot()
			labels = map[string]string{"team": "mixed"}
			denied = call(ctx, labels, map[string]string{"review": "private"}, "labels", "access_labels")
			require.NotNil(t, denied.Error)
			require.Equal(t, int32(codes.PermissionDenied), denied.Error.Code, denied.Error.Message)
			require.Equal(t, before, snapshot())
			access := map[string]string{"classification": "internal"}
			checkCommit(call(ctx, labels, access, "labels", "accessLabels"), labels, access, true, "labels", "access_labels")
			before = snapshot()
			noOp := call(ctx, labels, access, "labels", "accessLabels")
			require.Nil(t, noOp.Error)
			var unchanged iamv1.User
			require.NoError(t, noOp.Response.UnmarshalTo(&unchanged))
			require.Equal(t, labels, unchanged.GetLabels())
			require.Equal(t, access, unchanged.GetAccessLabels())
			require.NotNil(t, readOperationExecution(t, r.ctx, r.admin, noOp.ID).token)
			require.Equal(t, before, snapshot())
			require.NoError(t, owner.CloseAuthorityBundle(r.ctx))
			_, err = handler.Update(ctx, &iamv1.UpdateUserRequest{UserId: user, Labels: map[string]string{"team": "closed"}})
			require.Equal(t, codes.Unavailable, status.Code(err))
			require.Equal(t, before, snapshot())
		})
	}
}

func verifySuspensionReaderSetup(t *testing.T, r protocolRig, name string, open func() error) {
	t.Helper()
	role := pgx.Identifier{name}.Sanitize()
	// Run the same production checks after enrollment, loss and restoration.
	require.NoError(t, open())
	_, err := r.admin.Exec(r.ctx, "REVOKE SELECT ON TABLE kaname.active_account_ids FROM "+role)
	require.NoError(t, err)
	absent := open()
	_, err = r.admin.Exec(r.ctx, "GRANT SELECT ON TABLE kaname.active_account_ids TO "+role)
	require.NoError(t, err)
	require.ErrorIs(t, absent, kaname.ErrSemanticIdentityUnavailable)
	require.NoError(t, open())
}
