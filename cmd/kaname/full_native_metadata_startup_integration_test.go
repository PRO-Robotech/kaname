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
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

func TestPublishedFullStartupNativeMetadataRequiresApply(t *testing.T) {
	t.Setenv(catalogSnapshotRefreshKnob, "30000")
	var accountID, projectID, groupID, serviceAccountID string
	startup := prepareFullCRUDStartup(t, true, fullCRUDStartupOptions{seed: func(ctx context.Context, owner *pgxpool.Pool, actor, account string) {
		// Seed the starting resources and their real structural relations
		// before publication. The Update requests still traverse the public door.
		accountID = account
		var membershipState string
		require.NoError(t, owner.QueryRow(ctx, `SELECT state::text FROM kaname.memberships
			WHERE id=kaname.membership_mirror_id($1,$2) AND user_id=$1 AND account_id=$2`, actor, account).Scan(&membershipState))
		require.Equal(t, "ACTIVE", membershipState)
		w, err := kanamepg.New(owner, nil).Writer(ctx)
		require.NoError(t, err)
		defer func() { _ = w.Rollback(context.WithoutCancel(ctx)) }()
		project, err := w.ProjectsW().Insert(ctx, domain.Project{
			ID: domain.ProjectID(ids.NewID(domain.PrefixProject)), AccountID: domain.AccountID(account), Name: "published-metadata-project",
		})
		require.NoError(t, err)
		projectID = string(project.ID)
		sa, err := w.ServiceAccountsW().Insert(ctx, domain.ServiceAccount{
			ID: domain.ServiceAccountID(ids.NewID(domain.PrefixServiceAccount)), AccountID: domain.AccountID(account), Name: "published-metadata-sa",
		})
		require.NoError(t, err)
		serviceAccountID = string(sa.ID)
		group, err := w.GroupsW().Insert(ctx, domain.Group{
			ID: domain.GroupID(ids.NewID(domain.PrefixGroup)), AccountID: domain.AccountID(account), Name: "published-metadata-group",
		})
		require.NoError(t, err)
		groupID = string(group.ID)
		parent := domain.Account{ID: domain.AccountID(account), OwnerUserID: domain.UserID(actor)}
		facts := append(parent.StructuralFacts(), project.StructuralFacts()...)
		tuples := []service.RelationTuple{
			{User: "account:" + account, Relation: "account", Object: "iam_service_account:" + serviceAccountID},
			{User: "account:" + account, Relation: "account", Object: "iam_group:" + groupID},
		}
		for _, fact := range facts {
			tuples = append(tuples, service.RelationTuple{User: fact.User, Relation: fact.Relation, Object: fact.Object})
		}
		require.NoError(t, w.EmitFGARelationWrite(ctx, tuples))
		require.NoError(t, w.Commit(ctx))
	}})
	ctx, svcs := startup.actorContext(), startup.services
	pin, err := authorizeapp.PublicationUnary(startup.profile.publication.store)
	require.NoError(t, err)
	door, err := authzguard.NewOwnDoor(authzguard.OwnDoorOptions{SelfCheck: svcs.ownGates})
	require.NoError(t, err)
	gate := door.Unary()
	call := func(t *testing.T, method string, req any, handle grpc.UnaryHandler) *operationpb.Operation {
		t.Helper()
		info := &grpc.UnaryServerInfo{FullMethod: method}
		result, err := pin(ctx, req, info, func(pinned context.Context, req any) (any, error) {
			return gate(pinned, req, info, handle)
		})
		require.NoError(t, err)
		op, ok := result.(*operationpb.Operation)
		require.True(t, ok)
		require.NotEmpty(t, op.GetId())
		return op
	}

	publication, err := startup.owner.LoadPublicationAuthorityBundle(ctx)
	require.NoError(t, err)
	require.Equal(t, startup.profile.publication.snapshot.Revision, publication.Revision)
	require.Equal(t, startup.profile.publication.snapshot.Digest, publication.Digest)
	require.Equal(t, startup.profile.publication.snapshot.CatalogID, publication.CatalogID)
	const description = "published metadata update"
	labels := map[string]string{"team": "ordinary"}
	accessLabels := map[string]string{"team": "internal"}
	patch, err := json.Marshal(map[string]any{"description": description, "labels": labels, "access_labels": accessLabels})
	require.NoError(t, err)
	mask := &fieldmaskpb.FieldMask{Paths: []string{"description", "labels", "accessLabels"}}
	for _, resource := range []struct {
		name, id, project, table, kind, audit, method string
		request                                       any
		update                                        grpc.UnaryHandler
	}{
		{
			name: "account", id: accountID, table: "accounts", kind: "account",
			audit: "iam.account.updated", method: iamv1.AccountService_Update_FullMethodName,
			request: &iamv1.UpdateAccountRequest{AccountId: accountID, Description: description, Labels: labels, AccessLabels: accessLabels, UpdateMask: mask},
			update: func(pinned context.Context, req any) (any, error) {
				return svcs.accountHandler.Update(pinned, req.(*iamv1.UpdateAccountRequest))
			},
		},
		{
			name: "project", id: projectID, project: projectID, table: "projects", kind: "project",
			audit: "iam.project.updated", method: iamv1.ProjectService_Update_FullMethodName,
			request: &iamv1.UpdateProjectRequest{ProjectId: projectID, Description: description, Labels: labels, AccessLabels: accessLabels, UpdateMask: mask},
			update: func(pinned context.Context, req any) (any, error) {
				return svcs.projectHandler.Update(pinned, req.(*iamv1.UpdateProjectRequest))
			},
		},
		{
			name: "group", id: groupID, table: "groups", kind: "iam_group",
			audit: "iam.group.updated", method: iamv1.GroupService_Update_FullMethodName,
			request: &iamv1.UpdateGroupRequest{GroupId: groupID, Description: description, Labels: labels, AccessLabels: accessLabels, UpdateMask: mask},
			update: func(pinned context.Context, req any) (any, error) {
				return svcs.groupHandler.Update(pinned, req.(*iamv1.UpdateGroupRequest))
			},
		},
		{
			name: "serviceAccount", id: serviceAccountID, table: "service_accounts", kind: "iam_service_account",
			audit: "iam.service_account.updated", method: iamv1.ServiceAccountService_Update_FullMethodName,
			request: &iamv1.UpdateServiceAccountRequest{ServiceAccountId: serviceAccountID, Description: description, Labels: labels, AccessLabels: accessLabels, UpdateMask: mask},
			update: func(pinned context.Context, req any) (any, error) {
				return svcs.serviceAccountHandler.Update(pinned, req.(*iamv1.UpdateServiceAccountRequest))
			},
		},
	} {
		t.Run(resource.name, func(t *testing.T) {
			declared, err := startup.owner.AddAccessLabelValues(ctx, kanamepg.AccessLabelDeclaration{
				Account: accountID, Project: resource.project, Module: "iam", Resource: resource.name,
				Key: "team", Values: []string{"internal"},
			})
			require.NoError(t, err)
			type metadataState struct {
				row, version               string
				audits, journal, reconcile int
			}
			read := func() metadataState {
				t.Helper()
				var state metadataState
				table := pgx.Identifier{"kaname", resource.table}.Sanitize()
				require.NoError(t, startup.runtime.QueryRow(ctx, `SELECT to_jsonb(r)::text, r.xmin::text,
 (SELECT count(*) FROM kaname.audit_outbox WHERE event_type=$2 AND event_payload->>'resource_id'=$1),
 (SELECT count(*) FROM kaname.resource_journal WHERE resource_kind=$3 AND resource_id=$1 AND event_type='UPDATED'),
 (SELECT count(*) FROM kaname.resource_reconcile_outbox WHERE object_type=$4 AND object_id=$1 AND event_type='mirror.upsert')
 FROM ONLY `+table+` r WHERE r.id=$1`, resource.id, resource.audit, resource.kind, "iam."+resource.name).
					Scan(&state.row, &state.version, &state.audits, &state.journal, &state.reconcile))
				return state
			}
			before := read()
			rejected := call(t, resource.method, resource.request, resource.update)
			var denied *operations.Operation
			require.Eventually(t, func() bool {
				var err error
				denied, err = startup.ops.Get(ctx, rejected.GetId())
				require.NoError(t, err)
				return denied.Done
			}, 20*time.Second, 20*time.Millisecond)
			require.NotNil(t, denied.Error)
			require.Equal(t, int32(codes.PermissionDenied), denied.Error.Code, denied.Error.Message)
			require.Contains(t, denied.Error.Message, "Access label apply authority denied")
			require.Nil(t, denied.Response)
			require.Equal(t, before, read(), "an admitted Update without Apply leaves all metadata and outputs intact")

			issued, err := startup.owner.IssueInitialPublishedAccessLabelApply(ctx, kanamepg.InitialAccessLabelApply{
				Account: accountID, Project: resource.project,
				DefinitionID: domain.AccessLabelDefinitionID(declared.ID), ExpectedRevision: declared.Revision,
			}, publication)
			require.NoError(t, err)
			require.NotEmpty(t, issued.BindingID)
			accepted := call(t, resource.method, resource.request, resource.update)
			done := fullStartupAwait(t, ctx, startup.ops, accepted.GetId())
			require.NotNil(t, done.Response)
			response, err := done.Response.UnmarshalNew()
			require.NoError(t, err)
			updated, ok := response.(interface {
				GetId() string
				GetDescription() string
				GetLabels() map[string]string
				GetAccessLabels() map[string]string
			})
			require.True(t, ok)
			require.Equal(t, resource.id, updated.GetId())
			require.Equal(t, description, updated.GetDescription())
			require.Equal(t, labels, updated.GetLabels())
			require.Equal(t, accessLabels, updated.GetAccessLabels())
			after := read()
			require.Equal(t, before.audits+1, after.audits)
			require.Equal(t, before.journal+1, after.journal)
			require.Equal(t, before.reconcile+1, after.reconcile)
			var exact bool
			var actor string
			var changed []string
			require.NoError(t, startup.runtime.QueryRow(ctx, `SELECT ($3::jsonb || $4::jsonb) = $5::jsonb, event_payload->>'actor',
 ARRAY(SELECT jsonb_array_elements_text(event_payload->'changed_fields'))
 FROM kaname.audit_outbox WHERE event_type=$1 AND event_payload->>'resource_id'=$2`,
				resource.audit, resource.id, before.row, patch, after.row).Scan(&exact, &actor, &changed))
			require.True(t, exact, "the committed row is the original row plus the entire approved patch")
			require.Equal(t, startup.actor, actor)
			require.ElementsMatch(t, []string{"description", "labels", "access_labels"}, changed)
		})
	}
}
