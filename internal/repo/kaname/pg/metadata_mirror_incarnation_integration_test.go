// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	resourceapi "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/resource_metadata"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestMirrorMetadataOperationBindsRegistration(t *testing.T) {
	f := newResourceParticipantFixtureWithGrant(t, false, true)
	r := f.r
	var pgVersion int
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT current_setting('server_version_num')::int`).Scan(&pgVersion))
	require.Equal(t, 16, pgVersion/10000)
	principal := operations.Principal{Type: "user", ID: f.member}
	groupLifecycleBinding(t, r, f.scene.Account, principal.ID, "mirror_registration_metadata_editor",
		domain.Rule{Module: "vpc", Resources: []string{"network"}, Verbs: []string{"update"}})
	var definition string
	require.NoError(t, r.admin.QueryRow(r.ctx, `INSERT INTO kaname.authority_access_label_definition
 (scope_kind,scope_id,module,resource,label_key) VALUES('account',$1,'vpc','network','team') RETURNING id::text`, f.scene.Account).Scan(&definition))
	_, err := r.admin.Exec(r.ctx, `INSERT INTO kaname.authority_access_label_value(definition_id,label_value) VALUES($1::uuid,'after')`, definition)
	require.NoError(t, err)
	seedMetadataActualApplySourceInScope(t, r, principal.ID, domain.ScopeAnchor{Type: "account", ID: f.scene.Account}, definition)
	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
	registration, _ := f.signedUC(t, nil)
	ctx := signedUserTestLogin(t, r, principal)
	ops, err := kanamepg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
	require.NoError(t, err)
	factory, err := kanamepg.NewStagedMetadataMutationWriters(r.ctx, r.repo, r.bundle)
	require.NoError(t, err)
	adapter, err := factory.InstalledResourceMetadataUpdate(r.ctx)
	require.NoError(t, err)

	for _, tc := range []struct {
		name       string
		protected  bool
		unregister bool
		register   bool
		legacy     bool
		code       codes.Code
	}{
		{name: "ordinary-after-recreation", unregister: true, register: true, code: codes.FailedPrecondition},
		{name: "protected-after-recreation", protected: true, unregister: true, register: true, code: codes.FailedPrecondition},
		{name: "removed", unregister: true, code: codes.PermissionDenied},
		{name: "legacy-admission", legacy: true, code: codes.FailedPrecondition},
		{name: "same-registration-after-upsert", register: true, code: codes.OK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const resourceType = "vpc.network"
			id := "metadata-incarnation-" + tc.name
			version := time.Now().UTC().Truncate(time.Microsecond)
			request := f.request(id, version, true)
			resourcePublicRequireNoError(t, registration.Register(f.ctx, request))
			generation := func() *string {
				t.Helper()
				var value *string
				require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT (SELECT generation::text FROM ONLY kaname.operation_live_instances
 WHERE object_type=$1 AND object_id=$2)`, resourceType, id).Scan(&value))
				return value
			}
			birth := generation()
			require.NotNil(t, birth)
			read := func() string {
				t.Helper()
				var state string
				require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT jsonb_build_object(
 'mirror',(SELECT jsonb_build_array(m.xmin::text,m.ctid::text,to_jsonb(m)) FROM ONLY kaname.resource_mirror m WHERE m.object_type=$1 AND m.object_id=$2),
 'audit',(SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_type IN ('iam.resource_metadata.labels_updated','iam.resource_metadata.access_labels_updated')
    AND event_payload->>'resource_type'=$1 AND event_payload->>'resource_id'=$2),
 'reconcile',(SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox WHERE object_type=$1 AND object_id=$2))::text`, resourceType, id).Scan(&state))
				return state
			}
			var before string
			probe := &metadataOperationProbe{writer: adapter, beforeWrite: func(_ context.Context, op string) error {
				var admitted string
				require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT mirror_generation::text FROM ONLY kaname.operation_admissions
 WHERE operation_id=$1 AND mirror AND target_type=$2 AND target_id=$3 AND account_id=$4 AND project_id=$5`,
					op, resourceType, id, f.scene.Account, f.scene.Project).Scan(&admitted))
				require.Equal(t, *birth, admitted)
				if tc.legacy {
					_, err := r.admin.Exec(r.ctx, `UPDATE ONLY kaname.operation_admissions SET mirror_generation=NULL WHERE operation_id=$1`, op)
					require.NoError(t, err)
				}
				if tc.unregister {
					resourcePublicRequireNoError(t, registration.Unregister(f.ctx, &iamv1.UnregisterResourceRequest{
						SubjectId: request.SubjectId, Relation: request.Relation, Object: request.Object,
						SourceVersion: timestamppb.New(version.Add(time.Second)),
					}))
					require.Nil(t, generation())
				}
				if tc.register {
					resourcePublicRequireNoError(t, registration.Register(f.ctx, f.request(id, version.Add(2*time.Second), true)))
					current := generation()
					require.NotNil(t, current)
					if tc.unregister {
						require.NotEqual(t, *birth, *current)
					} else {
						require.Equal(t, *birth, *current)
					}
				}
				before = read()
				return nil
			}}
			uc, err := resourceapi.NewUpdateUseCase(probe, ops)
			require.NoError(t, err)
			input := resourceapi.UpdateInput{ResourceType: resourceType, ResourceID: id,
				Labels: domain.Labels{"owner": "team-blue"}, UpdateMask: []string{"labels"}}
			if tc.protected {
				input.AccessLabels = domain.Labels{"team": "after"}
				input.UpdateMask = []string{"access_labels"}
			}
			op, err := uc.Execute(ctx, input)
			require.Equal(t, tc.code, status.Code(err), "%v", err)
			require.Equal(t, 1, probe.calls)
			if tc.code != codes.OK {
				require.Nil(t, op)
				require.Equal(t, before, read(), "stale operation changed the mirror or its outboxes")
				failed, err := ops.GetOwned(ctx, probe.id, operations.OwnerFromPrincipal(principal))
				require.NoError(t, err)
				require.True(t, failed.Done)
				require.Nil(t, failed.Response)
				require.Equal(t, int32(tc.code), failed.Error.GetCode())
				if tc.unregister && !tc.register {
					return
				}
				fresh, err := resourceapi.NewUpdateUseCase(adapter, ops)
				require.NoError(t, err)
				op, err = fresh.Execute(ctx, input)
				require.NoError(t, err)
				require.NotEqual(t, probe.id, op.ID)
			}
			require.True(t, op.Done)
			var result iamv1.ResourceMetadata
			require.NoError(t, op.Response.UnmarshalTo(&result))
			if tc.protected {
				require.Equal(t, map[string]string{"team": "after"}, result.AccessLabels)
			} else {
				require.Equal(t, map[string]string{"owner": "team-blue"}, result.Labels)
			}
		})
	}
}

func TestMirrorInstanceMigrationPreservesLegacyAdmissionAndTracksKeyChanges(t *testing.T) {
	stage, previous := historicalMigrationStage(t, "_operation_execution.sql")
	r, _ := writerProtocolRigBeforePreparation(t, migrationStage{source: stage.source, version: previous})
	const resourceType, originalID, movedID = "vpc.network", "old-mirror-instance", "moved-mirror-instance"
	_, err := r.admin.Exec(r.ctx, `INSERT INTO kaname.resource_mirror (object_type,object_id,parent_account_id)
 VALUES ($1,$2,$3)`, resourceType, originalID, r.a)
	require.NoError(t, err)
	principal := operations.Principal{Type: "user", ID: bindingPublicOwner(t, r)}
	op, err := operations.New(domain.PrefixOperationIAM, "legacy mirror metadata update",
		&iamv1.UpdateResourceMetadataMetadata{ResourceType: resourceType, ResourceId: originalID})
	require.NoError(t, err)
	require.NoError(t, operations.NewRepo(r.admin, "kaname").CreateWithPrincipal(r.ctx, op, principal))
	_, err = r.admin.Exec(r.ctx, `INSERT INTO kaname.operation_admissions
 (operation_id,issued_at,principal_type,principal_id,metadata_type,target_type,target_id,account_id,account_generation,proposed,mirror)
 SELECT o.id,o.created_at,o.principal_type,o.principal_id,o.metadata_type,$2,$3,g.object_id,g.generation,false,true
 FROM ONLY kaname.operations o CROSS JOIN ONLY kaname.operation_live_instances g
 WHERE o.id=$1 AND g.object_type='iam.account' AND g.object_id=$4`, op.ID, resourceType, originalID, r.a)
	require.NoError(t, err)

	db := stdlib.OpenDB(*r.admin.Config().ConnConfig)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	_, err = stagedMigrationProvider(t, db, stage.source).UpTo(r.ctx, stage.version)
	require.NoError(t, err)
	var pendingLegacy bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT a.mirror AND a.mirror_generation IS NULL AND NOT o.done
 FROM ONLY kaname.operation_admissions a JOIN ONLY kaname.operations o ON o.id=a.operation_id
 WHERE a.operation_id=$1 AND a.issued_at=o.created_at`, op.ID).Scan(&pendingLegacy))
	require.True(t, pendingLegacy)
	for _, invalidType := range []string{"iam.account", "vpc_network", "vpc.network.other"} {
		_, err := r.admin.Exec(r.ctx, `UPDATE ONLY kaname.operation_admissions
 SET target_type=$2,mirror_generation=gen_random_uuid() WHERE operation_id=$1`, op.ID, invalidType)
		var pgErr *pgconn.PgError
		require.ErrorAs(t, err, &pgErr)
		require.Equal(t, "operation_mirror_generation_shape", pgErr.ConstraintName)
	}

	readGeneration := func(typ, id string) *string {
		t.Helper()
		var value *string
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT (SELECT generation::text FROM ONLY kaname.operation_live_instances
 WHERE object_type=$1 AND object_id=$2)`, typ, id).Scan(&value))
		return value
	}
	original, account := readGeneration(resourceType, originalID), readGeneration("iam.account", r.a)
	require.NotNil(t, original, "Up assigns a generation to a pre-existing mirror")
	require.NotNil(t, account)
	move := func(from, to string) {
		t.Helper()
		tag, err := r.admin.Exec(r.ctx, `UPDATE ONLY kaname.resource_mirror SET object_id=$3 WHERE object_type=$1 AND object_id=$2`,
			resourceType, from, to)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
		require.Nil(t, readGeneration(resourceType, from))
	}
	move(originalID, movedID)
	moved := readGeneration(resourceType, movedID)
	require.NotNil(t, moved)
	require.NotEqual(t, original, moved)
	move(movedID, originalID)
	restored := readGeneration(resourceType, originalID)
	require.NotNil(t, restored)
	require.NotEqual(t, original, restored)
	require.Equal(t, account, readGeneration("iam.account", r.a))
}
