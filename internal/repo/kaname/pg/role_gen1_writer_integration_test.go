// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"sync"
	"testing"

	"github.com/PRO-Robotech/corelib/operations"
	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	roleapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/role"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

// Other background work can still use the process logger while the test
// reads the diagnostic for its completed operation.
type roleCreateLogs struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *roleCreateLogs) Write(line []byte) (int, error) {
	if !bytes.Contains(line, []byte("role create exhausted transaction attempts")) {
		return len(line), nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(line)
}

func (b *roleCreateLogs) snapshot() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bytes.Clone(b.buf.Bytes())
}

func TestRoleGen1EnrolledWriterPublicCreateUpdate(t *testing.T) {
	world := delegationUCFixture(t)
	r := world.r
	owner := lifecycleOwner(r)
	groupCreationOwner(t, r, owner)
	unrelated := roleFinalCreate(t, world, nil, "role_gen1_unrelated")
	seatPool, _, diagnostic := roleActorFiniteLogin(t, r)
	seat := kanamepg.New(seatPool, nil)

	install, err := r.admin.Begin(r.ctx)
	roleFinalCleanup(t, install)
	require.NoError(t, err)
	_, err = install.Exec(r.ctx, `SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_binding_gen1_metadata_install_v1()`)
	require.NoError(t, err)
	require.NoError(t, install.Commit(r.ctx))
	base, err := kanamepg.NewEnrolledBindingMetadataWriter(r.ctx, r.repo, seat, r.bundle)
	require.NoError(t, err)
	missing, err := kanamepg.NewEnrolledRoleMutationWriter(r.ctx, base)
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	require.Nil(t, missing)

	install, err = r.admin.Begin(r.ctx)
	roleFinalCleanup(t, install)
	require.NoError(t, err)
	_, err = install.Exec(r.ctx, `SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_role_gen1_install_v1()`)
	require.NoError(t, err)
	require.NoError(t, install.Commit(r.ctx))
	command, err := kanamepg.NewEnrolledRoleMutationWriter(r.ctx, base)
	require.NoError(t, err)

	var originalVersion string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT xmin::text FROM ONLY kaname.roles WHERE id=$1`, unrelated.ID).Scan(&originalVersion))
	for _, repo := range []*kanamepg.Repository{r.repo, seat} {
		w, err := repo.Writer(r.ctx)
		roleFinalCleanup(t, w)
		require.NoError(t, err)
		_, err = w.RolesW().Update(r.ctx, domain.Role{ID: unrelated.ID, Description: "raw"}, []string{"description"})
		require.ErrorIs(t, err, iamerr.ErrInternal)
		require.EqualError(t, err, "internal: database error: sqlstate 42501")
		require.NoError(t, w.Rollback(r.ctx))
	}
	requireRoleGuard := func(err error) {
		t.Helper()
		var blocked *pgconn.PgError
		require.ErrorAs(t, err, &blocked)
		require.Equal(t, "42501", blocked.Code)
		require.Equal(t, "role_gen1_enrolled_command", blocked.ConstraintName)
	}
	_, err = r.runtime.Exec(r.ctx, `INSERT INTO kaname.roles(id,account_id,name,permissions,rules,created_at,updated_at)
VALUES('rol_gen1_raw_rejected',$1,'gen1_raw_rejected','[]',
    '[{"module":"iam","resources":["group"],"verbs":["get"]}]',now(),now())`, r.a)
	requireRoleGuard(err)
	_, err = seatPool.Exec(r.ctx, `UPDATE ONLY kaname.roles SET description='raw' WHERE id=$1`, unrelated.ID)
	requireRoleGuard(err)

	installation, err := r.repo.InstallationAuthorityWriter(r.ctx, kaname.AuthorityRole)
	roleFinalCleanup(t, installation)
	require.NoError(t, err)
	_, _, err = installation.RolesW().UpsertSystemRole(r.ctx, domain.Role{
		ID: "rol_gen1_raw_cluster", ClusterID: domain.ClusterSingletonID, Name: "gen1_raw_cluster",
		Rules: domain.Rules{{Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}}},
	})
	require.ErrorIs(t, err, iamerr.ErrInternal)
	require.EqualError(t, err, iamerr.ErrInternal.Error())
	require.NoError(t, installation.Rollback(r.ctx))
	var version string
	var rawRoles int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT xmin::text,
 (SELECT count(*) FROM ONLY kaname.roles WHERE id IN ('rol_gen1_raw_rejected','rol_gen1_raw_cluster'))
 FROM ONLY kaname.roles WHERE id=$1`, unrelated.ID).Scan(&version, &rawRoles))
	require.Equal(t, originalVersion, version)
	require.Zero(t, rawRoles)

	handler := roleapp.NewHandler(roleapp.NewCreateRoleUseCase(r.repo, world.ops, world.source),
		roleapp.NewUpdateRoleUseCase(r.repo, world.ops, world.source).WithTupleReconciler(bindingapp.NewRoleTupleReconciler()),
		nil, nil, nil).WithRoleMutationCommand(command)
	ownerCtx, memberCtx := declarerCtx(r.ctx, world.owner), declarerCtx(r.ctx, world.member)
	for _, phase := range []string{"prepared", "active"} {
		if phase == "active" {
			require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
		}
		t.Run(phase+"-queue-writers", func(t *testing.T) {
			// Delivery and reconcile ACKs keep these modes until COMMIT.
			// Hold the writer until the final result, including every retry.
			for _, queue := range []string{"audit_outbox", "resource_reconcile_outbox"} {
				t.Run(queue, func(t *testing.T) {
					blocker, err := r.admin.Begin(r.ctx)
					require.NoError(t, err)
					roleFinalCleanup(t, blocker)
					_, err = blocker.Exec(r.ctx, "LOCK TABLE ONLY kaname."+queue+" IN ROW EXCLUSIVE MODE")
					require.NoError(t, err)
					request := &iamv1.CreateRoleRequest{AccountId: r.a, Name: "queue_" + phase + "_" + queue,
						Rules: []*iamv1.Rule{{Module: "iam", Resources: []string{"project"}, Verbs: []string{"get"}}}}
					op, err := handler.Create(ownerCtx, request)
					require.NoError(t, err)
					done := roleFinalAwaitOperation(t, world, op.GetId())
					require.Nil(t, done.Error, "terminal RPC %d under %s", done.Error.GetCode(), queue)
					var md iamv1.CreateRoleMetadata
					require.NoError(t, op.GetMetadata().UnmarshalTo(&md))
					require.Equal(t, op.GetId(), done.ID)
					version := requireRoleQueueEffects(t, world, md.RoleId, request.Name, 1)
					patch := &iamv1.UpdateRoleRequest{RoleId: md.RoleId,
						Labels:     map[string]string{"stage": "changed"},
						UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"labels"}}}
					updated, err := handler.Update(ownerCtx, patch)
					require.NoError(t, err)
					change := roleFinalAwaitOperation(t, world, updated.GetId())
					require.Nil(t, change.Error, "terminal RPC %d at label update under %s", change.Error.GetCode(), queue)
					require.NotEqual(t, op.GetId(), change.ID)
					require.Equal(t, updated.GetId(), change.ID)
					after := requireRoleQueueEffects(t, world, md.RoleId, request.Name, 2)
					require.NotEqual(t, version, after)
					_, err = handler.Update(ownerCtx, &iamv1.UpdateRoleRequest{RoleId: md.RoleId,
						ResourceVersion: version, Rules: request.Rules,
						UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"rules"}}})
					require.Equal(t, codes.FailedPrecondition, status.Code(err))
					require.Equal(t, after, requireRoleQueueEffects(t, world, md.RoleId, request.Name, 2))
					denied, err := handler.Update(memberCtx, patch)
					require.NoError(t, err)
					refusal := roleFinalAwaitOperation(t, world, denied.GetId())
					require.NotNil(t, refusal.Error)
					require.EqualValues(t, codes.PermissionDenied, refusal.Error.Code)
					require.Equal(t, after, requireRoleQueueEffects(t, world, md.RoleId, request.Name, 2))
					require.NoError(t, blocker.Rollback(r.ctx))
				})
			}
		})
		t.Run(phase, func(t *testing.T) {
			request := &iamv1.CreateRoleRequest{AccountId: r.a, Name: "gen1_public_" + phase,
				Rules: []*iamv1.Rule{{Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}}}}
			rejected, err := handler.Create(memberCtx, request)
			require.NoError(t, err)
			denied := roleFinalAwaitOperation(t, world, rejected.GetId())
			require.NotNil(t, denied.Error)
			require.EqualValues(t, codes.PermissionDenied, denied.Error.GetCode(), "%s", diagnostic.snapshot())

			created, err := handler.Create(ownerCtx, request)
			require.NoError(t, err)
			require.Nil(t, roleFinalAwaitOperation(t, world, created.GetId()).Error, "%s", diagnostic.snapshot())
			var md iamv1.CreateRoleMetadata
			require.NoError(t, created.GetMetadata().UnmarshalTo(&md))

			update := &iamv1.UpdateRoleRequest{RoleId: md.GetRoleId(), Description: "changed",
				UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"description", "rules"}},
				Rules:      []*iamv1.Rule{{Module: "iam", Resources: []string{"group"}, Verbs: []string{"list"}}}}
			rejected, err = handler.Update(memberCtx, update)
			require.NoError(t, err)
			denied = roleFinalAwaitOperation(t, world, rejected.GetId())
			require.NotNil(t, denied.Error)
			require.EqualValues(t, codes.PermissionDenied, denied.Error.GetCode(), "%s", diagnostic.snapshot())
			updated, err := handler.Update(ownerCtx, update)
			require.NoError(t, err)
			require.Nil(t, roleFinalAwaitOperation(t, world, updated.GetId()).Error, "%s", diagnostic.snapshot())
			var description string
			var verbs []string
			var audits int
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT description,
    ARRAY(SELECT verb FROM ONLY kaname.role_verb WHERE role_id=$1 ORDER BY verb),
    (SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_payload->>'resource_id'=$1)
FROM ONLY kaname.roles WHERE id=$1`, md.GetRoleId()).Scan(&description, &verbs, &audits))
			require.Equal(t, update.GetDescription(), description)
			require.Equal(t, []string{"list"}, verbs)
			require.Equal(t, 2, audits)
		})
	}

	t.Run("create-scope-contention-diagnostic", func(t *testing.T) {
		caller := globalOperationLogin(t, r.ctx, r.admin, r.runtime, world.owner, "ar303")
		ops, err := kanamepg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
		require.NoError(t, err)
		public := roleapp.NewHandler(roleapp.NewCreateRoleUseCase(r.repo, ops, world.source),
			roleapp.NewUpdateRoleUseCase(r.repo, ops, world.source), nil, nil, nil).WithRoleMutationCommand(command)
		holder, err := r.admin.Begin(r.ctx)
		require.NoError(t, err)
		roleFinalCleanup(t, holder)
		var locked string
		require.NoError(t, holder.QueryRow(r.ctx, `SELECT id FROM ONLY kaname.accounts WHERE id=$1 FOR UPDATE`, r.a).Scan(&locked))
		require.Equal(t, r.a, locked)

		var logs roleCreateLogs
		previous := slog.Default()
		slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn})))
		t.Cleanup(func() { slog.SetDefault(previous) })
		request := &iamv1.CreateRoleRequest{
			Name:           "aa07_scope_contention",
			DefinitionTier: &iamv1.DefinitionTier{TierType: "iam.account", TierId: r.a},
			Rules:          []*iamv1.Rule{{Module: "iam", Resources: []string{"project"}, Verbs: []string{"get"}}},
		}
		operation, err := public.Create(caller, request)
		require.NoError(t, err)
		completed := awaitOperation(t, r.ctx, ops, operation.GetId())
		require.EqualValues(t, codes.Aborted, completed.Error.GetCode())
		require.Equal(t, iamerr.SerializationConflictTerminalText, completed.Error.GetMessage())
		require.Empty(t, completed.Error.GetDetails())
		require.Nil(t, completed.Response)
		requireResourceOperationEffect(t, r, completed.ID, false)
		var md iamv1.CreateRoleMetadata
		require.NoError(t, operation.GetMetadata().UnmarshalTo(&md))
		require.NotEmpty(t, md.GetRoleId())
		var effects []int32
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT ARRAY[
		    (SELECT count(*) FROM ONLY kaname.roles WHERE id=$1 OR (name=$2 AND account_id=$3)),
		    (SELECT count(*) FROM ONLY kaname.role_rule_selectors WHERE role_id=$1),
		    (SELECT count(*) FROM ONLY kaname.role_verb WHERE role_id=$1),
		    (SELECT count(*) FROM ONLY kaname.role_rule_ref WHERE role_id=$1),
		    (SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_payload->>'resource_id'=$1),
		    (SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox WHERE object_type='iam.role' AND object_id=$1),
		    (SELECT count(*) FROM ONLY kaname.resource_journal WHERE resource_kind='iam_role' AND resource_id=$1)
		]::int[]`, md.GetRoleId(), request.GetName(), r.a).Scan(&effects))
		require.Equal(t, []int32{0, 0, 0, 0, 0, 0, 0}, effects)
		require.NoError(t, holder.Rollback(r.ctx))

		type attempt struct {
			Phase     string `json:"phase"`
			SQLState  string `json:"sqlstate"`
			Source    string `json:"source"`
			ElapsedNS int64  `json:"elapsed_ns"`
		}
		var reported [][]attempt
		for _, line := range bytes.Split(logs.snapshot(), []byte("\n")) {
			var record struct {
				Message  string    `json:"msg"`
				Attempts []attempt `json:"attempts"`
			}
			if json.Unmarshal(line, &record) == nil && record.Message == "role create exhausted transaction attempts" {
				reported = append(reported, record.Attempts)
				require.NotContains(t, string(line), "Gen1 role definition scope is busy")
				require.NotContains(t, string(line), operation.GetId())
				require.NotContains(t, string(line), request.Name)
				require.NotContains(t, string(line), r.a)
			}
		}
		require.Len(t, reported, 1, "one diagnostic for the terminal operation")
		require.Len(t, reported[0], 3)
		for _, row := range reported[0] {
			require.Equal(t, "reserve-role", row.Phase)
			require.Equal(t, "40001", row.SQLState)
			require.Equal(t, "definition-scope-busy", row.Source)
			require.Positive(t, row.ElapsedNS)
		}

		controlRequest := &iamv1.CreateRoleRequest{
			Name: "aa07_scope_control", DefinitionTier: request.GetDefinitionTier(), Rules: request.GetRules(),
		}
		control, err := public.Create(caller, controlRequest)
		require.NoError(t, err)
		controlResult := awaitOperation(t, r.ctx, ops, control.GetId())
		require.Nil(t, controlResult.Error)
		requireResourceOperationEffect(t, r, controlResult.ID, true)
		require.NoError(t, control.GetMetadata().UnmarshalTo(&md))
		requireRoleQueueEffects(t, world, md.GetRoleId(), controlRequest.GetName(), 1)
	})
	t.Run("verified-creation-history", func(t *testing.T) {
		caller := globalOperationLogin(t, r.ctx, r.admin, r.runtime, world.owner, "ar301")
		other := globalOperationLogin(t, r.ctx, r.admin, r.runtime, world.member, "ar302")
		ops, err := kanamepg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
		require.NoError(t, err)
		public := roleapp.NewHandler(roleapp.NewCreateRoleUseCase(r.repo, ops, world.source),
			roleapp.NewUpdateRoleUseCase(r.repo, ops, world.source), nil, nil, nil).WithRoleMutationCommand(command)
		operation, err := public.Create(caller, &iamv1.CreateRoleRequest{
			AccountId: r.a, Name: "gen1_role_history",
			Rules: []*iamv1.Rule{{Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}}},
		})
		require.NoError(t, err)
		completed := awaitOperation(t, r.ctx, ops, operation.GetId())
		require.Nil(t, completed.Error)
		requireResourceOperationEffect(t, r, completed.ID, true)
		var md iamv1.CreateRoleMetadata
		require.NoError(t, completed.Metadata.UnmarshalTo(&md))
		list := shared.NewResourceOperationsUseCase(ops, "iam.role", &operationListCheck{})
		page, _, err := list.Execute(caller, md.RoleId, 1, "")
		require.NoError(t, err)
		require.Len(t, page, 1)
		require.Equal(t, operation.GetId(), page[0].ID)
		require.Equal(t, "Create", shared.HistoryOperationToProto(&page[0]).GetDescription())
		page, _, err = list.Execute(other, md.RoleId, 1, "")
		require.NoError(t, err)
		require.Empty(t, page, "a different author cannot see the creator's operation")

		const description = "updated with a fenced attempt"
		updated, err := public.Update(caller, &iamv1.UpdateRoleRequest{
			RoleId: md.RoleId, Description: description,
			UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"description"}},
		})
		require.NoError(t, err)
		result := awaitOperation(t, r.ctx, ops, updated.GetId())
		require.Nil(t, result.Error)
		requireResourceOperationEffect(t, r, result.ID, true)
		var role iamv1.Role
		require.NoError(t, result.Response.UnmarshalTo(&role))
		require.Equal(t, description, role.GetDescription())
	})
}

func requireRoleQueueEffects(t *testing.T, w delegationUCWorld, id, name string, count int) string {
	t.Helper()
	var version string
	var exact bool
	require.NoError(t, w.r.admin.QueryRow(w.r.ctx, `
WITH audits AS (SELECT * FROM ONLY kaname.audit_outbox WHERE event_payload->>'resource_id'=$1),
     queued AS (SELECT * FROM ONLY kaname.resource_reconcile_outbox WHERE object_type='iam.role' AND object_id=$1)
SELECT xmin::text,
       account_id=$2 AND name=$3
   AND labels=CASE WHEN $5::int=1 THEN '{}'::jsonb ELSE '{"stage":"changed"}'::jsonb END
   AND (SELECT count(*)=$5 AND count(DISTINCT id)=$5 AND
       count(*) FILTER(WHERE event_type='iam.role.created' AND event_payload->>'name'=$3)=1 AND
       count(*) FILTER(WHERE event_type='iam.role.updated' AND event_payload->'changed_fields'='["labels"]'::jsonb)=$5-1
       AND count(*) FILTER(WHERE tenant_account_id=$2 AND event_payload->>'actor'=$4)=$5 FROM audits)
   AND (SELECT count(*)=$5 AND count(DISTINCT id)=$5 AND bool_and(event_type='mirror.upsert') FROM queued)
   AND (SELECT count(*)=1 AND bool_and(rule_fp=$6 AND live AND arm='anchor'
          AND object_types=ARRAY['iam.project'] AND verbs_by_type='{"iam.project":["get"]}'::jsonb
          AND resource_names='{}' AND match_labels='{}' AND match_access_labels='{}'
          AND NOT created_by_subject AND container_type IS NULL AND container_arm IS NULL
          AND container_resource_names='{}' AND container_match_labels='{}' AND container_match_access_labels='{}')
          FROM ONLY kaname.role_rule_selectors WHERE role_id=$1)
   AND (SELECT count(*)=1 AND bool_and(object_type='iam.project' AND verb='get')
          FROM ONLY kaname.role_verb WHERE role_id=$1)
   AND (SELECT count(*)=1 AND bool_and(module='iam' AND resource='project' AND verb='get')
          FROM ONLY kaname.role_rule_ref WHERE role_id=$1)
   AND NOT EXISTS (SELECT FROM ONLY kaname.role_create_binding_rule WHERE role_id=$1)
   AND NOT EXISTS (SELECT FROM ONLY kaname.role_bind_role_rule WHERE role_id=$1)
   AND NOT EXISTS (SELECT FROM ONLY kaname.role_selector_verbs_pending WHERE role_id=$1)
FROM ONLY kaname.roles WHERE id=$1`, id, w.r.a, name, w.owner, count,
		domain.Rule{Module: "iam", Resources: []string{"project"}, Verbs: []string{"get"}}.Fingerprint()).Scan(&version, &exact))
	require.True(t, exact, "role, actor, projections and both event streams must agree")
	return version
}
