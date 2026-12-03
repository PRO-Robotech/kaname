// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	projectapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

func TestFullProjectProtectedUpdateRechecksApplyAfterWait(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		revoke bool
	}{{"rollback", false}, {"commit_revoke", true}} {
		t.Run(scenario.name, func(t *testing.T) {
			r, owner := writerProtocolRigBeforePreparation(t)
			base := context.WithoutCancel(r.ctx)
			project := seedMetadataActualProject(t, r, "metadata-apply-wait")
			actor := seedMemberUser(t, r.ctx, r.admin, r.a, "project-update-wait-editor")
			recipient := seedMemberUser(t, r.ctx, r.admin, r.a, "project-update-wait-recipient")
			_, err := r.admin.Exec(r.ctx, `UPDATE ONLY kaname.users SET email_verified_at=clock_timestamp() WHERE id=ANY($1::text[])`, []string{actor, recipient})
			require.NoError(t, err)
			definition := seedMetadataActualProjectDefinition(t, r, project.ID)
			apply := seedMetadataActualApplyForSubject(t, r, domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(actor)},
				domain.ScopeAnchor{Type: "project", ID: string(project.ID)}, "project_update_wait_apply", nil, definition)
			carrier := groupLifecycleBinding(t, r, r.a, recipient, "project_update_wait_reader", domain.Rule{
				Module: "iam", Resources: []string{"project"}, Verbs: []string{"get"},
				MatchAccessLabels: map[string]string{"classification": "internal"},
			})
			targetRole := bindingRow(t, r, carrier).RoleID
			editor := seedAccountMetadataAuthorizer(t, r, actor, "project_update_wait_editor", domain.Rules{
				{Module: "iam", Resources: []string{"project"}, Verbs: []string{"update"}},
				{Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"create"}},
				{Module: "iam", Resources: []string{"role"}, ResourceNames: []string{string(targetRole)}, Verbs: []string{"bind"}},
			})
			r = bindingFunctionalRequestRig(t, r, base)
			require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
			full, _ := fullContractActivate(t, r)
			r.repo = full
			engine := bindingStageEngine(t, r, nil)
			require.NoError(t, engine.ReconcileBinding(r.ctx, editor))
			require.NoError(t, engine.ReconcileBinding(r.ctx, carrier))
			plans, err := authzmodel.New(r.bundle.ModelSource())
			require.NoError(t, err)
			door := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(r.runtime, plans), personmarks.New(r.runtime))
			check := func(user, relation string, want bool) {
				t.Helper()
				allowed, err := door.Check(r.ctx, "user:"+user, relation, "project:"+string(project.ID))
				require.NoError(t, err)
				require.Equal(t, want, allowed, "%s", relation)
			}
			check(actor, "v_update", true)
			check(actor, "admin", false)
			check(recipient, "v_get", false)

			r = bindingFunctionalRequestRig(t, r, base)
			trace := &projectApplyApprovalTrace{metadataActualQueryTrace: metadataActualQueryTrace{test: t}}
			cfg := r.runtime.Config()
			cfg.ConnConfig.Tracer = trace
			pool, err := pgxpool.NewWithConfig(r.ctx, cfg)
			require.NoError(t, err)
			t.Cleanup(pool.Close)
			requestRig := r
			requestRig.repo = kanamepg.New(pool, nil)
			repo, _ := fullContractRepository(t, requestRig)
			factory, err := kanamepg.NewMetadataMutationWriters(r.ctx, repo, r.bundle)
			require.NoError(t, err)
			ports, err := factory.WithInstalledAccessLabels(r.ctx)
			require.NoError(t, err)
			require.Implements(t, (*kaname.ProjectAccessLabelsWriterFactory)(nil), ports)
			ops := operations.NewRepo(pool, "kaname")
			update := projectapp.NewUpdateProjectUseCase(repo, ops).WithRelationStore(door, nil).WithProjectMetadataWriter(ports)
			handler := projectapp.NewHandler(nil, update, nil, nil, nil)
			reader := metadataActualReadbackLogin(t, r)
			ids := []string{string(project.ID)}
			before := metadataActualProjectSnapshot(t, r, ids)
			queueBefore := projectApplyWaitEffects(t, r, project.ID)
			var original string
			require.NoError(t, reader.QueryRow(r.ctx, `SELECT to_jsonb(p)::text FROM kaname.projects p WHERE id=$1`, project.ID).Scan(&original))
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), 5*time.Second)
				defer cancel()
				require.NoError(t, operations.Wait(ctx))
			})

			intent := r.intent(r.a)
			intent.Kind = kaname.AuthorityBinding
			holderCtx := context.WithValue(r.ctx, projectApplyHolderKey{}, string(apply))
			revoke, err := repo.ParticipantAuthorityWriter(holderCtx, intent)
			require.NoError(t, err)
			defer policyFixtureRollback(revoke)
			changed, err := revoke.AccessBindingsW().RevokeGuarded(holderCtx, apply, domain.UserID(bindingPublicOwner(t, r)))
			require.NoError(t, err)
			require.Equal(t, domain.AccessBindingStatusRevoked, changed.Status)
			require.Equal(t, domain.AccessBindingStatusActive, bindingRow(t, r, apply).Status)
			op, err := handler.Update(declarerCtx(r.ctx, actor), &iamv1.UpdateProjectRequest{
				ProjectId: string(project.ID), AccessLabels: map[string]string{"classification": "internal"},
				UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"accessLabels"}},
			})
			require.NoError(t, err)
			holderPID := trace.holderPID.Load()
			require.NotZero(t, holderPID, "the trace must identify the backend that revoked the binding")
			observed := assert.Eventually(t, func() bool {
				waiterPID := trace.entryPID.Load()
				if waiterPID == 0 || !trace.entryGlobal.Load() {
					return false
				}
				var blocked bool
				err := r.admin.QueryRow(r.ctx, `SELECT EXISTS (
 SELECT FROM pg_catalog.pg_locks waiting
 JOIN pg_catalog.pg_locks held ON held.pid=$1 AND held.granted
  AND held.locktype=waiting.locktype AND held.database=waiting.database
  AND held.classid=waiting.classid AND held.objid=waiting.objid AND held.objsubid=waiting.objsubid
 WHERE waiting.pid=$2 AND NOT waiting.granted
  AND waiting.locktype='advisory' AND waiting.classid=1262569283::oid
  AND waiting.objid=0::oid AND waiting.objsubid=2
  AND waiting.mode='ExclusiveLock' AND held.mode='ShareLock'
  AND $1=ANY(pg_catalog.pg_blocking_pids(waiting.pid)))`, int32(holderPID), int32(waiterPID)).Scan(&blocked)
				return err == nil && blocked
			}, 5*time.Second, 10*time.Millisecond, "protected Update must wait at the cluster fence shared by the account-scoped Apply revoke")
			if !observed {
				var locks string
				lockErr := r.admin.QueryRow(r.ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(l)),'[]'::jsonb)::text
 FROM (SELECT pid, granted, classid, objid, objsubid, mode FROM pg_catalog.pg_locks
       WHERE locktype='advisory' AND pid IN ($1,$2) ORDER BY pid,classid,objid LIMIT 24) l`,
					int32(holderPID), int32(trace.entryPID.Load())).Scan(&locks)
				failed, readErr := ops.Get(r.ctx, op.GetId())
				if readErr == nil && failed != nil {
					t.Logf("protected operation at barrier failure: done=%t, error=%v", failed.Done, failed.Error)
				}
				t.Fatalf("entry pid=%d, global=%t, revoke pid=%d, approvals=%d, locks=%s, lock read=%v, operation read=%v",
					trace.entryPID.Load(), trace.entryGlobal.Load(), holderPID, trace.approvals.Load(), locks, lockErr, readErr)
			}
			t.Logf("protected Project Update pid=%d waits for the cluster fence held by Apply revoke pid=%d", trace.entryPID.Load(), holderPID)
			pending, err := ops.Get(r.ctx, op.GetId())
			require.NoError(t, err)
			require.False(t, pending.Done)
			require.Zero(t, trace.approvals.Load())

			if scenario.revoke {
				require.NoError(t, revoke.Commit(r.ctx))
			} else {
				require.NoError(t, revoke.Rollback(r.ctx))
			}
			done := awaitOperation(t, r.ctx, ops, op.GetId())
			check(actor, "v_update", true)
			if scenario.revoke {
				require.Equal(t, domain.AccessBindingStatusRevoked, bindingRow(t, r, apply).Status)
				require.NotNil(t, done.Error)
				require.EqualValues(t, codes.PermissionDenied, done.Error.Code, done.Error.Message)
				require.Equal(t, "Access label apply authority denied", done.Error.Message)
				require.Zero(t, trace.approvals.Load())
				require.JSONEq(t, before, metadataActualProjectSnapshot(t, r, ids))
				require.JSONEq(t, queueBefore, projectApplyWaitEffects(t, r, project.ID))
				check(recipient, "v_get", false)
				return
			}

			require.Nil(t, done.Error)
			require.Equal(t, domain.AccessBindingStatusActive, bindingRow(t, r, apply).Status)
			require.EqualValues(t, 1, trace.approvals.Load())
			var exact bool
			var audit, journal, queued int
			require.NoError(t, reader.QueryRow(r.ctx, `SELECT
 to_jsonb(p)=($2::jsonb||'{"access_labels":{"classification":"internal"}}'::jsonb),
 (SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.project.updated'
  AND event_payload->>'resource_id'=$1 AND event_payload->>'actor'=$3
  AND event_payload->'changed_fields'='["access_labels"]'::jsonb),
 (SELECT count(*) FROM kaname.resource_journal WHERE resource_kind='project' AND resource_id=$1 AND event_type='UPDATED')
 FROM kaname.projects p WHERE p.id=$1`, project.ID, original, actor).Scan(&exact, &audit, &journal))
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM kaname.resource_reconcile_outbox
 WHERE object_type='iam.project' AND object_id=$1 AND event_type='mirror.upsert'`, project.ID).Scan(&queued))
			require.True(t, exact)
			require.Equal(t, []int{1, 1, 1}, []int{audit, journal, queued})
			require.NoError(t, engine.ReconcileBinding(r.ctx, carrier))
			check(recipient, "v_get", true)
		})
	}
}

func projectApplyWaitEffects(t *testing.T, r protocolRig, project domain.ProjectID) string {
	t.Helper()
	var effects string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(o) ORDER BY id) FROM kaname.resource_reconcile_outbox o WHERE object_type='iam.project' AND object_id=$1),
 (SELECT jsonb_agg(to_jsonb(f) ORDER BY relation,subject) FROM kaname.relation_fact f WHERE object_type='project' AND object_id=$1),
 (SELECT jsonb_agg(to_jsonb(e) ORDER BY binding_id,fga_user,relation,object) FROM kaname.access_binding_emitted_tuples e WHERE object='project:'||$1),
 (SELECT jsonb_agg(to_jsonb(o) ORDER BY id) FROM kaname.fga_outbox o WHERE payload->>'object'='project:'||$1))::text`, project).Scan(&effects))
	return effects
}

type projectApplyHolderKey struct{}

type projectApplyApprovalTrace struct {
	metadataActualQueryTrace
	approvals   atomic.Int32
	holderPID   atomic.Uint32
	entryPID    atomic.Uint32
	entryGlobal atomic.Bool
}

func (trace *projectApplyApprovalTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, query pgx.TraceQueryStartData) context.Context {
	sql := strings.TrimSpace(query.SQL)
	if expected, holder := ctx.Value(projectApplyHolderKey{}).(string); holder &&
		strings.HasPrefix(sql, "UPDATE access_bindings") && len(query.Args) > 0 {
		if id, ok := query.Args[0].(string); ok && id == expected {
			trace.holderPID.Store(conn.PgConn().PID())
		}
	}
	if strings.HasPrefix(sql, "SELECT kaname.authority_protocol_enter_full_v3(") && len(query.Args) > 0 {
		mode, _ := query.Args[0].(string)
		trace.entryGlobal.Store(mode == "global")
		trace.entryPID.Store(conn.PgConn().PID())
	}
	return trace.metadataActualQueryTrace.TraceQueryStart(ctx, conn, query)
}

func (trace *projectApplyApprovalTrace) TraceQueryEnd(ctx context.Context, conn *pgx.Conn, result pgx.TraceQueryEndData) {
	trace.metadataActualQueryTrace.TraceQueryEnd(ctx, conn, result)
	if sql, ok := ctx.Value(metadataActualQueryKey{}).(string); ok && result.Err == nil &&
		strings.Contains(sql, "FROM kaname.authority_metadata_access_label_accept_v2(") {
		trace.approvals.Add(1)
	}
}
