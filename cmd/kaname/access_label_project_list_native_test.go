// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/testsupport/installruntime"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

type nativeProjectLabelScene struct {
	world                  *installationNativeWorld
	writer, reader         *nativeAccessLabelReplica
	readerID, readerBearer string
	projects               []string
	losing, keeping        string
}

type nativeProjectLabelCheck struct {
	Status  int                       `json:"status"`
	Allowed bool                      `json:"allowed"`
	Time    nativeAccessLabelReadTime `json:"time"`
}

type nativeProjectLabelPhase struct {
	Checks               map[string]nativeProjectLabelCheck `json:"checks"`
	List                 nativeAccessLabelList              `json:"list"`
	OriginalContinuation nativeAccessLabelList              `json:"original_continuation"`
}

func TestAccessLabelsProjectListTwoNativeReplicas(t *testing.T) {
	if os.Getenv("KANAME_ACCESS_LABEL_REPLICA_ACCEPTANCE") != "1" {
		t.Skip("NOT_EXECUTED: requires an explicitly leased native access-label acceptance job and KANAME_RID_* frozen artifacts")
	}
	given := &nativeAccessLabelGiven{subjectCount: 1}
	f := newInstallationNativeWorldConfigured(t, 7200, "", false, false, nativeWorldOptions{boundedPostgres: true, accessLabelGiven: given})
	ctx, owner := f.given.ctx, f.given.pool
	s := nativeProjectLabelScene{world: f, readerID: string(given.reader.user), readerBearer: given.readerBearer(t, f)}
	stop, cancel := context.WithTimeout(ctx, 20*time.Second)
	err := f.session.Stop(stop)
	cancel()
	require.NoError(t, err)

	migrations, head := nativeAccessLabelMigrationRows(t, f)
	authority := given.authority
	nativeAccessLabelBootstrap(t, f, authority, "project")
	enableNativeAccessLabelPreflightTracking(t, ctx, owner)
	s.writer = startNativeAccessLabelReplica(t, f, "writer-a", installruntime.DefaultNativePorts(), authority.runtime, authority.executor)
	s.reader = startNativeAccessLabelReplica(t, f, "reader-b", installruntime.SecondNativePorts(), authority.runtime, authority.executor)
	require.NotEqual(t, s.writer.pid, s.reader.pid)
	for _, replica := range []*nativeAccessLabelReplica{s.writer, s.reader} {
		authority.requireProcessLogins(t, f, replica.name)
		ridAwaitRoleProjectionsAt(t, ctx, replica.process, "project-labels-"+replica.name)
	}
	awaitNativeAccessLabelBackfill(t, ctx, []*nativeAccessLabelReplica{s.writer, s.reader})
	f.renewOperator(t, ctx)

	var ids []string
	for _, name := range []string{"project-label-probe-one", "project-label-probe-two", "project-label-probe-three"} {
		op := s.mutate(t, "create project", http.MethodPost, "/iam/v1/projects", map[string]string{"accountId": f.tenantID, "name": name})
		var created struct {
			ID string `json:"id"`
		}
		require.NoError(t, json.Unmarshal(s.world.ridOperatorPrimary(t, op).Response, &created))
		require.NotEmpty(t, created.ID)
		ids = append(ids, created.ID)
	}
	// The continuation after the first visible project must traverse the revoked
	// target before reaching an unaffected control, in the repository keyset order.
	rows, err := owner.Query(ctx, `SELECT id FROM ONLY kaname.projects
 WHERE account_id=$1 AND id=ANY($2::text[]) ORDER BY created_at,id`, f.tenantID, ids)
	require.NoError(t, err)
	s.projects, err = pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	require.Len(t, s.projects, 3)
	require.ElementsMatch(t, ids, s.projects)
	s.mutate(t, "set target label", http.MethodPatch, projectNativePath(s.projects[1]), projectNativeLabelPatch(s.projects[1], "team", "before"))
	for _, id := range []string{s.projects[0], s.projects[2]} {
		s.mutate(t, "set control label", http.MethodPatch, projectNativePath(id), projectNativeLabelPatch(id, "keep", "yes"))
	}
	s.losing = s.grant(t, "project_revoked_reader", "team", "before", s.projects[1])
	s.keeping = s.grant(t, "project_control_reader", "keep", "yes", s.projects[0], s.projects[2])
	require.NotEqual(t, s.losing, s.keeping)
	s.awaitBaseline(t)

	baseline, original := s.observe(t, ctx, "before", "", true, false, time.Time{})
	initial := readNativeAccessLabelPreflight(t, ctx, owner, "project initial", nativeAccessLabelPreflight{})
	pending, recovered, revokeAck, writerWaitNS, physicalCandidates := s.revoke(t, original)
	revoke := readNativeAccessLabelPreflight(t, ctx, owner, "project revoke", initial)
	after, afterHead := nativeAccessLabelMigrationRows(t, f)
	require.Equal(t, head, afterHead)
	require.Equal(t, migrations, after)
	rid08Write(t, f.session.Root, "access-label-project-list-observations", map[string]any{
		"schema_version": 1, "scenario": "project-access-label-list-revoke",
		"binary_sha256": f.session.BinarySHA256, "migrator_sha256": nativeAccessLabelDigest(t, os.Getenv("KANAME_RID_MIGRATOR")),
		"migration_head": head, "migration_rows_unchanged": true,
		"replicas":  []nativeAccessLabelReplicaObservation{s.writer.observation(t), s.reader.observation(t)},
		"page_size": 1, "configured_projects": len(s.projects), "baseline": baseline, "pending": pending, "recovered": recovered,
		"old_physical_candidate_facts": physicalCandidates, "held_old_viewer_fact": true, "held_exact_dirty_generation": true,
		"revoke_acknowledged_at": revokeAck.UTC(), "revoke_after_writer_unblocked_ns": writerWaitNS,
		"preflight_after_initial": initial, "preflight_after_revoke": revoke,
	})
}

func projectNativePath(id string) string {
	return "/iam/v1/projects/" + url.PathEscape(id)
}

func projectNativeLabelPatch(id, key, value string) map[string]any {
	return map[string]any{"projectId": id, "updateMask": "accessLabels", "accessLabels": map[string]string{key: value}}
}

func (s nativeProjectLabelScene) mutate(t *testing.T, stage, method, path string, body any) installruntime.Operation {
	t.Helper()
	ctx := s.world.given.ctx
	bearer := s.world.operator.Bearer()
	var op installruntime.Operation
	code, err := s.writer.wire.JSON(ctx, method, path, bearer, body, &op)
	require.NoError(t, err, "%s", stage)
	require.Equal(t, http.StatusOK, code, "%s", stage)
	op, err = s.reader.wire.AwaitOperation(ctx, bearer, op)
	if err != nil && op.Error != nil {
		recordNativeAccessLabelMutationFailure(t, s.world, stage, op.ID)
	}
	require.NoError(t, err, "%s", stage)
	return op
}

func (s nativeProjectLabelScene) grant(t *testing.T, name, key, value string, projects ...string) string {
	t.Helper()
	account := s.world.tenantID
	op := s.mutate(t, "create project reader role", http.MethodPost, "/iam/v1/roles", map[string]any{
		"name": name, "definitionTier": map[string]string{"tierType": "iam.account", "tierId": account},
		"rules": []any{map[string]any{"module": "iam", "resources": []string{"project"}, "verbs": []string{"get", "list"},
			"matchAccessLabels": map[string]string{key: value}}},
	})
	var role struct {
		ID string `json:"roleId"`
	}
	require.NoError(t, json.Unmarshal(s.world.ridOperatorPrimary(t, op).Metadata, &role))
	require.NotEmpty(t, role.ID)
	targets := make([]map[string]string, 0, len(projects))
	for _, id := range projects {
		targets = append(targets, map[string]string{"type": "iam.project", "id": id})
	}
	op = s.mutate(t, "bind project reader role", http.MethodPost, "/iam/v1/accessBindings", map[string]any{
		"subjects": []map[string]string{{"type": "SUBJECT_TYPE_USER", "id": s.readerID}},
		"roleId":   role.ID, "scopeType": "iam.account", "scopeId": account,
		"target": map[string]any{"resources": map[string]any{"resources": targets}},
	})
	var binding struct {
		ID string `json:"accessBindingId"`
	}
	require.NoError(t, json.Unmarshal(s.world.ridOperatorPrimary(t, op).Metadata, &binding))
	require.NotEmpty(t, binding.ID)
	return binding.ID
}

func (s nativeProjectLabelScene) awaitBaseline(t *testing.T) {
	t.Helper()
	ctx, pool := s.world.given.ctx, s.world.given.pool
	require.Eventually(t, func() bool {
		var members, ledger, physical int
		var clean bool
		err := pool.QueryRow(ctx, `WITH members AS (
 SELECT binding_id,object_id FROM ONLY kaname.access_binding_target_members
 WHERE object_type='iam.project' AND live AND verification_status='ACTIVE' AND
 ((binding_id=$1 AND object_id=$3) OR (binding_id=$2 AND object_id=ANY($4::text[])))
 )
 SELECT (SELECT count(*) FROM members),
  (SELECT count(*) FROM members m JOIN ONLY kaname.access_binding_emitted_tuples e ON e.binding_id=m.binding_id
   AND e.member_object_type='iam.project' AND e.member_object_id=m.object_id AND e.object='project:'||m.object_id
   WHERE e.relation IN ('v_get','v_list','viewer') AND e.fga_user=$5),
  (SELECT count(*) FROM ONLY kaname.relation_fact f WHERE f.object_type='project' AND f.object_id=ANY($6::text[])
   AND f.subject=$5 AND f.relation='viewer'
   AND kaname.authority_access_label_fact_fresh_v1(f.object_type,f.object_id,f.relation,f.subject)),
  NOT EXISTS (SELECT FROM ONLY kaname.authority_access_label_dirty_root
   WHERE root_type='iam.project' AND root_id=ANY($6::text[]))`, s.losing, s.keeping, s.projects[1],
			[]string{s.projects[0], s.projects[2]}, "user:"+s.readerID, s.projects).Scan(&members, &ledger, &physical, &clean)
		return err == nil && members == 3 && ledger == 9 && physical == 3 && clean
	}, defaultBindingConvergeInterval, 50*time.Millisecond, "each project must have its exact reader source before pagination")
}

func (s nativeProjectLabelScene) observe(t *testing.T, ctx context.Context, stage, original string, allowed, pending bool, ack time.Time) (nativeProjectLabelPhase, string) {
	t.Helper()
	s.writer.assertContinuing(t)
	s.reader.assertContinuing(t)
	out := nativeProjectLabelPhase{Checks: map[string]nativeProjectLabelCheck{}}
	for _, probe := range []struct {
		key, id, verb, relation string
		allowed, pending        bool
	}{
		{"target_catalog_get", s.projects[1], "get", "", allowed, pending},
		{"target_v_get", s.projects[1], "get", "v_get", allowed, pending},
		{"target_v_list", s.projects[1], "list", "v_list", allowed, pending},
		{"target_viewer", s.projects[1], "get", "viewer", allowed, pending},
		{"first_control", s.projects[0], "get", "v_get", true, false},
		{"last_control", s.projects[2], "get", "v_get", true, false},
	} {
		body := map[string]any{"subject": "user:" + s.readerID, "action": "iam.project." + probe.verb,
			"resource": map[string]string{"type": "project", "id": probe.id}}
		if probe.relation != "" {
			body["requiredRelation"] = probe.relation
		}
		var response struct {
			Code    int  `json:"code"`
			Allowed bool `json:"allowed"`
		}
		started := time.Now()
		code, err := s.reader.wire.JSON(ctx, http.MethodPost, "/iam/v1/authorize:check", s.readerBearer, body, &response)
		elapsed := measureAccessLabelRead(started, time.Now(), ack)
		require.NoError(t, err, "%s %s", stage, probe.key)
		if probe.pending && code == http.StatusServiceUnavailable {
			require.Equal(t, int(codes.Unavailable), response.Code, "%s %s", stage, probe.key)
			require.False(t, response.Allowed, "%s %s", stage, probe.key)
		} else {
			require.Equal(t, http.StatusOK, code, "%s %s", stage, probe.key)
			require.Equal(t, probe.allowed, response.Allowed, "%s %s", stage, probe.key)
		}
		out.Checks[probe.key] = nativeProjectLabelCheck{Status: code, Allowed: response.Allowed, Time: elapsed}
	}
	full, continuation := s.projects, s.projects[1:]
	if !allowed {
		full, continuation = []string{s.projects[0], s.projects[2]}, s.projects[2:]
	}
	var firstToken string
	out.List, firstToken = s.list(t, ctx, stage+" first page", "", full, pending, ack)
	if allowed {
		require.Empty(t, original)
		require.NotEmpty(t, firstToken, "capture a real continuation before revoke")
		original = firstToken
	}
	require.NotEmpty(t, original)
	out.OriginalContinuation, _ = s.list(t, ctx, stage+" original continuation", original, continuation, pending, ack)
	s.writer.assertContinuing(t)
	s.reader.assertContinuing(t)
	return out, original
}

func (s nativeProjectLabelScene) list(t *testing.T, ctx context.Context, stage, token string, want []string, pending bool, ack time.Time) (nativeAccessLabelList, string) {
	t.Helper()
	query := url.Values{"accountId": {s.world.tenantID}, "pageSize": {"1"}}
	seenTokens := map[string]bool{}
	if token != "" {
		query.Set("pageToken", token)
		seenTokens[token] = true
	}
	var out nativeAccessLabelList
	var firstToken string
	read := 0
	started := time.Now()
	for {
		var response struct {
			Projects []struct {
				ID string `json:"id"`
			} `json:"projects"`
			Next string `json:"nextPageToken"`
			Code int    `json:"code"`
		}
		code, err := s.reader.wire.JSON(ctx, http.MethodGet, "/iam/v1/projects?"+query.Encode(), s.readerBearer, nil, &response)
		out.Time = measureAccessLabelRead(started, time.Now(), ack)
		require.NoError(t, err, "%s Project.List", stage)
		page := nativeAccessLabelListPage{Status: code, Rows: len(response.Projects)}
		require.LessOrEqual(t, page.Rows, 1, "%s Project.List page size", stage)
		if pending && code == http.StatusServiceUnavailable {
			require.Equal(t, int(codes.Unavailable), response.Code, "%s Project.List", stage)
			require.Empty(t, response.Projects)
			require.Empty(t, response.Next)
			out.Pages = append(out.Pages, page)
			return out, firstToken
		}
		require.Equal(t, http.StatusOK, code, "%s Project.List", stage)
		for _, project := range response.Projects {
			require.Less(t, read, len(want), "%s Project.List returned an unexpected project", stage)
			require.Equal(t, want[read], project.ID, "%s Project.List visibility and keyset order", stage)
			page.TargetPresent = project.ID == s.projects[1]
			read++
		}
		out.Pages = append(out.Pages, page)
		if len(out.Pages) == 1 {
			firstToken = response.Next
		}
		if response.Next == "" {
			require.Equal(t, len(want), read, "%s Project.List reached its last page", stage)
			return out, firstToken
		}
		require.Equal(t, 1, page.Rows, "%s Project.List cannot advance an empty page", stage)
		require.False(t, seenTokens[response.Next], "%s Project.List repeated a cursor", stage)
		seenTokens[response.Next] = true
		query.Set("pageToken", response.Next)
	}
}

func (s nativeProjectLabelScene) revoke(t *testing.T, original string) (nativeProjectLabelPhase, nativeProjectLabelPhase, time.Time, int64, int) {
	t.Helper()
	ctx, pool := s.world.given.ctx, s.world.given.pool
	pending, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	rollback := func(tx pgx.Tx) {
		cleanup, done := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer done()
		_ = tx.Rollback(cleanup)
	}
	staging, err := pool.BeginTx(pending, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	require.NoError(t, err)
	defer rollback(staging)
	_, err = staging.Exec(pending, `SET LOCAL lock_timeout='2s'; SET LOCAL idle_in_transaction_session_timeout='0';
 LOCK TABLE ONLY kaname.projects IN SHARE MODE`)
	require.NoError(t, err)
	var stagingPID int32
	require.NoError(t, staging.QueryRow(pending, `SELECT pg_backend_pid()`).Scan(&stagingPID))

	target, subject, bearer := s.projects[1], "user:"+s.readerID, s.world.operator.Bearer()
	var op installruntime.Operation
	code, err := s.writer.wire.JSON(pending, http.MethodPatch, projectNativePath(target), bearer, projectNativeLabelPatch(target, "team", "after"), &op)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, code)
	require.NotEmpty(t, op.ID)
	require.False(t, op.Done)
	defer func() {
		if t.Failed() {
			recordNativeAccessLabelMutationFailure(t, s.world, "project revoke", op.ID)
		}
	}()
	var waiting, done bool
	var statusCode int
	require.Eventually(t, func() bool {
		err := pool.QueryRow(pending, `SELECT
  (SELECT count(*)=1 FROM pg_catalog.pg_locks AS project_lock
   JOIN pg_catalog.pg_locks AS producer_lock USING(pid,database)
   JOIN pg_catalog.pg_stat_activity AS session ON session.pid=project_lock.pid
   WHERE project_lock.relation='kaname.projects'::regclass
    AND project_lock.locktype='relation' AND project_lock.mode='RowExclusiveLock' AND NOT project_lock.granted
    AND producer_lock.relation='kaname.authority_producer_population_latch'::regclass
    AND producer_lock.locktype='relation' AND producer_lock.mode='ShareLock' AND producer_lock.granted
    AND $1=ANY(pg_catalog.pg_blocking_pids(project_lock.pid))
    AND session.application_name='writer-a' AND session.state='active' AND session.wait_event_type='Lock'
    AND session.query='SELECT kaname.authority_metadata_access_label_retention_inputs_v1($1::jsonb,$2,$3,$4,$5)'
    AND NOT op.done), op.done, coalesce(op.error_code,0)
 FROM ONLY kaname.operations op WHERE op.id=$2 AND op.principal_type='user' AND op.principal_id=$3`,
			stagingPID, op.ID, s.world.operator.UserID()).Scan(&waiting, &done, &statusCode)
		return err == nil && (waiting || done)
	}, 15*time.Second, 40*time.Millisecond, "Project.Update must hold the producer latch before waiting for the project table")
	require.True(t, waiting, "Project.Update completed before the staged barrier, gRPC %d", statusCode)

	// Arm the worker and physical-fact barriers only after the producer is staged.
	barrier, err := pool.BeginTx(pending, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	require.NoError(t, err)
	defer rollback(barrier)
	_, err = barrier.Exec(pending, `SET LOCAL lock_timeout='2s'; SET LOCAL idle_in_transaction_session_timeout='0'`)
	require.NoError(t, err)
	var locked bool
	require.NoError(t, barrier.QueryRow(pending, `SELECT pg_try_advisory_xact_lock(
 1262569306,hashtext(jsonb_build_array('iam.project'::text,$1::text)::text COLLATE "C"))`, target).Scan(&locked))
	require.True(t, locked)
	var xmin, ctid string
	var fresh, holder bool
	require.NoError(t, barrier.QueryRow(pending, `SELECT f.xmin::text,f.ctid::text,
 kaname.authority_access_label_fact_fresh_v1(f.object_type,f.object_id,f.relation,f.subject),
 EXISTS(SELECT FROM ONLY kaname.access_binding_emitted_tuples e WHERE e.binding_id=$3 AND e.source='member'
  AND e.member_object_type='iam.project' AND e.member_object_id=f.object_id
  AND e.object='project:'||f.object_id AND e.relation=f.relation AND e.fga_user=f.subject)
 FROM ONLY kaname.relation_fact f WHERE f.object_type='project' AND f.object_id=$1
  AND f.subject=$2 AND f.relation='viewer' FOR KEY SHARE OF f`, target, subject, s.losing).Scan(&xmin, &ctid, &fresh, &holder))
	require.True(t, fresh)
	require.True(t, holder)
	var physicalCandidates int
	require.NoError(t, barrier.QueryRow(pending, `SELECT count(*) FROM ONLY kaname.relation_fact f WHERE EXISTS (
 SELECT FROM ONLY kaname.access_binding_emitted_tuples e WHERE e.binding_id=$1
  AND e.member_object_type='iam.project' AND e.member_object_id=$2
  AND e.object=f.object_type||':'||f.object_id AND e.relation=f.relation AND e.fga_user=f.subject
 )`, s.losing, target).Scan(&physicalCandidates))
	require.Positive(t, physicalCandidates)

	unblocked := time.Now()
	require.NoError(t, staging.Rollback(pending))
	op, err = s.reader.wire.AwaitOperation(pending, bearer, op)
	ack := time.Now()
	require.NoError(t, err)
	assertHeld := func() {
		t.Helper()
		var physical, dirty, fresh bool
		require.NoError(t, barrier.QueryRow(pending, `SELECT
 EXISTS(SELECT FROM ONLY kaname.relation_fact f WHERE f.object_type='project' AND f.object_id=$1 AND f.subject=$2
  AND f.relation='viewer' AND f.xmin::text=$3 AND f.ctid::text=$4),
 EXISTS(SELECT FROM ONLY kaname.authority_access_label_dirty_fact d
  JOIN ONLY kaname.authority_access_label_dirty_root r USING(root_type,root_id,generation)
  JOIN ONLY kaname.projects p ON p.id=r.root_id AND p.access_labels=r.new_labels
  WHERE d.root_type='iam.project' AND d.root_id=$1 AND d.object_type='project' AND d.object_id=$1
   AND d.relation='viewer' AND d.subject=$2 AND r.new_labels='{"team":"after"}'::jsonb),
 kaname.authority_access_label_fact_fresh_v1('project',$1,'viewer',$2)`, target, subject, xmin, ctid).Scan(&physical, &dirty, &fresh))
		require.True(t, physical, "same physical viewer row remains present")
		require.True(t, dirty, "acknowledged project label generation is held")
		require.False(t, fresh)
	}
	assertHeld()
	held, _ := s.observe(t, pending, "held", original, false, true, ack)
	assertHeld()
	require.NoError(t, barrier.Rollback(pending))

	require.Eventually(t, func() bool {
		var complete bool
		err := pool.QueryRow(ctx, `SELECT
 NOT EXISTS(SELECT FROM ONLY kaname.authority_access_label_dirty_root WHERE root_type='iam.project' AND root_id=$1)
 AND NOT EXISTS(SELECT FROM ONLY kaname.access_binding_target_members WHERE binding_id=$3
  AND object_type='iam.project' AND object_id=$1 AND live AND verification_status='ACTIVE')
 AND NOT EXISTS(SELECT FROM ONLY kaname.access_binding_emitted_tuples WHERE binding_id=$3
  AND member_object_type='iam.project' AND member_object_id=$1)
 AND NOT EXISTS(SELECT FROM ONLY kaname.relation_fact WHERE object_type='project' AND object_id=$1 AND subject=$2
  AND relation='viewer')`, target, subject, s.losing).Scan(&complete)
		return err == nil && complete
	}, defaultBindingConvergeInterval, 50*time.Millisecond, "native worker must remove the held generation and revoked holder")
	recovered, _ := s.observe(t, ctx, "recovered", original, false, false, ack)
	return held, recovered, ack, ack.Sub(unblocked).Nanoseconds(), physicalCandidates
}
