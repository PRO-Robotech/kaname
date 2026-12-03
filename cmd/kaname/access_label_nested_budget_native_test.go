// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

func TestAccessLabelsNestedWriterBudgetRefusesAtomically(t *testing.T) {
	const candidateCount = 40
	roleNames := make([]string, 0, candidateCount)
	roles := make([]map[string]any, 0, candidateCount)
	for i := range candidateCount {
		name := fmt.Sprintf("registry.proof_reader_%02d", i)
		roleNames = append(roleNames, name)
		roles = append(roles, nestedManifestReaderRole(name, "before"))
	}
	// Distinct published roles produce independent signed binding coordinates
	// for the same recipient.
	s, roleIDs := startNestedReplicaScene(t, 1, "nested-proof-budget", true, roles...)
	ctx, pool := s.f.given.ctx, s.f.given.pool
	awaitMaterialized := func(bindingIDs []string, subject string) {
		t.Helper()
		require.Eventually(t, func() bool {
			var ready int
			err := pool.QueryRow(ctx, `SELECT count(DISTINCT e.binding_id) FROM ONLY kaname.access_binding_emitted_tuples e
 JOIN ONLY kaname.access_binding_target_members m ON m.binding_id=e.binding_id
  AND m.object_type=e.member_object_type AND m.object_id=e.member_object_id
 WHERE e.binding_id=ANY($1::text[]) AND e.member_object_type='registry.repositories'
  AND e.member_object_id=$2 AND e.relation='viewer' AND e.fga_user=$3 AND m.live AND m.verification_status='ACTIVE'`,
				bindingIDs, s.repository, "user:"+subject).Scan(&ready)
			return err == nil && ready == len(bindingIDs)
		}, defaultBindingConvergeInterval, 100*time.Millisecond, "%d bindings must be materialized for %s", len(bindingIDs), subject)
	}
	bindingIDs := make([]string, 0, candidateCount)
	for _, name := range roleNames {
		bindingIDs = append(bindingIDs, s.grant(t, roleIDs[name], s.subjects))
		// Operation.done confirms the write before the detached materialization
		// pass has finished changing the policy population.
		awaitMaterialized(bindingIDs, s.subjects[0])
	}
	s.controlBinding = s.grant(t, roleIDs["registry.reader"], s.controls)
	for _, subject := range s.controls {
		awaitMaterialized([]string{s.controlBinding}, subject)
	}
	awaitMaterialized(bindingIDs, s.subjects[0])
	s.decision(t, ctx, true, false, time.Time{})

	state := func() json.RawMessage {
		t.Helper()
		var snapshot json.RawMessage
		require.NoError(t, pool.QueryRow(ctx, `SELECT jsonb_build_object(
 'mirror',(SELECT jsonb_build_array(m.xmin::text,m.ctid::text,to_jsonb(m)) FROM ONLY kaname.resource_mirror m
  WHERE m.object_type='registry.registries' AND m.object_id=$1),
 'audit',(SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_type='iam.resource_metadata.access_labels_updated'
  AND event_payload->>'resource_type'='registry.registries' AND event_payload->>'resource_id'=$1),
 'reconcile',(SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox WHERE object_type='registry.registries' AND object_id=$1),
 'dirty',(SELECT count(*) FROM ONLY kaname.authority_access_label_dirty_root WHERE root_type='registry.registries' AND root_id=$1))`,
			s.registry).Scan(&snapshot))
		return snapshot
	}
	key, ok := kanamerepo.MirrorMetadataOperationKey(domain.ResourceRef{Type: "registry.registries", ID: s.registry})
	require.True(t, ok)
	operator := s.f.operator.UserID()
	var existing []string
	require.NoError(t, pool.QueryRow(ctx, `SELECT coalesce(array_agg(id),'{}'::text[]) FROM ONLY kaname.operations
 WHERE resource_id=$1 AND principal_type='user' AND principal_id=$2`, key, operator).Scan(&existing))
	before := state()

	var response struct {
		Code int `json:"code"`
	}
	const patchTimeout = 90 * time.Second
	patchCtx, cancelPatch := context.WithTimeout(ctx, patchTimeout)
	started := time.Now()
	code, err := s.writer.wire.JSONWithTimeout(patchCtx, patchTimeout, http.MethodPatch, s.metadataPath(), s.f.operator.Bearer(),
		map[string]any{"updateMask": "accessLabels", "accessLabels": map[string]string{"team": "after"}}, &response)
	patchErr := patchCtx.Err()
	cancelPatch()
	require.NoError(t, err, "protected PATCH elapsed=%s request_context=%v fixture_context=%v", time.Since(started), patchErr, ctx.Err())
	require.Equal(t, http.StatusServiceUnavailable, code)
	require.Equal(t, int(codes.Unavailable), response.Code)

	var operation string
	var done, noResult bool
	var operationCode int
	require.NoError(t, pool.QueryRow(ctx, `SELECT id,done,error_code,response_type IS NULL
 FROM ONLY kaname.operations WHERE resource_id=$1 AND principal_type='user' AND principal_id=$2
  AND id<>ALL($3::text[])`, key, operator, existing).Scan(&operation, &done, &operationCode, &noResult))
	require.True(t, done)
	require.True(t, noResult)
	require.Equal(t, int(codes.Unavailable), operationCode)
	require.JSONEq(t, string(before), string(state()), "budget refusal must keep the mirror, audit and reconcile generation unchanged")
	s.assertMetadata(t, "before")
	s.decision(t, ctx, true, false, time.Time{})

	proof := requireNestedMirrorBudgetRefusal(t, s, operation)
	s.writeObservation(t, "access-label-nested-budget-observations.json", map[string]any{
		"schema_version": 1, "scenario": "access-label-nested-writer-budget",
		"active_candidate_bindings": candidateCount, "operation_grpc_code": operationCode,
		"state_unchanged": true, "proof": proof,
	})
}

type nestedMirrorBudgetRefusal struct {
	OperationID              string                            `json:"operation_id"`
	Attempts                 int                               `json:"attempts"`
	ProtectedWorkAllAttempts int                               `json:"protected_work_all_attempts"`
	WriterWallNS             int64                             `json:"writer_wall_ns"`
	Charged                  map[string]nestedMirrorWriterCost `json:"charged"`
}

func requireNestedMirrorBudgetRefusal(t *testing.T, s *nestedReplicaScene, operation string) nestedMirrorBudgetRefusal {
	t.Helper()
	stream, err := os.Open(s.writer.process.StdoutPath)
	require.NoError(t, err)
	defer stream.Close()
	lines := bufio.NewScanner(stream)
	lines.Buffer(make([]byte, 4096), 1024*1024)
	var matched nestedMirrorBudgetRefusal
	for lines.Scan() {
		var record struct {
			Message       string `json:"msg"`
			CleanupFailed *bool  `json:"cleanup_failed"`
			nestedMirrorBudgetRefusal
		}
		if json.Unmarshal(lines.Bytes(), &record) != nil || record.Message != "mirror metadata proof budget refused" || record.OperationID != operation {
			continue
		}
		require.Empty(t, matched.OperationID, "one terminal budget diagnostic per operation")
		require.NotNil(t, record.CleanupFailed)
		require.False(t, *record.CleanupFailed)
		matched = record.nestedMirrorBudgetRefusal
	}
	require.NoError(t, lines.Err())
	require.Equal(t, operation, matched.OperationID, "correlate the public refusal with the internal budget error")
	require.Positive(t, matched.Attempts)
	require.Positive(t, matched.WriterWallNS)
	require.Positive(t, matched.Charged["all_attempts"].Reads)
	return matched
}
