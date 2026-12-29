// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestProjectReadConcurrentWithdrawal(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	const accounts, replicas = 8, 5
	for _, profile := range []struct {
		name     string
		contract int
	}{{"Gen1", 1}, {"FULL", 2}} {
		t.Run(profile.name, func(t *testing.T) {
			fixtures := newBindingProjectAdmissions(t, profile.contract, accounts, replicas)
			pools := make(map[*pgxpool.Pool]bool, replicas)
			owners := make(map[string]bool, accounts)
			for _, f := range fixtures {
				pools[f.rig.runtime] = true
				owners[f.account] = true
			}
			require.Len(t, pools, replicas, "independent runtime pools")
			require.Len(t, owners, accounts, "distinct owner accounts")
			before := fixtures[0].primarySnapshot(t, profile.contract)

			for _, wave := range []struct {
				name, selector  string
				pools, accounts int
			}{
				{"ArmAnchor", "anchor", replicas, accounts},
				{"ArmNames", "names", replicas, accounts},
				{"one-pool", "anchor", 1, 3},
				{"three-pools", "names", 3, 3},
			} {
				t.Run(wave.name, func(t *testing.T) {
					// Preserve each identity and account, sending the request
					// through one of the independently wired service stacks.
					group := make([]bindingProjectAdmission, wave.accounts)
					ids := make([]string, len(group))
					used := make(map[*pgxpool.Pool]bool)
					for i := range group {
						group[i] = fixtures[i]
						group[i].bindingProjectAdmissionRuntime = fixtures[i%wave.pools].bindingProjectAdmissionRuntime
						used[group[i].rig.runtime] = true
						ids[i] = group[i].grantProjectForConcurrentWithdrawal(t, wave.selector)
					}
					require.Len(t, used, wave.pools)
					runProjectWithdrawalWave(t, group, ids, wave.selector)
				})
			}

			probe := fixtures[0]
			probe.rig = bindingFunctionalRequestRig(t, probe.rig, context.WithoutCancel(probe.rig.ctx))
			require.True(t, probe.primarySnapshot(t, profile.contract) == before, "AUTH row versions unchanged across all waves")
		})
	}
}

func (f bindingProjectAdmission) grantProjectForConcurrentWithdrawal(t *testing.T, arm string) string {
	t.Helper()
	owner, cancel := context.WithTimeout(f.owner, 30*time.Second)
	defer cancel()
	reader, cancelReader := context.WithTimeout(f.reader, 30*time.Second)
	defer cancelReader()
	project := domain.ProjectID(f.project)
	_, err := f.projects.Execute(reader, project)
	require.Equal(t, codes.NotFound, status.Code(err), "reader denied before grant")

	forward := &bindingProjectAdmissionForwardResult{finished: make(chan struct{})}
	owner = context.WithValue(owner, bindingProjectAdmissionForwardKey{}, forward)
	op, err := f.handler.Create(owner, f.projectGrantRequest(arm))
	bindingProjectAdmissionOK(t, "admit project grant", err)
	var proposed iamv1.CreateAccessBindingMetadata
	require.NoError(t, op.GetMetadata().UnmarshalTo(&proposed))
	id := proposed.GetAccessBindingId()
	require.NotEmpty(t, id)
	bindingProjectAdmissionWait(t, owner, f.ops, op.GetId())
	select {
	case <-forward.finished:
		bindingProjectAdmissionOK(t, "materialize binding contribution", forward.grantErr)
		bindingProjectAdmissionOK(t, "materialize binding object", forward.objectErr)
		require.True(t, forward.id == id, "reconciliation belongs to this binding")
	case <-owner.Done():
		t.Fatal("grant materialization deadline")
	}

	var liveContribution bool
	bindingProjectAdmissionOK(t, "read live project contribution", f.rig.runtime.QueryRow(owner, `
		SELECT EXISTS (
			SELECT FROM ONLY kaname.access_bindings b
			JOIN ONLY kaname.access_binding_emitted_tuples e ON e.binding_id=b.id
			WHERE b.id=$1 AND b.status='ACTIVE' AND b.resource_id=$2
			  AND e.source='member' AND e.member_object_type='iam.project' AND e.member_object_id=$3
			  AND e.fga_user='user:'||$4 AND e.relation='v_get' AND e.object='project:'||$3
		)`, id, f.account, f.project, f.recipient).Scan(&liveContribution))
	require.True(t, liveContribution)
	_, err = f.projects.Execute(reader, project)
	bindingProjectAdmissionOK(t, "reader can read the project after materialization", err)
	return id
}

func runProjectWithdrawalWave(t *testing.T, fixtures []bindingProjectAdmission, ids []string, arm string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer func() {
		cancel()
		drain, stop := context.WithTimeout(context.Background(), 30*time.Second)
		defer stop()
		bindingProjectAdmissionOK(t, "drain withdrawal workers", operations.Wait(drain))
	}()
	barrier := &bindingProjectWithdrawalBarrier{
		allReady: make(chan struct{}), cancelled: ctx.Done(), want: int32(len(fixtures)),
	}
	samples := make([]bindingProjectWithdrawalTrace, len(fixtures))
	receipts := make([]string, len(fixtures))
	for i, f := range fixtures {
		samples[i].barrier = barrier
		owner, stop := context.WithTimeout(f.owner, 30*time.Second)
		op, err := f.handler.Revoke(context.WithValue(owner, bindingProjectWithdrawalTraceKey{}, &samples[i]),
			&iamv1.RevokeAccessBindingRequest{AccessBindingId: ids[i]})
		stop()
		bindingProjectAdmissionOK(t, "admit project withdrawal", err)
		require.NotEmpty(t, op.GetId())
		require.False(t, op.GetDone())
		receipts[i] = op.GetId()
	}
	bindingProjectAdmissionOK(t, "wait for concurrent withdrawal effects", operations.Wait(ctx))
	require.NoError(t, ctx.Err(), "the barrier and its operations completed before the wave deadline")
	require.EqualValues(t, len(fixtures), barrier.arrived.Load(), "every first withdrawal reached the RR-to-RC barrier")
	checkProjectWithdrawalAttempts(t, samples)

	for i, f := range fixtures {
		t.Run(fmt.Sprintf("account-%d", i+1), func(t *testing.T) {
			owner, stopOwner := context.WithTimeout(f.owner, 30*time.Second)
			defer stopOwner()
			reader, stopReader := context.WithTimeout(f.reader, 30*time.Second)
			defer stopReader()
			f.checkRevokedProjectGrant(t, arm, ids[i], receipts[i], owner, reader)
			f.checkConcurrentWithdrawalEffect(t, owner, arm, ids[i], receipts[i])
		})
	}
}

func checkProjectWithdrawalAttempts(t *testing.T, samples []bindingProjectWithdrawalTrace) {
	t.Helper()
	population := bindingProjectWithdrawalSQLFailure{state: "40001", populationChanged: true}
	states := make(map[string]int)
	var confirmed, affected int
	for i := range samples {
		attempts := samples[i].attempts
		require.NotEmpty(t, attempts, "account %d reached the writer", i+1)
		commits := 0
		for _, a := range attempts {
			for failure, count := range a.failures {
				states[failure.state] += count
			}
			confirmed += a.failures[population]
			if a.committed {
				commits++
			}
		}
		require.Equal(t, 1, commits, "account %d committed a single withdrawal", i+1)
		require.True(t, attempts[len(attempts)-1].committed, "account %d ended with a committed withdrawal", i+1)
		if attempts[0].failures[population] > 0 {
			require.Positive(t, samples[i].schedulingProbes, "account %d probed after the stale full snapshot", i+1)
			require.True(t, attempts[0].rolledBack && len(attempts) > 1,
				"account %d rolled back the conflict and committed after fresh discovery", i+1)
			affected++
		}
	}
	t.Logf("sqlstate_counts=%v population_changed=%d first_attempt_conflicts_recovered=%d", states, confirmed, affected)
	require.Positive(t, affected, "a real SQLSTATE 40001 full policy population conflict was retried within the same operation")
}

func (f bindingProjectAdmission) checkConcurrentWithdrawalEffect(t *testing.T, owner context.Context, arm, binding, operation string) {
	t.Helper()
	stored, err := f.ops.Get(owner, operation)
	bindingProjectAdmissionOK(t, "read the original executor receipt", err)
	require.True(t, stored.Done && stored.Error == nil, "original executor receipt succeeded")
	var response iamv1.AccessBinding
	bindingProjectAdmissionOK(t, "decode the stored revocation result", stored.Response.UnmarshalTo(&response))
	require.True(t, response.GetId() == binding && response.GetStatus() == iamv1.AccessBinding_REVOKED &&
		response.GetRevokedByUserId() == f.author && response.GetRevokedAt() != nil,
		"stored result describes the revoked binding")
	var metadata iamv1.RevokeAccessBindingMetadata
	bindingProjectAdmissionOK(t, "decode the stored revocation metadata", stored.Metadata.UnmarshalTo(&metadata))
	require.True(t, metadata.GetAccessBindingId() == binding && metadata.GetAccountId() == f.account,
		"the executor receipt belongs to the submitted binding and account")

	var admissions, effects, audit, matchingAudit int
	bindingProjectAdmissionOK(t, "count withdrawal admissions, effects and audit", f.rig.admin.QueryRow(owner, `
		SELECT count(*),
		       count(*) FILTER (WHERE a.operation_id=$2 AND a.account_id=$3
		           AND a.principal_type='user' AND a.principal_id=$4 AND a.target_generation IS NOT NULL
		           AND o.done AND o.execution_token IS NOT NULL AND o.execution_effect='applied'),
		       (SELECT count(*) FROM ONLY kaname.audit_outbox
		        WHERE event_type='iam.access_binding.revoked' AND event_payload->>'binding_id'=$1),
		       (SELECT count(*) FROM ONLY kaname.audit_outbox
		        WHERE event_type='iam.access_binding.revoked' AND event_payload->>'binding_id'=$1
		          AND tenant_account_id=$3 AND event_payload->>'actor'=$4
		          AND event_payload->>'subject_type'='user' AND event_payload->>'subject_id'=$6
		          AND event_payload->>'role_id'=$7)
		FROM ONLY kaname.operation_admissions a
		LEFT JOIN ONLY kaname.operations o ON o.id=a.operation_id
		WHERE a.target_type='iam.accessBinding' AND a.target_id=$1 AND a.metadata_type=$5
	`, binding, operation, f.account, f.author, stored.Metadata.GetTypeUrl(), f.recipient, f.roles[arm]).
		Scan(&admissions, &effects, &audit, &matchingAudit))
	require.Equal(t, 1, admissions, "one admission for this binding's revoke")
	require.Equal(t, 1, effects, "that admission holds the single applied effect")
	require.Equal(t, 1, audit, "one revocation audit row for this binding")
	require.Equal(t, 1, matchingAudit, "audit belongs to this actor, subject, role and account")
}
