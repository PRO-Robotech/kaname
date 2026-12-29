// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
)

// Run both real writers in each order. The second pass must leave the
// original member/v_get intact without claiming credit for its insertion.
func checkTargetProjectWriter(t *testing.T, origin protocolRig, fixture targetProjectSQLFixture, index int, winner string) {
	t.Helper()
	r := bindingFunctionalRequestRig(t, origin, context.WithoutCancel(origin.ctx))
	subject := fixture.recipients[index]
	id := fixture.bindRule(t, r, subject, "timing_"+winner, domain.Rule{
		Module: "iam", Resources: []string{"project"}, ResourceNames: []string{fixture.project}, Verbs: []string{"get"},
	})
	// Check the exact primary observation used by the P12 sampler, including
	// provenance. The second pass must keep this same committed contribution.
	contribution := func() string {
		var xmin string
		err := r.runtime.QueryRow(r.ctx, `SELECT coalesce((SELECT t.xmin::text
			FROM kaname.access_binding_emitted_tuples t
			JOIN ONLY kaname.access_bindings b ON b.id=t.binding_id
			WHERE t.binding_id=$1 AND b.status='ACTIVE' AND t.source='member'
			  AND t.member_object_type='iam.project' AND t.member_object_id=$2
			  AND t.fga_user='user:' || $3::text AND t.relation='v_get'
			  AND t.object='project:' || $2::text), '')`, id, fixture.project, subject).Scan(&xmin)
		require.NoError(t, err)
		return xmin
	}
	require.Empty(t, contribution())
	var logs bytes.Buffer
	engine := bindingStageEngine(t, r, nil)
	engine.EnableBindingMaterializationTiming(slog.New(slog.NewJSONHandler(&logs, nil)))
	forward := func() {
		now := kaname.BindingClockNS()
		ctx := kaname.WithBindingPostCommitTiming(r.ctx, id, kaname.BindingPostCommitTiming{ScheduledNS: now, StartedNS: now, ReceiptNS: now})
		require.NoError(t, engine.ReconcileBindingForward(ctx, id))
	}
	queued := func() {
		queue, claim := claimVerificationTarget(t, r, id)
		claim.Observation = &seed.BindingObservation{}
		require.NoError(t, engine.SweepBinding(seed.WithBindingClaim(r.ctx, claim), id))
		verificationFinishClaim(t, r, queue, claim)
		assertProjectInviteWork(t, r, claim, claim.Generation, claim.Generation)
	}
	first, second := forward, queued
	if winner == "queue" {
		first, second = queued, forward
	}
	first()
	original := contribution()
	require.NotEmpty(t, original)
	var event struct {
		Message string `json:"msg"`
		Timing  struct {
			Key       string `json:"binding_sha256"`
			Source    string `json:"source"`
			Attempt   int    `json:"attempt"`
			Scheduled int64  `json:"scheduled_ns"`
			Inserted  int64  `json:"inserted_ns"`
			Send      int64  `json:"send_ns"`
			Ack       int64  `json:"ack_ns"`
		} `json:"timing"`
	}
	require.Positive(t, logs.Len(), "missing writer for the confirmed project grant")
	require.NoError(t, json.Unmarshal(logs.Bytes(), &event))
	require.Equal(t, "binding materialization timing", event.Message)
	sample := event.Timing
	require.True(t, sample.Key == kaname.BindingEvidenceDigest("binding", string(id)))
	require.Equal(t, winner, sample.Source)
	require.Equal(t, 1, sample.Attempt)
	require.Equal(t, winner == "post_commit", sample.Scheduled > 0)
	require.True(t, sample.Inserted > 0 && sample.Inserted <= sample.Send && sample.Send <= sample.Ack)
	logs.Reset()
	second()
	require.True(t, original == contribution(), "already committed contribution was replaced")
	require.Zero(t, logs.Len(), "already present contribution cannot identify a new writer")
	require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, id, "user:"+subject, "v_get", "project:"+fixture.foreignProject))
}
