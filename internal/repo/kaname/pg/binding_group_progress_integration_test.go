// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func TestBindingGroupPublicationProgress(t *testing.T) {
	r := writerProtocolRig(t)
	own := stageSeedGroups(t, r, r.a, 1, "blue")[0]
	foreign := stageSeedGroups(t, r, r.b, 1, "blue")[0]
	wide := stageBinding(t, r, r.a, true)
	// One actual conflicting publication can land at each writer admission,
	// including the additional retry for a stale global census.
	peers := make([]domain.AccessBindingID, 4)
	for i := range peers {
		peers[i] = stageBinding(t, r, r.a, true)
	}
	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))

	first := kanamepg.NewBindingWorkQueue(r.runtime, "wide")
	other := kanamepg.NewBindingWorkQueue(r.runtime, "group-peer")
	const removed domain.AccessBindingID = "removed-binding"
	require.NoError(t, first.RequestBinding(r.ctx, wide, 1))
	claim, err := claimDeltaTarget(t, r, first, wide, time.Minute)
	require.NoError(t, err)
	require.True(t, claim.ID == wide, "the wide census must be claimed first")
	claim.Observation = &seed.BindingObservation{}
	for i, id := range peers {
		require.NoError(t, other.RequestBinding(r.ctx, id, int64(i+2)))
	}
	require.NoError(t, other.RequestBinding(r.ctx, removed, 6))

	trace := &bindingRegistrationTrace{beforeEntry: make(chan chan struct{}), registrations: len(peers)}
	wideEngine := bindingStageEngine(t, r, trace)
	peerEngine := bindingStageEngine(t, r, nil)
	ctx, cancel := context.WithCancel(r.ctx)
	finished := make(chan struct{})
	var sweepErr error
	t.Cleanup(func() {
		cancel()
		<-finished
	})
	go func() {
		defer close(finished)
		sweepErr = wideEngine.SweepBinding(seed.WithBindingClaim(ctx, claim), wide)
	}()

	apply := func(c seed.BindingClaim) {
		t.Helper()
		c.Observation = &seed.BindingObservation{}
		require.NoError(t, peerEngine.SweepBinding(seed.WithBindingClaim(r.ctx, c), c.ID))
		ok, err := other.FinishBinding(r.ctx, c, seed.BindingConvergeOutcomeConverged)
		require.NoError(t, err)
		require.True(t, ok, "the second queue must acknowledge its publication")
	}
	claimPeer := func() seed.BindingClaim {
		t.Helper()
		c, err := other.ClaimBinding(r.ctx, time.Minute)
		require.NoError(t, err)
		return c
	}

	var admissions, overlappingPublications int
	var removedWhilePaused bool
loop:
	for {
		select {
		case resume := <-trace.beforeEntry:
			admissions++
			require.Zero(t, stageCount(t, r, wide), "the wide census is still paused before publication")
			c := claimPeer()
			if c.ID == removed {
				apply(c)
				removedWhilePaused = true
				c = claimPeer()
			}
			if c.ID != "" {
				require.True(t, c.ID == peers[overlappingPublications], "the oldest conflicting peer should be the only possible competing publication")
				apply(c)
				overlappingPublications++
				var published bool
				require.NoError(t, r.admin.QueryRow(r.ctx, `
					SELECT EXISTS(SELECT FROM kaname_reconcile.binding_publication_delta
						WHERE binding_id=$1 AND scope='' AND $2=ANY(effective_group_ids))`, c.ID, own).Scan(&published))
				require.True(t, published, "the competing publication must change the shared group footprint")
			}
			close(resume)
		case <-finished:
			break loop
		case <-r.ctx.Done():
			t.Fatal(r.ctx.Err())
		}
	}

	// A committed publication releases the competing work even while the
	// first worker still holds the lease and has yet to acknowledge it.
	var next seed.BindingClaim
	outcome := seed.BindingConvergeOutcomeFailed
	if sweepErr == nil {
		outcome = seed.BindingConvergeOutcomeConverged
		next = claimPeer()
		require.True(t, next.ID == peers[0], "the first pending peer must be claimable before the wide ACK")
	}
	ack, err := first.AcknowledgeBinding(r.ctx, claim, outcome)
	require.NoError(t, err)
	require.Equal(t, outcome, ack)
	var due bool
	require.NoError(t, r.runtime.QueryRow(r.ctx, `
		SELECT w.completed<w.requested AND NOT e.reconciled
		FROM kaname.binding_reconcile_work w JOIN kaname.binding_reconcile_event e USING (binding_id)
		WHERE w.binding_id=$1 AND e.event_id=1`, wide).Scan(&due))
	t.Logf("writer admissions=%d, overlapping publications=%d, PostgreSQL 40001 conflicts=%d, due=%t",
		admissions, overlappingPublications, len(trace.epochErrors), due)
	if sweepErr != nil {
		var sqlErr *pgconn.PgError
		if errors.As(sweepErr, &sqlErr) {
			t.Fatalf("wide publication failed: retry exhausted=%t, SQLSTATE %s",
				strings.Contains(sweepErr.Error(), "binding stage retry exhausted"), sqlErr.Code)
		}
		t.Fatalf("wide publication failed (%T)", sweepErr)
	}
	require.False(t, due)
	require.Equal(t, 1, admissions)
	require.Zero(t, overlappingPublications)
	require.Empty(t, trace.epochErrors)
	require.True(t, removedWhilePaused, "unrelated removed work must advance while the census is paused")

	for i, id := range peers {
		if i > 0 {
			next = claimPeer()
		}
		require.True(t, next.ID == id, "queued group work must advance in order")
		apply(next)
	}
	bindings := append([]domain.AccessBindingID{wide}, peers...)
	for _, id := range bindings {
		var user string
		require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT subject_id FROM kaname.access_bindings WHERE id=$1`, id).Scan(&user))
		assertBindingWorkerGrant(t, r, id, user, own, own, foreign)
	}
	all := append(bindings, removed)
	var completed, failed, pending, once int
	require.NoError(t, r.runtime.QueryRow(r.ctx, `
		SELECT count(*) FILTER (WHERE requested=completed AND successes=1 AND lease_token IS NULL),
		       count(*) FILTER (WHERE failures<>0 OR recoveries<>0),
		       (SELECT count(*) FROM kaname.binding_reconcile_event WHERE binding_id=ANY($1::text[]) AND NOT reconciled),
		       (SELECT count(*) FROM kaname.binding_reconcile_observation o
		        WHERE binding_id=ANY($1::text[]) AND outcome='converged' AND jsonb_array_length(o.attempts)=1
		          AND NOT (o.attempts->0 ?| ARRAY['failure','conflict']))
		FROM kaname.binding_reconcile_work WHERE binding_id=ANY($1::text[])`, all).
		Scan(&completed, &failed, &pending, &once))
	require.Equal(t, len(all), completed)
	require.Zero(t, failed)
	require.Zero(t, pending)
	require.Equal(t, len(all), once, "each delivery must finish in one error-free attempt")
}
