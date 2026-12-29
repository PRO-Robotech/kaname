// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/stretchr/testify/require"
)

// Pause the real sweep outside the authority writer. No polling or sleeps
// determine which snapshot crosses a migration boundary.
func startTargetProjectSweep(t *testing.T, r protocolRig, claim seed.BindingClaim, pauses ...string) (*verificationSweep, *targetProjectTrace) {
	t.Helper()
	tr := &targetProjectTrace{verificationIntervalTrace: verificationIntervalTrace{pauses: pauses, at: make(chan verificationStatement)}}
	engine := bindingStageEngine(t, r, tr)
	ctx, cancel := context.WithCancel(seed.WithBindingClaim(r.ctx, claim))
	sweep := &verificationSweep{verificationIntervalTrace: &tr.verificationIntervalTrace, ctx: ctx, done: make(chan struct{})}
	go func() {
		defer close(sweep.done)
		sweep.err = engine.SweepBinding(ctx, claim.ID)
	}()
	t.Cleanup(func() { cancel(); <-sweep.done })
	return sweep, tr
}

func targetProjectFullCensus(t *testing.T, binding domain.AccessBindingID, payload []byte, coordinates int) {
	t.Helper()
	var full targetProjectSQLProposal
	require.NoError(t, json.Unmarshal(payload, &full))
	require.Equal(t, string(binding), full.Binding)
	require.Len(t, full.Coordinates, coordinates)
}

func TestBindingTargetProjectRollback(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	step, previous := historicalMigrationStage(t, "_binding_target_project.sql")
	require.EqualValues(t, 20261228044338, previous)
	origin := writerProtocolRig(t, step)
	invitationDeliveryGrantReadiness(t, origin)
	base := context.WithoutCancel(origin.ctx)
	provider := historicalMigrationProvider(t, origin, step)
	restoreStagedMigrationAtCleanup(t, provider, step.version)
	f := seedTargetProjectSQLFixture(t, origin)
	for index, tc := range []struct{ name, gate, arm string }{
		{"before-capture", pointCaptureCall, "anchor"},
		{"before-writer", projectionWriterBegin, "names"},
	} {
		if !t.Run(tc.name, func(t *testing.T) {
			r := bindingFunctionalRequestRig(t, origin, base)
			id := f.bind(t, r, f.recipients[index], tc.arm)
			queue, claim := claimVerificationTarget(t, r, id)
			claim.Observation = &seed.BindingObservation{}
			prior := bindingVerificationPreserved(t, r, claim)
			sweep, trace := startTargetProjectSweep(t, r, claim, tc.gate, verificationCapture)
			point := sweep.pause(t)
			require.Contains(t, point.sql, tc.gate)
			require.Len(t, trace.point, 1)
			requireTargetProjectPair(t, f, id, trace.point[0])
			require.Empty(t, trace.full)
			require.Zero(t, trace.applies)
			verificationAssertUnapplied(t, r, claim)
			down, err := provider.Down(r.ctx)
			require.NoError(t, err)
			require.Equal(t, step.version, down.Source.Version)
			requireTargetProjectSQLCatalog(t, r, false)
			close(point.resume)

			retry := sweep.pause(t)
			require.Contains(t, retry.sql, verificationCapture)
			require.Len(t, trace.full, 1)
			require.Len(t, trace.point, 1)
			targetProjectFullCensus(t, id, trace.full[0], 31)
			require.Positive(t, trace.scans)
			require.Zero(t, trace.applies)
			verificationAssertUnapplied(t, r, claim)
			require.Equal(t, prior, bindingVerificationPreserved(t, r, claim))
			close(retry.resume)
			sweep.finish(t, 2, 1, "")
			require.Len(t, claim.Observation.Attempts, 2)
			require.Empty(t, claim.Observation.Attempts[0].ProjectCensus)
			require.Equal(t, "scoped_v1", claim.Observation.Attempts[1].ProjectCensus)
			require.Equal(t, new(31), claim.Observation.Attempts[1].ProjectCoordinates)
			verificationFinishClaim(t, r, queue, claim)
			assertProjectInviteWork(t, r, claim, claim.Generation, claim.Generation)
			require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, id, "user:"+f.recipients[index], "v_get", "project:"+f.project))

			up, err := provider.UpByOne(r.ctx)
			require.NoError(t, err)
			require.Equal(t, step.version, up.Source.Version)
			requireTargetProjectSQLCatalog(t, r, true)
			nextQueue, next := claimVerificationTarget(t, r, id)
			require.Greater(t, next.Generation, claim.Generation)
			next.Observation = &seed.BindingObservation{}
			trace = &targetProjectTrace{}
			require.NoError(t, bindingStageEngine(t, r, trace).SweepBinding(seed.WithBindingClaim(r.ctx, next), id))
			require.Len(t, trace.point, 1)
			requireTargetProjectPair(t, f, id, trace.point[0])
			require.Empty(t, trace.full)
			require.Zero(t, trace.scans)
			require.Equal(t, 1, trace.applies)
			verificationFinishClaim(t, r, nextQueue, next)
			assertProjectInviteWork(t, r, next, next.Generation, next.Generation)
		}) {
			return
		}
	}
}
