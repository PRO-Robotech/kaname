// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/stretchr/testify/require"
)

// Keep the actual previous application usable for the image-only rollback.
// Both the first and the empty sweep need an applied receipt for the claim.
func TestBindingTargetProjectFullClaim(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	stage, _ := historicalMigrationStage(t, "_binding_project_projection.sql")
	origin := writerProtocolRig(t, stage)
	invitationDeliveryGrantReadiness(t, origin)
	f := seedTargetProjectSQLFixture(t, origin)
	base := context.WithoutCancel(origin.ctx)
	id := f.bind(t, origin, f.recipients[0], "anchor")
	for _, pass := range []string{"first", "steady"} {
		t.Run(pass, func(t *testing.T) {
			r := bindingFunctionalRequestRig(t, origin, base)
			queue, claim := claimVerificationTarget(t, r, id)
			claim.Observation = &seed.BindingObservation{}
			trace := &verificationIntervalTrace{}
			engine := bindingStageEngine(t, r, trace)
			require.NoError(t, engine.SweepBinding(seed.WithBindingClaim(r.ctx, claim), id))
			require.Len(t, trace.captures, 1)
			var full targetProjectSQLProposal
			require.NoError(t, json.Unmarshal(trace.captures[0], &full))
			require.Equal(t, string(id), full.Binding)
			require.Len(t, full.Coordinates, 31)
			require.Equal(t, 1, trace.applies)
			require.Positive(t, trace.globalLocks)
			require.Zero(t, trace.localLocks)
			require.Len(t, claim.Observation.Attempts, 1)
			require.Equal(t, "scoped_v1", claim.Observation.Attempts[0].ProjectCensus)
			require.Equal(t, new(31), claim.Observation.Attempts[0].ProjectCoordinates)
			verificationFinishClaim(t, r, queue, claim)
			assertProjectInviteWork(t, r, claim, claim.Generation, claim.Generation)
			require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, id, "user:"+f.recipients[0], "v_get", "project:"+f.project))
			require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, id, "user:"+f.recipients[0], "v_get", "project:"+f.foreignProject))
		})
	}
}
