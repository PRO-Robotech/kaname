// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
)

func TestBindingTargetProjectCatalogStopsFullFallback(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	origin := writerProtocolRig(t)
	invitationDeliveryGrantReadiness(t, origin)
	f := seedTargetProjectSQLFixture(t, origin)
	base := context.WithoutCancel(origin.ctx)
	for index, phase := range []string{"before-capture", "before-writer", "extra-verb"} {
		t.Run(phase, func(t *testing.T) {
			r := bindingFunctionalRequestRig(t, origin, base)
			subject := f.recipients[index]
			var id domain.AccessBindingID
			if phase == "extra-verb" {
				id = f.bindRule(t, r, subject, "extra_verb", domain.Rule{
					Module: "iam", Resources: []string{"project"}, Verbs: []string{"get", "list"},
				})
			} else {
				id = f.bind(t, r, subject, []string{"anchor", "names"}[index])
				insertTargetProjectHistory(t, r, string(id), subject, f.foreignProject, "REJECTED")
			}
			queue, claim := claimVerificationTarget(t, r, id)
			before := bindingVerificationPreserved(t, r, claim)
			members, audits := bindingRejectionEffects(t, r, id)
			catalog := func() {
				_, err := r.admin.Exec(r.ctx, `CREATE FUNCTION kaname._authority_binding_stage_target_project_coordinates_v1(boolean)
       RETURNS boolean LANGUAGE sql AS 'SELECT $1'`)
				require.NoError(t, err)
			}
			var failure error
			if phase == "before-capture" {
				catalog()
				tr := &targetProjectTrace{}
				failure = bindingStageEngine(t, r, tr).SweepBinding(seed.WithBindingClaim(r.ctx, claim), id)
				require.Empty(t, tr.full)
				require.Empty(t, tr.point)
				require.Equal(t, 1, tr.queryCatalog)
				require.Zero(t, tr.applies)
			} else {
				sweep, tr := startTargetProjectSweep(t, r, claim, projectionWriterBegin)
				writer := sweep.pause(t)
				require.Len(t, tr.full, 1)
				require.Empty(t, tr.point)
				catalog()
				close(writer.resume)
				select {
				case <-sweep.done:
					failure = sweep.err
				case <-sweep.ctx.Done():
					t.Fatal(sweep.ctx.Err())
				}
				require.Equal(t, 2, tr.queryCatalog)
				require.Zero(t, tr.applies)
			}
			require.ErrorIs(t, failure, kaname.ErrSourceUnconfirmed)
			verificationAssertUnapplied(t, r, claim)
			require.Equal(t, before, bindingVerificationPreserved(t, r, claim))
			gotMembers, gotAudits := bindingRejectionEffects(t, r, id)
			require.ElementsMatch(t, members, gotMembers)
			require.ElementsMatch(t, audits, gotAudits)
			cleanup, cancel := context.WithTimeout(base, 5*time.Second)
			defer cancel()
			_, err := r.admin.Exec(cleanup, "DROP FUNCTION kaname._authority_binding_stage_target_project_coordinates_v1(boolean)")
			require.NoError(t, err)
			tr := &targetProjectTrace{}
			require.NoError(t, bindingStageEngine(t, r, tr).SweepBinding(seed.WithBindingClaim(r.ctx, claim), id))
			require.Len(t, tr.full, 1)
			require.Empty(t, tr.point)
			require.Equal(t, 2, tr.queryCatalog)
			require.Equal(t, 1, tr.applies)
			verificationFinishClaim(t, r, queue, claim)
			require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, id, "user:"+subject, "v_get", "project:"+f.project))
		})
	}
}
