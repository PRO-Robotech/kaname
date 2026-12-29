// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/stretchr/testify/require"
)

type targetProjectFullResult struct {
	Members, Contributions, RetainedMembers, RetainedLedger int
	Granted                                                 bool
}

// Replay the same workloads on the two real schema versions. A stale member,
// including one whose object has gone away, must be processed on the full path.
func TestBindingTargetProjectFallback(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	control := map[string]targetProjectFullResult{}
	for _, schema := range []struct{ name, suffix string }{
		{"previous", "_binding_project_projection.sql"}, {"current", "_binding_target_project.sql"},
	} {
		if !t.Run(schema.name, func(t *testing.T) {
			stage, _ := historicalMigrationStage(t, schema.suffix)
			origin := writerProtocolRig(t, stage)
			invitationDeliveryGrantReadiness(t, origin)
			f := seedTargetProjectSQLFixture(t, origin)
			targetProjectPublishStructure(t, origin, f, "")
			// Reuse the static model within this schema. Execute opens a fresh read snapshot.
			read := newTargetProjectReader(t, origin)
			base := context.WithoutCancel(origin.ctx)
			for index, tc := range []struct {
				name, status, old string
				grant             bool
			}{
				{"rejected", "REJECTED", f.foreignProject, true},
				{"missing_object", "ACTIVE", ids.NewID(domain.PrefixProject), true},
				{"ledger_without_member", "", f.foreignProject, true},
				{"mismatch", "", "", false},
				{"labels", "", "", false},
				{"other_verb", "", "", true},
				{"capability", "", "", true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					r := bindingFunctionalRequestRig(t, origin, base)
					subject := f.recipients[index]
					rule := domain.Rule{Module: "iam", Resources: []string{"project"}, Verbs: []string{"get"}}
					switch tc.name {
					case "mismatch":
						rule.ResourceNames = []string{f.foreignProject}
					case "labels":
						rule.MatchLabels = map[string]string{"team": "unmatched"}
					case "other_verb":
						rule.Verbs = []string{"get", "list"}
					}
					assertTargetProjectRead(t, r.ctx, read, subject, f.project, false)
					assertTargetProjectRead(t, r.ctx, read, subject, f.foreignProject, false)
					rules := domain.Rules{rule}
					if tc.name == "capability" {
						rules = append(rules, domain.Rule{Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"create"}})
					}
					id := f.bindRule(t, r, subject, tc.name, rules...)
					if tc.old != "" {
						insertTargetProjectHistory(t, r, string(id), subject, tc.old, tc.status)
					}
					assertTargetProjectRead(t, r.ctx, read, subject, f.foreignProject, false)
					// The live decision can already use the new canonical binding.
					// No materialized object contribution exists until the sweep.
					assertTargetProjectRead(t, r.ctx, read, subject, f.project, tc.grant)
					require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, id, "user:"+subject, "v_get", "project:"+f.project))
					queue, claim := claimVerificationTarget(t, r, id)
					claim.Observation = &seed.BindingObservation{}
					trace := &targetProjectTrace{}
					engine := bindingStageEngine(t, r, trace)
					require.NoError(t, engine.SweepBinding(seed.WithBindingClaim(r.ctx, claim), id))
					require.Empty(t, trace.point)
					require.Len(t, trace.full, 1)
					require.Positive(t, trace.scans)
					require.Equal(t, 1, trace.applies)
					require.Len(t, claim.Observation.Attempts, 1)
					attempt := claim.Observation.Attempts[0]
					require.Equal(t, "scoped_v1", attempt.ProjectCensus)
					count := 31
					if tc.name == "missing_object" {
						count++
					}
					targetProjectFullCensus(t, id, trace.full[0], count)
					require.Equal(t, new(count), attempt.ProjectCoordinates)
					verificationFinishClaim(t, r, queue, claim)
					assertProjectInviteWork(t, r, claim, claim.Generation, claim.Generation)
					var out targetProjectFullResult
					require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT
          (SELECT count(*) FROM ONLY kaname.access_binding_target_members WHERE binding_id=$1),
          (SELECT count(*) FROM ONLY kaname.access_binding_emitted_tuples WHERE binding_id=$1 AND member_object_type<>''),
          (SELECT count(*) FROM ONLY kaname.access_binding_target_members WHERE binding_id=$1 AND object_id=$2),
          (SELECT count(*) FROM ONLY kaname.access_binding_emitted_tuples WHERE binding_id=$1 AND member_object_id=$2 AND member_object_type<>'')`, id, tc.old).Scan(&out.Members, &out.Contributions, &out.RetainedMembers, &out.RetainedLedger))
					out.Granted = ledgerHasTuple(t, r.ctx, r.runtime, id, "user:"+subject, "v_get", "project:"+f.project)
					require.Equal(t, tc.grant, out.Granted)
					assertTargetProjectRead(t, r.ctx, read, subject, f.project, tc.grant)
					assertTargetProjectRead(t, r.ctx, read, subject, f.foreignProject, false)
					require.Zero(t, out.RetainedMembers)
					// A historical receipt alone has no active member to revoke. The
					// full 212 verifier permits no new delete command in this case.
					// Both versions must see that row and must never grant access for it.
					orphan := tc.name == "ledger_without_member"
					require.Equal(t, orphan, ledgerHasTuple(t, r.ctx, r.runtime, id, "user:"+subject, "v_get", "project:"+f.foreignProject))
					if orphan {
						require.Equal(t, 1, out.RetainedLedger)
					} else {
						require.Zero(t, out.RetainedLedger)
					}
					if schema.name == "previous" {
						control[tc.name] = out
					} else {
						require.Contains(t, control, tc.name)
						require.Equal(t, control[tc.name], out)
					}
				})
			}
		}) {
			return
		}
	}
}
