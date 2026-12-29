// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

const (
	pointCaptureCall = "FROM kaname.authority_binding_stage_capture_target_project_v1("
	fullCaptureCall  = "FROM kaname.authority_binding_stage_sequence_capture_v3("
)

type targetProjectTrace struct {
	verificationIntervalTrace
	point        [][]byte
	full         [][]byte
	queryCatalog int
	scans        int
}

func (tr *targetProjectTrace) TraceQueryStart(ctx context.Context, c *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	switch {
	case strings.Contains(q.SQL, pointCaptureCall):
		tr.point = append(tr.point, q.Args[0].([]byte))
	case strings.Contains(q.SQL, fullCaptureCall), strings.Contains(q.SQL, verificationCapture):
		tr.full = append(tr.full, q.Args[0].([]byte))
	case strings.Contains(q.SQL, "WITH point AS ("):
		tr.queryCatalog++
	case strings.Contains(q.SQL, ") candidates WHERE id>$3 ORDER BY id LIMIT $4"):
		tr.scans++
	}
	return tr.verificationIntervalTrace.TraceQueryStart(ctx, c, q)
}

func requireTargetProjectPair(t *testing.T, f targetProjectSQLFixture, binding domain.AccessBindingID, payload []byte) {
	t.Helper()
	var proposal targetProjectSQLProposal
	require.NoError(t, json.Unmarshal(payload, &proposal))
	require.Equal(t, string(binding), proposal.Binding)
	require.Len(t, proposal.Coordinates, 2)
	require.Equal(t, "iam.account", proposal.Coordinates[0].Type)
	require.Equal(t, f.account, proposal.Coordinates[0].ID)
	require.Equal(t, "iam.project", proposal.Coordinates[1].Type)
	require.Equal(t, f.project, proposal.Coordinates[1].ID)
}

func TestBindingTargetProjectClaim(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	r := writerProtocolRig(t)
	invitationDeliveryGrantReadiness(t, r)
	f := seedTargetProjectSQLFixture(t, r)
	base := context.WithoutCancel(r.ctx)
	for i, arm := range []string{"anchor", "names"} {
		t.Run(arm, func(t *testing.T) {
			r := bindingFunctionalRequestRig(t, r, base)
			subject := f.recipients[i]
			id := f.bind(t, r, subject, arm)
			require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, id, "user:"+subject, "v_get", "project:"+f.project))
			for _, pass := range []string{"first", "steady"} {
				t.Run(pass, func(t *testing.T) {
					r := bindingFunctionalRequestRig(t, r, base)
					queue, claim := claimVerificationTarget(t, r, id)
					claim.Observation = &seed.BindingObservation{}
					trace := &targetProjectBudgetTrace{}
					engine := bindingStageEngine(t, r, trace)
					require.NoError(t, engine.SweepBinding(seed.WithBindingClaim(r.ctx, claim), id))
					require.Empty(t, trace.full)
					require.Len(t, trace.point, 1)
					requireTargetProjectPair(t, f, id, trace.point[0])
					require.Equal(t, 2, trace.queryCatalog)
					require.Zero(t, trace.scans)
					require.Zero(t, trace.rebases)
					require.Zero(t, trace.localLocks)
					require.Positive(t, trace.globalLocks)
					require.Equal(t, 1, trace.applies)
					proposal := requireTargetProjectInventoryBudget(t, trace, 100000, 4096)
					if pass == "steady" {
						for _, kind := range []int{10, 11} {
							var rows int
							for _, source := range proposal.Sources {
								if source.Kind == kind {
									rows += len(source.States)
								}
							}
							require.Positive(t, rows, "steady pass must reuse stored rows from source %d", kind)
						}
					}
					require.Len(t, claim.Observation.Attempts, 1)
					require.Equal(t, "target_v1", claim.Observation.Attempts[0].ProjectCensus)
					require.Equal(t, new(2), claim.Observation.Attempts[0].ProjectCoordinates)
					verificationFinishClaim(t, r, queue, claim)
					if pass == "first" {
						targetProjectWindowEvidence(t, r, f, claim, subject)
					}
					assertProjectInviteWork(t, r, claim, claim.Generation, claim.Generation)
					require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, id, "user:"+subject, "v_get", "project:"+f.project))
					require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, id, "user:"+subject, "v_get", "project:"+f.foreignProject))
				})
			}
		})
	}
	for i, winner := range []string{"post_commit", "queue"} {
		t.Run("writer_"+winner, func(t *testing.T) {
			checkTargetProjectWriter(t, r, f, i+2, winner)
		})
	}
}

func TestBindingTargetProjectConvergesRetainedLedger(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	r, c := targetProjectChangesFixture(t, false, false)
	base := context.WithoutCancel(r.ctx)
	require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(r.ctx, c.id))
	assertTargetProjectChangesLedger(t, r, c, c.subject, c.f.project)

	// Keep the ACTIVE member and its correct contribution. Convergence
	// must discover and revoke the extra tuple from the carrier ledger.
	member := reconcile.MemberCoord{ObjectType: "iam.project", ObjectID: c.f.project}
	stale := domain.MembershipTuple{User: "user:" + c.alternate, Relation: "v_get", Object: "project:" + c.f.project}
	targetProjectChangeOne(t, r, `INSERT INTO kaname.access_binding_emitted_tuples
		(binding_id,member_object_type,member_object_id,fga_user,relation,object,source)
		VALUES($1,$2,$3,$4,$5,$6,'member')`, c.id, member.ObjectType, member.ObjectID, stale.User, stale.Relation, stale.Object)
	require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, c.id, stale.User, stale.Relation, stale.Object))

	r = bindingFunctionalRequestRig(t, r, base)
	queue, claim := claimVerificationTarget(t, r, c.id)
	claim.Observation = &seed.BindingObservation{}
	trace := &targetProjectBudgetTrace{}
	engine := bindingStageEngine(t, r, trace)
	require.NoError(t, engine.ConvergeBinding(seed.WithBindingClaim(r.ctx, claim), c.id))

	require.Empty(t, trace.full)
	require.Zero(t, trace.scans)
	require.Equal(t, 1, trace.applies)
	proposal := requireTargetProjectInventoryBudget(t, trace, 100000, 4096)
	requireTargetProjectPair(t, c.f, c.id, trace.point[0])
	require.True(t, proposal.Converge)
	require.JSONEq(t, "[]", string(proposal.Coordinates[0].Commands))
	var commands []reconcile.BindingCommand
	require.NoError(t, json.Unmarshal(proposal.Coordinates[1].Commands, &commands))
	require.Equal(t, []reconcile.BindingCommand{
		{Kind: "forget", Binding: c.id, Rows: []reconcile.LedgerRow{{Member: member, Tuple: stale}}},
		{Kind: "delete", Tuples: []domain.MembershipTuple{stale}},
	}, commands)
	require.Len(t, claim.Observation.Attempts, 1)
	require.Equal(t, "target_v1", claim.Observation.Attempts[0].ProjectCensus)
	require.Equal(t, new(2), claim.Observation.Attempts[0].ProjectCoordinates)

	verificationFinishClaim(t, r, queue, claim)
	assertTargetProjectChangesLedger(t, r, c, c.subject, c.f.project)
	assertTargetProjectChangesRead(t, r, c.subject, c.f.project, true)
}

func targetProjectWindowEvidence(t *testing.T, r protocolRig, f targetProjectSQLFixture, claim seed.BindingClaim, subject string) {
	t.Helper()
	data, err := os.ReadFile("../../../../operator/test/kind/binding-direct.sql")
	require.NoError(t, err)
	var role string
	require.NoError(t, r.runtime.QueryRow(r.ctx, "SELECT role_id FROM ONLY kaname.access_bindings WHERE id=$1", claim.ID).Scan(&role))
	sql := strings.NewReplacer("$binding", string(claim.ID), "$owner", f.issuer, "$reader", subject, "$project", f.project, "$account", f.account, "$role", role).Replace(string(data))
	var result struct {
		Status   string
		Subjects bool
		Matched  int
		Receipts []struct {
			Generation int64
			Worker     string
			Attempts   []seed.BindingAttemptTiming
		}
	}
	require.NoError(t, r.runtime.QueryRow(r.ctx, sql).Scan(&result))
	require.Equal(t, "ACTIVE", result.Status)
	require.True(t, result.Subjects)
	require.Equal(t, 1, result.Matched)
	require.Len(t, result.Receipts, 1)
	ack := result.Receipts[0]
	require.Equal(t, claim.Generation, ack.Generation)
	require.NotEmpty(t, ack.Worker)
	require.Len(t, ack.Attempts, 1)
	require.Equal(t, new(2), ack.Attempts[0].ProjectCoordinates)
	require.Equal(t, "target_v1", ack.Attempts[0].ProjectCensus)
	require.Equal(t, claim.Observation.Attempts, ack.Attempts)
	mixed, err := os.ReadFile("../../../../operator/test/kind/pg-mixed-target-project.sql")
	require.NoError(t, err)
	mixedSQL := strings.NewReplacer("$binding", string(claim.ID), "$member", subject, "$project", f.project,
		"$account", f.account, "$role", role, "$filter", "c.generation=$1").Replace(string(mixed))
	var receipts []struct {
		Generation  string
		Worker      string
		Source      string
		Census      string
		Coordinates int
	}
	require.NoError(t, r.admin.QueryRow(r.ctx, mixedSQL, claim.Generation).Scan(&receipts))
	require.Len(t, receipts, 1)
	require.Equal(t, strconv.FormatInt(claim.Generation, 10), receipts[0].Generation)
	require.Equal(t, ack.Worker, receipts[0].Worker)
	require.Equal(t, "selector", receipts[0].Source)
	require.Equal(t, "target_v1", receipts[0].Census)
	require.Equal(t, 2, receipts[0].Coordinates)
	require.NoError(t, r.admin.QueryRow(r.ctx, strings.Replace(mixedSQL, "t.relation='v_get'", "t.relation='v_update'", 1), claim.Generation).Scan(&receipts))
	require.Empty(t, receipts)
	requireTargetProjectWindowObservations(t, r)
}

func requireTargetProjectWindowObservations(t *testing.T, r protocolRig) {
	t.Helper()
	observation, err := os.ReadFile("../../../../operator/test/kind/binding-observations.sql")
	require.NoError(t, err)
	var totals struct {
		Ack       int `json:"acknowledgements"`
		Unmatched int `json:"unmatched"`
		Confirmed int `json:"confirmed"`
	}
	require.NoError(t, r.runtime.QueryRow(r.ctx, string(observation), int64(0), time.Now().Add(time.Minute).UnixNano()).Scan(&totals))
	require.Positive(t, totals.Ack)
	require.Zero(t, totals.Unmatched)
	require.Equal(t, totals.Ack, totals.Confirmed)
}
