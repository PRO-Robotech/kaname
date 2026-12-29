// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

type targetProjectBudgetTrace struct {
	targetProjectTrace
	epochReads, memberTypeReads, prepareCalls, writerCatalogReads int
	prepareRows, prepareReads, dependencyReads                    int
	captureRows, captureReads, directReads, ancestorReads         int
	carrierMembers, carrierLedger, pointMembers, pointLedger      int
}

func (tr *targetProjectBudgetTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, query pgx.TraceQueryStartData) context.Context {
	switch {
	case strings.Contains(query.SQL, pointCaptureCall):
		tr.captureRows = query.Args[3].(int)
		tr.captureReads = query.Args[4].(int)
	case strings.Contains(query.SQL, "SELECT kaname.authority_binding_epoch_read("):
		tr.epochReads++
	case strings.Contains(query.SQL, "SELECT DISTINCT object_type FROM kaname.access_binding_target_members"):
		tr.memberTypeReads++
	case strings.Contains(query.SQL, "FROM kaname.authority_binding_stage_sequence_prepare_v3("):
		tr.prepareCalls++
		tr.prepareRows = query.Args[3].(int)
		tr.prepareReads = query.Args[4].(int)
	case strings.Contains(query.SQL, "SELECT EXISTS(SELECT FROM kaname.active_account_ids WHERE account_id=$1)"):
		tr.dependencyReads++
	case strings.Contains(query.SQL, "FROM kaname.access_binding_target_members r WHERE r.binding_id=$1"):
		tr.carrierMembers++
	case strings.Contains(query.SQL, "FROM kaname.access_binding_emitted_tuples r WHERE r.binding_id=$1"):
		tr.carrierLedger++
	case strings.Contains(query.SQL, "WHERE object_type = $2 AND object_id = $3 AND binding_id = $1"):
		tr.pointMembers++
	case strings.Contains(query.SQL, "WHERE binding_id = $1 AND member_object_type = $2 AND member_object_id = $3"):
		tr.pointLedger++
	case strings.HasPrefix(query.SQL, "SELECT o.id, ") && strings.HasSuffix(query.SQL, " WHERE o.id = $1"):
		tr.directReads++
	case strings.Contains(query.SQL, "ORDER BY pe.depth ASC"):
		tr.ancestorReads++
	case strings.Contains(query.SQL, "WITH point AS (") && len(tr.point)+len(tr.full) != 0:
		tr.writerCatalogReads++
	}
	return tr.targetProjectTrace.TraceQueryStart(ctx, conn, query)
}

func requireTargetProjectInventoryBudget(t *testing.T, tr *targetProjectBudgetTrace, rows, reads int) targetProjectSQLProposal {
	t.Helper()
	require.Len(t, tr.point, 1)
	require.Equal(t, 1, tr.carrierMembers)
	require.Equal(t, 1, tr.carrierLedger)
	require.Zero(t, tr.pointMembers)
	require.Zero(t, tr.pointLedger)
	require.Equal(t, 2, tr.directReads)
	require.Equal(t, 2, tr.ancestorReads)

	var proposal targetProjectSQLProposal
	require.NoError(t, json.Unmarshal(tr.point[0], &proposal))
	// Account for the two witnesses, the capability and point catalogs
	// (5 + 7 slots), and the active-account probe before the owner runs.
	const otherRows, otherReads = 2 + 5 + 7 + 1, 2 + 1 + 1 + 1
	chargedRows := otherRows
	for _, source := range proposal.Sources {
		chargedRows += len(source.States)
	}
	for _, coord := range proposal.Coordinates {
		var desired, commands []json.RawMessage
		require.NoError(t, json.Unmarshal(coord.Desired, &desired))
		require.NoError(t, json.Unmarshal(coord.Commands, &commands))
		chargedRows += 1 + len(desired) + len(commands)
	}
	require.Equal(t, chargedRows, rows-tr.captureRows)
	require.Equal(t, len(proposal.Sources)+tr.directReads+tr.ancestorReads+otherReads, reads-tr.captureReads)
	return proposal
}

func targetProjectBudgetRepository(t *testing.T, r protocolRig) (*kanamepg.Repository, *targetProjectBudgetTrace) {
	t.Helper()
	trace := &targetProjectBudgetTrace{}
	cfg := r.runtime.Config()
	cfg.ConnConfig.Tracer = trace
	pool, err := pgxpool.NewWithConfig(r.ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	return kanamepg.New(pool, nil), trace
}

func targetProjectBudgetDurableRows(t *testing.T, r protocolRig) [4]int {
	t.Helper()
	var counts [4]int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
		(SELECT count(*) FROM ONLY kaname.relation_fact),
		(SELECT count(*) FROM ONLY kaname.resource_journal),
		(SELECT count(*) FROM ONLY kaname.audit_outbox),
		(SELECT count(*) FROM ONLY kaname.fga_outbox)`).Scan(&counts[0], &counts[1], &counts[2], &counts[3]))
	return counts
}

func TestBindingTargetProjectSharedBudget(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	const maxRows, maxReads = 100000, 4096
	for _, tc := range []struct {
		name                       string
		previous, history, missing bool
		coordinates, dependencies  int
		census                     string
	}{
		{name: "point", coordinates: 2, dependencies: 1, census: "target_v1"},
		{name: "previous_catalog", previous: true, coordinates: 31, census: "scoped_v1"},
		{name: "retained_coordinate", history: true, coordinates: 31, census: "scoped_v1"},
		{name: "missing_dependency", missing: true, coordinates: 30, dependencies: 1, census: "scoped_v1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, c := targetProjectChangesFixture(t, tc.previous, false)
			base := context.WithoutCancel(r.ctx)
			if tc.history {
				targetProjectChangeHistorical(t, r, c)
			}
			if tc.missing {
				targetProjectChangeDelete(t, r, c)
			}
			queue, claim := claimVerificationTarget(t, r, c.id)
			before := targetProjectChangeEffects(t, r, c)
			durableRows := targetProjectBudgetDurableRows(t, r)
			assertTargetProjectChangesLedger(t, r, c, "", "")

			measure := func(rows int) kanamepg.BindingCapturedBudgetForTest {
				r := bindingFunctionalRequestRig(t, r, base)
				repo, trace := targetProjectBudgetRepository(t, r)
				ctx := seed.WithBindingClaim(r.ctx, claim)
				cost := kanamepg.ProbeBindingTargetProjectBudgetForTest(t, ctx, repo, r.bundle, c.id, rows, maxReads)
				require.Equal(t, tc.coordinates, cost.Coordinates)
				require.Equal(t, 2, trace.epochReads, "RR root witness and census witness")
				require.Equal(t, 2, trace.globalLocks, "RC checks before and after prepare")
				require.Zero(t, trace.memberTypeReads, "use the RR carrier inventory")
				require.Equal(t, 1, trace.prepareCalls)
				require.Equal(t, tc.dependencies, trace.dependencyReads)
				if tc.census == "target_v1" {
					require.Empty(t, trace.full)
					require.Len(t, trace.point, 1)
					requireTargetProjectPair(t, c.f, c.id, trace.point[0])
					require.Zero(t, trace.scans)
					requireTargetProjectInventoryBudget(t, trace, rows, maxReads)
				} else {
					require.Empty(t, trace.point)
					require.Len(t, trace.full, 1)
					require.Equal(t, 2, trace.scans)
					require.Equal(t, 1, trace.carrierMembers)
					require.Equal(t, 1, trace.carrierLedger)
					require.Equal(t, tc.coordinates, trace.pointMembers)
					require.Equal(t, tc.coordinates, trace.pointLedger)
				}
				require.Equal(t, 2, trace.queryCatalog, "both snapshots check the same migration catalog")
				require.Equal(t, 1, trace.writerCatalogReads)
				require.Equal(t, cost.BeforePrepareRows, trace.prepareRows)
				require.Equal(t, cost.BeforePrepareReads, trace.prepareReads)
				require.Equal(t, cost.AfterRRRows-1-7*trace.writerCatalogReads, cost.BeforePrepareRows)
				require.Equal(t, cost.AfterRRReads-1-trace.writerCatalogReads, cost.BeforePrepareReads)
				require.Equal(t, cost.AfterPrepareRows-1, cost.AfterEpochRows)
				require.Equal(t, cost.AfterPrepareReads-1, cost.AfterEpochReads)
				admissionCost := 1
				if tc.missing {
					admissionCost = 0
				}
				require.Equal(t, cost.AfterEpochRows-admissionCost, cost.AfterAdmissionRows)
				require.Equal(t, cost.AfterEpochReads-admissionCost, cost.AfterAdmissionReads)
				verificationAssertUnapplied(t, r, claim)
				return cost
			}
			observed := measure(maxRows)
			rowLimit := maxRows - observed.AfterAdmissionRows
			atRowLimit := measure(rowLimit)
			require.Zero(t, atRowLimit.AfterAdmissionRows)
			// The installed v3 reserve function requires enough headroom for
			// its worst-case reservation before it returns the actual cost.
			// Its two outer reads are separate from both Go epoch checks.
			reserveFloor := 2 + 8 + 2*((atRowLimit.Descriptors+255)/256)
			actualReads := maxReads - atRowLimit.AfterAdmissionReads
			readLimit := max(actualReads, maxReads-atRowLimit.BeforePrepareReads+reserveFloor)
			t.Logf("coordinates=%d rows=%d reads=%d minimum_read_capacity=%d rr_rows=%d rr_reads=%d rc_rows=%d rc_reads=%d prepare_rows=%d prepare_reads=%d default_cap_reads=%d",
				tc.coordinates, rowLimit, actualReads, readLimit, rowLimit-atRowLimit.AfterRRRows, maxReads-atRowLimit.AfterRRReads,
				atRowLimit.AfterRRRows-atRowLimit.AfterAdmissionRows, atRowLimit.AfterRRReads-atRowLimit.AfterAdmissionReads,
				atRowLimit.BeforePrepareRows-atRowLimit.AfterPrepareRows, atRowLimit.BeforePrepareReads-atRowLimit.AfterPrepareReads, maxReads-observed.AfterAdmissionReads)

			for _, limit := range []struct {
				name        string
				rows, reads int
			}{
				{name: "one_read_short", rows: rowLimit, reads: readLimit - 1},
				{name: "one_row_short", rows: rowLimit - 1, reads: readLimit},
				{name: "go_source_limit", rows: 1, reads: maxReads},
				{name: "prepare_one_read_remaining", rows: rowLimit, reads: maxReads - atRowLimit.BeforePrepareReads + 1},
				{name: "exact", rows: rowLimit, reads: readLimit},
			} {
				t.Run(limit.name, func(t *testing.T) {
					r := bindingFunctionalRequestRig(t, r, base)
					repo, trace := targetProjectBudgetRepository(t, r)
					claim.Observation = &seed.BindingObservation{}
					ctx := seed.WithBindingClaim(r.ctx, claim)
					leftRows, leftReads, err := kanamepg.SweepBindingTargetProjectBudgetForTest(t, ctx, repo, r.bundle, c.id, limit.rows, limit.reads)
					require.Len(t, claim.Observation.Attempts, 1)
					attempt := claim.Observation.Attempts[0]
					if limit.name != "exact" {
						bindingVerificationSQLState(t, err, "54000")
						switch limit.name {
						case "go_source_limit":
							require.ErrorIs(t, err, kaname.ErrSourceReadLimit)
						case "prepare_one_read_remaining":
							require.ErrorIs(t, err, kaname.ErrSourceReadLimit)
							require.Equal(t, 1, leftReads)
							require.Equal(t, 1, trace.globalLocks)
							require.Zero(t, trace.prepareCalls, "stop before the SQL envelope guard")
						case "one_read_short":
							require.Equal(t, 1, trace.globalLocks)
							require.Equal(t, 1, trace.prepareCalls)
						case "one_row_short":
							require.ErrorIs(t, err, kaname.ErrSourceReadLimit)
							require.Equal(t, 1, trace.prepareCalls)
							if tc.missing {
								// The empty program spends its last row on the second epoch check.
								require.Equal(t, 1, trace.globalLocks)
							} else {
								require.Equal(t, 2, trace.globalLocks)
							}
						}
						require.Equal(t, "54000", attempt.Failure)
						require.Empty(t, attempt.Conflict)
						require.Zero(t, trace.applies)
						verificationAssertUnapplied(t, r, claim)
						require.Equal(t, before, targetProjectChangeEffects(t, r, c))
						require.Equal(t, durableRows, targetProjectBudgetDurableRows(t, r))
						return
					}
					require.NoError(t, err)
					require.Zero(t, leftRows)
					require.Equal(t, readLimit-actualReads, leftReads)
					require.Equal(t, tc.census, attempt.ProjectCensus)
					require.Equal(t, new(tc.coordinates), attempt.ProjectCoordinates)
					require.Equal(t, 2, trace.epochReads)
					require.Equal(t, 2, trace.globalLocks)
					require.Equal(t, 1, trace.prepareCalls)
					require.Equal(t, 1, trace.applies)
					verificationFinishClaim(t, r, queue, claim)
					assertProjectInviteWork(t, r, claim, claim.Generation, claim.Generation)
					if tc.missing {
						assertTargetProjectChangesLedger(t, r, c, "", "")
					} else {
						assertTargetProjectChangesLedger(t, r, c, c.subject, c.f.project)
					}
					assertTargetProjectChangesRead(t, r, c.subject, c.f.project, !tc.missing)
					assertTargetProjectChangesRead(t, r, c.subject, c.f.foreignProject, false)
				})
			}
		})
	}
}

func TestBindingTargetProjectPayloadBudget(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	r := writerProtocolRig(t)
	tx, err := r.runtime.BeginTx(r.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	require.NoError(t, err)
	defer tx.Rollback(context.WithoutCancel(r.ctx))
	// The compact JSON is shorter than jsonb::text by seven spaces.
	// Size is checked even for the previous compiler which calls excess
	// input and a malformed command by the same SQLSTATE.
	const prefix = `{"binding":"acb00000000000000001","converge":true,"sources":["`
	const suffix = `"],"coordinates":[]}`
	const limit = 64 << 20
	payload := bytes.Repeat([]byte{'x'}, limit-7+1)
	copy(payload, prefix)
	for i, phase := range []string{"exact", "one_byte_over"} {
		t.Run(phase, func(t *testing.T) {
			p := payload[:limit-7+i]
			p[len(p)-len(suffix)-1] = 'x' // Replace the previous case's closing quote.
			copy(p[len(p)-len(suffix):], suffix)
			rows, reads, err := kanamepg.CheckBindingTargetPayloadForTest(r.ctx, tx, p)
			require.Equal(t, 1, rows)
			require.Equal(t, 1, reads)
			if i == 0 {
				require.NoError(t, err)
				return
			}
			var state *pgconn.PgError
			require.ErrorAs(t, err, &state)
			require.Equal(t, "54000", state.Code)
			require.ErrorIs(t, err, kaname.ErrSourceReadLimit)
		})
	}
	rows, reads, err := kanamepg.CheckBindingTargetPayloadForTest(r.ctx, tx, []byte(prefix+suffix))
	require.NoError(t, err)
	require.Zero(t, rows)
	require.Zero(t, reads)
	require.NoError(t, tx.Commit(r.ctx))
}
