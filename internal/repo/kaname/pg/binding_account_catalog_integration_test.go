// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// The catalog comparison needs two fresh databases. Even a different
// account member in the preceding phase changes the source row budget.
func TestBindingAccountCertificateCensus(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	stage, previous := historicalMigrationStage(t, "_binding_account_certificate.sql")
	require.EqualValues(t, 20261227065930, stage.version)
	require.EqualValues(t, 20261227065900, previous)
	baseline := make(map[string]certificateCost)
	for _, phase := range []string{"previous", "up"} {
		if !t.Run(phase, func(t *testing.T) {
			target := stage
			if phase == "previous" {
				target.version = previous
			}
			r := writerProtocolRig(t, target)
			base := context.WithoutCancel(r.ctx)
			r = bindingFunctionalRequestRig(t, r, base)
			// Only new runtime connections in this isolated test database
			// inherit the function counters.
			_, err := r.admin.Exec(r.ctx, "ALTER ROLE "+pgx.Identifier{r.role}.Sanitize()+
				" IN DATABASE "+pgx.Identifier{r.runtime.Config().ConnConfig.Database}.Sanitize()+" SET track_functions = 'all'")
			require.NoError(t, err)
			groups := stageSeedGroups(t, r, r.a, 2, "blue")
			foreign := stageSeedGroups(t, r, r.b, 1, "foreign")[0]
			if !t.Run("multi", func(t *testing.T) {
				testBindingCertificateMulti(t, bindingFunctionalRequestRig(t, r, base), phase, groups, foreign, baseline)
			}) {
				return
			}
			testBindingCertificateFallback(t, r, phase, baseline)
		}) {
			return
		}
	}
}

type certificateCost struct {
	rows, reads int
	calls       int64
}

func bindingCatalogCounter(t *testing.T, ctx context.Context, conn *pgx.Conn) int64 {
	t.Helper()
	var calls int64
	var track string
	require.NoError(t, conn.QueryRow(ctx, `SELECT current_setting('track_functions'),coalesce(sum(calls),0)::bigint
		FROM pg_stat_xact_user_functions
		WHERE funcid='kaname._authority_resource_tuple_relations_v2(jsonb,jsonb,text,jsonb,text)'::regprocedure`).Scan(&track, &calls))
	require.Equal(t, "all", track)
	return calls
}

// Measure a single call to the same capture, on the runtime connection,
// in its snapshot. Undo the probe before the ordinary invocation takes place.
// Session-wide and database-wide totals would include unrelated work.
func bindingCertificateCalls(t *testing.T, r protocolRig, conn *pgx.Conn, q pgx.TraceQueryStartData) certificateCost {
	t.Helper()
	_, err := conn.Exec(r.ctx, "SAVEPOINT certificate_counter")
	require.NoError(t, err)
	before := bindingCatalogCounter(t, r.ctx, conn)
	var rows, reads int
	require.NoError(t, conn.QueryRow(r.ctx, q.SQL, q.Args...).Scan(&rows, &reads))
	calls := bindingCatalogCounter(t, r.ctx, conn) - before
	_, err = conn.Exec(r.ctx, "ROLLBACK TO SAVEPOINT certificate_counter")
	require.NoError(t, err)
	_, err = conn.Exec(r.ctx, "RELEASE SAVEPOINT certificate_counter")
	require.NoError(t, err)
	t.Logf("one capture, rows=%d reads=%d catalog calls=%d", rows, reads, calls)
	return certificateCost{rows: rows, reads: reads, calls: calls}
}

type certificateCaptureInput struct {
	raw         []byte
	Binding     string
	Coordinates []struct {
		Type, ID string
		Desired  []reconcile.DesiredMember
		Commands []reconcile.BindingCommand
	}
	Sources []struct {
		Kind     int
		Type, ID string
		States   []string
	}
}

func sweepBindingCertificate(t *testing.T, r protocolRig, binding domain.AccessBindingID) (certificateCaptureInput, certificateCost) {
	t.Helper()
	var cost certificateCost
	var payload []byte
	captures := 0
	trace := &bindingAccountCertificateTrace{probe: func(conn *pgx.Conn, q pgx.TraceQueryStartData) {
		captures++
		payload = append([]byte(nil), q.Args[0].([]byte)...)
		cost = bindingCertificateCalls(t, r, conn, q)
	}}
	require.NoError(t, bindingStageEngine(t, r, trace).SweepBinding(r.ctx, binding))
	require.Equal(t, 1, captures)
	var input certificateCaptureInput
	require.NoError(t, json.Unmarshal(payload, &input))
	input.raw = payload
	require.Equal(t, string(binding), input.Binding)

	return input, cost
}

type certificateFunctionCalls struct {
	projection, ancestor, previous, compact, catalog int64
}

func bindingCertificateFunctionCalls(t *testing.T, ctx context.Context, conn *pgx.Conn) certificateFunctionCalls {
	t.Helper()
	var track string
	var calls []int64
	require.NoError(t, conn.QueryRow(ctx, `SELECT current_setting('track_functions'),
		array_agg(coalesce(f.calls,0)::bigint ORDER BY wanted.position)
		FROM unnest(ARRAY[
			'kaname._authority_resource_projection_v2(jsonb,text,text)',
			'kaname._authority_resource_ancestor_graph_v2(jsonb,jsonb,jsonb)',
			'kaname._authority_resource_coordinate_certificate_v2(jsonb,jsonb,text,jsonb,jsonb)',
			'kaname._authority_binding_stage_coordinate_certificate_v1(jsonb,jsonb,text,jsonb,jsonb)',
			'kaname._authority_resource_tuple_relations_v2(jsonb,jsonb,text,jsonb,text)'
		]::regprocedure[]) WITH ORDINALITY wanted(funcid,position)
		LEFT JOIN pg_stat_xact_user_functions f ON f.funcid=wanted.funcid`).Scan(&track, &calls))
	require.Equal(t, "all", track)
	require.Len(t, calls, 5)
	return certificateFunctionCalls{projection: calls[0], ancestor: calls[1], previous: calls[2], compact: calls[3], catalog: calls[4]}
}

func (after certificateFunctionCalls) since(before certificateFunctionCalls) certificateFunctionCalls {
	return certificateFunctionCalls{
		projection: after.projection - before.projection,
		ancestor:   after.ancestor - before.ancestor,
		previous:   after.previous - before.previous,
		compact:    after.compact - before.compact,
		catalog:    after.catalog - before.catalog,
	}
}

type bindingMultiCertificateTrace struct {
	bindingAccountCertificateTrace
	t      *testing.T
	before certificateFunctionCalls
	calls  certificateFunctionCalls
}

type bindingMultiCertificateTraceKey struct{}

func (tr *bindingMultiCertificateTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if tr.probing || !strings.Contains(q.SQL, "FROM kaname.authority_binding_stage_sequence_capture_v3(") {
		return ctx
	}
	tr.bindingAccountCertificateTrace.TraceQueryStart(ctx, conn, q)
	// The savepoint probe has completed. Measure only the actual SweepBinding
	// statement, even on a backend which also executed the probe.
	tr.before = bindingCertificateFunctionCalls(tr.t, ctx, conn)
	return context.WithValue(ctx, bindingMultiCertificateTraceKey{}, true)
}

func (tr *bindingMultiCertificateTrace) TraceQueryEnd(ctx context.Context, conn *pgx.Conn, q pgx.TraceQueryEndData) {
	if ctx.Value(bindingMultiCertificateTraceKey{}) != true {
		return
	}
	require.NoError(tr.t, q.Err)
	require.EqualValues(tr.t, 1, q.CommandTag.RowsAffected())
	tr.calls = bindingCertificateFunctionCalls(tr.t, context.WithValue(ctx, bindingMultiCertificateTraceKey{}, false), conn).since(tr.before)
}

// Bind the replay to the actual execution. The installed capture body fixes
// the dataflow from the verified input to each projection and certificate.
// The replay uses the same snapshot, row limit, catalog, and coordinate
// arguments and measures those installed helpers one coordinate at a time.
func bindingCoordinateCatalogCalls(t *testing.T, r protocolRig, conn *pgx.Conn, phase string, input certificateCaptureInput, rowLimit int, want map[string]string) (certificateFunctionCalls, int64) {
	t.Helper()
	var snapshot string
	require.NoError(t, conn.QueryRow(r.ctx, "SELECT pg_export_snapshot()").Scan(&snapshot))
	quotedSnapshot, err := conn.PgConn().EscapeString(snapshot)
	require.NoError(t, err)
	tx, err := r.admin.BeginTx(r.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	require.NoError(t, err)
	defer func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), 5*time.Second)
		defer cancel()
		_ = tx.Rollback(ctx)
	}()
	_, err = tx.Exec(r.ctx, "SET TRANSACTION SNAPSHOT '"+quotedSnapshot+"'")
	require.NoError(t, err)
	_, err = tx.Exec(r.ctx, "SET LOCAL track_functions='all'")
	require.NoError(t, err)

	// These are the predecessor and successor digests declared by migration
	// 065930. A different capture body requires reviewing this equivalence.
	wantDigest := "d2fc9a65325a3c540c83333dafd9065120d668cf10b908b2e8e68f718437c2ee"
	verifier := "kaname._authority_resource_coordinate_certificate_v2"
	if phase == "up" {
		wantDigest = "7979b44c22e4afcafa81cf1e54c3c9a743259585212cb41f817c2e7ee8ab7907"
		verifier = "kaname._authority_binding_stage_coordinate_certificate_v1"
	}
	var catalog []byte
	var catalogID, digest string
	require.NoError(t, tx.QueryRow(r.ctx, `SELECT b.catalog_json,b.catalog_id,encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')
		FROM kaname.authority_bundle_handoff b CROSS JOIN pg_catalog.pg_proc p
		WHERE b.singleton AND p.oid='kaname.authority_binding_stage_sequence_capture_v3(jsonb,text[],jsonb,integer,integer)'::regprocedure`).
		Scan(&catalog, &catalogID, &digest))
	require.Equal(t, wantDigest, digest)
	require.Equal(t, r.bundle.Identity().CatalogID, catalogID)
	require.Equal(t, r.bundle.CanonicalCatalog(), catalog)

	var index, reduced, role []byte
	var rootID, rootType string
	var live bool
	require.NoError(t, tx.QueryRow(r.ctx, `WITH captured AS MATERIALIZED (
		SELECT kaname._authority_resource_capture_index_v2($1::jsonb->'sources',$2) AS idx
	), binding AS MATERIALIZED (
		SELECT idx,kaname._authority_resource_require_capture_v2(idx,8,'binding',$1::jsonb->>'binding')->'states'->0->2 AS b
		FROM captured
	)
	SELECT idx,b->>'resource_id',b->>'resource_type',r,r->>'live'='true',
		(SELECT jsonb_object_agg(s.key,s.value) FROM jsonb_each(idx) s WHERE s.key IN (
			jsonb_build_array(8,'binding',b->>'id','')::text,
			jsonb_build_array(9,'binding',b->>'id','')::text,
			jsonb_build_array(12,'role',b->>'role_id','')::text,
			jsonb_build_array(13,'role',b->>'role_id','')::text))
	FROM binding CROSS JOIN LATERAL (
		SELECT kaname._authority_resource_require_capture_v2(idx,12,'role',b->>'role_id')->'states'->0->2 AS r
	) role_state`, input.raw, rowLimit).Scan(&index, &rootID, &rootType, &role, &live, &reduced))
	require.Equal(t, "account", rootType)
	require.Equal(t, r.a, rootID)
	require.True(t, live)
	certificateIndex := index
	if phase == "up" {
		certificateIndex = reduced
	}

	query := `WITH projection AS MATERIALIZED (
		SELECT c, kaname._authority_resource_projection_v2($2,c->>'type',c->>'id') AS g
		FROM jsonb_array_elements($1::jsonb->'coordinates') c
		WHERE c->>'type'=$6 AND c->>'id'=$7
	), graph AS MATERIALIZED (
		SELECT c,g || jsonb_build_object('ancestors',
			kaname._authority_resource_ancestor_graph_v2($2,$4,g)->'ancestors') AS g
		FROM projection
	), proof AS MATERIALIZED (
		SELECT c,g,` + verifier + `($3,$4,$1::jsonb->>'binding',g,c->'desired') AS certificate
		FROM graph
	)
	SELECT g->>'object_type', g->>'object_id', g->'present'='true',
		g#>>'{projection,id}', coalesce(g#>>'{projection,account_id}',''),
		g->'accounts'=jsonb_build_object($5::text,true) AND g->'current_accounts'=jsonb_build_array($5::text)
			AND g->'current_project'='""' AND g->'projects'='{}' AND g->'ancestors'='[]',
		certificate->'desired'=c->'desired' FROM proof`
	got := make(map[string]string)
	var total certificateFunctionCalls
	for _, coordinate := range input.Coordinates {
		before := bindingCertificateFunctionCalls(t, r.ctx, tx.Conn())
		var typ, id, projectionID, account string
		var present, scoped, certified bool
		require.NoError(t, tx.QueryRow(r.ctx, query, input.raw, index, certificateIndex, catalog, r.a, coordinate.Type, coordinate.ID).
			Scan(&typ, &id, &present, &projectionID, &account, &scoped, &certified))
		calls := bindingCertificateFunctionCalls(t, r.ctx, tx.Conn()).since(before)
		require.Equal(t, coordinate.Type, typ)
		require.Equal(t, coordinate.ID, id)
		require.NotContains(t, got, id)
		got[id] = typ
		require.True(t, present)
		require.Equal(t, id, projectionID)
		if typ == "iam.group" {
			require.Equal(t, r.a, account)
		}
		// Native IAM ownership is in current_accounts, not mirror ancestry.
		require.True(t, scoped, "owner and project scope of %s", typ)
		require.True(t, certified)
		require.Positive(t, calls.catalog, "catalog checks for %s %s", typ, id)
		require.EqualValues(t, 1, calls.projection)
		require.EqualValues(t, 1, calls.ancestor)
		if phase == "up" {
			require.EqualValues(t, 1, calls.compact)
			require.Zero(t, calls.previous)
		} else {
			require.EqualValues(t, 1, calls.previous)
			require.Zero(t, calls.compact)
		}
		t.Logf("coordinate %s %s catalog calls=%d", typ, id, calls.catalog)
		total.projection += calls.projection
		total.ancestor += calls.ancestor
		total.previous += calls.previous
		total.compact += calls.compact
		total.catalog += calls.catalog
	}
	require.Equal(t, want, got)

	var shared int64
	if phase == "up" {
		before := bindingCatalogCounter(t, r.ctx, tx.Conn())
		var checked bool
		require.NoError(t, tx.QueryRow(r.ctx, `SELECT kaname._authority_resource_tuple_relations_v2($1,$2,(
			SELECT (resource->>'Module')||'.'||(resource->>'Resource')
			FROM jsonb_array_elements($1::jsonb#>'{Live,Resources}') resource LIMIT 1
		),'[]','object') IS NOT NULL`, catalog, role).Scan(&checked))
		require.True(t, checked)
		shared = bindingCatalogCounter(t, r.ctx, tx.Conn()) - before
		require.EqualValues(t, 1, shared)
	}
	return total, shared
}

func observeBindingMultiCertificate(t *testing.T, r protocolRig, binding domain.AccessBindingID, phase string, want map[string]string) (certificateCaptureInput, certificateCost) {
	t.Helper()
	var input certificateCaptureInput
	var cost certificateCost
	var coordinates certificateFunctionCalls
	var shared int64
	captures := 0
	trace := &bindingMultiCertificateTrace{t: t}
	trace.probe = func(conn *pgx.Conn, q pgx.TraceQueryStartData) {
		captures++
		require.Len(t, q.Args, 5)
		payload, ok := q.Args[0].([]byte)
		require.True(t, ok)
		limit, ok := q.Args[3].(int)
		require.True(t, ok)
		require.NoError(t, json.Unmarshal(payload, &input))
		input.raw = append([]byte(nil), payload...)
		require.Equal(t, string(binding), input.Binding)
		coordinates, shared = bindingCoordinateCatalogCalls(t, r, conn, phase, input, limit, want)
		cost = bindingCertificateCalls(t, r, conn, q)
	}
	require.NoError(t, bindingStageEngine(t, r, trace).SweepBinding(r.ctx, binding))
	require.Equal(t, 1, captures)
	require.Positive(t, trace.calls.catalog)
	require.Equal(t, cost.calls, trace.calls.catalog, "savepoint budget probe and the actual sweep")
	require.Equal(t, shared, trace.calls.catalog-coordinates.catalog, "shared catalog validations outside the same coordinate proofs")
	t.Logf("actual capture catalog calls=%d, per-coordinate=%d shared=%d", trace.calls.catalog, coordinates.catalog, shared)
	coordinates.catalog += shared
	require.Equal(t, coordinates, trace.calls, "installed helpers executed by the actual capture")
	return input, cost
}

func testBindingCertificateMulti(t *testing.T, r protocolRig, phase string, groups []string, foreign string, previous map[string]certificateCost) {
	t.Helper()
	user := seedMemberUser(t, r.ctx, r.admin, r.a, "cert-multi-"+phase)
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, user)
	require.NoError(t, err)
	rules := domain.Rules{
		{Module: "iam", Resources: []string{"account"}, Verbs: []string{"get"}},
		{Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}},
	}
	binding := seedAccountMetadataAuthorizer(t, r, user, domain.RoleName("cert_multi_"+phase), rules)
	var role domain.RoleID
	require.NoError(t, r.admin.QueryRow(r.ctx, "SELECT role_id FROM kaname.access_bindings WHERE id=$1", binding).Scan(&role))
	coords := map[string]string{r.a: "iam.account", groups[0]: "iam.group", groups[1]: "iam.group"}
	input, cost := observeBindingMultiCertificate(t, r, binding, phase, coords)
	objectsByType := map[string]string{"iam.account": "account:", "iam.group": "iam_group:"}
	if phase == "previous" {
		previous["multi"] = cost
	} else {
		prior, ok := previous["multi"]
		require.True(t, ok)
		require.Equal(t, prior.rows, cost.rows)
		require.Equal(t, prior.reads, cost.reads)
		require.Less(t, cost.calls, prior.calls)
	}
	objects := map[string]string{}
	for _, src := range input.Sources {
		if src.Kind != 30 {
			continue
		}
		require.Len(t, src.States, 1)
		require.NotContains(t, objects, src.ID)
		objects[src.ID] = src.Type
	}
	require.Equal(t, coords, objects)
	seen := map[string]string{}
	for _, c := range input.Coordinates {
		require.NotContains(t, seen, c.ID)
		require.Equal(t, coords[c.ID], c.Type)
		seen[c.ID] = c.Type
		member := reconcile.MemberCoord{ObjectType: c.Type, ObjectID: c.ID}
		obj := objectsByType[c.Type] + c.ID
		tuples := []domain.MembershipTuple{
			{User: "user:" + user, Relation: "v_get", Object: obj},
			{User: "user:" + user, Relation: "viewer", Object: obj},
		}
		fps := map[string]string{"ordinary": rules[1].Fingerprint()}
		if c.ID == r.a {
			fps["ordinary"] = rules[0].Fingerprint()
			fps["scope_self"] = "scope_self"
		}
		wantMembers := make([]domain.TargetMember, 0, len(fps))
		for _, fp := range fps {
			wantMembers = append(wantMembers, domain.TargetMember{BindingID: binding, RoleID: role, RuleFP: fp, ObjectType: c.Type, ObjectID: c.ID, VerificationStatus: domain.VerificationActive})
		}
		for _, m := range c.Desired {
			require.Equal(t, c.Type, m.ObjectType)
			require.Equal(t, c.ID, m.ObjectID)
			require.Equal(t, domain.VerificationActive, m.Status)
			require.Contains(t, fps, m.Derivation)
			require.Equal(t, fps[m.Derivation], m.RuleFP)
			delete(fps, m.Derivation)
			require.ElementsMatch(t, tuples, m.Tuples)
		}
		require.Empty(t, fps)
		var commands []string
		for _, cmd := range c.Commands {
			commands = append(commands, cmd.Kind)
			switch cmd.Kind {
			case "members":
				require.ElementsMatch(t, wantMembers, cmd.Members)
			case "write":
				require.ElementsMatch(t, tuples, cmd.Tuples)
			case "record":
				// The ledger proposal carries one reference per derivation.
				// The write set and stored rows each contain the two unique tuples.
				var refs []reconcile.EmittedTupleRef
				for range wantMembers {
					for _, tuple := range tuples {
						refs = append(refs, reconcile.EmittedTupleRef{BindingID: binding, Member: member, Tuple: tuple})
					}
				}
				require.ElementsMatch(t, refs, cmd.Refs)
			}
		}
		require.ElementsMatch(t, []string{"members", "write", "record"}, commands)
	}
	require.Equal(t, coords, seen)
	var n int
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT count(*) FROM kaname.access_binding_emitted_tuples WHERE binding_id=$1`, binding).Scan(&n))
	require.Equal(t, 6, n)
	for id, typ := range coords {
		for _, rel := range []string{"viewer", "v_get"} {
			require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, binding, "user:"+user, rel, objectsByType[typ]+id))
		}
	}
	for _, rel := range []string{"viewer", "v_get"} {
		require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, binding, "user:"+user, rel, "iam_group:"+foreign))
	}
	for _, group := range []string{groups[0], groups[1], foreign} {
		ok, err := (delegationNativeDoor{r: r}).Check(r.ctx, "user:"+user, "v_get", "iam_group:"+group)
		require.NoError(t, err)
		require.Equal(t, group != foreign, ok)
	}
	requireCertificateAccountAccess(t, r, user, true)
}
