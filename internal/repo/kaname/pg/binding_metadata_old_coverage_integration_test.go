// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"encoding/json"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func TestBindingProtectedUpdateOldPlanUsesHeldActiveMembers(t *testing.T) {
	ctx, owner, _ := authorityTestDB(t)
	var coordinates, members string
	err := owner.QueryRow(ctx, `
WITH plan AS (SELECT kaname._authority_metadata_binding_old_plan_v1(
 '{"[8, \"binding\", \"holder\", \"\"]":{"source":{},"states":[["1","(0,1)",{"role_id":"role"}]]},
   "[10, \"binding\", \"holder\", \"\"]":{"source":{},"states":[
     ["1","(0,2)",{"binding_id":"holder","role_id":"role","rule_fp":"active","object_type":"iam.accessBinding","object_id":"member","verification_status":"ACTIVE"}],
     ["1","(0,3)",{"binding_id":"holder","role_id":"role","rule_fp":"rejected","object_type":"iam.accessBinding","object_id":"member","verification_status":"REJECTED"}]
   ]}}'::jsonb,'{"Live":{"Resources":[]}}'::jsonb,ARRAY['holder'],
 '{"affected":{"[\"iam.accessBinding\", \"member\"]":{"graph":{"object_type":"iam.accessBinding","object_id":"member","present":true,"required":{}}}}}'::jsonb,100) AS body)
SELECT (body->'coordinates')::text,(body->'members')::text FROM plan`).Scan(&coordinates, &members)
	require.NoError(t, err)
	require.JSONEq(t, `{"[\"holder\", \"iam.accessBinding\", \"member\"]":{
		"object_type":"iam.accessBinding","object_id":"member","present":true,"required":{},"ancestors":[]}}`, coordinates)
	require.JSONEq(t, `{"[\"holder\", \"iam.accessBinding\", \"member\", \"active\"]":true}`, members)
}

func TestBindingProtectedUpdateOldFoldRequiresCompleteProvenance(t *testing.T) {
	ctx, owner, _ := authorityTestDB(t)
	const expectedFact = `{"object_type":"account","object_id":"output","relation":"viewer","subject":"system_class:authenticated"}`
	const ledgerFact = `{"object_type":"account","object_id":"output","relation":"reader","subject":"user:subject"}`
	const verified = `{"bindings":{"holder":{"desired":[{"ObjectType":"iam.accessBinding","ObjectID":"member","RuleFP":"active","Status":"ACTIVE","Tuples":[
		{"Object":"account:output","Relation":"reader","User":"user:subject"},
		{"Object":"account:output","Relation":"viewer","User":"user:*"}
	]}]}}}`
	const active = `{"[\"holder\", \"iam.accessBinding\", \"member\", \"active\"]":true}`
	const ledger = `{"objects":[{"object_type":"account","object_id":"output"}],"facts":[` + ledgerFact + `]}`
	const held = `{"[6, \"account\", \"output\", \"\"]":{"source":{},"states":[
		["1","(0,1)",` + ledgerFact + `],["1","(0,2)",` + expectedFact + `],
		["1","(0,3)",{"object_type":"account","object_id":"output","relation":"unrelated","subject":"user:other"}]
	]}}`

	const fold = `WITH folded AS (SELECT kaname._authority_metadata_binding_fold_old_v1(
		$1::jsonb,$2::jsonb,$3::jsonb,$4::jsonb,100) AS body)
	SELECT (body->'facts')::text,(body->'uncovered')::text FROM folded`
	var facts, uncovered string
	require.NoError(t, owner.QueryRow(ctx, fold, held, active, verified, ledger).Scan(&facts, &uncovered))
	require.JSONEq(t, "["+ledgerFact+","+expectedFact+"]", facts)
	require.JSONEq(t, "["+expectedFact+"]", uncovered)

	t.Run("unheld actual output", func(t *testing.T) {
		err := owner.QueryRow(ctx, fold, "{}", active, verified, ledger).Scan(&facts, &uncovered)
		var pgErr *pgconn.PgError
		require.ErrorAs(t, err, &pgErr)
		require.Equal(t, "42501", pgErr.Code)
		require.Equal(t, "resource source graph is incomplete", pgErr.Message)
	})
	t.Run("covered empty output", func(t *testing.T) {
		const empty = `{"[6, \"account\", \"output\", \"\"]":{"source":{},"states":[]}}`
		require.NoError(t, owner.QueryRow(ctx, fold, empty, active, verified, `{"objects":[],"facts":[]}`).Scan(&facts, &uncovered))
		require.JSONEq(t, "[]", facts)
		require.JSONEq(t, "[]", uncovered)
	})
	for _, tc := range []struct{ name, certificate string }{
		{"canonical ABSENT", `{"bindings":{"holder":{"desired":[]}}}`},
		{"canonical REJECTED", `{"bindings":{"holder":{"desired":[{"ObjectType":"iam.accessBinding","ObjectID":"member",
			"RuleFP":"active","Status":"REJECTED","Tuples":[]}]}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := owner.QueryRow(ctx, fold, held, active, tc.certificate, `{"objects":[],"facts":[]}`).Scan(&facts, &uncovered)
			var pgErr *pgconn.PgError
			require.ErrorAs(t, err, &pgErr)
			require.Equal(t, "42501", pgErr.Code)
			require.Equal(t, "binding retention OLD active member lacks canonical proof", pgErr.Message)
		})
	}

	const coverage = `SELECT kaname._authority_metadata_binding_old_coverage_v1(
		$1::jsonb,$2::jsonb,$3::jsonb,$4::jsonb,$5::jsonb,$6::text::timestamptz,100)`
	const stagedAt = "2026-11-26 23:59:59Z"
	const finalAt = "2026-11-27 00:00:00Z"
	const emptySources = `{"bindings":{},"members":{},"ledger":{},"pointers":{},"cluster_grants":{},
		"facts":{"[\"account\", \"output\", \"viewer\", \"system_class:authenticated\"]":` + expectedFact + `}}`
	const graph = `"graphs":{"output":{"model_type":"account","object_id":"output"}}`
	const emptyCertificate = `{"bindings":{},` + graph + `}`
	const independentCertificate = `{"bindings":{"other":{"desired":[{"RuleFP":"retained","ObjectType":"iam.accessBinding",
		"ObjectID":"other_member","Status":"ACTIVE","Tuples":[{"Object":"account:output","Relation":"viewer","User":"user:*"}]}]}},` + graph + `}`
	const independentSources = `{"bindings":{"other":{"id":"other","role_id":"role","status":"ACTIVE","expires_at":"2026-11-27T00:00:00Z"}},
		"members":{"[\"other\", \"role\", \"retained\", \"iam.accessBinding\", \"other_member\"]":{"verification_status":"ACTIVE"}},
		"ledger":{"[\"other\", \"iam.accessBinding\", \"other_member\", \"user:*\", \"viewer\", \"account:output\"]":{"binding_id":"other","source":"member"}},
		"pointers":{},"cluster_grants":{},
		"facts":{"[\"account\", \"output\", \"viewer\", \"system_class:authenticated\"]":` + expectedFact + `}}`

	t.Run("independent held member", func(t *testing.T) {
		var work int
		require.NoError(t, owner.QueryRow(ctx, coverage, json.RawMessage("["+expectedFact+"]"), "{}", "{}",
			independentCertificate, independentSources, stagedAt).Scan(&work))
		require.Positive(t, work)
	})
	for _, tc := range []struct {
		name, affected, carriers, certificate, sources, at string
	}{
		{"missing holder", "{}", "{}", emptyCertificate, emptySources, stagedAt},
		{"affected holder", `{"[\"iam.accessBinding\", \"other_member\"]":true}`, `{"other":true}`, independentCertificate, independentSources, stagedAt},
		{"expires at final clock", "{}", "{}", independentCertificate, independentSources, finalAt},
		{"same certificate with missing member", "{}", "{}", independentCertificate,
			withoutBindingOldCoverageFamily(t, independentSources, "members"), stagedAt},
		{"same certificate with missing ledger", "{}", "{}", independentCertificate,
			withoutBindingOldCoverageFamily(t, independentSources, "ledger"), stagedAt},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A read-only transaction permits the pure verification and fails any
			// accidental reservation or mutation with a different SQLSTATE.
			tx, err := owner.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
			require.NoError(t, err)
			defer func() { _ = tx.Rollback(ctx) }()
			var work int
			err = tx.QueryRow(ctx, coverage, json.RawMessage("["+expectedFact+"]"), tc.affected,
				tc.carriers, tc.certificate, tc.sources, tc.at).Scan(&work)
			var pgErr *pgconn.PgError
			require.ErrorAs(t, err, &pgErr)
			require.Equal(t, "42501", pgErr.Code)
			require.Equal(t, "binding retention OLD fact lacks held ledger or independent holder", pgErr.Message)
		})
	}
}

func withoutBindingOldCoverageFamily(t *testing.T, sources, family string) string {
	t.Helper()
	var rows map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(sources), &rows))
	rows[family] = json.RawMessage("{}")
	value, err := json.Marshal(rows)
	require.NoError(t, err)
	return string(value)
}
