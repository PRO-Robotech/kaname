// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNativeBatchRegistrationPointsFullMigrationRoundTrip(t *testing.T) {
	stage, previous := historicalMigrationStage(t, "_native_batch_registration_points.sql")
	previousStage := migrationStage{source: stage.source, version: previous}
	r := writerProtocolRig(t, previousStage)
	full, contract := fullContractActivate(t, r)
	provider := historicalMigrationProvider(t, r, previousStage)
	restoreStagedMigrationAtCleanup(t, provider, stage.version)

	assertState := func(graphReady bool) string {
		t.Helper()
		var storage, graph, write bool
		var required int
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT kaname._authority_full_contract_storage_v3(),
 kaname._authority_native_delete_batch_graph_v4(),kaname._authority_native_write_closure_v4(),
 (SELECT required_contract FROM kaname.authority_writer_contract WHERE singleton)`).Scan(&storage, &graph, &write, &required))
		require.True(t, storage)
		require.Equal(t, graphReady, graph)
		require.Equal(t, graphReady, write)
		require.Equal(t, 2, required)
		w, err := full.ParticipantAuthorityWriter(contract.Context(r.ctx), r.intent(r.a))
		require.NoError(t, err, "the previously installed FULL runtime stays usable")
		require.NoError(t, w.Rollback(r.ctx))
		var state string
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT jsonb_build_object(
 'functions',(SELECT jsonb_agg(jsonb_build_object('oid',p.oid,'definition',pg_get_functiondef(p.oid),'owner',p.proowner,'acl',p.proacl) ORDER BY p.oid)
 FROM pg_proc p WHERE p.pronamespace='kaname'::regnamespace AND p.proname IN (
  '_authority_native_delete_batch_graph_v4','_authority_crud_storage_v3','_authority_full_contract_storage_v3',
  '_authority_metadata_user_exports_v1','authority_metadata_user_install_v1','authority_metadata_service_account_access_label_ready_v1',
  '_authority_parallel_registration_point_guard_v1','authority_native_delete_emit_v4','authority_native_delete_batch_read_v4','authority_forward_emit_v4')),
 'triggers',(SELECT jsonb_agg(jsonb_build_array(t.oid,t.tgenabled,pg_get_triggerdef(t.oid)) ORDER BY t.oid)
 FROM pg_trigger t WHERE t.tgrelid IN ('kaname.fga_outbox'::regclass,'kaname.relation_fact'::regclass)))::text`).Scan(&state))
		return state
	}

	original := assertState(false)
	_, err := provider.UpTo(r.ctx, stage.version)
	require.NoError(t, err)
	upgraded := assertState(true)
	require.NotEqual(t, original, upgraded)
	_, err = provider.Down(r.ctx)
	require.NoError(t, err)
	version, err := provider.GetDBVersion(r.ctx)
	require.NoError(t, err)
	require.Equal(t, previous, version)
	require.Equal(t, original, assertState(false), "Down restores definitions, ownership, privileges and attachments")
	_, err = provider.UpTo(r.ctx, stage.version)
	require.NoError(t, err)
	require.Equal(t, upgraded, assertState(true), "the second Up reproduces the same executable manifest")
}

func TestNativeDeleteBatchRejectsRegistrationPointDrift(t *testing.T) {
	for _, defect := range []string{"trigger-disabled", "callback-body-changed"} {
		t.Run(defect, func(t *testing.T) {
			r := writerProtocolRig(t)
			tuples := nativeDeleteBoundaryFixture(t, r, r.ctx)
			var changed, original string
			if defect == "trigger-disabled" {
				changed = `ALTER TABLE kaname.relation_fact DISABLE TRIGGER zzz_parallel_registration_point`
				original = `ALTER TABLE kaname.relation_fact ENABLE TRIGGER zzz_parallel_registration_point`
			} else {
				var body string
				require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT pg_get_functiondef(oid),prosrc FROM pg_proc
 WHERE oid='kaname._authority_parallel_registration_point_guard_v1()'::regprocedure`).Scan(&original, &body))
				require.NotEmpty(t, body)
				changed = strings.Replace(original, body, body+"\n-- changed source text\n", 1)
				require.NotEqual(t, original, changed)
			}
			_, err := r.admin.Exec(r.ctx, changed)
			require.NoError(t, err)
			nativeDeleteBoundaryReject(t, r, r.ctx, tuples, "native batch executable closure changed")
			_, err = r.admin.Exec(r.ctx, original)
			require.NoError(t, err)
			nativeDeleteBoundaryHealthyTwin(t, r, r.ctx, tuples)
		})
	}
}
