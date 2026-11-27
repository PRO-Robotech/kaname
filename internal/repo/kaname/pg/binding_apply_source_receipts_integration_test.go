// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/stretchr/testify/require"
)

// Each attempt has a real source and the same prepared parent image. Only the result
// recorded in that attempt may release the physical INSERT. The fixture rolls back
// after checking that first effect so it can exercise the same premise repeatedly.
func requireBindingCreateSourceReceipts(t *testing.T, r protocolRig, role domain.RoleID, source domain.AccessBindingID, actor, recipient, definition, fingerprint string) {
	t.Helper()
	for _, mode := range []string{"unanswered", "negative", "rolled-back positive", "positive"} {
		t.Run(mode, func(t *testing.T) {
			var epochs, population []byte
			require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT kaname.authority_policy_epoch_read(ARRAY['*']),
 jsonb_build_object('generation',generation,'count',row_count,'revision',revision_sum)
 FROM kaname.authority_policy_population_read(4096)`).Scan(&epochs, &population))
			id, raw := accessLabelBindingPrepareInput(t, r, role, map[string]int{"rows": 100, "reads": 50})
			var input map[string]any
			require.NoError(t, json.Unmarshal(raw, &input))
			input["subject_id"] = recipient
			input["subjects"] = []map[string]string{{"type": "user", "id": recipient}}
			input["_access_label_actor"] = map[string]string{"type": "user", "id": actor}
			raw, err := json.Marshal(input)
			require.NoError(t, err)
			tx, err := r.runtime.Begin(r.ctx)
			require.NoError(t, err)
			lifecycleRollback(t, tx)
			bundle := r.bundle.Identity()
			_, err = tx.Exec(r.ctx, `SELECT kaname.authority_protocol_enter_full_v3(
 'global',ARRAY[]::text[],'[]'::jsonb,'binding',$1,$2,$3,'decision',$4::jsonb)`,
				bundle.ModelID, bundle.CatalogID, bundle.ProjectorVersion, population)
			require.NoError(t, err)
			_, err = tx.Exec(r.ctx, `SELECT kaname.authority_binding_sequence_prepare_v3('create',$1::jsonb)`, raw)
			require.NoError(t, err)
			var at time.Time
			require.NoError(t, tx.QueryRow(r.ctx, `SELECT decision_at FROM kaname.authority_policy_epoch_lock_full_v2(
 $1::jsonb,ARRAY[]::text[],$2::jsonb,4096)`, epochs, population).Scan(&at))
			_, err = tx.Exec(r.ctx, `SELECT kaname.authority_binding_sequence_finalize_v3()`)
			require.NoError(t, err)
			if mode != "unanswered" {
				sourceRecipient := actor
				if mode == "negative" {
					sourceRecipient = recipient
				}
				_, err = tx.Exec(r.ctx, "SAVEPOINT before_source")
				require.NoError(t, err)
				var allowed bool
				require.NoError(t, tx.QueryRow(r.ctx, `SELECT (kaname.authority_binding_access_label_source_v1(
 $1,'user',$2,'account',$3,$4::uuid,$5,b.id,'user',$6,$7,r.id,b.xmin::text,b.ctid::text,r.xmin::text,r.ctid::text,100,50)->>'allowed')::boolean
 FROM ONLY kaname.access_bindings b JOIN ONLY kaname.roles r ON r.id=b.role_id WHERE b.id=$8`,
					id, actor, r.a, definition, at, sourceRecipient, fingerprint, source).Scan(&allowed))
				require.Equal(t, mode != "negative", allowed)
				if mode == "rolled-back positive" {
					_, err = tx.Exec(r.ctx, "ROLLBACK TO SAVEPOINT before_source")
					require.NoError(t, err)
				}
			}
			_, err = tx.Exec(r.ctx, `INSERT INTO kaname.access_bindings(id,subject_type,subject_id,role_id,resource_type,resource_id,
 created_at,granted_by_user_id,revoked_by_user_id,scope,target,target_digest)
 VALUES($1,'user',$2,$3,'account',$4,kaname.authority_binding_insert_stamp_v3($1),$5,NULL,2,$6::jsonb,$7)`,
				id, recipient, role, r.a, actor, `{"allInScope":true}`, input["target_digest"])
			if mode == "positive" {
				require.NoError(t, err)
			} else {
				requireAccessDefinitionSQLState(t, err, "42501")
				require.ErrorContains(t, err, "binding insert source receipts incomplete")
			}
		})
	}
}
