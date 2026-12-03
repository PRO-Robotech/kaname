// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func TestFullBindingCreateObjectLabelsRequireFinalScopedApply(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	var uid string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT owner_user_id FROM kaname.accounts WHERE id=$1`, r.a).Scan(&uid))
	actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(uid)}
	declare := func(account, key string) string {
		t.Helper()
		d, err := owner.AddAccessLabelValues(r.ctx, kanamepg.AccessLabelDeclaration{
			Account: account, Module: "iam", Resource: "accessBinding", Key: key, Values: []string{"protected"},
		})
		require.NoError(t, err)
		return d.ID
	}
	local := declare(r.a, "local")
	declare(r.a, "missing")
	declare(r.a, "foreign")
	foreign := declare(r.b, "foreign")
	expiry := declare(r.a, "expired")
	seedMetadataActualApplySource(t, r, uid, local)
	_, err := r.admin.Exec(r.ctx, `INSERT INTO kaname.memberships(id,user_id,account_id,state)
        VALUES(kaname.membership_mirror_id($1,$2),$1,$2,'ACTIVE') ON CONFLICT DO NOTHING`, uid, r.b)
	require.NoError(t, err)
	seedMetadataActualApplyForSubject(t, r, actor, domain.ScopeAnchor{Type: "account", ID: r.b}, "binding_foreign_apply", nil, foreign)
	deadline := time.Now().UTC().Add(time.Hour)
	expired := seedMetadataActualApplyForSubject(t, r, actor, domain.ScopeAnchor{Type: "account", ID: r.a}, "binding_expired_apply", &deadline, expiry)
	_, err = r.admin.Exec(r.ctx, `UPDATE ONLY kaname.access_bindings SET created_at=clock_timestamp()-interval '2 hours',
        expires_at=clock_timestamp()-interval '1 hour' WHERE id=$1`, expired)
	require.NoError(t, err)
	role := seedAccountRole(t, r.ctx, r.admin, domain.AccountID(r.a), "binding_object_ordinary")
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	_, _ = fullContractActivate(t, r)

	for _, tc := range []struct {
		name string
		key  string
		hold bool
		want bool
	}{
		{name: "no-receipt", key: "local"},
		{name: "missing-apply", key: "missing", hold: true},
		{name: "wrong-scope", key: "foreign", hold: true},
		{name: "expired-source", key: "expired", hold: true},
		{name: "exact-scope", key: "local", hold: true, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, raw := accessLabelBindingPrepareInput(t, r, role, nil)
			var input map[string]any
			require.NoError(t, json.Unmarshal(raw, &input))
			input["labels"] = map[string]string{tc.key: "display"}
			input["access_labels"] = map[string]string{tc.key: "protected"}
			input["_access_label_actor"] = map[string]string{"type": "user", "id": uid}
			require.Equal(t, uid, input["granted_by_user_id"])
			raw, err := json.Marshal(input)
			require.NoError(t, err)

			var epochs, population []byte
			require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT kaname.authority_policy_epoch_read(ARRAY['*']),
                jsonb_build_object('generation',generation,'count',row_count,'revision',revision_sum)
                FROM kaname.authority_policy_population_read(4096)`).Scan(&epochs, &population))
			tx, err := r.runtime.Begin(r.ctx)
			require.NoError(t, err)
			lifecycleRollback(t, tx)
			identity := r.bundle.Identity()
			_, err = tx.Exec(r.ctx, `SELECT kaname.authority_protocol_enter_full_v3(
                'global',ARRAY[]::text[],'[]'::jsonb,'binding',$1,$2,$3,'decision',$4::jsonb)`,
				identity.ModelID, identity.CatalogID, identity.ProjectorVersion, population)
			require.NoError(t, err)
			const refresh = `SELECT decision_at FROM kaname.authority_policy_epoch_lock_full_v2($1::jsonb,ARRAY[]::text[],$2::jsonb,4096)`
			var first, last time.Time
			require.NoError(t, tx.QueryRow(r.ctx, refresh, epochs, population).Scan(&first))
			_, err = tx.Exec(r.ctx, `SELECT kaname.authority_binding_sequence_prepare_v3('create',$1::jsonb)`, raw)
			require.NoError(t, err)
			if tc.hold {
				_, err = tx.Exec(r.ctx, `SELECT kaname.authority_binding_create_labels_v1('hold',$1,1000,100)`, id)
				require.NoError(t, err)
			}
			require.NoError(t, tx.QueryRow(r.ctx, refresh, epochs, population).Scan(&last))
			require.True(t, last.After(first))
			_, err = tx.Exec(r.ctx, `SELECT kaname.authority_binding_sequence_finalize_v3()`)
			require.NoError(t, err)
			if !tc.hold {
				_, err = tx.Exec(r.ctx, `SELECT kaname.authority_binding_create_protected_insert_v1($1)`, id)
				requireAccessDefinitionSQLState(t, err, "42501")
				require.ErrorContains(t, err, "final unused Apply receipt")
			} else {
				_, err = tx.Exec(r.ctx, `SELECT kaname.authority_binding_create_labels_v1('require',$1,1000,100)`, id)
				if !tc.want {
					var refusal *pgconn.PgError
					require.True(t, errors.As(err, &refusal))
					require.Equal(t, "42501", refusal.Code)
					require.Equal(t, "binding_create_apply", refusal.ConstraintName)
				} else {
					require.NoError(t, err)
					var labels, accessLabels map[string]string
					require.NoError(t, tx.QueryRow(r.ctx, `SELECT labels,access_labels
                        FROM kaname.authority_binding_create_protected_insert_v1($1)`, id).Scan(&labels, &accessLabels))
					require.Equal(t, map[string]string{tc.key: "display"}, labels)
					require.Equal(t, map[string]string{tc.key: "protected"}, accessLabels)
					_, err = tx.Exec(r.ctx, `SELECT kaname.authority_binding_create_protected_insert_v1($1)`, id)
					requireAccessDefinitionSQLState(t, err, "42501")
				}
			}
			require.NoError(t, tx.Rollback(r.ctx))
			var exists bool
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT EXISTS(SELECT FROM kaname.access_bindings WHERE id=$1)`, id).Scan(&exists))
			require.False(t, exists)
		})
	}
}
