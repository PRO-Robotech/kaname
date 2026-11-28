// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"encoding/json"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

func TestRoleOwnAccessLabelRequirementsUseHeldProjectParent(t *testing.T) {
	r, _ := writerProtocolRigBeforePreparation(t)
	project := kac127SeedProject(t, r.ctx, r.admin, r.a, "role-label-exact")
	sibling := kac127SeedProject(t, r.ctx, r.admin, r.a, "role-label-sibling")
	actor := bindingPublicOwner(t, r)
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, actor)
	require.NoError(t, err)
	insertDefinition := func(scopeKind, scopeID, resource, value string) string {
		t.Helper()
		var id string
		require.NoError(t, r.admin.QueryRow(r.ctx, `INSERT INTO kaname.authority_access_label_definition
			(scope_kind,scope_id,module,resource,label_key) VALUES($1,$2,'iam',$3,'team') RETURNING id::text`,
			scopeKind, scopeID, resource).Scan(&id))
		_, err := r.admin.Exec(r.ctx, `INSERT INTO kaname.authority_access_label_value
			(definition_id,label_value) VALUES($1::uuid,$2)`, id, value)
		require.NoError(t, err)
		return id
	}
	insertDefinition("account", r.b, "role", "foreign")
	insertDefinition("project", sibling, "role", "sibling")
	insertDefinition("project", project, "project", "other-type")
	wanted := insertDefinition("project", project, "role", "blue")
	const hold = `SELECT kaname._authority_role_own_access_label_hold_v1(
		jsonb_build_object('type','user','id',$1::text),NULL,
		jsonb_build_object('id','rol-own-metadata','is_system',false,'project_id',$2::text,
			'labels',jsonb_build_object('team','ordinary'),'access_labels',jsonb_build_object('team',$3::text)),
		$4,100)`
	var raw json.RawMessage
	require.NoError(t, r.admin.QueryRow(r.ctx, hold, actor, project, "blue", 100).Scan(&raw))
	var receipt struct {
		Requirements []resourceAccessLabelDefinitionReceipt `json:"requirements"`
	}
	require.NoError(t, json.Unmarshal(raw, &receipt))
	require.Len(t, receipt.Requirements, 1)
	require.Equal(t, wanted, receipt.Requirements[0].DefinitionID)
	require.Equal(t, "project", receipt.Requirements[0].ScopeKind)
	require.Equal(t, project, receipt.Requirements[0].ScopeID)
	require.Nil(t, receipt.Requirements[0].OldValue)
	require.Equal(t, "blue", *receipt.Requirements[0].NewValue)
	require.Positive(t, receipt.Requirements[0].Revision)
	require.NotEmpty(t, receipt.Requirements[0].RowXmin)
	require.NotEmpty(t, receipt.Requirements[0].RowCTID)

	t.Run("exact definition with no Apply source", func(t *testing.T) {
		tx, err := r.admin.BeginTx(r.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		require.NoError(t, err)
		lifecycleRollback(t, tx)
		require.NoError(t, tx.QueryRow(r.ctx, hold, actor, project, "blue", 100).Scan(&raw))
		err = tx.QueryRow(r.ctx, `SELECT kaname._authority_role_own_access_label_require_v1(
			$1::jsonb, jsonb_build_object('type','user','id',$2::text),NULL,
			jsonb_build_object('id','rol-own-metadata','is_system',false,'project_id',$3::text,
				'access_labels',jsonb_build_object('team','blue')),clock_timestamp(),100,100)`, raw, actor, project).Scan(&raw)
		requireAccessDefinitionSQLState(t, err, "42501")
		require.ErrorContains(t, err, "Apply authority denied")
	})
	t.Run("foreign value", func(t *testing.T) {
		err := r.admin.QueryRow(r.ctx, hold, actor, project, "sibling", 100).Scan(&raw)
		requireAccessDefinitionSQLState(t, err, "42501")
	})
	t.Run("read budget", func(t *testing.T) {
		err := r.admin.QueryRow(r.ctx, hold, actor, project, "blue", 2).Scan(&raw)
		requireAccessDefinitionSQLState(t, err, "54000")
	})
	t.Run("runtime cannot call the owner function", func(t *testing.T) {
		err := r.runtime.QueryRow(r.ctx, hold, actor, project, "blue", 100).Scan(&raw)
		requireAccessDefinitionSQLState(t, err, "42501")
	})
	t.Run("canonical parent account overlaps project", func(t *testing.T) {
		insertDefinition("account", r.a, "role", "blue")
		err := r.admin.QueryRow(r.ctx, hold, actor, project, "blue", 100).Scan(&raw)
		requireAccessDefinitionSQLState(t, err, "42501")
		require.ErrorContains(t, err, "one applicable definition")
	})
}

func TestRoleOwnAccessLabelRetentionProtectsPhysicalOutputs(t *testing.T) {
	r, _ := writerProtocolRigBeforePreparation(t)
	const roleID = "rol-own-retention---"
	const query = `WITH image AS (SELECT jsonb_build_object('id',$1::text,'account_id',$2::text,
		'labels','{}'::jsonb,'rules','[]'::jsonb,'access_labels','{"team":"protected"}'::jsonb) body)
		SELECT (kaname._authority_role_own_label_retention_hold_v1(body,
			body||jsonb_build_object('access_labels',$3::jsonb),100,100)->>'safe')::boolean FROM image`
	check := func(protected string, want bool) {
		t.Helper()
		var safe bool
		require.NoError(t, r.admin.QueryRow(r.ctx, query, roleID, r.a, protected).Scan(&safe))
		require.Equal(t, want, safe)
	}
	check(`{}`, true)
	actor := bindingPublicOwner(t, r)
	_, err := r.admin.Exec(r.ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
		VALUES('iam_role',$1,'viewer','user:'||$2::text)`, roleID, actor)
	require.NoError(t, err)
	check(`{}`, false)
	check(`{"team":"changed"}`, false)
	check(`{"team":"protected","second":"pair"}`, true)

	scope := domain.ScopeAnchor{Type: "account", ID: r.a}
	rule := domain.Rule{Module: "iam", Resources: []string{"role"}, Verbs: []string{"list"}}
	ordinary := scopedGroupLifecycleBinding(t, r, scope, actor, "role_retained_named", rule)
	addHolder := func(binding domain.AccessBindingID, rule domain.Rule) {
		t.Helper()
		_, err := r.admin.Exec(r.ctx, `INSERT INTO kaname.access_binding_target_members
			(binding_id,object_type,object_id,verification_status,role_id,rule_fp)
			SELECT b.id,'iam.role',$2,'ACTIVE',b.role_id,$3 FROM ONLY kaname.access_bindings b WHERE b.id=$1`,
			binding, roleID, rule.Fingerprint())
		require.NoError(t, err)
		_, err = r.admin.Exec(r.ctx, `INSERT INTO kaname.access_binding_emitted_tuples
			(binding_id,fga_user,relation,object,source,member_object_type,member_object_id)
			VALUES($1,'user:'||$2::text,'viewer','iam_role:'||$3::text,'member','iam.role',$3)`, binding, actor, roleID)
		require.NoError(t, err)
	}
	addHolder(ordinary, rule)
	check(`{"team":"changed"}`, true)
	check(`{}`, true)

	_, err = r.admin.Exec(r.ctx, `DELETE FROM ONLY kaname.access_binding_emitted_tuples WHERE binding_id=$1`, ordinary)
	require.NoError(t, err)
	check(`{}`, false)
	_, err = r.admin.Exec(r.ctx, `DELETE FROM ONLY kaname.access_binding_target_members WHERE binding_id=$1`, ordinary)
	require.NoError(t, err)
	rule.MatchAccessLabels = map[string]string{"team": "protected"}
	protected := scopedGroupLifecycleBinding(t, r, scope, actor, "role_protected_member", rule)
	addHolder(protected, rule)
	check(`{"team":"changed"}`, false)
	check(`{}`, false)
}
