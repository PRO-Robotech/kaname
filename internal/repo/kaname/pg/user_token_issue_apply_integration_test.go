// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/fga_outbox"
	"github.com/PRO-Robotech/kaname/internal/testsupport/bindingset"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func TestUserTokenIssueAtomicWriteRechecksGrantAndCommitsExactEffects(t *testing.T) {
	r, installer := writerProtocolRigBeforePreparation(t)
	var user, administrator, machine string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT owner_user_id FROM kaname.accounts WHERE id=$1`, r.a).Scan(&user))
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT owner_user_id FROM kaname.accounts WHERE id=$1`, r.b).Scan(&administrator))
	outsider, _ := kac127SeedUserAndAccount(t, r.ctx, r.admin, "token-outsider")
	roleAdmin, _ := kac127SeedUserAndAccount(t, r.ctx, r.admin, "legacy-editor")
	roleViewer, _ := kac127SeedUserAndAccount(t, r.ctx, r.admin, "legacy-viewer")
	seed := tokenStorageTx(t, r.ctx, r.admin)
	seedUserTokenLegacyHolder(t, r, seed, roleAdmin, "vpc.network.*.update")
	seedUserTokenLegacyHolder(t, r, seed, roleViewer, "vpc.network.*.get")
	require.NoError(t, seed.QueryRow(r.ctx, `SELECT b.subject_id FROM kaname.access_bindings b JOIN kaname.cluster_admin_grants g
 ON g.subject_type=b.subject_type AND g.subject_id=b.subject_id AND g.cluster_id=b.resource_id
 WHERE b.resource_type='cluster' AND b.resource_id=$1 AND b.is_system AND b.role_id IS NULL AND b.granted_relation='system_admin'
 AND b.subject_type='service_account' AND b.status='ACTIVE' AND g.granted_until IS NULL LIMIT 1`, domain.ClusterSingletonID).Scan(&machine))
	// Служебной учётке оставляем живой roleless holder. Для другой личности
	// материализуем старый tuple без действующего источника.
	_, err := seed.Exec(r.ctx, `UPDATE kaname.cluster_admin_grants SET granted_at='2001-01-01',granted_until='2002-01-01'
 WHERE cluster_id=$1 AND subject_type='service_account' AND subject_id=$2`, domain.ClusterSingletonID, machine)
	require.NoError(t, err)
	_, err = seed.Exec(r.ctx, `INSERT INTO kaname.cluster_admin_grants(id,cluster_id,subject_type,subject_id,granted_by,granted_at)
 VALUES($1,$2,'user',$3,$3,transaction_timestamp())`, domain.NewKac127ID(domain.PrefixClusterAdminGrant), domain.ClusterSingletonID, administrator)
	require.NoError(t, err)
	require.NoError(t, fga_outbox.EmitWriteTx(r.ctx, seed, []clients.RelationTuple{
		{User: "user:" + user, Relation: "subject", Object: "iam_user:" + user},
		{User: "user:" + administrator, Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID},
		{User: "user:" + outsider, Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID},
	}))
	require.NoError(t, seed.Commit(r.ctx))
	require.NoError(t, installer.PrepareAuthorityBundle(r.ctx, r.bundle))
	seat, name, _ := roleActorFiniteLogin(t, r)
	fullContractActivate(t, r)
	installUserTokenConsumerProbe(t, r, name)

	const applySignature = `kaname._authority_user_token_issue_apply_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text,timestamptz,integer)`
	for _, login := range []string{r.role, name} {
		var accessible bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT has_function_privilege($1::name,$2::text,'EXECUTE')`, login, applySignature).Scan(&accessible))
		require.False(t, accessible)
	}
	id := r.bundle.Identity()
	for i, tc := range []struct {
		name, typ, actor, kind, denial, constraint string
		collision, changed                         bool
	}{
		{name: "self keypair", typ: "user", actor: user, kind: "KEYPAIR"},
		{name: "self secret", typ: "user", actor: user, kind: "SECRET"},
		{name: "human direct", typ: "user", actor: administrator, kind: "KEYPAIR"},
		{name: "role-derived system admin without credential grant", typ: "user", actor: roleAdmin, kind: "SECRET",
			denial: "42501", constraint: "user_token_issue_grant_source"},
		{name: "legacy role viewer with stale system admin tuple", typ: "user", actor: roleViewer, kind: "SECRET", denial: "42501"},
		{name: "machine roleless", typ: "service_account", actor: machine, kind: "SECRET"},
		{name: "tuple without source", typ: "user", actor: outsider, kind: "KEYPAIR", denial: "42501"},
		{name: "expired before final clock", typ: "user", actor: user, kind: "SECRET", denial: "22023"},
		{name: "different prepared row", typ: "user", actor: user, kind: "SECRET", changed: true, denial: "42501"},
		{name: "audit collision after insert", typ: "user", actor: user, kind: "SECRET", collision: true, denial: "23505"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			credential := domain.NewKac127ID(domain.PrefixUserOAuthClient)
			audit := fmt.Sprintf("evt_%022d", i+100)
			var before, after int
			const quota = `SELECT coalesce((SELECT used FROM kaname.project_resource_quotas WHERE carrier_type='iam.user'
 AND carrier_id=$1 AND kind='iam.user.credential'),0)`
			require.NoError(t, r.admin.QueryRow(r.ctx, quota, user).Scan(&before))
			var population, epochs []byte
			require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT jsonb_build_object('generation',generation,'count',row_count,'revision',revision_sum)
 FROM kaname.authority_policy_population_read(4096)`).Scan(&population))
			require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT kaname.authority_policy_epoch_read(ARRAY['*'])`).Scan(&epochs))
			tx := tokenStorageTx(t, r.ctx, seat)
			_, err := tx.Exec(r.ctx, `SELECT kaname.authority_protocol_enter_full_v3('global',ARRAY[]::text[],'[]'::jsonb,
 'identity',$1,$2,$3,'decision',$4)`, id.ModelID, id.CatalogID, id.ProjectorVersion, population)
			require.NoError(t, err)
			call := func(stage, rowName string, at any) error {
				_, err := tx.Exec(r.ctx, `SELECT kaname.test_user_token_consumer($1,$2,$3,$4,$5,$6,$7,$8,0,'',$9,$10,$11,$12)`,
					stage, user, credential, audit, rowName, id.ModelID, id.CatalogID, id.ProjectorVersion, at, tc.kind, tc.typ, tc.actor)
				return err
			}
			preparedName := "original"
			if tc.name == "expired before final clock" {
				preparedName = "expired"
			}
			require.NoError(t, call("prepare", preparedName, nil))
			require.NoError(t, call("bind", preparedName, nil))
			var at time.Time
			var scanned int
			require.NoError(t, tx.QueryRow(r.ctx, `SELECT decision_at,population_rows FROM kaname.authority_policy_epoch_lock_full_v2(
 $1,ARRAY[]::text[],$2,4096)`, epochs, population).Scan(&at, &scanned))
			if tc.collision {
				require.NoError(t, call("occupy audit", "original", at))
			}
			_, err = tx.Exec(r.ctx, "SAVEPOINT before_apply")
			require.NoError(t, err)
			rowName := preparedName
			if tc.changed {
				rowName = "different"
			}
			err = call("apply", rowName, at)
			if tc.denial != "" {
				tokenStorageState(t, err, tc.denial)
				if tc.constraint != "" {
					var refusal *pgconn.PgError
					require.ErrorAs(t, err, &refusal)
					require.Equal(t, tc.constraint, refusal.ConstraintName)
				}
				_, err = tx.Exec(r.ctx, "ROLLBACK TO SAVEPOINT before_apply")
				require.NoError(t, err)
			} else {
				require.NoError(t, err)
				_, err = tx.Exec(r.ctx, "SAVEPOINT before_replay")
				require.NoError(t, err)
				tokenStorageState(t, call("apply", rowName, at), "42501")
				_, err = tx.Exec(r.ctx, "ROLLBACK TO SAVEPOINT before_replay")
				require.NoError(t, err)
			}
			require.NoError(t, tx.Commit(r.ctx))
			require.NoError(t, r.admin.QueryRow(r.ctx, quota, user).Scan(&after))
			var count, events int
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
 (SELECT count(*) FROM kaname.user_oauth_clients WHERE id=$1),
 (SELECT count(*) FROM kaname.audit_outbox WHERE id=$2 AND event_type='iam.user_token.issued')`, credential, audit).Scan(&count, &events))
			if tc.denial != "" {
				require.Zero(t, count)
				require.Zero(t, events)
				require.Equal(t, before, after)
				return
			}
			require.Equal(t, 1, count)
			require.Equal(t, 1, events)
			require.Equal(t, before+1, after)
			var stored []byte
			var algorithm string
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT a.event_payload,c.key_algorithm FROM kaname.audit_outbox a
 JOIN kaname.user_oauth_clients c ON c.id=$1 WHERE a.id=$2 AND c.user_id=$3 AND c.name='original' AND c.credential_kind=$4`,
				credential, audit, user, tc.kind).Scan(&stored, &algorithm))
			want := shared.UserTokenIssuedAuditEvent(tc.actor, domain.UserID(user), domain.UserOAuthClientID(credential), algorithm)
			payload, err := json.Marshal(want.Payload)
			require.NoError(t, err)
			require.JSONEq(t, string(payload), string(stored))
		})
	}
}

func seedUserTokenLegacyHolder(t *testing.T, r protocolRig, tx pgx.Tx, actor, permission string) (role, binding string) {
	t.Helper()
	role = domain.NewKac127ID(domain.PrefixRole)
	binding = domain.NewKac127ID(domain.PrefixAccessBinding)
	_, err := tx.Exec(r.ctx, `INSERT INTO kaname.roles(id,cluster_id,name,permissions,rules)
 VALUES($1,$2,'token.'||replace($1::text,'_',''),jsonb_build_array($3::text),'[]')`, role, domain.ClusterSingletonID, permission)
	require.NoError(t, err)
	_, err = tx.Exec(r.ctx, bindingset.With(`INSERT INTO kaname.access_bindings(id,subject_type,subject_id,role_id,resource_type,resource_id,status)
 VALUES($1,'user',$2,$3,'cluster',$4,'ACTIVE')`), binding, actor, role, domain.ClusterSingletonID)
	require.NoError(t, err)
	_, err = tx.Exec(r.ctx, `INSERT INTO kaname.access_binding_emitted_tuples(binding_id,member_object_type,member_object_id,fga_user,relation,object,source)
 VALUES($1,'','',$2,'system_admin',$3,'binding')`, binding, "user:"+actor, "cluster:"+domain.ClusterSingletonID)
	require.NoError(t, err)
	require.NoError(t, fga_outbox.EmitWriteTx(r.ctx, tx, []clients.RelationTuple{{User: "user:" + actor, Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID}}))
	return role, binding
}
