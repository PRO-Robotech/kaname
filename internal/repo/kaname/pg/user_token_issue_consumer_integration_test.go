// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

func TestUserTokenIssueSignedConsumerBindsImageLoginClockAndGeneration(t *testing.T) {
	r := writerProtocolRig(t)
	seat, name, _ := roleActorFiniteLogin(t, r)
	fullContractActivate(t, r)
	id := r.bundle.Identity()
	var user string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT owner_user_id FROM kaname.accounts WHERE id=$1`, r.a).Scan(&user))
	const private = `kaname._authority_user_token_issue_receipt_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text,timestamptz)`
	var ordinary, enrolled bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT has_function_privilege($1::name,$3::text,'EXECUTE'),has_function_privilege($2::name,$3::text,'EXECUTE')`,
		r.role, name, private).Scan(&ordinary, &enrolled))
	require.False(t, ordinary)
	require.False(t, enrolled)

	installUserTokenConsumerProbe(t, r, name)

	attempt := func(t *testing.T, revision int64, digest, variant string) {
		t.Helper()
		var epochs, population []byte
		require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT kaname.authority_policy_epoch_read(ARRAY['*'])`).Scan(&epochs))
		require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT jsonb_build_object('generation',generation,'count',row_count,'revision',revision_sum)
 FROM kaname.authority_policy_population_read(4096)`).Scan(&population))

		pool := seat
		if variant == "ordinary" {
			pool = r.runtime
		}
		tx := tokenStorageTx(t, r.ctx, pool)
		k := domain.NewKac127ID(domain.PrefixUserOAuthClient)
		kind := "identity"
		if variant == "other kind" {
			kind = "role"
		}
		_, err := tx.Exec(r.ctx, `SELECT kaname.authority_protocol_enter_full_v3(
 'global',ARRAY[]::text[],'[]'::jsonb,$1,$2,$3,$4,'decision',$5)`, kind, id.ModelID, id.CatalogID, id.ProjectorVersion, population)
		require.NoError(t, err)
		credentialKind := "KEYPAIR"
		if variant == "secret" {
			credentialKind = "SECRET"
		}
		call := func(stage, rowName string, rev int64, head string, at any) error {
			_, err := tx.Exec(r.ctx, `SELECT kaname.test_user_token_consumer($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
				stage, user, k, tokenStorageAuditID, rowName, id.ModelID, id.CatalogID, id.ProjectorVersion, rev, head, at, credentialKind, "user", user)
			return err
		}
		if variant == "rolled back" {
			_, err = tx.Exec(r.ctx, "SAVEPOINT before_credential")
			require.NoError(t, err)
		}
		require.NoError(t, call("prepare", "original", revision, digest, nil))
		bindErr := call("bind", "original", revision, digest, nil)
		switch variant {
		case "ordinary", "other kind":
			tokenStorageState(t, bindErr, "42501")
			return
		case "wrong generation":
			tokenStorageState(t, bindErr, "P1036")
			return
		}
		require.NoError(t, bindErr)
		if variant == "early consume" {
			tokenStorageState(t, call("consume", "original", revision, digest, time.Now()), "42501")
			return
		}
		if variant == "rolled back" {
			_, err = tx.Exec(r.ctx, "ROLLBACK TO SAVEPOINT before_credential")
			require.NoError(t, err)
		}
		var at time.Time
		var scanned int
		require.NoError(t, tx.QueryRow(r.ctx, `SELECT decision_at,population_rows FROM kaname.authority_policy_epoch_lock_full_v2(
 $1,ARRAY[]::text[],$2,4096)`, epochs, population).Scan(&at, &scanned))
		switch variant {
		case "rolled back":
			tokenStorageState(t, call("consume", "original", revision, digest, at), "42501")
		case "changed row":
			tokenStorageState(t, call("consume", "changed", revision, digest, at), "42501")
		case "different clock":
			tokenStorageState(t, call("consume", "original", revision, digest, at.Add(time.Second)), "42501")
		default:
			require.NoError(t, call("consume", "original", revision, digest, at))
			tokenStorageState(t, call("consume", "original", revision, digest, at), "42501")
		}
	}
	for _, tc := range []string{"unpublished", "secret", "ordinary", "other kind", "early consume", "rolled back", "changed row", "different clock"} {
		t.Run(tc, func(t *testing.T) { attempt(t, 0, "", tc) })
	}
	t.Run("bootstrap has exactly empty digest", func(t *testing.T) { attempt(t, 0, "sha256:"+id.ModelID, "wrong generation") })
	publication, err := lifecycleOwner(r).BootstrapCatalogPublication(r.ctx, r.bundle, nil)
	require.NoError(t, err)
	require.EqualValues(t, 1, publication.Revision)
	t.Run("published", func(t *testing.T) { attempt(t, 1, "sha256:"+id.ModelID, "published") })
	t.Run("unpublished reader after publication", func(t *testing.T) { attempt(t, 0, "", "wrong generation") })
	t.Run("different revision with same model", func(t *testing.T) { attempt(t, 2, "sha256:"+id.ModelID, "wrong generation") })
	// При прежней active identity и точно совпадающей голове запрет владельца
	// остаётся отдельным входом решения.
	_, err = r.admin.Exec(r.ctx, `SELECT kaname.authority_protocol_drain();
 UPDATE kaname.authority_publication_activation SET manual_hold=true WHERE singleton`)
	require.NoError(t, err)
	t.Run("matching generation on owner hold", func(t *testing.T) { attempt(t, 1, publication.Digest, "wrong generation") })
}

func installUserTokenConsumerProbe(t *testing.T, r protocolRig, name string) {
	t.Helper()
	// Только тестовая схема даёт LOGIN доступ к частному шагу. Код функции
	// фиксирует операцию, форму одной строки и источник полномочия владельца.
	const probe = `kaname.test_user_token_consumer(text,text,text,text,text,text,text,text,bigint,text,timestamptz,text,text,text)`
	_, err := r.admin.Exec(r.ctx, `CREATE FUNCTION kaname.test_user_token_consumer(
 p_stage text,p_owner text,p_id text,p_audit text,p_name text,p_model text,p_catalog text,p_projector text,
 p_revision bigint,p_digest text,p_at timestamptz,p_kind text,p_actor_type text,p_actor text) RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER
 SET search_path=pg_catalog,pg_temp AS $fixture$
 DECLARE image kaname.user_oauth_clients;
 BEGIN
 image:=ROW(p_id,p_owner,'',CASE WHEN p_actor_type='user' THEN p_actor ELSE p_owner END,transaction_timestamp(),NULL,NULL,'fixture public key','ES256',
            p_name,'{}'::jsonb,'KEYPAIR',''::bytea)::kaname.user_oauth_clients;
 IF p_kind='SECRET' THEN
  image.credential_kind:=p_kind;
  image.public_key_pem:='';
  image.key_algorithm:='';
  image.secret_hash:=sha256(convert_to(p_id,'UTF8'));
  image.expires_at:=image.created_at+interval '1 hour';
 END IF;
 IF p_name='expired' THEN
  image.created_at:=transaction_timestamp()-interval '2 hours';
  image.expires_at:=transaction_timestamp()-interval '1 hour';
 END IF;
 IF p_stage='prepare' THEN
  PERFORM kaname._authority_user_token_issue_prepare_image_v1(p_actor_type,p_actor,image,p_audit);
  PERFORM kaname._authority_user_token_unique_reserve_v1(p_id,p_kind,image.secret_hash);
 ELSIF p_stage='apply' THEN
  PERFORM kaname._authority_user_token_issue_apply_v1(p_actor_type,p_actor,image,p_audit,p_model,p_catalog,p_projector,p_revision,p_digest,p_at,4096);
 ELSIF p_stage='occupy audit' THEN
  INSERT INTO kaname.audit_outbox(id,event_type,event_payload,status) VALUES(p_audit,'fixture.audit_collision','{}','pending');
 ELSE
  PERFORM kaname._authority_user_token_issue_receipt_v1(p_actor_type,p_actor,image,p_audit,p_model,p_catalog,
            p_projector,p_revision,p_digest,p_at);
 END IF;
 END $fixture$;
 REVOKE ALL ON FUNCTION `+probe+` FROM PUBLIC;
 GRANT EXECUTE ON FUNCTION `+probe+` TO `+pgx.Identifier{name}.Sanitize()+`,`+pgx.Identifier{r.role}.Sanitize())
	require.NoError(t, err)

}
