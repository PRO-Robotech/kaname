// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"

	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
)

const (
	policyReservedConsumerSignature   = "kaname._authority_consumer_enter_contract_v3(text,text[],jsonb,text,text,text,text,text,text,jsonb,integer)"
	resourcePolicyReservedEnterDigest = "a49aef21b2828081c2953fbb2698e8444fe085d8be20add01eab3343033af5c6"
	groupPolicyReservedEnterDigest    = "b730068ec62e2d5371bc79ac24d7aec12f876483395cc693258c2653b1c05fc8"
)

// Тела проверяются по pg_catalog до первого вызова функции готовности.
const userReadinessFunctionsSQL = `
WITH root AS (
    SELECT c.relowner, n.oid AS namespace
    FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_class c ON c.relnamespace=n.oid
    WHERE n.nspname='kaname' AND c.relname='authority_writer_protocol'
      AND c.relowner=n.nspowner AND c.relkind='r' AND c.relpersistence='p'
), fact_point_lock(installed) AS (
    SELECT CASE pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')
        WHEN '604d827358eab2f756c0c53d9a65cfbaf31b3f5d19ff8adc6e3dab944e8fa70a' THEN false
        WHEN '9d2507fc09f5c826b56bc9a1cc4f653f0c48a98a2b8a03ae3f5ce142ebec73bd' THEN true
    END
    FROM pg_catalog.pg_proc p JOIN root r ON p.pronamespace=r.namespace AND p.proowner=r.relowner
    WHERE p.oid=pg_catalog.to_regprocedure('kaname.relation_fact_from_journal()')
), removal_version(installed) AS (
    SELECT CASE pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')
        WHEN 'd22d72ceba1dabe7edc7ff3c197c42ed92beacd87aed68add50aa99150a1d067' THEN false
        WHEN '92b98a02a2fbbf1d9d51548ba6f4feca38d4f35d70af85025f8c2e16e5822004' THEN true
    END
    FROM pg_catalog.pg_proc p JOIN root r ON p.pronamespace=r.namespace AND p.proowner=r.relowner
    WHERE p.oid=pg_catalog.to_regprocedure('kaname.relation_fact_fold_row(text,jsonb,timestamptz)')
), policy_reservation(version) AS (
    SELECT CASE
        WHEN count(*)=0 THEN 0
        WHEN count(*)=1 AND bool_and(
            p.oid=pg_catalog.to_regprocedure('` + reservedPolicyEnterSignature + `') AND p.proowner=r.relowner
            AND p.prokind='f' AND p.prosecdef
            AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')
                ='217051decdc4f1cebbbc005a54c064aca81bfd2bc3b74a275d1ced3fa7f6bcd9') THEN (
            SELECT CASE pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(c.prosrc,'UTF8')),'hex')
                WHEN '7109bc396aeecee56a015a868826ebcf88bc15a050fceacf033b73971ff50aca' THEN 1
                WHEN '` + resourcePolicyReservedEnterDigest + `' THEN 2
                WHEN '` + groupPolicyReservedEnterDigest + `' THEN 3
            END
            FROM pg_catalog.pg_proc c JOIN root o ON c.pronamespace=o.namespace AND c.proowner=o.relowner
            WHERE c.oid=pg_catalog.to_regprocedure('` + policyReservedConsumerSignature + `')
                AND c.prokind='f' AND c.prosecdef)
    END
    FROM root r JOIN pg_catalog.pg_proc p ON p.pronamespace=r.namespace
    WHERE p.proname='authority_policy_reserved_enter_v1'
),
-- The resource command migrations update both User pins through the full
-- storage contract. Select the matching pair for the installed contract.
full_storage_pins(exports,installer) AS (
    SELECT v.exports,v.installer
    FROM pg_catalog.pg_proc p JOIN root r ON p.pronamespace=r.namespace AND p.proowner=r.relowner
    JOIN pg_catalog.pg_proc g ON g.pronamespace=r.namespace AND g.proowner=r.relowner
      AND g.oid=pg_catalog.to_regprocedure('kaname._authority_metadata_user_operation_triggers_v1()')
    JOIN (VALUES
        (-- 20261224044000
         '722b21ff65866ccec8fd6fcada568f14621763b930db0b6322112d6023b59979',
         '752d4d82c85f72b40d1df0cfb71c5e7a400ff549610d757e59c6f64accb24dbe',
         'ba7a7ff8816f23e66a7d3f457f48b6c7a248464bdb8124644b827d045ec57731',
         'faa306b02a9435efd31941ce9a38ebe2e662c9b7b7d600b55f576d3e04c5592e'),
        (-- 20261224061500
         'c031597277c3d0aa78d67aaa684389c45b601a596ec3fdbc5a71b33e1f651c52',
         '752d4d82c85f72b40d1df0cfb71c5e7a400ff549610d757e59c6f64accb24dbe',
         '331ce0b702c910b65dc87f4233624b1b3e21bf488441c0ea3baf3562853be7c5',
         '60a5fe4a6cd91778990b4300618080ce0eb0acf85841a22167d41452f6746f82'),
        (-- 20261224062000
         'da962375bb9fdf850e8f6048e49139d3052373100a3ed72ff1397438c77cf592',
         '752d4d82c85f72b40d1df0cfb71c5e7a400ff549610d757e59c6f64accb24dbe',
         '4e511827e4cfa10eba08dd5f7d24b828ddd029ecab2a724c035331f49ff90255',
         'ad3154ba235e74517062ad5de0cfc39c30c30a62804b12e1ae35abfbbf6ad077'),
        (-- 20261224063100
         'da962375bb9fdf850e8f6048e49139d3052373100a3ed72ff1397438c77cf592',
         'e354b2f65a2be794d3c9222156a2626d532f03b64bf0b47ed3bff96bc827e4f8',
         '10e7ae1da6007239d5b65fcb2c0e607b70e1ffb0d13d1ad3ed570db262e416b1',
         '6e30c368be214a02e35102edd6328428eb305f4ac9dc7b2fbc13977f2cf3a3dd')
    ) v(storage,manifest,exports,installer)
      ON v.storage=pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')
      AND v.manifest=pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(g.prosrc,'UTF8')),'hex')
    WHERE p.oid=pg_catalog.to_regprocedure('kaname._authority_full_contract_storage_v3()')
), expected(signature,digest,result,argnames,definer,volatility) AS (
    VALUES
        ('kaname.authority_metadata_user_access_label_ready_v1()',
         '9886259fc2bb278e7bae5123f5df0ae56ddf4f1bb8220ad8e2edb03e71a98ddd',
         'pg_catalog.bool', NULL::text[], true, 's'),
        ('kaname._authority_metadata_user_exports_v1(oid,boolean)',
         CASE (` + inviteServiceOriginSchemaSQL + `)
           WHEN true THEN CASE (SELECT installed FROM fact_point_lock)
               WHEN true THEN CASE (SELECT version FROM policy_reservation)
                   WHEN 3 THEN CASE (SELECT installed FROM removal_version)
                       WHEN true THEN CASE WHEN to_regclass('kaname.active_account_ids') IS NOT NULL
                           THEN CASE WHEN to_regprocedure('kaname.read_page_visibility(text,text[])') IS NOT NULL
                               THEN (SELECT exports FROM full_storage_pins)
                               ELSE '9cf7619b9a5cb2f0d01ae6fb2fcb0f01917a50d113e129a06757c94fbad5f2c0' END
                           ELSE '56bc67069d90a16f2fa98b312c36e3c93ac874e76ce810941ac2211e6899ef48' END
                       WHEN false THEN '2232a9561ce0b50424b42f591d0b6674c1cbdbe730a14dde61ec4d77c3725acb' END
                   WHEN 2 THEN '3c51143426d3627eb6ecfa9122d88432dbf904fb557a8493b8b33cad0fa6a9de'
                   WHEN 1 THEN '7048e153f4a5df007c53886e5c4389ab679851be663b2d75fe4451465e4fbcce'
                   WHEN 0 THEN 'b1f2b5b2f2a2915ebe3c1e30544d5ca6151f26d336bf6ff23c7fe5ccc40a2a0d' END
               WHEN false THEN '81d48cff30ff4843f6865d12bf9335794b7d75fa3357328245aec803f5751baa' END
           WHEN false THEN CASE WHEN to_regprocedure('kaname._authority_module_seed_creation_v1(oid,jsonb)') IS NOT NULL
               THEN '2b35d95648cba83180ca794303de9709df1854062cdcc8941862dfab6a0896b6'
               ELSE '19089fced93b000a8278d495781781b94b9e6acb247a7ae1a99c19bd9323abf2' END
         END,
         'pg_catalog.regprocedure[]', ARRAY['p_executor','p_installed'], false, 's'),
        ('kaname.authority_metadata_user_install_v1(regrole,regrole,boolean)',
         CASE (` + inviteServiceOriginSchemaSQL + `)
           WHEN true THEN CASE (SELECT installed FROM fact_point_lock)
               WHEN true THEN CASE (SELECT version FROM policy_reservation)
                   WHEN 3 THEN CASE (SELECT installed FROM removal_version)
                       WHEN true THEN CASE WHEN to_regclass('kaname.active_account_ids') IS NOT NULL
                           THEN CASE WHEN to_regprocedure('kaname.read_page_visibility(text,text[])') IS NOT NULL
                               THEN (SELECT installer FROM full_storage_pins)
                               ELSE '93bcbab82535fc2aebdc49c7a5f2e91e3c22a6b5324fe287446c262b1f7c7bad' END
                           ELSE '1f8da7ec53b1530ebf3d92566db892485cc42dd5d88708a80bb5e58a647e1d8c' END
                       WHEN false THEN '0bfd74c64703dbd515d153e7a57f54c6c42206e016ff4ee8283589177502475c' END
                   WHEN 2 THEN 'dd20c67e13aa76f3dfadc4b1259104c12d871dfda385a9d443d0da33fcffe029'
                   WHEN 1 THEN '0dbb5a83230a1192206cda3662c8b6cbeb242237b7715262e96542fa0db562e9'
                   WHEN 0 THEN '71605dc97b426f23b5c57ac521bf2bf3e8729d8636edfd2efc22e0a479b8c83c' END
               WHEN false THEN '8a0e4e691063501602a69338a7081777ab551cbd1155e1eefc5a5a89223ea017' END
           WHEN false THEN CASE WHEN to_regprocedure('kaname._authority_module_seed_creation_v1(oid,jsonb)') IS NOT NULL
               THEN 'ebcc0a59e5c89a8981d14c63f13b4d99c024c123b2272025a3c1a9de920887d8'
               ELSE '504cb6824586153178d995b7b362c52ee3097e59c47db37f92547d76351740aa' END
         END,
         'pg_catalog.void', ARRAY['p_runtime','p_executor','p_enable'], false, 'v')
), verified AS (
    SELECT p.oid
    FROM expected e JOIN pg_catalog.pg_proc p ON p.oid=pg_catalog.to_regprocedure(e.signature)
    JOIN root r ON p.pronamespace=r.namespace AND p.proowner=r.relowner
    JOIN pg_catalog.pg_language l ON l.oid=p.prolang AND l.lanname='plpgsql'
    WHERE p.prokind='f' AND p.prosecdef=e.definer AND p.provolatile::text=e.volatility AND p.proparallel='u'
      AND p.prorettype=pg_catalog.to_regtype(e.result) AND NOT (p.proretset OR p.proisstrict OR p.proleakproof)
      AND p.proargnames IS NOT DISTINCT FROM e.argnames AND p.proargmodes IS NULL AND p.proallargtypes IS NULL
      AND p.pronargdefaults=0 AND p.provariadic=0 AND p.prosupport=0 AND p.protrftypes IS NULL
      AND p.probin IS NULL AND p.prosqlbody IS NULL
      AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
      AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')=e.digest
      AND NOT EXISTS (SELECT FROM pg_catalog.pg_proc other WHERE other.pronamespace=p.pronamespace
                       AND other.proname=p.proname AND other.oid<>p.oid)
      AND NOT EXISTS (SELECT FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
                      WHERE a.grantee<>p.proowner AND
                            (NOT e.definer OR a.grantee<>session_user::regrole OR a.grantor<>p.proowner OR a.is_grantable))
      AND (NOT e.definer OR EXISTS (SELECT FROM pg_catalog.aclexplode(p.proacl) a
                                    WHERE a.grantee=session_user::regrole AND a.privilege_type='EXECUTE'))
), enabled AS (
    SELECT FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
    CROSS JOIN LATERAL pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
    WHERE n.nspname='kaname' AND a.grantee<>p.proowner AND (
        starts_with(p.proname::text,'authority_metadata_user_') OR starts_with(p.proname::text,'_authority_metadata_user_')
        OR p.proname IN ('authority_user_access_labels_operation_create_v1','_authority_user_access_labels_operation_create_v1',
                         '_authority_user_access_labels_operation_guard_v1'))
)
SELECT NOT EXISTS (SELECT FROM root) OR EXISTS (SELECT FROM enabled),
       (SELECT count(*) FROM verified)=3`

const userReadinessCatalogSQL = userReadinessFunctionsSQL + `
       AND EXISTS (
           SELECT FROM root r
             JOIN pg_catalog.pg_class v ON v.relnamespace=r.namespace AND v.relowner=r.relowner
             JOIN pg_catalog.pg_class a ON a.relnamespace=r.namespace AND a.relowner=r.relowner
            WHERE v.relname='active_account_ids' AND v.relkind='v'
              AND v.reloptions @> ARRAY['security_barrier=true']
              AND a.relname='authority_account_access_state' AND a.relkind='r'
              AND current_user=session_user
              AND pg_catalog.has_table_privilege(current_user,v.oid,'SELECT')
              AND NOT pg_catalog.has_table_privilege(current_user,v.oid,'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
              AND NOT pg_catalog.has_table_privilege(current_user,a.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
       )`

// InstalledUserAccessLabels возвращает порт только для явно разрешённого User.Update.
// Пустой результат соответствует закрытому набору ACL, включая прежнюю версию схемы.
func (p *RolePolicyWriters) InstalledUserAccessLabels(ctx context.Context) (kaname.UserAccessLabelsWriter, error) {
	if p == nil || p.policy == nil || p.ValidateFor(p.shared, p.policy.bundle) != nil {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	var installed bool
	err := pgx.BeginTxFunc(ctx, p.policy.repo.master, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := lockMetadataAuthority(ctx, tx); err != nil {
			return err
		}
		var verified bool
		if err := tx.QueryRow(ctx, userReadinessCatalogSQL).Scan(&installed, &verified); err != nil {
			return err
		}
		if !installed {
			return nil
		}
		if !verified {
			return kaname.ErrSemanticIdentityUnavailable
		}
		var ready bool
		if err := tx.QueryRow(ctx, `SELECT current_user=session_user
            AND kaname.authority_role_actor_pair_ready_v1($1::oid,$2::text)
            AND kaname.authority_metadata_user_access_label_ready_v1()`, p.runtimeOID, p.runtimeName).Scan(&ready); err != nil {
			return err
		}
		if !ready {
			return kaname.ErrSemanticIdentityUnavailable
		}
		return nil
	})
	if err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	if !installed {
		return nil, nil
	}
	if err := p.policy.repo.ValidateFullAuthorityBundle(ctx, p.policy.bundle); err != nil {
		return nil, err
	}
	return &userAccessLabelsWriter{factory: &MetadataMutationWriters{policy: p.policy}}, nil
}
