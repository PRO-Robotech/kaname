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
const userReadinessCatalogSQL = `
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
        WHEN 'ff97bf3189fb6a72479b62a34ed05c4c7f7fceec39e676b780d8a3b873899c3e' THEN true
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
                       WHEN true THEN '690b6462ab75e140070063f8efdae568009a2959f1cf1ca765d43484462417a2'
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
                       WHEN true THEN 'acc7d2fc6132145ee48c80225308a938afadff5b7a283f18c048feee382627f2'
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
SELECT NOT EXISTS (SELECT FROM root) OR EXISTS (SELECT FROM enabled), (SELECT count(*) FROM verified)=3`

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
