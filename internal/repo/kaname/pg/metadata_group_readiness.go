// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"

	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
)

// Отпечатки проверок установки закреплены в бинарном клиенте. Даже функция
// с корректным именем и типом результата не может сама подтвердить своё тело.
const groupReadinessCatalogSQL = `
WITH root AS (
    SELECT c.relowner, n.oid AS namespace
    FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_class c ON c.relnamespace=n.oid
    WHERE n.nspname='kaname' AND c.relname='authority_writer_protocol'
      AND c.relowner=n.nspowner AND c.relkind='r' AND c.relpersistence='p'
), suspension AS (
    SELECT pg_catalog.to_regclass('kaname.authority_account_access_state') IS NOT NULL AS required
), page_revisions AS (
    -- Runtime has no USAGE on the private schema. Locate the two
    -- relations in the catalog without resolving a private regclass.
    SELECT EXISTS (SELECT FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
                   WHERE n.nspname='kaname_history' AND c.relname IN ('page_revisions','page_changes'))
        OR EXISTS (SELECT FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
                   WHERE (n.nspname='kaname_history' AND p.proname IN ('page_scopes','queue_page_changes','flush_page_changes'))
                      OR (n.nspname='kaname' AND p.proname IN ('read_page_visibility','authority_metadata_group_access_label_ready_v5')))
        OR EXISTS (SELECT FROM pg_catalog.pg_trigger t
                   WHERE t.tgrelid=pg_catalog.to_regclass('kaname.groups')
                     AND t.tgname IN ('page_changes_insert','page_changes_update','page_changes_delete','page_changes_truncate')) AS required
), guarded AS (
    SELECT EXISTS (SELECT FROM pg_catalog.pg_proc p JOIN root r ON p.pronamespace=r.namespace
                   WHERE p.proname IN ('authority_metadata_group_access_label_ready_v4',
                                       'authority_metadata_group_access_label_ready_v3',
                                       'authority_metadata_group_access_label_ready_v2',
                                       'authority_group_gen1_metadata_install_v1',
                                       'authority_group_gen1_metadata_prepare_v1',
                                       'authority_group_gen1_metadata_execute_v1',
                                       '_authority_group_gen1_label_guard_v1',
                                       '_authority_group_gen1_cross_scope_v1',
                                       '_authority_group_gen1_container_v1',
                                       '_authority_group_gen1_old_cover_v1'))
        OR EXISTS (SELECT FROM pg_catalog.pg_trigger t
                   WHERE t.tgrelid=pg_catalog.to_regclass('kaname.groups')
                     AND t.tgname='group_gen1_metadata_grant')
        OR pg_catalog.to_regclass('kaname.operation_live_instances') IS NOT NULL
        OR (SELECT required FROM page_revisions) AS present
), expected(signature, digest, result, argnames, definer, guarded_probe) AS (
    VALUES
        ('kaname.authority_metadata_group_access_label_ready_v1()',
         'fbc7e2467e5429f98647ee8c0bf570014de13058d95a6f6d85c6be34bcdb9ce6',
         'pg_catalog.bool', NULL::text[], true, false),
        ('kaname._authority_metadata_group_exports_v1(oid,boolean)',
         '752665234bf1bab12e37a2a277db96d46c66e55be8b2895401abd071547c3d00',
         'pg_catalog.regprocedure[]', ARRAY['p_runtime','p_require_private'], false, false)
    UNION ALL
    SELECT 'kaname.authority_metadata_group_access_label_ready_v2()',
           'fc52c889d603891fc3976b7095c873e7d707e2663deddb346eb9cf21d4a3495b',
           'pg_catalog.bool', NULL::text[], true, true
    FROM guarded WHERE present
    UNION ALL
    SELECT 'kaname.authority_metadata_group_access_label_ready_v3()',
           'a40145131744fac22158120297ef66142b70138912fa95f9d0668b3866ff2204',
           'pg_catalog.bool', NULL::text[], true, true
    FROM guarded WHERE present
    UNION ALL
    SELECT 'kaname.authority_metadata_group_access_label_ready_v4()',
           'cadf9f1bbc86dcdd0ea0f49c703c9dd5e581bd082b34a33302879f2440b09476',
           'pg_catalog.bool', NULL::text[], true, true
    FROM suspension, page_revisions WHERE suspension.required OR page_revisions.required
    UNION ALL
    SELECT 'kaname.authority_metadata_group_access_label_ready_v5()',
           'f7248380bcb44794ec48cf7ece39dbeb502f6b59173e3024c437ba3981397bbd',
           'pg_catalog.bool', NULL::text[], true, true
    FROM page_revisions WHERE required
), verified AS (
    SELECT p.oid
    FROM expected e JOIN pg_catalog.pg_proc p ON p.oid=pg_catalog.to_regprocedure(e.signature)
    JOIN root r ON p.pronamespace=r.namespace AND p.proowner=r.relowner
    JOIN pg_catalog.pg_language l ON l.oid=p.prolang AND l.lanname='plpgsql'
    WHERE p.prokind='f' AND p.prosecdef=e.definer AND p.provolatile='s' AND p.proparallel='u'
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
                            (NOT e.definer OR (a.grantee=0) IS DISTINCT FROM e.guarded_probe
                             OR a.grantor<>p.proowner OR a.is_grantable OR a.privilege_type<>'EXECUTE'))
      AND (NOT e.definer OR e.guarded_probe OR EXISTS (SELECT FROM pg_catalog.aclexplode(p.proacl) a
                                    WHERE a.grantee=session_user::regrole AND a.privilege_type='EXECUTE'))
      AND (NOT e.guarded_probe OR EXISTS (
            SELECT FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
            WHERE a.grantee=0 AND a.privilege_type='EXECUTE'))
), installed AS (
    SELECT FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
    WHERE n.nspname='kaname' AND (
        p.proname IN ('authority_metadata_group_access_label_ready_v1',
                      '_authority_metadata_group_exports_v1','_authority_metadata_group_grant_v1')
        OR (p.proname IN ('authority_metadata_group_prepare_v1','authority_metadata_group_retention_inputs_v1',
                          'authority_metadata_group_reserve_v1','authority_metadata_group_ordinary_reserve_v1',
                          'authority_metadata_group_accept_v1','authority_metadata_group_write_v1')
            AND (pg_catalog.has_function_privilege(p.oid,'EXECUTE') OR EXISTS (
                SELECT FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
                WHERE a.grantee<>p.proowner))))
)
SELECT NOT EXISTS (SELECT FROM root) OR EXISTS (SELECT FROM installed),
       (SELECT count(*) FROM verified)=(SELECT count(*) FROM expected),
       (SELECT present FROM guarded), (SELECT required FROM suspension), (SELECT required FROM page_revisions)`

// WithInstalledGroupAccessLabels подключает Group-порт к подтверждённому FULL
// контракту. Старые установки с закрытыми фасадами сохраняют обычные маски.
func (p *MetadataMutationWriters) WithInstalledGroupAccessLabels(ctx context.Context) (kaname.GroupAccessLabelsWriterFactory, error) {
	if p == nil || p.policy == nil || !p.policy.repo.fullContractMatches(p.policy.bundle) {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	pool := p.policy.repo.master
	var installed bool
	err := pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := lockMetadataAuthority(ctx, tx); err != nil {
			return err
		}
		var verified, guarded, suspension, pageRevisions bool
		if err := tx.QueryRow(ctx, groupReadinessCatalogSQL).Scan(&installed, &verified, &guarded, &suspension, &pageRevisions); err != nil {
			return err
		}
		if !installed && !pageRevisions {
			return nil
		}
		if !verified || (pageRevisions && !suspension) {
			return kaname.ErrSemanticIdentityUnavailable
		}
		query := `SELECT kaname.authority_metadata_group_access_label_ready_v1()`
		switch {
		case pageRevisions:
			query = `SELECT kaname.authority_metadata_group_access_label_ready_v5()`
		case suspension:
			query = `SELECT kaname.authority_metadata_group_access_label_ready_v4()`
		case guarded:
			query = `SELECT kaname.authority_metadata_group_access_label_ready_v3()`
		}
		var ready bool
		if err := tx.QueryRow(ctx, query).Scan(&ready); err != nil {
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
	return &groupAccessLabelMetadataWriters{
		&serviceAccountAccessLabelMetadataWriters{&accessLabelMetadataWriters{p}},
	}, nil
}
