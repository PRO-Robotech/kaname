-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();

-- The original probe remains part of the exported FULL ABI. Build a read-only
-- successor from its exact body and keep the same caller and facade ACL checks.
-- An ordinary LOGIN still needs its direct EXECUTE grant on the original probe.
-- +goose StatementBegin
DO $migration$
DECLARE
    source_body text;
    revised_body text;
BEGIN
    SELECT p.prosrc INTO STRICT source_body FROM pg_catalog.pg_proc p
        WHERE p.oid='kaname.authority_metadata_group_access_label_ready_v1()'::regprocedure
          AND p.proowner=current_user::regrole;
    IF encode(sha256(convert_to(source_body,'UTF8')),'hex')<>'042cf9e049cf12002f88b4b6bb5c45907a957e755f056f636dfc20d842b09ac3' THEN
        RAISE EXCEPTION 'group metadata readiness predecessor differs' USING ERRCODE='55000';
    END IF;
    revised_body:=replace(source_body,$old$BEGIN
    IF current_setting('role')$old$,$new$BEGIN
    -- The existing probe's direct grant is the capability to use this ABI.
    IF NOT EXISTS(SELECT FROM pg_catalog.pg_proc p
        CROSS JOIN LATERAL aclexplode(p.proacl) a
        WHERE p.oid=to_regprocedure('kaname.authority_metadata_group_access_label_ready_v1()')
          AND p.proowner=current_user::regrole
          AND a.grantee=runtime_oid AND a.grantor=p.proowner
          AND a.privilege_type='EXECUTE' AND NOT a.is_grantable) THEN
        RETURN false;
    END IF;
    IF current_setting('role')$new$);
    revised_body:=replace(revised_body,$old$    -- Общий контракт проверяет штатные триггеры. Посторонний UPDATE-триггер
    -- мог бы изменить OLD/NEW или записать дополнительный эффект.
$old$,$new$    -- The retained Gen1 guard is a no-op for certified FULL label writes.
    IF NOT EXISTS(SELECT FROM pg_catalog.pg_trigger t
        JOIN pg_catalog.pg_proc f ON f.oid=t.tgfoid
        JOIN pg_catalog.pg_language l ON l.oid=f.prolang
        WHERE t.tgrelid=group_table AND t.tgname='group_gen1_metadata_grant'
          AND t.tgfoid=to_regprocedure('kaname._authority_group_gen1_label_guard_v1()')
          AND t.tgenabled='O' AND t.tgtype=17 AND NOT t.tgisinternal
          AND t.tgattr=''::int2vector AND t.tgparentid=0 AND t.tgconstrrelid=0 AND t.tgconstrindid=0
          AND t.tgconstraint=0 AND NOT t.tgdeferrable AND NOT t.tginitdeferred
          AND t.tgnargs=0 AND octet_length(t.tgargs)=0 AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL
          AND t.tgqual IS NOT NULL
          AND substring(pg_get_triggerdef(t.oid,false) FROM ' WHEN (.*) EXECUTE FUNCTION ')='((old.labels IS DISTINCT FROM new.labels))'
          AND f.proowner=current_user::regrole AND f.prokind='f' AND f.prosecdef AND f.provolatile='v' AND f.proparallel='u'
          AND f.prorettype='trigger'::regtype AND NOT(f.proretset OR f.proisstrict OR f.proleakproof)
          AND f.proargnames IS NULL AND f.proargmodes IS NULL AND f.proallargtypes IS NULL
          AND f.pronargdefaults=0 AND f.provariadic=0 AND f.prosupport=0 AND f.protrftypes IS NULL
          AND f.probin IS NULL AND f.prosqlbody IS NULL AND l.lanname='plpgsql'
          AND f.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
          AND encode(sha256(convert_to(f.prosrc,'UTF8')),'hex')='abca09d5dd741118ad95d861779862e9ca26aae26cb7a3e48f0603b2ccc7fb48'
          AND NOT EXISTS(SELECT FROM pg_catalog.pg_proc other WHERE other.pronamespace=f.pronamespace
              AND other.proname=f.proname AND other.oid<>f.oid)
          AND NOT EXISTS(SELECT FROM aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) a
              WHERE a.grantee<>f.proowner)
          AND (SELECT count(*) FROM pg_catalog.pg_trigger guard WHERE guard.tgfoid=f.oid)=1) THEN
        RETURN false;
    END IF;

    -- Общий контракт проверяет штатные триггеры. Посторонний UPDATE-триггер
    -- мог бы изменить OLD/NEW или записать дополнительный эффект.
$new$);
    revised_body:=replace(revised_body,$old$            'authority_protocol_statement','authority_resource_effect_applied','binding_epoch_update',
            'groups_000_sequence_origin_update','groups_resource_journal_update_trg','policy_epoch_update',$old$,$new$            'authority_protocol_statement','authority_resource_effect_applied','binding_epoch_update',
            'group_gen1_metadata_grant','groups_000_sequence_origin_update','groups_resource_journal_update_trg','policy_epoch_update',$new$);
    IF encode(sha256(convert_to(revised_body,'UTF8')),'hex')<>'617bedf30c26831f81eabf68481bc77971eed347f86714f16fa3908692dc2eea' THEN
        RAISE EXCEPTION 'group metadata guarded readiness body differs' USING ERRCODE='55000';
    END IF;
    EXECUTE format('CREATE OR REPLACE FUNCTION kaname.authority_metadata_group_access_label_ready_v2() '
        'RETURNS boolean LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS %L', revised_body);
END;
$migration$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE recipient record;
BEGIN
    FOR recipient IN SELECT DISTINCT r.rolname FROM pg_catalog.pg_proc p
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
        JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
        WHERE p.oid='kaname.authority_metadata_group_access_label_ready_v2()'::regprocedure AND a.grantee<>p.proowner LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION kaname.authority_metadata_group_access_label_ready_v2() FROM %I',recipient.rolname);
    END LOOP;
END;
$acl$;
-- +goose StatementEnd
GRANT EXECUTE ON FUNCTION kaname.authority_metadata_group_access_label_ready_v2() TO PUBLIC;

-- +goose Down
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();
-- The Gen1 trigger persists on both sides of its own rollback. The exact FULL
-- probe must stay available for the same retained physical trigger.
