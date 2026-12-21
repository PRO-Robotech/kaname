-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Приёмка #1248, `docs/engineering/acceptance/operation-history-is-scoped-to-its-resource.md`.
-- OH-04, OH-17. Verify the operation lifecycle together with the FULL group writer.

-- +goose Up
-- Build a new read-only probe from the pinned predecessor. Keep all existing
-- guards, including the direct v1 EXECUTE grant required of session_user.
-- +goose StatementBegin
DO $migration$
DECLARE
    body text;
    recipient record;
BEGIN
    SELECT p.prosrc INTO STRICT body FROM pg_catalog.pg_proc p
      WHERE p.oid='kaname.authority_metadata_group_access_label_ready_v2()'::regprocedure
        AND p.proowner=current_user::regrole
        AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='fc52c889d603891fc3976b7095c873e7d707e2663deddb346eb9cf21d4a3495b';
    body:=replace(body,'    IF (SELECT array_agg(t.tgname::text',$guard$    -- The operation trigger runs for row identity changes, not for labels.
    -- Match its executable code, column vector, mode and other entry point.
    IF NOT EXISTS(SELECT FROM pg_catalog.pg_proc f
        JOIN pg_catalog.pg_language l ON l.oid=f.prolang
        JOIN pg_catalog.pg_attribute a ON a.attrelid=group_table AND a.attname='id'
            AND a.attnum>0 AND NOT a.attisdropped
        WHERE f.oid=to_regprocedure('kaname.operation_track_instance()')
          AND f.proowner=current_user::regrole AND f.prokind='f' AND f.prosecdef AND f.provolatile='v' AND f.proparallel='u'
          AND f.prorettype='trigger'::regtype AND NOT(f.proretset OR f.proisstrict OR f.proleakproof)
          AND f.proargnames IS NULL AND f.proargmodes IS NULL AND f.proallargtypes IS NULL
          AND f.pronargdefaults=0 AND f.provariadic=0 AND f.prosupport=0 AND f.protrftypes IS NULL
          AND f.probin IS NULL AND f.prosqlbody IS NULL AND l.lanname='plpgsql'
          AND f.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
          AND encode(sha256(convert_to(f.prosrc,'UTF8')),'hex')='e4d9f9034b3a12e9902120e90a1dd2d27084f1bb3a7980ef9927cbf786df6636'
          AND NOT EXISTS(SELECT FROM pg_catalog.pg_proc other WHERE other.pronamespace=f.pronamespace
              AND other.proname=f.proname AND other.oid<>f.oid)
          AND NOT EXISTS(SELECT FROM aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) acl
              WHERE acl.grantee<>f.proowner)
          AND (SELECT count(*) FROM pg_catalog.pg_trigger t
               WHERE t.tgrelid=group_table AND t.tgfoid=f.oid AND t.tgenabled='A' AND NOT t.tgisinternal
                 AND t.tgparentid=0 AND t.tgconstrrelid=0 AND t.tgconstrindid=0 AND t.tgconstraint=0
                 AND NOT t.tgdeferrable AND NOT t.tginitdeferred AND t.tgqual IS NULL
                 AND t.tgnargs=0 AND octet_length(t.tgargs)=0 AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL
                 AND ((t.tgname='operation_instance_changed' AND t.tgtype=29 AND t.tgattr::text=a.attnum::text)
                   OR (t.tgname='operation_instance_truncated' AND t.tgtype=32 AND t.tgattr=''::int2vector)))=2) THEN
        RETURN false;
    END IF;

    IF (SELECT array_agg(t.tgname::text$guard$);
    body:=replace(body,
        $old$'groups_resource_journal_update_trg','policy_epoch_update'$old$,
        $new$'groups_resource_journal_update_trg','operation_instance_changed','policy_epoch_update'$new$);
    IF encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM 'a40145131744fac22158120297ef66142b70138912fa95f9d0668b3866ff2204' THEN
        RAISE EXCEPTION 'unexpected group operation readiness body' USING ERRCODE='55000';
    END IF;
    EXECUTE format('CREATE FUNCTION kaname.authority_metadata_group_access_label_ready_v3() '
        'RETURNS boolean LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS %L', body);
    -- Same ACL as the guarded v2 probe. Strip grants from default privileges.
    FOR recipient IN SELECT DISTINCT r.rolname FROM pg_catalog.pg_proc p
        CROSS JOIN LATERAL aclexplode(p.proacl) a JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
        WHERE p.oid='kaname.authority_metadata_group_access_label_ready_v3()'::regprocedure AND a.grantee<>p.proowner LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION kaname.authority_metadata_group_access_label_ready_v3() FROM %I',recipient.rolname);
    END LOOP;
END;
$migration$;
-- +goose StatementEnd
GRANT EXECUTE ON FUNCTION kaname.authority_metadata_group_access_label_ready_v3() TO PUBLIC;

-- +goose Down
DROP FUNCTION kaname.authority_metadata_group_access_label_ready_v3();
