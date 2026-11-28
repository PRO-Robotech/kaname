-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
LOCK TABLE ONLY kaname.operations IN SHARE ROW EXCLUSIVE MODE;

-- Both signed operation families use this table. A User metadata transition
-- admits the reset guards only with their installed row predicates and bodies.
-- Compare the full canonical deparse, preserving literal text, casts and grouping.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_metadata_user_operation_triggers_v1() RETURNS boolean
LANGUAGE sql STABLE SECURITY INVOKER
SET search_path=pg_catalog,pg_temp SET quote_all_identifiers=off AS $triggers$
WITH expected(trigger_name,trigger_type,function_name,predicate,digest) AS (VALUES
    ('user_access_labels_operation_interrupt',19,'_authority_user_access_labels_operation_guard_v1',
        '(old.user_access_labels AND new.user_access_labels AND (NOT old.done) AND new.done AND (new.error_code IS NULL) AND (new.error_message IS NULL) AND (new.error_details IS NULL) AND (new.response_type = ''type.googleapis.com/kaname.cloud.iam.v1.User''::text) AND (new.response_data IS NOT NULL))',
        'f54eba9554e36977dfb767d8c3113bd5e09194ec0546e33ba9f5540b56b6f5c9'),
    ('user_access_labels_operation_update',17,'_authority_user_access_labels_operation_guard_v1',
        '(old.user_access_labels OR new.user_access_labels)',
        'f54eba9554e36977dfb767d8c3113bd5e09194ec0546e33ba9f5540b56b6f5c9'),
    ('signed_second_factor_reset_update',19,'_authority_reset_second_factor_custody_v1',
        '(old.signed_second_factor_reset OR new.signed_second_factor_reset OR (new.second_factor_reset_audit_id IS NOT NULL))',
        '1a8e1c95fce4112da1d03d3f2382490c891cef80cb65fa12033ce03f2b9df1c9'),
    ('full_second_factor_reset_pin',19,'_authority_reset_second_factor_full_pin_guard_v1',
        '((old.second_factor_reset_full_pin IS NOT NULL) OR (new.second_factor_reset_full_pin IS NOT NULL))',
        'ad059553efcd6e9ad96368a9f22cb14d0b17b61b0853e03ce83f9e3def0d80ea')
), actual AS (
    SELECT t.tgname::text AS trigger_name,t.tgtype::integer AS trigger_type,p.proname::text AS function_name,
        pg_get_triggerdef(t.oid,false) COLLATE "C" AS definition,
        encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') AS digest,
        t.tgenabled='A' AND t.tgnargs=0 AND octet_length(t.tgargs)=0
            AND t.tgattr=''::int2vector AND t.tgparentid=0
            AND t.tgconstraint=0 AND t.tgconstrrelid=0 AND t.tgconstrindid=0
            AND NOT (t.tgdeferrable OR t.tginitdeferred) AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL
            AND p.pronamespace='kaname'::regnamespace AND p.proowner=current_user::regrole
            AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql')
            AND p.prorettype='trigger'::regtype AND p.prokind='f' AND p.provolatile='v' AND p.proparallel='u'
            AND NOT (p.prosecdef OR p.proleakproof OR p.proisstrict OR p.proretset)
            AND p.pronargs=0 AND p.pronargdefaults=0 AND p.provariadic=0 AND p.prosupport=0
            AND p.proargnames IS NULL AND p.proargmodes IS NULL AND p.proallargtypes IS NULL
            AND p.protrftypes IS NULL AND p.prosqlbody IS NULL AND p.probin IS NULL
            AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
            AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
                WHERE a.grantee<>p.proowner) AS canonical
    FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
    WHERE t.tgrelid='kaname.operations'::regclass AND NOT t.tgisinternal AND (t.tgtype::integer & 16)<>0
)
SELECT EXISTS(SELECT FROM pg_catalog.pg_class c
    WHERE c.oid='kaname.operations'::regclass AND c.relowner=current_user::regrole
        AND c.relkind='r' AND c.relpersistence='p'
        AND NOT (c.relrowsecurity OR c.relforcerowsecurity OR c.relhassubclass OR c.relispartition OR c.relhasrules)
        AND NOT EXISTS(SELECT FROM pg_catalog.pg_inherits i WHERE i.inhrelid=c.oid))
    AND NOT EXISTS(SELECT FROM expected e FULL JOIN actual a USING(trigger_name)
        WHERE ROW(e.trigger_type,e.function_name,
            CASE WHEN e.trigger_name IS NOT NULL THEN
                format('CREATE TRIGGER %I %s UPDATE ON kaname.operations FOR EACH ROW WHEN (%s) EXECUTE FUNCTION kaname.%I()',
                    e.trigger_name,CASE e.trigger_type WHEN 19 THEN 'BEFORE' WHEN 17 THEN 'AFTER' END,
                    e.predicate,e.function_name)
            END COLLATE "C",e.digest,true) IS DISTINCT FROM
            ROW(a.trigger_type,a.function_name,a.definition,a.digest,a.canonical));
$triggers$;

DO $private$
DECLARE grantee name;
BEGIN
    FOR grantee IN SELECT r.rolname FROM pg_catalog.pg_proc p
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
        LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
        WHERE p.oid='kaname._authority_metadata_user_operation_triggers_v1()'::regprocedure AND a.grantee<>p.proowner
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION kaname._authority_metadata_user_operation_triggers_v1() FROM %s',
            CASE WHEN grantee IS NULL THEN 'PUBLIC' ELSE quote_ident(grantee) END);
    END LOOP;
    IF kaname._authority_metadata_user_operation_triggers_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'signed operation trigger manifest differs' USING ERRCODE='55000';
    END IF;
END;
$private$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $repin$
DECLARE
    two_guards constant text:=$old$OR EXISTS(SELECT FROM pg_catalog.pg_trigger t WHERE t.tgrelid='kaname.operations'::regclass
        AND NOT t.tgisinternal AND (t.tgtype::int & 16)<>0 AND
        (t.tgname NOT IN ('user_access_labels_operation_interrupt','user_access_labels_operation_update')
            OR t.tgfoid<>'kaname._authority_user_access_labels_operation_guard_v1()'::regprocedure OR t.tgenabled<>'A'))$old$;
    strict_manifest constant text:=$new$OR kaname._authority_metadata_user_operation_triggers_v1() IS DISTINCT FROM true$new$;
    patch record;
    edit jsonb;
    fn regprocedure;
    original text;
    updated text;
    definition text;
BEGIN
    FOR patch IN SELECT * FROM (VALUES
        ('_authority_metadata_user_noop_reserve_v1(text,timestamptz,bytea,text,text,text,text,integer,integer)',
         'fd3bec23fd73e58697dad2668375cb0eb22a02dd06636d83d5fe5c0a85ecf41c',
         '0bc08126ff349e9997c300041e0f9cab3aee4359fe0c6ba105dde3af3a22933a',
         jsonb_build_array(
            jsonb_build_array(two_guards,strict_manifest))),
        ('_authority_metadata_user_ordinary_reserve_v1(text,timestamptz,bytea,text,text,text,text,integer,integer,text)',
         '402b06e4819a8714f734afe01aefa3450d2ee65e8d635a42d30fd24faeb799fc',
         'bf8df40d81e105dda2fac3e1960fe1630cd5cd72e5af6535aee3c967582742fd',
         jsonb_build_array(
            jsonb_build_array(two_guards,strict_manifest))),
        ('_authority_metadata_user_protected_reserve_v1(text,timestamptz,bytea,text,text,text,text,integer,integer,text,jsonb,integer)',
         '4e1d0f5d9e46cd44cb7763831f37f9b95f4e49e390090a2604450e64cfe0dad6',
         'e1875b1b1e37d07dae0f705ad08ffe9113b5a1aec389a0e9d5262c4a97e42664',
         jsonb_build_array(
            jsonb_build_array(two_guards,strict_manifest))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         'f3194d8989c902b60e58be6fdbc6c0620a03d747ccf0473c7bf9b2262088d29a',
         'ccc9878439031361faf63c24b8664cf7b4509635fba26dccc49eb9e0c5d929df',
         jsonb_build_array(
            jsonb_build_array($prior$fd3bec23fd73e58697dad2668375cb0eb22a02dd06636d83d5fe5c0a85ecf41c$prior$,$next$0bc08126ff349e9997c300041e0f9cab3aee4359fe0c6ba105dde3af3a22933a$next$),
            jsonb_build_array($prior$402b06e4819a8714f734afe01aefa3450d2ee65e8d635a42d30fd24faeb799fc$prior$,$next$bf8df40d81e105dda2fac3e1960fe1630cd5cd72e5af6535aee3c967582742fd$next$),
            jsonb_build_array($prior$4e1d0f5d9e46cd44cb7763831f37f9b95f4e49e390090a2604450e64cfe0dad6$prior$,$next$e1875b1b1e37d07dae0f705ad08ffe9113b5a1aec389a0e9d5262c4a97e42664$next$),
            jsonb_build_array($prior$        ('_authority_metadata_user_old_facts_v1$prior$,$next$        ('_authority_metadata_user_operation_triggers_v1()','752d4d82c85f72b40d1df0cfb71c5e7a400ff549610d757e59c6f64accb24dbe','sql','s',false,'boolean',NULL),
        ('_authority_metadata_user_old_facts_v1$next$),
            jsonb_build_array($prior$                AND p.prosqlbody IS NULL AND p.probin IS NULL AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']$prior$,$next$                AND p.prosqlbody IS NULL AND p.probin IS NULL
                AND p.proconfig=CASE WHEN entry.signature='_authority_metadata_user_operation_triggers_v1()'
                    THEN ARRAY['search_path=pg_catalog, pg_temp','quote_all_identifiers=off']
                    ELSE ARRAY['search_path=pg_catalog, pg_temp'] END$next$),
            jsonb_build_array($prior$    RETURN exports;$prior$,$next$    IF kaname._authority_metadata_user_operation_triggers_v1() IS DISTINCT FROM true THEN RETURN NULL; END IF;
    RETURN exports;$next$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '265e382cd55a01e20a9096f5fbe557040e9aff1ef93e76d4693fd4ffc48f358e',
         '7d0e3420ccef11f5b61a4a21d8043080042eaa28182c412dc3242527e04f941e',
         jsonb_build_array(
            jsonb_build_array($prior$f3194d8989c902b60e58be6fdbc6c0620a03d747ccf0473c7bf9b2262088d29a$prior$,$next$ccc9878439031361faf63c24b8664cf7b4509635fba26dccc49eb9e0c5d929df$next$)))
    ) AS changes(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||patch.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM patch.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'signed User operation predecessor differs: %',fn USING ERRCODE='55000';
        END IF;
        updated:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(patch.edits) LOOP
            IF octet_length(edit->>0)=0
                OR octet_length(updated)-octet_length(replace(updated,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'signed User operation replacement is ambiguous: %',fn USING ERRCODE='55000';
            END IF;
            updated:=replace(updated,edit->>0,edit->>1);
        END LOOP;
        IF encode(sha256(convert_to(updated,'UTF8')),'hex') IS DISTINCT FROM patch.installed THEN
            RAISE EXCEPTION 'signed User operation replacement differs: %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,original,updated);
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM patch.installed THEN
            RAISE EXCEPTION 'signed User operation installed body differs: %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;
END;
$repin$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
LOCK TABLE ONLY kaname.operations IN SHARE ROW EXCLUSIVE MODE;

-- +goose StatementBegin
DO $repin$
DECLARE
    two_guards constant text:=$old$OR EXISTS(SELECT FROM pg_catalog.pg_trigger t WHERE t.tgrelid='kaname.operations'::regclass
        AND NOT t.tgisinternal AND (t.tgtype::int & 16)<>0 AND
        (t.tgname NOT IN ('user_access_labels_operation_interrupt','user_access_labels_operation_update')
            OR t.tgfoid<>'kaname._authority_user_access_labels_operation_guard_v1()'::regprocedure OR t.tgenabled<>'A'))$old$;
    strict_manifest constant text:=$new$OR kaname._authority_metadata_user_operation_triggers_v1() IS DISTINCT FROM true$new$;
    patch record;
    edit jsonb;
    fn regprocedure;
    original text;
    updated text;
    definition text;
BEGIN
    FOR patch IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '7d0e3420ccef11f5b61a4a21d8043080042eaa28182c412dc3242527e04f941e',
         '265e382cd55a01e20a9096f5fbe557040e9aff1ef93e76d4693fd4ffc48f358e',
         jsonb_build_array(
            jsonb_build_array($prior$ccc9878439031361faf63c24b8664cf7b4509635fba26dccc49eb9e0c5d929df$prior$,$next$f3194d8989c902b60e58be6fdbc6c0620a03d747ccf0473c7bf9b2262088d29a$next$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         'ccc9878439031361faf63c24b8664cf7b4509635fba26dccc49eb9e0c5d929df',
         'f3194d8989c902b60e58be6fdbc6c0620a03d747ccf0473c7bf9b2262088d29a',
         jsonb_build_array(
            jsonb_build_array($prior$    IF kaname._authority_metadata_user_operation_triggers_v1() IS DISTINCT FROM true THEN RETURN NULL; END IF;
    RETURN exports;$prior$,$next$    RETURN exports;$next$),
            jsonb_build_array($prior$                AND p.prosqlbody IS NULL AND p.probin IS NULL
                AND p.proconfig=CASE WHEN entry.signature='_authority_metadata_user_operation_triggers_v1()'
                    THEN ARRAY['search_path=pg_catalog, pg_temp','quote_all_identifiers=off']
                    ELSE ARRAY['search_path=pg_catalog, pg_temp'] END$prior$,$next$                AND p.prosqlbody IS NULL AND p.probin IS NULL AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']$next$),
            jsonb_build_array($prior$        ('_authority_metadata_user_operation_triggers_v1()','752d4d82c85f72b40d1df0cfb71c5e7a400ff549610d757e59c6f64accb24dbe','sql','s',false,'boolean',NULL),
        ('_authority_metadata_user_old_facts_v1$prior$,$next$        ('_authority_metadata_user_old_facts_v1$next$),
            jsonb_build_array($prior$e1875b1b1e37d07dae0f705ad08ffe9113b5a1aec389a0e9d5262c4a97e42664$prior$,$next$4e1d0f5d9e46cd44cb7763831f37f9b95f4e49e390090a2604450e64cfe0dad6$next$),
            jsonb_build_array($prior$bf8df40d81e105dda2fac3e1960fe1630cd5cd72e5af6535aee3c967582742fd$prior$,$next$402b06e4819a8714f734afe01aefa3450d2ee65e8d635a42d30fd24faeb799fc$next$),
            jsonb_build_array($prior$0bc08126ff349e9997c300041e0f9cab3aee4359fe0c6ba105dde3af3a22933a$prior$,$next$fd3bec23fd73e58697dad2668375cb0eb22a02dd06636d83d5fe5c0a85ecf41c$next$))),
        ('_authority_metadata_user_protected_reserve_v1(text,timestamptz,bytea,text,text,text,text,integer,integer,text,jsonb,integer)',
         'e1875b1b1e37d07dae0f705ad08ffe9113b5a1aec389a0e9d5262c4a97e42664',
         '4e1d0f5d9e46cd44cb7763831f37f9b95f4e49e390090a2604450e64cfe0dad6',
         jsonb_build_array(
            jsonb_build_array(strict_manifest,two_guards))),
        ('_authority_metadata_user_ordinary_reserve_v1(text,timestamptz,bytea,text,text,text,text,integer,integer,text)',
         'bf8df40d81e105dda2fac3e1960fe1630cd5cd72e5af6535aee3c967582742fd',
         '402b06e4819a8714f734afe01aefa3450d2ee65e8d635a42d30fd24faeb799fc',
         jsonb_build_array(
            jsonb_build_array(strict_manifest,two_guards))),
        ('_authority_metadata_user_noop_reserve_v1(text,timestamptz,bytea,text,text,text,text,integer,integer)',
         '0bc08126ff349e9997c300041e0f9cab3aee4359fe0c6ba105dde3af3a22933a',
         'fd3bec23fd73e58697dad2668375cb0eb22a02dd06636d83d5fe5c0a85ecf41c',
         jsonb_build_array(
            jsonb_build_array(strict_manifest,two_guards)))
    ) AS changes(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||patch.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM patch.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'signed User operation predecessor differs: %',fn USING ERRCODE='55000';
        END IF;
        updated:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(patch.edits) LOOP
            IF octet_length(edit->>0)=0
                OR octet_length(updated)-octet_length(replace(updated,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'signed User operation replacement is ambiguous: %',fn USING ERRCODE='55000';
            END IF;
            updated:=replace(updated,edit->>0,edit->>1);
        END LOOP;
        IF encode(sha256(convert_to(updated,'UTF8')),'hex') IS DISTINCT FROM patch.installed THEN
            RAISE EXCEPTION 'signed User operation replacement differs: %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,original,updated);
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM patch.installed THEN
            RAISE EXCEPTION 'signed User operation installed body differs: %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;
END;
$repin$;
-- +goose StatementEnd

DROP FUNCTION kaname._authority_metadata_user_operation_triggers_v1();
