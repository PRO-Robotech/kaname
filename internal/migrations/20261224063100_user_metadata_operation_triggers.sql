-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- PRO-Robotech/kaname#1197
-- Общие отсечки и сохранение разрешённых операций вне приостановленного
-- аккаунта определены в docs/engineering/acceptance/account-suspension-across-modules.md
-- Прежний контракт User.Update проверяет TestUserMetadataSignedProtectedOperationCommit.

-- User metadata shares operations with membership, service account state and
-- other signed resource commands. Validate the complete UPDATE trigger set,
-- including the exact metadata conditions of the newer deferred guards.

-- +goose Up
SELECT kaname.authority_protocol_drain();
LOCK TABLE ONLY kaname.operations IN SHARE ROW EXCLUSIVE MODE;

-- +goose StatementBegin
DO $precondition$
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    PERFORM kaname.authority_protocol_require_drain();
    IF NOT EXISTS (SELECT FROM pg_proc p
        WHERE p.oid='kaname._authority_metadata_user_operation_triggers_v1()'::regprocedure
          AND p.proowner=current_user::regrole
          AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='752d4d82c85f72b40d1df0cfb71c5e7a400ff549610d757e59c6f64accb24dbe') THEN
        RAISE EXCEPTION 'User metadata operations trigger predecessor differs' USING ERRCODE='55000';
    END IF;
END;
$precondition$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kaname._authority_metadata_user_operation_triggers_v1()
 RETURNS boolean
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'pg_temp'
 SET quote_all_identifiers TO 'off'
AS $function$
WITH expected(trigger_name,trigger_type,signature,done_only,deferred,definer,digest,definition) AS (VALUES
    ('full_second_factor_reset_pin',19,'kaname._authority_reset_second_factor_full_pin_guard_v1()',false,false,false,
        'ad059553efcd6e9ad96368a9f22cb14d0b17b61b0853e03ce83f9e3def0d80ea',
        $shape$CREATE TRIGGER full_second_factor_reset_pin BEFORE UPDATE ON kaname.operations FOR EACH ROW WHEN (((old.second_factor_reset_full_pin IS NOT NULL) OR (new.second_factor_reset_full_pin IS NOT NULL))) EXECUTE FUNCTION kaname._authority_reset_second_factor_full_pin_guard_v1()$shape$),
    ('membership_access_receipt_finish',17,'kaname_history.membership_access_finish_guard()',true,true,true,
        'e0b8b7bf11109cb34a2f1a927802e0c13838276a9a1fc29bb2a30a91b4caa64e',
        $shape$CREATE CONSTRAINT TRIGGER membership_access_receipt_finish AFTER UPDATE OF done ON kaname.operations DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (((NOT old.done) AND new.done AND (new.error_code IS NULL) AND (old.metadata_type = ANY (ARRAY['type.googleapis.com/kaname.cloud.iam.v1.SuspendMembershipMetadata'::text, 'type.googleapis.com/kaname.cloud.iam.v1.ResumeMembershipMetadata'::text])))) EXECUTE FUNCTION kaname_history.membership_access_finish_guard()$shape$),
    ('operation_member_result_finish',17,'kaname.operation_sa_finish()',true,true,true,
        '5570688a9cfeadd459c146dfe21fdd3141001ae5554bcea67e2d12393b0b7de1',
        $shape$CREATE CONSTRAINT TRIGGER operation_member_result_finish AFTER UPDATE OF done ON kaname.operations DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (((NOT old.done) AND new.done AND (new.error_code IS NULL) AND (old.metadata_type = ANY (ARRAY['type.googleapis.com/kaname.cloud.iam.v1.CreateMembershipMetadata'::text, 'type.googleapis.com/kaname.cloud.iam.v1.ResendInviteMetadata'::text, 'type.googleapis.com/kaname.cloud.iam.v1.RemoveUserFromAccountMetadata'::text])))) EXECUTE FUNCTION kaname.operation_sa_finish()$shape$),
    ('operation_sa_result_finish',17,'kaname.operation_sa_finish()',true,true,true,
        '5570688a9cfeadd459c146dfe21fdd3141001ae5554bcea67e2d12393b0b7de1',
        $shape$CREATE CONSTRAINT TRIGGER operation_sa_result_finish AFTER UPDATE OF done ON kaname.operations DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (((NOT old.done) AND new.done AND (new.error_code IS NULL) AND (old.metadata_type = ANY (ARRAY['type.googleapis.com/kaname.cloud.iam.v1.EnableServiceAccountMetadata'::text, 'type.googleapis.com/kaname.cloud.iam.v1.DisableServiceAccountMetadata'::text])))) EXECUTE FUNCTION kaname.operation_sa_finish()$shape$),
    ('operation_standing_change',17,'kaname.operation_standing_guard()',true,false,true,
        '06db7d85d97cd8d465d5f0a1d4bde9924590aeb745c0e483bee429255ecc3379',
        $shape$CREATE TRIGGER operation_standing_change AFTER UPDATE OF done ON kaname.operations FOR EACH ROW WHEN (((NOT old.done) AND new.done AND (new.error_code IS NULL) AND (old.metadata_type = ANY (ARRAY['type.googleapis.com/kaname.cloud.iam.v1.UpdateProjectMetadata'::text, 'type.googleapis.com/kaname.cloud.iam.v1.DeleteProjectMetadata'::text, 'type.googleapis.com/kaname.cloud.iam.v1.UpdateGroupMetadata'::text, 'type.googleapis.com/kaname.cloud.iam.v1.DeleteGroupMetadata'::text, 'type.googleapis.com/kaname.cloud.iam.v1.UpdateServiceAccountMetadata'::text, 'type.googleapis.com/kaname.cloud.iam.v1.DeleteServiceAccountMetadata'::text])))) EXECUTE FUNCTION kaname.operation_standing_guard()$shape$),
    ('operation_standing_change_finish',17,'kaname.operation_standing_guard()',true,true,true,
        '06db7d85d97cd8d465d5f0a1d4bde9924590aeb745c0e483bee429255ecc3379',
        $shape$CREATE CONSTRAINT TRIGGER operation_standing_change_finish AFTER UPDATE OF done ON kaname.operations DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (((NOT old.done) AND new.done AND (new.error_code IS NULL) AND (old.metadata_type = ANY (ARRAY['type.googleapis.com/kaname.cloud.iam.v1.UpdateProjectMetadata'::text, 'type.googleapis.com/kaname.cloud.iam.v1.DeleteProjectMetadata'::text, 'type.googleapis.com/kaname.cloud.iam.v1.UpdateGroupMetadata'::text, 'type.googleapis.com/kaname.cloud.iam.v1.DeleteGroupMetadata'::text, 'type.googleapis.com/kaname.cloud.iam.v1.UpdateServiceAccountMetadata'::text, 'type.googleapis.com/kaname.cloud.iam.v1.DeleteServiceAccountMetadata'::text])))) EXECUTE FUNCTION kaname.operation_standing_guard()$shape$),
    ('signed_second_factor_reset_update',19,'kaname._authority_reset_second_factor_custody_v1()',false,false,false,
        '1a8e1c95fce4112da1d03d3f2382490c891cef80cb65fa12033ce03f2b9df1c9',
        $shape$CREATE TRIGGER signed_second_factor_reset_update BEFORE UPDATE ON kaname.operations FOR EACH ROW WHEN ((old.signed_second_factor_reset OR new.signed_second_factor_reset OR (new.second_factor_reset_audit_id IS NOT NULL))) EXECUTE FUNCTION kaname._authority_reset_second_factor_custody_v1()$shape$),
    ('user_access_labels_operation_interrupt',19,'kaname._authority_user_access_labels_operation_guard_v1()',false,false,false,
        'f54eba9554e36977dfb767d8c3113bd5e09194ec0546e33ba9f5540b56b6f5c9',
        $shape$CREATE TRIGGER user_access_labels_operation_interrupt BEFORE UPDATE ON kaname.operations FOR EACH ROW WHEN ((old.user_access_labels AND new.user_access_labels AND (NOT old.done) AND new.done AND (new.error_code IS NULL) AND (new.error_message IS NULL) AND (new.error_details IS NULL) AND (new.response_type = 'type.googleapis.com/kaname.cloud.iam.v1.User'::text) AND (new.response_data IS NOT NULL))) EXECUTE FUNCTION kaname._authority_user_access_labels_operation_guard_v1()$shape$),
    ('user_access_labels_operation_update',17,'kaname._authority_user_access_labels_operation_guard_v1()',false,false,false,
        'f54eba9554e36977dfb767d8c3113bd5e09194ec0546e33ba9f5540b56b6f5c9',
        $shape$CREATE TRIGGER user_access_labels_operation_update AFTER UPDATE ON kaname.operations FOR EACH ROW WHEN ((old.user_access_labels OR new.user_access_labels)) EXECUTE FUNCTION kaname._authority_user_access_labels_operation_guard_v1()$shape$)
), actual AS (
    SELECT t.tgname::text AS trigger_name,t.tgtype::integer AS trigger_type,t.tgfoid,
        pg_get_triggerdef(t.oid,false) COLLATE "C" AS definition,
        encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') AS digest,
        t.tgenabled='A' AND t.tgnargs=0 AND octet_length(t.tgargs)=0
            AND t.tgattr::text IS NOT DISTINCT FROM (CASE WHEN e.done_only THEN done.attnum::text ELSE '' END)
            AND t.tgparentid=0 AND t.tgconstrrelid=0 AND t.tgconstrindid=0
            AND t.tgdeferrable=e.deferred AND t.tginitdeferred=e.deferred
            AND (CASE WHEN e.deferred THEN EXISTS(SELECT FROM pg_catalog.pg_constraint c
                    WHERE c.oid=t.tgconstraint AND c.conname=t.tgname AND c.connamespace='kaname'::regnamespace
                        AND c.conrelid=t.tgrelid AND c.contype='t' AND c.condeferrable AND c.condeferred)
                 ELSE t.tgconstraint=0 END)
            AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL
            AND p.proowner=current_user::regrole AND p.prosecdef=e.definer
            AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql')
            AND p.prorettype='trigger'::regtype AND p.prokind='f' AND p.provolatile='v' AND p.proparallel='u'
            AND NOT (p.proleakproof OR p.proisstrict OR p.proretset)
            AND p.pronargs=0 AND p.pronargdefaults=0 AND p.provariadic=0 AND p.prosupport=0
            AND p.proargnames IS NULL AND p.proargmodes IS NULL AND p.proallargtypes IS NULL
            AND p.protrftypes IS NULL AND p.prosqlbody IS NULL AND p.probin IS NULL
            AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
            AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
                WHERE a.grantee<>p.proowner) AS canonical
    FROM pg_catalog.pg_trigger t
    JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
    JOIN pg_catalog.pg_attribute done ON done.attrelid=t.tgrelid AND done.attname='done' AND NOT done.attisdropped
    LEFT JOIN expected e ON e.trigger_name=t.tgname::text
    WHERE t.tgrelid='kaname.operations'::regclass AND NOT t.tgisinternal AND (t.tgtype::integer & 16)<>0
)
SELECT EXISTS(SELECT FROM pg_catalog.pg_class c
    WHERE c.oid='kaname.operations'::regclass AND c.relowner=current_user::regrole
        AND c.relkind='r' AND c.relpersistence='p'
        AND NOT (c.relrowsecurity OR c.relforcerowsecurity OR c.relhassubclass OR c.relispartition OR c.relhasrules)
        AND NOT EXISTS(SELECT FROM pg_catalog.pg_inherits i WHERE i.inhrelid=c.oid))
    AND NOT EXISTS(SELECT FROM expected e FULL JOIN actual a USING(trigger_name)
        WHERE ROW(e.trigger_type,to_regprocedure(e.signature)::oid,e.definition COLLATE "C",e.digest,true)
            IS DISTINCT FROM ROW(a.trigger_type,a.tgfoid,a.definition,a.digest,a.canonical));
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $installed$
BEGIN
    IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_proc p
        WHERE p.oid='kaname._authority_metadata_user_operation_triggers_v1()'::regprocedure) IS DISTINCT FROM
        'e354b2f65a2be794d3c9222156a2626d532f03b64bf0b47ed3bff96bc827e4f8' THEN
        RAISE EXCEPTION 'User metadata operations trigger installation differs' USING ERRCODE='55000';
    END IF;
    IF kaname._authority_metadata_user_operation_triggers_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'User metadata operations trigger manifest differs' USING ERRCODE='55000';
    END IF;
END;
$installed$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $repin$
DECLARE patch record; src text; definition text; revised text; quote_marker text;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    PERFORM kaname.authority_protocol_require_drain();
    FOR patch IN SELECT * FROM (VALUES
        ('kaname._authority_metadata_user_exports_v1(oid,boolean)'::regprocedure,
         '4e511827e4cfa10eba08dd5f7d24b828ddd029ecab2a724c035331f49ff90255','10e7ae1da6007239d5b65fcb2c0e607b70e1ffb0d13d1ad3ed570db262e416b1',
         '752d4d82c85f72b40d1df0cfb71c5e7a400ff549610d757e59c6f64accb24dbe','e354b2f65a2be794d3c9222156a2626d532f03b64bf0b47ed3bff96bc827e4f8'),
        ('kaname.authority_metadata_user_install_v1(regrole,regrole,boolean)'::regprocedure,
         'ad3154ba235e74517062ad5de0cfc39c30c30a62804b12e1ae35abfbbf6ad077','6e30c368be214a02e35102edd6328428eb305f4ac9dc7b2fbc13977f2cf3a3dd',
         '4e511827e4cfa10eba08dd5f7d24b828ddd029ecab2a724c035331f49ff90255','10e7ae1da6007239d5b65fcb2c0e607b70e1ffb0d13d1ad3ed570db262e416b1')
    ) edits(signature,prior,installed,old_pin,new_pin) LOOP
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT src,definition
          FROM pg_proc p WHERE p.oid=patch.signature AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(src,'UTF8')),'hex') IS DISTINCT FROM patch.prior
           OR octet_length(src)-octet_length(replace(src,patch.old_pin,''))<>octet_length(patch.old_pin) THEN
            RAISE EXCEPTION 'User metadata trigger manifest predecessor differs: %',patch.signature USING ERRCODE='55000';
        END IF;
        revised:=replace(src,patch.old_pin,patch.new_pin);
        quote_marker:=substring(left(definition,strpos(definition,src)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF quote_marker IS NULL OR strpos(definition,quote_marker||src||quote_marker)=0
           OR encode(sha256(convert_to(revised,'UTF8')),'hex') IS DISTINCT FROM patch.installed THEN
            RAISE EXCEPTION 'User metadata trigger manifest replacement differs: %',patch.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,quote_marker||src||quote_marker,quote_literal(revised));
        IF (SELECT p.prosrc FROM pg_proc p WHERE p.oid=patch.signature) IS DISTINCT FROM revised THEN
            RAISE EXCEPTION 'User metadata trigger manifest installation differs: %',patch.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
END;
$repin$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
LOCK TABLE ONLY kaname.operations IN SHARE ROW EXCLUSIVE MODE;

-- +goose StatementBegin
DO $precondition$
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    PERFORM kaname.authority_protocol_require_drain();
    IF NOT EXISTS (SELECT FROM pg_proc p
        WHERE p.oid='kaname._authority_metadata_user_operation_triggers_v1()'::regprocedure
          AND p.proowner=current_user::regrole
          AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='e354b2f65a2be794d3c9222156a2626d532f03b64bf0b47ed3bff96bc827e4f8') THEN
        RAISE EXCEPTION 'User metadata operations trigger predecessor differs' USING ERRCODE='55000';
    END IF;
END;
$precondition$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kaname._authority_metadata_user_operation_triggers_v1()
 RETURNS boolean
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'pg_temp'
 SET quote_all_identifiers TO 'off'
AS $function$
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
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $installed$
BEGIN
    IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_proc p
        WHERE p.oid='kaname._authority_metadata_user_operation_triggers_v1()'::regprocedure) IS DISTINCT FROM
        '752d4d82c85f72b40d1df0cfb71c5e7a400ff549610d757e59c6f64accb24dbe' THEN
        RAISE EXCEPTION 'User metadata operations trigger installation differs' USING ERRCODE='55000';
    END IF;
END;
$installed$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $repin$
DECLARE patch record; src text; definition text; revised text; quote_marker text;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    PERFORM kaname.authority_protocol_require_drain();
    FOR patch IN SELECT * FROM (VALUES
        ('kaname._authority_metadata_user_exports_v1(oid,boolean)'::regprocedure,
         '10e7ae1da6007239d5b65fcb2c0e607b70e1ffb0d13d1ad3ed570db262e416b1','4e511827e4cfa10eba08dd5f7d24b828ddd029ecab2a724c035331f49ff90255',
         'e354b2f65a2be794d3c9222156a2626d532f03b64bf0b47ed3bff96bc827e4f8','752d4d82c85f72b40d1df0cfb71c5e7a400ff549610d757e59c6f64accb24dbe'),
        ('kaname.authority_metadata_user_install_v1(regrole,regrole,boolean)'::regprocedure,
         '6e30c368be214a02e35102edd6328428eb305f4ac9dc7b2fbc13977f2cf3a3dd','ad3154ba235e74517062ad5de0cfc39c30c30a62804b12e1ae35abfbbf6ad077',
         '10e7ae1da6007239d5b65fcb2c0e607b70e1ffb0d13d1ad3ed570db262e416b1','4e511827e4cfa10eba08dd5f7d24b828ddd029ecab2a724c035331f49ff90255')
    ) edits(signature,prior,installed,old_pin,new_pin) LOOP
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT src,definition
          FROM pg_proc p WHERE p.oid=patch.signature AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(src,'UTF8')),'hex') IS DISTINCT FROM patch.prior
           OR octet_length(src)-octet_length(replace(src,patch.old_pin,''))<>octet_length(patch.old_pin) THEN
            RAISE EXCEPTION 'User metadata trigger manifest predecessor differs: %',patch.signature USING ERRCODE='55000';
        END IF;
        revised:=replace(src,patch.old_pin,patch.new_pin);
        quote_marker:=substring(left(definition,strpos(definition,src)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF quote_marker IS NULL OR strpos(definition,quote_marker||src||quote_marker)=0
           OR encode(sha256(convert_to(revised,'UTF8')),'hex') IS DISTINCT FROM patch.installed THEN
            RAISE EXCEPTION 'User metadata trigger manifest replacement differs: %',patch.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,quote_marker||src||quote_marker,quote_literal(revised));
        IF (SELECT p.prosrc FROM pg_proc p WHERE p.oid=patch.signature) IS DISTINCT FROM revised THEN
            RAISE EXCEPTION 'User metadata trigger manifest installation differs: %',patch.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
END;
$repin$;
-- +goose StatementEnd
