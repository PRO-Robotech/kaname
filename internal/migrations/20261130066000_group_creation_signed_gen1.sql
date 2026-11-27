-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_group_create_gen1_v1(proof jsonb,p_finalized boolean) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $proof$
BEGIN
    RETURN coalesce(proof->>'kind'='resource' AND proof->>'purpose'='participant'
        AND proof->>'mode'='global' AND proof->>'writer_contract'='1'
        AND proof->>'consumer_abi'='2' AND proof->>'consumer_profile'='full'
        AND (proof->>'consumer_finalized')::boolean=p_finalized
        AND proof->>'invoker_oid'=session_user::regrole::oid::text
        AND EXISTS(SELECT FROM ONLY kaname.authority_writer_contract c
            CROSS JOIN ONLY kaname.authority_semantic_identity a CROSS JOIN ONLY kaname.authority_writer_protocol w
            WHERE c.singleton AND a.singleton AND w.singleton AND c.required_contract=1 AND c.staged_contract=1
              AND w.protocol_version=a.protocol_version AND w.protocol_version=1
              AND ((a.phase='prepared' AND w.enforcement='compatibility') OR (a.phase='active' AND w.enforcement='strict'))),false);
END;
$proof$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_group_create_gen1_enter_v1(p_account text,p_group text,p_actor_type text,p_actor_id text,
    p_model text,p_catalog text,p_projector text,p_population jsonb,p_runtime oid,p_runtime_name text) RETURNS timestamptz
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $entry$
DECLARE proof jsonb; at_time timestamptz; seq_reads integer; role_name name;
BEGIN
    IF kaname.authority_group_create_ready_v1(p_runtime,p_runtime_name) IS DISTINCT FROM true
       OR current_setting('transaction_isolation')<>'read committed' OR pg_trigger_depth()<>0
       OR coalesce(p_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'
       OR coalesce(p_group,'') COLLATE "C" !~ '^grp[a-zA-Z0-9_-]{1,61}$'
       OR p_actor_type IS NULL OR p_actor_type NOT IN ('user','service_account')
       OR coalesce(p_actor_id,'') COLLATE "C" !~ '^[^:#*[:space:][:cntrl:]]{1,64}$'
       OR to_regclass('pg_temp.kaname_group_create_entry') IS NOT NULL
       OR to_regclass('pg_temp.kaname_group_create_command') IS NOT NULL THEN
        RAISE EXCEPTION 'group creation needs its enrolled Gen1 executor' USING ERRCODE='42501';
    END IF;
    at_time:=kaname.authority_protocol_enter_full_v2('global',ARRAY[]::text[],
        jsonb_build_array(jsonb_build_object('kind','account','id',p_account)),
        'resource',p_model,p_catalog,p_projector,'participant',p_population);
    proof:=kaname.authority_protocol_attestation();
    IF kaname._authority_group_create_gen1_v1(proof,false) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'group creation requires signed Gen1 entry' USING ERRCODE='42501';
    END IF;
    LOCK TABLE ONLY kaname.resource_journal, ONLY kaname.fga_outbox IN ROW EXCLUSIVE MODE NOWAIT;
    seq_reads:=kaname._authority_sequence_reserve_v3('resource',jsonb_build_array(
        jsonb_build_object('ordinal',1,'table','resource_journal','origin','{}'::jsonb,'row','{}'::jsonb,'stamp','transaction'),
        jsonb_build_object('ordinal',2,'table','fga_outbox','origin','{}'::jsonb,'row','{}'::jsonb,'stamp','transaction')),
        12);
    CREATE TEMP TABLE kaname_group_create_entry(nonce uuid PRIMARY KEY,account_id text NOT NULL,group_id text NOT NULL,
        actor_type text NOT NULL,actor_id text NOT NULL,seq_reads integer NOT NULL) ON COMMIT DROP;
    REVOKE ALL ON pg_temp.kaname_group_create_entry FROM PUBLIC;
    FOR role_name IN SELECT DISTINCT r.rolname FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
        JOIN pg_roles r ON r.oid=a.grantee WHERE c.oid='pg_temp.kaname_group_create_entry'::regclass AND a.grantee<>c.relowner
    LOOP EXECUTE format('REVOKE ALL ON pg_temp.kaname_group_create_entry FROM %I CASCADE',role_name); END LOOP;
    INSERT INTO pg_temp.kaname_group_create_entry VALUES((proof->>'nonce')::uuid,p_account,p_group,p_actor_type,p_actor_id,seq_reads);
    RETURN at_time;
EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'native group creation sequence busy' USING ERRCODE='40001';
END;
$entry$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $migration$
DECLARE item record; edit jsonb; fn regprocedure; original text; changed text; definition text; marker text;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('_authority_group_create_prewait_v1(jsonb,text,text,text,integer,integer)','eb3880de0d03ce0a9367e3af9bfb8a649a3105fe721ff8297b84cc0bfbdf4af1','9b82e14aad3bd82ca562a595eadf5bd3f31f44d05b0176e602d1123afdaf48d5',
            jsonb_build_array(jsonb_build_array($old$proof->>'kind' IS DISTINCT FROM 'group' OR proof->>'purpose' IS DISTINCT FROM 'decision'
       OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2'$old$,$new$(proof->>'kind' IS DISTINCT FROM 'group' OR proof->>'purpose' IS DISTINCT FROM 'decision'
       OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2') AND NOT kaname._authority_group_create_gen1_v1(proof,true)$new$),
                jsonb_build_array($old$seq_reads integer;$old$,$new$seq_reads integer; program jsonb;$new$),
                jsonb_build_array($old$IF to_regclass('pg_temp.kaname_group_create_command') IS NOT NULL OR kaname._authority_sequence_store_v3() IS NOT NULL THEN$old$,$new$IF to_regclass('pg_temp.kaname_group_create_command') IS NOT NULL THEN
        RAISE EXCEPTION 'native group creation already prepared' USING ERRCODE='42501';
    END IF;
    IF proof->>'writer_contract'='1' THEN
        program:=kaname._authority_sequence_store_v3();
        IF program->>'family' IS DISTINCT FROM 'resource' OR program->'frozen' IS DISTINCT FROM '{}'::jsonb
           OR program->'selected' IS DISTINCT FROM 'null'::jsonb OR NOT EXISTS(
               SELECT FROM pg_catalog.pg_class c WHERE c.oid=to_regclass('pg_temp.kaname_group_create_entry')
                 AND c.relnamespace=pg_my_temp_schema() AND c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='t'
                 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)) THEN
            RAISE EXCEPTION 'native group creation needs its private entry' USING ERRCODE='42501';
        END IF;
        SELECT e.seq_reads INTO seq_reads FROM ONLY pg_temp.kaname_group_create_entry e
            WHERE e.nonce=(proof->>'nonce')::uuid AND (e.account_id,e.group_id,e.actor_type,e.actor_id)=(aid,gid,p_actor_type,p_actor_id);
        IF NOT FOUND THEN RAISE EXCEPTION 'native group creation entry differs' USING ERRCODE='42501';END IF;
        IF NOT pg_try_advisory_xact_lock(hashtextextended('kaname.resource_registration_writers',0)) THEN
            RAISE EXCEPTION 'group registration writer busy' USING ERRCODE='40001';
        END IF;
        PERFORM id FROM ONLY kaname.accounts WHERE id=aid FOR SHARE NOWAIT;
        IF p_actor_type='user' THEN
            PERFORM id FROM ONLY kaname.users WHERE id=p_actor_id AND invite_status='ACTIVE' AND email_verified_at IS NOT NULL FOR SHARE NOWAIT;
        ELSE
            PERFORM id FROM ONLY kaname.service_accounts WHERE id=p_actor_id AND enabled FOR SHARE NOWAIT;
        END IF;
        IF NOT FOUND THEN RAISE EXCEPTION 'group creation issuer inactive' USING ERRCODE='42501',CONSTRAINT='group_create_inactive_actor';END IF;
    ELSIF kaname._authority_sequence_store_v3() IS NOT NULL OR to_regclass('pg_temp.kaname_group_create_entry') IS NOT NULL THEN$new$),
                jsonb_build_array($old$seq_reads:=kaname._authority_sequence_reserve_v3('resource',jsonb_build_array(
        jsonb_build_object('ordinal',1,'table','resource_journal','origin','{}'::jsonb,'row','{}'::jsonb,'stamp','transaction'),
        jsonb_build_object('ordinal',2,'table','fga_outbox','origin','{}'::jsonb,'row','{}'::jsonb,'stamp','transaction')),
        p_reads-32);$old$,$new$IF proof->>'writer_contract'='2' THEN
        seq_reads:=kaname._authority_sequence_reserve_v3('resource',jsonb_build_array(
        jsonb_build_object('ordinal',1,'table','resource_journal','origin','{}'::jsonb,'row','{}'::jsonb,'stamp','transaction'),
        jsonb_build_object('ordinal',2,'table','fga_outbox','origin','{}'::jsonb,'row','{}'::jsonb,'stamp','transaction')),
        p_reads-32);
    END IF;$new$),
                jsonb_build_array($old$RETURN jsonb_build_object('rows',12,'reads',32+seq_reads);$old$,$new$RETURN jsonb_build_object('rows',CASE WHEN proof->>'writer_contract'='1' THEN 16 ELSE 12 END,
        'reads',32+seq_reads+CASE WHEN proof->>'writer_contract'='1' THEN 8 ELSE 0 END);$new$))),
        ('_authority_group_create_apply_v1(timestamptz,integer,integer)','4f1c0060562bf82b975f0df9e1d33cd700583ea1077050dd300fc5fababb8db2','c21e481925d67a7a8ed5a504218b38ec4c8a6b7415d60409292d81f646fd72e8',
            jsonb_build_array(jsonb_build_array($old$proof->>'kind' IS DISTINCT FROM 'group' OR proof->>'purpose' IS DISTINCT FROM 'decision'
       OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2'$old$,$new$(proof->>'kind' IS DISTINCT FROM 'group' OR proof->>'purpose' IS DISTINCT FROM 'decision'
       OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2') AND NOT kaname._authority_group_create_gen1_v1(proof,true)$new$))),
        ('_authority_group_create_insert_v1()','a23f3a70a420eae158399caaa662ad5c97e33a91754dc1ce267e851cc71a3e40','f20fdb4c82e0ddd516caa6e2d1a733b0de3d68d0ce7cac40e613df6e384216c1',
            jsonb_build_array(jsonb_build_array($old$IF EXISTS(SELECT FROM ONLY kaname.authority_writer_contract WHERE singleton AND required_contract=1)
       OR NOT EXISTS$old$,$new$IF EXISTS(SELECT FROM ONLY kaname.authority_writer_contract c CROSS JOIN ONLY kaname.authority_semantic_identity a
              WHERE c.singleton AND a.singleton AND c.required_contract=1 AND a.phase='uninitialized')
       OR NOT EXISTS$new$),
                jsonb_build_array($old$proof->>'kind' IS DISTINCT FROM 'group' OR proof->>'purpose' IS DISTINCT FROM 'decision'
        OR proof->>'writer_contract' IS DISTINCT FROM '2'$old$,$new$(proof->>'kind' IS DISTINCT FROM 'group' OR proof->>'purpose' IS DISTINCT FROM 'decision'
        OR proof->>'writer_contract' IS DISTINCT FROM '2') AND NOT kaname._authority_group_create_gen1_v1(proof,true)$new$))),
        ('_authority_group_create_revoke_v1()','960d8eaa86f3a5d7b28abb820cd3fe54c6e09018b7b31494dd021d50446bdab4','96eceddf3b331c1b5bc4b12360d8b3df93e65394960868a76a232bfebcd7ac13',
            jsonb_build_array(jsonb_build_array($old$'kaname.authority_group_create_ready_v1(oid,text)'::regprocedure,$old$,$new$'kaname.authority_group_create_gen1_enter_v1(text,text,text,text,text,text,text,jsonb,oid,text)'::regprocedure,
            'kaname.authority_group_create_ready_v1(oid,text)'::regprocedure,$new$))),
        ('authority_group_create_install_v1(regrole,regrole)','4b7366dee16e11676a9d859b3185cc24b49cc34cc36f3c1e10a15f23b4ebfdfa','2c745024ae1e8d565607f63b387f936438f5305b44a40723f48dc2bf3a9e0b21',
            jsonb_build_array(jsonb_build_array($old$'authority_group_create_ready_v1(oid,text)',$old$,$new$'authority_group_create_gen1_enter_v1(text,text,text,text,text,text,text,jsonb,oid,text)',
        'authority_group_create_ready_v1(oid,text)',$new$))),
        ('_authority_group_create_surface_v1(oid)','9f7162c19f91b2ff54752fb3464ecb8c85449ff966082798f7fab465862a5479','cf3fadd9a24152109c3aa6c21c28294a7a0bb40a28fc70ebd4e8330a61e86f0f',
            jsonb_build_array(jsonb_build_array($old$eb3880de0d03ce0a9367e3af9bfb8a649a3105fe721ff8297b84cc0bfbdf4af1$old$,$new$9b82e14aad3bd82ca562a595eadf5bd3f31f44d05b0176e602d1123afdaf48d5$new$),
                jsonb_build_array($old$4f1c0060562bf82b975f0df9e1d33cd700583ea1077050dd300fc5fababb8db2$old$,$new$c21e481925d67a7a8ed5a504218b38ec4c8a6b7415d60409292d81f646fd72e8$new$),
                jsonb_build_array($old$a23f3a70a420eae158399caaa662ad5c97e33a91754dc1ce267e851cc71a3e40$old$,$new$f20fdb4c82e0ddd516caa6e2d1a733b0de3d68d0ce7cac40e613df6e384216c1$new$),
                jsonb_build_array($old$960d8eaa86f3a5d7b28abb820cd3fe54c6e09018b7b31494dd021d50446bdab4$old$,$new$96eceddf3b331c1b5bc4b12360d8b3df93e65394960868a76a232bfebcd7ac13$new$),
                jsonb_build_array($old$('_authority_group_create_revoke_v1()',$old$,$new$('_authority_group_create_gen1_v1(jsonb,boolean)','b41acdbd71ec373f015d94bbcc21d73203f967d8537fd7245f780373bed552aa',false,'s','boolean'),
            ('_authority_group_create_revoke_v1()',$new$)))
    ) v(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior THEN
            RAISE EXCEPTION 'group creation predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        changed:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(changed)-octet_length(replace(changed,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'group creation edit ambiguous for %',fn USING ERRCODE='55000';
            END IF;
            changed:=replace(changed,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(changed,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'group creation installed body differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(changed));
    END LOOP;
END;
$migration$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE grant_row record; p record;
BEGIN
    FOR grant_row IN SELECT f.oid::regprocedure AS fn,a.grantee,r.rolname FROM pg_proc f
        CROSS JOIN LATERAL aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) a
        LEFT JOIN pg_roles r ON r.oid=a.grantee WHERE a.grantee<>f.proowner AND f.oid IN(
            'kaname._authority_group_create_gen1_v1(jsonb,boolean)'::regprocedure,'kaname.authority_group_create_gen1_enter_v1(text,text,text,text,text,text,text,jsonb,oid,text)'::regprocedure)
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',grant_row.fn,
            CASE WHEN grant_row.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grant_row.rolname) END);
    END LOOP;
    SELECT * INTO p FROM ONLY kaname.authority_group_create_executor WHERE singleton;
    IF FOUND THEN
        PERFORM kaname.authority_group_create_install_v1(p.runtime_oid::regrole,p.executor_oid::regrole);
    END IF;
END;
$acl$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $enrolled$
BEGIN
    IF EXISTS(SELECT FROM ONLY kaname.authority_group_create_executor WHERE singleton) THEN
        RAISE EXCEPTION 'deactivate group creation before removing Gen1 protection' USING ERRCODE='55000';
    END IF;
END;
$enrolled$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $migration$
DECLARE item record; edit jsonb; fn regprocedure; original text; changed text; definition text; marker text;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('_authority_group_create_surface_v1(oid)','cf3fadd9a24152109c3aa6c21c28294a7a0bb40a28fc70ebd4e8330a61e86f0f','9f7162c19f91b2ff54752fb3464ecb8c85449ff966082798f7fab465862a5479',
            jsonb_build_array(jsonb_build_array($old$('_authority_group_create_gen1_v1(jsonb,boolean)','b41acdbd71ec373f015d94bbcc21d73203f967d8537fd7245f780373bed552aa',false,'s','boolean'),
            ('_authority_group_create_revoke_v1()',$old$,$new$('_authority_group_create_revoke_v1()',$new$),
                jsonb_build_array($old$96eceddf3b331c1b5bc4b12360d8b3df93e65394960868a76a232bfebcd7ac13$old$,$new$960d8eaa86f3a5d7b28abb820cd3fe54c6e09018b7b31494dd021d50446bdab4$new$),
                jsonb_build_array($old$f20fdb4c82e0ddd516caa6e2d1a733b0de3d68d0ce7cac40e613df6e384216c1$old$,$new$a23f3a70a420eae158399caaa662ad5c97e33a91754dc1ce267e851cc71a3e40$new$),
                jsonb_build_array($old$c21e481925d67a7a8ed5a504218b38ec4c8a6b7415d60409292d81f646fd72e8$old$,$new$4f1c0060562bf82b975f0df9e1d33cd700583ea1077050dd300fc5fababb8db2$new$),
                jsonb_build_array($old$9b82e14aad3bd82ca562a595eadf5bd3f31f44d05b0176e602d1123afdaf48d5$old$,$new$eb3880de0d03ce0a9367e3af9bfb8a649a3105fe721ff8297b84cc0bfbdf4af1$new$))),
        ('authority_group_create_install_v1(regrole,regrole)','2c745024ae1e8d565607f63b387f936438f5305b44a40723f48dc2bf3a9e0b21','4b7366dee16e11676a9d859b3185cc24b49cc34cc36f3c1e10a15f23b4ebfdfa',
            jsonb_build_array(jsonb_build_array($old$'authority_group_create_gen1_enter_v1(text,text,text,text,text,text,text,jsonb,oid,text)',
        'authority_group_create_ready_v1(oid,text)',$old$,$new$'authority_group_create_ready_v1(oid,text)',$new$))),
        ('_authority_group_create_revoke_v1()','96eceddf3b331c1b5bc4b12360d8b3df93e65394960868a76a232bfebcd7ac13','960d8eaa86f3a5d7b28abb820cd3fe54c6e09018b7b31494dd021d50446bdab4',
            jsonb_build_array(jsonb_build_array($old$'kaname.authority_group_create_gen1_enter_v1(text,text,text,text,text,text,text,jsonb,oid,text)'::regprocedure,
            'kaname.authority_group_create_ready_v1(oid,text)'::regprocedure,$old$,$new$'kaname.authority_group_create_ready_v1(oid,text)'::regprocedure,$new$))),
        ('_authority_group_create_insert_v1()','f20fdb4c82e0ddd516caa6e2d1a733b0de3d68d0ce7cac40e613df6e384216c1','a23f3a70a420eae158399caaa662ad5c97e33a91754dc1ce267e851cc71a3e40',
            jsonb_build_array(jsonb_build_array($old$(proof->>'kind' IS DISTINCT FROM 'group' OR proof->>'purpose' IS DISTINCT FROM 'decision'
        OR proof->>'writer_contract' IS DISTINCT FROM '2') AND NOT kaname._authority_group_create_gen1_v1(proof,true)$old$,$new$proof->>'kind' IS DISTINCT FROM 'group' OR proof->>'purpose' IS DISTINCT FROM 'decision'
        OR proof->>'writer_contract' IS DISTINCT FROM '2'$new$),
                jsonb_build_array($old$IF EXISTS(SELECT FROM ONLY kaname.authority_writer_contract c CROSS JOIN ONLY kaname.authority_semantic_identity a
              WHERE c.singleton AND a.singleton AND c.required_contract=1 AND a.phase='uninitialized')
       OR NOT EXISTS$old$,$new$IF EXISTS(SELECT FROM ONLY kaname.authority_writer_contract WHERE singleton AND required_contract=1)
       OR NOT EXISTS$new$))),
        ('_authority_group_create_apply_v1(timestamptz,integer,integer)','c21e481925d67a7a8ed5a504218b38ec4c8a6b7415d60409292d81f646fd72e8','4f1c0060562bf82b975f0df9e1d33cd700583ea1077050dd300fc5fababb8db2',
            jsonb_build_array(jsonb_build_array($old$(proof->>'kind' IS DISTINCT FROM 'group' OR proof->>'purpose' IS DISTINCT FROM 'decision'
       OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2') AND NOT kaname._authority_group_create_gen1_v1(proof,true)$old$,$new$proof->>'kind' IS DISTINCT FROM 'group' OR proof->>'purpose' IS DISTINCT FROM 'decision'
       OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2'$new$))),
        ('_authority_group_create_prewait_v1(jsonb,text,text,text,integer,integer)','9b82e14aad3bd82ca562a595eadf5bd3f31f44d05b0176e602d1123afdaf48d5','eb3880de0d03ce0a9367e3af9bfb8a649a3105fe721ff8297b84cc0bfbdf4af1',
            jsonb_build_array(jsonb_build_array($old$RETURN jsonb_build_object('rows',CASE WHEN proof->>'writer_contract'='1' THEN 16 ELSE 12 END,
        'reads',32+seq_reads+CASE WHEN proof->>'writer_contract'='1' THEN 8 ELSE 0 END);$old$,$new$RETURN jsonb_build_object('rows',12,'reads',32+seq_reads);$new$),
                jsonb_build_array($old$IF proof->>'writer_contract'='2' THEN
        seq_reads:=kaname._authority_sequence_reserve_v3('resource',jsonb_build_array(
        jsonb_build_object('ordinal',1,'table','resource_journal','origin','{}'::jsonb,'row','{}'::jsonb,'stamp','transaction'),
        jsonb_build_object('ordinal',2,'table','fga_outbox','origin','{}'::jsonb,'row','{}'::jsonb,'stamp','transaction')),
        p_reads-32);
    END IF;$old$,$new$seq_reads:=kaname._authority_sequence_reserve_v3('resource',jsonb_build_array(
        jsonb_build_object('ordinal',1,'table','resource_journal','origin','{}'::jsonb,'row','{}'::jsonb,'stamp','transaction'),
        jsonb_build_object('ordinal',2,'table','fga_outbox','origin','{}'::jsonb,'row','{}'::jsonb,'stamp','transaction')),
        p_reads-32);$new$),
                jsonb_build_array($old$IF to_regclass('pg_temp.kaname_group_create_command') IS NOT NULL THEN
        RAISE EXCEPTION 'native group creation already prepared' USING ERRCODE='42501';
    END IF;
    IF proof->>'writer_contract'='1' THEN
        program:=kaname._authority_sequence_store_v3();
        IF program->>'family' IS DISTINCT FROM 'resource' OR program->'frozen' IS DISTINCT FROM '{}'::jsonb
           OR program->'selected' IS DISTINCT FROM 'null'::jsonb OR NOT EXISTS(
               SELECT FROM pg_catalog.pg_class c WHERE c.oid=to_regclass('pg_temp.kaname_group_create_entry')
                 AND c.relnamespace=pg_my_temp_schema() AND c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='t'
                 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)) THEN
            RAISE EXCEPTION 'native group creation needs its private entry' USING ERRCODE='42501';
        END IF;
        SELECT e.seq_reads INTO seq_reads FROM ONLY pg_temp.kaname_group_create_entry e
            WHERE e.nonce=(proof->>'nonce')::uuid AND (e.account_id,e.group_id,e.actor_type,e.actor_id)=(aid,gid,p_actor_type,p_actor_id);
        IF NOT FOUND THEN RAISE EXCEPTION 'native group creation entry differs' USING ERRCODE='42501';END IF;
        IF NOT pg_try_advisory_xact_lock(hashtextextended('kaname.resource_registration_writers',0)) THEN
            RAISE EXCEPTION 'group registration writer busy' USING ERRCODE='40001';
        END IF;
        PERFORM id FROM ONLY kaname.accounts WHERE id=aid FOR SHARE NOWAIT;
        IF p_actor_type='user' THEN
            PERFORM id FROM ONLY kaname.users WHERE id=p_actor_id AND invite_status='ACTIVE' AND email_verified_at IS NOT NULL FOR SHARE NOWAIT;
        ELSE
            PERFORM id FROM ONLY kaname.service_accounts WHERE id=p_actor_id AND enabled FOR SHARE NOWAIT;
        END IF;
        IF NOT FOUND THEN RAISE EXCEPTION 'group creation issuer inactive' USING ERRCODE='42501',CONSTRAINT='group_create_inactive_actor';END IF;
    ELSIF kaname._authority_sequence_store_v3() IS NOT NULL OR to_regclass('pg_temp.kaname_group_create_entry') IS NOT NULL THEN$old$,$new$IF to_regclass('pg_temp.kaname_group_create_command') IS NOT NULL OR kaname._authority_sequence_store_v3() IS NOT NULL THEN$new$),
                jsonb_build_array($old$seq_reads integer; program jsonb;$old$,$new$seq_reads integer;$new$),
                jsonb_build_array($old$(proof->>'kind' IS DISTINCT FROM 'group' OR proof->>'purpose' IS DISTINCT FROM 'decision'
       OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2') AND NOT kaname._authority_group_create_gen1_v1(proof,true)$old$,$new$proof->>'kind' IS DISTINCT FROM 'group' OR proof->>'purpose' IS DISTINCT FROM 'decision'
       OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2'$new$)))
    ) v(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior THEN
            RAISE EXCEPTION 'group creation predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        changed:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(changed)-octet_length(replace(changed,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'group creation edit ambiguous for %',fn USING ERRCODE='55000';
            END IF;
            changed:=replace(changed,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(changed,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'group creation installed body differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(changed));
    END LOOP;
END;
$migration$;
-- +goose StatementEnd

DROP FUNCTION kaname.authority_group_create_gen1_enter_v1(text,text,text,text,text,text,text,jsonb,oid,text);
DROP FUNCTION kaname._authority_group_create_gen1_v1(jsonb,boolean);
