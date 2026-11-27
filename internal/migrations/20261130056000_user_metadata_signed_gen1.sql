-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- Both profiles use the same prepared User program. Only the enrolled Gen1
-- entry can introduce the transaction-local identity of that program.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_metadata_user_entry_matches_v1(
    p_proof jsonb,p_user text,p_actor_type text,p_actor_id text,p_op text
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $entry$
DECLARE storage oid; claim jsonb;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF p_proof->>'writer_contract'='2' AND p_proof->>'purpose'='decision' THEN RETURN true; END IF;
    IF p_proof->>'writer_contract' IS DISTINCT FROM '1' OR p_proof->>'purpose' IS DISTINCT FROM 'participant'
       OR p_proof->>'kind' IS DISTINCT FROM 'resource' OR p_proof->>'mode' IS DISTINCT FROM 'global'
       OR p_proof->>'consumer_profile' IS DISTINCT FROM 'full' OR p_proof->>'consumer_abi' IS DISTINCT FROM '2' THEN
        RETURN false;
    END IF;
    storage:=to_regclass('pg_temp.kaname_user_metadata_gen1_entry');
    IF storage IS NULL OR NOT EXISTS(SELECT FROM pg_catalog.pg_class c
        WHERE c.oid=storage AND c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='t'
          AND NOT (c.relhasrules OR c.relhastriggers OR c.relrowsecurity OR c.relforcerowsecurity)
          AND NOT EXISTS(SELECT FROM pg_catalog.aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
                         WHERE a.grantee<>c.relowner)) THEN RETURN false; END IF;
    SELECT e.claim INTO STRICT claim FROM pg_temp.kaname_user_metadata_gen1_entry e WHERE e.singleton;
    RETURN nullif(p_proof->>'nonce','') IS NOT NULL AND claim->'nonce' IS NOT DISTINCT FROM p_proof->'nonce'
        AND claim->'backend' IS NOT DISTINCT FROM p_proof->'backend'
        AND claim->'transaction_id' IS NOT DISTINCT FROM p_proof->'transaction_id'
        AND claim->'invoker_oid' IS NOT DISTINCT FROM p_proof->'invoker_oid'
        AND (p_user IS NULL OR claim->>'user' IS NOT DISTINCT FROM p_user)
        AND (p_actor_type IS NULL OR claim->>'actor_type' IS NOT DISTINCT FROM p_actor_type)
        AND (p_actor_id IS NULL OR claim->>'actor_id' IS NOT DISTINCT FROM p_actor_id)
        AND (p_op IS NULL OR claim->>'operation' IS NOT DISTINCT FROM p_op);
END;
$entry$;

CREATE FUNCTION kaname.authority_user_gen1_metadata_ready_v1(
    p_runtime oid,p_login text,p_model text,p_catalog text,p_projector text
) RETURNS boolean LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $ready$
DECLARE seat jsonb;
BEGIN
    seat:=kaname._authority_role_actor_login_current_v1();
    RETURN seat IS NOT NULL AND NOT pg_is_in_recovery()
        AND kaname.authority_role_actor_pair_ready_v1(p_runtime,p_login) IS TRUE
        AND NOT has_function_privilege((seat->>'invoker_oid')::oid,
            'kaname.authority_protocol_enter_full_v2(text,text[],jsonb,text,text,text,text,text,jsonb)'::regprocedure,'EXECUTE')
        AND kaname._authority_metadata_user_exports_v1((seat->>'invoker_oid')::oid,true) IS NOT NULL
        AND EXISTS(SELECT FROM ONLY kaname.authority_writer_contract c
            CROSS JOIN ONLY kaname.authority_semantic_identity a
            CROSS JOIN ONLY kaname.authority_writer_protocol p
            CROSS JOIN ONLY kaname.authority_bundle_handoff h
            WHERE c.singleton AND a.singleton AND p.singleton AND h.singleton
              AND c.required_contract=1 AND c.staged_contract=1 AND p.protocol_version=1 AND a.protocol_version=1
              AND ((p.enforcement='compatibility' AND a.phase='prepared') OR (p.enforcement='strict' AND a.phase='active'))
              AND (a.model_id,a.catalog_id,a.projector_version)=(p_model,p_catalog,p_projector)
              AND (h.model_id,h.catalog_id,h.projector_version)=(p_model,p_catalog,p_projector));
END;
$ready$;

CREATE FUNCTION kaname.authority_user_gen1_metadata_enter_v1(
    p_user text,p_op text,p_actor_type text,p_actor_id text,p_model text,p_catalog text,p_projector text,
    p_population jsonb,p_runtime oid,p_login text
) RETURNS timestamptz LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $enter$
DECLARE entered timestamptz; proof jsonb; seat jsonb; storage oid; recipient record;
BEGIN
    IF current_setting('transaction_isolation') IS DISTINCT FROM 'read committed'
       OR kaname.authority_role_actor_pair_ready_v1(p_runtime,p_login) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'user metadata participant is unavailable' USING ERRCODE='42501',CONSTRAINT='user_gen1_metadata_contract';
    END IF;
    IF coalesce(p_user,'') COLLATE "C" !~ '^usr[a-zA-Z0-9_-]{1,61}$' OR coalesce(octet_length(p_op),0) NOT BETWEEN 1 AND 64
       OR coalesce(p_actor_type,'') NOT IN ('user','service_account') OR coalesce(octet_length(p_actor_id),0) NOT BETWEEN 1 AND 64
       OR p_actor_id ~ '[:#*[:space:][:cntrl:]]' OR to_regclass('pg_temp.kaname_user_metadata_gen1_entry') IS NOT NULL THEN
        RAISE EXCEPTION 'invalid user metadata participant entry' USING ERRCODE='42501';
    END IF;
    entered:=kaname.authority_protocol_enter_full_v2('global',ARRAY[]::text[],'[]'::jsonb,
        'resource',p_model,p_catalog,p_projector,'participant',p_population);
    proof:=kaname.authority_protocol_attestation();
    seat:=kaname._authority_role_actor_login_current_v1();
    IF nullif(proof->>'nonce','') IS NULL OR proof->>'writer_contract' IS DISTINCT FROM '1'
       OR proof->>'purpose' IS DISTINCT FROM 'participant' OR proof->>'kind' IS DISTINCT FROM 'resource'
       OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
       OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_finalized' IS DISTINCT FROM 'false'
       OR seat IS NULL OR proof->'invoker_oid' IS DISTINCT FROM seat->'invoker_oid'
       OR kaname.authority_user_gen1_metadata_ready_v1(p_runtime,p_login,p_model,p_catalog,p_projector) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'user metadata participant proof changed' USING ERRCODE='42501',CONSTRAINT='user_gen1_metadata_contract';
    END IF;
    -- The shared reserve holds this same pending row and checks its full image
    -- before the final authorization clock.
    IF NOT EXISTS(SELECT FROM ONLY kaname.operations o WHERE o.id=p_op AND o.user_access_labels AND NOT o.done
        AND o.metadata_type='type.googleapis.com/kaname.cloud.iam.v1.UpdateUserMetadata'
        AND o.resource_id=p_user AND o.principal_type=p_actor_type AND o.principal_id=p_actor_id AND o.created_by=p_actor_id) THEN
        RAISE EXCEPTION 'user metadata pending operation does not match the participant' USING ERRCODE='42501';
    END IF;
    CREATE TEMP TABLE kaname_user_metadata_gen1_entry(singleton boolean PRIMARY KEY CHECK(singleton),claim jsonb NOT NULL)
        ON COMMIT DROP;
    storage:='pg_temp.kaname_user_metadata_gen1_entry'::regclass;
    REVOKE ALL ON TABLE pg_temp.kaname_user_metadata_gen1_entry FROM PUBLIC;
    FOR recipient IN SELECT DISTINCT r.rolname FROM pg_catalog.pg_class c
        CROSS JOIN LATERAL pg_catalog.aclexplode(c.relacl) a JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
        WHERE c.oid=storage AND a.grantee<>c.relowner LOOP
        EXECUTE format('REVOKE ALL ON TABLE pg_temp.kaname_user_metadata_gen1_entry FROM %I',recipient.rolname);
    END LOOP;
    INSERT INTO pg_temp.kaname_user_metadata_gen1_entry VALUES(true,
        jsonb_build_object('nonce',proof->'nonce','backend',proof->'backend','transaction_id',proof->'transaction_id',
            'invoker_oid',proof->'invoker_oid','user',p_user,'operation',p_op,'actor_type',p_actor_type,'actor_id',p_actor_id));
    RETURN entered;
END;
$enter$;

CREATE FUNCTION kaname.authority_user_gen1_metadata_install_v1(p_runtime regrole,p_executor regrole,p_enable boolean)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $install$
DECLARE seat name; fn regprocedure; grantee record;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF p_enable IS NULL THEN
        RAISE EXCEPTION 'user metadata participant needs an enrollment mode' USING ERRCODE='42501';
    END IF;
    -- The shared installation obtains the drain in the enable branch.
    -- A second drain would violate the fresh-transaction requirement.
    IF p_enable THEN
        PERFORM kaname.authority_metadata_user_install_v1(p_runtime,p_executor,true);
        IF kaname.authority_staged_contract_validate_v3() IS DISTINCT FROM true THEN
            RAISE EXCEPTION 'user metadata participant needs writer contract 1' USING ERRCODE='55000';
        END IF;
    ELSE
        PERFORM kaname.authority_protocol_drain();
    END IF;
    SELECT e.role_name INTO seat FROM ONLY kaname.authority_role_actor_login e
        JOIN pg_catalog.pg_roles r ON (r.oid,r.rolname)=(e.role_oid,e.role_name)
        JOIN pg_catalog.pg_roles u ON (u.oid,u.rolname)=(e.runtime_oid,e.runtime_name)
        WHERE e.singleton AND e.runtime_oid=p_runtime::oid AND e.role_oid=p_executor::oid
          AND e.runtime_oid<>e.role_oid AND kaname._authority_role_actor_ordinary_login_v1(e.runtime_oid)
          AND kaname._authority_role_actor_ordinary_login_v1(e.role_oid)
          AND NOT EXISTS(SELECT FROM pg_catalog.pg_auth_members m WHERE m.roleid=e.role_oid);
    IF NOT FOUND THEN
        RAISE EXCEPTION 'user metadata participant needs the enrolled LOGIN pair' USING ERRCODE='42501';
    END IF;
    FOREACH fn IN ARRAY ARRAY[
        'kaname.authority_user_gen1_metadata_ready_v1(oid,text,text,text,text)'::regprocedure,
        'kaname.authority_user_gen1_metadata_enter_v1(text,text,text,text,text,text,text,jsonb,oid,text)'::regprocedure] LOOP
        FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL pg_catalog.aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
                CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
        END LOOP;
        IF p_enable THEN EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',fn,seat); END IF;
    END LOOP;
END;
$install$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $private$
DECLARE fn regprocedure; grantee record;
BEGIN
    FOREACH fn IN ARRAY ARRAY[
        'kaname._authority_metadata_user_entry_matches_v1(jsonb,text,text,text,text)'::regprocedure,
        'kaname.authority_user_gen1_metadata_ready_v1(oid,text,text,text,text)'::regprocedure,
        'kaname.authority_user_gen1_metadata_enter_v1(text,text,text,text,text,text,text,jsonb,oid,text)'::regprocedure,
        'kaname.authority_user_gen1_metadata_install_v1(regrole,regrole,boolean)'::regprocedure] LOOP
        FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL pg_catalog.aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
                CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
        END LOOP;
    END LOOP;
END;
$private$;
-- +goose StatementEnd

-- Gen1 body pins extend the shared FULL storage and exact User export registry.
-- +goose StatementBegin
DO $profile$
DECLARE
    item record; change jsonb; fn regprocedure; original text; rewritten text; definition text; marker text;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('_authority_metadata_user_enrollment_v1()',
         '11e3150b360761978624fc4a8b9489206625b9c9ef209a98b9ef348393d75a62',
         '58e3b62996e9530d9e5940400c14ad6607b3da27d4d4117381b0d5264495c659',$changes$[
 [
  "proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'writer_contract' IS DISTINCT FROM '2'",
  "kaname._authority_metadata_user_entry_matches_v1(proof,NULL,NULL,NULL,NULL) IS DISTINCT FROM true"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_target_v1(text,text,text,jsonb,jsonb,text,text,integer,integer)',
         '44c93baa24e038f4851d9ab943e1f89ba072f1e38b3438b83da86bcf507f1a56',
         'c932ad24e3997f8fa4f0252aa81831f03bd25dc122c0b339ad33031427cbfb02',$changes$[
 [
  "proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision'",
  "kaname._authority_metadata_user_entry_matches_v1(proof,p_id,p_actor_type,p_actor_id,NULL) IS DISTINCT FROM true"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_target_hold_v1(text,text,integer,integer)',
         '6f74069aa41e99c6562cae6af27134b418cf4c62a388c31fad523ab0ec959b0c',
         'b1c6025919f43fc45a66ed40504fcdf4466cc58f946fd2bb69cf9b8d2822b988',$changes$[
 [
  "proof->>'writer_contract' IS DISTINCT FROM '2'\n        OR proof->>'purpose' IS DISTINCT FROM 'decision'",
  "kaname._authority_metadata_user_entry_matches_v1(proof,uid,p_actor_type,p_actor_id,NULL) IS DISTINCT FROM true"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_held_replay_v1(integer,integer,integer)',
         'f772c1035bdbffbaae57e10cabbd22af7cf52a5844b49282ef1cbed9f7d73586',
         '6574ff5ccf8c99d7117b6f3fe662bdfe93c26260a067ac8352e54aac2e8543bd',$changes$[
 [
  "proof->>'purpose' IS DISTINCT FROM 'decision'\n    OR proof->>'writer_contract' IS DISTINCT FROM '2'",
  "kaname._authority_metadata_user_entry_matches_v1(proof,root_id,NULL,NULL,NULL) IS DISTINCT FROM true"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_noop_complete_v1(text,uuid,timestamptz,bytea)',
         'def1bd362158dd3e1e6e02656255ee630dcebc8f9647f15bffc1b2bcb3516735',
         'a6eec9328e8b5059e497f0f40aa2354e7c06d5c4033f180e55803cf1bcbb2fa7',$changes$[
 [
  "proof->>'writer_contract' IS DISTINCT FROM '2'\n        OR proof->>'purpose' IS DISTINCT FROM 'decision'",
  "kaname._authority_metadata_user_entry_matches_v1(proof,images->>'root_id',NULL,NULL,p_op) IS DISTINCT FROM true"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_ordinary_complete_v1(text,uuid,timestamptz,bytea)',
         '675bcd6a9a8db783d5bfcc8ee4a8f8662e3d7c7099f6576cd92b15fc00c4067b',
         '0b75d7fd3564ba542c23da6fa131969a26082f22c8b69b01851f716f2d142214',$changes$[
 [
  "proof->>'writer_contract' IS DISTINCT FROM '2'\n        OR proof->>'purpose' IS DISTINCT FROM 'decision'",
  "kaname._authority_metadata_user_entry_matches_v1(proof,images->>'root_id',NULL,NULL,p_op) IS DISTINCT FROM true"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_ordinary_write_v1(text,uuid,timestamptz)',
         'ed62971ca486ab7aedc34a8075a9adacd70627218145816dfb5044b9ac066d80',
         '3dedf335672f0a40f473f93fb94321b782223785e21f5ed5c389f2006bf1d24c',$changes$[
 [
  "proof->>'purpose' IS DISTINCT FROM 'decision'\n        OR proof->>'writer_contract' IS DISTINCT FROM '2'",
  "kaname._authority_metadata_user_entry_matches_v1(proof,images->>'root_id',NULL,NULL,p_op) IS DISTINCT FROM true"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_protected_approve_v1(text,uuid,timestamptz,integer,integer,integer)',
         'b608cd236554d4e0768fd3b1ec6d12e35f58282ca5210851b9f72254d008ee6b',
         '21c75c9ef23c33cb1ebe3983b80f42e5ed99c757f82925481390f7686b2db912',$changes$[
 [
  "proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision'",
  "kaname._authority_metadata_user_entry_matches_v1(proof,images->>'root_id',NULL,NULL,p_op) IS DISTINCT FROM true"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_protected_complete_v1(text,uuid,timestamptz,bytea)',
         'ae2f510abbea172a8156d2ecdfe4228aad2b5cdfd3c8aae907cc3ff419b4abf9',
         '1ff54c47dd309310e3a41a8f3b4c5fb4d07aba1ca9a1045f66323410e2a527ff',$changes$[
 [
  "proof->>'writer_contract' IS DISTINCT FROM '2'\n        OR proof->>'purpose' IS DISTINCT FROM 'decision'",
  "kaname._authority_metadata_user_entry_matches_v1(proof,images->>'root_id',NULL,NULL,p_op) IS DISTINCT FROM true"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_protected_write_v1(text,uuid,timestamptz)',
         '9476b6eb07eb26c0347f4ee470ffec0295248e52e672fd6160fdb61eb17f2dfb',
         'd1113090df38bee3dd1641a6b56636bf4091d973bdd1cd6544f07734948fddd9',$changes$[
 [
  "proof->>'purpose' IS DISTINCT FROM 'decision'\n        OR proof->>'writer_contract' IS DISTINCT FROM '2'",
  "kaname._authority_metadata_user_entry_matches_v1(proof,images->>'root_id',NULL,NULL,p_op) IS DISTINCT FROM true"
 ]
]$changes$::jsonb),
        ('authority_metadata_user_apply_v1(text,uuid,timestamptz,integer,integer,integer)',
         '0edcb455fa513aeb2c08c31d65264c97c896ba77d32c66d2b97896882c5145a5',
         '34b190b6d5880080b8337bd64b2addea3eb88c214c15f6bdf3adebd3c0f4fb57',$changes$[
 [
  "proof->>'purpose' IS DISTINCT FROM 'decision'\n        OR proof->>'writer_contract' IS DISTINCT FROM '2'",
  "kaname._authority_metadata_user_entry_matches_v1(proof,images->>'root_id',NULL,NULL,p_op) IS DISTINCT FROM true"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_freshness_command_v1()',
         '4ec5d2c0c6798e3c70c7aeb58b791c26359f2e50a0c346a5d06db22f4fe20d98',
         'abe838c010506ad4b30a4e377cbe3064f7da2ffbc1e19e43802c3e1a0f08388e',$changes$[
 [
  "proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision'",
  "kaname._authority_metadata_user_entry_matches_v1(proof,uid,NULL,NULL,cmd#>>'{pending,2,id}') IS DISTINCT FROM true"
 ]
]$changes$::jsonb),
        ('authority_metadata_user_reserve_v1(text,timestamptz,bytea,text,text,text,text,text,jsonb,integer,integer,integer)',
         '06dce9b535cb7fa3b097d5d353c142547422e4671c00cd323a794d1b3b51658d',
         'b2e2132f9f52a74b23a37e31a0b79f18ae5b173235048fb306adf0de666b7e1d',$changes$[
 [
  "    image_mode:=kaname._authority_metadata_access_label_stashed_v1()#>>'{root,mode}';",
  "    IF kaname._authority_metadata_user_entry_matches_v1(kaname.authority_protocol_attestation(),\n        kaname._authority_metadata_access_label_stashed_v1()#>>'{root,root_coordinate,1}',p_actor_type,p_actor_id,p_op)\n        IS DISTINCT FROM true THEN\n        RAISE EXCEPTION 'user metadata reservation does not match the entry' USING ERRCODE='42501';\n    END IF;\n    image_mode:=kaname._authority_metadata_access_label_stashed_v1()#>>'{root,mode}';"
 ]
]$changes$::jsonb),
        ('_authority_crud_storage_v3()',
         'ab9f5589d3d25218f5805cdda91137e69fa82636e37aecb52a9c37c706008a2b',
         '177c16282efbdc1a94688707a8649415422a750b25a92adc10b0f56e41152251',$changes$[
 [
  "4ec5d2c0c6798e3c70c7aeb58b791c26359f2e50a0c346a5d06db22f4fe20d98",
  "abe838c010506ad4b30a4e377cbe3064f7da2ffbc1e19e43802c3e1a0f08388e"
 ]
]$changes$::jsonb),
        ('_authority_full_contract_storage_v3()',
         'a3d954aa5ff47ebd948ee601f6d13b55e824cf15de42b5704d353e161661310c',
         '5e2ab74038b978a61a0e26afa29ee047083b33ec25f7ba483c148e837b2e1fdd',$changes$[
 [
  "ab9f5589d3d25218f5805cdda91137e69fa82636e37aecb52a9c37c706008a2b",
  "177c16282efbdc1a94688707a8649415422a750b25a92adc10b0f56e41152251"
 ]
]$changes$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'c25fc47a377309b09882cf2f475893ea90df87bd5f17b89001fb51c6c6ac029a',
         '66513e2c45560b0276ab6cbe57234c6cb6b05c7640514380086f44d8167f324b',$changes$[
 [
  "ab9f5589d3d25218f5805cdda91137e69fa82636e37aecb52a9c37c706008a2b",
  "177c16282efbdc1a94688707a8649415422a750b25a92adc10b0f56e41152251"
 ],
 [
  "a3d954aa5ff47ebd948ee601f6d13b55e824cf15de42b5704d353e161661310c",
  "5e2ab74038b978a61a0e26afa29ee047083b33ec25f7ba483c148e837b2e1fdd"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '06550aa881cefd71cf56ec55cee70a9f4c1982cd8d8bc6ceaad86a20872ce2c9',
         'db07fd7e073d1920e37d20a4f7bf199d2f43794b54655360bba37a4eba76a4e4',$changes$[
 [
  "11e3150b360761978624fc4a8b9489206625b9c9ef209a98b9ef348393d75a62",
  "58e3b62996e9530d9e5940400c14ad6607b3da27d4d4117381b0d5264495c659"
 ],
 [
  "44c93baa24e038f4851d9ab943e1f89ba072f1e38b3438b83da86bcf507f1a56",
  "c932ad24e3997f8fa4f0252aa81831f03bd25dc122c0b339ad33031427cbfb02"
 ],
 [
  "6f74069aa41e99c6562cae6af27134b418cf4c62a388c31fad523ab0ec959b0c",
  "b1c6025919f43fc45a66ed40504fcdf4466cc58f946fd2bb69cf9b8d2822b988"
 ],
 [
  "f772c1035bdbffbaae57e10cabbd22af7cf52a5844b49282ef1cbed9f7d73586",
  "6574ff5ccf8c99d7117b6f3fe662bdfe93c26260a067ac8352e54aac2e8543bd"
 ],
 [
  "def1bd362158dd3e1e6e02656255ee630dcebc8f9647f15bffc1b2bcb3516735",
  "a6eec9328e8b5059e497f0f40aa2354e7c06d5c4033f180e55803cf1bcbb2fa7"
 ],
 [
  "675bcd6a9a8db783d5bfcc8ee4a8f8662e3d7c7099f6576cd92b15fc00c4067b",
  "0b75d7fd3564ba542c23da6fa131969a26082f22c8b69b01851f716f2d142214"
 ],
 [
  "ed62971ca486ab7aedc34a8075a9adacd70627218145816dfb5044b9ac066d80",
  "3dedf335672f0a40f473f93fb94321b782223785e21f5ed5c389f2006bf1d24c"
 ],
 [
  "b608cd236554d4e0768fd3b1ec6d12e35f58282ca5210851b9f72254d008ee6b",
  "21c75c9ef23c33cb1ebe3983b80f42e5ed99c757f82925481390f7686b2db912"
 ],
 [
  "ae2f510abbea172a8156d2ecdfe4228aad2b5cdfd3c8aae907cc3ff419b4abf9",
  "1ff54c47dd309310e3a41a8f3b4c5fb4d07aba1ca9a1045f66323410e2a527ff"
 ],
 [
  "9476b6eb07eb26c0347f4ee470ffec0295248e52e672fd6160fdb61eb17f2dfb",
  "d1113090df38bee3dd1641a6b56636bf4091d973bdd1cd6544f07734948fddd9"
 ],
 [
  "0edcb455fa513aeb2c08c31d65264c97c896ba77d32c66d2b97896882c5145a5",
  "34b190b6d5880080b8337bd64b2addea3eb88c214c15f6bdf3adebd3c0f4fb57"
 ],
 [
  "4ec5d2c0c6798e3c70c7aeb58b791c26359f2e50a0c346a5d06db22f4fe20d98",
  "abe838c010506ad4b30a4e377cbe3064f7da2ffbc1e19e43802c3e1a0f08388e"
 ],
 [
  "06dce9b535cb7fa3b097d5d353c142547422e4671c00cd323a794d1b3b51658d",
  "b2e2132f9f52a74b23a37e31a0b79f18ae5b173235048fb306adf0de666b7e1d"
 ],
 [
  "a3d954aa5ff47ebd948ee601f6d13b55e824cf15de42b5704d353e161661310c",
  "5e2ab74038b978a61a0e26afa29ee047083b33ec25f7ba483c148e837b2e1fdd"
 ],
 [
  "        ('_authority_metadata_user_enrollment_v1()'",
  "        ('_authority_metadata_user_entry_matches_v1(jsonb,text,text,text,text)','59b5f7a0d4676b99651ca9bc1f146d5cdf645d6a54e923512173c7deb8f8a0c4','plpgsql','v',false,'boolean','p_proof,p_user,p_actor_type,p_actor_id,p_op'),\n        ('_authority_metadata_user_enrollment_v1()'"
 ]
]$changes$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '99899952eacfad6e20f8f25f5c218d9832dd7a1cd15bc90c2b863a137253015b',
         '49727425d0fdd16cdacf8c6ae405ed4bec85f2b815d48f331c6b32a0a8e03760',$changes$[
 [
  "06550aa881cefd71cf56ec55cee70a9f4c1982cd8d8bc6ceaad86a20872ce2c9",
  "db07fd7e073d1920e37d20a4f7bf199d2f43794b54655360bba37a4eba76a4e4"
 ]
]$changes$::jsonb)
    ) patch(signature,previous,installed,changes) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.previous
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'user participant contract predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        rewritten:=original;
        FOR change IN SELECT value FROM jsonb_array_elements(item.changes) LOOP
            IF octet_length(rewritten)-octet_length(replace(rewritten,change->>0,''))<>octet_length(change->>0) THEN
                RAISE EXCEPTION 'user participant contract replacement is ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            rewritten:=replace(rewritten,change->>0,change->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(rewritten,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'user participant contract body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(rewritten));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'user participant installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'user participant storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$profile$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $profile$
DECLARE
    item record; change jsonb; fn regprocedure; original text; rewritten text; definition text; marker text;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '49727425d0fdd16cdacf8c6ae405ed4bec85f2b815d48f331c6b32a0a8e03760',
         '99899952eacfad6e20f8f25f5c218d9832dd7a1cd15bc90c2b863a137253015b',$changes$[
 [
  "db07fd7e073d1920e37d20a4f7bf199d2f43794b54655360bba37a4eba76a4e4",
  "06550aa881cefd71cf56ec55cee70a9f4c1982cd8d8bc6ceaad86a20872ce2c9"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         'db07fd7e073d1920e37d20a4f7bf199d2f43794b54655360bba37a4eba76a4e4',
         '06550aa881cefd71cf56ec55cee70a9f4c1982cd8d8bc6ceaad86a20872ce2c9',$changes$[
 [
  "        ('_authority_metadata_user_entry_matches_v1(jsonb,text,text,text,text)','59b5f7a0d4676b99651ca9bc1f146d5cdf645d6a54e923512173c7deb8f8a0c4','plpgsql','v',false,'boolean','p_proof,p_user,p_actor_type,p_actor_id,p_op'),\n        ('_authority_metadata_user_enrollment_v1()'",
  "        ('_authority_metadata_user_enrollment_v1()'"
 ],
 [
  "5e2ab74038b978a61a0e26afa29ee047083b33ec25f7ba483c148e837b2e1fdd",
  "a3d954aa5ff47ebd948ee601f6d13b55e824cf15de42b5704d353e161661310c"
 ],
 [
  "b2e2132f9f52a74b23a37e31a0b79f18ae5b173235048fb306adf0de666b7e1d",
  "06dce9b535cb7fa3b097d5d353c142547422e4671c00cd323a794d1b3b51658d"
 ],
 [
  "abe838c010506ad4b30a4e377cbe3064f7da2ffbc1e19e43802c3e1a0f08388e",
  "4ec5d2c0c6798e3c70c7aeb58b791c26359f2e50a0c346a5d06db22f4fe20d98"
 ],
 [
  "34b190b6d5880080b8337bd64b2addea3eb88c214c15f6bdf3adebd3c0f4fb57",
  "0edcb455fa513aeb2c08c31d65264c97c896ba77d32c66d2b97896882c5145a5"
 ],
 [
  "d1113090df38bee3dd1641a6b56636bf4091d973bdd1cd6544f07734948fddd9",
  "9476b6eb07eb26c0347f4ee470ffec0295248e52e672fd6160fdb61eb17f2dfb"
 ],
 [
  "1ff54c47dd309310e3a41a8f3b4c5fb4d07aba1ca9a1045f66323410e2a527ff",
  "ae2f510abbea172a8156d2ecdfe4228aad2b5cdfd3c8aae907cc3ff419b4abf9"
 ],
 [
  "21c75c9ef23c33cb1ebe3983b80f42e5ed99c757f82925481390f7686b2db912",
  "b608cd236554d4e0768fd3b1ec6d12e35f58282ca5210851b9f72254d008ee6b"
 ],
 [
  "3dedf335672f0a40f473f93fb94321b782223785e21f5ed5c389f2006bf1d24c",
  "ed62971ca486ab7aedc34a8075a9adacd70627218145816dfb5044b9ac066d80"
 ],
 [
  "0b75d7fd3564ba542c23da6fa131969a26082f22c8b69b01851f716f2d142214",
  "675bcd6a9a8db783d5bfcc8ee4a8f8662e3d7c7099f6576cd92b15fc00c4067b"
 ],
 [
  "a6eec9328e8b5059e497f0f40aa2354e7c06d5c4033f180e55803cf1bcbb2fa7",
  "def1bd362158dd3e1e6e02656255ee630dcebc8f9647f15bffc1b2bcb3516735"
 ],
 [
  "6574ff5ccf8c99d7117b6f3fe662bdfe93c26260a067ac8352e54aac2e8543bd",
  "f772c1035bdbffbaae57e10cabbd22af7cf52a5844b49282ef1cbed9f7d73586"
 ],
 [
  "b1c6025919f43fc45a66ed40504fcdf4466cc58f946fd2bb69cf9b8d2822b988",
  "6f74069aa41e99c6562cae6af27134b418cf4c62a388c31fad523ab0ec959b0c"
 ],
 [
  "c932ad24e3997f8fa4f0252aa81831f03bd25dc122c0b339ad33031427cbfb02",
  "44c93baa24e038f4851d9ab943e1f89ba072f1e38b3438b83da86bcf507f1a56"
 ],
 [
  "58e3b62996e9530d9e5940400c14ad6607b3da27d4d4117381b0d5264495c659",
  "11e3150b360761978624fc4a8b9489206625b9c9ef209a98b9ef348393d75a62"
 ]
]$changes$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '66513e2c45560b0276ab6cbe57234c6cb6b05c7640514380086f44d8167f324b',
         'c25fc47a377309b09882cf2f475893ea90df87bd5f17b89001fb51c6c6ac029a',$changes$[
 [
  "5e2ab74038b978a61a0e26afa29ee047083b33ec25f7ba483c148e837b2e1fdd",
  "a3d954aa5ff47ebd948ee601f6d13b55e824cf15de42b5704d353e161661310c"
 ],
 [
  "177c16282efbdc1a94688707a8649415422a750b25a92adc10b0f56e41152251",
  "ab9f5589d3d25218f5805cdda91137e69fa82636e37aecb52a9c37c706008a2b"
 ]
]$changes$::jsonb),
        ('_authority_full_contract_storage_v3()',
         '5e2ab74038b978a61a0e26afa29ee047083b33ec25f7ba483c148e837b2e1fdd',
         'a3d954aa5ff47ebd948ee601f6d13b55e824cf15de42b5704d353e161661310c',$changes$[
 [
  "177c16282efbdc1a94688707a8649415422a750b25a92adc10b0f56e41152251",
  "ab9f5589d3d25218f5805cdda91137e69fa82636e37aecb52a9c37c706008a2b"
 ]
]$changes$::jsonb),
        ('_authority_crud_storage_v3()',
         '177c16282efbdc1a94688707a8649415422a750b25a92adc10b0f56e41152251',
         'ab9f5589d3d25218f5805cdda91137e69fa82636e37aecb52a9c37c706008a2b',$changes$[
 [
  "abe838c010506ad4b30a4e377cbe3064f7da2ffbc1e19e43802c3e1a0f08388e",
  "4ec5d2c0c6798e3c70c7aeb58b791c26359f2e50a0c346a5d06db22f4fe20d98"
 ]
]$changes$::jsonb),
        ('authority_metadata_user_reserve_v1(text,timestamptz,bytea,text,text,text,text,text,jsonb,integer,integer,integer)',
         'b2e2132f9f52a74b23a37e31a0b79f18ae5b173235048fb306adf0de666b7e1d',
         '06dce9b535cb7fa3b097d5d353c142547422e4671c00cd323a794d1b3b51658d',$changes$[
 [
  "    IF kaname._authority_metadata_user_entry_matches_v1(kaname.authority_protocol_attestation(),\n        kaname._authority_metadata_access_label_stashed_v1()#>>'{root,root_coordinate,1}',p_actor_type,p_actor_id,p_op)\n        IS DISTINCT FROM true THEN\n        RAISE EXCEPTION 'user metadata reservation does not match the entry' USING ERRCODE='42501';\n    END IF;\n    image_mode:=kaname._authority_metadata_access_label_stashed_v1()#>>'{root,mode}';",
  "    image_mode:=kaname._authority_metadata_access_label_stashed_v1()#>>'{root,mode}';"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_freshness_command_v1()',
         'abe838c010506ad4b30a4e377cbe3064f7da2ffbc1e19e43802c3e1a0f08388e',
         '4ec5d2c0c6798e3c70c7aeb58b791c26359f2e50a0c346a5d06db22f4fe20d98',$changes$[
 [
  "kaname._authority_metadata_user_entry_matches_v1(proof,uid,NULL,NULL,cmd#>>'{pending,2,id}') IS DISTINCT FROM true",
  "proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision'"
 ]
]$changes$::jsonb),
        ('authority_metadata_user_apply_v1(text,uuid,timestamptz,integer,integer,integer)',
         '34b190b6d5880080b8337bd64b2addea3eb88c214c15f6bdf3adebd3c0f4fb57',
         '0edcb455fa513aeb2c08c31d65264c97c896ba77d32c66d2b97896882c5145a5',$changes$[
 [
  "kaname._authority_metadata_user_entry_matches_v1(proof,images->>'root_id',NULL,NULL,p_op) IS DISTINCT FROM true",
  "proof->>'purpose' IS DISTINCT FROM 'decision'\n        OR proof->>'writer_contract' IS DISTINCT FROM '2'"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_protected_write_v1(text,uuid,timestamptz)',
         'd1113090df38bee3dd1641a6b56636bf4091d973bdd1cd6544f07734948fddd9',
         '9476b6eb07eb26c0347f4ee470ffec0295248e52e672fd6160fdb61eb17f2dfb',$changes$[
 [
  "kaname._authority_metadata_user_entry_matches_v1(proof,images->>'root_id',NULL,NULL,p_op) IS DISTINCT FROM true",
  "proof->>'purpose' IS DISTINCT FROM 'decision'\n        OR proof->>'writer_contract' IS DISTINCT FROM '2'"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_protected_complete_v1(text,uuid,timestamptz,bytea)',
         '1ff54c47dd309310e3a41a8f3b4c5fb4d07aba1ca9a1045f66323410e2a527ff',
         'ae2f510abbea172a8156d2ecdfe4228aad2b5cdfd3c8aae907cc3ff419b4abf9',$changes$[
 [
  "kaname._authority_metadata_user_entry_matches_v1(proof,images->>'root_id',NULL,NULL,p_op) IS DISTINCT FROM true",
  "proof->>'writer_contract' IS DISTINCT FROM '2'\n        OR proof->>'purpose' IS DISTINCT FROM 'decision'"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_protected_approve_v1(text,uuid,timestamptz,integer,integer,integer)',
         '21c75c9ef23c33cb1ebe3983b80f42e5ed99c757f82925481390f7686b2db912',
         'b608cd236554d4e0768fd3b1ec6d12e35f58282ca5210851b9f72254d008ee6b',$changes$[
 [
  "kaname._authority_metadata_user_entry_matches_v1(proof,images->>'root_id',NULL,NULL,p_op) IS DISTINCT FROM true",
  "proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision'"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_ordinary_write_v1(text,uuid,timestamptz)',
         '3dedf335672f0a40f473f93fb94321b782223785e21f5ed5c389f2006bf1d24c',
         'ed62971ca486ab7aedc34a8075a9adacd70627218145816dfb5044b9ac066d80',$changes$[
 [
  "kaname._authority_metadata_user_entry_matches_v1(proof,images->>'root_id',NULL,NULL,p_op) IS DISTINCT FROM true",
  "proof->>'purpose' IS DISTINCT FROM 'decision'\n        OR proof->>'writer_contract' IS DISTINCT FROM '2'"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_ordinary_complete_v1(text,uuid,timestamptz,bytea)',
         '0b75d7fd3564ba542c23da6fa131969a26082f22c8b69b01851f716f2d142214',
         '675bcd6a9a8db783d5bfcc8ee4a8f8662e3d7c7099f6576cd92b15fc00c4067b',$changes$[
 [
  "kaname._authority_metadata_user_entry_matches_v1(proof,images->>'root_id',NULL,NULL,p_op) IS DISTINCT FROM true",
  "proof->>'writer_contract' IS DISTINCT FROM '2'\n        OR proof->>'purpose' IS DISTINCT FROM 'decision'"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_noop_complete_v1(text,uuid,timestamptz,bytea)',
         'a6eec9328e8b5059e497f0f40aa2354e7c06d5c4033f180e55803cf1bcbb2fa7',
         'def1bd362158dd3e1e6e02656255ee630dcebc8f9647f15bffc1b2bcb3516735',$changes$[
 [
  "kaname._authority_metadata_user_entry_matches_v1(proof,images->>'root_id',NULL,NULL,p_op) IS DISTINCT FROM true",
  "proof->>'writer_contract' IS DISTINCT FROM '2'\n        OR proof->>'purpose' IS DISTINCT FROM 'decision'"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_held_replay_v1(integer,integer,integer)',
         '6574ff5ccf8c99d7117b6f3fe662bdfe93c26260a067ac8352e54aac2e8543bd',
         'f772c1035bdbffbaae57e10cabbd22af7cf52a5844b49282ef1cbed9f7d73586',$changes$[
 [
  "kaname._authority_metadata_user_entry_matches_v1(proof,root_id,NULL,NULL,NULL) IS DISTINCT FROM true",
  "proof->>'purpose' IS DISTINCT FROM 'decision'\n    OR proof->>'writer_contract' IS DISTINCT FROM '2'"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_target_hold_v1(text,text,integer,integer)',
         'b1c6025919f43fc45a66ed40504fcdf4466cc58f946fd2bb69cf9b8d2822b988',
         '6f74069aa41e99c6562cae6af27134b418cf4c62a388c31fad523ab0ec959b0c',$changes$[
 [
  "kaname._authority_metadata_user_entry_matches_v1(proof,uid,p_actor_type,p_actor_id,NULL) IS DISTINCT FROM true",
  "proof->>'writer_contract' IS DISTINCT FROM '2'\n        OR proof->>'purpose' IS DISTINCT FROM 'decision'"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_target_v1(text,text,text,jsonb,jsonb,text,text,integer,integer)',
         'c932ad24e3997f8fa4f0252aa81831f03bd25dc122c0b339ad33031427cbfb02',
         '44c93baa24e038f4851d9ab943e1f89ba072f1e38b3438b83da86bcf507f1a56',$changes$[
 [
  "kaname._authority_metadata_user_entry_matches_v1(proof,p_id,p_actor_type,p_actor_id,NULL) IS DISTINCT FROM true",
  "proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision'"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_enrollment_v1()',
         '58e3b62996e9530d9e5940400c14ad6607b3da27d4d4117381b0d5264495c659',
         '11e3150b360761978624fc4a8b9489206625b9c9ef209a98b9ef348393d75a62',$changes$[
 [
  "kaname._authority_metadata_user_entry_matches_v1(proof,NULL,NULL,NULL,NULL) IS DISTINCT FROM true",
  "proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'writer_contract' IS DISTINCT FROM '2'"
 ]
]$changes$::jsonb)
    ) patch(signature,previous,installed,changes) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.previous
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'user participant contract predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        rewritten:=original;
        FOR change IN SELECT value FROM jsonb_array_elements(item.changes) LOOP
            IF octet_length(rewritten)-octet_length(replace(rewritten,change->>0,''))<>octet_length(change->>0) THEN
                RAISE EXCEPTION 'user participant contract replacement is ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            rewritten:=replace(rewritten,change->>0,change->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(rewritten,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'user participant contract body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(rewritten));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'user participant installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'user participant storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$profile$;
-- +goose StatementEnd

DROP FUNCTION kaname.authority_user_gen1_metadata_install_v1(regrole,regrole,boolean);
DROP FUNCTION kaname.authority_user_gen1_metadata_enter_v1(text,text,text,text,text,text,text,jsonb,oid,text);
DROP FUNCTION kaname.authority_user_gen1_metadata_ready_v1(oid,text,text,text,text);
DROP FUNCTION kaname._authority_metadata_user_entry_matches_v1(jsonb,text,text,text,text);
