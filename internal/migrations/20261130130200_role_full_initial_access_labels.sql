-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- The enrolled FULL body consumes the signed root slot after the role's
-- method, rule and effective Grant checks. Both the image and the Apply
-- receipt belonged to this attempt before the final decision clock.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_role_own_label_full_insert_v1(p_program jsonb,p_budget jsonb)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $insert$
DECLARE
    proof jsonb;
    command jsonb:=p_program->'frozen';
    at_time timestamptz:=(p_program->>'decision_at')::timestamptz;
    expected jsonb;
    actual jsonb;
    r kaname.roles;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    proof:=kaname.authority_protocol_attestation();
    IF (proof->>'kind',proof->>'purpose',proof->>'writer_contract',proof->>'mode',proof->>'consumer_finalized')
       IS DISTINCT FROM ('role','decision','2','global','true')
       OR kaname._authority_role_actor_login_current_v1()->>'invoker_oid' IS DISTINCT FROM proof->>'invoker_oid'
       OR p_program->>'family' IS DISTINCT FROM 'role' OR p_program->>'nonce' IS DISTINCT FROM proof->>'nonce'
       OR at_time IS NULL OR at_time IS DISTINCT FROM (proof->>'decision_at')::timestamptz
       OR NOT coalesce(at_time>(p_program->>'staged_decision_at')::timestamptz,false)
       OR command->>'kind' IS DISTINCT FROM 'role.mutation' OR command->'create' IS DISTINCT FROM 'true'::jsonb
       OR command ? 'selector_move' OR command ? 'own_label_insert'
       OR (command->>'mode'='access_label_transition' AND NOT command ? 'access_label_method_authorized')
       OR NOT has_table_privilege((proof->>'invoker_oid')::oid,'kaname.roles','INSERT') THEN
        RAISE EXCEPTION 'protected role insert requires its submitted FULL program' USING ERRCODE='42501';
    END IF;
    SELECT e.origin->'new' INTO expected FROM ONLY pg_temp.kaname_authority_sequence_effects e
      WHERE e.ordinal=1 AND e.nonce=(proof->>'nonce')::uuid AND e.selected
        AND NOT (e.registered OR e.claimed OR e.consumed)
        AND e.table_name='resource_journal' AND e.origin->>'table'='roles' AND e.origin->>'operation'='INSERT'
        AND e.origin->'old'='null'::jsonb;
    IF jsonb_typeof(expected) IS DISTINCT FROM 'object' OR expected->'id' IS DISTINCT FROM command->'id'
       OR expected->'access_labels' IS DISTINCT FROM command#>'{request,role,access_labels}'
       OR expected->'access_labels'='{}'::jsonb THEN
        RAISE EXCEPTION 'protected FULL role insert differs from the root slot' USING ERRCODE='42501';
    END IF;
    IF jsonb_typeof(p_budget) IS DISTINCT FROM 'object' OR p_budget-ARRAY['rows','reads']<>'{}'::jsonb
       OR jsonb_typeof(p_budget->'rows') IS DISTINCT FROM 'number'
       OR jsonb_typeof(p_budget->'reads') IS DISTINCT FROM 'number' THEN
        RAISE EXCEPTION 'role access label final budget required' USING ERRCODE='54000';
    END IF;
    PERFORM kaname._authority_role_own_access_label_require_v1(command->'own_label_receipt',command->'own_label_actor',
        NULL,expected,at_time,(p_budget->>'rows')::integer,(p_budget->>'reads')::integer);
    UPDATE ONLY pg_temp.kaname_authority_sequence_program s
      SET frozen=s.frozen||jsonb_build_object('own_label_insert',expected-'is_system')
      WHERE s.singleton AND s.nonce=(proof->>'nonce')::uuid AND s.frozen=command;
    IF NOT FOUND THEN RAISE EXCEPTION 'protected FULL role root program changed' USING ERRCODE='40001'; END IF;
    r:=jsonb_populate_record(NULL::kaname.roles,expected);
    INSERT INTO kaname.roles AS t(id,account_id,project_id,name,description,permissions,rules,created_at,updated_at,labels,access_labels)
      VALUES(r.id,r.account_id,r.project_id,r.name,r.description,r.permissions,r.rules,r.created_at,r.updated_at,r.labels,r.access_labels)
      RETURNING to_jsonb(t) INTO STRICT actual;
    IF actual IS DISTINCT FROM expected THEN
        RAISE EXCEPTION 'protected FULL role INSERT differs from held NEW' USING ERRCODE='40001';
    END IF;
END;
$insert$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $private$
DECLARE
    fn regprocedure:='kaname._authority_role_own_label_full_insert_v1(jsonb,jsonb)'::regprocedure;
    grantee record;
BEGIN
    FOR grantee IN SELECT a.grantee,r.rolname FROM pg_catalog.pg_proc p
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
        LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
        WHERE p.oid=fn AND a.grantee<>p.proowner
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
            CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
    END LOOP;
END;
$private$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $role_storage$
DECLARE item record; fn regprocedure; original text; body text; definition text; marker text; pair jsonb;
BEGIN
    IF kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true
       OR kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'role access label predecessor storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('_authority_role_move_sequence_prepare_v1(jsonb,jsonb,jsonb,integer,integer)','f0973c70d07bbd6c512136f3bc6876d0bd7543a16aed3db0d46f236fa581db91','a4d238dc453c8691c8202b1cee98c4e4d69b93c9b930b1c62ba9065f96087905',$edits$[
 [
  " access_label_authority_input jsonb;access_label_authority jsonb;",
  " access_label_authority_input jsonb;access_label_authority jsonb;\n own_label_actor jsonb;own_label_receipt jsonb;"
 ],
 [
  "OR proposed-ARRAY['id','account_id','project_id','name','description','rules','permissions','labels']<>'{}'",
  "OR proposed-ARRAY['id','account_id','project_id','name','description','rules','permissions','labels','access_labels']<>'{}'\n OR (proposed ? 'access_labels' AND (NOT creation OR proposed->'access_labels'='{}'::jsonb\n     OR kaname.access_labels_valid_v1(proposed->'access_labels') IS DISTINCT FROM true))"
 ],
 [
  "'access_labels','{}'::jsonb,'created_at',root_stamp",
  "'access_labels',coalesce(proposed->'access_labels','{}'::jsonb),'created_at',root_stamp"
 ],
 [
  " cost:=kaname._authority_sequence_reserve_v3('role',maximum,p_reads-reads);",
  " IF creation AND new_role->'access_labels'<>'{}'::jsonb THEN\n  IF proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'mode' IS DISTINCT FROM 'global'\n   OR kaname._authority_role_actor_login_current_v1()->>'invoker_oid' IS DISTINCT FROM proof->>'invoker_oid' THEN\n   RAISE EXCEPTION 'protected Role.Create requires the enrolled FULL writer' USING ERRCODE='42501';END IF;\n  -- The protected INSERT waits on the role ID and unique name before opening\n  -- the final clock. The row itself remains absent while Grant is decided.\n  BEGIN\n   LOCK TABLE ONLY kaname.roles IN SHARE ROW EXCLUSIVE MODE NOWAIT;\n  EXCEPTION WHEN lock_not_available THEN\n   RAISE EXCEPTION 'protected Role.Create root is busy' USING ERRCODE='40001';\n  END;\n  own_label_actor:=access_label_authority_input->'actor';\n  BEGIN\n   own_label_receipt:=kaname._authority_role_own_access_label_hold_v1(own_label_actor,old_role,new_role,p_rows-scanned,p_reads-reads);\n   scanned:=scanned+(own_label_receipt->>'rows')::integer;\n   reads:=reads+(own_label_receipt->>'reads')::integer;\n  EXCEPTION WHEN insufficient_privilege THEN\n   own_label_receipt:=NULL;\n  END;\n  access_label_frozen:=access_label_frozen||jsonb_build_object('own_label_receipt',own_label_receipt,'own_label_actor',own_label_actor);\n END IF;\n cost:=kaname._authority_sequence_reserve_v3('role',maximum,p_reads-reads);"
 ]
]$edits$::jsonb),
        ('authority_role_sequence_stamp_v3(jsonb)','8ea1d2e5e9216e08e479cccb484722d3e78e121cdeda01c030062a99cdee4338','59e3f994e1253eb38256c201097cb2f71b213adaa2f9d7f4de98d786e2f89c2b',$edits$[
 [
  "DECLARE program jsonb;",
  "DECLARE program jsonb;apply_budget jsonb:=p_input->'_apply_budget';"
 ],
 [
  " program:=kaname._authority_sequence_store_v3();",
  " p_input:=p_input-'_apply_budget';\n program:=kaname._authority_sequence_store_v3();"
 ],
 [
  " RETURN (program#>>'{frozen,stamp}')::timestamptz;",
  " IF p_input#>'{role,access_labels}' IS NOT NULL THEN\n  PERFORM kaname._authority_role_own_label_full_insert_v1(program,apply_budget);\n ELSIF apply_budget IS NOT NULL THEN\n  RAISE EXCEPTION 'unexpected role access label final budget' USING ERRCODE='42501';END IF;\n RETURN (program#>>'{frozen,stamp}')::timestamptz;"
 ]
]$edits$::jsonb),
        ('_authority_role_own_label_insert_origin_v1()','95fb6f533b16e0dcbbbdb62420f9d267dccd573919695690cc1c6fb918401e74','cdc5285eaa90449ac49d8f1ccb9e575f54565b748d17bd50519cedf030ee9c9c',$edits$[
 [
  "DECLARE proof jsonb; program jsonb; command jsonb; expected jsonb;",
  "DECLARE proof jsonb; program jsonb; command jsonb; expected jsonb; gen1 boolean;"
 ],
 [
  "    IF proof->>'kind' IS DISTINCT FROM 'role' OR proof->>'purpose' IS DISTINCT FROM 'participant'\n       OR proof->>'writer_contract' IS DISTINCT FROM '1' OR proof->>'mode' IS DISTINCT FROM 'global'",
  "    gen1:=proof->>'writer_contract'='1';\n    IF proof->>'kind' IS DISTINCT FROM 'role' OR proof->>'mode' IS DISTINCT FROM 'global'\n       OR coalesce(proof->>'writer_contract','') NOT IN ('1','2')\n       OR proof->>'purpose' IS DISTINCT FROM (CASE WHEN gen1 THEN 'participant' ELSE 'decision' END)"
 ],
 [
  "       OR command->>'kind' IS DISTINCT FROM 'role.gen1.mutation' OR command->>'mode' IS DISTINCT FROM 'role.gen1.executing'",
  "       OR command->>'kind' IS DISTINCT FROM (CASE WHEN gen1 THEN 'role.gen1.mutation' ELSE 'role.mutation' END)\n       OR (gen1 AND command->>'mode' IS DISTINCT FROM 'role.gen1.executing')"
 ],
 [
  "        AND s.frozen_mode='role.gen1.executing';",
  "        AND (NOT gen1 OR s.frozen_mode='role.gen1.executing');"
 ]
]$edits$::jsonb),
        ('authority_access_label_storage_valid_v1()','8353f03824baed9dd7ac5867ba40dae24c54a77347ed1c84ee38ca8bb9eac1d3','d391a861cd673c4f142430bc473f08213d038fc1c5109db49a36f34bbc73dc58',$edits$[
 [
  " ('_authority_role_own_label_insert_origin_v1()','95fb6f533b16e0dcbbbdb62420f9d267dccd573919695690cc1c6fb918401e74',false,'v')",
  " ('_authority_role_own_label_insert_origin_v1()','cdc5285eaa90449ac49d8f1ccb9e575f54565b748d17bd50519cedf030ee9c9c',false,'v'),\n ('_authority_role_own_label_full_insert_v1(jsonb,jsonb)','bbb788d1dec1fd305e037b8708ac315f655e2836002bd5222b2485c7d9a8820e',false,'v')"
 ]
]$edits$::jsonb),
        ('_authority_crud_storage_v3()','6127dcc815a52b03a543b264229e19c5396b042f78d2775b803e3bd1b949e8ea','c0a35d01934c84d14dd46e3e9d861b25e2b72ba6c9579c0d0523ad6e448fa638',
         $cascade_edits$[
 [
  "f0973c70d07bbd6c512136f3bc6876d0bd7543a16aed3db0d46f236fa581db91",
  "a4d238dc453c8691c8202b1cee98c4e4d69b93c9b930b1c62ba9065f96087905"
 ],
 [
  "8ea1d2e5e9216e08e479cccb484722d3e78e121cdeda01c030062a99cdee4338",
  "59e3f994e1253eb38256c201097cb2f71b213adaa2f9d7f4de98d786e2f89c2b"
 ]
]$cascade_edits$::jsonb),
        ('_authority_full_contract_storage_v3()','44605ed7cfb653993fa26b9a6a84ee3cf6ba6856dfc63a0b75583285b7c215ce','3c280c014bb8b55b14b834108ca4c2b76795e142c85c7633d594a751b959053a',
         $cascade_edits$[
 [
  "6127dcc815a52b03a543b264229e19c5396b042f78d2775b803e3bd1b949e8ea",
  "c0a35d01934c84d14dd46e3e9d861b25e2b72ba6c9579c0d0523ad6e448fa638"
 ]
]$cascade_edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','a077b1ef1ba30a2cfc4e8cb7c5a9a9cd3b25fc9052fc6fbeff3ce4223df484cc','72e7972b3b02131f358611bfedd9e99021d980a9548c479c7b3dca51f4e9fe88',
         $cascade_edits$[
 [
  "8353f03824baed9dd7ac5867ba40dae24c54a77347ed1c84ee38ca8bb9eac1d3",
  "d391a861cd673c4f142430bc473f08213d038fc1c5109db49a36f34bbc73dc58"
 ],
 [
  "6127dcc815a52b03a543b264229e19c5396b042f78d2775b803e3bd1b949e8ea",
  "c0a35d01934c84d14dd46e3e9d861b25e2b72ba6c9579c0d0523ad6e448fa638"
 ],
 [
  "44605ed7cfb653993fa26b9a6a84ee3cf6ba6856dfc63a0b75583285b7c215ce",
  "3c280c014bb8b55b14b834108ca4c2b76795e142c85c7633d594a751b959053a"
 ]
]$cascade_edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','94a4fc65b5d6a3b302f96f7afc8e645d44a3e19fbabcfb6295f6feaeb64e4018','9cfed95372d11395c9f87942693fa4b257c6135b012139346c26430384454807',
         $cascade_edits$[
 [
  "8353f03824baed9dd7ac5867ba40dae24c54a77347ed1c84ee38ca8bb9eac1d3",
  "d391a861cd673c4f142430bc473f08213d038fc1c5109db49a36f34bbc73dc58"
 ],
 [
  "44605ed7cfb653993fa26b9a6a84ee3cf6ba6856dfc63a0b75583285b7c215ce",
  "3c280c014bb8b55b14b834108ca4c2b76795e142c85c7633d594a751b959053a"
 ]
]$cascade_edits$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','6dc965b26a043d7af433e25c64e46a6d7722abfc7eac8473b8ad4eb7efd96e82','3ac531401387132437ca07ffb14fdd57c6c511ef79aaf44a63b55d4916c80680',
         $cascade_edits$[
 [
  "94a4fc65b5d6a3b302f96f7afc8e645d44a3e19fbabcfb6295f6feaeb64e4018",
  "9cfed95372d11395c9f87942693fa4b257c6135b012139346c26430384454807"
 ]
]$cascade_edits$::jsonb)
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'role access label predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR pair IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,pair->>0,''))<>octet_length(pair->>0) THEN
                RAISE EXCEPTION 'role access label replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,pair->>0,pair->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'role access label body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
           IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'role access label installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true
       OR kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'role access label installed storage differs' USING ERRCODE='55000';
    END IF;
END;
$role_storage$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $role_storage$
DECLARE item record; fn regprocedure; original text; body text; definition text; marker text; pair jsonb;
BEGIN
    IF kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true
       OR kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'role access label predecessor storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','3ac531401387132437ca07ffb14fdd57c6c511ef79aaf44a63b55d4916c80680','6dc965b26a043d7af433e25c64e46a6d7722abfc7eac8473b8ad4eb7efd96e82',
         $cascade_edits$[
 [
  "9cfed95372d11395c9f87942693fa4b257c6135b012139346c26430384454807",
  "94a4fc65b5d6a3b302f96f7afc8e645d44a3e19fbabcfb6295f6feaeb64e4018"
 ]
]$cascade_edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','9cfed95372d11395c9f87942693fa4b257c6135b012139346c26430384454807','94a4fc65b5d6a3b302f96f7afc8e645d44a3e19fbabcfb6295f6feaeb64e4018',
         $cascade_edits$[
 [
  "3c280c014bb8b55b14b834108ca4c2b76795e142c85c7633d594a751b959053a",
  "44605ed7cfb653993fa26b9a6a84ee3cf6ba6856dfc63a0b75583285b7c215ce"
 ],
 [
  "d391a861cd673c4f142430bc473f08213d038fc1c5109db49a36f34bbc73dc58",
  "8353f03824baed9dd7ac5867ba40dae24c54a77347ed1c84ee38ca8bb9eac1d3"
 ]
]$cascade_edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','72e7972b3b02131f358611bfedd9e99021d980a9548c479c7b3dca51f4e9fe88','a077b1ef1ba30a2cfc4e8cb7c5a9a9cd3b25fc9052fc6fbeff3ce4223df484cc',
         $cascade_edits$[
 [
  "3c280c014bb8b55b14b834108ca4c2b76795e142c85c7633d594a751b959053a",
  "44605ed7cfb653993fa26b9a6a84ee3cf6ba6856dfc63a0b75583285b7c215ce"
 ],
 [
  "c0a35d01934c84d14dd46e3e9d861b25e2b72ba6c9579c0d0523ad6e448fa638",
  "6127dcc815a52b03a543b264229e19c5396b042f78d2775b803e3bd1b949e8ea"
 ],
 [
  "d391a861cd673c4f142430bc473f08213d038fc1c5109db49a36f34bbc73dc58",
  "8353f03824baed9dd7ac5867ba40dae24c54a77347ed1c84ee38ca8bb9eac1d3"
 ]
]$cascade_edits$::jsonb),
        ('_authority_full_contract_storage_v3()','3c280c014bb8b55b14b834108ca4c2b76795e142c85c7633d594a751b959053a','44605ed7cfb653993fa26b9a6a84ee3cf6ba6856dfc63a0b75583285b7c215ce',
         $cascade_edits$[
 [
  "c0a35d01934c84d14dd46e3e9d861b25e2b72ba6c9579c0d0523ad6e448fa638",
  "6127dcc815a52b03a543b264229e19c5396b042f78d2775b803e3bd1b949e8ea"
 ]
]$cascade_edits$::jsonb),
        ('_authority_crud_storage_v3()','c0a35d01934c84d14dd46e3e9d861b25e2b72ba6c9579c0d0523ad6e448fa638','6127dcc815a52b03a543b264229e19c5396b042f78d2775b803e3bd1b949e8ea',
         $cascade_edits$[
 [
  "59e3f994e1253eb38256c201097cb2f71b213adaa2f9d7f4de98d786e2f89c2b",
  "8ea1d2e5e9216e08e479cccb484722d3e78e121cdeda01c030062a99cdee4338"
 ],
 [
  "a4d238dc453c8691c8202b1cee98c4e4d69b93c9b930b1c62ba9065f96087905",
  "f0973c70d07bbd6c512136f3bc6876d0bd7543a16aed3db0d46f236fa581db91"
 ]
]$cascade_edits$::jsonb),
        ('authority_access_label_storage_valid_v1()','d391a861cd673c4f142430bc473f08213d038fc1c5109db49a36f34bbc73dc58','8353f03824baed9dd7ac5867ba40dae24c54a77347ed1c84ee38ca8bb9eac1d3',$edits$[
 [
  " ('_authority_role_own_label_insert_origin_v1()','cdc5285eaa90449ac49d8f1ccb9e575f54565b748d17bd50519cedf030ee9c9c',false,'v'),\n ('_authority_role_own_label_full_insert_v1(jsonb,jsonb)','bbb788d1dec1fd305e037b8708ac315f655e2836002bd5222b2485c7d9a8820e',false,'v')",
  " ('_authority_role_own_label_insert_origin_v1()','95fb6f533b16e0dcbbbdb62420f9d267dccd573919695690cc1c6fb918401e74',false,'v')"
 ]
]$edits$::jsonb),
        ('_authority_role_own_label_insert_origin_v1()','cdc5285eaa90449ac49d8f1ccb9e575f54565b748d17bd50519cedf030ee9c9c','95fb6f533b16e0dcbbbdb62420f9d267dccd573919695690cc1c6fb918401e74',$edits$[
 [
  "        AND (NOT gen1 OR s.frozen_mode='role.gen1.executing');",
  "        AND s.frozen_mode='role.gen1.executing';"
 ],
 [
  "       OR command->>'kind' IS DISTINCT FROM (CASE WHEN gen1 THEN 'role.gen1.mutation' ELSE 'role.mutation' END)\n       OR (gen1 AND command->>'mode' IS DISTINCT FROM 'role.gen1.executing')",
  "       OR command->>'kind' IS DISTINCT FROM 'role.gen1.mutation' OR command->>'mode' IS DISTINCT FROM 'role.gen1.executing'"
 ],
 [
  "    gen1:=proof->>'writer_contract'='1';\n    IF proof->>'kind' IS DISTINCT FROM 'role' OR proof->>'mode' IS DISTINCT FROM 'global'\n       OR coalesce(proof->>'writer_contract','') NOT IN ('1','2')\n       OR proof->>'purpose' IS DISTINCT FROM (CASE WHEN gen1 THEN 'participant' ELSE 'decision' END)",
  "    IF proof->>'kind' IS DISTINCT FROM 'role' OR proof->>'purpose' IS DISTINCT FROM 'participant'\n       OR proof->>'writer_contract' IS DISTINCT FROM '1' OR proof->>'mode' IS DISTINCT FROM 'global'"
 ],
 [
  "DECLARE proof jsonb; program jsonb; command jsonb; expected jsonb; gen1 boolean;",
  "DECLARE proof jsonb; program jsonb; command jsonb; expected jsonb;"
 ]
]$edits$::jsonb),
        ('authority_role_sequence_stamp_v3(jsonb)','59e3f994e1253eb38256c201097cb2f71b213adaa2f9d7f4de98d786e2f89c2b','8ea1d2e5e9216e08e479cccb484722d3e78e121cdeda01c030062a99cdee4338',$edits$[
 [
  " IF p_input#>'{role,access_labels}' IS NOT NULL THEN\n  PERFORM kaname._authority_role_own_label_full_insert_v1(program,apply_budget);\n ELSIF apply_budget IS NOT NULL THEN\n  RAISE EXCEPTION 'unexpected role access label final budget' USING ERRCODE='42501';END IF;\n RETURN (program#>>'{frozen,stamp}')::timestamptz;",
  " RETURN (program#>>'{frozen,stamp}')::timestamptz;"
 ],
 [
  " p_input:=p_input-'_apply_budget';\n program:=kaname._authority_sequence_store_v3();",
  " program:=kaname._authority_sequence_store_v3();"
 ],
 [
  "DECLARE program jsonb;apply_budget jsonb:=p_input->'_apply_budget';",
  "DECLARE program jsonb;"
 ]
]$edits$::jsonb),
        ('_authority_role_move_sequence_prepare_v1(jsonb,jsonb,jsonb,integer,integer)','a4d238dc453c8691c8202b1cee98c4e4d69b93c9b930b1c62ba9065f96087905','f0973c70d07bbd6c512136f3bc6876d0bd7543a16aed3db0d46f236fa581db91',$edits$[
 [
  " IF creation AND new_role->'access_labels'<>'{}'::jsonb THEN\n  IF proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'mode' IS DISTINCT FROM 'global'\n   OR kaname._authority_role_actor_login_current_v1()->>'invoker_oid' IS DISTINCT FROM proof->>'invoker_oid' THEN\n   RAISE EXCEPTION 'protected Role.Create requires the enrolled FULL writer' USING ERRCODE='42501';END IF;\n  -- The protected INSERT waits on the role ID and unique name before opening\n  -- the final clock. The row itself remains absent while Grant is decided.\n  BEGIN\n   LOCK TABLE ONLY kaname.roles IN SHARE ROW EXCLUSIVE MODE NOWAIT;\n  EXCEPTION WHEN lock_not_available THEN\n   RAISE EXCEPTION 'protected Role.Create root is busy' USING ERRCODE='40001';\n  END;\n  own_label_actor:=access_label_authority_input->'actor';\n  BEGIN\n   own_label_receipt:=kaname._authority_role_own_access_label_hold_v1(own_label_actor,old_role,new_role,p_rows-scanned,p_reads-reads);\n   scanned:=scanned+(own_label_receipt->>'rows')::integer;\n   reads:=reads+(own_label_receipt->>'reads')::integer;\n  EXCEPTION WHEN insufficient_privilege THEN\n   own_label_receipt:=NULL;\n  END;\n  access_label_frozen:=access_label_frozen||jsonb_build_object('own_label_receipt',own_label_receipt,'own_label_actor',own_label_actor);\n END IF;\n cost:=kaname._authority_sequence_reserve_v3('role',maximum,p_reads-reads);",
  " cost:=kaname._authority_sequence_reserve_v3('role',maximum,p_reads-reads);"
 ],
 [
  "'access_labels',coalesce(proposed->'access_labels','{}'::jsonb),'created_at',root_stamp",
  "'access_labels','{}'::jsonb,'created_at',root_stamp"
 ],
 [
  "OR proposed-ARRAY['id','account_id','project_id','name','description','rules','permissions','labels','access_labels']<>'{}'\n OR (proposed ? 'access_labels' AND (NOT creation OR proposed->'access_labels'='{}'::jsonb\n     OR kaname.access_labels_valid_v1(proposed->'access_labels') IS DISTINCT FROM true))",
  "OR proposed-ARRAY['id','account_id','project_id','name','description','rules','permissions','labels']<>'{}'"
 ],
 [
  " access_label_authority_input jsonb;access_label_authority jsonb;\n own_label_actor jsonb;own_label_receipt jsonb;",
  " access_label_authority_input jsonb;access_label_authority jsonb;"
 ]
]$edits$::jsonb)
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'role access label predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR pair IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,pair->>0,''))<>octet_length(pair->>0) THEN
                RAISE EXCEPTION 'role access label replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,pair->>0,pair->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'role access label body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
           IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'role access label installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true
       OR kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'role access label installed storage differs' USING ERRCODE='55000';
    END IF;
END;
$role_storage$;
-- +goose StatementEnd

DROP FUNCTION kaname._authority_role_own_label_full_insert_v1(jsonb,jsonb);
