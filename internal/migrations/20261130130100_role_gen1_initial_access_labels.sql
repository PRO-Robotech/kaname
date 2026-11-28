-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- Only the exact image of a finalized enrolled Role.Create can consume a
-- protected insert. The approved image is private and used once by its trigger.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_role_own_label_insert_origin_v1() RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $origin$
DECLARE proof jsonb; program jsonb; command jsonb; expected jsonb;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    proof:=kaname.authority_protocol_attestation();
    program:=kaname._authority_sequence_store_v3();
    command:=program->'frozen';
    expected:=command->'own_label_insert';
    IF proof->>'kind' IS DISTINCT FROM 'role' OR proof->>'purpose' IS DISTINCT FROM 'participant'
       OR proof->>'writer_contract' IS DISTINCT FROM '1' OR proof->>'mode' IS DISTINCT FROM 'global'
       OR proof->>'consumer_profile' IS DISTINCT FROM 'full' OR proof->>'consumer_finalized' IS DISTINCT FROM 'true'
       OR proof->>'invoker_oid' IS DISTINCT FROM session_user::regrole::oid::text
       OR kaname._authority_role_actor_login_current_v1() IS NULL
       OR program->>'family' IS DISTINCT FROM 'role' OR program->>'nonce' IS DISTINCT FROM proof->>'nonce'
       OR program->>'decision_at' IS NULL OR program->>'decision_at' IS DISTINCT FROM proof->>'decision_at'
       OR jsonb_typeof(program->'selected') IS DISTINCT FROM 'array'
       OR command->>'kind' IS DISTINCT FROM 'role.gen1.mutation' OR command->>'mode' IS DISTINCT FROM 'role.gen1.executing'
       OR command#>'{request,create}' IS DISTINCT FROM 'true'::jsonb
       OR jsonb_typeof(expected) IS DISTINCT FROM 'object' OR expected->'id' IS DISTINCT FROM command->'id'
       OR expected->'access_labels' IS DISTINCT FROM command#>'{own_label_receipt,new_labels}'
       OR expected->'access_labels' IS DISTINCT FROM command#>'{request,role,access_labels}'
       OR expected->'access_labels'='{}'::jsonb THEN
        RAISE EXCEPTION 'protected role insert requires its held command' USING ERRCODE='42501';
    END IF;
    UPDATE ONLY pg_temp.kaname_authority_sequence_program s SET frozen=s.frozen-'own_label_insert'
      WHERE s.singleton AND s.nonce=(proof->>'nonce')::uuid AND s.frozen=command
        AND s.frozen_mode='role.gen1.executing';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'protected role insert receipt already consumed' USING ERRCODE='42501';
    END IF;
    RETURN expected;
END;
$origin$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $private$
DECLARE
    fn regprocedure:='kaname._authority_role_own_label_insert_origin_v1()'::regprocedure;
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
        ('_authority_role_gen1_refs_v1(jsonb,jsonb)','d9c81f7931cf866e617038c8f62dc2723b4fc92065efe8d25664e5a675481f81','985d092d29f53535fe3d9e2fb338f104373a93223de1c469a41e3c7599496592',$edits$[
 [
  "OR jsonb_typeof(r) IS DISTINCT FROM 'object' OR NOT r ?& role_keys OR r-role_keys<>'{}'",
  "OR jsonb_typeof(r) IS DISTINCT FROM 'object' OR NOT r ?& role_keys\n      OR r-(role_keys||ARRAY['access_labels'])<>'{}'\n      OR (r ? 'access_labels' AND (p_request->'create' IS DISTINCT FROM 'true'::jsonb\n          OR kaname.access_labels_valid_v1(r->'access_labels') IS DISTINCT FROM true\n          OR r->'access_labels'='{}'::jsonb))"
 ]
]$edits$::jsonb),
        ('_authority_role_gen1_row_image_v1(jsonb,jsonb,timestamptz)','85cd12e6db7c8fdf5a905a29ab3a3087a095270bb419183add29fe9a80645e75','a26b59afef7d690bfcc0064cd4ba47f561cddb3e0b7398246fb13f28a293325a',$edits$[
 [
  "'access_labels','{}'::jsonb,",
  "'access_labels',coalesce(r->'access_labels','{}'::jsonb),"
 ]
]$edits$::jsonb),
        ('_authority_role_gen1_effects_v1(jsonb,jsonb,oid,text,text,integer,integer)','e10efe8633631a4b479d0817f55d07b59f6766609e2708bf7731e2e92979f6fe','654a918f01ceea4dd2068d9f40eade1d08035e12c91f0ca6d92e3d0cce64fa6d',$edits$[
 [
  " role_outputs jsonb; role_projection jsonb;",
  " role_outputs jsonb; role_projection jsonb; own_label_receipt jsonb;"
 ],
 [
  "proposed-ARRAY['id','account_id','project_id','name','description','rules','permissions','labels']<>'{}'",
  "proposed-ARRAY['id','account_id','project_id','name','description','rules','permissions','labels','access_labels']<>'{}'"
 ],
 [
  "'access_labels','{}'::jsonb,'created_at',root_stamp",
  "'access_labels',coalesce(proposed->'access_labels','{}'::jsonb),'created_at',root_stamp"
 ],
 [
  " scanned:=scanned+2;reads:=reads+15;",
  " IF creation AND new_role->'access_labels'<>'{}'::jsonb THEN\n  BEGIN\n   own_label_receipt:=kaname._authority_role_own_access_label_hold_v1(p_bound_actor,old_role,new_role,p_rows-scanned,p_reads-reads);\n   scanned:=scanned+(own_label_receipt->>'rows')::integer;\n   reads:=reads+(own_label_receipt->>'reads')::integer;\n  EXCEPTION WHEN insufficient_privilege THEN\n   -- The ordinary Create decision precedes disclosure of an Apply refusal.\n   own_label_receipt:=NULL;\n  END;\n END IF;\n scanned:=scanned+2;reads:=reads+15;"
 ],
 [
  "'ledger',to_jsonb(ledger_items)",
  "'ledger',to_jsonb(ledger_items),'own_label_receipt',own_label_receipt"
 ]
]$edits$::jsonb),
        ('_authority_role_gen1_apply_v1(jsonb,jsonb,oid,text,timestamptz)','0a80b178e1cf7684d1f05aa641a2bfaef82720f0a3565d7d528c842be594b156','c02eea92d884eddefdcc36cb24e5d8ee75ab9593faa8860f1b83fe5d372b7221',$edits$[
 [
  "    creation boolean; rule_write boolean; projection_count integer;",
  "    creation boolean; rule_write boolean; projection_count integer;\n    apply_budget jsonb:=p_request->'_apply_budget';"
 ],
 [
  "    decision:=kaname._authority_role_gen1_final_effects_v1(p_actor,p_request,p_runtime,p_login,p_at);",
  "    p_request:=p_request-'_apply_budget';\n    decision:=kaname._authority_role_gen1_final_effects_v1(p_actor,p_request,p_runtime,p_login,p_at);"
 ],
 [
  "    PERFORM kaname._authority_sequence_select_v3(ordinals,p_at);",
  "    IF creation AND expected->'access_labels'<>'{}'::jsonb THEN\n        IF jsonb_typeof(apply_budget) IS DISTINCT FROM 'object' OR apply_budget-ARRAY['rows','reads']<>'{}'::jsonb\n           OR jsonb_typeof(apply_budget->'rows') IS DISTINCT FROM 'number'\n           OR jsonb_typeof(apply_budget->'reads') IS DISTINCT FROM 'number' THEN\n            RAISE EXCEPTION 'role access label final budget required' USING ERRCODE='54000';\n        END IF;\n        PERFORM kaname._authority_role_own_access_label_require_v1(sealed->'own_label_receipt',p_actor,NULL,expected,p_at,\n            (apply_budget->>'rows')::integer,(apply_budget->>'reads')::integer);\n    ELSIF apply_budget IS NOT NULL THEN\n        RAISE EXCEPTION 'unexpected role access label final budget' USING ERRCODE='42501';\n    END IF;\n    PERFORM kaname._authority_sequence_select_v3(ordinals,p_at);"
 ],
 [
  "SET frozen=s.frozen||jsonb_build_object('mode','role.gen1.executing'),",
  "SET frozen=s.frozen||jsonb_build_object('mode','role.gen1.executing',\n      'own_label_insert',CASE WHEN creation AND expected->'access_labels'<>'{}'::jsonb THEN expected-'is_system' END),"
 ],
 [
  "INSERT INTO kaname.roles AS t(id,account_id,project_id,name,description,permissions,rules,created_at,updated_at,labels)\n          VALUES(r.id,r.account_id,r.project_id,r.name,r.description,r.permissions,r.rules,r.created_at,r.updated_at,r.labels)",
  "INSERT INTO kaname.roles AS t(id,account_id,project_id,name,description,permissions,rules,created_at,updated_at,labels,access_labels)\n          VALUES(r.id,r.account_id,r.project_id,r.name,r.description,r.permissions,r.rules,r.created_at,r.updated_at,r.labels,r.access_labels)"
 ],
 [
  "SET frozen=s.frozen||jsonb_build_object('mode','authorize'),frozen_mode='authorize'",
  "SET frozen=(s.frozen-'own_label_insert')||jsonb_build_object('mode','authorize'),frozen_mode='authorize'"
 ]
]$edits$::jsonb),
        ('access_labels_immutable_v1()','96b6effde7e054a5eacf10cb1e721b7005a9d39783510ba767e7578893cb93c2','2e56d53644063c497f877b72f72e8232311c93d68f9e86b8d6e30988f90427dd',$edits$[
 [
  " IF TG_OP='INSERT' THEN",
  " IF TG_OP='INSERT' THEN\n  IF TG_RELID='kaname.roles'::regclass AND TG_NAME='access_labels_immutable' AND pg_trigger_depth()=1\n   AND NEW.access_labels IS DISTINCT FROM '{}'::jsonb\n   AND current_user::regrole=(SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid='kaname.authority_writer_protocol'::regclass) THEN\n   command:=kaname._authority_role_own_label_insert_origin_v1();\n   IF command IS DISTINCT FROM to_jsonb(NEW)-'is_system' THEN\n    RAISE EXCEPTION 'role access labels differ from held INSERT' USING ERRCODE='42501';END IF;\n   RETURN NEW;\n  END IF;"
 ]
]$edits$::jsonb),
        ('authority_access_label_storage_valid_v1()','0279c59d88043eb9154019210b3e1f9660038430b663e47c7775c9737f2bcc3e','8353f03824baed9dd7ac5867ba40dae24c54a77347ed1c84ee38ca8bb9eac1d3',$edits$[
 [
  " ('access_labels_immutable_v1()','96b6effde7e054a5eacf10cb1e721b7005a9d39783510ba767e7578893cb93c2',false,'v')",
  " ('access_labels_immutable_v1()','2e56d53644063c497f877b72f72e8232311c93d68f9e86b8d6e30988f90427dd',false,'v'),\n ('_authority_role_own_access_label_hold_v1(jsonb,jsonb,jsonb,integer,integer)','4116cf306808b94ed9224d338f3ec964b17f9924d76a55f9f37740c9560ebbf4',false,'v'),\n ('_authority_role_own_access_label_require_v1(jsonb,jsonb,jsonb,jsonb,timestamptz,integer,integer)','b38f3f8e6af970a3de61c04783922fe1ee45357b7c6f6379cb1c3a04bca8bf37',false,'v'),\n ('_authority_role_own_label_insert_origin_v1()','95fb6f533b16e0dcbbbdb62420f9d267dccd573919695690cc1c6fb918401e74',false,'v')"
 ]
]$edits$::jsonb),
        ('_authority_crud_storage_v3()','08e4de428af5bb846b1a304a0bfcbe46a995cc1820f39419dc743f4d736c6a02','6127dcc815a52b03a543b264229e19c5396b042f78d2775b803e3bd1b949e8ea',
         $cascade_edits$[
 [
  "96b6effde7e054a5eacf10cb1e721b7005a9d39783510ba767e7578893cb93c2",
  "2e56d53644063c497f877b72f72e8232311c93d68f9e86b8d6e30988f90427dd"
 ]
]$cascade_edits$::jsonb),
        ('_authority_full_contract_storage_v3()','89543ceeee2b41aa5ccbd6df78e2cacf42f00daf686cb3aa2e49025d65007cb3','44605ed7cfb653993fa26b9a6a84ee3cf6ba6856dfc63a0b75583285b7c215ce',
         $cascade_edits$[
 [
  "08e4de428af5bb846b1a304a0bfcbe46a995cc1820f39419dc743f4d736c6a02",
  "6127dcc815a52b03a543b264229e19c5396b042f78d2775b803e3bd1b949e8ea"
 ]
]$cascade_edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','a7b49a6ede6d5993d006f2c99ef07eee70aa2521b4a2a3a3b97fe3923b8842b4','a077b1ef1ba30a2cfc4e8cb7c5a9a9cd3b25fc9052fc6fbeff3ce4223df484cc',
         $cascade_edits$[
 [
  "96b6effde7e054a5eacf10cb1e721b7005a9d39783510ba767e7578893cb93c2",
  "2e56d53644063c497f877b72f72e8232311c93d68f9e86b8d6e30988f90427dd"
 ],
 [
  "0279c59d88043eb9154019210b3e1f9660038430b663e47c7775c9737f2bcc3e",
  "8353f03824baed9dd7ac5867ba40dae24c54a77347ed1c84ee38ca8bb9eac1d3"
 ],
 [
  "08e4de428af5bb846b1a304a0bfcbe46a995cc1820f39419dc743f4d736c6a02",
  "6127dcc815a52b03a543b264229e19c5396b042f78d2775b803e3bd1b949e8ea"
 ],
 [
  "89543ceeee2b41aa5ccbd6df78e2cacf42f00daf686cb3aa2e49025d65007cb3",
  "44605ed7cfb653993fa26b9a6a84ee3cf6ba6856dfc63a0b75583285b7c215ce"
 ]
]$cascade_edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','9e54d23fa1b56bf78f2271cc648c2e3e08648497cf0d1399d61f80e6d162f6cd','94a4fc65b5d6a3b302f96f7afc8e645d44a3e19fbabcfb6295f6feaeb64e4018',
         $cascade_edits$[
 [
  "0279c59d88043eb9154019210b3e1f9660038430b663e47c7775c9737f2bcc3e",
  "8353f03824baed9dd7ac5867ba40dae24c54a77347ed1c84ee38ca8bb9eac1d3"
 ],
 [
  "89543ceeee2b41aa5ccbd6df78e2cacf42f00daf686cb3aa2e49025d65007cb3",
  "44605ed7cfb653993fa26b9a6a84ee3cf6ba6856dfc63a0b75583285b7c215ce"
 ]
]$cascade_edits$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','b9b9078dc0b771fad853adde8aab295974e64f1dd36ef9110c2e2fb5f52e4c9a','6dc965b26a043d7af433e25c64e46a6d7722abfc7eac8473b8ad4eb7efd96e82',
         $cascade_edits$[
 [
  "9e54d23fa1b56bf78f2271cc648c2e3e08648497cf0d1399d61f80e6d162f6cd",
  "94a4fc65b5d6a3b302f96f7afc8e645d44a3e19fbabcfb6295f6feaeb64e4018"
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
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','6dc965b26a043d7af433e25c64e46a6d7722abfc7eac8473b8ad4eb7efd96e82','b9b9078dc0b771fad853adde8aab295974e64f1dd36ef9110c2e2fb5f52e4c9a',
         $cascade_edits$[
 [
  "94a4fc65b5d6a3b302f96f7afc8e645d44a3e19fbabcfb6295f6feaeb64e4018",
  "9e54d23fa1b56bf78f2271cc648c2e3e08648497cf0d1399d61f80e6d162f6cd"
 ]
]$cascade_edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','94a4fc65b5d6a3b302f96f7afc8e645d44a3e19fbabcfb6295f6feaeb64e4018','9e54d23fa1b56bf78f2271cc648c2e3e08648497cf0d1399d61f80e6d162f6cd',
         $cascade_edits$[
 [
  "44605ed7cfb653993fa26b9a6a84ee3cf6ba6856dfc63a0b75583285b7c215ce",
  "89543ceeee2b41aa5ccbd6df78e2cacf42f00daf686cb3aa2e49025d65007cb3"
 ],
 [
  "8353f03824baed9dd7ac5867ba40dae24c54a77347ed1c84ee38ca8bb9eac1d3",
  "0279c59d88043eb9154019210b3e1f9660038430b663e47c7775c9737f2bcc3e"
 ]
]$cascade_edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','a077b1ef1ba30a2cfc4e8cb7c5a9a9cd3b25fc9052fc6fbeff3ce4223df484cc','a7b49a6ede6d5993d006f2c99ef07eee70aa2521b4a2a3a3b97fe3923b8842b4',
         $cascade_edits$[
 [
  "44605ed7cfb653993fa26b9a6a84ee3cf6ba6856dfc63a0b75583285b7c215ce",
  "89543ceeee2b41aa5ccbd6df78e2cacf42f00daf686cb3aa2e49025d65007cb3"
 ],
 [
  "6127dcc815a52b03a543b264229e19c5396b042f78d2775b803e3bd1b949e8ea",
  "08e4de428af5bb846b1a304a0bfcbe46a995cc1820f39419dc743f4d736c6a02"
 ],
 [
  "8353f03824baed9dd7ac5867ba40dae24c54a77347ed1c84ee38ca8bb9eac1d3",
  "0279c59d88043eb9154019210b3e1f9660038430b663e47c7775c9737f2bcc3e"
 ],
 [
  "2e56d53644063c497f877b72f72e8232311c93d68f9e86b8d6e30988f90427dd",
  "96b6effde7e054a5eacf10cb1e721b7005a9d39783510ba767e7578893cb93c2"
 ]
]$cascade_edits$::jsonb),
        ('_authority_full_contract_storage_v3()','44605ed7cfb653993fa26b9a6a84ee3cf6ba6856dfc63a0b75583285b7c215ce','89543ceeee2b41aa5ccbd6df78e2cacf42f00daf686cb3aa2e49025d65007cb3',
         $cascade_edits$[
 [
  "6127dcc815a52b03a543b264229e19c5396b042f78d2775b803e3bd1b949e8ea",
  "08e4de428af5bb846b1a304a0bfcbe46a995cc1820f39419dc743f4d736c6a02"
 ]
]$cascade_edits$::jsonb),
        ('_authority_crud_storage_v3()','6127dcc815a52b03a543b264229e19c5396b042f78d2775b803e3bd1b949e8ea','08e4de428af5bb846b1a304a0bfcbe46a995cc1820f39419dc743f4d736c6a02',
         $cascade_edits$[
 [
  "2e56d53644063c497f877b72f72e8232311c93d68f9e86b8d6e30988f90427dd",
  "96b6effde7e054a5eacf10cb1e721b7005a9d39783510ba767e7578893cb93c2"
 ]
]$cascade_edits$::jsonb),
        ('authority_access_label_storage_valid_v1()','8353f03824baed9dd7ac5867ba40dae24c54a77347ed1c84ee38ca8bb9eac1d3','0279c59d88043eb9154019210b3e1f9660038430b663e47c7775c9737f2bcc3e',$edits$[
 [
  " ('access_labels_immutable_v1()','2e56d53644063c497f877b72f72e8232311c93d68f9e86b8d6e30988f90427dd',false,'v'),\n ('_authority_role_own_access_label_hold_v1(jsonb,jsonb,jsonb,integer,integer)','4116cf306808b94ed9224d338f3ec964b17f9924d76a55f9f37740c9560ebbf4',false,'v'),\n ('_authority_role_own_access_label_require_v1(jsonb,jsonb,jsonb,jsonb,timestamptz,integer,integer)','b38f3f8e6af970a3de61c04783922fe1ee45357b7c6f6379cb1c3a04bca8bf37',false,'v'),\n ('_authority_role_own_label_insert_origin_v1()','95fb6f533b16e0dcbbbdb62420f9d267dccd573919695690cc1c6fb918401e74',false,'v')",
  " ('access_labels_immutable_v1()','96b6effde7e054a5eacf10cb1e721b7005a9d39783510ba767e7578893cb93c2',false,'v')"
 ]
]$edits$::jsonb),
        ('access_labels_immutable_v1()','2e56d53644063c497f877b72f72e8232311c93d68f9e86b8d6e30988f90427dd','96b6effde7e054a5eacf10cb1e721b7005a9d39783510ba767e7578893cb93c2',$edits$[
 [
  " IF TG_OP='INSERT' THEN\n  IF TG_RELID='kaname.roles'::regclass AND TG_NAME='access_labels_immutable' AND pg_trigger_depth()=1\n   AND NEW.access_labels IS DISTINCT FROM '{}'::jsonb\n   AND current_user::regrole=(SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid='kaname.authority_writer_protocol'::regclass) THEN\n   command:=kaname._authority_role_own_label_insert_origin_v1();\n   IF command IS DISTINCT FROM to_jsonb(NEW)-'is_system' THEN\n    RAISE EXCEPTION 'role access labels differ from held INSERT' USING ERRCODE='42501';END IF;\n   RETURN NEW;\n  END IF;",
  " IF TG_OP='INSERT' THEN"
 ]
]$edits$::jsonb),
        ('_authority_role_gen1_apply_v1(jsonb,jsonb,oid,text,timestamptz)','c02eea92d884eddefdcc36cb24e5d8ee75ab9593faa8860f1b83fe5d372b7221','0a80b178e1cf7684d1f05aa641a2bfaef82720f0a3565d7d528c842be594b156',$edits$[
 [
  "SET frozen=(s.frozen-'own_label_insert')||jsonb_build_object('mode','authorize'),frozen_mode='authorize'",
  "SET frozen=s.frozen||jsonb_build_object('mode','authorize'),frozen_mode='authorize'"
 ],
 [
  "INSERT INTO kaname.roles AS t(id,account_id,project_id,name,description,permissions,rules,created_at,updated_at,labels,access_labels)\n          VALUES(r.id,r.account_id,r.project_id,r.name,r.description,r.permissions,r.rules,r.created_at,r.updated_at,r.labels,r.access_labels)",
  "INSERT INTO kaname.roles AS t(id,account_id,project_id,name,description,permissions,rules,created_at,updated_at,labels)\n          VALUES(r.id,r.account_id,r.project_id,r.name,r.description,r.permissions,r.rules,r.created_at,r.updated_at,r.labels)"
 ],
 [
  "SET frozen=s.frozen||jsonb_build_object('mode','role.gen1.executing',\n      'own_label_insert',CASE WHEN creation AND expected->'access_labels'<>'{}'::jsonb THEN expected-'is_system' END),",
  "SET frozen=s.frozen||jsonb_build_object('mode','role.gen1.executing'),"
 ],
 [
  "    IF creation AND expected->'access_labels'<>'{}'::jsonb THEN\n        IF jsonb_typeof(apply_budget) IS DISTINCT FROM 'object' OR apply_budget-ARRAY['rows','reads']<>'{}'::jsonb\n           OR jsonb_typeof(apply_budget->'rows') IS DISTINCT FROM 'number'\n           OR jsonb_typeof(apply_budget->'reads') IS DISTINCT FROM 'number' THEN\n            RAISE EXCEPTION 'role access label final budget required' USING ERRCODE='54000';\n        END IF;\n        PERFORM kaname._authority_role_own_access_label_require_v1(sealed->'own_label_receipt',p_actor,NULL,expected,p_at,\n            (apply_budget->>'rows')::integer,(apply_budget->>'reads')::integer);\n    ELSIF apply_budget IS NOT NULL THEN\n        RAISE EXCEPTION 'unexpected role access label final budget' USING ERRCODE='42501';\n    END IF;\n    PERFORM kaname._authority_sequence_select_v3(ordinals,p_at);",
  "    PERFORM kaname._authority_sequence_select_v3(ordinals,p_at);"
 ],
 [
  "    p_request:=p_request-'_apply_budget';\n    decision:=kaname._authority_role_gen1_final_effects_v1(p_actor,p_request,p_runtime,p_login,p_at);",
  "    decision:=kaname._authority_role_gen1_final_effects_v1(p_actor,p_request,p_runtime,p_login,p_at);"
 ],
 [
  "    creation boolean; rule_write boolean; projection_count integer;\n    apply_budget jsonb:=p_request->'_apply_budget';",
  "    creation boolean; rule_write boolean; projection_count integer;"
 ]
]$edits$::jsonb),
        ('_authority_role_gen1_effects_v1(jsonb,jsonb,oid,text,text,integer,integer)','654a918f01ceea4dd2068d9f40eade1d08035e12c91f0ca6d92e3d0cce64fa6d','e10efe8633631a4b479d0817f55d07b59f6766609e2708bf7731e2e92979f6fe',$edits$[
 [
  "'ledger',to_jsonb(ledger_items),'own_label_receipt',own_label_receipt",
  "'ledger',to_jsonb(ledger_items)"
 ],
 [
  " IF creation AND new_role->'access_labels'<>'{}'::jsonb THEN\n  BEGIN\n   own_label_receipt:=kaname._authority_role_own_access_label_hold_v1(p_bound_actor,old_role,new_role,p_rows-scanned,p_reads-reads);\n   scanned:=scanned+(own_label_receipt->>'rows')::integer;\n   reads:=reads+(own_label_receipt->>'reads')::integer;\n  EXCEPTION WHEN insufficient_privilege THEN\n   -- The ordinary Create decision precedes disclosure of an Apply refusal.\n   own_label_receipt:=NULL;\n  END;\n END IF;\n scanned:=scanned+2;reads:=reads+15;",
  " scanned:=scanned+2;reads:=reads+15;"
 ],
 [
  "'access_labels',coalesce(proposed->'access_labels','{}'::jsonb),'created_at',root_stamp",
  "'access_labels','{}'::jsonb,'created_at',root_stamp"
 ],
 [
  "proposed-ARRAY['id','account_id','project_id','name','description','rules','permissions','labels','access_labels']<>'{}'",
  "proposed-ARRAY['id','account_id','project_id','name','description','rules','permissions','labels']<>'{}'"
 ],
 [
  " role_outputs jsonb; role_projection jsonb; own_label_receipt jsonb;",
  " role_outputs jsonb; role_projection jsonb;"
 ]
]$edits$::jsonb),
        ('_authority_role_gen1_row_image_v1(jsonb,jsonb,timestamptz)','a26b59afef7d690bfcc0064cd4ba47f561cddb3e0b7398246fb13f28a293325a','85cd12e6db7c8fdf5a905a29ab3a3087a095270bb419183add29fe9a80645e75',$edits$[
 [
  "'access_labels',coalesce(r->'access_labels','{}'::jsonb),",
  "'access_labels','{}'::jsonb,"
 ]
]$edits$::jsonb),
        ('_authority_role_gen1_refs_v1(jsonb,jsonb)','985d092d29f53535fe3d9e2fb338f104373a93223de1c469a41e3c7599496592','d9c81f7931cf866e617038c8f62dc2723b4fc92065efe8d25664e5a675481f81',$edits$[
 [
  "OR jsonb_typeof(r) IS DISTINCT FROM 'object' OR NOT r ?& role_keys\n      OR r-(role_keys||ARRAY['access_labels'])<>'{}'\n      OR (r ? 'access_labels' AND (p_request->'create' IS DISTINCT FROM 'true'::jsonb\n          OR kaname.access_labels_valid_v1(r->'access_labels') IS DISTINCT FROM true\n          OR r->'access_labels'='{}'::jsonb))",
  "OR jsonb_typeof(r) IS DISTINCT FROM 'object' OR NOT r ?& role_keys OR r-role_keys<>'{}'"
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

DROP FUNCTION kaname._authority_role_own_label_insert_origin_v1();
