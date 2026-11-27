-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- The retention compiler reads the expected rule selectors. It never uses
-- these semantic rows as evidence for the physical OLD member/ledger fold.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_role_retention_selectors_v1(
    p_command jsonb,p_role jsonb,p_catalog jsonb,p_work integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $selectors$
DECLARE authored jsonb:=p_role->'rules'; selectors jsonb; split jsonb; projected jsonb;
    physical jsonb; catalog_rows integer; work integer:=0;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF p_work IS NULL OR p_work NOT BETWEEN 1 AND 400000 THEN
        RAISE EXCEPTION 'role retention projection work exhausted' USING ERRCODE='54000';
    END IF;
    IF p_command->>'kind'='role.gen1.mutation' THEN
        selectors:=p_command#>'{projection_rows,new,selectors}';
    ELSE
        SELECT sum(jsonb_array_length(coalesce(nullif(p_catalog#>ARRAY[part,field],'null'),'[]'))) INTO catalog_rows
          FROM unnest(ARRAY['Live','Retired']) part CROSS JOIN unnest(ARRAY['Modules','Resources','Verbs']) field;
        IF 2*catalog_rows+jsonb_array_length(authored)>p_work THEN
            RAISE EXCEPTION 'role retention projection catalog work exhausted' USING ERRCODE='54000';
        END IF;
        split:=kaname._authority_resource_withdrawal_split_v2(authored);
        IF split->'valid' IS DISTINCT FROM 'true'::jsonb THEN
            RAISE EXCEPTION 'role retention projection capability split differs' USING ERRCODE='42501';
        END IF;
        projected:=kaname._authority_resource_withdrawal_role_projection_v2(p_role,authored,split->'ordinary',p_catalog);
        IF projected->'permissions' IS DISTINCT FROM p_role->'permissions' THEN
            RAISE EXCEPTION 'role retention projection permissions differ' USING ERRCODE='42501';
        END IF;
        -- FULL replaces the projection, including a DELETE of all selector
        -- rows before the first insert. Only the resulting selectors matter.
        physical:=kaname._authority_resource_withdrawal_role_images_v2(p_role,authored,projected,split->'capabilities',
            '{"selectors":[],"verbs":[],"refs":[],"create_rules":[],"bind_rules":[],"pending":[]}'::jsonb,
            p_catalog,transaction_timestamp(),(p_role->>'updated_at')::timestamptz);
        selectors:=physical#>'{projections,selectors}';
        work:=catalog_rows+jsonb_array_length(authored)+(projected->>'work')::integer+(physical->>'work')::integer;
    END IF;
    IF jsonb_typeof(selectors) IS DISTINCT FROM 'array' OR EXISTS(SELECT FROM jsonb_array_elements(selectors) s
       WHERE s->>'role_id' IS DISTINCT FROM p_role->>'id' OR s->'live' IS DISTINCT FROM 'true'::jsonb) THEN
        RAISE EXCEPTION 'role retention NEW selectors differ' USING ERRCODE='42501';
    END IF;
    work:=work+3*jsonb_array_length(selectors)+3;
    IF work>p_work OR octet_length(selectors::text)>8388608 THEN
        RAISE EXCEPTION 'role retention NEW selectors exceed work budget' USING ERRCODE='54000';
    END IF;
    RETURN jsonb_build_object('selectors',selectors,'work',work);
END;
$selectors$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_role_retention_projection_complete_v1(p_nonce uuid)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $complete$
DECLARE expected jsonb; actual jsonb; sid text; staged_id text; at_time timestamptz; checked boolean;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    SELECT s.frozen#>'{own_label_generation,selectors}',s.frozen#>>'{own_label_generation,new,id}',
      s.frozen->>'id',s.decision_at,s.frozen#>'{own_label_generation,selectors_checked}'='true'::jsonb
      INTO STRICT expected,sid,staged_id,at_time,checked
      FROM ONLY pg_temp.kaname_authority_sequence_program s WHERE s.singleton AND s.family='role' AND s.nonce=p_nonce;
    IF expected IS NULL OR checked THEN RETURN; END IF;
    IF at_time IS NULL OR jsonb_typeof(expected) IS DISTINCT FROM 'array' OR sid IS DISTINCT FROM staged_id THEN
        RAISE EXCEPTION 'role retention projection completion differs' USING ERRCODE='42501';
    END IF;
    SELECT coalesce(jsonb_agg(s.value ORDER BY s.value::text COLLATE "C"),'[]') INTO actual
      FROM (SELECT to_jsonb(t)-ARRAY['created_at','updated_at'] AS value FROM ONLY kaname.role_rule_selectors t
        WHERE t.role_id=sid LIMIT jsonb_array_length(expected)+1) s;
    IF actual IS DISTINCT FROM expected THEN
        RAISE EXCEPTION 'role retention persisted NEW selectors differ' USING ERRCODE='40001';
    END IF;
    UPDATE ONLY pg_temp.kaname_authority_sequence_program s
      SET frozen=jsonb_set(s.frozen,'{own_label_generation,selectors_checked}','true')
      WHERE s.singleton AND s.family='role' AND s.nonce=p_nonce;
    IF NOT FOUND THEN RAISE EXCEPTION 'role retention projection custody differs' USING ERRCODE='40001'; END IF;
END;
$complete$;
-- +goose StatementEnd

-- A Role completion can also run during SET CONSTRAINTS IMMEDIATE.
-- Its validated projection stays closed for the rest of that program.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_role_retention_projection_closed_v1()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $closed$
DECLARE store oid:=to_regclass('pg_temp.kaname_authority_sequence_program');
BEGIN
    IF TG_RELID IS DISTINCT FROM 'kaname.role_rule_selectors'::regclass OR TG_WHEN<>'BEFORE' OR TG_LEVEL<>'STATEMENT'
       OR TG_OP NOT IN ('INSERT','UPDATE','DELETE','TRUNCATE') THEN
        RAISE EXCEPTION 'role retention projection trigger differs' USING ERRCODE='42501';
    END IF;
    IF store IS NULL OR NOT EXISTS(SELECT FROM pg_catalog.pg_class c WHERE c.oid=store
      AND c.relowner=current_user::regrole AND c.relnamespace=pg_my_temp_schema()
      AND c.relkind='r' AND c.relpersistence='t') THEN RETURN NULL; END IF;
    IF EXISTS(SELECT FROM ONLY pg_temp.kaname_authority_sequence_program s WHERE s.singleton AND s.family='role'
      AND s.frozen#>'{own_label_generation,selectors_checked}'='true'::jsonb) THEN
        RAISE EXCEPTION 'verified role selectors are closed' USING ERRCODE='42501';
    END IF;
    RETURN NULL;
END;
$closed$;
-- +goose StatementEnd

CREATE TRIGGER authority_role_retention_projection_closed
    BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON kaname.role_rule_selectors
    FOR EACH STATEMENT EXECUTE FUNCTION kaname._authority_role_retention_projection_closed_v1();

-- +goose StatementBegin
DO $private$
DECLARE fn regprocedure; grantee record;
BEGIN
    FOREACH fn IN ARRAY ARRAY[
        'kaname._authority_role_retention_selectors_v1(jsonb,jsonb,jsonb,integer)'::regprocedure,
        'kaname._authority_role_retention_projection_complete_v1(uuid)'::regprocedure,
        'kaname._authority_role_retention_projection_closed_v1()'::regprocedure
    ] LOOP
        FOR grantee IN SELECT a.grantee,r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL pg_catalog.aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
            WHERE p.oid=fn AND a.grantee<>p.proowner
        LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
                CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
        END LOOP;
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
        ('_authority_sequence_complete_v3()','36bbee5adceb061f8c884b2d1ce18557fcfc318c949baaa563db789561dd06b3','39271297da7c5d22b69c974ef765e8b7d4963147eff28bf6f54bc5b3e84efe46',jsonb_build_array(
jsonb_build_array($previous$  RAISE EXCEPTION 'selected sequence program is incomplete' USING ERRCODE='42501';END IF;
$previous$,$changed$  RAISE EXCEPTION 'selected sequence program is incomplete' USING ERRCODE='42501';END IF;
 IF program->>'family'='role' THEN
  PERFORM kaname._authority_role_retention_projection_complete_v1((program->>'nonce')::uuid);
 END IF;
$changed$)
)),
        ('authority_role_own_retention_prepare_v1(integer,integer,integer)','06cb822a10bc9d0609adda0ad4fbc0a862a7f32826a6f17b98c249310868e293','fad183675acd8b22ec27cec08eac5f544f143aa94dd5d91bf3addc2a937a9b86',jsonb_build_array(
jsonb_build_array($previous$    used_rows integer:=22; used_reads integer:=6; work integer;
$previous$,$changed$    used_rows integer:=22; used_reads integer:=6; work integer;
    rule_change boolean; projection jsonb; selectors jsonb; selector_count integer; projection_work integer:=0;
    desired_index jsonb; role_key text; selector_key text;
$changed$),
jsonb_build_array($previous$       OR previous->'access_labels' IS NOT DISTINCT FROM expected->'access_labels'
       OR previous->'rules' IS DISTINCT FROM expected->'rules' THEN
$previous$,$changed$       OR previous->'access_labels' IS NOT DISTINCT FROM expected->'access_labels' THEN
$changed$),
jsonb_build_array($previous$    scope:=kaname._authority_role_gen1_scope_v1(previous,true);
$previous$,$changed$    rule_change:=previous->'rules' IS DISTINCT FROM expected->'rules';
    scope:=kaname._authority_role_gen1_scope_v1(previous,true);
$changed$),
jsonb_build_array($previous$    IF EXISTS(SELECT FROM ONLY kaname.resource_parent_edge WHERE parent_type IN ('iam_role','iam.role') AND parent_id=sid) THEN
        RETURN NULL;
    END IF;
$previous$,$changed$    IF EXISTS(SELECT FROM ONLY kaname.resource_parent_edge WHERE parent_type IN ('iam_role','iam.role') AND parent_id=sid) THEN
        RETURN NULL;
    END IF;
    IF rule_change THEN
        IF used_rows>=p_rows OR used_reads+2>p_reads THEN
            RAISE EXCEPTION 'role retention secondary source budget exhausted' USING ERRCODE='54000';
        END IF;
        IF EXISTS(SELECT FROM ONLY kaname.access_bindings b JOIN ONLY kaname.access_binding_emitted_tuples l ON l.binding_id=b.id
          WHERE b.role_id=sid AND l.source='member' AND (l.object,l.member_object_type,l.member_object_id)
            IS DISTINCT FROM ('iam_role:'||sid,'iam.role',sid)) THEN
            RETURN NULL;
        END IF;
        used_rows:=used_rows+1;used_reads:=used_reads+2;
    END IF;
$changed$),
jsonb_build_array($previous$    IF project_id IS NOT NULL THEN todo:=array_append(todo,jsonb_build_array(1,'project',project_id,'')); END IF;
$previous$,$changed$    IF project_id IS NOT NULL THEN todo:=array_append(todo,jsonb_build_array(1,'project',project_id,'')); END IF;
    IF rule_change THEN
        todo:=todo||ARRAY[jsonb_build_array(12,'role',sid,''),jsonb_build_array(13,'role',sid,'')];
    END IF;
$changed$),
jsonb_build_array($previous$    work:=used_rows+used_reads+jsonb_array_length(protected_facts)+fact_count;
    IF work>p_work THEN RAISE EXCEPTION 'role retention input work exhausted' USING ERRCODE='54000'; END IF;
    inputs:=kaname._authority_metadata_access_label_retention_inputs_v1(source_index,plan,p_work-work);
$previous$,$changed$    work:=used_rows+used_reads+jsonb_array_length(protected_facts)+fact_count;
    IF work>p_work THEN RAISE EXCEPTION 'role retention input work exhausted' USING ERRCODE='54000'; END IF;
    IF rule_change THEN
        role_key:=jsonb_build_array(12,'role',sid,'')::text;
        selector_key:=jsonb_build_array(13,'role',sid,'')::text;
        IF source_index#>ARRAY[role_key,'states','0','2'] IS DISTINCT FROM previous THEN
            RAISE EXCEPTION 'role retention carrier OLD differs' USING ERRCODE='40001';
        END IF;
        projection:=kaname._authority_role_retention_selectors_v1(cmd,expected,catalog,p_work-work);
        selector_count:=jsonb_array_length(projection->'selectors');
        projection_work:=(projection->>'work')::integer;
        IF used_rows+selector_count+1>p_rows OR used_reads>=p_reads THEN
            RAISE EXCEPTION 'role retention projection readback budget exhausted' USING ERRCODE='54000';
        END IF;
        used_rows:=used_rows+selector_count+1;used_reads:=used_reads+1;work:=work+projection_work;
        desired_index:=jsonb_set(source_index,ARRAY[role_key,'states','0','2'],expected);
        SELECT coalesce(jsonb_agg(jsonb_build_array(NULL,NULL,s.value) ORDER BY s.value::text COLLATE "C"),'[]') INTO data
          FROM jsonb_array_elements(projection->'selectors') s;
        desired_index:=jsonb_set(desired_index,ARRAY[selector_key,'states'],data);
        SELECT coalesce(jsonb_agg(s.value ORDER BY s.value::text COLLATE "C"),'[]') INTO selectors
          FROM (SELECT value-ARRAY['created_at','updated_at'] AS value FROM jsonb_array_elements(projection->'selectors')) s;
    END IF;
    inputs:=kaname._authority_metadata_access_label_retention_inputs_v1(coalesce(desired_index,source_index),plan,p_work-work);
$changed$),
jsonb_build_array($previous$        'old',previous,'new',expected,'candidate_facts',protected_facts,'prior_generation',prior_generation,'prior_facts',prior_facts);
$previous$,$changed$        'old',previous,'new',expected,'candidate_facts',protected_facts,'prior_generation',prior_generation,'prior_facts',prior_facts);
    IF rule_change THEN
        -- Freeze only the altered entries to avoid doubling the physical capture.
        packet:=packet||jsonb_build_object('selectors',selectors,'desired_role',jsonb_build_object(
          role_key,desired_index->role_key,selector_key,desired_index->selector_key));
    END IF;
$changed$)
)),
        ('authority_role_own_retention_verify_v1(jsonb,integer)','4b2ee6b5679c75062ece27a387f2999f7bdbd528e75aef9ea6c4476689ad4db5','10de19ef0bed5d457207b1bcb911f2c8d73e83cd2fb5e1e47d23777fd9c63dd5',jsonb_build_array(
jsonb_build_array($previous$        packet->'index',packet->'catalog',packet->'plan',p_desired,p_work);
$previous$,$changed$        (packet->'index')||coalesce(packet->'desired_role','{}'::jsonb),packet->'catalog',packet->'plan',p_desired,p_work);
$changed$),
jsonb_build_array($previous$            'folded',jsonb_build_object('facts',sources->'facts')));
$previous$,$changed$            'folded',jsonb_build_object('facts',sources->'facts')));
    IF packet ? 'selectors' THEN
        generation:=generation||jsonb_build_object('selectors',packet->'selectors');
    END IF;
$changed$)
)),
        ('authority_access_label_storage_valid_v1()','16aa3deb3beac2153f40f9b242a5884ef4738fb3cfe0d8a846ace7fb3b7e23c4','cb68cd45b637802e282ad5dc2bee15a6b02fde23666ad4efb97ff72372725eec',jsonb_build_array(
jsonb_build_array($previous$ ('authority_role_own_retention_prepare_v1(integer,integer,integer)','06cb822a10bc9d0609adda0ad4fbc0a862a7f32826a6f17b98c249310868e293',true,'v'),$previous$,$changed$ ('authority_role_own_retention_prepare_v1(integer,integer,integer)','fad183675acd8b22ec27cec08eac5f544f143aa94dd5d91bf3addc2a937a9b86',true,'v'),
 ('_authority_role_retention_selectors_v1(jsonb,jsonb,jsonb,integer)','d1b6fd62768b5462657f94b6af13e9d73253326dfe80df71ea16712e80a75b57',false,'v'),
 ('_authority_role_retention_projection_complete_v1(uuid)','8302a539a6da1c6b9df8af3b2bbfe25d742ce8f8857f9b3e045df52959f9fca4',false,'v'),
 ('_authority_role_retention_projection_closed_v1()','a790b0d1a62561c9aa926e9d0b6be19ff72e65a2b0ecbff1fd1e1118bd114ee5',true,'v'),$changed$),
jsonb_build_array($previous$4b2ee6b5679c75062ece27a387f2999f7bdbd528e75aef9ea6c4476689ad4db5$previous$,$changed$10de19ef0bed5d457207b1bcb911f2c8d73e83cd2fb5e1e47d23777fd9c63dd5$changed$),
jsonb_build_array($previous$ RETURN true;
END $previous$,$changed$ RETURN EXISTS(SELECT FROM pg_catalog.pg_trigger t
  WHERE t.tgrelid='kaname.role_rule_selectors'::regclass AND t.tgname='authority_role_retention_projection_closed'
    AND t.tgfoid='kaname._authority_role_retention_projection_closed_v1()'::regprocedure
    AND NOT (t.tgisinternal OR t.tgdeferrable OR t.tginitdeferred) AND t.tgtype=62 AND t.tgenabled='O'
    AND t.tgconstraint=0 AND t.tgnargs=0 AND t.tgqual IS NULL AND t.tgattr=''::int2vector);
END $changed$)
)),
        ('_authority_crud_storage_v3()','9cd8c69de3a48a09fedc666f4c459a862e2b9bc55b78a643e52ef3838956754a','8930627fc07bf01f679b0b8d9dcbdcff32bf15ac4ed8fa7bf79b0357c1688028',$edits$[
 [
  "36bbee5adceb061f8c884b2d1ce18557fcfc318c949baaa563db789561dd06b3",
  "39271297da7c5d22b69c974ef765e8b7d4963147eff28bf6f54bc5b3e84efe46"
 ]
]$edits$::jsonb),
        ('_authority_full_contract_storage_v3()','343c1667b237bf36d7aa602dab9c2ebdd01b5ba3415feb4294b9578d6941d248','d95ae99dc0e3ac4f429b714458d1c6628cd5d5680cac5fad6daef5db812feae9',$edits$[
 [
  "9cd8c69de3a48a09fedc666f4c459a862e2b9bc55b78a643e52ef3838956754a",
  "8930627fc07bf01f679b0b8d9dcbdcff32bf15ac4ed8fa7bf79b0357c1688028"
 ]
]$edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','3acb6cb71c945ed7f8cc5a149eaf710e32ca7e01b75e04b3454a8d2886662b22','607a38fde20abcd76a4adc10f7ff56cf0177fcbf370b6bad94eff372ddd47bdd',$edits$[
 [
  "16aa3deb3beac2153f40f9b242a5884ef4738fb3cfe0d8a846ace7fb3b7e23c4",
  "cb68cd45b637802e282ad5dc2bee15a6b02fde23666ad4efb97ff72372725eec"
 ],
 [
  "343c1667b237bf36d7aa602dab9c2ebdd01b5ba3415feb4294b9578d6941d248",
  "d95ae99dc0e3ac4f429b714458d1c6628cd5d5680cac5fad6daef5db812feae9"
 ]
]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','b7c469ac28fda3688ad4f20ea13cd96aeb2b5f9f179d0ace15656c578d1dbbcb','217daf043ae7d9ebb48dfbf3305c7c85be70df2a423684abf3604a7f66b9f299',$edits$[
 [
  "16aa3deb3beac2153f40f9b242a5884ef4738fb3cfe0d8a846ace7fb3b7e23c4",
  "cb68cd45b637802e282ad5dc2bee15a6b02fde23666ad4efb97ff72372725eec"
 ],
 [
  "9cd8c69de3a48a09fedc666f4c459a862e2b9bc55b78a643e52ef3838956754a",
  "8930627fc07bf01f679b0b8d9dcbdcff32bf15ac4ed8fa7bf79b0357c1688028"
 ]
]$edits$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','dddb8be17abd92eb71efab8e60adef2d5c142939d48f6721bbb71a26d1dcb800','e2ad0a84cde48eddc776f09df003ef706003fc5172d741e6f6734f699f6c9fdf',$edits$[
 [
  "3acb6cb71c945ed7f8cc5a149eaf710e32ca7e01b75e04b3454a8d2886662b22",
  "607a38fde20abcd76a4adc10f7ff56cf0177fcbf370b6bad94eff372ddd47bdd"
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
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','e2ad0a84cde48eddc776f09df003ef706003fc5172d741e6f6734f699f6c9fdf','dddb8be17abd92eb71efab8e60adef2d5c142939d48f6721bbb71a26d1dcb800',$edits$[
 [
  "607a38fde20abcd76a4adc10f7ff56cf0177fcbf370b6bad94eff372ddd47bdd",
  "3acb6cb71c945ed7f8cc5a149eaf710e32ca7e01b75e04b3454a8d2886662b22"
 ]
]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','217daf043ae7d9ebb48dfbf3305c7c85be70df2a423684abf3604a7f66b9f299','b7c469ac28fda3688ad4f20ea13cd96aeb2b5f9f179d0ace15656c578d1dbbcb',$edits$[
 [
  "8930627fc07bf01f679b0b8d9dcbdcff32bf15ac4ed8fa7bf79b0357c1688028",
  "9cd8c69de3a48a09fedc666f4c459a862e2b9bc55b78a643e52ef3838956754a"
 ],
 [
  "cb68cd45b637802e282ad5dc2bee15a6b02fde23666ad4efb97ff72372725eec",
  "16aa3deb3beac2153f40f9b242a5884ef4738fb3cfe0d8a846ace7fb3b7e23c4"
 ]
]$edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','607a38fde20abcd76a4adc10f7ff56cf0177fcbf370b6bad94eff372ddd47bdd','3acb6cb71c945ed7f8cc5a149eaf710e32ca7e01b75e04b3454a8d2886662b22',$edits$[
 [
  "d95ae99dc0e3ac4f429b714458d1c6628cd5d5680cac5fad6daef5db812feae9",
  "343c1667b237bf36d7aa602dab9c2ebdd01b5ba3415feb4294b9578d6941d248"
 ],
 [
  "cb68cd45b637802e282ad5dc2bee15a6b02fde23666ad4efb97ff72372725eec",
  "16aa3deb3beac2153f40f9b242a5884ef4738fb3cfe0d8a846ace7fb3b7e23c4"
 ]
]$edits$::jsonb),
        ('_authority_full_contract_storage_v3()','d95ae99dc0e3ac4f429b714458d1c6628cd5d5680cac5fad6daef5db812feae9','343c1667b237bf36d7aa602dab9c2ebdd01b5ba3415feb4294b9578d6941d248',$edits$[
 [
  "8930627fc07bf01f679b0b8d9dcbdcff32bf15ac4ed8fa7bf79b0357c1688028",
  "9cd8c69de3a48a09fedc666f4c459a862e2b9bc55b78a643e52ef3838956754a"
 ]
]$edits$::jsonb),
        ('_authority_crud_storage_v3()','8930627fc07bf01f679b0b8d9dcbdcff32bf15ac4ed8fa7bf79b0357c1688028','9cd8c69de3a48a09fedc666f4c459a862e2b9bc55b78a643e52ef3838956754a',$edits$[
 [
  "39271297da7c5d22b69c974ef765e8b7d4963147eff28bf6f54bc5b3e84efe46",
  "36bbee5adceb061f8c884b2d1ce18557fcfc318c949baaa563db789561dd06b3"
 ]
]$edits$::jsonb),
        ('authority_access_label_storage_valid_v1()','cb68cd45b637802e282ad5dc2bee15a6b02fde23666ad4efb97ff72372725eec','16aa3deb3beac2153f40f9b242a5884ef4738fb3cfe0d8a846ace7fb3b7e23c4',jsonb_build_array(
jsonb_build_array($previous$ RETURN EXISTS(SELECT FROM pg_catalog.pg_trigger t
  WHERE t.tgrelid='kaname.role_rule_selectors'::regclass AND t.tgname='authority_role_retention_projection_closed'
    AND t.tgfoid='kaname._authority_role_retention_projection_closed_v1()'::regprocedure
    AND NOT (t.tgisinternal OR t.tgdeferrable OR t.tginitdeferred) AND t.tgtype=62 AND t.tgenabled='O'
    AND t.tgconstraint=0 AND t.tgnargs=0 AND t.tgqual IS NULL AND t.tgattr=''::int2vector);
END $previous$,$changed$ RETURN true;
END $changed$),
jsonb_build_array($previous$10de19ef0bed5d457207b1bcb911f2c8d73e83cd2fb5e1e47d23777fd9c63dd5$previous$,$changed$4b2ee6b5679c75062ece27a387f2999f7bdbd528e75aef9ea6c4476689ad4db5$changed$),
jsonb_build_array($previous$ ('authority_role_own_retention_prepare_v1(integer,integer,integer)','fad183675acd8b22ec27cec08eac5f544f143aa94dd5d91bf3addc2a937a9b86',true,'v'),
 ('_authority_role_retention_selectors_v1(jsonb,jsonb,jsonb,integer)','d1b6fd62768b5462657f94b6af13e9d73253326dfe80df71ea16712e80a75b57',false,'v'),
 ('_authority_role_retention_projection_complete_v1(uuid)','8302a539a6da1c6b9df8af3b2bbfe25d742ce8f8857f9b3e045df52959f9fca4',false,'v'),
 ('_authority_role_retention_projection_closed_v1()','a790b0d1a62561c9aa926e9d0b6be19ff72e65a2b0ecbff1fd1e1118bd114ee5',true,'v'),$previous$,$changed$ ('authority_role_own_retention_prepare_v1(integer,integer,integer)','06cb822a10bc9d0609adda0ad4fbc0a862a7f32826a6f17b98c249310868e293',true,'v'),$changed$)
)),
        ('authority_role_own_retention_verify_v1(jsonb,integer)','10de19ef0bed5d457207b1bcb911f2c8d73e83cd2fb5e1e47d23777fd9c63dd5','4b2ee6b5679c75062ece27a387f2999f7bdbd528e75aef9ea6c4476689ad4db5',jsonb_build_array(
jsonb_build_array($previous$            'folded',jsonb_build_object('facts',sources->'facts')));
    IF packet ? 'selectors' THEN
        generation:=generation||jsonb_build_object('selectors',packet->'selectors');
    END IF;
$previous$,$changed$            'folded',jsonb_build_object('facts',sources->'facts')));
$changed$),
jsonb_build_array($previous$        (packet->'index')||coalesce(packet->'desired_role','{}'::jsonb),packet->'catalog',packet->'plan',p_desired,p_work);
$previous$,$changed$        packet->'index',packet->'catalog',packet->'plan',p_desired,p_work);
$changed$)
)),
        ('authority_role_own_retention_prepare_v1(integer,integer,integer)','fad183675acd8b22ec27cec08eac5f544f143aa94dd5d91bf3addc2a937a9b86','06cb822a10bc9d0609adda0ad4fbc0a862a7f32826a6f17b98c249310868e293',jsonb_build_array(
jsonb_build_array($previous$        'old',previous,'new',expected,'candidate_facts',protected_facts,'prior_generation',prior_generation,'prior_facts',prior_facts);
    IF rule_change THEN
        -- Freeze only the altered entries to avoid doubling the physical capture.
        packet:=packet||jsonb_build_object('selectors',selectors,'desired_role',jsonb_build_object(
          role_key,desired_index->role_key,selector_key,desired_index->selector_key));
    END IF;
$previous$,$changed$        'old',previous,'new',expected,'candidate_facts',protected_facts,'prior_generation',prior_generation,'prior_facts',prior_facts);
$changed$),
jsonb_build_array($previous$    work:=used_rows+used_reads+jsonb_array_length(protected_facts)+fact_count;
    IF work>p_work THEN RAISE EXCEPTION 'role retention input work exhausted' USING ERRCODE='54000'; END IF;
    IF rule_change THEN
        role_key:=jsonb_build_array(12,'role',sid,'')::text;
        selector_key:=jsonb_build_array(13,'role',sid,'')::text;
        IF source_index#>ARRAY[role_key,'states','0','2'] IS DISTINCT FROM previous THEN
            RAISE EXCEPTION 'role retention carrier OLD differs' USING ERRCODE='40001';
        END IF;
        projection:=kaname._authority_role_retention_selectors_v1(cmd,expected,catalog,p_work-work);
        selector_count:=jsonb_array_length(projection->'selectors');
        projection_work:=(projection->>'work')::integer;
        IF used_rows+selector_count+1>p_rows OR used_reads>=p_reads THEN
            RAISE EXCEPTION 'role retention projection readback budget exhausted' USING ERRCODE='54000';
        END IF;
        used_rows:=used_rows+selector_count+1;used_reads:=used_reads+1;work:=work+projection_work;
        desired_index:=jsonb_set(source_index,ARRAY[role_key,'states','0','2'],expected);
        SELECT coalesce(jsonb_agg(jsonb_build_array(NULL,NULL,s.value) ORDER BY s.value::text COLLATE "C"),'[]') INTO data
          FROM jsonb_array_elements(projection->'selectors') s;
        desired_index:=jsonb_set(desired_index,ARRAY[selector_key,'states'],data);
        SELECT coalesce(jsonb_agg(s.value ORDER BY s.value::text COLLATE "C"),'[]') INTO selectors
          FROM (SELECT value-ARRAY['created_at','updated_at'] AS value FROM jsonb_array_elements(projection->'selectors')) s;
    END IF;
    inputs:=kaname._authority_metadata_access_label_retention_inputs_v1(coalesce(desired_index,source_index),plan,p_work-work);
$previous$,$changed$    work:=used_rows+used_reads+jsonb_array_length(protected_facts)+fact_count;
    IF work>p_work THEN RAISE EXCEPTION 'role retention input work exhausted' USING ERRCODE='54000'; END IF;
    inputs:=kaname._authority_metadata_access_label_retention_inputs_v1(source_index,plan,p_work-work);
$changed$),
jsonb_build_array($previous$    IF project_id IS NOT NULL THEN todo:=array_append(todo,jsonb_build_array(1,'project',project_id,'')); END IF;
    IF rule_change THEN
        todo:=todo||ARRAY[jsonb_build_array(12,'role',sid,''),jsonb_build_array(13,'role',sid,'')];
    END IF;
$previous$,$changed$    IF project_id IS NOT NULL THEN todo:=array_append(todo,jsonb_build_array(1,'project',project_id,'')); END IF;
$changed$),
jsonb_build_array($previous$    IF EXISTS(SELECT FROM ONLY kaname.resource_parent_edge WHERE parent_type IN ('iam_role','iam.role') AND parent_id=sid) THEN
        RETURN NULL;
    END IF;
    IF rule_change THEN
        IF used_rows>=p_rows OR used_reads+2>p_reads THEN
            RAISE EXCEPTION 'role retention secondary source budget exhausted' USING ERRCODE='54000';
        END IF;
        IF EXISTS(SELECT FROM ONLY kaname.access_bindings b JOIN ONLY kaname.access_binding_emitted_tuples l ON l.binding_id=b.id
          WHERE b.role_id=sid AND l.source='member' AND (l.object,l.member_object_type,l.member_object_id)
            IS DISTINCT FROM ('iam_role:'||sid,'iam.role',sid)) THEN
            RETURN NULL;
        END IF;
        used_rows:=used_rows+1;used_reads:=used_reads+2;
    END IF;
$previous$,$changed$    IF EXISTS(SELECT FROM ONLY kaname.resource_parent_edge WHERE parent_type IN ('iam_role','iam.role') AND parent_id=sid) THEN
        RETURN NULL;
    END IF;
$changed$),
jsonb_build_array($previous$    rule_change:=previous->'rules' IS DISTINCT FROM expected->'rules';
    scope:=kaname._authority_role_gen1_scope_v1(previous,true);
$previous$,$changed$    scope:=kaname._authority_role_gen1_scope_v1(previous,true);
$changed$),
jsonb_build_array($previous$       OR previous->'access_labels' IS NOT DISTINCT FROM expected->'access_labels' THEN
$previous$,$changed$       OR previous->'access_labels' IS NOT DISTINCT FROM expected->'access_labels'
       OR previous->'rules' IS DISTINCT FROM expected->'rules' THEN
$changed$),
jsonb_build_array($previous$    used_rows integer:=22; used_reads integer:=6; work integer;
    rule_change boolean; projection jsonb; selectors jsonb; selector_count integer; projection_work integer:=0;
    desired_index jsonb; role_key text; selector_key text;
$previous$,$changed$    used_rows integer:=22; used_reads integer:=6; work integer;
$changed$)
)),
        ('_authority_sequence_complete_v3()','39271297da7c5d22b69c974ef765e8b7d4963147eff28bf6f54bc5b3e84efe46','36bbee5adceb061f8c884b2d1ce18557fcfc318c949baaa563db789561dd06b3',jsonb_build_array(
jsonb_build_array($previous$  RAISE EXCEPTION 'selected sequence program is incomplete' USING ERRCODE='42501';END IF;
 IF program->>'family'='role' THEN
  PERFORM kaname._authority_role_retention_projection_complete_v1((program->>'nonce')::uuid);
 END IF;
$previous$,$changed$  RAISE EXCEPTION 'selected sequence program is incomplete' USING ERRCODE='42501';END IF;
$changed$)
))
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

DROP TRIGGER authority_role_retention_projection_closed ON kaname.role_rule_selectors;
DROP FUNCTION kaname._authority_role_retention_projection_closed_v1();
DROP FUNCTION kaname._authority_role_retention_projection_complete_v1(uuid);
DROP FUNCTION kaname._authority_role_retention_selectors_v1(jsonb,jsonb,jsonb,integer);
