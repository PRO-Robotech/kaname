-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md (П3, S12г–S12ж)
-- Проверка точечной выдачи чтения проекта сохраняет глобальный guard,
-- прежний RR verifier и общий протокол применения программы.

-- +goose Up
SET LOCAL lock_timeout = '10s';
SELECT kaname.authority_protocol_require_owner();
SELECT pg_catalog.pg_advisory_xact_lock(1262569283,0);

-- +goose StatementBegin
-- Вызывается только из owner compiler после проверки полного source index.
-- Чтения исходных строк, включая два поиска по PK, уже учтены компилятором.
-- Координаты выводятся из проверенных строк, без обхода аккаунтов и проектов.
CREATE FUNCTION kaname._authority_binding_stage_target_project_coordinates_v1(
    p_index jsonb,p_binding jsonb,p_role_projection jsonb,p_rows integer)
RETURNS jsonb
LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $coordinates$
DECLARE
    binding_id text:=p_binding->>'id';
    scope_id text:=p_binding->>'resource_id';
    role_id text:=p_binding->>'role_id';
    subject_id text:=p_binding->>'subject_id';
    issuer_id text:=p_binding->>'granted_by_user_id';
    target_items jsonb:=p_binding#>'{target,resources}';
    target_id text:=target_items->0->>'id';
    issued_subjects jsonb;
    role_row jsonb;
    authored_rules jsonb;
    rule_row jsonb;
    names jsonb;
    selector_rows jsonb;
    selector_row jsonb;
    account_rows jsonb;
    project_rows jsonb;
    user_rows jsonb;
    issuer_rows jsonb;
    membership_rows jsonb;
    members jsonb;
    ledger jsonb;
    coordinates jsonb;
BEGIN
    IF p_binding->>'scope' IS DISTINCT FROM '2'
       OR p_binding->>'resource_type' IS DISTINCT FROM 'account'
       OR p_binding->>'status' IS DISTINCT FROM 'ACTIVE'
       OR p_binding->>'revoked_at' IS NOT NULL
       OR p_binding->>'delegation_id' IS NOT NULL
       OR p_binding->>'granted_relation' IS DISTINCT FROM ''
       OR p_binding->>'subject_type' IS DISTINCT FROM 'user'
       OR coalesce(subject_id,'') IN ('','*') OR coalesce(issuer_id,'')=''
       OR coalesce(scope_id,'')='' OR coalesce(role_id,'')=''
       OR p_binding#>'{target,allInScope}'='true'::jsonb
       OR jsonb_typeof(target_items) IS DISTINCT FROM 'array'
       OR jsonb_typeof(target_items->0->'id') IS DISTINCT FROM 'string'
       OR target_items->0->'type' IS DISTINCT FROM '"iam.project"'::jsonb
       OR target_items->1 IS NOT NULL OR coalesce(target_id,'')='' THEN
        RAISE EXCEPTION 'ineligible target project binding carrier' USING ERRCODE='42501';
    END IF;

    issued_subjects:=kaname._authority_resource_require_capture_v2(p_index,9,'binding',binding_id)->'states';
    IF jsonb_array_length(issued_subjects)<>1
       OR (issued_subjects#>>'{0,2,binding_id}',issued_subjects#>>'{0,2,subject_type}',issued_subjects#>>'{0,2,subject_id}')
          IS DISTINCT FROM (binding_id,'user'::text,subject_id) THEN
        RAISE EXCEPTION 'ineligible target project binding subject' USING ERRCODE='42501';
    END IF;

    role_row:=kaname._authority_resource_require_capture_v2(p_index,12,'role',role_id)->'states'->0->2;
    authored_rules:=role_row->'rules';
    rule_row:=authored_rules->0;
    names:=coalesce(nullif(rule_row->'resource_names','null'::jsonb),'[]'::jsonb);
    selector_rows:=kaname._authority_resource_require_capture_v2(p_index,13,'role',role_id)->'states';
    selector_row:=selector_rows->0->2;
    IF role_row->>'account_id' IS DISTINCT FROM scope_id
       OR role_row->'live' IS DISTINCT FROM 'true'::jsonb
       OR jsonb_typeof(authored_rules) IS DISTINCT FROM 'array' OR authored_rules->1 IS NOT NULL
       OR rule_row->'module' IS DISTINCT FROM '"iam"'::jsonb
       OR rule_row->'resources' IS DISTINCT FROM '["project"]'::jsonb
       OR rule_row->'verbs' IS DISTINCT FROM '["get"]'::jsonb
       OR coalesce(nullif(rule_row->'children','null'::jsonb),'[]'::jsonb)<>'[]'::jsonb
       OR coalesce(nullif(rule_row->'match_labels','null'::jsonb),'{}'::jsonb)<>'{}'::jsonb
       OR coalesce(nullif(rule_row->'match_access_labels','null'::jsonb),'{}'::jsonb)<>'{}'::jsonb
       OR coalesce(rule_row->'created_by_subject','false'::jsonb)<>'false'::jsonb
       OR p_role_projection->'types' IS DISTINCT FROM '["iam.project"]'::jsonb
       OR jsonb_array_length(selector_rows)<>1
       OR selector_row->>'role_id' IS DISTINCT FROM role_id
       OR selector_row->'live' IS DISTINCT FROM 'true'::jsonb
       OR selector_row->'object_types' IS DISTINCT FROM '["iam.project"]'::jsonb
       OR selector_row->'verbs_by_type' IS DISTINCT FROM '{"iam.project":["get"]}'::jsonb
       OR selector_row->>'container_type' IS NOT NULL
       OR selector_row->'created_by_subject' IS DISTINCT FROM 'false'::jsonb
       OR selector_row->'match_labels' IS DISTINCT FROM '{}'::jsonb
       OR selector_row->'match_access_labels' IS DISTINCT FROM '{}'::jsonb
       OR selector_row->'resource_names' IS DISTINCT FROM names
       OR NOT coalesce((selector_row->>'arm'='anchor' AND names='[]'::jsonb)
                       OR (selector_row->>'arm'='names' AND names=jsonb_build_array(target_id)),false) THEN
        RAISE EXCEPTION 'ineligible target project binding rule' USING ERRCODE='42501';
    END IF;

    account_rows:=kaname._authority_resource_require_capture_v2(p_index,30,'iam.account',scope_id)->'states';
    project_rows:=kaname._authority_resource_require_capture_v2(p_index,30,'iam.project',target_id)->'states';
    user_rows:=kaname._authority_resource_require_capture_v2(p_index,30,'iam.user',subject_id)->'states';
    issuer_rows:=kaname._authority_resource_require_capture_v2(p_index,30,'iam.user',issuer_id)->'states';
    membership_rows:=kaname._authority_resource_require_capture_v2(p_index,31,'iam.user',subject_id)->'states';
    IF jsonb_array_length(account_rows)<>1 OR account_rows#>>'{0,2,id}' IS DISTINCT FROM scope_id
       OR jsonb_array_length(project_rows)<>1
       OR (project_rows#>>'{0,2,id}',project_rows#>>'{0,2,account_id}') IS DISTINCT FROM (target_id,scope_id)
       OR jsonb_array_length(user_rows)<>1
       OR (user_rows#>>'{0,2,id}',user_rows#>>'{0,2,invite_status}') IS DISTINCT FROM (subject_id,'ACTIVE'::text)
       OR jsonb_array_length(issuer_rows)<>1 OR issuer_rows#>>'{0,2,id}' IS DISTINCT FROM issuer_id
       OR NOT EXISTS (SELECT FROM jsonb_array_elements(membership_rows) m
                      WHERE (m#>>'{2,user_id}',m#>>'{2,account_id}',m#>>'{2,state}')=(subject_id,scope_id,'ACTIVE'::text)) THEN
        RAISE EXCEPTION 'ineligible target project binding dependencies' USING ERRCODE='42501';
    END IF;

    coordinates:=jsonb_build_object(
        jsonb_build_array('iam.account',scope_id)::text,true,
        jsonb_build_array('iam.project',target_id)::text,true);
    members:=kaname._authority_resource_require_capture_v2(p_index,10,'binding',binding_id)->'states';
    ledger:=kaname._authority_resource_require_capture_v2(p_index,11,'binding',binding_id)->'states';
    -- Exact target and rule, without container/nested/class effects, give
    -- an empty desired set elsewhere. Check the complete historical sets
    -- separately: a REJECTED or ledger-only coordinate still precludes this path.
    IF EXISTS (SELECT FROM jsonb_array_elements(members) m
               WHERE NOT (coordinates ? jsonb_build_array(m#>>'{2,object_type}',m#>>'{2,object_id}')::text))
       OR EXISTS (SELECT FROM jsonb_array_elements(ledger) l
                  WHERE (l#>>'{2,member_object_type}',l#>>'{2,member_object_id}') IS DISTINCT FROM (''::text,''::text)
                    AND NOT (coordinates ? jsonb_build_array(l#>>'{2,member_object_type}',l#>>'{2,member_object_id}')::text)) THEN
        RAISE EXCEPTION 'target project binding has a retained coordinate' USING ERRCODE='42501';
    END IF;
    IF p_rows<2 THEN
        RAISE EXCEPTION 'target project binding coordinate budget exceeded' USING ERRCODE='54000';
    END IF;
    RETURN coordinates;
END;
$coordinates$;

-- Reuse the verified compiler body for all source predicates, the pinned
-- catalog, per-coordinate diff, the command program, and its owner snapshot.
-- Derive a separate entry so the complete compiler and v5 remain callable.
DO $capture$
DECLARE
    predecessor constant regprocedure:='kaname.authority_binding_stage_sequence_capture_v3(jsonb,text[],jsonb,integer,integer)'::regprocedure;
    body text;
    edit text[];
BEGIN
    SELECT p.prosrc INTO body FROM pg_proc p
    WHERE p.oid=predecessor AND p.proowner=current_user::regrole AND p.prokind='f'
      AND p.prolang=(SELECT l.oid FROM pg_language l WHERE l.lanname='plpgsql')
      AND p.prosecdef AND p.provolatile='v' AND p.proparallel='u' AND p.proretset
      AND p.prorettype='record'::regtype AND p.pronargdefaults=0 AND p.provariadic=0
      AND NOT (p.proisstrict OR p.proleakproof)
      AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'];
    IF encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM
       '7979b44c22e4afcafa81cf1e54c3c9a743259585212cb41f817c2e7ee8ab7907' THEN
        RAISE EXCEPTION 'unexpected target project binding compiler predecessor' USING ERRCODE='55000';
    END IF;

    FOREACH edit SLICE 1 IN ARRAY ARRAY[
        ARRAY[$old$subjects integer;types text[]:=ARRAY[]::text[];$old$,$new$subjects integer;$new$],
        ARRAY[$old$ narrow boolean;global_scope boolean;$old$,$new$ global_scope boolean;$new$],
        ARRAY[$old$BEGIN
 IF current_setting('transaction_isolation')<>'repeatable read'$old$,$new$BEGIN
 IF octet_length(p_input::text)>67108864 THEN
  RAISE EXCEPTION 'target project binding input byte budget exceeded' USING ERRCODE='54000';END IF;
 IF p_accounts IS NOT NULL OR current_setting('transaction_isolation')<>'repeatable read'$new$],
        ARRAY[$old$ OR jsonb_array_length(p_input->'coordinates')>100000 OR octet_length(p_input::text)>67108864 THEN$old$,
              $new$ OR jsonb_array_length(p_input->'coordinates')>100000 THEN$new$],
        ARRAY[$old$ IF NOT has_database_privilege(invoker,current_database(),'TEMP') OR NOT has_table_privilege(invoker,'kaname.authority_semantic_identity','SELECT') THEN$old$,
              $new$ IF NOT has_function_privilege(invoker,'kaname.authority_binding_stage_sequence_capture_v3(jsonb,text[],jsonb,integer,integer)','EXECUTE')
 OR NOT has_table_privilege(invoker,'kaname.active_account_ids','SELECT')
 OR NOT has_database_privilege(invoker,current_database(),'TEMP')
 OR NOT has_table_privilege(invoker,'kaname.authority_semantic_identity','SELECT') THEN$new$],
        ARRAY[$old$ SELECT coalesce(array_agg(DISTINCT value),'{}'::text[]) INTO types FROM (
  SELECT jsonb_array_elements_text(role_projection->'types') value
  UNION SELECT value->2->>'object_type' FROM jsonb_array_elements(members->'states')
  UNION SELECT 'iam.'||(binding->>'resource_type') WHERE role_projection->'has_selectors'='true'::jsonb) q;
 narrow:=binding->>'resource_type'='account' AND jsonb_array_length(coalesce(nullif(binding#>'{target,resources}','null'::jsonb),'[]'::jsonb))=0
  AND role_projection->'has_nonanchor'='false'::jsonb;$old$,
              $new$ SELECT kaname._authority_binding_stage_target_project_coordinates_v1(source_index,binding,role_projection,p_rows-used_rows)
  AS coordinates INTO STRICT actual;
 used_rows:=used_rows+2;$new$],
        ARRAY[$old$ global_scope:=NOT narrow;accounts:=CASE WHEN narrow THEN ARRAY[binding->>'resource_id'] ELSE NULL END;
 SELECT * INTO STRICT actual FROM kaname._authority_binding_stage_coordinates_v3(binding,types,narrow,invoker,p_rows-used_rows,p_reads-used_reads);
 used_rows:=used_rows+actual.logical_rows;used_reads:=used_reads+actual.logical_reads;$old$,
              $new$ global_scope:=true;accounts:=NULL;
 used_reads:=used_reads+1;
 IF used_reads>p_reads THEN RAISE EXCEPTION 'target project binding scope read budget exceeded' USING ERRCODE='54000';END IF;
 PERFORM 1 FROM kaname.active_account_ids a WHERE a.account_id=binding->>'resource_id';
 IF NOT FOUND THEN RAISE EXCEPTION 'ineligible target project binding account' USING ERRCODE='42501';END IF;
 used_rows:=used_rows+1;
 IF used_rows>p_rows THEN RAISE EXCEPTION 'target project binding scope row budget exceeded' USING ERRCODE='54000';END IF;$new$],
        ARRAY[$old$ IF accounts IS DISTINCT FROM p_accounts OR kaname.authority_binding_epoch_read(accounts) IS DISTINCT FROM p_epochs THEN$old$,
              $new$ used_rows:=used_rows+1;used_reads:=used_reads+1;
 IF used_rows>p_rows OR used_reads>p_reads THEN RAISE EXCEPTION 'target project binding epoch budget exceeded' USING ERRCODE='54000';END IF;
 IF accounts IS DISTINCT FROM p_accounts OR kaname.authority_binding_epoch_read(accounts) IS DISTINCT FROM p_epochs THEN$new$],
        ARRAY[$old$     narrow AND role_capture->'states'->0->2->>'live'='true'$old$,
              $new$     role_capture->'states'->0->2->>'live'='true'$new$]
    ] LOOP
        IF length(body)-length(replace(body,edit[1],''))<>length(edit[1]) THEN
            RAISE EXCEPTION 'unexpected target project binding compiler edit' USING ERRCODE='55000';
        END IF;
        body:=replace(body,edit[1],edit[2]);
    END LOOP;
    EXECUTE format('CREATE FUNCTION kaname.authority_binding_stage_capture_target_project_v1(
        p_input jsonb,p_accounts text[],p_epochs jsonb,p_rows integer,p_reads integer)
        RETURNS TABLE(logical_rows integer,logical_reads integer)
        LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS %L',body);
END;
$capture$;

DO $acl$
DECLARE entry record;
BEGIN
    FOR entry IN
        SELECT p.oid::regprocedure AS signature,a.grantee,r.rolname FROM pg_proc p
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
        LEFT JOIN pg_roles r ON r.oid=a.grantee
        WHERE p.oid IN ('kaname.authority_binding_stage_capture_target_project_v1(jsonb,text[],jsonb,integer,integer)'::regprocedure,
                        'kaname._authority_binding_stage_target_project_coordinates_v1(jsonb,jsonb,jsonb,integer)'::regprocedure)
          AND a.grantee<>p.proowner
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',entry.signature,
            CASE WHEN entry.grantee=0 THEN 'PUBLIC' ELSE quote_ident(entry.rolname) END);
    END LOOP;
END;
$acl$;
GRANT EXECUTE ON FUNCTION kaname.authority_binding_stage_capture_target_project_v1(jsonb,text[],jsonb,integer,integer) TO PUBLIC;
-- +goose StatementEnd

-- +goose Down
SET LOCAL lock_timeout = '10s';
SELECT kaname.authority_protocol_require_owner();
SELECT pg_catalog.pg_advisory_xact_lock(1262569283,0);
DROP FUNCTION kaname.authority_binding_stage_capture_target_project_v1(jsonb,text[],jsonb,integer,integer);
DROP FUNCTION kaname._authority_binding_stage_target_project_coordinates_v1(jsonb,jsonb,jsonb,integer);
