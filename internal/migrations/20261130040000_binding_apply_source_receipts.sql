-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_access_label_binding_definitions_prepare_v2(
    p_role jsonb, p_role_xmin text, p_role_ctid text,
    p_scope_kind text, p_scope_id text, p_rows integer, p_reads integer, p_receipts boolean
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    projection jsonb;
    definition_ids uuid[];
    wanted_count integer;
    captured_count integer;
    definition jsonb;
    witnesses jsonb;
    questions jsonb;
    used_rows integer;
    used_reads integer;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'binding definition preparation requires READ COMMITTED'
            USING ERRCODE='25001';
    END IF;
    IF p_rows IS NULL OR p_rows NOT BETWEEN 0 AND 100000
       OR p_reads IS NULL OR p_reads NOT BETWEEN 0 AND 4096 THEN
        RAISE EXCEPTION 'binding definition preparation budget is absent'
            USING ERRCODE='54000';
    END IF;
    IF jsonb_typeof(p_role) IS DISTINCT FROM 'object'
       OR coalesce(p_role->>'id','')='' THEN
        RAISE EXCEPTION 'binding definition preparation requires an actual role'
            USING ERRCODE='23514';
    END IF;
    IF octet_length(p_role::text)>33554432 THEN
        RAISE EXCEPTION 'binding definition preparation role bound exceeded'
            USING ERRCODE='54000';
    END IF;

    -- Только вычисление из уже прочитанной owner-строки, без нового source
    -- scan. Нулевой cap допускает лишь пустое множество actual apply.
    SELECT coalesce(jsonb_agg(jsonb_build_array(c.rule_fp,c.definition_id)
        ORDER BY c.rule_fp COLLATE "C",c.definition_id),'[]'::jsonb)
    INTO projection
    FROM kaname.authority_access_label_role_compile_v1(p_role->'rules') c;
    IF projection='[]'::jsonb THEN
        RETURN jsonb_build_object('projection',projection,'definitions','[]'::jsonb,
            'questions','[]'::jsonb,'rows',0,'reads',0);
    END IF;
    IF p_role->'live' IS DISTINCT FROM 'true'::jsonb
       OR coalesce(p_role_xmin,'')='' OR coalesce(p_role_ctid,'')=''
       OR p_scope_kind IS NULL OR p_scope_kind NOT IN ('cluster','account','project')
       OR coalesce(p_scope_id,'')='' THEN
        RAISE EXCEPTION 'binding definition preparation lacks locked role or exact scope'
            USING ERRCODE='23514';
    END IF;

    SELECT array_agg(id ORDER BY id) INTO definition_ids FROM (
        SELECT DISTINCT (value->>1)::uuid AS id
        FROM jsonb_array_elements(projection) ORDER BY 1 LIMIT 2049
    ) distinct_ids;
    wanted_count:=cardinality(definition_ids);
    -- Compile, один batch capture, затем D exact holds. Новый scan роли
    -- отсутствует: p_role/stamps получены outer SELECT под FOR SHARE.
    used_rows:=jsonb_array_length(projection)+2*wanted_count;
    used_reads:=2+wanted_count;
    -- The count comes from the actual role projection, before the first definition row lock.
    IF p_receipts THEN
        used_rows:=used_rows+16+4*wanted_count;
        used_reads:=used_reads+16;
    END IF;
    IF jsonb_array_length(projection)>16384 OR wanted_count>2048
       OR used_rows>p_rows OR used_reads>p_reads THEN
        RAISE EXCEPTION 'binding definition preparation prepaid budget exceeded'
            USING ERRCODE='54000';
    END IF;

    -- Первичное удержание всех строк идёт в UUID-порядке, до final clock.
    -- Один batch и одна агрегация вместо пересборки двух растущих JSON arrays
    -- на каждом определении. FOR SHARE находится внутри materialized capture;
    -- внешняя агрегация не меняет порядок row locking.
    WITH captured AS MATERIALIZED (
        SELECT d.id,d.scope_kind,d.scope_id,d.module,d.resource,d.label_key,
            d.revision,d.xmin::text AS row_xmin,d.ctid::text AS row_ctid,
            d.scope_kind=p_scope_kind AND d.scope_id=p_scope_id AS applicable
        FROM kaname.authority_access_label_definition d
        WHERE d.id=ANY(definition_ids) ORDER BY d.id FOR SHARE OF d
    )
    SELECT count(*)::integer,
        coalesce(jsonb_agg(jsonb_build_object(
            'id',d.id,'scope_kind',d.scope_kind,'scope_id',d.scope_id,
            'module',d.module,'resource',d.resource,'label_key',d.label_key,
            'revision',d.revision,'xmin',d.row_xmin,'ctid',d.row_ctid,
            'applicable',d.applicable) ORDER BY d.id),'[]'::jsonb),
        coalesce(jsonb_agg(jsonb_build_object(
            'scope_kind',p_scope_kind,'scope_id',p_scope_id,'definition_id',d.id)
            ORDER BY d.id) FILTER (WHERE d.applicable),'[]'::jsonb)
    INTO captured_count,witnesses,questions FROM captured d;
    IF captured_count<>wanted_count THEN
        RAISE EXCEPTION 'binding definition preparation definition is absent'
            USING ERRCODE='23503';
    END IF;

    -- Reuse exact revision verifier: он повторяет координаты уже held rows,
    -- не вводит второй порядок или новые waits после batch FOR SHARE.
    FOR definition IN SELECT value FROM jsonb_array_elements(witnesses)
        ORDER BY (value->>'id')::uuid LOOP
        IF NOT kaname.authority_access_label_definition_hold_v1(
            definition->>'scope_kind',definition->>'scope_id',definition->>'module',
            definition->>'resource',definition->>'label_key',(definition->>'id')::uuid,
            (definition->>'revision')::bigint,definition->>'xmin',definition->>'ctid',NULL) THEN
            RAISE EXCEPTION 'binding definition preparation definition revision changed'
                USING ERRCODE='40001';
        END IF;
    END LOOP;
    RETURN jsonb_build_object('role_id',p_role->>'id',
        'role_digest',encode(sha256(convert_to(p_role::text,'UTF8')),'hex'),
        'role_xmin',p_role_xmin,'role_ctid',p_role_ctid,
        'scope_kind',p_scope_kind,'scope_id',p_scope_id,
        'projection',projection,'definitions',witnesses,'questions',questions,
        'rows',used_rows,'reads',used_reads);
END;
$$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $$
DECLARE grantee record;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    REVOKE ALL ON FUNCTION kaname._authority_access_label_binding_definitions_prepare_v2(jsonb,text,text,text,text,integer,integer,boolean) FROM PUBLIC;
    FOR grantee IN SELECT DISTINCT r.rolname FROM pg_proc p
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
        JOIN pg_roles r ON r.oid=a.grantee
        WHERE p.oid='kaname._authority_access_label_binding_definitions_prepare_v2(jsonb,text,text,text,text,integer,integer,boolean)'::regprocedure
          AND a.grantee<>p.proowner
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION kaname._authority_access_label_binding_definitions_prepare_v2(jsonb,text,text,text,text,integer,integer,boolean) FROM %I',grantee.rolname);
    END LOOP;
END;
$$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $binding_receipts$
DECLARE
    item record;
    edit jsonb;
    fn regprocedure;
    original text;
    updated text;
    definition text;
    needle text;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding apply storage is incompatible before migration' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('authority_access_label_binding_definitions_prepare_v1(jsonb,text,text,text,text,integer,integer)','8127b1758d4ce9f8bfda917bb4bcc0bc292972aede72c22d7ba137289ec2b972','7829f17cc01d211fd8944371e68cf616a51261a99d2be4d150420618189156c0',
         jsonb_build_array(
          jsonb_build_array($body$
DECLARE
    projection jsonb;
    definition_ids uuid[];
    wanted_count integer;
    captured_count integer;
    definition jsonb;
    witnesses jsonb;
    questions jsonb;
    used_rows integer;
    used_reads integer;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'binding definition preparation requires READ COMMITTED'
            USING ERRCODE='25001';
    END IF;
    IF p_rows IS NULL OR p_rows NOT BETWEEN 0 AND 100000
       OR p_reads IS NULL OR p_reads NOT BETWEEN 0 AND 4096 THEN
        RAISE EXCEPTION 'binding definition preparation budget is absent'
            USING ERRCODE='54000';
    END IF;
    IF jsonb_typeof(p_role) IS DISTINCT FROM 'object'
       OR coalesce(p_role->>'id','')='' THEN
        RAISE EXCEPTION 'binding definition preparation requires an actual role'
            USING ERRCODE='23514';
    END IF;
    IF octet_length(p_role::text)>33554432 THEN
        RAISE EXCEPTION 'binding definition preparation role bound exceeded'
            USING ERRCODE='54000';
    END IF;

    -- Только вычисление из уже прочитанной owner-строки, без нового source
    -- scan. Нулевой cap допускает лишь пустое множество actual apply.
    SELECT coalesce(jsonb_agg(jsonb_build_array(c.rule_fp,c.definition_id)
        ORDER BY c.rule_fp COLLATE "C",c.definition_id),'[]'::jsonb)
    INTO projection
    FROM kaname.authority_access_label_role_compile_v1(p_role->'rules') c;
    IF projection='[]'::jsonb THEN
        RETURN jsonb_build_object('projection',projection,'definitions','[]'::jsonb,
            'questions','[]'::jsonb,'rows',0,'reads',0);
    END IF;
    IF p_role->'live' IS DISTINCT FROM 'true'::jsonb
       OR coalesce(p_role_xmin,'')='' OR coalesce(p_role_ctid,'')=''
       OR p_scope_kind IS NULL OR p_scope_kind NOT IN ('cluster','account','project')
       OR coalesce(p_scope_id,'')='' THEN
        RAISE EXCEPTION 'binding definition preparation lacks locked role or exact scope'
            USING ERRCODE='23514';
    END IF;

    SELECT array_agg(id ORDER BY id) INTO definition_ids FROM (
        SELECT DISTINCT (value->>1)::uuid AS id
        FROM jsonb_array_elements(projection) ORDER BY 1 LIMIT 2049
    ) distinct_ids;
    wanted_count:=cardinality(definition_ids);
    -- Compile, один batch capture, затем D exact holds. Новый scan роли
    -- отсутствует: p_role/stamps получены outer SELECT под FOR SHARE.
    used_rows:=jsonb_array_length(projection)+2*wanted_count;
    used_reads:=2+wanted_count;
    IF jsonb_array_length(projection)>16384 OR wanted_count>2048
       OR used_rows>p_rows OR used_reads>p_reads THEN
        RAISE EXCEPTION 'binding definition preparation prepaid budget exceeded'
            USING ERRCODE='54000';
    END IF;

    -- Первичное удержание всех строк идёт в UUID-порядке, до final clock.
    -- Один batch и одна агрегация вместо пересборки двух растущих JSON arrays
    -- на каждом определении. FOR SHARE находится внутри materialized capture;
    -- внешняя агрегация не меняет порядок row locking.
    WITH captured AS MATERIALIZED (
        SELECT d.id,d.scope_kind,d.scope_id,d.module,d.resource,d.label_key,
            d.revision,d.xmin::text AS row_xmin,d.ctid::text AS row_ctid,
            d.scope_kind=p_scope_kind AND d.scope_id=p_scope_id AS applicable
        FROM kaname.authority_access_label_definition d
        WHERE d.id=ANY(definition_ids) ORDER BY d.id FOR SHARE OF d
    )
    SELECT count(*)::integer,
        coalesce(jsonb_agg(jsonb_build_object(
            'id',d.id,'scope_kind',d.scope_kind,'scope_id',d.scope_id,
            'module',d.module,'resource',d.resource,'label_key',d.label_key,
            'revision',d.revision,'xmin',d.row_xmin,'ctid',d.row_ctid,
            'applicable',d.applicable) ORDER BY d.id),'[]'::jsonb),
        coalesce(jsonb_agg(jsonb_build_object(
            'scope_kind',p_scope_kind,'scope_id',p_scope_id,'definition_id',d.id)
            ORDER BY d.id) FILTER (WHERE d.applicable),'[]'::jsonb)
    INTO captured_count,witnesses,questions FROM captured d;
    IF captured_count<>wanted_count THEN
        RAISE EXCEPTION 'binding definition preparation definition is absent'
            USING ERRCODE='23503';
    END IF;

    -- Reuse exact revision verifier: он повторяет координаты уже held rows,
    -- не вводит второй порядок или новые waits после batch FOR SHARE.
    FOR definition IN SELECT value FROM jsonb_array_elements(witnesses)
        ORDER BY (value->>'id')::uuid LOOP
        IF NOT kaname.authority_access_label_definition_hold_v1(
            definition->>'scope_kind',definition->>'scope_id',definition->>'module',
            definition->>'resource',definition->>'label_key',(definition->>'id')::uuid,
            (definition->>'revision')::bigint,definition->>'xmin',definition->>'ctid',NULL) THEN
            RAISE EXCEPTION 'binding definition preparation definition revision changed'
                USING ERRCODE='40001';
        END IF;
    END LOOP;
    RETURN jsonb_build_object('role_id',p_role->>'id',
        'role_digest',encode(sha256(convert_to(p_role::text,'UTF8')),'hex'),
        'role_xmin',p_role_xmin,'role_ctid',p_role_ctid,
        'scope_kind',p_scope_kind,'scope_id',p_scope_id,
        'projection',projection,'definitions',witnesses,'questions',questions,
        'rows',used_rows,'reads',used_reads);
END;
$body$,$body$
BEGIN
    RETURN kaname._authority_access_label_binding_definitions_prepare_v2(
        p_role,p_role_xmin,p_role_ctid,p_scope_kind,p_scope_id,p_rows,p_reads,false);
END;
$body$))),
        ('authority_binding_sequence_prepare_v3(text,jsonb)','709cd8ba5f44dba69b801c14acd0f0f534597721b03e3067b150a335791b3f99','aa7d3e5cbd52dddb378053c914d4fb510c66a1e933f991ada3eaab1a0fb32a93',
         jsonb_build_array(
          jsonb_build_array($body$  definition_holds:=kaname.authority_access_label_binding_definitions_prepare_v1(
   role_row,role_xmin,role_ctid,parent->>'resource_type',parent->>'resource_id',prepaid_rows,prepaid_reads);$body$,$body$  definition_holds:=kaname._authority_access_label_binding_definitions_prepare_v2(
   role_row,role_xmin,role_ctid,parent->>'resource_type',parent->>'resource_id',prepaid_rows,prepaid_reads,
   actor IS NOT NULL AND proof->>'writer_contract'='2');$body$),
          jsonb_build_array($body$definition_index jsonb;$body$,$body$definition_index jsonb;source_store oid;$body$),
          jsonb_build_array($body$   frozen:=frozen||jsonb_build_object('access_label_actor',actor,'access_label_definition_index',definition_index);$body$,$body$   frozen:=frozen||jsonb_build_object('access_label_actor',actor,'access_label_definition_index',definition_index);
   IF p_mode='create' AND proof->>'writer_contract'='2' THEN
    source_store:=kaname._authority_access_label_role_source_store_v1();
    INSERT INTO pg_temp.kaname_authority_access_label_role_source(nonce,scope_kind,scope_id,definition_id,satisfied)
     SELECT (proof->>'nonce')::uuid,q->>'scope_kind',q->>'scope_id',(q->>'definition_id')::uuid,false
     FROM jsonb_array_elements(definition_holds->'questions') q;
    frozen:=frozen||jsonb_build_object('binding_source_store_oid',source_store);
   END IF;$body$))),
        ('authority_binding_access_label_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)','357cf67b2575b60fc3d76c653ca56e63fff376265c46db85ce0fa2768c94e923','bccb6bbf25a1e15c5da8bc5e385bf26bc33c42dcca7469ac6098d245b9fb8871',
         jsonb_build_array(
          jsonb_build_array($body$fixed_rows constant integer:=9;fixed_reads constant integer:=8;used_rows integer;$body$,$body$fixed_rows integer:=9;fixed_reads integer:=8;used_rows integer;store_oid oid;$body$),
          jsonb_build_array($body$ definition:=program.frozen#>ARRAY['access_label_definition_index',p_definition::text];$body$,$body$ IF header#>>'{frozen,mode}'='create' THEN
  fixed_rows:=fixed_rows+2;fixed_reads:=fixed_reads+2;
  IF p_rows<fixed_rows+8 OR p_reads<fixed_reads+2 THEN
   RAISE EXCEPTION 'binding apply receipt write budget exhausted' USING ERRCODE='54000';END IF;
 END IF;
 definition:=program.frozen#>ARRAY['access_label_definition_index',p_definition::text];$body$),
          jsonb_build_array($body$'rows',17,'reads',10$body$,$body$'rows',fixed_rows+8,'reads',fixed_reads+2$body$),
          jsonb_build_array($body$ RETURN jsonb_build_object('allowed',verdict->'allowed','rows',used_rows,'reads',fixed_reads+2);$body$,$body$ IF header#>>'{frozen,mode}'='create' AND verdict->'allowed'='true'::jsonb THEN
  store_oid:=(program.frozen->>'binding_source_store_oid')::oid;
  IF store_oid IS NULL OR store_oid IS DISTINCT FROM to_regclass('pg_temp.kaname_authority_access_label_role_source')::oid
   OR NOT EXISTS(SELECT FROM pg_catalog.pg_class c WHERE c.oid=store_oid AND c.relowner=current_user::regrole
    AND c.relnamespace=pg_my_temp_schema() AND c.relpersistence='t' AND c.relkind='r'
    AND NOT (c.relhasrules OR c.relhastriggers OR c.relrowsecurity OR c.relhassubclass)) THEN
   RAISE EXCEPTION 'binding apply source receipt custody differs' USING ERRCODE='42501';END IF;
  UPDATE ONLY pg_temp.kaname_authority_access_label_role_source q SET satisfied=true
   WHERE q.nonce=(proof->>'nonce')::uuid AND q.scope_kind=p_scope_kind AND q.scope_id=p_scope_id AND q.definition_id=p_definition;
  IF NOT FOUND THEN RAISE EXCEPTION 'binding apply receipt point missing' USING ERRCODE='42501';END IF;
 END IF;
 RETURN jsonb_build_object('allowed',verdict->'allowed','rows',used_rows,'reads',fixed_reads+2);$body$))),
        ('authority_protocol_row_guard()','6f7973209b9f2dd87e2734a257d8215054b68a3efd404bb67a2fe59188a0d251','31f886d6383f4c3cad7ab15e24094cdd31f4a3e8a35171ad4dea9ce18ec914a7',
         jsonb_build_array(
          jsonb_build_array($body$scope record; manifest jsonb;$body$,$body$scope record; binding_program record; held jsonb; points jsonb; required jsonb; store_oid oid; manifest jsonb;$body$),
          jsonb_build_array($body$ -- Owner handoff переживает Close и catalog invalidation:$body$,$body$ -- A FULL Binding.Create must match the untouched first effect. Verify its source receipts
 -- before any alternative producer branch can return from this BEFORE trigger.
 IF TG_TABLE_SCHEMA='kaname' AND TG_TABLE_NAME='access_bindings' AND TG_OP='INSERT' THEN
  proof:=kaname.authority_protocol_attestation();
  IF proof->>'writer_contract'='2' AND proof->>'kind'='binding' AND proof->>'purpose'='decision' THEN
   metadata_program:=kaname._authority_sequence_header_v3();
   IF metadata_program->>'family' IS DISTINCT FROM 'binding' OR metadata_program#>>'{frozen,mode}' IS DISTINCT FROM 'create'
    OR jsonb_typeof(metadata_program->'selected') IS DISTINCT FROM 'array' THEN
    RAISE EXCEPTION 'binding insert requires finalized create' USING ERRCODE='42501';END IF;
   SELECT s.frozen,s.decision_at,s.staged_decision_at INTO STRICT binding_program
    FROM pg_temp.kaname_authority_sequence_program s WHERE s.singleton AND s.nonce=(proof->>'nonce')::uuid;
   IF binding_program.frozen->>'id' IS DISTINCT FROM NEW.id OR binding_program.decision_at IS NULL
    OR binding_program.staged_decision_at IS NULL OR binding_program.decision_at<=binding_program.staged_decision_at
    OR binding_program.decision_at IS DISTINCT FROM (proof->>'decision_at')::timestamptz
    OR NOT EXISTS(SELECT FROM pg_temp.kaname_authority_sequence_effects e WHERE e.nonce=(proof->>'nonce')::uuid
      AND e.ordinal=1 AND e.table_name='resource_journal' AND e.selected AND NOT (e.registered OR e.claimed OR e.consumed)
      AND e.origin=jsonb_build_object('table',TG_TABLE_NAME,'operation','INSERT','when','AFTER','old',NULL,'new',to_jsonb(NEW))) THEN
    RAISE EXCEPTION 'binding insert differs from prepared root' USING ERRCODE='42501';END IF;
   held:=binding_program.frozen->'access_label_definition_holds';
   IF held IS NOT NULL THEN
    store_oid:=(binding_program.frozen->>'binding_source_store_oid')::oid;
    IF jsonb_typeof(binding_program.frozen->'access_label_actor') IS DISTINCT FROM 'object'
     OR held->>'role_id' IS DISTINCT FROM NEW.role_id OR held->>'scope_id' IS DISTINCT FROM NEW.resource_id
     OR held->>'scope_kind' IS DISTINCT FROM NEW.resource_type OR jsonb_typeof(held->'questions') IS DISTINCT FROM 'array'
     OR jsonb_typeof(held->'definitions') IS DISTINCT FROM 'array' OR jsonb_array_length(held->'questions') NOT BETWEEN 1 AND 2048
     OR jsonb_array_length(held->'definitions')<>jsonb_array_length(held->'questions')
     OR store_oid IS NULL OR store_oid IS DISTINCT FROM to_regclass('pg_temp.kaname_authority_access_label_role_source')::oid
     OR NOT EXISTS(SELECT FROM pg_catalog.pg_class c WHERE c.oid=store_oid AND c.relowner=current_user::regrole
       AND c.relnamespace=pg_my_temp_schema() AND c.relpersistence='t' AND c.relkind='r'
       AND NOT (c.relhasrules OR c.relhastriggers OR c.relrowsecurity OR c.relhassubclass)) THEN
     RAISE EXCEPTION 'binding insert lacks held source questions' USING ERRCODE='42501';END IF;
    SELECT jsonb_agg(jsonb_build_array(q.nonce,q.scope_kind,q.scope_id,q.definition_id,q.satisfied)
       ORDER BY q.definition_id) INTO points FROM (
      SELECT nonce,scope_kind,scope_id,definition_id,satisfied FROM ONLY pg_temp.kaname_authority_access_label_role_source
       LIMIT jsonb_array_length(held->'questions')+1) q;
    SELECT jsonb_agg(jsonb_build_array((proof->>'nonce')::uuid,q->>'scope_kind',q->>'scope_id',(q->>'definition_id')::uuid,true)
       ORDER BY (q->>'definition_id')::uuid) INTO required FROM jsonb_array_elements(held->'questions') q;
    IF points IS DISTINCT FROM required THEN
     RAISE EXCEPTION 'binding insert source receipts incomplete' USING ERRCODE='42501';END IF;
   END IF;
  END IF;
 END IF;
 -- Owner handoff переживает Close и catalog invalidation:$body$))),
        ('_authority_crud_storage_v3()','7ef41386307dca274cb5e1872f5439e214ff468c5d9411546595b0fe5444a8c8','8c8dc95e71121875d4fc65a2986998e256e2c507273d6c8d3959ad7a0d49e748',
         jsonb_build_array(
          jsonb_build_array($body$ ('authority_access_label_binding_definitions_prepare_v1(jsonb,text,text,text,text,integer,integer)','8127b1758d4ce9f8bfda917bb4bcc0bc292972aede72c22d7ba137289ec2b972',false,'v',true,'private'),$body$,$body$ ('authority_access_label_binding_definitions_prepare_v1(jsonb,text,text,text,text,integer,integer)','7829f17cc01d211fd8944371e68cf616a51261a99d2be4d150420618189156c0',false,'v',true,'private'),
 ('_authority_access_label_binding_definitions_prepare_v2(jsonb,text,text,text,text,integer,integer,boolean)','85d0e8107be9c344a114240d4270e2b56fd7510801616210d0b5ac2b833494db',false,'v',true,'private'),$body$),
          jsonb_build_array($body$709cd8ba5f44dba69b801c14acd0f0f534597721b03e3067b150a335791b3f99$body$,$body$aa7d3e5cbd52dddb378053c914d4fb510c66a1e933f991ada3eaab1a0fb32a93$body$),
          jsonb_build_array($body$357cf67b2575b60fc3d76c653ca56e63fff376265c46db85ce0fa2768c94e923$body$,$body$bccb6bbf25a1e15c5da8bc5e385bf26bc33c42dcca7469ac6098d245b9fb8871$body$))),
        ('_authority_full_contract_storage_v3()','df8fce8a7f82e36c9312411b20f28dff48008ff5b1c2961ce8a69cc5900505ca','4d918c7a4d47185f6506ec767beef27e197d051de2ee2efcbeba996b067b39f1',
         jsonb_build_array(
          jsonb_build_array($body$7ef41386307dca274cb5e1872f5439e214ff468c5d9411546595b0fe5444a8c8$body$,$body$8c8dc95e71121875d4fc65a2986998e256e2c507273d6c8d3959ad7a0d49e748$body$),
          jsonb_build_array($body$6f7973209b9f2dd87e2734a257d8215054b68a3efd404bb67a2fe59188a0d251$body$,$body$31f886d6383f4c3cad7ab15e24094cdd31f4a3e8a35171ad4dea9ce18ec914a7$body$))),
        ('authority_metadata_service_account_access_label_ready_v1()','b7f4ac873f56e317641ad3a4472664a8a1e84e04961b5b26226512191903ec07','c4759944f4ead8f158486f4a04c528ac80c270d4facd87a67abfee069d79e0c7',
         jsonb_build_array(
          jsonb_build_array($body$7ef41386307dca274cb5e1872f5439e214ff468c5d9411546595b0fe5444a8c8$body$,$body$8c8dc95e71121875d4fc65a2986998e256e2c507273d6c8d3959ad7a0d49e748$body$),
          jsonb_build_array($body$df8fce8a7f82e36c9312411b20f28dff48008ff5b1c2961ce8a69cc5900505ca$body$,$body$4d918c7a4d47185f6506ec767beef27e197d051de2ee2efcbeba996b067b39f1$body$),
          jsonb_build_array($body$6f7973209b9f2dd87e2734a257d8215054b68a3efd404bb67a2fe59188a0d251$body$,$body$31f886d6383f4c3cad7ab15e24094cdd31f4a3e8a35171ad4dea9ce18ec914a7$body$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)','069df6f1386cacd3b51ab1b0303dfb811732beca5e0dac553762bb09d0298722','2ee2ce25079764e4b4a7e683ad72552d3d0688a673b665a046a1d459368d3140',
         jsonb_build_array(
          jsonb_build_array($body$df8fce8a7f82e36c9312411b20f28dff48008ff5b1c2961ce8a69cc5900505ca$body$,$body$4d918c7a4d47185f6506ec767beef27e197d051de2ee2efcbeba996b067b39f1$body$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','4c4ae8f1b368f98ac89901530c151eb181ccb2c5681c65b56ca7adf0c314cdd9','f26263dc1dfcd61944f33904dafa4b7d7cea85a9dd09dbeb525c5370296f0122',
         jsonb_build_array(
          jsonb_build_array($body$069df6f1386cacd3b51ab1b0303dfb811732beca5e0dac553762bb09d0298722$body$,$body$2ee2ce25079764e4b4a7e683ad72552d3d0688a673b665a046a1d459368d3140$body$)))
    ) AS patches(signature,old_hash,new_hash,edits) LOOP
        fn:=pg_catalog.to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_catalog.pg_get_functiondef(p.oid) INTO STRICT original,definition
        FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.old_hash
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'binding apply source % changed', item.signature USING ERRCODE='55000';
        END IF;
        updated:=original;
        FOR edit IN SELECT value FROM pg_catalog.jsonb_array_elements(item.edits) LOOP
            needle:=edit->>0;
            IF octet_length(updated)-octet_length(replace(updated,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'binding apply source edit is ambiguous for %', item.signature USING ERRCODE='55000';
            END IF;
            updated:=replace(updated,needle,edit->>1);
        END LOOP;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(updated,'UTF8')),'hex') IS DISTINCT FROM item.new_hash THEN
            RAISE EXCEPTION 'binding apply body does not match its hash for %', item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,original,updated);
        IF (SELECT pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')
            FROM pg_catalog.pg_proc p WHERE p.oid=fn) IS DISTINCT FROM item.new_hash THEN
            RAISE EXCEPTION 'installed binding apply body differs for %', item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding apply storage is incompatible after migration' USING ERRCODE='55000';
    END IF;
END;
$binding_receipts$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
DO $binding_receipts$
DECLARE
    item record;
    edit jsonb;
    fn regprocedure;
    original text;
    updated text;
    definition text;
    needle text;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding apply storage is incompatible before migration' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','f26263dc1dfcd61944f33904dafa4b7d7cea85a9dd09dbeb525c5370296f0122','4c4ae8f1b368f98ac89901530c151eb181ccb2c5681c65b56ca7adf0c314cdd9',
         jsonb_build_array(
          jsonb_build_array($body$2ee2ce25079764e4b4a7e683ad72552d3d0688a673b665a046a1d459368d3140$body$,$body$069df6f1386cacd3b51ab1b0303dfb811732beca5e0dac553762bb09d0298722$body$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)','2ee2ce25079764e4b4a7e683ad72552d3d0688a673b665a046a1d459368d3140','069df6f1386cacd3b51ab1b0303dfb811732beca5e0dac553762bb09d0298722',
         jsonb_build_array(
          jsonb_build_array($body$4d918c7a4d47185f6506ec767beef27e197d051de2ee2efcbeba996b067b39f1$body$,$body$df8fce8a7f82e36c9312411b20f28dff48008ff5b1c2961ce8a69cc5900505ca$body$))),
        ('authority_metadata_service_account_access_label_ready_v1()','c4759944f4ead8f158486f4a04c528ac80c270d4facd87a67abfee069d79e0c7','b7f4ac873f56e317641ad3a4472664a8a1e84e04961b5b26226512191903ec07',
         jsonb_build_array(
          jsonb_build_array($body$31f886d6383f4c3cad7ab15e24094cdd31f4a3e8a35171ad4dea9ce18ec914a7$body$,$body$6f7973209b9f2dd87e2734a257d8215054b68a3efd404bb67a2fe59188a0d251$body$),
          jsonb_build_array($body$4d918c7a4d47185f6506ec767beef27e197d051de2ee2efcbeba996b067b39f1$body$,$body$df8fce8a7f82e36c9312411b20f28dff48008ff5b1c2961ce8a69cc5900505ca$body$),
          jsonb_build_array($body$8c8dc95e71121875d4fc65a2986998e256e2c507273d6c8d3959ad7a0d49e748$body$,$body$7ef41386307dca274cb5e1872f5439e214ff468c5d9411546595b0fe5444a8c8$body$))),
        ('_authority_full_contract_storage_v3()','4d918c7a4d47185f6506ec767beef27e197d051de2ee2efcbeba996b067b39f1','df8fce8a7f82e36c9312411b20f28dff48008ff5b1c2961ce8a69cc5900505ca',
         jsonb_build_array(
          jsonb_build_array($body$31f886d6383f4c3cad7ab15e24094cdd31f4a3e8a35171ad4dea9ce18ec914a7$body$,$body$6f7973209b9f2dd87e2734a257d8215054b68a3efd404bb67a2fe59188a0d251$body$),
          jsonb_build_array($body$8c8dc95e71121875d4fc65a2986998e256e2c507273d6c8d3959ad7a0d49e748$body$,$body$7ef41386307dca274cb5e1872f5439e214ff468c5d9411546595b0fe5444a8c8$body$))),
        ('_authority_crud_storage_v3()','8c8dc95e71121875d4fc65a2986998e256e2c507273d6c8d3959ad7a0d49e748','7ef41386307dca274cb5e1872f5439e214ff468c5d9411546595b0fe5444a8c8',
         jsonb_build_array(
          jsonb_build_array($body$bccb6bbf25a1e15c5da8bc5e385bf26bc33c42dcca7469ac6098d245b9fb8871$body$,$body$357cf67b2575b60fc3d76c653ca56e63fff376265c46db85ce0fa2768c94e923$body$),
          jsonb_build_array($body$aa7d3e5cbd52dddb378053c914d4fb510c66a1e933f991ada3eaab1a0fb32a93$body$,$body$709cd8ba5f44dba69b801c14acd0f0f534597721b03e3067b150a335791b3f99$body$),
          jsonb_build_array($body$ ('authority_access_label_binding_definitions_prepare_v1(jsonb,text,text,text,text,integer,integer)','7829f17cc01d211fd8944371e68cf616a51261a99d2be4d150420618189156c0',false,'v',true,'private'),
 ('_authority_access_label_binding_definitions_prepare_v2(jsonb,text,text,text,text,integer,integer,boolean)','85d0e8107be9c344a114240d4270e2b56fd7510801616210d0b5ac2b833494db',false,'v',true,'private'),$body$,$body$ ('authority_access_label_binding_definitions_prepare_v1(jsonb,text,text,text,text,integer,integer)','8127b1758d4ce9f8bfda917bb4bcc0bc292972aede72c22d7ba137289ec2b972',false,'v',true,'private'),$body$))),
        ('authority_protocol_row_guard()','31f886d6383f4c3cad7ab15e24094cdd31f4a3e8a35171ad4dea9ce18ec914a7','6f7973209b9f2dd87e2734a257d8215054b68a3efd404bb67a2fe59188a0d251',
         jsonb_build_array(
          jsonb_build_array($body$ -- A FULL Binding.Create must match the untouched first effect. Verify its source receipts
 -- before any alternative producer branch can return from this BEFORE trigger.
 IF TG_TABLE_SCHEMA='kaname' AND TG_TABLE_NAME='access_bindings' AND TG_OP='INSERT' THEN
  proof:=kaname.authority_protocol_attestation();
  IF proof->>'writer_contract'='2' AND proof->>'kind'='binding' AND proof->>'purpose'='decision' THEN
   metadata_program:=kaname._authority_sequence_header_v3();
   IF metadata_program->>'family' IS DISTINCT FROM 'binding' OR metadata_program#>>'{frozen,mode}' IS DISTINCT FROM 'create'
    OR jsonb_typeof(metadata_program->'selected') IS DISTINCT FROM 'array' THEN
    RAISE EXCEPTION 'binding insert requires finalized create' USING ERRCODE='42501';END IF;
   SELECT s.frozen,s.decision_at,s.staged_decision_at INTO STRICT binding_program
    FROM pg_temp.kaname_authority_sequence_program s WHERE s.singleton AND s.nonce=(proof->>'nonce')::uuid;
   IF binding_program.frozen->>'id' IS DISTINCT FROM NEW.id OR binding_program.decision_at IS NULL
    OR binding_program.staged_decision_at IS NULL OR binding_program.decision_at<=binding_program.staged_decision_at
    OR binding_program.decision_at IS DISTINCT FROM (proof->>'decision_at')::timestamptz
    OR NOT EXISTS(SELECT FROM pg_temp.kaname_authority_sequence_effects e WHERE e.nonce=(proof->>'nonce')::uuid
      AND e.ordinal=1 AND e.table_name='resource_journal' AND e.selected AND NOT (e.registered OR e.claimed OR e.consumed)
      AND e.origin=jsonb_build_object('table',TG_TABLE_NAME,'operation','INSERT','when','AFTER','old',NULL,'new',to_jsonb(NEW))) THEN
    RAISE EXCEPTION 'binding insert differs from prepared root' USING ERRCODE='42501';END IF;
   held:=binding_program.frozen->'access_label_definition_holds';
   IF held IS NOT NULL THEN
    store_oid:=(binding_program.frozen->>'binding_source_store_oid')::oid;
    IF jsonb_typeof(binding_program.frozen->'access_label_actor') IS DISTINCT FROM 'object'
     OR held->>'role_id' IS DISTINCT FROM NEW.role_id OR held->>'scope_id' IS DISTINCT FROM NEW.resource_id
     OR held->>'scope_kind' IS DISTINCT FROM NEW.resource_type OR jsonb_typeof(held->'questions') IS DISTINCT FROM 'array'
     OR jsonb_typeof(held->'definitions') IS DISTINCT FROM 'array' OR jsonb_array_length(held->'questions') NOT BETWEEN 1 AND 2048
     OR jsonb_array_length(held->'definitions')<>jsonb_array_length(held->'questions')
     OR store_oid IS NULL OR store_oid IS DISTINCT FROM to_regclass('pg_temp.kaname_authority_access_label_role_source')::oid
     OR NOT EXISTS(SELECT FROM pg_catalog.pg_class c WHERE c.oid=store_oid AND c.relowner=current_user::regrole
       AND c.relnamespace=pg_my_temp_schema() AND c.relpersistence='t' AND c.relkind='r'
       AND NOT (c.relhasrules OR c.relhastriggers OR c.relrowsecurity OR c.relhassubclass)) THEN
     RAISE EXCEPTION 'binding insert lacks held source questions' USING ERRCODE='42501';END IF;
    SELECT jsonb_agg(jsonb_build_array(q.nonce,q.scope_kind,q.scope_id,q.definition_id,q.satisfied)
       ORDER BY q.definition_id) INTO points FROM (
      SELECT nonce,scope_kind,scope_id,definition_id,satisfied FROM ONLY pg_temp.kaname_authority_access_label_role_source
       LIMIT jsonb_array_length(held->'questions')+1) q;
    SELECT jsonb_agg(jsonb_build_array((proof->>'nonce')::uuid,q->>'scope_kind',q->>'scope_id',(q->>'definition_id')::uuid,true)
       ORDER BY (q->>'definition_id')::uuid) INTO required FROM jsonb_array_elements(held->'questions') q;
    IF points IS DISTINCT FROM required THEN
     RAISE EXCEPTION 'binding insert source receipts incomplete' USING ERRCODE='42501';END IF;
   END IF;
  END IF;
 END IF;
 -- Owner handoff переживает Close и catalog invalidation:$body$,$body$ -- Owner handoff переживает Close и catalog invalidation:$body$),
          jsonb_build_array($body$scope record; binding_program record; held jsonb; points jsonb; required jsonb; store_oid oid; manifest jsonb;$body$,$body$scope record; manifest jsonb;$body$))),
        ('authority_binding_access_label_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)','bccb6bbf25a1e15c5da8bc5e385bf26bc33c42dcca7469ac6098d245b9fb8871','357cf67b2575b60fc3d76c653ca56e63fff376265c46db85ce0fa2768c94e923',
         jsonb_build_array(
          jsonb_build_array($body$ IF header#>>'{frozen,mode}'='create' AND verdict->'allowed'='true'::jsonb THEN
  store_oid:=(program.frozen->>'binding_source_store_oid')::oid;
  IF store_oid IS NULL OR store_oid IS DISTINCT FROM to_regclass('pg_temp.kaname_authority_access_label_role_source')::oid
   OR NOT EXISTS(SELECT FROM pg_catalog.pg_class c WHERE c.oid=store_oid AND c.relowner=current_user::regrole
    AND c.relnamespace=pg_my_temp_schema() AND c.relpersistence='t' AND c.relkind='r'
    AND NOT (c.relhasrules OR c.relhastriggers OR c.relrowsecurity OR c.relhassubclass)) THEN
   RAISE EXCEPTION 'binding apply source receipt custody differs' USING ERRCODE='42501';END IF;
  UPDATE ONLY pg_temp.kaname_authority_access_label_role_source q SET satisfied=true
   WHERE q.nonce=(proof->>'nonce')::uuid AND q.scope_kind=p_scope_kind AND q.scope_id=p_scope_id AND q.definition_id=p_definition;
  IF NOT FOUND THEN RAISE EXCEPTION 'binding apply receipt point missing' USING ERRCODE='42501';END IF;
 END IF;
 RETURN jsonb_build_object('allowed',verdict->'allowed','rows',used_rows,'reads',fixed_reads+2);$body$,$body$ RETURN jsonb_build_object('allowed',verdict->'allowed','rows',used_rows,'reads',fixed_reads+2);$body$),
          jsonb_build_array($body$'rows',fixed_rows+8,'reads',fixed_reads+2$body$,$body$'rows',17,'reads',10$body$),
          jsonb_build_array($body$ IF header#>>'{frozen,mode}'='create' THEN
  fixed_rows:=fixed_rows+2;fixed_reads:=fixed_reads+2;
  IF p_rows<fixed_rows+8 OR p_reads<fixed_reads+2 THEN
   RAISE EXCEPTION 'binding apply receipt write budget exhausted' USING ERRCODE='54000';END IF;
 END IF;
 definition:=program.frozen#>ARRAY['access_label_definition_index',p_definition::text];$body$,$body$ definition:=program.frozen#>ARRAY['access_label_definition_index',p_definition::text];$body$),
          jsonb_build_array($body$fixed_rows integer:=9;fixed_reads integer:=8;used_rows integer;store_oid oid;$body$,$body$fixed_rows constant integer:=9;fixed_reads constant integer:=8;used_rows integer;$body$))),
        ('authority_binding_sequence_prepare_v3(text,jsonb)','aa7d3e5cbd52dddb378053c914d4fb510c66a1e933f991ada3eaab1a0fb32a93','709cd8ba5f44dba69b801c14acd0f0f534597721b03e3067b150a335791b3f99',
         jsonb_build_array(
          jsonb_build_array($body$   frozen:=frozen||jsonb_build_object('access_label_actor',actor,'access_label_definition_index',definition_index);
   IF p_mode='create' AND proof->>'writer_contract'='2' THEN
    source_store:=kaname._authority_access_label_role_source_store_v1();
    INSERT INTO pg_temp.kaname_authority_access_label_role_source(nonce,scope_kind,scope_id,definition_id,satisfied)
     SELECT (proof->>'nonce')::uuid,q->>'scope_kind',q->>'scope_id',(q->>'definition_id')::uuid,false
     FROM jsonb_array_elements(definition_holds->'questions') q;
    frozen:=frozen||jsonb_build_object('binding_source_store_oid',source_store);
   END IF;$body$,$body$   frozen:=frozen||jsonb_build_object('access_label_actor',actor,'access_label_definition_index',definition_index);$body$),
          jsonb_build_array($body$definition_index jsonb;source_store oid;$body$,$body$definition_index jsonb;$body$),
          jsonb_build_array($body$  definition_holds:=kaname._authority_access_label_binding_definitions_prepare_v2(
   role_row,role_xmin,role_ctid,parent->>'resource_type',parent->>'resource_id',prepaid_rows,prepaid_reads,
   actor IS NOT NULL AND proof->>'writer_contract'='2');$body$,$body$  definition_holds:=kaname.authority_access_label_binding_definitions_prepare_v1(
   role_row,role_xmin,role_ctid,parent->>'resource_type',parent->>'resource_id',prepaid_rows,prepaid_reads);$body$))),
        ('authority_access_label_binding_definitions_prepare_v1(jsonb,text,text,text,text,integer,integer)','7829f17cc01d211fd8944371e68cf616a51261a99d2be4d150420618189156c0','8127b1758d4ce9f8bfda917bb4bcc0bc292972aede72c22d7ba137289ec2b972',
         jsonb_build_array(
          jsonb_build_array($body$
BEGIN
    RETURN kaname._authority_access_label_binding_definitions_prepare_v2(
        p_role,p_role_xmin,p_role_ctid,p_scope_kind,p_scope_id,p_rows,p_reads,false);
END;
$body$,$body$
DECLARE
    projection jsonb;
    definition_ids uuid[];
    wanted_count integer;
    captured_count integer;
    definition jsonb;
    witnesses jsonb;
    questions jsonb;
    used_rows integer;
    used_reads integer;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'binding definition preparation requires READ COMMITTED'
            USING ERRCODE='25001';
    END IF;
    IF p_rows IS NULL OR p_rows NOT BETWEEN 0 AND 100000
       OR p_reads IS NULL OR p_reads NOT BETWEEN 0 AND 4096 THEN
        RAISE EXCEPTION 'binding definition preparation budget is absent'
            USING ERRCODE='54000';
    END IF;
    IF jsonb_typeof(p_role) IS DISTINCT FROM 'object'
       OR coalesce(p_role->>'id','')='' THEN
        RAISE EXCEPTION 'binding definition preparation requires an actual role'
            USING ERRCODE='23514';
    END IF;
    IF octet_length(p_role::text)>33554432 THEN
        RAISE EXCEPTION 'binding definition preparation role bound exceeded'
            USING ERRCODE='54000';
    END IF;

    -- Только вычисление из уже прочитанной owner-строки, без нового source
    -- scan. Нулевой cap допускает лишь пустое множество actual apply.
    SELECT coalesce(jsonb_agg(jsonb_build_array(c.rule_fp,c.definition_id)
        ORDER BY c.rule_fp COLLATE "C",c.definition_id),'[]'::jsonb)
    INTO projection
    FROM kaname.authority_access_label_role_compile_v1(p_role->'rules') c;
    IF projection='[]'::jsonb THEN
        RETURN jsonb_build_object('projection',projection,'definitions','[]'::jsonb,
            'questions','[]'::jsonb,'rows',0,'reads',0);
    END IF;
    IF p_role->'live' IS DISTINCT FROM 'true'::jsonb
       OR coalesce(p_role_xmin,'')='' OR coalesce(p_role_ctid,'')=''
       OR p_scope_kind IS NULL OR p_scope_kind NOT IN ('cluster','account','project')
       OR coalesce(p_scope_id,'')='' THEN
        RAISE EXCEPTION 'binding definition preparation lacks locked role or exact scope'
            USING ERRCODE='23514';
    END IF;

    SELECT array_agg(id ORDER BY id) INTO definition_ids FROM (
        SELECT DISTINCT (value->>1)::uuid AS id
        FROM jsonb_array_elements(projection) ORDER BY 1 LIMIT 2049
    ) distinct_ids;
    wanted_count:=cardinality(definition_ids);
    -- Compile, один batch capture, затем D exact holds. Новый scan роли
    -- отсутствует: p_role/stamps получены outer SELECT под FOR SHARE.
    used_rows:=jsonb_array_length(projection)+2*wanted_count;
    used_reads:=2+wanted_count;
    IF jsonb_array_length(projection)>16384 OR wanted_count>2048
       OR used_rows>p_rows OR used_reads>p_reads THEN
        RAISE EXCEPTION 'binding definition preparation prepaid budget exceeded'
            USING ERRCODE='54000';
    END IF;

    -- Первичное удержание всех строк идёт в UUID-порядке, до final clock.
    -- Один batch и одна агрегация вместо пересборки двух растущих JSON arrays
    -- на каждом определении. FOR SHARE находится внутри materialized capture;
    -- внешняя агрегация не меняет порядок row locking.
    WITH captured AS MATERIALIZED (
        SELECT d.id,d.scope_kind,d.scope_id,d.module,d.resource,d.label_key,
            d.revision,d.xmin::text AS row_xmin,d.ctid::text AS row_ctid,
            d.scope_kind=p_scope_kind AND d.scope_id=p_scope_id AS applicable
        FROM kaname.authority_access_label_definition d
        WHERE d.id=ANY(definition_ids) ORDER BY d.id FOR SHARE OF d
    )
    SELECT count(*)::integer,
        coalesce(jsonb_agg(jsonb_build_object(
            'id',d.id,'scope_kind',d.scope_kind,'scope_id',d.scope_id,
            'module',d.module,'resource',d.resource,'label_key',d.label_key,
            'revision',d.revision,'xmin',d.row_xmin,'ctid',d.row_ctid,
            'applicable',d.applicable) ORDER BY d.id),'[]'::jsonb),
        coalesce(jsonb_agg(jsonb_build_object(
            'scope_kind',p_scope_kind,'scope_id',p_scope_id,'definition_id',d.id)
            ORDER BY d.id) FILTER (WHERE d.applicable),'[]'::jsonb)
    INTO captured_count,witnesses,questions FROM captured d;
    IF captured_count<>wanted_count THEN
        RAISE EXCEPTION 'binding definition preparation definition is absent'
            USING ERRCODE='23503';
    END IF;

    -- Reuse exact revision verifier: он повторяет координаты уже held rows,
    -- не вводит второй порядок или новые waits после batch FOR SHARE.
    FOR definition IN SELECT value FROM jsonb_array_elements(witnesses)
        ORDER BY (value->>'id')::uuid LOOP
        IF NOT kaname.authority_access_label_definition_hold_v1(
            definition->>'scope_kind',definition->>'scope_id',definition->>'module',
            definition->>'resource',definition->>'label_key',(definition->>'id')::uuid,
            (definition->>'revision')::bigint,definition->>'xmin',definition->>'ctid',NULL) THEN
            RAISE EXCEPTION 'binding definition preparation definition revision changed'
                USING ERRCODE='40001';
        END IF;
    END LOOP;
    RETURN jsonb_build_object('role_id',p_role->>'id',
        'role_digest',encode(sha256(convert_to(p_role::text,'UTF8')),'hex'),
        'role_xmin',p_role_xmin,'role_ctid',p_role_ctid,
        'scope_kind',p_scope_kind,'scope_id',p_scope_id,
        'projection',projection,'definitions',witnesses,'questions',questions,
        'rows',used_rows,'reads',used_reads);
END;
$body$)))
    ) AS patches(signature,old_hash,new_hash,edits) LOOP
        fn:=pg_catalog.to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_catalog.pg_get_functiondef(p.oid) INTO STRICT original,definition
        FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.old_hash
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'binding apply source % changed', item.signature USING ERRCODE='55000';
        END IF;
        updated:=original;
        FOR edit IN SELECT value FROM pg_catalog.jsonb_array_elements(item.edits) LOOP
            needle:=edit->>0;
            IF octet_length(updated)-octet_length(replace(updated,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'binding apply source edit is ambiguous for %', item.signature USING ERRCODE='55000';
            END IF;
            updated:=replace(updated,needle,edit->>1);
        END LOOP;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(updated,'UTF8')),'hex') IS DISTINCT FROM item.new_hash THEN
            RAISE EXCEPTION 'binding apply body does not match its hash for %', item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,original,updated);
        IF (SELECT pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')
            FROM pg_catalog.pg_proc p WHERE p.oid=fn) IS DISTINCT FROM item.new_hash THEN
            RAISE EXCEPTION 'installed binding apply body differs for %', item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding apply storage is incompatible after migration' USING ERRCODE='55000';
    END IF;
END;
$binding_receipts$;
-- +goose StatementEnd

DROP FUNCTION kaname._authority_access_label_binding_definitions_prepare_v2(jsonb,text,text,text,text,integer,integer,boolean);
