-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- До финальных часов сохраняем авторские основания Apply и сроки привязок.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $storage$
DECLARE item record;fn regprocedure;original text;body text;definition text;marker text;edit jsonb;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('_authority_resource_first_registration_label_hold_v1(jsonb,jsonb,jsonb,jsonb,integer,integer)','74d0b56907eb49c4451d918dc76341f147f4421ac14ae83f1e780572535a4824','f708b191607506d62ffb02b2eab31254b38163dfe936a1f7b81889db46661826',
          jsonb_build_array(
            jsonb_build_array($was$ used_rows integer:=4; used_reads integer:=4; named_rows integer; named_reads integer; label_count integer;$was$,$becomes$ used_rows integer:=4; used_reads integer:=4; named_rows integer; named_reads integer; label_count integer;
 requirement jsonb; candidate record; generation record; definition text; alternatives jsonb[];
 apply_alternatives jsonb:='{}'::jsonb; proof_rows integer; proof_reads integer:=0; remaining integer;
 seen integer:=0; origin_rows integer; compiled_origins integer:=0; authored boolean;
 rule_bytes integer; total_rule_bytes bigint:=0;$becomes$),
            jsonb_build_array($was$ receipt:=jsonb_build_object('census',census,'access_labels',labels,'requirements',requirements,'authority',sources);$was$,$becomes$ -- Источники, получатели и членства удерживаются предыдущим вызовом. Для
 -- каждого кандидата сверяем ту же физическую привязку и роль и проверяем
 -- её авторское правило общим компилятором. Срок сохраняем без выбора часов.
 proof_rows:=label_count;
 IF proof_rows>p_rows-named_rows-used_rows THEN
  RAISE EXCEPTION 'first registration Apply proof budget exhausted' USING ERRCODE='54000';END IF;
 FOR requirement IN SELECT value FROM jsonb_array_elements(requirements) LOOP
  definition:=requirement->>'definition_id';
  alternatives:=ARRAY[]::jsonb[];
  FOR candidate IN SELECT e.value,e.ordinality FROM jsonb_array_elements(
   coalesce(sources#>ARRAY['sources',definition],'[]'::jsonb)) WITH ORDINALITY AS e(value,ordinality)
   ORDER BY e.ordinality LOOP
   -- Один элемент квитанции, две физические строки и полный вывод компилятора.
   proof_rows:=proof_rows+3;proof_reads:=proof_reads+2;
   remaining:=p_rows-named_rows-used_rows-proof_rows;
   IF remaining<1 OR proof_reads>p_reads-named_reads-used_reads THEN
    RAISE EXCEPTION 'first registration Apply proof budget exhausted' USING ERRCODE='54000';END IF;
   IF candidate.value->>'definition_id' IS DISTINCT FROM definition
    OR candidate.value->'scope_kind' IS DISTINCT FROM requirement->'scope_kind'
    OR candidate.value->'scope_id' IS DISTINCT FROM requirement->'scope_id' THEN
    RAISE EXCEPTION 'first registration Apply candidate scope differs' USING ERRCODE='42501';END IF;
   SELECT b.expires_at,r.rules INTO generation FROM ONLY kaname.access_bindings b
    JOIN ONLY kaname.roles r ON r.id=b.role_id
    WHERE b.id=candidate.value->>'binding_id' AND r.id=candidate.value->>'role_id'
     AND b.xmin::text=candidate.value->>'binding_xmin' AND b.ctid::text=candidate.value->>'binding_ctid'
     AND r.xmin::text=candidate.value->>'role_xmin' AND r.ctid::text=candidate.value->>'role_ctid';
   IF NOT FOUND THEN RAISE EXCEPTION 'first registration Apply generation changed' USING ERRCODE='40001';END IF;
   IF generation.expires_at IS NOT NULL AND NOT isfinite(generation.expires_at) THEN
    RAISE EXCEPTION 'first registration Apply expiry must be finite' USING ERRCODE='42501';END IF;
   rule_bytes:=octet_length(generation.rules::text);
   total_rule_bytes:=total_rule_bytes+rule_bytes;
   IF rule_bytes IS NULL OR rule_bytes>8388608 OR total_rule_bytes>67108864 THEN
    RAISE EXCEPTION 'first registration Apply rules too large' USING ERRCODE='54000';END IF;
   SELECT count(*)::integer,coalesce(bool_or(c.rule_fp=candidate.value->>'rule_fp'
    AND c.definition_id=definition::uuid),false) INTO origin_rows,authored
   FROM (SELECT o.rule_fp,o.definition_id FROM kaname.authority_access_label_role_compile_v1(generation.rules) o
         LIMIT least(remaining,16384)+1) c;
   IF origin_rows>least(remaining,16384) THEN
    RAISE EXCEPTION 'first registration Apply origin budget exhausted' USING ERRCODE='54000';END IF;
   IF authored IS DISTINCT FROM true THEN
    RAISE EXCEPTION 'first registration Apply stored origin differs from current role' USING ERRCODE='40001';END IF;
   compiled_origins:=compiled_origins+origin_rows;proof_rows:=proof_rows+origin_rows;seen:=seen+1;
   -- Индекс относится к sources[definition] этой же квитанции. Явный JSON
   -- null означает бессрочную привязку. Для отсутствующей выдачи массив пуст.
   alternatives:=array_append(alternatives,jsonb_build_object(
    'candidate_index',candidate.ordinality-1,'expires_at',generation.expires_at));
  END LOOP;
  apply_alternatives:=jsonb_set(apply_alternatives,ARRAY[definition],to_jsonb(alternatives));
 END LOOP;
 IF seen IS DISTINCT FROM (sources->>'source_count')::integer THEN
  RAISE EXCEPTION 'first registration Apply candidate count differs' USING ERRCODE='42501';END IF;
 used_rows:=used_rows+proof_rows;used_reads:=used_reads+proof_reads;
 receipt:=jsonb_build_object('census',census,'access_labels',labels,'requirements',requirements,'authority',sources,'apply_alternatives',apply_alternatives);$becomes$),
            jsonb_build_array($was$  'source_rows',sources->'rows','source_reads',sources->'reads','rows',used_rows,'reads',used_reads));$was$,$becomes$  'source_rows',sources->'rows','source_reads',sources->'reads','proof_rows',proof_rows,'proof_reads',proof_reads,
  'compiled_origins',compiled_origins,'rows',used_rows,'reads',used_reads));$becomes$))),
        ('_authority_crud_storage_v3()','bd95d820a1daea648c24141c91dcd8234ec34044c6f2f00ff814203e5d5f883d','4f31b74a29d889e863af9d67e391cf3aee7715231e0f6f9c650e261dffd808a2',
          jsonb_build_array(
            jsonb_build_array($was$74d0b56907eb49c4451d918dc76341f147f4421ac14ae83f1e780572535a4824$was$,$becomes$f708b191607506d62ffb02b2eab31254b38163dfe936a1f7b81889db46661826$becomes$))),
        ('_authority_full_contract_storage_v3()','13b6fe39b5f27d7cd8778da7fa3af8dec67859522a2c1ce50d460d34b2fbe2d1','c307c8b14a14a487981e64af04e8a51d97bb56b9715aace9cba1bbc5780b9142',
          jsonb_build_array(
            jsonb_build_array($was$bd95d820a1daea648c24141c91dcd8234ec34044c6f2f00ff814203e5d5f883d$was$,$becomes$4f31b74a29d889e863af9d67e391cf3aee7715231e0f6f9c650e261dffd808a2$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()','32f9bee017a9e4edb5ff775c368c87615c94c9470af69ca1ede39c15dc0662b4','be56cde149236406147eb5fe51362b1021962df9858f3d46fbbb86d0c48279ec',
          jsonb_build_array(
            jsonb_build_array($was$bd95d820a1daea648c24141c91dcd8234ec34044c6f2f00ff814203e5d5f883d$was$,$becomes$4f31b74a29d889e863af9d67e391cf3aee7715231e0f6f9c650e261dffd808a2$becomes$),
            jsonb_build_array($was$13b6fe39b5f27d7cd8778da7fa3af8dec67859522a2c1ce50d460d34b2fbe2d1$was$,$becomes$c307c8b14a14a487981e64af04e8a51d97bb56b9715aace9cba1bbc5780b9142$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)','e6f0c34bddb4110ccf7a93a5e3468025c785d2f0b257217cc72abf211adfdb9c','54ed218d290cf898777181be22a48c15b830ff347c7e6b849cf473855d9550f3',
          jsonb_build_array(
            jsonb_build_array($was$13b6fe39b5f27d7cd8778da7fa3af8dec67859522a2c1ce50d460d34b2fbe2d1$was$,$becomes$c307c8b14a14a487981e64af04e8a51d97bb56b9715aace9cba1bbc5780b9142$becomes$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','7c9768c0567db2509e0f0249a5a6009008ff67102c843e4877a9ba9ad8bda085','d8581751ad7c5a84027ffd7df63e73f1a873f39690054e5eb917ac76dce6d1f8',
          jsonb_build_array(
            jsonb_build_array($was$e6f0c34bddb4110ccf7a93a5e3468025c785d2f0b257217cc72abf211adfdb9c$was$,$becomes$54ed218d290cf898777181be22a48c15b830ff347c7e6b849cf473855d9550f3$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration Apply eligibility predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration Apply eligibility replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration Apply eligibility body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration Apply eligibility installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration Apply eligibility storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$storage$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $storage$
DECLARE item record;fn regprocedure;original text;body text;definition text;marker text;edit jsonb;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','d8581751ad7c5a84027ffd7df63e73f1a873f39690054e5eb917ac76dce6d1f8','7c9768c0567db2509e0f0249a5a6009008ff67102c843e4877a9ba9ad8bda085',
          jsonb_build_array(
            jsonb_build_array($was$54ed218d290cf898777181be22a48c15b830ff347c7e6b849cf473855d9550f3$was$,$becomes$e6f0c34bddb4110ccf7a93a5e3468025c785d2f0b257217cc72abf211adfdb9c$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)','54ed218d290cf898777181be22a48c15b830ff347c7e6b849cf473855d9550f3','e6f0c34bddb4110ccf7a93a5e3468025c785d2f0b257217cc72abf211adfdb9c',
          jsonb_build_array(
            jsonb_build_array($was$c307c8b14a14a487981e64af04e8a51d97bb56b9715aace9cba1bbc5780b9142$was$,$becomes$13b6fe39b5f27d7cd8778da7fa3af8dec67859522a2c1ce50d460d34b2fbe2d1$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()','be56cde149236406147eb5fe51362b1021962df9858f3d46fbbb86d0c48279ec','32f9bee017a9e4edb5ff775c368c87615c94c9470af69ca1ede39c15dc0662b4',
          jsonb_build_array(
            jsonb_build_array($was$c307c8b14a14a487981e64af04e8a51d97bb56b9715aace9cba1bbc5780b9142$was$,$becomes$13b6fe39b5f27d7cd8778da7fa3af8dec67859522a2c1ce50d460d34b2fbe2d1$becomes$),
            jsonb_build_array($was$4f31b74a29d889e863af9d67e391cf3aee7715231e0f6f9c650e261dffd808a2$was$,$becomes$bd95d820a1daea648c24141c91dcd8234ec34044c6f2f00ff814203e5d5f883d$becomes$))),
        ('_authority_full_contract_storage_v3()','c307c8b14a14a487981e64af04e8a51d97bb56b9715aace9cba1bbc5780b9142','13b6fe39b5f27d7cd8778da7fa3af8dec67859522a2c1ce50d460d34b2fbe2d1',
          jsonb_build_array(
            jsonb_build_array($was$4f31b74a29d889e863af9d67e391cf3aee7715231e0f6f9c650e261dffd808a2$was$,$becomes$bd95d820a1daea648c24141c91dcd8234ec34044c6f2f00ff814203e5d5f883d$becomes$))),
        ('_authority_crud_storage_v3()','4f31b74a29d889e863af9d67e391cf3aee7715231e0f6f9c650e261dffd808a2','bd95d820a1daea648c24141c91dcd8234ec34044c6f2f00ff814203e5d5f883d',
          jsonb_build_array(
            jsonb_build_array($was$f708b191607506d62ffb02b2eab31254b38163dfe936a1f7b81889db46661826$was$,$becomes$74d0b56907eb49c4451d918dc76341f147f4421ac14ae83f1e780572535a4824$becomes$))),
        ('_authority_resource_first_registration_label_hold_v1(jsonb,jsonb,jsonb,jsonb,integer,integer)','f708b191607506d62ffb02b2eab31254b38163dfe936a1f7b81889db46661826','74d0b56907eb49c4451d918dc76341f147f4421ac14ae83f1e780572535a4824',
          jsonb_build_array(
            jsonb_build_array($was$  'source_rows',sources->'rows','source_reads',sources->'reads','proof_rows',proof_rows,'proof_reads',proof_reads,
  'compiled_origins',compiled_origins,'rows',used_rows,'reads',used_reads));$was$,$becomes$  'source_rows',sources->'rows','source_reads',sources->'reads','rows',used_rows,'reads',used_reads));$becomes$),
            jsonb_build_array($was$ -- Источники, получатели и членства удерживаются предыдущим вызовом. Для
 -- каждого кандидата сверяем ту же физическую привязку и роль и проверяем
 -- её авторское правило общим компилятором. Срок сохраняем без выбора часов.
 proof_rows:=label_count;
 IF proof_rows>p_rows-named_rows-used_rows THEN
  RAISE EXCEPTION 'first registration Apply proof budget exhausted' USING ERRCODE='54000';END IF;
 FOR requirement IN SELECT value FROM jsonb_array_elements(requirements) LOOP
  definition:=requirement->>'definition_id';
  alternatives:=ARRAY[]::jsonb[];
  FOR candidate IN SELECT e.value,e.ordinality FROM jsonb_array_elements(
   coalesce(sources#>ARRAY['sources',definition],'[]'::jsonb)) WITH ORDINALITY AS e(value,ordinality)
   ORDER BY e.ordinality LOOP
   -- Один элемент квитанции, две физические строки и полный вывод компилятора.
   proof_rows:=proof_rows+3;proof_reads:=proof_reads+2;
   remaining:=p_rows-named_rows-used_rows-proof_rows;
   IF remaining<1 OR proof_reads>p_reads-named_reads-used_reads THEN
    RAISE EXCEPTION 'first registration Apply proof budget exhausted' USING ERRCODE='54000';END IF;
   IF candidate.value->>'definition_id' IS DISTINCT FROM definition
    OR candidate.value->'scope_kind' IS DISTINCT FROM requirement->'scope_kind'
    OR candidate.value->'scope_id' IS DISTINCT FROM requirement->'scope_id' THEN
    RAISE EXCEPTION 'first registration Apply candidate scope differs' USING ERRCODE='42501';END IF;
   SELECT b.expires_at,r.rules INTO generation FROM ONLY kaname.access_bindings b
    JOIN ONLY kaname.roles r ON r.id=b.role_id
    WHERE b.id=candidate.value->>'binding_id' AND r.id=candidate.value->>'role_id'
     AND b.xmin::text=candidate.value->>'binding_xmin' AND b.ctid::text=candidate.value->>'binding_ctid'
     AND r.xmin::text=candidate.value->>'role_xmin' AND r.ctid::text=candidate.value->>'role_ctid';
   IF NOT FOUND THEN RAISE EXCEPTION 'first registration Apply generation changed' USING ERRCODE='40001';END IF;
   IF generation.expires_at IS NOT NULL AND NOT isfinite(generation.expires_at) THEN
    RAISE EXCEPTION 'first registration Apply expiry must be finite' USING ERRCODE='42501';END IF;
   rule_bytes:=octet_length(generation.rules::text);
   total_rule_bytes:=total_rule_bytes+rule_bytes;
   IF rule_bytes IS NULL OR rule_bytes>8388608 OR total_rule_bytes>67108864 THEN
    RAISE EXCEPTION 'first registration Apply rules too large' USING ERRCODE='54000';END IF;
   SELECT count(*)::integer,coalesce(bool_or(c.rule_fp=candidate.value->>'rule_fp'
    AND c.definition_id=definition::uuid),false) INTO origin_rows,authored
   FROM (SELECT o.rule_fp,o.definition_id FROM kaname.authority_access_label_role_compile_v1(generation.rules) o
         LIMIT least(remaining,16384)+1) c;
   IF origin_rows>least(remaining,16384) THEN
    RAISE EXCEPTION 'first registration Apply origin budget exhausted' USING ERRCODE='54000';END IF;
   IF authored IS DISTINCT FROM true THEN
    RAISE EXCEPTION 'first registration Apply stored origin differs from current role' USING ERRCODE='40001';END IF;
   compiled_origins:=compiled_origins+origin_rows;proof_rows:=proof_rows+origin_rows;seen:=seen+1;
   -- Индекс относится к sources[definition] этой же квитанции. Явный JSON
   -- null означает бессрочную привязку. Для отсутствующей выдачи массив пуст.
   alternatives:=array_append(alternatives,jsonb_build_object(
    'candidate_index',candidate.ordinality-1,'expires_at',generation.expires_at));
  END LOOP;
  apply_alternatives:=jsonb_set(apply_alternatives,ARRAY[definition],to_jsonb(alternatives));
 END LOOP;
 IF seen IS DISTINCT FROM (sources->>'source_count')::integer THEN
  RAISE EXCEPTION 'first registration Apply candidate count differs' USING ERRCODE='42501';END IF;
 used_rows:=used_rows+proof_rows;used_reads:=used_reads+proof_reads;
 receipt:=jsonb_build_object('census',census,'access_labels',labels,'requirements',requirements,'authority',sources,'apply_alternatives',apply_alternatives);$was$,$becomes$ receipt:=jsonb_build_object('census',census,'access_labels',labels,'requirements',requirements,'authority',sources);$becomes$),
            jsonb_build_array($was$ used_rows integer:=4; used_reads integer:=4; named_rows integer; named_reads integer; label_count integer;
 requirement jsonb; candidate record; generation record; definition text; alternatives jsonb[];
 apply_alternatives jsonb:='{}'::jsonb; proof_rows integer; proof_reads integer:=0; remaining integer;
 seen integer:=0; origin_rows integer; compiled_origins integer:=0; authored boolean;
 rule_bytes integer; total_rule_bytes bigint:=0;$was$,$becomes$ used_rows integer:=4; used_reads integer:=4; named_rows integer; named_reads integer; label_count integer;$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration Apply eligibility predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration Apply eligibility replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration Apply eligibility body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration Apply eligibility installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration Apply eligibility storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$storage$;
-- +goose StatementEnd
