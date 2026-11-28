-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Own protected metadata for an account-anchored FULL Binding.Create.
-- The existing binding sequence carries the full row, subjects and emitters.
-- Separate Apply evidence binds the new object's protected metadata to its final clock.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_binding_create_access_label_requirements_v1(
    p_account text,p_labels jsonb,p_rows integer,p_reads integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $requirements$
DECLARE
    labels_count integer;
    pair record;
    definition record;
    candidates integer;
    requirements jsonb:='[]'::jsonb;
    used_rows integer;
    used_reads integer:=1;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF current_setting('transaction_isolation') IS DISTINCT FROM 'read committed'
       OR coalesce(p_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'
       OR kaname.access_labels_valid_v1(p_labels) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'invalid initial binding access label image' USING ERRCODE='42501';
    END IF;
    SELECT count(*) INTO labels_count FROM jsonb_object_keys(p_labels);
    used_rows:=labels_count;
    IF p_rows IS NULL OR p_rows NOT BETWEEN used_rows AND 100000
       OR p_reads IS NULL OR p_reads NOT BETWEEN used_reads AND 4096 THEN
        RAISE EXCEPTION 'initial binding access label budget exhausted' USING ERRCODE='54000';
    END IF;
    -- Hold the absence of another matching definition until the binding commits.
    LOCK TABLE ONLY kaname.authority_access_label_definition IN SHARE MODE NOWAIT;
    FOR pair IN SELECT key,value FROM jsonb_each_text(p_labels) ORDER BY key COLLATE "C" LOOP
        used_rows:=used_rows+4;
        used_reads:=used_reads+3;
        IF used_rows>p_rows OR used_reads>p_reads THEN
            RAISE EXCEPTION 'initial binding access label budget exhausted' USING ERRCODE='54000';
        END IF;
        candidates:=0;
        FOR definition IN SELECT d.id,d.scope_kind,d.scope_id,d.revision,d.xmin::text AS row_xmin,d.ctid::text AS row_ctid
            FROM (VALUES ('cluster','cluster_root'),('account',p_account)) s(kind,id)
            JOIN ONLY kaname.authority_access_label_definition d ON d.scope_kind=s.kind AND d.scope_id=s.id
                AND d.module='iam' AND d.resource='accessBinding' AND d.label_key=pair.key
            ORDER BY d.id LIMIT 2
        LOOP
            candidates:=candidates+1;
            IF candidates<>1 THEN
                RAISE EXCEPTION 'initial binding access label definition is ambiguous' USING ERRCODE='42501';
            END IF;
            IF kaname.authority_access_label_definition_hold_v1(definition.scope_kind,definition.scope_id,'iam','accessBinding',pair.key,
                definition.id,definition.revision,definition.row_xmin,definition.row_ctid,pair.value) IS DISTINCT FROM true THEN
                RAISE EXCEPTION 'initial binding access label value or definition differs' USING ERRCODE='42501';
            END IF;
            requirements:=requirements||jsonb_build_array(jsonb_build_object('key',pair.key,
                'old_value',NULL,'new_value',pair.value,'definition_id',definition.id,
                'scope_kind',definition.scope_kind,'scope_id',definition.scope_id,
                'revision',definition.revision,'row_xmin',definition.row_xmin,'row_ctid',definition.row_ctid));
        END LOOP;
        IF candidates<>1 THEN
            RAISE EXCEPTION 'initial binding access label has no applicable definition' USING ERRCODE='42501';
        END IF;
    END LOOP;
    RETURN jsonb_build_object('requirements',requirements,'rows',used_rows,'reads',used_reads);
END;
$requirements$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_binding_create_labels_v1(
    p_phase text,p_id text,p_rows integer,p_reads integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $apply$
DECLARE
    proof jsonb;
    program jsonb;
    staged jsonb;
    input jsonb;
    actor jsonb;
    at timestamptz;
    requirements jsonb;
    receipt jsonb;
    result jsonb;
    next_frozen jsonb;
    base_rows constant integer:=3;
    base_reads constant integer:=4;
    used_rows integer;
    used_reads integer;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    proof:=kaname.authority_protocol_attestation();
    program:=kaname._authority_sequence_store_v3();
    staged:=program->'frozen';
    input:=staged->'binding_object_label_input';
    actor:=input->'actor';
    IF proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'purpose' IS DISTINCT FROM 'decision'
       OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2'
       OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
       OR proof->>'consumer_finalized' IS DISTINCT FROM 'true' OR program->>'family' IS DISTINCT FROM 'binding'
       OR program->>'nonce' IS DISTINCT FROM proof->>'nonce' OR staged->>'mode' IS DISTINCT FROM 'create'
       OR staged->>'id' IS DISTINCT FROM p_id OR coalesce(p_id,'')='' OR actor IS NULL
       OR kaname.access_labels_valid_v1(input->'labels') IS DISTINCT FROM true OR input->'labels'='{}'::jsonb THEN
        RAISE EXCEPTION 'binding object label input lacks its signed command' USING ERRCODE='42501';
    END IF;
    IF p_rows IS NULL OR p_rows NOT BETWEEN base_rows AND 100000
       OR p_reads IS NULL OR p_reads NOT BETWEEN base_reads AND 4096 THEN
        RAISE EXCEPTION 'binding object label budget exhausted' USING ERRCODE='54000';
    END IF;
    IF p_phase='hold' THEN
        IF program->'selected' IS DISTINCT FROM 'null'::jsonb OR program->>'decision_at' IS NOT NULL
           OR staged ? 'binding_object_label_receipt' THEN
            RAISE EXCEPTION 'binding object label source hold must precede final selection' USING ERRCODE='42501';
        END IF;
        result:=kaname._authority_binding_create_access_label_requirements_v1(input->>'account',input->'labels',
            p_rows-base_rows,p_reads-base_reads);
        requirements:=result->'requirements';
        used_rows:=base_rows+(result->>'rows')::integer;
        used_reads:=base_reads+(result->>'reads')::integer;
        receipt:=kaname._authority_resource_access_label_sources_hold_v1(actor->>'type',actor->>'id',requirements,
            p_rows-used_rows,p_reads-used_reads);
        used_rows:=used_rows+(receipt->>'rows')::integer;
        used_reads:=used_reads+(receipt->>'reads')::integer;
        next_frozen:=staged||jsonb_build_object('binding_object_label_requirements',requirements,'binding_object_label_receipt',receipt);
    ELSIF p_phase='require' THEN
        at:=(proof->>'decision_at')::timestamptz;
        requirements:=staged->'binding_object_label_requirements';
        receipt:=staged->'binding_object_label_receipt';
        IF at IS NULL OR program->>'decision_at' IS DISTINCT FROM proof->>'decision_at'
           OR at<=(program->>'staged_decision_at')::timestamptz
           OR jsonb_typeof(program->'selected') IS DISTINCT FROM 'array'
           OR receipt->'actor' IS DISTINCT FROM actor
           OR staged ? 'binding_object_label_approved_at' THEN
            RAISE EXCEPTION 'binding object labels lack a final held Apply decision' USING ERRCODE='42501';
        END IF;
        BEGIN
            result:=kaname._authority_resource_access_label_sources_require_v1(receipt,requirements,at,
                p_rows-base_rows,p_reads-base_reads);
        EXCEPTION WHEN insufficient_privilege THEN
            RAISE EXCEPTION 'binding object label Apply denied' USING ERRCODE='42501',CONSTRAINT='binding_create_apply';
        END;
        used_rows:=base_rows+(result->>'rows')::integer;
        used_reads:=base_reads+(result->>'reads')::integer;
        next_frozen:=staged||jsonb_build_object('binding_object_label_approved_at',at);
    ELSE
        RAISE EXCEPTION 'binding object label stage is invalid' USING ERRCODE='42501';
    END IF;
    IF used_rows IS NULL OR used_rows NOT BETWEEN base_rows AND p_rows
       OR used_reads IS NULL OR used_reads NOT BETWEEN base_reads AND p_reads THEN
        RAISE EXCEPTION 'binding object label budget exhausted' USING ERRCODE='54000';
    END IF;
    UPDATE ONLY pg_temp.kaname_authority_sequence_program s SET frozen=next_frozen
    WHERE s.singleton AND s.nonce=(proof->>'nonce')::uuid AND s.family='binding' AND s.frozen=staged;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'binding object label command changed' USING ERRCODE='42501';
    END IF;
    RETURN jsonb_build_object('rows',used_rows,'reads',used_reads);
END;
$apply$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_binding_create_insert_origin_v1(p_id text,p_consume boolean) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $origin$
DECLARE proof jsonb; program jsonb; held jsonb; expected jsonb;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    proof:=kaname.authority_protocol_attestation();
    program:=kaname._authority_sequence_store_v3();
    held:=program->'frozen';
    IF proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'purpose' IS DISTINCT FROM 'decision'
       OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2'
       OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
       OR proof->>'consumer_finalized' IS DISTINCT FROM 'true' OR program->>'family' IS DISTINCT FROM 'binding'
       OR program->>'nonce' IS DISTINCT FROM proof->>'nonce' OR held->>'mode' IS DISTINCT FROM 'create'
       OR held->>'id' IS DISTINCT FROM p_id OR coalesce(p_id,'')='' OR p_consume IS NULL
       OR program->>'decision_at' IS NULL OR program->>'decision_at' IS DISTINCT FROM proof->>'decision_at'
       OR (held->>'binding_object_label_approved_at')::timestamptz IS DISTINCT FROM (proof->>'decision_at')::timestamptz
       OR jsonb_typeof(program->'selected') IS DISTINCT FROM 'array' OR held ? 'binding_object_label_inserted' THEN
        RAISE EXCEPTION 'binding object labels require a final unused Apply receipt' USING ERRCODE='42501';
    END IF;
    SELECT e.origin->'new' INTO expected FROM ONLY pg_temp.kaname_authority_sequence_effects e
    WHERE e.nonce=(proof->>'nonce')::uuid AND e.ordinal=1 AND e.selected AND NOT (e.registered OR e.claimed OR e.consumed)
       AND e.table_name='resource_journal' AND e.origin->>'table'='access_bindings'
       AND e.origin->>'operation'='INSERT' AND e.origin->>'when'='AFTER' AND e.origin->'old'='null'::jsonb
       AND e.origin#>>'{new,id}'=p_id AND e.origin#>>'{new,resource_type}'='account'
       AND e.origin#>>'{new,resource_id}'=held#>>'{binding_object_label_input,account}'
       AND e.origin#>'{new,access_labels}'=held#>'{binding_object_label_input,labels}';
    IF expected IS NULL OR expected->'access_labels'='{}'::jsonb THEN
        RAISE EXCEPTION 'binding object labels differ from selected new row' USING ERRCODE='42501';
    END IF;
    IF p_consume THEN
        UPDATE ONLY pg_temp.kaname_authority_sequence_program s
        SET frozen=held||jsonb_build_object('binding_object_label_inserted',true)
        WHERE s.singleton AND s.nonce=(proof->>'nonce')::uuid AND s.family='binding' AND s.frozen=held;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'binding object label Apply receipt was already consumed' USING ERRCODE='42501';
        END IF;
    END IF;
    RETURN expected;
END;
$origin$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_binding_create_protected_insert_v1(p_id text) RETURNS kaname.access_bindings
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $insert$
DECLARE expected jsonb; created kaname.access_bindings;
BEGIN
    expected:=kaname._authority_binding_create_insert_origin_v1(p_id,false);
    INSERT INTO kaname.access_bindings AS b
    SELECT (jsonb_populate_record(NULL::kaname.access_bindings,expected)).*
    RETURNING b.* INTO STRICT created;
    IF to_jsonb(created) IS DISTINCT FROM expected THEN
        RAISE EXCEPTION 'binding protected insert differs from selected new row' USING ERRCODE='42501';
    END IF;
    RETURN created;
END;
$insert$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $binding_acl$
DECLARE fn regprocedure; grant_row record;
BEGIN
    FOREACH fn IN ARRAY ARRAY[
        'kaname._authority_binding_create_access_label_requirements_v1(text,jsonb,integer,integer)'::regprocedure,
        'kaname.authority_binding_create_labels_v1(text,text,integer,integer)'::regprocedure,
        'kaname._authority_binding_create_insert_origin_v1(text,boolean)'::regprocedure,
        'kaname.authority_binding_create_protected_insert_v1(text)'::regprocedure
    ] LOOP
        FOR grant_row IN SELECT a.grantee,r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
            WHERE p.oid=fn AND a.grantee<>p.proowner
        LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
                CASE WHEN grant_row.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grant_row.rolname) END);
        END LOOP;
    END LOOP;

    FOR grant_row IN SELECT DISTINCT r.rolname FROM pg_catalog.pg_proc p
        CROSS JOIN LATERAL aclexplode(p.proacl) a
        JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
        WHERE p.oid='kaname.authority_protocol_enter_full_v3(text,text[],jsonb,text,text,text,text,text,jsonb)'::regprocedure
          AND a.grantee<>p.proowner AND a.privilege_type='EXECUTE' AND NOT a.is_grantable
    LOOP
        EXECUTE format('GRANT EXECUTE ON FUNCTION kaname.authority_binding_create_labels_v1(text,text,integer,integer),
            kaname.authority_binding_create_protected_insert_v1(text) TO %I',grant_row.rolname);
    END LOOP;
END;
$binding_acl$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $binding$
DECLARE item record; edit jsonb; fn regprocedure; original text; body text; definition text; marker text; needle text;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('authority_binding_sequence_prepare_v3(text,jsonb)','aa7d3e5cbd52dddb378053c914d4fb510c66a1e933f991ada3eaab1a0fb32a93','ad97d22e80bbf0ca722b7d384333f0520c6448c01d5605c4979e26082d55af14',
            jsonb_build_array(jsonb_build_array($old$'granted_relation','is_system','delegation_id','subjects']<>'{}' THEN$old$,$new$'granted_relation','is_system','delegation_id','subjects','access_labels']<>'{}' THEN$new$),
            jsonb_build_array($old$  subjects:=p_input->'subjects';$old$,$new$  IF p_input ? 'access_labels' AND (
   proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'mode' IS DISTINCT FROM 'global'
   OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
   OR proof->>'consumer_finalized' IS DISTINCT FROM 'true' OR p_input->>'resource_type' IS DISTINCT FROM 'account'
   OR p_input->>'scope' IS DISTINCT FROM '2' OR coalesce(p_input->>'delegation_id','')<>''
   OR p_input->'is_system' IS DISTINCT FROM 'false'::jsonb OR actor IS NULL
   OR (actor->>'type'='user' AND p_input->>'granted_by_user_id' IS DISTINCT FROM actor->>'id')
   OR (actor->>'type'='service_account' AND p_input->>'granted_by_user_id' IS DISTINCT FROM '')
   OR kaname.access_labels_valid_v1(p_input->'access_labels') IS DISTINCT FROM true OR p_input->'access_labels'='{}'::jsonb
  ) THEN RAISE EXCEPTION 'binding object labels require an enrolled account create' USING ERRCODE='42501';END IF;
  subjects:=p_input->'subjects';$new$),
            jsonb_build_array($old$'revocation_reason',NULL,'grant_capability_version',0,'access_labels','{}'::jsonb)));$old$,$new$'revocation_reason',NULL,'grant_capability_version',0,'access_labels',coalesce(p_input->'access_labels','{}'::jsonb))));$new$),
            jsonb_build_array($old$ PERFORM kaname._authority_sequence_freeze_v3(frozen);$old$,$new$ IF p_mode='create' AND p_input ? 'access_labels' THEN
  frozen:=frozen||jsonb_build_object('binding_object_label_input',
   jsonb_build_object('actor',actor,'account',parent->>'resource_id','labels',parent->'access_labels'));
 END IF;
 PERFORM kaname._authority_sequence_freeze_v3(frozen);$new$))),
        ('access_labels_immutable_v1()','b86dde858bbc80d8322bcf6bb913860c8c3994436556bb670bb5071501a4aba9','96b6effde7e054a5eacf10cb1e721b7005a9d39783510ba767e7578893cb93c2',
            jsonb_build_array(jsonb_build_array($old$  -- Первый INSERT поглощает фазу и при пустых метках.$old$,$new$  IF TG_RELID='kaname.access_bindings'::regclass AND TG_NAME='access_labels_immutable' AND pg_trigger_depth()=1
   AND NEW.access_labels IS DISTINCT FROM '{}'::jsonb
   AND current_user::regrole=(SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid='kaname.authority_writer_protocol'::regclass) THEN
   command:=kaname._authority_binding_create_insert_origin_v1(NEW.id,true);
   IF command IS DISTINCT FROM to_jsonb(NEW) THEN
    RAISE EXCEPTION 'initial binding access labels differ from held INSERT' USING ERRCODE='42501';END IF;
   RETURN NEW;
  END IF;
  -- Первый INSERT поглощает фазу и при пустых метках.$new$))),
        ('authority_protocol_grant_runtime(regrole)','041ba309cb4e7d7e468984c7184103fbaaa49f553249fbfbfe27d052f31b2095','19cfed40338c316cb237302c773ebfe10a28cf21199f45573825e5f40091db4e',
            jsonb_build_array(jsonb_build_array($old$  'authority_binding_insert_stamp_v3(text)',$old$,$new$  'authority_binding_insert_stamp_v3(text)',
  'authority_binding_create_labels_v1(text,text,integer,integer)',
  'authority_binding_create_protected_insert_v1(text)',$new$))),
        ('authority_access_label_storage_valid_v1()','a35115cfdc22cf192f43b5e291604801fdfe45b9aa7c0c3b2ee245ee1dfcdd45','0279c59d88043eb9154019210b3e1f9660038430b663e47c7775c9737f2bcc3e',
            jsonb_build_array(jsonb_build_array($old$b86dde858bbc80d8322bcf6bb913860c8c3994436556bb670bb5071501a4aba9$old$,$new$96b6effde7e054a5eacf10cb1e721b7005a9d39783510ba767e7578893cb93c2$new$))),
        ('_authority_crud_storage_v3()','7244574f7c01a5de8b7ddeff277bbf2a6563b6293f81f6a29f1f228c7dd2f387','86676f94214c0a2d33ef358ecee776e1215e582db8aa00c1ebbb81180a2ca377',
            jsonb_build_array(jsonb_build_array($old$b86dde858bbc80d8322bcf6bb913860c8c3994436556bb670bb5071501a4aba9$old$,$new$96b6effde7e054a5eacf10cb1e721b7005a9d39783510ba767e7578893cb93c2$new$),
            jsonb_build_array($old$aa7d3e5cbd52dddb378053c914d4fb510c66a1e933f991ada3eaab1a0fb32a93$old$,$new$ad97d22e80bbf0ca722b7d384333f0520c6448c01d5605c4979e26082d55af14$new$),
            jsonb_build_array($old$041ba309cb4e7d7e468984c7184103fbaaa49f553249fbfbfe27d052f31b2095$old$,$new$19cfed40338c316cb237302c773ebfe10a28cf21199f45573825e5f40091db4e$new$),
            jsonb_build_array($old$ ('authority_binding_insert_stamp_v3(text)','0e37cf1836a1625f1c518c7c847cafe3da04ef9ef692db8c1c23fb27b40d1c71',true,'v',true,'export'),$old$,$new$ ('authority_binding_insert_stamp_v3(text)','0e37cf1836a1625f1c518c7c847cafe3da04ef9ef692db8c1c23fb27b40d1c71',true,'v',true,'export'),
 ('_authority_binding_create_access_label_requirements_v1(text,jsonb,integer,integer)','f7676b5c71eb18f0cb61c39bf91fa3b0fafef4b9e42aa6d6561ee5f79c3f41bf',false,'v',true,'private'),
 ('authority_binding_create_labels_v1(text,text,integer,integer)','1ddc5cff38e790ae412e8024bcd8f46da01aea2383bab368f45a445ac4463599',true,'v',true,'export'),
 ('_authority_binding_create_insert_origin_v1(text,boolean)','bfb2120cd43fe299ffef14cc1d194014d82624a5409393fe3a7499de73f785c2',false,'v',true,'private'),
 ('authority_binding_create_protected_insert_v1(text)','040df7d637e341e3d4949741e34674c31ba87f74ce89c602f32626528241ff99',true,'v',true,'export'),
 ('_authority_resource_access_label_sources_require_v1(jsonb,jsonb,timestamptz,integer,integer)','cc67f3220faa4440e9afbd81e9f644833871b85f598df52c77c7a5339716c416',false,'v',true,'private'),$new$))),
        ('_authority_full_contract_storage_v3()','7e5c7b2fd3599fc5b7739a51883688c12dc1dfee9129d94011538c764f9d91b2','c8869a24d51aa3277d70efc80e14e5f177426a8d3f87363147b62bb983eb7679',
            jsonb_build_array(jsonb_build_array($old$7244574f7c01a5de8b7ddeff277bbf2a6563b6293f81f6a29f1f228c7dd2f387$old$,$new$86676f94214c0a2d33ef358ecee776e1215e582db8aa00c1ebbb81180a2ca377$new$))),
        ('authority_metadata_service_account_access_label_ready_v1()','16fff54aef38282315ef7ab56dd4efff2e45bb32882813f760d424fcd7dc75ee','000df958aafcb93d72dc5db14bf2943c1037fba8b0a65cff52fb77e8c5000950',
            jsonb_build_array(jsonb_build_array($old$b86dde858bbc80d8322bcf6bb913860c8c3994436556bb670bb5071501a4aba9$old$,$new$96b6effde7e054a5eacf10cb1e721b7005a9d39783510ba767e7578893cb93c2$new$),
            jsonb_build_array($old$a35115cfdc22cf192f43b5e291604801fdfe45b9aa7c0c3b2ee245ee1dfcdd45$old$,$new$0279c59d88043eb9154019210b3e1f9660038430b663e47c7775c9737f2bcc3e$new$),
            jsonb_build_array($old$7244574f7c01a5de8b7ddeff277bbf2a6563b6293f81f6a29f1f228c7dd2f387$old$,$new$86676f94214c0a2d33ef358ecee776e1215e582db8aa00c1ebbb81180a2ca377$new$),
            jsonb_build_array($old$7e5c7b2fd3599fc5b7739a51883688c12dc1dfee9129d94011538c764f9d91b2$old$,$new$c8869a24d51aa3277d70efc80e14e5f177426a8d3f87363147b62bb983eb7679$new$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)','2571270646770f81dd4d06af09a8681cf36baf973eec6b8b4f87abe21c99c4f8','bfe8d686ea835d3887151bb0b642f3a2b0440794cd28a101c1eb57701ded2281',
            jsonb_build_array(jsonb_build_array($old$a35115cfdc22cf192f43b5e291604801fdfe45b9aa7c0c3b2ee245ee1dfcdd45$old$,$new$0279c59d88043eb9154019210b3e1f9660038430b663e47c7775c9737f2bcc3e$new$),
            jsonb_build_array($old$7e5c7b2fd3599fc5b7739a51883688c12dc1dfee9129d94011538c764f9d91b2$old$,$new$c8869a24d51aa3277d70efc80e14e5f177426a8d3f87363147b62bb983eb7679$new$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','66240b4b2737d4ffbcfaf6f1870f06afbe6298f2d12902cc0a3f9477c9f25a69','9f69969618c3519da4b70d3b3ccbd9b89fe2c2dfdba83858c52720dbd145ce76',
            jsonb_build_array(jsonb_build_array($old$2571270646770f81dd4d06af09a8681cf36baf973eec6b8b4f87abe21c99c4f8$old$,$new$bfe8d686ea835d3887151bb0b642f3a2b0440794cd28a101c1eb57701ded2281$new$)))
    ) AS edits(signature,before_hash,after_hash,body_edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'binding creation access label predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.body_edits) LOOP
            needle:=edit->>0;
            IF octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'binding creation access label edit ambiguous for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
            RAISE EXCEPTION 'binding creation access label installed body differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
           IS DISTINCT FROM item.after_hash THEN
            RAISE EXCEPTION 'binding creation access label installed catalog differs for %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding creation access label storage differs' USING ERRCODE='55000';
    END IF;
END;
$binding$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $binding$
DECLARE item record; edit jsonb; fn regprocedure; original text; body text; definition text; marker text; needle text;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','9f69969618c3519da4b70d3b3ccbd9b89fe2c2dfdba83858c52720dbd145ce76','66240b4b2737d4ffbcfaf6f1870f06afbe6298f2d12902cc0a3f9477c9f25a69',
            jsonb_build_array(jsonb_build_array($old$bfe8d686ea835d3887151bb0b642f3a2b0440794cd28a101c1eb57701ded2281$old$,$new$2571270646770f81dd4d06af09a8681cf36baf973eec6b8b4f87abe21c99c4f8$new$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)','bfe8d686ea835d3887151bb0b642f3a2b0440794cd28a101c1eb57701ded2281','2571270646770f81dd4d06af09a8681cf36baf973eec6b8b4f87abe21c99c4f8',
            jsonb_build_array(jsonb_build_array($old$c8869a24d51aa3277d70efc80e14e5f177426a8d3f87363147b62bb983eb7679$old$,$new$7e5c7b2fd3599fc5b7739a51883688c12dc1dfee9129d94011538c764f9d91b2$new$),
            jsonb_build_array($old$0279c59d88043eb9154019210b3e1f9660038430b663e47c7775c9737f2bcc3e$old$,$new$a35115cfdc22cf192f43b5e291604801fdfe45b9aa7c0c3b2ee245ee1dfcdd45$new$))),
        ('authority_metadata_service_account_access_label_ready_v1()','000df958aafcb93d72dc5db14bf2943c1037fba8b0a65cff52fb77e8c5000950','16fff54aef38282315ef7ab56dd4efff2e45bb32882813f760d424fcd7dc75ee',
            jsonb_build_array(jsonb_build_array($old$c8869a24d51aa3277d70efc80e14e5f177426a8d3f87363147b62bb983eb7679$old$,$new$7e5c7b2fd3599fc5b7739a51883688c12dc1dfee9129d94011538c764f9d91b2$new$),
            jsonb_build_array($old$86676f94214c0a2d33ef358ecee776e1215e582db8aa00c1ebbb81180a2ca377$old$,$new$7244574f7c01a5de8b7ddeff277bbf2a6563b6293f81f6a29f1f228c7dd2f387$new$),
            jsonb_build_array($old$0279c59d88043eb9154019210b3e1f9660038430b663e47c7775c9737f2bcc3e$old$,$new$a35115cfdc22cf192f43b5e291604801fdfe45b9aa7c0c3b2ee245ee1dfcdd45$new$),
            jsonb_build_array($old$96b6effde7e054a5eacf10cb1e721b7005a9d39783510ba767e7578893cb93c2$old$,$new$b86dde858bbc80d8322bcf6bb913860c8c3994436556bb670bb5071501a4aba9$new$))),
        ('_authority_full_contract_storage_v3()','c8869a24d51aa3277d70efc80e14e5f177426a8d3f87363147b62bb983eb7679','7e5c7b2fd3599fc5b7739a51883688c12dc1dfee9129d94011538c764f9d91b2',
            jsonb_build_array(jsonb_build_array($old$86676f94214c0a2d33ef358ecee776e1215e582db8aa00c1ebbb81180a2ca377$old$,$new$7244574f7c01a5de8b7ddeff277bbf2a6563b6293f81f6a29f1f228c7dd2f387$new$))),
        ('_authority_crud_storage_v3()','86676f94214c0a2d33ef358ecee776e1215e582db8aa00c1ebbb81180a2ca377','7244574f7c01a5de8b7ddeff277bbf2a6563b6293f81f6a29f1f228c7dd2f387',
            jsonb_build_array(jsonb_build_array($old$ ('authority_binding_insert_stamp_v3(text)','0e37cf1836a1625f1c518c7c847cafe3da04ef9ef692db8c1c23fb27b40d1c71',true,'v',true,'export'),
 ('_authority_binding_create_access_label_requirements_v1(text,jsonb,integer,integer)','f7676b5c71eb18f0cb61c39bf91fa3b0fafef4b9e42aa6d6561ee5f79c3f41bf',false,'v',true,'private'),
 ('authority_binding_create_labels_v1(text,text,integer,integer)','1ddc5cff38e790ae412e8024bcd8f46da01aea2383bab368f45a445ac4463599',true,'v',true,'export'),
 ('_authority_binding_create_insert_origin_v1(text,boolean)','bfb2120cd43fe299ffef14cc1d194014d82624a5409393fe3a7499de73f785c2',false,'v',true,'private'),
 ('authority_binding_create_protected_insert_v1(text)','040df7d637e341e3d4949741e34674c31ba87f74ce89c602f32626528241ff99',true,'v',true,'export'),
 ('_authority_resource_access_label_sources_require_v1(jsonb,jsonb,timestamptz,integer,integer)','cc67f3220faa4440e9afbd81e9f644833871b85f598df52c77c7a5339716c416',false,'v',true,'private'),$old$,$new$ ('authority_binding_insert_stamp_v3(text)','0e37cf1836a1625f1c518c7c847cafe3da04ef9ef692db8c1c23fb27b40d1c71',true,'v',true,'export'),$new$),
            jsonb_build_array($old$19cfed40338c316cb237302c773ebfe10a28cf21199f45573825e5f40091db4e$old$,$new$041ba309cb4e7d7e468984c7184103fbaaa49f553249fbfbfe27d052f31b2095$new$),
            jsonb_build_array($old$ad97d22e80bbf0ca722b7d384333f0520c6448c01d5605c4979e26082d55af14$old$,$new$aa7d3e5cbd52dddb378053c914d4fb510c66a1e933f991ada3eaab1a0fb32a93$new$),
            jsonb_build_array($old$96b6effde7e054a5eacf10cb1e721b7005a9d39783510ba767e7578893cb93c2$old$,$new$b86dde858bbc80d8322bcf6bb913860c8c3994436556bb670bb5071501a4aba9$new$))),
        ('authority_access_label_storage_valid_v1()','0279c59d88043eb9154019210b3e1f9660038430b663e47c7775c9737f2bcc3e','a35115cfdc22cf192f43b5e291604801fdfe45b9aa7c0c3b2ee245ee1dfcdd45',
            jsonb_build_array(jsonb_build_array($old$96b6effde7e054a5eacf10cb1e721b7005a9d39783510ba767e7578893cb93c2$old$,$new$b86dde858bbc80d8322bcf6bb913860c8c3994436556bb670bb5071501a4aba9$new$))),
        ('authority_protocol_grant_runtime(regrole)','19cfed40338c316cb237302c773ebfe10a28cf21199f45573825e5f40091db4e','041ba309cb4e7d7e468984c7184103fbaaa49f553249fbfbfe27d052f31b2095',
            jsonb_build_array(jsonb_build_array($old$  'authority_binding_insert_stamp_v3(text)',
  'authority_binding_create_labels_v1(text,text,integer,integer)',
  'authority_binding_create_protected_insert_v1(text)',$old$,$new$  'authority_binding_insert_stamp_v3(text)',$new$))),
        ('access_labels_immutable_v1()','96b6effde7e054a5eacf10cb1e721b7005a9d39783510ba767e7578893cb93c2','b86dde858bbc80d8322bcf6bb913860c8c3994436556bb670bb5071501a4aba9',
            jsonb_build_array(jsonb_build_array($old$  IF TG_RELID='kaname.access_bindings'::regclass AND TG_NAME='access_labels_immutable' AND pg_trigger_depth()=1
   AND NEW.access_labels IS DISTINCT FROM '{}'::jsonb
   AND current_user::regrole=(SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid='kaname.authority_writer_protocol'::regclass) THEN
   command:=kaname._authority_binding_create_insert_origin_v1(NEW.id,true);
   IF command IS DISTINCT FROM to_jsonb(NEW) THEN
    RAISE EXCEPTION 'initial binding access labels differ from held INSERT' USING ERRCODE='42501';END IF;
   RETURN NEW;
  END IF;
  -- Первый INSERT поглощает фазу и при пустых метках.$old$,$new$  -- Первый INSERT поглощает фазу и при пустых метках.$new$))),
        ('authority_binding_sequence_prepare_v3(text,jsonb)','ad97d22e80bbf0ca722b7d384333f0520c6448c01d5605c4979e26082d55af14','aa7d3e5cbd52dddb378053c914d4fb510c66a1e933f991ada3eaab1a0fb32a93',
            jsonb_build_array(jsonb_build_array($old$ IF p_mode='create' AND p_input ? 'access_labels' THEN
  frozen:=frozen||jsonb_build_object('binding_object_label_input',
   jsonb_build_object('actor',actor,'account',parent->>'resource_id','labels',parent->'access_labels'));
 END IF;
 PERFORM kaname._authority_sequence_freeze_v3(frozen);$old$,$new$ PERFORM kaname._authority_sequence_freeze_v3(frozen);$new$),
            jsonb_build_array($old$'revocation_reason',NULL,'grant_capability_version',0,'access_labels',coalesce(p_input->'access_labels','{}'::jsonb))));$old$,$new$'revocation_reason',NULL,'grant_capability_version',0,'access_labels','{}'::jsonb)));$new$),
            jsonb_build_array($old$  IF p_input ? 'access_labels' AND (
   proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'mode' IS DISTINCT FROM 'global'
   OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
   OR proof->>'consumer_finalized' IS DISTINCT FROM 'true' OR p_input->>'resource_type' IS DISTINCT FROM 'account'
   OR p_input->>'scope' IS DISTINCT FROM '2' OR coalesce(p_input->>'delegation_id','')<>''
   OR p_input->'is_system' IS DISTINCT FROM 'false'::jsonb OR actor IS NULL
   OR (actor->>'type'='user' AND p_input->>'granted_by_user_id' IS DISTINCT FROM actor->>'id')
   OR (actor->>'type'='service_account' AND p_input->>'granted_by_user_id' IS DISTINCT FROM '')
   OR kaname.access_labels_valid_v1(p_input->'access_labels') IS DISTINCT FROM true OR p_input->'access_labels'='{}'::jsonb
  ) THEN RAISE EXCEPTION 'binding object labels require an enrolled account create' USING ERRCODE='42501';END IF;
  subjects:=p_input->'subjects';$old$,$new$  subjects:=p_input->'subjects';$new$),
            jsonb_build_array($old$'granted_relation','is_system','delegation_id','subjects','access_labels']<>'{}' THEN$old$,$new$'granted_relation','is_system','delegation_id','subjects']<>'{}' THEN$new$)))
    ) AS edits(signature,before_hash,after_hash,body_edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'binding creation access label predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.body_edits) LOOP
            needle:=edit->>0;
            IF octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'binding creation access label edit ambiguous for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
            RAISE EXCEPTION 'binding creation access label installed body differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
           IS DISTINCT FROM item.after_hash THEN
            RAISE EXCEPTION 'binding creation access label installed catalog differs for %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding creation access label storage differs' USING ERRCODE='55000';
    END IF;
END;
$binding$;
-- +goose StatementEnd

DROP FUNCTION kaname.authority_binding_create_protected_insert_v1(text);
DROP FUNCTION kaname._authority_binding_create_insert_origin_v1(text,boolean);
DROP FUNCTION kaname.authority_binding_create_labels_v1(text,text,integer,integer);
DROP FUNCTION kaname._authority_binding_create_access_label_requirements_v1(text,jsonb,integer,integer);
