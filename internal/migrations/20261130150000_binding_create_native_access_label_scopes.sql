-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Hold the native scope of a binding, then resolve the changed protected keys.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_binding_native_scope_v1(p_row jsonb) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $scope$
DECLARE anchor_type text; anchor_id text; account_id text; project_id text;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    anchor_type:=p_row->>'resource_type';
    anchor_id:=p_row->>'resource_id';
    IF current_setting('transaction_isolation') IS DISTINCT FROM 'read committed'
       OR p_row->'is_system' IS DISTINCT FROM 'false'::jsonb OR coalesce(p_row->>'delegation_id','')<>'' THEN
        RAISE EXCEPTION 'binding labels require an ordinary native binding' USING ERRCODE='42501';
    END IF;
    IF anchor_type='cluster' AND p_row->>'scope'='1' AND anchor_id='cluster_root' THEN
        PERFORM 1 FROM ONLY kaname.clusters c WHERE c.id=anchor_id FOR SHARE OF c NOWAIT;
        IF NOT FOUND THEN RAISE EXCEPTION 'binding cluster disappeared' USING ERRCODE='P1034'; END IF;
    ELSIF anchor_type='account' AND p_row->>'scope'='2' AND anchor_id COLLATE "C" ~ '^acc[a-zA-Z0-9_-]{1,61}$' THEN
        account_id:=anchor_id;
    ELSIF anchor_type='project' AND p_row->>'scope'='3' AND anchor_id COLLATE "C" ~ '^prj[a-zA-Z0-9_-]{1,61}$' THEN
        project_id:=anchor_id;
        SELECT p.account_id INTO account_id FROM ONLY kaname.projects p WHERE p.id=project_id FOR SHARE OF p NOWAIT;
        IF account_id IS NULL OR account_id COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$' THEN
            RAISE EXCEPTION 'binding project ownership disappeared' USING ERRCODE='P1034';
        END IF;
    ELSE
        RAISE EXCEPTION 'binding native anchor differs' USING ERRCODE='42501';
    END IF;
    IF account_id IS NOT NULL THEN
        PERFORM 1 FROM ONLY kaname.accounts a WHERE a.id=account_id FOR SHARE OF a NOWAIT;
        IF NOT FOUND THEN RAISE EXCEPTION 'binding account disappeared' USING ERRCODE='P1034'; END IF;
    END IF;
    RETURN jsonb_build_object('anchor_type',anchor_type,'anchor_id',anchor_id,'account_id',account_id,'project_id',project_id);
END;
$scope$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_binding_access_label_requirements_v1(
    p_scope jsonb,p_old jsonb,p_new jsonb,p_rows integer,p_reads integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $requirements$
DECLARE
    pair record;
    definition record;
    candidates integer;
    requirements jsonb:='[]'::jsonb;
    used_rows integer;
    used_reads integer:=1;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF current_setting('transaction_isolation') IS DISTINCT FROM 'read committed'
       OR jsonb_typeof(p_scope) IS DISTINCT FROM 'object' OR NOT p_scope ?& ARRAY['anchor_type','anchor_id','account_id','project_id']
       OR kaname.access_labels_valid_v1(p_old) IS DISTINCT FROM true
       OR kaname.access_labels_valid_v1(p_new) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'invalid binding access label image' USING ERRCODE='42501';
    END IF;
    used_rows:=(SELECT count(*) FROM jsonb_object_keys(p_old))+(SELECT count(*) FROM jsonb_object_keys(p_new));
    IF p_rows IS NULL OR p_rows NOT BETWEEN used_rows AND 100000
       OR p_reads IS NULL OR p_reads NOT BETWEEN used_reads AND 4096 THEN
        RAISE EXCEPTION 'binding access label definition budget exhausted' USING ERRCODE='54000';
    END IF;
    IF p_old=p_new THEN
        RETURN jsonb_build_object('requirements',requirements,'rows',used_rows,'reads',used_reads);
    END IF;
    LOCK TABLE ONLY kaname.authority_access_label_definition IN SHARE MODE NOWAIT;
    FOR pair IN SELECT coalesce(o.key,n.key) AS key,o.value AS old_value,n.value AS new_value
        FROM jsonb_each_text(p_old) o FULL JOIN jsonb_each_text(p_new) n ON n.key=o.key
        WHERE o.value COLLATE "C" IS DISTINCT FROM n.value COLLATE "C"
        ORDER BY coalesce(o.key,n.key) COLLATE "C"
    LOOP
        used_rows:=used_rows+5;
        used_reads:=used_reads+3;
        IF used_rows>p_rows OR used_reads>p_reads THEN
            RAISE EXCEPTION 'binding access label definition budget exhausted' USING ERRCODE='54000';
        END IF;
        candidates:=0;
        FOR definition IN SELECT d.id,d.scope_kind,d.scope_id,d.revision,d.xmin::text AS row_xmin,d.ctid::text AS row_ctid
            FROM (VALUES ('cluster','cluster_root'),('account',p_scope->>'account_id'),('project',p_scope->>'project_id')) s(kind,id)
            JOIN ONLY kaname.authority_access_label_definition d ON d.scope_kind=s.kind AND d.scope_id=s.id
                AND d.module='iam' AND d.resource='accessBinding' AND d.label_key=pair.key
            ORDER BY d.id LIMIT 2
        LOOP
            candidates:=candidates+1;
            IF candidates<>1 THEN
                RAISE EXCEPTION 'binding access label definition is ambiguous' USING ERRCODE='42501';
            END IF;
            IF kaname.authority_access_label_definition_hold_v1(definition.scope_kind,definition.scope_id,'iam','accessBinding',pair.key,
                definition.id,definition.revision,definition.row_xmin,definition.row_ctid,pair.new_value) IS DISTINCT FROM true THEN
                RAISE EXCEPTION 'binding access label value or definition differs' USING ERRCODE='42501';
            END IF;
            requirements:=requirements||jsonb_build_array(jsonb_build_object('key',pair.key,
                'old_value',pair.old_value,'new_value',pair.new_value,'definition_id',definition.id,
                'scope_kind',definition.scope_kind,'scope_id',definition.scope_id,
                'revision',definition.revision,'row_xmin',definition.row_xmin,'row_ctid',definition.row_ctid));
        END LOOP;
        IF candidates<>1 THEN
            RAISE EXCEPTION 'binding access label has no applicable definition' USING ERRCODE='42501';
        END IF;
    END LOOP;
    RETURN jsonb_build_object('requirements',requirements,'rows',used_rows,'reads',used_reads);
END;
$requirements$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $binding_scope_acl$
DECLARE fn regprocedure; grant_row record;
BEGIN
    FOREACH fn IN ARRAY ARRAY[
        'kaname._authority_binding_native_scope_v1(jsonb)'::regprocedure,
        'kaname._authority_binding_access_label_requirements_v1(jsonb,jsonb,jsonb,integer,integer)'::regprocedure
    ] LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC',fn);
        FOR grant_row IN SELECT r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL pg_catalog.aclexplode(p.proacl) a
            JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
            WHERE p.oid=fn AND a.grantee<>p.proowner
        LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %I',fn,grant_row.rolname);
        END LOOP;
    END LOOP;
END;
$binding_scope_acl$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $binding_create_native_scope$
DECLARE item record; edit jsonb; fn regprocedure; original text; body text; definition text; needle text; expected integer;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('authority_binding_sequence_prepare_v3(text,jsonb)','ad97d22e80bbf0ca722b7d384333f0520c6448c01d5605c4979e26082d55af14','09c35de89c89e94bcec91a070a6e4f006030634994d8f3bdafbec0f13f11911a',
            jsonb_build_array(jsonb_build_array($prior$OR proof->>'consumer_finalized' IS DISTINCT FROM 'true' OR p_input->>'resource_type' IS DISTINCT FROM 'account'
   OR p_input->>'scope' IS DISTINCT FROM '2' OR coalesce(p_input->>'delegation_id','')<>''$prior$,$next$OR proof->>'consumer_finalized' IS DISTINCT FROM 'true'
   OR coalesce(p_input->>'delegation_id','')<>''$next$,1),
                jsonb_build_array($prior$require an enrolled account create$prior$,$next$require an enrolled native create$next$,1),
                jsonb_build_array($prior$jsonb_build_object('actor',actor,'account',parent->>'resource_id','labels',parent->'access_labels')$prior$,$next$jsonb_build_object('actor',actor,'row',maximum#>'{0,origin,new}','labels',parent->'access_labels')$next$,1))),
        ('authority_binding_create_labels_v1(text,text,integer,integer)','1ddc5cff38e790ae412e8024bcd8f46da01aea2383bab368f45a445ac4463599','63f36819fe79d002c2fe377d7610f9e2d2bd52ca8f1cc583a0de16956147d833',
            jsonb_build_array(jsonb_build_array($prior$    actor jsonb;$prior$,$next$    actor jsonb;
    target_scope jsonb;$next$,1),
                jsonb_build_array($prior$    base_rows constant integer:=3;
    base_reads constant integer:=4;$prior$,$next$    base_rows constant integer:=6;
    base_reads constant integer:=7;$next$,1),
                jsonb_build_array($prior$        result:=kaname._authority_binding_create_access_label_requirements_v1(input->>'account',input->'labels',
            p_rows-base_rows,p_reads-base_reads);$prior$,$next$        target_scope:=kaname._authority_binding_native_scope_v1(input->'row');
        result:=kaname._authority_binding_access_label_requirements_v1(target_scope,'{}'::jsonb,input->'labels',
            p_rows-base_rows,p_reads-base_reads);$next$,1))),
        ('_authority_binding_create_insert_origin_v1(text,boolean)','bfb2120cd43fe299ffef14cc1d194014d82624a5409393fe3a7499de73f785c2','1e526431924df893c12f300a52808331fe3bb4e909782bd742ced2c4f3ed8073',
            jsonb_build_array(jsonb_build_array($prior$       AND e.origin#>>'{new,id}'=p_id AND e.origin#>>'{new,resource_type}'='account'
       AND e.origin#>>'{new,resource_id}'=held#>>'{binding_object_label_input,account}'
       AND e.origin#>'{new,access_labels}'=held#>'{binding_object_label_input,labels}';$prior$,$next$       AND e.origin#>>'{new,id}'=p_id
       AND e.origin->'new'=held#>'{binding_object_label_input,row}'
       AND e.origin#>'{new,access_labels}'=held#>'{binding_object_label_input,labels}';$next$,1))),
        ('_authority_crud_storage_v3()','8592de981c362510c426628714eb6b58f570ca73444d6cfefe8faa46eb49bbfb','ce844efd00e642b32c8b750d0e6a3c1516fdeb9abfefcd6bc5eff90e8c75db39',
            jsonb_build_array(jsonb_build_array($prior$ ('_authority_binding_create_access_label_requirements_v1(text,jsonb,integer,integer)','f7676b5c71eb18f0cb61c39bf91fa3b0fafef4b9e42aa6d6561ee5f79c3f41bf',false,'v',true,'private'),$prior$,$next$ ('_authority_binding_native_scope_v1(jsonb)','19cfdc1f03ec0813beb64758c54213fea6e305accedca4cb257945b6c0acbd6b',false,'v',true,'private'),
 ('_authority_binding_access_label_requirements_v1(jsonb,jsonb,jsonb,integer,integer)','22cfa4b967220135577d5a50be8b21068fb0c21c96512d8ff9f435ea0791063e',false,'v',true,'private'),$next$,1),
                jsonb_build_array($prior$ad97d22e80bbf0ca722b7d384333f0520c6448c01d5605c4979e26082d55af14$prior$,$next$09c35de89c89e94bcec91a070a6e4f006030634994d8f3bdafbec0f13f11911a$next$,1),
                jsonb_build_array($prior$1ddc5cff38e790ae412e8024bcd8f46da01aea2383bab368f45a445ac4463599$prior$,$next$63f36819fe79d002c2fe377d7610f9e2d2bd52ca8f1cc583a0de16956147d833$next$,1),
                jsonb_build_array($prior$bfb2120cd43fe299ffef14cc1d194014d82624a5409393fe3a7499de73f785c2$prior$,$next$1e526431924df893c12f300a52808331fe3bb4e909782bd742ced2c4f3ed8073$next$,1))),
        ('_authority_full_contract_storage_v3()','aed3292a039ab8b8cbcd4a0cf2027210b5f77a9f51bc8fcda63309cc34fabdb4','bc7544b237691c390399f5fc6c9c76b00c291482cde18dca41626a1c1fa9b01d',
            jsonb_build_array(jsonb_build_array($prior$8592de981c362510c426628714eb6b58f570ca73444d6cfefe8faa46eb49bbfb$prior$,$next$ce844efd00e642b32c8b750d0e6a3c1516fdeb9abfefcd6bc5eff90e8c75db39$next$,1))),
        ('authority_metadata_service_account_access_label_ready_v1()','9d176d052dafe9eb2626b4a9ba6ebb1f9ff20d6e05bd1fde058f8299169965c6','0c0bcaca6b74c1ad4deb8c52122c3b87f7cb90814ae3d3c44d0d22e126a40383',
            jsonb_build_array(jsonb_build_array($prior$8592de981c362510c426628714eb6b58f570ca73444d6cfefe8faa46eb49bbfb$prior$,$next$ce844efd00e642b32c8b750d0e6a3c1516fdeb9abfefcd6bc5eff90e8c75db39$next$,1),
                jsonb_build_array($prior$aed3292a039ab8b8cbcd4a0cf2027210b5f77a9f51bc8fcda63309cc34fabdb4$prior$,$next$bc7544b237691c390399f5fc6c9c76b00c291482cde18dca41626a1c1fa9b01d$next$,1))),
        ('_authority_metadata_user_exports_v1(oid,boolean)','b01e9c0fe1e242686f8bf6d270a8d773b4d38d9277838eebe6e89c954eb01efd','3e2b898e49b8361530b1b3537cd8531b999c12f94d6817ad3f1869cf384cce59',
            jsonb_build_array(jsonb_build_array($prior$aed3292a039ab8b8cbcd4a0cf2027210b5f77a9f51bc8fcda63309cc34fabdb4$prior$,$next$bc7544b237691c390399f5fc6c9c76b00c291482cde18dca41626a1c1fa9b01d$next$,1))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','453f167c1eb1bcc910e15bcb723169e74d07fa58e63ddbcb96745b70acfd2fa0','beeabcba54be41a973501fd8f2a9858b9b4eabc63239fe031399ea2cca75462c',
            jsonb_build_array(jsonb_build_array($prior$b01e9c0fe1e242686f8bf6d270a8d773b4d38d9277838eebe6e89c954eb01efd$prior$,$next$3e2b898e49b8361530b1b3537cd8531b999c12f94d6817ad3f1869cf384cce59$next$,1)))
    ) AS patch(signature,before_hash,after_hash,body_edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'binding scope predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.body_edits) LOOP
            needle:=edit->>0;expected:=(edit->>2)::integer;
            IF octet_length(body)-octet_length(replace(body,needle,''))<>expected*octet_length(needle) THEN
                RAISE EXCEPTION 'binding scope input differs for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,edit->>1);
        END LOOP;
        IF encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
            RAISE EXCEPTION 'binding scope result differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,original,body);
    END LOOP;
END;
$binding_create_native_scope$;
-- +goose StatementEnd
DROP FUNCTION kaname._authority_binding_create_access_label_requirements_v1(text,jsonb,integer,integer);

-- +goose Down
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
DO $binding_scope_acl$
DECLARE fn regprocedure; grant_row record;
BEGIN
    FOREACH fn IN ARRAY ARRAY[
        'kaname._authority_binding_create_access_label_requirements_v1(text,jsonb,integer,integer)'::regprocedure
    ] LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC',fn);
        FOR grant_row IN SELECT r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL pg_catalog.aclexplode(p.proacl) a
            JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
            WHERE p.oid=fn AND a.grantee<>p.proowner
        LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %I',fn,grant_row.rolname);
        END LOOP;
    END LOOP;
END;
$binding_scope_acl$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $binding_create_native_scope$
DECLARE item record; edit jsonb; fn regprocedure; original text; body text; definition text; needle text; expected integer;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','beeabcba54be41a973501fd8f2a9858b9b4eabc63239fe031399ea2cca75462c','453f167c1eb1bcc910e15bcb723169e74d07fa58e63ddbcb96745b70acfd2fa0',
            jsonb_build_array(jsonb_build_array($prior$3e2b898e49b8361530b1b3537cd8531b999c12f94d6817ad3f1869cf384cce59$prior$,$next$b01e9c0fe1e242686f8bf6d270a8d773b4d38d9277838eebe6e89c954eb01efd$next$,1))),
        ('_authority_metadata_user_exports_v1(oid,boolean)','3e2b898e49b8361530b1b3537cd8531b999c12f94d6817ad3f1869cf384cce59','b01e9c0fe1e242686f8bf6d270a8d773b4d38d9277838eebe6e89c954eb01efd',
            jsonb_build_array(jsonb_build_array($prior$bc7544b237691c390399f5fc6c9c76b00c291482cde18dca41626a1c1fa9b01d$prior$,$next$aed3292a039ab8b8cbcd4a0cf2027210b5f77a9f51bc8fcda63309cc34fabdb4$next$,1))),
        ('authority_metadata_service_account_access_label_ready_v1()','0c0bcaca6b74c1ad4deb8c52122c3b87f7cb90814ae3d3c44d0d22e126a40383','9d176d052dafe9eb2626b4a9ba6ebb1f9ff20d6e05bd1fde058f8299169965c6',
            jsonb_build_array(jsonb_build_array($prior$bc7544b237691c390399f5fc6c9c76b00c291482cde18dca41626a1c1fa9b01d$prior$,$next$aed3292a039ab8b8cbcd4a0cf2027210b5f77a9f51bc8fcda63309cc34fabdb4$next$,1),
                jsonb_build_array($prior$ce844efd00e642b32c8b750d0e6a3c1516fdeb9abfefcd6bc5eff90e8c75db39$prior$,$next$8592de981c362510c426628714eb6b58f570ca73444d6cfefe8faa46eb49bbfb$next$,1))),
        ('_authority_full_contract_storage_v3()','bc7544b237691c390399f5fc6c9c76b00c291482cde18dca41626a1c1fa9b01d','aed3292a039ab8b8cbcd4a0cf2027210b5f77a9f51bc8fcda63309cc34fabdb4',
            jsonb_build_array(jsonb_build_array($prior$ce844efd00e642b32c8b750d0e6a3c1516fdeb9abfefcd6bc5eff90e8c75db39$prior$,$next$8592de981c362510c426628714eb6b58f570ca73444d6cfefe8faa46eb49bbfb$next$,1))),
        ('_authority_crud_storage_v3()','ce844efd00e642b32c8b750d0e6a3c1516fdeb9abfefcd6bc5eff90e8c75db39','8592de981c362510c426628714eb6b58f570ca73444d6cfefe8faa46eb49bbfb',
            jsonb_build_array(jsonb_build_array($prior$1e526431924df893c12f300a52808331fe3bb4e909782bd742ced2c4f3ed8073$prior$,$next$bfb2120cd43fe299ffef14cc1d194014d82624a5409393fe3a7499de73f785c2$next$,1),
                jsonb_build_array($prior$63f36819fe79d002c2fe377d7610f9e2d2bd52ca8f1cc583a0de16956147d833$prior$,$next$1ddc5cff38e790ae412e8024bcd8f46da01aea2383bab368f45a445ac4463599$next$,1),
                jsonb_build_array($prior$09c35de89c89e94bcec91a070a6e4f006030634994d8f3bdafbec0f13f11911a$prior$,$next$ad97d22e80bbf0ca722b7d384333f0520c6448c01d5605c4979e26082d55af14$next$,1),
                jsonb_build_array($prior$ ('_authority_binding_native_scope_v1(jsonb)','19cfdc1f03ec0813beb64758c54213fea6e305accedca4cb257945b6c0acbd6b',false,'v',true,'private'),
 ('_authority_binding_access_label_requirements_v1(jsonb,jsonb,jsonb,integer,integer)','22cfa4b967220135577d5a50be8b21068fb0c21c96512d8ff9f435ea0791063e',false,'v',true,'private'),$prior$,$next$ ('_authority_binding_create_access_label_requirements_v1(text,jsonb,integer,integer)','f7676b5c71eb18f0cb61c39bf91fa3b0fafef4b9e42aa6d6561ee5f79c3f41bf',false,'v',true,'private'),$next$,1))),
        ('_authority_binding_create_insert_origin_v1(text,boolean)','1e526431924df893c12f300a52808331fe3bb4e909782bd742ced2c4f3ed8073','bfb2120cd43fe299ffef14cc1d194014d82624a5409393fe3a7499de73f785c2',
            jsonb_build_array(jsonb_build_array($prior$       AND e.origin#>>'{new,id}'=p_id
       AND e.origin->'new'=held#>'{binding_object_label_input,row}'
       AND e.origin#>'{new,access_labels}'=held#>'{binding_object_label_input,labels}';$prior$,$next$       AND e.origin#>>'{new,id}'=p_id AND e.origin#>>'{new,resource_type}'='account'
       AND e.origin#>>'{new,resource_id}'=held#>>'{binding_object_label_input,account}'
       AND e.origin#>'{new,access_labels}'=held#>'{binding_object_label_input,labels}';$next$,1))),
        ('authority_binding_create_labels_v1(text,text,integer,integer)','63f36819fe79d002c2fe377d7610f9e2d2bd52ca8f1cc583a0de16956147d833','1ddc5cff38e790ae412e8024bcd8f46da01aea2383bab368f45a445ac4463599',
            jsonb_build_array(jsonb_build_array($prior$        target_scope:=kaname._authority_binding_native_scope_v1(input->'row');
        result:=kaname._authority_binding_access_label_requirements_v1(target_scope,'{}'::jsonb,input->'labels',
            p_rows-base_rows,p_reads-base_reads);$prior$,$next$        result:=kaname._authority_binding_create_access_label_requirements_v1(input->>'account',input->'labels',
            p_rows-base_rows,p_reads-base_reads);$next$,1),
                jsonb_build_array($prior$    base_rows constant integer:=6;
    base_reads constant integer:=7;$prior$,$next$    base_rows constant integer:=3;
    base_reads constant integer:=4;$next$,1),
                jsonb_build_array($prior$    actor jsonb;
    target_scope jsonb;$prior$,$next$    actor jsonb;$next$,1))),
        ('authority_binding_sequence_prepare_v3(text,jsonb)','09c35de89c89e94bcec91a070a6e4f006030634994d8f3bdafbec0f13f11911a','ad97d22e80bbf0ca722b7d384333f0520c6448c01d5605c4979e26082d55af14',
            jsonb_build_array(jsonb_build_array($prior$jsonb_build_object('actor',actor,'row',maximum#>'{0,origin,new}','labels',parent->'access_labels')$prior$,$next$jsonb_build_object('actor',actor,'account',parent->>'resource_id','labels',parent->'access_labels')$next$,1),
                jsonb_build_array($prior$require an enrolled native create$prior$,$next$require an enrolled account create$next$,1),
                jsonb_build_array($prior$OR proof->>'consumer_finalized' IS DISTINCT FROM 'true'
   OR coalesce(p_input->>'delegation_id','')<>''$prior$,$next$OR proof->>'consumer_finalized' IS DISTINCT FROM 'true' OR p_input->>'resource_type' IS DISTINCT FROM 'account'
   OR p_input->>'scope' IS DISTINCT FROM '2' OR coalesce(p_input->>'delegation_id','')<>''$next$,1)))
    ) AS patch(signature,before_hash,after_hash,body_edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'binding scope predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.body_edits) LOOP
            needle:=edit->>0;expected:=(edit->>2)::integer;
            IF octet_length(body)-octet_length(replace(body,needle,''))<>expected*octet_length(needle) THEN
                RAISE EXCEPTION 'binding scope input differs for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,edit->>1);
        END LOOP;
        IF encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
            RAISE EXCEPTION 'binding scope result differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,original,body);
    END LOOP;
END;
$binding_create_native_scope$;
-- +goose StatementEnd
DROP FUNCTION kaname._authority_binding_access_label_requirements_v1(jsonb,jsonb,jsonb,integer,integer);
DROP FUNCTION kaname._authority_binding_native_scope_v1(jsonb);
