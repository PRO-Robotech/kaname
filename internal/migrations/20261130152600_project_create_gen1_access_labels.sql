-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- The enrolled Gen1 Project.Create writer holds separate Apply evidence for
-- the exact NEW label map, then checks it at the final editor and Grant clock.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_project_create_access_label_requirements_v1(
    p_account text,p_labels jsonb,p_rows integer,p_reads integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $requirements$
DECLARE
    pair record;
    definition record;
    requirements jsonb:='[]'::jsonb;
    used_rows integer;
    used_reads integer:=1;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF current_setting('transaction_isolation') IS DISTINCT FROM 'read committed'
       OR coalesce(p_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'
       OR kaname.access_labels_valid_v1(p_labels) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'invalid initial project access label image' USING ERRCODE='42501';
    END IF;
    SELECT count(*) INTO used_rows FROM jsonb_object_keys(p_labels);
    IF p_rows IS NULL OR p_rows NOT BETWEEN used_rows AND 100000
       OR p_reads IS NULL OR p_reads NOT BETWEEN used_reads AND 4096 THEN
        RAISE EXCEPTION 'initial project access label budget exhausted' USING ERRCODE='54000';
    END IF;
    -- Hold the definition predicate while there is no project scope of its own.
    LOCK TABLE ONLY kaname.authority_access_label_definition IN SHARE MODE NOWAIT;
    FOR pair IN SELECT key,value FROM jsonb_each_text(p_labels) ORDER BY key COLLATE "C" LOOP
        used_rows:=used_rows+4;
        used_reads:=used_reads+3;
        IF used_rows>p_rows OR used_reads>p_reads THEN
            RAISE EXCEPTION 'initial project access label budget exhausted' USING ERRCODE='54000';
        END IF;
        SELECT d.*,count(*) OVER () AS candidates INTO definition FROM (
            SELECT q.id,q.scope_kind,q.scope_id,q.revision,q.xmin::text AS row_xmin,q.ctid::text AS row_ctid
            FROM (VALUES ('cluster','cluster_root'),('account',p_account)) s(kind,id)
            JOIN ONLY kaname.authority_access_label_definition q ON q.scope_kind=s.kind AND q.scope_id=s.id
                AND q.module='iam' AND q.resource='project' AND q.label_key=pair.key
            ORDER BY q.id LIMIT 2
        ) d LIMIT 1;
        IF NOT FOUND OR definition.candidates<>1
           OR kaname.authority_access_label_definition_hold_v1(definition.scope_kind,definition.scope_id,'iam','project',pair.key,
                definition.id,definition.revision,definition.row_xmin,definition.row_ctid,pair.value) IS DISTINCT FROM true THEN
            RETURN jsonb_build_object('requirements',NULL,'rows',used_rows,'reads',used_reads);
        END IF;
        requirements:=requirements||jsonb_build_array(jsonb_build_object('key',pair.key,
            'old_value',NULL,'new_value',pair.value,'definition_id',definition.id,
            'scope_kind',definition.scope_kind,'scope_id',definition.scope_id,
            'revision',definition.revision,'row_xmin',definition.row_xmin,'row_ctid',definition.row_ctid));
    END LOOP;
    RETURN jsonb_build_object('requirements',requirements,'rows',used_rows,'reads',used_reads);
END;
$requirements$;

CREATE FUNCTION kaname._authority_project_create_gen1_insert_origin_v1() RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $origin$
DECLARE proof jsonb; program jsonb; command jsonb; expected jsonb; state_oid oid; affected integer;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    proof:=kaname._authority_project_create_gen1_proof_v1(true);
    program:=kaname._authority_sequence_store_v3();
    command:=program->'frozen';
    state_oid:=to_regclass('pg_temp.kaname_project_create_command');
    IF pg_trigger_depth()<>1 OR program->>'family' IS DISTINCT FROM 'resource' OR command->>'kind' IS DISTINCT FROM 'project.create'
       OR NOT coalesce(isfinite((proof->>'decision_at')::timestamptz),false)
       OR program->>'decision_at' IS DISTINCT FROM proof->>'decision_at'
       OR state_oid IS DISTINCT FROM (command->>'state_oid')::oid
       OR NOT EXISTS(SELECT FROM ONLY kaname.authority_project_create_executor e
            WHERE e.singleton AND e.executor_oid=(proof->>'invoker_oid')::oid AND e.executor_name=session_user)
       OR NOT EXISTS(SELECT FROM pg_catalog.pg_class c WHERE c.oid=state_oid AND c.relnamespace=pg_my_temp_schema()
            AND c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='t'
            AND NOT(c.relrowsecurity OR c.relforcerowsecurity)
            AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
                WHERE a.grantee<>c.relowner)) THEN
        RAISE EXCEPTION 'protected project INSERT needs its signed held command' USING ERRCODE='42501';
    END IF;
    SELECT c.insert_image INTO expected FROM ONLY pg_temp.kaname_project_create_command c
        WHERE c.nonce=(proof->>'nonce')::uuid AND c.completed_at IS NULL;
    IF expected IS NULL OR expected->'access_labels'='{}'::jsonb
       OR expected IS DISTINCT FROM (command->'project')||jsonb_build_object('created_at',(proof->>'decision_at')::timestamptz)
       OR program#>'{selected,0,origin}' IS DISTINCT FROM jsonb_build_object(
           'table','projects','operation','INSERT','when','AFTER','old',NULL,'new',expected) THEN
        RAISE EXCEPTION 'protected project INSERT image differs' USING ERRCODE='42501';
    END IF;
    UPDATE ONLY pg_temp.kaname_project_create_command SET insert_image=NULL
        WHERE nonce=(proof->>'nonce')::uuid AND completed_at IS NULL AND insert_image=expected;
    GET DIAGNOSTICS affected=ROW_COUNT;
    IF affected<>1 THEN
        RAISE EXCEPTION 'protected project INSERT approval was consumed' USING ERRCODE='42501';
    END IF;
    RETURN expected;
END;
$origin$;

DO $private$
DECLARE fn regprocedure; grantee record;
BEGIN
    FOREACH fn IN ARRAY ARRAY[
        'kaname._authority_project_create_access_label_requirements_v1(text,jsonb,integer,integer)'::regprocedure,
        'kaname._authority_project_create_gen1_insert_origin_v1()'::regprocedure
    ] LOOP
        FOR grantee IN SELECT a.grantee,r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
            WHERE p.oid=fn AND a.grantee<>p.proowner
        LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',fn,
                CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
        END LOOP;
    END LOOP;
END;
$private$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $project$
DECLARE item record; change jsonb; fn regprocedure; original text; body text; definition text; marker text; needle text;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('authority_project_create_gen1_prepare_v1(jsonb,text,text,text,text,text,text,jsonb,integer,integer,oid,text)',
         'e76934dca347ff7cf711109e2a12f87cb5203a743d3de599f27680d0f3e7cd91',
         '0256edfd474a51f121160dc90af219e76488d75d9f24f8b95fddb07730deba79',
         jsonb_build_array(
            jsonb_build_array($prior$    account_present boolean; id_present boolean; name_present boolean;$prior$,$next$    account_present boolean; id_present boolean; name_present boolean; actor_active boolean;
    label_requirements jsonb; apply_receipt jsonb;
    used_rows integer:=16; used_reads integer:=40;$next$),
            jsonb_build_array($prior$p_project-ARRAY['id','account_id','name','description','labels']$prior$,$next$p_project-ARRAY['id','account_id','name','description','labels','access_labels']$next$),
            jsonb_build_array($prior$jsonb_each(p_project-'labels')$prior$,$next$jsonb_each(p_project-ARRAY['labels','access_labels'])$next$),
            jsonb_build_array($prior$       OR kaname.labels_valid(p_project->'labels') IS DISTINCT FROM true$prior$,$next$       OR kaname.labels_valid(p_project->'labels') IS DISTINCT FROM true
       OR kaname.access_labels_valid_v1(coalesce(p_project->'access_labels','{}'::jsonb)) IS DISTINCT FROM true$next$),
            jsonb_build_array($prior$        PERFORM id FROM ONLY kaname.users WHERE id=p_actor_id FOR SHARE NOWAIT;
    ELSE
        PERFORM id FROM ONLY kaname.service_accounts WHERE id=p_actor_id FOR SHARE NOWAIT;$prior$,$next$        SELECT email_verified_at IS NOT NULL INTO actor_active FROM ONLY kaname.users WHERE id=p_actor_id FOR SHARE NOWAIT;
    ELSE
        SELECT enabled INTO actor_active FROM ONLY kaname.service_accounts WHERE id=p_actor_id FOR SHARE NOWAIT;$next$),
            jsonb_build_array($prior$    image:=p_project||jsonb_build_object('access_labels','{}'::jsonb);$prior$,$next$    image:=p_project||jsonb_build_object('access_labels',coalesce(p_project->'access_labels','{}'::jsonb));$next$),
            jsonb_build_array($prior$p_reads-40);
    CREATE TEMP TABLE kaname_project_create_command($prior$,$next$p_reads-used_reads);
    used_reads:=used_reads+seq_reads;
    IF account_present AND actor_active AND image->'access_labels'<>'{}'::jsonb THEN
        -- Leave Apply denials to the final command after the editor and Grant decisions.
        label_requirements:=kaname._authority_project_create_access_label_requirements_v1(
            aid,image->'access_labels',p_rows-used_rows,p_reads-used_reads);
        used_rows:=used_rows+(label_requirements->>'rows')::integer;
        used_reads:=used_reads+(label_requirements->>'reads')::integer;
        IF jsonb_typeof(label_requirements->'requirements')='array' THEN
            apply_receipt:=kaname._authority_resource_access_label_sources_hold_v1(p_actor_type,p_actor_id,
                label_requirements->'requirements',p_rows-used_rows,p_reads-used_reads);
            used_rows:=used_rows+(apply_receipt->>'rows')::integer;
            used_reads:=used_reads+(apply_receipt->>'reads')::integer;
        END IF;
    END IF;
    CREATE TEMP TABLE kaname_project_create_command($next$),
            jsonb_build_array($prior$    name_present boolean NOT NULL, completed_at timestamptz$prior$,$next$    name_present boolean NOT NULL, insert_image jsonb, completed_at timestamptz$next$),
            jsonb_build_array($prior$        'state_oid','pg_temp.kaname_project_create_command'::regclass::oid,'project',image,'actor_id',p_actor_id,$prior$,$next$        'state_oid','pg_temp.kaname_project_create_command'::regclass::oid,'project',image,
        'actor_type',p_actor_type,'actor_id',p_actor_id,'label_requirements',label_requirements->'requirements','apply_receipt',apply_receipt,$next$),
            jsonb_build_array($prior$    RETURN jsonb_build_object('entry_at',entry_at,'rows',16,'reads',40+seq_reads);$prior$,$next$    RETURN jsonb_build_object('entry_at',entry_at,'rows',used_rows,'reads',used_reads);$next$))),
        ('authority_project_create_gen1_apply_v1(timestamptz,integer,integer,oid,text)',
         'c1c1f43d9bb3274bd9655d6c52b89b124fe3b59f027c32e51e66ea43a9043b36',
         'a5080e72037a22528bb8b7a8ac5a46ccc0cd0abd57acfe81eca1b15357384fcf',
         jsonb_build_array(
            jsonb_build_array($prior$    aid text; pid text; stamp timestamptz:=transaction_timestamp(); affected integer;$prior$,$next$    aid text; pid text; stamp timestamptz:=transaction_timestamp(); affected integer;
    applied jsonb:='{"rows":0,"reads":0}'::jsonb;
    used_rows integer:=16; used_reads integer:=20;$next$),
            jsonb_build_array($prior$    IF held.id_present THEN RAISE EXCEPTION 'project id already exists' USING ERRCODE='23505',CONSTRAINT='projects_pkey';END IF;
    IF held.name_present THEN RAISE EXCEPTION 'project name already exists' USING ERRCODE='23505',CONSTRAINT='projects_account_name_unique';END IF;

    body:=(command->'project')||jsonb_build_object('created_at',p_decision);$prior$,$next$    body:=(command->'project')||jsonb_build_object('created_at',p_decision);
    IF body->'access_labels'<>'{}'::jsonb THEN
        IF command#>'{apply_receipt,actor}' IS DISTINCT FROM
           jsonb_build_object('type',command->>'actor_type','id',command->>'actor_id') THEN
            RAISE EXCEPTION 'project access label Apply unavailable' USING ERRCODE='42501',CONSTRAINT='project_create_apply';
        END IF;
        -- The private INSERT approval and its one-time consumption share this budget.
        used_rows:=used_rows+4;
        used_reads:=used_reads+6;
        BEGIN
            applied:=kaname._authority_resource_access_label_sources_require_v1(command->'apply_receipt',
                command->'label_requirements',p_decision,p_rows-used_rows,p_reads-used_reads);
        EXCEPTION WHEN insufficient_privilege THEN
            RAISE EXCEPTION 'project access label Apply unavailable' USING ERRCODE='42501',CONSTRAINT='project_create_apply';
        END;
        used_rows:=used_rows+(applied->>'rows')::integer;
        used_reads:=used_reads+(applied->>'reads')::integer;
    END IF;
    IF held.id_present THEN RAISE EXCEPTION 'project id already exists' USING ERRCODE='23505',CONSTRAINT='projects_pkey';END IF;
    IF held.name_present THEN RAISE EXCEPTION 'project name already exists' USING ERRCODE='23505',CONSTRAINT='projects_account_name_unique';END IF;$next$),
            jsonb_build_array($prior$    INSERT INTO kaname.projects AS p(id,account_id,name,description,labels,created_at)
        VALUES(pid,aid,body->>'name',body->>'description',body->'labels',p_decision) RETURNING to_jsonb(p) INTO STRICT actual;$prior$,$next$    IF body->'access_labels'<>'{}'::jsonb THEN
        UPDATE ONLY pg_temp.kaname_project_create_command SET insert_image=body
            WHERE nonce=(proof->>'nonce')::uuid AND completed_at IS NULL AND insert_image IS NULL;
        GET DIAGNOSTICS affected=ROW_COUNT;
        IF affected<>1 THEN
            RAISE EXCEPTION 'protected project INSERT approval was already opened' USING ERRCODE='42501';
        END IF;
    END IF;
    INSERT INTO kaname.projects AS p(id,account_id,name,description,labels,access_labels,created_at)
        VALUES(pid,aid,body->>'name',body->>'description',body->'labels',body->'access_labels',p_decision)
        RETURNING to_jsonb(p) INTO STRICT actual;$next$),
            jsonb_build_array($prior$            'actor',command->>'actor_id','resource_type','project','resource_id',pid,'account_id',aid,'name',body->>'name'),
            'pending',0,stamp,stamp);$prior$,$next$            'actor',command->>'actor_id','resource_type','project','resource_id',pid,'account_id',aid,'name',body->>'name')
            || CASE WHEN actual->'access_labels'<>'{}'::jsonb THEN jsonb_build_object('access_labels',actual->'access_labels')
                    ELSE '{}'::jsonb END,
            'pending',0,stamp,stamp);$next$),
            jsonb_build_array($prior$    UPDATE ONLY pg_temp.kaname_project_create_command SET completed_at=p_decision
        WHERE nonce=(proof->>'nonce')::uuid AND completed_at IS NULL;$prior$,$next$    UPDATE ONLY pg_temp.kaname_project_create_command SET completed_at=p_decision
        WHERE nonce=(proof->>'nonce')::uuid AND completed_at IS NULL AND insert_image IS NULL;$next$),
            jsonb_build_array($prior$    RETURN jsonb_build_object('project',actual,'decision_at',p_decision,'rows',16,'reads',20);$prior$,$next$    RETURN jsonb_build_object('project',actual,'decision_at',p_decision,'rows',used_rows,'reads',used_reads);$next$))),
        ('access_labels_immutable_v1()',
         'e872f1c0170be6633afd5909c634d06cc298132318b8df4cd33bc09addd2e50a',
         '7936e5a625a92d535536f9000e717a29f3781eb0256a886b0ad97e798aa1403b',
         jsonb_build_array(
            jsonb_build_array($prior$  IF TG_RELID='kaname.access_bindings'::regclass AND TG_NAME='access_labels_immutable' AND pg_trigger_depth()=1$prior$,$next$  IF TG_RELID='kaname.projects'::regclass AND TG_NAME='access_labels_immutable' AND pg_trigger_depth()=1
   AND NEW.access_labels IS DISTINCT FROM '{}'::jsonb
   AND to_regclass('pg_temp.kaname_project_create_command') IS NOT NULL
   AND current_user::regrole=(SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid='kaname.authority_writer_protocol'::regclass) THEN
   command:=kaname._authority_project_create_gen1_insert_origin_v1();
   IF command IS DISTINCT FROM to_jsonb(NEW) THEN
    RAISE EXCEPTION 'initial project access labels differ from held INSERT' USING ERRCODE='42501';END IF;
   RETURN NEW;
  END IF;
  IF TG_RELID='kaname.access_bindings'::regclass AND TG_NAME='access_labels_immutable' AND pg_trigger_depth()=1$next$))),
        ('authority_project_create_gen1_ready_v1(oid,text)',
         '86844f243f00f8bb966c58a598f10ad38b59b67f7581eb86b6a8f2b360d6c815',
         'f5641b7b3bfe5731e77b2639c75c303c86dccff9f36065f05441c12aeb2d8bee',
         jsonb_build_array(
            jsonb_build_array($prior$e76934dca347ff7cf711109e2a12f87cb5203a743d3de599f27680d0f3e7cd91$prior$,$next$0256edfd474a51f121160dc90af219e76488d75d9f24f8b95fddb07730deba79$next$),
            jsonb_build_array($prior$c1c1f43d9bb3274bd9655d6c52b89b124fe3b59f027c32e51e66ea43a9043b36$prior$,$next$a5080e72037a22528bb8b7a8ac5a46ccc0cd0abd57acfe81eca1b15357384fcf$next$),
            jsonb_build_array($prior$           ('_authority_project_create_gen1_dependencies_v1(oid)',$prior$,$next$           ('_authority_project_create_access_label_requirements_v1(text,jsonb,integer,integer)','d3b57e0d4bfb89e47b8fc4cf0e26b95a7776d401f792a988b5093aba3b60fa1c',false,false,'jsonb','v'),
           ('_authority_project_create_gen1_insert_origin_v1()','a0cd712a91bd6901b49ecd9744b9af1be4b0bf1e86c2a96773c09851810426af',false,false,'jsonb','v'),
           ('authority_access_label_definition_hold_v1(text,text,text,text,text,uuid,bigint,text,text,text)','b859960574d437d1422b8bf6e2a46eff5c76967dcdbb50c709056dbefb69c912',false,false,'boolean','v'),
           ('_authority_resource_access_label_sources_hold_v1(text,text,jsonb,integer,integer)','6c5d4260df16a17e56fe6c12b3490282fb182f8f3985d44411f9f6be02b82e56',false,false,'jsonb','v'),
           ('_authority_resource_access_label_sources_require_v1(jsonb,jsonb,timestamptz,integer,integer)','cc67f3220faa4440e9afbd81e9f644833871b85f598df52c77c7a5339716c416',false,false,'jsonb','v'),
           ('_authority_project_create_gen1_dependencies_v1(oid)',$next$))),
        ('_authority_crud_storage_v3()',
         '01efc8a1f5cd2abc4e05968c222438b7db05873a787ec7e4d0f2bcad6ae6352e',
         '9ebf029d15b888cc4bec15998057f504d9b0e52350ba940d6aeb78f0cf613f68',
         jsonb_build_array(
            jsonb_build_array($prior$e872f1c0170be6633afd5909c634d06cc298132318b8df4cd33bc09addd2e50a$prior$,$next$7936e5a625a92d535536f9000e717a29f3781eb0256a886b0ad97e798aa1403b$next$))),
        ('_authority_full_contract_storage_v3()',
         'adaeb4c0386265d6754de73fe9c3dbbd838bddabd7d9a44011ab4c26a540ca39',
         '29a29f6d024161cb89cae919c24fc9c57d5aca55fc102d54d42b0334ab1fa378',
         jsonb_build_array(
            jsonb_build_array($prior$01efc8a1f5cd2abc4e05968c222438b7db05873a787ec7e4d0f2bcad6ae6352e$prior$,$next$9ebf029d15b888cc4bec15998057f504d9b0e52350ba940d6aeb78f0cf613f68$next$))),
        ('authority_access_label_storage_valid_v1()',
         '25bb853c10381a3cae9fa629cc2f840071f88a1a12317e2a82e674322c7d3ea2',
         'f315b5a2f88333a318509074b41436368ee65a8a3dd01f928d709171d4dbb855',
         jsonb_build_array(
            jsonb_build_array($prior$e872f1c0170be6633afd5909c634d06cc298132318b8df4cd33bc09addd2e50a$prior$,$next$7936e5a625a92d535536f9000e717a29f3781eb0256a886b0ad97e798aa1403b$next$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'bc1c198cfa78782516427e83e52bdb599867c5cc17faa4720dcd7ad434d055a9',
         'fc0e99268727f8269d3e5224e58d94df1c46a298ad5b700c3f02b703141f264f',
         jsonb_build_array(
            jsonb_build_array($prior$e872f1c0170be6633afd5909c634d06cc298132318b8df4cd33bc09addd2e50a$prior$,$next$7936e5a625a92d535536f9000e717a29f3781eb0256a886b0ad97e798aa1403b$next$),
            jsonb_build_array($prior$01efc8a1f5cd2abc4e05968c222438b7db05873a787ec7e4d0f2bcad6ae6352e$prior$,$next$9ebf029d15b888cc4bec15998057f504d9b0e52350ba940d6aeb78f0cf613f68$next$),
            jsonb_build_array($prior$adaeb4c0386265d6754de73fe9c3dbbd838bddabd7d9a44011ab4c26a540ca39$prior$,$next$29a29f6d024161cb89cae919c24fc9c57d5aca55fc102d54d42b0334ab1fa378$next$),
            jsonb_build_array($prior$25bb853c10381a3cae9fa629cc2f840071f88a1a12317e2a82e674322c7d3ea2$prior$,$next$f315b5a2f88333a318509074b41436368ee65a8a3dd01f928d709171d4dbb855$next$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         'b0af57511fa0cc137525a4c76e6e97624cebd92d7af2b470ded4f8f917e0b047',
         '06c4f80f107535c8a00dff4a6f3bea47ced0a11182008ac54f439d34d79c529c',
         jsonb_build_array(
            jsonb_build_array($prior$adaeb4c0386265d6754de73fe9c3dbbd838bddabd7d9a44011ab4c26a540ca39$prior$,$next$29a29f6d024161cb89cae919c24fc9c57d5aca55fc102d54d42b0334ab1fa378$next$),
            jsonb_build_array($prior$25bb853c10381a3cae9fa629cc2f840071f88a1a12317e2a82e674322c7d3ea2$prior$,$next$f315b5a2f88333a318509074b41436368ee65a8a3dd01f928d709171d4dbb855$next$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '20166360a34feea7fcedb0c0568feaea0a4d711a2156f331be39ff2e6ba579b6',
         '8d3e71a23920d59e51c9a933ddd7b605d0ca7763610bf079f778ea583506be48',
         jsonb_build_array(
            jsonb_build_array($prior$b0af57511fa0cc137525a4c76e6e97624cebd92d7af2b470ded4f8f917e0b047$prior$,$next$06c4f80f107535c8a00dff4a6f3bea47ced0a11182008ac54f439d34d79c529c$next$)))
    ) AS edits(signature,prior,installed,body_edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'Project.Create access label predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR change IN SELECT e.value FROM jsonb_array_elements(item.body_edits) WITH ORDINALITY e(value,position)
            ORDER BY e.position
        LOOP
            needle:=change->>0;
            IF octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'Project.Create access label edit differs for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,change->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'Project.Create access label intended body differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
           IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'Project.Create access label installed body differs for %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'Project.Create access label storage contract differs' USING ERRCODE='55000';
    END IF;
END;
$project$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $project$
DECLARE item record; change jsonb; fn regprocedure; original text; body text; definition text; marker text; needle text;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '8d3e71a23920d59e51c9a933ddd7b605d0ca7763610bf079f778ea583506be48',
         '20166360a34feea7fcedb0c0568feaea0a4d711a2156f331be39ff2e6ba579b6',
         jsonb_build_array(
            jsonb_build_array($prior$06c4f80f107535c8a00dff4a6f3bea47ced0a11182008ac54f439d34d79c529c$prior$,$next$b0af57511fa0cc137525a4c76e6e97624cebd92d7af2b470ded4f8f917e0b047$next$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '06c4f80f107535c8a00dff4a6f3bea47ced0a11182008ac54f439d34d79c529c',
         'b0af57511fa0cc137525a4c76e6e97624cebd92d7af2b470ded4f8f917e0b047',
         jsonb_build_array(
            jsonb_build_array($prior$f315b5a2f88333a318509074b41436368ee65a8a3dd01f928d709171d4dbb855$prior$,$next$25bb853c10381a3cae9fa629cc2f840071f88a1a12317e2a82e674322c7d3ea2$next$),
            jsonb_build_array($prior$29a29f6d024161cb89cae919c24fc9c57d5aca55fc102d54d42b0334ab1fa378$prior$,$next$adaeb4c0386265d6754de73fe9c3dbbd838bddabd7d9a44011ab4c26a540ca39$next$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'fc0e99268727f8269d3e5224e58d94df1c46a298ad5b700c3f02b703141f264f',
         'bc1c198cfa78782516427e83e52bdb599867c5cc17faa4720dcd7ad434d055a9',
         jsonb_build_array(
            jsonb_build_array($prior$f315b5a2f88333a318509074b41436368ee65a8a3dd01f928d709171d4dbb855$prior$,$next$25bb853c10381a3cae9fa629cc2f840071f88a1a12317e2a82e674322c7d3ea2$next$),
            jsonb_build_array($prior$29a29f6d024161cb89cae919c24fc9c57d5aca55fc102d54d42b0334ab1fa378$prior$,$next$adaeb4c0386265d6754de73fe9c3dbbd838bddabd7d9a44011ab4c26a540ca39$next$),
            jsonb_build_array($prior$9ebf029d15b888cc4bec15998057f504d9b0e52350ba940d6aeb78f0cf613f68$prior$,$next$01efc8a1f5cd2abc4e05968c222438b7db05873a787ec7e4d0f2bcad6ae6352e$next$),
            jsonb_build_array($prior$7936e5a625a92d535536f9000e717a29f3781eb0256a886b0ad97e798aa1403b$prior$,$next$e872f1c0170be6633afd5909c634d06cc298132318b8df4cd33bc09addd2e50a$next$))),
        ('authority_access_label_storage_valid_v1()',
         'f315b5a2f88333a318509074b41436368ee65a8a3dd01f928d709171d4dbb855',
         '25bb853c10381a3cae9fa629cc2f840071f88a1a12317e2a82e674322c7d3ea2',
         jsonb_build_array(
            jsonb_build_array($prior$7936e5a625a92d535536f9000e717a29f3781eb0256a886b0ad97e798aa1403b$prior$,$next$e872f1c0170be6633afd5909c634d06cc298132318b8df4cd33bc09addd2e50a$next$))),
        ('_authority_full_contract_storage_v3()',
         '29a29f6d024161cb89cae919c24fc9c57d5aca55fc102d54d42b0334ab1fa378',
         'adaeb4c0386265d6754de73fe9c3dbbd838bddabd7d9a44011ab4c26a540ca39',
         jsonb_build_array(
            jsonb_build_array($prior$9ebf029d15b888cc4bec15998057f504d9b0e52350ba940d6aeb78f0cf613f68$prior$,$next$01efc8a1f5cd2abc4e05968c222438b7db05873a787ec7e4d0f2bcad6ae6352e$next$))),
        ('_authority_crud_storage_v3()',
         '9ebf029d15b888cc4bec15998057f504d9b0e52350ba940d6aeb78f0cf613f68',
         '01efc8a1f5cd2abc4e05968c222438b7db05873a787ec7e4d0f2bcad6ae6352e',
         jsonb_build_array(
            jsonb_build_array($prior$7936e5a625a92d535536f9000e717a29f3781eb0256a886b0ad97e798aa1403b$prior$,$next$e872f1c0170be6633afd5909c634d06cc298132318b8df4cd33bc09addd2e50a$next$))),
        ('authority_project_create_gen1_ready_v1(oid,text)',
         'f5641b7b3bfe5731e77b2639c75c303c86dccff9f36065f05441c12aeb2d8bee',
         '86844f243f00f8bb966c58a598f10ad38b59b67f7581eb86b6a8f2b360d6c815',
         jsonb_build_array(
            jsonb_build_array($prior$           ('_authority_project_create_access_label_requirements_v1(text,jsonb,integer,integer)','d3b57e0d4bfb89e47b8fc4cf0e26b95a7776d401f792a988b5093aba3b60fa1c',false,false,'jsonb','v'),
           ('_authority_project_create_gen1_insert_origin_v1()','a0cd712a91bd6901b49ecd9744b9af1be4b0bf1e86c2a96773c09851810426af',false,false,'jsonb','v'),
           ('authority_access_label_definition_hold_v1(text,text,text,text,text,uuid,bigint,text,text,text)','b859960574d437d1422b8bf6e2a46eff5c76967dcdbb50c709056dbefb69c912',false,false,'boolean','v'),
           ('_authority_resource_access_label_sources_hold_v1(text,text,jsonb,integer,integer)','6c5d4260df16a17e56fe6c12b3490282fb182f8f3985d44411f9f6be02b82e56',false,false,'jsonb','v'),
           ('_authority_resource_access_label_sources_require_v1(jsonb,jsonb,timestamptz,integer,integer)','cc67f3220faa4440e9afbd81e9f644833871b85f598df52c77c7a5339716c416',false,false,'jsonb','v'),
           ('_authority_project_create_gen1_dependencies_v1(oid)',$prior$,$next$           ('_authority_project_create_gen1_dependencies_v1(oid)',$next$),
            jsonb_build_array($prior$a5080e72037a22528bb8b7a8ac5a46ccc0cd0abd57acfe81eca1b15357384fcf$prior$,$next$c1c1f43d9bb3274bd9655d6c52b89b124fe3b59f027c32e51e66ea43a9043b36$next$),
            jsonb_build_array($prior$0256edfd474a51f121160dc90af219e76488d75d9f24f8b95fddb07730deba79$prior$,$next$e76934dca347ff7cf711109e2a12f87cb5203a743d3de599f27680d0f3e7cd91$next$))),
        ('access_labels_immutable_v1()',
         '7936e5a625a92d535536f9000e717a29f3781eb0256a886b0ad97e798aa1403b',
         'e872f1c0170be6633afd5909c634d06cc298132318b8df4cd33bc09addd2e50a',
         jsonb_build_array(
            jsonb_build_array($prior$  IF TG_RELID='kaname.projects'::regclass AND TG_NAME='access_labels_immutable' AND pg_trigger_depth()=1
   AND NEW.access_labels IS DISTINCT FROM '{}'::jsonb
   AND to_regclass('pg_temp.kaname_project_create_command') IS NOT NULL
   AND current_user::regrole=(SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid='kaname.authority_writer_protocol'::regclass) THEN
   command:=kaname._authority_project_create_gen1_insert_origin_v1();
   IF command IS DISTINCT FROM to_jsonb(NEW) THEN
    RAISE EXCEPTION 'initial project access labels differ from held INSERT' USING ERRCODE='42501';END IF;
   RETURN NEW;
  END IF;
  IF TG_RELID='kaname.access_bindings'::regclass AND TG_NAME='access_labels_immutable' AND pg_trigger_depth()=1$prior$,$next$  IF TG_RELID='kaname.access_bindings'::regclass AND TG_NAME='access_labels_immutable' AND pg_trigger_depth()=1$next$))),
        ('authority_project_create_gen1_apply_v1(timestamptz,integer,integer,oid,text)',
         'a5080e72037a22528bb8b7a8ac5a46ccc0cd0abd57acfe81eca1b15357384fcf',
         'c1c1f43d9bb3274bd9655d6c52b89b124fe3b59f027c32e51e66ea43a9043b36',
         jsonb_build_array(
            jsonb_build_array($prior$    RETURN jsonb_build_object('project',actual,'decision_at',p_decision,'rows',used_rows,'reads',used_reads);$prior$,$next$    RETURN jsonb_build_object('project',actual,'decision_at',p_decision,'rows',16,'reads',20);$next$),
            jsonb_build_array($prior$    UPDATE ONLY pg_temp.kaname_project_create_command SET completed_at=p_decision
        WHERE nonce=(proof->>'nonce')::uuid AND completed_at IS NULL AND insert_image IS NULL;$prior$,$next$    UPDATE ONLY pg_temp.kaname_project_create_command SET completed_at=p_decision
        WHERE nonce=(proof->>'nonce')::uuid AND completed_at IS NULL;$next$),
            jsonb_build_array($prior$            'actor',command->>'actor_id','resource_type','project','resource_id',pid,'account_id',aid,'name',body->>'name')
            || CASE WHEN actual->'access_labels'<>'{}'::jsonb THEN jsonb_build_object('access_labels',actual->'access_labels')
                    ELSE '{}'::jsonb END,
            'pending',0,stamp,stamp);$prior$,$next$            'actor',command->>'actor_id','resource_type','project','resource_id',pid,'account_id',aid,'name',body->>'name'),
            'pending',0,stamp,stamp);$next$),
            jsonb_build_array($prior$    IF body->'access_labels'<>'{}'::jsonb THEN
        UPDATE ONLY pg_temp.kaname_project_create_command SET insert_image=body
            WHERE nonce=(proof->>'nonce')::uuid AND completed_at IS NULL AND insert_image IS NULL;
        GET DIAGNOSTICS affected=ROW_COUNT;
        IF affected<>1 THEN
            RAISE EXCEPTION 'protected project INSERT approval was already opened' USING ERRCODE='42501';
        END IF;
    END IF;
    INSERT INTO kaname.projects AS p(id,account_id,name,description,labels,access_labels,created_at)
        VALUES(pid,aid,body->>'name',body->>'description',body->'labels',body->'access_labels',p_decision)
        RETURNING to_jsonb(p) INTO STRICT actual;$prior$,$next$    INSERT INTO kaname.projects AS p(id,account_id,name,description,labels,created_at)
        VALUES(pid,aid,body->>'name',body->>'description',body->'labels',p_decision) RETURNING to_jsonb(p) INTO STRICT actual;$next$),
            jsonb_build_array($prior$    body:=(command->'project')||jsonb_build_object('created_at',p_decision);
    IF body->'access_labels'<>'{}'::jsonb THEN
        IF command#>'{apply_receipt,actor}' IS DISTINCT FROM
           jsonb_build_object('type',command->>'actor_type','id',command->>'actor_id') THEN
            RAISE EXCEPTION 'project access label Apply unavailable' USING ERRCODE='42501',CONSTRAINT='project_create_apply';
        END IF;
        -- The private INSERT approval and its one-time consumption share this budget.
        used_rows:=used_rows+4;
        used_reads:=used_reads+6;
        BEGIN
            applied:=kaname._authority_resource_access_label_sources_require_v1(command->'apply_receipt',
                command->'label_requirements',p_decision,p_rows-used_rows,p_reads-used_reads);
        EXCEPTION WHEN insufficient_privilege THEN
            RAISE EXCEPTION 'project access label Apply unavailable' USING ERRCODE='42501',CONSTRAINT='project_create_apply';
        END;
        used_rows:=used_rows+(applied->>'rows')::integer;
        used_reads:=used_reads+(applied->>'reads')::integer;
    END IF;
    IF held.id_present THEN RAISE EXCEPTION 'project id already exists' USING ERRCODE='23505',CONSTRAINT='projects_pkey';END IF;
    IF held.name_present THEN RAISE EXCEPTION 'project name already exists' USING ERRCODE='23505',CONSTRAINT='projects_account_name_unique';END IF;$prior$,$next$    IF held.id_present THEN RAISE EXCEPTION 'project id already exists' USING ERRCODE='23505',CONSTRAINT='projects_pkey';END IF;
    IF held.name_present THEN RAISE EXCEPTION 'project name already exists' USING ERRCODE='23505',CONSTRAINT='projects_account_name_unique';END IF;

    body:=(command->'project')||jsonb_build_object('created_at',p_decision);$next$),
            jsonb_build_array($prior$    aid text; pid text; stamp timestamptz:=transaction_timestamp(); affected integer;
    applied jsonb:='{"rows":0,"reads":0}'::jsonb;
    used_rows integer:=16; used_reads integer:=20;$prior$,$next$    aid text; pid text; stamp timestamptz:=transaction_timestamp(); affected integer;$next$))),
        ('authority_project_create_gen1_prepare_v1(jsonb,text,text,text,text,text,text,jsonb,integer,integer,oid,text)',
         '0256edfd474a51f121160dc90af219e76488d75d9f24f8b95fddb07730deba79',
         'e76934dca347ff7cf711109e2a12f87cb5203a743d3de599f27680d0f3e7cd91',
         jsonb_build_array(
            jsonb_build_array($prior$    RETURN jsonb_build_object('entry_at',entry_at,'rows',used_rows,'reads',used_reads);$prior$,$next$    RETURN jsonb_build_object('entry_at',entry_at,'rows',16,'reads',40+seq_reads);$next$),
            jsonb_build_array($prior$        'state_oid','pg_temp.kaname_project_create_command'::regclass::oid,'project',image,
        'actor_type',p_actor_type,'actor_id',p_actor_id,'label_requirements',label_requirements->'requirements','apply_receipt',apply_receipt,$prior$,$next$        'state_oid','pg_temp.kaname_project_create_command'::regclass::oid,'project',image,'actor_id',p_actor_id,$next$),
            jsonb_build_array($prior$    name_present boolean NOT NULL, insert_image jsonb, completed_at timestamptz$prior$,$next$    name_present boolean NOT NULL, completed_at timestamptz$next$),
            jsonb_build_array($prior$p_reads-used_reads);
    used_reads:=used_reads+seq_reads;
    IF account_present AND actor_active AND image->'access_labels'<>'{}'::jsonb THEN
        -- Leave Apply denials to the final command after the editor and Grant decisions.
        label_requirements:=kaname._authority_project_create_access_label_requirements_v1(
            aid,image->'access_labels',p_rows-used_rows,p_reads-used_reads);
        used_rows:=used_rows+(label_requirements->>'rows')::integer;
        used_reads:=used_reads+(label_requirements->>'reads')::integer;
        IF jsonb_typeof(label_requirements->'requirements')='array' THEN
            apply_receipt:=kaname._authority_resource_access_label_sources_hold_v1(p_actor_type,p_actor_id,
                label_requirements->'requirements',p_rows-used_rows,p_reads-used_reads);
            used_rows:=used_rows+(apply_receipt->>'rows')::integer;
            used_reads:=used_reads+(apply_receipt->>'reads')::integer;
        END IF;
    END IF;
    CREATE TEMP TABLE kaname_project_create_command($prior$,$next$p_reads-40);
    CREATE TEMP TABLE kaname_project_create_command($next$),
            jsonb_build_array($prior$    image:=p_project||jsonb_build_object('access_labels',coalesce(p_project->'access_labels','{}'::jsonb));$prior$,$next$    image:=p_project||jsonb_build_object('access_labels','{}'::jsonb);$next$),
            jsonb_build_array($prior$        SELECT email_verified_at IS NOT NULL INTO actor_active FROM ONLY kaname.users WHERE id=p_actor_id FOR SHARE NOWAIT;
    ELSE
        SELECT enabled INTO actor_active FROM ONLY kaname.service_accounts WHERE id=p_actor_id FOR SHARE NOWAIT;$prior$,$next$        PERFORM id FROM ONLY kaname.users WHERE id=p_actor_id FOR SHARE NOWAIT;
    ELSE
        PERFORM id FROM ONLY kaname.service_accounts WHERE id=p_actor_id FOR SHARE NOWAIT;$next$),
            jsonb_build_array($prior$       OR kaname.labels_valid(p_project->'labels') IS DISTINCT FROM true
       OR kaname.access_labels_valid_v1(coalesce(p_project->'access_labels','{}'::jsonb)) IS DISTINCT FROM true$prior$,$next$       OR kaname.labels_valid(p_project->'labels') IS DISTINCT FROM true$next$),
            jsonb_build_array($prior$jsonb_each(p_project-ARRAY['labels','access_labels'])$prior$,$next$jsonb_each(p_project-'labels')$next$),
            jsonb_build_array($prior$p_project-ARRAY['id','account_id','name','description','labels','access_labels']$prior$,$next$p_project-ARRAY['id','account_id','name','description','labels']$next$),
            jsonb_build_array($prior$    account_present boolean; id_present boolean; name_present boolean; actor_active boolean;
    label_requirements jsonb; apply_receipt jsonb;
    used_rows integer:=16; used_reads integer:=40;$prior$,$next$    account_present boolean; id_present boolean; name_present boolean;$next$)))
    ) AS edits(signature,prior,installed,body_edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'Project.Create access label predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR change IN SELECT e.value FROM jsonb_array_elements(item.body_edits) WITH ORDINALITY e(value,position)
            ORDER BY e.position
        LOOP
            needle:=change->>0;
            IF octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'Project.Create access label edit differs for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,change->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'Project.Create access label intended body differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
           IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'Project.Create access label installed body differs for %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'Project.Create access label storage contract differs' USING ERRCODE='55000';
    END IF;
END;
$project$;
-- +goose StatementEnd

DROP FUNCTION kaname._authority_project_create_gen1_insert_origin_v1();
DROP FUNCTION kaname._authority_project_create_access_label_requirements_v1(text,jsonb,integer,integer);
