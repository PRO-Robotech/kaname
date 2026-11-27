-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Group.Create holds Apply evidence before the final Grant clock. A protected
-- INSERT consumes the approved image in that same signed writer transaction.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_group_create_access_label_requirements_v1(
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
        RAISE EXCEPTION 'invalid initial group access label image' USING ERRCODE='42501';
    END IF;
    SELECT count(*) INTO labels_count FROM jsonb_object_keys(p_labels);
    used_rows:=labels_count;
    IF p_rows IS NULL OR p_rows NOT BETWEEN used_rows AND 100000
       OR p_reads IS NULL OR p_reads NOT BETWEEN used_reads AND 4096 THEN
        RAISE EXCEPTION 'initial group access label budget exhausted' USING ERRCODE='54000';
    END IF;
    -- Hold the absence of another matching definition until the group commits.
    LOCK TABLE ONLY kaname.authority_access_label_definition IN SHARE MODE NOWAIT;
    FOR pair IN SELECT key,value FROM jsonb_each_text(p_labels) ORDER BY key COLLATE "C" LOOP
        used_rows:=used_rows+4;
        used_reads:=used_reads+3;
        IF used_rows>p_rows OR used_reads>p_reads THEN
            RAISE EXCEPTION 'initial group access label budget exhausted' USING ERRCODE='54000';
        END IF;
        candidates:=0;
        FOR definition IN SELECT d.id,d.scope_kind,d.scope_id,d.revision,d.xmin::text AS row_xmin,d.ctid::text AS row_ctid
            FROM (VALUES ('cluster','cluster_root'),('account',p_account)) s(kind,id)
            JOIN ONLY kaname.authority_access_label_definition d ON d.scope_kind=s.kind AND d.scope_id=s.id
                AND d.module='iam' AND d.resource='group' AND d.label_key=pair.key
            ORDER BY d.id LIMIT 2
        LOOP
            candidates:=candidates+1;
            IF candidates<>1 THEN
                RAISE EXCEPTION 'initial group access label definition is ambiguous' USING ERRCODE='42501';
            END IF;
            IF kaname.authority_access_label_definition_hold_v1(definition.scope_kind,definition.scope_id,'iam','group',pair.key,
                definition.id,definition.revision,definition.row_xmin,definition.row_ctid,pair.value) IS DISTINCT FROM true THEN
                RAISE EXCEPTION 'initial group access label value or definition differs' USING ERRCODE='42501';
            END IF;
            requirements:=requirements||jsonb_build_array(jsonb_build_object('key',pair.key,
                'old_value',NULL,'new_value',pair.value,'definition_id',definition.id,
                'scope_kind',definition.scope_kind,'scope_id',definition.scope_id,
                'revision',definition.revision,'row_xmin',definition.row_xmin,'row_ctid',definition.row_ctid));
        END LOOP;
        IF candidates<>1 THEN
            RAISE EXCEPTION 'initial group access label has no applicable definition' USING ERRCODE='42501';
        END IF;
    END LOOP;
    RETURN jsonb_build_object('requirements',requirements,'rows',used_rows,'reads',used_reads);
END;
$requirements$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_group_create_insert_origin_v1() RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $origin$
DECLARE proof jsonb; program jsonb; command jsonb; expected jsonb; state_oid oid; affected integer;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    proof:=kaname.authority_protocol_attestation();
    program:=kaname._authority_sequence_store_v3();
    command:=program->'frozen';
    state_oid:=to_regclass('pg_temp.kaname_group_create_command');
    IF ((proof->>'kind' IS DISTINCT FROM 'group' OR proof->>'purpose' IS DISTINCT FROM 'decision'
        OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2')
        AND NOT kaname._authority_group_create_gen1_v1(proof,true))
       OR proof->>'consumer_finalized' IS DISTINCT FROM 'true'
       OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
       OR program->>'family' IS DISTINCT FROM 'resource' OR command->>'kind' IS DISTINCT FROM 'group.create'
       OR program->>'decision_at' IS NULL OR program->>'decision_at' IS DISTINCT FROM proof->>'decision_at'
       OR state_oid IS DISTINCT FROM (command->>'state_oid')::oid
       OR NOT EXISTS (SELECT FROM pg_catalog.pg_class c WHERE c.oid=state_oid AND c.relnamespace=pg_my_temp_schema()
            AND c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='t'
            AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity
            AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
                WHERE a.grantee<>c.relowner)) THEN
        RAISE EXCEPTION 'protected group insert needs its held command' USING ERRCODE='42501';
    END IF;
    SELECT c.insert_image INTO expected FROM ONLY pg_temp.kaname_group_create_command c
        WHERE c.nonce=(proof->>'nonce')::uuid AND c.completed_at IS NULL;
    IF expected IS NULL OR expected->'access_labels'='{}'::jsonb
       OR expected IS DISTINCT FROM (command->'group')||jsonb_build_object('created_at',(proof->>'decision_at')::timestamptz) THEN
        RAISE EXCEPTION 'protected group insert image differs' USING ERRCODE='42501';
    END IF;
    UPDATE ONLY pg_temp.kaname_group_create_command SET insert_image=NULL
        WHERE nonce=(proof->>'nonce')::uuid AND completed_at IS NULL AND insert_image=expected;
    GET DIAGNOSTICS affected=ROW_COUNT;
    IF affected<>1 THEN
        RAISE EXCEPTION 'protected group insert already consumed' USING ERRCODE='42501';
    END IF;
    RETURN expected;
END;
$origin$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $private$
DECLARE fn regprocedure; grantee record;
BEGIN
    FOREACH fn IN ARRAY ARRAY[
        'kaname._authority_group_create_access_label_requirements_v1(text,jsonb,integer,integer)'::regprocedure,
        'kaname._authority_group_create_insert_origin_v1()'::regprocedure
    ] LOOP
        FOR grantee IN SELECT a.grantee,r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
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
DO $group$
DECLARE item record; edit jsonb; fn regprocedure; original text; body text; definition text; marker text; needle text;
BEGIN

    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'group creation access label storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('_authority_group_create_prewait_v1(jsonb,text,text,text,integer,integer)','9b82e14aad3bd82ca562a595eadf5bd3f31f44d05b0176e602d1123afdaf48d5','1ec92bde11d7a7e9b45961735cc967b2e61234588b4ae510129f682a0af2291f',
            jsonb_build_array(jsonb_build_array($old$    seq_reads integer; program jsonb;$old$,$new$    seq_reads integer; program jsonb;
    label_requirements jsonb;
    apply_receipt jsonb;
    used_rows integer;
    used_reads integer;$new$),
            jsonb_build_array($old$p_group-ARRAY['id','account_id','name','description','labels']$old$,$new$p_group-ARRAY['id','account_id','name','description','labels','access_labels']$new$),
            jsonb_build_array($old$jsonb_each(p_group-'labels')$old$,$new$jsonb_each(p_group-ARRAY['labels','access_labels'])$new$),
            jsonb_build_array($old$       OR kaname.labels_valid(p_group->'labels') IS DISTINCT FROM true$old$,$new$       OR kaname.labels_valid(p_group->'labels') IS DISTINCT FROM true
       OR kaname.access_labels_valid_v1(coalesce(p_group->'access_labels','{}'::jsonb)) IS DISTINCT FROM true$new$),
            jsonb_build_array($old$    image:=p_group||jsonb_build_object('access_labels','{}'::jsonb);$old$,$new$    image:=p_group||jsonb_build_object('access_labels',coalesce(p_group->'access_labels','{}'::jsonb));
    used_rows:=CASE WHEN proof->>'writer_contract'='1' THEN 16 ELSE 12 END;
    used_reads:=32+CASE WHEN proof->>'writer_contract'='1' THEN 8+seq_reads ELSE 0 END;
    IF account_present AND image->'access_labels'<>'{}'::jsonb THEN
        -- Keep policy outcomes private until the normal Group.Create decision.
        BEGIN
            label_requirements:=kaname._authority_group_create_access_label_requirements_v1(
                aid,image->'access_labels',p_rows-used_rows,p_reads-used_reads);
            used_rows:=used_rows+(label_requirements->>'rows')::integer;
            used_reads:=used_reads+(label_requirements->>'reads')::integer;
            apply_receipt:=kaname._authority_resource_access_label_sources_hold_v1(p_actor_type,p_actor_id,
                label_requirements->'requirements',p_rows-used_rows,p_reads-used_reads);
            used_rows:=used_rows+(apply_receipt->>'rows')::integer;
            used_reads:=used_reads+(apply_receipt->>'reads')::integer;
        EXCEPTION WHEN insufficient_privilege THEN
            apply_receipt:=NULL;
        END;
    END IF;$new$),
            jsonb_build_array($old$        p_reads-32);$old$,$new$        p_reads-used_reads);
        used_reads:=used_reads+seq_reads;$new$),
            jsonb_build_array($old$    CREATE TEMP TABLE kaname_group_create_command(
        nonce uuid PRIMARY KEY, account_present boolean NOT NULL, occupied_id text, name_owner text, completed_at timestamptz$old$,$new$    CREATE TEMP TABLE kaname_group_create_command(
        nonce uuid PRIMARY KEY, account_present boolean NOT NULL, occupied_id text, name_owner text,
        insert_image jsonb, completed_at timestamptz$new$),
            jsonb_build_array($old$        'group',image,'actor_type',p_actor_type,'actor_id',p_actor_id,'audit_id',p_audit,'reconcile_id',rec_id,'pointer',pointer,'journal',journal));
    RETURN jsonb_build_object('rows',CASE WHEN proof->>'writer_contract'='1' THEN 16 ELSE 12 END,
        'reads',32+seq_reads+CASE WHEN proof->>'writer_contract'='1' THEN 8 ELSE 0 END);$old$,$new$        'group',image,'actor_type',p_actor_type,'actor_id',p_actor_id,'audit_id',p_audit,'reconcile_id',rec_id,'pointer',pointer,'journal',journal,
        'label_requirements',label_requirements->'requirements','apply_receipt',apply_receipt));
    RETURN jsonb_build_object('rows',used_rows,'reads',used_reads);$new$))),
        ('_authority_group_create_apply_v1(timestamptz,integer,integer)','c21e481925d67a7a8ed5a504218b38ec4c8a6b7415d60409292d81f646fd72e8','4c9ea0e84f699b4c5792e7f50f9e4c762e2a9bc6edba1f86f134257191a16058',
            jsonb_build_array(jsonb_build_array($old$    affected integer;$old$,$new$    affected integer;
    applied jsonb:=jsonb_build_object('rows',0,'reads',0);$new$),
            jsonb_build_array($old$OR program->'selected' IS DISTINCT FROM 'null'::jsonb OR p_decision IS NULL$old$,$new$OR program->'selected' IS DISTINCT FROM 'null'::jsonb OR p_decision IS NULL OR NOT isfinite(p_decision)$new$),
            jsonb_build_array($old$    IF held.occupied_id IS NOT NULL THEN
        RAISE EXCEPTION 'group id already exists' USING ERRCODE='23505',CONSTRAINT='groups_pkey';
    END IF;
    IF held.name_owner IS NOT NULL THEN
        RAISE EXCEPTION 'group name already exists' USING ERRCODE='23505',CONSTRAINT='groups_account_name_unique';
    END IF;
    body:=(command->'group')||jsonb_build_object('created_at',p_decision);
    aid:=body->>'account_id';$old$,$new$    body:=(command->'group')||jsonb_build_object('created_at',p_decision);
    IF body->'access_labels'<>'{}'::jsonb THEN
        IF command#>'{apply_receipt,actor}' IS DISTINCT FROM
           jsonb_build_object('type',command->>'actor_type','id',command->>'actor_id') THEN
            RAISE EXCEPTION 'group access label Apply unavailable' USING ERRCODE='42501',CONSTRAINT='group_create_apply';
        END IF;
        BEGIN
            applied:=kaname._authority_resource_access_label_sources_require_v1(command->'apply_receipt',
                command->'label_requirements',p_decision,p_rows-12,p_reads-16);
        EXCEPTION WHEN insufficient_privilege THEN
            RAISE EXCEPTION 'group access label Apply unavailable' USING ERRCODE='42501',CONSTRAINT='group_create_apply';
        END;
        UPDATE ONLY pg_temp.kaname_group_create_command SET insert_image=body
            WHERE nonce=(proof->>'nonce')::uuid AND completed_at IS NULL AND insert_image IS NULL;
        GET DIAGNOSTICS affected=ROW_COUNT;
        IF affected<>1 THEN
            RAISE EXCEPTION 'group protected INSERT was already opened' USING ERRCODE='42501';
        END IF;
    END IF;
    IF held.occupied_id IS NOT NULL THEN
        RAISE EXCEPTION 'group id already exists' USING ERRCODE='23505',CONSTRAINT='groups_pkey';
    END IF;
    IF held.name_owner IS NOT NULL THEN
        RAISE EXCEPTION 'group name already exists' USING ERRCODE='23505',CONSTRAINT='groups_account_name_unique';
    END IF;
    aid:=body->>'account_id';$new$),
            jsonb_build_array($old$    INSERT INTO kaname.groups AS g(id,account_id,name,description,labels,created_at)
        VALUES (gid,aid,body->>'name',body->>'description',body->'labels',p_decision)$old$,$new$    INSERT INTO kaname.groups AS g(id,account_id,name,description,labels,access_labels,created_at)
        VALUES (gid,aid,body->>'name',body->>'description',body->'labels',body->'access_labels',p_decision)$new$),
            jsonb_build_array($old$           'resource_type','group','resource_id',gid,'account_id',aid,'name',body->>'name'),'pending',0,stamp,stamp);$old$,$new$           'resource_type','group','resource_id',gid,'account_id',aid,'name',body->>'name')
           ||CASE WHEN body->'access_labels'<>'{}'::jsonb THEN jsonb_build_object('access_labels',body->'access_labels')
                  ELSE '{}'::jsonb END,'pending',0,stamp,stamp);$new$),
            jsonb_build_array($old$        WHERE nonce=(proof->>'nonce')::uuid AND completed_at IS NULL;
    GET DIAGNOSTICS$old$,$new$        WHERE nonce=(proof->>'nonce')::uuid AND completed_at IS NULL AND insert_image IS NULL;
    GET DIAGNOSTICS$new$),
            jsonb_build_array($old$    RETURN jsonb_build_object('group',actual,'decision_at',p_decision,'rows',12,'reads',16);$old$,$new$    RETURN jsonb_build_object('group',actual,'decision_at',p_decision,
        'rows',12+(applied->>'rows')::integer,'reads',16+(applied->>'reads')::integer);$new$))),
        ('access_labels_immutable_v1()','d41215b76c3c78f9f49d62aa8a9cd73955807daf12cc469a682f26199d2a5509','b86dde858bbc80d8322bcf6bb913860c8c3994436556bb670bb5071501a4aba9',
            jsonb_build_array(jsonb_build_array($old$  -- Первый INSERT поглощает фазу и при пустых метках.$old$,$new$  IF TG_RELID='kaname.groups'::regclass AND TG_NAME='access_labels_immutable' AND pg_trigger_depth()=1
   AND NEW.access_labels IS DISTINCT FROM '{}'::jsonb
   AND current_user::regrole=(SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid='kaname.authority_writer_protocol'::regclass) THEN
   command:=kaname._authority_group_create_insert_origin_v1();
   IF command IS DISTINCT FROM to_jsonb(NEW) THEN
    RAISE EXCEPTION 'initial group access labels differ from held INSERT' USING ERRCODE='42501';END IF;
   RETURN NEW;
  END IF;
  -- Первый INSERT поглощает фазу и при пустых метках.$new$))),
        ('authority_access_label_storage_valid_v1()','5c83069fdae4124c82bf1bc190d214165465a07738cb6dab9175f05e28dcec71','a35115cfdc22cf192f43b5e291604801fdfe45b9aa7c0c3b2ee245ee1dfcdd45',
            jsonb_build_array(jsonb_build_array($old$d41215b76c3c78f9f49d62aa8a9cd73955807daf12cc469a682f26199d2a5509$old$,$new$b86dde858bbc80d8322bcf6bb913860c8c3994436556bb670bb5071501a4aba9$new$))),
        ('_authority_crud_storage_v3()','45fc401c648d745f1d55630cb641de6044a42a7eeef2c47f91cb8aea6a12575e','c3b53c62044c2e482b61c816b703247c8dc5082063c707c5c5523fee636e0b0f',
            jsonb_build_array(jsonb_build_array($old$d41215b76c3c78f9f49d62aa8a9cd73955807daf12cc469a682f26199d2a5509$old$,$new$b86dde858bbc80d8322bcf6bb913860c8c3994436556bb670bb5071501a4aba9$new$))),
        ('_authority_full_contract_storage_v3()','8554f1bb29c0c7ede7a07ee64cce142cc7c80451819640e4e534ee7ff07afa79','5d71f9ed5469a0a17ba51a4beaf7d09bb0a97c3907bc87d1017e579d13acc242',
            jsonb_build_array(jsonb_build_array($old$45fc401c648d745f1d55630cb641de6044a42a7eeef2c47f91cb8aea6a12575e$old$,$new$c3b53c62044c2e482b61c816b703247c8dc5082063c707c5c5523fee636e0b0f$new$))),
        ('authority_metadata_service_account_access_label_ready_v1()','d676ccf2db456626e1b8911433f446c1101c932e582e6c46967929157416a3b7','f906a0ae9d1d91a2a382be0b0b5bf4a972e26cf0de7a81bc202db78a629bdd21',
            jsonb_build_array(jsonb_build_array($old$d41215b76c3c78f9f49d62aa8a9cd73955807daf12cc469a682f26199d2a5509$old$,$new$b86dde858bbc80d8322bcf6bb913860c8c3994436556bb670bb5071501a4aba9$new$),
            jsonb_build_array($old$5c83069fdae4124c82bf1bc190d214165465a07738cb6dab9175f05e28dcec71$old$,$new$a35115cfdc22cf192f43b5e291604801fdfe45b9aa7c0c3b2ee245ee1dfcdd45$new$),
            jsonb_build_array($old$45fc401c648d745f1d55630cb641de6044a42a7eeef2c47f91cb8aea6a12575e$old$,$new$c3b53c62044c2e482b61c816b703247c8dc5082063c707c5c5523fee636e0b0f$new$),
            jsonb_build_array($old$8554f1bb29c0c7ede7a07ee64cce142cc7c80451819640e4e534ee7ff07afa79$old$,$new$5d71f9ed5469a0a17ba51a4beaf7d09bb0a97c3907bc87d1017e579d13acc242$new$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)','f0d7d6421512682c69f32a81f075bb04ed09e2a6c251262b63cd92c9ccc16bbf','316b43be0d08ef7dfcb168d59d9f4c1513880231fba779d22db73ddddd8cc484',
            jsonb_build_array(jsonb_build_array($old$5c83069fdae4124c82bf1bc190d214165465a07738cb6dab9175f05e28dcec71$old$,$new$a35115cfdc22cf192f43b5e291604801fdfe45b9aa7c0c3b2ee245ee1dfcdd45$new$),
            jsonb_build_array($old$8554f1bb29c0c7ede7a07ee64cce142cc7c80451819640e4e534ee7ff07afa79$old$,$new$5d71f9ed5469a0a17ba51a4beaf7d09bb0a97c3907bc87d1017e579d13acc242$new$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','e96abd7363e52e3a260a7c866876d9c0bd92eda926e8f4296060df38ed024379','ff85addef23cdde79057065368f203513a32a29615cd6625a9c2b9f118e503fb',
            jsonb_build_array(jsonb_build_array($old$f0d7d6421512682c69f32a81f075bb04ed09e2a6c251262b63cd92c9ccc16bbf$old$,$new$316b43be0d08ef7dfcb168d59d9f4c1513880231fba779d22db73ddddd8cc484$new$))),
        ('_authority_group_create_surface_v1(oid)','cf3fadd9a24152109c3aa6c21c28294a7a0bb40a28fc70ebd4e8330a61e86f0f','7b9626c45c5288b1ff12628fc78a895116f1593e7e21e7b97b1ae6ff4496d949',
            jsonb_build_array(jsonb_build_array($old$9b82e14aad3bd82ca562a595eadf5bd3f31f44d05b0176e602d1123afdaf48d5$old$,$new$1ec92bde11d7a7e9b45961735cc967b2e61234588b4ae510129f682a0af2291f$new$),
            jsonb_build_array($old$c21e481925d67a7a8ed5a504218b38ec4c8a6b7415d60409292d81f646fd72e8$old$,$new$4c9ea0e84f699b4c5792e7f50f9e4c762e2a9bc6edba1f86f134257191a16058$new$),
            jsonb_build_array($old$        AND kaname._authority_full_contract_storage_v3() IS TRUE$old$,$new$        AND kaname._authority_full_contract_storage_v3() IS TRUE
        AND kaname.authority_access_label_storage_valid_v1() IS TRUE$new$),
            jsonb_build_array($old$            ('_authority_group_create_business_oid_v1(jsonb)'$old$,$new$            ('_authority_group_create_access_label_requirements_v1(text,jsonb,integer,integer)','695213295fcec85d3c629e6ec34af6581fdb3c0a188032ad5ab56c9bc41576c8',false,'v','jsonb'),
            ('_authority_group_create_insert_origin_v1()','297102a467803bf87832a92ec81326dbe169211169c292ffa3f41a3bd19ac238',false,'v','jsonb'),
            ('_authority_resource_access_label_sources_hold_v1(text,text,jsonb,integer,integer)','6c5d4260df16a17e56fe6c12b3490282fb182f8f3985d44411f9f6be02b82e56',false,'v','jsonb'),
            ('_authority_resource_access_label_sources_require_v1(jsonb,jsonb,timestamptz,integer,integer)','cc67f3220faa4440e9afbd81e9f644833871b85f598df52c77c7a5339716c416',false,'v','jsonb'),
            ('_authority_group_create_business_oid_v1(jsonb)'$new$)))
    ) AS edits(signature,before_hash,after_hash,body_edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'group creation access label predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.body_edits) LOOP
            needle:=edit->>0;
            IF octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'group creation access label edit ambiguous for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
            RAISE EXCEPTION 'group creation access label installed body differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
           IS DISTINCT FROM item.after_hash THEN
            RAISE EXCEPTION 'group creation access label installed catalog differs for %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;

    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'group creation access label storage differs' USING ERRCODE='55000';
    END IF;
END;
$group$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $group$
DECLARE item record; edit jsonb; fn regprocedure; original text; body text; definition text; marker text; needle text;
BEGIN

    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'group creation access label storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('_authority_group_create_surface_v1(oid)','7b9626c45c5288b1ff12628fc78a895116f1593e7e21e7b97b1ae6ff4496d949','cf3fadd9a24152109c3aa6c21c28294a7a0bb40a28fc70ebd4e8330a61e86f0f',
            jsonb_build_array(jsonb_build_array($old$            ('_authority_group_create_access_label_requirements_v1(text,jsonb,integer,integer)','695213295fcec85d3c629e6ec34af6581fdb3c0a188032ad5ab56c9bc41576c8',false,'v','jsonb'),
            ('_authority_group_create_insert_origin_v1()','297102a467803bf87832a92ec81326dbe169211169c292ffa3f41a3bd19ac238',false,'v','jsonb'),
            ('_authority_resource_access_label_sources_hold_v1(text,text,jsonb,integer,integer)','6c5d4260df16a17e56fe6c12b3490282fb182f8f3985d44411f9f6be02b82e56',false,'v','jsonb'),
            ('_authority_resource_access_label_sources_require_v1(jsonb,jsonb,timestamptz,integer,integer)','cc67f3220faa4440e9afbd81e9f644833871b85f598df52c77c7a5339716c416',false,'v','jsonb'),
            ('_authority_group_create_business_oid_v1(jsonb)'$old$,$new$            ('_authority_group_create_business_oid_v1(jsonb)'$new$),
            jsonb_build_array($old$        AND kaname._authority_full_contract_storage_v3() IS TRUE
        AND kaname.authority_access_label_storage_valid_v1() IS TRUE$old$,$new$        AND kaname._authority_full_contract_storage_v3() IS TRUE$new$),
            jsonb_build_array($old$4c9ea0e84f699b4c5792e7f50f9e4c762e2a9bc6edba1f86f134257191a16058$old$,$new$c21e481925d67a7a8ed5a504218b38ec4c8a6b7415d60409292d81f646fd72e8$new$),
            jsonb_build_array($old$1ec92bde11d7a7e9b45961735cc967b2e61234588b4ae510129f682a0af2291f$old$,$new$9b82e14aad3bd82ca562a595eadf5bd3f31f44d05b0176e602d1123afdaf48d5$new$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','ff85addef23cdde79057065368f203513a32a29615cd6625a9c2b9f118e503fb','e96abd7363e52e3a260a7c866876d9c0bd92eda926e8f4296060df38ed024379',
            jsonb_build_array(jsonb_build_array($old$316b43be0d08ef7dfcb168d59d9f4c1513880231fba779d22db73ddddd8cc484$old$,$new$f0d7d6421512682c69f32a81f075bb04ed09e2a6c251262b63cd92c9ccc16bbf$new$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)','316b43be0d08ef7dfcb168d59d9f4c1513880231fba779d22db73ddddd8cc484','f0d7d6421512682c69f32a81f075bb04ed09e2a6c251262b63cd92c9ccc16bbf',
            jsonb_build_array(jsonb_build_array($old$5d71f9ed5469a0a17ba51a4beaf7d09bb0a97c3907bc87d1017e579d13acc242$old$,$new$8554f1bb29c0c7ede7a07ee64cce142cc7c80451819640e4e534ee7ff07afa79$new$),
            jsonb_build_array($old$a35115cfdc22cf192f43b5e291604801fdfe45b9aa7c0c3b2ee245ee1dfcdd45$old$,$new$5c83069fdae4124c82bf1bc190d214165465a07738cb6dab9175f05e28dcec71$new$))),
        ('authority_metadata_service_account_access_label_ready_v1()','f906a0ae9d1d91a2a382be0b0b5bf4a972e26cf0de7a81bc202db78a629bdd21','d676ccf2db456626e1b8911433f446c1101c932e582e6c46967929157416a3b7',
            jsonb_build_array(jsonb_build_array($old$5d71f9ed5469a0a17ba51a4beaf7d09bb0a97c3907bc87d1017e579d13acc242$old$,$new$8554f1bb29c0c7ede7a07ee64cce142cc7c80451819640e4e534ee7ff07afa79$new$),
            jsonb_build_array($old$c3b53c62044c2e482b61c816b703247c8dc5082063c707c5c5523fee636e0b0f$old$,$new$45fc401c648d745f1d55630cb641de6044a42a7eeef2c47f91cb8aea6a12575e$new$),
            jsonb_build_array($old$a35115cfdc22cf192f43b5e291604801fdfe45b9aa7c0c3b2ee245ee1dfcdd45$old$,$new$5c83069fdae4124c82bf1bc190d214165465a07738cb6dab9175f05e28dcec71$new$),
            jsonb_build_array($old$b86dde858bbc80d8322bcf6bb913860c8c3994436556bb670bb5071501a4aba9$old$,$new$d41215b76c3c78f9f49d62aa8a9cd73955807daf12cc469a682f26199d2a5509$new$))),
        ('_authority_full_contract_storage_v3()','5d71f9ed5469a0a17ba51a4beaf7d09bb0a97c3907bc87d1017e579d13acc242','8554f1bb29c0c7ede7a07ee64cce142cc7c80451819640e4e534ee7ff07afa79',
            jsonb_build_array(jsonb_build_array($old$c3b53c62044c2e482b61c816b703247c8dc5082063c707c5c5523fee636e0b0f$old$,$new$45fc401c648d745f1d55630cb641de6044a42a7eeef2c47f91cb8aea6a12575e$new$))),
        ('_authority_crud_storage_v3()','c3b53c62044c2e482b61c816b703247c8dc5082063c707c5c5523fee636e0b0f','45fc401c648d745f1d55630cb641de6044a42a7eeef2c47f91cb8aea6a12575e',
            jsonb_build_array(jsonb_build_array($old$b86dde858bbc80d8322bcf6bb913860c8c3994436556bb670bb5071501a4aba9$old$,$new$d41215b76c3c78f9f49d62aa8a9cd73955807daf12cc469a682f26199d2a5509$new$))),
        ('authority_access_label_storage_valid_v1()','a35115cfdc22cf192f43b5e291604801fdfe45b9aa7c0c3b2ee245ee1dfcdd45','5c83069fdae4124c82bf1bc190d214165465a07738cb6dab9175f05e28dcec71',
            jsonb_build_array(jsonb_build_array($old$b86dde858bbc80d8322bcf6bb913860c8c3994436556bb670bb5071501a4aba9$old$,$new$d41215b76c3c78f9f49d62aa8a9cd73955807daf12cc469a682f26199d2a5509$new$))),
        ('access_labels_immutable_v1()','b86dde858bbc80d8322bcf6bb913860c8c3994436556bb670bb5071501a4aba9','d41215b76c3c78f9f49d62aa8a9cd73955807daf12cc469a682f26199d2a5509',
            jsonb_build_array(jsonb_build_array($old$  IF TG_RELID='kaname.groups'::regclass AND TG_NAME='access_labels_immutable' AND pg_trigger_depth()=1
   AND NEW.access_labels IS DISTINCT FROM '{}'::jsonb
   AND current_user::regrole=(SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid='kaname.authority_writer_protocol'::regclass) THEN
   command:=kaname._authority_group_create_insert_origin_v1();
   IF command IS DISTINCT FROM to_jsonb(NEW) THEN
    RAISE EXCEPTION 'initial group access labels differ from held INSERT' USING ERRCODE='42501';END IF;
   RETURN NEW;
  END IF;
  -- Первый INSERT поглощает фазу и при пустых метках.$old$,$new$  -- Первый INSERT поглощает фазу и при пустых метках.$new$))),
        ('_authority_group_create_apply_v1(timestamptz,integer,integer)','4c9ea0e84f699b4c5792e7f50f9e4c762e2a9bc6edba1f86f134257191a16058','c21e481925d67a7a8ed5a504218b38ec4c8a6b7415d60409292d81f646fd72e8',
            jsonb_build_array(jsonb_build_array($old$    RETURN jsonb_build_object('group',actual,'decision_at',p_decision,
        'rows',12+(applied->>'rows')::integer,'reads',16+(applied->>'reads')::integer);$old$,$new$    RETURN jsonb_build_object('group',actual,'decision_at',p_decision,'rows',12,'reads',16);$new$),
            jsonb_build_array($old$        WHERE nonce=(proof->>'nonce')::uuid AND completed_at IS NULL AND insert_image IS NULL;
    GET DIAGNOSTICS$old$,$new$        WHERE nonce=(proof->>'nonce')::uuid AND completed_at IS NULL;
    GET DIAGNOSTICS$new$),
            jsonb_build_array($old$           'resource_type','group','resource_id',gid,'account_id',aid,'name',body->>'name')
           ||CASE WHEN body->'access_labels'<>'{}'::jsonb THEN jsonb_build_object('access_labels',body->'access_labels')
                  ELSE '{}'::jsonb END,'pending',0,stamp,stamp);$old$,$new$           'resource_type','group','resource_id',gid,'account_id',aid,'name',body->>'name'),'pending',0,stamp,stamp);$new$),
            jsonb_build_array($old$    INSERT INTO kaname.groups AS g(id,account_id,name,description,labels,access_labels,created_at)
        VALUES (gid,aid,body->>'name',body->>'description',body->'labels',body->'access_labels',p_decision)$old$,$new$    INSERT INTO kaname.groups AS g(id,account_id,name,description,labels,created_at)
        VALUES (gid,aid,body->>'name',body->>'description',body->'labels',p_decision)$new$),
            jsonb_build_array($old$    body:=(command->'group')||jsonb_build_object('created_at',p_decision);
    IF body->'access_labels'<>'{}'::jsonb THEN
        IF command#>'{apply_receipt,actor}' IS DISTINCT FROM
           jsonb_build_object('type',command->>'actor_type','id',command->>'actor_id') THEN
            RAISE EXCEPTION 'group access label Apply unavailable' USING ERRCODE='42501',CONSTRAINT='group_create_apply';
        END IF;
        BEGIN
            applied:=kaname._authority_resource_access_label_sources_require_v1(command->'apply_receipt',
                command->'label_requirements',p_decision,p_rows-12,p_reads-16);
        EXCEPTION WHEN insufficient_privilege THEN
            RAISE EXCEPTION 'group access label Apply unavailable' USING ERRCODE='42501',CONSTRAINT='group_create_apply';
        END;
        UPDATE ONLY pg_temp.kaname_group_create_command SET insert_image=body
            WHERE nonce=(proof->>'nonce')::uuid AND completed_at IS NULL AND insert_image IS NULL;
        GET DIAGNOSTICS affected=ROW_COUNT;
        IF affected<>1 THEN
            RAISE EXCEPTION 'group protected INSERT was already opened' USING ERRCODE='42501';
        END IF;
    END IF;
    IF held.occupied_id IS NOT NULL THEN
        RAISE EXCEPTION 'group id already exists' USING ERRCODE='23505',CONSTRAINT='groups_pkey';
    END IF;
    IF held.name_owner IS NOT NULL THEN
        RAISE EXCEPTION 'group name already exists' USING ERRCODE='23505',CONSTRAINT='groups_account_name_unique';
    END IF;
    aid:=body->>'account_id';$old$,$new$    IF held.occupied_id IS NOT NULL THEN
        RAISE EXCEPTION 'group id already exists' USING ERRCODE='23505',CONSTRAINT='groups_pkey';
    END IF;
    IF held.name_owner IS NOT NULL THEN
        RAISE EXCEPTION 'group name already exists' USING ERRCODE='23505',CONSTRAINT='groups_account_name_unique';
    END IF;
    body:=(command->'group')||jsonb_build_object('created_at',p_decision);
    aid:=body->>'account_id';$new$),
            jsonb_build_array($old$OR program->'selected' IS DISTINCT FROM 'null'::jsonb OR p_decision IS NULL OR NOT isfinite(p_decision)$old$,$new$OR program->'selected' IS DISTINCT FROM 'null'::jsonb OR p_decision IS NULL$new$),
            jsonb_build_array($old$    affected integer;
    applied jsonb:=jsonb_build_object('rows',0,'reads',0);$old$,$new$    affected integer;$new$))),
        ('_authority_group_create_prewait_v1(jsonb,text,text,text,integer,integer)','1ec92bde11d7a7e9b45961735cc967b2e61234588b4ae510129f682a0af2291f','9b82e14aad3bd82ca562a595eadf5bd3f31f44d05b0176e602d1123afdaf48d5',
            jsonb_build_array(jsonb_build_array($old$        'group',image,'actor_type',p_actor_type,'actor_id',p_actor_id,'audit_id',p_audit,'reconcile_id',rec_id,'pointer',pointer,'journal',journal,
        'label_requirements',label_requirements->'requirements','apply_receipt',apply_receipt));
    RETURN jsonb_build_object('rows',used_rows,'reads',used_reads);$old$,$new$        'group',image,'actor_type',p_actor_type,'actor_id',p_actor_id,'audit_id',p_audit,'reconcile_id',rec_id,'pointer',pointer,'journal',journal));
    RETURN jsonb_build_object('rows',CASE WHEN proof->>'writer_contract'='1' THEN 16 ELSE 12 END,
        'reads',32+seq_reads+CASE WHEN proof->>'writer_contract'='1' THEN 8 ELSE 0 END);$new$),
            jsonb_build_array($old$    CREATE TEMP TABLE kaname_group_create_command(
        nonce uuid PRIMARY KEY, account_present boolean NOT NULL, occupied_id text, name_owner text,
        insert_image jsonb, completed_at timestamptz$old$,$new$    CREATE TEMP TABLE kaname_group_create_command(
        nonce uuid PRIMARY KEY, account_present boolean NOT NULL, occupied_id text, name_owner text, completed_at timestamptz$new$),
            jsonb_build_array($old$        p_reads-used_reads);
        used_reads:=used_reads+seq_reads;$old$,$new$        p_reads-32);$new$),
            jsonb_build_array($old$    image:=p_group||jsonb_build_object('access_labels',coalesce(p_group->'access_labels','{}'::jsonb));
    used_rows:=CASE WHEN proof->>'writer_contract'='1' THEN 16 ELSE 12 END;
    used_reads:=32+CASE WHEN proof->>'writer_contract'='1' THEN 8+seq_reads ELSE 0 END;
    IF account_present AND image->'access_labels'<>'{}'::jsonb THEN
        -- Keep policy outcomes private until the normal Group.Create decision.
        BEGIN
            label_requirements:=kaname._authority_group_create_access_label_requirements_v1(
                aid,image->'access_labels',p_rows-used_rows,p_reads-used_reads);
            used_rows:=used_rows+(label_requirements->>'rows')::integer;
            used_reads:=used_reads+(label_requirements->>'reads')::integer;
            apply_receipt:=kaname._authority_resource_access_label_sources_hold_v1(p_actor_type,p_actor_id,
                label_requirements->'requirements',p_rows-used_rows,p_reads-used_reads);
            used_rows:=used_rows+(apply_receipt->>'rows')::integer;
            used_reads:=used_reads+(apply_receipt->>'reads')::integer;
        EXCEPTION WHEN insufficient_privilege THEN
            apply_receipt:=NULL;
        END;
    END IF;$old$,$new$    image:=p_group||jsonb_build_object('access_labels','{}'::jsonb);$new$),
            jsonb_build_array($old$       OR kaname.labels_valid(p_group->'labels') IS DISTINCT FROM true
       OR kaname.access_labels_valid_v1(coalesce(p_group->'access_labels','{}'::jsonb)) IS DISTINCT FROM true$old$,$new$       OR kaname.labels_valid(p_group->'labels') IS DISTINCT FROM true$new$),
            jsonb_build_array($old$jsonb_each(p_group-ARRAY['labels','access_labels'])$old$,$new$jsonb_each(p_group-'labels')$new$),
            jsonb_build_array($old$p_group-ARRAY['id','account_id','name','description','labels','access_labels']$old$,$new$p_group-ARRAY['id','account_id','name','description','labels']$new$),
            jsonb_build_array($old$    seq_reads integer; program jsonb;
    label_requirements jsonb;
    apply_receipt jsonb;
    used_rows integer;
    used_reads integer;$old$,$new$    seq_reads integer; program jsonb;$new$)))
    ) AS edits(signature,before_hash,after_hash,body_edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'group creation access label predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.body_edits) LOOP
            needle:=edit->>0;
            IF octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'group creation access label edit ambiguous for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
            RAISE EXCEPTION 'group creation access label installed body differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
           IS DISTINCT FROM item.after_hash THEN
            RAISE EXCEPTION 'group creation access label installed catalog differs for %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;

    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'group creation access label storage differs' USING ERRCODE='55000';
    END IF;
END;
$group$;
-- +goose StatementEnd

DROP FUNCTION kaname._authority_group_create_insert_origin_v1();
DROP FUNCTION kaname._authority_group_create_access_label_requirements_v1(text,jsonb,integer,integer);
