-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Keep binding retention and its revocation worker on the physical native anchor.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $binding_nested_update$
DECLARE item record; edit jsonb; fn regprocedure; original text; body text; definition text; needle text; expected integer;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('_authority_metadata_binding_target_v1(text,text,text,jsonb,text,text,integer,integer)','5e1e2cd7667c433e90b436f3b654af78cbb7617d85c2eddb45b5f10eadedc60c','4d1d4d81056cde69553d7e9d30f5ab4b65b78506b3b30443d109dce2b451dbd9',
            jsonb_build_array(jsonb_build_array($prior$    v_account text;$prior$,$next$    target_scope jsonb;$next$,1),
                jsonb_build_array($prior$p_rows NOT BETWEEN 1 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 1 AND 4096$prior$,$next$p_rows NOT BETWEEN 3 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 3 AND 4096$next$,1),
                jsonb_build_array($prior$-- Вид 30 даёт снимок ONLY groups$prior$,$next$-- Вид 30 даёт снимок ONLY access_bindings$next$,1),
                jsonb_build_array($prior$    v_account:=physical#>>'{2,resource_id}';
    IF coalesce(v_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'
        OR physical#>>'{2,resource_type}' IS DISTINCT FROM 'account'
        OR physical#>>'{2,scope}' IS DISTINCT FROM '2'
        OR physical#>'{2,is_system}' IS DISTINCT FROM 'false'::jsonb
        OR coalesce(physical#>>'{2,delegation_id}','')<>''
        OR proof->>'mode' IS DISTINCT FROM 'global' THEN
        RAISE EXCEPTION 'binding metadata outside signed account scope' USING ERRCODE='42501';
    END IF;
    RETURN jsonb_build_object('root_coordinate',jsonb_build_array('iam.accessBinding',p_id),
        'root_account',v_account,'root_state',physical,'rows',1,'reads',1,
$prior$,$next$    target_scope:=kaname._authority_binding_native_scope_v1(physical->2);
    RETURN jsonb_build_object('root_coordinate',jsonb_build_array('iam.accessBinding',p_id),
        'root_account',coalesce(target_scope->>'account_id',''),'native_scope',target_scope,
        'root_state',physical,'rows',3,'reads',3,
$next$,1))),
        ('_authority_metadata_binding_target_hold_v1(text,text,integer,integer,integer)','4eeac424b7a8640fa1c917ff350ba17b8948a016da5414732845fcecac4b5bfe','6e58b30823155c7d0cdf5e2eedb7464245a65cca8aa19e959dff04331db4f02f',
            jsonb_build_array(jsonb_build_array($prior$    v_account text;$prior$,$next$    v_account text;
    target_scope jsonb;$next$,1),
                jsonb_build_array($prior$    v_account:=target#>>'{root_state,2,resource_id}';$prior$,$next$    v_account:=target->>'root_account';$next$,1),
                jsonb_build_array($prior$OR coalesce(v_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$prior$,$next$OR v_account IS NULL OR (v_account<>'' AND v_account COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$')$next$,1),
                jsonb_build_array($prior$        OR target->>'root_account' IS DISTINCT FROM v_account
$prior$,$next$        OR jsonb_typeof(target->'native_scope') IS DISTINCT FROM 'object'
$next$,1),
                jsonb_build_array($prior$        OR plan#>>ARRAY['binding_epochs',''] IS DISTINCT FROM 'share'
        OR coalesce(plan#>>ARRAY['policy_epochs','scope:'||v_account],'') NOT IN ('share','write')$prior$,$next$        OR plan#>>ARRAY['binding_epochs',''] IS DISTINCT FROM (CASE WHEN v_account='' THEN 'write' ELSE 'share' END)
        OR (v_account<>'' AND coalesce(plan#>>ARRAY['policy_epochs','scope:'||v_account],'') NOT IN ('share','write'))$next$,1),
                jsonb_build_array($prior$p_rows NOT BETWEEN 1 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 1 AND 4096$prior$,$next$p_rows NOT BETWEEN 3 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 3 AND 4096$next$,1),
                jsonb_build_array($prior$g.id=v_binding AND g.resource_type='account' AND g.resource_id=v_account FOR UPDATE$prior$,$next$g.id=v_binding FOR UPDATE$next$,1),
                jsonb_build_array($prior$    RETURN jsonb_build_object('root_coordinate',target->'root_coordinate','root_account',v_account,
        'root_state',physical,'update_question',question,'rows',1,'reads',1,'lock_keys',key_count);$prior$,$next$    target_scope:=kaname._authority_binding_native_scope_v1(physical->2);
    IF target_scope IS DISTINCT FROM target->'native_scope'
        OR coalesce(target_scope->>'account_id','') IS DISTINCT FROM v_account THEN
        RAISE EXCEPTION 'binding native scope changed during replay' USING ERRCODE='40001';
    END IF;
    RETURN jsonb_build_object('root_coordinate',target->'root_coordinate','root_account',v_account,
        'root_state',physical,'update_question',question,'rows',3,'reads',3,'lock_keys',key_count);$next$,1))),
        ('_authority_metadata_binding_prepare_v1(text,text,text,jsonb,jsonb,text,text,jsonb,text[],integer,integer,integer)','3fe467184c077e1758c58161b6c2788af05fd2d55824451db914fcf87b700f8a','a1480b0b0ba488509655ac66188ce3e89d5eb9e39883afc20abc5015c77f8c17',
            jsonb_build_array(jsonb_build_array($prior$p_rows NOT BETWEEN 2 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 4 AND 4096$prior$,$next$p_rows NOT BETWEEN 4 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 6 AND 4096$next$,1),
                jsonb_build_array($prior$signed resource/decision/2$prior$,$next$signed binding/decision/2$next$,1),
                jsonb_build_array($prior$p_actor_type,p_actor_id,1,1);$prior$,$next$p_actor_type,p_actor_id,3,3);$next$,1),
                jsonb_build_array($prior$OR NOT (p_policy_expected ? ('scope:'||root_account))$prior$,$next$OR (root_account<>'' AND NOT (p_policy_expected ? ('scope:'||root_account)))$next$,1),
                jsonb_build_array($prior$    used_rows:=2;
    used_reads:=2;$prior$,$next$    used_rows:=1+(target->>'rows')::integer;
    used_reads:=1+(target->>'reads')::integer;$next$,1),
                jsonb_build_array($prior$'rows',1+(census->>'logical_rows')::integer,'reads',1+(census->>'logical_reads')::integer,$prior$,$next$'rows',(target->>'rows')::integer+(census->>'logical_rows')::integer,
        'reads',(target->>'reads')::integer+(census->>'logical_reads')::integer,$next$,1),
                jsonb_build_array($prior$WHERE NOT (policy_keys ? ('scope:'||k))$prior$,$next$WHERE k<>'' AND NOT (policy_keys ? ('scope:'||k))$next$,1),
                jsonb_build_array($prior$binding_keys:=binding_keys||jsonb_build_object('','share');$prior$,$next$binding_keys:=binding_keys||jsonb_build_object('',CASE WHEN root_account='' THEN 'write' ELSE 'share' END);$next$,1))),
        ('_authority_metadata_binding_hold_and_replay_v1(jsonb,boolean,text,text,integer,integer,integer)','b118bae47cfc9d0949814689abb002dcae762dc2fe6b4f152602a608466664a9','97d4565a80f4e5c6de1c7784eaf389a3cb075db36b87c11bf3d99864f3f819e7',
            jsonb_build_array(jsonb_build_array($prior$p_rows NOT BETWEEN 5 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 6 AND 4096$prior$,$next$p_rows NOT BETWEEN 7 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 8 AND 4096$next$,1),
                jsonb_build_array($prior$p_work-used_work,4096),1,1);$prior$,$next$p_work-used_work,4096),3,3);$next$,1))),
        ('_authority_metadata_binding_census_v1(text,jsonb,jsonb,jsonb,integer,integer,integer)','f9f93b7b3882de36696f28a307d47c7f29d14eccfd7c0d4d303f6360c316cc72','67df35fe24bb3a9d70b3aaa31a2b48c7983dff5fdae2b69fd848d5c3e0aabc1c',
            jsonb_build_array(jsonb_build_array($prior$DECLARE census_account_id text;root_id text;root_resource text;$prior$,$next$DECLARE census_account_id text;root_id text;root_resource text;native_scope text;$next$,1),
                jsonb_build_array($prior$  census_account_id:=CASE WHEN p_root_type='iam.account' THEN root_id ELSE p_old_root->>'resource_id' END;
 END IF;
 IF coalesce(census_account_id,'')='' THEN RAISE EXCEPTION 'protected metadata owner absent' USING ERRCODE='42501';END IF;$prior$,$next$  native_scope:=p_old_root->>'resource_type';
  CASE native_scope
   WHEN 'cluster' THEN
    IF p_old_root->>'resource_id' IS DISTINCT FROM 'cluster_root' OR p_old_root->>'scope' IS DISTINCT FROM '1' THEN
     RAISE EXCEPTION 'binding census cluster coordinate differs' USING ERRCODE='42501';END IF;
    census_account_id:='';
   WHEN 'account' THEN
    IF p_old_root->>'scope' IS DISTINCT FROM '2' THEN
     RAISE EXCEPTION 'binding census account coordinate differs' USING ERRCODE='42501';END IF;
    census_account_id:=p_old_root->>'resource_id';
   WHEN 'project' THEN
    IF p_old_root->>'scope' IS DISTINCT FROM '3' THEN
     RAISE EXCEPTION 'binding census project coordinate differs' USING ERRCODE='42501';END IF;
    IF p_rows<1 OR p_reads<2 OR p_work<1 THEN
     RAISE EXCEPTION 'binding census project budget exceeded' USING ERRCODE='54000';END IF;
    root_project_id:=p_old_root->>'resource_id';
    SELECT p.account_id INTO census_account_id FROM ONLY kaname.projects p WHERE p.id=root_project_id;
    used:=used+1;logical_reads:=logical_reads+1;work:=work+1;
   ELSE
    RAISE EXCEPTION 'binding census anchor not supported' USING ERRCODE='42501';
  END CASE;
 END IF;
 IF native_scope IS DISTINCT FROM 'cluster' AND coalesce(census_account_id,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$' THEN
  RAISE EXCEPTION 'protected metadata owner absent' USING ERRCODE='42501';END IF;$next$,1),
                jsonb_build_array($prior$(mirror_root AND b.resource_id=root_project_id)$prior$,$next$(root_project_id IS NOT NULL AND b.resource_id=root_project_id)$next$,1))),
        ('_authority_metadata_binding_held_replay_v1(integer,integer,integer)','cf7ac0cdb3a39c7fab7e5c31a9a96c92b830a25867cfbf3b13e5a6b7550aec7c','ab26d08df1593d28a8697573334b96d1f7dfcb583e22c571eded63ace46b43c3',
            jsonb_build_array(jsonb_build_array($prior$  OR coalesce(p_packet->>'root_account','')='' THEN$prior$,$next$  OR p_packet->>'root_account' IS NULL
  OR (p_packet->>'root_account'='' AND p_packet#>>'{native_scope,anchor_type}' IS DISTINCT FROM 'cluster') THEN$next$,1),
                jsonb_build_array($prior$ OR expected_census->>'account_id' IS DISTINCT FROM p_packet->>'root_account'$prior$,$next$ OR expected_census->>'account_id' IS DISTINCT FROM p_packet->>'root_account'
  OR p_packet#>>'{native_scope,anchor_type}' IS DISTINCT FROM p_packet#>>'{root_state,2,resource_type}'
  OR p_packet#>>'{native_scope,anchor_id}' IS DISTINCT FROM p_packet#>>'{root_state,2,resource_id}'$next$,1))),
        ('_authority_metadata_binding_access_label_requirements_v1(integer,integer)','52050b2d5b9dd4318a0e518c6ddaa92dfee2e14826a4a62333844d903bf6e9a3','6e74364ae09ec32a87b5823eff102276cfb49eeb6edd659d7feb2e5f2d5fcd6f',
            jsonb_build_array(jsonb_build_array($prior$    v_account text;$prior$,$next$    target_scope jsonb;
    result jsonb;$next$,1),
                jsonb_build_array($prior$    delta record;
    held record;
    candidates integer;
    requirements jsonb:='[]';
    -- Одна строка stash, одно чтение stash и один шаг разбора дельты.
    used_rows integer:=1;
    used_reads integer:=2;$prior$,$next$    -- Charge the private packet and up to two exact native owner rows.
    used_rows integer:=3;
    used_reads integer:=4;$next$,1),
                jsonb_build_array($prior$    v_account:=old_row->>'resource_id';$prior$,$next$    target_scope:=prepared#>'{root,native_scope}';$next$,1),
                jsonb_build_array($prior$        OR coalesce(v_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'
        OR packet->>'root_id' IS DISTINCT FROM v_binding
        OR prepared#>'{root,root_coordinate}' IS DISTINCT FROM jsonb_build_array('iam.accessBinding',v_binding)
        OR prepared#>>'{root,root_account}' IS DISTINCT FROM v_account$prior$,$next$        OR packet->>'root_id' IS DISTINCT FROM v_binding
        OR prepared#>'{root,root_coordinate}' IS DISTINCT FROM jsonb_build_array('iam.accessBinding',v_binding)
        OR kaname._authority_binding_native_scope_v1(old_row) IS DISTINCT FROM target_scope$next$,1),
                jsonb_build_array($prior$    used_rows:=used_rows+(SELECT count(*) FROM jsonb_object_keys(old_labels))
        +(SELECT count(*) FROM jsonb_object_keys(new_labels));
    IF used_rows>p_rows THEN
        RAISE EXCEPTION 'binding access label definition budget exhausted' USING ERRCODE='54000';
    END IF;
    IF old_labels=new_labels THEN
        RETURN jsonb_build_object('requirements',requirements,'rows',used_rows,'reads',used_reads);
    END IF;

    -- SHARE удерживает также отсутствие конкурирующей политики в другой области.
    LOCK TABLE kaname.authority_access_label_definition IN SHARE MODE;
    FOR delta IN SELECT coalesce(o.key,n.key) AS changed_key,o.value AS old_value,n.value AS new_value
        FROM jsonb_each_text(old_labels) o FULL JOIN jsonb_each_text(new_labels) n ON n.key=o.key
        WHERE o.value COLLATE "C" IS DISTINCT FROM n.value COLLATE "C"
        ORDER BY coalesce(o.key,n.key) COLLATE "C"
    LOOP
        -- Две возможные области, удержание определения и проверка значения.
        used_rows:=used_rows+4;
        used_reads:=used_reads+3;
        IF used_rows>p_rows OR used_reads>p_reads THEN
            RAISE EXCEPTION 'binding access label definition budget exhausted' USING ERRCODE='54000';
        END IF;
        candidates:=0;
        FOR held IN SELECT d.id,d.scope_kind,d.scope_id,d.revision,d.xmin::text AS row_xmin,d.ctid::text AS row_ctid
            FROM (VALUES ('cluster','cluster_root'),('account',v_account)) s(kind,id)
            JOIN kaname.authority_access_label_definition d ON d.scope_kind=s.kind AND d.scope_id=s.id
                AND d.module='iam' AND d.resource='accessBinding' AND d.label_key=delta.changed_key
            ORDER BY d.id LIMIT 2
        LOOP
            candidates:=candidates+1;
            IF candidates<>1 THEN
                RAISE EXCEPTION 'binding access label definition is ambiguous' USING ERRCODE='42501';
            END IF;
            IF kaname.authority_access_label_definition_hold_v1(held.scope_kind,held.scope_id,'iam','accessBinding',
                delta.changed_key,held.id,held.revision,held.row_xmin,held.row_ctid,delta.new_value) IS DISTINCT FROM true THEN
                RAISE EXCEPTION 'binding access label value or generation is not allowed' USING ERRCODE='42501';
            END IF;
            requirements:=requirements||jsonb_build_array(jsonb_build_object('key',delta.changed_key,
                'old_value',delta.old_value,'new_value',delta.new_value,'definition_id',held.id,
                'scope_kind',held.scope_kind,'scope_id',held.scope_id,
                'revision',held.revision,'row_xmin',held.row_xmin,'row_ctid',held.row_ctid));
        END LOOP;
        IF candidates<>1 THEN
            RAISE EXCEPTION 'binding access label has no applicable definition' USING ERRCODE='42501';
        END IF;
    END LOOP;
    RETURN jsonb_build_object('requirements',requirements,'rows',used_rows,'reads',used_reads);$prior$,$next$    result:=kaname._authority_binding_access_label_requirements_v1(target_scope,old_labels,new_labels,
        p_rows-used_rows,p_reads-used_reads);
    RETURN result||jsonb_build_object('rows',used_rows+(result->>'rows')::integer,
        'reads',used_reads+(result->>'reads')::integer);$next$,1))),
        ('_authority_metadata_binding_carry_v1(text,text,jsonb,integer,integer)','02b3ac5f04869ec9c362c6846de9b2203622de4dbc1bcb50dbe235edf7e92979','d9d0aa5d1073ecbd3112ad8c1fc510db75a512a3c4e1e77c45974beb52c140bc',
            jsonb_build_array(jsonb_build_array($prior$  OR coalesce(retained#>>'{old_row,resource_id}','') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'
  OR retained#>>'{old_row,resource_id}' IS DISTINCT FROM prepared#>>'{root,root_account}'$prior$,$next$  OR retained#>>'{old_row,resource_type}' IS DISTINCT FROM prepared#>>'{root,native_scope,anchor_type}'
  OR retained#>>'{old_row,resource_id}' IS DISTINCT FROM prepared#>>'{root,native_scope,anchor_id}'$next$,1))),
        ('authority_binding_update_labels_reserve_v1(jsonb,text,text,integer,integer,integer)','889933bba2eca875fa4ff4e1c77cebf36bbf8ff784baedaed3b3239b15c71eaf','2a205970eaa48e82a6529863223b5ebcbb8573d6c425ff4b06e9789e7f0539a6',
            jsonb_build_array(jsonb_build_array($prior$ account_id text;$prior$,$next$ account_id text;
 target_scope jsonb;$next$,1),
                jsonb_build_array($prior$ used_rows integer:=4;
 used_reads integer:=9;$prior$,$next$ used_rows integer:=7;
 used_reads integer:=12;$next$,1),
                jsonb_build_array($prior$ account_id:=old_row->>'resource_id';$prior$,$next$ target_scope:=kaname._authority_binding_native_scope_v1(old_row);
 account_id:=coalesce(target_scope->>'account_id','');$next$,1),
                jsonb_build_array($prior$  OR coalesce(binding_id,'')='' OR coalesce(account_id,'')=''
  OR old_row->>'resource_type' IS DISTINCT FROM 'account' OR old_row->>'scope' IS DISTINCT FROM '2'$prior$,$next$  OR coalesce(binding_id,'')=''
  OR target_scope IS DISTINCT FROM kaname._authority_metadata_binding_stashed_v1()#>'{root,native_scope}'$next$,1))),
        ('_authority_access_label_generation_lifecycle_plan_v1(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,integer,integer,integer)','f0b6b8f0a1a0ebb6d4972b393c9ae4663ee833243c6e2d5f9efd02093c4f71d7','cb1ac2c8eb31de5faa82f8e9277e4a95ed65d0c1f3c94abd4db48ded208268cc',
            jsonb_build_array(jsonb_build_array($prior$   used_rows:=used_rows+3;used_reads:=used_reads+1;checked_binding_sources:=true;$prior$,$next$   used_rows:=used_rows+4;used_reads:=used_reads+1;checked_binding_sources:=true;$next$,1),
                jsonb_build_array($prior$     WHERE c.oid IN ('kaname.access_bindings'::regclass,'kaname.accounts'::regclass,'kaname.catalog_resource'::regclass)
      AND c.relkind='r' AND c.relpersistence='p' AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity
      AND NOT c.relhasrules AND NOT c.relispartition AND NOT c.relhassubclass
      AND NOT EXISTS(SELECT FROM pg_catalog.pg_inherits i WHERE i.inhrelid=c.oid OR i.inhparent=c.oid))<>3 THEN$prior$,$next$     WHERE c.oid IN ('kaname.access_bindings'::regclass,'kaname.accounts'::regclass,'kaname.projects'::regclass,'kaname.catalog_resource'::regclass)
      AND c.relkind='r' AND c.relpersistence='p' AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity
      AND NOT c.relhasrules AND NOT c.relispartition AND NOT c.relhassubclass
      AND NOT EXISTS(SELECT FROM pg_catalog.pg_inherits i WHERE i.inhrelid=c.oid OR i.inhparent=c.oid))<>4 THEN$next$,1),
                jsonb_build_array($prior$    IF dotted='iam.accessBinding' AND (kind NOT IN (23,30)
     OR jsonb_array_length(p_current->entry.key)<>1
     OR p_current->entry.key->0->>'relation' IS DISTINCT FROM
        (CASE kind WHEN 23 THEN 'kaname.accounts'::regclass ELSE 'kaname.access_bindings'::regclass END)::oid::text) THEN$prior$,$next$    IF dotted='iam.accessBinding' AND (kind NOT IN (1,23,30)
     OR jsonb_array_length(p_current->entry.key)<>1
     OR p_current->entry.key->0->>'relation' IS DISTINCT FROM
        (CASE kind WHEN 1 THEN 'kaname.projects'::regclass WHEN 23 THEN 'kaname.accounts'::regclass
         ELSE 'kaname.access_bindings'::regclass END)::oid::text) THEN$next$,1))),
        ('_authority_access_label_generation_lifecycle_validate_v1(jsonb,jsonb)','8c25e97725598d6a177bff04a7e0def9618e35ec435f1f8973a23cb8b291e7fc','38bea45114848117fb709f598e197d396ab298d821e811f60052273ec00effa2',
            jsonb_build_array(jsonb_build_array($prior$ kind integer;typ text;obj text;source_key text;expected_keys jsonb:='{}';scope_key text;$prior$,$next$ kind integer;typ text;obj text;source_key text;expected_keys jsonb:='{}';scope_key text;
  binding_account text;binding_project text;binding_anchor text;$next$,1),
                jsonb_build_array($prior$  OR raw->'live' IS DISTINCT FROM 'true'::jsonb OR p_lifecycle->'present' IS DISTINCT FROM 'true'::jsonb
  OR p_lifecycle->'projects' IS DISTINCT FROM '{}'::jsonb) THEN
  RAISE EXCEPTION 'binding generation requires a live native account-scoped root' USING ERRCODE='42501';END IF;$prior$,$next$  OR raw->'live' IS DISTINCT FROM 'true'::jsonb OR p_lifecycle->'present' IS DISTINCT FROM 'true'::jsonb) THEN
  RAISE EXCEPTION 'binding generation requires a live native root' USING ERRCODE='42501';END IF;$next$,1),
                jsonb_build_array($prior$  IF raw->>'resource_type' IS DISTINCT FROM 'account' OR raw->>'scope' IS DISTINCT FROM '2'
   OR coalesce(raw->>'resource_id','') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'
   OR p_lifecycle->'accounts' IS DISTINCT FROM jsonb_build_object(coalesce(raw->>'resource_id',''),true)
   OR raw->'access_labels' IS DISTINCT FROM p_root_state#>'{2,new_labels}'
   OR kaname.access_labels_valid_v1(raw->'access_labels') IS DISTINCT FROM true THEN
   RAISE EXCEPTION 'binding generation held account or labels differ' USING ERRCODE='42501';END IF;$prior$,$next$  binding_anchor:=raw->>'resource_id';
  IF raw->'is_system' IS DISTINCT FROM 'false'::jsonb OR coalesce(raw->>'delegation_id','')<>''
   OR raw->'access_labels' IS DISTINCT FROM p_root_state#>'{2,new_labels}'
   OR kaname.access_labels_valid_v1(raw->'access_labels') IS DISTINCT FROM true THEN
   RAISE EXCEPTION 'binding generation held row or labels differ' USING ERRCODE='42501';END IF;
  CASE raw->>'resource_type'
   WHEN 'cluster' THEN
    IF binding_anchor IS DISTINCT FROM 'cluster_root' OR raw->>'scope' IS DISTINCT FROM '1' THEN
     RAISE EXCEPTION 'binding generation cluster differs' USING ERRCODE='42501';END IF;
   WHEN 'account' THEN
    IF raw->>'scope' IS DISTINCT FROM '2' THEN
     RAISE EXCEPTION 'binding generation account differs' USING ERRCODE='42501';END IF;
    binding_account:=binding_anchor;
   WHEN 'project' THEN
    IF raw->>'scope' IS DISTINCT FROM '3' OR coalesce(binding_anchor,'') COLLATE "C" !~ '^prj[a-zA-Z0-9_-]{1,61}$' THEN
     RAISE EXCEPTION 'binding generation project differs' USING ERRCODE='42501';END IF;
    binding_project:=binding_anchor;
    source_key:=jsonb_build_array(1,'project',binding_project,'')::text;
    binding_account:=p_lifecycle#>>ARRAY['predicates',source_key,'0','2','account_id'];
   ELSE
    RAISE EXCEPTION 'binding generation anchor differs' USING ERRCODE='42501';
  END CASE;
  IF (raw->>'resource_type'<>'cluster' AND coalesce(binding_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$')
   OR p_lifecycle->'accounts' IS DISTINCT FROM (CASE WHEN binding_account IS NULL THEN '{}'::jsonb ELSE jsonb_build_object(binding_account,true) END)
   OR p_lifecycle->'projects' IS DISTINCT FROM (CASE WHEN binding_project IS NULL THEN '{}'::jsonb ELSE jsonb_build_object(binding_project,true) END) THEN
   RAISE EXCEPTION 'binding generation physical ancestry differs' USING ERRCODE='42501';END IF;$next$,1))),
        ('_authority_crud_storage_v3()','ce844efd00e642b32c8b750d0e6a3c1516fdeb9abfefcd6bc5eff90e8c75db39','250b9b74a31dbb4a55146362d34387a015ee466ddaa7719d2a94079e4779adc5',
            jsonb_build_array(jsonb_build_array($prior$5e1e2cd7667c433e90b436f3b654af78cbb7617d85c2eddb45b5f10eadedc60c$prior$,$next$4d1d4d81056cde69553d7e9d30f5ab4b65b78506b3b30443d109dce2b451dbd9$next$,1),
                jsonb_build_array($prior$4eeac424b7a8640fa1c917ff350ba17b8948a016da5414732845fcecac4b5bfe$prior$,$next$6e58b30823155c7d0cdf5e2eedb7464245a65cca8aa19e959dff04331db4f02f$next$,1),
                jsonb_build_array($prior$3fe467184c077e1758c58161b6c2788af05fd2d55824451db914fcf87b700f8a$prior$,$next$a1480b0b0ba488509655ac66188ce3e89d5eb9e39883afc20abc5015c77f8c17$next$,1),
                jsonb_build_array($prior$b118bae47cfc9d0949814689abb002dcae762dc2fe6b4f152602a608466664a9$prior$,$next$97d4565a80f4e5c6de1c7784eaf389a3cb075db36b87c11bf3d99864f3f819e7$next$,1),
                jsonb_build_array($prior$f9f93b7b3882de36696f28a307d47c7f29d14eccfd7c0d4d303f6360c316cc72$prior$,$next$67df35fe24bb3a9d70b3aaa31a2b48c7983dff5fdae2b69fd848d5c3e0aabc1c$next$,1),
                jsonb_build_array($prior$cf7ac0cdb3a39c7fab7e5c31a9a96c92b830a25867cfbf3b13e5a6b7550aec7c$prior$,$next$ab26d08df1593d28a8697573334b96d1f7dfcb583e22c571eded63ace46b43c3$next$,1),
                jsonb_build_array($prior$52050b2d5b9dd4318a0e518c6ddaa92dfee2e14826a4a62333844d903bf6e9a3$prior$,$next$6e74364ae09ec32a87b5823eff102276cfb49eeb6edd659d7feb2e5f2d5fcd6f$next$,1),
                jsonb_build_array($prior$02b3ac5f04869ec9c362c6846de9b2203622de4dbc1bcb50dbe235edf7e92979$prior$,$next$d9d0aa5d1073ecbd3112ad8c1fc510db75a512a3c4e1e77c45974beb52c140bc$next$,1),
                jsonb_build_array($prior$889933bba2eca875fa4ff4e1c77cebf36bbf8ff784baedaed3b3239b15c71eaf$prior$,$next$2a205970eaa48e82a6529863223b5ebcbb8573d6c425ff4b06e9789e7f0539a6$next$,1),
                jsonb_build_array($prior$f0b6b8f0a1a0ebb6d4972b393c9ae4663ee833243c6e2d5f9efd02093c4f71d7$prior$,$next$cb1ac2c8eb31de5faa82f8e9277e4a95ed65d0c1f3c94abd4db48ded208268cc$next$,1),
                jsonb_build_array($prior$8c25e97725598d6a177bff04a7e0def9618e35ec435f1f8973a23cb8b291e7fc$prior$,$next$38bea45114848117fb709f598e197d396ab298d821e811f60052273ec00effa2$next$,1))),
        ('_authority_full_contract_storage_v3()','bc7544b237691c390399f5fc6c9c76b00c291482cde18dca41626a1c1fa9b01d','82f4a76fcb4c0412dca374ff3be4db1abb914fb3f503e5084a5feda9172ee830',
            jsonb_build_array(jsonb_build_array($prior$ce844efd00e642b32c8b750d0e6a3c1516fdeb9abfefcd6bc5eff90e8c75db39$prior$,$next$250b9b74a31dbb4a55146362d34387a015ee466ddaa7719d2a94079e4779adc5$next$,1))),
        ('authority_metadata_service_account_access_label_ready_v1()','0c0bcaca6b74c1ad4deb8c52122c3b87f7cb90814ae3d3c44d0d22e126a40383','06c68a04e3d47496093128d3c633a1f55e18df516184a39bddd00eeb3c389eea',
            jsonb_build_array(jsonb_build_array($prior$ce844efd00e642b32c8b750d0e6a3c1516fdeb9abfefcd6bc5eff90e8c75db39$prior$,$next$250b9b74a31dbb4a55146362d34387a015ee466ddaa7719d2a94079e4779adc5$next$,1),
                jsonb_build_array($prior$bc7544b237691c390399f5fc6c9c76b00c291482cde18dca41626a1c1fa9b01d$prior$,$next$82f4a76fcb4c0412dca374ff3be4db1abb914fb3f503e5084a5feda9172ee830$next$,1))),
        ('_authority_metadata_user_exports_v1(oid,boolean)','3e2b898e49b8361530b1b3537cd8531b999c12f94d6817ad3f1869cf384cce59','af358706fae3328645b44d5630bf2abd7966e7eaebf03b9c130d6c6abadb070b',
            jsonb_build_array(jsonb_build_array($prior$bc7544b237691c390399f5fc6c9c76b00c291482cde18dca41626a1c1fa9b01d$prior$,$next$82f4a76fcb4c0412dca374ff3be4db1abb914fb3f503e5084a5feda9172ee830$next$,1))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','beeabcba54be41a973501fd8f2a9858b9b4eabc63239fe031399ea2cca75462c','4a546041f3861a7e851df33f173586b3b40e6d8e9b94475200780c429f21f399',
            jsonb_build_array(jsonb_build_array($prior$3e2b898e49b8361530b1b3537cd8531b999c12f94d6817ad3f1869cf384cce59$prior$,$next$af358706fae3328645b44d5630bf2abd7966e7eaebf03b9c130d6c6abadb070b$next$,1)))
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
$binding_nested_update$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $binding_nested_pending$
BEGIN
    IF EXISTS (
        SELECT FROM ONLY kaname.authority_access_label_dirty_root d JOIN ONLY kaname.access_bindings b ON b.id=d.root_id
        WHERE d.root_type='iam.accessBinding' AND b.resource_type IS DISTINCT FROM 'account'
    ) THEN
        RAISE EXCEPTION 'binding project or cluster freshness generations remain' USING ERRCODE='55000';
    END IF;
END;
$binding_nested_pending$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $binding_nested_update$
DECLARE item record; edit jsonb; fn regprocedure; original text; body text; definition text; needle text; expected integer;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','4a546041f3861a7e851df33f173586b3b40e6d8e9b94475200780c429f21f399','beeabcba54be41a973501fd8f2a9858b9b4eabc63239fe031399ea2cca75462c',
            jsonb_build_array(jsonb_build_array($prior$af358706fae3328645b44d5630bf2abd7966e7eaebf03b9c130d6c6abadb070b$prior$,$next$3e2b898e49b8361530b1b3537cd8531b999c12f94d6817ad3f1869cf384cce59$next$,1))),
        ('_authority_metadata_user_exports_v1(oid,boolean)','af358706fae3328645b44d5630bf2abd7966e7eaebf03b9c130d6c6abadb070b','3e2b898e49b8361530b1b3537cd8531b999c12f94d6817ad3f1869cf384cce59',
            jsonb_build_array(jsonb_build_array($prior$82f4a76fcb4c0412dca374ff3be4db1abb914fb3f503e5084a5feda9172ee830$prior$,$next$bc7544b237691c390399f5fc6c9c76b00c291482cde18dca41626a1c1fa9b01d$next$,1))),
        ('authority_metadata_service_account_access_label_ready_v1()','06c68a04e3d47496093128d3c633a1f55e18df516184a39bddd00eeb3c389eea','0c0bcaca6b74c1ad4deb8c52122c3b87f7cb90814ae3d3c44d0d22e126a40383',
            jsonb_build_array(jsonb_build_array($prior$82f4a76fcb4c0412dca374ff3be4db1abb914fb3f503e5084a5feda9172ee830$prior$,$next$bc7544b237691c390399f5fc6c9c76b00c291482cde18dca41626a1c1fa9b01d$next$,1),
                jsonb_build_array($prior$250b9b74a31dbb4a55146362d34387a015ee466ddaa7719d2a94079e4779adc5$prior$,$next$ce844efd00e642b32c8b750d0e6a3c1516fdeb9abfefcd6bc5eff90e8c75db39$next$,1))),
        ('_authority_full_contract_storage_v3()','82f4a76fcb4c0412dca374ff3be4db1abb914fb3f503e5084a5feda9172ee830','bc7544b237691c390399f5fc6c9c76b00c291482cde18dca41626a1c1fa9b01d',
            jsonb_build_array(jsonb_build_array($prior$250b9b74a31dbb4a55146362d34387a015ee466ddaa7719d2a94079e4779adc5$prior$,$next$ce844efd00e642b32c8b750d0e6a3c1516fdeb9abfefcd6bc5eff90e8c75db39$next$,1))),
        ('_authority_crud_storage_v3()','250b9b74a31dbb4a55146362d34387a015ee466ddaa7719d2a94079e4779adc5','ce844efd00e642b32c8b750d0e6a3c1516fdeb9abfefcd6bc5eff90e8c75db39',
            jsonb_build_array(jsonb_build_array($prior$38bea45114848117fb709f598e197d396ab298d821e811f60052273ec00effa2$prior$,$next$8c25e97725598d6a177bff04a7e0def9618e35ec435f1f8973a23cb8b291e7fc$next$,1),
                jsonb_build_array($prior$cb1ac2c8eb31de5faa82f8e9277e4a95ed65d0c1f3c94abd4db48ded208268cc$prior$,$next$f0b6b8f0a1a0ebb6d4972b393c9ae4663ee833243c6e2d5f9efd02093c4f71d7$next$,1),
                jsonb_build_array($prior$2a205970eaa48e82a6529863223b5ebcbb8573d6c425ff4b06e9789e7f0539a6$prior$,$next$889933bba2eca875fa4ff4e1c77cebf36bbf8ff784baedaed3b3239b15c71eaf$next$,1),
                jsonb_build_array($prior$d9d0aa5d1073ecbd3112ad8c1fc510db75a512a3c4e1e77c45974beb52c140bc$prior$,$next$02b3ac5f04869ec9c362c6846de9b2203622de4dbc1bcb50dbe235edf7e92979$next$,1),
                jsonb_build_array($prior$6e74364ae09ec32a87b5823eff102276cfb49eeb6edd659d7feb2e5f2d5fcd6f$prior$,$next$52050b2d5b9dd4318a0e518c6ddaa92dfee2e14826a4a62333844d903bf6e9a3$next$,1),
                jsonb_build_array($prior$ab26d08df1593d28a8697573334b96d1f7dfcb583e22c571eded63ace46b43c3$prior$,$next$cf7ac0cdb3a39c7fab7e5c31a9a96c92b830a25867cfbf3b13e5a6b7550aec7c$next$,1),
                jsonb_build_array($prior$67df35fe24bb3a9d70b3aaa31a2b48c7983dff5fdae2b69fd848d5c3e0aabc1c$prior$,$next$f9f93b7b3882de36696f28a307d47c7f29d14eccfd7c0d4d303f6360c316cc72$next$,1),
                jsonb_build_array($prior$97d4565a80f4e5c6de1c7784eaf389a3cb075db36b87c11bf3d99864f3f819e7$prior$,$next$b118bae47cfc9d0949814689abb002dcae762dc2fe6b4f152602a608466664a9$next$,1),
                jsonb_build_array($prior$a1480b0b0ba488509655ac66188ce3e89d5eb9e39883afc20abc5015c77f8c17$prior$,$next$3fe467184c077e1758c58161b6c2788af05fd2d55824451db914fcf87b700f8a$next$,1),
                jsonb_build_array($prior$6e58b30823155c7d0cdf5e2eedb7464245a65cca8aa19e959dff04331db4f02f$prior$,$next$4eeac424b7a8640fa1c917ff350ba17b8948a016da5414732845fcecac4b5bfe$next$,1),
                jsonb_build_array($prior$4d1d4d81056cde69553d7e9d30f5ab4b65b78506b3b30443d109dce2b451dbd9$prior$,$next$5e1e2cd7667c433e90b436f3b654af78cbb7617d85c2eddb45b5f10eadedc60c$next$,1))),
        ('_authority_access_label_generation_lifecycle_validate_v1(jsonb,jsonb)','38bea45114848117fb709f598e197d396ab298d821e811f60052273ec00effa2','8c25e97725598d6a177bff04a7e0def9618e35ec435f1f8973a23cb8b291e7fc',
            jsonb_build_array(jsonb_build_array($prior$  binding_anchor:=raw->>'resource_id';
  IF raw->'is_system' IS DISTINCT FROM 'false'::jsonb OR coalesce(raw->>'delegation_id','')<>''
   OR raw->'access_labels' IS DISTINCT FROM p_root_state#>'{2,new_labels}'
   OR kaname.access_labels_valid_v1(raw->'access_labels') IS DISTINCT FROM true THEN
   RAISE EXCEPTION 'binding generation held row or labels differ' USING ERRCODE='42501';END IF;
  CASE raw->>'resource_type'
   WHEN 'cluster' THEN
    IF binding_anchor IS DISTINCT FROM 'cluster_root' OR raw->>'scope' IS DISTINCT FROM '1' THEN
     RAISE EXCEPTION 'binding generation cluster differs' USING ERRCODE='42501';END IF;
   WHEN 'account' THEN
    IF raw->>'scope' IS DISTINCT FROM '2' THEN
     RAISE EXCEPTION 'binding generation account differs' USING ERRCODE='42501';END IF;
    binding_account:=binding_anchor;
   WHEN 'project' THEN
    IF raw->>'scope' IS DISTINCT FROM '3' OR coalesce(binding_anchor,'') COLLATE "C" !~ '^prj[a-zA-Z0-9_-]{1,61}$' THEN
     RAISE EXCEPTION 'binding generation project differs' USING ERRCODE='42501';END IF;
    binding_project:=binding_anchor;
    source_key:=jsonb_build_array(1,'project',binding_project,'')::text;
    binding_account:=p_lifecycle#>>ARRAY['predicates',source_key,'0','2','account_id'];
   ELSE
    RAISE EXCEPTION 'binding generation anchor differs' USING ERRCODE='42501';
  END CASE;
  IF (raw->>'resource_type'<>'cluster' AND coalesce(binding_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$')
   OR p_lifecycle->'accounts' IS DISTINCT FROM (CASE WHEN binding_account IS NULL THEN '{}'::jsonb ELSE jsonb_build_object(binding_account,true) END)
   OR p_lifecycle->'projects' IS DISTINCT FROM (CASE WHEN binding_project IS NULL THEN '{}'::jsonb ELSE jsonb_build_object(binding_project,true) END) THEN
   RAISE EXCEPTION 'binding generation physical ancestry differs' USING ERRCODE='42501';END IF;$prior$,$next$  IF raw->>'resource_type' IS DISTINCT FROM 'account' OR raw->>'scope' IS DISTINCT FROM '2'
   OR coalesce(raw->>'resource_id','') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'
   OR p_lifecycle->'accounts' IS DISTINCT FROM jsonb_build_object(coalesce(raw->>'resource_id',''),true)
   OR raw->'access_labels' IS DISTINCT FROM p_root_state#>'{2,new_labels}'
   OR kaname.access_labels_valid_v1(raw->'access_labels') IS DISTINCT FROM true THEN
   RAISE EXCEPTION 'binding generation held account or labels differ' USING ERRCODE='42501';END IF;$next$,1),
                jsonb_build_array($prior$  OR raw->'live' IS DISTINCT FROM 'true'::jsonb OR p_lifecycle->'present' IS DISTINCT FROM 'true'::jsonb) THEN
  RAISE EXCEPTION 'binding generation requires a live native root' USING ERRCODE='42501';END IF;$prior$,$next$  OR raw->'live' IS DISTINCT FROM 'true'::jsonb OR p_lifecycle->'present' IS DISTINCT FROM 'true'::jsonb
  OR p_lifecycle->'projects' IS DISTINCT FROM '{}'::jsonb) THEN
  RAISE EXCEPTION 'binding generation requires a live native account-scoped root' USING ERRCODE='42501';END IF;$next$,1),
                jsonb_build_array($prior$ kind integer;typ text;obj text;source_key text;expected_keys jsonb:='{}';scope_key text;
  binding_account text;binding_project text;binding_anchor text;$prior$,$next$ kind integer;typ text;obj text;source_key text;expected_keys jsonb:='{}';scope_key text;$next$,1))),
        ('_authority_access_label_generation_lifecycle_plan_v1(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,integer,integer,integer)','cb1ac2c8eb31de5faa82f8e9277e4a95ed65d0c1f3c94abd4db48ded208268cc','f0b6b8f0a1a0ebb6d4972b393c9ae4663ee833243c6e2d5f9efd02093c4f71d7',
            jsonb_build_array(jsonb_build_array($prior$    IF dotted='iam.accessBinding' AND (kind NOT IN (1,23,30)
     OR jsonb_array_length(p_current->entry.key)<>1
     OR p_current->entry.key->0->>'relation' IS DISTINCT FROM
        (CASE kind WHEN 1 THEN 'kaname.projects'::regclass WHEN 23 THEN 'kaname.accounts'::regclass
         ELSE 'kaname.access_bindings'::regclass END)::oid::text) THEN$prior$,$next$    IF dotted='iam.accessBinding' AND (kind NOT IN (23,30)
     OR jsonb_array_length(p_current->entry.key)<>1
     OR p_current->entry.key->0->>'relation' IS DISTINCT FROM
        (CASE kind WHEN 23 THEN 'kaname.accounts'::regclass ELSE 'kaname.access_bindings'::regclass END)::oid::text) THEN$next$,1),
                jsonb_build_array($prior$     WHERE c.oid IN ('kaname.access_bindings'::regclass,'kaname.accounts'::regclass,'kaname.projects'::regclass,'kaname.catalog_resource'::regclass)
      AND c.relkind='r' AND c.relpersistence='p' AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity
      AND NOT c.relhasrules AND NOT c.relispartition AND NOT c.relhassubclass
      AND NOT EXISTS(SELECT FROM pg_catalog.pg_inherits i WHERE i.inhrelid=c.oid OR i.inhparent=c.oid))<>4 THEN$prior$,$next$     WHERE c.oid IN ('kaname.access_bindings'::regclass,'kaname.accounts'::regclass,'kaname.catalog_resource'::regclass)
      AND c.relkind='r' AND c.relpersistence='p' AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity
      AND NOT c.relhasrules AND NOT c.relispartition AND NOT c.relhassubclass
      AND NOT EXISTS(SELECT FROM pg_catalog.pg_inherits i WHERE i.inhrelid=c.oid OR i.inhparent=c.oid))<>3 THEN$next$,1),
                jsonb_build_array($prior$   used_rows:=used_rows+4;used_reads:=used_reads+1;checked_binding_sources:=true;$prior$,$next$   used_rows:=used_rows+3;used_reads:=used_reads+1;checked_binding_sources:=true;$next$,1))),
        ('authority_binding_update_labels_reserve_v1(jsonb,text,text,integer,integer,integer)','2a205970eaa48e82a6529863223b5ebcbb8573d6c425ff4b06e9789e7f0539a6','889933bba2eca875fa4ff4e1c77cebf36bbf8ff784baedaed3b3239b15c71eaf',
            jsonb_build_array(jsonb_build_array($prior$  OR coalesce(binding_id,'')=''
  OR target_scope IS DISTINCT FROM kaname._authority_metadata_binding_stashed_v1()#>'{root,native_scope}'$prior$,$next$  OR coalesce(binding_id,'')='' OR coalesce(account_id,'')=''
  OR old_row->>'resource_type' IS DISTINCT FROM 'account' OR old_row->>'scope' IS DISTINCT FROM '2'$next$,1),
                jsonb_build_array($prior$ target_scope:=kaname._authority_binding_native_scope_v1(old_row);
 account_id:=coalesce(target_scope->>'account_id','');$prior$,$next$ account_id:=old_row->>'resource_id';$next$,1),
                jsonb_build_array($prior$ used_rows integer:=7;
 used_reads integer:=12;$prior$,$next$ used_rows integer:=4;
 used_reads integer:=9;$next$,1),
                jsonb_build_array($prior$ account_id text;
 target_scope jsonb;$prior$,$next$ account_id text;$next$,1))),
        ('_authority_metadata_binding_carry_v1(text,text,jsonb,integer,integer)','d9d0aa5d1073ecbd3112ad8c1fc510db75a512a3c4e1e77c45974beb52c140bc','02b3ac5f04869ec9c362c6846de9b2203622de4dbc1bcb50dbe235edf7e92979',
            jsonb_build_array(jsonb_build_array($prior$  OR retained#>>'{old_row,resource_type}' IS DISTINCT FROM prepared#>>'{root,native_scope,anchor_type}'
  OR retained#>>'{old_row,resource_id}' IS DISTINCT FROM prepared#>>'{root,native_scope,anchor_id}'$prior$,$next$  OR coalesce(retained#>>'{old_row,resource_id}','') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'
  OR retained#>>'{old_row,resource_id}' IS DISTINCT FROM prepared#>>'{root,root_account}'$next$,1))),
        ('_authority_metadata_binding_access_label_requirements_v1(integer,integer)','6e74364ae09ec32a87b5823eff102276cfb49eeb6edd659d7feb2e5f2d5fcd6f','52050b2d5b9dd4318a0e518c6ddaa92dfee2e14826a4a62333844d903bf6e9a3',
            jsonb_build_array(jsonb_build_array($prior$    result:=kaname._authority_binding_access_label_requirements_v1(target_scope,old_labels,new_labels,
        p_rows-used_rows,p_reads-used_reads);
    RETURN result||jsonb_build_object('rows',used_rows+(result->>'rows')::integer,
        'reads',used_reads+(result->>'reads')::integer);$prior$,$next$    used_rows:=used_rows+(SELECT count(*) FROM jsonb_object_keys(old_labels))
        +(SELECT count(*) FROM jsonb_object_keys(new_labels));
    IF used_rows>p_rows THEN
        RAISE EXCEPTION 'binding access label definition budget exhausted' USING ERRCODE='54000';
    END IF;
    IF old_labels=new_labels THEN
        RETURN jsonb_build_object('requirements',requirements,'rows',used_rows,'reads',used_reads);
    END IF;

    -- SHARE удерживает также отсутствие конкурирующей политики в другой области.
    LOCK TABLE kaname.authority_access_label_definition IN SHARE MODE;
    FOR delta IN SELECT coalesce(o.key,n.key) AS changed_key,o.value AS old_value,n.value AS new_value
        FROM jsonb_each_text(old_labels) o FULL JOIN jsonb_each_text(new_labels) n ON n.key=o.key
        WHERE o.value COLLATE "C" IS DISTINCT FROM n.value COLLATE "C"
        ORDER BY coalesce(o.key,n.key) COLLATE "C"
    LOOP
        -- Две возможные области, удержание определения и проверка значения.
        used_rows:=used_rows+4;
        used_reads:=used_reads+3;
        IF used_rows>p_rows OR used_reads>p_reads THEN
            RAISE EXCEPTION 'binding access label definition budget exhausted' USING ERRCODE='54000';
        END IF;
        candidates:=0;
        FOR held IN SELECT d.id,d.scope_kind,d.scope_id,d.revision,d.xmin::text AS row_xmin,d.ctid::text AS row_ctid
            FROM (VALUES ('cluster','cluster_root'),('account',v_account)) s(kind,id)
            JOIN kaname.authority_access_label_definition d ON d.scope_kind=s.kind AND d.scope_id=s.id
                AND d.module='iam' AND d.resource='accessBinding' AND d.label_key=delta.changed_key
            ORDER BY d.id LIMIT 2
        LOOP
            candidates:=candidates+1;
            IF candidates<>1 THEN
                RAISE EXCEPTION 'binding access label definition is ambiguous' USING ERRCODE='42501';
            END IF;
            IF kaname.authority_access_label_definition_hold_v1(held.scope_kind,held.scope_id,'iam','accessBinding',
                delta.changed_key,held.id,held.revision,held.row_xmin,held.row_ctid,delta.new_value) IS DISTINCT FROM true THEN
                RAISE EXCEPTION 'binding access label value or generation is not allowed' USING ERRCODE='42501';
            END IF;
            requirements:=requirements||jsonb_build_array(jsonb_build_object('key',delta.changed_key,
                'old_value',delta.old_value,'new_value',delta.new_value,'definition_id',held.id,
                'scope_kind',held.scope_kind,'scope_id',held.scope_id,
                'revision',held.revision,'row_xmin',held.row_xmin,'row_ctid',held.row_ctid));
        END LOOP;
        IF candidates<>1 THEN
            RAISE EXCEPTION 'binding access label has no applicable definition' USING ERRCODE='42501';
        END IF;
    END LOOP;
    RETURN jsonb_build_object('requirements',requirements,'rows',used_rows,'reads',used_reads);$next$,1),
                jsonb_build_array($prior$        OR packet->>'root_id' IS DISTINCT FROM v_binding
        OR prepared#>'{root,root_coordinate}' IS DISTINCT FROM jsonb_build_array('iam.accessBinding',v_binding)
        OR kaname._authority_binding_native_scope_v1(old_row) IS DISTINCT FROM target_scope$prior$,$next$        OR coalesce(v_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'
        OR packet->>'root_id' IS DISTINCT FROM v_binding
        OR prepared#>'{root,root_coordinate}' IS DISTINCT FROM jsonb_build_array('iam.accessBinding',v_binding)
        OR prepared#>>'{root,root_account}' IS DISTINCT FROM v_account$next$,1),
                jsonb_build_array($prior$    target_scope:=prepared#>'{root,native_scope}';$prior$,$next$    v_account:=old_row->>'resource_id';$next$,1),
                jsonb_build_array($prior$    -- Charge the private packet and up to two exact native owner rows.
    used_rows integer:=3;
    used_reads integer:=4;$prior$,$next$    delta record;
    held record;
    candidates integer;
    requirements jsonb:='[]';
    -- Одна строка stash, одно чтение stash и один шаг разбора дельты.
    used_rows integer:=1;
    used_reads integer:=2;$next$,1),
                jsonb_build_array($prior$    target_scope jsonb;
    result jsonb;$prior$,$next$    v_account text;$next$,1))),
        ('_authority_metadata_binding_held_replay_v1(integer,integer,integer)','ab26d08df1593d28a8697573334b96d1f7dfcb583e22c571eded63ace46b43c3','cf7ac0cdb3a39c7fab7e5c31a9a96c92b830a25867cfbf3b13e5a6b7550aec7c',
            jsonb_build_array(jsonb_build_array($prior$ OR expected_census->>'account_id' IS DISTINCT FROM p_packet->>'root_account'
  OR p_packet#>>'{native_scope,anchor_type}' IS DISTINCT FROM p_packet#>>'{root_state,2,resource_type}'
  OR p_packet#>>'{native_scope,anchor_id}' IS DISTINCT FROM p_packet#>>'{root_state,2,resource_id}'$prior$,$next$ OR expected_census->>'account_id' IS DISTINCT FROM p_packet->>'root_account'$next$,1),
                jsonb_build_array($prior$  OR p_packet->>'root_account' IS NULL
  OR (p_packet->>'root_account'='' AND p_packet#>>'{native_scope,anchor_type}' IS DISTINCT FROM 'cluster') THEN$prior$,$next$  OR coalesce(p_packet->>'root_account','')='' THEN$next$,1))),
        ('_authority_metadata_binding_census_v1(text,jsonb,jsonb,jsonb,integer,integer,integer)','67df35fe24bb3a9d70b3aaa31a2b48c7983dff5fdae2b69fd848d5c3e0aabc1c','f9f93b7b3882de36696f28a307d47c7f29d14eccfd7c0d4d303f6360c316cc72',
            jsonb_build_array(jsonb_build_array($prior$(root_project_id IS NOT NULL AND b.resource_id=root_project_id)$prior$,$next$(mirror_root AND b.resource_id=root_project_id)$next$,1),
                jsonb_build_array($prior$  native_scope:=p_old_root->>'resource_type';
  CASE native_scope
   WHEN 'cluster' THEN
    IF p_old_root->>'resource_id' IS DISTINCT FROM 'cluster_root' OR p_old_root->>'scope' IS DISTINCT FROM '1' THEN
     RAISE EXCEPTION 'binding census cluster coordinate differs' USING ERRCODE='42501';END IF;
    census_account_id:='';
   WHEN 'account' THEN
    IF p_old_root->>'scope' IS DISTINCT FROM '2' THEN
     RAISE EXCEPTION 'binding census account coordinate differs' USING ERRCODE='42501';END IF;
    census_account_id:=p_old_root->>'resource_id';
   WHEN 'project' THEN
    IF p_old_root->>'scope' IS DISTINCT FROM '3' THEN
     RAISE EXCEPTION 'binding census project coordinate differs' USING ERRCODE='42501';END IF;
    IF p_rows<1 OR p_reads<2 OR p_work<1 THEN
     RAISE EXCEPTION 'binding census project budget exceeded' USING ERRCODE='54000';END IF;
    root_project_id:=p_old_root->>'resource_id';
    SELECT p.account_id INTO census_account_id FROM ONLY kaname.projects p WHERE p.id=root_project_id;
    used:=used+1;logical_reads:=logical_reads+1;work:=work+1;
   ELSE
    RAISE EXCEPTION 'binding census anchor not supported' USING ERRCODE='42501';
  END CASE;
 END IF;
 IF native_scope IS DISTINCT FROM 'cluster' AND coalesce(census_account_id,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$' THEN
  RAISE EXCEPTION 'protected metadata owner absent' USING ERRCODE='42501';END IF;$prior$,$next$  census_account_id:=CASE WHEN p_root_type='iam.account' THEN root_id ELSE p_old_root->>'resource_id' END;
 END IF;
 IF coalesce(census_account_id,'')='' THEN RAISE EXCEPTION 'protected metadata owner absent' USING ERRCODE='42501';END IF;$next$,1),
                jsonb_build_array($prior$DECLARE census_account_id text;root_id text;root_resource text;native_scope text;$prior$,$next$DECLARE census_account_id text;root_id text;root_resource text;$next$,1))),
        ('_authority_metadata_binding_hold_and_replay_v1(jsonb,boolean,text,text,integer,integer,integer)','97d4565a80f4e5c6de1c7784eaf389a3cb075db36b87c11bf3d99864f3f819e7','b118bae47cfc9d0949814689abb002dcae762dc2fe6b4f152602a608466664a9',
            jsonb_build_array(jsonb_build_array($prior$p_work-used_work,4096),3,3);$prior$,$next$p_work-used_work,4096),1,1);$next$,1),
                jsonb_build_array($prior$p_rows NOT BETWEEN 7 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 8 AND 4096$prior$,$next$p_rows NOT BETWEEN 5 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 6 AND 4096$next$,1))),
        ('_authority_metadata_binding_prepare_v1(text,text,text,jsonb,jsonb,text,text,jsonb,text[],integer,integer,integer)','a1480b0b0ba488509655ac66188ce3e89d5eb9e39883afc20abc5015c77f8c17','3fe467184c077e1758c58161b6c2788af05fd2d55824451db914fcf87b700f8a',
            jsonb_build_array(jsonb_build_array($prior$binding_keys:=binding_keys||jsonb_build_object('',CASE WHEN root_account='' THEN 'write' ELSE 'share' END);$prior$,$next$binding_keys:=binding_keys||jsonb_build_object('','share');$next$,1),
                jsonb_build_array($prior$WHERE k<>'' AND NOT (policy_keys ? ('scope:'||k))$prior$,$next$WHERE NOT (policy_keys ? ('scope:'||k))$next$,1),
                jsonb_build_array($prior$'rows',(target->>'rows')::integer+(census->>'logical_rows')::integer,
        'reads',(target->>'reads')::integer+(census->>'logical_reads')::integer,$prior$,$next$'rows',1+(census->>'logical_rows')::integer,'reads',1+(census->>'logical_reads')::integer,$next$,1),
                jsonb_build_array($prior$    used_rows:=1+(target->>'rows')::integer;
    used_reads:=1+(target->>'reads')::integer;$prior$,$next$    used_rows:=2;
    used_reads:=2;$next$,1),
                jsonb_build_array($prior$OR (root_account<>'' AND NOT (p_policy_expected ? ('scope:'||root_account)))$prior$,$next$OR NOT (p_policy_expected ? ('scope:'||root_account))$next$,1),
                jsonb_build_array($prior$p_actor_type,p_actor_id,3,3);$prior$,$next$p_actor_type,p_actor_id,1,1);$next$,1),
                jsonb_build_array($prior$signed binding/decision/2$prior$,$next$signed resource/decision/2$next$,1),
                jsonb_build_array($prior$p_rows NOT BETWEEN 4 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 6 AND 4096$prior$,$next$p_rows NOT BETWEEN 2 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 4 AND 4096$next$,1))),
        ('_authority_metadata_binding_target_hold_v1(text,text,integer,integer,integer)','6e58b30823155c7d0cdf5e2eedb7464245a65cca8aa19e959dff04331db4f02f','4eeac424b7a8640fa1c917ff350ba17b8948a016da5414732845fcecac4b5bfe',
            jsonb_build_array(jsonb_build_array($prior$    target_scope:=kaname._authority_binding_native_scope_v1(physical->2);
    IF target_scope IS DISTINCT FROM target->'native_scope'
        OR coalesce(target_scope->>'account_id','') IS DISTINCT FROM v_account THEN
        RAISE EXCEPTION 'binding native scope changed during replay' USING ERRCODE='40001';
    END IF;
    RETURN jsonb_build_object('root_coordinate',target->'root_coordinate','root_account',v_account,
        'root_state',physical,'update_question',question,'rows',3,'reads',3,'lock_keys',key_count);$prior$,$next$    RETURN jsonb_build_object('root_coordinate',target->'root_coordinate','root_account',v_account,
        'root_state',physical,'update_question',question,'rows',1,'reads',1,'lock_keys',key_count);$next$,1),
                jsonb_build_array($prior$g.id=v_binding FOR UPDATE$prior$,$next$g.id=v_binding AND g.resource_type='account' AND g.resource_id=v_account FOR UPDATE$next$,1),
                jsonb_build_array($prior$p_rows NOT BETWEEN 3 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 3 AND 4096$prior$,$next$p_rows NOT BETWEEN 1 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 1 AND 4096$next$,1),
                jsonb_build_array($prior$        OR plan#>>ARRAY['binding_epochs',''] IS DISTINCT FROM (CASE WHEN v_account='' THEN 'write' ELSE 'share' END)
        OR (v_account<>'' AND coalesce(plan#>>ARRAY['policy_epochs','scope:'||v_account],'') NOT IN ('share','write'))$prior$,$next$        OR plan#>>ARRAY['binding_epochs',''] IS DISTINCT FROM 'share'
        OR coalesce(plan#>>ARRAY['policy_epochs','scope:'||v_account],'') NOT IN ('share','write')$next$,1),
                jsonb_build_array($prior$        OR jsonb_typeof(target->'native_scope') IS DISTINCT FROM 'object'
$prior$,$next$        OR target->>'root_account' IS DISTINCT FROM v_account
$next$,1),
                jsonb_build_array($prior$OR v_account IS NULL OR (v_account<>'' AND v_account COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$')$prior$,$next$OR coalesce(v_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$next$,1),
                jsonb_build_array($prior$    v_account:=target->>'root_account';$prior$,$next$    v_account:=target#>>'{root_state,2,resource_id}';$next$,1),
                jsonb_build_array($prior$    v_account text;
    target_scope jsonb;$prior$,$next$    v_account text;$next$,1))),
        ('_authority_metadata_binding_target_v1(text,text,text,jsonb,text,text,integer,integer)','4d1d4d81056cde69553d7e9d30f5ab4b65b78506b3b30443d109dce2b451dbd9','5e1e2cd7667c433e90b436f3b654af78cbb7617d85c2eddb45b5f10eadedc60c',
            jsonb_build_array(jsonb_build_array($prior$    target_scope:=kaname._authority_binding_native_scope_v1(physical->2);
    RETURN jsonb_build_object('root_coordinate',jsonb_build_array('iam.accessBinding',p_id),
        'root_account',coalesce(target_scope->>'account_id',''),'native_scope',target_scope,
        'root_state',physical,'rows',3,'reads',3,
$prior$,$next$    v_account:=physical#>>'{2,resource_id}';
    IF coalesce(v_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'
        OR physical#>>'{2,resource_type}' IS DISTINCT FROM 'account'
        OR physical#>>'{2,scope}' IS DISTINCT FROM '2'
        OR physical#>'{2,is_system}' IS DISTINCT FROM 'false'::jsonb
        OR coalesce(physical#>>'{2,delegation_id}','')<>''
        OR proof->>'mode' IS DISTINCT FROM 'global' THEN
        RAISE EXCEPTION 'binding metadata outside signed account scope' USING ERRCODE='42501';
    END IF;
    RETURN jsonb_build_object('root_coordinate',jsonb_build_array('iam.accessBinding',p_id),
        'root_account',v_account,'root_state',physical,'rows',1,'reads',1,
$next$,1),
                jsonb_build_array($prior$-- Вид 30 даёт снимок ONLY access_bindings$prior$,$next$-- Вид 30 даёт снимок ONLY groups$next$,1),
                jsonb_build_array($prior$p_rows NOT BETWEEN 3 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 3 AND 4096$prior$,$next$p_rows NOT BETWEEN 1 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 1 AND 4096$next$,1),
                jsonb_build_array($prior$    target_scope jsonb;$prior$,$next$    v_account text;$next$,1)))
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
$binding_nested_update$;
-- +goose StatementEnd
