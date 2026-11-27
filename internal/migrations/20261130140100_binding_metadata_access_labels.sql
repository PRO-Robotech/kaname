-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Signed ordinary account Binding.Update with exact Apply and atomic revocation.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- Derive the binding retention stages from pinned native metadata stages.
-- They use a distinct owner TEMP packet and accept only a FULL binding decision.
-- +goose StatementBegin
DO $specialize$
DECLARE item record; change jsonb; original text; body text; needle text;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('_authority_metadata_access_label_early_source_v1(integer,text,text,integer,integer)','_authority_metadata_binding_early_source_v1(integer,text,text,integer,integer)','31108b790d06a20aa54a2f5685ffe48feb83b99bc74506588c22a759c3aedb9b','556f1b0d73ff24437493ff7809f5fe253d25155e90ecac5368b44eb02a746b74',$declaration$CREATE FUNCTION kaname._authority_metadata_binding_early_source_v1(
 p_kind integer,p_type text,p_id text,p_rows integer,p_reads integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $declaration$,
            jsonb_build_array(jsonb_build_array($prior$'groups'$prior$,$next$'access_bindings'$next$,1),
                jsonb_build_array($prior$'iam.group'$prior$,$next$'iam.accessBinding'$next$,1),
                jsonb_build_array($prior$ proof:=kaname.authority_protocol_attestation();
 IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'resource'
 OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
$prior$,$next$ proof:=kaname.authority_protocol_attestation();
 IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'mode' IS DISTINCT FROM 'global'
 OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
$next$,1),
                jsonb_build_array($prior$   WHEN 'iam.role' THEN table_name:='roles';
   WHEN 'iam.accessBinding' THEN table_name:='access_bindings';
   WHEN 'iam.serviceAccount' THEN table_name:='service_accounts';
$prior$,$next$   WHEN 'iam.role' THEN table_name:='roles';
   WHEN 'iam.group' THEN table_name:='groups';
   WHEN 'iam.serviceAccount' THEN table_name:='service_accounts';
$next$,1))),
        ('_authority_metadata_access_label_held_source_v1(integer,text,text,integer,integer)','_authority_metadata_binding_held_source_v1(integer,text,text,integer,integer)','908f2c2415c24df236d93178082b33a7c89648a4997fac0b89f958b44ce826bc','dc2c13d2bd01282453fe004ccb5fbd130f824da0561e6c058ebf3b5ef98282c7',$declaration$CREATE FUNCTION kaname._authority_metadata_binding_held_source_v1(
 p_kind integer,p_type text,p_id text,p_rows integer,p_reads integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $declaration$,
            jsonb_build_array(jsonb_build_array($prior$'groups'$prior$,$next$'access_bindings'$next$,1),
                jsonb_build_array($prior$'iam.group'$prior$,$next$'iam.accessBinding'$next$,1),
                jsonb_build_array($prior$ proof:=kaname.authority_protocol_attestation();
 IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'resource'
 OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
$prior$,$next$ proof:=kaname.authority_protocol_attestation();
 IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'mode' IS DISTINCT FROM 'global'
 OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
$next$,1),
                jsonb_build_array($prior$   WHEN 'iam.role' THEN table_name:='roles';
   WHEN 'iam.accessBinding' THEN table_name:='access_bindings';
   WHEN 'iam.serviceAccount' THEN table_name:='service_accounts';
$prior$,$next$   WHEN 'iam.role' THEN table_name:='roles';
   WHEN 'iam.group' THEN table_name:='groups';
   WHEN 'iam.serviceAccount' THEN table_name:='service_accounts';
$next$,1))),
        ('_authority_metadata_access_label_discovery_fence_v1(jsonb)','_authority_metadata_binding_discovery_fence_v1(jsonb)','edb8b5bcfe4e7b0ca20b74a7226b4f8c2f1a7c344b5eb710d7ed95def017add2','7570cc693dcbcfac4860bf784ca63a299507fb1546200d86f543028b452a26e2',$declaration$CREATE FUNCTION kaname._authority_metadata_binding_discovery_fence_v1(p_closure jsonb)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $declaration$,
            jsonb_build_array(jsonb_build_array($prior$ proof:=kaname.authority_protocol_attestation();
 IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'resource'
  OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
$prior$,$next$ proof:=kaname.authority_protocol_attestation();
 IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'mode' IS DISTINCT FROM 'global'
  OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
$next$,1))),
        ('_authority_metadata_access_label_source_locks_v1(jsonb,jsonb,jsonb,integer,boolean)','_authority_metadata_binding_source_locks_v1(jsonb,jsonb,jsonb,integer,boolean)','b53eba92033fe1c3f1ff5f2d122d1eca9c63cb1cc17d739b65d29fa9ccc1fa1d','4035c4e32fba7537a93b9048b181f8a755bccf4442af36fbd3a237431c70d932',$declaration$CREATE FUNCTION kaname._authority_metadata_binding_source_locks_v1(
 p_sources jsonb,p_policy jsonb,p_binding jsonb,p_budget integer,p_check boolean
) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $declaration$,
            jsonb_build_array(jsonb_build_array($prior$ proof:=kaname.authority_protocol_attestation();
 IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'resource'
  OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
$prior$,$next$ proof:=kaname.authority_protocol_attestation();
 IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'mode' IS DISTINCT FROM 'global'
  OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
$next$,1))),
        ('_authority_metadata_access_label_stash_v1(jsonb)','_authority_metadata_binding_stash_v1(jsonb)','cda82ea89f04138b43d02b4082d1f44493a330f8807178eb1a5d07faa5cc16b9','4f3ed4bad536418b5f04ec2274b755a53137666c45ab34f7a11c90686e432511',$declaration$CREATE FUNCTION kaname._authority_metadata_binding_stash_v1(p_prepared jsonb)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $declaration$,
            jsonb_build_array(jsonb_build_array($prior$kaname_authority_metadata_discovery$prior$,$next$kaname_authority_binding_metadata_discovery$next$,6),
                jsonb_build_array($prior$ proof:=kaname.authority_protocol_attestation();
 IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'resource'
  OR proof->>'consumer_abi' IS DISTINCT FROM '2'
$prior$,$next$ proof:=kaname.authority_protocol_attestation();
 IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'mode' IS DISTINCT FROM 'global'
  OR proof->>'consumer_abi' IS DISTINCT FROM '2'
$next$,1))),
        ('_authority_metadata_access_label_stashed_v1()','_authority_metadata_binding_stashed_v1()','e50563c6d0bbc131d46e811c594a5fe8aabd8f8094522ed8fb82222cc449ec2e','e3e955bbd09d55c48c0d808309f83f8c10c11ae9d2b921c140c13de04e72aff7',$declaration$CREATE FUNCTION kaname._authority_metadata_binding_stashed_v1()
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $declaration$,
            jsonb_build_array(jsonb_build_array($prior$kaname_authority_metadata_discovery$prior$,$next$kaname_authority_binding_metadata_discovery$next$,2),
                jsonb_build_array($prior$ proof:=kaname.authority_protocol_attestation();
 IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'resource'
  OR proof->>'consumer_abi' IS DISTINCT FROM '2'
$prior$,$next$ proof:=kaname.authority_protocol_attestation();
 IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'mode' IS DISTINCT FROM 'global'
  OR proof->>'consumer_abi' IS DISTINCT FROM '2'
$next$,1))),
        ('_authority_metadata_access_label_carry_v1(text,text,jsonb,integer,integer)','_authority_metadata_binding_carry_v1(text,text,jsonb,integer,integer)','1ad72a671f2522c1b9e3d59c24c06d9e3f281ba57ff6973f1250e2f5a7f3b5e8','02b3ac5f04869ec9c362c6846de9b2203622de4dbc1bcb50dbe235edf7e92979',$declaration$CREATE FUNCTION kaname._authority_metadata_binding_carry_v1(
 p_root_type text,p_root_id text,p_old_labels jsonb,p_rows integer,p_reads integer
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $declaration$,
            jsonb_build_array(jsonb_build_array($prior$'iam_group'$prior$,$next$'iam_access_binding'$next$,1),
                jsonb_build_array($prior$kaname.groups$prior$,$next$kaname.access_bindings$next$,1),
                jsonb_build_array($prior$'groups'$prior$,$next$'access_bindings'$next$,1),
                jsonb_build_array($prior$'iam.group'$prior$,$next$'iam.accessBinding'$next$,5),
                jsonb_build_array($prior$^grp$prior$,$next$^acb$next$,1),
                jsonb_build_array($prior$RAISE EXCEPTION 'group $prior$,$next$RAISE EXCEPTION 'binding $next$,3),
                jsonb_build_array($prior$_authority_metadata_access_label_stashed_v1($prior$,$next$_authority_metadata_binding_stashed_v1($next$,2),
                jsonb_build_array($prior$DECLARE previous_generation uuid;previous_labels jsonb;facts jsonb;n integer;
 prepared jsonb;retained jsonb;catalog_row jsonb;physical jsonb;actual_row jsonb;actual_xmin text;actual_ctid text;
 base_rows integer:=1;base_reads integer:=1;
$prior$,$next$DECLARE previous_generation uuid;previous_labels jsonb;facts jsonb;n integer;
 prepared jsonb;retained jsonb;physical jsonb;actual_row jsonb;actual_xmin text;actual_ctid text;
 base_rows integer:=1;base_reads integer:=1;
$next$,1),
                jsonb_build_array($prior$ PERFORM kaname.authority_protocol_require_owner();
 IF (p_root_type IS DISTINCT FROM 'iam.accessBinding' AND kaname._authority_access_label_dirty_root_type_valid_v1(p_root_type) IS DISTINCT FROM true)
  OR coalesce(p_root_id,'')=''
$prior$,$next$ PERFORM kaname.authority_protocol_require_owner();
 IF p_root_type IS DISTINCT FROM 'iam.accessBinding'
  OR coalesce(p_root_id,'')=''
$next$,1),
                jsonb_build_array($prior$  RAISE EXCEPTION 'invalid access label freshness carry' USING ERRCODE='42501';END IF;
 IF p_root_type='iam.accessBinding' THEN
  -- Резервируем чтения stash, физического OLD и строки поколения до блокировок.
  base_rows:=3;base_reads:=3;
  IF p_rows<base_rows OR p_reads<base_reads THEN
   RAISE EXCEPTION 'binding access label freshness carry budget exhausted' USING ERRCODE='54000';END IF;
  prepared:=kaname._authority_metadata_binding_stashed_v1();
  retained:=prepared->'retention';
  physical:=retained->'root_physical';
  IF p_root_id COLLATE "C" !~ '^acb[a-zA-Z0-9_-]{1,61}$'
   OR prepared#>'{root,root_coordinate}' IS DISTINCT FROM jsonb_build_array('iam.accessBinding',p_root_id)
   OR retained->>'root_type' IS DISTINCT FROM 'iam.accessBinding' OR retained->>'root_id' IS DISTINCT FROM p_root_id
   OR retained->>'root_model' IS DISTINCT FROM 'iam_access_binding' OR retained->'root_source_kind' IS DISTINCT FROM '30'::jsonb
   OR retained#>>'{old_row,id}' IS DISTINCT FROM p_root_id
   OR coalesce(retained#>>'{old_row,account_id}','') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'
   OR retained#>>'{old_row,account_id}' IS DISTINCT FROM prepared#>>'{root,root_account}'
   OR retained#>'{old_row,access_labels}' IS DISTINCT FROM p_old_labels
   OR retained->'old_row' IS DISTINCT FROM prepared#>'{root,root_state,2}'
   OR retained#>ARRAY['source_index',jsonb_build_array(30,'iam.accessBinding',p_root_id,'')::text,'states','0']
      IS DISTINCT FROM prepared#>'{root,root_state}'
   OR physical IS DISTINCT FROM jsonb_build_object('table','access_bindings','id',p_root_id,
      'xmin',prepared#>>'{root,root_state,0}','ctid',prepared#>>'{root,root_state,1}') THEN
   RAISE EXCEPTION 'binding access label freshness root is not held' USING ERRCODE='42501';END IF;
  SELECT to_jsonb(g),g.xmin::text,g.ctid::text INTO actual_row,actual_xmin,actual_ctid
  FROM ONLY kaname.access_bindings g WHERE g.id=p_root_id;
  IF NOT FOUND OR actual_row IS DISTINCT FROM retained->'old_row'
   OR actual_xmin IS DISTINCT FROM physical->>'xmin' OR actual_ctid IS DISTINCT FROM physical->>'ctid' THEN
   RAISE EXCEPTION 'binding access label freshness root changed during carry' USING ERRCODE='40001';END IF;
 ELSIF p_root_type NOT IN ('iam.account','iam.project','iam.serviceAccount') THEN
  -- Внешний корень и привязка уже удержаны. Дополнительные подтверждения
  -- учитываем до чтения, включая возможное отсутствие поколения.
  base_rows:=4;base_reads:=4;
  IF p_rows<base_rows OR p_reads<base_reads THEN
   RAISE EXCEPTION 'external access label freshness carry budget exhausted' USING ERRCODE='54000';END IF;
  prepared:=kaname._authority_metadata_binding_stashed_v1();
  retained:=prepared->'retention';
  catalog_row:=prepared#>'{root,census,root_scope_states,catalog,2}';
  physical:=retained->'root_physical';
  IF prepared#>'{root,root_coordinate}' IS DISTINCT FROM jsonb_build_array(p_root_type,p_root_id)
   OR retained->>'root_source_kind' IS DISTINCT FROM '2'
   OR retained->>'root_model' IS DISTINCT FROM catalog_row->>'object_type'
   OR retained->>'root_type' IS DISTINCT FROM p_root_type OR retained->>'root_id' IS DISTINCT FROM p_root_id
   OR retained#>>'{old_row,object_type}' IS DISTINCT FROM p_root_type
   OR retained#>>'{old_row,object_id}' IS DISTINCT FROM p_root_id
   OR retained#>'{old_row,access_labels}' IS DISTINCT FROM p_old_labels
   OR NOT coalesce((retained->'source_index') ? jsonb_build_array(2,p_root_type,p_root_id,'')::text,false)
   OR NOT coalesce((retained->'source_index') ? jsonb_build_array(5,catalog_row->>'object_type',p_root_id,'')::text,false)
   OR catalog_row->>'dotted' IS DISTINCT FROM p_root_type OR catalog_row->>'live' IS DISTINCT FROM 'true'
   OR coalesce(catalog_row->>'module','') IN ('','iam')
   OR coalesce(catalog_row->>'object_type','') !~ '^[a-z][a-z0-9_]*$'
   OR physical->>'table' IS DISTINCT FROM 'resource_mirror'
   OR physical->>'object_type' IS DISTINCT FROM p_root_type OR physical->>'id' IS DISTINCT FROM p_root_id THEN
   RAISE EXCEPTION 'external access label freshness root is not held' USING ERRCODE='42501';END IF;
  PERFORM kaname._authority_metadata_registration_binding_check_v1(catalog_row->>'object_type',p_root_id);
  SELECT to_jsonb(m),m.xmin::text,m.ctid::text INTO actual_row,actual_xmin,actual_ctid
  FROM ONLY kaname.resource_mirror m WHERE m.object_type=p_root_type AND m.object_id=p_root_id;
  IF NOT FOUND OR actual_row IS DISTINCT FROM retained->'old_row'
   OR actual_xmin IS DISTINCT FROM physical->>'xmin' OR actual_ctid IS DISTINCT FROM physical->>'ctid' THEN
   RAISE EXCEPTION 'external access label freshness root changed during carry' USING ERRCODE='40001';END IF;
 END IF;
 -- Сначала удерживается строка ресурса. Подготавливаем запись в обе
$prior$,$next$  RAISE EXCEPTION 'invalid access label freshness carry' USING ERRCODE='42501';END IF;
 -- Резервируем чтения stash, физического OLD и строки поколения до блокировок.
 base_rows:=3;base_reads:=3;
 IF p_rows<base_rows OR p_reads<base_reads THEN
  RAISE EXCEPTION 'binding access label freshness carry budget exhausted' USING ERRCODE='54000';END IF;
 prepared:=kaname._authority_metadata_binding_stashed_v1();
 retained:=prepared->'retention';
 physical:=retained->'root_physical';
 IF p_root_id COLLATE "C" !~ '^acb[a-zA-Z0-9_-]{1,61}$'
  OR prepared#>'{root,root_coordinate}' IS DISTINCT FROM jsonb_build_array('iam.accessBinding',p_root_id)
  OR retained->>'root_type' IS DISTINCT FROM 'iam.accessBinding' OR retained->>'root_id' IS DISTINCT FROM p_root_id
  OR retained->>'root_model' IS DISTINCT FROM 'iam_access_binding' OR retained->'root_source_kind' IS DISTINCT FROM '30'::jsonb
  OR retained#>>'{old_row,id}' IS DISTINCT FROM p_root_id
  OR coalesce(retained#>>'{old_row,resource_id}','') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'
  OR retained#>>'{old_row,resource_id}' IS DISTINCT FROM prepared#>>'{root,root_account}'
  OR retained#>'{old_row,access_labels}' IS DISTINCT FROM p_old_labels
  OR retained->'old_row' IS DISTINCT FROM prepared#>'{root,root_state,2}'
  OR retained#>ARRAY['source_index',jsonb_build_array(30,'iam.accessBinding',p_root_id,'')::text,'states','0']
     IS DISTINCT FROM prepared#>'{root,root_state}'
  OR physical IS DISTINCT FROM jsonb_build_object('table','access_bindings','id',p_root_id,
     'xmin',prepared#>>'{root,root_state,0}','ctid',prepared#>>'{root,root_state,1}') THEN
  RAISE EXCEPTION 'binding access label freshness root is not held' USING ERRCODE='42501';END IF;
 SELECT to_jsonb(g),g.xmin::text,g.ctid::text INTO actual_row,actual_xmin,actual_ctid
 FROM ONLY kaname.access_bindings g WHERE g.id=p_root_id;
 IF NOT FOUND OR actual_row IS DISTINCT FROM retained->'old_row'
  OR actual_xmin IS DISTINCT FROM physical->>'xmin' OR actual_ctid IS DISTINCT FROM physical->>'ctid' THEN
  RAISE EXCEPTION 'binding access label freshness root changed during carry' USING ERRCODE='40001';END IF;
 -- Сначала удерживается строка ресурса. Подготавливаем запись в обе
$next$,1))),
        ('_authority_metadata_access_label_early_frontier_v1(text,text,integer,integer)','_authority_metadata_binding_early_frontier_v1(text,text,integer,integer)','9b5b80bf056943d737a373f112351d0ca4583ac3a27f95bbbf22672acb5f1fea','59d32d1aed07ad8e12310b1271f6c4760b5a275a7b8adb13c7d0ff63c3b3b489',$declaration$CREATE FUNCTION kaname._authority_metadata_binding_early_frontier_v1(
 p_model text,p_id text,p_rows integer,p_reads integer
) RETURNS TABLE(frontier jsonb,source_index jsonb,cluster_states jsonb,
 logical_rows integer,logical_reads integer)
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $declaration$,
            jsonb_build_array(jsonb_build_array($prior$'iam_group'$prior$,$next$'iam_access_binding'$next$,2),
                jsonb_build_array($prior$'iam.group'$prior$,$next$'iam.accessBinding'$next$,1),
                jsonb_build_array($prior$_authority_metadata_access_label_early_source_v1($prior$,$next$_authority_metadata_binding_early_source_v1($next$,5),
                jsonb_build_array($prior$   END LOOP;
  WHEN 'iam_access_binding','iam_service_account','iam_role','iam_access_binding' THEN
   table_type:=CASE p_model WHEN 'iam_access_binding' THEN 'iam.accessBinding' WHEN 'iam_service_account' THEN 'iam.serviceAccount'
    WHEN 'iam_role' THEN 'iam.role' ELSE 'iam.accessBinding' END;
$prior$,$next$   END LOOP;
  WHEN 'iam_group','iam_service_account','iam_role','iam_access_binding' THEN
   table_type:=CASE p_model WHEN 'iam_group' THEN 'iam.group' WHEN 'iam_service_account' THEN 'iam.serviceAccount'
    WHEN 'iam_role' THEN 'iam.role' ELSE 'iam.accessBinding' END;
$next$,1))),
        ('_authority_metadata_access_label_early_walk_v1(jsonb,text,text,integer,integer,integer)','_authority_metadata_binding_early_walk_v1(jsonb,text,text,integer,integer,integer)','a0b704f14d050e84c4c712a6fa9d6d1c4b152434ceba409f721d6544a0f887b4','6de640e8b5938c7c878c22b424807b94ead434216c56bb70d506af24b865b5b7',$declaration$CREATE FUNCTION kaname._authority_metadata_binding_early_walk_v1(
 p_seeds jsonb,p_root_model text,p_root_id text,p_rows integer,p_reads integer,p_work integer
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $declaration$,
            jsonb_build_array(jsonb_build_array($prior$_authority_metadata_access_label_early_frontier_v1($prior$,$next$_authority_metadata_binding_early_frontier_v1($next$,1))),
        ('_authority_metadata_access_label_held_frontier_v1(text,text,integer,integer)','_authority_metadata_binding_held_frontier_v1(text,text,integer,integer)','d17ebe86f78aa5e540792689502b52325fb04796e4649c62982fd88a6c428ea0','3577e68ec594ac65dc974c5d265fb20d40470befb4fb4521848f54d44e04f9dd',$declaration$CREATE FUNCTION kaname._authority_metadata_binding_held_frontier_v1(
 p_model text,p_id text,p_rows integer,p_reads integer
) RETURNS TABLE(frontier jsonb,source_index jsonb,cluster_states jsonb,
 logical_rows integer,logical_reads integer,held_rows jsonb)
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $declaration$,
            jsonb_build_array(jsonb_build_array($prior$'iam_group'$prior$,$next$'iam_access_binding'$next$,2),
                jsonb_build_array($prior$'iam.group'$prior$,$next$'iam.accessBinding'$next$,1),
                jsonb_build_array($prior$_authority_metadata_access_label_held_source_v1($prior$,$next$_authority_metadata_binding_held_source_v1($next$,5),
                jsonb_build_array($prior$   END LOOP;
  WHEN 'iam_access_binding','iam_service_account','iam_role','iam_access_binding' THEN
   table_type:=CASE p_model WHEN 'iam_access_binding' THEN 'iam.accessBinding' WHEN 'iam_service_account' THEN 'iam.serviceAccount'
    WHEN 'iam_role' THEN 'iam.role' ELSE 'iam.accessBinding' END;
$prior$,$next$   END LOOP;
  WHEN 'iam_group','iam_service_account','iam_role','iam_access_binding' THEN
   table_type:=CASE p_model WHEN 'iam_group' THEN 'iam.group' WHEN 'iam_service_account' THEN 'iam.serviceAccount'
    WHEN 'iam_role' THEN 'iam.role' ELSE 'iam.accessBinding' END;
$next$,1))),
        ('_authority_metadata_group_target_v1(text,text,text,jsonb,text,text,integer,integer)','_authority_metadata_binding_target_v1(text,text,text,jsonb,text,text,integer,integer)','0977408d91c4e84a00223197aa684bdf79234ae57a2a080c65949946037479df','5e1e2cd7667c433e90b436f3b654af78cbb7617d85c2eddb45b5f10eadedc60c',$declaration$CREATE FUNCTION kaname._authority_metadata_binding_target_v1(
    p_id text, p_xmin text, p_ctid text, p_old jsonb, p_actor_type text, p_actor_id text,
    p_rows integer, p_reads integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $declaration$,jsonb_build_array(jsonb_build_array($group_source$OR kaname._authority_group_metadata_profile_v1(proof,p_id,p_actor_type,p_actor_id) IS DISTINCT FROM true$group_source$,$binding_source$OR proof->>'purpose' IS DISTINCT FROM 'decision'
        OR proof->>'writer_contract' IS DISTINCT FROM '2'$binding_source$,1),jsonb_build_array($prior$'iam_group'$prior$,$next$'iam_access_binding'$next$,1),jsonb_build_array($prior$'iam.group'$prior$,$next$'iam.accessBinding'$next$,2),jsonb_build_array($prior$^grp$prior$,$next$^acb$next$,1),jsonb_build_array($prior$RAISE EXCEPTION 'group $prior$,$next$RAISE EXCEPTION 'binding $next$,3),jsonb_build_array($prior$_authority_metadata_access_label_early_source_v1($prior$,$next$_authority_metadata_binding_early_source_v1($next$,1),jsonb_build_array($prior$    proof:=kaname.authority_protocol_attestation();
    IF proof->>'kind' IS DISTINCT FROM 'resource'
        OR proof->>'purpose' IS DISTINCT FROM 'decision'
$prior$,$next$    proof:=kaname.authority_protocol_attestation();
    IF proof->>'kind' IS DISTINCT FROM 'binding'
        OR proof->>'purpose' IS DISTINCT FROM 'decision'
$next$,1),jsonb_build_array($prior$        OR p_actor_id ~ '[:#*[:space:][:cntrl:]]' THEN
        RAISE EXCEPTION 'invalid group metadata discovery' USING ERRCODE='42501';
    END IF;
$prior$,$next$        OR p_actor_id ~ '[:#*[:space:][:cntrl:]]' THEN
        RAISE EXCEPTION 'invalid binding metadata discovery' USING ERRCODE='42501';
    END IF;
$next$,1),jsonb_build_array($prior$    END IF;
    v_account:=physical#>>'{2,account_id}';
    IF coalesce(v_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'
        OR coalesce(proof->>'mode','') NOT IN ('accounts','global')
        OR (proof->>'mode'='accounts' AND (proof->'accounts' ? v_account) IS DISTINCT FROM true) THEN
        RAISE EXCEPTION 'binding metadata outside signed account scope' USING ERRCODE='42501';
$prior$,$next$    END IF;
    v_account:=physical#>>'{2,resource_id}';
    IF coalesce(v_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'
        OR physical#>>'{2,resource_type}' IS DISTINCT FROM 'account'
        OR physical#>>'{2,scope}' IS DISTINCT FROM '2'
        OR physical#>'{2,is_system}' IS DISTINCT FROM 'false'::jsonb
        OR coalesce(physical#>>'{2,delegation_id}','')<>''
        OR proof->>'mode' IS DISTINCT FROM 'global' THEN
        RAISE EXCEPTION 'binding metadata outside signed account scope' USING ERRCODE='42501';
$next$,1))),
        ('_authority_metadata_group_target_hold_v1(text,text,integer,integer,integer)','_authority_metadata_binding_target_hold_v1(text,text,integer,integer,integer)','3a7c3ec73ffddeec6d3fb9a589d7115f9cc318aa3de33139b35fc2513ab1079c','4eeac424b7a8640fa1c917ff350ba17b8948a016da5414732845fcecac4b5bfe',$declaration$CREATE FUNCTION kaname._authority_metadata_binding_target_hold_v1(
    p_actor_type text,p_actor_id text,p_key_budget integer,p_rows integer,p_reads integer
)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $declaration$,
            jsonb_build_array(
                jsonb_build_array($binding_group_profile$    IF proof->>'writer_contract'='2' THEN
        FOREACH column_name IN ARRAY ARRAY['name','description','labels','access_labels'] LOOP
            IF has_column_privilege(invoker,'kaname.groups',column_name,'UPDATE') IS DISTINCT FROM true THEN
                RAISE EXCEPTION 'group metadata write privilege missing' USING ERRCODE='42501';
            END IF;
        END LOOP;
    END IF;$binding_group_profile$,$binding_group_profile$    FOREACH column_name IN ARRAY ARRAY['name','description','labels','access_labels'] LOOP
        IF has_column_privilege(invoker,'kaname.groups',column_name,'UPDATE') IS DISTINCT FROM true THEN
            RAISE EXCEPTION 'group metadata write privilege missing' USING ERRCODE='42501';
        END IF;
    END LOOP;$binding_group_profile$,1),
                jsonb_build_array($binding_group_profile$kaname._authority_group_metadata_profile_v1(proof,v_group,p_actor_type,p_actor_id) IS DISTINCT FROM true$binding_group_profile$,$binding_group_profile$proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision'$binding_group_profile$,1),jsonb_build_array($prior$'iam_group'$prior$,$next$'iam_access_binding'$next$,1),
                jsonb_build_array($prior$kaname.groups$prior$,$next$kaname.access_bindings$next$,5),
                jsonb_build_array($prior$'iam.group'$prior$,$next$'iam.accessBinding'$next$,1),
                jsonb_build_array($prior$v_group$prior$,$next$v_binding$next$,8),
                jsonb_build_array($prior$^grp$prior$,$next$^acb$next$,1),
                jsonb_build_array($prior$RAISE EXCEPTION 'group $prior$,$next$RAISE EXCEPTION 'binding $next$,6),
                jsonb_build_array($prior$_authority_metadata_access_label_source_locks_v1($prior$,$next$_authority_metadata_binding_source_locks_v1($next$,1),
                jsonb_build_array($prior$_authority_metadata_access_label_stashed_v1($prior$,$next$_authority_metadata_binding_stashed_v1($next$,1),
                jsonb_build_array($prior$    v_binding:=target#>>'{root_coordinate,1}';
    v_account:=target#>>'{root_state,2,account_id}';
    question:=jsonb_build_object('subject',p_actor_type||':'||p_actor_id,
$prior$,$next$    v_binding:=target#>>'{root_coordinate,1}';
    v_account:=target#>>'{root_state,2,resource_id}';
    question:=jsonb_build_object('subject',p_actor_type||':'||p_actor_id,
$next$,1),
                jsonb_build_array($prior$        OR (proof->>'mode'='accounts'
            AND plan#>>ARRAY['policy_epochs','group:'||v_binding] IS DISTINCT FROM 'write') THEN
        RAISE EXCEPTION 'binding metadata held plan differs' USING ERRCODE='42501';
$prior$,$next$        OR (proof->>'mode'='accounts'
            AND plan#>>ARRAY['policy_epochs','binding:'||v_binding] IS DISTINCT FROM 'write') THEN
        RAISE EXCEPTION 'binding metadata held plan differs' USING ERRCODE='42501';
$next$,1),
                jsonb_build_array($prior$    END IF;
    FOREACH column_name IN ARRAY ARRAY['name','description','labels','access_labels'] LOOP
        IF has_column_privilege(invoker,'kaname.access_bindings',column_name,'UPDATE') IS DISTINCT FROM true THEN
$prior$,$next$    END IF;
    FOREACH column_name IN ARRAY ARRAY['deletion_protection','labels'] LOOP
        IF has_column_privilege(invoker,'kaname.access_bindings',column_name,'UPDATE') IS DISTINCT FROM true THEN
$next$,1),
                jsonb_build_array($prior$    SELECT jsonb_build_array(g.xmin::text,g.ctid::text,to_jsonb(g)) INTO physical
    FROM ONLY kaname.access_bindings g WHERE g.id=v_binding AND g.account_id=v_account FOR UPDATE OF g NOWAIT;
    IF physical IS NULL OR physical IS DISTINCT FROM target->'root_state' THEN
$prior$,$next$    SELECT jsonb_build_array(g.xmin::text,g.ctid::text,to_jsonb(g)) INTO physical
    FROM ONLY kaname.access_bindings g WHERE g.id=v_binding AND g.resource_type='account' AND g.resource_id=v_account FOR UPDATE OF g NOWAIT;
    IF physical IS NULL OR physical IS DISTINCT FROM target->'root_state' THEN
$next$,1))),
        ('_authority_metadata_group_prepare_v1(text,text,text,jsonb,jsonb,text,text,jsonb,text[],integer,integer,integer)','_authority_metadata_binding_prepare_v1(text,text,text,jsonb,jsonb,text,text,jsonb,text[],integer,integer,integer)','49f8c57372ed755e5b14a81d557f002e50e2dff0c837cf7ed19f7626db90e665','3fe467184c077e1758c58161b6c2788af05fd2d55824451db914fcf87b700f8a',$declaration$CREATE FUNCTION kaname._authority_metadata_binding_prepare_v1(
    p_id text,p_xmin text,p_ctid text,p_old jsonb,p_patch jsonb,p_actor_type text,p_actor_id text,
    p_policy_expected jsonb,p_policy_writes text[],p_rows integer,p_reads integer,p_work integer
) RETURNS TABLE(used_rows integer,used_reads integer,used_work integer)
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $declaration$,
            jsonb_build_array(jsonb_build_array($prior$_authority_metadata_group_$prior$,$next$_authority_metadata_binding_$next$,3),
                jsonb_build_array($prior$'iam_group'$prior$,$next$'iam_access_binding'$next$,3),
                jsonb_build_array($prior$'iam.group'$prior$,$next$'iam.accessBinding'$next$,2),
                jsonb_build_array($prior$RAISE EXCEPTION 'group $prior$,$next$RAISE EXCEPTION 'binding $next$,12),
                jsonb_build_array($prior$_authority_metadata_access_label_discovery_fence_v1($prior$,$next$_authority_metadata_binding_discovery_fence_v1($next$,1),
                jsonb_build_array($prior$_authority_metadata_access_label_source_locks_v1($prior$,$next$_authority_metadata_binding_source_locks_v1($next$,1),
                jsonb_build_array($prior$_authority_metadata_access_label_stash_v1($prior$,$next$_authority_metadata_binding_stash_v1($next$,1),
                jsonb_build_array($prior$    root_account:=target->>'root_account';
    write_key:='group:'||p_id;
    IF jsonb_typeof(p_policy_expected) IS DISTINCT FROM 'object' OR NOT (p_policy_expected ? '*')
$prior$,$next$    root_account:=target->>'root_account';
    IF jsonb_typeof(p_patch) IS DISTINCT FROM 'object'
        OR p_patch-ARRAY['deletion_protection','labels','access_labels']<>'{}'::jsonb
        OR (p_patch ? 'deletion_protection' AND jsonb_typeof(p_patch->'deletion_protection') IS DISTINCT FROM 'boolean')
        OR (p_patch ? 'labels' AND jsonb_typeof(p_patch->'labels') IS DISTINCT FROM 'object')
        OR kaname.access_labels_valid_v1(p_patch->'access_labels') IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding protected patch is not closed' USING ERRCODE='42501';
    END IF;
    target:=target||jsonb_build_object('patch',p_patch,'new_ordinary',coalesce(p_patch->'labels',p_old->'labels'));
    write_key:='binding:'||p_id;
    IF jsonb_typeof(p_policy_expected) IS DISTINCT FROM 'object' OR NOT (p_policy_expected ? '*')
$next$,1),
                jsonb_build_array($prior$    IF NOT EXISTS (SELECT FROM jsonb_array_elements(catalog#>'{Live,Resources}') r
        WHERE r->>'ObjectType'='iam_access_binding' AND r->>'Module'='iam' AND r->>'Resource'='group') THEN
        RAISE EXCEPTION 'binding metadata live catalog identity differs' USING ERRCODE='P1034';
$prior$,$next$    IF NOT EXISTS (SELECT FROM jsonb_array_elements(catalog#>'{Live,Resources}') r
        WHERE r->>'ObjectType'='iam_access_binding' AND r->>'Module'='iam' AND r->>'Resource'='accessBinding') THEN
        RAISE EXCEPTION 'binding metadata live catalog identity differs' USING ERRCODE='P1034';
$next$,1),
                jsonb_build_array($prior$    used_work:=2+policy_count;
    census:=kaname._authority_metadata_binding_census_v1('iam.accessBinding',target#>'{root_state,2}',p_new_access,
        p_rows-used_rows,p_reads-used_reads,p_work-used_work);
$prior$,$next$    used_work:=2+policy_count;
    census:=kaname._authority_metadata_binding_census_v1('iam.accessBinding',target#>'{root_state,2}',p_patch->'access_labels',target->'new_ordinary',
        p_rows-used_rows,p_reads-used_reads,p_work-used_work);
$next$,1))),
        ('_authority_metadata_group_hold_and_replay_v1(jsonb,boolean,text,text,integer,integer,integer)','_authority_metadata_binding_hold_and_replay_v1(jsonb,boolean,text,text,integer,integer,integer)','e6f31b9536054b390c2b8bb4d4d8abc0b7bec54f2773799afbf121644e51f23d','b118bae47cfc9d0949814689abb002dcae762dc2fe6b4f152602a608466664a9',$declaration$CREATE FUNCTION kaname._authority_metadata_binding_hold_and_replay_v1(
    p_patch jsonb,p_rename boolean,p_actor_type text,p_actor_id text,p_rows integer,p_reads integer,p_work integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $declaration$,
            jsonb_build_array(jsonb_build_array($prior$_authority_metadata_group_$prior$,$next$_authority_metadata_binding_$next$,2),
                jsonb_build_array($prior$'groups'$prior$,$next$'access_bindings'$next$,1),
                jsonb_build_array($prior$RAISE EXCEPTION 'group $prior$,$next$RAISE EXCEPTION 'binding $next$,8),
                jsonb_build_array($prior$ARRAY['name','description','labels','access_labels']$prior$,$next$ARRAY['deletion_protection','labels','access_labels']$next$,1),
                jsonb_build_array($prior$_authority_metadata_access_label_stashed_v1($prior$,$next$_authority_metadata_binding_stashed_v1($next$,1),
                jsonb_build_array($prior$        OR p_patch-ARRAY['deletion_protection','labels','access_labels']<>'{}'::jsonb
        OR (p_patch ? 'name' AND jsonb_typeof(p_patch->'name') IS DISTINCT FROM 'string')
        OR (p_patch ? 'description' AND jsonb_typeof(p_patch->'description') IS DISTINCT FROM 'string')
        OR (p_patch ? 'labels' AND jsonb_typeof(p_patch->'labels') IS DISTINCT FROM 'object')
$prior$,$next$        OR p_patch-ARRAY['deletion_protection','labels','access_labels']<>'{}'::jsonb
        OR (p_patch ? 'deletion_protection' AND jsonb_typeof(p_patch->'deletion_protection') IS DISTINCT FROM 'boolean')
        OR (p_patch ? 'labels' AND jsonb_typeof(p_patch->'labels') IS DISTINCT FROM 'object')
$next$,1),
                jsonb_build_array($prior$        OR p_patch->'access_labels' IS DISTINCT FROM prepared#>'{root,census,new_labels}'
        OR p_rename IS DISTINCT FROM (p_patch ? 'name' AND p_patch->'name' IS DISTINCT FROM old_state#>'{2,name}') THEN
        RAISE EXCEPTION 'binding held patch differs' USING ERRCODE='42501';
$prior$,$next$        OR p_patch->'access_labels' IS DISTINCT FROM prepared#>'{root,census,new_labels}'
        OR p_rename IS DISTINCT FROM false OR p_patch IS DISTINCT FROM prepared#>'{root,patch}' THEN
        RAISE EXCEPTION 'binding held patch differs' USING ERRCODE='42501';
$next$,1))),
        ('_authority_metadata_group_retention_prepare_v1(jsonb,boolean,text,text,integer,integer,integer)','_authority_metadata_binding_retention_prepare_v1(jsonb,boolean,text,text,integer,integer,integer)','0844c47b8854cb8a9b61f0fca181bc8d910ff49adbba28797ad2658ac0483660','4a37bfc783202b2c57361b0065e4e965c2188a1ebd1d1f47dd01a20092974ed6',$declaration$CREATE FUNCTION kaname._authority_metadata_binding_retention_prepare_v1(
    p_patch jsonb,p_rename boolean,p_actor_type text,p_actor_id text,
    p_rows integer,p_reads integer,p_work integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $declaration$,
            jsonb_build_array(jsonb_build_array($prior$_authority_metadata_group_$prior$,$next$_authority_metadata_binding_$next$,3),
                jsonb_build_array($prior$kaname_authority_metadata_discovery$prior$,$next$kaname_authority_binding_metadata_discovery$next$,1),
                jsonb_build_array($prior$'iam_group'$prior$,$next$'iam_access_binding'$next$,1),
                jsonb_build_array($prior$'groups'$prior$,$next$'access_bindings'$next$,1),
                jsonb_build_array($prior$'iam.group'$prior$,$next$'iam.accessBinding'$next$,5),
                jsonb_build_array($prior$v_group$prior$,$next$v_binding$next$,8),
                jsonb_build_array($prior$RAISE EXCEPTION 'group $prior$,$next$RAISE EXCEPTION 'binding $next$,10),
                jsonb_build_array($prior$_authority_metadata_access_label_stashed_v1($prior$,$next$_authority_metadata_binding_stashed_v1($next$,1))),
        ('_authority_metadata_group_retention_compile_v1(jsonb,integer)','_authority_metadata_binding_retention_compile_v1(jsonb,integer)','95c07af13e2824ba686f3a5b866056e8ba44c5bfe226cef50323b350ca932925','a0e06f8293409eba482f7beab4f94d58c9e2ee5c7261727a78e18ab40a83037a',$declaration$CREATE FUNCTION kaname._authority_metadata_binding_retention_compile_v1(p_desired jsonb,p_work integer)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $declaration$,
            jsonb_build_array(jsonb_build_array($prior$'iam_group'$prior$,$next$'iam_access_binding'$next$,1),
                jsonb_build_array($prior$'iam.group'$prior$,$next$'iam.accessBinding'$next$,4),
                jsonb_build_array($prior$v_group$prior$,$next$v_binding$next$,6),
                jsonb_build_array($prior$RAISE EXCEPTION 'group $prior$,$next$RAISE EXCEPTION 'binding $next$,3),
                jsonb_build_array($prior$_authority_metadata_access_label_stashed_v1($prior$,$next$_authority_metadata_binding_stashed_v1($next$,1))),
        ('_authority_metadata_group_access_label_requirements_v1(integer,integer)','_authority_metadata_binding_access_label_requirements_v1(integer,integer)','5df4d8501029e9ade25c9e17cd5fd282e3f21bd02af0c712e28857388998decf','52050b2d5b9dd4318a0e518c6ddaa92dfee2e14826a4a62333844d903bf6e9a3',$declaration$CREATE FUNCTION kaname._authority_metadata_binding_access_label_requirements_v1(
    p_rows integer,p_reads integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $declaration$,
            jsonb_build_array(jsonb_build_array($prior$'iam_group'$prior$,$next$'iam_access_binding'$next$,1),
                jsonb_build_array($prior$'groups'$prior$,$next$'access_bindings'$next$,1),
                jsonb_build_array($prior$'iam.group'$prior$,$next$'iam.accessBinding'$next$,2),
                jsonb_build_array($prior$v_group$prior$,$next$v_binding$next$,6),
                jsonb_build_array($prior$^grp$prior$,$next$^acb$next$,1),
                jsonb_build_array($prior$RAISE EXCEPTION 'group $prior$,$next$RAISE EXCEPTION 'binding $next$,9),
                jsonb_build_array($prior$ARRAY['name','description','labels','access_labels']$prior$,$next$ARRAY['deletion_protection','labels','access_labels']$next$,2),
                jsonb_build_array($prior$_authority_metadata_access_label_stashed_v1($prior$,$next$_authority_metadata_binding_stashed_v1($next$,1),
                jsonb_build_array($prior$    v_binding:=old_row->>'id';
    v_account:=old_row->>'account_id';
    IF packet->>'root_type' IS DISTINCT FROM 'iam.accessBinding' OR packet->>'root_model' IS DISTINCT FROM 'iam_access_binding'
$prior$,$next$    v_binding:=old_row->>'id';
    v_account:=old_row->>'resource_id';
    IF packet->>'root_type' IS DISTINCT FROM 'iam.accessBinding' OR packet->>'root_model' IS DISTINCT FROM 'iam_access_binding'
$next$,1),
                jsonb_build_array($prior$            JOIN kaname.authority_access_label_definition d ON d.scope_kind=s.kind AND d.scope_id=s.id
                AND d.module='iam' AND d.resource='group' AND d.label_key=delta.changed_key
            ORDER BY d.id LIMIT 2
$prior$,$next$            JOIN kaname.authority_access_label_definition d ON d.scope_kind=s.kind AND d.scope_id=s.id
                AND d.module='iam' AND d.resource='accessBinding' AND d.label_key=delta.changed_key
            ORDER BY d.id LIMIT 2
$next$,1),
                jsonb_build_array($prior$            END IF;
            IF kaname.authority_access_label_definition_hold_v1(held.scope_kind,held.scope_id,'iam','group',
                delta.changed_key,held.id,held.revision,held.row_xmin,held.row_ctid,delta.new_value) IS DISTINCT FROM true THEN
$prior$,$next$            END IF;
            IF kaname.authority_access_label_definition_hold_v1(held.scope_kind,held.scope_id,'iam','accessBinding',
                delta.changed_key,held.id,held.revision,held.row_xmin,held.row_ctid,delta.new_value) IS DISTINCT FROM true THEN
$next$,1))),
        ('_authority_metadata_group_compile_sources_v1(jsonb,text,text,integer,integer,integer)','_authority_metadata_binding_compile_sources_v1(jsonb,text,text,integer,integer,integer)','515c77be132c0a2a67901149fa9be22ee99584e299bcef1f3b00498bcd8696fc','7bc9f6439371520dd28bc2b2c4463d52683818c107c7d80e367bd50d576d1608',$declaration$CREATE FUNCTION kaname._authority_metadata_binding_compile_sources_v1(
    p_desired jsonb,p_actor_type text,p_actor_id text,p_rows integer,p_reads integer,p_work integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $declaration$,
            jsonb_build_array(jsonb_build_array($prior$_authority_metadata_group_$prior$,$next$_authority_metadata_binding_$next$,2),
                jsonb_build_array($prior$'iam_group'$prior$,$next$'iam_access_binding'$next$,1),
                jsonb_build_array($prior$v_group$prior$,$next$v_binding$next$,3),
                jsonb_build_array($prior$RAISE EXCEPTION 'group $prior$,$next$RAISE EXCEPTION 'binding $next$,6))),
        ('_authority_metadata_group_census_v1(text,jsonb,jsonb,integer,integer,integer)','_authority_metadata_binding_census_v1(text,jsonb,jsonb,jsonb,integer,integer,integer)','ed8b59bb833d3fd0d5e94ec9d0a18f4ce8f66bf6b2cb6b396e8b8ab489b0fc55','f9f93b7b3882de36696f28a307d47c7f29d14eccfd7c0d4d303f6360c316cc72',$declaration$CREATE FUNCTION kaname._authority_metadata_binding_census_v1(p_root_type text,p_old_root jsonb,p_new_labels jsonb,p_new_ordinary jsonb,p_rows integer,p_reads integer,p_work integer) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $declaration$,
            jsonb_build_array(jsonb_build_array($prior$'iam.group'$prior$,$next$'iam.accessBinding'$next$,1),
                jsonb_build_array($prior$RAISE EXCEPTION 'group $prior$,$next$RAISE EXCEPTION 'binding $next$,1),
                jsonb_build_array($prior$ OR kaname.access_labels_valid_v1(p_new_labels) IS DISTINCT FROM true
 OR p_old_root->'access_labels' IS NOT DISTINCT FROM p_new_labels
$prior$,$next$ OR kaname.access_labels_valid_v1(p_new_labels) IS DISTINCT FROM true
 OR jsonb_typeof(p_new_ordinary) IS DISTINCT FROM 'object'
 OR p_old_root->'access_labels' IS NOT DISTINCT FROM p_new_labels
$next$,1),
                jsonb_build_array($prior$  root_id:=p_old_root->>'id';
  census_account_id:=CASE WHEN p_root_type='iam.account' THEN root_id ELSE p_old_root->>'account_id' END;
 END IF;
$prior$,$next$  root_id:=p_old_root->>'id';
  census_account_id:=CASE WHEN p_root_type='iam.account' THEN root_id ELSE p_old_root->>'resource_id' END;
 END IF;
$next$,1),
                jsonb_build_array($prior$    WHERE authored_rules.owner_rule->>'module'=root_module AND nodes.node->'resources' ? root_resource
      AND nodes.node ? 'match_access_labels'
      AND (p_old_root->'access_labels' @> (nodes.node->'match_access_labels'))
       IS DISTINCT FROM (p_new_labels @> (nodes.node->'match_access_labels'))))
 LIMIT p_rows-used+1 LOOP
$prior$,$next$    WHERE authored_rules.owner_rule->>'module'=root_module AND nodes.node->'resources' ? root_resource
      AND (((nodes.node ? 'match_access_labels') AND
            (p_old_root->'access_labels' @> (nodes.node->'match_access_labels'))
             IS DISTINCT FROM (p_new_labels @> (nodes.node->'match_access_labels')))
        OR ((nodes.node ? 'match_labels') AND
            (p_old_root->'labels' @> (nodes.node->'match_labels'))
             IS DISTINCT FROM (p_new_ordinary @> (nodes.node->'match_labels'))))))
 LIMIT p_rows-used+1 LOOP
$next$,1),
                jsonb_build_array($prior$    IF work>p_work THEN RAISE EXCEPTION 'protected metadata authored census work exceeded' USING ERRCODE='54000';END IF;
    IF node ? 'match_access_labels' AND owner_rule->>'module'=root_module
     AND node->'resources' ? root_resource
     AND ((p_old_root->'access_labels') @> (node->'match_access_labels'))
         IS DISTINCT FROM (p_new_labels @> (node->'match_access_labels')) THEN
     changed:=true;
$prior$,$next$    IF work>p_work THEN RAISE EXCEPTION 'protected metadata authored census work exceeded' USING ERRCODE='54000';END IF;
    IF owner_rule->>'module'='iam' AND node->'resources' ? root_resource
     AND (((node ? 'match_access_labels') AND
         ((p_old_root->'access_labels') @> (node->'match_access_labels'))
          IS DISTINCT FROM (p_new_labels @> (node->'match_access_labels')))
      OR ((node ? 'match_labels') AND
         ((p_old_root->'labels') @> (node->'match_labels'))
          IS DISTINCT FROM (p_new_ordinary @> (node->'match_labels')))) THEN
     changed:=true;
$next$,1))),
        ('_authority_metadata_group_closure_v1(jsonb,jsonb,integer,integer,integer)','_authority_metadata_binding_closure_v1(jsonb,jsonb,integer,integer,integer)','58464957fd57b4cdaf730e1eb835c4a08d1e3fee3ce8540c58d148a205a24527','f3e1e8aee7434d10c8dadb62be7f4e4610bf2e8b5f8adccdf5efa90da28b7d2c',$declaration$CREATE FUNCTION kaname._authority_metadata_binding_closure_v1(p_packet jsonb,p_catalog jsonb,p_rows integer,p_reads integer,p_work integer) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $declaration$,
            jsonb_build_array(jsonb_build_array($prior$'iam_group'$prior$,$next$'iam_access_binding'$next$,1),
                jsonb_build_array($prior$'iam.group'$prior$,$next$'iam.accessBinding'$next$,4),
                jsonb_build_array($prior$RAISE EXCEPTION 'group $prior$,$next$RAISE EXCEPTION 'binding $next$,1),
                jsonb_build_array($prior$_authority_metadata_access_label_early_source_v1($prior$,$next$_authority_metadata_binding_early_source_v1($next$,2),
                jsonb_build_array($prior$_authority_metadata_access_label_early_walk_v1($prior$,$next$_authority_metadata_binding_early_walk_v1($next$,1),
                jsonb_build_array($prior$   END LOOP;
   direct:=dotted IN ('iam.account','iam.project','iam.role','iam.accessBinding','iam.serviceAccount','iam.accessBinding','iam.user');
   additions:=additions||jsonb_build_array(jsonb_build_array(CASE WHEN direct THEN 30 ELSE 2 END,dotted,identifier));
$prior$,$next$   END LOOP;
   direct:=dotted IN ('iam.account','iam.project','iam.role','iam.group','iam.serviceAccount','iam.accessBinding','iam.user');
   additions:=additions||jsonb_build_array(jsonb_build_array(CASE WHEN direct THEN 30 ELSE 2 END,dotted,identifier));
$next$,1),
                jsonb_build_array($prior$       RAISE EXCEPTION 'early ancestor catalog identity ambiguous' USING ERRCODE='42501';END IF;
      direct:=dotted IN ('iam.account','iam.project','iam.role','iam.accessBinding','iam.serviceAccount','iam.accessBinding','iam.user');
      additions:=additions||jsonb_build_array(jsonb_build_array(
$prior$,$next$       RAISE EXCEPTION 'early ancestor catalog identity ambiguous' USING ERRCODE='42501';END IF;
      direct:=dotted IN ('iam.account','iam.project','iam.role','iam.group','iam.serviceAccount','iam.accessBinding','iam.user');
      additions:=additions||jsonb_build_array(jsonb_build_array(
$next$,1),
                jsonb_build_array($prior$      WHEN 'iam.role' THEN account_id:=row_value->>'account_id';project_id:=row_value->>'project_id';
      WHEN 'iam.accessBinding','iam.serviceAccount' THEN account_id:=row_value->>'account_id';
      WHEN 'iam.accessBinding' THEN
$prior$,$next$      WHEN 'iam.role' THEN account_id:=row_value->>'account_id';project_id:=row_value->>'project_id';
      WHEN 'iam.group','iam.serviceAccount' THEN account_id:=row_value->>'account_id';
      WHEN 'iam.accessBinding' THEN
$next$,1))),
        ('_authority_metadata_group_held_replay_v1(integer,integer,integer)','_authority_metadata_binding_held_replay_v1(integer,integer,integer)','5d8a6c9c454ccc7c24e5d5d619803e422e69225eff217c907c169a9bd1d4e1aa','cf7ac0cdb3a39c7fab7e5c31a9a96c92b830a25867cfbf3b13e5a6b7550aec7c',$declaration$CREATE FUNCTION kaname._authority_metadata_binding_held_replay_v1(p_rows integer,p_reads integer,p_work integer) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $declaration$,jsonb_build_array(jsonb_build_array($group_source$root_type IS DISTINCT FROM 'iam.group' OR kaname._authority_group_metadata_profile_v1(proof,root_id,NULL,NULL) IS DISTINCT FROM true$group_source$,$binding_source$root_type IS DISTINCT FROM 'iam.group' OR proof->>'purpose' IS DISTINCT FROM 'decision'
    OR proof->>'writer_contract' IS DISTINCT FROM '2'$binding_source$,1),jsonb_build_array($prior$_authority_metadata_group_$prior$,$next$_authority_metadata_binding_$next$,1),jsonb_build_array($prior$'iam.group'$prior$,$next$'iam.accessBinding'$next$,2),jsonb_build_array($prior$RAISE EXCEPTION 'group $prior$,$next$RAISE EXCEPTION 'binding $next$,1),jsonb_build_array($prior$_authority_metadata_access_label_held_source_v1($prior$,$next$_authority_metadata_binding_held_source_v1($next$,1),jsonb_build_array($prior$_authority_metadata_access_label_stashed_v1($prior$,$next$_authority_metadata_binding_stashed_v1($next$,1),jsonb_build_array($prior$_authority_metadata_access_label_held_frontier_v1($prior$,$next$_authority_metadata_binding_held_frontier_v1($next$,1),jsonb_build_array($prior$ SELECT p.proof,p.header INTO STRICT proof,header FROM kaname._authority_sequence_probe_v3() p;
 IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'resource'
  OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
$prior$,$next$ SELECT p.proof,p.header INTO STRICT proof,header FROM kaname._authority_sequence_probe_v3() p;
 IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'mode' IS DISTINCT FROM 'global'
  OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
$next$,1),jsonb_build_array($prior$   OR (source_kind=36 AND source->>'type'<>'cluster')
   OR (source_kind=30 AND source->>'type' NOT IN ('iam.account','iam.project','iam.role','iam.accessBinding','iam.serviceAccount','iam.user','iam.accessBinding')) THEN
   RAISE EXCEPTION 'metadata held source kind/type ABI differs' USING ERRCODE='42501';END IF;
$prior$,$next$   OR (source_kind=36 AND source->>'type'<>'cluster')
   OR (source_kind=30 AND source->>'type' NOT IN ('iam.account','iam.project','iam.role','iam.group','iam.serviceAccount','iam.user','iam.accessBinding')) THEN
   RAISE EXCEPTION 'metadata held source kind/type ABI differs' USING ERRCODE='42501';END IF;
$next$,1),jsonb_build_array($prior$ census:=kaname._authority_metadata_binding_census_v1(root_type,expected_census->'old_root',
  expected_census->'new_labels',p_rows-used_rows,p_reads-used_reads,p_work-work);
 used_rows:=used_rows+(census->>'logical_rows')::integer;
$prior$,$next$ census:=kaname._authority_metadata_binding_census_v1(root_type,expected_census->'old_root',
  expected_census->'new_labels',p_packet->'new_ordinary',p_rows-used_rows,p_reads-used_reads,p_work-work);
 used_rows:=used_rows+(census->>'logical_rows')::integer;
$next$,1))),
        ('_authority_metadata_group_member_partition_v1(text,text,text[],jsonb,jsonb,jsonb,integer,integer)','_authority_metadata_binding_member_partition_v1(text,text,text[],jsonb,jsonb,jsonb,integer,integer)','a763c093ce4412e52da32a8f19f964efa8fdc86fd4d3c65a8a6b252dd91dd951','a75fda2675a4eb57e5a8a5b941570a0477d1bec345d0d0f91848c5dd0c27f261',$declaration$CREATE FUNCTION kaname._authority_metadata_binding_member_partition_v1(p_root_type text,p_root_id text,p_bindings text[],p_index jsonb,p_catalog jsonb,p_frontiers jsonb,p_rows integer,p_work integer) RETURNS jsonb
LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $declaration$,
            jsonb_build_array(jsonb_build_array($prior$'iam_group'$prior$,$next$'iam_access_binding'$next$,1),
                jsonb_build_array($prior$'iam.group'$prior$,$next$'iam.accessBinding'$next$,1))),
        ('_authority_metadata_group_old_facts_v1(text,text,text[],jsonb,jsonb,jsonb,integer,integer)','_authority_metadata_binding_old_facts_v1(text,text,text[],jsonb,jsonb,jsonb,integer,integer)','7e46fcee2161c3899c7f1b27224ae0dc802d43bb2795a312782d9e27292408b7','4450fb6e5a8c6aaeabe5efc266f50e7e357eb1254e494880719f572df989ce9b',$declaration$CREATE FUNCTION kaname._authority_metadata_binding_old_facts_v1(p_root_type text,p_root_id text,p_bindings text[],p_index jsonb,p_catalog jsonb,p_frontiers jsonb,p_rows integer,p_work integer) RETURNS jsonb
LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $declaration$,
            jsonb_build_array(jsonb_build_array($prior$_authority_metadata_group_$prior$,$next$_authority_metadata_binding_$next$,1),
                jsonb_build_array($prior$'iam.group'$prior$,$next$'iam.accessBinding'$next$,1))),
        ('_authority_metadata_group_retention_plan_v1(jsonb,jsonb,jsonb,jsonb,text,jsonb,jsonb,integer)','_authority_metadata_binding_retention_plan_v1(jsonb,jsonb,jsonb,jsonb,text,jsonb,jsonb,integer)','089322e2575c95a7ba5f440bc9c53ce9855d255cf301cc866c50d94f28352d71','b376fb9389090dd9c12df0113a2258a7a29f38d8be9a3fb7d813348f6cb7c48d',$declaration$CREATE FUNCTION kaname._authority_metadata_binding_retention_plan_v1(p_index jsonb,p_catalog jsonb,p_outputs jsonb,p_old_outputs jsonb,p_root_type text,p_old jsonb,p_new jsonb,p_work integer) RETURNS jsonb
LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $declaration$,
            jsonb_build_array(jsonb_build_array($prior$'iam.group'$prior$,$next$'iam.accessBinding'$next$,1),
                jsonb_build_array($prior$ARRAY['name','description','labels','access_labels']$prior$,$next$ARRAY['deletion_protection','labels','access_labels']$next$,2)))
    ) AS specs(source_signature,target_signature,before_hash,after_hash,declaration,body_edits) LOOP
        SELECT p.prosrc INTO STRICT original FROM pg_catalog.pg_proc p
          WHERE p.oid=to_regprocedure('kaname.'||item.source_signature) AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_hash THEN
          RAISE EXCEPTION 'binding retention prerequisite differs for %',item.source_signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR change IN SELECT value FROM jsonb_array_elements(item.body_edits) LOOP
          needle:=change->>0;
          IF octet_length(needle)=0 OR octet_length(body)-octet_length(replace(body,needle,''))<>
               octet_length(needle)*(change->>2)::integer THEN
            RAISE EXCEPTION 'binding retention specialization ambiguous for %',item.source_signature USING ERRCODE='55000';
          END IF;
          body:=replace(body,needle,change->>1);
        END LOOP;
        IF encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
          RAISE EXCEPTION 'binding retention specialization body differs for %',item.target_signature USING ERRCODE='55000';
        END IF;
        EXECUTE item.declaration||quote_literal(body);
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p
             WHERE p.oid=to_regprocedure('kaname.'||item.target_signature))
           IS DISTINCT FROM item.after_hash THEN
          RAISE EXCEPTION 'binding retention installed catalog differs for %',item.target_signature USING ERRCODE='55000';
        END IF;
    END LOOP;
END;
$specialize$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_binding_update_labels_prepare_v1(
 p_id text,p_xmin text,p_ctid text,p_old jsonb,p_patch jsonb,p_actor_type text,p_actor_id text,
 p_policy_expected jsonb,p_rows integer,p_reads integer,p_work integer
) RETURNS TABLE(used_rows integer,used_reads integer,used_work integer)
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $prepare$
 SELECT * FROM kaname._authority_metadata_binding_prepare_v1(
    p_id,p_xmin,p_ctid,p_old,p_patch,p_actor_type,p_actor_id,p_policy_expected,ARRAY[]::text[],p_rows,p_reads,p_work)
$prepare$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_binding_update_labels_inputs_v1(
 p_patch jsonb,p_actor_type text,p_actor_id text,p_rows integer,p_reads integer,p_work integer
) RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $inputs$
 SELECT kaname._authority_metadata_binding_retention_prepare_v1(
    p_patch,false,p_actor_type,p_actor_id,p_rows,p_reads,p_work)
$inputs$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_binding_update_labels_reserve_v1(
 p_desired jsonb,p_actor_type text,p_actor_id text,p_rows integer,p_reads integer,p_work integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $reserve$
DECLARE
 proof jsonb;
 source_program jsonb;
 compiled jsonb;
 physical jsonb;
 old_row jsonb;
 new_row jsonb;
 binding_id text;
 account_id text;
 carry jsonb;
 freshness jsonb;
 origin jsonb;
 frozen_program jsonb;
 epoch_key text;
 epoch_scope text;
 used_rows integer:=4;
 used_reads integer:=9;
 used_work integer:=1;
 union_input_count integer;
 reserve_reads integer;
BEGIN
 PERFORM kaname.authority_protocol_require_owner();
 proof:=kaname.authority_protocol_attestation();
 IF proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'purpose' IS DISTINCT FROM 'decision'
  OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2'
  OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
  OR proof->>'consumer_finalized' IS DISTINCT FROM 'true'
  OR current_setting('transaction_isolation') IS DISTINCT FROM 'read committed' THEN
  RAISE EXCEPTION 'protected binding update requires the held FULL decision' USING ERRCODE='42501';END IF;
 IF p_rows IS NULL OR p_rows NOT BETWEEN used_rows AND 100000
  OR p_reads IS NULL OR p_reads NOT BETWEEN used_reads AND 4096
  OR p_work IS NULL OR p_work NOT BETWEEN used_work AND 400000 THEN
  RAISE EXCEPTION 'binding update reserve budget invalid' USING ERRCODE='54000';END IF;
 source_program:=kaname._authority_metadata_binding_compile_sources_v1(
  p_desired,p_actor_type,p_actor_id,p_rows-used_rows,p_reads-used_reads,p_work-used_work);
 used_rows:=used_rows+(source_program->>'rows')::integer;
 used_reads:=used_reads+(source_program->>'reads')::integer;
 used_work:=used_work+(source_program->>'work')::integer;
 compiled:=source_program->'compiled';
 old_row:=compiled->'old_row';
 new_row:=compiled->'new_row';
 physical:=compiled->'root_physical';
 binding_id:=compiled#>>'{receipt,root_id}';
 account_id:=old_row->>'resource_id';
 IF compiled#>>'{receipt,root_type}' IS DISTINCT FROM 'iam.accessBinding'
  OR coalesce(binding_id,'')='' OR coalesce(account_id,'')=''
  OR old_row->>'resource_type' IS DISTINCT FROM 'account' OR old_row->>'scope' IS DISTINCT FROM '2'
  OR physical->>'table' IS DISTINCT FROM 'access_bindings' OR physical->>'id' IS DISTINCT FROM binding_id
  OR new_row->>'id' IS DISTINCT FROM binding_id OR old_row->>'id' IS DISTINCT FROM binding_id
  OR (old_row-ARRAY['deletion_protection','labels','access_labels']) IS DISTINCT FROM
     (new_row-ARRAY['deletion_protection','labels','access_labels'])
  OR old_row->'access_labels' IS NOT DISTINCT FROM new_row->'access_labels' THEN
  RAISE EXCEPTION 'binding update retention receipt differs' USING ERRCODE='42501';END IF;
 -- Reserve the policy epochs invalidated by the same UPDATE before final time.
 PERFORM e.key FROM ONLY kaname.authority_policy_epoch e WHERE e.key='*' FOR UPDATE OF e;
 IF NOT FOUND THEN RAISE EXCEPTION 'binding update policy root missing' USING ERRCODE='40001';END IF;
 FOR epoch_key IN
  SELECT DISTINCT k COLLATE "C" FROM unnest(kaname.authority_policy_keys('access_bindings',old_row)) k
  WHERE k IS NOT NULL AND k<>'*' ORDER BY k COLLATE "C"
 LOOP
  used_rows:=used_rows+1;used_reads:=used_reads+1;used_work:=used_work+1;
  IF used_rows>p_rows OR used_reads>p_reads OR used_work>p_work THEN
   RAISE EXCEPTION 'binding update policy keys exceed budget' USING ERRCODE='54000';END IF;
  IF epoch_key LIKE 'carrier_latch:role:%' THEN
   PERFORM e.key FROM ONLY kaname.authority_policy_epoch e WHERE e.key=epoch_key FOR SHARE OF e;
   IF NOT FOUND THEN RAISE EXCEPTION 'binding update carrier latch missing' USING ERRCODE='40001';END IF;
  ELSE
   PERFORM e.key FROM ONLY kaname.authority_policy_epoch e WHERE e.key=epoch_key FOR UPDATE OF e;
  END IF;
 END LOOP;
 epoch_scope:=kaname.authority_binding_epoch_scope('access_bindings',old_row);
 IF epoch_scope IS NULL OR epoch_scope NOT IN ('',account_id) THEN
  RAISE EXCEPTION 'binding update epoch scope differs' USING ERRCODE='42501';END IF;
 IF epoch_scope='' THEN
  PERFORM e.scope FROM ONLY kaname.authority_binding_epoch e WHERE e.scope='' FOR UPDATE OF e;
  IF NOT FOUND THEN RAISE EXCEPTION 'binding update global epoch missing' USING ERRCODE='40001';END IF;
 END IF;
 -- The owner replay holds both binding epoch rows and the exact K30 root.
 carry:=kaname._authority_metadata_binding_carry_v1(
  'iam.accessBinding',binding_id,old_row->'access_labels',p_rows-used_rows,p_reads-used_reads);
 used_rows:=used_rows+(carry->>'rows')::integer;
 used_reads:=used_reads+(carry->>'reads')::integer;
 union_input_count:=jsonb_array_length(compiled#>'{receipt,facts}')+jsonb_array_length(carry->'prior_facts');
 IF union_input_count IS NULL OR used_rows IS NULL OR used_rows+union_input_count>p_rows
  OR used_reads IS NULL OR used_reads>p_reads OR used_work IS NULL OR used_work+2*union_input_count>p_work THEN
  RAISE EXCEPTION 'binding update generation reserve budget exceeded' USING ERRCODE='54000';END IF;
 SELECT jsonb_build_object('root_type','iam.accessBinding','root_id',binding_id,
   'old_labels',old_row->'access_labels','new_labels',new_row->'access_labels',
   'prior_generation',carry->'prior_generation',
   'facts',coalesce(jsonb_agg(fact ORDER BY fact::text COLLATE "C"),'[]'::jsonb))
 INTO freshness FROM (
  SELECT value AS fact FROM jsonb_array_elements(compiled#>'{receipt,facts}')
  UNION SELECT value AS fact FROM jsonb_array_elements(carry->'prior_facts')
 ) q;
 used_rows:=used_rows+jsonb_array_length(freshness->'facts');
 used_work:=used_work+union_input_count+jsonb_array_length(freshness->'facts');
 origin:=kaname._authority_binding_journal_v3('access_bindings','UPDATE',old_row,new_row,new_row,1);
 reserve_reads:=kaname._authority_sequence_reserve_v3('binding',jsonb_build_array(origin),least(16,p_reads-used_reads));
 used_reads:=used_reads+reserve_reads;
 IF used_reads IS NULL OR used_reads>p_reads THEN
  RAISE EXCEPTION 'binding update journal reserve budget exceeded' USING ERRCODE='54000';END IF;
 frozen_program:=jsonb_build_object('kind','binding.decision','mode','metadata_access_labels','id',binding_id,
  'patch',kaname._authority_metadata_binding_stashed_v1()#>'{root,patch}',
  'update_question',compiled->'update_question',
  'access_label_authority',source_program->'authority','access_label_requirements',source_program->'requirements',
  'access_label_freshness',freshness,'access_label_root_physical',physical,
  'access_label_freshness_proofs',jsonb_build_object('candidate_facts',compiled#>'{receipt,facts}',
   'prior_facts',carry->'prior_facts','retention',compiled->'retention'));
 PERFORM kaname._authority_sequence_freeze_v3(frozen_program);
 RETURN jsonb_build_object('rows',used_rows,'reads',used_reads,'work',used_work);
END;
$reserve$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_binding_protected_update_origin_v1(p_id text) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $origin$
DECLARE proof jsonb; header jsonb; body jsonb; command jsonb;
BEGIN
 PERFORM kaname.authority_protocol_require_owner();
 SELECT x.proof,x.header INTO STRICT proof,header FROM kaname._authority_sequence_probe_v3() x;
 IF proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'purpose' IS DISTINCT FROM 'decision'
  OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2'
  OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
  OR proof->>'consumer_finalized' IS DISTINCT FROM 'true' OR header->>'family' IS DISTINCT FROM 'binding'
  OR header#>>'{frozen,mode}' IS DISTINCT FROM 'metadata_access_labels'
  OR coalesce(p_id,'')=''
  OR (header->>'maximum_count')::integer IS DISTINCT FROM 1
  OR (header->>'selected_count')::integer IS DISTINCT FROM 1 THEN
  RAISE EXCEPTION 'binding protected update lacks final selected journal' USING ERRCODE='42501';END IF;
 body:=kaname._authority_sequence_store_v3();
 IF body#>>'{frozen,kind}' IS DISTINCT FROM 'binding.decision'
  OR body#>>'{frozen,id}' IS DISTINCT FROM p_id
  OR body->>'decision_at' IS DISTINCT FROM proof->>'decision_at'
  OR (body->>'decision_at')::timestamptz IS NULL THEN
  RAISE EXCEPTION 'binding protected update clock or root differs' USING ERRCODE='42501';END IF;
 SELECT e.origin INTO command FROM ONLY pg_temp.kaname_authority_sequence_effects e
 WHERE e.nonce=(header->>'nonce')::uuid AND e.ordinal=1 AND e.table_name='resource_journal'
  AND e.selected AND NOT (e.registered OR e.claimed OR e.consumed)
  AND e.origin->>'table'='access_bindings' AND e.origin->>'operation'='UPDATE' AND e.origin->>'when'='AFTER'
  AND e.origin#>>'{old,id}'=p_id AND e.origin#>>'{new,id}'=p_id
  AND e.origin#>'{old,access_labels}'=body#>'{frozen,access_label_freshness,old_labels}'
  AND e.origin#>'{new,access_labels}'=body#>'{frozen,access_label_freshness,new_labels}';
 IF NOT FOUND THEN
  RAISE EXCEPTION 'binding protected update journal differs or has already been used' USING ERRCODE='42501';END IF;
 RETURN command;
END;
$origin$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_binding_update_labels_execute_v1(
 p_id text,p_patch jsonb,p_actor_type text,p_actor_id text,p_rows integer,p_reads integer,p_work integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $execute$
DECLARE
 frame jsonb;
 held jsonb;
 command jsonb;
 requirements jsonb;
 authority_receipt jsonb;
 freshness jsonb;
 decision timestamptz;
 generation uuid;
 previous uuid;
 previous_labels jsonb;
 cost jsonb;
 retained jsonb;
 facts jsonb;
 updated jsonb;
 n integer;
 expected integer;
 actual integer;
 used_rows integer:=6;
 used_reads integer:=8;
 used_work integer:=2;
BEGIN
 PERFORM kaname.authority_protocol_require_owner();
 IF p_rows IS NULL OR p_rows NOT BETWEEN used_rows AND 100000
  OR p_reads IS NULL OR p_reads NOT BETWEEN used_reads AND 4096
  OR p_work IS NULL OR p_work NOT BETWEEN used_work AND 400000 THEN
  RAISE EXCEPTION 'binding update execution budget invalid' USING ERRCODE='54000';END IF;
 command:=kaname._authority_binding_protected_update_origin_v1(p_id);
 frame:=kaname._authority_sequence_store_v3();
 held:=frame->'frozen';
 decision:=(frame->>'decision_at')::timestamptz;
 generation:=(frame->>'nonce')::uuid;
 requirements:=held->'access_label_requirements';
 authority_receipt:=held->'access_label_authority';
 freshness:=held->'access_label_freshness';
 IF p_patch IS DISTINCT FROM held->'patch' OR held ? 'access_label_freshness_installed'
  OR generation IS NULL OR decision IS NULL OR NOT isfinite(decision)
  OR (frame->>'staged_decision_at')::timestamptz IS NULL OR decision<=(frame->>'staged_decision_at')::timestamptz
  OR authority_receipt->'actor' IS DISTINCT FROM jsonb_build_object('type',p_actor_type,'id',p_actor_id)
  OR held->'update_question' IS DISTINCT FROM jsonb_build_object(
   'subject',p_actor_type||':'||p_actor_id,'relation','v_update','object_type','iam_access_binding','object_id',p_id)
  OR freshness->>'root_type' IS DISTINCT FROM 'iam.accessBinding' OR freshness->>'root_id' IS DISTINCT FROM p_id
  OR jsonb_typeof(freshness->'facts') IS DISTINCT FROM 'array' OR NOT (freshness ? 'prior_generation')
  OR ((command->'old')||p_patch) IS DISTINCT FROM command->'new' THEN
  RAISE EXCEPTION 'binding update actor or retained mutation differs' USING ERRCODE='42501';END IF;
 BEGIN
  cost:=kaname._authority_resource_access_label_sources_require_v1(
   authority_receipt,requirements,decision,p_rows-used_rows,p_reads-used_reads);
 EXCEPTION WHEN insufficient_privilege THEN
  RAISE EXCEPTION 'binding update Apply denied' USING ERRCODE='42501',CONSTRAINT='binding_update_apply';
 END;
 used_rows:=used_rows+(cost->>'rows')::integer;
 used_reads:=used_reads+(cost->>'reads')::integer;
 retained:=kaname._authority_metadata_access_label_retained_select_v1(
  held->'access_label_freshness_proofs',decision,p_work-used_work);
 used_work:=used_work+(retained->>'work')::integer;
 facts:=retained->'facts';
 n:=jsonb_array_length(freshness->'facts')+jsonb_array_length(held#>'{access_label_freshness_proofs,prior_facts}');
 IF jsonb_typeof(facts) IS DISTINCT FROM 'array' OR n IS NULL OR used_work IS NULL THEN
  RAISE EXCEPTION 'binding update retained selection incomplete' USING ERRCODE='42501';END IF;
 expected:=jsonb_array_length(facts);
 used_work:=used_work+n+3*expected;
 used_rows:=used_rows+expected;
 IF used_work>p_work OR used_rows IS NULL OR used_rows>p_rows OR used_reads IS NULL OR used_reads>p_reads THEN
  RAISE EXCEPTION 'binding update retained selection exceeds budget' USING ERRCODE='54000';END IF;
 IF EXISTS(SELECT value FROM jsonb_array_elements(facts)
    EXCEPT SELECT value FROM jsonb_array_elements(freshness->'facts'))
  OR EXISTS(SELECT value FROM jsonb_array_elements(held#>'{access_label_freshness_proofs,prior_facts}')
    EXCEPT SELECT value FROM jsonb_array_elements(facts)) THEN
  RAISE EXCEPTION 'binding update selected facts escape reserved coordinates' USING ERRCODE='42501';END IF;
 SELECT r.generation,r.new_labels INTO previous,previous_labels
 FROM ONLY kaname.authority_access_label_dirty_root r WHERE r.root_type='iam.accessBinding' AND r.root_id=p_id;
 IF previous IS DISTINCT FROM (freshness->>'prior_generation')::uuid
  OR (previous IS NOT NULL AND previous_labels IS DISTINCT FROM (command#>'{old,access_labels}')) THEN
  RAISE EXCEPTION 'binding update prior generation changed' USING ERRCODE='40001';END IF;
 IF previous IS NOT NULL THEN
  DELETE FROM ONLY kaname.authority_access_label_dirty_root r
  WHERE r.root_type='iam.accessBinding' AND r.root_id=p_id AND r.generation=previous;
  GET DIAGNOSTICS actual=ROW_COUNT;
  IF actual<>1 THEN RAISE EXCEPTION 'binding update prior generation disappeared' USING ERRCODE='40001';END IF;
 END IF;
 IF expected<>0 THEN
  INSERT INTO kaname.authority_access_label_dirty_root(root_type,root_id,generation,new_labels)
  VALUES('iam.accessBinding',p_id,generation,command#>'{new,access_labels}');
  INSERT INTO kaname.authority_access_label_dirty_fact(root_type,root_id,generation,object_type,object_id,relation,subject)
  SELECT 'iam.accessBinding',p_id,generation,f.object_type,f.object_id,f.relation,f.subject
  FROM jsonb_to_recordset(facts) f(object_type text,object_id text,relation text,subject text);
  GET DIAGNOSTICS actual=ROW_COUNT;
  IF actual<>expected THEN RAISE EXCEPTION 'binding update generation write incomplete' USING ERRCODE='42501';END IF;
 END IF;
 UPDATE ONLY pg_temp.kaname_authority_sequence_program p
 SET frozen=held||jsonb_build_object('access_label_freshness_installed',generation,'access_label_approved_at',decision)
 WHERE p.singleton AND p.nonce=generation AND p.family='binding' AND p.frozen=held;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'binding update freshness install could not be recorded' USING ERRCODE='42501';END IF;
 UPDATE ONLY kaname.access_bindings b
 SET deletion_protection=(command#>>'{new,deletion_protection}')::boolean,
     labels=command#>'{new,labels}', access_labels=command#>'{new,access_labels}'
 WHERE b.id=p_id AND b.xmin::text=held#>>'{access_label_root_physical,xmin}'
  AND b.ctid::text=held#>>'{access_label_root_physical,ctid}'
  AND to_jsonb(b)=command->'old' RETURNING to_jsonb(b) INTO updated;
 IF updated IS DISTINCT FROM command->'new' THEN
  RAISE EXCEPTION 'binding update differs from selected compound patch' USING ERRCODE='40001';END IF;
 RETURN jsonb_build_object('rows',used_rows,'reads',used_reads,'work',used_work);
END;
$execute$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_binding_protected_update_guard_v1(
 p_old jsonb,p_new jsonb,p_xmin text,p_ctid text
) RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $guard$
DECLARE command jsonb; program jsonb;
BEGIN
 PERFORM kaname.authority_protocol_require_owner();
 command:=kaname._authority_binding_protected_update_origin_v1(p_old->>'id');
 program:=kaname._authority_sequence_store_v3();
 IF command->'old' IS DISTINCT FROM p_old OR command->'new' IS DISTINCT FROM p_new
  OR program#>>'{frozen,access_label_root_physical,xmin}' IS DISTINCT FROM p_xmin
  OR program#>>'{frozen,access_label_root_physical,ctid}' IS DISTINCT FROM p_ctid
  OR program#>>'{frozen,access_label_freshness_installed}' IS DISTINCT FROM program->>'nonce'
  OR (program#>>'{frozen,access_label_approved_at}')::timestamptz
     IS DISTINCT FROM (program->>'decision_at')::timestamptz THEN
  RAISE EXCEPTION 'binding protected update lacks exact Apply and generation install' USING ERRCODE='42501';END IF;
END;
$guard$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE fn regprocedure; recipient record;
BEGIN
    FOREACH fn IN ARRAY ARRAY[
        'kaname._authority_metadata_binding_early_source_v1(integer,text,text,integer,integer)'::regprocedure,
        'kaname._authority_metadata_binding_held_source_v1(integer,text,text,integer,integer)'::regprocedure,
        'kaname._authority_metadata_binding_discovery_fence_v1(jsonb)'::regprocedure,
        'kaname._authority_metadata_binding_source_locks_v1(jsonb,jsonb,jsonb,integer,boolean)'::regprocedure,
        'kaname._authority_metadata_binding_stash_v1(jsonb)'::regprocedure,
        'kaname._authority_metadata_binding_stashed_v1()'::regprocedure,
        'kaname._authority_metadata_binding_carry_v1(text,text,jsonb,integer,integer)'::regprocedure,
        'kaname._authority_metadata_binding_early_frontier_v1(text,text,integer,integer)'::regprocedure,
        'kaname._authority_metadata_binding_early_walk_v1(jsonb,text,text,integer,integer,integer)'::regprocedure,
        'kaname._authority_metadata_binding_held_frontier_v1(text,text,integer,integer)'::regprocedure,
        'kaname._authority_metadata_binding_target_v1(text,text,text,jsonb,text,text,integer,integer)'::regprocedure,
        'kaname._authority_metadata_binding_target_hold_v1(text,text,integer,integer,integer)'::regprocedure,
        'kaname._authority_metadata_binding_prepare_v1(text,text,text,jsonb,jsonb,text,text,jsonb,text[],integer,integer,integer)'::regprocedure,
        'kaname._authority_metadata_binding_hold_and_replay_v1(jsonb,boolean,text,text,integer,integer,integer)'::regprocedure,
        'kaname._authority_metadata_binding_retention_prepare_v1(jsonb,boolean,text,text,integer,integer,integer)'::regprocedure,
        'kaname._authority_metadata_binding_retention_compile_v1(jsonb,integer)'::regprocedure,
        'kaname._authority_metadata_binding_access_label_requirements_v1(integer,integer)'::regprocedure,
        'kaname._authority_metadata_binding_compile_sources_v1(jsonb,text,text,integer,integer,integer)'::regprocedure,
        'kaname._authority_metadata_binding_census_v1(text,jsonb,jsonb,jsonb,integer,integer,integer)'::regprocedure,
        'kaname._authority_metadata_binding_closure_v1(jsonb,jsonb,integer,integer,integer)'::regprocedure,
        'kaname._authority_metadata_binding_held_replay_v1(integer,integer,integer)'::regprocedure,
        'kaname._authority_metadata_binding_member_partition_v1(text,text,text[],jsonb,jsonb,jsonb,integer,integer)'::regprocedure,
        'kaname._authority_metadata_binding_old_facts_v1(text,text,text[],jsonb,jsonb,jsonb,integer,integer)'::regprocedure,
        'kaname._authority_metadata_binding_retention_plan_v1(jsonb,jsonb,jsonb,jsonb,text,jsonb,jsonb,integer)'::regprocedure,
        'kaname.authority_binding_update_labels_prepare_v1(text,text,text,jsonb,jsonb,text,text,jsonb,integer,integer,integer)'::regprocedure,
        'kaname.authority_binding_update_labels_inputs_v1(jsonb,text,text,integer,integer,integer)'::regprocedure,
        'kaname.authority_binding_update_labels_reserve_v1(jsonb,text,text,integer,integer,integer)'::regprocedure,
        'kaname.authority_binding_update_labels_execute_v1(text,jsonb,text,text,integer,integer,integer)'::regprocedure,
        'kaname._authority_binding_protected_update_origin_v1(text)'::regprocedure,
        'kaname._authority_binding_protected_update_guard_v1(jsonb,jsonb,text,text)'::regprocedure
    ] LOOP
        FOR recipient IN SELECT a.grantee,r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
            WHERE p.oid=fn AND a.grantee<>p.proowner
        LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
                CASE WHEN recipient.grantee=0 THEN 'PUBLIC' ELSE quote_ident(recipient.rolname) END);
        END LOOP;
    END LOOP;
    FOR recipient IN SELECT DISTINCT r.rolname FROM pg_catalog.pg_proc p
        CROSS JOIN LATERAL aclexplode(p.proacl) a JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
        WHERE p.oid='kaname.authority_protocol_enter_full_v3(text,text[],jsonb,text,text,text,text,text,jsonb)'::regprocedure
          AND a.grantee<>p.proowner AND a.privilege_type='EXECUTE' AND NOT a.is_grantable
    LOOP
        FOREACH fn IN ARRAY ARRAY[
        'kaname.authority_binding_update_labels_prepare_v1(text,text,text,jsonb,jsonb,text,text,jsonb,integer,integer,integer)'::regprocedure,
        'kaname.authority_binding_update_labels_inputs_v1(jsonb,text,text,integer,integer,integer)'::regprocedure,
        'kaname.authority_binding_update_labels_reserve_v1(jsonb,text,text,integer,integer,integer)'::regprocedure,
        'kaname.authority_binding_update_labels_execute_v1(text,jsonb,text,text,integer,integer,integer)'::regprocedure
        ] LOOP
            EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',fn,recipient.rolname);
        END LOOP;
    END LOOP;
END;
$acl$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $binding_update$
DECLARE item record; edit jsonb; fn regprocedure; original text; body text; definition text; marker text; needle text;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('access_labels_immutable_v1()','aa0a6c18307e165cd2079363f25637ebd289a632bbcc19ce72393203327a40b8','e872f1c0170be6633afd5909c634d06cc298132318b8df4cd33bc09addd2e50a',
            jsonb_build_array(jsonb_build_array($prior$ SELECT c.relowner$prior$,$next$ IF TG_RELID='kaname.access_bindings'::regclass AND TG_NAME='access_labels_immutable'
  AND pg_trigger_depth()=1
  AND current_user::regrole=(SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid='kaname.authority_writer_protocol'::regclass) THEN
  PERFORM kaname._authority_binding_protected_update_guard_v1(to_jsonb(OLD),to_jsonb(NEW),OLD.xmin::text,OLD.ctid::text);
  RETURN NEW;
 END IF;
 SELECT c.relowner$next$))),
        ('authority_access_label_storage_valid_v1()','1c2960bb7f4005079d0670831df40bfbdfca6504f07b308ec5d19e039ecf4491','739b43651166bb179e5114b74fe458a50fd20f6d014b360eb86deb6fa38082cd',
            jsonb_build_array(jsonb_build_array($prior$aa0a6c18307e165cd2079363f25637ebd289a632bbcc19ce72393203327a40b8$prior$,$next$e872f1c0170be6633afd5909c634d06cc298132318b8df4cd33bc09addd2e50a$next$))),
        ('authority_protocol_grant_runtime(regrole)','19cfed40338c316cb237302c773ebfe10a28cf21199f45573825e5f40091db4e','8cd2a079ab9d1f5aad69d9f5d47ce4486f063b396f2246ef1e4f07d5a9ff5f62',
            jsonb_build_array(jsonb_build_array($prior$  'authority_binding_create_protected_insert_v1(text)',$prior$,$next$  'authority_binding_create_protected_insert_v1(text)',
  'authority_binding_update_labels_prepare_v1(text,text,text,jsonb,jsonb,text,text,jsonb,integer,integer,integer)',
  'authority_binding_update_labels_inputs_v1(jsonb,text,text,integer,integer,integer)',
  'authority_binding_update_labels_reserve_v1(jsonb,text,text,integer,integer,integer)',
  'authority_binding_update_labels_execute_v1(text,jsonb,text,text,integer,integer,integer)',$next$))),
        ('_authority_crud_storage_v3()','549b68b4222679fafec0f7dea484364e13c82e5defcc35671f0c80f044824956','7b17141f739e66016f6be6dbecbfc43dbdb513c9ad3f03e98eea88e864a3f60c',
         $cascade_edits$[
 [
  "aa0a6c18307e165cd2079363f25637ebd289a632bbcc19ce72393203327a40b8",
  "e872f1c0170be6633afd5909c634d06cc298132318b8df4cd33bc09addd2e50a"
 ],
 [
  " ('authority_binding_create_protected_insert_v1(text)','040df7d637e341e3d4949741e34674c31ba87f74ce89c602f32626528241ff99',true,'v',true,'export'),",
  " ('authority_binding_create_protected_insert_v1(text)','040df7d637e341e3d4949741e34674c31ba87f74ce89c602f32626528241ff99',true,'v',true,'export'),\n ('_authority_metadata_binding_early_source_v1(integer,text,text,integer,integer)','556f1b0d73ff24437493ff7809f5fe253d25155e90ecac5368b44eb02a746b74',false,'v',true,'private'),\n ('_authority_metadata_binding_held_source_v1(integer,text,text,integer,integer)','dc2c13d2bd01282453fe004ccb5fbd130f824da0561e6c058ebf3b5ef98282c7',false,'v',true,'private'),\n ('_authority_metadata_binding_discovery_fence_v1(jsonb)','7570cc693dcbcfac4860bf784ca63a299507fb1546200d86f543028b452a26e2',false,'v',true,'private'),\n ('_authority_metadata_binding_source_locks_v1(jsonb,jsonb,jsonb,integer,boolean)','4035c4e32fba7537a93b9048b181f8a755bccf4442af36fbd3a237431c70d932',false,'v',true,'private'),\n ('_authority_metadata_binding_stash_v1(jsonb)','4f3ed4bad536418b5f04ec2274b755a53137666c45ab34f7a11c90686e432511',false,'v',true,'private'),\n ('_authority_metadata_binding_stashed_v1()','e3e955bbd09d55c48c0d808309f83f8c10c11ae9d2b921c140c13de04e72aff7',false,'v',true,'private'),\n ('_authority_metadata_binding_carry_v1(text,text,jsonb,integer,integer)','02b3ac5f04869ec9c362c6846de9b2203622de4dbc1bcb50dbe235edf7e92979',false,'v',true,'private'),\n ('_authority_metadata_binding_early_frontier_v1(text,text,integer,integer)','59d32d1aed07ad8e12310b1271f6c4760b5a275a7b8adb13c7d0ff63c3b3b489',false,'v',true,'private'),\n ('_authority_metadata_binding_early_walk_v1(jsonb,text,text,integer,integer,integer)','6de640e8b5938c7c878c22b424807b94ead434216c56bb70d506af24b865b5b7',false,'v',true,'private'),\n ('_authority_metadata_binding_held_frontier_v1(text,text,integer,integer)','3577e68ec594ac65dc974c5d265fb20d40470befb4fb4521848f54d44e04f9dd',false,'v',true,'private'),\n ('_authority_metadata_binding_target_v1(text,text,text,jsonb,text,text,integer,integer)','5e1e2cd7667c433e90b436f3b654af78cbb7617d85c2eddb45b5f10eadedc60c',false,'v',true,'private'),\n ('_authority_metadata_binding_target_hold_v1(text,text,integer,integer,integer)','4eeac424b7a8640fa1c917ff350ba17b8948a016da5414732845fcecac4b5bfe',false,'v',true,'private'),\n ('_authority_metadata_binding_prepare_v1(text,text,text,jsonb,jsonb,text,text,jsonb,text[],integer,integer,integer)','3fe467184c077e1758c58161b6c2788af05fd2d55824451db914fcf87b700f8a',false,'v',true,'private'),\n ('_authority_metadata_binding_hold_and_replay_v1(jsonb,boolean,text,text,integer,integer,integer)','b118bae47cfc9d0949814689abb002dcae762dc2fe6b4f152602a608466664a9',false,'v',true,'private'),\n ('_authority_metadata_binding_retention_prepare_v1(jsonb,boolean,text,text,integer,integer,integer)','4a37bfc783202b2c57361b0065e4e965c2188a1ebd1d1f47dd01a20092974ed6',false,'v',true,'private'),\n ('_authority_metadata_binding_retention_compile_v1(jsonb,integer)','a0e06f8293409eba482f7beab4f94d58c9e2ee5c7261727a78e18ab40a83037a',false,'v',true,'private'),\n ('_authority_metadata_binding_access_label_requirements_v1(integer,integer)','52050b2d5b9dd4318a0e518c6ddaa92dfee2e14826a4a62333844d903bf6e9a3',false,'v',true,'private'),\n ('_authority_metadata_binding_compile_sources_v1(jsonb,text,text,integer,integer,integer)','7bc9f6439371520dd28bc2b2c4463d52683818c107c7d80e367bd50d576d1608',false,'v',true,'private'),\n ('_authority_metadata_binding_census_v1(text,jsonb,jsonb,jsonb,integer,integer,integer)','f9f93b7b3882de36696f28a307d47c7f29d14eccfd7c0d4d303f6360c316cc72',false,'s',true,'private'),\n ('_authority_metadata_binding_closure_v1(jsonb,jsonb,integer,integer,integer)','f3e1e8aee7434d10c8dadb62be7f4e4610bf2e8b5f8adccdf5efa90da28b7d2c',false,'v',true,'private'),\n ('_authority_metadata_binding_held_replay_v1(integer,integer,integer)','cf7ac0cdb3a39c7fab7e5c31a9a96c92b830a25867cfbf3b13e5a6b7550aec7c',false,'v',true,'private'),\n ('_authority_metadata_binding_member_partition_v1(text,text,text[],jsonb,jsonb,jsonb,integer,integer)','a75fda2675a4eb57e5a8a5b941570a0477d1bec345d0d0f91848c5dd0c27f261',false,'i',true,'private'),\n ('_authority_metadata_binding_old_facts_v1(text,text,text[],jsonb,jsonb,jsonb,integer,integer)','4450fb6e5a8c6aaeabe5efc266f50e7e357eb1254e494880719f572df989ce9b',false,'i',true,'private'),\n ('_authority_metadata_binding_retention_plan_v1(jsonb,jsonb,jsonb,jsonb,text,jsonb,jsonb,integer)','b376fb9389090dd9c12df0113a2258a7a29f38d8be9a3fb7d813348f6cb7c48d',false,'i',true,'private'),\n ('authority_binding_update_labels_prepare_v1(text,text,text,jsonb,jsonb,text,text,jsonb,integer,integer,integer)','f82f2956fc6a687b145376a042a3a0b8a4d3a477ecf31cb6833f86708a1c7368',true,'v',true,'export'),\n ('authority_binding_update_labels_inputs_v1(jsonb,text,text,integer,integer,integer)','00b779f0cae7a276034048b58cec3558315a65ebe346746bd19579cc99698582',true,'v',true,'export'),\n ('authority_binding_update_labels_reserve_v1(jsonb,text,text,integer,integer,integer)','889933bba2eca875fa4ff4e1c77cebf36bbf8ff784baedaed3b3239b15c71eaf',true,'v',true,'export'),\n ('authority_binding_update_labels_execute_v1(text,jsonb,text,text,integer,integer,integer)','e61671f4d1772bdd1d1b8837866ba639e3b45e42014ee7c7e844655fb5d5b281',true,'v',true,'export'),\n ('_authority_binding_protected_update_origin_v1(text)','997d19ce45d65ead246f227eaeb2aa8c8f36271b4977553233525a565f946e67',false,'v',true,'private'),\n ('_authority_binding_protected_update_guard_v1(jsonb,jsonb,text,text)','21f5440ef4336b733f50a0b54c28b9b6e116986afad68913f5eb6c54e650f85c',false,'v',true,'private'),"
 ],
 [
  "19cfed40338c316cb237302c773ebfe10a28cf21199f45573825e5f40091db4e",
  "8cd2a079ab9d1f5aad69d9f5d47ce4486f063b396f2246ef1e4f07d5a9ff5f62"
 ]
]$cascade_edits$::jsonb),
        ('_authority_full_contract_storage_v3()','5a7545d1dafe0a547f6ad4887c22d010f398b2ccf457d676731597d0cf5878b4','cd9f79bfd4f14e75b7a7eea9c8fb3fe046656ad57e31594b8668ae229fe722f1',
         $cascade_edits$[
 [
  "549b68b4222679fafec0f7dea484364e13c82e5defcc35671f0c80f044824956",
  "7b17141f739e66016f6be6dbecbfc43dbdb513c9ad3f03e98eea88e864a3f60c"
 ]
]$cascade_edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','a180da5d9cff6f343d707fa2da055ee03fc9094ba9b60a599822c49245f6cdc1','a08a7a8d32fea740eb32ced246f12b372a0630f55bda03a3e9553e6819cca8a4',
         $cascade_edits$[
 [
  "aa0a6c18307e165cd2079363f25637ebd289a632bbcc19ce72393203327a40b8",
  "e872f1c0170be6633afd5909c634d06cc298132318b8df4cd33bc09addd2e50a"
 ],
 [
  "1c2960bb7f4005079d0670831df40bfbdfca6504f07b308ec5d19e039ecf4491",
  "739b43651166bb179e5114b74fe458a50fd20f6d014b360eb86deb6fa38082cd"
 ],
 [
  "549b68b4222679fafec0f7dea484364e13c82e5defcc35671f0c80f044824956",
  "7b17141f739e66016f6be6dbecbfc43dbdb513c9ad3f03e98eea88e864a3f60c"
 ],
 [
  "5a7545d1dafe0a547f6ad4887c22d010f398b2ccf457d676731597d0cf5878b4",
  "cd9f79bfd4f14e75b7a7eea9c8fb3fe046656ad57e31594b8668ae229fe722f1"
 ]
]$cascade_edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','39cb09791fa27cda2a60443585594132a31bd52b85f63ff7ae27cc6f27401707','b7dc9e394f72e4c344c20f8f3f54526c9fce3a6c76d9d221eb15a3bbb293bdcd',
         $cascade_edits$[
 [
  "1c2960bb7f4005079d0670831df40bfbdfca6504f07b308ec5d19e039ecf4491",
  "739b43651166bb179e5114b74fe458a50fd20f6d014b360eb86deb6fa38082cd"
 ],
 [
  "5a7545d1dafe0a547f6ad4887c22d010f398b2ccf457d676731597d0cf5878b4",
  "cd9f79bfd4f14e75b7a7eea9c8fb3fe046656ad57e31594b8668ae229fe722f1"
 ]
]$cascade_edits$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','59e5d94fb2fa86f5422936c16fbea15d120bb8c874c2d9a87d58a9229e72212f','aa872d763317c6dd59c63904eda7e66336ee83912bc1548053dd3ad2c1ec2463',
         $cascade_edits$[
 [
  "39cb09791fa27cda2a60443585594132a31bd52b85f63ff7ae27cc6f27401707",
  "b7dc9e394f72e4c344c20f8f3f54526c9fce3a6c76d9d221eb15a3bbb293bdcd"
 ]
]$cascade_edits$::jsonb)
    ) AS edits(signature,before_hash,after_hash,body_edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'binding update predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.body_edits) LOOP
            needle:=edit->>0;
            IF octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'binding update edit ambiguous for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
            RAISE EXCEPTION 'binding update installed body differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
           IS DISTINCT FROM item.after_hash THEN
            RAISE EXCEPTION 'binding update installed catalog differs for %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding update storage differs' USING ERRCODE='55000';
    END IF;
END;
$binding_update$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $binding_update$
DECLARE item record; edit jsonb; fn regprocedure; original text; body text; definition text; marker text; needle text;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','aa872d763317c6dd59c63904eda7e66336ee83912bc1548053dd3ad2c1ec2463','59e5d94fb2fa86f5422936c16fbea15d120bb8c874c2d9a87d58a9229e72212f',
         $cascade_edits$[
 [
  "b7dc9e394f72e4c344c20f8f3f54526c9fce3a6c76d9d221eb15a3bbb293bdcd",
  "39cb09791fa27cda2a60443585594132a31bd52b85f63ff7ae27cc6f27401707"
 ]
]$cascade_edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','b7dc9e394f72e4c344c20f8f3f54526c9fce3a6c76d9d221eb15a3bbb293bdcd','39cb09791fa27cda2a60443585594132a31bd52b85f63ff7ae27cc6f27401707',
         $cascade_edits$[
 [
  "cd9f79bfd4f14e75b7a7eea9c8fb3fe046656ad57e31594b8668ae229fe722f1",
  "5a7545d1dafe0a547f6ad4887c22d010f398b2ccf457d676731597d0cf5878b4"
 ],
 [
  "739b43651166bb179e5114b74fe458a50fd20f6d014b360eb86deb6fa38082cd",
  "1c2960bb7f4005079d0670831df40bfbdfca6504f07b308ec5d19e039ecf4491"
 ]
]$cascade_edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','a08a7a8d32fea740eb32ced246f12b372a0630f55bda03a3e9553e6819cca8a4','a180da5d9cff6f343d707fa2da055ee03fc9094ba9b60a599822c49245f6cdc1',
         $cascade_edits$[
 [
  "cd9f79bfd4f14e75b7a7eea9c8fb3fe046656ad57e31594b8668ae229fe722f1",
  "5a7545d1dafe0a547f6ad4887c22d010f398b2ccf457d676731597d0cf5878b4"
 ],
 [
  "7b17141f739e66016f6be6dbecbfc43dbdb513c9ad3f03e98eea88e864a3f60c",
  "549b68b4222679fafec0f7dea484364e13c82e5defcc35671f0c80f044824956"
 ],
 [
  "739b43651166bb179e5114b74fe458a50fd20f6d014b360eb86deb6fa38082cd",
  "1c2960bb7f4005079d0670831df40bfbdfca6504f07b308ec5d19e039ecf4491"
 ],
 [
  "e872f1c0170be6633afd5909c634d06cc298132318b8df4cd33bc09addd2e50a",
  "aa0a6c18307e165cd2079363f25637ebd289a632bbcc19ce72393203327a40b8"
 ]
]$cascade_edits$::jsonb),
        ('_authority_full_contract_storage_v3()','cd9f79bfd4f14e75b7a7eea9c8fb3fe046656ad57e31594b8668ae229fe722f1','5a7545d1dafe0a547f6ad4887c22d010f398b2ccf457d676731597d0cf5878b4',
         $cascade_edits$[
 [
  "7b17141f739e66016f6be6dbecbfc43dbdb513c9ad3f03e98eea88e864a3f60c",
  "549b68b4222679fafec0f7dea484364e13c82e5defcc35671f0c80f044824956"
 ]
]$cascade_edits$::jsonb),
        ('_authority_crud_storage_v3()','7b17141f739e66016f6be6dbecbfc43dbdb513c9ad3f03e98eea88e864a3f60c','549b68b4222679fafec0f7dea484364e13c82e5defcc35671f0c80f044824956',
         $cascade_edits$[
 [
  "8cd2a079ab9d1f5aad69d9f5d47ce4486f063b396f2246ef1e4f07d5a9ff5f62",
  "19cfed40338c316cb237302c773ebfe10a28cf21199f45573825e5f40091db4e"
 ],
 [
  " ('authority_binding_create_protected_insert_v1(text)','040df7d637e341e3d4949741e34674c31ba87f74ce89c602f32626528241ff99',true,'v',true,'export'),\n ('_authority_metadata_binding_early_source_v1(integer,text,text,integer,integer)','556f1b0d73ff24437493ff7809f5fe253d25155e90ecac5368b44eb02a746b74',false,'v',true,'private'),\n ('_authority_metadata_binding_held_source_v1(integer,text,text,integer,integer)','dc2c13d2bd01282453fe004ccb5fbd130f824da0561e6c058ebf3b5ef98282c7',false,'v',true,'private'),\n ('_authority_metadata_binding_discovery_fence_v1(jsonb)','7570cc693dcbcfac4860bf784ca63a299507fb1546200d86f543028b452a26e2',false,'v',true,'private'),\n ('_authority_metadata_binding_source_locks_v1(jsonb,jsonb,jsonb,integer,boolean)','4035c4e32fba7537a93b9048b181f8a755bccf4442af36fbd3a237431c70d932',false,'v',true,'private'),\n ('_authority_metadata_binding_stash_v1(jsonb)','4f3ed4bad536418b5f04ec2274b755a53137666c45ab34f7a11c90686e432511',false,'v',true,'private'),\n ('_authority_metadata_binding_stashed_v1()','e3e955bbd09d55c48c0d808309f83f8c10c11ae9d2b921c140c13de04e72aff7',false,'v',true,'private'),\n ('_authority_metadata_binding_carry_v1(text,text,jsonb,integer,integer)','02b3ac5f04869ec9c362c6846de9b2203622de4dbc1bcb50dbe235edf7e92979',false,'v',true,'private'),\n ('_authority_metadata_binding_early_frontier_v1(text,text,integer,integer)','59d32d1aed07ad8e12310b1271f6c4760b5a275a7b8adb13c7d0ff63c3b3b489',false,'v',true,'private'),\n ('_authority_metadata_binding_early_walk_v1(jsonb,text,text,integer,integer,integer)','6de640e8b5938c7c878c22b424807b94ead434216c56bb70d506af24b865b5b7',false,'v',true,'private'),\n ('_authority_metadata_binding_held_frontier_v1(text,text,integer,integer)','3577e68ec594ac65dc974c5d265fb20d40470befb4fb4521848f54d44e04f9dd',false,'v',true,'private'),\n ('_authority_metadata_binding_target_v1(text,text,text,jsonb,text,text,integer,integer)','5e1e2cd7667c433e90b436f3b654af78cbb7617d85c2eddb45b5f10eadedc60c',false,'v',true,'private'),\n ('_authority_metadata_binding_target_hold_v1(text,text,integer,integer,integer)','4eeac424b7a8640fa1c917ff350ba17b8948a016da5414732845fcecac4b5bfe',false,'v',true,'private'),\n ('_authority_metadata_binding_prepare_v1(text,text,text,jsonb,jsonb,text,text,jsonb,text[],integer,integer,integer)','3fe467184c077e1758c58161b6c2788af05fd2d55824451db914fcf87b700f8a',false,'v',true,'private'),\n ('_authority_metadata_binding_hold_and_replay_v1(jsonb,boolean,text,text,integer,integer,integer)','b118bae47cfc9d0949814689abb002dcae762dc2fe6b4f152602a608466664a9',false,'v',true,'private'),\n ('_authority_metadata_binding_retention_prepare_v1(jsonb,boolean,text,text,integer,integer,integer)','4a37bfc783202b2c57361b0065e4e965c2188a1ebd1d1f47dd01a20092974ed6',false,'v',true,'private'),\n ('_authority_metadata_binding_retention_compile_v1(jsonb,integer)','a0e06f8293409eba482f7beab4f94d58c9e2ee5c7261727a78e18ab40a83037a',false,'v',true,'private'),\n ('_authority_metadata_binding_access_label_requirements_v1(integer,integer)','52050b2d5b9dd4318a0e518c6ddaa92dfee2e14826a4a62333844d903bf6e9a3',false,'v',true,'private'),\n ('_authority_metadata_binding_compile_sources_v1(jsonb,text,text,integer,integer,integer)','7bc9f6439371520dd28bc2b2c4463d52683818c107c7d80e367bd50d576d1608',false,'v',true,'private'),\n ('_authority_metadata_binding_census_v1(text,jsonb,jsonb,jsonb,integer,integer,integer)','f9f93b7b3882de36696f28a307d47c7f29d14eccfd7c0d4d303f6360c316cc72',false,'s',true,'private'),\n ('_authority_metadata_binding_closure_v1(jsonb,jsonb,integer,integer,integer)','f3e1e8aee7434d10c8dadb62be7f4e4610bf2e8b5f8adccdf5efa90da28b7d2c',false,'v',true,'private'),\n ('_authority_metadata_binding_held_replay_v1(integer,integer,integer)','cf7ac0cdb3a39c7fab7e5c31a9a96c92b830a25867cfbf3b13e5a6b7550aec7c',false,'v',true,'private'),\n ('_authority_metadata_binding_member_partition_v1(text,text,text[],jsonb,jsonb,jsonb,integer,integer)','a75fda2675a4eb57e5a8a5b941570a0477d1bec345d0d0f91848c5dd0c27f261',false,'i',true,'private'),\n ('_authority_metadata_binding_old_facts_v1(text,text,text[],jsonb,jsonb,jsonb,integer,integer)','4450fb6e5a8c6aaeabe5efc266f50e7e357eb1254e494880719f572df989ce9b',false,'i',true,'private'),\n ('_authority_metadata_binding_retention_plan_v1(jsonb,jsonb,jsonb,jsonb,text,jsonb,jsonb,integer)','b376fb9389090dd9c12df0113a2258a7a29f38d8be9a3fb7d813348f6cb7c48d',false,'i',true,'private'),\n ('authority_binding_update_labels_prepare_v1(text,text,text,jsonb,jsonb,text,text,jsonb,integer,integer,integer)','f82f2956fc6a687b145376a042a3a0b8a4d3a477ecf31cb6833f86708a1c7368',true,'v',true,'export'),\n ('authority_binding_update_labels_inputs_v1(jsonb,text,text,integer,integer,integer)','00b779f0cae7a276034048b58cec3558315a65ebe346746bd19579cc99698582',true,'v',true,'export'),\n ('authority_binding_update_labels_reserve_v1(jsonb,text,text,integer,integer,integer)','889933bba2eca875fa4ff4e1c77cebf36bbf8ff784baedaed3b3239b15c71eaf',true,'v',true,'export'),\n ('authority_binding_update_labels_execute_v1(text,jsonb,text,text,integer,integer,integer)','e61671f4d1772bdd1d1b8837866ba639e3b45e42014ee7c7e844655fb5d5b281',true,'v',true,'export'),\n ('_authority_binding_protected_update_origin_v1(text)','997d19ce45d65ead246f227eaeb2aa8c8f36271b4977553233525a565f946e67',false,'v',true,'private'),\n ('_authority_binding_protected_update_guard_v1(jsonb,jsonb,text,text)','21f5440ef4336b733f50a0b54c28b9b6e116986afad68913f5eb6c54e650f85c',false,'v',true,'private'),",
  " ('authority_binding_create_protected_insert_v1(text)','040df7d637e341e3d4949741e34674c31ba87f74ce89c602f32626528241ff99',true,'v',true,'export'),"
 ],
 [
  "e872f1c0170be6633afd5909c634d06cc298132318b8df4cd33bc09addd2e50a",
  "aa0a6c18307e165cd2079363f25637ebd289a632bbcc19ce72393203327a40b8"
 ]
]$cascade_edits$::jsonb),
        ('authority_protocol_grant_runtime(regrole)','8cd2a079ab9d1f5aad69d9f5d47ce4486f063b396f2246ef1e4f07d5a9ff5f62','19cfed40338c316cb237302c773ebfe10a28cf21199f45573825e5f40091db4e',
            jsonb_build_array(jsonb_build_array($prior$  'authority_binding_create_protected_insert_v1(text)',
  'authority_binding_update_labels_prepare_v1(text,text,text,jsonb,jsonb,text,text,jsonb,integer,integer,integer)',
  'authority_binding_update_labels_inputs_v1(jsonb,text,text,integer,integer,integer)',
  'authority_binding_update_labels_reserve_v1(jsonb,text,text,integer,integer,integer)',
  'authority_binding_update_labels_execute_v1(text,jsonb,text,text,integer,integer,integer)',$prior$,$next$  'authority_binding_create_protected_insert_v1(text)',$next$))),
        ('authority_access_label_storage_valid_v1()','739b43651166bb179e5114b74fe458a50fd20f6d014b360eb86deb6fa38082cd','1c2960bb7f4005079d0670831df40bfbdfca6504f07b308ec5d19e039ecf4491',
            jsonb_build_array(jsonb_build_array($prior$e872f1c0170be6633afd5909c634d06cc298132318b8df4cd33bc09addd2e50a$prior$,$next$aa0a6c18307e165cd2079363f25637ebd289a632bbcc19ce72393203327a40b8$next$))),
        ('access_labels_immutable_v1()','e872f1c0170be6633afd5909c634d06cc298132318b8df4cd33bc09addd2e50a','aa0a6c18307e165cd2079363f25637ebd289a632bbcc19ce72393203327a40b8',
            jsonb_build_array(jsonb_build_array($prior$ IF TG_RELID='kaname.access_bindings'::regclass AND TG_NAME='access_labels_immutable'
  AND pg_trigger_depth()=1
  AND current_user::regrole=(SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid='kaname.authority_writer_protocol'::regclass) THEN
  PERFORM kaname._authority_binding_protected_update_guard_v1(to_jsonb(OLD),to_jsonb(NEW),OLD.xmin::text,OLD.ctid::text);
  RETURN NEW;
 END IF;
 SELECT c.relowner$prior$,$next$ SELECT c.relowner$next$)))
    ) AS edits(signature,before_hash,after_hash,body_edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'binding update predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.body_edits) LOOP
            needle:=edit->>0;
            IF octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'binding update edit ambiguous for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
            RAISE EXCEPTION 'binding update installed body differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
           IS DISTINCT FROM item.after_hash THEN
            RAISE EXCEPTION 'binding update installed catalog differs for %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding update storage differs' USING ERRCODE='55000';
    END IF;
END;
$binding_update$;
-- +goose StatementEnd

DROP FUNCTION kaname._authority_binding_protected_update_guard_v1(jsonb,jsonb,text,text);
DROP FUNCTION kaname._authority_binding_protected_update_origin_v1(text);
DROP FUNCTION kaname.authority_binding_update_labels_execute_v1(text,jsonb,text,text,integer,integer,integer);
DROP FUNCTION kaname.authority_binding_update_labels_reserve_v1(jsonb,text,text,integer,integer,integer);
DROP FUNCTION kaname.authority_binding_update_labels_inputs_v1(jsonb,text,text,integer,integer,integer);
DROP FUNCTION kaname.authority_binding_update_labels_prepare_v1(text,text,text,jsonb,jsonb,text,text,jsonb,integer,integer,integer);
DROP FUNCTION kaname._authority_metadata_binding_retention_plan_v1(jsonb,jsonb,jsonb,jsonb,text,jsonb,jsonb,integer);
DROP FUNCTION kaname._authority_metadata_binding_old_facts_v1(text,text,text[],jsonb,jsonb,jsonb,integer,integer);
DROP FUNCTION kaname._authority_metadata_binding_member_partition_v1(text,text,text[],jsonb,jsonb,jsonb,integer,integer);
DROP FUNCTION kaname._authority_metadata_binding_held_replay_v1(integer,integer,integer);
DROP FUNCTION kaname._authority_metadata_binding_closure_v1(jsonb,jsonb,integer,integer,integer);
DROP FUNCTION kaname._authority_metadata_binding_census_v1(text,jsonb,jsonb,jsonb,integer,integer,integer);
DROP FUNCTION kaname._authority_metadata_binding_compile_sources_v1(jsonb,text,text,integer,integer,integer);
DROP FUNCTION kaname._authority_metadata_binding_access_label_requirements_v1(integer,integer);
DROP FUNCTION kaname._authority_metadata_binding_retention_compile_v1(jsonb,integer);
DROP FUNCTION kaname._authority_metadata_binding_retention_prepare_v1(jsonb,boolean,text,text,integer,integer,integer);
DROP FUNCTION kaname._authority_metadata_binding_hold_and_replay_v1(jsonb,boolean,text,text,integer,integer,integer);
DROP FUNCTION kaname._authority_metadata_binding_prepare_v1(text,text,text,jsonb,jsonb,text,text,jsonb,text[],integer,integer,integer);
DROP FUNCTION kaname._authority_metadata_binding_target_hold_v1(text,text,integer,integer,integer);
DROP FUNCTION kaname._authority_metadata_binding_target_v1(text,text,text,jsonb,text,text,integer,integer);
DROP FUNCTION kaname._authority_metadata_binding_held_frontier_v1(text,text,integer,integer);
DROP FUNCTION kaname._authority_metadata_binding_early_walk_v1(jsonb,text,text,integer,integer,integer);
DROP FUNCTION kaname._authority_metadata_binding_early_frontier_v1(text,text,integer,integer);
DROP FUNCTION kaname._authority_metadata_binding_carry_v1(text,text,jsonb,integer,integer);
DROP FUNCTION kaname._authority_metadata_binding_stashed_v1();
DROP FUNCTION kaname._authority_metadata_binding_stash_v1(jsonb);
DROP FUNCTION kaname._authority_metadata_binding_source_locks_v1(jsonb,jsonb,jsonb,integer,boolean);
DROP FUNCTION kaname._authority_metadata_binding_discovery_fence_v1(jsonb);
DROP FUNCTION kaname._authority_metadata_binding_held_source_v1(integer,text,text,integer,integer);
DROP FUNCTION kaname._authority_metadata_binding_early_source_v1(integer,text,text,integer,integer);
