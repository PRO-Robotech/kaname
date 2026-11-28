-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Seal every roleless scope binding and its normalized recipients before Apply and Grant.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- Keep both singleton and foreign-cluster range scans on roleless rows.
CREATE INDEX access_bindings_roleless_scope_idx ON kaname.access_bindings(resource_type,resource_id)
 WHERE role_id IS NULL;

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_resource_first_registration_relation_hold_v1(
 p_sources jsonb,p_rows integer,p_reads integer
) RETURNS TABLE(logical_rows integer,logical_reads integer)
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $relations$
DECLARE
 proof jsonb;manifest jsonb;cert jsonb;authority jsonb;issuer jsonb;custody jsonb;topology jsonb;
 v_project text;v_account text;invoker oid;axis record;item record;readback record;guarded regclass;
 stage oid;locks integer;expected jsonb;by_tuple jsonb;valid boolean;n integer;observed integer;
 token_bad constant text:=U&'[:#*\0001-\0020\007F-\00A0\1680\2000-\200A\2028\2029\202F\205F\3000]';
 comparison text;statement text;tuple_key text;wanted text;row_data jsonb;row_text text;
 root jsonb;subjects jsonb;normalized jsonb;first_pair jsonb;primary_subject jsonb;result jsonb;
 axis_receipts jsonb:='[]';roots jsonb[]:=ARRAY[]::jsonb[];bindings jsonb[]:=ARRAY[]::jsonb[];
 subject_total integer:=0;input_bytes bigint:=0;pos integer:=0;
BEGIN
 PERFORM kaname.authority_protocol_require_owner();
 logical_rows:=48;logical_reads:=20;
 IF p_rows IS NULL OR p_rows NOT BETWEEN logical_rows AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN logical_reads AND 4096
  OR pg_column_size(p_sources)>67108864 THEN RAISE EXCEPTION 'roleless source budget exceeded' USING ERRCODE='54000';END IF;
 IF jsonb_typeof(p_sources) IS DISTINCT FROM 'object' OR p_sources-ARRAY['scopes','subjects']<>'{}'::jsonb
  OR jsonb_typeof(p_sources->'scopes') IS DISTINCT FROM 'array' OR jsonb_typeof(p_sources->'subjects') IS DISTINCT FROM 'array' THEN
  RAISE EXCEPTION 'roleless source inventory malformed' USING ERRCODE='42501';END IF;
 IF jsonb_array_length(p_sources->'scopes')<>4 THEN RAISE EXCEPTION 'roleless scope inventory incomplete' USING ERRCODE='42501';END IF;
 IF jsonb_array_length(p_sources->'subjects')>16384 THEN RAISE EXCEPTION 'roleless subject inventory too large' USING ERRCODE='54000';END IF;
 proof:=kaname._authority_access_label_generation_latch_require_v1(false);
 IF proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'kind' IS DISTINCT FROM 'resource'
  OR proof->>'purpose' IS DISTINCT FROM 'participant' OR proof->>'consumer_profile' IS DISTINCT FROM 'resource_pending'
  OR proof->>'consumer_finalized' IS DISTINCT FROM 'false' THEN
  RAISE EXCEPTION 'roleless custody requires signed global prewait' USING ERRCODE='42501';END IF;
 stage:=to_regclass('pg_temp.kaname_authority_resource_manifest');
 IF stage IS NULL OR NOT EXISTS(SELECT FROM pg_class c WHERE c.oid=stage AND c.relnamespace=pg_my_temp_schema()
  AND c.relkind='r' AND c.relpersistence='t' AND c.relowner=current_user::regrole) THEN
  RAISE EXCEPTION 'roleless manifest unavailable' USING ERRCODE='42501';END IF;
 SELECT jsonb_array_length(m.held_relations)+jsonb_array_length(m.held_advisory) INTO STRICT locks
 FROM ONLY pg_temp.kaname_authority_resource_manifest m WHERE m.state='prepared' AND m.decision_at IS NULL
  AND (m.nonce,m.backend,m.transaction_id,m.invoker_oid::text)=(proof->>'nonce',proof->>'backend',proof->>'transaction_id',proof->>'invoker_oid');
 IF locks IS NULL OR locks NOT BETWEEN 1 AND 4352 OR logical_rows+locks>p_rows OR logical_reads+locks>p_reads THEN
  RAISE EXCEPTION 'roleless manifest budget exceeded' USING ERRCODE='54000';END IF;
 logical_rows:=logical_rows+locks;logical_reads:=logical_reads+locks;
 manifest:=kaname._authority_resource_manifest_v2();cert:=manifest->'registration_certificate';authority:=manifest->'registration_authority';
 issuer:=authority->'initial_issuer_population';custody:=authority->'initial_role_custody';topology:=authority->'initial_topology_hold';
 v_project:=cert#>>'{command,parent_project_id}';v_account:=cert#>>'{command,parent_account_id}';
 IF manifest->>'state' IS DISTINCT FROM 'prepared' OR manifest->>'decision_at' IS NOT NULL
  OR manifest#>'{intent,Action}' IS DISTINCT FROM '1'::jsonb OR manifest->'writes' IS DISTINCT FROM '[]'::jsonb
  OR jsonb_typeof(cert->'initial_access_labels') IS DISTINCT FROM 'object' OR cert->'initial_access_labels'='{}'::jsonb
  OR cert->'initial_access_labels' IS DISTINCT FROM manifest#>'{intent,InitialAccessLabels}'
  OR cert->'initial_access_labels' IS DISTINCT FROM authority#>'{initial_label_hold,access_labels}'
  OR authority ? 'initial_relation_custody' OR jsonb_typeof(issuer->'population') IS DISTINCT FROM 'object'
  OR (issuer->'nonce',issuer->'backend',issuer->'transaction_id') IS DISTINCT FROM (proof->'nonce',proof->'backend',proof->'transaction_id')
  OR (issuer->'actor',issuer->'service',issuer->'object_type',issuer->'object_id')
    IS DISTINCT FROM (cert->'actor',cert->'service',cert->'object_type',cert->'object_id')
  OR (custody->'nonce',custody->'backend',custody->'transaction_id',custody->'actor')
    IS DISTINCT FROM (proof->'nonce',proof->'backend',proof->'transaction_id',cert->'actor')
  OR v_project IS NULL OR v_project NOT LIKE 'prj%' OR octet_length(v_project)>16384 OR v_project COLLATE "C" ~ token_bad
  OR v_account IS NULL OR v_account NOT LIKE 'acc%' OR octet_length(v_account)>16384 OR v_account COLLATE "C" ~ token_bad
  OR topology->>'project_id' IS DISTINCT FROM v_project
  OR topology->>'account_id' IS DISTINCT FROM v_account OR topology->>'cluster_id' IS DISTINCT FROM 'cluster_root'
  OR NOT coalesce(manifest->'binding_epoch_share_scopes' ? '',false)
  OR NOT coalesce(manifest->'binding_epoch_write_scopes' ? v_account,false)
  OR jsonb_typeof((manifest#>'{epoch_lock_witness,binding_after}')->'') IS DISTINCT FROM 'array'
  OR jsonb_typeof((manifest#>'{epoch_lock_witness,binding_after}')->v_account) IS DISTINCT FROM 'array' THEN
  RAISE EXCEPTION 'roleless custody requires exact held registration' USING ERRCODE='42501';END IF;
 PERFORM kaname._authority_resource_preheld_key_v2(1262569297,'',false);
 PERFORM kaname._authority_resource_preheld_key_v2(1262569297,v_account,true);

 -- GLOBAL excludes other signed writers and the BEFORE STATEMENT guard of
 -- compatibility writers. Actual tuple lockers are acquired separately NOWAIT.
 invoker:=(proof->>'invoker_oid')::oid;
 FOREACH guarded IN ARRAY ARRAY['kaname.access_bindings'::regclass,'kaname.access_binding_subjects'::regclass] LOOP
  IF NOT EXISTS(SELECT FROM pg_class c JOIN pg_trigger t ON t.tgrelid=c.oid
   WHERE c.oid=guarded AND c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p'
    AND NOT (c.relrowsecurity OR c.relforcerowsecurity OR c.relispartition OR c.relhasrules)
    AND NOT EXISTS(SELECT FROM pg_inherits h WHERE h.inhparent=c.oid OR h.inhrelid=c.oid)
    AND has_table_privilege(invoker,c.oid,'SELECT') AND t.tgname='authority_protocol_statement'
    AND t.tgfoid='kaname.authority_protocol_statement_guard()'::regprocedure AND t.tgtype=62 AND t.tgenabled='O'
    AND NOT t.tgisinternal AND t.tgqual IS NULL AND t.tgnargs=0 AND t.tgattr=''::int2vector) THEN
   RAISE EXCEPTION 'roleless source reader or guard differs' USING ERRCODE='42501';END IF;
 END LOOP;
 IF NOT EXISTS(SELECT FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid JOIN pg_am a ON a.oid=c.relam
  WHERE i.indrelid='kaname.access_bindings'::regclass AND c.oid=to_regclass('kaname.access_bindings_roleless_scope_idx')
   AND a.amname='btree' AND i.indisvalid AND i.indisready AND i.indislive AND i.indexprs IS NULL
   AND i.indnkeyatts=2 AND i.indnatts=2 AND pg_get_indexdef(c.oid,1,true)='resource_type'
   AND pg_get_indexdef(c.oid,2,true)='resource_id' AND pg_get_expr(i.indpred,i.indrelid) IN ('(role_id IS NULL)','role_id IS NULL')
   AND EXISTS(SELECT FROM pg_attribute a WHERE a.attrelid=i.indrelid AND a.attname='resource_id' AND a.attnotnull AND NOT a.attisdropped)) THEN
  RAISE EXCEPTION 'roleless scope index or coordinate differs' USING ERRCODE='42501';END IF;

 FOR axis IN SELECT * FROM (VALUES (0,53,'project',v_project,3),(1,53,'account',v_account,2),
  (2,53,'cluster','cluster_root',1),(3,54,'cluster','cluster_root',1)) a(pos,kind,typ,id,tier) ORDER BY a.pos LOOP
  expected:=p_sources->'scopes'->axis.pos;
  IF expected-'states' IS DISTINCT FROM jsonb_build_object('kind',axis.kind,'type',axis.typ,'id',axis.id,'projection','')
   OR jsonb_typeof(expected->'states') IS DISTINCT FROM 'array' THEN
   RAISE EXCEPTION 'roleless scope coordinate differs' USING ERRCODE='42501';END IF;
  n:=jsonb_array_length(expected->'states');
  -- Include proposal traversal, physical comparison, a surplus sentinel and
  -- two ordered index ranges for the complement of the singleton cluster ID.
  logical_rows:=logical_rows+4*n+2;logical_reads:=logical_reads+CASE WHEN axis.kind=54 THEN 3 ELSE 2 END;
  IF logical_rows>p_rows OR logical_reads>p_reads THEN RAISE EXCEPTION 'roleless scope rows exceed budget' USING ERRCODE='54000';END IF;
  SELECT coalesce(jsonb_object_agg(k||']',raw) FILTER (WHERE k IS NOT NULL),'{}'),count(DISTINCT k)=n
   AND coalesce(bool_and(k IS NOT NULL AND (prev IS NULL OR prev COLLATE "C"<raw COLLATE "C")),true)
  INTO by_tuple,valid FROM (
   SELECT v#>>'{}' AS raw,lag(v#>>'{}') OVER (ORDER BY ord) AS prev,
    CASE WHEN jsonb_typeof(v)='string' THEN substring(v#>>'{}' FROM $tuple$^(\["[0-9]+", "\([0-9]+,[0-9]+\)"), $tuple$) END AS k
   FROM jsonb_array_elements(expected->'states') WITH ORDINALITY AS entries(v,ord)
  ) r;
  IF valid IS DISTINCT FROM true THEN RAISE EXCEPTION 'roleless scope witnesses malformed' USING ERRCODE='42501';END IF;
  observed:=0;
  FOREACH comparison IN ARRAY (CASE WHEN axis.kind=54 THEN ARRAY['<','>'] ELSE ARRAY['='] END) LOOP
   statement:=format('SELECT b AS binding,b.xmin::text AS xmin,b.ctid::text AS tid FROM ONLY kaname.access_bindings b
    WHERE b.role_id IS NULL AND b.resource_type=$1 AND b.resource_id %s $2 LIMIT $3 FOR SHARE OF b NOWAIT',comparison);
   FOR item IN EXECUTE statement USING axis.typ,axis.id,n+1-observed LOOP
    observed:=observed+1;tuple_key:=jsonb_build_array(item.xmin,item.tid)::text;wanted:=by_tuple->>tuple_key;
    IF observed>n OR wanted IS NULL THEN RAISE EXCEPTION 'roleless scope population changed' USING ERRCODE='P1034';END IF;
    row_data:=to_jsonb(item.binding);row_text:=jsonb_build_array(item.xmin,item.tid,row_data)::text;
    input_bytes:=input_bytes+octet_length(row_text)+octet_length(row_data::text);
    IF input_bytes>8388608 THEN RAISE EXCEPTION 'roleless binding byte limit exceeded' USING ERRCODE='54000';END IF;
    IF row_text COLLATE "C" IS DISTINCT FROM wanted COLLATE "C" THEN RAISE EXCEPTION 'roleless binding changed' USING ERRCODE='P1034';END IF;
    IF coalesce(row_data->>'id','')='' OR octet_length(row_data->>'id')>16384 OR (row_data->>'id') COLLATE "C" ~ token_bad
     OR coalesce(row_data->>'status','') NOT IN ('ACTIVE','PENDING','REVOKED') THEN
     RAISE EXCEPTION 'roleless binding identity or status invalid' USING ERRCODE='42501';END IF;
    IF row_data->>'status'='REVOKED' THEN CONTINUE;END IF;
    IF axis.kind<>53 OR (row_data->'resource_type',row_data->'resource_id') IS DISTINCT FROM (to_jsonb(axis.typ),to_jsonb(axis.id))
     OR (row_data->>'scope')::integer IS DISTINCT FROM axis.tier
     OR row_data->'revoked_at' IS DISTINCT FROM 'null'::jsonb OR row_data->'is_system' IS DISTINCT FROM 'true'::jsonb
     OR coalesce(row_data->>'granted_relation','')='' OR octet_length(row_data->>'granted_relation')>16384
     OR (row_data->>'granted_relation') COLLATE "C" ~ token_bad OR jsonb_typeof(row_data->'target') IS DISTINCT FROM 'object'
     OR ((row_data->'target') ? 'allInScope' AND jsonb_typeof(row_data#>'{target,allInScope}') IS DISTINCT FROM 'boolean')
     OR ((row_data->'target') ? 'resources' AND row_data#>'{target,resources}' IS DISTINCT FROM '[]'::jsonb) THEN
     RAISE EXCEPTION 'noncanonical roleless binding on scope' USING ERRCODE='42501';END IF;
    IF cardinality(roots)>=16384 THEN RAISE EXCEPTION 'roleless binding count exceeds effect budget' USING ERRCODE='54000';END IF;
    roots:=array_append(roots,jsonb_build_object('id',row_data->'id','type',axis.typ,'scope_id',axis.id,
     'relation',row_data->'granted_relation','status',row_data->'status','expires_at',row_data->'expires_at',
     'xmin',item.xmin,'tid',item.tid,'primary_subject',jsonb_build_array(row_data->'subject_type',row_data->'subject_id')));
   END LOOP;
  END LOOP;
  IF observed<>n THEN RAISE EXCEPTION 'roleless scope population changed' USING ERRCODE='P1034';END IF;
  axis_receipts:=axis_receipts||jsonb_build_array((expected-'states')||jsonb_build_object('count',n,
   'states_sha256',encode(sha256(convert_to((expected->'states')::text,'UTF8')),'hex')));
 END LOOP;

 IF cardinality(roots)<>jsonb_array_length(p_sources->'subjects') THEN
  RAISE EXCEPTION 'roleless subject predicates incomplete' USING ERRCODE='42501';END IF;
 FOR root IN SELECT r FROM unnest(roots) r ORDER BY (r->>'id') COLLATE "C" LOOP
  expected:=p_sources->'subjects'->pos;pos:=pos+1;
  IF expected-'states' IS DISTINCT FROM jsonb_build_object('kind',9,'type','binding','id',root->'id','projection','')
   OR jsonb_typeof(expected->'states') IS DISTINCT FROM 'array' THEN
   RAISE EXCEPTION 'roleless subject predicate differs' USING ERRCODE='42501';END IF;
  n:=jsonb_array_length(expected->'states');
  IF n=0 THEN RAISE EXCEPTION 'roleless recipient set is empty' USING ERRCODE='42501';END IF;
  subject_total:=subject_total+n;
  logical_rows:=logical_rows+6*n+3;logical_reads:=logical_reads+5;
  IF n>32 OR subject_total>16384 OR logical_rows>p_rows OR logical_reads>p_reads THEN
   RAISE EXCEPTION 'roleless recipient budget exceeded' USING ERRCODE='54000';END IF;
  IF EXISTS(SELECT FROM (SELECT v,lag(v) OVER (ORDER BY ord) AS prev
   FROM jsonb_array_elements(expected->'states') WITH ORDINALITY AS entries(v,ord)) seq
   WHERE jsonb_typeof(v)<>'string' OR (prev#>>'{}') COLLATE "C">=(v#>>'{}') COLLATE "C") THEN
   RAISE EXCEPTION 'roleless subject witnesses malformed' USING ERRCODE='42501';END IF;
  SELECT count(*)::integer INTO observed FROM (SELECT 1 FROM ONLY kaname.access_binding_subjects s
   WHERE s.binding_id=root->>'id' LIMIT (n+1) FOR SHARE OF s NOWAIT) locked;
  IF observed<>n THEN RAISE EXCEPTION 'roleless subject population changed' USING ERRCODE='P1034';END IF;
  SELECT * INTO STRICT readback FROM kaname._authority_resource_source_wait_v2(expected,false,n,1);
  IF readback.logical_rows IS DISTINCT FROM n OR readback.logical_reads IS DISTINCT FROM 1 THEN
   RAISE EXCEPTION 'roleless subject source changed' USING ERRCODE='P1034';END IF;
  subjects:=readback.held_rows;primary_subject:=root->'primary_subject';
  SELECT count(DISTINCT ord)=n AND count(DISTINCT (typ COLLATE "C",id COLLATE "C"))=n AND
   bool_and((ord>=0 AND b_id COLLATE "C"=root->>'id' AND scope_type COLLATE "C"=root->>'type' AND scope_id COLLATE "C"=root->>'scope_id') IS TRUE),
   jsonb_agg(jsonb_build_object('type',typ,'id',id,'ordinal',ord,'xmin',xmin_value,'tid',tid_value) ORDER BY ord)
  INTO valid,normalized FROM (
   SELECT child#>>'{data,binding_id}' AS b_id,child#>>'{data,subject_type}' AS typ,child#>>'{data,subject_id}' AS id,
    (child#>>'{data,ordinal}')::integer AS ord,child#>>'{data,resource_type}' AS scope_type,
    child#>>'{data,resource_id}' AS scope_id,child->'xmin' AS xmin_value,child->'tid' AS tid_value
   FROM jsonb_array_elements(subjects) AS c(child)
  ) s;
  first_pair:=jsonb_build_array(normalized#>'{0,type}',normalized#>'{0,id}');
  IF valid IS DISTINCT FROM true OR ((coalesce(primary_subject->>0,'')<>'' OR coalesce(primary_subject->>1,'')<>'') AND first_pair IS DISTINCT FROM primary_subject) THEN
   RAISE EXCEPTION 'roleless normalized recipient set differs' USING ERRCODE='42501';END IF;
  IF EXISTS(SELECT FROM jsonb_array_elements(normalized) AS sub(x)
   WHERE coalesce(x->>'type','') NOT IN ('user','service_account','group','system_class') OR coalesce(x->>'id','')=''
    OR octet_length(x->>'id')>64 OR (x->>'id') COLLATE "C" ~ token_bad
    OR (x->>'type'='system_class' AND x->>'id' NOT IN ('anonymous','authenticated'))) THEN
   RAISE EXCEPTION 'roleless recipient invalid' USING ERRCODE='42501';END IF;
  bindings:=array_append(bindings,(root-'primary_subject')||jsonb_build_object('recipients',normalized,
   'subject_states_sha256',encode(sha256(convert_to((expected->'states')::text,'UTF8')),'hex')));
 END LOOP;

 result:=jsonb_build_object('scopes',axis_receipts,'bindings',bindings,'recipient_count',subject_total,
  'nonce',proof->'nonce','backend',proof->'backend','transaction_id',proof->'transaction_id','invoker_oid',proof->'invoker_oid',
  'actor',cert->'actor','service',cert->'service','object_type',cert->'object_type','object_id',cert->'object_id',
  'project_id',v_project,'account_id',v_account,'cluster_id','cluster_root');
 UPDATE ONLY pg_temp.kaname_authority_resource_manifest m
 SET registration_authority=m.registration_authority||jsonb_build_object('initial_relation_custody',result)
 WHERE m.state='prepared' AND m.decision_at IS NULL AND m.nonce=proof->>'nonce' AND m.intent=manifest->'intent'
  AND m.registration_certificate=cert AND m.registration_authority=authority AND m.writes='[]'::jsonb;
 IF NOT FOUND THEN RAISE EXCEPTION 'roleless source receipt already consumed' USING ERRCODE='42501';END IF;
 RETURN NEXT;
EXCEPTION WHEN lock_not_available THEN RAISE EXCEPTION 'roleless source busy' USING ERRCODE='40001';
END;
$relations$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE fn regprocedure:='kaname._authority_resource_first_registration_relation_hold_v1(jsonb,integer,integer)'::regprocedure;grantee record;
BEGIN
 FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
  CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
  LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
  EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
   CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE format('%I',grantee.rolname) END);
 END LOOP;
END;
$acl$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $storage$
DECLARE item record;fn regprocedure;original text;body text;definition text;marker text;edit jsonb;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('_authority_resource_registration_direct_prepare_v2(jsonb,integer,integer)',
         '9133b1e236f2bc6dec058ad147e61f5e09f2065da1182f62da6dea5e3c975a5f',
         '4be824f0caebd5c427edfcd159f59e39f367ff3c8ef0c1dd057056bf51adcd32',
         jsonb_build_array(
          jsonb_build_array($was$initial_sources jsonb;label_proof jsonb;topology_proof record;holder_proof record;role_proof record;$was$,$becomes$initial_sources jsonb;label_proof jsonb;topology_proof record;holder_proof record;role_proof record;relation_proof record;$becomes$),
          jsonb_build_array($was$initial_sources ?& ARRAY['absence','scopes','named','topology','holders','roles']$was$,$becomes$initial_sources ?& ARRAY['absence','scopes','named','topology','holders','roles','relations']$becomes$),
          jsonb_build_array($was$initial_sources-ARRAY['absence','scopes','named','topology','holders','roles']$was$,$becomes$initial_sources-ARRAY['absence','scopes','named','topology','holders','roles','relations']$becomes$),
          jsonb_build_array($was$  used_rows:=used_rows+role_proof.logical_rows;used_reads:=used_reads+role_proof.logical_reads;$was$,$becomes$  used_rows:=used_rows+role_proof.logical_rows;used_reads:=used_reads+role_proof.logical_reads;
  SELECT * INTO STRICT relation_proof FROM kaname._authority_resource_first_registration_relation_hold_v1(
   initial_sources->'relations',p_rows-used_rows,p_reads-used_reads);
  used_rows:=used_rows+relation_proof.logical_rows;used_reads:=used_reads+relation_proof.logical_reads;$becomes$))),
        ('_authority_crud_storage_v3()',
         '8582030461d753b894229fdfc5f44af81b93493cd4d7f1752488a60bb46bed79',
         '623fb65a7c4eec0556bc028459fef23d81d51a691defdbe7a3acc54f9e681af1',
         jsonb_build_array(
          jsonb_build_array($was$9133b1e236f2bc6dec058ad147e61f5e09f2065da1182f62da6dea5e3c975a5f$was$,$becomes$4be824f0caebd5c427edfcd159f59e39f367ff3c8ef0c1dd057056bf51adcd32$becomes$),
          jsonb_build_array($was$ IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;$was$,$becomes$ IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT FROM pg_catalog.pg_proc p WHERE p.oid=to_regprocedure('kaname._authority_resource_first_registration_relation_hold_v1(jsonb,integer,integer)')
  AND p.prokind='f' AND p.proowner=owner_oid AND p.prorettype='record'::regtype AND p.proretset
  AND NOT p.proisstrict AND NOT p.prosecdef AND p.provolatile='v' AND p.provariadic=0 AND p.pronargdefaults=0
  AND p.pronargs=3 AND p.proargmodes=ARRAY['i','i','i','t','t']::"char"[]
  AND p.proallargtypes=ARRAY['jsonb'::regtype,'integer'::regtype,'integer'::regtype,'integer'::regtype,'integer'::regtype]::oid[]
  AND p.proargnames=ARRAY['p_sources','p_rows','p_reads','logical_rows','logical_reads']
  AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']) THEN RETURN false;END IF;$becomes$),
          jsonb_build_array($was$ ('_authority_resource_first_registration_role_hold_v1(jsonb,integer,integer)','d7ae31036863cc805419e5c1dd097603d5cc26a8ec756528ddc361780a5c997f',false,'v',true,'private'),$was$,$becomes$ ('_authority_resource_first_registration_relation_hold_v1(jsonb,integer,integer)','45631f3b896ca51c6b82918e1dd788cfcdd3a1f51714e9ebc9c2e49cb040a02d',false,'v',true,'private'),
 ('_authority_resource_first_registration_role_hold_v1(jsonb,integer,integer)','d7ae31036863cc805419e5c1dd097603d5cc26a8ec756528ddc361780a5c997f',false,'v',true,'private'),$becomes$))),
        ('_authority_full_contract_storage_v3()',
         'b0851346a196932c81893fdf3a0f9e562488e8223779e59d9ab3ba9203903c65',
         '190cab7605391d2252a59f3c6c4ea6b504749106d5f6a85744db2deae1b7d28a',
         jsonb_build_array(
          jsonb_build_array($was$8582030461d753b894229fdfc5f44af81b93493cd4d7f1752488a60bb46bed79$was$,$becomes$623fb65a7c4eec0556bc028459fef23d81d51a691defdbe7a3acc54f9e681af1$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'e18ccb57a5f16af84e9dc8f4829ecd8dd28a996ce7786d167eb7abc397fa92e6',
         '033e6f137dae1dbe78ea06d2f235ce881a44e53511cf0e32c086cd3f21bfd1ff',
         jsonb_build_array(
          jsonb_build_array($was$8582030461d753b894229fdfc5f44af81b93493cd4d7f1752488a60bb46bed79$was$,$becomes$623fb65a7c4eec0556bc028459fef23d81d51a691defdbe7a3acc54f9e681af1$becomes$),
          jsonb_build_array($was$b0851346a196932c81893fdf3a0f9e562488e8223779e59d9ab3ba9203903c65$was$,$becomes$190cab7605391d2252a59f3c6c4ea6b504749106d5f6a85744db2deae1b7d28a$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         'e7938e209099ffe1523507f18103ef367227c44e7082510b18570cfc20d18123',
         '373a625d303b5b1ca3c7121dc3d43b221fc06add62ba5340beb138bc45f4784c',
         jsonb_build_array(
          jsonb_build_array($was$b0851346a196932c81893fdf3a0f9e562488e8223779e59d9ab3ba9203903c65$was$,$becomes$190cab7605391d2252a59f3c6c4ea6b504749106d5f6a85744db2deae1b7d28a$becomes$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         'bcd73561d216fdabd5c198812ee33043315ac4f0c2e6e70fd8b1ac1f543a81d8',
         'c0128f29b076843bdb78b7cfd480b0d0b1b8294506d160363fcf7b387c5b9952',
         jsonb_build_array(
          jsonb_build_array($was$e7938e209099ffe1523507f18103ef367227c44e7082510b18570cfc20d18123$was$,$becomes$373a625d303b5b1ca3c7121dc3d43b221fc06add62ba5340beb138bc45f4784c$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration roleless scope predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration roleless scope replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration roleless scope body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration roleless scope installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration roleless scope storage graph differs' USING ERRCODE='55000';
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
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         'c0128f29b076843bdb78b7cfd480b0d0b1b8294506d160363fcf7b387c5b9952',
         'bcd73561d216fdabd5c198812ee33043315ac4f0c2e6e70fd8b1ac1f543a81d8',
         jsonb_build_array(
          jsonb_build_array($was$373a625d303b5b1ca3c7121dc3d43b221fc06add62ba5340beb138bc45f4784c$was$,$becomes$e7938e209099ffe1523507f18103ef367227c44e7082510b18570cfc20d18123$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '373a625d303b5b1ca3c7121dc3d43b221fc06add62ba5340beb138bc45f4784c',
         'e7938e209099ffe1523507f18103ef367227c44e7082510b18570cfc20d18123',
         jsonb_build_array(
          jsonb_build_array($was$190cab7605391d2252a59f3c6c4ea6b504749106d5f6a85744db2deae1b7d28a$was$,$becomes$b0851346a196932c81893fdf3a0f9e562488e8223779e59d9ab3ba9203903c65$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '033e6f137dae1dbe78ea06d2f235ce881a44e53511cf0e32c086cd3f21bfd1ff',
         'e18ccb57a5f16af84e9dc8f4829ecd8dd28a996ce7786d167eb7abc397fa92e6',
         jsonb_build_array(
          jsonb_build_array($was$190cab7605391d2252a59f3c6c4ea6b504749106d5f6a85744db2deae1b7d28a$was$,$becomes$b0851346a196932c81893fdf3a0f9e562488e8223779e59d9ab3ba9203903c65$becomes$),
          jsonb_build_array($was$623fb65a7c4eec0556bc028459fef23d81d51a691defdbe7a3acc54f9e681af1$was$,$becomes$8582030461d753b894229fdfc5f44af81b93493cd4d7f1752488a60bb46bed79$becomes$))),
        ('_authority_full_contract_storage_v3()',
         '190cab7605391d2252a59f3c6c4ea6b504749106d5f6a85744db2deae1b7d28a',
         'b0851346a196932c81893fdf3a0f9e562488e8223779e59d9ab3ba9203903c65',
         jsonb_build_array(
          jsonb_build_array($was$623fb65a7c4eec0556bc028459fef23d81d51a691defdbe7a3acc54f9e681af1$was$,$becomes$8582030461d753b894229fdfc5f44af81b93493cd4d7f1752488a60bb46bed79$becomes$))),
        ('_authority_crud_storage_v3()',
         '623fb65a7c4eec0556bc028459fef23d81d51a691defdbe7a3acc54f9e681af1',
         '8582030461d753b894229fdfc5f44af81b93493cd4d7f1752488a60bb46bed79',
         jsonb_build_array(
          jsonb_build_array($was$ ('_authority_resource_first_registration_relation_hold_v1(jsonb,integer,integer)','45631f3b896ca51c6b82918e1dd788cfcdd3a1f51714e9ebc9c2e49cb040a02d',false,'v',true,'private'),
 ('_authority_resource_first_registration_role_hold_v1(jsonb,integer,integer)','d7ae31036863cc805419e5c1dd097603d5cc26a8ec756528ddc361780a5c997f',false,'v',true,'private'),$was$,$becomes$ ('_authority_resource_first_registration_role_hold_v1(jsonb,integer,integer)','d7ae31036863cc805419e5c1dd097603d5cc26a8ec756528ddc361780a5c997f',false,'v',true,'private'),$becomes$),
          jsonb_build_array($was$ IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT FROM pg_catalog.pg_proc p WHERE p.oid=to_regprocedure('kaname._authority_resource_first_registration_relation_hold_v1(jsonb,integer,integer)')
  AND p.prokind='f' AND p.proowner=owner_oid AND p.prorettype='record'::regtype AND p.proretset
  AND NOT p.proisstrict AND NOT p.prosecdef AND p.provolatile='v' AND p.provariadic=0 AND p.pronargdefaults=0
  AND p.pronargs=3 AND p.proargmodes=ARRAY['i','i','i','t','t']::"char"[]
  AND p.proallargtypes=ARRAY['jsonb'::regtype,'integer'::regtype,'integer'::regtype,'integer'::regtype,'integer'::regtype]::oid[]
  AND p.proargnames=ARRAY['p_sources','p_rows','p_reads','logical_rows','logical_reads']
  AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']) THEN RETURN false;END IF;$was$,$becomes$ IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;$becomes$),
          jsonb_build_array($was$4be824f0caebd5c427edfcd159f59e39f367ff3c8ef0c1dd057056bf51adcd32$was$,$becomes$9133b1e236f2bc6dec058ad147e61f5e09f2065da1182f62da6dea5e3c975a5f$becomes$))),
        ('_authority_resource_registration_direct_prepare_v2(jsonb,integer,integer)',
         '4be824f0caebd5c427edfcd159f59e39f367ff3c8ef0c1dd057056bf51adcd32',
         '9133b1e236f2bc6dec058ad147e61f5e09f2065da1182f62da6dea5e3c975a5f',
         jsonb_build_array(
          jsonb_build_array($was$  used_rows:=used_rows+role_proof.logical_rows;used_reads:=used_reads+role_proof.logical_reads;
  SELECT * INTO STRICT relation_proof FROM kaname._authority_resource_first_registration_relation_hold_v1(
   initial_sources->'relations',p_rows-used_rows,p_reads-used_reads);
  used_rows:=used_rows+relation_proof.logical_rows;used_reads:=used_reads+relation_proof.logical_reads;$was$,$becomes$  used_rows:=used_rows+role_proof.logical_rows;used_reads:=used_reads+role_proof.logical_reads;$becomes$),
          jsonb_build_array($was$initial_sources-ARRAY['absence','scopes','named','topology','holders','roles','relations']$was$,$becomes$initial_sources-ARRAY['absence','scopes','named','topology','holders','roles']$becomes$),
          jsonb_build_array($was$initial_sources ?& ARRAY['absence','scopes','named','topology','holders','roles','relations']$was$,$becomes$initial_sources ?& ARRAY['absence','scopes','named','topology','holders','roles']$becomes$),
          jsonb_build_array($was$initial_sources jsonb;label_proof jsonb;topology_proof record;holder_proof record;role_proof record;relation_proof record;$was$,$becomes$initial_sources jsonb;label_proof jsonb;topology_proof record;holder_proof record;role_proof record;$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration roleless scope predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration roleless scope replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration roleless scope body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration roleless scope installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration roleless scope storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$storage$;
-- +goose StatementEnd

DROP FUNCTION kaname._authority_resource_first_registration_relation_hold_v1(jsonb,integer,integer);
DROP INDEX kaname.access_bindings_roleless_scope_idx;
