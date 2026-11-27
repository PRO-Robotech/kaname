-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Owner receipt for the complete active actor producer cohort before the clock.
-- Existing body and Grant transitions continue to use their original contract.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- The seven-column PK serves individual rechecks. These disjoint count
-- ranges use the active kind prefix or all three keys for a service account.
CREATE INDEX producer_source_receipt_active_issuer ON kaname.producer_source_receipt
 USING btree(kind,subject_type,subject_id) WHERE active;

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_resource_first_registration_cohort_v1(
 p_intent jsonb,p_proof jsonb,p_phase jsonb,p_epochs jsonb,p_epoch_count integer,p_rows integer,p_reads integer,
 p_used_rows integer,p_used_reads integer
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $cohort$
DECLARE
 op text:=p_phase->>'op';
 auth record;
 source jsonb;
 basis jsonb;
 progress jsonb;
 sealed jsonb;
 mark oid:=to_regclass('pg_temp.kaname_authority_first_registration_executor');
 pair jsonb;
 actor text;
 total integer;
 seen integer;
 n integer;
 actual integer;
 epoch_keys text[];
 cursor_key text;
 digest_text text;
 page_hash text;
 valid boolean;
 rows_left integer:=p_rows;
 reads_left integer:=p_reads;
 row_limit integer:=p_rows;
 read_limit integer:=p_reads;
 used_rows integer:=p_used_rows+8;
 used_reads integer:=p_used_reads+4;
BEGIN
 -- Only the existing issuer facade calls this helper, after checking its signed
 -- prepared GLOBAL header. Require the paired prewait, including its closed marker.
 IF jsonb_typeof(p_phase) IS DISTINCT FROM 'object' OR op IS NULL OR op NOT IN ('start','page','finish') THEN
  RAISE EXCEPTION 'invalid producer cohort operation' USING ERRCODE='22023';
 END IF;
 IF used_rows>row_limit OR used_reads>read_limit THEN
  RAISE EXCEPTION 'producer cohort header budget exceeded' USING ERRCODE='54000';
 END IF;
 IF mark IS NULL OR NOT EXISTS(SELECT FROM pg_catalog.pg_class t WHERE t.oid=mark AND t.relnamespace=pg_my_temp_schema()
  AND t.relkind='r' AND t.relpersistence='t' AND t.relowner=current_user::regrole) THEN
  RAISE EXCEPTION 'producer cohort requires enrolled prewait storage' USING ERRCODE='42501';
 END IF;
 SELECT jsonb_build_object('executor_oid',e.executor_oid,'executor_name',e.executor_name,
   'runtime_oid',e.runtime_oid,'runtime_name',e.runtime_name) AS pair,
  e.cohort_basis AS basis,e.cohort_progress AS progress,
  m.registration_authority->'initial_issuer_population' AS source,
  m.registration_authority ? 'initial_producer_cohort' AS sealed,
  m.registration_certificate->>'actor' AS actor INTO STRICT auth
 FROM ONLY pg_temp.kaname_authority_first_registration_executor e
 JOIN ONLY kaname.authority_role_actor_login a ON a.singleton AND
  (a.role_oid,a.role_name,a.runtime_oid,a.runtime_name)=(e.executor_oid,e.executor_name,e.runtime_oid,e.runtime_name)
 JOIN ONLY pg_temp.kaname_authority_resource_manifest m
  ON (m.nonce,m.backend,m.transaction_id,m.invoker_oid)=(e.nonce::text,e.backend::text,e.transaction_id::text,e.executor_oid)
 WHERE e.singleton AND NOT e.prewait_open AND e.backend=pg_backend_pid()
  AND e.transaction_id=pg_current_xact_id_if_assigned() AND e.nonce::text=p_proof->>'nonce'
  AND e.executor_oid::text=p_proof->>'invoker_oid' AND e.executor_name=session_user AND e.runtime_oid<>e.executor_oid
  AND m.state='prepared' AND m.decision_at IS NULL AND m.intent=p_intent
  AND m.mode='global' AND m.consumer_profile='resource_pending' AND m.writes='[]'::jsonb
  AND jsonb_typeof(m.registration_authority->'initial_role_custody')='object';
 source:=auth.source;basis:=auth.basis;progress:=auth.progress;actor:=auth.actor;pair:=auth.pair;
 IF auth.sealed IS DISTINCT FROM false OR actor IS NULL OR actor='' OR actor ~ '[#*]'
  OR source->>'actor' IS DISTINCT FROM actor OR source->>'nonce' IS DISTINCT FROM p_proof->>'nonce' THEN
  RAISE EXCEPTION 'producer cohort attempt differs' USING ERRCODE='42501';
 END IF;

 IF op='start' THEN
  IF basis IS NOT NULL OR progress IS NOT NULL OR jsonb_typeof(p_epochs) IS DISTINCT FROM 'object'
   OR p_epoch_count IS NULL OR p_epoch_count NOT BETWEEN 1 AND 4096
   OR jsonb_typeof(p_phase->'count') IS DISTINCT FROM 'number'
   OR (p_phase->>'count') !~ '^[0-9]{1,6}$'
   OR p_phase IS DISTINCT FROM jsonb_build_object('op','start','count',p_phase->'count') THEN
   RAISE EXCEPTION 'invalid producer cohort start' USING ERRCODE='22023';
  END IF;
  total:=(p_phase->>'count')::integer;
  used_rows:=used_rows+total+10;used_reads:=used_reads+4;
  IF used_rows>row_limit OR used_reads>read_limit THEN
   RAISE EXCEPTION 'producer cohort census budget exceeded' USING ERRCODE='54000';
  END IF;
  -- The RR enumerator reads the same physical cohort. Inheritance would
  -- expand its source beyond the seven-column PK of this locked relation.
  IF EXISTS(SELECT FROM pg_catalog.pg_inherits i WHERE i.inhparent='kaname.producer_source_receipt'::regclass
    OR i.inhrelid='kaname.producer_source_receipt'::regclass) THEN
   RAISE EXCEPTION 'producer receipt inheritance differs' USING ERRCODE='42501';
  END IF;
  IF NOT EXISTS(SELECT FROM pg_catalog.pg_locks l WHERE l.pid=pg_backend_pid()
   AND l.locktype='relation' AND l.relation='kaname.producer_source_receipt'::regclass AND l.granted)
   OR NOT EXISTS(SELECT FROM pg_catalog.pg_index i
    JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid JOIN pg_catalog.pg_am a ON a.oid=c.relam
    WHERE i.indrelid='kaname.producer_source_receipt'::regclass
     AND i.indexrelid=to_regclass('kaname.producer_source_receipt_active_issuer')
     AND i.indisready AND i.indisvalid AND i.indislive AND i.indnkeyatts=3 AND i.indnatts=3
     AND i.indexprs IS NULL AND a.amname='btree' AND pg_get_expr(i.indpred,i.indrelid)='active'
     AND pg_get_indexdef(c.oid,1,true)='kind' AND pg_get_indexdef(c.oid,2,true)='subject_type'
     AND pg_get_indexdef(c.oid,3,true)='subject_id') THEN
   RAISE EXCEPTION 'producer cohort source or index unavailable' USING ERRCODE='42501';
  END IF;
  -- The active partial index covers each disjoint range. A single surplus
  -- row disproves the proposal. Neither range materializes receipt payloads.
  SELECT count(*)::integer INTO actual FROM (
   SELECT 1 FROM (
    SELECT 1 FROM ONLY kaname.producer_source_receipt r
     WHERE r.active AND r.kind='registration_owner' AND r.subject_type='service_account' AND r.subject_id=actor
    UNION ALL
    SELECT 1 FROM ONLY kaname.producer_source_receipt r WHERE r.active AND r.kind='publication'
   ) cohort LIMIT (total+1)
  ) bounded;
  IF actual<>total THEN
   RAISE EXCEPTION 'producer cohort cardinality changed' USING ERRCODE='P1034';
  END IF;
  basis:=jsonb_build_object('population_receipt',source,'enrollment',pair,'compared_epochs',p_epochs,'count',total,
   'model_id',p_proof->'model_id','catalog_id',p_proof->'catalog_id','projector_version',p_proof->'projector_version');
  seen:=0;cursor_key:='';digest_text:=encode(sha256(convert_to('registration-producer-cohort-v1','UTF8')),'hex');
 ELSE
  IF p_epochs IS NOT NULL OR p_epoch_count IS NOT NULL OR jsonb_typeof(progress) IS DISTINCT FROM 'object'
   OR basis->'population_receipt' IS DISTINCT FROM source OR basis->'enrollment' IS DISTINCT FROM pair THEN
   RAISE EXCEPTION 'producer cohort has no matching start' USING ERRCODE='42501';
  END IF;
  total:=(basis->>'count')::integer;seen:=(progress->>'seen')::integer;
  cursor_key:=progress->>'cursor';digest_text:=progress->>'digest';
  rows_left:=(progress->>'rows_left')::integer;reads_left:=(progress->>'reads_left')::integer;
  row_limit:=least(row_limit,rows_left);read_limit:=least(read_limit,reads_left);
  IF used_rows>row_limit OR used_reads>read_limit THEN
   RAISE EXCEPTION 'producer cohort attempt budget exceeded' USING ERRCODE='54000';
  END IF;
  IF op='page' THEN
   IF jsonb_typeof(p_phase->'entries') IS DISTINCT FROM 'array' THEN
    RAISE EXCEPTION 'invalid producer cohort page' USING ERRCODE='22023';
   END IF;
   n:=jsonb_array_length(p_phase->'entries');
   IF n<>least(256,total-seen) OR n<1 OR (p_phase-'entries') IS DISTINCT FROM jsonb_build_object('op','page','offset',seen) THEN
    RAISE EXCEPTION 'producer cohort page out of order' USING ERRCODE='42501';
   END IF;
   -- Reserve traversal, ordered comparison, point probes and hash aggregation
   -- before expanding even one entry. Never retain a complete producer inventory.
   used_rows:=used_rows+6*n;used_reads:=used_reads+1;
   IF used_rows>row_limit OR used_reads>read_limit THEN
    RAISE EXCEPTION 'producer cohort page budget exceeded' USING ERRCODE='54000';
   END IF;
   WITH inputs AS MATERIALIZED (
    SELECT v->0 AS k,v->1 AS expected,ordinal,
     CASE WHEN jsonb_typeof(v) IS DISTINCT FROM 'array' THEN false
      WHEN jsonb_array_length(v)<>2 OR jsonb_typeof(v->0) IS DISTINCT FROM 'array'
       OR jsonb_typeof(v->1) IS DISTINCT FROM 'array' THEN false
      WHEN jsonb_array_length(v->0)<>7 OR jsonb_array_length(v->1)<>3 THEN false
      ELSE jsonb_typeof(v#>'{1,0}')='string' AND jsonb_typeof(v#>'{1,1}')='string'
       AND jsonb_typeof(v#>'{1,2}')='object'
       AND NOT EXISTS(SELECT FROM jsonb_array_elements(v->0) AS parts(part) WHERE jsonb_typeof(part)<>'string')
     END AS shape
    FROM jsonb_array_elements(p_phase->'entries') WITH ORDINALITY AS entry(v,ordinal)
   ), ordered AS (
    SELECT i.*,lag(i.k::text,1,cursor_key) OVER (ORDER BY i.ordinal) AS previous FROM inputs i
   ), matched AS (
    SELECT o.*,found.k AS actual_key,found.state
    FROM ordered o LEFT JOIN LATERAL (
     SELECT jsonb_build_array(r.kind,r.module,r.object_type,r.object_id,r.relation,r.subject_type,r.subject_id) AS k,
      jsonb_build_array(r.xmin::text,r.ctid::text,to_jsonb(r)) AS state
     FROM ONLY kaname.producer_source_receipt r
     WHERE o.shape AND (r.kind,r.module,r.object_type,r.object_id,r.relation,r.subject_type,r.subject_id)=
      (o.k->>0,o.k->>1,o.k->>2,o.k->>3,o.k->>4,o.k->>5,o.k->>6)
      AND r.active AND ((r.kind='registration_owner' AND r.subject_type='service_account' AND r.subject_id=actor)
       OR r.kind='publication')
     LIMIT 2
    ) found ON true
   )
   SELECT count(*)::integer,bool_and(shape AND actual_key IS NOT NULL AND actual_key IS NOT DISTINCT FROM k
     AND state IS NOT DISTINCT FROM expected AND (k::text COLLATE "C")>(previous COLLATE "C")),
    max(k::text COLLATE "C"),
    encode(sha256(convert_to(string_agg(encode(sha256(convert_to(state::text,'UTF8')),'hex'),
      '' ORDER BY ordinal),'UTF8')),'hex')
   INTO actual,valid,cursor_key,page_hash FROM matched;
   IF actual<>n OR valid IS DISTINCT FROM true OR page_hash IS NULL THEN
    RAISE EXCEPTION 'producer cohort keys or receipt states changed' USING ERRCODE='P1034';
   END IF;
   digest_text:=encode(sha256(convert_to(digest_text||page_hash,'UTF8')),'hex');
   seen:=seen+n;
  ELSE
   IF p_phase IS DISTINCT FROM jsonb_build_object('op','finish','offset',total) OR seen<>total THEN
    RAISE EXCEPTION 'producer cohort coverage incomplete' USING ERRCODE='42501';
   END IF;
   -- The facade already charged verification of the held locks on finish.
   -- The stored map certifies these compared keys, not policy-plan discovery.
   n:=(progress->>'epoch_count')::integer;
   used_rows:=used_rows+6*n+1;used_reads:=used_reads+3;
   IF used_rows>row_limit OR used_reads>read_limit THEN
    RAISE EXCEPTION 'producer cohort finish budget exceeded' USING ERRCODE='54000';
   END IF;
   SELECT array_agg(k ORDER BY k COLLATE "C") INTO epoch_keys FROM jsonb_object_keys(basis->'compared_epochs') k;
   IF cardinality(epoch_keys) IS DISTINCT FROM n
    OR kaname.authority_policy_epoch_read(epoch_keys) IS DISTINCT FROM basis->'compared_epochs' THEN
    RAISE EXCEPTION 'producer cohort issuer epochs changed' USING ERRCODE='P1034';
   END IF;
   sealed:=basis||jsonb_build_object('digest',digest_text,'pages',(total+255)/256);
  END IF;
 END IF;

 IF op='start' THEN
  n:=p_epoch_count;
 ELSE
  n:=(progress->>'epoch_count')::integer;
 END IF;
 progress:=jsonb_build_object('seen',seen,'cursor',cursor_key,'digest',digest_text,'epoch_count',n,
  'rows_left',rows_left-used_rows,'reads_left',reads_left-used_reads);
 -- The fixed-size cursor is separate from the epoch map. Page advancement
 -- does not rebuild an issuer manifest, a policy map or previous receipt pages.
 IF op='start' THEN
  UPDATE ONLY pg_temp.kaname_authority_first_registration_executor e SET cohort_basis=basis,cohort_progress=progress
   WHERE e.singleton AND NOT e.prewait_open AND e.nonce::text=p_proof->>'nonce'
    AND e.cohort_basis IS NULL AND e.cohort_progress IS NULL;
 ELSE
  UPDATE ONLY pg_temp.kaname_authority_first_registration_executor e SET cohort_progress=progress
   WHERE e.singleton AND NOT e.prewait_open AND e.nonce::text=p_proof->>'nonce' AND e.cohort_progress=auth.progress;
 END IF;
 IF NOT FOUND THEN RAISE EXCEPTION 'producer cohort cursor changed' USING ERRCODE='42501';END IF;
 IF op='finish' THEN
  UPDATE ONLY pg_temp.kaname_authority_resource_manifest m
  SET registration_authority=m.registration_authority||jsonb_build_object('initial_producer_cohort',sealed)
  WHERE m.state='prepared' AND m.decision_at IS NULL AND m.intent=p_intent AND m.nonce=p_proof->>'nonce'
   AND m.backend=p_proof->>'backend' AND m.transaction_id=p_proof->>'transaction_id'
   AND m.invoker_oid::text=p_proof->>'invoker_oid' AND m.writes='[]'::jsonb
   AND m.registration_authority->'initial_issuer_population'=source
   AND NOT (m.registration_authority ? 'initial_producer_cohort');
  IF NOT FOUND THEN RAISE EXCEPTION 'producer cohort manifest changed' USING ERRCODE='42501';END IF;
 END IF;
 RETURN jsonb_build_object('op',op,'count',total,'seen',seen,'digest',digest_text,'rows',used_rows,'reads',used_reads);
END;
$cohort$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE fn regprocedure:='kaname._authority_resource_first_registration_cohort_v1(jsonb,jsonb,jsonb,jsonb,integer,integer,integer,integer,integer)'::regprocedure;grantee record;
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
        ('authority_resource_first_registration_prewait_v1(jsonb,jsonb,text,text,text,integer,integer)',
         'c0f25110345779d43efe2cc4da7cf5770c725325350f8e34712342f1fabf1569',
         '8ed0e497142ed803c597f50189052bbaa7360411e067281ff3f399a62c756451',
         jsonb_build_array(
          jsonb_build_array($was$runtime_name name NOT NULL,prewait_open boolean NOT NULL$was$,$becomes$runtime_name name NOT NULL,prewait_open boolean NOT NULL,cohort_basis jsonb,cohort_progress jsonb$becomes$),
          jsonb_build_array($was$pair.role_oid,pair.role_name,pair.runtime_oid,pair.runtime_name,true);$was$,$becomes$pair.role_oid,pair.role_name,pair.runtime_oid,pair.runtime_name,true,NULL,NULL);$becomes$))),
        ('authority_resource_first_registration_issuer_v1(jsonb,jsonb,text[],jsonb,integer,integer)',
         '07857e27ad3cd73370a173fc2c344cc50cb753f808bcd50df01191a58f930c58',
         '0902c6a39647047282608e354728fc39da3e016e750f7a694450e8b325ae631f',
         jsonb_build_array(
          jsonb_build_array($was$ root:=to_regclass('pg_temp.kaname_authority_resource_manifest');$was$,$becomes$ -- A bound Go parameter is an inline JSONB datum. Check size before any
 -- operation that reads its container. A compressed SQL datum has no
 -- reliable uncompressed size in pg_column_size; reject it before detoasting.
 IF p_expected IS NOT NULL AND p_keys IS NULL AND p_epochs IS NULL AND
  (pg_column_size(p_expected)>2097152 OR pg_column_compression(p_expected) IS NOT NULL) THEN
  RAISE EXCEPTION 'producer cohort request exceeds the page byte budget' USING ERRCODE='54000';
 END IF;
 root:=to_regclass('pg_temp.kaname_authority_resource_manifest');$becomes$),
          jsonb_build_array($was$ keys:=cardinality(p_keys);$was$,$becomes$ IF p_expected ? 'producer_cohort' AND p_keys IS NULL AND p_epochs IS NULL THEN
  IF p_expected IS DISTINCT FROM jsonb_build_object('producer_cohort',p_expected->'producer_cohort')
   OR coalesce(p_expected#>>'{producer_cohort,op}','') NOT IN ('page','finish') THEN
   RAISE EXCEPTION 'invalid producer cohort continuation' USING ERRCODE='22023';
  END IF;
  IF p_expected#>>'{producer_cohort,op}'='finish' THEN
   used_rows:=used_rows+lock_count+2;used_reads:=used_reads+lock_count+2;
   IF used_rows>p_rows OR used_reads>p_reads THEN RAISE EXCEPTION 'producer cohort locks budget exceeded' USING ERRCODE='54000';END IF;
   PERFORM kaname._authority_resource_manifest_v2();
  END IF;
  RETURN jsonb_build_object('relations',header.relations,'advisory',header.advisory) ||
   kaname._authority_resource_first_registration_cohort_v1(p_intent,proof,p_expected->'producer_cohort',
    NULL,NULL,p_rows,p_reads,used_rows,used_reads);
 END IF;
 keys:=cardinality(p_keys);$becomes$),
          jsonb_build_array($was$ RETURN jsonb_build_object('equal',kaname.authority_policy_epoch_read(p_keys) IS NOT DISTINCT FROM p_epochs,$was$,$becomes$ IF p_expected ? 'producer_cohort' THEN
  IF p_expected#>>'{producer_cohort,op}' IS DISTINCT FROM 'start' THEN
   RAISE EXCEPTION 'invalid producer cohort issuer start' USING ERRCODE='22023';
  END IF;
  IF kaname.authority_policy_epoch_read(p_keys) IS DISTINCT FROM p_epochs THEN
   RAISE EXCEPTION 'producer cohort issuer epochs changed' USING ERRCODE='P1034';
  END IF;
  RETURN jsonb_build_object('equal',true,'relations',header.relations,'advisory',header.advisory) ||
   kaname._authority_resource_first_registration_cohort_v1(p_intent,proof,p_expected->'producer_cohort',
    p_epochs,keys,p_rows,p_reads,used_rows,used_reads);
 END IF;
 RETURN jsonb_build_object('equal',kaname.authority_policy_epoch_read(p_keys) IS NOT DISTINCT FROM p_epochs,$becomes$))),
        ('_authority_crud_storage_v3()',
         '70c3e60c83bbecd550f8168d8af8bca063154a8f1c28374590b01b9b83b4b945',
         '8582030461d753b894229fdfc5f44af81b93493cd4d7f1752488a60bb46bed79',
         jsonb_build_array(
          jsonb_build_array($was$c0f25110345779d43efe2cc4da7cf5770c725325350f8e34712342f1fabf1569$was$,$becomes$8ed0e497142ed803c597f50189052bbaa7360411e067281ff3f399a62c756451$becomes$),
          jsonb_build_array($was$ ('authority_resource_first_registration_issuer_v1(jsonb,jsonb,text[],jsonb,integer,integer)','07857e27ad3cd73370a173fc2c344cc50cb753f808bcd50df01191a58f930c58',true,'v',true,'role_login'),$was$,$becomes$ ('_authority_resource_first_registration_cohort_v1(jsonb,jsonb,jsonb,jsonb,integer,integer,integer,integer,integer)','d51af59fba6b0bc1a66450583f3f04bba708de59ffa3e86fe91d1dbf857a0c15',false,'v',true,'private'),
 ('authority_resource_first_registration_issuer_v1(jsonb,jsonb,text[],jsonb,integer,integer)','0902c6a39647047282608e354728fc39da3e016e750f7a694450e8b325ae631f',true,'v',true,'role_login'),$becomes$))),
        ('_authority_full_contract_storage_v3()',
         '0d12eb8737de411fd5f677488f60853985ebd62ffd7f6ca962afa6d6cf500f6b',
         'b0851346a196932c81893fdf3a0f9e562488e8223779e59d9ab3ba9203903c65',
         jsonb_build_array(
          jsonb_build_array($was$70c3e60c83bbecd550f8168d8af8bca063154a8f1c28374590b01b9b83b4b945$was$,$becomes$8582030461d753b894229fdfc5f44af81b93493cd4d7f1752488a60bb46bed79$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '8f8241921eddfae53bf08f7021e0a33a9db306a6410c0459f502472fdd5da6eb',
         'e18ccb57a5f16af84e9dc8f4829ecd8dd28a996ce7786d167eb7abc397fa92e6',
         jsonb_build_array(
          jsonb_build_array($was$70c3e60c83bbecd550f8168d8af8bca063154a8f1c28374590b01b9b83b4b945$was$,$becomes$8582030461d753b894229fdfc5f44af81b93493cd4d7f1752488a60bb46bed79$becomes$),
          jsonb_build_array($was$0d12eb8737de411fd5f677488f60853985ebd62ffd7f6ca962afa6d6cf500f6b$was$,$becomes$b0851346a196932c81893fdf3a0f9e562488e8223779e59d9ab3ba9203903c65$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '36eeb158bcfe86aa595091849280e1d0bdf6eee0bedb791fb729b0b1328b0376',
         'e7938e209099ffe1523507f18103ef367227c44e7082510b18570cfc20d18123',
         jsonb_build_array(
          jsonb_build_array($was$0d12eb8737de411fd5f677488f60853985ebd62ffd7f6ca962afa6d6cf500f6b$was$,$becomes$b0851346a196932c81893fdf3a0f9e562488e8223779e59d9ab3ba9203903c65$becomes$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '53e98ba6e6bc38e62b3b345e1170ade0c9e2f95148fb2426e5687321e7228db2',
         'bcd73561d216fdabd5c198812ee33043315ac4f0c2e6e70fd8b1ac1f543a81d8',
         jsonb_build_array(
          jsonb_build_array($was$36eeb158bcfe86aa595091849280e1d0bdf6eee0bedb791fb729b0b1328b0376$was$,$becomes$e7938e209099ffe1523507f18103ef367227c44e7082510b18570cfc20d18123$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration producer cohort predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration producer cohort replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration producer cohort body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration producer cohort installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration producer cohort storage graph differs' USING ERRCODE='55000';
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
         'bcd73561d216fdabd5c198812ee33043315ac4f0c2e6e70fd8b1ac1f543a81d8',
         '53e98ba6e6bc38e62b3b345e1170ade0c9e2f95148fb2426e5687321e7228db2',
         jsonb_build_array(
          jsonb_build_array($was$e7938e209099ffe1523507f18103ef367227c44e7082510b18570cfc20d18123$was$,$becomes$36eeb158bcfe86aa595091849280e1d0bdf6eee0bedb791fb729b0b1328b0376$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         'e7938e209099ffe1523507f18103ef367227c44e7082510b18570cfc20d18123',
         '36eeb158bcfe86aa595091849280e1d0bdf6eee0bedb791fb729b0b1328b0376',
         jsonb_build_array(
          jsonb_build_array($was$b0851346a196932c81893fdf3a0f9e562488e8223779e59d9ab3ba9203903c65$was$,$becomes$0d12eb8737de411fd5f677488f60853985ebd62ffd7f6ca962afa6d6cf500f6b$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'e18ccb57a5f16af84e9dc8f4829ecd8dd28a996ce7786d167eb7abc397fa92e6',
         '8f8241921eddfae53bf08f7021e0a33a9db306a6410c0459f502472fdd5da6eb',
         jsonb_build_array(
          jsonb_build_array($was$b0851346a196932c81893fdf3a0f9e562488e8223779e59d9ab3ba9203903c65$was$,$becomes$0d12eb8737de411fd5f677488f60853985ebd62ffd7f6ca962afa6d6cf500f6b$becomes$),
          jsonb_build_array($was$8582030461d753b894229fdfc5f44af81b93493cd4d7f1752488a60bb46bed79$was$,$becomes$70c3e60c83bbecd550f8168d8af8bca063154a8f1c28374590b01b9b83b4b945$becomes$))),
        ('_authority_full_contract_storage_v3()',
         'b0851346a196932c81893fdf3a0f9e562488e8223779e59d9ab3ba9203903c65',
         '0d12eb8737de411fd5f677488f60853985ebd62ffd7f6ca962afa6d6cf500f6b',
         jsonb_build_array(
          jsonb_build_array($was$8582030461d753b894229fdfc5f44af81b93493cd4d7f1752488a60bb46bed79$was$,$becomes$70c3e60c83bbecd550f8168d8af8bca063154a8f1c28374590b01b9b83b4b945$becomes$))),
        ('_authority_crud_storage_v3()',
         '8582030461d753b894229fdfc5f44af81b93493cd4d7f1752488a60bb46bed79',
         '70c3e60c83bbecd550f8168d8af8bca063154a8f1c28374590b01b9b83b4b945',
         jsonb_build_array(
          jsonb_build_array($was$ ('_authority_resource_first_registration_cohort_v1(jsonb,jsonb,jsonb,jsonb,integer,integer,integer,integer,integer)','d51af59fba6b0bc1a66450583f3f04bba708de59ffa3e86fe91d1dbf857a0c15',false,'v',true,'private'),
 ('authority_resource_first_registration_issuer_v1(jsonb,jsonb,text[],jsonb,integer,integer)','0902c6a39647047282608e354728fc39da3e016e750f7a694450e8b325ae631f',true,'v',true,'role_login'),$was$,$becomes$ ('authority_resource_first_registration_issuer_v1(jsonb,jsonb,text[],jsonb,integer,integer)','07857e27ad3cd73370a173fc2c344cc50cb753f808bcd50df01191a58f930c58',true,'v',true,'role_login'),$becomes$),
          jsonb_build_array($was$8ed0e497142ed803c597f50189052bbaa7360411e067281ff3f399a62c756451$was$,$becomes$c0f25110345779d43efe2cc4da7cf5770c725325350f8e34712342f1fabf1569$becomes$))),
        ('authority_resource_first_registration_issuer_v1(jsonb,jsonb,text[],jsonb,integer,integer)',
         '0902c6a39647047282608e354728fc39da3e016e750f7a694450e8b325ae631f',
         '07857e27ad3cd73370a173fc2c344cc50cb753f808bcd50df01191a58f930c58',
         jsonb_build_array(
          jsonb_build_array($was$ IF p_expected ? 'producer_cohort' THEN
  IF p_expected#>>'{producer_cohort,op}' IS DISTINCT FROM 'start' THEN
   RAISE EXCEPTION 'invalid producer cohort issuer start' USING ERRCODE='22023';
  END IF;
  IF kaname.authority_policy_epoch_read(p_keys) IS DISTINCT FROM p_epochs THEN
   RAISE EXCEPTION 'producer cohort issuer epochs changed' USING ERRCODE='P1034';
  END IF;
  RETURN jsonb_build_object('equal',true,'relations',header.relations,'advisory',header.advisory) ||
   kaname._authority_resource_first_registration_cohort_v1(p_intent,proof,p_expected->'producer_cohort',
    p_epochs,keys,p_rows,p_reads,used_rows,used_reads);
 END IF;
 RETURN jsonb_build_object('equal',kaname.authority_policy_epoch_read(p_keys) IS NOT DISTINCT FROM p_epochs,$was$,$becomes$ RETURN jsonb_build_object('equal',kaname.authority_policy_epoch_read(p_keys) IS NOT DISTINCT FROM p_epochs,$becomes$),
          jsonb_build_array($was$ IF p_expected ? 'producer_cohort' AND p_keys IS NULL AND p_epochs IS NULL THEN
  IF p_expected IS DISTINCT FROM jsonb_build_object('producer_cohort',p_expected->'producer_cohort')
   OR coalesce(p_expected#>>'{producer_cohort,op}','') NOT IN ('page','finish') THEN
   RAISE EXCEPTION 'invalid producer cohort continuation' USING ERRCODE='22023';
  END IF;
  IF p_expected#>>'{producer_cohort,op}'='finish' THEN
   used_rows:=used_rows+lock_count+2;used_reads:=used_reads+lock_count+2;
   IF used_rows>p_rows OR used_reads>p_reads THEN RAISE EXCEPTION 'producer cohort locks budget exceeded' USING ERRCODE='54000';END IF;
   PERFORM kaname._authority_resource_manifest_v2();
  END IF;
  RETURN jsonb_build_object('relations',header.relations,'advisory',header.advisory) ||
   kaname._authority_resource_first_registration_cohort_v1(p_intent,proof,p_expected->'producer_cohort',
    NULL,NULL,p_rows,p_reads,used_rows,used_reads);
 END IF;
 keys:=cardinality(p_keys);$was$,$becomes$ keys:=cardinality(p_keys);$becomes$),
          jsonb_build_array($was$ -- A bound Go parameter is an inline JSONB datum. Check size before any
 -- operation that reads its container. A compressed SQL datum has no
 -- reliable uncompressed size in pg_column_size; reject it before detoasting.
 IF p_expected IS NOT NULL AND p_keys IS NULL AND p_epochs IS NULL AND
  (pg_column_size(p_expected)>2097152 OR pg_column_compression(p_expected) IS NOT NULL) THEN
  RAISE EXCEPTION 'producer cohort request exceeds the page byte budget' USING ERRCODE='54000';
 END IF;
 root:=to_regclass('pg_temp.kaname_authority_resource_manifest');$was$,$becomes$ root:=to_regclass('pg_temp.kaname_authority_resource_manifest');$becomes$))),
        ('authority_resource_first_registration_prewait_v1(jsonb,jsonb,text,text,text,integer,integer)',
         '8ed0e497142ed803c597f50189052bbaa7360411e067281ff3f399a62c756451',
         'c0f25110345779d43efe2cc4da7cf5770c725325350f8e34712342f1fabf1569',
         jsonb_build_array(
          jsonb_build_array($was$pair.role_oid,pair.role_name,pair.runtime_oid,pair.runtime_name,true,NULL,NULL);$was$,$becomes$pair.role_oid,pair.role_name,pair.runtime_oid,pair.runtime_name,true);$becomes$),
          jsonb_build_array($was$runtime_name name NOT NULL,prewait_open boolean NOT NULL,cohort_basis jsonb,cohort_progress jsonb$was$,$becomes$runtime_name name NOT NULL,prewait_open boolean NOT NULL$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration producer cohort predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration producer cohort replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration producer cohort body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration producer cohort installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration producer cohort storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$storage$;
-- +goose StatementEnd

DROP FUNCTION kaname._authority_resource_first_registration_cohort_v1(jsonb,jsonb,jsonb,jsonb,integer,integer,integer,integer,integer);
DROP INDEX kaname.producer_source_receipt_active_issuer;
