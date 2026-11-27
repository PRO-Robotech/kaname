-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- The existing command view performs the protected first mirror INSERT.
-- Only an owner body dispatcher may enter the single-use step on the enrolled connection.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_resource_first_registration_mirror_origin_v1() RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $origin$
DECLARE
 trigger_depth integer:=pg_trigger_depth();expected_phase text;next_phase text;storage oid;frame record;proof jsonb;image jsonb;row_value jsonb;
BEGIN
 PERFORM kaname.authority_protocol_require_owner();
 CASE trigger_depth WHEN 0 THEN expected_phase:='ready';next_phase:='dispatch';
  WHEN 1 THEN expected_phase:='dispatch';next_phase:='inserting';
  WHEN 2 THEN expected_phase:='inserting';next_phase:='checked';
  ELSE RAISE EXCEPTION 'invalid first registration mirror trigger depth' USING ERRCODE='42501';END CASE;
 FOREACH storage IN ARRAY ARRAY[to_regclass('pg_temp.kaname_authority_first_registration_executor')::oid,
  to_regclass('pg_temp.kaname_authority_resource_manifest')::oid] LOOP
  IF NOT EXISTS(SELECT FROM pg_class c WHERE c.oid=storage AND c.relnamespace=pg_my_temp_schema() AND c.relowner=current_user::regrole
   AND c.relkind='r' AND c.relpersistence='t' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
    WHERE a.grantee<>c.relowner)) THEN RAISE EXCEPTION 'first registration mirror storage is not private' USING ERRCODE='42501';END IF;
 END LOOP;
 -- Select only the current mirror step. The next two calls occur inside the
 -- canonical view trigger and the actual BEFORE INSERT, in the same statement.
 SELECT e.ctid AS marker,e.nonce,e.executor_oid,e.runtime_oid,e.runtime_name,m.decision_at,m.transaction_at,
  m.registration_certificate AS cert,m.registration_authority->'initial_grant_enrollment' AS enrollment,
  m.registration_program#>'{commands,0,images,0}' AS command_image,m.registration_physical#>'{images,0}' AS physical,
  m.writes->0 AS effect,m.model_id,m.catalog_id,m.projector_version
 INTO frame FROM ONLY pg_temp.kaname_authority_resource_manifest m
 JOIN ONLY pg_temp.kaname_authority_first_registration_executor e ON
  (m.nonce,m.backend,m.transaction_id,m.invoker_oid)=(e.nonce::text,e.backend::text,e.transaction_id::text,e.executor_oid)
 WHERE e.singleton AND e.mirror_phase=expected_phase AND NOT e.prewait_open AND e.executor_name=session_user
  AND e.backend=pg_backend_pid() AND e.transaction_id=pg_current_xact_id_if_assigned() AND e.executor_oid<>e.runtime_oid
  AND m.state='body' AND m.mode='global' AND m.consumer_profile='resource_pending' AND isfinite(m.decision_at)
  AND m.registration_program_claimed AND m.object_command=1 AND NOT (1=ANY(m.consumed_required_writes))
  AND m.registration_step_obligations#>'{1,writes}' @> '[1]'::jsonb
  AND m.registration_program#>>'{commands,0,kind}'='mirror'
  AND m.intent->'Action'='1'::jsonb AND NOT (m.intent ? 'kind')
  AND m.registration_sources#>'{before,mirror}'='null'::jsonb
  AND m.intent->'InitialAccessLabels'=m.registration_certificate->'initial_access_labels'
  AND jsonb_typeof(m.registration_authority->'initial_producer_cohort')='object'
  AND jsonb_typeof(m.registration_authority->'initial_relation_custody')='object';
 IF NOT FOUND THEN RAISE EXCEPTION 'first registration mirror step is not open' USING ERRCODE='42501';END IF;
 proof:=kaname.authority_protocol_attestation();
 IF proof->>'kind' IS DISTINCT FROM 'resource' OR proof->>'purpose' IS DISTINCT FROM 'participant'
  OR proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'mode' IS DISTINCT FROM 'global'
  OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'resource_pending'
  OR proof->>'consumer_finalized' IS DISTINCT FROM 'true' OR (proof->>'decision_at')::timestamptz IS DISTINCT FROM frame.decision_at
  OR (proof->>'nonce',proof->>'invoker_oid',proof->>'backend',proof->>'transaction_id')
   IS DISTINCT FROM (frame.nonce::text,frame.executor_oid::text,pg_backend_pid()::text,pg_current_xact_id_if_assigned()::text)
  OR (proof->>'model_id',proof->>'catalog_id',proof->>'projector_version') IS DISTINCT FROM (frame.model_id,frame.catalog_id,frame.projector_version)
  OR (frame.enrollment->>'nonce',frame.enrollment->>'invoker_oid',frame.enrollment->>'invoker_name',
      frame.enrollment->>'backend',frame.enrollment->>'transaction_id',frame.enrollment->>'runtime_oid',frame.enrollment->>'runtime_name')
   IS DISTINCT FROM (frame.nonce::text,frame.executor_oid::text,session_user::text,proof->>'backend',proof->>'transaction_id',
      frame.runtime_oid::text,frame.runtime_name::text)
  OR kaname.authority_role_actor_pair_ready_v1(frame.runtime_oid,frame.runtime_name::text) IS DISTINCT FROM true
  OR has_schema_privilege(frame.runtime_oid,'kaname','USAGE') IS DISTINCT FROM true
  OR has_table_privilege(frame.runtime_oid,'kaname.resource_mirror','INSERT') IS DISTINCT FROM true
  OR has_table_privilege(frame.runtime_oid,'kaname.resource_mirror','SELECT') IS DISTINCT FROM true
  OR has_column_privilege(frame.runtime_oid,'kaname.resource_mirror','access_labels','INSERT') IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'first registration mirror executor differs from Grant' USING ERRCODE='42501';END IF;
 row_value:=frame.physical->'new';
 image:=jsonb_build_object('table','resource_mirror','operation','INSERT','old',NULL,'new',row_value,'required',true);
 IF frame.command_image IS DISTINCT FROM image OR frame.physical IS DISTINCT FROM image||jsonb_build_object('command',1)
  OR NOT coalesce(frame.effect @> frame.physical,false) OR frame.effect->'new' IS DISTINCT FROM row_value
  OR kaname.access_labels_valid_v1(frame.cert->'initial_access_labels') IS DISTINCT FROM true OR frame.cert->'initial_access_labels'='{}'::jsonb
  OR row_value IS DISTINCT FROM jsonb_build_object('object_type',frame.cert->'object_type','object_id',frame.cert->'object_id',
   'parent_project_id',frame.cert#>'{command,parent_project_id}','parent_account_id',frame.cert#>'{command,parent_account_id}',
   'labels',frame.cert#>'{command,labels}','access_labels',frame.cert->'initial_access_labels',
   'source_version',frame.cert#>'{command,source_version}','updated_at',frame.transaction_at) THEN
  RAISE EXCEPTION 'first registration physical mirror differs from approval' USING ERRCODE='42501';END IF;
 UPDATE ONLY pg_temp.kaname_authority_first_registration_executor e SET mirror_phase=next_phase
 WHERE e.ctid=frame.marker AND e.singleton AND e.nonce=frame.nonce AND e.mirror_phase=expected_phase;
 IF NOT FOUND THEN RAISE EXCEPTION 'first registration mirror origin changed' USING ERRCODE='42501';END IF;
 RETURN jsonb_build_object('new',row_value,'input',frame.cert->'input_command','model_type',frame.cert->'model_type',
  'nonce',frame.nonce,'decision_at',frame.decision_at);
END;
$origin$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_resource_first_registration_mirror_step_v1() RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $mirror_step$
DECLARE origin jsonb;input jsonb;outcome record;
BEGIN
 PERFORM kaname.authority_protocol_require_owner();
 IF pg_trigger_depth()<>0 THEN RAISE EXCEPTION 'first registration mirror requires a direct body step' USING ERRCODE='42501';END IF;
 origin:=kaname._authority_resource_first_registration_mirror_origin_v1();input:=origin->'input';
 INSERT INTO kaname.resource_registration_command(dotted_type,object_id,parent_project_id,parent_account_id,labels,source_version,parent_chain)
 VALUES(input->>'dotted_type',input->>'object_id',input->>'parent_project_id',input->>'parent_account_id',input->'labels',
  (input->>'source_version')::timestamptz,ARRAY(SELECT jsonb_array_elements_text(input->'parent_chain')))
 RETURNING type_live,model_type,applied,projection_unchanged INTO STRICT outcome;
 IF outcome.type_live IS DISTINCT FROM true OR outcome.model_type IS DISTINCT FROM origin->>'model_type'
  OR outcome.applied IS DISTINCT FROM true OR outcome.projection_unchanged IS DISTINCT FROM false THEN
  RAISE EXCEPTION 'first registration mirror command result differs' USING ERRCODE='42501';END IF;
 -- The AFTER ROW obligation belongs to the persisted mirror. A BEFORE match
 -- alone cannot close this step. Ordinary binding and edge callbacks already ran.
 UPDATE ONLY pg_temp.kaname_authority_first_registration_executor e SET mirror_phase='done'
 FROM ONLY pg_temp.kaname_authority_resource_manifest m
 WHERE e.singleton AND e.mirror_phase='checked' AND e.nonce::text=origin->>'nonce' AND NOT e.prewait_open
  AND (m.nonce,m.backend,m.transaction_id,m.invoker_oid)=(e.nonce::text,e.backend::text,e.transaction_id::text,e.executor_oid)
  AND m.decision_at=(origin->>'decision_at')::timestamptz AND m.state='body' AND m.object_command=1
  AND m.registration_program_claimed AND 1=ANY(m.consumed_required_writes);
 IF NOT FOUND THEN RAISE EXCEPTION 'first registration mirror INSERT was not consumed' USING ERRCODE='42501';END IF;
END;
$mirror_step$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE fn regprocedure;grantee record;
BEGIN
 FOREACH fn IN ARRAY ARRAY['kaname._authority_resource_first_registration_mirror_origin_v1()'::regprocedure,'kaname._authority_resource_first_registration_mirror_step_v1()'::regprocedure] LOOP
  FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
   CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
   LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
   EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE format('%I',grantee.rolname) END);
  END LOOP;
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
         '8ed0e497142ed803c597f50189052bbaa7360411e067281ff3f399a62c756451',
         'd54e6204c5bc8455fe1481a841056dead90cd0a4261c8c0c5ffbfa3f1151e7a6',
         jsonb_build_array(
          jsonb_build_array($was$cohort_basis jsonb,cohort_progress jsonb$was$,$becomes$cohort_basis jsonb,cohort_progress jsonb,
  mirror_phase text NOT NULL CHECK(mirror_phase IN ('ready','dispatch','inserting','checked','done'))$becomes$),
          jsonb_build_array($was$pair.role_oid,pair.role_name,pair.runtime_oid,pair.runtime_name,true,NULL,NULL);$was$,$becomes$pair.role_oid,pair.role_name,pair.runtime_oid,pair.runtime_name,true,NULL,NULL,'ready');$becomes$))),
        ('authority_resource_registration_command_values_v2(jsonb)',
         'ba55237e2826a2f425437d0993210204ab578a04decf5f7bbdf91fbf3c45aa3b',
         'a25e9040ececc5c5312410cf0212b25f35e4a9e1ee22f1ff7dc4386f47772f52',
         jsonb_build_array(
          jsonb_build_array($was$  'applied',step->'applied','projection_unchanged',step->'projection_unchanged');$was$,$becomes$  'applied',step->'applied','projection_unchanged',step->'projection_unchanged')
  ||CASE WHEN certificate ? 'initial_access_labels' THEN jsonb_build_object('initial_mirror_insert',true) ELSE '{}'::jsonb END;$becomes$))),
        ('resource_registration_command_apply()',
         '164e53f2d7b9c9aff2b0c474a9782ef278c4b0cfd0aa1a2b101f9a7f9c2553fe',
         '9d82c377dc275738517e703241d8245234c6aaa896a1e2c2d7f1c8f66c8344ed',
         jsonb_build_array(
          jsonb_build_array($was$    v_resource jsonb;$was$,$becomes$    v_resource jsonb;v_mirror jsonb;v_persisted jsonb;$becomes$),
          jsonb_build_array($was$        -- Условия быстрого пути доказаны на полном held OLD graph до часов.
        -- Сам UPDATE остаётся настоящим, даже если его predicate даёт ноль строк.
        UPDATE ONLY kaname.resource_mirror m
           SET source_version=NEW.source_version,updated_at=now()
         WHERE (v_resource->>'projection_unchanged')::boolean
           AND m.object_type=NEW.dotted_type AND m.object_id=NEW.object_id
           AND m.source_version<NEW.source_version;
        GET DIAGNOSTICS v_count=ROW_COUNT;
        NEW.applied:=v_count>0;NEW.projection_unchanged:=NEW.applied;
        IF NOT NEW.applied THEN
            INSERT INTO kaname.resource_mirror
              (object_type,object_id,parent_project_id,parent_account_id,labels,source_version,updated_at)
            VALUES(NEW.dotted_type,NEW.object_id,NEW.parent_project_id,NEW.parent_account_id,NEW.labels,NEW.source_version,now())
            ON CONFLICT(object_type,object_id) DO UPDATE SET parent_project_id=EXCLUDED.parent_project_id,
              parent_account_id=EXCLUDED.parent_account_id,labels=EXCLUDED.labels,
              source_version=EXCLUDED.source_version,updated_at=now()
            WHERE resource_mirror.source_version<EXCLUDED.source_version;
            GET DIAGNOSTICS v_count=ROW_COUNT;NEW.applied:=v_count>0;
        END IF;
$was$,$becomes$        IF v_resource ? 'initial_mirror_insert' THEN
            IF TG_RELID<>'kaname.resource_registration_command'::regclass OR TG_NAME<>'resource_registration_command_apply'
               OR TG_WHEN<>'INSTEAD OF' OR TG_LEVEL<>'ROW' OR TG_OP<>'INSERT' THEN
                RAISE EXCEPTION 'first registration requires the canonical command view' USING ERRCODE='42501';
            END IF;
            v_mirror:=kaname._authority_resource_first_registration_mirror_origin_v1()->'new';
            INSERT INTO kaname.resource_mirror AS m
              (object_type,object_id,parent_project_id,parent_account_id,labels,access_labels,source_version,updated_at)
            VALUES(v_mirror->>'object_type',v_mirror->>'object_id',v_mirror->>'parent_project_id',v_mirror->>'parent_account_id',
              v_mirror->'labels',v_mirror->'access_labels',(v_mirror->>'source_version')::timestamptz,(v_mirror->>'updated_at')::timestamptz)
            RETURNING to_jsonb(m) INTO STRICT v_persisted;
            IF v_persisted IS DISTINCT FROM v_mirror THEN
                RAISE EXCEPTION 'first registration persisted mirror differs' USING ERRCODE='42501';
            END IF;
            NEW.applied:=true;NEW.projection_unchanged:=false;
        ELSE
            -- Условия быстрого пути доказаны на полном held OLD graph до часов.
            -- Сам UPDATE остаётся настоящим, даже если его predicate даёт ноль строк.
            UPDATE ONLY kaname.resource_mirror m
               SET source_version=NEW.source_version,updated_at=now()
             WHERE (v_resource->>'projection_unchanged')::boolean
               AND m.object_type=NEW.dotted_type AND m.object_id=NEW.object_id
               AND m.source_version<NEW.source_version;
            GET DIAGNOSTICS v_count=ROW_COUNT;
            NEW.applied:=v_count>0;NEW.projection_unchanged:=NEW.applied;
            IF NOT NEW.applied THEN
                INSERT INTO kaname.resource_mirror
                  (object_type,object_id,parent_project_id,parent_account_id,labels,source_version,updated_at)
                VALUES(NEW.dotted_type,NEW.object_id,NEW.parent_project_id,NEW.parent_account_id,NEW.labels,NEW.source_version,now())
                ON CONFLICT(object_type,object_id) DO UPDATE SET parent_project_id=EXCLUDED.parent_project_id,
                  parent_account_id=EXCLUDED.parent_account_id,labels=EXCLUDED.labels,
                  source_version=EXCLUDED.source_version,updated_at=now()
                WHERE resource_mirror.source_version<EXCLUDED.source_version;
                GET DIAGNOSTICS v_count=ROW_COUNT;NEW.applied:=v_count>0;
            END IF;
        END IF;
$becomes$))),
        ('access_labels_immutable_v1()',
         '5785f1e5c6f6c7a3fc6691abd18f5b19eb1ab10776ba3f005ac9268fb3e1aef3',
         'bb6caa617a96119472eb00d1f03ab82bce497fff75b513943221eb320c835af9',
         jsonb_build_array(
          jsonb_build_array($was$  IF NEW.access_labels IS DISTINCT FROM '{}'::jsonb THEN
$was$,$becomes$  IF NEW.access_labels IS DISTINCT FROM '{}'::jsonb THEN
   IF TG_RELID='kaname.resource_mirror'::regclass AND TG_NAME='access_labels_immutable' AND pg_trigger_depth()=2
    AND current_user::regrole=(SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid='kaname.authority_writer_protocol'::regclass) THEN
    command:=kaname._authority_resource_first_registration_mirror_origin_v1();
    IF command->'new' IS DISTINCT FROM to_jsonb(NEW) THEN
     RAISE EXCEPTION 'first registration mirror trigger differs from frozen NEW' USING ERRCODE='42501';END IF;
    RETURN NEW;
   END IF;
$becomes$))),
        ('authority_access_label_storage_valid_v1()',
         '2677e3402d1966ac473c6b2253977f9b04af4d854957a7c976da1736fde40c90',
         '6d10b86d4a32c659816dd992a31906fe272176a87418f6ddd1510ea2205ec7ea',
         jsonb_build_array(
          jsonb_build_array($was$5785f1e5c6f6c7a3fc6691abd18f5b19eb1ab10776ba3f005ac9268fb3e1aef3$was$,$becomes$bb6caa617a96119472eb00d1f03ab82bce497fff75b513943221eb320c835af9$becomes$))),
        ('_authority_crud_storage_v3()',
         'a1c7729cd18e29e0b91dedf675e830606ce3d5021544c610504d98db532567e1',
         '342ebbfbb424ea0feb8f60b9dd3f50b99d188dbed04cf7bc1cbb721fe8e71612',
         jsonb_build_array(
          jsonb_build_array($was$8ed0e497142ed803c597f50189052bbaa7360411e067281ff3f399a62c756451$was$,$becomes$d54e6204c5bc8455fe1481a841056dead90cd0a4261c8c0c5ffbfa3f1151e7a6$becomes$),
          jsonb_build_array($was$ba55237e2826a2f425437d0993210204ab578a04decf5f7bbdf91fbf3c45aa3b$was$,$becomes$a25e9040ececc5c5312410cf0212b25f35e4a9e1ee22f1ff7dc4386f47772f52$becomes$),
          jsonb_build_array($was$5785f1e5c6f6c7a3fc6691abd18f5b19eb1ab10776ba3f005ac9268fb3e1aef3$was$,$becomes$bb6caa617a96119472eb00d1f03ab82bce497fff75b513943221eb320c835af9$becomes$),
          jsonb_build_array($was$ ('_authority_resource_first_registration_select_v1(integer,integer)','baaed8e5d0b60e3c2ea805574cdfb2475f2df06724481cd14a63007419e68895',false,'v',true,'private'),$was$,$becomes$ ('_authority_resource_first_registration_mirror_origin_v1()','c799efb606ebb9dba1927d62c054c53f4ae4c0062f4ccfe42a72e5586cace8ba',false,'v',true,'private'),
 ('_authority_resource_first_registration_mirror_step_v1()','a70cbd5452a9b6f35364a5113fe803e2a082434169fc435e4f2a7b8af2030b7a',false,'v',true,'private'),
 ('_authority_resource_first_registration_select_v1(integer,integer)','baaed8e5d0b60e3c2ea805574cdfb2475f2df06724481cd14a63007419e68895',false,'v',true,'private'),$becomes$),
          jsonb_build_array($was$ IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;$was$,$becomes$ IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;
 IF EXISTS(SELECT FROM (VALUES ('_authority_resource_first_registration_mirror_origin_v1()','jsonb'::regtype),('_authority_resource_first_registration_mirror_step_v1()','void'::regtype)) f(signature,rettype)
  WHERE NOT EXISTS(SELECT FROM pg_catalog.pg_proc p WHERE p.oid=to_regprocedure('kaname.'||f.signature)
   AND p.proowner=owner_oid AND p.prokind='f' AND p.prorettype=f.rettype AND NOT (p.proretset OR p.prosecdef OR p.proisstrict)
   AND p.provolatile='v' AND p.provariadic=0 AND p.pronargdefaults=0 AND p.pronargs=0 AND p.proargnames IS NULL
   AND p.proargmodes IS NULL AND p.proallargtypes IS NULL AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'])) THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_trigger t ON t.tgfoid=p.oid
  WHERE p.oid=to_regprocedure('kaname.resource_registration_command_apply()') AND p.proowner=owner_oid AND p.prokind='f'
   AND p.prorettype='trigger'::regtype AND NOT (p.proretset OR p.prosecdef OR p.proisstrict OR p.proleakproof)
   AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql') AND p.provolatile='v' AND p.pronargs=0
   AND p.proconfig=ARRAY['search_path=pg_catalog, kaname'] AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='9d82c377dc275738517e703241d8245234c6aaa896a1e2c2d7f1c8f66c8344ed'
   AND t.tgrelid='kaname.resource_registration_command'::regclass AND t.tgname='resource_registration_command_apply'
   AND t.tgtype=69 AND t.tgenabled='O' AND NOT t.tgisinternal AND t.tgnargs=0 AND t.tgqual IS NULL) THEN RETURN false;END IF;$becomes$))),
        ('_authority_full_contract_storage_v3()',
         '03576144bdca7855f02d40d7c1fcecc1a8a508a98c0da152db2e2c432e1c0a01',
         'f546da04bc9f0e68733edc7ec108294787483fb007277fd47ff60b47efdb0e3b',
         jsonb_build_array(
          jsonb_build_array($was$a1c7729cd18e29e0b91dedf675e830606ce3d5021544c610504d98db532567e1$was$,$becomes$342ebbfbb424ea0feb8f60b9dd3f50b99d188dbed04cf7bc1cbb721fe8e71612$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '2d966a672dea6f60ede2be767b57b1dc077044e735ac90af4f2b10f2665cbe96',
         '9d7dd2ee9b865dc26367b097d711d2988f5f0c20a2fad1b12a9adef45ed7edec',
         jsonb_build_array(
          jsonb_build_array($was$5785f1e5c6f6c7a3fc6691abd18f5b19eb1ab10776ba3f005ac9268fb3e1aef3$was$,$becomes$bb6caa617a96119472eb00d1f03ab82bce497fff75b513943221eb320c835af9$becomes$),
          jsonb_build_array($was$2677e3402d1966ac473c6b2253977f9b04af4d854957a7c976da1736fde40c90$was$,$becomes$6d10b86d4a32c659816dd992a31906fe272176a87418f6ddd1510ea2205ec7ea$becomes$),
          jsonb_build_array($was$a1c7729cd18e29e0b91dedf675e830606ce3d5021544c610504d98db532567e1$was$,$becomes$342ebbfbb424ea0feb8f60b9dd3f50b99d188dbed04cf7bc1cbb721fe8e71612$becomes$),
          jsonb_build_array($was$03576144bdca7855f02d40d7c1fcecc1a8a508a98c0da152db2e2c432e1c0a01$was$,$becomes$f546da04bc9f0e68733edc7ec108294787483fb007277fd47ff60b47efdb0e3b$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '09cdc71f36c822d6b51a9232607384e98aedf9fa439f7bcd8920a535760fdb36',
         '3021f1880838007acc92b671b4aa2de1efac5f85114247b0b9d0c9560253feb6',
         jsonb_build_array(
          jsonb_build_array($was$03576144bdca7855f02d40d7c1fcecc1a8a508a98c0da152db2e2c432e1c0a01$was$,$becomes$f546da04bc9f0e68733edc7ec108294787483fb007277fd47ff60b47efdb0e3b$becomes$),
          jsonb_build_array($was$2677e3402d1966ac473c6b2253977f9b04af4d854957a7c976da1736fde40c90$was$,$becomes$6d10b86d4a32c659816dd992a31906fe272176a87418f6ddd1510ea2205ec7ea$becomes$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '67c852956916a72f32337e51f77862fbfd1a144c793933773abc0226bf804139',
         '75b929646de0d0fa174e753eaa973b18cc42b11ee4ee68056ef31e2d1cc4fec8',
         jsonb_build_array(
          jsonb_build_array($was$09cdc71f36c822d6b51a9232607384e98aedf9fa439f7bcd8920a535760fdb36$was$,$becomes$3021f1880838007acc92b671b4aa2de1efac5f85114247b0b9d0c9560253feb6$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration physical mirror predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration physical mirror replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration physical mirror body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration physical mirror installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration physical mirror storage graph differs' USING ERRCODE='55000';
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
         '75b929646de0d0fa174e753eaa973b18cc42b11ee4ee68056ef31e2d1cc4fec8',
         '67c852956916a72f32337e51f77862fbfd1a144c793933773abc0226bf804139',
         jsonb_build_array(
          jsonb_build_array($was$3021f1880838007acc92b671b4aa2de1efac5f85114247b0b9d0c9560253feb6$was$,$becomes$09cdc71f36c822d6b51a9232607384e98aedf9fa439f7bcd8920a535760fdb36$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '3021f1880838007acc92b671b4aa2de1efac5f85114247b0b9d0c9560253feb6',
         '09cdc71f36c822d6b51a9232607384e98aedf9fa439f7bcd8920a535760fdb36',
         jsonb_build_array(
          jsonb_build_array($was$6d10b86d4a32c659816dd992a31906fe272176a87418f6ddd1510ea2205ec7ea$was$,$becomes$2677e3402d1966ac473c6b2253977f9b04af4d854957a7c976da1736fde40c90$becomes$),
          jsonb_build_array($was$f546da04bc9f0e68733edc7ec108294787483fb007277fd47ff60b47efdb0e3b$was$,$becomes$03576144bdca7855f02d40d7c1fcecc1a8a508a98c0da152db2e2c432e1c0a01$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '9d7dd2ee9b865dc26367b097d711d2988f5f0c20a2fad1b12a9adef45ed7edec',
         '2d966a672dea6f60ede2be767b57b1dc077044e735ac90af4f2b10f2665cbe96',
         jsonb_build_array(
          jsonb_build_array($was$f546da04bc9f0e68733edc7ec108294787483fb007277fd47ff60b47efdb0e3b$was$,$becomes$03576144bdca7855f02d40d7c1fcecc1a8a508a98c0da152db2e2c432e1c0a01$becomes$),
          jsonb_build_array($was$342ebbfbb424ea0feb8f60b9dd3f50b99d188dbed04cf7bc1cbb721fe8e71612$was$,$becomes$a1c7729cd18e29e0b91dedf675e830606ce3d5021544c610504d98db532567e1$becomes$),
          jsonb_build_array($was$6d10b86d4a32c659816dd992a31906fe272176a87418f6ddd1510ea2205ec7ea$was$,$becomes$2677e3402d1966ac473c6b2253977f9b04af4d854957a7c976da1736fde40c90$becomes$),
          jsonb_build_array($was$bb6caa617a96119472eb00d1f03ab82bce497fff75b513943221eb320c835af9$was$,$becomes$5785f1e5c6f6c7a3fc6691abd18f5b19eb1ab10776ba3f005ac9268fb3e1aef3$becomes$))),
        ('_authority_full_contract_storage_v3()',
         'f546da04bc9f0e68733edc7ec108294787483fb007277fd47ff60b47efdb0e3b',
         '03576144bdca7855f02d40d7c1fcecc1a8a508a98c0da152db2e2c432e1c0a01',
         jsonb_build_array(
          jsonb_build_array($was$342ebbfbb424ea0feb8f60b9dd3f50b99d188dbed04cf7bc1cbb721fe8e71612$was$,$becomes$a1c7729cd18e29e0b91dedf675e830606ce3d5021544c610504d98db532567e1$becomes$))),
        ('_authority_crud_storage_v3()',
         '342ebbfbb424ea0feb8f60b9dd3f50b99d188dbed04cf7bc1cbb721fe8e71612',
         'a1c7729cd18e29e0b91dedf675e830606ce3d5021544c610504d98db532567e1',
         jsonb_build_array(
          jsonb_build_array($was$ IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;
 IF EXISTS(SELECT FROM (VALUES ('_authority_resource_first_registration_mirror_origin_v1()','jsonb'::regtype),('_authority_resource_first_registration_mirror_step_v1()','void'::regtype)) f(signature,rettype)
  WHERE NOT EXISTS(SELECT FROM pg_catalog.pg_proc p WHERE p.oid=to_regprocedure('kaname.'||f.signature)
   AND p.proowner=owner_oid AND p.prokind='f' AND p.prorettype=f.rettype AND NOT (p.proretset OR p.prosecdef OR p.proisstrict)
   AND p.provolatile='v' AND p.provariadic=0 AND p.pronargdefaults=0 AND p.pronargs=0 AND p.proargnames IS NULL
   AND p.proargmodes IS NULL AND p.proallargtypes IS NULL AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'])) THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_trigger t ON t.tgfoid=p.oid
  WHERE p.oid=to_regprocedure('kaname.resource_registration_command_apply()') AND p.proowner=owner_oid AND p.prokind='f'
   AND p.prorettype='trigger'::regtype AND NOT (p.proretset OR p.prosecdef OR p.proisstrict OR p.proleakproof)
   AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql') AND p.provolatile='v' AND p.pronargs=0
   AND p.proconfig=ARRAY['search_path=pg_catalog, kaname'] AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='9d82c377dc275738517e703241d8245234c6aaa896a1e2c2d7f1c8f66c8344ed'
   AND t.tgrelid='kaname.resource_registration_command'::regclass AND t.tgname='resource_registration_command_apply'
   AND t.tgtype=69 AND t.tgenabled='O' AND NOT t.tgisinternal AND t.tgnargs=0 AND t.tgqual IS NULL) THEN RETURN false;END IF;$was$,$becomes$ IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;$becomes$),
          jsonb_build_array($was$ ('_authority_resource_first_registration_mirror_origin_v1()','c799efb606ebb9dba1927d62c054c53f4ae4c0062f4ccfe42a72e5586cace8ba',false,'v',true,'private'),
 ('_authority_resource_first_registration_mirror_step_v1()','a70cbd5452a9b6f35364a5113fe803e2a082434169fc435e4f2a7b8af2030b7a',false,'v',true,'private'),
 ('_authority_resource_first_registration_select_v1(integer,integer)','baaed8e5d0b60e3c2ea805574cdfb2475f2df06724481cd14a63007419e68895',false,'v',true,'private'),$was$,$becomes$ ('_authority_resource_first_registration_select_v1(integer,integer)','baaed8e5d0b60e3c2ea805574cdfb2475f2df06724481cd14a63007419e68895',false,'v',true,'private'),$becomes$),
          jsonb_build_array($was$bb6caa617a96119472eb00d1f03ab82bce497fff75b513943221eb320c835af9$was$,$becomes$5785f1e5c6f6c7a3fc6691abd18f5b19eb1ab10776ba3f005ac9268fb3e1aef3$becomes$),
          jsonb_build_array($was$a25e9040ececc5c5312410cf0212b25f35e4a9e1ee22f1ff7dc4386f47772f52$was$,$becomes$ba55237e2826a2f425437d0993210204ab578a04decf5f7bbdf91fbf3c45aa3b$becomes$),
          jsonb_build_array($was$d54e6204c5bc8455fe1481a841056dead90cd0a4261c8c0c5ffbfa3f1151e7a6$was$,$becomes$8ed0e497142ed803c597f50189052bbaa7360411e067281ff3f399a62c756451$becomes$))),
        ('authority_access_label_storage_valid_v1()',
         '6d10b86d4a32c659816dd992a31906fe272176a87418f6ddd1510ea2205ec7ea',
         '2677e3402d1966ac473c6b2253977f9b04af4d854957a7c976da1736fde40c90',
         jsonb_build_array(
          jsonb_build_array($was$bb6caa617a96119472eb00d1f03ab82bce497fff75b513943221eb320c835af9$was$,$becomes$5785f1e5c6f6c7a3fc6691abd18f5b19eb1ab10776ba3f005ac9268fb3e1aef3$becomes$))),
        ('access_labels_immutable_v1()',
         'bb6caa617a96119472eb00d1f03ab82bce497fff75b513943221eb320c835af9',
         '5785f1e5c6f6c7a3fc6691abd18f5b19eb1ab10776ba3f005ac9268fb3e1aef3',
         jsonb_build_array(
          jsonb_build_array($was$  IF NEW.access_labels IS DISTINCT FROM '{}'::jsonb THEN
   IF TG_RELID='kaname.resource_mirror'::regclass AND TG_NAME='access_labels_immutable' AND pg_trigger_depth()=2
    AND current_user::regrole=(SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid='kaname.authority_writer_protocol'::regclass) THEN
    command:=kaname._authority_resource_first_registration_mirror_origin_v1();
    IF command->'new' IS DISTINCT FROM to_jsonb(NEW) THEN
     RAISE EXCEPTION 'first registration mirror trigger differs from frozen NEW' USING ERRCODE='42501';END IF;
    RETURN NEW;
   END IF;
$was$,$becomes$  IF NEW.access_labels IS DISTINCT FROM '{}'::jsonb THEN
$becomes$))),
        ('resource_registration_command_apply()',
         '9d82c377dc275738517e703241d8245234c6aaa896a1e2c2d7f1c8f66c8344ed',
         '164e53f2d7b9c9aff2b0c474a9782ef278c4b0cfd0aa1a2b101f9a7f9c2553fe',
         jsonb_build_array(
          jsonb_build_array($was$        IF v_resource ? 'initial_mirror_insert' THEN
            IF TG_RELID<>'kaname.resource_registration_command'::regclass OR TG_NAME<>'resource_registration_command_apply'
               OR TG_WHEN<>'INSTEAD OF' OR TG_LEVEL<>'ROW' OR TG_OP<>'INSERT' THEN
                RAISE EXCEPTION 'first registration requires the canonical command view' USING ERRCODE='42501';
            END IF;
            v_mirror:=kaname._authority_resource_first_registration_mirror_origin_v1()->'new';
            INSERT INTO kaname.resource_mirror AS m
              (object_type,object_id,parent_project_id,parent_account_id,labels,access_labels,source_version,updated_at)
            VALUES(v_mirror->>'object_type',v_mirror->>'object_id',v_mirror->>'parent_project_id',v_mirror->>'parent_account_id',
              v_mirror->'labels',v_mirror->'access_labels',(v_mirror->>'source_version')::timestamptz,(v_mirror->>'updated_at')::timestamptz)
            RETURNING to_jsonb(m) INTO STRICT v_persisted;
            IF v_persisted IS DISTINCT FROM v_mirror THEN
                RAISE EXCEPTION 'first registration persisted mirror differs' USING ERRCODE='42501';
            END IF;
            NEW.applied:=true;NEW.projection_unchanged:=false;
        ELSE
            -- Условия быстрого пути доказаны на полном held OLD graph до часов.
            -- Сам UPDATE остаётся настоящим, даже если его predicate даёт ноль строк.
            UPDATE ONLY kaname.resource_mirror m
               SET source_version=NEW.source_version,updated_at=now()
             WHERE (v_resource->>'projection_unchanged')::boolean
               AND m.object_type=NEW.dotted_type AND m.object_id=NEW.object_id
               AND m.source_version<NEW.source_version;
            GET DIAGNOSTICS v_count=ROW_COUNT;
            NEW.applied:=v_count>0;NEW.projection_unchanged:=NEW.applied;
            IF NOT NEW.applied THEN
                INSERT INTO kaname.resource_mirror
                  (object_type,object_id,parent_project_id,parent_account_id,labels,source_version,updated_at)
                VALUES(NEW.dotted_type,NEW.object_id,NEW.parent_project_id,NEW.parent_account_id,NEW.labels,NEW.source_version,now())
                ON CONFLICT(object_type,object_id) DO UPDATE SET parent_project_id=EXCLUDED.parent_project_id,
                  parent_account_id=EXCLUDED.parent_account_id,labels=EXCLUDED.labels,
                  source_version=EXCLUDED.source_version,updated_at=now()
                WHERE resource_mirror.source_version<EXCLUDED.source_version;
                GET DIAGNOSTICS v_count=ROW_COUNT;NEW.applied:=v_count>0;
            END IF;
        END IF;
$was$,$becomes$        -- Условия быстрого пути доказаны на полном held OLD graph до часов.
        -- Сам UPDATE остаётся настоящим, даже если его predicate даёт ноль строк.
        UPDATE ONLY kaname.resource_mirror m
           SET source_version=NEW.source_version,updated_at=now()
         WHERE (v_resource->>'projection_unchanged')::boolean
           AND m.object_type=NEW.dotted_type AND m.object_id=NEW.object_id
           AND m.source_version<NEW.source_version;
        GET DIAGNOSTICS v_count=ROW_COUNT;
        NEW.applied:=v_count>0;NEW.projection_unchanged:=NEW.applied;
        IF NOT NEW.applied THEN
            INSERT INTO kaname.resource_mirror
              (object_type,object_id,parent_project_id,parent_account_id,labels,source_version,updated_at)
            VALUES(NEW.dotted_type,NEW.object_id,NEW.parent_project_id,NEW.parent_account_id,NEW.labels,NEW.source_version,now())
            ON CONFLICT(object_type,object_id) DO UPDATE SET parent_project_id=EXCLUDED.parent_project_id,
              parent_account_id=EXCLUDED.parent_account_id,labels=EXCLUDED.labels,
              source_version=EXCLUDED.source_version,updated_at=now()
            WHERE resource_mirror.source_version<EXCLUDED.source_version;
            GET DIAGNOSTICS v_count=ROW_COUNT;NEW.applied:=v_count>0;
        END IF;
$becomes$),
          jsonb_build_array($was$    v_resource jsonb;v_mirror jsonb;v_persisted jsonb;$was$,$becomes$    v_resource jsonb;$becomes$))),
        ('authority_resource_registration_command_values_v2(jsonb)',
         'a25e9040ececc5c5312410cf0212b25f35e4a9e1ee22f1ff7dc4386f47772f52',
         'ba55237e2826a2f425437d0993210204ab578a04decf5f7bbdf91fbf3c45aa3b',
         jsonb_build_array(
          jsonb_build_array($was$  'applied',step->'applied','projection_unchanged',step->'projection_unchanged')
  ||CASE WHEN certificate ? 'initial_access_labels' THEN jsonb_build_object('initial_mirror_insert',true) ELSE '{}'::jsonb END;$was$,$becomes$  'applied',step->'applied','projection_unchanged',step->'projection_unchanged');$becomes$))),
        ('authority_resource_first_registration_prewait_v1(jsonb,jsonb,text,text,text,integer,integer)',
         'd54e6204c5bc8455fe1481a841056dead90cd0a4261c8c0c5ffbfa3f1151e7a6',
         '8ed0e497142ed803c597f50189052bbaa7360411e067281ff3f399a62c756451',
         jsonb_build_array(
          jsonb_build_array($was$pair.role_oid,pair.role_name,pair.runtime_oid,pair.runtime_name,true,NULL,NULL,'ready');$was$,$becomes$pair.role_oid,pair.role_name,pair.runtime_oid,pair.runtime_name,true,NULL,NULL);$becomes$),
          jsonb_build_array($was$cohort_basis jsonb,cohort_progress jsonb,
  mirror_phase text NOT NULL CHECK(mirror_phase IN ('ready','dispatch','inserting','checked','done'))$was$,$becomes$cohort_basis jsonb,cohort_progress jsonb$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration physical mirror predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration physical mirror replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration physical mirror body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration physical mirror installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration physical mirror storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$storage$;
-- +goose StatementEnd

DROP FUNCTION kaname._authority_resource_first_registration_mirror_step_v1();
DROP FUNCTION kaname._authority_resource_first_registration_mirror_origin_v1();
