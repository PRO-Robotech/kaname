-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Owner-only selection of the frozen first registration body. A future enrolled
-- entry must establish the semantic Grant before invoking this function.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_resource_first_registration_select_v1(p_rows integer,p_reads integer)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $select_program$
DECLARE
 login jsonb; header record; relation_id oid; sequence_header jsonb; slots integer;
 manifest jsonb; cert jsonb; auth jsonb; issuer jsonb; cohort jsonb; recipients jsonb; enrollment jsonb;
 materialized jsonb; mirror jsonb; physical_image jsonb; fields text[]:=ARRAY['epoch_write_keys','epoch_share_keys',
  'source_guard_write_keys','source_guard_read_keys','binding_epoch_write_scopes','binding_epoch_share_scopes','deferred_carrier_roles'];
 field text; stronger text; held text[]; actual text[]; effect jsonb; mirrors integer:=0;
 used_rows integer:=48;used_reads integer:=48;
BEGIN
 PERFORM kaname.authority_protocol_require_owner();
 IF p_rows IS NULL OR p_rows NOT BETWEEN used_rows AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN used_reads AND 4096 THEN
  RAISE EXCEPTION 'first registration selection budget exceeded' USING ERRCODE='54000';END IF;
 login:=kaname._authority_role_actor_login_current_v1();
 IF login IS NULL OR current_setting('transaction_isolation') IS DISTINCT FROM 'read committed' THEN
  RAISE EXCEPTION 'first registration selection requires the enrolled login' USING ERRCODE='42501';END IF;
 FOREACH relation_id IN ARRAY ARRAY[to_regclass('pg_temp.kaname_authority_resource_manifest')::oid,
  to_regclass('pg_temp.kaname_authority_first_registration_executor')::oid,
  to_regclass('pg_temp.kaname_authority_attestation')::oid,to_regclass('pg_temp.kaname_authority_consumer')::oid] LOOP
  IF NOT EXISTS(SELECT FROM pg_class c WHERE c.oid=relation_id AND c.relnamespace=pg_my_temp_schema()
   AND c.relkind='r' AND c.relpersistence='t' AND c.relowner=current_user::regrole
   AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)) THEN
   RAISE EXCEPTION 'first registration selection storage is not private' USING ERRCODE='42501';END IF;
 END LOOP;

 -- Establish the current signed frame before any call to an attestation getter.
 -- Pair and source rows were locked before decision_at. No new waits on them.
 SELECT m.ctid AS tid,m.decision_at,m.nonce,e.executor_oid,e.executor_name,e.runtime_oid,e.runtime_name,
  e.cohort_basis AS basis,e.cohort_progress AS progress,
  jsonb_array_length(m.held_relations)+jsonb_array_length(m.held_advisory) AS locks,
  jsonb_array_length(m.registration_body->'writes') AS write_count,
  jsonb_array_length(m.registration_body#>'{physical,images}') AS image_count,
  jsonb_array_length(m.registration_body#>'{program,commands}') AS command_count
 INTO header FROM ONLY pg_temp.kaname_authority_resource_manifest m
 JOIN ONLY pg_temp.kaname_authority_first_registration_executor e ON
  (m.nonce,m.backend,m.transaction_id,m.invoker_oid)=(e.nonce::text,e.backend::text,e.transaction_id::text,e.executor_oid)
 JOIN ONLY pg_temp.kaname_authority_attestation a ON a.singleton AND
  (a.nonce,a.backend,a.transaction_id,a.invoker_oid,a.decision_at)=(e.nonce,e.backend,e.transaction_id,e.executor_oid,m.decision_at)
 JOIN ONLY pg_temp.kaname_authority_consumer c ON c.singleton AND c.finalized AND c.abi=2 AND c.profile='resource_pending'
  AND (c.nonce,c.backend,c.transaction_id,c.invoker_oid)=(e.nonce,e.backend,e.transaction_id,e.executor_oid)
 JOIN ONLY kaname.authority_role_actor_login r ON r.singleton AND
  (r.role_oid,r.role_name,r.runtime_oid,r.runtime_name)=(e.executor_oid,e.executor_name,e.runtime_oid,e.runtime_name)
 WHERE m.state='grant_pending' AND isfinite(m.decision_at) AND m.mode='global' AND m.consumer_profile='resource_pending'
  AND m.registration_program IS NULL AND m.writes='[]'::jsonb AND m.object_command=0 AND NOT m.registration_program_claimed
  AND e.singleton AND NOT e.prewait_open AND e.backend=pg_backend_pid() AND e.transaction_id=pg_current_xact_id_if_assigned()
  AND e.executor_name=session_user AND e.executor_oid::text=login->>'invoker_oid' AND e.runtime_oid<>e.executor_oid;
 IF NOT FOUND OR header.locks IS NULL OR header.locks NOT BETWEEN 1 AND 4352
  OR header.write_count IS NULL OR header.write_count NOT BETWEEN 1 AND 100000
  OR header.command_count IS NULL OR header.command_count NOT BETWEEN 1 AND 100000
  OR header.image_count IS NULL OR header.image_count NOT BETWEEN 1 AND 100000
  OR jsonb_typeof(header.basis) IS DISTINCT FROM 'object' OR jsonb_typeof(header.progress) IS DISTINCT FROM 'object'
  OR coalesce(header.progress->>'epoch_count','') !~ '^[1-9][0-9]{0,3}$'
  OR (header.progress->>'epoch_count')::integer>4096
  OR jsonb_typeof(header.basis->'count') IS DISTINCT FROM 'number' OR coalesce(header.basis->>'count','') !~ '^[0-9]{1,6}$' THEN
  RAISE EXCEPTION 'first registration selection has no complete pending frame' USING ERRCODE='42501';END IF;
 used_rows:=used_rows+header.locks+header.write_count*8+header.image_count+header.command_count+(header.progress->>'epoch_count')::integer;
 used_reads:=used_reads+header.locks;
 IF used_rows>p_rows OR used_reads>p_reads THEN
  RAISE EXCEPTION 'first registration selection manifest exceeds budget' USING ERRCODE='54000';END IF;
 IF kaname.authority_role_actor_pair_ready_v1(header.runtime_oid,header.runtime_name::text) IS DISTINCT FROM true
  OR has_schema_privilege(header.runtime_oid,'kaname','USAGE') IS DISTINCT FROM true
  OR has_column_privilege(header.runtime_oid,'kaname.resource_mirror','access_labels','INSERT') IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'first registration linked runtime privileges changed' USING ERRCODE='42501';END IF;
 manifest:=kaname._authority_resource_manifest_v2();
 cert:=manifest->'registration_certificate';auth:=manifest->'registration_authority';
 enrollment:=auth->'initial_grant_enrollment';issuer:=auth->'initial_issuer_population';
 cohort:=auth->'initial_producer_cohort';recipients:=auth->'initial_relation_custody';
 IF manifest->>'state' IS DISTINCT FROM 'grant_pending' OR manifest->>'nonce' IS DISTINCT FROM header.nonce
  OR (manifest->>'decision_at')::timestamptz IS DISTINCT FROM header.decision_at
  OR (enrollment->>'runtime_oid',enrollment->>'runtime_name') IS DISTINCT FROM (header.runtime_oid::text,header.runtime_name::text)
  OR issuer->'actor' IS DISTINCT FROM cert->'actor' OR issuer->'service' IS DISTINCT FROM cert->'service'
  OR issuer->'object_type' IS DISTINCT FROM cert->'object_type' OR issuer->'object_id' IS DISTINCT FROM cert->'object_id'
  OR (issuer->>'nonce',issuer->>'backend',issuer->>'transaction_id') IS DISTINCT FROM
     (header.nonce,manifest->>'backend',manifest->>'transaction_id')
  OR jsonb_typeof(issuer->'population') IS DISTINCT FROM 'object'
  OR cohort->'population_receipt' IS DISTINCT FROM issuer OR jsonb_typeof(cohort->'compared_epochs') IS DISTINCT FROM 'object'
  OR cohort->'enrollment' IS DISTINCT FROM jsonb_build_object('runtime_oid',header.runtime_oid,'runtime_name',header.runtime_name,
     'executor_oid',header.executor_oid,'executor_name',header.executor_name)
  OR (cohort->'model_id',cohort->'catalog_id',cohort->'projector_version')
     IS DISTINCT FROM (manifest->'model_id',manifest->'catalog_id',manifest->'projector_version')
  OR cohort-ARRAY['digest','pages'] IS DISTINCT FROM header.basis
  OR coalesce(cohort->>'digest','') !~ '^[a-f0-9]{64}$' OR cohort->'digest' IS DISTINCT FROM header.progress->'digest'
  OR cohort->'count' IS DISTINCT FROM header.progress->'seen'
  OR cohort->'pages' IS DISTINCT FROM to_jsonb(((header.basis->>'count')::integer+255)/256)
  OR jsonb_typeof(recipients->'scopes') IS DISTINCT FROM 'array' OR jsonb_typeof(recipients->'bindings') IS DISTINCT FROM 'array'
  OR (recipients->>'nonce',recipients->>'backend',recipients->>'transaction_id',recipients->>'invoker_oid')
     IS DISTINCT FROM (header.nonce,manifest->>'backend',manifest->>'transaction_id',manifest->>'invoker_oid')
  OR (recipients->'actor',recipients->'service',recipients->'object_type',recipients->'object_id')
     IS DISTINCT FROM (cert->'actor',cert->'service',cert->'object_type',cert->'object_id')
  OR (recipients->>'project_id',recipients->>'account_id',recipients->>'cluster_id')
     IS DISTINCT FROM (cert#>>'{command,parent_project_id}',cert#>>'{command,parent_account_id}','cluster_root')
  OR auth#>'{initial_label_hold,access_labels}' IS DISTINCT FROM cert->'initial_access_labels'
  OR jsonb_typeof(auth->'initial_role_custody') IS DISTINCT FROM 'object' THEN
  RAISE EXCEPTION 'first registration Grant source receipts differ' USING ERRCODE='42501';END IF;

 materialized:=manifest->'registration_body';physical_image:=materialized#>'{physical,images,0}';mirror:=physical_image->'new';
 IF jsonb_typeof(materialized->'step_obligations') IS DISTINCT FROM 'object'
  OR jsonb_typeof(materialized->'registration_outbox_write_ordinals') IS DISTINCT FROM 'array'
  OR materialized#>>'{program,commands,0,kind}' IS DISTINCT FROM 'mirror'
  OR materialized#>'{program,commands,0,images,0}' IS DISTINCT FROM physical_image-'command'
  OR physical_image IS DISTINCT FROM jsonb_build_object('table','resource_mirror','command',1,'operation','INSERT',
     'old',NULL,'new',mirror,'required',true)
  OR mirror IS DISTINCT FROM jsonb_build_object('object_type',cert->'object_type','object_id',cert->'object_id',
     'parent_project_id',cert#>'{command,parent_project_id}','parent_account_id',cert#>'{command,parent_account_id}',
     'labels',cert#>'{command,labels}','access_labels',cert->'initial_access_labels',
     'source_version',cert#>'{command,source_version}','updated_at',manifest->'transaction_at') THEN
  RAISE EXCEPTION 'first registration frozen mirror differs from the certified first INSERT' USING ERRCODE='42501';END IF;

 -- Normalize the seven held sets once each. A stronger lock covers a share
 -- request in exactly the same three families as the ordinary finalizer.
 FOREACH field IN ARRAY fields LOOP
  stronger:=CASE field WHEN 'epoch_share_keys' THEN 'epoch_write_keys'
   WHEN 'source_guard_read_keys' THEN 'source_guard_write_keys'
   WHEN 'binding_epoch_share_scopes' THEN 'binding_epoch_write_scopes' END;
  used_rows:=used_rows+jsonb_array_length(manifest->field)+coalesce(jsonb_array_length(manifest->stronger),0);
  IF used_rows>p_rows THEN RAISE EXCEPTION 'first registration held keys exceed budget' USING ERRCODE='54000';END IF;
  held:=kaname._authority_resource_key_array_v2(manifest->field,field LIKE 'binding_epoch_%');
  IF stronger IS NOT NULL THEN held:=held||kaname._authority_resource_key_array_v2(manifest->stronger,field LIKE 'binding_epoch_%');END IF;
  FOR effect IN SELECT value FROM jsonb_array_elements(materialized->'writes') LOOP
   used_rows:=used_rows+jsonb_array_length(effect->field);
   IF used_rows>p_rows THEN RAISE EXCEPTION 'first registration effect keys exceed budget' USING ERRCODE='54000';END IF;
   actual:=kaname._authority_resource_key_array_v2(effect->field,field LIKE 'binding_epoch_%');
   IF NOT actual<@held THEN RAISE EXCEPTION 'final registration effect exceeds preclock maximum' USING ERRCODE='42501';END IF;
   IF field='epoch_write_keys' AND effect->>'table'='resource_mirror' THEN
    mirrors:=mirrors+1;
    IF (effect->'command',effect->'operation',effect->'old',effect->'new',effect->'required')
     IS DISTINCT FROM (physical_image->'command',physical_image->'operation',physical_image->'old',mirror,'true'::jsonb) THEN
     RAISE EXCEPTION 'first registration mirror write differs from approval' USING ERRCODE='42501';END IF;
   END IF;
  END LOOP;
 END LOOP;
 IF mirrors<>1 THEN RAISE EXCEPTION 'first registration requires exactly one mirror INSERT' USING ERRCODE='42501';END IF;

 sequence_header:=kaname._authority_sequence_header_v3();slots:=(sequence_header->>'maximum_count')::integer;
 IF sequence_header->>'family' IS DISTINCT FROM 'resource' OR sequence_header->>'nonce' IS DISTINCT FROM header.nonce
  OR sequence_header->'selected' IS DISTINCT FROM 'null'::jsonb OR slots IS NULL OR slots NOT BETWEEN 0 AND 100000 THEN
  RAISE EXCEPTION 'first registration frozen sequence differs' USING ERRCODE='42501';END IF;
 used_rows:=used_rows+8*slots;
 IF used_rows>p_rows THEN RAISE EXCEPTION 'first registration sequence selection exceeds budget' USING ERRCODE='54000';END IF;
 IF NOT EXISTS(SELECT FROM ONLY pg_temp.kaname_authority_sequence_program s WHERE s.singleton AND s.nonce=header.nonce::uuid
  AND s.selected IS NULL AND s.decision_at IS NULL AND s.frozen->>'kind'='registration' AND s.frozen->'action'='1'::jsonb) THEN
  RAISE EXCEPTION 'first registration sequence was not reserved for Register' USING ERRCODE='42501';END IF;
 PERFORM kaname._authority_resource_registration_sequence_final_v3(materialized,header.decision_at);

 -- ctid covers the full original private row, including the success receipts,
 -- all preheld keys and the frozen body. A failed CAS rolls back slot selection.
 UPDATE ONLY pg_temp.kaname_authority_resource_manifest m SET state='final',writes=materialized->'writes',
  registration_program=materialized->'program',registration_physical=materialized->'physical',
  registration_step_obligations=materialized->'step_obligations',
  registration_outbox_write_ordinals=materialized->'registration_outbox_write_ordinals'
 WHERE m.ctid=header.tid AND m.state='grant_pending' AND m.nonce=header.nonce AND m.decision_at=header.decision_at
  AND m.backend=pg_backend_pid()::text AND m.transaction_id=pg_current_xact_id_if_assigned()::text
  AND m.invoker_oid=header.executor_oid AND m.writes='[]'::jsonb AND m.registration_program IS NULL
  AND NOT m.registration_program_claimed AND m.object_command=0;
 IF NOT FOUND THEN RAISE EXCEPTION 'first registration Grant selection changed' USING ERRCODE='42501';END IF;
 RETURN jsonb_build_object('decision_at',header.decision_at,'rows',used_rows,'reads',used_reads);
END;
$select_program$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE fn regprocedure:='kaname._authority_resource_first_registration_select_v1(integer,integer)'::regprocedure;grantee record;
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
        ('_authority_crud_storage_v3()',
         '7d66f571c2c8377f6ed10b288cc0ad54c69bb1cbb5ed1e6cdbf51f455bcf9907',
         '3c9927f7851c37752d0b3280127d9a11f28d746957e883460e89d3be0c2592b0',
         jsonb_build_array(
          jsonb_build_array($was$ ('_authority_resource_first_registration_grant_pending_v1(jsonb,jsonb,timestamptz)','3c21c531c6e94be898688fee58c9fe211845325cd5b3ad5950261f3fda91657b',false,'v',true,'private'),$was$,$becomes$ ('_authority_resource_first_registration_select_v1(integer,integer)','baaed8e5d0b60e3c2ea805574cdfb2475f2df06724481cd14a63007419e68895',false,'v',true,'private'),
 ('_authority_resource_first_registration_grant_pending_v1(jsonb,jsonb,timestamptz)','3c21c531c6e94be898688fee58c9fe211845325cd5b3ad5950261f3fda91657b',false,'v',true,'private'),$becomes$),
          jsonb_build_array($was$ IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;$was$,$becomes$ IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT FROM pg_catalog.pg_proc p WHERE p.oid=to_regprocedure('kaname._authority_resource_first_registration_select_v1(integer,integer)')
  AND p.prokind='f' AND p.proowner=owner_oid AND p.prorettype='jsonb'::regtype AND NOT p.proretset
  AND NOT p.proisstrict AND NOT p.prosecdef AND p.provolatile='v' AND p.provariadic=0 AND p.pronargdefaults=0
  AND p.pronargs=2 AND p.proargmodes IS NULL AND p.proallargtypes IS NULL
  AND p.proargnames=ARRAY['p_rows','p_reads'] AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'])
 THEN RETURN false;END IF;$becomes$))),
        ('_authority_full_contract_storage_v3()',
         '2740a3be393e90a40d84a6a5586ac12452c7441c4f8bdeb933686170e0493d5b',
         'd81460b39d16c86d460da4f2d717574fba1c0116ba70fa830403f34cc6c9cdac',
         jsonb_build_array(
          jsonb_build_array($was$7d66f571c2c8377f6ed10b288cc0ad54c69bb1cbb5ed1e6cdbf51f455bcf9907$was$,$becomes$3c9927f7851c37752d0b3280127d9a11f28d746957e883460e89d3be0c2592b0$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '57139a7197fa7468c4d2e988eb429e4f3ca1c3226cb0bd62fcaba4428b785300',
         'adc5835ad3953d45ce485c127c93a92f9c76e0e93f561914f9ee829a4e05e6cc',
         jsonb_build_array(
          jsonb_build_array($was$7d66f571c2c8377f6ed10b288cc0ad54c69bb1cbb5ed1e6cdbf51f455bcf9907$was$,$becomes$3c9927f7851c37752d0b3280127d9a11f28d746957e883460e89d3be0c2592b0$becomes$),
          jsonb_build_array($was$2740a3be393e90a40d84a6a5586ac12452c7441c4f8bdeb933686170e0493d5b$was$,$becomes$d81460b39d16c86d460da4f2d717574fba1c0116ba70fa830403f34cc6c9cdac$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '685190f23ba1fe07e82fee997cc84f587eb25a74d9561522aa05e638080afdf2',
         'df5cea93ef711dca7b1f2705d5059bb8e6552274072a451e618deffb672a9c0d',
         jsonb_build_array(
          jsonb_build_array($was$2740a3be393e90a40d84a6a5586ac12452c7441c4f8bdeb933686170e0493d5b$was$,$becomes$d81460b39d16c86d460da4f2d717574fba1c0116ba70fa830403f34cc6c9cdac$becomes$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '820b3137568529b403371c41d865679b61c21d7259a580d01fcfbc223376a291',
         '846547deea3e79fd8cf24db41dbb0024a38a370b1569e8a503fdd6b2cebb1166',
         jsonb_build_array(
          jsonb_build_array($was$685190f23ba1fe07e82fee997cc84f587eb25a74d9561522aa05e638080afdf2$was$,$becomes$df5cea93ef711dca7b1f2705d5059bb8e6552274072a451e618deffb672a9c0d$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration Grant selection predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration Grant selection replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration Grant selection body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration Grant selection installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration Grant selection storage graph differs' USING ERRCODE='55000';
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
         '846547deea3e79fd8cf24db41dbb0024a38a370b1569e8a503fdd6b2cebb1166',
         '820b3137568529b403371c41d865679b61c21d7259a580d01fcfbc223376a291',
         jsonb_build_array(
          jsonb_build_array($was$df5cea93ef711dca7b1f2705d5059bb8e6552274072a451e618deffb672a9c0d$was$,$becomes$685190f23ba1fe07e82fee997cc84f587eb25a74d9561522aa05e638080afdf2$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         'df5cea93ef711dca7b1f2705d5059bb8e6552274072a451e618deffb672a9c0d',
         '685190f23ba1fe07e82fee997cc84f587eb25a74d9561522aa05e638080afdf2',
         jsonb_build_array(
          jsonb_build_array($was$d81460b39d16c86d460da4f2d717574fba1c0116ba70fa830403f34cc6c9cdac$was$,$becomes$2740a3be393e90a40d84a6a5586ac12452c7441c4f8bdeb933686170e0493d5b$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'adc5835ad3953d45ce485c127c93a92f9c76e0e93f561914f9ee829a4e05e6cc',
         '57139a7197fa7468c4d2e988eb429e4f3ca1c3226cb0bd62fcaba4428b785300',
         jsonb_build_array(
          jsonb_build_array($was$d81460b39d16c86d460da4f2d717574fba1c0116ba70fa830403f34cc6c9cdac$was$,$becomes$2740a3be393e90a40d84a6a5586ac12452c7441c4f8bdeb933686170e0493d5b$becomes$),
          jsonb_build_array($was$3c9927f7851c37752d0b3280127d9a11f28d746957e883460e89d3be0c2592b0$was$,$becomes$7d66f571c2c8377f6ed10b288cc0ad54c69bb1cbb5ed1e6cdbf51f455bcf9907$becomes$))),
        ('_authority_full_contract_storage_v3()',
         'd81460b39d16c86d460da4f2d717574fba1c0116ba70fa830403f34cc6c9cdac',
         '2740a3be393e90a40d84a6a5586ac12452c7441c4f8bdeb933686170e0493d5b',
         jsonb_build_array(
          jsonb_build_array($was$3c9927f7851c37752d0b3280127d9a11f28d746957e883460e89d3be0c2592b0$was$,$becomes$7d66f571c2c8377f6ed10b288cc0ad54c69bb1cbb5ed1e6cdbf51f455bcf9907$becomes$))),
        ('_authority_crud_storage_v3()',
         '3c9927f7851c37752d0b3280127d9a11f28d746957e883460e89d3be0c2592b0',
         '7d66f571c2c8377f6ed10b288cc0ad54c69bb1cbb5ed1e6cdbf51f455bcf9907',
         jsonb_build_array(
          jsonb_build_array($was$ IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT FROM pg_catalog.pg_proc p WHERE p.oid=to_regprocedure('kaname._authority_resource_first_registration_select_v1(integer,integer)')
  AND p.prokind='f' AND p.proowner=owner_oid AND p.prorettype='jsonb'::regtype AND NOT p.proretset
  AND NOT p.proisstrict AND NOT p.prosecdef AND p.provolatile='v' AND p.provariadic=0 AND p.pronargdefaults=0
  AND p.pronargs=2 AND p.proargmodes IS NULL AND p.proallargtypes IS NULL
  AND p.proargnames=ARRAY['p_rows','p_reads'] AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'])
 THEN RETURN false;END IF;$was$,$becomes$ IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;$becomes$),
          jsonb_build_array($was$ ('_authority_resource_first_registration_select_v1(integer,integer)','baaed8e5d0b60e3c2ea805574cdfb2475f2df06724481cd14a63007419e68895',false,'v',true,'private'),
 ('_authority_resource_first_registration_grant_pending_v1(jsonb,jsonb,timestamptz)','3c21c531c6e94be898688fee58c9fe211845325cd5b3ad5950261f3fda91657b',false,'v',true,'private'),$was$,$becomes$ ('_authority_resource_first_registration_grant_pending_v1(jsonb,jsonb,timestamptz)','3c21c531c6e94be898688fee58c9fe211845325cd5b3ad5950261f3fda91657b',false,'v',true,'private'),$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration Grant selection predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration Grant selection replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration Grant selection body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration Grant selection installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration Grant selection storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$storage$;
-- +goose StatementEnd

DROP FUNCTION kaname._authority_resource_first_registration_select_v1(integer,integer);
