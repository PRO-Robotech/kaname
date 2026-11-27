-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Вход для первой регистрации через выделенного исполнителя. Обычные
-- ACL записи связаны с его парой только на этапе подготовки.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_resource_first_registration_write_oid_v1(p_proof jsonb) RETURNS oid
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $acl_role$
DECLARE
 storage oid:=to_regclass('pg_temp.kaname_authority_first_registration_executor');
 writer record;
 invoker oid:=(p_proof->>'invoker_oid')::oid;
BEGIN
 PERFORM kaname.authority_protocol_require_owner();
 IF invoker IS NULL THEN RAISE EXCEPTION 'resource write ACL principal missing' USING ERRCODE='42501';END IF;
 IF storage IS NULL THEN RETURN invoker;END IF;
 IF NOT EXISTS(SELECT FROM pg_catalog.pg_class t
  WHERE t.oid=storage AND t.relnamespace=pg_my_temp_schema() AND t.relpersistence='t'
   AND t.relkind='r' AND t.relowner=current_user::regrole) THEN
  RAISE EXCEPTION 'first registration executor storage is not trusted' USING ERRCODE='42501';
 END IF;
 SELECT e.* INTO STRICT writer FROM ONLY pg_temp.kaname_authority_first_registration_executor e;
 IF p_proof->>'kind' IS DISTINCT FROM 'resource' OR p_proof->>'purpose' IS DISTINCT FROM 'participant'
  OR p_proof->>'mode' IS DISTINCT FROM 'global' OR p_proof->>'writer_contract' IS DISTINCT FROM '2'
  OR p_proof->>'consumer_abi' IS DISTINCT FROM '2' OR p_proof->>'consumer_profile' IS DISTINCT FROM 'resource_pending'
  OR writer.backend::text IS DISTINCT FROM p_proof->>'backend'
  OR writer.transaction_id::text IS DISTINCT FROM p_proof->>'transaction_id'
  OR writer.nonce::text IS DISTINCT FROM p_proof->>'nonce'
  OR writer.executor_oid IS DISTINCT FROM invoker OR writer.executor_name IS DISTINCT FROM session_user
  OR writer.runtime_oid=invoker OR NOT writer.prewait_open THEN
  RAISE EXCEPTION 'first registration executor differs from the signed attempt' USING ERRCODE='42501';
 END IF;
 RETURN writer.runtime_oid;
END;
$acl_role$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_resource_first_registration_prewait_v1(
 p_envelope jsonb,p_refs jsonb,p_model text,p_catalog text,p_projector text,p_rows integer,p_reads integer
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $prewait$
DECLARE
 intent jsonb:=p_envelope->'intent';
 identity jsonb;
 proof jsonb;
 pair record;
 grantee record;
 prepared record;
 storage oid;
 at_entry timestamptz;
 overhead_rows constant integer:=24;
 overhead_reads constant integer:=32;
BEGIN
 identity:=kaname._authority_role_actor_login_current_v1();
 IF identity IS NULL OR current_setting('transaction_isolation')<>'read committed'
  OR to_regclass('pg_temp.kaname_authority_first_registration_executor') IS NOT NULL
  OR to_regclass('pg_temp.kaname_authority_resource_manifest') IS NOT NULL THEN
  RAISE EXCEPTION 'first registration requires a fresh enrolled executor' USING ERRCODE='42501';
 END IF;
 IF p_rows IS NULL OR p_rows NOT BETWEEN overhead_rows+1 AND 100000
  OR p_reads IS NULL OR p_reads NOT BETWEEN overhead_reads+1 AND 4096
  OR jsonb_typeof(p_envelope) IS DISTINCT FROM 'object' OR octet_length(p_envelope::text)>67108864 THEN
  RAISE EXCEPTION 'first registration executor prewait budget exceeded' USING ERRCODE='54000';
 END IF;
 IF p_envelope->'abi' IS DISTINCT FROM '2'::jsonb OR jsonb_typeof(intent) IS DISTINCT FROM 'object'
  OR intent->'Action' IS DISTINCT FROM '1'::jsonb OR intent ? 'kind'
  OR kaname.access_labels_valid_v1(intent->'InitialAccessLabels') IS DISTINCT FROM true
  OR intent->'InitialAccessLabels'='{}'::jsonb
  OR jsonb_typeof(p_envelope->'initial_issuer_population') IS DISTINCT FROM 'object'
  OR jsonb_typeof(p_envelope->'initial_source_holds') IS DISTINCT FROM 'object' THEN
  RAISE EXCEPTION 'first registration executor requires protected NEW and all source holds' USING ERRCODE='42501';
 END IF;

 -- Enter the standard FULL resource coordinator. SELECTs use the actual
 -- enrolled login. Only the legacy write ACLs below use the associated role.
 at_entry:=kaname.authority_resource_enter_v3('global',ARRAY[]::text[],p_refs,p_model,p_catalog,p_projector);
 proof:=kaname.authority_protocol_attestation();
 IF proof->>'kind' IS DISTINCT FROM 'resource' OR proof->>'purpose' IS DISTINCT FROM 'participant'
  OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2'
  OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'resource_pending'
  OR proof->>'consumer_finalized' IS DISTINCT FROM 'false'
  OR proof->>'invoker_oid' IS DISTINCT FROM identity->>'invoker_oid' THEN
  RAISE EXCEPTION 'first registration executor admission did not match' USING ERRCODE='42501';
 END IF;
 SELECT e.role_oid,e.role_name,e.runtime_oid,e.runtime_name INTO STRICT pair
  FROM ONLY kaname.authority_role_actor_login e
  WHERE e.singleton AND e.role_oid=(proof->>'invoker_oid')::oid AND e.role_name=session_user FOR SHARE NOWAIT;
 IF kaname.authority_role_actor_pair_ready_v1(pair.runtime_oid,pair.runtime_name::text) IS DISTINCT FROM true
  OR has_schema_privilege(pair.runtime_oid,'kaname','USAGE') IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'first registration linked runtime changed' USING ERRCODE='42501';
 END IF;
 CREATE TEMP TABLE pg_temp.kaname_authority_first_registration_executor(
  singleton boolean PRIMARY KEY CHECK(singleton), backend integer NOT NULL, transaction_id xid8 NOT NULL,
  nonce uuid NOT NULL,executor_oid oid NOT NULL,executor_name name NOT NULL,runtime_oid oid NOT NULL,
  runtime_name name NOT NULL,prewait_open boolean NOT NULL
 ) ON COMMIT DROP;
 storage:='pg_temp.kaname_authority_first_registration_executor'::regclass;
 REVOKE ALL ON TABLE pg_temp.kaname_authority_first_registration_executor FROM PUBLIC;
 FOR grantee IN SELECT DISTINCT u.rolname FROM pg_catalog.pg_class t
  CROSS JOIN LATERAL aclexplode(t.relacl) a JOIN pg_catalog.pg_roles u ON u.oid=a.grantee
  WHERE t.oid=storage AND a.grantee<>t.relowner LOOP
  EXECUTE format('REVOKE ALL ON TABLE pg_temp.kaname_authority_first_registration_executor FROM %I',grantee.rolname);
 END LOOP;
 INSERT INTO pg_temp.kaname_authority_first_registration_executor VALUES(true,(proof->>'backend')::integer,
  (proof->>'transaction_id')::xid8,(proof->>'nonce')::uuid,pair.role_oid,pair.role_name,pair.runtime_oid,pair.runtime_name,true);

 SELECT * INTO STRICT prepared FROM kaname._authority_resource_registration_direct_prepare_v2(
  p_envelope,p_rows-overhead_rows,p_reads-overhead_reads);
 IF prepared.logical_rows IS NULL OR prepared.logical_rows NOT BETWEEN 0 AND p_rows-overhead_rows
  OR prepared.logical_reads IS NULL OR prepared.logical_reads NOT BETWEEN 0 AND p_reads-overhead_reads THEN
  RAISE EXCEPTION 'first registration executor exceeded prewait budget' USING ERRCODE='54000';
 END IF;
 UPDATE pg_temp.kaname_authority_first_registration_executor SET prewait_open=false WHERE singleton AND prewait_open;
 IF NOT FOUND THEN RAISE EXCEPTION 'first registration prewait binding changed' USING ERRCODE='42501';END IF;
 RETURN jsonb_build_object('entry_at',at_entry,'rows',prepared.logical_rows+overhead_rows,
  'reads',prepared.logical_reads+overhead_reads);
EXCEPTION WHEN lock_not_available THEN
 RAISE EXCEPTION 'first registration enrollment is busy' USING ERRCODE='40001';
END;
$prewait$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_resource_first_registration_clock_v1(p_intent jsonb,p_rows integer,p_reads integer)
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $clock$
DECLARE
 proof jsonb;
 storage oid:=to_regclass('pg_temp.kaname_authority_first_registration_executor');
 linked_runtime oid;
 chosen record;
 overhead constant integer:=8;
BEGIN
 IF kaname._authority_role_actor_login_current_v1() IS NULL
  OR storage IS NULL
  OR to_regclass('pg_temp.kaname_authority_resource_manifest') IS NULL
  OR p_intent->'Action' IS DISTINCT FROM '1'::jsonb OR p_intent ? 'kind'
  OR kaname.access_labels_valid_v1(p_intent->'InitialAccessLabels') IS DISTINCT FROM true
  OR p_intent->'InitialAccessLabels'='{}'::jsonb THEN
  RAISE EXCEPTION 'first registration clock requires the enrolled prepared resource' USING ERRCODE='42501';
 END IF;
 IF p_rows IS NULL OR p_rows NOT BETWEEN overhead AND 100000
  OR p_reads IS NULL OR p_reads NOT BETWEEN overhead+1 AND 4096 THEN
  RAISE EXCEPTION 'first registration clock budget exceeded' USING ERRCODE='54000';
 END IF;
 IF NOT EXISTS(SELECT FROM pg_catalog.pg_class t
  WHERE t.oid=storage AND t.relnamespace=pg_my_temp_schema() AND t.relpersistence='t'
   AND t.relkind='r' AND t.relowner=current_user::regrole) THEN
  RAISE EXCEPTION 'first registration executor storage is not trusted' USING ERRCODE='42501';
 END IF;
 IF NOT EXISTS(SELECT FROM ONLY pg_temp.kaname_authority_first_registration_executor e
  WHERE e.singleton AND NOT e.prewait_open AND e.backend=pg_backend_pid()
   AND e.transaction_id=pg_current_xact_id_if_assigned() AND e.executor_name=session_user) THEN
  RAISE EXCEPTION 'first registration clock belongs to another attempt' USING ERRCODE='42501';
 END IF;
 proof:=kaname.authority_protocol_attestation();
 IF proof->>'kind' IS DISTINCT FROM 'resource' OR proof->>'purpose' IS DISTINCT FROM 'participant'
  OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2'
  OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'resource_pending'
  OR proof->>'consumer_finalized' IS DISTINCT FROM 'false' THEN
  RAISE EXCEPTION 'first registration clock is already selected' USING ERRCODE='42501';
 END IF;
 SELECT e.runtime_oid INTO STRICT linked_runtime FROM ONLY pg_temp.kaname_authority_first_registration_executor e
  WHERE e.singleton AND e.nonce=(proof->>'nonce')::uuid AND e.executor_oid=(proof->>'invoker_oid')::oid;
 IF linked_runtime IS NOT DISTINCT FROM (proof->>'invoker_oid')::oid THEN
  RAISE EXCEPTION 'first registration requires linked runtime ACL' USING ERRCODE='42501';
 END IF;
 SELECT * INTO STRICT chosen FROM kaname.authority_resource_finalize_v2(p_intent,p_rows-overhead,p_reads-overhead);
 IF NOT EXISTS(SELECT FROM ONLY pg_temp.kaname_authority_resource_manifest m
  WHERE m.state='grant_pending' AND m.intent=p_intent AND m.nonce=proof->>'nonce'
   AND m.decision_at=chosen.decision_at AND m.writes='[]'::jsonb AND m.registration_program IS NULL
   AND m.registration_authority#>>'{initial_grant_enrollment,runtime_oid}'=linked_runtime::text) THEN
  RAISE EXCEPTION 'first registration Grant boundary is not sealed' USING ERRCODE='42501';
 END IF;
 RETURN jsonb_build_object('decision_at',chosen.decision_at,'rows',chosen.logical_rows+overhead,
  'reads',chosen.logical_reads+overhead);
END;
$clock$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE fn regprocedure;grantee record;seat name;
BEGIN
 FOREACH fn IN ARRAY ARRAY['kaname._authority_resource_first_registration_write_oid_v1(jsonb)'::regprocedure,
  'kaname.authority_resource_first_registration_prewait_v1(jsonb,jsonb,text,text,text,integer,integer)'::regprocedure,'kaname.authority_resource_first_registration_clock_v1(jsonb,integer,integer)'::regprocedure] LOOP
  FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
   CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
   LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
   EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
     CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE format('%I',grantee.rolname) END);
  END LOOP;
 END LOOP;
 SELECT r.rolname INTO seat FROM ONLY kaname.authority_role_actor_login e
 JOIN pg_catalog.pg_roles r ON (r.oid,r.rolname)=(e.role_oid,e.role_name)
 JOIN pg_catalog.pg_roles u ON (u.oid,u.rolname)=(e.runtime_oid,e.runtime_name)
 WHERE e.singleton AND e.role_oid<>e.runtime_oid AND kaname._authority_role_actor_ordinary_login_v1(r.oid)
  AND NOT EXISTS(SELECT FROM pg_catalog.pg_auth_members m WHERE m.roleid=r.oid);
 IF FOUND THEN
 EXECUTE format('GRANT EXECUTE ON FUNCTION kaname.authority_resource_first_registration_prewait_v1(jsonb,jsonb,text,text,text,integer,integer),kaname.authority_resource_first_registration_clock_v1(jsonb,integer,integer) TO %I',seat);
 EXECUTE format('GRANT SELECT ON kaname.object_project_binding,kaname.registration_account_writer_assignment TO %I',seat);
 END IF;
END;
$acl$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $storage$
DECLARE item record;fn regprocedure;original text;body text;definition text;marker text;edit jsonb;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('_authority_resource_audit_capture_wait_v2(jsonb,integer,integer,boolean)',
         '48833909f08147b697650810555b86266f9f7b6b0c41951fee89ba22ec25fd97',
         'bc9edcfae999b14acee5ab0d716592f5fb91c93d69cd92e29e0b46e39c35abb6',
         jsonb_build_array(
          jsonb_build_array($was$invoker:=(proof->>'invoker_oid')::oid;$was$,$becomes$invoker:=kaname._authority_resource_first_registration_write_oid_v1(proof);$becomes$))),
        ('_authority_resource_reconcile_wait_v2(integer,integer)',
         '2e5af4934a850ef95f1a333ad71694bd4f27fa51f1b0de19b670ed9f3ca5d8fa',
         '993fde17ebf7d3c9658aeff21535f3a64c15c9bccc492b33bfc3df4b92487933',
         jsonb_build_array(
          jsonb_build_array($was$invoker:=(proof->>'invoker_oid')::oid;$was$,$becomes$invoker:=kaname._authority_resource_first_registration_write_oid_v1(proof);$becomes$))),
        ('_authority_resource_registration_binding_wait_v2(jsonb,jsonb,integer)',
         '8737eebc8314ab0caf06537329e3d376f94daaaedd424faf11df30c7d41e8fa2',
         '5390aa55672e01ecc1d5fa7d14af5449a7169836f173e5ef4af9802dedbd55c5',
         jsonb_build_array(
          jsonb_build_array($was$invoker:=(proof->>'invoker_oid')::oid;$was$,$becomes$invoker:=kaname._authority_resource_first_registration_write_oid_v1(proof);$becomes$))),
        ('_authority_resource_catalog_capture_wait_v2(jsonb,integer,integer,boolean)',
         'c2dce8593b8f7616af573591ed0d439f822054f78f96de78ff8fc20d59efde18',
         '1ec3d4621ba400812f953c1a06f154935650dc27082a1c4010a73b2b3bcaf747',
         jsonb_build_array(
          jsonb_build_array($was$has_column_privilege(invoker,'kaname.catalog_resource','project_bindings_held','UPDATE')$was$,$becomes$has_column_privilege(kaname._authority_resource_first_registration_write_oid_v1(proof),'kaname.catalog_resource','project_bindings_held','UPDATE')$becomes$))),
        ('_authority_resource_physical_relations_capture_v2(jsonb,integer,boolean)',
         'e01481c788b47322941e6c6753d9d38e44e1bdcee973a8fb6292aed42d9ce54f',
         '5d72f800f215b573edc2cb69c5e0663051c2b6a64d57aa7722be9ffe1e8828b8',
         jsonb_build_array(
          jsonb_build_array($was$ used_reads:=used_reads+1;
 IF NOT has_schema_privilege(invoker,'kaname','USAGE')$was$,$becomes$ invoker:=kaname._authority_resource_first_registration_write_oid_v1(proof);
 used_reads:=used_reads+1;
 IF NOT has_schema_privilege(invoker,'kaname','USAGE')$becomes$))),
        ('_authority_sequence_reserve_v3(text,jsonb,integer)',
         '76e3ea26f6401f26ad25e168b0dc4399065648b354e7c8b96750a6d802128190',
         '311c83a6551650d90a94f6efd7edaf0dcdc1eaec554bc0590db5913025136648',
         jsonb_build_array(
          jsonb_build_array($was$DECLARE proof jsonb;owner_oid oid;$was$,$becomes$DECLARE proof jsonb;owner_oid oid;business_oid oid;$becomes$),
          jsonb_build_array($was$ -- RX каждой actual таблицы предшествует любому её key, как direct INSERT.$was$,$becomes$ business_oid:=(proof->>'invoker_oid')::oid;
 IF p_family='resource' THEN business_oid:=kaname._authority_resource_first_registration_write_oid_v1(proof);END IF;
 -- RX каждой actual таблицы предшествует любому её key, как direct INSERT.$becomes$),
          jsonb_build_array($was$has_table_privilege((proof->>'invoker_oid')::oid,table_id,'INSERT')$was$,$becomes$has_table_privilege(business_oid,table_id,'INSERT')$becomes$),
          jsonb_build_array($was$has_sequence_privilege((proof->>'invoker_oid')::oid,sequence_id,'USAGE,UPDATE')$was$,$becomes$has_sequence_privilege(business_oid,sequence_id,'USAGE,UPDATE')$becomes$))),
        ('authority_role_actor_grant_v1(regrole)',
         '234a6e24fde3aaf1a51f9bef43ba66818c072d4e9608b1fbd38a4237cda46311',
         'a0ef7338fddb7059f43cfc56d6f111f252753e2e50370c060adcc1df9c734a92',
         jsonb_build_array(
          jsonb_build_array($was$'authority_resource_first_registration_issuer_v1(jsonb,jsonb,text[],jsonb,integer,integer)'$was$,$becomes$'authority_resource_first_registration_issuer_v1(jsonb,jsonb,text[],jsonb,integer,integer)',
  'authority_resource_first_registration_prewait_v1(jsonb,jsonb,text,text,text,integer,integer)','authority_resource_first_registration_clock_v1(jsonb,integer,integer)'$becomes$),
          jsonb_build_array($was$'resource_journal','fga_outbox','resource_reconcile_outbox','audit_outbox','authority_semantic_identity'$was$,$becomes$'resource_journal','fga_outbox','resource_reconcile_outbox','audit_outbox','authority_semantic_identity',
  'object_project_binding','registration_account_writer_assignment'$becomes$))),
        ('_authority_crud_storage_v3()',
         '0872e7d69b6216b951ab0a810741628389489ac1b5eac78397974e1ad3b286e2',
         '70c3e60c83bbecd550f8168d8af8bca063154a8f1c28374590b01b9b83b4b945',
         jsonb_build_array(
          jsonb_build_array($was$48833909f08147b697650810555b86266f9f7b6b0c41951fee89ba22ec25fd97$was$,$becomes$bc9edcfae999b14acee5ab0d716592f5fb91c93d69cd92e29e0b46e39c35abb6$becomes$),
          jsonb_build_array($was$2e5af4934a850ef95f1a333ad71694bd4f27fa51f1b0de19b670ed9f3ca5d8fa$was$,$becomes$993fde17ebf7d3c9658aeff21535f3a64c15c9bccc492b33bfc3df4b92487933$becomes$),
          jsonb_build_array($was$8737eebc8314ab0caf06537329e3d376f94daaaedd424faf11df30c7d41e8fa2$was$,$becomes$5390aa55672e01ecc1d5fa7d14af5449a7169836f173e5ef4af9802dedbd55c5$becomes$),
          jsonb_build_array($was$c2dce8593b8f7616af573591ed0d439f822054f78f96de78ff8fc20d59efde18$was$,$becomes$1ec3d4621ba400812f953c1a06f154935650dc27082a1c4010a73b2b3bcaf747$becomes$),
          jsonb_build_array($was$e01481c788b47322941e6c6753d9d38e44e1bdcee973a8fb6292aed42d9ce54f$was$,$becomes$5d72f800f215b573edc2cb69c5e0663051c2b6a64d57aa7722be9ffe1e8828b8$becomes$),
          jsonb_build_array($was$76e3ea26f6401f26ad25e168b0dc4399065648b354e7c8b96750a6d802128190$was$,$becomes$311c83a6551650d90a94f6efd7edaf0dcdc1eaec554bc0590db5913025136648$becomes$),
          jsonb_build_array($was$234a6e24fde3aaf1a51f9bef43ba66818c072d4e9608b1fbd38a4237cda46311$was$,$becomes$a0ef7338fddb7059f43cfc56d6f111f252753e2e50370c060adcc1df9c734a92$becomes$),
          jsonb_build_array($was$ ('authority_resource_first_registration_issuer_v1(jsonb,jsonb,text[],jsonb,integer,integer)','07857e27ad3cd73370a173fc2c344cc50cb753f808bcd50df01191a58f930c58',true,'v',true,'role_login'),$was$,$becomes$ ('_authority_resource_first_registration_write_oid_v1(jsonb)','8edb94ad62dbdae15bed487e7f09411ac0fa5286da4c9e149b6855af6dbb329d',false,'s',true,'private'),
 ('authority_resource_first_registration_prewait_v1(jsonb,jsonb,text,text,text,integer,integer)','c0f25110345779d43efe2cc4da7cf5770c725325350f8e34712342f1fabf1569',true,'v',true,'role_login'),
 ('authority_resource_first_registration_clock_v1(jsonb,integer,integer)','099cdfe25af3671c9c1dc21c43e9b10d9416701b26608149ecfa4467fb5ff73e',true,'v',true,'role_login'),
 ('authority_resource_first_registration_issuer_v1(jsonb,jsonb,text[],jsonb,integer,integer)','07857e27ad3cd73370a173fc2c344cc50cb753f808bcd50df01191a58f930c58',true,'v',true,'role_login'),$becomes$),
          jsonb_build_array($was$  ('authority_resource_first_registration_issuer_v1(jsonb,jsonb,text[],jsonb,integer,integer)','jsonb',6,ARRAY['p_intent','p_expected','p_keys','p_epochs','p_rows','p_reads']),$was$,$becomes$  ('authority_resource_first_registration_prewait_v1(jsonb,jsonb,text,text,text,integer,integer)','jsonb',7,ARRAY['p_envelope','p_refs','p_model','p_catalog','p_projector','p_rows','p_reads']),
  ('authority_resource_first_registration_clock_v1(jsonb,integer,integer)','jsonb',3,ARRAY['p_intent','p_rows','p_reads']),
  ('authority_resource_first_registration_issuer_v1(jsonb,jsonb,text[],jsonb,integer,integer)','jsonb',6,ARRAY['p_intent','p_expected','p_keys','p_epochs','p_rows','p_reads']),$becomes$))),
        ('_authority_full_contract_storage_v3()',
         '97a092a20f7a388fe7940f601ca68559bb8b69ff2637edb2a1cb340c42fbab08',
         '0d12eb8737de411fd5f677488f60853985ebd62ffd7f6ca962afa6d6cf500f6b',
         jsonb_build_array(
          jsonb_build_array($was$0872e7d69b6216b951ab0a810741628389489ac1b5eac78397974e1ad3b286e2$was$,$becomes$70c3e60c83bbecd550f8168d8af8bca063154a8f1c28374590b01b9b83b4b945$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '96db99d0634c0eca829f9dcad1f9588c67bf215215a9529c0a8b182184618416',
         '8f8241921eddfae53bf08f7021e0a33a9db306a6410c0459f502472fdd5da6eb',
         jsonb_build_array(
          jsonb_build_array($was$0872e7d69b6216b951ab0a810741628389489ac1b5eac78397974e1ad3b286e2$was$,$becomes$70c3e60c83bbecd550f8168d8af8bca063154a8f1c28374590b01b9b83b4b945$becomes$),
          jsonb_build_array($was$97a092a20f7a388fe7940f601ca68559bb8b69ff2637edb2a1cb340c42fbab08$was$,$becomes$0d12eb8737de411fd5f677488f60853985ebd62ffd7f6ca962afa6d6cf500f6b$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         'e28e596c1e637b560841f743ca8ca0d44b3828e83aeceabe5e8c5f663c2bd4f8',
         '36eeb158bcfe86aa595091849280e1d0bdf6eee0bedb791fb729b0b1328b0376',
         jsonb_build_array(
          jsonb_build_array($was$97a092a20f7a388fe7940f601ca68559bb8b69ff2637edb2a1cb340c42fbab08$was$,$becomes$0d12eb8737de411fd5f677488f60853985ebd62ffd7f6ca962afa6d6cf500f6b$becomes$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '49d770600a7bac3867dcddc6d69c6073a13fd478be7ffc4a8e707ef20b570bd3',
         '53e98ba6e6bc38e62b3b345e1170ade0c9e2f95148fb2426e5687321e7228db2',
         jsonb_build_array(
          jsonb_build_array($was$e28e596c1e637b560841f743ca8ca0d44b3828e83aeceabe5e8c5f663c2bd4f8$was$,$becomes$36eeb158bcfe86aa595091849280e1d0bdf6eee0bedb791fb729b0b1328b0376$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration enrolled prewait predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration enrolled prewait replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration enrolled prewait body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration enrolled prewait installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration enrolled prewait storage graph differs' USING ERRCODE='55000';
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
         '53e98ba6e6bc38e62b3b345e1170ade0c9e2f95148fb2426e5687321e7228db2',
         '49d770600a7bac3867dcddc6d69c6073a13fd478be7ffc4a8e707ef20b570bd3',
         jsonb_build_array(
          jsonb_build_array($was$36eeb158bcfe86aa595091849280e1d0bdf6eee0bedb791fb729b0b1328b0376$was$,$becomes$e28e596c1e637b560841f743ca8ca0d44b3828e83aeceabe5e8c5f663c2bd4f8$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '36eeb158bcfe86aa595091849280e1d0bdf6eee0bedb791fb729b0b1328b0376',
         'e28e596c1e637b560841f743ca8ca0d44b3828e83aeceabe5e8c5f663c2bd4f8',
         jsonb_build_array(
          jsonb_build_array($was$0d12eb8737de411fd5f677488f60853985ebd62ffd7f6ca962afa6d6cf500f6b$was$,$becomes$97a092a20f7a388fe7940f601ca68559bb8b69ff2637edb2a1cb340c42fbab08$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '8f8241921eddfae53bf08f7021e0a33a9db306a6410c0459f502472fdd5da6eb',
         '96db99d0634c0eca829f9dcad1f9588c67bf215215a9529c0a8b182184618416',
         jsonb_build_array(
          jsonb_build_array($was$0d12eb8737de411fd5f677488f60853985ebd62ffd7f6ca962afa6d6cf500f6b$was$,$becomes$97a092a20f7a388fe7940f601ca68559bb8b69ff2637edb2a1cb340c42fbab08$becomes$),
          jsonb_build_array($was$70c3e60c83bbecd550f8168d8af8bca063154a8f1c28374590b01b9b83b4b945$was$,$becomes$0872e7d69b6216b951ab0a810741628389489ac1b5eac78397974e1ad3b286e2$becomes$))),
        ('_authority_full_contract_storage_v3()',
         '0d12eb8737de411fd5f677488f60853985ebd62ffd7f6ca962afa6d6cf500f6b',
         '97a092a20f7a388fe7940f601ca68559bb8b69ff2637edb2a1cb340c42fbab08',
         jsonb_build_array(
          jsonb_build_array($was$70c3e60c83bbecd550f8168d8af8bca063154a8f1c28374590b01b9b83b4b945$was$,$becomes$0872e7d69b6216b951ab0a810741628389489ac1b5eac78397974e1ad3b286e2$becomes$))),
        ('_authority_crud_storage_v3()',
         '70c3e60c83bbecd550f8168d8af8bca063154a8f1c28374590b01b9b83b4b945',
         '0872e7d69b6216b951ab0a810741628389489ac1b5eac78397974e1ad3b286e2',
         jsonb_build_array(
          jsonb_build_array($was$  ('authority_resource_first_registration_prewait_v1(jsonb,jsonb,text,text,text,integer,integer)','jsonb',7,ARRAY['p_envelope','p_refs','p_model','p_catalog','p_projector','p_rows','p_reads']),
  ('authority_resource_first_registration_clock_v1(jsonb,integer,integer)','jsonb',3,ARRAY['p_intent','p_rows','p_reads']),
  ('authority_resource_first_registration_issuer_v1(jsonb,jsonb,text[],jsonb,integer,integer)','jsonb',6,ARRAY['p_intent','p_expected','p_keys','p_epochs','p_rows','p_reads']),$was$,$becomes$  ('authority_resource_first_registration_issuer_v1(jsonb,jsonb,text[],jsonb,integer,integer)','jsonb',6,ARRAY['p_intent','p_expected','p_keys','p_epochs','p_rows','p_reads']),$becomes$),
          jsonb_build_array($was$ ('_authority_resource_first_registration_write_oid_v1(jsonb)','8edb94ad62dbdae15bed487e7f09411ac0fa5286da4c9e149b6855af6dbb329d',false,'s',true,'private'),
 ('authority_resource_first_registration_prewait_v1(jsonb,jsonb,text,text,text,integer,integer)','c0f25110345779d43efe2cc4da7cf5770c725325350f8e34712342f1fabf1569',true,'v',true,'role_login'),
 ('authority_resource_first_registration_clock_v1(jsonb,integer,integer)','099cdfe25af3671c9c1dc21c43e9b10d9416701b26608149ecfa4467fb5ff73e',true,'v',true,'role_login'),
 ('authority_resource_first_registration_issuer_v1(jsonb,jsonb,text[],jsonb,integer,integer)','07857e27ad3cd73370a173fc2c344cc50cb753f808bcd50df01191a58f930c58',true,'v',true,'role_login'),$was$,$becomes$ ('authority_resource_first_registration_issuer_v1(jsonb,jsonb,text[],jsonb,integer,integer)','07857e27ad3cd73370a173fc2c344cc50cb753f808bcd50df01191a58f930c58',true,'v',true,'role_login'),$becomes$),
          jsonb_build_array($was$a0ef7338fddb7059f43cfc56d6f111f252753e2e50370c060adcc1df9c734a92$was$,$becomes$234a6e24fde3aaf1a51f9bef43ba66818c072d4e9608b1fbd38a4237cda46311$becomes$),
          jsonb_build_array($was$311c83a6551650d90a94f6efd7edaf0dcdc1eaec554bc0590db5913025136648$was$,$becomes$76e3ea26f6401f26ad25e168b0dc4399065648b354e7c8b96750a6d802128190$becomes$),
          jsonb_build_array($was$5d72f800f215b573edc2cb69c5e0663051c2b6a64d57aa7722be9ffe1e8828b8$was$,$becomes$e01481c788b47322941e6c6753d9d38e44e1bdcee973a8fb6292aed42d9ce54f$becomes$),
          jsonb_build_array($was$1ec3d4621ba400812f953c1a06f154935650dc27082a1c4010a73b2b3bcaf747$was$,$becomes$c2dce8593b8f7616af573591ed0d439f822054f78f96de78ff8fc20d59efde18$becomes$),
          jsonb_build_array($was$5390aa55672e01ecc1d5fa7d14af5449a7169836f173e5ef4af9802dedbd55c5$was$,$becomes$8737eebc8314ab0caf06537329e3d376f94daaaedd424faf11df30c7d41e8fa2$becomes$),
          jsonb_build_array($was$993fde17ebf7d3c9658aeff21535f3a64c15c9bccc492b33bfc3df4b92487933$was$,$becomes$2e5af4934a850ef95f1a333ad71694bd4f27fa51f1b0de19b670ed9f3ca5d8fa$becomes$),
          jsonb_build_array($was$bc9edcfae999b14acee5ab0d716592f5fb91c93d69cd92e29e0b46e39c35abb6$was$,$becomes$48833909f08147b697650810555b86266f9f7b6b0c41951fee89ba22ec25fd97$becomes$))),
        ('authority_role_actor_grant_v1(regrole)',
         'a0ef7338fddb7059f43cfc56d6f111f252753e2e50370c060adcc1df9c734a92',
         '234a6e24fde3aaf1a51f9bef43ba66818c072d4e9608b1fbd38a4237cda46311',
         jsonb_build_array(
          jsonb_build_array($was$'resource_journal','fga_outbox','resource_reconcile_outbox','audit_outbox','authority_semantic_identity',
  'object_project_binding','registration_account_writer_assignment'$was$,$becomes$'resource_journal','fga_outbox','resource_reconcile_outbox','audit_outbox','authority_semantic_identity'$becomes$),
          jsonb_build_array($was$'authority_resource_first_registration_issuer_v1(jsonb,jsonb,text[],jsonb,integer,integer)',
  'authority_resource_first_registration_prewait_v1(jsonb,jsonb,text,text,text,integer,integer)','authority_resource_first_registration_clock_v1(jsonb,integer,integer)'$was$,$becomes$'authority_resource_first_registration_issuer_v1(jsonb,jsonb,text[],jsonb,integer,integer)'$becomes$))),
        ('_authority_sequence_reserve_v3(text,jsonb,integer)',
         '311c83a6551650d90a94f6efd7edaf0dcdc1eaec554bc0590db5913025136648',
         '76e3ea26f6401f26ad25e168b0dc4399065648b354e7c8b96750a6d802128190',
         jsonb_build_array(
          jsonb_build_array($was$has_sequence_privilege(business_oid,sequence_id,'USAGE,UPDATE')$was$,$becomes$has_sequence_privilege((proof->>'invoker_oid')::oid,sequence_id,'USAGE,UPDATE')$becomes$),
          jsonb_build_array($was$has_table_privilege(business_oid,table_id,'INSERT')$was$,$becomes$has_table_privilege((proof->>'invoker_oid')::oid,table_id,'INSERT')$becomes$),
          jsonb_build_array($was$ business_oid:=(proof->>'invoker_oid')::oid;
 IF p_family='resource' THEN business_oid:=kaname._authority_resource_first_registration_write_oid_v1(proof);END IF;
 -- RX каждой actual таблицы предшествует любому её key, как direct INSERT.$was$,$becomes$ -- RX каждой actual таблицы предшествует любому её key, как direct INSERT.$becomes$),
          jsonb_build_array($was$DECLARE proof jsonb;owner_oid oid;business_oid oid;$was$,$becomes$DECLARE proof jsonb;owner_oid oid;$becomes$))),
        ('_authority_resource_physical_relations_capture_v2(jsonb,integer,boolean)',
         '5d72f800f215b573edc2cb69c5e0663051c2b6a64d57aa7722be9ffe1e8828b8',
         'e01481c788b47322941e6c6753d9d38e44e1bdcee973a8fb6292aed42d9ce54f',
         jsonb_build_array(
          jsonb_build_array($was$ invoker:=kaname._authority_resource_first_registration_write_oid_v1(proof);
 used_reads:=used_reads+1;
 IF NOT has_schema_privilege(invoker,'kaname','USAGE')$was$,$becomes$ used_reads:=used_reads+1;
 IF NOT has_schema_privilege(invoker,'kaname','USAGE')$becomes$))),
        ('_authority_resource_catalog_capture_wait_v2(jsonb,integer,integer,boolean)',
         '1ec3d4621ba400812f953c1a06f154935650dc27082a1c4010a73b2b3bcaf747',
         'c2dce8593b8f7616af573591ed0d439f822054f78f96de78ff8fc20d59efde18',
         jsonb_build_array(
          jsonb_build_array($was$has_column_privilege(kaname._authority_resource_first_registration_write_oid_v1(proof),'kaname.catalog_resource','project_bindings_held','UPDATE')$was$,$becomes$has_column_privilege(invoker,'kaname.catalog_resource','project_bindings_held','UPDATE')$becomes$))),
        ('_authority_resource_registration_binding_wait_v2(jsonb,jsonb,integer)',
         '5390aa55672e01ecc1d5fa7d14af5449a7169836f173e5ef4af9802dedbd55c5',
         '8737eebc8314ab0caf06537329e3d376f94daaaedd424faf11df30c7d41e8fa2',
         jsonb_build_array(
          jsonb_build_array($was$invoker:=kaname._authority_resource_first_registration_write_oid_v1(proof);$was$,$becomes$invoker:=(proof->>'invoker_oid')::oid;$becomes$))),
        ('_authority_resource_reconcile_wait_v2(integer,integer)',
         '993fde17ebf7d3c9658aeff21535f3a64c15c9bccc492b33bfc3df4b92487933',
         '2e5af4934a850ef95f1a333ad71694bd4f27fa51f1b0de19b670ed9f3ca5d8fa',
         jsonb_build_array(
          jsonb_build_array($was$invoker:=kaname._authority_resource_first_registration_write_oid_v1(proof);$was$,$becomes$invoker:=(proof->>'invoker_oid')::oid;$becomes$))),
        ('_authority_resource_audit_capture_wait_v2(jsonb,integer,integer,boolean)',
         'bc9edcfae999b14acee5ab0d716592f5fb91c93d69cd92e29e0b46e39c35abb6',
         '48833909f08147b697650810555b86266f9f7b6b0c41951fee89ba22ec25fd97',
         jsonb_build_array(
          jsonb_build_array($was$invoker:=kaname._authority_resource_first_registration_write_oid_v1(proof);$was$,$becomes$invoker:=(proof->>'invoker_oid')::oid;$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration enrolled prewait predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration enrolled prewait replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration enrolled prewait body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration enrolled prewait installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration enrolled prewait storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$storage$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE fn regprocedure;grantee record;seat name;
BEGIN
 SELECT r.rolname INTO seat FROM ONLY kaname.authority_role_actor_login e
 JOIN pg_catalog.pg_roles r ON (r.oid,r.rolname)=(e.role_oid,e.role_name)
 JOIN pg_catalog.pg_roles u ON (u.oid,u.rolname)=(e.runtime_oid,e.runtime_name)
 WHERE e.singleton AND e.role_oid<>e.runtime_oid AND kaname._authority_role_actor_ordinary_login_v1(r.oid)
  AND NOT EXISTS(SELECT FROM pg_catalog.pg_auth_members m WHERE m.roleid=r.oid);
 IF FOUND THEN

 EXECUTE format('REVOKE SELECT ON kaname.object_project_binding,kaname.registration_account_writer_assignment FROM %I',seat);
 END IF;
END;
$acl$;
-- +goose StatementEnd

DROP FUNCTION kaname.authority_resource_first_registration_clock_v1(jsonb,integer,integer);
DROP FUNCTION kaname.authority_resource_first_registration_prewait_v1(jsonb,jsonb,text,text,text,integer,integer);
DROP FUNCTION kaname._authority_resource_first_registration_write_oid_v1(jsonb);
