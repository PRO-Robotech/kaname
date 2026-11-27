-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Единственные часы Apply/Grant для назначенного исполнителя регистрации.
-- До подтверждения Grant программа записи недоступна, commit запрещён.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_resource_first_registration_enrollment_v1(p_manifest jsonb) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $enrolled$
DECLARE
 identity jsonb;
 proof jsonb;
 pair kaname.authority_role_actor_login%ROWTYPE;
BEGIN
 PERFORM kaname.authority_protocol_require_owner();
 identity:=kaname._authority_role_actor_login_current_v1();
 IF identity IS NULL THEN RETURN NULL;END IF;
 proof:=kaname.authority_protocol_attestation();
 IF proof->>'kind' IS DISTINCT FROM 'resource' OR proof->>'purpose' IS DISTINCT FROM 'participant'
  OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'consumer_profile' IS DISTINCT FROM 'resource_pending'
  OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'writer_contract' IS DISTINCT FROM '2'
  OR proof->>'consumer_finalized' IS DISTINCT FROM 'false'
  OR proof->>'invoker_oid' IS DISTINCT FROM identity->>'invoker_oid'
  OR p_manifest->>'state' IS DISTINCT FROM 'prepared' OR p_manifest->>'decision_at' IS NOT NULL
  OR (p_manifest->>'backend',p_manifest->>'transaction_id',p_manifest->>'nonce',p_manifest->>'invoker_oid')
     IS DISTINCT FROM (proof->>'backend',proof->>'transaction_id',proof->>'nonce',proof->>'invoker_oid') THEN
  RAISE EXCEPTION 'first registration requires the enrolled FULL resource executor' USING ERRCODE='42501';
 END IF;
 -- Enrollment rotates under GLOBAL. A direct row locker must not extend the
 -- post-clock path. Hold the live pair before choosing final decision time.
 SELECT e.* INTO pair FROM ONLY kaname.authority_role_actor_login e
  WHERE e.singleton AND e.role_oid=(proof->>'invoker_oid')::oid AND e.role_name=session_user FOR SHARE NOWAIT;
 IF NOT FOUND OR kaname.authority_role_actor_pair_ready_v1(pair.runtime_oid,pair.runtime_name::text) IS DISTINCT FROM true
  OR has_schema_privilege(pair.runtime_oid,'kaname','USAGE') IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'first registration enrollment changed' USING ERRCODE='42501';
 END IF;
 RETURN jsonb_build_object('runtime_oid',pair.runtime_oid,'runtime_name',pair.runtime_name,
  'invoker_oid',proof->>'invoker_oid','invoker_name',pair.role_name,
  'nonce',proof->>'nonce','backend',proof->>'backend','transaction_id',proof->>'transaction_id',
  'entry_at',proof->'decision_at');
EXCEPTION WHEN lock_not_available THEN
 RAISE EXCEPTION 'first registration enrollment is busy' USING ERRCODE='40001';
END;
$enrolled$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_resource_first_registration_grant_pending_v1(
 p_manifest jsonb,p_enrollment jsonb,p_at timestamptz
) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $pending$
DECLARE
 n uuid:=(p_enrollment->>'nonce')::uuid;
 backend_tag integer:=(p_enrollment->>'backend')::integer;
 tx_tag xid8:=(p_enrollment->>'transaction_id')::xid8;
 invoker oid:=(p_enrollment->>'invoker_oid')::oid;
BEGIN
 PERFORM kaname.authority_protocol_require_owner();
 IF p_at IS NULL OR NOT isfinite(p_at)
  OR p_manifest->>'state' IS DISTINCT FROM 'prepared' OR p_manifest->>'decision_at' IS NOT NULL
  OR p_manifest->>'mode' IS DISTINCT FROM 'global' OR p_manifest->>'consumer_profile' IS DISTINCT FROM 'resource_pending'
  OR p_manifest#>'{intent,Action}' IS DISTINCT FROM '1'::jsonb OR (p_manifest->'intent') ? 'kind'
  OR p_manifest#>'{intent,InitialAccessLabels}' IS DISTINCT FROM p_manifest#>'{registration_certificate,initial_access_labels}'
  OR p_manifest->'writes' IS DISTINCT FROM '[]'::jsonb
  OR (p_enrollment->>'nonce',p_enrollment->>'backend',p_enrollment->>'transaction_id',p_enrollment->>'invoker_oid')
   IS DISTINCT FROM (p_manifest->>'nonce',p_manifest->>'backend',p_manifest->>'transaction_id',p_manifest->>'invoker_oid') THEN
  RAISE EXCEPTION 'first registration cannot hold the Grant decision' USING ERRCODE='42501';
 END IF;

 UPDATE pg_temp.kaname_authority_resource_manifest m
 SET state='grant_pending',decision_at=p_at,registration_program=NULL,
  registration_authority=m.registration_authority||jsonb_build_object('initial_grant_enrollment',p_enrollment)
 WHERE m.state='prepared' AND m.decision_at IS NULL AND m.nonce=n::text AND m.backend=backend_tag::text
  AND m.transaction_id=tx_tag::text AND m.invoker_oid=invoker
  AND m.intent=p_manifest->'intent' AND m.registration_certificate=p_manifest->'registration_certificate'
  AND m.registration_authority=p_manifest->'registration_authority' AND m.writes='[]'::jsonb
  AND m.object_command=0 AND NOT m.registration_program_claimed;
 IF NOT FOUND THEN RAISE EXCEPTION 'first registration manifest changed before Grant' USING ERRCODE='42501';END IF;

 UPDATE pg_temp.kaname_authority_attestation a SET decision_at=p_at
 WHERE a.singleton AND a.nonce=n AND a.backend=backend_tag AND a.transaction_id=tx_tag AND a.invoker_oid=invoker
  AND a.decision_at=(p_enrollment->>'entry_at')::timestamptz;
 IF NOT FOUND THEN RAISE EXCEPTION 'first registration attestation changed before Grant' USING ERRCODE='42501';END IF;

 UPDATE pg_temp.kaname_authority_consumer c SET finalized=true
 WHERE c.singleton AND c.nonce=n AND c.backend=backend_tag AND c.transaction_id=tx_tag AND c.invoker_oid=invoker
  AND c.abi=2 AND c.profile='resource_pending' AND NOT c.finalized;
 IF NOT FOUND THEN RAISE EXCEPTION 'first registration consumer changed before Grant' USING ERRCODE='42501';END IF;
END;
$pending$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $private$
DECLARE fn regprocedure;r record;
BEGIN
 FOREACH fn IN ARRAY ARRAY[
  'kaname._authority_resource_first_registration_enrollment_v1(jsonb)'::regprocedure,
  'kaname._authority_resource_first_registration_grant_pending_v1(jsonb,jsonb,timestamptz)'::regprocedure
 ] LOOP
  EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC',fn);
  FOR r IN SELECT DISTINCT u.rolname FROM pg_catalog.pg_proc p CROSS JOIN LATERAL
   aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a JOIN pg_catalog.pg_roles u ON u.oid=a.grantee
   WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
   EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %I',fn,r.rolname);
  END LOOP;
 END LOOP;
END;
$private$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $storage$
DECLARE item record;fn regprocedure;original text;body text;definition text;marker text;edit jsonb;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('_authority_resource_manifest_v2()',
         'a80529dcdf4cb68395a9311f2f7b737fb467f0768c5b8a7e4488679bd5f3c63f',
         '3f336c4be4aa7087f596d2ebe467883c7d557ecd1d2727a185b9f0adb98425c2',
         jsonb_build_array(
          jsonb_build_array($was$manifest->>'state' NOT IN ('prepared','final','body')$was$,$becomes$manifest->>'state' NOT IN ('prepared','grant_pending','final','body')$becomes$),
          jsonb_build_array($was$IF manifest->>'state' IN ('final','body') AND ($was$,$becomes$IF manifest->>'state' IN ('grant_pending','final','body') AND ($becomes$),
          jsonb_build_array($was$ RETURN manifest;
$was$,$becomes$ IF manifest->>'state'='grant_pending' AND (
  proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2'
  OR proof->>'consumer_profile' IS DISTINCT FROM 'resource_pending'
  OR NOT coalesce(isfinite((manifest->>'decision_at')::timestamptz),false)
  OR manifest#>'{intent,Action}' IS DISTINCT FROM '1'::jsonb OR (manifest->'intent') ? 'kind'
  OR jsonb_typeof(manifest#>'{registration_certificate,initial_access_labels}') IS DISTINCT FROM 'object'
  OR manifest#>'{registration_certificate,initial_access_labels}'='{}'::jsonb
  OR manifest#>'{intent,InitialAccessLabels}' IS DISTINCT FROM manifest#>'{registration_certificate,initial_access_labels}'
  OR manifest->'writes' IS DISTINCT FROM '[]'::jsonb
  OR manifest->'registration_program' IS DISTINCT FROM 'null'::jsonb
  OR manifest->'registration_program_claimed' IS DISTINCT FROM 'false'::jsonb
  OR manifest->'object_command' IS DISTINCT FROM '0'::jsonb
  OR jsonb_typeof(manifest#>'{registration_authority,initial_grant_enrollment}') IS DISTINCT FROM 'object'
  OR (manifest#>>'{registration_authority,initial_grant_enrollment,nonce}',
      manifest#>>'{registration_authority,initial_grant_enrollment,backend}',
      manifest#>>'{registration_authority,initial_grant_enrollment,transaction_id}',
      manifest#>>'{registration_authority,initial_grant_enrollment,invoker_oid}',
      manifest#>>'{registration_authority,initial_grant_enrollment,invoker_name}')
    IS DISTINCT FROM (manifest->>'nonce',manifest->>'backend',manifest->>'transaction_id',manifest->>'invoker_oid',session_user::text)
 ) THEN RAISE EXCEPTION 'protected registration pending manifest differs' USING ERRCODE='42501';END IF;
 RETURN manifest;
$becomes$))),
        ('authority_resource_finalize_v2(jsonb,integer,integer)',
         'd858c066f0524f935c1682c6f060606a5c8462c2d298ace69a4cb10c14bfb65b',
         '271114e6a43aa107ce0ce6a559f2637275f14e17f506963e9444904252b7e0b7',
         jsonb_build_array(
          jsonb_build_array($was$ protected_first boolean:=false;$was$,$becomes$ protected_first boolean:=false;grant_enrollment jsonb;used_reads integer:=1;$becomes$),
          jsonb_build_array($was$ at_time:=clock_timestamp();$was$,$becomes$ IF protected_first AND kaname._authority_role_actor_login_current_v1() IS NOT NULL THEN
  -- Resolve the enrolled pair and hold its row before choosing decision time.
  IF p_rows-count_rows<12 OR p_reads-used_reads<8 THEN
   RAISE EXCEPTION 'resource registration final enrollment budget exceeded' USING ERRCODE='54000';END IF;
  count_rows:=count_rows+12;used_reads:=used_reads+8;
  grant_enrollment:=kaname._authority_resource_first_registration_enrollment_v1(manifest);
 END IF;
 at_time:=clock_timestamp();$becomes$),
          jsonb_build_array($was$   -- Grant для канонического NEW требуется до материализации.
   RAISE EXCEPTION 'protected registration requires verified apply and grant'
    USING ERRCODE='55000',CONSTRAINT='resource_registration_initial_labels_prepare_only';$was$,$becomes$   IF grant_enrollment IS NULL THEN
    RAISE EXCEPTION 'protected registration requires verified apply and grant'
     USING ERRCODE='55000',CONSTRAINT='resource_registration_initial_labels_prepare_only';
   END IF;
   -- The registered executor can now judge Grant at this clock. The body
   -- remains closed and the completion constraint still requires body.
   PERFORM kaname._authority_resource_first_registration_grant_pending_v1(manifest,grant_enrollment,at_time);
   RETURN QUERY SELECT at_time,count_rows,used_reads;
   RETURN;$becomes$))),
        ('_authority_crud_storage_v3()',
         '0fe153876b7612ef790bee8dc6629589c3c238ef2184d6baf6237048d7917918',
         '93a9e3a817215b5d8ea4dbd6da670a31fb3e92603eec86d7f2b9e7b38301919d',
         jsonb_build_array(
          jsonb_build_array($was$a80529dcdf4cb68395a9311f2f7b737fb467f0768c5b8a7e4488679bd5f3c63f$was$,$becomes$3f336c4be4aa7087f596d2ebe467883c7d557ecd1d2727a185b9f0adb98425c2$becomes$),
          jsonb_build_array($was$d858c066f0524f935c1682c6f060606a5c8462c2d298ace69a4cb10c14bfb65b$was$,$becomes$271114e6a43aa107ce0ce6a559f2637275f14e17f506963e9444904252b7e0b7$becomes$),
          jsonb_build_array($was$ ('_authority_resource_first_registration_require_apply_v1(jsonb,timestamptz,integer)','ba3d3f784aa0047ad2c9ea5a18558cdd94a480d0a11538f5ab68d43b4684c5b3',false,'s',true,'private'),$was$,$becomes$ ('_authority_resource_first_registration_enrollment_v1(jsonb)','7e80e4dbd0178df8b3a0dacdc0cafb62d07abe05fd0dc556e2174d612bba3fdd',false,'v',true,'private'),
 ('_authority_resource_first_registration_grant_pending_v1(jsonb,jsonb,timestamptz)','3c21c531c6e94be898688fee58c9fe211845325cd5b3ad5950261f3fda91657b',false,'v',true,'private'),
 ('_authority_resource_first_registration_require_apply_v1(jsonb,timestamptz,integer)','ba3d3f784aa0047ad2c9ea5a18558cdd94a480d0a11538f5ab68d43b4684c5b3',false,'s',true,'private'),$becomes$))),
        ('_authority_full_contract_storage_v3()',
         '0a2164fd1cb1302606459ade3006877d0a31d89170a12ddd5db06eee18c82ed2',
         '360025d7bbe04ace7d641213836b49c3e817f6eb4736572e6a20373528d236e7',
         jsonb_build_array(
          jsonb_build_array($was$0fe153876b7612ef790bee8dc6629589c3c238ef2184d6baf6237048d7917918$was$,$becomes$93a9e3a817215b5d8ea4dbd6da670a31fb3e92603eec86d7f2b9e7b38301919d$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '8fde0f86eaf9508f843dcf6418914e8a9c7685798e118c094b52425663df5d7a',
         'ac722c5e38b138c9c96fcc8e44b456a048a2cb950ae0c325cf2ae3e3eecba759',
         jsonb_build_array(
          jsonb_build_array($was$0fe153876b7612ef790bee8dc6629589c3c238ef2184d6baf6237048d7917918$was$,$becomes$93a9e3a817215b5d8ea4dbd6da670a31fb3e92603eec86d7f2b9e7b38301919d$becomes$),
          jsonb_build_array($was$0a2164fd1cb1302606459ade3006877d0a31d89170a12ddd5db06eee18c82ed2$was$,$becomes$360025d7bbe04ace7d641213836b49c3e817f6eb4736572e6a20373528d236e7$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         'b216d6d038de97b13f591820ce0ab8e1fb7886a34b12897192d1114f0918ebbe',
         '706a17b2ce7ca43a2a705b38777557d887472e9d6ef19b9438ff95c1b4f44a15',
         jsonb_build_array(
          jsonb_build_array($was$0a2164fd1cb1302606459ade3006877d0a31d89170a12ddd5db06eee18c82ed2$was$,$becomes$360025d7bbe04ace7d641213836b49c3e817f6eb4736572e6a20373528d236e7$becomes$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '18bdcf997332ce6b79078ac0cabfa266d80d7d33c1fa36f2adda68677dca6e71',
         '0858cc71dab75deb84d535c52169d29dbf5ba57b3aa83a5aff283b7263ace87f',
         jsonb_build_array(
          jsonb_build_array($was$b216d6d038de97b13f591820ce0ab8e1fb7886a34b12897192d1114f0918ebbe$was$,$becomes$706a17b2ce7ca43a2a705b38777557d887472e9d6ef19b9438ff95c1b4f44a15$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration pending Grant predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration pending Grant replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration pending Grant body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration pending Grant installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration pending Grant storage graph differs' USING ERRCODE='55000';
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
         '0858cc71dab75deb84d535c52169d29dbf5ba57b3aa83a5aff283b7263ace87f',
         '18bdcf997332ce6b79078ac0cabfa266d80d7d33c1fa36f2adda68677dca6e71',
         jsonb_build_array(
          jsonb_build_array($was$706a17b2ce7ca43a2a705b38777557d887472e9d6ef19b9438ff95c1b4f44a15$was$,$becomes$b216d6d038de97b13f591820ce0ab8e1fb7886a34b12897192d1114f0918ebbe$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '706a17b2ce7ca43a2a705b38777557d887472e9d6ef19b9438ff95c1b4f44a15',
         'b216d6d038de97b13f591820ce0ab8e1fb7886a34b12897192d1114f0918ebbe',
         jsonb_build_array(
          jsonb_build_array($was$360025d7bbe04ace7d641213836b49c3e817f6eb4736572e6a20373528d236e7$was$,$becomes$0a2164fd1cb1302606459ade3006877d0a31d89170a12ddd5db06eee18c82ed2$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'ac722c5e38b138c9c96fcc8e44b456a048a2cb950ae0c325cf2ae3e3eecba759',
         '8fde0f86eaf9508f843dcf6418914e8a9c7685798e118c094b52425663df5d7a',
         jsonb_build_array(
          jsonb_build_array($was$360025d7bbe04ace7d641213836b49c3e817f6eb4736572e6a20373528d236e7$was$,$becomes$0a2164fd1cb1302606459ade3006877d0a31d89170a12ddd5db06eee18c82ed2$becomes$),
          jsonb_build_array($was$93a9e3a817215b5d8ea4dbd6da670a31fb3e92603eec86d7f2b9e7b38301919d$was$,$becomes$0fe153876b7612ef790bee8dc6629589c3c238ef2184d6baf6237048d7917918$becomes$))),
        ('_authority_full_contract_storage_v3()',
         '360025d7bbe04ace7d641213836b49c3e817f6eb4736572e6a20373528d236e7',
         '0a2164fd1cb1302606459ade3006877d0a31d89170a12ddd5db06eee18c82ed2',
         jsonb_build_array(
          jsonb_build_array($was$93a9e3a817215b5d8ea4dbd6da670a31fb3e92603eec86d7f2b9e7b38301919d$was$,$becomes$0fe153876b7612ef790bee8dc6629589c3c238ef2184d6baf6237048d7917918$becomes$))),
        ('_authority_crud_storage_v3()',
         '93a9e3a817215b5d8ea4dbd6da670a31fb3e92603eec86d7f2b9e7b38301919d',
         '0fe153876b7612ef790bee8dc6629589c3c238ef2184d6baf6237048d7917918',
         jsonb_build_array(
          jsonb_build_array($was$ ('_authority_resource_first_registration_enrollment_v1(jsonb)','7e80e4dbd0178df8b3a0dacdc0cafb62d07abe05fd0dc556e2174d612bba3fdd',false,'v',true,'private'),
 ('_authority_resource_first_registration_grant_pending_v1(jsonb,jsonb,timestamptz)','3c21c531c6e94be898688fee58c9fe211845325cd5b3ad5950261f3fda91657b',false,'v',true,'private'),
 ('_authority_resource_first_registration_require_apply_v1(jsonb,timestamptz,integer)','ba3d3f784aa0047ad2c9ea5a18558cdd94a480d0a11538f5ab68d43b4684c5b3',false,'s',true,'private'),$was$,$becomes$ ('_authority_resource_first_registration_require_apply_v1(jsonb,timestamptz,integer)','ba3d3f784aa0047ad2c9ea5a18558cdd94a480d0a11538f5ab68d43b4684c5b3',false,'s',true,'private'),$becomes$),
          jsonb_build_array($was$271114e6a43aa107ce0ce6a559f2637275f14e17f506963e9444904252b7e0b7$was$,$becomes$d858c066f0524f935c1682c6f060606a5c8462c2d298ace69a4cb10c14bfb65b$becomes$),
          jsonb_build_array($was$3f336c4be4aa7087f596d2ebe467883c7d557ecd1d2727a185b9f0adb98425c2$was$,$becomes$a80529dcdf4cb68395a9311f2f7b737fb467f0768c5b8a7e4488679bd5f3c63f$becomes$))),
        ('authority_resource_finalize_v2(jsonb,integer,integer)',
         '271114e6a43aa107ce0ce6a559f2637275f14e17f506963e9444904252b7e0b7',
         'd858c066f0524f935c1682c6f060606a5c8462c2d298ace69a4cb10c14bfb65b',
         jsonb_build_array(
          jsonb_build_array($was$   IF grant_enrollment IS NULL THEN
    RAISE EXCEPTION 'protected registration requires verified apply and grant'
     USING ERRCODE='55000',CONSTRAINT='resource_registration_initial_labels_prepare_only';
   END IF;
   -- The registered executor can now judge Grant at this clock. The body
   -- remains closed and the completion constraint still requires body.
   PERFORM kaname._authority_resource_first_registration_grant_pending_v1(manifest,grant_enrollment,at_time);
   RETURN QUERY SELECT at_time,count_rows,used_reads;
   RETURN;$was$,$becomes$   -- Grant для канонического NEW требуется до материализации.
   RAISE EXCEPTION 'protected registration requires verified apply and grant'
    USING ERRCODE='55000',CONSTRAINT='resource_registration_initial_labels_prepare_only';$becomes$),
          jsonb_build_array($was$ IF protected_first AND kaname._authority_role_actor_login_current_v1() IS NOT NULL THEN
  -- Resolve the enrolled pair and hold its row before choosing decision time.
  IF p_rows-count_rows<12 OR p_reads-used_reads<8 THEN
   RAISE EXCEPTION 'resource registration final enrollment budget exceeded' USING ERRCODE='54000';END IF;
  count_rows:=count_rows+12;used_reads:=used_reads+8;
  grant_enrollment:=kaname._authority_resource_first_registration_enrollment_v1(manifest);
 END IF;
 at_time:=clock_timestamp();$was$,$becomes$ at_time:=clock_timestamp();$becomes$),
          jsonb_build_array($was$ protected_first boolean:=false;grant_enrollment jsonb;used_reads integer:=1;$was$,$becomes$ protected_first boolean:=false;$becomes$))),
        ('_authority_resource_manifest_v2()',
         '3f336c4be4aa7087f596d2ebe467883c7d557ecd1d2727a185b9f0adb98425c2',
         'a80529dcdf4cb68395a9311f2f7b737fb467f0768c5b8a7e4488679bd5f3c63f',
         jsonb_build_array(
          jsonb_build_array($was$ IF manifest->>'state'='grant_pending' AND (
  proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2'
  OR proof->>'consumer_profile' IS DISTINCT FROM 'resource_pending'
  OR NOT coalesce(isfinite((manifest->>'decision_at')::timestamptz),false)
  OR manifest#>'{intent,Action}' IS DISTINCT FROM '1'::jsonb OR (manifest->'intent') ? 'kind'
  OR jsonb_typeof(manifest#>'{registration_certificate,initial_access_labels}') IS DISTINCT FROM 'object'
  OR manifest#>'{registration_certificate,initial_access_labels}'='{}'::jsonb
  OR manifest#>'{intent,InitialAccessLabels}' IS DISTINCT FROM manifest#>'{registration_certificate,initial_access_labels}'
  OR manifest->'writes' IS DISTINCT FROM '[]'::jsonb
  OR manifest->'registration_program' IS DISTINCT FROM 'null'::jsonb
  OR manifest->'registration_program_claimed' IS DISTINCT FROM 'false'::jsonb
  OR manifest->'object_command' IS DISTINCT FROM '0'::jsonb
  OR jsonb_typeof(manifest#>'{registration_authority,initial_grant_enrollment}') IS DISTINCT FROM 'object'
  OR (manifest#>>'{registration_authority,initial_grant_enrollment,nonce}',
      manifest#>>'{registration_authority,initial_grant_enrollment,backend}',
      manifest#>>'{registration_authority,initial_grant_enrollment,transaction_id}',
      manifest#>>'{registration_authority,initial_grant_enrollment,invoker_oid}',
      manifest#>>'{registration_authority,initial_grant_enrollment,invoker_name}')
    IS DISTINCT FROM (manifest->>'nonce',manifest->>'backend',manifest->>'transaction_id',manifest->>'invoker_oid',session_user::text)
 ) THEN RAISE EXCEPTION 'protected registration pending manifest differs' USING ERRCODE='42501';END IF;
 RETURN manifest;
$was$,$becomes$ RETURN manifest;
$becomes$),
          jsonb_build_array($was$IF manifest->>'state' IN ('grant_pending','final','body') AND ($was$,$becomes$IF manifest->>'state' IN ('final','body') AND ($becomes$),
          jsonb_build_array($was$manifest->>'state' NOT IN ('prepared','grant_pending','final','body')$was$,$becomes$manifest->>'state' NOT IN ('prepared','final','body')$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration pending Grant predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration pending Grant replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration pending Grant body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration pending Grant installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration pending Grant storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$storage$;
-- +goose StatementEnd

DROP FUNCTION kaname._authority_resource_first_registration_grant_pending_v1(jsonb,jsonb,timestamptz);
DROP FUNCTION kaname._authority_resource_first_registration_enrollment_v1(jsonb);
