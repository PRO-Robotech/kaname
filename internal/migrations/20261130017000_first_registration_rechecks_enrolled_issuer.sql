-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Узкая сверка issuer для назначенного исполнителя защищённой регистрации.
-- Фасад читает уже удержанные источники и не разрешает переход к записи.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_resource_first_registration_issuer_v1(
 p_intent jsonb,p_expected jsonb,p_keys text[],p_epochs jsonb,p_rows integer,p_reads integer
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $issuer$
DECLARE
 proof jsonb;
 root oid;
 attestation oid;
 transaction_tag xid8:=pg_current_xact_id_if_assigned();
 header record;
 pair record;
 m jsonb;
 c jsonb;
 receipt jsonb;
 population jsonb;
 owner_call boolean;
 keys integer;
 unique_keys integer;
 lock_count integer;
 used_rows integer:=16;
 used_reads integer:=12;
 quote_only boolean:=p_expected IS NULL AND p_keys IS NULL AND p_epochs IS NULL;
BEGIN
 IF p_rows IS NULL OR p_rows NOT BETWEEN used_rows AND 100000
  OR p_reads IS NULL OR p_reads NOT BETWEEN used_reads AND 4096 THEN
  RAISE EXCEPTION 'registration issuer header budget exceeded' USING ERRCODE='54000';
 END IF;
 root:=to_regclass('pg_temp.kaname_authority_resource_manifest');
 IF root IS NULL OR NOT EXISTS(SELECT FROM pg_catalog.pg_class t
  JOIN pg_catalog.pg_class a ON a.oid='kaname.authority_writer_protocol'::regclass
  WHERE t.oid=root AND t.relnamespace=pg_my_temp_schema() AND t.relkind='r' AND t.relpersistence='t'
   AND t.relowner=a.relowner AND t.relowner=current_user::regrole) THEN
  RAISE EXCEPTION 'registration issuer storage is not trusted' USING ERRCODE='42501';
 END IF;
 SELECT m0.state,m0.decision_at,m0.mode,m0.consumer_profile,m0.nonce,m0.backend,m0.transaction_id,m0.invoker_oid,
  (m0.intent=p_intent AND m0.intent->'Action'='1'::jsonb AND NOT (m0.intent ? 'kind')
   AND jsonb_typeof(m0.registration_certificate->'initial_access_labels')='object'
   AND m0.registration_certificate->'initial_access_labels'<>'{}'::jsonb
   AND m0.registration_certificate->'initial_access_labels'=m0.intent->'InitialAccessLabels'
   AND jsonb_typeof(m0.registration_authority->'initial_issuer_population')='object') AS exact_intent,
  (jsonb_typeof(m0.registration_authority->'initial_role_custody')='object') AS role_custody,
  CASE jsonb_typeof(m0.held_relations) WHEN 'array' THEN jsonb_array_length(m0.held_relations) END AS relations,
  CASE jsonb_typeof(m0.held_advisory) WHEN 'array' THEN jsonb_array_length(m0.held_advisory) END AS advisory
 INTO STRICT header FROM ONLY pg_temp.kaname_authority_resource_manifest m0;
 IF header.state IS DISTINCT FROM 'prepared' OR header.decision_at IS NOT NULL
  OR header.mode IS DISTINCT FROM 'global' OR header.consumer_profile IS DISTINCT FROM 'resource_pending'
  OR header.exact_intent IS DISTINCT FROM true
  OR header.backend IS DISTINCT FROM pg_backend_pid()::text
  OR header.transaction_id IS DISTINCT FROM transaction_tag::text
  OR header.relations IS NULL OR header.relations NOT BETWEEN 1 AND 256
  OR header.advisory IS NULL OR header.advisory NOT BETWEEN 0 AND 4096 THEN
  RAISE EXCEPTION 'registration issuer header differs from this attempt' USING ERRCODE='42501',
   CONSTRAINT='resource_registration_issuer_unconfirmed';
 END IF;
 -- Reject an empty or stale owner temp attestation before the getter can
 -- enter its unsigned protocol branch. Both relations belong to this backend.
 attestation:=to_regclass('pg_temp.kaname_authority_attestation');
 IF attestation IS NULL OR transaction_tag IS NULL OR NOT EXISTS(SELECT FROM pg_catalog.pg_class a
  WHERE a.oid=attestation AND a.relnamespace=pg_my_temp_schema() AND a.relkind='r'
   AND a.relpersistence='t' AND a.relowner=current_user::regrole) THEN
  RAISE EXCEPTION 'registration issuer requires the signed attempt' USING ERRCODE='42501';
 END IF;
 IF NOT EXISTS(SELECT FROM ONLY pg_temp.kaname_authority_attestation a
  WHERE a.singleton AND a.backend=pg_backend_pid() AND a.transaction_id=transaction_tag
   AND a.nonce::text=header.nonce AND a.invoker_oid=header.invoker_oid) THEN
  RAISE EXCEPTION 'registration issuer attestation differs from this attempt' USING ERRCODE='42501';
 END IF;
 proof:=kaname.authority_protocol_attestation();
 IF proof->>'kind' IS DISTINCT FROM 'resource' OR proof->>'purpose' IS DISTINCT FROM 'participant'
  OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'consumer_abi' IS DISTINCT FROM '2'
  OR proof->>'consumer_profile' IS DISTINCT FROM 'resource_pending'
  OR (header.nonce,header.backend,header.transaction_id,header.invoker_oid::text)
   IS DISTINCT FROM (proof->>'nonce',proof->>'backend',proof->>'transaction_id',proof->>'invoker_oid')
  OR proof->>'consumer_finalized' IS DISTINCT FROM 'false' THEN
  RAISE EXCEPTION 'registration issuer requires prepared resource consumer' USING ERRCODE='42501';
 END IF;
 -- The schema owner already has private inspection rights. An app caller
 -- needs the live enrolled seat and its associated ordinary LOGIN.
 owner_call:=session_user=current_user AND header.invoker_oid=current_user::regrole::oid
  AND current_setting('role') IN ('none',session_user);
 IF NOT owner_call THEN
  IF proof->>'writer_contract' IS DISTINCT FROM '2'
   OR header.role_custody IS DISTINCT FROM true
   OR proof->>'invoker_oid' IS DISTINCT FROM kaname._authority_role_actor_login_current_v1()->>'invoker_oid' THEN
   RAISE EXCEPTION 'registration issuer requires the enrolled FULL executor' USING ERRCODE='42501';
  END IF;
  SELECT e.runtime_oid,e.runtime_name INTO STRICT pair FROM ONLY kaname.authority_role_actor_login e
   WHERE e.singleton AND e.role_oid=(proof->>'invoker_oid')::oid AND e.role_name=session_user;
  IF kaname.authority_role_actor_pair_ready_v1(pair.runtime_oid,pair.runtime_name::text) IS DISTINCT FROM true
   OR has_schema_privilege(pair.runtime_oid,'kaname','USAGE') IS DISTINCT FROM true THEN
   RAISE EXCEPTION 'registration issuer executor pairing changed' USING ERRCODE='42501';
  END IF;
 END IF;

 lock_count:=header.relations+header.advisory;
 IF quote_only THEN
  RETURN jsonb_build_object('relations',header.relations,'advisory',header.advisory,
   'rows',used_rows,'reads',used_reads);
 END IF;

 keys:=cardinality(p_keys);
 IF keys IS NULL OR keys NOT BETWEEN 1 AND 4096 OR array_ndims(p_keys) IS DISTINCT FROM 1
  OR jsonb_typeof(p_expected) IS DISTINCT FROM 'object' OR jsonb_typeof(p_epochs) IS DISTINCT FROM 'object' THEN
  RAISE EXCEPTION 'registration issuer expected epochs malformed' USING ERRCODE='42501',
   CONSTRAINT='resource_registration_issuer_unconfirmed';
 END IF;
 used_rows:=used_rows+lock_count+6*keys+2;
 used_reads:=used_reads+lock_count+2;
 IF used_rows>p_rows OR used_reads>p_reads THEN
  RAISE EXCEPTION 'registration issuer comparison budget exceeded' USING ERRCODE='54000';
 END IF;
 SELECT count(DISTINCT key)::integer INTO unique_keys FROM unnest(p_keys) AS k(key)
  WHERE key IS NOT NULL AND key<>'';
 IF unique_keys<>keys OR NOT ('*'=ANY(p_keys)) THEN
  RAISE EXCEPTION 'registration issuer epoch coordinates incomplete' USING ERRCODE='42501',
   CONSTRAINT='resource_registration_issuer_unconfirmed';
 END IF;

 m:=kaname._authority_resource_manifest_v2();
 c:=m->'registration_certificate';
 receipt:=m#>'{registration_authority,initial_issuer_population}';
 population:=p_expected->'population';
 IF m->>'state' IS DISTINCT FROM 'prepared' OR m->>'decision_at' IS NOT NULL OR m->'intent' IS DISTINCT FROM p_intent
  OR jsonb_typeof(c->'initial_access_labels') IS DISTINCT FROM 'object' OR c->'initial_access_labels'='{}'::jsonb
  OR c->'initial_access_labels' IS DISTINCT FROM p_intent->'InitialAccessLabels'
  OR (NOT owner_call AND
      jsonb_typeof(m#>'{registration_authority,initial_role_custody}') IS DISTINCT FROM 'object')
  OR jsonb_typeof(population) IS DISTINCT FROM 'object'
  OR jsonb_typeof(population->'generation') IS DISTINCT FROM 'string'
  OR jsonb_typeof(population->'count') IS DISTINCT FROM 'number'
  OR jsonb_typeof(population->'revision') IS DISTINCT FROM 'string'
  OR c->>'actor' IS NULL OR NOT (('service_account:'||(c->>'actor'))=ANY(p_keys))
  OR (c->'actor',c->'service',c->'object_type',c->'object_id')
   IS DISTINCT FROM (p_expected->'actor',p_expected->'service',p_expected->'object_type',p_expected->'object_id')
  OR receipt IS DISTINCT FROM jsonb_build_object('population',population,
     'actor',c->'actor','service',c->'service','object_type',c->'object_type','object_id',c->'object_id',
     'nonce',proof->'nonce','backend',proof->'backend','transaction_id',proof->'transaction_id') THEN
  RAISE EXCEPTION 'registration issuer receipt differs from held sources' USING ERRCODE='42501',
   CONSTRAINT='resource_registration_issuer_unconfirmed';
 END IF;
 RETURN jsonb_build_object('equal',kaname.authority_policy_epoch_read(p_keys) IS NOT DISTINCT FROM p_epochs,
  'relations',header.relations,'advisory',header.advisory,'rows',used_rows,'reads',used_reads);
EXCEPTION WHEN no_data_found OR too_many_rows THEN
 RAISE EXCEPTION 'registration issuer source missing or duplicated' USING ERRCODE='42501',
  CONSTRAINT='resource_registration_issuer_unconfirmed';
END;
$issuer$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $seat$
DECLARE
    fn regprocedure:='kaname.authority_resource_first_registration_issuer_v1(jsonb,jsonb,text[],jsonb,integer,integer)'::regprocedure;
    grantee record;
    seat name;
BEGIN
    -- Убираем права из ALTER DEFAULT PRIVILEGES, включая PUBLIC, до выдачи.
    FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
        LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
            CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE format('%I',grantee.rolname) END);
    END LOOP;
    -- Накат на действующем назначении меняет только ACL нового входа.
    SELECT r.rolname INTO seat FROM kaname.authority_role_actor_login e
        JOIN pg_catalog.pg_roles r ON (r.oid,r.rolname)=(e.role_oid,e.role_name)
        JOIN pg_catalog.pg_roles shared ON (shared.oid,shared.rolname)=(e.runtime_oid,e.runtime_name)
        WHERE e.singleton AND e.role_oid<>e.runtime_oid AND kaname._authority_role_actor_ordinary_login_v1(r.oid)
        AND NOT EXISTS(SELECT FROM pg_catalog.pg_auth_members m WHERE m.roleid=r.oid);
    IF FOUND THEN
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',fn,seat);
    END IF;
END;
$seat$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $storage$
DECLARE item record;fn regprocedure;original text;body text;definition text;marker text;edit jsonb;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('authority_role_actor_grant_v1(regrole)',
         '4b65f74db5a4fdd556f70ac3ede83713025f7e6c1bf5123b8e90eae6d42b095d',
         '234a6e24fde3aaf1a51f9bef43ba66818c072d4e9608b1fbd38a4237cda46311',
         jsonb_build_array(
          jsonb_build_array($was$'authority_role_actor_publication_matches_v1(bigint,text,text)'$was$,$becomes$'authority_role_actor_publication_matches_v1(bigint,text,text)',
  'authority_resource_first_registration_issuer_v1(jsonb,jsonb,text[],jsonb,integer,integer)'$becomes$))),
        ('_authority_crud_storage_v3()',
         '93a9e3a817215b5d8ea4dbd6da670a31fb3e92603eec86d7f2b9e7b38301919d',
         '0872e7d69b6216b951ab0a810741628389489ac1b5eac78397974e1ad3b286e2',
         jsonb_build_array(
          jsonb_build_array($was$4b65f74db5a4fdd556f70ac3ede83713025f7e6c1bf5123b8e90eae6d42b095d$was$,$becomes$234a6e24fde3aaf1a51f9bef43ba66818c072d4e9608b1fbd38a4237cda46311$becomes$),
          jsonb_build_array($was$ ('authority_role_actor_publication_matches_v1(bigint,text,text)','2ad1415663233a01ad1ef0af54a3502ecaedb66941e3f005473f7cb9e8d243ba',true,'s',true,'role_login'),$was$,$becomes$ ('authority_resource_first_registration_issuer_v1(jsonb,jsonb,text[],jsonb,integer,integer)','07857e27ad3cd73370a173fc2c344cc50cb753f808bcd50df01191a58f930c58',true,'v',true,'role_login'),
 ('authority_role_actor_publication_matches_v1(bigint,text,text)','2ad1415663233a01ad1ef0af54a3502ecaedb66941e3f005473f7cb9e8d243ba',true,'s',true,'role_login'),$becomes$),
          jsonb_build_array($was$  ('authority_role_actor_publication_matches_v1(bigint,text,text)','boolean',3,ARRAY['p_revision','p_digest','p_catalog']),$was$,$becomes$  ('authority_resource_first_registration_issuer_v1(jsonb,jsonb,text[],jsonb,integer,integer)','jsonb',6,ARRAY['p_intent','p_expected','p_keys','p_epochs','p_rows','p_reads']),
  ('authority_role_actor_publication_matches_v1(bigint,text,text)','boolean',3,ARRAY['p_revision','p_digest','p_catalog']),$becomes$))),
        ('_authority_full_contract_storage_v3()',
         '360025d7bbe04ace7d641213836b49c3e817f6eb4736572e6a20373528d236e7',
         '97a092a20f7a388fe7940f601ca68559bb8b69ff2637edb2a1cb340c42fbab08',
         jsonb_build_array(
          jsonb_build_array($was$93a9e3a817215b5d8ea4dbd6da670a31fb3e92603eec86d7f2b9e7b38301919d$was$,$becomes$0872e7d69b6216b951ab0a810741628389489ac1b5eac78397974e1ad3b286e2$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'ac722c5e38b138c9c96fcc8e44b456a048a2cb950ae0c325cf2ae3e3eecba759',
         '96db99d0634c0eca829f9dcad1f9588c67bf215215a9529c0a8b182184618416',
         jsonb_build_array(
          jsonb_build_array($was$93a9e3a817215b5d8ea4dbd6da670a31fb3e92603eec86d7f2b9e7b38301919d$was$,$becomes$0872e7d69b6216b951ab0a810741628389489ac1b5eac78397974e1ad3b286e2$becomes$),
          jsonb_build_array($was$360025d7bbe04ace7d641213836b49c3e817f6eb4736572e6a20373528d236e7$was$,$becomes$97a092a20f7a388fe7940f601ca68559bb8b69ff2637edb2a1cb340c42fbab08$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '706a17b2ce7ca43a2a705b38777557d887472e9d6ef19b9438ff95c1b4f44a15',
         'e28e596c1e637b560841f743ca8ca0d44b3828e83aeceabe5e8c5f663c2bd4f8',
         jsonb_build_array(
          jsonb_build_array($was$360025d7bbe04ace7d641213836b49c3e817f6eb4736572e6a20373528d236e7$was$,$becomes$97a092a20f7a388fe7940f601ca68559bb8b69ff2637edb2a1cb340c42fbab08$becomes$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '0858cc71dab75deb84d535c52169d29dbf5ba57b3aa83a5aff283b7263ace87f',
         '49d770600a7bac3867dcddc6d69c6073a13fd478be7ffc4a8e707ef20b570bd3',
         jsonb_build_array(
          jsonb_build_array($was$706a17b2ce7ca43a2a705b38777557d887472e9d6ef19b9438ff95c1b4f44a15$was$,$becomes$e28e596c1e637b560841f743ca8ca0d44b3828e83aeceabe5e8c5f663c2bd4f8$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration issuer receipt predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration issuer receipt replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration issuer receipt body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration issuer receipt installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration issuer receipt storage graph differs' USING ERRCODE='55000';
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
         '49d770600a7bac3867dcddc6d69c6073a13fd478be7ffc4a8e707ef20b570bd3',
         '0858cc71dab75deb84d535c52169d29dbf5ba57b3aa83a5aff283b7263ace87f',
         jsonb_build_array(
          jsonb_build_array($was$e28e596c1e637b560841f743ca8ca0d44b3828e83aeceabe5e8c5f663c2bd4f8$was$,$becomes$706a17b2ce7ca43a2a705b38777557d887472e9d6ef19b9438ff95c1b4f44a15$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         'e28e596c1e637b560841f743ca8ca0d44b3828e83aeceabe5e8c5f663c2bd4f8',
         '706a17b2ce7ca43a2a705b38777557d887472e9d6ef19b9438ff95c1b4f44a15',
         jsonb_build_array(
          jsonb_build_array($was$97a092a20f7a388fe7940f601ca68559bb8b69ff2637edb2a1cb340c42fbab08$was$,$becomes$360025d7bbe04ace7d641213836b49c3e817f6eb4736572e6a20373528d236e7$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '96db99d0634c0eca829f9dcad1f9588c67bf215215a9529c0a8b182184618416',
         'ac722c5e38b138c9c96fcc8e44b456a048a2cb950ae0c325cf2ae3e3eecba759',
         jsonb_build_array(
          jsonb_build_array($was$97a092a20f7a388fe7940f601ca68559bb8b69ff2637edb2a1cb340c42fbab08$was$,$becomes$360025d7bbe04ace7d641213836b49c3e817f6eb4736572e6a20373528d236e7$becomes$),
          jsonb_build_array($was$0872e7d69b6216b951ab0a810741628389489ac1b5eac78397974e1ad3b286e2$was$,$becomes$93a9e3a817215b5d8ea4dbd6da670a31fb3e92603eec86d7f2b9e7b38301919d$becomes$))),
        ('_authority_full_contract_storage_v3()',
         '97a092a20f7a388fe7940f601ca68559bb8b69ff2637edb2a1cb340c42fbab08',
         '360025d7bbe04ace7d641213836b49c3e817f6eb4736572e6a20373528d236e7',
         jsonb_build_array(
          jsonb_build_array($was$0872e7d69b6216b951ab0a810741628389489ac1b5eac78397974e1ad3b286e2$was$,$becomes$93a9e3a817215b5d8ea4dbd6da670a31fb3e92603eec86d7f2b9e7b38301919d$becomes$))),
        ('_authority_crud_storage_v3()',
         '0872e7d69b6216b951ab0a810741628389489ac1b5eac78397974e1ad3b286e2',
         '93a9e3a817215b5d8ea4dbd6da670a31fb3e92603eec86d7f2b9e7b38301919d',
         jsonb_build_array(
          jsonb_build_array($was$  ('authority_resource_first_registration_issuer_v1(jsonb,jsonb,text[],jsonb,integer,integer)','jsonb',6,ARRAY['p_intent','p_expected','p_keys','p_epochs','p_rows','p_reads']),
  ('authority_role_actor_publication_matches_v1(bigint,text,text)','boolean',3,ARRAY['p_revision','p_digest','p_catalog']),$was$,$becomes$  ('authority_role_actor_publication_matches_v1(bigint,text,text)','boolean',3,ARRAY['p_revision','p_digest','p_catalog']),$becomes$),
          jsonb_build_array($was$ ('authority_resource_first_registration_issuer_v1(jsonb,jsonb,text[],jsonb,integer,integer)','07857e27ad3cd73370a173fc2c344cc50cb753f808bcd50df01191a58f930c58',true,'v',true,'role_login'),
 ('authority_role_actor_publication_matches_v1(bigint,text,text)','2ad1415663233a01ad1ef0af54a3502ecaedb66941e3f005473f7cb9e8d243ba',true,'s',true,'role_login'),$was$,$becomes$ ('authority_role_actor_publication_matches_v1(bigint,text,text)','2ad1415663233a01ad1ef0af54a3502ecaedb66941e3f005473f7cb9e8d243ba',true,'s',true,'role_login'),$becomes$),
          jsonb_build_array($was$234a6e24fde3aaf1a51f9bef43ba66818c072d4e9608b1fbd38a4237cda46311$was$,$becomes$4b65f74db5a4fdd556f70ac3ede83713025f7e6c1bf5123b8e90eae6d42b095d$becomes$))),
        ('authority_role_actor_grant_v1(regrole)',
         '234a6e24fde3aaf1a51f9bef43ba66818c072d4e9608b1fbd38a4237cda46311',
         '4b65f74db5a4fdd556f70ac3ede83713025f7e6c1bf5123b8e90eae6d42b095d',
         jsonb_build_array(
          jsonb_build_array($was$'authority_role_actor_publication_matches_v1(bigint,text,text)',
  'authority_resource_first_registration_issuer_v1(jsonb,jsonb,text[],jsonb,integer,integer)'$was$,$becomes$'authority_role_actor_publication_matches_v1(bigint,text,text)'$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration issuer receipt predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration issuer receipt replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration issuer receipt body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration issuer receipt installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration issuer receipt storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$storage$;
-- +goose StatementEnd

DROP FUNCTION kaname.authority_resource_first_registration_issuer_v1(jsonb,jsonb,text[],jsonb,integer,integer);
