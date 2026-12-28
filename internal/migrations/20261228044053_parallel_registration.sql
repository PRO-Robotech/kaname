-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- A registration may share the writer barrier only for a new identity and the
-- exact resources it creates. The existing typed entry and personal ticket
-- stay responsible for semantic identity and bootstrap authorization.
-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md
-- +goose Up
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
DO $fresh_entry$
DECLARE
    source record;
    body text;
    marker constant text:=$old$ IF p_mode='global' THEN PERFORM pg_advisory_xact_lock(1262569283,0);
 ELSE
  PERFORM pg_advisory_xact_lock_shared(1262569283,0);
  SELECT array_agg(key ORDER BY key) INTO keys FROM (SELECT DISTINCT hashtext(a) key FROM unnest(logical) a) q;
  FOREACH k IN ARRAY keys LOOP PERFORM pg_advisory_xact_lock(1262569281,k); END LOOP;
 END IF;$old$;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'parallel registration entry requires the existing authority storage' USING ERRCODE='55000';
    END IF;

    SELECT p.prosrc,pg_get_function_arguments(p.oid) AS args INTO STRICT source
    FROM pg_proc p WHERE p.oid='kaname._authority_protocol_enter_contract_v3(text,text[],jsonb,text,text,text,text,integer,text,integer)'::regprocedure
        AND p.proowner=current_user::regrole;
    IF encode(sha256(convert_to(source.prosrc,'UTF8')),'hex') IS DISTINCT FROM
        '1eae08ffff7b4eb936b224dfa08ed3e49679e968033a8e823e0bd3ef6d9786cf'
        OR length(source.prosrc)-length(replace(source.prosrc,marker,''))<>length(marker) THEN
        RAISE EXCEPTION 'parallel registration protocol predecessor changed' USING ERRCODE='55000';
    END IF;
    body:=replace(source.prosrc,marker,' PERFORM pg_advisory_xact_lock_shared(1262569283,0);');
    body:=replace(body,
        $old$ IF p_mode NOT IN ('accounts','global') OR p_mode IS NULL OR p_version IS DISTINCT FROM 1$old$,
        $new$ IF p_mode IS DISTINCT FROM 'registration' OR p_kind IS DISTINCT FROM 'identity'
 OR p_purpose IS DISTINCT FROM 'participant' OR p_accounts IS DISTINCT FROM ARRAY[]::text[]
 OR p_refs IS DISTINCT FROM '[]'::jsonb OR p_version IS DISTINCT FROM 1$new$);
    EXECUTE format('CREATE FUNCTION kaname._authority_parallel_registration_protocol_v1(%s) RETURNS timestamptz '
        'LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS %L',source.args,body);

    SELECT p.prosrc,pg_get_function_arguments(p.oid) AS args INTO STRICT source
    FROM pg_proc p WHERE p.oid='kaname._authority_consumer_enter_contract_v3(text,text[],jsonb,text,text,text,text,text,text,jsonb,integer)'::regprocedure
        AND p.proowner=current_user::regrole;
    IF encode(sha256(convert_to(source.prosrc,'UTF8')),'hex') IS DISTINCT FROM
        'b730068ec62e2d5371bc79ac24d7aec12f876483395cc693258c2653b1c05fc8' THEN
        RAISE EXCEPTION 'parallel registration consumer predecessor changed' USING ERRCODE='55000';
    END IF;
    body:=replace(source.prosrc,'at_time:=kaname._authority_protocol_enter_contract_v3(',
        'at_time:=kaname._authority_parallel_registration_protocol_v1(');
    EXECUTE format('CREATE FUNCTION kaname._authority_parallel_registration_consumer_v1(%s) RETURNS timestamptz '
        'LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS %L',source.args,body);
END;
$fresh_entry$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_parallel_registration_read_sources_v1() RETURNS text[]
LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $$
SELECT ARRAY['access_binding_target_members','account_admission_rate_limits','authority_role_access_label_rule',
    'catalog_module','catalog_resource','catalog_verb','cluster_admin_grants','clusters','grant_delegations',
    'group_members','groups','object_project_binding','own_ceilings','producer_source_receipt','public_read_publication',
    'registration_account_writer_assignment','registration_account_writer_switch','registration_legacy_cluster_writer_identity',
    'resource_mirror','resource_parent_edge','resource_registration_pointer','resource_registration_retirement',
    'resource_registration_scope','role_bind_role_rule','role_create_binding_rule','role_rule_ref','role_rule_selectors',
    'role_selector_verbs_pending','role_verb','roles','service_accounts'];
$$;

CREATE FUNCTION kaname._authority_parallel_registration_shared_sources_v1() RETURNS text[]
LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $$
SELECT ARRAY['access_binding_emitted_tuples','access_binding_subjects','access_bindings','accounts','authority_binding_epoch',
    'authority_policy_carrier_pending','authority_policy_epoch','fga_outbox','memberships','projects','relation_fact','users'];
$$;

CREATE FUNCTION kaname._authority_parallel_registration_coordinate_v1(p_kind text,p_id text) RETURNS text
LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog,pg_temp AS $$
SELECT CASE
    WHEN (p_kind,p_id) IN (('user','*'),('system_class','authenticated'),('system_class','anonymous')) THEN '*'
    WHEN p_kind IN ('user','iam_user','iam.user') THEN 'user:'||p_id
    WHEN p_kind IN ('account','iam.account') THEN 'account:'||p_id
    WHEN p_kind IN ('project','iam.project') THEN 'project:'||p_id
    WHEN p_kind IN ('iam_access_binding','iam.accessBinding') THEN 'binding:'||p_id
    WHEN p_kind='cluster' THEN 'cluster'
END;
$$;

CREATE FUNCTION kaname._authority_parallel_registration_fact_coordinate_v1(p_text text,p_subject boolean) RETURNS text
LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog,pg_temp AS $$
SELECT kaname._authority_parallel_registration_coordinate_v1(
    split_part(p_text,':',1),split_part(substr(p_text,strpos(p_text,':')+1),'#',1))
WHERE strpos(p_text,':')>0 AND NOT (p_subject AND split_part(p_text,':',1)='cluster');
$$;

CREATE FUNCTION kaname._authority_parallel_registration_point_sources_v1() RETURNS text[]
LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $$
SELECT ARRAY['access_binding_emitted_tuples','access_binding_subjects','access_binding_target_members','access_bindings','accounts',
    'fga_outbox','grant_delegations','group_members','memberships','producer_source_receipt',
    'projects','relation_fact','resource_registration_pointer',
    'resource_registration_retirement','resource_registration_scope','service_accounts','users'];
$$;

CREATE FUNCTION kaname._authority_parallel_registration_points_v1(p_table text,r jsonb) RETURNS text[]
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    points text[]:=ARRAY[]::text[];
    named text[];
    recipients text[];
BEGIN
    IF r IS NULL THEN RETURN points; END IF;
    CASE p_table
    WHEN 'users' THEN points:=ARRAY['user:'||(r->>'id')];
    WHEN 'accounts' THEN points:=ARRAY['account:'||(r->>'id'),'user:'||(r->>'owner_user_id')];
    WHEN 'projects' THEN points:=ARRAY['project:'||(r->>'id'),'account:'||(r->>'account_id')];
    WHEN 'memberships' THEN points:=ARRAY['user:'||(r->>'user_id'),'account:'||(r->>'account_id')];
    WHEN 'group_members' THEN
        points:=ARRAY[kaname._authority_parallel_registration_coordinate_v1(r->>'member_type',r->>'member_id')];
    WHEN 'service_accounts' THEN
        points:=ARRAY[kaname._authority_parallel_registration_coordinate_v1(r->>'created_by_type',r->>'created_by_id')];
    WHEN 'grant_delegations' THEN
        points:=ARRAY['account:'||(r->>'account_id'),kaname._authority_parallel_registration_coordinate_v1(r->>'delegated_by_type',r->>'delegated_by_id')];
    WHEN 'access_bindings' THEN
        points:=ARRAY['binding:'||(r->>'id'),
            kaname._authority_parallel_registration_coordinate_v1(r->>'resource_type',r->>'resource_id'),
            kaname._authority_parallel_registration_coordinate_v1(r->>'subject_type',r->>'subject_id')];
        SELECT array_agg(kaname._authority_parallel_registration_coordinate_v1((c::jsonb)->>0,(c::jsonb)->>1))
        INTO named FROM kaname._authority_binding_target_coordinates_v1(r->'target') c;
        SELECT array_agg(kaname._authority_parallel_registration_coordinate_v1(s.subject_type,s.subject_id))
        INTO recipients FROM ONLY kaname.access_binding_subjects s WHERE s.binding_id=r->>'id';
        points:=points||coalesce(named,ARRAY[]::text[])||coalesce(recipients,ARRAY[]::text[]);
    WHEN 'access_binding_subjects' THEN
        points:=ARRAY['binding:'||(r->>'binding_id'),
            kaname._authority_parallel_registration_coordinate_v1(r->>'resource_type',r->>'resource_id'),
            kaname._authority_parallel_registration_coordinate_v1(r->>'subject_type',r->>'subject_id')];
    WHEN 'access_binding_target_members' THEN
        points:=ARRAY['binding:'||(r->>'binding_id'),kaname._authority_parallel_registration_coordinate_v1(r->>'object_type',r->>'object_id')];
    WHEN 'access_binding_emitted_tuples' THEN
        points:=ARRAY['binding:'||(r->>'binding_id'),
            kaname._authority_parallel_registration_coordinate_v1(r->>'member_object_type',r->>'member_object_id'),
            kaname._authority_parallel_registration_fact_coordinate_v1(r->>'object',false),
            kaname._authority_parallel_registration_fact_coordinate_v1(r->>'fga_user',true)];
    WHEN 'relation_fact' THEN
        points:=ARRAY[kaname._authority_parallel_registration_coordinate_v1(r->>'object_type',r->>'object_id'),
            kaname._authority_parallel_registration_fact_coordinate_v1(r->>'subject',true)];
    WHEN 'fga_outbox' THEN
        points:=ARRAY[kaname._authority_parallel_registration_fact_coordinate_v1(r#>>'{payload,object}',false),
            kaname._authority_parallel_registration_fact_coordinate_v1(r#>>'{payload,user}',true)];
    WHEN 'resource_registration_scope' THEN
        points:=ARRAY[kaname._authority_parallel_registration_coordinate_v1(r->>'object_type',r->>'object_id'),
            'account:'||(r->>'account_id'),'project:'||(r->>'project_id')];
    WHEN 'resource_registration_pointer' THEN
        points:=ARRAY[kaname._authority_parallel_registration_coordinate_v1(r->>'object_type',r->>'object_id'),
            kaname._authority_parallel_registration_fact_coordinate_v1(r->>'subject',true)];
    WHEN 'resource_registration_retirement' THEN
        points:=ARRAY[kaname._authority_parallel_registration_coordinate_v1(r->>'object_type',r->>'object_id')];
    WHEN 'producer_source_receipt' THEN
        points:=ARRAY[kaname._authority_parallel_registration_coordinate_v1(r->>'object_type',r->>'object_id'),
            kaname._authority_parallel_registration_coordinate_v1(r->>'catalog_type',r->>'object_id'),
            kaname._authority_parallel_registration_coordinate_v1(r->>'subject_type',r->>'subject_id'),
            CASE WHEN r->>'kind'='publication' THEN '*' END];
    ELSE
        RAISE EXCEPTION 'unclassified registration point source' USING ERRCODE='42501';
    END CASE;
    RETURN points;
END;
$$;

CREATE FUNCTION kaname._authority_parallel_registration_point_guard_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    old_points text[]:=ARRAY[]::text[];
    new_points text[]:=ARRAY[]::text[];
    k record;
BEGIN
    IF TG_OP='TRUNCATE' THEN
        -- A set-wide removal has no finite point set.
        PERFORM pg_advisory_xact_lock(1262569342,hashtext('*'));
        RETURN NULL;
    END IF;
    IF TG_OP<>'INSERT' THEN old_points:=kaname._authority_parallel_registration_points_v1(TG_TABLE_NAME,to_jsonb(OLD)); END IF;
    IF TG_OP<>'DELETE' THEN new_points:=kaname._authority_parallel_registration_points_v1(TG_TABLE_NAME,to_jsonb(NEW)); END IF;
    FOR k IN SELECT hashtext(point) AS key,bool_or(point IN ('*','cluster')) AS shared_source
        FROM unnest(old_points||new_points) point WHERE point IS NOT NULL AND point NOT LIKE '%:' GROUP BY 1 ORDER BY 1
    LOOP
        -- A registration holds exclusive keys on its future objects and
        -- shared keys on existing cluster/class sources. Producers share
        -- ordinary point keys and exclusively hold only the latter sources.
        IF k.shared_source THEN
            PERFORM pg_advisory_xact_lock(1262569342,k.key);
        ELSE
            PERFORM pg_advisory_xact_lock_shared(1262569342,k.key);
        END IF;
    END LOOP;
    IF TG_OP='DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION kaname._authority_parallel_registration_global_sources_v1() RETURNS text[]
LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $$
SELECT ARRAY['account_admission_rate_limits','catalog_module','catalog_resource','catalog_verb','cluster_admin_grants',
    'clusters','object_project_binding','own_ceilings','public_read_publication','registration_account_writer_assignment',
    'registration_account_writer_switch','registration_legacy_cluster_writer_identity'];
$$;

CREATE FUNCTION kaname._authority_parallel_registration_source_mode_v1(p_name text) RETURNS text
LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog,pg_temp AS $$
SELECT CASE WHEN p_name=ANY(kaname._authority_parallel_registration_global_sources_v1()) THEN 'SHARE'
    WHEN p_name=ANY(kaname._authority_parallel_registration_point_sources_v1()||
        kaname._authority_parallel_registration_shared_sources_v1()||
        ARRAY['audit_outbox','email_verification_codes','human_sessions','resource_reconcile_outbox','subject_change_outbox',
            'authority_role_access_label_rule','role_bind_role_rule','role_create_binding_rule','role_rule_ref',
            'role_rule_selectors','role_selector_verbs_pending','role_verb','roles']) THEN 'ROW EXCLUSIVE'
    WHEN p_name=ANY(kaname._authority_parallel_registration_read_sources_v1()) THEN 'ACCESS SHARE'
END;
$$;

CREATE FUNCTION kaname._authority_parallel_registration_shape_v1() RETURNS boolean
LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
WITH routines(signature,digest) AS (VALUES
    ('_authority_parallel_registration_source_mode_v1(text)','4381db6cf726358478ea425abf41e1c70b62852ddf7d77d50c8e8fa59b6df991'),
    ('_authority_parallel_registration_global_sources_v1()','4d70308da4d6e0af39388cd878a40533c8fe1586f5d23ce1ccd64c0402e126ee'),
    ('_authority_parallel_registration_shared_sources_v1()','cd7b9c1abdb1f05900b5e89c5cdef6b1646b5d844e161e7385ee364a159632c4'),
    ('_authority_parallel_registration_read_sources_v1()','6fa8bbc56672288016d7e9fb59f16f66975fabe83818fc0ba1e44235ec2783af'),
    ('_authority_parallel_registration_coordinate_v1(text,text)','1b14a2bf3a559ae3b830aec28dbd1098c94c21ccf2fc73a31cd6775f6be4513d'),
    ('_authority_parallel_registration_fact_coordinate_v1(text,boolean)','41e8c5388f5351873c385bcf446f64a91c7c25bbe3ed5c897a0968a7abe9a8ac'),
    ('_authority_parallel_registration_point_sources_v1()','61c76d37e27401e8c28a83a71a77faa96cb750f432a95880166575bab820aca1'),
    ('_authority_parallel_registration_points_v1(text,jsonb)','f6a3291fe7ada29e368b69746bf055c34f816bdb8619508ba455e79122d59c84'),
    ('_authority_parallel_registration_point_guard_v1()','9437aa4e6015039514f95fa4e0548594a12145b42614b67d53e99c2c2c9422f7'),
    ('_authority_parallel_registration_callback_v1()','ef7c6907242f741fc12423440a943ce84a23004ad6172773bd26e4ce11af02b9'),
    ('_authority_parallel_registration_session_row_v1()','3a54a34507f31ce0c3d7670b074d9d6114e234c292ab2fa64aded964a7cf745a')
), expected(table_name,trigger_name,signature,kind) AS (
    SELECT n,'zzz_parallel_registration_point','kaname._authority_parallel_registration_point_guard_v1()',31
    FROM unnest(kaname._authority_parallel_registration_point_sources_v1()) n
    UNION ALL
    SELECT n,'zzz_parallel_registration_truncate','kaname._authority_parallel_registration_point_guard_v1()',34
    FROM unnest(kaname._authority_parallel_registration_point_sources_v1()) n
    UNION ALL
    SELECT n,'zzz_parallel_registration_session','kaname._authority_parallel_registration_session_row_v1()',31
    FROM unnest(ARRAY['human_sessions','email_verification_codes']) n
    UNION ALL
    SELECT n,'aaa_parallel_registration_callback','kaname._authority_parallel_registration_callback_v1()',23
    FROM unnest(ARRAY['audit_outbox','subject_change_outbox','resource_reconcile_outbox']) n
    UNION ALL
    SELECT n,'authority_protocol_row','kaname.authority_protocol_row_guard()',31
    FROM unnest(ARRAY['access_binding_emitted_tuples','access_binding_subjects','access_bindings','accounts',
        'fga_outbox','memberships','projects','relation_fact','users']) n
)
SELECT NOT EXISTS(SELECT FROM routines fn WHERE NOT EXISTS(
    SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('kaname.'||fn.signature)
      AND p.proowner=current_user::regrole
      AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=fn.digest
      AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
)) AND NOT EXISTS(SELECT FROM expected e WHERE NOT EXISTS(
    SELECT FROM pg_trigger t JOIN pg_proc p ON p.oid=t.tgfoid
    JOIN pg_class c ON c.oid=t.tgrelid
    WHERE t.tgrelid=to_regclass('kaname.'||e.table_name) AND t.tgname=e.trigger_name
      AND t.tgfoid=to_regprocedure(e.signature) AND t.tgtype=e.kind
      AND t.tgenabled='O' AND NOT t.tgisinternal AND t.tgconstraint=0 AND NOT t.tgdeferrable
      AND NOT t.tginitdeferred AND t.tgqual IS NULL AND t.tgnargs=0 AND t.tgattr=''::int2vector
      AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL
      AND p.proowner=current_user::regrole AND p.prosecdef AND p.provolatile='v'
      AND c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p'
      AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity
      AND NOT EXISTS(SELECT FROM pg_inherits i WHERE i.inhparent=c.oid OR i.inhrelid=c.oid)));
$$;

CREATE FUNCTION kaname._authority_parallel_registration_state_v1() RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    storage oid:=to_regclass('pg_temp.kaname_parallel_registration');
    saved jsonb;
    proof jsonb;
BEGIN
    IF storage IS NULL THEN RETURN NULL; END IF;
    IF NOT EXISTS(SELECT FROM pg_class c WHERE c.oid=storage AND c.relnamespace=pg_my_temp_schema()
        AND c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='t'
        AND NOT EXISTS(SELECT FROM aclexplode(c.relacl) a WHERE a.grantee<>c.relowner)) THEN
        RAISE EXCEPTION 'untrusted registration intent storage' USING ERRCODE='42501';
    END IF;
    SELECT to_jsonb(r) INTO STRICT saved FROM ONLY pg_temp.kaname_parallel_registration r;
    proof:=kaname.authority_protocol_attestation();
    IF proof->>'mode' IS DISTINCT FROM 'registration' OR proof->>'kind' IS DISTINCT FROM 'identity'
       OR proof->>'purpose' IS DISTINCT FROM 'participant' OR proof->>'consumer_profile' IS DISTINCT FROM 'typed'
       OR proof->>'consumer_finalized' IS DISTINCT FROM 'false'
       OR (proof->>'backend',proof->>'transaction_id',proof->>'nonce',proof->>'invoker_oid') IS DISTINCT FROM
          (saved->>'backend',saved->>'transaction_id',saved->>'nonce',saved->>'invoker_oid')
       OR EXISTS(SELECT FROM (
           SELECT 'user:'||(saved->>'user_id') AS point,'ExclusiveLock' AS lock_mode
           UNION ALL SELECT v,'ShareLock' FROM unnest(ARRAY['*','cluster']) v
           UNION ALL SELECT v,'ExclusiveLock' FROM unnest(ARRAY[
               'account:'||(saved#>>'{intent,AccountID}'),'project:'||(saved#>>'{intent,ProjectID}'),
               'binding:'||(saved#>>'{intent,OwnerBindingID}'),'binding:'||(saved#>>'{intent,ProjectBindingID}')]) v
               WHERE v IS NOT NULL
       ) expected WHERE NOT EXISTS(SELECT FROM pg_locks l WHERE l.pid=pg_backend_pid()
              AND l.database=(SELECT oid FROM pg_database WHERE datname=current_database()) AND l.locktype='advisory'
              AND l.classid=1262569342::oid AND l.objsubid=2
              AND l.objid=(hashtext(expected.point)::bigint & 4294967295)::oid
              AND l.mode=expected.lock_mode AND l.granted)) THEN
        RAISE EXCEPTION 'parallel registration lacks its signed transaction and source keys' USING ERRCODE='42501';
    END IF;
    RETURN saved;
END;
$$;

CREATE FUNCTION kaname.authority_parallel_registration_enter_v1(p_user text,p_email text,p_external text,
    p_model text,p_catalog text,p_projector text,p_contract integer) RETURNS timestamptz
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    name text;
    k integer;
    proof jsonb;
    at_time timestamptz;
    acl record;
    invoker oid:=session_user::regrole;
    enrolled boolean;
BEGIN
    IF pg_trigger_depth()<>0 OR current_setting('role')<>'none'
       OR current_setting('transaction_read_only')<>'off'
       OR NOT coalesce(has_function_privilege(invoker,CASE p_contract
            WHEN 1 THEN 'kaname.authority_protocol_enter_typed_v2(text,text[],jsonb,text,text,text,text,text)'::regprocedure
            WHEN 2 THEN 'kaname.authority_protocol_enter_typed_v3(text,text[],jsonb,text,text,text,text,text)'::regprocedure
            END,'EXECUTE'),false)
       OR coalesce(p_user,'') COLLATE "C" !~ '^usr[0123456789abcdefghjkmnpqrstvwxyz]{17}$'
       OR coalesce(p_external,'') COLLATE "C" !~ '^own:sub-[0123456789abcdefghjkmnpqrstvwxyz]{17}$'
       OR p_email IS NULL OR octet_length(p_email) NOT BETWEEN 3 AND 320
       OR p_email IS DISTINCT FROM lower(btrim(p_email)) THEN
        RAISE EXCEPTION 'invalid fresh registration candidate' USING ERRCODE='42501';
    END IF;
    at_time:=kaname._authority_parallel_registration_consumer_v1('registration',ARRAY[]::text[],'[]'::jsonb,
        'identity',p_model,p_catalog,p_projector,'participant','typed',NULL,p_contract);
    FOR k IN SELECT DISTINCT hashtext(v) FROM unnest(ARRAY['email:'||lower(p_email),'user:'||p_user,'subject:'||p_external]) v ORDER BY 1 LOOP
        PERFORM pg_advisory_xact_lock(1262569340,k);
    END LOOP;
    IF EXISTS(SELECT FROM ONLY kaname.users WHERE lower(email)=lower(p_email)) THEN
        RAISE EXCEPTION 'address requires ordinary admission' USING ERRCODE='P10R1';
    END IF;
    IF EXISTS(SELECT FROM ONLY kaname.users WHERE id=p_user OR external_id=p_external)
       OR EXISTS(SELECT FROM ONLY kaname.issued_user_ids WHERE id=p_user) THEN
        RAISE EXCEPTION 'registration identity coordinates already exist' USING ERRCODE='P1034';
    END IF;

    -- GLOBAL and legacy writes already conflict with canonical entry.
    -- Protect live cluster/class sources and the fresh person's residue.
    -- The policy root and the two fixed role definitions stay readable by
    -- independent account writers throughout the registration.
    FOR k IN SELECT DISTINCT hashtext(v) FROM unnest(ARRAY['*','cluster']) v ORDER BY 1 LOOP
        IF NOT pg_try_advisory_xact_lock_shared(1262569342,k) THEN
            RAISE EXCEPTION 'parallel registration cluster source changed' USING ERRCODE='P1034';
        END IF;
    END LOOP;
    IF NOT pg_try_advisory_xact_lock(1262569342,hashtext('user:'||p_user)) THEN
        RAISE EXCEPTION 'parallel registration identity source changed' USING ERRCODE='P1034';
    END IF;
    IF (SELECT count(*) FROM (
        SELECT key FROM ONLY kaname.authority_policy_epoch
        WHERE key IN ('*','role:rol72122ce96bfec66e2','role:rol21232f297a57a5a74')
        ORDER BY key COLLATE "C" FOR SHARE NOWAIT
    ) held)<>3 THEN
        RAISE EXCEPTION 'parallel registration role sources are unavailable' USING ERRCODE='P1036';
    END IF;
    -- ROW EXCLUSIVE permits ordinary DML and prevents trigger changes on
    -- source tables while the source keys and trigger footprint are in use.
    FOR name IN SELECT n FROM (
        SELECT DISTINCT v AS n FROM unnest(
            kaname._authority_parallel_registration_read_sources_v1()||
            kaname._authority_parallel_registration_shared_sources_v1()||
            kaname._authority_parallel_registration_point_sources_v1()||
            ARRAY['audit_outbox','email_verification_codes','human_sessions','resource_reconcile_outbox','subject_change_outbox']) v
    ) sources ORDER BY n COLLATE "C" LOOP
        EXECUTE format('LOCK TABLE ONLY kaname.%I IN %s MODE NOWAIT',name,
            kaname._authority_parallel_registration_source_mode_v1(name));
    END LOOP;
    LOCK TABLE kaname.resource_scope_edge IN ACCESS SHARE MODE NOWAIT;
    IF current_setting('session_replication_role')<>'origin'
       OR NOT EXISTS(SELECT FROM pg_proc p WHERE p.oid='kaname._authority_parallel_registration_shape_v1()'::regprocedure
             AND p.proowner=current_user::regrole AND p.provolatile='s'
             AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='560a8d2194d91471aeb27697293452e444dc57ebb696585b21de488b18a17180')
       OR kaname._authority_parallel_registration_shape_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'parallel registration guard footprint differs' USING ERRCODE='P1036';
    END IF;
    -- Direct cluster carriers read only the binding and its typed
    -- subjects under the cluster key. A projected role or a ledger member
    -- can add source coordinates in another account.
    IF EXISTS(SELECT FROM ONLY kaname.access_bindings b WHERE b.resource_type='cluster' AND b.role_id IS NOT NULL)
       OR EXISTS(SELECT FROM ONLY kaname.access_binding_emitted_tuples e
          LEFT JOIN ONLY kaname.access_bindings b ON b.id=e.binding_id
          WHERE e.object='cluster:cluster_root' AND (b.id IS NULL OR b.resource_type<>'cluster'
            OR b.resource_id<>'cluster_root' OR b.role_id IS NOT NULL
            OR e.member_object_type<>'' OR e.member_object_id<>'')) THEN
        RAISE EXCEPTION 'existing cluster carrier requires ordinary admission' USING ERRCODE='P10R1';
    END IF;

    IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('kaname.resource_registration_writers',0)) THEN
        RAISE EXCEPTION 'registration source frontier is busy' USING ERRCODE='P1034';
    END IF;

    proof:=kaname.authority_protocol_attestation();
    SELECT EXISTS(SELECT FROM ONLY kaname.authority_account_create_executor e WHERE e.singleton) INTO enrolled;
    CREATE TEMP TABLE pg_temp.kaname_parallel_registration(
        singleton boolean PRIMARY KEY CHECK(singleton),backend integer NOT NULL,transaction_id xid8 NOT NULL,
        nonce uuid NOT NULL,invoker_oid oid NOT NULL,user_id text NOT NULL,email text NOT NULL,external_id text NOT NULL,
        enrolled boolean NOT NULL,intent jsonb,finished boolean NOT NULL DEFAULT false,binding_root_bumps integer NOT NULL DEFAULT 0,
        legacy_step text CHECK(legacy_step IN ('account','project'))
    ) ON COMMIT DROP;
    FOR acl IN SELECT a.grantee,r.rolname
       FROM pg_class c CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
       LEFT JOIN pg_roles r ON r.oid=a.grantee
       WHERE c.oid='pg_temp.kaname_parallel_registration'::regclass AND a.grantee<>c.relowner
    LOOP
        EXECUTE format('REVOKE ALL ON pg_temp.kaname_parallel_registration FROM %s CASCADE',
            CASE WHEN acl.grantee=0 THEN 'PUBLIC' ELSE quote_ident(acl.rolname) END);
    END LOOP;
    CREATE CONSTRAINT TRIGGER parallel_registration_finish AFTER INSERT ON pg_temp.kaname_parallel_registration
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION kaname._authority_parallel_registration_finish_v1();
    CREATE CONSTRAINT TRIGGER parallel_registration_epoch_flush AFTER UPDATE ON pg_temp.kaname_parallel_registration
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.finished AND NOT OLD.finished)
        EXECUTE FUNCTION kaname._authority_parallel_registration_epoch_flush_v1();
    INSERT INTO pg_temp.kaname_parallel_registration(singleton,backend,transaction_id,nonce,invoker_oid,user_id,email,external_id,enrolled)
        VALUES(true,pg_backend_pid(),pg_current_xact_id(),(proof->>'nonce')::uuid,invoker,p_user,p_email,p_external,enrolled);
    RETURN at_time;
EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'parallel registration source frontier is busy' USING ERRCODE='P1034';
END;
$$;

CREATE FUNCTION kaname.authority_parallel_registration_frontier_ready_v1(p_tables text[]) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    RETURN kaname._authority_parallel_registration_state_v1() IS NOT NULL
        AND p_tables IS NOT NULL AND cardinality(p_tables)>0
        AND (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
              WHERE n.nspname='kaname' AND c.relname=ANY(p_tables) AND c.relkind='r' AND c.relpersistence='p'
                AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity
                AND NOT EXISTS(SELECT FROM pg_inherits i WHERE i.inhparent=c.oid OR i.inhrelid=c.oid)
                AND EXISTS(SELECT FROM pg_locks l WHERE l.pid=pg_backend_pid() AND l.locktype='relation'
                    AND l.relation=c.oid AND l.granted
                    AND l.mode=CASE kaname._authority_parallel_registration_source_mode_v1(c.relname)
                        WHEN 'SHARE' THEN 'ShareLock'
                        WHEN 'ROW EXCLUSIVE' THEN 'RowExclusiveLock'
                        WHEN 'ACCESS SHARE' THEN 'AccessShareLock' END))
              =cardinality(p_tables);
END;
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_parallel_registration_bind_v1(p_intent jsonb,p_ticket_held boolean) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    held jsonb:=kaname._authority_parallel_registration_state_v1();
    uid text:=p_intent->>'UserID';
    aid text:=p_intent->>'AccountID';
    pid text:=p_intent->>'ProjectID';
    owner_binding text:=p_intent->>'OwnerBindingID';
    project_binding text:=p_intent->>'ProjectBindingID';
    k integer;
BEGIN
    IF held IS NULL OR held->'intent' IS DISTINCT FROM 'null'::jsonb OR held->'enrolled' IS DISTINCT FROM to_jsonb(p_ticket_held)
       OR jsonb_typeof(p_intent) IS DISTINCT FROM 'object' OR octet_length(p_intent::text)>4096
       OR p_intent - ARRAY['Fresh','UserID','Email','ExternalID','PreviousAccount','AccountID','ProjectID','OwnerBindingID','ProjectBindingID','Names','Actor']<>'{}'::jsonb
       OR p_intent->'Fresh' IS DISTINCT FROM 'true'::jsonb OR p_intent->>'Actor' IS DISTINCT FROM 'system'
       OR p_intent->>'PreviousAccount' IS DISTINCT FROM '' OR uid IS DISTINCT FROM held->>'user_id'
       OR p_intent->>'Email' IS DISTINCT FROM held->>'email' OR p_intent->>'ExternalID' IS DISTINCT FROM held->>'external_id'
       OR NOT coalesce(kaname.account_id_has_generator_form(aid),false)
       OR coalesce(pid,'') COLLATE "C" !~ '^prj[0123456789abcdefghjkmnpqrstvwxyz]{17}$'
       OR coalesce(owner_binding,'') COLLATE "C" !~ '^acb[0123456789abcdefghjkmnpqrstvwxyz]{17}$'
       OR coalesce(project_binding,'') COLLATE "C" !~ '^acb[0123456789abcdefghjkmnpqrstvwxyz]{17}$'
       OR owner_binding=project_binding OR jsonb_typeof(p_intent->'Names') IS DISTINCT FROM 'array' THEN
        RAISE EXCEPTION 'parallel registration intent differs from the admitted candidate' USING ERRCODE='42501';
    END IF;
    IF jsonb_array_length(p_intent->'Names')<>2
       OR p_intent#>>'{Names,0}' IS DISTINCT FROM 'personal-cloud-'||right(aid,6)
       OR coalesce(p_intent#>>'{Names,1}','') COLLATE "C" !~ '^personal-cloud-[0123456789abcdefghjkmnpqrstvwxyz]{6}$' THEN
        RAISE EXCEPTION 'invalid personal account names' USING ERRCODE='42501';
    END IF;
    -- The name retry uses the existing two candidates. Hold both name keys,
    -- plus the proposed object coordinates, in one order before the first INSERT.
    FOR k IN SELECT DISTINCT hashtext(v) FROM unnest(ARRAY['account:'||aid,'project:'||pid,
        'binding:'||owner_binding,'binding:'||project_binding,'name:'||(p_intent#>>'{Names,0}'),'name:'||(p_intent#>>'{Names,1}')]) v
        ORDER BY 1
    LOOP
        PERFORM pg_advisory_xact_lock(1262569341,k);
    END LOOP;
    FOR k IN SELECT DISTINCT hashtext(v) FROM unnest(ARRAY['account:'||aid,'project:'||pid,
        'binding:'||owner_binding,'binding:'||project_binding]) v ORDER BY 1
    LOOP
        IF NOT pg_try_advisory_xact_lock(1262569342,k) THEN
            RAISE EXCEPTION 'parallel registration object source changed' USING ERRCODE='P1034';
        END IF;
    END LOOP;
    IF EXISTS(SELECT FROM ONLY kaname.accounts WHERE id=aid OR owner_user_id=uid)
       OR EXISTS(SELECT FROM ONLY kaname.issued_account_ids WHERE id=aid)
       OR EXISTS(SELECT FROM ONLY kaname.projects WHERE id=pid)
       OR EXISTS(SELECT FROM ONLY kaname.access_bindings WHERE id IN (owner_binding,project_binding))
       OR EXISTS(SELECT FROM ONLY kaname.memberships WHERE user_id=uid)
       OR EXISTS(SELECT FROM ONLY kaname.users WHERE id=uid OR lower(email)=lower(held->>'email')
           OR external_id=held->>'external_id') THEN
        RAISE EXCEPTION 'parallel registration source coordinates changed' USING ERRCODE='P1034';
    END IF;
    UPDATE ONLY pg_temp.kaname_parallel_registration SET intent=p_intent WHERE singleton;
END;
$$;

CREATE FUNCTION kaname.authority_parallel_registration_bind_v1(p_intent jsonb) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF pg_trigger_depth()<>0 THEN
        RAISE EXCEPTION 'registration program must be bound before its writes' USING ERRCODE='42501';
    END IF;
    PERFORM kaname._authority_parallel_registration_bind_v1(p_intent,false);
END;
$$;

-- The enrolled path retains the v1 issuer, ticket proof, and completion
-- checks. Its owner-only state is separate from the state of existing clients.
CREATE FUNCTION kaname._authority_parallel_personal_state_v2() RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    storage oid:=to_regclass('pg_temp.kaname_parallel_personal_admission');
    held jsonb;
    saved jsonb;
BEGIN
    IF storage IS NULL THEN RETURN NULL; END IF;
    IF NOT EXISTS(SELECT FROM pg_class c WHERE c.oid=storage AND c.relnamespace=pg_my_temp_schema()
        AND c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='t'
        AND NOT EXISTS(SELECT FROM aclexplode(c.relacl) a WHERE a.grantee<>c.relowner)) THEN
        RAISE EXCEPTION 'untrusted parallel personal admission storage' USING ERRCODE='42501';
    END IF;
    held:=kaname._authority_parallel_registration_state_v1();
    SELECT to_jsonb(m) INTO STRICT saved FROM ONLY pg_temp.kaname_parallel_personal_admission m;
    IF current_setting('role')<>'none' OR held->'enrolled' IS DISTINCT FROM 'true'::jsonb
       OR (held->>'backend',held->>'transaction_id',held->>'nonce',held->>'invoker_oid',held->'intent')
          IS DISTINCT FROM (saved->>'backend',saved->>'transaction_id',saved->>'nonce',session_user::regrole::oid::text,saved->'intent')
       OR saved->>'branch' IS DISTINCT FROM 'fresh' THEN
        RAISE EXCEPTION 'parallel personal admission attestation differs' USING ERRCODE='42501';
    END IF;
    RETURN saved;
END;
$$;

CREATE FUNCTION kaname._authority_parallel_personal_deferred_v2() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE held jsonb:=kaname._authority_parallel_personal_state_v2(); i jsonb:=held->'intent';
BEGIN
    IF TG_OP<>'INSERT' OR TG_LEVEL<>'ROW' OR TG_WHEN<>'AFTER'
       OR TG_RELID IS DISTINCT FROM to_regclass('pg_temp.kaname_parallel_personal_admission')
       OR held->>'phase' IS DISTINCT FROM 'authorized' OR (held->>'ticket')::uuid IS DISTINCT FROM NEW.ticket
       OR kaname._authority_invite_service_origin_read_v1(held#>>'{intent,UserID}') IS NOT NULL THEN
        RAISE EXCEPTION 'parallel personal bootstrap incomplete' USING ERRCODE='42501';
    END IF;
    PERFORM kaname._authority_personal_bootstrap_complete_v1(i);
    IF NOT EXISTS(SELECT FROM ONLY kaname.memberships m WHERE m.user_id=i->>'UserID' AND m.account_id=i->>'AccountID'
         AND m.invited_by IS NULL AND m.state='ACTIVE' AND m.xmin=pg_current_xact_id()::xid)
       OR EXISTS(SELECT FROM ONLY kaname.memberships m WHERE m.user_id=i->>'UserID' AND m.account_id<>i->>'AccountID') THEN
        RAISE EXCEPTION 'parallel personal membership differs' USING ERRCODE='42501';
    END IF;
    UPDATE ONLY pg_temp.kaname_parallel_personal_admission SET phase='completed' WHERE singleton;
    RETURN NULL;
END;
$$;

CREATE FUNCTION kaname._authority_parallel_personal_private_temp_v2(p_rel regclass) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE grantee record;
BEGIN
    FOR grantee IN SELECT a.grantee,r.rolname
         FROM pg_class c CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
         LEFT JOIN pg_roles r ON r.oid=a.grantee WHERE c.oid=p_rel AND a.grantee<>c.relowner
    LOOP
        EXECUTE format('REVOKE ALL ON TABLE %s FROM %s CASCADE',p_rel,
            CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
    END LOOP;
END;
$$;

CREATE FUNCTION kaname.authority_parallel_personal_prepare_v2(p_ticket uuid,p_branch text,p_intent jsonb,p_credential text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    held jsonb:=kaname._authority_parallel_registration_state_v1();
    k integer;
    seq regclass;
    previous_timeout text:=current_setting('lock_timeout');
BEGIN
    IF pg_trigger_depth()<>0 OR held->'enrolled' IS DISTINCT FROM 'true'::jsonb
       OR held->'finished' IS DISTINCT FROM 'false'::jsonb OR p_branch IS DISTINCT FROM 'fresh'
       OR p_credential IS DISTINCT FROM '' OR current_setting('role')<>'none'
       OR NOT has_function_privilege(session_user,'kaname.authority_personal_bootstrap_prepare_v1(uuid,text,jsonb,text)','EXECUTE')
       OR to_regclass('pg_temp.kaname_personal_admission') IS NOT NULL
       OR to_regclass('pg_temp.kaname_parallel_personal_admission') IS NOT NULL THEN
        RAISE EXCEPTION 'parallel personal bootstrap prepare unavailable' USING ERRCODE='42501';
    END IF;
    PERFORM kaname._authority_personal_bootstrap_ticket_hold_v1(p_ticket,'fresh',NULL);
    PERFORM kaname._authority_parallel_registration_bind_v1(p_intent,true);
    IF kaname._authority_invite_service_origin_read_v1(p_intent->>'UserID') IS NOT NULL
       OR NOT pg_try_advisory_xact_lock(hashtext('iam:bootstrap:'||(p_intent->>'UserID'))) THEN
        RAISE EXCEPTION 'parallel personal bootstrap subject changed' USING ERRCODE='P1034';
    END IF;
    FOR k IN SELECT DISTINCT hashtext(v) FROM unnest(ARRAY[
        kaname._authority_crud_unique_key_v3('accounts',jsonb_build_object('id',p_intent->>'AccountID')),
        kaname._authority_crud_unique_key_v3('projects',jsonb_build_object('id',p_intent->>'ProjectID')),
        kaname._authority_crud_unique_key_v3('issued_account_ids',jsonb_build_object('id',p_intent->>'AccountID')),
        kaname._authority_crud_unique_key_v3('project_resource_quotas',jsonb_build_object(
            'carrier_type','identity','carrier_id',p_intent->>'ExternalID','kind','iam.account')),
        kaname._authority_crud_unique_key_v3('project_resource_quotas',jsonb_build_object(
            'carrier_type','iam.user','carrier_id',p_intent->>'UserID','kind','iam.user.credential')),
        kaname._authority_crud_unique_key_v3('identity_admission_windows',jsonb_build_object(
            'carrier_id',p_intent->>'ExternalID','kind','iam.account'))]) v ORDER BY 1
    LOOP
        IF NOT pg_try_advisory_xact_lock(1262569303,k) THEN
            RAISE EXCEPTION 'parallel personal bootstrap unique frontier is busy' USING ERRCODE='P1034';
        END IF;
    END LOOP;
    PERFORM set_config('lock_timeout','1ms',true);
    FOREACH seq IN ARRAY ARRAY['kaname.fga_outbox_id_seq'::regclass,
        'kaname.invite_mail_outbox_id_seq'::regclass,'kaname.resource_journal_sequence_no_seq'::regclass,
        'kaname.resource_reconcile_outbox_id_seq'::regclass,'kaname.subject_change_outbox_id_seq'::regclass]
    LOOP
        IF NOT EXISTS(SELECT FROM pg_locks l WHERE l.pid=pg_backend_pid() AND l.locktype='relation'
             AND l.relation=seq AND l.mode='RowExclusiveLock' AND l.granted) THEN
            PERFORM nextval(seq);
        END IF;
    END LOOP;
    PERFORM set_config('lock_timeout',previous_timeout,true);

    CREATE TEMP TABLE pg_temp.kaname_parallel_personal_admission(
        singleton boolean PRIMARY KEY CHECK(singleton),backend integer NOT NULL,transaction_id xid8 NOT NULL,nonce uuid NOT NULL,
        ticket uuid NOT NULL,branch text NOT NULL,intent jsonb NOT NULL,phase text NOT NULL,decision_at timestamptz,digest bytea
    ) ON COMMIT DROP;
    PERFORM kaname._authority_parallel_personal_private_temp_v2('pg_temp.kaname_parallel_personal_admission'::regclass);
    CREATE CONSTRAINT TRIGGER parallel_personal_complete AFTER INSERT ON pg_temp.kaname_parallel_personal_admission
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION kaname._authority_parallel_personal_deferred_v2();
    INSERT INTO pg_temp.kaname_parallel_personal_admission(singleton,backend,transaction_id,nonce,ticket,branch,intent,phase)
        VALUES(true,pg_backend_pid(),pg_current_xact_id(),(held->>'nonce')::uuid,p_ticket,'fresh',p_intent,'prepared');
EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'parallel personal bootstrap frontier is busy' USING ERRCODE='P1034';
END;
$$;

CREATE FUNCTION kaname.authority_parallel_personal_clock_v2(p_ticket uuid)
RETURNS TABLE(decision_at timestamptz,digest bytea)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE held jsonb:=kaname._authority_parallel_personal_state_v2();
BEGIN
    IF pg_trigger_depth()<>0 OR held->>'phase' IS DISTINCT FROM 'prepared' OR (held->>'ticket')::uuid IS DISTINCT FROM p_ticket
       OR NOT has_function_privilege(session_user,'kaname.authority_personal_bootstrap_clock_v1(uuid)','EXECUTE') THEN
        RAISE EXCEPTION 'parallel personal bootstrap clock unavailable' USING ERRCODE='42501';
    END IF;
    decision_at:=clock_timestamp();
    digest:=sha256(convert_to(jsonb_build_array('parallel-personal-bootstrap-v2',held,decision_at)::text,'UTF8'));
    UPDATE ONLY pg_temp.kaname_parallel_personal_admission m SET phase='clocked',
        decision_at=authority_parallel_personal_clock_v2.decision_at,digest=authority_parallel_personal_clock_v2.digest WHERE m.singleton;
    RETURN NEXT;
END;
$$;

CREATE FUNCTION kaname.authority_parallel_personal_accept_v2(p_ticket uuid,p_mac bytea) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE held jsonb:=kaname._authority_parallel_personal_state_v2(); saved bytea;
BEGIN
    IF pg_trigger_depth()<>0 OR held->>'phase' IS DISTINCT FROM 'clocked' OR (held->>'ticket')::uuid IS DISTINCT FROM p_ticket
       OR NOT has_function_privilege(session_user,'kaname.authority_personal_bootstrap_accept_v1(uuid,bytea)','EXECUTE') THEN
        RAISE EXCEPTION 'parallel personal bootstrap decision differs' USING ERRCODE='42501';
    END IF;
    SELECT digest INTO STRICT saved FROM ONLY pg_temp.kaname_parallel_personal_admission;
    PERFORM kaname._authority_personal_bootstrap_ticket_spend_v1(p_ticket,saved,p_mac);
    UPDATE ONLY pg_temp.kaname_parallel_personal_admission SET phase='authorized' WHERE singleton;
END;
$$;

-- The pinned v1 insert guards still validate the exact account and project.
-- Only their private state reader sees the legacy representation during the
-- fixed owner statement. The persisted proof and its admission stay shared.
CREATE FUNCTION kaname._authority_parallel_registration_legacy_step_v2(p_proof jsonb) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    storage oid:=to_regclass('pg_temp.kaname_parallel_registration');
    call_context text;
    caller_frames text[];
    step text;
BEGIN
    IF storage IS NULL OR pg_trigger_depth()<>1 OR to_regclass('pg_temp.kaname_personal_admission') IS NULL
       OR NOT EXISTS(SELECT FROM pg_class c WHERE c.oid=storage AND c.relnamespace=pg_my_temp_schema()
            AND c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='t'
            AND NOT EXISTS(SELECT FROM aclexplode(c.relacl) a WHERE a.grantee<>c.relowner)) THEN
        RETURN false;
    END IF;
    SELECT r.legacy_step INTO step FROM ONLY pg_temp.kaname_parallel_registration r
    WHERE r.singleton AND r.enrolled AND NOT r.finished AND r.backend=pg_backend_pid()
      AND r.transaction_id=pg_current_xact_id() AND r.nonce=(p_proof->>'nonce')::uuid
      AND r.invoker_oid=session_user::regrole::oid AND r.invoker_oid=(p_proof->>'invoker_oid')::oid;
    IF step IS NULL THEN RETURN false; END IF;
    GET DIAGNOSTICS call_context=PG_CONTEXT;
    SELECT array_agg(m.parts[1] ORDER BY f.ordinal) INTO caller_frames
    FROM regexp_split_to_table(call_context,E'\n') WITH ORDINALITY f(frame,ordinal)
    CROSS JOIN LATERAL regexp_match(f.frame COLLATE "C",
        '^[^"]*[[:space:]](kaname[.][_a-z0-9]+[(][_a-z0-9, ]*[)])([[:space:]]|$)') m(parts)
    WHERE m.parts IS NOT NULL;
    IF caller_frames[3] IS DISTINCT FROM 'kaname._authority_personal_bootstrap_state_v1()' THEN
        RETURN false;
    END IF;
    RETURN CASE step
        WHEN 'account' THEN caller_frames[4]='kaname._authority_personal_bootstrap_account_v1(jsonb)'
            AND caller_frames[5]='kaname._authority_account_create_insert_guard_v1()'
        WHEN 'project' THEN caller_frames[4]='kaname._authority_project_create_gen1_insert_v1()' OR
            (caller_frames[4]='kaname._authority_personal_bootstrap_account_v1(jsonb)'
             AND caller_frames[5]='kaname._authority_project_create_gen1_insert_v1()')
        ELSE false END;
END;
$$;

CREATE FUNCTION kaname._authority_parallel_personal_open_legacy_v2(p_step text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF pg_trigger_depth()<>0 OR to_regclass('pg_temp.kaname_personal_admission') IS NOT NULL THEN
        RAISE EXCEPTION 'parallel personal insert requires a closed legacy context' USING ERRCODE='42501';
    END IF;
    UPDATE ONLY pg_temp.kaname_parallel_registration SET legacy_step=p_step
        WHERE singleton AND enrolled AND NOT finished AND legacy_step IS NULL;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'parallel personal insert has no active step' USING ERRCODE='42501';
    END IF;
    CREATE TEMP TABLE pg_temp.kaname_personal_admission ON COMMIT DROP AS
        SELECT singleton,backend,transaction_id,nonce,ticket,branch,intent,phase,decision_at
        FROM ONLY pg_temp.kaname_parallel_personal_admission WHERE singleton AND phase='authorized';
    PERFORM kaname._authority_parallel_personal_private_temp_v2('pg_temp.kaname_personal_admission'::regclass);
END;
$$;

CREATE FUNCTION kaname._authority_parallel_personal_close_legacy_v2() RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    DROP TABLE pg_temp.kaname_personal_admission;
    UPDATE ONLY pg_temp.kaname_parallel_registration SET legacy_step=NULL WHERE singleton;
END;
$$;

CREATE FUNCTION kaname.authority_parallel_personal_insert_account_v2(
    p_id text,p_name text,p_description text,p_labels jsonb,p_owner text,p_created_at timestamptz
) RETURNS SETOF kaname.accounts
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE held jsonb:=kaname._authority_parallel_personal_state_v2(); i jsonb:=held->'intent';
BEGIN
    IF pg_trigger_depth()<>0 OR held->>'phase' IS DISTINCT FROM 'authorized'
       OR p_id IS DISTINCT FROM i->>'AccountID' OR p_owner IS DISTINCT FROM i->>'UserID'
       OR p_description IS DISTINCT FROM '' OR p_labels IS DISTINCT FROM '{}'::jsonb
       OR NOT coalesce((i->'Names') ? p_name,false) OR NOT coalesce(isfinite(p_created_at),false)
       OR NOT has_table_privilege(session_user,'kaname.accounts','INSERT')
       OR NOT has_table_privilege(session_user,'kaname.accounts','SELECT') THEN
        RAISE EXCEPTION 'parallel personal account differs from its accepted ticket' USING ERRCODE='42501';
    END IF;
    PERFORM kaname._authority_parallel_personal_open_legacy_v2('account');
    RETURN QUERY INSERT INTO kaname.accounts AS a(id,name,description,labels,owner_user_id,created_at)
        VALUES(p_id,p_name,p_description,p_labels,p_owner,p_created_at)
        ON CONFLICT DO NOTHING RETURNING a.*;
    PERFORM kaname._authority_parallel_personal_close_legacy_v2();
END;
$$;

CREATE FUNCTION kaname.authority_parallel_personal_insert_project_v2(
    p_id text,p_account text,p_name text,p_description text,p_labels jsonb,p_created_at timestamptz
) RETURNS SETOF kaname.projects
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE held jsonb:=kaname._authority_parallel_personal_state_v2(); i jsonb:=held->'intent';
BEGIN
    IF pg_trigger_depth()<>0 OR held->>'phase' IS DISTINCT FROM 'authorized'
       OR p_id IS DISTINCT FROM i->>'ProjectID' OR p_account IS DISTINCT FROM i->>'AccountID'
       OR p_name IS DISTINCT FROM 'default' OR p_description IS DISTINCT FROM '' OR p_labels IS DISTINCT FROM '{}'::jsonb
       OR p_created_at IS DISTINCT FROM (held->>'decision_at')::timestamptz
       OR NOT has_table_privilege(session_user,'kaname.projects','INSERT')
       OR NOT has_table_privilege(session_user,'kaname.projects','SELECT') THEN
        RAISE EXCEPTION 'parallel personal project differs from its accepted ticket' USING ERRCODE='42501';
    END IF;
    PERFORM kaname._authority_parallel_personal_open_legacy_v2('project');
    RETURN QUERY INSERT INTO kaname.projects AS p(id,account_id,name,description,labels,created_at)
        VALUES(p_id,p_account,p_name,p_description,p_labels,p_created_at) RETURNING p.*;
    PERFORM kaname._authority_parallel_personal_close_legacy_v2();
END;
$$;

CREATE FUNCTION kaname._authority_parallel_registration_callback_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE key_class integer;
BEGIN
    IF to_regclass('pg_temp.kaname_parallel_registration') IS NULL THEN RETURN NEW; END IF;
    IF TG_OP<>'INSERT' OR TG_TABLE_NAME='resource_reconcile_outbox' THEN
        RAISE EXCEPTION 'parallel registration callback is outside its new identity program' USING ERRCODE='42501';
    END IF;
    key_class:=CASE TG_TABLE_NAME WHEN 'audit_outbox' THEN 1262569298 WHEN 'subject_change_outbox' THEN 1262569301 END;
    IF key_class IS NULL OR NOT pg_try_advisory_xact_lock(key_class,hashtext(NEW.id::text)) THEN
        RAISE EXCEPTION 'parallel registration callback key is busy' USING ERRCODE='P1034';
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION kaname._authority_parallel_registration_tuple_v1(i jsonb,p_subject text,p_relation text,p_object text) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $$
SELECT EXISTS(SELECT FROM (VALUES
    ('user:'||(i->>'UserID'),'owner','account:'||(i->>'AccountID')),
    ('user:'||(i->>'UserID'),'subject','iam_user:'||(i->>'UserID')),
    ('account:'||(i->>'AccountID'),'account','iam_user:'||(i->>'UserID')),
    ('account:'||(i->>'AccountID'),'account','project:'||(i->>'ProjectID')),
    ('account:'||(i->>'AccountID'),'account','iam_access_binding:'||(i->>'OwnerBindingID')),
    ('cluster:cluster_root','cluster','account:'||(i->>'AccountID')),
    ('cluster:cluster_root','cluster','project:'||(i->>'ProjectID')),
    ('user:'||(i->>'UserID'),'admin','project:'||(i->>'ProjectID')),
    ('project:'||(i->>'ProjectID'),'project','iam_access_binding:'||(i->>'ProjectBindingID'))
) expected(s,r,o) WHERE (p_subject,p_relation,p_object)=(s,r,o));
$$;

CREATE FUNCTION kaname._authority_parallel_registration_row_v1(p_table text,p_op text,p_old_xmin xid,r jsonb) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    held jsonb:=kaname._authority_parallel_registration_state_v1();
    i jsonb:=held->'intent';
    uid text:=i->>'UserID';
    aid text:=i->>'AccountID';
    pid text:=i->>'ProjectID';
    own text:=i->>'OwnerBindingID';
    adm text:=i->>'ProjectBindingID';
    valid boolean:=false;
BEGIN
    IF held IS NULL OR jsonb_typeof(i) IS DISTINCT FROM 'object' OR held->'finished' IS DISTINCT FROM 'false'::jsonb
       OR (held->'enrolled'='true'::jsonb AND kaname._authority_parallel_personal_state_v2()->>'phase' IS DISTINCT FROM 'authorized')
       OR (p_op<>'INSERT' AND NOT coalesce(p_table='relation_fact' AND p_op='UPDATE'
           AND p_old_xmin=mod(pg_current_xact_id()::text::numeric,4294967296)::text::xid,false)) THEN
        RAISE EXCEPTION 'parallel registration write outside its authorized insert program' USING ERRCODE='42501';
    END IF;
    CASE p_table
    WHEN 'users' THEN
        valid:=(r->>'id',r->>'account_id',r->>'email',r->>'external_id',r->>'invite_status')
            =(uid,aid,i->>'Email',i->>'ExternalID','ACTIVE')
            AND r->'labels'='{}'::jsonb AND r->'access_labels'='{}'::jsonb
            AND r->>'invited_by' IS NULL AND r->>'invite_expires_at' IS NULL AND r->>'email_verified_at' IS NULL;
    WHEN 'accounts' THEN
        valid:=(r->>'id',r->>'owner_user_id',r->>'description')=(aid,uid,'') AND (i->'Names') ? (r->>'name')
            AND r->'labels'='{}'::jsonb AND r->'access_labels'='{}'::jsonb;
    WHEN 'projects' THEN
        valid:=(r->>'id',r->>'account_id',r->>'name',r->>'description')=(pid,aid,'default','')
            AND r->'labels'='{}'::jsonb AND r->'access_labels'='{}'::jsonb;
    WHEN 'memberships' THEN
        valid:=(r->>'user_id',r->>'account_id',r->>'state')=(uid,aid,'ACTIVE') AND r->>'invited_by' IS NULL;
    WHEN 'access_bindings' THEN
        valid:=(r->>'subject_type',r->>'subject_id',r->>'status',r->>'target_digest')=('user',uid,'ACTIVE','all')
            AND r->'target'='{"allInScope":true}'::jsonb AND r->'labels'='{}'::jsonb
            AND r->>'expires_at' IS NULL AND r->>'revoked_at' IS NULL AND r->>'delegation_id' IS NULL
            AND ((r->>'id',r->>'role_id',r->>'resource_type',r->>'resource_id',r->>'scope',r->>'granted_by_user_id',r->>'deletion_protection')
                =(own,'rol72122ce96bfec66e2','account',aid,'2','system','true')
             OR (r->>'id',r->>'role_id',r->>'resource_type',r->>'resource_id',r->>'scope',r->>'granted_by_user_id',r->>'deletion_protection')
                =(adm,'rol21232f297a57a5a74','project',pid,'3','','false'));
    WHEN 'access_binding_subjects' THEN
        valid:=(r->>'subject_type',r->>'subject_id',r->>'ordinal')=('user',uid,'0')
            AND ((r->>'binding_id',r->>'resource_type',r->>'resource_id')=(own,'account',aid)
                OR (r->>'binding_id',r->>'resource_type',r->>'resource_id')=(adm,'project',pid));
    WHEN 'access_binding_emitted_tuples' THEN
        valid:=(r->>'source',r->>'member_object_type',r->>'member_object_id')=('binding','','')
            AND ((r->>'binding_id'=own AND (r->>'fga_user',r->>'relation',r->>'object')
                    IN (('user:'||uid,'owner','account:'||aid),('account:'||aid,'account','iam_access_binding:'||own)))
              OR (r->>'binding_id'=adm AND (r->>'fga_user',r->>'relation',r->>'object')
                    IN (('user:'||uid,'admin','project:'||pid),('project:'||pid,'project','iam_access_binding:'||adm))));
    WHEN 'fga_outbox' THEN
        valid:=r->>'event_type'='fga.tuple.write' AND r->'payload'=jsonb_build_object(
            'user',r#>>'{payload,user}','relation',r#>>'{payload,relation}','object',r#>>'{payload,object}')
            AND kaname._authority_parallel_registration_tuple_v1(i,r#>>'{payload,user}',r#>>'{payload,relation}',r#>>'{payload,object}');
    WHEN 'relation_fact' THEN
        valid:=r->>'condition_name'='' AND r->'condition_params'='{}'::jsonb
            AND kaname._authority_parallel_registration_tuple_v1(i,r->>'subject',r->>'relation',(r->>'object_type')||':'||(r->>'object_id'));
    WHEN 'human_sessions' THEN
        valid:=r->>'user_id'=uid;
    WHEN 'email_verification_codes' THEN
        valid:=(r->>'user_id',r->>'email')=(uid,i->>'Email');
    ELSE
        valid:=false;
    END CASE;
    IF valid IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'parallel registration write differs from its % program',p_table USING ERRCODE='42501';
    END IF;
END;
$$;

CREATE FUNCTION kaname._authority_parallel_registration_session_row_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE row_identity jsonb;
BEGIN
    IF to_regclass('pg_temp.kaname_parallel_registration') IS NOT NULL THEN
        IF TG_OP='INSERT' THEN
            CASE TG_TABLE_NAME
            WHEN 'human_sessions' THEN row_identity:=jsonb_build_object('user_id',NEW.user_id);
            WHEN 'email_verification_codes' THEN row_identity:=jsonb_build_object('user_id',NEW.user_id,'email',NEW.email);
            END CASE;
        END IF;
        PERFORM kaname._authority_parallel_registration_row_v1(TG_TABLE_NAME,TG_OP,NULL,row_identity);
    END IF;
    IF TG_OP='DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION kaname._authority_parallel_registration_epoch_v1() RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF to_regclass('pg_temp.kaname_parallel_registration') IS NULL THEN RETURN false; END IF;
    IF kaname._authority_parallel_registration_state_v1()->'finished' IS DISTINCT FROM 'false'::jsonb THEN
        RAISE EXCEPTION 'registration epoch write after completion' USING ERRCODE='42501';
    END IF;
    UPDATE ONLY pg_temp.kaname_parallel_registration SET binding_root_bumps=binding_root_bumps+1 WHERE singleton;
    RETURN true;
END;
$$;

CREATE FUNCTION kaname.authority_parallel_registration_seal_v1() RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    held jsonb:=kaname._authority_parallel_registration_state_v1();
    i jsonb:=held->'intent';
BEGIN
    IF pg_trigger_depth()<>0 OR held IS NULL OR jsonb_typeof(i) IS DISTINCT FROM 'object'
       OR held->'finished' IS DISTINCT FROM 'false'::jsonb OR (held->>'binding_root_bumps')::integer<1 THEN
        RAISE EXCEPTION 'parallel registration is missing its completed source program' USING ERRCODE='42501';
    END IF;
    IF held->'enrolled'='true'::jsonb THEN
        -- The personal ticket's deferred check validates the completed graph.
        IF kaname._authority_parallel_personal_state_v2()->>'phase' IS DISTINCT FROM 'authorized' THEN
            RAISE EXCEPTION 'parallel registration has no accepted personal ticket' USING ERRCODE='42501';
        END IF;
    ELSE
        PERFORM kaname._authority_personal_bootstrap_complete_v1(i);
    END IF;
    UPDATE ONLY pg_temp.kaname_parallel_registration SET finished=true WHERE singleton;
END;
$$;

CREATE FUNCTION kaname._authority_parallel_registration_finish_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF TG_RELID IS DISTINCT FROM to_regclass('pg_temp.kaname_parallel_registration') OR TG_WHEN<>'AFTER'
       OR TG_LEVEL<>'ROW' OR TG_OP<>'INSERT'
       OR kaname._authority_parallel_registration_state_v1()->'finished' IS DISTINCT FROM 'true'::jsonb THEN
        RAISE EXCEPTION 'parallel registration did not seal its body' USING ERRCODE='42501';
    END IF;
    RETURN NULL;
END;
$$;

CREATE FUNCTION kaname._authority_parallel_registration_epoch_flush_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF TG_RELID IS DISTINCT FROM to_regclass('pg_temp.kaname_parallel_registration') OR TG_WHEN<>'AFTER'
       OR TG_LEVEL<>'ROW' OR TG_OP<>'UPDATE' OR NEW.binding_root_bumps<1
       OR kaname._authority_parallel_registration_state_v1()->'finished' IS DISTINCT FROM 'true'::jsonb THEN
        RAISE EXCEPTION 'parallel registration epoch requires a sealed transaction' USING ERRCODE='42501';
    END IF;
    -- The seal is the final SQL operation before COMMIT. Deferred ticket,
    -- quota, and carrier work precede the mandatory root revision update.
    UPDATE ONLY kaname.authority_binding_epoch SET revision=revision+NEW.binding_root_bumps WHERE scope='';
    IF NOT FOUND THEN RAISE EXCEPTION 'binding root epoch is missing' USING ERRCODE='40001'; END IF;
    RETURN NULL;
END;
$$;

-- +goose StatementEnd

-- +goose StatementBegin
DO $install_triggers$
DECLARE n text;
BEGIN
    FOREACH n IN ARRAY kaname._authority_parallel_registration_point_sources_v1() LOOP
        EXECUTE format('CREATE TRIGGER zzz_parallel_registration_point BEFORE INSERT OR UPDATE OR DELETE '
            'ON kaname.%I FOR EACH ROW EXECUTE FUNCTION kaname._authority_parallel_registration_point_guard_v1()',n);
        EXECUTE format('CREATE TRIGGER zzz_parallel_registration_truncate BEFORE TRUNCATE '
            'ON kaname.%I FOR EACH STATEMENT EXECUTE FUNCTION kaname._authority_parallel_registration_point_guard_v1()',n);
    END LOOP;
    FOREACH n IN ARRAY ARRAY['human_sessions','email_verification_codes'] LOOP
        EXECUTE format('CREATE TRIGGER zzz_parallel_registration_session BEFORE INSERT OR UPDATE OR DELETE '
            'ON kaname.%I FOR EACH ROW EXECUTE FUNCTION kaname._authority_parallel_registration_session_row_v1()',n);
    END LOOP;
    FOREACH n IN ARRAY ARRAY['audit_outbox','subject_change_outbox','resource_reconcile_outbox'] LOOP
        EXECUTE format('CREATE TRIGGER aaa_parallel_registration_callback BEFORE INSERT OR UPDATE ON kaname.%I
            FOR EACH ROW EXECUTE FUNCTION kaname._authority_parallel_registration_callback_v1()',n);
    END LOOP;
END;
$install_triggers$;
-- +goose StatementEnd


-- Remove default grants on the private helpers. Entry is still
-- restricted to a LOGIN with the original contract-specific runtime grants.
-- +goose StatementBegin
DO $registration_acl$
DECLARE g record;
BEGIN
    FOR g IN SELECT a.grantee,r.rolname,p.oid::regprocedure AS fn
         FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
         CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
         LEFT JOIN pg_roles r ON r.oid=a.grantee
         WHERE n.nspname='kaname' AND p.proname~'^_?authority_parallel_(registration|personal)_' AND a.grantee<>p.proowner
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',g.fn,
            CASE WHEN g.grantee=0 THEN 'PUBLIC' ELSE quote_ident(g.rolname) END);
    END LOOP;

END;
$registration_acl$;
GRANT EXECUTE ON FUNCTION kaname.authority_parallel_registration_enter_v1(text,text,text,text,text,text,integer),
    kaname.authority_parallel_registration_bind_v1(jsonb),
    kaname.authority_parallel_registration_frontier_ready_v1(text[]),
    kaname.authority_parallel_registration_seal_v1(),
    kaname.authority_parallel_personal_prepare_v2(uuid,text,jsonb,text),
    kaname.authority_parallel_personal_clock_v2(uuid),
    kaname.authority_parallel_personal_accept_v2(uuid,bytea),
    kaname.authority_parallel_personal_insert_account_v2(text,text,text,jsonb,text,timestamptz),
    kaname.authority_parallel_personal_insert_project_v2(text,text,text,text,jsonb,timestamptz) TO PUBLIC;
-- +goose StatementEnd

-- Attach the exact fresh row guard and commit-time
-- invalidation to the attested implementations. Parent digests change only
-- where a verifier pins one of those specific dependencies.
-- +goose StatementBegin
DO $parallel_registration_attestation$
DECLARE
    item record;
    edit jsonb;
    fn regprocedure;
    source text;
    replacement text;
    definition text;
    delimiter text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'parallel registration requires the attested predecessor closure' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        (1, 'authority_binding_epoch_changed()',
         '87333063eb120126db65aea1a7a88dd51532e363e7162ec84e32e4a525f3b6f8',
         'b42bb4ce0973ff35afd604b4e84c574bc5974f869876f9d285de2dc360ad1d29',
         $edits$[[" IF ''=ANY(keys) THEN\n  UPDATE kaname.authority_binding_epoch SET revision=revision+1 WHERE scope='';\n ELSE\n  PERFORM scope FROM kaname.authority_binding_epoch WHERE scope='' FOR KEY SHARE;"," IF ''=ANY(keys) THEN\n  IF NOT kaname._authority_parallel_registration_epoch_v1() THEN\n   UPDATE kaname.authority_binding_epoch SET revision=revision+1 WHERE scope='';\n  END IF;\n ELSE\n  PERFORM scope FROM kaname.authority_binding_epoch WHERE scope='' FOR KEY SHARE;"]]$edits$::jsonb),
        (2, 'authority_protocol_attestation()',
         '130a504f7da2b6780cd4e91a2c7103f9fabe765541f0f2611f900ce679ddd502',
         '1ee855ce4f4484bb5b23917c4aceabdc6ecb7ee15392268ce7ef12a19bcb7dfa',
         $edits$[[" RETURN proof||jsonb_build_object('consumer_abi',2"," IF proof->>'mode'='registration' AND pg_trigger_depth()=1\n    AND kaname._authority_parallel_registration_legacy_step_v2(proof) THEN\n  proof:=proof||jsonb_build_object('mode','global','registration_view',true);\n END IF;\n RETURN proof||jsonb_build_object('consumer_abi',2"]]$edits$::jsonb),
        (3, 'authority_protocol_row_guard()',
         'ba84402024dd09c92d92183ebcdad94d60cff44406505211b02a2e8507e75291',
         'f572fd2ed6dbf125eb5b8f29d3496fe43a3dfd3a563fee767361f84c55d16022',
         $edits$[[" IF proof IS NOT NULL AND proof->>'mode'<>'global' THEN"," IF proof->>'mode'='registration' OR proof->'registration_view'='true'::jsonb THEN\n  PERFORM kaname._authority_parallel_registration_row_v1(TG_TABLE_NAME,TG_OP,\n      CASE WHEN TG_OP='UPDATE' THEN OLD.xmin ELSE NULL END,\n      CASE WHEN TG_OP='DELETE' THEN NULL ELSE to_jsonb(NEW) END);\n  RETURN NEW;\n END IF;\n IF proof IS NOT NULL AND proof->>'mode'<>'global' THEN"]]$edits$::jsonb),
        (4, '_authority_crud_storage_v3()',
         '797709c13c01aee6abf8e83adb776b3f3cbe218c713f43d26dde74fd39c0cb33',
         '7938b8345afe345d925c45a51a04d94107e73befb9ef748902d3600226fc2c04',
         $edits$[["87333063eb120126db65aea1a7a88dd51532e363e7162ec84e32e4a525f3b6f8","b42bb4ce0973ff35afd604b4e84c574bc5974f869876f9d285de2dc360ad1d29"]]$edits$::jsonb),
        (5, '_authority_full_contract_storage_v3()',
         '16fbfe6c7177b58f4b857c6e3501030d84f71765459f0c54351ead04f6e2f33c',
         '1292cf50407137532030c5e266405766707aa3805596e51997fa9f93bf760824',
         $edits$[["130a504f7da2b6780cd4e91a2c7103f9fabe765541f0f2611f900ce679ddd502","1ee855ce4f4484bb5b23917c4aceabdc6ecb7ee15392268ce7ef12a19bcb7dfa"],["ba84402024dd09c92d92183ebcdad94d60cff44406505211b02a2e8507e75291","f572fd2ed6dbf125eb5b8f29d3496fe43a3dfd3a563fee767361f84c55d16022"],["797709c13c01aee6abf8e83adb776b3f3cbe218c713f43d26dde74fd39c0cb33","7938b8345afe345d925c45a51a04d94107e73befb9ef748902d3600226fc2c04"]]$edits$::jsonb),
        (6, '_authority_metadata_user_exports_v1(oid,boolean)',
         '801d2e4c29a97e97d93abd90f27ad7ea96f5fd86edd77d2e3c30a419afafe00b',
         'c0727d78cc2c3335d83af1ecb97b5f68b526154bf211991d90ac101a767b899d',
         $edits$[["16fbfe6c7177b58f4b857c6e3501030d84f71765459f0c54351ead04f6e2f33c","1292cf50407137532030c5e266405766707aa3805596e51997fa9f93bf760824"]]$edits$::jsonb),
        (7, 'authority_metadata_service_account_access_label_ready_v1()',
         '48adc7ce1ba13e1678f4239e2a4d1cfb3e9989bcd0a67b2b6808f2235759689f',
         '9db4cc86024ad56b47eec9ec8e76ae9519e161b1b2f2261545b7414db58dd8d6',
         $edits$[["ba84402024dd09c92d92183ebcdad94d60cff44406505211b02a2e8507e75291","f572fd2ed6dbf125eb5b8f29d3496fe43a3dfd3a563fee767361f84c55d16022"],["797709c13c01aee6abf8e83adb776b3f3cbe218c713f43d26dde74fd39c0cb33","7938b8345afe345d925c45a51a04d94107e73befb9ef748902d3600226fc2c04"],["16fbfe6c7177b58f4b857c6e3501030d84f71765459f0c54351ead04f6e2f33c","1292cf50407137532030c5e266405766707aa3805596e51997fa9f93bf760824"]]$edits$::jsonb),
        (8, 'authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '6ca299112fe34fb6a9f482de35b51555002aa359e10fd9a536aa7acae04ba8de',
         '03f4ba68c7bf20ac541b9f96bf169a4dddd992453876185da144a9185dc458f9',
         $edits$[["801d2e4c29a97e97d93abd90f27ad7ea96f5fd86edd77d2e3c30a419afafe00b","c0727d78cc2c3335d83af1ecb97b5f68b526154bf211991d90ac101a767b899d"]]$edits$::jsonb)
    ) AS changes(position,signature,previous_digest,next_digest,edits) ORDER BY position
    LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT source,definition
            FROM pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(source,'UTF8')),'hex') IS DISTINCT FROM item.previous_digest THEN
            RAISE EXCEPTION 'parallel registration dependency changed: %',fn USING ERRCODE='55000';
        END IF;
        replacement:=source;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF length(edit->>0)=0 OR strpos(replacement,edit->>0)=0 THEN
                RAISE EXCEPTION 'parallel registration dependency edit is missing: %',fn USING ERRCODE='55000';
            END IF;
            replacement:=replace(replacement,edit->>0,edit->>1);
        END LOOP;
        delimiter:=substring(left(definition,strpos(definition,source)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF delimiter IS NULL OR strpos(definition,delimiter||source||delimiter)=0
           OR encode(sha256(convert_to(replacement,'UTF8')),'hex') IS DISTINCT FROM item.next_digest THEN
            RAISE EXCEPTION 'parallel registration replacement changed: %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,delimiter||source||delimiter,quote_literal(replacement));
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'parallel registration requires the attested resulting closure' USING ERRCODE='55000';
    END IF;
END;
$parallel_registration_attestation$;
-- +goose StatementEnd


-- +goose Down
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
DO $parallel_registration_attestation$
DECLARE
    item record;
    edit jsonb;
    fn regprocedure;
    source text;
    replacement text;
    definition text;
    delimiter text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'parallel registration requires the attested predecessor closure' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        (1, 'authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '03f4ba68c7bf20ac541b9f96bf169a4dddd992453876185da144a9185dc458f9',
         '6ca299112fe34fb6a9f482de35b51555002aa359e10fd9a536aa7acae04ba8de',
         $edits$[["c0727d78cc2c3335d83af1ecb97b5f68b526154bf211991d90ac101a767b899d","801d2e4c29a97e97d93abd90f27ad7ea96f5fd86edd77d2e3c30a419afafe00b"]]$edits$::jsonb),
        (2, 'authority_metadata_service_account_access_label_ready_v1()',
         '9db4cc86024ad56b47eec9ec8e76ae9519e161b1b2f2261545b7414db58dd8d6',
         '48adc7ce1ba13e1678f4239e2a4d1cfb3e9989bcd0a67b2b6808f2235759689f',
         $edits$[["1292cf50407137532030c5e266405766707aa3805596e51997fa9f93bf760824","16fbfe6c7177b58f4b857c6e3501030d84f71765459f0c54351ead04f6e2f33c"],["7938b8345afe345d925c45a51a04d94107e73befb9ef748902d3600226fc2c04","797709c13c01aee6abf8e83adb776b3f3cbe218c713f43d26dde74fd39c0cb33"],["f572fd2ed6dbf125eb5b8f29d3496fe43a3dfd3a563fee767361f84c55d16022","ba84402024dd09c92d92183ebcdad94d60cff44406505211b02a2e8507e75291"]]$edits$::jsonb),
        (3, '_authority_metadata_user_exports_v1(oid,boolean)',
         'c0727d78cc2c3335d83af1ecb97b5f68b526154bf211991d90ac101a767b899d',
         '801d2e4c29a97e97d93abd90f27ad7ea96f5fd86edd77d2e3c30a419afafe00b',
         $edits$[["1292cf50407137532030c5e266405766707aa3805596e51997fa9f93bf760824","16fbfe6c7177b58f4b857c6e3501030d84f71765459f0c54351ead04f6e2f33c"]]$edits$::jsonb),
        (4, '_authority_full_contract_storage_v3()',
         '1292cf50407137532030c5e266405766707aa3805596e51997fa9f93bf760824',
         '16fbfe6c7177b58f4b857c6e3501030d84f71765459f0c54351ead04f6e2f33c',
         $edits$[["7938b8345afe345d925c45a51a04d94107e73befb9ef748902d3600226fc2c04","797709c13c01aee6abf8e83adb776b3f3cbe218c713f43d26dde74fd39c0cb33"],["f572fd2ed6dbf125eb5b8f29d3496fe43a3dfd3a563fee767361f84c55d16022","ba84402024dd09c92d92183ebcdad94d60cff44406505211b02a2e8507e75291"],["1ee855ce4f4484bb5b23917c4aceabdc6ecb7ee15392268ce7ef12a19bcb7dfa","130a504f7da2b6780cd4e91a2c7103f9fabe765541f0f2611f900ce679ddd502"]]$edits$::jsonb),
        (5, '_authority_crud_storage_v3()',
         '7938b8345afe345d925c45a51a04d94107e73befb9ef748902d3600226fc2c04',
         '797709c13c01aee6abf8e83adb776b3f3cbe218c713f43d26dde74fd39c0cb33',
         $edits$[["b42bb4ce0973ff35afd604b4e84c574bc5974f869876f9d285de2dc360ad1d29","87333063eb120126db65aea1a7a88dd51532e363e7162ec84e32e4a525f3b6f8"]]$edits$::jsonb),
        (6, 'authority_protocol_row_guard()',
         'f572fd2ed6dbf125eb5b8f29d3496fe43a3dfd3a563fee767361f84c55d16022',
         'ba84402024dd09c92d92183ebcdad94d60cff44406505211b02a2e8507e75291',
         $edits$[[" IF proof->>'mode'='registration' OR proof->'registration_view'='true'::jsonb THEN\n  PERFORM kaname._authority_parallel_registration_row_v1(TG_TABLE_NAME,TG_OP,\n      CASE WHEN TG_OP='UPDATE' THEN OLD.xmin ELSE NULL END,\n      CASE WHEN TG_OP='DELETE' THEN NULL ELSE to_jsonb(NEW) END);\n  RETURN NEW;\n END IF;\n IF proof IS NOT NULL AND proof->>'mode'<>'global' THEN"," IF proof IS NOT NULL AND proof->>'mode'<>'global' THEN"]]$edits$::jsonb),
        (7, 'authority_protocol_attestation()',
         '1ee855ce4f4484bb5b23917c4aceabdc6ecb7ee15392268ce7ef12a19bcb7dfa',
         '130a504f7da2b6780cd4e91a2c7103f9fabe765541f0f2611f900ce679ddd502',
         $edits$[[" IF proof->>'mode'='registration' AND pg_trigger_depth()=1\n    AND kaname._authority_parallel_registration_legacy_step_v2(proof) THEN\n  proof:=proof||jsonb_build_object('mode','global','registration_view',true);\n END IF;\n RETURN proof||jsonb_build_object('consumer_abi',2"," RETURN proof||jsonb_build_object('consumer_abi',2"]]$edits$::jsonb),
        (8, 'authority_binding_epoch_changed()',
         'b42bb4ce0973ff35afd604b4e84c574bc5974f869876f9d285de2dc360ad1d29',
         '87333063eb120126db65aea1a7a88dd51532e363e7162ec84e32e4a525f3b6f8',
         $edits$[[" IF ''=ANY(keys) THEN\n  IF NOT kaname._authority_parallel_registration_epoch_v1() THEN\n   UPDATE kaname.authority_binding_epoch SET revision=revision+1 WHERE scope='';\n  END IF;\n ELSE\n  PERFORM scope FROM kaname.authority_binding_epoch WHERE scope='' FOR KEY SHARE;"," IF ''=ANY(keys) THEN\n  UPDATE kaname.authority_binding_epoch SET revision=revision+1 WHERE scope='';\n ELSE\n  PERFORM scope FROM kaname.authority_binding_epoch WHERE scope='' FOR KEY SHARE;"]]$edits$::jsonb)
    ) AS changes(position,signature,previous_digest,next_digest,edits) ORDER BY position
    LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT source,definition
            FROM pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(source,'UTF8')),'hex') IS DISTINCT FROM item.previous_digest THEN
            RAISE EXCEPTION 'parallel registration dependency changed: %',fn USING ERRCODE='55000';
        END IF;
        replacement:=source;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF length(edit->>0)=0 OR strpos(replacement,edit->>0)=0 THEN
                RAISE EXCEPTION 'parallel registration dependency edit is missing: %',fn USING ERRCODE='55000';
            END IF;
            replacement:=replace(replacement,edit->>0,edit->>1);
        END LOOP;
        delimiter:=substring(left(definition,strpos(definition,source)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF delimiter IS NULL OR strpos(definition,delimiter||source||delimiter)=0
           OR encode(sha256(convert_to(replacement,'UTF8')),'hex') IS DISTINCT FROM item.next_digest THEN
            RAISE EXCEPTION 'parallel registration replacement changed: %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,delimiter||source||delimiter,quote_literal(replacement));
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'parallel registration requires the attested resulting closure' USING ERRCODE='55000';
    END IF;
END;
$parallel_registration_attestation$;
-- +goose StatementEnd


-- +goose StatementBegin
DO $remove_triggers$
DECLARE n text;
BEGIN
    FOREACH n IN ARRAY kaname._authority_parallel_registration_point_sources_v1() LOOP
        EXECUTE format('DROP TRIGGER zzz_parallel_registration_truncate ON kaname.%I',n);
        EXECUTE format('DROP TRIGGER zzz_parallel_registration_point ON kaname.%I',n);
    END LOOP;
    FOREACH n IN ARRAY ARRAY['human_sessions','email_verification_codes'] LOOP
        EXECUTE format('DROP TRIGGER zzz_parallel_registration_session ON kaname.%I',n);
    END LOOP;
    FOREACH n IN ARRAY ARRAY['audit_outbox','subject_change_outbox','resource_reconcile_outbox'] LOOP
        EXECUTE format('DROP TRIGGER aaa_parallel_registration_callback ON kaname.%I',n);
    END LOOP;
END;
$remove_triggers$;
-- +goose StatementEnd

DROP FUNCTION kaname._authority_parallel_registration_epoch_flush_v1();
DROP FUNCTION kaname._authority_parallel_registration_finish_v1();
DROP FUNCTION kaname.authority_parallel_registration_seal_v1();
DROP FUNCTION kaname._authority_parallel_registration_epoch_v1();
DROP FUNCTION kaname._authority_parallel_registration_session_row_v1();
DROP FUNCTION kaname._authority_parallel_registration_row_v1(text,text,xid,jsonb);
DROP FUNCTION kaname._authority_parallel_registration_tuple_v1(jsonb,text,text,text);
DROP FUNCTION kaname._authority_parallel_registration_callback_v1();
DROP FUNCTION kaname.authority_parallel_personal_insert_project_v2(text,text,text,text,jsonb,timestamptz);
DROP FUNCTION kaname.authority_parallel_personal_insert_account_v2(text,text,text,jsonb,text,timestamptz);
DROP FUNCTION kaname._authority_parallel_personal_close_legacy_v2();
DROP FUNCTION kaname._authority_parallel_personal_open_legacy_v2(text);
DROP FUNCTION kaname._authority_parallel_registration_legacy_step_v2(jsonb);
DROP FUNCTION kaname.authority_parallel_personal_accept_v2(uuid,bytea);
DROP FUNCTION kaname.authority_parallel_personal_clock_v2(uuid);
DROP FUNCTION kaname.authority_parallel_personal_prepare_v2(uuid,text,jsonb,text);
DROP FUNCTION kaname._authority_parallel_personal_private_temp_v2(regclass);
DROP FUNCTION kaname._authority_parallel_personal_deferred_v2();
DROP FUNCTION kaname._authority_parallel_personal_state_v2();
DROP FUNCTION kaname.authority_parallel_registration_bind_v1(jsonb);
DROP FUNCTION kaname._authority_parallel_registration_bind_v1(jsonb,boolean);
DROP FUNCTION kaname.authority_parallel_registration_frontier_ready_v1(text[]);
DROP FUNCTION kaname.authority_parallel_registration_enter_v1(text,text,text,text,text,text,integer);
DROP FUNCTION kaname._authority_parallel_registration_state_v1();
DROP FUNCTION kaname._authority_parallel_registration_shape_v1();
DROP FUNCTION kaname._authority_parallel_registration_source_mode_v1(text);
DROP FUNCTION kaname._authority_parallel_registration_shared_sources_v1();
DROP FUNCTION kaname._authority_parallel_registration_read_sources_v1();
DROP FUNCTION kaname._authority_parallel_registration_consumer_v1(text,text[],jsonb,text,text,text,text,text,text,jsonb,integer);
DROP FUNCTION kaname._authority_parallel_registration_protocol_v1(text,text[],jsonb,text,text,text,text,integer,text,integer);
DROP FUNCTION kaname._authority_parallel_registration_global_sources_v1();
DROP FUNCTION kaname._authority_parallel_registration_point_guard_v1();
DROP FUNCTION kaname._authority_parallel_registration_points_v1(text,jsonb);
DROP FUNCTION kaname._authority_parallel_registration_point_sources_v1();
DROP FUNCTION kaname._authority_parallel_registration_fact_coordinate_v1(text,boolean);
DROP FUNCTION kaname._authority_parallel_registration_coordinate_v1(text,text);
