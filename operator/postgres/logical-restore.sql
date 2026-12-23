-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
--
-- Run via psql -X as the migration owner on a quiescent Gen1 installation.
-- mode=export writes the identity document to stdout. mode=rebind consumes
-- it from KANAME_RESTORE_IDENTITY on the isolated target, before startup.
-- See ../README.md. Never run rebind as part of normal Pod initialization.
\set ON_ERROR_STOP on
\set QUIET on
\pset format unaligned
\pset tuples_only on
SELECT :'mode' = 'rebind' AS rebind \gset
\if :rebind
    \getenv identity KANAME_RESTORE_IDENTITY
    BEGIN ISOLATION LEVEL READ COMMITTED;
\else
    \set identity null
    BEGIN ISOLATION LEVEL REPEATABLE READ;
\endif
SET LOCAL search_path = pg_catalog, pg_temp;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

DO $owner$
BEGIN
    IF session_user <> current_user OR current_setting('role') <> 'none'
       OR current_setting('session_replication_role') <> 'origin' OR pg_is_in_recovery()
       OR NOT EXISTS (
           SELECT FROM pg_roles r JOIN pg_database d ON d.datdba = r.oid
           WHERE r.rolname = session_user AND d.datname = current_database()
             AND r.rolcanlogin AND NOT (r.rolsuper OR r.rolcreatedb OR r.rolcreaterole
                                       OR r.rolreplication OR r.rolbypassrls)
             AND r.oid = (SELECT nspowner FROM pg_namespace WHERE nspname = 'kaname')
             AND r.oid = (SELECT relowner FROM pg_class WHERE oid = 'kaname.authority_writer_protocol'::regclass)
       ) THEN
        RAISE EXCEPTION 'Connect directly as the Kaname migration owner on the writer' USING ERRCODE = '42501';
    END IF;
END
$owner$;

\if :rebind
    -- The drain must precede DDL, XID allocation and all other write locks.
    SELECT kaname.authority_protocol_drain() AS drained \gset
    LOCK TABLE kaname.authority_role_actor_login, kaname.authority_sa_key_bootstrap_pin,
        kaname.authority_account_create_executor, kaname.authority_project_create_executor,
        kaname.authority_group_create_executor, kaname.authority_sa_create_executor,
        kaname.authority_producer_acl_restore_v2, kaname_history.operators,
        kaname.authority_personal_bootstrap_ticket, kaname.authority_invite_service_origin_ticket
        IN ACCESS EXCLUSIVE MODE;
\endif

CREATE TEMP TABLE restore_request ON COMMIT DROP AS
SELECT :'mode'::text AS mode, :'identity'::jsonb AS identity;

-- The archive preserves numeric columns verbatim. Compare the archived
-- enrollment with the source BEFORE looking up any target role by name.
-- PostgreSQL serializes aclitem[] by role name, so keep its restored values.
CREATE TEMP VIEW archived_identity AS
SELECT jsonb_build_object(
    'format', 'kaname-gen1/1',
    'owner', current_user,
    'runtime', p.runtime_name, 'runtimeOID', p.runtime_oid::bigint,
    'writer', p.role_name, 'writerOID', p.role_oid::bigint,
    'bootstrapVerifier', (SELECT pem_sha256 FROM ONLY kaname.authority_sa_key_bootstrap_pin WHERE singleton),
    'seed', (SELECT jsonb_agg(approval_id ORDER BY approval_id)
             FROM ONLY kaname.authority_module_seed_approval
             WHERE module = 'iam' AND selection = 'image-own' AND writer_contract = 1),
    'group', EXISTS (SELECT FROM ONLY kaname.authority_group_create_executor),
    'project', EXISTS (SELECT FROM ONLY kaname.authority_project_create_executor),
    'history', (SELECT jsonb_agg(jsonb_build_array(login_name, login_oid::bigint, account_generation)
                                ORDER BY login_name COLLATE "C") FROM ONLY kaname_history.operators),
    'rollback', (SELECT jsonb_agg(jsonb_build_array(object_kind, object_name, object_oid::bigint,
                                                  object_owner::bigint, saved_acl::text, saved_runtime_oids)
                                  ORDER BY object_kind COLLATE "C", object_name COLLATE "C")
                 FROM ONLY kaname.authority_producer_acl_restore_v2)
) AS identity
FROM ONLY kaname.authority_role_actor_login p WHERE p.singleton;

-- Resolve only the exact Kaname objects of the historical ACL snapshot.
-- Its function names may have been saved with or without the schema prefix.
CREATE TEMP VIEW rollback_objects AS
SELECT 'table'::text AS kind, 'kaname.' || c.relname AS object_name, c.oid AS live_oid
FROM pg_class c
WHERE c.relnamespace = 'kaname'::regnamespace AND c.relowner = current_user::regrole
  AND c.relkind = 'r' AND c.relname IN (
      'authority_bundle_handoff', 'authority_semantic_identity', 'authority_binding_epoch',
      'authority_writer_protocol', 'authority_policy_epoch', 'authority_policy_carrier_pending',
      'authority_producer_population_latch')
UNION ALL
SELECT 'function', p.proname || '()', p.oid
FROM pg_proc p
WHERE p.pronamespace = 'kaname'::regnamespace AND p.proowner = current_user::regrole
  AND p.prokind = 'f' AND p.pronargs = 0 AND p.prorettype = 'trigger'::regtype
  AND p.proname IN ('authority_protocol_row_guard', 'authority_protocol_statement_guard',
                    'authority_binding_epoch_changed', 'authority_policy_changed', 'authority_policy_carrier_flush');

DO $restore$
DECLARE
    request record;
    observed jsonb;
    pair kaname.authority_role_actor_login%ROWTYPE;
    project kaname.authority_project_create_executor%ROWTYPE;
    previous_owner oid;
    runtime_id oid;
    writer_id oid;
    has_project boolean;
BEGIN
    SELECT * INTO STRICT request FROM pg_temp.restore_request;
    SELECT identity INTO STRICT observed FROM pg_temp.archived_identity;
    IF request.mode NOT IN ('export', 'rebind') OR observed->>'seed' IS NULL THEN
        RAISE EXCEPTION 'Specify export or rebind on an initialized Kaname Gen1 database';
    END IF;
    IF request.mode = 'rebind' AND request.identity IS DISTINCT FROM observed THEN
        RAISE EXCEPTION 'Source identity does not match this archive' USING ERRCODE = '55000';
    END IF;
    IF request.mode = 'rebind' AND EXISTS (
        SELECT FROM pg_stat_activity WHERE datname = current_database()
          AND pid <> pg_backend_pid() AND usename IS NOT NULL
    ) THEN
        RAISE EXCEPTION 'Disconnect other clients before rebinding Kaname roles' USING ERRCODE = '55000';
    END IF;
    IF NOT EXISTS (SELECT FROM ONLY kaname.authority_semantic_identity WHERE singleton AND phase = 'active')
       OR NOT EXISTS (SELECT FROM ONLY kaname.authority_writer_contract
                      WHERE singleton AND required_contract = 1 AND staged_contract = 1)
       OR EXISTS (SELECT FROM ONLY kaname.authority_iori_registration_history)
       OR EXISTS (SELECT FROM ONLY kaname.authority_forward_emit_anchor_v4)
       OR EXISTS (SELECT FROM ONLY kaname.authority_initial_apply_command)
       OR EXISTS (SELECT FROM ONLY kaname.authority_policy_carrier_pending) THEN
        RAISE EXCEPTION 'Expected active Gen1 without bound Iori history or pending authority work' USING ERRCODE = '55000';
    END IF;

    SELECT * INTO STRICT pair FROM ONLY kaname.authority_role_actor_login WHERE singleton;
    SELECT DISTINCT object_owner INTO STRICT previous_owner FROM ONLY kaname.authority_producer_acl_restore_v2;
    IF previous_owner IN (pair.role_oid, pair.runtime_oid)
       OR NOT EXISTS (SELECT FROM ONLY kaname.authority_sa_key_bootstrap_pin
                      WHERE singleton AND runtime_oid = pair.runtime_oid)
       OR NOT EXISTS (SELECT FROM ONLY kaname.authority_account_create_executor WHERE singleton)
       OR NOT EXISTS (SELECT FROM ONLY kaname.authority_sa_create_executor WHERE singleton)
       OR EXISTS (
           SELECT FROM (
               SELECT * FROM ONLY kaname.authority_account_create_executor
               UNION ALL SELECT * FROM ONLY kaname.authority_project_create_executor
               UNION ALL SELECT * FROM ONLY kaname.authority_group_create_executor
               UNION ALL SELECT * FROM ONLY kaname.authority_sa_create_executor
           ) e WHERE (e.runtime_oid, e.runtime_name, e.executor_oid, e.executor_name)
                 IS DISTINCT FROM (pair.runtime_oid, pair.runtime_name, pair.role_oid, pair.role_name)
       ) THEN
        RAISE EXCEPTION 'Inconsistent archived Gen1 login pair or bootstrap pin' USING ERRCODE = '55000';
    END IF;
    SELECT oid INTO STRICT runtime_id FROM pg_roles WHERE rolname = pair.runtime_name;
    SELECT oid INTO STRICT writer_id FROM pg_roles WHERE rolname = pair.role_name;
    IF kaname._authority_role_actor_ordinary_login_v1(runtime_id) IS DISTINCT FROM true
       OR kaname._authority_role_actor_ordinary_login_v1(writer_id) IS DISTINCT FROM true
       OR EXISTS (SELECT FROM pg_auth_members WHERE roleid IN (runtime_id, writer_id))
       OR EXISTS (SELECT FROM unnest(ARRAY[runtime_id, writer_id]) AS r(id)
                  WHERE NOT has_database_privilege(id, current_database(), 'CONNECT')
                     OR NOT has_database_privilege(id, current_database(), 'TEMPORARY')
                     OR has_database_privilege(id, current_database(), 'CREATE')
                     OR has_schema_privilege(id, 'public', 'CREATE')
                     OR NOT has_schema_privilege(id, 'kaname', 'USAGE')) THEN
        RAISE EXCEPTION 'Expected two limited Kaname LOGIN roles without memberships or DDL' USING ERRCODE = '42501';
    END IF;

    CREATE TEMP TABLE new_history ON COMMIT DROP AS
    SELECT r.oid AS login_oid, h.login_name, h.account_id, h.account_generation
    FROM ONLY kaname_history.operators h JOIN pg_roles r ON r.rolname = h.login_name
    WHERE r.rolcanlogin AND NOT (r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolbypassrls OR r.rolreplication)
      AND (request.mode = 'rebind' OR r.oid = h.login_oid);
    IF (SELECT count(*) FROM pg_temp.new_history) <> (SELECT count(*) FROM ONLY kaname_history.operators) THEN
        RAISE EXCEPTION 'Missing or incompatible history operator' USING ERRCODE = '55000';
    END IF;

    CREATE TEMP TABLE new_rollback ON COMMIT DROP AS
    SELECT s.object_kind, o.live_oid AS object_oid, s.object_name, current_user::regrole::oid AS object_owner,
           s.saved_acl, array_replace(s.saved_runtime_oids, pair.runtime_oid, runtime_id) AS saved_runtime_oids
    FROM ONLY kaname.authority_producer_acl_restore_v2 s JOIN pg_temp.rollback_objects o
      ON o.kind = s.object_kind AND (s.object_name = o.object_name
          OR (o.kind = 'function' AND s.object_name = 'kaname.' || o.object_name))
    WHERE (request.mode = 'rebind' OR s.object_oid = o.live_oid)
      AND s.saved_runtime_oids <@ ARRAY[pair.runtime_oid]
      AND NOT EXISTS (SELECT FROM aclexplode(s.saved_acl) a
                      WHERE a.grantor <> current_user::regrole OR
                          (a.grantee <> 0 AND NOT EXISTS (SELECT FROM pg_roles WHERE oid = a.grantee)));
    IF (SELECT count(*) FROM ONLY kaname.authority_producer_acl_restore_v2) <> 12
       OR (SELECT count(DISTINCT (object_kind, object_oid)) FROM pg_temp.new_rollback) <> 12 THEN
        RAISE EXCEPTION 'Historical Kaname ACL snapshot is incomplete or ambiguous' USING ERRCODE = '55000';
    END IF;

    IF request.mode = 'export' THEN
        IF (previous_owner, pair.runtime_oid, pair.role_oid) IS DISTINCT FROM
           (current_user::regrole::oid, runtime_id, writer_id) THEN
            RAISE EXCEPTION 'Source enrollment does not match the live source LOGINs' USING ERRCODE = '55000';
        END IF;
    ELSE
        IF (previous_owner, pair.runtime_oid, pair.role_oid) =
           (current_user::regrole::oid, runtime_id, writer_id) THEN
            RAISE EXCEPTION 'The original Kaname role identities are still present' USING ERRCODE = '55000';
        END IF;
        IF EXISTS (SELECT FROM ONLY kaname.registration_catalog_fence) THEN
            RAISE EXCEPTION 'Recreate the cross-cluster archive without registration_catalog_fence cache rows';
        END IF;

        -- Do not re-enroll by old OID. That number may belong to an unrelated
        -- login on this server. Keep all ACLs and the existing PEM digest.
        UPDATE ONLY kaname.authority_role_actor_login SET runtime_oid = runtime_id, role_oid = writer_id;
        UPDATE ONLY kaname.authority_sa_key_bootstrap_pin SET runtime_oid = runtime_id;
        UPDATE ONLY kaname.authority_group_create_executor SET runtime_oid = runtime_id, executor_oid = writer_id;
        UPDATE ONLY kaname.authority_sa_create_executor SET runtime_oid = runtime_id, executor_oid = writer_id;
        -- The optional project executor has a non-deferrable FK to the account pair.
        DELETE FROM ONLY kaname.authority_project_create_executor RETURNING * INTO project;
        has_project := FOUND;
        UPDATE ONLY kaname.authority_account_create_executor SET runtime_oid = runtime_id, executor_oid = writer_id;
        IF has_project THEN
            INSERT INTO kaname.authority_project_create_executor
                (singleton, runtime_oid, runtime_name, executor_oid, executor_name)
            VALUES (true, runtime_id, project.runtime_name, writer_id, project.executor_name);
        END IF;

        -- Stage before replacing PKs: old and new OIDs may overlap in any order.
        DELETE FROM ONLY kaname_history.operators;
        INSERT INTO kaname_history.operators (login_oid, login_name, account_id, account_generation)
        SELECT login_oid, login_name, account_id, account_generation FROM pg_temp.new_history;
        DELETE FROM ONLY kaname.authority_producer_acl_restore_v2;
        INSERT INTO kaname.authority_producer_acl_restore_v2
            (object_kind, object_oid, object_name, object_owner, saved_acl, saved_runtime_oids)
        SELECT object_kind, object_oid, object_name, object_owner, saved_acl, saved_runtime_oids
        FROM pg_temp.new_rollback;

        -- These short-lived proofs and pending births belong to source PIDs
        -- and transaction IDs. Never let a reused XID finish an old operation.
        DELETE FROM ONLY kaname.authority_invite_service_origin_ticket;
        DELETE FROM ONLY kaname.authority_personal_bootstrap_ticket;
        UPDATE ONLY kaname_history.subscription_origin SET pending = NULL WHERE pending IS NOT NULL;
    END IF;

    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true
       OR kaname._authority_module_seed_execute_storage_v1(runtime_id, writer_id) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'Gen1 storage or grants failed verification' USING ERRCODE = '55000';
    END IF;
END
$restore$;

\if :rebind
    COMMIT;
\else
    SELECT identity FROM pg_temp.archived_identity;
    ROLLBACK;
\endif
