-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

DO $kaname_database_origin$
DECLARE
    prior_search_path pg_catalog.text := pg_catalog.current_setting('search_path');
    uid pg_catalog.text := pg_catalog.convert_from(
        pg_catalog.decode('__INSTALLATION_UID_HEX__', 'hex'), 'UTF8'
    );
    db_oid pg_catalog.oid;
    db_name pg_catalog.name;
    db_owner_oid pg_catalog.oid;
    db_owner pg_catalog.name;
    privilege record;
BEGIN
    PERFORM pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true);

    IF uid = '' THEN
        RAISE EXCEPTION 'database origin requires an installation UID';
    END IF;
    SELECT d.oid, d.datname, d.datdba, r.rolname
      INTO STRICT db_oid, db_name, db_owner_oid, db_owner
      FROM pg_catalog.pg_database AS d
      JOIN pg_catalog.pg_roles AS r ON r.oid = d.datdba
     WHERE d.datname = pg_catalog.current_database();
    IF current_user <> db_owner AND NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = current_user AND rolsuper
    ) THEN
        RAISE EXCEPTION 'database origin must be recorded by the database owner or a superuser'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    CREATE SCHEMA kaname_bootstrap;
    CREATE MATERIALIZED VIEW kaname_bootstrap.database_origin AS
        SELECT pg_catalog.gen_random_uuid() AS instance_id;
    CREATE TABLE kaname_bootstrap.creation (
        singleton boolean PRIMARY KEY CHECK (singleton),
        origin uuid NOT NULL,
        provisioning_id uuid NOT NULL,
        database_oid oid NOT NULL,
        database_name name NOT NULL,
        owner_oid oid NOT NULL,
        owner_name name NOT NULL,
        installation_uid text NOT NULL,
        target_version bigint NOT NULL,
        phase text NOT NULL CHECK (phase IN ('created', 'started', 'migrated', 'consumed', 'retired')),
        operation_instance uuid,
        operation_epoch uuid,
        initializer text,
        migration_ledger text
    );
    INSERT INTO kaname_bootstrap.creation (
        singleton, origin, provisioning_id, database_oid, database_name, owner_oid, owner_name,
        installation_uid, target_version, phase
    )
    SELECT true, instance_id, __PROVISIONING_ID_EXPRESSION__, db_oid, db_name, db_owner_oid, db_owner, uid, 20261227070000, 'created'
      FROM kaname_bootstrap.database_origin;

    EXECUTE pg_catalog.format('ALTER SCHEMA kaname_bootstrap OWNER TO %I', db_owner);
    EXECUTE pg_catalog.format('ALTER MATERIALIZED VIEW kaname_bootstrap.database_origin OWNER TO %I', db_owner);
    EXECUTE pg_catalog.format('ALTER TABLE kaname_bootstrap.creation OWNER TO %I', db_owner);

    REVOKE ALL PRIVILEGES ON SCHEMA kaname_bootstrap FROM PUBLIC CASCADE;
    REVOKE ALL PRIVILEGES ON TABLE kaname_bootstrap.database_origin, kaname_bootstrap.creation FROM PUBLIC CASCADE;

    -- Global default privileges can grant access at object creation time.
    -- Remove them from these objects without changing any role defaults.
    FOR privilege IN
        SELECT DISTINCT object.kind, object.qualified_name, acl.grantee
          FROM (
            SELECT 'SCHEMA' AS kind, 'kaname_bootstrap' AS qualified_name, n.nspacl AS acl
              FROM pg_catalog.pg_namespace AS n
             WHERE n.nspname = 'kaname_bootstrap'
            UNION ALL
            SELECT 'TABLE', pg_catalog.format('kaname_bootstrap.%I', c.relname), c.relacl
              FROM pg_catalog.pg_class AS c
             WHERE c.relnamespace = 'kaname_bootstrap'::pg_catalog.regnamespace
               AND c.relname IN ('database_origin', 'creation')
          ) AS object
          CROSS JOIN LATERAL pg_catalog.aclexplode(object.acl) AS acl
         WHERE acl.grantee <> db_owner_oid
           AND acl.grantee <> 0
    LOOP
        EXECUTE pg_catalog.format(
            'REVOKE ALL PRIVILEGES ON %s %s FROM %I CASCADE',
            privilege.kind, privilege.qualified_name, pg_catalog.pg_get_userbyid(privilege.grantee)
        );
    END LOOP;

    PERFORM pg_catalog.set_config('search_path', prior_search_path, true);
END;
$kaname_database_origin$;
