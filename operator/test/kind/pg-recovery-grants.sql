-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

BEGIN;
SET LOCAL lock_timeout='3s';
DO $login$
DECLARE
    work_table regclass;
    work_privilege text;
BEGIN
    IF session_user<>current_user OR session_user NOT IN ('kaname_runtime','kaname_role_writer')
      OR NOT (SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid())
      OR NOT EXISTS (SELECT FROM pg_roles WHERE rolname=session_user AND rolcanlogin
        AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls OR rolinherit))
      OR pg_has_role('kaname_migrator','SET')
      OR has_database_privilege(current_database(),'CREATE') THEN
        RAISE EXCEPTION 'S28 expected a restricted login to the fixture over TLS';
    END IF;
    FOREACH work_table IN ARRAY ARRAY['kaname.recovery_dispatch','kaname.audit_delivery','kaname.invite_mail_delivery']::regclass[]
    LOOP
        IF (SELECT relowner FROM pg_class WHERE oid=work_table)<>'kaname_migrator'::regrole THEN
            RAISE EXCEPTION 'S28 wrong worker queue owner';
        END IF;
        IF session_user='kaname_runtime' THEN
            FOREACH work_privilege IN ARRAY ARRAY['SELECT','INSERT','UPDATE','DELETE']
            LOOP
                IF NOT has_table_privilege(work_table,work_privilege) THEN
                    RAISE EXCEPTION 'S28 runtime is missing a worker privilege';
                END IF;
            END LOOP;
            EXECUTE format('SELECT FROM %s LIMIT 1',work_table);
        ELSE
            IF has_any_column_privilege(work_table,'SELECT,INSERT,UPDATE,REFERENCES')
              OR has_table_privilege(work_table,'DELETE,TRUNCATE,TRIGGER') THEN
                RAISE EXCEPTION 'S28 role writer has a worker privilege';
            END IF;
            BEGIN
                EXECUTE format('SELECT 1 FROM %s WHERE false AND tableoid IS NOT NULL',work_table);
                RAISE EXCEPTION 'S28 role writer could read a worker queue';
            EXCEPTION WHEN insufficient_privilege THEN NULL;
            END;
        END IF;
        BEGIN
            EXECUTE format('TRUNCATE TABLE %s',work_table);
            RAISE EXCEPTION 'S28 application login could truncate a worker queue';
        EXCEPTION WHEN insufficient_privilege THEN NULL;
        END;
    END LOOP;
    IF session_user='kaname_runtime' THEN
        -- Use a sentinel ID so the rolled-back grant probe leaves the queue
        -- and its identity sequence unchanged. The HTTP POST covers the
        -- normal admission insert with its automatically allocated ID.
        INSERT INTO kaname.recovery_dispatch(id,user_id,salt,address_witness,requested_at,expires_at,available_at)
        OVERRIDING SYSTEM VALUE
        VALUES (-1,'kind-acl-probe',decode(repeat('00',16),'hex'),decode(repeat('00',32),'hex'),
            statement_timestamp(),statement_timestamp()+interval '5 minutes',statement_timestamp());
        UPDATE kaname.recovery_dispatch SET failures=1 WHERE id=-1;
        IF NOT EXISTS (SELECT FROM kaname.recovery_dispatch WHERE id=-1 AND failures=1) THEN
            RAISE EXCEPTION 'S28 runtime could not update and read the admission';
        END IF;
        DELETE FROM kaname.recovery_dispatch WHERE id=-1;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'S28 runtime could not remove the admission';
        END IF;
    END IF;
END
$login$;
ROLLBACK;
