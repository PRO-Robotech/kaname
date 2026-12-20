-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/iori-registration-authority.md

-- +goose Up
CREATE TABLE kaname.authority_iori_registration_lifecycle (
    object_type text NOT NULL CHECK (object_type IN ('iori.application','iori.environment','iori.secret','iori.config')),
    object_id text NOT NULL CHECK (object_id <> ''),
    project_id text NOT NULL CHECK (project_id <> ''),
    account_id text NOT NULL CHECK (account_id <> ''),
    source_version timestamptz NOT NULL CHECK (isfinite(source_version) AND source_version = date_trunc('second',source_version)),
    retired_through timestamptz CHECK (isfinite(retired_through) AND retired_through >= source_version),
    PRIMARY KEY (object_type, object_id)
);

CREATE TABLE kaname.authority_iori_registration_history (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    system_identifier bigint NOT NULL,
    database_oid oid NOT NULL,
    timeline text NOT NULL CHECK (timeline ~ '^[0-9A-F]{8}$'),
    bootstrap_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- Capture every accepted mirror change, including a cascaded physical deletion.
-- An old deletion with no finite source version closes an already observed
-- identity but cannot fill gaps in pre-migration history.
-- +goose StatementBegin
CREATE FUNCTION kaname.iori_registration_capture() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_OP = 'TRUNCATE' THEN
        IF EXISTS (SELECT FROM ONLY kaname.authority_iori_registration_lifecycle) OR EXISTS (
            SELECT FROM ONLY kaname.resource_mirror
            WHERE object_type IN ('iori.application','iori.environment','iori.secret','iori.config')) THEN
            RAISE EXCEPTION 'Iori registration history requires row-level retirement' USING ERRCODE = '23001';
        END IF;
        RETURN NULL;
    END IF;
    IF TG_OP = 'DELETE' THEN
        UPDATE ONLY kaname.authority_iori_registration_lifecycle
           SET retired_through = greatest(source_version, OLD.source_version)
         WHERE (object_type, object_id) = (OLD.object_type, OLD.object_id) AND retired_through IS NULL;
        IF NOT FOUND AND OLD.parent_project_id <> '' AND OLD.parent_account_id <> ''
            AND isfinite(OLD.source_version) AND OLD.source_version = date_trunc('second',OLD.source_version) THEN
            INSERT INTO kaname.authority_iori_registration_lifecycle (object_type,object_id,project_id,account_id,source_version,retired_through)
            VALUES (OLD.object_type,OLD.object_id,OLD.parent_project_id,OLD.parent_account_id,OLD.source_version,OLD.source_version)
            ON CONFLICT DO NOTHING;
        END IF;
        RETURN NULL;
    END IF;
    IF TG_OP = 'UPDATE' AND (NEW.object_type, NEW.object_id) IS DISTINCT FROM (OLD.object_type, OLD.object_id) THEN
        RAISE EXCEPTION 'Iori registration identity is immutable' USING ERRCODE = '23001';
    END IF;
    INSERT INTO kaname.authority_iori_registration_lifecycle AS l (object_type,object_id,project_id,account_id,source_version)
    VALUES (NEW.object_type,NEW.object_id,NEW.parent_project_id,NEW.parent_account_id,NEW.source_version)
    ON CONFLICT (object_type,object_id) DO UPDATE SET source_version = EXCLUDED.source_version
    WHERE l.retired_through IS NULL AND l.source_version <= EXCLUDED.source_version
      AND (l.project_id,l.account_id) = (EXCLUDED.project_id,EXCLUDED.account_id);
    IF NOT FOUND THEN
        -- ON CONFLICT has locked this identity even though its update was
        -- skipped. Classify retirement only for the same canonical scope.
        IF EXISTS (
            SELECT FROM ONLY kaname.authority_iori_registration_lifecycle
            WHERE (object_type,object_id,project_id,account_id) =
                  (NEW.object_type,NEW.object_id,NEW.parent_project_id,NEW.parent_account_id)
              AND retired_through IS NOT NULL
        ) THEN
            RAISE EXCEPTION 'Iori registration identity is retired'
                USING ERRCODE = '23001', CONSTRAINT = 'iori_registration_identity_retired';
        END IF;
        RAISE EXCEPTION 'Iori registration identity is retired or changed' USING ERRCODE = '23001';
    END IF;
    RETURN NULL;
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER iori_registration_insert AFTER INSERT ON kaname.resource_mirror FOR EACH ROW
    WHEN (NEW.object_type IN ('iori.application','iori.environment','iori.secret','iori.config'))
    EXECUTE FUNCTION kaname.iori_registration_capture();
CREATE TRIGGER iori_registration_update AFTER UPDATE OF object_type,object_id,parent_project_id,parent_account_id,source_version
    ON kaname.resource_mirror FOR EACH ROW
    WHEN (OLD.object_type IN ('iori.application','iori.environment','iori.secret','iori.config') OR
          NEW.object_type IN ('iori.application','iori.environment','iori.secret','iori.config'))
    EXECUTE FUNCTION kaname.iori_registration_capture();
CREATE TRIGGER iori_registration_delete AFTER DELETE ON kaname.resource_mirror FOR EACH ROW
    WHEN (OLD.object_type IN ('iori.application','iori.environment','iori.secret','iori.config'))
    EXECUTE FUNCTION kaname.iori_registration_capture();
CREATE TRIGGER iori_registration_no_truncate BEFORE TRUNCATE ON kaname.resource_mirror FOR EACH STATEMENT
    EXECUTE FUNCTION kaname.iori_registration_capture();

ALTER TABLE kaname.resource_mirror ENABLE ALWAYS TRIGGER iori_registration_insert;
ALTER TABLE kaname.resource_mirror ENABLE ALWAYS TRIGGER iori_registration_update;
ALTER TABLE kaname.resource_mirror ENABLE ALWAYS TRIGGER iori_registration_delete;
ALTER TABLE kaname.resource_mirror ENABLE ALWAYS TRIGGER iori_registration_no_truncate;

-- Only the explicitly chosen virgin bootstrap may call this operation. The
-- migrator witnesses an empty installation before applying any migrations.
-- A catch-up migration never infers completeness from a missing receipt.
-- +goose StatementBegin
CREATE FUNCTION kaname.iori_registration_begin_history() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE observed_timeline text;
BEGIN
    IF session_user <> current_user OR pg_is_in_recovery() OR
       to_regclass('public.kaname_iori_history_bootstrap') IS NULL THEN
        RAISE EXCEPTION 'Iori history bootstrap requires the primary schema owner' USING ERRCODE = '42501';
    END IF;
    LOCK TABLE kaname.catalog_module, kaname.catalog_resource, kaname.module_part_revision,
        kaname.resource_mirror, kaname.authority_iori_registration_lifecycle, kaname.authority_iori_registration_history,
        public.kaname_iori_history_bootstrap
        IN SHARE ROW EXCLUSIVE MODE;
    observed_timeline := left(pg_walfile_name(pg_current_wal_insert_lsn()),8);
    IF observed_timeline <> '00000001' OR NOT EXISTS (
          SELECT FROM ONLY public.kaname_iori_history_bootstrap b
          JOIN pg_database d ON d.oid = b.database_oid AND d.datname = current_database()
          CROSS JOIN pg_control_system() s
          JOIN pg_class c ON c.oid = 'public.kaname_iori_history_bootstrap'::regclass
          WHERE b.singleton AND b.system_identifier = s.system_identifier AND c.relkind = 'r' AND c.relpersistence = 'p'
            AND c.relowner = (SELECT oid FROM pg_roles WHERE rolname = current_user)
            AND NOT EXISTS (SELECT FROM aclexplode(c.relacl) a WHERE a.grantee <> c.relowner))
       OR EXISTS (SELECT FROM ONLY kaname.authority_iori_registration_history)
       OR EXISTS (SELECT FROM ONLY kaname.authority_iori_registration_lifecycle)
       OR EXISTS (SELECT FROM ONLY kaname.catalog_module WHERE module = 'iori')
       OR EXISTS (SELECT FROM ONLY kaname.catalog_resource WHERE module = 'iori')
       OR EXISTS (SELECT FROM ONLY kaname.module_part_revision WHERE module = 'iori')
       OR EXISTS (SELECT FROM ONLY kaname.resource_mirror
                  WHERE object_type IN ('iori.application','iori.environment','iori.secret','iori.config'))
       OR EXISTS (SELECT FROM ONLY kaname.object_project_binding
                  WHERE object_type IN ('iori_application','iori_environment','iori_secret','iori_config'))
       OR EXISTS (SELECT FROM ONLY kaname.resource_registration_scope
                  WHERE object_type IN ('iori_application','iori_environment','iori_secret','iori_config'))
       OR EXISTS (SELECT FROM ONLY kaname.resource_parent_edge
                  WHERE object_type IN ('iori_application','iori_environment','iori_secret','iori_config'))
       OR EXISTS (SELECT FROM ONLY kaname.relation_fact
                  WHERE object_type IN ('iori_application','iori_environment','iori_secret','iori_config'))
       OR EXISTS (SELECT FROM ONLY kaname.resource_registration_retirement
                  WHERE object_type IN ('iori_application','iori_environment','iori_secret','iori_config'))
       OR EXISTS (SELECT FROM ONLY kaname.producer_source_receipt
                  WHERE object_type IN ('iori_application','iori_environment','iori_secret','iori_config')) THEN
        RAISE EXCEPTION 'Iori history bootstrap cannot prove an unopened namespace' USING ERRCODE = '55000';
    END IF;
    INSERT INTO kaname.authority_iori_registration_history (system_identifier,database_oid,timeline)
    SELECT s.system_identifier,d.oid,observed_timeline
    FROM pg_control_system() s CROSS JOIN pg_database d WHERE d.datname = current_database();
    DELETE FROM ONLY public.kaname_iori_history_bootstrap b
    USING ONLY kaname.authority_iori_registration_history h
    WHERE b.singleton AND h.singleton AND (b.system_identifier,b.database_oid) = (h.system_identifier,h.database_oid);
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Iori history bootstrap proof was not consumed' USING ERRCODE = '55000';
    END IF;
END;
$$;
-- +goose StatementEnd

-- New timelines and logical copies are closed until an authority proves that
-- their retained WAL prefix contains all prior acknowledged lifecycle changes.
-- +goose StatementBegin
CREATE FUNCTION kaname.iori_registration_history_ready() RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF pg_is_in_recovery() OR NOT has_table_privilege(session_user, 'kaname.resource_registration_scope', 'SELECT') THEN
        RETURN false;
    END IF;
    RETURN EXISTS (
        SELECT FROM ONLY kaname.authority_iori_registration_history h
        JOIN pg_database d ON d.oid = h.database_oid AND d.datname = current_database()
        CROSS JOIN pg_control_system() s
        WHERE h.singleton AND h.system_identifier = s.system_identifier
          AND h.timeline = left(pg_walfile_name(pg_current_wal_insert_lsn()),8)
    ) AND 4 = (
        SELECT count(*) FROM pg_trigger
        WHERE tgrelid = 'kaname.resource_mirror'::regclass AND tgenabled = 'A'
          AND tgfoid = 'kaname.iori_registration_capture()'::regprocedure
          AND tgname IN ('iori_registration_insert','iori_registration_update','iori_registration_delete','iori_registration_no_truncate')
    );
END;
$$;
-- +goose StatementEnd

-- Local evidence names the original marker and exact live PostgreSQL process.
-- The separate installation owner proves which physical prefix can reopen
-- admission. SQL identity and an LSN alone cannot attest continuity.
-- +goose StatementBegin
CREATE FUNCTION kaname.iori_registration_history_observation()
RETURNS TABLE (
    system_identifier text,
    database_oid bigint,
    bootstrap_timeline text,
    bootstrapped_at timestamptz,
    primary_timeline text,
    postmaster_started_at timestamptz,
    primary_flush_lsn text
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF pg_is_in_recovery() OR current_setting('fsync') <> 'on'
       OR NOT has_table_privilege(session_user, 'kaname.resource_registration_scope', 'SELECT') THEN
        RETURN;
    END IF;

    RETURN QUERY
    SELECT control.system_identifier::text, db.oid::bigint, h.timeline, h.bootstrap_at,
           left(pg_walfile_name(pg_current_wal_insert_lsn()), 8),
           pg_postmaster_start_time(), pg_current_wal_flush_lsn()::text
    FROM ONLY kaname.authority_iori_registration_history h
    JOIN pg_database db ON db.oid = h.database_oid AND db.datname = current_database()
    CROSS JOIN pg_control_system() control
    WHERE h.singleton AND h.system_identifier = control.system_identifier
      AND 4 = (
        SELECT count(*) FROM pg_trigger
        WHERE tgrelid = 'kaname.resource_mirror'::regclass AND tgenabled = 'A'
          AND tgfoid = 'kaname.iori_registration_capture()'::regprocedure
          AND tgname IN ('iori_registration_insert','iori_registration_update','iori_registration_delete','iori_registration_no_truncate')
      );
END;
$$;
-- +goose StatementEnd

-- CloseChildParent closes an incarnation even though its mirror and ancestor
-- edges remain. The runtime reads only the verdict for one Iori edge.
-- +goose StatementBegin
CREATE FUNCTION kaname.iori_registration_parent_open(
    p_parent_type text, p_parent_id text, p_child_type text, p_child_id text, p_child_version timestamptz
) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT has_table_privilege(session_user, 'kaname.resource_registration_scope', 'SELECT') OR
       NOT coalesce(((p_parent_type = 'iam.project' AND p_child_type = 'iori.application') OR
            (p_parent_type = 'iori.application' AND p_child_type = 'iori.environment') OR
            (p_parent_type = 'iori.environment' AND p_child_type IN ('iori.secret','iori.config'))),false) THEN
        RAISE EXCEPTION 'Iori parent registration read is outside its authority' USING ERRCODE = '42501';
    END IF;
    RETURN NOT EXISTS (
        SELECT FROM ONLY kaname.authority_child_parent_state s
        WHERE (s.object_type,s.object_id) = (p_parent_type,p_parent_id) AND s.closed_at IS NOT NULL
    ) AND NOT EXISTS (
        SELECT FROM ONLY kaname.authority_child_creation c
        WHERE (c.child_type,c.child_id,c.source_version) = (p_child_type,p_child_id,p_child_version)
          AND NOT EXISTS (SELECT FROM ONLY kaname.authority_child_parent_state s
                          WHERE (s.object_type,s.object_id,s.incarnation) = (p_parent_type,p_parent_id,c.parent_incarnation))
    );
END;
$$;
-- +goose StatementEnd

-- Runtime bootstrap does not grant access to authority tables. Expose only the
-- lifecycle tuple for a single Iori coordinate to existing registry readers.
-- +goose StatementBegin
CREATE FUNCTION kaname.iori_registration_lifecycle_read(p_type text, p_id text)
RETURNS TABLE(project_id text, account_id text, source_version timestamptz, retired_through timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT has_table_privilege(session_user, 'kaname.resource_registration_scope', 'SELECT') OR
       p_type IS NULL OR p_type NOT IN ('iori.application','iori.environment','iori.secret','iori.config') OR
       p_id IS NULL OR p_id = '' OR octet_length(p_id) > 128 THEN
        RAISE EXCEPTION 'Iori lifecycle read is outside its authority' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY SELECT l.project_id,l.account_id,l.source_version,l.retired_through
      FROM ONLY kaname.authority_iori_registration_lifecycle l WHERE (l.object_type,l.object_id) = (p_type,p_id);
END;
$$;
-- +goose StatementEnd

REVOKE ALL ON kaname.authority_iori_registration_lifecycle, kaname.authority_iori_registration_history FROM PUBLIC;
REVOKE ALL ON FUNCTION kaname.iori_registration_capture(), kaname.iori_registration_begin_history() FROM PUBLIC;

-- Remove inherited default privileges on the new authority tables and writer
-- entry points. Runtime uses only the conditional read functions above.
-- +goose StatementBegin
DO $$ DECLARE role_name text;
BEGIN
    FOR role_name IN SELECT rolname FROM pg_roles WHERE rolname <> current_user LOOP
        EXECUTE format('REVOKE ALL ON kaname.authority_iori_registration_lifecycle, kaname.authority_iori_registration_history FROM %I', role_name);
        EXECUTE format('REVOKE ALL ON FUNCTION kaname.iori_registration_capture(), kaname.iori_registration_begin_history() FROM %I', role_name);
    END LOOP;
END $$;
-- +goose StatementEnd

-- Keep the finite scope in the assignment row already captured by the
-- installation witness. An empty array preserves historical assignments.
-- Cardinality and token bounds match internal/domain/registration_account_writer.go.
-- +goose StatementBegin
CREATE FUNCTION kaname.registration_initial_scopes_valid(scopes jsonb)
RETURNS boolean LANGUAGE plpgsql IMMUTABLE STRICT SET search_path = pg_catalog AS $$
DECLARE
    scope jsonb;
    resource jsonb;
    project_id text;
    previous_project text;
    dotted text;
    previous_type text;
BEGIN
    IF jsonb_typeof(scopes) IS DISTINCT FROM 'array' THEN
        RETURN false;
    END IF;
    IF jsonb_array_length(scopes) > 32 THEN
        RETURN false;
    END IF;
    FOR scope IN SELECT value FROM jsonb_array_elements(scopes) LOOP
        IF jsonb_typeof(scope) IS DISTINCT FROM 'object' OR
           jsonb_typeof(scope->'project_id') IS DISTINCT FROM 'string' OR
           jsonb_typeof(scope->'resource_types') IS DISTINCT FROM 'array' THEN
            RETURN false;
        END IF;
        IF scope - ARRAY['project_id','resource_types'] <> '{}'::jsonb OR
           jsonb_array_length(scope->'resource_types') NOT BETWEEN 1 AND 16 THEN
            RETURN false;
        END IF;
        project_id := scope->>'project_id';
        IF project_id COLLATE "C" !~ '^prj[0-9abcdefghjkmnpqrstvwxyz]{17}$' OR
           previous_project COLLATE "C" >= project_id COLLATE "C" THEN
            RETURN false;
        END IF;
        previous_project := project_id;
        previous_type := NULL;
        FOR resource IN SELECT value FROM jsonb_array_elements(scope->'resource_types') LOOP
            IF jsonb_typeof(resource) IS DISTINCT FROM 'string' THEN
                RETURN false;
            END IF;
            dotted := resource #>> '{}';
            IF octet_length(dotted) > 128 OR
               dotted COLLATE "C" !~ '^[a-z][a-z0-9-]*\.[a-z][a-zA-Z0-9_-]*$' OR
               previous_type COLLATE "C" >= dotted COLLATE "C" THEN
                RETURN false;
            END IF;
            previous_type := dotted;
        END LOOP;
    END LOOP;
    RETURN true;
END;
$$;
-- +goose StatementEnd

ALTER TABLE kaname.registration_account_writer_assignment
    ADD COLUMN initial_registration_scopes jsonb NOT NULL DEFAULT '[]'::jsonb,
    ADD CONSTRAINT registration_initial_scopes_canonical
        CHECK (kaname.registration_initial_scopes_valid(initial_registration_scopes));

-- The ledger records permanent assignment identities and one-way revocation.
-- Keep the old row when a new assignment replaces its scope.
-- +goose StatementBegin
CREATE FUNCTION kaname.registration_account_writer_history_immutable()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP <> 'UPDATE' THEN
        RAISE EXCEPTION 'registration account writer assignment history cannot be removed' USING ERRCODE = '23001';
    END IF;
    IF (NEW.assignment_id, NEW.account_id, NEW.module, NEW.binding_id, NEW.applied_at, NEW.initial_registration_scopes)
         IS DISTINCT FROM
       (OLD.assignment_id, OLD.account_id, OLD.module, OLD.binding_id, OLD.applied_at, OLD.initial_registration_scopes)
       OR (OLD.removed_at IS NOT NULL AND NEW.removed_at IS DISTINCT FROM OLD.removed_at) THEN
        RAISE EXCEPTION 'registration account writer assignment identity is immutable' USING ERRCODE = '23001';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER registration_account_writer_history_immutable
    BEFORE UPDATE OR DELETE ON kaname.registration_account_writer_assignment
    FOR EACH ROW EXECUTE FUNCTION kaname.registration_account_writer_history_immutable();
CREATE TRIGGER registration_account_writer_history_no_truncate
    BEFORE TRUNCATE ON kaname.registration_account_writer_assignment
    FOR EACH STATEMENT EXECUTE FUNCTION kaname.registration_account_writer_history_immutable();
ALTER TABLE kaname.registration_account_writer_assignment
    ENABLE ALWAYS TRIGGER registration_account_writer_history_immutable;
ALTER TABLE kaname.registration_account_writer_assignment
    ENABLE ALWAYS TRIGGER registration_account_writer_history_no_truncate;

-- +goose Down
-- Lock all sources before deciding whether their history permits rollback.
LOCK TABLE kaname.registration_account_writer_assignment, kaname.resource_mirror,
    kaname.authority_iori_registration_lifecycle, kaname.authority_iori_registration_history
    IN ACCESS EXCLUSIVE MODE;
-- +goose StatementBegin
DO $$ BEGIN
    IF EXISTS (SELECT FROM ONLY kaname.registration_account_writer_assignment WHERE initial_registration_scopes <> '[]'::jsonb) THEN
        RAISE EXCEPTION 'scoped registration writer assignment history is irreversible';
    END IF;
END;
$$;
-- +goose StatementEnd
-- +goose StatementBegin
DO $$ BEGIN
    IF EXISTS (SELECT FROM ONLY kaname.authority_iori_registration_lifecycle) OR EXISTS (SELECT FROM ONLY kaname.authority_iori_registration_history) THEN
        RAISE EXCEPTION 'cannot downgrade while Iori registration history exists';
    END IF;
END $$;
-- +goose StatementEnd
DROP TRIGGER registration_account_writer_history_no_truncate ON kaname.registration_account_writer_assignment;
DROP TRIGGER registration_account_writer_history_immutable ON kaname.registration_account_writer_assignment;
DROP FUNCTION kaname.registration_account_writer_history_immutable();
ALTER TABLE kaname.registration_account_writer_assignment DROP COLUMN initial_registration_scopes;
DROP FUNCTION kaname.registration_initial_scopes_valid(jsonb);
DROP TRIGGER iori_registration_no_truncate ON kaname.resource_mirror;
DROP TRIGGER iori_registration_delete ON kaname.resource_mirror;
DROP TRIGGER iori_registration_update ON kaname.resource_mirror;
DROP TRIGGER iori_registration_insert ON kaname.resource_mirror;
DROP FUNCTION kaname.iori_registration_lifecycle_read(text,text);
DROP FUNCTION kaname.iori_registration_parent_open(text,text,text,text,timestamptz);
DROP FUNCTION kaname.iori_registration_history_observation();
DROP FUNCTION kaname.iori_registration_history_ready();
DROP FUNCTION kaname.iori_registration_begin_history();
DROP FUNCTION kaname.iori_registration_capture();
DROP TABLE kaname.authority_iori_registration_history, kaname.authority_iori_registration_lifecycle;
