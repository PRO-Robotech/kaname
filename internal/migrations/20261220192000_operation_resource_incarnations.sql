-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Приёмка #1248, `docs/engineering/acceptance/operation-history-is-scoped-to-its-resource.md`.
-- OH-10, OH-11, OH-15, OH-17.

-- +goose Up
-- Serialize the initial snapshot with each source's actual insert and delete.
-- Do not infer the age of an object from its text ID, timestamps or metadata.
LOCK TABLE kaname.accounts, kaname.projects, kaname.service_accounts, kaname.groups, kaname.users, kaname.roles, kaname.access_bindings
    IN SHARE ROW EXCLUSIVE MODE;

CREATE TABLE kaname.operation_live_instances (
    object_type text NOT NULL,
    object_id text NOT NULL,
    generation uuid NOT NULL DEFAULT pg_catalog.gen_random_uuid(),
    PRIMARY KEY (object_type, object_id),
    UNIQUE (generation)
);

-- No direct writer outside the owner. The trigger validates the relation
-- itself and does not accept a table, generation or ID from its caller.
-- +goose StatementBegin
CREATE FUNCTION kaname.operation_track_instance() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    object_kind text;
BEGIN
    CASE TG_RELID
        WHEN 'kaname.accounts'::regclass THEN object_kind := 'iam.account';
        WHEN 'kaname.projects'::regclass THEN object_kind := 'iam.project';
        WHEN 'kaname.service_accounts'::regclass THEN object_kind := 'iam.serviceAccount';
        WHEN 'kaname.groups'::regclass THEN object_kind := 'iam.group';
        WHEN 'kaname.users'::regclass THEN object_kind := 'iam.user';
        WHEN 'kaname.roles'::regclass THEN object_kind := 'iam.role';
        WHEN 'kaname.access_bindings'::regclass THEN object_kind := 'iam.accessBinding';
        ELSE RAISE EXCEPTION 'unsupported operation history source';
    END CASE;

    IF TG_OP = 'TRUNCATE' THEN
        DELETE FROM ONLY kaname.operation_live_instances WHERE object_type = object_kind;
        RETURN NULL;
    END IF;
    IF TG_OP = 'UPDATE' AND NEW.id IS NOT DISTINCT FROM OLD.id THEN
        RETURN NULL;
    END IF;
    IF TG_OP IN ('DELETE', 'UPDATE') THEN
        DELETE FROM ONLY kaname.operation_live_instances
         WHERE object_type = object_kind AND object_id = OLD.id;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'missing live operation instance' USING ERRCODE = '23001';
        END IF;
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') THEN
        INSERT INTO kaname.operation_live_instances (object_type, object_id)
        VALUES (object_kind, NEW.id);
    END IF;
    RETURN NULL;
END $$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION kaname.operation_track_instance() FROM PUBLIC;
REVOKE ALL ON kaname.operation_live_instances FROM PUBLIC;

-- Default privileges may have granted table DML to the application role.
-- +goose StatementBegin
DO $$
DECLARE
    role_name text;
BEGIN
    FOR role_name IN
        SELECT DISTINCT r.rolname FROM pg_class c
        CROSS JOIN LATERAL aclexplode(c.relacl) acl
        JOIN pg_roles r ON r.oid = acl.grantee
        WHERE c.oid = 'kaname.operation_live_instances'::regclass AND r.rolname <> current_user
    LOOP
        EXECUTE format('REVOKE ALL ON kaname.operation_live_instances FROM %I', role_name);
    END LOOP;
END $$;
-- +goose StatementEnd

-- A generation describes only an existing physical object. Seeding live
-- objects cannot attach existing operations or grants to them.
INSERT INTO kaname.operation_live_instances (object_type, object_id)
SELECT 'iam.account', id FROM ONLY kaname.accounts
UNION ALL
SELECT 'iam.project', id FROM ONLY kaname.projects
UNION ALL
SELECT 'iam.serviceAccount', id FROM ONLY kaname.service_accounts
UNION ALL
SELECT 'iam.group', id FROM ONLY kaname.groups
UNION ALL
SELECT 'iam.user', id FROM ONLY kaname.users
UNION ALL
SELECT 'iam.role', id FROM ONLY kaname.roles
UNION ALL
SELECT 'iam.accessBinding', id FROM ONLY kaname.access_bindings;

CREATE TRIGGER operation_instance_changed AFTER INSERT OR DELETE OR UPDATE OF id ON kaname.accounts
    FOR EACH ROW EXECUTE FUNCTION kaname.operation_track_instance();
CREATE TRIGGER operation_instance_truncated AFTER TRUNCATE ON kaname.accounts
    FOR EACH STATEMENT EXECUTE FUNCTION kaname.operation_track_instance();

CREATE TRIGGER operation_instance_changed AFTER INSERT OR DELETE OR UPDATE OF id ON kaname.projects
    FOR EACH ROW EXECUTE FUNCTION kaname.operation_track_instance();
CREATE TRIGGER operation_instance_truncated AFTER TRUNCATE ON kaname.projects
    FOR EACH STATEMENT EXECUTE FUNCTION kaname.operation_track_instance();

CREATE TRIGGER operation_instance_changed AFTER INSERT OR DELETE OR UPDATE OF id ON kaname.service_accounts
    FOR EACH ROW EXECUTE FUNCTION kaname.operation_track_instance();
CREATE TRIGGER operation_instance_truncated AFTER TRUNCATE ON kaname.service_accounts
    FOR EACH STATEMENT EXECUTE FUNCTION kaname.operation_track_instance();

CREATE TRIGGER operation_instance_changed AFTER INSERT OR DELETE OR UPDATE OF id ON kaname.groups
    FOR EACH ROW EXECUTE FUNCTION kaname.operation_track_instance();
CREATE TRIGGER operation_instance_truncated AFTER TRUNCATE ON kaname.groups
    FOR EACH STATEMENT EXECUTE FUNCTION kaname.operation_track_instance();

CREATE TRIGGER operation_instance_changed AFTER INSERT OR DELETE OR UPDATE OF id ON kaname.users
    FOR EACH ROW EXECUTE FUNCTION kaname.operation_track_instance();
CREATE TRIGGER operation_instance_truncated AFTER TRUNCATE ON kaname.users
    FOR EACH STATEMENT EXECUTE FUNCTION kaname.operation_track_instance();

CREATE TRIGGER operation_instance_changed AFTER INSERT OR DELETE OR UPDATE OF id ON kaname.roles
    FOR EACH ROW EXECUTE FUNCTION kaname.operation_track_instance();
CREATE TRIGGER operation_instance_truncated AFTER TRUNCATE ON kaname.roles
    FOR EACH STATEMENT EXECUTE FUNCTION kaname.operation_track_instance();

CREATE TRIGGER operation_instance_changed AFTER INSERT OR DELETE OR UPDATE OF id ON kaname.access_bindings
    FOR EACH ROW EXECUTE FUNCTION kaname.operation_track_instance();
CREATE TRIGGER operation_instance_truncated AFTER TRUNCATE ON kaname.access_bindings
    FOR EACH STATEMENT EXECUTE FUNCTION kaname.operation_track_instance();

-- The lifecycle also applies to rows written during replication or restore.
ALTER TABLE kaname.accounts ENABLE ALWAYS TRIGGER operation_instance_changed;
ALTER TABLE kaname.accounts ENABLE ALWAYS TRIGGER operation_instance_truncated;
ALTER TABLE kaname.projects ENABLE ALWAYS TRIGGER operation_instance_changed;
ALTER TABLE kaname.projects ENABLE ALWAYS TRIGGER operation_instance_truncated;
ALTER TABLE kaname.service_accounts ENABLE ALWAYS TRIGGER operation_instance_changed;
ALTER TABLE kaname.service_accounts ENABLE ALWAYS TRIGGER operation_instance_truncated;
ALTER TABLE kaname.groups ENABLE ALWAYS TRIGGER operation_instance_changed;
ALTER TABLE kaname.groups ENABLE ALWAYS TRIGGER operation_instance_truncated;
ALTER TABLE kaname.users ENABLE ALWAYS TRIGGER operation_instance_changed;
ALTER TABLE kaname.users ENABLE ALWAYS TRIGGER operation_instance_truncated;
ALTER TABLE kaname.roles ENABLE ALWAYS TRIGGER operation_instance_changed;
ALTER TABLE kaname.roles ENABLE ALWAYS TRIGGER operation_instance_truncated;
ALTER TABLE kaname.access_bindings ENABLE ALWAYS TRIGGER operation_instance_changed;
ALTER TABLE kaname.access_bindings ENABLE ALWAYS TRIGGER operation_instance_truncated;

-- +goose Down
DROP TRIGGER operation_instance_truncated ON kaname.access_bindings;
DROP TRIGGER operation_instance_changed ON kaname.access_bindings;
DROP TRIGGER operation_instance_truncated ON kaname.roles;
DROP TRIGGER operation_instance_changed ON kaname.roles;
DROP TRIGGER operation_instance_truncated ON kaname.users;
DROP TRIGGER operation_instance_changed ON kaname.users;
DROP TRIGGER operation_instance_truncated ON kaname.groups;
DROP TRIGGER operation_instance_changed ON kaname.groups;
DROP TRIGGER operation_instance_truncated ON kaname.service_accounts;
DROP TRIGGER operation_instance_changed ON kaname.service_accounts;
DROP TRIGGER operation_instance_truncated ON kaname.projects;
DROP TRIGGER operation_instance_changed ON kaname.projects;
DROP TRIGGER operation_instance_truncated ON kaname.accounts;
DROP TRIGGER operation_instance_changed ON kaname.accounts;
DROP FUNCTION kaname.operation_track_instance();
DROP TABLE kaname.operation_live_instances;
