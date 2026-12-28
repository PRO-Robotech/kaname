-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- PRO-Robotech/kaname#1282
-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md
-- +goose Up
SET LOCAL lock_timeout = '10s';

-- Keep the lease and the receipt outside the authority source table.
-- A claim must never lock a role, selector or pending row.
CREATE TABLE kaname.role_selector_verbs_work (
    role_id text PRIMARY KEY,
    requested uuid NOT NULL DEFAULT gen_random_uuid(),
    completed uuid,
    lease_token uuid,
    available_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX role_selector_verbs_work_due
    ON kaname.role_selector_verbs_work (available_at, role_id)
    WHERE completed IS DISTINCT FROM requested;

CREATE INDEX role_selector_verbs_work_age
    ON kaname.role_selector_verbs_work (available_at, role_id);

CREATE TABLE kaname.role_selector_verbs_completion (
    role_id text NOT NULL,
    generation uuid NOT NULL,
    token uuid NOT NULL,
    finished_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (role_id, generation)
);

CREATE INDEX role_selector_verbs_completion_age
    ON kaname.role_selector_verbs_completion (finished_at);

-- Existing producers use ON CONFLICT DO NOTHING. BEFORE INSERT runs even
-- on that branch: every enqueue supersedes the old generation, in the same
-- transaction as the producer's selector changes.
-- +goose StatementBegin
CREATE FUNCTION kaname.role_selector_verbs_enqueue() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    INSERT INTO kaname.role_selector_verbs_work (role_id)
    VALUES (NEW.role_id)
    ON CONFLICT (role_id) DO UPDATE
       SET requested = EXCLUDED.requested,
           lease_token = NULL,
           available_at = EXCLUDED.available_at;
    RETURN NEW;
END
$$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION kaname.role_selector_verbs_enqueue() FROM PUBLIC;

CREATE TRIGGER selector_verbs_enqueue
    BEFORE INSERT ON kaname.role_selector_verbs_pending
    FOR EACH ROW EXECUTE FUNCTION kaname.role_selector_verbs_enqueue();

INSERT INTO kaname.role_selector_verbs_work (role_id, available_at)
SELECT role_id, enqueued_at FROM kaname.role_selector_verbs_pending
ON CONFLICT (role_id) DO NOTHING;

-- Fresh installations also receive the standard runtime table grants.
-- Existing installations use their enrolled runtime. Defaults inherited from
-- CREATE TABLE must not open this queue to the separate role executor.
-- +goose StatementBegin
DO $work$
DECLARE actor name; item record;
BEGIN
    SELECT r.rolname INTO actor FROM pg_catalog.pg_roles r
    JOIN kaname.authority_role_actor_login a ON r.oid=a.runtime_oid AND r.rolname=a.runtime_name
    WHERE a.singleton;

    FOR item IN
        SELECT DISTINCT c.oid::regclass AS relation, acl.grantee, r.rolname
        FROM pg_catalog.pg_class c
        CROSS JOIN LATERAL aclexplode(c.relacl) acl
        LEFT JOIN pg_catalog.pg_roles r ON r.oid=acl.grantee
        WHERE c.oid IN ('kaname.role_selector_verbs_work'::regclass, 'kaname.role_selector_verbs_completion'::regclass)
          AND acl.grantee<>c.relowner AND (acl.grantee=0 OR r.rolname IS DISTINCT FROM actor)
    LOOP
        EXECUTE format('REVOKE ALL ON TABLE %s FROM %s CASCADE', item.relation,
            CASE WHEN item.grantee=0 THEN 'PUBLIC' ELSE quote_ident(item.rolname) END);
    END LOOP;

    IF actor IS NOT NULL THEN
        EXECUTE format('GRANT SELECT, UPDATE, DELETE ON TABLE kaname.role_selector_verbs_work TO %I', actor);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE kaname.role_selector_verbs_completion TO %I', actor);
    END IF;
END
$work$;
-- +goose StatementEnd

-- +goose Down
DROP TRIGGER selector_verbs_enqueue ON kaname.role_selector_verbs_pending;
DROP FUNCTION kaname.role_selector_verbs_enqueue();
DROP TABLE kaname.role_selector_verbs_completion;
DROP TABLE kaname.role_selector_verbs_work;
