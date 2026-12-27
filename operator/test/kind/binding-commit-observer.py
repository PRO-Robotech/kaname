# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Collect a lower bound from each synthetic AA-11 registration transaction."""

import re

RUN = re.compile(r"[0-9a-f]{12}")
SCHEMA = re.compile(r"[a-z_][a-z_0-9]{0,62}")
USER = re.compile(r"usr[a-z0-9]{17}")
P8_ORIGIN = "Kaname Kind AA-11 binding window observer"
ORIGIN = "Kaname Kind AA-11 registration commit observer"
SLOT_COUNT = 450

DURABLE = """
    current_setting('fsync')='on'
    AND current_setting('synchronous_commit') IN ('on','local','remote_write','remote_apply')
"""

# Check the inserting XID at capture time. Delivery can update the audit row
# later, so its current xmin is not a stable attribute of the registered event.
# The private receipt carries the exact IDs and recorded transaction together.
CAPTURE_SQL = """
    CREATE FUNCTION $SCHEMA.capture_registration_commit() RETURNS trigger
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $capture$
    DECLARE
        subject text := NEW.event_payload->>'user_id';
        session_key text := NEW.event_payload->>'session_id';
        invitation jsonb := NEW.event_payload->'invited';
        subject_account text;
        subject_slot integer;
        registration_xid xid8;
        verified boolean;
    BEGIN
        SELECT u.account_id, substring(u.email FROM '$EMAIL')::integer
          INTO subject_account, subject_slot
        FROM $TABLES.users u
        WHERE u.id=subject AND u.email ~ '$EMAIL';
        IF subject_slot IS NULL OR subject_slot >= $SLOTS THEN
            RETURN NULL;
        END IF;

        -- Inspect only the two primary keys. Do not scan the outbox on
        -- every commit, or abort the request to mask inconsistent evidence.
        -- Delivery can change the outbox xmin before the final inventory.
        registration_xid := pg_current_xact_id_if_assigned();
        verified := ($DURABLE)
            AND invitation=to_jsonb(subject_slot % 15 <> 0)
            AND EXISTS (SELECT FROM $TABLES.audit_outbox a
                    WHERE a.id=NEW.id AND a.event_type='iam.user.registered'
                    AND a.tenant_account_id=subject_account
                    AND a.event_payload->'user_id'=to_jsonb(subject)
                    AND a.event_payload->'session_id'=to_jsonb(session_key)
                    AND a.event_payload->'invited'=invitation AND a.xmin=registration_xid::xid)
            AND EXISTS (SELECT FROM $TABLES.human_sessions s
                    WHERE s.id=session_key AND s.user_id=subject AND s.assurance_level='1'
                    AND s.xmin=registration_xid::xid);

        INSERT INTO $SCHEMA.registration_commits
            (slot,user_id,invited,before_commit_ns,audit_id,session_id,account_id,registration_xid,verified)
        VALUES (subject_slot,subject,invitation='true'::jsonb,
                floor(extract(epoch FROM clock_timestamp()) * 1000000)::bigint * 1000,
                NEW.id,session_key,subject_account,registration_xid,verified IS TRUE);
        RETURN NULL;
    END
    $capture$;
"""

OWNED = """
    t.tgrelid='$TABLES.audit_outbox'::regclass AND t.tgname='$TRIGGER'
    AND t.tgfoid=to_regprocedure('$SCHEMA.capture_registration_commit()')::oid
    AND t.tgtype=5 AND t.tgdeferrable AND t.tginitdeferred
"""
OWN_TRIGGER = OWNED + " AND t.tgenabled='O'"

INSTALL_SQL = """
BEGIN;
SET LOCAL lock_timeout='5s';
DO $install$
BEGIN
    IF obj_description(to_regnamespace('$SCHEMA')::oid,'pg_namespace') IS DISTINCT FROM '$P8_ORIGIN'
       OR NOT EXISTS (SELECT FROM pg_namespace n WHERE n.oid=to_regnamespace('$SCHEMA')
                     AND n.nspowner=(SELECT oid FROM pg_roles WHERE rolname=current_user)) THEN
        RAISE EXCEPTION 'AA-11 registration observer requires the private P8 schema';
    END IF;
    IF current_setting('server_version_num')::integer NOT BETWEEN 160000 AND 169999 OR NOT ($DURABLE) THEN
        RAISE EXCEPTION 'AA-11 registration observer requires durable PostgreSQL 16';
    END IF;

    IF to_regclass('$SCHEMA.registration_commits') IS NULL THEN
        CREATE TABLE $SCHEMA.registration_commits (
            slot integer, user_id text, invited boolean, before_commit_ns bigint,
            audit_id text, session_id text, account_id text, registration_xid xid8,
            verified boolean NOT NULL
        );
        COMMENT ON TABLE $SCHEMA.registration_commits IS '$ORIGIN';
        REVOKE ALL ON TABLE $SCHEMA.registration_commits FROM PUBLIC;
        $CAPTURE
        COMMENT ON FUNCTION $SCHEMA.capture_registration_commit() IS '$ORIGIN';
        REVOKE ALL ON FUNCTION $SCHEMA.capture_registration_commit() FROM PUBLIC;
        CREATE CONSTRAINT TRIGGER $TRIGGER
            AFTER INSERT ON $TABLES.audit_outbox DEFERRABLE INITIALLY DEFERRED
            FOR EACH ROW WHEN (NEW.event_type='iam.user.registered')
            EXECUTE FUNCTION $SCHEMA.capture_registration_commit();
    END IF;

    IF obj_description(to_regclass('$SCHEMA.registration_commits')::oid,'pg_class') IS DISTINCT FROM '$ORIGIN'
       OR obj_description(to_regprocedure('$SCHEMA.capture_registration_commit()')::oid,'pg_proc')
          IS DISTINCT FROM '$ORIGIN'
       OR NOT EXISTS (SELECT FROM pg_trigger t WHERE $OWN_TRIGGER)
       OR EXISTS (
           SELECT FROM pg_roles r
           WHERE r.rolname IN ('kaname_runtime','kaname_role_writer','kaname_migrator') AND (
               has_schema_privilege(r.oid,'$SCHEMA','USAGE,CREATE')
               OR has_table_privilege(r.oid,'$SCHEMA.registration_commits',
                                      'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
               OR has_function_privilege(r.oid,'$SCHEMA.capture_registration_commit()','EXECUTE')
           )
       ) THEN
        RAISE EXCEPTION 'AA-11 registration observer has unexpected objects or privileges';
    END IF;
END
$install$;
COMMIT;
"""

COLLECT_SQL = """
BEGIN READ ONLY;
WITH subjects AS MATERIALIZED (
    SELECT u.id,u.account_id,substring(u.email FROM '$EMAIL')::integer AS slot
    FROM $TABLES.users u
    WHERE u.email ~ '$EMAIL'
), registrations AS (
    SELECT u.id AS user_id,u.slot,u.account_id,s.id AS session_id,a.id AS audit_id,
           a.event_payload->'invited' AS invited,
           a.event_payload->'user_id'=to_jsonb(u.id) AND a.tenant_account_id=u.account_id AS exact_event
    FROM subjects u
    JOIN $TABLES.audit_outbox a ON a.event_type='iam.user.registered'
        AND a.event_payload->>'user_id'=u.id
    LEFT JOIN $TABLES.human_sessions s ON s.id=a.event_payload->>'session_id'
        AND a.event_payload->'session_id'=to_jsonb(s.id) AND s.user_id=u.id AND s.assurance_level='1'
    WHERE u.slot < $SLOTS
), checked AS (
    SELECT r.slot,r.user_id,r.invited,r.before_commit_ns,r.audit_id,r.session_id,
           (r.verified AND a.exact_event AND r.slot=a.slot AND r.audit_id=a.audit_id AND r.session_id=a.session_id
            AND r.account_id=a.account_id AND to_jsonb(r.invited)=a.invited
            AND r.xmin=r.registration_xid::xid) IS TRUE AS exact
    FROM registrations a FULL JOIN $SCHEMA.registration_commits r USING (user_id)
)
SELECT CASE WHEN ($DURABLE) AND EXISTS (SELECT FROM pg_trigger t WHERE $OWN_TRIGGER)
            AND count(*)>0 AND bool_and(exact)
            AND count(DISTINCT slot)=count(*) AND count(DISTINCT user_id)=count(*)
            AND count(DISTINCT audit_id)=count(*) AND count(DISTINCT session_id)=count(*)
       THEN json_agg(json_build_object('slot',slot,'user_id',user_id,'invited',invited,
                                       'before_commit_ns',before_commit_ns) ORDER BY slot)
       END
FROM checked;
COMMIT;
"""

CLEANUP_SQL = """
BEGIN;
SET LOCAL lock_timeout='5s';
DO $cleanup$
DECLARE
    observer regnamespace := to_regnamespace('$SCHEMA');
    receipt regclass := to_regclass('$SCHEMA.registration_commits');
    capture regprocedure := to_regprocedure('$SCHEMA.capture_registration_commit()');
BEGIN
    IF observer IS NULL THEN
        RETURN;
    END IF;
    IF obj_description(observer::oid,'pg_namespace') IS DISTINCT FROM '$P8_ORIGIN' THEN
        RAISE EXCEPTION 'unexpected AA-11 registration observer schema';
    END IF;
    IF (receipt IS NOT NULL AND obj_description(receipt::oid,'pg_class') IS DISTINCT FROM '$ORIGIN')
       OR (capture IS NOT NULL AND obj_description(capture::oid,'pg_proc') IS DISTINCT FROM '$ORIGIN') THEN
        RAISE EXCEPTION 'unexpected AA-11 registration observer objects';
    END IF;
    IF EXISTS (SELECT FROM pg_trigger t
        WHERE t.tgrelid='$TABLES.audit_outbox'::regclass AND t.tgname='$TRIGGER') THEN
        IF NOT EXISTS (SELECT FROM pg_trigger t WHERE $OWNED) THEN
            RAISE EXCEPTION 'unexpected AA-11 registration observer trigger';
        END IF;
        DROP TRIGGER $TRIGGER ON $TABLES.audit_outbox;
    END IF;
    DROP FUNCTION IF EXISTS $SCHEMA.capture_registration_commit();
    DROP TABLE IF EXISTS $SCHEMA.registration_commits;
END
$cleanup$;
COMMIT;
"""


def render_observer_sql(template, observer, tables, run):
    """Render the SQL for a supplied pair of synthetic test schemas."""
    if not RUN.fullmatch(run):
        raise ValueError("Invalid AA-11 registration observer run marker")
    if not (SCHEMA.fullmatch(observer) and SCHEMA.fullmatch(tables) and observer != tables):
        raise ValueError("Invalid AA-11 registration observer schema")
    return (template.replace("$CAPTURE", CAPTURE_SQL).replace("$OWN_TRIGGER", OWN_TRIGGER).replace("$OWNED", OWNED)
            .replace("$DURABLE", DURABLE).replace("$P8_ORIGIN", P8_ORIGIN).replace("$ORIGIN", ORIGIN)
            .replace("$SCHEMA", observer).replace("$TABLES", tables).replace("$SLOTS", str(SLOT_COUNT))
            .replace("$TRIGGER", f"aa11_registration_commit_{run}")
            .replace("$EMAIL", rf"^binding-reg-{run}-(0|[1-9][0-9]{{0,2}})@kaname[.]example[.]test$"))


def observer_sql(site, template):
    # The caller supplies the binding-active Installation, which verifies the
    # actual loopback Kind endpoint and synthetic installation before querying.
    run = (site.work / "binding-run-id").read_text(encoding="ascii").strip()
    return render_observer_sql(template, f"kaname_kind_aa11_{run}", "kaname", run)


def install(site):
    """Attach the observer after the P8 schema has been installed."""
    site.query(observer_sql(site, INSTALL_SQL))


def collect(site):
    """Return only the slot, subject, invitation flag and lower time bound."""
    return validate_receipts(site.query(observer_sql(site, COLLECT_SQL)))


def validate_receipts(rows):
    fields = {"slot", "user_id", "invited", "before_commit_ns"}
    if not isinstance(rows, list) or not rows:
        raise ValueError("Missing or inconsistent AA-11 registration commit receipts")
    slots, users = set(), set()
    for row in rows:
        if not isinstance(row, dict) or row.keys() != fields:
            raise ValueError("Unexpected AA-11 registration commit receipt fields")
        slot, user, invited, bound = (row[key] for key in ("slot", "user_id", "invited", "before_commit_ns"))
        if (type(slot) is not int or not 0 <= slot < SLOT_COUNT or not isinstance(user, str) or not USER.fullmatch(user)
                or type(invited) is not bool or invited != (slot % 15 != 0)
                or type(bound) is not int or not 0 < bound < 2**63 or bound % 1000):
            raise ValueError("Invalid AA-11 registration commit receipt")
        if slot in slots or user in users:
            raise ValueError("Duplicate AA-11 registration commit receipt")
        slots.add(slot)
        users.add(user)
    return rows


def cleanup(site):
    """Remove only the registration observer while P8 still owns the schema."""
    site.query(observer_sql(site, CLEANUP_SQL))
