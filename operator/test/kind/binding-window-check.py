# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Verify the P8 observer's statement snapshot on the isolated PostgreSQL 16 primary."""

from contextlib import contextmanager
import importlib.util
from pathlib import Path
from secrets import token_hex
import subprocess
import time


SPEC = importlib.util.spec_from_file_location("binding_window", Path(__file__).with_name("binding-window.py"))
window = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(window)
require = window.require

CHECK_SECONDS = 25
CLEANUP_SECONDS = 8
FIXTURE_ORIGIN = "Kaname Kind AA-11 snapshot check fixture"

# This trigger sorts before the observer, so the INSERT already owns its
# statement snapshot when it waits for the synthetic row. The last trigger
# independently confirms that a fresh snapshot inside the INSERT sees the new ID.
FIXTURE_SQL = """
BEGIN;
CREATE SCHEMA $FIXTURE;
COMMENT ON SCHEMA $FIXTURE IS '$FIXTURE_ORIGIN';
CREATE TABLE $FIXTURE.access_bindings (id text PRIMARY KEY, status text NOT NULL);
INSERT INTO $FIXTURE.access_bindings VALUES ('included','ACTIVE'), ('omitted','ACTIVE'), ('inactive','INACTIVE');
CREATE TABLE $FIXTURE.binding_reconcile_schedule (
    kind text PRIMARY KEY, pass_id uuid, started_at timestamptz, finished_at timestamptz
);
INSERT INTO $FIXTURE.binding_reconcile_schedule (kind) VALUES ('converge');
CREATE TABLE $FIXTURE.binding_reconcile_work (binding_id text PRIMARY KEY, pass_id uuid);
INSERT INTO $FIXTURE.binding_reconcile_work (binding_id) VALUES ('included');
CREATE TABLE $FIXTURE.barrier (slot integer PRIMARY KEY, fresh_visible boolean NOT NULL DEFAULT false);
INSERT INTO $FIXTURE.barrier (slot) VALUES (1);
CREATE FUNCTION $FIXTURE.wait_for_commit() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $wait$
BEGIN
    PERFORM slot FROM $FIXTURE.barrier WHERE slot=1 FOR UPDATE;
    RETURN NULL;
END
$wait$;
CREATE FUNCTION $FIXTURE.check_fresh_visibility() RETURNS trigger
LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $check$
BEGIN
    UPDATE $FIXTURE.barrier SET fresh_visible=EXISTS (SELECT FROM $FIXTURE.access_bindings WHERE id='late')
    WHERE slot=1;
    RETURN NULL;
END
$check$;
CREATE TRIGGER aa11_wait_for_commit BEFORE INSERT ON $FIXTURE.binding_reconcile_work
    FOR EACH STATEMENT EXECUTE FUNCTION $FIXTURE.wait_for_commit();
CREATE TRIGGER zz11_check_fresh_visibility BEFORE INSERT ON $FIXTURE.binding_reconcile_work
    FOR EACH STATEMENT EXECUTE FUNCTION $FIXTURE.check_fresh_visibility();
COMMIT;
"""

DROP_FIXTURE_SQL = """
BEGIN;
SET LOCAL lock_timeout='3s';
DO $drop$
DECLARE
    fixture regnamespace := to_regnamespace('$FIXTURE');
BEGIN
    IF fixture IS NULL THEN
        RETURN;
    END IF;
    IF obj_description(fixture::oid, 'pg_namespace') IS DISTINCT FROM '$FIXTURE_ORIGIN' THEN
        RAISE EXCEPTION 'unexpected Kind P8 snapshot check schema';
    END IF;
    DROP TABLE $FIXTURE.binding_reconcile_work, $FIXTURE.binding_reconcile_schedule,
               $FIXTURE.access_bindings, $FIXTURE.barrier;
    DROP FUNCTION $FIXTURE.wait_for_commit(), $FIXTURE.check_fresh_visibility();
    DROP SCHEMA $FIXTURE;
END
$drop$;
COMMIT;
"""


def fixture_sql(sql, fixture):
    return sql.replace("$FIXTURE_ORIGIN", FIXTURE_ORIGIN).replace("$FIXTURE", fixture)


def plan_sql(fixture, sequence, selector):
    pass_id = f"00000000-0000-0000-0000-{sequence:012d}"
    return f"""
        BEGIN ISOLATION LEVEL READ COMMITTED;
        UPDATE {fixture}.binding_reconcile_schedule SET pass_id='{pass_id}',
            started_at=clock_timestamp(), finished_at=NULL WHERE kind='converge';
        INSERT INTO {fixture}.binding_reconcile_work (binding_id, pass_id)
            SELECT b.id, '{pass_id}'::uuid FROM {fixture}.access_bindings b
            WHERE b.status='ACTIVE' AND ({selector}) ORDER BY b.id
            ON CONFLICT (binding_id) DO UPDATE SET pass_id=excluded.pass_id;
        COMMIT;
    """


@contextmanager
def connection(site, name, deadline):
    command = site.database_command().copy()
    milliseconds = min(15_000, int((deadline - time.monotonic()) * 1000))
    require(milliseconds > 0, "Kind P8 snapshot check ran out of connection time")
    options = next((i for i, arg in enumerate(command) if arg.startswith("PGOPTIONS=")), None)
    require(options is not None, "Kind P8 snapshot check connection is missing PostgreSQL options")
    command[options:options + 1] = [
        f"PGAPPNAME={name}",
        f"PGOPTIONS=-c statement_timeout={milliseconds} -c lock_timeout={milliseconds} "
        f"-c idle_in_transaction_session_timeout={milliseconds}",
    ]
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, bufsize=0)
    try:
        yield process
    finally:
        process.stdin.close()
        if process.poll() is None:
            process.kill()
            process.wait(timeout=1)


def send(process, sql):
    data = sql.encode("ascii")
    require(process.poll() is None and process.stdin.write(data) == len(data),
            "Kind P8 snapshot check connection closed before its command")


def wait_for(site, sql, deadline, processes, message):
    while time.monotonic() < deadline and all(process.poll() is None for process in processes):
        if site.query(sql, deadline=deadline) is True:
            return
        time.sleep(0.05)
    raise ValueError(message)


def check_snapshot(site, fixture, observer, holder_name, planner_name, deadline):
    with connection(site, holder_name, deadline) as holder:
        send(holder, f"BEGIN;\nSELECT slot FROM {fixture}.barrier WHERE slot=1 FOR UPDATE;\n")
        wait_for(site, f"""
            SELECT to_json(EXISTS (SELECT FROM pg_stat_activity h JOIN pg_locks l USING (pid)
                WHERE h.datname=current_database() AND h.usename=current_user AND h.client_addr IS NULL
                  AND h.application_name='{holder_name}' AND h.state='idle in transaction'
                  AND l.locktype='relation' AND l.relation='{fixture}.barrier'::regclass
                  AND l.mode='RowShareLock' AND l.granted));
        """, deadline, (holder,), "Kind P8 snapshot check could not acquire the synthetic barrier")
        with connection(site, planner_name, deadline) as planner:
            send(planner, plan_sql(fixture, 1, "b.id='included'"))
            planner.stdin.close()
            wait_for(site, f"""
                SELECT to_json(EXISTS (SELECT FROM pg_stat_activity p JOIN pg_stat_activity h
                        ON pg_blocking_pids(p.pid)=ARRAY[h.pid]
                    WHERE p.datname=current_database() AND h.datname=p.datname
                      AND p.usename=current_user AND h.usename=p.usename
                      AND p.client_addr IS NULL AND h.client_addr IS NULL
                      AND p.application_name='{planner_name}' AND h.application_name='{holder_name}'
                      AND p.wait_event_type='Lock'));
            """, deadline, (holder, planner), "Kind P8 snapshot check did not pin the planner snapshot")
            # The new ACTIVE row commits and releases the barrier together.
            send(holder, f"INSERT INTO {fixture}.access_bindings VALUES ('late','ACTIVE');\nCOMMIT;\n")
            holder.stdin.close()
            for process in (holder, planner):
                require(process.wait(timeout=max(0, deadline - time.monotonic())) == 0,
                        "Kind P8 snapshot check transaction failed")

    proof = site.query(f"""
        SELECT json_build_object(
            'fresh', (SELECT fresh_visible FROM {fixture}.barrier WHERE slot=1),
            'old_snapshot', (SELECT count(*)=1 AND bool_and(binding_ids=ARRAY['included','omitted'])
                             FROM {observer}.plans),
            'work_subset', (SELECT count(*)=1 AND bool_and(binding_id='included' AND pass_id IS NOT NULL)
                            FROM {fixture}.binding_reconcile_work));
    """, deadline=deadline)
    require(proof == {"fresh": True, "old_snapshot": True, "work_subset": True},
            "Kind P8 observer did not prove the original snapshot and independently omitted ID")


def cleanup(site, fixture, observer, holder_name, planner_name):
    deadline = time.monotonic() + CLEANUP_SECONDS
    # A killed local kubectl may leave its remote psql briefly connected.
    # Match only the two private processes named with this check's token.
    released = site.query(f"""
        SELECT to_json(coalesce(bool_and(pg_terminate_backend(pid, 1500)), true))
        FROM pg_stat_activity WHERE application_name IN ('{holder_name}', '{planner_name}')
          AND usename=current_user AND client_addr IS NULL AND datname=current_database();
    """, deadline=deadline)
    require(released is True, "Kind P8 snapshot check could not release its sessions")
    remove = window.render_observer_sql(window.CLEANUP_SQL, observer, fixture) + fixture_sql(DROP_FIXTURE_SQL, fixture)
    cleared = site.query(remove + remove + f"""
        SELECT to_json(to_regnamespace('{fixture}') IS NULL AND to_regnamespace('{observer}') IS NULL
            AND NOT EXISTS (SELECT FROM pg_trigger WHERE tgname='{observer}')
            AND NOT EXISTS (SELECT FROM pg_stat_activity WHERE application_name IN ('{holder_name}', '{planner_name}')
                          AND usename=current_user AND client_addr IS NULL AND datname=current_database()));
    """, deadline=deadline)
    require(cleared is True, "Kind P8 snapshot check fixture remained after repeated cleanup")


def check(site):
    token = token_hex(10)
    fixture = f"kaname_aa11_fixture_{token}"
    observer = f"kaname_aa11_observer_{token}"
    holder_name = f"{fixture}_holder"
    planner_name = f"{fixture}_planner"
    deadline = time.monotonic() + CHECK_SECONDS
    version = site.query("SELECT current_setting('server_version_num')::integer;\n", deadline=deadline)
    require(window.integer(version, 160000, 169999), "Kind P8 snapshot check requires PostgreSQL 16")
    try:
        site.query(fixture_sql(FIXTURE_SQL, fixture), deadline=deadline)
        site.query(window.render_observer_sql(window.INSTALL_SQL, observer, fixture), deadline=deadline)
        check_snapshot(site, fixture, observer, holder_name, planner_name, deadline)
        site.query(plan_sql(fixture, 2, "false"), deadline=deadline)
        zero = site.query(f"""
            SELECT to_json(
                (SELECT count(*)=2 AND count(*) FILTER (WHERE binding_ids=ARRAY['included','late','omitted'])=1
                    FROM {observer}.plans)
                AND (SELECT count(*)=1 AND bool_and(pass_id='00000000-0000-0000-0000-000000000001')
                    FROM {fixture}.binding_reconcile_work));
        """, deadline=deadline)
        require(zero is True, "Kind P8 observer lost the active inventory for a zero-row upsert")
    finally:
        cleanup(site, fixture, observer, holder_name, planner_name)
