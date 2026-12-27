# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Pause one synthetic ForceLogout operation on the isolated own Kind primary."""

from contextlib import contextmanager
import re
import secrets
import subprocess
import time

USER_ID = re.compile(r"usr[a-z0-9]{17}")
# Keep the holder and the observations inside the ForceLogout RPC's 20s budget.
OBSERVE_SECONDS = 14
RELEASE_SECONDS = 2


class OverlapFailed(ValueError):
    """A failure safe for Kind diagnostics."""


def require(condition, message):
    if not condition:
        raise OverlapFailed(message)


class OperationBarrier:
    def __init__(self, installation, target, actor):
        require(all(isinstance(user, str) and USER_ID.fullmatch(user) for user in (target, actor)),
                "The Kind session barrier requires valid synthetic user IDs")
        self.installation = installation
        self.target = target
        self.actor = actor
        self.name = "kaname_ci_aa08_" + secrets.token_hex(12)
        self.namespace = 1_500_000_000 + secrets.randbelow(500_000_000)
        self.slot = 3 + secrets.randbelow(2_000_000_000)
        self.holder = None
        self.holder_pid = None
        self.writer = None
        self.deadline = None

    def install(self):
        # ForceLogout reads its cutoff before it inserts this operation. The
        # product transaction pauses after the insert and before it can commit.
        self.installation.query(f"""
            BEGIN;
            SET LOCAL lock_timeout = '2s';
            CREATE FUNCTION kaname.{self.name}() RETURNS trigger
            LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog AS $pause$
            BEGIN
                PERFORM pg_advisory_xact_lock({self.namespace}, {self.slot});
                RETURN NULL;
            END;
            $pause$;
            REVOKE ALL ON FUNCTION kaname.{self.name}() FROM PUBLIC;
            CREATE TRIGGER {self.name} AFTER INSERT ON kaname.operations FOR EACH ROW
            WHEN (NEW.description = 'Force logout user {self.target}'
                AND NEW.principal_id = '{self.actor}' AND NEW.principal_type = 'user')
            EXECUTE FUNCTION kaname.{self.name}();
            COMMIT;
        """)

    def key_filter(self, alias):
        return (f"{alias}.locktype = 'advisory' AND {alias}.classid = {self.namespace}::oid"
                f" AND {alias}.objid = {self.slot}::oid AND {alias}.objsubid = 2"
                f" AND {alias}.database = (SELECT oid FROM pg_database WHERE datname = current_database())")

    def observe(self):
        require(self.holder.poll() is None, "The Kind session barrier holder exited early")
        snapshot = self.installation.query(f"""
            WITH locks AS MATERIALIZED (
                SELECT l.pid, l.granted, l.mode, a.usename, a.application_name, a.client_addr,
                       a.backend_start, a.xact_start
                FROM pg_locks l LEFT JOIN pg_stat_activity a USING (pid)
                WHERE {self.key_filter("l")}
            ), holders AS (
                SELECT pid FROM locks WHERE granted AND mode = 'ExclusiveLock'
                    AND usename = 'postgres' AND application_name = '{self.name}' AND client_addr IS NULL
            ), writers AS (
                SELECT pid, backend_start, xact_start, pg_blocking_pids(pid) AS blockers
                FROM locks WHERE NOT granted AND mode = 'ExclusiveLock' AND usename = 'kaname_runtime'
                    AND backend_start IS NOT NULL AND xact_start IS NOT NULL
            )
            SELECT jsonb_build_object(
                'holders', coalesce((SELECT jsonb_agg(pid) FROM holders), '[]'::jsonb),
                'writers', coalesce((SELECT jsonb_agg(to_jsonb(w)) FROM writers w), '[]'::jsonb),
                'lock_count', (SELECT count(*) FROM locks));
        """, deadline=self.deadline)
        holders, writers = snapshot["holders"], snapshot["writers"]
        require(len(holders) <= 1 and len(writers) <= 1 and len(holders) + len(writers) == snapshot["lock_count"],
                "Unexpected PostgreSQL sessions at the Kind session barrier")
        holder_pid = holders[0] if holders else None
        writer = writers[0] if writers else None
        require(writer is None or (holder_pid is not None and writer["blockers"] == [holder_pid]),
                "The ForceLogout writer is not blocked directly by the Kind session barrier")
        return holder_pid, writer

    def wait_for(self, check, description):
        while time.monotonic() < self.deadline:
            result = check()
            remaining = self.deadline - time.monotonic()
            if result and remaining > 0:
                return result
            time.sleep(max(0, min(0.05, remaining)))
        raise OverlapFailed("Timed out observing " + description)

    def observe_holder(self):
        holder_pid, writer = self.observe()
        require(writer is None, "A ForceLogout writer arrived before the Kind session barrier was ready")
        return holder_pid

    def start_holder(self):
        self.deadline = time.monotonic() + OBSERVE_SECONDS
        self.holder = subprocess.Popen(self.installation.database_command(), bufsize=0, stdin=subprocess.PIPE,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        sql = f"""
            SET application_name = '{self.name}';
            BEGIN;
            SET LOCAL lock_timeout = '1s';
            SET LOCAL idle_in_transaction_session_timeout = '{OBSERVE_SECONDS + RELEASE_SECONDS}s';
            SELECT pg_advisory_xact_lock({self.namespace}, {self.slot});
        """.encode("ascii")
        try:
            sent = self.holder.stdin.write(sql)
        except BrokenPipeError:
            raise OverlapFailed("The Kind session barrier holder disconnected during setup") from None
        require(sent == len(sql), "The Kind session barrier holder did not receive its complete command")
        self.holder_pid = self.wait_for(self.observe_holder, "the Kind session barrier holder")

    def observe_writer(self, future):
        require(not future.done(), "ForceLogout finished before the Kind session barrier was released")
        holder_pid, writer = self.observe()
        require(holder_pid == self.holder_pid, "The Kind session barrier lost its lock holder")
        require(not future.done(), "ForceLogout finished before the Kind session barrier was released")
        return writer

    def wait_for_writer(self, future):
        self.writer = self.wait_for(lambda: self.observe_writer(future), "the blocked ForceLogout transaction")

    def assert_waiting(self, future):
        require(self.writer is not None, "ForceLogout has not reached the Kind session barrier")
        require(self.observe_writer(future) == self.writer and time.monotonic() < self.deadline,
                "The same ForceLogout transaction did not remain at the Kind session barrier")

    def release_holder(self):
        if self.holder is None:
            return
        try:
            self.holder.communicate(b"ROLLBACK;\n", timeout=RELEASE_SECONDS)
        except subprocess.TimeoutExpired:
            raise OverlapFailed("The Kind session barrier holder exceeded its release deadline") from None
        finally:
            if self.holder.poll() is None:
                self.holder.kill()
            self.holder.stdin.close()
            self.holder.wait()
        require(self.holder.returncode == 0, "The Kind session barrier holder did not confirm rollback")

    def clean(self):
        # A failed local kubectl exec may leave its psql connected. Match only
        # this fixture's uniquely named local admin connection.
        released = self.installation.query(f"""
            SELECT coalesce(jsonb_agg(pg_terminate_backend(pid, 3000)), '[]'::jsonb)
            FROM pg_stat_activity WHERE application_name = '{self.name}'
                AND usename = 'postgres' AND client_addr IS NULL AND datname = current_database();
        """)
        self.installation.query(f"""
            BEGIN;
            SET LOCAL lock_timeout = '2s';
            DROP TRIGGER IF EXISTS {self.name} ON kaname.operations;
            DROP FUNCTION IF EXISTS kaname.{self.name}();
            COMMIT;
        """)
        cleared = self.installation.query(f"""
            SELECT to_json(to_regprocedure('kaname.{self.name}()') IS NULL
                AND NOT EXISTS (SELECT FROM pg_trigger WHERE tgrelid = 'kaname.operations'::regclass
                                AND tgname = '{self.name}')
                AND NOT EXISTS (SELECT FROM pg_locks l WHERE {self.key_filter("l")})
                AND NOT EXISTS (SELECT FROM pg_stat_activity
                                WHERE application_name = '{self.name}' AND datname = current_database()));
        """)
        require(all(result is True for result in released) and cleared is True,
                "The Kind session barrier was not removed")


@contextmanager
def hold_operation(installation, target, actor):
    """Hold the matching insert through both observations, then release and verify cleanup."""
    barrier = OperationBarrier(installation, target, actor)
    require(installation.query("""
        SELECT to_json(current_database() = 'kaname' AND current_user = 'postgres' AND NOT pg_is_in_recovery()
            AND current_setting('server_version_num')::int / 10000 = 16);
    """) is True, "The Kind session barrier needs the isolated PostgreSQL 16 primary")
    try:
        barrier.install()
        try:
            barrier.start_holder()
            yield barrier
        finally:
            barrier.release_holder()
    finally:
        barrier.clean()
