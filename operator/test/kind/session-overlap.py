# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Pause one synthetic ForceLogout operation on the isolated own Kind primary."""

from contextlib import contextmanager
import re
import secrets
import subprocess
import sys
import time

USER_ID = re.compile(r"usr[a-z0-9]{17}")
SESSION_ID = re.compile(r"hss-[0-9abcdefghjkmnpqrstvwxyz]{17}")
# Keep the holder and the observations inside the ForceLogout RPC's 20s budget.
OBSERVE_SECONDS = 14
RELEASE_SECONDS = 2


class OverlapFailed(ValueError):
    """A failure safe for Kind diagnostics."""


def require(condition, message):
    if not condition:
        raise OverlapFailed(message)


class OperationBarrier:
    def __init__(self, installation, target, actor, old_sessions):
        require(all(isinstance(user, str) and USER_ID.fullmatch(user) for user in (target, actor)),
                "The Kind session barrier requires valid synthetic user IDs")
        require(isinstance(old_sessions, tuple) and len(old_sessions) == 2
                and all(isinstance(s, str) and SESSION_ID.fullmatch(s) for s in old_sessions)
                and old_sessions[0] != old_sessions[1],
                "The Kind session barrier requires two distinct original sessions")
        self.old_sessions = old_sessions
        self.installation = installation
        self.target = target
        self.actor = actor
        self.name = "kaname_ci_aa08_" + secrets.token_hex(12)
        self.namespace = 1_500_000_000 + secrets.randbelow(500_000_000)
        self.slot = 3 + secrets.randbelow(2_000_000_000)
        self.holder = None
        self.holder_pid = None
        self.writer = None
        self.resumed = False
        self.same_waiter = False
        self.holder_released = False
        self.fixture_removed = False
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
        # An ended session is immediately eligible for retention. Protect just
        # the two observed keys from DELETE, including the cascade to families.
        # Non-key updates of ended_at and ended_reason remain compatible.
        first, second = self.old_sessions
        self.deadline = time.monotonic() + OBSERVE_SECONDS
        self.holder = subprocess.Popen(self.installation.database_command(), bufsize=0, stdin=subprocess.PIPE,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        sql = f"""
            SET application_name = '{self.name}';
            BEGIN;
            SET LOCAL lock_timeout = '1s';
            SET LOCAL idle_in_transaction_session_timeout = '{OBSERVE_SECONDS + RELEASE_SECONDS}s';
            DO $pin$
            DECLARE pinned integer;
            BEGIN
                PERFORM id FROM kaname.human_sessions
                WHERE user_id = '{self.target}' AND id IN ('{first}', '{second}') AND ended_at IS NULL
                ORDER BY id FOR KEY SHARE;
                GET DIAGNOSTICS pinned = ROW_COUNT;
                IF pinned <> 2 THEN
                    RAISE EXCEPTION 'Expected both original live sessions';
                END IF;
            END;
            $pin$;
            SAVEPOINT pause_writer;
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
        self.same_waiter = True

    def resume_writer(self):
        # Send the release without waiting for kubectl to exit. The RPC
        # must finish before any checks. Wait for psql only after them.
        require(self.same_waiter and self.writer is not None and not self.resumed and self.holder.poll() is None,
                "Missing live Kind session barrier before operation release")
        # Release only the advisory lock. The row keys predate this savepoint
        # and must survive until the independent final snapshot has been read.
        # The holder's existing idle timeout restarts when this command
        # finishes. Budget from before the send and reserve time for cleanup.
        snapshot_deadline = time.monotonic() + OBSERVE_SECONDS
        command = b"ROLLBACK TO SAVEPOINT pause_writer;\n"
        try:
            sent = self.holder.stdin.write(command)
        except BrokenPipeError:
            raise OverlapFailed("The Kind session barrier disconnected before operation release") from None
        require(sent == len(command), "The Kind session barrier received an incomplete rollback")
        self.resumed = True
        return snapshot_deadline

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
        self.holder_released = True

    def clean(self):
        failures = []
        # A failed local kubectl exec may leave its psql connected. Match only
        # this fixture's uniquely named local admin connection.
        try:
            released = self.installation.query(f"""
                SELECT coalesce(jsonb_agg(pg_terminate_backend(pid, 3000)), '[]'::jsonb)
                FROM pg_stat_activity WHERE application_name = '{self.name}'
                    AND usename = 'postgres' AND client_addr IS NULL AND datname = current_database();
            """)
            if not isinstance(released, list) or any(result is not True for result in released):
                failures.append("Could not confirm termination of the Kind session barrier connection.")
        except Exception:
            failures.append("Could not check the Kind session barrier connection during cleanup.")

        drop = f"""
            BEGIN;
            SET LOCAL lock_timeout = '2s';
            DROP TRIGGER IF EXISTS {self.name} ON kaname.operations;
            DROP FUNCTION IF EXISTS kaname.{self.name}();
            COMMIT;
        """
        # Retry only the idempotent removal, and retain the first failure.
        for message in ("Could not drop the Kind session barrier objects.",
                        "The Kind session barrier drop retry failed."):
            try:
                self.installation.query(drop)
                break
            except Exception:
                failures.append(message)

        try:
            cleared = self.installation.query(f"""
                SELECT to_json(to_regprocedure('kaname.{self.name}()') IS NULL
                    AND NOT EXISTS (SELECT FROM pg_trigger WHERE tgrelid = 'kaname.operations'::regclass
                                    AND tgname = '{self.name}')
                    AND NOT EXISTS (SELECT FROM pg_locks l WHERE {self.key_filter("l")})
                    AND NOT EXISTS (SELECT FROM pg_stat_activity
                                    WHERE application_name = '{self.name}' AND datname = current_database()));
            """)
            if cleared is not True:
                failures.append("The Kind session barrier was still present after cleanup.")
        except Exception:
            failures.append("Could not verify removal of the Kind session barrier.")

        require(not failures, " ".join(failures))
        self.fixture_removed = True

    def evidence(self):
        require(self.same_waiter and self.holder_released and self.fixture_removed,
                "The Kind session barrier evidence is incomplete")
        return {"same_waiter": True, "holder_released": True, "fixture_removed": True}


@contextmanager
def hold_operation(installation, target, actor, old_sessions):
    """Hold the matching insert through both observations, then release and verify cleanup."""
    barrier = OperationBarrier(installation, target, actor, old_sessions)
    require(installation.query("""
        SELECT to_json(current_database() = 'kaname' AND current_user = 'postgres' AND NOT pg_is_in_recovery()
            AND current_setting('server_version_num')::int / 10000 = 16);
    """) is True, "The Kind session barrier needs the isolated PostgreSQL 16 primary")
    failure = None
    try:
        barrier.install()
        barrier.start_holder()
        yield barrier
    except BaseException as error:
        failure = error
        raise
    finally:
        diagnostics = []
        for finish, message in (
            (barrier.release_holder, "Could not release the Kind session barrier holder."),
            (barrier.clean, "Could not clean up the Kind session barrier."),
        ):
            try:
                finish()
            except OverlapFailed as error:
                diagnostics.append(str(error))
            except Exception:
                diagnostics.append(message)
            else:
                continue
            if failure is not None:
                # The CLI only prints the primary exception. Use the fixed
                # stage label here, never arbitrary exception text or notes.
                print(f"AA-08 cleanup: {message}", file=sys.stderr)
        if diagnostics:
            if failure is None:
                raise OverlapFailed(" ".join(diagnostics)) from None
            for message in diagnostics:
                failure.add_note(message)
