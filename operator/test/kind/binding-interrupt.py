# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Interrupt one live Kaname binding attempt in the Kind traffic window."""

from contextlib import contextmanager
import json
import os
import re
import selectors
import signal
import subprocess
import time

NS = 1_000_000_000
CAPTURE_SECONDS = 120
RECOVERY_SECONDS = 300
POD = re.compile(r"kaname-api-[a-z0-9]+-[a-z0-9]+")
BINDING = re.compile(r"acb[a-z0-9]{17}")


class InterruptFailed(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise InterruptFailed(message)


def remaining(deadline, message):
    seconds = deadline - time.monotonic()
    require(seconds > 0, message)
    return seconds


class Channel:
    def __init__(self, process):
        self.input = process.stdin.fileno()
        self.output = process.stdout.fileno()
        os.set_blocking(self.input, False)
        os.set_blocking(self.output, False)

    def exchange(self, sql, deadline):
        """Send one psql script that returns exactly one short JSON line."""
        timed_out = "Kind binding observation channel exceeded its deadline"
        closed = "Kind binding observation channel closed unexpectedly"
        pending = memoryview(sql.encode("ascii") + b"\n")
        received = bytearray()
        try:
            with selectors.DefaultSelector() as io:
                io.register(self.input, selectors.EVENT_WRITE)
                while pending:
                    require(io.select(remaining(deadline, timed_out)), timed_out)
                    pending = pending[os.write(self.input, pending):]
                io.unregister(self.input)
                io.register(self.output, selectors.EVENT_READ)
                while b"\n" not in received:
                    require(io.select(remaining(deadline, timed_out)), timed_out)
                    chunk = os.read(self.output, 4096)
                    require(chunk, closed)
                    received.extend(chunk)
                    require(len(received) <= 4096, "Oversized Kind binding observation response")
        except OSError as error:
            raise InterruptFailed(closed) from error
        remaining(deadline, timed_out)
        try:
            return json.loads(received)
        except ValueError as error:
            raise InterruptFailed("Malformed Kind binding observation response") from error


@contextmanager
def observation(command):
    # Bound abandoned server sessions as well as the local exec on disconnect.
    options = "-c idle_in_transaction_session_timeout=15000 -c idle_session_timeout=15000"
    command = [arg + " " + options if arg.startswith("PGOPTIONS=") else arg for arg in command]
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, bufsize=0)
    try:
        yield Channel(process)
    finally:
        process.stdin.close()
        process.stdout.close()
        try:
            process.wait(timeout=0.25)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=1)


@contextmanager
def interruptible():
    def teardown(_signal, _frame):
        raise KeyboardInterrupt

    previous = signal.signal(signal.SIGTERM, teardown)
    try:
        yield
    except KeyboardInterrupt as error:
        raise InterruptFailed("Kind pod interruption was cancelled") from error
    finally:
        signal.signal(signal.SIGTERM, previous)


def enqueue_jobs_sql(values):
    # The runner requests generations. Only Kaname may claim or complete them.
    return f"""
        WITH cohort(id) AS (VALUES {values}), jobs AS (
          INSERT INTO kaname.binding_reconcile_work AS w(binding_id,available_at)
          SELECT id,statement_timestamp()-interval '1 hour' FROM cohort
          ORDER BY id
          ON CONFLICT (binding_id) DO UPDATE SET requested=w.requested+1,
            queued_at=CASE WHEN w.completed=w.requested THEN statement_timestamp() ELSE w.queued_at END,
            available_at=least(w.available_at,excluded.available_at)
          RETURNING binding_id,requested,successes,recoveries,completed
        )
    """


def capture_sql(pods, start_ns):
    holders = ",".join(f"'{pod}'" for pod in pods)
    # PL/pgSQL uses a fresh READ COMMITTED snapshot for each query in this
    # loop. The savepoint releases a lock if its candidate ceased to qualify
    # while being locked. The only lock surviving the loop is on the hit.
    return f"""
        BEGIN ISOLATION LEVEL READ COMMITTED;
        SET LOCAL statement_timeout='5s';
        DO $poll$
        DECLARE
            stop_at timestamptz := clock_timestamp() + interval '1 second';
            selected_at timestamptz;
            claim kaname.binding_reconcile_work%ROWTYPE;
        BEGIN
            LOOP
                BEGIN
                    WITH candidate AS MATERIALIZED (
                        SELECT w.binding_id,w.lease_token FROM kaname.binding_reconcile_work w
                        WHERE w.holder IN ({holders}) AND w.lease_token IS NOT NULL
                          AND w.lease_until>clock_timestamp()+interval '6 seconds'
                          AND w.completed<w.lease_generation
                          AND w.applied_generation IS DISTINCT FROM w.lease_generation
                        ORDER BY w.claimed_at DESC,w.binding_id LIMIT 1
                    )
                    SELECT w.* INTO STRICT claim
                    FROM candidate c JOIN kaname.binding_reconcile_work w USING (binding_id,lease_token)
                    WHERE w.holder IN ({holders}) AND w.completed<w.lease_generation
                      AND w.applied_generation IS DISTINCT FROM w.lease_generation
                    FOR UPDATE OF w SKIP LOCKED;

                    selected_at := clock_timestamp();
                    IF claim.lease_until<=selected_at+interval '6 seconds'
                       OR (extract(epoch FROM selected_at)*1000000000)::bigint<{start_ns} THEN
                        RAISE NO_DATA_FOUND;
                    END IF;
                    PERFORM set_config('kaname_kind.interrupt_claim',jsonb_build_object(
                        'pod',claim.holder,'binding',claim.binding_id,'token',claim.lease_token,
                        'generation',claim.lease_generation,'recoveries',claim.recoveries,
                        'claimed_at_ns',(extract(epoch FROM claim.claimed_at)*1000000000)::bigint,
                        'selected_at_ns',(extract(epoch FROM selected_at)*1000000000)::bigint,
                        'lease_until_ns',(extract(epoch FROM claim.lease_until)*1000000000)::bigint
                    )::text,true);
                    RETURN;
                EXCEPTION WHEN NO_DATA_FOUND THEN
                    NULL;
                END;
                EXIT WHEN clock_timestamp()>=stop_at;
                PERFORM pg_sleep(0.01);
            END LOOP;
        END
        $poll$;
        SELECT coalesce(current_setting('kaname_kind.interrupt_claim',true),'')<>'' AS aa11_claimed \\gset
        \\if :aa11_claimed
            SELECT current_setting('kaname_kind.interrupt_claim')::jsonb - 'token';
        \\else
            ROLLBACK;
            SELECT 'null'::jsonb;
        \\endif
    """


RELEASE_SQL = r"""
    WITH claim AS (
        SELECT current_setting('kaname_kind.interrupt_claim')::jsonb AS j
    )
    SELECT EXISTS (
        SELECT FROM claim JOIN kaname.binding_reconcile_work w ON w.binding_id=claim.j->>'binding'
        WHERE w.holder=claim.j->>'pod' AND w.lease_token=(claim.j->>'token')::uuid
          AND w.lease_generation=(claim.j->>'generation')::bigint AND w.completed<w.lease_generation
          AND w.applied_generation IS DISTINCT FROM w.lease_generation
          AND (extract(epoch FROM w.lease_until)*1000000000)::bigint=(claim.j->>'lease_until_ns')::bigint
          AND w.lease_until>clock_timestamp()
    ) AS aa11_still_owned \gset
    ROLLBACK;
    SELECT to_json(:'aa11_still_owned'::boolean);
"""


def valid_claim(row, pods, start_ns, end_ns):
    numbers = ("recoveries", "generation", "claimed_at_ns", "selected_at_ns", "lease_until_ns")
    return (type(row) is dict and set(row) == {*numbers, "pod", "binding"}
            and type(row["pod"]) is str and row["pod"] in pods
            and type(row["binding"]) is str and BINDING.fullmatch(row["binding"])
            and all(type(row[name]) is int for name in numbers)
            and row["recoveries"] >= 0 and row["generation"] > 0
            and 0 < row["claimed_at_ns"] <= row["selected_at_ns"] < row["lease_until_ns"]
            and start_ns <= row["selected_at_ns"] < end_ns)


def capture(db, pods, values, start_ns, end_ns, deadline):
    script = capture_sql(pods, start_ns)
    next_script = script
    enqueue = enqueue_jobs_sql(values) + "SELECT count(*) AS aa11_enqueued FROM jobs \\gset\n"
    while True:
        sent_at = time.monotonic()
        remaining(deadline, "Timeout waiting for a live binding claim")
        row = db.exchange(next_script, min(deadline, sent_at + 15))
        if row is not None:
            require(valid_claim(row, pods, start_ns, end_ns), "Unexpected live binding claim")
            # Selection happened after sent_at. The observed DB duration thus
            # gives a conservative local deadline without assuming clock sync.
            lease_deadline = sent_at + (row["lease_until_ns"] - row["selected_at_ns"]) / NS
            return row, lease_deadline
        # Run the controlled enqueue and start polling in the same script.
        next_script = enqueue + script
        enqueue = ""


def kube(site, deadline, *args, body=None):
    message = "Kind pod check exceeded its deadline"
    timeout = remaining(deadline, message)
    command = [*site.kubectl, f"--request-timeout={max(1, int(timeout * 1000))}ms", *args]
    try:
        result = subprocess.run(command, input=body, text=True, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired as error:
        raise InterruptFailed(message) from error
    require(result.returncode == 0, "Kind pod check failed during " + args[0])
    remaining(deadline, message)
    return result.stdout


def pod_state(site, name, deadline):
    result = kube(site, deadline, "get", f"pod/{name}", "--ignore-not-found=true", "-o", "json")
    return json.loads(result) if result.strip() else None


def container_state(pod, state, *, ready=False):
    return any(c.get("name") == "kaname" and state in c.get("state", {})
               and (not ready or c.get("ready") is True)
               for c in pod.get("status", {}).get("containerStatuses", []))


def stop_pod(site, name, uid, deadline):
    pod = pod_state(site, name, deadline)
    metadata = pod["metadata"] if pod else {}
    require(metadata.get("uid") == uid and not metadata.get("deletionTimestamp")
            and container_state(pod, "running", ready=True),
            "The binding claim owner is no longer the ready API pod")
    revision = metadata.get("resourceVersion")
    require(type(revision) is str and revision, "The ready API pod has no resource version")
    options = json.dumps({"apiVersion": "v1", "kind": "DeleteOptions", "gracePeriodSeconds": 1,
                          "preconditions": {"uid": uid, "resourceVersion": revision}})
    started = time.monotonic()
    timestamps = {"delete_started_at_ns": time.time_ns()}
    kube(site, deadline, "delete", "--raw", f"/api/v1/namespaces/kaname/pods/{name}", "-f", "-", body=options)
    timestamps["delete_returned_at_ns"] = time.time_ns()
    while True:
        pod = pod_state(site, name, deadline)
        if (pod is None or pod["metadata"]["uid"] != uid
                or (pod["metadata"].get("deletionTimestamp") and container_state(pod, "terminated"))):
            return started, timestamps
        time.sleep(min(0.1, remaining(deadline, "Timeout waiting for the occupied pod to stop")))


def ack_sql(row):
    return f"""
        SELECT coalesce((SELECT json_build_object(
            'count',recoveries,'generation',generation,'worker',worker,
            'claimed_at_ns',(extract(epoch FROM claimed_at)*1000000000)::bigint,
            'completed_at_ns',(extract(epoch FROM completed_at)*1000000000)::bigint)
            FROM kaname.binding_reconcile_completion WHERE binding_id='{row["binding"]}'
              AND generation={row["generation"]} AND outcome='converged'
        ),'null'::json);
    """


def valid_ack(ack, row, end_ns):
    fields = ("count", "generation", "claimed_at_ns", "completed_at_ns")
    return (type(ack) is dict and set(ack) == {*fields, "worker"}
            and all(type(ack[name]) is int for name in fields)
            and type(ack["worker"]) is str and POD.fullmatch(ack["worker"])
            and ack["worker"] != row["pod"] and ack["generation"] == row["generation"]
            and ack["count"] > row["recoveries"]
            and row["lease_until_ns"] <= ack["claimed_at_ns"] <= ack["completed_at_ns"] < end_ns
            and 0 < ack["completed_at_ns"] - row["delete_started_at_ns"] <= RECOVERY_SECONDS * NS)


def recover(db, row, deadline, end_ns):
    sql = ack_sql(row)
    message = "Timeout waiting for replay and ACK by a different pod"
    while True:
        remaining(deadline, message)
        ack = db.exchange(sql, min(deadline, time.monotonic() + 15))
        if ack is not None:
            require(valid_ack(ack, row, end_ns), "Invalid same-generation recovery ACK")
            return ack
        time.sleep(min(0.5, remaining(deadline, message)))


def run(site, pods, values, start_ns, end_ns):
    require(len(pods) == 3 and all(POD.fullmatch(pod) for pod in pods), "Unexpected ready API pods")
    now = time.monotonic()
    now_ns = time.time_ns()
    require(start_ns <= now_ns < end_ns, "Pod interruption is outside the registration window")
    window_deadline = now + (end_ns - now_ns) / NS

    with interruptible():
        with observation(site.database_command()) as db:
            row, lease_deadline = capture(db, pods, values, start_ns, end_ns,
                                          min(now + CAPTURE_SECONDS, window_deadline))
            lease_deadline = min(window_deadline, lease_deadline)
            # Allow the recheck and its rollback to use the same lease deadline.
            delete_started, timestamps = stop_pod(site, row["pod"], pods[row["pod"]], lease_deadline - 0.5)
            row.update(timestamps)
            require(db.exchange(RELEASE_SQL, lease_deadline) is True,
                    "The selected binding lease was lost before the occupied pod stopped")
            deadline = min(delete_started + RECOVERY_SECONDS, window_deadline)
            replay = recover(db, row, deadline, end_ns)

        message = "Timeout waiting for three ready API endpoints after replacement"
        while True:
            remaining(deadline, message)
            replacement = site.ready(3)
            remaining(deadline, message)
            if replacement:
                break
            time.sleep(min(2, remaining(deadline, message)))
    ready_at_ns = time.time_ns()
    require(ready_at_ns < end_ns and ready_at_ns - row["delete_started_at_ns"] <= RECOVERY_SECONDS * NS
            and row["pod"] not in replacement and len(pods.items() & replacement.items()) == 2
            and replay["worker"] in replacement and len(set(replacement.values()) - set(pods.values())) == 1,
            "Expected only the busy pod to change within the recovery window")
    return row, replay, replacement, ready_at_ns
