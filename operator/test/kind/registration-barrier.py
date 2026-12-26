# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Observe overlapping real registrations and a duplicate on own Kind."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.cookies import CookieError, SimpleCookie
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time

CSRF = "/iam/v1/auth/csrf"
REGISTER = "/iam/v1/auth/register"
LOGIN = "/iam/v1/auth/login"
SESSIONS = "/iam/v1/auth/sessions"
FORM = "kaname_form"
SESSION = "kaname_session"
WAIT_SECONDS = 8
RELEASE_SECONDS = 0.3
REFUSAL = ("registration refused; if this address is already yours, sign in or recover access; "
           "if you were invited, ask an account administrator to invite again; otherwise try again later")
EFFECTS = {
    "identity", "account", "project", "owner_binding", "project_binding", "effective_owner",
    "effective_project_admin", "reconcile", "password", "session", "audit", "verification", "mail",
}
USER_ID = re.compile(r"usr[a-z0-9]{17}")


class RegistrationBarrierFailed(ValueError):
    """A failure safe for CI diagnostics."""


def require(condition, message):
    if not condition:
        raise RegistrationBarrierFailed(message)


def wait_for(description, check, *, deadline):
    while time.monotonic() < deadline:
        result = check()
        remaining = deadline - time.monotonic()
        if result and remaining > 0:
            return result
        time.sleep(max(0, min(0.05, remaining)))
    raise RegistrationBarrierFailed("Timed out observing " + description)


def cookie(headers, name):
    matches = []
    for header in headers:
        if header.startswith(name + "="):
            try:
                parsed = SimpleCookie(header).get(name)
            except CookieError:
                return None
            if parsed and parsed.value and parsed["secure"] and parsed["httponly"] and not parsed["domain"]:
                matches.append(parsed.value)
    return matches[0] if len(matches) == 1 else None


def response_object(raw, step):
    try:
        doc = json.loads(raw)
    except (ValueError, RecursionError):
        raise RegistrationBarrierFailed(step + " returned malformed JSON") from None
    require(isinstance(doc, dict), step + " did not return an object")
    return doc


def form(lane, verb):
    status, headers, raw = lane.ask("GET", f"{CSRF}?form={verb}")
    require(status == 200, f"AA-03 {verb} form returned HTTP {status}")
    token = response_object(raw, verb + " form").get("csrfToken")
    context = cookie(headers, FORM)
    require(context and isinstance(token, str) and token, f"AA-03 {verb} form is incomplete")
    return context, token


def submit(lane, path, challenge, email, password):
    context, csrf = challenge
    return lane.ask("POST", path, body={"csrfToken": csrf, "email": email, "password": password},
                    cookies={FORM: context})


def issued(reply, email, challenge, step):
    status, headers, raw = reply
    require(status == 200, f"{step} returned HTTP {status}, expected 200")
    doc = response_object(raw, step)
    user, session = doc.get("user"), doc.get("session")
    user_id = user.get("id") if isinstance(user, dict) else None
    bearer, next_form = cookie(headers, SESSION), cookie(headers, FORM)
    require(isinstance(user_id, str) and USER_ID.fullmatch(user_id) and user.get("email") == email
            and isinstance(session, dict) and session.get("emailVerified") is False
            and session.get("assuranceLevel") == "1" and bearer and next_form and next_form != challenge[0],
            step + " did not issue the expected unverified identity and session")
    return user_id, bearer


def refused(reply, status, code, step, *, reason=None, message=None):
    actual, headers, raw = reply
    require(actual == status, f"{step} returned HTTP {actual}, expected {status}")
    doc = response_object(raw, step)
    details = doc.get("details", [])
    # Even a malformed or insecure session cookie on a refusal is an error.
    require(doc.get("code") == code and "user" not in doc and "session" not in doc
            and not any(h.startswith(SESSION + "=") for h in headers)
            and (message is None or (doc.get("message") == message and set(doc) == {"code", "message", "details"}))
            and (reason is None or (isinstance(details, list) and len(details) == 1
                                   and isinstance(details[0], dict) and details[0].get("reason") == reason
                                   and set(details[0]) == {"@type", "reason", "domain"}
                                   and details[0]["@type"] == "type.googleapis.com/google.rpc.ErrorInfo")),
            step + " did not return the expected public refusal")


class CommitBarrier:
    def __init__(self, installation, pod_ips):
        self.installation = installation
        self.pod_ips = pod_ips
        token = secrets.token_hex(12)
        self.name = "kaname_ci_aa03_" + token
        self.addresses = tuple(f"aa03-{token}-{slot}@kaname.example.test" for slot in ("a", "b"))
        self.namespace = 1_500_000_000 + secrets.randbelow(500_000_000)

    def install(self):
        sql = Path(__file__).with_suffix(".sql").read_text(encoding="utf-8")
        for name, value in (("fixture", self.name), ("email_a", self.addresses[0]), ("email_b", self.addresses[1]),
                            ("lock_namespace", str(self.namespace))):
            sql = sql.replace(f"@{name}@", value)
        self.installation.query(sql)

    def clean(self):
        # Also release the uniquely named admin connection if the local
        # kubectl process died before closing its server-side stdin.
        released = self.installation.query(f"""
            SELECT coalesce(jsonb_agg(pg_terminate_backend(pid, 3000)), '[]'::jsonb)
            FROM pg_stat_activity WHERE application_name IN ('{self.name}', '{self.name}_writer')
                AND usename = 'postgres' AND client_addr IS NULL AND datname = current_database();
        """)
        require(all(value is True for value in released), "Kind registration holder did not release its locks")
        self.installation.query(f"""
            BEGIN;
            SET LOCAL lock_timeout = '2s';
            DROP TRIGGER IF EXISTS {self.name} ON kaname.issued_user_ids;
            DROP FUNCTION IF EXISTS {self.name}.pause();
            DROP FUNCTION IF EXISTS {self.name}.effects(text);
            DROP SCHEMA IF EXISTS {self.name};
            COMMIT;
        """)
        cleared = self.installation.query(f"""
            SELECT to_json(to_regnamespace('{self.name}') IS NULL
                AND NOT EXISTS (SELECT FROM pg_trigger WHERE tgname = '{self.name}')
                AND NOT EXISTS (SELECT FROM pg_locks WHERE locktype = 'advisory'
                                AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
                                AND classid = {self.namespace}::oid AND objid IN (1, 2) AND objsubid = 2)
                AND NOT EXISTS (SELECT FROM pg_stat_activity WHERE application_name IN ('{self.name}', '{self.name}_writer')));
        """)
        require(cleared is True, "Kind registration fixture was not removed")

    @contextmanager
    def hold(self, deadline):
        # The savepoint owns both address gates. The outer transaction owns
        # both COMMIT slots and can release them in a single rollback.
        holder = subprocess.Popen(self.installation.database_command(), bufsize=0, stdin=subprocess.PIPE,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            os.set_blocking(holder.stdin.fileno(), False)
            observe_until = deadline - RELEASE_SECONDS
            milliseconds = int((observe_until - time.monotonic()) * 1000)
            require(milliseconds > 0, "Kind registration holder missed its deadline")
            self.send(holder, f"""
                SET application_name = '{self.name}';
                BEGIN;
                SELECT clock_timestamp() + interval '{milliseconds} milliseconds' AS release_at \\gset
                {self.holder_timeout()}
                SELECT pg_advisory_xact_lock({self.namespace}, 1);
                SELECT pg_advisory_xact_lock({self.namespace}, 2);
                SAVEPOINT arrivals;
                SELECT pg_advisory_xact_lock(1262569343, hashtext('email:{self.addresses[0]}'));
                SELECT pg_advisory_xact_lock(1262569343, hashtext('email:{self.addresses[1]}'));
            """)
            wait_for("both test locks held by the fixture", lambda: self.holding(holder, observe_until),
                     deadline=observe_until)
            yield holder
        except BaseException as failure:
            try:
                self.release(holder, deadline)
            except RegistrationBarrierFailed as release_failure:
                failure.add_note(str(release_failure))
            raise
        else:
            self.release(holder, deadline)

    @staticmethod
    def holder_timeout():
        # psql keeps release_at across ROLLBACK TO. Recompute the remaining
        # idle budget on the DB clock since each new statement resets it.
        return """
            WITH remaining AS (
                SELECT greatest(1, floor(extract(epoch FROM :'release_at'::timestamptz
                                                 - clock_timestamp()) * 1000)::int)::text AS ms)
            SELECT set_config('lock_timeout', ms, true),
                   set_config('idle_in_transaction_session_timeout', ms, true)
            FROM remaining;
        """

    @staticmethod
    def send(holder, sql):
        require(holder.poll() is None, "Kind registration lock holder exited before release")
        command = sql.encode("ascii")
        try:
            sent = holder.stdin.write(command)
        except BrokenPipeError:
            raise RegistrationBarrierFailed("Kind registration lock holder disconnected") from None
        require(sent == len(command), "Could not send the complete command to the Kind registration lock holder")

    def open_arrivals(self, holder):
        self.send(holder, "ROLLBACK TO SAVEPOINT arrivals;\n" + self.holder_timeout())

    @staticmethod
    def release(holder, deadline):
        try:
            holder.communicate(b"ROLLBACK;\n", timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            holder.kill()
            holder.stdin.close()
            holder.poll()
            raise RegistrationBarrierFailed("Kind registration lock holder exceeded the release deadline") from None
        require(holder.returncode == 0, "Kind registration lock holder did not confirm rollback")

    def holding(self, holder, deadline):
        require(holder.poll() is None, "Kind registration lock holder exited before registration")
        return self.installation.query(f"""
            SELECT to_json(count(*) = 2 AND count(DISTINCT l.pid) = 1 AND bool_and((
                SELECT count(*)=2 FROM pg_locks early WHERE early.pid=l.pid AND early.locktype='advisory'
                  AND early.classid=1262569343 AND early.objsubid=2 AND early.mode='ExclusiveLock'
                  AND early.granted AND early.objid IN (
                    (hashtext('email:{self.addresses[0]}')::bigint & 4294967295)::oid,
                    (hashtext('email:{self.addresses[1]}')::bigint & 4294967295)::oid))))
            FROM pg_locks l JOIN pg_stat_activity a USING (pid)
            WHERE {self.key_filter("l")} AND l.granted AND a.usename = 'postgres'
                AND a.application_name = '{self.name}' AND a.client_addr IS NULL
                AND a.state = 'idle in transaction';
        """, deadline=deadline)

    def arrived(self, futures, deadline):
        require(not any(request.done() for request in futures), "Registration finished before the address gate")
        snapshot = self.installation.query(f"""
            WITH expected(slot,key) AS (VALUES (1,hashtext('email:{self.addresses[0]}')),
                                                (2,hashtext('email:{self.addresses[1]}'))),
            arrivals AS (
                SELECT e.slot, w.pid, host(a.client_addr) AS source, a.xact_start
                FROM expected e JOIN pg_locks w ON w.objid=(e.key::bigint & 4294967295)::oid
                JOIN pg_stat_activity a USING (pid)
                JOIN pg_stat_activity h ON pg_blocking_pids(w.pid)=ARRAY[h.pid]
                WHERE w.locktype='advisory' AND w.classid=1262569343 AND w.objsubid=2
                    AND w.mode='ExclusiveLock' AND NOT w.granted AND w.database=a.datid
                    AND a.datname=current_database() AND a.usename='kaname_runtime'
                    AND h.usename='postgres' AND h.application_name='{self.name}' AND h.client_addr IS NULL
                    AND NOT EXISTS (SELECT FROM pg_locks r WHERE r.pid=w.pid AND {self.root_filter("r")})
            )
            SELECT jsonb_build_object(
                'arrivals', coalesce((SELECT jsonb_agg(to_jsonb(a) ORDER BY a.slot) FROM arrivals a), '[]'::jsonb),
                'writer_waiting', EXISTS (SELECT FROM pg_locks w WHERE {self.root_filter("w")}
                                          AND w.mode='ExclusiveLock' AND NOT w.granted));
        """, deadline=deadline)
        arrivals = snapshot["arrivals"]
        if [row["source"] for row in arrivals] != self.pod_ips:
            return False
        require([row["slot"] for row in arrivals] == [1, 2] and arrivals[0]["pid"] != arrivals[1]["pid"]
                and all(row["xact_start"] for row in arrivals),
                "The address arrivals did not identify two distinct registration transactions")
        require(type(snapshot["writer_waiting"]) is bool, "Invalid authority writer observation at the address gate")
        # Neither registration has requested the root. A writer already in
        # that queue precedes both and can proceed while the COMMIT slots stay closed.
        if snapshot["writer_waiting"]:
            print("An exclusive authority writer was queued before both registrations requested shared admission",
                  file=sys.stderr)
        return arrivals

    @staticmethod
    def root_filter(table):
        return (f"{table}.locktype = 'advisory' AND {table}.database = "
                "(SELECT oid FROM pg_database WHERE datname = current_database()) "
                f"AND {table}.classid = 1262569283 AND {table}.objid = 0 AND {table}.objsubid = 2")

    def key_filter(self, table):
        return (f"{table}.locktype = 'advisory' AND {table}.database = "
                "(SELECT oid FROM pg_database WHERE datname = current_database()) "
                f"AND {table}.classid = {self.namespace}::oid AND {table}.objid IN (1, 2) "
                f"AND {table}.objsubid = 2 AND {table}.mode = 'ExclusiveLock'")

    def queue_writer(self, deadline):
        # The transaction ends as soon as its lock request succeeds. It
        # never holds the root while waiting for the fixture or for HTTP.
        return self.installation.query(f"""
            SET application_name = '{self.name}_writer';
            SELECT to_json(true) FROM pg_advisory_xact_lock(1262569283, 0);
        """, deadline=deadline)

    def observe(self, deadline):
        a, b = self.addresses
        return self.installation.query(f"""
            WITH roots AS MATERIALIZED (
                SELECT pid, mode, granted FROM pg_locks l WHERE {self.root_filter("l")}
            ), waits AS (
                SELECT w.objid::integer AS slot, w.pid, host(a.client_addr) AS source, a.xact_start
                FROM pg_locks w JOIN pg_stat_activity a USING (pid)
                JOIN pg_locks h USING (locktype, database, classid, objid, objsubid)
                JOIN pg_stat_activity fixture ON fixture.pid = h.pid
                WHERE {self.key_filter("w")} AND NOT w.granted AND h.granted
                    AND fixture.usename = 'postgres' AND fixture.application_name = '{self.name}'
                    AND fixture.client_addr IS NULL AND h.pid = ANY(pg_blocking_pids(w.pid))
                    AND a.usename = 'kaname_runtime' AND a.wait_event_type = 'Lock' AND a.wait_event = 'advisory'
                    AND lower(trim(a.query)) = 'commit'
                    AND EXISTS (SELECT FROM roots r WHERE r.pid=w.pid AND r.mode='ShareLock' AND r.granted)
            ), admissions AS MATERIALIZED (
                SELECT e.slot, r.granted,
                       jsonb_build_object('slot', e.slot, 'pid', address.pid, 'source', host(a.client_addr),
                                          'xact_start', a.xact_start) AS registration,
                       CASE WHEN NOT r.granted THEN pg_blocking_pids(address.pid) END AS blockers
                FROM (VALUES (1, hashtext('email:{a}')), (2, hashtext('email:{b}'))) e(slot,key)
                JOIN pg_locks address ON address.objid=(e.key::bigint & 4294967295)::oid
                JOIN pg_stat_activity a USING (pid)
                JOIN roots r USING (pid)
                WHERE address.locktype='advisory' AND address.database=a.datid AND a.datname=current_database()
                    AND address.classid=1262569343 AND address.objsubid=2
                    AND address.mode='ExclusiveLock' AND address.granted AND a.usename='kaname_runtime'
                    AND r.mode='ShareLock'
            ), duplicates AS (
                SELECT w.pid, host(a.client_addr) AS source
                FROM pg_locks w JOIN pg_stat_activity a USING (pid)
                JOIN pg_locks h USING (locktype, database, classid, objid, objsubid)
                JOIN waits first ON first.slot = 1 AND first.pid = h.pid
                WHERE w.locktype = 'advisory' AND w.database = (SELECT oid FROM pg_database WHERE datname = current_database())
                    AND w.classid = 1262569343::oid AND w.objsubid = 2
                    AND w.objid = (hashtext('email:{a}')::bigint & 4294967295)::oid
                    AND w.mode = 'ExclusiveLock' AND h.mode = 'ExclusiveLock'
                    AND NOT w.granted AND h.granted AND pg_blocking_pids(w.pid) = ARRAY[h.pid]
                    AND EXISTS (SELECT FROM pg_locks late WHERE late.pid = first.pid AND late.locktype = 'advisory'
                        AND late.classid = 1262569340 AND late.objid = w.objid AND late.objsubid = 2
                        AND late.mode = 'ExclusiveLock' AND late.granted)
                    AND NOT EXISTS (SELECT FROM roots r WHERE r.pid = w.pid)
                    AND a.usename = 'kaname_runtime' AND a.wait_event_type = 'Lock' AND a.wait_event = 'advisory'
            )
            SELECT jsonb_build_object(
                'admissions', coalesce((
                    SELECT jsonb_agg(to_jsonb(a) - 'slot' ORDER BY a.slot) FROM admissions a
                ), '[]'::jsonb),
                'blocking_writers', coalesce((
                    SELECT jsonb_agg(jsonb_build_object('pid', w.pid, 'blockers', pg_blocking_pids(w.pid)))
                    FROM roots w WHERE w.mode='ExclusiveLock' AND NOT w.granted
                        AND EXISTS (SELECT FROM admissions a WHERE w.pid = ANY(a.blockers))
                ), '[]'::jsonb),
                'queued_writer', EXISTS (
                    SELECT FROM roots w JOIN pg_stat_activity a USING (pid)
                    WHERE NOT w.granted AND w.mode = 'ExclusiveLock'
                        AND a.usename = 'postgres' AND a.client_addr IS NULL AND a.application_name = '{self.name}_writer'
                        AND (SELECT count(*) FROM waits WHERE pid = ANY(pg_blocking_pids(w.pid))) = 2),
                'visible', (SELECT count(*) FROM kaname.users WHERE lower(email) IN ('{a}', '{b}'))
                    + (SELECT count(*) FROM kaname.email_verification_codes WHERE lower(email) IN ('{a}', '{b}'))
                    + (SELECT count(*) FROM kaname.invite_mail_outbox
                       WHERE event_type = 'mail.verification.send' AND lower(payload->>'to') IN ('{a}', '{b}')),
                'waits', coalesce((SELECT jsonb_agg(to_jsonb(w) ORDER BY w.slot) FROM waits w), '[]'::jsonb),
                'duplicates', coalesce((SELECT jsonb_agg(to_jsonb(d)) FROM duplicates d), '[]'::jsonb)
            );
        """, deadline=deadline)

    def commits_wait(self, futures, arrivals, deadline, *, expect_duplicate, writer=None):
        if writer is not None and writer.done():
            writer.result()
            raise RegistrationBarrierFailed("The queued writer completed before release")
        for future in futures:
            if future.done():
                status, _, _ = future.result()
                raise RegistrationBarrierFailed(f"Registration returned HTTP {status} before the Kind barrier was released")
        snapshot = self.observe(deadline)
        return (observed_waits(snapshot, arrivals, expect_duplicate)
                and (writer is None or snapshot["queued_writer"] is True))

    def committed(self, identities):
        rows = self.installation.query(f"""
            SELECT jsonb_build_array({self.name}.effects('{self.addresses[0]}'),
                                     {self.name}.effects('{self.addresses[1]}'));
        """)
        require_committed(rows, identities)


def observed_waits(snapshot, arrivals, expect_duplicate):
    require(snapshot["visible"] == 0, "Registration became visible before its Kind commit barrier was released")
    waits, duplicates = snapshot["waits"], snapshot["duplicates"]
    admissions = snapshot["admissions"]
    require(len(waits) <= 2 and len(admissions) <= 2 and len(duplicates) <= 1,
            "Unexpected waiters at the Kind registration barrier")
    for row in (*waits, *(a["registration"] for a in admissions)):
        require(row["slot"] in (1, 2) and row == arrivals[row["slot"] - 1],
                "The registration transaction or Pod changed after the Kind address gate")
    granted = {row["pid"] for row in waits}
    granted.update(a["registration"]["pid"] for a in admissions if a["granted"])
    writer_blockers = {row["pid"]: row["blockers"] for row in snapshot["blocking_writers"]}
    for admission in admissions:
        if admission["granted"]:
            continue
        peers = granted - {admission["registration"]["pid"]}
        if any(peers.intersection(writer_blockers.get(pid, ())) for pid in admission["blockers"]):
            raise RegistrationBarrierFailed(
                "An exclusive authority writer queued between the two shared admissions: "
                "one registration holds the shared root and the other waits behind the writer"
            )
    if len(waits) != 2:
        return False
    pids = {row["pid"] for row in waits}
    require([row["slot"] for row in waits] == [1, 2] and len(pids) == 2,
            "The two addresses did not reach distinct database backends")
    if expect_duplicate:
        if not duplicates or snapshot["queued_writer"] is not True:
            return False
        require(duplicates[0]["source"] == arrivals[1]["source"] and duplicates[0]["pid"] not in pids,
                "The duplicate did not wait on its address from the second Pod")
    else:
        require(not duplicates, "A duplicate was observed before its request was sent")
    return True


def require_committed(rows, identities):
    require(len(rows) == 2 and tuple(row["user"] for row in rows) == tuple(identities),
            "Committed identities did not match both public registration replies")
    for coordinate in ("user", "account", "project", "session"):
        ids = {row[coordinate] for row in rows}
        require(None not in ids and "" not in ids and len(ids) == 2,
                "Committed registrations did not establish distinct " + coordinate + " IDs")
    require(all(set(row["effects"]) == EFFECTS and all(value is True for value in row["effects"].values())
                for row in rows), "Committed registrations did not retain one complete set of effects per address")


def serving_identity(installation, pod):
    doc = json.loads(installation.k("get", "pod/" + pod.name, "-o", "json"))
    require(doc["metadata"]["uid"] == pod.uid and not doc["metadata"].get("deletionTimestamp"),
            "A Kind registration Pod was replaced")
    ready = [row.get("containerID") for row in doc["status"].get("containerStatuses", [])
             if row["name"] == "kaname" and row["ready"]]
    require(len(ready) == 1 and ready[0], "The product process for Kind registration was unavailable")
    return str(ip_address(doc["status"]["podIP"])), ready[0]


def validate_evidence(report):
    require(isinstance(report, dict) and type(report.get("schema")) is int and report == {
        "schema": 1,
        "pods": ["A", "B"],
        "registered_http": [200, 200],
        "simultaneous_commit_waiters": 2,
        "queued_writer": True,
        "visible_before_release": 0,
        "duplicate": {"pod": "B", "address_wait": True, "http": 400},
        "effects_per_address": sorted(EFFECTS),
        "unverified_peer_http": [403, 403],
        "duplicate_password_http": 401,
        "winner_password_http": 200,
        "fixture_removed": True,
    } and all(type(report[key]) is int for key in ("simultaneous_commit_waiters", "visible_before_release",
                                                   "duplicate_password_http", "winner_password_http"))
        and report["queued_writer"] is True and report["duplicate"]["address_wait"] is True
        and report["fixture_removed"] is True,
        "Invalid Kind AA-03 registration barrier evidence")


def run(installation, pods):
    first, second = pods[:2]
    ready = installation.ready(3)
    require(ready and [first.alias, second.alias] == ["A", "B"] and first.uid != second.uid
            and first.name != second.name and all(ready.get(pod.name) == pod.uid for pod in (first, second)),
            "The Kind registration test needs distinct current product Pods A and B")
    serving = [serving_identity(installation, pod) for pod in (first, second)]
    require(len({ip for ip, _ in serving}) == len({container for _, container in serving}) == 2,
            "The Kind registration Pods did not identify distinct product processes")
    require(installation.query("""
        SELECT to_json(current_database() = 'kaname' AND current_user = 'postgres' AND NOT pg_is_in_recovery()
            AND current_setting('server_version_num')::int / 10000 = 16);
    """) is True, "The Kind registration fixture needs the isolated PostgreSQL 16 primary")
    lanes = [first.lane, second.lane]
    challenges = [form(lane, "register") for lane in (*lanes, lanes[1])]
    passwords = ["Aa1!" + secrets.token_urlsafe(24) for _ in challenges]
    barrier = CommitBarrier(installation, [ip for ip, _ in serving])
    try:
        barrier.install()
        with ThreadPoolExecutor(max_workers=4) as pool:
            deadline = time.monotonic() + WAIT_SECONDS
            observe_until = deadline - RELEASE_SECONDS
            with barrier.hold(deadline) as holder:
                requests = [pool.submit(submit, lane, REGISTER, challenge, address, password)
                            for lane, challenge, address, password in zip(
                                lanes, challenges[:2], barrier.addresses, passwords[:2], strict=True)]
                arrivals = wait_for("two independent addresses before shared admission",
                                    lambda: barrier.arrived(requests, observe_until), deadline=observe_until)
                barrier.open_arrivals(holder)
                wait_for("both independent registrations at COMMIT",
                         lambda: barrier.commits_wait(requests, arrivals, observe_until, expect_duplicate=False),
                         deadline=observe_until)
                writer = pool.submit(barrier.queue_writer, deadline)
                wait_for("an exclusive writer behind both uncommitted registrations",
                         lambda: barrier.commits_wait(requests, arrivals, observe_until,
                                                      expect_duplicate=False, writer=writer),
                         deadline=observe_until)
                duplicate = pool.submit(submit, lanes[1], REGISTER, challenges[2], barrier.addresses[0].upper(),
                                        passwords[2])
                wait_for("the duplicate address waiter alongside both COMMIT waiters",
                         lambda: barrier.commits_wait((*requests, duplicate), arrivals, observe_until,
                                                      expect_duplicate=True, writer=writer),
                         deadline=observe_until)
            require(writer.result() is True, "The queued writer did not finish after both commits")
            replies = [request.result() for request in requests]
            repeated = duplicate.result()
        created = [issued(reply, email, challenge, "Independent registration")
                   for reply, email, challenge in zip(replies, barrier.addresses, challenges[:2], strict=True)]
        refused(repeated, 400, 9, "Concurrent duplicate registration", reason="REGISTRATION_REFUSED", message=REFUSAL)
        barrier.committed([user for user, _ in created])
    finally:
        barrier.clean()

    peer_replies = [lane.ask("GET", SESSIONS, cookies={SESSION: bearer})
                    for lane, (_, bearer) in zip(reversed(lanes), created, strict=True)]
    for reply in peer_replies:
        refused(reply, 403, 7, "Unverified registration session on peer", reason="EMAIL_NOT_VERIFIED")

    wrong_password = submit(lanes[1], LOGIN, form(lanes[1], "login"), barrier.addresses[0], passwords[2])
    refused(wrong_password, 401, 16, "Duplicate password login on peer")
    winner_form = form(lanes[1], "login")
    right_password = submit(lanes[1], LOGIN, winner_form, barrier.addresses[0], passwords[0])
    user, bearer = issued(right_password, barrier.addresses[0], winner_form, "Winning password login on peer")
    require(user == created[0][0] and bearer != created[0][1],
            "The winning password did not authenticate the single created identity")
    require(serving == [serving_identity(installation, pod) for pod in (first, second)],
            "A product process changed during the Kind registration check")
    report = {
        "schema": 1,
        "pods": [first.alias, second.alias],
        "registered_http": [reply[0] for reply in replies],
        "simultaneous_commit_waiters": 2,
        "queued_writer": True,
        "visible_before_release": 0,
        "duplicate": {"pod": second.alias, "address_wait": True, "http": repeated[0]},
        "effects_per_address": sorted(EFFECTS),
        "unverified_peer_http": [reply[0] for reply in peer_replies],
        "duplicate_password_http": wrong_password[0],
        "winner_password_http": right_password[0],
        "fixture_removed": True,
    }
    validate_evidence(report)
    return report
