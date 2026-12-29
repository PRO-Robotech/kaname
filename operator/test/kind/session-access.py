# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Observe effective grants and their sources through all ready API replicas."""

from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
from http.client import HTTPException
from importlib import import_module
import json
import re
import secrets
import select
import subprocess
import sys
import time
from urllib.parse import urlencode

journey = import_module("session-journey")
rights = import_module("binding-rights")
require = journey.require

PODS = {"B2", "C", "A2"}
DENIED = {(403, 7), (404, 5)}
TTL_SECONDS = 310  # Create requires at least five minutes of future validity.
PROJECTS = "/iam/v1/projects"
ACCOUNTS = "/iam/v1/accounts"
BINDINGS = "/iam/v1/accessBindings"

# Effective access and exact provenance for the same synthetic grant recipient.
CHECKPOINTS = {
    "baseline": (False, ()),
    "direct": (True, ("DIRECT",)),
    "account_suspended": (False, None),
    "account_resumed": (True, ("DIRECT",)),
    "two_sources": (True, ("DIRECT", "GROUP")),
    "group_only": (True, ("GROUP",)),
    "member_removed": (False, ()),
    "member_restored": (True, ("GROUP",)),
    "last_source_deleted": (False, ()),
    "ttl_before_expiry": (True, ("DIRECT",)),
    "ttl_expired_before_cleanup": (False, None),
    "ttl_denied_after_barrier": (False, None),
}


def resource_id(value, prefix):
    require(isinstance(value, str) and re.fullmatch(prefix + r"[a-z0-9]{17}", value),
            "Invalid identity in the AA-07 fixture")
    return value


def request(pod, step, method, path, bearer, *, body=None):
    try:
        return pod.front.json(method, path, bearer, body=body)
    except (OSError, HTTPException, rights.CheckFailed) as error:
        raise journey.Failed(f"AA-07 {step} on {pod.alias} has no valid HTTPS response") from error


def ok(pod, step, path, bearer):
    status, document = request(pod, step, "GET", path, bearer)
    require(status == 200, f"AA-07 {step} on {pod.alias} returned HTTP {status}")
    return document


def project_http(pod, step, project, bearer):
    status, document = request(pod, step, "GET", PROJECTS + "/" + project["id"], bearer)
    if status == 200:
        require(document.get("id") == project["id"] and document.get("accountId") == project["accountId"],
                f"AA-07 {step} on {pod.alias} returned a different protected project")
    else:
        require((status, document.get("code")) in DENIED and "id" not in document and "accountId" not in document,
                f"AA-07 {step} on {pod.alias} returned HTTP {status} without the expected IAM decision")
    return status


def privilege_sources(document, role, account, owner, expected_bindings):
    privileges = document.get("privileges", [])
    require(isinstance(privileges, list) and not document.get("nextPageToken")
            and all(isinstance(row, dict) for row in privileges),
            "AA-07 recipient privileges did not return a complete page")
    rows = [row for row in privileges if row.get("roleId") == role["id"] and row.get("scopeId") == account]
    found = {}
    for row in rows:
        binding = row.get("bindingId")
        require(binding in expected_bindings and binding not in found and row.get("status") == "ACTIVE"
                and row.get("scopeType") == "iam.account" and row.get("scopeId") == account
                and row.get("roleName") == role["name"] and row.get("grantedByUserId") == owner,
                "AA-07 recipient privileges returned an unexpected grant")
        origin, group = expected_bindings[binding]
        require(row.get("derivation") == origin and (row.get("viaGroupId") or "") == group,
                "AA-07 recipient privileges returned incorrect grant provenance")
        found[binding] = origin
    require(found.keys() == expected_bindings.keys(), "AA-07 recipient privileges omitted a grant")
    return tuple(sorted(found.values()))


class Evidence:
    def __init__(self):
        self.checkpoints = {}
        self.ttl_cleanup_pending = False

    def record(self, name, alias, project, neighbor, sources):
        require(name in CHECKPOINTS and alias in PODS,
                "Invalid AA-07 observation")
        self.check(name, alias, project, neighbor, sources)
        replicas = self.checkpoints.setdefault(name, {})
        require(alias not in replicas, "Duplicate AA-07 replica observation")
        replicas[alias] = (project, neighbor, sources)

    @staticmethod
    def check(name, alias, project, neighbor, sources):
        allowed, expected_sources = CHECKPOINTS[name]
        require(type(project) is int and project in ({200} if allowed else {403, 404}),
                f"AA-07 {name} on {alias} returned unexpected effective access (HTTP {project})")
        require(type(neighbor) is int and neighbor in {403, 404},
                f"AA-07 {name} on {alias} did not confirm neighboring account isolation")
        require(sources == expected_sources, f"AA-07 {name} on {alias} did not confirm grant provenance")

    def finish(self):
        require(tuple(self.checkpoints) == tuple(CHECKPOINTS) and self.ttl_cleanup_pending is True,
                "Incomplete AA-07 access evidence")
        result = []
        for name, replicas in self.checkpoints.items():
            require(replicas.keys() == PODS, "Missing AA-07 replica evidence")
            checks = []
            for alias, (project, neighbor, sources) in sorted(replicas.items()):
                self.check(name, alias, project, neighbor, sources)
                checks.append({"pod": alias, "project_http": project, "neighbor_http": neighbor,
                               "direct_sources": sources.count("DIRECT") if sources is not None else None,
                               "group_sources": sources.count("GROUP") if sources is not None else None})
            result.append({"checkpoint": name, "replicas": checks})
        return {"ttl_cleanup_pending": True, "checkpoints": result}


def operation(writer, reader, step, method, path, bearer, body=None):
    measure = method == "POST" and path == BINDINGS
    started_ns = time.monotonic_ns() if measure else None
    status, result = request(writer, step, method, path, bearer, body=body)
    accepted_ns = time.monotonic_ns() if measure else None
    op_id = result.get("id")
    code = result.get("code")
    outcome = f"HTTP {status}" + (f"/RPC {code}" if type(code) is int else "")
    require(status == 200 and isinstance(op_id, str) and re.fullmatch(r"iop[a-z0-9]+", op_id),
            f"AA-07 {step} did not initiate an operation on {writer.alias} ({outcome})")
    deadline = time.monotonic() + 25
    polls = 0
    while time.monotonic() < deadline:
        receipt = ok(reader, step + " operation", "/operations/" + op_id, bearer)
        polls += 1
        require(receipt.get("id") == op_id and type(receipt.get("done")) is bool,
                f"AA-07 {step} did not return a valid operation receipt on {reader.alias}")
        if receipt["done"]:
            error = receipt.get("error")
            code = error.get("code") if isinstance(error, dict) else None
            suffix = f" (RPC {code})" if type(code) is int else ""
            require(error is None and isinstance(receipt.get("response"), dict),
                    f"AA-07 {step} did not complete successfully on {reader.alias}{suffix}")
            if measure:
                rights.report_binding_create_timing("session-access-create-binding", started_ns, accepted_ns, polls)
            print(f"AA-07 {step} confirmed across {writer.alias} and {reader.alias}", file=sys.stderr, flush=True)
            return op_id, receipt["response"]
        time.sleep(0.2)
    raise journey.Failed(f"AA-07 {step} did not complete on {reader.alias}")


def created(writer, reader, collection, bearer, body, query, expected):
    step = "create " + collection
    op_id, result = operation(writer, reader, step, "POST", "/iam/v1/" + collection, bearer, body)
    row = rights.unique_row(reader.front, collection, bearer, query, expected, time.monotonic() + 25)
    require(not result.get("id") or result["id"] == row["id"], f"AA-07 {step} identified a different resource")
    verify_history(reader, step, f"/iam/v1/{collection}/{row['id']}/operations", bearer, op_id, "Create")
    return row


def verify_history(pod, step, path, bearer, op_id, description):
    history = ok(pod, step + " history", path, bearer).get("operations", [])
    require(isinstance(history, list) and any(
        isinstance(row, dict) and row.get("id") == op_id and row.get("description") == description
        and row.get("done") is True and row.get("error") is None for row in history
    ), f"AA-07 {step} did not appear in resource history on {pod.alias}")


# Match only the bounded role-create diagnostics emitted by the Gen1 writer.
ROLE_CREATE_PHASES = {
    "acquire-connection", "wait-snapshot-writers", "open-discovery", "discover-sources", "commit-discovery",
    "open-writer", "prepare-review", "reserve-role", "hold-policy",
    "recheck-roles-and-grants", "final-decision-clock", "authorize", "prepare-effects",
    "apply-effects", "attach-preview", "record-effect", "commit",
}
ROLE_CREATE_SOURCES = {
    "40001": {
        "definition-scope-busy", "definition-scope-changed", "output-reservation-busy",
        "audit-slot-busy", "reconcile-slot-busy", "binding-stage-changed", "role-key-busy",
        "policy-footprint-changed", "policy-guard-missing", "full-policy-population-changed",
        "definition-scope-changed-since-discovery", "binding-population-changed-since-discovery",
        "policy-or-clock-changed", "binding-root-not-refreshed", "projection-busy", "serialization-conflict",
    },
    "40P01": {"deadlock"},
    "P1034": {"authority-restart"},
    "": {"aborted", "commit-rolled-back", "authority-classification-changed", "other"},
}


# Match the bounded ServiceAccount.Create diagnostic in the product writer.
SERVICE_ACCOUNT_CREATE_PHASES = {
    "wait-snapshot-writers",
    "acquire-connection", "reserve-policy-discovery", "open-discovery", "capture-census", "prepare-review",
    "seal-sources", "close-discovery", "open-writer", "validate-intent", "signed-entry", "hold-policy", "prewait",
    "prepare-source-recheck", "recheck-sources", "recheck-role-projections", "recheck-producer-receipts",
    "refresh-policy", "bind-sources", "require-active-effect", "authorize", "apply", "record-effect", "commit",
}
SERVICE_ACCOUNT_CREATE_SOURCES = {
    "40001": {
        "policy-guard-missing", "policy-footprint-changed", "full-policy-population-changed",
        "prepared-entry-changed", "registration-writer-busy", "creation-keys-busy", "event-keys-changed",
        "prewait-changed", "insert-image-changed", "quota-image-changed", "serialization-conflict",
    },
    "40P01": {"deadlock"},
    "P1034": {"authority-restart"},
    "": {"commit-rolled-back", "authority-classification-changed", "aborted", "other"},
}


def create_attempts(document, phases, sources, *, exact_fields=False):
    attempts = document.get("attempts")
    if not isinstance(attempts, list) or len(attempts) != 3:
        return None
    rows = []
    for number, row in enumerate(attempts, start=1):
        if not isinstance(row, dict) or (exact_fields and row.keys() != {"phase", "sqlstate", "source", "elapsed_ns"}):
            return None
        phase, state, source = (row.get(key) for key in ("phase", "sqlstate", "source"))
        elapsed = row.get("elapsed_ns")
        if (not all(type(value) is str for value in (phase, state, source))
                or phase not in phases or source not in sources.get(state, ())
                or type(elapsed) is not int or not 0 <= elapsed < 2**63):
            return None
        rows.append(((number, phase, state, source), elapsed))
    return rows


def role_create_attempts(document):
    return create_attempts(document, ROLE_CREATE_PHASES, ROLE_CREATE_SOURCES)


def service_account_create_attempts(document):
    return create_attempts(document, SERVICE_ACCOUNT_CREATE_PHASES, SERVICE_ACCOUNT_CREATE_SOURCES, exact_fields=True)


def report_create_attempts(installation, pods, since, writer, *, message, parse, heading):
    """Bounded sample by pod function. It cannot establish the cause of a particular operation."""
    deadline = time.monotonic() + 5
    attempted = Counter()
    durations = Counter()
    pods_read = records = invalid = 0
    for pod in pods:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            process = subprocess.run(
                [*installation.kubectl, "logs", "pod/" + pod.name, "-c", "kaname", "--tail=1000",
                 "--since-time=" + since.isoformat(timespec="seconds")],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                timeout=min(remaining, 2), check=False,
            )
        except (OSError, subprocess.SubprocessError, UnicodeError):
            continue
        if process.returncode != 0:
            continue
        pods_read += 1
        for line in process.stdout.splitlines():
            try:
                document = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if not isinstance(document, dict) or document.get("msg") != message:
                continue
            rows = parse(document)
            if rows is None:
                invalid += 1
                continue
            records += 1
            for attempt, elapsed in rows:
                key = (pod is writer, *attempt)
                attempted[key] += 1
                durations[key] += elapsed
    data = {"scope": "pod-window", "operation_correlated": False, "tail_limit": 1000,
            "pods_read": pods_read, "pods_expected": len(pods),
            "records": records, "invalid_records": invalid,
            "attempts": [
                {"writer_pod": origin, "attempt": number, "phase": phase, "sqlstate": state, "source": source,
                 "count": count, "elapsed_ns": durations[origin, number, phase, state, source]}
                for (origin, number, phase, state, source), count in sorted(attempted.items())
            ]}
    print(heading + " " + json.dumps(data, sort_keys=True), file=sys.stderr, flush=True)


def report_role_create_attempts(installation, pods, since, writer):
    report_create_attempts(installation, pods, since, writer, message="role create exhausted transaction attempts",
                           parse=role_create_attempts, heading="AA-07 role create transaction diagnostics")


def report_service_account_create_attempts(installation, pods, since, writer):
    report_create_attempts(installation, pods, since, writer,
                           message="service account create exhausted transaction attempts",
                           parse=service_account_create_attempts, heading="AA-08 service account create transaction diagnostics")


def create_project_read_role(writer, reader, account, bearer, name):
    rules = [{"module": "iam", "resources": ["project"], "verbs": ["get"]}]
    result = created(writer, reader, "roles", bearer, {
        "name": name, "definitionTier": {"tierType": "iam.account", "tierId": account}, "rules": rules,
    }, {"accountId": account, "filter": f'name="{name}"'}, {"name": name, "accountId": account})
    authored = result.get("rules")
    require(isinstance(authored, list) and len(authored) == 1 and isinstance(authored[0], dict)
            and all(authored[0].get(key) == value for key, value in rules[0].items()),
            "AA-07 role did not contain the intended project read rule")
    return result


def grant(writer, reader, account, bearer, project, grant_role, subject_type, subject, **lifetime):
    body = {
        "roleId": grant_role["id"], "scopeType": "iam.account", "scopeId": account,
        "subjects": [{"type": "SUBJECT_TYPE_" + subject_type, "id": subject}],
        "target": {"resources": {"resources": [{"type": "iam.project", "id": project["id"]}]}},
        **lifetime,
    }
    return created(writer, reader, "accessBindings", bearer, body, {"filter": f'role="{grant_role["id"]}"'},
                   {**body, "status": "ACTIVE"})


def delete_grant(writer, reader, owner, account, binding, step):
    op_id, _ = operation(writer, reader, step, "DELETE", BINDINGS + "/" + binding, owner)
    verify_history(reader, step, ACCOUNTS + "/" + account + "/operations:all", owner, op_id, "Delete")


def checked_group_change(writer, reader, owner, group, reader_id, action, present):
    path = "/iam/v1/groups/" + group
    member = {"memberType": "user", "memberId": reader_id}
    op_id, _ = operation(writer, reader, action, "POST", path + ":" + action, owner, member)
    verify_history(reader, action, path + "/operations", owner, op_id, "AddMember" if present else "RemoveMember")
    document = ok(reader, action + " membership read", path + ":listMembers", owner)
    rows = document.get("members", [])
    require(isinstance(rows, list) and not document.get("nextPageToken")
            and len(rows) == int(present)
            and all(isinstance(row, dict) and all(row.get(key) == value for key, value in member.items())
                    and row.get("addedAt") for row in rows),
            f"AA-07 {action} did not commit the expected membership")


def owned_account(identity):
    accounts = [row.get("accountId") for row in identity.get("accounts", []) if "owner" in row.get("roles", [])]
    require(len(accounts) == 1, "AA-07 expected one personal account for the synthetic neighbor")
    return resource_id(accounts[0], "acc")


def person(pods, env, mailbox, email):
    b, c, d = pods
    user, session = journey.register_and_verify(b, c, d, mailbox, email, secrets.token_urlsafe(32))
    code = journey.authorization(c, "user authorization", env, session)
    bearer, _ = journey.pair(journey.token(d, "user exchange", env, code))
    identity = journey.read_identity(b, "ordinary user identity", bearer, user, email)
    return bearer, user, identity


def supervisor(pods, env):
    bearer, _ = supervisor_login(pods, env)
    return bearer


def supervisor_login(pods, env):
    b, c, d = pods
    email, password, secret = (env.get(k) for k in (
        "cloudSupervisorEmail", "cloudSupervisorPassword", "cloudSupervisorTotpSecret"))
    require(all(isinstance(value, str) and value for value in (email, password, secret)),
            "AA-07 own installation has no seeded platform operator")
    context = journey.form(b, "operator login form", "login")
    initial = journey.issued(journey.submit(c, "operator password login", journey.LOGIN, context,
                                            email=email, password=password))
    context = journey.form(d, "operator step-up form", "step-up", initial)
    remaining = journey.TOTP_STEP_S - time.time() % journey.TOTP_STEP_S
    if remaining < 2:
        time.sleep(remaining + 0.1)
    code = journey.totp(secret, int(time.time()) // journey.TOTP_STEP_S)
    reply = journey.submit(b, "operator TOTP step-up", journey.STEP_UP, context, method="totp", code=code)
    session = journey.issued(reply, level="2")
    require(session != initial, "AA-07 operator step-up did not rotate the login session")
    code = journey.authorization(d, "operator authorization", env, session)
    bearer, _ = journey.pair(journey.token(b, "operator exchange", env, code))
    identity = ok(c, "platform operator identity", journey.ME, bearer)
    claims = journey.token_claims(bearer)
    require(identity.get("systemAdmin") is True and identity.get("email") == email
            and identity.get("userId") == claims.get("sub") and str(claims.get("acr")) == "2",
            "AA-07 did not authenticate a fresh level-two platform operator")
    c.record("platform operator identity", 200)
    return bearer, session


def check_suspension(pods, bearer, account, suspended, revision):
    path = ACCOUNTS + "/" + account + "/suspensionStatus"
    for pod in pods:
        state = ok(pod, "account suspension status", path, bearer)
        require(state.get("accountId") == account and state.get("suspended") is suspended
                and state.get("revision") == str(revision) and bool(state.get("changedAt")) == (revision > 0),
                f"AA-07 account suspension status differs on {pod.alias}")


def expiry_state(installation, binding):
    return installation.query(f"""
        SELECT json_build_object('active',status='ACTIVE',
            'seconds',extract(epoch FROM expires_at-clock_timestamp()))
        FROM kaname.access_bindings WHERE id='{binding}';
    """)


@contextmanager
def delay_expiry_cleanup(installation, binding):
    """Hold only the fixture binding so workers cannot claim its expired row."""
    with subprocess.Popen(installation.database_command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, text=True) as db:
        def query(sql):
            require(db.poll() is None, "AA-07 TTL cleanup barrier ended prematurely")
            db.stdin.write(sql + "\n")
            db.stdin.flush()
            require(select.select([db.stdout], [], [], 10)[0], "AA-07 TTL cleanup barrier did not respond")
            row = db.stdout.readline()
            require(row, "AA-07 TTL cleanup barrier connection closed")
            return json.loads(row)

        try:
            # Readers are unaffected. The worker uses FOR UPDATE SKIP LOCKED.
            state = query(f"""
                BEGIN;
                SET LOCAL idle_in_transaction_session_timeout='45s';
                SET LOCAL statement_timeout='3s';
                SELECT json_build_object('active',status='ACTIVE',
                    'seconds',extract(epoch FROM expires_at-clock_timestamp()))
                FROM kaname.access_bindings WHERE id='{binding}' FOR UPDATE NOWAIT;
            """)
            require(state and state["active"] is True and 0 < state["seconds"] <= 20,
                    "AA-07 did not hold the active TTL grant before its deadline")
            yield state["seconds"]
            after = query(f"""
                SELECT json_build_object('active',status='ACTIVE','elapsed',expires_at<=clock_timestamp(),
                    'claimed',EXISTS(SELECT 1 FROM kaname.binding_expiry_attempt WHERE binding_id='{binding}'))
                FROM kaname.access_bindings WHERE id='{binding}';
            """)
            require(after == {"active": True, "elapsed": True, "claimed": False},
                    "AA-07 TTL probe did not observe a physically active, unclaimed and expired grant")
        finally:
            db.stdin.close()  # Ending the session releases the row even if the HTTP probe fails.
            try:
                db.wait(timeout=12)
            except subprocess.TimeoutExpired:
                db.kill()
                db.wait(timeout=5)
                raise journey.Failed("AA-07 TTL cleanup barrier did not close") from None


def run(pods, env, mailbox, installation, phase, account, owner, owner_id):
    b, c, d = pods
    suffix = secrets.token_hex(6)
    serving = {pod: pod.instance_id() for pod in pods}
    phase("aa07_identities")
    reader_email = f"aa07-recipient-{suffix}@kaname.example.test"
    reader, reader_id, reader_identity = person(pods, env, mailbox, reader_email)
    neighbor, neighbor_id, neighbor_identity = person(pods, env, mailbox, f"aa07-neighbor-{suffix}@kaname.example.test")
    neighbor_account = owned_account(neighbor_identity)
    require(len({reader_id, neighbor_id, owner_id}) == 3
            and len({account, neighbor_account, owned_account(reader_identity)}) == 3,
            "AA-07 actors and accounts must be distinct")

    def default_project(pod, bearer, home):
        return rights.unique_row(pod.front, "projects", bearer, {
            "accountId": home, "filter": 'name="default"',
        }, {"accountId": home, "name": "default"}, time.monotonic() + 25)

    # Registration already created both protected projects.
    target = default_project(c, owner, account)
    control = default_project(d, neighbor, neighbor_account)
    for pod in pods:
        require(project_http(pod, "target owner control", target, owner) == 200
                and project_http(pod, "neighbor owner control", control, neighbor) == 200,
                "AA-07 owner controls did not read both protected resources")

    role_started = datetime.now(timezone.utc)
    try:
        grant_role = create_project_read_role(c, d, account, owner, "aa07_read_" + suffix)
    except journey.Failed:
        report_role_create_attempts(installation, pods, role_started, c)
        raise
    evidence = Evidence()
    privilege_path = BINDINGS + ":listSubjectPrivileges?" + urlencode({
        "subjectType": "user", "subjectId": reader_id, "pageSize": 1000,
    })

    def probe(name, bindings, *, may_materialize=False):
        deadline = time.monotonic() + 25
        failures = []
        for pod in pods:
            try:
                status = project_http(pod, name, target, reader)
                while may_materialize and status != 200 and time.monotonic() < deadline:
                    time.sleep(0.2)
                    status = project_http(pod, name, target, reader)
                neighbor_status = project_http(pod, name + " neighbor", control, reader)
                sources = None
                if bindings is not None:
                    sources = privilege_sources(ok(pod, "recipient privileges", privilege_path, reader),
                                                grant_role, account, owner_id, bindings)
                evidence.record(name, pod.alias, status, neighbor_status, sources)
            except journey.Failed as error:
                failures.append(f"{name} on {pod.alias}: {error}")
        require(not failures, " | ".join(failures))
        print(f"AA-07 {name} verified on all ready API replicas", file=sys.stderr, flush=True)

    _, result = operation(b, c, "invite existing recipient", "POST", "/iam/v1/memberships", owner,
                          {"accountId": account, "email": reader_email})
    require(not result.get("userId") or result["userId"] == reader_id,
            "AA-07 invitation identified a different recipient")
    membership_path = ACCOUNTS + "/" + account + "/memberships?" + urlencode({"filter": f'userId="{reader_id}"'})
    membership = ok(c, "recipient account membership", membership_path, owner)
    rows = membership.get("memberships", [])
    require(isinstance(rows, list) and len(rows) == 1 and not membership.get("nextPageToken")
            and rows[0].get("userId") == reader_id and rows[0].get("accountId") == account
            and rows[0].get("state") == "ACTIVE", "AA-07 invitation did not create an active membership")
    probe("baseline", {})
    direct = grant(b, d, account, owner, target, grant_role, "USER", reader_id)["id"]
    direct_sources = {direct: ("DIRECT", "")}
    probe("direct", direct_sources, may_materialize=True)

    phase("aa07_operator")
    operator = supervisor(pods, env)
    account_path = ACCOUNTS + "/" + account
    suspend = {"reason": "REASON_ABUSE", "idempotencyKey": "aa07-stop-" + suffix}
    check_suspension(pods, owner, account, False, 0)
    status, refused = request(d, "tenant tried operator transition", "POST", account_path + ":suspend", owner, body=suspend)
    require((status, refused.get("code")) == (403, 7) and "id" not in refused,
            "AA-07 tenant owner did not receive the platform authority refusal")
    check_suspension(pods, owner, account, False, 0)
    operation(b, c, "suspend fixture account", "POST", account_path + ":suspend", operator, suspend)
    try:
        check_suspension(pods, owner, account, True, 1)
        probe("account_suspended", None)
    finally:
        operation(d, b, "resume fixture account", "POST", account_path + ":resume", operator, {
            "reason": "REASON_ABUSE_RESOLVED", "idempotencyKey": "aa07-resume-" + suffix, "expectedRevision": "1",
        })
    check_suspension(pods, owner, account, False, 2)
    probe("account_resumed", direct_sources)
    group_name = "aa07-" + suffix
    group = resource_id(created(c, b, "groups", owner, {"accountId": account, "name": group_name},
                                  {"accountId": account}, {"accountId": account, "name": group_name})["id"], "grp")
    checked_group_change(c, d, owner, group, reader_id, "addMember", True)
    indirect = grant(d, b, account, owner, target, grant_role, "GROUP", group)["id"]
    group_sources = {indirect: ("GROUP", group)}
    probe("two_sources", direct_sources | group_sources)
    delete_grant(c, d, owner, account, direct, "delete direct source")
    probe("group_only", group_sources)
    checked_group_change(d, b, owner, group, reader_id, "removeMember", False)
    probe("member_removed", {})
    checked_group_change(b, c, owner, group, reader_id, "addMember", True)
    probe("member_restored", group_sources, may_materialize=True)

    delete_grant(d, c, owner, account, indirect, "delete last group source")
    probe("last_source_deleted", {})

    expires = datetime.fromtimestamp(int(time.time()) + TTL_SECONDS, timezone.utc).isoformat().replace("+00:00", "Z")
    ttl = grant(c, d, account, owner, target, grant_role, "USER", reader_id, expiresAt=expires)
    ttl_id = resource_id(ttl["id"], "acb")
    state = expiry_state(installation, ttl_id)
    require(state and state["active"] is True and 0 < state["seconds"] <= TTL_SECONDS,
            "AA-07 fixtures did not finish before the TTL boundary")
    print("AA-07 waiting for the public grant's five-minute TTL", file=sys.stderr, flush=True)
    time.sleep(max(0, state["seconds"] - 12))
    with delay_expiry_cleanup(installation, ttl_id) as seconds:
        start = time.monotonic()
        probe("ttl_before_expiry", {ttl_id: ("DIRECT", "")})
        remaining = seconds - (time.monotonic() - start)
        require(remaining > 0, "AA-07 pre-expiry probes did not fit before the TTL boundary")
        time.sleep(remaining + 0.2)
        failures = journey.collect_failures((lambda: probe("ttl_expired_before_cleanup", None),))
    require(not failures, "AA-07 TTL cleanup was blocked | " + " | ".join(failures))
    evidence.ttl_cleanup_pending = True
    probe("ttl_denied_after_barrier", None)
    require(all(pod.instance_id() == instance for pod, instance in serving.items())
            and installation.ready(3) == {pod.name: pod.uid for pod in pods},
            "AA-07 the ready replica set changed during the access checks")
    return evidence
