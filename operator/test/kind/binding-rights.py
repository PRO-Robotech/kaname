#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Observe an existing selector binding grant and withdraw project access on Kind."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from http.client import HTTPException
import json
import os
import re
import secrets
import ssl
import stat
import sys
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tests" / "authz-fixtures"))
import seed_ceremony as ceremony  # noqa: E402
from seed_login_lane import LaneHttp, Mailbox, Unmet  # noqa: E402

POLL_SECONDS = 0.2
NS_PER_SECOND = 1_000_000_000
PROJECTS = "/iam/v1/projects"
ROLES = "/iam/v1/roles"
BINDINGS = "/iam/v1/accessBindings"
READER_LABEL = "ci-binding-reader"
DENIED = {(403, 7), (404, 5)}
# Keep in sync with SerializationConflictTerminalText in internal/errors/errors.go.
SERIALIZATION_CONFLICT_TERMINAL_TEXT = (
    "conflicting concurrent change, the operation was not applied; submit a new request"
)


class CheckFailed(Exception):
    pass


class OperationFailed(CheckFailed):
    def __init__(self, message, accept_http, poll_http, rpc_status, serialization_conflict):
        super().__init__(message)
        self.accept_http = accept_http if type(accept_http) is int and 100 <= accept_http <= 599 else None
        self.poll_http = poll_http if type(poll_http) is int and 100 <= poll_http <= 599 else None
        self.rpc_status = rpc_status if type(rpc_status) is int and 0 <= rpc_status <= 16 else None
        self.serialization_conflict = serialization_conflict


def diagnostic_route(path):
    return re.sub(r"/[a-z]{3}[a-z0-9]{17}(?=/|$)", "/<resource>", path.split("?")[0])


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class PublicFront:
    def __init__(self, own, issuance, ca):
        self.own, self.issuance = own, issuance
        self.opener = build_opener(
            ProxyHandler({}), HTTPSHandler(context=ssl.create_default_context(cafile=ca)), NoRedirect()
        )

    def http(self, url, *, method="GET", headers=None, form=None, body=None, timeout=10):
        """The ceremony helper needs the Location header from an unfollowed 302."""
        headers = {"Accept": "application/json", **(headers or {})}
        data = None
        if form is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            data = urlencode(form).encode()
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode()
        request = Request(url, headers=headers, method=method, data=data)
        try:
            with self.opener.open(request, timeout=timeout) as response:
                return response.status, dict(response.headers.items()), response.read().decode()
        except HTTPError as error:
            with error:
                return error.code, dict(error.headers.items()), error.read().decode()

    def json(self, method, path, bearer, *, body=None, timeout=10):
        code, _, raw = self.http(
            self.own + path, method=method, headers={"Authorization": "Bearer " + bearer} if bearer else None,
            body=body, timeout=timeout,
        )
        try:
            document = json.loads(raw)
        except ValueError:
            raise CheckFailed(f"{method} {diagnostic_route(path)} returned HTTP {code} without JSON") from None
        if not isinstance(document, dict):
            raise CheckFailed(f"{method} {diagnostic_route(path)} returned an invalid JSON object")
        return code, document


def get(front, path, bearer, timeout=10):
    code, document = front.json("GET", path, bearer, timeout=timeout)
    if code != 200:
        raise CheckFailed(f"GET {diagnostic_route(path)} returned HTTP {code}")
    return document


def remaining(deadline, description):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise CheckFailed(f"Timed out waiting for {description}")
    return min(seconds, 10)


def report_binding_create_timing(scenario, started_ns, accepted_ns, polls):
    """Report client elapsed time through receipt verification, including polling."""
    receipt_ns = time.monotonic_ns()
    print(f"{scenario} accept_ms={(accepted_ns - started_ns) / 1_000_000:.3f} "
          f"receipt_ms={(receipt_ns - started_ns) / 1_000_000:.3f} polls={polls}",
          file=sys.stderr, flush=True)


def operation(front, method, path, bearer, body, deadline):
    route = diagnostic_route(path)
    accept_http = poll_http = rpc_status = None
    serialization_conflict = False
    measure = method == "POST" and path == BINDINGS
    polls = 0
    try:
        timeout = remaining(deadline, route)
        started_ns = time.monotonic_ns() if measure else None
        accept_http, doc = front.json(method, path, bearer, body=body, timeout=timeout)
        accepted_ns = time.monotonic_ns() if measure else None
        op_id = doc.get("id")
        if accept_http != 200 or not isinstance(op_id, str) or not re.fullmatch(r"iop[a-z0-9]+", op_id):
            if accept_http != 200:
                rpc_status = doc.get("code")
            raise CheckFailed(f"{method} {route} did not return an operation (HTTP {accept_http})")
        poll_path = f"/operations/{op_id}"
        while True:
            poll_http, doc = front.json("GET", poll_path, bearer, timeout=remaining(deadline, route))
            polls += 1
            if poll_http != 200:
                rpc_status = doc.get("code")
                raise CheckFailed(f"GET {diagnostic_route(poll_path)} returned HTTP {poll_http}")
            if doc.get("id") != op_id or type(doc.get("done")) is not bool:
                raise CheckFailed(f"{method} {route} returned an invalid operation receipt")
            if doc["done"]:
                error = doc.get("error")
                if error is not None:
                    if isinstance(error, dict):
                        rpc_status = error.get("code")
                        serialization_conflict = (
                            type(rpc_status) is int and rpc_status == 10
                            and error.get("message") == SERIALIZATION_CONFLICT_TERMINAL_TEXT
                            and error.get("details", []) == []
                            and doc.get("response") is None and doc.get("metadata") is None
                        )
                    detail = f" with code {rpc_status}" if type(rpc_status) is int else ""
                    raise CheckFailed(f"{method} {route} operation failed{detail}")
                if not isinstance(doc.get("response"), dict):
                    raise CheckFailed(f"{method} {route} operation completed without a result")
                if measure:
                    report_binding_create_timing("binding-rights-create-binding", started_ns, accepted_ns, polls)
                return op_id, doc["response"]
            time.sleep(POLL_SECONDS)
    except CheckFailed as error:
        raise OperationFailed(str(error), accept_http, poll_http, rpc_status, serialization_conflict) from None


def unique_row(front, collection, bearer, query, expected, deadline):
    path = "/iam/v1/" + collection + "?" + urlencode(query)
    while True:
        page = get(front, path, bearer, remaining(deadline, collection))
        rows = page.get(collection, [])
        if not isinstance(rows, list) or page.get("nextPageToken"):
            raise CheckFailed(f"{collection} lookup did not return a single valid page")
        matched = [row for row in rows if isinstance(row, dict)
                   and all(row.get(key) == value for key, value in expected.items())]
        if len(matched) == 1:
            row = matched[0]
            if isinstance(row.get("id"), str) and re.fullmatch(r"[a-z0-9]+", row["id"]):
                return row
        if matched:
            raise CheckFailed(f"{collection} lookup returned an ambiguous or invalid resource")
        time.sleep(POLL_SECONDS)


def create(front, collection, bearer, body, query, expected, timeout):
    deadline = time.monotonic() + timeout
    op_id, result = operation(front, "POST", "/iam/v1/" + collection, bearer, body, deadline)
    row = unique_row(front, collection, bearer, query, expected, deadline)
    if result.get("id") and result["id"] != row["id"]:
        raise CheckFailed(f"{collection} list and operation identify different resources")
    history = get(front, f"/iam/v1/{collection}/{row['id']}/operations", bearer, remaining(deadline, collection))
    events = history.get("operations", [])
    if not isinstance(events, list) or not any(
        isinstance(event, dict) and event.get("id") == op_id and event.get("done") is True
        and event.get("description") == "Create" and event.get("error") is None
        for event in events
    ):
        raise CheckFailed(f"{collection} resource history did not confirm this creation")
    return row


def who_am_i(front, bearer, user_id, email):
    row = get(front, "/iam/v1/me", bearer)
    if (row.get("subject") != f"user:{user_id}" or row.get("userId") != user_id
            or row.get("email") != email or row.get("systemAdmin") is True):
        raise CheckFailed("The public front did not confirm the synthetic user's identity")
    return row


def session_bearer(front, env, session, user, level):
    stage = "OAuth authorization"
    try:
        client, secret, redirect = (env[key] for key in ("oauthClientId", "oauthClientSecret", "oauthRedirectUri"))
        code, verifier = ceremony.authorize(front, client, redirect, session)
        stage = "OAuth exchange"
        token = ceremony.exchange(front, client, secret, code, verifier, redirect)
        claims = ceremony.token_claims(token)
    except ceremony.FINDINGS + (Unmet, OSError, ValueError, HTTPException):
        # The shared helpers may attach service response text to their errors.
        raise CheckFailed(f"Synthetic level-{level} user failed during {stage}") from None
    if (str(claims.get("acr")) != level or claims.get("sub") != user
            or claims.get("kaname_principal_type") != "user"):
        raise CheckFailed(f"The ceremony did not issue the expected level-{level} user token")
    return token


def token_for(front, lane, mailbox, env, email, level, credentials=None):
    stage = "registration and email verification"
    password = secrets.token_urlsafe(24)
    try:
        session, user = ceremony.new_human(lane, mailbox, email, password)
        if level == "2":
            stage = "second-factor enrollment"
            session, totp_secret = ceremony.enroll_second_factor(lane, session)
            if credentials is not None:
                credentials.update(password=password, totp_secret=totp_secret)
        elif credentials is not None:
            credentials["reader_password"] = password
    except ceremony.FINDINGS + (Unmet, OSError, ValueError, HTTPException):
        raise CheckFailed(f"Synthetic level-{level} user failed during {stage}") from None
    token = session_bearer(front, env, session, user, level)
    return token, user, who_am_i(front, token, user, email)


def project_allowed(front, path, reader, project, timeout=10):
    code, doc = front.json("GET", path, reader, timeout=timeout)
    if code == 200 and doc.get("id") == project["id"] and doc.get("accountId") == project["accountId"]:
        return True
    if (code, doc.get("code")) in DENIED and "id" not in doc and "accountId" not in doc:
        return False
    raise CheckFailed(f"Authorization probe at Project.Get returned an unexpected HTTP {code} response")


def utc(ns):
    return datetime.fromtimestamp(ns / NS_PER_SECOND, timezone.utc).isoformat(timespec="microseconds")


def transition(front, owner, reader, project, label, allowed, timeout, peers=()):
    path = f"{PROJECTS}/{project['id']}"
    started_mono = time.monotonic()
    started_at = time.time_ns()
    deadline = started_mono + timeout
    labels = {READER_LABEL: label}
    _, result = operation(front, "PATCH", path, owner, {"labels": labels, "updateMask": "labels"}, deadline)
    done_at = time.time_ns()
    if result.get("id") and result["id"] != project["id"]:
        raise CheckFailed("Label operation identified a different project")

    phase = "Allow" if allowed else "Deny"
    replicas = (front, *peers)

    def can_read(replica):
        return project_allowed(replica, path, reader, project, remaining(deadline, phase))

    if allowed:
        while not all(can_read(replica) for replica in replicas):
            time.sleep(POLL_SECONDS)
    else:
        # Project.Get evaluates the committed project label in PostgreSQL.
        # Selector materialization is asynchronous and cannot extend the grant.
        with ThreadPoolExecutor(max_workers=len(replicas)) as probes:
            first_reads = tuple(probes.map(can_read, replicas))
        if any(first_reads):
            replica = 1 + first_reads.index(True)
            raise CheckFailed(
                f"First Project.Get after the completed withdrawal returned stale access on replica {replica}"
            )
    observed_at = time.time_ns()
    latency_ms = round((time.monotonic() - started_mono) * 1000, 3)
    remaining(deadline, phase)
    actual = get(front, path, owner)
    if actual.get("id") != project["id"] or actual.get("labels") != labels:
        raise CheckFailed(f"Owner read after {phase} did not confirm the committed project label")

    return {
        "observed_replicas": len(replicas),
        "started_at": utc(started_at),
        "operation_done_at": utc(done_at),
        "observed_at": utc(observed_at),
        "started_at_unix_ns": started_at,
        "operation_done_at_unix_ns": done_at,
        "observed_at_unix_ns": observed_at,
        "latency_ms": latency_ms,
    }


def check_binding(front, owner, binding, materialized, timeout):
    deadline = time.monotonic() + timeout
    path = f"{BINDINGS}/{binding['id']}"
    while True:
        row = get(front, path, owner, remaining(deadline, "selector materialization"))
        for field in ("id", "roleId", "scopeId", "scopeType", "subjects", "target", "status"):
            if not row.get(field) or row[field] != binding[field]:
                raise CheckFailed("The active selector binding changed during the measurement")
        if bool(row.get("materializedAt")) == materialized:
            return
        time.sleep(POLL_SECONDS)


def owned_account(identity):
    accounts = [row.get("accountId") for row in identity.get("accounts", [])
                if "owner" in row.get("roles", [])]
    if len(accounts) != 1 or not isinstance(accounts[0], str) or not re.fullmatch(r"acc[a-z0-9]+", accounts[0]):
        raise CheckFailed("Expected one personal account owned by the synthetic grantor")
    return accounts[0]


def run(front, lane, mailbox, env, timeout, before_change=lambda: None, peers=(), binding_state=None):
    suffix = secrets.token_hex(6)
    credentials = {} if binding_state is not None else None
    owner, user, identity = token_for(front, lane, mailbox, env, f"rights-owner-{suffix}@kaname.example.test", "2",
                                      credentials=credentials)
    reader_mail = f"rights-reader-{suffix}@kaname.example.test"
    reader, reader_id, _ = token_for(front, lane, mailbox, env, reader_mail, "1", credentials=credentials)
    if reader_id == user:
        raise CheckFailed("Expected distinct users for the synthetic grantor and recipient")
    account = owned_account(identity)
    project_name = "rights-" + suffix
    project = create(front, "projects", owner, {
        "accountId": account, "name": project_name, "labels": {READER_LABEL: "off"},
    }, {"accountId": account, "filter": f'name="{project_name}"'}, {
        "name": project_name, "accountId": account,
    }, timeout)
    project_path = f"{PROJECTS}/{project['id']}"
    control = unique_row(front, "projects", owner, {"accountId": account, "filter": 'name="default"'}, {
        "accountId": account, "name": "default",
    }, time.monotonic() + timeout)
    control_path = f"{PROJECTS}/{control['id']}"
    if project.get("labels") != {READER_LABEL: "off"}:
        raise CheckFailed("The selected project does not have the initial non-matching label")
    if project["id"] == control["id"]:
        raise CheckFailed("The project and its control resolved to the same resource")

    rules = [{"module": "iam", "resources": ["project"], "verbs": ["get"], "matchLabels": {READER_LABEL: "on"}}]
    role_name = "rights_" + suffix
    role = create(front, "roles", owner, {
        "name": role_name, "definitionTier": {"tierType": "iam.account", "tierId": account}, "rules": rules,
    }, {"accountId": account, "filter": f'name="{role_name}"'}, {"name": role_name, "accountId": account}, timeout)
    authored = role.get("rules")
    if (not isinstance(authored, list) or len(authored) != 1
            or not isinstance(authored[0], dict)
            or any(authored[0].get(key) != value for key, value in rules[0].items())):
        raise CheckFailed("Role read did not confirm the project label selector")
    target = {"resources": {"resources": [{"type": "iam.project", "id": project["id"]}]}}
    binding_body = {
        "roleId": role["id"], "scopeType": "iam.account", "scopeId": account,
        "subjects": [{"type": "SUBJECT_TYPE_USER", "id": reader_id}], "target": target,
    }
    binding = create(front, "accessBindings", owner, binding_body, {"filter": f'role="{role["id"]}"'}, {
        **binding_body, "status": "ACTIVE",
    }, timeout)
    check_binding(front, owner, binding, False, timeout)
    if not project_allowed(front, project_path, owner, project) or project_allowed(front, project_path, reader, project):
        raise CheckFailed("Baseline requires the owner to read the project and the reader to be denied")
    if not project_allowed(front, control_path, owner, control):
        raise CheckFailed("The owner cannot read the control project")
    for peer in peers:
        who_am_i(peer, reader, reader_id, reader_mail)
        if project_allowed(peer, project_path, reader, project) or project_allowed(peer, control_path, reader, control):
            raise CheckFailed("A replica allowed access before the selector matched")

    before_change()
    allow = transition(front, owner, reader, project, "on", True, timeout, peers)
    check_binding(front, owner, binding, True, timeout)
    if project_allowed(front, control_path, reader, control):
        raise CheckFailed("The selector allowed access to the control project")
    if not project_allowed(front, project_path, reader, project):
        raise CheckFailed("The reader's Allow did not persist until the revocation phase")

    for peer in peers:
        if project_allowed(peer, control_path, reader, control) or not project_allowed(peer, project_path, reader, project):
            raise CheckFailed("A replica did not preserve the selector boundary")
    # Send the withdrawal to a different pod, then check every live listener.
    withdrawal = (*peers, front)
    deny = transition(withdrawal[0], owner, reader, project, "off", False, timeout, withdrawal[1:])
    check_binding(front, owner, binding, False, timeout)
    who_am_i(front, reader, reader_id, reader_mail)
    if project_allowed(front, project_path, reader, project):
        raise CheckFailed("The reader regained access after the Deny observation")
    for peer in peers:
        who_am_i(peer, reader, reader_id, reader_mail)
        if project_allowed(peer, project_path, reader, project) or project_allowed(peer, control_path, reader, control):
            raise CheckFailed("A replica returned access after the confirmed withdrawal")
    if binding_state is not None:
        write_binding_state(binding_state, binding["id"], project["id"], reader_id, suffix, credentials)
    return {"allow": allow, "deny": deny}


def resource_id(value, prefix):
    return isinstance(value, str) and re.fullmatch(prefix + r"[a-z0-9]{17}", value) is not None


def open_binding_state(path, flags):
    """Open only a private, regular stand file without following a symlink."""
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(parent)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise CheckFailed("The binding handoff requires a private directory")
        fd = os.open(path.name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=parent)
    finally:
        os.close(parent)
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
        os.close(fd)
        raise CheckFailed("The binding handoff requires a private regular file")
    return fd


HANDOFF_SECRETS = {"password", "totp_secret", "reader_password"}


def write_binding_state(path, binding_id, project_id, reader_id, suffix, credentials):
    if (not resource_id(binding_id, "acb") or not resource_id(project_id, "prj") or not resource_id(reader_id, "usr")
            or not credentials or set(credentials) != HANDOFF_SECRETS):
        raise CheckFailed("The synthetic binding handoff is incomplete")
    with os.fdopen(open_binding_state(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY), "w", encoding="utf-8") as state:
        json.dump({"binding_id": binding_id, "project_id": project_id, "reader_id": reader_id,
                   "owner_suffix": suffix, **credentials}, state)


def read_binding_state(path, *, consume=False):
    flags, mode = (os.O_RDWR, "r+") if consume else (os.O_RDONLY, "r")
    with os.fdopen(open_binding_state(path, flags), mode, encoding="utf-8") as stream:
        state = json.load(stream)
        if not isinstance(state, dict) or not resource_id(state.get("binding_id"), "acb"):
            raise CheckFailed("The binding handoff did not identify the synthetic grant")
        if consume:
            # Scrub both credentials before deletion. Only a verified Deny publishes the final handoff.
            stream.seek(0)
            json.dump({"binding_id": state["binding_id"]}, stream)
            stream.truncate()
    if (set(state) != {"binding_id", "project_id", "reader_id", "owner_suffix"} | HANDOFF_SECRETS
            or not resource_id(state["project_id"], "prj") or not resource_id(state["reader_id"], "usr")
            or not isinstance(state["owner_suffix"], str) or not re.fullmatch(r"[0-9a-f]{12}", state["owner_suffix"])
            or not all(isinstance(state[key], str) and state[key] for key in HANDOFF_SECRETS)):
        raise CheckFailed("The synthetic owner credentials are missing or already consumed")
    return state


def consume_binding_state(path):
    return read_binding_state(path, consume=True)


def verify_withdrawal(replicas, lane, env, state, deadline):
    """A fresh session for the original reader must be valid and denied on every route."""
    email = f"rights-reader-{state['owner_suffix']}@kaname.example.test"
    try:
        session, user = ceremony.human_session(lane, email, state.pop("reader_password"))
    except ceremony.FINDINGS + (Unmet, OSError, ValueError, HTTPException):
        raise CheckFailed("Could not authenticate the original synthetic reader") from None
    if user != state["reader_id"]:
        raise CheckFailed("The new reader session belongs to a different user")
    reader = session_bearer(replicas[0], env, session, user, "1")
    denied = 0
    for replica in replicas:
        who_am_i(replica, reader, user, email)
        status, row = replica.json("GET", f"{PROJECTS}/{state['project_id']}", reader,
                                   timeout=remaining(deadline, "the original reader's Deny"))
        if (status, row.get("code")) not in DENIED or "id" in row or "accountId" in row:
            raise CheckFailed(f"A ready replica did not preserve the original reader's Deny (HTTP {status})")
        denied += 1
    return denied


def authenticate_binding_owner(front, lane, env, state):
    email = f"rights-owner-{state['owner_suffix']}@kaname.example.test"
    password, secret = state.pop("password"), state.pop("totp_secret")
    try:
        session, user = ceremony.human_session(lane, email, password)
        csrf, form = ceremony.form_token(lane, "step-up", {"kaname_session": session})
        step = ceremony.TOTP_STEP_S
        left = step - time.time() % step
        if left < 2:
            time.sleep(left + 0.1)
        code = ceremony.totp(secret, int(time.time()) // step)
        status, headers, raw = lane.ask("POST", "/iam/v1/auth/step-up",
                                        cookies={"kaname_session": session, "kaname_form": form},
                                        body={"csrfToken": csrf, "method": "totp", "code": code})
        raised = ceremony.cookie_value(headers, "kaname_session")
        if status != 200 or not raised or raised == session:
            raise CheckFailed("The synthetic owner could not complete the second-factor sign-in")
        proof = json.loads(raw).get("session", {})
        if proof.get("assuranceLevel") != "2" or proof.get("emailVerified") is not True:
            raise CheckFailed("The synthetic owner sign-in did not confirm assurance and email verification")
    except ceremony.FINDINGS + (Unmet, OSError, ValueError, HTTPException):
        raise CheckFailed("Could not authenticate the synthetic owner for deletion") from None
    bearer = session_bearer(front, env, raised, user, "2")
    return bearer, user, owned_account(who_am_i(front, bearer, user, email))


def delete_binding(front, lane, env, state, timeout, peers=(), binding_state=None):
    started = time.time_ns()
    owner, user, account = authenticate_binding_owner(front, lane, env, state)
    deadline = time.monotonic() + timeout
    binding_id, suffix = state["binding_id"], state["owner_suffix"]
    path = f"{BINDINGS}/{binding_id}"
    row = get(front, path, owner, remaining(deadline, "the active selector binding"))
    if (row.get("id") != binding_id or row.get("scopeType") != "iam.account" or row.get("scopeId") != account
            or row.get("status") != "ACTIVE" or row.get("grantedByUserId") != user
            or row.get("subjects") != [{"type": "SUBJECT_TYPE_USER", "id": state["reader_id"]}]
            or row.get("deletionProtection") not in (None, False) or row.get("materializedAt")):
        raise CheckFailed("The active binding did not match the synthetic grantor and measured withdrawal")
    role_id = row.get("roleId")
    resources = row.get("target", {}).get("resources", {}).get("resources", [])
    if (not resource_id(role_id, "rol") or len(resources) != 1 or resources[0].get("type") != "iam.project"
            or resources[0].get("id") != state["project_id"]):
        raise CheckFailed("The active binding did not identify the measured selector role and project")
    project_id = resources[0]["id"]
    role = get(front, f"{ROLES}/{role_id}", owner, remaining(deadline, "the measured selector role"))
    project = get(front, f"{PROJECTS}/{project_id}", owner, remaining(deadline, "the measured project"))
    if (role.get("id") != role_id or role.get("name") != "rights_" + suffix
            or project.get("id") != project_id or project.get("name") != "rights-" + suffix
            or project.get("accountId") != account or project.get("labels") != {READER_LABEL: "off"}):
        raise CheckFailed("The active binding differed from the grant measured in this run")

    _, reply = operation(front, "DELETE", path, owner, None, deadline)
    if reply.get("@type") != "type.googleapis.com/google.protobuf.Empty":
        raise CheckFailed("Binding deletion did not return the expected successful response")
    for replica in (front, *peers):
        status, result = replica.json("GET", path, owner, timeout=remaining(deadline, "binding disappearance"))
        if (status, result.get("code")) not in DENIED or "id" in result:
            raise CheckFailed(f"A ready replica did not confirm binding disappearance (HTTP {status})")
        if not project_allowed(replica, f"{PROJECTS}/{project_id}", owner, project,
                               remaining(deadline, "the surviving project")):
            raise CheckFailed("The owner lost access to the project after deleting the binding")
    revoked = verify_withdrawal((front, *peers), lane, env, state, deadline)
    if binding_state is not None:
        with os.fdopen(open_binding_state(binding_state, os.O_RDWR), "r+", encoding="utf-8") as handoff:
            if json.load(handoff) != {"binding_id": binding_id}:
                raise CheckFailed("The selector deletion handoff was replaced")
            handoff.seek(0)
            json.dump({"binding_id": binding_id, "project_id": project_id, "reader_id": state["reader_id"]}, handoff)
            handoff.truncate()
    return {"deleted_bindings": 1, "revoked_replicas": revoked,
            "started_at_unix_ns": started, "checked_at_unix_ns": time.time_ns()}


class AlternatingLane:
    """Send successive form, registration, verification and MFA steps to different pods."""

    def __init__(self, lanes):
        self.lanes = lanes
        self.index = 0

    def ask(self, *args, **kwargs):
        lane = self.lanes[self.index]
        self.index = (self.index + 1) % len(self.lanes)
        return lane.ask(*args, **kwargs)


class ExchangeFront(PublicFront):
    """Authorize on one issuer and exchange the same code on a second one."""

    def __init__(self, own, issuance, exchange, ca):
        super().__init__(own, issuance, ca)
        self.exchange = exchange

    def http(self, url, **kwargs):
        if url == self.issuance + "/iam/v1/token":
            url = self.exchange + "/iam/v1/token"
        return super().http(url, **kwargs)


def environment(path, ports=None):
    if isinstance(path, dict) and ports:
        # The clean operator fixture keeps the interactive client in memory.
        env = {key: path[key] for key in ("oauthClientId", "oauthClientSecret", "oauthRedirectUri")}
    else:
        document = json.loads(path.read_text(encoding="utf-8"))
        env = {entry["key"]: entry["value"] for entry in document["values"]}
    urls = {
        "loginLaneBaseUrl": "https", "standMailboxUrl": "http",
        "iamRegistryTokenBaseUrl": "https", "ownRestBaseUrl": "https",
    }
    for key, port in (ports or {}).items():
        if not 0 < port < 65536:
            raise CheckFailed("Invalid loopback port")
        host = "127.0.0.1" if urls[key] == "http" else "localhost"
        env[key] = f"{urls[key]}://{host}:{port}"
    for key, scheme in urls.items():
        origin = urlsplit(env[key])
        if (origin.scheme != scheme or origin.hostname not in ("localhost", "127.0.0.1", "::1")
                or origin.username is not None or origin.query or origin.fragment or origin.path not in ("", "/")):
            raise CheckFailed(f"{key} must point to a local Kind port-forward")
        env[key] = env[key].rstrip("/")
    if any(not isinstance(env.get(key), str) or not env[key]
           for key in ("oauthClientId", "oauthClientSecret", "oauthRedirectUri")):
        raise CheckFailed("Interactive client credentials are missing from the ceremony fixture")
    return env


def probe_pods(env, pki, rest_ports, revoked_state=None, timeout=60):
    started = time.time_ns()
    deadline = time.monotonic() + timeout
    if any(not 0 < port < 65536 for port in rest_ports) or len(set(rest_ports)) != len(rest_ports):
        raise CheckFailed("Expected distinct local REST forwards for the live replicas")
    email, password, expected_id = (env[key] for key in ("loginLaneEmail", "loginLanePassword", "ceremonyUserId"))
    if not email or not password or not expected_id:
        raise CheckFailed("Ordinary human credentials are unavailable from the ceremony fixture")
    issuer = env["iamRegistryTokenBaseUrl"]
    ca = pki / "ca.crt"
    first = PublicFront(f"https://localhost:{rest_ports[0]}", issuer, ca)
    lane = LaneHttp(env["loginLaneBaseUrl"], pki)
    try:
        session, user = ceremony.human_session(lane, email, password)
        client, secret, redirect = (env[key] for key in ("oauthClientId", "oauthClientSecret", "oauthRedirectUri"))
        code, verifier = ceremony.authorize(first, client, redirect, session)
        bearer = ceremony.exchange(first, client, secret, code, verifier, redirect)
    except ceremony.FINDINGS + (Unmet, OSError, ValueError, HTTPException):
        raise CheckFailed("Could not authenticate the ordinary human fixture on a ready API replica") from None
    if user != expected_id:
        raise CheckFailed("The OAuth principal did not match the established ordinary fixture")
    replicas = [first, *(PublicFront(f"https://localhost:{port}", issuer, ca) for port in rest_ports[1:])]
    for front in replicas:
        status, _ = front.json("GET", "/iam/v1/me", "")
        if status != 401:
            raise CheckFailed(f"A ready API replica returned HTTP {status} to the anonymous probe")
        who_am_i(front, bearer, user, email)
    result = {"authorized_replicas": len(rest_ports)}
    if revoked_state is not None:
        revoked = verify_withdrawal(replicas, lane, env, read_binding_state(revoked_state), deadline)
        result.update(revoked_replicas=revoked, started_at_unix_ns=started, checked_at_unix_ns=time.time_ns())
    return result


def wait_for_load(ready_file, start_file):
    # The rights fixtures are prepared before registration traffic. The shell
    # arms the timed transition only after all registration pods are ready.
    ready_file.touch(exist_ok=False)
    deadline = time.monotonic() + 300
    while not start_file.exists():
        remaining(deadline, "registration load start")
        time.sleep(POLL_SECONDS)
    start = int(start_file.read_text(encoding="utf8"))
    now = time.time()
    if not now - 10 < start < now + 60:
        raise CheckFailed("Registration load start is outside the expected schedule")
    time.sleep(max(0, start + 20 - now))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--environment", required=True, type=Path, help="Newman environment written by seed-ceremony")
    parser.add_argument("--pki", required=True, type=Path, help="directory containing ca.crt, edge.crt and edge.key")
    parser.add_argument("--timeout", type=int, default=60, help="maximum seconds for each operation or transition")
    forwards = parser.add_mutually_exclusive_group()
    forwards.add_argument("--ports", type=int, nargs=4, metavar=("LANE", "MAIL", "TOKEN", "REST"),
                          help="fresh loopback forwards, in lieu of the endpoints from Newman")
    forwards.add_argument("--replicas", type=int, nargs="+", metavar="PORT",
                          help="mailbox, then (lane, issuer, REST) forwards for each API pod")
    forwards.add_argument("--probe-pods", type=int, nargs="+", metavar="PORT",
                          help="verify WhoAmI on each pod, using lane and token ports followed by pod REST ports")
    parser.add_argument("--ready-file", type=Path, help="signal that the grant fixture is ready")
    parser.add_argument("--load-start-file", type=Path, help="wait for the registration schedule before issuing changes")
    state = parser.add_mutually_exclusive_group()
    state.add_argument("--binding-state", type=Path, help="private handoff for hard deletion of the measured binding")
    state.add_argument("--revoked-binding-state", type=Path, help="confirm the original reader's Deny after replacement")
    state.add_argument("--delete-binding-state", type=Path, help="delete the measured binding via fresh --replicas ports")
    args = parser.parse_args()
    if bool(args.ready_file) != bool(args.load_start_file):
        parser.error("--ready-file and --load-start-file must be provided together")
    if args.probe_pods is not None and (len(args.probe_pods) < 3 or args.ready_file or args.binding_state):
        parser.error("--probe-pods requires lane and token ports and at least one REST port")
    if args.revoked_binding_state is not None and (not args.probe_pods or len(set(args.probe_pods)) != 5
                                                   or len(args.probe_pods) != 5):
        parser.error("--revoked-binding-state requires three distinct pod routes, a lane and an issuer")
    if args.delete_binding_state is not None and (not args.replicas or args.ready_file):
        parser.error("--delete-binding-state requires fresh --replicas ports and no load scheduling")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    try:
        deletion = consume_binding_state(args.delete_binding_state) if args.delete_binding_state is not None else None
        if args.probe_pods:
            lane, issuer, *rest = args.probe_pods
            env = environment(args.environment, {"loginLaneBaseUrl": lane, "iamRegistryTokenBaseUrl": issuer})
            print(json.dumps(probe_pods(env, args.pki, rest, args.revoked_binding_state, args.timeout)), flush=True)
            return 0
        names = ("loginLaneBaseUrl", "standMailboxUrl", "iamRegistryTokenBaseUrl", "ownRestBaseUrl")
        ports = dict(zip(names, args.ports, strict=True)) if args.ports else None
        if args.replicas:
            count = len(args.replicas)
            if count not in ((4, 10) if deletion else (10,)) or len(set(args.replicas)) != count or not all(
                    0 < port < 65536 for port in args.replicas):
                raise CheckFailed("Expected distinct loopback forwards for the mailbox and each required pod listener")
            mail, *routes = args.replicas
            issuer = routes[4] if count == 10 else routes[1]
            ports = dict(zip(names, (routes[0], mail, issuer, routes[2]), strict=True))
        env = environment(args.environment, ports)

        def before_change():
            if args.ready_file is not None:
                wait_for_load(args.ready_file, args.load_start_file)

        front = PublicFront(env["ownRestBaseUrl"], env["iamRegistryTokenBaseUrl"], args.pki / "ca.crt")
        if args.replicas and len(routes) == 9:
            urls = [f"https://localhost:{port}" for port in routes]
            lane = AlternatingLane([LaneHttp(url, args.pki) for url in urls[::3]])
            front = ExchangeFront(urls[2], urls[4], urls[7], args.pki / "ca.crt")
            peers = tuple(PublicFront(urls[i], urls[4], args.pki / "ca.crt") for i in (5, 8))
        else:
            lane, peers = LaneHttp(env["loginLaneBaseUrl"], args.pki), ()
        if deletion is not None:
            result = delete_binding(front, lane, env, deletion, args.timeout, peers,
                                    binding_state=args.delete_binding_state)
        else:
            result = run(front, lane, Mailbox(env["standMailboxUrl"]), env, args.timeout, before_change, peers,
                         args.binding_state)
    except CheckFailed as error:
        print(f"Binding rights check failed: {error}", file=sys.stderr)
        return 1
    except (Unmet, OSError, ValueError, KeyError, TypeError, AttributeError, HTTPException):
        print("Binding rights check failed: stand HTTPS, mailbox or ceremony environment is unavailable or invalid.",
              file=sys.stderr)
        return 1
    print(json.dumps(result), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
