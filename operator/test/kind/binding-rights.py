#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Observe an existing selector binding grant and withdraw project access on Kind."""

import argparse
from datetime import datetime, timezone
from http.client import HTTPException
import json
import re
import secrets
import ssl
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


class CheckFailed(Exception):
    pass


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


def operation(front, method, path, bearer, body, deadline):
    route = diagnostic_route(path)
    code, doc = front.json(method, path, bearer, body=body, timeout=remaining(deadline, route))
    op_id = doc.get("id")
    if code != 200 or not isinstance(op_id, str) or not re.fullmatch(r"iop[a-z0-9]+", op_id):
        raise CheckFailed(f"{method} {route} did not return an operation (HTTP {code})")
    poll_path = f"/operations/{op_id}"
    while True:
        doc = get(front, poll_path, bearer, remaining(deadline, route))
        if doc.get("id") != op_id or type(doc.get("done")) is not bool:
            raise CheckFailed(f"{method} {route} returned an invalid operation receipt")
        if doc["done"]:
            error = doc.get("error")
            if error is not None:
                code = error.get("code") if isinstance(error, dict) else None
                detail = f" with code {code}" if type(code) is int else ""
                raise CheckFailed(f"{method} {route} operation failed{detail}")
            if not isinstance(doc.get("response"), dict):
                raise CheckFailed(f"{method} {route} operation completed without a result")
            return op_id, doc["response"]
        time.sleep(POLL_SECONDS)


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


def token_for(front, lane, mailbox, env, email, level):
    stage = "registration and email verification"
    try:
        session, user = ceremony.new_human(lane, mailbox, email, secrets.token_urlsafe(24))
        if level == "2":
            stage = "second-factor enrollment"
            session = ceremony.level2_session(lane, session)
        stage = "OAuth authorization"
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
    return token, user, who_am_i(front, token, user, email)


def project_allowed(front, path, reader, project, timeout=10):
    code, doc = front.json("GET", path, reader, timeout=timeout)
    if code == 200 and doc.get("id") == project["id"] and doc.get("accountId") == project["accountId"]:
        return True
    if (code, doc.get("code")) in {(403, 7), (404, 5)}:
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
    while not all(project_allowed(replica, path, reader, project, remaining(deadline, phase)) == allowed
                  for replica in replicas):
        time.sleep(POLL_SECONDS)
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


def run(front, lane, mailbox, env, timeout, before_change=lambda: None, peers=()):
    suffix = secrets.token_hex(6)
    owner, user, identity = token_for(front, lane, mailbox, env, f"rights-owner-{suffix}@kaname.example.test", "2")
    reader_mail = f"rights-reader-{suffix}@kaname.example.test"
    reader, reader_id, _ = token_for(front, lane, mailbox, env, reader_mail, "1")
    accounts = [row.get("accountId") for row in identity.get("accounts", [])
                if "owner" in row.get("roles", [])]
    if (reader_id == user or len(accounts) != 1 or not isinstance(accounts[0], str)
            or not re.fullmatch(r"acc[a-z0-9]+", accounts[0])):
        raise CheckFailed("Expected two distinct users and one account owned by the grantor")
    account = accounts[0]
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
    return {"allow": allow, "deny": deny}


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


def probe_pods(env, pki, rest_ports):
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
    for port in rest_ports:
        front = PublicFront(f"https://localhost:{port}", issuer, ca)
        status, _ = front.json("GET", "/iam/v1/me", "")
        if status != 401:
            raise CheckFailed(f"A ready API replica returned HTTP {status} to the anonymous probe")
        who_am_i(front, bearer, user, email)
    return {"authorized_replicas": len(rest_ports)}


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
    forwards.add_argument("--replicas", type=int, nargs=10, metavar="PORT",
                          help="mailbox, then three distinct (lane, issuer, REST) forwards per API pod")
    forwards.add_argument("--probe-pods", type=int, nargs="+", metavar="PORT",
                          help="verify WhoAmI on each pod, using lane and token ports followed by pod REST ports")
    parser.add_argument("--ready-file", type=Path, help="signal that the grant fixture is ready")
    parser.add_argument("--load-start-file", type=Path, help="wait for the registration schedule before issuing changes")
    args = parser.parse_args()
    if bool(args.ready_file) != bool(args.load_start_file):
        parser.error("--ready-file and --load-start-file must be provided together")
    if args.probe_pods is not None and (len(args.probe_pods) < 3 or args.ready_file):
        parser.error("--probe-pods requires lane and token ports and at least one REST port")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    try:
        if args.probe_pods:
            lane, issuer, *rest = args.probe_pods
            env = environment(args.environment, {"loginLaneBaseUrl": lane, "iamRegistryTokenBaseUrl": issuer})
            print(json.dumps(probe_pods(env, args.pki, rest)), flush=True)
            return 0
        names = ("loginLaneBaseUrl", "standMailboxUrl", "iamRegistryTokenBaseUrl", "ownRestBaseUrl")
        ports = dict(zip(names, args.ports, strict=True)) if args.ports else None
        if args.replicas:
            if len(set(args.replicas)) != 10 or not all(0 < port < 65536 for port in args.replicas):
                raise CheckFailed("Every pod listener must have a distinct loopback forward")
            mail, *routes = args.replicas
            ports = dict(zip(names, (routes[0], mail, routes[4], routes[2]), strict=True))
        env = environment(args.environment, ports)

        def before_change():
            if args.ready_file is not None:
                wait_for_load(args.ready_file, args.load_start_file)

        front = PublicFront(env["ownRestBaseUrl"], env["iamRegistryTokenBaseUrl"], args.pki / "ca.crt")
        if args.replicas:
            urls = [f"https://localhost:{port}" for port in routes]
            lane = AlternatingLane([LaneHttp(url, args.pki) for url in urls[::3]])
            front = ExchangeFront(urls[2], urls[4], urls[7], args.pki / "ca.crt")
            peers = tuple(PublicFront(urls[i], urls[4], args.pki / "ca.crt") for i in (5, 8))
        else:
            lane, peers = LaneHttp(env["loginLaneBaseUrl"], args.pki), ()
        result = run(front, lane, Mailbox(env["standMailboxUrl"]), env, args.timeout, before_change, peers)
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
