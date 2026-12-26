#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Measure OAuth quotas through the product listeners on isolated Kind pods."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from http.client import HTTPSConnection
from importlib.util import module_from_spec, spec_from_file_location
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import signal
import ssl
import sys
import threading
import time
from urllib.parse import parse_qs, urlencode

sys.dont_write_bytecode = True
spec = spec_from_file_location("session_active", Path(__file__).with_name("session-active.py"))
kit = module_from_spec(spec)
spec.loader.exec_module(kit)
import seed_own_stand as credentials  # noqa: E402

TOKEN = "/iam/v1/token"
AUTHORIZE = "/iam/v1/authorize"
ISSUER = "https://kaname.example.test"
STAGES = (("one", 1), ("three", 3), ("five", 5), ("before-replacement", 3),
          ("after-replacement", 3), ("restored", 1))
PROOF_LIMIT = 50
PROOF_SECONDS = 900
PACES = {"client": 5, "authorize": 10}
REPORT_SCHEMA = 2
SOURCE_NETWORK = ipaddress.IPv6Network("2001:db8:aa09::/48")
FALLBACK = re.compile(r'^kaname_issuing_source_fallbacks_total\{point="token",'
                      r'reason="(forwarded-from-non-edge|edge-without-address)"\} ([0-9]+)(?:\.0+)?$', re.M)
BAD_PROOF = {"grant_type": "client_credentials", "client_assertion_type": credentials.ASSERTION_TYPE,
             "client_assertion": "aa09-synthetic-proof"}
PROOF_GATE = {"grant_type": "client_credentials"}
TEMPORARY = {"error": "temporarily_unavailable"}


class Failed(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise Failed(reason)


def source():
    return str(ipaddress.IPv6Address(int(SOURCE_NETWORK.network_address) | secrets.randbits(80)))


def tls(pki, edge=False):
    ctx = ssl.create_default_context(cafile=pki / "ca.crt")
    if edge:
        ctx.load_cert_chain(pki / "edge.crt", pki / "edge.key")
    return ctx


def ask(connection, method, path, *, source_ip=None, form=None):
    headers = {"Accept": "application/json"}
    if source_ip is not None:
        require(ipaddress.ip_address(source_ip) in SOURCE_NETWORK, "Expected a reserved synthetic source")
        headers["X-Forwarded-For"] = source_ip
    data = None
    if form is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        data = urlencode(form)
    connection.request(method, path, body=data, headers=headers)
    with connection.getresponse() as response:
        body = response.read(2**20 + 1)
        require(len(body) <= 2**20, "OAuth or metrics response exceeded the probe limit")
        return response.status, response.getheader("Retry-After"), response.getheader("Location"), body


def json_body(body):
    value = json.loads(body)
    require(isinstance(value, dict), "Expected an OAuth response object")
    return value


def proof_request(connection, source_ip, form, expected):
    code, retry, location, body = ask(connection, "POST", TOKEN, source_ip=source_ip, form=form)
    require(code == expected and location is None, f"Proof-window probe expected HTTP {expected}, received {code}")
    expected_body = {400: {"error": "invalid_request"}, 401: {"error": "invalid_client"}, 429: TEMPORARY}
    require(json_body(body) == expected_body[code], "Proof-window probe returned an unexpected OAuth error")
    if code != 429:
        require(retry is None, "Unexpected proof-window Retry-After")
        return None
    require(retry is not None and re.fullmatch(r"[1-9][0-9]{0,2}", retry) and int(retry) <= PROOF_SECONDS,
            "Invalid proof-window Retry-After")
    return int(retry)


def prewarm(connection):
    code, retry, location, _ = ask(connection, "GET", TOKEN)
    require(code == 405 and retry is None and location is None, "Issuance port did not serve the OAuth method gate")


def assert_forwarding(token, metrics):
    def fallbacks():
        code, _, _, body = ask(metrics, "GET", "/metrics")
        result = dict(FALLBACK.findall(body.decode("utf-8")))
        require(code == 200 and set(result) == {"forwarded-from-non-edge", "edge-without-address"},
                "Issuance source fallback counters are missing")
        return result

    before = fallbacks()
    # This form checks P3 and stops before proof verification. It consumes
    # neither a failed proof nor a token even if the header were rejected.
    proof_request(token, source(), PROOF_GATE, 400)
    require(fallbacks() == before, "The issuer did not trust the isolated edge source")


def protected_probe(connection, source_ip, form):
    code, retry, location, body = ask(connection, "POST", TOKEN, source_ip=source_ip, form=form)
    require(location is None, "Client exchange redirected")
    if code == 429:
        require(retry == "1" and json_body(body) == TEMPORARY, "Invalid client pace refusal")
    elif code == 200:
        data = json_body(body)
        require(data.get("token_type") == "Bearer" and isinstance(data.get("access_token"), str)
                and data["access_token"].count(".") == 2, "Client exchange did not return a bearer token")
    else:
        raise Failed(f"Client exchange returned HTTP {code}")
    return code


def authorization_path(env):
    state = secrets.token_urlsafe(24)
    query = urlencode({"client_id": env["oauthClientId"], "redirect_uri": env["oauthRedirectUri"],
                       "response_type": "code", "scope": "openid", "state": state,
                       "code_challenge": secrets.token_urlsafe(32), "code_challenge_method": "S256"})
    return AUTHORIZE + "?" + query, state


def authorize_probe(connection, source_ip, env):
    path, state = authorization_path(env)
    code, retry, location, body = ask(connection, "GET", path, source_ip=source_ip)
    if code == 429:
        require(retry == "1" and location is None and body == b"Too many authorization requests: retry later.\n",
                "Invalid authorization pace refusal")
    elif code == 302:
        require(retry is None and isinstance(location, str), "Authorization omitted the login challenge")
        base, _, query = location.partition("?")
        require(base == env["oauthRedirectUri"] and parse_qs(query) == {"error": ["login_required"], "state": [state]},
                "Authorization returned a different challenge")
    else:
        raise Failed(f"Authorization returned HTTP {code}")
    return code


def pace_requests(burst, pods):
    # With multiple pods, each receives no more than a full local bucket.
    # A replica-local implementation would then admit the entire burst.
    require(type(burst) is int and burst >= 2 and pods in (1, 3, 5), "Invalid pace profile")
    return 2 * burst


def pace_evidence(statuses, elapsed_ms, burst, admitted_code, pods, sibling, next_window):
    expected = pace_requests(burst, pods)
    counts = [Counter(codes) for codes in statuses]
    admitted = sum(count[admitted_code] for count in counts)
    refused = sum(count[429] for count in counts)
    require(len(counts) == pods and all(c and set(c) <= {admitted_code, 429} for c in counts)
            and admitted + refused == expected and (pods == 1 or all(c.total() <= burst for c in counts)),
            "Pace burst did not reach the expected pod cohort")
    require(type(elapsed_ms) is int and elapsed_ms >= 0 and refused > 0
            and burst <= admitted <= burst + elapsed_ms * burst // 1000,
            f"Observed pace failed the shared-bucket bound ({admitted} admitted, {refused} refused in {elapsed_ms} ms)")
    require(sibling == next_window == admitted_code, "Neighbor or refilled key did not pass")
    return {"burst": burst, "attempted": expected, "admitted": admitted, "limited": refused,
            "elapsed_ms": elapsed_ms, "per_pod": [{"admitted": c[admitted_code], "limited": c[429]} for c in counts],
            "neighbor": sibling, "next_window": next_window}


def wave(calls):
    barrier = threading.Barrier(len(calls), timeout=6)

    def start(fn):
        barrier.wait()
        return fn()

    with ThreadPoolExecutor(max_workers=len(calls)) as pool:
        return list(pool.map(start, calls))


class Peer:
    def __init__(self, name, forward, pki, stack):
        self.port = forward.open("pod/" + name, 9096)
        metric_port = forward.open("pod/" + name, 9095)
        ctx = tls(pki, edge=True)
        self.stack = stack
        self.channels = [self.open(self.port, ctx) for _ in range(4)]
        self.metrics = self.open(metric_port, tls(pki))
        wave([lambda c=c: prewarm(c) for c in self.channels])
        assert_forwarding(self.channels[0], self.metrics)

    def open(self, port, context):
        conn = HTTPSConnection("localhost", port, timeout=8, context=context)
        self.stack.callback(conn.close)
        return conn


def exercise_pace(peers, burst, admitted, hot_call, other_call):
    schedule = [(index % len(peers), (index // len(peers)) % 4)
                for index in range(pace_requests(burst, len(peers)))]
    by_pod = [[] for _ in peers]
    started = time.monotonic_ns()
    for offset in range(0, len(schedule), 4):
        batch = schedule[offset:offset + 4]
        responses = wave([lambda pod=pod, lane=lane: hot_call(peers[pod].channels[lane]) for pod, lane in batch])
        for (pod, _), code in zip(batch, responses, strict=True):
            by_pod[pod].append(code)
    elapsed_ms = (time.monotonic_ns() - started + 999_999) // 1_000_000
    sibling = other_call(peers[-1].channels[0])
    time.sleep(1.05)
    after_refill = hot_call(peers[0].channels[0])
    return pace_evidence(by_pod, elapsed_ms, burst, admitted, len(peers), sibling, after_refill)


def wait_replacement(before, after):
    shared = len(before.items() & after.items())
    require(len(before) == len(after) == 3 and shared == 2 and len(set(before.values()) & set(after.values())) == 2,
            "Expected one replaced pod with two original peers")
    return {"surviving_pods": shared, "new_pods": len(after) - shared}


def aggregate_fields(document, fields):
    require(type(document) is dict and document.keys() == fields and
            all(type(value) is int and value >= 0 for value in document.values()), "Invalid aggregate quota data")


def report(revision, phases, revoked):
    require(re.fullmatch(r"[a-f0-9]{40}", revision) and revoked == 2 and len(phases) == len(STAGES),
            "Incomplete quota evidence")
    for phase, (name, count) in zip(phases, STAGES, strict=True):
        fields = {"phase", "replicas"}
        if name == "one":
            fields.add("active_key_delete")
            deletion = phase.get("active_key_delete")
            aggregate_fields(deletion, {"http", "error_code", "keys_after_refusal"})
            require(deletion["http"] in (200, 400) and deletion["error_code"] == 9
                    and deletion["keys_after_refusal"] == 2, "Incomplete service account refusal evidence")
        if name in ("one", "three", "five", "before-replacement"):
            fields.add("proofs")
            proof = phase["proofs"]
            per_pod = proof["failed_proofs_per_pod"]
            aggregate_fields({key: value for key, value in proof.items() if key != "failed_proofs_per_pod"},
                             {"blocked_pods", "neighbor", "minimum_retry_after", "maximum_retry_after"})
            require(type(per_pod) is list and len(per_pod) == count and
                    all(type(value) is int and value > 0 for value in per_pod) and sum(per_pod) == PROOF_LIMIT
                    and proof["blocked_pods"] == count and proof["neighbor"] == 400
                    and PROOF_SECONDS - 30 <= proof["minimum_retry_after"] <= proof["maximum_retry_after"] <= PROOF_SECONDS,
                    "Incomplete proof-window coverage")
        if name in ("one", "three", "five", "after-replacement"):
            fields.update(PACES)
            for axis, rate in PACES.items():
                pace = phase[axis]
                aggregate_fields({key: value for key, value in pace.items() if key != "per_pod"},
                                 {"burst", "attempted", "admitted", "limited", "elapsed_ms", "neighbor", "next_window"})
                require(type(pace["per_pod"]) is list and len(pace["per_pod"]) == count, "Incomplete pace coverage")
                for observed in pace["per_pod"]:
                    aggregate_fields(observed, {"admitted", "limited"})
                    require(sum(observed.values()) <= 2 * rate, "Invalid pod burst size")
                accepted = 200 if axis == "client" else 302
                expected = pace_evidence([[accepted] * row["admitted"] + [429] * row["limited"]
                    for row in pace["per_pod"]], pace["elapsed_ms"], rate, accepted, count,
                    pace["neighbor"], pace["next_window"])
                require(pace == expected, "Inconsistent pace evidence")
        if name == "after-replacement":
            fields.update({"change", "same_window_blocked_pods", "closed_session", "empty_account_delete"})
            aggregate_fields(phase["change"], {"surviving_pods", "new_pods"})
            aggregate_fields(phase["closed_session"], {"logout", "previous_cookie"})
            deletion = phase.get("empty_account_delete")
            aggregate_fields(deletion, {"operation_http", "read_back"})
            require(phase["change"] == {"surviving_pods": 2, "new_pods": 1}
                    and phase["same_window_blocked_pods"] == count
                    and phase["closed_session"] == {"logout": 200, "previous_cookie": 401}
                    and deletion == {"operation_http": 200, "read_back": 404},
                    "Incomplete replacement or session cleanup evidence")
        elif name == "restored":
            fields.add("refilled_proof_windows")
            require(phase["refilled_proof_windows"] == [400] * 4, "Incomplete proof-window rollover evidence")
        require(phase.keys() == fields and phase["phase"] == name and
                type(phase["replicas"]) is int and phase["replicas"] == count, "Unexpected quota phase data")
    return {"schema": REPORT_SCHEMA, "revision": revision, "phases": phases, "revoked_client_keys": revoked}


class ProofWindow:
    def __init__(self, peers):
        self.key = source()
        self.started = time.monotonic()
        self.refusals = [0] * len(peers)
        for attempt in range(PROOF_LIMIT):
            index = attempt % len(peers)
            proof_request(peers[index].channels[0], self.key, BAD_PROOF, 401)
            self.refusals[index] += 1
        self.retry = self.assert_blocked(peers)
        require(min(self.retry) >= PROOF_SECONDS - 30, "Proof-window refusal did not span the configured window")
        proof_request(peers[-1].channels[0], source(), PROOF_GATE, 400)

    def assert_blocked(self, peers):
        return [proof_request(peer.channels[0], self.key, PROOF_GATE, 429) for peer in peers]

    def report(self):
        return {"failed_proofs_per_pod": self.refusals, "blocked_pods": len(self.retry), "neighbor": 400,
                "minimum_retry_after": min(self.retry), "maximum_retry_after": max(self.retry)}

    def check_refilled(self, peer):
        # A form refusal exercises admission and leaves the emptied window alone.
        deadline = self.started + PROOF_SECONDS + 10
        while True:
            code, retry, location, body = ask(peer.channels[0], "POST", TOKEN, source_ip=self.key, form=PROOF_GATE)
            if code == 400:
                require(retry is None and location is None and json_body(body) == {"error": "invalid_request"},
                        "Refilled proof window returned another refusal")
                require(time.monotonic() - self.started >= PROOF_SECONDS, "Proof window reopened early")
                return 400
            require(code == 429 and location is None and json_body(body) == TEMPORARY and time.monotonic() < deadline,
                    "Proof window did not reopen")
            time.sleep(min(1, max(0, deadline - time.monotonic())))


class ClientFixtures:
    def __init__(self, environment, pki):
        self.environment = environment
        self.pki = pki
        self.session = None
        self.session_source = source()
        self.identity = None
        self.account = None
        self.bearer = None
        self.service = None
        self.keys = []
        self.revoked = 0
        self.active_key_delete = None

    def issue(self, forward, name, token_port):
        rest = forward.open("pod/" + name, 9098)
        lane = forward.open("pod/" + name, 9100)
        mail = forward.open("service/kaname-ci-mail", 8025)
        env = kit.rights.environment(self.environment, {"ownRestBaseUrl": rest, "loginLaneBaseUrl": lane,
                                                        "iamRegistryTokenBaseUrl": token_port, "standMailboxUrl": mail})
        front = kit.rights.PublicFront(env["ownRestBaseUrl"], env["iamRegistryTokenBaseUrl"], self.pki / "ca.crt")
        lane = self.login_lane(lane)
        mailbox = kit.login_lane.Mailbox(env["standMailboxUrl"])
        suffix = secrets.token_hex(6)
        email = f"quota-{suffix}@kaname.example.test"
        self.session, self.identity = kit.rights.ceremony.new_human(lane, mailbox, email, secrets.token_urlsafe(24))
        self.session = kit.rights.ceremony.level2_session(lane, self.session)
        self.renew(front, env)
        identity = kit.rights.who_am_i(front, self.bearer, self.identity, email)
        accounts = [row["accountId"] for row in identity.get("accounts", []) if "owner" in row.get("roles", [])]
        require(len(accounts) == 1 and re.fullmatch(r"acc[a-z0-9]{17}", accounts[0]), "Expected a synthetic personal account")
        self.account = accounts[0]
        account_name = "quota-" + suffix
        _, created = kit.rights.operation(front, "POST", "/iam/v1/serviceAccounts", self.bearer,
            {"accountId": self.account, "name": account_name}, time.monotonic() + 30)
        service_id = created.get("id")
        require(isinstance(service_id, str) and re.fullmatch(r"sva[a-z0-9]{17}", service_id),
                "Service account operation omitted the created ID")
        self.service = service_id
        row = kit.rights.get(front, self.path, self.bearer)
        require((row.get("id"), row.get("accountId"), row.get("name")) == (service_id, self.account, account_name),
                "Could not confirm the synthetic service account")
        for _ in range(2):
            self.keys.append(self.issue_key(front))
        require(self.keys[0][0] != self.keys[1][0], "Expected separate client quota keys")
        self.active_key_delete = self.check_active_key_delete(front)
        return env

    @property
    def path(self):
        return "/iam/v1/serviceAccounts/" + self.service

    def renew(self, front, env):
        code, verifier = kit.rights.ceremony.authorize(front, env["oauthClientId"], env["oauthRedirectUri"], self.session)
        self.bearer = kit.rights.ceremony.exchange(front, env["oauthClientId"], env["oauthClientSecret"], code,
                                                  verifier, env["oauthRedirectUri"])
        claims = kit.rights.ceremony.token_claims(self.bearer)
        require(claims.get("sub") == self.identity and str(claims.get("acr")) == "2",
                "Expected the verified synthetic owner")

    def issue_key(self, front):
        path = self.path + "/keys"
        code, result = front.json("POST", path, self.bearer, body={"description": "AA-09", "ttlSeconds": 1800})
        operation = result.get("id")
        require(code == 200 and isinstance(operation, str) and re.fullmatch(r"iop[a-z0-9]+", operation)
                and result.get("done") is True and "error" not in result, "Synthetic key issuance failed")
        receipt = kit.rights.get(front, "/operations/" + operation, self.bearer)
        require(receipt.get("id") == operation and receipt.get("done") is True
                and receipt.get("response") == {"@type": "type.googleapis.com/google.protobuf.Empty", "value": {}},
                "Synthetic key issuance receipt was invalid")
        issued = result.get("response", {})
        identifier, key, key_id = credentials.key_material(issued, "AA-09")
        require(re.fullmatch(r"soc[a-z0-9]{17}", identifier) and issued.get("key", {}).get("svaId") == self.service,
                "Issuer returned a key from an unexpected account")
        return identifier, key, key_id

    def form(self, index):
        assertion = credentials.sign_client_assertion(*self.keys[index], ISSUER)
        return {"grant_type": "client_credentials", "client_assertion_type": credentials.ASSERTION_TYPE,
                "client_assertion": assertion, "audience": ISSUER}

    def check_active_key_delete(self, front):
        keys = {entry[0] for entry in self.keys}
        code, reply = front.json("DELETE", self.path, self.bearer)
        if code == 200:
            identifier = reply.get("id")
            require(isinstance(identifier, str) and re.fullmatch(r"iop[a-z0-9]+", identifier),
                    "Service account deletion did not return an operation")
            deadline = time.monotonic() + 30
            while True:
                timeout = kit.rights.remaining(deadline, "service account deletion refusal")
                receipt = kit.rights.get(front, "/operations/" + identifier, self.bearer, timeout)
                require(receipt.get("id") == identifier and type(receipt.get("done")) is bool,
                        "Service account deletion returned an invalid receipt")
                if receipt["done"]:
                    require("response" not in receipt, "Deletion with active keys completed successfully")
                    reply = receipt.get("error", {})
                    break
                time.sleep(0.2)
        require(code in (200, 400) and reply.get("code") == 9,
                "Deletion with active keys did not report FAILED_PRECONDITION")
        account = kit.rights.get(front, self.path, self.bearer)
        require(account.get("id") == self.service, "Service account disappeared after refused deletion")
        listing = kit.rights.get(front, self.path + "/keys", self.bearer)
        rows = listing.get("keys", [])
        require(not listing.get("nextPageToken") and len(rows) == 2 and
                {row.get("id") for row in rows} == keys and all(row.get("svaId") == self.service for row in rows),
                "Active keys changed after refused service account deletion")
        return {"http": code, "error_code": reply["code"], "keys_after_refusal": len(rows)}

    def clear(self, forward, pod, token_port, env, *, delete_account=False):
        if self.service is None:
            return
        rest = forward.open("pod/" + pod, 9098)
        front = kit.rights.PublicFront(f"https://localhost:{rest}", f"https://localhost:{token_port}", self.pki / "ca.crt")
        code, listing = front.json("GET", self.path + "/keys", self.bearer)
        if code == 401:
            self.renew(front, env)
            code, listing = front.json("GET", self.path + "/keys", self.bearer)
        require(code == 200 and not listing.get("nextPageToken"), "Could not list keys of the synthetic account")
        keys = listing.get("keys", [])
        require(len(keys) <= 2 and all(key.get("svaId") == self.service and
                isinstance(key.get("id"), str) and re.fullmatch(r"soc[a-z0-9]{17}", key["id"]) for key in keys),
                "Unexpected credentials on the synthetic account")
        for key in keys:
            kit.rights.operation(front, "DELETE", self.path + "/keys/" + key["id"], self.bearer, None,
                                 time.monotonic() + 30)
            self.revoked += 1
        path = self.path
        listing = kit.rights.get(front, path + "/keys", self.bearer)
        require(not listing.get("keys") and not listing.get("nextPageToken"),
                "Synthetic account still has active credentials")
        self.keys.clear()
        self.service = None
        if delete_account:
            _, result = kit.rights.operation(front, "DELETE", path, self.bearer, None, time.monotonic() + 30)
            require(result.get("@type") == "type.googleapis.com/google.protobuf.Empty",
                    "Service account deletion returned an invalid success receipt")
            code, missing = front.json("GET", path, self.bearer)
            require(code == 404 and missing.get("code") == 5, "Deleted service account was still readable")
            return {"operation_http": 200, "read_back": code}

    def login_lane(self, port):
        # The fixture helper runs in this probe's own process. Use its edge
        # source for this synthetic account only, away from registration load.
        kit.login_lane.SOURCE = self.session_source
        return kit.login_lane.LaneHttp(f"https://localhost:{port}", self.pki)

    def close_session(self, forward, pod, peer):
        first = self.login_lane(forward.open("pod/" + pod, 9100))
        second = first if pod == peer else self.login_lane(forward.open("pod/" + peer, 9100))
        cookies = {kit.login_lane.SESSION_COOKIE: self.session}

        def submit(name, path):
            token, context = kit.login_lane.form_token(first, name, cookies)
            return first.ask("POST", path, body={"csrfToken": token}, cookies={**cookies, kit.login_lane.FORM_COOKIE: context})

        code, _, body = submit("session-end", "/iam/v1/auth/sessions/end-others")
        require(code == 200 and type(json_body(body.encode()).get("ended")) is int,
                "Could not end the other synthetic sessions")
        code, _, body = first.ask("GET", "/iam/v1/auth/sessions", cookies=cookies)
        sessions = json_body(body.encode())
        rows = sessions.get("sessions", [])
        require(code == 200 and len(rows) == 1 and rows[0].get("current") is True and not sessions.get("nextPageToken"),
                "Expected only the synthetic owner's current session")

        logout, headers, body = submit("logout", kit.journey.LOGOUT)
        require(logout == 200 and kit.login_lane.cookie_value(headers, kit.login_lane.SESSION_COOKIE) == ""
                and json_body(body.encode()) == {}, "Logout did not clear the synthetic session cookie")
        refused, _, body = second.ask("GET", "/iam/v1/auth/sessions", cookies=cookies)
        require(refused == 401 and json_body(body.encode()).get("code") == 16,
                "The former synthetic session was not refused")
        self.session = None
        return {"logout": logout, "previous_cookie": refused}


class Run:
    def __init__(self, args):
        self.site = kit.active.Installation()
        self.control = args.control
        require(self.control.parent == self.site.work and self.control.is_dir() and not self.control.is_symlink()
                and re.fullmatch(r"[a-f0-9]{40}", args.revision) and args.pki.parent == self.site.work,
                "Invalid private work directory or product revision")
        self.revision = args.revision
        self.pki = args.pki
        self.clients = ClientFixtures(args.environment, args.pki)
        self.env = None
        self.proofs = {}
        self.previous = None
        self.stage = None
        self.auth_key = source()
        self.exchange_source = source()
        self.phases = []

    def pods(self, count):
        actual = self.site.wait_ready(count)
        deployment = json.loads(self.site.k("get", kit.active.DEPLOYMENT, "-o", "json"))
        containers = deployment["spec"]["template"]["spec"]["containers"]
        require([row["image"] for row in containers if row["name"] == "kaname"] == ["kaname:" + self.revision],
                "Current deployment does not match the requested product revision")
        return actual

    def rates(self, peers):
        def client(index):
            return lambda conn: protected_probe(conn, self.exchange_source, self.clients.form(index))

        def auth(source_ip):
            return lambda conn: authorize_probe(conn, source_ip, self.env)

        # The prior stage may have left a partially refilled bucket.
        time.sleep(1.05)
        return {"client": exercise_pace(peers, PACES["client"], 200, client(0), client(1)),
                "authorize": exercise_pace(peers, PACES["authorize"], 302, auth(self.auth_key), auth(source()))}

    def phase(self, name, count):
        pods = self.pods(count)
        names = sorted(pods)
        with ExitStack() as stack:
            forward = kit.Forwarding(self.site, self.control, stack)
            peers = [Peer(pod, forward, self.pki, stack) for pod in names]
            phase = {"phase": name, "replicas": count}
            if name in ("one", "three", "five", "before-replacement"):
                self.proofs[name] = ProofWindow(peers)
                phase["proofs"] = self.proofs[name].report()
            if name == "one":
                self.env = self.clients.issue(forward, names[0], peers[0].port)
                phase["active_key_delete"] = self.clients.active_key_delete
            if name in ("one", "three", "five", "after-replacement"):
                phase.update(self.rates(peers))
            if name == "before-replacement":
                self.previous = pods
            elif name == "after-replacement":
                phase["change"] = wait_replacement(self.previous, pods)
                phase["same_window_blocked_pods"] = len(self.proofs["before-replacement"].assert_blocked(peers))
                phase["empty_account_delete"] = self.clients.clear(
                    forward, names[0], peers[0].port, self.env, delete_account=True)
                phase["closed_session"] = self.clients.close_session(forward, names[0], names[-1])
            elif name == "restored":
                phase["refilled_proof_windows"] = [window.check_refilled(peers[0]) for window in self.proofs.values()]
            require(self.site.ready(count) == pods, "API pods changed during the quota measurement")
        self.phases.append(phase)

    def clear(self):
        if self.clients.service is not None or self.clients.session is not None:
            count = self.site.resource()["spec"]["replicas"]
            pod = sorted(self.pods(count))[0]
            with ExitStack() as stack:
                forward = kit.Forwarding(self.site, self.control, stack)
                token = forward.open("pod/" + pod, 9096)
                # The fixture can already exist if issue() stopped before
                # returning the environment to the first stage.
                env = self.env or {entry["key"]: entry["value"] for entry in
                                   kit.active.read(self.clients.environment)["values"]}
                self.clients.clear(forward, pod, token, env)
                if self.clients.session is not None:
                    self.clients.close_session(forward, pod, pod)

    def run(self):
        try:
            for name, count in STAGES:
                self.stage = name
                kit.active.wait_for("quota stage " + name, 1200, (self.control / f"request-{name}").exists, 0.1)
                self.phase(name, count)
                (self.control / f"done-{name}").touch(exist_ok=False)
                print(f"AA-09 {name}: {count} API replicas verified", file=sys.stderr, flush=True)
        finally:
            self.clear()
        return report(self.revision, self.phases, self.clients.revoked)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--environment", required=True, type=Path)
    parser.add_argument("--pki", required=True, type=Path)
    parser.add_argument("--control", required=True, type=Path)
    parser.add_argument("--revision", required=True)
    args = parser.parse_args()
    run = None

    def stop(*_):
        raise Failed("Interrupted")

    signal.signal(signal.SIGTERM, stop)
    os.umask(0o077)
    try:
        run = Run(args)
        print(json.dumps(run.run(), sort_keys=True), flush=True)
    except Exception as exc:
        phase = run.stage if run is not None else "startup"
        detail = str(exc) if isinstance(exc, Failed) else type(exc).__name__
        print(f"AA-09 failed during {phase}: {detail}", file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
