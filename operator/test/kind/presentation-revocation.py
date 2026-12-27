#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Exercise session revocation and fail-closed presentation on the own Kind installation."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from http.client import HTTPException
from importlib import import_module
import json
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import time
import traceback

sys.dont_write_bytecode = True
session = import_module("session-active")
journey = session.journey
rights = session.rights

ACCOUNTS = "/iam/v1/accounts/"
SERVICE_ACCOUNTS = "/iam/v1/serviceAccounts"
AUTHN = (401, 16, "credential is not accepted")
AUTHZ = (503, 14, "authorization service unavailable")
WARM = ("A", "B")
ALL = (*WARM, "C2")
ROLES = ("target", "neighbor", "machine")
# Each cell names the required outcome for that credential on every selected pod.
PHASES = {
    "before_end": (WARM, (None, None, None)),
    "after_end": (WARM, (AUTHN, None, None)),
    "authorization_outage": (WARM, (AUTHN, AUTHZ, None)),
    "authorization_restored": (WARM, (AUTHN, None, None)),
    "authentication_outage": (ALL, (AUTHN, AUTHN, AUTHN)),
    "recovered": (ALL, (AUTHN, None, None)),
}


class Failed(Exception):
    """A diagnostic containing only fixed labels and numeric counts."""


def require(condition, message):
    if not condition:
        raise Failed(message)


@dataclass(frozen=True, repr=False)
class Probe:
    bearer: str
    path: str
    expected_fields: dict

    def unexpired(self):
        expires = journey.token_claims(self.bearer).get("exp")
        require(type(expires) is int and expires > time.time() + 10,
                "A test bearer reached its expiry margin")

    def check(self, front, expected):
        status, doc = front.json("GET", self.path, self.bearer, timeout=15)
        if expected is None:
            require(status == 200 and all(doc.get(key) == value for key, value in self.expected_fields.items()),
                    "Expected a successful response for the synthetic identity")
            return status, 0
        http, rpc, message = expected
        require(type(doc.get("code")) is int and status == http
                and doc == {"code": rpc, "message": message, "details": []},
                f"Expected the public refusal HTTP {http} / gRPC {rpc}")
        return status, rpc


class Pod(session.Pod):
    def record(self, step, status):
        # Ceremony calls validate their own responses. Only the matrices
        # below contribute to the published receipt.
        pass


def instances(installation, pods, *, ready):
    wanted = {pod.name: pod for pod in pods}
    observed = {}
    for row in installation.api_pods():
        metadata = row["metadata"]
        pod = wanted.get(metadata["name"])
        if pod is None:
            continue
        serving = [container for container in row["status"].get("containerStatuses", [])
                   if container["name"] == "kaname"]
        require(metadata["uid"] == pod.uid and not metadata.get("deletionTimestamp")
                and len(serving) == 1 and serving[0].get("containerID")
                and (not ready or serving[0].get("ready") is True),
                "A selected pod changed or its serving container could not be verified")
        observed[pod.alias] = serving[0]["containerID"]
    require(len(observed) == len(pods) == len(set(observed.values())),
            "Expected distinct serving containers on all selected pods")
    return observed


def receipt(phases):
    require(tuple(phases) == tuple(PHASES), "The phase receipt is incomplete")
    report = {}
    for phase, (aliases, expected) in PHASES.items():
        wanted = {(alias, role): (200, 0) if refusal is None else refusal[:2]
                  for alias in aliases for role, refusal in zip(ROLES, expected, strict=True)}
        require(phases[phase] == wanted, "The phase receipt has missing or unexpected observations")
        counts = Counter(phases[phase].values())
        report[phase] = {
            "replicas": len(aliases),
            "outcomes": [{"http": http, "rpc": rpc, "count": count}
                         for (http, rpc), count in sorted(counts.items())],
        }
    return {"schema": 1, "replacements": 1, "confirmed_session_ends": 1, "phases": report}


def observe(phase, pods, probes):
    aliases, expected = PHASES[phase]
    require(tuple(pods) == aliases and tuple(probes) == ROLES, "Unexpected replica or credential cohort")
    for probe in probes.values():
        probe.unexpired()

    def on_pod(alias):
        result = {}
        for role, refusal in zip(ROLES, expected, strict=True):
            try:
                result[alias, role] = probes[role].check(pods[alias].front, refusal)
            except Failed as error:
                raise Failed(f"{phase}, replica {alias}, {role}: {error}") from None
            except (rights.CheckFailed, OSError, ValueError, HTTPException):
                raise Failed(f"{phase}, replica {alias}, {role}: no usable HTTP JSON response") from None
        return result

    with ThreadPoolExecutor(max_workers=len(pods)) as pool:
        result = {key: value for answers in pool.map(on_pod, aliases) for key, value in answers.items()}
    for probe in probes.values():
        probe.unexpired()
    return result


@contextmanager
def fault(controller, action):
    """The controller acknowledges the fault before probes and restores it on failure."""
    try:
        controller(action)
        yield
    finally:
        controller("restore")


def machine_probe(pod, observer, admin, account):
    created = pod.operation("create neighbor service account", "POST", SERVICE_ACCOUNTS, admin,
                            {"accountId": account, "name": "aa1286-" + secrets.token_hex(6)})
    service = session.access.resource_id(created.get("id"), "sva")
    path = SERVICE_ACCOUNTS + "/" + service
    row = rights.get(observer.front, path, admin)
    require(row.get("id") == service and row.get("accountId") == account,
            "The synthetic service account was not confirmed in the neighbor account")
    status, issued = pod.front.json("POST", path + "/keys", admin,
                                    body={"description": "AA-08 presentation outage", "ttlSeconds": 900})
    operation = issued.get("id")
    require(status == 200 and isinstance(operation, str) and re.fullmatch(r"iop[a-z0-9]+", operation)
            and issued.get("done") is True and "error" not in issued,
            "The synthetic key operation did not complete")
    material = issued.get("response", {})
    key = session.access.resource_id(material.get("keyId"), "soc")
    private = material.get("privateKeyPem")
    require(material.get("clientId") == key and material.get("key", {}).get("svaId") == service
            and isinstance(private, str) and private, "Key issuance returned invalid one-time material")
    saved = rights.get(observer.front, "/operations/" + operation, admin)
    require(saved.get("id") == operation and saved.get("done") is True
            and saved.get("response") == {"@type": "type.googleapis.com/google.protobuf.Empty", "value": {}},
            "The operation receipt did not confirm one-time key delivery")
    assertion = journey.sign_client_assertion(key, private, key, journey.ISSUER)
    bearer = journey.machine_access(journey.machine_exchange(observer, "synthetic machine exchange", {
        "grant_type": "client_credentials", "client_assertion_type": journey.ASSERTION_TYPE,
        "client_assertion": assertion,
    }), service, key)
    return Probe(bearer, journey.ME, {"subject": "service_account:" + service})


def prepare(pods, env, mailbox):
    a, b, c = pods
    neighbor_email = f"aa1286-neighbor-{secrets.token_hex(8)}@kaname.example.test"
    neighbor_password = secrets.token_urlsafe(32)
    neighbor_id, _ = journey.register_and_verify(a, b, c, mailbox, neighbor_email, neighbor_password)
    _, neighbor, _ = journey.check_mfa(a, b, c, env, neighbor_email, neighbor_password, neighbor_id)
    neighbor_identity = journey.read_identity(a, "neighbor identity", neighbor, neighbor_id, neighbor_email, level="2")
    neighbor_account = session.access.owned_account(neighbor_identity)

    target_email = f"aa1286-target-{secrets.token_hex(8)}@kaname.example.test"
    target_id, cookie = journey.register_and_verify(a, b, c, mailbox, target_email, secrets.token_urlsafe(32))
    machine = machine_probe(b, c, neighbor, neighbor_account)
    code = journey.authorization(a, "authorize target session", env, cookie)
    target, _ = journey.pair(journey.token(b, "exchange target session", env, code))
    target_identity = journey.read_identity(c, "target identity", target, target_id, target_email)
    target_account = session.access.owned_account(target_identity)
    require(target_id != neighbor_id and target_account != neighbor_account
            and len({target, neighbor, machine.bearer}) == 3, "Expected independent synthetic identities")
    return cookie, {
        "target": Probe(target, ACCOUNTS + target_account, {"id": target_account}),
        "neighbor": Probe(neighbor, ACCOUNTS + neighbor_account, {"id": neighbor_account}),
        "machine": machine,
    }


def run(installation, env_path, controller):
    os.environ["no_proxy"] = "localhost,127.0.0.1," + os.environ.get("no_proxy", "")
    session.login_lane.SOURCE = "203.0.113.17"
    env = rights.environment(env_path)
    revision = session.image_revision()
    initial = controller.peers.copy()
    stages = {}

    with tempfile.TemporaryDirectory(dir=installation.work, prefix="presentation-revocation-") as log_dir, ExitStack() as stack:
        forwarding = session.Forwarding(installation, log_dir, stack)
        pki = installation.work / "edge"
        a, b, c = [Pod(name, uid, alias, pki, forwarding, None)
                   for (name, uid), alias in zip(sorted(initial.items()), "ABC", strict=True)]
        images = {session.pod_image(installation, pod, revision) for pod in (a, b, c)}
        require(len(images) == 1, "The three API pods have different product images")
        mailbox_port = forwarding.open("service/kaname-ci-mail", 8025)
        mailbox = session.login_lane.Mailbox(f"http://127.0.0.1:{mailbox_port}")
        cookie, probes = prepare((a, b, c), env, mailbox)
        journey.current(a, "target session confirmed on first peer", cookie)
        context = journey.form(c, "prepare target session logout", "logout", cookie)

        warm = {pod.alias: pod for pod in (a, b)}
        serving = instances(installation, (a, b, c), ready=True)
        start = time.monotonic()
        stages["before_end"] = observe("before_end", warm, probes)
        ended = journey.submit(c, "end target session on third replica", journey.LOGOUT, context).expect(200)
        require(ended.document() == {} and ended.carrier() == "", "Logout did not confirm the synthetic session end")
        stages["after_end"] = observe("after_end", warm, probes)
        require(time.monotonic() - start < journey.VERDICT_CACHE_S,
                "The warm peers were not checked within the original cache window")
        journey.inactive(b, "ended session cookie refused by a warm peer", cookie)
        require(instances(installation, (a, b, c), ready=True) == serving,
                "A previously warmed container changed during revocation")

        controller("replace", c)
        after = controller.peers
        name, uid = session.select_replacement(initial, after, c)
        fresh = Pod(name, uid, "C2", pki, forwarding, None)
        require(session.pod_image(installation, fresh, revision) in images, "The replacement changed the product image")
        selected = (a, b, fresh)
        serving_after = instances(installation, selected, ready=True)
        require(all(serving_after[alias] == serving[alias] for alias in WARM)
                and serving_after["C2"] not in serving.values(), "Unexpected serving process replacement")

        with fault(controller, "authz-down"):
            stages["authorization_outage"] = observe("authorization_outage", warm, probes)
            require(instances(installation, selected, ready=False) == serving_after,
                    "A serving container changed during the authorization outage")

        stages["authorization_restored"] = observe("authorization_restored", warm, probes)

        # Open the replacement's forwards while it is ready. Its first
        # request with any test bearer runs during the full outage.
        _ = fresh.front
        peers = {**warm, "C2": fresh}
        with fault(controller, "authn-down"):
            stages["authentication_outage"] = observe("authentication_outage", peers, probes)
            require(instances(installation, selected, ready=False) == serving_after,
                    "A serving container changed during the authentication outage")

        stages["recovered"] = observe("recovered", peers, probes)
        journey.inactive(fresh, "ended session cookie refused after recovery", cookie)
        require(instances(installation, selected, ready=True) == serving_after,
                "A serving container changed during recovery")
    return revision, receipt(stages)


def completed_report(revision, report, interruptions):
    require(isinstance(revision, str) and session.SHA.fullmatch(revision),
            "Missing product revision")
    require(set(interruptions) == {"authz-down", "authn-down"},
            "Incomplete database interruption evidence")
    authn, authz = interruptions["authn-down"], interruptions["authz-down"]
    require(all(type(row) is list and len(row) == 3
                and all(type(value) is int and value >= 0 for value in row)
                for row in (authn, authz)), "Invalid database interruption counts")
    require(min(authn) >= 3 and min(authz[:2]) >= 1 and authz[2] == 0,
            "Missing database reads during the outage")
    return {**report, "revision": revision, "restored_replicas": 1,
            "interrupted_reads": {"order": list(ALL), "authentication": authn, "authorization": authz}}


def check_edge(installation):
    pki = installation.work / "edge"
    require(all((pki / name).is_file() for name in ("ca.crt", "edge.crt", "edge.key")),
            "Missing credentials for the synthetic Kind edge")
    # A stale fixture must fail before the first scaling operation.
    check = subprocess.run(["openssl", "x509", "-in", str(pki / "edge.crt"), "-noout", "-checkend", "480"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, check=False)
    require(check.returncode == 0, "The Kind edge certificate is invalid or expires during the test")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--environment", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    signal.signal(signal.SIGTERM, session.interrupted)
    try:
        installation = session.active.Installation(require_binding_load=False)
        check_edge(installation)
        with session.load_sibling("presentation-faults").Controller(installation) as controller:
            revision, observations = run(installation, args.environment, controller)
        # Publish only after both the test transaction and original replica count are restored.
        report = completed_report(revision, observations, controller.observed)
    except Failed as error:
        print(f"AA-07/AA-08 presentation revocation failed: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("AA-07/AA-08 presentation revocation interrupted", file=sys.stderr)
        return 130
    except Exception as error:
        # Only identifiers from this checked-in test suite. Exception messages
        # or local variables can contain private response data.
        frames = [(Path(frame.f_code.co_filename).stem, line)
                  for frame, line in traceback.walk_tb(error.__traceback__)
                  if Path(frame.f_code.co_filename).parent == Path(__file__).parent]
        print("AA-07/AA-08 presentation failed at", frames[-5:], file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
