#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Run the AA-03, AA-07 and AA-08 API journeys on the isolated own Kind installation."""

import argparse
from collections import Counter
from contextlib import ExitStack
from functools import cached_property
from http.client import HTTPException
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True


def load_sibling(name):
    path = Path(__file__).with_name(name + ".py")
    spec = spec_from_file_location(name, path)
    module = module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


active = load_sibling("binding-active")
rights = load_sibling("binding-rights")
journey = load_sibling("session-journey")
access = load_sibling("session-access")
registration = load_sibling("registration-barrier")
recovery = load_sibling("session-recovery")
overlap = load_sibling("session-overlap")
force_logout = load_sibling("session-force-logout")

import seed_login_lane as login_lane  # noqa: E402

LISTENERS = {"internal": 9091, "lane": 9100, "issuance": 9096, "rest": 9098, "jwks": 9097}
POD_UID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
SHA = re.compile(r"[0-9a-f]{40}")
PHASES = {
    "mail_confirmation": (11, set("ABC")),
    "recovery": (14, set("ABC")),
    "session_handoff": (10, {"A", "B", "C", "A2"}),
    "oauth_replay": (16, {"B", "C", "A2"}),
    "key_rotation": (14, {"B", "C", "A2"}),
    "revocation": (20, {"B", "C", "A2", "B2"}),
    "mfa": (14, {"B2", "C", "A2"}),
    "backup_code": (15, {"B2", "C", "A2"}),
    "selected_session_end": (14, {"B2", "C", "A2"}),
    "client_assertion": (17, {"B2", "C", "A2"}),
    "federated_assertion": (15, {"B2", "C", "A2"}),
    "aa07_identities": (28, access.PODS),
    "aa07_operator": (7, access.PODS),
    "force_logout": (92, access.PODS),
}
REPLACEMENTS = (("A", "A2"), ("B", "B2"))
OPERATION_STEPS = {
    ("client_assertion", "POST", journey.CREATE_SERVICE_ACCOUNT): "service_account_create",
    ("client_assertion", "DELETE", journey.REVOKE_MACHINE_KEY): "machine_key_revoke",
    ("federated_assertion", "DELETE", journey.REVOKE_MACHINE_KEY): "machine_key_revoke",
}
HTTP_STATUSES = {200, 302, 400, 401, 403, 404, 409}
PHASE_OUTCOMES = {
    "recovery": {200: 9, 401: 5},
    "backup_code": {200: 11, 302: 1, 401: 3},
    "selected_session_end": {200: 8, 400: 1, 401: 3, 404: 2},
    "client_assertion": {200: 11, 401: 6},
    "federated_assertion": {200: 9, 401: 6},
    "aa07_identities": {200: 18, 302: 2, 400: 2, 401: 4, 403: 2},
    "aa07_operator": {200: 6, 302: 1},
    "force_logout": {200: 64, 302: 6, 400: 4, 401: 16, 403: 2},
}


class Receipt:
    def __init__(self, revision):
        self.revision = revision
        self.observations = {}
        self.replacements = []
        self.phase = None
        self.access_evidence = None
        self.registration_evidence = None
        self.recovery_evidence = None
        self.force_logout_evidence = None

    def begin(self, phase):
        journey.require(phase in PHASES and phase not in self.observations, "Invalid report phase")
        self.phase = phase
        self.observations[phase] = Counter()

    def record(self, alias, status):
        journey.require(self.phase in PHASES and alias in PHASES[self.phase][1] and type(status) is int
                        and status in HTTP_STATUSES, "Invalid report observation")
        self.observations[self.phase][alias, status] += 1

    def replaced(self, removed, replacement):
        index = len(self.replacements)
        journey.require(index < len(REPLACEMENTS) and (removed, replacement) == REPLACEMENTS[index],
                        "Invalid replacement in the session report")
        self.replacements.append((removed, replacement))

    def finish(self):
        registration.validate_evidence(self.registration_evidence)
        recovery.validate_evidence(self.recovery_evidence)
        expected_force_logout = {
            "step_up_denials": 2,
            "writer": "C", "operation_reader": "A2", "audit_events": 1, "ended_sessions": 2, "later_sessions": 2,
            "overlap_reads_before": 3, "overlap_reads_after": 3, "overlap_live": 1,
            "overlap_before": ["A2", "B2", "C"], "overlap_after": ["A2", "B2", "C"],
            "same_waiter": True, "holder_released": True, "fixture_removed": True,
            "family_ends": 2, "family_live": 3,
        }
        journey.require(self.force_logout_evidence == expected_force_logout
                        and all(type(self.force_logout_evidence[key]) is type(value)
                                for key, value in expected_force_logout.items()), "Incomplete ForceLogout evidence")
        journey.require(SHA.fullmatch(self.revision) and tuple(self.observations) == tuple(PHASES)
                        and tuple(self.replacements) == REPLACEMENTS and self.access_evidence is not None,
                        "Incomplete session report")
        phases = []
        for phase, (expected_count, expected_pods) in PHASES.items():
            observed = self.observations[phase]
            journey.require(set(alias for alias, _ in observed) == expected_pods
                            and sum(observed.values()) == expected_count
                            and all(type(status) is int and status in HTTP_STATUSES and type(count) is int and count > 0
                                    for (_, status), count in observed.items()), "Invalid session phase evidence")
            if phase in PHASE_OUTCOMES:
                outcomes = Counter()
                for (_, status), count in observed.items():
                    outcomes[status] += count
                journey.require(outcomes == PHASE_OUTCOMES[phase], "Invalid session phase outcomes")
            phases.append({"phase": phase, "status": "passed", "requests": [
                {"pod": alias, "http": status, "count": count} for (alias, status), count in sorted(observed.items())
            ]})
        return {"schema": 1, "revision": self.revision, "replicas": 3, "restored_replicas": 1,
                "replacements": [{"removed": old, "replacement": new} for old, new in self.replacements],
                "phases": phases, "access": self.access_evidence.finish(), "registration": self.registration_evidence,
                "recovery": self.recovery_evidence, "force_logout": self.force_logout_evidence}


def stop_forward(process):
    if process.poll() is None:
        process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


class Forwarding:
    def __init__(self, installation, files, stack):
        self.installation = installation
        self.files = files
        self.stack = stack

    def open(self, target, remote):
        with tempfile.NamedTemporaryFile(dir=self.files, prefix="forward-") as log:
            process = subprocess.Popen(
                [*self.installation.kubectl, "port-forward", "--address", "127.0.0.1", target, f":{remote}"],
                stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, text=True,
            )
            self.stack.callback(stop_forward, process)

            def local_port():
                journey.require(process.poll() is None, f"Port forward exited for {target} on {remote}")
                output = Path(log.name).read_text(encoding="utf-8")
                match = re.search(rf"^Forwarding from 127\.0\.0\.1:([0-9]+) -> {remote}$", output, re.MULTILINE)
                return int(match[1]) if match else None

            return active.wait_for(f"port forward for {target} on {remote}", 20, local_port, 0.1)


class Pod:
    def __init__(self, name, uid, alias, pki, forwarding, receipt):
        journey.require(active.POD.fullmatch(name) and POD_UID.fullmatch(uid), "Invalid API pod identity")
        self.name = name
        self.uid = uid
        self.alias = alias
        self.pki = pki
        self.forwarding = forwarding
        self.receipt = receipt

    def port(self, listener):
        return self.forwarding.open("pod/" + self.name, LISTENERS[listener])

    @cached_property
    def lane(self):
        return login_lane.LaneHttp(f"https://localhost:{self.port('lane')}", self.pki)

    @cached_property
    def front(self):
        return rights.PublicFront(f"https://localhost:{self.port('rest')}", f"https://localhost:{self.port('issuance')}",
                                  self.pki / "ca.crt")

    @cached_property
    def jwks_port(self):
        return self.port("jwks")

    def read_jwks(self):
        name = "kaname-internal.kaname.svc.cluster.local"
        response = subprocess.run(
            ["curl", "--silent", "--show-error", "--max-time", "10", "--noproxy", "*",
             "--cacert", str(self.pki / "ca.crt"), "--resolve", f"{name}:{self.jwks_port}:127.0.0.1",
             "--write-out", "\n%{http_code}", f"https://{name}:{self.jwks_port}{journey.JWKS}"],
            capture_output=True, text=True, timeout=15, check=False,
        )
        journey.require(response.returncode == 0,
                        f"Signing key publication could not be read on {self.alias} (curl exit {response.returncode})")
        raw, _, status = response.stdout.rpartition("\n")
        return int(status), raw

    def instance_id(self):
        pod = json.loads(self.forwarding.installation.k("get", "pod/" + self.name, "-o", "json"))
        listeners = [row.get("containerID") for row in pod["status"].get("containerStatuses", [])
                     if row["name"] == "kaname" and row["ready"]]
        journey.require(pod["metadata"]["uid"] == self.uid and len(listeners) == 1 and listeners[0],
                        f"Could not verify the serving process on {self.alias}")
        return listeners[0]

    def operation(self, step, method, path, bearer, body, *, on_conflict=None):
        try:
            _, result = rights.operation(self.front, method, path, bearer, body, time.monotonic() + 30)
        except rights.OperationFailed as error:
            if self.receipt is None:
                raise
            phase = self.receipt.phase
            phase = phase if type(phase) is str and phase in PHASES else None
            alias = self.alias
            replica = alias if phase is not None and type(alias) is str and alias in PHASES[phase][1] else None
            operation = OPERATION_STEPS.get((phase, method, step)) if type(method) is type(step) is str else None
            diagnostic = {
                "phase": phase,
                "replica": replica,
                "operation": operation,
                "accept_http": error.accept_http,
                "poll_http": error.poll_http,
                "rpc_status": error.rpc_status,
                "serialization_conflict": error.serialization_conflict,
            }
            if (on_conflict is not None and error.serialization_conflict and operation == "service_account_create"
                    and path == journey.SERVICE_ACCOUNTS and replica is not None):
                on_conflict()
            raise rights.CheckFailed("operation failed " + json.dumps(diagnostic, sort_keys=True)) from None
        self.record(step, 200)
        return result

    def record(self, step, status):
        case = "AA-07" if self.receipt.phase in {"aa07_identities", "aa07_operator"} else "AA-08"
        print(f"{case} {step} on {self.alias} returned HTTP {status}", file=sys.stderr, flush=True)
        self.receipt.record(self.alias, status)


def select_replacement(initial, after, original):
    peers = {name: uid for name, uid in initial.items() if name != original.name}
    journey.require(len(initial) == len(after) == 3 and initial.get(original.name) == original.uid
                    and original.uid not in after.values()
                    and all(after.get(name) == uid for name, uid in peers.items()),
                    "Replacing the source changed more than one pod or kept the original UID")
    names = set(after) - set(peers)
    journey.require(len(names) == 1, "Could not identify the replacement pod")
    name = names.pop()
    return name, after[name]


def delete_source(installation, original):
    target = "pod/" + original.name
    current_uid = installation.k("get", target, "-o", "jsonpath={.metadata.uid}")
    journey.require(current_uid == original.uid, "The original pod changed before the deletion")
    installation.k("delete", target, "--grace-period=1", "--wait=true", "--timeout=24s")
    journey.require(not installation.k("get", target, "--ignore-not-found", "-o", "name"),
                    "The original pod remained present after deletion")
    print(f"AA-08 deleted source {original.alias}", file=sys.stderr, flush=True)


def retire(installation, pod, kid):
    process = subprocess.run(
        [*installation.kubectl, "exec", "pod/" + pod.name, "-c", "kaname", "--",
         "/run/kaname/tools/kaname-launch", "serve", "/usr/local/bin/kaname",
         "signing-key", "retire", "-kid=" + kid, "-decided-by=kaname-kind-aa08"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=75, check=False,
    )
    journey.require(process.returncode == 0, f"Signing-key retirement on {pod.alias} failed (exit {process.returncode})")
    print(f"AA-08 retired the signing key through {pod.alias}", file=sys.stderr, flush=True)


def image_revision():
    repository = Path(__file__).resolve().parents[3]
    result = subprocess.run(["git", "-C", str(repository), "rev-parse", "HEAD"], capture_output=True,
                            text=True, timeout=10, check=True)
    revision = result.stdout.strip()
    journey.require(SHA.fullmatch(revision) and os.environ.get("GITHUB_SHA") == revision,
                    "The checkout revision does not match the requested image revision")
    return revision


def pod_image(installation, pod, revision):
    document = json.loads(installation.k("get", "pod/" + pod.name, "-o", "json"))
    image = "kaname:" + revision
    containers = [row for row in document["spec"]["containers"] if row["name"] == "kaname"]
    serving = [row for row in document["status"]["containerStatuses"] if row["name"] == "kaname" and row["ready"]]
    journey.require(document["metadata"]["uid"] == pod.uid and len(containers) == len(serving) == 1
                    and containers[0]["image"] == image and serving[0].get("imageID"),
                    f"Could not verify the checked-out product image on {pod.alias}")
    embedded = installation.k("exec", "pod/" + pod.name, "-c", "kaname", "--", "cat", "/etc/kacho/image-revision")
    journey.require(embedded == revision, f"The image revision differs from the checkout on {pod.alias}")
    return serving[0]["imageID"]


def run(installation, environment):
    os.environ["no_proxy"] = "localhost,127.0.0.1," + os.environ.get("no_proxy", "")
    login_lane.SOURCE = "203.0.113.13"  # Separate from the seeded user's and Newman's limits.
    pki = installation.work / "edge"
    journey.require(all((pki / name).is_file() for name in ("ca.crt", "edge.crt", "edge.key")),
                    "Newman's Kind edge credentials are missing")
    env = rights.environment(environment)
    receipt = Receipt(image_revision())
    installation.wait_ready(1)
    try:
        with tempfile.TemporaryDirectory(dir=installation.work, prefix="session-active-") as files, ExitStack() as stack:
            initial = installation.scale(1, 3)
            forwarding = Forwarding(installation, files, stack)
            pods = [Pod(name, uid, alias, pki, forwarding, receipt)
                    for (name, uid), alias in zip(sorted(initial.items()), "ABC", strict=True)]
            image_ids = {pod_image(installation, pod, receipt.revision) for pod in pods}
            journey.require(len(image_ids) == 1, "The three replicas are running different build images")
            receipt.registration_evidence = registration.run(installation, pods)
            print("AA-03 verified two concurrent commits and one refused duplicate", file=sys.stderr, flush=True)
            mail_port = forwarding.open("service/kaname-ci-mail", 8025)
            mailbox = login_lane.Mailbox(f"http://127.0.0.1:{mail_port}")
            scenario = stack.enter_context(recovery.Scenario(installation, mailbox, journey))

            live = initial

            def replacement(original):
                nonlocal live
                after = installation.wait_ready(3)
                name, uid = select_replacement(live, after, original)
                alias = original.alias + "2"
                pod = Pod(name, uid, alias, pki, forwarding, receipt)
                journey.require(pod_image(installation, pod, receipt.revision) in image_ids,
                                "The replacement changed the checked-out product image")
                receipt.replaced(original.alias, pod.alias)
                live = after
                if original is pods[0]:
                    receipt.recovery_evidence = scenario.after(pod, pods[1], pods[2])
                print(f"AA-08 replacement {alias} is ready", file=sys.stderr, flush=True)
                return pod

            def check_access(peers, account, owner, owner_id):
                evidence = access.run(peers, env, mailbox, installation, receipt.begin, account, owner, owner_id)
                receipt.begin("force_logout")
                receipt.force_logout_evidence = force_logout.run(peers, env, mailbox, installation)
                return evidence

            def report_create_attempts(peers, since):
                access.report_service_account_create_attempts(installation, peers, since, peers[0])

            receipt.access_evidence = journey.run(
                pods, env, mailbox, lambda pod: delete_source(installation, pod), replacement,
                lambda pod, kid: retire(installation, pod, kid), receipt.begin, check_access,
                scenario.before, report_create_attempts,
            )
    finally:
        resource = installation.resource()
        journey.require(resource["metadata"]["uid"] == installation.uid, "The session installation changed during the test")
        count = resource["spec"]["replicas"]
        journey.require(count in (1, 3), "The replica count was modified outside the session test")
        if count == 3:
            installation.scale(3, 1)
    return receipt.finish()


def interrupted(_signal, _frame):
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--environment", type=Path, required=True, help="Kind own Newman environment after the entry suite")
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, interrupted)
    os.umask(0o077)
    try:
        report = run(active.Installation(require_binding_load=False), args.environment)
    except (journey.Failed, active.Failed, rights.CheckFailed, registration.RegistrationBarrierFailed,
            recovery.Failed, overlap.OverlapFailed) as error:
        print(f"AA-03/AA-07/AA-08 failed: {error}", file=sys.stderr)
        return 1
    except rights.ceremony.FINDINGS + (login_lane.Unmet, OSError, ValueError, KeyError, TypeError, AttributeError,
                                     HTTPException, subprocess.SubprocessError):
        print("AA-03/AA-07/AA-08 failed: Kind, HTTPS, mailbox or the ceremony fixture was unavailable or invalid", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("AA-03/AA-07/AA-08 interrupted", file=sys.stderr)
        return 130
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
