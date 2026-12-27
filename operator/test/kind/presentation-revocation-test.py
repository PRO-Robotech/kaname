#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Network-free checks of the presentation-revocation client and receipts."""

from importlib import import_module
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.error import URLError

client = import_module("presentation-revocation")


class Front:
    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def json(self, method, path, bearer, *, timeout):
        self.calls.append((method, path, bearer))
        response = self.responses[bearer]
        if isinstance(response, BaseException):
            raise response
        return response


def refusal(http, rpc, message, details=None):
    return http, {"code": rpc, "message": message, "details": [] if details is None else details}


DENIED = refusal(401, 16, "credential is not accepted")
UNAVAILABLE = refusal(503, 14, "authorization service unavailable")
GOOD = {
    "target": (200, {"id": "target-account"}),
    "neighbor": (200, {"id": "neighbor-account"}),
    "machine": (200, {"subject": "service_account:machine-id"}),
}
WARM = ("A", "B")
ALL = ("A", "B", "C2")


class PresentationFixtureTest(unittest.TestCase):
    def setUp(self):
        self.faults = import_module("presentation-faults")
        self.peers = {"a": "uid-a", "b": "uid-b", "c": "uid-c"}
        self.revision = "a" * 40
        self.obj = {"metadata": {"uid": "owner"}, "spec": {"replicas": 1}, "status": {"image": "image-id"}}
        self.site = SimpleNamespace(
            uid="owner", resource=lambda: self.obj, query=lambda *_: True,
            wait_ready=lambda n: {"a": "uid-a"} if n == 1 else {"a": "uid-a", "b": "uid-b", "d": "uid-d"},
            scale=lambda old, new: dict(self.peers), ready=lambda n: dict(self.peers))

    def test_expired_edge_stops_before_scaling(self):
        site = SimpleNamespace(work=client.Path("fixture"))
        with patch.object(client.Path, "is_file", return_value=True), \
                patch.object(client.subprocess, "run", return_value=SimpleNamespace(returncode=1)), \
                self.assertRaisesRegex(client.Failed, "edge certificate"):
            client.check_edge(site)

    def test_confirm_owner_and_image_before_scaling(self):
        with patch.object(self.faults.session, "image_revision", return_value=self.revision), \
                patch.object(self.faults.session, "pod_image", return_value="image-id"), \
                patch.object(self.site, "scale", return_value=self.peers) as scale:
            for row, key, wrong in (("metadata", "uid", "replaced"), ("spec", "image", "kaname:other"),
                                    ("status", "image", "unrelated")):
                with self.subTest(key=key), patch.dict(self.obj[row], {key: wrong}), \
                        self.assertRaises(self.faults.session.journey.Failed):
                    self.faults.Controller(self.site).__enter__()
                scale.assert_not_called()
            self.faults.Controller(self.site).__enter__()
            scale.assert_called_once_with(1, 3)

    def test_replace_only_the_confirmed_source(self):
        controller = self.faults.Controller(self.site)
        controller.peers = self.peers
        source = SimpleNamespace(name="c", alias="C", uid="uid-c")
        with patch.object(self.faults.session, "delete_source") as drop:
            with self.assertRaises(self.faults.session.journey.Failed):
                controller("replace", SimpleNamespace(name="c", alias="C", uid="stale"))
            drop.assert_not_called()
            controller("replace", source)
            drop.assert_called_once_with(self.site, source)
            self.assertEqual(controller.peers, self.site.wait_ready(3))


class PresentationRevocationTest(unittest.TestCase):
    def setUp(self):
        self.probes = {
            "target": client.Probe("target", "/accounts/target-account", {"id": "target-account"}),
            "neighbor": client.Probe("neighbor", "/accounts/neighbor-account", {"id": "neighbor-account"}),
            "machine": client.Probe("machine", "/me", {"subject": "service_account:machine-id"}),
        }

    def observe(self, phase, aliases, responses):
        pods = {alias: SimpleNamespace(front=Front(responses)) for alias in aliases}
        with patch.object(client.journey, "token_claims", return_value={"exp": 300}), patch.object(client.time, "time", return_value=100):
            result = client.observe(phase, pods, self.probes)
        for pod in pods.values():
            sent = pod.front.calls
            self.assertEqual(sent, [("GET", self.probes[role].path, role) for role in responses])
        return result

    def all_stages(self):
        return {
            "before_end": self.observe("before_end", WARM, GOOD),
            "after_end": self.observe("after_end", WARM, {**GOOD, "target": DENIED}),
            "authorization_outage": self.observe("authorization_outage", WARM, {
                "target": DENIED, "neighbor": UNAVAILABLE, "machine": GOOD["machine"],
            }),
            "authorization_restored": self.observe("authorization_restored", WARM, {**GOOD, "target": DENIED}),
            "authentication_outage": self.observe("authentication_outage", ALL, dict.fromkeys(GOOD, DENIED)),
            "recovered": self.observe("recovered", ALL, {**GOOD, "target": DENIED}),
        }

    def test_receipt_checks_actual_outcomes_and_publishes_only_aggregates(self):
        report = client.receipt(self.all_stages())
        self.assertEqual(report, {
            "schema": 1, "replacements": 1, "confirmed_session_ends": 1,
            "phases": {
                "before_end": {"replicas": 2, "outcomes": [{"http": 200, "rpc": 0, "count": 6}]},
                "after_end": {"replicas": 2, "outcomes": [
                    {"http": 200, "rpc": 0, "count": 4}, {"http": 401, "rpc": 16, "count": 2},
                ]},
                "authorization_outage": {"replicas": 2, "outcomes": [
                    {"http": 200, "rpc": 0, "count": 2},
                    {"http": 401, "rpc": 16, "count": 2}, {"http": 503, "rpc": 14, "count": 2},
                ]},
                "authorization_restored": {"replicas": 2, "outcomes": [
                    {"http": 200, "rpc": 0, "count": 4}, {"http": 401, "rpc": 16, "count": 2},
                ]},
                "authentication_outage": {"replicas": 3, "outcomes": [{"http": 401, "rpc": 16, "count": 9}]},
                "recovered": {"replicas": 3, "outcomes": [
                    {"http": 200, "rpc": 0, "count": 6}, {"http": 401, "rpc": 16, "count": 3},
                ]},
            },
        })
        public = json.dumps(report)
        for identifier in ("target-account", "neighbor-account", "machine-id", "C2"):
            self.assertNotIn(identifier, public)

    def test_publish_requires_revision_and_observed_interruptions(self):
        partial = client.receipt(self.all_stages())
        events = {"authn-down": [4, 3, 3], "authz-down": [1, 1, 0]}
        result = client.completed_report("a" * 40, partial, events)
        self.assertEqual(result["restored_replicas"], 1)
        self.assertEqual(result["revision"], "a" * 40)
        self.assertEqual(result["interrupted_reads"], {
            "order": ["A", "B", "C2"], "authentication": [4, 3, 3], "authorization": [1, 1, 0],
        })
        for key, value in (("authn-down", [3, 2, 3]), ("authn-down", [3, 3]),
                           ("authz-down", [True, 1, 0]), ("authz-down", [1, 1, 1]),
                           ("authz-down", [0, 1, 1]), ("authz-down", [1, 0, 1]),
                           ("authz-down", [0, 1, 0]), ("unexpected", [])):
            with self.subTest(key=key, value=value), self.assertRaises(client.Failed):
                client.completed_report("a"*40, partial, {**events, key: value})
        with self.assertRaises(client.Failed):
            client.completed_report("not-a-revision", partial, events)

    def test_receipt_rejects_missing_fresh_pod_and_role_swapped_outcome(self):
        stages = self.all_stages()
        stages["authentication_outage"].pop(("C2", "target"))
        with self.assertRaisesRegex(client.Failed, "missing or unexpected"):
            client.receipt(stages)
        stages = self.all_stages()
        peer = stages["authorization_outage"]
        peer["A", "target"], peer["A", "neighbor"] = peer["A", "neighbor"], peer["A", "target"]
        with self.assertRaisesRegex(client.Failed, "missing or unexpected"):
            client.receipt(stages)

    def test_refusal_rejects_both_wrong_layer_and_noncanonical_status(self):
        wrong = [
            DENIED, (503, {**UNAVAILABLE[1], "code": 16}), (401, UNAVAILABLE[1]),
            refusal(503, 14.0, "authorization service unavailable"),
            refusal(503, 14, "service unavailable"),
            refusal(503, 14, "authorization service unavailable", [{"private": "response-secret"}]),
            (200, {}),
        ]
        for response in wrong:
            with self.subTest(response=response):
                with self.assertRaisesRegex(client.Failed, "HTTP 503 / gRPC 14") as error:
                    self.probes["neighbor"].check(Front({"neighbor": response}), client.AUTHZ)
                self.assertNotIn("response-secret", str(error.exception))

    def test_valid_controls_require_expected_resources(self):
        front = Front({"neighbor": (200, {"id": "wrong-account"})})
        with self.assertRaisesRegex(client.Failed, "synthetic identity"):
            self.probes["neighbor"].check(front, None)

    def test_transport_or_non_json_response_never_counts_as_refusal(self):
        for failure in (URLError("network-secret"), TimeoutError("network-secret"),
                        client.rights.CheckFailed("body-secret")):
            with self.subTest(error=type(failure).__name__):
                responses = dict.fromkeys(GOOD, DENIED)
                responses["target"] = failure
                with self.assertRaisesRegex(client.Failed, "no usable HTTP JSON response") as error:
                    self.observe("authentication_outage", ALL, responses)
                self.assertNotIn("-secret", str(error.exception))

    def test_expired_token_invalidates_both_denied_and_successful_observations(self):
        for expiry in (None, True, 100, 109, "250"):
            with self.subTest(expiry=expiry), patch.object(client.time, "time", return_value=100), \
                    patch.object(client.journey, "token_claims", return_value={"exp": expiry}):
                with self.assertRaisesRegex(client.Failed, "expiry margin"):
                    self.probes["target"].unexpired()

    def test_fault_restores_even_when_activation_or_probe_fails(self):
        for activation_fails in (True, False):
            calls = []

            def controller(action):
                calls.append(action)
                if activation_fails and action == "authn-down":
                    raise OSError("activation failed")

            with self.assertRaises(OSError):
                with client.fault(controller, "authn-down"):
                    raise OSError("probe failed")
            self.assertEqual(calls, ["authn-down", "restore"])

    def test_pod_uid_and_container_changes_are_detectable_even_during_outage(self):
        pods = [SimpleNamespace(name="pod-a", uid="pod-uid-a", alias="A")]
        row = {"metadata": {"name": "pod-a", "uid": "pod-uid-a"},
               "status": {"containerStatuses": [{"name": "kaname", "ready": False, "containerID": "instance-a"}]}}
        installation = SimpleNamespace(api_pods=lambda: [row])
        self.assertEqual(client.instances(installation, pods, ready=False), {"A": "instance-a"})
        with self.assertRaises(client.Failed):
            client.instances(installation, pods, ready=True)
        row["metadata"]["uid"] = "pod-uid-b"
        with self.assertRaises(client.Failed):
            client.instances(installation, pods, ready=False)


if __name__ == "__main__":
    unittest.main()
