#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Regression tests for the operator selector convergence proof."""

import importlib.util
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

SCRIPT = Path(__file__).resolve().parents[3] / "operator" / "test" / "kind" / "binding-rights.py"
SPEC = importlib.util.spec_from_file_location("binding_rights", SCRIPT)
rights = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rights)


class Stand:
    def __init__(self, *, stale=False, control_leak=False, bad_deny=None, operation_error=False):
        self.account = "accowner"
        self.owner = ("owner-bearer", "usrowner", {"accounts": [{"accountId": self.account, "roles": ["owner"]}]})
        self.reader = ("reader-bearer", "usrreader", {})
        self.control = {"id": "prjcontrol", "name": "default", "accountId": self.account}
        self.project = None
        self.role = None
        self.binding = None
        self.ops = {}
        self.reads = []
        self.label_writes = []
        self.phase_reads = 0
        self.allowed = False
        self.stale = stale
        self.control_leak = control_leak
        self.bad_deny = bad_deny
        self.operation_error = operation_error
        self.pending_read = None

    def token_for(self, front, lane, mailbox, env, email, level):
        if level == "1":
            self.reader_email = email
            return self.reader
        return self.owner

    def receipt(self, kind, row, method):
        op = {"id": f"iop{len(self.ops)}", "done": True, "response": {"@type": "receipt"}}
        if method == "PATCH" and self.operation_error:
            op["error"] = {"code": 10, "message": "opaque detail must not be printed"}
        self.ops[row["id"]] = (op, kind)
        return 200, {"id": op["id"], "done": False}

    def json(self, method, path, bearer, *, body=None, timeout=10):
        route = urlsplit(path)
        path = route.path
        query = parse_qs(route.query)
        if path == "/iam/v1/me":
            return 200, {"subject": "user:usrreader", "userId": "usrreader", "email": self.reader_email}
        if path.startswith("/operations/"):
            return 200, next(op for op, _ in self.ops.values() if op["id"] == path.split("/")[-1])
        if path.endswith("/operations"):
            op, kind = self.ops[path.split("/")[-2]]
            return 200, {"operations": [{**op, "description": kind}]}
        if method == "POST":
            assert bearer == self.owner[0]
            if path == rights.PROJECTS:
                self.project = {**body, "id": "prjtest"}
                return self.receipt("Create", self.project, method)
            if path == rights.ROLES:
                self.role = {**body, "accountId": self.account, "id": "roltest"}
                return self.receipt("Create", self.role, method)
            if path == rights.BINDINGS:
                self.binding = {**body, "id": "acbtest", "status": "ACTIVE"}
                return self.receipt("Create", self.binding, method)
        if method == "PATCH":
            assert bearer == self.owner[0] and path == rights.PROJECTS + "/prjtest"
            assert body["updateMask"] == "labels"
            label = body["labels"][rights.READER_LABEL]
            self.label_writes.append(label)
            self.project["labels"] = body["labels"]
            self.pending_read = label == "on"
            self.phase_reads = 0
            return self.receipt("Update", self.project, method)

        if path == rights.PROJECTS:
            row = self.control if query["filter"] == ['name="default"'] else self.project
            return 200, {"projects": [row.copy()]}
        if path == rights.ROLES:
            return 200, {"roles": [self.role.copy()]}
        if path == rights.BINDINGS:
            return 200, {"accessBindings": [self.binding.copy()]}
        if path == rights.BINDINGS + "/acbtest":
            row = self.binding.copy()
            if self.allowed:
                row["materializedAt"] = "2026-12-24T12:00:00Z"
            return 200, row
        if path == rights.PROJECTS + "/prjcontrol":
            if bearer == self.owner[0] or self.control_leak:
                return 200, self.control.copy()
            return 404, {"code": 5}
        if path == rights.PROJECTS + "/prjtest":
            if bearer == self.owner[0]:
                return 200, self.project.copy()
            assert bearer == self.reader[0]
            self.phase_reads += 1
            if self.pending_read is not None and self.phase_reads > 1 and not self.stale:
                self.allowed = self.pending_read
                self.pending_read = None
            self.reads.append(self.allowed)
            if self.allowed:
                return 200, self.project.copy()
            if self.bad_deny is not None:
                return self.bad_deny
            return 403, {"code": 7}
        raise AssertionError((method, path))


class BindingRightsTest(unittest.TestCase):
    def run_probe(self, stand, timeout=1):
        with patch.object(rights, "token_for", stand.token_for), patch.object(rights, "POLL_SECONDS", 0.001):
            return rights.run(stand, None, None, {}, timeout)

    def test_reports_two_distinct_observed_transitions(self):
        stand = Stand()
        result = self.run_probe(stand)
        self.assertEqual(stand.label_writes, ["on", "off"])
        self.assertEqual(stand.reads, [False, False, True, True, True, False, False])
        self.assertEqual(set(result), {"allow", "deny"})
        for phase in ("allow", "deny"):
            with self.subTest(phase=phase):
                data = result[phase]
                self.assertLessEqual(data["started_at_unix_ns"], data["operation_done_at_unix_ns"])
                self.assertLessEqual(data["operation_done_at_unix_ns"], data["observed_at_unix_ns"])
                self.assertGreater(data["latency_ms"], 0)
        self.assertLessEqual(result["allow"]["observed_at_unix_ns"], result["deny"]["started_at_unix_ns"])

    def test_pod_probe_checks_anonymous_and_ordinary_oauth_identity_on_every_port(self):
        env = {"loginLaneEmail": "fixture@kaname.example.test", "loginLanePassword": "password",
               "ceremonyUserId": "usrfixture", "loginLaneBaseUrl": "https://localhost:1201",
               "iamRegistryTokenBaseUrl": "https://localhost:1202", "oauthClientId": "client",
               "oauthClientSecret": "secret", "oauthRedirectUri": "https://client.example/return"}
        calls = []

        class PodFront:
            def __init__(self, host, issuer, ca):
                self.host = host

            def json(self, method, path, bearer, *, timeout=10):
                calls.append((self.host, method, path, bearer))
                if not bearer:
                    return 401, {"code": 16}
                return 200, {"userId": "usrfixture", "subject": "user:usrfixture", "email": env["loginLaneEmail"]}

        with (patch.object(rights, "PublicFront", PodFront), patch.object(rights, "LaneHttp"),
              patch.object(rights.ceremony, "human_session", return_value=("session", "usrfixture")),
              patch.object(rights.ceremony, "authorize", return_value=("code", "verifier")),
              patch.object(rights.ceremony, "exchange", return_value="bearer")):
            self.assertEqual(rights.probe_pods(env, Path("/fixture"), [1203, 1204]), {"authorized_replicas": 2})
        self.assertEqual(calls, [(f"https://localhost:{port}", "GET", "/iam/v1/me", token)
                                 for port in (1203, 1204) for token in ("", "bearer")])

    def test_successful_label_mutation_without_materialization_is_a_failure(self):
        stand = Stand(stale=True)
        with self.assertRaisesRegex(rights.CheckFailed, "waiting for Allow"):
            self.run_probe(stand, timeout=0.05)

    def test_every_replica_must_read_the_grant_and_its_withdrawal(self):
        stand = Stand()
        peers = []

        class Replica:
            def __init__(self):
                self.writes = []
                self.reads = []

            def json(self, method, path, bearer, **kwargs):
                if method == "PATCH":
                    self.writes.append(kwargs["body"]["labels"][rights.READER_LABEL])
                result = stand.json(method, path, bearer, **kwargs)
                if method == "GET" and path.endswith("/prjtest") and bearer == stand.reader[0]:
                    self.reads.append(result[0])
                return result

        peers.extend([Replica(), Replica()])
        with patch.object(rights, "token_for", stand.token_for), patch.object(rights, "POLL_SECONDS", 0.001):
            result = rights.run(stand, None, None, {}, 1, peers=peers)
        self.assertEqual(peers[0].writes, ["off"])
        self.assertEqual(peers[1].writes, [])
        for replica in peers:
            self.assertEqual(replica.reads[0], 403)
            self.assertIn(200, replica.reads[1:-1])
            self.assertEqual(replica.reads[-1], 403)
        self.assertEqual([result[phase]["observed_replicas"] for phase in ("allow", "deny")], [3, 3])

    def test_one_stale_replica_prevents_confirmation_of_revocation(self):
        stand = Stand()

        class Stale:
            def json(self, method, path, bearer, **kwargs):
                if (stand.label_writes == ["on", "off"] and method == "GET"
                        and path.endswith("/prjtest") and bearer == stand.reader[0]):
                    return 200, stand.project.copy()
                return stand.json(method, path, bearer, **kwargs)

        with (patch.object(rights, "token_for", stand.token_for), patch.object(rights, "POLL_SECONDS", 0.001),
              self.assertRaisesRegex(rights.CheckFailed, "waiting for Deny")):
            rights.run(stand, None, None, {}, 0.05, peers=[stand, Stale()])

    def test_ceremony_legs_move_across_replica_listeners(self):
        from unittest.mock import Mock
        lanes = [Mock(), Mock(), Mock()]
        rotating = rights.AlternatingLane(lanes)
        for number in range(7):
            rotating.ask("POST", str(number))
        self.assertEqual([[call.args[1] for call in lane.ask.call_args_list] for lane in lanes],
                         [["0", "3", "6"], ["1", "4"], ["2", "5"]])
        with patch.object(rights.PublicFront, "http") as call:
            front = rights.ExchangeFront("https://localhost:1", "https://localhost:2", "https://localhost:3", None)
            front.http(front.issuance + "/iam/v1/authorize?request")
            front.http(front.issuance + "/iam/v1/token", method="POST")
            self.assertEqual([item.args[0] for item in call.call_args_list],
                             ["https://localhost:2/iam/v1/authorize?request", "https://localhost:3/iam/v1/token"])

    def test_authorization_errors_are_not_counted_as_denials(self):
        for status, code in ((401, 16), (403, 16), (404, 7), (500, 13), (503, 14)):
            with self.subTest(status=status, code=code):
                with self.assertRaisesRegex(rights.CheckFailed, f"unexpected HTTP {status}"):
                    self.run_probe(Stand(bad_deny=(status, {"code": code})))

    def test_unrelated_project_access_prevents_success(self):
        with self.assertRaisesRegex(rights.CheckFailed, "allowed access to the control project"):
            self.run_probe(Stand(control_leak=True))

    def test_failed_label_operation_is_never_used_for_latency_evidence(self):
        stand = Stand(operation_error=True)
        with self.assertRaisesRegex(rights.CheckFailed, "operation failed with code 10"):
            self.run_probe(stand)
        self.assertEqual(stand.reads, [False])


if __name__ == "__main__":
    unittest.main()
