#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Regression tests for the operator selector convergence proof."""

from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
import json
import stat
from tempfile import TemporaryDirectory
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

SCRIPT = Path(__file__).resolve().parents[3] / "operator" / "test" / "kind" / "binding-rights.py"
SPEC = importlib.util.spec_from_file_location("binding_rights", SCRIPT)
rights = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rights)
PROJECT_ID = "prj" + "p" * 17
ROLE_ID = "rol" + "r" * 17
BINDING_ID = "acb" + "b" * 17
READER_ID = "usr" + "r" * 17


class Stand:
    def __init__(self, *, stale=False, control_leak=False, bad_deny=None, operation_error=False):
        self.account = "accowner"
        self.owner = ("owner-bearer", "usrowner", {"accounts": [{"accountId": self.account, "roles": ["owner"]}]})
        self.reader = ("reader-bearer", READER_ID, {})
        self.control = {"id": "prjcontrol", "name": "default", "accountId": self.account}
        self.project = None
        self.role = None
        self.binding = None
        self.ops = {}
        self.operation_count = 0
        self.reads = []
        self.label_writes = []
        self.phase_reads = 0
        self.allowed = False
        self.materialized = False
        self.withdrawal_receipt_seen = False
        self.withdrawal_reads = []
        self.deleted = False
        self.stale = stale
        self.control_leak = control_leak
        self.bad_deny = bad_deny
        self.operation_error = operation_error
        self.pending_read = None

    def token_for(self, front, lane, mailbox, env, email, level, credentials=None):
        if level == "1":
            self.reader_email = email
            if credentials is not None:
                credentials["reader_password"] = "fixture-reader-password"
            return self.reader
        if credentials is not None:
            credentials.update(password="fixture-password", totp_secret="FIXTURESECRET")
        return self.owner

    def receipt(self, kind, row, method):
        self.operation_count += 1
        op = {"id": f"iop{self.operation_count}", "done": True, "response": {"@type": "receipt"}}
        if method == "DELETE":
            op["response"] = {"@type": "type.googleapis.com/google.protobuf.Empty", "value": {}}
        if method == "PATCH" and self.operation_error:
            op["error"] = {"code": 10, "message": "opaque detail must not be printed"}
        self.ops[row["id"]] = (op, kind)
        return 200, {"id": op["id"], "done": False}

    def json(self, method, path, bearer, *, body=None, timeout=10):
        route = urlsplit(path)
        path = route.path
        query = parse_qs(route.query)
        if path == "/iam/v1/me":
            return 200, {"subject": f"user:{READER_ID}", "userId": READER_ID, "email": self.reader_email}
        if path.startswith("/operations/"):
            op = next(op for op, _ in self.ops.values() if op["id"] == path.split("/")[-1])
            if self.label_writes[-1:] == ["off"] and op == self.ops[PROJECT_ID][0]:
                self.withdrawal_receipt_seen = True
            return 200, op
        if path.endswith("/operations"):
            op, kind = self.ops[path.split("/")[-2]]
            return 200, {"operations": [{**op, "description": kind}]}
        if method == "POST":
            assert bearer == self.owner[0]
            if path == rights.PROJECTS:
                self.project = {**body, "id": PROJECT_ID}
                return self.receipt("Create", self.project, method)
            if path == rights.ROLES:
                self.role = {**body, "accountId": self.account, "id": ROLE_ID}
                return self.receipt("Create", self.role, method)
            if path == rights.BINDINGS:
                self.binding = {**body, "id": BINDING_ID, "status": "ACTIVE", "grantedByUserId": self.owner[1]}
                return self.receipt("Create", self.binding, method)
        if method == "PATCH":
            assert bearer == self.owner[0] and path == f"{rights.PROJECTS}/{PROJECT_ID}"
            assert body["updateMask"] == "labels"
            label = body["labels"][rights.READER_LABEL]
            self.label_writes.append(label)
            self.project["labels"] = body["labels"]
            if label == "on":
                self.pending_read = True
            else:
                self.allowed = False
            self.phase_reads = 0
            return self.receipt("Update", self.project, method)
        if method == "DELETE":
            assert bearer == self.owner[0] and path == f"{rights.BINDINGS}/{BINDING_ID}" and not self.deleted
            self.deleted = True
            return self.receipt("Delete", self.binding, method)

        if path == rights.PROJECTS:
            row = self.control if query["filter"] == ['name="default"'] else self.project
            return 200, {"projects": [row.copy()]}
        if path == rights.ROLES:
            return 200, {"roles": [self.role.copy()]}
        if path == f"{rights.ROLES}/{ROLE_ID}":
            return 200, self.role.copy()
        if path == rights.BINDINGS:
            return 200, {"accessBindings": [self.binding.copy()]}
        if path == f"{rights.BINDINGS}/{BINDING_ID}":
            if self.deleted:
                return 403, {"code": 7}
            if self.label_writes[-1:] == ["off"]:
                self.materialized = False
            row = self.binding.copy()
            if self.materialized:
                row["materializedAt"] = "2026-12-24T12:00:00Z"
            return 200, row
        if path == rights.PROJECTS + "/prjcontrol":
            if bearer == self.owner[0] or self.control_leak:
                return 200, self.control.copy()
            return 404, {"code": 5}
        if path == f"{rights.PROJECTS}/{PROJECT_ID}":
            if bearer == self.owner[0]:
                return 200, self.project.copy()
            assert bearer == self.reader[0]
            self.phase_reads += 1
            if self.pending_read is not None and self.phase_reads > 1 and not self.stale:
                self.allowed = self.pending_read
                self.materialized = True
                self.pending_read = None
            self.reads.append(self.allowed)
            if self.label_writes[-1:] == ["off"]:
                self.withdrawal_reads.append((self.withdrawal_receipt_seen, self.materialized))
            if self.allowed:
                return 200, self.project.copy()
            if self.bad_deny is not None:
                return self.bad_deny
            return 403, {"code": 7}
        raise AssertionError((method, path))


class BindingRightsTest(unittest.TestCase):
    def run_probe(self, stand, timeout=1, **kwargs):
        with patch.object(rights, "token_for", stand.token_for), patch.object(rights, "POLL_SECONDS", 0.001):
            return rights.run(stand, None, None, {}, timeout, **kwargs)

    def test_binding_create_timing_includes_the_existing_poll_loop(self):
        front, op_id = Mock(), "iopfixture"
        result = {"id": BINDING_ID}
        responses = iter(((1_250_000, (200, {"id": op_id})),
                          (2_000_000, (200, {"id": op_id, "done": False})),
                          (3_000_000, (200, {"id": op_id, "done": True, "response": result}))))
        now = 1_000_000_000

        def respond(*args, **kwargs):
            nonlocal now
            spent, response = next(responses)
            now += spent
            return response

        def sleep(seconds):
            nonlocal now
            now += int(seconds * 1_000_000_000)

        front.json.side_effect = respond
        err, out = io.StringIO(), io.StringIO()
        with (patch.object(rights.time, "monotonic_ns", side_effect=lambda: now),
              patch.object(rights.time, "sleep", side_effect=sleep),
              redirect_stderr(err), redirect_stdout(out)):
            self.assertEqual(rights.operation(front, "POST", rights.BINDINGS, "fixture-bearer", {},
                                              rights.time.monotonic() + 1), (op_id, result))
        self.assertEqual([call.args[:2] for call in front.json.call_args_list],
                         [("POST", rights.BINDINGS), ("GET", "/operations/" + op_id),
                          ("GET", "/operations/" + op_id)])
        self.assertEqual(err.getvalue(), "binding-rights-create-binding accept_ms=1.250 receipt_ms=206.250 polls=2\n")
        self.assertEqual(out.getvalue(), "")

    def test_binding_create_timing_requires_a_successful_matching_receipt(self):
        op_id = "iopfixture"
        accepted = (200, {"id": op_id})
        done = {"id": op_id, "done": True, "response": {"id": BINDING_ID}}
        cases = {
            "failed POST": [(503, {"id": op_id})],
            "failed poll": [accepted, (503, done)],
            "wrong receipt": [accepted, (200, {**done, "id": "iopother"})],
            "nonboolean done": [accepted, (200, {**done, "done": 1})],
            "failed operation": [accepted, (200, {**done, "error": {"code": 14, "message": "fixture detail"}})],
            "missing result": [accepted, (200, {**done, "response": None})],
        }
        for name, replies in cases.items():
            front, err = Mock(), io.StringIO()
            front.json.side_effect = replies
            with self.subTest(name=name), redirect_stderr(err), self.assertRaises(rights.OperationFailed):
                rights.operation(front, "POST", rights.BINDINGS, "fixture-bearer", {}, rights.time.monotonic() + 1)
            self.assertEqual(err.getvalue(), "")

    def test_other_operations_do_not_emit_binding_create_timing(self):
        op_id = "iopfixture"
        for method, path in (("POST", rights.ROLES), ("DELETE", rights.BINDINGS + "/" + BINDING_ID),
                             ("POST", rights.BINDINGS + "?fixture=true")):
            front, err = Mock(), io.StringIO()
            front.json.side_effect = [(200, {"id": op_id}), (200, {"id": op_id, "done": True, "response": {}})]
            with (self.subTest(method=method, path=path), redirect_stderr(err),
                  patch.object(rights.time, "monotonic_ns") as clock):
                self.assertEqual(rights.operation(front, method, path, "fixture-bearer", {},
                                                  rights.time.monotonic() + 1), (op_id, {}))
                clock.assert_not_called()
                self.assertEqual(err.getvalue(), "")

    def test_reports_two_distinct_observed_transitions(self):
        stand = Stand()
        result = self.run_probe(stand)
        self.assertEqual(stand.label_writes, ["on", "off"])
        self.assertEqual(stand.reads, [False, False, True, True, False, False])
        self.assertEqual(stand.withdrawal_reads, [(True, True), (True, False)])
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
                if method == "GET" and path.endswith("/" + PROJECT_ID) and bearer == stand.reader[0]:
                    self.reads.append((result[0], stand.withdrawal_receipt_seen))
                return result

        peers.extend([Replica(), Replica()])
        with patch.object(rights, "token_for", stand.token_for), patch.object(rights, "POLL_SECONDS", 0.001):
            result = rights.run(stand, None, None, {}, 1, peers=peers)
        self.assertEqual(peers[0].writes, ["off"])
        self.assertEqual(peers[1].writes, [])
        for replica in peers:
            self.assertEqual(replica.reads[0], (403, False))
            self.assertIn((200, False), replica.reads[1:-2])
            self.assertEqual(replica.reads[-2:], [(403, True), (403, True)])
        self.assertEqual([result[phase]["observed_replicas"] for phase in ("allow", "deny")], [3, 3])

    def test_one_stale_read_on_a_replica_fails_even_if_it_would_deny_on_retry(self):
        stand = Stand()

        class Stale:
            withdrawal_reads = 0

            def json(self, method, path, bearer, **kwargs):
                if (stand.label_writes == ["on", "off"] and method == "GET"
                        and path.endswith("/" + PROJECT_ID) and bearer == stand.reader[0]):
                    self.withdrawal_reads += 1
                    if self.withdrawal_reads == 1:
                        return 200, stand.project.copy()
                return stand.json(method, path, bearer, **kwargs)

        stale = Stale()
        with self.assertRaisesRegex(rights.CheckFailed, "First Project.Get.*stale access on replica 2"):
            self.run_probe(stand, peers=[stand, stale])
        self.assertEqual(stale.withdrawal_reads, 1)
        self.assertEqual(stand.withdrawal_reads, [(True, True), (True, True)])

    def test_ceremony_legs_move_across_replica_listeners(self):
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

    def test_denial_must_not_return_the_protected_project(self):
        with self.assertRaisesRegex(rights.CheckFailed, "unexpected HTTP 403"):
            self.run_probe(Stand(bad_deny=(403, {"code": 7, "id": PROJECT_ID})))

    def test_unrelated_project_access_prevents_success(self):
        with self.assertRaisesRegex(rights.CheckFailed, "allowed access to the control project"):
            self.run_probe(Stand(control_leak=True))

    def test_failed_label_operation_is_never_used_for_latency_evidence(self):
        stand = Stand(operation_error=True)
        with self.assertRaisesRegex(rights.CheckFailed, "operation failed with code 10"):
            self.run_probe(stand)
        self.assertEqual(stand.reads, [False])

    def test_deletes_the_measured_binding_and_keeps_only_its_private_ids(self):
        stand = Stand()
        with TemporaryDirectory() as directory:
            path = Path(directory) / "private-state"
            result = self.run_probe(stand, binding_state=path)
            self.assertEqual(set(result), {"allow", "deny"})
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            state = rights.consume_binding_state(path)
            self.assertEqual(state["binding_id"], BINDING_ID)
            self.assertEqual(state["project_id"], PROJECT_ID)
            self.assertEqual(state["reader_id"], READER_ID)
            self.assertEqual(json.loads(path.read_text()), {"binding_id": BINDING_ID})
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            with self.assertRaisesRegex(rights.CheckFailed, "already consumed"):
                rights.consume_binding_state(path)
            peer = Mock(wraps=stand)
            with (patch.object(rights, "authenticate_binding_owner", return_value=(*stand.owner[:2], stand.account)),
                  patch.object(rights.ceremony, "human_session", return_value=("renewed", READER_ID)) as login,
                  patch.object(rights, "session_bearer", return_value=stand.reader[0])):
                report = rights.delete_binding(stand, None, {}, state, 1, peers=[peer], binding_state=path)
            login.assert_called_once_with(None, stand.reader_email, "fixture-reader-password")
            self.assertEqual((report["deleted_bindings"], report["revoked_replicas"]), (1, 2))
            self.assertLessEqual(report["started_at_unix_ns"], report["checked_at_unix_ns"])
            self.assertTrue(stand.deleted)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(json.loads(path.read_text()), {"binding_id": BINDING_ID, "project_id": PROJECT_ID,
                                                           "reader_id": READER_ID})
            self.assertEqual(peer.json.call_args_list[0].args, ("GET", f"{rights.BINDINGS}/{BINDING_ID}", stand.owner[0]))
            self.assertEqual(peer.json.call_args.args, ("GET", f"{rights.PROJECTS}/{PROJECT_ID}", stand.reader[0]))

    def test_same_reader_is_denied_by_each_replacement_and_cannot_regain_access_after_delete(self):
        for phase in ("replacement", "delete"):
            with self.subTest(phase=phase), TemporaryDirectory() as directory:
                path = Path(directory) / "private-state"
                stand = Stand()
                self.run_probe(stand, binding_state=path)
                before = path.read_bytes()
                reader_path = f"{rights.PROJECTS}/{PROJECT_ID}"

                def one_stale(method, path, bearer, **kwargs):
                    if bearer == stand.reader[0] and path == reader_path:
                        return 200, stand.project.copy()
                    return stand.json(method, path, bearer, **kwargs)

                stale = Mock()
                stale.json.side_effect = one_stale
                with (patch.object(rights, "authenticate_binding_owner", return_value=(*stand.owner[:2], stand.account)),
                      patch.object(rights.ceremony, "human_session", return_value=("renewed", READER_ID)),
                      patch.object(rights, "session_bearer", return_value=stand.reader[0])):
                    self.assertEqual(rights.verify_withdrawal((stand, stand, stand), None, {},
                                                              rights.read_binding_state(path),
                                                              rights.time.monotonic() + 1), 3)
                    self.assertEqual(path.read_bytes(), before)
                    with self.assertRaisesRegex(rights.CheckFailed, "original reader's Deny .*200"):
                        if phase == "replacement":
                            rights.verify_withdrawal((stand, stand, stale), None, {}, rights.read_binding_state(path),
                                                     rights.time.monotonic() + 1)
                        else:
                            rights.delete_binding(stand, None, {}, rights.consume_binding_state(path), 1,
                                                  peers=[stand, stale], binding_state=path)
                self.assertEqual(stand.deleted, phase == "delete")
                if stand.deleted:
                    self.assertEqual(json.loads(path.read_text()), {"binding_id": BINDING_ID})

    def test_reader_recheck_cannot_pass_with_expired_or_different_identity(self):
        stand = Stand()
        with TemporaryDirectory() as directory:
            path = Path(directory) / "private-state"
            self.run_probe(stand, binding_state=path)
            for wrong_user in (False, True):
                with (self.subTest(wrong_user=wrong_user),
                      patch.object(rights.ceremony, "human_session",
                                   return_value=("renewed", "other" if wrong_user else READER_ID)),
                      patch.object(rights, "session_bearer", return_value=stand.reader[0]),
                      self.assertRaisesRegex(rights.CheckFailed, "different user" if wrong_user else "HTTP 401")):
                    stand.bad_deny = (401, {"code": 16})
                    rights.verify_withdrawal((stand,), None, {}, rights.read_binding_state(path),
                                             rights.time.monotonic() + 1)

    def test_delete_uses_a_fresh_verified_level_two_owner_session(self):
        lane, front = Mock(), Mock()
        state = {"owner_suffix": "1" * 12, "password": "fixture-password", "totp_secret": "FIXTURESECRET"}
        email = f"rights-owner-{state['owner_suffix']}@kaname.example.test"
        user, account = "usrowner", "accowner"
        lane.ask.return_value = (200, ["kaname_session=raised; Secure"],
                                 json.dumps({"session": {"assuranceLevel": "2", "emailVerified": True}}))
        front.json.return_value = (200, {"subject": f"user:{user}", "userId": user, "email": email,
                                         "accounts": [{"accountId": account, "roles": ["owner"]}]})
        with (patch.object(rights.ceremony, "human_session", return_value=("initial", user)) as login,
              patch.object(rights.ceremony, "form_token", return_value=("csrf", "form")) as form,
              patch.object(rights.ceremony, "totp", return_value="123456") as totp,
              patch.object(rights, "session_bearer", return_value="new-bearer") as bearer,
              patch.object(rights.time, "time", return_value=150)):
            self.assertEqual(rights.authenticate_binding_owner(front, lane, {}, state), ("new-bearer", user, account))
        login.assert_called_once_with(lane, email, "fixture-password")
        form.assert_called_once_with(lane, "step-up", {"kaname_session": "initial"})
        totp.assert_called_once_with("FIXTURESECRET", 5)
        lane.ask.assert_called_once_with("POST", "/iam/v1/auth/step-up",
                                         cookies={"kaname_session": "initial", "kaname_form": "form"},
                                         body={"csrfToken": "csrf", "method": "totp", "code": "123456"})
        bearer.assert_called_once_with(front, {}, "raised", user, "2")
        self.assertEqual(set(state), {"owner_suffix"})

    def test_delete_refuses_a_binding_for_a_different_recipient(self):
        stand = Stand()
        with TemporaryDirectory() as directory:
            path = Path(directory) / "private-state"
            self.run_probe(stand, binding_state=path)
            state = rights.consume_binding_state(path)
            stand.binding["subjects"] = [{"type": "SUBJECT_TYPE_USER", "id": "usr" + "u" * 17}]
            with (patch.object(rights, "authenticate_binding_owner", return_value=(*stand.owner[:2], stand.account)),
                  self.assertRaisesRegex(rights.CheckFailed, "did not match the synthetic grantor")):
                rights.delete_binding(stand, None, {}, state, 1)
            self.assertFalse(stand.deleted)
            self.assertEqual(json.loads(path.read_text()), {"binding_id": BINDING_ID})

    def test_delete_refuses_to_handoff_a_different_project_or_an_unconfirmed_deletion(self):
        for different_project in (True, False):
            with self.subTest(different_project=different_project), TemporaryDirectory() as directory:
                stand = Stand()
                path = Path(directory) / "private-state"
                self.run_probe(stand, binding_state=path)
                state = rights.consume_binding_state(path)
                if different_project:
                    state["project_id"] = "prj" + "u" * 17
                    peer = stand
                    error = "did not identify the measured selector role and project"
                else:
                    peer = Mock()
                    peer.json.return_value = (200, {"id": BINDING_ID})
                    error = "did not confirm binding disappearance"
                with (patch.object(rights, "authenticate_binding_owner", return_value=(*stand.owner[:2], stand.account)),
                      self.assertRaisesRegex(rights.CheckFailed, error)):
                    rights.delete_binding(stand, None, {}, state, 1, peers=[peer], binding_state=path)
                self.assertEqual(stand.deleted, not different_project)
                self.assertEqual(json.loads(path.read_text()), {"binding_id": BINDING_ID})

    def test_failed_delete_startup_keeps_the_private_coordinate_and_scrubs_credentials(self):
        stand = Stand()
        with TemporaryDirectory() as directory:
            path = Path(directory) / "private-state"
            self.run_probe(stand, binding_state=path)
            args = ["binding-rights.py", "--environment", directory, "--pki", directory,
                    "--delete-binding-state", str(path), "--replicas", "1001", "1002", "1003", "1004"]
            out, err = io.StringIO(), io.StringIO()
            with (patch.object(rights.sys, "argv", args), patch.object(rights, "environment", side_effect=OSError),
                  redirect_stdout(out), redirect_stderr(err)):
                self.assertEqual(rights.main(), 1)
            self.assertEqual(out.getvalue(), "")
            self.assertNotIn(BINDING_ID, err.getvalue())
            self.assertEqual(json.loads(path.read_text()), {"binding_id": BINDING_ID})

    def test_binding_handoff_refuses_symlinks(self):
        stand = Stand()
        with TemporaryDirectory() as directory:
            path = Path(directory) / "private-state"
            link = Path(directory) / "aliased-state"
            link.symlink_to(path)
            self.run_probe(stand, binding_state=path)
            with self.assertRaises(OSError):
                rights.consume_binding_state(link)
            self.assertIn("totp_secret", json.loads(path.read_text()))


if __name__ == "__main__":
    unittest.main()
