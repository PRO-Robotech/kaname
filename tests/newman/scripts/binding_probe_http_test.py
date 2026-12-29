# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Exercise the local Kind probe without sockets or services."""

from collections import deque
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from copy import deepcopy
import importlib.util
from io import BytesIO, StringIO
import json
from http.client import RemoteDisconnected
from pathlib import Path
import ssl
from threading import Event, Lock
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

SCRIPT = Path(__file__).resolve().parents[3] / "operator" / "test" / "kind" / "binding_probe_http.py"
SPEC = importlib.util.spec_from_file_location("test_binding_probe_http", SCRIPT)
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)
fixture = probe.fixture
rights = fixture.rights
EMPTY = {"@type": "type.googleapis.com/google.protobuf.Empty"}


def resource(prefix, index):
    return f"{prefix}{index:017d}"


def make_entries(count, *, shared_role=False):
    result = []
    for index in range(count):
        owner = 0 if shared_role else index
        account, role, project, reader = (resource(prefix, identifier) for prefix, identifier in
                                         (("acc", owner), ("rol", owner), ("prj", index), ("usr", index + count)))
        result.append({
            "owner_token": f"fixture-owner-{owner}", "reader_token": f"fixture-reader-{index}",
            "owner_id": resource("usr", owner), "reader_id": reader,
            "account_id": account, "project_id": project, "role_id": role,
            "body": fixture._binding_body(account, role, project, reader),
        })
    return result


def project(entry):
    return {"id": entry["project_id"], "accountId": entry["account_id"]}


def binding(entries, index):
    entry = entries[index]
    return {"@type": probe.BINDING_TYPE, "id": resource("acb", index), **entry["body"],
            "grantedByUserId": entry["owner_id"], "status": "ACTIVE"}


def terminal(entries, index, **overrides):
    return {"id": resource("iop", index), "done": True, "response": binding(entries, index), **overrides}


def env_json(**overrides):
    env = {
        "ownRestBaseUrl": "https://localhost:19001",
        "iamRegistryTokenBaseUrl": "https://localhost:19002",
        "loginLaneBaseUrl": "https://localhost:19003",
        "standMailboxUrl": "http://127.0.0.1:19004",
        "oauthClientId": "synthetic-client",
        "oauthClientSecret": "synthetic-placeholder",
        "oauthRedirectUri": "http://localhost:19005",
        **overrides,
    }
    return json.dumps({"values": [{"key": key, "value": value} for key, value in env.items()]})


class Response(BytesIO):
    def __init__(self, status, document):
        self.status = status
        super().__init__(document if isinstance(document, bytes) else json.dumps(document).encode())


class Connection:
    def __init__(self, wire, host, port, context):
        self.wire, self.host, self.port, self.context = wire, host, port, context
        self.sock = None
        self.requests = 0
        self.closed = False

    def request(self, method, path, body, headers):
        if self.sock is None:
            self.sock = SimpleNamespace(settimeout=lambda timeout: None)
        self.requests += 1
        self.reply = self.wire.exchange(self, method, path, body, headers)

    def getresponse(self):
        return Response(*self.reply)

    def close(self):
        self.closed = True
        self.sock = None


class Wire:
    def __init__(self, entries):
        self.entries = entries
        self.connections, self.calls = [], []
        self.posted = set()
        self.lock = Lock()
        self.post_replies, self.read_replies, self.receipt_replies = {}, {}, {}
        self.wait_for_later_post = False
        self.first_read = Event()
        self.later_post = Event()
        self.warm_reply = None
        self.close_warm_connection = False

    def connection(self, host, port, *, context):
        lane = Connection(self, host, port, context)
        self.connections.append(lane)
        return lane

    def exchange(self, conn, method, path, body, headers):
        bearer = headers["Authorization"].removeprefix("Bearer ")
        if method == "POST":
            document = json.loads(body)
            index = next(i for i, entry in enumerate(self.entries) if entry["body"] == document)
            phase = "post"
            if path != rights.BINDINGS or bearer != self.entries[index]["owner_token"]:
                raise AssertionError("Wrong binding route or author")
        elif path.startswith("/operations/"):
            index = next(i for i in range(len(self.entries)) if path == f"/operations/{resource('iop', i)}")
            phase = "receipt"
            if bearer != self.entries[index]["owner_token"]:
                raise AssertionError("Wrong operation author")
        else:
            index = next(i for i, entry in enumerate(self.entries) if path == f"{rights.PROJECTS}/{entry['project_id']}")
            phase = "read"
            if bearer not in (self.entries[index]["owner_token"], self.entries[index]["reader_token"]):
                raise AssertionError("Wrong project principal")

        entry = self.entries[index]
        with self.lock:
            self.calls.append((conn.requests, conn.port, phase, index, time.monotonic_ns()))
        if conn.requests == 1:
            if phase != "read":
                raise AssertionError("The connection did not perform a warmup")
            if self.close_warm_connection:
                conn.sock = None
            if self.warm_reply is not None:
                return self.warm_reply
            return (200, project(entry)) if bearer == entry["owner_token"] else (403, {"code": 7})

        if phase == "post":
            if self.wait_for_later_post and index == 0:
                if not self.first_read.wait(1) or not self.later_post.wait(1):
                    raise AssertionError("A prior response blocked the open schedule or independent read")
            if self.wait_for_later_post and index == 1:
                self.later_post.set()
            with self.lock:
                self.posted.add(index)
            reply = self.post_replies.get(index, (200, {"id": resource("iop", index), "done": False}))
            if isinstance(reply, Exception):
                raise reply
            if callable(reply):
                return reply()
            return reply
        if phase == "receipt":
            replies = self.receipt_replies.get(index)
            if replies:
                return replies.popleft()
            return 200, terminal(self.entries, index)
        with self.lock:
            replies = self.read_replies.get(index)
            answer = replies.popleft() if replies else (
                (200, project(entry)) if index in self.posted else (404, {"code": 5})
            )
        if index == 0:
            self.first_read.set()
        return answer


class HttpTest(unittest.TestCase):
    def setUp(self):
        stack = self.enterContext(ExitStack())
        self.env = Path("/synthetic/newman-env.json")
        self.env_contents = stack.enter_context(patch.object(Path, "read_text", return_value=env_json()))
        self.tls = Mock()
        self.tls_context = stack.enter_context(patch.object(probe.ssl, "create_default_context", return_value=self.tls))
        for name, value in {
            "FIRST_ACCESS_NS": 1_000_000, "FIRST_RECEIPT_NS": 1_000_000,
            "ACCESS_INTERVAL_NS": 1_000_000, "RECEIPT_INTERVAL_NS": 1_000_000,
        }.items():
            stack.enter_context(patch.object(probe, name, value))

    def run_wire(self, wire, rate=100, *, timeout=0.06, routes=(19001,)):
        fronts = [SimpleNamespace(own=f"https://localhost:{port}") for port in routes]
        with patch.object(probe, "HTTPSConnection", side_effect=wire.connection):
            result = probe.run_http(self.env, fronts if len(fronts) > 1 else fronts[0], wire.entries, rate, timeout=timeout)
        self.assertTrue(all(connection.closed for connection in wire.connections))
        return result

    def test_open_schedule_and_cross_replica_reads_with_all_connections_warm(self):
        wire = Wire(make_entries(3))
        wire.wait_for_later_post = True
        first_ns, rows = self.run_wire(wire, rate=50, routes=(19001, 19010))
        self.assertEqual([row["due"] for row in rows], [first_ns, first_ns + 20_000_000, first_ns + 40_000_000])
        self.assertEqual([row["route"] for row in rows], [0, 1, 0])
        self.assertEqual(len(wire.connections), 9)
        self.assertTrue(all(connection.context is self.tls for connection in wire.connections))
        self.tls_context.assert_called_once_with(cafile=self.env.parent / "ceremony-pki" / "ca.crt")
        warmups = [call for call in wire.calls if call[0] == 1]
        measured = [call for call in wire.calls if call[0] > 1]
        self.assertEqual(len(warmups), 9)
        self.assertTrue(all(at < first_ns for _, _, _, _, at in warmups))
        self.assertEqual(len([call for call in measured if call[2] == "post"]), 3)
        for _, port, phase, index, _ in measured:
            self.assertEqual(port, (19001, 19010)[(index + (phase != "post")) % 2])
        self.assertLess(rows[1]["start"], rows[0]["admit"])
        for row in rows:
            self.assertEqual(row["errors"], {})
            self.assertTrue(row["settled"])
            self.assertGreaterEqual(row["start"], row["due"])
            self.assertGreaterEqual(row["admit"], row["start"])
            self.assertGreaterEqual(row["receipt"], row["admit"])
            self.assertGreaterEqual(row["access"], row["start"])
        self.assertLess(rows[0]["last_denied"], rows[0]["access"])

    def test_matching_terminal_receipt_rejects_wrong_fields_and_keeps_settlement(self):
        for overrides, expected, settled in (
            ({"id": resource("iop", 9)}, "identity_mismatch", False),
            ({"done": "true"}, "invalid_response", False),
            ({"response": None}, "invalid_response", True),
            ({"response": {**binding(make_entries(1), 0), "@type": EMPTY["@type"]}}, "invalid_response", True),
            ({"response": {"@type": probe.BINDING_TYPE, "id": resource("acb", 0)}}, "identity_mismatch", True),
            ({"response": {**binding(make_entries(1), 0), "roleId": resource("rol", 4)}},
             "identity_mismatch", True),
            ({"response": {**binding(make_entries(1), 0), "grantedByUserId": resource("usr", 4)}},
             "identity_mismatch", True),
            ({"response": {**binding(make_entries(1), 0), "status": "REVOKED"}}, "identity_mismatch", True),
            ({"metadata": {"accessBindingId": resource("acb", 4)}}, "identity_mismatch", True),
            ({"error": {"code": 10}, "response": None}, "operation_conflict", True),
            ({"error": {"code": 7}, "response": None}, "operation_rejected", True),
            ({"error": {"code": 13}, "response": None}, "operation_failed", True),
            ({"error": {"code": True}, "response": None}, "invalid_response", True),
            ({"error": {"code": 10}}, "invalid_response", True),
        ):
            with self.subTest(overrides=overrides):
                wire = Wire(make_entries(1))
                wire.receipt_replies[0] = deque([(200, terminal(wire.entries, 0, **overrides))])
                _, (row,) = self.run_wire(wire)
                self.assertEqual(row["errors"], {"receipt": expected})
                self.assertEqual(row.get("settled", False), settled)
                self.assertNotIn("receipt", row)
                self.assertNotIn("rejected", row)
                self.assertEqual(row["polls"], 1)

    def test_inline_terminal_conflict_is_kept_without_resubmission(self):
        wire = Wire(make_entries(1))
        wire.post_replies[0] = (200, terminal(wire.entries, 0, response=None, error={"code": 6}))
        _, (row,) = self.run_wire(wire)
        self.assertEqual(row["errors"], {"receipt": "operation_conflict"})
        self.assertTrue(row["settled"])
        self.assertIn("admit", row)
        self.assertNotIn("receipt", row)
        self.assertNotIn("rejected", row)
        self.assertEqual(row["polls"], 0)
        self.assertEqual(sum(call[2] == "post" for call in wire.calls), 1)

    def test_pending_then_terminal_receipt(self):
        wire = Wire(make_entries(1))
        wire.receipt_replies[0] = deque([(200, {"id": resource("iop", 0), "done": False})])
        _, (row,) = self.run_wire(wire)
        self.assertEqual(row["errors"], {})
        self.assertEqual(row["polls"], 2)
        self.assertIn("receipt", row)

    def test_rejected_post_is_classified_even_after_first_denied_read(self):
        wire = Wire(make_entries(1))
        wire.read_replies[0] = deque([(404, {"code": 5})])

        def reject():
            if not wire.first_read.wait(1):
                raise AssertionError("The access observation waited for the POST response")
            return 409, {"code": 10, "message": "synthetic-response-marker"}

        wire.post_replies[0] = reject
        _, (row,) = self.run_wire(wire)
        self.assertEqual(row["errors"], {"post": "http_conflict"})
        self.assertTrue(row["rejected"])
        self.assertIn("last_denied", row)
        self.assertNotIn("admit", row)
        self.assertNotIn("settled", row)
        self.assertEqual(row["polls"], 0)
        self.assertEqual(sum(call[2] == "post" for call in wire.calls), 1)
        self.assertNotIn("synthetic-response-marker", json.dumps(row))

    def test_post_failure_is_safe_and_never_retried(self):
        for reply, kind in (
            ((409, b"synthetic invalid JSON"), "http_conflict"),
            ((409, {"code": 10, "id": resource("iop", 0)}), "http_conflict"),
            ((499, {"code": 1}), "http_client"),
            ((503, {"code": 14}), "http_server"),
            ((307, {}), "http_unexpected"),
            ((200, b"[false]"), "invalid_response"),
            ((200, {"id": "../external", "done": False}), "identity_mismatch"),
            (TimeoutError("synthetic-response-marker"), "timeout"),
            (RemoteDisconnected("synthetic-response-marker"), "transport"),
            (ssl.SSLError("synthetic-response-marker"), "tls"),
            (RuntimeError("synthetic-response-marker"), "internal"),
        ):
            with self.subTest(kind=kind):
                wire = Wire(make_entries(1))
                wire.post_replies[0] = reply
                output = StringIO()
                with redirect_stdout(output), redirect_stderr(output):
                    _, (row,) = self.run_wire(wire, timeout=0.015)
                self.assertEqual(row["errors"]["post"], kind)
                self.assertNotIn("rejected", row)
                self.assertNotIn("admit", row)
                self.assertEqual(sum(call[2] == "post" for call in wire.calls), 1)
                self.assertNotIn("synthetic-response-marker", json.dumps(row))
                self.assertEqual(output.getvalue(), "")

    def test_incorrect_read_and_http_conflict_remain_visible_alongside_receipt(self):
        for answer, kind in (
            ((200, {"id": resource("prj", 2), "accountId": resource("acc", 0)}), "identity_mismatch"),
            ((200, {"id": resource("prj", 0), "accountId": resource("acc", 2)}), "identity_mismatch"),
            ((403, {"code": True}), "http_client"),
            ((404, {"code": 5, "accountId": resource("acc", 0)}), "http_client"),
            ((409, {"code": 10}), "http_conflict"),
        ):
            with self.subTest(answer=answer):
                wire = Wire(make_entries(1))
                wire.read_replies[0] = deque([answer])
                _, (row,) = self.run_wire(wire)
                self.assertEqual(row["errors"], {"read": kind})
                self.assertNotIn("access", row)
                self.assertIn("receipt", row)

    def test_poll_http_conflict_does_not_establish_settlement(self):
        wire = Wire(make_entries(1))
        wire.receipt_replies[0] = deque([(409, {"code": 10})])
        _, (row,) = self.run_wire(wire)
        self.assertEqual(row["errors"], {"receipt": "http_conflict"})
        self.assertEqual(row["polls"], 1)
        self.assertNotIn("settled", row)
        self.assertNotIn("rejected", row)

    def test_timeout_keeps_partial_access_denial_without_fabricating_timestamps(self):
        wire = Wire(make_entries(1))
        wire.read_replies[0] = deque([(403, {"code": 7})] * 1000)
        wire.receipt_replies[0] = deque([(200, {"id": resource("iop", 0), "done": False})] * 1000)
        _, (row,) = self.run_wire(wire, timeout=0.01)
        self.assertEqual(row["errors"], {"read": "timeout", "receipt": "timeout"})
        self.assertGreaterEqual(row["gets"], 1)
        self.assertGreaterEqual(row["polls"], 1)
        self.assertIn("last_denied", row)
        for key in ("receipt", "access", "settled", "rejected"):
            self.assertNotIn(key, row)

    def test_warmup_refuses_leaked_rights_or_nonpersistent_connections(self):
        for warm_reply, close_warm_connection in (((200, project(make_entries(1)[0])), False), (None, True)):
            with self.subTest(warm_reply=warm_reply, close_warm_connection=close_warm_connection):
                wire = Wire(make_entries(1))
                wire.warm_reply = warm_reply
                wire.close_warm_connection = close_warm_connection
                with self.assertRaisesRegex(probe.FixtureError, "connection warmup"):
                    self.run_wire(wire)
                self.assertTrue(all(connection.closed for connection in wire.connections))
                self.assertFalse(any(call[2] == "post" for call in wire.calls))

    def test_a_lost_post_socket_is_not_reopened(self):
        wire = Wire(make_entries(1))
        warm = probe._Probe.warm

        def warm_then_disconnect(entry_probe):
            warm(entry_probe)
            entry_probe.post.connection.sock = None

        with patch.object(probe._Probe, "warm", warm_then_disconnect):
            _, (row,) = self.run_wire(wire, timeout=0.02)
        self.assertEqual(row["errors"]["post"], "transport")
        self.assertFalse(any(call[2] == "post" for call in wire.calls))
        self.assertNotIn("admit", row)

    def test_origin_and_settings_validation_precede_client_connection(self):
        valid = SimpleNamespace(own="https://localhost:19001")
        unsafe_origins = (
            "http://localhost:19001", "https://nonlocal.example.invalid:19001",
            "https://localhost:19001/api", "https://user@localhost:19001",
            "https://localhost:19001?query", "https://localhost:19001#fragment",
            "https://localhost", "https://localhost:0", "https://localhost:65536",
        )
        with patch.object(probe, "HTTPSConnection") as connection:
            for origin in unsafe_origins:
                with self.subTest(origin=origin), self.assertRaisesRegex(probe.FixtureError, "local TLS setup"):
                    probe.run_http(self.env, SimpleNamespace(own=origin), make_entries(1), 1)
            for fronts in ([], [valid, SimpleNamespace(own="https://127.0.0.1:19001")]):
                with self.assertRaisesRegex(probe.FixtureError, "distinct direct"):
                    probe.run_http(self.env, fronts, make_entries(1), 1)
            for rate, timeout in ((0, 1), (float("nan"), 1), (True, 1), (1, 0), (1, float("inf"))):
                with self.assertRaisesRegex(probe.FixtureError, "measurement settings"):
                    probe.run_http(self.env, valid, make_entries(1), rate, timeout=timeout)
            self.env_contents.return_value = env_json(loginLaneBaseUrl="https://external.example.invalid:19003")
            with self.assertRaisesRegex(probe.FixtureError, "local TLS setup"):
                probe.run_http(self.env, valid, make_entries(1), 1)
            connection.assert_not_called()


class FixtureTest(unittest.TestCase):
    def setUp(self):
        self.env = Path("/synthetic/newman-env.json")
        self.enterContext(patch.object(Path, "read_text", return_value=env_json()))
        self.front = Mock(own="https://localhost:19001")

    def prepare(self, *, state="ACTIVE", fail_owner=False, leak_reader=False, malformed=False):
        owners, readers, projects, member_rows = {}, {}, {}, {}
        stage_calls = []

        def token_for(_front, _lane, _mailbox, _env, email, level):
            if level == "1":
                index = len(readers)
                readers[email] = resource("usr", index + 10)
                return f"reader-{index}", readers[email], {}
            index = len(owners)
            account = resource("acc", index)
            owners[account] = resource("usr", index)
            return f"owner-{index}", owners[account], {"accounts": [{"accountId": account, "roles": ["owner"]}]}

        def create(_front, kind, owner, body, _query, expected, _timeout):
            if kind == "roles":
                return {**body, **expected, "id": resource("rol", int(owner.split("-")[-1]))}
            identifier = resource("prj", len(projects))
            projects[identifier] = {**body, "id": identifier, "owner": owner}
            return projects[identifier]

        def operation(_front, method, path, _owner, body, _deadline):
            stage_calls.append((method, path))
            key = body["accountId"], readers[body["email"]]
            member_rows[key] = {"state": state, "accountId": key[0], "userId": key[1]}
            return resource("iop", 0), EMPTY

        def get(_front, path, _owner, _timeout):
            parts = urlsplit(path)
            account = parts.path.split("/")[4]
            reader = parse_qs(parts.query)["filter"][0].split('"')[1]
            return {"memberships": [None if malformed else member_rows[account, reader]]}

        def public_get(method, path, bearer, *, timeout):
            stage_calls.append((method, bearer))
            actual = projects[path.rsplit("/", 1)[1]]
            if bearer == actual["owner"]:
                return 200, {**actual, "accountId": "wrong"} if fail_owner else actual
            return (200, actual) if leak_reader else (404, {"code": 5})

        self.front.json.side_effect = public_get
        with ExitStack() as patches:
            patches.enter_context(patch.object(fixture, "PublicFront", return_value=self.front))
            for name, mock in {
                "LaneHttp": Mock(), "Mailbox": Mock(), "token_for": token_for,
                "create": create, "operation": operation, "get": get,
            }.items():
                patches.enter_context(patch.object(rights, name, mock))
            front, entries = fixture.prepare(self.env, 5, owners=2, readers=2)
        return front, entries, stage_calls

    def test_prepare_pairs_active_members_and_checks_access(self):
        front, entries, calls = self.prepare()
        self.assertIs(front, self.front)
        self.assertEqual(len(entries), 5)
        self.assertEqual(len({(row["project_id"], row["reader_id"]) for row in entries}), 5)
        self.assertEqual(len({entry["owner_id"] for entry in entries}), 2)
        self.assertEqual(len({entry["reader_id"] for entry in entries}), 2)
        self.assertEqual(calls.count(("POST", "/iam/v1/memberships")), 4)
        self.assertEqual(len([call for call in calls if call[1].startswith("reader-")]), 5)

    def test_prepare_fails_closed_for_member_owner_and_reader_mismatch(self):
        for options, stage in (
            ({"state": "PENDING"}, "synthetic account membership"),
            ({"malformed": True}, "synthetic account membership"),
            ({"fail_owner": True}, "initial access verification"),
            ({"leak_reader": True}, "initial access verification"),
        ):
            with self.subTest(options=options), self.assertRaisesRegex(fixture.FixtureError, stage):
                self.prepare(**options)

    def test_cleanup_validates_scope_before_revoking_each_exact_binding(self):
        entries = make_entries(2, shared_role=True)
        visible = {resource("acb", index): binding(entries, index) for index in range(len(entries))}

        def get(_front, _path, _owner, _timeout):
            return {"accessBindings": list(visible.values())}

        def delete(_front, method, path, owner, body, _deadline):
            self.assertEqual((method, owner, body), ("DELETE", entries[0]["owner_token"], None))
            visible.pop(path.rsplit("/", 1)[1])
            return resource("iop", 0), EMPTY

        def public_get(_method, path, bearer, *, timeout):
            if path.startswith(rights.PROJECTS) and bearer == entries[0]["owner_token"]:
                return 200, project(next(entry for entry in entries if path.endswith(entry["project_id"])))
            return 404, {"code": 5}

        self.front.json.side_effect = public_get
        with patch.object(rights, "get", get), patch.object(rights, "operation", side_effect=delete) as operation:
            self.assertEqual(fixture.cleanup(self.front, entries), 2)
            self.assertEqual(fixture.cleanup(self.front, entries), 0)
        self.assertEqual(operation.call_count, 2)
        self.assertEqual(visible, {})

    def test_cleanup_foreign_and_repeated_pages_abort_without_a_delete(self):
        entries = make_entries(1)
        record = binding(entries, 0)
        foreign = deepcopy(record)
        foreign["grantedByUserId"] = resource("usr", 999)
        cases = (
            [{"accessBindings": [foreign]}],
            [{"accessBindings": [None]}],
            [{"accessBindings": [record], "nextPageToken": "next"}, {"nextPageToken": "next"}],
        )
        for replies in cases:
            with self.subTest(replies=replies):
                with patch.object(rights, "get", side_effect=replies), patch.object(rights, "operation") as operation:
                    with self.assertRaisesRegex(fixture.FixtureError, "binding discovery"):
                        fixture.cleanup(self.front, entries)
                    operation.assert_not_called()

    def test_setup_errors_do_not_report_paths_or_payloads(self):
        with patch.object(rights, "environment", side_effect=ValueError("synthetic-response-marker")):
            with self.assertRaisesRegex(fixture.FixtureError, "^Binding probe failed during local environment setup$"):
                fixture.prepare(self.env, 1)


if __name__ == "__main__":
    unittest.main()
