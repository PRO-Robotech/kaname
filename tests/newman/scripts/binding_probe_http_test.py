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
EMPTY = {"@type": "type.googleapis.com/google.protobuf.Empty", "value": {}}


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
            "grantedByUserId": entry["owner_id"], "status": "ACTIVE",
            "subjectType": "user", "subjectId": entry["reader_id"]}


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

    def connect(self):
        self.sock = SimpleNamespace(settimeout=lambda timeout: None)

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
        self.binding_replies = {}
        self.wait_for_later_post = False
        self.first_read = Event()
        self.later_post = Event()
        self.warm_reply = None
        self.close_warm_connection = False
        self.cold = False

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
        elif path.startswith(rights.BINDINGS + "/"):
            index = next(i for i in range(len(self.entries)) if path == f"{rights.BINDINGS}/{resource('acb', i)}")
            phase = "binding_get"
            if bearer != self.entries[index]["owner_token"]:
                raise AssertionError("Wrong binding owner")
        else:
            index = next(i for i, entry in enumerate(self.entries) if path == f"{rights.PROJECTS}/{entry['project_id']}")
            phase = "read"
            if bearer not in (self.entries[index]["owner_token"], self.entries[index]["reader_token"]):
                raise AssertionError("Wrong project principal")

        entry = self.entries[index]
        with self.lock:
            self.calls.append((conn.requests, conn.port, phase, index, time.monotonic_ns()))
        if conn.requests == 1 and not self.cold:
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
                reply = replies.popleft()
                return reply() if callable(reply) else reply
            return 200, terminal(self.entries, index)
        if phase == "binding_get":
            replies = self.binding_replies.get(index)
            if replies:
                reply = replies.popleft()
                return reply() if callable(reply) else reply
            return 200, {key: value for key, value in binding(self.entries, index).items() if key != "@type"}
        with self.lock:
            replies = self.read_replies.get(index)
            answer = replies.popleft() if replies else (
                (200, project(entry)) if index in self.posted else (404, {"code": 5})
            )
        if index == 0:
            self.first_read.set()
        return answer


class OpenWire(Wire):
    """A socket-free transport with distinct preparation and write timestamps."""

    def __init__(self, entries):
        super().__init__(entries)
        self.measuring = False
        self.before_post_write = lambda _index: None
        self.writes = {}
        self.requests_prepared = {}
        self.binding_lookups = []
        self.warmup_calls = []
        self.before_warmup_response = lambda: None

    def binding_for(self, operation, index, deadline):
        self.binding_lookups.append((operation, index, deadline))
        if operation != resource("iop", index) or time.monotonic_ns() >= deadline:
            raise AssertionError("Wrong admitted operation or expired deadline")
        return resource("acb", index)

    def connection(self, host, port, *, context):
        wire = self

        class TimedConnection(Connection):
            def request(self, method, path, body, headers):
                if method == "POST":
                    index = next(i for i, entry in enumerate(wire.entries) if entry["body"] == json.loads(body))
                    wire.requests_prepared[index] = time.monotonic_ns()
                    wire.before_post_write(index)
                    self.send(index)
                super().request(method, path, body, headers)

            def send(self, index):
                wire.writes[index] = time.monotonic_ns()

            def getresponse(self):
                if not wire.measuring:
                    wire.before_warmup_response()
                return super().getresponse()

        connection = TimedConnection(self, host, port, context)
        self.connections.append(connection)
        return connection

    def exchange(self, conn, method, path, body, headers):
        if not self.measuring and method == "GET":
            entry = next(entry for entry in self.entries if path.endswith(entry["project_id"]))
            owner = headers["Authorization"] == "Bearer " + entry["owner_token"]
            with self.lock:
                self.warmup_calls.append((owner, conn.port, conn.requests, time.monotonic_ns()))
            return (200, project(entry)) if owner else (403, {"code": 7})
        return super().exchange(conn, method, path, body, headers)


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

    def run_open_wire(self, wire, *, timeout=.12, binding_for=None):
        fronts = [SimpleNamespace(own=f"https://localhost:{port}") for port in (19001, 19010)]
        receipts = []

        def begin(_start, _offsets):
            wire.measuring = True

        with (patch.object(probe, "HTTPSConnection", side_effect=wire.connection),
              patch.object(probe, "OPEN_START_LEAD_NS", 10_000_000)):
            _, (row,) = probe.run_http(
                self.env, fronts, wire.entries, 1, timeout=timeout, strict_p12=True, begin_window=begin,
                binding_for=wire.binding_for if binding_for is None else binding_for, receipt_ids=receipts,
            )
        self.assertTrue(all(connection.closed for connection in wire.connections))
        return row, receipts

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

    def test_strict_records_first_transport_write_and_uses_bounded_cross_replica_lanes(self):
        wire = OpenWire(make_entries(4))
        fronts = [SimpleNamespace(own=f"https://localhost:{port}") for port in (19001, 19010)]
        begun, settled, receipts = [], {}, []

        def begin(start, offsets):
            self.assertFalse(wire.writes)
            begun.append((start, offsets))
            wire.measuring = True

        def settle(index, row):
            self.assertNotIn(index, settled)
            settled[index] = row.get("receipt")

        wire.before_post_write = lambda index: time.sleep(.012) if index == 0 else None
        with (patch.object(probe, "HTTPSConnection", side_effect=wire.connection),
              patch.object(probe, "OPEN_LANES_PER_PHASE", 1),
              patch.object(probe, "OPEN_START_LEAD_NS", 10_000_000)):
            start, rows = probe.run_http(self.env, fronts, wire.entries, 50, timeout=.1,
                                         strict_p12=True, window_ns=80_000_000,
                                         begin_window=begin, settle=settle, receipt_ids=receipts,
                                         binding_for=wire.binding_for)
        self.assertEqual(begun, [(start, (0, 20_000_000, 40_000_000, 60_000_000))])
        self.assertEqual(settled, {index: row["receipt"] for index, row in enumerate(rows)})
        self.assertEqual(receipts, [resource("acb", index) for index in range(4)])
        self.assertEqual(len(wire.connections), 8)
        self.assertTrue(all(connection.closed for connection in wire.connections))
        self.assertGreaterEqual(rows[0]["start"] - wire.requests_prepared[0], 10_000_000)
        for index, row in enumerate(rows):
            self.assertGreaterEqual(row["start"], row["due"])
            self.assertGreaterEqual(wire.writes[index], row["start"])
            self.assertGreaterEqual(row["admit"], wire.writes[index])
            self.assertGreaterEqual(row["binding_get"], row["admit"])
            self.assertEqual(row["errors"], {})
        for _, port, phase, index, _ in wire.calls:
            self.assertEqual(port, (19001, 19010)[(index + (phase != "post")) % 2])

    def test_cold_control_only_establishes_tls_before_first_post(self):
        wire = OpenWire(make_entries(1))
        wire.cold = True
        ids = []

        def begin(start, offsets):
            self.assertEqual(len(wire.connections), 4)
            self.assertTrue(all(c.sock and not c.requests for c in wire.connections))
            wire.measuring = True

        with patch.object(probe, "HTTPSConnection", side_effect=wire.connection):
            _, rows = probe.run_http(self.env, [SimpleNamespace(own="https://localhost:19001")],
                                     wire.entries, 1, timeout=.3, strict_p12=True, cold=True, begin_window=begin,
                                     operation_ids=ids, binding_for=wire.binding_for,
                                     warmup_deadline=time.monotonic() + 1)
        self.assertFalse(wire.warmup_calls)
        self.assertEqual(ids, [resource("iop", 0)])
        self.assertNotIn(ids[0], json.dumps(rows))
        self.assertIn("receipt", rows[0])
        self.assertEqual(rows[0]["errors"], {})

    def test_strict_warmup_quota_spans_pools_and_replica_forwards(self):
        wire = OpenWire(make_entries(6, shared_role=True))
        fronts = [SimpleNamespace(own=f"https://localhost:{port}") for port in (19001, 19010)]
        begin = Mock(side_effect=lambda *_: setattr(wire, "measuring", True))
        with (patch.object(probe, "HTTPSConnection", side_effect=wire.connection),
              patch.object(probe, "OPEN_LANES_PER_PHASE", 2),
              patch.object(probe, "OPEN_START_LEAD_NS", 10_000_000)):
            _, rows = probe.run_http(self.env, fronts, wire.entries, 50, timeout=.2,
                                     strict_p12=True, begin_window=begin, binding_for=wire.binding_for,
                                     warmup_deadline=time.monotonic() + 3)
        owner_reads = [(port, at) for owner, port, _, at in wire.warmup_calls if owner]
        self.assertEqual(len(owner_reads), 14)
        self.assertEqual(len(wire.warmup_calls), 20)
        self.assertEqual(len({port for port, _ in owner_reads}), 2)
        owner_times = [at for _, at in owner_reads]
        interval_ns = fixture.P12_READ_INTERVAL * probe.NS_PER_SECOND
        self.assertTrue(all(later - earlier >= interval_ns for earlier, later in zip(owner_times, owner_times[1:])))
        self.assertTrue(all(row["errors"] == {} for row in rows))
        begin.assert_called_once()

    def test_strict_warmup_deadline_stops_queued_reads_after_slow_gets(self):
        wire = OpenWire(make_entries(3, shared_role=True))
        front = SimpleNamespace(own="https://localhost:19001")
        deadline = time.monotonic() + .2
        begin, before_send = Mock(), Mock()
        wire.before_warmup_response = lambda: time.sleep(max(0, deadline - time.monotonic()) + .01)
        with (patch.object(probe, "HTTPSConnection", side_effect=wire.connection),
              patch.object(probe, "OPEN_LANES_PER_PHASE", 1),
              self.assertRaisesRegex(probe.FixtureError, r"open measurement \(timeout\)")):
            probe.run_http(self.env, front, wire.entries, 50, timeout=.2, strict_p12=True,
                           before_send=before_send, begin_window=begin, binding_for=wire.binding_for,
                           warmup_deadline=deadline)
        self.assertTrue(wire.warmup_calls)
        self.assertTrue(all(request == 1 for _, _, request, _ in wire.warmup_calls))
        self.assertTrue(all(connection.closed for connection in wire.connections))
        self.assertFalse(wire.writes)
        before_send.assert_not_called()
        begin.assert_not_called()

    def test_strict_warmup_deadline_is_checked_after_before_send(self):
        wire = OpenWire(make_entries(1))
        front = SimpleNamespace(own="https://localhost:19001")
        deadline = time.monotonic() + .2
        begin = Mock()
        before_send = Mock(side_effect=lambda: time.sleep(max(0, deadline - time.monotonic()) + .01))
        with (patch.object(probe, "HTTPSConnection", side_effect=wire.connection),
              self.assertRaisesRegex(probe.FixtureError, r"open measurement \(timeout\)")):
            probe.run_http(self.env, front, wire.entries, 50, timeout=.2, strict_p12=True, cold=True,
                           before_send=before_send, begin_window=begin, binding_for=wire.binding_for,
                           warmup_deadline=deadline)
        self.assertTrue(all(connection.closed for connection in wire.connections))
        self.assertFalse(wire.writes)
        before_send.assert_called_once()
        begin.assert_not_called()

    def test_strict_warmup_budget_includes_the_lead_before_first_post(self):
        wire = OpenWire(make_entries(1))
        front = SimpleNamespace(own="https://localhost:19001")
        begin, before_send = Mock(), Mock()
        with (patch.object(probe, "HTTPSConnection", side_effect=wire.connection),
              patch.object(probe, "OPEN_START_LEAD_NS", 3_000_000_000),
              self.assertRaisesRegex(probe.FixtureError, r"open measurement \(timeout\)")):
            probe.run_http(self.env, front, wire.entries, 1, strict_p12=True,
                           before_send=before_send, begin_window=begin, binding_for=wire.binding_for,
                           warmup_deadline=time.monotonic() + 2)
        before_send.assert_called_once()
        begin.assert_not_called()
        self.assertFalse(wire.writes)
        self.assertTrue(all(connection.closed for connection in wire.connections))

    def test_strict_saturation_preserves_unsent_row_without_post_response_backpressure(self):
        wire = OpenWire(make_entries(3))
        front = SimpleNamespace(own="https://localhost:19001")
        capacity_miss = Event()
        settled = []

        def blocked_post():
            if not wire.first_read.wait(.2) or not capacity_miss.wait(.2):
                raise AssertionError("An in-flight POST blocked a later opportunity or its own GET")
            return 200, terminal(wire.entries, 0)

        def begin(_start, _offsets):
            wire.measuring = True

        def settle(index, row):
            settled.append(index)
            if index == 1 and row["errors"].get("post") == "generator_capacity":
                capacity_miss.set()

        wire.post_replies[0] = blocked_post
        with (patch.object(probe, "HTTPSConnection", side_effect=wire.connection),
              patch.object(probe, "OPEN_LANES_PER_PHASE", 1),
              patch.object(probe, "OPEN_START_LEAD_NS", 10_000_000)):
            _, rows = probe.run_http(self.env, front, wire.entries, 25, timeout=.25,
                                     strict_p12=True, begin_window=begin, settle=settle, binding_for=wire.binding_for)
        self.assertEqual(sorted(settled), [0, 1, 2])
        self.assertEqual(rows[0]["errors"], {})
        self.assertEqual(rows[1]["errors"], {"post": "generator_capacity"})
        self.assertNotIn("start", rows[1])
        self.assertNotIn(1, wire.writes)
        self.assertEqual(rows[2]["errors"], {})

    def test_strict_expired_window_never_writes_post(self):
        wire = OpenWire(make_entries(1))
        front = SimpleNamespace(own="https://localhost:19001")
        wire.before_post_write = lambda _index: time.sleep(.015)

        def begin(_start, _offsets):
            wire.measuring = True

        with (patch.object(probe, "HTTPSConnection", side_effect=wire.connection),
              patch.object(probe, "OPEN_START_LEAD_NS", 10_000_000)):
            _, (row,) = probe.run_http(self.env, front, wire.entries, 100, timeout=.1,
                                       strict_p12=True, begin_window=begin, binding_for=wire.binding_for)
        self.assertEqual(row["errors"], {"post": "generator_window"})
        self.assertNotIn("start", row)
        self.assertEqual(wire.writes, {})

    def test_strict_minimal_receipt_and_owner_get_are_independent(self):
        wire = OpenWire(make_entries(1))
        binding_read = Event()
        owner_document = {key: value for key, value in binding(wire.entries, 0).items() if key != "@type"}

        def owner_get():
            binding_read.set()
            return 200, owner_document

        def lro_get():
            self.assertTrue(binding_read.wait(.2))
            time.sleep(.005)
            return 200, terminal(wire.entries, 0, metadata=None, response=EMPTY)

        wire.binding_replies[0] = deque([(403, {"code": 7}), owner_get])
        wire.receipt_replies[0] = deque([lro_get])
        row, ids = self.run_open_wire(wire, timeout=.3)

        self.assertEqual(row["errors"], {})
        self.assertGreaterEqual(row["binding_get_last_denied"], row["admit"])
        self.assertGreater(row["binding_get"], row["binding_get_last_denied"])
        self.assertGreater(row["receipt"], row["binding_get"])
        self.assertEqual(row["binding_gets"], 2)
        self.assertEqual(ids, [resource("acb", 0)])
        self.assertEqual(wire.binding_lookups, [(resource("iop", 0), 0, row["start"] + 300_000_000)])
        self.assertTrue(all(call[1] == 19010 for call in wire.calls if call[2] in ("receipt", "binding_get")))

    def test_strict_valid_receipt_survives_owner_get_failure_without_verified_id(self):
        for response, error in (
            ((403, {"code": 7}), "timeout"),
            ((403, {"code": 5}), "http_client"),
            ((403, {"code": 7, "status": "ACTIVE"}), "http_client"),
            ((503, {"code": 14}), "http_server"),
            ((200, {"id": resource("acb", 9)}), "identity_mismatch"),
            ((200, b"invalid JSON"), "invalid_response"),
        ):
            with self.subTest(response=response):
                wire = OpenWire(make_entries(1))
                wire.binding_replies[0] = deque([response] * 200)
                wire.receipt_replies[0] = deque([(200, terminal(wire.entries, 0, response=EMPTY))])
                row, ids = self.run_open_wire(wire, timeout=.04)
                self.assertEqual(row["errors"], {"binding_get": error})
                self.assertIn("receipt", row)
                self.assertNotIn("binding_get", row)
                self.assertEqual(ids, [None])

    def test_strict_owner_get_rejects_mismatched_active_binding(self):
        for changes in (
            {"roleId": resource("rol", 9)},
            {"scopeId": resource("acc", 9)},
            {"subjects": [{"type": "SUBJECT_TYPE_USER", "id": resource("usr", 9)}]},
            {"subjectId": resource("usr", 9)},
            {"status": "REVOKED"},
            {"grantedByUserId": resource("usr", 9)},
            {"target": {"resources": {"resources": [{"type": "iam.project", "id": resource("prj", 9)}]}}},
            {"expiresAt": "2027-01-01T00:00:00Z"},
            {"system": True},
        ):
            with self.subTest(changes=changes):
                wire = OpenWire(make_entries(1))
                owner_document = {key: value for key, value in binding(wire.entries, 0).items() if key != "@type"}
                wire.binding_replies[0] = deque([(200, {**owner_document, **changes})])
                row, ids = self.run_open_wire(wire)
                self.assertEqual(row["errors"], {"binding_get": "identity_mismatch"})
                self.assertIn("receipt", row)
                self.assertNotIn("binding_get", row)
                self.assertEqual(ids, [None])

    def test_strict_receipt_does_not_substitute_identity_for_independent_lookup(self):
        wire = OpenWire(make_entries(1))
        row, ids = self.run_open_wire(wire, binding_for=lambda *_: None)
        self.assertEqual(row["errors"], {"binding_get": "timeout"})
        self.assertIn("receipt", row)
        self.assertEqual(row["binding_gets"], 0)
        self.assertEqual(ids, [None])

    def test_strict_refuses_malformed_or_mismatched_lro_even_if_owner_get_succeeds(self):
        for overrides, error in (
            ({"response": {"@type": EMPTY["@type"]}}, "invalid_response"),
            ({"response": {**EMPTY, "value": {"id": resource("acb", 0)}}}, "invalid_response"),
            ({"response": EMPTY, "metadata": {"accessBindingId": resource("acb", 0)}}, "invalid_response"),
            ({"response": EMPTY, "error": {"code": 6}}, "invalid_response"),
            ({"response": EMPTY, "id": resource("iop", 9)}, "identity_mismatch"),
            ({"response": {**binding(make_entries(1), 0), "id": resource("acb", 9)}}, "identity_mismatch"),
        ):
            with self.subTest(overrides=overrides):
                wire = OpenWire(make_entries(1))
                wire.receipt_replies[0] = deque([(200, terminal(wire.entries, 0, **overrides))])
                row, ids = self.run_open_wire(wire)
                self.assertEqual(row["errors"], {"receipt": error})
                self.assertIn("binding_get", row)
                self.assertNotIn("receipt", row)
                self.assertEqual(ids, [None])

    def test_strict_terminal_conflict_cancels_owner_polling(self):
        wire = OpenWire(make_entries(1))
        wire.binding_replies[0] = deque([(404, {"code": 5})] * 200)
        wire.receipt_replies[0] = deque([(200, terminal(wire.entries, 0, response=None, error={"code": 10}))])
        row, ids = self.run_open_wire(wire)
        self.assertEqual(row["errors"], {"receipt": "operation_conflict"})
        self.assertTrue(row["settled"])
        self.assertNotIn("binding_get", row)
        self.assertNotIn("receipt", row)
        self.assertEqual(ids, [None])

    def test_matching_terminal_receipt_rejects_wrong_fields_and_keeps_settlement(self):
        for overrides, expected, settled in (
            ({"id": resource("iop", 9)}, "identity_mismatch", False),
            ({"done": "true"}, "invalid_response", False),
            ({"response": None}, "invalid_response", True),
            ({"response": EMPTY}, "invalid_response", True),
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
