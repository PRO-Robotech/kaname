# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Measure a direct binding grant through the public REST API on local Kind."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from http.client import HTTPException, HTTPSConnection
import importlib.util
import json
import math
from pathlib import Path
import ssl
from threading import Event, TIMEOUT_MAX
import time

try:
    import binding_probe_fixture as fixture
except ModuleNotFoundError as error:
    if error.name != "binding_probe_fixture":
        raise
    _fixture_spec = importlib.util.spec_from_file_location(
        "binding_probe_fixture", Path(__file__).with_name("binding_probe_fixture.py"),
    )
    fixture = importlib.util.module_from_spec(_fixture_spec)
    _fixture_spec.loader.exec_module(fixture)

FixtureError = fixture.FixtureError
rights = fixture.rights

NS_PER_SECOND = 1_000_000_000
FIRST_ACCESS_NS = 60_000_000
FIRST_RECEIPT_NS = 125_000_000
ACCESS_INTERVAL_NS = 20_000_000
RECEIPT_INTERVAL_NS = 75_000_000
MAX_RESPONSE_BYTES = 1 << 20
MAX_REQUEST_SECONDS = 10
BINDING_TYPE = "type.googleapis.com/kaname.cloud.iam.v1.AccessBinding"
CLIENT_REFUSALS = {
    400: {3, 9, 11}, 401: {16}, 403: {7}, 404: {5}, 409: {6, 10},
    429: {8},
}
ERROR_PHASES = frozenset({"post", "read", "receipt"})
ERROR_KINDS = frozenset({
    "timeout", "transport", "tls", "invalid_response", "identity_mismatch",
    "http_conflict", "http_client", "http_server", "http_unexpected",
    "operation_conflict", "operation_rejected", "operation_failed", "internal",
})


class _ResponseError(Exception):
    """A failure already classified for reporting."""


def _error_kind(error):
    if isinstance(error, _ResponseError) and error.args and error.args[0] in ERROR_KINDS:
        return error.args[0]
    if isinstance(error, TimeoutError):
        return "timeout"
    if isinstance(error, ssl.SSLError):
        return "tls"
    if isinstance(error, (OSError, HTTPException)):
        return "transport"
    return "internal"


def _expect_ok(status, doc):
    if status == 409:
        raise _ResponseError("http_conflict")
    if 400 <= status < 500:
        raise _ResponseError("http_client")
    if 500 <= status < 600:
        raise _ResponseError("http_server")
    if status != 200:
        raise _ResponseError("http_unexpected")
    if not isinstance(doc, dict):
        raise _ResponseError("invalid_response")


def _known_refusal(status, doc):
    return (
        isinstance(doc, dict) and type(doc.get("code")) is int
        and doc["code"] in CLIENT_REFUSALS.get(status, ())
        and not {"id", "done", "response", "error"} & doc.keys()
    )


def _allowed(entry, status, doc):
    if isinstance(doc, dict) and fixture._permission_denial(status, doc) and "accountId" not in doc:
        return False
    _expect_ok(status, doc)
    if doc.get("id") != entry["project_id"] or doc.get("accountId") != entry["account_id"]:
        raise _ResponseError("identity_mismatch")
    return True


def _remaining(deadline_ns):
    seconds = (deadline_ns - time.monotonic_ns()) / NS_PER_SECOND
    if seconds <= 0:
        raise TimeoutError
    return min(seconds, MAX_REQUEST_SECONDS)


def _wait_until(when_ns, cancelled=None):
    seconds = max(0, when_ns - time.monotonic_ns()) / NS_PER_SECOND
    if cancelled is not None:
        return not cancelled.wait(seconds)
    if seconds > 0:
        time.sleep(seconds)
    return True


class _Lane:
    def __init__(self, origin, tls):
        self.connection = HTTPSConnection(origin.hostname, origin.port, context=tls)
        self.warmed = False

    def close(self):
        self.connection.close()

    def call(self, method, path, bearer, deadline_ns, body=None):
        timeout = _remaining(deadline_ns)
        conn = self.connection
        if conn.sock is None:
            if self.warmed:
                raise _ResponseError("transport")
            conn.timeout = timeout
        else:
            conn.sock.settimeout(timeout)

        headers = {"Authorization": "Bearer " + bearer, "Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body, headers)
        with conn.getresponse() as response:
            status = response.status
            try:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
            except (OSError, HTTPException):
                if status == 200:
                    raise
                return status, None, time.monotonic_ns()
            at = time.monotonic_ns()
        if len(raw) > MAX_RESPONSE_BYTES:
            self.close()
            return status, None, at
        try:
            doc = json.loads(raw)
        except (ValueError, RecursionError):
            doc = None
        return status, doc, at

    def warm(self, entry, path, *, reader=False):
        deadline = time.monotonic_ns() + MAX_REQUEST_SECONDS * NS_PER_SECOND
        bearer = entry["reader_token"] if reader else entry["owner_token"]
        status, doc, _ = self.call("GET", path, bearer, deadline)
        if _allowed(entry, status, doc) == reader:
            raise _ResponseError("identity_mismatch")
        if self.connection.sock is None:
            raise _ResponseError("transport")
        self.warmed = True


def _binding_id(doc):
    metadata = doc.get("metadata")
    if metadata is None:
        return None
    if not isinstance(metadata, dict):
        raise _ResponseError("invalid_response")
    binding = metadata.get("accessBindingId")
    if not rights.resource_id(binding, "acb"):
        raise _ResponseError("identity_mismatch")
    return binding


def _terminal_error(error):
    if not isinstance(error, dict) or type(error.get("code")) is not int or not 1 <= error["code"] <= 16:
        raise _ResponseError("invalid_response")
    code = error["code"]
    if code in (6, 10):
        return "operation_conflict"
    if code in (1, 3, 5, 7, 8, 9, 11, 16):
        return "operation_rejected"
    return "operation_failed"


class _Probe:
    def __init__(self, entry, route, post, read, receipt, timeout_ns):
        self.entry = entry
        self.post, self.read, self.receipt = post, read, receipt
        self.path = f"{rights.PROJECTS}/{entry['project_id']}"
        self.body = json.dumps(entry["body"], separators=(",", ":")).encode()
        self.row = dict(route=route, gets=0, polls=0, errors={})
        self.timeout_ns = timeout_ns
        self.started = Event()
        self.refused = Event()

    def warm(self):
        self.post.warm(self.entry, self.path)
        self.read.warm(self.entry, self.path, reader=True)
        self.receipt.warm(self.entry, self.path)

    def observe_access(self):
        self.started.wait()
        if "start" not in self.row:
            return
        try:
            start = self.row["start"]
            deadline = start + self.timeout_ns
            when = start + FIRST_ACCESS_NS
            while _wait_until(min(when, deadline), self.refused):
                _remaining(deadline)
                before = time.monotonic_ns()
                self.row["gets"] += 1
                status, doc, at = self.read.call("GET", self.path, self.entry["reader_token"], deadline)
                if _allowed(self.entry, status, doc):
                    self.row["access"] = at
                    return
                self.row["last_denied"] = before
                when = at + ACCESS_INTERVAL_NS
        except Exception as error:
            self.row["errors"]["read"] = _error_kind(error)

    def send(self):
        phase = "post"
        try:
            _wait_until(self.row["due"])
            self.row["start"] = time.monotonic_ns()
            deadline = self.row["start"] + self.timeout_ns
            self.started.set()
            status, doc, at = self.post.call(
                "POST", rights.BINDINGS, self.entry["owner_token"], deadline, self.body,
            )
            if _known_refusal(status, doc):
                self.row["rejected"] = True
                self.refused.set()
            _expect_ok(status, doc)
            operation = doc.get("id")
            if not rights.resource_id(operation, "iop"):
                raise _ResponseError("identity_mismatch")
            self.row["admit"] = at
            expected_binding = None
            try:
                expected_binding = _binding_id(doc)
            except _ResponseError as error:
                self.row["errors"]["post"] = _error_kind(error)
            done = doc.get("done")
            if type(done) is not bool or (not done and doc.get("response") is not None):
                self.row["errors"]["post"] = "invalid_response"
            if done is False and doc.get("error") is not None:
                self.row["errors"]["post"] = _terminal_error(doc["error"])
            phase = "receipt"
            if done is True:
                self._finish(doc, at, expected_binding)
            else:
                self._poll(operation, deadline, expected_binding)
        except Exception as error:
            self.row["errors"].setdefault(phase, _error_kind(error))
        finally:
            self.started.set()

    def _poll(self, operation, deadline, expected_binding):
        path = f"/operations/{operation}"
        _wait_until(min(self.row["start"] + FIRST_RECEIPT_NS, deadline))
        while True:
            _remaining(deadline)
            self.row["polls"] += 1
            status, doc, at = self.receipt.call("GET", path, self.entry["owner_token"], deadline)
            _expect_ok(status, doc)
            if doc.get("id") != operation:
                raise _ResponseError("identity_mismatch")
            if type(doc.get("done")) is not bool:
                raise _ResponseError("invalid_response")
            if doc["done"]:
                self._finish(doc, at, expected_binding)
                return
            if doc.get("response") is not None:
                raise _ResponseError("invalid_response")
            if doc.get("error") is not None:
                self.row["errors"].setdefault("receipt", _terminal_error(doc["error"]))
            _wait_until(min(at + RECEIPT_INTERVAL_NS, deadline))

    def _finish(self, doc, at, expected_binding):
        self.row["settled"] = True
        error, response = doc.get("error"), doc.get("response")
        if error is not None:
            if response is not None:
                raise _ResponseError("invalid_response")
            kind = _terminal_error(error)
            self.refused.set()
            raise _ResponseError(kind)
        if not isinstance(response, dict) or response.get("@type") != BINDING_TYPE:
            raise _ResponseError("invalid_response")
        binding = response.get("id")
        metadata_binding = _binding_id(doc)
        if (not rights.resource_id(binding, "acb")
                or (expected_binding is not None and expected_binding != binding)
                or (metadata_binding is not None and metadata_binding != binding)
                or response.get("status") != "ACTIVE"
                or response.get("grantedByUserId") != self.entry["owner_id"]
                or any(response.get(key) != value for key, value in self.entry["body"].items())):
            raise _ResponseError("identity_mismatch")
        self.binding_id = binding
        self.row["receipt"] = at


def run_http(env_path, front, entries, rate, *, timeout=45, receipt_ids=None, before_send=None):
    """Return the window's monotonic start and one safe row per offered POST.

    When supplied, receipt_ids is a private list for joining successful
    receipts to the database. Never serialize this list in the report.
    before_send runs after TLS warmup, before starting the submission clock.
    A single front or a list of distinct direct Kind forwards can be supplied.
    Writes rotate across the forwards and both reads go to the next forward.
    Each entry has separate prewarmed TLS connections for its write, project
    read and receipt. The post-receipt result does not control later send times.

    The rows always include due (ns), route (zero-based writer), gets and polls
    (attempt counts), and errors (phase => classifier). start, admit, access,
    receipt and last_denied are monotonic ns and only present when observed.
    rejected marks a recognized synchronous rejection. settled marks explicit
    completion of the admitted operation, even if its result failed validation.
    ERROR_PHASES and ERROR_KINDS define the complete diagnostic vocabulary.
    """
    stage = "measurement settings"
    try:
        entries = list(entries)
        fixture._group_entries(entries)
        if (type(rate) not in (int, float) or type(timeout) not in (int, float)
                or not math.isfinite(rate) or not math.isfinite(timeout) or rate <= 0
                or not 0 < timeout < TIMEOUT_MAX or (len(entries) - 1) / rate >= TIMEOUT_MAX):
            raise FixtureError("Expected a finite positive rate and observation timeout")
        offsets = [round(index * NS_PER_SECOND / rate) for index in range(len(entries))]
        timeout_ns = round(timeout * NS_PER_SECOND)
        if timeout_ns == 0:
            raise FixtureError("The observation timeout is below clock resolution")

        stage = "local TLS setup"
        _, pki = fixture._environment(env_path)
        fronts = front if isinstance(front, (list, tuple)) else (front,)
        origins = [fixture._local_origin(replica.own) for replica in fronts]
        if not origins or len({origin.port for origin in origins}) != len(origins):
            raise FixtureError("Expected distinct direct Kind replica forwards")
        tls = ssl.create_default_context(cafile=pki / "ca.crt")

        with ExitStack() as connections:
            def lane(route):
                connection = _Lane(origins[route], tls)
                connections.callback(connection.close)
                return connection

            probes = []
            for index, entry in enumerate(entries):
                route = index % len(origins)
                read_route = (route + 1) % len(origins)
                probes.append(_Probe(entry, route, lane(route), lane(read_route), lane(read_route), timeout_ns))

            stage = "connection warmup"
            with ThreadPoolExecutor(max_workers=min(16, len(probes))) as warmers:
                tuple(warmers.map(_Probe.warm, probes))

            stage = "measurement workers"
            launch = Event()
            started = False

            def worker(action):
                launch.wait()
                if started:
                    action()

            with ThreadPoolExecutor(max_workers=2 * len(probes)) as workers:
                try:
                    tasks = [workers.submit(worker, action)
                             for probe in probes for action in (probe.send, probe.observe_access)]
                    if before_send is not None:
                        before_send()
                    window_start_ns = time.monotonic_ns()
                    for probe, offset in zip(probes, offsets):
                        probe.row["due"] = window_start_ns + offset
                    started = True
                finally:
                    launch.set()
                for task in tasks:
                    task.result()
            if receipt_ids is not None:
                receipt_ids.extend(getattr(probe, "binding_id", None) for probe in probes)
            return window_start_ns, [probe.row for probe in probes]
    except FixtureError as error:
        raise FixtureError(f"Binding HTTP probe failed during {stage} ({error})") from None
    except Exception as error:
        raise FixtureError(f"Binding HTTP probe failed during {stage} ({_error_kind(error)})") from None
