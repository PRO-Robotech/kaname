# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Measure a direct binding grant through the public REST API on local Kind."""

from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import ExitStack, contextmanager
from http.client import HTTPException, HTTPSConnection
import importlib.util
import json
import math
from pathlib import Path
from queue import Empty, LifoQueue
import ssl
from threading import Event, Lock, TIMEOUT_MAX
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

try:
    from binding_probe_stats import open_schedule
except ModuleNotFoundError as error:
    if error.name != "binding_probe_stats":
        raise
    _stats_spec = importlib.util.spec_from_file_location(
        "binding_probe_stats", Path(__file__).with_name("binding_probe_stats.py"),
    )
    _stats = importlib.util.module_from_spec(_stats_spec)
    _stats_spec.loader.exec_module(_stats)
    open_schedule = _stats.open_schedule

FixtureError = fixture.FixtureError
rights = fixture.rights

NS_PER_SECOND = 1_000_000_000
FIRST_ACCESS_NS = 60_000_000
FIRST_RECEIPT_NS = 125_000_000
ACCESS_INTERVAL_NS = 20_000_000
RECEIPT_INTERVAL_NS = 75_000_000
MAX_RESPONSE_BYTES = 1 << 20
MAX_REQUEST_SECONDS = 10
OPEN_LANES_PER_PHASE = 16
OPEN_START_LEAD_NS = 100_000_000
BINDING_TYPE = "type.googleapis.com/kaname.cloud.iam.v1.AccessBinding"
BINDING_METADATA = "type.googleapis.com/kaname.cloud.iam.v1.CreateAccessBindingMetadata"
EMPTY_RECEIPT = {"@type": "type.googleapis.com/google.protobuf.Empty", "value": {}}
CLIENT_REFUSALS = {
    400: {3, 9, 11}, 401: {16}, 403: {7}, 404: {5}, 409: {6, 10},
    429: {8},
}
ERROR_PHASES = frozenset({"post", "read", "receipt", "binding_get"})
ERROR_KINDS = frozenset({
    "timeout", "transport", "tls", "invalid_response", "identity_mismatch",
    "http_conflict", "http_client", "http_server", "http_unexpected",
    "operation_conflict", "operation_rejected", "operation_failed", "internal",
    "generator_capacity", "generator_window",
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


class _WarmupQuota:
    def __init__(self, probes, deadline_ns):
        self.deadline_ns = deadline_ns
        self.interval_ns = math.ceil(fixture.P12_READ_INTERVAL * NS_PER_SECOND)
        self.locks = {probe.entry[key]: Lock() for probe in probes for key in ("owner_token", "reader_token")}
        self.next_read = {}

    @contextmanager
    def turn(self, bearer, deadline_ns):
        # One bearer can be shared by any lane and any replica. Keep the
        # socket write in the turn so slow workers cannot bunch their GETs.
        # Reading the response can overlap subsequent requests.
        lock = self.locks[bearer]
        if not lock.acquire(timeout=_remaining(deadline_ns)):
            raise TimeoutError
        try:
            due = self.next_read.get(bearer, 0)
            if due >= deadline_ns:
                raise TimeoutError
            _wait_until(due)
            _remaining(deadline_ns)
            try:
                yield
            finally:
                self.next_read[bearer] = time.monotonic_ns() + self.interval_ns
        finally:
            lock.release()


class _Lane:
    def __init__(self, origin, tls):
        self.connection = HTTPSConnection(origin.hostname, origin.port, context=tls)
        self.warmed = False

    def close(self):
        self.connection.close()

    def call(self, method, path, bearer, deadline_ns, body=None, *, before_write=None, after_write=None,
             warmup=None):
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
        if warmup is not None:
            with warmup.turn(bearer, deadline_ns):
                conn.sock.settimeout(_remaining(deadline_ns))
                conn.request(method, path, body, headers)
        elif before_write is None:
            conn.request(method, path, body, headers)
        else:
            self._timed_request(method, path, body, headers, before_write, after_write)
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

    def _timed_request(self, method, path, body, headers, before_write, after_write):
        # A warmed lane is exclusive to this worker. HTTPConnection.request
        # can build headers before it calls send and can send more than once.
        conn = self.connection
        original_send = conn.send

        def first_send(data):
            conn.send = original_send
            before_write()
            try:
                return original_send(data)
            finally:
                after_write()

        conn.send = first_send
        try:
            conn.request(method, path, body, headers)
        finally:
            del conn.send

    def connect(self, deadline_ns=None):
        self.connection.timeout = MAX_REQUEST_SECONDS if deadline_ns is None else _remaining(deadline_ns)
        self.connection.connect()
        if self.connection.sock is None:
            raise _ResponseError("transport")
        self.warmed = True

    def warm(self, entry, path, *, reader=False, warmup=None):
        deadline = time.monotonic_ns() + MAX_REQUEST_SECONDS * NS_PER_SECOND
        bearer = entry["reader_token"] if reader else entry["owner_token"]
        if warmup is not None:
            if warmup.deadline_ns is not None:
                deadline = min(deadline, warmup.deadline_ns)
            if not self.warmed:
                self.connect(deadline)
        status, doc, _ = self.call("GET", path, bearer, deadline, warmup=warmup)
        if warmup is not None:
            _remaining(deadline)
        if _allowed(entry, status, doc) == reader:
            raise _ResponseError("identity_mismatch")
        if self.connection.sock is None:
            raise _ResponseError("transport")
        self.warmed = True


def _binding_id(doc, *, account=None):
    metadata = doc.get("metadata")
    if metadata is None:
        return None
    if not isinstance(metadata, dict):
        raise _ResponseError("invalid_response")
    if account is not None:
        if metadata.get("@type") != BINDING_METADATA or metadata.keys() - {"@type", "accessBindingId", "accountId"}:
            raise _ResponseError("invalid_response")
        if metadata.get("accountId", "") not in ("", account):
            raise _ResponseError("identity_mismatch")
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
    def __init__(self, entry, route, post, read, receipt, timeout_ns, *, strict_p12=False):
        self.entry = entry
        self.post, self.read, self.receipt = post, read, receipt
        self.path = f"{rights.PROJECTS}/{entry['project_id']}"
        self.body = json.dumps(entry["body"], separators=(",", ":")).encode()
        self.row = dict(route=route, gets=0, polls=0, errors={})
        self.timeout_ns = timeout_ns
        self.strict_p12 = strict_p12
        self.operation_id = self.binding_id = None
        self.reported_binding = self.observed_binding = None
        if strict_p12:
            self.row["binding_gets"] = 0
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
                if self.strict_p12 and at > deadline:
                    raise TimeoutError
                if _allowed(self.entry, status, doc):
                    self.row["access"] = at
                    return
                self.row["last_denied"] = before
                when = at + ACCESS_INTERVAL_NS
        except Exception as error:
            self.row["errors"]["read"] = _error_kind(error)

    def send(self, *, window_end_ns=None):
        phase = "post"
        try:
            _wait_until(self.row["due"])
            def mark_sent():
                start = time.monotonic_ns()
                if window_end_ns is not None and not self.row["due"] <= start < window_end_ns:
                    raise _ResponseError("generator_window")
                self.row["start"] = start

            if window_end_ns is None:
                mark_sent()
                self.started.set()
                deadline = self.row["start"] + self.timeout_ns
                timing = {}
            else:
                deadline = time.monotonic_ns() + self.timeout_ns
                timing = {"before_write": mark_sent, "after_write": self.started.set}
            status, doc, at = self.post.call(
                "POST", rights.BINDINGS, self.entry["owner_token"], deadline, self.body, **timing,
            )
            deadline = self.row["start"] + self.timeout_ns
            if self.strict_p12 and at > deadline:
                raise TimeoutError
            if _known_refusal(status, doc):
                self.row["rejected"] = True
                self.refused.set()
            _expect_ok(status, doc)
            operation = doc.get("id")
            if not rights.resource_id(operation, "iop"):
                raise _ResponseError("identity_mismatch")
            self.operation_id = operation
            self.row["admit"] = at
            expected_binding = None
            done = doc.get("done")
            if self.strict_p12:
                if type(done) is not bool:
                    raise _ResponseError("invalid_response")
                if not done:
                    self._check_pending(doc)
            else:
                try:
                    expected_binding = _binding_id(doc)
                except _ResponseError as error:
                    self.row["errors"]["post"] = _error_kind(error)
                if type(done) is not bool or (not done and doc.get("response") is not None):
                    self.row["errors"]["post"] = "invalid_response"
                if done is False and doc.get("error") is not None:
                    self.row["errors"]["post"] = _terminal_error(doc["error"])
            phase = "receipt"
            if done is True:
                self._finish(doc, at, expected_binding)
            elif window_end_ns is None:
                self._poll(operation, deadline, expected_binding)
            else:
                return operation, deadline, expected_binding
        except Exception as error:
            self.row["errors"].setdefault(phase, _error_kind(error))
        finally:
            self.started.set()

    def observe_receipt(self, operation, deadline, expected_binding):
        try:
            self._poll(operation, deadline, expected_binding)
        except Exception as error:
            self.row["errors"].setdefault("receipt", _error_kind(error))

    def _poll(self, operation, deadline, expected_binding):
        path = f"/operations/{operation}"
        _wait_until(min(self.row["start"] + FIRST_RECEIPT_NS, deadline))
        while True:
            _remaining(deadline)
            self.row["polls"] += 1
            status, doc, at = self.receipt.call("GET", path, self.entry["owner_token"], deadline)
            if self.strict_p12 and at > deadline:
                raise TimeoutError
            _expect_ok(status, doc)
            if doc.get("id") != operation:
                raise _ResponseError("identity_mismatch")
            if type(doc.get("done")) is not bool:
                raise _ResponseError("invalid_response")
            if doc["done"]:
                self._finish(doc, at, expected_binding)
                return
            if self.strict_p12:
                self._check_pending(doc)
            else:
                if doc.get("response") is not None:
                    raise _ResponseError("invalid_response")
                if doc.get("error") is not None:
                    self.row["errors"].setdefault("receipt", _terminal_error(doc["error"]))
            _wait_until(min(at + RECEIPT_INTERVAL_NS, deadline))

    def _check_pending(self, doc):
        if doc.get("response") is not None or doc.get("error") is not None:
            raise _ResponseError("invalid_response")
        self._remember_binding(_binding_id(doc, account=self.entry["account_id"]))

    def _finish(self, doc, at, expected_binding):
        self.row["settled"] = True
        error, response = doc.get("error"), doc.get("response")
        if self.strict_p12:
            self._remember_binding(_binding_id(doc, account=self.entry["account_id"]))
        if error is not None:
            if response is not None:
                raise _ResponseError("invalid_response")
            kind = _terminal_error(error)
            self.refused.set()
            raise _ResponseError(kind)
        if self.strict_p12 and response == EMPTY_RECEIPT and doc.get("metadata") is None:
            self.row["receipt"] = at
            return
        if not isinstance(response, dict) or response.get("@type") != BINDING_TYPE:
            raise _ResponseError("invalid_response")
        binding = response.get("id")
        if not rights.resource_id(binding, "acb"):
            raise _ResponseError("identity_mismatch")
        if self.strict_p12:
            if not fixture._p12_binding_matches(response, self.entry, binding):
                raise _ResponseError("identity_mismatch")
            self._remember_binding(binding)
        else:
            metadata_binding = _binding_id(doc)
            if ((expected_binding is not None and expected_binding != binding)
                or (metadata_binding is not None and metadata_binding != binding)
                or response.get("status") != "ACTIVE"
                or response.get("grantedByUserId") != self.entry["owner_id"]
                or any(response.get(key) != value for key, value in self.entry["body"].items())):
                raise _ResponseError("identity_mismatch")
            self.binding_id = binding
        self.row["receipt"] = at

    def _remember_binding(self, binding):
        if binding is None:
            return
        if self.reported_binding is not None and self.reported_binding != binding:
            raise _ResponseError("identity_mismatch")
        self.reported_binding = binding

    def observe_binding(self, lane, index, binding_for):
        try:
            deadline = self.row["start"] + self.timeout_ns
            _remaining(deadline)
            if self.refused.is_set():
                return
            binding = binding_for(self.operation_id, index, deadline)
            if self.refused.is_set():
                return
            _remaining(deadline)
            if binding is None:
                raise TimeoutError
            if not rights.resource_id(binding, "acb"):
                raise _ResponseError("identity_mismatch")
            path = f"{rights.BINDINGS}/{binding}"
            when = self.row["admit"]
            while _wait_until(min(when, deadline), self.refused):
                _remaining(deadline)
                before = time.monotonic_ns()
                self.row["binding_gets"] += 1
                status, doc, at = lane.call("GET", path, self.entry["owner_token"], deadline)
                if at > deadline:
                    raise TimeoutError
                if (isinstance(doc, dict) and doc.keys() <= {"code", "message", "details"}
                        and fixture._permission_denial(status, doc)):
                    self.row["binding_get_last_denied"] = before
                    when = at + ACCESS_INTERVAL_NS
                    continue
                _expect_ok(status, doc)
                if "@type" in doc or not fixture._p12_binding_matches(doc, self.entry, binding):
                    raise _ResponseError("identity_mismatch")
                self.observed_binding = binding
                self.row["binding_get"] = at
                return
        except Exception as error:
            self.row["errors"]["binding_get"] = _error_kind(error)

    def join_binding(self):
        if self.observed_binding is None:
            return
        if self.reported_binding is not None and self.reported_binding != self.observed_binding:
            self.row["errors"].setdefault("receipt", "identity_mismatch")
            self.row.pop("receipt", None)
        if "receipt" in self.row and "post" not in self.row["errors"]:
            self.binding_id = self.observed_binding


class _OpenPool:
    """An exclusive set of lanes and workers for one replica and HTTP phase."""

    def __init__(self, stack, lanes):
        self.lanes = lanes
        self.free = LifoQueue()
        for lane in lanes:
            self.free.put(lane)
        self.workers = stack.enter_context(ThreadPoolExecutor(max_workers=len(lanes)))

    def warm(self, probes, warmup, *, reader=False, verify_all=True):
        def verify(lane, assignments):
            for probe in assignments:
                lane.warm(probe.entry, probe.path, reader=reader, warmup=warmup)

        warmups = []
        for index, lane in enumerate(self.lanes):
            assignments = probes[index::len(self.lanes)] if verify_all else (probes[index],)
            warmups.append(self.workers.submit(verify, lane, assignments))
        return warmups

    def _invoke(self, lane, action):
        try:
            action(lane)
        finally:
            self.free.put(lane)

    def offer(self, action):
        try:
            lane = self.free.get_nowait()
        except Empty:
            return None
        return self.workers.submit(self._invoke, lane, action)

    def observe(self, action):
        # Observer work can wait for a worker. The request's absolute
        # deadline still applies, and the POST dispatcher never waits here.
        def worker():
            self._invoke(self.free.get_nowait(), action)

        return self.workers.submit(worker)


def _run_open(probes, lane, stack, replica_count, duration_ns, offsets, before_send,
              begin_window, settle, cold, binding_for, warmup_deadline_ns):
    post_pools, read_pools, receipt_pools, binding_pools = {}, {}, {}, {}
    warmups = []
    warmup_quota = None if cold else _WarmupQuota(probes, warmup_deadline_ns)
    for route in range(replica_count):
        if warmup_deadline_ns is not None:
            _remaining(warmup_deadline_ns)
        group = probes[route::replica_count]
        if not group:
            continue
        count = min(OPEN_LANES_PER_PHASE, len(group))
        sibling = (route + 1) % replica_count
        post_pools[route] = _OpenPool(stack, [lane(route) for _ in range(count)])
        read_pools[route] = _OpenPool(stack, [lane(sibling) for _ in range(count)])
        receipt_pools[route] = _OpenPool(stack, [lane(sibling) for _ in range(count)])
        binding_pools[route] = _OpenPool(stack, [lane(sibling) for _ in range(count)])
        if cold:
            # Access was checked during seed. Do not issue any application
            # request on the replacement before its first measured POST.
            for pool in (post_pools[route], read_pools[route], receipt_pools[route], binding_pools[route]):
                warmups.extend(pool.workers.submit(lane.connect, warmup_deadline_ns) for lane in pool.lanes)
        else:
            warmups += post_pools[route].warm(group, warmup_quota)
            warmups += read_pools[route].warm(group, warmup_quota, reader=True)
            warmups += receipt_pools[route].warm(group, warmup_quota, verify_all=False)
            warmups += binding_pools[route].warm(group, warmup_quota, verify_all=False)
    for warmup in warmups:
        warmup.result()

    if warmup_deadline_ns is not None:
        _remaining(warmup_deadline_ns)
    if before_send is not None:
        before_send()
    start_ns = time.monotonic_ns() + OPEN_START_LEAD_NS
    end_ns = start_ns + duration_ns
    for probe, offset in zip(probes, offsets):
        probe.row["due"] = start_ns + offset
    if warmup_deadline_ns is not None:
        _remaining(warmup_deadline_ns)
        if start_ns >= warmup_deadline_ns:
            raise TimeoutError
    if begin_window is not None:
        begin_window(start_ns, offsets)

    post_tasks, read_tasks, receipt_tasks, binding_tasks = [], [], [], []

    def settled(index, probe):
        if settle is not None:
            settle(index, probe.row)

    def read(probe, connection):
        probe.read = connection
        probe.observe_access()

    def receipt(index, probe, pending, connection):
        probe.receipt = connection
        probe.observe_receipt(*pending)
        settled(index, probe)

    def post(index, probe, connection):
        route = probe.row["route"]
        probe.post = connection
        read_tasks.append(read_pools[route].observe(lambda reader: read(probe, reader)))
        pending = probe.send(window_end_ns=end_ns)
        if pending is not None or "receipt" in probe.row:
            binding_tasks.append(binding_pools[route].observe(
                lambda reader: probe.observe_binding(reader, index, binding_for),
            ))
        if pending is None:
            settled(index, probe)
        else:
            receipt_tasks.append(
                receipt_pools[route].observe(lambda reader: receipt(index, probe, pending, reader)),
            )

    try:
        for index, probe in enumerate(probes):
            _wait_until(probe.row["due"])
            task = post_pools[probe.row["route"]].offer(
                lambda connection, index=index, probe=probe: post(index, probe, connection),
            )
            if task is None:
                probe.row["errors"]["post"] = "generator_capacity"
                settled(index, probe)
            else:
                post_tasks.append(task)
    finally:
        # Keep all observation executors open until every POST worker has
        # finished dispatching, including when an integration callback fails.
        wait(post_tasks)
    for tasks in (post_tasks, read_tasks, receipt_tasks, binding_tasks):
        for task in tasks:
            task.result()
    for probe in probes:
        probe.join_binding()
    return start_ns


def run_http(env_path, front, entries, rate, *, timeout=45, receipt_ids=None, before_send=None,
             strict_p12=False, window_ns=None, begin_window=None, settle=None, cold=False,
             operation_ids=None, binding_for=None, warmup_deadline=None):
    """Return the window's monotonic start and one safe row per offered POST.

    The optional receipt_ids and operation_ids are private lists for joining
    HTTP outcomes to database effects. Never serialize these lists in the report.
    before_send runs after TLS warmup, before starting the submission clock.
    A single front or a list of distinct direct Kind forwards can be supplied.
    Writes rotate across the forwards and reads go to the next forward.
    Each entry has separate prewarmed TLS connections for its write, project
    read and receipt by default. Strict P12 uses bounded pools of prewarmed
    connections and phase workers. It records the first transport write and
    leaves an unsent row if the generator runs out of submission lanes.
    The post-receipt result does not control later send times.

    In strict mode begin_window(start_ns, offsets_ns) runs after before_send
    and before the first due time. settle(index, row) runs once per entry
    after the final POST or LRO outcome, including unsent entries. These
    optional callbacks must be nonblocking. GET can still update the row
    after settle, so downstream code reads only the POST and receipt fields.
    The optional warmup_deadline is an absolute time in time.monotonic()
    seconds. Strict mode aborts if the window cannot open within this budget.

    Strict P12 requires binding_for(operation_id, index, deadline_ns). The
    callback independently proves the exact binding for that admitted
    operation on the primary. Return None if the ID remains unproved.
    A separate owner GET checks the binding and records binding_gets,
    binding_get_last_denied and binding_get independently of LRO completion.
    In strict mode receipt_ids contains only IDs verified by both observations.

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
                or not 0 < timeout < TIMEOUT_MAX or (len(entries) - 1) / rate >= TIMEOUT_MAX
                or (operation_ids is not None and not strict_p12)
                or (not callable(binding_for) if strict_p12 else binding_for is not None)
                or type(cold) is not bool or (cold and (not strict_p12 or len(entries) != 1))
                or (warmup_deadline is not None and (not strict_p12 or
                    type(warmup_deadline) not in (int, float) or not math.isfinite(warmup_deadline)))
                or type(strict_p12) is not bool or (not strict_p12 and
                    any(value is not None for value in (window_ns, begin_window, settle)))
                or any(value is not None and not callable(value) for value in (begin_window, settle))):
            raise FixtureError("Expected a finite positive rate and observation timeout")
        if strict_p12:
            try:
                duration_ns, offsets, _ = open_schedule(rate, len(entries), window_ns)
            except ValueError as error:
                raise FixtureError(str(error)) from None
        else:
            offsets = [round(index * NS_PER_SECOND / rate) for index in range(len(entries))]
        timeout_ns = round(timeout * NS_PER_SECOND)
        if timeout_ns == 0:
            raise FixtureError("The observation timeout is below clock resolution")

        stage = "local TLS setup"
        _, pki = fixture._environment(env_path)
        fronts = front if isinstance(front, (list, tuple)) else (front,)
        origins = [fixture._local_origin(replica.own) for replica in fronts]
        if (not origins or len({origin.port for origin in origins}) != len(origins)
                or (strict_p12 and len(origins) > 5)):
            raise FixtureError("Expected distinct direct Kind replica forwards")
        tls = ssl.create_default_context(cafile=pki / "ca.crt")

        with ExitStack() as connections:
            def lane(route):
                connection = _Lane(origins[route], tls)
                connections.callback(connection.close)
                return connection

            if strict_p12:
                stage = "open measurement"
                deadline_ns = None
                if warmup_deadline is not None:
                    numerator, denominator = warmup_deadline.as_integer_ratio()
                    deadline_ns = numerator * NS_PER_SECOND // denominator
                probes = [_Probe(entry, index % len(origins), None, None, None, timeout_ns, strict_p12=True)
                          for index, entry in enumerate(entries)]
                window_start_ns = _run_open(probes, lane, connections, len(origins), duration_ns,
                                            offsets, before_send, begin_window, settle, cold, binding_for,
                                            deadline_ns)
                if operation_ids is not None:
                    operation_ids.extend(getattr(probe, "operation_id", None) for probe in probes)
                if receipt_ids is not None:
                    receipt_ids.extend(getattr(probe, "binding_id", None) for probe in probes)
                return window_start_ns, [probe.row for probe in probes]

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
