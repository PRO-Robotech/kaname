# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Bounded, private evidence collection for one isolated P12 measurement."""

from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import re
import selectors
import subprocess
from threading import Condition, Event, Thread
import time

from binding_p12_timing import (
    ATTEMPT_CLOCKS, ATTEMPT_FIELDS, ATTEMPT_FLAGS, ENTRIES, MAX_ATTEMPTS, MAX_CLOCK_NS,
    OPERATION_ID, RECORD_CLOCKS, RECORD_FIELDS, SHA256, _digest,
)


NS = 1_000_000_000
MAX_RECORDS = 9600
MAX_LINE = 32 * 1024
MAX_BYTES = 512 * 1024 * 1024
MAX_SECONDS = 1200
MESSAGE = "binding create timing"
ADMISSION = "binding admission timing"
MATERIALIZATION = "binding materialization timing"
MESSAGES = (ADMISSION, MESSAGE)
MESSAGE_BYTES = tuple(message.encode() for message in MESSAGES)
MATERIALIZATION_BYTES = MATERIALIZATION.encode()
MATERIALIZATION_CLOCKS = (
    "scheduled_ns", "started_ns", "receipt_ns", "reconcile_ns", "attempt_ns",
    "primary_ready_ns", "verify_ns", "verified_ns", "fence_ns", "fenced_ns",
    "apply_ns", "inserted_ns", "send_ns", "ack_ns",
)
MATERIALIZATION_FIELDS = frozenset((*MATERIALIZATION_CLOCKS, "binding_sha256", "source", "attempt"))
POD_NAME = re.compile(r"kaname-api-[a-z0-9]+-[a-z0-9]+")
UID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
CONTAINER_ID = re.compile(r"containerd://[0-9a-f]{64}")
STAMP = re.compile(rb"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|\+00:00)")
ENTRY_NAMES = frozenset(("", *(name for entries in ENTRIES.values() for name in entries)))


def materialization_limit(size, replicas):
    # Leave room for a late writer per replica from the preceding window.
    return min(MAX_RECORDS, size + replicas)


class _InvalidEvidence(ValueError):
    pass


class _InvalidMaterialization(_InvalidEvidence):
    pass


def _closed_json(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise _InvalidEvidence()
    return value


def _sha(value):
    return type(value) is str and (value == "" or SHA256.fullmatch(value) is not None)


def _clocks(row, keys):
    return all(type(row[key]) is int and 0 <= row[key] <= MAX_CLOCK_NS for key in keys)


def _timing_record(value):
    if (type(value) is not dict or value.keys() != RECORD_FIELDS
            or not _clocks(value, RECORD_CLOCKS) or type(value["truncated"]) is not bool
            or not all(_sha(value[key]) for key in ("binding_sha256", "operation_sha256"))):
        raise _InvalidEvidence()
    attempts = value["attempts"]
    # Go emits null if the request returned before its first SQL decision.
    if attempts is not None:
        if type(attempts) is not list or len(attempts) > MAX_ATTEMPTS:
            raise _InvalidEvidence()
        for attempt in attempts:
            if (type(attempt) is not dict or attempt.keys() != ATTEMPT_FIELDS
                    or not _clocks(attempt, ATTEMPT_CLOCKS)
                    or not all(type(attempt[key]) is bool for key in ATTEMPT_FLAGS)
                    or type(attempt["entry"]) is not str or attempt["entry"] not in ENTRY_NAMES
                    or not all(_sha(attempt[key]) for key in ("identity_sha256", "login_sha256"))):
                raise _InvalidEvidence()
    return value


def valid_materialization(record) -> bool:
    """Validate one successful, closed materialization timing record."""
    if (type(record) is not dict or record.keys() != MATERIALIZATION_FIELDS
            or not _clocks(record, MATERIALIZATION_CLOCKS)):
        return False
    binding, source, attempt = record["binding_sha256"], record["source"], record["attempt"]
    if (not _sha(binding) or not binding or type(source) is not str
            or source not in ("post_commit", "queue", "sweep", "other")
            or type(attempt) is not int or not 1 <= attempt <= 32):
        return False
    clocks = [record[key] for key in MATERIALIZATION_CLOCKS]
    if source != "post_commit":
        if any(clocks[:3]):
            return False
        clocks = clocks[3:]
    return clocks[0] > 0 and all(left <= right for left, right in zip(clocks, clocks[1:]))


def _timestamp(stamp):
    match = STAMP.fullmatch(stamp)
    if match is None:
        raise _InvalidEvidence()
    seconds = int(datetime.fromisoformat(match[1].decode() + "+00:00").timestamp())
    return seconds * NS + int((match[2] or b"").ljust(9, b"0"))


def _since_time(wall_ns):
    seconds, fraction = divmod(wall_ns, NS)
    prefix = datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    return f"{prefix}.{fraction:09d}Z"


def _decode(line, wall_start, wall_end, mono_start):
    paired = any(message in line for message in MESSAGE_BYTES)
    if not paired and MATERIALIZATION_BYTES not in line:
        return None
    try:
        stamp, separator, body = line.partition(b" ")
        if not separator:
            raise _InvalidEvidence()
        at = _timestamp(stamp)
        if at < wall_start or (wall_end is not None and at > wall_end):
            return None
        event = json.loads(body, object_pairs_hook=_closed_json)
    except (ValueError, RecursionError):
        if paired:
            raise _InvalidEvidence() from None
        raise _InvalidMaterialization() from None
    if type(event) is not dict or event.get("level") != "INFO":
        return None
    message, value = event.get("msg"), event.get("timing")
    if message == MATERIALIZATION:
        if not valid_materialization(value):
            raise _InvalidMaterialization()
        if mono_start is not None and value["ack_ns"] < mono_start:
            return None
        return at, message, value
    if message not in MESSAGES:
        return None
    record = _timing_record(value)
    if mono_start is not None:
        stamps = [record[key] for key in RECORD_CLOCKS]
        stamps.extend(attempt[key] for attempt in record["attempts"] or () for key in ATTEMPT_CLOCKS)
        observed = [stamp for stamp in stamps if stamp]
        if observed and max(observed) < mono_start:
            return None
    return at, message, record


def _matches_admission(admission, final):
    admitted = admission["attempts"] or []
    executed = final["attempts"] or []
    shared = ("binding_sha256", "operation_sha256", "admission_send_ns", "admission_end_ns")
    return (
        all(admission[key] == final[key] and admission[key] for key in shared)
        and not admission["truncated"] and not final["truncated"]
        and admission["claim_ns"] == admission["worker_ns"] == 0
        and 0 < final["claim_ns"] <= final["worker_ns"]
        and bool(admitted) and admitted[-1]["rollback"]
        and all(attempt["check_only"] for attempt in admitted)
        and admitted == executed[:len(admitted)]
        and not any(attempt["check_only"] for attempt in executed[len(admitted):])
    )


def _offset(raw):
    # Different time namespaces can implement exactly the same clock.
    # Linux exposes the per-namespace displacement from the host in seconds
    # and nanoseconds. An absent, ambiguous or malformed value proves nothing.
    fields = [line.split() for line in raw.splitlines() if line.split()[:1] == ["monotonic"]]
    if (len(fields) != 1 or len(fields[0]) != 3 or not re.fullmatch(r"-?[0-9]{1,19}", fields[0][1])
            or not re.fullmatch(r"[0-9]{1,9}", fields[0][2])):
        raise _InvalidEvidence()
    return int(fields[0][1]) * NS + int(fields[0][2])


def _local_clock():
    if time.get_clock_info("monotonic").implementation != "clock_gettime(CLOCK_MONOTONIC)":
        raise _InvalidEvidence()
    boot = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    if not UID.fullmatch(boot):
        raise _InvalidEvidence()
    namespace = os.stat("/proc/self/ns/time").st_ino
    if namespace != os.stat("/proc/self/ns/time_for_children").st_ino:
        raise _InvalidEvidence()
    return boot, _offset(Path("/proc/self/timens_offsets").read_text(encoding="ascii")), namespace


def _peer_clock(site, name):
    boot = site.k("exec", name, "-c", "kaname", "--", "cat", "/proc/sys/kernel/random/boot_id")
    # Read the application process, not the short-lived kubectl exec child.
    namespace = site.k("exec", name, "-c", "kaname", "--", "readlink", "/proc/1/ns/time")
    children = site.k("exec", name, "-c", "kaname", "--", "readlink", "/proc/1/ns/time_for_children")
    offset = _offset(site.k("exec", name, "-c", "kaname", "--", "cat", "/proc/1/timens_offsets"))
    match = re.fullmatch(r"time:\[([1-9][0-9]{0,19})\]", namespace)
    if not UID.fullmatch(boot) or match is None or namespace != children:
        raise _InvalidEvidence()
    return boot, offset, int(match[1])


def _clock_domain(site, peers):
    local = _local_clock()
    with ThreadPoolExecutor(max_workers=len(peers)) as workers:
        clocks = tuple(workers.map(lambda peer: _peer_clock(site, peer[0]), peers))
    if any(clock[:2] != local[:2] for clock in clocks):
        raise _InvalidEvidence()
    return local, clocks


def _pods(site, peers, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError()
    result = subprocess.run(
        [*site.kubectl, "get", "pod", *(name for name, _ in peers), "-o", "json"],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=remaining,
    )
    document = json.loads(result.stdout)
    items = document["items"] if document.get("kind") == "List" else [document]
    if len(items) != len(peers):
        raise _InvalidEvidence()
    by_name = {item["metadata"]["name"]: item for item in items}
    states = []
    for name, uid in peers:
        item = by_name[name]
        metadata = item["metadata"]
        [status] = [status for status in item["status"]["containerStatuses"] if status["name"] == "kaname"]
        started = status["state"]["running"]["startedAt"]
        if (metadata["uid"] != uid or metadata.get("deletionTimestamp") or status["ready"] is not True
                or not CONTAINER_ID.fullmatch(status["containerID"])
                or type(status["restartCount"]) is not int or status["restartCount"] < 0
                or type(started) is not str or not started):
            raise _InvalidEvidence()
        states.append((uid, status["containerID"], status["restartCount"], started))
    if len({state[1] for state in states}) != len(states):
        raise _InvalidEvidence()
    return states


class _Logs:
    """Consume subprocess pipes off the HTTP path with bounded reads and cancellation."""

    def __init__(self, command, names, since, *, follow, on_line, fail):
        self.follow = follow
        self.stop = Event()
        self.done = Event()
        self.procs = []
        self.thread = None
        self.fail = fail
        try:
            for name in names:
                args = [*command, "logs", name, "-c", "kaname", "--timestamps=true", "--tail=-1",
                        f"--since-time={since}"]
                if follow:
                    args.append("--follow=true")
                self.procs.append(subprocess.Popen(
                    args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0,
                ))
            self.thread = Thread(target=self._read, args=(on_line,), daemon=True)
            self.thread.start()
        except BaseException as error:
            self.close()
            if not isinstance(error, Exception):
                raise
            self.fail("log_start_failed")

    def _read(self, on_line):
        try:
            with selectors.DefaultSelector() as selector:
                for route, proc in enumerate(self.procs):
                    os.set_blocking(proc.stdout.fileno(), False)
                    selector.register(proc.stdout, selectors.EVENT_READ, (route, proc))
                self._consume(selector, on_line)
        except Exception:
            if not self.stop.is_set():
                self.fail("log_read_failed")
        finally:
            self.done.set()

    def _consume(self, selector, on_line):
        fragments = [b""] * len(self.procs)
        total_bytes = 0
        deadline = time.monotonic() + MAX_SECONDS
        while selector.get_map() and not self.stop.is_set():
            if time.monotonic() >= deadline:
                self.fail("log_deadline")
                return
            for key, _ in selector.select(0.05):
                route, proc = key.data
                try:
                    chunk = os.read(key.fd, 8192)
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(key.fileobj)
                    if self.stop.is_set():
                        return
                    if self.follow or fragments[route] or proc.wait(timeout=0.5) != 0:
                        self.fail("log_stream_closed")
                    continue
                total_bytes += len(chunk)
                if total_bytes > MAX_BYTES:
                    self.fail("log_limit")
                    return
                *lines, fragments[route] = (fragments[route] + chunk).split(b"\n")
                if len(fragments[route]) > MAX_LINE or any(len(line) > MAX_LINE for line in lines):
                    self.fail("log_line_limit")
                    return
                for line in lines:
                    on_line(route, line)

    def close(self):
        # Bounded even if a child stalls or a downstream connection never closes.
        if self.stop.is_set():
            return
        self.stop.set()
        for proc in self.procs:
            try:
                if proc.poll() is None:
                    proc.kill()
            except OSError:
                self.fail("log_shutdown_failed")
        if self.thread is not None and self.thread.ident is not None:
            self.thread.join(0.3)
            if self.thread.is_alive():
                self.fail("log_shutdown_failed")
        deadline = time.monotonic() + 0.3
        for proc in self.procs:
            try:
                proc.wait(timeout=max(0, deadline - time.monotonic()))
            except (OSError, subprocess.SubprocessError):
                self.fail("log_shutdown_failed")
            try:
                proc.stdout.close()
            except OSError:
                self.fail("log_shutdown_failed")
        self.done.set()


class _LogRecords:
    """Track bounded event occurrences shared by a follower and its snapshot."""

    def __init__(self):
        self.events = []
        self.occurrences = defaultdict(list)
        self.positions = {True: Counter(), False: Counter()}
        self.follow = []
        self.snapshot = []

    def append(self, follow, observation, signature, *, limit):
        # Replaying a line refers to the same in-memory event. Keep the
        # multiplicity of identical lines within either source.
        position = self.positions[follow][signature]
        occurrences = self.occurrences.get(signature, ())
        if position == len(occurrences):
            if len(self.events) >= limit:
                return "record_limit"
            index = len(self.events)
            self.events.append(observation)
            self.occurrences[signature].append(index)
        else:
            index = occurrences[position]
            if self.events[index] != observation:
                return "log_coverage"
        self.positions[follow][signature] += 1
        destination = self.follow if follow else self.snapshot
        destination.append(index)
        return None

    def trim_follow(self, upper_ns):
        self.follow[:] = [index for index in self.follow if self.events[index][1] <= upper_ns]

    def join(self, routes):
        matched = True
        for route in range(routes):
            live = [index for index in self.follow if self.events[index][0] == route]
            snapshot = [index for index in self.snapshot if self.events[index][0] == route]
            if (snapshot and live[-len(snapshot):] != snapshot) or (not snapshot and live):
                matched = False
        already = set(self.follow)
        unseen = [index for index in self.snapshot if index not in already]
        return [self.events[index] for index in (*self.follow, *unseen)], matched

    def clear(self):
        self.events.clear()
        self.occurrences.clear()
        self.positions.clear()
        self.follow.clear()
        self.snapshot.clear()


class TimingCapture:
    """Collect timestamped INFO diagnostics from the exact P12 route population.

    The caller supplies the operation IDs only to check coverage after HTTP.
    Keep records private and pass them directly to the timing verifier.
    """

    def __init__(self, site, peers, *, max_records):
        self.records = []
        self.materializations = []
        self.materializations_complete = False
        self.clock_verified = False
        self.complete = False
        self.reason = "unfinished"
        self._site = site
        self._peers = peers
        self._max_records = max_records
        self._condition = Condition()
        self._streams = None
        self._failure = None
        self._materialization_invalid = False
        self._finished = False
        self._upper_ns = None
        self._pairs = _LogRecords()
        self._materialization = _LogRecords()

    def _fail(self, reason):
        with self._condition:
            if self._failure is None:
                self._failure = reason
            self._condition.notify_all()

    def __enter__(self):
        try:
            peers = tuple((peer.name, peer.uid) for peer in self._peers)
            if (not 1 <= len(peers) <= 5 or len({name for name, _ in peers}) != len(peers)
                    or len({uid for _, uid in peers}) != len(peers)
                    or not all(POD_NAME.fullmatch(name) and UID.fullmatch(uid) for name, uid in peers)
                    or type(self._max_records) is not int or not 1 <= self._max_records <= MAX_RECORDS):
                raise _InvalidEvidence()
            self._peers = peers
            self._before = _pods(self._site, peers, time.monotonic() + 5)
        except Exception:
            self._fail("pod_unverified")
            return self
        try:
            self._clock = _clock_domain(self._site, peers)
            self.clock_verified = True
        except Exception:
            self._fail("clock_unverified")
        try:
            if self._before != _pods(self._site, peers, time.monotonic() + 5):
                raise _InvalidEvidence()
        except Exception:
            self.clock_verified = False
            self._fail("pod_changed")
            return self
        self._mono_start = time.monotonic_ns()
        self._wall_start = time.time_ns()
        self._streams = self._logs(follow=True)
        return self

    def _logs(self, *, follow):
        return _Logs(
            self._site.kubectl, [name for name, _ in self._peers], _since_time(self._wall_start),
            follow=follow, on_line=lambda route, line: self._append(follow, route, line), fail=self._fail,
        )

    def _append(self, follow, route, line):
        try:
            evidence = _decode(line, self._wall_start, self._upper_ns,
                               self._mono_start if self.clock_verified else None)
        except _InvalidMaterialization:
            with self._condition:
                self._materialization_invalid = True
            return
        except _InvalidEvidence:
            self._fail("invalid_record")
            return
        if evidence is None:
            return
        at, message, record = evidence
        observation = route, at, message, record
        signature = _digest("log_record", json.dumps(observation, sort_keys=True, separators=(",", ":")))
        with self._condition:
            if self._upper_ns is not None and at > self._upper_ns:
                return
            if message == MATERIALIZATION:
                if not self._materialization_invalid:
                    limit = materialization_limit(self._max_records, len(self._peers))
                    error = self._materialization.append(follow, observation, signature, limit=limit)
                    self._materialization_invalid = error is not None
                return
            error = self._pairs.append(follow, observation, signature, limit=2 * self._max_records)
            if error is not None:
                self._fail(error)
            self._condition.notify_all()

    def _expected(self, operations):
        if not isinstance(operations, (list, tuple)) or len(operations) != self._max_records:
            self._fail("operation_shape")
            return set()
        expected = set()
        for identifier in operations:
            if identifier is None:
                continue
            if type(identifier) is not str or OPERATION_ID.fullmatch(identifier) is None:
                self._fail("operation_shape")
                continue
            digest = _digest("operation", identifier)
            if digest in expected:
                self._fail("duplicate_operation")
            expected.add(digest)
        return expected

    def _collect(self, expected, deadline):
        expected_events = {(message, operation) for operation in expected for message in MESSAGES}
        with self._condition:
            reserve = min(3, max(0, (deadline - time.monotonic()) / 2))
            seen = set()
            scanned = 0
            while not self._failure:
                seen.update((message, record["operation_sha256"])
                            for _, _, message, record in
                            (self._pairs.events[index] for index in self._pairs.follow[scanned:]))
                scanned = len(self._pairs.follow)
                remaining = deadline - reserve - time.monotonic()
                if expected_events <= seen or remaining <= 0:
                    break
                self._condition.wait(min(0.1, remaining))
            self._upper_ns = time.time_ns()
            self._pairs.trim_follow(self._upper_ns)
            self._materialization.trim_follow(self._upper_ns)
        # kubelet can expose only the current file after rotation. The finite
        # read is an independent suffix check, never a replacement for the live stream.
        snapshot = self._logs(follow=False)
        try:
            end_check_budget = min(1.5, max(0, (deadline - time.monotonic()) / 2))
            if not snapshot.done.wait(max(0, deadline - end_check_budget - time.monotonic())):
                self._fail("log_deadline")
        finally:
            snapshot.close()

    def _paired_records(self, events):
        groups = defaultdict(lambda: {ADMISSION: [], MESSAGE: []})
        for index, (_, _, message, record) in enumerate(events):
            operation = record["operation_sha256"]
            if operation:
                groups[operation][message].append(index)
            elif message == ADMISSION:
                self._fail("admission_mismatch")

        paired_admissions = set()
        for group in groups.values():
            admissions, finals = group[ADMISSION], group[MESSAGE]
            if len(admissions) > 1 or len(finals) > 1:
                self._fail("duplicate_record")
            elif not admissions:
                self._fail("admission_missing")
            elif not finals:
                self._fail("execution_missing")
            else:
                admission_index, = admissions
                admission_route, admission_at, _, admission = events[admission_index]
                final_route, final_at, _, final = events[finals[0]]
                if admission_route != final_route:
                    self._fail("route_mismatch")
                elif admission_at > final_at or not _matches_admission(admission, final):
                    self._fail("admission_mismatch")
                else:
                    paired_admissions.add(admission_index)
        return [(route, record) for index, (route, _, _, record) in enumerate(events)
                if index not in paired_admissions]

    def _discard_sources(self):
        self._pairs.clear()
        self._materialization.clear()

    def _check_coverage(self, expected):
        operations = Counter(record["operation_sha256"] for _, record in self.records
                             if record["operation_sha256"])
        bindings = Counter(record["binding_sha256"] for _, record in self.records
                           if record["binding_sha256"])
        if any(count > 1 for count in (*operations.values(), *bindings.values())):
            self._fail("duplicate_record")
        if not expected or expected != operations.keys():
            self._fail("operation_coverage")

    def finish(self, operations, *, deadline):
        """Close and verify this window by the caller's monotonic deadline."""
        if self._finished:
            return
        self._finished = True
        if self._streams is None:
            self.reason = self._failure
            return
        expected = set()
        try:
            expected = self._expected(operations)
            if type(deadline) not in (int, float) or not math.isfinite(deadline) or deadline <= time.monotonic():
                self._fail("log_deadline")
            else:
                self._collect(expected, deadline)
        except Exception:
            self._fail("capture_failed")
        finally:
            self._streams.close()
            events, matched = self._pairs.join(len(self._peers))
            if not matched:
                self._fail("log_coverage")
            self.records = self._paired_records(events)
            materializations, materializations_matched = self._materialization.join(len(self._peers))
            self._discard_sources()
        try:
            if self._before != _pods(self._site, self._peers, deadline):
                self.clock_verified = False
                self._fail("pod_changed")
        except Exception:
            self.clock_verified = False
            self._fail("pod_unverified")
        if self.clock_verified:
            try:
                if self._clock != _clock_domain(self._site, self._peers) or time.monotonic() >= deadline:
                    raise _InvalidEvidence()
            except Exception:
                self.clock_verified = False
                self._fail("clock_unverified")
        self._check_coverage(expected)
        self.complete = self._failure is None and self.clock_verified
        self.reason = self._failure or "complete"
        if self.complete and materializations_matched and not self._materialization_invalid:
            self.materializations = [(route, record) for route, _, _, record in materializations]
            self.materializations_complete = True

    def __exit__(self, *_exc):
        if self._streams is not None and not self._finished:
            self._streams.close()
            self.records = self._paired_records([self._pairs.events[index] for index in self._pairs.follow])
            self._discard_sources()
            self.clock_verified = False
        self.reason = self._failure or self.reason
