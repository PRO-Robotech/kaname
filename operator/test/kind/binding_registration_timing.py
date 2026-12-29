# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Summarize the registration timing records visible in one Kind API log stream."""

from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import selectors
import signal
import subprocess
import sys
import time

SECOND = 1_000_000_000
MAX_RECORDS = 2048
MAX_BYTES = 64 * 1024 * 1024
MAX_LINE = 32 * 1024
MESSAGE = "registration timing"
TIMESTAMP = re.compile(rb"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|\+00:00)")
PREPARATION = frozenset(("password_hash", "source_window", "shared_clock"))
PHASES = frozenset(("open", "ticket", "pool_and_begin", "parallel_entry", "global_entry",
                    "entry_rollback", "apply", "bootstrap_prepare", "seal", "commit", "cleanup"))
OUTCOMES = ("issued", "issued_invited", "interrupted", "commit_unconfirmed", "refused",
            "invalid", "deadline", "cancelled", "conflict", "store_error")
LEVELS = {"slow": "INFO", "all": "DEBUG"}
COMMIT_RESULTS = ("acknowledged", "rejected", "unconfirmed")
COMMIT_UNOBSERVED = "unobserved"
EVENT_FIELDS = {"time", "level", "msg", "selection", "outcome", "total_ns", "timing"}


def closed_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError()
    return result


def integer(value, maximum):
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError()
    return value


def durations(data, keys, maximum):
    if type(data) is not dict or data.keys() - keys:
        raise ValueError()
    return {name: integer(value, maximum) for name, value in data.items()}


def entry_path(phases):
    if "parallel_entry" in phases and "global_entry" in phases:
        return "mixed"
    if "parallel_entry" in phases:
        return "parallel"
    if "global_entry" in phases:
        return "global"
    return "entry_unobserved"


def decode(line, begin, end):
    if MESSAGE.encode("ascii") not in line:
        return None
    stamp, _, body = line.partition(b" ")
    if not TIMESTAMP.fullmatch(stamp):
        raise ValueError()
    at = datetime.fromisoformat(stamp.decode("ascii").replace("Z", "+00:00"))
    if not begin <= at < end:
        return None
    event = json.loads(body, object_pairs_hook=closed_object)
    if type(event) is not dict or event.get("msg") != MESSAGE:
        return None
    if (event.keys() - EVENT_FIELDS - {"before_write_ns"} or EVENT_FIELDS - event.keys()
            or type(event["time"]) is not str):
        raise ValueError()
    selection, outcome = event["selection"], event["outcome"]
    if selection not in LEVELS or event["level"] != LEVELS[selection] or outcome not in OUTCOMES:
        raise ValueError()
    total = integer(event["total_ns"], 900 * SECOND)
    if selection == "slow" and total < SECOND:
        raise ValueError()

    timing = event["timing"]
    if type(timing) is not dict or timing.keys() != {"preparation_ns", "attempt_count", "attempts"}:
        raise ValueError()
    request = {"total_ns": total, **durations(timing["preparation_ns"], PREPARATION, total)}
    if "before_write_ns" in event:
        request["before_write_ns"] = integer(event["before_write_ns"], total)

    attempt_count = integer(timing["attempt_count"], 65535)
    attempts = timing["attempts"]
    if type(attempts) is not list or len(attempts) != min(3, attempt_count):
        raise ValueError()
    entries = []
    for attempt in attempts:
        required = {"elapsed_ns", "phases_ns", "p10r1"}
        if type(attempt) is not dict or required - attempt.keys() or attempt.keys() - required - {"commit_result"}:
            raise ValueError()
        commit_result = attempt.get("commit_result", COMMIT_UNOBSERVED)
        if "commit_result" in attempt and commit_result not in COMMIT_RESULTS:
            raise ValueError()
        p10r1 = integer(attempt["p10r1"], 65535)
        elapsed = integer(attempt["elapsed_ns"], total)
        phases = durations(attempt["phases_ns"], PHASES, elapsed)
        entries.append((entry_path(phases), {"elapsed_ns": elapsed, **phases}, commit_result, p10r1))

    # The producer logs only the first three attempts. Group by observed
    # phases, while accounting for requests whose writer path is unknown.
    path = entry_path({name for _, attempt, _, _ in entries for name in attempt})
    if "before_write_ns" not in request:
        if attempt_count:
            raise ValueError()
        path = "before_writer"
    return selection, outcome, path, request, entries, attempt_count - len(entries)


def metric(values):
    ordered = sorted(values)
    count = len(ordered)
    return {"count": count, "p50": ordered[(count + 1) // 2 - 1],
            "p95": ordered[(count * 95 + 99) // 100 - 1], "max": ordered[-1]}


class Sample:
    def __init__(self, start, duration):
        self.begin = datetime.fromtimestamp(start, timezone.utc)
        self.end = datetime.fromtimestamp(start + duration, timezone.utc)
        self.duration = duration
        self.records = self.rejected = 0
        self.requests = defaultdict(lambda: defaultdict(list))
        self.attempts = defaultdict(lambda: defaultdict(list))
        self.logged_attempts = Counter()
        self.omitted_attempts = Counter()
        self.commit_results = defaultdict(Counter)
        self.attempts_with_p10r1 = Counter()
        self.p10r1_events = Counter()

    def add(self, line):
        try:
            decoded = decode(line, self.begin, self.end)
        except (ValueError, TypeError, OverflowError, RecursionError):
            self.rejected += 1
            return
        if decoded is None:
            return
        selection, outcome, path, request, attempts, omitted = decoded
        key = selection, outcome, path
        self.records += 1
        self.logged_attempts[key] += len(attempts)
        self.omitted_attempts[key] += omitted
        for name, value in request.items():
            self.requests[key][name].append(value)
        for attempt_path, attempt, commit_result, p10r1 in attempts:
            attempt_key = selection, outcome, attempt_path
            self.commit_results[attempt_key][commit_result] += 1
            self.attempts_with_p10r1[attempt_key] += bool(p10r1)
            self.p10r1_events[attempt_key] += p10r1
            for name, value in attempt.items():
                self.attempts[attempt_key][name].append(value)

    def report(self, replica, stream_end):
        def groups(by_path, size_metric):
            for key, durations_by_phase in sorted(by_path.items()):
                selection, outcome, path = key
                yield key, {"selection": selection, "request_outcome": outcome, "observed_entry_path": path,
                            "count": len(durations_by_phase[size_metric]),
                            "durations_ns": {name: metric(values) for name, values in durations_by_phase.items()}}

        requests = [dict(group, logged_attempts=self.logged_attempts[key], omitted_attempts=self.omitted_attempts[key])
                    for key, group in groups(self.requests, "total_ns")]
        attempts = []
        for key, group in groups(self.attempts, "elapsed_ns"):
            with_p10r1 = self.attempts_with_p10r1[key]
            attempts.append(dict(group, commit_results=dict(self.commit_results[key]),
                                 attempts_with_p10r1=with_p10r1, attempts_without_p10r1=group["count"] - with_p10r1,
                                 p10r1_events=self.p10r1_events[key]))
        # Open includes pool and entry; apply includes bootstrap preparation.
        # Each metric describes its phase independently.
        return {"registration_timing": {
            "replica": replica, "scope": "server_log_emission_in_window", "coverage": "best_effort",
            "client_correlated": False, "window_seconds": self.duration, "stream_end": stream_end,
            "info_minimum_total_ns": SECOND, "percentiles": "nearest_rank", "phase_durations_overlap": True,
            "state": "sampled" if self.records else "no_records", "records": self.records,
            "rejected_timing_lines": self.rejected, "requests": requests,
            "writer_attempts": attempts,
        }}


def consume(process, sample, deadline, should_stop):
    fragment = b""
    seen_bytes = 0
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        while time.monotonic() < deadline and not should_stop():
            if not selector.select(min(0.2, max(0, deadline - time.monotonic()))):
                continue
            chunk = os.read(process.stdout.fileno(), 8192)
            if not chunk:
                return "stream_closed" if process.wait(timeout=0.5) == 0 and not fragment else "stream_error"
            seen_bytes += len(chunk)
            if seen_bytes > MAX_BYTES:
                return "byte_limit"
            *lines, fragment = (fragment + chunk).split(b"\n")
            for line in lines:
                if len(line) > MAX_LINE:
                    return "line_limit"
                sample.add(line)
                if sample.records >= MAX_RECORDS:
                    return "record_limit"
            if len(fragment) > MAX_LINE:
                return "line_limit"
    return "stop_requested" if should_stop() else "window_deadline"


def collect(sample, should_stop, command):
    # A short read grace helps drain the pipe. The admission interval above is
    # still based on container log timestamps in the original client window.
    seconds = min(sample.duration + 35, sample.end.timestamp() + 2 - time.time())
    if seconds <= 0 or should_stop():
        return "not_opened"
    deadline = time.monotonic() + seconds
    since = sample.begin.strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        process = subprocess.Popen([*command, "--follow", "--timestamps", "--tail=-1", f"--since-time={since}"],
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)
    except OSError:
        return "stream_error"
    try:
        status = consume(process, sample, deadline, should_stop)
    except (OSError, subprocess.SubprocessError):
        status = "stream_error"
    finally:
        try:
            process.kill()
        except OSError:
            pass
        process.stdout.close()
        try:
            process.wait(timeout=1)
            reaped = True
        except (OSError, subprocess.SubprocessError):
            reaped = False
    return status if reaped else "shutdown_error"


def main():
    start, duration, replica, stop_file, *command = sys.argv[1:]
    duration, replica = int(duration), int(replica)
    if not 0 < duration <= 900 or not 1 <= replica <= 4:
        return 1
    stop_path = Path(stop_file)
    terminating = False

    def request_stop(_signal, _frame):
        nonlocal terminating
        terminating = True

    # Keep the handler non-throwing even when TERM arrives inside Popen or
    # teardown, so an opened subprocess is always owned by the finally block.
    signal.signal(signal.SIGTERM, request_stop)
    sample = Sample(int(start), duration)
    stream_end = collect(sample, lambda: terminating or stop_path.exists(), command)
    print(json.dumps(sample.report(replica, stream_end), separators=(",", ":"), sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
