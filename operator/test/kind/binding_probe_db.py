# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Read a direct project grant and both asynchronous contributions on local Kind."""

from collections import deque
from itertools import islice
import json
import os
from pathlib import Path
from queue import SimpleQueue
import re
import select
import subprocess
import threading
import time


class ObservationError(Exception):
    """A fixed diagnostic without SQL, fixture IDs or server responses."""


MAX_PAIRS = 256
MAX_MESSAGE_BYTES = 32768
POLL_INTERVAL = .005
LOOK_AHEAD_NS = 20_000_000
RECENT_NS = 250_000_000
BACKLOG_PER_POLL = 16
COMPONENTS = ("binding", "subject", "ledger", "object")


def _validated_values(entries):
    values = []
    seen = set()
    for row in entries:
        ids = []
        for field, prefix in (("account_id", "acc"), ("owner_id", "usr"), ("reader_id", "usr"),
                              ("role_id", "rol"), ("project_id", "prj")):
            value = row.get(field)
            if type(value) is not str or not re.fullmatch(prefix + r"[a-z0-9]{17}", value):
                raise ObservationError("Malformed fixture identifier")
            ids.append("'" + value + "'")
        pair = row["project_id"], row["reader_id"]
        if pair in seen or row["reader_id"] == row["owner_id"]:
            raise ObservationError("Invalid fixture pair")
        seen.add(pair)
        values.append(",".join(ids))
    return values


def _query_template():
    sql = Path(__file__).with_name("pg-binding-probe.sql").read_text(encoding="utf-8")
    if sql.count("/* PROBE_PAIRS */") != 1:
        raise ObservationError("Missing pair placeholder")
    # Omit banner comments so a full 256-pair query fits in one request.
    return "\n".join(line for line in sql.splitlines() if not line.startswith("--"))


def _query(template, values):
    pairs = (f"({ordinal},{ids})" for ordinal, ids in enumerate(values))
    return template.replace("/* PROBE_PAIRS */", ",".join(pairs))


def prepare_sql(entries):
    """Each identifier is a closed Kaname ID, never a user-supplied SQL expression."""
    if not 1 <= len(entries) <= MAX_PAIRS:
        raise ObservationError("Invalid probe size")
    return "PREPARE probe AS\n" + _query(_query_template(), _validated_values(entries))


class Observations:
    """Keep the last absent and first present snapshot boundaries per request."""

    def __init__(self, count):
        self.states = [{} for _ in range(count)]
        self.binding_ids = [None] * count
        self._pair_by_binding = {}
        self._last_started = [None] * count
        self.previous = None
        self.previous_finish = None
        self.count = 0
        self.max_query_ns = 0

    def complete(self, index):
        state = self.states[index]
        return "ledger" in state and "object" in state

    def observe(self, rows, started, finished, indices=None):
        if indices is None:
            indices = range(len(self.states))
        if (type(rows) is not list or not indices or len(rows) != len(indices)
                or len(set(indices)) != len(indices) or started > finished
                or (self.previous_finish is not None and self.previous_finish > started)):
            raise ObservationError("Incomplete or unordered database observation")
        new_bindings = {}
        updates = []
        for ordinal, (index, row) in enumerate(zip(indices, rows)):
            if (type(index) is not int or not 0 <= index < len(self.states)
                    or type(row) is not list or len(row) != 6 or type(row[0]) is not int or row[0] != ordinal
                    or any(type(row[k]) is not bool for k in (2, 4, 5))):
                raise ObservationError("Invalid or duplicate database row")
            _, identifier, subject, same, ledger, obj = row
            binding = identifier is not None
            if binding:
                if (type(identifier) is not str or not re.fullmatch(r"acb[a-z0-9]{17}", identifier)
                        or self.binding_ids[index] not in (None, identifier)):
                    raise ObservationError("Malformed or replaced binding")
                if (self._pair_by_binding.get(identifier, index) != index
                        or new_bindings.get(identifier, index) != index):
                    raise ObservationError("One binding matched multiple requests")
                if self._last_started[index] is None:
                    raise ObservationError("The probe binding already existed")
                if self.binding_ids[index] is None:
                    new_bindings[identifier] = index
            if binding != subject or (same is not True if binding else same is not None):
                raise ObservationError("The binding and its subject were not committed together")
            if not binding and (ledger or obj):
                raise ObservationError("Contribution without a binding")
            state = self.states[index]
            evidence = zip(COMPONENTS, (binding, subject, ledger, obj))
            present = []
            for key, observed in evidence:
                if observed:
                    present.append(key)
                elif key in state:
                    raise ObservationError("The measured grant disappeared before cleanup")
            updates.append((index, identifier, present))
        for index, identifier, present in updates:
            state = self.states[index]
            for key in present:
                # For a component's first positive, the previous snapshot of
                # this pair was negative for that component.
                state.setdefault(key, (self._last_started[index], finished))
            self._last_started[index] = started
            if identifier is not None:
                self.binding_ids[index] = identifier
                state["same_subject"] = True
        self._pair_by_binding.update(new_bindings)
        self.count += 1
        self.previous = started
        self.previous_finish = finished
        self.max_query_ns = max(self.max_query_ns, finished - started)


class _ScheduledPairs:
    def __init__(self, due):
        self.due = due
        self.upcoming = 0
        self.recent = {}
        self.backlog = deque()

    def select(self, now, still_pending):
        while self.upcoming < len(self.due) and self.due[self.upcoming] <= now + LOOK_AHEAD_NS:
            self.recent[self.upcoming] = None
            self.upcoming += 1
        while self.recent:
            index = next(iter(self.recent))
            if self.due[index] >= now - RECENT_NS:
                break
            del self.recent[index]
            if still_pending(index):
                self.backlog.append(index)

        # Keep the 80/200 ms window observable while still sampling work
        # that has missed it. Old debt cannot displace newly offered pairs.
        old_count = min(len(self.backlog), BACKLOG_PER_POLL)
        indices = []
        for index in tuple(islice(self.recent, MAX_PAIRS - old_count)):
            if still_pending(index):
                indices.append(index)
            else:
                del self.recent[index]
        for _ in range(old_count):
            index = self.backlog.popleft()
            if still_pending(index):
                indices.append(index)
                self.backlog.append(index)
        return indices


def _no_effect_expected(row):
    return "start" not in row or row.get("rejected") or (row.get("settled") and "receipt" not in row)


class Monitor:
    """One persistent psql connection in autocommit mode, with a new snapshot on each poll."""

    def __init__(self, site, entries, *, long_series=False):
        self.observations = Observations(len(entries))
        self.long_series = long_series
        if long_series:
            if not entries:
                raise ObservationError("Invalid probe size")
            self._values = _validated_values(entries)
            self._template = _query_template()
            # Validate all columns via _validated_values before interpolating any ID.
            self._principals = [f"'{entry['account_id']}','{entry['owner_id']}'" for entry in entries]
            self._lookups = SimpleQueue()
            self._target_sql = Path(__file__).with_name("pg-binding-p12-target.sql").read_text(encoding="utf-8")
            if self._target_sql.count("/* P12_LOOKUPS */") != 1:
                raise ObservationError("Missing operation lookup placeholder")
            self._schedule = None
            self._baseline_end = None
            self._declined = SimpleQueue()
            self._final_verified = False
        else:
            self.prepared = prepare_sql(entries)
        self.stop = threading.Event()
        self.observation_error = None
        self._last_observation_error = None
        self.stop_error = None
        self._error_lock = threading.Lock()
        self.command = list(site.database_command())
        options = [i for i, arg in enumerate(self.command) if arg.startswith("PGOPTIONS=")]
        if len(options) != 1:
            raise ObservationError("Missing database options")
        self.command[options[0]] = "PGOPTIONS=-c default_transaction_read_only=on -c statement_timeout=3000"

    @property
    def error(self):
        """Preserve the original overall verdict and its diagnostic precedence."""
        return self.stop_error or self._last_observation_error

    def _interrupt(self, reason):
        # The polling thread and the drain caller can fail concurrently.
        with self._error_lock:
            if self.observation_error is None:
                self.observation_error = reason
            self._last_observation_error = reason

    def __enter__(self):
        self.process = subprocess.Popen(self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, bufsize=0)
        try:
            if self._ask("SHOW transaction_read_only;") != b"on":
                raise ObservationError("Expected a read-only observation connection")
            if self.long_series:
                self._sweep(range(len(self._values)))
                self._baseline_end = self.observations.previous_finish
            else:
                self._sample(self.prepared)
            self.thread = threading.Thread(target=self._poll, name="binding-observer")
            self.thread.start()
            return self
        except (OSError, ValueError, RecursionError):
            self._close()
            raise ObservationError("Database baseline observation failed") from None
        except BaseException:
            self._close()
            raise

    def begin_window(self, window_start_ns, offsets_ns):
        """Supply planned send times in fixture order before releasing HTTP workers."""
        if not self.long_series or self._baseline_end is None or self._schedule is not None:
            raise ObservationError("Invalid database observation window")
        offsets = tuple(offsets_ns)
        if (self.stop.is_set() or type(window_start_ns) is not int or window_start_ns < self._baseline_end
                or len(offsets) != len(self._values) or any(type(offset) is not int for offset in offsets)
                or offsets[0] != 0 or any(a >= b for a, b in zip(offsets, offsets[1:]))):
            raise ObservationError("Invalid database observation schedule")
        self._schedule = _ScheduledPairs(tuple(window_start_ns + offset for offset in offsets))

    def settle(self, index, row):
        """Allow known no-effect outcomes to leave the live polling set."""
        if not self.long_series or type(index) is not int or not 0 <= index < len(self._values):
            raise ObservationError("Invalid database observation ordinal")
        if _no_effect_expected(row):
            self._declined.put(index)

    def _ask(self, statement, deadline=None):
        data = memoryview((statement + "\n").encode("ascii"))
        if len(data) > MAX_MESSAGE_BYTES:
            raise ObservationError("Oversized database request")
        request_deadline = time.monotonic() + 6
        deadline = request_deadline if deadline is None else min(deadline, request_deadline)
        os.set_blocking(self.process.stdin.fileno(), False)
        while data:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([], [self.process.stdin], [], remaining)[1]:
                raise ObservationError("Database request deadline expired")
            n = self.process.stdin.write(data[:4096])
            if not n:
                raise ObservationError("Monitor input closed")
            data = data[n:]
        response = bytearray()
        while len(response) <= MAX_MESSAGE_BYTES:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([self.process.stdout], [], [], remaining)[0]:
                raise ObservationError("Database sampling deadline expired")
            chunk = os.read(self.process.stdout.fileno(), MAX_MESSAGE_BYTES + 1 - len(response))
            if not chunk:
                raise ObservationError("Monitor output closed")
            response.extend(chunk)
            if len(response) > MAX_MESSAGE_BYTES:
                break
            if response.endswith(b"\n"):
                return bytes(response[:-1])
        raise ObservationError("Oversized observation")

    def _sample(self, prefix=""):
        started = time.monotonic_ns()
        line = self._ask(prefix + "\nEXECUTE probe;")
        finished = time.monotonic_ns()
        self.observations.observe(json.loads(line), started, finished)

    def _sample_pairs(self, indices, deadline=None):
        if not 1 <= len(indices) <= MAX_PAIRS:
            raise ObservationError("Invalid probe size")
        query = _query(self._template, (self._values[index] for index in indices))
        started = time.monotonic_ns()
        line = self._ask(query, deadline)
        finished = time.monotonic_ns()
        self.observations.observe(json.loads(line), started, finished, indices)

    def _sweep(self, indices, deadline=None):
        for first in range(0, len(indices), MAX_PAIRS):
            self._sample_pairs(indices[first:first + MAX_PAIRS], deadline)

    def binding_for(self, operation_id, position, deadline_ns):
        """Read the proposed target by exact public operation, never by description.

        Only the poll thread uses the psql pipes. A proposed ID starts an owner
        GET, not an observation of COMMIT. The effect, author, grantee, role and
        exact project are checked independently on the visibility and debt paths.
        """
        if (not self.long_series or self._schedule is None
                or type(position) is not int or not 0 <= position < len(self._values)
                or type(operation_id) is not str or not re.fullmatch(r"iop[a-z0-9]{17}", operation_id)
                or type(deadline_ns) is not int):
            raise ObservationError("Invalid operation lookup")
        if self.stop.is_set() or time.monotonic_ns() >= deadline_ns:
            return None
        ready = threading.Event()
        answer = []
        self._lookups.put((operation_id, position, answer, ready))
        while not self.stop.is_set():
            remaining = (deadline_ns - time.monotonic_ns()) / 1e9
            if remaining <= 0:
                break
            if ready.wait(min(.05, remaining)):
                return answer[0] if time.monotonic_ns() < deadline_ns else None
        return None

    def _resolve_targets(self):
        pending = []
        while len(pending) < MAX_PAIRS and not self._lookups.empty():
            pending.append(self._lookups.get_nowait())
        if not pending:
            return
        values = ",".join(
            f"({ordinal},'{operation}',{self._principals[index]})"
            for ordinal, (operation, index, _, _) in enumerate(pending))
        observed = json.loads(self._ask(self._target_sql.replace("/* P12_LOOKUPS */", values)))
        if type(observed) is not list or len(observed) != len(pending):
            raise ObservationError("Incomplete operation lookup")
        for ordinal, row in enumerate(observed):
            if (type(row) is not list or len(row) != 2 or type(row[0]) is not int or row[0] != ordinal
                    or type(row[1]) is not str or not re.fullmatch(r"acb[a-z0-9]{17}", row[1])):
                raise ObservationError("Unresolved operation target")
        for row, (_, _, answer, ready) in zip(observed, pending, strict=True):
            answer.append(row[1])
            ready.set()

    def _poll_window(self):
        declined = set()

        def still_pending(index):
            return index not in declined and not self.observations.complete(index)

        while not self.stop.is_set():
            if self._schedule is not None:
                self._resolve_targets()
                while not self._declined.empty():
                    declined.add(self._declined.get_nowait())
                indices = self._schedule.select(time.monotonic_ns(), still_pending)
                if indices:
                    self._sample_pairs(indices)
            self.stop.wait(POLL_INTERVAL)

    def _poll(self):
        try:
            if self.long_series:
                self._poll_window()
                return
            while not self.stop.is_set():
                self._sample()
                # After the initial commit window retain the same observer for
                # slower ledger delivery, at a lower sampling frequency.
                committed = all("binding" in s for s in self.observations.states)
                self.stop.wait(.016 if committed else POLL_INTERVAL)
        except (ObservationError, OSError, ValueError, RecursionError):
            self._interrupt("database_observation_failed")
            self.stop.set()

    def _drain_window(self, rows, timeout):
        deadline = time.monotonic() + timeout
        self.stop.set()
        self.thread.join(timeout=min(7, max(0, deadline - time.monotonic())))
        if self.error:
            return
        if self.thread.is_alive():
            self._interrupt("database_drain_timeout")
            return
        try:
            if self._schedule is None or len(rows) != len(self._values):
                raise ObservationError("Incomplete database observation window")
            indices = range(len(self._values))
            # After all HTTP replies every pair must be read again, even if
            # its success or rejection already removed it from live polling.
            self._sweep(indices, deadline)
            pending = deque(index for index, row in enumerate(rows)
                            if not _no_effect_expected(row) and not self.observations.complete(index))
            needs_final_sweep = bool(pending)
            while pending and time.monotonic() < deadline:
                batch = [pending.popleft() for _ in range(min(len(pending), MAX_PAIRS))]
                self._sample_pairs(batch, deadline)
                pending.extend(index for index in batch if not self.observations.complete(index))
                if pending:
                    time.sleep(min(.01, max(0, deadline - time.monotonic())))
            if pending or time.monotonic() >= deadline:
                self._interrupt("database_drain_timeout")
                return
            if needs_final_sweep:
                self._sweep(indices, deadline)
            if time.monotonic() >= deadline:
                self._interrupt("database_drain_timeout")
                return
            for index, row in enumerate(rows):
                binding = self.observations.states[index].get("binding")
                if binding and (_no_effect_expected(row) or binding[1] < row["start"]):
                    raise ObservationError("Binding effect contradicts its HTTP outcome")
            self._final_verified = True
        except (ObservationError, OSError, ValueError, RecursionError):
            self._interrupt("database_drain_timeout" if time.monotonic() >= deadline
                            else "database_observation_failed")

    def drain(self, rows, timeout):
        if self.long_series:
            self._drain_window(rows, timeout)
            return
        # A known synchronous refusal and a terminal error have no expected
        # contribution. Keep their empty evidence and all failure counters.
        deadline = time.monotonic() + timeout
        # Observe at least one fresh snapshot after every HTTP terminal reply.
        # Previously a late effect for a synchronous refusal could go unseen.
        after_replies = time.monotonic_ns()
        while not self.stop.is_set():
            if self.observations.previous >= after_replies and all(row.get("rejected") or (row.get("settled") and "receipt" not in row)
                   or ("ledger" in state and "object" in state)
                   for row, state in zip(rows, self.observations.states, strict=True)):
                return
            if time.monotonic() >= deadline:
                self._interrupt("database_drain_timeout")
                return
            self.stop.wait(.01)

    def _close(self):
        self.process.stdin.close()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.terminate()
            try:
                self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=3)
        finally:
            self.process.stdout.close()

    def __exit__(self, kind, _value, _traceback):
        self.stop.set()
        try:
            self.thread.join(timeout=7)
        finally:
            self._close()
        if self.thread.is_alive() or self.process.returncode:
            self.stop_error = "database_observer_stopped"
        elif self.long_series and not self._final_verified and self.error is None:
            self._interrupt("database_observation_failed")
