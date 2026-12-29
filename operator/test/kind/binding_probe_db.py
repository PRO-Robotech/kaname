# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Read a direct project grant and both asynchronous contributions on local Kind."""

import json
import os
from pathlib import Path
import re
import select
import subprocess
import threading
import time


class ObservationError(Exception):
    """A fixed diagnostic without SQL, fixture IDs or server responses."""


def prepare_sql(entries):
    """Each identifier is a closed Kaname ID, never a user-supplied SQL expression."""
    if not 1 <= len(entries) <= 256:
        raise ObservationError("Invalid probe size")
    values = []
    seen = set()
    for ordinal, row in enumerate(entries):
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
        values.append("(" + str(ordinal) + "," + ",".join(ids) + ")")
    sql = Path(__file__).with_name("pg-binding-probe.sql").read_text(encoding="utf-8")
    if sql.count("/* PROBE_PAIRS */") != 1:
        raise ObservationError("Missing pair placeholder")
    return "PREPARE probe AS\n" + sql.replace("/* PROBE_PAIRS */", ",".join(values))


class Observations:
    """Keep the last absent and first present snapshot boundaries per request."""

    def __init__(self, count):
        self.states = [{} for _ in range(count)]
        self.binding_ids = [None] * count
        self.previous = None
        self.previous_finish = None
        self.count = 0
        self.max_query_ns = 0

    def observe(self, rows, started, finished):
        if (type(rows) is not list or len(rows) != len(self.states) or started > finished
                or (self.previous_finish is not None and self.previous_finish > started)):
            raise ObservationError("Incomplete or unordered database observation")
        for i, row in enumerate(rows):
            if (type(row) is not list or len(row) != 6 or type(row[0]) is not int or row[0] != i
                    or any(type(row[k]) is not bool for k in (2, 4, 5))):
                raise ObservationError("Invalid or duplicate database row")
            _, identifier, subject, same, ledger, obj = row
            binding = identifier is not None
            if binding and (type(identifier) is not str or not re.fullmatch(r"acb[a-z0-9]{17}", identifier)
                            or self.binding_ids[i] not in (None, identifier)):
                raise ObservationError("Malformed or replaced binding")
            if binding:
                self.binding_ids[i] = identifier
            if binding != subject or (same is not True if binding else same is not None):
                raise ObservationError("The binding and its subject were not committed together")
            if not binding and (ledger or obj):
                raise ObservationError("Contribution without a binding")
            state = self.states[i]
            for key, present in (("binding", binding), ("subject", subject), ("ledger", ledger), ("object", obj)):
                if present:
                    if self.previous is None:
                        raise ObservationError("The probe binding already existed")
                    state.setdefault(key, (self.previous, finished))
                elif key in state:
                    raise ObservationError("The measured grant disappeared before cleanup")
            if binding:
                state["same_subject"] = True
        present_ids = [value for value in self.binding_ids if value]
        if len(set(present_ids)) != len(present_ids):
            raise ObservationError("One binding matched multiple requests")
        self.count += 1
        self.previous = started
        self.previous_finish = finished
        self.max_query_ns = max(self.max_query_ns, finished - started)


class Monitor:
    """One persistent psql connection in autocommit mode, with a new snapshot on each poll."""

    def __init__(self, site, entries):
        self.observations = Observations(len(entries))
        self.prepared = prepare_sql(entries)
        self.stop = threading.Event()
        self.error = None
        self.command = list(site.database_command())
        options = [i for i, arg in enumerate(self.command) if arg.startswith("PGOPTIONS=")]
        if len(options) != 1:
            raise ObservationError("Missing database options")
        self.command[options[0]] = "PGOPTIONS=-c default_transaction_read_only=on -c statement_timeout=3000"

    def __enter__(self):
        self.process = subprocess.Popen(self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, bufsize=0)
        try:
            if self._ask("SHOW transaction_read_only;") != b"on":
                raise ObservationError("Expected a read-only observation connection")
            self._sample(self.prepared)
            self.thread = threading.Thread(target=self._poll, name="binding-observer")
            self.thread.start()
            return self
        except BaseException:
            self._close()
            raise

    def _ask(self, statement):
        data = memoryview((statement + "\n").encode("ascii"))
        deadline = time.monotonic() + 6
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
        while len(response) <= 32768:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([self.process.stdout], [], [], remaining)[0]:
                raise ObservationError("Database sampling deadline expired")
            chunk = os.read(self.process.stdout.fileno(), 32768)
            if not chunk:
                raise ObservationError("Monitor output closed")
            response.extend(chunk)
            if len(response) > 32768:
                break
            if response.endswith(b"\n"):
                return bytes(response[:-1])
        raise ObservationError("Oversized observation")

    def _sample(self, prefix=""):
        started = time.monotonic_ns()
        line = self._ask(prefix + "\nEXECUTE probe;")
        finished = time.monotonic_ns()
        self.observations.observe(json.loads(line), started, finished)

    def _poll(self):
        try:
            while not self.stop.is_set():
                self._sample()
                # After the initial commit window retain the same observer for
                # slower ledger delivery, at a lower sampling frequency.
                committed = all("binding" in s for s in self.observations.states)
                self.stop.wait(.016 if committed else .005)
        except (ObservationError, OSError, ValueError):
            self.error = "database_observation_failed"
            self.stop.set()

    def drain(self, rows, timeout):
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
                self.error = "database_drain_timeout"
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
            self.error = "database_observer_stopped"
