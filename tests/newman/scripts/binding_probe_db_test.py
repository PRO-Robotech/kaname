#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Exercise the synthetic, read-only binding monitor without a cluster."""

from contextlib import contextmanager
import importlib.util
import json
from pathlib import Path
import re
import time
import unittest
from unittest import mock

DB = Path(__file__).resolve().parents[3] / "operator/test/kind/binding_probe_db.py"
SPEC = importlib.util.spec_from_file_location("probe_db", DB)
db = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(db)
ABSENT = [0, None, False, None, False, False]
BINDING = "acb" + "1" * 17
PRESENT = [0, BINDING, True, True, False, False]


def fixture(i=0):
    return {
        "project_id": f"prj{i:017}", "account_id": "acc" + "0" * 17, "role_id": "rol" + "1" * 17,
        "reader_id": "usr" + "8" * 17, "owner_id": "usr" + "7" * 17, "body": {}, "owner_token": "never-copy",
    }


class Site:
    def database_command(self):
        return ["env", "PGOPTIONS=-c statement_timeout=15000", "psql"]


@contextmanager
def synthetic_monitor(entries, response):
    monitor = db.Monitor(Site(), entries, long_series=True)
    process = mock.Mock(returncode=0)

    def ask(statement, deadline=None):
        if statement == "SHOW transaction_read_only;":
            return b"on"
        assert len((statement + "\n").encode("ascii")) <= db.MAX_MESSAGE_BYTES
        projects = [int(match) for match in re.findall(r"'prj([0-9]{17})'", statement)]
        assert 1 <= len(projects) <= db.MAX_PAIRS
        return json.dumps(response(projects)).encode("ascii")

    with (mock.patch.object(db.subprocess, "Popen", return_value=process) as popen,
          mock.patch.object(monitor, "_ask", side_effect=ask)):
        yield monitor
        popen.assert_called_once()


def binding_row(ordinal, project, *, complete=True):
    return [ordinal, f"acb{project:017}", True, True, complete, complete]


class DatabaseTest(unittest.TestCase):
    def test_admission_is_bound_to_operation_author_and_account_without_publishing_ids(self):
        monitor = db.Monitor(Site(), [fixture()], long_series=True)
        monitor._baseline_end = 1
        monitor.begin_window(2, [0])
        operation = "iop" + "a" * 17
        target = "acb" + "c" * 17

        def answer(statement, deadline=None):
            if "kaname.operation_admissions" in statement:
                self.assertIn(f"(0,'{operation}','{fixture()['account_id']}','{fixture()['owner_id']}')", statement)
                self.assertNotIn("never-copy", statement)
                return json.dumps([[0, target]]).encode()
            return json.dumps([ABSENT]).encode()

        with mock.patch.object(monitor, "_ask", side_effect=answer):
            observer = db.threading.Thread(target=monitor._poll)
            observer.start()
            try:
                deadline = time.monotonic_ns() + 2_000_000_000
                self.assertEqual(monitor.binding_for(operation, 0, deadline), target)
                self.assertIsNone(monitor.binding_for(operation, 0, 1))
                for wrong, position in ((operation + " ", 0), ("acb" + "0" * 17, 0), (operation, -1),
                                        (operation, 1), (operation, False)):
                    with self.assertRaises(db.ObservationError):
                        monitor.binding_for(wrong, position, deadline)
            finally:
                monitor.stop.set()
                observer.join(timeout=3)
            self.assertFalse(observer.is_alive())
            self.assertIsNone(monitor.error)
            self.assertEqual(monitor.observations.binding_ids, [None])
            self.assertEqual(monitor.observations.states, [{}])

    def test_lookup_rejects_partial_reordered_missing_and_oversized_answers(self):
        for bad in (None, [], [[1, BINDING]], [[0, "bad"]], [[0, None]], [[0, BINDING], [1, BINDING]]):
            monitor = db.Monitor(Site(), [fixture()], long_series=True)
            done = db.threading.Event()
            monitor._lookups.put(("iop" + "1" * 17, 0, [], done))
            with (mock.patch.object(monitor, "_ask", return_value=json.dumps(bad).encode()),
                  self.assertRaises(db.ObservationError)):
                monitor._resolve_targets()
            self.assertFalse(done.is_set())
        batch = db.Monitor(Site(), [fixture(i) for i in range(db.MAX_PAIRS)], long_series=True)
        answers = [[] for _ in range(db.MAX_PAIRS)]
        rows = [[i, f"acb{i:017}"] for i in range(db.MAX_PAIRS)]
        for i, result in enumerate(answers):
            batch._lookups.put((f"iop{i:017}", i, result, db.threading.Event()))
        with mock.patch.object(batch, "_ask", return_value=json.dumps(rows).encode()) as query:
            batch._resolve_targets()
            self.assertLessEqual(len((query.call_args.args[0] + "\n").encode("ascii")), db.MAX_MESSAGE_BYTES)
        self.assertEqual(answers, [[row[1]] for row in rows])

    def test_only_closed_ids_reach_the_prepared_query(self):
        sql = db.prepare_sql([fixture(), fixture(1)])
        self.assertEqual(sql.count("PREPARE probe AS"), 1)
        self.assertEqual(sql.count(";"), 1)
        self.assertNotIn("never-copy", sql)
        self.assertNotIn("/* PROBE_PAIRS */", sql)
        self.assertIn("b.xmin = s.xmin", sql)
        self.assertIn("t.binding_id = b.id", sql)
        self.assertIn("obj.member_object_id = b.id", sql)
        for bad in ([], [fixture(), fixture()], [dict(fixture(), owner_id=fixture()["reader_id"])],
                    [dict(fixture(), role_id=" " * 20)], [dict(fixture(), reader_id=23)],
                    [dict(fixture(), account_id="acc" + "A" * 17)], [fixture(i) for i in range(257)]):
            with self.subTest(size=len(bad)), self.assertRaises(db.ObservationError):
                db.prepare_sql(bad)

    def test_visibility_uses_previous_start_not_end(self):
        obs = db.Observations(1)
        for row, start, end in (
                (ABSENT, 5, 8), (ABSENT, 10, 19), (PRESENT, 20, 26),
                (PRESENT[:4] + [False, True], 27, 30), (PRESENT[:4] + [True, True], 41, 52),
                (PRESENT[:4] + [True, True], 65, 66)):
            obs.observe([row], start, end)
        self.assertEqual(obs.states, [dict(binding=(10, 26), subject=(10, 26), same_subject=True,
                                           object=(20, 30), ledger=(27, 52))])
        self.assertEqual(obs.binding_ids, [BINDING])
        self.assertNotIn(BINDING, repr(obs.states))
        self.assertEqual((obs.count, obs.max_query_ns), (6, 11))

    def test_never_combine_incomplete_or_contradictory_evidence(self):
        for rows in ([], [ABSENT, ABSENT], [[1, *ABSENT[1:]]], [[False, *ABSENT[1:]]],
                     [[0, "invalid", True, True, False, False]], [[0, BINDING, False, True, False, False]],
                     [[0, BINDING, True, False, False, False]], [[0, None, False, None, False, True]],
                     [[0, None, False, None, True, False]], [[0, None, False, False, False, False]],
                     [[0, None, False, None, 0, False]]):
            obs = db.Observations(1)
            obs.observe([ABSENT], 5, 9)
            with self.subTest(shape=len(rows)), self.assertRaises(db.ObservationError):
                obs.observe(rows, 13, 19)
        obs = db.Observations(2)
        obs.observe([ABSENT, [1, *ABSENT[1:]]], 4, 5)
        with self.assertRaises(db.ObservationError):
            obs.observe([PRESENT, [1, *PRESENT[1:]]], 7, 8)

    def test_replacement_and_stale_evidence_are_not_progress(self):
        with self.assertRaises(db.ObservationError):
            db.Observations(1).observe([PRESENT], 3, 5)
        for row, lo, hi in ((ABSENT, 15, 20), (PRESENT, 8, 12), (PRESENT, 22, 21),
                            ([0, "acb" + "2" * 17, *PRESENT[2:]], 12, 13)):
            obs = db.Observations(1)
            obs.observe([ABSENT], 1, 2)
            obs.observe([PRESENT], 3, 10)
            with self.assertRaises(db.ObservationError):
                obs.observe([row], lo, hi)

    def test_monitor_requires_read_only_connection(self):
        monitor = db.Monitor(Site(), [fixture()])
        self.assertIn("default_transaction_read_only=on", monitor.command[1])
        with self.assertRaisesRegex(db.ObservationError, "Oversized database request"):
            monitor._ask(" " * db.MAX_MESSAGE_BYTES)
        rows = [fixture(i) for i in range(db.MAX_PAIRS)]
        statement = db.prepare_sql(rows) + "\nEXECUTE probe;\n"
        self.assertLessEqual(len(statement.encode("ascii")), db.MAX_MESSAGE_BYTES)

    def test_poll_and_drain_interruption_order_keeps_first_code_and_legacy_reason(self):
        poll_error = "database_observation_failed"
        timeout = "database_drain_timeout"
        stop_error = "database_observer_stopped"
        for first, last in ((poll_error, timeout), (timeout, poll_error)):
            for returncode in (0, 1):
                with self.subTest(first=first, returncode=returncode):
                    monitor = db.Monitor(Site(), [fixture()])
                    monitor.observations.observe([ABSENT], 0, 1)
                    monitor.thread = mock.Mock()
                    monitor.thread.is_alive.return_value = False
                    monitor.process = mock.Mock(returncode=returncode)
                    times = iter((1, 2))

                    def monotonic():
                        now = next(times)
                        # Drain has already entered its loop when polling fails.
                        if now == 2 and first == poll_error:
                            monitor._poll()
                        return now

                    with (mock.patch.object(db.time, "monotonic", side_effect=monotonic),
                          mock.patch.object(db.time, "monotonic_ns", return_value=1_000_000_000),
                          mock.patch.object(monitor, "_ask", side_effect=OSError("private database response"))):
                        monitor.drain([{"receipt": 2}], timeout=1)
                        if first == timeout:
                            monitor._poll()
                    monitor.__exit__(None, None, None)
                    self.assertEqual(monitor.observation_error, first)
                    self.assertEqual(monitor.stop_error, stop_error if returncode else None)
                    self.assertEqual(monitor.error, stop_error if returncode else last)
                    self.assertEqual(monitor.observations.count, 1)
                    monitor.process.wait.assert_called_once_with(timeout=5)

    def test_thread_start_failure_closes_the_process(self):
        monitor = db.Monitor(Site(), [fixture()])
        process = mock.Mock(returncode=0)
        thread = mock.Mock()
        thread.start.side_effect = RuntimeError("synthetic thread start failure")
        with (mock.patch.object(db.subprocess, "Popen", return_value=process),
              mock.patch.object(db.threading, "Thread", return_value=thread),
              mock.patch.object(monitor, "_ask", side_effect=[b"on", json.dumps([ABSENT]).encode()])):
            with self.assertRaises(RuntimeError):
                with monitor:
                    self.fail("the measurement started without an observer")
        process.stdin.close.assert_called_once()
        process.wait.assert_called_once_with(timeout=5)
        process.stdout.close.assert_called_once()

    def test_each_pair_uses_its_own_last_negative_start(self):
        obs = db.Observations(3)
        obs.observe([ABSENT, [1, *ABSENT[1:]], [2, *ABSENT[1:]]], 1, 4)
        obs.observe([ABSENT], 10, 20, [2])
        obs.observe([ABSENT], 23, 25, [0])
        obs.observe([binding_row(0, 2, complete=False)], 29, 35, [2])
        obs.observe([binding_row(0, 0), [1, *ABSENT[1:]]], 39, 44, [0, 1])
        obs.observe([binding_row(0, 2)], 46, 54, [2])
        self.assertEqual(obs.states[2], dict(binding=(10, 35), subject=(10, 35), same_subject=True,
                                             ledger=(29, 54), object=(29, 54)))
        self.assertEqual(obs.states[0]["binding"], (23, 44))
        self.assertEqual(obs.states[1], {})
        self.assertNotIn(binding_row(0, 2)[1], repr(obs.states))

    def test_binding_and_fixture_duplicates_fail_across_groups(self):
        entries = [fixture(i) for i in range(db.MAX_PAIRS)] + [fixture(0)]
        with self.assertRaisesRegex(db.ObservationError, "Invalid fixture pair"):
            db.Monitor(Site(), entries, long_series=True)
        obs = db.Observations(2)
        obs.observe([ABSENT], 1, 2, [0])
        obs.observe([ABSENT], 3, 4, [1])
        obs.observe([PRESENT], 5, 6, [0])
        with self.assertRaisesRegex(db.ObservationError, "One binding matched multiple requests"):
            obs.observe([PRESENT], 7, 8, [1])
        self.assertEqual(obs.states[1], {})

    def test_9600_pair_schedule_keeps_recent_work_and_rotates_debt(self):
        count = 9600
        spacing = 31_250_000
        start = 100_000_000
        due = tuple(start + i * spacing for i in range(count))
        plan = db._ScheduledPairs(due)
        completed = set()
        seen = set()
        debt = frozenset(range(20))

        def pending(index):
            return index not in completed

        self.assertEqual(plan.select(start - db.LOOK_AHEAD_NS - 1, pending), [])
        peak = 0
        for now in range(start - db.LOOK_AHEAD_NS, due[-1] + 100_000_000, 5_000_000):
            indices = plan.select(now, pending)
            peak = max(peak, len(indices))
            for index in indices:
                self.assertLessEqual(due[index], now + db.LOOK_AHEAD_NS)
                seen.add(index)
                if index not in debt and now >= due[index] + 60_000_000:
                    self.assertLess(now, due[index] + 70_000_000)
                    completed.add(index)
        self.assertEqual(len(seen), count)
        self.assertEqual(len(completed), count - len(debt))
        self.assertLessEqual(peak, db.BACKLOG_PER_POLL + 12)
        a = plan.select(due[-1] + db.RECENT_NS, pending)
        b = plan.select(due[-1] + db.RECENT_NS + 5_000_000, pending)
        self.assertEqual(set(a + b), debt)

    def test_9600_pair_baseline_and_final_sweep_cover_every_pair(self):
        count = 9600
        calls = []

        def absent(projects):
            calls.append(projects)
            return [[ordinal, *ABSENT[1:]] for ordinal in range(len(projects))]

        with synthetic_monitor([fixture(i) for i in range(count)], absent) as monitor:
            with monitor:
                preflight = [index for batch in calls for index in batch]
                self.assertEqual(preflight, list(range(count)))
                start = time.monotonic_ns() + 5_000_000_000
                monitor.begin_window(start, [31_250_000 * i for i in range(count)])
                baseline_queries = len(calls)
                monitor.drain([{}] * count, timeout=3)
                final = [index for batch in calls[baseline_queries:] for index in batch]
                self.assertEqual(final, preflight)
            self.assertIsNone(monitor.error)
            self.assertEqual(monitor.observations.count, len(calls))
            self.assertEqual(monitor.observations.binding_ids, [None] * count)

    def test_preflight_rejects_a_binding_in_the_last_group(self):
        last = db.MAX_PAIRS
        calls = []

        def existing(projects):
            calls.append(projects)
            return [binding_row(ordinal, project) if project == last else [ordinal, *ABSENT[1:]]
                    for ordinal, project in enumerate(projects)]

        with synthetic_monitor([fixture(i) for i in range(last + 1)], existing) as monitor:
            with self.assertRaisesRegex(db.ObservationError, "already existed"):
                with monitor:
                    self.fail("an invalid baseline allowed a measurement to start")
        self.assertEqual(calls[-1], [last])

    def test_final_sweep_catches_a_rejected_grant_with_a_late_effect(self):
        last = db.MAX_PAIRS
        calls = []

        def late_effect(projects):
            calls.append(projects)
            return [binding_row(ordinal, project) if project == last and len(calls) == 4
                    else [ordinal, *ABSENT[1:]] for ordinal, project in enumerate(projects)]

        with synthetic_monitor([fixture(i) for i in range(last + 1)], late_effect) as monitor:
            with monitor:
                started = time.monotonic_ns()
                monitor.begin_window(started + 5_000_000_000, [31_250_000 * i for i in range(last + 1)])
                refused = {"start": started, "rejected": True}
                monitor.settle(last, refused)
                monitor.drain([{}] * last + [refused], timeout=2)
            self.assertEqual(monitor.error, "database_observation_failed")
            self.assertEqual(monitor.observations.binding_ids[last], binding_row(0, last)[1])
        self.assertEqual(calls[-1], [last])

    def test_final_sweep_after_late_completion_detects_disappearance(self):
        calls = []

        def delivery(projects):
            calls.append(projects)
            if len(calls) == 2:
                return [binding_row(0, 0), [1, *ABSENT[1:]]]
            if len(calls) == 3:
                return [binding_row(0, 1)]
            return [[0, *ABSENT[1:]], binding_row(1, 1) if len(calls) == 4 else [1, *ABSENT[1:]]]

        with synthetic_monitor([fixture(0), fixture(1)], delivery) as monitor:
            with monitor:
                start = time.monotonic_ns()
                monitor.begin_window(start + 5_000_000_000, [0, 31_250_000])
                monitor.drain([{"start": start, "receipt": start}] * 2, timeout=2)
            self.assertEqual(monitor.error, "database_observation_failed")
        self.assertEqual(calls, [[0, 1], [0, 1], [1], [0, 1]])


if __name__ == "__main__":
    unittest.main()
