# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Synthetic tests for resource evidence collected around open-loop POST stages."""

from concurrent.futures import Future
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import threading
import unittest
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[3] / "operator" / "test" / "kind" / "binding_probe_resources.py"
SPEC = importlib.util.spec_from_file_location("binding_probe_resources", SCRIPT)
resources = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(resources)

trial = resources.trial
NS = resources.NS
BINDING = "acb" + "s" * 17


def sample(start_ms, end_ms, value):
    return resources.Observation(start_ms * 1_000_000, end_ms * 1_000_000, value)


def activity(pending):
    return {"connections": [{"pod": 1, "pool": "primary", "opened": 2, "active": 1, "lock": 1}],
            "queue": {"pending": pending, "ready": pending, "leased": 0,
                      "oldest_seconds": 0.1 if pending else None, "active_passes": 0}}


def postgres(at, total):
    return {
        "at": at, "epoch": ["synthetic-process", 1, None], "primary": True,
        "io_timing": False, "wal_timing": False, "application_connection_slots": 125,
        "db": dict.fromkeys(trial.DB_COUNTERS + trial.DB_TIMES, total),
        "wal": {"epoch": None, **dict.fromkeys(trial.WAL_COUNTERS + trial.WAL_TIMES, total)},
        "io": {name: {"epoch": {}, **dict.fromkeys(trial.IO_COUNTERS + trial.IO_BYTES + trial.IO_TIMES, total)}
               for name in trial.IO_SOURCES},
    }


def edge(start_ms, end_ms, total):
    cpu = ((123, "0-1"), {"usage_usec": total},
           {"cpu_quota_us": None, "cpu_period_us": 100_000, "effective_cpus": 2})
    counters = dict.fromkeys(trial.POOL_COUNTERS, total)
    gauges = dict(max_conns=3, total_conns=2, acquired_conns=1, idle_conns=1, constructing_conns=0)
    pools = {name: counters | gauges for name in trial.POOL_NAMES}
    return (
        {"node": sample(start_ms, end_ms, [cpu, cpu, cpu])},
        [sample(start_ms, end_ms, (123, pools))],
        None,
        sample(start_ms, end_ms, {"stats": postgres(1_000 + start_ms / 1_000, total), "activity": activity(0)}),
    )


class InlineExecutor:
    def submit(self, action, *args):
        result = Future()
        result.set_result(action(*args))
        return result


class ProbeResourcesTest(unittest.TestCase):
    def test_host_status_is_returned_once_and_missing_host_remains_unavailable(self):
        before = sample(1, 2, (2, 100, [0] * 8, {}))
        after = sample(8, 9, (2, 100, [1] * 8, {}))
        report = resources.endpoint_series(before, after, 3_000_000, 7_000_000, "stable", resources.trial.host_delta)
        self.assertEqual(report["status"], "observed")
        self.assertEqual(report["cpus"], 2)
        report = resources.endpoint_series(before, after, 3_000_000, 7_000_000, "stable",
                                           lambda *_: {"status": "unavailable"})
        self.assertEqual(report["status"], "unavailable")

    def setUp(self):
        self.probe = resources.ProbeResources(None, {"synthetic-api": "synthetic-api-uid"})
        self.probe.specs = [mock.sentinel.api, mock.sentinel.primary]
        self.probe.pod_specs = mock.Mock(return_value=self.probe.specs)
        self.probe.nodes = ["node"]
        self.probe.placements = [("node", 1), ("node", 2)]
        self.probe.stop = threading.Event()
        self.probe.executor = InlineExecutor()
        self.before = edge(5, 10, 15)
        self.after = edge(4_000, 4_100, 30)
        self.probe.edge_snapshot = mock.Mock(side_effect=[self.before, self.after])

    def measure(self, *, bindings=()):
        with mock.patch.object(resources.threading, "Thread") as thread:
            thread.return_value.is_alive.return_value = False
            self.probe.start()
            self.probe.samples = [
                sample(90, 110, activity(1)),
                sample(550, 551, activity(2)),
                sample(1_500, 1_501, activity(1)),
            ]
            with mock.patch.object(resources.time, "monotonic_ns", side_effect=[3 * NS, 5 * NS, 6 * NS]):
                return self.probe.finish(100_000_000, NS, binding_ids=bindings)

    def test_separates_sending_and_drain_and_preserves_source_boundaries(self):
        report = self.measure()
        self.assertEqual(report["status"], "observed")
        self.assertEqual(report["window"], {"sending_start_ns": 100_000_000, "sending_end_ns": NS,
                                            "drain_observed_ns": 3 * NS})
        self.assertEqual(report["cpu"]["kaname"][0]["cpu"]["before_ns"], [5_000_000, 10_000_000])
        self.assertEqual(report["cpu"]["postgres"]["cpu"]["after_ns"], [4 * NS, 4_100_000_000])
        self.assertAlmostEqual(report["cpu"]["postgres"]["cpu"]["cpu_seconds"], 0.000015)
        self.assertEqual(report["cpu"]["host"]["status"], "unavailable")
        self.assertEqual(report["postgres"]["database"]["xact_commit"], 15)
        self.assertIsNone(report["postgres"]["database"]["blk_read_time"])
        self.assertEqual(report["pools"][0]["pools"]["primary"]["delta"]["acquire_total"], 15)
        self.assertEqual(report["pools"][0]["wait_duration"], "unavailable")
        self.assertEqual(report["activity"]["sending_samples"], 1)
        self.assertEqual([s["phase"] for s in report["activity"]["samples"]],
                         ["before", "boundary", "sending", "draining", "after"])
        self.assertEqual(report["activity"]["samples"][2]["value"]["queue"]["pending"], 2)
        self.assertEqual(report["reconcile_attempts"]["attempts"], 0)

    def test_reports_available_series_when_a_counter_resets(self):
        after = deepcopy(self.after)
        after[-1].value["stats"]["epoch"] = ["restarted", 1, None]
        self.probe.edge_snapshot.side_effect = [self.before, after]
        report = self.measure()
        self.assertEqual(report["status"], "partial")
        self.assertEqual(report["postgres"]["reason"], "invalid_endpoints")
        self.assertEqual(report["cpu"]["postgres"]["cpu"]["status"], "observed")
        self.assertEqual(report["activity"]["status"], "observed")

    def test_changed_topology_invalidates_resource_values(self):
        self.probe.pod_specs.return_value = [mock.sentinel.api, mock.sentinel.replacement_primary]
        report = self.measure()
        self.assertEqual(report["topology"], "changed")
        self.assertEqual(report["status"], "unavailable")
        self.assertEqual(report["postgres"]["reason"], "unverified_topology")
        self.assertNotIn("database", report["postgres"])
        self.assertTrue(all(s["value"] is None for s in report["activity"]["samples"]))

    def test_interval_overlapping_sending_does_not_count_as_in_window(self):
        samples = [sample(49, 51, activity(8)), sample(99, 101, activity(9))]
        report = resources.activity_series(None, samples, None, 50_000_000, 100_000_000, NS, "stable")
        self.assertEqual(report["sending_samples"], 0)
        self.assertEqual(report["status"], "insufficient")

    def test_unbracketed_counters_have_no_delta(self):
        before = sample(5, 101, self.before[0]["node"].value[0])
        after = sample(4_000, 4_100, self.after[0]["node"].value[0])
        report = resources.endpoint_series(before, after, 100_000_000, 3 * NS, "stable", resources.cpu_delta)
        self.assertEqual(report["reason"], "window_not_bracketed")
        self.assertNotIn("cpu_seconds", report)

    def test_failed_psql_read_does_not_reuse_its_pending_response(self):
        self.probe.database_available = True
        self.probe.observer = mock.Mock()
        self.probe.observer.query.side_effect = resources.ProbeResourcesError("timeout")
        self.assertIsNone(self.probe.database_read("SELECT 1", deadline=None).value)
        self.assertIsNone(self.probe.database_read("SELECT 2", deadline=None))
        self.probe.observer.query.assert_called_once_with("SELECT 1", deadline=None)

    def test_pending_pool_read_cannot_share_its_connection_with_another_boundary(self):
        self.probe.pool_reads = [Future()]
        self.probe.executor = mock.Mock()
        self.assertIsNone(self.probe.pool_boundary(0, mock.sentinel.connection))
        self.probe.executor.submit.assert_not_called()

    def test_deadline_keeps_read_bounds_without_accepting_a_late_value(self):
        future = Future()
        future.set_result(sample(100, 220, 2))
        result = resources.read_scheduled(future, 0.2)
        self.assertEqual(resources.bounds(result), [100_000_000, 220_000_000])
        self.assertIsNone(result.value)

    def test_reconcile_attempts_use_verified_ids_and_report_missing_durations(self):
        phases = {name: {"samples": 0, "p50_ns": None, "p95_ns": None, "p99_ns": None, "max_ns": None}
                  for name in resources.ATTEMPT_PHASES}
        self.probe.database_read = mock.Mock(
            return_value=sample(7_000, 7_005, {"bindings": 0, "receipts": 0, "attempts": 0, "phases": phases}))
        report = self.measure(bindings=[BINDING])
        sql = self.probe.database_read.call_args.args[0]
        self.assertIn(BINDING, sql)
        self.assertIn("claimed_at-queued_at", sql)
        self.assertIn("finished_at-claimed_at", sql)
        self.assertIn("rr_capture_ns", sql)
        self.assertIn("rr_verify_ns", sql)
        self.assertNotIn(BINDING, json.dumps(report))
        result = report["reconcile_attempts"]
        self.assertEqual(result["status"], "insufficient")
        self.assertEqual(result["requested_bindings"], 1)
        self.assertEqual(result["read_ns"], [7 * NS, 7_005_000_000])
        self.assertEqual(result["bindings"], 0)
        self.assertEqual(result["phases"]["lock_hold"]["samples"], 0)
        self.assertIsNone(result["phases"]["lock_hold"]["p99_ns"])

    def test_reconcile_scope_rejects_invalid_and_duplicate_ids(self):
        for invalid in (["invalid"], [BINDING, BINDING]):
            with self.subTest(invalid=invalid), self.assertRaises(resources.ProbeResourcesError):
                resources.attempt_sql(invalid, 1000, 1001)


if __name__ == "__main__":
    unittest.main()
