#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Test the evidence collected around each measured Kind benchmark cohort."""

from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import unittest
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[3] / "operator" / "test" / "kind" / "binding-trial.py"
SPEC = importlib.util.spec_from_file_location("binding_trial", SCRIPT)
trial = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(trial)


def postgres(at, total):
    return {
        "at": at, "epoch": ["private-start", 921, None], "primary": True,
        "io_timing": False, "wal_timing": False, "application_connection_slots": 125,
        "db": {k: total for k in trial.DB_COUNTERS + trial.DB_TIMES},
        "wal": {"epoch": "private-wal-reset", **{k: total for k in trial.WAL_COUNTERS + trial.WAL_TIMES}},
        "io": {source: {"epoch": {source: "private-io-reset"},
                        **{k: total for k in trial.IO_COUNTERS + trial.IO_BYTES + trial.IO_TIMES}}
               for source in trial.IO_SOURCES},
    }


def metrics(count):
    fields = {
        "acquire_total": count, "empty_acquire_total": count // 2, "canceled_acquire_total": count // 3,
        "acquire_wait_seconds_total": count / 10, "max_conns": 4, "acquired_conns": 1,
        "idle_conns": 2, "constructing_conns": 1, "total_conns": 4,
    }
    return "process_start_time_seconds 1.23456e+05\n" + "\n".join(
        f'kaname_db_pool_{key}{{pool="{role}"}} {val}'
        for role in ("primary", "role-writer") for key, val in fields.items()
    )


def cgroup(ident, usage, periods, throttled, throttled_usec):
    return trial.parse_cgroup(
        f"{ident}|usage_usec {usage} nr_periods {periods} nr_throttled {throttled} "
        f"throttled_usec {throttled_usec} system_usec 2 user_usec 12|100000 100000|1,3-5"
    )


class BindingTrialTest(unittest.TestCase):
    def setUp(self):
        self.before = (1.0, 0.1, postgres(1000, 20))
        self.after = (3.0, 0.2, postgres(1002, 26))
        self.begin, self.end = 1000.1, 1001.8
        self.sample = {"at": 1000.8, "groups": [
            [0, "other", None, 1, 0, 0], [1, "primary", "entry_shared", 1, 1, 0],
            [1, "role_writer", "io", 2, 2, 0], [2, "primary", "transactionid", 1, 1, 0],
        ], "links": [
            [1, "primary", "entry_shared", "other_pod", 1], [2, "primary", "transactionid", "unresolved", 1],
        ]}
        self.cpu_a = (1.0, 0.1, cgroup("98234561", 50, 2, 1, 10))
        self.cpu_b = (3.0, 0.15, cgroup("98234561", 250, 10, 2, 40))
        self.pool_a = (1.0, 0.1, trial.parse_pool_metrics(metrics(5)))
        self.pool_b = (3.0, 0.2, trial.parse_pool_metrics(metrics(8)))

    def evidence(self):
        cpu = trial.cgroup_delta(self.cpu_a, self.cpu_b, (1.1, 2.9))
        return {
            "schema": 1,
            "cpu": {"kaname": [{"node": 1, "cpu": deepcopy(cpu)} for _ in range(3)],
                    "postgres": {"node": 1, "cpu": deepcopy(cpu)}, "nodes": [cpu], "host": {"status": "unavailable"}},
            "postgres": trial.pg_delta(self.before, self.after, self.begin, self.end),
            "waits": trial.wait_summary([(1.0, 0.02, self.sample)], self.begin, self.end, 3),
            "pools": [trial.pool_delta(self.pool_a, self.pool_b, (1.1, 2.9)) for _ in range(3)],
        }

    def test_unqueued_observation_is_stopped_before_taking_a_fresh_boundary(self):
        diagnostics = trial.TrialDiagnostics("synthetic-installation", {})
        diagnostics.snapshot = mock.Mock(side_effect=[mock.sentinel.first_boundary, mock.sentinel.fresh_boundary])
        diagnostics.stop = mock.Mock()
        diagnostics.observer = mock.Mock()
        diagnostics.observer.query.side_effect = [mock.sentinel.first_sample, mock.sentinel.fresh_sample]
        diagnostics.sql = "SELECT synthetic_sample"
        with (mock.patch.object(trial.threading, "Thread") as thread,
              mock.patch.object(trial.time, "monotonic", return_value=100) as clock):
            old_thread, new_thread = mock.Mock(), mock.Mock()
            old_thread.is_alive.return_value = False
            thread.side_effect = [old_thread, new_thread]
            diagnostics.start(deadline=190)
            self.assertIs(diagnostics.before, mock.sentinel.first_boundary)
            self.assertEqual(diagnostics.runner_released, 100)
            diagnostics.discard_unenqueued()
            old_thread.join.assert_called_once_with(timeout=7)
            diagnostics.stop.set.assert_called_once_with()
            self.assertIsNone(diagnostics.before)
            self.assertIsNone(diagnostics.thread)
            self.assertEqual(diagnostics.samples, [])
            clock.return_value = 118
            diagnostics.start(deadline=190)
        self.assertIs(diagnostics.before, mock.sentinel.fresh_boundary)
        self.assertIs(diagnostics.thread, new_thread)
        self.assertEqual(diagnostics.samples, [(118, 0, mock.sentinel.fresh_sample)])
        self.assertEqual(diagnostics.runner_released, 118)
        self.assertEqual(diagnostics.snapshot.call_args_list, [mock.call(deadline=190)] * 2)
        self.assertEqual(diagnostics.observer.query.call_args_list,
                         [mock.call(diagnostics.sql, deadline=190)] * 2)

    def test_an_expired_resource_boundary_cannot_start_sampling(self):
        diagnostics = trial.TrialDiagnostics("synthetic-installation", {})
        diagnostics.snapshot = mock.Mock(return_value=mock.sentinel.boundary)
        diagnostics.stop = mock.Mock()
        diagnostics.observer = mock.Mock()
        diagnostics.sql = "SELECT synthetic_sample"
        with (mock.patch.object(trial.threading, "Thread") as thread,
              mock.patch.object(trial.time, "monotonic", return_value=189) as clock):
            def late_response(*_, **__):
                clock.return_value = 190
                return mock.sentinel.sample

            diagnostics.observer.query.side_effect = late_response
            with self.assertRaisesRegex(trial.TrialDiagnosticsError, "exceeded its admission deadline"):
                diagnostics.start(deadline=190)
            thread.assert_not_called()

    def test_unqueued_observer_failure_cannot_be_reset(self):
        diagnostics = trial.TrialDiagnostics("synthetic-installation", {})
        diagnostics.before = mock.sentinel.boundary
        diagnostics.thread = mock.Mock()
        diagnostics.thread.is_alive.return_value = False
        diagnostics.stop = mock.Mock()
        diagnostics.sampling_failed = True
        with self.assertRaisesRegex(trial.TrialDiagnosticsError, "activity sampling failed"):
            diagnostics.discard_unenqueued()
        self.assertIs(diagnostics.before, mock.sentinel.boundary)
        self.assertIsNone(diagnostics.thread)

    def test_counts_timing_availability_and_privacy(self):
        report = self.evidence()
        trial.validate_trial_diagnostics(report, 3)
        rendered = json.dumps(report, allow_nan=False)
        for private in ("private-start", "private-wal-reset", "private-io-reset", "98234561", "123456.0"):
            self.assertNotIn(private, rendered)
        self.assertIsNone(report["postgres"]["database"]["blk_read_time"])
        self.assertIsNone(report["postgres"]["wal"]["wal_sync_time"])
        self.assertEqual(report["postgres"]["io"]["client"]["reads"], 6)
        self.assertEqual(report["cpu"]["postgres"]["cpu"]["effective_cpus"], 4)
        self.assertEqual(report["cpu"]["postgres"]["cpu"]["throttling"]["nr_periods"], 8)
        self.assertEqual(report["waits"]["groups"][1]["sources"]["primary"]["blocker_observations"]
                         ["entry_shared"]["other_pod"], 1)
        load = report["waits"]["worker_wait_load"]
        self.assertEqual(load["active_worker_pods"], 2)
        self.assertEqual(load["connections_per_sample"], {"locks": 2, "root_epoch_tuple": 0, "io": 2, "lwlock": 0})
        self.assertEqual(report["pools"][0]["pools"]["primary"]["delta"]["empty_acquire_total"], 2)
        self.assertAlmostEqual(report["pools"][0]["pools"]["primary"]["delta"]["acquire_duration_seconds"], 0.3)
        self.assertEqual(report["pools"][0]["wait_duration"], "unavailable")

    def test_empty_inside_window_is_unavailable(self):
        report = self.evidence()
        self.sample["at"] = self.begin - 0.01
        report["waits"] = trial.wait_summary([(1.0, 0.02, self.sample)], self.begin, self.end, 3)
        self.assertEqual(report["waits"]["status"], "insufficient")
        self.assertIsNone(report["waits"]["groups"])
        self.assertIsNone(report["waits"]["worker_wait_load"])
        trial.validate_trial_diagnostics(report, 3)
        report["waits"]["status"] = "observed"
        with self.assertRaises(trial.TrialDiagnosticsError):
            trial.validate_trial_diagnostics(report, 3)

    def test_sampled_wait_load_counts_only_active_mapped_workers(self):
        report = self.evidence()
        second_sample = {"at": 1001.0, "groups": [[0, "primary", "io", 5, 5, 0]], "links": []}
        report["waits"] = trial.wait_summary([(1.0, 0.02, self.sample), (1.3, 0.02, second_sample)],
                                              self.begin, self.end, 3)
        trial.validate_trial_diagnostics(report, 3)
        load = report["waits"]["worker_wait_load"]
        self.assertEqual(load["connection_observations"]["io"], 2)
        self.assertEqual(load["connections_per_sample"]["io"], 1)
        report["waits"] = trial.wait_summary([(1.3, 0.02, second_sample)], self.begin, self.end, 3)
        trial.validate_trial_diagnostics(report, 3)
        self.assertIsNone(report["waits"]["worker_wait_load"])

    def test_missing_or_invalid_evidence_is_rejected(self):
        changes = [
            lambda r: r["pools"].pop(),
            lambda r: r["pools"][0]["pools"].pop("role_writer"),
            lambda r: r["pools"][0]["pools"]["primary"]["delta"].update(empty_acquire_total=4),
            lambda r: r["pools"][0]["pools"]["primary"]["before"].update(max_conns=9),
            lambda r: r["cpu"]["kaname"].pop(),
            lambda r: r["cpu"]["kaname"][0].update(node="private-node"),
            lambda r: r["cpu"]["nodes"][0].update(cpu_seconds=float("nan")),
            lambda r: r["cpu"]["nodes"][0].update(throttling=None),
            lambda r: r["cpu"]["nodes"][0]["throttling"].update(nr_throttled=9),
            lambda r: r["postgres"]["io"].pop("client"),
            lambda r: r["postgres"]["database"].update(blk_read_time=0),
            lambda r: r["postgres"].update(seconds=4),
            lambda r: r["postgres"]["database"].update(sessions=2**80),
            lambda r: r["waits"].update(samples=2),
            lambda r: r["waits"].update(max_gap_seconds=0),
            lambda r: r["waits"]["groups"].pop(),
            lambda r: r["waits"]["groups"][1].update(pod=2),
            lambda r: r["waits"]["groups"][1]["sources"]["primary"]["observations"].update(entry_shared=2),
            lambda r: r["waits"]["groups"][1]["sources"]["primary"]["blocker_observations"]
                      ["entry_shared"].update(other_pod=0),
            lambda r: r["waits"]["groups"][1]["sources"]["primary"]["blocker_observations"]
                      ["entry_shared"].update(pid=12345),
            lambda r: r["waits"].update(cohort_attribution="private-binding"),
            lambda r: r["waits"].pop("worker_wait_load"),
            lambda r: r["waits"]["worker_wait_load"].update(active_worker_pods=3),
            lambda r: r["waits"]["worker_wait_load"]["connection_observations"].update(locks=3),
            lambda r: r["waits"]["worker_wait_load"]["connections_per_sample"].update(io=0),
            lambda r: r["waits"]["worker_wait_load"]["connections_per_sample"].update(root_epoch_tuple=False),
        ]
        for i, change in enumerate(changes):
            with self.subTest(i=i):
                report = self.evidence()
                change(report)
                with self.assertRaises(trial.TrialDiagnosticsError):
                    trial.validate_trial_diagnostics(report, 3)

    def test_restarts_and_counter_resets_fail_at_the_source(self):
        def reset_pg(change):
            end = deepcopy(self.after)
            change(end[2])
            trial.pg_delta(self.before, end, self.begin, self.end)

        checks = [
            lambda: reset_pg(lambda p: p.update(epoch=["replacement", 921, None])),
            lambda: reset_pg(lambda p: p.update(primary=False)),
            lambda: reset_pg(lambda p: p["wal"].update(epoch="reset")),
            lambda: reset_pg(lambda p: p["io"]["client"].update(epoch={"client": "reset"})),
            lambda: reset_pg(lambda p: p["db"].update(sessions=0)),
            lambda: trial.cgroup_delta(self.cpu_a, (3, 0.1, cgroup("99134561", 250, 10, 2, 40))),
            lambda: trial.cgroup_delta(self.cpu_a, (3, 0.1, cgroup("98234561", 25, 3, 2, 40))),
            lambda: trial.pool_delta(self.pool_a, (3, 0.1, (123457.0, self.pool_b[2][1]))),
            lambda: trial.pool_delta(self.pool_b, (3, 0.1, self.pool_a[2])),
        ]
        for i, check in enumerate(checks):
            with self.subTest(i=i), self.assertRaises(trial.TrialDiagnosticsError):
                check()

    def test_partial_or_duplicate_series_and_invalid_wait_sample(self):
        observations = metrics(5)
        for body in (observations.replace('kaname_db_pool_total_conns{pool="primary"} 4\n', ""),
                     observations + "\n" + observations.splitlines()[1],
                     observations.replace('kaname_db_pool_total_conns{pool="primary"} 4',
                                          'kaname_db_pool_total_conns{pool="primary"} +Inf')):
            with self.assertRaises(trial.TrialDiagnosticsError):
                trial.parse_pool_metrics(body)
        self.sample["groups"].append([1, "role_writer", "io", 2, 2, 0])
        with self.assertRaises(trial.TrialDiagnosticsError):
            self.evidence()


if __name__ == "__main__":
    unittest.main()
