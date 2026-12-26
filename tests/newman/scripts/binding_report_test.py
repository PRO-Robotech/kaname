#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The public active-active artifact contains only measurements of this checkout."""

import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / ".github/scripts/active-active-report.py"
SPEC = importlib.util.spec_from_file_location("report", SCRIPT)
report = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(report)


class ReportTest(unittest.TestCase):
    def setUp(self):
        self.sha = "a" * 40
        self.rows = [{"user_id": f"private-{slot}", "slot": slot, "invited": slot % 15 != 0,
                      "post_started_at_unix_ns": 2_000_000_000 * slot,
                      "response_received_at_unix_ns": 2_000_000_000 * slot + 100_000_000}
                     for slot in range(450)]
        self.load = {"registrations": self.rows, "passed": True, "start_at_unix_ns": 0,
                     "end_at_unix_ns": 900_000_000_000}
        ids = [f"private-binding-{index}" for index in range(14)]
        self.benches = [dict(replicas=n, workers=n, concurrent=n, bindings=14, rates=[n, n / 2, n * 2], ids=ids)
                        for n in (1, 3, 5)]
        self.metrics = dict(scale=[1, 3, 5, 3, 1], duration_seconds=900, fresh=30, invited=420,
                            max_pending=10, samples=400, max_busy=3, completed_during_load=19,
                            root_revision_increase=8, drained=45, cohort=14, max_commit_gap_bound_seconds=2.1,
                            allow_ms=20, deny_ms=21, rights_replicas=3, recovery_seconds=20, max_oldest_seconds=10,
                            one_per_second=1, three_per_second=3, five_per_second=5,
                            speedup=3, five_vs_one_speedup=5, five_vs_three_speedup=5 / 3)

    def run_report(self):
        return report.public_report(self.sha, "a" * 40, self.metrics, self.load, self.benches)

    def test_independent_timing_and_only_aggregates(self):
        public = self.run_report()
        self.assertNotIn("private-", json.dumps(public))
        self.assertEqual(public["registration_latency_ms"], dict(count=450, max=100, p50=100, p95=100, p99=100))
        self.assertEqual(public["cohort_trials_per_second"]["5"], [5, 2.5, 10])
        self.assertEqual(public["head_sha"], self.sha)

    def test_mismatch_on_each_window_boundary_or_a_duplicate_is_rejected(self):
        for index, key, value in ((120, "post_started_at_unix_ns", 236_000_000_000),
                                  (-1, "post_started_at_unix_ns", 895_000_000_000),
                                  (120, "user_id", self.rows[0]["user_id"])):
            with self.subTest(index=index, key=key):
                before = self.rows[index][key]
                self.rows[index][key] = value
                with self.assertRaises(ValueError):
                    self.run_report()
                self.rows[index][key] = before

    def test_late_first_ack_is_rejected_even_if_summary_claims_success(self):
        for row in self.rows[:3]:
            row["response_received_at_unix_ns"] = 5_000_000_000
        with self.assertRaises(ValueError):
            self.run_report()

    def test_reject_untrusted_or_incomplete_results(self):
        for key, value in (("raw", "private"), ("fresh", True), ("duration_seconds", float("nan")),
                           ("allow_ms", "ok"), ("rights_replicas", 2), ("scale", [1, 3, 1]), ("samples", 0), ("speedup", 4),
                           ("max_commit_gap_bound_seconds", 5), ("max_oldest_seconds", 601)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                report.public_report(self.sha, self.sha, dict(self.metrics, **{key: value}), self.load, self.benches)
        self.sha = "b" * 40
        with self.assertRaises(ValueError):
            self.run_report()

    def test_benchmark_sample_count_and_population(self):
        for item in (dict(workers=1), dict(concurrent=1), dict(bindings=15), dict(rates=[5]),
                     dict(rates=[5, 5, "private"]), dict(rates=[6, 7, 8]), dict(ids=list(range(14)))):
            with self.subTest(item=item), self.assertRaises(ValueError):
                report.public_report(self.sha, self.sha, self.metrics, self.load,
                                     [*self.benches[:2], {**self.benches[2], **item}])


if __name__ == "__main__":
    unittest.main()
