#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The public active-active artifact contains only measurements of this checkout."""

import importlib.util
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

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
                     "end_at_unix_ns": 900_000_000_000, "planned_slots": 450,
                     "counts": {"registered": 450}, "registered_after_window": 0}
        self.database = dict(acknowledgements=20, confirmed=20, unmatched=0, distinct_receipts=20,
                             failure_observations=self.failure_observations(0, 0),
                             recovered_receipts=1, attempts=21, retries=2, incomplete=0, workers=4,
                             pool_capacity=10, pool_max_in_use=8, pool_waits_observed=13,
                             pool_wait_ms_observed=4.3, pool_cancellations_observed=1,
                             conflicts={"snapshot": 1, "scope": 0, "clock": 0, "40001": 1, "40P01": 0},
                             connections=dict(samples=400, available_slots=125, max_active=19,
                                              max_waiting=3, max_open=35),
                             timings={k: dict(count=n, p50=1, p95=2, p99=4, max=5) for k, n in (
                                 ("queue_ms", 20), ("attempt_ms", 21), ("lock_wait_ms", 20),
                                 ("lock_hold_ms", 19), ("apply_ms", 18))})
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
        return report.public_report(self.sha, "a" * 40, self.metrics, self.load, self.benches, self.database)

    def failure_observations(self, failed, deferred):
        return {"failed": failed, "deferred": deferred,
                "by_reason": dict.fromkeys(report.FAILURE_REASONS, 0) | {"54000": failed},
                "by_path": dict.fromkeys(report.ATTEMPT_PATHS, 0) | {"accounts": failed}}

    def run_rejected_cli(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            source, target = root / "binding-results.json", root / "public.json"
            artifacts = {source.name: self.metrics, "binding-load.json": self.load,
                         "binding-diagnostics.json": self.database,
                         **{f"binding-rate-{n}.json": bench for n, bench in zip((1, 3, 5), self.benches)}}
            for name, artifact in artifacts.items():
                (root / name).write_text(json.dumps(artifact), encoding="utf-8")
            with patch.dict(report.os.environ, GITHUB_SHA=self.sha), \
                    patch.object(report.subprocess, "check_output", return_value=self.sha), \
                    self.assertRaises(SystemExit) as rejected:
                report.main(source, target)
            self.assertFalse(target.exists())
        message, details = rejected.exception.code.split("\n", 1)
        return message, json.loads(details)

    def test_independent_timing_and_only_aggregates(self):
        public = self.run_report()
        self.assertNotIn("private-", json.dumps(public))
        self.assertEqual(public["registration_latency_ms"], dict(count=450, max=100, p50=100, p95=100, p99=100))
        self.assertEqual(public["cohort_trials_per_second"]["5"], [5, 2.5, 10])
        self.assertEqual(public["head_sha"], self.sha)
        self.assertEqual(public["registrations"]["completed_in_window"], 450)
        self.assertEqual(public["database"]["timings"]["lock_wait_ms"]["count"], 20)
        self.assertNotIn("failure_observations", public["database"])

    def test_public_throughput_preserves_both_spool_cleanup_paths(self):
        from binding_cohort_test import record_stages
        from binding_evidence_test import BindingEvidenceTest

        fixture = BindingEvidenceTest()
        fixture.setUp()
        read = fixture.artifacts.__getitem__
        historical = report.public_throughput(fixture.checkout, fixture.checkout, read)
        attempt = read("binding-trials-5.json")["trials"][0]["receipts"][-1]["attempts"][-1]
        attempt["staged"]["spool_reset_ns"] = attempt["staged"].pop("spool_hijack_ns")
        record_stages(attempt)

        public = report.public_throughput(fixture.checkout, fixture.checkout, read)
        self.assertEqual(public["measurements"], historical["measurements"])
        old = public["topologies"]["3"]["trials"][0]["finishing_attempt"]["outside_writer_lock_ns"]
        new = public["topologies"]["5"]["trials"][0]["finishing_attempt"]["outside_writer_lock_ns"]
        self.assertEqual(old["spool_hijack_ns"], new["spool_reset_ns"])
        self.assertNotIn("spool_reset_ns", old)
        self.assertNotIn("spool_hijack_ns", new)
        for phase in ("spool_close_ns", "after_spool_close_ns"):
            self.assertEqual(old[phase], new[phase])
        boundary = public["saturation"]["median_finishing_paths"]["first_claim_to_last_ack_us"]
        delta = boundary["finishing_attempt_change_ns"]["outside_writer_lock_ns"]
        self.assertEqual((delta["spool_hijack_ns"], delta["spool_reset_ns"]), (-50, 50))

    def test_no_ack_substitutes_for_missing_failure_counts(self):
        del self.database["failure_observations"]
        with self.assertRaisesRegex(ValueError, "Missing or unexpected database measurements"):
            self.run_report()

    def test_failed_and_deferred_receipts_are_reported_and_rejected(self):
        self.database.update(confirmed=18, unmatched=1, distinct_receipts=19,
                             failure_observations=self.failure_observations(1, 1))
        reason, counts = self.run_rejected_cli()
        self.assertTrue(reason.endswith("Database receipts do not cover the measured workload"))
        self.assertEqual({key: counts[key] for key in ("acknowledgements", "confirmed", "unmatched",
                                                      "distinct_receipts", "retries", "incomplete",
                                                      "completed_during_load")},
                         dict(acknowledgements=20, confirmed=18, unmatched=1, distinct_receipts=19,
                              retries=2, incomplete=0, completed_during_load=19))
        self.assertEqual(counts["failure_observations"], self.database["failure_observations"])

    def test_failure_observations_cannot_disagree_with_success_counts(self):
        for failed, deferred in ((1, 0), (0, 1)):
            with self.subTest(failed=failed, deferred=deferred):
                self.database["failure_observations"] = self.failure_observations(failed, deferred)
                reason, counts = self.run_rejected_cli()
                self.assertTrue(reason.endswith("Failure observation counters disagree with confirmed receipts"))
                self.assertEqual(counts["failure_observations"], self.database["failure_observations"])

    def test_rejection_omits_unknown_labels_and_noninteger_counters(self):
        self.database.update(acknowledgements="private-account-id", confirmed=True, retries=1.5,
                             incomplete=-1, distinct_receipts=2**63, pool_capacity={"private": "value"},
                             failure_observations=self.failure_observations(1, 0))
        self.database["failure_observations"]["by_path"]["private-path"] = 7
        self.database["private-db-key"] = 2
        reason, counts = self.run_rejected_cli()
        self.assertTrue(reason.endswith("Missing or unexpected database measurements"))
        self.assertEqual(set(counts), {"unmatched", "recovered_receipts", "attempts", "workers", "pool_max_in_use",
                                      "pool_waits_observed", "pool_cancellations_observed", "completed_during_load"})
        self.assertNotIn("private", json.dumps([reason, counts]))

    def test_rejection_does_not_expose_raw_errors_or_malformed_histograms(self):
        self.load["registrations"][0]["user_id"] = {"private-user": "value"}
        for key, value in (("54000", True), ("54000", "1"), ("54000", 1.0), ("other", -1),
                           ("private-code", 1), ("54000", 2), ("54000", ["private-value"])):
            self.database["failure_observations"] = self.failure_observations(1, 0)
            self.database["failure_observations"]["by_reason"][key] = value
            with self.subTest(key=key, value=value):
                reason, counts = self.run_rejected_cli()
                self.assertTrue(reason.endswith("Missing, malformed or inconsistent evidence"))
                self.assertNotIn("unhashable", reason)
                self.assertNotIn("failure_observations", counts)
                self.assertNotIn("private", json.dumps([reason, counts]))

        with patch.object(report, "public_report", side_effect=ValueError("private raw exception")):
            reason, counts = self.run_rejected_cli()
        self.assertNotIn("private", json.dumps([reason, counts]))

    def test_missing_generation_phase_wait_or_sample_is_rejected(self):
        for section, key, bad in (
                (self.database, "incomplete", 1), (self.database, "confirmed", 19),
                (self.database, "distinct_receipts", 19), (self.database, "unmatched", 1),
                (self.database, "workers", 2), (self.database, "pool_wait_ms_observed", float("nan")),
                (self.database["conflicts"], "scope", "private"), (self.database["connections"], "samples", 399),
                (self.database["connections"], "available_slots", 113),
                (self.database["timings"]["apply_ms"], "max", 6),
                (self.database["timings"]["queue_ms"], "count", 19),
                (self.database["timings"]["lock_wait_ms"], "p95", 9),
                (self.database["timings"]["attempt_ms"], "count", 20),
                (self.load, "counts", {"registered": 449, "invalid_csrf": 1}),
                (self.load, "counts", {"registered": 449}), (self.load, "planned_slots", 451),
                (self.load, "registered_after_window", 1)):
            with self.subTest(key=key, bad=bad):
                before, section[key] = section[key], bad
                with self.assertRaises(ValueError):
                    self.run_report()
                section[key] = before
        for section in (self.database, self.database["connections"], self.database["timings"],
                        self.database["timings"]["queue_ms"], self.database["conflicts"], self.load["counts"]):
            section["private-id"] = 0
            with self.assertRaises(ValueError):
                self.run_report()
            del section["private-id"]
        del self.database["timings"]["apply_ms"]
        with self.assertRaises(ValueError):
            self.run_report()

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
                report.public_report(self.sha, self.sha, dict(self.metrics, **{key: value}), self.load,
                                     self.benches, self.database)
        self.sha = "b" * 40
        with self.assertRaises(ValueError):
            self.run_report()

    def test_benchmark_sample_count_and_population(self):
        for item in (dict(workers=1), dict(concurrent=1), dict(bindings=15), dict(rates=[5]),
                     dict(rates=[5, 5, "private"]), dict(rates=[6, 7, 8]), dict(ids=list(range(14)))):
            with self.subTest(item=item), self.assertRaises(ValueError):
                report.public_report(self.sha, self.sha, self.metrics, self.load,
                                     [*self.benches[:2], {**self.benches[2], **item}], self.database)


if __name__ == "__main__":
    unittest.main()
