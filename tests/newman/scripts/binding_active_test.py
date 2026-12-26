#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Rejection cases for the Kind active-active evidence gate."""

import importlib.util
from pathlib import Path
import unittest
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[3] / "operator" / "test" / "kind" / "binding-active.py"
SPEC = importlib.util.spec_from_file_location("binding_active", SCRIPT)
active = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(active)


class BindingActiveTest(unittest.TestCase):
    def setUp(self):
        self.start = 1_000
        ns = active.NS
        registrations = [
            {"invited": slot % 15 != 0, "post_started_at_unix_ns": (self.start + slot * 2) * ns,
             "response_received_at_unix_ns": (self.start + slot * 2) * ns + 100_000_000}
            for slot in range(450)
        ]
        self.load = {"start_at_unix_ns": self.start * ns, "end_at_unix_ns": (self.start + 900) * ns,
                     "passed": True, "max_commit_gap_upper_bound_ns": 2_100_000_000,
                     "fresh_registered": 30, "invited_registered": 420, "registrations": registrations}
        self.rights = {name: {"started_at_unix_ns": (self.start + offset) * ns,
                              "operation_done_at_unix_ns": (self.start + offset) * ns + 2_000_000,
                              "observed_at_unix_ns": (self.start + offset) * ns + 5_000_000,
                              "latency_ms": 5, "observed_replicas": 3}
                       for name, offset in [("allow", 20), ("deny", 21)]}
        self.recovery = {"recovered": True, "started": self.start + 22, "finished": self.start + 40,
                         "recovery_seconds": 16, "claimed_generation": 10, "completed_generation": 10}
        self.samples = [{"at": self.start + offset, "root_revision": offset // 30, "completed": offset,
                         "active": 100, "pending": 10, "oldest": 25, "busy": 3, "failed_pass": 0,
                         "pass": {"started": self.start + 100, "finished": self.start + 200, "expected": 100,
                                  "examined": 100, "converged": 100, "witnessed": 100} if offset >= 200 else None}
                        for offset in range(0, 901, 2)]
        self.benchmarks = [{"replicas": n, "bindings": 14, "workers": n, "concurrent": n, "median_per_second": n * 2,
                            "ids": [f"acb{i:017d}" for i in range(14)], "rates": [n, n * 2, n * 3]}
                           for n in [1, 3, 5]]
        self.stages = [1, 3, 5, 3, 1]
        self.drained = {"registrations": 450, "personal": 30, "invited": 420, "invalid": 0, "inventory": 200}

    def evaluate(self):
        return active.evaluate(self.load, self.rights, self.recovery, self.samples,
                               self.benchmarks, self.stages, self.drained)

    def test_exports_aggregate_results_for_all_topologies(self):
        report = self.evaluate()
        self.assertEqual(report["scale"], [1, 3, 5, 3, 1])
        self.assertEqual(report["five_per_second"], 10)
        self.assertEqual(report["speedup"], 3)
        self.assertEqual(report["five_vs_one_speedup"], 5)
        self.assertAlmostEqual(report["five_vs_three_speedup"], 5/3)
        self.assertEqual(report["duration_seconds"], 900)
        self.assertTrue(all(isinstance(value, (int, float)) or key == "scale" for key, value in report.items()))

    def test_generation_check_waits_for_json_true_on_the_same_inventory(self):
        site = object.__new__(active.Installation)
        inventory = {"acb" + "a" * 17: 19}
        site.query = mock.Mock(side_effect=[inventory, False, True])
        site.confirm_registrations = mock.Mock(return_value={"invalid": 0})
        site.ready = lambda replicas: replicas == 1
        with mock.patch.object(active.time, "sleep") as sleep:
            self.assertEqual(site.complete(self.load), {"invalid": 0, "inventory": 1})
        sleep.assert_called_once_with(4)
        first, second = site.query.call_args_list[1:]
        self.assertEqual(first, second)
        self.assertIn("SELECT to_json(", first.args[0])
        self.assertIn("',19)", first.args[0])
        for malformed in ("f", "t", "false", 1, None):
            site.query = mock.Mock(side_effect=[inventory, malformed])
            with self.assertRaisesRegex(active.Failed, "convergence result"):
                site.complete(self.load)
        site.confirm_registrations.assert_called_once_with(self.load)

    def test_registration_receipts_bind_one_person_to_one_slot_and_lane(self):
        site = object.__new__(active.Installation)
        statements = []
        site.query = statements.append
        fresh = dict(user_id="usr" + "a" * 17, slot=0, invited=False)
        pending = dict(user_id="usr" + "b" * 17, slot=1, invited=True)
        for wrong in (dict(pending, user_id=fresh["user_id"]), dict(pending, slot=0, invited=False),
                      dict(pending, invited=False), dict(pending, slot=451)):
            with self.assertRaisesRegex(active.Failed, "registration inventory"):
                site.confirm_registrations({"run_id": "abc123def456", "registrations": [fresh, wrong]})
        self.assertEqual(statements, [])
        site.confirm_registrations({"run_id": "abc123def456", "registrations": [fresh, pending]})
        self.assertIn("iam.user.registered", statements[0])
        self.assertIn("m.state='PENDING'", statements[0])
        self.assertIn("m.state='ACTIVE'", statements[0])

    def test_cohort_advances_even_when_prior_generations_are_busy(self):
        site = object.__new__(active.Installation)
        statements = []
        site.query = statements.append
        site.enqueue("('sample')")
        self.assertEqual(len(statements), 1)
        self.assertNotIn("WHERE NOT EXISTS", statements[0])
        self.assertIn("requested=w.requested+1", statements[0])
        self.assertIn("ELSE w.queued_at", statements[0])
        self.assertNotIn("lease_token=", statements[0])

    def test_diagnostics_requires_a_bounded_window_and_connection_samples(self):
        site = object.__new__(active.Installation)
        statements = []
        site.query = lambda sql: statements.append(sql) or {}
        samples = [{"connections": dict(open=27, active=10, waiting=1, available_slots=125)} for _ in range(151)]
        result = site.diagnostics(self.load, samples)
        self.assertIn("kaname.binding_reconcile_observation", statements[0])
        self.assertNotIn("$1", statements[0])
        self.assertEqual(result["connections"]["samples"], 151)
        samples[7]["connections"]["waiting"] = 11
        with self.assertRaisesRegex(active.Failed, "connection samples"):
            site.diagnostics(self.load, samples)
        with self.assertRaisesRegex(active.Failed, "observation window"):
            site.diagnostics({**self.load, "start_at_unix_ns": "0"}, samples)
        self.assertEqual(len(statements), 2)

    def test_busy_worker_recovery_after_the_window_is_rejected(self):
        self.recovery["finished"] = self.start + 900
        with self.assertRaisesRegex(active.Failed, "during traffic"):
            self.evaluate()

    def test_access_on_only_two_replicas_is_rejected(self):
        self.rights["allow"]["observed_replicas"] = 2
        with self.assertRaisesRegex(active.Failed, "Access change"):
            self.evaluate()

    def test_successes_without_root_progress_are_rejected(self):
        for entry in self.samples:
            if 270 <= entry["at"] - self.start < 360:
                entry["root_revision"] = 9
        with self.assertRaisesRegex(active.Failed, "interval 4"):
            self.evaluate()

    def test_preexisting_reconcile_pass_is_rejected(self):
        for entry in self.samples:
            if entry["pass"]:
                entry["pass"]["started"] = self.start - 1
        with self.assertRaisesRegex(active.Failed, "No full pass started and completed"):
            self.evaluate()

    def test_post_window_queue_watermark_is_required(self):
        self.drained["invalid"] = 1
        with self.assertRaisesRegex(active.Failed, "personal grants"):
            self.evaluate()

    def test_zero_or_unwitnessed_census_cannot_pass(self):
        for entry in self.samples:
            if entry["pass"]:
                entry["pass"]["witnessed"] = 0
        with self.assertRaisesRegex(active.Failed, "No full pass"):
            self.evaluate()
        for entry in self.samples:
            if entry["pass"]:
                entry["pass"].update(examined=0, converged=0, expected=0)
        with self.assertRaisesRegex(active.Failed, "No full pass"):
            self.evaluate()

    def test_empty_drain_and_later_generation_cannot_prove_recovery(self):
        self.drained["inventory"] = 0
        with self.assertRaisesRegex(active.Failed, "final inventory"):
            self.evaluate()
        self.drained["inventory"] = 200
        self.recovery["completed_generation"] += 1
        with self.assertRaisesRegex(active.Failed, "during traffic"):
            self.evaluate()

    def test_cohort_and_raw_rates_are_mandatory(self):
        last = self.benchmarks[-1]
        for field, value in (("ids", [f"acb{i:017d}" for i in range(1, 15)]), ("rates", []),
                             ("rates", [1, 1, 1]), ("rates", [10, 10, float("nan")])):
            with self.subTest(field=field):
                old, last[field] = last[field], value
                with self.assertRaisesRegex(active.Failed, "Benchmarks"):
                    self.evaluate()
                last[field] = old

    def test_partial_five_replica_run_is_rejected(self):
        self.benchmarks[-1]["workers"] = 4
        with self.assertRaisesRegex(active.Failed, "all API replicas"):
            self.evaluate()

    def test_five_replica_throughput_must_exceed_single(self):
        self.benchmarks[-1]["median_per_second"] = 2
        self.benchmarks[-1]["rates"] = [1, 2, 3]
        with self.assertRaisesRegex(active.Failed, "did not improve measured throughput"):
            self.evaluate()

    def test_pending_work_and_age_have_bounds(self):
        for field, value in (("pending", 106), ("oldest", 601), ("failed_pass", 1)):
            with self.subTest(field=field):
                self.samples[30][field], old = value, self.samples[30][field]
                with self.assertRaisesRegex(active.Failed, "Queue exceeded its bound"):
                    self.evaluate()
                self.samples[30][field] = old

    def test_rights_must_be_observed_inside_the_registration_window(self):
        self.rights["deny"]["observed_at_unix_ns"] = self.load["end_at_unix_ns"]
        with self.assertRaisesRegex(active.Failed, "Access change was not observed"):
            self.evaluate()

    def test_overlapping_work_on_one_replica_does_not_count_twice(self):
        rows = [{"claimed": 1, "finished": 10, "worker": "one"},
                {"claimed": 2, "finished": 4, "worker": "two"},
                {"claimed": 2, "finished": 5, "worker": "one"},
                {"claimed": 4, "finished": 9, "worker": "three"}]
        self.assertEqual(active.simultaneous_workers(rows), 2)


if __name__ == "__main__":
    unittest.main()
