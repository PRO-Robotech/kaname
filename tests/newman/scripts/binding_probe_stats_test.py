#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Synthetic AA-11 checks for the finite binding load report."""

import importlib.util
import json
from pathlib import Path
import unittest


STATS_PATH = Path(__file__).resolve().parents[3] / "operator/test/kind/binding_probe_stats.py"
SPEC = importlib.util.spec_from_file_location("binding_probe_stats", STATS_PATH)
stats = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(stats)
MS = stats.MS
T0 = 40 * stats.NS


def attempt(index=0, *, rate=1, route=0, lag=0):
    due = T0 + round(index * stats.NS / rate)
    start = due + lag
    row = {
        "due": due, "route": route, "start": start, "admit": start + 22 * MS,
        "access": start + 66 * MS, "last_denied": start + 54 * MS,
        "receipt": start + 104 * MS, "settled": True, "gets": 2, "polls": 3, "errors": {},
    }
    state = {
        "binding": [start + 40 * MS, start + 44 * MS],
        "subject": [start + 39 * MS, start + 45 * MS],
        "ledger": [start + 43 * MS, start + 48 * MS],
        "object": [start + 45 * MS, start + 50 * MS],
        "same_subject": True,
    }
    return row, state


def report(*attempts, **options):
    rows, states = zip(*attempts) if attempts else ((), ())
    return stats.measure_step(
        rows=rows, states=states, window_start_ns=T0,
        **({"rate": 1, "replicas": 1, "offered": len(attempts)} | options),
    )


class BindingProbeStatsTest(unittest.TestCase):
    def test_bounds_throughput_and_post_commit_have_distinct_evidence(self):
        out = report(attempt(), attempt(1, route=1, lag=5 * MS), replicas=3)

        self.assertEqual(out["status"], "passed")
        self.assertTrue(out["pass"])
        self.assertFalse(out["stop"])
        self.assertEqual(out["window_s"], 2)
        self.assertEqual(out["stages"]["offered"]["per_s"], [1, 1])
        self.assertEqual(out["stages"]["confirmed"]["per_s"], [1, 1])
        self.assertEqual(out["routes"][1]["project_get"], 2)
        self.assertEqual(out["routes"][1]["stages"]["usable"]["in_window"], [1, 1])
        self.assertEqual(out["routes"][2]["stages"]["submitted"]["in_window"], [0, 0])
        self.assertEqual(out["activity"], {"project_gets": 4, "operation_polls": 6})
        self.assertNotIn("project_gets", out["stages"])

        self.assertEqual(out["latencies"]["binding"]["upper_ms"]["max"], 44)
        self.assertEqual(out["latencies"]["ledger"]["lower_ms"]["p95"], 43)
        self.assertEqual(out["latencies"]["access"]["lower_ms"]["p99"], 66)
        self.assertEqual(out["latencies"]["project_visibility"]["lower_ms"]["p50"], 54)
        self.assertEqual(out["latencies"]["schedule_lag"]["upper_ms"]["max"], 5)
        self.assertEqual(out["latencies"]["receipt"]["upper_ms"]["max"], 104)
        self.assertEqual(out["from_binding_visibility"]["subject"]["upper_ms"]["max"], 0)
        self.assertEqual(out["from_binding_visibility"]["ledger"]["lower_ms"]["max"], 0)
        self.assertEqual(out["from_binding_visibility"]["ledger"]["upper_ms"]["max"], 8)
        self.assertEqual(out["from_binding_visibility"]["access"]["lower_ms"]["max"], 22)
        self.assertEqual(out["from_binding_visibility"]["project_visibility"]["lower_ms"]["max"], 10)
        self.assertEqual(out["observation_width_ms"]["subject"]["percentiles"]["max"], 6)
        self.assertEqual(out["first_request_from_send_ms"]["object"], [45, 50])

    def test_accepts_exact_cutoffs_and_checks_all_thresholds(self):
        row, state = attempt()
        row.update(access=T0 + 200 * MS, last_denied=T0 + 90 * MS, receipt=T0 + 230 * MS)
        state.update(binding=(T0 + 70 * MS, T0 + 80 * MS),
                     subject=(T0 + 70 * MS, T0 + 80 * MS),
                     ledger=(T0 + 90 * MS, T0 + 200 * MS),
                     object=(T0 + 81 * MS, T0 + 201 * MS))
        out = report((row, state))

        self.assertTrue(out["pass"])
        limits = out["latencies"]
        self.assertEqual(limits["binding"]["thresholds_ms"]["50"],
                         {"within": 0, "over": 1, "straddles": 0})
        self.assertEqual(limits["binding"]["thresholds_ms"]["80"],
                         {"within": 1, "over": 0, "straddles": 0})
        self.assertEqual(limits["ledger"]["thresholds_ms"]["100"],
                         {"within": 0, "over": 0, "straddles": 1})
        self.assertEqual(limits["access"]["thresholds_ms"]["200"]["within"], 1)

    def test_crossing_upper_cutoffs_cannot_pass(self):
        row, state = attempt()
        row.update(access=T0 + 195 * MS, receipt=T0 + 260 * MS)
        state.update(binding=(T0 + 79 * MS, T0 + 80 * MS + 1),
                     subject=(T0 + 79 * MS, T0 + 80 * MS + 1),
                     ledger=(T0 + 199 * MS, T0 + 200 * MS + 1),
                     object=(T0 + 90 * MS, T0 + 210 * MS))
        out = report((row, state))

        self.assertEqual(out["status"], "indeterminate")
        self.assertTrue(out["stop"])
        self.assertEqual(out["latencies"]["binding"]["thresholds_ms"]["80"]["straddles"], 1)
        self.assertEqual(out["latencies"]["ledger"]["thresholds_ms"]["200"]["straddles"], 1)

    def test_late_get_is_failure_even_if_right_might_have_been_visible(self):
        row, state = attempt()
        row["access"] = T0 + 200 * MS + 1
        out = report((row, state))

        self.assertEqual(out["status"], "failed")
        self.assertFalse(out["stop"])
        self.assertEqual(out["latencies"]["access"]["thresholds_ms"]["200"]["over"], 1)
        self.assertEqual(out["latencies"]["project_visibility"]["thresholds_ms"]["200"]["straddles"], 1)

    def test_one_violation_above_p99_fails_the_step(self):
        attempts = [attempt(i, rate=100) for i in range(200)]
        row, state = attempts[-1]
        row["receipt"] = row["start"] + 230 * MS
        state["ledger"] = (row["start"] + 200 * MS + 1, row["start"] + 205 * MS)
        out = report(*attempts, rate=100)

        self.assertEqual(out["status"], "failed")
        self.assertFalse(out["stop"])
        ledger = out["latencies"]["ledger"]
        self.assertEqual(ledger["count"], 200)
        self.assertEqual(ledger["upper_ms"]["p99"], 48)
        self.assertEqual(ledger["upper_ms"]["max"], 205)
        self.assertEqual(ledger["thresholds_ms"]["200"]["over"], 1)

    def test_window_counts_and_drain_account_for_possible_commit_at_edge(self):
        row, state = attempt()
        out = report((row, state), rate=24)

        self.assertTrue(out["pass"])
        self.assertEqual(out["stages"]["submitted"]["in_window"], [1, 1])
        self.assertEqual(out["stages"]["committed"]["in_window"], [0, 1])
        self.assertEqual(out["stages"]["confirmed"]["in_window"], [0, 0])
        end = out["debt"]["timeline"][-1]
        self.assertEqual(end["pending"]["commit"], [0, 1])
        self.assertEqual(end["pending"]["confirmation"], [1, 1])
        self.assertEqual(out["debt"]["drain_after_window_ms"]["commit"], [0, 2.333333])
        self.assertEqual(out["debt"]["drain_after_window_ms"]["confirmation"], [62.333333, 62.333333])
        self.assertEqual(out["debt"]["peak_in_window"]["confirmation"], [1, 1])

    def test_late_submission_and_missing_offer_are_failures(self):
        out = report(attempt(rate=10, lag=100 * MS), rate=10)

        self.assertEqual(out["status"], "failed")
        self.assertTrue(out["stop"])
        self.assertEqual(out["outcomes"]["sent_after_window"], 1)
        self.assertEqual(out["stages"]["submitted"]["per_s"], [0, 0])
        self.assertEqual(out["latencies"]["binding"]["count"], 1)

        out = report(attempt(), offered=2)
        self.assertEqual(out["status"], "failed")
        self.assertTrue(out["stop"])
        self.assertEqual(out["outcomes"]["missing_rows"], 1)
        self.assertEqual(out["latencies"]["binding"]["missing"], 1)
        self.assertIsNone(out["debt"]["drain_after_window_ms"]["confirmation"])

    def test_missing_receipt_or_visibility_can_never_prove_success(self):
        row, state = attempt()
        del state["object"]
        out = report((row, state))
        self.assertEqual(out["status"], "indeterminate")
        self.assertTrue(out["stop"])
        self.assertIsNone(out["latencies"]["object"]["upper_ms"])
        self.assertEqual(out["outcomes"]["confirmed_without_effect_proof"], 1)

        del row["receipt"]
        row["errors"]["receipt"] = "timeout"
        del row["settled"]
        out = report((row, state))
        self.assertEqual(out["status"], "failed")
        self.assertTrue(out["stop"])
        self.assertEqual(out["outcomes"]["unsettled"], 1)
        self.assertEqual(out["outcomes"]["observed_effect_without_receipt"], 1)

    def test_explicit_rejection_and_terminal_failure_remain_distinct(self):
        rejected, _ = attempt()
        for key in ("admit", "receipt", "settled", "access"):
            del rejected[key]
        rejected.update(rejected=True, errors={"post": "http_client"}, polls=0)
        terminal, _ = attempt(1)
        for key in ("receipt", "access"):
            del terminal[key]
        terminal["errors"] = {"receipt": "operation_failed", "read": "transport"}

        out = report((rejected, {}), (terminal, {}))

        self.assertEqual(out["status"], "failed")
        self.assertFalse(out["stop"])
        self.assertEqual(out["outcomes"]["rejected"], 1)
        self.assertEqual(out["outcomes"]["settled"], 1)
        self.assertEqual(out["outcomes"]["unsettled"], 0)
        self.assertEqual(out["outcomes"]["failed_rows"], 2)
        self.assertEqual(out["outcomes"]["errors_by_category"], {"client": 1, "server": 1, "connection": 1})
        self.assertEqual(out["outcomes"]["errors_by_phase"]["receipt"], {"operation_failed": 1})
        self.assertIsNone(out["latencies"]["receipt"]["upper_ms"])

    def test_rejection_with_an_effect_invalidates_the_test_and_preserves_counts(self):
        row, _ = attempt()
        for key in ("admit", "receipt", "settled"):
            del row[key]
        row.update(rejected=True, errors={"post": "http_client"}, polls=0)
        out = report((row, {}))

        self.assertEqual(out["status"], "invalid")
        self.assertTrue(out["stop"])
        self.assertEqual(out["outcomes"]["rejected_with_effects"], 1)
        self.assertEqual(out["outcomes"]["observed_effect_without_receipt"], 1)
        self.assertEqual(out["stages"]["usable"]["observed"], 1)

    def test_atomic_subject_proof_and_monitor_health_are_required(self):
        row, state = attempt()
        state["same_subject"] = False
        out = report((row, state))
        self.assertEqual(out["status"], "failed")
        self.assertEqual(out["outcomes"]["mismatched_subject"], 1)

        del state["same_subject"]
        out = report((row, state))
        self.assertEqual(out["status"], "indeterminate")
        self.assertTrue(out["stop"])
        self.assertEqual(out["outcomes"]["same_subject"], 0)

        out = report(attempt(), monitor_ok=False)
        self.assertEqual(out["status"], "invalid")
        self.assertTrue(out["stop"])
        self.assertEqual(out["stages"]["confirmed"]["observed"], 1)

    def test_inconsistent_input_and_unbounded_error_strings_fail_closed(self):
        row, state = attempt()
        row["errors"]["read"] = "synthetic private value"
        out = report((row, state))
        self.assertEqual(out["status"], "invalid")
        self.assertNotIn("synthetic private value", json.dumps(out))

        row, state = attempt()
        state["subject"] = [T0 + 51 * MS, T0 + 60 * MS]
        self.assertEqual(report((row, state))["status"], "invalid")

        row, state = attempt()
        row["access"] = T0 + 39 * MS
        del row["last_denied"]
        self.assertEqual(report((row, state))["status"], "invalid")

    def test_can_observe_access_before_post_response(self):
        row, state = attempt()
        row["admit"] = T0 + 85 * MS
        out = report((row, state))

        self.assertTrue(out["pass"])
        self.assertEqual(out["latencies"]["admit"]["thresholds_ms"]["80"]["over"], 1)


if __name__ == "__main__":
    unittest.main()
