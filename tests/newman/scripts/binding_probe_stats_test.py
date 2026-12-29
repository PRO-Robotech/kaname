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
    def test_owner_read_is_separate_from_operation_and_project(self):
        row, state = attempt()
        row.update(binding_gets=2, binding_get_last_denied=T0 + 48 * MS, binding_get=T0 + 61 * MS)
        out = report((row, state), strict_p12=True, window_ns=stats.NS)
        self.assertEqual(out["activity"]["binding_gets"], 2)
        self.assertEqual(out["p12"]["requests"][0]["latency_bounds_ns_from_post"]["binding_get"], [48 * MS, 61 * MS])
        self.assertEqual(out["latencies"]["receipt"]["upper_ms"]["p50"], 104)
        self.assertEqual(out["latencies"]["binding_get"]["upper_ms"]["p50"], 61)
        self.assertEqual(report((row, state))["status"], "invalid")
        for wrong in ({"binding_gets": False}, {"binding_gets": 1}, {"binding_get": T0},
                      {"binding_get_last_denied": T0 + 62 * MS}, {"binding_get": "private"}):
            self.assertEqual(report((row | wrong, state), strict_p12=True, window_ns=stats.NS)["status"], "invalid")

    def test_strict_p12_covers_original_grid_and_long_window(self):
        for rate in (.25, 1, 2, 4, 8, 16, 32):
            with self.subTest(rate=rate):
                original = report(*(attempt(i, rate=rate) for i in range(15)), rate=rate)
                self.assertTrue(original["pass"])
                self.assertNotIn("p12", original)
                seconds = 40 if rate == .25 else 15
                offered = int(seconds * rate)
                strict = report(*(attempt(i, rate=rate) for i in range(offered)),
                                rate=rate, strict_p12=True, window_ns=seconds * stats.NS)
                self.assertTrue(strict["pass"])
                self.assertEqual(strict["p12"]["schedule"]["counts"]["on_time"], offered)

        long = report(*(attempt(i, rate=32, route=i % 5) for i in range(9600)),
                      rate=32, replicas=5, strict_p12=True, window_ns=300 * stats.NS)
        self.assertTrue(long["pass"])
        self.assertEqual(long["p12"]["schedule"]["max_lag_ns"], 7_812_500)
        self.assertEqual(long["p12"]["criteria"]["joint"]["thresholds_ms"]["80/200"]["within"], 9600)
        self.assertEqual(long["p12"]["requests"][-1]["start"], T0 + 300 * stats.NS - 31_250_000)
        self.assertEqual(long["stages"]["confirmed"]["observed"], 9600)
        self.assertEqual(long["debt"]["drain_after_window_ms"]["confirmation"], [72.75, 72.75])

    def test_strict_schedule_preserves_misses_and_proven_overruns_without_certifying_boundary(self):
        rate = 32
        early = attempt(0, rate=rate, lag=-1)
        at_limit = attempt(1, rate=rate, lag=7_812_500)
        late = attempt(2, rate=rate, lag=7_812_501)
        late[0]["last_denied"] = late[0]["start"] + 200 * MS + 1
        late[0]["access"] = late[0]["start"] + 201 * MS
        after_window = attempt(3, rate=rate, lag=100 * MS)
        unsent = ({"due": T0 + 125 * MS, "route": 0, "gets": 0, "polls": 0,
                   "errors": {"post": "generator_capacity"}}, {})
        out = report(early, at_limit, late, after_window, unsent, offered=6, rate=rate, strict_p12=True)
        self.assertEqual(out["status"], "indeterminate")
        self.assertFalse(out["pass"])
        self.assertTrue(out["stop"])
        self.assertEqual(out["p12"]["schedule"]["counts"],
                         dict(on_time=1, early=1, late=1, after_window=1, unsent=1, missing_row=1))
        self.assertEqual(out["stages"]["scheduled"]["observed"], 6)
        self.assertEqual(out["stages"]["submitted"]["in_window"], [2, 2])
        self.assertEqual(out["outcomes"]["sent_after_window"], 1)
        self.assertEqual(out["p12"]["criteria"]["joint"]["thresholds_ms"]["80/200"],
                         {"within": 3, "over": 1, "straddles": 0, "missing": 2})
        self.assertEqual(out["p12"]["requests"][2]["latency_bounds_ns_from_post"]["access"], [201 * MS] * 2)
        self.assertEqual(out["p12"]["requests"][5]["due"], T0 + 156_250_000)
        self.assertIsNone(out["debt"]["drain_after_window_ms"]["submission"])
        self.assertEqual(out["debt"]["timeline"][-1]["pending"]["submission"], [3, 3])

    def test_strict_schedule_accepts_partial_tail_and_checks_partial_rows(self):
        out = report(attempt(0), attempt(1), strict_p12=True, window_ns=stats.NS + 1)
        self.assertTrue(out["pass"])
        self.assertEqual(out["window_ns"], stats.NS + 1)
        self.assertEqual(report(attempt(0), attempt(1), strict_p12=True, window_ns=stats.NS)["reason"], "window")

        row, state = attempt(1, route=1)
        out = report((row, state), replicas=3, offered=3, strict_p12=True)
        self.assertEqual([row["submission"] for row in out["p12"]["requests"]],
                         ["missing_row", "on_time", "missing_row"])
        row["due"] -= 1
        self.assertEqual(report((row, state), replicas=3, offered=3, strict_p12=True)["reason"], "schedule")

    def test_strict_joint_uses_actual_get_and_exact_own_contribution_from_post(self):
        row, state = attempt(lag=3 * MS)
        start = row["start"]
        state.update(binding=(start + 79 * MS, start + 80 * MS),
                     subject=(start + 79 * MS, start + 80 * MS),
                     ledger=(start + 99 * MS, start + 200 * MS),
                     object=(start + 90 * MS, start + 95 * MS))
        row.update(access=start + 200 * MS, last_denied=start + 80 * MS, receipt=start + 240 * MS)

        out = report((row, state), strict_p12=True)
        self.assertTrue(out["pass"])
        self.assertEqual(out["latencies"]["access_and_ledger"]["upper_ms"]["max"], 200)
        self.assertEqual(out["p12"]["criteria"]["joint"]["thresholds_ms"]["80/200"]["within"], 1)
        self.assertEqual(out["p12"]["criteria"]["joint"]["thresholds_ms"]["50/100"]["over"], 1)
        self.assertEqual(out["p12"]["commit_evidence"], "primary_visibility_interval")

        state["ledger"] = (start + 199 * MS, start + 200 * MS + 1)
        out = report((row, state), strict_p12=True)
        criteria = out["p12"]["criteria"]
        self.assertEqual(criteria["commit"]["status"], "passed")
        self.assertEqual(criteria["project_get"]["status"], "passed")
        self.assertEqual(criteria["own_v_get"]["status"], "indeterminate")
        self.assertEqual(criteria["materialization"]["status"], "indeterminate")
        self.assertEqual(criteria["joint"]["status"], "indeterminate")
        self.assertTrue(out["stop"])

        row["access"] += 1
        out = report((row, state), strict_p12=True)
        for key in ("project_get", "materialization", "joint"):
            self.assertEqual(out["p12"]["criteria"][key]["status"], "indeterminate")
        self.assertEqual(out["latencies"]["project_visibility"]["thresholds_ms"]["200"]["straddles"], 1)
        self.assertEqual(out["latencies"]["access"]["thresholds_ms"]["200"]["over"], 1)
        row.update(last_denied=start + 201 * MS, access=start + 210 * MS)
        out = report((row, state), strict_p12=True)
        for key in ("project_get", "materialization", "joint"):
            self.assertEqual(out["p12"]["criteria"][key]["status"], "failed")
        self.assertEqual(report((row, state), strict_p12=True, monitor_ok=False)["status"], "invalid")
        self.assertEqual(report((row, {"ledger": state["ledger"]}), strict_p12=True)["status"], "invalid")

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
