# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""P12 boundaries can be replayed without a product deployment."""

from dataclasses import asdict
from importlib import import_module
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

KIND = Path(__file__).resolve().parents[3] / "operator/test/kind"
with patch.object(sys, "path", [str(KIND), *sys.path]):
    p12 = import_module("binding_p12")
    bounds = import_module("binding_p12_bounds")


def sample(phase, repeat, size, changes, *, schedule=True, failed_rows=0):
    criteria = {}
    for name in p12.CRITERIA:
        status = changes.get(name, "passed")
        counts = {"within": size if status == "passed" else size - 1,
                  "over": int(status == "failed" and not failed_rows),
                  "straddles": int(status == "indeterminate"), "missing": 0}
        criteria[name] = {"status": status, "thresholds_ms": {bounds.THRESHOLD[name]: counts}}
    return {
        "phase": phase,
        "repeat": repeat,
        "status": criteria["joint"]["status"],
        "resources": {"status": "observed"},
        "monitor_ok": True,
        "backend": {"complete": True},
        "debt_start": {"complete": True},
        "debt_end": {"complete": True},
        "receipt_ids_match": True,
        "outcomes": {"failed_rows": failed_rows},
        "first_request_from_send_ms": {"binding": [45, 78]},
        "p12": {"schedule": {"complete": schedule, "counts": {
            "on_time": size if schedule else size - 1, "late": int(not schedule),
        }}, "criteria": criteria},
    }


def record(rate, *repeats, series="short", rep=0, eligible=True, late=0, settled=False, cold=None):
    plan = p12.Plan.parse(f"Gen1/ArmNames/3/{series}/{rate}/{rep}")
    steps = [sample("first", 0, 1, cold or {}), sample("replacement", 0, 1, {})]
    for position, ((number, _, size), outcomes) in enumerate(zip(plan.windows, repeats), 1):
        steps.append(sample("window", number, size, outcomes, schedule=position != late,
                            failed_rows=int(settled and position == 1)))
    run = SimpleNamespace(plan=plan, ids=[1] * plan.total, unsettled=set(), next_index=plan.total)
    report = {"plan": asdict(plan), "revoked": plan.total, "without_grant": 0,
              "measurements": steps}
    report["status"] = "observed" if p12.complete(run, report) else "incomplete"
    return {"plan": plan, "report": report, "eligible": eligible}


def short(rate, **changes):
    return record(rate, changes, changes)


def long(rate, repetition, **changes):
    return record(rate, changes, series="long", rep=repetition)


class WindowLatencyTests(unittest.TestCase):
    def dispatch(self, *, ack_ns=80_000_000, last_ack_ns=None, last_send_ns=None, primary=None,
                 ledger=None, get=None, variants=None, spec="FULL/ArmNames/3/short/0.25/0", index=1, get_ordinal=9):
        # Use the ordinary synthetic POST, timing join and independent replay.
        # Make exactly one late delivery distinguishable from fast responses.
        import binding_probe_verify_test as samples
        from binding_probe_report_test import _attempt

        original = samples._sample

        def delivery(ordinal, post, *args):
            row, state, binding, operation, record, outcome = original(ordinal, post, *args)
            if outcome == "completed":
                ack = last_ack_ns if last_ack_ns is not None and ordinal == 9 else ack_ns
                effect = record["attempts"][-1]
                effect["end_ns"] = post + ack
                if ordinal == 9:
                    if last_send_ns is not None:
                        effect["send_ns"] = post + last_send_ns
                    if primary is not None:
                        state["binding"] = state["subject"] = [post + offset for offset in primary]
                    if ledger is not None:
                        state["ledger"] = [post + offset for offset in ledger]
                if get is not None and ordinal == get_ordinal:
                    row["access"] = post + get
            return row, state, binding, operation, record, outcome

        with patch.object(samples, "_sample", side_effect=delivery):
            return _attempt(spec=spec, variants=variants, index=index)

    def limits(self, *attempts):
        from binding_probe_report_test import _limits, _replay
        return _limits(_replay(*attempts))

    def test_primary_visibility_cannot_replace_driver_ack(self):
        at = self.limits(self.dispatch())
        self.assertEqual(at["latency"]["short"]["commit_ack"]["last_passed_rps"], .25)
        late = self.limits(self.dispatch(last_ack_ns=80_000_001))
        self.assertEqual(late["short"]["commit"]["last_passed_rps"], .25)
        self.assertEqual(late["latency"]["short"]["commit_ack"]["first_failed_rps"], .25)
        self.assertEqual(late["latency"]["short"]["materialization"]["last_passed_rps"], .25)
        self.assertEqual(late["latency"]["short"]["joint"]["first_failed_rps"], .25)
        for window in late["attempts"][0]["windows"]:
            timing = window["latency"]
            self.assertEqual(timing["metrics"]["commit_ack"]["upper_ms"]["max"], 80.000001)
            self.assertEqual(timing["criteria"]["commit_ack"]["thresholds_ms"]["80"]["over"], 1)
            self.assertEqual(timing["criteria"]["commit_ack"]["thresholds_ms"]["50"]["over"], 10)
            self.assertEqual(timing["visibility"]["binding"]["upper_ms"]["max"], 80)
            self.assertEqual([r["stages"]["submitted"]["observed"] for r in timing["routes"]], [4, 3, 3])
            self.assertEqual(timing["stages"]["confirmed"]["observed"], 10)
            self.assertEqual(timing["stages"]["commit_ack"]["per_s"], [.25, .25])
            self.assertEqual([r["stages"]["commit_ack"]["observed"] for r in timing["routes"]], [4, 3, 3])
            self.assertEqual(timing["phase_durations"]["commit_round_trip"]["upper_ms"]["max"], 35.000001)
            self.assertEqual(timing["from_commit_ack"]["own_v_get"]["lower_ms"]["p50"], -34)
            self.assertEqual(timing["from_commit_ack"]["materialization"]["upper_ms"]["p50"], 40)
            self.assertNotIn("requests", json.dumps(timing))

    def test_primary_visibility_keeps_its_threshold_separate_from_driver_intersection(self):
        result = self.limits(self.dispatch(last_send_ns=70_000_000, primary=(60_000_000, 100_000_000)))
        self.assertEqual(result["short"]["commit"]["last_passed_rps"], .25)
        for window in result["attempts"][0]["windows"]:
            visibility = window["latency"]["visibility"]
            primary = visibility["binding"]
            intersection = visibility["binding_intersection"]
            self.assertEqual((primary["lower_ms"]["max"], primary["upper_ms"]["max"]), (60, 100))
            self.assertEqual(primary["thresholds_ms"]["80"], {"within": 9, "over": 0, "straddles": 1})
            widths = window["latency"]["observation_width_ms"]
            self.assertEqual(widths["binding"]["percentiles"]["max"], 40)
            self.assertEqual(widths["binding_intersection"]["percentiles"]["max"], 34)
            self.assertEqual(widths["subject"], widths["binding"])
            self.assertEqual(widths["subject_intersection"], widths["binding_intersection"])
            self.assertEqual((intersection["lower_ms"]["max"], intersection["upper_ms"]["max"]), (70, 80))
            self.assertEqual(intersection["thresholds_ms"]["80"], {"within": 10, "over": 0, "straddles": 0})

    def test_joint_stage_excludes_late_get_from_total_and_route_counts(self):
        result = self.limits(self.dispatch(get=4_000_000_001))
        for window in result["attempts"][0]["windows"]:
            timing = window["latency"]
            self.assertEqual(timing["visibility"]["access_and_ledger"]["thresholds_ms"]["200"]["straddles"], 1)
            stage = "access_and_materialization"
            self.assertEqual(timing["stages"][stage], {"observed": 10, "in_window": [9, 9], "per_s": [.225, .225]})
            self.assertEqual(timing["drain_after_window_ms"][stage], [.000001, .000001])
            self.assertEqual(timing["drain_after_window_ms"]["project_visibility_and_ledger"], [0, .000001])
            self.assertEqual(timing["stages"]["project_visibility_and_ledger"]["in_window"], [9, 10])
            self.assertEqual(timing["drain_after_window_ms"]["commit_ack"], [0, 0])
            self.assertEqual([route["stages"][stage] for route in timing["routes"]], [
                {"observed": 4, "in_window": [3, 3], "per_s": [.075, .075]},
                {"observed": 3, "in_window": [3, 3], "per_s": [.075, .075]},
                {"observed": 3, "in_window": [3, 3], "per_s": [.075, .075]},
            ])

    def test_peak_counts_a_waiting_client_even_if_the_project_may_already_be_visible(self):
        result = self.limits(self.dispatch(get=4_000_000_001, get_ordinal=1))
        for window in result["attempts"][0]["windows"]:
            peak = window["latency"]["peak_in_window"]
            self.assertEqual(peak["access_and_materialization"], [2, 2])
            self.assertEqual(peak["project_visibility_and_ledger"], [1, 2])
            self.assertEqual(peak["commit_ack"], [1, 1])

    def test_own_ledger_and_get_response_are_required_for_each_post(self):
        for ledger, get, expected in (
            ((120_000_000, 200_000_000), 200_000_000, "passed"),
            ((200_000_001, 210_000_000), 200_000_000, "failed"),
            ((120_000_000, 200_000_000), 200_000_001, "failed"),
            ((199_999_999, 200_000_001), 200_000_000, "indeterminate"),
        ):
            with self.subTest(ledger=ledger, get=get):
                result = self.limits(self.dispatch(ledger=ledger, get=get))
                timing = result["attempts"][0]["windows"][0]["latency"]
                self.assertEqual(timing["criteria"]["commit_ack"]["outcome"], "passed")
                for key in ("materialization", "joint"):
                    self.assertEqual(timing["criteria"][key]["outcome"], expected)
                    self.assertEqual(result["latency"]["short"][key]["rates"][0]["outcome"], expected)

    def test_refusal_disqualifies_service_without_inventing_a_latency_breach(self):
        for reason in ("synchronous_refusal", "terminal_refusal"):
            result = self.limits(self.dispatch(variants={2: reason}))
            self.assertEqual(result["short"]["commit"]["status"], "no_passing_rate")
            for key, limit in result["latency"]["short"].items():
                self.assertIsNone(limit["first_failed_rps"])
                self.assertIsNone(limit["last_passed_rps"])
                self.assertEqual(limit["first_unresolved_rps"], .25)
                self.assertEqual(result["attempts"][0]["windows"][0]["latency"]["criteria"][key]
                                 ["thresholds_ms"][bounds.THRESHOLD[key]]["missing"], 1)
            self.assertTrue(result["latency"]["next"]["retry"])
            mixed = self.limits(self.dispatch(variants={2: reason}, last_ack_ns=80_000_001))
            self.assertEqual(mixed["latency"]["short"]["commit_ack"]["first_failed_rps"], .25)
            self.assertIsNone(mixed["latency"]["short"]["materialization"]["first_failed_rps"])

    def test_driver_confirmation_must_have_arrived_by_the_end_of_observation(self):
        with self.assertRaisesRegex(ValueError, "invalid P12 evidence"):
            self.limits(self.dispatch(last_ack_ns=6_000_000_000))

    def test_undecided_get_latency_does_not_block_required_long_repeats(self):
        failure = dict(last_ack_ns=81_000_000, ledger=(201_000_000, 210_000_000),
                       variants={2: "synchronous_refusal"})
        short_attempt = self.dispatch(**failure)
        first = self.dispatch(**failure, spec="FULL/ArmNames/3/long/0.25/1", index=2)
        second = self.dispatch(**failure, spec="FULL/ArmNames/3/long/0.25/2", index=3)

        for attempts, expected in (((short_attempt,), 1), ((short_attempt, first), 2)):
            result = self.limits(*attempts)
            required = {"series": "long", "rate": .25, "repetition": expected, "retry": False}
            self.assertEqual(result["next"], required)
            self.assertEqual(result["latency"]["next"], required)

        result = self.limits(short_attempt, first, second)
        self.assertIsNone(result["next"])
        latency = result["latency"]
        self.assertIsNone(latency["next"])
        get = latency["short"]["project_get_response"]
        self.assertEqual(get["first_unresolved_rps"], .25)
        self.assertIsNone(get["first_failed_rps"])
        for window in result["attempts"][0]["windows"]:
            self.assertEqual(window["latency"]["criteria"]["project_get_response"]["thresholds_ms"]["200"],
                             {"within": 9, "over": 0, "straddles": 0, "missing": 1})
        for key in bounds.LONG_LATENCY:
            self.assertEqual(latency["short"][key]["first_failed_rps"], .25)
            steady = latency["steady"][key]
            self.assertEqual(steady["status"], "no_passing_rate")
            self.assertEqual(steady["first_failed_rps"], .25)
            self.assertEqual(steady["rates"][0]["repetitions"], ["failed", "failed"])

    def test_one_late_ack_above_p99_survives_two_long_repeats(self):
        first = self.dispatch(last_ack_ns=80_000_001, spec="FULL/ArmNames/3/long/1/1")
        one = self.limits(first)
        ack = one["attempts"][0]["windows"][0]["latency"]["metrics"]["commit_ack"]
        self.assertEqual(ack["count"], 300)
        self.assertEqual(ack["upper_ms"]["p99"], 80)
        self.assertEqual(ack["upper_ms"]["max"], 80.000001)
        self.assertIsNone(one["latency"]["steady"]["commit_ack"]["first_failed_rps"])
        both = self.limits(first, self.dispatch(spec="FULL/ArmNames/3/long/1/2", index=2))
        self.assertEqual(both["latency"]["steady"]["commit_ack"]["first_failed_rps"], 1)
        self.assertEqual(both["latency"]["steady"]["commit_ack"]["rates"][-1]["repetitions"],
                         ["failed", "passed"])


class BoundsTests(unittest.TestCase):
    def required(self, result, rate, *, series="short", repetition=0, retry=False):
        self.assertEqual(result["next"], {"series": series, "rate": rate, "repetition": repetition, "retry": retry})

    def test_original_order_and_independent_stops(self):
        experiments = []
        self.required(bounds.summarize_bounds(experiments), .25)
        experiments.append(short(.25))
        self.required(bounds.summarize_bounds(experiments), 1)
        experiments.append(short(1, commit="failed", joint="failed"))
        result = bounds.summarize_bounds(experiments)
        self.required(result, 2)
        self.assertEqual(result["short"]["joint"]["first_failed_rps"], 1)
        self.assertEqual(result["short"]["commit"]["last_passed_rps"], .25)
        experiments.append(short(2, project_get="failed", materialization="failed", joint="failed"))
        self.required(bounds.summarize_bounds(experiments), 4)
        experiments.append(short(4, own_v_get="failed", materialization="failed", joint="failed"))
        result = bounds.summarize_bounds(experiments)
        self.required(result, .25, series="long", repetition=1)
        for key, expected in (("commit", (.25, 1)), ("project_get", (1, 2)), ("own_v_get", (2, 4)),
                              ("materialization", (1, 2)), ("joint", (.25, 1))):
            limit = result["short"][key]
            self.assertEqual((limit["last_passed_rps"], limit["first_failed_rps"]), expected)
            self.assertEqual(limit["status"], "bracketed")
        self.assertEqual(result["steady"]["own_v_get"]["confirmation"]["first_failed_rps"], "missing")
        json.dumps(result, allow_nan=False)

    def test_incomplete_stage_keeps_full_failure_and_original_bad_submission(self):
        failed = {name: "failed" for name in p12.CRITERIA}
        incomplete = record(.25, failed, failed, late=2, settled=True)
        result = bounds.summarize_bounds([incomplete])
        self.required(result, .25, retry=True)
        for limit in result["short"].values():
            self.assertIsNone(limit["first_failed_rps"])
            self.assertEqual(limit["observed_first_failed_rps"], .25)
            self.assertEqual(limit["first_unresolved_rps"], .25)
        first, second = result["attempts"][0]["windows"]
        self.assertEqual(first["outcomes"]["failed_rows"], 1)
        self.assertEqual(second["schedule"]["late"], 1)
        self.assertEqual(second["criteria"]["commit"],
                         {"outcome": "invalid", "observed": "failed",
                          "counts": {"within": 9, "over": 1, "straddles": 0, "missing": 0}})
        result = bounds.summarize_bounds([incomplete, short(.25)])
        self.required(result, .25, series="long", repetition=1)
        for limit in result["short"].values():
            self.assertEqual(limit["first_failed_rps"], .25)
            self.assertIsNone(limit["last_passed_rps"])
            self.assertEqual(limit["status"], "no_passing_rate")

    def test_criterion_coverage_applies_per_window_even_in_incomplete_report(self):
        changes = dict(own_v_get="indeterminate", materialization="indeterminate", joint="indeterminate")
        mixed = record(.25, changes, {})
        self.assertEqual(mixed["report"]["status"], "incomplete")
        result = bounds.summarize_bounds([mixed, short(1)])
        self.required(result, .25, retry=True)
        self.assertEqual(result["short"]["commit"]["last_passed_rps"], .25)
        self.assertEqual(result["short"]["commit"]["rates"][-1], {"rate": 1, "outcome": "passed"})
        self.assertEqual(result["short"]["own_v_get"]["first_unresolved_rps"], .25)

    def test_empty_or_ineligible_reports_cannot_prove_a_limit(self):
        result = bounds.summarize_bounds([short(4)])
        self.required(result, .25)
        self.assertIsNone(result["short"]["commit"]["last_passed_rps"])
        changes = dict(commit="failed", joint="failed")
        bad = record(.25, changes, changes, eligible=False)
        partial = record(.25, changes)
        del partial["report"]["criterion_coverage"]
        result = bounds.summarize_bounds([bad, partial])
        self.required(result, .25, retry=True)
        self.assertIsNone(result["short"]["commit"]["observed_first_failed_rps"])
        self.assertEqual(result["attempts"][1]["windows"][0]["criteria"]["commit"]["observed"], "failed")
        self.assertEqual(result["attempts"][1]["windows"][1]["criteria"]["commit"]["outcome"], "missing")

    def test_cold_failure_is_observed_separately(self):
        measured = record(.25, {}, {}, cold=dict(commit="failed", joint="failed"))
        result = bounds.summarize_bounds([measured])
        self.required(result, 1)
        first, = result["cold"]["first"]
        replacement, = result["cold"]["replacement"]
        self.assertEqual(first["criteria"]["commit"]["outcome"], "failed")
        self.assertEqual(first["first_request_from_send_ms"]["binding"], [45, 78])
        self.assertEqual(replacement["criteria"]["commit"]["outcome"], "passed")
        self.assertEqual(result["short"]["commit"]["last_passed_rps"], .25)

    def test_steady_boundary_requires_two_distinct_complete_numbered_repeats(self):
        failed = dict.fromkeys(p12.CRITERIA, "failed")
        experiments = [short(.25), short(1, **failed)]
        experiments.extend([long(.25, 1), long(.25, 2), long(1, 1, **failed)])
        result = bounds.summarize_bounds(experiments)
        self.required(result, 1, series="long", repetition=2)
        self.assertIsNone(result["steady"]["commit"]["first_failed_rps"])
        self.assertEqual(result["steady"]["commit"]["observed_first_failed_rps"], 1)
        self.assertEqual(result["steady"]["commit"]["last_passed_rps"], .25)
        experiments.append(record(1, {}, series="long", rep=2, late=1))
        result = bounds.summarize_bounds(experiments)
        self.required(result, 1, series="long", repetition=2, retry=True)
        experiments.append(long(1, 2))
        result = bounds.summarize_bounds(experiments)
        self.assertIsNone(result["next"])
        for limit in result["steady"].values():
            self.assertEqual(limit["rates"][-1]["repetitions"], ["failed", "passed"])
            self.assertEqual(limit["status"], "bracketed")
            self.assertEqual(limit["first_failed_rps"], 1)
            self.assertEqual(limit["confirmation"], {"last_passed_rps": "confirmed", "first_failed_rps": "confirmed"})

    def test_steady_disagreement_keeps_both_exact_observations(self):
        failed = dict.fromkeys(p12.CRITERIA, "failed")
        experiments = [short(.25), short(1, **failed)]
        for rep in (1, 2):
            experiments.extend((long(.25, rep, **failed), long(1, rep)))
        result = bounds.summarize_bounds(experiments)
        self.assertIsNone(result["next"])
        self.assertEqual(result["steady"]["joint"]["status"], "non_monotonic")
        self.assertEqual(result["steady"]["joint"]["first_failed_rps"], .25)
        self.assertEqual(result["steady"]["joint"]["confirmation"],
                         {"last_passed_rps": "different", "first_failed_rps": "different"})

    def test_steady_search_rises_to_the_grid_ceiling_after_short_failure_passes(self):
        failed = dict.fromkeys(p12.CRITERIA, "failed")
        experiments = [short(.25), short(1, **failed)]
        for rate in bounds.RATES:
            result = bounds.summarize_bounds(experiments)
            self.required(result, rate, series="long", repetition=1)
            self.assertEqual(result["steady"]["joint"]["status"], "pending")
            experiments.append(long(rate, 1))
            self.required(bounds.summarize_bounds(experiments), rate, series="long", repetition=2)
            experiments.append(long(rate, 2))

        result = bounds.summarize_bounds(experiments)
        self.assertIsNone(result["next"])
        self.assertEqual(result["steady"]["joint"]["status"], "unbounded")
        self.assertEqual(result["steady"]["joint"]["last_passed_rps"], 32)
        self.assertIsNone(result["steady"]["joint"]["first_failed_rps"])
        self.assertEqual(result["steady"]["joint"]["confirmation"]["first_failed_rps"], "different")

    def test_steady_search_does_not_use_a_higher_failure_across_a_gap(self):
        commit_failed = dict(commit="failed", joint="failed")
        failed = dict.fromkeys(p12.CRITERIA, "failed")
        experiments = [short(.25), *(short(rate, **commit_failed) for rate in (1, 2, 4)), short(8, **failed)]
        for rep in (1, 2):
            experiments.extend((long(.25, rep), long(1, rep), long(4, rep, **commit_failed)))

        result = bounds.summarize_bounds(experiments)
        self.required(result, 2, series="long", repetition=1)
        commit = result["steady"]["commit"]
        self.assertEqual(commit["status"], "pending")
        self.assertEqual(commit["first_unresolved_rps"], 2)
        self.assertEqual(commit["observed_first_failed_rps"], 4)
        self.assertIn({"rate": 2, "outcome": "missing", "repetitions": ["missing", "missing"],
                       "observed_failure": False}, commit["rates"])

        experiments.extend((long(2, 1), record(2, {}, series="long", rep=2, late=1)))
        self.required(bounds.summarize_bounds(experiments), 2, series="long", repetition=2, retry=True)
        experiments.append(long(2, 2))
        result = bounds.summarize_bounds(experiments)
        self.required(result, 8, series="long", repetition=1)
        commit = result["steady"]["commit"]
        self.assertEqual(commit["status"], "bracketed")
        self.assertEqual((commit["last_passed_rps"], commit["first_failed_rps"]), (2, 4))
        self.assertIsNone(commit["first_unresolved_rps"])

    def test_steady_search_moves_down_until_it_finds_an_adjacent_pass(self):
        failed = dict.fromkeys(p12.CRITERIA, "failed")
        experiments = [*(short(rate) for rate in (.25, 1, 2, 4)), short(8, **failed)]
        for rate in (4, 8, 2):
            self.required(bounds.summarize_bounds(experiments), rate, series="long", repetition=1)
            experiments.extend(long(rate, rep, **failed) for rep in (1, 2))

        result = bounds.summarize_bounds(experiments)
        self.required(result, 1, series="long", repetition=1)
        self.assertEqual(result["steady"]["materialization"]["status"], "pending")
        self.assertIsNone(result["steady"]["materialization"]["last_passed_rps"])

        result_with_pass = bounds.summarize_bounds([*experiments, long(1, 1), long(1, 2)])
        self.assertIsNone(result_with_pass["next"])
        materialization = result_with_pass["steady"]["materialization"]
        self.assertEqual(materialization["status"], "bracketed")
        self.assertEqual((materialization["last_passed_rps"], materialization["first_failed_rps"]), (1, 2))

        experiments.extend(long(1, rep, **failed) for rep in (1, 2))
        result = bounds.summarize_bounds(experiments)
        self.required(result, .25, series="long", repetition=1)
        self.assertEqual(result["steady"]["materialization"]["status"], "pending")
        experiments.extend(long(.25, rep, **failed) for rep in (1, 2))
        result = bounds.summarize_bounds(experiments)
        self.assertIsNone(result["next"])
        self.assertEqual(result["steady"]["materialization"]["status"], "no_passing_rate")
        self.assertEqual(result["steady"]["materialization"]["first_failed_rps"], .25)

    def test_last_tested_pass_only_supports_lower_bound(self):
        result = bounds.summarize_bounds([short(rate) for rate in bounds.RATES])
        self.required(result, 32, series="long", repetition=1)
        for limit in result["short"].values():
            self.assertEqual(limit["status"], "unbounded")
            self.assertEqual(limit["last_passed_rps"], 32)
            self.assertIsNone(limit["first_failed_rps"])


if __name__ == "__main__":
    unittest.main()
