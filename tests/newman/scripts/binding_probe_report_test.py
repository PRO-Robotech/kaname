# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Replay synthetic dispatches from the fixture generator to the rate grid."""

from copy import deepcopy
from dataclasses import asdict
from importlib import import_module
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import binding_probe_verify_test as samples
from binding_probe_p12_resources_test import resources
from binding_probe_topology_test import IMAGES, _fixture, p12

ROOT = Path(__file__).resolve().parents[3]
with patch.object(sys, "path", [str(ROOT / "operator/test/kind"), *sys.path]):
    capture = import_module("binding_p12_capture")
    reports = import_module("binding_p12_report")

SHA = "c" * 40
TRIAL = "FULL/ArmNames/3/short/0.25/0"
PIN = {"size": 100, "sha256": "d" * 64}


def _attempt(spec=TRIAL, index=1, *, variants=None, version=2):
    plan = p12.Plan.parse(spec)
    raw, _ = _fixture(plan, version)
    pair = [1, 1] if plan.mode == "Gen1" else [2, 2]
    raw.update(head_sha=SHA, run_id=index, attempt=1, plan=asdict(plan), status="scale_verified",
               stage="finished", supplemental=True, report_type="binding_p12", clock="monotonic_ns",
               database_limit_confirmed=False, installation=p12.fingerprint(("site", index)),
               postgres=dict(migrations=213, version=reports.PREFIX[0], migration_digest=reports.PREFIX[1],
                             server=160016, max=128, ordinary=125, fsync="on", sync="on", full_pages="on",
                             mode=pair, identity=p12.fingerprint(("primary", index)), model="f" * 64))
    entry = dict(sha=SHA, run_id=index, attempt=1, plan=spec, images=PIN.copy(), report=PIN.copy())
    if plan.windows:
        cohort = {"owners": 8, "readers": 16}
        if version == 3:
            cohort.update(readers_per_owner=6, memberships=48)
            projects = len({(i % 8, i // 48) for i in range(plan.total)})
            preflight = dict(owners=8, accounts=8, readers=16, projects=projects,
                             roles=projects if plan.arm == "ArmNames" else 8,
                             arm=plan.arm, batches=(plan.total + 511) // 512, pairs=plan.total)
        else:
            preflight = reports._cohort(plan, version)
        raw.update(cohort=cohort, prepared=plan.total, preflight=preflight)
        states = []
        for i, (step, slot) in enumerate(zip(raw["measurements"], reports.windows(plan), strict=True)):
            with patch.object(samples, "START", (i + 1) * 400 * samples.NS):
                step.update(samples._report(plan, slot, variants if i >= 2 else None))
            step["resource_pods"] = _fixture(plan, version)[0]["measurements"][i]["resource_pods"]
            window = step["resources"]["window"]
            step["resources"] = resources(plan.replicas, window, bindings=sum(
                item["outcome"] == "verified" for item in step["backend"]["slots"]))
            if version >= 2:
                step["drain_start_ns"] = window["sending_end_ns"]
            states.extend(1 if row["outcome"] == "completed" else None for row in step["debt_end"]["rows"])
        raw.update(revoked=states.count(1), without_grant=states.count(None))
        census = SimpleNamespace(ids=states, plan=plan, next_index=len(states), unsettled=[])
        raw["status"] = "observed" if p12.complete(census, raw) else "incomplete"
    return entry, raw


def _replay(*fixtures):
    manifest = {"format": 1, "releases": [{"sha": SHA, "migrations": 213}],
                "attempts": [entry for entry, _ in fixtures]}
    with patch.object(reports, "load_attempt", side_effect=[(IMAGES, raw) for _, raw in fixtures]):
        return reports.replay(ROOT, manifest)


def _limits(result):
    return next(item for item in result["limits"] if item["mode"] == "FULL"
                and item["arm"] == "ArmNames" and item["replicas"] == 3)


def _partial_attempt(gap, *, finished=False):
    sample = samples._sample
    ms = samples.MS
    check_coverage = capture.TimingCapture._check_coverage

    def capture_with_gap(observer, expected):
        if gap == "execution_missing":
            events = []
            for index, (route, final) in enumerate(observer.records):
                admission = dict(final, claim_ns=0, worker_ns=0, attempts=final["attempts"][:1])
                events.append((route, admission["admission_end_ns"], capture.ADMISSION, admission))
                if index != 0:
                    events.append((route, final["attempts"][-1]["end_ns"], capture.MESSAGE, final))
            observer.records = observer._paired_records(events)
        check_coverage(observer, expected)

    def observe(ordinal, post, replicas, entry, variant, trace_refusal):
        row, state, binding, operation, record, outcome = sample(
            ordinal, post, replicas, entry, variant, trace_refusal)
        if ordinal == 0 and gap == "unsent":
            row = {key: row[key] for key in ("due", "route")}
            row.update(gets=0, polls=0, errors={"post": "generator_capacity"})
            return row, {}, None, None, None, "no_admission"
        if record is not None:
            record["attempts"][-1]["end_ns"] = post + 80 * ms + (ordinal == 9)
        if ordinal == 0 and gap == "missing_record":
            record = None
        if ordinal == 0 and gap == "invalid_evidence":
            record["attempts"][-1]["outbox"] = False
        if ordinal == 7:
            state["ledger"] = [post + 200 * ms + 1, post + 210 * ms]
        if ordinal == 8:
            row["access"] = post + 200 * ms + 1
        if ordinal == 9 and gap == "missing_ledger":
            del state["ledger"]
        if ordinal == 9 and gap == "read_error":
            del row["access"]
            row["errors"]["read"] = "timeout"
        return row, state, binding, operation, record, outcome

    variants = {0: "synchronous_refusal"} if gap == "refusal" else None
    with (patch.object(samples, "_sample", side_effect=observe),
          patch.object(capture.TimingCapture, "_check_coverage", capture_with_gap)):
        fixture = _attempt(variants=variants)
    if not finished:
        fixture[1].update(stage="measurement", status="incomplete", failure="observation", restored=False)
    return fixture


class P12ReportTest(unittest.TestCase):
    def test_real_shapes_and_all_missing_combinations_are_explicit(self):
        result = _replay(_attempt("Gen1/scale", 2, version=1), _attempt("FULL/scale", 3), _attempt())
        self.assertFalse(result["database_limit_confirmed"])
        self.assertFalse(result["both_releases"])
        self.assertFalse(result["grid_complete"])
        self.assertEqual([item["verified"] for item in result["scales"]], [True, True])
        self.assertEqual(len(result["limits"]), 12)
        slot = _limits(result)
        self.assertEqual(slot["indices"], [2])
        self.assertEqual(slot["next"], {"series": "short", "rate": 1, "repetition": 0, "retry": False})
        self.assertEqual(slot["short"]["commit"]["last_passed_rps"], .25)
        self.assertEqual(len(result["attempts"][2]["evidence"]["route_pods"]), 4)
        self.assertEqual(result["attempts"][2]["stage"], "finished")

    def test_measurements_at_the_threshold_and_failures_cannot_disappear_on_retry(self):
        bad = _attempt(variants={9: "failed"})
        ok = _attempt(index=2)
        with self.assertRaises(ValueError):
            _replay(bad, ok)
        ok[0]["retry_reason"] = "reproduction"
        result = _limits(_replay(bad, ok))
        self.assertEqual(result["short"]["commit"]["first_failed_rps"], .25)
        self.assertIsNone(result["short"]["commit"]["last_passed_rps"])
        self.assertEqual(result["short"]["materialization"]["last_passed_rps"], .25)
        self.assertEqual(result["indices"], [0, 1])
        self.assertEqual(result["next"]["rate"], 1)
        ambiguous = _limits(_replay(_attempt(variants={9: "straddles"})))
        self.assertEqual(ambiguous["next"]["rate"], .25)
        self.assertTrue(ambiguous["next"]["retry"])

    def test_invalid_provenance_or_missing_post_invalidates_the_report(self):
        seed = _attempt()
        for field, value in (
            ("head_sha", "a" * 40), ("run_id", 2), ("attempt", True), ("report_type", "binding_creation"),
            ("clock", "utc"), ("plan.arm", "ArmAnchor"), ("postgres.mode", [1, 1]),
            ("postgres.migrations", 214), ("postgres.version", 1), ("postgres.migration_digest", "f" * 64),
            ("postgres.max", 100), ("postgres.ordinary", 113), ("postgres.fsync", "off"),
            ("postgres.server", 170000), ("preflight.pairs", 21), ("preflight.readers", 9),
            ("revoked", 21), ("without_grant", 1), ("restored", False), ("database_limit_confirmed", True),
            ("criterion_coverage.commit.complete", False), ("status", "incomplete"),
        ):
            entry, raw = deepcopy(seed)
            parent, _, key = field.rpartition(".")
            target = raw
            for part in parent.split(".") if parent else ():
                target = target[part]
            target[key] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "invalid P12 evidence"):
                _replay((entry, raw))
        for mutation in ("truncate", "substitute", "overlap"):
            entry, raw = deepcopy(seed)
            steps = raw["measurements"]
            if mutation == "truncate":
                steps[-1]["p12"]["requests"].pop()
            elif mutation == "substitute":
                steps[1]["route_pods"].reverse()
            else:
                steps[-1]["resources"]["window"]["sending_start_ns"] = 0
            with self.subTest(mutation), self.assertRaises(ValueError):
                _replay((entry, raw))

    def test_attempt_identity_and_stands_are_unique(self):
        first = _attempt()
        with self.assertRaises(ValueError):
            _replay()
        with self.assertRaises(ValueError):
            _replay(first, first)
        for field in ("installation", "primary"):
            entry, raw = _attempt(index=2)
            entry["retry_reason"] = "reproduction"
            if field == "primary":
                raw["postgres"]["identity"] = first[1]["postgres"]["identity"]
            else:
                raw[field] = first[1][field]
            with self.subTest(field=field), self.assertRaises(ValueError):
                _replay(first, (entry, raw))
        entry, raw = _attempt(index=3)
        entry.update(attempt=2, retry_reason="cleanup")
        raw["attempt"] = 2
        with self.assertRaises(ValueError):
            _replay(first, (entry, raw))

    def test_setup_failure_remains_on_record_and_does_not_count_as_an_observation(self):
        entry, raw = _attempt()
        raw.update(stage="setup", failure="setup_time", status="incomplete", restored=False)
        result = _replay((entry, raw))
        self.assertFalse(result["attempts"][0]["eligible"])
        self.assertNotIn("partial_observations", result["attempts"][0])
        self.assertIsNone(_limits(result)["short"]["joint"]["last_passed_rps"])
        second = _attempt(index=2)
        second[0]["retry_reason"] = "setup"
        recovered = _replay((entry, raw), second)
        self.assertEqual([trial["eligible"] for trial in recovered["attempts"]], [False, True])
        self.assertEqual(_limits(recovered)["short"]["joint"]["last_passed_rps"], .25)

    def test_finished_incomplete_sampler_is_retained_without_a_passing_rate(self):
        first = _attempt()
        raw = first[1]
        raw["measurements"][-1]["resources"]["status"] = "partial"
        raw["status"] = "incomplete"
        for item in raw["criterion_coverage"].values():
            item["outcomes"][-1] = "invalid"
            item["complete"] = False
        attempt = _replay(first)["attempts"][0]
        self.assertFalse(attempt["eligible"])
        self.assertEqual(len(attempt["partial_observations"]), 4)
        repeat = _attempt(index=2)
        repeat[0]["retry_reason"] = "observation"
        result = _replay(first, repeat)
        self.assertEqual([trial["eligible"] for trial in result["attempts"]], [False, True])
        self.assertEqual(_limits(result)["short"]["joint"]["last_passed_rps"], .25)

    def test_interrupted_series_replays_primary_sample_with_a_late_and_an_unsent_post(self):
        entry, raw = _attempt(version=3)
        plan = p12.Plan.parse(entry["plan"])
        raw.update(stage="measurement", status="incomplete", failure="experiment_failed", restored=False)
        raw["topology"].pop()
        raw["measurements"].pop()
        step = raw["measurements"][-1]
        start = step["p12"]["schedule"]["window_start_ns"]
        duration, offsets, _ = samples.stats.open_schedule(plan.rate, step["size"], step["seconds"] * samples.NS)
        rows, states = [], []
        for index, offset in enumerate(offsets):
            due = start + offset
            post = due + (11 * samples.MS if index == 9 else 0)
            row, state, *_ = samples._sample(index, post, plan.replicas, samples.FULL_ENTRY,
                                             "failed" if index == 9 else "pass", False)
            row["due"] = due
            if index == 8:
                row = dict(due=due, route=index % plan.replicas, gets=0, polls=0,
                           errors={"post": "generator_capacity"})
                state = {}
            rows.append(row)
            states.append(state)
        step.update(samples.stats.measure_step(rate=plan.rate, window_start_ns=start, rows=rows, states=states,
                                               replicas=plan.replicas, offered=step["size"], strict_p12=True,
                                               window_ns=duration))
        del step["resources"], step["backend"], step["debt_end"], step["receipt_ids_match"]
        step["outcomes"]["private"] = "unpublished-data"
        result = _replay((entry, raw))
        attempt = result["attempts"][0]
        self.assertFalse(attempt["eligible"])
        self.assertIsNone(attempt["evidence"])
        window = attempt["partial_observations"][-1]
        self.assertEqual(window["commit_evidence"], "primary_visibility_interval")
        self.assertEqual((window["repeat"], window["schedule"]["late"], window["schedule"]["unsent"]), (1, 1, 1))
        self.assertEqual(window["thresholds_ms"]["commit"]["80"],
                         {"within": 8, "over": 1, "straddles": 0, "missing": 1})
        self.assertNotIn("unpublished-data", repr(result))
        limits = _limits(result)
        self.assertIsNone(limits["short"]["commit"]["first_failed_rps"])
        self.assertIsNone(limits["short"]["commit"]["last_passed_rps"])
        self.assertEqual(limits["next"], {"series": "short", "rate": .25, "repetition": 0, "retry": True})

    def test_partial_measurement_rejects_unverified_routes_and_counts(self):
        for change in ("route", "ordinal", "count", "overlap", "window_shape", "replacement"):
            entry, raw = _attempt(variants={9: "failed"})
            raw.update(stage="measurement", status="incomplete", failure="cleanup_time")
            steps = raw["measurements"]
            step = steps[-1]
            if change == "route":
                step["route_pods"].reverse()
            elif change == "ordinal":
                step["p12"]["requests"][-1]["ordinal"] = 0
            elif change == "count":
                step["p12"]["criteria"]["commit"]["thresholds_ms"]["80"]["over"] = 100
            elif change == "overlap":
                steps[-2]["resources"]["window"]["drain_observed_ns"] = step["p12"]["schedule"]["window_start_ns"]
                # Keep the previous drain bracket consistent with its local start.
                steps[-2]["drain_start_ns"] = steps[-2]["resources"]["window"]["drain_observed_ns"] - samples.NS
            elif change == "window_shape":
                steps[-1] = None
            else:
                raw["topology"][2]["revision"] = "a" * 64
            with self.subTest(change=change):
                result = _replay((entry, raw))
                observed = result["attempts"][0]["partial_observations"]
                expected = [("first", 0), ("replacement", 0), ("window", 1)]
                self.assertEqual([(window["phase"], window["repeat"]) for window in observed],
                                 expected[:1] if change == "replacement" else expected)

    def test_partial_window_keeps_verified_ack_get_response_and_own_contribution(self):
        for gap in ("refusal", "unsent", "missing_record", "invalid_evidence", "execution_missing"):
            with self.subTest(gap=gap):
                fixture = _partial_attempt(gap)
                if gap in ("invalid_evidence", "execution_missing"):
                    backend = fixture[1]["measurements"][-1]["backend"]
                    self.assertEqual(backend["counts"]["records"], 10)
                    self.assertEqual(backend["counts"]["slot_outcomes"], {"verified": 9, "invalid_evidence": 1})
                    self.assertEqual(backend["capture_reason"],
                                     "complete" if gap == "invalid_evidence" else "execution_missing")
                result = _replay(fixture)
                attempt = result["attempts"][0]
                self.assertFalse(attempt["eligible"])
                window = attempt["partial_observations"][-1]
                self.assertEqual(window["commit_evidence"], "primary_visibility_interval")
                self.assertEqual(window["thresholds_ms"]["commit"]["80"]["over"], 0)
                self.assertEqual(window["thresholds_ms"]["project_get"]["200"]["over"], 0)
                latency = window["latency_thresholds_ms"]
                self.assertEqual(latency["commit_ack"]["80"],
                                 {"within": 8, "over": 1, "straddles": 0, "missing": 1})
                rights_missing = int(gap in ("refusal", "unsent"))
                for criterion in ("project_get_response", "own_v_get"):
                    self.assertEqual(latency[criterion]["200"],
                                     {"within": 9 - rights_missing, "over": 1, "straddles": 0,
                                      "missing": rights_missing})
                self.assertEqual(latency["joint"]["80/200"]["over"], 3)
                for grid in (_limits(result), _limits(result)["latency"]):
                    for criterion in grid["short"].values():
                        self.assertIsNone(criterion["last_passed_rps"])
                        self.assertIsNone(criterion["first_failed_rps"])

    def test_partial_window_preserves_rights_without_verified_driver_evidence(self):
        fixture = _partial_attempt("refusal")
        for defect in ("absent", "clock", "ordinal", "counts", "offset"):
            with self.subTest(defect=defect):
                entry, raw = deepcopy(fixture)
                step = raw["measurements"][-1]
                backend = step["backend"]
                if defect == "absent":
                    del step["backend"]
                elif defect == "clock":
                    backend["clock_verified"] = False
                elif defect == "ordinal":
                    backend["slots"][-1]["ordinal"] = 0
                elif defect == "counts":
                    backend["counts"]["records"] += 1
                else:
                    backend["slots"][-1]["offsets_ns_from_post"]["effect_commit_ack_ns"] += 1
                window = _replay((entry, raw))["attempts"][0]["partial_observations"][-1]
                latency = window["latency_thresholds_ms"]
                self.assertEqual(latency["commit_ack"]["80"],
                                 {"within": 8 if defect == "offset" else 0, "over": 0, "straddles": 0,
                                  "missing": 2 if defect == "offset" else 10})
                self.assertEqual(latency["project_get_response"]["200"]["over"], 1)
                self.assertEqual(latency["own_v_get"]["200"]["over"], 1)

    def test_driver_join_survives_missing_rights_on_the_same_post(self):
        for gap, finished in (("missing_ledger", False), ("read_error", False), ("read_error", True)):
            with self.subTest(gap=gap, finished=finished):
                fixture = _partial_attempt(gap, finished=finished)
                raw = fixture[1]
                step = raw["measurements"][-1]
                plan = p12.Plan.parse(fixture[0]["plan"])
                self.assertTrue(step["backend"]["complete"])
                self.assertEqual(step["p12"]["commit_evidence"], "primary_intersect_driver")
                self.assertFalse(reports.verify_window(step, plan=plan, **list(reports.windows(plan))[-1]))
                if finished:
                    self.assertEqual(raw["status"], "incomplete")
                    self.assertEqual(raw["criterion_coverage"]["joint"]["outcomes"][-1], "indeterminate")

                result = _replay(fixture)
                attempt = result["attempts"][0]
                self.assertFalse(attempt["eligible"])
                window = attempt["partial_observations"][-1]
                self.assertEqual((window["phase"], window["repeat"]), ("window", 2))
                self.assertEqual(window["commit_evidence"], "primary_intersect_driver")
                latency = window["latency_thresholds_ms"]
                for criterion, missing in (("commit_ack", 0), ("project_get_response", int(gap == "read_error")),
                                           ("own_v_get", int(gap == "missing_ledger"))):
                    target = "80" if criterion == "commit_ack" else "200"
                    self.assertEqual(latency[criterion][target],
                                     {"within": 9 - missing, "over": 1, "straddles": 0, "missing": missing})

    def test_finished_incomplete_rights_require_consistent_full_measurement(self):
        fixture = _partial_attempt("read_error", finished=True)
        fixture[1]["measurements"][-1]["stages"]["offered"]["observed"] += 1
        with self.assertRaisesRegex(ValueError, "invalid P12 evidence"):
            _replay(fixture)

    def test_partial_driver_join_rejects_missing_or_inconsistent_ack_proof(self):
        fixture = _partial_attempt("read_error")
        for defect in ("missing", "join"):
            with self.subTest(defect=defect):
                entry, raw = deepcopy(fixture)
                slots = raw["measurements"][-1]["backend"]["slots"]
                if defect == "missing":
                    slots.pop()
                else:
                    slots[-1]["joined_bounds_ns_from_post"][0] += 1
                observed = _replay((entry, raw))["attempts"][0]["partial_observations"]
                self.assertEqual([(window["phase"], window["repeat"]) for window in observed],
                                 [("first", 0), ("replacement", 0), ("window", 1)])

    def test_different_reader_distributions_cannot_share_the_same_grid(self):
        old = _attempt(version=1)
        self.assertEqual(old[1]["preflight"]["readers"], 9)
        self.assertEqual(_limits(_replay(old))["short"]["joint"]["last_passed_rps"], .25)
        for first, second in ((1, 2), (1, 3), (2, 3)):
            new = _attempt(index=2, version=second)
            new[0]["retry_reason"] = "reproduction"
            with self.subTest(first=first, second=second), self.assertRaises(ValueError):
                _replay(_attempt(version=first), new)

    def test_missing_drain_or_false_primary_budget_cannot_pass(self):
        for version in (2, 3):
            for field in ("clock", "sessions"):
                entry, raw = _attempt(version=version)
                step = raw["measurements"][-1]
                if field == "clock":
                    del step["drain_start_ns"]
                else:
                    raw["postgres"]["ordinary"] = 114
                with self.subTest(version=version, field=field), self.assertRaises(ValueError):
                    _replay((entry, raw))

    def test_v3_replays_six_readers_per_project_and_roles_for_both_arms(self):
        for arm, roles in (("ArmAnchor", 8), ("ArmNames", 16)):
            attempt = _attempt(f"FULL/{arm}/3/short/2/0", version=3)
            preflight = attempt[1]["preflight"]
            with self.subTest(arm=arm):
                self.assertEqual(preflight["pairs"], 62)
                self.assertEqual((preflight["projects"], preflight["roles"]), (16, roles))
                self.assertTrue(_replay(attempt)["attempts"][0]["eligible"])

    def test_v3_rejects_legacy_counts_and_inexact_cohort(self):
        spec = "FULL/ArmNames/3/short/2/0"
        seed = _attempt(spec, version=3)
        legacy = _attempt(spec, version=2)[1]
        for field, value in (
            ("cohort", legacy["cohort"]),
            ("cohort", dict(seed[1]["cohort"], readers_per_owner=16, memberships=128)),
            ("cohort", dict(seed[1]["cohort"], memberships=48.0)),
            ("cohort", dict(seed[1]["cohort"], accounts=8)),
            ("preflight", legacy["preflight"]),
            ("preflight", dict(seed[1]["preflight"], roles=8)),
        ):
            entry, raw = deepcopy(seed)
            raw[field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                _replay((entry, raw))
        for field in ("cohort", "prepared", "preflight"):
            entry, raw = deepcopy(seed)
            del raw[field]
            with self.subTest(missing=field), self.assertRaises(ValueError):
                _replay((entry, raw))

    def test_scale_reports_can_use_a_different_schema_and_have_no_measurement_fields(self):
        scale = _attempt("FULL/scale", index=2, version=3)
        legacy = _attempt(version=2)
        result = _replay(scale, legacy)
        self.assertTrue(all(item["eligible"] for item in result["attempts"]))
        for field in ("cohort", "prepared", "preflight", "criterion_coverage"):
            entry, raw = deepcopy(scale)
            raw[field] = None
            with self.subTest(field=field), self.assertRaises(ValueError):
                _replay((entry, raw))

    def test_long_requires_both_repetitions_and_cannot_replace_short(self):
        trial = "FULL/ArmNames/3/long/0.25/"
        result = _replay(_attempt(trial + "1", 5), _attempt(trial + "2", 6))
        self.assertEqual(_limits(result)["next"]["series"], "short")
        self.assertFalse(result["grid_complete"])
        self.assertEqual([step["repetition"] for step in _limits(result)["attempts"]], [1, 2])


if __name__ == "__main__":
    unittest.main()
