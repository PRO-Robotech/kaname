# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Validate one synthetic, published P12 measurement without a stand."""

from copy import deepcopy
from importlib import import_module
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from binding_probe_timing_test import FULL_ENTRY, GEN1_ENTRY, IDENTITY, attempt, digest

ROOT = Path(__file__).resolve().parents[3]
with patch.object(sys, "path", [str(ROOT / "operator/test/kind"), *sys.path]):
    p12 = import_module("binding_p12")
    debt = import_module("binding_p12_debt")
    stats = import_module("binding_probe_stats")
    verifier = import_module("binding_p12_verify")

MS, NS = stats.MS, stats.NS
START = 100 * NS
THREE = p12.Plan.parse("FULL/ArmNames/3/short/0.25/0")
FIRST = dict(expected_phase="first", repetition=0, size=1, seconds=1, rate=1, offset=0)
REPLACEMENT = dict(FIRST, expected_phase="replacement", offset=1)
WINDOW = dict(expected_phase="window", repetition=1, size=10, seconds=40, rate=.25, offset=2)


def _census(ordinal, outcome):
    row = dict.fromkeys(debt.COUNTS, 0) | dict.fromkeys(debt.FLAGS, False)
    row.update(ordinal=ordinal, outcome=outcome, operation_outcome=None)
    if outcome == "completed":
        row.update(dict.fromkeys(debt.FLAGS, True))
        row.update(bindings=1, operations=1, reconcile_rows=1, reconcile_ack=1,
                   audit_rows=1, audit_ack=1, work_rows=1, binding_events=2, operation_outcome="applied")
    elif outcome == "refused_without_effect":
        row.update(operations=1, operation_outcome="refused")
    return row


def _debt_report(outcomes):
    zero = {kind: {"depth": 0, "oldest_ms": 0} for kind in debt.DEBT_KINDS}
    return dict(complete=True, reason=None, rows=[_census(i, value) for i, value in enumerate(outcomes)],
                debt=zero, max_observed_debt=zero, unaccounted_operations=0, samples=1, elapsed_ms=4.0)


def _refusal_record(post, entry, binding, operation=None):
    record = {
        "binding_sha256": digest("binding", binding), "operation_sha256": "",
        "admission_send_ns": 0, "admission_end_ns": 0, "claim_ns": 0, "worker_ns": 0,
        "truncated": False, "attempts": None,
    }
    if operation:
        effect = attempt(post, check=False, entry=entry, begin=22, send=0, ack=37)
        effect.update(send_ns=0, effect_ns=0, effect=False, commit=False, audit=False, outbox=False)
        record.update(operation_sha256=digest("operation", operation),
                      admission_send_ns=post + 17 * MS, admission_end_ns=post + 18 * MS,
                      claim_ns=post + 20 * MS, worker_ns=post + 21 * MS,
                      attempts=[attempt(post, check=True, entry=entry, begin=1, send=14, ack=15), effect])
    return record


def _sample(ordinal, post, replicas, entry, variant, trace_refusal):
    row = dict(due=post, start=post, route=ordinal % replicas, gets=0, polls=0, binding_gets=0, errors={})
    binding = "acb" + f"{ordinal:017d}"
    operation = "iop" + f"{ordinal:017d}"
    if variant in ("synchronous_refusal", "synchronous_client_refusal"):
        error = "http_client" if variant == "synchronous_client_refusal" else "http_conflict"
        record = _refusal_record(post, entry, binding) if trace_refusal else None
        return dict(row, rejected=True, errors={"post": error}), {}, None, None, record, "no_admission"
    if variant == "terminal_refusal":
        row.update(admit=post + 25 * MS, settled=True, polls=1, errors={"receipt": "operation_rejected"})
        record = _refusal_record(post, entry, binding, operation) if trace_refusal else None
        return row, {}, None, operation, record, "refused_without_effect"

    primary_lower, primary_upper = {
        "pass": (46, 80), "failed": (81, 99), "straddles": (73, 90),
    }[variant]
    row.update(admit=post + 35 * MS, access=post + 112 * MS, receipt=post + 125 * MS,
               last_denied=post + 55 * MS, gets=2, polls=1, settled=True,
               binding_get=post + 115 * MS, binding_get_last_denied=post + 50 * MS, binding_gets=2)
    record = {
        "binding_sha256": digest("binding", binding), "operation_sha256": digest("operation", operation),
        "admission_send_ns": post + 17 * MS, "admission_end_ns": post + 18 * MS,
        "claim_ns": post + 20 * MS, "worker_ns": post + 21 * MS,
        "truncated": False,
        "attempts": [
            attempt(post, check=True, entry=entry, begin=1, send=14, ack=15),
            attempt(post, check=False, entry=entry, begin=22, send=45, ack=180),
        ],
    }
    state = {key: [post + lo * MS, post + hi * MS] for key, (lo, hi) in {
        "binding": (primary_lower - 4, primary_upper), "subject": (primary_lower, primary_upper + 2),
        "ledger": (20, 120), "object": (80, 98 if variant == "pass" else 103),
    }.items()}
    state["same_subject"] = True
    return row, state, binding, operation, record, "completed"


def _report(plan=THREE, plan_window=WINDOW, variants=None, refusal_records=()):
    phase, repeat = plan_window["expected_phase"], plan_window["repetition"]
    size, seconds, rate, offset = (plan_window[key] for key in ("size", "seconds", "rate", "offset"))
    _, dues, _ = stats.open_schedule(rate, size, window_ns=seconds * NS)
    variants = variants or {}
    entry = FULL_ENTRY if plan.mode == "FULL" else GEN1_ENTRY
    rows, states, bindings, operations, records, outcomes = zip(*[
        _sample(i, START + at, plan.replicas, entry, variants.get(i, "pass"), i in refusal_records)
        for i, at in enumerate(dues)
    ])
    evidence = p12.TimingCapture(None, (), max_records=size)
    evidence.records = [(row["route"], record) for row, record in zip(rows, records) if record is not None]
    evidence._check_coverage(evidence._expected(operations))
    evidence.clock_verified = True
    evidence.complete = evidence._failure is None
    evidence.reason = evidence._failure or "complete"
    identity = tuple(IDENTITY), "verified-versions"
    backend, joined = p12.backend_evidence(evidence, rows, bindings, operations, states,
                                          plan.mode, identity, identity)
    end = START + seconds * NS
    measured = stats.measure_step(rate=rate, window_start_ns=START, rows=rows, states=joined,
                                  replicas=plan.replicas, offered=size, strict_p12=True, window_ns=seconds * NS)
    if backend["complete"]:
        measured["p12"]["commit_evidence"] = "primary_intersect_driver"
    step = {
        **measured, "phase": phase, "repeat": repeat, "seconds": seconds, "size": size, "offset": offset,
        "resource_pods": [p12.fingerprint(i) for i in range(plan.replicas)],
        "receipt_ids_match": True, "monitor_samples": 15, "max_query_ms": 2.0,
        "debt_start": _debt_report(["empty"] * size), "debt_end": _debt_report(outcomes), "backend": backend,
        "resources": {"status": "observed", "topology": "stable",
                      "window": {"sending_start_ns": START, "sending_end_ns": end, "drain_observed_ns": end + NS}},
    }
    return json.loads(json.dumps(step, sort_keys=True, allow_nan=False))


class VerifyWindowTests(unittest.TestCase):
    def test_independent_primary_visibility_can_resolve_late_ack(self):
        report = _report()
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["backend"]["counts"]["commit_thresholds_ms"]["80"], {"straddles": 10})
        self.assertTrue(verifier.verify_window(report, plan=THREE, **WINDOW))

    def test_failure_and_straddling_are_preserved_for_each_criterion(self):
        for variant, status in (("failed", "failed"), ("straddles", "indeterminate")):
            with self.subTest(variant=variant):
                report = _report(variants={9: variant})
                self.assertEqual(report["status"], status)
                self.assertEqual(report["p12"]["criteria"]["materialization"]["status"], "passed")
                self.assertTrue(verifier.verify_window(report, plan=THREE, **WINDOW))

    def test_actual_phase_and_finite_plan(self):
        for plan, spec in (
            (THREE, FIRST), (THREE, REPLACEMENT),
            (THREE, dict(WINDOW, repetition=2, offset=12)),
            (p12.Plan.parse("Gen1/ArmAnchor/5/long/0.25/2"),
             dict(WINDOW, repetition=2, size=75, seconds=300)),
        ):
            with self.subTest(plan=plan, spec=spec):
                report = _report(plan, spec)
                self.assertTrue(verifier.verify_window(report, plan=plan, **spec))
        report = _report()
        for key, value in (
            ("expected_phase", "replacement"), ("repetition", 2), ("seconds", 41),
            ("size", 9), ("rate", 1), ("offset", True),
        ):
            with self.subTest(key=key):
                self.assertFalse(verifier.verify_window(report, plan=THREE, **(WINDOW | {key: value})))
        self.assertFalse(verifier.verify_window(report, plan=p12.Plan.parse("FULL/scale"), **WINDOW))

    def test_incomplete_or_inconsistent_evidence_cannot_grade_a_window(self):
        report = _report()
        changes = (
            (("receipt_ids_match",), False),
            (("resource_pods", 1), report["resource_pods"][0]),
            (("resources", "status"), "partial"),
            (("resources", "window", "sending_end_ns"), START),
            (("backend", "capture_complete"), False),
            (("backend", "authority_stable"), False),
            (("backend", "clock_verified"), False),
            (("backend", "slots", 3, "ordinal"), 4),
            (("backend", "slots", 4, "attempt_counts", "effect"), 0),
            (("backend", "slots", 2, "offsets_ns_from_post", "check_rollback_ack_ns"), 0),
            (("backend", "slots", 2, "primary_bounds_ns_from_post"), [999 * MS, 999 * MS]),
            (("backend", "slots", 1, "joined_bounds_ns_from_post"), [0, 1]),
            (("debt_start", "rows", 1, "audit_rows"), 1),
            (("debt_end", "rows", 5, "reconcile_ack"), 0),
            (("debt_end", "debt", "operations", "depth"), 1),
            (("p12", "requests", 1, "route"), 0),
            (("p12", "requests", 0, "due"), START + 1),
            (("p12", "requests", 9, "start"), START + 36 * NS + 11 * MS),
            (("p12", "requests", 9, "latency_bounds_ns_from_post", "ledger"), None),
            (("p12", "requests", 8, "joint"), "over"),
            (("p12", "schedule", "counts", "on_time"), 9),
            (("p12", "criteria", "commit", "thresholds_ms", "80", "within"), 9),
            (("p12", "criteria", "project_get", "status"), "failed"),
            (("routes", 0, "project_get"), 2),
            (("outcomes", "failed_rows"), False),
            (("status",), "failed"),
        )
        for path, value in changes:
            with self.subTest(path=path):
                changed = deepcopy(report)
                node = changed
                for key in path[:-1]:
                    node = node[key]
                node[path[-1]] = value
                self.assertFalse(verifier.verify_window(changed, plan=THREE, **WINDOW))
        for key in ("p12", "backend", "outcomes"):
            changed = deepcopy(report)
            del changed[key]
            self.assertFalse(verifier.verify_window(changed, plan=THREE, **WINDOW))

    def test_refusals_require_no_effect_and_preserve_successful_neighbours(self):
        for variants in (
            {0: "synchronous_refusal"},
            {2: "terminal_refusal"},
            {0: "synchronous_refusal", 4: "terminal_refusal"},
        ):
            with self.subTest(variants=variants):
                report = _report(variants=variants)
                self.assertEqual(report["status"], "failed")
                self.assertTrue(verifier.verify_window(report, plan=THREE, **WINDOW))
                changed = deepcopy(report)
                changed["debt_end"]["rows"][next(iter(variants))]["candidate_effect"] = True
                self.assertFalse(verifier.verify_window(changed, plan=THREE, **WINDOW))
                changed = deepcopy(report)
                changed["backend"]["slots"][9]["offsets_ns_from_post"].clear()
                self.assertFalse(verifier.verify_window(changed, plan=THREE, **WINDOW))
        rejected = _report(plan_window=FIRST, variants={0: "synchronous_refusal"})
        self.assertTrue(verifier.verify_window(rejected, plan=THREE, **FIRST))

    def test_refusal_timing_may_be_unlinked_in_complete_or_partial_capture(self):
        for spec, variants, traced, reason in (
            (WINDOW, {0: "synchronous_refusal"}, {0}, "complete"),
            (WINDOW, {2: "terminal_refusal"}, {2}, "complete"),
            (WINDOW, {0: "terminal_refusal", 2: "terminal_refusal"}, {2}, "operation_coverage"),
            (FIRST, {0: "synchronous_refusal"}, {0}, "operation_coverage"),
            (FIRST, {0: "terminal_refusal"}, {0}, "complete"),
        ):
            with self.subTest(spec=spec, variants=variants, reason=reason):
                report = _report(plan_window=spec, variants=variants, refusal_records=traced)
                self.assertEqual(report["backend"]["capture_reason"], reason)
                self.assertEqual(report["backend"]["counts"]["record_issues"], {"unlinked_record": 1})
                self.assertTrue(p12.confirmed_refusals(report))
                self.assertTrue(verifier.verify_window(report, plan=THREE, **spec))

    def test_unlinked_records_never_replace_missing_success_or_extra_records(self):
        report = _report(variants={0: "terminal_refusal"}, refusal_records={0})
        for change in ("extra", "omitted", "missing_success", "unrecognized_issue", "unexplained_coverage"):
            with self.subTest(change=change):
                changed = deepcopy(report)
                backend = changed["backend"]
                counts = backend["counts"]
                if change == "extra":
                    counts["records"] += 1
                    counts["record_issues"]["unlinked_record"] += 1
                elif change == "omitted":
                    counts["records"] -= 1
                    counts["record_issues"].clear()
                elif change == "missing_success":
                    backend["slots"][1] = {"ordinal": 1, "outcome": "missing_record"}
                    counts["record_issues"]["unlinked_record"] += 1
                    counts["slot_outcomes"].update(verified=8, missing_record=1)
                elif change == "unrecognized_issue":
                    counts["record_issues"]["unexpected_record"] = 1
                else:
                    backend.update(capture_complete=False, capture_reason="operation_coverage")
                self.assertFalse(verifier.verify_window(changed, plan=THREE, **WINDOW))

    def test_refusal_routes_that_leave_criteria_indeterminate_do_not_qualify(self):
        report = _report(variants={0: "synchronous_client_refusal"}, refusal_records={0})
        self.assertEqual(report["status"], "indeterminate")
        self.assertFalse(verifier.verify_window(report, plan=THREE, **WINDOW))

    def test_partial_report_is_kept_intact(self):
        report = _report(variants={1: "failed"})
        report["backend"]["counts"]["record_issues"]["unlinked_record"] = 1
        before = deepcopy(report)
        self.assertFalse(verifier.verify_window(report, plan=THREE, **WINDOW))
        self.assertEqual(report, before)


if __name__ == "__main__":
    unittest.main()
