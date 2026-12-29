#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Exercise the P12 binding debt observer without accessing a database."""

import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch


MODULE = Path(__file__).resolve().parents[3] / "operator/test/kind/binding_p12_debt.py"
SPEC = importlib.util.spec_from_file_location("binding_p12_debt", MODULE)
debt = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(debt)

BINDING = "acb" + "1" * 17
OPERATION = "iop" + "2" * 17
REFUSAL = "iop" + "3" * 17


def fixture(i=0):
    return {
        "project_id": f"prj{i:017}", "account_id": "acc" + "0" * 17, "role_id": "rol" + "1" * 17,
        "reader_id": "usr" + "8" * 17, "owner_id": "usr" + "7" * 17, "owner_token": "never-copy",
    }


def row(ordinal=0, **fields):
    return {"ordinal": ordinal, "operation_outcome": None,
            **dict.fromkeys(debt.COUNTS, 0), **dict.fromkeys(debt.FLAGS, False), **fields}


def applied(**fields):
    return row(**({"bindings": 1, "confirmed_binding": True, "candidate_effect": True, "operations": 1,
                   "operation_outcome": "applied", "own_contribution": True, "reconcile_rows": 1,
                   "reconcile_ack": 1, "audit_rows": 1, "audit_ack": 1, "binding_events": 1,
                   "work_rows": 1} | fields))


def snapshot(*rows, **fields):
    return {"primary": True, "unaccounted_operations": 0, "debt": {}, "rows": list(rows), **fields}


class DebtTest(unittest.TestCase):
    def setUp(self):
        self.clock = 100.0
        self.enterContext(patch.object(debt.time, "monotonic", side_effect=lambda: self.clock))
        self.enterContext(patch.object(debt.time, "sleep", side_effect=self.advance))
        self.site = Mock()

    def advance(self, seconds):
        self.clock += seconds

    def test_start_uses_read_only_and_only_validated_pairs(self):
        self.site.query.return_value = snapshot(row())
        evidence = debt.start_check(self.site, [fixture()], deadline=110)
        sql = self.site.query.call_args.args[0]
        self.assertTrue(evidence["complete"])
        self.assertEqual(evidence["rows"][0]["outcome"], "empty")
        self.assertEqual(evidence["debt"]["reconcile_delivery"], {"depth": 0, "oldest_ms": 0})
        self.assertEqual(self.site.query.call_args.kwargs, {"deadline": 110})
        self.assertTrue(sql.startswith("BEGIN READ ONLY;\n"))
        self.assertTrue(sql.endswith("\nCOMMIT;"))
        self.assertNotIn("never-copy", sql)
        self.assertNotIn("/* P12_PAIRS */", sql)
        self.assertIn(f"'{fixture()['project_id']}'", sql)

    def test_start_rejects_leftovers_even_without_pending_debt(self):
        self.site.query.return_value = snapshot(row(bindings=1, candidate_effect=True))
        evidence = debt.start_check(self.site, [fixture()], deadline=110)
        self.assertFalse(evidence["complete"])
        self.assertEqual(evidence["rows"][0]["outcome"], "preexisting")
        self.assertEqual(evidence["samples"], 1)

    def test_rejects_inconsistent_ids_before_query(self):
        for entries, bindings, operations in (
            ([dict(fixture(), project_id="'); invalid")], [BINDING], [OPERATION]),
            ([fixture(), fixture()], [BINDING, None], [OPERATION, None]),
            ([fixture(), fixture(1)], [BINDING, BINDING], [None, None]),
            ([fixture(), fixture(1)], [BINDING, None], [OPERATION, OPERATION]),
            ([fixture()], [BINDING], [OPERATION, None]),
            ([fixture()], [BINDING], [None]),
            ([fixture()], None, None),
        ):
            with self.subTest(entries=len(entries), bindings=bindings, operations=operations):
                evidence = debt.drain_check(self.site, entries, bindings, deadline=110, operation_ids=operations)
                self.assertEqual(evidence["reason"], "invalid_input")
        self.site.query.assert_not_called()

    def test_success_and_terminal_refusal_use_distinct_exact_operations(self):
        self.site.query.return_value = snapshot(applied(), row(1, operations=1, operation_outcome="refused"), row(2))
        evidence = debt.drain_check(self.site, [fixture(i) for i in range(3)], [BINDING, None, None],
                                   deadline=110, operation_ids=[OPERATION, REFUSAL, None])
        self.assertTrue(evidence["complete"])
        self.assertEqual([r["outcome"] for r in evidence["rows"]],
                         ["completed", "refused_without_effect", "no_admission"])
        sql = self.site.query.call_args.args[0]
        for identifier in (BINDING, OPERATION, REFUSAL):
            self.assertIn(f"'{identifier}'", sql)
            self.assertNotIn(identifier, json.dumps(evidence, allow_nan=False))

    def test_prior_operations_cannot_alias_current_or_escape_the_query(self):
        self.site.query.return_value = snapshot(row())
        for prior_ids in ([REFUSAL, REFUSAL], ["invalid';"]):
            evidence = debt.start_check(self.site, [fixture()], deadline=110, prior_operation_ids=prior_ids)
            self.assertEqual(evidence["reason"], "invalid_input")
        evidence = debt.drain_check(self.site, [fixture()], [BINDING], deadline=110,
                                   operation_ids=[OPERATION], prior_operation_ids=[OPERATION])
        self.assertEqual(evidence["reason"], "invalid_input")
        self.site.query.assert_not_called()
        evidence = debt.start_check(self.site, [fixture()], deadline=110, prior_operation_ids=[REFUSAL])
        self.assertTrue(evidence["complete"])
        sql = self.site.query.call_args.args[0]
        self.assertIn(f"ANY(ARRAY['{REFUSAL}']::text[])", sql)
        self.assertIn("a.target_id=o.resource_id", sql)
        self.assertNotIn(REFUSAL, json.dumps(evidence, allow_nan=False))

    def test_reading_pending_and_then_completed_records_depth_age_and_same_budget(self):
        self.site.query.side_effect = [
            snapshot(applied(reconcile_ack=0, pending_generations=2, binding_claims=1), debt={
                "binding_generations": [2, 25], "binding_claims": [1, 25], "reconcile_delivery": [1, 40],
            }),
            snapshot(applied()),
        ]
        evidence = debt.drain_check(self.site, [fixture()], [BINDING], deadline=110)
        self.assertTrue(evidence["complete"])
        self.assertEqual(evidence["samples"], 2)
        self.assertEqual(evidence["debt"]["binding_generations"]["depth"], 0)
        self.assertEqual(evidence["max_observed_debt"]["binding_generations"], {"depth": 2, "oldest_ms": 25})
        self.assertEqual([call.kwargs for call in self.site.query.call_args_list], [{"deadline": 110}] * 2)

    def test_no_receipt_does_not_hide_effect_or_unaccounted_operation(self):
        for observed, outcome in (
            (snapshot(row(candidate_effect=True)), "unexpected_effect"),
            (snapshot(row(reconcile_rows=1)), "unexpected_effect"),
            (snapshot(row(), unaccounted_operations=1), "incomplete"),
        ):
            self.site.query.return_value = observed
            evidence = debt.drain_check(self.site, [fixture()], [None], deadline=110)
            self.assertFalse(evidence["complete"])
            self.assertEqual(evidence["reason"], "unaccounted_work")
            self.assertEqual(evidence["rows"][0]["outcome"], outcome)

    def test_missing_receipts_and_pending_debt_fail_at_deadline(self):
        for observed, binding in (
            (snapshot(row()), None),
            (snapshot(applied(operations=0, operation_outcome=None)), BINDING),
            (snapshot(applied(operation_outcome="unverified")), BINDING),
            (snapshot(applied(audit_ack=0)), BINDING),
            (snapshot(applied(reconcile_ack=0)), BINDING),
            (snapshot(applied(own_contribution=False)), BINDING),
            (snapshot(applied(pending_binding_events=1), debt={"binding_event_ack": [1, 30]}), BINDING),
        ):
            self.site.query.return_value = observed
            evidence = debt.drain_check(self.site, [fixture()], [binding], deadline=self.clock + .2,
                                       operation_ids=[OPERATION])
            self.assertFalse(evidence["complete"])
            self.assertEqual(evidence["reason"], "deadline")
            self.assertEqual(evidence["rows"][0]["outcome"], "incomplete")
            self.assertEqual(evidence["samples"], 1)

    def test_preserves_last_snapshot_after_an_observation_failure(self):
        self.site.query.side_effect = [snapshot(applied(audit_ack=0), debt={"audit_claims": [1, 30]}),
                                       RuntimeError("private SQL")]
        evidence = debt.drain_check(self.site, [fixture()], [BINDING], deadline=102)
        self.assertFalse(evidence["complete"])
        self.assertEqual(evidence["reason"], "observation_failed")
        self.assertEqual(evidence["debt"]["audit_claims"], {"depth": 1, "oldest_ms": 30})
        self.assertEqual(evidence["samples"], 1)
        self.assertNotIn("private SQL", json.dumps(evidence, allow_nan=False))

    def test_bad_snapshot_and_late_complete_snapshot_fail_closed(self):
        for bad in (snapshot(row(), primary=False), snapshot(row(1)), snapshot(row(bindings=True)),
                    snapshot(row(), debt={"extra": [1, 1]}), snapshot(row(), debt={"audit_claims": [1, -1]})):
            self.site.query.return_value = bad
            evidence = debt.start_check(self.site, [fixture()], deadline=102)
            self.assertEqual(evidence["reason"], "observation_failed")
            self.assertIsNone(evidence["debt"])

        def late_query(_sql, *, deadline):
            self.clock = deadline
            return snapshot(applied())

        self.site.query.side_effect = late_query
        evidence = debt.drain_check(self.site, [fixture()], [BINDING], deadline=101)
        self.assertFalse(evidence["complete"])
        self.assertEqual(evidence["reason"], "deadline")
        self.assertEqual(evidence["rows"][0]["outcome"], "completed")


if __name__ == "__main__":
    unittest.main()
