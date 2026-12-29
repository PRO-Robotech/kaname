# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Verify the synthetic, direct grant used during the registration window."""

from copy import deepcopy
from importlib import import_module
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock

KIND = Path(__file__).resolve().parents[3] / "operator" / "test" / "kind"
sys.path.insert(0, str(KIND))
direct = import_module("binding-direct")
IDS = {name: prefix + "1" * 17 for name, prefix in (
    ("account_id", "acc"), ("project_id", "prj"), ("role_id", "rol"), ("reader_id", "usr"), ("owner_id", "usr"))}
BINDING = "acb" + "3" * 17
PODS = {"a": 1, "b": 2, "c": 3}


def receipt():
    return {"status": "ACTIVE", "subjects": True, "matched": 1, "receipts": [
        {"generation": 2, "worker": "c", "finished_ns": 42, "attempts": [
            {"conflict": "snapshot"}, {"path": "global", "project_census": "target_v1", "project_coordinates": 2,
                                       "apply_phases": {"receipt_ns": 19, "commit_ns": 50}}]}]}


class DirectGrant(unittest.TestCase):
    def test_finite_query_inputs(self):
        sql = direct.statement(IDS, BINDING)
        self.assertNotIn("$", sql)
        for identity in (BINDING, *IDS.values()):
            self.assertIn(identity, sql)
        for key in IDS:
            with self.subTest(field=key), self.assertRaises(direct.Inconsistent):
                direct.statement({**IDS, key: "unexpected"}, BINDING)
        with self.assertRaises(direct.Inconsistent):
            direct.statement(IDS, None)

    def test_exact_receipt_and_first_generation(self):
        self.assertIsNone(direct.exact_receipt({**receipt(), "receipts": []}, PODS, 41, 43))
        self.assertEqual(direct.exact_receipt(receipt(), PODS, 41, 43),
                         {"worker": 3, "coordinates": 2, "generation": 2, "snapshot_retries": 1, "attempts": 2})
        for change in (lambda row: row.update(status="REVOKED"), lambda row: row.update(matched=True),
                       lambda row: row.update(subjects=1), lambda row: row.update(matched=0),
                       lambda row: row["receipts"].append(deepcopy(row["receipts"][0])),
                       lambda row: row["receipts"][0].update(worker="d"),
                       lambda row: row["receipts"][0].update(generation=0),
                       lambda row: row["receipts"][0].update(finished_ns=43),
                       lambda row: row["receipts"][0].update(finished_ns=40)):
            row = receipt()
            change(row)
            with self.subTest(row=row), self.assertRaises(direct.Inconsistent):
                direct.exact_receipt(row, PODS, 41, 43)

    def test_distinguish_applied_and_conflicted_attempts(self):
        for change in (lambda a: a[-1].update(path="accounts"), lambda a: a[-1].update(project_coordinates=31),
                       lambda a: a[-1].update(project_census="scoped_v1"),
                       lambda a: a[-1].update(project_census="full_v3"), lambda a: a[-1].update(project_verifier="v5"),
                       lambda a: a[-1].update(skipped_apply=True), lambda a: a[-1].update(conflict="snapshot"),
                       lambda a: a[-1].update(failure="other"), lambda a: a[-1]["apply_phases"].pop("receipt_ns"),
                       lambda a: a[-1]["apply_phases"].update(commit_ns=False),
                       lambda a: a[-1]["apply_phases"].update(rollback_ns=0),
                       lambda a: a[0].update(apply_phases={"commit_ns": 1}), lambda a: a[0].update(project_coordinates=2),
                       lambda a: a[0].update(failure="other"), lambda a: a[0].pop("conflict"),
                       lambda a: a.__setitem__(slice(0, 1), [{"conflict": "snapshot"}]*4),
                       lambda a: a.__setitem__(slice(0, 1), [{"conflict": "clock"}]*3)):
            row = receipt()
            change(row["receipts"][0]["attempts"])
            with self.subTest(row=row), self.assertRaises(direct.Inconsistent):
                direct.exact_receipt(row, PODS, 41, 43)

    def test_replacement_preserves_exactly_two_replicas(self):
        record = {"recovered": True, "before": PODS, "after": {"a": 1, "b": 2, "d": 4}, "lost": "c"}
        self.assertEqual(direct.replacement(PODS, record), record["after"])
        for change in ({"after": PODS}, {"lost": "a"}, {"after": {"a": 1, "b": 2, "d": 3}},
                       {"after": {"a": 1, "b": 4, "d": 5}}, {"recovered": False}):
            with self.subTest(change=change), self.assertRaises(direct.Inconsistent):
                direct.replacement(PODS, {**record, **change})

    def test_no_transport_failure_counts_as_a_denial(self):
        entry = {**IDS, "owner_token": "synthetic-owner", "reader_token": "synthetic-reader"}
        project = {"id": IDS["project_id"], "accountId": IDS["account_id"]}
        for status in (200, 401, 429, 500, 503):
            fronts = [Mock() for _ in PODS]
            for i, front in enumerate(fronts):
                front.json.side_effect = [(200, project), (404, {"code": 5}) if i < 2 else (status, project)]
            with self.subTest(status=status), self.assertRaises(direct.rights.CheckFailed):
                direct.observe(fronts, entry, None, "DENIED")
