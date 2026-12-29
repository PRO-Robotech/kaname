# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Verify the synthetic, direct grant used during the registration window."""

from contextlib import nullcontext
from copy import deepcopy
from importlib import import_module
from pathlib import Path
import sys
import unittest
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

KIND = Path(__file__).resolve().parents[3] / "operator" / "test" / "kind"
sys.path.insert(0, str(KIND))
direct = import_module("binding-direct")
IDS = {name: prefix + ("2" if name == "reader_id" else "1") * 17 for name, prefix in (
    ("account_id", "acc"), ("project_id", "prj"), ("role_id", "rol"), ("reader_id", "usr"), ("owner_id", "usr"))}
BINDING = "acb" + "3" * 17
PODS = {"a": 1, "b": 2, "c": 3}


def receipt():
    return {"status": "ACTIVE", "subjects": True, "matched": 1, "total": 1, "receipts": [
        {"generation": 2, "worker": "c", "finished_ns": 42, "attempts": [
            {"conflict": "snapshot"}, {"path": "global", "project_census": "target_v1", "project_coordinates": 2,
                                       "apply_phases": {"receipt_ns": 19, "commit_ns": 50}}]}]}


class DirectGrant(unittest.TestCase):
    def test_grant_and_revoke_across_replacement_use_real_wait_callbacks(self):
        entry = {**IDS, "owner_token": "synthetic-owner", "reader_token": "synthetic-reader", "body": {}}
        ns = direct.NS
        after = {"a": 1, "b": 2, "d": 4}
        record = {"recovered": True, "before": PODS, "after": after, "lost": "c",
                  "delete_started_at_ns": 4 * ns, "ready_at_ns": 5 * ns}
        row = receipt()
        row["receipts"][0]["finished_ns"] = 2 * ns + 1
        history = {"status": "REVOKED", "withdrawn": True, "subjects": True, "total": 1, "matched": 1,
                   "direct_fact": False}
        fronts = [Mock() for _ in PODS]
        pending = {**row, "receipts": []}
        site = Mock()
        site.wait_ready.return_value = PODS
        site.query.side_effect = [pending, row, row, history]
        with (
            TemporaryDirectory() as directory,
            patch.object(direct, "routes", side_effect=lambda *_: nullcontext((None, fronts, "same"))),
            patch.object(direct.fixture, "prepare", return_value=(None, [entry])),
            patch.object(direct, "observe") as observe,
            patch.object(direct.rights, "create", return_value={"id": BINDING}),
            patch.object(direct.rights, "operation", return_value=(None, direct.mixed.EMPTY_RECEIPT)),
            patch.object(direct.time, "time_ns", side_effect=[2 * ns, 3 * ns, 6 * ns, 7 * ns]),
            patch.object(direct.active.time, "sleep") as sleep,
        ):
            site.work = Path(directory)
            (site.work / "binding-start").write_text("1", encoding="ascii")
            direct.active.write(site.work / "binding-direct-go.json", True)
            direct.active.write(site.work / "binding-recovery.json", record)
            result = direct.run(site, None, "test")
            self.assertTrue(direct.active.read(site.work / "binding-direct-granted.json"))
        self.assertEqual(result["worker"], 3)
        self.assertEqual(result["live_contributions_after"], 0)
        self.assertEqual(result["historical_matches_after"], 1)
        self.assertEqual([call.args[-1] for call in observe.call_args_list],
                         ["DENIED", "ACTIVE", "ACTIVE", "REVOKED"])
        self.assertEqual(site.query.call_count, 4)
        first, second = site.query.call_args_list[:2]
        self.assertGreater(first.kwargs["deadline"], 0)
        self.assertEqual(first.kwargs["deadline"], second.kwargs["deadline"])
        sleep.assert_called_once_with(.5)

    def test_revoke_requires_preserved_history_and_no_live_direct_fact(self):
        row = {"status": "REVOKED", "withdrawn": True, "subjects": True, "total": 2, "matched": 1,
               "direct_fact": False}
        direct.verify_withdrawal(row, 2)
        for change in ({"withdrawn": False}, {"subjects": False}, {"direct_fact": True}, {"direct_fact": None},
                       {"matched": 0}, {"matched": True}, {"matched": 2}, {"total": 1}, {"status": "ACTIVE"}):
            with self.subTest(change=change), self.assertRaises(direct.Inconsistent):
                direct.verify_withdrawal({**row, **change}, 2)

    def test_typed_revoke_is_bound_to_the_same_user_and_project(self):
        typed = {**direct.mixed.grant_body(direct.binding_ids(IDS, BINDING)),
                 "@type": direct.mixed.BINDING_TYPE, "id": BINDING, "status": "REVOKED",
                 "grantedByUserId": IDS["owner_id"], "revokedByUserId": IDS["owner_id"],
                 "revokedAt": "2026-12-29T00:00:01Z", "revocationReason": "REVOCATION_REASON_REVOKE"}
        direct.revoke_result(typed, IDS, BINDING)
        for other in ({}, {"@type": direct.mixed.EMPTY_RECEIPT["@type"]}, {**typed, "id": "acb" + "6" * 17},
                      {**typed, "revokedByUserId": IDS["reader_id"]}, {**typed, "status": "ACTIVE"}):
            with self.subTest(other=other), self.assertRaises((direct.Inconsistent, direct.mixed.ProofFailed)):
                direct.revoke_result(other, IDS, BINDING)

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
