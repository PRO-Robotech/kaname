# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Exercise P12 preflight input, SQL contract and fail-closed aggregate checks."""

from collections import Counter
from copy import deepcopy
from importlib import import_module
from pathlib import Path
import re
import sys
import time
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
with patch.object(sys, "path", [str(ROOT / "operator/test/kind"), *sys.path]):
    preflight = import_module("binding_p12_preflight")


def make_entry(project_number=1, role_number=1, reader_number=2, *, owner_number=1):
    owner = f"usr{owner_number:017d}"
    account = f"acc{owner_number:017d}"
    reader = f"usr{reader_number:017d}"
    project = f"prj{project_number:017d}"
    role = f"rol{role_number:017d}"
    return {
        "owner_token": "synthetic-private-owner-input", "reader_token": "synthetic-private-reader-input",
        "owner_id": owner, "reader_id": reader, "account_id": account, "project_id": project, "role_id": role,
        "body": {
            "roleId": role, "scopeType": "iam.account", "scopeId": account,
            "subjects": [{"type": "SUBJECT_TYPE_USER", "id": reader}],
            "target": {"resources": {"resources": [{"type": "iam.project", "id": project}]}},
        },
    }


def make_rotation(total, arm):
    groups = [[101 + (2 * owner + offset) % 16 for offset in range(6)] for owner in range(8)]
    entries = []
    for project_start in range(0, total, 48):
        shift = (project_start // 48) % 6
        rotated = [group[shift:] + group[:shift] for group in groups]
        for readers in zip(*rotated, strict=True):
            for owner, reader in enumerate(readers):
                if len(entries) == total:
                    return entries
                project = 1 + owner + project_start // 6
                role = 1 + owner if arm == "ArmAnchor" else project
                entries.append(make_entry(project, role, reader, owner_number=8 - owner))
    return entries


class RotationTest(unittest.TestCase):
    def test_both_arms_across_all_plan_lengths(self):
        for arm in ("ArmAnchor", "ArmNames"):
            for total in (22, 32, 62, 77, 122, 242, 302, 482, 602, 962, 1202, 2402, 4802, 9602):
                with self.subTest(arm=arm, total=total):
                    self.assertIsNone(preflight.check_rotation(make_rotation(total, arm), arm))

    def test_rejects_swapped_cold_controls_and_other_slot_permutations(self):
        correct = make_rotation(9602, "ArmNames")
        boundary = preflight.BATCH_SIZE
        for first, second in ((0, 1), (0, 8), (1, 17), (21, 22), (16, 24), (47, 48),
                              (40, 48), (boundary - 1, boundary), (boundary - 8, boundary),
                              (9600, 9601)):
            with self.subTest(first=first, second=second):
                entries = correct.copy()
                entries[first], entries[second] = entries[second], entries[first]
                with self.assertRaises(preflight.PreflightError):
                    preflight.check_rotation(entries, "ArmNames")

    def test_rejects_a_project_without_its_scheduled_reader_shift(self):
        arm = "ArmAnchor"
        entries = make_rotation(62, arm)
        entry = make_entry(9, 1, 101, owner_number=8)
        entries[48] = entry
        with self.assertRaisesRegex(preflight.PreflightError, "recipient slot") as error:
            preflight.check_rotation(entries, arm)
        self.assertNotIn(entry["reader_id"], str(error.exception))

    def test_rejects_reused_project_and_roles_with_wrong_scope(self):
        for arm, project, role, reason in (
            ("ArmAnchor", 1, 1, "project slot"),
            ("ArmAnchor", 9, 9, "role slot"),
            ("ArmNames", 9, 1, "role slot"),
        ):
            with self.subTest(arm=arm, project=project, role=role):
                entries = make_rotation(62, arm)
                entries[48] = make_entry(project, role, 102, owner_number=8)
                with self.assertRaisesRegex(preflight.PreflightError, reason):
                    preflight.check_rotation(entries, arm)

    def test_rejects_wrong_account_or_duplicate_reader_in_the_first_round(self):
        arm = "ArmNames"
        for invalid, reason in (({"account_id": "acc00000000000000008"}, "distinct owners and accounts"),
                                ({"reader_id": "usr00000000000000101"}, "distinct recipients"),
                                ({"reader_id": "usr00000000000000006"}, "distinct owners and accounts")):
            with self.subTest(reason=reason):
                entries = make_rotation(22, arm)
                entries[1] = {**entries[1], **invalid}
                with self.assertRaisesRegex(preflight.PreflightError, reason):
                    preflight.check_rotation(entries, arm)

    def test_rejects_invalid_count_arm_and_identity_without_exposing_values(self):
        valid = make_rotation(22, "ArmAnchor")
        for entries, arm in ((valid[:-1], "ArmAnchor"), ([None] * 9603, "ArmNames"),
                             (valid, "synthetic-arm"), ([{"owner_id": "synthetic-id"}, *valid[1:]], "ArmAnchor")):
            with self.assertRaises(preflight.PreflightError) as error:
                preflight.check_rotation(entries, arm)
            self.assertNotIn("synthetic-", str(error.exception))


class Site:
    calls = 0

    def query(self, sql, *, deadline):
        self.sql = sql
        self.deadline = deadline
        self.calls += 1
        values = sql.split("VALUES ", 1)[1].split("\n), expected AS", 1)[0]
        self.rows = [
            tuple(re.findall(r"'([a-z0-9]+)'", line)) for line in values.splitlines()
        ]
        size = len(self.rows)
        return {
            "primary": True, "catalog": True, "pairs": size,
            **dict.fromkeys(("account", "people", "membership", "project", "role", "projection", "unused"), size),
        }


class PreflightTest(unittest.TestCase):
    def setUp(self):
        self.site = Site()
        self.deadline = time.monotonic() + 20

    def verify(self, entries, arm="ArmAnchor"):
        return preflight.verify_p12(self.site, entries, arm, deadline=self.deadline)

    def test_exact_profile_and_fingerprints_in_read_only_sql(self):
        entry = make_entry()
        for arm, text, fingerprint in (
            ("ArmAnchor", "anchor", "09bde0f532742c885d44f7cb9d5ddedaff6c52d0f577175bc41cc5bf671f5aa9"),
            ("ArmNames", "names", "89da66acc52c529f0caec7d4401817ac6f5a357cbfd012551f1a347bae92334f"),
        ):
            with self.subTest(arm=arm):
                result = self.verify([entry], arm)
                self.assertEqual(result, {
                    "arm": arm, "pairs": 1, "batches": 1, "owners": 1,
                    "readers": 1, "accounts": 1, "projects": 1, "roles": 1,
                })
                self.assertEqual(self.site.deadline, self.deadline)
                self.assertEqual(self.site.rows, [(
                    entry["owner_id"], entry["reader_id"], entry["account_id"], entry["project_id"],
                    entry["role_id"], fingerprint,
                )])
                sql = self.site.sql
                self.assertTrue(sql.startswith("BEGIN READ ONLY;\n"))
                self.assertTrue(sql.rstrip().endswith("COMMIT;"))
                self.assertNotRegex(sql.upper(), r"\b(INSERT|UPDATE|DELETE|TRUNCATE|ALTER|CREATE|LOCK)\b")
                self.assertIn(f"'{text}'::text AS arm", sql)
                self.assertNotIn("synthetic-private", sql)
                for predicate in (
                    "a.owner_user_id = e.owner_id", "NOT st.suspended", "u.invite_status = 'ACTIVE'",
                    "o.email_verified_at IS NOT NULL", "u.email_verified_at IS NOT NULL",
                    "m.account_id = e.account_id AND m.user_id = e.reader_id AND m.state = 'ACTIVE'",
                    "p.id = e.project_id AND p.account_id = e.account_id", "r.rules = jsonb_build_array(",
                    "r.permissions = jsonb_build_array(", "s.rule_fp = e.rule_fp", "s.resource_names = e.names",
                    's.verbs_by_type = \'{"iam.project":["get"]}\'::jsonb',
                    "role_selector_verbs_pending", "authority_role_access_label_rule",
                    "v.verb = 'get' AND v.per_object", "b.status IN ('ACTIVE', 'PENDING')",
                    "s.subject_type = 'user' AND s.subject_id = e.reader_id", "NOT pg_is_in_recovery()",
                ):
                    self.assertIn(predicate, sql)
                for key in ("account", "people", "membership", "project", "role", "projection", "unused"):
                    self.assertIn(f"'{key}', count(*) FILTER (WHERE {key})", sql)

    def test_all_9602_slots_are_passed_in_bounded_batches(self):
        entries = [make_entry(i // 16 + 1, i // 16 + 1, i % 16 + 2) for i in range(9602)]
        observed = Counter()
        batch_sizes = []
        original = self.site.query

        def check(sql, *, deadline):
            result = original(sql, deadline=deadline)
            self.assertEqual(deadline, self.deadline)
            batch_sizes.append(result["pairs"])
            observed.update((row[3], row[1]) for row in self.site.rows)
            return result

        with patch.object(self.site, "query", check):
            result = self.verify(iter(entries), "ArmNames")
        self.assertEqual(batch_sizes, [512] * 18 + [386])
        self.assertEqual(observed, Counter((e["project_id"], e["reader_id"]) for e in entries))
        self.assertEqual(result, {"arm": "ArmNames", "pairs": 9602, "batches": 19, "owners": 1, "readers": 16,
                                  "accounts": 1, "projects": 601, "roles": 601})

    def test_rejects_injection_duplicates_wrong_subject_and_wrong_target_before_query(self):
        bad_id = make_entry()
        bad_id["project_id"] = "prj' OR '1'='1"
        wrong_subject = make_entry()
        wrong_subject["body"]["subjects"][0]["id"] = wrong_subject["owner_id"]
        wrong_target = make_entry()
        wrong_target["body"]["target"] = {"allInScope": True}
        self_grant = make_entry(reader_number=1)
        altered_role = make_entry(project_number=2)
        for entries, arm in (
            ([bad_id], "ArmAnchor"), ([wrong_subject], "ArmAnchor"), ([wrong_target], "ArmAnchor"),
            ([self_grant], "ArmAnchor"), ([], "ArmNames"), ([make_entry()] * 2, "ArmAnchor"),
            ([make_entry(), altered_role], "ArmNames"), ([make_entry()], "ArmLabels"),
        ):
            with self.subTest(arm=arm, entries=len(entries)), self.assertRaises(preflight.PreflightError) as err:
                self.verify(entries, arm)
            self.assertNotIn("OR '1'", str(err.exception))
        self.assertEqual(self.site.calls, 0)

    def test_malformed_or_incomplete_aggregate_does_not_pass(self):
        good = self.site.query(preflight._statement(preflight._coordinates([make_entry()], "anchor")[0], "anchor"),
                               deadline=self.deadline)
        for key in ("account", "people", "membership", "project", "role", "projection", "unused"):
            with self.subTest(key=key):
                with patch.object(self.site, "query", return_value={**good, key: 0}):
                    with self.assertRaisesRegex(preflight.PreflightError, "all slots for " + key):
                        self.verify([make_entry()])
        for change in ({"primary": False}, {"catalog": False}, {"pairs": True}, {"people": True},
                       {"account": 2}, {"projection": -1}, {"raw_id": "private"}, {"unused": None}):
            with self.subTest(change=change):
                with patch.object(self.site, "query", return_value={**good, **change}):
                    with self.assertRaises(preflight.PreflightError) as err:
                        self.verify([make_entry()])
                self.assertNotIn("private", str(err.exception))

    def test_failed_tail_and_expired_budget_are_incomplete(self):
        entries = [make_entry(i + 1) for i in range(preflight.BATCH_SIZE + 1)]
        original = self.site.query

        def incomplete(sql, *, deadline):
            result = original(sql, deadline=deadline)
            return result if self.site.calls == 1 else {**result, "projection": 0}

        with patch.object(self.site, "query", incomplete):
            with self.assertRaisesRegex(preflight.PreflightError, "all slots for projection"):
                self.verify(entries)
        self.assertEqual(self.site.calls, 2)
        for ticks in ((21,), (1, 2, 21)):
            with patch.object(preflight.time, "monotonic", side_effect=ticks):
                with self.assertRaisesRegex(preflight.PreflightError, "deadline expired"):
                    preflight.verify_p12(self.site, [make_entry()], "ArmAnchor", deadline=20)

    def test_transport_failure_does_not_print_query_or_private_details(self):
        entry = make_entry()
        message = f"failure: {entry['owner_token']} {entry['owner_id']}"
        with patch.object(self.site, "query", side_effect=RuntimeError(message)):
            with self.assertRaisesRegex(preflight.PreflightError, "^P12 preflight database observation failed$") as err:
                self.verify([deepcopy(entry)], "ArmNames")
        self.assertIsNone(err.exception.__cause__)
        self.assertTrue(err.exception.__suppress_context__)


if __name__ == "__main__":
    unittest.main()
