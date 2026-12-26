#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Positive and rejecting witnesses for the AA-11 drain gate."""

from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


SCRIPT = Path(__file__).resolve().parents[3] / "operator" / "test" / "kind" / "binding-drain.py"
SPEC = spec_from_file_location("binding_drain", SCRIPT)
drain = module_from_spec(SPEC)
SPEC.loader.exec_module(drain)
A, B, C = ("acb" + s * 17 for s in "abc")
SUBJECT = "user:usr" + "a" * 17
PROJECT = "prj" + "a" * 17
PROBE_PROJECT = "prj" + "b" * 17
PROBE_READER = "usr" + "b" * 17
ACCOUNT = "acc" + "b" * 17
POD = "kaname-api-test-final"
OTHER = "kaname-api-test-foreign"
INSTALLATION = "10000000-0000-0000-0000-000000000001"
POD_UID = "10000000-0000-0000-0000-000000000002"
CLOCK = ["10000000-0000-0000-0000-000000000003", 42]
RUN = "abcdef012345"
DB = ["4612345678901234567", 1, 100 * drain.NS, 17342, "kaname", False]
READY = 900 * drain.NS
AT = 10_000 * drain.NS
DEFAULT_OBSERVATION = object()
DELETION = dict(binding=B, project=PROBE_PROJECT, reader=PROBE_READER, original_event=12, original_generation=2, original_ns=AT-100,
                delete_event=13, delete_ns=AT-2, recheck_generation=3, recheck_ns=AT-1)


def project_projection(binding):
    project_id = "prj" + binding[3:]
    project = f"project:{project_id}"
    return dict(role=drain.ADMIN, scope_type="project", scope=project_id, fixture="admin", fixture_valid=True, direct_relation="",
                subject=SUBJECT, subjects=[SUBJECT], fact_mismatches=0,
                content=[["iam.project", project_id, ["admin", "v_delete", "v_get", "v_list"]]],
                tuples=[[SUBJECT, "admin", project, "binding", "", ""],
                        [project, "project", f"iam_access_binding:{binding}", "binding", "", ""],
                        [SUBJECT, "admin", project, "member", "iam.project", project_id],
                        [SUBJECT, "v_delete", project, "member", "iam.project", project_id],
                        [SUBJECT, "v_get", project, "member", "iam.project", project_id],
                        [SUBJECT, "v_list", project, "member", "iam.project", project_id]],
                members=[[drain.ADMIN, "scope_self", "iam.project", project_id, "ACTIVE"],
                         [drain.ADMIN, drain.WILDCARD_RULE, "iam.project", project_id, "ACTIVE"]])


class BindingDrainTest(unittest.TestCase):
    def setUp(self):
        self.snapshot = dict(run=RUN, installation=INSTALLATION, installation_generation=5, pod=[POD, POD_UID],
                             clock=CLOCK, ready_ns=READY, capture_ns=READY+1, db=DB, db_at_ns=AT,
                             pairs=[[A, 4, "active", False], [A, 5, "active", True], [B, 2, "deleted", True]],
                             events=[[A, 11, 5], [B, 12, 2]], deletion=None)
        deleted = dict(role=None, scope_type=None, scope=None, fixture=None, fixture_valid=True, direct_relation=None,
                       subject=None, subjects=[], content=[], tuples=[], members=[], fact_mismatches=0)
        self.observation = dict(db=DB.copy(), at_ns=AT+20, orphan_observations=0,
                                catalog={"iam.project": "project", "iam.account": "account"},
                                projection=[[A, project_projection(A)], [B, deleted]],
                                work=[[A, 6, 6, 0, "converged", "active"],
                                      [B, 3, 3, 0, None, "deleted"]],
                                events=[[A, 11, 5, True, "51"], [B, 12, 2, True, "23"]],
                                receipts=[[A, 4, 5, "converged", POD, AT-2, AT+9, "51", 1, 1],
                                          [A, 6, 6, "converged", POD, AT+10, AT+11, "52", 1, 1],
                                          [B, 2, 2, "deferred", OTHER, AT-4, AT-1, "22", 1, 1],
                                          [B, 3, 3, "converged", POD, AT+1, AT+9, "23", 1, 1]])

    def add_deletion(self):
        self.snapshot["deletion"] = DELETION.copy()
        self.snapshot["pairs"].append([B, 3, "deleted", False])
        self.observation["deletion"] = dict(
            outbox=[["iam.accessBinding", B, "mirror.upsert", 12, AT-100, AT-99],
                    ["iam.accessBinding", B, "mirror.delete", 13, AT-2, AT+15]],
            delete_attempt=False, residue=False, coordinate_valid=True, reader_fact=False,
        )

    def reconcile(self, observation=DEFAULT_OBSERVATION):
        pairs, events = drain.validate_snapshot(self.snapshot)
        if observation is DEFAULT_OBSERVATION:
            observation = self.observation
        # The report-level fixture extends the generation population using C.
        # Supply that fixture's observed coordinates independently of its ACK.
        if any(binding == C for binding, _ in pairs):
            observation = observation | {
                "work": [row[:6] if row[0] == C else row for row in observation["work"]],
                "projection": [*observation["projection"], [C, project_projection(C)]],
            }
        return drain.check_pairs(self.snapshot, pairs, events, observation)

    def test_exact_and_deferred_pairs_use_their_own_outcomes(self):
        result = self.reconcile()
        self.assertEqual(result["initial_pairs"], 3)
        self.assertEqual(result["before_scale_debt_pairs"], 2)
        self.assertEqual(result["closed_pairs"], 3)
        self.assertEqual(result["direct_pairs"], 2)
        self.assertEqual(result["deferred_pairs"], 1)
        self.assertEqual(result["deleted_initial_pairs"], result["deleted_closed_pairs"])
        self.assertEqual(result["initial_events"], result["closed_events"])
        public = drain.validate_public({**result, "snapshot_delay_ns": 1, "elapsed_ns": 22, "budget_seconds": 1200})
        for private in (A, B, POD, OTHER, INSTALLATION, RUN):
            self.assertNotIn(private, json.dumps(public))

    def test_generation_counts_or_unrelated_periodic_receipts_do_not_cover_a_gap(self):
        self.observation["receipts"].pop(0)
        with self.assertRaisesRegex(drain.DrainRejected, "skipped a drain generation"):
            self.reconcile()

    def test_repeated_and_overlapping_receipts_are_rejected(self):
        extra = self.observation["receipts"][0]
        self.observation["receipts"].append(extra.copy())
        with self.assertRaisesRegex(drain.DrainRejected, "Repeated drain receipt"):
            self.reconcile()
        self.observation["receipts"].pop()
        self.observation["receipts"][1][1] = 5
        with self.assertRaisesRegex(drain.DrainRejected, "Repeated coverage"):
            self.reconcile()

    def test_receipt_cannot_borrow_an_observation_or_worker(self):
        for total, matching in ((0, 0), (2, 1), (1, 0), (2, 2), (True, 1)):
            with self.subTest(total=total, matching=matching):
                observation = deepcopy(self.observation)
                observation["receipts"][0][-2:] = [total, matching]
                with self.assertRaises(drain.DrainRejected):
                    self.reconcile(observation)
        self.observation["receipts"][0][4] = OTHER
        with self.assertRaisesRegex(drain.DrainRejected, "Foreign worker"):
            self.reconcile()

    def test_stray_terminal_observation_rejected(self):
        self.observation["orphan_observations"] = 1
        with self.assertRaisesRegex(drain.DrainRejected, "no matching receipt"):
            self.reconcile()

    def test_deferred_without_frozen_event_stays_open(self):
        self.snapshot["events"].pop()
        self.observation["events"].pop()
        result = self.reconcile()
        self.assertEqual(result["closed_pairs"], 2)
        self.assertEqual(result["missing_pairs"], 1)
        self.assertEqual(result["deleted_remaining_pairs"], 1)

    def test_deferred_successor_must_follow_contiguously(self):
        self.observation["work"][1][1:3] = [4, 4]
        self.observation["receipts"][-1][1:3] = [4, 4]
        with self.assertRaisesRegex(drain.DrainRejected, "generation gap"):
            self.reconcile()

    def test_deferred_event_requires_same_transaction(self):
        for change in ([B, 12, 2, False, "22"], [B, 12, 2, True, "24"],
                       [A, 12, 2, True, "23"], [B, 13, 2, True, "23"], [B, 12, 3, True, "23"]):
            with self.subTest(change=change):
                observation = deepcopy(self.observation)
                observation["events"][-1] = change
                with self.assertRaisesRegex(drain.DrainRejected, "terminal effect|Foreign"):
                    self.reconcile(observation)

    def test_missing_or_repeated_events_do_not_disappear(self):
        self.observation["events"].pop()
        with self.assertRaisesRegex(drain.DrainRejected, "frozen drain event disappeared"):
            self.reconcile()
        self.observation["events"].append(self.observation["events"][0].copy())
        with self.assertRaisesRegex(drain.DrainRejected, "repeated drain event"):
            self.reconcile()

    def test_deleted_pair_requires_cleanup_and_cannot_reappear(self):
        for counterpart in ("tuples", "members"):
            observation = deepcopy(self.observation)
            observation["projection"][1][1][counterpart] = observation["projection"][0][1][counterpart]
            result = self.reconcile(observation)
            self.assertEqual(result["foreign_effects"], 1)
            self.assertEqual(result["deleted_remaining_pairs"], 1)
        self.observation["work"][1][5] = "active"
        self.observation["projection"][1][1] = project_projection(B)
        with self.assertRaisesRegex(drain.DrainRejected, "deleted drain binding reappeared"):
            self.reconcile()

    def test_valid_ack_does_not_discharge_a_missing_or_wrong_projection(self):
        expected = self.observation["projection"][0][1]
        tuples, members = expected["tuples"], expected["members"]
        cases = (
            {"tuples": [], "members": []},
            {"tuples": tuples[1:]},
            {"members": members[1:]},
            {"tuples": [[*tuples[0][:2], "project:foreign", *tuples[0][3:]], *tuples[1:]]},
            {"tuples": [["user:foreign", *tuples[0][1:]], *tuples[1:]]},
            {"tuples": [*tuples[:-1], [*tuples[-1][:3], "binding", "", ""]]},
            {"tuples": [*tuples[:-1], [SUBJECT, "v_update", *tuples[-1][2:]]]},
            {"members": [[drain.ADMIN, "foreign-rule", *members[0][2:]], members[1]]},
            {"members": [[*members[0][:-1], "REJECTED"], members[1]]},
            {"members": [[drain.OWNER, *members[0][1:]], members[1]]},
            {"members": [*members, [drain.ADMIN, drain.WILDCARD_RULE, "iam.account", ACCOUNT, "ACTIVE"]]},
            {"fact_mismatches": 1},
        )
        for change in cases:
            with self.subTest(change=change):
                observation = deepcopy(self.observation)
                observation["projection"][0][1].update(change)
                result = self.reconcile(observation)
                self.assertEqual(result["foreign_effects"], 2)
                self.assertEqual(result["closed_pairs"], 1)
                with self.assertRaisesRegex(drain.DrainRejected, "public drain reconciliation"):
                    drain.validate_public({**result, "snapshot_delay_ns": 1, "elapsed_ns": 22, "budget_seconds": 1200})

    def test_owner_requires_each_child_verb_fact_and_rule(self):
        account, project = f"account:{ACCOUNT}", f"project:{PROJECT}"
        child = ["member", "iam.project", PROJECT]
        self.observation["projection"][0][1] = dict(
            role=drain.OWNER, scope_type="account", scope=ACCOUNT, fixture="owner", fixture_valid=True, direct_relation="",
            subject=SUBJECT, subjects=[SUBJECT], fact_mismatches=0,
            content=[["iam.account", ACCOUNT, ["admin", "v_delete", "v_get"]],
                     ["iam.project", PROJECT, ["admin", "v_delete", "v_get", "v_list"]]],
            members=[[drain.OWNER, "scope_self", "iam.account", ACCOUNT, "ACTIVE"],
                     [drain.OWNER, drain.WILDCARD_RULE, "iam.account", ACCOUNT, "ACTIVE"],
                     [drain.OWNER, drain.WILDCARD_RULE, "iam.project", PROJECT, "ACTIVE"]],
            tuples=[[SUBJECT, "owner", account, "binding", "", ""],
                    [account, "account", f"iam_access_binding:{A}", "binding", "", ""],
                    [SUBJECT, "admin", account, "member", "iam.account", ACCOUNT],
                    [SUBJECT, "v_delete", account, "member", "iam.account", ACCOUNT],
                    [SUBJECT, "v_get", account, "member", "iam.account", ACCOUNT],
                    [SUBJECT, "admin", project, *child],
                    [SUBJECT, "v_delete", project, *child],
                    [SUBJECT, "v_get", project, *child],
                    [SUBJECT, "v_list", project, *child]],
        )
        self.assertEqual(self.reconcile()["closed_pairs"], 3)
        valid = self.observation["projection"][0][1]
        tuples, members = valid["tuples"], valid["members"]
        cases = {
            "extra tier": {"tuples": [*tuples, [SUBJECT, "editor", project, *child]]},
            "substituted verb": {"tuples": [*tuples[:-1], [SUBJECT, "v_update", project, *child]]},
            "missing verb": {"tuples": tuples[:-1]},
            "wrong tuple lineage": {"tuples": [*tuples[:-1], [SUBJECT, "v_list", project, "binding", "", ""]]},
            "extra producing rule": {"members": [*members, [drain.OWNER, "unexpected-rule", *members[-1][2:]]]},
            "whole child omitted": {"tuples": tuples[:-4], "members": members[:-1]},
            "same-account project not in census": {
                "tuples": [*tuples, [SUBJECT, "admin", "project:extra", "member", "iam.project", "extra"]],
                "members": [*members, [drain.OWNER, drain.WILDCARD_RULE, "iam.project", "extra", "ACTIVE"]],
            },
            "missing effective fact": {"fact_mismatches": 1},
        }
        for defect, changes in cases.items():
            with self.subTest(defect=defect):
                observation = deepcopy(self.observation)
                observation["projection"][0][1].update(changes)
                result = self.reconcile(observation)
                self.assertEqual(result["foreign_effects"], 2)
                self.assertEqual(result["closed_pairs"], 1)

    def test_exact_direct_and_explicit_project_grants(self):
        scope = "cluster:root"
        self.observation["projection"][0][1] = direct = dict(
            role=None, scope_type="cluster", scope="root", subject=SUBJECT, subjects=[SUBJECT],
            fixture="direct", fixture_valid=True, direct_relation="system_admin", content=[], members=[],
            tuples=[[SUBJECT, "system_admin", scope, "binding", "", ""]], fact_mismatches=0,
        )
        self.assertEqual(self.reconcile()["closed_pairs"], 3)
        direct["tuples"][0][1] = "system_viewer"
        self.assertEqual(self.reconcile()["foreign_effects"], 2)

        explicit = self.observation["projection"][0][1] = dict(
            role=drain.ADMIN, scope_type="account", scope=ACCOUNT, subject=SUBJECT, subjects=[SUBJECT],
            fixture="project_get", fixture_valid=True, direct_relation="", fact_mismatches=0,
            content=[["iam.project", PROJECT, ["viewer", "v_get"]]],
            members=[[drain.ADMIN, drain.PROJECT_GET_RULE, "iam.project", PROJECT, "ACTIVE"]],
            tuples=[[f"account:{ACCOUNT}", "account", f"iam_access_binding:{A}", "binding", "", ""],
                    [SUBJECT, "viewer", f"project:{PROJECT}", "member", "iam.project", PROJECT],
                    [SUBJECT, "v_get", f"project:{PROJECT}", "member", "iam.project", PROJECT]],
        )
        self.assertEqual(self.reconcile()["closed_pairs"], 3)
        explicit["members"][0][1] = drain.WILDCARD_RULE
        self.assertEqual(self.reconcile()["foreign_effects"], 2)

    def test_initial_owner_checks_hierarchy_fact_without_binding_tuple(self):
        account = f"account:{ACCOUNT}"
        self.observation["projection"][0][1] = evidence = dict(
            role=drain.OWNER, scope_type="account", scope=ACCOUNT, subject=SUBJECT, subjects=[SUBJECT],
            fixture="seed_owner", fixture_valid=True, direct_relation="", fact_mismatches=0,
            content=[["iam.account", ACCOUNT, ["admin", "v_delete"]]],
            members=[[drain.OWNER, "scope_self", "iam.account", ACCOUNT, "ACTIVE"],
                     [drain.OWNER, drain.WILDCARD_RULE, "iam.account", ACCOUNT, "ACTIVE"]],
            tuples=[[SUBJECT, "owner", account, "binding", "", ""],
                    [SUBJECT, "admin", account, "member", "iam.account", ACCOUNT],
                    [SUBJECT, "v_delete", account, "member", "iam.account", ACCOUNT]],
        )
        self.assertEqual(self.reconcile()["closed_pairs"], 3)
        evidence["fixture"] = "owner"
        self.assertEqual(self.reconcile()["foreign_effects"], 2)
        evidence.update(fixture="seed_owner", fact_mismatches=1)
        self.assertEqual(self.reconcile()["foreign_effects"], 2)

    def test_rejected_member_is_not_a_grant_source(self):
        evidence = self.observation["projection"][0][1]
        evidence["members"].append([drain.ADMIN, drain.WILDCARD_RULE, "iam.project", "foreign", "REJECTED"])
        self.assertEqual(self.reconcile()["closed_pairs"], 3)
        evidence["tuples"].append([SUBJECT, "admin", "project:foreign", "member", "iam.project", "foreign"])
        self.assertEqual(self.reconcile()["foreign_effects"], 2)

    def test_projection_coverage_is_exact_by_binding_and_coordinate(self):
        for defect in ("missing", "foreign", "duplicate-binding", "duplicate-tuple", "duplicate-member"):
            with self.subTest(defect=defect):
                observation = deepcopy(self.observation)
                projection = observation["projection"]
                if defect == "missing":
                    projection.pop(0)
                elif defect == "foreign":
                    projection[0][0] = C
                elif defect == "duplicate-binding":
                    projection.append(projection[0])
                else:
                    rows = projection[0][1]["tuples" if defect == "duplicate-tuple" else "members"]
                    rows.append(rows[0])
                with self.assertRaisesRegex(drain.DrainRejected, "drain projection"):
                    self.reconcile(observation)

    def test_revoked_binding_requires_cleanup_even_if_it_still_exists(self):
        self.observation["work"][0][5] = "inactive"
        actual = self.observation["projection"][0][1]
        original = deepcopy(actual)
        for change in ({"tuples": original["tuples"]}, {"members": original["members"]}, {"fact_mismatches": 1}):
            actual.update(tuples=[], members=[], fact_mismatches=0)
            actual.update(change)
            with self.subTest(change=change):
                self.assertEqual(self.reconcile()["foreign_effects"], 2)
        actual.update(tuples=[], members=[], fact_mismatches=0)
        self.assertEqual(self.reconcile()["closed_pairs"], 3)

    def test_active_binding_can_have_no_effective_grant(self):
        evidence = self.observation["projection"][0][1]
        evidence.update(fixture=None, content=[], tuples=[], members=[])
        self.assertEqual(self.reconcile()["foreign_effects"], 2)

        hierarchy = [f"account:{ACCOUNT}", "account", f"iam_access_binding:{A}", "binding", "", ""]
        evidence.update(role="rol" + "a" * 17, scope_type="account", scope=ACCOUNT, tuples=[hierarchy])
        for fixture in ("unmatched", "empty"):
            with self.subTest(fixture=fixture):
                evidence["fixture"] = fixture
                self.assertEqual(self.reconcile()["closed_pairs"], 3)
        for change in ({"fixture_valid": False}, {"fact_mismatches": 1},
                       {"tuples": [hierarchy, [SUBJECT, "viewer", f"project:{PROJECT}", "binding", "", ""]]}):
            observation = deepcopy(self.observation)
            observation["projection"][0][1].update(change)
            with self.subTest(change=change):
                self.assertEqual(self.reconcile(observation)["foreign_effects"], 2)

    def test_read_failure_and_impossible_work_do_not_become_zero(self):
        for invalid in (None, False, [], {}, {**self.observation, "work": []},
                        {**self.observation, "work": [[B, None, None, None, None, "deleted", False, False]]}):
            with self.subTest(invalid=invalid), self.assertRaises(drain.DrainRejected):
                self.reconcile(invalid)
        self.observation["work"][0][3:5] = [1, "failed"]
        result = self.reconcile()
        self.assertEqual(result["remaining_pairs"], 2)
        self.assertEqual(result["invalid_outcomes"], 2)

    def test_failed_ack_does_not_substitute_for_terminal_receipt(self):
        self.observation["receipts"][0][3] = "failed"
        with self.assertRaisesRegex(drain.DrainRejected, "invalid drain receipt"):
            self.reconcile()

    def test_db_replacement_and_backwards_time_are_rejected(self):
        for index in range(len(DB)):
            observation = deepcopy(self.observation)
            observation["db"][index] = {0: "1", 1: 2, 2: DB[2]+1, 3: 17343, 4: "other", 5: True}[index]
            with self.subTest(index=index), self.assertRaisesRegex(drain.DrainRejected, "identity|primary"):
                self.reconcile(observation)
        self.observation["at_ns"] = AT-1
        with self.assertRaisesRegex(drain.DrainRejected, "clock changed"):
            self.reconcile()

    def test_snapshot_rejects_duplicate_foreign_or_unassigned_pairs_and_events(self):
        for key, row in (("pairs", [A, 4, "active", False]), ("pairs", [A, True, "active", False]),
                         ("pairs", [A, None, "active", False]), ("pairs", [A, 8, "unknown", False]),
                         ("events", [A, 11, 4]), ("events", [C, 19, 4]), ("events", [A, 19, 5])):
            snapshot = deepcopy(self.snapshot)
            snapshot[key].append(row)
            with self.subTest(key=key, row=row), self.assertRaises(drain.DrainRejected):
                drain.validate_snapshot(snapshot)

    def test_public_report_rejects_missing_inconsistent_or_private_fields(self):
        valid = {**self.reconcile(), "snapshot_delay_ns": 1, "elapsed_ns": 22, "budget_seconds": 1200}
        bad_fields = dict(snapshot_delay_ns=23, elapsed_ns=drain.BUDGET_NS+1, budget_seconds=1201,
                          initial_pairs=4, closed_pairs=2, remaining_pairs=1, deleted_initial_pairs=2,
                          deleted_closed_pairs=2, deleted_remaining_pairs=1, before_scale_debt_pairs=4,
                          direct_pairs=3, deferred_pairs=0, initial_events=3, closed_events=1,
                          missing_pairs=1, duplicate_pairs=1, foreign_effects=1, invalid_outcomes=1)
        for key, bad in bad_fields.items():
            for value in (bad, True, float("nan"), None, A):
                with self.subTest(key=key, value=value), self.assertRaises(drain.DrainRejected):
                    drain.validate_public({**valid, key: value})
            with self.assertRaises(drain.DrainRejected):
                drain.validate_public({k: v for k, v in valid.items() if k != key})
        with self.assertRaises(drain.DrainRejected):
            drain.validate_public({**valid, "pod": POD})

    def test_current_public_report_requires_deleted_pairs_and_real_events(self):
        valid = {**self.reconcile(), "snapshot_delay_ns": 1, "elapsed_ns": 22, "budget_seconds": drain.BUDGET_SECONDS}
        for removed in (("deleted_initial_pairs", "deleted_closed_pairs"), ("initial_events", "closed_events")):
            with self.subTest(removed=removed), self.assertRaisesRegex(drain.DrainRejected, "public drain reconciliation"):
                drain.validate_public(valid | dict.fromkeys(removed, 0))

    def test_deleted_target_rechecks_the_frozen_events_and_later_receipt(self):
        self.add_deletion()
        self.snapshot["pairs"][2][3] = False
        result = self.reconcile()
        self.assertEqual(result["before_scale_debt_pairs"], 1)
        self.assertEqual(result["closed_pairs"], 4)
        self.assertEqual(result["deleted_closed_pairs"], 2)
        self.assertEqual(result["closed_events"], 2)

        for change in ({"delete_attempt": True}, {"residue": True}):
            with self.subTest(change=change):
                observation = deepcopy(self.observation)
                observation["deletion"].update(change)
                self.assertEqual(self.reconcile(observation)["deleted_remaining_pairs"], 2)
        for index in range(2):
            with self.subTest(unsent=index):
                observation = deepcopy(self.observation)
                observation["deletion"]["outbox"][index][-1] = None
                self.assertEqual(self.reconcile(observation)["deleted_remaining_pairs"], 2)

        incomplete = deepcopy(self.observation)
        incomplete["receipts"].pop()
        incomplete["work"][1][2] = 2
        self.assertEqual(self.reconcile(incomplete)["deleted_remaining_pairs"], 2)
        for change in ({4: OTHER}, {5: AT-2}, {3: "deferred"}):
            with self.subTest(receipt=change):
                observation = deepcopy(self.observation)
                for index, value in change.items():
                    observation["receipts"][-1][index] = value
                with self.assertRaisesRegex(drain.DrainRejected, "later converged receipt|Foreign worker"):
                    self.reconcile(observation)

    def test_closed_original_upsert_is_kept_separately_from_the_new_deleted_recheck(self):
        self.add_deletion()
        self.snapshot["pairs"][2][3] = False
        self.observation["receipts"][-2][3] = "converged"
        self.observation["events"][-1][4] = "22"
        result = self.reconcile()
        self.assertEqual(result["before_scale_debt_pairs"], 1)
        self.assertEqual(result["direct_pairs"], 4)
        self.assertEqual(result["deleted_closed_pairs"], 2)
        self.observation["receipts"].pop()
        self.observation["work"][1][2] = 2
        result = self.reconcile()
        self.assertEqual(result["deleted_closed_pairs"], 1)
        self.assertEqual(result["deleted_remaining_pairs"], 1)

    def test_orphan_reader_fact_blocks_clean_delete_and_recheck_receipts(self):
        self.add_deletion()
        complete = self.reconcile()
        self.assertEqual(complete["deleted_closed_pairs"], 2)
        report = drain.validate_public(complete | {"snapshot_delay_ns": 1, "elapsed_ns": 22, "budget_seconds": 1200})
        for private in (B, PROBE_PROJECT, PROBE_READER):
            self.assertNotIn(private, json.dumps(report))
        self.observation["deletion"]["reader_fact"] = True
        result = self.reconcile()
        self.assertEqual(result["deleted_remaining_pairs"], 2)
        self.assertEqual(result["foreign_effects"], 2)
        with self.assertRaisesRegex(drain.DrainRejected, "public drain reconciliation"):
            drain.validate_public(result | {"snapshot_delay_ns": 1, "elapsed_ns": 22, "budget_seconds": 1200})

    def test_drain_refuses_a_well_formed_but_unverified_reader_and_project(self):
        self.add_deletion()
        for field, value in (("reader", "usr" + "c" * 17), ("project", "prj" + "c" * 17)):
            with self.subTest(field=field):
                self.snapshot["deletion"] = DELETION | {field: value}
                self.observation["deletion"]["coordinate_valid"] = False
                with self.assertRaisesRegex(drain.DrainRejected, "do not match the grant audit"):
                    self.reconcile()

    def test_delete_handoff_requires_three_exact_private_ids(self):
        in_scope = {"binding_id": B, "project_id": PROBE_PROJECT, "reader_id": PROBE_READER}
        with TemporaryDirectory() as directory:
            path = Path(directory) / "selector-deletion"
            path.write_text(json.dumps(in_scope), encoding="utf-8")
            path.chmod(0o600)
            self.assertEqual(drain.read_deletion_handoff(path), in_scope)
            for field in in_scope:
                for invalid in (None, 1, "", in_scope[field] + "'", in_scope[field][:-1]):
                    with self.subTest(field=field, value=invalid):
                        path.write_text(json.dumps(in_scope | {field: invalid}), encoding="utf-8")
                        with self.assertRaisesRegex(drain.DrainRejected, "Invalid deleted selector"):
                            drain.read_deletion_handoff(path)
            for invalid in ({"binding_id": B}, in_scope | {"password": "fixture-secret"}):
                path.write_text(json.dumps(invalid), encoding="utf-8")
                with self.assertRaisesRegex(drain.DrainRejected, "handoff is incomplete"):
                    drain.read_deletion_handoff(path)
            path.write_text(json.dumps(in_scope), encoding="utf-8")
            path.chmod(0o644)
            with self.assertRaisesRegex(drain.DrainRejected, "not a private regular file"):
                drain.read_deletion_handoff(path)
            path.chmod(0o600)
            alias = Path(directory) / "alias"
            alias.symlink_to(path)
            with self.assertRaises(OSError):
                drain.read_deletion_handoff(alias)

    def test_delete_outbox_rejects_other_object_type_id_version_and_replay(self):
        self.add_deletion()
        for index, value in [(0, "iam.project"), (1, C), (2, "mirror.upsert"), (3, 14),
                             (4, AT-3), (5, AT-3), (5, AT+21), (5, True)]:
            with self.subTest(field=index, value=value):
                observation = deepcopy(self.observation)
                observation["deletion"]["outbox"][1][index] = value
                with self.assertRaisesRegex(drain.DrainRejected, "delete outbox event"):
                    self.reconcile(observation)
        for mutate in (lambda rows: rows.pop(), lambda rows: rows.append(rows[-1])):
            observation = deepcopy(self.observation)
            mutate(observation["deletion"]["outbox"])
            with self.assertRaisesRegex(drain.DrainRejected, "delete outbox event"):
                self.reconcile(observation)

    def test_delete_cannot_substitute_an_out_of_cut_binding_event(self):
        self.add_deletion()
        self.observation["events"].append([B, 13, 4, True, "24"])
        with self.assertRaisesRegex(drain.DrainRejected, "Foreign or repeated drain event"):
            self.reconcile()

    def test_deleted_evidence_rejects_unrelated_or_live_generations(self):
        self.add_deletion()
        for key, value in (("binding", A), ("project", "foreign-project"), ("reader", PROJECT),
                           ("original_event", 15), ("original_generation", 1),
                           ("delete_event", 12), ("recheck_generation", 2), ("recheck_generation", 4),
                           ("recheck_ns", AT+1)):
            with self.subTest(key=key, value=value):
                snapshot = deepcopy(self.snapshot)
                snapshot["deletion"][key] = value
                with self.assertRaises(drain.DrainRejected):
                    drain.validate_snapshot(snapshot)
        self.snapshot["pairs"][-1][2] = "active"
        with self.assertRaisesRegex(drain.DrainRejected, "changed a frozen generation"):
            drain.validate_snapshot(self.snapshot)

    def test_before_scale_enqueues_only_existing_deleted_work_without_rewriting_debt(self):
        marker = dict(db=DB, at_ns=AT, pairs={(A, 4): "active"}, events={})
        site = SimpleNamespace(query=Mock(return_value=dict(db=DB, deletion=DELETION.copy())))
        with patch.object(drain, "stage_generation", return_value=4), \
                patch.object(drain, "inventory", return_value=deepcopy(marker)):
            result = drain.before_scale(site, deleted_binding=B, project_id=PROBE_PROJECT, reader_id=PROBE_READER)
        self.assertEqual(result, marker | {"installation_generation": 4, "deletion": DELETION})
        sql = site.query.call_args.args[0]
        self.assertIn("w.requested+1", sql)
        self.assertIn("WHEN w.completed<w.requested THEN w.available_at", sql)
        self.assertIn("e.event_id", sql)
        self.assertIn("o.id=e.event_id", sql)
        self.assertIn("'mirror.upsert'", sql)
        self.assertIn("'mirror.delete'", sql)
        self.assertIn("kaname.audit_outbox", sql)
        self.assertIn("p.name='rights-'||substr(r.name,8)", sql)
        self.assertIn(f"u.id='{PROBE_READER}'", sql)
        self.assertIn(f"p.id='{PROBE_PROJECT}'", sql)
        self.assertIn("NOT EXISTS(SELECT FROM kaname.access_bindings", sql)
        self.assertNotIn("INSERT INTO", sql)
        self.assertNotIn("failures=", sql)
        self.assertNotIn("lease_generation=", sql)
        site.query.return_value = dict(db=DB, deletion=DELETION | {"project": PROJECT})
        with self.assertRaisesRegex(drain.DrainRejected, "Foreign deleted selector coordinate"):
            drain.queue_deleted_binding(site, B, PROBE_PROJECT, PROBE_READER)
        site.query.return_value = None
        with self.assertRaisesRegex(drain.DrainRejected, "Missing original/delete event"):
            drain.queue_deleted_binding(site, B, PROBE_PROJECT, PROBE_READER)

    def test_inventory_adds_the_two_deleted_pairs_even_after_ack(self):
        raw = dict(db=DB, at_ns=AT, ranges=[[A, 4, 4], [B, 2, 2], [B, 3, 3]],
                   states=[[A, "active"], [B, "deleted"]], events=[[B, 12, 2]])
        site = SimpleNamespace(query=Mock(return_value=raw))
        transition = dict(at_ns=AT-1, pairs={(A, 4): "active"}, events={}, deletion=DELETION.copy())
        inventory = drain.inventory(site, transition)
        self.assertEqual(inventory["pairs"], {(A, 4): "active", (B, 2): "deleted", (B, 3): "deleted"})
        self.assertEqual(transition["pairs"], {(A, 4): "active"})
        self.assertIn(f"('{B}',2::bigint),('{B}',3::bigint)", site.query.call_args.args[0])

    def test_inventory_uses_read_only_bracket_and_keeps_distinct_generations(self):
        raw = dict(db=DB, at_ns=AT, ranges=[[A, 4, 5], [A, 5, 5], [B, 2, 2]],
                   states=[[A, "active"], [B, "deleted"]], events=[[B, 12, 2]])
        site = SimpleNamespace(query=Mock(return_value=deepcopy(raw)))
        before = drain.inventory(site)
        self.assertEqual(before["pairs"], {(A, 4): "active", (A, 5): "active", (B, 2): "deleted"})
        site.query.return_value = deepcopy(raw)
        drain.inventory(site, before)
        sql = site.query.call_args.args[0]
        self.assertTrue(sql.startswith("BEGIN READ ONLY;"))
        self.assertIn("completed+1", sql)
        self.assertIn("WHERE NOT reconciled", sql)
        self.assertIn("WHERE completed_at>=to_timestamp", sql)
        self.assertIn("frozen(id,generation)", sql)
        self.assertIn("COMMIT;", sql)
        raw["ranges"].append([B, None, None])
        site.query.return_value = raw
        with self.assertRaisesRegex(drain.DrainRejected, "unassigned drain generation"):
            drain.inventory(site)

    def test_observe_reads_ack_and_both_projection_coordinates_in_one_statement(self):
        site = SimpleNamespace(query=Mock(return_value=self.observation))
        pairs, events = drain.validate_snapshot(self.snapshot)
        self.assertIs(drain.observe(site, pairs, events), self.observation)
        site.query.assert_called_once()
        sql = site.query.call_args.args[0]
        self.assertTrue(sql.startswith("BEGIN READ ONLY;"))
        self.assertIn("binding_reconcile_completion", sql)
        self.assertIn("t.fga_user,t.relation,t.object,t.source", sql)
        self.assertIn("t.member_object_type,t.member_object_id", sql)
        self.assertIn("m.role_id,m.rule_fp,m.object_type,m.object_id", sql)
        self.assertIn("control.labels->>'ci-binding-reader'='off'", sql)
        self.assertIn("kaname.relation_fact", sql)
        self.assertIn("JOIN object_scopes o", sql)
        self.assertIn("r.live AND v.live AND v.per_object", sql)
        self.assertIn("c.object_type,c.object_id,c.relations", sql)
        self.assertIn("t.relation,t.fga_user)", sql)
        self.assertIn("('viewer'),('v_get')", sql)
        self.assertIn("left(t.relation,2)<>'v_'", sql)
        self.assertIn("s.verbs_by_type=", sql)
        self.assertIn("EXCEPT SELECT v.object_type,v.verb FROM kaname.role_verb", sql)
        drain.observe(site, pairs, events, DELETION)
        sql = site.query.call_args.args[0]
        self.assertIn("o.event_type,o.id", sql)
        self.assertIn("o.sent_at", sql)
        self.assertIn("resource_reconcile_attempt", sql)
        self.assertIn("member_object_type", sql)
        self.assertIn("resource_parent_edge", sql)
        self.assertIn("e.event_id IN (11,12,13)", sql)
        self.assertIn(f"('project','{PROBE_PROJECT}','user:{PROBE_READER}')", sql)
        self.assertIn("a.event_payload->>'binding_id'", sql)
        self.assertIn("a.event_payload->>'subject_id'", sql)

    def make_site(self, work):
        (work / "binding-run-id").write_text(RUN, encoding="ascii")
        resource = dict(metadata=dict(uid=INSTALLATION, generation=5),
                        status=dict(observedGeneration=5, desiredReplicas=1, readyReplicas=1), spec=dict(replicas=1))
        return SimpleNamespace(work=work, uid=INSTALLATION, ready=Mock(return_value={POD: POD_UID}),
                               resource=Mock(return_value=resource))

    def test_capture_is_private_and_cannot_replace_a_snapshot(self):
        with TemporaryDirectory() as tmp:
            site = self.make_site(Path(tmp))
            before = dict(pairs={(B, 2): "deleted"}, events={(B, 2): 12}, db=DB, at_ns=AT,
                          installation_generation=4, deletion=DELETION.copy())
            cut = dict(pairs={(A, 4): "active", (B, 2): "deleted", (B, 3): "deleted"},
                       events={(B, 2): 12}, db=DB, at_ns=AT)
            with patch.object(drain, "inventory", return_value=cut), patch.object(drain, "clock_identity", return_value=CLOCK), \
                    patch.object(drain, "clock_ns", return_value=READY+1):
                drain.capture(site, READY, {POD: POD_UID}, before)
                data, pairs, events = drain.load_snapshot(site)
                self.assertEqual(pairs, {(A, 4): ("active", False), (B, 2): ("deleted", True),
                                         (B, 3): ("deleted", False)})
                self.assertEqual(events, {(B, 2): 12})
                self.assertEqual(data["ready_ns"], READY)
                self.assertEqual(stat.S_IMODE((site.work / drain.SNAPSHOT).stat().st_mode), 0o600)
                with self.assertRaisesRegex(drain.DrainRejected, "already exists"):
                    drain.capture(site, READY, {POD: POD_UID}, before)
                site.resource.return_value["metadata"]["generation"] = 6
                site.resource.return_value["status"]["observedGeneration"] = 6
                with self.assertRaisesRegex(drain.DrainRejected, "stage was replaced"):
                    drain.verify_stage(site, data)

    def test_snapshot_replay_from_another_run_and_clock_is_rejected(self):
        self.add_deletion()
        with TemporaryDirectory() as tmp:
            site = self.make_site(Path(tmp))
            path = site.work / drain.SNAPSHOT
            path.write_text(json.dumps(self.snapshot), encoding="utf8")
            path.chmod(0o600)
            with patch.object(drain, "clock_ns", return_value=READY+1):
                with patch.object(drain, "clock_identity", return_value=[CLOCK[0], CLOCK[1]+1]):
                    with self.assertRaisesRegex(drain.DrainRejected, "does not belong"):
                        drain.load_snapshot(site)
                (site.work / "binding-run-id").write_text("012345abcdef", encoding="ascii")
                with patch.object(drain, "clock_identity", return_value=CLOCK):
                    with self.assertRaisesRegex(drain.DrainRejected, "does not belong"):
                        drain.load_snapshot(site)
            path.write_text('{"run": "012345abcdef", "run": "abcdef012345"}', encoding="utf8")
            with self.assertRaisesRegex(drain.DrainRejected, "Repeated drain snapshot field"):
                drain.load_snapshot(site)

    def test_verify_uses_budget_from_capture_and_checks_same_ready_pod(self):
        self.add_deletion()
        site = SimpleNamespace(uid=INSTALLATION, ready=Mock(return_value={OTHER: POD_UID}))
        pairs, events = drain.validate_snapshot(self.snapshot)
        with patch.object(drain, "load_snapshot", return_value=(self.snapshot, pairs, events)), \
                patch.object(drain, "observe", return_value=self.observation) as observe:
            deadline = READY + drain.BUDGET_NS
            with patch.object(drain, "clock_ns", return_value=deadline+1):
                with self.assertRaisesRegex(drain.DrainRejected, "within 1200 seconds"):
                    drain.finish(site)
            with patch.object(drain, "clock_ns", return_value=deadline-1):
                with self.assertRaisesRegex(drain.DrainRejected, "stage was replaced"):
                    drain.finish(site)
            observe.assert_not_called()
            with patch.object(drain, "verify_stage") as verify, \
                    patch.object(drain, "clock_ns", side_effect=[deadline-10, deadline-5, deadline+1]):
                with self.assertRaisesRegex(drain.DrainRejected, "within 1200 seconds"):
                    drain.finish(site)
            self.assertEqual(verify.call_count, 2)
            with patch.object(drain, "verify_stage"), patch.object(drain, "clock_ns", return_value=deadline):
                self.assertEqual(drain.finish(site)["elapsed_ns"], drain.BUDGET_NS)


if __name__ == "__main__":
    unittest.main()
