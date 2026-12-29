# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Offline tests for joining the two decisions of a single P12 POST."""

from copy import deepcopy
from hashlib import sha256
from importlib import import_module
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
with patch.object(sys, "path", [str(ROOT / "operator/test/kind"), *sys.path]):
    timing = import_module("binding_p12_timing")

MS = 1_000_000
START = 100_000 * MS
IDENTITY = ["synthetic-model", "synthetic-catalog", "synthetic-projector"]
GEN1_ENTRY = "authority_protocol_enter_full_v2"
FULL_ENTRY = "authority_protocol_enter_full_v3"
FULL_RESERVED = "authority_policy_reserved_enter_v1"


def digest(kind, value):
    return sha256(b"kaname.binding.timing.v1\x00" + kind.encode() + b"\x00" + value.encode()).hexdigest()


def attempt(post, *, check, entry, begin, send, ack):
    def at(offset):
        return post + offset * MS

    return {
        "start_ns": at(begin),
        "pool_ready_ns": at(begin + 1),
        "rr_start_ns": at(begin + 2),
        "rr_done_ns": at(begin + 3),
        "rc_start_ns": at(begin + 4),
        "authority_start_ns": at(begin + 5),
        "authority_done_ns": at(begin + 6),
        "protected_ns": at(begin + 7),
        "finalized_ns": at(begin + 8),
        "apply_start_ns": at(begin + 9),
        "applied_ns": at(begin + 10),
        "effect_ns": 0 if check else at(begin + 11),
        "send_ns": at(send),
        "end_ns": at(ack),
        "check_only": check,
        "rollback": check,
        "commit": not check,
        "effect": not check,
        "same_backend": True,
        "login_verified": True,
        "publication_verified": entry != GEN1_ENTRY,
        "authority": True,
        "audit": not check,
        "outbox": not check,
        "entry": entry,
        "identity_sha256": digest("identity", "\x00".join(IDENTITY)),
        "login_sha256": digest("login", "kaname_runtime"),
    }


def sample(ordinal=0, *, entry=GEN1_ENTRY):
    post = START + ordinal * 1000 * MS
    binding = "acb" + f"{ordinal:017d}"
    operation = "iop" + f"{ordinal:017d}"
    row = {
        "due": post, "start": post, "route": ordinal, "gets": 2, "polls": 1, "settled": True, "errors": {},
        "admit": post + 55 * MS, "access": post + 54 * MS, "binding_get": post + 60 * MS,
        "receipt": post + 68 * MS,
    }
    record = {
        "binding_sha256": digest("binding", binding), "operation_sha256": digest("operation", operation),
        "admission_send_ns": post + 17 * MS, "admission_end_ns": post + 18 * MS,
        "claim_ns": post + 20 * MS, "worker_ns": post + 21 * MS,
        "truncated": False,
        "attempts": [
            attempt(post, check=True, entry=entry, begin=1, send=14, ack=15),
            attempt(post, check=False, entry=entry, begin=22, send=50, ack=80),
        ],
    }
    return row, binding, operation, record


def verify(*samples, records=None, mode="Gen1", identity=IDENTITY, clock_verified=True):
    if records is None:
        records = [(row["route"], record) for row, _, _, record in reversed(samples)]
    return timing.verify_timings(
        iter(records), [row for row, _, _, _ in samples],
        [binding for _, binding, _, _ in samples], [operation for _, _, operation, _ in samples],
        mode=mode, identity=identity, clock_verified=clock_verified,
    )


class TimingEvidenceTests(unittest.TestCase):
    def test_confirmed_rows_join_out_of_arrival_order_and_keep_only_offsets(self):
        samples = [sample(0), sample(1)]
        report = verify(*samples)
        self.assertTrue(report["complete"])
        self.assertEqual(report["counts"]["slot_outcomes"], {"verified": 2})
        self.assertEqual(report["counts"]["commit_thresholds_ms"], {"50": {"straddles": 2}, "80": {"within": 2}})
        for ordinal, slot in enumerate(report["slots"]):
            self.assertEqual(slot["ordinal"], ordinal)
            self.assertEqual(slot["offsets_ns_from_post"]["check_rollback_ack_ns"], 15 * MS)
            self.assertEqual(slot["offsets_ns_from_post"]["admission_send_ns"], 17 * MS)
            self.assertEqual(slot["offsets_ns_from_post"]["admission_end_ns"], 18 * MS)
            self.assertEqual(slot["offsets_ns_from_post"]["claim_ns"], 20 * MS)
            self.assertEqual(slot["offsets_ns_from_post"]["worker_ns"], 21 * MS)
            self.assertEqual(slot["offsets_ns_from_post"]["effect_commit_send_ns"], 50 * MS)
            self.assertEqual(slot["offsets_ns_from_post"]["effect_commit_ack_ns"], 80 * MS)
            self.assertEqual(slot["commit_bounds_ns_from_post"], [50 * MS, 80 * MS])
            self.assertEqual(slot["commit_thresholds_ms"]["50"],
                             {"send_within": True, "ack_within": False, "outcome": "straddles"})
            self.assertEqual(slot["commit_thresholds_ms"]["80"],
                             {"send_within": True, "ack_within": True, "outcome": "within"})
        rendered = json.dumps(report)
        for row, binding, operation, record in samples:
            for private in (binding, operation, record["binding_sha256"], record["operation_sha256"],
                            GEN1_ENTRY, *IDENTITY, str(row["start"])):
                self.assertNotIn(private, rendered)

    def test_ack_after_cutoff_and_positive_reads_before_ack(self):
        data = sample()
        row, _, _, record = data
        record["attempts"][-1]["end_ns"] = row["start"] + 300 * MS
        report = verify(data)
        self.assertTrue(report["complete"])
        self.assertEqual(report["slots"][0]["commit_thresholds_ms"]["80"]["outcome"], "straddles")
        for key in ("admit", "receipt", "access", "binding_get"):
            row[key] += 40 * MS
        record["attempts"][-1]["send_ns"] = row["start"] + 85 * MS
        report = verify(data)
        self.assertTrue(report["complete"])
        self.assertFalse(report["slots"][0]["commit_thresholds_ms"]["80"]["send_within"])
        self.assertEqual(report["slots"][0]["commit_thresholds_ms"]["80"]["outcome"], "over")

    def test_contract_login_and_identity_are_checked_in_both_decisions(self):
        for entry in (FULL_ENTRY, FULL_RESERVED):
            self.assertTrue(verify(sample(entry=entry), mode="FULL")["complete"])
        mixed = sample(entry=FULL_RESERVED)
        mixed[-1]["attempts"][0]["entry"] = FULL_ENTRY
        self.assertTrue(verify(mixed, mode="FULL")["complete"])
        self.assertFalse(verify(sample(), mode="FULL")["complete"])
        self.assertFalse(verify(sample(entry=FULL_ENTRY))["complete"])

        for index in (0, 1):
            for key, value in (
                    ("publication_verified", False), ("same_backend", False), ("login_verified", False),
                    ("authority", False), ("login_sha256", digest("login", "kaname_migrator")),
                    ("identity_sha256", digest("identity", "foreign")),
                    ("entry", "foreign_entry"), ("authority_done_ns", 0)):
                with self.subTest(index=index, key=key):
                    data = sample(entry=FULL_ENTRY)
                    data[-1]["attempts"][index][key] = value
                    report = verify(data, mode="FULL")
                    self.assertFalse(report["complete"])
                    self.assertEqual(report["slots"][0]["outcome"], "invalid_evidence")
                    self.assertNotIn("foreign_entry", json.dumps(report))

    def test_ordered_retries_do_not_supply_the_terminal_rollbacks_or_commits(self):
        data = sample()
        row, _, _, record = data
        post = row["start"]
        admission, effect = record["attempts"]
        failed_check = deepcopy(admission)
        for key in ("rr_done_ns", "rc_start_ns", "authority_start_ns", "authority_done_ns",
                    "protected_ns", "finalized_ns", "apply_start_ns", "applied_ns", "send_ns"):
            failed_check[key] = 0
        failed_check.update(rollback=False, same_backend=False, login_verified=False, authority=False,
                            entry="", identity_sha256="", login_sha256="", end_ns=post + 3 * MS)
        successful_check = attempt(post, check=True, entry=GEN1_ENTRY, begin=4, send=15, ack=16)
        failed_effect = deepcopy(effect)
        failed_effect.update(commit=False, send_ns=post + 34 * MS, end_ns=post + 35 * MS)
        successful_effect = attempt(post, check=False, entry=GEN1_ENTRY, begin=36, send=50, ack=80)
        record["attempts"] = [failed_check, successful_check, failed_effect, successful_effect]
        report = verify(data)
        self.assertTrue(report["complete"])
        self.assertEqual(report["slots"][0]["attempt_counts"], {"admission": 2, "effect": 2})
        failed_effect["commit"] = True
        self.assertFalse(verify(data)["complete"])
        failed_effect["commit"] = False
        successful_effect["commit"] = False
        self.assertFalse(verify(data)["complete"])

    def test_failed_attempt_cannot_overlap_or_reorder_decisions(self):
        for change in (
                lambda items: items.reverse(),
                lambda items: items[1].update(start_ns=items[0]["end_ns"] - 1),
                lambda items: items[1].update(rr_done_ns=items[1]["start_ns"]),
                lambda items: items[1].update(send_ns=items[1]["effect_ns"] - 1),
                lambda items: items[1].update(commit=True, rollback=True),
                lambda items: items[1].update(effect=False, effect_ns=0),
                lambda items: items[1].update(audit=False),
                lambda items: items[1].update(outbox=False),
                lambda items: items[0].update(audit=True),
                lambda items: items[1].update(authority=False),
        ):
            data = sample()
            change(data[-1]["attempts"])
            self.assertEqual(verify(data)["slots"][0]["outcome"], "invalid_evidence")

    def test_absent_malformed_truncated_or_overlong_attempts_are_incomplete(self):
        cases = (
            {"attempts": None}, {"attempts": []}, {"attempts": [None, {}]}, {"truncated": True},
            {"truncated": 0}, {"admission_end_ns": 0}, {"admission_end_ns": 2**63},
            {"claim_ns": True}, {"worker_ns": START - 1}, {"foreign_field": "unapproved value"},
        )
        for changes in cases:
            with self.subTest(changes=changes):
                data = sample()
                data[-1].update(changes)
                report = verify(data)
                self.assertFalse(report["complete"])
                self.assertNotIn("unapproved value", json.dumps(report))
        data = sample()
        data[-1]["attempts"] *= 7
        self.assertFalse(verify(data)["complete"])

    def test_both_hashes_and_source_route_must_match_the_same_slot(self):
        one, two = sample(0), sample(1)
        crossed = dict(one[-1], operation_sha256=two[-1]["operation_sha256"])
        report = verify(one, two, records=[(0, crossed), (0, one[-1]), (1, two[-1])])
        self.assertFalse(report["complete"])
        self.assertEqual([slot["outcome"] for slot in report["slots"]], ["link_mismatch", "link_mismatch"])

        report = verify(one, two, records=[(1, one[-1]), (1, two[-1])])
        self.assertFalse(report["complete"])
        self.assertEqual([slot["outcome"] for slot in report["slots"]], ["route_mismatch", "verified"])

    def test_unexpected_duplicate_or_missing_records_cannot_pass(self):
        one, two = sample(0), sample(1)
        for records, issue in (
                ([(0, one[-1]), (0, one[-1])], "duplicate_record"),
                ([(0, one[-1]), (1, two[-1])], "unlinked_record"),
                ([(0, one[-1]), (True, one[-1])], "record_shape"),
                ([(0, one[-1]), ()], "record_shape"),
        ):
            report = verify(one, records=records)
            self.assertFalse(report["complete"])
            self.assertEqual(report["counts"]["record_issues"], {issue: 1})
        self.assertEqual(verify(one, records=[])["slots"][0]["outcome"], "missing_record")

    def test_malformed_and_duplicate_private_ids_are_never_echoed(self):
        one, two = sample(0), sample(1)
        row, binding, operation, record = one
        for bad_binding, bad_operation in (
                (binding + "\n", operation), (binding, "operationSecret"), ([], operation),
        ):
            report = verify((row, bad_binding, bad_operation, record))
            self.assertFalse(report["complete"])
            self.assertEqual(report["slots"][0]["outcome"], "invalid_id")
            self.assertNotIn("operationSecret", json.dumps(report))
        report = verify(one, (two[0], two[1], operation, two[-1]))
        self.assertFalse(report["complete"])
        self.assertEqual([slot["outcome"] for slot in report["slots"]], ["duplicate_id", "duplicate_id"])

    def test_unproven_slots_and_clock_fail_closed(self):
        row, _, operation, record = sample()
        unsent = {"route": 0, "due": row["due"], "errors": {"post": "generator_capacity"}}
        rejected = {**unsent, "start": row["start"], "rejected": True}
        rejected_record = dict(record, operation_sha256="")
        for data, expected in (
                ((unsent, None, None, None), "unsent"),
                ((rejected, None, None, None), "rejected"),
                ((row, None, operation, record), "unconfirmed"),
        ):
            report = verify(data, records=[(0, rejected_record)] if expected == "rejected" else [])
            self.assertFalse(report["complete"])
            self.assertEqual(report["slots"][0]["outcome"], expected)
            self.assertNotIn("offsets_ns_from_post", report["slots"][0])

        for outcome, changes in (
                ("clock_mismatch", {"start": row["start"] + 2 * MS}),
                ("clock_mismatch", {"admit": row["start"] + 17 * MS}),
                ("clock_mismatch", {"access": row["start"] + 49 * MS}),
                ("invalid_row", {"receipt": True}),
        ):
            data = sample()
            data[0].update(changes)
            self.assertEqual(verify(data)["slots"][0]["outcome"], outcome)
        report = verify(sample(), clock_verified=False)
        self.assertFalse(report["complete"])
        self.assertEqual(report["slots"], [{"ordinal": 0, "outcome": "clock_unverified"}])
        self.assertFalse(verify(sample(), identity=["bad\0boundary", "catalog", "projector"])["complete"])
        self.assertFalse(verify()["complete"])
        _, binding, operation, _ = sample()
        report = timing.verify_timings(None, [row], [binding], [operation], mode="Gen1",
                                       identity=IDENTITY, clock_verified=True)
        self.assertFalse(report["complete"])
        self.assertEqual(report["counts"]["input_issues"], {"records_shape": 1})


if __name__ == "__main__":
    unittest.main()
