# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

import copy
import json
from pathlib import Path
import runpy
import unittest

barrier = runpy.run_path(str(Path(__file__).resolve().parents[3] / "operator/test/kind/registration-barrier.py"))
Failed = barrier["RegistrationBarrierFailed"]


class WaitEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.pod_ips = ["10.0.0.2", "10.0.0.3"]
        self.snapshot = {
            "visible": 0,
            "queued_writer": True,
            "waits": [{"slot": 1, "pid": 101, "source": self.pod_ips[0]},
                      {"slot": 2, "pid": 102, "source": self.pod_ips[1]}],
            "duplicates": [{"pid": 103, "source": self.pod_ips[1]}],
        }

    def test_requires_a_simultaneous_sample(self):
        self.assertTrue(barrier["observed_waits"](self.snapshot, self.pod_ips, True))
        self.snapshot["waits"].pop()
        self.assertFalse(barrier["observed_waits"](self.snapshot, self.pod_ips, True))

    def test_rejects_same_pod_or_reused_backend(self):
        for field, value in (("source", self.pod_ips[0]), ("pid", 101), ("slot", 1)):
            with self.subTest(field=field), self.assertRaises(Failed):
                snapshot = copy.deepcopy(self.snapshot)
                snapshot["waits"][1][field] = value
                barrier["observed_waits"](snapshot, self.pod_ips, True)

    def test_rejects_incorrect_duplicate_waiter(self):
        for field, value in (("source", self.pod_ips[0]), ("pid", 102)):
            with self.subTest(field=field), self.assertRaises(Failed):
                snapshot = copy.deepcopy(self.snapshot)
                snapshot["duplicates"][0][field] = value
                barrier["observed_waits"](snapshot, self.pod_ips, True)

    def test_rejects_early_commit_and_unexpected_duplicate(self):
        with self.assertRaises(Failed):
            barrier["observed_waits"](self.snapshot, self.pod_ips, False)
        self.snapshot["visible"] = 1
        with self.assertRaises(Failed):
            barrier["observed_waits"](self.snapshot, self.pod_ips, True)

    def test_requires_duplicate_wait_before_release(self):
        self.snapshot["duplicates"] = []
        self.assertTrue(barrier["observed_waits"](self.snapshot, self.pod_ips, False))
        self.assertFalse(barrier["observed_waits"](self.snapshot, self.pod_ips, True))

    def test_requires_writer_behind_both_registrations_during_the_address_wait(self):
        for value in (False, 1, None):
            with self.subTest(value=value):
                self.snapshot["queued_writer"] = value
                self.assertFalse(barrier["observed_waits"](self.snapshot, self.pod_ips, True))


class RegistrationEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.rows = [dict(user=f"u{i}", account=f"a{i}", project=f"p{i}", session=f"s{i}",
                          effects=dict.fromkeys(barrier["EFFECTS"], True)) for i in (1, 2)]
        self.identities = ["u1", "u2"]
        self.document = {"code": 9, "message": barrier["REFUSAL"], "details": [{
            "@type": "type.googleapis.com/google.rpc.ErrorInfo",
            "reason": "REGISTRATION_REFUSED",
            "domain": "kaname.example.test",
        }]}

    def test_checks_every_committed_effect(self):
        barrier["require_committed"](self.rows, self.identities)
        for effect in barrier["EFFECTS"]:
            with self.subTest(effect=effect), self.assertRaises(Failed):
                rows = copy.deepcopy(self.rows)
                rows[1]["effects"][effect] = False
                barrier["require_committed"](rows, self.identities)

    def test_rejects_matching_accounts_and_changed_response_identity(self):
        with self.assertRaises(Failed):
            barrier["require_committed"](self.rows, self.identities[::-1])
        self.rows[1]["account"] = self.rows[0]["account"]
        with self.assertRaises(Failed):
            barrier["require_committed"](self.rows, self.identities)

    def check_refusal(self, status=400, headers=()):
        barrier["refused"]((status, headers, json.dumps(self.document)), 400, 9, "Duplicate test",
                           reason="REGISTRATION_REFUSED", message=barrier["REFUSAL"])

    def test_checks_exact_public_duplicate_refusal(self):
        self.check_refusal()
        with self.assertRaises(Failed):
            self.check_refusal(status=503)
        with self.assertRaises(Failed):
            self.check_refusal(headers=["kaname_session=secret"])
        self.document["details"][0]["metadata"] = {"sqlstate": "23505"}
        with self.assertRaises(Failed):
            self.check_refusal()
        self.document["details"][0].pop("metadata")
        self.document["message"] = "internal error"
        with self.assertRaises(Failed):
            self.check_refusal()

    def test_evidence_rejects_partial_or_identifying_receipts(self):
        report = {
            "schema": 1,
            "pods": ["A", "B"],
            "registered_http": [200, 200],
            "simultaneous_commit_waiters": 2,
            "queued_writer": True,
            "visible_before_release": 0,
            "duplicate": {"pod": "B", "address_wait": True, "http": 400},
            "effects_per_address": sorted(barrier["EFFECTS"]),
            "unverified_peer_http": [403, 403],
            "duplicate_password_http": 401,
            "winner_password_http": 200,
            "fixture_removed": True,
        }
        barrier["validate_evidence"](report)
        for key, value in (("pods", ["A", "A"]), ("simultaneous_commit_waiters", 1), ("fixture_removed", False),
                           ("visible_before_release", False), ("user_id", "sensitive"), ("effects_per_address", []),
                           ("duplicate", {"pod": "B", "address_wait": False, "http": 400})):
            with self.subTest(key=key), self.assertRaises(Failed):
                barrier["validate_evidence"](dict(report, **{key: value}))


if __name__ == "__main__":
    unittest.main()
