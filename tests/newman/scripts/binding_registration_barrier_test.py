# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

import copy
import json
from pathlib import Path
import runpy
import subprocess
import unittest
from unittest.mock import Mock, patch

barrier = runpy.run_path(str(Path(__file__).resolve().parents[3] / "operator/test/kind/registration-barrier.py"))
Failed = barrier["RegistrationBarrierFailed"]


class FixtureTableTest(unittest.TestCase):
    def test_commit_fixture_uses_the_identity_ledger_before_carrier_flush(self):
        site = Mock()
        site.query.side_effect = [None, [], None, True]
        fixture = barrier["CommitBarrier"](site, [])
        fixture.install()
        fixture.clean()
        install, _, remove, _ = [call.args[0] for call in site.query.call_args_list]
        table = "kaname.issued_user_ids"
        self.assertIn(f"CREATE CONSTRAINT TRIGGER {fixture.name}", install)
        self.assertIn(f"AFTER INSERT ON {table} DEFERRABLE INITIALLY DEFERRED", install)
        self.assertIn("observed->>'user' IS DISTINCT FROM NEW.id", install)
        self.assertIn("WHERE u.id=NEW.id AND lower(u.email) IN", install)
        self.assertIn("IF NOT FOUND THEN RETURN NULL", install)
        for address in fixture.addresses:
            self.assertIn(address, install)
        self.assertIn(f"DROP TRIGGER IF EXISTS {fixture.name} ON {table}", remove)
        for statement in (install, remove):
            self.assertIn("SET LOCAL lock_timeout = '2s'", statement)
            self.assertNotIn(" ON kaname.users", statement)


class HolderDeadlineTest(unittest.TestCase):
    def test_successive_address_and_commit_releases_use_one_holder_and_deadline(self):
        site = Mock()
        site.query.return_value = True
        fixture = barrier["CommitBarrier"](site, [])
        holder = Mock(returncode=0)
        holder.poll.return_value = None
        holder.stdin.write.side_effect = len
        with patch.object(barrier["subprocess"], "Popen", return_value=holder), \
                patch.object(barrier["os"], "set_blocking") as configure_pipe, \
                patch.object(barrier["time"], "monotonic", return_value=100):
            with self.assertRaisesRegex(Failed, "interposed"):
                with fixture.hold(108) as active:
                    fixture.open_arrivals(active)
                    raise Failed("interposed")
        initial, address_release = [c.args[0] for c in holder.stdin.write.call_args_list]
        self.assertIn(b"SAVEPOINT arrivals;", initial)
        self.assertIn(b"AS release_at \\gset", initial)
        self.assertTrue(address_release.startswith(b"ROLLBACK TO SAVEPOINT arrivals;\n"))
        self.assertIn(b"clock_timestamp()", address_release)
        configure_pipe.assert_called_once_with(holder.stdin.fileno.return_value, False)
        self.assertEqual(site.query.call_args.kwargs["deadline"], 108 - barrier["RELEASE_SECONDS"])
        holder.communicate.assert_called_once_with(b"ROLLBACK;\n", timeout=8)

    def test_release_timeout_terminates_local_holder_without_another_wait(self):
        holder = Mock()
        holder.communicate.side_effect = subprocess.TimeoutExpired("holder", 0.1)
        with patch.object(barrier["time"], "monotonic", return_value=10), \
                self.assertRaisesRegex(Failed, "exceeded the release deadline"):
            barrier["CommitBarrier"].release(holder, 10.125)
        holder.communicate.assert_called_once_with(b"ROLLBACK;\n", timeout=0.125)
        holder.kill.assert_called_once_with()
        holder.stdin.close.assert_called_once_with()
        holder.wait.assert_not_called()

    def test_writer_and_snapshot_use_their_callers_deadline(self):
        site = Mock()
        fixture = barrier["CommitBarrier"](site, [])
        fixture.observe(12)
        fixture.queue_writer(13)
        self.assertEqual([call.kwargs["deadline"] for call in site.query.call_args_list], [12, 13])


class WaitEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.pod_ips = ["10.0.0.2", "10.0.0.3"]
        self.arrivals = [
            {"slot": slot, "pid": 100 + slot, "source": source, "xact_start": f"start-{slot}"}
            for slot, source in enumerate(self.pod_ips, start=1)
        ]
        self.snapshot = {
            "visible": 0,
            "interposed": [],
            "queued_writer": True,
            "waits": copy.deepcopy(self.arrivals),
            "duplicates": [{"pid": 103, "source": self.pod_ips[1]}],
        }

    def test_requires_a_simultaneous_sample(self):
        self.assertTrue(barrier["observed_waits"](self.snapshot, self.arrivals, True))
        self.snapshot["waits"].pop()
        self.assertFalse(barrier["observed_waits"](self.snapshot, self.arrivals, True))

    def test_rejects_changed_transactions_and_pods(self):
        for field, value in (("source", self.pod_ips[0]), ("pid", 101), ("slot", 1), ("xact_start", "restarted")):
            with self.subTest(field=field), self.assertRaises(Failed):
                snapshot = copy.deepcopy(self.snapshot)
                snapshot["waits"][1][field] = value
                barrier["observed_waits"](snapshot, self.arrivals, True)

    def test_reports_an_exclusive_writer_that_queues_between_either_order_of_admissions(self):
        self.snapshot["duplicates"] = []
        for first, second in (self.arrivals, self.arrivals[::-1]):
            with self.subTest(first=first["slot"]), self.assertRaisesRegex(Failed, "between the two shared admissions"):
                self.snapshot["waits"] = [first]
                self.snapshot["interposed"] = [second]
                barrier["observed_waits"](self.snapshot, self.arrivals, False)

    def test_checks_for_an_exclusive_writer_when_both_address_waiters_are_observed(self):
        site = Mock()
        fixture = barrier["CommitBarrier"](site, self.pod_ips)
        site.query.return_value = {"arrivals": self.arrivals[:1], "writer_waiting": True}
        self.assertFalse(fixture.arrived([], 10))
        site.query.return_value["arrivals"] = self.arrivals
        with self.assertRaisesRegex(Failed, "already queued"):
            fixture.arrived([], 10)
        site.query.return_value["writer_waiting"] = False
        self.assertEqual(fixture.arrived([], 10), self.arrivals)
        self.assertEqual(site.query.call_args.kwargs["deadline"], 10)

    def test_rejects_incorrect_duplicate_waiter(self):
        for field, value in (("source", self.pod_ips[0]), ("pid", 102)):
            with self.subTest(field=field), self.assertRaises(Failed):
                snapshot = copy.deepcopy(self.snapshot)
                snapshot["duplicates"][0][field] = value
                barrier["observed_waits"](snapshot, self.arrivals, True)

    def test_rejects_early_commit_and_unexpected_duplicate(self):
        with self.assertRaises(Failed):
            barrier["observed_waits"](self.snapshot, self.arrivals, False)
        self.snapshot["visible"] = 1
        with self.assertRaises(Failed):
            barrier["observed_waits"](self.snapshot, self.arrivals, True)

    def test_requires_duplicate_wait_before_release(self):
        self.snapshot["duplicates"] = []
        self.assertTrue(barrier["observed_waits"](self.snapshot, self.arrivals, False))
        self.assertFalse(barrier["observed_waits"](self.snapshot, self.arrivals, True))

    def test_requires_writer_behind_both_registrations_during_the_address_wait(self):
        for value in (False, 1, None):
            with self.subTest(value=value):
                self.snapshot["queued_writer"] = value
                self.assertFalse(barrier["observed_waits"](self.snapshot, self.arrivals, True))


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
