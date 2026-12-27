#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Exercise the Kind Account.Create and recovery evidence helpers without services."""

from importlib import import_module
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
FIXTURES = Path(__file__).resolve().parents[3] / "operator" / "test" / "kind"
sys.path.insert(0, str(FIXTURES))
CREATE = import_module("pg-recovery-account-create")

RUN = "0123456789ab"
EMAIL = "kind-0123456789abcdef@kaname.example.test"
ACCOUNT = "acc" + "1" * 17
OWNER = "usr" + "2" * 17
NAME = f"aa-{RUN}-restored"
RESULT = {"id": ACCOUNT, "name": NAME, "ownerUserId": OWNER}
AUTH = "test-double"
OPERATION = "iop1"


class RestoredInvitationTest(unittest.TestCase):
    def setUp(self):
        self.user = "usr" + "3" * 17
        self.profile = {"id": self.user, "email": EMAIL, "inviteStatus": "PENDING"}
        self.member = {"id": "mbr-" + "4" * 17, "userId": self.user, "accountId": ACCOUNT,
                       "invitedBy": OWNER, "createdAt": "2026-12-27T12:00:00Z", "state": "PENDING"}

    def matches(self, profile, member, previous=None):
        return CREATE.restored_invitation_matches(profile, member, OWNER, previous)

    def test_profile_omits_the_platform_inviter_and_membership_retains_the_account_inviter(self):
        self.assertTrue(self.matches(self.profile, self.member))
        active = dict(self.profile, inviteStatus="ACTIVE", invitedBy="")
        self.assertTrue(self.matches(active, dict(self.member, state="ACTIVE"), self.member))

    def test_rejects_a_changed_invitation_or_an_unexpected_profile_field(self):
        for state in ("PENDING", "ACTIVE"):
            profile = dict(self.profile, inviteStatus=state)
            member = dict(self.member, state=state)
            previous = self.member if state == "ACTIVE" else None
            self.assertFalse(self.matches(dict(profile, id=OWNER), dict(member, userId=OWNER), previous))
            other_state = "ACTIVE" if state == "PENDING" else "PENDING"
            for changed in (dict(profile, invitedBy=OWNER), dict(profile, id=OWNER),
                            dict(profile, inviteStatus=other_state)):
                with self.subTest(state=state, profile=changed):
                    self.assertFalse(self.matches(changed, member, previous))
            for changed in (dict(member, invitedBy=self.user), dict(member, invitedBy=""), dict(member, state=other_state),
                            dict(member, createdAt=""), dict(member, userId=OWNER)):
                with self.subTest(state=state, membership=changed):
                    self.assertFalse(self.matches(profile, changed, previous))
        active = dict(self.profile, inviteStatus="ACTIVE")
        joined = dict(self.member, state="ACTIVE")
        for changed in (dict(joined, createdAt="2026-12-27T13:00:00Z"), dict(joined, id="mbr-" + "5" * 17),
                        dict(joined, accountId="acc" + "6" * 17)):
            self.assertFalse(self.matches(active, changed, self.member))


class AccountCreateTest(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)
        self.write_environment(EMAIL)

    def write_environment(self, *emails):
        values = [{"key": "loginLaneEmail", "value": email} for email in emails]
        values.append({"key": "loginLanePassword", "value": None})
        (self.work / "edge-environment.json").write_text(json.dumps({"values": values}), encoding="utf-8")

    def create(self):
        return CREATE.create(self.work, self.work, RUN, "restored", 9100, 9096, 9098)

    def mock_front(self, read, status=200, receipt=RESULT):
        front = Mock(issuance="https://kind.invalid")
        front.http.return_value = (200, {}, json.dumps({"access_token": AUTH}))
        front.json.side_effect = [(200, {"id": OPERATION}),
                                  (200, {"id": OPERATION, "done": True, "response": receipt}), (status, read)]
        for mock in (patch.object(CREATE, "PodFront", return_value=front),
                     patch.object(CREATE.login_lane, "LaneHttp"),
                     patch.object(CREATE.login_lane, "login", return_value={"verified": True, "bearer": AUTH}),
                     patch.object(CREATE.rights.ceremony, "authorize", return_value=(None, None))):
            mock.start()
            self.addCleanup(mock.stop)
        return front

    def test_same_client_reads_the_completed_account_as_owner(self):
        front = self.mock_front(RESULT)
        self.assertEqual(self.create(), ACCOUNT)
        self.assertEqual([call.args for call in front.json.call_args_list], [
            ("POST", "/iam/v1/accounts", AUTH),
            ("GET", f"/operations/{OPERATION}", AUTH),
            ("GET", f"/iam/v1/accounts/{ACCOUNT}", AUTH),
        ])
        self.assertEqual(front.json.call_args_list[0].kwargs["body"], {"name": NAME})

    def test_read_must_return_the_id_name_and_owner_from_the_operation(self):
        for field, different in (("id", "acc" + "3" * 17), ("name", f"aa-{RUN}-source"),
                                 ("ownerUserId", "usr" + "4" * 17)):
            with self.subTest(field=field):
                self.mock_front({**RESULT, field: different})
                with self.assertRaisesRegex(CREATE.rights.CheckFailed, "owner did not read"):
                    self.create()

    def test_a_completed_operation_still_requires_a_successful_read(self):
        self.mock_front({}, status=503)
        with self.assertRaisesRegex(CREATE.rights.CheckFailed, "returned HTTP 503"):
            self.create()

    def test_an_operation_without_an_owner_stops_before_reading_the_account(self):
        front = self.mock_front(RESULT, receipt={"id": ACCOUNT, "name": NAME})
        with self.assertRaisesRegex(CREATE.rights.CheckFailed, "created account and its owner"):
            self.create()
        self.assertEqual(front.json.call_count, 2)

    def evidence(self):
        return subprocess.run(
            ["bash", "-euo", "pipefail", "-c", """
                source "$1"
                work=$2
                expected_email=$3
                mock_sql() {
                    [[ $1 == *\"u.email='$expected_email' AND u.invite_status='ACTIVE'\"* &&
                        $1 == *'u.id=d.keys[1] AND u.account_id=d.keys[5] AND u.account_id<>a.id'* ]] || return 1
                    printf '%s\\n' '{"native":true}'
                }
                pg_recovery_account_create_evidence "$4" '12:15:13' mock_sql
            """, "bash", str(FIXTURES / "pg-recovery-account-create.sh"), str(self.work), EMAIL, ACCOUNT],
            capture_output=True, text=True, check=False,
        )

    def test_evidence_ties_the_active_fixture_user_to_the_journal_keys(self):
        result = self.evidence()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {"native": True})

    def test_both_helpers_reject_a_missing_ambiguous_or_invalid_fixture_address(self):
        for addresses in ((), (EMAIL, EMAIL), ([],), (EMAIL + "\n",), (EMAIL + "\x00",), ("other@kind.invalid",)):
            with self.subTest(addresses=addresses), patch.object(CREATE.login_lane, "LaneHttp") as lane:
                self.write_environment(*addresses)
                with self.assertRaisesRegex(CREATE.rights.CheckFailed, "synthetic Kind login fixture"):
                    self.create()
                lane.assert_not_called()
                result = self.evidence()
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertIn("synthetic Kind login fixture", result.stderr)


if __name__ == "__main__":
    unittest.main()
