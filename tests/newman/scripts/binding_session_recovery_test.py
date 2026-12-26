#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Test safe S28 evidence validation and the anonymous recovery HTTP contract."""

from copy import deepcopy
from datetime import datetime
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
from types import SimpleNamespace
import sys
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
root = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(root / "tests" / "authz-fixtures"))
spec = spec_from_file_location("session_recovery", root / "operator" / "test" / "kind" / "session-recovery.py")
recovery = module_from_spec(spec)
sys.modules[spec.name] = recovery
spec.loader.exec_module(recovery)


def anonymous():
    return json.dumps({"nextStep": recovery.NEXT_STEP}).encode()


def mail(message_id="<fixture@kaname.example.test>", *, code="ABCDE-FGHJK", deadline="01.02.2027 03:04:05.01"):
    return (f"Message-ID: {message_id}\r\nSubject: Recovery\r\n\r\nКод восстановления:\r\n\r\n"
            f"    {code}\r\n\r\nКод действует до {deadline} UTC и применяется один раз.\r\n")


class AnonymousReplyTest(unittest.TestCase):
    def test_exact_body_and_no_set_cookie(self):
        body = anonymous()
        self.assertIs(recovery.anonymous_reply((200, [], body)), body)
        for reply in ((503, [], body), (200, ["kaname_form="], body), (200, ["unrelated=1"], body),
                      (200, [], b'{"nextStep":"other"}'), (200, [], b'[]'), (200, [], b'{'),
                      (200, [], json.dumps({"nextStep": recovery.NEXT_STEP, "recipient": "present"}).encode())):
            with self.subTest(reply=reply), self.assertRaises(recovery.Failed):
                recovery.anonymous_reply(reply)

    def test_pair_detects_even_a_wire_body_difference(self):
        run = recovery.Scenario(None, None, None)
        good = recovery.anonymous_reply((200, [], anonymous()))
        different = recovery.anonymous_reply((200, [], anonymous() + b"\n"))
        with self.assertRaises(recovery.Failed):
            run.pair("open", good, different)
        run.pair("open", good, good)
        self.assertEqual(run.evidence["pairs"]["open"], recovery.expected_evidence()["pairs"]["open"])

    def test_refusal_never_leaks_session_or_cookie(self):
        recovery.refused((401, [], b'{"code":16,"message":"refused"}'), 16, 401, "Replay")
        for reply in ((401, ["unexpected="], b'{"code":16}'), (401, [], b'{"code":16,"session":{}}'),
                      (401, [], b'{"code":14}'), (200, [], b'{"code":16}')):
            with self.subTest(reply=reply), self.assertRaises(recovery.Failed):
                recovery.refused(reply, 16, 401, "Replay")

    def test_unread_recovery_posts_send_body_without_reading_an_acknowledgement(self):
        pod = SimpleNamespace(lane=SimpleNamespace(base="https://localhost:1234", ctx=object()))
        with patch.object(recovery, "HTTPSConnection") as transport:
            connection = transport.return_value
            with recovery.wire_request(pod, "2001:db8::1", "POST", recovery.RECOVERY, fields={"email": "fixture"}):
                connection.request.assert_called_once()
                connection.close.assert_not_called()
            connection.getresponse.assert_not_called()
            connection.close.assert_called_once()


class MailboxTest(unittest.TestCase):
    def test_same_transport_message_is_one_obligation_with_the_same_deadline(self):
        first = mail()
        second = mail("<second@kaname.example.test>", code="ZZZZZ-YYYYY", deadline="01.02.2027 03:05:05")
        self.assertEqual(recovery.recovery_letters([first, first, second, "Verification letter"]),
                         [("ABCDE-FGHJK", datetime(2027, 2, 1, 3, 4, 5, 10000)),
                          ("ZZZZZ-YYYYY", datetime(2027, 2, 1, 3, 5, 5))])

    def test_missing_deadline_or_inconsistent_retry_is_a_failure(self):
        first = mail()
        for letters in ([first.split("Код действует до")[0]], [first, mail(code="ZZZZZ-YYYYY")],
                        [first, mail(deadline="01.02.2027 03:05:05")], [first.replace("Message-ID:", "Ignored:")]):
            with self.subTest(case=len(letters)), self.assertRaises(recovery.Failed):
                recovery.recovery_letters(letters)


class EvidenceTest(unittest.TestCase):
    def test_schema_rejects_missing_mutated_or_extra_observations(self):
        evidence = recovery.expected_evidence()
        recovery.validate_evidence(evidence)
        for key in evidence:
            variant = deepcopy(evidence)
            del variant[key]
            with self.subTest(removed=key), self.assertRaises(recovery.Failed):
                recovery.validate_evidence(variant)
        for area, key, bad in (("handoff", "source", "B"), ("handoff", "replacement_codes", True),
                               ("handoff", "replay_http", 200), ("pairs", "unexpected", {}),
                               ("discarded_response", "durable_requests", 0),
                               ("recipient_window", "prior_code_preserved", False),
                               ("source_window", "extra_admissions", 1)):
            variant = deepcopy(evidence)
            variant[area][key] = bad
            with self.subTest(area=area, key=key), self.assertRaises(recovery.Failed):
                recovery.validate_evidence(variant)

    def test_handoff_requires_different_uid_and_actual_pod_absence(self):
        source = SimpleNamespace(alias="A", uid="original", name="original-pod")
        b, c = SimpleNamespace(alias="B"), SimpleNamespace(alias="C")
        installation = SimpleNamespace(k=lambda *_: "pod/original-pod")
        scenario = recovery.Scenario(installation, None, None)
        scenario.anchor = (source, None, None, None)
        for uid in ("original", "replacement"):
            replacement = SimpleNamespace(alias="A2", uid=uid)
            with self.subTest(uid=uid), self.assertRaisesRegex(recovery.Failed, "original recovery admission replica"):
                scenario.after(replacement, b, c)

    def test_failed_release_does_not_switch_the_admission_barrier(self):
        scenario = recovery.Scenario(SimpleNamespace(query=lambda _: False), None, None)
        with patch.object(scenario, "mode") as set_mode:
            with self.assertRaisesRegex(recovery.Failed, "unexpected request or deadline"):
                scenario.release("expired", expire=True)
            set_mode.assert_not_called()


if __name__ == "__main__":
    unittest.main()
