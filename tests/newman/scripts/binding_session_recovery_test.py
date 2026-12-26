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
from unittest.mock import Mock, patch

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


def verification(message, code):
    return f"Message-ID: <{message}@example.test>\r\n\r\nКод подтверждения:\r\n\r\n    {code}\r\n"


class AnonymousReplyTest(unittest.TestCase):
    def test_open_pair_counts_one_new_anonymous_admission_after_other_cases(self):
        for initial in (0, recovery.SOURCE_LIMIT + 4):
            for delta in (0, 1, 2):
                with self.subTest(initial=initial, delta=delta):
                    scenario = recovery.Scenario(None, None, None)
                    scenario.register = Mock(return_value=SimpleNamespace(address="synthetic@example.test"))
                    scenario.requested = Mock(return_value=anonymous())
                    scenario.letter = Mock(return_value="fixture")
                    scenario.no_letters = Mock()
                    scenario.state = Mock(side_effect=[
                        {"admitted": initial},
                        {"admitted": 1, "pending": 0, "mail": 1, "bound": 1, "recipient_charged": 1},
                        {"admitted": initial + delta, "pending": 0, "mail": 0, "bound": 0,
                         "recipient_charged": 0, "live": 0, "consumed": 0},
                    ])
                    if delta == 1:
                        scenario.ordinary_pair(None, None, None)
                        self.assertEqual(scenario.evidence["pairs"]["open"], recovery.expected_evidence()["pairs"]["open"])
                    else:
                        with self.assertRaisesRegex(recovery.Failed, "unexpected number of admissions"):
                            scenario.ordinary_pair(None, None, None)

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
    def test_reassigned_address_waits_for_the_new_owners_letter_before_confirming(self):
        old = verification("prior", "first")
        new = verification("current", "second")
        mailbox = SimpleNamespace(letters=Mock(side_effect=[
            [old], [old, mail(), old], [old, mail(), new, old, new],
        ]))
        scenario = recovery.Scenario(None, mailbox, None)
        a, b = SimpleNamespace(alias="C"), SimpleNamespace(alias="B")
        person = "usr" + "a" * 17
        with patch.object(recovery, "form"), patch.object(recovery, "submit") as submit, \
                patch.object(recovery, "session", side_effect=[(person, "original"), (None, "verified")]), \
                patch.object(scenario, "query"), patch.object(recovery.time, "sleep") as sleep:
            result = scenario.register("new-owner", a, b, address="reassigned@example.test")
        self.assertEqual((result.identity, result.carrier), (person, "verified"))
        self.assertEqual(mailbox.letters.call_count, 3)
        sleep.assert_called_once_with(recovery.LETTER_POLL_S)
        self.assertEqual(submit.call_count, 2)
        self.assertIs(submit.call_args_list[0].args[0], a)
        self.assertIs(submit.call_args.args[0], b)
        self.assertEqual(submit.call_args.kwargs, {"code": "second"})

    def test_verification_rejects_ambiguous_or_changed_mail_history(self):
        old = verification("prior", "first")
        new = verification("current", "second")
        before = recovery.verification_letters([old])
        self.assertEqual(recovery.new_verification_code([new], {}), "second")
        self.assertIsNone(recovery.new_verification_code([old, old, mail()], before))
        for letters in ([new], [old, verification("prior", "changed")],
                        [old, new, verification("another", "third")],
                        [old, new.replace("Message-ID:", "Ignored:")],
                        [old, "Message-ID: <dup@example.test>\r\n" + new]):
            with self.subTest(count=len(letters)), self.assertRaises(recovery.Failed):
                recovery.new_verification_code(letters, before)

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
