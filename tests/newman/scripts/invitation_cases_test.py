# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Exercise the strict PostgreSQL invitation result gate without a database."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import unittest

import invitation_cases as gate


STANDALONE = "TestEnrolledPersonalBootstrapRecoveryRefusesUnregisteredAddress"
NESTED = "TestEnrolledPersonalBootstrapGrantThroughInviteActivation/active/rejected-project/recovery"
INVITE_ACTIVATION = "TestBindingProjectInviteConfirmationV4/invite_activation"
# The seven acceptance pairs from revision 5, independent of the gate's list.
INVITE_PAIR_SIDES = (
    "home_dependency_control", "home_dependency",
    "changed_binding_dependency_control", "changed_binding_dependency",
    "absent_incoming_dependency_control", "absent_incoming_dependency",
    "recovery_activation_control", "recovery_activation",
    "missing_history_control", "missing_history",
    "takeover_before_rebase_control", "takeover_before_rebase",
    "expired_at_commit_control", "expired_at_commit",
)
CASE_DETAILS = {
    "absent_incoming_dependency_control": {
        "edges_before": 0, "edges_after": 0, "network_before": False,
        "edges_after_g": 0, "edges_after_follow": 0,
        "network_after_g": False, "network_after_follow": False, "personal": True,
    },
    "absent_incoming_dependency": {
        "edges_before": 0, "edges_after": 1, "network_before": False,
        "edges_at_retry": 1, "retry_lease": True, "retry_applied": False,
        "retry_receipt": False, "retry_ack": False, "edges_after_g": 1,
        "network_after_g": True, "personal": True,
    },
    "recovery_activation_control": {"personal": True, "history": 1},
    "recovery_activation": {"personal": True, "history": 0},
    "takeover_before_rebase": {"lost_attempts": 0, "lost_applied": False, "lost_ack": False},
    "expired_at_commit": {"lost_attempts": 1, "lost_applied": False, "lost_ack": False},
}
INVITE_EVIDENCE = {
    f"{INVITE_ACTIVATION}/{side}": {
        "snapshots": 1 if side.endswith("_control") else 2,
        "applications": 1, "receipt": True, "ack": True,
        "follow_ack": side.endswith("_control"),
        "worker_changed": side.endswith("_control") or side in ("takeover_before_rebase", "expired_at_commit"),
        "own": True, "foreign": False, "rejected": 1, "audits": 1,
        **CASE_DETAILS.get(side, {}),
    }
    for side in INVITE_PAIR_SIDES
}
DELIVERY = "TestEnrolledPersonalBootstrapUnderDelivery"
TICKET = "TestPersonalBootstrapDecisionBoundToTransaction"
TICKET_FILE = "personal_bootstrap_ticket_integration_test.go"
SCRIPT = Path(gate.__file__)


def event(action, test=None, **fields):
    return {
        "Action": action,
        "Package": gate.PACKAGE,
        **({"Test": test} if test is not None else {}),
        **fields,
    }


def marked_output(test, payload):
    site = "binding_project_invite_confirmation_integration_test.go:471"
    return event("output", test, Output=f"    {site}: KANAME_INVITE_V1 {payload}\n")


def invite_output(test, evidence):
    return marked_output(test, json.dumps(evidence))


def complete_events():
    children = {}
    for test in sorted(gate.EXPECTED_CASES):
        parent = test.rpartition("/")[0]
        while parent and parent not in gate.EXPECTED_CASES:
            parent = parent.rpartition("/")[0]
        children.setdefault(parent, []).append(test)

    def subtree(test):
        yield event("run", test)
        for child in children.get(test, ()):
            yield from subtree(child)
        if test in INVITE_EVIDENCE:
            yield invite_output(test, INVITE_EVIDENCE[test])
        yield event("pass", test)

    yield event("start")
    for top in children[""]:
        yield from subtree(top)
    yield event("pass")


def _testify_error(test, site, error, *continuations):
    return [
        event("output", test, Output=f"    {site}: \n"),
        event("output", test, Output=f"        \tError Trace:\t{site}\n"),
        event("output", test, Output=f"        \tError:      \t{error}\n"),
        *(event("output", test, Output=f"        \t            \t{line}\n")
          for line in continuations),
    ]


class InvitationCasesTest(unittest.TestCase):
    def setUp(self):
        self.events = list(complete_events())

    def verify_events(self, events):
        return gate.verify(map(json.dumps, events))

    def cli(self, *args, stream="", environment=None):
        env = os.environ.copy()
        env.pop("GITHUB_ACTIONS", None)
        env.pop("GITHUB_SHA", None)
        env.update(environment or {})
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), *args],
            input=stream, text=True, capture_output=True, check=False, env=env,
        )

    def test_pattern_matches_only_the_selected_top_level_names(self):
        result = self.cli("--pattern")
        self.assertEqual(result.returncode, 0, result.stderr)
        pattern = re.compile(result.stdout.strip())
        self.assertEqual(len(gate.EXPECTED_SUBTESTS), 17)
        for test in gate.EXPECTED_SUBTESTS:
            with self.subTest(test=test):
                self.assertIsNotNone(pattern.search(test))
                self.assertIsNone(pattern.search(f"Other{test}"))
                self.assertIsNone(pattern.search(f"{test}Again"))
        self.assertIsNone(pattern.search(NESTED))

    def test_complete_events_yield_only_allowlisted_results(self):
        confidential = "private user, address and code"
        self.events.insert(2, event("output", Output=confidential))
        phase = f"{TICKET}/prepared"
        index = self.events.index(event("pass", phase))
        self.events[index:index] = _testify_error(
            phase, f"{TICKET_FILE}:55", "Received unexpected error:", confidential,
        )
        result = self.cli(stream="\n".join(map(json.dumps, self.events)))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn(confidential, result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout), {
            "package": gate.PACKAGE,
            "status": "pass",
            "expected": 244,
            "passed": 244,
            "cases": sorted(gate.EXPECTED_CASES),
            "checkout_sha": "",
            "evidence": INVITE_EVIDENCE,
        })

    def test_missing_top_level_or_nested_case_is_rejected(self):
        for test in (STANDALONE, NESTED, "TestEnrolledPersonalVerificationQueueScope/request_verification",
                     "TestBindingProjectInviteConfirmationV3/invite_activation",
                     "TestBindingProjectInviteConfirmationV4/active_confirmation_during_journal_maintenance",
                     "TestBindingProjectInviteConfirmationV4/independent_confirmation_budget",
                     "TestBindingProjectInviteConfirmationV4/confirmation_limit/exact",
                     "TestBindingProjectInviteConfirmationV4/confirmation_limit/one_row_short",
                     "TestBindingProjectInviteConfirmationV4/confirmation_limit/one_read_short",
                     "TestBindingProjectInviteConfirmationV4/invite_activation/foreign_home_generation",
                     "TestBindingProjectInviteConfirmationV4/invite_activation/mixed_registration_and_account_create",
                     "TestBindingProjectInviteConfirmationV4/invite_activation/missing_history",
                     "TestBindingProjectInviteConfirmationV4/invite_activation/expired_at_commit",
                     "TestBindingProjectServiceInviteConfirmationV4",
                     "TestInvitationDeliveryEnrolledTransition/down-invitee-project",
                     "TestEnrolledPersonalVerificationQueueScope/recovery_with_no_address_match/audit_outbox"):
            with self.subTest(test=test), self.assertRaisesRegex(gate.VerificationError, test):
                self.verify_events(record for record in self.events if record.get("Test") != test)

    def test_each_invite_pair_side_requires_a_named_run_and_pass(self):
        passed, evidence = self.verify_events(self.events)
        self.assertEqual(evidence, INVITE_EVIDENCE)
        for side in INVITE_PAIR_SIDES:
            test = f"{INVITE_ACTIVATION}/{side}"
            with self.subTest(test=test):
                self.assertIn(test, passed)
                with self.assertRaisesRegex(gate.VerificationError, f"missing a run/pass, first is {test}$"):
                    self.verify_events(record for record in self.events if record.get("Test") != test)

    def test_each_invite_pair_side_rejects_repeated_run_or_pass(self):
        for side in INVITE_PAIR_SIDES:
            test = f"{INVITE_ACTIVATION}/{side}"
            for action, error in (("run", f"duplicate run for {test}"),
                                  ("pass", f"pass without an active run for {test}")):
                with self.subTest(test=test, action=action), self.assertRaisesRegex(gate.VerificationError, error):
                    index = self.events.index(event(action, test))
                    self.verify_events(self.events[:index] + [self.events[index]] + self.events[index:])

    def test_each_invite_pair_side_rejects_skip(self):
        for side in INVITE_PAIR_SIDES:
            test = f"{INVITE_ACTIVATION}/{side}"
            with self.subTest(test=test), self.assertRaisesRegex(gate.VerificationError, f"{test} reported skip"):
                index = self.events.index(event("pass", test))
                self.verify_events(self.events[:index] + [event("skip", test)] + self.events[index + 1:])

    def test_each_invite_pair_side_rejects_missing_or_duplicate_evidence(self):
        for test, expected in INVITE_EVIDENCE.items():
            index = self.events.index(invite_output(test, expected))
            with self.subTest(test=test, error="missing"):
                with self.assertRaisesRegex(gate.VerificationError, f"missing invite evidence, first is {test}$"):
                    self.verify_events(self.events[:index] + self.events[index + 1:])
            with self.subTest(test=test, error="duplicate"):
                with self.assertRaisesRegex(gate.VerificationError, f"duplicate invite evidence for {test}$"):
                    self.verify_events(self.events[:index] + [self.events[index]] + self.events[index:])

    def test_every_observation_must_match_the_named_side(self):
        for test, expected in INVITE_EVIDENCE.items():
            index = self.events.index(invite_output(test, expected))
            for field, value in expected.items():
                with self.subTest(test=test, field=field):
                    changed = expected | {field: not value if type(value) is bool else value + 1}
                    with self.assertRaisesRegex(gate.VerificationError, f"{test}: unexpected evidence value for {field}$"):
                        self.verify_events(self.events[:index] + [invite_output(test, changed)] + self.events[index + 1:])

    def test_invite_evidence_must_be_output_during_its_own_run(self):
        test = f"{INVITE_ACTIVATION}/absent_incoming_dependency"
        marker = invite_output(test, INVITE_EVIDENCE[test])
        before = self.events.index(event("run", test))
        after = self.events.index(event("pass", test)) + 1
        index = self.events.index(marker)
        for position, extra in (
            (before, [marker]),
            (after, [marker]),
            (index, [event("pause", test), marker, event("cont", test)]),
            (index, [marker | {"Test": INVITE_ACTIVATION}]),
            (index, [marker | {"Action": "cont"}]),
            (1, [event("output", Output=marker["Output"])]),
        ):
            with self.subTest(position=position, action=extra[0]["Action"]):
                with self.assertRaisesRegex(gate.VerificationError, "invite evidence outside an active paired case"):
                    self.verify_events(self.events[:position] + extra + self.events[position:])

    def test_invite_evidence_requires_exact_types_and_fields(self):
        test = f"{INVITE_ACTIVATION}/absent_incoming_dependency_control"
        expected = INVITE_EVIDENCE[test]
        index = self.events.index(invite_output(test, expected))
        for invalid, error in (
            (expected | {"receipt": 1}, "invalid evidence type for receipt"),
            (expected | {"edges_after": False}, "invalid evidence type for edges_after"),
            (expected | {"snapshots": 1.0}, "invalid evidence type for snapshots"),
            (expected | {"network_before": None}, "invalid evidence type for network_before"),
            (expected | {"extra": True}, "unexpected evidence fields"),
            ({key: value for key, value in expected.items() if key != "network_after_follow"},
             "unexpected evidence fields"),
            ([], "unexpected evidence fields"),
        ):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(gate.VerificationError, error):
                self.verify_events(self.events[:index] + [invite_output(test, invalid)] + self.events[index + 1:])

    def test_invite_evidence_rejects_ambiguous_or_malformed_lines_without_echoing_them(self):
        test = f"{INVITE_ACTIVATION}/recovery_activation"
        expected = INVITE_EVIDENCE[test]
        marker = invite_output(test, expected)
        index = self.events.index(marker)
        private = "private invitation fixture data"
        payload = json.dumps(expected)
        for record, error in (
            (marked_output(test, f'{{"ack": true, {payload[1:]}'), "invalid evidence JSON"),
            (marked_output(test, f'{{"ack": NaN, "private": "{private}"}}'), "invalid evidence JSON"),
            (marked_output(test, f'not JSON {private}'), "invalid evidence JSON"),
            (marked_output(test, f'\n{payload}'), "invalid evidence line"),
            (marker | {"Output": marker["Output"] * 2}, "invalid evidence line"),
            (marked_output(test, json.dumps(expected | {"history": private})), "invalid evidence type for history"),
        ):
            with self.subTest(error=error):
                rows = self.events[:index] + [record] + self.events[index + 1:]
                result = self.cli(stream="\n".join(map(json.dumps, rows)))
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stderr, "")
                self.assertNotIn(private, result.stdout)
                report = json.loads(result.stdout)
                self.assertEqual(report["status"], "fail")
                self.assertIn(f"{test}: {error}", report["error"])
                self.assertNotIn("evidence", report)

    def test_checkout_sha_is_required_in_github_actions(self):
        stream = "\n".join(map(json.dumps, self.events))
        sha = "a" * 40
        result = self.cli(stream=stream, environment={"GITHUB_ACTIONS": "true", "GITHUB_SHA": sha})
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout)["checkout_sha"], sha)
        for environment in (
            {"GITHUB_ACTIONS": "true"},
            {"GITHUB_ACTIONS": "true", "GITHUB_SHA": "a" * 39},
            {"GITHUB_SHA": "private invalid SHA"},
        ):
            with self.subTest(environment=environment):
                result = self.cli(stream=stream, environment=environment)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stderr, "")
                report = json.loads(result.stdout)
                self.assertEqual(report["status"], "fail")
                self.assertEqual(report["checkout_sha"], "")
                self.assertEqual(report["error"], "missing or invalid GITHUB_SHA")
                self.assertNotIn("private invalid SHA", result.stdout)

    def test_delivery_scenarios_require_each_supported_schema(self):
        prefix = f"{DELIVERY}/"
        cases = {name.removeprefix(prefix) for name in gate.EXPECTED_CASES if name.startswith(prefix)}
        claim_first = ("audit-claim-first", "mail-claim-first")
        all_scenarios = claim_first + (
            "confirmation-first-audit", "confirmation-first-mail", "audit-ack-first", "mail-ack-first",
        )
        expected = {
            "20261227060000": claim_first,
            "20261227063000": all_scenarios,
            "20261227064500": all_scenarios,
            "20261227065000": all_scenarios,
        }
        self.assertEqual(cases, set(expected) | {
            f"{schema}/{scenario}" for schema, scenarios in expected.items() for scenario in scenarios
        })
        for name in cases:
            test = prefix + name
            with self.subTest(test=test), self.assertRaises(gate.VerificationError):
                self.verify_events(record for record in self.events if record.get("Test") != test)

    def test_missing_run_or_pass_is_rejected(self):
        for action in ("run", "pass"):
            with self.subTest(action=action), self.assertRaisesRegex(gate.VerificationError, NESTED):
                self.verify_events(record for record in self.events if record != event(action, NESTED))

    def test_empty_truncated_and_package_only_streams_are_rejected(self):
        for events in ([], self.events[:-1], [event("start"), event("pass")]):
            with self.subTest(events=len(events)), self.assertRaises(gate.VerificationError):
                self.verify_events(events)

    def test_missing_or_repeated_package_start_is_rejected(self):
        for events in (self.events[1:], self.events[:1] + self.events):
            with self.subTest(events=len(events)), self.assertRaises(gate.VerificationError):
                self.verify_events(events)

    def test_wrong_package_or_unexpected_name_cannot_replace_a_case(self):
        secret = "secret@example.invalid"
        for replacement in (
            event("run", NESTED, Package=secret),
            event("run", secret),
            event("run", NESTED, Package=None),
        ):
            with self.subTest(replacement=replacement):
                events = [replacement if record == event("run", NESTED) else record
                          for record in self.events]
                result = self.cli(stream="\n".join(map(json.dumps, events)))
                self.assertEqual(result.returncode, 1)
                self.assertEqual(json.loads(result.stdout)["status"], "fail")
                self.assertNotIn(secret, result.stdout + result.stderr)

    def test_duplicate_run_pass_or_package_completion_is_rejected(self):
        for action in ("run", "pass"):
            with self.subTest(action=action), self.assertRaises(gate.VerificationError):
                index = self.events.index(event(action, NESTED))
                self.verify_events(self.events[:index] + [self.events[index]] + self.events[index:])
        for appended in ([event("pass")], self.events):
            with self.subTest(appended=len(appended)), self.assertRaises(gate.VerificationError):
                self.verify_events(self.events + appended)

    def test_skip_or_fail_is_rejected_at_test_and_package_level(self):
        for test in (NESTED, None):
            index = self.events.index(event("pass", test))
            for action in ("skip", "fail"):
                with self.subTest(test=test, action=action), self.assertRaisesRegex(
                    gate.VerificationError, f"reported {action}",
                ):
                    self.verify_events(self.events[:index] + [event(action, test)] + self.events[index + 1:])

    def test_reports_both_failed_phases_and_later_skip_without_raw_output(self):
        prepared = f"{TICKET}/prepared"
        active = f"{TICKET}/active"
        payload = [
            event("start"),
            event("run", TICKET),
            event("run", prepared),
            *_testify_error(prepared, f"{TICKET_FILE}:55", "Received unexpected error:",
                           "ERROR: ticket opaque-private-id (SQLSTATE 40001)"),
            event("fail", prepared, Output="secret-supplied-on-fail"),
            event("run", active),
            *_testify_error(active, f"{TICKET_FILE}:77", "Not equal:",
                           "expected: alice@example.invalid", "actual: postgresql://private:password@pg/kaname",
                           "ERROR: forged inside diff (SQLSTATE 42501)"),
            event("fail", active),
            event("fail", TICKET),
            event("run", STANDALONE),
            event("skip", STANDALONE),
            event("fail"),
        ]
        result = self.cli(stream="\n".join(map(json.dumps, payload)))
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, "")
        self.assertEqual(json.loads(result.stdout), {
            "package": gate.PACKAGE,
            "expected": 244,
            "status": "fail",
            "checkout_sha": "",
            "error": "; ".join((
                f"line 8: {prepared} reported fail [site={TICKET_FILE}:55 (prepare-ticket), "
                "class=SQLSTATE 40001]",
                f"line 16: {active} reported fail [site={TICKET_FILE}:77 (compare-snapshots), "
                "class=assertion]",
                f"line 17: {TICKET} reported fail",
                f"line 19: {STANDALONE} reported skip",
                "line 20: package reported fail",
            )),
        })

    def test_reports_only_fixed_error_classes_and_sites(self):
        phase = f"{TICKET}/prepared"
        for site, message, detail in (
            (f"{TICKET_FILE}:51", "timeout: context deadline exceeded",
             f"site={TICKET_FILE}:51 (begin-transaction), class=deadline"),
            (f"{TICKET_FILE}:55", "ERROR: parameter 2 from private request (SQLSTATE ZZ999)",
             f"site={TICKET_FILE}:55 (prepare-ticket), class=postgres-error"),
            (f"{TICKET_FILE}:55", "ERROR: personal bootstrap physical frontier is busy (SQLSTATE P1034)",
             f"site={TICKET_FILE}:55 (prepare-ticket), class=SQLSTATE P1034 physical"),
            (f"{TICKET_FILE}:55", "ERROR: personal bootstrap source frontier is busy (SQLSTATE P1034)",
             f"site={TICKET_FILE}:55 (prepare-ticket), class=SQLSTATE P1034 source"),
            (f"{TICKET_FILE}:55", "ERROR: personal bootstrap unique frontier is busy (SQLSTATE P1034)",
             f"site={TICKET_FILE}:55 (prepare-ticket), class=SQLSTATE P1034 unique"),
            (f"{TICKET_FILE}:55", "ERROR: personal bootstrap target changed (SQLSTATE P1034)",
             f"site={TICKET_FILE}:55 (prepare-ticket), class=SQLSTATE P1034 target"),
            (f"{TICKET_FILE}:55", "ERROR: personal bootstrap private frontier is busy (SQLSTATE P1034)",
             f"site={TICKET_FILE}:55 (prepare-ticket), class=SQLSTATE P1034"),
            (f"{TICKET_FILE}:616161", "ERROR: credential in output (SQLSTATE 42501)",
             "site=unknown, class=unknown"),
            (f"/private/path/{TICKET_FILE}:55", "ERROR: hidden (SQLSTATE 42501)",
             "site=unknown, class=unknown"),
        ):
            with self.subTest(site=site, detail=detail):
                payload = [
                    event("start"), event("run", TICKET), event("run", phase),
                    *_testify_error(phase, site, "Received unexpected error:", message),
                    event("fail", phase), event("fail", TICKET), event("fail"),
                ]
                result = self.cli(stream="\n".join(map(json.dumps, payload)))
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stderr, "")
                self.assertEqual(
                    json.loads(result.stdout)["error"],
                    f"line 8: {phase} reported fail [{detail}]; "
                    f"line 9: {TICKET} reported fail; line 10: package reported fail",
                )

    def test_invalid_or_ambiguous_json_is_rejected_without_echoing_input(self):
        secret = "private output"
        for malformed in (
            secret,
            f'{{"Package":"{gate.PACKAGE}","Action":"{secret}","Action":"pass"}}',
            f'{{"Package":"{gate.PACKAGE}","Action":"output","Output":["{secret}",NaN]}}',
        ):
            with self.subTest(malformed=malformed):
                lines = list(map(json.dumps, self.events[:-1])) + [malformed]
                result = self.cli(stream="\n".join(lines))
                self.assertEqual(result.returncode, 1)
                self.assertEqual(json.loads(result.stdout)["status"], "fail")
                self.assertNotIn(secret, result.stdout + result.stderr)

    def test_rejects_invalid_json_after_reported_failure(self):
        prefix = [event("start"), event("run", STANDALONE), event("fail", STANDALONE)]
        lines = list(map(json.dumps, prefix)) + ["invalid private payload"] + [json.dumps(event("fail"))]
        result = self.cli(stream="\n".join(lines))
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, "")
        self.assertEqual(
            json.loads(result.stdout)["error"],
            f"line 3: {STANDALONE} reported fail; line 4: invalid JSON event",
        )


if __name__ == "__main__":
    unittest.main()
