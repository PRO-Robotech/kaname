# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Require every role scenario and reject an unbound or partial stream."""

import json
from pathlib import Path
import re
import subprocess
import sys
import unittest

import role_output_cases as gate

REVISION = "c" * 40


def events():
    def record(action, name=None):
        data = {"Package": gate.PACKAGE, "Action": action}
        if name:
            data["Test"] = name
        return data

    def group(name):
        yield record("run", name)
        for child in sorted(s for s in gate.EXPECTED_CASES if s.rpartition("/")[0] == name):
            yield from group(child)
        yield record("pass", name)

    yield record("start")
    for case in gate.EXPECTED_SUBTESTS:
        yield from group(case)
    yield record("pass")


class RoleOutputCasesTest(unittest.TestCase):
    def setUp(self):
        self.events = list(events())

    def verify(self, records, expected=REVISION, actual=REVISION):
        return gate.verify(map(json.dumps, records), expected, actual)

    def test_exact_cases_and_filter(self):
        self.assertEqual(len(gate.EXPECTED_SUBTESTS), 13)
        self.assertEqual(len(gate.EXPECTED_CASES), 135)
        self.assertEqual(self.verify(self.events), sorted(gate.EXPECTED_CASES))
        pattern = subprocess.check_output([sys.executable, "-B", str(Path(gate.__file__)), "--pattern"],
                                          text=True).strip()
        for case in gate.EXPECTED_SUBTESTS:
            self.assertRegex(case, pattern)
            self.assertIsNone(re.search(pattern, case + "Extra"))
        self.assertIn("TestRoleGen1EnrolledWriterPublicCreateUpdate/verified-creation-history", gate.EXPECTED_CASES)
        self.assertIn("TestRoleGen1EnrolledWriterPublicCreateUpdate/create-scope-contention-diagnostic", gate.EXPECTED_CASES)
        for queue in ("audit", "reconcile"):
            for phase in ("prepared", "active"):
                prefix = f"TestRoleGen1EnrolledOutputSlots/{phase}/{queue}/"
                names = [name for name in gate.EXPECTED_CASES if name.startswith(prefix)]
                self.assertEqual(len(names), 18 if queue == "audit" else 17)

    def test_exact_checkout(self):
        for expected, actual in ((REVISION, "a" * 40), ("a", "a"), ("", ""), (None, None)):
            with self.subTest(expected=expected, actual=actual), self.assertRaises(gate.VerificationError):
                self.verify(self.events, expected, actual)

    def test_each_case_is_mandatory(self):
        for name in gate.EXPECTED_CASES:
            with self.subTest(name=name), self.assertRaises(gate.VerificationError):
                self.verify(r for r in self.events if r.get("Test") != name)

    def test_missing_skipped_duplicate_or_failed(self):
        for records in ([], self.events[1:], self.events[:-1], self.events + self.events,
                        [*self.events[:3], *self.events[2:]]):
            with self.assertRaises(gate.VerificationError):
                self.verify(records)
        for action in ("skip", "fail"):
            with self.assertRaises(gate.VerificationError):
                self.verify([*self.events[:2], dict(self.events[2], Action=action), *self.events[2:]])
        with self.assertRaises(gate.VerificationError):
            self.verify([dict(self.events[0], Package="unrelated"), *self.events[1:]])

    def test_reports_all_failed_or_skipped_role_cases(self):
        first, second = tuple(gate.EXPECTED_SUBTESTS)[:2]
        records = [
            self.events[0],
            {"Package": gate.PACKAGE, "Action": "run", "Test": first},
            {"Package": gate.PACKAGE, "Action": "fail", "Test": first},
            {"Package": gate.PACKAGE, "Action": "run", "Test": second},
            {"Package": gate.PACKAGE, "Action": "output", "Test": second,
             "Output": "private role fixture at personal_bootstrap_ticket_integration_test.go:55"},
            {"Package": gate.PACKAGE, "Action": "skip", "Test": second},
            {"Package": gate.PACKAGE, "Action": "fail"},
        ]
        with self.assertRaises(gate.VerificationError) as failure:
            self.verify(records)
        error = f"line 3: {first} reported fail; line 6: {second} reported skip; line 7: package reported fail"
        self.assertEqual(str(failure.exception), error)
        for extra, message in (
            ([dict(records[-1], Action="output", Output="private trailing fixture")],
             "line 8: event after package completion"),
            ([], "missing package completion"),
        ):
            with self.subTest(message=message), self.assertRaises(gate.VerificationError) as failure:
                self.verify([*records, *extra] if extra else records[:-1])
            prefix = error if extra else error.rpartition("; ")[0]
            self.assertEqual(str(failure.exception), f"{prefix}; {message}")

    def test_malformed_role_stream_after_first_failure_stays_rejected(self):
        first = next(iter(gate.EXPECTED_SUBTESTS))
        records = [
            self.events[0],
            {"Package": gate.PACKAGE, "Action": "run", "Test": first},
            {"Package": gate.PACKAGE, "Action": "fail", "Test": first},
            {"Package": gate.PACKAGE, "Action": "fail", "Test": "private fixture"},
        ]
        with self.assertRaises(gate.VerificationError) as failure:
            self.verify(records)
        self.assertEqual(
            str(failure.exception), f"line 3: {first} reported fail; line 4: unexpected test name",
        )

    def test_cli_does_not_print_raw_results(self):
        for records, expected in ((self.events, True), (self.events[:-1], False)):
            payload = [records[0], dict(records[0], Action="output", Output="private fixture"), *records[1:]]
            result = subprocess.run([sys.executable, "-B", gate.__file__, "--expected-sha", REVISION,
                                     "--checkout-sha", REVISION], text=True, capture_output=True,
                                    input="".join(json.dumps(row) + "\n" for row in payload))
            self.assertEqual(result.returncode == 0, expected)
            self.assertNotIn("private fixture", result.stdout + result.stderr)
            report = json.loads(result.stdout)
            if expected:
                self.assertEqual(report["sha"], REVISION)
                self.assertEqual(report["passed"], len(gate.EXPECTED_CASES))
                self.assertEqual(report["cases"], sorted(gate.EXPECTED_CASES))


if __name__ == "__main__":
    unittest.main()
