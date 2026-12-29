# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

import json
import re
import runpy
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
CHECK = runpy.run_path(str(ROOT / ".github/scripts/operation-recovery-cases.py"))
VERIFY = CHECK["verify_go_results"]
VerificationError = CHECK["VerificationError"]
PACKAGE = f"{CHECK['MODULE']}/one"
OTHER_PACKAGE = f"{CHECK['MODULE']}/two"
TESTS = {"one": {"TestParent": ("child", "child/negative")}, "two": {"TestOther": ()}}
PARENT = "TestParent"
CHILD = f"{PARENT}/child"
NEGATIVE = f"{CHILD}/negative"


def event(action, test=None, package=PACKAGE, **fields):
    record = {"Action": action, "Package": package, **fields}
    if test is not None:
        record["Test"] = test
    return json.dumps(record)


def complete_run():
    return [
        event("start"), event("run", PARENT), event("run", CHILD),
        event("start", package=OTHER_PACKAGE), event("run", "TestOther", package=OTHER_PACKAGE),
        event("run", NEGATIVE), event("output", NEGATIVE, Output="fixture output"),
        event("pass", "TestOther", package=OTHER_PACKAGE), event("pass", package=OTHER_PACKAGE),
        event("pass", NEGATIVE), event("pass", CHILD), event("pass", PARENT), event("pass"),
    ]


class OperationRecoveryCasesTest(unittest.TestCase):
    def test_both_halves_select_only_their_required_tests(self):
        for half, packages in CHECK["HALVES"].items():
            with self.subTest(half=half):
                pattern, *paths = CHECK["selection"](packages)
                self.assertEqual(paths, ["./" + package for package in packages])
                for tests in packages.values():
                    for test in tests:
                        self.assertIsNotNone(re.fullmatch(pattern, test))
                        self.assertIsNone(re.fullmatch(pattern, test + "Similar"))
                for diagnostic in ("TestDistPopulationPendingGen1", "TestDistBindingInventoryAuthorityDefinitions",
                                   CHECK["CREDENTIAL_DELIVERY"]):
                    self.assertIsNone(re.fullmatch(pattern, diagnostic))

    def test_shared_packages_have_disjoint_complete_coverage(self):
        halves = CHECK["HALVES"]
        self.assertEqual(set(halves), {"entry", "keys"})
        for package in ("cmd/migrator", CHECK["PG_PACKAGE"]):
            entry, keys = (set(halves[name][package]) for name in ("entry", "keys"))
            self.assertTrue(entry and keys)
            self.assertFalse(entry & keys)
        for package, name in (
            ("cmd/kaname", "TestOperationExecutionInternalListenerReadOnly"),
            ("cmd/migrator", "TestHistoricalOperationExecutionMigrationCLIRoundTrip"),
            ("cmd/migrator", "TestManagedUpRejectsHistoricalOperationExecutionLedger"),
            ("cmd/migrator", "TestOperationTransferInterruptedSource"),
            (CHECK["PG_PACKAGE"], "TestOperationExecutionMigrationRoundTrip"),
            (CHECK["PG_PACKAGE"], "TestOperationLegacyRecoveryOracle"),
            (CHECK["PG_PACKAGE"], "TestOperationLegacyTerminalDuringMigration"),
            (CHECK["PG_PACKAGE"], "TestOperationLegacyTerminalTransition"),
        ):
            self.assertIn(name, halves["entry"][package])
            selection, *_ = CHECK["selection"](halves["keys"])
            self.assertIsNone(re.fullmatch(selection, name))

    def test_historical_cli_requires_both_directions_and_their_controls(self):
        name = "TestHistoricalOperationExecutionMigrationCLIRoundTrip"
        self.assertCountEqual(CHECK["ENTRY"]["cmd/migrator"][name], (
            "single-down", "targeted-down", "single-down-round-trip", "targeted-down-round-trip",
        ))
        self.assertCountEqual(CHECK["ENTRY"]["cmd/migrator"]["TestManagedUpRejectsHistoricalOperationExecutionLedger"],
                              ("foreign-199-ledger", "foreign-200-origin"))

    def test_launcher_covers_the_committed_prefixes_before_both_binding_verifiers(self):
        self.assertCountEqual(CHECK["ENTRY"]["cmd/migrator"]["TestManagedUpRealLauncherPostgreSQL"], (
            "TestManagedUpWithRealMigrator", "TestManagedUpProvisionedOperationBootstrap",
            "TestManagedUpProvisionedOperationBootstrapTail", "TestManagedUpProvisionedOperationBootstrapTailFrom210",
            "TestManagedUpProvisionedOperationBootstrapTailFrom211",
        ))

    def test_managed_profiles_require_both_launchers_and_owner_transitions(self):
        entry = CHECK["ENTRY"]
        self.assertCountEqual(entry["cmd/migrator"]["TestManagedAuthorityRealLauncherPostgreSQL"], (
            "TestManagedAuthorityWithRealMigrator", "TestManagedUpProvisionedFullAuthority",
        ))
        self.assertIn("TestManagedAuthorityInitializationProfiles", entry["cmd/migrator"])
        for name in ("TestManagedFullAuthorityTransitions", "TestManagedFullAuthorityKeepsActiveGen1",
                     "TestModuleSeedApprovalReplaysUnpublishedFullUnderSharedAuthority"):
            self.assertIn(name, entry[CHECK["PG_PACKAGE"]])

    def test_interleaved_complete_packages_pass(self):
        self.assertEqual(VERIFY(complete_run(), TESTS), 4)

    def test_incomplete_or_invalid_results_fail(self):
        complete = complete_run()
        bad_runs = {
            "empty": [],
            "truncated": complete[:-1],
            "missing package": [line for line in complete if OTHER_PACKAGE not in line],
            "missing test": [line for line in complete if "TestOther" not in line],
            "missing nested scenario": [line for line in complete if NEGATIVE not in line],
            "test skip": [*complete[:9], event("skip", NEGATIVE), *complete[10:]],
            "package skip": [*complete[:-1], event("skip")],
            "unexpected child skip": [*complete[:2], event("skip", f"{PARENT}/new"), *complete[2:]],
            "child before parent": [complete[0], complete[2], complete[1], *complete[3:]],
            "duplicate run": [*complete[:6], complete[5], *complete[6:]],
            "duplicate pass": [*complete[:10], complete[9], *complete[10:]],
            "duplicate package pass": [*complete, complete[-1]],
            "unexpected test": [*complete[:2], event("run", "TestUnexpected"), *complete[2:]],
            "unexpected package": [event("start", package=PACKAGE + "/other"), *complete],
            "invalid JSON": [*complete[:2], "invalid", *complete[2:]],
            "duplicate JSON fields": [
                complete[0].replace('"start"', '"start", "Action": "start"'), *complete[1:],
            ],
        }
        for name, stream in bad_runs.items():
            with self.subTest(name=name), self.assertRaises(VerificationError):
                VERIFY(stream, TESTS)

    def test_lost_reply_requires_each_commit_outcome(self):
        parent = "TestOperationRecovery_LostCommitReply"
        package = CHECK["PG_PACKAGE"]
        full_name = f"{CHECK['MODULE']}/{package}"
        required = CHECK["KEYS"][package][parent]
        cases = ("interrupted", "applied", "partial", "review", "another-write-of-the-same-result",
                 "another-primary-epoch", "missing", "verification-unavailable")
        self.assertCountEqual(required, cases)

        def verify_without(omitted):
            stream = [event("start", package=full_name), event("run", parent, package=full_name)]
            for case in cases:
                if case != omitted:
                    stream.extend(event(action, f"{parent}/{case}", package=full_name) for action in ("run", "pass"))
            stream.extend((event("pass", parent, package=full_name), event("pass", package=full_name)))
            return VERIFY(stream, {package: {parent: required}})

        self.assertEqual(verify_without(None), 1 + len(cases))
        for case in cases:
            with self.subTest(omitted=case), self.assertRaises(VerificationError):
                verify_without(case)

    def test_failure_omits_raw_output(self):
        stream = [*complete_run()[:7], event("fail", NEGATIVE)]
        with self.assertRaisesRegex(VerificationError, f"{NEGATIVE} reported fail") as raised:
            VERIFY(stream, TESTS)
        self.assertNotIn("fixture output", str(raised.exception))

    def test_credential_delivery_requires_existing_test_and_each_variant(self):
        parent = CHECK["CREDENTIAL_DELIVERY"]
        cases = [parent, *(f"{parent}/{case}" for case in CHECK["CREDENTIAL_DELIVERY_CASES"])]
        log = [f"   --- PASS: {case} (0.00s)\n" for case in cases]
        verify_credential = CHECK["verify_credential_log"]
        self.assertEqual(verify_credential(log), 5)
        with self.assertRaises(VerificationError):
            verify_credential(log[:-1])
        with self.assertRaises(VerificationError):
            verify_credential([*log[:-1], log[-1].replace("PASS", "SKIP")])
        with self.assertRaises(VerificationError):
            verify_credential([*log, log[-1]])
