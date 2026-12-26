#!/usr/bin/env python3

# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Check the PostgreSQL invitation acceptance cases (I05) from go test -json."""

import argparse
import json
import sys
from itertools import product


PACKAGE = "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
PHASES = ("prepared", "active")
LANES = ("verification", "recovery")
REGISTRATION = ("own-bootstrap", "third-party-account-reader")
PREPARED_INVITES = (
    "own-bootstrap",
    "service-issued-invite",
    "service-issued-invite-unmaterialized-admin",
    "third-party-account-reader",
    "held-previous-account-owner-binding",
    "materialized-previous-account-owner",
    "changed-previous-account-owner-holder",
)
ACTIVE_INVITES = PREPARED_INVITES + (
    "materialized-previous-account-owner-and-builtin-admin",
    "rejected-project",
    "rejected-project-with-owner-and-admin",
)
LEGACY_SCHEMA = "20261227060000"
DELIVERY_SCHEMA = "20261227063000"
REGISTRATION_SCHEMA = "20261227064500"
CARRIER_SCHEMA = "20261227065000"
CLAIM_FIRST = ("audit-claim-first", "mail-claim-first")
DELIVERY_SCENARIOS = CLAIM_FIRST + (
    "confirmation-first-audit", "confirmation-first-mail",
    "audit-ack-first", "mail-ack-first",
)


def paths(*levels):
    return tuple("/".join(parts) for parts in product(*levels))


# Include each actual t.Run. A slash inside a single t.Run name creates
# one event, whereas nested t.Run calls each produce their own event.
EXPECTED_SUBTESTS = {
    "TestEnrolledPersonalVerificationQueueScope": (
        "request_verification",
        "confirm_active_user",
        "ordinary_confirmation_rechecks_pending_invitation",
        "recovery_with_no_address_match",
        "recovery_with_no_address_match/audit_outbox",
        "recovery_with_no_address_match/invite_mail_outbox",
    ),
    "TestEnrolledPersonalBootstrapUnderDelivery": (
        LEGACY_SCHEMA,
        DELIVERY_SCHEMA,
        REGISTRATION_SCHEMA,
        CARRIER_SCHEMA,
        *paths((LEGACY_SCHEMA,), CLAIM_FIRST),
        *paths((DELIVERY_SCHEMA, REGISTRATION_SCHEMA, CARRIER_SCHEMA), DELIVERY_SCENARIOS),
    ),
    "TestEnrolledPersonalBootstrapUnderQueueDDL": paths(
        LANES, ("audit_outbox", "invite_mail_outbox"),
    ),
    "TestEnrolledPersonalBootstrapAuditIDCollision": paths(
        LANES, ("open-rollback", "open-commit", "committed-id", "independent-id",
                "foreign-matching-xmin"),
    ),
    "TestEnrolledPersonalBootstrapCommitOutcomes": paths(
        LANES,
        (
            "cancel-after-local-effects", "late-commit-refusal", "commit-reply-lost",
            "client-reply-lost", "invite-expired", "code-expired", "address-changed",
            "other-person", "invite-expires-at-clock", "code-expires-at-clock",
            "same-expiry-at-clock", "both-expired-at-clock",
        ),
    ),
    "TestInvitationDeliveryMigrationRoundTrip": ("uncommitted-up", "up", "down", "up-again"),
    "TestInvitationDeliveryEnrolledTransition": (
        "previous-commands", "up-waits", "current-commands", "down-busy",
        "down-restores-readiness", "up-again",
    ),
    "TestInvitationDeliveryMigrationRefusesDrift": paths(
        ("up", "down"),
        ("frontier", "personal", "dependencies", "project"),
        ("mixed", "body", "acl", "overload", "parameter", "owner", "path"),
    ),
    "TestEnrolledPersonalBootstrapGrantThroughRegistration": (*PHASES, *paths(PHASES, REGISTRATION)),
    "TestEnrolledPersonalBootstrapRejectsCatalogViewerDrift": (
        "changed-lifetime", "unrelated-class-fact",
    ),
    "TestEnrolledPersonalBootstrapRecoveryRefusesUnregisteredAddress": (),
    "TestEnrolledPersonalBootstrapGrantThroughInviteActivation": (
        *PHASES,
        *paths(("prepared",), PREPARED_INVITES),
        *paths(("prepared",), PREPARED_INVITES, LANES),
        *paths(("active",), ACTIVE_INVITES),
        *paths(("active",), ACTIVE_INVITES, LANES),
    ),
    "TestPersonalBootstrapDecisionBoundToTransaction": PHASES,
    "TestProjectCreateGen1SignedPublicHeldGrant": PHASES,
}
EXPECTED_CASES = frozenset(EXPECTED_SUBTESTS) | frozenset(
    f"{test}/{subtest}"
    for test, subtests in EXPECTED_SUBTESTS.items()
    for subtest in subtests
)


class VerificationError(Exception):
    """The stream failed an acceptance requirement."""


def unique_fields(pairs):
    record = dict(pairs)
    if len(record) != len(pairs):
        raise ValueError("duplicate JSON field")
    return record


def verify(lines):
    """Require one ordered run/pass for each case and one complete package run."""
    package_started = False
    package_passed = False
    running = set()
    passed = set()

    for number, line in enumerate(lines, start=1):
        where = f"line {number}"
        if package_passed:
            raise VerificationError(f"{where}: event after package completion")

        try:
            event = json.loads(line, object_pairs_hook=unique_fields)
        except (ValueError, RecursionError):
            raise VerificationError(f"{where}: invalid JSON event") from None
        if not isinstance(event, dict) or event.get("Package") != PACKAGE:
            raise VerificationError(f"{where}: unexpected or missing package")

        action = event.get("Action")
        test = event.get("Test")
        if "Test" in event and (not isinstance(test, str) or test not in EXPECTED_CASES):
            raise VerificationError(f"{where}: unexpected test name")
        target = test or "package"

        if action == "start" and test is None and not package_started:
            package_started = True
            continue
        if not package_started:
            raise VerificationError(f"{where}: expected package start")
        if action == "output":
            continue
        if action == "skip" or action == "fail":
            raise VerificationError(f"{where}: {target} reported {action}")
        if action == "pass" and test is None:
            missing = EXPECTED_CASES - passed
            if missing:
                first = min(missing)
                raise VerificationError(f"{where}: {len(missing)} cases missing a run/pass, first is {first}")
            package_passed = True
            continue

        if action not in ("run", "pass", "pause", "cont") or test is None:
            raise VerificationError(f"{where}: unexpected event for {target}")
        parent = test.rpartition("/")[0]
        while parent:
            if parent in EXPECTED_CASES and parent not in running:
                raise VerificationError(f"{where}: enclosing test is not running for {test}")
            parent = parent.rpartition("/")[0]

        if action == "run":
            if test in running or test in passed:
                raise VerificationError(f"{where}: duplicate run for {test}")
            running.add(test)
        elif test not in running:
            raise VerificationError(f"{where}: {action} without an active run for {test}")
        elif action == "pass":
            running.remove(test)
            passed.add(test)

    if not package_passed:
        raise VerificationError("missing package completion")
    return sorted(passed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pattern", action="store_true", help="print the exact go test -run pattern")
    args = parser.parse_args()
    if args.pattern:
        print("^(" + "|".join(EXPECTED_SUBTESTS) + ")$")
        return 0

    report = {"package": PACKAGE, "expected": len(EXPECTED_CASES)}
    try:
        passed = verify(sys.stdin.buffer)
    except VerificationError as exc:
        print(json.dumps(dict(report, status="fail", error=str(exc))))
        return 1
    except OSError:
        print(json.dumps(dict(report, status="fail", error="could not read test results")))
        return 1

    print(json.dumps(dict(report, status="pass", passed=len(passed), cases=passed)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
