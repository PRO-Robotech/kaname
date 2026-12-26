#!/usr/bin/env python3

# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Check the PostgreSQL invitation acceptance cases (I05) from go test -json."""

import argparse
import json
import sys

import pg_cases
from pg_cases import PACKAGE, VerificationError, paths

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
EXPECTED_CASES = pg_cases.cases(EXPECTED_SUBTESTS)


def verify(lines):
    return pg_cases.verify(lines, EXPECTED_CASES)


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
