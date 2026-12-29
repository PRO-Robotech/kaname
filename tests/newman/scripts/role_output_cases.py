#!/usr/bin/env python3

# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Bind Q01–Q04 to the checked-out build and verify every PostgreSQL case."""

import argparse
import json
import re
import sys

import pg_cases
from pg_cases import PACKAGE, VerificationError, paths

PHASES = ("prepared", "active")
WRITERS = tuple(phase + "-queue-writers" for phase in PHASES)
QUEUES = ("audit", "reconcile")
RESERVATIONS = (
    "peer_insert_holds_key", "peer_commits_after_statement_snapshot",
    "reservation_commit_rejects_peer_insert", "reservation_rollback_releases_peer_insert",
    "reservation_commit_rejects_peer_id_update", "reservation_rollback_releases_peer_id_update",
    "disabled_guard", "replica_only_guard", "conditional_guard", "insert_only_guard",
    "substituted_guard_body", "extra_update_id_mutator", "inherited_queue", "concurrent_ddl_commit",
    "authority_ddl_after_role_reservation", "role_after_authority_ddl", "wrong_primary_key",
)
EXPECTED_SUBTESTS = {
    "TestRoleCreateAttemptClassification": (),
    "TestRoleGen1EnrolledWriterPublicCreateUpdate": (
        *PHASES, "verified-creation-history", "create-scope-contention-diagnostic", *WRITERS,
        *paths(WRITERS, ("audit_outbox", "resource_reconcile_outbox")),
    ),
    "TestRoleGen1EnrolledOutputSlots": (
        *PHASES, *paths(PHASES, QUEUES), *paths(PHASES, QUEUES, RESERVATIONS),
        *paths(PHASES, ("audit",), ("wrong_id_collation",)),
    ),
    "TestRoleGen1EnrolledRowReservation": PHASES,
    "TestRoleGen1EnrolledAtomicCreateUpdate": PHASES,
    "TestRoleGen1EnrolledMethodTierGrantAtFinalClock": PHASES,
    "TestRoleGen1InitialOwnAccessLabelsRequireExactApply": ("prepared_update", "active_update"),
    "TestRoleFullInitialOwnAccessLabelsRequireExactApply": ("update",),
    "TestRoleOutputDeliveryOverlap": (*QUEUES, *paths(QUEUES, ("ack-first", "role-first"))),
    "TestRoleOutputReservationUpgrade": (
        "predecessor-drift", "active-writer-and-up", "installed-drift", "down-up-live-audit",
    ),
    "TestRegistrationSIEMMigrationRefusesQueuedV2": ("up", "down"),
    "TestRegistrationSIEMMigrationRetriesLegacyV1": (),
    "TestRoleOutputWriterCatalog": (
        "siem-callback-pairs", "siem-callback-pairs/previous-guard-current-event",
        "siem-callback-pairs/current-guard-previous-event",
        "old-complete", "old-with-helper", "new-without-helper", "new-complete",
        "entry-body-drift", "helper-body-drift", "entry-public-acl", "entry-foreign-acl",
        "helper-public-acl", "helper-foreign-acl", "entry-owner-acl", "helper-owner-acl",
    ),
}
EXPECTED_CASES = pg_cases.cases(EXPECTED_SUBTESTS)


def verify(lines, expected_sha, checkout_sha):
    if not re.fullmatch("[0-9a-f]{40}", expected_sha or "") or expected_sha != checkout_sha:
        raise VerificationError("checkout does not match the workflow revision")
    return pg_cases.verify(lines, EXPECTED_CASES)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pattern", action="store_true")
    parser.add_argument("--expected-sha")
    parser.add_argument("--checkout-sha")
    args = parser.parse_args()
    if args.pattern:
        print("^(" + "|".join(EXPECTED_SUBTESTS) + ")$")
        return 0

    try:
        passed = verify(sys.stdin.buffer, args.expected_sha, args.checkout_sha)
    except VerificationError as exc:
        print(json.dumps({"status": "fail", "error": str(exc)}))
        return 1
    except OSError:
        print(json.dumps({"status": "fail", "error": "could not read test results"}))
        return 1

    print(json.dumps({"package": PACKAGE, "sha": args.expected_sha, "status": "pass",
                      "expected": len(EXPECTED_CASES), "passed": len(passed), "cases": passed}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
