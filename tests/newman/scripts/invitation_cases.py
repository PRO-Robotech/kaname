#!/usr/bin/env python3

# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Check the PostgreSQL invitation acceptance cases from go test -json."""

import argparse
import json
import os
import re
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
LEGACY_SCHEMA = "20261228044256"
DELIVERY_SCHEMA = "20261228044259"
REGISTRATION_SCHEMA = "20261228044302"
CARRIER_SCHEMA = "20261228044305"
CLAIM_FIRST = ("audit-claim-first", "mail-claim-first")
DELIVERY_SCENARIOS = CLAIM_FIRST + (
    "confirmation-first-audit", "confirmation-first-mail",
    "audit-ack-first", "mail-ack-first",
)
BOOTSTRAP_TICKET_TEST = "TestPersonalBootstrapDecisionBoundToTransaction"
BOOTSTRAP_TICKET_FILE = "personal_bootstrap_ticket_integration_test.go"
# Go's testing package reports the call site outside t.Helper. The additional
# lines cover the end of multi-line calls in the same test.
BOOTSTRAP_TICKET_STAGES = {
    "23": "setup",
    "26": "check-runtime-privileges",
    "28": "check-runtime-privileges",
    "29": "deny-runtime-issue",
    "30": "deny-runtime-secret-read",
    "33": "issue-ticket",
    "34": "issue-ticket",
    "48": "encode-intent",
    "51": "begin-transaction",
    "53": "enter-protocol",
    "55": "prepare-ticket",
    "57": "read-clock-digest",
    "58": "check-digest-length",
    "61": "snapshot-before",
    "65": "sign-digest",
    "68": "rollback-first",
    "71": "compare-digests",
    "74": "require-denial-error",
    "75": "check-denial-code",
    "76": "rollback-next",
    "77": "compare-snapshots",
    "78": "check-ticket-release",
    "79": "check-ticket-release",
}
BOOTSTRAP_TICKET_SITES = {
    line: f"{BOOTSTRAP_TICKET_FILE}:{line} ({stage})"
    for line, stage in BOOTSTRAP_TICKET_STAGES.items()
}
BOOTSTRAP_SQLSTATES = {
    code: f"SQLSTATE {code}" for code in (
        "23505", "40001", "40P01", "42501", "42883", "42P01", "54000", "55000",
        "55P03", "57014", "P1034", "P1036",
    )
}
GO_BOOTSTRAP_SITE = re.compile(rf"[ \t]+{re.escape(BOOTSTRAP_TICKET_FILE)}:([0-9]+):[ \t]*")
TESTIFY_ERROR = re.compile(r"[ \t]+Error:[ \t]+(.*)")
PGX_SQLSTATE = re.compile(r" \(SQLSTATE ([A-Z0-9]{5})\)$")
BOOTSTRAP_CONFLICT_CLASSES = {
    "ERROR: personal bootstrap physical frontier is busy (SQLSTATE P1034)": "physical",
    "ERROR: personal bootstrap source frontier is busy (SQLSTATE P1034)": "source",
    "ERROR: personal bootstrap unique frontier is busy (SQLSTATE P1034)": "unique",
    "ERROR: personal bootstrap target changed (SQLSTATE P1034)": "target",
}


def bootstrap_error_class(message):
    if message in BOOTSTRAP_CONFLICT_CLASSES:
        return "SQLSTATE P1034 " + BOOTSTRAP_CONFLICT_CLASSES[message]
    sqlstate = PGX_SQLSTATE.search(message)
    if sqlstate:
        return BOOTSTRAP_SQLSTATES.get(sqlstate[1], "postgres-error")
    if message.endswith("context deadline exceeded"):
        return "deadline"
    if message.endswith("context canceled"):
        return "canceled"
    if message.endswith(("i/o timeout", "i/o timeout)")):
        return "timeout"
    return "unexpected-error"


class BootstrapTicketDiagnostic:
    """Keep only fixed labels from the first recognizable Go/testify failure."""

    def __init__(self):
        self.site = None
        self.error_class = "unknown"
        self.pending_error = False

    def observe(self, output):
        if not isinstance(output, str) or (self.error_class != "unknown" and not self.pending_error):
            return
        # Go emits the call site, testify's Error label, and each continuation
        # on separate output lines. Do not interpret diffs, arguments, or Messages.
        for line in output.splitlines():
            if self.pending_error:
                self.pending_error = False
                self.error_class = bootstrap_error_class(line.strip(" \t"))
                return
            location = GO_BOOTSTRAP_SITE.fullmatch(line)
            if location:
                self.site = BOOTSTRAP_TICKET_SITES.get(location[1])
                continue
            error = TESTIFY_ERROR.fullmatch(line)
            if self.site is not None and error:
                if error[1] == "Received unexpected error:":
                    self.error_class = "unexpected-error"
                    self.pending_error = True
                else:
                    self.error_class = "assertion"
                    return

    def describe(self):
        return f"[site={self.site or 'unknown'}, class={self.error_class}]"


INVITE_TEST = "TestBindingProjectInviteConfirmationV4"
INVITE_ACTIVATION = "invite_activation"
INVITE_MARKER = "KANAME_INVITE_V1"
INVITE_LOG = re.compile(rf"[ \t]*[A-Za-z0-9_]+_test\.go:[0-9]+: {INVITE_MARKER} ([^\r\n]+)(?:\r?\n)?")
CONTROL_OUTCOME = {
    "snapshots": 1, "applications": 1, "receipt": True, "ack": True,
    "follow_ack": True, "worker_changed": True, "own": True, "foreign": False,
    "rejected": 1, "audits": 1,
}
CHANGED_OUTCOME = CONTROL_OUTCOME | {"snapshots": 2, "follow_ack": False, "worker_changed": False}
LOST_OUTCOME = CHANGED_OUTCOME | {"worker_changed": True, "lost_applied": False, "lost_ack": False}
INVITE_PAIR_OUTCOMES = {
    # I05: dependencies and activation routes.
    "home_dependency_control": CONTROL_OUTCOME,
    "home_dependency": CHANGED_OUTCOME,
    "changed_binding_dependency_control": CONTROL_OUTCOME,
    "changed_binding_dependency": CHANGED_OUTCOME,
    "absent_incoming_dependency_control": CONTROL_OUTCOME | {
        "edges_before": 0, "edges_after": 0, "network_before": False,
        "edges_after_g": 0, "edges_after_follow": 0,
        "network_after_g": False, "network_after_follow": False, "personal": True,
    },
    "absent_incoming_dependency": CHANGED_OUTCOME | {
        "edges_before": 0, "edges_after": 1, "network_before": False,
        "edges_at_retry": 1, "retry_lease": True, "retry_applied": False,
        "retry_receipt": False, "retry_ack": False, "edges_after_g": 1,
        "network_after_g": True, "personal": True,
    },
    "recovery_activation_control": CONTROL_OUTCOME | {"personal": True, "history": 1},
    "recovery_activation": CHANGED_OUTCOME | {"personal": True, "history": 0},
    # I07: history and both ownership boundaries.
    "missing_history_control": CONTROL_OUTCOME,
    "missing_history": CHANGED_OUTCOME,
    "takeover_before_rebase_control": CONTROL_OUTCOME,
    "takeover_before_rebase": LOST_OUTCOME | {"lost_attempts": 0},
    "expired_at_commit_control": CONTROL_OUTCOME,
    "expired_at_commit": LOST_OUTCOME | {"lost_attempts": 1},
}
EXPECTED_EVIDENCE = {
    f"{INVITE_TEST}/{INVITE_ACTIVATION}/{side}": expected
    for side, expected in INVITE_PAIR_OUTCOMES.items()
}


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
        "down-restores-readiness", "down-invitee-project", "up-again",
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
    BOOTSTRAP_TICKET_TEST: PHASES,
    "TestProjectCreateGen1SignedPublicHeldGrant": PHASES,
    "TestBindingProjectInviteConfirmationV3": (
        "fresh_registration_and_confirmation", "invite_activation",
    ),
    INVITE_TEST: (
        "active_confirmation_during_journal_maintenance",
        "fresh_registration_and_confirmation", "independent_confirmation_budget", INVITE_ACTIVATION,
        "confirmation_limit",
        *paths(("confirmation_limit",), ("exact", "one_row_short", "one_read_short")),
        *paths((INVITE_ACTIVATION,), (
            "same_home_pair", "mixed_registration_and_account_create", "foreign_home_generation",
            *INVITE_PAIR_OUTCOMES,
        )),
    ),
    "TestBindingProjectServiceInviteConfirmationV4": (),
}
EXPECTED_CASES = pg_cases.cases(EXPECTED_SUBTESTS)


def read_invite_evidence(output, expected):
    match = INVITE_LOG.fullmatch(output)
    if not match:
        raise VerificationError("invalid evidence line")
    try:
        observed = json.loads(match[1], object_pairs_hook=pg_cases.unique_fields,
                              parse_constant=pg_cases.reject_json_constant)
    except (ValueError, RecursionError):
        raise VerificationError("invalid evidence JSON") from None
    if not isinstance(observed, dict) or observed.keys() != expected.keys():
        raise VerificationError("unexpected evidence fields")
    for field, value in expected.items():
        if type(observed[field]) is not type(value):
            raise VerificationError(f"invalid evidence type for {field}")
        if observed[field] != value:
            raise VerificationError(f"unexpected evidence value for {field}")
    return observed


def verify(lines):
    diagnostics = {f"{BOOTSTRAP_TICKET_TEST}/{phase}": BootstrapTicketDiagnostic() for phase in PHASES}
    evidence = {}
    active = set()
    first_error = None

    def inspect():
        nonlocal first_error
        for number, line in enumerate(lines, start=1):
            # Let the shared parser validate each event and preserve its diagnostics.
            yield line
            if first_error is not None:
                continue
            event = json.loads(line)
            test = event.get("Test")
            action = event["Action"]
            if test in EXPECTED_EVIDENCE:
                if action in ("run", "cont"):
                    active.add(test)
                if action in ("pause", "pass", "skip", "fail"):
                    active.discard(test)
            output = event.get("Output")
            if not isinstance(output, str) or INVITE_MARKER not in output:
                continue
            if action != "output" or test not in active:
                first_error = f"line {number}: invite evidence outside an active paired case"
                continue
            if test in evidence:
                first_error = f"line {number}: duplicate invite evidence for {test}"
                continue
            try:
                evidence[test] = read_invite_evidence(output, EXPECTED_EVIDENCE[test])
            except VerificationError as exc:
                first_error = f"line {number}: {test}: {exc}"

    passed = pg_cases.verify(inspect(), EXPECTED_CASES, diagnostics)
    if first_error is not None:
        raise VerificationError(first_error)
    missing = EXPECTED_EVIDENCE.keys() - evidence.keys()
    if missing:
        raise VerificationError(f"{len(missing)} cases missing invite evidence, first is {min(missing)}")
    return passed, dict(sorted(evidence.items()))


def checkout_sha():
    sha = os.environ.get("GITHUB_SHA", "")
    if (sha or os.environ.get("GITHUB_ACTIONS") == "true") and not re.fullmatch("[0-9a-f]{40}", sha):
        raise VerificationError("missing or invalid GITHUB_SHA")
    return sha


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pattern", action="store_true", help="print the exact go test -run pattern")
    args = parser.parse_args()
    if args.pattern:
        print("^(" + "|".join(EXPECTED_SUBTESTS) + ")$")
        return 0

    report = {"package": PACKAGE, "expected": len(EXPECTED_CASES), "checkout_sha": ""}
    try:
        report["checkout_sha"] = checkout_sha()
        passed, evidence = verify(sys.stdin.buffer)
    except VerificationError as exc:
        print(json.dumps(dict(report, status="fail", error=str(exc))))
        return 1
    except OSError:
        print(json.dumps(dict(report, status="fail", error="could not read test results")))
        return 1

    print(json.dumps(dict(report, status="pass", passed=len(passed), cases=passed, evidence=evidence)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
