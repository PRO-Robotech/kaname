# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Require every scheduled transition to report exactly once on this build."""

from collections import Counter
import json
import os
from pathlib import Path
import re
import subprocess
import sys

INVITATION_ROLLBACK = "I04 Kind cnpg invitation rollback"
INVITATION_ROLLOUT = "I04 Kind cnpg invitation rollout"
INVITATION_DOWN_UP = "I04 Kind cnpg invitation down-up"
INVITATION_RESTORE = "I05 Kind external invitation restore"
RESTORED_HOME = "I06 Kind restored account invitation"
RESTORED_P8 = "I06 Kind restored P8"
RESTORED_WRITER = "L06 Kind writer restored"
LIVE_WRITER = "L06 Kind cnpg-ha writer transfer"
LIVE_WRITER_FIELDS = (
    b"replayed=2", b"prior_stopped=true", b"rejoined=true", b"endpoints=1",
    b"epoch_preserved=true", b"active=true", b"api_ready=2",
)
INVITATION_UPGRADE = (INVITATION_ROLLBACK, INVITATION_ROLLOUT, INVITATION_DOWN_UP)
ROLE_OUTPUT_UPGRADE = "I04 Kind cnpg role output rollout"
ACCOUNT_CREATE_RESTORE = "C07 Kind external account create restore"
ACCOUNT_CREATE_MIXED = "C08 Kind cnpg mixed Account.Create"
TARGET_PROJECT_MIXED = "S20b Kind cnpg mixed target project"
TARGET_PROJECT_TRANSITION = "S20b Kind cnpg target project transition"
LEGACY_SIGNING = "K07 Kind cnpg signing legacy"
LEGACY_RESPONSE_REVIEW = "R01 Kind legacy response review"

PHASES = {
    ("cnpg", "test"): (),
    ("external-csi", "test"): (),
    ("cnpg-ha", "test"): (
        "K07 Kind cnpg-ha signing pod-stop",
        "K07 Kind cnpg-ha signing primary-failover",
        "R07 Kind cnpg-ha response review",
    ),
    ("external", "test"): (
        "K07 Kind external signing restore",
        "R07 Kind external response review",
        INVITATION_RESTORE,
        RESTORED_HOME,
        RESTORED_P8,
        ACCOUNT_CREATE_RESTORE,
    ),
    ("cnpg", "mixed-version"): (
        "K07 Kind cnpg signing compatible",
        "R07 Kind compatible response review",
        ACCOUNT_CREATE_MIXED,
    ),
    ("cnpg", "target-project-upgrade"): (TARGET_PROJECT_TRANSITION,),
    ("cnpg", "invitation-upgrade"): INVITATION_UPGRADE,
    ("cnpg", "role-output-upgrade"): (ROLE_OUTPUT_UPGRADE,),
    ("cnpg", "legacy-upgrade"): (LEGACY_SIGNING, LEGACY_RESPONSE_REVIEW),
}

RESTORES = ("physical", "logical", "fresh-cluster-logical")
LEGACY_PREVIOUS = b"ee5ff5e20d58bc59f865fbad6b7edfc0ec01cf4c"
LEGACY_FIELDS = {
    LEGACY_SIGNING: (
        b"issuance_http=200", b"peer_verification_http=200", b"transitions=1",
        b"observed=1", b"early_removal_rows=0",
    ),
    LEGACY_RESPONSE_REVIEW: (
        b"pre_ddl_update=1", b"post_ddl_update=1", b"held_until_retired=true",
        b"manual_pause=true", b"resumed=true", b"checked=3", b"unchanged_on_repeat=3",
    ),
}
INVITATION_PREVIOUS = b"previous=a9a4d54432392167bc4f2625f182bfb67928bbe0"
INVITATION_CARRIER = b"20261228044305"
INVITATION_RETENTION = b"20261228044308"
INVITATION_ROLE_OUTPUT = b"20261228044311"
INVITATION_BINDING_CONFIRMATION = b"20261228044320"
BINDING_ACCOUNT_CERTIFICATE = b"20261228044323"
OPERATION_EXECUTION = b"20261228044326"
REGISTRATION_SIEM = b"20261228044329"
PROVIDER_REPLACEMENT_ORDER = b"20261228044332"
BINDING_EMPTY_ACCOUNT = b"20261228044335"
BINDING_PROJECT_PROJECTION = b"20261228044338"
BINDING_TARGET_PROJECT = b"20261229001342"
TARGET_PROJECT_PREVIOUS = b"previous=dd99a629f8881626591606336994cb9747c866d6"
TARGET_PROJECT_MIXED_FIELDS = (
    b"schema_version=" + BINDING_TARGET_PROJECT, b"mixed_access=2", b"selector_full=true",
    b"selector_target=true", b"p8_full=true", b"p8_target=true", b"image_rollback=true",
    b"target_project_acl=true",
)
TARGET_PROJECT_TRANSITION_FIELDS = (
    TARGET_PROJECT_PREVIOUS, b"schema_version=" + BINDING_TARGET_PROJECT, b"transition=212,213,212,213",
    b"unknown_ready=503", b"unknown_live=200", b"unknown_endpoint=false", b"returned_ready=2", b"current_ready=2",
    b"catalog_recreated=true", b"history_preserved=true", b"repeated_up=true",
    b"up_busy=55P03", b"down_busy=55P03", b"rr_snapshots=2", b"committed_ack_preserved=true",
)
TARGET_PROJECT_ACL = (b"binding_target_project_acl=true",)
TARGET_PROJECT_DOWN_UP = (b"binding_target_project_removed=true", b"binding_target_project_restored=true")
EMPTY_ACCOUNT_ACL = (b"binding_empty_account_acl=true",)
EMPTY_ACCOUNT_DOWN_UP = (b"binding_empty_account_removed=true", b"binding_empty_account_restored=true")
PROJECTION_ACL = (b"binding_projection_acl=true",)
PROJECTION_DOWN_UP = (b"binding_projection_removed=true", b"binding_projection_restored=true")
OPERATION_PREVIOUS = b"operation_previous=55dafcca1a18c479a860c0d2fa57b46316733ff0"
OPERATION_UP = (
    OPERATION_PREVIOUS, b"operation_canceled=57014", b"operation_same_process=2",
    b"operation_ready=200,200,503", b"operation_live=200", b"operation_endpoints=0",
)
OPERATION_DOWN = (
    OPERATION_PREVIOUS, b"operation_down_ready=503", b"operation_down_live=200",
    b"operation_down_worker=down", b"operation_down_endpoints=0", b"operation_return_ready=2",
)
INVITATION_SCHEMAS = {
    INVITATION_CARRIER: (b"201", b"35"),
    INVITATION_RETENTION: (b"202", b"36"),
    INVITATION_ROLE_OUTPUT: (b"203", b"37"),
    b"20261228044314": (b"204", b"38"),
    b"20261228044317": (b"205", b"39"),
    INVITATION_BINDING_CONFIRMATION: (b"206", b"40"),
    BINDING_ACCOUNT_CERTIFICATE: (b"207", b"41"),
    OPERATION_EXECUTION: (b"208", b"42"),
    REGISTRATION_SIEM: (b"209", b"43"),
    PROVIDER_REPLACEMENT_ORDER: (b"210", b"44"),
    BINDING_EMPTY_ACCOUNT: (b"211", b"45"),
    BINDING_PROJECT_PROJECTION: (b"212", b"46"),
    BINDING_TARGET_PROJECT: (b"213", b"47"),
}
INVITATION_FIELDS = {
    INVITATION_ROLLBACK: (
        INVITATION_PREVIOUS, b"migrations=198", b"canceled_version=20261228044259",
        b"pre_commit_ready=200", b"canceled_ready=200", b"live=200",
        b"same_process=true", b"catalog_ledger_debt_unchanged=true",
    ),
    INVITATION_ROLLOUT: (
        INVITATION_PREVIOUS, b"invitation_version=20261228044259", b"registration_version=20261228044302",
        b"carrier_version=20261228044305", b"old_ready=503", b"old_live=200",
        b"old_endpoint=false", b"new_ready=200", b"activation=true", b"project_create=true",
    ),
    INVITATION_DOWN_UP: (
        INVITATION_PREVIOUS, b"registration_removed=true", b"carrier_restored=true", b"intermediate_ready=200",
        b"busy=55P03", b"guarded_init=true", b"old_ready=200",
        b"old_live=200", b"new_ready=200", b"mixed_activation=true", b"project_create=true",
        b"catalog_ledger_debt_preserved=true",
    ),
    INVITATION_RESTORE: (
        b"method=fresh-cluster-logical", b"new_role_oids=true", b"activation=true", b"project_create=true",
        b"source_unchanged=true", b"role_output_acl=true",
    ),
    RESTORED_HOME: (
        b"method=fresh-cluster-logical", b"imported_home=true", b"active_membership=true",
        b"private_project_denied=true", b"confirmation_keys=7", b"root_steps=2",
        b"home_steps=1", b"birth_revision=10", b"local_xid=true",
    ),
}
ROLE_OUTPUT_FIELDS = (
    b"previous=2d7ae94300e030918dad1be8dc3efdc233b9d366", b"transition=202,203,202,203",
    b"pre_commit_ready=200", b"canceled_ready=200", b"committed_ready=503", b"committed_live=200",
    b"committed_endpoint=false", b"restored_ready=200", b"same_process=true", b"mixed_ready=2", b"busy=55P03",
    b"role_create=true", b"role_update=true", b"peer_read=true", b"catalog_ledger_debt_preserved=true",
)
ACCOUNT_CREATE_MIGRATION = b"migration=20261228044317"
ACCOUNT_CREATE_RESTORE_FIELDS = (
    b"method=fresh-cluster-logical", ACCOUNT_CREATE_MIGRATION, b"new_role_oids=true",
    b"imported=1", b"native=1", b"source_unchanged=true",
)
ACCOUNT_CREATE_MIXED_FIELDS = (
    ACCOUNT_CREATE_MIGRATION, b"ready=2", b"committed=2", b"upgrade=2", b"rollback=2",
    b"restored=2",
)


def invitation_fields(phase, schema=None):
    fields = INVITATION_FIELDS[phase]
    if phase == INVITATION_ROLLOUT:
        total, span = INVITATION_SCHEMAS[schema]
        if schema != INVITATION_CARRIER:
            fields += (b"retention_version=" + INVITATION_RETENTION,)
        if schema >= INVITATION_ROLE_OUTPUT:
            fields += (b"role_output_version=" + INVITATION_ROLE_OUTPUT,)
        if schema >= INVITATION_BINDING_CONFIRMATION:
            fields += (b"binding_confirmation_version=" + INVITATION_BINDING_CONFIRMATION,)
        if schema >= BINDING_ACCOUNT_CERTIFICATE:
            fields += (b"binding_certificate_version=" + BINDING_ACCOUNT_CERTIFICATE,)
        if schema >= OPERATION_EXECUTION:
            fields += OPERATION_UP
        if schema >= BINDING_EMPTY_ACCOUNT:
            fields += (b"binding_empty_account_version=" + BINDING_EMPTY_ACCOUNT, *EMPTY_ACCOUNT_ACL)
        fields += (b"schema_version=" + schema, b"migrations=" + total, b"suite_migrations=" + span)
        if schema >= BINDING_PROJECT_PROJECTION:
            fields += (b"binding_projection_version=" + BINDING_PROJECT_PROJECTION, *PROJECTION_ACL)
        if schema == BINDING_TARGET_PROJECT:
            fields += (b"binding_target_project_version=" + BINDING_TARGET_PROJECT, *TARGET_PROJECT_ACL)
        return fields
    if phase == INVITATION_DOWN_UP:
        total, _ = INVITATION_SCHEMAS[schema]
        counts = [str(count).encode() for count in range(198, int(total) + 1)]
        if schema != INVITATION_CARRIER:
            fields += (b"retention_restored=true", b"legacy_retention_live_recovery=preserved")
        if schema >= INVITATION_ROLE_OUTPUT:
            fields += (b"role_output_restored=true",)
        if schema >= INVITATION_BINDING_CONFIRMATION:
            fields += (b"binding_confirmation_removed=true", b"binding_confirmation_restored=true")
        if schema >= BINDING_ACCOUNT_CERTIFICATE:
            fields += (b"binding_certificate_reverted=true", b"binding_certificate_restored=true")
        if schema >= OPERATION_EXECUTION:
            fields += OPERATION_DOWN
        if schema >= BINDING_EMPTY_ACCOUNT:
            fields += EMPTY_ACCOUNT_DOWN_UP
        fields += (
            b"schema_version=" + schema, b"migrations=" + b",".join(counts),
            b"down_migrations=" + b",".join(reversed(counts)),
        )
        if schema >= BINDING_PROJECT_PROJECTION:
            fields += PROJECTION_DOWN_UP
        if schema == BINDING_TARGET_PROJECT:
            fields += TARGET_PROJECT_DOWN_UP
    if phase == RESTORED_HOME:
        fields += (b"post_activation_reader=v5" if schema >= BINDING_PROJECT_PROJECTION else b"post_activation_reader=v4",)
    return fields


def expected_methods(profile, phase):
    if phase in (INVITATION_RESTORE, RESTORED_HOME, RESTORED_P8, ACCOUNT_CREATE_RESTORE):
        return ("fresh-cluster-logical",)
    return RESTORES if profile == "external" else (None,)


def legacy_fields_match(phase, fields):
    if phase == LEGACY_SIGNING:
        if not fields or not re.fullmatch(rb"duration_s=(?:0|[1-9][0-9]*)", fields[-1]):
            return False
        fields = fields[:-1]
    return tuple(fields) == (b"previous=" + LEGACY_PREVIOUS, *LEGACY_FIELDS[phase])


def restored_p8(payload):
    method, _, raw = payload.partition(b" ")
    if method != b"method=fresh-cluster-logical":
        return False
    try:
        counts = json.loads(raw)
    except (ValueError, UnicodeError):
        return False
    # The producer emits jq -cS. Require its exact encoding as well as
    # field equality so repeated keys cannot hide an earlier count.
    return (type(counts) is dict and set(counts) == {
        "controls", "converged", "deferred", "expected", "failed", "planned", "witnessed",
    } and all(type(n) is int for n in counts.values())
        and counts["expected"] == counts["planned"] == counts["witnessed"] == counts["converged"] > 0
        and counts["failed"] == counts["deferred"] == 0 and counts["controls"] == 6
        and raw == json.dumps(counts, sort_keys=True, separators=(",", ":")).encode())


def invitation_head(revision):
    fixtures = Path(__file__).resolve().parent
    command = ["bash", str(fixtures / "previous-image.sh"), "invitation-head",
               str(fixtures.parents[2]), revision]
    result = subprocess.run(command, stdout=subprocess.PIPE, check=False)
    schema = result.stdout.removesuffix(b"\n")
    if result.returncode != 0 or schema not in INVITATION_SCHEMAS:
        raise SystemExit("Invalid invitation migration lineage for the Kind revision")
    return schema


def main():
    profile, revision = os.environ["KANAME_KIND_PROFILE"], os.environ["GITHUB_SHA"]
    if not re.fullmatch("[0-9a-f]{40}", revision):
        raise SystemExit("Invalid Kind revision")
    action = sys.argv[1]
    required = PHASES[profile, action]
    account_create = ACCOUNT_CREATE_RESTORE in required or ACCOUNT_CREATE_MIXED in required
    live = profile == "cnpg-ha" and action == "test"
    schema = (invitation_head(revision)
              if live or account_create or action in ("invitation-upgrade", "role-output-upgrade", "target-project-upgrade") else None)
    if account_create and schema < BINDING_ACCOUNT_CERTIFICATE:
        raise SystemExit("Account.Create recovery requires migration 20261228044323")
    if profile == "external" and action == "test" and schema >= OPERATION_EXECUTION:
        required = (RESTORED_WRITER, *required)
    if live and schema >= OPERATION_EXECUTION:
        required = (*required, LIVE_WRITER)
    if action == "role-output-upgrade" and schema < INVITATION_ROLE_OUTPUT:
        raise SystemExit("The role output upgrade requires migration 20261228044311")
    if action == "target-project-upgrade" and schema != BINDING_TARGET_PROJECT:
        raise SystemExit("The target project upgrade requires migration 20261229001342")
    target_project = schema == BINDING_TARGET_PROJECT
    if target_project and action == "mixed-version":
        required = (*required[:-1], TARGET_PROJECT_MIXED, required[-1])
    empty_account_acl = EMPTY_ACCOUNT_ACL if schema and schema >= BINDING_EMPTY_ACCOUNT else ()
    projection_acl = PROJECTION_ACL if schema and schema >= BINDING_PROJECT_PROJECTION else ()
    target_project_acl = TARGET_PROJECT_ACL if target_project else ()
    current_ack = b"v5_ack=true" if projection_acl else b"v4_ack=true"
    previous_ack = b"v5_ack=true" if target_project else b"v3_ack=true"
    mixed_ack = (b"previous_only_" + previous_ack, previous_ack)
    if current_ack != previous_ack:
        mixed_ack += (current_ack,)
    mixed_ack += (b"upgrade_" + current_ack, b"rollback_" + previous_ack, b"restored_" + current_ack)
    empty_account_mixed = (
        b"empty_account_previous_only_" + previous_ack, b"empty_account_upgrade_" + current_ack,
        b"empty_account_rollback_" + previous_ack, b"empty_account_restored_" + current_ack,
        b"empty_account_receipts_preserved=true",
    ) if empty_account_acl else ()
    transitions = Counter((phase, method) for phase in required for method in expected_methods(profile, phase))
    seen = Counter()
    ordered = required if (action in ("invitation-upgrade", "legacy-upgrade")
                           or target_project and action == "mixed-version") else ()
    observed_order = []
    last_phase = None
    mixed_previous = None
    unexpected = 0
    # Forward the runner output without a duplicate log on disk.
    marker = re.compile(rb"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ (\[.*?\] (?:R01|R07|K07|I04|I05|I06|C07|C08|L06|S20b) Kind\b.*)$")
    expected = {f"[{profile} {revision}] {phase}".encode(): phase for phase in required}
    head = revision.encode()
    for line in sys.stdin.buffer:
        sys.stdout.buffer.write(line)
        match = marker.match(line)
        if match:
            header, _, report = match[1].rstrip(b"\r").partition(b" revision=")
            observed_head, _, payload = report.partition(b" ")
            phase = expected.get(header)
            if not phase or observed_head != head:
                unexpected += 1
                continue
            fields = payload.split()
            if phase in LEGACY_FIELDS and (head == LEGACY_PREVIOUS or not legacy_fields_match(phase, fields)):
                unexpected += 1
                continue
            if phase == LIVE_WRITER and tuple(fields) != LIVE_WRITER_FIELDS:
                unexpected += 1
                continue
            if phase == RESTORED_P8 and not restored_p8(payload):
                unexpected += 1
                continue
            if phase in INVITATION_FIELDS:
                if Counter(fields) != Counter(invitation_fields(phase, schema)):
                    unexpected += 1
                    continue
            if phase == ROLE_OUTPUT_UPGRADE:
                expected_role = ROLE_OUTPUT_FIELDS + (b"schema_version=" + schema,)
                if schema >= OPERATION_EXECUTION:
                    expected_role += OPERATION_DOWN
                if schema >= BINDING_EMPTY_ACCOUNT:
                    expected_role += EMPTY_ACCOUNT_DOWN_UP
                if schema >= BINDING_PROJECT_PROJECTION:
                    expected_role += PROJECTION_DOWN_UP
                if target_project:
                    expected_role += TARGET_PROJECT_DOWN_UP
                if Counter(fields) != Counter(expected_role):
                    unexpected += 1
                    continue
            if phase == ACCOUNT_CREATE_RESTORE and tuple(fields) != (
                    *ACCOUNT_CREATE_RESTORE_FIELDS[:2], b"schema_version=" + schema,
                    *ACCOUNT_CREATE_RESTORE_FIELDS[2:], current_ack, *empty_account_acl, *projection_acl, *target_project_acl):
                unexpected += 1
                continue
            if phase == TARGET_PROJECT_TRANSITION and tuple(fields) != TARGET_PROJECT_TRANSITION_FIELDS:
                unexpected += 1
                continue
            if action == "mixed-version":
                previous = [field for field in fields if field.startswith(b"previous=")]
                if (len(previous) != 1 or not re.fullmatch(rb"previous=[0-9a-f]{40}", previous[0])
                        or previous[0] == b"previous=" + head
                        or (mixed_previous is not None and previous[0] != mixed_previous)):
                    unexpected += 1
                    continue
                if phase == ACCOUNT_CREATE_MIXED and tuple(fields) != (
                        previous[0], ACCOUNT_CREATE_MIXED_FIELDS[0], b"schema_version=" + schema,
                        *ACCOUNT_CREATE_MIXED_FIELDS[1:], *mixed_ack, *empty_account_acl,
                        *empty_account_mixed, *projection_acl, *target_project_acl):
                    unexpected += 1
                    continue
                if phase == TARGET_PROJECT_MIXED and tuple(fields) != (previous[0], *TARGET_PROJECT_MIXED_FIELDS):
                    unexpected += 1
                    continue
                mixed_previous = previous[0]
            method = None
            if profile == "external":
                names = [field[7:] for field in fields if field.startswith(b"method=")]
                if len(names) != 1 or names[0] not in {m.encode() for m in RESTORES}:
                    unexpected += 1
                    continue
                method = names[0].decode("ascii")
                if phase == RESTORED_WRITER:
                    oids = b"new_role_oids=true" if method == "fresh-cluster-logical" else b"new_role_oids=false"
                    if tuple(fields) != (b"method=" + names[0], oids, b"source_fenced=true", b"evidence_verified=true",
                                         b"previous_epoch_closed=true", b"active=true"):
                        unexpected += 1
                        continue
                if phase == "K07 Kind external signing restore":
                    oids = [value for value in fields if value.startswith(b"new_role_oids=")]
                    changed = method == "fresh-cluster-logical"
                    if oids != [b"new_role_oids=true" if changed else b"new_role_oids=false"]:
                        unexpected += 1
                        continue
            seen[phase, method] += 1
            last_phase = phase
            if phase in ordered:
                observed_order.append(phase)
    if tuple(observed_order) != ordered:
        unexpected += 1
    if required and required[-1] in (ACCOUNT_CREATE_RESTORE, ACCOUNT_CREATE_MIXED) and last_phase != required[-1]:
        unexpected += 1
    if unexpected or seen != transitions:
        raise SystemExit(f"Kind phase observations differ for {profile}: {dict(seen)}, unexpected={unexpected}")


if __name__ == "__main__":
    main()
