# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Require every scheduled transition to report exactly once on this build."""

from collections import Counter
import os
from pathlib import Path
import re
import subprocess
import sys

INVITATION_ROLLBACK = "I04 Kind cnpg invitation rollback"
INVITATION_ROLLOUT = "I04 Kind cnpg invitation rollout"
INVITATION_DOWN_UP = "I04 Kind cnpg invitation down-up"
INVITATION_RESTORE = "I05 Kind external invitation restore"
INVITATION_UPGRADE = (INVITATION_ROLLBACK, INVITATION_ROLLOUT, INVITATION_DOWN_UP)
ROLE_OUTPUT_UPGRADE = "I04 Kind cnpg role output rollout"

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
    ),
    ("cnpg", "mixed-version"): (
        "K07 Kind cnpg signing compatible",
        "R07 Kind compatible response review",
    ),
    ("cnpg", "invitation-upgrade"): INVITATION_UPGRADE,
    ("cnpg", "role-output-upgrade"): (ROLE_OUTPUT_UPGRADE,),
    ("cnpg", "legacy-upgrade"): (
        "K07 Kind cnpg signing legacy",
        "R01 Kind legacy response review",
    ),
}

RESTORES = ("physical", "logical", "fresh-cluster-logical")
INVITATION_PREVIOUS = b"previous=02ccd5962df76ed0f7eb0f361ff7cef507199eea"
INVITATION_CARRIER = b"20261227065000"
INVITATION_RETENTION = b"20261227065500"
INVITATION_ROLE_OUTPUT = b"20261227065600"
INVITATION_SCHEMAS = {
    INVITATION_CARRIER: (b"193", b"35"),
    INVITATION_RETENTION: (b"194", b"36"),
    INVITATION_ROLE_OUTPUT: (b"195", b"37"),
    b"20261227070000": (b"196", b"38"),
}
INVITATION_FIELDS = {
    INVITATION_ROLLBACK: (
        INVITATION_PREVIOUS, b"migrations=190", b"canceled_version=20261227063000",
        b"pre_commit_ready=200", b"canceled_ready=200", b"live=200",
        b"same_process=true", b"catalog_ledger_debt_unchanged=true",
    ),
    INVITATION_ROLLOUT: (
        INVITATION_PREVIOUS, b"invitation_version=20261227063000", b"registration_version=20261227064500",
        b"carrier_version=20261227065000", b"old_ready=503", b"old_live=200",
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
}
ROLE_OUTPUT_FIELDS = (
    b"previous=ee5a48e2b9587b1365a5b15260df8d1362811109", b"transition=194,195,194,195",
    b"pre_commit_ready=200", b"canceled_ready=200", b"committed_ready=503", b"committed_live=200",
    b"committed_endpoint=false", b"restored_ready=200", b"same_process=true", b"mixed_ready=2", b"busy=55P03",
    b"role_create=true", b"role_update=true", b"peer_read=true", b"catalog_ledger_debt_preserved=true",
)


def invitation_fields(phase, schema=None):
    fields = INVITATION_FIELDS[phase]
    if phase == INVITATION_ROLLOUT:
        total, span = INVITATION_SCHEMAS[schema]
        if schema != INVITATION_CARRIER:
            fields += (b"retention_version=" + INVITATION_RETENTION,)
        if schema >= INVITATION_ROLE_OUTPUT:
            fields += (b"role_output_version=" + INVITATION_ROLE_OUTPUT,)
        return fields + (b"schema_version=" + schema, b"migrations=" + total, b"suite_migrations=" + span)
    if phase == INVITATION_DOWN_UP:
        total, _ = INVITATION_SCHEMAS[schema]
        counts = [str(count).encode() for count in range(190, int(total) + 1)]
        if schema != INVITATION_CARRIER:
            fields += (b"retention_restored=true", b"legacy_retention_live_recovery=preserved")
        if schema >= INVITATION_ROLE_OUTPUT:
            fields += (b"role_output_restored=true",)
        return fields + (
            b"schema_version=" + schema, b"migrations=" + b",".join(counts),
            b"down_migrations=" + b",".join(reversed(counts)),
        )
    return fields


def expected_methods(profile, phase):
    if phase == INVITATION_RESTORE:
        return ("fresh-cluster-logical",)
    return RESTORES if profile == "external" else (None,)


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
    schema = invitation_head(revision) if action in ("invitation-upgrade", "role-output-upgrade") else None
    if action == "role-output-upgrade" and schema < INVITATION_ROLE_OUTPUT:
        raise SystemExit("The role output upgrade requires migration 20261227065600")
    transitions = Counter((phase, method) for phase in required for method in expected_methods(profile, phase))
    seen = Counter()
    invitation_phases = []
    unexpected = 0
    # Forward the runner output without a duplicate log on disk.
    marker = re.compile(rb"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ (\[.*?\] (?:R01|R07|K07|I04|I05) Kind .*? revision=\S+)(?: |$)")
    expected = {f"[{profile} {revision}] {phase} revision={revision}".encode(): phase for phase in required}
    for line in sys.stdin.buffer:
        sys.stdout.buffer.write(line)
        match = marker.match(line)
        if match:
            phase = expected.get(match[1])
            if not phase:
                unexpected += 1
                continue
            fields = line[match.end():].split()
            if phase in INVITATION_FIELDS:
                if Counter(fields) != Counter(invitation_fields(phase, schema)):
                    unexpected += 1
                    continue
            if phase == ROLE_OUTPUT_UPGRADE:
                if Counter(fields) != Counter(ROLE_OUTPUT_FIELDS + (b"schema_version=" + schema,)):
                    unexpected += 1
                    continue
            method = None
            if profile == "external":
                names = [field[7:] for field in fields if field.startswith(b"method=")]
                if len(names) != 1 or names[0] not in {m.encode() for m in RESTORES}:
                    unexpected += 1
                    continue
                method = names[0].decode("ascii")
                if phase == "K07 Kind external signing restore":
                    oids = [value for value in fields if value.startswith(b"new_role_oids=")]
                    changed = method == "fresh-cluster-logical"
                    if oids != [b"new_role_oids=true" if changed else b"new_role_oids=false"]:
                        unexpected += 1
                        continue
            seen[phase, method] += 1
            if phase in INVITATION_UPGRADE:
                invitation_phases.append(phase)
    if action == "invitation-upgrade" and tuple(invitation_phases) != required:
        unexpected += 1
    if unexpected or seen != transitions:
        raise SystemExit(f"Kind phase observations differ for {profile}: {dict(seen)}, unexpected={unexpected}")


if __name__ == "__main__":
    main()
