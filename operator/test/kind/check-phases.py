# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Require every scheduled transition to report exactly once on this build."""

from collections import Counter
import os
import re
import sys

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
        "I05 Kind external invitation restore",
    ),
    ("cnpg", "mixed-version"): (
        "K07 Kind cnpg signing compatible",
        "R07 Kind compatible response review",
    ),
    ("cnpg", "invitation-upgrade"): (
        "I04 Kind cnpg invitation rollback",
        "I04 Kind cnpg invitation rollout",
        "I04 Kind cnpg invitation down-up",
    ),
    ("cnpg", "legacy-upgrade"): (
        "K07 Kind cnpg signing legacy",
        "R01 Kind legacy response review",
    ),
}

RESTORES = ("physical", "logical", "fresh-cluster-logical")
INVITATION_RESTORE = "I05 Kind external invitation restore"
INVITATION_PREVIOUS = b"previous=02ccd5962df76ed0f7eb0f361ff7cef507199eea"
INVITATION_FIELDS = {
    "I04 Kind cnpg invitation rollback": (
        INVITATION_PREVIOUS, b"migrations=190", b"pre_commit_ready=200", b"canceled_ready=200", b"live=200",
        b"same_process=true", b"catalog_ledger_debt_unchanged=true",
    ),
    "I04 Kind cnpg invitation rollout": (
        INVITATION_PREVIOUS, b"migrations=191", b"suite_migrations=33", b"old_ready=503", b"old_live=200",
        b"old_endpoint=false", b"new_ready=200", b"activation=true", b"project_create=true",
    ),
    "I04 Kind cnpg invitation down-up": (
        INVITATION_PREVIOUS, b"migrations=190,191", b"busy=55P03", b"guarded_init=true", b"old_ready=200",
        b"old_live=200", b"new_ready=200", b"mixed_activation=true", b"project_create=true",
        b"catalog_ledger_debt_preserved=true",
    ),
    INVITATION_RESTORE: (
        b"method=fresh-cluster-logical", b"new_role_oids=true", b"activation=true", b"project_create=true",
        b"source_unchanged=true",
    ),
}


def expected_methods(profile, phase):
    if phase == INVITATION_RESTORE:
        return ("fresh-cluster-logical",)
    return RESTORES if profile == "external" else (None,)


def main():
    profile, revision = os.environ["KANAME_KIND_PROFILE"], os.environ["GITHUB_SHA"]
    if not re.fullmatch("[0-9a-f]{40}", revision):
        raise SystemExit("Invalid Kind revision")
    required = PHASES[profile, sys.argv[1]]
    transitions = Counter((phase, method) for phase in required for method in expected_methods(profile, phase))
    seen = Counter()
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
            if phase in INVITATION_FIELDS and Counter(fields) != Counter(INVITATION_FIELDS[phase]):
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
    if unexpected or seen != transitions:
        raise SystemExit(f"Kind phase observations differ for {profile}: {dict(seen)}, unexpected={unexpected}")


if __name__ == "__main__":
    main()
