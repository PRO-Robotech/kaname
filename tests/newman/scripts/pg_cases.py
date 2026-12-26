# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Verify complete, named runs from one PostgreSQL go test -json stream."""

import json
from itertools import product

PACKAGE = "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"


def paths(*levels):
    return tuple("/".join(parts) for parts in product(*levels))


def cases(subtests):
    return frozenset(subtests) | frozenset(
        f"{test}/{case}" for test, children in subtests.items() for case in children
    )


class VerificationError(Exception):
    """The stream failed an acceptance requirement."""


def unique_fields(pairs):
    record = dict(pairs)
    if len(record) != len(pairs):
        raise ValueError("duplicate JSON field")
    return record


def verify(lines, expected):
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
        if "Test" in event and (not isinstance(test, str) or test not in expected):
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
            missing = expected - passed
            if missing:
                first = min(missing)
                raise VerificationError(f"{where}: {len(missing)} cases missing a run/pass, first is {first}")
            package_passed = True
            continue

        if action not in ("run", "pass", "pause", "cont") or test is None:
            raise VerificationError(f"{where}: unexpected event for {target}")
        parent = test.rpartition("/")[0]
        while parent:
            if parent in expected and parent not in running:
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
