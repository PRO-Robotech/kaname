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


def reject_json_constant(_value):
    raise ValueError("invalid JSON constant")


def verify(lines, expected, diagnostics=None):
    """Verify the full run and report each allowlisted failure or skip."""
    if diagnostics is None:
        diagnostics = {}
    package_started = False
    completed_at = None
    running = set()
    finished = set()
    failures = []

    def reject(reason):
        raise VerificationError("; ".join([*failures, reason])) from None

    for number, line in enumerate(lines, start=1):
        where = f"line {number}"
        if completed_at is not None:
            reject(f"{where}: event after package completion")

        try:
            event = json.loads(line, object_pairs_hook=unique_fields,
                               parse_constant=reject_json_constant)
        except (ValueError, RecursionError):
            reject(f"{where}: invalid JSON event")
        if not isinstance(event, dict) or event.get("Package") != PACKAGE:
            reject(f"{where}: unexpected or missing package")

        action = event.get("Action")
        test = event.get("Test")
        if "Test" in event and (not isinstance(test, str) or test not in expected):
            reject(f"{where}: unexpected test name")
        target = test or "package"

        if action == "start" and test is None and not package_started:
            package_started = True
            continue
        if not package_started:
            reject(f"{where}: expected package start")
        if action == "output":
            if test in running and test in diagnostics:
                diagnostics[test].observe(event.get("Output"))
            continue
        if action in ("skip", "fail"):
            diagnostic = diagnostics.get(test)
            detail = f" {diagnostic.describe()}" if diagnostic is not None else ""
            failures.append(f"{where}: {target} reported {action}{detail}")
        if test is None and action in ("pass", "skip", "fail"):
            completed_at = number
            continue

        if action not in ("run", "pass", "pause", "cont", "skip", "fail") or test is None:
            reject(f"{where}: unexpected event for {target}")
        parent = test.rpartition("/")[0]
        while parent:
            if parent in expected and parent not in running:
                reject(f"{where}: enclosing test is not running for {test}")
            parent = parent.rpartition("/")[0]

        if action == "run":
            if test in running or test in finished:
                reject(f"{where}: duplicate run for {test}")
            running.add(test)
        elif test not in running:
            reject(f"{where}: {action} without an active run for {test}")
        elif action in ("pass", "skip", "fail"):
            running.remove(test)
            finished.add(test)

    if completed_at is None:
        reject("missing package completion")
    if failures:
        raise VerificationError("; ".join(failures))
    missing = expected - finished
    if missing:
        first = min(missing)
        reject(f"line {completed_at}: {len(missing)} cases missing a run/pass, first is {first}")
    return sorted(finished)
