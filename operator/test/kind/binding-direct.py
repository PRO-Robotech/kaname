#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Prove an explicit project grant and its withdrawal across a busy pod replacement."""

from contextlib import ExitStack, contextmanager
from importlib import import_module
import json
import os
from pathlib import Path
import re
import signal
import sys
import tempfile
import time

import binding_probe_fixture as fixture

probe = import_module("binding-probe")
mixed = import_module("pg-mixed-target-api")
rights = fixture.rights
active = probe.active
SQL = Path(__file__).with_suffix(".sql").read_text(encoding="utf-8")
NS = 1_000_000_000


class Inconsistent(Exception):
    """Only the fixed phase of a failure may be reported."""


def require(value, phase):
    if not value:
        raise Inconsistent(phase)


def statement(entry, binding):
    sql = SQL
    for key, prefix in (("binding", "acb"), ("owner", "usr"), ("reader", "usr"),
                        ("account", "acc"), ("role", "rol"), ("project", "prj")):
        value = binding if key == "binding" else entry[key + "_id"]
        require(type(value) is str and re.fullmatch(prefix + "[a-z0-9]{17}", value), "fixture identity")
        sql = sql.replace("$" + key, value)
    require("$" not in sql, "unbound query")
    return sql


def exact_receipt(row, names, start, end):
    require(row.get("status") == "ACTIVE" and row.get("subjects") is True, "active binding")
    receipts = row["receipts"]
    if not receipts:
        return None
    require(len(receipts) == 1 and type(row["matched"]) is int and row["matched"] == 1,
            "single completion and project contribution")
    ack = receipts[0]
    attempts = ack["attempts"]
    require(ack["worker"] in names and type(ack["generation"]) is int and ack["generation"] >= 1
            and type(ack["finished_ns"]) is int and start <= ack["finished_ns"] < end
            and type(attempts) is list and 1 <= len(attempts) <= 4, "worker, generation or window")
    for attempt in attempts[:-1]:
        require(attempt.get("conflict") in ("scope", "clock", "snapshot", "40001", "40P01")
                and not {"failure", "project_census", "project_coordinates"} & attempt.keys()
                and "commit_ns" not in attempt.get("apply_phases", {}), "retry outcome")
    if len(attempts) == 4:
        require(attempts[-2]["conflict"] == "snapshot", "last retry")
    terminal = attempts[-1]
    phases = terminal.get("apply_phases", {})
    require(terminal.get("path") == "global" and terminal.get("project_census") == "target_v1"
            and type(terminal.get("project_coordinates")) is int and terminal["project_coordinates"] == 2
            and not {"failure", "conflict", "skipped_apply", "empty_account", "project_verifier"} & terminal.keys()
            and "rollback_ns" not in phases
            and all(type(phases.get(k)) is int and phases[k] >= 0 for k in ("receipt_ns", "commit_ns")),
            "target census and application commit")
    return {"generation": ack["generation"], "attempts": len(attempts),
            "snapshot_retries": sum(a.get("conflict") == "snapshot" for a in attempts),
            "coordinates": 2, "worker": sorted(names).index(ack["worker"]) + 1}


def binding_ids(entry, binding):
    return {"binding": binding, "account": entry["account_id"], "project": entry["project_id"],
            "role": entry["role_id"], "member": entry["reader_id"]}


def revoke_result(response, entry, binding):
    if response != mixed.EMPTY_RECEIPT:
        require(isinstance(response, dict) and response.get("@type") == mixed.BINDING_TYPE, "revocation operation")
        mixed.check_binding(response, binding_ids(entry, binding), entry["owner_id"], "REVOKED")


def verify_withdrawal(row, previous):
    require(row["status"] == "REVOKED" and row.get("withdrawn") is True and row.get("subjects") is True
            and row.get("direct_fact") is False, "explicit withdrawal")
    require(type(row.get("matched")) is int and row["matched"] == 1
            and type(row.get("total")) is int and row["total"] == previous and previous >= 1,
            "historical withdrawal contribution")


def observe(fronts, entry, binding, state):
    require(len(fronts) == 3, "replica count")
    owner = entry["owner_token"]
    for front in fronts:
        fixture._owner_project(front, entry, 10)
        if state == "ACTIVE":
            require(rights.project_allowed(front, f"{rights.PROJECTS}/{entry['project_id']}",
                                           entry["reader_token"], {"id": entry["project_id"],
                                                                   "accountId": entry["account_id"]}), "read after grant")
        else:
            fixture._project_denied(front, entry, 10)
        if binding:
            ids = binding_ids(entry, binding)
            row = rights.get(front, f"{rights.BINDINGS}/{binding}", owner)
            mixed.check_binding(row, ids, entry["owner_id"], state)


@contextmanager
def routes(site, environment, pods, revision):
    require(len(pods) == 3 and site.ready(3) == pods, "pod set before")
    pki = site.work / "binding-pki"
    with tempfile.TemporaryDirectory(dir=site.work, prefix="window-grant-") as files, ExitStack() as stack:
        forward = probe.session.Forwarding(site, files, stack)
        replicas = [probe.session.Pod(name, uid, f"p{i}", pki, forward, None)
                    for i, (name, uid) in enumerate(sorted(pods.items()))]
        images = {probe.session.pod_image(site, pod, revision) for pod in replicas}
        require(len(images) == 1, "product image")
        endpoints = probe.environment(environment, replicas[0], forward, pki)
        yield endpoints, [replica.front for replica in replicas], images.pop()
        require(site.ready(3) == pods, "pod set after")


def replacement(before, record):
    after, lost = record["after"], record["lost"]
    require(record["recovered"] is True and before == record["before"] and len(before) == len(after) == 3
            and set(before) - set(after) == {lost} and len(set(after) - set(before)) == 1
            and all(after[k] == before[k] for k in before if k != lost)
            and len(set(before.values()) | set(after.values())) == 4, "worker replacement")
    return after


def wait_file(path, timeout):
    return active.wait_for("direct project grant barrier", timeout,
                           lambda: active.read(path) if path.is_file() else None, .2)


def run(site, environment, revision):
    directory = site.work
    before = site.wait_ready(3)
    with routes(site, environment, before, revision) as (endpoints, fronts, image):
        _, entries = fixture.prepare(endpoints, 1)
        entry, = entries
        observe(fronts, entry, None, "DENIED")
        active.write(directory / "binding-direct-ready.json", True)
        wait_file(directory / "binding-direct-go.json", 360)
        start = int((directory / "binding-start").read_text(encoding="ascii")) * NS
        end = start + active.DURATION * NS
        started = time.time_ns()
        require(start < started < end, "grant outside registration window")
        row = rights.create(fronts[0], "accessBindings", entry["owner_token"], entry["body"],
                            {"filter": f'role="{entry["role_id"]}"'}, {**entry["body"], "status": "ACTIVE"}, 60)
        binding = row["id"]
        sql = statement(entry, binding)
        receipt = active.wait_until(
            "first direct project completion", time.monotonic() + 180,
            lambda deadline: exact_receipt(site.query(sql, deadline=deadline), before, started, end), .5,
        )
        observe(fronts, entry, binding, "ACTIVE")
        granted = time.time_ns()
    active.write(directory / "binding-direct-granted.json", True)

    recovery = wait_file(directory / "binding-recovery.json", 360)
    after = replacement(before, recovery)
    with routes(site, environment, after, revision) as (_, fronts, image_after):
        require(image == image_after, "replacement image")
        observe(fronts, entry, binding, "ACTIVE")
        confirmed = site.query(sql)
        require(exact_receipt(confirmed, before, started, end) == receipt, "receipt after replacement")
        revoking = time.time_ns()
        require(granted < recovery["delete_started_at_ns"] <= recovery["ready_at_ns"] < revoking < end,
                "replacement ordering")
        _, response = rights.operation(fronts[-1], "POST", f"{rights.BINDINGS}/{binding}:revoke",
                                       entry["owner_token"], {}, time.monotonic() + 60)
        revoke_result(response, entry, binding)
        observe(fronts, entry, binding, "REVOKED")
        withdrawn = site.query(sql)
        verify_withdrawal(withdrawn, confirmed["total"])
        finished = time.time_ns()
        require(start < started <= granted < revoking <= finished < end, "grant and revoke deadlines")
    # Only bounded, synthetic aggregates leave the process. The original IDs,
    # tokens and the full observation are never written into this report.
    return {**receipt, "observations_per_phase": 3, "replaced": 1, "denied_before": True,
            "allowed_before_and_after_replacement": True, "denied_after": True,
            "live_contributions_after": 0, "historical_matches_after": withdrawn["matched"],
            "grant_ms": (granted-started)//1_000_000, "withdrawal_ms": (finished-revoking)//1_000_000}


def main():
    def stop(_number, _frame):
        raise SystemExit(143)

    signal.signal(signal.SIGTERM, stop)
    try:
        os.environ["no_proxy"] = "localhost,127.0.0.1," + os.environ.get("no_proxy", "")
        revision = probe.session.image_revision()
        site = active.Installation()
        result = run(site, Path(sys.argv[1]), revision)
    except Inconsistent as error:
        print(f"S12g direct project check failed during {error}", file=sys.stderr)
        return 1
    except Exception as error:
        print(f"S12g direct project check failed ({type(error).__name__})", file=sys.stderr)
        return 1
    print("S12g verified " + json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
