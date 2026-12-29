#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Replay anonymized P12 evidence against a pinned plan and external CI digests."""

from collections import defaultdict
from dataclasses import asdict
from itertools import product
import json
from math import ceil
from pathlib import Path
import re
import sys
from types import SimpleNamespace

from binding_p12 import InvalidRun, Plan, coverage, release_ledger
from binding_p12_archives import load_attempt, strict_json
from binding_p12_bounds import LONG_CRITERIA, summarize_bounds
from binding_p12_preflight import BATCH_SIZE
from binding_p12_resources import verify_resources
from binding_p12_topology import verify_topology
from binding_p12_verify import verify_window

MODES = ("Gen1", "FULL")
ARMS = ("ArmAnchor", "ArmNames")
SIZES = (1, 3, 5)
PREFIX = (20261229001342, "3872b6fe03eeb862c84d043cbc3b6f787b7e1818ac88c6f3bdea788e78686ffc")
REASONS = ("setup", "observation", "clock", "schedule", "indeterminate", "cleanup", "reproduction")
FIELDS = {"sha", "run_id", "attempt", "plan", "images", "report"}
COHORT_V3 = {"owners": 8, "readers": 16, "readers_per_owner": 6, "memberships": 48}


def _check(ok, why):
    if not ok:
        raise ValueError(why)


def _same(left, right):
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)


def _hex(value, size=64):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{%d}" % size, value)


def _positive(value):
    return type(value) is int and value > 0


def _release_table(pins):
    numbers, digest = release_ledger()
    ledger = {213: PREFIX}
    if len(numbers) == 214:
        ledger[214] = numbers[-1], digest
    _check(type(pins) is list and 1 <= len(pins) <= len(ledger), "releases")
    result = {}
    for position, pin in enumerate(pins, start=213):
        _check(type(pin) is dict and pin.keys() == {"sha", "migrations"} and
               type(pin["migrations"]) is int and pin["migrations"] == position and
               _hex(pin["sha"], 40) and pin["sha"] not in result, "release")
        result[pin["sha"]] = (position, *ledger[position])
    return result


def _cohort(plan, schema):
    # v1 started successive owners at adjacent readers. In v2 a
    # complete rotation of 16 POSTs already visits the entire pool.
    # v3 limits each owner to six readers to fit the membership budget.
    readers_per_owner = COHORT_V3["readers_per_owner"] if schema == 3 else 16
    projects = sum(ceil(len(range(i, plan.total, 8)) / readers_per_owner) for i in range(8))
    readers = 16
    if schema == 1:
        readers = len({(i % 8 + i // 8) % 16 for i in range(plan.total)})
    return {"owners": 8, "accounts": 8, "readers": readers, "projects": projects,
            "roles": projects if plan.arm == "ArmNames" else 8, "arm": plan.arm,
            "batches": ceil(plan.total / BATCH_SIZE), "pairs": plan.total}


def windows(plan):
    """Two cold controls, followed by every planned repeat, in dispatch order."""
    if not plan.windows:
        return
    for index, phase in enumerate(("first", "replacement")):
        yield dict(expected_phase=phase, repetition=0, size=1, seconds=1, rate=1, offset=index)
    offset = 2
    for repeat, seconds, size in plan.windows:
        yield dict(expected_phase="window", repetition=repeat, size=size, seconds=seconds,
                   rate=plan.rate, offset=offset)
        offset += size


def _measurements(raw, plan):
    if not plan.windows:
        _check(raw["status"] == "scale_verified" and raw["measurements"] == []
               and not ({"cohort", "prepared", "preflight", "criterion_coverage"} & raw.keys()), "scale")
        return True
    schema = raw["schema_version"]
    cohort = COHORT_V3 if schema == 3 else {"owners": 8, "readers": 16}
    _check(_same(raw["cohort"], cohort) and _same(raw["prepared"], plan.total)
           and _same(raw["preflight"], _cohort(plan, schema)), "cohort")
    completed = []
    previous = 0
    for step, slot in zip(raw["measurements"], windows(plan), strict=True):
        _check(_same([step[key] for key in ("phase", "repeat", "size", "seconds", "offset")],
                     [slot[key] for key in ("expected_phase", "repetition", "size", "seconds", "offset")])
               and type(step["rate"]) in (int, float) and step["rate"] == slot["rate"], "window plan")
        timing = step["resources"]["window"]
        _check(timing["sending_start_ns"] > previous, "overlap")
        previous = timing["drain_observed_ns"]
        completed.extend(True if row["outcome"] == "completed" else None for row in step["debt_end"]["rows"])
    _check(_same(raw["revoked"], completed.count(True)) and _same(raw["without_grant"], completed.count(None)),
           "cleanup")
    series = SimpleNamespace(ids=completed, plan=plan, next_index=len(completed), unsettled=[])
    counts = coverage(series, raw)
    _check(_same(raw["criterion_coverage"], counts), "coverage")
    status = "observed" if all(item["complete"] for item in counts.values()) else "incomplete"
    _check(raw["status"] == status, "status")
    # The producer can finish cleanup even when a sampler failed. Preserve
    # that dispatch in the catalogue without treating its timing as evidence.
    if any("invalid" in item["outcomes"] for item in counts.values()):
        return False
    for step, slot in zip(raw["measurements"], windows(plan), strict=True):
        _check(verify_window(step, plan=plan, **slot), "window")
        _check((schema == 1 or "drain_start_ns" in step)
               and verify_resources(step, replicas=plan.replicas)
               and step["resources"]["postgres"]["application_connection_slots"] == raw["postgres"]["ordinary"],
               "resources")
    return True


def _primary(db, release, plan):
    migrations, version, digest = release
    contract = 1 if plan.mode == "Gen1" else 2
    _check(_hex(db["identity"]) and _hex(db["model"]) and _positive(db["server"])
           and db["server"] // 10000 == 16 and _positive(db["ordinary"]) and 114 <= db["ordinary"] <= 128,
           "primary")
    expected = {"migrations": migrations, "version": version, "migration_digest": digest,
                "max": 128, "mode": [contract, contract], "fsync": "on", "sync": "on", "full_pages": "on"}
    _check(db.keys() == expected.keys() | {"server", "identity", "model", "ordinary"}
           and _same({k: db[k] for k in expected}, expected), "contract")
    return db["server"], db["ordinary"], db["model"]


def _identity(raw, entry, plan):
    _check(type(raw) is dict and type(raw["schema_version"]) is int and raw["schema_version"] in (1, 2, 3)
           and raw["report_type"] == "binding_p12" and raw["supplemental"] is True
           and raw["database_limit_confirmed"] is False and raw["clock"] == "monotonic_ns"
           and _same(raw["plan"], asdict(plan)) and raw["head_sha"] == entry["sha"]
           and _same(raw["run_id"], entry["run_id"]) and _same(raw["attempt"], entry["attempt"]),
           "identity")


def _experiment(raw, plan, images, release, seen, platforms):
    if raw["stage"] != "finished" or "failure" in raw:
        _check(raw["stage"] in ("setup", "prepared", "measurement") and raw["status"] == "incomplete"
               and type(raw.get("failure")) is str and bool(raw["failure"]), "interruption")
        return None
    _check(_hex(raw["installation"]) and type(raw["measurements"]) is list, "setup")
    installation = raw["installation"]
    platform = _primary(raw["postgres"], release, plan)
    routes = verify_topology(raw, plan=plan, images=images)
    db = raw["postgres"]
    _check(installation not in seen and db["identity"] not in seen and installation != db["identity"],
           "reused stand")
    seen.update((installation, db["identity"]))
    _check(platforms.setdefault(release, platform) == platform, "platform")
    if not _measurements(raw, plan):
        return None
    _check(all(point.keys() == {"revision", "replicas", "pods", "phase"}
               for point in raw["topology"]), "topology")
    return {"installation": installation, "postgres": db, "topology": raw["topology"],
            "route_pods": routes, "product_digest": raw["product_digest"],
            "operator_digest": raw["operator_digest"], "schema_version": raw["schema_version"]}


def _attempts(directory, entries, releases):
    seen = set()
    trials = set()
    runs = {}
    platforms = {}
    recipe = None
    for idx, entry in enumerate(entries):
        _check(type(entry) is dict and FIELDS <= entry.keys() <= FIELDS | {"retry_reason"}, "attempt")
        sha, run, attempt = entry["sha"], entry["run_id"], entry["attempt"]
        _check(sha in releases and _positive(run) and _positive(attempt) and type(entry["plan"]) is str,
               "attempt key")
        plan = Plan.parse(entry["plan"])
        slot = sha, plan
        _check(runs.get(run, (slot, 0)) == (slot, attempt - 1), "run sequence")
        runs[run] = slot, attempt
        if slot in trials:
            _check(entry.get("retry_reason") in REASONS, "retry reason")
        else:
            _check("retry_reason" not in entry, "unexpected retry")
        trials.add(slot)
        params = {key: entry[key] for key in FIELDS - {"plan"}}
        images, raw = load_attempt(directory, **params)
        _identity(raw, entry, plan)
        facts = _experiment(raw, plan, images, releases[sha], seen, platforms)
        if facts and plan.windows:
            # Each schema assigns slots differently. Keep comparable data
            # for retries and across both releases, including the lowest rate.
            if recipe is None:
                recipe = raw["schema_version"]
            _check(recipe == raw["schema_version"], "different reader assignment")
        info = {**entry, "index": idx, "eligible": facts is not None,
                "stage": raw["stage"], "status": raw["status"], "evidence": facts}
        yield info, plan, _summary(raw) if facts and plan.windows else {}


def _summary(raw):
    # Retain archive pins and the independently replayed counters. Release
    # thousands of per-request records before opening the next archive.
    compact = []
    for step in raw["measurements"]:
        p12 = step["p12"]
        compact.append({"p12": {"criteria": p12["criteria"],
                                "schedule": {"counts": p12["schedule"]["counts"]}},
                        "first_request_from_send_ms": step["first_request_from_send_ms"],
                        "outcomes": step["outcomes"]})
    return {"criterion_coverage": raw["criterion_coverage"], "measurements": compact}


def _replay(directory, manifest):
    _check(type(manifest) is dict and manifest.keys() == {"format", "releases", "attempts"}
           and _same(manifest["format"], 1) and type(manifest["attempts"]) is list and manifest["attempts"],
           "manifest")
    releases = _release_table(manifest["releases"])
    attempts, grouped = [], defaultdict(list)
    for info, plan, compact in _attempts(directory, manifest["attempts"], releases):
        attempts.append(info)
        key = info["sha"], plan.mode, plan.arm, plan.replicas
        grouped[key].append({"plan": plan, "report": compact, "eligible": info["eligible"], "index": info["index"]})

    complete = True
    scales, limits = [], []
    for sha, mode in product(releases, MODES):
        scale = grouped[(sha, mode, "none", 5)]
        verified = any(attempt["eligible"] for attempt in scale)
        scales.append({"sha": sha, "mode": mode, "verified": verified,
                       "indices": [s["index"] for s in scale]})
        complete &= verified
        for arm, size in product(ARMS, SIZES):
            records = grouped[(sha, mode, arm, size)]
            result = summarize_bounds(records)
            # Cold controls are reported individually and do not enter the warm rate.
            complete &= result["next"] is None and all(
                result["steady"][name]["status"] in ("bracketed", "unbounded", "no_passing_rate")
                for name in LONG_CRITERIA)
            limits.append({"sha": sha, "mode": mode, "arm": arm, "replicas": size,
                           "indices": [record["index"] for record in records], **result})
    return {"format": 1, "releases": manifest["releases"], "attempts": attempts, "scales": scales,
            "limits": limits, "grid_complete": complete, "both_releases": len(releases) == 2,
            "database_limit_confirmed": False}


def replay(directory, manifest):
    """Validate the dispatch catalogue from CI, including retries and confirmed failures."""
    try:
        return _replay(directory, manifest)
    except (AttributeError, IndexError, InvalidRun, KeyError, OSError, OverflowError, RecursionError,
            TypeError, ValueError):
        raise ValueError("invalid P12 evidence") from None


def main(argv):
    if len(argv) != 2:
        print("usage: binding_p12_report.py MANIFEST.json", file=sys.stderr)
        return 2
    path = Path(argv[1])
    try:
        result = replay(path.parent, strict_json(path.read_bytes()))
        print(json.dumps(result, sort_keys=True, allow_nan=False))
    except (OSError, ValueError):
        print("invalid P12 evidence", file=sys.stderr)
        return 2
    return 0 if result["grid_complete"] and result["both_releases"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
