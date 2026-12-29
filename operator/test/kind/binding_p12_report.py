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
from binding_p12_bounds import LONG_CRITERIA, LONG_LATENCY, summarize_bounds, window_latency
from binding_p12_preflight import BATCH_SIZE
from binding_p12_resources import verify_resources
from binding_p12_topology import _images, _pods, _survivors, verify_topology
from binding_p12_verify import _backend, _bound, _census, _debt, _success, verify_window
from binding_probe_stats import DB_FIELDS, NS, OWNER_FIELDS, ROW_FIELDS, _is_clock, measure_step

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


def _prepared(raw, plan):
    schema = raw["schema_version"]
    cohort = COHORT_V3 if schema == 3 else {"owners": 8, "readers": 16}
    _check(_same(raw["cohort"], cohort) and _same(raw["prepared"], plan.total)
           and _same(raw["preflight"], _cohort(plan, schema)), "cohort")


def _window_plan(step, slot):
    _check(_same([step[key] for key in ("phase", "repeat", "size", "seconds", "offset")],
                 [slot[key] for key in ("expected_phase", "repetition", "size", "seconds", "offset")])
           and type(step["rate"]) in (int, float) and step["rate"] == slot["rate"], "window plan")


def _measurements(raw, plan):
    if not plan.windows:
        _check(raw["status"] == "scale_verified" and raw["measurements"] == []
               and not ({"cohort", "prepared", "preflight", "criterion_coverage"} & raw.keys()), "scale")
        return True
    schema = raw["schema_version"]
    _prepared(raw, plan)
    completed = []
    previous = 0
    for step, slot in zip(raw["measurements"], windows(plan), strict=True):
        _window_plan(step, slot)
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


def _partial_checkpoint(point, phase, count, revision, previous):
    _check(point.keys() == {"revision", "replicas", "pods", "phase"}
           and point["revision"] == revision
           and _same([point["phase"], point["replicas"]], [phase, count]), "partial checkpoint")
    pods = _pods(point["pods"], count)
    survivors = _survivors(previous, pods)
    retained = count - 1 if phase == "replacement" else len(previous)
    _check(len(survivors) == retained and survivors == _survivors(pods, previous), "partial pod transition")
    return pods


def _partial_routes(raw, plan, images, steps):
    _images(raw, images)
    points = raw["topology"]
    expected = [("initial", 1)] + [("scale", size) for size in SIZES[1:] if size <= plan.replicas]
    _check(type(points) is list and len(points) >= len(expected), "partial checkpoints")
    before, revision = [], points[0]["revision"]
    _check(_hex(revision), "partial revision")
    for point, (phase, count) in zip(points, expected):
        before = _partial_checkpoint(point, phase, count, revision, before)
    first = _pods(steps[0]["resource_pods"], plan.replicas)
    _check(set(first) == set(before), "partial first pod order")
    legacy = raw["schema_version"] == 1
    yield steps[0].get("route_pods", first if legacy else None) == first
    if len(steps) == 1:
        return
    try:
        after = _partial_checkpoint(points[len(expected)], "replacement", plan.replicas, revision, before)
        _check(_survivors(first, after) == first[1:], "partial replaced pod")
        new, = set(after) - set(first)
        replacement = _pods(steps[1]["resource_pods"], plan.replicas)
        _check(set(replacement) == set(after) and _survivors(replacement, first) == first[1:],
               "partial replacement pod order")
    except (AttributeError, IndexError, KeyError, TypeError, ValueError):
        yield from (False for _ in steps[1:])
        return
    routes = [new, *first[1:]]
    for step in steps[1:]:
        yield (type(step) is dict and step.get("resource_pods") == replacement
               and step.get("route_pods", routes if legacy else None) == routes)


def _partial_sample(step, plan, slot, schema):
    """Recompute only the HTTP and primary sample, without requiring later diagnostics."""
    _window_plan(step, slot)
    p12, size = step["p12"], slot["size"]
    schedule = p12["schedule"]
    start, end = schedule["window_start_ns"], schedule["window_end_ns"]
    initial = step["debt_start"]
    _check(step["monitor_ok"] is True and step.get("receipt_ids_match", True) is True
           and _same(step["replicas"], plan.replicas)
           and _is_clock(start) and _is_clock(end) and end == start + slot["seconds"] * NS
           and _debt(initial, size, initial=True)
           and all(_census(row, index, "empty") for index, row in enumerate(initial["rows"])), "partial sample")

    resources, backend = step.get("resources", {}), step.get("backend", {})
    _check(resources.get("topology") != "changed" and backend.get("authority_stable", True) is True,
           "partial authority")
    window = resources.get("window")
    drain_start = step.get("drain_start_ns", end if schema == 1 else None)
    _check(_is_clock(drain_start) and end <= drain_start <= end + 1200 * NS, "partial drain start")
    if window is None:
        drain = drain_start + 90 * NS
    else:
        drain = window["drain_observed_ns"]
        _check(_same(window, {"sending_start_ns": start, "sending_end_ns": end, "drain_observed_ns": drain}),
               "partial resource window")
    _check(_is_clock(drain) and drain_start <= drain <= drain_start + 90 * NS, "partial drain")

    source = p12["commit_evidence"]
    joined = source == "primary_intersect_driver"
    _check(joined or source == "primary_visibility_interval", "partial commit evidence")
    requests = p12["requests"]
    _check(type(requests) is list and len(requests) == size, "partial requests")
    if joined:
        slots = backend["slots"]
        _check(type(slots) is list and len(slots) == size and _backend(backend, slots, size, True),
               "partial driver capture")
    rows, states = [], []
    latest = drain_start
    for index, request in enumerate(requests):
        if request["submission"] == "missing_row":
            continue
        row = {key: request[key] for key in request.keys() & (ROW_FIELDS | OWNER_FIELDS)}
        bounds = request["latency_bounds_ns_from_post"]
        post = row.get("start")
        _check(not bounds or _is_clock(post) and all(_bound(pair) and post + pair[1] <= drain
                                                     for pair in bounds.values()), "partial intervals")
        if joined:
            driver = slots[index]
            _check(_same(driver["ordinal"], index) and driver["outcome"] == "verified"
                   and _success(driver, row, bounds, True)
                   and post + driver["offsets_ns_from_post"]["effect_commit_ack_ns"] <= drain,
                   "partial driver intersection")
        state = {key: [post + value for value in bounds[key]] for key in DB_FIELDS if key in bounds}
        if state:
            _check("binding" in bounds and bounds["binding"] == bounds.get("subject"), "partial subject")
            state["same_subject"] = True
        if bounds:
            latest = max(latest, post + max(pair[1] for pair in bounds.values()))
        rows.append(row)
        states.append(state)
    replay = measure_step(rate=slot["rate"], window_start_ns=start, rows=rows, states=states,
                          replicas=plan.replicas, offered=size, strict_p12=True, window_ns=end - start)
    measured = replay["p12"]
    _check(replay["status"] != "invalid" and all(_same(p12[key], measured[key])
                                                 for key in ("requests", "schedule", "criteria")), "partial replay")
    sample = {
        "phase": slot["expected_phase"], "repeat": slot["repetition"], "rate": slot["rate"],
        "size": size, "seconds": slot["seconds"], "offset": slot["offset"], "commit_evidence": source,
        "schedule": measured["schedule"]["counts"],
        "thresholds_ms": {name: item["thresholds_ms"] for name, item in measured["criteria"].items()},
        "outcomes": {key: replay["outcomes"][key] for key in
                     ("settled", "rejected", "failed_rows", "unsettled", "observed_effect_without_receipt")},
        "first_request_from_send_ms": replay["first_request_from_send_ms"],
    }
    if joined:
        sample["latency_thresholds_ms"] = {
            name: entry["thresholds_ms"]
            for name, entry in window_latency({**replay, "backend": backend})["criteria"].items()
        }
    return start, drain if window is not None else latest, sample


def _partial_observations(raw, plan, images, release):
    if not plan.windows or raw["stage"] not in ("measurement", "finished"):
        return []
    # An interrupted stage can end before its first POST. Earlier verified
    # measurements are retained even if the following slot has no sample.
    try:
        _prepared(raw, plan)
        _check(_hex(raw["installation"]), "partial installation")
        _primary(raw["postgres"], release, plan)
        steps, slots = raw["measurements"], list(windows(plan))
        _check(type(steps) is list and 0 < len(steps) <= len(slots), "partial measurements")
        routed = list(_partial_routes(raw, plan, images, steps))
    except (AttributeError, IndexError, KeyError, TypeError, ValueError):
        return []

    observations, previous = [], 0
    for step, slot, route_ok in zip(steps, slots, routed):
        if not route_ok:
            continue
        try:
            start, drain, observation = _partial_sample(step, plan, slot, raw["schema_version"])
            _check(start > previous, "partial overlap")
        except (AttributeError, IndexError, KeyError, OverflowError, TypeError, ValueError):
            continue
        observations.append(observation)
        previous = drain
    return observations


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
        if facts is None:
            observations = _partial_observations(raw, plan, images, releases[sha])
            if observations:
                info["partial_observations"] = observations
        yield info, plan, _summary(raw) if facts and plan.windows else {}


def _summary(raw):
    # Retain archive pins and the independently replayed counters. Release
    # thousands of per-request records before opening the next archive.
    compact = []
    for step in raw["measurements"]:
        p12 = step["p12"]
        compact.append({"p12": {"criteria": p12["criteria"],
                                "schedule": {"counts": p12["schedule"]["counts"]}},
                        "latency": window_latency(step),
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
            for grid, required in ((result, LONG_CRITERIA), (result["latency"], LONG_LATENCY)):
                complete &= grid["next"] is None and all(
                    grid["steady"][name]["status"] in ("bracketed", "unbounded", "no_passing_rate")
                    for name in required)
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
