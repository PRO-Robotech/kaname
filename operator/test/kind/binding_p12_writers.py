# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Attribute a P12 project ledger insert without changing any acceptance interval."""

from collections import defaultdict

from binding_p12_capture import MATERIALIZATION_CLOCKS, materialization_limit, valid_materialization
from binding_p12_timing import BINDING_ID, MAX_CLOCK_NS, _digest
from binding_probe_stats import _percentiles_ms

SOURCES = ("post_commit", "queue", "sweep", "other")
_FIELDS = {"ordinal", "route", "source", "attempt", "offsets_ns_from_post"}


def _comparable(step):
    backend = step["backend"]
    return (all(backend[key] is True for key in ("complete", "authority_stable", "clock_verified", "capture_complete"))
            and step["p12"]["commit_evidence"] == "primary_intersect_driver"
            and step["monitor_ok"] is True and step["receipt_ids_match"] is True
            and step["resources"]["topology"] == "stable")


def _consistent(step, ordinal, item):
    row = step["p12"]["requests"][ordinal]
    slot = step["backend"]["slots"][ordinal]
    if (type(item) is not dict or item.keys() != _FIELDS
            or type(item["ordinal"]) is not int or item["ordinal"] != ordinal
            or row["ordinal"] != ordinal or slot["ordinal"] != ordinal or slot["outcome"] != "verified"
            or type(item["route"]) is not int or not 0 <= item["route"] < step["replicas"]
            or item["source"] not in SOURCES
            or type(item["attempt"]) is not int or not 1 <= item["attempt"] <= 32):
        return False
    offsets = item["offsets_ns_from_post"]
    if type(offsets) is not dict or offsets.keys() != set(MATERIALIZATION_CLOCKS):
        return False
    times = [offsets[key] for key in MATERIALIZATION_CLOCKS]
    if any(type(t) is not int or t < 0 or t + row["start"] > MAX_CLOCK_NS for t in times):
        return False
    # A worker on another replica can see the grant before the creator
    # receives its COMMIT reply. Only its own callback requires that ACK.
    if item["source"] == "post_commit":
        if (item["route"] != row["route"]
                or times[0] < slot["offsets_ns_from_post"]["effect_commit_ack_ns"]):
            return False
    else:
        if any(times[:3]):
            return False
        times = times[3:]
    if times[0] <= 0 or any(a > b for a, b in zip(times, times[1:])):
        return False
    bounds = row["latency_bounds_ns_from_post"]
    if "ledger" not in bounds or offsets["reconcile_ns"] < bounds["binding"][0]:
        return False
    # The writing transaction must overlap the independently observed
    # primary interval. Do not narrow or replace the observation with it.
    lo, hi = bounds["ledger"]
    return (lo <= offsets["ack_ns"] and offsets["send_ns"] <= hi
            and row["start"] + offsets["ack_ns"] <= step["resources"]["window"]["drain_observed_ns"])


def attribute_writers(step, evidence, bindings):
    """Join private clocks to confirmed IDs locally. Drop ambiguous matches."""
    if (not getattr(evidence, "materializations_complete", False) or not evidence.complete
            or not evidence.clock_verified or not _comparable(step) or not evidence.materializations):
        return None
    size = step["size"]
    if (len(bindings) != size or len(set(bindings)) != size
            or len(evidence.materializations) > materialization_limit(size, step["replicas"])
            or any(type(key) is not str or not BINDING_ID.fullmatch(key) for key in bindings)):
        return None
    positions = {_digest("binding", key): index for index, key in enumerate(bindings)}
    matches = defaultdict(list)
    for route, record in evidence.materializations:
        if not valid_materialization(record):
            return None
        index = positions.get(record["binding_sha256"])
        if index is not None:
            matches[index].append((route, record))
    if not matches:
        return None
    writers = [None] * size
    for index, events in matches.items():
        if len(events) != 1:
            continue
        route, record = events[0]
        start = step["p12"]["requests"][index]["start"]
        item = {"ordinal": index, "route": route, "source": record["source"], "attempt": record["attempt"],
                "offsets_ns_from_post": {key: record[key] - start if record[key] else 0
                                         for key in MATERIALIZATION_CLOCKS}}
        if _consistent(step, index, item):
            writers[index] = item
    return writers


def verify_writers(step):
    if "materialization_writers" not in step:
        return True
    writers = step["materialization_writers"]
    return (type(writers) is list and len(writers) == step["size"] and _comparable(step)
            and all(item is None or _consistent(step, i, item) for i, item in enumerate(writers)))


def summarize_writers(step):
    """Calculate differences for the same POST and the actual inserting attempt."""
    # Optional attribution can fail independently of the creation and
    # visibility measurements. Never process data from a malformed block.
    if not verify_writers(step):
        return {"status": "invalid", "unattributed": step["size"], "sources": {}}
    grouped = defaultdict(list)
    for slot, writer in zip(step["backend"]["slots"], step["materialization_writers"], strict=True):
        if writer is not None:
            grouped[writer["source"]].append((slot["offsets_ns_from_post"]["effect_commit_ack_ns"], writer))
    result = {}
    for source, group in grouped.items():
        durations = defaultdict(list)
        for ack, writer in group:
            times = writer["offsets_ns_from_post"]
            durations["grant_ack_to_reconcile"].append(times["reconcile_ns"] - ack)
            durations["grant_ack_to_writer_ack"].append(times["ack_ns"] - ack)
            clocks = MATERIALIZATION_CLOCKS if source == "post_commit" else MATERIALIZATION_CLOCKS[3:]
            for left, right in zip(clocks, clocks[1:]):
                durations[left[:-3] + "_to_" + right[:-3]].append(times[right] - times[left])
        result[source] = {"count": len(group), "retried": sum(w["attempt"] > 1 for _, w in group),
                          "per_replica": [sum(w["route"] == i for _, w in group) for i in range(step["replicas"])],
                          "durations_ms": {name: _percentiles_ms(values) for name, values in durations.items()}}
    missing = step["materialization_writers"].count(None)
    return {"status": "partial" if missing else "observed", "unattributed": missing, "sources": result}
