# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Verify one published P12 measurement from its anonymized observations."""

from collections import Counter
import json
from math import isfinite

from binding_p12_debt import COUNTS, DEBT_KINDS, FLAGS
from binding_p12_timing import MAX_ATTEMPTS, PHASES, RECORD_CLOCKS, SHA256, THRESHOLDS_MS
from binding_probe_stats import DB_FIELDS, MS, NS, OWNER_FIELDS, ROW_FIELDS, _is_clock, measure_step

DRIVER_PHASES = (
    *("check_" + key for key in PHASES),
    "check_rollback_send_ns", "check_rollback_ack_ns", *RECORD_CLOCKS,
    *("effect_" + key for key in PHASES),
    "effect_recorded_ns", "effect_commit_send_ns", "effect_commit_ack_ns",
)
MEASURE_FIELDS = (
    "status", "pass", "stop", "rate", "replicas", "window_s", "window_ns", "monitor_ok",
    "stages", "routes", "latencies", "first_request_from_send_ms", "from_binding_visibility",
    "debt", "activity", "outcomes", "p12",
)
SUCCESS_BOUNDS = {*DB_FIELDS, "admit", "access", "receipt", "project_visibility",
                  "access_and_ledger", "binding_get"}


def _equal(actual, expected):
    # JSON numbers and booleans must not compare equal to each other.
    return json.dumps(actual, sort_keys=True, allow_nan=False) == json.dumps(
        expected, sort_keys=True, allow_nan=False,
    )


def _count(value):
    return type(value) is int and value >= 0


def _duration(value):
    return type(value) in (int, float) and isfinite(value) and value >= 0


def _bound(value):
    return (type(value) is list and len(value) == 2
            and all(_is_clock(point) for point in value) and value[0] <= value[1])


def _matches_plan(plan, phase, repetition, size, seconds, rate, offset):
    if not plan.windows or plan.replicas not in (1, 3, 5):
        return False
    if phase in ("first", "replacement"):
        return (repetition, size, seconds, rate, offset) == (0, 1, 1, 1, int(phase == "replacement"))
    next_offset = 2
    for repeat, duration, count in plan.windows:
        if (phase == "window"
                and (repetition, size, seconds, rate, offset) == (repeat, count, duration, plan.rate, next_offset)):
            return True
        next_offset += count
    return False


def _resource_pods(step, replicas):
    resources = step["resource_pods"]
    return (type(resources) is list and len(resources) == replicas
            and all(type(uid) is str and SHA256.fullmatch(uid) for uid in resources)
            and len(set(resources)) == replicas)


def _debt(report, size, *, initial=False):
    if (report["complete"] is not True or report["reason"] is not None
            or not _equal(report["unaccounted_operations"], 0)
            or not _count(report["samples"]) or report["samples"] < 1
            or not _duration(report["elapsed_ms"]) or (initial and report["samples"] != 1)
            or type(report["rows"]) is not list or len(report["rows"]) != size):
        return False
    empty = {key: {"depth": 0, "oldest_ms": 0} for key in DEBT_KINDS}
    max_debt = report["max_observed_debt"]
    return (_equal(report["debt"], empty) and max_debt.keys() == empty.keys()
            and all(counts.keys() == {"depth", "oldest_ms"} and all(_count(n) for n in counts.values())
                    and (counts["depth"] > 0 or counts["oldest_ms"] == 0)
                    for counts in max_debt.values())
            and (not initial or _equal(max_debt, empty)))


def _census(row, ordinal, outcome):
    if (row.keys() != COUNTS | FLAGS | {"ordinal", "operation_outcome", "outcome"}
            or not _equal(row["ordinal"], ordinal) or row["outcome"] != outcome
            or any(not _count(row[key]) for key in COUNTS)
            or any(type(row[key]) is not bool for key in FLAGS)):
        return False
    if outcome != "completed":
        refused = outcome == "refused_without_effect"
        return (not any(row[key] for key in FLAGS | (COUNTS - {"operations"}))
                and row["operations"] == int(refused)
                and row["operation_outcome"] == ("refused" if refused else None))
    ones = {"bindings", "operations", "reconcile_rows", "reconcile_ack", "audit_rows", "audit_ack"}
    zeros = {"generation_failures", "pending_generations", "binding_claims",
             "pending_binding_events", "expiry_attempts"}
    return (all(row[key] for key in FLAGS) and row["operation_outcome"] == "applied"
            and all(row[key] == 1 for key in ones) and not any(row[key] for key in zeros))


def _driver(slot, row):
    offsets = slot["offsets_ns_from_post"]
    if offsets.keys() != set(DRIVER_PHASES):
        return False
    timings = [offsets[key] for key in DRIVER_PHASES]
    counts = slot["attempt_counts"]
    if (not all(_is_clock(t) and _is_clock(row["start"] + t) for t in timings)
            or any(left > right for left, right in zip(timings, timings[1:]))
            or counts.keys() != {"admission", "effect"}
            or any(not _count(value) or not value for value in counts.values())
            or sum(counts.values()) > MAX_ATTEMPTS):
        return False
    send, ack = timings[-2:]
    if (offsets["admission_end_ns"] + row["start"] > row["admit"]
            or any(send + row["start"] > row[key] for key in ("receipt", "access", "binding_get") if key in row)):
        return False
    thresholds = {
        str(ms): {"send_within": send <= ms * MS, "ack_within": ack <= ms * MS,
                  "outcome": "within" if ack <= ms * MS else "over" if send > ms * MS else "straddles"}
        for ms in THRESHOLDS_MS
    }
    return (_equal(slot["commit_bounds_ns_from_post"], [send, ack])
            and _equal(slot["commit_thresholds_ms"], thresholds))


def _confirmed_post(row):
    post, admit, receipt = (row.get(key) for key in ("start", "admit", "receipt"))
    return (row.get("settled") is True and row.get("rejected", False) is False
            and not ({"post", "receipt"} & row["errors"].keys())
            and all(_is_clock(point) for point in (post, admit, receipt)) and post <= admit <= receipt)


def _commit_proof(slot, row, bounds, joined):
    """Validate the driver and primary evidence for one confirmed POST."""
    if (not _confirmed_post(row)
            or not _bound(bounds.get("binding")) or not _equal(bounds["binding"], bounds.get("subject"))
            or not _driver(slot, row)):
        return False
    base_keys = {"ordinal", "outcome", "offsets_ns_from_post", "attempt_counts",
                 "commit_bounds_ns_from_post", "commit_thresholds_ms"}
    join_keys = {"intersection", "primary_bounds_ns_from_post", "joined_bounds_ns_from_post"}
    if slot.keys() != (base_keys | join_keys if joined else base_keys):
        return False
    primary = slot["primary_bounds_ns_from_post"] if joined else bounds["binding"]
    if not _bound(primary) or not _is_clock(row["start"] + primary[1]):
        return False
    send, ack = slot["commit_bounds_ns_from_post"]
    intersection = [max(primary[0], send), min(primary[1], ack)]
    if not _bound(intersection):
        return False
    if any(bounds[key][1] < intersection[0] for key in ("ledger", "object", "binding_get", "project_visibility")
           if key in bounds):
        return False
    return (not joined or (slot["intersection"] == "consistent"
            and _equal(slot["joined_bounds_ns_from_post"], intersection) and bounds["binding"] == intersection))


def _success(slot, row, bounds, joined):
    return (not row["errors"] and bounds.keys() == SUCCESS_BOUNDS
            and {"access", "binding_get"} <= row.keys()
            and _count(row["gets"]) and _count(row["binding_gets"])
            and row["gets"] > 0 and row["binding_gets"] > 0
            and (row["gets"] > 1) == ("last_denied" in row)
            and (row["binding_gets"] > 1) == ("binding_get_last_denied" in row)
            and _commit_proof(slot, row, bounds, joined))


def _refusal(slot, row, bounds, outcome):
    if (slot.keys() != {"ordinal", "outcome"} or {"receipt", "access", "binding_get"} & row.keys()
            or bool(row["gets"]) != ("last_denied" in row)
            or bool(row["binding_gets"]) != ("binding_get_last_denied" in row)):
        return False
    if outcome == "no_admission":
        return (slot["outcome"] == "rejected" and row.get("rejected") is True
                and not bounds and "admit" not in row and not row["binding_gets"]
                and row["errors"] in ({"post": "http_conflict"}, {"post": "http_client"}))
    return (outcome == "refused_without_effect" and slot["outcome"] == "unconfirmed"
            and row.get("settled") is True and row.get("rejected", False) is False
            and bounds.keys() == {"admit"}
            and row["errors"] in ({"receipt": "operation_rejected"}, {"receipt": "operation_failed"},
                                  {"receipt": "operation_conflict"}))


def _backend(backend, slots, size, joined):
    if (backend["authority_stable"] is not True or backend["clock_verified"] is not True
            or backend["complete"] is not joined):
        return False
    outcomes = Counter(slot["outcome"] for slot in slots)
    verified, synchronous, terminal = (outcomes[key] for key in ("verified", "rejected", "unconfirmed"))
    unlinked = backend["counts"]["record_issues"].get("unlinked_record", 0)
    if not _count(unlinked):
        return False

    # Each refusal can emit a timing record without a confirmed binding ID.
    # Only the verified slots contribute to commit timings. With full capture,
    # every admitted operation (including terminal refusals) supplied a record.
    # With an operation coverage gap, at least one terminal refusal must
    # account for it, unless there were no admitted operations at all.
    reason = backend["capture_reason"]
    admitted = verified + terminal
    if reason == "complete":
        capture_ok = admitted > 0 and terminal <= unlinked <= terminal + synchronous
    elif reason == "operation_coverage":
        capture_ok = (terminal > 0 and unlinked < terminal + synchronous) if admitted else unlinked <= synchronous
    else:
        return False
    if not capture_ok or backend["capture_complete"] is not (reason == "complete"):
        return False
    return _backend_counts(backend["counts"], slots, size, outcomes, verified, unlinked)


def _backend_counts(counts, slots, size, outcomes, linked, unlinked):
    return _equal(counts, {
        "offered": size, "records": linked + unlinked, "slot_outcomes": outcomes,
        "record_issues": {"unlinked_record": unlinked} if unlinked else {}, "input_issues": {},
        "commit_thresholds_ms": {
            str(ms): Counter(slot["commit_thresholds_ms"][str(ms)]["outcome"] for slot in slots
                             if slot["outcome"] == "verified")
            for ms in THRESHOLDS_MS
        },
    })


def _widths(actual, replay, joined):
    # Published event bounds clip some raw primary reads at POST/COMMIT.
    # Their width is a lower bound on the original observer interval.
    if actual.keys() != replay.keys():
        return False
    for key, width in replay.items():
        observed = actual[key]
        if observed.keys() != width.keys() or not _equal(observed["count"], width["count"]):
            return False
        if not width["count"] or (joined and key in ("binding", "subject")):
            if not _equal(observed, width):
                return False
            continue
        values = observed["percentiles"]
        minimum = width["percentiles"]
        if values.keys() != minimum.keys() or any(not _duration(values[k]) or values[k] < n
                                                  for k, n in minimum.items()):
            return False
        if not values["p50"] <= values["p95"] <= values["p99"] <= values["max"]:
            return False
    return True


def _verify(step, plan, phase, repetition, size, seconds, rate, offset, *, incomplete_rights):
    if (not all(_count(value) for value in (repetition, size, seconds, offset))
            or type(rate) not in (int, float)
            or not _matches_plan(plan, phase, repetition, size, seconds, rate, offset)):
        return False
    expected = {"phase": phase, "repeat": repetition, "size": size, "seconds": seconds, "offset": offset}
    if (not _equal({key: step[key] for key in expected}, expected)
            or type(step["rate"]) not in (int, float) or step["rate"] != rate
            or not _resource_pods(step, plan.replicas) or step["monitor_ok"] is not True
            or step["receipt_ids_match"] is not True or not _count(step["monitor_samples"])
            or not step["monitor_samples"] or not _duration(step["max_query_ms"])):
        return False
    p12, backend = step["p12"], step["backend"]
    start = p12["schedule"]["window_start_ns"]
    end = p12["schedule"]["window_end_ns"]
    resources, initial, final = step["resources"], step["debt_start"], step["debt_end"]
    window = resources["window"]
    drain = window["drain_observed_ns"]
    if (not _is_clock(start) or not _is_clock(end) or end != start + seconds * NS
            or resources["status"] != "observed" or resources["topology"] != "stable"
            or not _equal(window, {"sending_start_ns": start, "sending_end_ns": end, "drain_observed_ns": drain})
            or not _is_clock(drain) or end > drain
            or not _debt(initial, size, initial=True) or not _debt(final, size)):
        return False
    requests, slots = p12["requests"], backend["slots"]
    if any(type(items) is not list or len(items) != size for items in (requests, slots)):
        return False
    joined = p12["commit_evidence"] == "primary_intersect_driver"
    if not joined and p12["commit_evidence"] != "primary_visibility_interval":
        return False
    if incomplete_rights and (not joined or step["status"] != "indeterminate"):
        return False
    completed_proof = _commit_proof if incomplete_rights else _success
    rows, states = [], []
    for ordinal, (request, slot, before, after) in enumerate(zip(requests, slots, initial["rows"], final["rows"])):
        if (not _equal(request["ordinal"], ordinal) or not _equal(slot["ordinal"], ordinal)
                or request["submission"] != "on_time" or not _is_clock(request["start"])
                or not _census(before, ordinal, "empty") or not _census(after, ordinal, after["outcome"])):
            return False
        row = {key: request[key] for key in request.keys() & (ROW_FIELDS | OWNER_FIELDS)}
        bounds = request["latency_bounds_ns_from_post"]
        post = row["start"]
        if any(not _bound(value) or value[1] + post > drain for value in bounds.values()):
            return False
        if after["outcome"] == "completed":
            if (slot["outcome"] != "verified" or not completed_proof(slot, row, bounds, joined)
                    or any(field in row and phase in row["errors"]
                           for field, phase in (("access", "read"), ("binding_get", "binding_get")))
                    or post + slot["offsets_ns_from_post"]["effect_commit_ack_ns"] > drain):
                return False
            state = {key: [point + post for point in bounds[key]] for key in DB_FIELDS if key in bounds}
            state["same_subject"] = True
        else:
            if joined or not _refusal(slot, row, bounds, after["outcome"]):
                return False
            state = {}
        rows.append(row)
        states.append(state)
    if joined != all(state for state in states) or not _backend(backend, slots, size, joined):
        return False
    # Re-run the same calculations on the published per-POST observations.
    # The interval clipping is idempotent and preserves criterion decisions.
    replay = measure_step(rate=step["rate"], window_start_ns=start, rows=rows, states=states,
                          replicas=plan.replicas, offered=size, strict_p12=True, window_ns=seconds * NS)
    if replay["status"] not in ("passed", "failed", "indeterminate"):
        return False
    if not joined and any(value["status"] != "failed" for value in replay["p12"]["criteria"].values()):
        return False
    replay["p12"]["commit_evidence"] = p12["commit_evidence"]
    return (_equal({key: step[key] for key in MEASURE_FIELDS}, {key: replay[key] for key in MEASURE_FIELDS})
            and _widths(step["observation_width_ms"], replay["observation_width_ms"], joined))


def verify_window(step, *, plan, expected_phase, repetition, size, seconds, rate, offset, incomplete_rights=False):
    """Return whether a measurement supports its published criterion outcomes.

    Complete observations can show a violation or an interval across a
    threshold. The caller retains every report and handles plan-wide coverage.
    Private join keys and authority evidence are checked by the producer.
    The incomplete_rights option verifies an indeterminate joined window
    for the catalogue while the caller excludes it from rate calculations.
    """
    try:
        return _verify(step, plan, expected_phase, repetition, size, seconds, rate, offset,
                       incomplete_rights=incomplete_rights)
    except (AttributeError, IndexError, KeyError, OverflowError, TypeError, ValueError):
        return False
