# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Offline analysis of one finite AA-11 access binding load step."""

from collections import Counter
from fractions import Fraction


NS = 1_000_000_000
MS = 1_000_000
MAX_CLOCK_NS = (1 << 63) - 1
CLOCK_FIELDS = ("due", "start", "admit", "access", "receipt", "last_denied")
DB_FIELDS = ("binding", "subject", "ledger", "object")
ROW_FIELDS = frozenset((*CLOCK_FIELDS, "route", "gets", "polls", "settled", "rejected", "errors"))
STATE_FIELDS = frozenset((*DB_FIELDS, "same_subject"))
ERROR_PHASES = frozenset(("post", "read", "receipt"))
ERROR_CATEGORIES = {
    "timeout": "connection",
    "transport": "connection",
    "tls": "connection",
    "invalid_response": "protocol",
    "identity_mismatch": "protocol",
    "http_conflict": "business",
    "http_client": "client",
    "http_server": "server",
    "http_unexpected": "protocol",
    "operation_conflict": "business",
    "operation_rejected": "business",
    "operation_failed": "server",
    "internal": "client",
}
TARGETS_MS = {
    "admit": (50, 80),
    "binding": (50, 80),
    "subject": (100, 200),
    "ledger": (100, 200),
    "access": (100, 200),
    "project_visibility": (100, 200),
    "object": (100, 200),
}
GATES = ("binding", "subject", "ledger", "access")
STAGES = {
    "scheduled": "due",
    "submitted": "start",
    "admitted": "admit",
    "committed": "binding",
    "subjects": "subject",
    "materialized": "ledger",
    "usable": "access",
    "binding_object": "object",
    "confirmed": "receipt",
}
DEBT_STAGES = {
    "submission": ("scheduled", "submitted"),
    "admission": ("submitted", "admitted"),
    "commit": ("submitted", "committed"),
    "materialization": ("submitted", "materialized"),
    "usable": ("submitted", "usable"),
    "confirmation": ("submitted", "confirmed"),
}


def _is_clock(value):
    return type(value) is int and 0 <= value <= MAX_CLOCK_NS


def _is_count(value):
    return type(value) is int and value >= 0


def _valid_row(row, replicas, window_start, window_end):
    if not isinstance(row, dict) or set(row) - ROW_FIELDS:
        return False
    if not {"due", "route", "gets", "polls", "errors"} <= row.keys():
        return False
    if any(not _is_clock(row[key]) for key in CLOCK_FIELDS if key in row):
        return False
    if not window_start <= row["due"] < window_end:
        return False
    if not _is_count(row["route"]) or row["route"] >= replicas:
        return False
    if not _is_count(row["gets"]) or not _is_count(row["polls"]):
        return False
    if any(type(row[key]) is not bool for key in ("settled", "rejected") if key in row):
        return False
    errors = row["errors"]
    if not isinstance(errors, dict) or set(errors) - ERROR_PHASES:
        return False
    if any(type(code) is not str or code not in ERROR_CATEGORIES for code in errors.values()):
        return False
    if "start" not in row:
        return (
            not any(key in row for key in CLOCK_FIELDS[2:])
            and not (row["gets"] or row["polls"] or row.get("settled") or row.get("rejected"))
        )
    start = row["start"]
    if start < row["due"] or any(row[key] < start for key in CLOCK_FIELDS[2:] if key in row):
        return False
    if ("access" in row or "last_denied" in row) and not row["gets"]:
        return False
    if row.get("last_denied", start) > row.get("access", MAX_CLOCK_NS):
        return False
    if row.get("rejected") and ("admit" in row or row.get("settled")):
        return False
    if row["polls"] and "admit" not in row:
        return False
    if row.get("settled") and ("admit" not in row or ("receipt" not in row and "receipt" not in errors)):
        return False
    if row.get("settled") and not row["polls"] and row.get("receipt", row["admit"]) != row["admit"]:
        return False
    if "receipt" in row and (not row.get("settled") or row["receipt"] < row["admit"]):
        return False
    return True


def _db_intervals(row, state):
    if not isinstance(state, dict) or set(state) - STATE_FIELDS:
        return None
    if "same_subject" in state and type(state["same_subject"]) is not bool:
        return None

    intervals = {}
    for key in DB_FIELDS:
        if key not in state:
            continue
        bounds = state[key]
        if (
            "start" not in row
            or not isinstance(bounds, (tuple, list))
            or len(bounds) != 2
            or not all(_is_clock(value) for value in bounds)
            or bounds[0] > bounds[1]
            or bounds[1] < row["start"]
        ):
            return None
        intervals[key] = tuple(bounds)

    if "same_subject" in state and not {"binding", "subject"} <= intervals.keys():
        return None
    binding = intervals.get("binding")
    if binding is not None:
        if any(hi < binding[0] for lo, hi in intervals.values()):
            return None
        if "access" in row and row["access"] < binding[0]:
            return None
    return intervals


def _event_intervals(row, db, same_subject):
    events = {key: (row[key], row[key]) for key in CLOCK_FIELDS[:-1] if key in row}
    if "start" not in row:
        return events
    start = row["start"]
    events.update((key, (max(start, lo), hi)) for key, (lo, hi) in db.items())
    if same_subject:
        binding, subject = events["binding"], events["subject"]
        shared = (max(binding[0], subject[0]), min(binding[1], subject[1]))
        if shared[0] > shared[1]:
            return None
        events["binding"] = events["subject"] = shared
    if "binding" in events:
        commit_lo, _ = events["binding"]
        for key in ("ledger", "object"):
            if key in events:
                lo, hi = events[key]
                if hi < commit_lo:
                    return None
                events[key] = (max(lo, commit_lo), hi)
        if any(events[key][0] < commit_lo for key in ("access", "receipt") if key in events):
            return None
    if "access" in row:
        lower = max(row.get("last_denied", start), events.get("binding", (start, start))[0])
        events["project_visibility"] = (lower, row["access"])
    return events


def _percentiles_ms(values):
    ordered = sorted(values)
    if not ordered:
        return None
    count = len(ordered)
    return {
        name: ordered[(q * count + 99) // 100 - 1] / MS
        for name, q in (("p50", 50), ("p95", 95), ("p99", 99), ("max", 100))
    }


def _latency(bounds, offered, targets=()):
    metrics = {
        "count": len(bounds),
        "missing": offered - len(bounds),
        "lower_ms": _percentiles_ms(lo for lo, _ in bounds),
        "upper_ms": _percentiles_ms(hi for _, hi in bounds),
    }
    if targets:
        metrics["thresholds_ms"] = {}
        for target in targets:
            cutoff = target * MS
            within = sum(hi <= cutoff for _, hi in bounds)
            over = sum(lo > cutoff for lo, _ in bounds)
            metrics["thresholds_ms"][str(target)] = {
                "within": within,
                "over": over,
                "straddles": len(bounds) - within - over,
            }
    return metrics


def _since_send(events, key):
    return [
        (ev[key][0] - ev["start"][0], ev[key][1] - ev["start"][0])
        for ev in events if key in ev
    ]


def _since_commit(events, key, same_subject):
    bounds = []
    for ev, same in zip(events, same_subject):
        if "binding" in ev and key in ev:
            if key == "subject" and same:
                bounds.append((0, 0))
                continue
            commit_lo, commit_hi = ev["binding"]
            lo, hi = ev[key]
            bounds.append((max(0, lo - commit_hi), hi - commit_lo))
    return bounds


def _before(bounds, cutoff):
    return [sum(hi < cutoff for _, hi in bounds), sum(lo < cutoff for lo, _ in bounds)]


def _stage(bounds, window_end, duration_ns):
    totals = _before(bounds, window_end)
    return {
        "observed": len(bounds),
        "in_window": totals,
        "per_s": [count * NS / duration_ns for count in totals],
    }


def _drain(bounds, offered, window_end):
    if len(bounds) != offered:
        return None
    return [max(0, max(values) - window_end) / MS for values in zip(*bounds)]


def _peak_debt(begins, ends, window_end):
    # Count completions and new submissions at the same timestamp together.
    peaks = []
    for bound in (0, 1):
        changes = Counter(begin for begin, _ in begins if begin < window_end)
        changes.subtract(end[bound] for end in ends if end[bound] < window_end)
        current = peak = 0
        for timestamp in sorted(changes):
            current += changes[timestamp]
            peak = max(peak, current)
        peaks.append(peak)
    return peaks


def _debt(stage_events, offered, start, end):
    duration = end - start
    timeline = []
    for cutoff in sorted({start + (i * duration + 9) // 10 for i in range(1, 11)}):
        stages = {key: _before(bounds, cutoff) for key, bounds in stage_events.items()}
        timeline.append({
            "at_ms": (cutoff - start) / MS,
            "completed": stages,
            "pending": {
                key: [max(0, stages[begin][0] - stages[finish][1]),
                      max(0, stages[begin][1] - stages[finish][0])]
                for key, (begin, finish) in DEBT_STAGES.items()
            },
        })
    return {
        "timeline": timeline,
        "peak_in_window": {
            key: _peak_debt(stage_events[begin], stage_events[finish], end)
            for key, (begin, finish) in DEBT_STAGES.items()
        },
        "drain_after_window_ms": {
            key: _drain(stage_events[finish], offered, end)
            for key, (_, finish) in DEBT_STAGES.items()
        },
    }


def _invalid(reason):
    return {"status": "invalid", "pass": False, "stop": True, "reason": reason}


def measure_step(*, rate, window_start_ns, rows, states, replicas, offered, monitor_ok=True):
    """Measure a stage on one monotonic clock and return aggregate JSON data.

    The window is half-open, with duration offered / rate rounded to nanoseconds.
    A duration pair gives the conservative lower and upper bounds. Database
    timestamps enclose visibility across transactions. The first successful
    Project.Get response and its optional preceding denial bracket availability.
    Debt follows pending evidence from due time or submission to each success
    checkpoint. Drain requires all scheduled requests to reach that checkpoint.
    Missing samples have no latency and remain visible in the denominators and
    decision.

    Rows and states correspond by index. A route is the zero-based POST replica
    index. Project reads use the next replica. The caller supplies final
    monitor health and is responsible for enforcing the stop decision.
    """
    if (
        type(rate) not in (int, float) or not 0 < rate <= NS
        or not _is_clock(window_start_ns)
        or not _is_count(offered) or offered == 0
        or not _is_count(replicas) or not 1 <= replicas <= 5
        or type(monitor_ok) is not bool
        or not isinstance(rows, (list, tuple)) or not isinstance(states, (list, tuple))
        or len(rows) != len(states) or len(rows) > offered
    ):
        return _invalid("step_shape")
    duration_ns = round(offered * NS / Fraction(str(rate)))
    window_end = window_start_ns + duration_ns
    if not _is_clock(window_end) or duration_ns == 0:
        return _invalid("window")

    events = []
    same_subject = []
    widths = {key: [] for key in DB_FIELDS}
    previous_due = window_start_ns - 1
    for ordinal, (row, state) in enumerate(zip(rows, states)):
        if not _valid_row(row, replicas, window_start_ns, window_end) or row["due"] <= previous_due:
            return _invalid("row")
        if len(rows) == offered and row["due"] != window_start_ns + round(ordinal * NS / rate):
            return _invalid("schedule")
        previous_due = row["due"]
        db = _db_intervals(row, state)
        if db is None:
            return _invalid("database_interval")
        paired = state.get("same_subject") is True
        event = _event_intervals(row, db, paired)
        if event is None:
            return _invalid("event_order")
        events.append(event)
        same_subject.append(paired)
        for key, (lo, hi) in db.items():
            widths[key].append(hi - lo)

    stage_events = {stage: [ev[key] for ev in events if key in ev] for stage, key in STAGES.items()}
    stages = {key: _stage(bounds, window_end, duration_ns) for key, bounds in stage_events.items()}
    offered_per_s = offered * NS / duration_ns
    stages["offered"] = {
        "observed": offered,
        "in_window": [offered, offered],
        "per_s": [offered_per_s, offered_per_s],
    }
    routes = []
    for route in range(replicas):
        per_route = [ev for row, ev in zip(rows, events) if row["route"] == route]
        routes.append({
            "post": route,
            "project_get": (route + 1) % replicas,
            "stages": {
                stage: _stage([ev[key] for ev in per_route if key in ev], window_end, duration_ns)
                for stage, key in STAGES.items()
            },
        })

    latency_fields = ("admit", "binding", "subject", "ledger", "access", "project_visibility",
                      "object", "receipt")
    latencies = {
        key: _latency(_since_send(events, key), offered, TARGETS_MS.get(key, ()))
        for key in latency_fields
    }
    latencies["schedule_lag"] = _latency(
        [(ev["start"][0] - ev["due"][0], ev["start"][0] - ev["due"][0])
         for ev in events if "start" in ev],
        offered,
    )
    post_commit = {
        key: _latency(_since_commit(events, key, same_subject), offered)
        for key in ("subject", "ledger", "access", "project_visibility", "object", "receipt")
    }

    by_phase = {phase: Counter() for phase in sorted(ERROR_PHASES)}
    failed_rows = 0
    unsettled = 0
    without_effect_proof = 0
    without_receipt = 0
    rejected_with_effects = 0
    for row, ev in zip(rows, events):
        failed_rows += bool(row["errors"]) or row.get("rejected", False)
        for phase, code in row["errors"].items():
            by_phase[phase][code] += 1
        unsettled += "start" in row and not (row.get("settled") or row.get("rejected"))
        without_effect_proof += "receipt" in ev and (
            not all(key in ev for key in DB_FIELDS) or ("access" not in ev and not row["errors"])
        )
        has_effect = any(key in ev for key in (*DB_FIELDS, "access"))
        without_receipt += has_effect and "receipt" not in ev
        rejected_with_effects += has_effect and row.get("rejected", False)

    gates = {key: latencies[key]["thresholds_ms"][str(TARGETS_MS[key][-1])] for key in GATES}
    straddles = any(gate["straddles"] for gate in gates.values())
    exceeded = any(gate["over"] for gate in gates.values())
    mismatched_subject = sum(state.get("same_subject") is False for state in states)
    unproved_subject = sum("receipt" in ev and not paired for ev, paired in zip(events, same_subject))
    incomplete = any(stages[key]["observed"] != offered for key in STAGES)
    missing_submission = stages["submitted"]["in_window"][0] != offered
    if not monitor_ok or rejected_with_effects:
        status = "invalid"
    elif failed_rows or exceeded or missing_submission or mismatched_subject:
        status = "failed"
    elif incomplete or straddles or unproved_subject:
        status = "indeterminate"
    else:
        status = "passed"

    stop = (
        status in ("invalid", "indeterminate") or straddles or missing_submission
        or bool(unsettled or without_effect_proof or without_receipt or unproved_subject)
    )
    first = {}
    if events and events[0]["due"][0] == window_start_ns and "start" in events[0]:
        start = events[0]["start"][0]
        first = {
            key: [(value - start) / MS for value in events[0][key]]
            for key in latency_fields if key in events[0]
        }

    return {
        "status": status,
        "pass": status == "passed",
        "stop": stop,
        "rate": rate,
        "replicas": replicas,
        "window_s": duration_ns / NS,
        "window_ns": duration_ns,
        "monitor_ok": monitor_ok,
        "stages": stages,
        "routes": routes,
        "latencies": latencies,
        "first_request_from_send_ms": first,
        "from_binding_visibility": post_commit,
        "observation_width_ms": {
            key: {"count": len(samples), "percentiles": _percentiles_ms(samples)}
            for key, samples in widths.items()
        },
        "debt": _debt(stage_events, offered, window_start_ns, window_end),
        "activity": {"project_gets": sum(row["gets"] for row in rows),
                     "operation_polls": sum(row["polls"] for row in rows)},
        "outcomes": {
            "observed_rows": len(rows),
            "missing_rows": offered - len(rows),
            "unsent": offered - stages["submitted"]["observed"],
            "sent_after_window": stages["submitted"]["observed"] - stages["submitted"]["in_window"][0],
            "settled": sum(row.get("settled", False) for row in rows),
            "rejected": sum(row.get("rejected", False) for row in rows),
            "failed_rows": failed_rows,
            "unsettled": unsettled,
            "confirmed_without_effect_proof": without_effect_proof,
            "observed_effect_without_receipt": without_receipt,
            "rejected_with_effects": rejected_with_effects,
            "same_subject": sum(same_subject),
            "mismatched_subject": mismatched_subject,
            "unproved_subject": unproved_subject,
            "errors_by_phase": by_phase,
            "errors_by_category": dict(Counter(
                ERROR_CATEGORIES[code] for row in rows for code in row["errors"].values()
            )),
        },
    }
