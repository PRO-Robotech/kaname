# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Offline analysis of one finite AA-11 access binding load step."""

from collections import Counter
from fractions import Fraction


NS = 1_000_000_000
MS = 1_000_000
MAX_CLOCK_NS = (1 << 63) - 1
CLOCK_FIELDS = ("due", "start", "admit", "access", "receipt", "last_denied")
OWNER_CLOCKS = ("binding_get", "binding_get_last_denied")
OWNER_FIELDS = frozenset((*OWNER_CLOCKS, "binding_gets"))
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
    "generator_capacity": "generator",
    "generator_window": "generator",
}
TARGETS_MS = {
    "admit": (50, 80),
    "binding": (50, 80),
    "subject": (100, 200),
    "ledger": (100, 200),
    "access": (100, 200),
    "project_visibility": (100, 200),
    "object": (100, 200),
    "access_and_ledger": (100, 200),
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


def open_schedule(rate, offered, window_ns=None):
    """Return duration, ordinal offsets and maximum admissible lag in nanoseconds."""
    if type(rate) not in (int, float) or not 0 < rate <= NS or not _is_count(offered) or not offered:
        raise ValueError("Invalid open schedule rate or sample size")
    period = NS / Fraction(str(rate))
    next_due = round(offered * period)
    duration = next_due if window_ns is None else window_ns
    if not _is_clock(duration) or not round((offered - 1) * period) < duration <= next_due:
        raise ValueError("The window does not contain exactly the offered schedule")
    offsets = tuple(round(ordinal * period) for ordinal in range(offered))
    return duration, offsets, min(10 * MS, period // 4)


def _valid_row(row, replicas, window_start, window_end, *, allow_early=False):
    if not isinstance(row, dict) or set(row) - ROW_FIELDS - (OWNER_FIELDS if allow_early else set()):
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
    if not isinstance(errors, dict) or set(errors) - ERROR_PHASES - ({"binding_get"} if allow_early else set()):
        return False
    if any(type(code) is not str or code not in ERROR_CATEGORIES for code in errors.values()):
        return False
    if OWNER_FIELDS.intersection(row) or "binding_get" in errors:
        if not _is_count(row.get("binding_gets")):
            return False
        if row["binding_gets"] and ("admit" not in row or "start" not in row):
            return False
        if any(not row["binding_gets"] or not _is_clock(row[key]) or row[key] < row["admit"]
               for key in OWNER_CLOCKS if key in row):
            return False
        if ("binding_get_last_denied" in row and "binding_get" in row and
                (row["binding_gets"] < 2 or row["binding_get_last_denied"] > row["binding_get"])):
            return False
    if "start" not in row:
        return (
            not any(key in row for key in CLOCK_FIELDS[2:])
            and not (row["gets"] or row["polls"] or row.get("settled") or row.get("rejected"))
        )
    start = row["start"]
    if ((not allow_early and start < row["due"])
            or any(row[key] < start for key in CLOCK_FIELDS[2:] if key in row)):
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
    if "binding_get" in row:
        lower = max(row.get("binding_get_last_denied", row["admit"]), events.get("binding", (start, start))[0])
        if lower > row["binding_get"]:
            return None
        events["binding_get"] = (lower, row["binding_get"])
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


def _stage(bounds, window_end, duration_ns, *, window_start=None):
    if window_start is None:
        totals = _before(bounds, window_end)
    else:
        totals = [
            sum(window_start <= lo and hi < window_end for lo, hi in bounds),
            sum(hi >= window_start and lo < window_end for lo, hi in bounds),
        ]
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
    transitions = DEBT_STAGES
    if "access_and_materialization" in stage_events:
        transitions = transitions | {"access_and_materialization": ("submitted", "access_and_materialization")}
    timeline = []
    for cutoff in sorted({start + (i * duration + 9) // 10 for i in range(1, 11)}):
        stages = {key: _before(bounds, cutoff) for key, bounds in stage_events.items()}
        timeline.append({
            "at_ms": (cutoff - start) / MS,
            "completed": stages,
            "pending": {
                key: [max(0, stages[begin][0] - stages[finish][1]),
                      max(0, stages[begin][1] - stages[finish][0])]
                for key, (begin, finish) in transitions.items()
            },
        })
    return {
        "timeline": timeline,
        "peak_in_window": {
            key: _peak_debt(stage_events[begin], stage_events[finish], end)
            for key, (begin, finish) in transitions.items()
        },
        "drain_after_window_ms": {
            key: _drain(stage_events[finish], offered, end)
            for key, (_, finish) in transitions.items()
        },
    }


def _invalid(reason):
    return {"status": "invalid", "pass": False, "stop": True, "reason": reason}


P12_METRICS = {
    "commit": "binding",
    "project_get": "project_visibility",
    "own_v_get": "ledger",
    "materialization": "access_and_ledger",
}


def _evidence(bounds, cutoff):
    if bounds is None:
        return "missing"
    lower, upper = bounds
    if upper <= cutoff:
        return "within"
    if lower > cutoff:
        return "over"
    return "straddles"


def _joint_evidence(bounds, commit_ms, rights_ms):
    outcomes = (
        _evidence(bounds.get("binding"), commit_ms * MS),
        _evidence(bounds.get("project_visibility"), rights_ms * MS),
        _evidence(bounds.get("ledger"), rights_ms * MS),
    )
    return next((kind for kind in ("over", "missing", "straddles") if kind in outcomes), "within")


def _p12_measurement(planned, aligned, start_ns, end_ns, max_lag_ns, replicas, monitor_ok, result):
    """Keep generator failures separate from observed violations of product budgets."""
    requests = []
    submission_counts = Counter()
    joint_counts = {"50/100": Counter(), "80/200": Counter()}
    for ordinal, due in enumerate(planned):
        row, event = aligned.get(due, ({}, {}))
        start = row.get("start")
        if not row:
            submission = "missing_row"
        elif start is None:
            submission = "unsent"
        elif start < due:
            submission = "early"
        elif start >= end_ns:
            submission = "after_window"
        elif start - due > max_lag_ns:
            submission = "late"
        else:
            submission = "on_time"
        submission_counts[submission] += 1

        bounds = {
            key: [lo - start, hi - start]
            for key, (lo, hi) in event.items() if key not in ("due", "start") and start is not None
        }
        joint = _joint_evidence(bounds, 80, 200)
        joint_counts["50/100"][_joint_evidence(bounds, 50, 100)] += 1
        joint_counts["80/200"][joint] += 1
        requests.append({
            **row, "ordinal": ordinal, "due": due, "route": ordinal % replicas,
            "submission": submission, "latency_bounds_ns_from_post": bounds, "joint": joint,
        })

    offered = len(planned)
    schedule_complete = submission_counts["on_time"] == offered
    outcomes = result["outcomes"]
    if not monitor_ok or outcomes["rejected_with_effects"]:
        common_status = "invalid"
    elif (not schedule_complete or outcomes["unsettled"]
          or any(category in outcomes["errors_by_category"]
                 for category in ("connection", "generator", "protocol", "client"))
          or outcomes["observed_effect_without_receipt"]
          or outcomes["confirmed_without_effect_proof"] or outcomes["unproved_subject"]):
        common_status = "indeterminate"
    elif outcomes["failed_rows"] or outcomes["mismatched_subject"]:
        common_status = "failed"
    else:
        common_status = None

    def criterion(counts):
        if common_status is not None:
            return common_status
        if counts["over"]:
            return "failed"
        return "passed" if counts["within"] == offered else "indeterminate"

    thresholds = result["latencies"]
    criteria = {}
    for name, key in P12_METRICS.items():
        metric = thresholds[key]
        counts = {target: {**values, "missing": metric["missing"]}
                  for target, values in metric["thresholds_ms"].items()}
        upper = str(TARGETS_MS[key][-1])
        criteria[name] = {"status": criterion(counts[upper]), "thresholds_ms": counts}
    counts = {
        target: {name: values[name] for name in ("within", "over", "straddles", "missing")}
        for target, values in joint_counts.items()
    }
    criteria["joint"] = {"status": criterion(counts["80/200"]), "thresholds_ms": counts}

    return {
        "schedule": {
            "complete": schedule_complete, "max_lag_ns": max_lag_ns,
            "window_start_ns": start_ns, "window_end_ns": end_ns,
            "counts": {name: submission_counts[name] for name in
                       ("on_time", "early", "late", "after_window", "unsent", "missing_row")},
        },
        "criteria": criteria,
        "commit_evidence": "primary_visibility_interval",
        "requests": requests,
    }


def measure_step(*, rate, window_start_ns, rows, states, replicas, offered, monitor_ok=True,
                 strict_p12=False, window_ns=None):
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

    Strict P12 mode validates each ordinal and actual POST against the same
    open schedule as the generator, retaining all misses and threshold
    outcomes. An explicit window may end before the next due time.
    """
    if (
        type(rate) not in (int, float) or not 0 < rate <= NS
        or not _is_clock(window_start_ns)
        or not _is_count(offered) or offered == 0
        or not _is_count(replicas) or not 1 <= replicas <= 5
        or type(monitor_ok) is not bool or type(strict_p12) is not bool
        or (window_ns is not None and not strict_p12)
        or not isinstance(rows, (list, tuple)) or not isinstance(states, (list, tuple))
        or len(rows) != len(states) or len(rows) > offered
    ):
        return _invalid("step_shape")
    if strict_p12:
        try:
            duration_ns, offsets, max_lag_ns = open_schedule(rate, offered, window_ns)
        except ValueError:
            return _invalid("window")
        planned = {window_start_ns + offset: index for index, offset in enumerate(offsets)}
        aligned = {}
    else:
        duration_ns = round(offered * NS / Fraction(str(rate)))
    window_end = window_start_ns + duration_ns
    if not _is_clock(window_end) or duration_ns == 0:
        return _invalid("window")

    events = []
    same_subject = []
    widths = {key: [] for key in DB_FIELDS}
    previous_due = window_start_ns - 1
    for ordinal, (row, state) in enumerate(zip(rows, states)):
        if (not _valid_row(row, replicas, window_start_ns, window_end, allow_early=strict_p12)
                or row["due"] <= previous_due):
            return _invalid("row")
        if strict_p12:
            slot = planned.get(row["due"])
            if slot is None or row["route"] != slot % replicas:
                return _invalid("schedule")
        elif len(rows) == offered and row["due"] != window_start_ns + round(ordinal * NS / rate):
            return _invalid("schedule")
        previous_due = row["due"]
        db = _db_intervals(row, state)
        if db is None or (strict_p12 and db and "binding" not in db):
            return _invalid("database_interval")
        paired = state.get("same_subject") is True
        event = _event_intervals(row, db, paired)
        if event is None:
            return _invalid("event_order")
        if strict_p12:
            if "project_visibility" in event and "ledger" in event:
                event["access_and_ledger"] = tuple(map(max, zip(event["project_visibility"], event["ledger"])))
            aligned[row["due"]] = row, event
        events.append(event)
        same_subject.append(paired)
        for key, (lo, hi) in db.items():
            widths[key].append(hi - lo)

    stage_events = {stage: [ev[key] for ev in events if key in ev] for stage, key in STAGES.items()}
    if strict_p12:
        stage_events["scheduled"] = [(due, due) for due in planned]
        stage_events["access_and_materialization"] = [ev["access_and_ledger"] for ev in events
                                                      if "access_and_ledger" in ev]
    stage_start = window_start_ns if strict_p12 else None
    stages = {key: _stage(bounds, window_end, duration_ns, window_start=stage_start)
              for key, bounds in stage_events.items()}
    offered_per_s = offered * NS / duration_ns
    stages["offered"] = {
        "observed": offered,
        "in_window": [offered, offered],
        "per_s": [offered_per_s, offered_per_s],
    }
    routes = []
    for route in range(replicas):
        per_route = [ev for row, ev in zip(rows, events) if row["route"] == route]
        route_stages = {
            stage: _stage([ev[key] for ev in per_route if key in ev], window_end, duration_ns,
                          window_start=stage_start)
            for stage, key in STAGES.items()
        }
        if strict_p12:
            route_stages["scheduled"] = _stage(
                stage_events["scheduled"][route::replicas], window_end, duration_ns, window_start=stage_start,
            )
        routes.append({"post": route, "project_get": (route + 1) % replicas, "stages": route_stages})

    latency_fields = ("admit", "binding", "subject", "ledger", "access", "project_visibility",
                      "object", "receipt")
    if strict_p12:
        latency_fields += ("access_and_ledger", "binding_get")
    latencies = {
        key: _latency(_since_send(events, key), offered, TARGETS_MS.get(key, ()))
        for key in latency_fields
    }
    latencies["schedule_lag"] = _latency(
        [(ev["start"][0] - ev["due"][0], ev["start"][0] - ev["due"][0])
         for ev in events if "start" in ev],
        offered,
    )
    after_commit = ("subject", "ledger", "access", "project_visibility", "object", "receipt")
    if strict_p12:
        after_commit += ("binding_get",)
    post_commit = {
        key: _latency(_since_commit(events, key, same_subject), offered)
        for key in after_commit
    }

    phases = ERROR_PHASES | {"binding_get"} if strict_p12 else ERROR_PHASES
    by_phase = {phase: Counter() for phase in sorted(phases)}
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
    sent_after_window = sum(ev["start"][0] >= window_end for ev in events if "start" in ev)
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

    result = {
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
            "sent_after_window": sent_after_window,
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
    if strict_p12:
        result["p12"] = _p12_measurement(
            planned, aligned, window_start_ns, window_end, max_lag_ns, replicas, monitor_ok, result,
        )
        result["activity"]["binding_gets"] = sum(row.get("binding_gets", 0) for row in rows)
        status = result["p12"]["criteria"]["joint"]["status"]
        result["status"] = status
        result["pass"] = status == "passed"
        result["stop"] |= status in ("invalid", "indeterminate")
    return result
