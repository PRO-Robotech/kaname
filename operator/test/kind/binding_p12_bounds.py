# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Derive P12 rate boundaries from independently validated experiments."""

from collections import Counter, defaultdict

from binding_p12 import CRITERIA
from binding_p12_writers import summarize_writers
from binding_probe_stats import (
    MS, TARGETS_MS, _drain, _evidence as _interval_evidence, _latency, _peak_debt, _percentiles_ms, _stage,
)

RATES = (.25, 1, 2, 4, 8, 16, 32)
LONG_CRITERIA = ("commit", "materialization", "joint")
LATENCY = ("commit_ack", "project_get_response", "own_v_get", "materialization", "joint")
LONG_LATENCY = ("commit_ack", "materialization", "joint")
COLD_PHASES = ("first", "replacement")
DECIDED = ("passed", "failed")
THRESHOLD = dict(commit="80", project_get="200", own_v_get="200", materialization="200", joint="80/200",
                 commit_ack="80", project_get_response="200")
COUNTS = ("within", "over", "straddles", "missing")
SUBMISSIONS = ("on_time", "early", "late", "after_window", "unsent", "missing_row")
OUTCOMES = ("failed_rows", "rejected", "missing_rows", "unsent", "unsettled", "mismatched_subject")


def window_latency(step):
    """Reduce an independently replayed window, without retaining any POST identifiers.

    The driver confirms the effect on its backend. Visibility on the primary
    can precede that ACK. The client also has a precise first successful GET
    response, while the ledger is only known between two observations.
    """
    ack, rights = [], []
    phases, after_ack = defaultdict(list), defaultdict(list)
    schedule = step["p12"]["schedule"]
    begin, end = schedule["window_start_ns"], schedule["window_end_ns"]
    completions = [[] for _ in step["routes"]]
    access_and_materialization = [[] for _ in step["routes"]]
    visibility_and_ledger = [[] for _ in step["routes"]]
    rows, slots = step["p12"]["requests"], step["backend"]["slots"]
    joint = {"50/100": Counter(), "80/200": Counter()}
    for row, slot in zip(rows, slots, strict=True):
        if slot["outcome"] != "verified":
            for counts in joint.values():
                counts["missing"] += 1
            continue
        clock = slot["offsets_ns_from_post"]
        confirmed = clock["effect_commit_ack_ns"]
        at = row["start"] + confirmed
        completions[row["route"]].append((at, at))
        # Exact deltas are computed per POST. Sums or differences of
        # independent percentiles would not describe any single request.
        for key, lo, hi in (
            ("post_to_check_rollback", None, "check_rollback_ack_ns"),
            ("rollback_to_admission", "check_rollback_ack_ns", "admission_end_ns"),
            ("admission_to_execution", "admission_end_ns", "effect_start_ns"),
            ("execution_to_apply", "effect_start_ns", "effect_apply_start_ns"),
            ("apply", "effect_apply_start_ns", "effect_applied_ns"),
            ("applied_to_commit_send", "effect_applied_ns", "effect_commit_send_ns"),
            ("commit_round_trip", "effect_commit_send_ns", "effect_commit_ack_ns"),
            ("post_to_commit_send", None, "effect_commit_send_ns"),
        ):
            elapsed = clock[hi] - (clock[lo] if lo else 0)
            phases[key].append((elapsed, elapsed))
        observed = row["latency_bounds_ns_from_post"]
        response = observed["access"]
        ack.append((confirmed, confirmed))
        materialization = tuple(map(max, zip(response, observed["ledger"], strict=True)))
        rights.append(materialization)
        access_and_materialization[row["route"]].append(tuple(row["start"] + point for point in materialization))
        visibility_and_ledger[row["route"]].append(tuple(row["start"] + t for t in observed["access_and_ledger"]))
        for name, pair in (("project_get_response", response), ("own_v_get", observed["ledger"]),
                           ("materialization", materialization)):
            after_ack[name].append(tuple(point - confirmed for point in pair))
        for commit_ms, rights_ms in ((50, 100), (80, 200)):
            outcome = "over" if confirmed > commit_ms * MS else _interval_evidence(materialization, rights_ms * MS)
            joint[f"{commit_ms}/{rights_ms}"][outcome] += 1

    size = len(rows)
    metrics = {
        "commit_ack": _latency(ack, size, (50, 80)),
        "project_get_response": step["latencies"]["access"],
        "own_v_get": step["latencies"]["ledger"],
        "materialization": _latency(rights, size, (100, 200)),
    }
    thresholds = {
        key: {target: {**values, "missing": metric["missing"]}
              for target, values in metric["thresholds_ms"].items()}
        for key, metric in metrics.items()
    }
    thresholds["joint"] = {target: {key: counts[key] for key in COUNTS} for target, counts in joint.items()}
    criteria = {}
    for key, limits in thresholds.items():
        counts = limits[THRESHOLD[key]]
        # A confirmed refusal fails the existing service criterion. Missing
        # timings can neither establish a latency violation nor count as fast.
        outcome = "failed" if counts["over"] else "passed" if counts["within"] == size else "indeterminate"
        criteria[key] = {"outcome": outcome, "thresholds_ms": limits}

    widths = dict(step["observation_width_ms"])
    visibility = {k: step["latencies"][k] for k in ("binding", "project_visibility", "access_and_ledger")}
    if step["p12"]["commit_evidence"] == "primary_intersect_driver":
        visibility["binding_intersection"] = visibility["binding"]
        primary_bounds = [slot["primary_bounds_ns_from_post"] for slot in slots]
        visibility["binding"] = _latency(primary_bounds, size, TARGETS_MS["binding"])
        for key in ("binding", "subject"):
            widths[key + "_intersection"] = widths[key]
            widths[key] = {"count": len(primary_bounds),
                           "percentiles": _percentiles_ms(hi - lo for lo, hi in primary_bounds)}

    # The sampler tracks when a reader could see the project. Keep that
    # interval separate from the time the reader actually received a reply.
    def stages(source, acks, ready, visible):
        return {**source, "project_visibility_and_ledger": _stage(visible, end, end - begin, window_start=begin),
                "commit_ack": _stage(acks, end, end - begin, window_start=begin),
                "access_and_materialization": _stage(ready, end, end - begin, window_start=begin)}

    acks, ready = sum(completions, []), sum(access_and_materialization, [])
    submitted = [(row["start"], row["start"]) for row in rows if "start" in row]
    peaks = dict(step["debt"]["peak_in_window"])
    drains = dict(step["debt"]["drain_after_window_ms"])
    for series in (peaks, drains):
        series["project_visibility_and_ledger"] = series["access_and_materialization"]
    for key, events in (("commit_ack", acks), ("access_and_materialization", ready)):
        peaks[key] = _peak_debt(submitted, events, end)
        drains[key] = _drain(events, size, end)

    return {
        "criteria": criteria, "metrics": metrics,
        **({"materialization_writers": summarize_writers(step)} if "materialization_writers" in step else {}),
        "phase_durations": {key: _latency(values, size) for key, values in phases.items()},
        "from_commit_ack": {key: _latency(values, size) for key, values in after_ack.items()},
        "visibility": visibility,
        "observation_width_ms": widths,
        "stages": stages(step["stages"], acks, ready, sum(visibility_and_ledger, [])),
        "routes": [{**route, "stages": stages(route["stages"], route_acks, route_ready, route_visible)}
                   for route, route_acks, route_ready, route_visible in zip(
                       step["routes"], completions, access_and_materialization, visibility_and_ledger, strict=True)],
        "peak_in_window": peaks,
        "drain_after_window_ms": drains,
    }


def _counters(source, fields):
    return {name: source[name] for name in fields if name in source}


def _sample(steps, coverage, position, eligible):
    present = position < len(steps)
    step = steps[position] if present else {}
    p12 = step.get("p12", {})
    criteria = {}
    for name in CRITERIA:
        raw = p12.get("criteria", {}).get(name, {})
        outcomes = coverage.get(name, {}).get("outcomes", ())
        measured = raw.get("status", "invalid" if present else "missing")
        result = "invalid" if present else "missing"
        if eligible and position < len(outcomes) and outcomes[position] == measured:
            result = measured
        counts = raw.get("thresholds_ms", {}).get(THRESHOLD[name], {})
        criteria[name] = {"outcome": result, "observed": measured, "counts": _counters(counts, COUNTS)}
    return {
        "criteria": criteria,
        "latency": step.get("latency", {}) if eligible else {},
        "schedule": _counters(p12.get("schedule", {}).get("counts", {}), SUBMISSIONS),
        "outcomes": _counters(step.get("outcomes", {}), OUTCOMES),
    }


def _collect(records, rates):
    groups = {}
    attempts = []
    cold = {phase: [] for phase in COLD_PHASES}
    combination = None
    for index, record in enumerate(records):
        plan, report, eligible = record["plan"], record["report"], record["eligible"]
        key = plan.mode, plan.arm, plan.replicas
        if combination is None:
            combination = key
        if key != combination or plan.series not in ("short", "long") or plan.rate not in rates:
            raise ValueError("expected rate experiments for a single P12 combination")
        coverage = report.get("criterion_coverage", {})
        steps = report.get("measurements", ())
        for position, phase in enumerate(COLD_PHASES):
            sample = _sample(steps, coverage, position, eligible)
            if position < len(steps):
                sample["first_request_from_send_ms"] = steps[position].get("first_request_from_send_ms", {})
            cold[phase].append({"attempt_index": index, **sample})
        windows = []
        for position, (repeat, seconds, size) in enumerate(plan.windows, start=len(COLD_PHASES)):
            windows.append({"repetition": repeat, "seconds": seconds, "size": size,
                            **_sample(steps, coverage, position, eligible)})
        slot = plan.series, plan.rate, plan.repetition
        groups.setdefault(slot, []).append(windows)
        attempts.append({"attempt_index": index, "series": plan.series, "rate": plan.rate,
                         "repetition": plan.repetition, "eligible": eligible, "windows": windows})
    return groups, attempts, cold


def _evidence(attempts, name):
    """An eligible complete refusal survives a later retry of the experiment."""
    windows = [[window["criteria"][name]["outcome"] for window in attempt] for attempt in attempts]
    observed_failure = any("failed" in outcomes for outcomes in windows)
    complete = any(all(outcome in DECIDED for outcome in outcomes) for outcomes in windows)
    if not complete:
        return "indeterminate" if attempts else "missing", observed_failure
    return ("failed" if observed_failure else "passed"), observed_failure


def _required(slot, groups):
    series, rate, repetition = slot
    return {"series": series, "rate": rate, "repetition": repetition, "retry": bool(groups.get(slot))}


def _short(groups, rates, criteria=CRITERIA):
    limits = {name: {"last_passed_rps": None, "first_failed_rps": None, "first_unresolved_rps": None,
                     "observed_first_failed_rps": None, "rates": []} for name in criteria}
    for rate in rates:
        attempts = groups.get(("short", rate, 0))
        if not attempts:
            continue
        for name, limit in limits.items():
            outcome, observed_failure = _evidence(attempts, name)
            limit["rates"].append({"rate": rate, "outcome": outcome})
            if observed_failure and limit["observed_first_failed_rps"] is None:
                limit["observed_first_failed_rps"] = rate
    live = dict.fromkeys(criteria)
    required = None
    for rate in rates:
        slot = "short", rate, 0
        attempts = groups.get(slot, ())
        unresolved = False
        for name in tuple(live):
            outcome, _ = _evidence(attempts, name)
            limit = limits[name]
            if outcome == "passed":
                limit["last_passed_rps"] = rate
            elif outcome == "failed":
                limit["first_failed_rps"] = rate
                del live[name]
            else:
                if attempts:
                    limit["first_unresolved_rps"] = rate
                unresolved = True
        if unresolved:
            required = _required(slot, groups)
            break
        if not live:
            break
    for limit in limits.values():
        if limit["first_failed_rps"] is not None:
            limit["status"] = "bracketed" if limit["last_passed_rps"] is not None else "no_passing_rate"
        else:
            limit["status"] = "pending" if required else "unbounded"
    return limits, required


def _long_measurement(groups, name, rate):
    repetitions = [_evidence(groups.get(("long", rate, n), ()), name) for n in (1, 2)]
    outcomes = [outcome for outcome, _ in repetitions]
    outcome = "missing"
    if all(value in DECIDED for value in outcomes):
        outcome = "failed" if "failed" in outcomes else "passed"
    elif any(value != "missing" for value in outcomes):
        outcome = "indeterminate"
    return {"rate": rate, "outcome": outcome, "repetitions": outcomes,
            "observed_failure": any(failed for _, failed in repetitions)}


def _search_rates(rates, by_rate, anchors):
    """Extend the long measurements from the short boundaries one grid step at a time."""
    needed = set(anchors)
    evidence = {by_rate[rate]["outcome"] for rate in anchors}
    if evidence == {"passed"}:
        neighbours = rates[rates.index(max(anchors)) + 1:]
        expected = "passed"
    elif evidence == {"failed"}:
        neighbours = reversed(rates[:rates.index(min(anchors))])
        expected = "failed"
    else:
        return needed

    for rate in neighbours:
        needed.add(rate)
        if by_rate[rate]["outcome"] != expected:
            break
    return needed


def _long(groups, rates, short, short_pending, required=LONG_CRITERIA):
    edges = {"last_passed_rps": "passed", "first_failed_rps": "failed"}
    measurements = {name: {rate: _long_measurement(groups, name, rate) for rate in rates} for name in short}
    needed = {}
    for name, by_rate in measurements.items():
        anchors = [short[name][edge] for edge in edges if short[name][edge] is not None]
        needed[name] = set() if short_pending else _search_rates(rates, by_rate, anchors)

    pending = [
        (rate, repetition)
        for name in required
        for rate in needed[name]
        for repetition, outcome in enumerate(measurements[name][rate]["repetitions"], 1)
        if outcome not in DECIDED
    ]
    next_experiment = _required(("long", *min(pending)), groups) if pending else None
    visible_rates = {rate for series, rate, _ in groups if series == "long"}
    for name in required:
        visible_rates.update(needed[name])

    limits = {}
    for name, by_rate in measurements.items():
        confirmation = {}
        for edge, expected in edges.items():
            rate = short[name][edge]
            result = None
            if rate is not None:
                outcome = by_rate[rate]["outcome"]
                if outcome in DECIDED:
                    result = "confirmed" if outcome == expected else "different"
                else:
                    result = "pending" if name in required and rate in needed[name] else "missing"
            confirmation[edge] = result

        failed = next((rate for rate in rates if by_rate[rate]["outcome"] == "failed"), None)
        passed = [rate for rate in rates if by_rate[rate]["outcome"] == "passed"]
        last_passed = max((rate for rate in passed if failed is None or rate < failed), default=None)
        missing = {rate for rate in needed[name] if by_rate[rate]["outcome"] not in DECIDED}
        if short_pending or missing:
            status = "pending"
        elif failed is not None and any(rate > failed for rate in passed):
            status = "non_monotonic"
        elif failed == rates[0]:
            status = "no_passing_rate"
        elif failed is not None and last_passed == rates[rates.index(failed) - 1]:
            status = "bracketed"
        elif failed is None and rates[-1] in passed:
            status = "unbounded"
        else:
            status = "pending"
        shown = visible_rates | needed[name]
        limits[name] = {
            "status": status,
            "last_passed_rps": last_passed,
            "first_failed_rps": failed,
            "first_unresolved_rps": next((rate for rate in rates
                                          if rate in missing or by_rate[rate]["outcome"] == "indeterminate"), None),
            "observed_first_failed_rps": next((rate for rate in rates if by_rate[rate]["observed_failure"]), None),
            "confirmation": confirmation,
            "rates": [by_rate[rate] for rate in rates if rate in shown],
        }
    return limits, next_experiment


def _latency_grid(groups, rates):
    # Use the same two-repeat rule and grid search, independent of the
    # visibility intervals and of service refusals in the original series.
    invalid = {key: {"outcome": "invalid"} for key in LATENCY}
    timed = {
        slot: [[{"criteria": window["latency"].get("criteria", invalid)} for window in attempt]
               for attempt in attempts]
        for slot, attempts in groups.items()
    }
    # Only the three required boundaries determine which experiments to run.
    required, next_short = _short(timed, rates, LONG_LATENCY)
    diagnostic, _ = _short(timed, rates, tuple(name for name in LATENCY if name not in LONG_LATENCY))
    short = required | diagnostic
    steady, next_long = _long(timed, rates, short, next_short is not None, LONG_LATENCY)
    return {"short": short, "steady": steady, "next": next_short or next_long}


def summarize_bounds(records, *, rates=RATES):
    """Summarize one schema/mode/arm/replica combination and its next experiment.

    Each record contains a parsed Plan, its validated report and an eligible
    flag for experiment-wide evidence. Eligibility is independent of the
    report's aggregate status. Each coverage outcome applies to its own
    measurement position, even when the criterion's aggregate complete flag
    is false. The caller associates attempt_index with its evidence manifest.

    The two single-POST cold controls are reported for every attempt. Only
    the planned windows contribute to rate boundaries. The caller remains
    responsible for validating and retaining all per-request evidence.
    """
    rates = tuple(rates)
    if not rates or tuple(sorted(set(rates))) != rates:
        raise ValueError("expected an increasing P12 rate grid")
    groups, attempts, cold = _collect(records, rates)
    short, next_short = _short(groups, rates)
    steady, next_long = _long(groups, rates, short, next_short is not None)
    return {"short": short, "steady": steady, "cold": cold, "attempts": attempts,
            "latency": _latency_grid(groups, rates),
            "next": next_short or next_long}
