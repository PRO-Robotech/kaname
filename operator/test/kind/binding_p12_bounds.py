# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Derive P12 rate boundaries from independently validated experiments."""

from binding_p12 import CRITERIA

RATES = (.25, 1, 2, 4, 8, 16, 32)
LONG_CRITERIA = ("commit", "materialization", "joint")
COLD_PHASES = ("first", "replacement")
DECIDED = ("passed", "failed")
THRESHOLD = dict(commit="80", project_get="200", own_v_get="200", materialization="200", joint="80/200")
COUNTS = ("within", "over", "straddles", "missing")
SUBMISSIONS = ("on_time", "early", "late", "after_window", "unsent", "missing_row")
OUTCOMES = ("failed_rows", "rejected", "missing_rows", "unsent", "unsettled", "mismatched_subject")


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


def _short(groups, rates):
    limits = {name: {"last_passed_rps": None, "first_failed_rps": None, "first_unresolved_rps": None,
                     "observed_first_failed_rps": None, "rates": []} for name in CRITERIA}
    for rate in rates:
        attempts = groups.get(("short", rate, 0))
        if not attempts:
            continue
        for name, limit in limits.items():
            outcome, observed_failure = _evidence(attempts, name)
            limit["rates"].append({"rate": rate, "outcome": outcome})
            if observed_failure and limit["observed_first_failed_rps"] is None:
                limit["observed_first_failed_rps"] = rate
    live = dict.fromkeys(CRITERIA)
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


def _long(groups, rates, short, short_pending):
    edges = {"last_passed_rps": "passed", "first_failed_rps": "failed"}
    measurements = {name: {rate: _long_measurement(groups, name, rate) for rate in rates} for name in CRITERIA}
    needed = {}
    for name, by_rate in measurements.items():
        anchors = [short[name][edge] for edge in edges if short[name][edge] is not None]
        needed[name] = set() if short_pending else _search_rates(rates, by_rate, anchors)

    pending = [
        (rate, repetition)
        for name in LONG_CRITERIA
        for rate in needed[name]
        for repetition, outcome in enumerate(measurements[name][rate]["repetitions"], 1)
        if outcome not in DECIDED
    ]
    next_experiment = _required(("long", *min(pending)), groups) if pending else None
    visible_rates = {rate for series, rate, _ in groups if series == "long"}
    for name in LONG_CRITERIA:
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
                    result = "pending" if name in LONG_CRITERIA and rate in needed[name] else "missing"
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
            "next": next_short or next_long}
