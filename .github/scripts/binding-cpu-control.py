#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Compare a fixed 1/3/5 cohort before, during and after widening its CPU set.

The diagnostic compares the three private control arms. The AC-15 validator
separately checks their placement against the original series.
"""

import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys


def load_report():
    spec = importlib.util.spec_from_file_location("active_active_report",
                                                  Path(__file__).with_name("active-active-report.py"))
    report = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(report)
    return report


report = load_report()
cohort = report.binding_tool("cohort")
require = report.require
BOUNDARIES = ("first_claim_to_last_ack_us", "enqueue_to_last_ack_us")


def cpu_pressure(lines):
    # One some/full pair per node, in the same node order at both endpoints.
    # PSI 'some' is time with at least one runnable task waiting for a CPU.
    rows = lines.splitlines()
    require(len(rows) == 6, "missing node pressure readings")
    values = []
    for index, row in enumerate(rows):
        kind = "some" if index % 2 == 0 else "full"
        match = re.fullmatch(rf"{kind} avg10=\d+\.\d+ avg60=\d+\.\d+ avg300=\d+\.\d+ total=(\d+)", row)
        require(match, "invalid pressure reading")
        if kind == "some":
            values.append(int(match[1]))
    return values


def cpu_factor(resources):
    # cpu_capacity also includes quota and period. Remove only the effective
    # width when comparing experiments, including every participating node.
    cpu = resources["cpu"]
    samples = [*cpu["nodes"], cpu["postgres"]["cpu"], *(pod["cpu"] for pod in cpu["kaname"])]
    widths = {sample["effective_cpus"] for sample in samples}
    require(len(widths) == 1 and type(width := next(iter(widths))) is int and width > 0,
            "inconsistent effective CPU counts")
    postgres, parent, replicas, *rest = cohort.capacity(resources)
    return width, (postgres[:2], parent[:2], frozenset((pod[:2], node[:2]) for pod, node in replicas), *rest)


def checked_series(read, sha):
    rates = [read(f"binding-rate-{n}.json") for n in cohort.SIZES]
    details, criterion, stages, _ = report.checked_throughput(read, rates, sha)
    raw = [read(f"binding-trials-{n}.json") for n in cohort.SIZES]
    return raw, details, criterion, stages


def cpu_settings(raw):
    capacities = {cpu_factor(row["resources"]) for x in raw for row in x["trials"]}
    require(len(capacities) == 1, "CPU set or capacity changed inside one arm")
    return capacities.pop()


def speedup(details, boundary):
    name = ("five_vs_three_speedup" if boundary == BOUNDARIES[0]
            else "enqueue_to_ack_five_vs_three_speedup")
    return details[name]


def read_arm(read, sha, before, after):
    raw, details, criterion, stages = checked_series(read, sha)
    width, fixed = cpu_settings(raw)
    first, last = raw[0]["warmup"], raw[-1]["trials"][-1]
    require(all(y >= x for x, y in zip(before, after, strict=True)), "node pressure counter reset")
    five = details["topologies"]["5"]
    public = {
        "effective_cpus": width, "node_cpu_wait_us_sum": sum(after) - sum(before),
        "lock_hold_p95_ns_median": details["saturation"]["waits"]["5"]["lock_hold_p95_ns_median"],
        "five_vs_three": {boundary: speedup(details, boundary) for boundary in BOUNDARIES},
        "performance_criterion": criterion, "authenticated": stages,
        "topologies": details["topologies"], "saturation": details["saturation"],
    }
    require(five["bindings"] == 12, "expected the original cohort")
    return (read("binding-population.json"), raw[0]["ids"], raw[0]["fixture"], fixed), first, last, public


def check_successor(previous, first):
    require(first["enqueued_us"] > previous["background_end"]["at_us"], "overlapping series")
    for key, (_, successes, recoveries, completed) in first["jobs"].items():
        prior, _, old_successes, old_recoveries = previous["completed_jobs"][key]
        require(completed >= prior and 0 <= successes - old_successes <= completed - prior
                and recoveries >= old_recoveries, "generation or receipt counters moved backwards")


def compare(sha, arms):
    require(len(arms) == 3, "one full base, wider and restored series required")
    previous = reference = previous_pressure = None
    checked = []
    for read, before, after in arms:
        start, end = cpu_pressure(before), cpu_pressure(after)
        identity, first, last, public = read_arm(read, sha, start, end)
        if previous is not None:
            require(identity == reference, "installation, fixture, membership or other resource settings changed")
            require(all(a >= b for a, b in zip(start, previous_pressure, strict=True)), "pressure timeline changed")
            check_successor(previous, first)
        reference, previous, previous_pressure = identity, last, end
        checked.append(public)
    base, wide, restored = checked
    require(base["effective_cpus"] == restored["effective_cpus"] < wide["effective_cpus"],
            "missing CPU expansion or restoration")
    # The direction is fixed before inspecting the data. Both reference
    # runs must agree. A faster 5/3 alone could be a slower three-pod run.
    def decreased(field):
        return wide[field] < min(base[field], restored[field])

    outcomes = {}
    for boundary in BOUNDARIES:
        a, b, c = (run["five_vs_three"][boundary] for run in checked)
        if min(a, c) <= 1:
            metric = "median_per_second" if boundary == BOUNDARIES[0] else "enqueue_to_ack_median_per_second"
            speeds = [run["topologies"]["5"][metric] for run in checked]
            outcomes[boundary] = {"plateau_repeated": max(a, c) <= 1, "ratio_improved": b > max(a, c),
                                  "five_faster": speeds[1] > max(speeds[0], speeds[2])}
    pressure = decreased("node_cpu_wait_us_sum")
    holds = decreased("lock_hold_p95_ns_median")
    supported = bool(outcomes) and pressure and holds and all(all(row.values()) for row in outcomes.values())
    return {"report_type": "binding_cpu_control", "head_sha": sha, "acceptance_complete": False,
            "arms": dict(zip(("before", "expanded", "restored"), checked, strict=True)),
            "boundaries": outcomes, "pressure_decreased": pressure, "lock_hold_decreased": holds,
            "cpu_contribution_supported": supported, "cpu_contribution_scope": "control_arms_only",
            "original_placement_checked": False}


def load_arm(root):
    def read(name):
        return json.loads((root / "private" / name).read_text(encoding="utf-8"))

    return read, (root / "psi-before").read_text(), (root / "psi-after").read_text()


def main(args):
    if len(args) != 4:
        sys.exit("usage: binding-cpu-control.py BEFORE EXPANDED RESTORED OUTPUT")
    try:
        checkout = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
        report.check_checkout(os.environ["GITHUB_SHA"], checkout)
        result = compare(checkout, [load_arm(Path(name)) for name in args[:3]])
        encoded = json.dumps(result, allow_nan=False, sort_keys=True)
        with Path(args[3]).open("x", encoding="utf-8") as stream:
            stream.write(encoded + "\n")
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError, ArithmeticError,
            subprocess.SubprocessError):
        sys.exit("CPU control evidence was rejected")
    return 0 if result["cpu_contribution_supported"] else report.PERFORMANCE_FAILED


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
