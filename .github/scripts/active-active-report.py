#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Publish only checked aggregate measurements from the private Kind workspace."""

import json
import math
import os
from pathlib import Path
import re
from statistics import median
import subprocess
import sys


COUNTS = {
    "fresh", "invited", "max_pending", "samples", "max_busy", "completed_during_load",
    "root_revision_increase", "drained", "cohort", "rights_replicas",
}
MEASUREMENTS = {
    "duration_seconds", "max_commit_gap_bound_seconds", "allow_ms", "deny_ms",
    "recovery_seconds", "max_oldest_seconds", "one_per_second", "three_per_second",
    "five_per_second", "speedup", "five_vs_one_speedup", "five_vs_three_speedup",
}
SCALE = [1, 3, 5, 3, 1]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def number(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def summary(values):
    ordered = sorted(values)
    require(ordered and all(number(v) for v in ordered), "Invalid measurement series")
    return {"count": len(ordered), "max": ordered[-1],
            **{f"p{p}": ordered[math.ceil(len(ordered) * p / 100) - 1] for p in (50, 95, 99)}}


def public_report(sha, checkout, metrics, load, benchmarks):
    require(re.fullmatch("[a-f0-9]{40}", sha) and sha == checkout, "Unexpected checkout")
    require(set(metrics) == COUNTS | MEASUREMENTS | {"scale"}, "Unknown or missing measurement")
    require(metrics["scale"] == SCALE and all(type(n) is int for n in metrics["scale"]), "Unexpected topology")
    require(all(type(metrics[k]) is int and metrics[k] >= 0 for k in COUNTS), "Invalid count")
    require(all(number(metrics[k]) for k in MEASUREMENTS), "Invalid measurement")
    require(metrics["duration_seconds"] >= 900 and 0 < metrics["max_commit_gap_bound_seconds"] < 5
            and metrics["fresh"] >= 28 and metrics["invited"] >= 400, "Incomplete registration load")
    require(metrics["rights_replicas"] == 3 and 0 < metrics["allow_ms"] < 60000 and 0 < metrics["deny_ms"] < 60000
            and 0 < metrics["recovery_seconds"] <= 300, "Missing access or recovery evidence")
    require(metrics["max_busy"] == 3 and metrics["samples"] >= 150 and metrics["max_oldest_seconds"] <= 600
            and metrics["completed_during_load"] > 0 and metrics["root_revision_increase"] > 0
            and metrics["drained"] >= metrics["cohort"] >= 10, "Incomplete queue evidence")

    start, end = load["start_at_unix_ns"], load["end_at_unix_ns"]
    require(load["passed"] is True and type(start) is int and type(end) is int
            and (end - start) / 1e9 == metrics["duration_seconds"], "Inconsistent measurement window")
    rows = load["registrations"]
    require(len(rows) == metrics["fresh"] + metrics["invited"]
            and sum(row["invited"] is True for row in rows) == metrics["invited"]
            and sum(row["invited"] is False for row in rows) == metrics["fresh"]
            and len({row["user_id"] for row in rows}) == len({row["slot"] for row in rows}) == len(rows),
            "Inconsistent registration population")
    previous_send, gap, latency = start, 0, []
    for row in sorted(rows, key=lambda item: item["response_received_at_unix_ns"]):
        sent, received = row["post_started_at_unix_ns"], row["response_received_at_unix_ns"]
        require(type(sent) is int and type(received) is int and start <= sent <= received < end,
                "Registration outside the measurement window")
        gap = max(gap, received - previous_send)
        previous_send = max(previous_send, sent)
        latency.append((received - sent) / 1e6)
    gap = max(gap, end - previous_send)
    require(gap / 1e9 == metrics["max_commit_gap_bound_seconds"], "Commit gap disagrees with API receipts")

    trials = {}
    ids = benchmarks[0]["ids"]
    require(isinstance(ids, list) and len(ids) == len(set(ids)) == metrics["cohort"],
            "Independent binding cohort is missing")
    for bench, n, field in zip(benchmarks, (1, 3, 5),
                               ("one_per_second", "three_per_second", "five_per_second"), strict=True):
        rates = bench["rates"]
        require(bench["ids"] == ids and bench["replicas"] == bench["workers"] == bench["concurrent"] == n
                and bench["bindings"] == metrics["cohort"] and len(rates) >= 3
                and all(number(rate) and rate > 0 for rate in rates)
                and median(rates) == metrics[field], "Benchmark is incomplete")
        trials[str(n)] = rates
    one, three, five = (metrics[f"{key}_per_second"] for key in ("one", "three", "five"))
    require(three > one and five > one and metrics["speedup"] == three / one
            and metrics["five_vs_one_speedup"] == five / one and metrics["five_vs_three_speedup"] == five / three,
            "Scaling benefit is missing or inconsistent")
    return {"head_sha": sha, "measurements": metrics, "registration_latency_ms": summary(latency),
            "cohort_trials_per_second": trials}


def main(source, destination):
    def read(name):
        return json.loads((source.parent / name).read_text(encoding="utf-8"))

    checkout = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    report = public_report(os.environ["GITHUB_SHA"], checkout, read(source.name), read("binding-load.json"),
                           [read(f"binding-rate-{n}.json") for n in (1, 3, 5)])
    with destination.open("x", encoding="utf-8") as out:
        json.dump(report, out, allow_nan=False, sort_keys=True)
        out.write("\n")


if __name__ == "__main__":
    try:
        main(*(Path(arg) for arg in sys.argv[1:]))
    except (OSError, ValueError, KeyError, IndexError, TypeError, ArithmeticError, subprocess.SubprocessError):
        sys.exit("Active-active evidence is missing, malformed or inconsistent")
