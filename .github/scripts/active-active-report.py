#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Publish only checked aggregate measurements from the private Kind workspace."""

import importlib.util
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
OUTCOMES = {"registered", "rate_limited", "retry_after", "transient_http", "transport_error", "late_slot"}
PHASES = {"queue_ms", "attempt_ms", "lock_wait_ms", "lock_hold_ms", "apply_ms"}
DB_COUNTS = {"acknowledgements", "confirmed", "distinct_receipts", "unmatched", "recovered_receipts",
             "attempts", "retries", "incomplete", "workers", "pool_max_in_use", "pool_capacity",
             "pool_waits_observed", "pool_cancellations_observed"}
FAILURE_REASONS = {"snapshot", "scope", "clock", "40001", "40P01", "54000", "55P03", "57014",
                   "42501", "22023", "23505", "deadline", "other", "missing"}
ATTEMPT_PATHS = {"accounts", "global", "legacy", "snapshot", "other", "missing"}


class EvidenceRejected(ValueError):
    """A failed check with a fixed, public-safe reason."""


def require(condition, message):
    if not condition:
        raise EvidenceRejected(message)


def number(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def summary(values):
    ordered = sorted(values)
    require(ordered and all(number(v) for v in ordered), "Invalid measurement series")
    return {"count": len(ordered), "max": ordered[-1],
            **{f"p{p}": ordered[math.ceil(len(ordered) * p / 100) - 1] for p in (50, 95, 99)}}


def count(value):
    return type(value) is int and value >= 0


def diagnostic_count(value):
    return count(value) and value < 2**63


def valid_failure_observations(data):
    if type(data) is not dict or set(data) != {"failed", "deferred", "by_reason", "by_path"}:
        return False
    if not all(diagnostic_count(data[key]) for key in ("failed", "deferred")):
        return False
    for key, labels in (("by_reason", FAILURE_REASONS), ("by_path", ATTEMPT_PATHS)):
        series = data[key]
        if type(series) is not dict or set(series) != labels or not all(diagnostic_count(v) for v in series.values()):
            return False
        if sum(series.values()) != data["failed"]:
            return False
    return True


def rejection_message(error, database, metrics):
    reason = str(error) if isinstance(error, EvidenceRejected) else "Missing, malformed or inconsistent evidence"
    details = {}
    if type(database) is dict:
        details.update({key: database[key] for key in DB_COUNTS if diagnostic_count(database.get(key))})
        observations = database.get("failure_observations")
        if valid_failure_observations(observations):
            details["failure_observations"] = observations
    if type(metrics) is dict and diagnostic_count(metrics.get("completed_during_load")):
        details["completed_during_load"] = metrics["completed_during_load"]
    message = f"Active-active evidence rejected: {reason}"
    return f"{message}\n{json.dumps(details, sort_keys=True)}" if details else message


def check_database(data, metrics):
    required = DB_COUNTS | {"timings", "conflicts", "connections", "pool_wait_ms_observed"}
    require(set(data) in (required, required | {"failure_observations"})
            and all(count(data[key]) for key in DB_COUNTS) and number(data["pool_wait_ms_observed"]),
            "Missing or unexpected database measurements")
    ack = data["acknowledgements"]
    require(ack == data["confirmed"] == data["distinct_receipts"] >= metrics["completed_during_load"] > 0
            and data["unmatched"] == data["incomplete"] == 0 and data["recovered_receipts"] <= ack
            and ack - data["recovered_receipts"] <= data["attempts"] - data["retries"] <= ack
            and 3 <= data["workers"] <= ack, "Database receipts do not cover the measured workload")
    conflicts = data["conflicts"]
    require(set(conflicts) == {"snapshot", "scope", "clock", "40001", "40P01"}
            and all(count(n) for n in conflicts.values()) and sum(conflicts.values()) <= data["attempts"],
            "Invalid or missing conflict counters")
    connections = data["connections"]
    require(set(connections) == {"samples", "max_open", "max_active", "max_waiting", "available_slots"}
            and all(count(n) for n in connections.values()) and connections["samples"] == metrics["samples"]
            and connections["available_slots"] >= 114
            and connections["max_waiting"] <= connections["max_active"] <= connections["max_open"]
            and 0 < connections["max_open"] <= connections["available_slots"]
            and data["pool_max_in_use"] <= data["pool_capacity"] == 10, "Invalid connection budget")
    series = data["timings"]
    require(set(series) == PHASES, "Missing latency measurements")
    for phase in series.values():
        require(set(phase) == {"count", "p50", "p95", "p99", "max"} and count(phase["count"])
                and phase["count"] > 0 and all(number(v) for v in phase.values())
                and phase["p50"] <= phase["p95"] <= phase["p99"] <= phase["max"],
                "Invalid timing distribution")
    require(series["queue_ms"]["count"] == ack and series["attempt_ms"]["count"] == data["attempts"]
            >= series["lock_wait_ms"]["count"] >= series["lock_hold_ms"]["count"] >= series["apply_ms"]["count"]
            and series["apply_ms"]["max"] <= series["lock_hold_ms"]["max"] <= series["attempt_ms"]["max"]
            and series["lock_wait_ms"]["max"] <= series["attempt_ms"]["max"],
            "Incomplete timing coverage")
    if "failure_observations" in data:
        observations = data["failure_observations"]
        require(valid_failure_observations(observations), "Invalid failure observation counters")
        require(observations["failed"] == observations["deferred"] == 0,
                "Failure observation counters disagree with confirmed receipts")


def public_report(sha, checkout, metrics, load, benchmarks, database):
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
    counts = load["counts"]
    require(count(load["planned_slots"]) and load["planned_slots"] == 450
            and set(counts) <= OUTCOMES and all(count(v) for v in counts.values())
            and sum(counts.values()) == load["planned_slots"] and count(load["registered_after_window"])
            and counts["registered"] == len(rows) + load["registered_after_window"]
            and all(count(row["slot"]) and row["slot"] < load["planned_slots"]
                    and row["invited"] is (row["slot"] % 15 != 0) for row in rows),
            "Missing attempts or inconsistent registration outcomes")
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
    check_database(database, metrics)
    return {"head_sha": sha, "measurements": metrics, "registration_latency_ms": summary(latency),
            "cohort_trials_per_second": trials,
            "database": {key: value for key, value in database.items() if key != "failure_observations"},
            "registrations": {"planned_slots": load["planned_slots"], "completed_in_window": len(rows),
                              "completed_after_window": load["registered_after_window"],
                              "outcomes": {key: counts.get(key, 0) for key in OUTCOMES}}}


def public_quotas(checkout, document):
    path = Path(__file__).resolve().parents[2] / "operator/test/kind/quota-active.py"
    spec = importlib.util.spec_from_file_location("quota_active", path)
    quota = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(quota)
    require(type(document) is dict and set(document) == {"schema", "revision", "phases", "revoked_client_keys"}
            and type(document["schema"]) is int and document["schema"] == quota.REPORT_SCHEMA
            and type(document["revoked_client_keys"]) is int and document["revision"] == checkout
            and type(document["phases"]) is list, "Unexpected quota artifact")
    try:
        return quota.report(checkout, document["phases"], document["revoked_client_keys"])
    except (quota.Failed, KeyError, IndexError, TypeError, AttributeError) as exc:
        raise EvidenceRejected("Incomplete quota artifact") from exc


def main(source, destination):
    def read(name):
        return json.loads((source.parent / name).read_text(encoding="utf-8"))

    database = metrics = None
    try:
        checkout = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True, stderr=subprocess.DEVNULL).strip()
        database = read("binding-diagnostics.json")
        metrics = read(source.name)
        report = public_report(os.environ["GITHUB_SHA"], checkout, metrics, read("binding-load.json"),
                               [read(f"binding-rate-{n}.json") for n in (1, 3, 5)], database)
        report["oauth_quotas"] = public_quotas(checkout, read("binding-quota.json"))
        with destination.open("x", encoding="utf-8") as out:
            json.dump(report, out, allow_nan=False, sort_keys=True)
            out.write("\n")
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError, ArithmeticError,
            subprocess.SubprocessError) as exc:
        sys.exit(rejection_message(exc, database, metrics))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Active-active evidence requires a source and a destination")
    main(*(Path(arg) for arg in sys.argv[1:]))
