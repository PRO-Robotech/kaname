#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Publish only checked aggregate measurements from the private Kind workspace."""

import hashlib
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
PERFORMANCE_FAILED = 3
THROUGHPUT_SCALE = (1, 3, 5, 1)
THROUGHPUT_MEASUREMENTS = (
    "cohort", "one_per_second", "three_per_second", "five_per_second",
    "speedup", "five_vs_one_speedup", "five_vs_three_speedup",
)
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
    required = DB_COUNTS | {"timings", "conflicts", "connections", "pool_wait_ms_observed", "failure_observations"}
    require(set(data) == required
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
    observations = data["failure_observations"]
    require(valid_failure_observations(observations), "Invalid failure observation counters")
    require(observations["failed"] == observations["deferred"] == 0,
            "Failure observation counters disagree with confirmed receipts")


def check_checkout(sha, checkout):
    require(re.fullmatch("[a-f0-9]{40}", sha) and sha == checkout, "Unexpected checkout")


def public_report(sha, checkout, metrics, load, benchmarks, database):
    return _public_report(sha, checkout, metrics, load, benchmarks, database, performance_diagnostics=False)


def _public_report(sha, checkout, metrics, load, benchmarks, database, *, performance_diagnostics):
    check_checkout(sha, checkout)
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
    previous_send, previous_lower, gap, http, latency = start, start, 0, 0, []
    measured = "commit_observation" in load
    for row in sorted(rows, key=lambda item: item["response_received_at_unix_ns"]):
        sent, received = row["post_started_at_unix_ns"], row["response_received_at_unix_ns"]
        require(type(sent) is int and type(received) is int and start <= sent <= received < end,
                "Registration outside the measurement window")
        lower = row["commit_lower_bound_ns"] if measured else sent
        require(type(lower) is int and sent <= lower <= received, "Transaction bound outside confirmed registration")
        http = max(http, received - previous_send)
        gap = max(gap, received - previous_lower)
        previous_lower = max(previous_lower, lower)
        previous_send = max(previous_send, sent)
        latency.append((received - sent) / 1e6)
    gap = max(gap, end - previous_lower)
    http = max(http, end - previous_send)
    require(gap < 5_000_000_000 and gap / 1e9 == metrics["max_commit_gap_bound_seconds"],
            "Commit gap disagrees with API receipts")
    if measured:
        require(gap <= http == load["commit_observation"]["http_only_bound_ns"]
                and gap == load["max_commit_gap_upper_bound_ns"], "Registration window bounds disagree")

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
    require((performance_diagnostics or (three > one and five > one)) and metrics["speedup"] == three / one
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


def binding_tool(name):
    path = Path(__file__).resolve().parents[2] / "operator/test/kind" / f"binding-{name}.py"
    spec = importlib.util.spec_from_file_location(f"binding_{name}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def checked_rights_probe(probe, expected_counts, earliest, message, *, before=None):
    require(type(probe) is dict
            and set(probe) == expected_counts.keys() | {"started_at_unix_ns", "checked_at_unix_ns"}
            and all(type(value) is int for value in probe.values())
            and all(probe[key] == value for key, value in expected_counts.items())
            and earliest <= probe["started_at_unix_ns"] <= probe["checked_at_unix_ns"]
            and (before is None or probe["checked_at_unix_ns"] < before), message)
    return {key: probe[key] for key in expected_counts}


def checked_stages(read, prefix, scale, installation, measurements=()):
    window = binding_tool("window")
    require(type(installation) is str and window.UID.fullmatch(installation),
            "Missing installation identity for the measured workload")
    counts = []
    for index, (old, new) in enumerate(zip((1, *scale[:-1]), scale, strict=True)):
        stage = f"{old}-{new}"
        ready = read(f"{prefix}-ready-{stage}.json")
        served = read(f"{prefix}-served-{stage}.json")
        probe = read(f"{prefix}-probe-{stage}.json")
        require(read(f"{prefix}-installation-{stage}.json") == installation,
                "Workload used a different installation")
        require(type(ready) is dict and len(ready) == new and served == ready
                and all(window.POD.fullmatch(pod) and type(uid) is str and window.UID.fullmatch(uid)
                        for pod, uid in ready.items()) and len(set(ready.values())) == new
                and type(probe) is dict and probe == {"authorized_replicas": new}
                and type(probe["authorized_replicas"]) is int,
                "Missing or inconsistent authenticated API probes")
        if index < len(measurements):
            require(set(measurements[index]["pods"]) == set(ready), "Measured workers differ from authenticated pods")
        if (old, new) == (5, 3):
            require(ready == read("binding-window-topology.json")["initial_pods"],
                    "The initial window topology changed after authentication")
        counts.append({"replicas": new, "ready": len(ready), "authorized": probe["authorized_replicas"]})
    return counts


def checked_throughput(read, rates, checkout):
    """Check the original population, every trial, and all early authenticated stages."""
    cohort, trial = binding_tool("cohort"), binding_tool("trial")
    measurements = [read(f"binding-trials-{n}.json") for n in (1, 3, 5)]
    installation = read("binding-early-installation-1-1.json")
    try:
        baseline = read("binding-population.json")
        cohort.check_baseline(baseline, read("binding-original-28.json"), installation=installation,
                              revision=checkout, plan=read("binding-invitations.json"))
        details = cohort.measurement_diagnostics(measurements, trial.validate_trial_diagnostics)
        cohort.link_baseline(baseline, measurements)
        criterion = cohort.performance_criterion(details)
    except (ValueError, trial.TrialDiagnosticsError) as exc:
        raise EvidenceRejected("Incomplete performance measurements") from exc
    for size, raw, reported in zip((1, 3, 5), measurements, rates, strict=True):
        proof = details["topologies"][str(size)]
        require(raw["ids"] == reported["ids"]
                and all(count(reported[name]) for name in ("replicas", "bindings", "workers", "concurrent"))
                and number(reported["median_per_second"]) and all(number(rate) for rate in reported["rates"])
                and all(reported[name] == proof[name] for name in
                ("replicas", "bindings", "workers", "concurrent", "rates", "median_per_second")),
                "Trial results disagree with their summaries")
    stages = checked_stages(read, "binding-early", THROUGHPUT_SCALE, installation, measurements)
    return details, criterion, stages, installation


def public_throughput(sha, checkout, read):
    check_checkout(sha, checkout)
    rates = [read(f"binding-rate-{n}.json") for n in (1, 3, 5)]
    details, criterion, stages, _, digest = measured_series(read, rates, checkout)
    return {"report_type": "binding_throughput", "acceptance_complete": False, "head_sha": sha,
            "original_series_sha256": digest,
            "performance_criterion": criterion,
            "measurements": {name: details[name] for name in THROUGHPUT_MEASUREMENTS},
            "topologies": details["topologies"], "saturation": details["saturation"],
            "throughput_authenticated": stages}


def checked_registration_timing(read, load):
    """Rejoin the raw API acknowledgements and the private database inventory."""
    clients = binding_tool("registrations")
    clock = binding_tool("commit-clock")
    start, end = load["start_at_unix_ns"], load["end_at_unix_ns"]
    try:
        proof = read("binding-commit-clock.json")
        margin = clock.validate(proof, start, end)
        receipts = binding_tool("commit-observer").validate_receipts(read("binding-registration-commits.json"))
        reports = [read(f"binding-worker-{n}.json") for n in range(12)]
        reconstructed = clients.merge_reports(reports, clock=proof, receipts=receipts)
    except (ValueError, clients.EvidenceError, KeyError, TypeError, IndexError, AttributeError) as exc:
        raise EvidenceRejected("Incomplete or inconsistent registration receipts") from exc
    require(reconstructed["passed"] and load["run_id"] == read("binding-population.json")["run"]
            and load["worker_count"] == 12 and load["interval_seconds"] == 2 and load["planned_slots"] == 450
            and json.dumps(reconstructed, sort_keys=True, allow_nan=False) == json.dumps(load, sort_keys=True, allow_nan=False),
            "Merged registration report disagrees with private evidence")
    # Compute the interval a second time using the source receipts directly.
    # An unmatched COMMIT can never contribute to the continuity verdict.
    records = {row["slot"]: row for row in receipts}
    invitations = read("binding-invitations.json")
    lower, http_lower = start, start
    maximum, http_maximum = 0, 0
    for row in sorted(load["registrations"], key=lambda r: r["response_received_at_unix_ns"]):
        db = records[row["slot"]]
        sent, ack = row["post_started_at_unix_ns"], row["response_received_at_unix_ns"]
        observed = db["before_commit_ns"]
        require(db["user_id"] == row["user_id"] and db["invited"] is row["invited"]
                and (not db["invited"] or db["user_id"] == invitations[str(row["slot"])])
                and start <= sent <= ack < end and sent - margin <= observed <= ack
                and max(sent, observed - margin) == row["commit_lower_bound_ns"],
                "Registration did not match its database transaction")
        maximum = max(maximum, ack - lower)
        http_maximum = max(http_maximum, ack - http_lower)
        lower, http_lower = max(lower, observed - margin, sent), max(http_lower, sent)
    maximum, http_maximum = max(maximum, end - lower), max(http_maximum, end - http_lower)
    matched = len(load["registrations"])
    summary = {"matched": matched, "uncredited": len(records) - matched,
               "uncertainty_ns": margin, "http_only_bound_ns": http_maximum}
    require(maximum == load["max_commit_gap_upper_bound_ns"] and 0 < maximum < 5_000_000_000
            and maximum <= http_maximum and summary == load["commit_observation"],
            "Registration continuity disagrees with committed transactions")
    return summary


def checked_evidence(read, metrics, rates, database, checkout):
    report, _ = _checked_evidence(read, metrics, rates, database, checkout, performance_diagnostics=False)
    return report


def series_digest(sources):
    canonical = json.dumps(sources, allow_nan=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def measured_series(read, rates, checkout):
    """Fingerprint precisely the inputs used to verify this series in both reports."""
    sources = {f"binding-rate-{size}.json": rate for size, rate in zip((1, 3, 5), rates, strict=True)}

    def measured(name):
        if name not in sources:
            sources[name] = read(name)
        return sources[name]

    result = checked_throughput(measured, rates, checkout)
    return (*result, series_digest(sources))


def _checked_evidence(read, metrics, rates, database, checkout, *, performance_diagnostics):
    """Recompute the rates, cross-check all five stages and export counts only."""
    details, criterion, early, installation, digest = measured_series(read, rates, checkout)
    if not performance_diagnostics:
        try:
            binding_tool("cohort").require_performance(criterion)
        except ValueError as exc:
            raise EvidenceRejected("Performance criterion not met") from exc
    for name in THROUGHPUT_MEASUREMENTS:
        require(metrics[name] == details[name], "Performance summary disagrees with database receipts")
    window, drain = binding_tool("window"), binding_tool("drain")
    counts = checked_stages(read, "binding", SCALE, installation)
    drained = drain.validate_public(read("binding-drained.json"))
    require(drained["initial_pairs"] == metrics["drained"], "Drain disagrees with the frozen inventory")
    observed = window.validate(read("binding-window.json"), metrics, database)
    load = read("binding-load.json")
    start, end = window.bounds(load)
    timing = checked_registration_timing(read, load)
    ready = start + observed["replacement"]["ready_offset_ns"]
    replacement_rights = checked_rights_probe(
        read("binding-probe-replacement.json"), {"authorized_replicas": 3, "revoked_replicas": 3}, ready,
        "Incomplete or inconsistent access evidence after pod replacement", before=end)
    deletion_rights = checked_rights_probe(
        read("binding-delete.json"), {"deleted_bindings": 1, "revoked_replicas": 3}, end,
        "Incomplete or inconsistent access evidence after binding deletion")
    for interval in observed["queue"]["intervals"]:
        first = start + interval["first_offset_ns"]
        last = start + interval["last_offset_ns"]
        require(interval["fresh_registrations"] == sum(
            first < row["post_started_at_unix_ns"] <= row["response_received_at_unix_ns"] < last
            for row in load["registrations"] if row["invited"] is False
        ), "Queue interval disagrees with confirmed registration times")
    report = {"topologies": details["topologies"], "saturation": details["saturation"],
              "original_series_sha256": digest,
              "commit_observation": timing,
              "authenticated": counts, "throughput_authenticated": early, "window": observed, "drain": drained,
              "rights_rechecks": {"after_replacement": replacement_rights, "after_deletion": deletion_rights}}
    return report, criterion


def confirmed_saturation(workspace, checkout, criterion, measured):
    """Every plateau needs the original receipts and all CPU arms, even with a provisional diagnosis."""
    controls = workspace / "binding-cpu"
    plan = controls / "plan.json"
    if not plan.is_file() or (workspace / "private").is_dir():
        return None
    # Load lazily. The CPU validator itself uses checked_throughput above.
    path = Path(__file__).with_name("binding-performance-acceptance.py")
    spec = importlib.util.spec_from_file_location("binding_performance_acceptance", path)
    validator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(validator)
    inputs = [plan, *(controls / arm for arm in validator.ARM_NAMES)]
    outcome, code = validator.acceptance(checkout, workspace, inputs)
    if (code or outcome["original_series_sha256"] != measured["original_series_sha256"]
            or outcome["original_performance_criterion"] != criterion):
        return None
    affected = {key for key, path in measured["saturation"]["median_finishing_paths"].items()
                if path["change_ns"] >= 0}
    if not affected or any(outcome["boundaries"][key]["status"] != "confirmed" for key in affected):
        return None
    return {"original_series_sha256": outcome["original_series_sha256"],
            "plan_sha256": outcome["cpu_control"]["plan_sha256"]}


def main(source, destination, *, throughput=False, performance_diagnostics=False):
    workspace = source if throughput else source.parent

    def read(name):
        return json.loads((workspace / name).read_text(encoding="utf-8"))

    database = metrics = None
    performance_failed = False
    try:
        checkout = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True, stderr=subprocess.DEVNULL).strip()
        if throughput:
            report = public_throughput(os.environ["GITHUB_SHA"], checkout, read)
        else:
            database = read("binding-diagnostics.json")
            metrics = read(source.name)
            rates = [read(f"binding-rate-{n}.json") for n in (1, 3, 5)]
            sha, load = os.environ["GITHUB_SHA"], read("binding-load.json")
            report = _public_report(sha, checkout, metrics, load, rates, database,
                                    performance_diagnostics=performance_diagnostics)
            # Both modes defer the plateau decision to the same full control.
            evidence, criterion = _checked_evidence(read, metrics, rates, database, checkout,
                                                    performance_diagnostics=True)
            report.update(evidence)
            report["oauth_quotas"] = public_quotas(checkout, read("binding-quota.json"))
            performance_failed = not criterion["met"]
            if report["saturation"]["five_vs_three_plateau"]:
                confirmation = confirmed_saturation(workspace, checkout, criterion, report)
                performance_failed = confirmation is None
                if confirmation is not None:
                    report.update(confirmed_saturation=confirmation)
            if performance_failed:
                require(performance_diagnostics, "Performance criterion not met")
                report.update(acceptance_complete=False, performance_criterion=criterion)
        encoded = json.dumps(report, allow_nan=False, sort_keys=True)
        with destination.open("x", encoding="utf-8") as out:
            out.write(encoded + "\n")
        if throughput and not report["performance_criterion"]["met"]:
            print("Binding throughput diagnostics published. AA-11 performance criterion FAILED.", file=sys.stderr)
        if performance_failed:
            print("Active-active diagnostics published. AA-11 performance criterion FAILED.", file=sys.stderr)
            return PERFORMANCE_FAILED
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError, ArithmeticError,
            subprocess.SubprocessError) as exc:
        sys.exit(rejection_message(exc, database, metrics))


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--throughput":
        main(Path(sys.argv[2]), Path(sys.argv[3]), throughput=True)
    elif len(sys.argv) == 4 and sys.argv[1] == "--performance-diagnostics":
        sys.exit(main(Path(sys.argv[2]), Path(sys.argv[3]), performance_diagnostics=True))
    elif len(sys.argv) == 3:
        main(*(Path(arg) for arg in sys.argv[1:]))
    else:
        sys.exit("Active-active evidence requires a source and a destination")
