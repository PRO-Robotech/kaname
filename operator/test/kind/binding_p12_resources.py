# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Replay anonymized P12 resource measurements from one sending and drain window."""

from math import isclose

from binding_p12_verify import _bound, _count, _duration
from binding_probe_resources import ATTEMPT_PHASES, NS, SAMPLE_SECONDS, trial
from binding_probe_stats import _is_clock

ENDPOINT = ("before_ns", "after_ns", "status")
ATTEMPT_COUNTS = ("bindings", "receipts", "attempts", "converged", "deferred", "failed")
PERCENTILES = ("p50_ns", "p95_ns", "p99_ns", "max_ns")
WAITS = ("active_without_wait", "lock", "lwlock", "io")
CONNECTION_COUNTS = ("opened", "active", "idle_in_transaction", *WAITS)
HOST_FIELDS = ("cpus", "busy_cpu_seconds", "idle_cpu_seconds", "iowait_cpu_seconds", "pressure_seconds")


def _require(condition):
    trial.require(condition, "Inconsistent P12 resource evidence")


def _endpoints(value, start, drain, *, independent_clock=False):
    before, after = value["before_ns"], value["after_ns"]
    _require(value["status"] == "observed" and _bound(before) and _bound(after)
             and before[1] <= start < drain <= after[0])
    query = max(edge[1] - edge[0] for edge in (before, after)) / NS
    _require(_duration(value["max_query_seconds"])
             and isclose(value["max_query_seconds"], query, rel_tol=0, abs_tol=1e-9))
    data = {key: measure for key, measure in value.items() if key not in ENDPOINT}
    if independent_clock:
        # The server has its own clock. The local bounds bracket its two reads.
        return dict(data, before_enqueue_seconds=0, after_ack_seconds=0)
    mid_before, mid_after = ((edge[0] + edge[1]) / (2 * NS) for edge in (before, after))
    _require(_duration(value["seconds"])
             and isclose(value["seconds"], mid_after - mid_before, rel_tol=0, abs_tol=1e-9))
    # The producer omits AA-11's runner edge fields. Their coverage has
    # already been checked against the published local endpoint intervals.
    return dict(data, before_runner_enqueue_seconds=0, after_runner_receipts_seconds=0)


def _cpu(cpu, replicas, start, drain):
    trial.exact(cpu, ("kaname", "postgres", "nodes", "host"))
    kaname, postgres, nodes, host = (cpu[key] for key in ("kaname", "postgres", "nodes", "host"))
    _require(type(kaname) is list and len(kaname) == replicas and type(nodes) is list
             and 1 <= len(nodes) <= replicas + 1)

    def validate(sample):
        data = _endpoints(sample, start, drain)
        mean = data.pop("mean_cores")
        trial.validate_cpu(data)
        _require(_duration(mean) and isclose(mean, data["cpu_seconds"] / data["seconds"], rel_tol=1e-9))

    for node in nodes:
        validate(node)
    used = set()
    for pod in [*kaname, postgres]:
        trial.exact(pod, ("node", "cpu"))
        ordinal = pod["node"]
        _require(trial.integer(ordinal, 1) and ordinal <= len(nodes))
        used.add(ordinal)
        parent, child = nodes[ordinal - 1], pod["cpu"]
        validate(child)
        _require(all(parent[key] == child[key] for key in ENDPOINT))
        maximum, effective = parent["effective_cpus"], child["effective_cpus"]
        _require(maximum is None or effective is None or effective <= maximum)
    _require(len(used) == len(nodes))

    if host["status"] == "unavailable":
        trial.exact(host, (*ENDPOINT, "reason"))
        reason = host["reason"]
        before, after = host["before_ns"], host["after_ns"]
        _require(all(edge is None or _bound(edge) for edge in (before, after))
                 and reason in ("missing_endpoint", "window_not_bracketed", "invalid_endpoints"))
        if reason != "missing_endpoint":
            _require(before is not None and after is not None
                     and (before[1] <= start < drain <= after[0]) == (reason == "invalid_endpoints"))
        return
    trial.exact(host, (*ENDPOINT, "seconds", "max_query_seconds", *HOST_FIELDS))
    trial.validate_interval(_endpoints(host, start, drain))
    trial.exact(host["pressure_seconds"], ("cpu_some", "io_some", "io_full"))
    _require(trial.integer(host["cpus"], 1)
             and all(_duration(host[key]) for key in ("busy_cpu_seconds", "idle_cpu_seconds"))
             and all(n is None or _duration(n)
                     for n in (host["iowait_cpu_seconds"], *host["pressure_seconds"].values())))


def _activity_value(value, replicas):
    trial.exact(value, ("connections", "queue"))
    _require(type(value["connections"]) is list)
    seen = set()
    for row in value["connections"]:
        trial.exact(row, ("pod", "pool", *CONNECTION_COUNTS))
        pod, pool = row["pod"], row["pool"]
        _require(_count(pod) and pod <= replicas and pool in (*trial.POOL_NAMES, "migrator", "other")
                 and (pod, pool) not in seen and all(_count(row[key]) for key in CONNECTION_COUNTS)
                 and 0 < row["opened"] and row["active"] + row["idle_in_transaction"] <= row["opened"]
                 and sum(row[key] for key in WAITS) <= row["active"])
        seen.add((pod, pool))
    row = value["queue"]
    counts = ("pending", "ready", "leased", "active_passes")
    trial.exact(row, (*counts, "oldest_seconds"))
    _require(all(_count(row[key]) for key in counts) and row["ready"] + row["leased"] <= row["pending"]
             and (_duration(row["oldest_seconds"]) if row["pending"] else row["oldest_seconds"] is None))


def _activity(activity, postgres, replicas, start, end, drain):
    trial.exact(activity, ("status", "sending_samples", "sample_interval_minimum_seconds",
                           "connection_scope", "pod_attribution", "queue_scope", "samples"))
    samples = activity["samples"]
    _require(activity["status"] == "observed" and activity["sample_interval_minimum_seconds"] == SAMPLE_SECONDS
             and activity["connection_scope"] == "database_client_backends_except_census"
             and activity["pod_attribution"] == "client_address_or_unmapped_ordinal_zero"
             and activity["queue_scope"] == "all_pending_binding_reconciliations"
             and type(samples) is list and len(samples) >= 3)
    sent, previous = 0, 0
    for index, sample in enumerate(samples):
        trial.exact(sample, ("phase", "read_ns", "value"))
        read = sample["read_ns"]
        _require(_bound(read) and previous <= read[0])
        if 1 < index < len(samples) - 1:
            _require(read[0] - previous >= SAMPLE_SECONDS * NS)
        previous = read[1]
        if index in (0, len(samples) - 1):
            phase = "before" if index == 0 else "after"
            _require(sample["value"] is not None and read == postgres[phase + "_ns"])
        elif start <= read[0] <= read[1] <= end:
            phase = "sending"
        elif end <= read[0] <= read[1] <= drain:
            phase = "draining"
        else:
            phase = "boundary"
        _require(sample["phase"] == phase)
        if sample["value"] is not None:
            _activity_value(sample["value"], replicas)
            sent += phase == "sending"
    _require(_count(activity["sending_samples"]) and activity["sending_samples"] == sent and sent > 0)


def _attempts(result, slots, after):
    requested = sum(slot["outcome"] == "verified" for slot in slots)
    fields = ("scope", "requested_bindings", "read_ns", "phases", "status")
    _require(result["scope"] == "acknowledged_reconcile_attempts_for_stage_bindings"
             and _count(result["requested_bindings"]) and result["requested_bindings"] == requested)
    if not requested:
        trial.exact(result, (*fields, *ATTEMPT_COUNTS[:3]))
        _require(result["status"] == "insufficient" and result["read_ns"] is result["phases"] is None
                 and all(_count(result[key]) and result[key] == 0 for key in ATTEMPT_COUNTS[:3]))
        return

    trial.exact(result, (*fields, *ATTEMPT_COUNTS))
    read = result["read_ns"]
    _require(result["status"] == "observed" and _bound(read) and read[0] >= after
             and all(_count(result[key]) for key in ATTEMPT_COUNTS)
             and result["bindings"] == requested <= result["receipts"] and result["attempts"] > 0
             and result["receipts"] == sum(result[key] for key in ATTEMPT_COUNTS[3:]))
    phases = result["phases"]
    trial.exact(phases, (*ATTEMPT_PHASES, "queue_wait", "claim_to_ack"))
    for phase, row in phases.items():
        trial.exact(row, ("samples", *PERCENTILES))
        samples = row["samples"]
        maximum = result["attempts" if phase in ATTEMPT_PHASES else "receipts"]
        values = [row[key] for key in PERCENTILES]
        _require(_count(samples) and samples <= maximum)
        if samples:
            _require(all(_duration(n) for n in values) and values == sorted(values))
            # percentile_disc returns the observation at the corresponding rank.
            ranks = [(samples * p + 99) // 100 for p in (50, 95, 99, 100)]
            _require(len(set(zip(ranks, values))) == len(set(ranks)))
        else:
            _require(all(n is None for n in values))


def _verify(step, replicas):
    _require(type(replicas) is int and replicas in (1, 3, 5))
    resources = step["resources"]
    trial.exact(resources, ("schema", "status", "topology", "window", "cpu", "pools", "postgres",
                            "activity", "reconcile_attempts"))
    _require(_count(resources["schema"]) and resources["schema"] == 1
             and resources["status"] == "observed" and resources["topology"] == "stable")
    window = resources["window"]
    trial.exact(window, ("sending_start_ns", "sending_end_ns", "drain_observed_ns"))
    start, end, drain = (window[key] for key in ("sending_start_ns", "sending_end_ns", "drain_observed_ns"))
    drain_start = step.get("drain_start_ns", end)
    _require(all(_is_clock(t) for t in (start, end, drain_start, drain))
             and start < end <= drain_start <= drain and drain - drain_start <= 90 * NS)

    # Same monotonic clock. Allow roundoff of the elapsed float converted to ms.
    initial_ms = step["debt_start"]["elapsed_ms"]
    final_ms = step["debt_end"]["elapsed_ms"]
    _require(_duration(initial_ms) and initial_ms <= 25_000
             and _duration(final_ms) and final_ms <= (drain - drain_start) / 1_000_000 + 0.001)
    _cpu(resources["cpu"], replicas, start, drain)
    pools = resources["pools"]
    _require(type(pools) is list and len(pools) == replicas)
    for pool in pools:
        trial.validate_pool(_endpoints(pool, start, drain))
    postgres = resources["postgres"]
    trial.validate_pg(_endpoints(postgres, start, drain, independent_clock=True))
    _activity(resources["activity"], postgres, replicas, start, end, drain)
    _attempts(resources["reconcile_attempts"], step["backend"]["slots"], postgres["after_ns"][1])


def verify_resources(step, *, replicas) -> bool:
    """Check all resource evidence after the window's timing and debt replay."""
    try:
        _verify(step, replicas)
        return True
    except (trial.TrialDiagnosticsError, AttributeError, IndexError, KeyError, OverflowError, TypeError, ValueError):
        return False
