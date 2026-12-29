# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Verify P12 resource replay against synthetic output from the resource producer."""

from copy import deepcopy
from importlib import import_module
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
with patch.object(sys, "path", [str(ROOT / "operator/test/kind"), *sys.path]):
    verifier = import_module("binding_p12_resources")
    producer = import_module("binding_probe_resources")

NS = producer.NS
MS = 1_000_000
trial = producer.trial


def resources(replicas, window, *, bindings=1):
    """Return one observed resource window with the given number of verified receipts."""
    start, end, drain = (window[key] for key in ("sending_start_ns", "sending_end_ns", "drain_observed_ns"))
    before, after = (start - 50 * MS, start - 40 * MS), (drain + 20 * MS, drain + 23 * MS)

    def series(left, right, delta):
        a, b = producer.Observation(*before, left), producer.Observation(*after, right)
        return producer.endpoint_series(a, b, start, drain, "stable", delta)

    def cpu(total):
        return (1, dict(usage_usec=total, nr_periods=0, nr_throttled=0, throttled_usec=0),
                dict(cpu_quota_us=None, cpu_period_us=100_000, effective_cpus=2))

    def pool(total):
        series = dict.fromkeys(trial.POOL_COUNTERS, total) | dict(acquire_duration_seconds=total / 10)
        gauges = dict(max_conns=3, total_conns=2, acquired_conns=1, idle_conns=1, constructing_conns=0)
        return 1, {key: series | gauges for key in trial.POOL_NAMES}

    def postgres(at, total):
        return {
            "at": at, "epoch": [1, 2, None], "primary": True, "io_timing": False, "wal_timing": False,
            "application_connection_slots": 125, "db": dict.fromkeys(trial.DB_COUNTERS + trial.DB_TIMES, total),
            "wal": {"epoch": None, **dict.fromkeys(trial.WAL_COUNTERS + trial.WAL_TIMES, total)},
            "io": {name: {"epoch": {}, **dict.fromkeys(trial.IO_COUNTERS + trial.IO_BYTES + trial.IO_TIMES, total)}
                   for name in trial.IO_SOURCES},
        }

    def activity(pending):
        group = dict(pool="primary", opened=2, active=1, idle_in_transaction=0,
                     active_without_wait=1, lock=0, lwlock=0, io=0)
        return {"connections": [dict(group, pod=i) for i in range(1, replicas + 1)],
                "queue": dict(pending=pending, ready=pending, leased=0,
                              oldest_seconds=.1 if pending else None, active_passes=0)}

    midpoint = (start + end) // 2
    activity_report = producer.activity_series(
        producer.Observation(*before, activity(0)), [producer.Observation(midpoint, midpoint + MS, activity(1))],
        producer.Observation(*after, activity(0)), start, end, drain, "stable",
    )
    attempt = dict(scope="acknowledged_reconcile_attempts_for_stage_bindings", requested_bindings=bindings,
                   status="insufficient", read_ns=None, bindings=bindings, receipts=bindings, attempts=bindings,
                   phases=None)
    if bindings:
        attempt.update(status="observed", read_ns=[after[1] + MS, after[1] + 2 * MS],
                       converged=bindings, deferred=0, failed=0,
                       phases={key: dict(samples=bindings, p50_ns=MS, p95_ns=MS, p99_ns=MS, max_ns=MS)
                               for key in (*producer.ATTEMPT_PHASES, "queue_wait", "claim_to_ack")})
    used_cpu = series(cpu(100_000), cpu(300_000), producer.cpu_delta)
    return {
        "schema": 1, "status": "observed", "topology": "stable", "window": window.copy(),
        "cpu": {"kaname": [dict(node=1, cpu=deepcopy(used_cpu)) for _ in range(replicas)],
                "postgres": dict(node=1, cpu=deepcopy(used_cpu)), "nodes": [deepcopy(used_cpu)],
                "host": series(None, None, trial.host_delta)},
        "pools": [series(pool(1), pool(2), trial.pool_delta) for _ in range(replicas)],
        "postgres": series(postgres(1000.0, 10), postgres(1000.0 + (after[0] - before[0]) / NS, 20),
                           producer.postgres_delta),
        "activity": activity_report, "reconcile_attempts": attempt,
    }


def _step(replicas=3, bindings=2, refused=1, *, drain_delay=NS):
    window = dict(sending_start_ns=100 * NS, sending_end_ns=102 * NS, drain_observed_ns=102 * NS + drain_delay)
    return dict(resources=resources(replicas, window, bindings=bindings),
                backend={"slots": [{"outcome": "verified"}] * bindings + [{"outcome": "rejected"}] * refused},
                debt_start={"elapsed_ms": 5.0}, debt_end={"elapsed_ms": 4.0})


class P12ResourcesTest(unittest.TestCase):
    def test_observed_resources_include_a_refusal_without_a_binding_id(self):
        for replicas in (1, 3, 5):
            with self.subTest(replicas=replicas):
                self.assertTrue(verifier.verify_resources(_step(replicas), replicas=replicas))
        self.assertTrue(verifier.verify_resources(_step(bindings=0), replicas=3))

    def test_optional_phase_durations_remain_absent_when_unmeasured(self):
        step = _step(bindings=1)
        phases = step["resources"]["reconcile_attempts"]["phases"]
        phases["epoch_guard"] = dict(samples=0, p50_ns=None, p95_ns=None, p99_ns=None, max_ns=None)
        self.assertTrue(verifier.verify_resources(step, replicas=3))
        phases["epoch_guard"]["p50_ns"] = 0
        self.assertFalse(verifier.verify_resources(step, replicas=3))
        phases["epoch_guard"]["p50_ns"] = None
        phases["lock_wait"]["p50_ns"] = 0
        self.assertFalse(verifier.verify_resources(step, replicas=3))

    def test_status_only_and_inconsistent_aggregate_evidence(self):
        mutations = (
            (("status",), "partial"),
            (("topology",), "changed"),
            (("schema",), True),
            (("cpu", "kaname"), []),
            (("cpu", "postgres", "node"), 2),
            (("cpu", "postgres", "cpu", "after_ns"), [0, 1]),
            (("cpu", "nodes", 0, "mean_cores"), 1),
            (("pools",), []),
            (("pools", 0, "pools", "primary", "after", "acquired_conns"), 10),
            (("postgres", "database"), {}),
            (("postgres", "database", "blk_read_time"), 0),
            (("activity", "sending_samples"), 2),
            (("activity", "samples", 1, "phase"), "draining"),
            (("activity", "samples", 1, "value", "queue", "leased"), 2),
            (("activity", "samples", 1, "value", "connections", 0, "pod"), 4),
            (("reconcile_attempts", "status"), "partial"),
            (("reconcile_attempts", "requested_bindings"), 3),
            (("reconcile_attempts", "converged"), 1),
            (("reconcile_attempts", "phases", "lock_wait", "max_ns"), 0),
        )
        for keys, value in mutations:
            with self.subTest(keys=keys):
                step = _step()
                row = step["resources"]
                for key in keys[:-1]:
                    row = row[key]
                row[keys[-1]] = value
                self.assertFalse(verifier.verify_resources(step, replicas=3))
        self.assertFalse(verifier.verify_resources({"resources": {"status": "observed"}}, replicas=3))

    def test_drain_deadline_is_measured_from_the_published_boundary(self):
        self.assertTrue(verifier.verify_resources(_step(drain_delay=90 * NS), replicas=3))
        late = _step(drain_delay=91 * NS)
        self.assertFalse(verifier.verify_resources(late, replicas=3))
        late["drain_start_ns"] = late["resources"]["window"]["sending_end_ns"] + NS
        self.assertTrue(verifier.verify_resources(late, replicas=3))
        late["drain_start_ns"] -= 1
        self.assertFalse(verifier.verify_resources(late, replicas=3))
        invalid = _step()
        invalid["debt_end"]["elapsed_ms"] = 1_001
        self.assertFalse(verifier.verify_resources(invalid, replicas=3))
        invalid["debt_end"]["elapsed_ms"] = 5
        invalid["debt_start"]["elapsed_ms"] = 25_001
        self.assertFalse(verifier.verify_resources(invalid, replicas=3))


if __name__ == "__main__":
    unittest.main()
