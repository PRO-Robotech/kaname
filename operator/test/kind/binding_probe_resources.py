# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Resource observations for one open-loop POST stage on the isolated own stand."""

from concurrent.futures import TimeoutError
from http.client import HTTPException
import importlib.util
import ipaddress
from pathlib import Path
import re
import subprocess
import threading
import time
from typing import NamedTuple


def load_trial():
    spec = importlib.util.spec_from_file_location("binding_trial", Path(__file__).with_name("binding-trial.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


trial = load_trial()
ProbeResourcesError = trial.TrialDiagnosticsError
NS = 1_000_000_000
# At 32 offers/s a full 15-pair window lasts 469 ms. Keep multiple
# chances for an entire read to land in it, on the existing psql session.
SAMPLE_SECONDS = 0.125
SAMPLE_TIMEOUT_SECONDS = 1
BINDING_ID = re.compile(r"acb[a-z0-9]{17}")
ATTEMPT_PHASES = {
    "lock_wait": "attempt->'lock_wait_ns'",
    "lock_hold": "attempt->'lock_hold_ns'",
    "primary_acquire": "attempt#>'{staged,primary_acquire_ns}'",
    "rr_capture": "attempt#>'{staged,rr_capture_ns}'",
    "rr_verify": "attempt#>'{staged,rr_verify_ns}'",
    "epoch_guard": "attempt#>'{staged,epoch_guard_ns}'",
}
OBSERVATION_ERRORS = (ProbeResourcesError, OSError, subprocess.SubprocessError, HTTPException,
                      ValueError, TypeError, KeyError, IndexError)


def activity_sql(addresses):
    pods = ", ".join(f"('{ipaddress.ip_address(address)}'::inet,{i})" for i, address in enumerate(addresses, 1))
    # The pending predicate matches the existing partial index. Census rows
    # contain only aggregate counts and fixed labels.
    return f"""
WITH pods(address,pod) AS (VALUES {pods}),
connections AS (
    SELECT coalesce(pod,0) AS pod,
           CASE usename WHEN 'kaname_runtime' THEN 'primary'
                        WHEN 'kaname_role_writer' THEN 'role_writer'
                        WHEN 'kaname_migrator' THEN 'migrator' ELSE 'other' END AS pool,
           count(*) AS opened,
           count(*) FILTER (WHERE state='active') AS active,
           count(*) FILTER (WHERE state LIKE 'idle in transaction%') AS idle_in_transaction,
           count(*) FILTER (WHERE state='active' AND wait_event_type IS NULL) AS active_without_wait,
           count(*) FILTER (WHERE state='active' AND wait_event_type='Lock') AS lock,
           count(*) FILTER (WHERE state='active' AND wait_event_type='LWLock') AS lwlock,
           count(*) FILTER (WHERE state='active' AND wait_event_type='IO') AS io
    FROM pg_stat_activity LEFT JOIN pods ON client_addr=address
    WHERE datname=current_database() AND backend_type='client backend'
      AND pid<>pg_backend_pid()
    GROUP BY 1,2
)
SELECT json_build_object(
    'connections',(SELECT coalesce(json_agg(row_to_json(c) ORDER BY pod,pool),'[]'::json) FROM connections c),
    'queue',(SELECT json_build_object(
        'pending',count(*),
        'ready',count(*) FILTER (WHERE available_at<=statement_timestamp()
                                 AND (lease_until IS NULL OR lease_until<=statement_timestamp())),
        'leased',count(*) FILTER (WHERE lease_until>statement_timestamp()),
        'oldest_seconds',CASE WHEN min(queued_at) IS NOT NULL
                         THEN greatest(0,extract(epoch FROM statement_timestamp()-min(queued_at))) END,
        'active_passes',(SELECT count(*) FROM kaname.binding_reconcile_schedule
                         WHERE pass_id IS NOT NULL AND finished_at IS NULL))
      FROM kaname.binding_reconcile_work WHERE completed<requested))
"""


def attempt_sql(binding_ids, before_at, after_at):
    trial.require(all(type(key) is str and BINDING_ID.fullmatch(key) for key in binding_ids)
                  and len(set(binding_ids)) == len(binding_ids), "Invalid measured binding IDs")
    trial.require(trial.number(before_at, 1) and trial.number(after_at, before_at),
                  "Invalid reconcile observation window")
    keys = ", ".join(f"'{key}'" for key in binding_ids)
    phases = ", ".join(f"('{name}',{field})" for name, field in ATTEMPT_PHASES.items())
    names = ", ".join(f"('{name}')" for name in (*ATTEMPT_PHASES, "queue_wait", "claim_to_ack"))
    # Only new binding IDs from verified POST receipts enter this post-drain read.
    # A missing phase stays null and does not enter the distribution.
    return f"""
WITH receipts AS MATERIALIZED (
    SELECT binding_id,attempts,queued_at,claimed_at,finished_at,outcome
    FROM kaname.binding_reconcile_observation
    WHERE binding_id IN ({keys})
      AND finished_at BETWEEN to_timestamp({before_at}) AND to_timestamp({after_at})
), attempts AS MATERIALIZED (
    SELECT attempt FROM receipts CROSS JOIN LATERAL jsonb_array_elements(attempts) AS a(attempt)
), phases AS (
    SELECT name, CASE WHEN jsonb_typeof(duration)='number' THEN duration::numeric END AS ns
    FROM attempts CROSS JOIN LATERAL (VALUES {phases}) AS p(name,duration)
    UNION ALL
    SELECT name, CASE WHEN elapsed >= interval '0' THEN extract(epoch FROM elapsed) * 1000000000 END
    FROM receipts CROSS JOIN LATERAL (VALUES ('queue_wait', claimed_at-queued_at),
                                           ('claim_to_ack', finished_at-claimed_at)) AS timings(name, elapsed)
), distribution AS (
    SELECT name,count(ns) AS samples,
           percentile_disc(0.50) WITHIN GROUP (ORDER BY ns) AS p50_ns,
           percentile_disc(0.95) WITHIN GROUP (ORDER BY ns) AS p95_ns,
           percentile_disc(0.99) WITHIN GROUP (ORDER BY ns) AS p99_ns,
           max(ns) AS max_ns
    FROM (VALUES {names}) AS known(name) LEFT JOIN phases USING (name)
    GROUP BY name
)
SELECT json_build_object(
    'bindings',(SELECT count(DISTINCT binding_id) FROM receipts),
    'receipts',(SELECT count(*) FROM receipts),
    'converged',(SELECT count(*) FROM receipts WHERE outcome='converged'),
    'deferred',(SELECT count(*) FROM receipts WHERE outcome='deferred'),
    'failed',(SELECT count(*) FROM receipts WHERE outcome='failed'),
    'attempts',(SELECT count(*) FROM attempts),
    'phases',(SELECT json_object_agg(name,to_jsonb(d)-'name') FROM distribution d));
"""


class Observation(NamedTuple):
    start_ns: int
    end_ns: int
    value: object

    def trial_boundary(self):
        return ((self.start_ns + self.end_ns) / (2 * NS), (self.end_ns - self.start_ns) / NS, self.value)


def observe(read):
    start = time.monotonic_ns()
    try:
        value = read()
    except OBSERVATION_ERRORS:
        value = None
    return Observation(start, time.monotonic_ns(), value)


def bounds(sample):
    return None if sample is None else [sample.start_ns, sample.end_ns]


def endpoint_series(before, after, start_ns, drain_ns, topology, measure):
    report = {"before_ns": bounds(before), "after_ns": bounds(after)}
    if topology != "stable":
        return dict(report, status="unavailable", reason="unverified_topology")
    if before is None or after is None or before.value is None or after.value is None:
        return dict(report, status="unavailable", reason="missing_endpoint")
    if not before.end_ns <= start_ns < drain_ns <= after.start_ns:
        return dict(report, status="unavailable", reason="window_not_bracketed")
    try:
        values = measure(before.trial_boundary(), after.trial_boundary())
    except OBSERVATION_ERRORS:
        return dict(report, status="unavailable", reason="invalid_endpoints")
    return {**report, "status": "observed", **values}


def cpu_delta(before, after):
    result = trial.cgroup_delta(before, after)
    return dict(result, mean_cores=result["cpu_seconds"] / result["seconds"])


def postgres_delta(before, after):
    # The server's statement timestamps define the statistics span. Runner
    # coverage uses the local request intervals and its separate clock.
    result = trial.pg_delta(before, after, before[2]["at"], after[2]["at"])
    del result["before_enqueue_seconds"], result["after_ack_seconds"]
    return result


def read_scheduled(future, deadline):
    timeout = None if deadline is None else max(0, deadline - time.monotonic())
    try:
        sample = future.result(timeout=timeout)
    except TimeoutError:
        future.cancel()
        return None
    if deadline is not None and sample.end_ns / NS > deadline:
        return sample._replace(value=None)
    return sample


def activity_series(before, samples, after, start_ns, end_ns, drain_ns, topology):
    records = []
    load_samples = 0
    for edge, sample in [("before", before), *((None, p) for p in samples), ("after", after)]:
        if sample is None:
            continue
        phase = edge
        if phase is None:
            if start_ns <= sample.start_ns <= sample.end_ns <= end_ns:
                phase = "sending"
            elif end_ns <= sample.start_ns <= sample.end_ns <= drain_ns:
                phase = "draining"
            else:
                phase = "boundary"
        value = sample.value
        observed = (type(value) is dict and type(value.get("connections")) is list
                    and type(value.get("queue")) is dict and topology == "stable")
        if observed and phase == "sending":
            load_samples += 1
        records.append({"phase": phase, "read_ns": bounds(sample), "value": value if observed else None})
    return {
        "status": "observed" if load_samples else "insufficient",
        "sending_samples": load_samples,
        "sample_interval_minimum_seconds": SAMPLE_SECONDS,
        "connection_scope": "database_client_backends_except_census",
        "pod_attribution": "client_address_or_unmapped_ordinal_zero",
        "queue_scope": "all_pending_binding_reconciliations",
        "samples": records,
    }


class ProbeResources(trial.TrialDiagnostics):
    """Reuse the isolated Kind diagnostics and sample outside timed HTTP paths.

    Enter once per verified topology. Start before sending and finish after
    draining. The runner supplies the sending window in monotonic nanoseconds.
    """

    def setup(self):
        super().setup()
        self.activity_sql = activity_sql([spec[4] for spec in self.specs[:-1]])
        self.endpoint_sql = f"""
WITH snapshot(stats) AS ({trial.PG_SNAPSHOT.strip().removesuffix(';')})
SELECT json_build_object('stats',stats,'activity',({self.activity_sql})) FROM snapshot;
"""
        self.database_available = True
        self.pool_reads = [None] * len(self.metrics)

    def database_read(self, sql, *, deadline):
        if not self.database_available:
            return None
        sample = observe(lambda: self.observer.query(sql, deadline=deadline))
        # A timed-out psql may still deliver its previous response.
        if sample.value is None:
            self.database_available = False
        return sample

    def sample_activity(self):
        while not self.stop.wait(SAMPLE_SECONDS):
            sample = self.database_read(self.activity_sql + ";", deadline=time.monotonic() + SAMPLE_TIMEOUT_SECONDS)
            self.samples.append(sample)
            if not self.database_available:
                return

    def pool_boundary(self, index, connection):
        previous = self.pool_reads[index]
        if previous is not None and not previous.done():
            return None

        def scrape():
            sample = observe(lambda: self.scrape(connection))
            if sample.value is None:
                connection.close()
            return sample

        self.pool_reads[index] = self.executor.submit(scrape)
        return self.pool_reads[index]

    def edge_snapshot(self, deadline):
        cpu = {node: self.executor.submit(observe, lambda n=node, p=paths: self.read_node(n, p))
               for node, paths in self.node_paths.items()}
        pools = [self.pool_boundary(index, connection) for index, connection in enumerate(self.metrics)]
        host = self.executor.submit(observe, trial.host_probe) if self.local_host else None
        database = self.database_read(self.endpoint_sql, deadline=deadline)
        return (
            {node: read_scheduled(future, deadline) for node, future in cpu.items()},
            [read_scheduled(future, deadline) if future is not None else None for future in pools],
            read_scheduled(host, deadline) if host is not None else None,
            database,
        )

    def start(self, *, deadline=None):
        trial.require(self.before is None and self.thread is None, "Resource stage already started")
        trial.observation_time_left(deadline)
        self.before = self.edge_snapshot(deadline)
        self.samples = []
        self.stop.clear()
        self.thread = threading.Thread(target=self.sample_activity, daemon=True)
        self.thread.start()

    def observe_pod_specs(self):
        # Installation adapters have their own exceptions for failed Kind commands.
        try:
            return self.pod_specs()
        except Exception:
            return None

    def reconcile_attempts(self, binding_ids, before, after, topology, deadline):
        result = {"scope": "acknowledged_reconcile_attempts_for_stage_bindings",
                  "requested_bindings": len(binding_ids), "read_ns": None,
                  "bindings": None, "receipts": None, "attempts": None, "phases": None}
        if not binding_ids:
            return dict(result, status="insufficient", bindings=0, receipts=0, attempts=0)
        if (topology != "stable" or before is None or after is None
                or before.value is None or after.value is None):
            return dict(result, status="unavailable")
        sample = self.database_read(attempt_sql(binding_ids, before.value["at"], after.value["at"]), deadline=deadline)
        result["read_ns"] = bounds(sample)
        if sample is None or sample.value is None:
            return dict(result, status="unavailable")
        result.update(sample.value)
        status = "insufficient"
        if result["attempts"]:
            status = "observed" if result["bindings"] == len(binding_ids) else "partial"
        return dict(result, status=status)

    def finish(self, start_ns, end_ns, *, deadline=None, binding_ids=()):
        drain_ns = time.monotonic_ns()
        trial.require(self.before is not None and self.thread is not None, "Resource stage has not started")
        trial.require(type(start_ns) is int and type(end_ns) is int and 0 <= start_ns < end_ns <= drain_ns,
                      "Invalid resource stage window")
        self.stop_sampling()
        before_cpu, before_pools, before_host, before_pg = self.before
        self.before = None
        after_cpu, after_pools, after_host, after_pg = self.edge_snapshot(deadline)
        identity = read_scheduled(self.executor.submit(observe, self.observe_pod_specs), deadline)
        topology = "unavailable"
        if identity is not None and identity.value is not None:
            topology = "stable" if identity.value == self.specs else "changed"

        def series(before, after, measure):
            return endpoint_series(before, after, start_ns, drain_ns, topology, measure)

        def pick(sample, key):
            if sample is None or sample.value is None:
                return sample
            value = sample.value
            return sample._replace(value=value.get(key) if isinstance(value, dict) else value[key])

        def cpu_for(node, index):
            return series(pick(before_cpu[node], index), pick(after_cpu[node], index), cpu_delta)

        placements = [{"node": self.nodes.index(node) + 1, "cpu": cpu_for(node, index)}
                      for node, index in self.placements]
        nodes = [cpu_for(node, 0) for node in self.nodes]
        pools = [series(before, after, trial.pool_delta) for before, after in zip(before_pools, after_pools, strict=True)]
        before_stats, after_stats = pick(before_pg, "stats"), pick(after_pg, "stats")
        postgres = series(before_stats, after_stats, postgres_delta)
        attempts = self.reconcile_attempts(binding_ids, before_stats, after_stats, topology, deadline)
        activity = activity_series(pick(before_pg, "activity"), self.samples, pick(after_pg, "activity"),
                                   start_ns, end_ns, drain_ns, topology)
        required_statuses = [*(p["cpu"]["status"] for p in placements), *(n["status"] for n in nodes),
                             *(p["status"] for p in pools), postgres["status"], activity["status"]]
        if binding_ids:
            required_statuses.append(attempts["status"])
        status = "observed" if all(s == "observed" for s in required_statuses) else "partial"
        return {
            "schema": 1,
            "status": status if topology == "stable" else "unavailable",
            "topology": topology,
            "window": {"sending_start_ns": start_ns, "sending_end_ns": end_ns, "drain_observed_ns": drain_ns},
            "cpu": {"kaname": placements[:-1], "postgres": placements[-1], "nodes": nodes,
                    "host": series(before_host, after_host, trial.host_delta)},
            "pools": pools,
            "postgres": postgres,
            "activity": activity,
            "reconcile_attempts": attempts,
        }
