#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Bounded, anonymized resource observations for a measured binding cohort."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from http.client import HTTPException, HTTPSConnection
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import select
import ssl
import subprocess
import tempfile
import threading
import time

POLL_SECONDS = 0.15
COUNTER_LIMIT = (1 << 64) - 1
SOURCES = ("primary", "role_writer", "migrator", "other")
WAITS = ("running", "io", "lwlock", "client", "other_wait", "entry_shared", "entry_exclusive",
         "account", "protocol_shared", "protocol_exclusive", "root_epoch_tuple", "transactionid", "other_lock")
BLOCKERS = ("same_pod", "other_pod", "unmapped", "unresolved")
ACTIVITY_PEAKS = ("open_peak", "active_peak", "idle_in_transaction_peak", "lock_peak")
LOCK_WAITS = WAITS[5:]
WORKER_WAIT_GROUPS = {"locks": LOCK_WAITS, "root_epoch_tuple": ("root_epoch_tuple",),
                      "io": ("io",), "lwlock": ("lwlock",)}
CPU_KEYS = ("usage_usec", "nr_periods", "nr_throttled", "throttled_usec")
DB_COUNTERS = ("xact_commit", "xact_rollback", "sessions", "blks_read", "blks_hit", "temp_files", "temp_bytes",
               "deadlocks", "tup_returned", "tup_fetched", "tup_inserted", "tup_updated", "tup_deleted")
DB_TIMES = ("blk_read_time", "blk_write_time")
WAL_COUNTERS = ("wal_records", "wal_fpi", "wal_bytes", "wal_buffers_full", "wal_write", "wal_sync")
WAL_TIMES = ("wal_write_time", "wal_sync_time")
IO_COUNTERS = ("reads", "writes", "extends", "writebacks", "hits", "evictions", "reuses", "fsyncs")
IO_BYTES = ("read_bytes", "write_bytes", "extend_bytes")
IO_TIMES = ("read_time", "write_time", "writeback_time", "extend_time", "fsync_time")
IO_SOURCES = ("client", "autovacuum", "background", "other")
POOL_NAMES = ("primary", "role_writer")
POOL_GAUGES = ("acquired_conns", "idle_conns", "total_conns", "max_conns", "constructing_conns")
POOL_COUNTERS = ("acquire_total", "empty_acquire_total", "canceled_acquire_total", "acquire_duration_seconds")
# corelib v1.17 calls this series "wait" but reads pgx AcquireDuration(),
# which includes every successful acquisition, including immediate ones.
METRIC_POOL_COUNTERS = {"acquire_wait_seconds_total": "acquire_duration_seconds"}
METRIC_POOL_NAMES = {"primary": "primary", "role-writer": "role_writer"}


class TrialDiagnosticsError(Exception):
    """An observation is missing or contradicts the measured trial."""


def require(condition, message):
    if not condition:
        raise TrialDiagnosticsError(message)


def number(value, minimum=0):
    if type(value) is int:
        return integer(value, minimum)
    return type(value) is float and math.isfinite(value) and value >= minimum


def integer(value, minimum=0):
    return type(value) is int and minimum <= value <= COUNTER_LIMIT


def exact(value, names):
    require(type(value) is dict and set(value) == set(names), "Unexpected trial observation fields")


def delta(before, after):
    require(number(before) and number(after) and after >= before, "Trial counter reset or missing counter")
    return after - before


def interval(before, after, edges=None):
    seconds = after[0] - before[0]
    require(number(seconds) and seconds > 0, "Invalid resource clock interval")
    value = {"seconds": seconds, "max_query_seconds": max(before[1], after[1])}
    if edges is not None:
        value.update(before_runner_enqueue_seconds=edges[0] - before[0],
                     after_runner_receipts_seconds=after[0] - edges[1])
    return value


def boundary(measure):
    begin = time.monotonic()
    value = measure()
    end = time.monotonic()
    return (begin + end) / 2, end - begin, value


def observation_time_left(deadline):
    if deadline is None:
        return None
    remaining = deadline - time.monotonic()
    require(remaining > 0, "Trial resource observation exceeded its admission deadline")
    return remaining


def run(args):
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=15, check=False)
        require(result.returncode == 0, "Kind resource command failed")
        return result.stdout
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        raise TrialDiagnosticsError("Kind resource command unavailable") from None


def parse_json(raw):
    try:
        return json.loads(raw)
    except (ValueError, UnicodeError):
        raise TrialDiagnosticsError("Invalid trial observation encoding") from None


def close_process(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=2)
    for stream in (process.stdin, process.stdout):
        if stream:
            stream.close()


def json_fields(fields):
    return ", ".join(f"'{field}',{field}" for field in fields)


def io_total(field):
    return f"sum({field}) AS {field}"


# Each row retains the reset epochs of its component series privately so that
# unsigned delta arithmetic cannot mistake a counter reset for new activity.
PG_SNAPSHOT = f"""
WITH io AS (
    SELECT CASE backend_type WHEN 'client backend' THEN 'client'
              WHEN 'autovacuum worker' THEN 'autovacuum'
              WHEN 'background writer' THEN 'background'
              WHEN 'checkpointer' THEN 'background' ELSE 'other' END AS source,
           jsonb_object_agg(jsonb_build_array(backend_type,object,context)::text,stats_reset) AS epoch,
           {', '.join(io_total(field) for field in IO_COUNTERS + IO_TIMES)},
           sum(reads::numeric*op_bytes) AS read_bytes, sum(writes::numeric*op_bytes) AS write_bytes,
           sum(extends::numeric*op_bytes) AS extend_bytes
      FROM pg_stat_io GROUP BY 1
)
SELECT json_build_object(
    'at',extract(epoch FROM statement_timestamp()),
    'epoch',json_build_array(pg_postmaster_start_time(),datid,stats_reset),
    'primary',NOT pg_is_in_recovery(),
    'io_timing',current_setting('track_io_timing')='on',
    'wal_timing',current_setting('track_wal_io_timing')='on',
    'application_connection_slots',current_setting('max_connections')::int
        -current_setting('superuser_reserved_connections')::int-current_setting('reserved_connections')::int,
    'db',json_build_object({json_fields(DB_COUNTERS + DB_TIMES)}),
    'wal',(SELECT json_build_object('epoch',stats_reset,{json_fields(WAL_COUNTERS + WAL_TIMES)}) FROM pg_stat_wal),
    'io',(SELECT json_object_agg(source,json_build_object('epoch',epoch,
                  {json_fields(IO_COUNTERS + IO_BYTES + IO_TIMES)})) FROM io)
) FROM pg_stat_database WHERE datname=current_database();
"""


def wait_sql(addresses):
    ready = ",".join(f"('{ip}'::inet,{i})" for i, ip in enumerate(addresses, 1))
    return f"""
WITH ready(address,pod) AS (VALUES {ready}),
    sessions AS MATERIALIZED (
        SELECT pid,coalesce(pod,0) AS pod,
               CASE usename WHEN 'kaname_runtime' THEN 'primary'
                   WHEN 'kaname_role_writer' THEN 'role_writer'
                   WHEN 'kaname_migrator' THEN 'migrator' ELSE 'other' END AS source,
               state,wait_event_type
        FROM pg_stat_activity a LEFT JOIN ready ON a.client_addr=ready.address
        WHERE a.datname=current_database() AND a.backend_type='client backend' AND a.pid<>pg_backend_pid()
    ),
    waiting AS MATERIALIZED (
        SELECT pid FROM sessions WHERE state='active' AND wait_event_type='Lock'
    ),
    wait_locks AS MATERIALIZED (
        SELECT pid,locktype,mode,classid,objid,objsubid,relation,page,tuple
        FROM pg_locks WHERE NOT granted AND EXISTS (SELECT 1 FROM waiting) AND pid IN (SELECT pid FROM waiting)
    ),
    root AS (
        SELECT split_part(trim(both '()' from ctid::text),',',1)::int AS page,
               split_part(trim(both '()' from ctid::text),',',2)::int AS tuple
        FROM kaname.authority_binding_epoch WHERE scope='' AND EXISTS (SELECT 1 FROM wait_locks WHERE locktype='tuple')
    ),
    classified AS MATERIALIZED (
        SELECT s.*, CASE
              WHEN s.state IS DISTINCT FROM 'active' THEN NULL
              WHEN s.wait_event_type IS NULL THEN 'running'
              WHEN s.wait_event_type='IO' THEN 'io'
              WHEN s.wait_event_type='LWLock' THEN 'lwlock'
              WHEN s.wait_event_type='Client' THEN 'client'
              WHEN s.wait_event_type<>'Lock' THEN 'other_wait'
              WHEN l.locktype='advisory' AND l.objsubid=2 AND l.objid=0
                  AND l.classid=1262569283::oid AND l.mode='ShareLock' THEN 'entry_shared'
              WHEN l.locktype='advisory' AND l.objsubid=2 AND l.objid=0
                  AND l.classid=1262569283::oid AND l.mode='ExclusiveLock' THEN 'entry_exclusive'
              WHEN l.locktype='advisory' AND l.objsubid=2 AND l.classid=1262569281::oid THEN 'account'
              WHEN l.locktype='advisory' AND l.objsubid=2 AND l.objid=0
                  AND l.classid=1262569292::oid AND l.mode='ShareLock' THEN 'protocol_shared'
              WHEN l.locktype='advisory' AND l.objsubid=2 AND l.objid=0
                  AND l.classid=1262569292::oid AND l.mode='ExclusiveLock' THEN 'protocol_exclusive'
              WHEN l.locktype='tuple' AND l.relation='kaname.authority_binding_epoch'::regclass
                  AND l.page=r.page AND l.tuple=r.tuple THEN 'root_epoch_tuple'
              WHEN l.locktype='transactionid' THEN 'transactionid' ELSE 'other_lock' END AS category
        FROM sessions s LEFT JOIN wait_locks l USING (pid) LEFT JOIN root r ON true
    ),
    links AS (
        SELECT a.pod,a.source,a.category,CASE
            WHEN blocker.pid IS NULL OR blocker.pid=0 THEN 'unresolved'
            WHEN a.pod<>0 AND b.pod=a.pod THEN 'same_pod'
            WHEN a.pod<>0 AND b.pod<>0 THEN 'other_pod' ELSE 'unmapped' END AS blocker
        FROM (SELECT * FROM classified WHERE state='active' AND wait_event_type='Lock') a
        LEFT JOIN LATERAL (SELECT DISTINCT pid FROM unnest(pg_blocking_pids(a.pid)) p(pid)) blocker ON true
        LEFT JOIN sessions b ON blocker.pid=b.pid
    )
SELECT json_build_object('at',extract(epoch FROM statement_timestamp()),
    'groups',coalesce((SELECT json_agg(json_build_array(pod,source,category,opened,active,idle_in_transaction))
                       FROM (SELECT pod,source,category,count(*) AS opened,count(*) FILTER(WHERE state='active') AS active,
                                    count(*) FILTER(WHERE state LIKE 'idle in transaction%') AS idle_in_transaction
                             FROM classified GROUP BY pod,source,category) counts),'[]'::json),
    'links',coalesce((SELECT json_agg(json_build_array(pod,source,category,blocker,connections))
                      FROM (SELECT pod,source,category,blocker,count(*) AS connections FROM links GROUP BY 1,2,3,4) counts),'[]'::json));
"""


class Observer:
    def __init__(self, command):
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, bufsize=0)
        self.pending = b""

    def query(self, sql, *, deadline=None):
        timeout = time.monotonic() + 6
        if deadline is not None:
            timeout = min(timeout, deadline)
        observation_time_left(timeout)
        try:
            command = memoryview(sql.encode("utf8") + b"\n")
            while command:
                written = self.process.stdin.write(command)
                require(written, "PostgreSQL observer command was not sent")
                command = command[written:]
            while b"\n" not in self.pending:
                remaining = timeout - time.monotonic()
                require(remaining > 0 and select.select([self.process.stdout], [], [], remaining)[0],
                        "PostgreSQL observer exceeded its deadline")
                chunk = os.read(self.process.stdout.fileno(), 65536)
                require(chunk and len(self.pending) < 2**20, "PostgreSQL observer response unavailable")
                self.pending += chunk
        except (OSError, ValueError):
            raise TrialDiagnosticsError("PostgreSQL observer connection lost") from None
        line, self.pending = self.pending.split(b"\n", 1)
        observation_time_left(deadline)
        return parse_json(line)

    def close(self):
        close_process(self.process)


def worker_wait_load(groups, samples):
    """Use the same denominator for trials of different lengths and pod counts."""
    active = [group["sources"] for group in groups if group["pod"] != 0
              and any(group["sources"][kind]["active_peak"] for kind in ("primary", "role_writer"))]
    if not active:
        return None
    counts = {name: sum(row[source]["observations"][kind] for row in active
                        for source in ("primary", "role_writer") for kind in categories)
              for name, categories in WORKER_WAIT_GROUPS.items()}
    return {"active_worker_pods": len(active), "connection_observations": counts,
            "connections_per_sample": {name: count / samples for name, count in counts.items()}}


def wait_summary(samples, begin, end, replicas):
    require(number(begin, 1) and number(end, begin) and end > begin, "Invalid PostgreSQL trial boundaries")
    times = [row[2]["at"] for row in samples]
    require(all(number(at, 1) for at in times) and all(a < b for a, b in zip(times, times[1:])),
            "PostgreSQL observer clock changed")
    inside = [row[2] for row in samples if begin <= row[2]["at"] <= end]
    peaks = dict.fromkeys(ACTIVITY_PEAKS, 0)
    groups = [{"pod": pod, "sources": {source: {
        **peaks,
        "observations": {key: 0 for key in WAITS}, "peak": {key: 0 for key in WAITS},
        "blocker_observations": {wait: {relation: 0 for relation in BLOCKERS} for wait in LOCK_WAITS},
    } for source in SOURCES}} for pod in range(replicas + 1)]
    for sample in inside:
        counts = {}
        seen = set()
        for pod, source, category, opened, active, idle in sample["groups"]:
            key = pod, source, category
            require(integer(pod) and pod <= replicas and source in SOURCES and key not in seen
                    and all(integer(value) for value in (opened, active, idle))
                    and active + idle <= opened and ((category in WAITS and active == opened)
                                                    or (category is None and active == 0)),
                    "Invalid PostgreSQL activity sample")
            seen.add(key)
            group = groups[pod]["sources"][source]
            totals = counts.setdefault((pod, source), [0, 0, 0, 0])
            totals[0] += opened
            totals[1] += active
            totals[2] += idle
            totals[3] += active if category in LOCK_WAITS else 0
            if category is not None:
                group["observations"][category] += active
                group["peak"][category] = max(group["peak"][category], active)
        for i, key in enumerate(ACTIVITY_PEAKS):
            peaks[key] = max(peaks[key], sum(values[i] for values in counts.values()))
        for (pod, source), values in counts.items():
            group = groups[pod]["sources"][source]
            for key, value in zip(ACTIVITY_PEAKS, values):
                group[key] = max(group[key], value)
        seen.clear()
        for pod, source, wait, relation, count in sample["links"]:
            key = pod, source, wait, relation
            require(integer(pod) and pod <= replicas and source in SOURCES and wait in LOCK_WAITS
                    and relation in BLOCKERS and key not in seen and integer(count, 1),
                    "Invalid PostgreSQL blocking sample")
            seen.add(key)
            groups[pod]["sources"][source]["blocker_observations"][wait][relation] += count
    edges = [begin] + [s["at"] for s in inside] + [end]
    return {
        "status": "observed" if inside else "insufficient",
        "requests": len(samples), "samples": len(inside),
        "seconds": end - begin, "max_query_seconds": max((s[1] for s in samples), default=0),
        "query_seconds": sum(s[1] for s in samples),
        "leading_gap_seconds": edges[1] - begin, "trailing_gap_seconds": end - edges[-2],
        "max_gap_seconds": max(b - a for a, b in zip(edges, edges[1:])),
        "pod_attribution": "client_address", "cohort_attribution": "unavailable", "root_epoch_attribution": "tuple_only",
        "target_interval_seconds": POLL_SECONDS,
        "groups": groups if inside else None, "activity_peaks": peaks if inside else None,
        "worker_wait_load": worker_wait_load(groups, len(inside)),
    }


def pg_delta(before, after, begin, end):
    a, b = before[2], after[2]
    require(a["primary"] is True and b["primary"] is True and a["epoch"] == b["epoch"]
            and a["wal"]["epoch"] == b["wal"]["epoch"]
            and a["io_timing"] == b["io_timing"] and a["wal_timing"] == b["wal_timing"]
            and a["application_connection_slots"] == b["application_connection_slots"]
            and a["at"] <= begin < end <= b["at"], "PostgreSQL changed or its snapshots do not bracket the cohort")
    exact(a["io"], IO_SOURCES)
    exact(b["io"], IO_SOURCES)
    require(all(a["io"][key]["epoch"] == b["io"][key]["epoch"] for key in IO_SOURCES),
            "PostgreSQL I/O counter reset")
    return {
        "seconds": b["at"] - a["at"], "before_enqueue_seconds": begin - a["at"],
        "after_ack_seconds": b["at"] - end, "max_query_seconds": max(before[1], after[1]),
        "statistics": "eventually_consistent", "database_scope": "includes_observer",
        "io_scope": "cluster", "wal_scope": "cluster", "timing_unit": "milliseconds",
        "application_connection_slots": a["application_connection_slots"],
        "io_timing": "enabled" if a["io_timing"] else "disabled",
        "wal_timing": "enabled" if a["wal_timing"] else "disabled",
        "database": {key: delta(a["db"][key], b["db"][key]) if key in DB_COUNTERS or a["io_timing"]
                     else None for key in DB_COUNTERS + DB_TIMES},
        "wal": {key: delta(a["wal"][key], b["wal"][key]) if key in WAL_COUNTERS or a["wal_timing"]
                else None for key in WAL_COUNTERS + WAL_TIMES},
        "io": {name: {key: (None if a["io"][name][key] is None and b["io"][name][key] is None
                           or key in IO_TIMES and not a["io_timing"] else
                           delta(a["io"][name][key], b["io"][name][key]))
                      for key in IO_COUNTERS + IO_BYTES + IO_TIMES} for name in IO_SOURCES},
    }


def parse_pool_metrics(body):
    pools = {name: {} for name in POOL_NAMES}
    epoch = None
    for line in body.splitlines():
        if line.startswith("process_start_time_seconds "):
            require(epoch is None, "Duplicate process observation")
            epoch = float(line.split()[1])
        match = re.fullmatch(r'kaname_db_pool_([a-z_]+)\{pool="(primary|role-writer)"\}\s+(\S+)', line)
        if match:
            metric = METRIC_POOL_COUNTERS.get(match[1], match[1])
            if metric not in POOL_GAUGES + POOL_COUNTERS:
                continue
            pool = pools[METRIC_POOL_NAMES[match[2]]]
            require(metric not in pool, "Duplicate pool series")
            value = float(match[3])
            seconds = metric == "acquire_duration_seconds"
            require(number(value) and (seconds or value.is_integer()), "Invalid pool series measurement")
            pool[metric] = value if seconds else int(value)
    require(number(epoch, 1), "Missing process observation")
    for pool in pools.values():
        exact(pool, POOL_COUNTERS + POOL_GAUGES)
        require(pool["acquired_conns"] + pool["idle_conns"] + pool["constructing_conns"] == pool["total_conns"]
                and 0 < pool["max_conns"] and pool["total_conns"] <= pool["max_conns"]
                and pool["empty_acquire_total"] <= pool["acquire_total"],
                "Pool series disagree at the observation boundary")
    return epoch, pools


def pool_delta(before, after, edges=None):
    epoch_a, left = before[2]
    epoch_b, right = after[2]
    require(epoch_a == epoch_b, "Kaname process changed during the trial")
    observations = {}
    for name in POOL_NAMES:
        a, b = left[name], right[name]
        require(a["max_conns"] == b["max_conns"], "Pool capacity changed during the trial")
        observations[name] = {
            "before": {key: a[key] for key in POOL_GAUGES},
            "after": {key: b[key] for key in POOL_GAUGES},
            "delta": {key: delta(a[key], b[key]) for key in POOL_COUNTERS},
        }
    return {**interval(before, after, edges), "gauge_scope": "endpoints_only",
            "current_waiters": "unavailable", "new_connections": "unavailable",
            "wait_duration": "unavailable", "pools": observations}


# Probe all containers and the parent Kind cgroup on one node in one exec.
# Directory paths are read from that node's own cgroup namespace.
CGROUP_PROBE = r"""
set -eu
for d; do
  inode=$(stat -c %i "$d")
  printf '%s|' "$inode"
  tr '\n' ' ' < "$d/cpu.stat"
  printf '|'
  if test -r "$d/cpu.max"; then tr '\n' ' ' < "$d/cpu.max"; fi
  printf '|'
  if test -r "$d/cpuset.cpus.effective"; then tr '\n' ' ' < "$d/cpuset.cpus.effective"; fi
  printf '\n'
done
"""


def cpuset_count(specification):
    if not specification:
        return None
    ranges = [tuple(map(int, token.split("-"))) for token in specification.split(",")
              if re.fullmatch(r"[0-9]+(?:-[0-9]+)?", token)]
    require(len(ranges) == len(specification.split(",")), "Invalid effective CPU set")
    previous = -1
    total = 0
    for item in ranges:
        first, last = item[0], item[-1]
        require(previous < first <= last, "Overlapping or invalid effective CPU set")
        previous = last
        total += last - first + 1
    return total


def parse_cgroup(line):
    ident, stats, maximum, cpus = line.split("|")
    require(ident.isascii() and ident.isdigit(), "Missing cgroup identity")
    parts = stats.split()
    require(len(parts) == len(set(parts[::2])) * 2, "Duplicate or invalid cgroup field")
    readings = {key: int(value) for key, value in zip(parts[::2], parts[1::2]) if key in CPU_KEYS}
    require("usage_usec" in readings and (len(readings) == 1 or set(readings) == set(CPU_KEYS)),
            "Incomplete cgroup CPU counters")
    quota, period = maximum.split() if maximum.strip() else (None, None)
    bounds = {"cpu_quota_us": None if quota in (None, "max") else int(quota),
              "cpu_period_us": None if period is None else int(period), "effective_cpus": cpuset_count(cpus.strip())}
    return (int(ident), cpus.strip()), readings, bounds


def cgroup_delta(before, after, edges=None):
    ident_a, readings_a, limits_a = before[2]
    ident_b, readings_b, limits_b = after[2]
    require(ident_a == ident_b and limits_a == limits_b and set(readings_a) == set(readings_b),
            "Cgroup identity or resource limits changed during the trial")
    if "nr_periods" in readings_a:
        throttling = {key: delta(readings_a[key], readings_b[key]) for key in CPU_KEYS[1:]}
    else:
        throttling = None
    return {
        **interval(before, after, edges), **limits_a,
        "cpu_seconds": delta(readings_a["usage_usec"], readings_b["usage_usec"]) / 1_000_000,
        "throttling": throttling,
    }


def host_probe():
    stat = Path("/proc/stat").read_text(encoding="ascii").splitlines()
    aggregate = [int(value) for value in stat[0].split()[1:9]]
    require(len(aggregate) == 8, "Incomplete host CPU counters")
    cpus = sum(bool(re.match(r"^cpu[0-9]+\s", line)) for line in stat)
    pressure = {}
    for resource in ("cpu", "io"):
        path = Path("/proc/pressure") / resource
        try:
            lines = path.read_text(encoding="ascii").splitlines()
        except (FileNotFoundError, PermissionError):
            lines = []
        for line in lines:
            match = re.fullmatch(r"(some|full) .+ total=([0-9]+)", line)
            if match and not (resource == "cpu" and match[1] == "full"):
                pressure[f"{resource}_{match[1]}"] = int(match[2])
    return cpus, os.sysconf("SC_CLK_TCK"), aggregate, pressure


def host_delta(before, after, edges=None):
    if before[2] is None or after[2] is None:
        require(before[2] is None and after[2] is None, "Host resource source changed during the trial")
        return {"status": "unavailable"}
    a, b = before[2], after[2]
    require(a[:2] == b[:2] and set(a[3]) == set(b[3]), "Host CPU configuration changed")
    # Linux /proc/stat can decrease iowait on some conditions.
    ticks = [delta(start, end) if i != 4 or end >= start else None
             for i, (start, end) in enumerate(zip(a[2], b[2]))]
    return {
        **interval(before, after, edges), "status": "observed", "cpus": a[0],
        "busy_cpu_seconds": sum(ticks[i] for i in (0, 1, 2, 5, 6, 7)) / a[1],
        "idle_cpu_seconds": ticks[3] / a[1], "iowait_cpu_seconds": None if ticks[4] is None else ticks[4] / a[1],
        "pressure_seconds": {name: delta(a[3][name], b[3][name]) / 1_000_000 if name in a[3] else None
                             for name in ("cpu_some", "io_some", "io_full")},
    }


def node_cgroup(node, pid):
    data = run(["docker", "exec", node, "cat", f"/proc/{pid}/cgroup"]).strip()
    require(re.fullmatch(r"0::/[a-zA-Z0-9_.:/-]*", data)
            and not ({".", ".."} & set(data.split("/"))), "Missing cgroup v2 coordinates")
    return Path("/sys/fs/cgroup" + data[3:])


class TrialDiagnostics:
    """Collect exactly one resource report for each explicit start/finish pair."""

    def __init__(self, installation, pods):
        self.installation = installation
        self.pods = sorted(pods)
        self.uids = pods
        self.stack = ExitStack()
        self.before = None
        self.thread = None

    def __enter__(self):
        try:
            self.setup()
            return self
        except (OSError, subprocess.TimeoutExpired, KeyError, ValueError, TypeError, IndexError):
            self.stack.close()
            raise TrialDiagnosticsError("Could not initialize the Kind trial observer") from None
        except BaseException:
            self.stack.close()
            raise

    def __exit__(self, *_exc):
        self.stack.close()

    def pod_specs(self):
        primary = self.installation.k("get", "cluster.postgresql.cnpg.io/kaname-pg",
                                      "-o", "jsonpath={.status.currentPrimary}")
        require(re.fullmatch(r"kaname-pg-[0-9]+", primary), "CNPG primary unavailable")
        require(all(re.fullmatch(r"kaname-api-[a-z0-9]+-[a-z0-9]+", name) for name in self.pods),
                "Invalid API topology")
        names = [*self.pods, primary]
        items = parse_json(self.installation.k("get", "pod", *names, "-o", "json"))["items"]
        by_name = {item["metadata"]["name"]: item for item in items}
        require(set(by_name) == set(names) and len(items) == len(names), "Incomplete trial topology")
        result = []
        for name in names:
            pod = by_name[name]
            container = "postgres" if name == primary else "kaname"
            statuses = [row for row in pod["status"]["containerStatuses"] if row["name"] == container]
            require(len(statuses) == 1 and statuses[0]["ready"]
                    and not pod["metadata"].get("deletionTimestamp"),
                    "Trial container unavailable")
            uid = pod["metadata"]["uid"]
            require(name == primary or uid == self.uids[name], "Ready API pod changed")
            match = re.fullmatch(r"containerd://([a-f0-9]{64})", statuses[0]["containerID"])
            require(match is not None, "Unsupported trial container runtime")
            result.append((name, uid, pod["spec"]["nodeName"], match[1],
                           str(ipaddress.ip_address(pod["status"]["podIP"]))))
        return result

    def setup(self):
        self.specs = self.pod_specs()
        primary = self.specs[-1][0]
        command = self.installation.database_command().copy()
        require(command[command.index("-i") + 1] == primary, "Database observer is on a different CNPG primary")
        env = command.index("env")
        command[env + 1:env + 2] = [
            "PGOPTIONS=-c statement_timeout=4000 -c default_transaction_read_only=on",
            "PGAPPNAME=kaname-aa11-observer",
        ]
        self.observer = Observer(command)
        self.stack.callback(self.observer.close)
        self.sql = wait_sql([spec[4] for spec in self.specs[:-1]])

        cluster = os.environ["KANAME_KIND_CLUSTER"]
        self.nodes = sorted({spec[2] for spec in self.specs})
        available = set(run(["kind", "get", "nodes", "--name", cluster]).splitlines())
        require(set(self.nodes) <= available and all(re.fullmatch(r"[a-z0-9-]+", node) for node in self.nodes),
                "Trial cgroup nodes are outside the Kind cluster")
        self.node_paths = {}
        for node in self.nodes:
            base = node_cgroup(node, 1)
            if base.name == "init.scope":
                base = base.parent
            self.node_paths[node] = [base]
        self.placements = []
        for _name, _uid, node, container, _address in self.specs:
            instance = parse_json(run(["docker", "exec", node, "crictl", "inspect", container]))
            pid = instance["info"]["pid"]
            require(integer(pid, 1), "Missing Kind container process")
            path = node_cgroup(node, pid)
            paths = self.node_paths[node]
            require(paths[0] in path.parents and container in path.name, "Missing Kind container cgroup")
            self.placements.append((node, len(paths)))
            paths.append(path)

        boot_id = Path("/proc/sys/kernel/random/boot_id")
        self.local_host = (boot_id.is_file() and Path("/proc/stat").is_file() and
                           all(run(["docker", "exec", node, "cat", str(boot_id)]).strip() ==
                               boot_id.read_text(encoding="ascii").strip() for node in self.nodes))
        context = ssl.create_default_context(cafile=self.installation.work / "binding-pki" / "ca.crt")
        self.metrics = [self.forward(name, context) for name in self.pods]
        self.executor = self.stack.enter_context(ThreadPoolExecutor(max_workers=len(self.nodes) + len(self.pods) + 2))
        self.stack.callback(self.stop_sampling)
        self.stop = threading.Event()

    def forward(self, name, context):
        with tempfile.TemporaryFile() as log:
            process = subprocess.Popen(
                [*self.installation.kubectl, "port-forward", "--address", "127.0.0.1", f"pod/{name}", ":9095"],
                stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
            )
            self.stack.callback(close_process, process)
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline and process.poll() is None:
                port = re.search(rb"^Forwarding from 127\.0\.0\.1:([0-9]+) -> 9095$", os.pread(log.fileno(), 4096, 0),
                                 re.MULTILINE)
                if port:
                    connection = HTTPSConnection("localhost", int(port[1]), context=context, timeout=5)
                    self.stack.callback(connection.close)
                    return connection
                time.sleep(0.05)
        raise TrialDiagnosticsError("Could not open the private metrics listener")

    @staticmethod
    def scrape(connection):
        connection.request("GET", "/metrics")
        with connection.getresponse() as response:
            body = response.read(2**20 + 1)
            require(response.status == 200 and len(body) <= 2**20, "Metrics response unavailable")
        return parse_pool_metrics(body.decode("utf8"))

    def read_node(self, node, paths):
        lines = run(["docker", "exec", node, "sh", "-c", CGROUP_PROBE, "sh", *paths]).splitlines()
        require(len(lines) == len(paths), "Incomplete Kind cgroup snapshot")
        return [parse_cgroup(line) for line in lines]

    def snapshot(self, *, final=False, deadline=None):
        cpu = {node: self.executor.submit(boundary, lambda n=node, p=paths: self.read_node(n, p))
               for node, paths in self.node_paths.items()}
        pools = [self.executor.submit(boundary, lambda c=connection: self.scrape(c)) for connection in self.metrics]
        host = self.executor.submit(boundary, host_probe if self.local_host else lambda: None)
        if final:
            self.stop_sampling()
            require(not self.sampling_failed, "PostgreSQL activity sampling failed")
        pg = boundary(lambda: self.observer.query(PG_SNAPSHOT, deadline=deadline))
        return ({node: sample.result(timeout=observation_time_left(deadline)) for node, sample in cpu.items()},
                [p.result(timeout=observation_time_left(deadline)) for p in pools],
                host.result(timeout=observation_time_left(deadline)), pg)

    def sample_waits(self):
        try:
            while not self.stop.is_set():
                start = time.monotonic()
                self.samples.append(boundary(lambda: self.observer.query(self.sql)))
                self.stop.wait(max(0, POLL_SECONDS - (time.monotonic() - start)))
        except (TrialDiagnosticsError, OSError, ValueError, TypeError, KeyError, IndexError):
            self.sampling_failed = True

    def start(self, *, deadline):
        require(self.before is None and self.thread is None, "Trial resource measurement already started")
        try:
            observation_time_left(deadline)
            self.before = self.snapshot(deadline=deadline)
            self.samples = [boundary(lambda: self.observer.query(self.sql, deadline=deadline))]
            self.sampling_failed = False
            observation_time_left(deadline)
            self.stop.clear()
            self.thread = threading.Thread(target=self.sample_waits, daemon=True)
            self.thread.start()
            self.runner_released = time.monotonic()
        except (OSError, HTTPException, ValueError, TypeError, KeyError, IndexError):
            raise TrialDiagnosticsError("Could not collect the first trial resource boundary") from None

    def stop_sampling(self):
        if self.thread is not None:
            self.stop.set()
            self.thread.join(timeout=7)
            require(not self.thread.is_alive(), "PostgreSQL observer did not stop")
            self.thread = None

    def discard_unenqueued(self):
        require(self.before is not None and self.thread is not None, "Trial resource measurement did not start")
        self.stop_sampling()
        require(not self.sampling_failed, "PostgreSQL activity sampling failed")
        self.before = None
        self.samples = []

    def finish(self, enqueued_at, last_ack_at):
        require(self.before is not None and self.thread is not None, "Trial resource measurement did not start")
        edges = self.runner_released, time.monotonic()
        try:
            before_cpu, before_pools, before_host, before_pg = self.before
            after_cpu, after_pools, after_host, after_pg = self.snapshot(final=True)
            require(self.pod_specs() == self.specs, "Trial pod or container identity changed")
            def cpu_for(node, index):
                a, b = before_cpu[node], after_cpu[node]
                return cgroup_delta((*a[:2], a[2][index]), (*b[:2], b[2][index]), edges)

            placements = [{"node": self.nodes.index(node) + 1, "cpu": cpu_for(node, index)}
                          for node, index in self.placements]
            report = {
                "schema": 1,
                "cpu": {"kaname": placements[:-1], "postgres": placements[-1],
                        "nodes": [cpu_for(node, 0) for node in self.nodes], "host": host_delta(before_host, after_host, edges)},
                "postgres": pg_delta(before_pg, after_pg, enqueued_at, last_ack_at),
                "waits": wait_summary(self.samples, enqueued_at, last_ack_at, len(self.pods)),
                "pools": [pool_delta(a, b, edges) for a, b in zip(before_pools, after_pools)],
            }
            validate_trial_diagnostics(report, len(self.pods))
            self.before = None
            return report
        except (OSError, HTTPException, ValueError, TypeError, KeyError, IndexError):
            raise TrialDiagnosticsError("Could not collect the final trial resource boundary") from None


def validate_interval(value):
    require(number(value["seconds"]) and value["seconds"] > 0 and number(value["max_query_seconds"]),
            "Invalid trial resource timing")


RUNNER_EDGES = ("before_runner_enqueue_seconds", "after_runner_receipts_seconds")


def validate_resource_interval(value):
    validate_interval(value)
    require(all(number(value[key]) for key in RUNNER_EDGES)
            and sum(value[key] for key in RUNNER_EDGES) < value["seconds"],
            "Resource samples do not bracket the runner requests")


def validate_cpu(value):
    exact(value, ("seconds", "max_query_seconds", "cpu_quota_us", "cpu_period_us", "effective_cpus",
                  "cpu_seconds", "throttling") + RUNNER_EDGES)
    validate_resource_interval(value)
    require(number(value["cpu_seconds"])
            and (value["cpu_quota_us"] is None or integer(value["cpu_quota_us"], 1))
            and (value["cpu_period_us"] is None or integer(value["cpu_period_us"], 1))
            and (value["cpu_quota_us"] is None or value["cpu_period_us"] is not None)
            and (value["effective_cpus"] is None or integer(value["effective_cpus"], 1)),
            "Invalid cgroup CPU observation")
    throttling = value["throttling"]
    if throttling is not None:
        exact(throttling, CPU_KEYS[1:])
        require(all(integer(n) for n in throttling.values()) and throttling["nr_throttled"] <= throttling["nr_periods"],
                "Invalid cgroup throttling observation")
    else:
        require(value["cpu_quota_us"] is None, "Throttling counters missing for a quota-limited cgroup")


def validate_pool(value):
    exact(value, ("seconds", "max_query_seconds", "gauge_scope", "current_waiters", "new_connections",
                  "wait_duration", "pools") + RUNNER_EDGES)
    validate_resource_interval(value)
    require(value["gauge_scope"] == "endpoints_only"
            and value["current_waiters"] == value["new_connections"] == value["wait_duration"] == "unavailable", "Invalid pool observation scope")
    exact(value["pools"], POOL_NAMES)
    for pool in value["pools"].values():
        exact(pool, ("before", "after", "delta"))
        for edge in ("before", "after"):
            gauge = pool[edge]
            exact(gauge, POOL_GAUGES)
            require(all(integer(n) for n in gauge.values()) and integer(gauge["max_conns"], 1)
                    and gauge["total_conns"] == sum(gauge[key] for key in
                                                    ("acquired_conns", "idle_conns", "constructing_conns"))
                    and gauge["total_conns"] <= gauge["max_conns"], "Invalid pool size")
        require(pool["before"]["max_conns"] == pool["after"]["max_conns"], "Pool capacity differs across the trial")
        counters = pool["delta"]
        exact(counters, POOL_COUNTERS)
        require(all(integer(counters[key]) for key in POOL_COUNTERS[:-1]) and number(counters[POOL_COUNTERS[-1]])
                and counters["empty_acquire_total"] <= counters["acquire_total"],
                "Invalid pool counter delta")


def validate_pg(value):
    exact(value, ("seconds", "before_enqueue_seconds", "after_ack_seconds", "max_query_seconds",
                  "statistics", "database_scope", "io_scope", "wal_scope", "timing_unit",
                  "application_connection_slots", "io_timing", "wal_timing", "database", "wal", "io"))
    validate_interval(value)
    require(value["statistics"] == "eventually_consistent" and value["database_scope"] == "includes_observer"
            and value["io_scope"] == value["wal_scope"] == "cluster" and value["timing_unit"] == "milliseconds"
            and integer(value["application_connection_slots"], 1)
            and value["io_timing"] in ("enabled", "disabled") and value["wal_timing"] in ("enabled", "disabled")
            and number(value["before_enqueue_seconds"]) and number(value["after_ack_seconds"])
            and value["seconds"] > value["before_enqueue_seconds"] + value["after_ack_seconds"],
            "Invalid PostgreSQL statistics boundaries")
    for category, counts, durations, timing in (
        ("database", DB_COUNTERS, DB_TIMES, "io_timing"), ("wal", WAL_COUNTERS, WAL_TIMES, "wal_timing"),
    ):
        row = value[category]
        exact(row, counts + durations)
        require(all(integer(row[key]) for key in counts), "Invalid PostgreSQL counter delta")
        require(all(number(row[key]) if value[timing] == "enabled" else row[key] is None for key in durations),
                "Invalid PostgreSQL timer availability")
    exact(value["io"], IO_SOURCES)
    for name, row in value["io"].items():
        exact(row, IO_COUNTERS + IO_BYTES + IO_TIMES)
        require(all(row[key] is None or integer(row[key]) for key in IO_COUNTERS + IO_BYTES),
                "Invalid PostgreSQL I/O counter delta")
        for operation in ("read", "write", "extend"):
            require((row[operation + "_bytes"] is None) == (row[operation + "s"] is None),
                    "PostgreSQL reported I/O operations without byte measurements")
        for key, counter in zip(IO_TIMES, ("reads", "writes", "writebacks", "extends", "fsyncs")):
            present = value["io_timing"] == "enabled" and row[counter] is not None
            require(number(row[key]) if present else row[key] is None, "Invalid PostgreSQL I/O timer")
        if name == "client":
            require(all(integer(row[key]) for key in ("reads", "writes", "read_bytes", "write_bytes")),
                    "Missing PostgreSQL client I/O measurements")


def validate_activity_peaks(row):
    require(all(integer(row[key]) for key in ACTIVITY_PEAKS)
            and max(row["active_peak"], row["idle_in_transaction_peak"]) <= row["open_peak"]
            and row["lock_peak"] <= row["active_peak"], "Invalid PostgreSQL activity peaks")


def validate_waits(value, replicas):
    exact(value, ("status", "requests", "samples", "seconds", "max_query_seconds", "query_seconds",
                  "leading_gap_seconds", "trailing_gap_seconds", "max_gap_seconds",
                  "pod_attribution", "cohort_attribution", "root_epoch_attribution", "target_interval_seconds",
                  "groups", "activity_peaks", "worker_wait_load"))
    validate_interval(value)
    samples = value["samples"]
    require(integer(samples) and integer(value["requests"], 1) and samples <= value["requests"]
            and value["pod_attribution"] == "client_address"
            and value["cohort_attribution"] == "unavailable" and value["root_epoch_attribution"] == "tuple_only"
            and value["target_interval_seconds"] == POLL_SECONDS
            and value["max_query_seconds"] > 0 and number(value["query_seconds"], value["max_query_seconds"])
            and value["query_seconds"] <= value["requests"] * value["max_query_seconds"] + 1e-9
            and all(number(value[key]) and value[key] <= value["seconds"] + 1e-9
                    for key in ("leading_gap_seconds", "trailing_gap_seconds", "max_gap_seconds"))
            and max(value["leading_gap_seconds"], value["trailing_gap_seconds"]) <= value["max_gap_seconds"]
            and value["max_gap_seconds"] * (samples + 1) + 1e-9 >= value["seconds"],
            "Invalid PostgreSQL wait sampling coverage")
    if not samples:
        require(value["status"] == "insufficient"
                and value["groups"] is value["activity_peaks"] is value["worker_wait_load"] is None,
                "No samples support the stated PostgreSQL wait observations")
        return
    require(value["status"] == "observed" and type(value["groups"]) is list
            and len(value["groups"]) == replicas + 1, "Missing PostgreSQL wait attribution groups")
    peaks = value["activity_peaks"]
    exact(peaks, ACTIVITY_PEAKS)
    validate_activity_peaks(peaks)
    for pod, group in enumerate(value["groups"]):
        exact(group, ("pod", "sources"))
        require(integer(group["pod"]) and group["pod"] == pod, "Invalid PostgreSQL pod ordinal")
        exact(group["sources"], SOURCES)
        for row in group["sources"].values():
            exact(row, ACTIVITY_PEAKS + ("observations", "peak", "blocker_observations"))
            validate_activity_peaks(row)
            require(all(row[key] <= peaks[key] for key in ACTIVITY_PEAKS), "PostgreSQL source exceeds its total peak")
            exact(row["observations"], WAITS)
            exact(row["peak"], WAITS)
            exact(row["blocker_observations"], LOCK_WAITS)
            for key in WAITS:
                count, peak = row["observations"][key], row["peak"][key]
                require(integer(peak) and integer(count) and peak <= count <= peak * samples
                        and peak <= (row["lock_peak"] if key in LOCK_WAITS else row["active_peak"]),
                        "Invalid PostgreSQL wait count")
            require(row["active_peak"] <= sum(row["observations"].values()) <= row["active_peak"] * samples
                    and row["lock_peak"] <= sum(row["observations"][key] for key in LOCK_WAITS)
                    <= row["lock_peak"] * samples, "Invalid PostgreSQL wait partition")
            for key, links in row["blocker_observations"].items():
                exact(links, BLOCKERS)
                require(all(integer(n) for n in links.values()) and sum(links.values()) >= row["observations"][key]
                        and (row["observations"][key] > 0 or sum(links.values()) == 0)
                        and (pod > 0 or links["same_pod"] == links["other_pod"] == 0),
                        "Invalid PostgreSQL blocker attribution")
    expected = worker_wait_load(value["groups"], samples)
    load = value["worker_wait_load"]
    if expected is None:
        require(load is None, "No mapped worker activity supports the stated wait load")
        return
    exact(load, expected)
    exact(load["connection_observations"], WORKER_WAIT_GROUPS)
    exact(load["connections_per_sample"], WORKER_WAIT_GROUPS)
    require(integer(load["active_worker_pods"], 1)
            and all(integer(n) for n in load["connection_observations"].values())
            and all(number(n) for n in load["connections_per_sample"].values())
            and load == expected, "PostgreSQL wait load disagrees with observed worker activity")


def validate_trial_diagnostics(report, replicas):
    """Reject incomplete, inconsistent, or non-anonymized resource evidence."""
    require(integer(replicas) and replicas in (1, 3, 5), "Invalid trial topology size")
    exact(report, ("schema", "cpu", "postgres", "waits", "pools"))
    require(integer(report["schema"], 1) and report["schema"] == 1, "Unsupported trial observation schema")
    cpu = report["cpu"]
    exact(cpu, ("kaname", "postgres", "nodes", "host"))
    require(type(cpu["kaname"]) is list and len(cpu["kaname"]) == replicas
            and type(cpu["nodes"]) is list and 1 <= len(cpu["nodes"]) <= replicas + 1,
            "Wrong number of trial resource observations")
    for sample in cpu["nodes"]:
        validate_cpu(sample)
    placements = [*cpu["kaname"], cpu["postgres"]]
    for placement in placements:
        exact(placement, ("node", "cpu"))
        require(integer(placement["node"], 1) and placement["node"] <= len(cpu["nodes"]), "Invalid Kind node ordinal")
        validate_cpu(placement["cpu"])
        child_cpus = placement["cpu"]["effective_cpus"]
        parent_cpus = cpu["nodes"][placement["node"] - 1]["effective_cpus"]
        require(child_cpus is None or parent_cpus is None or child_cpus <= parent_cpus,
                "Container CPU set exceeds its Kind node")
    require({entry["node"] for entry in placements} == set(range(1, len(cpu["nodes"]) + 1)), "Unused Kind node ordinal")
    host = cpu["host"]
    require(type(host) is dict, "Invalid host resource observation")
    if host.get("status") == "observed":
        exact(host, ("status", "seconds", "max_query_seconds", "cpus", "busy_cpu_seconds", "idle_cpu_seconds",
                     "iowait_cpu_seconds", "pressure_seconds") + RUNNER_EDGES)
        validate_resource_interval(host)
        require(integer(host["cpus"], 1) and number(host["busy_cpu_seconds"]) and number(host["idle_cpu_seconds"])
                and (host["iowait_cpu_seconds"] is None or number(host["iowait_cpu_seconds"])),
                "Invalid host CPU measurement")
        exact(host["pressure_seconds"], ("cpu_some", "io_some", "io_full"))
        require(all(n is None or number(n) for n in host["pressure_seconds"].values()), "Invalid host pressure measurement")
    else:
        exact(host, ("status",))
        require(host["status"] == "unavailable", "Invalid host resource status")
    validate_pg(report["postgres"])
    validate_waits(report["waits"], replicas)
    pg = report["postgres"]
    require(math.isclose(report["waits"]["seconds"], pg["seconds"] - pg["before_enqueue_seconds"]
                         - pg["after_ack_seconds"], rel_tol=1e-9, abs_tol=1e-9),
            "PostgreSQL resource and wait observations cover different trials")
    require(type(report["pools"]) is list and len(report["pools"]) == replicas,
            "Wrong number of pool observations")
    for value in report["pools"]:
        validate_pool(value)
