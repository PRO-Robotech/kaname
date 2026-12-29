#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Measure one finite, open-loop series of real direct project grants per topology."""

import argparse
from contextlib import ExitStack
from importlib import import_module
import json
import os
from pathlib import Path
import sys
import tempfile
import time

from binding_probe_db import Monitor
from binding_probe_fixture import Endpoints, cleanup, prepare
from binding_probe_http import run_http
from binding_probe_resources import ProbeResources
from binding_probe_stats import NS, measure_step

session = import_module("session-active")
active = session.active
TOPOLOGIES = (1, 3, 5)
RATES = (.25, 1, 2, 4, 8, 16, 32)
# Fifteen independent project/reader pairs. Reuse the exact same requests
# after verified removal, including when switching the number of replicas.
PAIRS = 15
LIMITS = {"commit": {"binding": 80}, "materialization": {"ledger": 200, "access": 200}}
REPEATS = 2


class InvalidProbe(Exception):
    """A structural failure, with an intentionally bounded diagnostic."""


def require(value, reason):
    if not value:
        raise InvalidProbe(reason)


def outcome(step, dimension):
    """A late ledger need not hide a good commit. A missing effect proves neither."""
    if step["status"] == "invalid" or step["stop"]:
        return "unknown"
    outcomes = step["outcomes"]
    if outcomes["failed_rows"] or outcomes["rejected"] or outcomes["missing_rows"] or outcomes["unsent"]:
        return "failed"
    offered = step["stages"]["offered"]["observed"]
    if outcomes["same_subject"] != offered or step["stages"]["confirmed"]["observed"] != offered:
        return "unknown"
    for name, cutoff in LIMITS[dimension].items():
        counts = step["latencies"][name]["thresholds_ms"][str(cutoff)]
        if counts["over"]:
            return "failed"
        if counts["within"] != offered:
            return "unknown"
    return "passed"


def boundaries(steps):
    """Report sampled brackets, never extrapolate a database capacity."""
    limits = {}
    for dimension in (*LIMITS, "joint"):
        passed = []
        failed = None
        uncertain = None
        for rate in RATES:
            batch = [step for step in steps if step["rate"] == rate]
            if not batch:
                break
            statuses = [step["status"] if dimension == "joint" else outcome(step, dimension) for step in batch]
            if "failed" in statuses:
                failed = rate
                break
            if statuses != ["passed"] * REPEATS:
                uncertain = rate
                break
            passed.append(rate)
        limits[dimension] = {
            "last_passed_rps": passed[-1] if passed else None,
            "first_failed_rps": failed,
            "first_unresolved_rps": uncertain,
            "bounded": bool(passed and failed is not None),
        }
    return limits


def safe_to_revoke(rows, size):
    return (len(rows) == size and all("start" not in row or row.get("rejected") is True
                                      or row.get("settled") is True for row in rows))


def sample(site, endpoints, fronts, entries, resources, rate):
    """Read receipts and DB visibility on the same monotonic clock, then revoke."""
    receipts = []
    rows = []
    observed = None
    step = None
    try:
        with Monitor(site, entries) as monitor:
            start, rows = run_http(endpoints, fronts, entries, rate, receipt_ids=receipts,
                                   before_send=lambda: resources.start(deadline=time.monotonic() + 15))
            end = start + round(len(entries) * NS / rate)
            # The last response may arrive before the end of the offered window.
            after_replies = time.monotonic_ns()
            time.sleep(max(0, (end - after_replies) / NS))
            drain_started = time.monotonic_ns()
            monitor.drain(rows, timeout=90)
            drain_ms = (time.monotonic_ns() - drain_started) / 1e6
        observed = monitor.observations
        ids_match = (len(receipts) == len(entries) and receipts == observed.binding_ids
                     and all(bool(identifier) == ("receipt" in row) for identifier, row in zip(receipts, rows)))
        ids = [identifier for identifier in receipts if identifier] if ids_match else []
        telemetry = resources.finish(start, end, deadline=time.monotonic() + 20, binding_ids=ids)
        step = measure_step(rate=rate, window_start_ns=start, rows=rows, states=observed.states,
                            replicas=len(fronts), offered=len(entries), monitor_ok=not monitor.error and ids_match)
        confirmed = []
        for index, row in enumerate(rows):
            if "receipt" not in row:
                continue
            state = {}
            if (index < len(receipts) and index < len(observed.binding_ids) and receipts[index]
                    and receipts[index] == observed.binding_ids[index]):
                state = observed.states[index]
            confirmed.append(state)
        # Additive diagnostics in binding_creation schema v1. The verdict
        # still uses the original monitor, receipt and timing checks.
        observation = {
            "interruption": monitor.observation_error,
            "stop_error": monitor.stop_error,
            "drain_ms": drain_ms,
            "snapshot_after_replies": observed.previous is not None and observed.previous >= after_replies,
            "confirmed_without_ledger": sum("ledger" not in state for state in confirmed),
            "confirmed_without_object": sum("object" not in state for state in confirmed),
        }
        step.update({"rate": rate, "monitor_samples": observed.count,
                     "max_query_ms": observed.max_query_ns / 1e6, "receipt_ids_match": ids_match,
                     "observation": observation, "resources": telemetry})
        if telemetry["topology"] != "stable" or not all(
                row["route"] == index % len(fronts) for index, row in enumerate(rows)):
            step.update({"status": "invalid", "pass": False, "stop": True, "reason": "topology"})
        if monitor.error:
            step["reason"] = monitor.error
        elif not ids_match:
            step["reason"] = "receipt_mismatch"
    finally:
        if safe_to_revoke(rows, len(entries)):
            revoked = cleanup(fronts[0], entries)
            if step is not None:
                step["revoked"] = revoked
                if observed is None or revoked != sum(bool(value) for value in observed.binding_ids):
                    step.update({"status": "invalid", "pass": False, "stop": True, "reason": "cleanup_count"})
        elif step is not None:
            step.update({"status": "invalid", "pass": False, "stop": True, "reason": "unsettled"})
    return step


def run_topology(report, measure, rates=None):
    """Replay the single-pod grid on peers, stopping immediately on missing proof."""
    steps = report["measurements"]
    for rate in RATES if rates is None else rates:
        for repeat in range(REPEATS):
            # At the floor keep one offer per replica even for five pods and
            # stay below the idle lifetime of the prewarmed HTTP connections.
            step = measure(rate, 10 if rate == .25 else PAIRS)
            step["repeat"] = repeat + 1
            steps.append(step)
            report["limits"] = boundaries(steps)
            print(f"AA-11 pods={report['replicas']} rps={rate} repeat={repeat + 1} status={step['status']}",
                  file=sys.stderr, flush=True)
            if step["stop"]:
                return False
        if rates is None and all(report["limits"][key]["first_failed_rps"] is not None for key in LIMITS):
            break
    return True


def environment(path, pod, forwarding, pki):
    return Endpoints(path, {
        "ownRestBaseUrl": pod.port("rest"),
        "iamRegistryTokenBaseUrl": pod.port("issuance"),
        "loginLaneBaseUrl": pod.port("lane"),
        "standMailboxUrl": forwarding.open("service/kaname-ci-mail", 8025),
    }, pki)


def run(site, path, report):
    pki = site.work / "binding-pki"
    require(all((pki / key).is_file() for key in ("ca.crt", "edge.crt", "edge.key")), "pki")
    os.environ["no_proxy"] = "localhost,127.0.0.1," + os.environ.get("no_proxy", "")
    revision = report["head_sha"]
    previous = 1
    rates = None
    entries = None
    product = None
    site.wait_ready(1)
    try:
        for count in TOPOLOGIES:
            baseline = site.scale_baseline(previous)
            pods = site.scale(previous, count)
            active.verify_scale(previous, count, baseline, (site.ready_revision, pods))
            previous = count
            topology = {"replicas": count, "measurements": []}
            report["topologies"].append(topology)
            with tempfile.TemporaryDirectory(dir=site.work, prefix="aa11-") as files, ExitStack() as stack:
                forwarding = session.Forwarding(site, files, stack)
                peers = [session.Pod(name, uid, f"p{i}", pki, forwarding, None)
                         for i, (name, uid) in enumerate(sorted(pods.items()))]
                images = {session.pod_image(site, peer, revision) for peer in peers}
                require(len(images) == 1 and (product is None or images == product), "image")
                product = images
                endpoints = environment(path, peers[0], forwarding, pki)
                if entries is None:
                    _, entries = prepare(endpoints, PAIRS, owners=3, readers=5)
                fronts = [peer.front for peer in peers]
                counters = stack.enter_context(ProbeResources(site, pods))

                def measure(rate, size):
                    require(site.ready(count) == pods, "replicas_before")
                    result = sample(site, endpoints, fronts, entries[:size], counters, rate)
                    require(site.ready(count) == pods, "replicas_after")
                    return result

                if not run_topology(topology, measure, rates):
                    report["status"] = "incomplete"
                    return
                rates = list(dict.fromkeys(step["rate"] for step in topology["measurements"]))
    finally:
        actual = site.resource()
        current = actual["spec"]["replicas"]
        require(actual["metadata"]["uid"] == site.uid and current in TOPOLOGIES, "restore_identity")
        if current != 1:
            site.scale(current, 1)
        require(site.ready(1), "restore_ready")
        report["restored"] = True

    single = report["topologies"][0]
    if not any(step["pass"] for step in single["measurements"]):
        report["status"] = "no_passing_rate"
    elif not all(limit["bounded"] for limit in single["limits"].values()):
        report["status"] = "unbounded"
    elif any(step["resources"]["status"] != "observed" for topology in report["topologies"]
             for step in topology["measurements"]):
        report["status"] = "incomplete"
    else:
        report["status"] = "bracketed"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--environment", required=True, type=Path)
    args = parser.parse_args()
    revision = session.image_revision()
    report = {"head_sha": revision, "schema_version": 1, "report_type": "binding_creation",
              "topologies": [], "restored": False, "database_limit_confirmed": False,
              "clock": "monotonic_ns", "commit_measure": "external_visibility_bounds",
              "status": "incomplete"}
    try:
        run(active.Installation(), args.environment, report)
    except InvalidProbe as error:
        report["failure"] = str(error)
    except Exception:
        # Transport errors can include headers, command arguments and bodies.
        report["failure"] = "measurement_failed"
    print(json.dumps(report, sort_keys=True, allow_nan=False))
    return 0 if report["status"] == "bracketed" else 1


if __name__ == "__main__":
    sys.exit(main())
