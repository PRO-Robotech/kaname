#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Decide AC-15 from private throughput observations and a planned CPU control."""

import argparse
from collections import Counter
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import NamedTuple


spec = importlib.util.spec_from_file_location("binding_cpu_control", Path(__file__).with_name("binding-cpu-control.py"))
control = importlib.util.module_from_spec(spec)
spec.loader.exec_module(control)
report, cohort, require = control.report, control.cohort, control.require
CLAIM, ENQUEUE = control.BOUNDARIES
ARM_NAMES = ("before", "expanded", "restored")
PHASE_DIRECTION = "decrease"
FACTOR = "effective_cpus"
RESOURCE_METRIC = "node_cpu_wait_us_sum"
PHASE_NOISE_NS = 1000
PATH_PHASES = {CLAIM: ("lock_wait",), ENQUEUE: ("lock_wait", "queue_to_first_claim")}
ATTEMPT_SCOPES = ("finishing_attempt", "finishing_claim_attempts")
ATTEMPT_PHASE_FIELDS = {
    metric: field
    for field, measured in (("outside_writer_lock_ns", cohort.OUTSIDE_WRITER_PHASES),
                            ("before_apply_ns", cohort.BEFORE_APPLY_PHASES), ("apply_phases_ns", cohort.APPLY_PHASES))
    for metric in measured
}
INVALID_EVIDENCE = (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError, ArithmeticError)


def unique_fields(pairs):
    result = dict(pairs)
    require(len(pairs) == len(result), "duplicate JSON fields")
    return result


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_fields)


def json_text(data):
    return json.dumps(data, allow_nan=False, sort_keys=True, separators=(",", ":"))


def sha256(data):
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


class Series(NamedTuple):
    raw: list
    details: dict
    criterion: dict
    stages: list
    workload: tuple
    sha256: str

    @property
    def first(self):
        return self.raw[0]["warmup"]

    @property
    def last(self):
        return self.raw[-1]["trials"][-1]


def read_series(root, sha):
    private = root / "private" if (root / "private").is_dir() else root
    sources = {}

    def read(name):
        if name not in sources:
            sources[name] = read_json(private / name)
        return sources[name]

    raw, details, criterion, stages = control.checked_series(read, sha)
    workload = (read("binding-population.json"), read("binding-original-28.json"),
                read("binding-invitations.json"), raw[0]["ids"], raw[0]["fixture"])
    return Series(raw, details, criterion, stages, workload, report.series_digest(sources))


def plateau(series, boundary):
    return control.speedup(series.details, boundary) <= 1


def median_observation(series, boundary):
    rate = "median_per_second" if boundary == CLAIM else "enqueue_to_ack_median_per_second"
    topologies = series.details["topologies"]
    return {
        "five_vs_three": control.speedup(series.details, boundary),
        "three_per_second": topologies["3"][rate],
        "five_per_second": topologies["5"][rate],
    }


class PhaseNotReached(report.EvidenceRejected):
    """A valid receipt was missing the selected stage."""


def phase_time(row, boundary, scope, metric):
    if scope == "finishing_path_ns":
        require(metric in PATH_PHASES[boundary], "phase does not belong to the selected boundary")
        return row[scope][metric]
    require(scope in ATTEMPT_SCOPES, "phase scope was not measured")
    breakdown = row[scope]
    if metric == "lock_wait_ns":
        return breakdown[metric]
    require(metric in ATTEMPT_PHASE_FIELDS, "phase does not identify a measured delay")
    phases = breakdown[ATTEMPT_PHASE_FIELDS[metric]]
    if metric not in phases:
        raise PhaseNotReached("selected phase was not reached")
    return phases[metric]


def phase_observation(series, boundary, selection):
    path = series.details["saturation"]["median_finishing_paths"][boundary]
    observation = {}
    for size, name in (("3", "three"), ("5", "five")):
        index = path[f"{name}_trial"]
        row = series.details["topologies"][size]["trials"][index - 1]
        observation[f"{name}_trial"] = index
        observation[f"{name}_phase_ns"] = phase_time(row, boundary, selection["scope"], selection["metric"])
    observation["five_minus_three_ns"] = observation["five_phase_ns"] - observation["three_phase_ns"]
    return observation


def original_pressure(origin, pressure, boundaries):
    # The cgroup counters cover the entire original series, not individual
    # receipts. Pin the median trials separately for each time boundary.
    paths = origin.details["saturation"]["median_finishing_paths"]
    return {"scope": "original_series", "observation_sha256": pressure.observation_sha256,
            RESOURCE_METRIC: pressure.wait_us, "node_us_min": pressure.node_us, "node_us_max": pressure.node_us_max,
            "median_trials": {key: {name: paths[key][name] for name in ("three_trial", "five_trial")}
                              for key in boundaries}}


def cpu_plan(sha, origin, phases, recorded_at_us, pressure):
    hypotheses = {}
    for boundary, scope, metric in phases:
        require(boundary not in hypotheses, "only one phase may be selected per boundary")
        hypotheses[boundary] = {"scope": scope, "metric": metric, "direction": PHASE_DIRECTION}
    plan = {"schema_version": 2, "head_sha": sha, "original_series_sha256": origin.sha256,
            "original_cpu_pressure": original_pressure(origin, pressure, hypotheses),
            "recorded_at_unix_us": recorded_at_us, "factor": FACTOR, "resource_metric": RESOURCE_METRIC,
            "boundaries": hypotheses}
    check_plan(plan, sha, origin, pressure)
    return plan


def observed_phase_candidates(boundary):
    # In a tie prefer the terminal attempt, then the sum of attempts, then
    # the path. Within each scope use the fixed order of the measured phases.
    for scope in ATTEMPT_SCOPES:
        for metric in ("lock_wait_ns", *ATTEMPT_PHASE_FIELDS):
            yield scope, metric
    for metric in PATH_PHASES[boundary]:
        yield "finishing_path_ns", metric


def observed_cpu_plan(sha, origin, recorded_at_us, pressure):
    phases = []
    for boundary in control.BOUNDARIES:
        if not plateau(origin, boundary):
            continue
        best_delta = PHASE_NOISE_NS
        selected = None
        for scope, metric in observed_phase_candidates(boundary):
            try:
                observation = phase_observation(origin, boundary, {"scope": scope, "metric": metric})
            except PhaseNotReached:
                continue
            delta = observation["five_minus_three_ns"]
            if delta > best_delta:
                best_delta = delta
                selected = (boundary, scope, metric)
        if selected is None:
            return None
        phases.append(selected)
    if not phases or not pressure.wait_us:
        return None
    fixed_capacity(origin)
    return cpu_plan(sha, origin, phases, recorded_at_us, pressure)


def check_plan(plan, sha, origin, pressure):
    cohort.exact(plan, ("schema_version", "head_sha", "original_series_sha256", "recorded_at_unix_us",
                        "factor", "resource_metric", "boundaries", "original_cpu_pressure"))
    require(type(plan["schema_version"]) is int and plan["schema_version"] == 2
            and plan["head_sha"] == sha and plan["original_series_sha256"] == origin.sha256
            and plan["factor"] == FACTOR and plan["resource_metric"] == RESOURCE_METRIC,
            "CPU hypothesis is not linked to the original series")
    recorded = plan["recorded_at_unix_us"]
    require(cohort.natural(recorded, pressure.ended_at_us + 1),
            "CPU hypothesis was not recorded after the original PSI measurements")
    expected = {boundary for boundary in control.BOUNDARIES if plateau(origin, boundary)}
    hypotheses = plan["boundaries"]
    require(type(hypotheses) is dict and expected and set(hypotheses) == expected,
            "CPU hypothesis must cover each original plateau")
    require(pressure.wait_us > 0 and json_text(plan["original_cpu_pressure"]) ==
            json_text(original_pressure(origin, pressure, expected)), "CPU hypothesis lacks its baseline observation")
    for boundary, selection in hypotheses.items():
        cohort.exact(selection, ("scope", "metric", "direction"))
        require(selection["direction"] == PHASE_DIRECTION, "wrong direction for the phase hypothesis")
        require(phase_observation(origin, boundary, selection)["five_minus_three_ns"] > PHASE_NOISE_NS,
                "selected phase does not explain additional time in the original series")


class TopologyCapacity(NamedTuple):
    nodes: tuple
    postgres_node: int
    postgres_cpu: tuple
    pods: Counter

    def colocated_replicas(self):
        # Node ordinals are local to each trial. Only their relationship within
        # the same observation proves whether the API shares PostgreSQL's node.
        return sum(count for (node, *_), count in self.pods.items() if node == self.postgres_node)

    def api_capacity(self):
        budgets = Counter()
        for (node, *budget), count in self.pods.items():
            budgets[(self.nodes[node - 1], *budget)] += count
        return budgets


def topology_capacity(batch):
    # Compare the placement and fixed settings of every participating cgroup
    # and each pool budget, retaining multiplicity when pods share a node.
    resources = batch["resources"]
    cpu = resources["cpu"]
    postgres = cpu["postgres"]
    nodes = tuple(cohort.cpu_capacity(node)[:2] for node in cpu["nodes"])
    pods = Counter((pod["node"], cohort.cpu_capacity(pod["cpu"])[:2],
                    pool["pools"]["primary"]["before"]["max_conns"],
                    pool["pools"]["role_writer"]["before"]["max_conns"])
                   for pod, pool in zip(cpu["kaname"], resources["pools"], strict=True))
    return TopologyCapacity(nodes, postgres["node"], cohort.cpu_capacity(postgres["cpu"])[:2], pods)


def fixed_capacity(series):
    width, capacity = control.cpu_settings(series.raw)
    layouts = []
    for topology in series.raw:
        baseline = topology_capacity(topology["trials"][0])
        require(all(topology_capacity(row) == baseline for row in topology["trials"]),
                "node placement or a resource configuration changed within a topology")
        layouts.append(baseline)
    return width, (capacity, layouts)


class Pressure(NamedTuple):
    observation_sha256: str
    nodes: tuple
    started_at_us: int
    ended_at_us: int
    before: list
    after: list
    wait_us: int
    node_us: int
    node_us_max: int


def read_pressure(root, sha, series):
    observation = read_json(root / "psi-observation.json")
    cohort.exact(observation, ("schema_version", "head_sha", "series_sha256", "scope",
                               "before_sha256", "after_sha256", "nodes"))
    before_text = (root / "psi-before").read_text(encoding="utf-8")
    after_text = (root / "psi-after").read_text(encoding="utf-8")
    require(type(observation["schema_version"]) is int and observation["schema_version"] == 2
            and observation["head_sha"] == sha and observation["series_sha256"] == series.sha256
            and observation["scope"] == "kind_node_cgroup_cpu_pressure"
            and observation["before_sha256"] == sha256(before_text)
            and observation["after_sha256"] == sha256(after_text), "CPU pressure was not linked to this series")
    before, after = control.cpu_pressure(before_text), control.cpu_pressure(after_text)
    rows = observation["nodes"]
    require(type(rows) is list and len(rows) == len(before), "missing CPU pressure sources")
    nodes, starts, ends = [], [], []
    inner_us = 0
    for node, previous, current in zip(rows, before, after, strict=True):
        cohort.exact(node, ("container_id", "cgroup_inode", "before_start_unix_us", "before_unix_us",
                            "after_unix_us", "after_end_unix_us"))
        source = (node["container_id"], node["cgroup_inode"])
        start, end = node["before_unix_us"], node["after_unix_us"]
        earliest, latest = node["before_start_unix_us"], node["after_end_unix_us"]
        require(cohort.identifier(cohort.FINGERPRINT, source[0]) and cohort.natural(source[1], 1)
                and all(cohort.natural(t, 1) for t in (earliest, start, end, latest))
                and earliest <= start < series.first["enqueued_us"] < series.last["background_end"]["at_us"] < end <= latest
                and 0 <= current - previous <= latest - earliest, "CPU pressure did not bracket this series")
        nodes.append(source)
        starts.append(earliest)
        ends.append(latest)
        inner_us += end - start
    require(len({node[0] for node in nodes}) == len(nodes), "CPU pressure source was duplicated")
    return Pressure(sha256(json_text(observation)), tuple(nodes), min(starts), max(ends), before, after,
                    sum(after) - sum(before), inner_us, sum(ends) - sum(starts))


class ControlPlacementChanged(report.EvidenceRejected):
    def __init__(self, arm, replicas):
        super().__init__("PostgreSQL and API colocation changed")
        self.arm = arm
        self.replicas = replicas


def checked_controls(sha, origin, plan, roots, initial_pressure):
    original_width, (reference_capacity, reference_layouts) = fixed_capacity(origin)
    cases, observations, widths = {}, {}, []
    placement_change = None
    previous = origin
    earlier = initial_pressure
    pressure_end = plan["recorded_at_unix_us"]
    for name, root in zip(ARM_NAMES, roots, strict=True):
        series = read_series(root, sha)
        width, (capacity, layouts) = fixed_capacity(series)
        require(series.workload == origin.workload and capacity == reference_capacity,
                "installation, fixture, workload or fixed resources changed")
        for replicas, reference, layout in zip(cohort.SIZES, reference_layouts, layouts, strict=True):
            if layout == reference:
                continue
            require(layout.colocated_replicas() != reference.colocated_replicas()
                    and layout.api_capacity() == reference.api_capacity(),
                    "node placement or a resource configuration changed")
            if placement_change is None:
                placement_change = (name, replicas)
        control.check_successor(previous.last, series.first)
        pressure = read_pressure(root, sha, series)
        require(pressure.started_at_us > pressure_end, "CPU pressure timeline overlaps")
        require(pressure.nodes == earlier.nodes
                and all(start >= end for start, end in zip(pressure.before, earlier.after, strict=True)),
                "CPU pressure sources or counters changed")
        earlier = pressure
        cases[name], observations[name] = series, pressure
        widths.append(width)
        previous, pressure_end = series, pressure.ended_at_us
    before, expanded, restored = widths
    require(before == restored == original_width < expanded, "CPU expansion or restoration was not observed")
    if placement_change is not None:
        raise ControlPlacementChanged(*placement_change)
    return cases, observations, {"original": original_width, **dict(zip(ARM_NAMES, widths, strict=True))}


def control_outcome(sha, origin, plan, roots, initial_pressure):
    check_plan(plan, sha, origin, initial_pressure)
    arms, pressure, widths = checked_controls(sha, origin, plan, roots, initial_pressure)
    before, expanded, restored = ARM_NAMES
    references = (before, restored)
    holds = {name: series.details["saturation"]["waits"]["5"]["lock_hold_p95_ns_median"]
             for name, series in arms.items()}
    resource_checks = {
        "pressure_total_decreased": all(pressure[expanded].wait_us < pressure[name].wait_us for name in references),
        "pressure_share_decreased": all(pressure[expanded].wait_us * pressure[name].node_us_max
                                        < pressure[name].wait_us * pressure[expanded].node_us for name in references),
        "lock_hold_p95_decreased": all(holds[expanded] < holds[name] for name in references),
        "growth_3_1_and_5_1": all(series.criterion[boundary]["met"] for series in arms.values()
                                  for boundary in ("first_claim_to_last_ack", "enqueue_to_last_ack")),
    }
    results = {}
    for boundary in control.BOUNDARIES:
        orig = median_observation(origin, boundary)
        measurements = {name: median_observation(series, boundary) for name, series in arms.items()}
        selection = plan["boundaries"].get(boundary)
        if selection is None:
            unchanged = all(not plateau(arms[name], boundary) for name in references)
            results[boundary] = {"status": "not_required" if unchanged else "unconfirmed",
                                 "original": orig, "arms": measurements}
            continue
        orig.update(phase_observation(origin, boundary, selection))
        try:
            phases = {name: phase_observation(series, boundary, selection) for name, series in arms.items()}
        except (KeyError, ValueError):
            results[boundary] = {"status": "unconfirmed", "reason": "phase_not_observed",
                                 "phase": selection, "original": orig, "arms": measurements}
            continue
        for name, measured in phases.items():
            measurements[name].update(measured)
        wide = measurements[expanded]
        baseline = [orig, *(measurements[name] for name in references)]
        checks = {
            "plateau_repeated": all(plateau(arms[name], boundary) for name in references),
            "phase_delay_repeated": all(measurements[name]["five_minus_three_ns"] > PHASE_NOISE_NS
                                        for name in references),
            "ratio_improved": all(wide["five_vs_three"] > row["five_vs_three"] for row in baseline),
            "five_faster": all(wide["five_per_second"] > row["five_per_second"] for row in baseline),
            "five_phase_decreased": all(wide["five_phase_ns"] < row["five_phase_ns"] for row in baseline),
            "phase_scale_delay_decreased": all(wide["five_minus_three_ns"] < row["five_minus_three_ns"]
                                               for row in baseline),
            **resource_checks,
        }
        results[boundary] = {"status": "confirmed" if all(checks.values()) else "unconfirmed",
                             "phase": selection, "original": orig, "arms": measurements, "checks": checks}
    control_record = {"plan_sha256": sha256(json_text(plan)), "factor": FACTOR, "resource_metric": RESOURCE_METRIC,
                      "original_cpu_pressure": plan["original_cpu_pressure"],
                      "original_effective_cpus": widths["original"],
                      "arms": {name: {
                          "series_sha256": series.sha256,
                          "authenticated": series.stages,
                          "effective_cpus": widths[name],
                          "psi_observation_sha256": pressure[name].observation_sha256,
                          RESOURCE_METRIC: pressure[name].wait_us,
                          "node_cpu_observed_us_sum": pressure[name].node_us,
                          "node_cpu_observed_us_max_sum": pressure[name].node_us_max,
                          "lock_hold_p95_ns_median": holds[name],
                      } for name, series in arms.items()}}
    return results, control_record


def open_result(sha):
    return {"report_type": "binding_performance_acceptance", "schema_version": 1, "criterion": "AC-15",
            "head_sha": sha, "status": "open", "acceptance_complete": False, "boundaries": {}}


def acceptance(sha, source, cpu_control):
    result = open_result(sha)
    try:
        origin = read_series(source, sha)
    except INVALID_EVIDENCE:
        return result | {"reason": "invalid_original_evidence"}, 1
    result.update(original_series_sha256=origin.sha256, original_performance_criterion=origin.criterion,
                  original_authenticated=origin.stages,
                  original_pressure_candidates=origin.details["saturation"]["pressure_candidates"])
    result["boundaries"] = {
        boundary: {"status": "unconfirmed" if plateau(origin, boundary) else "not_required",
                   "original": median_observation(origin, boundary)}
        for boundary in control.BOUNDARIES
    }
    if os.path.lexists(source / "binding-cpu" / "interrupted.json"):
        return result | {"reason": "interrupted_cpu_control"}, 1
    # Growth over one replica is mandatory on both clocks. A provisional
    # diagnosis using only the original totals is not the A/B/A verdict:
    # another subphase can exactly offset the measured delay.
    if not all(origin.criterion[key]["met"] for key in ("first_claim_to_last_ack", "enqueue_to_last_ack")):
        return result | {"reason": "original_performance_failed"}, report.PERFORMANCE_FAILED
    if any(plateau(origin, boundary) for boundary in control.BOUNDARIES):
        if cpu_control is None:
            return result | {"reason": "missing_cpu_control"}, report.PERFORMANCE_FAILED
        plan, *roots = cpu_control
        try:
            initial = read_pressure(source / "binding-cpu" / "original", sha, origin)
            result["boundaries"], result["cpu_control"] = control_outcome(sha, origin, read_json(plan), roots, initial)
        except ControlPlacementChanged as exc:
            return result | {"reason": "cpu_control_placement_changed",
                             "cpu_control_placement": {"arm": exc.arm, "replicas": exc.replicas}}, 1
        except INVALID_EVIDENCE:
            return result | {"reason": "invalid_cpu_control"}, 1
        if any(row["status"] == "unconfirmed" for row in result["boundaries"].values()):
            return result | {"reason": "saturation_unconfirmed"}, report.PERFORMANCE_FAILED
    return result | {"status": "passed", "acceptance_complete": True}, 0


def main(args):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path)
    parser.add_argument("output", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--cpu-control", type=Path, nargs=4, metavar=("PLAN", "BEFORE", "EXPANDED", "RESTORED"))
    mode.add_argument("--plan-cpu", action="store_true")
    mode.add_argument("--plan-observed-cpu", action="store_true",
                      help="select measured phases for a CPU control using only the original series")
    parser.add_argument("--phase", nargs=3, metavar=("BOUNDARY", "SCOPE", "METRIC"), action="append")
    options = parser.parse_args(args)
    if options.plan_cpu != bool(options.phase):
        parser.error("--plan-cpu requires --phase for every affected boundary")
    planning = options.plan_cpu or options.plan_observed_cpu
    try:
        try:
            checkout = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=Path(__file__).resolve().parents[2],
                                               text=True, stderr=subprocess.DEVNULL).strip()
            report.check_checkout(os.environ["GITHUB_SHA"], checkout)
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            if planning:
                raise
            checkout = None
        if planning:
            origin = read_series(options.original, checkout)
            try:
                pressure = read_pressure(options.original / "binding-cpu" / "original", checkout, origin)
            except FileNotFoundError:
                return report.PERFORMANCE_FAILED
            recorded_at_us = time.time_ns() // 1000
            if options.plan_observed_cpu:
                outcome = observed_cpu_plan(checkout, origin, recorded_at_us, pressure)
                if outcome is None:
                    return report.PERFORMANCE_FAILED
            else:
                outcome = cpu_plan(checkout, origin, options.phase, recorded_at_us, pressure)
            exit_code = 0
        elif checkout is None:
            outcome, exit_code = open_result(None) | {"reason": "unverified_checkout"}, 1
        else:
            outcome, exit_code = acceptance(checkout, options.original, options.cpu_control)
        encoded = json_text(outcome)
        with options.output.open("x", encoding="utf-8") as stream:
            stream.write(encoded + "\n")
    except (*INVALID_EVIDENCE, subprocess.SubprocessError):
        print("AC-15 evidence or destination was rejected", file=sys.stderr)
        return 1
    return exit_code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
