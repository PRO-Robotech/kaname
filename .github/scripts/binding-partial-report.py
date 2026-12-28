#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Publish anonymized diagnostics from interrupted keys throughput measurements."""

import argparse
import importlib.util
from itertools import combinations
import os
from pathlib import Path
import stat
import subprocess
import sys
from tempfile import NamedTemporaryFile


SCRIPT = Path(__file__).resolve()
spec = importlib.util.spec_from_file_location("binding_acceptance", SCRIPT.with_name("binding-performance-acceptance.py"))
acceptance = importlib.util.module_from_spec(spec)
spec.loader.exec_module(acceptance)
control, cohort, report = acceptance.control, acceptance.cohort, acceptance.report
trial = report.binding_tool("trial")
window = report.binding_tool("window")
INVALID = (*acceptance.INVALID_EVIDENCE, RecursionError, trial.TrialDiagnosticsError)
ARMS = acceptance.ARM_NAMES
PHASES = ("cpu", "psi_before", "measure", "psi_after", "verify")
METRICS = (
    "confirmed", "concurrent", "first_claim_to_last_ack_us", "enqueue_to_last_ack_us",
    "enqueue_to_first_claim_us", "per_second", "enqueue_to_ack_per_second",
)


def directory(path):
    if not stat.S_ISDIR(path.lstat().st_mode):
        raise ValueError("Expected an evidence directory")
    return path


def regular(path):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("Expected a regular evidence file")
    return path


def read_json(path):
    return acceptance.read_json(regular(path))


def checked(action, *args):
    try:
        return "verified", action(*args)
    except FileNotFoundError:
        return "missing", None
    except INVALID:
        return "invalid", None


def interrupted(root):
    marker = read_json(root / "interrupted.json")
    cohort.exact(marker, ("arm", "phase"))
    cohort.require(marker["arm"] in ARMS and marker["phase"] in PHASES, "unknown interruption")
    return {"arm": marker["arm"], "phase": marker["phase"]}


def validate_series(root, sha):
    sources = {}

    def read(name):
        if name not in sources:
            sources[name] = read_json(root / name)
        return sources[name]

    raw, details, criterion, stages = control.checked_series(read, sha)
    workload = (read("binding-population.json"), read("binding-original-28.json"),
                read("binding-invitations.json"), raw[0]["ids"], raw[0]["fixture"])
    return acceptance.Series(raw, details, criterion, stages, workload,
                             acceptance.sha256(acceptance.json_text(sources)))


def baseline(root, sha):
    source = read_json(root / "binding-population.json")
    installation = source["installation"]
    cohort.require(cohort.identifier(window.UID, installation), "invalid installation")
    cohort.check_baseline(source, read_json(root / "binding-original-28.json"), installation=installation,
                          revision=sha, plan=read_json(root / "binding-invitations.json"))
    return source


def measurement(root, size, population):
    raw = read_json(root / f"binding-trials-{size}.json")
    cohort.require(type(raw) is dict and type(raw["replicas"]) is int and raw["replicas"] == size,
                   "invalid trial size")
    ids, pods, repeats = raw["ids"], raw["pods"], raw["trials"]
    cohort.require(type(ids) is list and len(ids) == 12 and all(cohort.identifier(cohort.BINDING, key) for key in ids)
                   and ids == sorted(set(ids)) and set(ids) <= set(population["population"]),
                   "invalid test cohort")
    cohort.require(type(pods) is list and len(pods) == size and all(cohort.identifier(cohort.POD, pod) for pod in pods)
                   and len(set(pods)) == size and type(repeats) is list and len(repeats) <= cohort.MEASURED_TRIALS,
                   "invalid trial census")
    return raw


def receipt_summary(batch, raw, population, validator, warmup):
    ids, pods = raw["ids"], sorted(raw["pods"])
    initial = cohort.aligned_fixture(batch["initial_fixture"], ids)
    cohort.require(initial == cohort.aligned_fixture(batch["fixture"], ids)
                   and ("fixture" not in raw or initial == cohort.aligned_fixture(raw["fixture"], ids)),
                   "fixture changed")
    cohort.link_baseline(population, [{"ids": ids, "warmup": batch, "trials": []}])
    summary, _, start, end = cohort.summarize(batch, ids, pods, {}, validator)
    if validator is None and not warmup:
        # An interrupted measured repeat still needs measured ACK timings.
        cohort.timings(batch["receipts"], pods, measured=True)
    return summary, (start, end)


def public_observations(summary):
    return {**{key: summary[key] for key in METRICS},
            "phase_p95_ns": {name: summary["work"]["phases"][name]["p95"] for name in cohort.PHASES},
            "receipts_per_replica": summary["per_replica"],
            "busy_ns_per_replica": summary["worker_occupancy_ns"]["per_replica"]}


def incomplete(batch, raw, population):
    """Report progress on the original targets, never as a measured repeat."""
    cohort.exact(batch, (*cohort.SUBMISSION_FIELDS, "incomplete"))
    progress, jobs, submitted = batch["incomplete"], batch["jobs"], batch["enqueued_us"]
    cohort.exact(progress, ("reason", "receipts", "unconfirmed"))
    reason, seen, missing = progress["reason"], progress["receipts"], progress["unconfirmed"]
    cohort.require(reason in ("deadline", "observation_failed") and type(jobs) is dict
                   and set(jobs) == set(raw["ids"]) and cohort.natural(submitted, 1)
                   and cohort.matches_initial_baseline(batch, population), "unknown progress origin")
    cohort.require(type(seen) is dict and type(missing) is dict and set(seen).isdisjoint(missing)
                   and set(seen) | set(missing) == set(jobs), "incomplete progress census")
    for key, job in jobs.items():
        cohort.require(type(job) is list and len(job) == 4 and all(cohort.natural(n) for n in job)
                       and job[0] == job[3] + 1, "invalid submitted generation")
        if key in missing:
            cohort.require(cohort.natural(missing[key], 1) and missing[key] == job[0], "foreign missing generation")
            continue
        row = seen[key]
        cohort.require(type(row) is list and len(row) == 5 and row[0] == key and cohort.natural(row[1], 1)
                       and row[1] == job[0] and cohort.natural(row[2], row[1])
                       and row[3] in ("converged", "deferred") and cohort.natural(row[4], submitted + 1),
                       "invalid partial receipt")
    return {"state": "incomplete", "reason": reason, "observed": len(seen), "unconfirmed": len(missing)}


def completed(batch, raw, population, *, warmup):
    if type(batch) is not dict:
        return {"state": "invalid"}, None
    if set(batch) == set(cohort.SUBMISSION_FIELDS):
        return {"state": "incomplete"}, None
    if "incomplete" in batch:
        state, progress = checked(incomplete, batch, raw, population)
        return progress if state == "verified" else {"state": state}, None
    if not warmup and "resources" in batch:
        state, evidence = checked(receipt_summary, batch, raw, population, trial.validate_trial_diagnostics, warmup)
        if state == "verified":
            summary, bounds = evidence
            observed = public_observations(summary)
            cpu_state, factor = checked(control.cpu_factor, summary["resources"])
            if cpu_state == "verified":
                observed["effective_cpus"] = factor[0]
            return {"state": "verified", "resource_evidence": state, "observations": observed}, bounds
        resources = "invalid"
    else:
        resources = "not_required" if warmup else "missing"

    # The producer persists the completed ACK interval before gathering resources.
    # Preserve those receipt observations if resource validation cannot finish.
    receipt = {key: value for key, value in batch.items() if not (key == "resources" and not warmup)}
    state, evidence = checked(receipt_summary, receipt, raw, population, None, warmup)
    if state != "verified":
        return {"state": state}, None
    summary, bounds = evidence
    return {"state": "verified" if warmup else "completion_verified",
            "resource_evidence": resources, "observations": public_observations(summary)}, bounds


def topology(root, size, population_state, population, slots):
    raw_state, raw = checked(measurement, root, size, population) if population_state == "verified" else (
        population_state, None)
    if raw is None:
        return {"warmup": {"state": raw_state},
                "repeats": [{"state": raw_state} for _ in range(cohort.MEASURED_TRIALS)]}
    rows = []
    for index, batch in enumerate((raw.get("warmup"), *raw["trials"])):
        if index == 0 and "warmup" not in raw:
            rows.append({"state": "missing"})
            continue
        row, bounds = completed(batch, raw, population, warmup=index == 0)
        rows.append(row)
        if bounds is not None:
            slots.append((batch, row, bounds))
    warmup, *repeats = rows
    repeats.extend({"state": "missing"} for _ in range(cohort.MEASURED_TRIALS - len(repeats)))
    return {"warmup": warmup, "repeats": repeats}


def slot_conflict(earlier, later):
    previous, _, (_, previous_resource_end) = earlier
    successor, _, (resource_start, _) = later
    if successor["enqueued_us"] <= previous["background_end"]["at_us"]:
        return "ack_interval_order"
    jobs = {key: job for key, job in successor["jobs"].items() if key in previous["completed_jobs"]}
    state, _ = checked(control.check_successor, previous, successor | {"jobs": jobs})
    if state != "verified":
        return "generation_order"
    # Match measurement_diagnostics' one-microsecond tolerance for the
    # PostgreSQL interval. Without valid resources, summarize bounds just the ACKs.
    if resource_start < previous_resource_end - 1:
        return "resource_interval_overlap"
    return None


def check_slot_order(slots):
    # Match the producer order across warmups, repeats and topologies, even
    # when intervening evidence is missing. A receipt has no explicit slot
    # number, so neither end of a conflict can prove its reported position.
    conflicts = [set() for _ in slots]
    for earlier, later in combinations(range(len(slots)), 2):
        reason = slot_conflict(slots[earlier], slots[later])
        if reason is not None:
            conflicts[earlier].add(reason)
            conflicts[later].add(reason)
    for (_, row, _), reasons in zip(slots, conflicts, strict=True):
        if reasons:
            row.clear()
            row.update(state="invalid", reasons=sorted(reasons))


def pressure_observations(root, sha, series):
    directory(root)
    for name in ("psi-observation.json", "psi-before", "psi-after"):
        regular(root / name)
    if series is None:
        return None
    observation = acceptance.read_pressure(root, sha, series)
    return {"node_cpu_wait_us_sum": observation.wait_us, "node_cpu_observed_us_sum": observation.node_us}


def series_report(root, root_state, pressure_root, pressure_state, sha):
    population_state, population = (checked(baseline, root, sha) if root_state == "verified" else (root_state, None))
    series_state, series = (checked(validate_series, root, sha) if root_state == "verified" else (root_state, None))
    if pressure_state == "verified":
        pressure_state, pressure = checked(pressure_observations, pressure_root, sha, series)
    else:
        pressure = None
    slots = []
    topologies = {str(size): topology(root, size, population_state, population, slots) for size in cohort.SIZES}
    check_slot_order(slots)
    result = {"series_evidence": series_state, "baseline_evidence": population_state,
              "pressure_evidence": "unverified" if pressure_state == "verified" and pressure is None else pressure_state,
              "topologies": topologies}
    if pressure is not None:
        result["pressure_observations"] = pressure
    if series is not None:
        result["five_vs_three"] = {boundary: control.speedup(series.details, boundary) for boundary in control.BOUNDARIES}
    return result


def diagnostic_reason(series, marker_state):
    if marker_state == "verified":
        return "control_interrupted"
    original = series["original"]["series_evidence"]
    if original != "verified":
        return "invalid_original_evidence" if original == "invalid" else "missing_original_evidence"
    controls = {series[arm][key] for arm in ARMS for key in ("series_evidence", "pressure_evidence")}
    controls.add(series["original"]["pressure_evidence"])
    if "invalid" in controls:
        return "invalid_control_evidence"
    if "missing" in controls or "unverified" in controls:
        return "incomplete_control_evidence"
    return "control_outcome_unverified"


def diagnostic(source, sha):
    work_state, work = checked(directory, source)
    cpu_state, cpu = checked(directory, work / "binding-cpu") if work is not None else (work_state, None)
    marker_state, marker = checked(interrupted, cpu) if cpu is not None else (cpu_state, None)
    series = {}
    for arm in ("original", *ARMS):
        arm_state, arm_root = checked(directory, cpu / arm) if cpu is not None else (cpu_state, None)
        evidence_state, evidence_root = (work_state, work) if arm == "original" else (
            checked(directory, arm_root / "private") if arm_root is not None else (arm_state, None))
        series[arm] = series_report(evidence_root, evidence_state, arm_root, arm_state, sha)
    result = {"report_type": "binding_partial_report", "schema_version": 1, "criterion": "AC-15",
              "status": "diagnostic", "acceptance_complete": False, "head_sha": sha,
              "reason": diagnostic_reason(series, marker_state), "interruption_evidence": marker_state,
              "series": series}
    if marker is not None:
        result["interruption"] = marker
    return result


def checkout_sha():
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    checkout = subprocess.check_output(["git", "rev-parse", "--verify", "HEAD"], cwd=SCRIPT.parents[2],
                                       env=env, text=True, stderr=subprocess.DEVNULL).strip()
    report.check_checkout(env["GITHUB_SHA"], checkout)
    return checkout


def publish(output, encoded):
    directory(output.parent)
    # Publish complete content atomically and never replace an existing path.
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=output.parent) as stream:
        stream.write(encoded + "\n")
        stream.flush()
        os.link(stream.name, output)


def main(args):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    options = parser.parse_args(args)
    try:
        sha = checkout_sha()
        publish(options.output, acceptance.json_text(diagnostic(options.source, sha)))
    except (*INVALID, subprocess.SubprocessError):
        print("AC-15 diagnostic checkout or destination was rejected", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
