# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Exercise the AC-15 verdict with private synthetic observations."""

from contextlib import redirect_stderr
from copy import deepcopy
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import yaml

import binding_cpu_control_test as fixture


ROOT, COHORT = fixture.ROOT, fixture.fixture
SCRIPT = ROOT / ".github/scripts/binding-performance-acceptance.py"
validator = runpy.run_path(str(SCRIPT))
CLAIM, ENQUEUE = fixture.CLAIM, fixture.ENQUEUE
ARMS = ("before", "expanded", "restored")
PHASES = ((CLAIM, "finishing_attempt", "writer_prepare_ns"),
          (ENQUEUE, "finishing_path_ns", "queue_to_first_claim"))


def write_json(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def series_digest(run):
    return digest(json.dumps(run, allow_nan=False, sort_keys=True, separators=(",", ":")))


def private_evidence(run):
    return {name: value for name, value in run.items()
            if name.startswith(("binding-early-", "binding-trials-", "binding-rate-"))
            or name in {"binding-population.json", "binding-original-28.json", "binding-invitations.json"}}


def extend_first_enqueue(run, delay):
    trial = run["binding-trials-5.json"]["trials"][0]
    for row in trial["receipts"]:
        row["claimed_us"] += delay
        row["ack_us"] += delay
    trial["background_end"]["at_us"] += delay
    cpu = trial["resources"]["cpu"]
    trial["resources"] = COHORT.resources(5, trial["enqueued_us"], max(row["ack_us"] for row in trial["receipts"]),
                                          pressure=True)
    trial["resources"]["cpu"] = cpu


def set_outside_phase(run, size, trial, phase, duration):
    batch = run[f"binding-trials-{size}.json"]["trials"][trial - 1]
    for receipt in batch["receipts"]:
        attempt = receipt["attempts"][-1]
        attempt["elapsed_ns"] += duration - attempt["staged"].get(phase, 0)
        attempt["staged"][phase] = duration
        COHORT.record_stages(attempt)


def next_p8(run):
    for size in (1, 3, 5):
        topology = run[f"binding-trials-{size}.json"]
        for batch in (topology["warmup"], *topology["trials"]):
            for field in ("background_start", "background_end"):
                batch[field]["p8_started_us"] = COHORT.EPOCH_US + 260_000_000
                batch[field]["p8_finished_us"] = COHORT.EPOCH_US + 262_000_000
                batch[field]["p8_pass"] = "88888888-8888-8888-8888-888888888888"


class BindingPerformanceAcceptanceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.origin = private_evidence(fixture.series(0, 4, 590000, extra_hold=5500, queue_changes={5: 20000}))
        cls.arms = [private_evidence(run) for run in (
            fixture.series(1, 4, 600000, extra_hold=5000, queue_changes={5: 20000}),
            fixture.series(2, 8, 400000, queue_changes={5: -5000}),
            fixture.series(3, 4, 550000, extra_hold=4500, queue_changes={5: 20000}),
        )]
        next_p8(cls.arms[-1])
        for run in (cls.origin, *cls.arms):
            extend_first_enqueue(run, 30000)
        cls.sha = cls.origin["binding-population.json"]["revision"]

    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.output = self.work / "binding-performance-acceptance.json"
        self.origin_path = self.work / "original"
        self.original_psi = self.origin_path / "binding-cpu" / "original"
        self.paths = [self.work / name for name in ARMS]
        self.plan_path = self.work / "cpu-plan.json"

    def save_series(self, root, run, *, private):
        destination = root / "private" if private else root
        destination.mkdir(parents=True, exist_ok=True)
        for name, record in run.items():
            write_json(destination / name, record)
        if root == self.origin_path:
            self.save_pressure(self.original_psi, run, 5, 90)

    def save_pressure(self, root, run, counter, increment):
        root.mkdir(parents=True, exist_ok=True)
        before, after = fixture.readings(counter), fixture.readings(counter + increment)
        (root / "psi-before").write_text(before, encoding="utf-8")
        (root / "psi-after").write_text(after, encoding="utf-8")
        start = run["binding-trials-1.json"]["warmup"]["enqueued_us"] - 10
        end = run["binding-trials-5.json"]["trials"][-1]["background_end"]["at_us"] + 10
        observation = {
            "schema_version": 2, "head_sha": self.sha, "series_sha256": series_digest(run),
            "scope": "kind_node_cgroup_cpu_pressure", "before_sha256": digest(before), "after_sha256": digest(after),
            "nodes": [{"container_id": f"{index:064x}", "cgroup_inode": 1000 + index,
                       "before_start_unix_us": start + index - 1, "before_unix_us": start + index,
                       "after_unix_us": end + index, "after_end_unix_us": end + index + 1}
                      for index in (1, 2, 3)],
        }
        write_json(root / "psi-observation.json", observation)

    def save_experiment(self, *, origin=None, arms=None, phases=PHASES, pressure=(100, 50, 120)):
        origin = self.origin if origin is None else origin
        arms = self.arms if arms is None else arms
        self.save_series(self.origin_path, origin, private=False)
        series = validator["read_series"](self.origin_path, self.sha)
        reading = validator["read_pressure"](self.original_psi, self.sha, series)
        plan = {
            "original_cpu_pressure": validator["original_pressure"](series, reading, [row[0] for row in phases]),
            "schema_version": 2, "head_sha": self.sha, "original_series_sha256": series_digest(origin),
            "recorded_at_unix_us": origin["binding-trials-5.json"]["trials"][-1]["background_end"]["at_us"] + 15,
            "factor": "effective_cpus", "resource_metric": "node_cpu_wait_us_sum",
            "boundaries": {boundary: {"scope": scope, "metric": metric, "direction": "decrease"}
                           for boundary, scope, metric in phases},
        }
        write_json(self.plan_path, plan)
        counter = 100
        for root, run, increment in zip(self.paths, arms, pressure, strict=True):
            self.save_series(root, run, private=True)
            self.save_pressure(root, run, counter, increment)
            counter += increment + 1

    def run_cli(self, *, cpu=False, github_sha=None):
        self.output.unlink(missing_ok=True)
        args = [sys.executable, "-B", SCRIPT, self.origin_path, self.output]
        if cpu:
            args.extend(["--cpu-control", self.plan_path, *self.paths])
        process = subprocess.run(args, cwd=ROOT, env=os.environ | {"GITHUB_SHA": github_sha or self.sha},
                                 capture_output=True, text=True, check=False, timeout=30)
        self.assertEqual((process.stdout, process.stderr), ("", ""))
        rendered = self.output.read_text(encoding="utf-8")
        return process.returncode, json.loads(rendered), rendered

    def outcome(self, expected, *, cpu=False, github_sha=None, reason=None):
        code, result, rendered = self.run_cli(cpu=cpu, github_sha=github_sha)
        self.assertEqual((code, result.get("reason")), (expected, reason), result)
        self.assertIs(result["acceptance_complete"], expected == 0)
        self.assertEqual(result["status"], "passed" if expected == 0 else "open")
        self.assertEqual(result["report_type"], "binding_performance_acceptance")
        self.assertEqual(result["criterion"], "AC-15")
        self.assertEqual(result["head_sha"], self.sha if github_sha is None or github_sha == self.sha else None)
        return result, rendered

    def update_json(self, path, change):
        document = json.loads(path.read_text(encoding="utf-8"))
        change(document)
        write_json(path, document)

    def test_complete_ordinary_series_passes_only_with_growth_on_both_boundaries(self):
        original = private_evidence(fixture.series(0, 4, 200000))
        self.save_series(self.origin_path, original, private=False)
        result, _ = self.outcome(0)
        self.assertEqual(result["original_series_sha256"], series_digest(original))
        self.assertTrue(all(row["status"] == "not_required" for row in result["boundaries"].values()))
        slower = private_evidence(fixture.series(0, 4, 200000, queue_changes={5: 650000}))
        self.save_series(self.origin_path, slower, private=False)
        result, _ = self.outcome(3, reason="original_performance_failed")
        self.assertTrue(result["original_performance_criterion"]["first_claim_to_last_ack"]["met"])
        self.assertFalse(result["original_performance_criterion"]["enqueue_to_last_ack"]["met"])

    def test_single_series_performance_flag_cannot_close_a_plateau(self):
        self.save_series(self.origin_path, self.origin, private=True)
        result, _ = self.outcome(3, reason="missing_cpu_control")
        self.assertTrue(result["original_performance_criterion"]["met"])
        self.assertTrue(all(row["status"] == "unconfirmed" for row in result["boundaries"].values()))

    def test_control_confirms_independently_selected_medians_without_disclosing_private_evidence(self):
        self.save_experiment()
        result, rendered = self.outcome(0, cpu=True)
        self.assertTrue(all(row["status"] == "confirmed" for row in result["boundaries"].values()))
        claim, enqueue = (result["boundaries"][boundary] for boundary in (CLAIM, ENQUEUE))
        self.assertEqual((claim["original"]["five_trial"], enqueue["original"]["five_trial"]), (2, 3))
        self.assertEqual((claim["phase"]["metric"], enqueue["phase"]["metric"]),
                         ("writer_prepare_ns", "queue_to_first_claim"))
        self.assertEqual([4, 8, 4], [result["cpu_control"]["arms"][name]["effective_cpus"] for name in ARMS])
        self.assertEqual([series_digest(run) for run in self.arms],
                         [result["cpu_control"]["arms"][name]["series_sha256"] for name in ARMS])
        for private in (self.origin["binding-population.json"]["installation"],
                        self.origin["binding-trials-1.json"]["ids"][0], "private-label",
                        self.origin["binding-trials-5.json"]["pods"][0],
                        self.origin["binding-invitations.json"]["1"]):
            self.assertNotIn(private, rendered)

    def test_interrupted_verification_cannot_publish_a_successful_series(self):
        self.save_experiment()
        write_json(self.original_psi.parent / "interrupted.json", {"arm": "restored", "phase": "verify"})
        self.outcome(1, cpu=True, reason="interrupted_cpu_control")

    def test_diagnostic_cpu_contribution_does_not_prove_either_selected_phase(self):
        wide = private_evidence(fixture.series(2, 8, 400000, queue_changes={5: 20000}))
        self.save_experiment(arms=[self.arms[0], wide, self.arms[2]])
        diagnostic = fixture.compare(self.sha, [fixture.control["load_arm"](root) for root in self.paths])
        self.assertTrue(diagnostic["cpu_contribution_supported"])
        self.assertFalse(diagnostic["acceptance_complete"])
        result, _ = self.outcome(3, cpu=True, reason="saturation_unconfirmed")
        self.assertEqual(result["boundaries"][CLAIM]["status"], "confirmed")
        enqueue = result["boundaries"][ENQUEUE]
        self.assertEqual(enqueue["status"], "unconfirmed")
        self.assertFalse(enqueue["checks"]["five_phase_decreased"])
        self.assertTrue(enqueue["checks"]["ratio_improved"])

    def test_control_is_only_required_for_the_boundary_with_an_original_plateau(self):
        origin = private_evidence(fixture.series(0, 4, 280000, queue_changes={5: 50000}))
        before = private_evidence(fixture.series(1, 4, 285000, queue_changes={5: 50000}))
        expanded = private_evidence(fixture.series(2, 8, 230000))
        restored = private_evidence(fixture.series(3, 4, 275000, queue_changes={5: 50000}))
        next_p8(restored)
        self.save_experiment(origin=origin, arms=(before, expanded, restored), phases=(PHASES[1],))
        result, _ = self.outcome(0, cpu=True)
        self.assertEqual(result["boundaries"][CLAIM]["status"], "not_required")
        self.assertEqual(result["boundaries"][ENQUEUE]["status"], "confirmed")

    def test_phase_not_reached_in_one_median_is_unknown(self):
        origin, arms = deepcopy((self.origin, self.arms))
        for run in (origin, arms[0], arms[2]):
            for row in run["binding-trials-3.json"]["trials"]:
                for receipt in row["receipts"]:
                    attempt = receipt["attempts"][-1]
                    attempt["staged"]["rr_command_spool_ns"] = 0
                    COHORT.record_stages(attempt)
            for row in run["binding-trials-5.json"]["trials"]:
                for receipt in row["receipts"]:
                    attempt = receipt["attempts"][-1]
                    attempt["staged"]["rr_command_spool_ns"] = 4500
                    attempt["elapsed_ns"] += 4500
                    COHORT.record_stages(attempt)
        self.save_experiment(origin=origin, arms=arms, phases=(
            (CLAIM, "finishing_attempt", "rr_command_spool_ns"), PHASES[1]))
        result, _ = self.outcome(3, cpu=True, reason="saturation_unconfirmed")
        self.assertEqual(result["boundaries"][CLAIM]["reason"], "phase_not_observed")
        self.assertEqual(result["boundaries"][ENQUEUE]["status"], "confirmed")

    def test_smaller_raw_pressure_without_smaller_share_is_inconclusive(self):
        self.save_experiment(pressure=(100, 99, 120))

        def widen_observation(data):
            for node in data["nodes"]:
                node["before_start_unix_us"] -= 5_000_000
                node["before_unix_us"] -= 5_000_000

        self.update_json(self.paths[0] / "psi-observation.json", widen_observation)
        result, _ = self.outcome(3, cpu=True, reason="saturation_unconfirmed")
        for item in result["boundaries"].values():
            self.assertTrue(item["checks"]["pressure_total_decreased"])
            self.assertFalse(item["checks"]["pressure_share_decreased"])
            self.assertTrue(item["checks"]["lock_hold_p95_decreased"])

    def test_plan_requires_every_saturated_boundary_and_a_measured_positive_phase(self):
        for name, edit in (
            ("missing boundary", lambda plan: plan["boundaries"].pop(ENQUEUE)),
            ("wrong direction", lambda plan: plan["boundaries"][CLAIM].update(direction="increase")),
            ("residual", lambda plan: plan["boundaries"][CLAIM].update(
                scope="finishing_path_ns", metric="claim_and_ack_residual")),
            ("stationary phase", lambda plan: plan["boundaries"][CLAIM].update(metric="rr_capture_ns")),
            ("queue outside selected boundary", lambda plan: plan["boundaries"][CLAIM].update(
                scope="finishing_path_ns", metric="queue_to_first_claim")),
            ("different original series", lambda plan: plan.update(original_series_sha256="0" * 64)),
            ("missing PSI", lambda plan: plan.pop("original_cpu_pressure")),
            ("wrong PSI", lambda plan: plan["original_cpu_pressure"].update(node_cpu_wait_us_sum=1)),
            ("wrong trial", lambda plan: plan["original_cpu_pressure"]["median_trials"][CLAIM].update(five_trial=1)),
            ("after control began", lambda plan: plan.update(
                recorded_at_unix_us=self.arms[0]["binding-trials-1.json"]["warmup"]["enqueued_us"])),
        ):
            with self.subTest(name=name):
                self.save_experiment()
                self.update_json(self.plan_path, edit)
                self.outcome(1, cpu=True, reason="invalid_cpu_control")

    def test_prepare_plan_records_only_the_original_phase_and_declared_direction(self):
        self.save_series(self.origin_path, self.origin, private=False)
        registered = self.origin["binding-trials-5.json"]["trials"][-1]["background_end"]["at_us"] + 15
        args = [str(self.origin_path), str(self.plan_path), "--plan-cpu"]
        for selection in PHASES:
            args.extend(("--phase", *selection))
        with (patch.dict(os.environ, {"GITHUB_SHA": self.sha}),
              patch.object(validator["time"], "time_ns", return_value=registered * 1000)):
            self.assertEqual(validator["main"](args), 0)
        plan = json.loads(self.plan_path.read_text(encoding="utf-8"))
        self.assertEqual(plan["recorded_at_unix_us"], registered)
        self.assertEqual(plan["original_series_sha256"], series_digest(self.origin))
        self.assertEqual(plan["boundaries"][CLAIM], {"scope": "finishing_attempt", "metric": "writer_prepare_ns",
                                                    "direction": "decrease"})

    def run_observed_plan(self, expected, *, github_sha=None, recorded_at_us=None):
        if recorded_at_us is None:
            recorded_at_us = self.origin["binding-trials-5.json"]["trials"][-1]["background_end"]["at_us"] + 15
        args = [str(self.origin_path), str(self.plan_path), "--plan-observed-cpu"]
        stderr = StringIO()
        with (patch.dict(os.environ, {"GITHUB_SHA": github_sha or self.sha}),
              patch.object(validator["time"], "time_ns", return_value=recorded_at_us * 1000),
              redirect_stderr(stderr)):
            self.assertEqual(validator["main"](args), expected)
        self.assertEqual(stderr.getvalue(), "AC-15 evidence or destination was rejected\n" if expected == 1 else "")
        if expected == 0:
            return json.loads(self.plan_path.read_text(encoding="utf-8"))
        self.assertFalse(self.plan_path.exists())

    def test_observed_plan_maximizes_the_difference_for_each_median(self):
        original = deepcopy(self.origin)
        set_outside_phase(original, 5, 1, "rr_capture_ns", 500_000)
        set_outside_phase(original, 5, 2, "rr_capture_ns", 20_000)
        set_outside_phase(original, 5, 2, "rr_command_spool_ns", 50_000)
        self.save_series(self.origin_path, original, private=True)
        plan = self.run_observed_plan(0)
        self.assertEqual(plan["boundaries"], {
            CLAIM: {"scope": "finishing_attempt", "metric": "rr_capture_ns", "direction": "decrease"},
            ENQUEUE: {"scope": "finishing_path_ns", "metric": "queue_to_first_claim", "direction": "decrease"},
        })
        # A measured zero at three replicas makes the optional phase comparable.
        set_outside_phase(original, 3, 2, "rr_command_spool_ns", 0)
        self.save_series(self.origin_path, original, private=True)
        self.plan_path.unlink()
        plan = self.run_observed_plan(0)
        self.assertEqual(plan["boundaries"][CLAIM]["metric"], "rr_command_spool_ns")
        self.assertEqual(plan["original_series_sha256"], series_digest(original))

    def test_observed_plan_can_select_a_phase_across_attempts(self):
        original = deepcopy(self.origin)
        for size, delay in ((3, 100), (5, 20_000)):
            receipts = original[f"binding-trials-{size}.json"]["trials"][1]["receipts"]
            retry = deepcopy(receipts[0]["attempts"][0])
            retry["elapsed_ns"] += delay
            retry["staged"]["rr_capture_ns"] += delay
            COHORT.record_stages(retry)
            finishing = max(receipts, key=lambda row: (row["ack_us"], row["id"]))
            finishing["attempts"].insert(0, retry)
        self.save_series(self.origin_path, original, private=False)
        plan = self.run_observed_plan(0)
        self.assertEqual(plan["boundaries"][CLAIM], {
            "scope": "finishing_claim_attempts", "metric": "rr_capture_ns", "direction": "decrease",
        })

    def test_observed_plan_breaks_ties_in_fixed_scope_and_phase_order(self):
        original = deepcopy(self.origin)
        set_outside_phase(original, 5, 2, "rr_capture_ns", 400 + 5500)
        self.save_series(self.origin_path, original, private=False)
        plan = self.run_observed_plan(0)
        self.assertEqual(plan["boundaries"][CLAIM],
                         {"scope": "finishing_attempt", "metric": "rr_capture_ns", "direction": "decrease"})

    def test_observed_plan_is_created_before_control_and_accepted_with_the_observations(self):
        self.save_series(self.origin_path, self.origin, private=False)
        original_end = self.origin["binding-trials-5.json"]["trials"][-1]["background_end"]["at_us"]
        plan = self.run_observed_plan(0)
        self.assertEqual(plan["head_sha"], self.sha)
        self.assertEqual(plan["recorded_at_unix_us"], original_end + 15)
        source = plan["original_cpu_pressure"]
        self.assertEqual(source["node_cpu_wait_us_sum"], 270)
        self.assertEqual(source["scope"], "original_series")
        self.assertEqual(source["median_trials"][CLAIM]["five_trial"], 2)
        self.assertEqual(source["median_trials"][ENQUEUE]["five_trial"], 3)
        self.assertEqual(plan["original_series_sha256"], series_digest(self.origin))
        self.assertEqual(plan["factor"], "effective_cpus")
        self.assertEqual(plan["resource_metric"], "node_cpu_wait_us_sum")
        self.save_experiment()
        write_json(self.plan_path, plan)
        self.outcome(0, cpu=True)

    def test_cpu_plan_needs_observed_pressure_in_the_original_series(self):
        self.save_series(self.origin_path, self.origin, private=False)
        (self.original_psi / "psi-before").unlink()
        self.run_observed_plan(3)
        self.save_pressure(self.original_psi, self.origin, 5, 0)
        self.run_observed_plan(3)
        self.save_experiment()
        self.save_pressure(self.original_psi, self.origin, 4, 90)
        self.outcome(1, cpu=True, reason="invalid_cpu_control")

    def test_expanded_must_improve_on_the_original_as_well_as_both_references(self):
        origin = private_evidence(fixture.series(0, 4, 350000, extra_hold=5500, queue_changes={5: 20000}))
        self.save_experiment(origin=origin)
        result, _ = self.outcome(3, cpu=True, reason="saturation_unconfirmed")
        for row in result["boundaries"].values():
            self.assertTrue(row["checks"]["five_phase_decreased"])
            self.assertFalse(row["checks"]["ratio_improved"])
            self.assertFalse(row["checks"]["five_faster"])

    def test_observed_plan_selects_only_plateaus_and_includes_equal_rates(self):
        original = private_evidence(fixture.series(0, 4, 280000, queue_changes={5: 50000}))
        self.save_series(self.origin_path, original, private=False)
        plan = self.run_observed_plan(0)
        self.assertEqual(set(plan["boundaries"]), {ENQUEUE})

        original = private_evidence(fixture.series(0, 4, 300000, extra_hold=5500))
        self.save_series(self.origin_path, original, private=False)
        self.plan_path.unlink()
        plan = self.run_observed_plan(0)
        self.assertEqual(set(plan["boundaries"]), {CLAIM, ENQUEUE})
        # Equal medians can conceal a longer writer phase offset elsewhere.
        # The single series must remain open until both controls corroborate it.
        self.outcome(3, reason="missing_cpu_control")
        # Merely beating the two A arms is insufficient for a tie in the
        # original. The wider run must also beat three replicas there.
        self.save_experiment(origin=original)
        write_json(self.plan_path, plan)
        self.outcome(3, cpu=True, reason="saturation_unconfirmed")
        wide = private_evidence(fixture.series(2, 8, 220000))
        self.save_experiment(origin=original, arms=(self.arms[0], wide, self.arms[2]))
        write_json(self.plan_path, plan)
        result, _ = self.outcome(0, cpu=True)
        for row in result["boundaries"].values():
            self.assertEqual(row["original"]["five_vs_three"], 1)
            self.assertEqual(row["original"]["five_minus_three_ns"], 5500)
            self.assertEqual(row["status"], "confirmed")
        (self.paths[2] / "psi-before").unlink()
        self.outcome(1, cpu=True, reason="invalid_cpu_control")

    def test_control_confirms_a_measured_phase_offset_inside_an_unchanged_total(self):
        # Keep the RR total and both medians identical on three and five.
        # Only the independently measured capture and verification times move.
        full = fixture.series(0, 4, 300000)
        original = private_evidence(full)
        arms = [deepcopy(self.arms[0]), private_evidence(fixture.series(2, 8, 220000)), deepcopy(self.arms[2])]
        for run, delay in zip((original, *arms), (12000, 13000, 100, 11000), strict=True):
            for size in (3, 5):
                for trial in (1, 2, 3):
                    set_outside_phase(run, size, trial, "rr_capture_ns", 50 if size == 3 else delay)
                    set_outside_phase(run, size, trial, "rr_verify_ns", delay if size == 3 else 50)
        self.save_series(self.origin_path, original, private=False)
        self.outcome(3, reason="missing_cpu_control")
        plan = self.run_observed_plan(0)
        for key in (CLAIM, ENQUEUE):
            self.assertEqual(plan["boundaries"][key]["metric"], "rr_capture_ns")
        self.save_experiment(origin=original, arms=arms)
        write_json(self.plan_path, plan)
        result, _ = self.outcome(0, cpu=True)
        initial = result["original_performance_criterion"]
        self.assertFalse(initial["met"])
        self.assertEqual(set(initial["unexplained_five_vs_three_boundaries"]), {CLAIM, ENQUEUE})
        for row in result["boundaries"].values():
            self.assertEqual(row["status"], "confirmed")
            self.assertEqual(row["original"]["five_minus_three_ns"], 11950)
            self.assertEqual(row["original"]["five_vs_three"], 1)

        for name, record in full.items():
            if name not in original:
                write_json(self.origin_path / name, record)
        controls = self.original_psi.parent
        for name, root in zip(ARMS, self.paths, strict=True):
            root.rename(controls / name)
        self.plan_path.rename(controls / "plan.json")

        confirmed = self.publish_current_window(0)
        self.assertEqual(confirmed["confirmed_saturation"], {
            "original_series_sha256": result["original_series_sha256"],
            "plan_sha256": result["cpu_control"]["plan_sha256"],
        })
        self.check_final_step(result, confirmed, passes=True)
        for key in confirmed["confirmed_saturation"]:
            wrong = deepcopy(confirmed)
            wrong["confirmed_saturation"][key] = "a" * 64
            self.check_final_step(result, wrong, passes=False)
        for key in (CLAIM, ENQUEUE):
            wrong = deepcopy(result)
            wrong["boundaries"][key]["checks"]["five_faster"] = False
            self.check_final_step(wrong, confirmed, passes=False)
            wrong = deepcopy(result)
            wrong["original_performance_criterion"][key.removesuffix("_us")]["met"] = False
            self.check_final_step(wrong, confirmed, passes=False)
        (controls / "restored" / "psi-observation.json").unlink()
        diagnostic = self.publish_current_window(3)
        self.assertNotIn("confirmed_saturation", diagnostic)
        self.assertFalse(diagnostic["acceptance_complete"])
        self.check_final_step(result, diagnostic, passes=False)

    def publish_current_window(self, expected, *, strict=False):
        output = self.work / "measured-window.json"
        output.unlink(missing_ok=True)
        flags = [] if strict else ["--performance-diagnostics"]
        process = subprocess.run([sys.executable, "-B", SCRIPT.with_name("active-active-report.py"),
                                  *flags, self.origin_path / "binding-results.json", output],
                                 cwd=ROOT, capture_output=True, text=True, check=False, timeout=30,
                                 env=os.environ | {"GITHUB_SHA": self.sha})
        self.assertEqual(process.returncode, expected, process.stderr)
        if strict and expected != 0:
            self.assertFalse(output.exists())
            return None
        data = json.loads(output.read_text())
        self.assertEqual(data["registrations"]["completed_in_window"], 450)
        return data

    def test_diagnosed_plateau_requires_matching_control_and_original_at_window(self):
        full = fixture.series(0, 4, 590000, extra_hold=5500, queue_changes={5: 20000})
        for name, record in full.items():
            if name not in self.origin:
                self.origin_path.mkdir(exist_ok=True)
                write_json(self.origin_path / name, record)
        self.save_experiment()
        first, _ = self.outcome(0, cpu=True)
        self.assertTrue(first["original_performance_criterion"]["met"])
        self.assertEqual(first["original_performance_criterion"]["unexplained_five_vs_three_boundaries"], [])
        self.publish_current_window(1, strict=True)
        missing = self.publish_current_window(3)
        self.assertFalse(missing["acceptance_complete"])
        self.assertNotIn("confirmed_saturation", missing)
        self.check_final_step(first, missing, passes=False)

        controls = self.original_psi.parent
        self.paths = [controls / name for name in ARMS]
        self.plan_path = controls / "plan.json"
        self.save_experiment()
        observed = self.publish_current_window(0)
        self.assertEqual(observed, self.publish_current_window(0, strict=True))
        self.check_final_step(first, observed, passes=True)
        # Change a measured phase in an independent trial. The headline
        # rates, checkout, population and all explicit checks stay green.
        changed = deepcopy(self.origin)
        set_outside_phase(changed, 5, 1, "rr_capture_ns", 1700)
        self.save_experiment(origin=changed)
        other, _ = self.outcome(0, cpu=True)
        other_window = self.publish_current_window(0)
        self.assertEqual(first["original_performance_criterion"], other["original_performance_criterion"])
        self.assertNotEqual(first["original_series_sha256"], other["original_series_sha256"])
        self.check_final_step(other, other_window, passes=True)
        self.check_final_step(first, other_window, passes=False)
        self.check_final_step(other, observed, passes=False)
        (controls / "before" / "psi-observation.json").unlink()
        self.assertFalse(self.publish_current_window(3)["acceptance_complete"])

    def test_window_matches_the_original_series_also_without_a_plateau(self):
        full = fixture.series(0, 4, 200000)
        self.save_series(self.origin_path, full, private=False)
        result, _ = self.outcome(0)
        window = self.publish_current_window(0)
        self.assertNotIn("confirmed_saturation", window)
        self.check_final_step(result, window, passes=True)
        self.check_final_step(result, window | {"original_series_sha256": "a" * 64}, passes=False)

    def early_report(self):
        return validator["report"].public_throughput(
            self.sha, self.sha, lambda name: json.loads((self.origin_path / name).read_text()))

    def test_window_rejects_changed_earlier_trial_even_if_the_new_pair_is_consistent(self):
        original = fixture.series(0, 4, 200000)
        self.save_series(self.origin_path, original, private=False)
        steps = yaml.safe_load((ROOT / ".github/workflows/e2e-newman.yml").read_text())["jobs"]["chart-own"]["steps"]
        step, = [s for s in steps if s.get("id") == "binding_throughput"]
        log = self.work / "early-output"
        subprocess.run(["bash", "-euo", "pipefail", "-c", step["run"]], check=True, cwd=ROOT, timeout=20,
                       env=os.environ | {"RUNNER_TEMP": str(self.work), "GITHUB_SHA": self.sha,
                                         "GITHUB_OUTPUT": str(log), "KANAME_KIND_WORKDIR": str(self.origin_path)})
        early_bytes = (self.work / "kaname-binding-throughput.json").read_bytes()
        self.assertEqual(log.read_text(), "digest=" + hashlib.sha256(early_bytes).hexdigest() + "\n")
        early = json.loads(early_bytes)
        self.assertEqual(early["original_series_sha256"], series_digest(private_evidence(original)))
        set_outside_phase(original, 5, 1, "rr_capture_ns", 1700)
        self.save_series(self.origin_path, original, private=False)
        current = self.early_report()
        verdict, _ = self.outcome(0)
        window = self.publish_current_window(0)
        self.assertEqual(early["measurements"], current["measurements"])
        self.assertNotEqual(early["original_series_sha256"], current["original_series_sha256"])
        self.check_final_step(verdict, window, early=early, passes=False)
        self.check_final_step(verdict, window, early=current, passes=True)
        for field in ("THROUGHPUT_DIGEST", "VERDICT_DIGEST"):
            with self.subTest(field=field):
                self.check_final_step(verdict, window, early=current, env={field: "1"}, passes=False)

    def test_window_requires_both_explicit_success_codes(self):
        self.save_series(self.origin_path, fixture.series(0, 4, 200000), private=False)
        early = self.early_report()
        verdict, _ = self.outcome(0)
        window = self.publish_current_window(0)
        # Use the same valid reports, exact shell and digest inputs in every
        # case. Only the two outputs supplied by prior workflow steps vary.
        self.check_final_step(verdict, window, early=early, passes=True)
        for history, acceptance in (("1", "0"), ("0", "1"), ("0", "3"), ("", "0"), ("0", ""), ("3", "0")):
            with self.subTest(history=history, acceptance=acceptance):
                self.check_final_step(verdict, window, early=early, passes=False,
                                      env={"HISTORY_CODE": history, "ACCEPTANCE_CODE": acceptance})

    def check_final_step(self, verdict, window, *, passes, early=None, env=None):
        steps = yaml.safe_load((ROOT / ".github/workflows/e2e-newman.yml").read_text())["jobs"]["chart-own"]["steps"]
        gate, = [step["run"] for step in steps if 'test "$ACCEPTANCE_CODE" = 0' in step.get("run", "")]
        throughput_file = self.work / "kaname-binding-throughput.json"
        window_file = self.work / "kaname-active-active.json"
        output = self.work / "gate-output"
        output.unlink(missing_ok=True)
        write_json(throughput_file, self.early_report() if early is None else early)
        write_json(self.output, verdict)
        write_json(window_file, window)
        result = subprocess.run(["bash", "-euo", "pipefail", "-c", gate], capture_output=True, text=True,
                                timeout=10, env=os.environ | {"ACCEPTANCE_CODE": "0", "HISTORY_CODE": "0",
                                   "RUNNER_TEMP": str(self.work), "GITHUB_SHA": self.sha, "GITHUB_OUTPUT": str(output),
                                   "THROUGHPUT_DIGEST": digest(throughput_file.read_text()),
                                   "VERDICT_DIGEST": digest(self.output.read_text())} | (env or {}))
        self.assertEqual(result.returncode, 0 if passes else 1, result.stderr)
        if passes:
            self.assertFalse(output.exists())
            self.assertEqual(window, json.loads(window_file.read_text()))
        else:
            self.assertEqual(output.read_text(), "report=unverified\n")
            self.assertEqual(json.loads(window_file.read_text()), window | {"acceptance_complete": False})

    def test_observed_plan_leaves_no_partial_plan_at_the_noise_threshold(self):
        for delay, expected in ((0, 3), (1000, 3), (1001, 0)):
            with self.subTest(delay=delay):
                original = private_evidence(fixture.series(0, 4, 590000, extra_hold=delay,
                                                          queue_changes={5: 10000}))
                self.save_series(self.origin_path, original, private=False)
                plan = self.run_observed_plan(expected)
                if expected == 0:
                    self.assertEqual(set(plan["boundaries"]), {CLAIM, ENQUEUE})

    def test_observed_plan_creates_no_file_when_both_boundaries_grow(self):
        original = private_evidence(fixture.series(0, 4, 200000))
        self.save_series(self.origin_path, original, private=False)
        self.run_observed_plan(3)
        self.outcome(0)

    def test_observed_plan_rejects_unverified_checkout_invalid_measurements_and_an_early_clock(self):
        self.run_observed_plan(1)
        self.save_series(self.origin_path, self.origin, private=False)
        self.run_observed_plan(1, github_sha="0" * 40)
        self.update_json(self.origin_path / "binding-population.json", lambda data: data.update(revision="0" * 40))
        self.run_observed_plan(1)
        self.save_series(self.origin_path, self.origin, private=False)
        original_end = self.origin["binding-trials-5.json"]["trials"][-1]["background_end"]["at_us"]
        self.run_observed_plan(1, recorded_at_us=original_end)
        self.update_json(self.origin_path / "binding-rate-5.json", lambda data: data.update(median_per_second=0))
        self.run_observed_plan(1)

    def test_control_observation_requires_raw_records_and_the_same_timed_cgroup_sources(self):
        for name, file, edit in (
            ("missing observation", "psi-observation.json", None),
            ("missing trial", "private/binding-trials-1.json", None),
            ("different checkout", "psi-observation.json", lambda data: data.update(head_sha="0" * 40)),
            ("different series", "psi-observation.json", lambda data: data.update(series_sha256="0" * 64)),
            ("counter from another series", "psi-observation.json", lambda data: data.update(before_sha256="0" * 64)),
            ("host aggregate", "psi-observation.json", lambda data: data.update(scope="host")),
            ("different node cgroup", "psi-observation.json", lambda data: data["nodes"][0].update(cgroup_inode=2000)),
            ("changed pod census", "private/binding-early-served-5-1.json", lambda data: data.clear()),
        ):
            with self.subTest(name=name):
                self.save_experiment()
                target = self.paths[1] / file
                if edit is None:
                    target.unlink()
                else:
                    self.update_json(target, edit)
                self.outcome(1, cpu=True, reason="invalid_cpu_control")

    def test_control_rejects_changed_postgres_api_colocation_at_one_replica(self):
        for arm in ARMS:
            with self.subTest(arm=arm):
                origin, arms = deepcopy((self.origin, self.arms))
                selected = arms[ARMS.index(arm)]
                separate = (origin, *(run for run in arms if run is not selected)) if arm == "restored" else (selected,)
                for run in separate:
                    for trial in run["binding-trials-1.json"]["trials"]:
                        cpu = trial["resources"]["cpu"]
                        cpu["nodes"].append(deepcopy(cpu["nodes"][0]))
                        cpu["postgres"]["node"] = 2
                self.save_experiment(origin=origin, arms=arms)
                diagnostic = fixture.compare(self.sha, [fixture.control["load_arm"](root) for root in self.paths])
                self.assertTrue(diagnostic["cpu_contribution_supported"])
                self.assertEqual(diagnostic["cpu_contribution_scope"], "control_arms_only")
                self.assertIs(diagnostic["original_placement_checked"], False)
                self.assertEqual([4, 8, 4], [diagnostic["arms"][name]["effective_cpus"] for name in ARMS])
                self.assertEqual([300, 150, 360], [diagnostic["arms"][name]["node_cpu_wait_us_sum"] for name in ARMS])
                baseline, _ = self.outcome(3, reason="missing_cpu_control")
                result, _ = self.outcome(1, cpu=True, reason="cpu_control_placement_changed")
                self.assertEqual(result, baseline | {"reason": "cpu_control_placement_changed",
                                                    "cpu_control_placement": {"arm": arm, "replicas": 1}})

    def test_cpu_and_pool_changes_leave_the_generic_control_rejection(self):
        for setting in ("cpu_period_us", "max_conns"):
            with self.subTest(setting=setting):
                arms = deepcopy(self.arms)
                for size in (1, 3, 5):
                    for trial in arms[1][f"binding-trials-{size}.json"]["trials"]:
                        resources = trial["resources"]
                        if setting == "cpu_period_us":
                            resources["cpu"]["nodes"][0][setting] += 1
                        else:
                            for pool in resources["pools"]:
                                for edge in ("before", "after"):
                                    pool["pools"]["role_writer"][edge][setting] += 1
                self.save_experiment(arms=arms)
                validator["read_series"](self.paths[1], self.sha)
                rejected, _ = self.outcome(1, cpu=True, reason="invalid_cpu_control")
                self.assertNotIn("cpu_control_placement", rejected)

    def test_placement_diagnosis_requires_valid_resources_and_pressure(self):
        for invalid in ("resource schema", "pressure source"):
            with self.subTest(invalid=invalid):
                arms = deepcopy(self.arms)
                for trial in arms[0]["binding-trials-1.json"]["trials"]:
                    cpu = trial["resources"]["cpu"]
                    cpu["nodes"].append(deepcopy(cpu["nodes"][0]))
                    cpu["postgres"]["node"] = 2
                if invalid == "resource schema":
                    arms[0]["binding-trials-1.json"]["trials"][0]["resources"]["schema"] = 2
                self.save_experiment(arms=arms)
                if invalid == "pressure source":
                    self.update_json(self.paths[2] / "psi-observation.json",
                                     lambda data: data["nodes"][0].update(cgroup_inode=2000))
                rejected, _ = self.outcome(1, cpu=True, reason="invalid_cpu_control")
                self.assertNotIn("cpu_control_placement", rejected)

    def test_a_control_with_replayed_series_or_another_workload_leaves_acceptance_open(self):
        changed = deepcopy(self.arms)
        for size in (1, 3, 5):
            topology = changed[1][f"binding-trials-{size}.json"]
            batches = (topology["warmup"], *topology["trials"])
            for state in (topology["fixture"], *(batch[key] for batch in batches for key in ("initial_fixture", "fixture"))):
                state[0][-1]["account_labels"]["test"] = "different"
        for name, arms in (("replayed", [self.origin, *self.arms[1:]]),
                           ("different workload", changed)):
            with self.subTest(name=name):
                self.save_experiment(arms=arms)
                self.outcome(1, cpu=True, reason="invalid_cpu_control")

    def test_invalid_checkout_and_missing_original_evidence_return_open(self):
        self.outcome(1, github_sha="0" * 40, reason="unverified_checkout")
        self.outcome(1, reason="invalid_original_evidence")


if __name__ == "__main__":
    unittest.main()
