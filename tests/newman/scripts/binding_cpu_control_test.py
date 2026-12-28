# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Observed outcomes of the fixed-cohort CPU control."""

from copy import deepcopy
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import binding_cohort_test as fixture
import binding_evidence_test as evidence


ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / ".github/scripts/binding-cpu-control.py"
control = runpy.run_path(str(SCRIPT))
compare = control["compare"]
Rejected = control["report"].EvidenceRejected
CLAIM = "first_claim_to_last_ack_us"
ENQUEUE = "enqueue_to_last_ack_us"


def readings(*totals):
    if len(totals) == 1:
        totals *= 3
    return "".join(f"{kind} avg10=0.00 avg60=0.00 avg300=0.00 total={total}\n"
                   for total in totals for kind in ("some", "full"))


def series(index, width, five_duration, *, three_duration=300000, queue_changes=None, extra_hold=None):
    # Generate distinct timestamps and strictly increasing generations, keeping
    # the same baseline observation, owner set and installation throughout.
    make_batch = fixture.batch
    queue_changes = queue_changes or {}
    if extra_hold is None:
        extra_hold = 1000 if width == 4 else 0

    def next_batch(ids, state, pods, duration, ordinal, **kwargs):
        batch = make_batch(ids, state, pods, duration, ordinal + 12 * index, **kwargs)
        delay = queue_changes.get(len(pods), 0)
        if delay and not kwargs["warmup"]:
            # Move the claim and ACK together so only the enqueue boundary changes.
            for receipt in batch["receipts"]:
                receipt["claimed_us"] += delay
                receipt["ack_us"] += delay
            batch["background_end"]["at_us"] += delay
            last_ack = max(receipt["ack_us"] for receipt in batch["receipts"])
            batch["resources"] = fixture.resources(len(pods), batch["enqueued_us"], last_ack,
                                                  pressure=kwargs["pressure"])
        return batch

    case = evidence.BindingEvidenceTest()
    durations = tuple((time - 10000, time, time + 10000) for time in (800000, three_duration, five_duration))
    with patch.object(fixture, "batch", next_batch):
        case.load_evidence(durations)
    records = case.artifacts
    records["binding-population.json"]["at_us"] = fixture.EPOCH_US - 1
    for n in (1, 3, 5):
        for row in records[f"binding-trials-{n}.json"]["trials"]:
            cpu = row["resources"]["cpu"]
            for cpu_reading in [*cpu["nodes"], cpu["postgres"]["cpu"], *(pod["cpu"] for pod in cpu["kaname"])]:
                cpu_reading["effective_cpus"] = width
            if n == 5 and extra_hold:
                for receipt in row["receipts"]:
                    attempt = receipt["attempts"][-1]
                    attempt["staged"]["writer_prepare_ns"] += extra_hold
                    attempt["elapsed_ns"] += extra_hold
                    attempt["lock_hold_ns"] += extra_hold
    return records


class BindingCPUControlTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runs = [series(0, 4, 600000), series(1, 8, 400000), series(2, 4, 550000)]
        cls.sha = cls.runs[0]["binding-population.json"]["revision"]

    def arms(self, runs=None, pressure=(100, 50, 120)):
        start = 10
        arms = []
        for run, delta in zip(self.runs if runs is None else runs, pressure, strict=True):
            end = start + delta
            arms.append((run, readings(start), readings(end)))
            start = end + 1
        return arms

    def compare_arms(self, arms):
        return compare(self.sha, [(run.__getitem__, before, after) for run, before, after in arms])

    def run_cli(self, arms, *, github_sha=None):
        with TemporaryDirectory() as folder:
            workspace = Path(folder)
            roots = [workspace / name for name in ("before", "expanded", "restored")]
            for root, (run, before, after) in zip(roots, arms, strict=True):
                private = root / "private"
                private.mkdir(parents=True)
                for name, artifact in run.items():
                    if (name.startswith(("binding-early-", "binding-trials-", "binding-rate-"))
                            or name in {"binding-population.json", "binding-original-28.json", "binding-invitations.json"}):
                        (private / name).write_text(json.dumps(artifact), encoding="utf-8")
                (root / "psi-before").write_text(before, encoding="utf-8")
                (root / "psi-after").write_text(after, encoding="utf-8")
            output = workspace / "binding-cpu-control.json"
            process = subprocess.run([sys.executable, "-B", SCRIPT, *roots, output], cwd=ROOT,
                                     env=os.environ | {"GITHUB_SHA": self.sha if github_sha is None else github_sha},
                                     capture_output=True, text=True, check=False, timeout=30)
            return process, output.read_text(encoding="utf-8") if output.exists() else None

    def diagnostic(self, arms, *, supported):
        process, rendered = self.run_cli(arms)
        self.assertEqual((process.stdout, process.stderr), ("", ""))
        self.assertEqual(process.returncode, 0 if supported else 3)
        self.assertIsNotNone(rendered)
        result = json.loads(rendered)
        self.assertIs(result["cpu_contribution_supported"], supported)
        self.assertEqual(result["cpu_contribution_scope"], "control_arms_only")
        self.assertIs(result["original_placement_checked"], False)
        self.assertIs(result["acceptance_complete"], False)
        return result, rendered

    def test_compares_both_boundaries_not_a_release(self):
        result, rendered = self.diagnostic(self.arms(), supported=True)
        self.assertEqual(result["head_sha"], self.sha)
        self.assertEqual(result["report_type"], "binding_cpu_control")
        passed = dict.fromkeys(("plateau_repeated", "ratio_improved", "five_faster"), True)
        self.assertEqual(result["boundaries"], {CLAIM: passed, ENQUEUE: passed})
        arms = [result["arms"][name] for name in ("before", "expanded", "restored")]
        self.assertEqual([4, 8, 4], [arm["effective_cpus"] for arm in arms])
        self.assertEqual([300, 150, 360], [arm["node_cpu_wait_us_sum"] for arm in arms])
        self.assertEqual([3000, 2000, 3000], [arm["lock_hold_p95_ns_median"] for arm in arms])
        first = self.runs[0]
        for private in [first["binding-population.json"]["installation"], first["binding-trials-1.json"]["ids"][0],
                        first["binding-trials-5.json"]["pods"][0], "private-label"]:
            self.assertNotIn(private, rendered)

    def test_cli_requires_the_checkout_sha(self):
        process, rendered = self.run_cli(self.arms(), github_sha="0" * 40)
        self.assertEqual((process.returncode, process.stdout, process.stderr),
                         (1, "", "CPU control evidence was rejected\n"))
        self.assertIsNone(rendered)

    def test_cli_accepts_a_repeated_plateau_at_exactly_one(self):
        runs = [series(0, 4, 300000), series(1, 8, 200000), series(2, 4, 300000)]
        result, _ = self.diagnostic(self.arms(runs), supported=True)
        for name in ("before", "restored"):
            self.assertEqual(result["arms"][name]["five_vs_three"], {CLAIM: 1, ENQUEUE: 1})

    def test_control_must_be_measured_and_restored(self):
        arms = self.arms()
        for bad in (arms[:2], [*arms[:2], arms[1]], [arms[1], arms[0], arms[2]],
                    [arms[0], (arms[1][0], readings(10), readings(11)), arms[2]],
                    [arms[0], (arms[1][0], "", readings(140)), arms[2]]):
            with self.assertRaises(ValueError):
                self.compare_arms(bad)
        for key, field, value in (
            ("binding-trials-5.json", "trials", []),
            ("binding-early-probe-3-5.json", "authorized_replicas", 4),
            ("binding-population.json", "revision", "9" * 40),
            ("binding-population.json", "at_us", fixture.EPOCH_US - 2),
        ):
            with self.subTest(field=field), self.assertRaises(ValueError):
                runs = deepcopy(self.runs)
                runs[1][key][field] = value
                self.compare_arms(self.arms(runs))

    def test_other_capacity_change_is_not_a_cpu_control(self):
        runs = deepcopy(self.runs)
        for n in (1, 3, 5):
            for sample in runs[1][f"binding-trials-{n}.json"]["trials"]:
                sample["resources"]["cpu"]["nodes"][0]["cpu_period_us"] += 1
        with self.assertRaisesRegex(Rejected, "resource settings"):
            self.compare_arms(self.arms(runs))

    def test_cli_rejects_a_node_counter_reset_in_each_arm(self):
        for index, (name, start) in enumerate(zip(("before", "expanded", "restored"), (10, 111, 162), strict=True)):
            with self.subTest(arm=name):
                arms = self.arms()
                run, before, _ = arms[index]
                # Two growing nodes obscure the reset if only the total is checked.
                arms[index] = run, before, readings(start - 1, start + 1, start + 1)
                process, rendered = self.run_cli(arms)
                self.assertEqual((process.returncode, process.stdout, process.stderr),
                                 (1, "", "CPU control evidence was rejected\n"))
                self.assertIsNone(rendered)

    def test_pressure_and_lock_hold_must_drop_against_both_references(self):
        for index, name in ((0, "before"), (2, "restored")):
            with self.subTest(reference=name, metric="pressure"):
                pressure = [100, 50, 120]
                pressure[index] = pressure[1]
                result, _ = self.diagnostic(self.arms(pressure=pressure), supported=False)
                self.assertIs(result["pressure_decreased"], False)
                self.assertIs(result["lock_hold_decreased"], True)
            with self.subTest(reference=name, metric="lock hold"):
                runs = self.runs.copy()
                runs[index] = series(index, 4, 600000 if index == 0 else 550000, extra_hold=0)
                result, _ = self.diagnostic(self.arms(runs), supported=False)
                self.assertIs(result["pressure_decreased"], True)
                self.assertIs(result["lock_hold_decreased"], False)

    def assert_only_boundary_check_failed(self, runs, boundary, check):
        result, _ = self.diagnostic(self.arms(runs), supported=False)
        self.assertIs(result["pressure_decreased"], True)
        self.assertIs(result["lock_hold_decreased"], True)
        passed = dict.fromkeys(("plateau_repeated", "ratio_improved", "five_faster"), True)
        expected = {CLAIM: passed, ENQUEUE: passed} | {boundary: passed | {check: False}}
        self.assertEqual(result["boundaries"], expected)

    def test_each_boundary_requires_a_plateau_in_both_reference_arms(self):
        expanded = series(1, 8, 400000, three_duration=500000)
        for boundary, three_duration, queue_changes in (
            (CLAIM, 650000, {5: 100000}),
            (ENQUEUE, 550000, {3: 100000}),
        ):
            for index, name in ((0, "before"), (2, "restored")):
                with self.subTest(boundary=boundary, reference=name):
                    runs = self.runs.copy()
                    runs[1] = expanded
                    runs[index] = series(index, 4, 600000, three_duration=three_duration, queue_changes=queue_changes)
                    self.assert_only_boundary_check_failed(runs, boundary, "plateau_repeated")

    def test_each_boundary_requires_strictly_higher_ratio_and_five_replica_speed(self):
        references = [(series(0, 4, 550000), series(2, 4, 600000)), (self.runs[0], self.runs[2])]
        # Tie one comparison with the faster reference while improving the other comparisons.
        for boundary, check, three_duration, five_duration, queue_changes in (
            (CLAIM, "ratio_improved", 240000, 440000, {}),
            (ENQUEUE, "ratio_improved", 237000, 427000, {5: 10000}),
            (CLAIM, "five_faster", 450000, 550000, {5: -10000}),
            (ENQUEUE, "five_faster", 450000, 540000, {5: 10000}),
        ):
            expanded = series(1, 8, five_duration, three_duration=three_duration, queue_changes=queue_changes)
            for name, (before, restored) in zip(("before", "restored"), references, strict=True):
                with self.subTest(boundary=boundary, check=check, reference=name):
                    self.assert_only_boundary_check_failed([before, expanded, restored], boundary, check)
