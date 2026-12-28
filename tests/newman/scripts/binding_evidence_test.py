# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Exercise AA-11 evidence publication across the private Kind artifacts."""

from copy import deepcopy
import importlib.util
import json
import os
from pathlib import Path
from statistics import median
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

import binding_cohort_test
import binding_drain_test
import binding_quota_test
import binding_report_test
import binding_window_test


ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / ".github/scripts/active-active-report.py"
SPEC = importlib.util.spec_from_file_location("report", SCRIPT)
report = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(report)

RESULTS = "binding-results.json"
LOAD = "binding-load.json"
DATABASE = "binding-diagnostics.json"
WINDOW = "binding-window.json"
DRAIN = "binding-drained.json"
REPLACEMENT_PROBE = "binding-probe-replacement.json"
DELETE_PROBE = "binding-delete.json"
QUOTA = "binding-quota.json"
CLOCK = "binding-commit-clock.json"
COMMITS = "binding-registration-commits.json"
SIZES = (1, 3, 5)
STAGES = ("1-1", "1-3", "3-5", "5-3", "3-1")
EARLY_STAGES = ("1-1", "1-3", "3-5", "5-1")
DURATIONS = ((600_000, 800_000, 700_000), (400_000, 300_000, 500_000), (200_000, 300_000, 100_000))


def drained_inventory(pods, cohort_size):
    fixture = binding_drain_test.BindingDrainTest()
    fixture.setUp()
    fixture.add_deletion()
    pod, uid = next(iter(pods.items()))
    fixture.snapshot["pod"] = [pod, uid]
    for receipt in fixture.observation["receipts"]:
        if receipt[4] == binding_drain_test.POD:
            receipt[4] = pod

    binding = binding_drain_test.C
    extra = cohort_size - len(fixture.snapshot["pairs"])
    fixture.snapshot["pairs"].extend([binding, n, "active", True] for n in range(1, extra + 1))
    fixture.observation["work"].append([binding, extra, extra, 0, "converged", "active", True, True])
    now = binding_drain_test.AT
    fixture.observation["receipts"].append([binding, 1, extra, "converged", pod, now + 2, now + 12, "53", 1, 1])
    return fixture.reconcile() | {"snapshot_delay_ns": 1, "elapsed_ns": 22, "budget_seconds": 1200}


class BindingEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.load_evidence(DURATIONS)

    def load_evidence(self, durations):
        baseline = binding_report_test.ReportTest()
        baseline.setUp()
        window = binding_window_test.BindingWindowTest()
        window.setUp()
        start = window.start
        clients, run = report.binding_tool("registrations"), binding_cohort_test.RUN
        boot = "66666666-aaaa-4444-bbbb-123456789abc"
        plan = binding_cohort_test.cohort.invitation_plan(run)
        proof = dict(schema=1, boot_id=boot, armed_at_ns=start - 4000, checked_at_ns=window.end + 4000,
                     before=[start - 3000, start - 2000, start - 1000],
                     after=[window.end + 1000, window.end + 2000, window.end + 3000])
        workers = [dict(schema=1, start_at_unix_ns=start, run_id=run, duration_seconds=900,
                        interval_seconds=2, worker_count=12, worker_index=i, clock_drift_ns=0, boot_id=boot,
                        source_ip=f"10.244.0.{i+1}", attempts=[]) for i in range(12)]
        commits = []
        for row in baseline.rows:
            slot = row["slot"]
            subject = plan.get(str(slot), f"usr{slot:017d}")
            sent = start + row["post_started_at_unix_ns"]
            workers[slot % 12]["attempts"].append(row | {
                "user_id": subject, "outcome": "registered", "post_started_at_unix_ns": sent,
                "response_received_at_unix_ns": start + row["response_received_at_unix_ns"],
            })
            commits.append(dict(slot=slot, user_id=subject, invited=row["invited"], before_commit_ns=sent+2000))
        load = clients.merge_reports(workers, clock=proof, receipts=commits)
        window.load = load
        window.metrics["fresh"] = baseline.metrics["fresh"]

        trials = binding_cohort_test.evidence(durations)
        cohort_size = len(trials[0]["ids"])
        for row in window.census["acks"]:
            if row["binding"] in trials[0]["ids"]:
                row["binding"] = "acb" + "f" + row["binding"][4:]
        initial = window.topology["initial_pods"]
        one = {window.pods[0]: window.uids[0]}
        five = initial | {f"kaname-api-check-pod{i}": f"{i:08x}-0000-0000-0000-000000000000" for i in (4, 5)}
        window_data = window.summarize()
        drained = drained_inventory(one, cohort_size)

        metrics = baseline.metrics | window.metrics | {"cohort": cohort_size, "drained": drained["initial_pairs"]}
        database = baseline.database | window.database
        confirmed = database["confirmed"]
        database.update(acknowledgements=confirmed, attempts=confirmed + 1)
        database["connections"]["samples"] = metrics["samples"]
        for phase, count in zip(("queue_ms", "attempt_ms", "lock_wait_ms", "lock_hold_ms", "apply_ms"),
                                (confirmed, confirmed + 1, confirmed, confirmed - 1, confirmed - 2), strict=True):
            database["timings"][phase]["count"] = count
        database["failure_observations"] = baseline.failure_observations(0, 0)
        self.replacement_ready = start + window_data["replacement"]["ready_offset_ns"]
        self.artifacts = {
            CLOCK: proof, COMMITS: commits, **{f"binding-worker-{i}.json": w for i, w in enumerate(workers)},
            RESULTS: metrics, LOAD: load, DATABASE: database, WINDOW: window_data, DRAIN: drained,
            "binding-window-topology.json": window.topology,
            REPLACEMENT_PROBE: {
                "authorized_replicas": 3, "revoked_replicas": 3,
                "started_at_unix_ns": self.replacement_ready, "checked_at_unix_ns": self.replacement_ready + 5,
            },
            DELETE_PROBE: {
                "deleted_bindings": 1, "revoked_replicas": 3,
                "started_at_unix_ns": window.end, "checked_at_unix_ns": window.end + 11,
            },
        }
        self.checkout = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        self.artifacts[QUOTA] = binding_quota_test.quota.report(self.checkout, binding_quota_test.good_phases(), 2)
        first = trials[0]["warmup"]
        run, cohort = binding_cohort_test.RUN, binding_cohort_test.cohort
        self.artifacts["binding-population.json"] = {
            "run": run, "installation": next(iter(one.values())), "revision": self.checkout, "passes": 2,
            "at_us": first["enqueued_us"] - 1, "population": list(first["population"]),
            "authority": first["initial_revision"], "invitations": first["invitations"],
        }
        self.artifacts["binding-original-28.json"] = dict(
            cohort.EXPECTED_FIXTURE, passes=2, valid=2, distinct_starts=2, overlap=False)
        self.artifacts["binding-invitations.json"] = cohort.invitation_plan(run)

        for stage, pods in zip(STAGES, (one, initial, five, initial, one), strict=True):
            self.artifacts[f"binding-installation-{stage}.json"] = next(iter(one.values()))
            self.artifacts[f"binding-ready-{stage}.json"] = dict(pods)
            self.artifacts[f"binding-served-{stage}.json"] = dict(pods)
            self.artifacts[f"binding-probe-{stage}.json"] = {"authorized_replicas": len(pods)}
        for stage, pods in zip(EARLY_STAGES, (one, initial, five, one), strict=True):
            self.artifacts[f"binding-early-installation-{stage}.json"] = next(iter(one.values()))
            self.artifacts[f"binding-early-ready-{stage}.json"] = dict(pods)
            self.artifacts[f"binding-early-served-{stage}.json"] = dict(pods)
            self.artifacts[f"binding-early-probe-{stage}.json"] = {"authorized_replicas": len(pods)}
        for size, raw, times, pods, name in zip(SIZES, trials, durations, (one, initial, five),
                                                ("one", "three", "five"), strict=True):
            # Keep the fixture receipts and authenticated probes on the same pods.
            names = dict(zip(sorted(raw["pods"]), sorted(pods), strict=True))
            raw["pods"] = [names[pod] for pod in raw["pods"]]
            for batch in (raw["warmup"], *raw["trials"]):
                for receipt in batch["receipts"]:
                    receipt["worker"] = names[receipt["worker"]]

            rates = [1_000_000 * cohort_size / duration for duration in times]
            metrics[f"{name}_per_second"] = median(rates)
            self.artifacts[f"binding-trials-{size}.json"] = raw
            self.artifacts[f"binding-rate-{size}.json"] = {
                "ids": raw["ids"].copy(), "replicas": size, "workers": size, "concurrent": size,
                "bindings": cohort_size, "rates": rates, "median_per_second": median(rates),
            }
        one_rate, three_rate, five_rate = (metrics[f"{n}_per_second"] for n in ("one", "three", "five"))
        metrics.update(speedup=three_rate / one_rate, five_vs_one_speedup=five_rate / one_rate,
                       five_vs_three_speedup=five_rate / three_rate)

        self.private_values = (
            window.binding, str(start), window.census["reports"][0]["fingerprint"],
            str(self.replacement_ready), str(self.replacement_ready + 5), str(window.end), str(window.end + 11),
            *five, *five.values(), window.pods[3], window.uids[3],
            trials[0]["ids"][0], trials[0]["fixture"][0][2], trials[0]["fixture"][0][3],
            "private-label", load["registrations"][0]["user_id"], binding_drain_test.C, boot,
        )

    def checked(self, artifacts):
        rates = [artifacts[f"binding-rate-{size}.json"] for size in SIZES]
        return report.checked_evidence(artifacts.__getitem__, artifacts[RESULTS], rates, artifacts[DATABASE], self.checkout)

    def changed(self, name, path, value):
        artifact = deepcopy(self.artifacts[name])
        section = artifact
        for field in path[:-1]:
            section = section[field]
        section[path[-1]] = value
        return self.artifacts | {name: artifact}

    def run_publisher(self, artifacts, *, throughput=False, performance_diagnostics=False, github_sha=None):
        sha = self.checkout
        with TemporaryDirectory() as folder:
            workspace = Path(folder)
            for name, value in artifacts.items():
                (workspace / name).write_text(json.dumps(value), encoding="utf-8")
            output = workspace / "public.json"
            source = ["--throughput", workspace] if throughput else [workspace / RESULTS]
            if performance_diagnostics:
                source.insert(0, "--performance-diagnostics")
            process = subprocess.run(
                [sys.executable, "-B", SCRIPT, *source, output],
                cwd=ROOT, env=os.environ | {"GITHUB_SHA": sha if github_sha is None else github_sha},
                capture_output=True, text=True, check=False,
            )
            return sha, process, output.read_text(encoding="utf-8") if output.exists() else None

    def test_throughput_can_publish_with_only_early_evidence(self):
        early = {
            name: value for name, value in self.artifacts.items()
            if name.startswith(("binding-early-", "binding-trials-", "binding-rate-"))
            or name in {"binding-population.json", "binding-original-28.json", "binding-invitations.json"}
        }
        sha, process, output = self.run_publisher(early, throughput=True)
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertEqual((process.stdout, process.stderr), ("", ""))
        public = json.loads(output)
        checked = self.checked(self.artifacts)
        self.assertEqual(public, {
            "report_type": "binding_throughput", "acceptance_complete": False, "head_sha": sha,
            "original_series_sha256": checked["original_series_sha256"],
            "performance_criterion": {
                "met": True,
                "first_claim_to_last_ack": {
                    "met": True, "three_vs_one_speedup": 1.75, "five_vs_one_speedup": 3.5,
                },
                "enqueue_to_last_ack": {
                    "met": True, "three_vs_one_speedup": 715_000 / 415_000, "five_vs_one_speedup": 715_000 / 215_000,
                },
                "unexplained_five_vs_three_boundaries": [],
            },
            "measurements": {name: self.artifacts[RESULTS][name] for name in (
                "cohort", "one_per_second", "three_per_second", "five_per_second",
                "speedup", "five_vs_one_speedup", "five_vs_three_speedup",
            )},
            **{name: checked[name] for name in ("topologies", "saturation", "throughput_authenticated")},
        })
        for private in (*self.private_values, early["binding-population.json"]["invitations"],
                        next(iter(early["binding-invitations.json"].values()))):
            self.assertNotIn(private, output)
        for key in ("enqueued_us", "ack_us", "failure_observations"):
            self.assertNotIn(f'"{key}"', output)
        _, process, output = self.run_publisher(early)
        self.assertEqual(process.returncode, 1)
        self.assertIsNone(output)

    def test_throughput_requires_original_p8_and_the_same_checkout(self):
        baseline = "binding-population.json"
        different_sha = "1" * 40 if self.checkout == "0" * 40 else "0" * 40
        for artifacts, github_sha, reason in (
            (self.artifacts, different_sha, "Unexpected checkout"),
            (self.changed(baseline, ("revision",), different_sha), None, "Incomplete performance measurements"),
            (self.changed(baseline, ("population", 22), "acb" + "e" * 17), None,
             "Incomplete performance measurements"),
            (self.changed("binding-original-28.json", ("valid",), 1), None, "Incomplete performance measurements"),
        ):
            with self.subTest(reason=reason):
                self.assert_throughput_rejected(artifacts, reason, github_sha=github_sha)

    def assert_throughput_rejected(self, artifacts, reason, *, github_sha=None):
        _, process, output = self.run_publisher(artifacts, throughput=True, github_sha=github_sha)
        self.assertEqual(process.returncode, 1)
        self.assertIsNone(output)
        self.assertEqual(process.stdout, "")
        self.assertEqual(process.stderr, f"Active-active evidence rejected: {reason}\n")

    def test_early_publisher_rejects_incomplete_retry_and_excess_consumer_load(self):
        source = "binding-trials-3.json"
        rows = self.artifacts[source]["trials"][0]["receipts"]
        attempts = rows[-1]["attempts"]
        path = ("trials", 0, "receipts", -1, "attempts")
        for conflict in ("scope", "snapshot", "clock", "40001", "40P01"):
            with self.subTest(conflict=conflict):
                retry = {"path": "snapshot", "elapsed_ns": 100, "conflict": conflict,
                         "staged": {"before_primary_acquire_ns": 100}, "staged_reached": 1}
                self.assert_throughput_rejected(self.changed(source, path, [retry, *attempts]),
                                                "Incomplete performance measurements")
        legacy = {"path": "legacy", "elapsed_ns": 100, "conflict": "40001", "lock_wait_ns": 10}
        self.assert_throughput_rejected(self.changed(source, path, [legacy, *attempts]),
                                        "Incomplete performance measurements")
        self.assertEqual(rows[0]["ack_us"], rows[6]["claimed_us"])
        overlap = self.changed(source, ("trials", 0, "receipts", 6, "claimed_us"), rows[0]["ack_us"] - 1)
        self.assert_throughput_rejected(overlap, "Incomplete performance measurements")

    def test_throughput_rejects_invalid_trials_and_unmatched_summaries(self):
        trial = "binding-trials-3.json"
        first = self.artifacts[trial]["trials"][0]["receipts"][0]
        terminal = ("trials", 0, "receipts", 0, "attempts", 1)
        phases = first["attempts"][-1]["apply_phases"].copy()
        del phases["execute_commands_ns"]
        for path, value in (
            (("trials", 0, "receipts", 0, "first"), first["target"] + 1),
            (("trials", 0, "receipts", 0, "attempts"), []),
            (("trials", 0, "receipts", 0, "ack_us"), first["claimed_us"]),
            (("trials", 0, "other_acks"), 1),
            (terminal + ("apply_phases",), phases),
            (terminal + ("path",), "private-unpublished-credential"),
            (("trials", 0, "resources", "pools"), []),
        ):
            with self.subTest(path=path):
                self.assert_throughput_rejected(self.changed(trial, path, value), "Incomplete performance measurements")

        inconsistent = self.changed("binding-rate-5.json", ("median_per_second",), 1)
        self.assert_throughput_rejected(inconsistent, "Trial results disagree with their summaries")

    def assert_failed_growth_diagnostics(self, artifacts, final_reason):
        sha, process, output = self.run_publisher(artifacts, throughput=True)
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertEqual(process.stdout, "")
        self.assertEqual(process.stderr, "Binding throughput diagnostics published. AA-11 performance criterion FAILED.\n")
        diagnostic = json.loads(output)
        self.assertEqual(diagnostic["head_sha"], sha)
        self.assertIs(diagnostic["acceptance_complete"], False)
        self.assertIs(diagnostic["performance_criterion"]["met"], False)
        for key in ("first_claim_to_last_ack_us", "enqueue_to_last_ack_us"):
            median_path = diagnostic["saturation"]["median_finishing_paths"][key]
            self.assertEqual(median_path["change_ns"], sum(median_path["phase_change_ns"].values()))
            self.assertEqual(set(median_path["median_worker_occupancy_ns"]), {"1", "3", "5"})
        _, final, final_output = self.run_publisher(artifacts)
        self.assertEqual(final.returncode, 1)
        self.assertIsNone(final_output)
        self.assertIn(final_reason, final.stderr)
        return diagnostic

    def test_throughput_publishes_complete_diagnostics_when_five_is_slower_than_one(self):
        self.load_evidence((*DURATIONS[:2], (800_000, 900_000, 1_000_000)))
        diagnostic = self.assert_failed_growth_diagnostics(self.artifacts, "Scaling benefit is missing or inconsistent")
        criterion = diagnostic["performance_criterion"]
        for boundary in ("first_claim_to_last_ack", "enqueue_to_last_ack"):
            self.assertGreater(criterion[boundary]["three_vs_one_speedup"], 1)
            self.assertLess(criterion[boundary]["five_vs_one_speedup"], 1)
            self.assertIs(criterion[boundary]["met"], False)
        self.assertEqual(set(criterion["unexplained_five_vs_three_boundaries"]),
                         {"first_claim_to_last_ack_us", "enqueue_to_last_ack_us"})
        trial = diagnostic["topologies"]["5"]["trials"][1]
        self.assertEqual(trial["concurrent"], 5)
        self.assertEqual(trial["work"]["apply_phases"]["execute_commands_ns"]["max"], 0)
        missing = self.artifacts.copy()
        del missing["binding-early-probe-5-1.json"]
        self.assert_throughput_rejected(missing, "Missing, malformed or inconsistent evidence")

    def test_throughput_publishes_complete_diagnostics_when_only_enqueue_criterion_fails(self):
        artifacts = self.with_slow_enqueue(3)
        diagnostic = self.assert_failed_growth_diagnostics(artifacts, "Performance criterion not met")
        criterion = diagnostic["performance_criterion"]
        self.assertIs(criterion["first_claim_to_last_ack"]["met"], True)
        self.assertIs(criterion["enqueue_to_last_ack"]["met"], False)
        self.assertLess(criterion["enqueue_to_last_ack"]["three_vs_one_speedup"], 1)

    def with_slow_enqueue(self, replicas):
        trial = f"binding-trials-{replicas}.json"
        slow_enqueue = deepcopy(self.artifacts[trial])
        fixture = binding_cohort_test.BindingCohortTest()
        for batch in slow_enqueue["trials"]:
            fixture.move_enqueue(batch, replicas, 500_000)
        return self.artifacts | {trial: slow_enqueue}

    def assert_window_performance_diagnostic(self, artifacts, *, first_claim_passed):
        sha, process, output = self.run_publisher(artifacts, performance_diagnostics=True)
        self.assertEqual(process.returncode, 3, process.stderr)
        self.assertEqual(process.stdout, "")
        self.assertEqual(process.stderr, "Active-active diagnostics published. AA-11 performance criterion FAILED.\n")
        diagnostic = json.loads(output)
        self.assertEqual(diagnostic["head_sha"], sha)
        self.assertIs(diagnostic["acceptance_complete"], False)
        criterion = diagnostic["performance_criterion"]
        self.assertIs(criterion["met"], False)
        self.assertIs(criterion["first_claim_to_last_ack"]["met"], first_claim_passed)
        self.assertIs(criterion["enqueue_to_last_ack"]["met"], not first_claim_passed)
        self.assertEqual(criterion["unexplained_five_vs_three_boundaries"], [])
        self.assertEqual(diagnostic["measurements"], artifacts[RESULTS])
        self.assertEqual(diagnostic["authenticated"], [
            {"replicas": size, "ready": size, "authorized": size} for size in (1, 3, 5, 3, 1)
        ])
        self.assertEqual(diagnostic["registrations"]["completed_in_window"], 450)
        self.assertEqual(diagnostic["window"]["replacement"]["useful_acks"], artifacts[DATABASE]["confirmed"])
        self.assertEqual(diagnostic["drain"]["closed_pairs"], artifacts[RESULTS]["drained"])
        self.assertEqual(diagnostic["rights_rechecks"], {
            "after_replacement": {"authorized_replicas": 3, "revoked_replicas": 3},
            "after_deletion": {"deleted_bindings": 1, "revoked_replicas": 3},
        })
        self.assertEqual(diagnostic["oauth_quotas"]["revision"], sha)
        self.assertNotIn("failure_observations", diagnostic["database"])
        for private in (*self.private_values, '"started_at_unix_ns"', '"checked_at_unix_ns"'):
            self.assertNotIn(private, output)
        for boundary in ("first_claim_to_last_ack_us", "enqueue_to_last_ack_us"):
            median_path = diagnostic["saturation"]["median_finishing_paths"][boundary]
            self.assertEqual(median_path["change_ns"], sum(median_path["phase_change_ns"].values()))

        with self.assertRaisesRegex(report.EvidenceRejected, "Performance criterion not met"):
            self.checked(artifacts)
        _, strict, strict_output = self.run_publisher(artifacts)
        self.assertEqual(strict.returncode, 1, strict.stderr)
        self.assertIsNone(strict_output)

    def test_window_diagnostic_preserves_a_failed_first_claim_growth_criterion(self):
        self.load_evidence((DURATIONS[0], (800_000, 900_000, 1_000_000), DURATIONS[2]))
        self.assert_window_performance_diagnostic(self.with_slow_enqueue(1), first_claim_passed=False)
        rates = [self.artifacts[f"binding-rate-{size}.json"] for size in SIZES]
        with self.assertRaisesRegex(report.EvidenceRejected, "Scaling benefit"):
            report.public_report(self.checkout, self.checkout, self.artifacts[RESULTS], self.artifacts[LOAD],
                                 rates, self.artifacts[DATABASE])

    def test_window_diagnostic_preserves_a_failed_enqueue_growth_criterion(self):
        self.assert_window_performance_diagnostic(self.with_slow_enqueue(3), first_claim_passed=True)

    def test_performance_diagnostic_mode_retains_the_acceptance_report_for_green_evidence(self):
        _, strict, accepted = self.run_publisher(self.artifacts)
        _, diagnostic, output = self.run_publisher(self.artifacts, performance_diagnostics=True)
        self.assertEqual(strict.returncode, 0, strict.stderr)
        self.assertEqual(diagnostic.returncode, 0, diagnostic.stderr)
        self.assertIsNotNone(accepted)
        self.assertEqual(output, accepted)

    def assert_window_diagnostic_rejected(self, artifacts, *, github_sha=None):
        _, process, output = self.run_publisher(artifacts, performance_diagnostics=True, github_sha=github_sha)
        self.assertEqual(process.returncode, 1, process.stderr)
        self.assertIsNone(output)
        self.assertEqual(process.stdout, "")
        self.assertNotIn("Traceback", process.stderr)

    def test_failing_performance_never_substitutes_for_complete_window_evidence(self):
        failed = self.with_slow_enqueue(3)
        for name in (RESULTS, LOAD, DATABASE, WINDOW, DRAIN, QUOTA, REPLACEMENT_PROBE, DELETE_PROBE,
                     "binding-probe-3-1.json", "binding-trials-5.json", "binding-original-28.json"):
            with self.subTest(missing=name):
                self.assert_window_diagnostic_rejected({key: value for key, value in failed.items() if key != name})

        for name, path, value in (
            (RESULTS, ("speedup",), 2),
            (LOAD, ("passed",), False),
            (DATABASE, ("unmatched",), 1),
            (WINDOW, ("p8", "completed_passes"), []),
            (DRAIN, ("closed_pairs",), 0),
            (REPLACEMENT_PROBE, ("revoked_replicas",), 2),
            (DELETE_PROBE, ("started_at_unix_ns",), self.artifacts[LOAD]["end_at_unix_ns"] - 1),
            ("binding-installation-3-1.json", (), "10000000-0000-0000-0000-000000000004"),
        ):
            with self.subTest(substituted=name, path=path):
                replacement = self.changed(name, path, value)[name] if path else value
                self.assert_window_diagnostic_rejected(failed | {name: replacement})

    def test_window_diagnostic_is_bound_to_the_checkout_and_quota_revision(self):
        failed = self.with_slow_enqueue(3)
        other_sha = "0" * 40 if self.checkout != "0" * 40 else "1" * 40
        self.assert_window_diagnostic_rejected(failed, github_sha=other_sha)
        for artifact in (QUOTA, "binding-population.json"):
            with self.subTest(artifact=artifact):
                self.assert_window_diagnostic_rejected(failed | {artifact: failed[artifact] | {"revision": other_sha}})

    def test_complete_window_survives_unexplained_plateaus_with_and_without_growth(self):
        for durations, growth in (((800_000, 900_000, 1_000_000), False), ((500_000,) * 3, True)):
            with self.subTest(growth=growth):
                self.load_evidence((*DURATIONS[:2], durations))
                sha, process, output = self.run_publisher(self.artifacts, performance_diagnostics=True)
                self.assertEqual(process.returncode, 3, process.stderr)
                result = json.loads(output)
                self.assertEqual(result["head_sha"], sha)
                self.assertIs(result["acceptance_complete"], False)
                criterion = result["performance_criterion"]
                self.assertIs(criterion["met"], False)
                self.assertNotIn("confirmed_saturation", result)
                self.assertEqual(set(criterion["unexplained_five_vs_three_boundaries"]),
                                 {"first_claim_to_last_ack_us", "enqueue_to_last_ack_us"})
                for boundary in ("first_claim_to_last_ack", "enqueue_to_last_ack"):
                    self.assertIs(criterion[boundary]["met"], growth)
                self.assertEqual(result["measurements"], self.artifacts[RESULTS])
                self.assertEqual(result["registrations"]["completed_in_window"], 450)
                self.assertEqual(result["drain"]["closed_pairs"], self.artifacts[RESULTS]["drained"])
                self.assertEqual(result["window"]["replacement"]["useful_acks"], self.artifacts[DATABASE]["confirmed"])
                self.assertEqual(result["oauth_quotas"]["revision"], sha)
                for private in (*self.private_values, '"started_at_unix_ns"', '"checked_at_unix_ns"'):
                    self.assertNotIn(private, output)
                self.assert_window_diagnostic_rejected({k: v for k, v in self.artifacts.items() if k != WINDOW})
                _, strict, rejected = self.run_publisher(self.artifacts)
                self.assertEqual(strict.returncode, 1)
                self.assertIsNone(rejected)

    def test_throughput_requires_pod_authentication_and_installation_at_every_stage(self):
        for stage in EARLY_STAGES:
            for proof in ("ready", "served", "probe", "installation"):
                missing = self.artifacts.copy()
                del missing[f"binding-early-{proof}-{stage}.json"]
                with self.subTest(stage=stage, proof=proof):
                    self.assert_throughput_rejected(missing, "Missing, malformed or inconsistent evidence")
        wrong_installation = self.artifacts | {"binding-early-installation-5-1.json": "10000000-0000-0000-0000-000000000004"}
        self.assert_throughput_rejected(wrong_installation, "Workload used a different installation")
        last = self.artifacts | {"binding-early-served-5-1.json": {}}
        self.assert_throughput_rejected(last, "Missing or inconsistent authenticated API probes")
        ready = self.artifacts["binding-early-ready-3-5.json"].copy()
        ready["kaname-api-private-unmeasured"] = ready.pop(next(iter(ready)))
        different = self.artifacts | {"binding-early-ready-3-5.json": ready, "binding-early-served-3-5.json": ready}
        self.assert_throughput_rejected(different, "Measured workers differ from authenticated pods")

    def test_reference_census_and_plan_bind_every_warmup_and_repetition(self):
        baseline = "binding-population.json"
        trial = "binding-trials-5.json"
        for name, path, value in (
            (baseline, ("population", 22), "acb" + "e" * 17),
            (baseline, ("at_us",), self.artifacts[trial]["warmup"]["enqueued_us"]),
            (baseline, ("authority",), 9001),
            (baseline, ("installation",), "11111111-1111-1111-1111-111111111111"),
            (baseline, ("revision",), "a" * 40),
            ("binding-original-28.json", ("valid",), 1),
            ("binding-original-28.json", ("invitations",), 419),
            ("binding-original-28.json", ("overlap",), True),
            ("binding-invitations.json", ("1",), "usr" + "1" * 17),
            (trial, ("warmup", "invitations"), "a" * 64),
            (trial, ("trials", 2, "initial_invitations"), "b" * 64),
        ):
            with self.subTest(name=name, path=path), self.assertRaisesRegex(ValueError, "Incomplete performance"):
                self.checked(self.changed(name, path, value))
        cohort = binding_cohort_test.cohort
        sample = deepcopy(self.artifacts[trial])
        sample["ids"] = sample["ids"][:10]
        with self.assertRaisesRegex(ValueError, "twelve"):
            cohort.link_baseline(self.artifacts[baseline], [sample])
        sample = deepcopy(self.artifacts[trial])
        for batch in (sample["warmup"], *sample["trials"]):
            batch["invitations"] = batch["initial_invitations"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "original P8"):
            cohort.link_baseline(self.artifacts[baseline], [sample])

    def test_registration_transaction_receipts_are_independently_required(self):
        for name, change in (
            (CLOCK, lambda p: p.update(checked_at_ns=self.artifacts[LOAD]["end_at_unix_ns"]-1)),
            (COMMITS, lambda rows: rows.pop()),
            (COMMITS, lambda rows: rows.append(rows[0])),
            (COMMITS, lambda rows: rows[12].update(user_id="usr"+"z"*17)),
            (COMMITS, lambda rows: rows[1].update(before_commit_ns=rows[1]["before_commit_ns"]+20_000)),
            ("binding-worker-8.json", lambda r: r.update(boot_id="wrong")),
            ("binding-worker-2.json", lambda r: r["attempts"][1].update(outcome="transport_error")),
            (LOAD, lambda r: r["registrations"][0].update(commit_lower_bound_ns=r["start_at_unix_ns"]+5)),
            (LOAD, lambda r: r["commit_observation"].update(matched=451)),
        ):
            with self.subTest(file=name):
                modified = deepcopy(self.artifacts[name])
                change(modified)
                with self.assertRaises(report.EvidenceRejected):
                    report.checked_registration_timing((self.artifacts | {name: modified}).__getitem__,
                                                       modified if name == LOAD else self.artifacts[LOAD])

    def test_checked_evidence_recomputes_all_five_stages(self):
        published = self.checked(self.artifacts)
        self.assertEqual(set(published), {"topologies", "saturation", "authenticated", "throughput_authenticated",
                                          "original_series_sha256",
                                          "window", "drain", "rights_rechecks", "commit_observation"})
        self.assertEqual(published["commit_observation"], {
            "http_only_bound_ns": 2_100_000_000, "matched": 450, "uncredited": 0, "uncertainty_ns": 2000,
        })
        self.assertEqual(published["throughput_authenticated"], [
            {"replicas": n, "ready": n, "authorized": n} for n in (1, 3, 5, 1)
        ])
        self.assertEqual(published["authenticated"], [
            {"replicas": n, "ready": n, "authorized": n} for n in (1, 3, 5, 3, 1)
        ])
        for n in SIZES:
            with self.subTest(replicas=n):
                topology = published["topologies"][str(n)]
                self.assertEqual(topology["rates"], self.artifacts[f"binding-rate-{n}.json"]["rates"])
                self.assertEqual(topology["warmup_trials"], 1)
                self.assertEqual(len(topology["trials"]), 3)
                cohort_size = self.artifacts[RESULTS]["cohort"]
                self.assertEqual(sum(topology["per_replica"]), 3 * cohort_size)
                self.assertEqual(topology["trials"][0]["work"]["phases"]["queue_ns"]["count"], cohort_size)
        self.assertEqual(published["window"]["p8"]["completed_passes"][0]["exact_generation_pairs"], 1)
        self.assertEqual(published["window"]["replacement"]["useful_acks"], self.artifacts[DATABASE]["confirmed"])
        self.assertEqual(published["drain"]["closed_pairs"], self.artifacts[RESULTS]["drained"])
        self.assertEqual(published["drain"]["deferred_pairs"], 1)
        self.assertEqual(published["rights_rechecks"], {
            "after_replacement": {"authorized_replicas": 3, "revoked_replicas": 3},
            "after_deletion": {"deleted_bindings": 1, "revoked_replicas": 3},
        })

    def test_main_writes_anonymous_report_for_real_checkout(self):
        sha, process, output = self.run_publisher(self.artifacts)
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertEqual((process.stdout, process.stderr), ("", ""))
        self.assertIsNotNone(output)
        public = json.loads(output)
        self.assertEqual(public["head_sha"], sha)
        self.assertEqual(public["measurements"], self.artifacts[RESULTS])
        self.assertEqual(public["registrations"]["completed_in_window"], 450)
        self.assertEqual(public["oauth_quotas"]["revision"], sha)
        self.assertNotIn("failure_observations", public["database"])
        self.assertNotIn("started_at_unix_ns", output)
        self.assertNotIn("checked_at_unix_ns", output)
        for section, details in self.checked(self.artifacts).items():
            self.assertEqual(public[section], details)
        for private in self.private_values:
            self.assertNotIn(private, output)

    def test_rejects_inconsistent_public_counts_and_trial_rate_summaries(self):
        rate = self.artifacts["binding-rate-3.json"]["rates"]
        cases = (
            (RESULTS, ("three_per_second",), 40, "Performance summary"),
            ("binding-rate-3.json", ("rates",), list(reversed(rate)), "Trial results disagree"),
            (RESULTS, ("root_revision_increase",), 500, "Window evidence disagrees"),
            (RESULTS, ("drained",), 13, "Drain disagrees"),
            (DATABASE, ("workers",), 3, "database receipt diagnostics"),
            (DRAIN, ("closed_pairs",), 11, "public drain reconciliation"),
        )
        for name, path, value, reason in cases:
            with self.subTest(artifact=name, path=path), self.assertRaisesRegex(ValueError, reason):
                self.checked(self.changed(name, path, value))
        for field in ("replicas", "workers", "concurrent"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.checked(self.changed("binding-rate-1.json", (field,), True))

    def test_rejects_window_registration_count_transferred_between_intervals(self):
        intervals = deepcopy(self.artifacts[WINDOW]["queue"]["intervals"])
        intervals[0]["fresh_registrations"] -= 1
        intervals[1]["fresh_registrations"] += 1
        self.assertGreater(intervals[0]["fresh_registrations"], 0)
        with self.assertRaises(ValueError):
            self.checked(self.changed(WINDOW, ("queue", "intervals"), intervals))

    def test_rejects_missing_phase_artifacts_and_unmeasured_intervals(self):
        for stage in STAGES:
            with self.subTest(stage=stage), self.assertRaises(KeyError):
                missing = self.artifacts.copy()
                del missing[f"binding-probe-{stage}.json"]
                self.checked(missing)
        intervals = self.artifacts[WINDOW]["queue"]["intervals"]
        with self.assertRaisesRegex(ValueError, "Missing 90-second queue intervals"):
            self.checked(self.changed(WINDOW, ("queue", "intervals"), intervals[:-1]))
        with self.assertRaisesRegex(ValueError, "Incomplete or failed full P8 evidence"):
            self.checked(self.changed(WINDOW, ("p8", "completed_passes"), []))

    def test_rights_probe_requires_exact_counts_and_time_bounds(self):
        end = self.artifacts[LOAD]["end_at_unix_ns"]
        equal = self.checked(self.changed(REPLACEMENT_PROBE, ("checked_at_unix_ns",), self.replacement_ready))
        last = self.checked(self.changed(REPLACEMENT_PROBE, ("checked_at_unix_ns",), end - 1))
        self.assertEqual(equal["rights_rechecks"], last["rights_rechecks"])
        for name, key, value in (
            (REPLACEMENT_PROBE, "authorized_replicas", 2),
            (REPLACEMENT_PROBE, "authorized_replicas", 3.0),
            (REPLACEMENT_PROBE, "revoked_replicas", 2),
            (REPLACEMENT_PROBE, "started_at_unix_ns", self.replacement_ready - 1),
            (REPLACEMENT_PROBE, "checked_at_unix_ns", self.replacement_ready - 1),
            (REPLACEMENT_PROBE, "checked_at_unix_ns", str(self.replacement_ready + 5)),
            (REPLACEMENT_PROBE, "checked_at_unix_ns", end),
            (DELETE_PROBE, "deleted_bindings", True),
            (DELETE_PROBE, "deleted_bindings", 0),
            (DELETE_PROBE, "revoked_replicas", 2),
            (DELETE_PROBE, "revoked_replicas", 3.0),
            (DELETE_PROBE, "started_at_unix_ns", end - 1),
            (DELETE_PROBE, "started_at_unix_ns", end + 12),
            (DELETE_PROBE, "checked_at_unix_ns", float(end + 500)),
        ):
            with self.subTest(name=name, key=key, value=value), self.assertRaisesRegex(
                ValueError, "Incomplete or inconsistent access evidence"
            ):
                self.checked(self.changed(name, (key,), value))

    def test_main_rejects_missing_substituted_or_mistimed_rights_probes(self):
        end = self.artifacts[LOAD]["end_at_unix_ns"]
        private = "private-rights-probe-credential"
        for name, phase, replacement in (
            (REPLACEMENT_PROBE, None, None),
            (DELETE_PROBE, None, None),
            (REPLACEMENT_PROBE, "pod replacement", self.artifacts["binding-probe-1-3.json"]),
            (DELETE_PROBE, "binding deletion", self.artifacts[REPLACEMENT_PROBE]),
            (REPLACEMENT_PROBE, "pod replacement", self.artifacts[REPLACEMENT_PROBE] | {"token": private}),
            (DELETE_PROBE, "binding deletion", self.artifacts[DELETE_PROBE] | {"token": private}),
            (REPLACEMENT_PROBE, "pod replacement", self.artifacts[REPLACEMENT_PROBE] | {"checked_at_unix_ns": end}),
            (DELETE_PROBE, "binding deletion", self.artifacts[DELETE_PROBE] | {"started_at_unix_ns": end - 1}),
        ):
            with self.subTest(name=name, phase=phase, replacement=replacement):
                artifacts = self.artifacts.copy()
                if replacement is None:
                    del artifacts[name]
                else:
                    artifacts[name] = replacement
                _, process, output = self.run_publisher(artifacts)
                self.assertEqual(process.returncode, 1)
                self.assertIsNone(output)
                self.assertEqual(process.stdout, "")
                message, counts = process.stderr.splitlines()
                reason = (f"Incomplete or inconsistent access evidence after {phase}" if phase is not None
                          else "Missing, malformed or inconsistent evidence")
                self.assertEqual(message, f"Active-active evidence rejected: {reason}")
                self.assertEqual(json.loads(counts)["confirmed"], self.artifacts[DATABASE]["confirmed"])
                for value in (*self.private_values, str(end - 1), private, name, "Traceback"):
                    self.assertNotIn(value, process.stderr)

    def test_rejects_pod_proofs_for_a_different_pod_or_uid(self):
        with self.assertRaisesRegex(ValueError, "different installation"):
            self.checked(self.artifacts | {"binding-installation-1-1.json": "20000000-0000-0000-0000-000000000005"})
        ready = self.artifacts["binding-early-ready-3-5.json"].copy()
        uid = ready.pop(next(iter(ready)))
        ready["kaname-api-private-unmeasured"] = uid
        with self.assertRaisesRegex(ValueError, "Measured workers differ"):
            self.checked(self.artifacts | {"binding-early-ready-3-5.json": ready, "binding-early-served-3-5.json": ready})

        ready = self.artifacts["binding-ready-5-3.json"].copy()
        ready[next(iter(ready))] = "10000000-0000-0000-0000-000000000004"
        with self.assertRaisesRegex(ValueError, "initial window topology changed"):
            self.checked(self.artifacts | {"binding-ready-5-3.json": ready, "binding-served-5-3.json": ready})
        with self.assertRaisesRegex(ValueError, "authenticated API probes"):
            self.checked(self.artifacts | {"binding-served-3-1.json": {}})
        with self.assertRaisesRegex(ValueError, "authenticated API probes"):
            self.checked(self.changed("binding-probe-1-1.json", ("authorized_replicas",), True))

    def test_rejects_duplicate_missing_or_skipped_receipts_and_measurements(self):
        name = "binding-trials-3.json"
        trials = self.artifacts[name]["trials"]
        receipts = trials[0]["receipts"]
        cases = (
            self.changed(name, ("trials", 0, "receipts"), [receipts[1], *receipts[1:]]),
            self.changed(name, ("trials", 0, "receipts"), receipts[1:]),
            self.changed(name, ("trials", 0, "receipts", 0, "first"), receipts[0]["target"] + 1),
            self.changed(name, ("trials",), trials[:-1]),
            self.changed(name, ("trials", 0, "resources", "pools"), []),
        )
        for kind, artifacts in zip(("duplicate receipt", "missing receipt", "skipped generation",
                                    "missing repeat", "missing pool observations"), cases, strict=True):
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, "Incomplete performance measurements"):
                self.checked(artifacts)
        for field in ("missing_pairs", "duplicate_pairs"):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "public drain reconciliation"):
                self.checked(self.changed(DRAIN, (field,), 1))

    def test_main_rejects_missing_or_private_evidence_without_writing_an_artifact(self):
        private = "private-unpublished-credential"
        malformed_worker = self.artifacts[WINDOW]["replacement"]["workers"][0] | {"token": private}
        database = deepcopy(self.artifacts[DATABASE])
        del database["timings"]["lock_hold_ms"]
        without_failures = self.artifacts[DATABASE].copy()
        del without_failures["failure_observations"]
        missing = self.artifacts.copy()
        del missing["binding-served-3-1.json"]
        bad_worker = self.changed(WINDOW, ("replacement", "workers", 0), malformed_worker)
        with self.assertRaisesRegex(ValueError, "anonymous pod contribution"):
            self.checked(bad_worker)
        for artifacts, reason in (
            (bad_worker, "Missing, malformed or inconsistent evidence"),
            (self.artifacts | {DATABASE: database}, "Missing latency measurements"),
            (self.artifacts | {DATABASE: without_failures}, "Missing or unexpected database measurements"),
            (missing, "Missing, malformed or inconsistent evidence"),
        ):
            with self.subTest(reason=reason):
                _, process, output = self.run_publisher(artifacts)
                self.assertEqual(process.returncode, 1)
                self.assertIsNone(output)
                self.assertEqual(process.stdout, "")
                message, counts = process.stderr.splitlines()
                self.assertTrue(message.startswith("Active-active evidence rejected: "))
                self.assertIn(reason, message)
                self.assertEqual(json.loads(counts)["confirmed"], self.artifacts[DATABASE]["confirmed"])
                for value in (*self.private_values, private, "binding-served-3-1.json", "Traceback"):
                    self.assertNotIn(value, process.stderr)


if __name__ == "__main__":
    unittest.main()
