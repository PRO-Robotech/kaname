# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Exercise the interrupted keys report with synthetic throughput receipts."""

from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from binding_cpu_control_test import ROOT, readings, series
from binding_performance_acceptance_test import next_p8, private_evidence, series_digest


SCRIPT = ROOT / ".github/scripts/binding-partial-report.py"
PRIVATE = "synthetic-private-token@example.invalid"


def write_json(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


def save_series(root, run):
    root.mkdir(parents=True, exist_ok=True)
    for name, value in run.items():
        write_json(root / name, value)


def save_pressure(root, run):
    before, after = readings(100), readings(140)
    start = run["binding-trials-1.json"]["warmup"]["enqueued_us"] - 10
    end = run["binding-trials-5.json"]["trials"][-1]["background_end"]["at_us"] + 10
    root.mkdir(parents=True, exist_ok=True)
    (root / "psi-before").write_text(before, encoding="utf-8")
    (root / "psi-after").write_text(after, encoding="utf-8")
    write_json(root / "psi-observation.json", {
        "schema_version": 2, "head_sha": run["binding-population.json"]["revision"],
        "series_sha256": series_digest(run), "scope": "kind_node_cgroup_cpu_pressure",
        "before_sha256": sha256(before.encode()).hexdigest(), "after_sha256": sha256(after.encode()).hexdigest(),
        "nodes": [{"container_id": f"{index:064x}", "cgroup_inode": 1000 + index,
                   "before_start_unix_us": start - 1, "before_unix_us": start,
                   "after_unix_us": end, "after_end_unix_us": end + 1} for index in (1, 2, 3)],
    })


def process(work, output, sha):
    env = dict(os.environ)
    if sha is None:
        env.pop("GITHUB_SHA", None)
    else:
        env["GITHUB_SHA"] = sha
    return subprocess.run([sys.executable, "-B", SCRIPT, work, output], cwd=ROOT, env=env,
                          check=False, capture_output=True, text=True, timeout=30)


def publish(work, output, run):
    sha = run["binding-population.json"]["revision"]
    result = process(work, output, sha)
    assert (result.returncode, result.stdout, result.stderr) == (0, "", "")
    rendered = output.read_text(encoding="utf-8")
    report = json.loads(rendered)
    assert (report["status"], report["acceptance_complete"], report["head_sha"]) == ("diagnostic", False, sha)
    assert (report["report_type"], report["schema_version"], report["criterion"]) == (
        "binding_partial_report", 1, "AC-15",
    )
    return report, rendered


def overlap_resource_interval(earlier, later, overlap_us):
    last_ack = max(row["ack_us"] for row in earlier["receipts"])
    assert last_ack <= earlier["background_end"]["at_us"] < later["enqueued_us"]
    later_start = later["enqueued_us"] - later["resources"]["postgres"]["before_enqueue_seconds"] * 1e6
    pg = earlier["resources"]["postgres"]
    new_after = (later_start + overlap_us - last_ack) / 1e6
    pg["seconds"] += new_after - pg["after_ack_seconds"]
    pg["after_ack_seconds"] = new_after


class BindingPartialReportTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.observations = tuple(private_evidence(series(index, width, 500000))
                                 for index, width in enumerate((4, 4, 8, 4)))
        next_p8(cls.observations[-1])

    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.temp = Path(temporary.name)

    def test_interruption_retains_original_sealed_arms_and_received_repeats(self):
        original, before, expanded, _ = deepcopy(self.observations)
        work = self.temp / "work"
        cpu = work / "binding-cpu"
        save_series(work, original)
        save_pressure(cpu / "original", original)
        save_series(cpu / "before" / "private", before)
        save_pressure(cpu / "before", before)
        raw = expanded["binding-trials-3.json"]
        raw["trials"] = raw["trials"][:2]
        second = raw["trials"][1]
        for key in tuple(second):
            if key not in ("jobs", "enqueued_us", "background_start", "outside_work_start", "initial_revision",
                           "initial_invitations", "initial_population", "initial_fixture"):
                del second[key]
        for name in ("binding-rate-3.json", "binding-rate-5.json", "binding-trials-5.json"):
            del expanded[name]
        save_series(cpu / "expanded" / "private", expanded)
        marker = {"arm": "expanded", "phase": "measure"}
        write_json(cpu / "interrupted.json", marker)
        (work / "kubeconfig").write_text(PRIVATE, encoding="utf-8")

        report, rendered = publish(work, self.temp / "diagnostic.json", original)

        assert report["reason"] == "control_interrupted"
        assert report["interruption"] == marker
        runs = report["series"]
        assert {arm: row["series_evidence"] for arm, row in runs.items()} == {
            "original": "verified", "before": "verified", "expanded": "missing", "restored": "missing",
        }
        for arm in ("original", "before"):
            assert runs[arm]["pressure_evidence"] == "verified"
            assert runs[arm]["pressure_observations"]["node_cpu_wait_us_sum"] == 120
            assert all(row["state"] == "verified" for stage in runs[arm]["topologies"].values()
                       for row in [stage["warmup"], *stage["repeats"]])
        one, three, five = (runs["expanded"]["topologies"][n] for n in ("1", "3", "5"))
        assert len(one["repeats"]) == 3 and all(row["state"] == "verified" for row in one["repeats"])
        assert three["warmup"]["state"] == "verified"
        assert [row["state"] for row in three["repeats"]] == ["verified", "incomplete", "missing"]
        assert three["repeats"][1:] == [{"state": "incomplete"}, {"state": "missing"}]
        assert five["warmup"] == {"state": "missing"}
        measured = three["repeats"][0]["observations"]
        assert (measured["confirmed"], measured["concurrent"], measured["effective_cpus"]) == (12, 3, 8)
        assert measured["enqueue_to_last_ack_us"] > measured["first_claim_to_last_ack_us"]
        for forbidden in (original["binding-population.json"]["installation"], raw["ids"][0], raw["pods"][0],
                          original["binding-population.json"]["invitations"], "private-label", PRIVATE,
                          '"container_id"', '"enqueued_us"', '"ack_us"', '"resources"', '"fixture"', '"series_sha256"'):
            assert forbidden not in rendered

    def test_preserves_timed_out_receipt_counts_only_for_the_interrupted_series(self):
        original, before, expanded, _ = deepcopy(self.observations)
        work = self.temp / "work"
        cpu = work / "binding-cpu"
        save_series(work, original)
        save_pressure(cpu / "original", original)
        save_series(cpu / "before" / "private", before)
        save_pressure(cpu / "before", before)
        write_json(cpu / "interrupted.json", {"arm": "expanded", "phase": "measure"})
        raw = expanded["binding-trials-5.json"]
        batch = raw["trials"][0]
        receipt, *rest = batch["receipts"]
        progress = {"reason": "deadline", "unconfirmed": {receipt["id"]: receipt["target"]},
                    "receipts": {r["id"]: [r["id"], r["target"], r["last"], r["outcome"], r["ack_us"]]
                                 for r in rest}}
        raw["trials"] = [{k: batch[k] for k in ("jobs", "enqueued_us", "background_start", "outside_work_start",
                                                "initial_revision", "initial_invitations", "initial_population",
                                                "initial_fixture")} | {"incomplete": progress}]
        del expanded["binding-rate-5.json"]

        def observe(label):
            save_series(cpu / "expanded" / "private", expanded)
            report, rendered = publish(work, self.temp / f"{label}.json", original)
            assert receipt["id"] not in rendered and rest[0]["id"] not in rendered and PRIVATE not in rendered
            assert report["series"]["original"]["topologies"]["5"]["repeats"][0]["state"] == "verified"
            return report["series"]["expanded"]["topologies"]["5"]["repeats"][0]

        assert observe("deadline") == {"state": "incomplete", "reason": "deadline", "observed": 11, "unconfirmed": 1}
        progress["reason"] = PRIVATE
        assert observe("invalid-reason") == {"state": "invalid"}
        progress["reason"] = "observation_failed"
        progress["unconfirmed"][receipt["id"]] += 1
        assert observe("invalid-missing") == {"state": "invalid"}
        progress["unconfirmed"][receipt["id"]] -= 1
        progress["receipts"][rest[0]["id"]][1] += 1
        assert observe("invalid-receipt") == {"state": "invalid"}

    def test_falls_back_to_other_repeats_and_verified_ack_intervals(self):
        original, before, *_ = deepcopy(self.observations)
        work = self.temp / "work"
        private = work / "binding-cpu" / "before" / "private"
        save_series(work, original)
        damaged = before["binding-trials-3.json"]["trials"]
        damaged[0]["resources"]["cpu"] = {"diagnostics": PRIVATE}
        damaged[1]["receipts"][0]["match"] = False
        del damaged[2]["resources"]
        save_series(private, before)
        (private / "binding-trials-5.json").write_text("{", encoding="utf-8")

        report, rendered = publish(work, self.temp / "diagnostic.json", original)

        assert report["reason"] == "invalid_control_evidence"
        assert report["interruption_evidence"] == "missing"
        assert "interruption" not in report
        control = report["series"]["before"]
        stages = control["topologies"]
        assert control["series_evidence"] == "invalid"
        assert stages["1"]["warmup"]["state"] == "verified"
        assert stages["3"]["repeats"][1] == {"state": "invalid"}
        for index, resource_state in ((0, "invalid"), (2, "missing")):
            row = stages["3"]["repeats"][index]
            assert (row["state"], row["resource_evidence"]) == ("completion_verified", resource_state)
            assert row["observations"]["confirmed"] == 12
            assert "effective_cpus" not in row["observations"]
        assert stages["5"]["warmup"] == {"state": "invalid"}
        assert PRIVATE not in rendered

    def test_rejects_receipt_reused_in_another_slot(self):
        for source, destination in ((0, 1), (1, 0), ("warmup", 0)):
            with self.subTest(source=source, destination=destination):
                original = deepcopy(self.observations[0])
                raw = original["binding-trials-3.json"]
                repeats = raw["trials"]
                repeats[destination] = deepcopy(raw["warmup"] if source == "warmup" else repeats[source])
                work = self.temp / f"duplicate-{source}-{destination}"
                save_series(work, original)

                report, _ = publish(work, self.temp / f"duplicate-{source}-{destination}.json", original)

                assert report["reason"] == "invalid_original_evidence"
                observed = report["series"]["original"]
                assert observed["series_evidence"] == "invalid"
                assert "five_vs_three" not in observed
                three = observed["topologies"]["3"]
                duplicate = {"state": "invalid", "reasons": ["ack_interval_order"]}
                assert three["repeats"][destination] == duplicate
                duplicate_origin = three["warmup"] if source == "warmup" else three["repeats"][source]
                assert duplicate_origin == duplicate
                assert three["repeats"][2]["state"] == "verified"
                assert all(row["state"] == "verified" for row in observed["topologies"]["5"]["repeats"])

    def test_rejects_reordered_slots_and_keeps_independent_completion(self):
        for swap_warmup in (False, True):
            with self.subTest(swap_warmup=swap_warmup):
                original = deepcopy(self.observations[0])
                raw = original["binding-trials-3.json"]
                repeats = raw["trials"]
                if swap_warmup:
                    raw["warmup"], repeats[0] = repeats[0], raw["warmup"]
                    del raw["warmup"]["resources"]
                else:
                    repeats[0], repeats[1] = repeats[1], repeats[0]
                del repeats[2]["resources"]
                work = self.temp / f"reordered-{swap_warmup}"
                save_series(work, original)

                report, _ = publish(work, self.temp / f"reordered-{swap_warmup}.json", original)

                observed = report["series"]["original"]
                assert observed["series_evidence"] == "invalid"
                three = observed["topologies"]["3"]
                reordered = {"state": "invalid", "reasons": ["ack_interval_order"]}
                assert three["repeats"][0] == reordered
                swapped = three["warmup"] if swap_warmup else three["repeats"][1]
                assert swapped == reordered
                assert three["repeats"][2]["state"] == "completion_verified"
                assert three["repeats"][2]["observations"]["confirmed"] == 12

    def test_checks_order_across_an_invalid_slot_in_partial_series(self):
        original = deepcopy(self.observations[0])
        raw = original["binding-trials-3.json"]
        first, corrupt, last = raw["trials"]
        corrupt["receipts"][0]["match"] = False
        raw["trials"] = [last, corrupt, first]
        del original["binding-rate-3.json"]
        work = self.temp / "work"
        save_series(work, original)

        report, _ = publish(work, self.temp / "diagnostic.json", original)

        observed = report["series"]["original"]
        assert observed["series_evidence"] == "missing"
        three = observed["topologies"]["3"]
        assert three["warmup"]["state"] == "verified"
        reordered = {"state": "invalid", "reasons": ["ack_interval_order"]}
        assert three["repeats"] == [reordered, {"state": "invalid"}, reordered]
        assert all(row["state"] == "verified" for row in observed["topologies"]["5"]["repeats"])

    def test_rejects_reused_generation_across_topologies_with_distinct_times(self):
        original = deepcopy(self.observations[0])
        earlier = original["binding-trials-1.json"]["trials"][-1]
        later = original["binding-trials-3.json"]["warmup"]
        row = later["receipts"][0]
        binding = row["id"]
        later["jobs"][binding] = earlier["jobs"][binding]
        later["completed_jobs"][binding] = earlier["completed_jobs"][binding]
        generation = earlier["jobs"][binding][0]
        row.update(target=generation, first=generation, last=generation)
        work = self.temp / "work"
        save_series(work, original)

        report, _ = publish(work, self.temp / "diagnostic.json", original)

        observed = report["series"]["original"]
        assert observed["series_evidence"] == "invalid"
        one, three = (observed["topologies"][size] for size in ("1", "3"))
        assert one["repeats"][-1] == three["warmup"] == {
            "state": "invalid", "reasons": ["generation_order"],
        }
        assert all(row["state"] == "verified" for row in [*one["repeats"][:-1], *three["repeats"]])

    def test_enqueue_must_follow_the_previous_ack_window_strictly(self):
        original = deepcopy(self.observations[0])
        earlier, later, _ = original["binding-trials-3.json"]["trials"]
        earlier["background_end"]["at_us"] = later["enqueued_us"]
        work = self.temp / "work"
        save_series(work, original)

        report, _ = publish(work, self.temp / "diagnostic.json", original)

        observed = report["series"]["original"]
        assert observed["series_evidence"] == "invalid"
        three = observed["topologies"]["3"]
        conflict = {"state": "invalid", "reasons": ["ack_interval_order"]}
        assert three["repeats"][:2] == [conflict, conflict]
        assert three["repeats"][2]["state"] == "verified"

    def test_resource_overlap_uses_the_full_series_clock_tolerance(self):
        for overlap_us in (0, 1, 1.25, 5_000):
            with self.subTest(overlap_us=overlap_us):
                original = deepcopy(self.observations[0])
                raw = original["binding-trials-3.json"]
                earlier, later, _ = raw["trials"]
                overlap_resource_interval(earlier, later, overlap_us)
                work = self.temp / f"work-{overlap_us}"
                save_series(work, original)

                report, rendered = publish(work, self.temp / f"diagnostic-{overlap_us}.json", original)

                observed = report["series"]["original"]
                three = observed["topologies"]["3"]
                assert three["warmup"]["state"] == three["repeats"][2]["state"] == "verified"
                if overlap_us <= 1:
                    assert observed["series_evidence"] == "verified"
                    assert all(row["state"] == "verified" for row in three["repeats"])
                else:
                    assert observed["series_evidence"] == "invalid"
                    assert report["reason"] == "invalid_original_evidence"
                    conflict = {"state": "invalid", "reasons": ["resource_interval_overlap"]}
                    assert three["repeats"][:2] == [conflict, conflict]
                    assert "five_vs_three" not in observed
                assert all(row["state"] == "verified" for row in observed["topologies"]["5"]["repeats"])
                assert raw["ids"][0] not in rendered and raw["pods"][0] not in rendered

    def test_resource_overlap_across_an_incomplete_repeat(self):
        original = deepcopy(self.observations[0])
        raw = original["binding-trials-3.json"]
        earlier, middle, later = raw["trials"]
        overlap_resource_interval(earlier, later, 5_000)
        raw["trials"][1] = {key: middle[key] for key in (
            "jobs", "enqueued_us", "background_start", "outside_work_start", "initial_revision",
            "initial_invitations", "initial_population", "initial_fixture",
        )}
        del original["binding-rate-3.json"]
        work = self.temp / "work"
        save_series(work, original)

        report, _ = publish(work, self.temp / "diagnostic.json", original)

        observed = report["series"]["original"]
        assert observed["series_evidence"] == "missing"
        three = observed["topologies"]["3"]
        conflict = {"state": "invalid", "reasons": ["resource_interval_overlap"]}
        assert three["repeats"] == [conflict, {"state": "incomplete"}, conflict]
        assert three["warmup"]["state"] == "verified"

    def test_uses_only_valid_resource_and_measured_ack_metrics(self):
        original = deepcopy(self.observations[0])
        raw = original["binding-trials-3.json"]
        earlier, later, no_metrics = raw["trials"]
        overlap_resource_interval(earlier, later, 100_000)
        earlier["resources"]["cpu"]["nodes"][0]["cpu_seconds"] = float("inf")
        del no_metrics["resources"]
        attempt = no_metrics["receipts"][0]["attempts"][-1]
        # A warmup may use an old-format receipt. A measured repeat needs the phase masks.
        for name in ("apply_phases", "apply_reached", "staged", "staged_reached"):
            del attempt[name]
        work = self.temp / "work"
        save_series(work, original)

        report, rendered = publish(work, self.temp / "diagnostic.json", original)

        observed = report["series"]["original"]
        assert observed["series_evidence"] == "invalid"
        first, second, third = observed["topologies"]["3"]["repeats"]
        assert (first["state"], first["resource_evidence"]) == ("completion_verified", "invalid")
        assert first["observations"]["confirmed"] == 12
        assert "effective_cpus" not in first["observations"]
        assert second["state"] == "verified"
        assert third == {"state": "invalid"}
        assert "Infinity" not in rendered

    def test_rejects_unrecognized_marker_fields_and_values(self):
        work = self.temp / "work"
        save_series(work, self.observations[0])
        cpu = work / "binding-cpu"
        cpu.mkdir()
        markers = (
            {"arm": "expanded", "phase": "measure", "response": PRIVATE},
            {"arm": PRIVATE, "phase": "measure"},
            {"arm": "expanded", "phase": PRIVATE},
            {"arm": "original", "phase": "measure"},
        )
        for index, marker in enumerate(markers):
            with self.subTest(marker=marker):
                write_json(cpu / "interrupted.json", marker)
                report, rendered = publish(work, self.temp / f"diagnostic-{index}.json", self.observations[0])
                assert report["reason"] == "incomplete_control_evidence"
                assert report["interruption_evidence"] == "invalid"
                assert "interruption" not in report
                assert PRIVATE not in rendered

    def test_keeps_diagnostic_status_after_all_repeats_before_failed_verification(self):
        original, *arms = self.observations
        work = self.temp / "work"
        cpu = work / "binding-cpu"
        save_series(work, original)
        save_pressure(cpu / "original", original)
        for name, run in zip(("before", "expanded", "restored"), arms, strict=True):
            save_series(cpu / name / "private", run)
            save_pressure(cpu / name, run)
        marker = {"arm": "restored", "phase": "verify"}
        write_json(cpu / "interrupted.json", marker)

        report, _ = publish(work, self.temp / "diagnostic.json", original)

        assert report["reason"] == "control_interrupted"
        assert report["interruption"] == marker
        restored = report["series"]["restored"]
        assert restored["series_evidence"] == restored["pressure_evidence"] == "verified"
        assert "five_vs_three" in restored
        assert all(row["state"] == "verified" for stage in restored["topologies"].values()
                   for row in [stage["warmup"], *stage["repeats"]])


    def test_rejects_linked_inputs_and_keeps_independent_observations(self):
        original, before, *_ = self.observations
        work = self.temp / "work"
        save_series(work, original)
        cpu = work / "binding-cpu"
        cpu.mkdir()
        outside = self.temp / "outside"
        save_series(outside / "private", before)
        (cpu / "before").symlink_to(outside)
        (work / "binding-rate-5.json").unlink()
        (work / "binding-rate-5.json").symlink_to(outside / "private" / "binding-rate-5.json")

        report, _ = publish(work, self.temp / "diagnostic.json", original)

        assert report["reason"] == "invalid_original_evidence"
        original, before = (report["series"][arm] for arm in ("original", "before"))
        assert original["series_evidence"] == before["series_evidence"] == "invalid"
        assert all(row["state"] == "verified" for row in original["topologies"]["5"]["repeats"])
        assert all(row == {"state": "invalid"} for row in before["topologies"]["1"]["repeats"])


    def test_checkout_and_destination_fail_closed(self):
        work = self.temp / "work"
        output = self.temp / "diagnostic.json"
        save_series(work, self.observations[0])
        sha = self.observations[0]["binding-population.json"]["revision"]
        for rejected_sha in (None, PRIVATE, ("0" if sha[0] != "0" else "1") + sha[1:]):
            rejected = process(work, output, rejected_sha)
            assert rejected.returncode == 1
            assert not output.exists()
            assert PRIVATE not in rejected.stderr

        output.write_text(PRIVATE, encoding="utf-8")
        link = self.temp / "link.json"
        link.symlink_to(output)
        for destination in (work, output, link, self.temp / "missing" / "report.json"):
            rejected = process(work, destination, sha)
            assert rejected.returncode == 1
            assert PRIVATE not in rejected.stderr
        assert output.read_text(encoding="utf-8") == PRIVATE
        assert link.is_symlink()
