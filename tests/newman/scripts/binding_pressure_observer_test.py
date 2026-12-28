# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Exercise the AC-15 observer with synthetic series and mocked Docker output."""

from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import binding_performance_acceptance_test as fixtures


SCRIPT = fixtures.ROOT / ".github/scripts/binding-pressure-observer.py"
spec = importlib.util.spec_from_file_location("binding_pressure_observer", SCRIPT)
observer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(observer)
CLUSTER = "kaname-own-keys-123456789-2"
IDS = [f"{value:064x}" for value in (11, 12, 13)]
NODES = {
    container: (f"{CLUSTER}-{suffix}", role, 300 + index)
    for index, (container, (suffix, role)) in enumerate(zip(IDS, observer.ROLES.items(), strict=True))
}
STARTED = "2026-12-27T11:22:33.987654321Z"
REJECTED = "CPU pressure observation was rejected"
MOCK_DIAGNOSTIC = "synthetic unexpected command output"


class BindingPressureObserverTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        series = fixtures.private_evidence(fixtures.fixture.series(0, 4, 200000))
        fixtures.extend_first_enqueue(series, 30000)
        cls.series = series
        cls.sha = series["binding-population.json"]["revision"]
        cls.start = series["binding-trials-1.json"]["warmup"]["enqueued_us"]
        cls.end = series["binding-trials-5.json"]["trials"][-1]["background_end"]["at_us"]

    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        private_root = Path(temp.name)
        self.arm = private_root / "arm"
        self.arm.mkdir(mode=0o700)
        self.work = private_root / "kind"
        self.work.mkdir()
        config = self.work / "kubeconfig"
        config.touch()
        self.claim = self.work / "kubeconfig.cluster"
        self.claim.write_text(CLUSTER + "\n")
        self.env = {"GITHUB_RUN_ID": "123456789", "GITHUB_RUN_ATTEMPT": "2", "GITHUB_SHA": self.sha,
                    "KANAME_KIND_CLUSTER": CLUSTER, "KANAME_KIND_PROFILE": "own", "KANAME_BINDING_LOAD": "true",
                    "KANAME_KIND_WORKDIR": str(self.work), "KUBECONFIG": str(config)}
        self.ids = IDS[:]
        self.nodes = NODES.copy()
        self.checkout = self.sha
        self.started = STARTED
        self.namespace = "private"
        self.status = "running"
        self.node_label = CLUSTER
        self.count = 100
        self.full_count = 20
        self.fail_probe = False
        self.probes = []
        self.invalid_pressure = None
        self.inventory_calls = 0

    def fake_subprocess(self, command, **options):
        self.assertTrue(options["capture_output"] and options["check"])
        if command[0] == "git":
            self.assertEqual(command, ("git", "-C", str(fixtures.ROOT), "rev-parse", "HEAD"))
            out = self.checkout + "\n"
        elif command[:3] == ("docker", "container", "ls"):
            self.assertEqual(command[3:], ("--all", "--no-trunc", "--filter",
                                          f"label={observer.CLUSTER_LABEL}={CLUSTER}", "--format", "{{.ID}}"))
            self.inventory_calls += 1
            # Docker listing order is unspecified and must not reorder PSI samples.
            out = "\n".join(self.ids if self.inventory_calls % 2 else self.ids[::-1]) + "\n"
        elif command[:3] == ("docker", "container", "inspect"):
            self.assertEqual(command[3:5], ("--format", "|".join(observer.INSPECT_FIELDS)))
            out = ""
            for container in command[5:]:
                name, role, _ = self.nodes[container]
                out += "|".join((container, "/" + name, self.node_label, role,
                                 self.status, self.namespace, self.started)) + "\n"
        elif command[:2] == ("docker", "exec"):
            self.assertEqual(command[3:], ("sh", "-c", observer.PROBE))
            self.assertIn("cat \"$root/cpu.pressure\"", command[-1])
            self.probes.append(command[2])
            if self.fail_probe:
                raise subprocess.CalledProcessError(1, command, output=MOCK_DIAGNOSTIC, stderr=MOCK_DIAGNOSTIC)
            _, _, inode = self.nodes[command[2]]
            if self.invalid_pressure is not None:
                out = f"{inode}\n{self.invalid_pressure}"
            else:
                out = (f"{inode}\nsome avg10=0.42 avg60=0.72 avg300=0.00 total={self.count}\n"
                       f"full avg10=0.00 avg60=0.01 avg300=0.00 total={self.full_count}\n")
        else:
            self.fail(f"unexpected mocked subprocess: {command[0]}")
        return subprocess.CompletedProcess(command, 0, stdout=out, stderr="")

    def run_edge(self, edge, *, at=None, command_times=None, failure=False):
        at = (self.start - 500 if edge == "before" else self.end + 500) if at is None else at
        timestamps_ns = None
        if command_times is not None:
            timestamps_ns = [value * 1_000 for interval in command_times for value in interval]
        with patch.dict(os.environ, self.env, clear=True), \
             patch.object(observer.subprocess, "run", side_effect=self.fake_subprocess), \
             patch.object(observer.time, "time_ns", return_value=at * 1_000, side_effect=timestamps_ns), \
             redirect_stdout(io.StringIO()) as stdout, redirect_stderr(io.StringIO()) as stderr:
            if failure:
                with self.assertRaises(SystemExit) as error:
                    observer.main([edge, str(self.arm)])
                self.assertEqual(error.exception.code, REJECTED)
            else:
                self.assertEqual(observer.main([edge, str(self.arm)]), 0)
        self.assertEqual((stdout.getvalue(), stderr.getvalue()), ("", ""))

    def save_series(self):
        private = self.arm / "private"
        private.mkdir()
        for name, record in self.series.items():
            (private / name).write_text(json.dumps(record))

    def assert_unpublished(self):
        self.assertTrue(all(not (self.arm / name).exists() for name in observer.OUTPUTS))

    def test_writes_valid_private_evidence_without_docker_id_or_node_name(self):
        self.run_edge("before")
        self.assert_unpublished()
        pending = self.arm / observer.PENDING
        self.assertEqual(stat.S_IMODE(pending.stat().st_mode), 0o600)
        self.save_series()
        self.count, self.full_count = 125, 22
        self.run_edge("after")

        self.assertFalse(pending.exists())
        self.assertEqual(self.probes, IDS * 2)
        read, before, after = observer.acceptance.control.load_arm(self.arm)
        self.assertEqual(read("binding-population.json"), self.series["binding-population.json"])
        self.assertEqual(observer.acceptance.control.cpu_pressure(before), [100] * 3)
        self.assertEqual(observer.acceptance.control.cpu_pressure(after), [125] * 3)
        series = observer.acceptance.read_series(self.arm, self.sha)
        pressure = observer.acceptance.read_pressure(self.arm, self.sha, series)
        self.assertEqual(pressure.wait_us, 75)
        self.assertEqual(pressure.started_at_us, self.start - 500)
        self.assertEqual(pressure.ended_at_us, self.end + 500)
        for name in observer.OUTPUTS:
            output = self.arm / name
            rendered = output.read_text()
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
            self.assertTrue(all(value not in rendered for value in [CLUSTER, STARTED, *IDS]))

    def test_cpu_counter_can_advance_through_the_outer_command_interval(self):
        offsets = range(0, len(IDS) * 60, 60)
        before = [(self.start - 550 + offset, self.start - 500 + offset) for offset in offsets]
        after = [(self.end + 500 + offset, self.end + 550 + offset) for offset in offsets]
        self.run_edge("before", command_times=before)
        self.save_series()
        self.count += after[0][1] - before[0][0] + 1
        self.run_edge("after", command_times=after, failure=True)
        self.assert_unpublished()

        self.count -= 1
        self.run_edge("after", command_times=after)
        observation = observer.acceptance.read_json(self.arm / "psi-observation.json")
        self.assertEqual(observation["schema_version"], 2)
        for row, (before_start, before_end), (after_start, after_end) in zip(
            observation["nodes"], before, after, strict=True
        ):
            self.assertEqual(row["before_start_unix_us"], before_start)
            self.assertEqual(row["before_unix_us"], before_end)
            self.assertEqual(row["after_unix_us"], after_start)
            self.assertEqual(row["after_end_unix_us"], after_end)

    def test_brackets_original_series_saved_in_kind_workspace(self):
        self.arm = self.work / "binding-cpu" / "original"
        self.arm.mkdir(mode=0o700, parents=True)
        baseline = ("binding-population.json", "binding-invitations.json", "binding-original-28.json")
        for name in baseline:
            fixtures.write_json(self.work / name, self.series[name])
        stale = self.work / "binding-trials-1.json"
        fixtures.write_json(stale, self.series[stale.name])
        self.run_edge("before", failure=True)
        self.assertEqual(self.probes, [])
        stale.unlink()

        self.run_edge("before")
        for name, record in self.series.items():
            if name not in baseline:
                fixtures.write_json(self.work / name, record)
        self.count += 25
        self.run_edge("after")

        self.assertEqual({path.name for path in self.arm.iterdir()}, set(observer.OUTPUTS))
        original = observer.acceptance.read_series(self.work, self.sha)
        observation = observer.acceptance.read_json(self.arm / "psi-observation.json")
        self.assertEqual(observation["series_sha256"], original.sha256)
        self.assertTrue(all((self.work / name).is_file() for name in self.series))

    def test_rejects_wrong_ci_installation_before_opening_any_node(self):
        for key, value in (("GITHUB_RUN_ID", "0"), ("GITHUB_RUN_ATTEMPT", "1"), ("GITHUB_SHA", "d" * 40),
                           ("KANAME_KIND_CLUSTER", "kaname-own-entry-123456789-2"), ("KANAME_KIND_PROFILE", "cnpg"),
                           ("KANAME_BINDING_LOAD", "false"), ("KIND_EXPERIMENTAL_PROVIDER", "podman")):
            with self.subTest(key=key), patch.dict(self.env, {key: value}):
                self.run_edge("before", failure=True)
        self.claim.write_text("kaname-unrelated\n")
        self.run_edge("before", failure=True)
        self.assertEqual(self.inventory_calls, 0)
        self.assertEqual(self.probes, [])
        self.assert_unpublished()

    def test_rejects_unexpected_node_inventory_before_exec(self):
        for changes in ({"ids": IDS[:2]}, {"ids": IDS + [IDS[2]]}, {"namespace": "host"}, {"status": "exited"},
                        {"node_label": "kaname-unrelated"},
                        {"nodes": NODES | {IDS[1]: (f"{CLUSTER}-worker", "control-plane", 301)}}):
            with self.subTest(changes=changes), patch.multiple(self, **changes):
                self.run_edge("before", failure=True)
        self.assertEqual(self.probes, [])
        self.assert_unpublished()

    def test_rejects_probe_failure_and_invalid_or_shared_cgroup(self):
        for changes in ({"fail_probe": True}, {"invalid_pressure": "some avg10=0.00 avg60=0.00 avg300=0.00 total=10\n"},
                        {"nodes": NODES | {IDS[1]: (f"{CLUSTER}-worker", "worker", 300)}},
                        {"invalid_pressure": "some unexpected diagnostic\nfull unexpected diagnostic\n"}):
            with self.subTest(changes=changes), patch.multiple(self, **changes):
                self.run_edge("before", failure=True)
                self.assertFalse((self.arm / observer.PENDING).exists())
        self.assert_unpublished()

    def test_rejects_restarted_node_changed_cgroup_and_counter_reset(self):
        self.run_edge("before")
        self.save_series()
        for changes in ({"started": "2026-12-27T11:22:34Z"},
                        {"nodes": NODES | {IDS[1]: (f"{CLUSTER}-worker", "worker", 500)}},
                        {"count": 99}, {"full_count": 19}, {"count": 2**63}):
            with self.subTest(changes=changes), patch.multiple(self, **changes):
                self.run_edge("after", failure=True)
                self.assertTrue((self.arm / observer.PENDING).is_file())
                self.assert_unpublished()

    def test_rejects_incomplete_or_unbracketed_series(self):
        self.run_edge("before")
        self.run_edge("after", failure=True)
        self.save_series()
        self.run_edge("after", at=self.end, failure=True)
        (self.arm / "private/binding-trials-1.json").unlink()
        self.run_edge("after", failure=True)
        self.assert_unpublished()

    def test_rejects_public_target_or_existing_evidence(self):
        self.arm.chmod(0o755)
        self.run_edge("before", failure=True)
        self.arm.chmod(0o700)
        self.run_edge("before")
        self.run_edge("before", failure=True)
        self.save_series()
        (self.arm / "psi-after").write_text("existing")
        self.run_edge("after", failure=True)
        self.assertEqual((self.arm / "psi-after").read_text(), "existing")
        self.assertFalse((self.arm / "psi-observation.json").exists())


if __name__ == "__main__":
    unittest.main()
