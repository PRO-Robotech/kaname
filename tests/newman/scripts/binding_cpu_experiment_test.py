#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Check orchestration with local fixture files and simulated Docker responses."""

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import yaml


ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("cpu_experiment", ROOT / ".github/scripts/binding-cpu-experiment.py")
experiment = importlib.util.module_from_spec(spec)
spec.loader.exec_module(experiment)


class CpuExperimentTest(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(TemporaryDirectory()))
        self.control = self.work / "binding-cpu"
        self.env = {"KANAME_KIND_WORKDIR": str(self.work), "KUBECONFIG": str(self.work / "kubeconfig")}
        for name in experiment.BASELINE:
            (self.work / name).write_text(name)
        self.nodes = tuple((letter * 64, "incarnation") for letter in "abc")
        self.configured = ""
        self.events = []
        self.count = 0
        self.fail = None
        self.plan = True
        self.available = "0-3"
        self.enterContext(patch.object(experiment.pressure, "current_installation", return_value=("cluster", "sha")))
        self.identities = self.enterContext(patch.object(experiment.pressure, "current_nodes", return_value=self.nodes))
        self.enterContext(patch.object(experiment.pressure, "run", side_effect=self.docker))
        self.enterContext(patch.object(experiment.pressure, "observe", side_effect=self.observe))
        self.enterContext(patch.object(experiment.subprocess, "run", side_effect=self.command))

    def docker(self, *args):
        self.assertEqual(args[0], "docker")
        if args[1] == "exec":
            self.assertIn(args[2], [node[0] for node in self.nodes])
            self.assertEqual(args[3:], ("cat", "/sys/fs/cgroup/cpuset.cpus.effective"))
            return self.configured or self.available
        ids = tuple(node[0] for node in self.nodes)
        self.assertEqual(args[-3:], ids)
        if args[2] == "inspect":
            return "\n".join(f"{identity}|{self.configured}" for identity in ids)
        self.assertEqual(args[1:4], ("container", "update", "--cpuset-cpus"))
        if args[4]:
            self.configured = args[4]
        self.events.append(("select", self.configured))
        if self.fail == "partial" and self.configured == "0,1,2":
            raise subprocess.CalledProcessError(1, "docker")
        return ""

    def observe(self, edge, root, env):
        self.assertEqual(self.env, env)
        initial = root.name == "original"
        self.assertEqual((self.control / "plan.json").exists(), not initial)
        self.events.append((edge, root.name))
        private = self.work if initial else root / "private"
        if edge == "before":
            self.assertFalse((private / "binding-trials-1.json").exists())
            return
        self.assertEqual((private / "binding-early-history/complete").read_text(), str(self.count))
        self.assertEqual((private / "binding-trials-1.json").read_text(), str(self.count))
        for name in experiment.BASELINE:
            self.assertEqual((private / name).read_text(), name)

    def command(self, cmd, **kwargs):
        if cmd[-1] == "--plan-observed-cpu":
            self.assertEqual(self.count, 1)
            self.assertEqual(Path(cmd[-3]), self.work)
            self.events.append(("plan", self.count))
            if self.plan:
                Path(cmd[-2]).write_text("plan")
            return subprocess.CompletedProcess(cmd, 0 if self.plan else 3)
        self.assertEqual(cmd, [str(experiment.PRODUCT), "binding-throughput"])
        self.assertTrue(kwargs["check"])
        self.count += 1
        self.events.append(("measure", self.count))
        (self.work / "binding-early-history").mkdir()
        (self.work / "binding-early-history/complete").write_text(str(self.count))
        (self.work / "binding-trials-1.json").write_text(str(self.count))
        if self.fail == "interrupt" and self.count == 3:
            raise KeyboardInterrupt
        if self.fail == "control" and self.count == 3:
            raise subprocess.CalledProcessError(1, "binding-throughput")

    def original(self):
        self.assertEqual((self.work / "binding-trials-1.json").read_text(), "1")
        self.assertEqual((self.work / "binding-early-history/complete").read_text(), "1")
        self.assertEqual(self.configured, "0,1,2,3")

    def test_exactly_once_in_order_and_original_files_restored(self):
        experiment.experiment(self.env)
        self.original()
        self.assertEqual(self.events, [
            ("select", "0,1,2"), ("before", "original"), ("measure", 1), ("after", "original"), ("plan", 1),
            ("before", "before"), ("measure", 2), ("after", "before"),
            ("select", "0,1,2,3"), ("before", "expanded"), ("measure", 3), ("after", "expanded"),
            ("select", "0,1,2"), ("before", "restored"), ("measure", 4), ("after", "restored"),
            ("select", "0,1,2,3"),
        ])

    def test_no_control_does_not_overwrite_or_repeat(self):
        self.plan = False
        experiment.experiment(self.env)
        self.original()
        self.assertEqual(self.count, 1)
        self.assertEqual(list(self.control.iterdir()), [self.control / "original"])

    def test_interrupted_arm_preserves_original_and_failed_arm(self):
        self.fail = "interrupt"
        with self.assertRaises(KeyboardInterrupt):
            experiment.experiment(self.env)
        self.original()
        self.assertEqual((self.control / "expanded/private/binding-trials-1.json").read_text(), "3")
        self.assertFalse((self.control / "restored").exists())

    def test_control_failure_requires_recovered_installation_and_remains_open(self):
        self.fail = "control"
        with patch.object(experiment, "verify_recovered") as verify:
            experiment.experiment(self.env)
        verify.assert_called_once_with(self.env, "cluster", "sha", self.work)
        self.original()
        self.assertEqual(json.loads((self.control / "interrupted.json").read_text()),
                         {"arm": "expanded", "phase": "measure"})
        self.assertEqual((self.control / "before/private/binding-trials-1.json").read_text(), "2")
        self.assertEqual((self.control / "expanded/private/binding-trials-1.json").read_text(), "3")
        self.assertFalse((self.control / "restored").exists())

    def test_resume_checks_installation_on_both_sides_of_product_assertion(self):
        with (patch.object(experiment.acceptance, "read_series") as series,
              patch.object(experiment.pressure, "run") as uid,
              patch.object(experiment.subprocess, "run") as product):
            series.return_value.workload = [{"installation": "own"}]
            uid.side_effect = ("other", "own", "other", "own", "own")
            for _ in range(2):
                with self.assertRaises(ValueError):
                    experiment.verify_recovered(self.env, "cluster", "sha", self.work)
            experiment.verify_recovered(self.env, "cluster", "sha", self.work)
            self.assertEqual(product.call_count, 2)
            product.assert_called_with([str(experiment.PRODUCT), "assert"], stdin=subprocess.DEVNULL, check=True)

    def test_interrupted_return_must_confirm_cleanup_before_recovery(self):
        (self.work / "binding-return-preference.json").touch()
        with self.assertRaisesRegex(ValueError, "preference cleanup unconfirmed"):
            experiment.verify_recovered(self.env, "cluster", "sha", self.work)

    def test_partial_update_rolls_back(self):
        self.fail = "partial"
        with self.assertRaises(subprocess.CalledProcessError):
            experiment.experiment(self.env)
        self.assertEqual(self.events, [("select", "0,1,2"), ("select", "0,1,2,3")])

    def test_replaced_node_aborts_before_updates(self):
        self.identities.side_effect = [self.nodes, self.nodes[:2]]
        with self.assertRaises(ValueError):
            experiment.experiment(self.env)
        self.assertFalse(self.events)

    def test_noncontiguous_set_and_existing_restrictions(self):
        self.available = "2-4,8-12"
        allocation = experiment.Allocation("cluster")
        self.assertEqual(allocation.base, (2, 3, 4, 8))
        self.assertEqual(allocation.wide, (2, 3, 4, 8, 9, 10, 11, 12))
        self.configured = "2-4"
        with self.assertRaises(ValueError):
            experiment.Allocation("cluster")
        self.assertFalse(self.events)

    def test_corrupt_cpu_list_is_rejected(self):
        for setting in ("", "1-0", "0-2,2", "1,1", "0,,2", "a", "10,0-1"):
            with self.subTest(setting=setting), self.assertRaises(ValueError):
                experiment.cpu_ids(setting)


class WorkflowControlTest(unittest.TestCase):
    def test_control_inputs_are_mandatory_and_diagnostics_cannot_pass_acceptance(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/e2e-newman.yml").read_text())
        steps = workflow["jobs"]["chart-own"]["steps"]
        check, = (step for step in steps if step.get("id") == "binding_acceptance")
        self.assertEqual(check["if"], "env.KANAME_P12_EXPERIMENT == '' && matrix.half == 'keys'")
        for mode, diag, outcome in (("plan", 0, 3), ("plan", 3, 3), ("plan", 0, 0),
                                    ("plan", 1, 1), ("plan", 1, 0), ("none", 0, 0), ("partial", 0, 1)):
            with self.subTest(mode=mode, diag=diag, outcome=outcome), TemporaryDirectory() as name:
                base = Path(name)
                control = base / "binding-cpu"
                control.mkdir()
                if mode == "plan":
                    (control / "plan.json").touch()
                if mode != "none":
                    for arm in experiment.acceptance.ARM_NAMES:
                        (control / arm).mkdir()
                mock = base / "python3"
                mock.write_text("""#!/bin/bash
set -eu
cd "$RUNNER_TEMP"
if [[ $2 = .github/scripts/binding-cpu-control.py ]]; then
  [[ $# == 6 && $3 = "$RUNNER_TEMP/binding-cpu/before" && $4 = "$RUNNER_TEMP/binding-cpu/expanded" &&
     $5 = "$RUNNER_TEMP/binding-cpu/restored" ]]
  echo checked > "$6"
  exit "$DIAG"
fi
[[ $2 = .github/scripts/binding-performance-acceptance.py && $3 = "$RUNNER_TEMP" ]]
if [[ $MODE == plan ]]; then
  [[ $# == 9 && $5 == --cpu-control && $6 = "$RUNNER_TEMP/binding-cpu/plan.json" &&
     $7 = "$RUNNER_TEMP/binding-cpu/before" && $8 = "$RUNNER_TEMP/binding-cpu/expanded" &&
     $9 = "$RUNNER_TEMP/binding-cpu/restored" && -s binding-cpu-control.json ]]
else
  [[ $MODE == none && $# == 4 ]]
fi
echo checked > "$4"
exit "$OUTCOME"
""")
                mock.chmod(0o700)
                output = base / "output"
                result = subprocess.run(["bash", "-euo", "pipefail", "-c", check["run"]], timeout=5,
                                        env={"RUNNER_TEMP": name, "KANAME_KIND_WORKDIR": name,
                                             "MODE": mode, "DIAG": str(diag), "OUTCOME": str(outcome),
                                             "GITHUB_OUTPUT": str(output), "PATH": name + os.pathsep + os.environ["PATH"]},
                                        capture_output=True, text=True, check=False)
                if mode == "partial":
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(output.exists())
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    expected = hashlib.sha256(b"checked\n").hexdigest()
                    self.assertEqual(output.read_text(), f"digest={expected}\ncode={1 if diag == 1 else outcome}\n")

    def test_incomplete_evidence_is_published_and_rejected_after_the_window(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/e2e-newman.yml").read_text())
        steps = workflow["jobs"]["chart-own"]["steps"]
        ids = {step.get("id"): step for step in steps}
        partial = ids["binding_partial"]
        upload, = [step for step in steps if step.get("with", {}).get("name", "").startswith("kaname-binding-partial-")]
        final, = [step for step in steps if 'test "$ACCEPTANCE_CODE" = 0' in step.get("run", "")]
        history = ids["binding_history"]
        self.assertIn("steps.seed_stored_value.outcome == 'failure'", partial["if"])
        self.assertIn("steps.binding_acceptance.outputs.code != '0'", partial["if"])
        self.assertIn("!cancelled()", partial["if"])
        self.assertIn("!cancelled()", upload["if"])
        self.assertIn("steps.binding_partial.outcome == 'success'", upload["if"])
        self.assertEqual(upload["with"]["path"], "${{ runner.temp }}/binding-partial-report.json")
        self.assertEqual(upload["with"]["if-no-files-found"], "error")
        sequence = [ids["seed_stored_value"], ids["binding_acceptance"], partial, upload, history, ids["active_active"], final]
        self.assertEqual(sequence, [step for step in steps if step in sequence])
        self.assertTrue(all(not step.get("continue-on-error") for step in sequence))
        self.assertEqual(final["env"]["HISTORY_CODE"], "${{ steps.binding_history.outputs.code }}")
        self.assertEqual(final["env"]["ACCEPTANCE_CODE"], "${{ steps.binding_acceptance.outputs.code }}")
        # A truncated script can fail during parsing before either verdict is
        # checked. Exercise the complete gate with verified reports in
        # test_window_requires_both_explicit_success_codes.
        subprocess.run(["bash", "-n"], input=final["run"], text=True, timeout=5, check=True)


if __name__ == "__main__":
    unittest.main()
