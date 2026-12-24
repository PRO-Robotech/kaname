#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Positive and negative observations of the own entry binding gate."""

import contextlib
from importlib.util import module_from_spec, spec_from_file_location
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
spec = spec_from_file_location("stand_binding_convergence", ROOT / ".github/scripts/stand-binding-convergence.py")
gate = module_from_spec(spec)
sys.modules[spec.name] = gate
spec.loader.exec_module(gate)

BASELINE_TIME = "2026-12-24T02:58:00.000000Z"
PASS_START = "2026-12-24T03:00:00.371900031Z"
PASS_END = "2026-12-24T03:00:03.657663870Z"
AFTER_TIME = "2026-12-24T03:00:05.000000Z"
ACTIVE = 138
BASELINE = gate.Snapshot(gate.timestamp(BASELINE_TIME), ACTIVE, "a" * 64)
PROCESS = {"metadata": {"uid": "pod-1"}, "status": {"containerStatuses": [
    {"name": "kaname", "ready": True, "containerID": "containerd://container-1"},
]}}


def census(**overrides):
    row = {
        "component": "p8_backfill", "trigger": "periodic", "msg": gate.CENSUS, "level": "INFO",
        "time": PASS_END, "started_at": PASS_START, "chunks": 1, "failed_bindings": None,
        "bindings_examined": ACTIVE, "bindings_reconciled": ACTIVE, "bindings_failed": 0, "bindings_deferred": 0,
    }
    row.update(overrides)
    return json.dumps(row)


STARTUP = census(trigger="startup", time="2026-12-24T02:30:03Z", started_at="2026-12-24T02:30:00Z",
                 bindings_examined=14, bindings_reconciled=14)


def snapshot_value(at=BASELINE_TIME, active=ACTIVE, fingerprint=BASELINE.fingerprint):
    return json.dumps({"time": at, "active": active, "fingerprint": fingerprint})


class CensusTests(unittest.TestCase):
    def test_accepts_only_fresh_periodic_pass(self):
        log = "\n".join([
            "plain boot notice",
            census(trigger="startup"),
            census(started_at="2026-12-24T02:57:59.999999Z"),
            census(component="rsab_reconciler"),
            census(),
        ])
        self.assertEqual(gate.find_census(log, BASELINE), (gate.timestamp(PASS_START), gate.timestamp(PASS_END)))

    def test_absent_or_stale_pass_is_pending(self):
        for log in (
            "", "{", '"not an object"', census(trigger="startup"), census(started_at=BASELINE_TIME),
            census(time="2026-12-24T02:57:59.999999Z", started_at=None), census(component="p8_verify_gate"),
        ):
            with self.subTest(log=log):
                self.assertIsNone(gate.find_census(log, BASELINE))

    def test_history_requires_startup_and_rejects_earlier_resource_errors(self):
        gate.check_history(STARTUP + "\n" + census(), BASELINE)
        with self.assertRaisesRegex(gate.VerificationError, "начальный проход"):
            gate.check_history(census(), BASELINE)
        for component in ("p8_backfill", "rsab_reconciler"):
            warning = json.dumps({"component": component, "err": "binding source reads exceeded (SQLSTATE 54000)"})
            with self.subTest(component=component), self.assertRaisesRegex(gate.VerificationError, "54000"):
                gate.check_history("\n".join([STARTUP, warning, census()]), BASELINE)

    def test_accepts_all_extra_bindings_beyond_the_regression_floor(self):
        bigger = gate.Snapshot(BASELINE.sampled_at, 178, BASELINE.fingerprint)
        self.assertIsNotNone(gate.find_census(census(bindings_examined=178, bindings_reconciled=178), bigger))
        with self.assertRaises(gate.VerificationError):
            gate.find_census(census(), bigger)

    def test_rejects_incomplete_or_invalid_evidence(self):
        for overrides in (
            {"bindings_examined": 0, "bindings_reconciled": 0},
            {"bindings_examined": 137, "bindings_reconciled": 137},
            {"bindings_examined": 139, "bindings_reconciled": 139},
            {"bindings_reconciled": 76, "bindings_failed": 62, "msg": gate.CENSUS_FAILED, "level": "ERROR"},
            {"bindings_reconciled": 137, "bindings_deferred": 1},
            {"bindings_reconciled": 137}, {"bindings_failed": None}, {"bindings_failed": False},
            {"level": "ERROR", "err": "context deadline exceeded"}, {"chunks": 0}, {"time": None},
            {"started_at": None}, {"started_at": "2026-12-24T03:01:00Z"}, {"trigger": None},
            {"msg": gate.PASS_FAILED},
        ):
            with self.subTest(overrides=overrides):
                with self.assertRaises(gate.VerificationError):
                    gate.find_census(census(**overrides) + "\n" + census(), BASELINE)


class StandTests(unittest.TestCase):
    def run_gate(self, returns):
        with patch.object(gate, "kubectl", side_effect=returns) as runner, patch.object(gate.time, "sleep"):
            with contextlib.redirect_stdout(StringIO()) as out:
                gate.verify("kind-kaname-own-entry", "api-pod", "kaname-pg-1")
        return runner.call_args_list, out.getvalue()

    def test_rechecks_population_and_process_after_success(self):
        process = json.dumps(PROCESS)
        calls, out = self.run_gate([
            process, snapshot_value(), census(trigger="startup"), census(), snapshot_value(AFTER_TIME), STARTUP + "\n" + census(), process,
        ])
        self.assertEqual([call.args[2] for call in calls], ["get", "exec", "logs", "logs", "exec", "logs", "get"])
        self.assertIn("--since-time=" + BASELINE.sampled_at.isoformat(), calls[2].args)
        self.assertNotIn("--since-time=" + BASELINE.sampled_at.isoformat(), calls[5].args)
        self.assertEqual(calls[1].kwargs["sql"], gate.SNAPSHOT_SQL)
        self.assertEqual(calls[4].kwargs["sql"], gate.SNAPSHOT_SQL)
        self.assertIn("138 из 138", out)
        self.assertNotIn(BASELINE.fingerprint, out)

    def test_floor_rejects_small_fixture_before_logs(self):
        for count in (0, 14, 137):
            with self.subTest(count=count):
                with self.assertRaisesRegex(gate.VerificationError, "требуется не менее 138"):
                    self.run_gate([json.dumps(PROCESS), snapshot_value(active=count)])

    def test_rejects_equal_count_with_changed_members(self):
        with self.assertRaisesRegex(gate.VerificationError, "состав активных выдач"):
            self.run_gate([json.dumps(PROCESS), snapshot_value(), census(), snapshot_value(AFTER_TIME, fingerprint="b" * 64)])

    def test_rejects_restarted_process(self):
        process = json.dumps(PROCESS)
        with self.assertRaisesRegex(gate.VerificationError, "процесс Kaname сменился"):
            self.run_gate([
                process, snapshot_value(), census(), snapshot_value(AFTER_TIME), STARTUP, process.replace("container-1", "container-2"),
            ])

    def test_empty_log_does_not_succeed_by_timeout(self):
        with patch.object(gate.time, "monotonic", side_effect=[0, 1, 2, gate.WAIT_SECONDS]):
            with self.assertRaisesRegex(gate.VerificationError, "не завершился ни один подтверждённый проход"):
                self.run_gate([json.dumps(PROCESS), snapshot_value(), ""])

    def test_kubectl_failure_does_not_print_private_output(self):
        private = "private-log-payload"
        result = subprocess.CompletedProcess(["kubectl"], 1, private, private)
        with patch.object(gate.subprocess, "run", return_value=result):
            with self.assertRaises(gate.VerificationError) as failure:
                gate.kubectl("kind-kaname-own-entry", "чтение журнала API", "logs", "api-pod")
        self.assertNotIn(private, str(failure.exception))


if __name__ == "__main__":
    unittest.main()
