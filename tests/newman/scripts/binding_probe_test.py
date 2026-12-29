#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Exercise AA-11 evidence joining, scale, cleanup and finite rate boundaries."""

from contextlib import nullcontext
from importlib import import_module
import io
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import yaml

ROOT = Path(__file__).resolve().parents[3]
with patch.object(sys, "path", [str(ROOT / "operator/test/kind"), *sys.path]):
    probe = import_module("binding-probe")
    probe_db = import_module("binding_probe_db")

MS = 1_000_000
START = 5_000_000_000
BINDING = "acb" + "1" * 17


def evidence(*, binding=48, ledger=110, access=121, index=0, replicas=1, rate=1):
    at = START + round(index * probe.NS / rate)
    row = {"due": at, "start": at, "admit": at + 11 * MS, "errors": {},
           "polls": 1, "gets": 1, "settled": True, "route": index % replicas,
           "receipt": at + (binding + 35) * MS, "access": at + access * MS}
    states = {"same_subject": True}
    for key, latency in (("binding", binding), ("subject", binding), ("ledger", ledger), ("object", binding + 55)):
        states[key] = (at + (latency - 1) * MS, at + latency * MS)
    return row, states


def report(rate, **kwargs):
    row, state = evidence(rate=rate, **kwargs)
    return probe.measure_step(rate=rate, rows=[row], states=[state], window_start_ns=START,
                              offered=1, replicas=1)


class ProbeTest(unittest.TestCase):
    def test_independent_boundaries_and_tail_failure(self):
        grid = [report(.25), report(.25), report(1), report(1, ledger=202),
                report(2), report(2, binding=96)]
        limits = probe.boundaries(grid)
        self.assertEqual(limits["commit"], dict(last_passed_rps=1, first_failed_rps=2,
                                                 first_unresolved_rps=None, bounded=True))
        self.assertEqual(limits["materialization"], limits["joint"])
        self.assertEqual(limits["joint"]["last_passed_rps"], .25)
        self.assertEqual(limits["joint"]["first_failed_rps"], 1)
        self.assertEqual(probe.outcome(report(1, access=201), "materialization"), "failed")

    def test_zero_success_and_incomplete_or_open_brackets(self):
        for steps, status in (([report(.25, binding=101)], "failed"),
                              ([report(.25)], "uncertain"),
                              ([report(.25), report(.25)], "uncapped")):
            limit = probe.boundaries(steps)["joint"]
            self.assertFalse(limit["bounded"])
            self.assertEqual(limit["last_passed_rps"], .25 if status == "uncapped" else None)
            self.assertEqual(limit["first_failed_rps"], .25 if status == "failed" else None)
        step = report(.25, binding=81)
        self.assertEqual(probe.outcome(step, "commit"), "unknown")
        self.assertFalse(probe.boundaries([step])["commit"]["bounded"])

    def test_measure_grid_repeats_all_single_replica_boundaries_on_peers(self):
        performance = {"replicas": 1, "measurements": []}

        def measure(rate, _size):
            return report(rate, ledger=245 if rate >= 1 else 180, binding=85 if rate >= 2 else 60)

        with patch.object(sys, "stderr", io.StringIO()):
            self.assertTrue(probe.run_topology(performance, measure))
            rates = list(dict.fromkeys(step["rate"] for step in performance["measurements"]))
            self.assertEqual(rates, [.25, 1, 2])
            for count in (3, 5):
                peers = {"replicas": count, "measurements": []}
                self.assertTrue(probe.run_topology(peers, lambda rate, size: report(rate), rates))
                self.assertEqual([step["rate"] for step in peers["measurements"]], [.25, .25, 1, 1, 2, 2])
                self.assertFalse(peers["limits"]["commit"]["bounded"])

    def test_interrupted_series_does_not_issue_new_calls(self):
        topology = {"replicas": 1, "measurements": []}
        with patch.object(sys, "stderr", io.StringIO()):
            self.assertFalse(probe.run_topology(topology, lambda rate, size: report(rate, binding=81)))
        self.assertEqual(len(topology["measurements"]), 1)

    def test_no_cleanup_before_known_outcome(self):
        self.assertTrue(probe.safe_to_revoke([{}, {"start": 1, "settled": True},
                                             {"start": 1, "rejected": True}], 3))
        self.assertFalse(probe.safe_to_revoke([{"start": 1, "admit": 2}], 1))
        self.assertFalse(probe.safe_to_revoke([], 1))

    def test_inline_receipt_and_malformed_schedule(self):
        one, two = evidence(), evidence(index=1)
        one[0].update(polls=0, admit=one[0]["receipt"])
        def check():
            return probe.measure_step(rate=1, window_start_ns=START, offered=2, replicas=1,
                                      rows=[one[0], two[0]], states=[one[1], two[1]])
        self.assertTrue(check()["pass"])
        two[0]["due"] -= 1
        self.assertEqual(check()["reason"], "schedule")
        two[0]["due"] += 1
        one[0]["receipt"] += 1
        self.assertEqual(check()["status"], "invalid")

    def joined(self, revoked=None, topology="stable", telemetry_error=False, *, ledger=110,
               receipts=(BINDING,), binding_ids=(BINDING,)):
        rows, states = zip(*(evidence(ledger=ledger, index=index) for index in range(len(binding_ids))))
        db = SimpleNamespace(states=states, binding_ids=list(binding_ids), count=9, max_query_ns=4 * MS,
                             previous=None)
        monitor = SimpleNamespace(observations=db, drain=Mock(), error=None,
                                  observation_error=None, stop_error=None)
        resources = Mock()
        resources.finish.return_value = {"topology": topology, "status": "observed"}
        if telemetry_error:
            resources.finish.side_effect = RuntimeError("missing telemetry")

        def write(*_, receipt_ids, before_send):
            before_send()
            receipt_ids.extend(receipts)
            return START, rows

        if revoked is None:
            revoked = len(binding_ids)
        with patch.object(probe, "Monitor", return_value=nullcontext(monitor)), \
             patch.object(probe, "run_http", side_effect=write), patch.object(probe.time, "sleep"), \
             patch.object(probe, "cleanup", return_value=revoked) as cleanup:
            try:
                out = probe.sample(Mock(), Mock(), [Mock()], [Mock()] * len(rows), resources, 1)
            finally:
                cleanup.assert_called_once()
                resources.start.assert_called_once()
            self.assertNotIn(BINDING, json.dumps(out))
            return out, resources.finish.call_args.kwargs["binding_ids"]

    def test_exact_receipt_match_and_no_export_of_private_identifiers(self):
        out, ids = self.joined()
        self.assertEqual(ids, [BINDING])
        self.assertTrue(out["pass"])
        self.assertEqual(out["revoked"], 1)
        out, ids = self.joined(receipts=("acb" + "2" * 17,))
        self.assertEqual((out["status"], out["reason"], ids), ("invalid", "receipt_mismatch", []))
        self.assertEqual(self.joined(revoked=0)[0]["reason"], "cleanup_count")
        self.assertEqual(self.joined(topology="changed")[0]["reason"], "topology")
        with self.assertRaises(RuntimeError):
            self.joined(telemetry_error=True)

    def test_missing_proof_is_matched_to_the_receipt_at_each_position(self):
        neighbor = "acb" + "2" * 17
        foreign = "acb" + "3" * 17
        for receipts, missing in (((foreign, neighbor), 1), ((neighbor, BINDING), 2)):
            with self.subTest(missing=missing):
                out, ids = self.joined(receipts=receipts, binding_ids=(BINDING, neighbor))
                self.assertFalse(out["receipt_ids_match"])
                self.assertEqual(out["reason"], "receipt_mismatch")
                self.assertEqual(ids, [])
                self.assertEqual(out["stages"]["confirmed"]["observed"], 2)
                self.assertEqual(out["stages"]["materialized"]["observed"], 2)
                self.assertEqual(out["stages"]["binding_object"]["observed"], 2)
                self.assertEqual(out["observation"]["confirmed_without_ledger"], missing)
                self.assertEqual(out["observation"]["confirmed_without_object"], missing)

    def test_partial_observation_keeps_confirmed_requests_and_unresolved_bounds(self):
        rate, count, replicas = .25, 10, 3
        observed = probe_db.Observations(count)
        rows = [evidence(rate=rate, index=index, replicas=replicas)[0] for index in range(count)]
        ids = [f"acb{index:017}" for index in range(count)]
        absent = [[index, None, False, None, False, False] for index in range(count)]
        present = [[index, identifier, True, True, index < 8, True] for index, identifier in enumerate(ids)]
        for index, row in enumerate(rows):
            at = row["start"]
            observed.observe(present[:index] + absent[index:], at, at + MS)
            observed.observe(present[:index + 1] + absent[index + 1:], at + 47 * MS, at + 48 * MS)
        after_replies = rows[-1]["access"] + MS
        drain_start = START + 40 * probe.NS
        resources = Mock()
        resources.finish.return_value = {"topology": "stable", "status": "observed"}
        stop_error = "database_observer_stopped"
        monitor = SimpleNamespace(observations=observed, error=stop_error, stop_error=stop_error)

        def write(*_, receipt_ids, before_send):
            before_send()
            receipt_ids.extend(ids)
            return START, rows

        for interruption, snapshot_start, drain_ms in (
                ("database_observation_failed", after_replies - MS, 0),
                ("database_drain_timeout", drain_start + MS, 90_000)):
            with self.subTest(interruption=interruption):
                monitor.observation_error = interruption

                def snapshot(*_args, **_kwargs):
                    observed.observe(present, snapshot_start, snapshot_start + 2 * MS)

                monitor.drain = Mock()
                clock = Mock()
                clock.monotonic.return_value = 0
                clock.monotonic_ns.side_effect = [after_replies, drain_start, drain_start + drain_ms * MS]
                # The first read straddles the reply boundary while the
                # sending window winds down. The second starts in drain.
                if snapshot_start < after_replies:
                    clock.sleep.side_effect = snapshot
                else:
                    monitor.drain.side_effect = snapshot
                with (patch.object(probe, "Monitor", return_value=nullcontext(monitor)),
                      patch.object(probe, "run_http", side_effect=write),
                      patch.object(probe, "time", clock),
                      patch.object(probe, "cleanup", return_value=count)):
                    out = probe.sample(Mock(), Mock(), [Mock()] * replicas, [Mock()] * count, resources, rate)
                monitor.drain.assert_called_once_with(rows, timeout=90)
                self.assertEqual(out["observation"], {
                    "interruption": interruption, "stop_error": stop_error, "drain_ms": drain_ms,
                    "snapshot_after_replies": snapshot_start >= after_replies,
                    "confirmed_without_ledger": 2, "confirmed_without_object": 0,
                })
                for stage, expected in (("confirmed", 10), ("usable", 10), ("materialized", 8),
                                        ("binding_object", 10)):
                    self.assertEqual(out["stages"][stage]["observed"], expected)
                self.assertEqual(out["status"], "invalid")
                self.assertFalse(out["monitor_ok"])
                self.assertTrue(out["stop"])
                self.assertTrue(out["receipt_ids_match"])
                self.assertEqual(out["reason"], stop_error)
                floor = probe.boundaries([report(rate), out])
                for dimension in floor.values():
                    self.assertEqual(dimension["first_unresolved_rps"], rate)
                    self.assertIsNone(dimension["first_failed_rps"])
                for identifier in ids:
                    self.assertNotIn(identifier, json.dumps(out))

    def test_complete_slow_step_is_a_measured_budget_failure(self):
        out, _ = self.joined(ledger=245)
        self.assertTrue(out["monitor_ok"])
        self.assertFalse(out["stop"])
        self.assertEqual(out["status"], "failed")
        self.assertEqual(out["observation"]["confirmed_without_ledger"], 0)
        self.assertEqual(out["observation"]["confirmed_without_object"], 0)
        self.assertIsNone(out["observation"]["interruption"])
        self.assertIsNone(out["observation"]["stop_error"])
        self.assertEqual(probe.outcome(out, "materialization"), "failed")
        self.assertEqual(probe.outcome(out, "commit"), "passed")

    def test_resource_start_failure_exits_monitor_without_revoking(self):
        monitor = Mock()
        error = RuntimeError("synthetic resource start failure")
        resources = Mock()
        resources.start.side_effect = error

        def write(*_, receipt_ids, before_send):
            before_send()
            self.fail("the measurement started with unprepared telemetry")

        with (patch.object(probe, "Monitor", return_value=monitor),
              patch.object(probe, "run_http", side_effect=write),
              patch.object(probe, "cleanup") as cleanup):
            monitor.__enter__ = Mock(return_value=monitor)
            monitor.__exit__ = Mock(return_value=False)
            with self.assertRaises(RuntimeError) as raised:
                probe.sample(Mock(), Mock(), [Mock()], [Mock()], resources, 1)
            self.assertIs(raised.exception, error)
            monitor.__exit__.assert_called_once()
            monitor.drain.assert_not_called()
            resources.finish.assert_not_called()
            cleanup.assert_not_called()

    def test_scale_uses_same_fixture_and_returns_to_one_on_interruption(self):
        topology = {n: {f"pod-{i}": str(i) for i in range(n)} for n in (1, 3, 5)}
        site = Mock(uid="install")
        site.spec = 1
        site.scale_baseline.side_effect = lambda previous: ("old", topology[previous])
        site.resource.side_effect = lambda: {"metadata": {"uid": site.uid}, "spec": {"replicas": site.spec}}
        site.ready.side_effect = lambda n: topology[n] if n == site.spec else None
        def scale(previous, n):
            self.assertEqual(previous, site.spec)
            site.spec = n
            return topology[n]
        site.scale.side_effect = scale
        data = {"head_sha": "1" * 40, "topologies": [], "restored": False}
        with tempfile.TemporaryDirectory() as directory, patch.object(probe.active, "verify_scale"), \
             patch.object(probe.session, "Pod"), patch.object(probe.session, "pod_image", return_value="img"), \
             patch.object(probe, "environment"), patch.object(probe, "ProbeResources") as meters, \
             patch.object(probe, "prepare", return_value=(None, list(range(15)))) as prepare, \
             patch.object(probe, "run_topology", side_effect=[True, True, False]):
            site.work = Path(directory)
            pki = site.work / "binding-pki"
            pki.mkdir()
            for name in ("ca.crt", "edge.crt", "edge.key"):
                (pki / name).touch()
            probe.run(site, pki, data)
        self.assertEqual(meters.call_count, 3)
        prepare.assert_called_once()
        self.assertEqual([call.args for call in site.scale.call_args_list], [(1, 1), (1, 3), (3, 5), (5, 1)])
        self.assertTrue(data["restored"])
        self.assertEqual(data["status"], "incomplete")

    def test_existing_keys_job_runs_after_the_other_measurements(self):
        jobs = yaml.safe_load((ROOT / ".github/workflows/e2e-newman.yml").read_bytes())["jobs"]
        steps = jobs["chart-own"]["steps"]
        [step] = [s for s in steps if s.get("id") == "binding_creation"]
        [prior] = [s for s in steps if s.get("id") == "binding_verdict"]
        self.assertLess(steps.index(prior), steps.index(step))
        self.assertIn("matrix.half == 'keys'", step["if"])
        self.assertIn("operator/test/kind/binding-probe.py", step["run"])
        self.assertNotIn("continue-on-error", step)
        self.assertIn("test \"$rc\" = 0", step["run"])
        self.assertIn(".head_sha==$sha", step["run"])
        upload = steps[steps.index(step) + 1]
        self.assertIn("!cancelled()", upload["if"])
        self.assertIn("steps.binding_creation.outputs.report", upload["if"])
        self.assertEqual(upload["with"]["if-no-files-found"], "error")


if __name__ == "__main__":
    unittest.main()
