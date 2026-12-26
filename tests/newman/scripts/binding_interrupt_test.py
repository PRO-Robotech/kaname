# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Regressions for selecting and interrupting a short-lived Kind binding claim."""

from contextlib import contextmanager
import importlib.util
import json
from pathlib import Path
import signal
import subprocess
import sys
import time
import unittest
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[3] / "operator" / "test" / "kind" / "binding-interrupt.py"
SPEC = importlib.util.spec_from_file_location("binding_interrupt", SCRIPT)
interrupt = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(interrupt)

PODS = {f"kaname-api-test-{number}": f"uid-{number}" for number in range(3)}
LOST, SURVIVOR, OTHER = PODS
NEW = "kaname-api-test-3"
VALUES = "('acb00000000000000000')"
NS = interrupt.NS


class ObservationTest(unittest.TestCase):
    @contextmanager
    def child(self, source):
        with mock.patch.object(interrupt.subprocess, "Popen", wraps=subprocess.Popen) as launch:
            try:
                with interrupt.observation([sys.executable, "-u", "-c", source]) as channel:
                    yield channel
            finally:
                launch.assert_called_once()

    def test_slow_connection_is_reused_for_multiple_commands(self):
        # The delayed startup is paid only once. The subprocess emits its PID
        # for every exchange so restarting it could not make this test pass.
        source = """
import json
import os
import sys
import time
time.sleep(0.15)
for line in sys.stdin:
    print(json.dumps([os.getpid(), line.strip()]))
"""
        with mock.patch.object(interrupt, "Channel", wraps=interrupt.Channel) as make_channel:
            with self.child(source) as channel:
                first = channel.exchange("first", time.monotonic() + 2)
                second = channel.exchange("second", time.monotonic() + 2)
            make_channel.assert_called_once()
            process = make_channel.call_args.args[0]
        self.assertEqual(first, [process.pid, "first"])
        self.assertEqual(second, [process.pid, "second"])
        self.assert_released(process)

    def test_timeout_on_partial_response_reaps_the_channel(self):
        source = "import sys,time; sys.stdin.readline(); sys.stdout.write('{'); time.sleep(60)"
        with mock.patch.object(interrupt, "Channel", wraps=interrupt.Channel) as make_channel:
            started = time.monotonic()
            with self.assertRaisesRegex(interrupt.InterruptFailed, "channel exceeded its deadline"):
                with self.child(source) as channel:
                    channel.exchange("select", started + 0.2)
            self.assertLess(time.monotonic() - started, 2)
            self.assert_released(make_channel.call_args.args[0])

    def test_timeout_when_the_channel_stops_accepting_input(self):
        with mock.patch.object(interrupt, "Channel", wraps=interrupt.Channel) as make_channel:
            with self.assertRaisesRegex(interrupt.InterruptFailed, "channel exceeded its deadline"):
                with self.child("import time; time.sleep(60)") as channel:
                    channel.exchange("x" * (4 * 1024 * 1024), time.monotonic() + 0.2)
            self.assert_released(make_channel.call_args.args[0])

    def test_sigterm_interrupts_the_check_and_reaps_the_channel(self):
        previous = signal.getsignal(signal.SIGTERM)
        with mock.patch.object(interrupt, "Channel", wraps=interrupt.Channel) as make_channel:
            with self.assertRaisesRegex(interrupt.InterruptFailed, "pod interruption was cancelled"):
                with interrupt.interruptible(), self.child("import time; time.sleep(60)"):
                    signal.raise_signal(signal.SIGTERM)
            self.assert_released(make_channel.call_args.args[0])
        self.assertEqual(signal.getsignal(signal.SIGTERM), previous)

    def assert_released(self, process):
        self.assertIsNotNone(process.poll())
        self.assertTrue(process.stdin.closed)
        self.assertTrue(process.stdout.closed)


class InterruptionTest(unittest.TestCase):
    def setUp(self):
        self.now = time.time_ns()
        self.start = self.now - NS
        self.end = self.now + 30 * NS
        self.claim = {"pod": LOST, "binding": "acb00000000000000000", "generation": 7, "recoveries": 1,
                      "claimed_at_ns": self.now - 10_000_000, "selected_at_ns": self.now,
                      "lease_until_ns": self.now + 14 * NS}
        self.times = {"delete_started_at_ns": self.now + 100_000_000,
                      "delete_returned_at_ns": self.now + 200_000_000}
        self.ack = {"count": 2, "generation": 7, "worker": SURVIVOR,
                    "claimed_at_ns": self.claim["lease_until_ns"] + 1,
                    "completed_at_ns": self.claim["lease_until_ns"] + NS}

    def test_short_claim_after_synchronized_enqueue_is_recovered(self):
        events = []

        def answer(sql, deadline):
            self.assertGreater(deadline, time.monotonic())
            events.append(sql)
            if len(events) == 1:
                return None
            if len(events) == 2:
                self.assertLess(sql.index("INSERT INTO"), sql.index("BEGIN ISOLATION LEVEL READ COMMITTED"))
                self.assertIn(r"FROM jobs \gset", sql)
                self.assertIn("FOR UPDATE OF w SKIP LOCKED", sql)
                self.assertIn("ORDER BY w.claimed_at DESC,w.binding_id LIMIT 1", sql)
                self.assertIn("EXCEPTION WHEN NO_DATA_FOUND", sql)
                self.assertIn("PERFORM pg_sleep(0.01)", sql)
                return self.claim.copy()
            if len(events) == 3:
                self.assertEqual(sql, interrupt.RELEASE_SQL)
                self.assertIn("w.lease_token=(claim.j->>'token')::uuid", sql)
                self.assertIn("w.lease_until>clock_timestamp()", sql)
                self.assertIn("ROLLBACK;", sql)
                return True
            self.assertIn("generation=7 AND outcome='converged'", sql)
            return self.ack

        site = mock.Mock()
        site.ready.return_value = {SURVIVOR: PODS[SURVIVOR], OTHER: PODS[OTHER], NEW: "uid-new"}
        with mock.patch.object(interrupt, "observation") as observation, \
                mock.patch.object(interrupt, "stop_pod", return_value=(time.monotonic(), self.times)) as stop:
            channel = observation.return_value.__enter__.return_value
            channel.exchange.side_effect = answer
            selected, ack, replacement, _ = interrupt.run(site, PODS, VALUES, self.start, self.end)
        observation.assert_called_once_with(site.database_command.return_value)
        observation.return_value.__exit__.assert_called_once()
        self.assertEqual(stop.call_args.args[:3], (site, LOST, PODS[LOST]))
        self.assertLessEqual(stop.call_args.args[3] - time.monotonic(), 14)
        self.assertEqual(len(events), 4)
        self.assertEqual(selected, {**self.claim, **self.times})
        self.assertEqual(ack, self.ack)
        self.assertEqual(replacement, site.ready.return_value)

    def test_lost_lease_after_delete_stops_before_ack_or_readiness(self):
        site = mock.Mock()
        with mock.patch.object(interrupt, "observation") as observation, \
                mock.patch.object(interrupt, "stop_pod", return_value=(time.monotonic(), self.times)):
            channel = observation.return_value.__enter__.return_value
            channel.exchange.side_effect = [self.claim.copy(), False]
            with self.assertRaisesRegex(interrupt.InterruptFailed, "lease was lost"):
                interrupt.run(site, PODS, VALUES, self.start, self.end)
        self.assertEqual(channel.exchange.call_count, 2)
        observation.return_value.__exit__.assert_called_once()
        site.ready.assert_not_called()

    def test_old_or_wrong_receipt_cannot_prove_recovery(self):
        selected = {**self.claim, **self.times}
        for patch in ({"claimed_at_ns": self.claim["lease_until_ns"] - 1}, {"generation": 8},
                      {"worker": LOST}, {"count": 1}, {"completed_at_ns": self.end},
                      {"completed_at_ns": self.claim["lease_until_ns"]}):
            with self.subTest(patch=patch):
                channel = mock.Mock()
                channel.exchange.return_value = {**self.ack, **patch}
                with self.assertRaisesRegex(interrupt.InterruptFailed, "Invalid same-generation recovery ACK"):
                    interrupt.recover(channel, selected, time.monotonic() + 1, self.end)
        channel.exchange.return_value = self.ack
        self.assertEqual(interrupt.recover(channel, selected, time.monotonic() + 1, self.end), self.ack)

    def test_delete_checks_current_uid_and_waits_for_container_termination(self):
        site = mock.Mock()
        pod = {"metadata": {"uid": PODS[LOST], "resourceVersion": "123"},
               "status": {"containerStatuses": [{"name": "kaname", "ready": True, "state": {"running": {}}}]}}
        terminating = {"metadata": {**pod["metadata"], "deletionTimestamp": "2026-01-01T00:00:00Z"},
                       "status": {"containerStatuses": [{"name": "kaname", "state": {"terminated": {}}}]}}
        with mock.patch.object(interrupt, "kube") as kube:
            kube.side_effect = [json.dumps(pod), "", json.dumps(terminating)]
            interrupt.stop_pod(site, LOST, PODS[LOST], time.monotonic() + 1)
        self.assertEqual([call.args[2] for call in kube.call_args_list], ["get", "delete", "get"])
        options = json.loads(kube.call_args_list[1].kwargs["body"])
        self.assertEqual(options["preconditions"], {"uid": PODS[LOST], "resourceVersion": "123"})
        self.assertEqual(options["gracePeriodSeconds"], 1)

        wrong = {**pod, "metadata": {**pod["metadata"], "uid": "wrong"}}
        with mock.patch.object(interrupt, "kube", return_value=json.dumps(wrong)) as kube:
            with self.assertRaisesRegex(interrupt.InterruptFailed, "no longer the ready API pod"):
                interrupt.stop_pod(site, LOST, PODS[LOST], time.monotonic() + 1)
            kube.assert_called_once()


if __name__ == "__main__":
    unittest.main()
