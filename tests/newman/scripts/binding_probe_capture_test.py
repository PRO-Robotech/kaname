# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Offline tests for the bounded P12 log capture."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from importlib import import_module
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[3]
with patch.object(sys, "path", [str(ROOT / "operator/test/kind"), *sys.path]):
    capture = import_module("binding_p12_capture")

POD_NAMES = ("kaname-api-synthetic-abc", "kaname-api-synthetic-def")
UIDS = ("00000000-0000-0000-0000-000000000001", "00000000-0000-0000-0000-000000000002")
BOOT = "00000000-0000-0000-0000-000000000003"
NAMESPACE = 4026531834
OPS = ("iop00000000000000001", "iop00000000000000002")
PRIVATE = "synthetic-private-token"
BASE_CLOCK = 1_000_000


def pod(route):
    return {
        "kind": "Pod",
        "metadata": {"name": POD_NAMES[route], "uid": UIDS[route]},
        "status": {"containerStatuses": [{
            "name": "kaname", "containerID": "containerd://" + (str(route + 1) * 64),
            "restartCount": 1, "ready": True, "state": {"running": {"startedAt": "2026-01-01T00:00:00Z"}},
        }]},
    }


def record(index, *, at=BASE_CLOCK, admission=False):
    def attempt(start, check):
        return {
            **dict.fromkeys(capture.ATTEMPT_CLOCKS, start),
            **dict.fromkeys(capture.ATTEMPT_FLAGS, False),
            "entry": "", "identity_sha256": "", "login_sha256": "",
            "check_only": check, "rollback": check, "commit": not check,
        }

    return {
        "binding_sha256": capture._digest("binding", f"acb{index:017d}"),
        "operation_sha256": capture._digest("operation", OPS[index]),
        "admission_send_ns": at + 2, "admission_end_ns": at + 3,
        "claim_ns": 0 if admission else at + 4,
        "worker_ns": 0 if admission else at + 5,
        "truncated": False,
        "attempts": [attempt(at + 1, True)] if admission else [attempt(at + 1, True), attempt(at + 6, False)],
    }


def line(value, *, at=None, level="INFO", message=capture.MESSAGE, **fields):
    payload = {"level": level, "msg": message, "timing": value, "private": PRIVATE, **fields}
    stamp = capture._since_time(time.time_ns() if at is None else at)
    return (stamp + " " + json.dumps(payload) + "\n").encode()


class PipeProcess:
    def __init__(self):
        read, self.writer = os.pipe()
        self.stdout = os.fdopen(read, "rb", buffering=0)
        self.returncode = None

    def write(self, value):
        os.write(self.writer, value)

    def exit(self, code):
        if self.writer is not None:
            os.close(self.writer)
            self.writer = None
        self.returncode = code

    def poll(self):
        return self.returncode

    def kill(self):
        self.exit(-9)

    def wait(self, timeout):
        if self.returncode is None:
            raise subprocess.TimeoutExpired(["mock", PRIVATE], timeout)
        return self.returncode


class TimingCaptureTests(unittest.TestCase):
    def setUp(self):
        self.followers = {}
        self.replay = {}
        self.procs = []
        self.pod_calls = 0
        self.change = None
        self.site = SimpleNamespace(kubectl=["kubectl", "--context", "kind-synthetic", "-n", "kaname"],
                                    k=Mock(side_effect=self._exec))
        self.peers = [SimpleNamespace(name=name, uid=uid) for name, uid in zip(POD_NAMES, UIDS)]
        self.popen = self.enterContext(patch.object(capture.subprocess, "Popen", side_effect=self._popen))
        self.run_pod = self.enterContext(patch.object(capture.subprocess, "run", side_effect=self._run))
        self.enterContext(patch.object(capture, "_local_clock", return_value=(BOOT, 0, NAMESPACE)))
        self.enterContext(patch.object(capture.time, "monotonic_ns", return_value=BASE_CLOCK))
        self.addCleanup(self._cleanup_pipes)

    def _cleanup_pipes(self):
        for proc in self.procs:
            proc.exit(0)
            proc.stdout.close()

    def _exec(self, *args):
        action, name, container, workload, delimiter, command, path = args
        self.assertEqual((action, container, workload, delimiter), ("exec", "-c", "kaname", "--"))
        self.assertIn(name, POD_NAMES)
        if (command, path) == ("cat", "/proc/1/timens_offsets"):
            return "monotonic  0   0\nboottime  0   0"
        if command == "cat":
            self.assertEqual(path, "/proc/sys/kernel/random/boot_id")
            return BOOT
        self.assertEqual(command, "readlink")
        self.assertIn(path, ("/proc/1/ns/time", "/proc/1/ns/time_for_children"))
        return f"time:[{NAMESPACE}]"

    def _popen(self, args, *, stdout, stderr, bufsize):
        self.assertEqual((stdout, stderr, bufsize), (subprocess.PIPE, subprocess.DEVNULL, 0))
        self.assertEqual(args[:len(self.site.kubectl)], self.site.kubectl)
        command, name, container, workload, timestamps, tail, since, *follow = args[len(self.site.kubectl):]
        self.assertEqual((command, container, workload, timestamps, tail),
                         ("logs", "-c", "kaname", "--timestamps=true", "--tail=-1"))
        self.assertTrue(since.startswith("--since-time="))
        proc = PipeProcess()
        self.procs.append(proc)
        if follow:
            self.assertEqual(follow, ["--follow=true"])
            self.followers[name] = proc
        else:
            for event in self.replay.get(name, ()) or ():
                proc.write(event)
            if self.replay.get(name, ()) is not None:
                proc.exit(0)
        return proc

    def _run(self, args, *, stdout, stderr, check, timeout):
        self.assertEqual((stdout, stderr, check), (subprocess.PIPE, subprocess.DEVNULL, True))
        self.assertGreater(timeout, 0)
        self.assertEqual(args[:len(self.site.kubectl)], self.site.kubectl)
        operation, resource, *names, output, encoding = args[len(self.site.kubectl):]
        self.assertEqual((operation, resource, output, encoding), ("get", "pod", "-o", "json"))
        items = [pod(POD_NAMES.index(name)) for name in names]
        self.pod_calls += 1
        if self.pod_calls >= 3 and self.change:
            self.change(items[0])
        document = items[0] if len(items) == 1 else {"kind": "List", "items": items}
        return SimpleNamespace(stdout=json.dumps(document).encode())

    def _publish(self, route, event, *, live=True, replay=True):
        name = POD_NAMES[route]
        if live:
            self.followers[name].write(event)
        if replay:
            self.replay.setdefault(name, []).append(event)

    def _publish_pair(self, route, index, *, live=True, replay=True):
        self._publish(route, line(record(index, admission=True), message=capture.ADMISSION),
                      live=live, replay=replay)
        self._publish(route, line(record(index)), live=live, replay=replay)

    def _finish(self, observer, operations, budget=2):
        observer.finish(operations, deadline=time.monotonic() + budget)

    def _stopped(self):
        self.assertTrue(self.procs)
        self.assertTrue(all(proc.stdout.closed and proc.writer is None for proc in self.procs))

    def test_matches_routes_and_checks_container_and_clock_before_and_after(self):
        with capture.TimingCapture(self.site, self.peers, max_records=2) as observer:
            self.assertEqual(len(self.followers), 2)
            self._publish_pair(1, 1)
            self._publish_pair(0, 0)
            self._finish(observer, OPS)
        self.assertTrue(observer.complete)
        self.assertTrue(observer.clock_verified)
        self.assertEqual(observer.reason, "complete")
        self.assertEqual(sorted(observer.records), [(0, record(0)), (1, record(1))])
        self.assertEqual(self.pod_calls, 3)
        self.assertEqual(self.site.k.call_count, 16)
        self.assertEqual(self.popen.call_count, 4)
        self._stopped()

    def test_rotation_suffix_does_not_remove_live_events_or_import_old_windows(self):
        with capture.TimingCapture(self.site, self.peers[:1], max_records=2) as observer:
            past = observer._wall_start - 1
            self._publish(0, line(record(0), at=past))
            self._publish(0, line(record(0, at=observer._mono_start - 100)))
            self._publish(0, line(record(0), level="DEBUG"))
            self._publish(0, line(record(0), message="unrelated"))
            self._publish_pair(0, 0, replay=False)
            self._publish_pair(0, 1)
            self._finish(observer, OPS)
        self.assertTrue(observer.complete)
        self.assertEqual(observer.records, [(0, record(0)), (0, record(1))])
        self._stopped()

    def test_operation_arguments_do_not_filter_duplicates_or_unexpected_events(self):
        with capture.TimingCapture(self.site, self.peers[:1], max_records=2) as observer:
            self._publish_pair(0, 0)
            self._publish_pair(0, 1)
            self._finish(observer, [OPS[0], None])
        self.assertFalse(observer.complete)
        self.assertEqual(observer.reason, "operation_coverage")
        self.assertEqual(observer.records, [(0, record(0)), (0, record(1))])
        self._stopped()

    def test_replay_disagreement_keeps_conflicting_observations(self):
        altered = deepcopy(record(0))
        altered["worker_ns"] += 1
        with capture.TimingCapture(self.site, self.peers[:1], max_records=2) as observer:
            self._publish(0, line(record(0, admission=True), message=capture.ADMISSION))
            self._publish(0, line(record(0)), replay=False)
            self._publish(0, line(altered), live=False)
            self._finish(observer, [OPS[0], None])
        self.assertFalse(observer.complete)
        self.assertEqual(observer.reason, "log_coverage")
        self.assertEqual(observer.records, [(0, record(0, admission=True)), (0, record(0)), (0, altered)])
        self._stopped()

    def test_missing_half_preserves_the_observed_half(self):
        for admission, message, reason in ((True, capture.ADMISSION, "execution_missing"),
                                           (False, capture.MESSAGE, "admission_missing")):
            with self.subTest(message=message):
                self.replay.clear()
                partial = record(0, admission=admission)
                with capture.TimingCapture(self.site, self.peers[:1], max_records=1) as observer:
                    self._publish(0, line(partial, message=message))
                    self._finish(observer, OPS[:1], budget=0.3)
                self.assertFalse(observer.complete)
                self.assertEqual(observer.reason, reason)
                self.assertEqual(observer.records, [(0, partial)])
        self._stopped()

    def test_mismatching_claim_attempt_prefix_or_route_preserve_both_halves(self):
        for fault, reason in (("claim", "admission_mismatch"), ("attempt", "admission_mismatch"),
                              ("extra_check", "admission_mismatch"), ("times", "admission_mismatch"),
                              ("binding", "admission_mismatch"), ("route", "route_mismatch")):
            with self.subTest(fault=fault):
                self.replay.clear()
                admitted, final = record(0, admission=True), record(0)
                final_route = int(fault == "route")
                if fault == "claim":
                    admitted["claim_ns"] = BASE_CLOCK + 4
                elif fault == "attempt":
                    admitted["attempts"][0]["end_ns"] += 1
                elif fault == "extra_check":
                    final["attempts"].insert(1, dict(admitted["attempts"][0]))
                elif fault == "times":
                    admitted["admission_send_ns"] += 1
                elif fault == "binding":
                    admitted["binding_sha256"] = record(1)["binding_sha256"]
                with capture.TimingCapture(self.site, self.peers, max_records=1) as observer:
                    self._publish(0, line(admitted, message=capture.ADMISSION))
                    self._publish(final_route, line(final))
                    self._finish(observer, OPS[:1])
                self.assertFalse(observer.complete)
                self.assertEqual(observer.reason, reason)
                self.assertCountEqual(observer.records, [(0, admitted), (final_route, final)])
        self._stopped()

    def test_identical_lines_in_live_stream_are_duplicates(self):
        with capture.TimingCapture(self.site, self.peers[:1], max_records=2) as observer:
            admitted = line(record(0, admission=True), message=capture.ADMISSION)
            self._publish(0, admitted)
            self._publish(0, admitted)
            self._publish(0, line(record(0)))
            self._finish(observer, [OPS[0], None])
        self.assertFalse(observer.complete)
        self.assertEqual(observer.reason, "duplicate_record")
        self.assertEqual(observer.records, [(0, record(0, admission=True))] * 2 + [(0, record(0))])
        self._stopped()

    def test_synchronous_rejection_without_operation_is_kept(self):
        rejected = dict(record(1, admission=True), operation_sha256="")
        with capture.TimingCapture(self.site, self.peers[:1], max_records=2) as observer:
            self._publish_pair(0, 0)
            self._publish(0, line(rejected))
            self._finish(observer, [OPS[0], None])
        self.assertTrue(observer.complete)
        self.assertEqual(observer.records, [(0, record(0)), (0, rejected)])

    def test_no_raw_payloads_or_transport_errors_escape(self):
        exposed = StringIO()
        invalid = dict(record(0), forbidden=PRIVATE)
        with redirect_stdout(exposed), redirect_stderr(exposed):
            with capture.TimingCapture(self.site, self.peers[:1], max_records=2) as observer:
                self._publish(0, line(invalid))
                self._publish_pair(0, 1)
                self._finish(observer, [None, OPS[1]])
        self.assertEqual(exposed.getvalue(), "")
        self.assertFalse(observer.complete)
        self.assertEqual(observer.reason, "invalid_record")
        self.assertEqual(observer.records, [(0, record(1))])
        self.assertNotIn(PRIVATE, json.dumps(observer.records))

    def test_wrong_peer_uid_stops_before_executing_or_reading_logs(self):
        self.peers[0].uid = UIDS[1]
        with capture.TimingCapture(self.site, self.peers[:1], max_records=1) as observer:
            self._finish(observer, OPS[:1])
        self.assertFalse(observer.complete)
        self.assertFalse(observer.clock_verified)
        self.assertEqual(observer.reason, "pod_unverified")
        self.site.k.assert_not_called()
        self.popen.assert_not_called()

    def test_same_uid_with_restarted_container_is_incomplete(self):
        def restart(item):
            item["status"]["containerStatuses"][0]["restartCount"] += 1

        self.change = restart
        with capture.TimingCapture(self.site, self.peers[:1], max_records=1) as observer:
            self._publish_pair(0, 0)
            self._finish(observer, OPS[:1])
        self.assertFalse(observer.complete)
        self.assertFalse(observer.clock_verified)
        self.assertEqual(observer.reason, "pod_changed")
        self.assertEqual(observer.records, [(0, record(0))])
        self._stopped()

    def test_other_namespace_with_identical_boot_and_offset_is_comparable(self):
        self.site.k.side_effect = lambda *args: "time:[42]" if args[-2] == "readlink" else self._exec(*args)
        with capture.TimingCapture(self.site, self.peers[:1], max_records=1) as observer:
            self._publish_pair(0, 0)
            self._finish(observer, OPS[:1])
        self.assertTrue(observer.complete)

    def test_changed_clock_after_collection_is_incomplete(self):
        with capture.TimingCapture(self.site, self.peers[:1], max_records=1) as observer:
            self._publish_pair(0, 0)
            self.site.k.side_effect = lambda *args: "time:[42]" if args[-2] == "readlink" else self._exec(*args)
            self._finish(observer, OPS[:1])
        self.assertFalse(observer.complete)
        self.assertFalse(observer.clock_verified)

    def test_missing_or_malformed_offset_is_incomplete(self):
        self.assertEqual(capture._offset("monotonic -1 500000000"), -500000000)
        for invalid in ("", "boottime 0 0", "monotonic 0", "monotonic 0 1000000000", "monotonic x 0",
                        "monotonic 0 0\nmonotonic 0 0", "monotonic 0 -1"):
            with self.assertRaises(capture._InvalidEvidence):
                capture._offset(invalid)

    def test_clock_offset_mismatch_is_incomplete(self):
        self.site.k.side_effect = lambda *args: ("monotonic 0 1" if args[-1] == "/proc/1/timens_offsets"
                                                 else self._exec(*args))
        with capture.TimingCapture(self.site, self.peers[:1], max_records=1) as observer:
            self._publish_pair(0, 0)
            self._finish(observer, OPS[:1])
        self.assertFalse(observer.complete)
        self.assertFalse(observer.clock_verified)
        self.assertEqual(observer.reason, "clock_unverified")
        self.assertEqual(observer.records, [(0, record(0))])

    def test_record_limit_leaves_bounded_partial_evidence(self):
        with capture.TimingCapture(self.site, self.peers[:1], max_records=1) as observer:
            self._publish_pair(0, 0)
            self._publish_pair(0, 1)
            self._finish(observer, OPS[:1])
        self.assertFalse(observer.complete)
        self.assertEqual(observer.reason, "record_limit")
        self.assertEqual(observer.records, [(0, record(0))])

    def test_broken_live_stream_and_hung_snapshot_return_partial_evidence(self):
        with capture.TimingCapture(self.site, self.peers[:1], max_records=1) as observer:
            self._publish_pair(0, 0)
            self.followers[POD_NAMES[0]].exit(1)
            self.replay[POD_NAMES[0]] = None
            started = time.monotonic()
            self._finish(observer, OPS[:1], budget=0.5)
            self.assertLess(time.monotonic() - started, 1.5)
        self.assertFalse(observer.complete)
        self.assertIn(observer.reason, {"log_stream_closed", "log_deadline"})
        self.assertEqual(observer.records, [(0, record(0))])
        self._stopped()

    def test_body_failure_reaps_followers_and_preserves_body_exception(self):
        with self.assertRaisesRegex(RuntimeError, "measurement interrupted"):
            with capture.TimingCapture(self.site, self.peers, max_records=2) as observer:
                raise RuntimeError("measurement interrupted")
        self.assertFalse(observer.complete)
        self._stopped()


if __name__ == "__main__":
    unittest.main()
