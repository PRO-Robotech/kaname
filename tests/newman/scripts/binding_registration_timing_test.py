# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[3]
KIND = ROOT / "operator/test/kind"
SCRIPT = KIND / "binding_registration_timing.py"
SPEC = importlib.util.spec_from_file_location("binding_registration_timing", SCRIPT)
timing = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(timing)

START = 1_800_000_000
START_AT = datetime.fromtimestamp(START, timezone.utc)
DURATION = 900


def log(data, at=START):
    stamp = datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return stamp.encode("ascii") + b" " + json.dumps(data).encode("ascii")


def event(*attempts, selection="slow", outcome="issued", **override):
    result = {"time": START_AT.isoformat(), "level": timing.LEVELS[selection], "msg": timing.MESSAGE,
              "selection": selection, "outcome": outcome, "total_ns": timing.SECOND + 500,
              "before_write_ns": 900, "timing": {"preparation_ns": {"password_hash": 0, "source_window": 25},
                                                "attempt_count": len(attempts), "attempts": list(attempts)}}
    return dict(result, **override)


def attempt(**phases):
    return {"elapsed_ns": 500, "phases_ns": phases, "p10r1": 0}


class RegistrationTimingTest(unittest.TestCase):
    def test_separates_paths_outcomes_selection_and_sample_units(self):
        sample = timing.Sample(START, DURATION)
        for value in range(1, 21):
            sample.add(log(event(dict(attempt(open=380, parallel_entry=value, pool_and_begin=300, apply=119,
                                              bootstrap_prepare=40, commit=1), commit_result="acknowledged"))))
        sample.add(log(event(attempt(global_entry=3, apply=0), selection="all", total_ns=1000,
                             outcome="issued_invited")))
        sample.add(log(event(dict(attempt(parallel_entry=8, entry_rollback=3), p10r1=1),
                             dict(attempt(global_entry=14, commit=30), commit_result="unconfirmed"),
                             outcome="commit_unconfirmed")))
        summary = sample.report(2, "window_deadline")["registration_timing"]
        self.assertEqual(summary["records"], 22)
        self.assertEqual(summary["coverage"], "best_effort")
        self.assertFalse(summary["client_correlated"])
        self.assertEqual(summary["state"], "sampled")
        self.assertTrue(summary["phase_durations_overlap"])
        requests = {(group["observed_entry_path"], group["request_outcome"]): group for group in summary["requests"]}
        self.assertEqual(set(requests), {("parallel", "issued"), ("global", "issued_invited"),
                                         ("mixed", "commit_unconfirmed")})
        self.assertEqual(requests["parallel", "issued"]["durations_ns"]["before_write_ns"],
                         {"count": 20, "p50": 900, "p95": 900, "max": 900})
        self.assertEqual(requests["parallel", "issued"]["durations_ns"]["password_hash"],
                         {"count": 20, "p50": 0, "p95": 0, "max": 0})
        self.assertEqual(requests["mixed", "commit_unconfirmed"]["logged_attempts"], 2)
        attempts = {(group["observed_entry_path"], group["request_outcome"]): group for group in summary["writer_attempts"]}
        self.assertEqual(attempts["parallel", "issued"]["durations_ns"]["parallel_entry"],
                         {"count": 20, "p50": 10, "p95": 19, "max": 20})
        issued = attempts["parallel", "issued"]
        self.assertEqual(issued["commit_results"], {"acknowledged": 20})
        self.assertEqual([issued["durations_ns"][phase]["p95"] for phase in ("open", "bootstrap_prepare", "elapsed_ns")],
                         [380, 40, 500])
        self.assertEqual(attempts["global", "issued_invited"]["selection"], "all")
        self.assertEqual(attempts["global", "issued_invited"]["durations_ns"]["apply"]["count"], 1)
        self.assertNotIn("commit", attempts["global", "issued_invited"]["durations_ns"])
        first = attempts["parallel", "commit_unconfirmed"]
        last = attempts["global", "commit_unconfirmed"]
        self.assertEqual(first["commit_results"], {"unobserved": 1})
        self.assertEqual(last["commit_results"], {"unconfirmed": 1})
        self.assertEqual([first["attempts_with_p10r1"], first["attempts_without_p10r1"], first["p10r1_events"]], [1, 0, 1])
        self.assertEqual([last["attempts_with_p10r1"], last["attempts_without_p10r1"], last["p10r1_events"]], [0, 1, 0])

    def test_bounds_window_by_container_stamp_and_accounts_for_missing_phases(self):
        sample = timing.Sample(START, DURATION)
        before = event(outcome="deadline")
        del before["before_write_ns"]
        sample.add(log(before, START - 1))
        sample.add(log(before, START))
        sample.add(log(before, START + DURATION))
        sample.add(log(event(attempt(pool_and_begin=9), attempt(), attempt(),
                             timing={"preparation_ns": {}, "attempt_count": 4,
                                     "attempts": [attempt(pool_and_begin=9), attempt(), attempt()]})))
        summary = sample.report(1, "stop_requested")["registration_timing"]
        self.assertEqual(summary["records"], 2)
        before, unknown = summary["requests"]
        self.assertEqual(before["observed_entry_path"], "before_writer")
        self.assertNotIn("before_write_ns", before["durations_ns"])
        self.assertEqual(unknown["observed_entry_path"], "entry_unobserved")
        self.assertEqual(unknown["logged_attempts"], 3)
        self.assertEqual(unknown["omitted_attempts"], 1)
        self.assertEqual(summary["writer_attempts"][0]["count"], 3)
        self.assertEqual(summary["writer_attempts"][0]["durations_ns"]["pool_and_begin"]["count"], 1)

    def test_rejects_untrusted_labels_numbers_and_schema_without_emitting_values(self):
        sample = timing.Sample(START, DURATION)
        closed = event(attempt(parallel_entry=8))
        denied = (
            log(closed).replace(b'"p10r1": 0', b'"p10r1": 0, "p10r1": 1'),
            log(dict(closed, selection=[])), log(dict(closed, outcome="synthetic_private")),
            log(dict(closed, total_ns=timing.SECOND * 901)), log(dict(closed, total_ns=1)),
            log(dict(closed, before_write_ns=True)), log(dict(closed, private="synthetic_private")),
            log(event(attempt(parallel_entry=501))),
            log(event(attempt(synthetic_private=3))),
            log(event(dict(attempt(), commit_result="synthetic_private"))),
            log(event(dict(attempt(), p10r1=True))),
            log(event(dict(attempt(), p10r1=65536))),
            log(dict(closed, timing={**closed["timing"], "attempt_count": 2})),
            log(closed).replace(b"total_ns", b"before_write_ns", 1),
            b"bad-stamp " + log(closed),
        )
        for line in denied:
            sample.add(line)
        sample.add(log(dict(closed, msg="synthetic unrelated")))
        summary = sample.report(1, "stream_error")["registration_timing"]
        self.assertEqual(summary["rejected_timing_lines"], len(denied))
        self.assertEqual(summary["state"], "no_records")
        self.assertEqual(summary["records"], 0)
        self.assertEqual(summary["requests"], [])
        self.assertNotIn("synthetic_private", json.dumps(summary))

    def test_subprocess_summarizes_partial_stream_without_forwarding_output(self):
        start = int(time.time()) - 5
        payload = log(event(attempt(global_entry=9, commit=12)), start) + b"\n"
        code = ("import sys; "
                f"sys.stdout.buffer.write({payload!r}); "
                "sys.stderr.write('synthetic_private'); sys.exit(7)")
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [sys.executable, "-B", str(SCRIPT), str(start), str(DURATION), "1",
                 str(Path(directory) / "stop"), sys.executable, "-c", code],
                capture_output=True, text=True, check=True, timeout=5,
            )
        self.assertEqual(result.stderr, "")
        self.assertNotIn("synthetic_private", result.stdout)
        summary = json.loads(result.stdout)["registration_timing"]
        self.assertEqual(summary["records"], 1)
        self.assertEqual(summary["stream_end"], "stream_error")
        self.assertEqual(summary["writer_attempts"][0]["observed_entry_path"], "global")

    def test_stop_request_retains_already_read_records(self):
        start = int(time.time()) - 5
        with tempfile.TemporaryDirectory() as directory:
            stop_file = Path(directory) / "stop"

            class StoppedSample(timing.Sample):
                def add(self, line):
                    super().add(line)
                    stop_file.touch()

            sample = StoppedSample(start, DURATION)
            payload = log(event(attempt(parallel_entry=5)), start) + b"\n"
            code = f"import sys, time; sys.stdout.buffer.write({payload!r}); sys.stdout.flush(); time.sleep(60)"
            started = time.monotonic()
            status = timing.collect(sample, stop_file.exists, [sys.executable, "-c", code])
            self.assertLess(time.monotonic() - started, 4)
        self.assertEqual(status, "stop_requested")
        self.assertEqual(sample.records, 1)

    def test_long_line_limit_stops_and_reaps_stream(self):
        start = int(time.time()) - 5
        sample = timing.Sample(start, DURATION)
        with tempfile.TemporaryDirectory() as directory:
            pid_file = Path(directory) / "producer.pid"
            code = (
                "import os, time; from pathlib import Path; "
                f"Path({str(pid_file)!r}).write_text(str(os.getpid())); "
                f"os.write(1, b'x' * {timing.MAX_LINE + 1}); time.sleep(10)"
            )
            status = timing.collect(sample, lambda: False, [sys.executable, "-c", code])
            self.assertEqual(status, "line_limit")
            with self.assertRaises(ProcessLookupError):
                os.kill(int(pid_file.read_text()), 0)

    def test_existing_window_prints_diagnostics_on_success_and_early_exit(self):
        script = (KIND / "binding-distribution.sh").read_text()
        distribution = script.split("binding_distribution() (", 1)[1]
        cleanup = script.split("binding_distribution_cleanup() {", 1)[1].split("\n}", 1)[0]
        self.assertLess(distribution.index("binding_clients_start || exit 1"),
                        distribution.index('binding_registration_timing_follow "${binding_pods[@]}" || true'))
        self.assertLess(distribution.index('binding_registration_timing_follow "${binding_pods[@]}" || true'),
                        distribution.index("replacement=$(binding_active interrupt)"))
        self.assertLess(distribution.index("replacement=$(binding_active interrupt)"),
                        distribution.index('binding_registration_timing_follow "${replacement_pods[@]}" || true'))
        self.assertLess(distribution.index("binding_clients_wait || client_status=$?"),
                        distribution.index("binding_registration_timing_finish || true"))
        self.assertLess(distribution.index("binding_registration_timing_finish || true"),
                        distribution.index('((client_status == 0)) || exit "$client_status"'))
        self.assertLess(cleanup.index('[[ $BASHPID == "$binding_distribution_owner" ]]'),
                        cleanup.index("binding_registration_timing_finish || true"))
        self.assertLess(cleanup.index("binding_registration_timing_finish || true"),
                        cleanup.index("binding_active restore"))

    def test_shell_cleanup_reports_unique_streams_and_preserves_original_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                ["bash", "-c", r"""
set -euo pipefail
fixtures=$1 binding_private=$2 cluster=synthetic config=/dev/null
source "$fixtures/binding-distribution.sh"
KANAME_BINDING_COLLECT_PERFORMANCE_DIAGNOSTICS=true
binding_timing_reported=0 binding_start=1800000000 binding_duration=900
binding_observer='' binding_rights='' binding_direct='' binding_census=0 binding_needs_restore=0
declare -a binding_timing_pids=()
declare -A binding_timing_seen=()
binding_close_forwards() { :; }
binding_quota_stop() { :; }
binding_clients_stop() { :; }
python3() {
  [[ $5 != 2 ]] || return 8
  printf '{"registration_timing":{"replica":%d,"records":0}}\n' "$5"
}
kubectl() { return 99; }
mkdir -- "$binding_private"
binding_distribution_owner=$BASHPID
trap 'binding_distribution_cleanup "$?"' EXIT
binding_registration_timing_follow kaname-api-synthetic-a kaname-api-synthetic-b kaname-api-synthetic-c
binding_registration_timing_follow kaname-api-synthetic-a kaname-api-synthetic-d kaname-api-synthetic-b
exit 7
""", "binding-timing", str(KIND), str(Path(directory) / "fixture")],
                capture_output=True, text=True, timeout=5,
            )
            self.assertFalse((Path(directory) / "fixture").exists())
        self.assertEqual(result.returncode, 7)
        self.assertEqual(result.stderr, "")
        self.assertNotIn("synthetic", result.stdout)
        streams = [json.loads(line)["registration_timing"] for line in result.stdout.splitlines()]
        self.assertEqual([stream["replica"] for stream in streams], [1, 2, 3, 4])
        self.assertEqual(streams[1]["state"], "unavailable")

    def test_shell_fallback_terminates_collector_and_reaps_stream_during_cleanup(self):
        start = int(time.time()) - 5
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory) / "fixture"
            producer = Path(directory) / "producer.py"
            pid_file = Path(directory) / "producer.pid"
            producer.write_text(
                "import os, time\nfrom pathlib import Path\n"
                f"Path({str(pid_file)!r}).write_text(str(os.getpid()))\n"
                "for _ in range(2000):\n"
                "    os.write(1, b'synthetic_private' * 400 + b'\\n')\n"
                "    time.sleep(0.005)\n"
            )
            result = subprocess.run(
                ["bash", "-c", r"""
set -euo pipefail
fixtures=$1 binding_private=$2 python_exec=$3 producer=$4 child_pid_file=$5 binding_start=$6
cluster=synthetic config=/dev/null
source "$fixtures/binding-distribution.sh"
KANAME_BINDING_COLLECT_PERFORMANCE_DIAGNOSTICS=true
binding_timing_reported=0 binding_duration=900
binding_observer='' binding_rights='' binding_direct='' binding_census=0 binding_needs_restore=0
declare -a binding_timing_pids=()
declare -A binding_timing_seen=()
binding_close_forwards() { :; }
binding_quota_stop() { :; }
binding_clients_stop() { :; }
python3() { exec "$python_exec" "${@:1:6}" "$python_exec" "$producer"; }
mkdir -- "$binding_private"
ln -s "$binding_private/absent/stop" "$binding_private/timing-stop"
binding_distribution_owner=$BASHPID
trap 'binding_distribution_cleanup "$?"' EXIT
binding_registration_timing_follow kaname-api-synthetic-a
for ((attempt=0; attempt<60; attempt++)); do
  [[ -s $child_pid_file ]] && break
  sleep 0.02
done
[[ -s $child_pid_file ]] || exit 9
exit 7
""", "binding-timing", str(KIND), str(fixture), sys.executable, str(producer), str(pid_file), str(start)],
                capture_output=True, text=True, timeout=5,
            )
            with self.assertRaises(ProcessLookupError):
                os.kill(int(pid_file.read_text()), 0)
            self.assertFalse(fixture.exists())
        self.assertEqual(result.returncode, 7)
        self.assertEqual(result.stderr, "")
        self.assertNotIn("synthetic_private", result.stdout)
        self.assertEqual(json.loads(result.stdout)["registration_timing"]["stream_end"], "stop_requested")


if __name__ == "__main__":
    unittest.main()
