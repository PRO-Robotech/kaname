# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The supplemental P12 plan must never qualify as a normal own run."""

from copy import deepcopy
from contextlib import redirect_stdout
from importlib import import_module
from io import StringIO
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[3]
KIND = ROOT / "operator/test/kind"
with patch.object(sys, "path", [str(KIND), *sys.path]):
    p12 = import_module("binding_p12")
    pilot_fixture = import_module("binding_probe_fixture")
    runner = import_module("binding-probe")


class DispatchTests(unittest.TestCase):
    def test_short_and_long_never_share_a_pair_or_round_a_window(self):
        for mode in ("Gen1", "FULL"):
            scale = p12.Plan.parse(mode + "/scale")
            self.assertEqual(scale.windows, ())
            self.assertEqual(scale.total, 0)
            for arm in ("ArmAnchor", "ArmNames"):
                for pods in (1, 3, 5):
                    head = f"{mode}/{arm}/{pods}/"
                    for rate in (.25, 1, 2, 4, 8, 16, 32):
                        short = p12.Plan.parse(f"{head}short/{rate}/0")
                        seconds = 40 if rate == .25 else 15
                        size = 10 if rate == .25 else 15 * rate
                        self.assertEqual(short.windows, ((1, seconds, size), (2, seconds, size)))
                        self.assertEqual(short.total, 2 + 2 * size)
                        for n in (1, 2):
                            long = p12.Plan.parse(f"{head}long/{rate}/{n}")
                            self.assertEqual(long.windows, ((n, 300, 300 * rate),))
                            self.assertEqual(long.total, 2 + 300 * rate)

    def test_unknown_modes_rates_sizes_and_extra_commands_stop(self):
        for value in ("", "full/scale", "FULL/scale\nMODE=Gen1", "Gen1/scale/3", "Gen1/ArmAnchor/2/short/1/0",
                      "FULL/ArmAnchor/5/long/32/0", "FULL/ArmAnchor/5/short/32/1", "Gen1/Other/1/short/0.25/0",
                      "FULL/ArmNames/3/short/0.250/0", "FULL/ArmNames/3/short/4/0\n", "FULL/scale;false"):
            with self.subTest(value=value), self.assertRaises(p12.InvalidRun):
                p12.Plan.parse(value)

    def test_only_the_clean_keys_job_can_configure_a_profile(self):
        with TemporaryDirectory() as base:
            env = {"GITHUB_ENV": str(Path(base) / "environ"), "KANAME_KIND_PROFILE": "own",
                   "GITHUB_RUN_ID": "91", "GITHUB_RUN_ATTEMPT": "2", "GITHUB_SHA": "b" * 40,
                   "GITHUB_EVENT_NAME": "workflow_dispatch", "KANAME_OPERATOR_ONLY": "true",
                   "KANAME_BINDING_LOAD": "true", "KANAME_KIND_CLUSTER": "kaname-own-keys-91-2"}
            plan = p12.Plan.parse("FULL/scale")
            for key, value in (("GITHUB_EVENT_NAME", "push"), ("KANAME_OPERATOR_ONLY", "false"),
                               ("KANAME_BINDING_LOAD", "false"), ("GITHUB_RUN_ATTEMPT", "1"),
                               ("KANAME_KIND_CLUSTER", "kaname-dev"), ("KANAME_KIND_PROFILE", "cnpg")):
                with self.subTest(key=key), patch.dict(os.environ, {**env, key: value}), self.assertRaises(p12.InvalidRun):
                    p12.dispatch("configure", plan)
                self.assertFalse(Path(env["GITHUB_ENV"]).exists())
            with patch.dict(os.environ, env):
                p12.dispatch("configure", plan)
            lines = Path(env["GITHUB_ENV"]).read_text().splitlines()
            self.assertEqual(len(lines), 2)
            self.assertRegex(lines[0], r"^KANAME_P12_STARTED_NS=[0-9]+$")
            self.assertEqual(lines[1], "KANAME_BINDING_AUTHORITY_MODE=FULL")

    def test_original_dispatch_retains_the_measurement_and_its_artifact(self):
        document = yaml.safe_load((ROOT / ".github/workflows/e2e-newman.yml").read_text())
        trigger = document.get("on", document.get(True))
        self.assertEqual(trigger["workflow_dispatch"]["inputs"]["aa11_experiment"]["default"], "")
        job = document["jobs"]["chart-own"]
        self.assertEqual(job["env"]["KANAME_P12_EXPERIMENT"],
                         "${{ matrix.half == 'keys' && inputs.aa11_experiment || '' }}")
        self.assertEqual([(row["half"], row["job-minutes"]) for row in job["strategy"]["matrix"]["include"]],
                         [("entry", 100), ("keys", 145)])
        steps = job["steps"]
        prepare, = [step for step in steps if step.get("id") == "p12_fixture"]
        measure, = [step for step in steps if step.get("id") == "binding_creation"]
        collect, = [step for step in steps if step.get("id") == "p12_collect"]
        self.assertLess(steps.index(prepare), steps.index(measure))
        self.assertLess(steps.index(measure), steps.index(collect))
        self.assertEqual([s["timeout-minutes"] for s in (prepare, measure, collect)], [90, 20, 25])
        self.assertTrue(all("continue-on-error" not in s for s in (prepare, measure, collect)))
        self.assertIn("env.KANAME_P12_EXPERIMENT == ''", measure["if"])
        self.assertIn("steps.active_active.outcome == 'failure'", measure["if"])
        self.assertIn("steps.p12_fixture.outcome == 'success'", measure["if"])
        self.assertIn('if [[ -n "$KANAME_P12_EXPERIMENT" ]]', measure["run"])
        self.assertIn("binding-probe.py", measure["run"])
        self.assertIn("binding_p12.py measure", measure["run"])
        self.assertIn("steps.binding_creation.outputs.report", steps[steps.index(measure)+1]["if"])
        upload = steps[steps.index(collect)+1]
        self.assertIn("steps.p12_collect.outputs.report", upload["if"])
        self.assertEqual(upload["with"]["path"], "${{ runner.temp }}/kaname-binding-p12.json")
        self.assertEqual(upload["with"]["if-no-files-found"], "error")
        self.assertNotIn("inputs.aa11_experiment", "\n".join(step.get("run", "") for step in steps))

    def test_only_expected_interactive_fields_survive_port_replacement(self):
        data = {"oauthClientId": "client", "oauthClientSecret": "test", "oauthRedirectUri": "https://example.test",
                "unrelated": "x"}
        ports = {"ownRestBaseUrl": 4100, "loginLaneBaseUrl": 4101,
                 "iamRegistryTokenBaseUrl": 4102, "standMailboxUrl": 4103}
        result = runner.session.rights.environment(data, ports)
        self.assertNotIn("unrelated", result)
        self.assertEqual(result["ownRestBaseUrl"], "https://localhost:4100")
        self.assertEqual(result["standMailboxUrl"], "http://127.0.0.1:4103")
        self.assertNotIn("ownRestBaseUrl", data)


class CollectTests(unittest.TestCase):
    def setUp(self):
        base = Path(self.enterContext(TemporaryDirectory()))
        work = base / "kaname-own.test"
        work.mkdir(mode=0o700)
        self.directory = work / "p12"
        self.plan = p12.Plan.parse("Gen1/ArmAnchor/1/short/0.25/0")
        self.enterContext(patch.dict(os.environ, {
            "GITHUB_SHA": "a" * 40, "GITHUB_RUN_ID": "7", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_EVENT_NAME": "workflow_dispatch", "KANAME_KIND_PROFILE": "own",
            "KANAME_BINDING_LOAD": "true", "KANAME_KIND_CLUSTER": "kaname-own-keys-7-1",
            "KANAME_BINDING_AUTHORITY_MODE": self.plan.mode, "KANAME_KIND_WORKDIR": str(work),
            "RUNNER_TEMP": str(base),
        }))
        self.initial = p12.new_report(p12.report_identity(self.plan, 7, 1))

    def collect_timeout(self):
        output = StringIO()
        with (redirect_stdout(output), patch.object(p12.time, "monotonic", side_effect=[0, 1490]),
              self.assertRaisesRegex(p12.InvalidRun, "^incomplete$")):
            p12.dispatch("collect", self.plan)
        return json.loads(output.getvalue())

    def test_public_prepare_failure_never_starts_a_worker(self):
        output = StringIO()
        with (redirect_stdout(output), patch.object(p12, "wait_for") as wait,
              self.assertRaisesRegex(p12.InvalidRun, "^incomplete$")):
            p12.dispatch("collect", self.plan)
        wait.assert_not_called()
        self.assertFalse(self.directory.exists())
        self.assertEqual(json.loads(output.getvalue()), {**self.initial, "failure": "worker_not_started"})

    def test_worker_stops_after_first_window(self):
        self.directory.mkdir(mode=0o700)
        p12.boundary(self.directory, "start")
        report = deepcopy(self.initial)
        report["stage"] = "measurement"
        topo = SimpleNamespace(probe=runner, site=object(), plan=self.plan, report=report,
                               replace_one=lambda: "new", peers=lambda *args, **kwargs: [SimpleNamespace(front=None)])
        series = p12.Series(topo)
        series.front = SimpleNamespace(reconnect=lambda _: None)

        def capture(phase, peers, size, rate, seconds, repetition=0):
            if repetition == 2:
                raise SystemExit("private data")
            report["measurements"].append({"phase": phase, "repeat": repetition, "status": "failed"})

        with (patch.object(series, "capture", side_effect=capture), patch.object(p12, "refresh_p12"),
              patch.object(runner.session, "Forwarding"), self.assertRaises(SystemExit)):
            series.run(None, object(), self.directory)

        # Even a final file written before an unobserved done marker cannot pass.
        (self.directory / "report.json").write_text(json.dumps({
            **report, "stage": "finished", "status": "observed", "restored": True,
        }))
        result = self.collect_timeout()
        self.assertEqual(result, {**report, "failure": "deadline_done"})
        self.assertEqual([(step["phase"], step["repeat"], step["status"]) for step in result["measurements"]],
                         [("first", 0, "failed"), ("replacement", 0, "failed"), ("window", 1, "failed")])

    def test_timeout_keeps_valid_setup_or_prepared_stage(self):
        self.directory.mkdir(mode=0o700)
        for stage in ("setup", "prepared"):
            with self.subTest(stage=stage):
                progress = {**self.initial, "stage": stage}
                p12.save_progress(self.directory, progress)
                self.assertEqual(self.collect_timeout(), {**progress, "failure": "deadline_done"})
                self.assertTrue((self.directory / "cancel").is_file())
                (self.directory / "cancel").unlink()

    def test_foreign_or_invalid_checkpoint_is_never_reused(self):
        self.directory.mkdir(mode=0o700)
        p12.boundary(self.directory, "start")
        corruptions = ({"head_sha": "b" * 40}, {"run_id": 8}, {"attempt": 2}, {"attempt": True},
                       {"plan": {**self.initial["plan"], "repetition": 2}}, {"schema_version": 2},
                       {"status": "observed"}, {"restored": True}, {"stage": "finished"},
                       {"database_limit_confirmed": True})
        expected = {**self.initial, "failure": "deadline_done"}
        for wrong in corruptions:
            with self.subTest(wrong=wrong):
                progress = {**self.initial, "stage": "measurement", "measurements": ["private data"], **wrong}
                p12.save_progress(self.directory, progress)
                self.assertEqual(self.collect_timeout(), expected)
        (self.directory / "checkpoint.json").write_text('{"private data":')
        self.assertEqual(self.collect_timeout(), expected)

    def test_failed_checkpoint_write_preserves_last_complete_file(self):
        self.directory.mkdir(mode=0o700)
        p12.save_progress(self.directory, self.initial)

        def interrupted(value, stream, **kwargs):
            stream.write('{"stage":"prepared"')
            raise OSError("write interrupted")

        with patch.object(p12.json, "dump", side_effect=interrupted), self.assertRaises(OSError):
            p12.save_progress(self.directory, {**self.initial, "stage": "prepared"})
        self.assertEqual(json.loads((self.directory / "checkpoint.json").read_text()), self.initial)

    def test_done_returns_original_full_report(self):
        self.directory.mkdir(mode=0o700)
        p12.boundary(self.directory, "start")
        full = {**self.initial, "stage": "finished", "restored": True, "status": "observed"}
        with patch.object(p12, "experiment", side_effect=lambda directory, plan, result: result.update(full)):
            p12.serve(self.directory, self.plan, 7, 1)
        output = StringIO()
        with redirect_stdout(output):
            p12.dispatch("collect", self.plan)
        self.assertEqual(json.loads(output.getvalue()), full)


class Primary:
    def __init__(self):
        self.server = "kaname-pg-1"
        self.value = {"writable": True, "server": 160016, "max": 128, "ordinary": 122, "mode": [1, 1],
                      "ledger": p12.release_ledger()[0], "model": ["model", "catalog", "projector"],
                      "postmaster": "started", "timeline": 1, "instance": "instance", "fsync": "on",
                      "sync": "on", "full_pages": "on", "contract_valid": True,
                      "versions": [f"{i+1}/125/(0,1)" for i in range(4)]}

    def k(self, verb, name, *_):
        if name.startswith("pod/"):
            return "uid"
        return json.dumps({"metadata": {"uid": "cluster"}, "spec": {"instances": 1},
                           "status": {"readyInstances": 1, "currentPrimary": self.server}})

    def database_command(self):
        return ["exec", "kaname-pg-1"]

    def query(self, sql, *, deadline):
        if not sql.strip().startswith("BEGIN READ ONLY;") or deadline <= 0:
            raise AssertionError()
        return self.value


class PrimaryTests(unittest.TestCase):
    def test_steady_primary_and_complete_journal(self):
        site = Primary()
        expected = p12.primary(site, "Gen1")
        self.assertNotIn("instance", json.dumps(expected))
        self.assertEqual(expected["migrations"], len(site.value["ledger"]))
        self.assertEqual(expected, p12.primary(site, "Gen1"))
        for k, v in (("mode", [1, 2]), ("server", 170003), ("ordinary", 113), ("fsync", "off"),
                     ("sync", "off"), ("full_pages", "off"), ("writable", False), ("model", ["a", "b", ""]),
                     ("ledger", site.value["ledger"][1:]), ("ledger", site.value["ledger"] * 2)):
            with self.subTest(field=k), patch.dict(site.value, {k: v}), self.assertRaises(p12.InvalidRun):
                p12.primary(site, "Gen1")
        database, before = p12.primary_observation(site, "Gen1")
        site.value["versions"][2] = "3/145/(0,3)"
        fresh, after = p12.primary_observation(site, "Gen1")
        self.assertEqual(database, fresh)
        self.assertNotEqual(before, after)
        for field, value in (("versions", [None] * 4), ("contract_valid", False), ("versions", ["3/145/(0,3)"])):
            with patch.dict(site.value, {field: value}), self.assertRaises(p12.InvalidRun):
                p12.primary(site, "Gen1")
        site.value["timeline"] += 1
        self.assertNotEqual(expected, p12.primary(site, "Gen1"))
        site.server = "kaname-pg-2"
        with self.assertRaises(p12.InvalidRun):
            p12.primary(site, "Gen1")

    def test_full_cannot_be_selected_using_only_the_requested_mode(self):
        site = Primary()
        with self.assertRaises(p12.InvalidRun):
            p12.primary(site, "FULL")
        site.value["mode"] = [2, 2]
        self.assertEqual(p12.primary(site, "FULL")["mode"], [2, 2])
        with self.assertRaises(p12.InvalidRun):
            p12.primary(site, "Gen1")

class CommitBracketTests(unittest.TestCase):
    def setUp(self):
        self.snap = (("model", "catalog", "projector"), "versions")
        self.source = SimpleNamespace(records=[], clock_verified=True, complete=True, reason="complete")
        self.row = {"start": 100}
        self.slot = {"commit_bounds_ns_from_post": [50, 90]}
        self.primary = {"binding": (143, 178), "subject": (140, 186), "same_subject": True,
                        "ledger": (185, 220), "object": (195, 201)}

    def observe(self, after=None, verified=True):
        sample = {"complete": verified, "slots": [deepcopy(self.slot)]}
        with patch.object(p12, "verify_timings", return_value=sample) as verify:
            result = p12.backend_evidence(self.source, [self.row], ["binding"], ["op"], [self.primary],
                                          "Gen1", self.snap, self.snap if after is None else after)
        verify.assert_called_once_with([], [self.row], ["binding"], ["op"], mode="Gen1",
                                       identity=self.snap[0], clock_verified=self.source.clock_verified)
        return result

    def test_late_ack_with_earlier_visibility_keeps_both_bounds(self):
        proof, [state] = self.observe()
        self.assertTrue(proof["complete"])
        self.assertEqual(proof["slots"][0]["primary_bounds_ns_from_post"], [43, 78])
        self.assertEqual(proof["slots"][0]["commit_bounds_ns_from_post"], [50, 90])
        self.assertEqual(proof["slots"][0]["joined_bounds_ns_from_post"], [50, 78])
        self.assertEqual(state["binding"], state["subject"])
        self.assertEqual(state["binding"], (150, 178))
        self.assertEqual(self.primary["binding"], (143, 178))
        self.assertEqual(state["ledger"], self.primary["ledger"])
        self.slot["commit_bounds_ns_from_post"] = [41, 65]
        self.assertEqual(self.observe()[1][0]["binding"], (143, 165))

    def test_inconsistent_observation_preserves_independent_measurement(self):
        for changes in ({"binding": (192, 200)}, {"subject": (110, 149)}, {"ledger": (110, 149)},
                        {"object": (120, 147)}, {"same_subject": False}):
            with self.subTest(changes=changes), patch.dict(self.primary, changes):
                proof, [raw] = self.observe()
                self.assertFalse(proof["complete"])
                self.assertEqual(raw, self.primary)

    def test_authority_transition_clock_failure_or_missing_trace_never_narrows(self):
        for after in ((self.snap[0], "replacement"), (("new", "catalog", "projector"), self.snap[1])):
            proof, [raw] = self.observe(after)
            self.assertFalse(proof["complete"])
            self.assertFalse(proof["authority_stable"])
            self.assertEqual(raw, self.primary)
        self.assertFalse(self.observe(verified=False)[0]["complete"])
        self.source.complete = self.source.clock_verified = False
        self.source.reason = "clock_unverified"
        proof, [raw] = self.observe()
        self.assertFalse(proof["complete"])
        self.assertEqual(proof["capture_reason"], "clock_unverified")
        self.assertEqual(raw, self.primary)


class ExperimentTests(unittest.TestCase):
    def test_cold_replacement_and_repeat_coverage(self):
        plan = p12.Plan.parse("FULL/ArmAnchor/3/short/4/0")
        topo = SimpleNamespace(probe=runner, site=object(), plan=plan, report={},
                               replace_one=lambda: "new", peers=lambda port, first=None:
                               [SimpleNamespace(front=first or "first")])
        series = p12.Series(topo)
        attached, captures = [], []
        series.front = SimpleNamespace(reconnect=attached.append)

        def capture(phase, peers, size, rate, seconds, repetition=0):
            captures.append((phase, peers[0].front, size, rate, seconds, repetition))
            series.next_index += size

        series.entries = list(range(plan.total))
        with (TemporaryDirectory() as folder, patch.object(series, "capture", side_effect=capture),
              patch.object(p12, "refresh_p12") as renew):
            series.run(None, object(), Path(folder))
            renew.assert_called_once_with(series.front, [1], min_token_seconds=600)
        self.assertEqual(attached, ["new"])
        self.assertEqual(captures, [("first", "first", 1, 1, 1, 0), ("replacement", "new", 1, 1, 1, 0),
                                    ("window", "new", 60, 4, 15, 1), ("window", "new", 60, 4, 15, 2)])
        self.assertEqual(series.next_index, 122)

    def test_expiring_bearer_does_not_warm_the_replacement(self):
        series = p12.Series(SimpleNamespace(probe=runner, plan=None, report={}))
        actor = SimpleNamespace(token="fixture", expires_at=351)
        series.front = SimpleNamespace(_actors={"first": actor, "second": actor})
        entries = [dict(owner_id="first", reader_id="second", owner_token="fixture", reader_token="fixture")]
        with patch.object(p12, "refresh_p12") as renew, patch.object(p12.time, "time", return_value=100):
            series.reserve("replacement", entries, 1)
            actor.expires_at = 341
            with self.assertRaises(p12.InvalidRun):
                series.reserve("replacement", entries, 1)
            renew.assert_not_called()
            actor.expires_at = 655
            with patch.object(p12.time, "monotonic", return_value=7):
                self.assertEqual(series.reserve("window", entries, 15), 307)
            renew.assert_called_once_with(series.front, entries, min_token_seconds=435)
        with patch.object(p12.time, "time", return_value=400):
            with self.assertRaisesRegex(p12.InvalidRun, "window_token"):
                series.warmup_deadline("window", entries, 15)
        with patch.object(p12.time, "time", return_value=101):
            actor.token = "different"
            with self.assertRaisesRegex(p12.InvalidRun, "window_token"):
                series.warmup_deadline("window", entries, 15)

    def test_failed_threshold_counts_only_with_complete_evidence(self):
        plan = p12.Plan.parse("Gen1/ArmAnchor/1/short/0.25/0")
        step = {"status": "failed", "resources": {"status": "observed"}, "monitor_ok": True, "backend": {"complete": True},
                "debt_start": {"complete": True}, "debt_end": {"complete": True},
                "receipt_ids_match": True,
                "p12": {"schedule": {"complete": True}, "criteria": {
                    name: {"status": "failed"} for name in p12.CRITERIA}}}
        series = SimpleNamespace(plan=plan, unsettled=set(), next_index=22, ids=[1] * 22)
        report = {"revoked": 22, "without_grant": 0, "measurements": [deepcopy(step) for _ in range(4)]}
        self.assertTrue(p12.complete(series, report))
        mixed = deepcopy(report)
        for key in ("materialization", "project_get"):
            mixed["measurements"][2]["p12"]["criteria"][key]["status"] = "indeterminate"
        self.assertFalse(p12.complete(series, mixed))
        self.assertTrue(mixed["criterion_coverage"]["joint"]["complete"])
        self.assertTrue(mixed["criterion_coverage"]["commit"]["complete"])
        self.assertFalse(mixed["criterion_coverage"]["materialization"]["complete"])
        self.assertEqual(mixed["criterion_coverage"]["commit"]["outcomes"], ["failed"] * 4)
        for wrong in ({"revoked": 21}, {"without_grant": 1}, {"measurements": report["measurements"][:3]}):
            self.assertFalse(p12.complete(series, {**report, **wrong}))
        for wrong in ({"status": "indeterminate"}, {"resources": {"status": "partial"}},
                      {"debt_start": {"complete": False}}, {"debt_end": {"complete": False}},
                      {"monitor_ok": False}, {"receipt_ids_match": False}, {"backend": {"complete": False}}):
            changed = deepcopy(report)
            changed["measurements"][2].update(wrong)
            self.assertFalse(p12.complete(series, changed))
        series.unsettled.add(21)
        self.assertFalse(p12.complete(series, report))

    def test_refusals_require_the_negative_primary_census_and_verified_neighbours(self):
        step = {"status": "failed", "resources": {"status": "observed"}, "size": 3, "monitor_ok": True,
                "backend": {"complete": False, "authority_stable": True, "clock_verified": True,
                            "capture_reason": "complete", "slots": [
                                {"ordinal": i, "outcome": outcome}
                                for i, outcome in enumerate(("rejected", "unconfirmed", "verified"))]},
                "debt_start": {"complete": True}, "debt_end": {"complete": True, "unaccounted_operations": 0,
                    "rows": [{"ordinal": i, "outcome": name} for i, name in enumerate(
                        ("no_admission", "refused_without_effect", "completed"))]},
                "receipt_ids_match": True,
                "p12": {"schedule": {"complete": True}, "criteria": {
                    name: {"status": "failed"} for name in p12.CRITERIA}, "requests": [
                        dict(start=11, ordinal=0, submission="on_time", rejected=True, errors={"post": "http_client"}),
                        dict(start=22, ordinal=1, submission="on_time", settled=True,
                             errors={"receipt": "operation_conflict"}),
                        dict(start=33, ordinal=2, submission="on_time", settled=True, receipt=50, errors={})]}}
        self.assertTrue(p12.confirmed_refusals(step))
        for target, change in ((step["backend"], {"clock_verified": False}),
                               (step["backend"], {"capture_reason": "log_coverage"}),
                               (step["backend"]["slots"][2], {"outcome": "missing_record"}),
                               (step["p12"]["requests"][0], {"submission": "late"}),
                               (step["p12"]["requests"][1], {"errors": {"receipt": "timeout"}}),
                               (step["debt_end"], {"unaccounted_operations": 1}),
                               (step["debt_end"]["rows"][1], {"ordinal": 2}),
                               (step["debt_end"]["rows"][0], {"outcome": "unexpected_effect"}),
                               (step["p12"]["criteria"]["commit"], {"status": "passed"})):
            with patch.dict(target, change):
                self.assertFalse(p12.confirmed_refusals(step))

    def test_spurious_scale_or_changed_identity_cannot_qualify(self):
        for sizes, expected in (((1, 3, 5, 1), True), ((1, 5, 1), False), ((1, 3, 5), False)):
            self.assertEqual(p12.complete(None, {"topology": [{"replicas": n} for n in sizes]}), expected)
        with self.assertRaises(runner.active.Failed):
            runner.active.verify_scale(1, 3, (("d", "r", "rs"), {"p": "one"}),
                                       (("d", "r", "rs"), {"p": "two", "q": "q", "r": "r"}))

    def test_worker_exit_does_not_masquerade_as_a_deadline(self):
        with TemporaryDirectory() as folder:
            directory = Path(folder)
            with self.assertRaisesRegex(p12.InvalidRun, "^deadline_ready$"):
                p12.wait_for(directory, "ready", 0)
            p12.boundary(directory, "done")
            for phase in ("ready", "measured"):
                with self.assertRaisesRegex(p12.InvalidRun, "^worker_stopped_before_" + phase + "$"):
                    p12.wait_for(directory, phase, float("inf"))
            p12.boundary(directory, "measured")
            p12.wait_for(directory, "measured", float("inf"))
            p12.wait_for(directory, "done", float("inf"))

    def test_membership_failure_counts_only_complete_bounded_retry_sequences(self):
        row = {"stage": "hold-policy", "source": "policy-footprint-changed", "detail": "private"}
        event = {"msg": "invite serialization retry budget exhausted", "detail": "private",
                 "serialization_conflicts": [row, {"stage": "apply-invite"}, row]}
        invalid = [
            None, [], [row], [row] * 4, [row, row, None],
            [row, row, {"stage": {"private": 1}}],
            [row, row, {"stage": "private"}],
            [row, row, {"stage": "hold-policy", "source": ["private"]}],
            [row, row, {"stage": "hold-policy", "source": "private"}],
            [row, row, {"stage": "apply-invite", "source": "policy-guard-missing"}],
        ]
        lines = ["unparsed private", "[]", "null", json.dumps({"msg": "something else"})]
        lines += [json.dumps(event)] * 2
        lines += [json.dumps(dict(event, serialization_conflicts=sample)) for sample in invalid]
        result = p12.membership_conflict_summary(lines)
        self.assertEqual(result, {
            "records": 2, "invalid": len(invalid),
            "attempts": [{"attempt": n, "stage": stage, "source": source, "count": 2}
                         for n, stage, source in ((1, "hold-policy", "policy-footprint-changed"),
                                                  (2, "apply-invite", "unclassified"),
                                                  (3, "hold-policy", "policy-footprint-changed"))],
        })

    def test_membership_setup_window_does_not_hide_the_first_error(self):
        plan = p12.Plan.parse("Gen1/ArmNames/1/short/0.25/0")
        original = pilot_fixture.FixtureError("private")
        for started, read, completed in ((False, False, False), (True, False, False),
                                         (True, True, False), (True, True, True)):
            with self.subTest(started=started, read=read, completed=completed):
                topo = SimpleNamespace(plan=plan, probe=runner, report={}, pods={"pod-a": "private"},
                                       site=SimpleNamespace(kubectl=["kubectl", "-n", "isolated"]))
                series = p12.Series(topo)

                def prepare(*args, membership_counts, timings, **kwargs):
                    if started:
                        membership_counts.update(planned=48, started=2, verified=1)
                    if completed:
                        timings["memberships_ns"] = 10
                    raise original

                def logs(*args, **kwargs):
                    if not read:
                        raise p12.subprocess.TimeoutExpired("private", 2)
                    return SimpleNamespace(stdout='{"msg":"private"}', returncode=0)

                with patch.object(p12, "public_seed", return_value=None), patch.object(
                        p12, "prepare_p12", side_effect=prepare), patch.object(
                        p12.subprocess, "run", side_effect=logs) as run:
                    with self.assertRaises(pilot_fixture.FixtureError) as failed:
                        series.prepare(None, p12.time.monotonic() + 120)
                self.assertIs(failed.exception, original)
                self.assertNotIn("private", json.dumps(topo.report))
                if not started or completed:
                    run.assert_not_called()
                    self.assertNotIn("membership_conflicts", topo.report)
                    continue
                run.assert_called_once()
                self.assertIn("--limit-bytes=1048576", run.call_args.args[0])
                self.assertEqual(run.call_args.kwargs["timeout"], 2)
                self.assertEqual(topo.report["membership_counts"], {"planned": 48, "started": 2, "verified": 1})
                window = topo.report["membership_conflicts"]
                self.assertFalse(window["operation_correlated"])
                self.assertIs(window["read"], read)
                if read:
                    self.assertEqual(window["records"], 0)
                else:
                    self.assertNotIn("records", window)

    def test_nested_setup_failure_keeps_only_static_locations(self):
        def fail(*_):
            try:
                # Exercise the real error wrapper without starting a service.
                p12.prepare_p12(Path("private-unavailable-data"), 1, "ArmNames")
            except Exception:
                raise RuntimeError("private text") from None

        with TemporaryDirectory() as folder, patch.dict(os.environ, GITHUB_SHA="a" * 40):
            directory = Path(folder)
            with patch.object(p12, "experiment", side_effect=fail):
                p12.serve(directory, p12.Plan.parse("FULL/ArmNames/1/short/0.25/0"), 7, 1)
            raw = (directory / "report.json").read_text()
            self.assertNotIn("private", raw)
            self.assertNotIn(str(ROOT), raw)
            report = json.loads(raw)
            self.assertEqual(report["failure"], "experiment_failed")
            self.assertEqual(report["status"], "incomplete")
            files = [name for name, line in report["locations"] if type(line) is int and line > 0]
            self.assertIn("binding_probe_fixture.py", files)
            self.assertIn("binding-rights.py", files)

    def test_cleanup_failure_is_incomplete_and_keeps_only_named_counts(self):
        failure = pilot_fixture.P12CleanupError(12, 14, 1, 2, 3, {"revoke_operation": 1})
        failure.cleanup.update({"unexpected": "private", "unverified_roles": False})
        failure.cleanup["failures"].update({"private": 11, "owner_project": "private", "role_list": -1})
        with TemporaryDirectory() as folder, patch.dict(os.environ, GITHUB_SHA="b" * 40):
            directory = Path(folder)
            with patch.object(p12, "experiment", side_effect=failure):
                p12.serve(directory, p12.Plan.parse("Gen1/ArmNames/1/short/0.25/0"), 8, 1)
            raw = (directory / "report.json").read_text()
            self.assertNotIn("private", raw)
            report = json.loads(raw)
            self.assertEqual(report["status"], "incomplete")
            self.assertEqual(report["cleanup_failure"], {
                "confirmed_revocations": 12, "expected_revocations": 14, "unresolved_slots": 1,
                "unverified_pairs": 3, "failures": {"revoke_operation": 1},
            })

    def test_topology_restore_failure_preserves_sanitized_revocation_counts(self):
        def fail(*_):
            try:
                raise pilot_fixture.P12CleanupError(1, 2, 0, 2, 2, {"authorization": 1})
            finally:
                raise p12.InvalidRun("restore") from None

        with TemporaryDirectory() as folder, patch.dict(os.environ, GITHUB_SHA="b" * 40):
            directory = Path(folder)
            with patch.object(p12, "experiment", side_effect=fail):
                p12.serve(directory, p12.Plan.parse("Gen1/ArmNames/1/short/0.25/0"), 8, 1)
            report = json.loads((directory / "report.json").read_text())
            self.assertEqual(report["failure"], "restore")
            self.assertEqual(report["status"], "incomplete")
            self.assertFalse(report["restored"])
            self.assertEqual(report["cleanup_failure"]["failures"], {"authorization": 1})

    def test_failure_collects_only_valid_numeric_operation_codes(self):
        from_fixture = pilot_fixture.rights
        failure = from_fixture.OperationFailed("private", 200, 200, 10, True)

        def fail(*_):
            try:
                raise failure
            except Exception:
                raise RuntimeError("payload") from None

        with TemporaryDirectory() as folder, patch.dict(os.environ, GITHUB_SHA="a" * 40):
            directory = Path(folder)
            with patch.object(p12, "experiment", side_effect=fail):
                p12.serve(directory, p12.Plan.parse("Gen1/ArmAnchor/1/short/0.25/0"), 7, 1)
            raw = (directory / "report.json").read_text()
            self.assertNotIn("private", raw)
            self.assertNotIn("payload", raw)
            report = json.loads(raw)
            self.assertEqual(report["status"], "incomplete")
            self.assertEqual(report["operation_failure"], {
                "admission_http": 200, "poll_http": 200, "rpc_code": 10, "serialization_conflict": True,
            })

    def test_collapsed_error_does_not_copy_headers_or_bodies_to_the_report(self):
        with TemporaryDirectory() as folder, patch.dict(os.environ, GITHUB_SHA="a" * 40):
            directory = Path(folder)
            with patch.object(p12, "experiment", side_effect=RuntimeError("private data")):
                p12.serve(directory, p12.Plan.parse("Gen1/scale"), 7, 1)
            raw = (directory / "report.json").read_text()
            self.assertNotIn("private data", raw)
            self.assertEqual(json.loads(raw)["status"], "incomplete")
            self.assertTrue((directory / "done").is_file())
            self.assertFalse((directory / "measured").exists())


if __name__ == "__main__":
    unittest.main()
