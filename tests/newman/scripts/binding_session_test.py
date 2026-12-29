#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Check AA-07 and AA-08 topology, API outcomes and evidence."""

from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from importlib.util import module_from_spec, spec_from_file_location
from io import StringIO
import json
from itertools import cycle
from pathlib import Path
import re
import sys
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlencode, urlsplit

sys.dont_write_bytecode = True
entry = Path(__file__).resolve().parents[3] / "operator" / "test" / "kind" / "session-active.py"
spec = spec_from_file_location("session_active", entry)
active = module_from_spec(spec)
spec.loader.exec_module(active)
journey = active.journey
access = active.access
force_logout = active.force_logout
FORCE_LOGOUT_EVIDENCE = {
    "step_up_denials": 2,
    "writer": "C", "operation_reader": "A2", "audit_events": 1, "ended_sessions": 2, "later_sessions": 2,
    "overlap_reads_before": 3, "overlap_reads_after": 3, "overlap_live": 1,
    "overlap_before": ["A2", "B2", "C"], "overlap_after": ["A2", "B2", "C"],
    "same_waiter": True, "holder_released": True, "fixture_removed": True,
    "family_ends": 2, "family_live": 3,
}


def reply(step, status, body=None, cookies=()):
    return journey.Reply(step, status, json.dumps(body or {}), list(cookies))


class ReplacementTest(unittest.TestCase):
    def test_replaces_only_the_named_source(self):
        initial = {"a": "source", "b": "peer1", "c": "peer2"}
        original = SimpleNamespace(name="a", uid="source")
        self.assertEqual(active.select_replacement(initial, {"b": "peer1", "c": "peer2", "d": "new"}, original),
                         ("d", "new"))
        self.assertEqual(active.select_replacement(initial, {"a": "new", "b": "peer1", "c": "peer2"}, original),
                         ("a", "new"))

    def test_refuses_a_kept_source_or_changed_peers(self):
        initial = {"a": "source", "b": "peer1", "c": "peer2"}
        original = SimpleNamespace(name="a", uid="source")
        for after in ({"d": "source", "b": "peer1", "c": "peer2"},
                      {"d": "new", "b": "other", "c": "peer2"},
                      {"d": "new", "b": "peer1"},
                      {"a": "source", "b": "peer1", "c": "peer2"}):
            with self.subTest(after=after), self.assertRaises(journey.Failed):
                active.select_replacement(initial, after, original)


class RoleCreateDiagnosticTest(unittest.TestCase):
    def test_separate_discovery_from_reservation(self):
        for source in ("definition-scope-changed-since-discovery", "binding-population-changed-since-discovery",
                       "policy-or-clock-changed", "binding-root-not-refreshed", "projection-busy"):
            attempt = {"phase": "reserve-role", "sqlstate": "40001", "source": source, "elapsed_ns": 11}
            with self.subTest(source=source):
                records = access.role_create_attempts({"attempts": [attempt] * 3})
                self.assertEqual(records, [((i, "reserve-role", "40001", source), 11) for i in (1, 2, 3)])
                self.assertIsNone(access.role_create_attempts({"attempts": [dict(attempt, sqlstate="40P01")] * 3}))

    def test_snapshot_wait_has_its_own_closed_phase(self):
        stale = {"phase": "reserve-role", "sqlstate": "40001",
                 "source": "binding-population-changed-since-discovery", "elapsed_ns": 9}
        wait = {"phase": "wait-snapshot-writers", "sqlstate": "40P01", "source": "deadlock", "elapsed_ns": 12}
        records = access.role_create_attempts({"attempts": [stale, wait, stale]})
        self.assertEqual(records[1], ((2, "wait-snapshot-writers", "40P01", "deadlock"), 12))
        self.assertIsNone(access.role_create_attempts({"attempts": [stale, dict(wait, phase="unknown"), stale]}))

    def test_collects_only_closed_attempts_from_current_pods(self):
        since = datetime(2026, 12, 27, 1, 2, 3, tzinfo=timezone.utc)
        installation = SimpleNamespace(kubectl=["kubectl", "--context", "kind-synthetic"])
        pods = [SimpleNamespace(name=f"private-pod-{index}") for index in range(3)]
        attempt = {"phase": "reserve-role", "sqlstate": "40001", "source": "definition-scope-busy", "elapsed_ns": 12}
        message = {"msg": "role create exhausted transaction attempts", "operation": "private-id",
                   "attempts": [attempt, attempt, attempt]}
        invalid = {**message, "attempts": [attempt, {**attempt, "source": "private-text"}, attempt]}
        log = "\n".join(json.dumps(doc) for doc in (message, invalid, {"msg": "private unrelated"}))
        failure = access.subprocess.TimeoutExpired(cmd="private-command", timeout=1)
        stderr = StringIO()
        with (patch.object(access.subprocess, "run", side_effect=[
                SimpleNamespace(returncode=0, stdout=log), failure, SimpleNamespace(returncode=0, stdout=""),
        ]) as run, redirect_stderr(stderr)):
            access.report_role_create_attempts(installation, pods, since, pods[0])
        commands = [call.args[0] for call in run.call_args_list]
        self.assertEqual(len(commands), 3)
        for command, pod in zip(commands, pods, strict=True):
            self.assertIn("pod/" + pod.name, command)
            self.assertIn("--since-time=2026-12-27T01:02:03+00:00", command)
        self.assertNotIn("private", stderr.getvalue())
        prefix = "AA-07 role create transaction diagnostics "
        self.assertTrue(stderr.getvalue().startswith(prefix))
        self.assertEqual(json.loads(stderr.getvalue().removeprefix(prefix)),
                         {"scope": "pod-window", "operation_correlated": False, "tail_limit": 1000,
                          "pods_read": 2, "pods_expected": 3,
                          "records": 1, "invalid_records": 1, "attempts": [
                              {**attempt, "attempt": number, "count": 1, "writer_pod": True} for number in (1, 2, 3)
                          ]})


class ServiceAccountCreateDiagnosticTest(unittest.TestCase):
    attempt = {"phase": "prewait", "sqlstate": "40001", "source": "prewait-changed", "elapsed_ns": 15}

    def test_rejects_incomplete_and_unknown_attempts(self):
        attempt = self.attempt
        for attempts in ({}, [attempt] * 2, [attempt] * 4, [attempt, None, attempt]):
            with self.subTest(attempts=attempts):
                self.assertIsNone(access.service_account_create_attempts({"attempts": attempts}))
        for changes in (
            {"private": "private-value"}, {"phase": "reserve-role"}, {"phase": ["prewait"]},
            {"sqlstate": "", "source": "committed"},
            {"source": "private-source"}, {"sqlstate": "40P01"}, {"sqlstate": "private-state"},
            {"elapsed_ns": -1}, {"elapsed_ns": 2**63}, {"elapsed_ns": True}, {"elapsed_ns": 15.0},
        ):
            with self.subTest(changes=changes):
                invalid = {**attempt, **changes}
                self.assertIsNone(access.service_account_create_attempts({"attempts": [attempt, invalid, attempt]}))

    def test_aggregates_only_service_account_create_records_by_pod_function(self):
        attempt = self.attempt
        failed_commit = {"phase": "commit", "sqlstate": "", "source": "commit-rolled-back", "elapsed_ns": 0}
        deadlock = {"phase": "apply", "sqlstate": "40P01", "source": "deadlock", "elapsed_ns": 21}
        message = {"msg": "service account create exhausted transaction attempts", "operation": "private-operation",
                   "attempts": [attempt, failed_commit, deadlock]}
        invalid = {**message, "attempts": [attempt, dict(failed_commit, source="private-source"), deadlock]}
        unrelated = {**message, "msg": "role create exhausted transaction attempts"}
        installation = SimpleNamespace(kubectl=["kubectl", "--context", "kind-synthetic"])
        pods = [SimpleNamespace(name=f"private-pod-{index}") for index in range(3)]
        since = datetime(2026, 12, 27, 1, 2, 3, 456, tzinfo=timezone.utc)
        stderr = StringIO()
        with (patch.object(access.subprocess, "run", side_effect=[
                SimpleNamespace(returncode=0, stdout="not-json\n" + "\n".join(
                    json.dumps(doc) for doc in (message, message, invalid, unrelated))),
                SimpleNamespace(returncode=1, stdout="private-unavailable"),
                SimpleNamespace(returncode=0, stdout=json.dumps(message)),
        ]) as run, redirect_stderr(stderr)):
            access.report_service_account_create_attempts(installation, pods, since, pods[0])
        self.assertEqual(run.call_count, 3)
        for call, pod in zip(run.call_args_list, pods, strict=True):
            self.assertEqual(call.args[0], [*installation.kubectl, "logs", "pod/" + pod.name, "-c", "kaname",
                                            "--tail=1000", "--since-time=2026-12-27T01:02:03+00:00"])
            self.assertGreater(call.kwargs["timeout"], 0)
            self.assertLessEqual(call.kwargs["timeout"], 2)
        prefix = "AA-08 service account create transaction diagnostics "
        self.assertTrue(stderr.getvalue().startswith(prefix))
        self.assertNotIn("private", stderr.getvalue())
        self.assertEqual(json.loads(stderr.getvalue().removeprefix(prefix)), {
            "scope": "pod-window", "operation_correlated": False, "tail_limit": 1000,
            "pods_read": 2, "pods_expected": 3, "records": 3, "invalid_records": 1,
            "attempts": [
                {**row, "attempt": number, "count": count, "writer_pod": writer,
                 "elapsed_ns": row["elapsed_ns"] * count}
                for writer, count in ((False, 1), (True, 2))
                for number, row in enumerate((attempt, failed_commit, deadlock), 1)
            ],
        })


class OperationDiagnosticTest(unittest.TestCase):
    operation_id = "iopfixtureonly"
    account_id = "acc" + "a" * 17
    bearer = "synthetic-private-bearer"
    phase = "client_assertion"
    replica = "B2"
    terminal_text = "conflicting concurrent change, the operation was not applied; submit a new request"
    accepted = (200, {"id": operation_id, "done": False})

    def pod(self, *replies):
        receipt = active.Receipt("a" * 40)
        receipt.begin(self.phase)
        pod = active.Pod("kaname-api-fixture-only", "00000000-0000-0000-0000-000000000000",
                         self.replica, None, None, receipt)
        pod.front = Mock(spec=active.rights.PublicFront)
        pod.front.json.side_effect = replies
        return pod

    def test_classification_uses_the_same_terminal_text_as_go(self):
        source = (entry.parents[3] / "internal/errors/errors.go").read_text()
        match = re.search(r'SerializationConflictTerminalText\s*=\s*("[^"]*"(?:\s*\+\s*"[^"]*")*)', source)
        self.assertIsNotNone(match)
        self.assertEqual("".join(re.findall(r'"([^"]*)"', match.group(1))),
                         active.rights.SERIALIZATION_CONFLICT_TERMINAL_TEXT)

    def failed_journey(self, pod, report_create_attempts=None, diagnostic_output=None):
        stderr = StringIO() if diagnostic_output is None else diagnostic_output
        stdout = StringIO()
        with (patch.object(sys, "argv", ["session-active.py", "--environment", "synthetic"]),
              patch.object(active.signal, "signal"), patch.object(active.os, "umask"),
              patch.object(active.active, "Installation"),
              patch.object(active, "run", lambda *_: journey.check_client_assertion(
                  pod, None, None, self.bearer, self.account_id, report_create_attempts)),
              redirect_stderr(stderr), redirect_stdout(stdout)):
            self.assertEqual(active.main(), 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(pod.receipt.observations[self.phase], {})
        prefix = "AA-03/AA-07/AA-08 failed: operation failed "
        failure = stderr.getvalue()
        if diagnostic_output is not None:
            failure = failure.splitlines()[-1]
        self.assertTrue(failure.startswith(prefix))
        return json.loads(failure.removeprefix(prefix))

    def test_create_failure_distinguishes_exact_terminal_conflict_without_retry_or_private_output(self):
        for error, extra, rpc_status, match in (
            ({"code": 10, "message": self.terminal_text, "details": []}, {}, 10, True),
            ({"code": 10, "message": "synthetic@example.test"}, {}, 10, False),
            ({"code": 10, "message": self.terminal_text + " private"}, {}, 10, False),
            ({"code": 10, "message": "conflicting concurrent change, retry the request"}, {}, 10, False),
            ("synthetic-private-error", {}, None, False),
            ({"code": 10, "message": self.terminal_text, "details": ["private"]}, {}, 10, False),
            ({"code": 10, "message": self.terminal_text}, {"response": {"id": self.account_id}}, 10, False),
            ({"code": 9, "message": self.terminal_text}, {}, 9, False),
            ({"code": "10", "message": self.terminal_text}, {}, None, False),
            ({"code": True, "message": self.terminal_text}, {}, None, False),
            ({"code": 987654321, "message": self.terminal_text}, {}, None, False),
        ):
            with self.subTest(error=error, extra=extra):
                terminal = {"id": self.operation_id, "done": True, "error": error, **extra}
                pod = self.pod(self.accepted, (200, terminal))
                start = datetime(2026, 12, 27, 1, 2, 3, tzinfo=timezone.utc)
                report = Mock()
                with patch.object(journey, "datetime") as clock:
                    clock.now.return_value = start
                    self.assertEqual(self.failed_journey(pod, report), {
                        "phase": self.phase, "replica": self.replica, "operation": "service_account_create",
                        "accept_http": 200, "poll_http": 200, "rpc_status": rpc_status, "serialization_conflict": match,
                    })
                if match:
                    report.assert_called_once_with((pod, None, None), start)
                else:
                    report.assert_not_called()
                post, poll = pod.front.json.call_args_list
                self.assertEqual(post.args, ("POST", "/iam/v1/serviceAccounts", self.bearer))
                self.assertEqual(post.kwargs["body"]["accountId"], self.account_id)
                self.assertEqual(poll.args, ("GET", "/operations/" + self.operation_id, self.bearer))
                self.assertTrue(all(0 < request.kwargs["timeout"] <= 10 for request in (post, poll)))

    def test_uses_only_allowlisted_labels_and_statuses_on_acceptance_or_poll_failure(self):
        private = {"id": self.operation_id, "message": "https://fixture.invalid/private", "code": 14}
        for replies, expected in (
            (((503, private),), (503, None, 14)),
            ((self.accepted, (404, {**private, "code": 5})), (200, 404, 5)),
            ((("private-HTTP", {**private, "code": "private-RPC"}),), (None, None, None)),
        ):
            with self.subTest(expected=expected):
                pod = self.pod(*replies)
                pod.receipt.phase = "synthetic-private-phase"
                pod.alias = "synthetic-private-replica"
                with self.assertRaises(active.rights.CheckFailed) as failure:
                    pod.operation("private-step", "POST", "/private-route", self.bearer, {})
                prefix = "operation failed "
                self.assertTrue(str(failure.exception).startswith(prefix))
                self.assertEqual(json.loads(str(failure.exception).removeprefix(prefix)), {
                    "phase": None, "replica": None, "operation": None,
                    "accept_http": expected[0], "poll_http": expected[1],
                    "rpc_status": expected[2], "serialization_conflict": False,
                })
                self.assertEqual(pod.front.json.call_count, len(replies))

    def test_post_refusal_does_not_trigger_poll_failure_diagnostics(self):
        pod = self.pod((409, {"code": 10, "message": self.terminal_text, "details": []}))
        report = Mock()
        self.assertEqual(self.failed_journey(pod, report), {
            "phase": self.phase, "replica": self.replica, "operation": "service_account_create",
            "accept_http": 409, "poll_http": None, "rpc_status": 10, "serialization_conflict": False,
        })
        report.assert_not_called()
        self.assertEqual([call.args[0] for call in pod.front.json.call_args_list], ["POST"])

    def test_canonical_poll_failure_for_revoke_reports_its_step_without_create_diagnostics(self):
        error = {"code": 10, "message": self.terminal_text}
        key_route = "/iam/v1/serviceAccounts/sva-private/keys/soc-private"
        pod = self.pod(self.accepted, (200, {"id": self.operation_id, "done": True, "error": error}))
        report = Mock()
        with self.assertRaises(active.rights.CheckFailed) as failure:
            pod.operation(journey.REVOKE_MACHINE_KEY, "DELETE", key_route, self.bearer, None, on_conflict=report)
        self.assertNotIn("private", str(failure.exception))
        diagnostic = json.loads(str(failure.exception).removeprefix("operation failed "))
        self.assertEqual(diagnostic, {
            "phase": self.phase, "replica": self.replica, "operation": "machine_key_revoke",
            "accept_http": 200, "poll_http": 200, "rpc_status": 10, "serialization_conflict": True,
        })
        report.assert_not_called()
        self.assertEqual([call.args[0] for call in pod.front.json.call_args_list], ["DELETE", "GET"])

    def test_unavailable_logs_preserve_the_create_failure(self):
        error = {"code": 10, "message": self.terminal_text}
        pod = self.pod(self.accepted, (200, {"id": self.operation_id, "done": True, "error": error}))
        peers = [pod, SimpleNamespace(name="private-first-peer"), SimpleNamespace(name="private-second-peer")]
        installation = SimpleNamespace(kubectl=["kubectl"])
        stderr = StringIO()

        def report(_, since):
            access.report_service_account_create_attempts(installation, peers, since, pod)

        unavailable = access.subprocess.TimeoutExpired(cmd="private-command", timeout=2)
        with patch.object(access.subprocess, "run", side_effect=unavailable) as run:
            self.assertEqual(self.failed_journey(pod, report, stderr), {
                "phase": self.phase, "replica": self.replica, "operation": "service_account_create",
                "accept_http": 200, "poll_http": 200, "rpc_status": 10, "serialization_conflict": True,
            })
        self.assertEqual(run.call_count, 3)
        self.assertEqual([call.args[0] for call in pod.front.json.call_args_list], ["POST", "GET"])
        self.assertNotIn("private", stderr.getvalue())
        prefix = "AA-08 service account create transaction diagnostics "
        line = stderr.getvalue().splitlines()[0]
        self.assertTrue(line.startswith(prefix))
        self.assertEqual(json.loads(line.removeprefix(prefix))["pods_read"], 0)

    def test_operation_preserves_the_total_deadline_and_poll_interval(self):
        pod = self.pod(self.accepted, self.accepted)
        with (patch.object(active.time, "monotonic", side_effect=[0, 0, 29.5, 30]),
              patch.object(active.time, "sleep") as sleep):
            self.assertEqual(self.failed_journey(pod), {
                "phase": self.phase, "replica": self.replica, "operation": "service_account_create",
                "accept_http": 200, "poll_http": 200, "rpc_status": None, "serialization_conflict": False,
            })
        self.assertEqual([(request.args[0], request.kwargs["timeout"])
                          for request in pod.front.json.call_args_list], [("POST", 10), ("GET", 0.5)])
        sleep.assert_called_once_with(0.2)

    def test_operation_success_keeps_the_record_and_response(self):
        response = {"id": "sva" + "s" * 17}
        pod = self.pod(self.accepted, (200, {"id": self.operation_id, "done": True, "response": response}))
        stderr = StringIO()
        report = Mock()
        with redirect_stderr(stderr):
            result = pod.operation(journey.CREATE_SERVICE_ACCOUNT, "POST", journey.SERVICE_ACCOUNTS,
                                   self.bearer, {}, on_conflict=report)
        report.assert_not_called()
        self.assertEqual(pod.front.json.call_count, 2)
        self.assertIs(result, response)
        self.assertEqual(pod.receipt.observations[self.phase], {("B2", 200): 1})
        self.assertEqual(stderr.getvalue(), "AA-08 create service account on B2 returned HTTP 200\n")


class ReceiptTest(unittest.TestCase):
    def complete(self):
        receipt = active.Receipt("a" * 40)
        for phase, (count, pods) in active.PHASES.items():
            receipt.begin(phase)
            aliases = cycle(sorted(pods))
            for status, occurrences in active.PHASE_OUTCOMES.get(phase, {200: count}).items():
                for _ in range(occurrences):
                    receipt.record(next(aliases), status)
        receipt.replaced("A", "A2")
        receipt.replaced("B", "B2")
        evidence = access.Evidence()
        for name, (allowed, sources) in access.CHECKPOINTS.items():
            for alias in access.PODS:
                evidence.record(name, alias, 200 if allowed else 403, 404, sources)
        evidence.ttl_cleanup_pending = True
        receipt.access_evidence = evidence
        receipt.recovery_evidence = active.recovery.expected_evidence()
        receipt.force_logout_evidence = FORCE_LOGOUT_EVIDENCE.copy()
        receipt.registration_evidence = {
            "schema": 1, "pods": ["A", "B"], "registered_http": [200, 200],
            "simultaneous_commit_waiters": 2, "visible_before_release": 0, "queued_writer": True,
            "duplicate": {"pod": "B", "address_wait": True, "http": 400},
            "effects_per_address": sorted(active.registration.EFFECTS),
            "unverified_peer_http": [403, 403], "duplicate_password_http": 401,
            "winner_password_http": 200, "fixture_removed": True,
        }
        return receipt

    def test_public_report_contains_only_approved_fields(self):
        report = self.complete().finish()
        self.assertEqual(set(report), {"schema", "revision", "replicas", "restored_replicas", "phases",
                                       "replacements", "access", "registration", "recovery", "force_logout"})
        self.assertEqual(report["force_logout"], FORCE_LOGOUT_EVIDENCE)
        self.assertEqual(len(report["phases"]), 14)
        phase = report["phases"][-1]
        self.assertEqual(phase["phase"], "force_logout")
        self.assertEqual({status: sum(row["count"] for row in phase["requests"] if row["http"] == status)
                          for status in (200, 302, 400, 401, 403)}, {200: 64, 302: 6, 400: 4, 401: 16, 403: 2})
        active.registration.validate_evidence(report["registration"])
        active.recovery.validate_evidence(report["recovery"])
        self.assertEqual(report["replacements"], [{"removed": "A", "replacement": "A2"},
                                                   {"removed": "B", "replacement": "B2"}])
        evidence = report["access"]
        self.assertEqual(set(evidence), {"ttl_cleanup_pending", "checkpoints"})
        self.assertTrue(evidence["ttl_cleanup_pending"])
        self.assertEqual([row["checkpoint"] for row in evidence["checkpoints"]], list(access.CHECKPOINTS))
        for check in evidence["checkpoints"]:
            self.assertEqual(set(check), {"checkpoint", "replicas"})
            self.assertEqual({row["pod"] for row in check["replicas"]}, access.PODS)
            for row in check["replicas"]:
                self.assertEqual(set(row), {"pod", "project_http", "neighbor_http", "direct_sources", "group_sources"})
        for phase in report["phases"]:
            self.assertEqual(set(phase), {"phase", "status", "requests"})
            count, pods = active.PHASES[phase["phase"]]
            self.assertEqual(phase["status"], "passed")
            self.assertEqual(sum(request["count"] for request in phase["requests"]), count)
            self.assertEqual({request["pod"] for request in phase["requests"]}, pods)
            self.assertTrue(all(set(request) == {"pod", "http", "count"} for request in phase["requests"]))

    def test_missing_phase_missing_observation_and_one_replacement_are_rejected(self):
        receipt = self.complete()
        receipt.recovery_evidence = None
        with self.assertRaises(active.recovery.Failed):
            receipt.finish()
        receipt = self.complete()
        receipt.observations.pop("mfa")
        with self.assertRaises(journey.Failed):
            receipt.finish()
        receipt = self.complete()
        receipt.replacements.pop()
        with self.assertRaises(journey.Failed):
            receipt.finish()
        receipt = self.complete()
        receipt.observations["mfa"]["A2", 200] -= 1
        with self.assertRaises(journey.Failed):
            receipt.finish()

    def test_rejects_unapproved_string_even_if_injected_into_artifact_counts(self):
        private = "kaname-api-private-pod-identity"
        receipt = self.complete()
        with self.assertRaises(journey.Failed):
            receipt.record(private, 200)
        with self.assertRaises(journey.Failed):
            receipt.record("A2", private)
        receipt.observations["mfa"]["A2", 200] -= 1
        receipt.observations["mfa"][private, 200] += 1
        with self.assertRaises(journey.Failed) as failure:
            receipt.finish()
        self.assertNotIn(private, str(failure.exception))

    def test_rejects_missing_expected_status_even_with_the_same_pods_and_request_count(self):
        for phase in active.PHASE_OUTCOMES:
            receipt = self.complete()
            observed = receipt.observations[phase]
            pod, non_success = next((alias, status) for alias, status in observed if status != 200)
            observed[pod, non_success] -= 1
            if observed[pod, non_success] == 0:
                del observed[pod, non_success]
            observed[pod, 200] += 1
            with self.subTest(phase=phase), self.assertRaises(journey.Failed):
                receipt.finish()

    def test_force_logout_requires_complete_phase_and_evidence(self):
        for evidence in (None, {}, {**FORCE_LOGOUT_EVIDENCE, "ended_sessions": 0},
                         {**FORCE_LOGOUT_EVIDENCE, "step_up_denials": 1},
                         {**FORCE_LOGOUT_EVIDENCE, "audit_events": True},
                         {**FORCE_LOGOUT_EVIDENCE, "overlap_reads_before": 2},
                         {**FORCE_LOGOUT_EVIDENCE, "overlap_reads_after": 2},
                         {**FORCE_LOGOUT_EVIDENCE, "overlap_live": True},
                         {**FORCE_LOGOUT_EVIDENCE, "same_waiter": 1},
                         {**FORCE_LOGOUT_EVIDENCE, "holder_released": False},
                         {**FORCE_LOGOUT_EVIDENCE, "fixture_removed": False},
                         {**FORCE_LOGOUT_EVIDENCE, "overlap_before": ["B2", "B2", "C"]},
                         {**FORCE_LOGOUT_EVIDENCE, "overlap_after": ["B2", "C"]},
                         {**FORCE_LOGOUT_EVIDENCE, "unexpected_id": "private"}):
            receipt = self.complete()
            receipt.force_logout_evidence = evidence
            with self.subTest(evidence=evidence), self.assertRaisesRegex(journey.Failed, "Incomplete ForceLogout"):
                receipt.finish()
        for skip in (True, False):
            receipt = self.complete()
            if skip:
                receipt.observations.pop("force_logout")
            else:
                receipt.observations["force_logout"].clear()
            with self.subTest(skipped_phase=skip), self.assertRaises(journey.Failed):
                receipt.finish()


    def test_requires_concurrent_commits_and_cleanup(self):
        for field, value in (("simultaneous_commit_waiters", 1), ("fixture_removed", False)):
            receipt = self.complete()
            receipt.registration_evidence[field] = value
            with self.assertRaises(active.registration.RegistrationBarrierFailed):
                receipt.finish()
        receipt = self.complete()
        receipt.registration_evidence = None
        with self.assertRaises(active.registration.RegistrationBarrierFailed):
            receipt.finish()

    def test_rejects_missing_access_evidence_even_when_the_ceremonies_are_complete(self):
        receipt = self.complete()
        receipt.access_evidence = None
        with self.assertRaises(journey.Failed):
            receipt.finish()
        receipt = self.complete()
        receipt.access_evidence.ttl_cleanup_pending = False
        with self.assertRaises(journey.Failed):
            receipt.finish()
        receipt = self.complete()
        receipt.access_evidence.checkpoints["two_sources"].pop("B2")
        with self.assertRaises(journey.Failed):
            receipt.finish()


class SessionOverlapTest(unittest.TestCase):
    originals = ("hss-" + "1" * 17, "hss-" + "2" * 17)

    def barrier(self):
        fixture = active.overlap.OperationBarrier(Mock(), "usr" + "1" * 17, "usr" + "2" * 17, self.originals)
        fixture.holder_pid = 55
        fixture.holder = Mock()
        fixture.holder.poll.return_value = None
        fixture.deadline = active.overlap.time.monotonic() + 1
        return fixture

    def test_barrier_requires_two_distinct_original_session_keys(self):
        fixture = self.barrier()
        for keys in ((), self.originals[:1], self.originals + self.originals[:1],
                     self.originals[:1] * 2, (None, self.originals[0]), ("invalid", self.originals[1])):
            with self.subTest(size=len(keys)), self.assertRaises(active.overlap.OverlapFailed):
                active.overlap.OperationBarrier(fixture.installation, fixture.target, fixture.actor, keys)
        fixture.installation.query.assert_not_called()

    def test_resume_preserves_the_original_keys_until_explicit_final_rollback(self):
        fixture = self.barrier()
        holder = fixture.holder
        holder.stdin.write.side_effect = len
        holder.returncode = 0
        fixture.installation.query.return_value = {"holders": [55], "writers": [], "lock_count": 1}
        with patch.object(active.overlap.subprocess, "Popen", return_value=holder):
            fixture.start_holder()
        setup = holder.stdin.write.call_args.args[0].decode("ascii")
        self.assertIn(f"user_id = '{fixture.target}' AND id IN ('{self.originals[0]}', '{self.originals[1]}')", setup)
        self.assertIn("ended_at IS NULL", setup)
        self.assertIn("IF pinned <> 2", setup)
        self.assertLess(setup.index("FOR KEY SHARE"), setup.index("SAVEPOINT pause_writer"))
        self.assertLess(setup.index("SAVEPOINT pause_writer"), setup.index("SELECT pg_advisory_xact_lock"))
        fixture.writer, fixture.same_waiter = {"pid": 56}, True
        with patch.object(active.overlap.time, "monotonic", return_value=100):
            self.assertEqual(fixture.resume_writer(), 100 + active.overlap.OBSERVE_SECONDS)
        holder.stdin.write.assert_called_with(b"ROLLBACK TO SAVEPOINT pause_writer;\n")
        holder.communicate.assert_not_called()
        holder.poll.return_value = 0
        fixture.release_holder()
        holder.communicate.assert_called_once_with(b"ROLLBACK;\n", timeout=active.overlap.RELEASE_SECONDS)
        self.assertTrue(fixture.holder_released)

    def test_wait_must_identify_the_same_transaction_blocked_by_the_same_holder(self):
        original = {"pid": 56, "backend_start": "a", "xact_start": "b", "blockers": [55]}
        for diff in (None, {}, {"pid": 57}, {"backend_start": "c"}, {"xact_start": "d"},
                     {"blockers": [52]}, {"blockers": [55, 54]}):
            barrier = self.barrier()
            writer = {"holders": [55], "writers": [original], "lock_count": 2}
            later = (dict(writer, writers=[original | diff]) if diff is not None
                     else {"holders": [55], "writers": [], "lock_count": 1})
            barrier.installation.query.side_effect = [writer, later]
            future = Mock()
            future.done.return_value = False
            barrier.wait_for_writer(future)
            if diff == {}:
                barrier.assert_waiting(future)
                future.done.return_value = True
            with self.subTest(diff=diff), self.assertRaises(active.overlap.OverlapFailed):
                barrier.assert_waiting(future)

    def test_cleanup_on_observation_and_release_failure(self):
        events = []
        fixture = self.barrier()
        fixture.installation.query.return_value = True
        for fail_release in (True, False):
            events.clear()
            def release():
                events.append("release")
                if fail_release:
                    raise active.overlap.OverlapFailed("release")

            fixture.install = lambda: events.append("install")
            fixture.start_holder = lambda: events.append("start")
            fixture.release_holder = release
            fixture.clean = lambda: events.append("clean")
            with patch.object(active.overlap, "OperationBarrier", return_value=fixture), \
                    redirect_stderr(StringIO()) as diagnostics, \
                    self.assertRaisesRegex(active.overlap.OverlapFailed, "observe") as error:
                with active.overlap.hold_operation(fixture.installation, fixture.target, fixture.actor, self.originals):
                    events.append("observe")
                    raise active.overlap.OverlapFailed("observe")
            self.assertEqual(getattr(error.exception, "__notes__", []), ["release"] if fail_release else [])
            self.assertEqual(bool(diagnostics.getvalue()), fail_release)
            self.assertEqual(events, ["install", "start", "observe", "release", "clean"])

    def test_failed_cleanup_keeps_trying_removal_and_never_reports_success(self):
        for answers in ([ValueError("private detail"), None, True], [[], OSError("private detail"), None, True],
                        [[], OSError(), OSError(), True], [[], None, False]):
            fixture = self.barrier()
            fixture.installation.query.side_effect = answers
            with self.assertRaises(active.overlap.OverlapFailed) as error:
                fixture.clean()
            self.assertNotIn("private detail", str(error.exception))
            calls = fixture.installation.query.call_args_list
            self.assertEqual(len(calls), len(answers))
            self.assertIn("DROP TRIGGER IF EXISTS", calls[1].args[0])
            self.assertIn("NOT EXISTS", calls[-1].args[0])
            self.assertFalse(fixture.fixture_removed)

    def test_secondary_barrier_errors_report_only_the_affected_stages(self):
        fixture = self.barrier()
        fixture.installation.query.return_value = True
        fixture.install = Mock()
        fixture.start_holder = Mock()
        fixture.release_holder = Mock(side_effect=OSError("private detail"))
        fixture.clean = Mock(side_effect=active.overlap.OverlapFailed("private detail"))
        failure = ValueError("primary failure")
        failure.add_note("private note")
        with patch.object(active.overlap, "OperationBarrier", return_value=fixture), \
                redirect_stderr(StringIO()) as diagnostics, self.assertRaises(ValueError) as caught:
            with active.overlap.hold_operation(fixture.installation, fixture.target, fixture.actor, self.originals):
                raise failure
        self.assertIs(caught.exception, failure)
        self.assertEqual(diagnostics.getvalue().splitlines(), [
            "AA-08 cleanup: Could not release the Kind session barrier holder.",
            "AA-08 cleanup: Could not clean up the Kind session barrier.",
        ])

    def test_overlap_evidence_requires_every_barrier_observation(self):
        fixture = self.barrier()
        for name in ("same_waiter", "holder_released", "fixture_removed"):
            with self.assertRaises(active.overlap.OverlapFailed):
                fixture.evidence()
            setattr(fixture, name, True)
        self.assertEqual(fixture.evidence(), dict(same_waiter=True, holder_released=True, fixture_removed=True))

    def test_missing_lock_and_residual_schema_are_not_success(self):
        fixture = self.barrier()
        fixture.installation.query.side_effect = [{"holders": [], "writers": [], "lock_count": 0}, [], None, False]
        fixture.writer = {"pid": 56, "blockers": [55]}
        with self.assertRaises(active.overlap.OverlapFailed):
            fixture.assert_waiting(SimpleNamespace(done=lambda: False))
        with self.assertRaises(active.overlap.OverlapFailed):
            fixture.clean()


class ForceLogoutTest(unittest.TestCase):
    actor, target, neighbor = ("usr" + value * 17 for value in "abc")

    def operation(self):
        return {"id": "iopfixture", "done": True, "principalType": "user", "principalId": self.actor,
                "metadata": {"@type": force_logout.TYPE_PREFIX + "ForceLogoutMetadata", "userId": self.target},
                "response": {"@type": force_logout.TYPE_PREFIX + "ForceLogoutResult", "revokedCount": 1}}

    def test_operation_requires_exact_actor_target_and_result(self):
        operation = self.operation()
        self.assertEqual(force_logout.operation_id(operation, self.actor, self.target), operation["id"])
        for mutation in ({"done": False}, {"principalId": self.neighbor}, {"error": {"code": 7}},
                         {"metadata": {**operation["metadata"], "userId": self.neighbor}},
                         *({"response": {**operation["response"], "revokedCount": value}} for value in (0, True))):
            with self.subTest(mutation=mutation), self.assertRaises(journey.Failed):
                force_logout.operation_id({**operation, **mutation}, self.actor, self.target)
        with self.assertRaises(journey.Failed):
            force_logout.operation_id({}, self.actor, self.target)

    def test_password_login_refuses_another_user_with_a_successful_response(self):
        issued = reply("password login", 200, {"user": {"id": self.neighbor},
                                             "session": {"emailVerified": True, "assuranceLevel": "1"}},
                       ["kaname_session=private; Path=/"])
        with patch.object(journey, "form"), patch.object(journey, "submit", return_value=issued):
            with self.assertRaisesRegex(journey.Failed, "did not authenticate the expected person"):
                force_logout.password_login(None, None, "synthetic", "private", self.target)

    def public_receipt(self):
        return {"id": self.operation()["id"], "description": "", "createdAt": None, "createdBy": "",
                "modifiedAt": None, "done": True, "metadata": None, "principalType": "", "principalId": "",
                "principalDisplayName": "", "response": {"@type": "type.googleapis.com/google.protobuf.Empty",
                                                         "value": {}}}

    def test_peer_returns_only_the_matching_public_receipt(self):
        receipt = self.public_receipt()
        force_logout.require_peer_receipt(receipt, receipt["id"])
        for mutation in ({"id": "other"}, {"done": 1}, {"error": {"code": 7}}, {"principalId": self.actor},
                         {"response": self.operation()["response"]}, self.operation()):
            with self.subTest(mutation=mutation), self.assertRaisesRegex(journey.Failed, "public receipt"):
                force_logout.require_peer_receipt({**receipt, **mutation}, receipt["id"])

    def step_up(self):
        return {"code": 7, "message": "permission denied", "details": [{
            "@type": "type.googleapis.com/google.rpc.PreconditionFailure",
            "violations": [{"type": "authz.step_up", "subject": "acr_values:2"}],
        }]}

    def test_step_up_requires_the_specific_grpc_denial(self):
        def reply_for_control(**overrides):
            args = dict(returncode=71, stdout="", stderr=json.dumps(self.step_up()))
            return SimpleNamespace(**{**args, **overrides})
        force_logout.require_step_up(reply_for_control())
        weak = self.step_up()
        weak["details"][0]["violations"][0]["subject"] = "acr_values:1"
        for control in ({"returncode": 0}, {"stdout": "{}"}, {"stderr": "transport"},
                        {"stderr": json.dumps({**self.step_up(), "code": 16})},
                        {"stderr": json.dumps({**self.step_up(), "details": []})},
                        {"stderr": json.dumps(weak)}):
            with self.subTest(control=control), self.assertRaisesRegex(journey.Failed, "level-two step-up"):
                force_logout.require_step_up(reply_for_control(**control))

    def test_final_snapshot_reports_each_mismatched_expected_count(self):
        expected = {"matching_cutoffs": 1, "events": 1, "family_ends": 2, "fresh_live": 1, "neighbor_live": 1}
        force_logout.require_final_counts(dict(reversed(expected.items())), expected)
        actual = {"matching_cutoffs": 0, "events": True, "family_ends": 1, "neighbor_live": 1,
                  "private-field": "private-value"}
        with self.assertRaises(journey.Failed) as failure:
            force_logout.require_final_counts(actual, expected)
        self.assertEqual(str(failure.exception),
                         "ForceLogout did not persist linked cutoffs, exact session effects and one audit event. "
                         "matching_cutoffs (expected 1, got 0), events (expected 1, got invalid count), "
                         "family_ends (expected 2, got 1), fresh_live (expected 1, got missing), unexpected counter fields")

    def test_final_snapshot_rejects_noninteger_counts_and_unknown_fields(self):
        expected = {"events": 1}
        for value in (1.0, "private-value", None):
            with self.subTest(value=value), self.assertRaisesRegex(journey.Failed, r"events \(expected 1, got invalid count\)$"):
                force_logout.require_final_counts({"events": value}, expected)
        with self.assertRaisesRegex(journey.Failed, r"unexpected counter fields$"):
            force_logout.require_final_counts({"events": 1, "private-field": "private-value"}, expected)
        with self.assertRaisesRegex(journey.Failed, r"invalid counter object\)$"):
            force_logout.require_final_counts(["private-value"], expected)

    def run_scenario(self, *, old_bearer_retained=False, neighbor_replaced=False, snapshot_changes=None,
                     denied_changes=None, overlap_denied=None, lost_wait=False, late_snapshot=False):
        operation = self.operation()
        old_bearers = {"first-access", "second-access"}
        target_project = {"id": "target-project", "accountId": "target-account"}
        neighbor_project = {"id": "neighbor-project", "accountId": "neighbor-account"}
        session_ids = {cookie: "hss-" + value * 17
                       for cookie, value in zip(("first", "second", "neighbor", "fresh", "during"), "12346", strict=True)}
        revoked = False
        waiting, release, cleaned = Event(), Event(), Event()
        overlap_reads = {False: [], True: []}

        @contextmanager
        def hold(_installation, target, actor, old_sessions):
            self.assertEqual(old_sessions, (session_ids["first"], session_ids["second"]))
            self.assertEqual((target, actor), (self.target, self.actor))

            def arrive(future):
                self.assertTrue(waiting.wait(2))
                self.assertFalse(future.done())

            def check(future):
                self.assertFalse(future.done())
                self.assertEqual(overlap_reads[False], ["B2", "C", "A2"])
                if lost_wait:
                    raise journey.Failed("operation no longer waiting")

            try:
                def resume():
                    release.set()
                    return active.overlap.time.monotonic() + active.overlap.OBSERVE_SECONDS

                yield SimpleNamespace(wait_for_writer=arrive, assert_waiting=check, resume_writer=resume,
                                      evidence=lambda: {"same_waiter": True, "holder_released": release.is_set(),
                                                        "fixture_removed": cleaned.is_set()})
            finally:
                cleaned.set()
                release.set()

        def project_or_operation(alias, method, path, bearer):
            self.assertEqual(method, "GET")
            if path == "/operations/" + operation["id"]:
                self.assertEqual((alias, bearer), ("A2", "operator-access"))
                return 200, self.public_receipt()
            project = neighbor_project if bearer == "neighbor-access" else target_project
            self.assertEqual(path, access.PROJECTS + "/" + project["id"])
            if bearer in old_bearers or bearer == "during-access":
                self.assertFalse(cleaned.is_set(), "cleanup delayed the immediate protected reads")
            if bearer == "during-access":
                overlap_reads[revoked].append(alias)
                if overlap_denied == (revoked, alias):
                    return 401, {"code": 16}
            if revoked and bearer in old_bearers and not old_bearer_retained:
                return 401, {"code": 16}
            return 200, project

        def sessions(_pod, step, method, path, *, cookies):
            self.assertEqual((method, path), ("GET", journey.SESSIONS))
            cookie = cookies[journey.SESSION_COOKIE]
            if revoked and cookie in {"first", "second"}:
                return reply(step, 401, {"code": 16})
            if cookie == "operator-cookie":
                return reply(step, 200, {"sessions": [{"id": "hss-" + "5" * 17, "current": True}]})
            session = session_ids["fresh" if revoked and cookie == "neighbor" and neighbor_replaced else cookie]
            return reply(step, 200, {"sessions": [{"id": session, "current": True}]})

        assurances = []

        def grpc(args, *, input, **_kwargs):
            nonlocal revoked
            self.assertEqual(args[-2:], ["localhost:9091", force_logout.METHOD])
            self.assertIn(f"x-kacho-principal-id: {self.actor}", args)
            self.assertIn("x-kacho-token-session-id: hss-" + "5" * 17, args)
            self.assertIn("x-kacho-token-jti: test-issuance", args)
            self.assertIn("-format-error", args)
            self.assertIn("session-step-up.proto", args)
            self.assertEqual(json.loads(input), {"userId": self.target})
            assurances.append([arg for arg in args if arg.startswith("x-kacho-token-acr:")])
            if len(assurances) <= 2:
                self.assertEqual(assurances[-1], [] if len(assurances) == 1 else ["x-kacho-token-acr: 1"])
                return SimpleNamespace(returncode=71, stdout="", stderr=json.dumps(self.step_up()))
            self.assertEqual(assurances[-1], ["x-kacho-token-acr: 2"])
            waiting.set()
            self.assertTrue(release.wait(3))
            revoked = True
            return SimpleNamespace(returncode=0, stdout=json.dumps(operation))

        class PodFixture:
            def __init__(self, alias):
                self.alias = self.name = self.uid = alias
                self.pki = Path("synthetic-cert")
                self.front = SimpleNamespace(json=lambda *args: project_or_operation(alias, *args))
                self.record = Mock()

            def instance_id(self):
                return self.uid

            def port(self, listener):
                if listener == "internal":
                    return 9091

        pods = tuple(PodFixture(alias) for alias in ("B2", "C", "A2"))
        initial = {"operations": 0, "cutoffs": 0, "minted_cutoffs": 0, "matching_cutoffs": 0, "events": 0, "matching_events": 0,
                   "target_live": 2, "old_live": 2, "target_ended": 0, "old_ended": 0, "target_after_cutoff": 0,
                   "family_ends": 0, "family_live": 3, "fresh_live": 0, "overlap_live": 0, "neighbor_live": 1, "same_neighbor_live": 1, "matching_operations": 0}
        final = {"operations": 1, "cutoffs": 1, "minted_cutoffs": 1, "matching_cutoffs": 1, "events": 1, "matching_events": 1,
                 "target_live": 2, "old_live": 0, "target_ended": 2, "old_ended": 2, "target_after_cutoff": 2,
                 "family_ends": 2, "family_live": 3, "fresh_live": 1, "overlap_live": 1, "neighbor_live": 1, "same_neighbor_live": 1, "matching_operations": 1,
                 **(snapshot_changes or {})}
        after_denied = {**initial, **(denied_changes or {})}
        def observe(_sql, *, deadline):
            row = next(observations)
            if row is not final:
                self.assertIsNone(deadline)
            if row is final:
                self.assertTrue(release.is_set())
                self.assertFalse(cleaned.is_set(), "the final count must precede key release")
                self.assertGreater(deadline, active.overlap.time.monotonic())
                if late_snapshot:
                    stack.enter_context(patch.object(force_logout.time, "monotonic", return_value=deadline))
            return row

        observations = iter((initial, initial, after_denied, final))
        installation = SimpleNamespace(query=Mock(side_effect=observe),
                                       ready=lambda _count: {pod.name: pod.uid for pod in pods})
        with ExitStack() as stack:
            stack.enter_context(patch.object(journey, "register_and_verify",
                                             side_effect=[(self.target, "first"), (self.neighbor, "neighbor")]))
            stack.enter_context(patch.object(journey, "lane", side_effect=sessions))
            stack.enter_context(patch.object(journey, "refresh",
                                             return_value=reply("old refresh", 400, {"error": "invalid_grant"})))
            stack.enter_context(patch.object(journey, "read_identity"))
            stack.enter_context(patch.object(journey, "token_claims", side_effect=lambda bearer: {
                "sub": self.actor if bearer == "operator-access" else self.target,
                "kaname_principal_type": "user", "acr": "2", "jti": "test-issuance",
            }))
            stack.enter_context(patch.object(access, "supervisor_login", return_value=("operator-access", "operator-cookie")))
            stack.enter_context(patch.object(force_logout.overlap, "hold_operation", side_effect=hold))
            stack.enter_context(patch.object(force_logout, "password_login", side_effect=["second", "during", "fresh"]))
            stack.enter_context(patch.object(force_logout, "credentials", side_effect=lambda _a, _b, _env, cookie:
                                             (cookie + "-access", cookie + "-refresh")))
            stack.enter_context(patch.object(force_logout, "personal_project",
                                             side_effect=[target_project, neighbor_project]))
            stack.enter_context(patch.object(force_logout.time, "sleep"))
            stack.enter_context(patch.object(force_logout.subprocess, "run", side_effect=grpc))
            evidence = force_logout.run(pods, {}, None, installation)
        self.assertTrue(cleaned.is_set())
        self.assertEqual(installation.query.call_count, 4)
        self.assertEqual(len(assurances), 3)
        self.assertEqual(overlap_reads[True], ["B2", "C", "A2"])
        self.assertTrue(all(session in installation.query.call_args.args[0] for session in session_ids.values()))
        return evidence

    def test_overlapping_login_requires_order_and_same_project_on_every_replica(self):
        with self.assertRaisesRegex(journey.Failed, "operation no longer waiting"):
            self.run_scenario(lost_wait=True)
        for committed in (False, True):
            for pod in ("B2", "C", "A2"):
                with self.subTest(committed=committed, pod=pod), self.assertRaisesRegex(
                        journey.Failed, "concurrent login .* did not return the expected project"):
                    self.run_scenario(overlap_denied=(committed, pod))

    def test_requires_the_cutoff_on_the_original_sessions_and_keeps_the_neighbor(self):
        self.assertEqual(self.run_scenario(), FORCE_LOGOUT_EVIDENCE)
        with self.assertRaisesRegex(journey.Failed, "key holder deadline"):
            self.run_scenario(late_snapshot=True)
        for changes in ({"operations": 1}, {"cutoffs": 1}, {"events": 1}, {"old_live": 1}):
            with self.subTest(denied=changes), self.assertRaisesRegex(journey.Failed, "Denied ForceLogout changed"):
                self.run_scenario(denied_changes=changes)
        with self.assertRaisesRegex(journey.Failed, "did not refuse the previous token"):
            self.run_scenario(old_bearer_retained=True)
        with self.assertRaisesRegex(journey.Failed, "did not identify the same single current session"):
            self.run_scenario(neighbor_replaced=True)
        for changes in ({"matching_cutoffs": 0}, {"matching_events": 0}, {"old_ended": 1},
                        {"fresh_live": 0}, {"overlap_live": 0}, {"same_neighbor_live": 0}, {"matching_operations": 0},
                        {"family_ends": 1}, {"family_live": 2}):
            with self.subTest(changes=changes), self.assertRaisesRegex(journey.Failed, "exact session effects"):
                self.run_scenario(snapshot_changes=changes)


class AccessTest(unittest.TestCase):
    def setUp(self):
        self.project = {"id": "project-fixture", "accountId": "account-fixture"}
        self.role = {"id": "role-fixture", "name": "test-reader"}
        self.common = {"roleId": self.role["id"], "roleName": self.role["name"], "scopeId": "account-fixture",
                       "scopeType": "iam.account", "status": "ACTIVE", "grantedByUserId": "owner-fixture"}

    def pod(self, status, body):
        return SimpleNamespace(alias="B2", front=SimpleNamespace(json=lambda *_a, **_kw: (status, body)))

    def test_project_requires_a_product_decision_and_correct_resource(self):
        for status, code in access.DENIED:
            self.assertEqual(access.project_http(self.pod(status, {"code": code}), "test", self.project, "unused"),
                             status)
        self.assertEqual(access.project_http(self.pod(200, self.project), "test", self.project, "unused"), 200)
        for status, body in ((403, {"code": 16}), (404, {}), (401, {"code": 16}), (503, {"code": 14}),
                             (200, {"id": self.project["id"], "accountId": "wrong"}),
                             (403, {"code": 7, **self.project})):
            with self.subTest(status=status, body=body), self.assertRaises(journey.Failed):
                access.project_http(self.pod(status, body), "test", self.project, "unused")

        def transport_error(*_a, **_kw):
            raise OSError("private fixture detail")

        pod = SimpleNamespace(alias="B2", front=SimpleNamespace(json=transport_error))
        with self.assertRaisesRegex(journey.Failed, "no valid HTTPS response") as failure:
            access.project_http(pod, "test", self.project, "unused")
        self.assertNotIn("private fixture detail", str(failure.exception))

    def test_cross_replica_operation_reports_terminal_rpc_code_without_returning_private_content(self):
        op_id = "iopfixture"
        writer = self.pod(200, {"id": op_id})
        reader = SimpleNamespace(alias="C", front=SimpleNamespace(json=lambda *_a, **_kw: (
            200, {"id": op_id, "done": True, "error": {"code": 14, "message": "private fixture detail"}},
        )))
        with self.assertRaisesRegex(journey.Failed, r"on C \(RPC 14\)") as failure:
            access.operation(writer, reader, "test", "POST", "/public-action", "unused")
        self.assertNotIn("private fixture detail", str(failure.exception))

    def test_cross_replica_binding_create_timing_includes_the_existing_poll_loop(self):
        op_id = "iopfixture"
        result = {"id": "acbfixture"}
        writer = SimpleNamespace(alias="B2", front=Mock())
        reader = SimpleNamespace(alias="C", front=Mock())
        now = 1_000_000_000

        def respond(spent, response):
            nonlocal now
            now += spent
            return 200, response

        def sleep(seconds):
            nonlocal now
            now += int(seconds * 1_000_000_000)

        writer.front.json.side_effect = lambda *_a, **_kw: respond(2_500_000, {"id": op_id})
        receipts = iter(({"id": op_id, "done": False}, {"id": op_id, "done": True, "response": result}))
        reader.front.json.side_effect = lambda *_a, **_kw: respond(4_000_000, next(receipts))
        err, out = StringIO(), StringIO()
        with (patch.object(access.time, "monotonic_ns", side_effect=lambda: now),
              patch.object(access.time, "sleep", side_effect=sleep), redirect_stderr(err), redirect_stdout(out)):
            self.assertEqual(access.operation(writer, reader, "create accessBindings", "POST", access.BINDINGS,
                                              "fixture-bearer", {}), (op_id, result))
        writer.front.json.assert_called_once_with("POST", access.BINDINGS, "fixture-bearer", body={})
        self.assertEqual([call.args[:2] for call in reader.front.json.call_args_list],
                         [("GET", "/operations/" + op_id)] * 2)
        self.assertEqual(err.getvalue().splitlines(), [
            "session-access-create-binding accept_ms=2.500 receipt_ms=210.500 polls=2",
            "AA-07 create accessBindings confirmed across B2 and C",
        ])
        self.assertEqual(out.getvalue(), "")

    def test_cross_replica_binding_create_timing_requires_a_successful_matching_receipt(self):
        op_id = "iopfixture"
        accepted = (200, {"id": op_id})
        done = {"id": op_id, "done": True, "response": {"id": "acbfixture"}}
        cases = {
            "failed POST": [(503, {"id": op_id}), (200, done)],
            "failed poll": [accepted, (503, done)],
            "wrong receipt": [accepted, (200, {**done, "id": "iopother"})],
            "nonboolean done": [accepted, (200, {**done, "done": 1})],
            "failed operation": [accepted, (200, {**done, "error": {"code": 14, "message": "fixture detail"}})],
            "missing result": [accepted, (200, {**done, "response": None})],
        }
        for name, ((status, start), (poll_status, receipt)) in cases.items():
            err = StringIO()
            with self.subTest(name=name), redirect_stderr(err), self.assertRaises(journey.Failed):
                access.operation(self.pod(status, start), self.pod(poll_status, receipt),
                                 "fixture", "POST", access.BINDINGS, "fixture-bearer", {})
            self.assertEqual(err.getvalue(), "")

    def test_other_cross_replica_operations_do_not_emit_binding_create_timing(self):
        op_id = "iopfixture"
        writer = self.pod(200, {"id": op_id})
        reader = self.pod(200, {"id": op_id, "done": True, "response": {}})
        for method, path in (("POST", "/iam/v1/roles"), ("DELETE", access.BINDINGS + "/acbfixture"),
                             ("POST", access.BINDINGS + "?fixture=true")):
            err = StringIO()
            with (self.subTest(method=method, path=path), redirect_stderr(err),
                  patch.object(access.time, "monotonic_ns") as clock):
                self.assertEqual(access.operation(writer, reader, "fixture", method, path, "fixture-bearer"),
                                 (op_id, {}))
                clock.assert_not_called()
                self.assertEqual(err.getvalue(), "AA-07 fixture confirmed across B2 and B2\n")

    def test_provenance_requires_each_binding_and_its_exact_derivation(self):
        expected = {"direct": ("DIRECT", ""), "indirect": ("GROUP", "group-fixture")}
        direct = {**self.common, "bindingId": "direct", "derivation": "DIRECT"}
        group = {**self.common, "bindingId": "indirect", "derivation": "GROUP", "viaGroupId": "group-fixture"}

        def sources(rows, **fields):
            return access.privilege_sources({"privileges": rows, **fields}, self.role, "account-fixture",
                                            "owner-fixture", expected)

        self.assertEqual(sources([direct, group]), ("DIRECT", "GROUP"))
        with self.assertRaises(journey.Failed):
            sources([direct, group], nextPageToken="unread-page")
        for rows in ([direct], [direct, group, group], [direct, {**group, "viaGroupId": "wrong"}],
                     [direct, {**group, "derivation": "DIRECT"}], [direct, {**group, "status": "REVOKED"}]):
            with self.subTest(rows=rows), self.assertRaises(journey.Failed):
                sources(rows)

    def test_checkpoint_rejects_an_unexpected_allow_and_wrong_source_count(self):
        evidence = access.Evidence()
        for args in (("member_removed", "B2", 200, 403, ()),
                     ("two_sources", "B2", 200, 200, ("DIRECT", "GROUP")),
                     ("two_sources", "B2", 200, 403, ("DIRECT", "DIRECT")),
                     ("ttl_expired_before_cleanup", "B2", 503, 403, None)):
            with self.subTest(args=args), self.assertRaises(journey.Failed):
                evidence.record(*args)


class CeremonyTest(unittest.TestCase):
    def test_concurrent_grant_has_exactly_one_winner_and_no_credentials_in_refusal(self):
        allowed = reply("allowed", 200, {"access_token": "private"})
        denied = reply("denied", 400, {"error": "invalid_grant"})
        for rows, index in (([allowed, denied], 0), ([denied, allowed], 1)):
            self.assertEqual(journey.single_winner(rows, journey.invalid_grant), (index, allowed))
        unhealthy = reply("backend unavailable", 503)
        leaked = reply("leaked", 400, {"error": "invalid_grant", "refresh_token": "private"})
        for rows in ([allowed, allowed], [denied, denied], [allowed, unhealthy], [allowed, leaked]):
            with self.subTest(statuses=[r.status for r in rows]), self.assertRaises(journey.Failed) as error:
                journey.single_winner(rows, journey.invalid_grant)
            self.assertNotIn("private", str(error.exception))

    def test_authorization_requires_state_and_a_single_code_without_an_error(self):
        endpoint = "https://example.invalid/callback"
        env = {"oauthClientId": "synthetic-client", "oauthRedirectUri": endpoint}

        def pod_with(parameters):
            def request(url, **_kwargs):
                sent = parse_qs(urlsplit(url).query)
                fields = parameters(sent["state"][0])
                return 302, {"Location": endpoint + "?" + urlencode(fields, doseq=True)}, ""
            return SimpleNamespace(front=SimpleNamespace(issuance="https://localhost", http=request),
                                   record=lambda _step, _status: None)

        allowed = pod_with(lambda state: {"code": "synthetic", "state": state, "scope": "openid"})
        result = journey.authorization(allowed, "authorization", env, "session")
        self.assertEqual(result["code"], "synthetic")
        for invalid in (lambda state: {"code": ["one", "two"], "state": state},
                        lambda _state: {"code": "one", "state": "another"},
                        lambda state: {"code": "one", "state": state, "error": "private"}):
            with self.assertRaises(journey.Failed) as failure:
                journey.authorization(pod_with(invalid), "authorization", env, "session")
            self.assertNotIn("private", str(failure.exception))
        refused = pod_with(lambda state: {"error": "login_required", "state": state})
        self.assertIsNone(journey.authorization(refused, "refused", env, "session", refused=True))

    def test_recovery_requires_a_recovery_letter_and_refusal_has_no_session(self):
        self.assertIsNone(journey.recovery_code("Код подтверждения:\r\n000000\r\n"))
        self.assertEqual(journey.recovery_code("Текст\r\nКод восстановления:\r\n\r\n123456\r\n"), "123456")
        self.assertIsNone(journey.recovery_code("Код восстановления:\n"))
        denied = reply("recovery refused", 401, {"code": 16})
        self.assertIs(denied.refused(), denied)
        with self.assertRaises(journey.Failed):
            reply("recovery refused", 401, {"code": 16}, ["kaname_session=private; Path=/"]).refused()

    def test_client_assertion_refusal_has_no_credentials_and_machine_grant_has_no_refresh_token(self):
        service, key_id = "synthetic-service", "synthetic-key"
        claims = {"sub": service, "kaname_principal_type": "service_account", "kaname_sa_key_id": key_id}
        access = f"synthetic.{journey.b64u(json.dumps(claims).encode())}.signature"
        granted = {"access_token": access, "token_type": "Bearer", "expires_in": 900}
        self.assertEqual(journey.machine_access(reply("issued", 200, granted), service, key_id), access)
        for other_service, other_key, fields in (
                ("other", key_id, granted), (service, "other", granted),
                (service, key_id, {**granted, "refresh_token": "private"})):
            with self.subTest(other_service=other_service, other_key=other_key), self.assertRaises(journey.Failed) as error:
                journey.machine_access(reply("issued", 200, fields), other_service, other_key)
            self.assertNotIn("private", str(error.exception))
        journey.invalid_client(reply("refused", 401, {"error": "invalid_client"}))
        with self.assertRaises(journey.Failed) as error:
            journey.invalid_client(reply("refused", 401, {"error": "invalid_client", "access_token": "private"}))
        self.assertNotIn("private", str(error.exception))


if __name__ == "__main__":
    unittest.main()
