#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Checks for the public Kind registration load client and its evidence."""

from contextlib import redirect_stderr
from copy import deepcopy
import errno
from http.client import HTTPMessage, HTTPResponse, IncompleteRead, RemoteDisconnected
from io import BytesIO, StringIO
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[3]
SPEC = spec_from_file_location("binding_registrations", ROOT / "operator/test/kind/binding-registrations.py")
load = module_from_spec(SPEC)
sys.modules[SPEC.name] = load
SPEC.loader.exec_module(load)

PLAN = load.Plan("synthetic-run", 1_800_000_000 * load.SECOND, 900, 2, 12)
EMAIL = f"binding-reg-{PLAN.run_id}-0@{load.EDGE_NAME}"
USER = "usr00000000000000001"
OTHER_USER = "usr00000000000000002"


def headers(*cookies, retry_after=None):
    result = HTTPMessage()
    for cookie in cookies:
        result.add_header("Set-Cookie", cookie)
    if retry_after is not None:
        result.add_header("Retry-After", retry_after)
    return result


def reply(body, *cookies, status=200):
    response = Mock(status=status, headers=headers(*cookies), length=None)
    response.read.return_value = json.dumps(body).encode()
    response.__enter__ = Mock(return_value=response)
    response.__exit__ = Mock(return_value=False)
    return response


def stub_connection(reply):
    connection = Mock()
    connection.sock.getsockname.return_value = ("10.244.0.12", 32123)
    connection.getresponse.return_value = reply
    return connection


def load_reports():
    reports = []
    for index in range(PLAN.worker_count):
        attempts = []
        for slot in PLAN.slots(index):
            scheduled_at = PLAN.slot_at(slot)
            attempts.append({
                "slot": slot, "outcome": "registered", "user_id": f"usr{slot:017d}", "invited": slot == 11,
                "post_started_at_unix_ns": scheduled_at + load.SECOND // 10,
                "response_received_at_unix_ns": scheduled_at + load.SECOND // 4,
            })
        reports.append(dict(load.asdict(PLAN), schema=load.SCHEMA, worker_index=index,
                            source_ip=f"10.244.0.{10 + index}", clock_drift_ns=0, attempts=attempts))
    return reports


class PublicEdgeTests(unittest.TestCase):
    def test_clients_mount_only_public_ca_from_the_same_secret_as_own(self):
        result = subprocess.run(["bash", "-euc", "source operator/test/kind/binding-clients.sh; "
                                 "binding_client_name=fixture; binding_client_pods"], cwd=ROOT,
                                text=True, capture_output=True, check=True)
        clients = json.loads(result.stdout)["items"]
        self.assertEqual(len(clients), PLAN.worker_count)
        for client in clients:
            volumes = client["spec"]["volumes"]
            self.assertEqual([v for v in volumes if v["name"] == "public-ca"],
                             [{"name": "public-ca", "secret": {"secretName": "kaname-trust-bundle",
                               "items": [{"key": "ca.crt", "path": "ca.crt"}]}}])

    def setUp(self):
        self.edge = load.BindingWindowEdge(f"https://{load.EDGE_NAME}", load.EDGE_DNS, None, timeout=4)

    def test_connection_uses_edge_dns_and_checks_its_certified_name(self):
        sock, wrapped = Mock(), Mock()
        with patch.object(load.socket, "create_connection", return_value=sock) as dial:
            with patch.object(self.edge.context, "wrap_socket", return_value=wrapped) as wrap:
                connection = load.EdgeConnection(load.EDGE_NAME, 443, load.EDGE_DNS, self.edge.context, 4)
                connection.connect()
        dial.assert_called_once_with((load.EDGE_DNS, 443), 4)
        wrap.assert_called_once_with(sock, server_hostname=load.EDGE_NAME)
        self.assertTrue(self.edge.context.check_hostname)
        self.assertEqual(self.edge.context.verify_mode, ssl.CERT_REQUIRED)
        self.assertIs(connection.sock, wrapped)

    def test_http_round_trip_requires_form_and_session_without_leaking_them(self):
        get = stub_connection(reply({"csrfToken": "private-csrf"}, "kaname_form=private-form; Secure"))
        post = stub_connection(reply({"user": {"id": USER, "email": EMAIL},
                                      "session": {"assuranceLevel": "1", "emailVerified": False}},
                                     "kaname_session=private-session; Secure", "kaname_form=new-private-form; Secure"))
        with patch.object(load, "EdgeConnection", side_effect=[get, post]):
            result = self.edge.register(EMAIL, USER)
        get.request.assert_called_once_with("GET", load.CSRF, None, {"Accept": "application/json"})
        method, path, payload, request_headers = post.request.call_args.args
        self.assertEqual((method, path), ("POST", load.REGISTER))
        self.assertEqual(request_headers, {"Accept": "application/json", "Content-Type": "application/json",
                                           "Cookie": "kaname_form=private-form"})
        payload = json.loads(payload)
        self.assertEqual(payload["email"], EMAIL)
        self.assertEqual(payload["csrfToken"], "private-csrf")
        self.assertGreater(len(payload["password"]), 20)
        self.assertEqual(self.edge.source_ip, "10.244.0.12")
        self.assertEqual(result["outcome"], "registered")
        self.assertTrue(result["invited"])
        self.assertEqual(result["user_id"], USER)
        self.assertLessEqual(result["post_started_at_unix_ns"], result["response_received_at_unix_ns"])
        serialized = json.dumps(result)
        for credential in ("private-csrf", "private-form", "private-session", payload["password"], EMAIL):
            self.assertNotIn(credential, serialized)

    def test_rejects_success_with_a_different_invited_id_or_missing_cookie(self):
        response = json.dumps({"user": {"id": USER, "email": EMAIL},
                               "session": {"assuranceLevel": "1", "emailVerified": False}}).encode()
        cookies = headers("kaname_form=new; Secure", "kaname_session=session; Secure")
        self.assertIsNone(load.registered_user(cookies, response, EMAIL, OTHER_USER, "old"))
        self.assertIsNone(load.registered_user(headers("kaname_form=new; Secure"), response, EMAIL, None, "old"))
        self.assertIsNone(load.registered_user(cookies, response, EMAIL, None, "new"))
        self.assertEqual(load.registered_user(cookies, response, EMAIL, None, "old"), USER)

    def test_window_credit_requires_the_body_before_the_end(self):
        slot = PLAN.slot_count - 1
        email = f"binding-reg-{PLAN.run_id}-{slot}@{load.EDGE_NAME}"
        end = PLAN.end_at_unix_ns
        for offset in (-1, 0, 1):
            with self.subTest(body_offset_ns=offset):
                reports = load_reports()
                attempts = reports[slot % PLAN.worker_count]["attempts"]
                get = stub_connection(reply({"csrfToken": "csrf"}, "kaname_form=form; Secure"))
                response = reply({"user": {"id": attempts[-1]["user_id"], "email": email},
                                  "session": {"assuranceLevel": "1", "emailVerified": False}},
                                 "kaname_session=session; Secure", "kaname_form=next; Secure")
                post = stub_connection(response)
                body = response.read.return_value
                now = attempts[-1]["post_started_at_unix_ns"]

                def receive_headers():
                    nonlocal now
                    now = end - 2
                    return response

                def receive_body(_limit):
                    nonlocal now
                    now = end + offset
                    return body

                post.getresponse.side_effect = receive_headers
                response.read.side_effect = receive_body
                with patch.object(load, "EdgeConnection", side_effect=[get, post]), patch.object(
                    load.time, "time_ns", side_effect=lambda: now
                ):
                    result = self.edge.register(email, None)
                self.assertEqual(result["outcome"], "registered")
                attempts[-1] = dict(result, slot=slot)
                report = load.merge_reports(reports)
                self.assertEqual(report["registered_after_window"], int(offset >= 0))
                self.assertEqual(len(report["registrations"]), PLAN.slot_count - int(offset >= 0))
                self.assertEqual(result["response_received_at_unix_ns"], end + offset)

    def test_truncated_content_length_does_not_confirm_valid_json_prefix(self):
        get = stub_connection(reply({"csrfToken": "csrf"}, "kaname_form=form; Secure"))
        body = json.dumps({"user": {"id": USER, "email": EMAIL},
                           "session": {"assuranceLevel": "1", "emailVerified": False}}).encode()
        wire = (b"HTTP/1.1 200 OK\r\n"
                b"Set-Cookie: kaname_session=session; Secure\r\n"
                b"Set-Cookie: kaname_form=next; Secure\r\n"
                + f"Content-Length: {len(body) + 1}\r\n\r\n".encode("ascii") + body)
        sock = Mock()
        sock.makefile.return_value = BytesIO(wire)
        response = HTTPResponse(sock, method="POST")
        response.begin()
        post = stub_connection(response)
        with patch.object(load, "EdgeConnection", side_effect=[get, post]):
            result = self.edge.register(EMAIL, USER)
        self.assertEqual(result["outcome"], "transport_error")
        self.assertEqual((result["phase"], result["stage"], result["reason"]),
                         ("register", "response_body", "incomplete_response"))

    def test_does_not_attempt_registration_without_a_secure_form_cookie(self):
        get = stub_connection(reply({"csrfToken": "private-csrf"}, "kaname_form=private-form"))
        with patch.object(load, "EdgeConnection", return_value=get) as factory:
            self.assertEqual(self.edge.register(EMAIL, None), {"outcome": "invalid_csrf"})
        factory.assert_called_once()

    def test_registration_refusal_discards_the_response_body(self):
        response = reply({"details": [{"reason": "REGISTRATION_REFUSED"}], "message": "private-data"}, status=400)
        with patch.object(self.edge, "ask", side_effect=[
            (200, headers("kaname_form=form; Secure"), b'{"csrfToken":"csrf"}', 1, 2),
            (response.status, response.headers, response.read(), 3, 4),
        ]):
            result = self.edge.register(EMAIL, None)
        self.assertEqual(result, {"phase": "register", "status": 400, "outcome": "registration_refused"})


    def test_known_http_failure_survives_incomplete_body_and_close_errors(self):
        for status, fault in ((400, "eof"), (400, "read"), (400, "close"),
                              (500, "exit"), (503, "close")):
            with self.subTest(status=status, fault=fault):
                get = stub_connection(reply({"csrfToken": "csrf"}, "kaname_form=form; Secure"))
                response = reply({"details": [{"reason": "REGISTRATION_REFUSED"}]}, status=status)
                post = stub_connection(response)
                if fault == "eof":
                    response.length = 1
                elif fault == "read":
                    response.read.side_effect = TimeoutError("private")
                elif fault == "exit":
                    response.__exit__.side_effect = ConnectionResetError("private")
                else:
                    post.close.side_effect = RemoteDisconnected("private")
                with patch.object(load, "EdgeConnection", side_effect=[get, post]):
                    result = self.edge.register(EMAIL, None)
                outcome = "registration_refused" if (status, fault) == (400, "close") else "unexpected_http"
                self.assertEqual(result, {"phase": "register", "status": status, "outcome": outcome})
                post.close.assert_called_once()

    def test_get_timeout_before_headers_never_starts_post(self):
        get = stub_connection(None)
        get.getresponse.side_effect = TimeoutError("private-error")
        with patch.object(load, "EdgeConnection", return_value=get) as factory, patch.object(
            load.time, "monotonic_ns", side_effect=[100, 100 + 4 * load.SECOND]
        ):
            result = self.edge.register(EMAIL, None)
        self.assertEqual((result["outcome"], result["phase"], result["stage"], result["reason"]),
                         ("transport_error", "csrf", "response_headers", "timeout"))
        self.assertEqual(result["phase_elapsed_ns"], 4 * load.SECOND)
        self.assertNotIn("private-error", json.dumps(result))
        factory.assert_called_once()
        get.request.assert_called_once()
        get.close.assert_called_once()

    def test_post_transport_errors_keep_stage_and_never_repeat_the_request(self):
        for operation, error, stage, reason in (
            ("request", ConnectionResetError(errno.ECONNRESET, "private"), "send_request", "connection_reset"),
            ("getresponse", RemoteDisconnected("private"), "response_headers", "disconnected"),
            ("read", IncompleteRead(b"private"), "response_body", "incomplete_response"),
        ):
            with self.subTest(stage=stage):
                get = stub_connection(reply({"csrfToken": "private-csrf"}, "kaname_form=private-form; Secure"))
                response = reply({})
                post = stub_connection(response)
                getattr(response if operation == "read" else post, operation).side_effect = error
                with patch.object(load, "EdgeConnection", side_effect=[get, post]) as factory, patch.object(
                    load.time, "monotonic_ns", side_effect=[100, 200, 350]
                ):
                    result = self.edge.register(EMAIL, USER)
                self.assertEqual((result["outcome"], result["phase"], result["stage"], result["reason"]),
                                 ("transport_error", "register", stage, reason))
                self.assertEqual(result["phase_elapsed_ns"], 150)
                self.assertTrue(result["invited"])
                self.assertNotIn("private", json.dumps(result))
                self.assertEqual(factory.call_count, 2)
                post.request.assert_called_once()
                post.close.assert_called_once()

    def test_http_error_classification_on_csrf_and_registration(self):
        for phase in ("csrf", "register"):
            for status, code, outcome in (
                (500, 13, "unexpected_http"),
                (503, 14, "unexpected_http"),
                (501, 12, "unexpected_http"),
                (408, None, "transient_http"),
                (502, None, "transient_http"),
                (504, None, "transient_http"),
            ):
                with self.subTest(phase=phase, status=status):
                    response = reply({"code": code, "message": "private", "details": []}, status=status)
                    response.read.side_effect = TimeoutError("private")
                    failure = stub_connection(response)
                    connections = [failure]
                    if phase == "register":
                        csrf = stub_connection(reply({"csrfToken": "csrf"}, "kaname_form=form; Secure"))
                        connections.insert(0, csrf)
                    with patch.object(load, "EdgeConnection", side_effect=connections) as connect:
                        result = self.edge.register(EMAIL, None)
                    self.assertEqual(result, {"phase": phase, "status": status, "outcome": outcome})
                    self.assertEqual(connect.call_count, len(connections))
                    failure.request.assert_called_once()
                    response.read.assert_not_called()

    def test_alternate_transport_keeps_the_original_failure_shape(self):
        with patch.object(self.edge, "ask", side_effect=TimeoutError("private")):
            self.assertEqual(self.edge.register(EMAIL, None), {"outcome": "transport_error", "phase": "csrf"})

    def test_cnpg_failover_transport_keeps_its_application_unavailability_outcome(self):
        edge = load.PublicEdge(f"https://{load.EDGE_NAME}", load.EDGE_DNS, None, timeout=20)
        with patch.object(edge, "ask", return_value=(503, headers(), b"", 1, 2)):
            self.assertEqual(edge.register(EMAIL, None),
                             {"phase": "csrf", "status": 503, "outcome": "transient_http"})

    def test_connect_and_certificate_errors_keep_distinct_stages_and_verdicts(self):
        dns_failure = load.socket.gaierror(load.socket.EAI_AGAIN, "private host")
        with patch.object(load.socket, "create_connection", side_effect=dns_failure):
            dns = self.edge.register(EMAIL, None)
        self.assertEqual((dns["outcome"], dns["phase"], dns["stage"], dns["reason"]),
                         ("transport_error", "csrf", "connect", "dns"))
        sock = Mock()
        with patch.object(load.socket, "create_connection", return_value=sock), patch.object(
            self.edge.context, "wrap_socket", side_effect=ssl.SSLCertVerificationError("private certificate")
        ):
            tls = self.edge.register(EMAIL, None)
        self.assertEqual((tls["outcome"], tls["phase"], tls["stage"], tls["reason"]),
                         ("tls_error", "csrf", "tls_handshake", "tls_certificate"))
        sock.close.assert_called_once()


class WorkerTests(unittest.TestCase):
    def test_schedule_respects_a_real_source_budget(self):
        self.assertEqual(PLAN.slot_count, 450)
        self.assertLessEqual(max(len(PLAN.slots(index)) for index in range(12)), 38)
        with self.assertRaisesRegex(load.EvidenceError, "more registration sources"):
            load.Plan(PLAN.run_id, PLAN.start_at_unix_ns, 900, 2, 11)
        with self.assertRaisesRegex(load.EvidenceError, "at least 900 seconds"):
            load.Plan(PLAN.run_id, PLAN.start_at_unix_ns, 899, 2, 12)

    def test_retry_after_skips_slots_without_bursting_or_changing_sources(self):
        edge = Mock(source_ip="10.244.0.12")
        edge.register.side_effect = [
            {"outcome": "rate_limited", "retry_after": "50"},
            {"outcome": "registration_refused"},
        ]
        clock = PLAN.start_at_unix_ns

        def wait_until(scheduled_at):
            nonlocal clock
            clock = scheduled_at
            return clock

        with patch.object(load, "wait_for_slot", side_effect=wait_until):
            with patch.object(load.time, "time_ns", side_effect=lambda: clock):
                result = load.run_worker(PLAN, 0, edge, {36: USER})
        self.assertEqual([row["outcome"] for row in result["attempts"]],
                         ["rate_limited", "retry_after", "retry_after", "registration_refused"])
        self.assertEqual(edge.register.call_args_list[0].args, (EMAIL, None))
        self.assertEqual(edge.register.call_args_list[1].args, (f"binding-reg-{PLAN.run_id}-36@{load.EDGE_NAME}", USER))
        self.assertNotIn("retry_after", result["attempts"][0])

    def test_invite_slots_are_unique_and_belong_to_the_plan(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "invitations.json"
            path.write_text(json.dumps({"0": USER, "444": OTHER_USER}))
            self.assertEqual(load.read_invitations(path, PLAN), {0: USER, 444: OTHER_USER})
            path.write_text(json.dumps({"0": USER, "21": USER}))
            with self.assertRaisesRegex(load.EvidenceError, "reuses"):
                load.read_invitations(path, PLAN)
            path.write_text(json.dumps({"450": USER}))
            with self.assertRaisesRegex(load.EvidenceError, "invalid registration slot"):
                load.read_invitations(path, PLAN)


class EvidenceTests(unittest.TestCase):
    def confirmed_slots(self):
        workers = load_reports()
        start, end = PLAN.start_at_unix_ns, PLAN.end_at_unix_ns
        proof = dict(schema=1, boot_id="12345678-aaaa-4444-bbbb-123456789abc",
                     armed_at_ns=start-5000, checked_at_ns=end+5000,
                     before=[start-3000, start-2000, start-1000], after=[end+1000, end+2000, end+3000])
        receipts = []
        for worker in workers:
            worker["boot_id"] = proof["boot_id"]
            for row in worker["attempts"]:
                row["invited"] = row["slot"] % 15 != 0
                receipts.append({"slot": row["slot"], "user_id": row["user_id"], "invited": row["invited"],
                                 "before_commit_ns": row["post_started_at_unix_ns"] + 50_002_000})
        return workers, proof, sorted(receipts, key=lambda item: item["slot"])

    def merge_command(self, workers, *, clock=None, receipts=None, replacement=None):
        with TemporaryDirectory() as directory:
            work = Path(directory)
            shards = []
            for worker in workers:
                shard = work / f'shard-{worker["worker_index"]}.json'
                shard.write_text(json.dumps(worker))
                shards.append(str(shard))
            merged, stderr = work / "merged", StringIO()
            args = ["registrations", "merge", "--input", *shards, "--report", str(merged)]
            for name, payload in (("clock", clock), ("receipts", receipts), ("binding-recovery.json", replacement)):
                if payload is not None:
                    (work / name).write_text(json.dumps(payload))
            if clock is not None:
                args.extend(("--clock", str(work / "clock"), "--receipts", str(work / "receipts")))
            with patch.object(sys, "argv", args), redirect_stderr(stderr):
                code = load.main()
            report = json.loads(merged.read_text()) if merged.exists() else None
            return code, report, stderr.getvalue()

    def test_database_lower_bound_keeps_http_timing_and_does_not_count_a_lost_response(self):
        workers, proof, receipts = self.confirmed_slots()
        workers[1]["attempts"][0] = {"slot": 1, "outcome": "transport_error"}
        second = workers[2]["attempts"][0]
        second["response_received_at_unix_ns"] = PLAN.start_at_unix_ns + 5_149_999_999
        self.assertFalse(load.merge_reports(workers)["passed"])
        refined = load.merge_reports(workers, clock=proof, receipts=receipts)
        self.assertTrue(refined["passed"])
        self.assertEqual(refined["commit_observation"], {
            "http_only_bound_ns": 5_049_999_999, "matched": 449, "uncredited": 1, "uncertainty_ns": 2000,
        })
        self.assertEqual(refined["max_commit_gap_upper_bound_ns"], 4_999_999_999)
        self.assertEqual((refined["fresh_registered"], refined["invited_registered"]), (30, 419))
        self.assertNotIn(1, [row["slot"] for row in refined["registrations"]])
        second["response_received_at_unix_ns"] += 1
        failed = load.merge_reports(workers, clock=proof, receipts=receipts)
        self.assertFalse(failed["passed"])
        summary = load.failure_summary(failed)
        self.assertEqual(summary["max_commit_gap_upper_bound_ns"], 5_000_000_000)
        self.assertEqual(summary["outcomes"]["transport_error"], 1)
        self.assertNotIn(proof["boot_id"], json.dumps(summary))
        self.assertNotIn("usr", json.dumps(summary))

    def test_database_receipts_preserve_both_edges_even_with_late_replies(self):
        workers, proof, receipts = self.confirmed_slots()
        for slot in [0, 1, 2, 447, 448, 449]:
            workers[slot % 12]["attempts"][slot // 12]["response_received_at_unix_ns"] = PLAN.end_at_unix_ns
        result = load.merge_reports(workers, clock=proof, receipts=receipts)
        self.assertFalse(result["passed"])
        self.assertEqual(result["registered_after_window"], 6)
        self.assertEqual(result["commit_observation"]["uncredited"], 6)
        self.assertEqual((result["start_bound_ns"], result["end_bound_ns"]), (6_250_000_000, 7_850_000_000))
        self.assertEqual(load.failure_summary(result)["intervals_at_or_over_limit"], 2)

    def test_reordered_confirmations_keep_the_latest_proved_lower_bound(self):
        workers, proof, receipts = self.confirmed_slots()
        workers[0]["attempts"][0]["response_received_at_unix_ns"] = PLAN.start_at_unix_ns + 3_100_000_000
        result = load.merge_reports(workers, clock=proof, receipts=receipts)
        self.assertTrue(result["passed"])
        self.assertEqual([row["slot"] for row in result["registrations"][:3]], [1, 0, 2])
        self.assertEqual(result["max_commit_gap_upper_bound_ns"], 2_250_000_000)

    def test_missing_mismatched_and_out_of_request_receipts_are_rejected(self):
        workers, proof, receipts = self.confirmed_slots()
        first = receipts[0]
        for changed in (receipts[1:], receipts + [first], [first | {"user_id": "usr"+"c"*17}] + receipts[1:],
                        [first | {"before_commit_ns": PLAN.start_at_unix_ns}] + receipts[1:],
                        [first | {"before_commit_ns": PLAN.start_at_unix_ns + load.SECOND}] + receipts[1:]):
            with self.assertRaises((ValueError, load.EvidenceError)):
                load.merge_reports(workers, clock=proof, receipts=changed)
        workers[3]["boot_id"] = "different"
        with self.assertRaises(load.EvidenceError):
            load.merge_reports(workers, clock=proof, receipts=receipts)

    def test_failed_window_prints_only_aggregate_bounds_including_edges(self):
        reports = load_reports()
        for slot in (0, 1, 2, 90, 91, 447, 448, 449):
            worker = reports[slot % PLAN.worker_count]
            worker["attempts"][slot // PLAN.worker_count] = {"slot": slot, "outcome": "transport_error"}
        report = load.merge_reports(reports)
        self.assertFalse(report["passed"])
        report["counts"]["private"] = "forbidden"
        summary = load.failure_summary(report)
        self.assertEqual(summary["intervals_at_or_over_limit"], 3)
        self.assertEqual(summary["start_bound_ns"], 6_250_000_000)
        self.assertEqual(summary["end_bound_ns"], 7_900_000_000)
        self.assertEqual(summary["max_commit_gap_upper_bound_ns"], 7_900_000_000)
        self.assertEqual(summary["max_commit_gap_lower_bound_ns"], 7_750_000_000)
        self.assertEqual(summary["worst_bound_ack_gap_ns"], 7_750_000_000)
        self.assertEqual(summary["worst_bound_previous_uncertainty_ns"], 150_000_000)
        self.assertEqual(summary["ack_gaps_at_or_over_limit"], 3)
        self.assertEqual(summary["over_limit_ending_with_fresh"], 2)
        self.assertEqual(summary["over_limit_ending_with_invited"], 0)
        self.assertEqual(summary["outcomes"]["transport_error"], 8)
        self.assertEqual(summary["outcomes"]["registered"], 442)
        self.assertEqual(set(summary["outcomes"]), load.OUTCOMES)
        self.assertTrue(all(type(v) is int for k,v in summary.items() if k not in {"outcomes", "post_to_ack_ns"}))
        for marker in ("usr", PLAN.run_id, "10.244.", "forbidden", "worker_index", "user_id"):
            self.assertNotIn(marker, json.dumps(summary))

    def test_passed_continuity_prints_mix_outcomes_and_post_latency_before_final_checks(self):
        workers, clock, receipts = self.confirmed_slots()
        attempts = {row["slot"]: row for worker in workers for row in worker["attempts"]}
        for slot, outcome in {
            15: {"outcome": "transport_error", "reason": "timeout", "phase": "private-phase"},
            30: {"outcome": "transient_http", "status": 502, "body": "private-body"},
            45: {"outcome": "rate_limited", "status": 429},
            61: {"outcome": "transient_http", "status": 408},
            64: {"outcome": "transient_http", "status": 504},
        }.items():
            attempts[slot].clear()
            attempts[slot].update(slot=slot, **outcome)
        for slot, elapsed_ms in {60: 500, 75: 900, 90: 1200, 101: 200, 102: 300, 103: 400, 104: 500, 106: 900}.items():
            row = attempts[slot]
            row["response_received_at_unix_ns"] = row["post_started_at_unix_ns"] + elapsed_ms * 1_000_000
        attempts[449]["response_received_at_unix_ns"] = PLAN.end_at_unix_ns
        receipts = [row for row in receipts if row["slot"] not in (30, 45, 61, 64)]

        code, report, stderr = self.merge_command(workers, clock=clock, receipts=receipts)
        self.assertEqual(code, 0)
        self.assertEqual(report, load.merge_reports(workers, clock=clock, receipts=receipts))
        self.assertNotIn("post_to_ack_ns", report)
        prefix = "Registration window continuity passed "
        self.assertTrue(stderr.startswith(prefix))
        self.assertEqual(len(stderr.splitlines()), 1)
        summary = json.loads(stderr.removeprefix(prefix))
        self.assertEqual(summary["duration_seconds"], 900)
        self.assertEqual(summary["planned_slots"], 450)
        self.assertEqual((summary["fresh_registered"], summary["invited_registered"]), (27, 417))
        self.assertEqual((summary["matched"], summary["uncredited"], summary["registered_after_window"]), (444, 2, 1))
        self.assertEqual(summary["max_commit_gap_upper_bound_ns"], 4_100_000_000)
        self.assertEqual(summary["intervals_at_or_over_limit"], 0)
        self.assertEqual(summary["transport_timeouts"], 1)
        self.assertEqual(summary["http_rejections"], {"408": 1, "429": 1, "502": 1, "504": 1})
        self.assertEqual({key: value for key, value in summary["outcomes"].items() if value},
                         {"registered": 445, "rate_limited": 1, "transient_http": 3, "transport_error": 1})
        self.assertEqual(summary["post_to_ack_ns"], {
            "fresh": {"count": 27, "p50": 150_000_000, "p95": 900_000_000, "p99": 1_200_000_000,
                      "max": 1_200_000_000},
            "invited": {"count": 417, "p50": 150_000_000, "p95": 150_000_000, "p99": 200_000_000,
                        "max": 900_000_000},
        })
        for marker in ("private-", "usr", PLAN.run_id, "10.244.", "user_id", "worker_index", '"slot"',
                       str(PLAN.start_at_unix_ns), str(PLAN.end_at_unix_ns), clock["boot_id"]):
            self.assertNotIn(marker, stderr)

    def test_passed_continuity_reports_empty_fresh_group_without_latency_values(self):
        workers, clock, receipts = self.confirmed_slots()
        for worker in workers:
            worker["attempts"] = [row if row["invited"] else {"slot": row["slot"], "outcome": "transport_error"}
                                  for row in worker["attempts"]]
        code, _, stderr = self.merge_command(workers, clock=clock, receipts=receipts)
        self.assertEqual(code, 0)
        summary = json.loads(stderr.removeprefix("Registration window continuity passed "))
        self.assertEqual(summary["post_to_ack_ns"]["fresh"], {"count": 0})
        self.assertEqual(summary["post_to_ack_ns"]["invited"]["count"], 420)

    def test_passed_continuity_summary_requires_transaction_evidence(self):
        workers, clock, receipts = self.confirmed_slots()
        code, report, stderr = self.merge_command(workers)
        self.assertEqual(code, 0)
        self.assertTrue(report["passed"])
        self.assertEqual(stderr, "")
        code, report, stderr = self.merge_command(workers, clock=clock, receipts=receipts[1:])
        self.assertEqual(code, 1)
        self.assertIsNone(report)
        self.assertEqual(stderr, "A confirmed registration has no matching transaction receipt\n")

    def test_failed_merge_emits_aggregated_timing_and_replacement_overlap(self):
        workers, clock, receipts = self.confirmed_slots()
        start = PLAN.start_at_unix_ns

        def set_attempt(slot, **values):
            workers[slot % PLAN.worker_count]["attempts"][slot // PLAN.worker_count] = {"slot": slot, **values}

        set_attempt(0, outcome="transport_error", phase="register", stage="response_headers", reason="timeout",
                    invited=False, phase_started_at_unix_ns=start + 100_000_000, phase_elapsed_ns=4 * load.SECOND)
        for slot in (1, 2):
            set_attempt(slot, outcome="transport_error", phase="csrf", stage="connect", reason="dns", invited=True,
                        phase_started_at_unix_ns=PLAN.slot_at(slot) + 100_000_000, phase_elapsed_ns=100_000_000)
        set_attempt(31, outcome="transport_error", phase="private-phase", stage={"private-stage": 1},
                    reason="private-reason", phase_elapsed_ns="private-time")
        set_attempt(32, outcome="transient_http", status=502, body="private-body")
        for slot in (447, 448, 449):
            workers[slot % PLAN.worker_count]["attempts"][-1]["response_received_at_unix_ns"] = PLAN.end_at_unix_ns
        receipts = [row for row in receipts if row["slot"] not in (1, 2, 31, 32)]
        replacement = {"recovered": True, "delete_started_at_ns": start + load.SECOND,
                       "delete_returned_at_ns": start + 2 * load.SECOND, "ready_at_ns": start + 5 * load.SECOND,
                       "recovery_seconds": 2, "lost": "private-pod"}

        code, report, stderr = self.merge_command(workers, clock=clock, receipts=receipts, replacement=replacement)
        self.assertEqual(code, 1)
        self.assertEqual(report, load.merge_reports(workers, clock=clock, receipts=receipts))
        self.assertNotIn("transport_failures", report)

        summary = json.loads(stderr.removeprefix("Registration window failed "))
        self.assertEqual(summary["intervals_at_or_over_limit"], 3)
        self.assertEqual(summary["outcomes"]["transport_error"], 4)
        self.assertEqual(summary["post_to_ack_ns"], {
            "fresh": {"count": 29, "p50": 150_000_000, "p95": 150_000_000, "p99": 150_000_000,
                      "max": 150_000_000},
            "invited": {"count": 413, "p50": 150_000_000, "p95": 150_000_000, "p99": 150_000_000,
                        "max": 150_000_000},
        })
        self.assertEqual(summary["by_window_minute"], [
            {"start_offset_seconds": 0, "slot_outcomes": {"transport_error": 3},
             "commit_bounds_at_or_over_limit": 1, "ack_gaps_at_or_over_limit": 1},
            {"start_offset_seconds": 60, "slot_outcomes": {"transport_error": 1, "transient_http": 1},
             "commit_bounds_at_or_over_limit": 1, "ack_gaps_at_or_over_limit": 1},
            {"start_offset_seconds": 840, "slot_outcomes": {"registered_after_window": 3},
             "commit_bounds_at_or_over_limit": 1, "ack_gaps_at_or_over_limit": 1},
        ])
        csrf, post, unknown = summary["transport_failures"]
        self.assertEqual((csrf["phase"], csrf["count"], csrf["timed"], csrf["invited"], csrf["with_commit_receipt"]),
                         ("csrf", 2, 2, 2, 0))
        self.assertEqual((post["phase"], post["stage"], post["reason"], post["with_commit_receipt"]),
                         ("register", "response_headers", "timeout", 1))
        self.assertEqual((post["fresh"], post["min_phase_elapsed_ns"], post["max_phase_elapsed_ns"]),
                         (1, 4 * load.SECOND, 4 * load.SECOND))
        self.assertEqual((unknown["phase"], unknown["stage"], unknown["reason"], unknown["timed"]),
                         ("unknown", "unknown", "unknown", 0))
        overlap = summary["replacement_overlap"]
        self.assertEqual(overlap["handoff_ack_offset_ns"], 3 * load.SECOND)
        self.assertEqual(overlap["transport_failures"],
                         {"before_delete": 0, "overlaps_replacement": 3, "after_ready": 0, "timing_unknown": 1,
                          "overlaps_handoff_ack": 1})
        self.assertEqual(overlap["threshold_intervals"],
                         {"before_delete": 0, "overlaps_replacement": 1, "after_ready": 2, "timing_unknown": 0,
                          "overlaps_handoff_ack": 1})
        for marker in ("private-", "usr", PLAN.run_id, "10.244.", "user_id", "worker_index", '"slot"',
                       str(start), clock["boot_id"]):
            self.assertNotIn(marker, stderr)

    def test_unavailable_replacement_preserves_legacy_transport_counts(self):
        workers = load_reports()
        workers[0]["attempts"][0] = {"slot": 0, "outcome": "transport_error", "phase": "csrf"}
        report = load.merge_reports(workers)
        summary = load.failure_summary(report, workers=workers, recovery={"recovered": True})
        self.assertNotIn("replacement_overlap", summary)
        self.assertEqual(summary["transport_failures"], [
            {"outcome": "transport_error", "phase": "csrf", "stage": "unknown", "reason": "unknown",
             "count": 1, "timed": 0, "fresh": 0, "invited": 0},
        ])

    def test_complete_mixed_15_minute_schedule(self):
        report = load.merge_reports(load_reports())
        self.assertTrue(report["passed"])
        self.assertEqual(report["fresh_registered"], 449)
        self.assertEqual(report["invited_registered"], 1)
        self.assertEqual(report["planned_slots"], 450)
        self.assertEqual(report["end_at_unix_ns"] - report["start_at_unix_ns"], 900 * load.SECOND)
        self.assertEqual(report["max_commit_gap_upper_bound_ns"], 2_150_000_000)

    def test_one_failed_slot_with_short_responses_keeps_the_five_second_bound(self):
        reports = load_reports()
        reports[7]["attempts"][0] = {"slot": 7, "outcome": "transient_http", "status": 502}
        report = load.merge_reports(reports)
        self.assertTrue(report["passed"])
        self.assertEqual(report["max_commit_gap_upper_bound_ns"], 4_150_000_000)
        self.assertEqual(report["counts"]["transient_http"], 1)

    def test_merge_rejects_non_proxy_status_reported_as_transient(self):
        for status in (500, 501, 503, 505, None, "502", 502.0):
            with self.subTest(status=status):
                reports = load_reports()
                reports[7]["attempts"][0] = {"slot": 7, "outcome": "transient_http", "status": status}
                with self.assertRaisesRegex(load.EvidenceError, "invalid transient HTTP status"):
                    load.merge_reports(reports)

    def test_http_status_cannot_be_hidden_under_a_nonfatal_outcome(self):
        for status in (500, 503):
            for outcome in load.OUTCOMES - load.FATAL - {"transient_http"}:
                with self.subTest(status=status, outcome=outcome):
                    reports = load_reports()
                    reports[7]["attempts"][0].update(outcome=outcome, status=status)
                    with self.assertRaises(load.EvidenceError):
                        load.merge_reports(reports)

    def test_only_429_is_a_rate_limit_response(self):
        reports = load_reports()
        row = reports[7]["attempts"][0] = {"slot": 7, "outcome": "rate_limited", "status": 429}
        self.assertTrue(load.merge_reports(reports)["passed"])
        for status in (None, 429.0, "429", 400, 502):
            with self.subTest(status=status):
                row["status"] = status
                with self.assertRaises(load.EvidenceError):
                    load.merge_reports(reports)

    def test_exact_five_second_commit_bound_fails_even_when_ack_gap_is_shorter(self):
        reports = load_reports()
        reports[1]["attempts"][0] = {"slot": 1, "outcome": "transient_http", "status": 502}
        reports[2]["attempts"][0]["response_received_at_unix_ns"] = PLAN.start_at_unix_ns + 5_100_000_000
        report = load.merge_reports(reports)
        self.assertFalse(report["passed"])
        self.assertEqual(report["max_commit_gap_upper_bound_ns"], 5 * load.SECOND)
        summary = load.failure_summary(report)
        self.assertEqual(summary["ack_gaps_at_or_over_limit"], 0)
        self.assertEqual(summary["worst_bound_ack_gap_ns"], 4_850_000_000)
        self.assertEqual(summary["worst_bound_previous_uncertainty_ns"], 150_000_000)
        self.assertEqual(summary["max_commit_gap_lower_bound_ns"], 3_850_000_000)
        self.assertEqual(summary["over_limit_ending_with_fresh"], 1)
        self.assertEqual(summary["over_limit_ending_with_invited"], 0)
        self.assertEqual(summary["max_post_to_ack_ns"], load.SECOND)
        self.assertEqual(summary["max_slot_to_post_ns"], 100_000_000)

    def test_gap_diagnostics_handle_out_of_order_responses_and_late_submissions(self):
        reports = load_reports()
        # Slot 8 returns after 9. A missing slot 10 and delayed POST 11
        # leave a gap starting at the send of 9, not the older send of 8.
        reports[8]["attempts"][0]["response_received_at_unix_ns"] = PLAN.start_at_unix_ns + 19 * load.SECOND
        reports[10]["attempts"][0] = {"slot": 10, "outcome": "transport_error"}
        reports[11]["attempts"][0].update(post_started_at_unix_ns=PLAN.start_at_unix_ns + 23 * load.SECOND,
                                           response_received_at_unix_ns=PLAN.start_at_unix_ns + 23_500_000_000)
        report = load.merge_reports(reports)
        self.assertFalse(report["passed"])
        summary = load.failure_summary(report)
        self.assertEqual(summary["over_limit_ending_with_invited"], 1)
        self.assertEqual(summary["max_slot_to_post_ns"], load.SECOND)
        self.assertEqual(summary["max_post_to_ack_ns"], 2_900_000_000)
        self.assertEqual(summary["max_commit_gap_upper_bound_ns"], 5_400_000_000)
        self.assertEqual(summary["max_commit_gap_lower_bound_ns"], 4 * load.SECOND)
        self.assertEqual(summary["worst_bound_ack_gap_ns"], 4_500_000_000)
        self.assertEqual(summary["worst_bound_previous_uncertainty_ns"], 900_000_000)
        with self.assertRaises(load.EvidenceError):
            load.failure_summary(dict(report, intervals_at_or_over_limit=0))

    def test_empty_window_has_one_gap_covering_both_edges(self):
        reports = load_reports()
        for worker in reports:
            worker["attempts"] = [dict(slot=row["slot"], outcome="transport_error") for row in worker["attempts"]]
        report = load.merge_reports(reports)
        self.assertFalse(report["passed"])
        summary = load.failure_summary(report)
        self.assertEqual(summary["max_commit_gap_lower_bound_ns"], 900 * load.SECOND)
        self.assertEqual(summary["max_commit_gap_upper_bound_ns"], 900 * load.SECOND)
        self.assertEqual(summary["ack_gaps_at_or_over_limit"], 1)
        self.assertEqual(summary["worst_bound_previous_uncertainty_ns"], 0)
        self.assertNotIn("max_slot_to_post_ns", summary)
        self.assertNotIn("max_post_to_ack_ns", summary)
        self.assertEqual(summary["post_to_ack_ns"], {"fresh": {"count": 0}, "invited": {"count": 0}})

    def test_checks_both_window_boundaries_and_ignores_acknowledgement_after_end(self):
        reports = load_reports()
        for slot in (0, 1, 2):
            reports[slot]["attempts"][0] = {"slot": slot, "outcome": "transport_error"}
        report = load.merge_reports(reports)
        self.assertFalse(report["passed"])
        self.assertEqual(report["max_commit_gap_upper_bound_ns"], 6_250_000_000)
        reports = load_reports()
        for slot in (447, 448, 449):
            reports[slot % 12]["attempts"][-1]["response_received_at_unix_ns"] = PLAN.end_at_unix_ns + load.SECOND
        report = load.merge_reports(reports)
        self.assertFalse(report["passed"])
        self.assertEqual(report["registered_after_window"], 3)
        self.assertEqual(report["max_commit_gap_upper_bound_ns"], 7_900_000_000)

    def test_right_window_edge_rejects_exactly_five_seconds_across_workers(self):
        for since_last_send_ns in (load.MAX_GAP_NS - 1, load.MAX_GAP_NS):
            with self.subTest(since_last_send_ns=since_last_send_ns):
                reports = load_reports()
                end = PLAN.end_at_unix_ns
                reports[3]["attempts"][-1].update(post_started_at_unix_ns=end - since_last_send_ns,
                                                  response_received_at_unix_ns=end - 4_750_000_000)
                for index in (4, 5):
                    last_slot = reports[index]["attempts"][-1]["slot"]
                    reports[index]["attempts"][-1] = {"slot": last_slot, "outcome": "transport_error"}
                report = load.merge_reports(reports)
                self.assertEqual(report["registrations"][-1]["slot"], 447)
                self.assertEqual(report["end_bound_ns"], since_last_send_ns)
                self.assertEqual(report["max_commit_gap_upper_bound_ns"], since_last_send_ns)
                self.assertEqual(report["passed"], since_last_send_ns < load.MAX_GAP_NS)

    def test_fatal_response_fails_even_when_other_workers_cover_the_gap(self):
        for rejection in (
            {"outcome": "invalid_registration"},
            {"outcome": "unexpected_http", "phase": "csrf", "status": 503},
            {"outcome": "unexpected_http", "phase": "register", "status": 500},
        ):
            with self.subTest(outcome=rejection["outcome"], status=rejection.get("status")):
                reports = load_reports()
                reports[11]["attempts"][-1] = {"slot": 443, **rejection}
                report = load.merge_reports(reports)
                self.assertLess(report["max_commit_gap_upper_bound_ns"], 5 * load.SECOND)
                self.assertFalse(report["passed"])

    def test_rejects_shared_sources_incomplete_reports_duplicate_users_and_clock_skew(self):
        baseline = load_reports()
        for name, pattern, alter in (
            ("source", "shared a client IP", lambda reports: reports[1].update(source_ip=reports[0]["source_ip"])),
            ("missing worker", "worker report is missing", lambda reports: reports.pop()),
            ("missing slot", "did not complete", lambda reports: reports[0]["attempts"].pop()),
            ("clock drift", "clock changed", lambda reports: reports[0].update(clock_drift_ns=load.SECOND)),
            ("duplicate user", "repeated user ID", lambda reports: reports[1]["attempts"][0].update(
                user_id=reports[0]["attempts"][0]["user_id"])),
        ):
            with self.subTest(name=name):
                reports = deepcopy(baseline)
                alter(reports)
                with self.assertRaisesRegex(load.EvidenceError, pattern):
                    load.merge_reports(reports)


if __name__ == "__main__":
    unittest.main()
