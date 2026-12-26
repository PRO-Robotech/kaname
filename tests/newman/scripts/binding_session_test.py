#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Check AA-07 and AA-08 topology, API outcomes and evidence."""

from importlib.util import module_from_spec, spec_from_file_location
import json
from itertools import cycle
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from urllib.parse import parse_qs, urlencode, urlsplit

sys.dont_write_bytecode = True
entry = Path(__file__).resolve().parents[3] / "operator" / "test" / "kind" / "session-active.py"
spec = spec_from_file_location("session_active", entry)
active = module_from_spec(spec)
spec.loader.exec_module(active)
journey = active.journey
access = active.access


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
                                       "replacements", "access", "registration", "recovery"})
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
