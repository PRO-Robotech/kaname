#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Check that AA-08 refuses ambiguous topology and unexpected ceremony results."""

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
        return receipt

    def test_public_report_contains_only_approved_fields(self):
        report = self.complete().finish()
        self.assertEqual(set(report), {"schema", "revision", "replicas", "restored_replicas", "phases", "replacements"})
        self.assertEqual(report["replacements"], [{"removed": "A", "replacement": "A2"},
                                                   {"removed": "B", "replacement": "B2"}])
        for phase in report["phases"]:
            self.assertEqual(set(phase), {"phase", "status", "requests"})
            count, pods = active.PHASES[phase["phase"]]
            self.assertEqual(phase["status"], "passed")
            self.assertEqual(sum(request["count"] for request in phase["requests"]), count)
            self.assertEqual({request["pod"] for request in phase["requests"]}, pods)
            self.assertTrue(all(set(request) == {"pod", "http", "count"} for request in phase["requests"]))

    def test_missing_phase_missing_observation_and_one_replacement_are_rejected(self):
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

    def test_rejects_missing_refusal_even_with_the_same_pods_and_request_count(self):
        for phase in active.PHASE_OUTCOMES:
            receipt = self.complete()
            observed = receipt.observations[phase]
            pod = next(alias for (alias, status) in observed if status == 401)
            observed[pod, 401] -= 1
            if observed[pod, 401] == 0:
                del observed[pod, 401]
            observed[pod, 200] += 1
            with self.subTest(phase=phase), self.assertRaises(journey.Failed):
                receipt.finish()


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
