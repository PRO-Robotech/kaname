# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location(
    "stand_presentation_check", Path(__file__).with_name("stand-presentation-check.py")
)
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)


class PresentationCheck(unittest.TestCase):
    def setUp(self):
        self.values = {
            "ownRestBaseUrl": "https://localhost:9098",
            "jwtBootstrap": "bootstrap.synthetic.signature",
            "jwtAccountAdminA": "machine.synthetic.signature",
            "jwtHumanCeremony": "human.synthetic.signature",
            "accountAId": "test-machine-account",
            "ceremonyAccountId": "test-human-account",
        }
        self.live = {}
        for bearer_key, account_key in (("jwtAccountAdminA", "accountAId"),
                                        ("jwtHumanCeremony", "ceremonyAccountId")):
            bearer, account = self.values[bearer_key], self.values[account_key]
            scoped = f"?accountId={account}"
            self.live[bearer, f"/iam/v1/accounts/{account}"] = (200, {"id": account})
            self.live[bearer, "/iam/v1/accounts"] = (200, {"accounts": [{"id": account}]})
            self.live[bearer, f"/iam/v1/projects{scoped}"] = (
                200, {"projects": [{"id": "test-project", "accountId": account}]},
            )
            self.live[bearer, f"/iam/v1/users{scoped}"] = (200, {"users": []})
            self.live[bearer, f"/iam/v1/groups{scoped}"] = (200, {"groups": []})
            self.live[bearer, f"/iam/v1/serviceAccounts{scoped}"] = (200, {"serviceAccounts": []})
            self.live[bearer, f"/iam/v1/roles{scoped}"] = (200, {"roles": [], "nextPageToken": ""})
            self.live[bearer, "/iam/v1/accessBindings"] = (200, {"accessBindings": []})
        self.machine_projects = (
            self.values["jwtAccountAdminA"], f"/iam/v1/projects?accountId={self.values['accountAId']}",
        )
        self.human_groups = (
            self.values["jwtHumanCeremony"], f"/iam/v1/groups?accountId={self.values['ceremonyAccountId']}",
        )
        self.unauthenticated = (401, {"code": 16, "message": "credential is not accepted", "details": []})
        self.unavailable = (503, {"code": 14, "message": "request not performed; try again later", "details": []})

    def probe(self, mode, responses):
        def reply(_pki, _base, bearer, path):
            answer = responses[bearer, path]
            if isinstance(answer, Exception):
                raise answer
            return answer

        output = io.StringIO()
        with patch.object(CHECK, "request", side_effect=reply) as request:
            with contextlib.redirect_stdout(output):
                result = CHECK.probe(mode, self.values, Path("."))
        for value in (*self.values.values(), "test-project", "private driver data"):
            self.assertNotIn(value, output.getvalue())
        self.assertCountEqual([call.args[2:] for call in request.call_args_list], responses.keys())
        return result

    def test_stopped_database_requires_exact_refusals_on_get_and_seven_lists_for_both_identities(self):
        folded = dict.fromkeys(self.live, self.unauthenticated)
        self.assertEqual(self.probe("folded", folded), 0)
        for wrong in [
            (200, {"groups": []}),
            (401, {**self.unauthenticated[1], "message": "private driver data"}),
            (401, {**self.unauthenticated[1], "code": "16"}),
            (401, {**self.unauthenticated[1], "details": [{"message": "private driver data"}]}),
            self.unavailable,
        ]:
            with self.subTest(wrong=wrong):
                self.assertEqual(self.probe("folded", {**folded, self.human_groups: wrong}), 1)

    def test_warm_and_recovery_require_success_for_the_same_routes_and_identities(self):
        bootstrap = (self.values["jwtBootstrap"], "/iam/v1/accounts?pageSize=1")
        self.assertEqual(self.probe("warm", {bootstrap: (200, {"accounts": []}), **self.live}), 0)
        self.assertEqual(self.probe("live", self.live), 0)
        for wrong in (self.unavailable, (200, {}), (200, {"projects": []}),
                      (200, {"projects": [{"id": ""}]}),
                      (200, self.live[self.machine_projects][1] | {"nextPageToken": 1}),
                      (200, {"projects": [{"id": "test-project", "accountId": self.values["ceremonyAccountId"]}]})):
            with self.subTest(wrong=wrong):
                self.assertEqual(self.probe("live", {**self.live, self.machine_projects: wrong}), 1)

    def test_live_requires_the_requested_account_on_get_and_list(self):
        machine, human = self.values["accountAId"], self.values["ceremonyAccountId"]
        bearer = self.values["jwtHumanCeremony"]
        for path, body in ((f"/iam/v1/accounts/{human}", {"id": machine}),
                           ("/iam/v1/accounts", {"accounts": [{"id": machine}]})):
            with self.subTest(path=path):
                self.assertEqual(self.probe("live", {**self.live, (bearer, path): (200, body)}), 1)

    def test_address_gate_uses_machine_and_exact_refusal(self):
        self.assertEqual(self.probe("address", {self.machine_projects: self.unavailable}), 0)
        wrong = (503, {**self.unavailable[1], "message": "private driver data"})
        self.assertEqual(self.probe("address", {self.machine_projects: wrong}), 1)

    def test_transport_failures_never_count_as_http_refusals(self):
        folded = dict.fromkeys(self.live, self.unauthenticated)
        for error in (OSError("private driver data"), subprocess.TimeoutExpired("private driver data", 8)):
            with self.subTest(error=type(error).__name__):
                self.assertEqual(self.probe("folded", {**folded, self.human_groups: error}), CHECK.UNMET)
                self.assertEqual(self.probe("address", {self.machine_projects: error}), CHECK.UNMET)

    def test_token_is_only_sent_on_stdin(self):
        token = self.values["jwtAccountAdminA"]
        with patch.object(
            CHECK.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, '{}\n200')
        ) as run:
            self.assertEqual(CHECK.request(Path("."), self.values["ownRestBaseUrl"], token, "/"), (200, {}))
        self.assertNotIn(token, " ".join(run.call_args.args[0]))
        self.assertIn(token, run.call_args.kwargs["input"])
        self.assertEqual(run.call_args.kwargs["timeout"], 8)

    def test_fixture_fails_closed_on_duplicate_or_unowned_listener(self):
        with tempfile.TemporaryDirectory() as temp:
            env = Path(temp) / "environment.json"
            entries = [{"key": key, "value": value} for key, value in self.values.items()]
            env.write_text(json.dumps({"values": entries}))
            self.assertEqual(CHECK.fixture(env), self.values)
            env.write_text(json.dumps({"values": entries + [entries[0]]}))
            with self.assertRaises(ValueError):
                CHECK.fixture(env)
            entries[0]["value"] = "https://localhost:9100"
            env.write_text(json.dumps({"values": entries}))
            with self.assertRaises(ValueError):
                CHECK.fixture(env)

    def test_fixture_requires_distinct_account_and_bearer_controls(self):
        with tempfile.TemporaryDirectory() as temp:
            env = Path(temp) / "environment.json"
            for name, value in (("ceremonyAccountId", self.values["accountAId"]),
                                ("jwtHumanCeremony", self.values["jwtAccountAdminA"])):
                with self.subTest(name=name):
                    values = {**self.values, name: value}
                    env.write_text(json.dumps({"values": [{"key": key, "value": val} for key, val in values.items()]}))
                    with self.assertRaises(ValueError):
                        CHECK.fixture(env)


if __name__ == "__main__":
    unittest.main()
