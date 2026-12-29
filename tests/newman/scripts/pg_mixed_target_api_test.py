# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Check the mixed-version project witness without a Kind cluster."""

from contextlib import ExitStack, redirect_stderr, redirect_stdout
from copy import deepcopy
import hashlib
from importlib import import_module
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlencode, urlsplit

KIND = Path(__file__).resolve().parents[3] / "operator" / "test" / "kind"
sys.path.insert(0, str(KIND))
api = import_module("pg-mixed-target-api")
RUN = "012345abcdef"
FIXTURE = {key: f"{prefix}{index:017d}" for index, (key, prefix) in enumerate(api.PREFIXES.items(), 1)}
TARGET = {"id": FIXTURE["project"], "accountId": FIXTURE["account"]}
SIBLING = {**TARGET, "id": "prj" + "s" * 17}
FOREIGN = {"id": "prj" + "x" * 17, "accountId": "acc" + "x" * 17}
DENIED = (403, {"code": 7})
STATE = {
    "run": RUN, "fixture": FIXTURE, "projects": [TARGET, SIBLING, FOREIGN],
    "actors": {"owner": {"user": "usr" + "o" * 17, "token": "opaque-owner-bearer"},
               "member": {"user": FIXTURE["member"], "token": "opaque-member-bearer"},
               "foreign": {"user": "usr" + "f" * 17, "token": "opaque-foreign-bearer"}},
}
OWNER, MEMBER, OUTSIDER = (STATE["actors"][who] for who in ("owner", "member", "foreign"))
UNSAFE_TEXT = "https://example.invalid/private-state\nopaque-token prj00000000000000000"


class Front:
    def __init__(self):
        self.project_calls = []
        self.revoke_calls = 0
        self.binding = {**api.grant_body(FIXTURE), "id": FIXTURE["binding"],
                        "grantedByUserId": OWNER["user"], "status": "ACTIVE"}
        self.allowed = False
        self.swallow_revoke = False
        self.minimal = False
        self.project_override = {}
        self.receipt = {}

    def json(self, method, path, bearer, *, body=None, timeout):
        if path == "/iam/v1/me":
            actor, = [key for key, value in STATE["actors"].items() if value["token"] == bearer]
            user = STATE["actors"][actor]["user"]
            return 200, {"subject": f"user:{user}", "userId": user, "email": api.email_for(RUN, actor),
                         "accounts": [{"accountId": FIXTURE["account"], "roles": ["owner"]}]}
        if path.startswith(api.rights.PROJECTS + "/"):
            self.project_calls.append((path, bearer))
            override = self.project_override.get((path, bearer))
            if isinstance(override, Exception):
                raise override
            if override is not None:
                return override
            project, = [value for value in STATE["projects"] if path.endswith("/" + value["id"])]
            owner = OUTSIDER if project == FOREIGN else OWNER
            if bearer == owner["token"] or (bearer == MEMBER["token"] and project == TARGET and self.allowed):
                return 200, project
            return DENIED
        path_binding = f"{api.rights.BINDINGS}/{FIXTURE['binding']}"
        assert bearer == OWNER["token"]
        if method == "GET" and path == path_binding:
            return 200, self.binding.copy()
        if method == "POST" and path == path_binding + ":revoke":
            assert body == {}
            self.revoke_calls += 1
            return 200, {"id": "iop123", "done": False}
        if method == "GET" and path == "/operations/iop123":
            if self.receipt:
                return 200, self.receipt
            self.binding.update(status="REVOKED", revokedByUserId=OWNER["user"], revokedAt="2026-12-22T00:00:00Z",
                                revocationReason="REVOCATION_REASON_REVOKE")
            if not self.swallow_revoke:
                self.allowed = False
            result = api.EMPTY_RECEIPT if self.minimal else {**self.binding, "@type": api.BINDING_TYPE}
            return 200, {"id": "iop123", "done": True, "response": result}
        raise AssertionError(path)


class TargetProjectTest(unittest.TestCase):
    def check_cli_failure(self, action, fields, *, handoff=None):
        stdout, stderr = StringIO(), StringIO()
        args = [action, RUN, "/synthetic/state", "/synthetic/pki", "19098"]
        if action == "fixture":
            args += ["--lane", "19100", "--issuance", "19096", "--mailbox", "18025",
                     "--client-run", "0fedcba54321"]
        elif action == "access":
            args += ["--expect", "denied"]
        if handoff is None:
            handoff = json.dumps(FIXTURE)
        with redirect_stdout(stdout), redirect_stderr(stderr), patch.object(sys, "stdin", StringIO(handoff)):
            self.assertEqual(api.main(args), 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(stderr.getvalue(), f"Kind target project {action} failed ({fields})\n")

    def test_fixture_failures_report_the_exact_stage_without_exception_text(self):
        owner = {"accounts": [{"accountId": FIXTURE["account"], "roles": ["owner"]}]}
        foreign = {"accounts": [{"accountId": FOREIGN["accountId"], "roles": ["owner"]}]}
        for stage, kind, target, method, error in (
            ("endpoints", "io", api, "PodFront", OSError(UNSAFE_TEXT)),
            ("actors", "unexpected", api, "new_actor", RuntimeError(UNSAFE_TEXT)),
            ("accounts", "check", api.rights, "owned_account", api.rights.CheckFailed(UNSAFE_TEXT)),
            ("membership", "operation accept_http=200 poll_http=503 rpc_status=14",
             api.probe, "_active_membership", api.rights.OperationFailed(UNSAFE_TEXT, 200, 503, 14, False)),
            ("projects", "timeout", api, "create_project", TimeoutError(UNSAFE_TEXT)),
            ("baseline-access", "check http=500", api, "observe_access",
             api.ProofFailed(UNSAFE_TEXT, http_status=500)),
            ("role", "operation accept_http=200 poll_http=200 rpc_status=10 serialization_conflict=true",
             api.probe, "_role", api.rights.OperationFailed(UNSAFE_TEXT, 200, 200, 10, True)),
            ("role", "operation accept_http=200 poll_http=200 rpc_status=10 serialization_conflict=false",
             api.probe, "_role", api.rights.OperationFailed(UNSAFE_TEXT, 200, 200, 10, False)),
            ("role", "check", api.probe, "_role", api.rights.CheckFailed(UNSAFE_TEXT)),
            ("grant-create", "operation", api.rights, "create",
             api.rights.OperationFailed(UNSAFE_TEXT, 600, UNSAFE_TEXT, 17, False)),
            ("grant-read", "check", api, "check_binding", api.ProofFailed(UNSAFE_TEXT)),
            ("state-write", "io", api, "state_file", OSError(UNSAFE_TEXT)),
        ):
            with self.subTest(stage=stage), ExitStack() as mocks:
                front = Front()
                fixtures = (
                    (api, "PodFront", {"return_value": front}),
                    (api.rights, "LaneHttp", {}),
                    (api.rights, "Mailbox", {}),
                    (api, "new_actor", {"side_effect": ((OWNER, owner), (MEMBER, {}), (OUTSIDER, foreign))}),
                    (api.probe, "_active_membership", {}),
                    (api, "create_project", {"side_effect": (TARGET, SIBLING, FOREIGN)}),
                    (api.probe, "_role", {"return_value": FIXTURE["role"]}),
                    (api.rights, "create", {"return_value": front.binding}),
                )
                for module, name, mock_args in fixtures:
                    if (module, name) != (target, method):
                        mocks.enter_context(patch.object(module, name, **mock_args))
                fail = mocks.enter_context(patch.object(target, method, side_effect=error))
                self.check_cli_failure("fixture", f"stage={stage} kind={kind}")
                fail.assert_called_once()

    def test_fixture_ceremony_reports_distinct_stages(self):
        for stage, target, method in (
            ("register", api.ceremony, "new_human"),
            ("mfa", api.ceremony, "enroll_second_factor"),
            ("oauth-authorize", api.ceremony, "authorize"),
            ("oauth-exchange", Front, "http"),
        ):
            with self.subTest(stage=stage), ExitStack() as mocks:
                front = Front()
                mocks.enter_context(patch.object(api, "PodFront", return_value=front))
                mocks.enter_context(patch.object(api.rights, "LaneHttp"))
                mocks.enter_context(patch.object(api.rights, "Mailbox"))
                for name, result in (
                    ("new_human", ("opaque-session", OWNER["user"])),
                    ("enroll_second_factor", ("opaque-session", "unused")),
                    ("authorize", ("opaque-code", "opaque-verifier")),
                ):
                    if name != method:
                        mocks.enter_context(patch.object(api.ceremony, name, return_value=result))
                fail = mocks.enter_context(patch.object(target, method, create=True, side_effect=OSError(UNSAFE_TEXT)))
                if target is Front:
                    front.issuance = "https://example.invalid"
                self.check_cli_failure("fixture", f"stage={stage} kind=io")
                fail.assert_called_once()

    def test_access_failure_does_not_confuse_transport_with_denial(self):
        path = f"{api.rights.PROJECTS}/{TARGET['id']}"
        for response, fields in (
            (OSError(UNSAFE_TEXT), "kind=io"),
            (api.recovery.rights.CheckFailed(UNSAFE_TEXT), "kind=check"),
            ((503, {"code": 14, "message": UNSAFE_TEXT}), "kind=check http=503"),
            ((UNSAFE_TEXT, {"code": 7}), "kind=check"),
        ):
            with self.subTest(fields=fields):
                front = Front()
                front.project_override[(path, MEMBER["token"])] = response
                with patch.object(api, "read_state", return_value=STATE), patch.object(api, "PodFront", return_value=front):
                    self.check_cli_failure("access", f"stage=access-check {fields}")
                self.assertEqual(len(front.project_calls), 4)
        self.check_cli_failure("access", "stage=handoff-read kind=json", handoff=UNSAFE_TEXT)
        with patch.object(api, "read_state", side_effect=OSError(UNSAFE_TEXT)):
            self.check_cli_failure("access", "stage=state-read kind=io")

    def test_revocation_failure_reports_last_required_step_without_retrying(self):
        for stage, expected, receipt, stale_access in (
            ("revoke-operation", "kind=operation accept_http=200 poll_http=200 rpc_status=10 serialization_conflict=true",
             {"error": {"code": 10, "message": api.rights.SERIALIZATION_CONFLICT_TERMINAL_TEXT}}, False),
            ("revoke-operation", "kind=operation accept_http=200 poll_http=200 rpc_status=10 serialization_conflict=false",
             {"error": {"code": 10, "message": UNSAFE_TEXT}}, False),
            ("revoke-receipt", "kind=check", {"response": {"@type": UNSAFE_TEXT}}, False),
            ("revoked-binding", "kind=check", {"response": api.EMPTY_RECEIPT}, False),
            ("post-revoke-access", "kind=check http=200", {}, True),
        ):
            with self.subTest(stage=stage):
                front = Front()
                front.allowed = True
                front.minimal = True
                front.swallow_revoke = stale_access
                if receipt:
                    front.receipt = {"id": "iop123", "done": True, **receipt}
                with patch.object(api, "read_state", return_value=STATE), patch.object(api, "PodFront", return_value=front):
                    self.check_cli_failure("revoke", f"stage={stage} {expected}")
                self.assertEqual(front.revoke_calls, 1)

    def test_cli_argument_errors_do_not_echo_arguments(self):
        stderr = StringIO()
        with redirect_stderr(stderr), self.assertRaises(SystemExit) as failure:
            api.main(["access", RUN, "/synthetic/state", "/synthetic/pki", UNSAFE_TEXT])
        self.assertEqual(failure.exception.code, 2)
        self.assertEqual(stderr.getvalue(), "Kind target project failed (stage=arguments kind=check)\n")

    def test_exact_project_grant_before_during_and_after_revoke(self):
        front = Front()
        api.observe_access(front, STATE, False)
        front.allowed = True
        api.observe_access(front, STATE, True)
        api.revoke(front, STATE)
        self.assertEqual(front.revoke_calls, 1)
        self.assertEqual(front.binding["status"], "REVOKED")
        self.assertEqual(front.project_calls, [
            (f"{api.rights.PROJECTS}/{project['id']}", actor["token"])
            for project, actor in ((TARGET, OWNER), (SIBLING, OWNER), (FOREIGN, OUTSIDER),
                                   (TARGET, MEMBER), (SIBLING, MEMBER), (FOREIGN, MEMBER))
        ] * 4)

    def test_create_confirms_baseline_before_the_narrow_grant(self):
        front = Front()
        owner_identity = {"accounts": [{"accountId": FIXTURE["account"], "roles": ["owner"]}]}
        foreign_identity = {"accounts": [{"accountId": FOREIGN["accountId"], "roles": ["owner"]}]}

        def create_role(_front, account, bearer, run):
            self.assertEqual(new_actor.call_count, 1)
            membership.assert_not_called()
            self.assertEqual((account, bearer, run), (FIXTURE["account"], OWNER["token"], RUN))
            return FIXTURE["role"]

        def create_grant(_front, collection, bearer, body, query, expected, _timeout):
            self.assertEqual((collection, bearer), ("accessBindings", OWNER["token"]))
            self.assertEqual(body, {
                "roleId": FIXTURE["role"], "scopeType": "iam.account", "scopeId": FIXTURE["account"],
                "subjects": [{"type": "SUBJECT_TYPE_USER", "id": FIXTURE["member"]}],
                "target": {"resources": {"resources": [{"type": "iam.project", "id": FIXTURE["project"]}]}},
            })
            self.assertEqual(query, {"filter": f'role="{FIXTURE["role"]}"'})
            self.assertEqual(expected, {**body, "status": "ACTIVE"})
            self.assertEqual(len(front.project_calls), 6)
            return front.binding

        with patch.object(api, "new_actor", side_effect=((OWNER, owner_identity), (MEMBER, {}),
                                                         (OUTSIDER, foreign_identity))) as new_actor, \
             patch.object(api.probe, "_active_membership") as membership, \
             patch.object(api.probe, "_role", side_effect=create_role) as role, \
             patch.object(api, "create_project", side_effect=(TARGET, SIBLING, FOREIGN)), \
             patch.object(api.rights, "create", side_effect=create_grant):
            state = api.create_fixture(front, "lane", "mailbox", RUN, "public-client")
        self.assertEqual([call.args[-1] for call in new_actor.call_args_list], ["owner", "member", "foreign"])
        role.assert_called_once()
        membership.assert_called_once_with(front, OWNER["token"], FIXTURE["account"], FIXTURE["member"],
                                           api.email_for(RUN, "member"))
        self.assertEqual(state, STATE)

    def test_controls_reject_read_leaks_and_missing_projects(self):
        for project in (SIBLING, FOREIGN):
            for owner_read in (True, False):
                with self.subTest(project=project["id"], owner_read=owner_read):
                    front = Front()
                    front.allowed = True
                    bearer = (OUTSIDER if project == FOREIGN else OWNER)["token"] if owner_read else MEMBER["token"]
                    front.project_override[(f"{api.rights.PROJECTS}/{project['id']}", bearer)] = (
                        DENIED if owner_read else (200, project)
                    )
                    with self.assertRaises(api.ProofFailed):
                        api.observe_access(front, STATE, True)

    def test_ambiguous_or_mismatched_responses_never_count_as_denial(self):
        replies = ((401, {"code": 16}), (500, {"code": 7}), (404, {"code": 7}), (403, {"code": 7.0}),
                   (403, {"code": 7, "id": ""}), (404, {"code": 5, "accountId": ""}),
                   (200, SIBLING), OSError("not connected"))
        for reply in replies:
            with self.subTest(reply=reply):
                front = Front()
                front.project_override[(f"{api.rights.PROJECTS}/{TARGET['id']}", MEMBER["token"])] = reply
                with self.assertRaises((api.ProofFailed, OSError)):
                    api.observe_access(front, STATE, False)
        front = Front()
        front.project_override[(f"{api.rights.PROJECTS}/{TARGET['id']}", MEMBER["token"])] = (404, {"code": 5})
        api.observe_access(front, STATE, False)
        with self.assertRaises(api.ProofFailed):
            api.observe_access(front, STATE, True)

    def test_revocation_requires_original_grant_and_confirmed_operation(self):
        front = Front()
        front.binding["target"] = {"allInScope": {}}
        with self.assertRaises(api.ProofFailed):
            api.revoke(front, STATE)
        self.assertEqual(front.revoke_calls, 0)
        for receipt in ({"id": "iop999", "done": True, "response": {}},
                        {"id": "iop123", "done": True, "error": {"code": 10}},
                        {"id": "iop123", "done": True, "response": {}}):
            with self.subTest(receipt=receipt):
                front = Front()
                front.allowed = True
                front.receipt = receipt
                with self.assertRaises((api.ProofFailed, api.rights.OperationFailed)):
                    api.revoke(front, STATE)
                self.assertEqual(front.revoke_calls, 1)
                self.assertEqual(len(front.project_calls), 6)

    def test_empty_owner_receipt_still_requires_the_exact_revoked_binding_and_real_denial(self):
        front = Front()
        front.allowed = front.minimal = True
        api.revoke(front, STATE)
        self.assertEqual(front.revoke_calls, 1)
        self.assertEqual(front.binding["status"], "REVOKED")
        self.assertEqual(len(front.project_calls), 12)
        self.assertFalse(front.allowed)

        for bad in (api.EMPTY_RECEIPT, {"@type": api.EMPTY_RECEIPT["@type"]},
                    dict(api.EMPTY_RECEIPT, value={"unexpected": True}),
                    dict(api.EMPTY_RECEIPT, id=FIXTURE["binding"]), {"@type": api.BINDING_TYPE}):
            with self.subTest(bad=bad):
                front = Front()
                front.allowed = True
                # A successful receipt alone leaves the pre-existing ACTIVE row.
                front.receipt = {"id": "iop123", "done": True, "response": bad}
                with self.assertRaises(api.ProofFailed):
                    api.revoke(front, STATE)
                self.assertEqual(front.revoke_calls, 1)

        front = Front()
        front.allowed = front.swallow_revoke = front.minimal = True
        with self.assertRaises(api.ProofFailed):
            api.revoke(front, STATE)
        self.assertEqual(front.revoke_calls, 1)
        self.assertEqual(front.binding["status"], "REVOKED")
        self.assertEqual(len(front.project_calls), 10)

    def test_completed_revocation_does_not_accept_a_stale_allow(self):
        front = Front()
        front.allowed = front.swallow_revoke = True
        with self.assertRaises(api.ProofFailed):
            api.revoke(front, STATE)
        self.assertEqual(front.revoke_calls, 1)
        self.assertEqual(len(front.project_calls), 10)

    def test_public_client_uses_real_s256_authorization_and_public_exchange(self):
        front = Mock(issuance="https://kaname.example.test:19096")

        def exchange(url, *, method="GET", headers=None, form=None):
            if method == "GET":
                self.assertEqual(headers, {"Cookie": "kaname_session=opaque-session"})
                query = parse_qs(urlsplit(url).query)
                self.assertEqual(query["code_challenge_method"], ["S256"])
                self.assertEqual(query["client_id"], ["public-client"])
                self.challenge, = query["code_challenge"]
                redirect, = query["redirect_uri"]
                loc = redirect + "?" + urlencode({"code": "opaque-code", "state": query["state"][0]})
                return 302, {"Location": loc}, ""
            self.assertEqual(url, front.issuance + "/iam/v1/token")
            self.assertIsNone(headers)
            self.assertEqual(form["client_id"], "public-client")
            self.assertEqual(form["code"], "opaque-code")
            digest = hashlib.sha256(form["code_verifier"].encode()).digest()
            self.assertEqual(self.challenge, api.ceremony.b64u(digest))
            return 200, {}, '{"access_token":"opaque-token"}'

        front.http.side_effect = exchange
        with patch.object(api.ceremony, "token_claims", return_value={
            "sub": OWNER["user"], "acr": "2", "kaname_principal_type": "user",
        }):
            self.assertEqual(api.public_bearer(front, "public-client", "opaque-session", OWNER["user"], "2"),
                             "opaque-token")
            with self.assertRaises(api.ProofFailed):
                api.public_bearer(front, "public-client", "opaque-session", OWNER["user"], "1")
        self.assertEqual(front.http.call_count, 4)

    def test_private_handoff_and_id_only_outputs(self):
        with TemporaryDirectory() as tmp:
            directory = Path(tmp)
            args = [RUN, tmp, tmp, "19098"]
            stdout, stderr = StringIO(), StringIO()
            with patch.object(api, "PodFront", return_value=Front()), patch.object(api.rights, "LaneHttp"), \
                 patch.object(api, "create_fixture", return_value=STATE), redirect_stdout(stdout):
                self.assertEqual(api.main(["fixture", *args, "--lane", "19100", "--issuance", "19096",
                                           "--mailbox", "18025", "--client-run", "0fedcba54321"]), 0)
            self.assertEqual(json.loads(stdout.getvalue()), FIXTURE)
            state_path = directory / "state.json"
            self.assertEqual(state_path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(api.read_state(directory, RUN, FIXTURE), STATE)
            stdout = StringIO()
            with patch.object(api, "PodFront", return_value=Front()), redirect_stdout(stdout), redirect_stderr(stderr), \
                 patch.object(sys, "stdin", StringIO(json.dumps(FIXTURE))):
                self.assertEqual(api.main(["access", *args, "--expect", "denied"]), 0)
            self.assertEqual(stdout.getvalue(), "")
            self.assertEqual(stderr.getvalue(), "")
            with self.assertRaises(api.ProofFailed):
                api.public_fixture({**FIXTURE, "token": MEMBER["token"]})
            with self.assertRaises(api.ProofFailed):
                api.read_state(directory, RUN, {**FIXTURE, "binding": "acb" + "z" * 17})
            with self.assertRaises(api.ProofFailed):
                api.read_state(directory, "00aa11bb22cc", FIXTURE)
            altered = deepcopy(STATE)
            altered["projects"][2]["accountId"] = FIXTURE["account"]
            state_path.write_text(json.dumps(altered), encoding="utf-8")
            with self.assertRaises(api.ProofFailed):
                api.read_state(directory, RUN, FIXTURE)
            state_path.chmod(0o644)
            with self.assertRaises(api.rights.CheckFailed):
                api.read_state(directory, RUN, FIXTURE)
            moved = state_path.rename(directory / "original.json")
            moved.chmod(0o600)
            state_path.symlink_to(moved)
            with self.assertRaises(OSError):
                api.read_state(directory, RUN, FIXTURE)

    def test_shell_removes_fixture_state_on_failure_and_explicit_cleanup(self):
        script = r'''
set -euo pipefail
work=$1
source "$2"
fixtures=$1
pg_mixed_endpoint() { [[ $1 == sample-pod ]]; }
pg_signing_seed_client() { [[ $1 == pg_admin && $2 =~ ^[0-9a-f]{12}$ ]]; }
forward() { forward_port=12345; }
cleanup_forwards() { touch "$work/forwards-removed"; }
timeout() {
  local directory=$8
  [[ $6 == fixture && $directory == "$work/pg-mixed-target-012345abcdef" ]] || return 1
  (umask 077; printf 'private\n' > "$directory/state.json")
  [[ $mode == success ]] || return 1
  printf '{}\n'
}
mode=failure
if pg_mixed_target_project_fixture sample-pod 012345abcdef; then exit 1; fi
[[ ! -e "$work/pg-mixed-target-012345abcdef" && -f "$work/forwards-removed" ]]
mode=success
pg_mixed_target_project_fixture sample-pod 012345abcdef >/dev/null
[[ -f "$work/pg-mixed-target-012345abcdef/state.json" ]]
pg_mixed_target_project_cleanup 012345abcdef
[[ ! -e "$work/pg-mixed-target-012345abcdef" ]]
'''
        with TemporaryDirectory() as tmp:
            result = subprocess.run(["bash", "-c", script, "target-api-test", tmp,
                                     str(KIND / "pg-mixed-target-api.sh")], capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
