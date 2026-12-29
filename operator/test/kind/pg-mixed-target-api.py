#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Check a single project grant through explicitly selected Kind API pods."""

import argparse
from contextlib import contextmanager
from http.client import HTTPException
from importlib import import_module
import json
import os
from pathlib import Path
import re
import secrets
import sys
import time

import binding_probe_fixture as probe

rights = probe.rights
ceremony = rights.ceremony
recovery = import_module("pg-recovery-account-create")
PodFront = recovery.PodFront
HOST = "kaname.example.test"
BINDING_TYPE = "type.googleapis.com/kaname.cloud.iam.v1.AccessBinding"
EMPTY_RECEIPT = {"@type": "type.googleapis.com/google.protobuf.Empty", "value": {}}
PREFIXES = {"binding": "acb", "account": "acc", "project": "prj", "role": "rol", "member": "usr"}
OPERATION_SECONDS = 25


class ProofFailed(Exception):
    """A diagnostic without service response text or synthetic credentials."""

    def __init__(self, message, *, http_status=None):
        super().__init__(message)
        self.http_status = http_status


class StageFailed(ProofFailed):
    def __init__(self, stage, failure):
        super().__init__(stage)
        self.stage = stage
        self.failure = failure


class ProofArguments(argparse.ArgumentParser):
    def error(self, message):
        # argparse errors can quote arbitrary arguments.
        self.exit(2, "Kind target project failed (stage=arguments kind=check)\n")


@contextmanager
def failure_stage(stage):
    """Record a fixed stage without exposing messages from shared helpers."""
    try:
        yield
    except StageFailed:
        raise
    except Exception as error:
        raise StageFailed(stage, error) from None


def failure_fields(error):
    if isinstance(error, rights.OperationFailed):
        fields = ["kind=operation"]
        for name, value, low, high in (
            ("accept_http", error.accept_http, 100, 599),
            ("poll_http", error.poll_http, 100, 599),
            ("rpc_status", error.rpc_status, 0, 16),
        ):
            if type(value) is int and low <= value <= high:
                fields.append(f"{name}={value}")
        if error.rpc_status == 10:
            fields.append("serialization_conflict=" + ("true" if error.serialization_conflict is True else "false"))
        return " ".join(fields)
    if isinstance(error, ProofFailed):
        status = error.http_status
        if type(status) is int and 100 <= status <= 599:
            return f"kind=check http={status}"
        return "kind=check"
    # The probe and PodFront load binding-rights as distinct modules.
    if isinstance(error, (rights.CheckFailed, recovery.rights.CheckFailed) + ceremony.FINDINGS):
        return "kind=check"
    if isinstance(error, json.JSONDecodeError):
        return "kind=json"
    if isinstance(error, TimeoutError):
        return "kind=timeout"
    if isinstance(error, (OSError, HTTPException)):
        return "kind=io"
    return "kind=unexpected"


def require(condition, message, *, http_status=None):
    if not condition:
        raise ProofFailed(message, http_status=http_status)


def email_for(run, actor):
    return f"aa-{run}-target-{actor}@{HOST}"


def public_fixture(value):
    require(isinstance(value, dict) and value.keys() == PREFIXES.keys() and all(
        rights.resource_id(value[field], prefix) for field, prefix in PREFIXES.items()
    ), "Invalid project grant handoff")
    return value


def state_file(directory, flags, mode):
    return os.fdopen(rights.open_binding_state(directory / "state.json", flags), mode, encoding="utf-8")


def read_state(directory, run, handoff):
    with state_file(directory, os.O_RDONLY, "r") as stream:
        state = json.load(stream)
    require(state["run"] == run and public_fixture(state["fixture"]) == handoff,
            "The project grant handoff did not match this run")
    target, sibling, foreign = state["projects"]
    owner, member, outsider = (state["actors"][name] for name in ("owner", "member", "foreign"))
    require(target == {"id": handoff["project"], "accountId": handoff["account"]}
            and sibling["accountId"] == target["accountId"] != foreign["accountId"]
            and rights.resource_id(foreign["accountId"], "acc")
            and all(rights.resource_id(row["id"], "prj") for row in (target, sibling, foreign))
            and len({target["id"], sibling["id"], foreign["id"]}) == 3
            and member["user"] == handoff["member"]
            and all(rights.resource_id(actor["user"], "usr") for actor in (owner, member, outsider))
            and len({owner["user"], member["user"], outsider["user"]}) == 3,
            "The private project controls did not match the grant")
    return state


def public_bearer(front, client, session, user, level):
    # The client registered by pg_signing_seed_client has auth method `none`.
    redirect = f"https://{HOST}/k07/callback"
    with failure_stage("oauth-authorize"):
        code, verifier = ceremony.authorize(front, client, redirect, session)
    with failure_stage("oauth-exchange"):
        status, _, raw = front.http(front.issuance + "/iam/v1/token", method="POST", form={
            "grant_type": "authorization_code", "client_id": client, "code": code,
            "code_verifier": verifier, "redirect_uri": redirect,
        })
        require(status == 200, "Synthetic public OAuth exchange was rejected", http_status=status)
        bearer = json.loads(raw).get("access_token")
        require(isinstance(bearer, str) and bearer, "Synthetic public OAuth exchange had no bearer")
        claims = ceremony.token_claims(bearer)
        require(claims.get("sub") == user and str(claims.get("acr")) == level
                and claims.get("kaname_principal_type") == "user",
                "Synthetic OAuth identity or assurance level differed")
    return bearer


def new_actor(front, lane, mailbox, client, run, actor):
    email = email_for(run, actor)
    with failure_stage("register"):
        session, user = ceremony.new_human(lane, mailbox, email, "A1!" + secrets.token_urlsafe(24))
        require(rights.resource_id(user, "usr"), "Synthetic registration returned an invalid user ID")
    level = "2" if actor == "owner" else "1"
    if level == "2":
        with failure_stage("mfa"):
            session, _ = ceremony.enroll_second_factor(lane, session)
    bearer = public_bearer(front, client, session, user, level)
    with failure_stage("actor-identity"):
        identity = rights.who_am_i(front, bearer, user, email)
    return {"user": user, "token": bearer}, identity


def create_project(front, owner, account, name):
    project = rights.create(front, "projects", owner, {"accountId": account, "name": name},
                            {"accountId": account, "filter": f'name="{name}"'},
                            {"name": name, "accountId": account}, OPERATION_SECONDS)
    require(rights.resource_id(project.get("id"), "prj"), "Synthetic project ID was invalid")
    return {"id": project["id"], "accountId": account}


def check_project(front, project, bearer, allowed):
    path = f"{rights.PROJECTS}/{project['id']}"
    status, row = front.json("GET", path, bearer, timeout=10)
    if allowed:
        require(status == 200 and all(row.get(key) == value for key, value in project.items()),
                "The protected project did not confirm access", http_status=status)
    else:
        require(probe._permission_denial(status, row) and "accountId" not in row,
                "The protected project did not explicitly deny access", http_status=status)


def observe_access(front, state, allowed):
    actors = state["actors"]
    target, sibling, foreign = state["projects"]
    member = actors["member"]
    # Prove that the three exact projects still exist under the intended owners
    # and that the recipient's bearer still authenticates on this same pod.
    rights.who_am_i(front, member["token"], member["user"], email_for(state["run"], "member"))
    for project, owner in ((target, "owner"), (sibling, "owner"), (foreign, "foreign")):
        check_project(front, project, actors[owner]["token"], True)
    check_project(front, target, member["token"], allowed)
    check_project(front, sibling, member["token"], False)
    check_project(front, foreign, member["token"], False)


def grant_body(ids):
    return probe._binding_body(ids["account"], ids["role"], ids["project"], ids["member"])


def check_binding(row, ids, owner, status):
    expected = {**grant_body(ids), "id": ids["binding"], "grantedByUserId": owner, "status": status}
    require(all(row.get(key) == value for key, value in expected.items()) and not row.get("deletionProtection"),
            "The binding did not match the exact grant, author and lifecycle")
    if status == "REVOKED":
        require(row.get("revokedByUserId") == owner and bool(row.get("revokedAt"))
                and row.get("revocationReason") == "REVOCATION_REASON_REVOKE",
                "The binding did not confirm the explicit revocation by its owner")


def await_owner_grants():
    print("actors-registered", flush=True)
    acknowledgement = "owner-grants-ready\n"
    require(sys.stdin.readline(len(acknowledgement) + 1) == acknowledgement,
            "Owner grant readiness was not confirmed by the fixture")


def create_fixture(front, lane, mailbox, run, client):
    with failure_stage("actors"):
        owner, owned = new_actor(front, lane, mailbox, client, run, "owner")
    with failure_stage("accounts"):
        account = rights.owned_account(owned)
        require(rights.resource_id(account, "acc"), "The owner account must have a valid identity")
        bearer = owner["token"]
    # Create this account-scoped role before the fixture starts unrelated
    # projection work for other people, their membership and their projects.
    with failure_stage("role"):
        role = probe._role(front, account, bearer, run)
    with failure_stage("actors"):
        member, _ = new_actor(front, lane, mailbox, client, run, "member")
        outsider, other = new_actor(front, lane, mailbox, client, run, "foreign")
    with failure_stage("accounts"):
        require(len({owner["user"], member["user"], outsider["user"]}) == 3,
                "Synthetic identities must be distinct")
        foreign_account = rights.owned_account(other)
        require(rights.resource_id(foreign_account, "acc") and account != foreign_account,
                "Synthetic owner accounts must be distinct")
    with failure_stage("owner-grants-ready"):
        await_owner_grants()
    # Joining the existing member queues reconciliation for that user. Create
    # the projects before publishing this work, then verify access as a member.
    with failure_stage("project-target"):
        target = create_project(front, bearer, account, f"aa-{run}-target")
    with failure_stage("project-sibling"):
        sibling = create_project(front, bearer, account, f"aa-{run}-sibling")
    with failure_stage("project-foreign"):
        foreign = create_project(front, outsider["token"], foreign_account, f"aa-{run}-foreign")
    with failure_stage("project-controls"):
        require(len({target["id"], sibling["id"], foreign["id"]}) == 3,
                "Synthetic project controls must be distinct")
    with failure_stage("membership"):
        probe._active_membership(front, bearer, account, member["user"], email_for(run, "member"))
    state = {"run": run, "actors": {"owner": owner, "member": member, "foreign": outsider},
             "projects": [target, sibling, foreign]}
    with failure_stage("baseline-access"):
        observe_access(front, state, False)
    with failure_stage("grant-create"):
        ids = {"account": account, "project": target["id"], "role": role, "member": member["user"]}
        body = grant_body(ids)
        binding = rights.create(front, "accessBindings", bearer, body, {"filter": f'role="{role}"'},
                                {**body, "status": "ACTIVE"}, OPERATION_SECONDS)
        ids = public_fixture({**ids, "binding": binding.get("id")})
    with failure_stage("grant-read"):
        check_binding(rights.get(front, f"{rights.BINDINGS}/{ids['binding']}", bearer), ids, owner["user"], "ACTIVE")
    state["fixture"] = ids
    return state


def revoke(front, state):
    with failure_stage("revoke-owner"):
        ids = state["fixture"]
        owner = state["actors"]["owner"]
        bearer, user = owner["token"], owner["user"]
        who = rights.who_am_i(front, bearer, user, email_for(state["run"], "owner"))
        require(rights.owned_account(who) == ids["account"], "The revoker did not own the synthetic account")
    path = f"{rights.BINDINGS}/{ids['binding']}"
    with failure_stage("active-binding"):
        check_binding(rights.get(front, path, bearer), ids, user, "ACTIVE")
    with failure_stage("pre-revoke-access"):
        observe_access(front, state, True)
    with failure_stage("revoke-operation"):
        _, result = rights.operation(front, "POST", path + ":revoke", bearer, {}, time.monotonic() + OPERATION_SECONDS)
    with failure_stage("revoke-receipt"):
        # A minimal successful receipt still requires the exact owner read
        # and the recipient's loss of access below.
        if result != EMPTY_RECEIPT:
            require(result.get("@type") == BINDING_TYPE, "Revocation returned an unexpected operation result")
            check_binding(result, ids, user, "REVOKED")
    with failure_stage("revoked-binding"):
        check_binding(rights.get(front, path, bearer), ids, user, "REVOKED")
    with failure_stage("post-revoke-access"):
        observe_access(front, state, False)


def main(argv=None):
    parser = ProofArguments(description=__doc__)
    parser.add_argument("action", choices=("fixture", "access", "revoke"))
    parser.add_argument("run")
    parser.add_argument("directory", type=Path)
    parser.add_argument("pki", type=Path)
    parser.add_argument("rest", type=int)
    parser.add_argument("--lane", type=int)
    parser.add_argument("--issuance", type=int)
    parser.add_argument("--mailbox", type=int)
    parser.add_argument("--client-run")
    parser.add_argument("--expect", choices=("allowed", "denied"))
    args = parser.parse_args(argv)
    try:
        with failure_stage("arguments"):
            require(re.fullmatch(r"[0-9a-f]{12}", args.run) and 0 < args.rest < 65536,
                    "Invalid test run or public REST port")
            if args.action == "fixture":
                ports = {args.lane, args.issuance, args.mailbox, args.rest}
                require(len(ports) == 4 and all(port is not None and 0 < port < 65536 for port in ports)
                        and args.client_run and re.fullmatch(r"[0-9a-f]{12}", args.client_run),
                        "Fixture requires distinct loopback pod and mailbox routes and a test OAuth client")
            elif args.action == "access":
                require(args.expect is not None, "Access requires an expected decision")
        if args.action == "fixture":
            with failure_stage("endpoints"):
                front = PodFront(args.pki, args.rest, args.issuance)
                lane = rights.LaneHttp(f"https://localhost:{args.lane}", args.pki)
                mailbox = rights.Mailbox(f"http://127.0.0.1:{args.mailbox}")
            with failure_stage("fixture"):
                state = create_fixture(front, lane, mailbox, args.run, f"kind-k07-{args.client_run}")
            with failure_stage("state-write"):
                with state_file(args.directory, os.O_CREAT | os.O_EXCL | os.O_WRONLY, "w") as stream:
                    json.dump(state, stream)
            with failure_stage("handoff-write"):
                print(json.dumps(state["fixture"], separators=(",", ":")))
        else:
            with failure_stage("handoff-read"):
                handoff = public_fixture(json.loads(sys.stdin.read(1024)))
            with failure_stage("state-read"):
                state = read_state(args.directory, args.run, handoff)
            with failure_stage("endpoints"):
                front = PodFront(args.pki, args.rest, args.rest)
            if args.action == "access":
                with failure_stage("access-check"):
                    observe_access(front, state, args.expect == "allowed")
            else:
                with failure_stage("revoke"):
                    revoke(front, state)
    except StageFailed as error:
        print(f"Kind target project {args.action} failed (stage={error.stage} {failure_fields(error.failure)})",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
