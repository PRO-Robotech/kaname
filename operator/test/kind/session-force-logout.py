# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Check the administrative session cutoff through three live Kind replicas."""

from concurrent.futures import ThreadPoolExecutor
from importlib import import_module
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time

journey = import_module("session-journey")
access = import_module("session-access")
overlap = import_module("session-overlap")
rights = import_module("binding-rights")
require = journey.require

METHOD = "kaname.cloud.iam.v1.InternalIAMService/ForceLogout"
PROTO = "kaname/cloud/iam/v1/internal_iam_service.proto"
TYPE_PREFIX = "type.googleapis.com/kaname.cloud.iam.v1."
REASON = "admin-force-logout"
SESSION_ID = overlap.SESSION_ID


def password_login(form_pod, submit_pod, email, password, user):
    context = journey.form(form_pod, "password login form", "login")
    reply = journey.submit(submit_pod, "password login", journey.LOGIN, context, email=email, password=password)
    return journey.issued(reply, user=user)


def credentials(authorize, exchange, env, cookie):
    code = journey.authorization(authorize, "session authorization", env, cookie)
    return journey.pair(journey.token(exchange, "session exchange", env, code))


def personal_project(pod, bearer, user, email):
    identity = journey.read_identity(pod, "personal project owner", bearer, user, email)
    account = access.owned_account(identity)
    return rights.unique_row(pod.front, "projects", bearer, {"accountId": account, "filter": 'name="default"'},
                             {"accountId": account, "name": "default"}, time.monotonic() + 25)


def project_read(pod, step, project, bearer):
    status, row = pod.front.json("GET", access.PROJECTS + "/" + project["id"], bearer)
    pod.record(step, status)
    require(status == 200 and row.get("id") == project["id"] and row.get("accountId") == project["accountId"],
            f"{step} did not return the expected project on {pod.alias} (HTTP {status})")


def operation_id(operation, actor, target):
    identifier = operation.get("id") if isinstance(operation, dict) else None
    response = operation.get("response") if isinstance(operation, dict) else None
    require(isinstance(identifier, str) and re.fullmatch(r"iop[a-z0-9]+", identifier)
            and operation.get("done") is True and "error" not in operation
            and operation.get("principalType") == "user" and operation.get("principalId") == actor
            and operation.get("metadata") == {"@type": TYPE_PREFIX + "ForceLogoutMetadata", "userId": target}
            and response == {"@type": TYPE_PREFIX + "ForceLogoutResult", "revokedCount": 1}
            and type(response["revokedCount"]) is int,
            "ForceLogout did not return the completed operation for the authenticated operator and target")
    return identifier


def require_step_up(process):
    # grpcurl -format-error emits a JSON google.rpc.Status on stderr.
    try:
        status = json.loads(process.stderr)
    except (ValueError, TypeError):
        status = None
    require(process.returncode != 0 and not process.stdout.strip()
            and isinstance(status, dict) and status.get("code") == 7
            and status.get("details") == [{
                "@type": "type.googleapis.com/google.rpc.PreconditionFailure",
                "violations": [{"type": "authz.step_up", "subject": "acr_values:2"}],
            }], "ForceLogout did not require a level-two step-up")


def require_peer_receipt(receipt, identifier):
    # The public OperationService returns a limited receipt for results that
    # are not a resource representation. The original RPC carries the payload.
    require(receipt == {
        "id": identifier, "description": "", "createdAt": None, "createdBy": "", "modifiedAt": None,
        "done": True, "metadata": None, "principalType": "", "principalId": "", "principalDisplayName": "",
        "response": {"@type": "type.googleapis.com/google.protobuf.Empty", "value": {}},
    } and receipt["done"] is True, "ForceLogout peer did not return the expected public receipt")


def force_logout(pod, operator, operator_session, target, *, test_acr=None):
    # Mirror installruntime.VerifiedOperator.GatewayContext. All identity
    # fields come from the same verified, freshly stepped-up test login.
    claims = journey.token_claims(operator)
    actor = access.resource_id(claims.get("sub"), "usr")
    assurance = str(claims.get("acr"))
    issuance = claims.get("jti")
    require(SESSION_ID.fullmatch(operator_session) and isinstance(issuance, str)
            and re.fullmatch(r"[a-zA-Z0-9_-]+", issuance),
            "ForceLogout requires the verified operator session and issuance")
    require(claims.get("kaname_principal_type") == "user" and assurance == "2" and actor != target,
            "ForceLogout requires the authenticated level-two platform operator")
    proto = Path(__file__).resolve().parents[3] / "proto"
    args = [
        "grpcurl", "-cacert", str(pod.pki / "ca.crt"), "-max-time", "20",
        "-cert", str(pod.pki / "edge.crt"), "-key", str(pod.pki / "edge.key"),
        "-import-path", str(proto), "-proto", PROTO, "-format-error",
        "-import-path", str(Path(__file__).resolve().parent), "-proto", "session-step-up.proto",
        "-H", f"{rights.ceremony.PRINCIPAL_TYPE_MD}: {claims['kaname_principal_type']}",
        "-H", f"{rights.ceremony.PRINCIPAL_ID_MD}: {actor}",
        "-H", f"x-kacho-token-session-id: {operator_session}",
        "-H", f"x-kacho-token-jti: {issuance}",
    ]
    # Never elevate the authenticated assurance for a negative control.
    require(test_acr in (None, "", "1"), "Unexpected ForceLogout assurance control")
    forwarded = assurance if test_acr is None else test_acr
    if forwarded:
        args.extend(["-H", f"x-kacho-token-acr: {forwarded}"])
    args.extend(["-d", "@", f"localhost:{pod.port('internal')}", METHOD])
    process = subprocess.run(args, input=json.dumps({"userId": target}), capture_output=True, text=True, timeout=25)
    if test_acr is not None:
        require_step_up(process)
        return
    if process.returncode:
        raise journey.Failed(f"ForceLogout on {pod.alias} failed (exit {process.returncode})")
    identifier = operation_id(json.loads(process.stdout), actor, target)
    return identifier, actor


def snapshot(installation, target, neighbor, actor, old_sessions, neighbor_session, fresh_session=None,
             operation=None, overlap_session=None, *, deadline=None):
    for user in (target, neighbor, actor):
        access.resource_id(user, "usr")
    sessions = (*old_sessions, neighbor_session)
    sessions += tuple(session for session in (fresh_session, overlap_session) if session is not None)
    require(all(isinstance(session, str) and SESSION_ID.fullmatch(session) for session in sessions)
            and len(sessions) == len(set(sessions)),
            "ForceLogout requires distinct, valid session identities")
    first, second = old_sessions
    require(operation is None or re.fullmatch(r"iop[a-z0-9]+", operation), "Invalid ForceLogout operation")
    operation_id_sql = f"'{operation}'" if operation is not None else "NULL"
    fresh = f"'{fresh_session}'" if fresh_session is not None else "NULL"
    during = f"'{overlap_session}'" if overlap_session is not None else "NULL"
    if operation is not None:
        require(deadline is not None and time.monotonic() < deadline,
                "ForceLogout observation exceeded the key holder deadline")
    result = installation.query(f"""
        WITH cutoff AS (
            SELECT user_id, revoke_before, reason, revoked_by_user_id
            FROM kaname.user_token_revocations WHERE user_id = '{target}'
        ), sessions AS (
            SELECT s.id, s.user_id, s.ended_at IS NULL AS live,
                   s.authenticated_at <= c.revoke_before AND s.ended_at = c.revoke_before
                       AND s.ended_reason = '{REASON}' AS ended_at_cutoff,
                   s.authenticated_at > c.revoke_before AND s.ended_at IS NULL AS later_live
            FROM kaname.human_sessions AS s LEFT JOIN cutoff AS c ON c.user_id = s.user_id
            WHERE s.user_id IN ('{target}', '{neighbor}')
        ), families AS (
            SELECT f.session_id,
                   bool_and(f.live AND f.revoked_at IS NULL AND f.revoked_reason IS NULL) AS active,
                   bool_and(NOT f.live AND f.revoked_at IS NOT NULL
                            AND f.revoked_reason IS NOT DISTINCT FROM 'session-ended') AS ended
            FROM kaname.token_families f JOIN sessions s ON s.id = f.session_id AND s.user_id = f.user_id
            GROUP BY f.session_id
        ), events AS (
            SELECT event_payload FROM kaname.audit_outbox
            WHERE event_type = 'iam.session.force_logout'
              AND event_payload->>'subject_id' IN ('{target}', '{neighbor}')
        )
        SELECT json_build_object(
            'operations', (SELECT count(*) FROM kaname.operations
                           WHERE description = 'Force logout user {target}'),
            'matching_operations', (SELECT count(*) FROM kaname.operations
                WHERE id = {operation_id_sql} AND principal_type = 'user' AND principal_id = '{actor}'
                  AND description = 'Force logout user {target}' AND done AND error_code IS NULL
                  -- Each protobuf has exactly one field. Metadata field 1
                  -- is a 20-byte user ID, response field 1 is the integer 1.
                  AND metadata_type = '{TYPE_PREFIX}ForceLogoutMetadata'
                  AND metadata_data = decode('0a14', 'hex') || convert_to('{target}', 'UTF8')
                  AND response_type = '{TYPE_PREFIX}ForceLogoutResult' AND response_data = decode('0801', 'hex')),
            'family_ends', (SELECT count(*) FROM families WHERE session_id IN ('{first}', '{second}') AND ended),
            'family_live', (SELECT count(*) FROM families WHERE active AND session_id IN
                            ('{neighbor_session}', CASE WHEN {operation_id_sql} IS NULL THEN '{first}' ELSE {during} END,
                             CASE WHEN {operation_id_sql} IS NULL THEN '{second}' ELSE {fresh} END)),
            'cutoffs', (SELECT count(*) FROM kaname.user_token_revocations
                        WHERE user_id IN ('{target}', '{neighbor}')),
            'minted_cutoffs', (SELECT count(*) FROM kaname.minted_token_revocations
                               WHERE subject IN ('{target}', '{neighbor}')),
            'matching_cutoffs', (SELECT count(*) FROM cutoff AS c
                JOIN kaname.minted_token_revocations AS m ON m.subject = c.user_id
                WHERE c.revoke_before = m.revoke_before
                  AND c.revoked_by_user_id = '{actor}' AND m.revoked_by = '{actor}'
                  AND c.reason = '{REASON}' AND m.reason = '{REASON}'),
            'events', (SELECT count(*) FROM events),
            'matching_events', (SELECT count(*) FROM events WHERE event_payload = jsonb_build_object(
                'actor', '{actor}'::text, 'subject_type', 'user'::text, 'subject_id', '{target}'::text,
                'reason', '{REASON}'::text, 'session_teardown', 'ended'::text, 'sessions_ended', 2)),
            'target_live', count(*) FILTER (WHERE user_id = '{target}' AND live),
            'old_live', count(*) FILTER (WHERE user_id = '{target}'
                AND id IN ('{first}', '{second}') AND live),
            'target_ended', count(*) FILTER (WHERE user_id = '{target}' AND ended_at_cutoff),
            'old_ended', count(*) FILTER (WHERE user_id = '{target}' AND id IN ('{first}', '{second}')
                AND ended_at_cutoff),
            'target_after_cutoff', count(*) FILTER (WHERE user_id = '{target}' AND later_live),
            'fresh_live', count(*) FILTER (WHERE user_id = '{target}' AND id = {fresh} AND later_live),
            'overlap_live', count(*) FILTER (WHERE user_id = '{target}' AND id = {during} AND later_live),
            'neighbor_live', count(*) FILTER (WHERE user_id = '{neighbor}' AND live),
            'same_neighbor_live', count(*) FILTER (WHERE user_id = '{neighbor}'
                AND id = '{neighbor_session}' AND live)
        ) FROM sessions;
    """, deadline=deadline)
    require(deadline is None or time.monotonic() < deadline,
            "ForceLogout observation exceeded the key holder deadline")
    return result


def require_final_counts(actual, expected):
    message = "ForceLogout did not persist linked cutoffs, exact session effects and one audit event"
    require(isinstance(actual, dict), f"{message} (invalid counter object)")
    differences = []
    for counter, wanted in expected.items():
        observed = actual.get(counter)
        if type(observed) is int:
            if observed == wanted:
                continue
        elif counter not in actual:
            observed = "missing"
        else:
            observed = "invalid count"
        differences.append(f"{counter} (expected {wanted}, got {observed})")
    if actual.keys() - expected.keys():
        differences.append("unexpected counter fields")
    if differences:
        raise journey.Failed(f"{message}. " + ", ".join(differences))


def run(pods, env, mailbox, installation):
    b, c, d = pods
    serving = {pod: pod.instance_id() for pod in pods}
    suffix = secrets.token_hex(6)
    email, password = f"aa08-force-target-{suffix}@kaname.example.test", secrets.token_urlsafe(32)
    neighbor_email = f"aa08-force-neighbor-{suffix}@kaname.example.test"
    target, first = journey.register_and_verify(b, c, d, mailbox, email, password)
    neighbor, neighbor_cookie = journey.register_and_verify(c, d, b, mailbox, neighbor_email, secrets.token_urlsafe(32))
    second = password_login(b, c, email, password, target)
    first_session = journey.current(c, "first old session", first)
    second_session = journey.current(d, "second old session", second)
    neighbor_session = journey.current(b, "neighbor session before cutoff", neighbor_cookie)
    require(len({first_session, second_session, neighbor_session}) == 3,
            "ForceLogout did not start with three distinct sessions")
    old = (credentials(b, d, env, first), credentials(c, b, env, second))
    require(all(first_token != second_token for first_token, second_token in zip(*old, strict=True)),
            "ForceLogout requires two distinct token pairs")
    require(journey.token_claims(old[1][0]).get("sub") == target,
            "ForceLogout second token pair belongs to a different user")
    neighbor_bearer, _ = credentials(d, c, env, neighbor_cookie)
    target_project = personal_project(b, old[0][0], target, email)
    neighbor_project = personal_project(c, neighbor_bearer, neighbor, neighbor_email)
    require(target_project["id"] != neighbor_project["id"] and target_project["accountId"] != neighbor_project["accountId"],
            "ForceLogout requires two separate personal projects")

    # Authenticate promptly before ForceLogout. The preceding AA-07 journey
    # has completed its five-minute TTL window since using this TOTP fixture.
    operator, session = access.supervisor_login((d, b, c), env)
    operator_session = journey.current(c, "verified operator session", session)
    actor = journey.token_claims(operator).get("sub")
    require(len({actor, target, neighbor}) == 3, "ForceLogout requires three different people")
    refresh_window = time.monotonic() + 1.1
    for pod in pods:
        for bearer, _ in old:
            project_read(pod, "old bearer before ForceLogout", target_project, bearer)
        project_read(pod, "neighbor before ForceLogout", neighbor_project, neighbor_bearer)
    old_sessions = first_session, second_session
    initial = {
        "operations": 0, "matching_operations": 0,
        "cutoffs": 0, "minted_cutoffs": 0, "matching_cutoffs": 0, "events": 0, "matching_events": 0,
        "target_live": 2, "old_live": 2, "target_ended": 0, "old_ended": 0, "target_after_cutoff": 0,
        "family_ends": 0, "family_live": 3, "fresh_live": 0, "overlap_live": 0, "neighbor_live": 1, "same_neighbor_live": 1,
    }
    require(snapshot(installation, target, neighbor, actor, old_sessions, neighbor_session) == initial,
            "ForceLogout fixture has unexpected prior session or audit state")
    denials = 0
    for lower_acr in ("", "1"):
        force_logout(c, operator, operator_session, target, test_acr=lower_acr)
        require(snapshot(installation, target, neighbor, actor, old_sessions, neighbor_session) == initial,
                "Denied ForceLogout changed an operation, session, cutoff or audit event")
        denials += 1

    # The cutoff is sampled before operation persistence. Hold precisely
    # this synthetic operation until a subsequent login, issuance and
    # authorized reads have all completed. The DB proves the same writer
    # is still waiting on both sides of the login.
    time.sleep(max(0, refresh_window - time.monotonic()))
    before_reads, after_reads = [], []
    with ThreadPoolExecutor(max_workers=1) as pool:
        with overlap.hold_operation(installation, target, actor, old_sessions) as barrier:
            write = pool.submit(force_logout, c, operator, operator_session, target)
            barrier.wait_for_writer(write)
            during_cookie = password_login(b, d, email, password, target)
            during_session = journey.current(b, "concurrent login", during_cookie)
            require(during_session not in {*old_sessions, neighbor_session},
                    "Concurrent login reused a session identity")
            during_bearer, _ = credentials(d, b, env, during_cookie)
            require(during_bearer not in {bearer for bearer, _ in old}
                    and journey.token_claims(during_bearer).get("sub") == target,
                    "Concurrent login did not issue a distinct credential for the target")
            for pod in pods:
                project_read(pod, "concurrent login before ForceLogout commit", target_project, during_bearer)
                before_reads.append(pod.alias)
            barrier.assert_waiting(write)
            snapshot_deadline = barrier.resume_writer()
            # Keep teardown, queries and diagnostic logging off the path
            # from the RPC response to the first protected reads.
            identifier, writer = write.result()
            require(writer == actor, "ForceLogout was not recorded for the verified operator")
            route = access.PROJECTS + "/" + target_project["id"]
            # Check both warmed bearers on every replica before the other probes.
            # Each protected-resource request must refuse on its first attempt.
            for pod in pods:
                for bearer, _ in old:
                    journey.access_denied(pod, "old bearer after ForceLogout", route, bearer)
            for pod in pods:
                for cookie in (first, second):
                    journey.inactive(pod, "old cookie after ForceLogout", cookie)
                project_read(pod, "neighbor after ForceLogout", neighbor_project, neighbor_bearer)
                project_read(pod, "concurrent login after ForceLogout commit", target_project, during_bearer)
                after_reads.append(pod.alias)
            journey.current(c, "same concurrent login after ForceLogout", during_cookie, during_session)
            journey.invalid_grant(journey.refresh(b, "first old refresh after ForceLogout", env, old[0][1]))
            journey.invalid_grant(journey.refresh(d, "second old refresh after ForceLogout", env, old[1][1]))
            journey.current(d, "neighbor session after cutoff", neighbor_cookie, neighbor_session)
            status, receipt = d.front.json("GET", "/operations/" + identifier, operator)
            d.record("ForceLogout operation on peer", status)
            require(status == 200, "ForceLogout peer could not read the operation")
            require_peer_receipt(receipt, identifier)

            fresh = password_login(d, b, email, password, target)
            fresh_session = journey.current(c, "new session after ForceLogout", fresh)
            require(fresh_session not in {*old_sessions, neighbor_session, during_session}, "ForceLogout login reused a session identity")
            bearer, _ = credentials(c, d, env, fresh)
            journey.read_identity(d, "same person signed in after ForceLogout", bearer, target, email)
            for pod in pods:
                project_read(pod, "new bearer after ForceLogout", target_project, bearer)

            final = snapshot(installation, target, neighbor, actor, old_sessions, neighbor_session,
                             fresh_session, identifier, during_session, deadline=snapshot_deadline)
            require_final_counts(final, {
                "operations": 1, "matching_operations": 1,
                "cutoffs": 1, "minted_cutoffs": 1, "matching_cutoffs": 1, "events": 1, "matching_events": 1,
                "target_live": 2, "old_live": 0, "target_ended": 2, "old_ended": 2, "target_after_cutoff": 2,
                "family_ends": 2, "family_live": 3, "fresh_live": 1, "overlap_live": 1, "neighbor_live": 1, "same_neighbor_live": 1,
            })
    require(all(pod.instance_id() == instance for pod, instance in serving.items())
            and installation.ready(3) == {pod.name: pod.uid for pod in pods},
            "The ready replica set or a serving process changed during ForceLogout")
    print("AA-08 ForceLogout verified two revoked sessions, concurrent and later logins, a neighbor and one audit event",
          file=sys.stderr, flush=True)
    return {"writer": c.alias, "operation_reader": d.alias, "audit_events": final["events"], "step_up_denials": denials,
            "ended_sessions": final["target_ended"], "later_sessions": final["target_after_cutoff"],
            "overlap_reads_before": len(before_reads), "overlap_reads_after": len(after_reads),
            "overlap_before": sorted(before_reads), "overlap_after": sorted(after_reads),
            "overlap_live": final["overlap_live"], "family_ends": final["family_ends"],
            "family_live": final["family_live"], **barrier.evidence()}
