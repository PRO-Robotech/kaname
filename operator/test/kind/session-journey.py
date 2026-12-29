# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Cross-replica human ceremonies over the own installation's HTTPS listeners."""

import base64
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import re
import secrets
import sys
from threading import Barrier
import time
from urllib.parse import parse_qs, quote, urlencode

from seed_ceremony import STATE_BYTES, TOTP_STEP_S, b64u, token_claims, totp
from seed_login_lane import CSRF, FORM_COOKIE, LOGIN, REGISTER, SESSION_COOKIE, VERIFY_CONFIRM, cookie_value
from seed_own_stand import ASSERTION_TYPE, LETTER_BUDGET_S, LETTER_POLL_S, code_of, sign_client_assertion

SESSIONS = "/iam/v1/auth/sessions"
SESSION_END = SESSIONS + "/end"
RECOVERY = "/iam/v1/auth/recovery"
LOGOUT = "/iam/v1/auth/logout"
MFA = "/iam/v1/auth/second-factor"
STEP_UP = "/iam/v1/auth/step-up"
TOKEN = "/iam/v1/token"
AUTHORIZE = "/iam/v1/authorize"
ME = "/iam/v1/me"
JWKS = "/.well-known/kaname/jwks.json"
SERVICE_ACCOUNTS = "/iam/v1/serviceAccounts"
CREATE_SERVICE_ACCOUNT = "create service account"
REVOKE_MACHINE_KEY = "revoke machine grant key"
ISSUER = "https://kaname.example.test"
FEDERATED_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer"
VERDICT_CACHE_S = 30


class Failed(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Failed(message)


@dataclass(repr=False)
class Reply:
    step: str
    status: int
    raw: str
    cookies: list

    def expect(self, expected):
        require(self.status == expected, f"{self.step} returned HTTP {self.status}, expected {expected}")
        return self

    def document(self):
        try:
            doc = json.loads(self.raw)
        except ValueError:
            raise Failed(f"{self.step} returned malformed JSON") from None
        require(isinstance(doc, dict), f"{self.step} did not return a JSON object")
        return doc

    def carrier(self):
        return cookie_value(self.cookies, SESSION_COOKIE)

    def refused(self, status=401, code=16, reason=None):
        doc = self.expect(status).document()
        require(doc.get("code") == code and not self.carrier(), f"{self.step} did not return the expected refusal")
        if reason is not None:
            require(any(detail.get("reason") == reason for detail in doc.get("details", [])),
                    f"{self.step} did not identify the expected reason")
        return self


def lane(pod, step, method, path, *, body=None, cookies=None):
    status, headers, raw = pod.lane.ask(method, path, body=body, cookies=cookies)
    pod.record(step, status)
    return Reply(step, status, raw, headers)


def form(pod, step, name, bearer=None):
    cookies = {SESSION_COOKIE: bearer} if bearer else {}
    reply = lane(pod, step, "GET", f"{CSRF}?form={name}", cookies=cookies).expect(200)
    token = reply.document().get("csrfToken")
    ctx = cookie_value(reply.cookies, FORM_COOKIE)
    require(isinstance(token, str) and token and ctx, f"{step} did not issue a CSRF token and form cookie")
    return {**cookies, FORM_COOKIE: ctx}, token


def submit(pod, step, path, context, **fields):
    cookies, token = context
    return lane(pod, step, "POST", path, body={"csrfToken": token, **fields}, cookies=cookies)


def issued(reply, *, verified=True, level="1", user=None):
    doc = reply.expect(200).document()
    carrier = reply.carrier()
    session = doc.get("session", {})
    require(carrier and session.get("emailVerified") is verified and session.get("assuranceLevel") == level,
            f"{reply.step} did not issue a session with the expected verification and assurance")
    if user is not None:
        require(doc.get("user", {}).get("id") == user, f"{reply.step} did not authenticate the expected person")
    return carrier


def current(pod, step, bearer, expected=None):
    reply = lane(pod, step, "GET", SESSIONS, cookies={SESSION_COOKIE: bearer}).expect(200)
    rows = reply.document().get("sessions")
    require(isinstance(rows, list) and all(isinstance(row, dict) for row in rows),
            f"{step} did not return a sessions list")
    ids = [row.get("id") for row in rows if row.get("current") is True]
    require(len(ids) == 1 and isinstance(ids[0], str) and ids[0] and (expected is None or ids[0] == expected),
            f"{step} did not identify the same single current session")
    return ids[0]


def inactive(pod, step, bearer):
    lane(pod, step, "GET", SESSIONS, cookies={SESSION_COOKIE: bearer}).refused()


def race(first, second):
    gate = Barrier(2)

    def start(request):
        gate.wait(timeout=10)
        return request()

    with ThreadPoolExecutor(max_workers=2) as pool:
        requests = [pool.submit(start, request) for request in (first, second)]
        return [request.result() for request in requests]


def single_winner(replies, refusal):
    successes = [i for i, reply in enumerate(replies) if reply.status == 200]
    require(len(successes) == 1,
            " and ".join(f"{reply.step} returned HTTP {reply.status}" for reply in replies)
            + "; expected exactly one success")
    winner = successes[0]
    refusal(replies[1 - winner])
    return winner, replies[winner]


def collect_failures(checks):
    failures = []
    for check in checks:
        try:
            check()
        except Failed as error:
            failures.append(str(error))
    return failures


def recovery_code(letter):
    parts = re.split(r"(?m)^Код восстановления:\s*$", letter.replace("\r\n", "\n"), maxsplit=1)
    return next((line.strip() for line in parts[1].splitlines() if line.strip()), None) if len(parts) == 2 else None


def await_letter(mailbox, email, extract, step):
    deadline = time.monotonic() + LETTER_BUDGET_S
    while time.monotonic() < deadline:
        for letter in mailbox.letters(email):
            code = extract(letter)
            if code:
                return code
        time.sleep(LETTER_POLL_S)
    raise Failed(f"{step} code did not reach the synthetic mailbox")


def register_and_verify(a, b, c, mailbox, email, password):
    context = form(b, "registration form", "register")
    reply = submit(a, "registration", REGISTER, context, email=email, password=password)
    unverified = issued(reply, verified=False)
    user = reply.document().get("user", {}).get("id")
    require(isinstance(user, str) and re.fullmatch(r"usr[a-z0-9]{17}", user), "Registration did not identify the person")
    lane(c, "unverified session denied", "GET", SESSIONS,
         cookies={SESSION_COOKIE: unverified}).refused(403, 7, "EMAIL_NOT_VERIFIED")
    code = await_letter(mailbox, email, code_of, "Verification")
    first = form(a, "first verification form", "verify-email-confirm", unverified)
    second = form(a, "second verification form", "verify-email-confirm", unverified)
    replies = race(lambda: submit(b, "first email confirmation", VERIFY_CONFIRM, first, code=code),
                   lambda: submit(c, "second email confirmation", VERIFY_CONFIRM, second, code=code))
    _, winner = single_winner(replies, lambda reply: reply.refused())
    verified = issued(winner)
    require(verified != unverified, "Email confirmation did not rotate the session cookie")
    inactive(a, "old verification cookie denied", unverified)
    current(a, "verified session visible on registration pod", verified)
    retry = form(b, "verification repeat form", "verify-email-confirm", verified)
    submit(c, "email confirmation repeated", VERIFY_CONFIRM, retry, code=code).refused(400, 9, "EMAIL_ALREADY_VERIFIED")
    return user, verified


def recover(a, b, c, mailbox, email, password, user, previous):
    requested = form(c, "recovery request form", "recovery")
    reply = submit(b, "recovery requested", RECOVERY, requested, email=email).expect(200)
    require(reply.document().get("nextStep") and not reply.carrier(), "Recovery request did not return the next step")
    code = await_letter(mailbox, email, recovery_code, "Recovery")
    first = form(b, "first recovery completion form", "recovery-complete")
    second = form(b, "second recovery completion form", "recovery-complete")
    candidates = [secrets.token_urlsafe(32), secrets.token_urlsafe(32)]
    replies = race(
        lambda: submit(a, "first recovery completion", RECOVERY + "/complete", first,
                       email=email, code=code, newPassword=candidates[0]),
        lambda: submit(c, "second recovery completion", RECOVERY + "/complete", second,
                       email=email, code=code, newPassword=candidates[1]),
    )
    index, winner = single_winner(replies, lambda reply: reply.refused())
    carrier = issued(winner, user=user)
    current(b, "recovered session on request pod", carrier)
    inactive(b, "old cookie denied after recovery", previous)
    repeated = form(c, "same recovery request form", "recovery-complete")
    submit(b, "same recovery code and password denied", RECOVERY + "/complete", repeated,
           email=email, code=code, newPassword=candidates[index]).refused()
    for label, secret in (("old", password), ("losing", candidates[1 - index])):
        context = form(c, f"{label} password login form", "login")
        submit(b, f"{label} password denied", LOGIN, context, email=email, password=secret).refused()
    return candidates[index]


def authorization(pod, step, env, bearer, *, refused=False):
    verifier = b64u(secrets.token_bytes(32))
    state = b64u(secrets.token_bytes(STATE_BYTES))
    redirect = env["oauthRedirectUri"]
    query = urlencode({
        "response_type": "code", "client_id": env["oauthClientId"], "redirect_uri": redirect,
        "scope": "openid", "state": state,
        "code_challenge": b64u(hashlib.sha256(verifier.encode("ascii")).digest()),
        "code_challenge_method": "S256",
    })
    status, headers, _ = pod.front.http(pod.front.issuance + AUTHORIZE + "?" + query,
                                       headers={"Cookie": f"{SESSION_COOKIE}={bearer}"})
    pod.record(step, status)
    location = next((value for key, value in headers.items() if key.lower() == "location"), "")
    base, _, params = location.partition("?")
    require(status == 302 and base == redirect and "#" not in params, f"{step} did not redirect to the OAuth client")
    fields = parse_qs(params, keep_blank_values=True)
    if refused:
        require(fields == {"state": [state], "error": ["login_required"]},
                f"{step} did not refuse an ended session")
        return None
    codes = fields.get("code", [])
    known_errors = {"access_denied", "invalid_request", "invalid_scope", "login_required", "server_error",
                    "temporarily_unavailable", "unauthorized_client"}
    errors = fields.get("error", [])
    outcome = errors[0] if len(errors) == 1 and errors[0] in known_errors else "unexpected redirect parameters"
    require(len(codes) == 1 and codes[0] and fields.get("state") == [state] and "error" not in fields,
            f"{step} did not return a unique authorization code for this request ({outcome})")
    return {"grant_type": "authorization_code", "code": codes[0], "code_verifier": verifier,
            "redirect_uri": redirect}


def token(pod, step, env, fields):
    basic = ":".join(quote(env[key], safe="") for key in ("oauthClientId", "oauthClientSecret"))
    auth = "Basic " + base64.b64encode(basic.encode("ascii")).decode("ascii")
    status, _, raw = pod.front.http(pod.front.issuance + TOKEN, method="POST",
                                    headers={"Authorization": auth}, form=fields)
    pod.record(step, status)
    return Reply(step, status, raw, [])


def pair(reply):
    doc = reply.expect(200).document()
    require(all(isinstance(doc.get(key), str) and doc[key] for key in ("access_token", "refresh_token"))
            and doc.get("token_type", "").lower() == "bearer" and doc.get("scope") == "openid"
            and type(doc.get("expires_in")) is int and doc["expires_in"] > 0,
            f"{reply.step} did not issue a valid OAuth token pair")
    return doc["access_token"], doc["refresh_token"]


def invalid_grant(reply):
    doc = reply.expect(400).document()
    require(doc.get("error") == "invalid_grant" and not {"access_token", "refresh_token"} & doc.keys(),
            f"{reply.step} did not deny the OAuth grant")


def refresh(pod, step, env, bearer):
    return token(pod, step, env, {"grant_type": "refresh_token", "refresh_token": bearer})


def read_identity(pod, step, bearer, user, email, *, level="1"):
    claims = token_claims(bearer)
    require(claims.get("sub") == user and claims.get("kaname_principal_type") == "user" and str(claims.get("acr")) == level,
            f"{step} received a token with a different identity or assurance level")
    status, doc = pod.front.json("GET", ME, bearer)
    pod.record(step, status)
    require(status == 200 and doc.get("subject") == f"user:{user}" and doc.get("userId") == user
            and doc.get("email") == email and doc.get("systemAdmin") is not True,
            f"{step} did not confirm the ordinary person (HTTP {status})")
    return doc


def access_denied(pod, step, route, bearer):
    status, doc = pod.front.json("GET", route, bearer)
    pod.record(step, status)
    require((status, doc.get("code")) == (401, 16), f"{step} did not refuse the previous token (HTTP {status})")


def allowed_account(pod, step, route, bearer, account):
    status, doc = pod.front.json("GET", route, bearer)
    pod.record(step, status)
    require(status == 200 and doc.get("id") == account, f"{step} did not confirm the owned account (HTTP {status})")


def check_replays(b, c, d, env, session, user, email, independent):
    # The own profile admits five token requests per OAuth client each second.
    # Keep the concurrent pairs together and give the independent cases separate windows.
    time.sleep(1.1)
    form_code = authorization(c, "authorization for concurrent exchange", env, session)
    replies = race(lambda: token(b, "first concurrent exchange", env, form_code),
                   lambda: token(d, "second concurrent exchange", env, form_code))
    _, winner = single_winner(replies, invalid_grant)
    access, next_refresh = pair(winner)
    access_denied(c, "access denied after code replay", ME, access)
    invalid_grant(refresh(c, "family refresh denied after code replay", env, next_refresh))
    changed = {**form_code, "code_verifier": b64u(secrets.token_bytes(32))}
    invalid_grant(token(c, "changed exchange rejected", env, changed))

    time.sleep(1.1)
    form_code = authorization(d, "authorization for concurrent refresh", env, session)
    access, original_refresh = pair(token(c, "exchange for concurrent refresh", env, form_code))
    read_identity(b, "peer accepted grant before refresh replay", access, user, email)
    replies = race(lambda: refresh(b, "first concurrent refresh", env, original_refresh),
                   lambda: refresh(d, "second concurrent refresh", env, original_refresh))
    _, winner = single_winner(replies, invalid_grant)
    rotated_access, rotated_refresh = pair(winner)
    require(rotated_access != access and rotated_refresh != original_refresh,
            "Single refresh winner did not issue a fresh token pair")
    failures = collect_failures((
        lambda: access_denied(b, "prior token denied by the same peer after refresh replay", ME, access),
        lambda: access_denied(c, "prior token denied by an unprimed peer after refresh replay", ME, access),
        lambda: access_denied(d, "rotated token denied after refresh replay", ME, rotated_access),
        lambda: invalid_grant(refresh(c, "rotated refresh denied after family revocation", env, rotated_refresh)),
        lambda: read_identity(c, "independent OAuth family survives replay", independent, user, email),
    ))
    require(not failures, " | ".join(failures))


def signing_kid(bearer):
    header = bearer.split(".", 1)[0]
    value = json.loads(base64.urlsafe_b64decode(header + "=" * (-len(header) % 4)))
    kid = value.get("kid")
    require(isinstance(kid, str) and re.fullmatch(r"[a-zA-Z0-9_.-]{1,120}", kid),
            "The issued token did not identify a signing key")
    return kid


def key_set(pod, step):
    status, raw = pod.read_jwks()
    pod.record(step, status)
    keys = Reply(step, status, raw, []).expect(200).document().get("keys")
    require(isinstance(keys, list) and all(isinstance(key, dict) and isinstance(key.get("kid"), str)
                                           for key in keys), "The signing key set was malformed")
    fields = {key["kid"]: key for key in keys}
    require(len(fields) == len(keys) and keys, "The signing key set was empty or had duplicate identifiers")
    return fields


def check_rotation(b, c, d, env, session, user, email, old, retire):
    time.sleep(1.1)  # New window after the concurrent refresh case.
    old_kid = signing_kid(old)
    before = [key_set(pod, "signing key publication before rotation") for pod in (b, c, d)]
    require(all(keys == before[0] and old_kid in keys for keys in before),
            "The replicas did not publish the same signing key set before rotation")
    retire(b, old_kid)
    form_code = authorization(c, "authorization after signing key rotation", env, session)
    new, _ = pair(token(d, "exchange after signing key rotation", env, form_code))
    new_kid = signing_kid(new)
    require(new_kid != old_kid and new_kid not in before[0], "The signing key was not rotated")
    after = [key_set(pod, "signing key publication after rotation") for pod in (b, c, d)]
    require(all(keys == after[0] and new_kid in keys and keys.get(old_kid) == before[0][old_kid] for keys in after),
            "Replicas did not agree on the new and retained signing keys")
    for pod in (b, c, d):
        read_identity(pod, "previous signer accepted during overlap", old, user, email)
        read_identity(pod, "replacement signer accepted", new, user, email)
    return new


def check_mfa(b, c, d, env, email, password, user):
    context = form(b, "MFA session login form", "login")
    original = issued(submit(c, "MFA session login", LOGIN, context, email=email, password=password), user=user)
    context = form(d, "MFA enrollment form", "second-factor", original)
    reply = submit(b, "MFA enrollment", MFA + "/enroll", context).expect(200)
    secret = reply.document().get("secret")
    require(isinstance(secret, str) and secret and not reply.carrier(), "MFA enrollment did not start")
    remaining = TOTP_STEP_S - time.time() % TOTP_STEP_S
    if remaining < 2:
        time.sleep(remaining + 0.1)
    code = totp(secret, int(time.time()) // TOTP_STEP_S)
    replies = race(lambda: submit(c, "first MFA confirmation", MFA + "/confirm", context, code=code),
                   lambda: submit(d, "second MFA confirmation", MFA + "/confirm", context, code=code))

    def second_factor_refusal(reply):
        if reply.status == 409:
            reply.refused(409, 6, "SECOND_FACTOR_ALREADY_ENROLLED")
        else:
            reply.refused()
        require("backupCodes" not in reply.document(), "A losing MFA confirmation returned backup codes")

    _, reply = single_winner(replies, second_factor_refusal)
    raised = issued(reply, level="2")
    codes = reply.document().get("backupCodes")
    require(raised != original and isinstance(codes, list) and codes
            and len(codes) == len(set(codes)), "MFA did not rotate the cookie and issue a backup code set")
    inactive(d, "old cookie denied after MFA", original)
    current(b, "raised session on enrollment pod", raised)
    submit(d, "MFA confirmation replay denied with old cookie", MFA + "/confirm", context, code=code).refused()
    again = form(d, "MFA repeat form", "second-factor", raised)
    submit(b, "MFA confirmation replay denied with current cookie", MFA + "/confirm", again, code=code).refused(
        409, 6, "SECOND_FACTOR_ALREADY_ENROLLED")
    form_code = authorization(d, "authorization for raised session", env, raised)
    access, _ = pair(token(b, "exchange for raised session", env, form_code))
    read_identity(c, "level-two token accepted", access, user, email, level="2")
    return raised, access, codes


def check_backup_code(b, c, d, env, email, password, user, codes):
    inputs = []
    for maker, processor in ((b, c), (c, d)):
        context = form(maker, "backup-code login form", "login")
        inputs.append(issued(submit(processor, "password login before backup code", LOGIN, context,
                                    email=email, password=password), user=user))
    require(inputs[0] != inputs[1], "Backup-code race did not start with two sessions")
    first = form(b, "first backup-code step-up form", "step-up", inputs[0])
    second = form(d, "second backup-code step-up form", "step-up", inputs[1])
    replies = race(lambda: submit(c, "first backup-code step-up", STEP_UP, first,
                                  method="lookup_secret", code=codes[0]),
                   lambda: submit(d, "second backup-code step-up", STEP_UP, second,
                                  method="lookup_secret", code=codes[0]))
    index, winner = single_winner(replies, lambda reply: reply.refused())
    target = issued(winner, level="2")
    usage = winner.document().get("backupCodeSet", {})
    require(target != inputs[index] and usage.get("remaining") == len(codes) - 1 and usage.get("total") == len(codes),
            "The backup-code winner did not rotate the session and consume exactly one code")
    inactive(b, "backup-code winner's previous cookie denied", inputs[index])
    target_id = current(d, "backup-code winner session visible", target)

    again = form(c, "backup-code retry form on losing session", "step-up", inputs[1 - index])
    submit(b, "backup-code replay denied for the other session", STEP_UP, again,
           method="lookup_secret", code=codes[0]).refused()
    status = lane(d, "backup-code consumption visible on another pod", "GET", MFA,
                  cookies={SESSION_COOKIE: target}).expect(200).document()
    remaining = status.get("backupCodeSet", {})
    require(remaining.get("remaining") == usage["remaining"] and remaining.get("total") == usage["total"],
            "The backup-code replay changed the remaining set")

    code = authorization(b, "authorization after backup-code step-up", env, target)
    access, renewal = pair(token(d, "exchange after backup-code step-up", env, code))
    claim = token_claims(access)
    require(claim.get("sub") == user and str(claim.get("acr")) == "2", "Backup-code exchange did not issue a level-two token")
    return target, target_id, access, renewal


def check_targeted_end(b, c, d, env, controller, control_access, target, account, user, email):
    bearer, session_id, access, renewal = target
    route = "/iam/v1/accounts/" + account
    first = form(b, "first selected-session end form", "session-end", controller)
    second = form(c, "second selected-session end form", "session-end", controller)
    warmed = {pod: pod.instance_id() for pod in (c, d)}
    start = time.monotonic()
    for pod in warmed:
        allowed_account(pod, "target session authorized before selected end", route, access, account)
    allowed_account(d, "separate session authorized before selected end", route, control_access, account)

    def refused(reply):
        reply.refused(404, 5, "SESSION_NOT_FOUND")

    replies = race(lambda: submit(b, "first selected-session end", SESSION_END, first, sessionId=session_id),
                   lambda: submit(c, "second selected-session end", SESSION_END, second, sessionId=session_id))
    _, winner = single_winner(replies, refused)
    require(winner.document() == {"ended": True} and not winner.carrier(), "Selected end changed the acting cookie")
    for pod, instance in warmed.items():
        access_denied(pod, "warmed peer denied selected session token", route, access)
        require(pod.instance_id() == instance, "Selected revocation restarted a previously warmed peer")
    require(time.monotonic() - start < VERDICT_CACHE_S, "Selected revocation did not reach the warmed peers inside the cache window")

    inactive(b, "selected session cookie denied", bearer)
    refused(submit(d, "same selected-session end denied", SESSION_END, first, sessionId=session_id))
    invalid_grant(refresh(c, "selected session refresh denied", env, renewal))
    read_identity(b, "separate level-two token survives selected end", control_access, user, email, level="2")
    current(d, "acting session survives selected end", controller)


def machine_exchange(pod, step, proof):
    status, _, raw = pod.front.http(pod.front.issuance + TOKEN, method="POST", form={"audience": ISSUER, **proof})
    pod.record(step, status)
    return Reply(step, status, raw, [])


def invalid_client(reply):
    require(reply.expect(401).document() == {"error": "invalid_client"}, f"{reply.step} did not deny the client assertion")


def machine_access(reply, service, key_id):
    doc = reply.expect(200).document()
    access = doc.get("access_token")
    require(isinstance(access, str) and access and doc.get("token_type", "").lower() == "bearer"
            and type(doc.get("expires_in")) is int and doc["expires_in"] > 0 and "refresh_token" not in doc,
            f"{reply.step} did not issue a machine bearer")
    claims = token_claims(access)
    require(claims.get("sub") == service and claims.get("kaname_principal_type") == "service_account"
            and claims.get("kaname_sa_key_id") == key_id, f"{reply.step} issued the wrong service identity")
    return access


def machine_identity(pod, step, bearer, service):
    status, doc = pod.front.json("GET", ME, bearer)
    pod.record(step, status)
    require(status == 200 and doc.get("subject") == "service_account:" + service and doc.get("systemAdmin") is not True,
            f"{step} did not authenticate the synthetic service account")


def check_machine_grant(b, c, d, admin, path, service, key_id, proof):
    shared_proof = proof()
    replies = race(lambda: machine_exchange(b, "first concurrent machine grant", shared_proof),
                   lambda: machine_exchange(c, "second concurrent machine grant", shared_proof))
    _, winner = single_winner(replies, invalid_client)
    access = machine_access(winner, service, key_id)
    invalid_client(machine_exchange(d, "same proof refused on third pod", shared_proof))
    machine_identity(c, "machine token admitted on first peer", access, service)
    machine_identity(d, "machine token admitted on second peer", access, service)
    independent = machine_access(machine_exchange(d, "fresh proof for the same key succeeds", proof()), service, key_id)
    machine_identity(d, "fresh machine token admitted before key revocation", independent, service)

    b.operation(REVOKE_MACHINE_KEY, "DELETE", path + "/keys/" + key_id, admin, None)
    access_denied(c, "machine token denied on first warmed peer after key revocation", ME, access)
    access_denied(d, "machine token denied on second warmed peer after key revocation", ME, access)
    access_denied(d, "fresh machine token denied after key revocation", ME, independent)
    invalid_client(machine_exchange(c, "fresh proof with revoked key denied", proof()))
    status, listing = c.front.json("GET", path + "/keys", admin)
    c.record("revoked key absent from peer listing", status)
    require(status == 200 and not listing.get("keys") and not listing.get("nextPageToken"), "The revoked key remained visible")


def check_client_assertion(b, c, d, admin, account, report_create_attempts=None):
    started = datetime.now(timezone.utc)
    created = b.operation(CREATE_SERVICE_ACCOUNT, "POST", SERVICE_ACCOUNTS, admin,
                          {"accountId": account, "name": "aa08-" + secrets.token_hex(6)},
                          on_conflict=(None if report_create_attempts is None
                                       else lambda: report_create_attempts((b, c, d), started)))
    service = created.get("id")
    require(isinstance(service, str) and re.fullmatch(r"sva[a-z0-9]{17}", service),
            "Service account creation did not identify the service account")
    path = SERVICE_ACCOUNTS + "/" + service
    status, row = c.front.json("GET", path, admin)
    c.record("service account visible in owned account", status)
    require(status == 200 and row.get("id") == service and row.get("accountId") == account,
            "Service account creation returned a different account")
    status, key_operation = d.front.json("POST", path + "/keys", admin, body={"description": "AA-08", "ttlSeconds": 900})
    d.record("issue client assertion key", status)
    operation_id = key_operation.get("id")
    require(status == 200 and isinstance(operation_id, str) and re.fullmatch(r"iop[a-z0-9]+", operation_id)
            and key_operation.get("done") is True and "error" not in key_operation,
            "Client assertion key issuance did not complete")
    issued = key_operation.get("response", {})
    key_id = issued.get("keyId")
    private = issued.get("privateKeyPem")
    require(isinstance(key_id, str) and re.fullmatch(r"soc[a-z0-9]{17}", key_id) and issued.get("clientId") == key_id
            and issued.get("key", {}).get("svaId") == service and isinstance(private, str) and private,
            "Key issuance did not return the one-time material for the service account")
    status, receipt = c.front.json("GET", "/operations/" + operation_id, admin)
    c.record("completed key issuance receipt on peer", status)
    require(status == 200 and receipt.get("id") == operation_id and receipt.get("done") is True
            and receipt.get("response") == {"@type": "type.googleapis.com/google.protobuf.Empty", "value": {}},
            "The cross-pod key issuance receipt did not redact the one-time key material")

    def proof():
        return {"grant_type": "client_credentials", "client_assertion_type": ASSERTION_TYPE,
                "client_assertion": sign_client_assertion(key_id, private, key_id, ISSUER)}

    check_machine_grant(b, c, d, admin, path, service, key_id, proof)
    return service, path


def check_federated_assertion(b, c, d, admin, service, path):
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, utils

    issuer = f"https://aa08-{secrets.token_hex(8)}.invalid"
    subject = "workload:aa08"
    signer = ec.generate_private_key(ec.SECP256R1())
    public = signer.public_key().public_bytes(serialization.Encoding.PEM,
                                              serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")
    receipt = d.operation("register federated issuer", "POST", path + "/keys", admin, {
        "description": "AA-08 federation", "ttlSeconds": 900, "trustedSubjects": [{
            "issuer": issuer, "subjectPattern": "^" + subject + "$", "publicKeyPem": public, "keyAlgorithm": "ES256",
        }],
    })
    require(not any(receipt.get(field) for field in ("privateKeyPem", "publicKeyPem", "secret", "clientSecret")),
            "Federated registration issued unexpected key material")
    status, listing = c.front.json("GET", path + "/keys", admin)
    c.record("federated key visible on peer", status)
    keys = listing.get("keys", [])
    require(status == 200 and len(keys) == 1 and isinstance(keys[0], dict)
            and not listing.get("nextPageToken"), "Federated registration was not visible to a peer")
    key_id = keys[0].get("id")
    require(isinstance(key_id, str) and re.fullmatch(r"soc[a-z0-9]{17}", key_id) and keys[0].get("svaId") == service
            and keys[0].get("credentialKind") == "CREDENTIAL_KIND_FEDERATED",
            "The peer did not report a federated key for the service account")

    def proof():
        now = int(time.time())
        header = {"alg": "ES256", "typ": "JWT"}
        claims = {"iss": issuer, "sub": subject, "aud": ISSUER, "iat": now, "exp": now + 120,
                  "jti": secrets.token_hex(16)}
        content = ".".join(b64u(json.dumps(part, separators=(",", ":")).encode()) for part in (header, claims))
        signature = signer.sign(content.encode("ascii"), ec.ECDSA(hashes.SHA256()))
        r, s = utils.decode_dss_signature(signature)
        assertion = content + "." + b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
        return {"grant_type": FEDERATED_GRANT, "assertion": assertion}

    check_machine_grant(b, c, d, admin, path, service, key_id, proof)


def run(pods, env, mailbox, delete, replace, retire, phase, check_access, prepare_recovery,
        report_create_attempts):
    a, b, c = pods
    email = f"aa08-{secrets.token_hex(8)}@kaname.example.test"
    password = secrets.token_urlsafe(32)
    phase("mail_confirmation")
    user, original = register_and_verify(a, b, c, mailbox, email, password)
    phase("recovery")
    password = recover(a, b, c, mailbox, email, password, user, original)

    # Leave a second person's committed request pending across the first
    # replacement. Do this before issuing the short-lived OAuth code.
    prepare_recovery(a, b, c)
    phase("session_handoff")

    context = form(b, "password login form", "login")
    signed_in = issued(submit(a, "password login", LOGIN, context, email=email, password=password), user=user)
    session_id = current(b, "current session before replacement", signed_in)
    form_code = authorization(a, "authorization on original pod", env, signed_in)
    delete(a)
    current(c, "session survives source pod deletion", signed_in, session_id)
    access, old_refresh = pair(token(b, "exchange after source pod deletion", env, form_code))
    d = replace(a)
    current(d, "replacement pod resolves the same session", signed_in, session_id)
    read_identity(c, "access token accepted after replacement", access, user, email)
    access2, refresh2 = pair(refresh(d, "refresh on replacement pod", env, old_refresh))
    require(access2 != access and refresh2 != old_refresh, "Refresh did not rotate both tokens")
    identity = read_identity(b, "rotated token accepted by peer", access2, user, email)
    accounts = [item.get("accountId") for item in identity.get("accounts", []) if "owner" in item.get("roles", [])]
    require(len(accounts) == 1 and isinstance(accounts[0], str) and re.fullmatch(r"acc[a-z0-9]{17}", accounts[0]),
            "Synthetic person did not own exactly one account")
    account = accounts[0]
    route = "/iam/v1/accounts/" + account
    phase("oauth_replay")
    replay_failure = None
    try:
        check_replays(b, c, d, env, signed_in, user, email, access2)
    except Failed as error:
        # The remaining cases use another OAuth family. Keep their evidence
        # while preserving the replay failure and suppressing a passed receipt.
        replay_failure = error
        print(f"AA-08 OAuth replay failed: {error}", file=sys.stderr, flush=True)
    phase("key_rotation")
    new = check_rotation(b, c, d, env, signed_in, user, email, access2, retire)
    phase("revocation")
    warm = {pod: pod.instance_id() for pod in (c, d)}
    for pod in (b, c, d):
        allowed_account(pod, "owned account accepted before logout", route, access2, account)
        allowed_account(pod, "owned account accepted with new key before logout", route, new, account)

    context = form(d, "logout form", "logout", signed_in)
    delete(b)  # A replica that had accepted the credentials is absent when logout commits.
    reply = submit(c, "logout", LOGOUT, context).expect(200)
    require(reply.carrier() == "" and reply.document() == {}, "Logout did not clear the session cookie")
    logout_failures = []
    for pod in (c, d):
        inactive(pod, "ended session cookie denied", signed_in)
        logout_failures.extend(collect_failures((
            lambda: access_denied(pod, "previous signer token denied after logout", route, access2),
            lambda: access_denied(pod, "new signer token denied after logout", route, new),
        )))
        require(pod.instance_id() == warm[pod], "A previously warmed replica restarted before the refusal")
    if logout_failures:
        print("AA-08 cached logout checks failed: " + " | ".join(logout_failures), file=sys.stderr, flush=True)
    b = replace(b)
    inactive(b, "cold replica denied ended session", signed_in)
    access_denied(b, "cold replica denied previous token", route, access2)
    authorization(b, "ended session denied authorization", env, signed_in, refused=True)
    invalid_grant(refresh(d, "ended session denied refresh", env, refresh2))
    repeated = submit(b, "repeated logout", LOGOUT, context).expect(200)
    require(repeated.carrier() == "" and repeated.document() == {}, "Repeated logout did not preserve its public outcome")
    inactive(d, "repeated logout still denies old cookie", signed_in)
    phase("mfa")
    raised, admin, codes = check_mfa(b, c, d, env, email, password, user)
    phase("backup_code")
    target = check_backup_code(b, c, d, env, email, password, user, codes)
    phase("selected_session_end")
    check_targeted_end(b, c, d, env, raised, admin, target, account, user, email)
    phase("client_assertion")
    service, path = check_client_assertion(b, c, d, admin, account, report_create_attempts)
    phase("federated_assertion")
    check_federated_assertion(b, c, d, admin, service, path)
    failures = ([str(replay_failure)] if replay_failure is not None else []) + logout_failures
    require(not failures, " | ".join(failures))
    return check_access((b, c, d), account, admin, user)
