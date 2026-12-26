# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""S28 recovery admission and delivery through the existing Kind pod handoff."""

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from http.client import HTTPSConnection
import json
from pathlib import Path
import re
import secrets
import time
from urllib.parse import urlsplit

from seed_login_lane import CSRF, FORM_COOKIE, REGISTER, SESSION_COOKIE, VERIFY_CONFIRM, cookie_value
from seed_own_stand import LETTER_BUDGET_S, LETTER_POLL_S, code_of

RECOVERY = "/iam/v1/auth/recovery"
EMAIL_CHANGE = "/iam/v1/auth/email-change"
NEXT_STEP = ("a letter with a recovery code is sent if this address can recover access; "
             "if no letter arrives, request again later, sign in and confirm the address, "
             "or ask an administrator to reset your sign-in methods")
# The existing KanameInstallation posture. The probe fills the real windows
# over HTTPS and checks their counters, without changing the configuration.
SOURCE_LIMIT = 50
RECIPIENT_LIMIT = 3


class Failed(ValueError):
    """A recovery finding safe to write to CI diagnostics."""


def require(condition, message):
    if not condition:
        raise Failed(message)


def expected_evidence():
    return {
        "schema": 1,
        "pairs": {name: {"http": [200, 200], "same_next_step": True, "set_cookie": 0}
                  for name in ("open", "source_full", "recipient_full", "address_moved", "expired")},
        "source_window": {"charged": SOURCE_LIMIT, "extra_admissions": 0},
        "recipient_window": {"charged": RECIPIENT_LIMIT, "extra_letters": 0, "prior_code_preserved": True},
        "no_late_issuance": ["address_moved", "expired", "registered_after_admission"],
        "rolled_back_admission": {"http": 503, "durable_requests": 0},
        "discarded_response": {"durable_requests": 1, "mail_obligations": 1, "recipient_charges": 1},
        "handoff": {"source": "A", "replacement": "A2", "pending_before_and_after_deletion": 1,
                    "replacement_codes": 1, "mail_obligations": 1, "recipient_charges": 1,
                    "mail_deadline_matches": True, "completion_http": 200, "replay_http": 401},
        "unverified_address_issued": True,
        "independent_key_issued_while_held": True,
        "anonymized_queue": True,
        "fixture_removed": True,
    }


def validate_evidence(value):
    require(isinstance(value, dict) and json.dumps(value, sort_keys=True) == json.dumps(expected_evidence(), sort_keys=True),
            "Invalid S28 recovery evidence")


def literal(value):
    require(isinstance(value, str) and re.fullmatch(r"[a-z0-9@.:-]+", value), "Invalid recovery fixture coordinate")
    return "'" + value + "'"


def await_observation(description, observe, *, seconds=20, interval=0.2):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = observe()
        if result:
            return result
        time.sleep(interval)
    raise Failed("Timed out observing " + description)


def response(raw, step):
    try:
        result = json.loads(raw)
    except (ValueError, RecursionError):
        raise Failed(step + " returned malformed JSON") from None
    require(isinstance(result, dict), step + " did not return an object")
    return result


def anonymous_reply(reply):
    status, headers, body = reply
    require(status == 200, f"Recovery request returned HTTP {status}, expected 200")
    require(not headers and response(body, "Recovery request") == {"nextStep": NEXT_STEP},
            "Recovery request disclosed a result or set a cookie")
    return body


def refused(reply, code, expected, step):
    status, headers, raw = reply
    require(status == expected and not headers, f"{step} returned HTTP {status}, expected {expected} without cookies")
    result = response(raw, step)
    require(result.get("code") == code and set(result) <= {"code", "message", "details"},
            step + " did not return the expected public refusal")


def letter_code(letter, heading):
    lines = letter.replace("\r\n", "\n").splitlines()
    for number, line in enumerate(lines):
        if line.strip() == heading:
            return next((item.strip() for item in lines[number + 1:] if item.strip()), None)
    return None


def message_id(letter):
    head = letter.replace("\r\n", "\n").partition("\n\n")[0]
    ids = re.findall(r"^Message-ID:[ \t]*(<[^<>\n]+>)[ \t]*$", head, flags=re.MULTILINE | re.IGNORECASE)
    require(len(ids) == 1, "An observed letter lacked a unique Message-ID")
    return ids[0]


def verification_letters(letters):
    by_message = {}
    for letter in letters:
        code = code_of(letter)
        if code:
            key = message_id(letter)
            require(by_message.setdefault(key, code) == code, "An SMTP retry changed a verification code")
    return by_message


def new_verification_code(letters, previous):
    current = verification_letters(letters)
    require(previous.items() <= current.items(), "Verification mail history was lost or changed")
    fresh = current.keys() - previous.keys()
    require(len(fresh) <= 1, "Registration produced multiple verification letters")
    return current[fresh.pop()] if fresh else None


def recovery_letters(letters):
    """Separate accepted obligations by stable Message-ID, allowing SMTP retry."""
    by_message = {}
    for letter in letters:
        code = letter_code(letter, "Код восстановления:")
        if not code:
            continue
        key = message_id(letter)
        deadline = re.findall(r"^Код действует до (\d\d\.\d\d\.\d{4} \d\d:\d\d:\d\d(?:\.\d{1,6})?) UTC и применяется один раз\.$",
                              letter.replace("\r\n", "\n"), flags=re.MULTILINE)
        require(len(deadline) == 1, "A recovery letter lacked its absolute deadline")
        text = deadline[0]
        expiry = datetime.strptime(text, "%d.%m.%Y %H:%M:%S" + (".%f" if text.count(".") == 3 else ""))
        observation = (code, expiry)
        require(by_message.get(key, observation) == observation,
                "An SMTP retry changed its recovery code or deadline")
        by_message[key] = observation
    return list(by_message.values())


@contextmanager
def wire_request(pod, source, method, path, *, fields=None, cookies=None):
    # Use the same trusted edge TLS context as the other Kind journeys. Bind the
    # synthetic source to each request so quota tests can run across pods.
    lane = pod.lane
    url = urlsplit(lane.base)
    connection = HTTPSConnection(url.hostname, url.port, context=lane.ctx, timeout=12)
    headers = {"Accept": "application/json", "X-Forwarded-For": source}
    data = None
    if fields is not None:
        data = json.dumps(fields).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if cookies:
        headers["Cookie"] = "; ".join(f"{key}={value}" for key, value in cookies.items())
    try:
        connection.request(method, path, data, headers)
        yield connection
    finally:
        connection.close()


def ask(pod, source, method, path, *, fields=None, cookies=None):
    with wire_request(pod, source, method, path, fields=fields, cookies=cookies) as connection:
        with connection.getresponse() as reply:
            body = reply.read(65537)
            require(len(body) <= 65536, "Recovery fixture received an oversized response")
            return reply.status, reply.headers.get_all("Set-Cookie", []), body


def form(pod, source, verb, bearer=None):
    cookies = {SESSION_COOKIE: bearer} if bearer else {}
    status, headers, raw = ask(pod, source, "GET", f"{CSRF}?form={verb}", cookies=cookies)
    require(status == 200, f"Recovery fixture form {verb} returned HTTP {status}")
    token = response(raw, "Recovery fixture form").get("csrfToken")
    context = cookie_value(headers, FORM_COOKIE)
    require(context and isinstance(token, str) and token, "Recovery fixture did not get a reusable form")
    return {**cookies, FORM_COOKIE: context}, token


def submit(pod, source, path, challenge, **fields):
    cookies, token = challenge
    return ask(pod, source, "POST", path, fields={"csrfToken": token, **fields}, cookies=cookies)


def session(reply, step, *, verified, expected_person=None):
    status, headers, raw = reply
    require(status == 200, f"{step} returned HTTP {status}")
    document = response(raw, step)
    view = document.get("session")
    carrier = cookie_value(headers, SESSION_COOKIE)
    person = document.get("user", {}).get("id")
    require(carrier and isinstance(view, dict) and view.get("emailVerified") is verified
            and view.get("assuranceLevel") == "1" and (expected_person is None or expected_person == person),
            step + " did not issue the expected session")
    return person, carrier


@dataclass(repr=False)
class Person:
    address: str
    identity: str
    carrier: str


class Scenario:
    def __init__(self, installation, mailbox, journey):
        self.db = installation
        self.mailbox = mailbox
        self.journey = journey
        self.token = secrets.token_hex(10)
        self.schema = "kaname_ci_s28_" + self.token
        self.source_prefix = "2001:db8:" + ":".join(self.token[i:i + 4] for i in range(0, 12, 4)) + "::"
        self.source_count = 0
        self.installed = False
        self.anchor = None
        self.evidence = {"schema": 1, "pairs": {}}

    def __enter__(self):
        sql = Path(__file__).with_suffix(".sql").read_text(encoding="utf-8")
        self.query(sql)
        self.installed = True
        return self

    def __exit__(self, *exception):
        if self.installed:
            self.clean()

    def query(self, sql):
        return self.db.query(sql.replace("@fixture@", self.schema))

    def clean(self):
        self.query("""
            BEGIN;
            SET LOCAL lock_timeout = '2s';
            DROP TRIGGER @fixture@ ON kaname.recovery_dispatch;
            UPDATE kaname.recovery_dispatch AS q SET available_at = q.requested_at
                FROM @fixture@.admitted AS a WHERE a.dispatch_id = q.id AND a.consumer_deferred
                    AND q.available_at = a.deadline;
            DROP SCHEMA @fixture@ CASCADE;
            COMMIT;
        """)
        self.installed = False
        require(self.query("SELECT to_json(to_regnamespace('@fixture@') IS NULL AND NOT EXISTS "
                           "(SELECT FROM pg_trigger WHERE tgname = '@fixture@'));") is True,
                "The recovery fixture was not removed")
        self.evidence["fixture_removed"] = True

    def source(self):
        self.source_count += 1
        return self.source_prefix + format(self.source_count, "x")

    def address(self, label):
        return f"s28-{self.token}-{label}@kaname.example.test"

    def register(self, label, submitter, peer, *, verify=True, address=None):
        address = address or self.address(label)
        # The address-move case registers a second owner at the same address.
        # Keep the first owner's mail and its possible SMTP retries out of this confirmation.
        previous = verification_letters(self.mailbox.letters(address)) if verify else {}
        source = self.source()
        challenge = form(peer, source, "register")
        registered = submit(submitter, source, REGISTER, challenge, email=address, password=secrets.token_urlsafe(32))
        identity, carrier = session(registered, "Recovery fixture registration", verified=False)
        require(isinstance(identity, str) and re.fullmatch(r"usr[a-z0-9]{17}", identity),
                "Recovery fixture registration did not identify the person")
        if verify:
            code = await_observation("a new registration letter",
                                     lambda: new_verification_code(self.mailbox.letters(address), previous),
                                     seconds=LETTER_BUDGET_S, interval=LETTER_POLL_S)
            challenge = form(submitter, source, "verify-email-confirm", carrier)
            _, carrier = session(submit(peer, source, VERIFY_CONFIRM, challenge, code=code),
                                 f"Recovery fixture verification ({label} on {peer.alias})", verified=True)
        self.query(f"INSERT INTO @fixture@.target (label, person, address) VALUES "
                   f"({literal(label)}, {literal(identity)}, {literal(address)});")
        return Person(address, identity, carrier)

    def state(self, label):
        return self.query(f"SELECT @fixture@.snapshot({literal(label)});")

    def mode(self, label, mode):
        self.query(f"UPDATE @fixture@.target SET mode = {literal(mode)} WHERE label = {literal(label)};")

    def drained(self, label, admitted):
        def check():
            row = self.state(label)
            require(row["admitted"] == admitted, "Recovery committed an unexpected number of admissions")
            return row if row["pending"] == 0 else None
        return await_observation("recovery dispatch to drain", check)

    def release(self, label, *, expire=False):
        # For the explicit expiry case, move both ends of this one interval
        # back by the same amount. The product checks the resulting real DB
        # deadline. The installation's recovery TTL and quotas stay intact.
        delta = "(a.deadline - a.issued_at) + interval '1 second'" if expire else "interval '0 seconds'"
        sql = f"""
            WITH released AS (
                UPDATE kaname.recovery_dispatch AS q
                SET available_at = q.requested_at - ({delta}),
                    requested_at = q.requested_at - ({delta}), expires_at = q.expires_at - ({delta})
                FROM @fixture@.admitted AS a
                WHERE a.label = {literal(label)} AND a.dispatch_id = q.id AND a.consumer_deferred
                    AND q.requested_at = a.issued_at AND q.expires_at = a.deadline AND q.available_at = a.deadline
                RETURNING q.expires_at, q.requested_at, a.deadline - a.issued_at AS ttl
            )
            SELECT coalesce(to_json(count(*)=1 AND bool_and(expires_at - requested_at = ttl
                AND (expires_at <= clock_timestamp()) = {str(expire).lower()})), 'false'::json)
            FROM released;
        """
        require(self.query(sql) is True, "Recovery fixture released an unexpected request or deadline")
        self.mode(label, "observe")

    def requested(self, destination, peer, address, source=None):
        source = source or self.source()
        challenge = form(peer, source, "recovery")
        return anonymous_reply(submit(destination, source, RECOVERY, challenge, email=address))

    def pair(self, name, known, unknown):
        require(known == unknown, "Paired anonymous recovery HTTP bodies differ")
        self.evidence["pairs"][name] = {"http": [200, 200], "same_next_step": True, "set_cookie": 0}

    def letter(self, person, state):
        expected = state["mail"]
        require(state["live"] == 1 and state["admitted_deadline_matches"] is True
                and state["mail_deadline_matches"] == 1 and expected > 0,
                "The admitted request, issued code and queued mail do not share one deadline")
        expiry = datetime.fromisoformat(state["live_deadline"])

        def read():
            letters = recovery_letters(self.mailbox.letters(person.address))
            require(len(letters) <= expected, "The recipient received extra recovery letter obligations")
            if len(letters) != expected:
                return None
            # Later admissions can share a second with predecessors, so the
            # full microsecond timestamp is the comparison coordinate.
            current = [code for code, letter_expiry in letters if letter_expiry == expiry]
            require(len(current) == 1, "The mailbox did not observe the same recovery deadline as PostgreSQL")
            return current[0]
        return await_observation("recovery letter at the mailbox", read, seconds=60, interval=1)

    def no_effect(self, label, admitted, *, bound=None):
        row = self.drained(label, admitted)
        require(row["live"] == row["mail"] == row["recipient_charged"] == row["consumed"] == 0
                and (bound is None or row["bound"] == bound),
                "A recovery request produced a code, a letter or a charge for an ineligible target")

    def no_letters(self, *addresses):
        require(all(not recovery_letters(self.mailbox.letters(address)) for address in addresses),
                "An address received an unexpected recovery letter")

    def ordinary_pair(self, a, b, c):
        person = self.register("handoff", a, b)
        unknown_address = self.address("unknown")
        baseline = self.state("blind")["admitted"]
        known = self.requested(a, b, person.address)
        unknown = self.requested(c, a, unknown_address)
        self.pair("open", known, unknown)
        initial = self.drained("handoff", 1)
        require(initial["bound"] == initial["recipient_charged"] == initial["mail"] == 1,
                "The paired known address did not produce one initial letter")
        self.no_effect("blind", baseline + 1, bound=0)
        self.no_letters(unknown_address)
        return person, initial, self.letter(person, initial), known

    def source_window(self, a, b, c):
        person = self.register("source-target", a, c, verify=False)
        source = self.source()
        challenge = form(a, source, "recovery")
        unknown = self.address("source-fill")
        pods = (a, b, c)
        baseline = self.state("blind")["admitted"]
        require(self.source_requests(source) == 0, "The synthetic source already spent its recovery window")
        for index in range(SOURCE_LIMIT):
            anonymous_reply(submit(pods[index % len(pods)], source, RECOVERY, challenge, email=unknown))
        self.no_effect("blind", baseline + SOURCE_LIMIT, bound=0)
        require(self.source_requests(source) == SOURCE_LIMIT, "The product did not fill its recovery source window")
        unknown_address = self.address("source-unknown")
        known = self.requested(b, c, person.address, source)
        unknown = self.requested(c, a, unknown_address, source)
        self.pair("source_full", known, unknown)
        require(self.source_requests(source) == SOURCE_LIMIT and self.state("blind")["admitted"] == baseline + SOURCE_LIMIT,
                "A full recovery source window admitted extra work")
        self.no_effect("source-target", 0, bound=0)
        self.no_letters(person.address, unknown_address)
        self.evidence["source_window"] = {"charged": SOURCE_LIMIT, "extra_admissions": 0}

    def source_requests(self, source):
        return self.query("SELECT to_json(coalesce((SELECT requests FROM kaname.source_request_windows "
                          f"WHERE lane = 'recovery-request' AND source = {literal(source)}), 0));")

    def recipient_window(self, a, b, c):
        person = self.register("recipient", a, c)
        for count, pod in enumerate((a, b, c), 1):
            self.requested(pod, a, person.address)
            prior = self.drained("recipient", count)
            require(prior["mail"] == prior["recipient_charged"] == count,
                    "The product did not fill the recovery recipient window")
            code = self.letter(person, prior)
        baseline = self.state("blind")["admitted"]
        source = self.source()
        unknown_address = self.address("recipient-unknown")
        known = self.requested(a, b, person.address, source)
        unknown = self.requested(b, c, unknown_address, source)
        self.pair("recipient_full", known, unknown)
        self.no_effect("blind", baseline + 1, bound=0)
        after = self.drained("recipient", RECIPIENT_LIMIT + 1)
        require(after["recipient_charged"] == after["mail"] == RECIPIENT_LIMIT
                and after["live"] == 1 and after["live_id"] == prior["live_id"] and self.source_requests(source) == 2,
                "The full recipient window did not preserve the previous code and outbox")
        require(self.letter(person, after) == code, "The full recipient window changed the prior mailbox code")
        self.no_letters(unknown_address)
        self.complete(b, c, person, code, "Recipient-paced prior code")
        self.evidence["recipient_window"] = {"charged": RECIPIENT_LIMIT, "extra_letters": 0, "prior_code_preserved": True}

    def complete(self, pod, peer, person, code, step, *, expect=200):
        source = self.source()
        challenge = form(peer, source, "recovery-complete")
        result = submit(pod, source, RECOVERY + "/complete", challenge,
                        email=person.address, code=code, newPassword=secrets.token_urlsafe(32))
        if expect == 200:
            session(result, step, verified=True, expected_person=person.identity)
        else:
            refused(result, 16, expect, step)

    def address_change(self, a, b, c):
        old = self.register("moved", a, b)
        target = self.address("new-address")
        self.mode("moved", "hold")
        known = self.requested(a, b, old.address)
        self.held("moved", 1, mail=0)
        source = self.source()
        change = form(b, source, "email-change", old.carrier)
        status, headers, body = submit(c, source, EMAIL_CHANGE, change, newEmail=target)
        require(status == 200 and not headers and response(body, "Address change request") == {},
                f"Address change request returned HTTP {status} or an unexpected body")
        code = self.journey.await_letter(self.mailbox, target,
                                         lambda letter: letter_code(letter, "Код подтверждения смены:"), "Address change")
        confirm = form(a, source, "email-change-confirm", old.carrier)
        session(submit(b, source, EMAIL_CHANGE + "/confirm", confirm, code=code),
                "Address change confirmation", verified=True)
        baseline = self.state("blind")["admitted"]
        unknown = self.requested(c, a, old.address)
        self.pair("address_moved", known, unknown)
        self.no_effect("blind", baseline + 1, bound=0)
        new_owner = self.register("new-owner", c, b, address=old.address)
        require(new_owner.identity != old.identity, "Address ownership did not change")
        self.release("moved")
        self.no_effect("moved", 1, bound=1)
        self.no_effect("new-owner", 0, bound=0)
        self.no_letters(old.address, target)

    def late_registration(self, a, b, c):
        address = self.address("later")
        baseline = self.state("blind")["admitted"]
        self.mode("blind", "hold")
        self.requested(b, a, address)
        self.held("blind", baseline + 1, mail=0, bound=0)
        self.register("later", c, b, address=address)
        self.release("blind")
        self.no_effect("blind", baseline + 1, bound=0)
        self.no_effect("later", 0, bound=0)
        self.no_letters(address)

    def expired(self, a, b, c):
        person = self.register("expired", a, c)
        unknown_address = self.address("expired-unknown")
        baseline = self.state("blind")["admitted"]
        self.mode("expired", "hold")
        known = self.requested(a, b, person.address)
        unknown = self.requested(b, c, unknown_address)
        self.pair("expired", known, unknown)
        self.no_effect("blind", baseline + 1, bound=0)
        self.held("expired", 1, mail=0)
        self.release("expired", expire=True)
        self.no_effect("expired", 1, bound=1)
        self.no_letters(person.address, unknown_address)

    def rolled_back(self, a, b, person, initial):
        self.mode("handoff", "refuse")
        source = self.source()
        challenge = form(b, source, "recovery")
        refused(submit(a, source, RECOVERY, challenge, email=person.address), 14, 503, "Uncommitted recovery admission")
        self.mode("handoff", "observe")
        require(self.state("handoff") == initial and self.source_requests(source) == 1,
                "A rolled-back recovery admission changed durable work or code")
        self.evidence["rolled_back_admission"] = {"http": 503, "durable_requests": 0}

    def discard_response(self, a, b):
        person = self.register("discarded", b, a)
        self.mode("discarded", "hold")
        source = self.source()
        cookies, token = form(b, source, "recovery")
        with wire_request(a, source, "POST", RECOVERY, cookies=cookies,
                          fields={"csrfToken": token, "email": person.address}):
            # Prove the admission committed on a separate connection, then
            # close the client without reading the HTTP status or body.
            await_observation("durable recovery with an unread HTTP response",
                              lambda: self.state("discarded")["admitted"] == 1)
            self.held("discarded", 1, mail=0)
        self.release("discarded")
        issued = self.drained("discarded", 1)
        require(issued["mail"] == issued["recipient_charged"] == 1,
                "Discarding the recovery response duplicated or lost its effect")
        self.letter(person, issued)
        self.evidence["discarded_response"] = {"durable_requests": 1, "mail_obligations": issued["mail"],
                                               "recipient_charges": issued["recipient_charged"]}

    def held(self, label, admitted, *, mail, bound=1):
        row = self.state(label)
        require(row["admitted"] == admitted and row["bound"] == bound and row["pending"] == row["held"] == 1
                and row["mail"] == row["recipient_charged"] == row["live"] == mail,
                "Expected a committed, unexpired recovery request held before issuance")
        return row

    def check_anonymized_queue(self):
        require(self.query("""
            SELECT to_json((SELECT array_agg(column_name::text ORDER BY ordinal_position)
                            FROM information_schema.columns WHERE table_schema = 'kaname'
                                AND table_name = 'recovery_dispatch') = ARRAY['id', 'user_id', 'salt', 'address_witness',
                                    'requested_at', 'expires_at', 'available_at', 'failures']::text[]
                AND NOT EXISTS (SELECT FROM kaname.recovery_dispatch AS q
                    JOIN @fixture@.target AS t ON t.person = q.user_id
                    WHERE position(t.address IN to_jsonb(q)::text) > 0));
        """) is True, "The recovery queue contains unexpected data")
        self.evidence["anonymized_queue"] = True

    def before(self, a, b, c):
        require([pod.alias for pod in (a, b, c)] == ["A", "B", "C"] and self.installed,
                "Recovery fixture did not start on the expected three replicas")
        self.source_window(a, b, c)
        self.recipient_window(a, b, c)
        self.address_change(a, b, c)
        self.late_registration(a, b, c)
        self.expired(a, b, c)
        self.evidence["no_late_issuance"] = ["address_moved", "expired", "registered_after_admission"]
        self.discard_response(a, b)
        person, initial, old_code, baseline = self.ordinary_pair(a, b, c)
        self.rolled_back(a, b, person, initial)

        unverified = self.register("unverified", c, b, verify=False)
        self.mode("handoff", "hold")
        require(self.requested(a, b, person.address) == baseline, "Recovery handoff did not return the anonymous reply")
        held = self.held("handoff", 2, mail=1, bound=2)
        require(held["live_id"] == initial["live_id"], "An unreleased recovery request invalidated its earlier code")
        require(self.requested(b, c, unverified.address) == baseline, "Unverified recovery did not return the anonymous reply")
        control = self.drained("unverified", 1)
        require(control["bound"] == control["mail"] == control["recipient_charged"] == 1,
                "An eligible unverified address did not produce its independent code and letter")
        self.letter(unverified, control)
        self.evidence["unverified_address_issued"] = True
        held = self.held("handoff", 2, mail=1, bound=2)
        self.evidence["independent_key_issued_while_held"] = True
        # The same fixture also observed the source fill and one unknown
        # recipient in each of recipient, move, late signup, expiry and open.
        self.no_effect("blind", SOURCE_LIMIT + 5, bound=0)
        self.check_anonymized_queue()
        self.anchor = (a, person, held, old_code)

    def after(self, replacement, b, c):
        require(self.anchor is not None and [pod.alias for pod in (replacement, b, c)] == ["A2", "B", "C"],
                "Recovery handoff did not use the expected replacement and peers")
        original, person, before, old_code = self.anchor
        require(replacement.uid != original.uid and not self.db.k("get", "pod/" + original.name,
                                                                  "--ignore-not-found", "-o", "name"),
                "The original recovery admission replica was not removed")
        require(self.held("handoff", 2, mail=1, bound=2) == before,
                "Committed recovery changed across deletion before the barrier was released")
        self.release("handoff")
        issued = self.drained("handoff", 2)
        require(issued["live"] == 1 and issued["live_id"] != before["live_id"] and issued["consumed"] == 0
                and issued["mail"] - before["mail"] == issued["recipient_charged"] - before["recipient_charged"] == 1,
                "Recovery handoff did not atomically replace the prior code, enqueue mail and charge once")
        code = self.letter(person, issued)
        require(code != old_code, "Recovery handoff reused the earlier code")
        self.complete(b, c, person, old_code, "Superseded recovery code", expect=401)
        self.complete(replacement, b, person, code, "Recovery completion on the replacement")
        self.complete(c, replacement, person, code, "Recovery replay on the peer", expect=401)
        final = self.state("handoff")
        require(final["pending"] == final["live"] == 0 and final["consumed"] == 1
                and final["mail"] == final["recipient_charged"] == 2,
                "Recovery completion and replay did not leave exactly one committed completion")
        self.evidence["handoff"] = {"source": original.alias, "replacement": replacement.alias,
                                    "pending_before_and_after_deletion": 1, "replacement_codes": issued["live"],
                                    "mail_obligations": issued["mail"] - before["mail"],
                                    "recipient_charges": issued["recipient_charged"] - before["recipient_charged"],
                                    "mail_deadline_matches": True, "completion_http": 200, "replay_http": 401}
        self.clean()
        validate_evidence(self.evidence)
        return self.evidence
