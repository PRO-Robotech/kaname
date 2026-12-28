#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Drive synthetic registrations through the isolated Kind HTTPS edge."""

import argparse
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import timezone
from email.utils import parsedate_to_datetime
import errno
import http.client
import importlib.util
from http.cookies import CookieError, SimpleCookie
from ipaddress import ip_address
import json
from pathlib import Path
import re
import secrets
import socket
import ssl
import sys
import time
from urllib.parse import urlsplit

SECOND = 1_000_000_000
MEASURED_SECONDS = 900
MAX_GAP_NS = 5 * SECOND
# Operator own permits 50 POSTs per real source in 15 minutes. Leave room in
# each client's budget without needing to know when the server window opens.
MAX_SLOTS_PER_SOURCE = 40
MAX_BODY_BYTES = 32 * 1024
EDGE_DNS = "kaname-ci-edge.kaname.svc.cluster.local"
EDGE_NAME = "kaname.example.test"
REGISTER = "/iam/v1/auth/register"
CSRF = "/iam/v1/auth/csrf?form=register"
USER_ID = re.compile(r"usr[0-9a-z]{17}")
RUN_ID = re.compile(r"[a-z0-9][a-z0-9-]{5,35}")
FORM_COOKIE = "kaname_form"
SESSION_COOKIE = "kaname_session"
SCHEMA = 1
FATAL = {"invalid_csrf", "invalid_registration", "registration_refused", "tls_error", "source_changed", "unexpected_http"}
OUTCOMES = FATAL | {"registered", "rate_limited", "retry_after", "transient_http", "transport_error", "late_slot"}
# The Kind nginx edge can time out a request or fail to reach a live upstream.
# Kaname itself returns 500 and 503 on this lane.
PROXY_FAILURE_STATUSES = frozenset({408, 502, 504})
TRANSPORT_OUTCOMES = {"transport_error", "tls_error"}
REQUEST_PHASES = ("csrf", "register")
TRANSPORT_STAGES = ("connect", "tls_handshake", "send_request", "response_headers", "response_body", "close")
TRANSPORT_REASONS = ("timeout", "dns", "tls_certificate", "tls_protocol", "disconnected", "incomplete_response",
                     "http_protocol", "connection_refused", "connection_reset", "connection_aborted", "broken_pipe",
                     "unreachable", "os_error")
NETWORK_ERRORS = {
    errno.ECONNREFUSED: "connection_refused", errno.ECONNRESET: "connection_reset",
    errno.ECONNABORTED: "connection_aborted", errno.EPIPE: "broken_pipe",
    errno.EHOSTUNREACH: "unreachable", errno.ENETUNREACH: "unreachable",
}


class EvidenceError(Exception):
    """A controlled diagnostic that never includes request or response data."""


@dataclass(frozen=True)
class Plan:
    run_id: str
    start_at_unix_ns: int
    duration_seconds: int
    interval_seconds: int
    worker_count: int

    def __post_init__(self):
        if not isinstance(self.run_id, str) or not RUN_ID.fullmatch(self.run_id):
            raise EvidenceError("Invalid synthetic run ID")
        numbers = (self.start_at_unix_ns, self.duration_seconds, self.interval_seconds, self.worker_count)
        if any(type(value) is not int or value <= 0 for value in numbers):
            raise EvidenceError("Run timing and worker count must be positive integers")
        if self.duration_seconds < MEASURED_SECONDS or self.interval_seconds * SECOND >= MAX_GAP_NS:
            raise EvidenceError("The measurement needs at least 900 seconds and slots less than 5 seconds apart")
        if not self.worker_count <= self.slot_count <= self.worker_count * MAX_SLOTS_PER_SOURCE:
            raise EvidenceError("The schedule needs more registration sources or fewer slots")

    @property
    def end_at_unix_ns(self):
        return self.start_at_unix_ns + self.duration_seconds * SECOND

    @property
    def slot_count(self):
        return (self.duration_seconds + self.interval_seconds - 1) // self.interval_seconds

    def slots(self, worker_index):
        return range(worker_index, self.slot_count, self.worker_count)

    def slot_at(self, slot):
        return self.start_at_unix_ns + slot * self.interval_seconds * SECOND


class EdgeConnection(http.client.HTTPSConnection):
    def __init__(self, hostname, port, connect_host, context, timeout):
        super().__init__(hostname, port, context=context, timeout=timeout)
        self.connect_host = connect_host
        self.tls_context = context
        self.handshaking = False

    def connect(self):
        # The isolated edge certificate names kaname.example.test. Kind's DNS
        # resolves the Service name separately from the HTTPS server identity.
        sock = socket.create_connection((self.connect_host, self.port), self.timeout)
        try:
            self.handshaking = True
            self.sock = self.tls_context.wrap_socket(sock, server_hostname=self.host)
            self.handshaking = False
        except OSError:
            sock.close()
            raise


def response_json(body):
    try:
        document = json.loads(body)
    except (ValueError, RecursionError):
        return {}
    return document if isinstance(document, dict) else {}


def secure_cookie(headers, name):
    matches = []
    for value in headers.get_all("Set-Cookie", []):
        if not value.startswith(name + "="):
            continue
        try:
            cookie = SimpleCookie(value).get(name)
        except CookieError:
            return None
        if cookie and cookie.value and cookie["secure"] and not cookie["domain"]:
            matches.append(cookie.coded_value)
    return matches[0] if len(matches) == 1 else None


def retry_after_ns(value, now_ns, default_ns):
    if value is None:
        return now_ns + default_ns
    if re.fullmatch(r"[0-9]{1,12}", value):
        return now_ns + int(value) * SECOND
    try:
        date = parsedate_to_datetime(value)
        if date.tzinfo is None:
            date = date.replace(tzinfo=timezone.utc)
        return max(now_ns, int(date.timestamp() * SECOND))
    except (ValueError, OverflowError):
        return now_ns + default_ns


def transport_reason(error):
    if isinstance(error, TimeoutError) or getattr(error, "errno", None) == errno.ETIMEDOUT:
        return "timeout"
    if isinstance(error, socket.gaierror):
        return "dns"
    if isinstance(error, ssl.SSLCertVerificationError):
        return "tls_certificate"
    if isinstance(error, ssl.SSLError):
        return "tls_protocol"
    if isinstance(error, http.client.RemoteDisconnected):
        return "disconnected"
    if isinstance(error, http.client.IncompleteRead):
        return "incomplete_response"
    if isinstance(error, http.client.HTTPException):
        return "http_protocol"
    return NETWORK_ERRORS.get(error.errno, "os_error")


class PublicEdge:
    # The separate CNPG failover probe subclasses this client and has its own
    # rules for expected application unavailability during primary loss.
    transient_http_statuses = frozenset({408, *range(500, 600)})

    def __init__(self, base_url, connect_host, ca, timeout):
        origin = urlsplit(base_url)
        if (origin.scheme != "https" or not origin.hostname or origin.username is not None
                or origin.path not in ("", "/") or origin.query or origin.fragment):
            raise EvidenceError("The edge URL must be an HTTPS origin")
        self.hostname = origin.hostname
        self.port = origin.port
        default_host = EDGE_DNS if origin.hostname == EDGE_NAME else origin.hostname
        self.connect_host = connect_host or default_host
        if self.hostname not in (EDGE_NAME, "localhost") or self.connect_host not in (
            EDGE_DNS, "localhost", "127.0.0.1", "::1"
        ):
            raise EvidenceError("The load client must use the isolated Kind HTTPS edge")
        self.context = ssl.create_default_context(cafile=ca)
        self.timeout = timeout
        self.source_ip = None
        self._request_stage = None

    def ask(self, method, path, payload=None, form_cookie=None):
        conn = EdgeConnection(self.hostname, self.port, self.connect_host, self.context, self.timeout)
        headers = {"Accept": "application/json"}
        if payload is not None:
            headers["Content-Type"] = "application/json"
            headers["Cookie"] = f"{FORM_COOKIE}={form_cookie}"
        rejected = None
        try:
            self._request_stage = "connect"
            conn.connect()
            source = str(ip_address(conn.sock.getsockname()[0]))
            if self.source_ip is not None and self.source_ip != source:
                raise EvidenceError("source_changed")
            self.source_ip = source
            self._request_stage = "send_request"
            sent_at = time.time_ns()
            conn.request(method, path, json.dumps(payload) if payload is not None else None, headers)
            self._request_stage = "response_headers"
            with conn.getresponse() as response:
                if response.status != 200:
                    # A POST 400 body can refine a failure to a typed refusal.
                    # Its absence cannot turn a known refusal into a lost reply.
                    rejected = response.status, response.headers, b"", sent_at, time.time_ns()
                    if method != "POST" or response.status != 400:
                        return rejected
                self._request_stage = "response_body"
                body = response.read(MAX_BODY_BYTES + 1)
                acknowledged_at = time.time_ns()
                if len(body) > MAX_BODY_BYTES:
                    body = b""
                elif response.length:
                    # A bounded read can return at EOF with Content-Length bytes still due.
                    raise http.client.IncompleteRead(body, response.length)
                return response.status, response.headers, body, sent_at, acknowledged_at
        except (OSError, http.client.HTTPException):
            if rejected is not None:
                return rejected
            if self._request_stage == "connect" and conn.handshaking is True:
                self._request_stage = "tls_handshake"
            raise
        finally:
            try:
                conn.close()
            except (OSError, http.client.HTTPException):
                if rejected is None:
                    self._request_stage = "close"
                    raise

    def register(self, email, expected_user_id):
        phase = "csrf"
        self._request_stage = None
        started_at, started = time.time_ns(), time.monotonic_ns()
        try:
            status, headers, body, _, _ = self.ask("GET", CSRF)
            if status != 200:
                return rejection(phase, status, headers, body, self.transient_http_statuses)
            token = response_json(body).get("csrfToken")
            form = secure_cookie(headers, FORM_COOKIE)
            if not isinstance(token, str) or not token or not form:
                return {"outcome": "invalid_csrf"}
            phase = "register"
            self._request_stage = None
            started_at, started = time.time_ns(), time.monotonic_ns()
            password = "A1!" + secrets.token_urlsafe(24)
            status, headers, body, sent_at, acknowledged_at = self.ask(
                "POST", REGISTER, {"email": email, "password": password, "csrfToken": token}, form
            )
            if status != 200:
                return rejection(phase, status, headers, body, self.transient_http_statuses)
            user_id = registered_user(headers, body, email, expected_user_id, form)
            if user_id is None:
                return {"outcome": "invalid_registration"}
            return {
                "outcome": "registered", "user_id": user_id, "invited": expected_user_id is not None,
                "post_started_at_unix_ns": sent_at, "response_received_at_unix_ns": acknowledged_at,
            }
        except EvidenceError:
            return {"outcome": "source_changed"}
        except (OSError, http.client.HTTPException) as error:
            outcome = "tls_error" if isinstance(error, ssl.SSLCertVerificationError) else "transport_error"
            result = {"outcome": outcome, "phase": phase}
            if self._request_stage is not None:
                # The CNPG failover client overrides ask and has its own report.
                result.update(stage=self._request_stage, reason=transport_reason(error),
                              phase_started_at_unix_ns=started_at, phase_elapsed_ns=time.monotonic_ns() - started,
                              invited=expected_user_id is not None)
            return result


class BindingWindowEdge(PublicEdge):
    transient_http_statuses = PROXY_FAILURE_STATUSES


def registered_user(headers, body, email, expected_user_id, previous_form):
    document = response_json(body)
    user, session = document.get("user"), document.get("session")
    if not isinstance(user, dict) or not isinstance(session, dict):
        return None
    user_id = user.get("id")
    next_form = secure_cookie(headers, FORM_COOKIE)
    if (not isinstance(user_id, str) or not USER_ID.fullmatch(user_id) or user.get("email") != email
            or (expected_user_id is not None and user_id != expected_user_id)
            or session.get("assuranceLevel") != "1" or session.get("emailVerified") is not False
            or not secure_cookie(headers, SESSION_COOKIE) or not next_form or next_form == previous_form):
        return None
    return user_id


def rejection(phase, status, headers, body, transient_http_statuses):
    result = {"phase": phase, "status": status}
    if status == 429:
        return dict(result, outcome="rate_limited", retry_after=headers.get("Retry-After"))
    if status in transient_http_statuses:
        return dict(result, outcome="transient_http")
    if phase == "register" and status == 400:
        details = response_json(body).get("details")
        if isinstance(details, list) and any(isinstance(row, dict) and row.get("reason") == "REGISTRATION_REFUSED"
                                             for row in details):
            return dict(result, outcome="registration_refused")
    return dict(result, outcome="unexpected_http")


def read_invitations(path, plan):
    if path is None:
        return {}
    document = json.loads(path.read_text())
    if not isinstance(document, dict):
        raise EvidenceError("Invitation manifest must map slots to prepared user IDs")
    invitations = {}
    for key, user_id in document.items():
        if not re.fullmatch(r"0|[1-9][0-9]{0,9}", key) or int(key) >= plan.slot_count:
            raise EvidenceError("Invitation manifest contains an invalid registration slot")
        if not isinstance(user_id, str) or not USER_ID.fullmatch(user_id):
            raise EvidenceError("Invitation manifest contains an invalid prepared user ID")
        invitations[int(key)] = user_id
    if len(set(invitations.values())) != len(invitations):
        raise EvidenceError("Invitation manifest reuses a prepared user ID")
    return invitations


def wait_for_slot(scheduled_at):
    while (delay := scheduled_at - time.time_ns()) > 0:
        time.sleep(delay / SECOND)
    return time.time_ns()


def run_worker(plan, worker_index, edge, invitations):
    if not 0 <= worker_index < plan.worker_count:
        raise EvidenceError("Worker index is outside the registration schedule")
    observed_at = time.time_ns()
    monotonic_at = time.monotonic_ns()
    rows = []
    resume_at = 0
    for slot in plan.slots(worker_index):
        scheduled_at = plan.slot_at(slot)
        now_ns = wait_for_slot(scheduled_at)
        if now_ns >= plan.end_at_unix_ns or now_ns - scheduled_at >= SECOND:
            result = {"outcome": "late_slot"}
        elif now_ns < resume_at:
            result = {"outcome": "retry_after"}
        else:
            email = f"binding-reg-{plan.run_id}-{slot}@{EDGE_NAME}"
            result = edge.register(email, invitations.get(slot))
            if result["outcome"] == "rate_limited":
                cadence = plan.interval_seconds * plan.worker_count * SECOND
                resume_at = retry_after_ns(result.pop("retry_after"), time.time_ns(), cadence)
        rows.append(dict(result, slot=slot))
        if result["outcome"] in FATAL:
            break
    clock_drift_ns = (time.time_ns() - observed_at) - (time.monotonic_ns() - monotonic_at)
    boot_id = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    return dict(asdict(plan), schema=SCHEMA, worker_index=worker_index, source_ip=edge.source_ip, boot_id=boot_id,
                clock_drift_ns=clock_drift_ns, attempts=rows)


def checked_workers(reports, plan):
    expected = asdict(plan)
    if len(reports) != plan.worker_count:
        raise EvidenceError("A registration worker report is missing")
    indices, sources = set(), set()
    for report in reports:
        if report.get("schema") != SCHEMA or any(report.get(key) != value for key, value in expected.items()):
            raise EvidenceError("Registration workers disagree on the measurement schedule")
        index, drift = report.get("worker_index"), report.get("clock_drift_ns")
        if type(index) is not int or not 0 <= index < plan.worker_count or index in indices:
            raise EvidenceError("A registration worker index is missing or repeated")
        indices.add(index)
        source_ip = report.get("source_ip")
        if not isinstance(source_ip, str):
            raise EvidenceError("A registration worker did not observe its client IP")
        try:
            source = str(ip_address(source_ip))
        except ValueError:
            raise EvidenceError("A registration worker did not observe its client IP") from None
        if source in sources:
            raise EvidenceError("Registration workers shared a client IP")
        sources.add(source)
        if type(drift) is not int or abs(drift) >= SECOND // 4:
            raise EvidenceError("A registration worker clock changed during measurement")
        attempts = report.get("attempts")
        if not isinstance(attempts, list) or not all(isinstance(row, dict) for row in attempts):
            raise EvidenceError(f"Registration worker {index} reported malformed attempts")
        slots = [row.get("slot") for row in attempts]
        expected_slots = list(plan.slots(index))
        stopped = attempts and attempts[-1].get("outcome") in FATAL
        if stopped:
            expected_slots = expected_slots[:len(slots)]
        if slots != expected_slots or any(type(slot) is not int for slot in slots):
            raise EvidenceError(f"Registration worker {index} did not complete its assigned schedule")
        yield from attempts


def measurement_tool(name):
    # The worker image receives the client only. Private measurement modules
    # stay on the runner and cannot be supplied through a worker response.
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(f"binding-{name}.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def merge_reports(reports, *, clock=None, receipts=None):
    if not reports:
        raise EvidenceError("At least one registration worker report is required")
    plan = Plan(**{key: reports[0].get(key) for key in Plan.__dataclass_fields__})
    confirmed = {}
    uncertainty = 0
    measured = clock is not None or receipts is not None
    if measured:
        uncertainty = measurement_tool("commit-clock").validate(clock, plan.start_at_unix_ns, plan.end_at_unix_ns)
        if any(report.get("boot_id") != clock["boot_id"] for report in reports):
            raise EvidenceError("Registration clients and PostgreSQL do not share a Linux boot")
        confirmed = {item["slot"]: item for item in measurement_tool("commit-observer").validate_receipts(receipts)}
    counts = Counter()
    user_ids = set()
    registrations = []
    for row in checked_workers(reports, plan):
        outcome = row.get("outcome")
        if outcome not in OUTCOMES:
            raise EvidenceError("A registration worker reported an unknown outcome")
        status = row.get("status")
        if outcome == "transient_http":
            if type(status) is not int or status not in PROXY_FAILURE_STATUSES:
                raise EvidenceError("A registration worker reported an invalid transient HTTP status")
        elif outcome == "rate_limited":
            if type(status) is not int or status != 429:
                raise EvidenceError("A registration worker reported an invalid rate limit status")
        elif outcome not in FATAL and "status" in row:
            # Only HTTP rejections carry a status. A transport failure has
            # no reply, and a success carries the verified session instead.
            raise EvidenceError("A registration worker reported an inconsistent HTTP status")
        counts[outcome] += 1
        if outcome != "registered":
            continue
        user_id = row.get("user_id")
        sent_at, response_at = row.get("post_started_at_unix_ns"), row.get("response_received_at_unix_ns")
        invited = row.get("invited")
        if not isinstance(user_id, str) or not USER_ID.fullmatch(user_id) or user_id in user_ids:
            raise EvidenceError("A successful registration has a missing or repeated user ID")
        if type(sent_at) is not int or type(response_at) is not int or type(invited) is not bool:
            raise EvidenceError("A successful registration has malformed evidence")
        if not plan.slot_at(row["slot"]) <= sent_at <= response_at:
            raise EvidenceError("A successful registration has inconsistent timestamps")
        user_ids.add(user_id)
        if response_at < plan.end_at_unix_ns:
            accepted = {"slot": row["slot"], "user_id": user_id, "invited": invited,
                        "post_started_at_unix_ns": sent_at, "response_received_at_unix_ns": response_at}
            if measured:
                record = confirmed.get(row["slot"])
                if not record or record["user_id"] != user_id or record["invited"] is not invited:
                    raise EvidenceError("A confirmed registration has no matching transaction receipt")
                bound = record["before_commit_ns"]
                if not sent_at - uncertainty <= bound <= response_at:
                    raise EvidenceError("An observed transaction is outside its registration request")
                accepted["commit_lower_bound_ns"] = max(sent_at, bound - uncertainty)
            registrations.append(accepted)
    registrations.sort(key=lambda row: row["response_received_at_unix_ns"])
    previous_lower = previous_send = plan.start_at_unix_ns
    http_bound = 0
    gaps = []
    # In ACK order every preceding transaction has committed. At least one
    # of those commits is as late as the greatest of their lower bounds.
    # Keep the wider HTTP-only bound as an independent measurement.
    for row in registrations:
        gaps.append(row["response_received_at_unix_ns"] - previous_lower)
        http_bound = max(http_bound, row["response_received_at_unix_ns"] - previous_send)
        previous_lower = max(previous_lower, row.get("commit_lower_bound_ns", row["post_started_at_unix_ns"]))
        previous_send = max(previous_send, row["post_started_at_unix_ns"])
    gaps.append(plan.end_at_unix_ns - previous_lower)
    http_bound = max(http_bound, plan.end_at_unix_ns - previous_send)
    largest_gap = max(gaps)
    report = dict(asdict(plan), schema=SCHEMA, end_at_unix_ns=plan.end_at_unix_ns,
                planned_slots=plan.slot_count, counts=dict(counts),
                fresh_registered=sum(not row["invited"] for row in registrations),
                invited_registered=sum(row["invited"] for row in registrations),
                registered_after_window=counts["registered"] - len(registrations),
                registrations=registrations, max_commit_gap_upper_bound_ns=largest_gap,
                intervals_at_or_over_limit=sum(gap >= MAX_GAP_NS for gap in gaps),
                start_bound_ns=gaps[0], end_bound_ns=gaps[-1],
                passed=largest_gap < MAX_GAP_NS and not any(counts[name] for name in FATAL))
    if measured:
        report["commit_observation"] = {
            "http_only_bound_ns": http_bound, "uncertainty_ns": uncertainty,
            "matched": len(registrations), "uncredited": len(confirmed) - len(registrations),
        }
    return report


def failure_timing(report, threshold_intervals):
    """Explain conservative bounds without changing the continuity verdict.

    The upper bound is the time between acknowledgements plus the
    previous acknowledgement minus the latest lower bound covered by all
    earlier acknowledgements. Only validated in-window replies count.
    The registration type identifies the right endpoint, not the cause.
    """
    start = report["start_at_unix_ns"]
    previous_send = previous_ack = start
    worst_gap = max_ack = max_delay = 0
    worst_ack = worst_uncertainty = 0
    late_ack = invited = fresh = 0
    for row in [*report["registrations"], None]:
        if row is None:
            ack = report["end_at_unix_ns"]
        else:
            sent = row["post_started_at_unix_ns"]
            ack = row["response_received_at_unix_ns"]
            scheduled = start + row["slot"] * report["interval_seconds"] * SECOND
            max_delay = max(max_delay, sent - scheduled)
        ack_gap = ack - previous_ack
        uncertainty = previous_ack - previous_send
        bound = ack_gap + uncertainty
        max_ack = max(max_ack, ack_gap)
        if bound > worst_gap:
            worst_gap, worst_ack, worst_uncertainty = bound, ack_gap, uncertainty
        if ack_gap >= MAX_GAP_NS:
            late_ack += 1
        if bound >= MAX_GAP_NS:
            threshold_intervals.append((previous_send, ack, ack_gap >= MAX_GAP_NS))
        if row is not None:
            if bound >= MAX_GAP_NS:
                if row["invited"]:
                    invited += 1
                else:
                    fresh += 1
            previous_send = max(previous_send, row.get("commit_lower_bound_ns", sent))
            previous_ack = ack
    # An uncovered interval cannot contain any of the confirmed commits.
    # Merge the possible commit intervals in lower-bound order.
    covered_until = start
    uncovered = 0
    def lower(item):
        return item.get("commit_lower_bound_ns", item["post_started_at_unix_ns"])
    for row in sorted(report["registrations"], key=lower):
        uncovered = max(uncovered, lower(row) - covered_until)
        covered_until = max(covered_until, row["response_received_at_unix_ns"])
    uncovered = max(uncovered, report["end_at_unix_ns"] - covered_until)
    if (not 0 <= uncovered <= worst_gap or worst_gap != report["max_commit_gap_upper_bound_ns"]
            or invited + fresh + int(report["end_bound_ns"] >= MAX_GAP_NS) != report["intervals_at_or_over_limit"]):
        raise EvidenceError("Registration timing diagnostics disagree with window bounds")
    timings = {
        "max_ack_gap_ns": max_ack,
        "max_commit_gap_lower_bound_ns": uncovered,
        "ack_gaps_at_or_over_limit": late_ack,
        "worst_bound_ack_gap_ns": worst_ack,
        "worst_bound_previous_uncertainty_ns": worst_uncertainty,
        "over_limit_ending_with_invited": invited,
        "over_limit_ending_with_fresh": fresh,
    }
    if report["registrations"]:
        timings["max_slot_to_post_ns"] = max_delay
    return timings


def replacement_times(recovery, start, end):
    if not isinstance(recovery, dict) or recovery.get("recovered") is not True:
        return None
    deleted = recovery.get("delete_started_at_ns")
    returned = recovery.get("delete_returned_at_ns")
    ready = recovery.get("ready_at_ns")
    elapsed = recovery.get("recovery_seconds")
    if (not all(type(at) is int for at in (deleted, returned, ready))
            or not start <= deleted <= returned <= ready < end
            or type(elapsed) not in (int, float) or not 0 < elapsed <= 300):
        return None
    # The producer records the difference from the exact same-generation ACK.
    acknowledged = deleted + round(elapsed * SECOND)
    if not returned <= acknowledged <= ready:
        return None
    return deleted, acknowledged, ready


def replacement_counts(intervals, replacement):
    deleted, acknowledged, ready = replacement
    counts = dict(before_delete=0, overlaps_replacement=0, after_ready=0, timing_unknown=0,
                  overlaps_handoff_ack=0)
    for interval in intervals:
        if interval is None:
            counts["timing_unknown"] += 1
            continue
        first, last = interval
        if last < deleted:
            counts["before_delete"] += 1
        elif first >= ready:
            counts["after_ready"] += 1
        else:
            counts["overlaps_replacement"] += 1
        if first <= acknowledged <= last:
            counts["overlaps_handoff_ack"] += 1
    return counts


def failure_details(report, workers, receipts, recovery, threshold_intervals):
    start, end = report["start_at_unix_ns"], report["end_at_unix_ns"]
    bins = {}
    groups = {}
    transport_intervals = []
    receipt_slots = {row["slot"] for row in receipts} if receipts is not None else None

    def minute(at):
        # The closing edge belongs to the final minute, including when it falls
        # exactly on a minute boundary.
        offset = (min(at, end - 1) - start) // (60 * SECOND) * 60
        return bins.setdefault(offset, {"start_offset_seconds": offset, "slot_outcomes": Counter(),
                                        "commit_bounds_at_or_over_limit": 0, "ack_gaps_at_or_over_limit": 0})

    for worker in workers:
        for row in worker["attempts"]:
            outcome = row["outcome"]
            if outcome == "registered":
                if row["response_received_at_unix_ns"] < end:
                    continue
                outcome = "registered_after_window"
            scheduled = start + row["slot"] * report["interval_seconds"] * SECOND
            minute(scheduled)["slot_outcomes"][outcome] += 1
            if outcome not in TRANSPORT_OUTCOMES:
                continue
            phase, stage, reason = (row.get(key) for key in ("phase", "stage", "reason"))
            phase = phase if phase in REQUEST_PHASES else "unknown"
            stage = stage if stage in TRANSPORT_STAGES else "unknown"
            reason = reason if reason in TRANSPORT_REASONS else "unknown"
            group = groups.setdefault((outcome, phase, stage, reason), {
                "outcome": outcome, "phase": phase, "stage": stage, "reason": reason,
                "count": 0, "timed": 0, "fresh": 0, "invited": 0,
            })
            group["count"] += 1
            invited = row.get("invited")
            if type(invited) is bool:
                group["invited" if invited else "fresh"] += 1
            if receipt_slots is not None:
                # A receipt for this slot may exist even without an API ACK.
                # It cannot make the slot count toward continuity.
                group["with_commit_receipt"] = group.get("with_commit_receipt", 0) + (row["slot"] in receipt_slots)
            began, elapsed = (row.get(key) for key in ("phase_started_at_unix_ns", "phase_elapsed_ns"))
            if (type(began) is int and scheduled <= began <= end + (end - start)
                    and type(elapsed) is int and 0 <= elapsed <= end - start):
                group["timed"] += 1
                group["min_phase_elapsed_ns"] = min(group.get("min_phase_elapsed_ns", elapsed), elapsed)
                group["max_phase_elapsed_ns"] = max(group.get("max_phase_elapsed_ns", elapsed), elapsed)
                transport_intervals.append((began, began + elapsed))
            else:
                transport_intervals.append(None)

    # Group missing responses by their scheduled release and threshold
    # intervals by their right endpoint. Overlap below uses full intervals.
    for _, ack, ack_gap_at_limit in threshold_intervals:
        window_bin = minute(ack)
        window_bin["commit_bounds_at_or_over_limit"] += 1
        window_bin["ack_gaps_at_or_over_limit"] += ack_gap_at_limit

    details = {"by_window_minute": [bins[key] for key in sorted(bins)],
               "transport_failures": [groups[key] for key in sorted(groups)]}
    replacement = replacement_times(recovery, start, end)
    if replacement is not None:
        deleted, acknowledged, ready = replacement
        details["replacement_overlap"] = {
            "delete_started_offset_ns": deleted - start,
            "handoff_ack_offset_ns": acknowledged - start,
            "ready_offset_ns": ready - start,
            "transport_failures": replacement_counts(transport_intervals, replacement),
            "threshold_intervals": replacement_counts(((first, last) for first, last, _ in threshold_intervals),
                                                       replacement),
        }
    return details


def read_replacement(clock):
    try:
        return json.loads(clock.with_name("binding-recovery.json").read_text())
    except (OSError, ValueError, RecursionError):
        return None


def post_to_ack_statistics(registrations):
    """Measure validated in-window replies from the POST start."""
    durations = {"fresh": [], "invited": []}
    for row in registrations:
        kind = "invited" if row["invited"] else "fresh"
        durations[kind].append(row["response_received_at_unix_ns"] - row["post_started_at_unix_ns"])
    statistics = {}
    for kind, values in durations.items():
        count = len(values)
        statistics[kind] = {"count": count}
        if values:
            values.sort()
            # Discrete nearest rank, using the actual observed durations.
            statistics[kind].update({f"p{p}": values[(p * count - 1) // 100] for p in (50, 95, 99)})
            statistics[kind]["max"] = values[-1]
    return statistics


def window_summary(report):
    # The private report includes run IDs, source information and account IDs.
    # The diagnostic uses only counts, relative times and fixed names.
    observation = report.get("commit_observation", {})
    return {
        **{name: report[name] for name in ("duration_seconds", "planned_slots", "fresh_registered", "invited_registered",
           "registered_after_window", "intervals_at_or_over_limit", "max_commit_gap_upper_bound_ns",
           "start_bound_ns", "end_bound_ns")},
        **{name: observation[name] for name in ("http_only_bound_ns", "uncertainty_ns", "matched", "uncredited")
           if name in observation},
        "outcomes": {name: report["counts"].get(name, 0) for name in OUTCOMES},
        "post_to_ack_ns": post_to_ack_statistics(report["registrations"]),
    }


def passed_summary(report, workers):
    timeouts = 0
    http_rejections = Counter()
    for worker in workers:
        for row in worker["attempts"]:
            if row["outcome"] in {"rate_limited", "transient_http"}:
                # Merge has checked the fixed HTTP codes for both outcomes.
                http_rejections[row["status"]] += 1
            elif row["outcome"] == "transport_error" and row.get("reason") == "timeout":
                timeouts += 1
    return dict(window_summary(report), transport_timeouts=timeouts, http_rejections=dict(http_rejections))


def failure_summary(report, *, workers=None, receipts=None, recovery=None):
    threshold_intervals = []
    summary = window_summary(report)
    summary.update(failure_timing(report, threshold_intervals))
    if report["registrations"]:
        summary["max_post_to_ack_ns"] = max(group["max"] for group in summary["post_to_ack_ns"].values()
                                            if group["count"])
    if workers is not None:
        summary.update(failure_details(report, workers, receipts, recovery, threshold_intervals))
    return summary


def write_report(target, result):
    payload = json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n"
    if target == "-":
        sys.stdout.write(payload)
    else:
        Path(target).write_text(payload)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    worker = commands.add_parser("worker", help="Send one shard from a dedicated Kind client Pod")
    worker.add_argument("--base-url", required=True)
    worker.add_argument("--connect-host")
    worker.add_argument("--ca", required=True)
    worker.add_argument("--run-id", required=True)
    worker.add_argument("--start-at", required=True, type=int, help="Shared Unix start time in seconds")
    worker.add_argument("--duration", type=int, default=MEASURED_SECONDS)
    worker.add_argument("--interval", type=int, default=2, help="Combined slot spacing in seconds")
    worker.add_argument("--workers", type=int, default=12)
    worker.add_argument("--worker-index", type=int, required=True)
    worker.add_argument("--invitations", type=Path, help="JSON mapping global slots to prepared invite user IDs")
    worker.add_argument("--report", default="-")
    merge = commands.add_parser("merge", help="Verify all shards and bound the largest commit gap")
    merge.add_argument("--input", nargs="+", type=Path, required=True)
    merge.add_argument("--receipts", type=Path)
    merge.add_argument("--clock", type=Path)
    merge.add_argument("--report", default="-")
    args = parser.parse_args()
    try:
        if args.command == "worker":
            plan = Plan(args.run_id, args.start_at * SECOND, args.duration, args.interval, args.workers)
            edge = BindingWindowEdge(args.base_url, args.connect_host, args.ca, timeout=4)
            report = run_worker(plan, args.worker_index, edge, read_invitations(args.invitations, plan))
            write_report(args.report, report)
            failure = next((row for row in report["attempts"] if row["outcome"] in FATAL), None)
            if failure:
                print(f"Registration worker {args.worker_index}, slot {failure['slot']}: {failure['outcome']}",
                      file=sys.stderr)
                return 1
            return 0
        reports = [json.loads(path.read_text()) for path in args.input]
        receipts = None
        if args.clock or args.receipts:
            if not args.clock or not args.receipts:
                raise EvidenceError("Both clock and registration receipts are required")
            clock, receipts = json.loads(args.clock.read_text()), json.loads(args.receipts.read_text())
            if not clock or not receipts:
                raise EvidenceError("Missing registration transaction evidence")
            report = merge_reports(reports, clock=clock, receipts=receipts)
        else:
            report = merge_reports(reports)
        write_report(args.report, report)
        if not report["passed"]:
            recovery = read_replacement(args.clock) if args.clock is not None else None
            summary = failure_summary(report, workers=reports, receipts=receipts, recovery=recovery)
            print("Registration window failed", json.dumps(summary, sort_keys=True), file=sys.stderr)
        elif args.clock is not None:
            print("Registration window continuity passed",
                  json.dumps(passed_summary(report, reports), sort_keys=True, separators=(",", ":")), file=sys.stderr)
        return 0 if report["passed"] else 1
    except EvidenceError as error:
        print(error, file=sys.stderr)
    except (AttributeError, OSError, TypeError, ValueError, RecursionError):
        print("Registration inputs, trust configuration, or report are invalid or unavailable", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
