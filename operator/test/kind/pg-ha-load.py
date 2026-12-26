#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Write synthetic users through each real API pod during CNPG failover."""

import argparse
import http.client
import json
from pathlib import Path
import re
import runpy
import time

registration = runpy.run_path(str(Path(__file__).with_name("binding-registrations.py")))
PublicEdge = registration["PublicEdge"]
FORM_COOKIE = registration["FORM_COOKIE"]
RECOVERY_FORM = "/iam/v1/auth/csrf?form=recovery"
RECOVERY = "/iam/v1/auth/recovery"


class ProbeError(Exception):
    """A failure without request or response contents."""


class LostReply(Exception):
    """The client submitted a registration and discarded its reply."""


class DirectLane(PublicEdge):
    def __init__(self, work, port, worker):
        super().__init__(f"https://localhost:{port}", "127.0.0.1", work / "pki/ca.crt", 20)
        self.context.load_cert_chain(work / "pki/edge.crt", work / "pki/edge.key")
        # The trusted test gateway mTLS certificate permits this header. Give
        # each synthetic lane its own documentation-only client address.
        self.address = f"203.0.113.{40 if worker is None else 41 + worker}"
        self.boundary = None
        self.discard_next_reply = False

    def ask(self, method, path, payload=None, form_cookie=None):
        connection = registration["EdgeConnection"](
            self.hostname, self.port, self.connect_host, self.context, self.timeout
        )
        headers = {"Accept": "application/json", "X-Forwarded-For": self.address}
        if payload is not None:
            headers.update({"Content-Type": "application/json", "Cookie": f"{FORM_COOKIE}={form_cookie}"})
        try:
            sent_at = time.time_ns()
            connection.request(method, path, None if payload is None else json.dumps(payload), headers)
            if method == "POST" and self.boundary:
                sent_file, deleting, discard = self.boundary
                self.boundary = None
                sent_file.touch()
                deadline = time.monotonic() + self.timeout
                while not deleting.is_file() and time.monotonic() < deadline:
                    time.sleep(0.05)
                if not deleting.is_file():
                    raise ProbeError("CNPG deletion did not start with submitted registrations pending")
                if discard:
                    # Read no status or body. The registration's durable
                    # result must come from the promoted writer by email.
                    raise LostReply
            with connection.getresponse() as response:
                if method == "POST" and self.discard_next_reply:
                    self.discard_next_reply = False
                    # Let the HTTP server finish the response on the old
                    # primary, but give the caller no operation result.
                    raise LostReply
                acknowledged_at = time.time_ns()
                limit = registration["MAX_BODY_BYTES"]
                body = response.read(limit + 1)
                return response.status, response.headers, body if len(body) <= limit else b"", sent_at, acknowledged_at
        finally:
            connection.close()


def record(path, row):
    with path.open("a", encoding="utf8") as report:
        report.write(json.dumps(row) + "\n")


def register(client, email):
    return client.register(email, None)


def seed(client, run):
    for purpose in ("queue", "expiry"):
        address = f"aa-{run}-{purpose}@kaname.example.test"
        result = register(client, address)
        if result["outcome"] != "registered":
            raise ProbeError(f"Fixture registration failed during {purpose}: {result['outcome']}")


def request_recovery(client, address):
    status, headers, body, _, _ = client.ask("GET", RECOVERY_FORM)
    cookie = registration["secure_cookie"](headers, FORM_COOKIE)
    token = registration["response_json"](body).get("csrfToken")
    if status != 200 or not cookie or not isinstance(token, str) or not token:
        raise ProbeError("Recovery CSRF request did not issue a token and form cookie")
    status, headers, body, _, _ = client.ask(
        "POST", RECOVERY, {"email": address, "csrfToken": token}, cookie
    )
    document = registration["response_json"](body)
    step = document.get("nextStep")
    if (status != 200 or headers.get_all("Set-Cookie") or set(document) != {"nextStep"}
            or not isinstance(step, str) or not step.strip()):
        raise ProbeError("Recovery POST did not return HTTP 200 with only nextStep and no Set-Cookie")
    return body


def recovery(client, run, *, pair, purpose="queue"):
    known = request_recovery(client, f"aa-{run}-{purpose}@kaname.example.test")
    if pair and request_recovery(client, f"aa-{run}-unknown@kaname.example.test") != known:
        raise ProbeError("The known and unknown recovery POST replies differed")


def load(client, work, run, worker):
    signal = work / "pg-ha-fault"
    recovered = work / "pg-ha-recovered"
    deleting = work / "pg-ha-deleting"
    sent_file = work / f"pg-ha-sent-{worker}"
    report = work / f"pg-ha-load-{worker}.jsonl"
    report.unlink(missing_ok=True)
    committed_before, committed_after, fault_seen = 0, 0, False
    discard_baseline = worker == 0
    deadline = time.monotonic() + 450
    for sequence in range(45):
        if time.monotonic() >= deadline:
            break
        while committed_before >= 2 and not discard_baseline and not signal.is_file():
            if time.monotonic() >= deadline:
                raise ProbeError("Failover never started after the baseline writes")
            time.sleep(0.2)
        attempted_at = time.time_ns()
        email = f"aa-{run}-{worker}-{sequence}@kaname.example.test"
        baseline_loss = committed_before >= 2 and discard_baseline
        if baseline_loss:
            client.discard_next_reply = True
            discard_baseline = False
        if signal.is_file() and not fault_seen:
            fault_seen = True
            client.boundary = sent_file, deleting, worker == 0
        try:
            result = register(client, email)
        except LostReply:
            result = {"outcome": "unknown_before" if baseline_loss else "unknown_reply", "phase": "register"}
        recorded_at = time.time_ns()
        record(report, dict(result, email=email, start=attempted_at, finish=recorded_at))
        outcome = result["outcome"]
        if outcome == "registered":
            if not signal.is_file():
                committed_before += 1
            if recovered.is_file() and attempted_at >= int(recovered.read_text()):
                committed_after += 1
                if committed_after >= 2:
                    return
        elif outcome == "unknown_before" and not signal.is_file():
            pass
        elif (outcome not in ("unknown_reply", "transport_error", "transient_http")
              or not signal.is_file() or (recovered.is_file() and attempted_at >= int(recovered.read_text()))):
            raise ProbeError(f"Unexpected registration outcome: {outcome}")
        time.sleep(7)
    raise ProbeError("No progress on an API pod after CNPG recovery")


def evidence(work, run):
    fault, deleting, recovered = (int((work / f"pg-ha-{phase}").read_text())
                                  for phase in ("fault", "deleting", "recovered"))
    if not 0 < fault <= deleting < recovered:
        raise ProbeError("Missing primary-deletion or promotion timestamps")
    rows = []
    outcomes = {"registered", "unknown_before", "unknown_reply", "transport_error", "transient_http"}
    for worker in (0, 1):
        report = work / f"pg-ha-load-{worker}.jsonl"
        this_worker = [json.loads(line) for line in report.read_text().splitlines()]
        if any(
            r["outcome"] not in outcomes or not 0 < r["start"] <= r["finish"]
            or not re.fullmatch(rf"aa-{run}-{worker}-[0-9]+@kaname\.example\.test", r["email"])
            or (r["outcome"] == "registered" and not registration["USER_ID"].fullmatch(r.get("user_id", "")))
            or (r["outcome"] != "registered" and "user_id" in r)
            for r in this_worker
        ):
            raise ProbeError("Invalid per-pod registration receipt")
        if (sum(r["outcome"] == "registered" and r["finish"] < fault for r in this_worker) < 2
                or sum(r["outcome"] == "registered" and r["start"] >= recovered for r in this_worker) < 2
                or not any(fault <= r["start"] <= deleting <= r["finish"] for r in this_worker)):
            raise ProbeError("An API pod lacked successful writes before and after, or no traffic during the fault")
        rows.extend(this_worker)
    emails = [r["email"] for r in rows]
    if (sum(r["outcome"] == "unknown_before" and r["finish"] < fault for r in rows) != 1
            or sum(r["outcome"] == "unknown_reply" and fault <= r["start"] <= deleting <= r["finish"] for r in rows) != 1
            or len(set(emails)) != len(emails)):
        raise ProbeError("Registration evidence lacked a unique lost response or contained duplicate keys")
    print(json.dumps({r["email"]: {
        "acknowledged": r.get("user_id"), "lost_reply": r["outcome"] == "unknown_reply",
        "lost_before": r["outcome"] == "unknown_before",
    } for r in rows}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "mode", choices=("seed", "load", "evidence", "recovery-pair", "recovery-fresh", "recovery-ready")
    )
    parser.add_argument("work", type=Path)
    parser.add_argument("run")
    parser.add_argument("--port", type=int)
    parser.add_argument("--worker", type=int, choices=(0, 1))
    args = parser.parse_args()
    if args.mode != "evidence" and args.port is None:
        parser.error("The HTTP probe requires a port")
    if args.mode == "load" and args.worker is None:
        parser.error("The load probe requires a pod index")
    if not re.fullmatch(r"[0-9a-f]{12}", args.run):
        parser.error("Expected a synthetic run key")
    try:
        if args.mode == "evidence":
            evidence(args.work, args.run)
        elif args.mode == "seed":
            seed(DirectLane(args.work, args.port, None), args.run)
        elif args.mode.startswith("recovery-"):
            client = DirectLane(args.work, args.port, None)
            purpose = "expiry" if args.mode == "recovery-ready" else "queue"
            recovery(client, args.run, pair=args.mode == "recovery-pair", purpose=purpose)
        else:
            load(DirectLane(args.work, args.port, args.worker), args.work, args.run, args.worker)
    except ProbeError as error:
        raise SystemExit(str(error)) from None
    except (KeyError, OSError, TypeError, ValueError, http.client.HTTPException):
        lane = "recovery" if args.mode.startswith("recovery-") else "registration"
        raise SystemExit(f"Kind PostgreSQL probe produced incomplete or invalid {lane} evidence") from None


if __name__ == "__main__":
    main()
