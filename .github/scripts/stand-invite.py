#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""MAIL-05. Сверяем приглашение этого прогона с исходами службы на стенде own."""

import http.client
import json
from pathlib import Path
import re
import ssl
import sys
import time
from urllib.parse import urlencode


ROOT = Path(__file__).resolve().parents[2]
ENV = ROOT / "tests/newman/environments/local.postman_environment.json"
PKI = ROOT / ".stand/pki"
OUTCOMES = ("sent", "transient", "misconfigured")


def get(conn, path):
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError("unexpected status")
        return response.read().decode("utf-8")
    finally:
        conn.close()


def parse_outcomes(body):
    counts = {}
    for line in body.splitlines():
        match = re.fullmatch(
            r'kaname_mail_outcomes_total\{kind="mail\.invite\.send",outcome="([^"]+)"\} (\S+)', line
        )
        if match:
            name, value = match.groups()
            count = float(value)
            if name in counts or count < 0 or not count.is_integer():
                raise ValueError("invalid counter")
            counts[name] = int(count)
    return {name: counts[name] for name in OUTCOMES}


def snapshot():
    values = json.loads(ENV.read_text(encoding="utf-8"))["values"]
    run_id, = [v["value"] for v in values if v["key"] == "runId" and v.get("enabled", True)]
    if not run_id:
        raise ValueError("empty run ID")
    recipient = f"resend-same-{run_id}@kacho.local".lower()
    query = "/messages?" + urlencode({"to": recipient})
    rows = json.loads(get(http.client.HTTPConnection("127.0.0.1", 18025, timeout=4), query))["messages"]
    received = sum(
        recipient in [address.lower() for address in row["to"]] and "Вас пригласили" in row["data"]
        for row in rows
    )
    ctx = ssl.create_default_context(cafile=str(PKI / "ca.crt"))
    ctx.load_cert_chain(PKI / "srv.crt", PKI / "srv.key")
    metrics = get(http.client.HTTPSConnection("localhost", 9095, timeout=4, context=ctx), "/metrics")
    return {"received": received, **parse_outcomes(metrics)}


def verify(before):
    deadline = time.monotonic() + 30
    while True:
        after = snapshot()
        diff = {k: after[k] - before[k] for k in after}
        if diff["transient"] or diff["misconfigured"] or min(diff.values()) < 0:
            raise SystemExit("MAIL-05 отказ отправки или сброс счётчика")
        if diff["received"] > 0 and diff["sent"] >= diff["received"]:
            print("MAIL-05", json.dumps(diff, sort_keys=True))
            return
        if time.monotonic() >= deadline:
            raise SystemExit("MAIL-05 нет подтверждения приёмника и счётчика sent")
        time.sleep(1)


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["before"]:
            print(json.dumps(snapshot()))
        elif len(sys.argv) == 3 and sys.argv[1] == "after":
            verify(json.loads(sys.argv[2]))
        else:
            raise SystemExit("usage: stand-invite.py before | after COUNTS")
    except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError) as err:
        # В ответах есть письма, в окружении — учётные данные. В журнал идут только счётчики.
        raise SystemExit(f"MAIL-05 не удалось сверить стенд ({type(err).__name__})") from None
