# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Check synthetic presentations on the stand's own public REST listener."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import json
from pathlib import Path
import re
import subprocess
import sys


UNMET = 75
REQUEST_SECONDS = 8
CREDENTIAL_REFUSAL = (401, 16, "credential is not accepted")
ADDRESS_REFUSAL = (503, 14, "request not performed; try again later")
ACCOUNT_PROBES = (
    ("jwtAccountAdminA", "accountAId"),
    ("jwtHumanCeremony", "ceremonyAccountId"),
)
# The seven List routes in the delegated authz-failclosed collection.
LISTS = (
    ("projects", True),
    ("accounts", False),
    ("users", True),
    ("groups", True),
    ("serviceAccounts", True),
    ("roles", True),
    ("accessBindings", False),
)


@dataclass(frozen=True, repr=False)
class Read:
    bearer: str
    label: str
    path: str
    collection: str | None = None
    account_id: str | None = None

    def valid_response(self, body):
        if self.collection is None:
            return body.get("id") == self.account_id
        rows = body.get(self.collection)
        if not isinstance(rows, list) or not isinstance(body.get("nextPageToken", ""), str):
            return False
        if not all(isinstance(row, dict) and isinstance(row.get("id"), str) and row["id"] for row in rows):
            return False
        if self.collection == "projects":
            # Both seeded accounts already have a personal project.
            return bool(rows) and all(row.get("accountId") == self.account_id for row in rows)
        return self.account_id is None or any(row["id"] == self.account_id for row in rows)


def fixture(path):
    values = json.loads(path.read_text())["values"]
    required = {"ownRestBaseUrl", "jwtBootstrap"}
    required.update(key for probe in ACCOUNT_PROBES for key in probe)
    result = {}
    for entry in values:
        name, value = entry["key"], entry["value"]
        if name not in required:
            continue
        if name in result or type(value) is not str:
            raise ValueError
        result[name] = value
    if result.keys() != required:
        raise ValueError
    if result["ownRestBaseUrl"] not in {
        "https://localhost:9098", "https://127.0.0.1:9098", "https://[::1]:9098",
    }:
        raise ValueError
    for name, value in result.items():
        if name.startswith("jwt") and not re.fullmatch(r"[\w-]+\.[\w-]+\.[\w-]+", value, re.ASCII):
            raise ValueError
        if name.endswith("Id") and not re.fullmatch(r"[A-Za-z0-9_-]+", value):
            raise ValueError
    if (result["accountAId"] == result["ceremonyAccountId"]
            or len({result["jwtBootstrap"], result["jwtAccountAdminA"], result["jwtHumanCeremony"]}) != 3):
        raise ValueError
    return result


def request(pki, base, token, path):
    result = subprocess.run(
        [
            "curl", "-q", "--silent", "--max-time", str(REQUEST_SECONDS), "--noproxy", "*",
            "--cacert", str(pki / "ca.crt"),
            "--cert", str(pki / "srv.crt"), "--key", str(pki / "srv.key"),
            "--header", "@-", "--write-out", "\n%{http_code}", base + path,
        ],
        input=f"Authorization: Bearer {token}\n",
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=REQUEST_SECONDS,
    )
    body, _, status = result.stdout.rpartition("\n")
    if result.returncode or not re.fullmatch(r"[1-5][0-9]{2}", status):
        raise OSError
    try:
        parsed = json.loads(body)
    except ValueError:
        parsed = None
    return int(status), parsed if isinstance(parsed, dict) else {}


def observed(values, pki, read, refusal):
    label = f"{read.bearer}, {read.label}"
    try:
        status, body = request(pki, values["ownRestBaseUrl"], values[read.bearer], read.path)
    except (OSError, subprocess.TimeoutExpired):
        return UNMET, f"{label}: нет HTTP-ответа"

    if refusal is None:
        expected = "200 с ожидаемым содержимым"
        correct = status == 200 and read.valid_response(body)
    else:
        http, code, message = refusal
        expected = f"{http}/{code} с фиксированным сообщением"
        correct = (status == http and type(body.get("code")) is int
                   and body == {"code": code, "message": message, "details": []})
    if not correct:
        return 1, f"{label}: ожидался {expected}, получен HTTP {status}"
    outcome = str(status) if refusal is None else f"{status}/{refusal[1]}"
    return 0, f"{label}: {outcome}"


def probe(phase, values, pki):
    reads = []
    if phase == "address":
        refusal = ADDRESS_REFUSAL
        reads.append(Read("jwtAccountAdminA", "List projects", "/iam/v1/projects?accountId=" + values["accountAId"]))
    else:
        refusal = CREDENTIAL_REFUSAL if phase == "folded" else None
        if phase == "warm":
            reads.append(Read("jwtBootstrap", "List accounts", "/iam/v1/accounts?pageSize=1", "accounts"))
        for bearer, key in ACCOUNT_PROBES:
            account_id = values[key]
            reads.append(Read(bearer, "Get account", "/iam/v1/accounts/" + account_id, account_id=account_id))
            for collection, scoped in LISTS:
                path = "/iam/v1/" + collection
                if scoped:
                    path += "?accountId=" + account_id
                listed_account = account_id if collection in ("accounts", "projects") else None
                reads.append(Read(bearer, "List " + collection, path, collection, listed_account))

    # Run the fixed set in one batch within the signing-key snapshot window.
    with ThreadPoolExecutor(max_workers=len(reads)) as pool:
        results = list(pool.map(lambda read: observed(values, pki, read, refusal), reads))
    outcomes = []
    for rc, message in results:
        print(message)
        outcomes.append(rc)
    return next((rc for rc in (UNMET, 1) if rc in outcomes), 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("validate", "warm", "live", "folded", "address"))
    parser.add_argument("environment", type=Path)
    parser.add_argument("pki", type=Path)
    args = parser.parse_args()
    try:
        values = fixture(args.environment)
    except (OSError, ValueError, TypeError, KeyError):
        print("фикстура собственного фронта, синтетических предъявителей или аккаунтов не собрана")
        return UNMET
    if args.phase == "validate":
        return 0
    return probe(args.phase, values, args.pki)


if __name__ == "__main__":
    sys.exit(main())
