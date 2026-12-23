#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Run checked-in Newman cases whose fixtures the operator stand creates."""

import json
import os
from pathlib import Path
import subprocess
import sys


# Keep the source ordering for cases that share a changing login or TOTP state.
CASES = {
    "kaname-login-lane": (
        "IAM-LOGINLANE-OK-CSRF-ISSUED",
        "IAM-LOGINLANE-OK-LOGIN-LOGOUT-REPRESENT",
        "IAM-LOGINLANE-NEG-CSRF-MISSING",
        "IAM-LOGINLANE-OK-LOGIN-EMAIL-CASE-FOLDED",
        "IAM-LOGINLANE-OK-COOKIE-HOST-ONLY",
        "IAM-LOGINLANE-OK-PASSWORD-CHANGE-ROUNDTRIP",
        "IAM-LOGINLANE-NEG-PASSWORD-CHANGE-REFUSALS",
        "IAM-LOGINLANE-NEG-NEW-PASSWORD-RULE",
    ),
    "kaname-recovery-lane": (
        "IAM-RECOVERY-OK-REQUEST-SAME-ANSWER",
        "IAM-RECOVERY-NEG-WRONG-CODE",
        "IAM-RECOVERY-OK-CODE-IN-TIME",
        "IAM-RECOVERY-NEG-CODE-SECOND-TIME",
        "IAM-RECOVERY-OK-NEW-PASSWORD-SIGNS-IN",
        "IAM-RECOVERY-OK-ENDS-EVERY-SESSION",
    ),
    "kaname-second-factor": (
        "IAM-2FA-NEG-NOT-ENROLLED-STATE",
        "IAM-2FA-OK-ENROLL-PENDING-IS-NOT-A-METHOD",
        "IAM-2FA-OK-ENROLL-CONFIRM-LOGIN-LEVEL2",
        "IAM-2FA-OK-STEP-UP-TOTP-AND-REPLAY",
        "IAM-2FA-OK-REMOVE-BY-CODE",
    ),
    "kaname-registration": (
        "IAM-REG-OK-FIRST-REGISTRATION-AND-SESSION",
        "IAM-REG-NEG-OCCUPIED-ADDRESS-REFUSED",
    ),
    "kaname-address-verification": (
        "IAM-ADDRVERIFY-OK-REGISTRATION-OPENS-THE-POSITION",
        "IAM-ADDRVERIFY-NEG-PASSWORD-CHANGE-REFUSED",
        "IAM-ADDRVERIFY-OK-CORRECT-CODE-IN-TIME",
        "IAM-ADDRVERIFY-NEG-WRONG-CODE",
    ),
}


def select_folders(collection, case_ids):
    """Resolve exact IDs against the checked-in top-level folder names."""
    folders = []
    for case_id in case_ids:
        matches = [item for item in collection["item"] if item["name"].split(" — ", 1)[0] == case_id]
        if len(matches) != 1:
            raise ValueError(f"{case_id}: expected one folder, found {len(matches)}")
        folder = matches[0]
        requests = {item["name"] for item in folder["item"] if "request" in item}
        if not requests:
            raise ValueError(f"{case_id}: no requests in the selected folder")
        folders.append((case_id, folder["name"], requests))
    return folders


def verdict(run, folders, returncode):
    """Require a successful request run and executed assertions in every case."""
    stats = run["stats"]
    if returncode or run["failures"] or any(item["failed"] for item in stats.values()):
        return f"Newman failed (rc={returncode}, failures={len(run['failures'])})"
    if not stats["assertions"]["total"] or not stats["requests"]["total"]:
        return "no requests or assertions recorded"

    selected_requests = set().union(*(requests for _, _, requests in folders))
    executed = set()
    checked = set()
    for execution in run["executions"]:
        name = execution["item"]["name"]
        if name not in selected_requests:
            return "Newman executed a request outside the selected folders"
        if execution.get("response"):
            executed.add(name)
        if any(not assertion.get("skipped") and not assertion.get("error") for assertion in execution.get("assertions", [])):
            checked.add(name)

    for case_id, _, requests in folders:
        if not requests.issubset(executed):
            return f"{case_id}: not all expected requests received responses"
        if not requests & checked:
            return f"{case_id}: no executed assertions"
    return None


def run_collection(root, pki, work, stem, case_ids):
    source = root / "collections" / f"{stem}.postman_collection.json"
    report = root / "out" / f"{stem}.json"
    rcfile = report.with_suffix(".rc")
    report.unlink(missing_ok=True)
    rcfile.unlink(missing_ok=True)
    try:
        folders = select_folders(json.loads(source.read_text(encoding="utf-8")), case_ids)
    except (OSError, json.JSONDecodeError, KeyError, TypeError):
        return False, f"{stem}: collection file or folder structure is invalid"
    except ValueError as error:
        return False, f"{stem}: {error}"

    argv = [
        "newman", "run", str(source),
        "--environment", str(root / "environments/local.postman_environment.json"),
        "--ssl-client-cert", str(pki / "edge.crt"),
        "--ssl-client-key", str(pki / "edge.key"),
        "--ssl-extra-ca-certs", str(pki / "ca.crt"),
        "--reporters", "json", "--reporter-json-export", str(report),
    ]
    for _, name, _ in folders:
        argv.extend(("--folder", name))
    try:
        with (work / f"newman-{stem}.log").open("w") as log:
            result = subprocess.run(argv, cwd=root, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
        rcfile.write_text(f"{result.returncode}\n", encoding="utf-8")
        run = json.loads(report.read_text(encoding="utf-8"))["run"]
        failure = verdict(run, folders, result.returncode)
    except (OSError, KeyError, TypeError, ValueError):
        return False, f"{stem}: Newman did not produce a readable report"
    if failure:
        return False, f"{stem}: {failure}"
    return True, f"{stem}: PASS, {len(folders)} cases, {run['stats']['assertions']['total']} assertions"


def main():
    if len(sys.argv) != 3:
        raise SystemExit(f"Usage: {Path(sys.argv[0]).name} PKI_DIR WORK_DIR")
    pki, work = (Path(arg).resolve() for arg in sys.argv[1:])
    root = Path(__file__).resolve().parents[3] / "tests" / "newman"
    os.umask(0o077)
    (root / "out").mkdir(exist_ok=True)
    lines = []
    outcomes = []
    for stem, case_ids in CASES.items():
        print(f"{stem}: running {len(case_ids)} selected cases", flush=True)
        passed, line = run_collection(root, pki, work, stem, case_ids)
        print(line, flush=True)
        lines.append(line)
        outcomes.append(passed)
    (root / "out/summary.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return int(not all(outcomes))


if __name__ == "__main__":
    sys.exit(main())
