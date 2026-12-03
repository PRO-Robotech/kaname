#!/usr/bin/env python3
"""Join actual caller-identity test receipts for the complete registered RPC inventory."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys


PACKAGE = "github.com/PRO-Robotech/kaname/internal/check"
INVENTORY_TEST = "TestCallerIdentityRegisteredInventory"
PARTITION_TEST = "TestCallerIdentityRegisteredPartition"
ALIAS_TEST = "TestCallerIdentityAliasAndSharedHelper"
ADMISSION_TEST = "TestCallerIdentityAdmissionFindsAnUndeclaredRealReader"
IAM = "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1/InternalIAMService/"
COUNTERS = ("resolve_cuts", "initial_skips", "object_cuts", "completed_initial_skips")
MAX_COUNTER = (1 << 64) - 1


def unique_keys(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def read_json(text):
    return json.loads(text, object_pairs_hook=unique_keys)


def load(path):
    return read_json(path.read_text(encoding="utf-8"))


def save(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def source():
    revision = git_revision("HEAD")
    event_revision = os.environ.get("GITHUB_SHA")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    run_attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "")
    if event_revision is not None and revision != event_revision:
        raise ValueError("checkout and GitHub event revisions differ")
    if os.environ.get("GITHUB_ACTIONS") == "true" and (
            event_revision is None or any(not re.fullmatch(r"[1-9][0-9]*", value) for value in (run_id, run_attempt))):
        raise ValueError("GitHub event revision or attempt is absent or invalid")
    return {
        "source_revision": revision,
        "source_tree": git_revision("HEAD^{tree}"),
        "run_id": run_id,
        "run_attempt": run_attempt,
    }


def git_revision(revision):
    return subprocess.check_output(["git", "rev-parse", revision], text=True).strip()


def require_clean_checkout():
    status = subprocess.check_output(["git", "--no-optional-locks", "status",
                                      "--porcelain=v1", "--untracked-files=all"])
    if status:
        raise ValueError("proof requires a clean source checkout")


def registry_digest(registry):
    return hashlib.sha256(("\n".join(registry) + "\n").encode()).hexdigest()


def validate_registry(registry):
    if not isinstance(registry, list) or not registry:
        raise ValueError("registered RPC inventory is absent or empty")
    if any(not isinstance(root, str) or not re.fullmatch(r"[A-Za-z0-9._/-]+/[A-Za-z_][A-Za-z0-9_]*", root)
           for root in registry):
        raise ValueError("registered RPC inventory contains an invalid key")
    if registry != sorted(set(registry)):
        raise ValueError("registered RPC inventory is unordered or contains duplicates")


def passed_receipt(events, test, marker=None, subtest=None):
    test_actions, subtest_actions, package_actions, output = [], [], [], []
    with events.open(encoding="utf-8") as handle:
        for line in handle:
            event = read_json(line)
            if event.get("Package") != PACKAGE:
                if event.get("Action") in ("fail", "build-fail"):
                    raise ValueError("Go command failed outside the proof package")
                continue
            action, name = event.get("Action"), event.get("Test")
            if name is None and action in ("start", "pass", "fail", "skip"):
                package_actions.append(action)
            if subtest and action in ("run", "pass", "skip", "fail") and name and name.startswith(test + "/"):
                if name != test + "/" + subtest:
                    raise ValueError(f"unexpected alias case {name!r}")
                subtest_actions.append(action)
            if name != test:
                if action == "fail":
                    raise ValueError(f"unexpected failed probe {name!r}")
                continue
            if action in ("run", "pass", "fail", "skip"):
                test_actions.append(action)
            if action == "output":
                output.append(event.get("Output", ""))
    if test_actions != ["run", "pass"] or package_actions != ["start", "pass"]:
        raise ValueError(f"{test} and its package did not pass exactly once")
    if subtest and subtest_actions != ["run", "pass"]:
        raise ValueError(f"{test}/{subtest} did not pass exactly once")
    if marker is None:
        return None
    reports = [read_json(line.split(marker + " ", 1)[1])
               for line in "".join(output).splitlines() if marker + " " in line]
    if len(reports) != 1:
        raise ValueError(f"{test} did not emit exactly one receipt")
    return reports[0]


def make_plan(events):
    inventory = passed_receipt(events, INVENTORY_TEST, "CALLER_IDENTITY_INVENTORY")
    registry = inventory["registry"]
    validate_registry(registry)
    if inventory["schema"] != 1 or inventory["registry_sha256"] != registry_digest(registry):
        raise ValueError("inventory receipt has a different schema or digest")
    plan = {"schema": 1, **source(), "registry": registry, "registry_sha256": registry_digest(registry),
            "alias_cases": inventory["alias_cases"]}
    validate_plan(plan, source())
    return plan


def validate_plan(plan, expected_source):
    if plan["schema"] != 1 or any(plan.get(key) != value for key, value in expected_source.items()):
        raise ValueError("inventory and checkout or CI attempt differ")
    validate_registry(plan["registry"])
    if plan["registry_sha256"] != registry_digest(plan["registry"]):
        raise ValueError("registry digest differs")
    cases = plan["alias_cases"]
    if (not isinstance(cases, list) or not cases or len(cases) != len(set(cases))
            or any(not isinstance(case, str) or not re.fullmatch(r"[a-z][a-z0-9_]*", case) for case in cases)):
        raise ValueError("alias case inventory is absent or invalid")
    if len(parts(plan)) > 256:
        raise ValueError("proof inventory exceeds one CI matrix")


def parts(plan):
    return ([{"kind": "rpc", "rpc": rpc} for rpc in plan["registry"]]
            + [{"kind": "alias", "case": case} for case in plan["alias_cases"]]
            + [{"kind": "admission"}])


def partition_manifest(plan, index):
    entries = parts(plan)
    if not 0 <= index < len(entries):
        raise ValueError("partition index is outside the inventory")
    entry = entries[index]
    rpc = entry.get("rpc", IAM + ("LookupSubject" if entry["kind"] == "alias" else "Check"))
    return {key: plan[key] for key in ("schema", "source_revision", "source_tree", "registry")} | {
        "selected": [rpc],
    }


def validate_partition(receipt, manifest):
    registry = manifest["registry"]
    if (receipt["schema"] != 1 or receipt["source_revision"] != manifest["source_revision"]
            or receipt["source_tree"] != manifest["source_tree"] or receipt["registry_count"] != len(registry)
            or receipt["registry_sha256"] != registry_digest(registry) or receipt["selected"] != manifest["selected"]):
        raise ValueError("partition receipt does not match the typed inventory and checkout")
    counts = receipt["read_counts"]
    if (not isinstance(counts, dict) or set(counts) != set(manifest["selected"])
            or any(type(value) is not int or value < 0 for value in counts.values())
            or type(receipt["reads"]) is not int or receipt["reads"] != sum(counts.values())):
        raise ValueError("partition read counts are incomplete or inconsistent")
    counters = receipt["semantic"]
    if (not isinstance(counters, dict) or set(counters) != set(COUNTERS)
            or any(type(value) is not int or not 0 <= value <= MAX_COUNTER for value in counters.values())):
        raise ValueError("invalid semantic counters")


def aggregate(plan, directory):
    entries = parts(plan)
    expected = {f"{index}.json" for index in range(len(entries))}
    actual = {entry.name for entry in directory.glob("*.json")}
    if expected != actual:
        raise ValueError(f"partition receipt set differs: missing={sorted(expected - actual)}, extra={sorted(actual - expected)}")
    total, counters = 0, dict.fromkeys(COUNTERS, 0)
    for index, entry in enumerate(entries):
        receipt = load(directory / f"{index}.json")
        if any(receipt.get(key) != plan[key] for key in ("run_id", "run_attempt")):
            raise ValueError(f"partition {index} belongs to a different CI attempt")
        if entry["kind"] != "rpc":
            if (receipt.get("control") != entry or receipt.get("source_revision") != plan["source_revision"]
                    or receipt.get("source_tree") != plan["source_tree"]
                    or receipt.get("registry_sha256") != plan["registry_sha256"]):
                raise ValueError(f"control {index} does not match the plan")
            continue
        validate_partition(receipt, partition_manifest(plan, index))
        total += receipt["reads"]
        for key in COUNTERS:
            counters[key] += receipt["semantic"][key]
            if counters[key] > MAX_COUNTER:
                raise ValueError(f"combined semantic counter overflow: {key}")
    if total == 0:
        raise ValueError("complete traversal reported no caller identity reads")
    print(json.dumps({"source_revision": plan["source_revision"], "source_tree": plan["source_tree"],
                      "registered_rpc": len(plan["registry"]), "reads": total, "semantic": counters,
                      "controls": len(plan["alias_cases"]) + 1}))


def seal(plan, index, events):
    manifest = partition_manifest(plan, index)
    entry = parts(plan)[index]
    if entry["kind"] == "rpc":
        receipt = passed_receipt(events, PARTITION_TEST, "CALLER_IDENTITY_PARTITION")
        validate_partition(receipt, manifest)
    else:
        receipt = {key: plan[key] for key in ("source_revision", "source_tree", "registry_sha256")}
        if entry["kind"] == "alias":
            observed = passed_receipt(events, ALIAS_TEST, "CALLER_IDENTITY_ALIAS", entry["case"])
            if observed != receipt | {"schema": 1, "alias_case": entry["case"]}:
                raise ValueError("alias proof does not match the typed inventory and checkout")
        else:
            passed_receipt(events, ADMISSION_TEST)
        receipt["control"] = entry
    return receipt | {key: plan[key] for key in ("run_id", "run_attempt")}


def run_partition(plan, index, directory):
    if directory.resolve().is_relative_to(Path(git_revision("--show-toplevel")).resolve()):
        raise ValueError("partition evidence directory must be outside the checkout")
    require_clean_checkout()
    directory.mkdir(parents=True, exist_ok=True)
    manifest = directory / "manifest.json"
    save(manifest, partition_manifest(plan, index))
    entry = parts(plan)[index]
    environment = os.environ.copy()
    environment.update(GOENV="off", GOFLAGS="")
    if entry["kind"] == "rpc":
        selection = f"^{PARTITION_TEST}$"
        environment["KANAME_CALLER_IDENTITY_MANIFEST"] = str(manifest.resolve())
    elif entry["kind"] == "alias":
        selection = f"^{ALIAS_TEST}$/^{entry['case']}$"
        environment["KANAME_CALLER_IDENTITY_ALIAS"] = entry["case"]
        environment["KANAME_CALLER_IDENTITY_MANIFEST"] = str(manifest.resolve())
    else:
        selection = f"^{ADMISSION_TEST}$"
    args = ["go", "test", "-mod=readonly", "-short", "-count=1", "-timeout=45m", "-run", selection,
            "-json", "./internal/check"]
    # RPC and alias jobs inspect typed production source. Admission also exercises the live front.
    if entry["kind"] == "admission":
        args.insert(2, "-race")
    with (directory / "events.jsonl").open("w", encoding="utf-8") as events:
        subprocess.run(args, check=True, stdout=events, stderr=subprocess.STDOUT,
                       env=environment)
    validate_plan(plan, source())
    require_clean_checkout()
    return seal(plan, index, directory / "events.jsonl")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    plan = commands.add_parser("plan")
    plan.add_argument("events", type=Path)
    plan.add_argument("output", type=Path)
    for name in ("matrix", "run", "aggregate"):
        command = commands.add_parser(name)
        command.add_argument("plan", type=Path)
        if name == "run":
            command.add_argument("index", type=int)
            command.add_argument("directory", type=Path)
        if name == "aggregate":
            command.add_argument("receipts", type=Path)
    args = parser.parse_args()
    if args.command == "plan":
        save(args.output, make_plan(args.events))
        return
    plan = load(args.plan)
    validate_plan(plan, source())
    if args.command == "matrix":
        print(json.dumps({"include": [{"index": i} for i in range(len(parts(plan)))]}, separators=(",", ":")))
    elif args.command == "run":
        save(args.directory / f"{args.index}.json", run_partition(plan, args.index, args.directory))
    else:
        aggregate(plan, args.receipts)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(f"caller identity proof: {error}", file=sys.stderr)
        sys.exit(1)
