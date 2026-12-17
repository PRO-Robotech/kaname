#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Проверка полных сводок нативных групп RID09, RID11 и RID12 по текущему дереву."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
RID09 = "registry-installation-rid09"
RID11 = "registry-installation-rid11"
RID12 = "registry-installation-rid12"
RID09_WORLDS = {"negative": 8, "lawful": 8}
RID11_WORLDS = {"input-s1": 8, "input-s2": 8, "identity-s1": 8, "identity-s2": 8,
                "proof-authority-s1": 8, "proof-authority-s2": 8, "availability-s1": 6, "availability-s2": 8}
RID12_WORLDS = {"shape": 14, "bounds": 8, "enum-catalog": 10}
RID11_PREDICATES = frozenset({
    "every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair",
    "exact_exit_stage_field_pair_completedPairs;_no_bootstrap_I_fallback_or_self-provision",
    "each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes",
    "real_structured_stdout_stderr_and_absence_of_raw_or_JSON-escaped_credential_key_token_values",
})
RID12_COMMON_PREDICATES = frozenset({
    "unknown_field_each_empty_or_duplicate_axis_and17roles17types5subjects_rejected_before_all_writes",
    "all17_lawful_catalog_types_and_roles_retained;_legal16/16/4_N_pairs",
    "single-bad-field-only_repair_twins;_array_reorder_idempotence",
})
RID12_EXTRA_PREDICATES = {
    "bounds": "absent_and_empty_GD_field_normal_full_seed_success_zero_GD",
    "enum-catalog": "UNSPECIFIED_unknown_enum_iam_module_role_type_rejected_exact_fields",
}
TOP_KEYS = frozenset({
    "schemaVersion", "ok", "suite", "status", "sourceRevision", "sourceTree",
    "expectedIdentities", "artifactSHA256", "collectorSHA256", "producerSHA256",
    "runIdSHA256", "testDeadlineSeconds", "outerDeadlineSeconds", "nativeProcessScope",
    "testElapsedMilliseconds", "testExitCode", "test", "phases", "counts", "cleanup",
})
IDENTITY_KEYS = frozenset({"nodeSHA256", "runnerSHA256", "toolTreeSHA256", "collectionSHA256", "testExecutableSHA256"})
CLEANUP_ZERO = ("processesRemaining", "forcedProcesses", "containersRemaining", "volumesRemaining", "fallbackContainers")
MAX_INPUT_BYTES = 1024 * 1024


class InvalidEvidence(Exception):
    pass


def need(value):
    if not value:
        raise InvalidEvidence()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def hex_value(value, size=64):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{%d}" % size, value) is not None


def integer(value, minimum=0, maximum=10**12):
    return type(value) is int and minimum <= value <= maximum


def exact_keys(value, keys):
    need(type(value) is dict and set(value) == set(keys))


def unique_pairs(pairs):
    value = {}
    for key, item in pairs:
        need(key not in value)
        value[key] = item
    return value


def decode(raw):
    need(type(raw) is bytes and 0 < len(raw) <= MAX_INPUT_BYTES)
    return json.loads(raw, object_pairs_hook=unique_pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(InvalidEvidence()))


def read_regular(path, maximum=MAX_INPUT_BYTES):
    need(not path.is_symlink() and path.is_file() and 0 < path.stat().st_size <= maximum)
    raw = path.read_bytes()
    need(0 < len(raw) <= maximum)
    return raw


def load_contract(root, collection_path):
    suite = collection_path.name.removesuffix(".postman_collection.json")
    need(suite in (RID09, RID11, RID12))
    canonical = root / "tests/newman/collections" / f"{suite}.postman_collection.json"
    need(collection_path.resolve(strict=True) == canonical.resolve(strict=True))
    raw = read_regular(canonical, 16 * 1024 * 1024)
    collection = json.loads(raw, object_pairs_hook=unique_pairs)
    collector = root / "tests/newman/scripts/collect-rid-native.py"
    spec = importlib.util.spec_from_file_location("rid11_aggregate_collector", collector)
    impl = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(impl)
    producer = root / ".github/scripts/run-rid-native.py"
    if suite == RID09:
        native_spec = importlib.util.spec_from_file_location("rid09_aggregate_producer", producer)
        native = importlib.util.module_from_spec(native_spec)
        native_spec.loader.exec_module(native)
        worlds, deadlines, phase_count = RID09_WORLDS, (1200, 1320), 32
        need(set(native.NATIVE_PARTITIONS[suite]) == set(worlds))
        partitions = {group: native.native_partition(suite, group, collection) for group in worlds}
        predicates = {group: part[0] for group, part in partitions.items()}
        groups = {group: part[1] for group, part in partitions.items()}
        selectors = {group: {"partition": group} for group in worlds}
    elif suite == RID11:
        groups = impl.rid11_mode_phase_groups(collection)
        worlds, deadlines, phase_count = RID11_WORLDS, (1200, 1320), 128
        selectors = {group: dict(zip(("rid11Group", "rid11Mode"), group.rsplit("-", 1))) for group in worlds}
        predicates = dict.fromkeys(worlds, RID11_PREDICATES)
    else:
        groups = impl.rid12_phase_groups(collection)
        worlds, deadlines, phase_count = RID12_WORLDS, (2100, 2220), 65
        selectors = {group: {"rid12Group": group} for group in worlds}
        predicates = {group: RID12_COMMON_PREDICATES | ({RID12_EXTRA_PREDICATES[group]} if group in RID12_EXTRA_PREDICATES else set())
                      for group in worlds}
    need(set(groups) == set(worlds))
    hashes = {group: frozenset(digest(phase.encode()) for phase in group_phases)
              for group, group_phases in groups.items()}
    need(len(set().union(*hashes.values())) == sum(map(len, hashes.values())) == phase_count)
    unique_requests = {}
    for folder in collection["item"]:
        phase = folder["name"].split(" — ", 1)[0]
        leaves = list(impl.flatten(folder["item"]))
        names = [leaf["name"] for leaf in leaves]
        need(names and len(names) == len(set(names)))
        unique_requests[digest(phase.encode())] = len(names)
    need(set(unique_requests) == set().union(*hashes.values()))
    return {
        "suite": suite, "worlds": worlds, "deadlines": deadlines, "phaseCount": phase_count,
        **({"rid11Route": impl.rid11_key_list_contract(collection)} if suite == RID11 else {}),
        "selectors": selectors, "predicates": predicates,
        "phaseHashes": hashes, "uniqueRequests": unique_requests,
        "collectionSHA256": digest(raw),
        "runnerSHA256": digest(read_regular(root / "tests/newman/scripts/run-rid-native.cjs")),
        "collectorSHA256": digest(read_regular(collector)),
        "producerSHA256": digest(read_regular(producer)),
    }


def aggregate(receipts, revision, tree, contract):
    need(hex_value(revision, 40) and hex_value(tree, 40))
    suite, worlds = contract["suite"], contract["worlds"]
    test_seconds, outer_seconds = contract["deadlines"]
    exact_keys(receipts, worlds)
    common = None
    run_ids, reports, phase_ids = set(), set(), set()
    totals = {"phases": 0, "requests": 0, "assertions": 0}
    groups = []
    merged_phases = []
    rid11_route = None
    for group, world_count in worlds.items():
        raw = receipts[group]
        doc = decode(raw)
        selector = contract["selectors"][group]
        rid11_key_list_shard = suite == RID11 and group == "identity-s2"
        exact_keys(doc, TOP_KEYS | selector.keys() | ({"rid11Route"} if rid11_key_list_shard else set()))
        need(all(doc[key] == expected for key, expected in selector.items()))
        need(type(doc["schemaVersion"]) is int and doc["schemaVersion"] == 1)
        need(doc["ok"] is True and doc["suite"] == suite and doc["status"] == "passed")
        need(doc["sourceRevision"] == revision and doc["sourceTree"] == tree)
        for name in ("collectorSHA256", "producerSHA256"):
            need(hex_value(doc[name]) and doc[name] == contract[name])
        identities = doc["expectedIdentities"]
        exact_keys(identities, IDENTITY_KEYS)
        need(all(hex_value(value) for value in identities.values()))
        for name in ("collectionSHA256", "runnerSHA256"):
            need(identities[name] == contract[name])
        shared = {key: identities[key] for key in sorted(IDENTITY_KEYS - {"testExecutableSHA256"})}
        if common is None:
            common = shared
        need(shared == common)
        artifacts = doc["artifactSHA256"]
        exact_keys(artifacts, ("kaname", "kaname-migrator", "rid-tests"))
        need(all(hex_value(value) for value in artifacts.values()))
        need(artifacts["rid-tests"] == identities["testExecutableSHA256"])
        run_id = doc["runIdSHA256"]
        need(hex_value(run_id) and run_id not in run_ids)
        run_ids.add(run_id)
        for name, expected in (("testDeadlineSeconds", test_seconds), ("outerDeadlineSeconds", outer_seconds), ("testExitCode", 0)):
            need(type(doc[name]) is int and doc[name] == expected)
        need(integer(doc["testElapsedMilliseconds"], 1, outer_seconds * 1000))
        scope = doc["nativeProcessScope"]
        exact_keys(scope, ("memoryMaxBytes", "memorySwapMaxBytes", "unprivileged"))
        need(type(scope["memoryMaxBytes"]) is int and scope["memoryMaxBytes"] == 4294967296)
        need(type(scope["memorySwapMaxBytes"]) is int and scope["memorySwapMaxBytes"] == 0 and scope["unprivileged"] is True)
        verdict = doc["test"]
        exact_keys(verdict, ("ok", "passedTests", "skippedTests", "failedTests", "directPredicates"))
        need(verdict["ok"] is True)
        expected_predicates = contract["predicates"][group]
        for name, expected in (("passedTests", world_count + len(expected_predicates) + 1), ("skippedTests", 0), ("failedTests", 0)):
            need(type(verdict[name]) is int and verdict[name] == expected)
        predicates = verdict["directPredicates"]
        need(type(predicates) is list and len(predicates) == len(expected_predicates) and all(type(item) is str for item in predicates))
        need(set(predicates) == expected_predicates)
        cleanup = doc["cleanup"]
        exact_keys(cleanup, (*CLEANUP_ZERO, "ok", "containers", "volumes"))
        need(cleanup["ok"] is True)
        need(all(type(cleanup[name]) is int and cleanup[name] == 0 for name in CLEANUP_ZERO))
        for name in ("containers", "volumes"):
            need(type(cleanup[name]) is int and cleanup[name] == world_count)
        counts = doc["counts"]
        exact_keys(counts, ("phases", "requests", "assertions"))
        need(all(integer(value, 1) for value in counts.values()))
        phases = doc["phases"]
        need(type(phases) is list and len(phases) == len(contract["phaseHashes"][group]) == counts["phases"])
        observed = set()
        actual_counts = {"phases": len(phases), "requests": 0, "assertions": 0}
        for phase in phases:
            exact_keys(phase, ("phaseSHA256", "reportSHA256", "requests", "uniqueRequests", "assertions"))
            phase_id, report_id = phase["phaseSHA256"], phase["reportSHA256"]
            need(hex_value(phase_id) and phase_id in contract["phaseHashes"][group])
            need(phase_id not in observed and phase_id not in phase_ids)
            need(hex_value(report_id) and report_id not in reports)
            need(all(integer(phase[name], 1) for name in ("requests", "uniqueRequests", "assertions")))
            need(phase["uniqueRequests"] == contract["uniqueRequests"][phase_id])
            need(phase["assertions"] >= phase["requests"] >= phase["uniqueRequests"])
            observed.add(phase_id)
            reports.add(report_id)
            actual_counts["requests"] += phase["requests"]
            actual_counts["assertions"] += phase["assertions"]
        need(observed == contract["phaseHashes"][group] and counts == actual_counts)
        shard_receipt_sha = digest(raw)
        if rid11_key_list_shard:
            projection = contract["rid11Route"]
            selected = [phase for phase in phases if phase["phaseSHA256"] == projection["phaseSHA256"]]
            need(len(selected) == 1 and selected[0]["uniqueRequests"] == projection["selector"]["caseLeaves"])
            route = doc["rid11Route"]
            exact_keys(route, projection.keys() | {"reportSHA256"})
            need(all(type(route[key]) is type(value) and route[key] == value for key, value in projection.items()))
            need(all(type(route["selector"][key]) is int for key in ("caseLeaf", "caseLeaves", "sourceLeafIndex")))
            need(route["reportSHA256"] == selected[0]["reportSHA256"])
            rid11_route = {**route, "shardReceiptSHA256": shard_receipt_sha}
        phase_ids.update(observed)
        for name in totals:
            totals[name] += actual_counts[name]
        merged_phases.extend(dict(phase) for phase in phases)
        groups.append({**selector, "receiptSHA256": shard_receipt_sha, "runIdSHA256": run_id,
                       "artifactSHA256": dict(artifacts), "testExecutableSHA256": identities["testExecutableSHA256"],
                       "counts": dict(counts), "worlds": world_count, "passedTests": verdict["passedTests"],
                       "testElapsedMilliseconds": doc["testElapsedMilliseconds"]})
    need(len(phase_ids) == totals["phases"] == len(reports) == contract["phaseCount"] and len(run_ids) == len(worlds))
    world_count = sum(worlds.values())
    need(suite != RID11 or rid11_route is not None)
    return {"schemaVersion": 1, "ok": True, "status": "passed", "suite": suite,
            **({"rid11Route": rid11_route} if rid11_route is not None else {}),
            "sourceRevision": revision, "sourceTree": tree, "counts": totals, "worlds": world_count,
            "sharedIdentities": common, "collectorSHA256": contract["collectorSHA256"],
            "producerSHA256": contract["producerSHA256"], "groups": groups,
            "phases": sorted(merged_phases, key=lambda phase: phase["phaseSHA256"]),
            "test": {"ok": True, "passedTests": sum(group["passedTests"] for group in groups),
                     "skippedTests": 0, "failedTests": 0,
                     "directPredicates": sorted(set().union(*contract["predicates"].values()))},
            "perGroupDeadlines": {"testSeconds": test_seconds, "outerSeconds": outer_seconds},
            "perGroupNativeProcessScope": {"memoryMaxBytes": 4294967296, "memorySwapMaxBytes": 0, "unprivileged": True},
            "cleanup": {"ok": True, "containers": world_count, "volumes": world_count, **dict.fromkeys(CLEANUP_ZERO, 0)}}


def checkout_identity(root, revision, tree):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=root, stderr=subprocess.DEVNULL, timeout=15).decode().strip()
    need(hex_value(revision, 40) and hex_value(tree, 40))
    need(git("rev-parse", "HEAD") == revision and git("rev-parse", "HEAD^{tree}") == tree)
    need(not git("status", "--porcelain", "--untracked-files=all"))


def input_receipts(input_dir, contract):
    need(input_dir.is_dir() and not input_dir.is_symlink())
    suite, worlds = contract["suite"], contract["worlds"]
    summary_name = suite.removeprefix("registry-installation-") + "-summary.json"
    folders = {suite + "-" + group for group in worlds}
    need({item.name for item in input_dir.iterdir()} == folders)
    receipts = {}
    for group in worlds:
        folder = input_dir / (suite + "-" + group)
        need(folder.is_dir() and not folder.is_symlink())
        need({item.name for item in folder.iterdir()} == {summary_name})
        receipts[group] = read_regular(folder / summary_name)
    return receipts


class SafeParser(argparse.ArgumentParser):
    def error(self, message):
        raise InvalidEvidence()


def main():
    failure = {"schemaVersion": 1, "ok": False, "status": "aggregate-evidence-rejected"}
    result = failure
    output = None
    try:
        parser = SafeParser(description=__doc__)
        parser.add_argument("--source-revision", required=True)
        parser.add_argument("--source-tree", required=True)
        parser.add_argument("--collection", type=Path, required=True)
        parser.add_argument("--input-dir", type=Path, required=True)
        parser.add_argument("--out", type=Path, required=True)
        args = parser.parse_args()
        need(args.out.is_absolute() and args.input_dir.is_absolute() and args.collection.is_absolute())
        need(not args.out.exists() and not args.out.is_symlink())
        candidate = args.out.resolve()
        need(candidate != ROOT and ROOT not in candidate.parents)
        need(candidate != args.input_dir.resolve() and args.input_dir.resolve() not in candidate.parents)
        output = candidate
        checkout_identity(ROOT, args.source_revision, args.source_tree)
        contract = load_contract(ROOT, args.collection)
        failure["suite"] = contract["suite"]
        result = aggregate(input_receipts(args.input_dir, contract), args.source_revision, args.source_tree, contract)
        checkout_identity(ROOT, args.source_revision, args.source_tree)
        need(load_contract(ROOT, args.collection) == contract)
    except Exception:
        result = failure
    if output is not None:
        try:
            output.parent.mkdir(parents=True, exist_ok=True)
            with output.open("x", encoding="utf-8") as stream:
                json.dump(result, stream, sort_keys=True)
                stream.write("\n")
        except Exception:
            result = failure
    print(json.dumps({"ok": result["ok"], "status": result["status"]}, sort_keys=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
