#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check one executed Newman witness per public Kaname route from same-run artifacts."""

import argparse
from collections import Counter, defaultdict
from functools import cache
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import types
from urllib.parse import unquote, urlsplit

ARTIFACTS = {
    "own": "own-front-newman-report",
    "delegation": "ceremony-wave-newman-report-delegation",
    "subjects": "ceremony-wave-newman-report-subjects",
    "identity": "ceremony-wave-newman-report-identity",
    "kind_entry": "own-landing-newman-report-entry",
    "keys": "own-landing-newman-report-keys",
}
LANE_COUNTS = {"own": 32, "delegation": 7, "subjects": 19, "identity": 34, "kind_entry": 1, "keys": 8}
PUBLISHED = "iam-published-full-positive"
RID11 = "registry-installation-rid11"
RID11_KEY = "GET", "/iam/v1/serviceAccounts/{service_account_id}/keys"
RC_ZERO = {b"0", b"0\n", b"0\r\n"}
FRONT = "ownRestBaseUrl"
GUARD = re.compile(r"HARNESS-CONFIG GUARD — ([A-Za-z_]\w*) is injected")
MAX_REPORT = 128 * 1024 * 1024
COLLECTIONS = "tests/newman/collections/"
RUNNER = "tests/newman/scripts/run-rid-native.cjs"
PRODUCER = ".github/scripts/run-rid-native.py"
COLLECTOR = "tests/newman/scripts/collect-rid-native.py"
CLEANUP_ZERO = ("forcedProcesses", "processesRemaining", "containersRemaining", "volumesRemaining", "fallbackContainers")


class InvalidEvidence(ValueError):
    pass


def need(value):
    if not value:
        raise InvalidEvidence


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def hex64(value):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def read(path, limit=MAX_REPORT):
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    need(0 < len(raw) <= limit)
    return raw


def unique_pairs(items):
    result = dict(items)
    need(len(result) == len(items))
    return result


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique_pairs)


def git(root, *args):
    return subprocess.check_output(
        ("git", "-c", "protocol.allow=never", "-C", root, *args), stderr=subprocess.DEVNULL, timeout=30
    )


def source_module(source, path):
    name = "route_gate_" + Path(path).stem.replace("-", "_")
    module = types.ModuleType(name)
    sys.modules[name] = module
    exec(compile(source(path), path, "exec"), module.__dict__)
    return module


def leaves(items, folders=()):
    for item in items:
        if "request" in item:
            yield folders, item
        else:
            yield from leaves(item["item"], (*folders, item["name"]))


def leaf_identity(rows, scrub=lambda value: value):
    return [
        (tuple(scrub(folder) for folder in folders), scrub(item["name"]), item["request"]["method"])
        for folders, item in rows
    ]


def guard(item):
    return tuple(
        effect for event in item.get("event", []) if event["listen"] == "prerequest"
        for line in event["script"]["exec"] for effect in GUARD.findall(line)
    )


def url(value):
    if isinstance(value, str):
        return urlsplit(value)
    if value.get("raw"):
        return urlsplit(value["raw"])
    host = ".".join(value["host"])
    port = ":" + str(value["port"]) if value.get("port") else ""
    return urlsplit(f"{value['protocol']}://{host}{port}/" + "/".join(value["path"]))


def origin(value):
    return value.scheme, value.hostname, value.port


def static_inputs(pins, source):
    for path, digest in pins["gatewaySources"].items():
        need(sha(source(path)) == digest)
    module, version = pins["corelib"]["module"].rsplit("@", 1)
    need(f"{module} {version} {pins['corelib']['checksum']}" in source("go.sum").decode().splitlines())

    ordinary = pins["ordinary"]
    keys = [(method, path) for method, path, *_ in ordinary]
    keys += [RID11_KEY, *(("POST", path) for _, path, _ in pins["publishedFull"])]
    need(Counter(row[2] for row in ordinary) == LANE_COUNTS and len(keys) == len(set(keys)) == 105)
    need(len({(row[3], row[4]) for row in ordinary}) == 101 and len(pins["publishedFull"]) == 3)
    patterns = {}
    for key in keys:
        method, template = key
        parts = re.split(r"\{[a-z][a-z0-9_]*\}", template)
        need(template.startswith("/") and not re.search(r"[?#=*]", template) and
             not any("{" in p or "}" in p for p in parts))
        patterns[key] = re.compile("[^/:{}]+".join(map(re.escape, parts)))
    return patterns


def newman_counts(path, name, rows, tracked, patterns, scrub, redacted_label, seal):
    raw = read(path)
    rc = read(path.with_suffix(".rc"), 16)
    need(rc in RC_ZERO)
    if seal is not None:
        sealed = seal[name]
        need(sealed["newmanActualRC"] == 0 and sealed["cleanedReportSHA256"] == sha(raw) and
             sealed["rcFileSHA256"] == sha(rc) and sealed["sourceSHA256"] == tracked[0])
    report = decode(raw)
    actual = list(leaves(report["collection"]["item"]))
    expected = tracked[1]
    observed_identity = leaf_identity(actual)
    need(observed_identity in (leaf_identity(expected), leaf_identity(expected, scrub)))
    front = [v["value"] for v in report["environment"]["values"] if v["key"] == FRONT]
    need(len(front) == 1)
    front = origin(url(front[0]))
    need(front[0] == "https" and front[1] in ("localhost", "127.0.0.1") and front[2])
    run = report["run"]
    need(run["failures"] == [] and isinstance(run["executions"], list))

    selectors = {row[4]: row for row in rows}
    matches = Counter()
    for execution in run["executions"]:
        position = execution["cursor"]["position"]
        need(type(position) is int and 0 <= position < len(actual))
        if position not in selectors:
            continue
        method, template, _, _, _, status, assertions = selectors[position]
        key = method, template
        item = actual[position][1]
        request = execution.get("request")
        response = execution.get("response")
        tests = execution.get("assertions")
        if not request or not response or not tests or execution.get("requestError") is not None:
            continue
        requested = url(request["url"])
        if (execution["cursor"]["length"] != len(actual) or execution["item"]["name"] != item["name"] or
                request["method"] != item["request"]["method"] or request["method"] != method or
                guard(item) != (FRONT,) or guard(expected[position][1]) != (FRONT,) or
                origin(requested) != front or type(response["code"]) is not int or response["code"] != status):
            continue
        path = unquote(requested.path)
        observed = [route for route, pattern in patterns.items() if route[0] == method and pattern.fullmatch(path)]
        if observed != [key] or any(test.get("error") or test.get("skipped") for test in tests):
            continue
        # The publication scrubber masks every assertion label. The source pin
        # binds the leaf's tests, and the report must show their observed response
        # plus enough passed assertion records. Polls without those records do
        # not count as witnesses.
        labels = Counter(test["assertion"] for test in tests)
        masked = labels == {redacted_label: len(tests)} and len(tests) >= len(assertions)
        named = all(labels[label] == 1 for label in assertions)
        if masked or named:
            matches[key] += 1
    return matches


def native_passed(doc, suite, checkout, tree, source, collector=None):
    need(doc["schemaVersion"] == 1 and doc["ok"] is True and doc["status"] == "passed" and
         doc["suite"] == suite and doc["sourceRevision"] == checkout and doc["sourceTree"] == tree and
         doc["producerSHA256"] == sha(source(PRODUCER)) and doc["collectorSHA256"] == collector)
    test, cleanup = doc["test"], doc["cleanup"]
    need(test["ok"] is True and test["failedTests"] == test["skippedTests"] == 0 and
         test["passedTests"] > 0 and cleanup["ok"] is True and all(cleanup[key] == 0 for key in CLEANUP_ZERO))


def rid11_witness(artifacts, checkout, tree, source):
    full = decode(read(artifacts / RID11 / "rid11-summary.json"))
    shard_raw = read(artifacts / f"{RID11}-identity-s2" / "rid11-summary.json")
    shard = decode(shard_raw)
    if "rid11Route" not in full or "rid11Route" not in shard:
        return False

    collector_raw = source(COLLECTOR)
    collector = source_module(source, COLLECTOR)
    collection_raw = source(f"{COLLECTIONS}{RID11}.postman_collection.json")
    collection = decode(collection_raw)
    proof = collector.rid11_key_list_contract(collection)
    phase_groups = collector.rid11_mode_phase_groups(collection)
    wanted_shard = {sha(name.encode()) for name in phase_groups["identity-s2"]}
    wanted_full = {sha(name.encode()) for group in phase_groups.values() for name in group}
    need(len(wanted_shard) == 18 and len(wanted_full) == 128 and
         (proof["method"], proof["pathTemplate"]) == RID11_KEY)
    for doc, field, wanted in ((full, "sharedIdentities", wanted_full), (shard, "expectedIdentities", wanted_shard)):
        native_passed(doc, RID11, checkout, tree, source, sha(collector_raw))
        identity = doc[field]
        need(identity["collectionSHA256"] == sha(collection_raw) and identity["runnerSHA256"] == sha(source(RUNNER)))
        phases = doc["phases"]
        need(doc["counts"]["phases"] == len(phases) == len(wanted) and
             {phase["phaseSHA256"] for phase in phases} == wanted)
    need((shard["rid11Group"], shard["rid11Mode"]) == ("identity", "s2"))
    shard_digest = sha(shard_raw)
    groups = {(g["rid11Group"], g["rid11Mode"]): g for g in full["groups"]}
    need(len(full["groups"]) == len(groups) == 8 and
         {f"{group}-{mode}" for group, mode in groups} == set(phase_groups))
    group = groups["identity", "s2"]
    need(group["receiptSHA256"] == shard_digest and
         all(group[field] == shard[field] for field in ("counts", "runIdSHA256", "artifactSHA256")))
    projection = shard["rid11Route"]
    full_phase, shard_phase = (
        next(p for p in doc["phases"] if p["phaseSHA256"] == proof["phaseSHA256"]) for doc in (full, shard)
    )
    report_hash = shard_phase["reportSHA256"]
    need(full_phase == shard_phase and hex64(report_hash) and shard_phase["uniqueRequests"] == 15 and
         projection == {**proof, "reportSHA256": report_hash} and
         full["rid11Route"] == {**projection, "shardReceiptSHA256": shard_digest})
    return True


def published_witnesses(artifacts, checkout, tree, source, expected):
    doc = decode(read(artifacts / PUBLISHED / f"{PUBLISHED}-summary.json"))
    native_passed(doc, PUBLISHED, checkout, tree, source)
    identity = doc["expectedIdentities"]
    need(identity["collectionSHA256"] == sha(source(f"{COLLECTIONS}owned/{PUBLISHED}.postman_collection.json")) and
         identity["runnerSHA256"] == sha(source(RUNNER)) and
         identity["testExecutableSHA256"] == doc["artifactSHA256"]["rid-tests"] and
         doc["test"]["passedTests"] == 2 and doc["test"]["directPredicates"] == ["PublishedFULL"] and
         doc["testExitCode"] == 0 and doc["cleanup"]["containers"] == 1 and
         doc["nativeProcessScope"] == {"memoryMaxBytes": 4294967296, "memorySwapMaxBytes": 0, "unprivileged": True})
    public = doc["publishedFullPositive"]
    need(public["testIdentity"] == "TestPublishedFullPositiveNewman/PublishedFULL")
    phase, = public["phases"]
    need(phase["phase"] == "published-full-positive" and phase["case"] == "IAM-PUBLISHED-FULL-POSITIVE" and
         phase["requests"] == 3 and phase["assertions"] == 7 and
         hex64(phase["reportSHA256"]) and hex64(phase["parentAuditSHA256"]))
    required = [
        {"step": step, "status": 200, "terminalAssertions": assertions, "pendingPolls": 0,
         "sourceLeafIndex": index, "method": "POST", "pathTemplate": path}
        for index, (step, path, assertions) in enumerate(expected)
    ]
    need(phase["outcomes"] == required)
    return [("POST", row["pathTemplate"]) for row in required]


EVIDENCE_ERRORS = (ValueError, KeyError, TypeError, AttributeError, IndexError, StopIteration, OSError)


def evaluate(pins, artifacts, source, checkout, tree, run_id):
    patterns = static_inputs(pins, source)
    redactor = source_module(source, ".github/scripts/redact-newman-report.py")

    @cache
    def scrub(value):
        return redactor.scrub_text(value).text

    by_collection = defaultdict(list)
    for row in pins["ordinary"]:
        by_collection[(row[2], row[3])].append(row)

    matches = Counter()
    problems = []
    for lane, artifact in ARTIFACTS.items():
        path = artifacts / artifact
        try:
            provider = decode(read(path / "runner-provider.json", 128 * 1024))
            need((provider["checkout_sha"], provider["checkout_tree"]) == (checkout, tree))
            seal = None
            if lane in ("delegation", "subjects", "identity"):
                receipt = decode(read(path / "preclean-execution-proof.json", 128 * 1024))
                provenance = receipt["provenance"]
                need(receipt["schema"] == "preclean-execution-shard-v1" and receipt["accepted"] is True and
                     receipt["lane"] == lane and receipt["verifierActualRC"] == 0 and
                     provenance["repository"] == "PRO-Robotech/kaname" and provenance["jobKey"] == "stand-ceremony-shards" and
                     (provenance["runID"], provenance["checkoutSHA"], provenance["checkoutTree"]) == (run_id, checkout, tree) and
                     receipt["helperSHA256"] == sha(source(".github/scripts/preclean-execution-proof.py")) and
                     receipt["workflowSHA256"] == sha(source(".github/workflows/e2e-newman.yml")))
                seal = {row["stem"]: row for row in receipt["collections"]}
                need(len(seal) == len(receipt["collections"]))
        except EVIDENCE_ERRORS:
            problems.append(artifact)
            continue
        for (row_lane, name), rows in by_collection.items():
            if row_lane != lane:
                continue
            try:
                raw = source(f"{COLLECTIONS}{name}.postman_collection.json")
                digest = sha(raw)
                need(digest == pins["collections"][name])
                expected = list(leaves(decode(raw)["item"]))
                need(all(0 <= row[4] < len(expected) and row[6] for row in rows))
                report_dir = path / "own-front" if lane == "own" else path
                matches.update(newman_counts(
                    report_dir / f"{name}.json", name, rows, (digest, expected), patterns, scrub, redactor.REDACTED, seal
                ))
            except EVIDENCE_ERRORS:
                problems.append(f"{artifact}/{name}")

    try:
        if rid11_witness(artifacts, checkout, tree, source):
            matches[RID11_KEY] += 1
        else:
            problems.append(RID11)
    except EVIDENCE_ERRORS:
        problems.append(RID11)
    try:
        matches.update(published_witnesses(artifacts, checkout, tree, source, pins["publishedFull"]))
    except EVIDENCE_ERRORS:
        problems.append(PUBLISHED)

    ordinary = {tuple(row[:2]) for row in pins["ordinary"]} | {RID11_KEY}
    conditional = set(patterns) - ordinary
    missing = [f"{method} {path}" for method, path in sorted(patterns) if matches[method, path] == 0]
    duplicate = [f"{method} {path}" for method, path in sorted(patterns) if matches[method, path] > 1]
    return {
        "status": "red" if missing or duplicate or problems else "passed",
        "examined": len(patterns), "covered": sum(matches[key] == 1 for key in patterns),
        "ordinary": sum(matches[key] == 1 for key in ordinary),
        "conditional": sum(matches[key] == 1 for key in conditional),
        "missing": missing, "duplicate": duplicate, "unavailableEvidence": problems,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--run-id", type=int, required=True)
    parser.add_argument("--revision", default="HEAD")
    parser.add_argument("--checkout", help="Archived merge SHA when only a commit with the same tree is available")
    args = parser.parse_args()
    try:
        revision = git(args.root, "rev-parse", "--verify", f"{args.revision}^{{commit}}").decode().strip()
        tree = git(args.root, "rev-parse", f"{revision}^{{tree}}").decode().strip()
        checkout = args.checkout or revision
        need(args.run_id > 0 and re.fullmatch(r"[a-f0-9]{40}", checkout))
        pins = decode(read(Path(__file__).with_name("route-ping-gate-data.json"), 256 * 1024))

        @cache
        def source(relative):
            return git(args.root, "show", f"{revision}:{relative}")

        result = evaluate(pins, args.artifacts, source, checkout, tree, args.run_id)
    except EVIDENCE_ERRORS + (subprocess.SubprocessError,):
        print(json.dumps({"status": "invalid", "reason": "catalog or checkout unavailable or invalid"}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
