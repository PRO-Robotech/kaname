#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run the route gate on a complete artifact set and inject a missing ping."""

import argparse
import json
from pathlib import Path
from runpy import run_path
import subprocess
import sys
import tempfile
import unittest

GATE = Path(__file__).with_name("route-ping-gate.py")
OWN_ARTIFACT = "own-front-newman-report"
ROUTE = "GET /iam/v1/accessBindings:listAssignableRoles"


def require(condition, reason):
    if not condition:
        raise AssertionError(reason)


def link_directory(source, destination, excluded):
    destination.mkdir()
    for path in source.iterdir():
        if path.name != excluded:
            (destination / path.name).symlink_to(path.resolve(), target_is_directory=path.is_dir())


def check_injections(artifacts, evaluate):
    positive = evaluate(artifacts)
    require((positive["status"], positive["examined"], positive["covered"]) == ("passed", 105, 105),
            "контрольный набор должен покрывать 105 маршрутов")
    print("Контрольный набор: 105/105, зелёный", flush=True)

    data = json.loads(GATE.with_name("route-ping-gate-data.json").read_bytes())
    selector, = (row for row in data["ordinary"] if " ".join(row[:2]) == ROUTE)
    filename = selector[3] + ".json"

    with tempfile.TemporaryDirectory(prefix="kaname-route-ping-selftest-") as directory:
        temp = Path(directory)
        empty = temp / "empty"
        empty.mkdir()
        result = evaluate(empty)
        require((result["status"], result["covered"], len(result["missing"])) == ("red", 0, 105),
                "пустой набор должен показать 0/105 и быть красным")
        print("Пустой набор: 0/105, красный", flush=True)

        injected = temp / "injected"
        link_directory(artifacts, injected, OWN_ARTIFACT)
        own = injected / OWN_ARTIFACT
        original = artifacts / OWN_ARTIFACT
        link_directory(original, own, "own-front")
        link_directory(original / "own-front", own / "own-front", filename)
        report = json.loads((original / "own-front" / filename).read_bytes())
        executions = report["run"]["executions"]
        ping, = (row for row in executions if row["cursor"]["position"] == selector[4])
        executions.remove(ping)
        (own / "own-front" / filename).write_text(json.dumps(report, ensure_ascii=False))
        result = evaluate(injected)
        require((result["status"], result["covered"], result["missing"], result["unavailableEvidence"]) ==
                ("red", 104, [ROUTE], []), "снятый пинг должен дать единственный пропущенный маршрут")
        print(f"Снят пинг: 104/105, красный, {ROUTE}", flush=True)

        executions.extend((ping, ping))
        (own / "own-front" / filename).write_text(json.dumps(report, ensure_ascii=False))
        result = evaluate(injected)
        require((result["status"], result["covered"], result["duplicate"], result["missing"]) ==
                ("red", 104, [ROUTE], []), "два свидетельства должны дать единственный дубликат")
        print(f"Дублирован пинг: 104/105, красный, {ROUTE}", flush=True)


def gate_result(root, artifacts, run_id):
    process = subprocess.run(
        (sys.executable, "-B", GATE, "--root", root, "--artifacts", artifacts, "--run-id", str(run_id)),
        capture_output=True, check=False,
    )
    result = json.loads(process.stdout)
    require(process.returncode == {"passed": 0, "red": 1}.get(result["status"]), "нет вердикта гейта")
    return result


def test_route_pings_cannot_be_resubmitted_by_a_later_step():
    # A terminal NotApplied can send the case back to a POST that already
    # returned 200. Both submissions would then count as route witnesses.
    leaves = run_path(str(GATE))["leaves"]
    pins = json.loads(GATE.with_name("route-ping-gate-data.json").read_bytes())
    positions = {}
    for _, _, _, stem, position, *_ in pins["ordinary"]:
        positions.setdefault(stem, []).append(position)

    repeated = []
    for stem, selected in positions.items():
        path = GATE.parent.parent / "collections" / f"{stem}.postman_collection.json"
        items = [item for _, item in leaves(json.loads(path.read_bytes())["item"])]
        for position in selected:
            name = items[position]["name"]
            later = "\n".join(
                line for item in items[position + 1:] for event in item.get("event", [])
                if event["listen"] == "test" for line in event["script"]["exec"]
            )
            if f"setNextRequest('{name}')" in later or f'setNextRequest("{name}")' in later:
                repeated.append((stem, position, name))
    assert not repeated


def test_empty_without_stand(tmp_path):
    result = gate_result(GATE.resolve().parents[3], tmp_path, 1)
    assert (result["status"], result["covered"], len(result["missing"])) == ("red", 0, 105)


def run_controls(artifacts, evaluate):
    class CurrentRun(unittest.TestCase):
        def test_route_ping_controls(self):
            check_injections(artifacts, evaluate)

    return unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(CurrentRun)
    ).wasSuccessful()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--run-id", type=int, required=True)
    args = parser.parse_args()

    def evaluate(path):
        return gate_result(args.root, path, args.run_id)

    return 0 if run_controls(args.artifacts.resolve(), evaluate) else 1


if __name__ == "__main__":
    sys.exit(main())
