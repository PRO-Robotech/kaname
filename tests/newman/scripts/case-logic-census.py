#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Перепись исходников Newman в Kaname для #656.

--json добавляет строки всех кейсов, координаты и ручные сопоставления.
route_witness означает подтверждённый селектор #655. Живой исход проверяет свой гейт.
unreviewed означает, что соответствие Go ещё предстоит проверить.
Доля считается по всем действующим кейсам после полной ручной сверки.
Пока есть пробелы, результат неизвестен. Снятые кейсы учитывает журнал #654.
"""

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
import runpy
import sys

import gen
from case_inventory import case_census

SUITE = gen._RUN.root
REPO = SUITE.parents[1]
EVIDENCE = Path(__file__).with_name("case-logic-evidence.json")
SUFFIX = ".postman_collection.json"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def fingerprint(value):
    return digest(json.dumps(value, ensure_ascii=False, sort_keys=True,
                             separators=(",", ":")).encode())


def read_json(path):
    def unique(pairs):
        data = dict(pairs)
        if len(data) != len(pairs):
            raise ValueError(f"{path}: повтор ключа JSON")
        return data

    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def leaves(items):
    for item in items:
        if "request" in item:
            yield item
        else:
            yield from leaves(item["item"])


def test_source(leaf):
    return [line.strip() for event in leaf.get("event", []) if event["listen"] == "test"
            for line in event["script"]["exec"]]


def url_of(leaf):
    url = leaf["request"]["url"]
    return url if isinstance(url, str) else url["raw"]


def collect():
    modules = case_census(gen._RUN)
    expected = {Path(module).relative_to("cases").with_suffix(SUFFIX).as_posix() for module in modules}
    actual = {p.relative_to(gen._RUN.out_dir).as_posix() for p in gen._RUN.out_dir.rglob("*" + SUFFIX)}
    if expected != actual:
        raise ValueError(f"коллекции и модули расходятся: {sorted(expected ^ actual)}")

    cases = {}
    collections = {}
    for module in modules:
        path = SUITE / module
        name = path.relative_to(gen._RUN.cases_dir).with_suffix(SUFFIX).as_posix()
        collection_path = gen._RUN.out_dir / name
        collection = read_json(collection_path)
        generated = gen._RUN.collection(path.stem, gen._RUN.load(path).CASES)
        if collection != generated:
            raise ValueError(f"{name}: коллекция расходится с генератором")
        folders = collection["item"]
        prefix = [folder["name"].partition(" — ")[0] for folder in folders]
        if prefix != modules[module]:
            raise ValueError(f"{name}: порядок или ID папок расходятся с модулями")

        position = 0
        for case_id, folder in zip(prefix, folders, strict=True):
            requests = list(leaves(folder["item"]))
            if not requests:
                raise ValueError(f"{case_id}: пустая папка")
            cases[case_id] = dict(module=module, collection=name, folder=folder["name"],
                                  offset=position, requests=requests, fingerprint=fingerprint(folder))
            position += len(requests)
        collections[name] = dict(path=str(collection_path.relative_to(REPO)),
                                 sha256=digest(collection_path.read_bytes()), leaf_count=position)
    return cases, collections


def review_go_sources(reviews):
    sources = {}
    for key, finding in reviews.items():
        path, test = finding["test"].split("::", 1)
        target = REPO / path
        if not target.resolve().is_relative_to(REPO) or not path.endswith("_test.go"):
            raise ValueError(f"недопустимая координата Go: {path}")
        raw = target.read_bytes()
        lines = raw.decode().splitlines()
        if (digest(raw) != finding["sha256"]
                or finding["declaration_line"] < 1
                or not re.match(rf"^func {re.escape(test)}\(", lines[finding["declaration_line"] - 1])):
            raise ValueError(f"Go-тест изменился после проверки: {finding['test']}")
        sources[key] = lines
    return sources


def case_review(case_id, case, evidence, go_sources):
    if not isinstance(evidence, dict) or evidence.get("verdict") not in {"partial", "duplicate", "needs_port"}:
        raise ValueError(f"{case_id}: нет вердикта сверки с Go")
    verdict = evidence["verdict"]
    remaining = evidence["remaining_coverage"]
    if not isinstance(remaining, str) or bool(remaining.strip()) != (verdict != "duplicate"):
        raise ValueError(f"{case_id}: вердикт расходится с описанием оставшихся проверок")
    if case["fingerprint"] != evidence["folder_sha256"]:
        raise ValueError(f"{case_id}: папка изменилась после проверки")
    if not evidence["comparisons"]:
        raise ValueError(f"{case_id}: отсутствуют сопоставления утверждений")
    for match in evidence["comparisons"]:
        if match["result"] not in {"same_service_property", "partial_match", "gap"}:
            raise ValueError(f"{case_id}: неизвестный результат сопоставления")
        if verdict == "duplicate" and match["result"] != "same_service_property":
            raise ValueError(f"{case_id}: неполное совпадение не доказывает дубль")
        if match["result"] == "gap" and verdict != "needs_port":
            raise ValueError(f"{case_id}: описан пробел без переноса в Go")
        if not match["newman"] or not match["go"]:
            raise ValueError(f"{case_id}: отсутствуют координаты сопоставления")
        index = match["request_index"]
        if not 0 <= index < len(case["requests"]):
            raise ValueError(f"{case_id}: неверная позиция утверждения Newman")
        leaf = case["requests"][index]
        source = test_source(leaf)
        if leaf["name"] != match["request"] or any(line not in source for line in match["newman"]):
            raise ValueError(f"{case_id}: не найдены утверждения в {match['request']}")
        for key, assertion_lines in match["go"].items():
            source = go_sources[key]
            if not assertion_lines or any(not 1 <= i <= len(source) for i in assertion_lines):
                raise ValueError(f"{case_id}: неверные координаты утверждений Go: {key}")


def route_evidence(cases, collections):
    # Один и тот же лист служит координатой для ревизии кейсов и для живой сверки.
    catalog = Path(__file__).with_name("route-ping-gate-data.json")
    data = read_json(catalog)
    positions = {}
    for case_id, case in cases.items():
        for index in range(len(case["requests"])):
            positions[case["collection"], case["offset"] + index] = (case_id, index)
    pins = defaultdict(list)
    seen = set()
    for method, path, lane, stem, position, _, _ in data["ordinary"]:
        name = stem + SUFFIX
        key = (method, path)
        case_id, index = positions.pop((name, position))
        leaf = cases[case_id]["requests"][index]
        if (key in seen or leaf["request"]["method"] != method
                or data["collections"][stem] != collections[name]["sha256"]):
            raise ValueError(f"{case_id}: селектор #655 расходится с коллекцией")
        seen.add(key)
        pins[case_id].append(dict(method=method, path_template=path, request_index=index, lane=lane))

    rid = runpy.run_path(str(Path(__file__).with_name("collect-rid-native.py")))
    name = "registry-installation-rid11" + SUFFIX
    proof = rid["rid11_key_list_contract"](read_json(gen._RUN.out_dir / name))
    selector = proof["selector"]
    case_id, index = positions.pop((name, selector["sourceLeafIndex"]))
    if (case_id, index) != (selector["caseID"], selector["caseLeaf"]):
        raise ValueError("свидетель RID-11 расходится с переписью")
    seen.add((proof["method"], proof["pathTemplate"]))
    pins[case_id].append(dict(method=proof["method"], path_template=proof["pathTemplate"],
                              request_index=index, lane="rid11"))
    if len(seen) != 101:
        raise ValueError("неполная перепись постоянных пингов #655")

    # При той же нумерации из каталога сравниваем и три отдельных запроса FULL.
    name = "owned/iam-published-full-positive" + SUFFIX
    if collections[name]["leaf_count"] != len(data["publishedFull"]):
        raise ValueError("состав FULL расходится с коллекцией")
    for pos, (step, template, _) in enumerate(data["publishedFull"]):
        case_id, index = positions.pop((name, pos))
        leaf = cases[case_id]["requests"][index]
        if (leaf["name"] != f"{case_id} :: {step}" or leaf["request"]["method"] != "POST"
                or url_of(leaf) != "{{baseUrl}}" + template.replace("{module}", "erp")):
            raise ValueError(f"селектор FULL расходится с коллекцией: {step}")
        seen.add(("POST", template))
        pins[case_id].append(dict(method="POST", path_template=template, request_index=index, lane="full"))
    if len(seen) != 104:
        raise ValueError("неполная перепись пингов #655")
    return pins, dict(catalog_sha256=digest(catalog.read_bytes()), verified_selectors=len(seen),
                      assigned_cases=len(pins), full_requests=collections[name]["leaf_count"])


def report(cases, collections, evidence, pins, routes):
    reviews = evidence["cases"]
    boundaries = evidence["boundary_collections"]
    if set(reviews) - set(cases) or set(boundaries) - set(collections):
        raise ValueError("ведомость #656 ссылается на отсутствующий кейс или коллекцию")
    for name, detail in boundaries.items():
        if not isinstance(detail.get("note"), str) or not detail["note"].strip():
            raise ValueError(f"{name}: нет обоснования пограничной проверки")
        if collections[name]["sha256"] != detail["sha256"]:
            raise ValueError(f"{name}: коллекция пограничных проверок изменилась")

    go_sources = review_go_sources(evidence["go_tests"])
    counts = Counter()
    comparison_counts = Counter()
    output = []
    for case_id, case in cases.items():
        review = reviews.get(case_id)
        boundary = boundaries.get(case["collection"])
        required = pins.get(case_id, [])
        if case_id in reviews:
            case_review(case_id, case, review, go_sources)
            verdict = review["verdict"]
            for comparison in review["comparisons"]:
                comparison_counts[comparison["result"]] += len(comparison["newman"])
        elif boundary:
            verdict = "public_boundary"
        elif required:
            verdict = "route_witness"
        else:
            verdict = "unreviewed"
        counts[verdict] += 1
        output.append(dict(id=case_id, module=case["module"], collection=case["collection"],
                           folder=case["folder"], folder_sha256=case["fingerprint"],
                           verdict=verdict, review=review, boundary=boundary and boundary["note"],
                           route_assignments=required,
                           requests=[dict(collection_position=case["offset"] + i, folder_position=i,
                                          name=leaf["name"], method=leaf["request"]["method"], url=url_of(leaf))
                                     for i, leaf in enumerate(case["requests"])]))

    # Учитываем кейс один раз, даже если у него несколько шагов или назначений.
    # Пинг доказывает вызов маршрута, но не отсутствие повтора утверждений.
    unknown = counts["unreviewed"] + counts["route_witness"] + counts["needs_port"]
    summary = dict(collections=len(collections), cases=len(cases),
                   declared_requests=sum(c["leaf_count"] for c in collections.values()),
                   verdicts=dict(sorted(counts.items())),
                   assertion_comparisons=dict(sorted(comparison_counts.items())),
                   transfer_candidates=[case_id for case_id, review in reviews.items()
                                        if review["verdict"] in {"duplicate", "needs_port"}],
                   route_assignments=routes, duplicates=counts["duplicate"], unresolved=unknown,
                   duplicate_share=counts["duplicate"] / len(cases) if cases and not unknown else None)
    return dict(summary=summary, collections=collections, go_tests=evidence["go_tests"], cases=output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="вывести также все строки переписи")
    parser.add_argument("--require-clean", action="store_true",
                        help="для приёмки #656 требовать полной сверки и нулевой доли дублей")
    parser.add_argument("--expect-cases", type=int, help="сверить ожидаемое число кейсов")
    args = parser.parse_args()
    try:
        cases, collections = collect()
        if args.expect_cases is not None and len(cases) != args.expect_cases:
            raise ValueError(f"ожидалось {args.expect_cases} кейсов, найдено {len(cases)}")
        pins, routes = route_evidence(cases, collections)
        result = report(cases, collections, read_json(EVIDENCE), pins, routes)
        print(json.dumps(result if args.json else result["summary"], ensure_ascii=False, indent=2))
        if args.require_clean and result["summary"]["duplicate_share"] != 0:
            print("case-logic-census: сверка неполна или остались дубли", file=sys.stderr)
            return 1
    except (OSError, ValueError, KeyError, IndexError, TypeError) as err:
        print(f"case-logic-census: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
