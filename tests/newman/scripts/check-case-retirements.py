#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Require an explicit, checkable record for each case removed from a PR.

RETIRED-CASES.json maps a case ID to {"go": "path/to/file_test.go::TestName"}
or {"rpc": "Service.Method"}. Existing records carry forward unchanged.
"""

import argparse
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tempfile

from case_inventory import CASE_ID, case_census

REPO = Path(__file__).resolve().parents[3]
COLLECTIONS = "tests/newman/collections"
CONTRACTS = "proto/kaname/cloud/iam/v1"
LEDGER = "tests/newman/docs/RETIRED-CASES.json"
SHA = re.compile(r"[0-9a-f]{40}")
GO_TEST = re.compile(r"([A-Za-z0-9_./-]+_test\.go)::(Test[A-Z0-9_][A-Za-z0-9_]*)")
RPC = re.compile(r"[A-Za-z][A-Za-z0-9_]*\.[A-Za-z][A-Za-z0-9_]*")

# Parse only declarations. In particular, never execute a test to validate its coordinate.
GO_DECLARATIONS = """
package main
import (
    "fmt"
    "go/ast"
    "go/parser"
    "go/token"
    "os"
    "strconv"
    "strings"
)
func main() {
    failed := false
    for i, arg := range os.Args[1:] {
        path, name, ok := strings.Cut(arg, "::")
        if !ok { os.Exit(2) }
        file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
        if err != nil { fmt.Println(i); failed = true; continue }
        imports := map[string]bool{}
        for _, item := range file.Imports {
            pkg, _ := strconv.Unquote(item.Path.Value)
            if pkg != "testing" { continue }
            alias := "testing"
            if item.Name != nil { alias = item.Name.Name }
            imports[alias] = true
        }
        found := false
        for _, decl := range file.Decls {
            f, ok := decl.(*ast.FuncDecl)
            if !ok || f.Name.Name != name || f.Recv != nil || f.Body == nil ||
                f.Type.TypeParams != nil || f.Type.Params.NumFields() != 1 || f.Type.Results.NumFields() != 0 { continue }
            pointer, ok := f.Type.Params.List[0].Type.(*ast.StarExpr)
            if !ok { continue }
            if selector, ok := pointer.X.(*ast.SelectorExpr); ok && selector.Sel.Name == "T" {
                if alias, ok := selector.X.(*ast.Ident); ok { found = imports[alias.Name] }
            } else if ident, ok := pointer.X.(*ast.Ident); ok && ident.Name == "T" {
                found = imports["."]
            }
        }
        if !found { fmt.Println(i); failed = true }
    }
    if failed { os.Exit(1) }
}
"""


def git(*args):
    return subprocess.check_output(["git", "-C", str(REPO), *args])


def tracked_at(revision, area):
    raw = git("ls-tree", "-r", "--name-only", "-z", revision, "--", area)
    return raw.decode().strip("\0").split("\0") if raw else []


def blob(revision, path):
    return git("show", f"{revision}:{path}")


def exact_base(request_head):
    if not SHA.fullmatch(request_head):
        raise ValueError("голова PR должна быть точным SHA")
    parents = git("rev-list", "--parents", "-n", "1", "HEAD").decode().split()
    if len(parents) != 3 or parents[2] != request_head or not SHA.fullmatch(parents[1]):
        raise ValueError("HEAD не является коммитом слияния указанной головы PR")
    return parents[1]


def add_case(ids, identifier):
    if not isinstance(identifier, str) or not CASE_ID.fullmatch(identifier):
        raise ValueError(f"недопустимый ID кейса: {identifier!r}")
    if identifier in ids:
        raise ValueError(f"повтор ID кейса: {identifier}")
    ids.add(identifier)


def checked_census(ids, name):
    if not ids:
        raise ValueError(f"пустой обход: {name}")
    return ids


def baseline_cases(base):
    ids = set()
    for path in tracked_at(base, COLLECTIONS):
        if not path.endswith(".postman_collection.json"):
            continue
        collection = json.loads(blob(base, path))
        folders = collection["item"]
        if not isinstance(folders, list) or not folders:
            raise ValueError(f"пустая коллекция базы: {path}")
        for folder in folders:
            prefix, sep, title = folder["name"].partition(" — ")
            if not sep or not title or not isinstance(folder["item"], list):
                raise ValueError(f"неожиданная папка коллекции базы: {path}")
            add_case(ids, prefix)
    return checked_census(ids, "коллекции базы")


def current_cases():
    from gen import _RUN
    return {identifier for ids in case_census(_RUN).values() for identifier in ids}


def read_ledger(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"повтор записи снятия: {key}")
            result[key] = value
        return result

    data = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(data, dict):
        raise ValueError("записи снятия должны быть объектом ID → координата")
    for key, value in data.items():
        if not CASE_ID.fullmatch(key) or not isinstance(value, dict) or len(value) != 1:
            raise ValueError(f"неверная форма записи снятия: {key}")
        kind, coordinate = next(iter(value.items()))
        rule = {"go": GO_TEST, "rpc": RPC}.get(kind)
        if rule is None or not isinstance(coordinate, str) or not rule.fullmatch(coordinate):
            raise ValueError(f"неверная координата снятия: {key}")
    return data


def new_records(base_ids, head_ids, base_records, head_records):
    if any(head_records.get(key) != value for key, value in base_records.items()):
        raise ValueError("ранее принятая запись снятия изменена или удалена")
    restored = sorted(head_ids & head_records.keys())
    if restored:
        raise ValueError("снятые ID снова присутствуют: " + ", ".join(restored))
    removed = base_ids - head_ids
    added = head_records.keys() - base_records.keys()
    missing, extra = sorted(removed - added), sorted(added - removed)
    if missing:
        raise ValueError("кейсы исчезли без записи снятия: " + ", ".join(missing))
    if extra:
        raise ValueError("новые записи без исчезнувшего кейса: " + ", ".join(extra))
    return {key: head_records[key] for key in sorted(added)}


def rpc_names(paths):
    from coverage import parse_proto_file
    return checked_census({rpc.fqn() for path in paths for rpc in parse_proto_file(path)}, "RPC")


def validate_coordinates(base, records):
    go_coordinates = []
    removed_rpcs = {}
    for case, entry in records.items():
        if "go" in entry:
            coordinate = entry["go"]
            path, name = coordinate.split("::")
            pure = PurePosixPath(path)
            resolved = (REPO / path).resolve()
            if (pure.is_absolute() or pure.as_posix() != path or ".." in pure.parts
                    or not resolved.is_relative_to(REPO) or not resolved.is_file()):
                raise ValueError(f"файл Go-проверки недоступен: {case} → {path}")
            go_coordinates.append((case, f"{resolved}::{name}"))
        else:
            removed_rpcs[case] = entry["rpc"]

    if go_coordinates or removed_rpcs:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            if go_coordinates:
                helper = directory / "check.go"
                helper.write_text(GO_DECLARATIONS, encoding="utf-8")
                result = subprocess.run(["go", "run", str(helper), *(value for _, value in go_coordinates)],
                                        cwd=directory, text=True, stdout=subprocess.PIPE)
                if result.returncode:
                    missing = [go_coordinates[int(i)][0] for i in result.stdout.splitlines()
                               if i.isascii() and i.isdecimal() and len(i) < 6 and int(i) < len(go_coordinates)]
                    raise ValueError("Go-проверка не установлена: " +
                                     (", ".join(missing) or "сверщик объявлений завершился ошибкой"))
            if removed_rpcs:
                baseline = []
                for i, path in enumerate(tracked_at(base, CONTRACTS)):
                    if path.endswith(".proto"):
                        target = directory / f"{i}.proto"
                        target.write_bytes(blob(base, path))
                        baseline.append(target)
                removed = rpc_names(baseline) - rpc_names((REPO / CONTRACTS).glob("*.proto"))
                for case, rpc in removed_rpcs.items():
                    if rpc not in removed:
                        raise ValueError(f"RPC не подтверждён как снятый: {case} → {rpc}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--request-head", help="голова PR, второй родитель HEAD")
    source.add_argument("--base", help="точный SHA базы для местной сверки")
    args = parser.parse_args()
    try:
        base = exact_base(args.request_head) if args.request_head is not None else args.base
        if not SHA.fullmatch(base):
            raise ValueError("база должна быть точным SHA")
        head = git("rev-parse", "HEAD").decode().strip()
        base_ids, head_ids = baseline_cases(base), current_cases()
        ledger = REPO / LEDGER
        base_raw = blob(base, LEDGER) if tracked_at(base, LEDGER) else b"{}"
        head_raw = ledger.read_bytes() if ledger.exists() else b"{}"
        print(f"кейсы: база {base} ({len(base_ids)}), голова {head} ({len(head_ids)})")
        records = new_records(base_ids, head_ids, read_ledger(base_raw), read_ledger(head_raw))
        validate_coordinates(base, records)
        print(f"кейсы: добавлено {len(head_ids - base_ids)}, снято с записью {len(records)}")
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        print(f"сверка снятия кейсов: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
