#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Проверка запрета предварительных ID в помощнике и собранных сценариях."""

import io
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import gen  # noqa: E402

def _collection(script):
    steps = [{
        "name": "CASE-X :: create",
        "request": {"method": "POST", "url": {"raw": "{{baseUrl}}/iam/v1/things"}},
        "event": [{"listen": "test", "script": {"type": "text/javascript", "exec": script}}],
    }, {
        "name": "CASE-X :: poll-op",
        "request": {"method": "GET", "url": {"raw": "{{baseUrl}}/operations/{{opId}}"}},
        "event": [{"listen": "test", "script": {"type": "text/javascript", "exec": [
            "const op = pm.response.json();",
            "if (!op.done) { pm.execution.setNextRequest(pm.info.requestName); return; }",
            "pm.test('authorized target', () => pm.expect(op.metadata.roleId).to.eql(op.response.id));",
        ]}}],
    }]
    return {"info": {"name": "probe"}, "item": [{"name": "CASE-X — probe", "item": steps}]}


def _run(col):
    with tempfile.TemporaryDirectory() as d:
        Path(d, "probe.postman_collection.json").write_text(json.dumps(col))
        buf = io.StringIO()
        rc = gen.assert_phantom_drop(Path(d), out=buf)
        return rc, buf.getvalue()


FAILURES = []


def check(name, cond, detail=""):
    if cond:
        print(f"  ok   {name}")
    else:
        print(f"  FAIL {name}  {detail}")
        FAILURES.append(name)


def main():
    ok = gen.save_from_response("j.id", "opId")
    rc, out = _run(_collection([*ok, "// j.metadata.roleId", "/* _provisionalIds */",
                                "pm.test('no target', () => pm.expect(!!j.metadata).to.eql(false));"]))
    check("ID операции и последующая сверка на чтении", rc == 0 and "папок 1" in out, out)
    for expr in ("j.metadata.roleId", "j?.metadata?.roleId", "j['metadata']['roleId']",
                 'j["metadata"].roleId', 'j.metadata'):
        try:
            gen.save_from_response(expr, "crudRoleId")
        except ValueError:
            pass
        else:
            check("помощник пропустил " + expr, False)
        rc, out = _run(_collection([*ok, f"pm.environment.set('roleId', {expr});"]))
        check("ручной захват " + expr, rc == 1 and "CASE-X :: create" in out, out)
    for line in ("const id = j.metadata.roleId;", "pm.environment.set('_provisionalIds', ids);"):
        rc, out = _run(_collection([line]))
        check("обход помощника " + line, rc == 1 and "CASE-X :: create" in out, out)
    for removed in (0, 1):
        col = _collection(ok)
        col["item"][0]["item"].pop(removed)
        rc, out = _run(col)
        check("неполное дерево отклонено", rc == 1 and "неполная" in out, out)
    with tempfile.TemporaryDirectory() as d:
        buf = io.StringIO()
        rc = gen.assert_phantom_drop(Path(d), out=buf)
    check("пустое дерево — ноль находок не выдаётся за чистоту", rc == 1, buf.getvalue())

    print()
    if FAILURES:
        print(f"FAILED: {len(FAILURES)} — {', '.join(FAILURES)}")
        return 1
    print("phantom_gate_test: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
