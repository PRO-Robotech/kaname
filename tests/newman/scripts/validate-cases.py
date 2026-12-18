#!/usr/bin/env python3

# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Сводит CASES-INDEX с источниками. Для пересборки передайте --write."""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys

import gen
from case_inventory import case_census

DOCS = Path(__file__).resolve().parents[1] / "docs"
INDEX_FILE = DOCS / "CASES-INDEX.md"
NOTES_FILE = DOCS / "CASES-INDEX-NOTES.md"
MODULE = re.compile(r"^## `(cases/(?:owned/)?[A-Za-z0-9_.-]+\.py)`$", re.MULTILINE)


def case_count(n):
    if n % 10 == 1 and n % 100 != 11:
        return f"{n} кейс"
    if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14:
        return f"{n} кейса"
    return f"{n} кейсов"


def render_index(modules, source):
    intro, *parts = MODULE.split(source)
    if not intro.strip() or len(parts) % 2:
        raise ValueError("неверная форма заметок каталога")
    notes = {}
    for module, text in zip(parts[::2], parts[1::2], strict=True):
        if module not in modules or module in notes:
            raise ValueError(f"заметки для отсутствующего или повторного модуля: {module}")
        notes[module] = text.strip("\n")

    total = sum(map(len, modules.values()))
    lines = [
        "<!-- Сгенерировано scripts/validate-cases.py --write из cases/ и CASES-INDEX-NOTES.md. -->",
        "",
        intro.strip(),
        "",
        f"Всего кейсов: {total}",
        "",
        "## Перепись по модулям",
        "",
        "| модуль | кейсов |",
        "|---|---:|",
        *(f"| `{module}` | {len(ids)} |" for module, ids in modules.items()),
        "",
        "---",
    ]
    # Авторские заметки задают порядок разделов. Новый модуль без заметок
    # попадает в конец в порядке обхода генератора.
    for module in (*notes, *(name for name in modules if name not in notes)):
        ids = modules[module]
        lines.extend(("", f"## `{module}` — {case_count(len(ids))}", ""))
        if notes.get(module):
            lines.extend((notes[module], ""))
        lines.extend(f"- `{case_id}`" for case_id in ids)
    return ("\n".join(lines) + "\n").encode()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="пересобрать CASES-INDEX.md")
    args = parser.parse_args(argv)
    try:
        modules = case_census(gen._RUN)
        print(f"validate-cases: {case_count(sum(map(len, modules.values())))} в {len(modules)} модулях")
        generated = render_index(modules, NOTES_FILE.read_text(encoding="utf-8"))
        if args.write:
            INDEX_FILE.write_bytes(generated)
        elif INDEX_FILE.read_bytes() != generated:
            raise ValueError("CASES-INDEX.md расходится с источниками — запустите validate-cases.py --write")
    except (OSError, ValueError) as err:
        print(f"validate-cases: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
