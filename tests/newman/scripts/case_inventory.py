# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Read the case identities selected by the Kaname collection generator."""

import re

CASE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]+")


def case_census(run):
    modules = {}
    seen = set()
    # Нативные коллекции исполняются отдельной фикстурой. Их ID входят
    # в тот же каталог, что и при чтении базы PR из Git.
    owned = sorted(p for p in (run.cases_dir / "owned").glob("*.py") if not p.name.startswith("_"))
    for path in [*run.case_modules(), *owned]:
        module = "cases/" + path.relative_to(run.cases_dir).as_posix()
        ids = []
        for case in run.load(path).CASES:
            if (not isinstance(case, run.case_cls) or not isinstance(case.id, str)
                    or not CASE_ID.fullmatch(case.id)):
                raise ValueError(f"{module}: неверное объявление кейса")
            if case.id in seen:
                raise ValueError(f"{module}: повтор ID {case.id}")
            seen.add(case.id)
            ids.append(case.id)
        if not ids:
            raise ValueError(f"пустой модуль кейсов: {module}")
        modules[module] = ids
    if not seen:
        raise ValueError("пустой обход: каталог кейсов не собран")
    return modules
