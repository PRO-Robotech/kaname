# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace


def load_script(name):
    spec = spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    catalog = load_script("validate-cases")
    retirement = load_script("check-case-retirements")
    for n, word in ((1, "кейс"), (2, "кейса"), (11, "кейсов"), (14, "кейсов"), (21, "кейс"), (24, "кейса")):
        assert catalog.case_count(n) == f"{n} {word}"
    before = {"IAM-ONE", "IAM-TWO"}
    after = {"IAM-ONE"}
    try:
        retirement.new_records(before, after, {}, {})
    except ValueError as error:
        assert "IAM-TWO" in str(error)
    else:
        raise AssertionError("case disappearance passed without a record")

    record = {"IAM-TWO": {"go": "permission_test.go::TestPermission"}}
    assert retirement.new_records(before, after, {}, record) == record

    with TemporaryDirectory() as directory:
        root = Path(directory)
        cases_dir = root / "cases"
        owned_dir = cases_dir / "owned"
        owned_dir.mkdir(parents=True)
        owned = owned_dir / "full.py"
        owned.touch()
        run = SimpleNamespace(
            case_cls=SimpleNamespace,
            cases_dir=cases_dir,
            case_modules=lambda: [cases_dir / "example.py"],
            load=lambda p: SimpleNamespace(CASES=[SimpleNamespace(id="IAM-FULL" if p == owned else "IAM-ONE")]),
        )
        catalog.gen._RUN = run
        complete = catalog.case_census(run)
        assert complete == {"cases/example.py": ["IAM-ONE"], "cases/owned/full.py": ["IAM-FULL"]}
        assert retirement.current_cases() == {"IAM-ONE", "IAM-FULL"}
        assert retirement.new_records({"IAM-ONE", "IAM-FULL"}, retirement.current_cases(), {}, {}) == {}
        owned.unlink()
        try:
            retirement.new_records({"IAM-ONE", "IAM-FULL"}, retirement.current_cases(), {}, {})
        except ValueError as error:
            assert "IAM-FULL" in str(error)
        else:
            raise AssertionError("an owned case disappeared without a record")
        owned.touch()
        (owned_dir / "duplicate.py").touch()
        try:
            catalog.case_census(run)
        except ValueError as error:
            assert "IAM-ONE" in str(error)
        else:
            raise AssertionError("an owned case repeated a regular ID")
        (owned_dir / "duplicate.py").unlink()
        catalog.NOTES_FILE = root / "notes.md"
        catalog.NOTES_FILE.write_text("# Notes\n\n## `cases/example.py`\n\n> Kept note.\n")
        catalog.INDEX_FILE = root / "index.md"
        assert catalog.main(["--write"]) == 0
        first = catalog.INDEX_FILE.read_bytes()
        assert b"> Kept note." in first and b"IAM-ONE" in first
        assert b"cases/owned/full.py" in first and b"IAM-FULL" in first
        assert catalog.main(["--write"]) == 0
        assert catalog.INDEX_FILE.read_bytes() == first
        catalog.INDEX_FILE.write_bytes(first.replace(b"IAM-ONE", b"IAM-MISSING"))
        assert catalog.main([]) == 1
        catalog.INDEX_FILE.write_bytes(first)
        assert catalog.main([]) == 0


if __name__ == "__main__":
    main()
