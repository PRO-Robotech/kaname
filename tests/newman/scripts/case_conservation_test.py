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

    module = Path("example.py")
    catalog.gen._RUN = SimpleNamespace(
        case_cls=SimpleNamespace,
        case_modules=lambda: [module],
        load=lambda _: SimpleNamespace(CASES=[SimpleNamespace(id="IAM-ONE")]),
    )
    with TemporaryDirectory() as directory:
        root = Path(directory)
        catalog.NOTES_FILE = root / "notes.md"
        catalog.NOTES_FILE.write_text("# Notes\n\n## `cases/example.py`\n\n> Kept note.\n")
        catalog.INDEX_FILE = root / "index.md"
        assert catalog.main(["--write"]) == 0
        first = catalog.INDEX_FILE.read_bytes()
        assert b"> Kept note." in first and b"IAM-ONE" in first
        assert catalog.main(["--write"]) == 0
        assert catalog.INDEX_FILE.read_bytes() == first
        catalog.INDEX_FILE.write_bytes(first.replace(b"IAM-ONE", b"IAM-MISSING"))
        assert catalog.main([]) == 1
        catalog.INDEX_FILE.write_bytes(first)
        assert catalog.main([]) == 0


if __name__ == "__main__":
    main()
