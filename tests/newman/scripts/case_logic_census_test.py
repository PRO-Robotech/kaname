# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Контроли расчёта доли дублей по ведомости #656."""

from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from tempfile import TemporaryDirectory


def main():
    spec = spec_from_file_location("census", Path(__file__).with_name("case-logic-census.py"))
    census = module_from_spec(spec)
    spec.loader.exec_module(census)
    leaf = {"name": "one", "request": {"method": "GET", "url": "/one"},
            "event": [{"listen": "test", "script": {"exec": ["assertion"]}}]}
    cases = {k: dict(collection=k, module=k, folder=k, offset=0,
                     requests=[leaf], fingerprint=k) for k in ("a", "b")}
    collections = {k: dict(sha256=k, leaf_count=1) for k in cases}
    boundaries = {"a": dict(sha256="a", note="public HTTP status")}
    evidence = dict(boundary_collections=boundaries, cases={}, go_tests={})

    def summary(pins=None):
        return census.report(cases, collections, evidence, pins or {}, {})["summary"]

    def invalid():
        try:
            summary()
        except ValueError:
            return
        raise AssertionError("an invalid review was accepted")

    # Сам по себе селектор живого маршрута не заменяет сравнение с Go.
    assert summary()["duplicate_share"] is None
    assert summary({"b": [1]})["duplicate_share"] is None
    boundaries["b"] = dict(sha256="b", note="other HTTP status")
    assert summary()["duplicate_share"] == 0
    boundaries["b"]["note"] = " "
    invalid()
    boundaries["b"]["note"] = "other HTTP status"
    with TemporaryDirectory() as directory:
        census.REPO = Path(directory)
        code = b"func TestOne(t *testing.T) {}"
        (census.REPO / "one_test.go").write_bytes(code)
        evidence["go_tests"]["one"] = dict(test="one_test.go::TestOne",
                                            sha256=census.digest(code), declaration_line=1)
        comparison = dict(result="same_service_property", request="one", request_index=0,
                          newman=["assertion"], go={"one": [1]})
        # Адресный вердикт имеет приоритет над вердиктом для всей коллекции.
        review = dict(folder_sha256="b", comparisons=[comparison], verdict="duplicate",
                      remaining_coverage="")
        evidence["cases"]["b"] = review
        assert summary()["duplicate_share"] == 0.5
        assert summary()["transfer_candidates"] == ["b"]
        comparison["result"] = "partial_match"
        invalid()
        review.update(verdict="partial", remaining_coverage="HTTP status")
        assert summary()["duplicate_share"] == 0
        assert not summary()["transfer_candidates"]
        comparison["result"] = "gap"
        invalid()
        review["verdict"] = "needs_port"
        assert summary()["duplicate_share"] is None
        assert summary()["transfer_candidates"] == ["b"]
        review["verdict"] = "typo"
        invalid()
        evidence["cases"]["b"] = {}
        invalid()


if __name__ == "__main__":
    main()
