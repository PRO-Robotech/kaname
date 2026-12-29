# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Exercise offline P12 attempt loading with synthetic archives."""

import hashlib
from importlib import import_module
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import zipfile

from binding_probe_images_test import Artifact, REVISION

ROOT = Path(__file__).resolve().parents[3]
with patch.object(sys, "path", [str(ROOT / "operator/test/kind"), *sys.path]):
    archives = import_module("binding_p12_archives")

RUN_ID, ATTEMPT = 1234, 2
REPORT_NAME = "kaname-binding-p12.json"
ATTEMPT_ERROR = "^invalid P12 attempt$"
ARCHIVE_ERROR = "^invalid P12 report archive$"
JSON_ERROR = "^invalid P12 JSON$"
IMAGE_ERROR = "^invalid P12 image artifact$"


def _pin(path):
    raw = path.read_bytes()
    return {"sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw)}


def _zip(path, entries):
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, raw in entries:
            archive.writestr(name, raw)
    return _pin(path)


class StrictJSONTest(unittest.TestCase):
    def test_decodes_utf8_json_with_finite_values(self):
        value = {"plan": [1, 2.5, "П12", None, False]}
        raw = json.dumps(value, ensure_ascii=False).encode("utf-8")
        self.assertEqual(archives.strict_json(raw + b"\n"), value)

    def test_rejects_invalid_or_ambiguous_json(self):
        for raw in (
            b'{"a":1,"a":2}', b'{"nested":{"private":1,"priv\\u0061te":2}}',
            b'[NaN]', b'[Infinity]', b'[-Infinity]', b'{"large":1e999}', b'[-1e999]',
            b'{"private":"\xff"}', '{}'.encode("utf-16"), b'{} private', b'{} []',
            b'{}\x00', b'', '{"a": 1}',
        ):
            with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, JSON_ERROR):
                archives.strict_json(raw)


class LoadAttemptTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.attempt_dir = self.root / f"{RUN_ID}-{ATTEMPT}"
        self.attempt_dir.mkdir()
        artifact = Artifact()
        self.image_path = self.attempt_dir / f"kaname-operator-images-{REVISION}.zip"
        self.image_pin = _zip(self.image_path, artifact.payloads().items())
        self.expected_images = artifact.expected
        self.report_path = self.attempt_dir / f"kaname-binding-p12-{REVISION}-{RUN_ID}-{ATTEMPT}.zip"
        self.report = {"synthetic": ["П12", 0.25], "measurements": []}
        self.report_pin = self._report(json.dumps(self.report, ensure_ascii=False).encode("utf-8"))

    def _report(self, raw):
        return _zip(self.report_path, [(REPORT_NAME, raw)])

    def _load(self, **overrides):
        settings = dict(directory=self.root, sha=REVISION, run_id=RUN_ID, attempt=ATTEMPT,
                        images=self.image_pin, report=self.report_pin)
        return archives.load_attempt(**(settings | overrides))

    def test_returns_verified_image_ids_and_decoded_report(self):
        self.assertEqual(self._load(), (self.expected_images, self.report))

    def test_uses_only_the_named_attempt_and_files(self):
        with self.assertRaisesRegex(ValueError, ARCHIVE_ERROR):
            self._load(attempt=ATTEMPT + 1)
        path = self.root / self.report_path.name
        self.report_path.rename(path)
        with self.assertRaisesRegex(ValueError, ARCHIVE_ERROR):
            self._load()
        path.rename(self.report_path)
        self.image_path.rename(self.attempt_dir / "another-image.zip")
        with self.assertRaisesRegex(ValueError, IMAGE_ERROR):
            self._load()

    def test_rejects_invalid_attempt_inputs_and_unpinned_artifacts(self):
        for overrides in (
            {"sha": REVISION[:7]}, {"sha": REVISION.upper()}, {"run_id": 0}, {"run_id": "1234"},
            {"attempt": True}, {"attempt": -1}, {"directory": None}, {"report": {"size": 2}},
            {"images": self.image_pin | {"size": True}}, {"images": self.image_pin | {"sha256": "a" * 63}},
            {"report": self.report_pin | {"extra": 1}},
        ):
            with self.subTest(overrides=overrides), self.assertRaisesRegex(ValueError, ATTEMPT_ERROR):
                self._load(**overrides)
        for key, pin, error in (("images", self.image_pin, IMAGE_ERROR), ("report", self.report_pin, ARCHIVE_ERROR)):
            for changes in ({"sha256": "0" * 64}, {"size": pin["size"] + 1}):
                with self.subTest(key=key, changes=changes), self.assertRaisesRegex(ValueError, error):
                    self._load(**{key: pin | changes})

    def test_requires_a_single_regular_member_with_the_expected_name(self):
        symlink = zipfile.ZipInfo(REPORT_NAME)
        symlink.create_system = 3
        symlink.external_attr = 0o120777 << 16
        for entries in (
            [], [("other.json", b"{}")], [("nested/" + REPORT_NAME, b"{}")],
            [(REPORT_NAME, b"{}"), ("private-extra", b"{}")], [(symlink, b"{}")],
        ):
            with self.subTest(entries=entries), self.assertRaisesRegex(ValueError, ARCHIVE_ERROR):
                self._load(report=_zip(self.report_path, entries))
        with self.assertWarnsRegex(UserWarning, "Duplicate name"):
            duplicate = _zip(self.report_path, [(REPORT_NAME, b"{}"), (REPORT_NAME, b"{}")])
        with self.assertRaisesRegex(ValueError, ARCHIVE_ERROR):
            self._load(report=duplicate)
        self.report_path.write_bytes(b"arbitrary private content")
        with self.assertRaisesRegex(ValueError, ARCHIVE_ERROR):
            self._load(report=_pin(self.report_path))

    def test_checks_limits_before_decoding_and_uses_strict_json_for_reports(self):
        for limit, size in (("MAX_REPORT_BYTES", 8), ("MAX_REPORT_ZIP_BYTES", self.report_pin["size"] - 1)):
            with self.subTest(limit=limit), patch.object(archives, limit, size):
                with self.assertRaisesRegex(ValueError, ARCHIVE_ERROR):
                    self._load()
        for raw in (b'{"k":{"x":1,"x":2}}', b'{"private":1e999}', b'{"x":"\xff"}', b'{} trailing'):
            with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, JSON_ERROR):
                self._load(report=self._report(raw))


if __name__ == "__main__":
    unittest.main()
