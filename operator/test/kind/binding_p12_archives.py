# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Load one offline P12 attempt from artifacts pinned by a trusted manifest."""

import hashlib
import io
import json
import math
from pathlib import Path
import stat
import zipfile
import zlib

from binding_p12_images import HEX40, HEX64, verify_images

REPORT_MEMBER = "kaname-binding-p12.json"
# At most 32 POST/s for 300 seconds, plus two cold requests. Each slot has
# HTTP observations, backend timings and two debt snapshots. Budget 4 KiB per
# slot and 1 MiB for fixed report and topology data.
MAX_REPORT_BYTES = (32 * 300 + 2) * 4096 + (1 << 20)
MAX_REPORT_ZIP_BYTES = MAX_REPORT_BYTES + (1 << 20)
ATTEMPT_ERROR = "invalid P12 attempt"
ARCHIVE_ERROR = "invalid P12 report archive"
JSON_ERROR = "invalid P12 JSON"


def _unique_object(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError(JSON_ERROR)
    return value


def _reject_constant(_):
    raise ValueError(JSON_ERROR)


def _finite_float(text):
    number = float(text)
    if not math.isfinite(number):
        raise ValueError(JSON_ERROR)
    return number


def strict_json(raw: bytes):
    """Decode bounded UTF-8 JSON with unique keys and finite numeric values."""
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_REPORT_BYTES:
        raise ValueError(JSON_ERROR)
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object,
                          parse_constant=_reject_constant, parse_float=_finite_float)
    except (ValueError, RecursionError, OverflowError):
        raise ValueError(JSON_ERROR) from None


def _positive_int(value):
    return type(value) is int and value > 0


def _pin(value):
    return (type(value) is dict and value.keys() == {"sha256", "size"}
            and isinstance(value["sha256"], str) and HEX64.fullmatch(value["sha256"]) is not None
            and _positive_int(value["size"]))


def _load_report(path, *, sha256, size):
    try:
        if size > MAX_REPORT_ZIP_BYTES or not path.is_file():
            raise ValueError(ARCHIVE_ERROR)
        with path.open("rb") as stream:
            raw = stream.read(size + 1)
        if len(raw) != size or hashlib.sha256(raw).hexdigest() != sha256:
            raise ValueError(ARCHIVE_ERROR)
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            member, = archive.infolist()
            unix_type = stat.S_IFMT(member.external_attr >> 16) if member.create_system == 3 else 0
            if (member.orig_filename != REPORT_MEMBER or unix_type not in (0, stat.S_IFREG)
                    or member.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                    or not 0 < member.file_size <= MAX_REPORT_BYTES):
                raise ValueError(ARCHIVE_ERROR)
            payload = archive.read(member)
            if len(payload) != member.file_size:
                raise ValueError(ARCHIVE_ERROR)
    except (OSError, ValueError, EOFError, OverflowError, RuntimeError, zipfile.BadZipFile, zlib.error):
        raise ValueError(ARCHIVE_ERROR) from None
    return strict_json(payload)


def load_attempt(directory, *, sha, run_id, attempt, images, report) -> tuple[dict, object]:
    """Verify both archives and return image identities and decoded report data."""
    if (not isinstance(sha, str) or HEX40.fullmatch(sha) is None
            or not _positive_int(run_id) or not _positive_int(attempt)
            or not _pin(images) or not _pin(report)):
        raise ValueError(ATTEMPT_ERROR)
    try:
        attempt_name = f"{run_id}-{attempt}"
        directory = Path(directory) / attempt_name
    except (TypeError, ValueError):
        raise ValueError(ATTEMPT_ERROR) from None
    report_path = directory / f"kaname-binding-p12-{sha}-{attempt_name}.zip"
    image_path = directory / f"kaname-operator-images-{sha}.zip"
    raw_report = _load_report(report_path, **report)
    verified_images = verify_images(image_path, revision=sha, **images)
    return verified_images, raw_report
