# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Read-only source checks for the synthetic P12 binding fixture in own Kind."""

from hashlib import sha256
import math
from pathlib import Path
import re
import time


BATCH_SIZE = 512
_ARMS = {"ArmAnchor": "anchor", "ArmNames": "names"}
_ID_FIELDS = (
    ("owner_id", "usr"), ("reader_id", "usr"), ("account_id", "acc"),
    ("project_id", "prj"), ("role_id", "rol"),
)
_CHECKS = ("account", "people", "membership", "project", "role", "projection", "unused")

_QUERY = Path(__file__).with_name("pg-binding-p12-preflight.sql").read_text(encoding="utf-8")
_SQL = "BEGIN READ ONLY;\n" + _QUERY + "COMMIT;\n"


class PreflightError(Exception):
    """A P12 failure that is safe to report without the query or source rows."""


def _rule_fp(arm, project):
    # The exact simple-rule layout from domain.Rule.Fingerprint.
    name = project.encode("ascii") + b"\0" if arm == "names" else b""
    return sha256(b"m\0iam\0\x01r\0project\0\x01v\0get\0\x01n\0" + name + b"\x01l\0\x01").hexdigest()


def _coordinates(entries, arm):
    rows = []
    pairs = set()
    account_owners, projects, roles = {}, {}, {}
    owners, readers = set(), set()
    for entry in entries:
        ids = tuple(entry[field] for field, _ in _ID_FIELDS)
        if any(type(value) is not str or not re.fullmatch(prefix + r"[a-z0-9]{17}", value)
               for value, (_, prefix) in zip(ids, _ID_FIELDS)):
            raise PreflightError("P12 preflight requires valid synthetic resource identities")
        owner, reader, account, project, role = ids
        body = {
            "roleId": role, "scopeType": "iam.account", "scopeId": account,
            "subjects": [{"type": "SUBJECT_TYPE_USER", "id": reader}],
            "target": {"resources": {"resources": [{"type": "iam.project", "id": project}]}},
        }
        role_coordinate = (account, project if arm == "names" else None)
        if ((project, reader) in pairs or entry["body"] != body
                or account_owners.setdefault(account, owner) != owner
                or projects.setdefault(project, account) != account
                or roles.setdefault(role, role_coordinate) != role_coordinate):
            raise PreflightError("P12 preflight received an inconsistent slot or reused project and recipient")
        pairs.add((project, reader))
        owners.add(owner)
        readers.add(reader)
        rows.append((*ids, _rule_fp(arm, project)))
    if not rows or owners & readers or len(account_owners) != len(owners):
        raise PreflightError("P12 preflight requires separate fixture owners and readers")
    return rows, {"owners": len(owners), "readers": len(readers), "accounts": len(account_owners),
                  "projects": len(projects), "roles": len(roles)}


def _statement(rows, arm):
    # The only interpolated data are validated alphanumeric identities, a
    # computed hex fingerprint, and the fixed mapping of the two supported arms.
    values = ",\n           ".join("(" + ", ".join(f"'{value}'" for value in row) + ")" for row in rows)
    return _SQL.replace("/* fixture */", values).replace("/* arm */", arm)


def verify_p12(site, entries, arm, *, deadline):
    """Verify all pre-POST pairs on the selected isolated CNPG primary.

    deadline is a shared monotonic deadline for the batches. The caller owns
    installation identity and authentication checks. Only aggregate counts
    leave this function.
    """
    if type(arm) is not str or arm not in _ARMS:
        raise PreflightError("P12 preflight requires ArmAnchor or ArmNames")
    if (type(deadline) not in (int, float) or (type(deadline) is float and not math.isfinite(deadline))
            or time.monotonic() >= deadline):
        raise PreflightError("P12 preflight observation deadline expired")
    profile = _ARMS[arm]
    try:
        rows, participants = _coordinates(entries, profile)
    except PreflightError:
        raise
    except Exception:
        raise PreflightError("P12 preflight received invalid fixture entries") from None

    batch_count = 0
    expected_keys = {"primary", "catalog", "pairs", *_CHECKS}
    for start in range(0, len(rows), BATCH_SIZE):
        batch = rows[start:start + BATCH_SIZE]
        if time.monotonic() >= deadline:
            raise PreflightError("P12 preflight observation deadline expired")
        try:
            result = site.query(_statement(batch, profile), deadline=deadline)
        except Exception:
            raise PreflightError("P12 preflight database observation failed") from None
        if time.monotonic() >= deadline:
            raise PreflightError("P12 preflight observation deadline expired")
        if (type(result) is not dict or result.keys() != expected_keys
                or type(result.get("pairs")) is not int or result["pairs"] != len(batch)
                or any(type(result[check]) is not int or not 0 <= result[check] <= len(batch) for check in _CHECKS)):
            raise PreflightError("P12 preflight returned an invalid aggregate")
        if result["primary"] is not True or result["catalog"] is not True:
            raise PreflightError("P12 preflight did not confirm the primary and live project catalog")
        missing = [check for check in _CHECKS if result[check] != len(batch)]
        if missing:
            raise PreflightError(
                f"P12 preflight did not confirm all slots for {', '.join(missing)} in batch {batch_count + 1}"
            )
        batch_count += 1
    return {"arm": arm, "pairs": len(rows), "batches": batch_count, **participants}
