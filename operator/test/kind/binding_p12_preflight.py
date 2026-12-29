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


def check_rotation(entries, arm):
    """Check the full ordered P12 fixture, including the two cold controls.

    The first round identifies owner and account slots. The first two rounds
    identify the reader ring. These identities stay fixed across every project
    block and every measurement window.
    """
    if type(arm) is not str or arm not in _ARMS:
        raise PreflightError("P12 rotation requires ArmAnchor or ArmNames")
    if not isinstance(entries, (list, tuple)) or not 22 <= len(entries) <= 9602:
        raise PreflightError("P12 rotation requires a valid slot count")

    owner_count, reader_count, width = 8, 16, 6
    owner_slots, reader_slots = [], {}
    owners, accounts, readers = set(), set(), set()
    project_slots, projects = {}, {}
    role_slots, roles = {}, {}
    for index, entry in enumerate(entries):
        if type(entry) is not dict:
            raise PreflightError("P12 rotation requires fixture identities for every slot")
        ids = tuple(entry.get(field) for field, _ in _ID_FIELDS)
        if any(type(value) is not str or not value for value in ids):
            raise PreflightError("P12 rotation requires fixture identities for every slot")
        owner, reader, account, project, role = ids
        owner_round, owner_index = divmod(index, owner_count)
        project_index, reader_offset = divmod(owner_round, width)
        reader_index = (2 * owner_index + (project_index + reader_offset) % width) % reader_count

        if owner_round == 0:
            if owner in owners or owner in readers or account in accounts:
                raise PreflightError("P12 rotation requires distinct owners and accounts")
            owners.add(owner)
            accounts.add(account)
            owner_slots.append((owner, account))
        if owner_slots[owner_index] != (owner, account):
            raise PreflightError("P12 rotation has an inconsistent owner or account slot")

        if owner_round < 2:
            if reader in readers or reader in owners:
                raise PreflightError("P12 rotation requires distinct recipients separate from owners")
            readers.add(reader)
            reader_slots[reader_index] = reader
        if reader_slots[reader_index] != reader:
            raise PreflightError("P12 rotation has an inconsistent recipient slot")

        project_slot = (owner_index, project_index)
        if (project_slots.setdefault(project_slot, project) != project
                or projects.setdefault(project, project_slot) != project_slot):
            raise PreflightError("P12 rotation has an inconsistent project slot")
        role_slot = owner_index if arm == "ArmAnchor" else project_slot
        if (role_slots.setdefault(role_slot, role) != role
                or roles.setdefault(role, role_slot) != role_slot):
            raise PreflightError("P12 rotation has an inconsistent role slot")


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
