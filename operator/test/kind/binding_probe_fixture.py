# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Prepare and clean up a public CreateAccessBinding load fixture in local Kind."""

from importlib.util import module_from_spec, spec_from_file_location
import math
from pathlib import Path
import re
import secrets
import time
from typing import NamedTuple
from urllib.parse import urlencode, urlsplit

_rights_spec = spec_from_file_location("binding_rights_for_probe", Path(__file__).with_name("binding-rights.py"))
rights = module_from_spec(_rights_spec)
_rights_spec.loader.exec_module(rights)
PublicFront = rights.PublicFront

SETUP_TIMEOUT = 60
LOCAL_AUTHORITY = re.compile(r"(?:localhost|127\.0\.0\.1|\[::1\]):[0-9]{1,5}")
ENTRY_FIELDS = {
    "owner_token", "reader_token", "owner_id", "reader_id",
    "account_id", "role_id", "project_id", "body",
}
RESOURCE_PREFIXES = {
    "owner_id": "usr", "reader_id": "usr", "account_id": "acc",
    "role_id": "rol", "project_id": "prj",
}


class FixtureError(rights.CheckFailed):
    """A diagnostic safe to report without fixture data."""


def _local_origin(origin, scheme="https"):
    if not isinstance(origin, str) or not re.fullmatch(
        rf"{scheme}://{LOCAL_AUTHORITY.pattern}/?", origin,
    ):
        raise FixtureError("Expected an explicit loopback Kind port-forward")
    parsed = urlsplit(origin)
    try:
        if parsed.port == 0:
            raise ValueError
    except ValueError:
        raise FixtureError("Invalid loopback Kind port") from None
    return parsed


class Endpoints(NamedTuple):
    """Override stale service forwards after a replica replacement, entirely in memory."""

    environment: Path
    ports: dict
    pki: Path


def _environment(env_path):
    if isinstance(env_path, Endpoints):
        env = rights.environment(env_path.environment, env_path.ports)
        pki = env_path.pki
    else:
        env_path = Path(env_path)
        env = rights.environment(env_path)
        pki = env_path.parent / env.get("bindingProbePkiDir", "ceremony-pki")
    for field in ("ownRestBaseUrl", "iamRegistryTokenBaseUrl", "loginLaneBaseUrl"):
        _local_origin(env[field])
    _local_origin(env["standMailboxUrl"], "http")
    return env, pki


def _binding_body(account, role, project, reader):
    return {
        "roleId": role, "scopeType": "iam.account", "scopeId": account,
        "subjects": [{"type": "SUBJECT_TYPE_USER", "id": reader}],
        "target": {"resources": {"resources": [{"type": "iam.project", "id": project}]}},
    }


def _permission_denial(status, doc):
    code = doc.get("code")
    return type(code) is int and (status, code) in rights.DENIED and "id" not in doc


def _project_denied(front, entry, timeout, *, wait=False):
    path = f"{rights.PROJECTS}/{entry['project_id']}"
    deadline = time.monotonic() + timeout
    while True:
        status, doc = front.json(
            "GET", path, entry["reader_token"], timeout=rights.remaining(deadline, "project denial"),
        )
        if _permission_denial(status, doc) and "accountId" not in doc:
            return
        if (wait and status == 200 and doc.get("id") == entry["project_id"]
                and doc.get("accountId") == entry["account_id"]):
            time.sleep(min(rights.POLL_SECONDS, rights.remaining(deadline, "project denial")))
            continue
        raise FixtureError("The reader did not receive an explicit Project.Get permission denial")


def _owner_project(front, entry, timeout):
    path = f"{rights.PROJECTS}/{entry['project_id']}"
    status, doc = front.json("GET", path, entry["owner_token"], timeout=timeout)
    if status != 200 or doc.get("id") != entry["project_id"] or doc.get("accountId") != entry["account_id"]:
        raise FixtureError("The owner could not read the exact target project")


def _role(front, account, owner, suffix):
    name = f"probe_{suffix}"
    rules = [{"module": "iam", "resources": ["project"], "verbs": ["get"]}]
    role = rights.create(front, "roles", owner, {
        "name": name, "definitionTier": {"tierType": "iam.account", "tierId": account}, "rules": rules,
    }, {"accountId": account, "filter": f'name="{name}"'}, {
        "name": name, "accountId": account,
    }, SETUP_TIMEOUT)
    authored = role.get("rules")
    if (not isinstance(authored, list) or len(authored) != 1 or not isinstance(authored[0], dict)
            or any(authored[0].get(key) for key in ("matchLabels", "resourceNames", "createdBySubject"))
            or any(authored[0].get(key) != value for key, value in rules[0].items())):
        raise FixtureError("The probe role did not contain the requested project read rule")
    if not rights.resource_id(role.get("id"), "rol"):
        raise FixtureError("The probe role did not return a valid role ID")
    return role["id"]


def _active_membership(front, owner, account, reader, email):
    deadline = time.monotonic() + SETUP_TIMEOUT
    _, result = rights.operation(front, "POST", "/iam/v1/memberships", owner,
                                 {"accountId": account, "email": email}, deadline)
    path = f"/iam/v1/accounts/{account}/memberships?" + urlencode({"filter": f'userId="{reader}"'})
    page = rights.get(front, path, owner, rights.remaining(deadline, "active membership"))
    rows = page.get("memberships")
    if (result.get("userId", reader) != reader or result.get("accountId", account) != account
            or not isinstance(rows, list) or len(rows) != 1 or page.get("nextPageToken")
            or not isinstance(rows[0], dict) or rows[0].get("state") != "ACTIVE"
            or rows[0].get("userId") != reader or rows[0].get("accountId") != account
            or ("id" in result and result["id"] != rows[0].get("id"))):
        raise FixtureError("Expected a single active membership for the exact reader and account")


def prepare(env_path, total, owners=1, *, readers=1):
    """Return a PublicFront and round-robin pairs with verified initial denial.

    The Newman environment supplies the loopback endpoints and ceremony settings.
    The PKI directory defaults to ceremony-pki beside that environment. The
    optional bindingProbePkiDir environment value is resolved relative to it.
    """
    counts = (total, owners, readers)
    if any(type(count) is not int or count < 1 for count in counts) or max(owners, readers) > total:
        raise FixtureError("Expected positive counts with no more owners or readers than entries")

    stage = "local environment setup"
    try:
        env, pki = _environment(env_path)
        front = PublicFront(env["ownRestBaseUrl"], env["iamRegistryTokenBaseUrl"], pki / "ca.crt")
        lane = rights.LaneHttp(env["loginLaneBaseUrl"], pki)
        mailbox = rights.Mailbox(env["standMailboxUrl"])

        suffix = secrets.token_hex(6)
        stage = "synthetic reader registration"
        recipients = [
            rights.token_for(front, lane, mailbox, env, f"probe-reader-{suffix}-{i}@kaname.example.test", "1")[:2]
            for i in range(readers)
        ]
        if any(not rights.resource_id(reader, "usr") for _, reader in recipients):
            raise FixtureError("The reader registration did not return a valid user ID")
        grantors = []
        offset = 0
        for i in range(owners):
            stage = "synthetic owner registration"
            label = f"{suffix}-{i}"
            owner, owner_id, identity = rights.token_for(
                front, lane, mailbox, env, f"probe-owner-{label}@kaname.example.test", "2",
            )
            account = rights.owned_account(identity)
            if not rights.resource_id(owner_id, "usr") or not rights.resource_id(account, "acc"):
                raise FixtureError("The owner registration did not return a valid user and account")
            stage = "role setup"
            role = _role(front, account, owner, f"{suffix}_{i}")
            count = (total - 1 - i) // owners + 1
            for ri, (_, reader_id) in enumerate(recipients):
                email = f"probe-reader-{suffix}-{ri}@kaname.example.test"
                stage = "synthetic account membership"
                _active_membership(front, owner, account, reader_id, email)
            stage = "project setup"
            projects = []
            for project_index in range((count + readers - 1) // readers):
                name = f"probe-{label}-{project_index}"
                project = rights.create(front, "projects", owner, {"accountId": account, "name": name}, {
                    "accountId": account, "filter": f'name="{name}"',
                }, {"name": name, "accountId": account}, SETUP_TIMEOUT)
                if not rights.resource_id(project.get("id"), "prj"):
                    raise FixtureError("Project creation did not return a valid project ID")
                projects.append(project["id"])
            grantors.append((owner, owner_id, account, role, projects, offset))
            offset += count

        stage = "fixture identity validation"
        users = [user for _, user in recipients] + [grantor[1] for grantor in grantors]
        project_ids = [project for grantor in grantors for project in grantor[4]]
        if (len(set(users)) != len(users) or len({grantor[2] for grantor in grantors}) != owners
                or len({grantor[3] for grantor in grantors}) != owners
                or len(set(project_ids)) != len(project_ids)):
            raise FixtureError("The fixture did not receive distinct synthetic resources")

        entries = []
        for index in range(total):
            slot, owner_index = divmod(index, owners)
            owner, owner_id, account, role, projects, offset = grantors[owner_index]
            reader, reader_id = recipients[(offset + slot) % readers]
            project = projects[slot // readers]
            entries.append({
                "owner_token": owner, "reader_token": reader, "owner_id": owner_id, "reader_id": reader_id,
                "account_id": account, "role_id": role, "project_id": project,
                "body": _binding_body(account, role, project, reader_id),
            })

        _group_entries(entries)
        stage = "initial access verification"
        seen_projects = set()
        for entry in entries:
            if entry["project_id"] not in seen_projects:
                _owner_project(front, entry, SETUP_TIMEOUT)
                seen_projects.add(entry["project_id"])
            _project_denied(front, entry, SETUP_TIMEOUT)
        return front, entries
    except FixtureError as error:
        raise FixtureError(f"Binding probe failed during {stage} ({error})") from None
    except Exception:
        # Service responses and transport failures can contain fixture data.
        raise FixtureError(f"Binding probe failed during {stage}") from None


def _group_entries(entries):
    groups = {}
    pairs = set()
    project_owners = {}
    role_owners = {}
    for entry in entries:
        if (not isinstance(entry, dict) or entry.keys() != ENTRY_FIELDS
                or any(not rights.resource_id(entry[field], prefix) for field, prefix in RESOURCE_PREFIXES.items())
                or any(not isinstance(entry[field], str) or not entry[field] or not entry[field].isascii()
                       or any(char.isspace() for char in entry[field])
                       for field in ("owner_token", "reader_token"))):
            raise FixtureError("Invalid binding probe entry")
        account, role, project, reader = (
            entry["account_id"], entry["role_id"], entry["project_id"], entry["reader_id"],
        )
        pair = (project, reader)
        owner = (account, entry["owner_id"], entry["owner_token"])
        if (entry["owner_id"] == reader or entry["owner_token"] == entry["reader_token"] or pair in pairs
                or project_owners.setdefault(project, owner) != owner
                or role_owners.setdefault(role, owner) != owner
                or entry["body"] != _binding_body(account, role, project, reader)):
            raise FixtureError("The binding probe entry does not describe a unique project and reader")
        pairs.add(pair)
        groups.setdefault(role, {})[pair] = entry
    if not groups:
        raise FixtureError("Expected at least one binding probe entry")
    return groups


def _list_bindings(front, group, timeout):
    first = next(iter(group.values()))
    owner = first["owner_token"]
    account = first["account_id"]
    query = {"accountId": account, "filter": f'role="{first["role_id"]}"', "pageSize": 100}
    deadline = time.monotonic() + timeout
    bindings = {}
    page_tokens = set()
    while True:
        document = rights.get(
            front, rights.BINDINGS + "?" + urlencode(query), owner, rights.remaining(deadline, "probe binding list"),
        )
        rows = document.get("accessBindings", [])
        if not isinstance(rows, list):
            raise FixtureError("The probe binding list returned an invalid page")
        for row in rows:
            if not isinstance(row, dict):
                raise FixtureError("The probe binding list returned an invalid binding")
            binding_id = row.get("id")
            subjects = row.get("subjects", [])
            resources = row.get("target", {}).get("resources", {}).get("resources", [])
            entry = group.get((resources[0].get("id"), subjects[0].get("id"))) if (
                isinstance(subjects, list) and isinstance(resources, list) and len(subjects) == len(resources) == 1
                and isinstance(subjects[0], dict) and isinstance(resources[0], dict)
            ) else None
            if (entry is None or not rights.resource_id(binding_id, "acb") or binding_id in bindings
                    or row.get("status") != "ACTIVE" or row.get("grantedByUserId") != entry["owner_id"]
                    or ("deletionProtection" in row and row["deletionProtection"] is not False)
                    or any(row.get(key) != value for key, value in entry["body"].items())):
                raise FixtureError("The dedicated role returned a binding outside the probe entries")
            bindings[binding_id] = owner
        token = document.get("nextPageToken", "")
        if not isinstance(token, str) or token in page_tokens:
            raise FixtureError("The probe binding list returned an invalid page token")
        if not token:
            return bindings
        page_tokens.add(token)
        query["pageToken"] = token


def cleanup(front, entries, *, timeout=60):
    """Revoke the probe bindings and verify the entries are ready to replay.

    Call once all submitted Create operations have settled. A partially
    completed batch or an already clean fixture is valid. The timeout applies
    independently to each list, deletion and access check. Return the deletion count.
    """
    if type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0:
        raise FixtureError("Expected a finite positive binding cleanup timeout")

    stage = "local endpoint validation"
    try:
        _local_origin(front.own)
        stage = "entry validation"
        entries = list(entries)
        groups = _group_entries(entries)
        stage = "binding discovery"
        bindings = {}
        for group in groups.values():
            found = _list_bindings(front, group, timeout)
            if bindings.keys() & found.keys():
                raise FixtureError("A binding appeared under multiple probe roles")
            bindings.update(found)

        stage = "binding deletion"
        for binding_id, owner in bindings.items():
            path = f"{rights.BINDINGS}/{binding_id}"
            deadline = time.monotonic() + timeout
            _, reply = rights.operation(front, "DELETE", path, owner, None, deadline)
            if reply.get("@type") != "type.googleapis.com/google.protobuf.Empty":
                raise FixtureError("Binding deletion did not return a successful receipt")
            status, doc = front.json("GET", path, owner, timeout=rights.remaining(deadline, "binding disappearance"))
            if not _permission_denial(status, doc):
                raise FixtureError("The deleted binding remained visible")

        stage = "cleanup access verification"
        for group in groups.values():
            if _list_bindings(front, group, timeout):
                raise FixtureError("An active binding remained on a probe role after cleanup")
        seen_projects = set()
        for entry in entries:
            if entry["project_id"] not in seen_projects:
                _owner_project(front, entry, timeout)
                seen_projects.add(entry["project_id"])
            _project_denied(front, entry, timeout, wait=True)
        return len(bindings)
    except FixtureError as error:
        raise FixtureError(f"Binding probe failed during {stage} ({error})") from None
    except Exception:
        raise FixtureError(f"Binding probe failed during {stage}") from None
