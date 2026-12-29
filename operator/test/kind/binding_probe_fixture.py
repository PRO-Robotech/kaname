# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Prepare and clean up a public CreateAccessBinding load fixture in local Kind."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from http.client import HTTPException
from importlib.util import module_from_spec, spec_from_file_location
from itertools import islice
import math
from pathlib import Path
import re
import secrets
from threading import Lock
import time
from typing import NamedTuple
from urllib.parse import urlencode, urlsplit

_rights_spec = spec_from_file_location("binding_rights_for_probe", Path(__file__).with_name("binding-rights.py"))
rights = module_from_spec(_rights_spec)
_rights_spec.loader.exec_module(rights)
PublicFront = rights.PublicFront

SETUP_TIMEOUT = 60
P12_SEED_SECONDS = 90 * 60
P12_CLEANUP_SECONDS = 25 * 60
P12_ARMS = {"ArmAnchor": "anchor", "ArmNames": "names"}
P12_WORKERS = 8
# hierarchy.MaxImmediateParents counts the personal account as well.
P12_EXTRA_ACCOUNTS = 3
# Leave room below the product's public admission and OAuth exchange limits.
P12_READ_INTERVAL = 1 / 80
P12_MUTATION_INTERVAL = 1 / 16
P12_EXCHANGE_INTERVAL = 1 / 4
LOCAL_AUTHORITY = re.compile(r"(?:localhost|127\.0\.0\.1|\[::1\]):[0-9]{1,5}")
EMPTY_TYPE = "type.googleapis.com/google.protobuf.Empty"
BINDING_TYPE = "type.googleapis.com/kaname.cloud.iam.v1.AccessBinding"
PROTO_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.(?:[0-9]{3}){1,3})?Z"
)
P12_REVOKE_RPC_FAILURES = {
    8: "revoke_resource_exhausted",
    10: "revoke_aborted",
    14: "revoke_unavailable",
}
P12_CLEANUP_FAILURES = frozenset({
    *P12_REVOKE_RPC_FAILURES.values(),
    "revoke_accept_http", "revoke_poll_http", "revoke_serialization_conflict", "revoke_transport",
    "revoke_lock_timeout",
    "invalid_input", "active_binding_read", "active_binding_mismatch", "revoke_operation", "revoke_receipt",
    "revoked_binding_read", "revoked_binding_mismatch", "role_not_empty", "role_list", "owner_project",
    "recipient_project", "authorization", "deadline",
})
BINDING_FIELDS = frozenset({
    "id", "subjectType", "subjectId", "roleId", "scopeType", "scopeId", "createdAt", "status", "expiresAt",
    "grantedByUserId", "revokedAt", "revokedByUserId", "subjects", "deletionProtection", "labels", "target",
    "materializedAt", "grantedRelation", "system", "revocationReason", "delegationId", "accessLabels",
})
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


class P12CleanupError(FixtureError):
    """Aggregate proof failures without service responses or fixture identities."""

    def __init__(self, confirmed, expected, unresolved, roles, pairs, failures, *, authorized=False):
        self.cleanup = {
            "confirmed_revocations": confirmed,
            "expected_revocations": expected,
            "unresolved_slots": unresolved,
            "unverified_roles": roles,
            "unverified_pairs": pairs,
            "failures": {
                key: failures[key] for key in sorted(P12_CLEANUP_FAILURES)
                if type(failures.get(key)) is int and failures[key] >= 0
            },
        }
        authorization = "checked" if authorized else "unverified"
        super().__init__(
            f"P12 cleanup incomplete (confirmed revocations {confirmed}/{expected}, unresolved slots {unresolved}, "
            f"unverified roles {roles}, unverified pairs {pairs}, authorization {authorization}, "
            f"failures {self.cleanup['failures']})"
        )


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

    environment: Path | dict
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


def _front(env, pki):
    return PublicFront(env["ownRestBaseUrl"], env["iamRegistryTokenBaseUrl"], pki / "ca.crt")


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


def _active_membership(front, owner, account, reader, email, timeout=SETUP_TIMEOUT):
    deadline = time.monotonic() + timeout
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


def _create_project(front, owner, account, name, timeout):
    project = rights.create(front, "projects", owner, {"accountId": account, "name": name}, {
        "accountId": account, "filter": f'name="{name}"',
    }, {"name": name, "accountId": account}, timeout)
    if not rights.resource_id(project.get("id"), "prj"):
        raise FixtureError("Project creation did not return a valid project ID")
    return project["id"]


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
        front = _front(env, pki)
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
                projects.append(_create_project(front, owner, account, name, SETUP_TIMEOUT))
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


def _p12_budget(timeout, limit, workers):
    if (type(timeout) not in (int, float) or not 0 < timeout <= limit
            or type(workers) is not int or not 1 <= workers <= P12_WORKERS):
        raise FixtureError("Expected a bounded P12 fixture time and worker count")
    return time.monotonic() + timeout


def _remaining_setup(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise FixtureError("The P12 fixture budget expired")
    return min(remaining, SETUP_TIMEOUT)


class _PacedFront:
    """Bound setup and cleanup traffic without pacing the measured front."""

    def __init__(self, front, deadline, *, cleanup_accounts=()):
        self.front = front
        self.deadline = deadline
        self.cleanup_locks = {account: Lock() for account in set(cleanup_accounts)}
        self.next_request = {}
        self.lock = Lock()

    def json(self, method, path, bearer, *, body=None, timeout=10):
        read = method == "GET"
        key = (bearer, read)
        interval = P12_READ_INTERVAL if read else P12_MUTATION_INTERVAL
        with self.lock:
            now = time.monotonic()
            cutoff = min(self.deadline, now + timeout)
            due = max(now, self.next_request.get(key, now))
            if due >= cutoff:
                raise FixtureError("The P12 fixture request budget expired")
            self.next_request[key] = due + interval
        if due > now:
            time.sleep(due - now)
        return self.front.json(method, path, bearer, body=body, timeout=rights.remaining(cutoff, "P12 fixture"))


class _P12Actor:
    def __init__(self, user, email, level, session):
        self.user, self.email, self.level, self.session = user, email, level, session
        self.token = None
        self.expires_at = 0
        self.account = None


class _P12Front:
    """Keep the synthetic sessions and current bearer state in process memory."""

    def __init__(self, front, env):
        self._front = front
        self._env = {key: env[key] for key in ("oauthClientId", "oauthClientSecret", "oauthRedirectUri")}
        self.own, self.issuance = front.own, front.issuance
        self._actors = {}
        self._entries = ()
        self.cohort = None
        self._authorization = Lock()

    def json(self, *args, **kwargs):
        return self._front.json(*args, **kwargs)

    def http(self, *args, **kwargs):
        return self._front.http(*args, **kwargs)

    def reconnect(self, front):
        """Keep the original actors after their local port-forward ends."""
        _local_origin(front.own)
        _local_origin(front.issuance)
        self._front = front
        self.own, self.issuance = front.own, front.issuance

    def register(self, lane, mailbox, email, level, deadline):
        _remaining_setup(deadline)
        session, user = rights.ceremony.new_human(lane, mailbox, email, secrets.token_urlsafe(24))
        if level == "2":
            session = rights.ceremony.level2_session(lane, session)
        if not session or not rights.resource_id(user, "usr") or user in self._actors:
            raise FixtureError("The P12 fixture did not receive distinct human sessions")
        actor = _P12Actor(user, email, level, session)
        self._actors[user] = actor
        return actor

    def token(self, actor, deadline, minimum=SETUP_TIMEOUT):
        if actor.expires_at > time.time() + minimum:
            return actor.token
        with self._authorization:
            _remaining_setup(deadline)
            if actor.expires_at > time.time() + minimum:
                return actor.token
            # An interactive client has its own exchange quota. Space renewals
            # for the common client without changing the installation's quota.
            time.sleep(P12_EXCHANGE_INTERVAL)
            _remaining_setup(deadline)
            token = rights.session_bearer(self._front, self._env, actor.session, actor.user, actor.level)
            expiry = rights.ceremony.token_claims(token).get("exp")
            if type(expiry) is not int or expiry <= time.time() + minimum:
                raise FixtureError("The synthetic bearer lacks the required P12 lifetime")
            identity = rights.who_am_i(self._front, token, actor.user, actor.email)
            if actor.level == "2":
                account = rights.owned_account(identity)
                if not rights.resource_id(account, "acc") or actor.account not in (None, account):
                    raise FixtureError("The P12 owner did not have the same personal account")
                actor.account = account
            _remaining_setup(deadline)
            actor.token, actor.expires_at = token, expiry
        return actor.token


def _p12_catalog(front, owner, timeout):
    catalog = rights.get(front, "/iam/v1/permissionCatalog", owner, timeout)
    iam = [row for row in catalog.get("modules", []) if row.get("module") == "iam"]
    if len(iam) != 1:
        raise FixtureError("The live permission catalog did not confirm a single iam module")
    projects = [row for row in iam[0].get("resources", []) if row.get("resource") == "project"]
    if (len(projects) != 1 or projects[0].get("hasVerbRelations") is not True
            or not isinstance(projects[0].get("verbs"), list) or projects[0]["verbs"].count("get") != 1
            or any(row.get("resource") == "iam.project" for row in catalog.get("retiredResources", []))):
        raise FixtureError("The live permission catalog did not confirm iam.project get")


def _p12_role(front, account, owner, name, deadline, project=None):
    if not re.fullmatch(r"[a-z][a-z0-9_]{0,40}", name):
        raise FixtureError("Invalid P12 custom role name")
    tier = {"tierType": "iam.account", "tierId": account}
    rule = {"module": "iam", "resources": ["project"], "verbs": ["get"]}
    if project is not None:
        rule["resourceNames"] = [project]
    row = rights.create(front, "roles", owner, {
        "name": name, "definitionTier": tier, "rules": [rule],
    }, {"accountId": account, "filter": f'name="{name}"'}, {
        "name": name, "accountId": account,
    }, _remaining_setup(deadline))
    binding_role = row.get("id")
    if not rights.resource_id(binding_role, "rol"):
        raise FixtureError("The P12 role did not return a valid role ID")

    role = rights.get(front, f"{rights.ROLES}/{binding_role}", owner, _remaining_setup(deadline))
    expected = {
        "id": binding_role, "name": name, "definitionTier": tier, "accountId": account,
        "health": "ROLE_HEALTH_HEALTHY", "declaredSegments": 1,
        "authoredVerbs": ["get"], "effectiveVerbs": ["get"],
    }
    authored = role.get("rules")
    states = role.get("ruleStates")
    empty = {"matchLabels": {}, "matchAccessLabels": {}, "createdBySubject": False, "children": []}
    if project is None:
        empty["resourceNames"] = []
    if (any(role.get(key) != value for key, value in expected.items())
            or any(role.get(key) for key in ("permissions", "projectId", "clusterId", "labels", "accessLabels",
                                            "withdrawnGrants", "prunedSelectorTypes", "unresolvedSegments"))
            or role.get("isSystem", False) is not False
            or not isinstance(authored, list) or len(authored) != 1 or not isinstance(authored[0], dict)
            or {key: value for key, value in authored[0].items() if key not in empty or value != empty[key]} != rule
            or not isinstance(states, list) or len(states) != 1 or not isinstance(states[0], dict)
            or states[0].get("state") != "RULE_LIFECYCLE_ACTIVE" or states[0].get("segments") != 1
            or any(states[0].get(key) for key in ("ruleIndex", "lostSegments", "explainedSegments", "children"))):
        raise FixtureError("The P12 role did not read back with the exact authored rule and live preview")
    return binding_role


def _bounded_map(pool, function, items, workers):
    items = iter(items)
    while batch := list(islice(items, workers * 4)):
        yield from pool.map(function, batch)


def _refresh_p12(front, entries, minimum, deadline, *, related=()):
    if type(minimum) not in (int, float) or not math.isfinite(minimum) or minimum < 0:
        raise FixtureError("Expected a finite nonnegative P12 bearer lifetime")
    _group_entries(entries)
    users = set()
    for entry in entries:
        owner, reader = (front._actors.get(entry[field]) for field in ("owner_id", "reader_id"))
        if (owner is None or owner.level != "2" or owner.account != entry["account_id"]
                or reader is None or reader.level != "1"):
            raise FixtureError("P12 bearer renewal requires the exact synthetic fixture participants")
        users.update((owner.user, reader.user))
    # Hold the mapping locally until every participant has enough life left.
    for user in sorted(users):
        front.token(front._actors[user], deadline, minimum)
    cut = time.time() + minimum
    if any(front._actors[user].expires_at <= cut for user in users):
        raise FixtureError("The synthetic bearers lack a common P12 lifetime")
    # A cold control or one window can renew only a subset of actors.
    # Keep every occurrence of each renewed actor coherent for the next
    # window and for full cleanup, including shared projects and roles.
    # Cleanup renews private copies only, preserving the measured entries.
    for batch in (related, entries):
        for entry in batch:
            for role in ("owner", "reader"):
                user = entry[f"{role}_id"]
                if user in users:
                    entry[f"{role}_token"] = front._actors[user].token


def refresh_p12(front, entries, *, min_token_seconds=60, timeout=SETUP_TIMEOUT):
    """Renew the original fixture's bearers in memory between measurement windows."""
    deadline = _p12_budget(timeout, P12_SEED_SECONDS, 1)
    try:
        _local_origin(front.own)
        _local_origin(front.issuance)
        _refresh_p12(front, list(entries), min_token_seconds, deadline, related=front._entries)
    except FixtureError:
        raise
    except Exception:
        raise FixtureError("P12 bearer renewal did not complete") from None


def _p12_groups(owners, readers):
    """Distribute readers evenly without exceeding the user's parent budget."""
    width = min(readers, P12_EXTRA_ACCOUNTS * readers // owners)
    if not width:
        raise FixtureError("The P12 owner count exceeds the available memberships")
    return [tuple((owner * readers // owners + offset) % readers for offset in range(width))
            for owner in range(owners)]


def prepare_p12(env_path, total, arm, *, owners=1, readers=None, workers=P12_WORKERS,
                timeout=P12_SEED_SECONDS, min_token_seconds=60, timings=None, membership_counts=None):
    """Return a local front and ordered, unused P12 pairs for all planned slots.

    Slots are spread round-robin across a fixed owner and reader cohort. A
    project can be used once per reader, and ArmNames has one role per project.
    Include any cold or control slots in total and use disjoint slices at send
    time. Use the same explicit owner and reader counts in comparable runs.
    min_token_seconds is the required shared lifetime when returning.
    """
    readers = 1 if readers is None else readers
    counts = (total, owners, readers)
    if (not isinstance(arm, str) or arm not in P12_ARMS
            or any(type(count) is not int or count < 1 for count in counts) or max(owners, readers) > total
            or type(min_token_seconds) not in (int, float) or not math.isfinite(min_token_seconds)
            or min_token_seconds < 0):
        raise FixtureError("Expected a P12 arm, positive pair and participant counts, and a valid bearer lifetime")
    groups = _p12_groups(owners, readers)
    deadline = _p12_budget(timeout, P12_SEED_SECONDS, workers)
    previous = time.monotonic_ns()

    def elapsed(key):
        nonlocal previous
        now = time.monotonic_ns()
        if timings is not None:
            timings[key] = now - previous
        previous = now

    stage = "local environment setup"
    try:
        env, pki = _environment(env_path)
        front = _P12Front(_front(env, pki), env)
        paced = _PacedFront(front, deadline)
        lane = rights.LaneHttp(env["loginLaneBaseUrl"], pki)
        mailbox = rights.Mailbox(env["standMailboxUrl"])
        suffix = secrets.token_hex(6)

        stage = "synthetic participants"
        recipients = [front.register(lane, mailbox, f"probe-reader-{suffix}-{i}@kaname.example.test", "1", deadline)
                      for i in range(readers)]
        grantors = [front.register(lane, mailbox, f"probe-owner-{suffix}-{i}@kaname.example.test", "2", deadline)
                    for i in range(owners)]
        for actor in (*recipients, *grantors):
            front.token(actor, deadline, max(SETUP_TIMEOUT, min_token_seconds))
        if len({actor.account for actor in grantors}) != owners:
            raise FixtureError("The P12 fixture did not receive distinct personal account identities")

        stage = "permission catalog"
        _p12_catalog(paced, grantors[0].token, _remaining_setup(deadline))

        # Complete each owner's verified membership list before project
        # creation. No two setup mutations compete for the same recipient.
        # The measured POST schedule is independent of setup.
        elapsed("people_and_catalog_ns")
        stage = "synthetic P12 memberships"
        if membership_counts is not None:
            membership_counts.update(planned=sum(map(len, groups)), started=0, verified=0)
        for owner, group in zip(grantors, groups, strict=True):
            token = front.token(owner, deadline)
            account = owner.account
            row = rights.get(paced, f"/iam/v1/accounts/{account}", token, _remaining_setup(deadline))
            if (row.get("id") != account or row.get("ownerUserId") != owner.user
                    or not isinstance(row.get("name"), str) or not row["name"].startswith("personal-cloud-")):
                raise FixtureError("Account.Get did not confirm the exact personal account and owner")
            for index in group:
                reader = recipients[index]
                token = front.token(owner, deadline)
                remaining = _remaining_setup(deadline)
                if membership_counts is not None:
                    membership_counts["started"] += 1
                _active_membership(paced, token, account, reader.user, reader.email, remaining)
                if membership_counts is not None:
                    membership_counts["verified"] += 1
        elapsed("memberships_ns")
        front.cohort = {"owners": len(grantors), "readers": len(recipients),
                        "readers_per_owner": len(groups[0]), "memberships": sum(map(len, groups))}

        def seed(owner_index):
            owner = grantors[owner_index]
            account = owner.account
            group = groups[owner_index]
            width = len(group)
            slots = range(owner_index, total, owners)
            label = f"{suffix}_{owner_index}"
            role_name = f"probe_{P12_ARMS[arm]}_{label}"
            token = front.token(owner, deadline)
            anchor_role = _p12_role(paced, account, token, role_name, deadline) if arm == "ArmAnchor" else None
            projects, roles, pairs = [], [], []
            for project_index, first in enumerate(range(0, len(slots), width)):
                token = front.token(owner, deadline)
                project = _create_project(paced, token, account, f"probe-{suffix}-{owner_index}-{project_index}",
                                          _remaining_setup(deadline))
                if anchor_role is None:
                    token = front.token(owner, deadline)
                    role = _p12_role(paced, account, token, f"{role_name}_{project_index}", deadline, project)
                    roles.append(role)
                else:
                    role = anchor_role
                projects.append(project)
                for slot in range(first, min(len(slots), first + width)):
                    # Spread the first rotation across the full cohort. For 8
                    # owners and 16 readers the first two rounds use all
                    # readers once, while every project retains unique pairs.
                    # Shift the order on the next project. Repeating the same
                    # 48-pair block pins most readers to one of three writers.
                    reader = recipients[group[(project_index + slot - first) % width]]
                    entry = {
                        "owner_token": token, "reader_token": reader.token,
                        "owner_id": owner.user, "reader_id": reader.user,
                        "account_id": account, "role_id": role, "project_id": project,
                        "body": _binding_body(account, role, project, reader.user),
                    }
                    pairs.append((slots[slot], entry))
            return account, projects, roles if anchor_role is None else [anchor_role], pairs

        stage = "synthetic P12 project and role setup"
        # Each project or role mutation changes the global policy census.
        # Finish the setup writers before concurrent negative reads and load.
        seeded = [seed(i) for i in range(owners)]
        accounts = {row[0] for row in seeded}
        projects = [project for row in seeded for project in row[1]]
        roles = [role for row in seeded for role in row[2]]
        if len(accounts) != owners or len(set(projects)) != len(projects) or len(set(roles)) != len(roles):
            raise FixtureError("The P12 fixture did not receive distinct account, project and role identities")
        elapsed("projects_and_roles_ns")
        entries = [entry for _, entry in sorted(pair for row in seeded for pair in row[3])]
        stage = "initial P12 access verification"
        # Replace temporary bearers retained in earlier entries before grouping
        # or reading them. One token per actor is used by the measured batch.
        for entry in entries:
            for position in ("owner", "reader"):
                actor = front._actors[entry[f"{position}_id"]]
                entry[f"{position}_token"] = actor.token
        _refresh_p12(front, entries, max(SETUP_TIMEOUT, min_token_seconds), deadline)

        def verify(entry):
            owner, reader = (front._actors[entry[field]] for field in ("owner_id", "reader_id"))
            authorized = {**entry, "owner_token": front.token(owner, deadline),
                          "reader_token": front.token(reader, deadline)}
            _owner_project(paced, authorized, _remaining_setup(deadline))
            _project_denied(paced, authorized, _remaining_setup(deadline))

        with ThreadPoolExecutor(max_workers=workers) as pool:
            for _ in _bounded_map(pool, verify, entries, workers):
                pass
        _refresh_p12(front, entries, min_token_seconds, deadline)
        elapsed("initial_access_ns")
        front._entries = tuple(entries)
        return front, entries
    except FixtureError as error:
        raise FixtureError(f"P12 fixture failed during {stage} ({error})") from None
    except Exception:
        raise FixtureError(f"P12 fixture failed during {stage}") from None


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


def _delete_binding(front, binding, owner, timeout):
    path = f"{rights.BINDINGS}/{binding}"
    deadline = time.monotonic() + timeout
    _, reply = rights.operation(front, "DELETE", path, owner, None, deadline)
    if reply.get("@type") != "type.googleapis.com/google.protobuf.Empty":
        raise FixtureError("Binding deletion did not return a successful receipt")
    status, doc = front.json("GET", path, owner, timeout=rights.remaining(deadline, "binding disappearance"))
    if not _permission_denial(status, doc):
        raise FixtureError("The deleted binding remained visible")


def _p12_binding_matches(row, entry, binding, *, status="ACTIVE"):
    if not (
        isinstance(row, dict) and row.get("id") == binding and row.get("status") == status
        and row.get("grantedByUserId") == entry["owner_id"]
        and row.get("subjectType") == "user" and row.get("subjectId") == entry["reader_id"]
        and all(row.get(key) == value for key, value in entry["body"].items())
        and row.get("deletionProtection", False) is False and row.get("system", False) is False
        and all(row.get(key, "") == "" for key in ("delegationId", "grantedRelation"))
        and all(row.get(key, {}) == {} for key in ("labels", "accessLabels"))
        and row.get("expiresAt") is None
    ):
        return False
    if status == "ACTIVE":
        return (row.get("revokedByUserId", "") == "" and row.get("revokedAt") is None
                and row.get("revocationReason") is None)
    revoked_at = row.get("revokedAt")
    if (status != "REVOKED" or row.get("revokedByUserId") != entry["owner_id"]
            or row.get("revocationReason") != "REVOCATION_REASON_REVOKE"
            or not isinstance(revoked_at, str) or not PROTO_TIMESTAMP.fullmatch(revoked_at)):
        return False
    try:
        datetime.fromisoformat(revoked_at[:19])
    except ValueError:
        return False
    return True


def _p12_revoke_failure(error):
    # An HTTP rejection belongs to its request stage. Only a valid HTTP
    # exchange can expose a terminal RPC status from the operation receipt.
    if error.accept_http is not None and error.accept_http != 200:
        return "revoke_accept_http"
    if error.accept_http == 200 and error.poll_http is not None and error.poll_http != 200:
        return "revoke_poll_http"
    if error.accept_http == error.poll_http == 200:
        if error.rpc_status == 10 and error.serialization_conflict is True:
            return "revoke_serialization_conflict"
        return P12_REVOKE_RPC_FAILURES.get(error.rpc_status, "revoke_operation")
    return "revoke_operation"


def _p12_revoke(front, entry, binding, deadline):
    # A stalled operation must not consume the time reserved for later IDs.
    deadline = min(deadline, time.monotonic() + SETUP_TIMEOUT)
    owner = entry["owner_token"]
    path = f"{rights.BINDINGS}/{binding}"
    stage = "active_binding_read"
    try:
        active = rights.get(front, path, owner, _remaining_setup(deadline))
        if not _p12_binding_matches(active, entry, binding):
            return "active_binding_mismatch"

        stage = "revoke_operation"
        # Keep the POST and its receipt polls exclusive to this account.
        lock = front.cleanup_locks[entry["account_id"]]
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not lock.acquire(timeout=remaining):
            return "revoke_lock_timeout"
        try:
            _, reply = rights.operation(front, "POST", path + ":revoke", owner, {}, deadline)
        except rights.OperationFailed as error:
            return _p12_revoke_failure(error)
        except (OSError, HTTPException):
            return "revoke_transport"
        finally:
            lock.release()
        stage = "revoke_receipt"
        empty = reply in ({"@type": EMPTY_TYPE}, {"@type": EMPTY_TYPE, "value": {}})
        if not empty and (reply.get("@type") != BINDING_TYPE or reply.keys() - BINDING_FIELDS - {"@type"}
                          or not _p12_binding_matches(reply, entry, binding, status="REVOKED")):
            return stage

        stage = "revoked_binding_read"
        revoked = rights.get(front, path, owner, _remaining_setup(deadline))
        if (not _p12_binding_matches(revoked, entry, binding, status="REVOKED") or revoked.keys() - BINDING_FIELDS
                or (not empty and revoked["revokedAt"] != reply["revokedAt"])):
            return "revoked_binding_mismatch"
    except Exception:
        return stage
    return None


def cleanup_p12(front, entries, binding_ids, *, unsettled=(), timeout=P12_CLEANUP_SECONDS, workers=P12_WORKERS):
    """Revoke only successful measured receipt IDs and verify initial access again.

    The ID list follows the order of entries. None means there was no proved
    successful receipt. Pass every slot whose outcome is ambiguous in
    unsettled. An unlisted grant or an unproved outcome leaves cleanup
    incomplete even if the exact known grants were withdrawn. Use the
    prepared fixture front, which can renew its original sessions between
    batches. The caller's measured entries are read-only.
    """
    try:
        deadline = _p12_budget(timeout, P12_CLEANUP_SECONDS, workers)
        _local_origin(front.own)
        _local_origin(front.issuance)
        entries, binding_ids, unsettled = [dict(entry) for entry in entries], list(binding_ids), tuple(unsettled)
        groups = _group_entries(entries)
        known = [binding for binding in binding_ids if binding is not None]
        if (len(binding_ids) != len(entries)
                or any(not rights.resource_id(binding, "acb") for binding in known)
                or len(set(known)) != len(known)
                or any(type(slot) is not int or not 0 <= slot < len(entries) for slot in unsettled)
                or len(set(unsettled)) != len(unsettled)):
            raise FixtureError("Expected one unambiguous measured binding identity per settled P12 slot")
    except Exception:
        raise P12CleanupError(0, 0, 0, 0, 0, {"invalid_input": 1}) from None

    paced = _PacedFront(front, deadline, cleanup_accounts=(entry["account_id"] for entry in entries))
    users = {
        entry[f"{actor}_id"]: entry[f"{actor}_token"] for entry in entries for actor in ("owner", "reader")
    }
    authorization_until = 0

    def ensure_authorization():
        nonlocal authorization_until
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise FixtureError("P12 cleanup authorization budget expired")
        # The existing 600-second start reserve covers a full bounded batch.
        # A shorter remaining run needs authorization only through its deadline.
        reserve = min(600, remaining)
        if authorization_until > time.time() + reserve:
            return
        try:
            _refresh_p12(front, entries, reserve, deadline)
            authorization_until = min(front._actors[user].expires_at for user in users)
            for user, previous in users.items():
                renewed = front._actors[user].token
                if previous != renewed:
                    # Preserve pacing for each participant across bearer replacement.
                    for read in (True, False):
                        due = paced.next_request.pop((previous, read), 0)
                        key = (renewed, read)
                        paced.next_request[key] = max(due, paced.next_request.get(key, 0))
                    users[user] = renewed
        except Exception:
            raise FixtureError("P12 cleanup authorization could not be renewed") from None

    def phase(pool, function, items):
        items = iter(items)
        while batch := list(islice(items, workers * 4)):
            ensure_authorization()
            # Fully collect this batch before renewal can change its tokens.
            yield from pool.map(function, batch)

    def revoke(pair):
        entry, binding = pair
        return _p12_revoke(paced, entry, binding, deadline)

    def role_empty(group):
        try:
            # The canonical list excludes historical REVOKED rows by default.
            # A surviving grant with a different ID must still fail cleanup.
            if _list_bindings(paced, group, _remaining_setup(deadline)):
                return "role_not_empty"
        except Exception:
            return "role_list"
        return None

    def project_permissions(check):
        entry, check_owner = check
        if check_owner:
            try:
                _owner_project(paced, entry, _remaining_setup(deadline))
            except Exception:
                return "owner_project"
        try:
            _project_denied(paced, entry, _remaining_setup(deadline))
        except Exception:
            return "recipient_project"
        return None

    seen = set()
    access_checks = []
    for entry in entries:
        project = entry["project_id"]
        access_checks.append((entry, project not in seen))
        seen.add(project)
    unresolved = set(unsettled)
    measured = ((entry, binding) for slot, (entry, binding) in enumerate(zip(entries, binding_ids))
                if binding is not None and slot not in unresolved)
    revoked, unchecked_roles, unchecked_pairs = 0, len(groups), len(access_checks)
    failures = Counter()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        try:
            for failure in phase(pool, revoke, measured):
                if failure is None:
                    revoked += 1
                else:
                    failures[failure] += 1
            if revoked == len(known) and not unsettled:
                for failure in phase(pool, role_empty, groups.values()):
                    if failure is None:
                        unchecked_roles -= 1
                    else:
                        failures[failure] += 1
                for failure in phase(pool, project_permissions, access_checks):
                    if failure is None:
                        unchecked_pairs -= 1
                    else:
                        failures[failure] += 1
        except FixtureError:
            failures["authorization"] += 1
    if time.monotonic() >= deadline:
        failures["deadline"] += 1
    if revoked != len(known) or unchecked_roles or unchecked_pairs or unsettled or failures:
        raise P12CleanupError(
            revoked, len(known), len(unsettled), unchecked_roles, unchecked_pairs, failures,
            authorized=bool(authorization_until) and "authorization" not in failures,
        )
    return revoked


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
            _delete_binding(front, binding_id, owner, timeout)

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
