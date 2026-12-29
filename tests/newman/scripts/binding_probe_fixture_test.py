# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Exercise the public P12 fixture against in-memory Kind endpoint doubles."""

from collections import Counter
from contextlib import ExitStack
from copy import deepcopy
from importlib import import_module
from itertools import count
from pathlib import Path
import sys
from threading import Barrier, Event, Lock
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[3]
with patch.object(sys, "path", [str(ROOT / "operator/test/kind"), *sys.path]):
    fixture = import_module("binding_probe_fixture")

ENV = {
    "ownRestBaseUrl": "https://localhost:9080", "iamRegistryTokenBaseUrl": "https://localhost:9081",
    "loginLaneBaseUrl": "https://localhost:9082", "standMailboxUrl": "http://127.0.0.1:9083",
    "oauthClientId": "synthetic-client", "oauthClientSecret": "synthetic-secret",
    "oauthRedirectUri": "https://localhost:9084",
}
DENIED = (403, {"code": 7})
EMPTY = {"@type": "type.googleapis.com/google.protobuf.Empty"}


class PublicKind:
    own = ENV["ownRestBaseUrl"]
    issuance = ENV["iamRegistryTokenBaseUrl"]

    def __init__(self):
        self.sequence = count(1)
        self.lock = Lock()
        self.users = {}
        self.tokens = {}
        self.accounts = {}
        self.memberships = {}
        self.projects = {}
        self.roles = {}
        self.operations = {}
        self.history = {}
        self.bindings = {}
        self.deleted = []
        self.revoked = {}
        self.receipt = "wrapped"
        self.project_reads = []
        self.token_lifetime = 900
        self.fault = None

    def next_id(self, prefix):
        return f"{prefix}{next(self.sequence):017d}"

    def register(self, _lane, _mailbox, email, _password):
        user, account = self.next_id("usr"), self.next_id("acc")
        self.users[user] = email, account
        self.accounts[account] = {"id": account, "ownerUserId": user, "name": f"personal-cloud-{user}"}
        return user, user

    def bearer(self, _front, _env, session, user, level):
        assert session == (f"mfa-{user}" if level == "2" else user)
        token = self.next_id("synthetic-bearer-")
        self.tokens[token] = user, int(time.time()) + self.token_lifetime
        return token

    def claims(self, token):
        return {"exp": self.tokens[token][1]}

    def completed(self, response):
        operation = self.next_id("iop")
        self.operations[operation] = {"id": operation, "done": True, "response": response}
        if "id" in response:
            self.history[response["id"]] = [{"id": operation, "done": True, "description": "Create"}]
        return 200, {"id": operation, "done": False}

    def grant(self, entry, **changes):
        identifier = self.next_id("acb")
        self.bindings[identifier] = {
            **deepcopy(entry["body"]), "id": identifier, "status": "ACTIVE",
            "grantedByUserId": entry["owner_id"], "subjectType": "user", "subjectId": entry["reader_id"], **changes,
        }
        return identifier

    def json(self, method, path, token, *, body=None, timeout):
        assert timeout > 0
        with self.lock:
            return self.dispatch(method, path, token, body)

    def dispatch(self, method, path, token, body):
        user, expires = self.tokens[token]
        if expires <= time.time():
            return 401, {"code": 16}
        email, personal_account = self.users[user]
        parsed = urlsplit(path)
        route = parsed.path
        query = {key: values[0] for key, values in parse_qs(parsed.query).items()}
        resource = route.rsplit("/", 1)[-1]
        if method == "GET" and route.startswith("/operations/"):
            return 200, self.operations[resource]
        if method == "GET" and route == "/iam/v1/me":
            return 200, {"subject": f"user:{user}", "userId": user, "email": email,
                         "accounts": [{"accountId": personal_account, "roles": ["owner"]}]}
        if method == "GET" and route == "/iam/v1/permissionCatalog":
            verbs = ["list"] if self.fault == "catalog" else ["get", "list"]
            return 200, {"modules": [{"module": "iam", "resources": [
                {"resource": "project", "verbs": verbs, "hasVerbRelations": True},
            ]}]}
        if method == "GET" and route == f"/iam/v1/accounts/{personal_account}":
            account = self.accounts[personal_account]
            return 200, {**account, "ownerUserId": "other"} if self.fault == "owner" else account
        if method == "POST" and route == "/iam/v1/memberships":
            assert body["accountId"] == personal_account
            recipient = next(u for u, (address, _) in self.users.items() if address == body["email"])
            assert recipient != user
            assert (personal_account, recipient) not in self.memberships
            assert sum(reader == recipient for _, reader in self.memberships) < 3
            row = {"id": self.next_id("mbr-"), "userId": recipient, "accountId": personal_account,
                   "state": "PENDING" if self.fault == "membership" else "ACTIVE"}
            self.memberships[personal_account, recipient] = row
            return self.completed(row)
        if method == "GET" and route == f"/iam/v1/accounts/{personal_account}/memberships":
            recipient = query["filter"].split('"')[1]
            return 200, {"memberships": [self.memberships[personal_account, recipient]]}
        if method == "GET" and route.endswith("/operations"):
            return 200, {"operations": self.history[route.split("/")[-2]]}
        if route == "/iam/v1/projects":
            if method == "POST":
                assert body["accountId"] == personal_account
                row = {"id": self.next_id("prj"), **body}
                self.projects[row["id"]] = row
                return self.completed(row)
            assert query["accountId"] == personal_account
            return 200, {"projects": self._by_name(self.projects, query, personal_account)}
        if route == "/iam/v1/roles":
            if method == "POST":
                assert body["definitionTier"] == {"tierType": "iam.account", "tierId": personal_account}
                row = {"id": self.next_id("rol"), "accountId": personal_account, **deepcopy(body)}
                row.update(health="ROLE_HEALTH_HEALTHY", declaredSegments=1,
                           authoredVerbs=["get"], effectiveVerbs=["get"],
                           ruleStates=[{"state": "RULE_LIFECYCLE_ACTIVE", "segments": 1}])
                self.roles[row["id"]] = row
                return self.completed(row)
            assert query["accountId"] == personal_account
            return 200, {"roles": self._by_name(self.roles, query, personal_account)}
        if method == "GET" and route.startswith("/iam/v1/roles/"):
            role = deepcopy(self.roles[resource])
            if self.fault == "rule":
                role["rules"][0]["matchAccessLabels"] = {"fixture": "different"}
            elif self.fault == "projection":
                role["ruleStates"][0]["lostSegments"] = 1
            elif self.fault == "names":
                role["rules"][0]["resourceNames"] = [self.next_id("prj")]
            return 200, role
        if method == "GET" and route.startswith("/iam/v1/projects/"):
            row = self.projects[resource]
            owner = row["accountId"] == personal_account
            self.project_reads.append((user, resource, owner))
            if owner or self.fault == "denial" or any(
                binding["subjectId"] == user
                and binding["target"]["resources"]["resources"][0]["id"] == resource
                for binding in self.bindings.values()
            ):
                return 200, row
            assert self.memberships[row["accountId"], user]["state"] == "ACTIVE"
            return DENIED
        if route == "/iam/v1/accessBindings":
            assert method == "GET" and query["accountId"] == personal_account
            role = query["filter"].split('"')[1]
            return 200, {"accessBindings": [row for row in self.bindings.values() if row["roleId"] == role]}
        if route.startswith("/iam/v1/accessBindings/"):
            if resource.endswith(":revoke"):
                assert method == "POST" and body == {}
                binding = resource.removesuffix(":revoke")
                row = self.bindings[binding]
                assert row["grantedByUserId"] == user and row["status"] == "ACTIVE"
                revoked = {**row, "status": "REVOKED", "revokedByUserId": user,
                           "revokedAt": "2026-12-01T01:09:23Z", "revocationReason": "REVOCATION_REASON_REVOKE"}
                self.revoked[binding] = revoked
                del self.bindings[binding]
                if self.receipt == "binding":
                    return self.completed({"@type": "type.googleapis.com/kaname.cloud.iam.v1.AccessBinding", **revoked})
                if self.receipt == "minimal":
                    return self.completed(EMPTY)
                return self.completed({**EMPTY, "value": {}})
            row = self.bindings.get(resource, self.revoked.get(resource))
            if row is None or row["grantedByUserId"] != user:
                return DENIED
            if method == "GET":
                return 200, row
            assert method == "DELETE"
            self.deleted.append(resource)
            del self.bindings[resource]
            return self.completed(EMPTY)
        raise AssertionError("Unexpected synthetic route")

    @staticmethod
    def _by_name(rows, query, account):
        name = query["filter"].split('"')[1]
        return [row for row in rows.values() if row["name"] == name and row["accountId"] == account]


class P12FixtureTest(unittest.TestCase):
    def setUp(self):
        self.using = self.enterContext(ExitStack())
        self.api = PublicKind()
        for where, values in (
            (fixture, {"PublicFront": lambda *args: self.api, "_environment": lambda _: (ENV, Path(".")),
                       "P12_READ_INTERVAL": 0, "P12_MUTATION_INTERVAL": 0, "P12_EXCHANGE_INTERVAL": 0}),
            (fixture.rights, {"LaneHttp": lambda *args: object(), "Mailbox": lambda *args: object(),
                              "session_bearer": self.api.bearer}),
            (fixture.rights.ceremony, {"new_human": self.api.register, "level2_session": lambda _, user: f"mfa-{user}",
                                       "token_claims": self.api.claims}),
        ):
            self.using.enter_context(patch.multiple(where, **values))

    def test_each_arm_is_exact_and_reserved_slots_are_distinct(self):
        for arm, prefix in (("ArmAnchor", "anchor"), ("ArmNames", "names")):
            with self.subTest(arm=arm):
                _, entries = fixture.prepare_p12("unused", 31, arm, owners=3, readers=5)
                self.assertEqual(len({(e["project_id"], e["reader_id"]) for e in entries}), 31)
                for entry in entries:
                    account, project = entry["account_id"], entry["project_id"]
                    role = self.api.roles[entry["role_id"]]
                    self.assertRegex(role["name"], rf"^probe_{prefix}_[a-z0-9_]+$")
                    self.assertLessEqual(len(role["name"]), 41)
                    self.assertEqual(self.api.accounts[account]["ownerUserId"], entry["owner_id"])
                    self.assertEqual(self.api.memberships[account, entry["reader_id"]]["state"], "ACTIVE")
                    rule = {"module": "iam", "resources": ["project"], "verbs": ["get"]}
                    if arm == "ArmNames":
                        rule["resourceNames"] = [project]
                    self.assertEqual(role["rules"], [rule])
                    self.assertEqual(entry["body"], {
                        "roleId": role["id"], "scopeType": "iam.account", "scopeId": account,
                        "subjects": [{"type": "SUBJECT_TYPE_USER", "id": entry["reader_id"]}],
                        "target": {"resources": {"resources": [{"type": "iam.project", "id": project}]}},
                    })
                self.assertEqual(len({e["owner_id"] for e in entries}), 3)
                self.assertEqual(len({e["reader_id"] for e in entries}), 5)
        self.assertEqual(sum(not owner for _, _, owner in self.api.project_reads), 62)
        self.assertEqual(self.api.bindings, {})

    def test_first_step_uses_the_whole_reader_cohort_without_reusing_pairs(self):
        timings = {}
        counters = {}
        front, entries = fixture.prepare_p12("unused", 22, "ArmAnchor", owners=8, readers=16,
                                             timings=timings, membership_counts=counters)
        self.assertEqual(counters, {"planned": 48, "started": 48, "verified": 48})
        self.assertEqual(set(timings), {"people_and_catalog_ns", "memberships_ns",
                                        "projects_and_roles_ns", "initial_access_ns"})
        self.assertTrue(all(type(t) is int and t >= 0 for t in timings.values()))
        self.assertEqual(front.cohort, {"owners": 8, "readers": 16, "readers_per_owner": 6, "memberships": 48})
        self.assertEqual(sorted(Counter(key[0] for key in self.api.memberships).values()), [6] * 8)
        self.assertEqual(sorted(Counter(key[1] for key in self.api.memberships).values()), [3] * 16)
        self.assertEqual((len(self.api.projects), len(self.api.roles)), (8, 8))
        self.assertEqual(len({entry["reader_id"] for entry in entries[:16]}), 16)
        self.assertEqual(len({entry["owner_id"] for entry in entries[:8]}), 8)
        self.assertEqual(len({(e["project_id"], e["reader_id"]) for e in entries}), 22)

    def test_irregular_cohorts_stay_within_the_three_additional_accounts(self):
        for owners, readers in ((5, 7), (7, 4), (5, 13), (6, 2), (11, 15), (1, 1)):
            with self.subTest(owners=owners, readers=readers):
                groups = fixture._p12_groups(owners, readers)
                self.assertEqual(len(groups), owners)
                width = min(readers, readers * 3 // owners)
                self.assertTrue(all(len(set(row)) == len(row) == width for row in groups))
                counts = Counter(reader for row in groups for reader in row)
                self.assertEqual(set(counts), set(range(readers)))
                self.assertLessEqual(max(counts.values()), 3)
                self.assertLessEqual(max(counts.values()) - min(counts.values()), 1)
        with self.assertRaisesRegex(fixture.FixtureError, "available memberships"):
            fixture.prepare_p12("unused", 22, "ArmNames", owners=7, readers=2)
        self.assertFalse(self.api.users)

    def test_long_arm_names_has_9600_measurement_slots_and_distinct_controls(self):
        _, entries = fixture.prepare_p12("unused", 9602, "ArmNames", owners=8, readers=16)
        self.assertEqual(len(entries), 9602)
        self.assertEqual(len(self.api.projects), 1602)
        for replicas in (3, 5):
            for field in ("reader_id", "owner_id"):
                routes = {}
                for index, entry in enumerate(entries[2:]):
                    routes.setdefault(entry[field], set()).add(index % replicas)
                self.assertTrue(all(used == set(range(replicas)) for used in routes.values()))
        self.assertEqual(len(self.api.memberships), 48)
        self.assertEqual(len({entry["reader_id"] for entry in entries[:16]}), 16)
        self.assertEqual(len({entry["owner_id"] for entry in entries[:8]}), 8)
        pairs = {(entry["project_id"], entry["reader_id"]) for entry in entries}
        self.assertEqual(len(pairs), len(entries))
        self.assertEqual(len(self.api.roles), len(self.api.projects))
        self.assertEqual(len({row["name"] for row in self.api.roles.values()}), len(self.api.roles))

    def test_setup_rejects_catalog_owner_membership_rule_projection_and_denial_mismatches(self):
        for fault in ("catalog", "owner", "membership", "rule", "projection", "names", "denial"):
            with self.subTest(fault=fault):
                self.api.fault = fault
                with self.assertRaisesRegex(fixture.FixtureError, "P12 fixture failed"):
                    fixture.prepare_p12("unused", 2, "ArmNames")
        self.assertEqual(self.api.bindings, {})

    def test_renewal_keeps_identity_and_inadequate_lifetime_keeps_original_entries(self):
        front, entries = fixture.prepare_p12("unused", 2, "ArmAnchor")
        old = entries[0]["owner_token"]
        front._actors[entries[0]["owner_id"]].expires_at = 0
        fixture.refresh_p12(front, entries, min_token_seconds=300)
        self.assertNotEqual(entries[0]["owner_token"], old)
        original = deepcopy(entries)
        self.api.token_lifetime = 120
        with self.assertRaisesRegex(fixture.FixtureError, "required P12 lifetime"):
            fixture.refresh_p12(front, entries, min_token_seconds=901)
        self.assertEqual(entries, original)

    def test_single_pair_renewal_keeps_other_windows_and_cleanup_consistent(self):
        for arm in ("ArmAnchor", "ArmNames"):
            with self.subTest(arm=arm):
                front, entries = fixture.prepare_p12("unused", 4, arm, readers=2)
                grants = [self.api.grant(entry) for entry in entries]
                original = deepcopy(entries)
                for actor in ("owner", "reader"):
                    front._actors[entries[0][actor + "_id"]].expires_at = 0
                fixture.refresh_p12(front, entries[:1], min_token_seconds=300)
                self.assertNotEqual(entries[0]["owner_token"], original[0]["owner_token"])
                self.assertNotEqual(entries[0]["reader_token"], original[0]["reader_token"])
                self.assertEqual(entries[1]["reader_token"], original[1]["reader_token"])
                repeated = [e for e in entries if e["reader_id"] == entries[0]["reader_id"]]
                self.assertEqual(len(repeated), 2)
                self.assertEqual({e["reader_token"] for e in repeated}, {entries[0]["reader_token"]})
                self.assertEqual({entry["owner_token"] for entry in entries}, {entries[0]["owner_token"]})
                fixture.refresh_p12(front, entries, min_token_seconds=300)
                self.assertEqual(fixture.cleanup_p12(front, entries, grants), len(entries))
                self.assertFalse(self.api.bindings)

    def test_cleanup_uses_exact_receipts_and_preserves_unsettled_outcome(self):
        front, entries = fixture.prepare_p12("unused", 4, "ArmNames")
        correct = self.api.grant(entries[0])
        unknown = self.api.grant(entries[1])
        foreign = self.api.grant(entries[2], subjectType="group")
        valid = self.api.grant(entries[3])
        with self.assertRaisesRegex(fixture.FixtureError, r"incomplete .*2/3.*unresolved slots 1"):
            fixture.cleanup_p12(front, entries, [correct, None, foreign, valid], unsettled=(1,), timeout=.25)
        self.assertCountEqual(self.api.revoked, [correct, valid])
        self.assertEqual(set(self.api.bindings), {unknown, foreign})

    def test_cleanup_accepts_known_unissued_pairs_and_checks_read_back(self):
        front, entries = fixture.prepare_p12("unused", 3, "ArmAnchor", readers=2)
        grants = [self.api.grant(entries[0]), None, self.api.grant(entries[2])]
        with self.assertRaises(fixture.P12CleanupError) as rejected:
            fixture.cleanup_p12(front, entries, [grants[0], grants[0], grants[2]])
        self.assertEqual(rejected.exception.cleanup["failures"], {"invalid_input": 1})
        self.assertEqual(self.api.revoked, {})
        self.assertEqual(fixture.cleanup_p12(front, entries, grants), 2)
        self.assertEqual(self.api.bindings, {})
        self.assertEqual(fixture.cleanup_p12(front, entries, [None] * 3), 0)
        with self.assertRaisesRegex(fixture.FixtureError, "unresolved slots 1"):
            fixture.cleanup_p12(front, entries, [None] * 3, unsettled=(0,))

    def test_swapped_receipts_cannot_delete_other_measured_pairs(self):
        front, entries = fixture.prepare_p12("unused", 2, "ArmAnchor", readers=2)
        grants = [self.api.grant(entry) for entry in entries]
        with self.assertRaisesRegex(fixture.FixtureError, "confirmed revocations 0/2"):
            fixture.cleanup_p12(front, entries, reversed(grants), timeout=.1)
        self.assertEqual(self.api.revoked, {})

    def test_long_cleanup_renews_the_same_participants_between_complete_batches(self):
        clock = [1_800_000_000]
        actual_revoke = fixture._p12_revoke
        actual_issue = self.api.bearer
        actual_list = fixture._list_bindings
        revoke_tokens, refresh_after, lists_after = [], [], []

        def revoke(paced, entry, binding, deadline):
            token = entry["owner_token"]
            outcome = actual_revoke(paced, entry, binding, deadline)
            self.assertEqual(entry["owner_token"], token)
            revoke_tokens.append(token)
            clock[0] += 75
            return outcome

        def issue(*args):
            refresh_after.append(len(self.api.revoked))
            return actual_issue(*args)

        def list_bindings(*args):
            lists_after.append(len(self.api.revoked))
            return actual_list(*args)

        with (patch.object(fixture.time, "time", lambda: clock[0]),
              patch.object(fixture.time, "monotonic", lambda: clock[0])):
            front, entries = fixture.prepare_p12("unused", 13, "ArmAnchor")
            original = deepcopy(entries)
            grants = [self.api.grant(entry) for entry in entries]
            with (patch.object(fixture, "_p12_revoke", revoke),
                  patch.object(fixture.rights, "session_bearer", issue),
                  patch.object(fixture, "_list_bindings", list_bindings)):
                self.assertEqual(fixture.cleanup_p12(front, entries, grants, workers=1), 13)
        self.assertEqual(entries, original)
        self.assertTrue(refresh_after)
        self.assertTrue(all(after in (4, 8, 12, 13) for after in refresh_after))
        self.assertEqual(lists_after, [13])
        self.assertEqual(revoke_tokens[:4], [original[0]["owner_token"]] * 4)
        self.assertNotEqual(revoke_tokens[0], revoke_tokens[-1])
        self.assertEqual({self.api.tokens[token][0] for token in revoke_tokens}, {original[0]["owner_id"]})
        self.assertCountEqual(self.api.revoked, grants)

    def test_renewal_waits_for_all_workers_in_the_previous_batch(self):
        clock = [1_800_000_000]
        barrier = Barrier(2, timeout=3)
        lock = Lock()
        active, renewals = set(), []
        actual_revoke, actual_issue = fixture._p12_revoke, self.api.bearer

        def revoke(paced, entry, binding, deadline):
            token = entry["owner_token"]
            concurrent = binding in grants[:8]
            with lock:
                active.add(binding)
            if concurrent:
                barrier.wait()
            outcome = actual_revoke(paced, entry, binding, deadline)
            if concurrent:
                barrier.wait()
            with lock:
                self.assertEqual(entry["owner_token"], token)
                active.remove(binding)
                if binding in grants[:8] and len(self.api.revoked) == 8:
                    clock[0] = 1_800_000_301
            return outcome

        def issue(*args):
            with lock:
                self.assertFalse(active)
                renewals.append(len(self.api.revoked))
            return actual_issue(*args)

        with (patch.object(fixture.time, "time", lambda: clock[0]),
              patch.object(fixture.time, "monotonic", lambda: clock[0])):
            front, entries = fixture.prepare_p12("unused", 9, "ArmAnchor")
            grants = [self.api.grant(entry) for entry in entries]
            with (patch.object(fixture, "_p12_revoke", revoke),
                  patch.object(fixture.rights, "session_bearer", issue)):
                self.assertEqual(fixture.cleanup_p12(front, entries, grants, workers=2), 9)
        self.assertEqual(renewals, [8, 8])

    def test_cleanup_stops_when_common_bearer_reserve_cannot_be_renewed(self):
        clock = [1_800_000_000]
        actual_revoke = fixture._p12_revoke

        def revoke(*args):
            outcome = actual_revoke(*args)
            clock[0] += 75
            self.api.token_lifetime = 599
            return outcome

        with (patch.object(fixture.time, "time", lambda: clock[0]),
              patch.object(fixture.time, "monotonic", lambda: clock[0])):
            front, entries = fixture.prepare_p12("unused", 5, "ArmAnchor")
            original = deepcopy(entries)
            grants = [self.api.grant(entry) for entry in entries]
            with (patch.object(fixture, "_p12_revoke", revoke),
                  patch.object(fixture, "_list_bindings") as list_bindings,
                  self.assertRaisesRegex(fixture.FixtureError, "confirmed revocations 4/5.*authorization unverified")):
                fixture.cleanup_p12(front, entries, grants, workers=1)
            list_bindings.assert_not_called()
        self.assertEqual(entries, original)
        self.assertCountEqual(self.api.revoked, grants[:4])
        self.assertEqual(set(self.api.bindings), {grants[4]})

    def test_cleanup_does_not_count_a_revoked_row_with_a_lost_receipt(self):
        front, entries = fixture.prepare_p12("unused", 2, "ArmAnchor")
        grants = [self.api.grant(entry) for entry in entries]
        dispatch = self.api.dispatch
        lost = set()

        def lose_receipt(method, path, token, body):
            status, row = dispatch(method, path, token, body)
            if method == "POST" and path.endswith(grants[0] + ":revoke"):
                lost.add(row["id"])
            if path.startswith("/operations/") and row.get("id") in lost:
                return status, {"id": row["id"], "done": True}
            return status, row

        with (patch.object(self.api, "dispatch", lose_receipt),
              patch.object(fixture, "_list_bindings") as list_bindings,
              self.assertRaisesRegex(fixture.P12CleanupError, "confirmed revocations 1/2") as failure):
            fixture.cleanup_p12(front, entries, grants)
        list_bindings.assert_not_called()
        self.assertCountEqual(self.api.revoked, grants)
        self.assertEqual(failure.exception.cleanup["failures"], {"revoke_operation": 1})

    def test_unsettled_slot_cannot_license_revocation_with_an_id(self):
        front, entries = fixture.prepare_p12("unused", 2, "ArmAnchor")
        grants = [self.api.grant(entry) for entry in entries]
        with (patch.object(fixture, "_list_bindings") as list_bindings,
              self.assertRaisesRegex(fixture.FixtureError, "confirmed revocations 1/2.*unresolved slots 1")):
            fixture.cleanup_p12(front, entries, grants, unsettled=(0,))
        list_bindings.assert_not_called()
        self.assertEqual(list(self.api.revoked), [grants[1]])
        self.assertEqual(set(self.api.bindings), {grants[0]})

    def test_rejected_plan_and_expired_preparation_are_incomplete(self):
        for kwargs in ({"arm": "Anchor"}, {"arm": "ArmAnchor", "workers": 9},
                       {"arm": "ArmAnchor", "timeout": 5401}, {"arm": "ArmAnchor", "readers": True}):
            with self.subTest(kwargs=kwargs), self.assertRaises(fixture.FixtureError):
                fixture.prepare_p12("unused", 3, **kwargs)
        self.assertEqual(self.api.users, {})
        self.api.token_lifetime = 120
        with self.assertRaisesRegex(fixture.FixtureError, "required P12 lifetime"):
            fixture.prepare_p12("unused", 3, "ArmAnchor", min_token_seconds=300)
        self.assertEqual(self.api.projects, {})

    def test_explicit_revocation_requires_both_the_receipt_and_owner_read(self):
        for style in ("wrapped", "minimal", "binding"):
            with self.subTest(style=style):
                self.api.receipt = style
                front, entries = fixture.prepare_p12("unused", 1, "ArmNames")
                grant = self.api.grant(entries[0])
                self.assertEqual(fixture.cleanup_p12(front, entries, [grant]), 1)
                self.assertEqual(self.api.revoked[grant]["revokedByUserId"], entries[0]["owner_id"])
                self.assertEqual(self.api.deleted, [])

    def test_cleanup_waits_for_each_accounts_receipt_while_other_accounts_and_reads_progress(self):
        front, entries = fixture.prepare_p12("unused", 3, "ArmNames", owners=2, readers=2)
        grants = [self.api.grant(entry) for entry in entries]
        accounts = dict(zip(grants, (entry["account_id"] for entry in entries)))
        shared_account = accounts[grants[0]]
        self.assertEqual(accounts[grants[2]], shared_account)
        self.assertNotEqual(accounts[grants[1]], shared_account)

        active_reads = Barrier(3, timeout=3)
        first_polls = Barrier(2, timeout=3)
        shared_waiter = Event()
        shared_follower = Event()
        monitor = Lock()
        pending, operations, posts = set(), {}, {}
        call = self.api.json

        class ObservedLock:
            def __init__(self, lock):
                self.lock = lock

            def acquire(self, *, timeout):
                if self.lock.acquire(blocking=False):
                    return True
                shared_waiter.set()
                return self.lock.acquire(timeout=timeout)

            def release(self):
                self.lock.release()

        class ObservedPacedFront(fixture._PacedFront):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self.cleanup_locks[shared_account] = ObservedLock(self.cleanup_locks[shared_account])

        def observe(method, path, token, **kwargs):
            part = path.rsplit("/", 1)[-1]
            if method == "GET" and part in accounts:
                with monitor:
                    submitted = posts.get(accounts[part], [])
                    first_shared = accounts[part] == shared_account and submitted[:1] == [part]
                    active = part not in submitted
                if active:
                    active_reads.wait()
                elif first_shared:
                    self.assertTrue(shared_follower.wait(3))
            if method == "POST" and part.endswith(":revoke"):
                binding = part.removesuffix(":revoke")
                account = accounts[binding]
                with monitor:
                    self.assertNotIn(account, pending)
                    pending.add(account)
                    submitted = posts.setdefault(account, [])
                    submitted.append(binding)
                    first = len(submitted) == 1
                    if account == shared_account and not first:
                        shared_follower.set()
                status, doc = call(method, path, token, **kwargs)
                with monitor:
                    operations[doc["id"]] = account, first
                return status, doc
            if path.startswith("/operations/"):
                with monitor:
                    account, first = operations[part]
                if first:
                    if account == shared_account:
                        self.assertTrue(shared_waiter.wait(3))
                    first_polls.wait()
                result = call(method, path, token, **kwargs)
                with monitor:
                    pending.remove(account)
                return result
            return call(method, path, token, **kwargs)

        with (patch.object(fixture, "_PacedFront", ObservedPacedFront),
              patch.object(self.api, "json", observe)):
            self.assertEqual(fixture.cleanup_p12(front, entries, grants, workers=3), 3)
        self.assertCountEqual(posts[shared_account], [grants[0], grants[2]])
        self.assertEqual(posts[accounts[grants[1]]], [grants[1]])
        self.assertFalse(pending)

    def test_cleanup_lock_wait_stays_within_both_deadlines(self):
        front, (entry,) = fixture.prepare_p12("unused", 1, "ArmAnchor")
        grant = self.api.grant(entry)
        account = entry["account_id"]
        waits = []

        class BusyLock:
            def acquire(self, *, timeout):
                waits.append(timeout)
                return False

        with (patch.object(fixture.time, "monotonic", lambda: 100),
              patch.object(fixture.rights, "operation") as operation):
            for remaining in (0.25, 120):
                with self.subTest(remaining=remaining):
                    deadline = 100 + remaining
                    paced = fixture._PacedFront(front, deadline, cleanup_accounts=(account,))
                    paced.cleanup_locks[account] = BusyLock()
                    self.assertEqual(fixture._p12_revoke(paced, entry, grant, deadline), "revoke_lock_timeout")
        operation.assert_not_called()
        self.assertEqual(waits, [0.25, fixture.SETUP_TIMEOUT])

    def test_cleanup_counts_only_fixed_revoke_failure_categories(self):
        reply_data = "fixture-private-reply"
        serialization_text = fixture.rights.SERIALIZATION_CONFLICT_TERMINAL_TEXT
        faults = (
            ("accept", (503, {"code": 14, "message": reply_data}), "revoke_accept_http"),
            ("poll", (429, {"code": 8, "message": reply_data}), "revoke_poll_http"),
            ("terminal", {"code": 8, "message": reply_data}, "revoke_resource_exhausted"),
            ("terminal", {"code": 10, "message": reply_data}, "revoke_aborted"),
            ("terminal", {"code": 10, "message": reply_data}, "revoke_aborted"),
            ("terminal", {"code": 10, "message": serialization_text}, "revoke_serialization_conflict"),
            ("terminal", {"code": 14, "message": reply_data}, "revoke_unavailable"),
            ("terminal", {"code": 2, "message": reply_data}, "revoke_operation"),
            ("accept_transport", ConnectionResetError(reply_data), "revoke_transport"),
            ("poll_transport", TimeoutError(reply_data), "revoke_transport"),
        )
        front, entries = fixture.prepare_p12("unused", len(faults) + 1, "ArmAnchor", owners=2, readers=2)
        grants = [self.api.grant(entry) for entry in entries]
        rejected = dict(zip(grants, faults))
        call = self.api.json
        operations, attempts = {}, Counter()

        def reject(method, path, token, **kwargs):
            if method == "POST" and path.endswith(":revoke"):
                binding = path.rsplit("/", 1)[-1].removesuffix(":revoke")
                with self.api.lock:
                    attempts[binding] += 1
                    if binding in rejected:
                        phase, result, _ = rejected[binding]
                        if phase == "accept":
                            return result
                        if phase == "accept_transport":
                            raise result
                        status, doc = self.api.completed(EMPTY)
                        operations[doc["id"]] = phase, result
                        return status, doc
            if path.startswith("/operations/"):
                operation = path.rsplit("/", 1)[-1]
                with self.api.lock:
                    if operation in operations:
                        phase, result = operations[operation]
                        if phase == "poll":
                            return result
                        if phase == "poll_transport":
                            raise result
                        return 200, {"id": operation, "done": True, "error": result}
            return call(method, path, token, **kwargs)

        with (patch.object(self.api, "json", reject),
              patch.object(fixture, "_list_bindings") as list_bindings,
              self.assertRaises(fixture.P12CleanupError) as failure):
            fixture.cleanup_p12(front, entries, grants)
        list_bindings.assert_not_called()
        error = failure.exception
        self.assertEqual(error.cleanup["failures"], Counter(category for _, _, category in faults))
        self.assertEqual(error.cleanup["confirmed_revocations"], 1)
        self.assertEqual(attempts, Counter(grants))
        self.assertEqual(set(self.api.bindings), set(rejected))
        self.assertEqual(list(self.api.revoked), [grants[-1]])
        self.assertIsNone(error.__context__)
        for value in (reply_data, serialization_text, *grants, *self.api.tokens):
            self.assertNotIn(value, str(error))
            self.assertNotIn(value, repr(error.cleanup))

    def test_cleanup_error_accepts_only_allowed_labels_and_integer_counts(self):
        failure = fixture.P12CleanupError(0, 1, 0, 1, 1, {
            "revoke_transport": 1, "revoke_operation": "private-reply",
            "revoke_aborted": True, "revoke_accept_http": -1, "private-label": 1,
        })
        self.assertEqual(failure.cleanup["failures"], {"revoke_transport": 1})
        self.assertNotIn("private", str(failure))

    def test_stalled_revocation_keeps_the_local_deadline_and_allows_the_next_batch(self):
        front, entries = fixture.prepare_p12("unused", 5, "ArmAnchor")
        grants = [self.api.grant(entry) for entry in entries]
        clock = [100.0]
        dispatch = self.api.dispatch
        sent, pending = [], set()

        def stall_first(method, path, token, body):
            status, doc = dispatch(method, path, token, body)
            if method == "POST" and path.endswith(":revoke"):
                sent.append(path.split("/")[-1].removesuffix(":revoke"))
                if sent[-1] == grants[0]:
                    pending.add(doc["id"])
            if path.startswith("/operations/") and doc["id"] in pending:
                return 200, {"id": doc["id"], "done": False}
            return status, doc

        def advance(seconds):
            clock[0] += seconds

        with (patch.object(self.api, "dispatch", stall_first),
              patch.object(fixture.time, "monotonic", lambda: clock[0]),
              patch.object(fixture.time, "sleep", advance),
              self.assertRaises(fixture.P12CleanupError) as failure):
            fixture.cleanup_p12(front, entries, grants, timeout=240, workers=1)
        self.assertEqual(sent, grants)
        self.assertAlmostEqual(clock[0] - 100, fixture.SETUP_TIMEOUT, delta=fixture.rights.POLL_SECONDS)
        self.assertEqual(failure.exception.cleanup["failures"], {"revoke_operation": 1})
        self.assertEqual(failure.exception.cleanup["confirmed_revocations"], 4)

    def test_revocation_rejects_ambiguous_receipts_and_inexact_owner_reads(self):
        dispatch = self.api.dispatch
        faults = (
            ("receipt", {**EMPTY, "value": {"unexpected": True}}),
            ("receipt", {"@type": "type.googleapis.com/kaname.cloud.iam.v1.AccessBinding"}),
            ("owner", {"status": "ACTIVE"}), ("owner", {"revokedByUserId": "unrelated"}),
            ("owner", {"revokedAt": ""}), ("owner", {"revocationReason": "REVOCATION_REASON_EXPIRE"}),
            ("owner", {"roleId": "unrelated"}), ("owner", {"subjects": []}),
        )
        for phase, fields in faults:
            with self.subTest(phase=phase, keys=sorted(fields)):
                front, entries = fixture.prepare_p12("unused", 1, "ArmAnchor")
                grant = self.api.grant(entries[0])

                def corrupt(method, path, token, body):
                    status, doc = dispatch(method, path, token, body)
                    if phase == "receipt" and path.startswith("/operations/"):
                        return status, {**doc, "response": fields}
                    if phase == "owner" and path.endswith(grant) and grant in self.api.revoked:
                        return status, {**doc, **fields}
                    return status, doc

                with (patch.object(self.api, "dispatch", corrupt),
                      self.assertRaises(fixture.P12CleanupError) as failed):
                    fixture.cleanup_p12(front, entries, [grant])
                outcome = failed.exception.cleanup
                self.assertEqual(outcome["confirmed_revocations"], 0)
                category = "revoke_receipt" if phase == "receipt" else "revoked_binding_mismatch"
                self.assertEqual(outcome["failures"][category], 1)
                self.assertNotIn(grant, str(outcome))
                self.assertEqual(self.api.deleted, [])

    def test_revoked_receipt_does_not_hide_a_still_readable_project(self):
        front, entries = fixture.prepare_p12("unused", 1, "ArmNames")
        grant = self.api.grant(entries[0])
        self.api.fault = "denial"
        with self.assertRaises(fixture.P12CleanupError) as failed:
            fixture.cleanup_p12(front, entries, [grant], timeout=.3)
        outcome = failed.exception.cleanup
        self.assertEqual(outcome["confirmed_revocations"], 1)
        self.assertEqual(outcome["unverified_pairs"], 1)
        self.assertEqual(outcome["failures"]["recipient_project"], 1)

    def test_legacy_fixture_and_legacy_cleanup_keep_their_call_shapes(self):
        def token_for(front, lane, mailbox, env, email, level):
            session, user = self.api.register(lane, mailbox, email, "synthetic")
            if level == "2":
                session = f"mfa-{session}"
            bearer = self.api.bearer(front, env, session, user, level)
            return bearer, user, fixture.rights.who_am_i(front, bearer, user, email)

        with patch.object(fixture.rights, "token_for", token_for):
            front, entries = fixture.prepare("unused", 4, owners=2, readers=2)
        self.assertIs(front, self.api)
        self.assertEqual(len({entry["role_id"] for entry in entries}), 2)
        grants = [self.api.grant(entry) for entry in entries]
        self.assertEqual(fixture.cleanup(front, entries), 4)
        self.assertCountEqual(self.api.deleted, grants)

    def test_pacing_uses_separate_read_and_mutation_budgets_and_bounds_each_call(self):
        now = 5.0
        calls = []

        def sleep(seconds):
            nonlocal now
            now += seconds

        class Front:
            def json(self, method, _path, bearer, *, body, timeout):
                calls.append((method, bearer, now, timeout))

        with (patch.object(fixture, "P12_READ_INTERVAL", 1 / 80),
              patch.object(fixture, "P12_MUTATION_INTERVAL", 1 / 16),
              patch.object(fixture.time, "monotonic", lambda: now),
              patch.object(fixture.time, "sleep", sleep)):
            paced = fixture._PacedFront(Front(), 5.1)
            paced.json("POST", "/write", "user-a")
            paced.json("GET", "/read", "user-a")
            paced.json("POST", "/write", "user-b")
            paced.json("POST", "/write", "user-a")
            with self.assertRaisesRegex(fixture.FixtureError, "budget expired"):
                paced.json("POST", "/write", "user-a")
        self.assertEqual([call[2] for call in calls], [5, 5, 5, 5 + 1 / 16])
        self.assertAlmostEqual(calls[-1][-1], 0.1 - 1 / 16)


if __name__ == "__main__":
    unittest.main()
